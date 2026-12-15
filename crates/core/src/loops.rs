//! Runaway / loop detection.
//!
//! Two of the three signals are computed from a *single* request, because an
//! agent's request carries its own conversation history: the `messages` array
//! contains the tool calls it has already made. So we can spot "the same tool,
//! same arguments, N times" or an A→B→A→B ping-pong the moment a looping
//! conversation is proxied — no cross-request state required. The third signal,
//! context growth, needs the per-run history of input sizes and is fed from the
//! gateway's tracker.
//!
//! A repeat is a loop when it brings nothing new, so a call is compared with
//! what it returned (invariant 165). An agent that fixes a deployment and reads
//! `get pods` again is checking its work: the arguments are the same and the
//! answer is not. An agent that only makes calls it has already made is still
//! stopped whatever they return, after `no_new_call` of them in a row, because
//! a tool whose output carries a clock never answers twice the same.
//!
//! Detection is pure; the gateway decides what to do with a hit based on the
//! policy mode (shadow records, warn surfaces, enforce blocks).

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

/// A count-within-a-window detector config.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub window: usize,
    pub threshold: usize,
}

/// Context-growth detector config: `consecutive` steps each growing by at least
/// `factor` over the previous, counting only steps that start from a context of
/// at least `min_tokens`. Every conversation multiplies its size in its first
/// steps, because it starts from almost nothing.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Growth {
    pub factor: f64,
    pub consecutive: usize,
    #[serde(default)]
    pub min_tokens: u64,
}

/// Which anomaly detectors are enabled and with what thresholds.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AnomalyConfig {
    /// The same call with the same result.
    #[serde(default)]
    pub identical_tool_call: Option<Window>,
    /// How many calls in a row may each have been made before, whatever they
    /// returned.
    #[serde(default)]
    pub no_new_call: Option<usize>,
    #[serde(default)]
    pub pingpong_pair: Option<Window>,
    #[serde(default)]
    pub context_growth: Option<Growth>,
}

impl AnomalyConfig {
    pub fn is_empty(&self) -> bool {
        self.identical_tool_call.is_none()
            && self.no_new_call.is_none()
            && self.pingpong_pair.is_none()
            && self.context_growth.is_none()
    }
}

fn signature(name: &str, args: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    name.hash(&mut h);
    args.hash(&mut h);
    h.finish()
}

/// One tool call an agent already made, as its request's history shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolCall {
    /// Digest of the tool's name and arguments.
    pub signature: u64,
    /// Digest of what the call returned, `None` when the history holds no
    /// result for it.
    pub result: Option<u64>,
}

impl ToolCall {
    /// The same call, and nothing shows that it returned something else.
    fn repeats(&self, other: &ToolCall) -> bool {
        self.signature == other.signature
            && match (self.result, other.result) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }
}

/// Feeds serialized JSON to a hasher, so a large block (a screenshot in base64)
/// is digested without a copy of it.
struct HashWriter<'a>(&'a mut std::collections::hash_map::DefaultHasher);

impl std::io::Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Digest of a tool result's content. A plain string and a single text block
/// with the same text are the same result, and `cache_control`, which a client
/// moves from block to block between turns, is not part of one.
fn result_digest(content: Option<&serde_json::Value>, is_error: bool) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    is_error.hash(&mut h);
    // Writing to a hasher cannot fail, and neither can serializing a `Value`.
    let json = |v: &serde_json::Value, h: &mut std::collections::hash_map::DefaultHasher| {
        let _ = serde_json::to_writer(HashWriter(h), v);
    };
    match content {
        None => {}
        Some(serde_json::Value::String(s)) => s.hash(&mut h),
        Some(serde_json::Value::Array(blocks)) => {
            for block in blocks {
                let is_text = block.get("type").and_then(|t| t.as_str()) == Some("text");
                match (block.get("text").and_then(|t| t.as_str()), block) {
                    (Some(text), _) if is_text => text.hash(&mut h),
                    (_, serde_json::Value::Object(map)) => {
                        for (key, value) in map.iter().filter(|(k, _)| *k != "cache_control") {
                            key.hash(&mut h);
                            json(value, &mut h);
                        }
                    }
                    (_, other) => json(other, &mut h),
                }
            }
        }
        Some(other) => json(other, &mut h),
    }
    h.finish()
}

/// Extract the tool calls from a request body, in call order, each with the
/// result the history holds for it. Understands both Anthropic
/// (`content[].type == "tool_use"` / `"tool_result"`) and OpenAI
/// (`tool_calls[].function` / `role: "tool"`) message shapes.
///
/// A result belongs to the latest call made under its id, so a client that
/// reuses ids from turn to turn is still read in order.
pub fn tool_calls(request: &serde_json::Value) -> Vec<ToolCall> {
    let mut out: Vec<ToolCall> = Vec::new();
    let mut open: HashMap<&str, usize> = HashMap::new();
    let Some(messages) = request.get("messages").and_then(|m| m.as_array()) else {
        return out;
    };
    for msg in messages {
        // Anthropic: content blocks, "tool_use" from the assistant and
        // "tool_result" from the user.
        if let Some(content) = msg.get("content").and_then(|c| c.as_array()) {
            for block in content {
                match block.get("type").and_then(|t| t.as_str()) {
                    Some("tool_use") => {
                        let name = block.get("name").and_then(|n| n.as_str()).unwrap_or("");
                        let input = block
                            .get("input")
                            .map(|i| i.to_string())
                            .unwrap_or_default();
                        if let Some(id) = block.get("id").and_then(|i| i.as_str()) {
                            open.insert(id, out.len());
                        }
                        out.push(ToolCall {
                            signature: signature(name, &input),
                            result: None,
                        });
                    }
                    Some("tool_result") => {
                        let id = block.get("tool_use_id").and_then(|i| i.as_str());
                        if let Some(at) = id.and_then(|id| open.remove(id)) {
                            let is_error =
                                block.get("is_error").and_then(|e| e.as_bool()) == Some(true);
                            out[at].result = Some(result_digest(block.get("content"), is_error));
                        }
                    }
                    _ => {}
                }
            }
        }
        // OpenAI: tool_calls array with function name + arguments.
        if let Some(calls) = msg.get("tool_calls").and_then(|c| c.as_array()) {
            for call in calls {
                let func = call.get("function");
                let name = func
                    .and_then(|f| f.get("name"))
                    .and_then(|n| n.as_str())
                    .unwrap_or("");
                let args = func
                    .and_then(|f| f.get("arguments"))
                    .map(|a| a.to_string())
                    .unwrap_or_default();
                if let Some(id) = call.get("id").and_then(|i| i.as_str()) {
                    open.insert(id, out.len());
                }
                out.push(ToolCall {
                    signature: signature(name, &args),
                    result: None,
                });
            }
        }
        // OpenAI: the result is a message of its own.
        if msg.get("role").and_then(|r| r.as_str()) == Some("tool") {
            let id = msg.get("tool_call_id").and_then(|i| i.as_str());
            if let Some(at) = id.and_then(|id| open.remove(id)) {
                out[at].result = Some(result_digest(msg.get("content"), false));
            }
        }
    }
    out
}

fn tail<T>(slice: &[T], n: usize) -> &[T] {
    &slice[slice.len().saturating_sub(n)..]
}

/// Same tool+args with the same result appears at least `threshold` times
/// within the last `window` tool calls. A call the history holds no result for
/// counts with every result of that call: nothing shows it brought news.
pub fn detect_identical(calls: &[ToolCall], cfg: &Window) -> Option<String> {
    let window = tail(calls, cfg.window);
    let mut unanswered: HashMap<u64, usize> = HashMap::new();
    let mut answered: HashMap<(u64, u64), usize> = HashMap::new();
    for c in window {
        match c.result {
            None => *unanswered.entry(c.signature).or_insert(0) += 1,
            Some(r) => *answered.entry((c.signature, r)).or_insert(0) += 1,
        }
    }
    let with_result = answered
        .iter()
        .map(|((sig, _), n)| n + unanswered.get(sig).copied().unwrap_or(0))
        .max()
        .unwrap_or(0);
    let max = with_result.max(unanswered.values().copied().max().unwrap_or(0));
    if max >= cfg.threshold && cfg.threshold > 0 {
        Some(format!(
            "identical tool call repeated {max}x within the last {} calls, with no new result",
            cfg.window
        ))
    } else {
        None
    }
}

/// The last `limit` calls or more were each made earlier in the history,
/// whatever they returned: the agent goes round a cycle, of any length. One
/// call it had not made before ends the count.
pub fn detect_no_new_call(calls: &[ToolCall], limit: usize) -> Option<String> {
    let mut seen: HashSet<u64> = HashSet::new();
    let mut in_a_row = 0usize;
    for c in calls {
        if seen.insert(c.signature) {
            in_a_row = 0;
        } else {
            in_a_row += 1;
        }
    }
    if limit > 0 && in_a_row >= limit {
        Some(format!(
            "no new tool call: each of the last {in_a_row} was already made in this conversation"
        ))
    } else {
        None
    }
}

/// An A→B→A→B alternation between two distinct calls that return nothing new,
/// at least `threshold` overlapping cycles within the last `window` calls.
pub fn detect_pingpong(calls: &[ToolCall], cfg: &Window) -> Option<String> {
    let window = tail(calls, cfg.window);
    let mut cycles = 0usize;
    for i in 0..window.len().saturating_sub(3) {
        if window[i].repeats(&window[i + 2])
            && window[i + 1].repeats(&window[i + 3])
            && window[i].signature != window[i + 1].signature
        {
            cycles += 1;
        }
    }
    if cycles >= cfg.threshold && cfg.threshold > 0 {
        Some(format!(
            "ping-pong tool alternation detected ({cycles} cycles) within the last {} calls",
            cfg.window
        ))
    } else {
        None
    }
}

/// Input size grew by at least `factor` for `consecutive` steps in a row, each
/// from a context of at least `min_tokens` — the signature of a context that is
/// ballooning toward a runaway.
pub fn detect_context_growth(input_sizes: &[u64], cfg: &Growth) -> Option<String> {
    if cfg.consecutive == 0 || input_sizes.len() <= cfg.consecutive {
        return None;
    }
    let mut run = 0usize;
    for pair in input_sizes.windows(2) {
        if pair[0] > 0
            && pair[0] >= cfg.min_tokens
            && (pair[1] as f64) >= (pair[0] as f64) * cfg.factor
        {
            run += 1;
            if run >= cfg.consecutive {
                return Some(format!(
                    "context grew ≥{:.1}x for {} consecutive steps",
                    cfg.factor, cfg.consecutive
                ));
            }
        } else {
            run = 0;
        }
    }
    None
}

/// Run all enabled detectors; return the first hit's reason.
pub fn detect(calls: &[ToolCall], input_sizes: &[u64], cfg: &AnomalyConfig) -> Option<String> {
    if let Some(w) = &cfg.identical_tool_call {
        if let Some(r) = detect_identical(calls, w) {
            return Some(r);
        }
    }
    if let Some(limit) = cfg.no_new_call {
        if let Some(r) = detect_no_new_call(calls, limit) {
            return Some(r);
        }
    }
    if let Some(w) = &cfg.pingpong_pair {
        if let Some(r) = detect_pingpong(calls, w) {
            return Some(r);
        }
    }
    if let Some(g) = &cfg.context_growth {
        if let Some(r) = detect_context_growth(input_sizes, g) {
            return Some(r);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Calls whose history holds no result.
    fn unanswered(sigs: &[u64]) -> Vec<ToolCall> {
        sigs.iter()
            .map(|s| ToolCall {
                signature: *s,
                result: None,
            })
            .collect()
    }

    /// Calls as (signature, result) pairs.
    fn answered(calls: &[(u64, u64)]) -> Vec<ToolCall> {
        calls
            .iter()
            .map(|(s, r)| ToolCall {
                signature: *s,
                result: Some(*r),
            })
            .collect()
    }

    const IDENTICAL: Window = Window {
        window: 10,
        threshold: 3,
    };
    const NO_NEW: usize = 6;
    const PINGPONG: Window = Window {
        window: 8,
        threshold: 2,
    };

    #[test]
    fn extracts_anthropic_tool_use_signatures() {
        let req = json!({
            "messages": [
                {"role": "assistant", "content": [
                    {"type": "text", "text": "let me check"},
                    {"type": "tool_use", "name": "grep", "input": {"q": "foo"}}
                ]},
                {"role": "assistant", "content": [
                    {"type": "tool_use", "name": "grep", "input": {"q": "foo"}}
                ]}
            ]
        });
        let calls = tool_calls(&req);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], calls[1]); // same tool + same args
    }

    #[test]
    fn extracts_openai_tool_call_signatures() {
        let req = json!({
            "messages": [
                {"role": "assistant", "tool_calls": [
                    {"function": {"name": "search", "arguments": "{\"x\":1}"}}
                ]}
            ]
        });
        assert_eq!(tool_calls(&req).len(), 1);
    }

    #[test]
    fn identical_fires_at_threshold() {
        let sigs = unanswered(&[1, 1, 1]);
        let cfg = Window {
            window: 10,
            threshold: 3,
        };
        assert!(detect_identical(&sigs, &cfg).is_some());
        let cfg4 = Window {
            window: 10,
            threshold: 4,
        };
        assert!(detect_identical(&sigs, &cfg4).is_none());
    }

    #[test]
    fn identical_respects_window() {
        // Three 1s but they fall outside a window of 2.
        let sigs = unanswered(&[1, 1, 1, 2, 3]);
        let cfg = Window {
            window: 2,
            threshold: 2,
        };
        assert!(detect_identical(&sigs, &cfg).is_none());
    }

    #[test]
    fn pingpong_detects_alternation() {
        let sigs = unanswered(&[1, 2, 1, 2]);
        let cfg = Window {
            window: 8,
            threshold: 1,
        };
        assert!(detect_pingpong(&sigs, &cfg).is_some());
        // Not a ping-pong: same value repeated.
        assert!(detect_pingpong(&unanswered(&[1, 1, 1, 1]), &cfg).is_none());
    }

    #[test]
    fn context_growth_fires_on_consecutive_growth() {
        let sizes = vec![1_000, 1_600, 2_600, 4_300];
        let cfg = Growth {
            factor: 1.5,
            consecutive: 3,
            min_tokens: 0,
        };
        assert!(detect_context_growth(&sizes, &cfg).is_some());
    }

    #[test]
    fn context_growth_resets_on_a_flat_step() {
        let sizes = vec![1_000, 1_600, 1_600, 4_300];
        let cfg = Growth {
            factor: 1.5,
            consecutive: 3,
            min_tokens: 0,
        };
        assert!(detect_context_growth(&sizes, &cfg).is_none());
    }

    #[test]
    fn detect_combines_all_and_returns_first_hit() {
        let cfg = AnomalyConfig {
            identical_tool_call: Some(Window {
                window: 10,
                threshold: 3,
            }),
            ..Default::default()
        };
        assert!(detect(&unanswered(&[7, 7, 7]), &[], &cfg).is_some());
        assert!(detect(&unanswered(&[7, 8, 9]), &[], &cfg).is_none());
    }

    #[test]
    fn the_same_call_with_a_new_result_each_time_is_not_identical() {
        let calls = answered(&[(1, 10), (2, 20), (1, 11), (3, 30), (1, 12)]);
        assert_eq!(detect_identical(&calls, &IDENTICAL), None);
    }

    #[test]
    fn the_same_call_with_the_same_result_is_identical_among_other_calls() {
        let calls = answered(&[(1, 10), (2, 20), (1, 10), (3, 30), (1, 10)]);
        let why = detect_identical(&calls, &IDENTICAL).expect("three with no new result");
        assert!(why.contains("identical tool call repeated 3x"), "{why}");
        // One short of the threshold, with a fourth call that did bring news.
        let calls = answered(&[(1, 10), (1, 11), (1, 12), (1, 10)]);
        assert_eq!(detect_identical(&calls, &IDENTICAL), None);
    }

    #[test]
    fn a_call_with_no_result_counts_as_bringing_nothing_new() {
        let mut calls = answered(&[(1, 10), (1, 10)]);
        calls.extend(unanswered(&[1]));
        assert!(detect_identical(&calls, &IDENTICAL).is_some());
        // It stands beside one result, never beside two different ones at once.
        let mut calls = answered(&[(1, 10), (1, 11)]);
        calls.extend(unanswered(&[1]));
        assert_eq!(detect_identical(&calls, &IDENTICAL), None);
    }

    /// `n` calls going round `kinds` different ones, each with a new result.
    fn cycle(kinds: u64, n: u64) -> Vec<ToolCall> {
        answered(&(0..n).map(|i| (i % kinds, 100 + i)).collect::<Vec<_>>())
    }

    #[test]
    fn a_cycle_of_any_length_is_stopped_whatever_it_returned() {
        for kinds in 1..=20 {
            // One pass over the cycle is new; the limit counts from there.
            let last_allowed = cycle(kinds, kinds + 5);
            assert_eq!(detect_no_new_call(&last_allowed, NO_NEW), None, "{kinds}");
            let why = detect_no_new_call(&cycle(kinds, kinds + 6), NO_NEW);
            assert!(why.expect("the sixth").contains("last 6"), "{kinds}");
        }
        assert_eq!(detect_no_new_call(&cycle(1, 50), 0), None);
    }

    #[test]
    fn one_new_call_ends_the_count_of_old_ones() {
        // A change and a check, over and over: each change is a call never made.
        let work: Vec<_> = (0..40)
            .map(|i| if i % 2 == 0 { (1_000 + i, i) } else { (1, i) })
            .collect();
        assert_eq!(detect_no_new_call(&answered(&work), NO_NEW), None);
        // The agent was going round, then did something new.
        let mut calls = cycle(3, 8);
        calls.extend(answered(&[(99, 1), (0, 2), (1, 3)]));
        assert_eq!(detect_no_new_call(&calls, NO_NEW), None);
    }

    #[test]
    fn pingpong_is_an_alternation_that_returns_nothing_new() {
        let stuck = answered(&[(1, 10), (2, 20), (1, 10), (2, 20), (1, 10)]);
        assert!(detect_pingpong(&stuck, &PINGPONG).is_some());
        let waiting = answered(&[(1, 10), (2, 20), (1, 11), (2, 20), (1, 12)]);
        assert_eq!(detect_pingpong(&waiting, &PINGPONG), None);
        let other_side = answered(&[(2, 20), (1, 10), (2, 20), (1, 11), (2, 20)]);
        assert_eq!(detect_pingpong(&other_side, &PINGPONG), None);
    }

    #[test]
    fn context_growth_does_not_count_steps_below_the_floor() {
        let cfg = Growth {
            factor: 1.5,
            consecutive: 3,
            min_tokens: 8_000,
        };
        // The first steps of a healthy run (2026-12-15), stopped at its fourth call.
        assert_eq!(
            detect_context_growth(&[800, 1_204, 3_382, 5_300], &cfg),
            None
        );
        // Two steps above the floor and one below it are not three.
        assert_eq!(
            detect_context_growth(&[7_999, 12_000, 18_000, 27_000], &cfg),
            None
        );
        // The floor itself is in.
        assert!(detect_context_growth(&[8_000, 12_000, 18_000, 27_000], &cfg).is_some());
        // A context that keeps growing from a small start is stopped once it
        // has passed the floor.
        assert!(
            detect_context_growth(&[1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 64_000], &cfg)
                .is_some()
        );
    }

    #[test]
    fn detect_stops_a_call_that_is_polled_without_end() {
        let cfg = AnomalyConfig {
            identical_tool_call: Some(IDENTICAL),
            no_new_call: Some(NO_NEW),
            ..Default::default()
        };
        assert!(!cfg.is_empty());
        let polled = cycle(1, 7);
        assert!(detect(&polled, &[], &cfg).is_some());
        assert_eq!(detect(&polled[..6], &[], &cfg), None);
        assert!(!AnomalyConfig {
            no_new_call: Some(NO_NEW),
            ..Default::default()
        }
        .is_empty());
    }

    fn anthropic_turn(id: &str, result: serde_json::Value) -> [serde_json::Value; 2] {
        [
            json!({"role": "assistant", "content": [
                {"type": "tool_use", "id": id, "name": "kubectl", "input": {"args": ["get", "pods"]}}
            ]}),
            json!({"role": "user", "content": [result]}),
        ]
    }

    #[test]
    fn an_anthropic_result_is_read_into_its_call() {
        let result = |id: &str, text: &str| json!({"type": "tool_result", "tool_use_id": id, "content": text});
        let mut messages = Vec::new();
        messages.extend(anthropic_turn("a", result("a", "0/1 Pending")));
        messages.extend(anthropic_turn("b", result("b", "0/1 Pending")));
        messages.extend(anthropic_turn("c", result("c", "1/1 Running")));
        let calls = tool_calls(&json!({ "messages": messages }));
        assert_eq!(calls.len(), 3);
        assert!(calls.iter().all(|c| c.result.is_some()));
        assert_eq!(calls[0], calls[1]);
        assert_eq!(calls[0].signature, calls[2].signature);
        assert_ne!(calls[0].result, calls[2].result);
    }

    #[test]
    fn an_openai_result_is_read_into_its_call() {
        let call = |id: &str| {
            json!({"role": "assistant", "content": null, "tool_calls": [
                {"id": id, "type": "function", "function": {"name": "f", "arguments": "{}"}}
            ]})
        };
        let result =
            |id: &str, text: &str| json!({"role": "tool", "tool_call_id": id, "content": text});
        let calls = tool_calls(&json!({"messages": [
            call("a"), result("a", "one"), call("b"), result("b", "one"), call("c"), result("c", "two")
        ]}));
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0], calls[1]);
        assert!(calls[2].result.is_some());
        assert_ne!(calls[1].result, calls[2].result);
    }

    #[test]
    fn a_reused_id_belongs_to_the_latest_call_made_under_it() {
        let result =
            |text: &str| json!({"type": "tool_result", "tool_use_id": "call_0", "content": text});
        let mut messages = Vec::new();
        messages.extend(anthropic_turn("call_0", result("one")));
        messages.extend(anthropic_turn("call_0", result("two")));
        let calls = tool_calls(&json!({ "messages": messages }));
        assert!(calls[0].result.is_some());
        assert!(calls[1].result.is_some());
        assert_ne!(calls[0].result, calls[1].result);
        // Two calls under one id before any result: the latest one has it.
        let [first, _] = anthropic_turn("call_0", result("one"));
        let [second, answer] = anthropic_turn("call_0", result("one"));
        let calls = tool_calls(&json!({"messages": [first, second, answer]}));
        assert_eq!(calls[0].result, None);
        assert!(calls[1].result.is_some());
    }

    #[test]
    fn a_result_is_its_text_and_its_error_flag_not_its_wrapping() {
        let plain = json!("up");
        let block = json!([{"type": "text", "text": "up"}]);
        let cached =
            json!([{"type": "text", "text": "up", "cache_control": {"type": "ephemeral"}}]);
        assert_eq!(
            result_digest(Some(&plain), false),
            result_digest(Some(&block), false)
        );
        assert_eq!(
            result_digest(Some(&block), false),
            result_digest(Some(&cached), false)
        );
        assert_ne!(
            result_digest(Some(&plain), false),
            result_digest(Some(&plain), true)
        );
        let image = json!([{"type": "image", "source": {"data": "AAA"}}]);
        let image_cached = json!([{"type": "image", "source": {"data": "AAA"},
            "cache_control": {"type": "ephemeral"}}]);
        let other_image = json!([{"type": "image", "source": {"data": "BBB"}}]);
        assert_eq!(
            result_digest(Some(&image), false),
            result_digest(Some(&image_cached), false)
        );
        assert_ne!(
            result_digest(Some(&image), false),
            result_digest(Some(&other_image), false)
        );
        // A block that is not text is all of its fields, a `text` among them.
        let titled = |data: &str| json!([{"type": "document", "text": "t", "data": data}]);
        assert_ne!(
            result_digest(Some(&titled("AAA")), false),
            result_digest(Some(&titled("BBB")), false)
        );
    }

    #[test]
    fn a_hostile_history_is_read_without_a_panic_and_invents_no_result() {
        let odd = [
            json!(null),
            json!(7),
            json!("x"),
            json!([]),
            json!({}),
            json!([null, 1, {"text": 3}]),
        ];
        for a in &odd {
            for b in &odd {
                let req = json!({"messages": [
                    a,
                    {"role": "assistant", "content": [
                        {"type": "tool_use", "id": a, "name": b, "input": a},
                        {"type": "tool_result", "tool_use_id": b, "content": a, "is_error": b}
                    ], "tool_calls": b},
                    {"role": "tool", "tool_call_id": a, "content": b},
                    {"role": "user", "content": [
                        {"type": "tool_result", "tool_use_id": "nobody", "content": "x"}
                    ]}
                ]});
                let calls = tool_calls(&req);
                assert!(!calls.is_empty());
                // Only a string id can tie a result to a call. Here the tie is
                // made by the `role: tool` message, which names the same id.
                let tied = a == &json!("x");
                assert_eq!(calls[0].result.is_some(), tied, "{a} {b}");
            }
        }
    }
}
