//! The upstream LLM provider abstraction and its real HTTP implementation.
//!
//! A provider forwards a request and returns a **streaming** body plus a slot
//! that is filled with the token [`Usage`] once the stream ends or breaks.
//! Streaming is essential: the gateway passes bytes through to the caller as
//! they arrive (SSE passthrough) and only settles the real cost at end-of-stream
//! (Phase 0 spike #1). Usage is parsed out of the same bytes as they flow by.

use async_trait::async_trait;
use axum::http::HeaderMap;
use bytes::Bytes;
use futures::stream::{BoxStream, StreamExt};
use std::sync::{Arc, Mutex};
use tokenfuse_core::Usage;

/// Usage parsed from a (possibly truncated) response body, paired with
/// whether [`UsageParser::feed`] dropped bytes before they could be parsed.
///
/// `truncated = true` means `usage` may be missing fields that would have
/// arrived after the cut: Anthropic's cumulative `output_tokens` lands in the
/// FINAL `message_delta`, so a response over [`UsageParser::CAP`] can carry a
/// real-looking but silently short `usage`, or none at all, when the whole
/// usage block landed past the cut. Callers must not price `usage` when
/// `truncated` is set; see `crate::settle::settle_amount`.
///
/// `complete = true` means the provider's last word on usage arrived, so the
/// output count is the figure it bills. False is the default, and the state of
/// a body that stopped short: `usage` then holds what the provider said so far,
/// an input count that looks like a whole answer beside an output count that is
/// an opening figure or a running total. See [`UsageParser::finish`] for what
/// counts as the last word, and `crate::settle::settle_amount` for what a call
/// is charged without it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedUsage {
    pub usage: Usage,
    pub truncated: bool,
    pub complete: bool,
    /// The model names the provider said answered (invariant 156): an
    /// OpenAI body's or chunk's `model`, an Anthropic message's `model` or
    /// `message_start`'s `message.model`. Distinct, in the order first seen,
    /// at most [`MAX_ANSWERED_MODELS`], each cut to [`MAX_MODEL_NAME_BYTES`].
    pub answered_models: Vec<String>,
    /// The speed and geography the provider says it billed (invariant 171).
    pub stated: crate::pricemode::StatedMode,
}

/// The most distinct answering model names one body is read for.
pub const MAX_ANSWERED_MODELS: usize = 4;
/// The longest answering model name kept, in bytes (cut at a character).
pub const MAX_MODEL_NAME_BYTES: usize = 256;

/// Note the model name an event carries, bounded and deduplicated.
fn note_answered_model(names: &mut Vec<String>, v: &serde_json::Value) {
    let name = v.get("model").and_then(|m| m.as_str()).or_else(|| {
        v.get("message")
            .and_then(|m| m.get("model"))
            .and_then(|m| m.as_str())
    });
    let Some(name) = name.filter(|n| !n.is_empty()) else {
        return;
    };
    let mut cut = name.len().min(MAX_MODEL_NAME_BYTES);
    while !name.is_char_boundary(cut) {
        cut -= 1;
    }
    let name = &name[..cut];
    if names.len() < MAX_ANSWERED_MODELS && !names.iter().any(|n| n == name) {
        names.push(name.to_string());
    }
}

/// Shared slot filled with what the parser read once a provider stream ends or
/// breaks, which [`ParsedUsage::complete`] says is the last word or not.
pub type UsageSlot = Arc<Mutex<Option<ParsedUsage>>>;

/// A streaming response from the upstream.
pub struct ProviderResponse {
    pub status: u16,
    pub content_type: Option<String>,
    /// Body chunks to pass through to the caller.
    pub body: BoxStream<'static, Result<Bytes, ProviderError>>,
    /// Filled with the parsed usage once `body` ends or breaks.
    pub usage: UsageSlot,
}

/// An upstream answer plus the response headers a relaying door passes on
/// (`x-amzn-errortype`, `x-amzn-requestid`: docs/29, section 5). A separate
/// type so every other `ProviderResponse` construction stays as it was.
pub struct Relayed {
    pub response: ProviderResponse,
    /// Header name and value, lower-case names, only those a door relays.
    pub relay_headers: Vec<(String, String)>,
}

#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// The request never left this process: it could not be built, or the
    /// connection to the provider was never established (redirects are not
    /// followed, so there is one hop).
    #[error("upstream request was not sent: {0}")]
    NotSent(String),
    /// The connection existed; the provider may have received and executed
    /// the request.
    #[error("upstream request failed: {0}")]
    Upstream(String),
}

/// An upstream that can forward a request. Implemented by the real HTTP client
/// and by test stubs.
#[async_trait]
pub trait Provider: Send + Sync {
    async fn send(
        &self,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<ProviderResponse, ProviderError>;

    /// Send to `path` under the upstream's origin (the Converse door builds its path
    /// per call from the canonical model id, docs/29). The default ignores the path
    /// and sends as [`Provider::send`] does, so a provider that knows one endpoint
    /// needs no change.
    async fn send_at(
        &self,
        path: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Relayed, ProviderError> {
        let _ = path;
        let response = self.send(headers, body).await?;
        Ok(Relayed {
            response,
            relay_headers: Vec::new(),
        })
    }

    /// Whether this provider holds the provider key itself (invariant 122). A provider
    /// that forwards the caller's own credential answers `false`, the default.
    fn brokers_key(&self) -> bool {
        false
    }

    /// Whether this provider sends the caller's own provider credential upstream as it arrived
    /// (invariant 122). Only an unbrokered HTTP upstream does; the built-in stub never does.
    fn forwards_caller_credential(&self) -> bool {
        false
    }

    /// Whether this provider signs each call under a role session of the agent that made it
    /// (invariant 167). Only an `HttpProvider` given a [`crate::awsauth::RolePerAgent`] does.
    fn signs_per_agent(&self) -> bool {
        false
    }

    /// Whether this provider signs each call under a session of the run that made it.
    fn signs_per_run(&self) -> bool {
        false
    }

    /// [`Provider::send_at`] on behalf of `agent_id`. The default ignores the agent; a
    /// provider that [`signs_per_agent`](Provider::signs_per_agent) signs under its role session.
    async fn send_at_as(
        &self,
        path: &str,
        agent_id: &str,
        run_id: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Relayed, ProviderError> {
        let _ = (agent_id, run_id);
        self.send_at(path, headers, body).await
    }
}

// ---------------------------------------------------------------------------
// Usage parsing (provider-format-aware, but unified)
// ---------------------------------------------------------------------------

/// One SSE body, split into events by the WHATWG event-stream grammar (invariant 55): the
/// `data` payload of every dispatched event, in order, and whether any `data` field appeared
/// at all, which is what "this body is SSE" has always meant here (a body with `data:` lines
/// that dispatch nothing is still not a JSON document).
///
/// Two departures from the browser algorithm, both on purpose, both in the direction of not
/// losing an event: a final event the body ends without a blank line for IS dispatched (at
/// end of body nothing can follow it; a provider that omits the last blank line is a shape the
/// old line parser accepted; and on the Anthropic wire that last event is the `message_delta`
/// carrying the cumulative `output_tokens`, the figure F06 lost); and an event whose data is
/// empty after the trailing LF is removed is not dispatched (the browser dispatches an empty
/// message; here it could only fail to parse, and `saw_data_field` already records that the
/// line was there).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SseEvents {
    pub(crate) events: Vec<String>,
    /// The `event` field of each of `events`, empty where it had none.
    pub(crate) names: Vec<String>,
    pub(crate) saw_data_field: bool,
    /// Some line begins with no field name, so it is not one of an event stream.
    pub(crate) stray: bool,
}

pub(crate) fn split_sse_events(text: &str) -> SseEvents {
    let mut out = SseEvents::default();
    // The data buffer. Every appended value is followed by one LF; `dispatch` removes the
    // last one, which is why a buffer holding exactly "\n" dispatches nothing.
    let mut data = String::new();
    let mut event = String::new();
    let mut rest = text;
    loop {
        // One line: up to the first CR or LF, with CRLF read as one terminator. Text after
        // the last terminator is a line only when it is non-empty: the grammar sees no line
        // there, and treating it as a blank line would dispatch on a phantom.
        let (line, next) = match rest.find(['\r', '\n']) {
            Some(i) => {
                let bytes = rest.as_bytes();
                let after = if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                    &rest[i + 2..]
                } else {
                    &rest[i + 1..]
                };
                (&rest[..i], Some(after))
            }
            None => (rest, None),
        };
        if next.is_none() && line.is_empty() {
            break;
        }
        if line.is_empty() {
            dispatch(&mut data, &mut event, &mut out);
        } else if line.starts_with(':') {
            // A comment. With `split_once` below this arm is defence in depth (a line
            // starting with a colon has an empty field name, which nothing reads); it is
            // kept because the grammar names it.
        } else {
            let (field, value) = match line.split_once(':') {
                Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
                None => (line, ""),
            };
            // Leading whitespace before the field name is stripped before the comparison,
            // exactly as the line parser's `trim_start` always did (no provider is known to
            // indent a field, and a test pins the tolerance). A whitespace-only line is then
            // a field line with an empty name, not a blank line, so it dispatches nothing and
            // never splits an event.
            match field.trim_start() {
                "data" => {
                    out.saw_data_field = true;
                    data.push_str(value);
                    data.push('\n');
                }
                "event" => event = value.to_string(),
                // `id`, `retry` and any other field: no effect on an event.
                name => {
                    let is_name = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
                    out.stray |= !name.bytes().all(is_name);
                }
            }
        }
        match next {
            Some(n) => rest = n,
            None => break,
        }
    }
    // The first departure: an unterminated final event is dispatched, not discarded.
    dispatch(&mut data, &mut event, &mut out);
    out
}

/// Dispatch: remove the trailing LF the last `data` line appended; an empty buffer, before or
/// after that, dispatches nothing. The buffer is empty afterwards either way.
fn dispatch(data: &mut String, event: &mut String, out: &mut SseEvents) {
    let name = std::mem::take(event);
    if data.is_empty() {
        return;
    }
    data.pop();
    if data.is_empty() {
        return;
    }
    out.events.push(std::mem::take(data));
    out.names.push(name);
}

/// Extracts token usage from a response body, whether SSE (streaming) or a
/// single JSON object (non-streaming). It recognizes both Anthropic
/// (`message_start` / `message_delta`) and OpenAI (`usage` with
/// `prompt_tokens`) shapes.
///
/// Buffered: the body is kept up to [`CAP`](Self::CAP) and parsed once at [`finish`](Self::finish)
/// (invariant 38), as SSE events by the event-stream grammar when any `data` field appears,
/// else as one JSON document (invariant 55). An incremental SSE parser is out of scope and is
/// tracked nowhere yet.
#[derive(Default)]
pub struct UsageParser {
    buf: Vec<u8>,
    /// Set by [`feed`](Self::feed) the moment a byte is dropped because the
    /// buffered body exceeded [`CAP`](Self::CAP). Sticky for the parser's
    /// lifetime: once one byte has been dropped, everything parsed from `buf`
    /// is potentially incomplete, so later calls cannot un-set it.
    truncated: bool,
}

impl UsageParser {
    /// Upper bound on buffered bytes; beyond this we stop accumulating and
    /// mark the result [`ParsedUsage::truncated`], so the settle path falls
    /// back to the pre-flight estimate instead of trusting usage parsed from
    /// an incomplete body (see `crate::settle::settle_amount`).
    ///
    /// `pub(crate)` rather than private: `crate::settle` names this exact
    /// number in the warning it logs when a settlement falls back because of
    /// truncation, so an operator reading the log sees the real cap rather
    /// than a second constant that could drift from this one.
    pub(crate) const CAP: usize = 8 * 1024 * 1024;

    pub fn new() -> Self {
        UsageParser::default()
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if self.buf.len() >= Self::CAP {
            if !chunk.is_empty() {
                self.truncated = true;
            }
            return;
        }
        let take = (Self::CAP - self.buf.len()).min(chunk.len());
        if take < chunk.len() {
            self.truncated = true;
        }
        self.buf.extend_from_slice(&chunk[..take]);
    }

    /// What the body held when this was called, which is the end of the body or the moment it
    /// broke (`HttpProvider::send` calls it on both).
    ///
    /// [`ParsedUsage::complete`] says whether that was the provider's last word on usage:
    /// - a whole JSON document, because there is no later event to wait for;
    /// - an output figure on an event that does not say the message is still open
    ///   ([`UsageReport::Final`]), which holds when the body breaks right after it;
    /// - any output figure at all once the stream closed cleanly (`[DONE]`, `message_stop`),
    ///   because a clean close says nothing follows.
    ///
    /// Anything else is a body that stopped short. Anthropic's `message_start` is never the
    /// last word, whatever its `output_tokens` says: a real one says 1.
    pub fn finish(&self) -> ParsedUsage {
        let text = String::from_utf8_lossy(&self.buf);
        let mut usage = Usage::default();
        let mut netting = OpenAiNetting::default();
        let mut tool_calls = ToolCallCounter::default();
        let mut reasoning = ReasoningText::default();
        let mut report = UsageReport::None;
        let mut closed = false;
        let mut whole_document = false;
        let mut answered_models = Vec::new();
        let mut stated = crate::pricemode::StatedMode::default();

        let sse = split_sse_events(&text);
        if sse.saw_data_field {
            // Each dispatched event is one JSON document, handed once to `merge_usage` and
            // once to the tool-call counter (invariant 55). `[DONE]` is OpenAI's end
            // sentinel; an event that does not parse is skipped and its siblings are not.
            for event in &sse.events {
                if event.trim() == "[DONE]" {
                    closed = true;
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(event) {
                    report = report.max(merge_usage(&mut usage, &mut netting, &v));
                    closed |= v.get("type").and_then(|t| t.as_str()) == Some("message_stop");
                    tool_calls.observe_streaming(&v);
                    reasoning.observe(&v);
                    note_answered_model(&mut answered_models, &v);
                    stated.note(&v);
                }
            }
        } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(text.trim()) {
            // Non-streaming response: the whole body is one JSON object.
            merge_usage(&mut usage, &mut netting, &v);
            tool_calls.observe_non_streaming(&v);
            reasoning.observe(&v);
            note_answered_model(&mut answered_models, &v);
            stated.note(&v);
            whole_document = true;
        }

        usage.tool_calls = tool_calls.finish();
        // Invariant 158: a usage that names no reasoning count, beside an answer that carries
        // reasoning text, gets the billed output's reasoning share as an estimate. A reported
        // count, `Some(0)` included, is never replaced. The output count is not touched: it
        // already holds every reasoning token the provider bills (invariant 80).
        if usage.reasoning_tokens.is_none() {
            let (reasoning_chars, answer_chars) = reasoning.split();
            if let Some(est) =
                estimated_reasoning(usage.output_tokens, reasoning_chars, answer_chars)
            {
                usage.reasoning_tokens = Some(est);
                usage.reasoning_estimated = true;
            }
        }
        ParsedUsage {
            usage,
            truncated: self.truncated,
            complete: whole_document
                || report == UsageReport::Final
                || (closed && report == UsageReport::Running),
            answered_models,
            stated,
        }
    }
}

/// Reads a Bedrock Converse answer as it is relayed (docs/29): for a stream, whole
/// verified frames and the usage `metadata` carries; for a buffered answer, the
/// body's `usage`.
///
/// Usage of a stream is the largest value per field over every `metadata` event
/// (a late, smaller one never lowers what was seen). The number of calls is the
/// number of distinct content-block indexes that opened one.
pub struct ConverseTap {
    frames: bool,
    decoder: crate::eventstream::FrameDecoder,
    buf: Vec<u8>,
    truncated: bool,
    usage: Usage,
    seen_usage: bool,
    calls: std::collections::BTreeSet<u64>,
}

impl ConverseTap {
    /// `frames` is true for an `application/vnd.amazon.eventstream` body.
    pub fn new(frames: bool) -> Self {
        ConverseTap {
            frames,
            decoder: crate::eventstream::FrameDecoder::new(),
            buf: Vec::new(),
            truncated: false,
            usage: Usage::default(),
            seen_usage: false,
            calls: std::collections::BTreeSet::new(),
        }
    }

    /// Take one chunk of the body. Returns the pieces to forward now (whole,
    /// verified frames, in a stream) and the error that ended the stream, if one
    /// did: nothing from the bad frame on is returned.
    pub fn feed(&mut self, chunk: &[u8]) -> (Vec<Bytes>, Option<crate::eventstream::DecodeError>) {
        if !self.frames {
            let room = UsageParser::CAP.saturating_sub(self.buf.len());
            let take = room.min(chunk.len());
            if take < chunk.len() {
                self.truncated = true;
            }
            self.buf.extend_from_slice(&chunk[..take]);
            return (vec![Bytes::copy_from_slice(chunk)], None);
        }
        let decoded = self.decoder.push(chunk);
        let mut out = Vec::with_capacity(decoded.frames.len());
        for frame in decoded.frames {
            if frame.event_type.is_some() {
                self.read_event(&frame);
            }
            out.push(Bytes::from(frame.raw));
        }
        (out, decoded.error)
    }

    fn read_event(&mut self, frame: &crate::eventstream::Frame) {
        let Some(kind) = frame.event_type.as_deref() else {
            return;
        };
        let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&frame.payload) else {
            return;
        };
        if let Some(ix) = crate::converse::tool_call_index(kind, &payload) {
            self.calls.insert(ix);
        }
        if let Some(u) = crate::converse::event_usage(kind, &payload) {
            self.seen_usage = true;
            let m = &mut self.usage;
            m.input_tokens = m.input_tokens.max(u.input_tokens);
            m.output_tokens = m.output_tokens.max(u.output_tokens);
            m.cache_read_tokens = m.cache_read_tokens.max(u.cache_read_tokens);
            m.cache_write_tokens = m.cache_write_tokens.max(u.cache_write_tokens);
            m.cache_write_1h_tokens = m.cache_write_1h_tokens.max(u.cache_write_1h_tokens);
            if u.reasoning_tokens.is_some() {
                m.reasoning_tokens = m.reasoning_tokens.max(u.reasoning_tokens);
            }
        }
    }

    /// What the body held when this was called.
    pub fn finish(&self) -> ParsedUsage {
        if self.frames {
            let mut usage = self.usage;
            usage.tool_calls = Some(self.calls.len() as u32);
            return ParsedUsage {
                usage,
                truncated: false,
                complete: self.seen_usage,
                answered_models: Vec::new(),
                stated: Default::default(),
            };
        }
        let parsed = serde_json::from_slice::<serde_json::Value>(&self.buf)
            .ok()
            .and_then(|v| crate::converse::answer_usage(&v));
        ParsedUsage {
            complete: parsed.is_some() && !self.truncated,
            usage: parsed.unwrap_or_default(),
            truncated: self.truncated,
            answered_models: Vec::new(),
            stated: Default::default(),
        }
    }
}

/// What one event said about the output count, ordered so that the strongest report of a body
/// is the `max` of its events'.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum UsageReport {
    /// No output figure: no usage at all, the opening counters of `message_start`, or a usage
    /// object naming only the prompt side.
    None,
    /// An output figure on an event that says the message is still open: a total so far.
    Running,
    /// An output figure on an event that does not.
    Final,
}

impl UsageReport {
    fn of(has_output_figure: bool, still_open: bool) -> Self {
        match (has_output_figure, still_open) {
            (false, _) => UsageReport::None,
            (true, true) => UsageReport::Running,
            (true, false) => UsageReport::Final,
        }
    }
}

/// Whether an event says the message has not ended: a `message_delta` whose `stop_reason` is an
/// explicit null, or a chunk with a choice whose `finish_reason` is. A key that is absent says
/// nothing either way and is not read as open: only the event's own word moves this.
fn says_still_open(v: &serde_json::Value) -> bool {
    let delta_is_open = v
        .get("delta")
        .and_then(|d| d.get("stop_reason"))
        .is_some_and(|r| r.is_null());
    let a_choice_is_open = v
        .get("choices")
        .and_then(|c| c.as_array())
        .is_some_and(|choices| {
            choices
                .iter()
                .any(|c| c.get("finish_reason").is_some_and(|r| r.is_null()))
        });
    delta_is_open || a_choice_is_open
}

/// Accumulates the model-emitted tool-call count across a response body (I1,
/// docs/21-tool-runs.md), for both Anthropic and OpenAI shapes, streaming or
/// not - the same "inspect the JSON shape, not the endpoint" approach
/// [`merge_usage`] already uses, since this gateway is provider-agnostic.
///
/// `finish()` returns `None` only when nothing in the body ever parsed as
/// JSON at all; any response we could actually look into resolves to at
/// least `Some(0)` - "no tool calls" is a real observation, never a guess.
#[derive(Default)]
struct ToolCallCounter {
    /// At least one JSON value from the body was successfully parsed.
    seen: bool,
    /// Anthropic: `content_block_start` events announcing a `tool_use` block
    /// (streaming), or `content[]` blocks of type `tool_use` (non-streaming) -
    /// counted the same way, since each occurrence is one tool call either way.
    anthropic: u32,
    /// OpenAI non-streaming: `choices[].message.tool_calls` length, summed
    /// across choices (a request can ask for more than one).
    openai_nonstream: u32,
    /// OpenAI streaming: distinct `(choice_index, tool_call_index)` pairs
    /// seen across `choices[].delta.tool_calls[]`. Deltas repeat per
    /// tool_call index as a call's arguments stream in, so only the count of
    /// *unique* indexes is the number of tool calls - counting deltas
    /// directly would overcount. The pairing with `choice_index` matters
    /// because `n > 1` (multiple choices) is legal on this endpoint: each
    /// choice's own `tool_calls[].index` restarts from 0 independently, so
    /// two different choices both streaming a tool call at index 0 are two
    /// distinct tool calls, not one - a bare `HashSet<u64>` keyed on the
    /// tool_call index alone would collapse them into one and undercount.
    /// The choice's own `"index"` defaults to 0 when the key is absent
    /// (which is every request that didn't ask for `n > 1`), so the common
    /// single-choice case is unaffected.
    openai_stream_idx: std::collections::HashSet<(u64, u64)>,
}

impl ToolCallCounter {
    /// Anthropic's `content_block_start` events don't have a fixed shape
    /// contract, we look for the two keys we need and ignore everything else.
    fn observe_streaming(&mut self, v: &serde_json::Value) {
        self.seen = true;
        if v.get("type").and_then(|t| t.as_str()) == Some("content_block_start") {
            let is_tool_use = v
                .get("content_block")
                .and_then(|b| b.get("type"))
                .and_then(|t| t.as_str())
                == Some("tool_use");
            if is_tool_use {
                self.anthropic += 1;
            }
        }
        if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
            for choice in choices {
                // Absent (no `n>1` requested) defaults to 0, the same
                // implicit single-choice index every OpenAI response without
                // `n` carries.
                let choice_idx = choice.get("index").and_then(|i| i.as_u64()).unwrap_or(0);
                let Some(deltas) = choice
                    .get("delta")
                    .and_then(|d| d.get("tool_calls"))
                    .and_then(|t| t.as_array())
                else {
                    continue;
                };
                for tc in deltas {
                    if let Some(idx) = tc.get("index").and_then(|i| i.as_u64()) {
                        self.openai_stream_idx.insert((choice_idx, idx));
                    }
                }
            }
        }
    }

    fn observe_non_streaming(&mut self, v: &serde_json::Value) {
        self.seen = true;
        if let Some(content) = v.get("content").and_then(|c| c.as_array()) {
            self.anthropic += content
                .iter()
                .filter(|b| b.get("type").and_then(|t| t.as_str()) == Some("tool_use"))
                .count() as u32;
        }
        if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
            for choice in choices {
                if let Some(tc) = choice
                    .get("message")
                    .and_then(|m| m.get("tool_calls"))
                    .and_then(|t| t.as_array())
                {
                    self.openai_nonstream += tc.len() as u32;
                }
            }
        }
    }

    fn finish(self) -> Option<u32> {
        if !self.seen {
            return None;
        }
        Some(self.anthropic + self.openai_nonstream + self.openai_stream_idx.len() as u32)
    }
}

/// The opening and closing tags gpt-oss's reasoning arrives inside on Amazon Bedrock's
/// OpenAI-compatible endpoint: `"content":"<reasoning>...</reasoning>ready"` (measured
/// 2026-12-10, R0 of the Bedrock runs, `openai.gpt-oss-20b-1:0` and `-120b-1:0`).
/// `<think>` is the same convention as other reasoning models write it (DeepSeek's and Qwen's
/// open-weight releases), read beside it so a model behind the same door is not left blank.
const REASONING_TAGS: &[(&str, &str)] = &[("<reasoning>", "</reasoning>"), ("<think>", "</think>")];

/// The text of an OpenAI-shaped answer, read for the reasoning it carries (invariant 158).
///
/// Amazon Bedrock's OpenAI-compatible endpoint names no reasoning count for gpt-oss. It
/// returns the model's reasoning as text in the answer, inside `<reasoning>` tags, and bills
/// it inside `completion_tokens`: 97 output tokens for a one-word answer, measured 2026-12-10.
/// Other OpenAI-compatible servers put it in a field of its own beside `content`
/// (`reasoning_content`, or a string `reasoning`). This reads both, buffered
/// (`choices[].message`) and streamed (`choices[].delta`, the pieces joined per choice in
/// arrival order, so a tag split across two deltas is read whole), and counts characters:
/// reasoning on one side, everything else the model wrote (the visible answer, tool-call names
/// and arguments) on the other. The body is already bounded by [`UsageParser::CAP`].
#[derive(Default)]
struct ReasoningText {
    /// `content` of each choice, joined in arrival order, keyed by the choice's `index`.
    content: std::collections::BTreeMap<u64, String>,
    /// Characters of a separate reasoning field (`reasoning_content`, string `reasoning`).
    side_reasoning: u64,
    /// Characters of tool-call names and arguments: output that is not reasoning.
    tool_chars: u64,
}

/// A non-empty string field of a message, or `None`.
fn text_field<'a>(m: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    m.get(key)
        .and_then(|r| r.as_str())
        .filter(|r| !r.is_empty())
}

/// Characters, not bytes: the split is by share of text, and a byte count would weigh a
/// non-ASCII answer differently from the same answer in ASCII.
fn char_count(s: &str) -> u64 {
    s.chars().count() as u64
}

impl ReasoningText {
    fn observe(&mut self, v: &serde_json::Value) {
        let Some(choices) = v.get("choices").and_then(|c| c.as_array()) else {
            return;
        };
        for choice in choices {
            let idx = choice.get("index").and_then(|i| i.as_u64()).unwrap_or(0);
            for key in ["message", "delta"] {
                let Some(m) = choice.get(key) else {
                    continue;
                };
                if let Some(c) = m.get("content").and_then(|c| c.as_str()) {
                    self.content.entry(idx).or_default().push_str(c);
                }
                // One separate field per message, never the sum: some servers copy the
                // reasoning into `reasoning` beside `reasoning_content`.
                let side =
                    text_field(m, "reasoning_content").or_else(|| text_field(m, "reasoning"));
                if let Some(r) = side {
                    self.side_reasoning = self.side_reasoning.saturating_add(char_count(r));
                }
                if let Some(calls) = m.get("tool_calls").and_then(|t| t.as_array()) {
                    for call in calls {
                        let Some(f) = call.get("function") else {
                            continue;
                        };
                        for part in ["name", "arguments"] {
                            if let Some(x) = f.get(part).and_then(|x| x.as_str()) {
                                self.tool_chars = self.tool_chars.saturating_add(char_count(x));
                            }
                        }
                    }
                }
            }
        }
    }

    /// `(reasoning characters, answer characters)` over everything observed.
    fn split(&self) -> (u64, u64) {
        let mut reasoning = self.side_reasoning;
        let mut answer = self.tool_chars;
        for text in self.content.values() {
            let (r, a) = split_reasoning_tags(text);
            reasoning = reasoning.saturating_add(r);
            answer = answer.saturating_add(a);
        }
        (reasoning, answer)
    }
}

/// Characters inside reasoning tags ([`REASONING_TAGS`]: `<reasoning>` or `<think>`) and
/// outside them. Whichever tag opens first is the one whose close ends the span. A tag opened
/// and never closed holds the rest of the text, which is what a stream cut inside the
/// reasoning looks like.
fn split_reasoning_tags(text: &str) -> (u64, u64) {
    let (mut reasoning, mut answer) = (0u64, 0u64);
    let mut rest = text;
    loop {
        let next = REASONING_TAGS
            .iter()
            .filter_map(|&(open, close)| rest.find(open).map(|i| (i, open, close)))
            .min_by_key(|&(i, _, _)| i);
        let Some((at, open, close_tag)) = next else {
            answer = answer.saturating_add(char_count(rest));
            break;
        };
        answer = answer.saturating_add(char_count(&rest[..at]));
        let inside = &rest[at + open.len()..];
        match inside.find(close_tag) {
            Some(close) => {
                reasoning = reasoning.saturating_add(char_count(&inside[..close]));
                rest = &inside[close + close_tag.len()..];
            }
            None => {
                reasoning = reasoning.saturating_add(char_count(inside));
                break;
            }
        }
    }
    (reasoning, answer)
}

/// The billed output's reasoning share (invariant 158): `output` split by the share of
/// characters that were reasoning, rounded half up, never above `output`. `None` when no
/// reasoning text was seen or no output was billed, so a call with no reasoning keeps no count
/// rather than a made-up zero. Checked against the one exact measurement there is: with
/// `logprobs` on, Bedrock returns every output token of gpt-oss, and every one but the answer's
/// own text was 51 of 52 (20b, answer `yes`) and 39 of 41 (120b, answer `Yes.`), measured
/// 2026-12-10; this gives 51 and 39 for the same two answers.
pub(crate) fn estimated_reasoning(
    output: u64,
    reasoning_chars: u64,
    answer_chars: u64,
) -> Option<u64> {
    if reasoning_chars == 0 || output == 0 {
        return None;
    }
    let total = reasoning_chars as u128 + answer_chars as u128;
    let est = (output as u128 * reasoning_chars as u128 + total / 2) / total;
    Some(est.min(output as u128) as u64)
}

/// The OpenAI figures seen so far in ONE parse, kept apart until each object is applied so
/// that `Usage.input_tokens` is always `gross_prompt.saturating_sub(cached)` (invariant 45;
/// F05 of the 2026-09-18 money-path review) and `Usage.output_tokens` is always
/// `completion.max(total.saturating_sub(gross_prompt))` (invariant 80), whichever order the
/// figures arrive in. All four follow `set_if_positive`'s rule: the last non-zero value wins,
/// because streamed events arrive oldest first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct OpenAiNetting {
    /// The provider's `prompt_tokens`, which INCLUDES the cached subset.
    gross_prompt: u64,
    /// `prompt_tokens_details.cached_tokens`.
    cached: u64,
    /// `prompt_tokens_details.cache_write_tokens` (GPT-5.6 and later, billed at
    /// 1.25x input), also INSIDE `prompt_tokens` (invariant 99).
    cache_write: u64,
    /// `completion_tokens`. OpenAI's INCLUDES its reasoning tokens; Google's (Vertex AI's
    /// OpenAI-compatible endpoint) does not.
    completion: u64,
    /// `total_tokens`. Read only for the gap above `gross_prompt` (invariant 80).
    total: u64,
}

/// OpenAI's usage object, by its own fields: any one of these makes it OpenAI's shape,
/// including `prompt_tokens_details` on its own, which until 2026-09-18 was read as
/// Anthropic's and ignored (F05). `total_tokens` marks the shape; it is priced only as the
/// gap above `prompt_tokens` that `completion_tokens` does not cover (invariant 80).
fn is_openai_shape(u: &serde_json::Value) -> bool {
    [
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "prompt_tokens_details",
        "completion_tokens_details",
    ]
    .iter()
    .any(|k| u.get(*k).is_some())
}

/// Folds one event's usage into `usage`, and says what the event reported about the output.
fn merge_usage(usage: &mut Usage, net: &mut OpenAiNetting, v: &serde_json::Value) -> UsageReport {
    // Anthropic message_start: { "message": { "usage": { ... } } }. Priced, and never a report:
    // this is the opening of the message, and the output count on it is an opening count.
    if let Some(u) = v.get("message").and_then(|m| m.get("usage")) {
        apply_anthropic(usage, u);
    }
    // Anthropic message_delta / non-stream, or OpenAI: top-level "usage".
    // Defense in depth, currently unobservable: `Value::get` already returns
    // `None` for a non-object (including `null`) to both `apply_*` below, so
    // deleting this filter changes no test in `provider`'s module (checked
    // 2026-09-07). No test can pin it for that reason; keep it anyway.
    let Some(u) = v.get("usage").filter(|u| u.is_object()) else {
        return UsageReport::None;
    };
    // The figures each vendor's output count is read from. `total_tokens` is one of OpenAI's
    // because the output is read from it too (invariant 80). A key holding anything but a count
    // is not a figure.
    let output_keys: &[&str] = if is_openai_shape(u) {
        apply_openai(usage, net, u);
        &["completion_tokens", "total_tokens"]
    } else {
        apply_anthropic(usage, u);
        &["output_tokens"]
    };
    let has_output_figure = output_keys
        .iter()
        .any(|k| u.get(*k).is_some_and(|n| n.is_u64()));
    UsageReport::of(has_output_figure, says_still_open(v))
}

/// Last-non-zero-wins: streamed events arrive oldest-first, and the final
/// `message_delta` carries the cumulative output-token total.
fn set_if_positive(field: &mut u64, v: &serde_json::Value, key: &str) {
    if let Some(n) = v.get(key).and_then(|x| x.as_u64()) {
        if n > 0 {
            *field = n;
        }
    }
}

fn apply_anthropic(usage: &mut Usage, u: &serde_json::Value) {
    set_if_positive(&mut usage.input_tokens, u, "input_tokens");
    set_if_positive(&mut usage.output_tokens, u, "output_tokens");
    set_if_positive(&mut usage.cache_read_tokens, u, "cache_read_input_tokens");
    set_if_positive(
        &mut usage.cache_write_tokens,
        u,
        "cache_creation_input_tokens",
    );
    // The TTL breakdown beside the total: the 1-hour subset is billed at a
    // different rate and is kept apart (tokenfuse#282); the 5-minute figure
    // is the remainder and is not stored twice.
    if let Some(breakdown) = u.get("cache_creation").filter(|c| c.is_object()) {
        set_if_positive(
            &mut usage.cache_write_1h_tokens,
            breakdown,
            "ephemeral_1h_input_tokens",
        );
    }
}

/// OpenAI's usage shape, folded into the Anthropic-shaped [`Usage`].
///
/// The two vendors disagree on one thing that costs money. Anthropic's
/// `input_tokens` and `cache_read_input_tokens` are disjoint; OpenAI's
/// `prompt_tokens` INCLUDES `prompt_tokens_details.cached_tokens`. `Usage`
/// keeps the disjoint shape, because that is what [`ModelPrice::cost`]
/// prices, so the cached subset is netted out of the prompt count here. Until
/// 2026-09-14 it was not, and every cached token was priced twice: once at
/// the full input rate inside `prompt_tokens` and again at the cache-read
/// rate, +14.5 % on a 950/128 call and more with a higher hit ratio, landing
/// in the run's budget as spend nobody was billed (tokenfuse#267).
///
/// The gross prompt count and the cached subset are kept apart in [`OpenAiNetting`] across
/// every event of one parse, and `input_tokens` is always written from that state rather than
/// from whichever object is current, so an object carrying only `prompt_tokens_details` still
/// nets a `prompt_tokens` that arrived earlier OR later (F05 of the 2026-09-18 money-path
/// review: until then the netting ran only when the CURRENT object carried `prompt_tokens`, so
/// a details-only object was read as Anthropic's shape and ignored, and the second order priced
/// the cached subset twice again).
fn apply_openai(usage: &mut Usage, net: &mut OpenAiNetting, u: &serde_json::Value) {
    if let Some(p) = u.get("prompt_tokens").and_then(|x| x.as_u64()) {
        if p > 0 {
            net.gross_prompt = p;
        }
    }
    if let Some(c) = u
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(|x| x.as_u64())
    {
        if c > 0 {
            net.cached = c;
        }
    }
    if let Some(w) = u
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cache_write_tokens"))
        .and_then(|x| x.as_u64())
    {
        if w > 0 {
            net.cache_write = w;
        }
    }
    if let Some(c) = u.get("completion_tokens").and_then(|x| x.as_u64()) {
        if c > 0 {
            net.completion = c;
        }
    }
    if let Some(t) = u.get("total_tokens").and_then(|x| x.as_u64()) {
        if t > 0 {
            net.total = t;
        }
    }
    // The output the provider bills is whatever the total holds beyond the prompt, when that
    // is more than `completion_tokens` says (invariant 80). OpenAI's total is prompt +
    // completion, so the gap equals the completion count and nothing changes; Google's
    // completion count leaves out the reasoning it bills at the output rate (633 = 14 + 59 +
    // 560, measured 2026-10-07), so the gap is the 619 it bills. Never `completion +
    // reasoning_tokens`: for OpenAI that counts the reasoning twice. `saturating_sub` and
    // `max`: a total below the prompt, or below prompt + completion, is the provider's bug and
    // never lowers the output below the completion count. Written from the state, not from
    // this object, for the same reason as the input below, but only by an object that carries
    // one of the three figures the rule reads, so a details-only object does not rewrite an
    // output count, as it did not before.
    let gap = net.total.saturating_sub(net.gross_prompt);
    let output = net.completion.max(gap);
    let carries_a_figure = ["prompt_tokens", "completion_tokens", "total_tokens"]
        .iter()
        .any(|k| u.get(*k).is_some());
    if carries_a_figure && output > 0 {
        usage.output_tokens = output;
    }
    // Written from the state, not from this object, so the order the figures arrived in
    // cannot matter. Both the cached and the written subsets are netted out of the prompt
    // (invariant 99 extends invariant 45's rule to the write): `prompt_tokens` holds all
    // three. `saturating_sub`: cached plus written past the prompt count is the provider's
    // bug (reported on GPT-5.6, since called fixed), input floors at zero and both counts are
    // kept, the over-charging side; an input count that wraps is the ADR-8 direction
    // reversed.
    if net.gross_prompt > 0 {
        usage.input_tokens = net
            .gross_prompt
            .saturating_sub(net.cached)
            .saturating_sub(net.cache_write);
    }
    if net.cached > 0 {
        usage.cache_read_tokens = net.cached;
    }
    // OpenAI has one cache TTL, so the 1-hour subset stays zero and the whole write is
    // priced at the write rate.
    if net.cache_write > 0 {
        usage.cache_write_tokens = net.cache_write;
    }
    // The reasoning detail, recorded beside the output and never added to it (the gap rule
    // above already holds every reasoning token either vendor bills). Last non-zero wins as
    // for every other figure; a reported zero is kept as `Some(0)` when nothing larger was
    // seen, because "the provider said none" and "the provider said nothing" differ.
    if let Some(r) = u
        .get("completion_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(|x| x.as_u64())
    {
        if r > 0 || usage.reasoning_tokens.is_none() {
            usage.reasoning_tokens = Some(r);
        }
    }
}

// ---------------------------------------------------------------------------
// Real HTTP provider
// ---------------------------------------------------------------------------

/// Headers we forward upstream. The provider API key is passed through and
/// never stored or logged (privacy by design) — either as `Authorization`
/// (OpenAI-style bearer auth) or as `x-api-key` (Anthropic's native auth
/// header; without it Anthropic rejects the request with 401 "x-api-key
/// header is required" even though `anthropic-version` made it through).
///
/// `authorization` is on this list for the OpenAI door's pass-through
/// credential, `Bearer <provider key>`, and is filtered by scheme rather
/// than dropped outright: see `is_dpop_scheme` on `send` below (invariant
/// 69). `dpop`, the MCP door's proof-of-possession header
/// (`mcpdoor::PROOF_HEADER`), is deliberately absent from this list and
/// always was — no shipped door ever forwarded it — so this file's own
/// forwarding never sends it regardless of scheme.
const FORWARD_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "anthropic-version",
    "anthropic-beta",
    "openai-organization",
    "openai-beta",
    "content-type",
    "accept",
];

/// Whether an `Authorization` header's auth-scheme token is `DPoP` (RFC
/// 9449), read case-insensitively (RFC 7235 §2.1's own rule for auth-scheme
/// comparisons).
///
/// Deliberately its own check rather than a call to
/// `chainproof::dpop_credential`: that function answers "did this resolve as
/// a delegation credential this gateway verified" and only recognises the
/// two exact-cased forms this gateway's own code emits (`DPoP `, `dpop `).
/// This answers a different and broader question, "could a third party read
/// this as one at all", which is what decides what may leave the process. A
/// caller need not spell the scheme the way vouchryx does, an operator need
/// not have configured a delegation issuer, and `chainproof::resolve` need
/// not even have been called on this request (the unmanaged pass-through
/// below never resolves a chain at all) for the answer here to still be
/// "never forward it" (invariant 69).
fn is_dpop_scheme(v: &axum::http::HeaderValue) -> bool {
    v.to_str()
        .ok()
        .and_then(|s| s.split_whitespace().next())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("dpop"))
}

/// The header a brokered gateway puts its provider key in (invariant 122).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamAuth {
    /// `x-api-key: <key>`, Anthropic's own header.
    XApiKey,
    /// `Authorization: Bearer <key>`, the OpenAI shape.
    Bearer,
}

/// The words `TOKENFUSE_UPSTREAM_AUTH` accepts, read through `defaults::switch_word` (invariant 98).
pub const UPSTREAM_AUTH_WORDS: &[&str] = &["x-api-key", "bearer"];

/// The largest provider key file the gateway reads, in bytes (invariant 122). The file is
/// refused whole when it is larger, a trailing line break included.
pub const UPSTREAM_KEY_MAX_BYTES: usize = 4096;

impl UpstreamAuth {
    /// The auth word `TOKENFUSE_UPSTREAM_AUTH` names. The word has already been checked by
    /// `defaults::switch_word`, so the `None` arm never reaches an operator.
    pub fn parse(word: &str) -> Option<UpstreamAuth> {
        match word.to_ascii_lowercase().as_str() {
            "x-api-key" => Some(UpstreamAuth::XApiKey),
            "bearer" => Some(UpstreamAuth::Bearer),
            _ => None,
        }
    }

    /// The header a wire's upstream expects when no auth word is set.
    pub fn default_for(wire: crate::wire::Wire) -> UpstreamAuth {
        match wire {
            crate::wire::Wire::Anthropic => UpstreamAuth::XApiKey,
            crate::wire::Wire::OpenAi => UpstreamAuth::Bearer,
            // Bedrock's default auth is the bearer token (docs/29).
            crate::wire::Wire::Converse => UpstreamAuth::Bearer,
        }
    }
}

/// A provider key the gateway holds for one upstream (invariant 122). Its `Debug` output
/// never carries the key.
pub struct UpstreamKey {
    auth: UpstreamAuth,
    value: String,
}

impl std::fmt::Debug for UpstreamKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamKey")
            .field("auth", &self.auth)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl UpstreamKey {
    /// Checks a provider key the operator gave: not empty, at most `UPSTREAM_KEY_MAX_BYTES`,
    /// and a header value. The error says what is wrong and never echoes the key.
    pub fn new(value: &str, auth: UpstreamAuth) -> Result<UpstreamKey, String> {
        let value = value.trim();
        if value.is_empty() {
            return Err("it is empty".to_string());
        }
        if value.len() > UPSTREAM_KEY_MAX_BYTES {
            return Err(format!("it is longer than {UPSTREAM_KEY_MAX_BYTES} bytes"));
        }
        if axum::http::HeaderValue::from_str(value).is_err() {
            return Err("it is not a valid HTTP header value".to_string());
        }
        Ok(UpstreamKey {
            auth,
            value: value.to_string(),
        })
    }

    /// Reads the key from a file. At most one byte past the limit is read, so a file over it is
    /// refused without being read whole. White space around the key, a trailing line break
    /// included, is not part of the key.
    pub fn from_file(path: &std::path::Path, auth: UpstreamAuth) -> Result<UpstreamKey, String> {
        use std::io::Read;
        let file = std::fs::File::open(path).map_err(|e| format!("it cannot be opened: {e}"))?;
        let mut bytes = Vec::new();
        file.take(UPSTREAM_KEY_MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("it cannot be read: {e}"))?;
        if bytes.len() > UPSTREAM_KEY_MAX_BYTES {
            return Err(format!("it is longer than {UPSTREAM_KEY_MAX_BYTES} bytes"));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| "it is not UTF-8 text".to_string())?;
        UpstreamKey::new(text, auth)
    }

    /// The header name the gateway sends the key in.
    pub fn header_name(&self) -> &'static str {
        match self.auth {
            UpstreamAuth::XApiKey => "x-api-key",
            UpstreamAuth::Bearer => "authorization",
        }
    }

    /// The header name and the full value the gateway sends upstream with it.
    pub fn header(&self) -> (&'static str, String) {
        let value = match self.auth {
            UpstreamAuth::XApiKey => self.value.clone(),
            UpstreamAuth::Bearer => format!("Bearer {}", self.value),
        };
        (self.header_name(), value)
    }
}

/// The headers that carry a provider credential. A brokered gateway forwards neither (invariant
/// 122); `FORWARD_HEADERS` still names them, so the unbrokered path is unchanged.
const PROVIDER_CREDENTIAL_HEADERS: &[&str] = &["authorization", "x-api-key"];

/// The values of the headers a provider is sent as the caller wrote them, but for its
/// credential, as texts to scan (invariant 200).
pub(crate) fn forwarded_texts(headers: &axum::http::HeaderMap) -> Vec<String> {
    FORWARD_HEADERS
        .iter()
        .filter(|name| !PROVIDER_CREDENTIAL_HEADERS.contains(name))
        .filter_map(|name| headers.get(*name))
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .collect()
}

/// The warning a gateway prints, and its health detail carries, when it forwards the caller's
/// provider credential (invariant 122). One line, so a search for it finds it.
pub const UNBROKERED_WARNING: &str = "the provider key comes from the caller: this gateway forwards the caller's own provider credential upstream and holds none of its own, so an agent holding a provider key can call the provider around this gateway; set TOKENFUSE_UPSTREAM_KEY_FILE to hold the key here";

/// The provider credentials a caller presented, each with the header that carried it. An
/// `Authorization` in the DPoP scheme is a delegation credential, not a provider credential
/// (invariant 69).
fn caller_provider_credentials(headers: &HeaderMap) -> Vec<(&'static str, String)> {
    let mut presented = Vec::new();
    if let Some(v) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        let v = v.trim();
        if !v.is_empty() {
            presented.push(("x-api-key", v.to_string()));
        }
    }
    if let Some(v) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        let v = v.trim();
        let (scheme, rest) = match v.split_once(char::is_whitespace) {
            Some((scheme, rest)) => (scheme, rest.trim()),
            None => (v, ""),
        };
        if !scheme.eq_ignore_ascii_case("dpop") {
            let token = if scheme.eq_ignore_ascii_case("bearer") {
                rest
            } else {
                v
            };
            if !token.is_empty() {
                presented.push(("authorization", token.to_string()));
            }
        }
    }
    presented
}

/// Invariant 122: with the provider key held here, the first provider credential a caller
/// presented that is not a gateway credential, named by the header that carried it. `None`
/// when the key is not held here, or when every credential presented is a gateway credential.
pub fn refused_caller_credential(
    brokered: bool,
    keys: &crate::clientkeys::ClientKeys,
    headers: &HeaderMap,
) -> Option<&'static str> {
    if !brokered {
        return None;
    }
    caller_provider_credentials(headers)
        .into_iter()
        .find(|(_, token)| keys.resolve(token).is_none())
        .map(|(header, _)| header)
}

/// Invariant 122: the gateway credential a stock SDK sent in a provider header, for a call that
/// named no `x-fuse-key`. The refusal of any other provider credential is checked before this
/// is asked.
pub fn gateway_credential_in_provider_headers(
    keys: &crate::clientkeys::ClientKeys,
    headers: &HeaderMap,
) -> Option<String> {
    caller_provider_credentials(headers)
        .into_iter()
        .find_map(|(_, token)| keys.resolve(&token).map(str::to_string))
}

/// Forwards requests to a real upstream endpoint and streams the response back,
/// parsing usage out of the bytes as they flow.
pub struct HttpProvider {
    client: reqwest::Client,
    endpoint: String,
    /// The provider key this gateway holds for the upstream, when it is brokered (invariant 122).
    upstream_key: Option<UpstreamKey>,
    /// A role session per agent, signing each Converse call with SigV4 (invariant 167).
    role_per_agent: Option<Arc<crate::awsauth::RolePerAgent>>,
}

impl HttpProvider {
    /// Holds `key` as this upstream's provider credential (invariant 122): the gateway sends it
    /// upstream itself, and forwards none of the caller's provider credentials.
    pub fn with_upstream_key(mut self, key: UpstreamKey) -> HttpProvider {
        self.upstream_key = Some(key);
        self
    }

    /// Signs every Converse call under the calling agent's role session (invariant 167), in
    /// place of a static key: the gateway holds the credential, and forwards none of the
    /// caller's.
    pub fn with_role_per_agent(mut self, role: Arc<crate::awsauth::RolePerAgent>) -> HttpProvider {
        self.role_per_agent = Some(role);
        self
    }

    /// Whether the gateway holds the upstream credential, a key or a role.
    fn holds_credential(&self) -> bool {
        self.upstream_key.is_some() || self.role_per_agent.is_some()
    }

    pub fn new(endpoint: impl Into<String>) -> Self {
        Self::with_tls_roots(endpoint, &crate::tls::Roots::Public)
    }

    /// `new`, verifying the provider's certificate against `roots`. Production passes
    /// [`crate::tls::Roots::Public`]; a test passes its own CA so it can stand a provider up.
    pub fn with_tls_roots(endpoint: impl Into<String>, roots: &crate::tls::Roots) -> Self {
        // A connect timeout bounds how long a stalled upstream can tie up a
        // request during the TCP+TLS handshake. We deliberately set *no* overall
        // request timeout: responses stream (SSE) and may legitimately stay open
        // for minutes, so a whole-request deadline would cut long generations.
        let connect_secs = std::env::var("TOKENFUSE_UPSTREAM_CONNECT_TIMEOUT_SECS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10);
        // No redirect is followed, for two reasons. The caller's x-api-key
        // (in FORWARD_HEADERS) and the whole prompt are not safe to send to a
        // second host: on a cross-host redirect reqwest strips only five
        // headers (Authorization, Cookie, cookie2, Proxy-Authorization,
        // WWW-Authenticate), and a 307 or 308 keeps the method and the body,
        // so the key and the prompt would follow it. And one hop is what
        // makes a connect error proof that no byte of the request left this
        // process (see HttpProvider::send): a followed redirect would leave a
        // connect error ambiguous between the first hop and the second. Same
        // posture as mcpclient.rs's scanner client.
        let endpoint: String = endpoint.into();
        let mut builder = crate::tls::client_builder(roots)
            .connect_timeout(std::time::Duration::from_secs(connect_secs))
            .redirect(reqwest::redirect::Policy::none());
        // A loopback stand-in is on this machine: a system proxy named by
        // `HTTP_PROXY` would carry the call (and the gateway's key) to another
        // one, in the open. An https upstream keeps the system proxy, which
        // sees only the CONNECT.
        if !endpoint.starts_with("https://") && https_or_loopback(&endpoint) {
            builder = builder.no_proxy();
        }
        let client = builder
            .build()
            .expect("the provider HTTP client builds: only its TLS, timeout and redirects are set");
        HttpProvider {
            client,
            endpoint,
            upstream_key: None,
            role_per_agent: None,
        }
    }
}

#[async_trait]
impl Provider for HttpProvider {
    fn brokers_key(&self) -> bool {
        self.holds_credential()
    }

    fn forwards_caller_credential(&self) -> bool {
        !self.holds_credential()
    }

    fn signs_per_agent(&self) -> bool {
        self.role_per_agent.is_some()
    }

    fn signs_per_run(&self) -> bool {
        self.role_per_agent
            .as_ref()
            .is_some_and(|r| r.signs_per_run())
    }

    async fn send(
        &self,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<ProviderResponse, ProviderError> {
        self.dispatch(&self.endpoint, headers, body, false, None)
            .await
            .map(|r| r.response)
    }

    /// The Converse door's send: `path` under the configured origin, and the
    /// answer read by [`ConverseTap`]. The gateway's key goes out as a bearer
    /// and only over https (plain http only to a loopback host, a local
    /// stand-in): a request that would send it elsewhere is never built.
    async fn send_at(
        &self,
        path: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Relayed, ProviderError> {
        if self.role_per_agent.is_some() {
            // A signed call needs the agent it is signed for; one that names none is not
            // sent under anybody's session.
            return Err(ProviderError::NotSent(
                "the door signs per agent and the call names no agent".to_string(),
            ));
        }
        if self.upstream_key.is_some() && !https_or_loopback(&self.endpoint) {
            return Err(ProviderError::NotSent(
                "the upstream is plain http to a host that is not loopback, and the gateway \
                 holds a key for it"
                    .to_string(),
            ));
        }
        let url = format!("{}{}", self.endpoint.trim_end_matches('/'), path);
        self.dispatch(&url, headers, body, true, None).await
    }

    /// The Converse door's send under `agent_id`'s role session (invariant 167): the
    /// session is asked of STS (or held), and the call is signed with SigV4 for it. A
    /// session STS will not give is `NotSent`: no byte went to Bedrock.
    async fn send_at_as(
        &self,
        path: &str,
        agent_id: &str,
        run_id: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<Relayed, ProviderError> {
        let Some(role) = self.role_per_agent.as_ref() else {
            return self.send_at(path, headers, body).await;
        };
        if agent_id.trim().is_empty() {
            return Err(ProviderError::NotSent(
                "the door signs per agent and the call names no agent".to_string(),
            ));
        }
        if !https_or_loopback(&self.endpoint) {
            return Err(ProviderError::NotSent(
                "the upstream is plain http to a host that is not loopback, and the gateway \
                 signs for it"
                    .to_string(),
            ));
        }
        // One way or the other, never one after the other: a run session STS
        // will not give is not replaced by a shared one.
        let (session, creds) = if role.signs_per_run() {
            let creds = role.credentials_for_run(agent_id, run_id).await;
            (run_id.to_string(), creds)
        } else {
            let session = crate::awsauth::session_name(agent_id);
            let creds = role.credentials_for(&session).await;
            (session, creds)
        };
        let creds = creds
            .map_err(|e| ProviderError::NotSent(format!("no role session for {session}: {e}")))?;
        let url = format!("{}{}", self.endpoint.trim_end_matches('/'), path);
        self.dispatch(&url, headers, body, true, Some((role.as_ref(), &creds)))
            .await
    }
}

/// Whether `endpoint` is https, or plain http to a loopback host.
fn https_or_loopback(endpoint: &str) -> bool {
    if endpoint.starts_with("https://") {
        return true;
    }
    let Some(rest) = endpoint.strip_prefix("http://") else {
        return false;
    };
    // The authority ends at the first `/`, `?` or `#`. A `@` in it makes what
    // comes before it a user name, so the real host is somewhere else; a
    // backslash is a slash to some parsers and not to others.
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') || authority.contains('\\') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.is_loopback())
}

/// The response headers the Converse door relays from Bedrock to the caller.
const CONVERSE_RELAY_HEADERS: &[&str] = &["x-amzn-errortype", "x-amzn-requestid"];

impl HttpProvider {
    async fn dispatch(
        &self,
        url: &str,
        headers: HeaderMap,
        body: Bytes,
        converse: bool,
        signer: Option<(&crate::awsauth::RolePerAgent, &crate::awsauth::Credentials)>,
    ) -> Result<Relayed, ProviderError> {
        let mut req = self.client.post(url).body(body.to_vec());
        for name in FORWARD_HEADERS {
            // Brokered (invariant 122): the caller's own provider credential never leaves, and
            // the gateway's key is sent below instead.
            if self.upstream_key.is_some() && PROVIDER_CREDENTIAL_HEADERS.contains(name) {
                continue;
            }
            // Signed per agent (invariant 167): the same, and the signature goes in below.
            if self.role_per_agent.is_some() && PROVIDER_CREDENTIAL_HEADERS.contains(name) {
                continue;
            }
            if let Some(v) = headers.get(*name) {
                // A DPoP-scheme Authorization is a delegation credential
                // (RFC 9449 / RFC 8693 §5), never a provider API key,
                // whatever this gateway's own delegation door made of it:
                // with no issuer configured `chainproof::resolve` reads it
                // as `Claimed` and otherwise ignores it, and with one
                // configured it has already been consumed into a proven or
                // refused chain by the time this call is dispatched. Either
                // way it must not leave this process (invariant 69).
                if *name == "authorization" && is_dpop_scheme(v) {
                    continue;
                }
                req = req.header(*name, v);
            }
        }
        if converse && headers.get("content-type").is_none() {
            req = req.header("content-type", "application/json");
        }

        if let Some(key) = &self.upstream_key {
            let (name, value) = key.header();
            req = req.header(name, value);
        }

        // Building is proof that no bytes were dispatched.
        let mut request = req
            .build()
            .map_err(|e| ProviderError::NotSent(e.without_url().to_string()))?;
        // Signed last, over the request as it will go out (invariant 167).
        if let Some((role, creds)) = signer {
            let content_type = request
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_string();
            let stamp = crate::awsauth::amz_date(role.now());
            let signed = crate::awsauth::sign(
                &crate::awsauth::SignInput {
                    method: "POST",
                    url: request.url(),
                    headers: &[("content-type", content_type.as_str())],
                    body: &body,
                    region: role.region(),
                    service: "bedrock",
                    amz_date: &stamp,
                },
                creds,
            );
            for (name, value) in signed {
                let value = reqwest::header::HeaderValue::from_str(&value)
                    .map_err(|e| ProviderError::NotSent(format!("a signed header: {e}")))?;
                request.headers_mut().insert(name, value);
            }
        }
        // Redirects are not followed, so a connect error here is the only
        // hop's handshake failing and the request never left. Anything after
        // the connection existed (a reset or EOF after the POST was written,
        // a timeout awaiting the head) may have reached the provider.
        let resp = self.client.execute(request).await.map_err(|e| {
            if e.is_connect() {
                ProviderError::NotSent(e.without_url().to_string())
            } else {
                ProviderError::Upstream(e.without_url().to_string())
            }
        })?;
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let mut relay_headers = Vec::new();
        if converse {
            for name in CONVERSE_RELAY_HEADERS {
                if let Some(v) = resp.headers().get(*name).and_then(|v| v.to_str().ok()) {
                    relay_headers.push((name.to_string(), v.to_string()));
                }
            }
        }
        // A body is read as frames when it says it is, and also when the route
        // is `converse-stream` and the answer is a success: a stream that
        // arrives under another content type is never relayed as raw bytes that
        // no checksum has seen (its decoder fails and the body ends in error).
        let stream_route = url
            .split(['?', '#'])
            .next()
            .unwrap_or(url)
            .ends_with("/converse-stream");
        let frames = converse
            && (content_type
                .as_deref()
                .is_some_and(|c| c.starts_with("application/vnd.amazon.eventstream"))
                || (stream_route && (200..300).contains(&status)));

        let usage: UsageSlot = Arc::new(Mutex::new(None));
        let usage_writer = Arc::clone(&usage);
        let upstream = resp.bytes_stream();

        // Pass each chunk through unchanged while tapping it for usage. When the body ends, or
        // breaks, publish the parsed usage into the shared slot: a provider that reported its
        // usage and then lost the connection still reported it (invariant 47), and what a body
        // that stopped short is charged is `ParsedUsage::complete`'s question, not this loop's.
        let body: BoxStream<'static, Result<Bytes, ProviderError>> = if converse {
            // A Converse body is read by `ConverseTap`: a stream only as whole, verified
            // frames. A frame that fails its checksum ends the body with an error and
            // nothing from it on is passed (docs/29, section 6).
            Box::pin(async_stream::try_stream! {
                let mut tap = ConverseTap::new(frames);
                futures::pin_mut!(upstream);
                while let Some(chunk) = upstream.next().await {
                    let chunk = chunk.map_err(|e| {
                        *usage_writer.lock().unwrap() = Some(tap.finish());
                        ProviderError::Upstream(e.without_url().to_string())
                    })?;
                    let (pieces, failed) = tap.feed(&chunk);
                    for piece in pieces {
                        yield piece;
                    }
                    if let Some(e) = failed {
                        *usage_writer.lock().unwrap() = Some(tap.finish());
                        Err(ProviderError::Upstream(format!(
                            "the event stream from the upstream is damaged: {e:?}"
                        )))?;
                    }
                }
                *usage_writer.lock().unwrap() = Some(tap.finish());
            })
        } else {
            Box::pin(async_stream::try_stream! {
                let mut parser = UsageParser::new();
                futures::pin_mut!(upstream);
                while let Some(chunk) = upstream.next().await {
                    let chunk = chunk.map_err(|e| {
                        *usage_writer.lock().unwrap() = Some(parser.finish());
                        ProviderError::Upstream(e.without_url().to_string())
                    })?;
                    parser.feed(&chunk);
                    yield chunk;
                }
                *usage_writer.lock().unwrap() = Some(parser.finish());
            })
        };

        Ok(Relayed {
            response: ProviderResponse {
                status,
                content_type,
                body,
                usage,
            },
            relay_headers,
        })
    }
}

// ---------------------------------------------------------------------------
// Deterministic stub (offline dev + tests)
// ---------------------------------------------------------------------------

/// A deterministic stand-in used for offline runs and tests. Emits a small JSON
/// body and reports fixed usage.
#[derive(Debug, Clone)]
pub struct StubProvider {
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// When true, emit the body as a couple of SSE `data:` frames to exercise
    /// the streaming passthrough path.
    pub sse: bool,
    /// Override the non-streaming JSON body (e.g. to inject a tool_use for
    /// firewall tests). Ignored in SSE mode.
    pub body_override: Option<String>,
}

impl Default for StubProvider {
    fn default() -> Self {
        StubProvider {
            input_tokens: 1_000,
            output_tokens: 500,
            sse: false,
            body_override: None,
        }
    }
}

#[async_trait]
impl Provider for StubProvider {
    async fn send(
        &self,
        _headers: HeaderMap,
        _body: Bytes,
    ) -> Result<ProviderResponse, ProviderError> {
        let usage = Usage {
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            ..Default::default()
        };

        let (content_type, chunks): (Option<String>, Vec<Bytes>) = if self.sse {
            (
                Some("text/event-stream".to_string()),
                vec![
                    Bytes::from(format!(
                        "event: message_start\ndata: {{\"type\":\"message_start\",\"message\":{{\"usage\":{{\"input_tokens\":{}}}}}}}\n\n",
                        self.input_tokens
                    )),
                    Bytes::from(format!(
                        "event: message_delta\ndata: {{\"type\":\"message_delta\",\"usage\":{{\"output_tokens\":{}}}}}\n\n",
                        self.output_tokens
                    )),
                    Bytes::from_static(b"data: [DONE]\n\n"),
                ],
            )
        } else {
            let body = self.body_override.clone().unwrap_or_else(|| {
                format!(
                    r#"{{"stub":true,"usage":{{"input_tokens":{},"output_tokens":{}}}}}"#,
                    self.input_tokens, self.output_tokens
                )
            });
            (
                Some("application/json".to_string()),
                vec![Bytes::from(body)],
            )
        };

        let slot: UsageSlot = Arc::new(Mutex::new(None));
        let writer = Arc::clone(&slot);
        let body = async_stream::try_stream! {
            let mut parser = UsageParser::new();
            for chunk in chunks {
                parser.feed(&chunk);
                yield chunk;
            }
            // Prefer the declared usage; fall back to what the parser saw.
            // Never truncated in practice (the stub's bodies are a few bytes),
            // but carried through honestly rather than hard-coded false.
            // "The parser saw usage" is asked the way settlement asks it
            // (`Usage::carries_priced_tokens`, invariant 43): a body with no
            // usage block still parses and carries `tool_calls: Some(0)`, and
            // comparing against `Usage::default()` read that as usage.
            // The declared usage is whole by definition; the parsed one says for itself.
            let parsed = parser.finish();
            let (usage, complete) = if parsed.usage.carries_priced_tokens() {
                (parsed.usage, parsed.complete)
            } else {
                (usage, true)
            };
            *writer.lock().unwrap() = Some(ParsedUsage { usage, truncated: parsed.truncated, complete, answered_models: Vec::new(), stated: parsed.stated });
        };

        Ok(ProviderResponse {
            status: 200,
            content_type,
            body: Box::pin(body),
            usage: slot,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key goes only to https, or to a loopback host: a loopback name in
    /// front of an `@` is a user name, and the host is what follows it.
    #[test]
    fn the_key_guard_reads_the_host_after_any_user_info() {
        for ok in [
            "https://bedrock-runtime.eu-central-1.amazonaws.com",
            "http://localhost",
            "http://localhost:8080",
            "http://127.0.0.1:9",
            "http://[::1]:9/x",
            // The authority ends at `?` and `#`: the host here is localhost.
            "http://localhost?@evil.example",
            "http://localhost#@evil.example",
        ] {
            assert!(https_or_loopback(ok), "{ok}");
        }
        for bad in [
            "http://localhost:80@evil.example",
            "http://[::1]@evil.example",
            "http://127.0.0.1@evil.example/",
            "http://localhost\\@evil.example",
            "http://evil.example",
            "ftp://localhost",
        ] {
            assert!(!https_or_loopback(bad), "{bad}");
        }
    }

    /// Invariant 156: the parser keeps the model names the provider says
    /// answered, from an OpenAI body or chunk and from Anthropic's
    /// `message_start`, distinct, at most four, each cut to 256 bytes.
    #[test]
    fn the_answering_model_is_read_from_both_wires_and_bounded() {
        let parse = |body: &str| {
            let mut p = UsageParser::new();
            p.feed(body.as_bytes());
            p.finish().answered_models
        };
        assert_eq!(
            parse(r#"{"model":"gpt-6-luna-2026-11-01","usage":{"prompt_tokens":1}}"#),
            vec!["gpt-6-luna-2026-11-01".to_string()]
        );
        assert_eq!(
            parse("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":1}}}\n\n"),
            vec!["claude-opus-5-5".to_string()]
        );
        let many: String = (0..9)
            .map(|i| format!("data: {{\"model\":\"m{i}\"}}\n\ndata: {{\"model\":\"m{i}\"}}\n\n"))
            .collect();
        assert_eq!(parse(&many), vec!["m0", "m1", "m2", "m3"]);
        let long = format!(r#"{{"model":"{}"}}"#, "\u{e9}".repeat(200));
        let got = parse(&long);
        assert!(got[0].len() <= MAX_MODEL_NAME_BYTES && got[0].starts_with('\u{e9}'));
        assert!(parse(r#"{"model":""}"#).is_empty());
    }
    use crate::pricebook::default_price_book;
    use axum::http::HeaderValue;
    use tokenfuse_core::{Microusd, ModelPrice};

    #[test]
    fn parses_anthropic_sse_usage() {
        let mut p = UsageParser::new();
        p.feed(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1200,\"cache_read_input_tokens\":300}}}\n\n");
        p.feed(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":8}}\n\n");
        p.feed(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":842}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 1200);
        assert_eq!(u.cache_read_tokens, 300);
        // Final cumulative delta wins.
        assert_eq!(u.output_tokens, 842);
    }

    /// The Anthropic usage object names the TTL of a cache write under
    /// `cache_creation` (`ephemeral_5m_input_tokens`, `ephemeral_1h_input_tokens`)
    /// beside the total `cache_creation_input_tokens`; the parser keeps the
    /// total and the 1-hour subset (tokenfuse#282). Here the INT-2 shape:
    /// the whole write on the 1-hour TTL.
    #[test]
    fn parses_the_one_hour_cache_write_subset_from_a_message_start() {
        let mut p = UsageParser::new();
        p.feed(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"cache_creation_input_tokens\":140373,\"cache_read_input_tokens\":0,\"cache_creation\":{\"ephemeral_5m_input_tokens\":0,\"ephemeral_1h_input_tokens\":140373}}}}\n\n");
        p.feed(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":192}}\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 10);
        assert_eq!(u.output_tokens, 192);
        assert_eq!(u.cache_write_tokens, 140_373);
        assert_eq!(u.cache_write_1h_tokens, 140_373);
    }

    /// A usage object without the `cache_creation` breakdown (older API
    /// versions, and the stub) is a 5-minute write in full: the subset stays
    /// zero and nothing else moves.
    #[test]
    fn a_cache_write_without_a_ttl_breakdown_is_all_five_minute() {
        let mut p = UsageParser::new();
        p.feed(br#"{"id":"msg_2","usage":{"input_tokens":40,"output_tokens":15,"cache_creation_input_tokens":500}}"#);
        let u = p.finish().usage;
        assert_eq!(u.cache_write_tokens, 500);
        assert_eq!(u.cache_write_1h_tokens, 0);
    }

    #[test]
    fn parses_openai_sse_usage() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n");
        p.feed(b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":950,\"completion_tokens\":120,\"prompt_tokens_details\":{\"cached_tokens\":128}}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        // OpenAI's `prompt_tokens` INCLUDES the cached subset; Anthropic's
        // `input_tokens` excludes it. `Usage` keeps Anthropic's disjoint
        // shape, which is what `ModelPrice::cost` prices, so the cached 128
        // are netted out of the 950 here rather than priced twice
        // (tokenfuse#267).
        assert_eq!(u.input_tokens, 822);
        assert_eq!(u.output_tokens, 120);
        assert_eq!(u.cache_read_tokens, 128);
    }

    /// tokenfuse#267, the settle-side number. `gpt-4o` at the book's rates
    /// (2.50 input / 1.25 cached USD per Mtok), a call reporting
    /// `prompt_tokens 950` with `cached_tokens 128`: the provider bills
    /// 822 x 2.50 + 128 x 1.25 per Mtok = 2055 + 160 = 2215 micro-USD, not
    /// 950 x 2.50 + 128 x 1.25 = 2375 + 160 = 2535 (every cached token at the
    /// full input rate and again at the cache-read rate).
    #[test]
    fn an_openai_cached_token_is_priced_once_not_twice() {
        let mut p = UsageParser::new();
        p.feed(br#"{"id":"chatcmpl-1","usage":{"prompt_tokens":950,"completion_tokens":0,"prompt_tokens_details":{"cached_tokens":128}}}"#);
        let u = p.finish().usage;
        let gpt_4o = ModelPrice::per_mtok_usd(2.50, 10.00, 1.25, 2.50);
        assert_eq!(
            gpt_4o.cost(&u),
            Microusd(2215),
            "822 x 2.50 + 128 x 1.25 = 2215 micro-USD; 2535 would be the cached subset priced twice"
        );
    }

    /// The cached subset on one chunk and a bare `prompt_tokens` on a later
    /// one (a provider that repeats the prompt count on every chunk and the
    /// details once): the later chunk must not reset the input to the whole
    /// prompt while the cache-read count stays, or the double charge is back
    /// under a different chunking.
    #[test]
    fn a_later_chunk_without_the_cached_subset_still_nets_it() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":950,\"prompt_tokens_details\":{\"cached_tokens\":128}}}\n\n");
        p.feed(b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":950,\"completion_tokens\":120}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 822);
        assert_eq!(u.cache_read_tokens, 128);
        assert_eq!(u.output_tokens, 120);
    }

    /// A cached count larger than the prompt count is a provider bug, not a
    /// negative input: it nets to zero rather than wrapping.
    #[test]
    fn an_openai_cached_count_past_the_prompt_count_nets_to_zero_not_wraps() {
        let mut p = UsageParser::new();
        p.feed(br#"{"id":"chatcmpl-2","usage":{"prompt_tokens":100,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":150}}}"#);
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 0);
        assert_eq!(u.cache_read_tokens, 150);
        assert_eq!(u.output_tokens, 5);
    }

    /// No `prompt_tokens_details` at all (the shape most OpenAI-compatible
    /// providers send): nothing is netted and nothing changes.
    #[test]
    fn an_openai_usage_without_cached_tokens_is_unchanged() {
        let mut p = UsageParser::new();
        p.feed(br#"{"id":"chatcmpl-3","usage":{"prompt_tokens":950,"completion_tokens":120}}"#);
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 950);
        assert_eq!(u.cache_read_tokens, 0);
        assert_eq!(u.output_tokens, 120);
    }

    // -- invariant 99: an OpenAI cache write is priced as a write -----------
    //
    // GPT-5.6 and later bill a cache write at 1.25x input, and the Chat
    // Completions usage reports it as `prompt_tokens_details.cache_write_tokens`
    // beside `cached_tokens`, both INSIDE `prompt_tokens`. The rate below is
    // the one gpt-5.6-sol carried on 2026-10-13 (4 input / 20 output / 0.40
    // cached / 5 cache write, USD per Mtok), written out by hand, not read from
    // the book: the test is about the parser, so it keeps that rate.
    fn gpt_5_6_sol() -> ModelPrice {
        ModelPrice {
            input_per_mtok: Microusd(4_000_000),
            output_per_mtok: Microusd(20_000_000),
            cache_read_per_mtok: Microusd(400_000),
            cache_write_per_mtok: Microusd(5_000_000),
            cache_write_1h_per_mtok: Microusd(5_000_000),
        }
    }

    /// 10000 prompt tokens of which 2000 cached and 3000 written, 100 output:
    /// 5000 x 4 + 2000 x 0.40 + 3000 x 5 + 100 x 20 = 20000 + 800 + 15000 +
    /// 2000 = 37800 micro-USD. Reading the write as plain input charged
    /// 8000 x 4 + 800 + 2000 = 34800, the write 20 percent under.
    #[test]
    fn an_openai_cache_write_is_priced_as_a_write() {
        let mut p = UsageParser::new();
        p.feed(br#"{"id":"chatcmpl-w","usage":{"prompt_tokens":10000,"completion_tokens":100,"prompt_tokens_details":{"cached_tokens":2000,"cache_write_tokens":3000}}}"#);
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 5000, "the write is netted out of input");
        assert_eq!(u.cache_read_tokens, 2000);
        assert_eq!(u.cache_write_tokens, 3000);
        assert_eq!(u.cache_write_1h_tokens, 0, "OpenAI has one TTL");
        assert_eq!(u.output_tokens, 100);
        assert_eq!(gpt_5_6_sol().cost(&u), Microusd(37800));
    }

    /// The same figures streamed: the details first, the counts on the final
    /// chunk, and the order reversed. Last non-zero wins, as for cached_tokens.
    #[test]
    fn a_streamed_openai_cache_write_is_priced_as_a_write() {
        for chunks in [
            [
                "{\"usage\":{\"prompt_tokens_details\":{\"cached_tokens\":2000,\"cache_write_tokens\":3000}}}",
                "{\"usage\":{\"prompt_tokens\":10000,\"completion_tokens\":100}}",
            ],
            [
                "{\"usage\":{\"prompt_tokens\":10000,\"completion_tokens\":100}}",
                "{\"usage\":{\"prompt_tokens_details\":{\"cached_tokens\":2000,\"cache_write_tokens\":3000}}}",
            ],
        ] {
            let mut p = UsageParser::new();
            for c in chunks {
                p.feed(format!("data: {c}\n\n").as_bytes());
            }
            p.feed(b"data: [DONE]\n\n");
            let u = p.finish().usage;
            assert_eq!(
                (
                    u.input_tokens,
                    u.cache_read_tokens,
                    u.cache_write_tokens,
                    u.output_tokens
                ),
                (5000, 2000, 3000, 100),
                "chunks {chunks:?}"
            );
            assert_eq!(gpt_5_6_sol().cost(&u), Microusd(37800));
        }
    }

    /// A usage that reports no cache writes (every model before GPT-5.6, and
    /// every OpenAI-compatible provider that does not send the field) is read
    /// exactly as before: the write count stays zero.
    #[test]
    fn an_openai_usage_without_cache_write_tokens_is_unchanged() {
        let mut p = UsageParser::new();
        p.feed(br#"{"usage":{"prompt_tokens":950,"completion_tokens":120,"prompt_tokens_details":{"cached_tokens":128}}}"#);
        let u = p.finish().usage;
        assert_eq!(
            (
                u.input_tokens,
                u.cache_read_tokens,
                u.cache_write_tokens,
                u.output_tokens
            ),
            (822, 128, 0, 120)
        );
    }

    /// Cached plus written past the prompt count is a provider's bug (reported
    /// on GPT-5.6, and called fixed). Input floors at zero rather than
    /// wrapping, and both counts are kept, the over-charging side.
    #[test]
    fn cached_plus_written_past_the_prompt_floors_input_at_zero_and_keeps_both() {
        let mut p = UsageParser::new();
        p.feed(br#"{"usage":{"prompt_tokens":100,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":60,"cache_write_tokens":80}}}"#);
        let u = p.finish().usage;
        assert_eq!(
            (
                u.input_tokens,
                u.cache_read_tokens,
                u.cache_write_tokens,
                u.output_tokens
            ),
            (0, 60, 80, 5)
        );
    }

    // -- invariant 80: a total above prompt + completion is output ----------
    //
    // Measured 2026-10-07 against Vertex AI's OpenAI-compatible endpoint,
    // google/gemini-2.5-flash, one non-streamed answer. Google's
    // `completion_tokens` EXCLUDES the reasoning tokens (14 + 59 + 560 = 633),
    // while OpenAI's INCLUDES them and lists `reasoning_tokens` only as a
    // detail of it (total = prompt + completion). Google bills reasoning at the
    // output rate, so the gap between `total_tokens` and `prompt_tokens` is the
    // output the provider bills.

    /// The Vertex AI rates this module prices the measured call at: $0.30
    /// input, $2.50 output (response and reasoning) per Mtok for
    /// gemini-2.5-flash. Only input and output are priced by these tests, so
    /// the cache columns are placeholders.
    fn gemini_2_5_flash() -> ModelPrice {
        ModelPrice::per_mtok_usd(0.30, 2.50, 0.03, 0.30)
    }

    const VERTEX_REASONING_USAGE: &[u8] = br#"{"id":"vertex-1","usage":{"completion_tokens":59,"completion_tokens_details":{"reasoning_tokens":560},"prompt_tokens":14,"total_tokens":633}}"#;

    #[test]
    fn a_vertex_reasoning_usage_is_charged_its_reasoning_as_output() {
        let mut p = UsageParser::new();
        p.feed(VERTEX_REASONING_USAGE);
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 14);
        assert_eq!(
            u.output_tokens, 619,
            "633 total less 14 prompt is 619 billed output (59 visible + 560 reasoning), not the 59 completion_tokens names"
        );
        assert_eq!(u.cache_read_tokens, 0);
        // 14 x 0.30 + 619 x 2.50 = 4.2 + 1547.5 = 1551.7 micro-USD, ceiled
        // once to 1552 (invariant 67). Reading completion_tokens alone priced
        // it at 152, about a tenth.
        assert_eq!(
            gemini_2_5_flash().cost(&u),
            Microusd(1552),
            "the reasoning tokens are billed at the output rate; 152 would be the visible answer alone"
        );
    }

    /// OpenAI's own shape: `completion_tokens` already includes the reasoning
    /// and `total_tokens` is exactly prompt + completion, so the gap adds
    /// nothing and the reasoning detail is never added a second time.
    #[test]
    fn an_openai_reasoning_usage_is_not_counted_twice() {
        let mut p = UsageParser::new();
        p.feed(br#"{"id":"chatcmpl-r","usage":{"prompt_tokens":14,"completion_tokens":619,"completion_tokens_details":{"reasoning_tokens":560},"total_tokens":633}}"#);
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 14);
        assert_eq!(
            u.output_tokens, 619,
            "OpenAI's completion_tokens already includes reasoning_tokens; 1179 would be the reasoning counted twice"
        );
    }

    /// No `total_tokens` at all: the output is `completion_tokens`, exactly as
    /// before, whatever the details say.
    #[test]
    fn a_usage_without_total_tokens_keeps_the_completion_count() {
        let mut p = UsageParser::new();
        p.feed(br#"{"id":"chatcmpl-n","usage":{"prompt_tokens":14,"completion_tokens":59,"completion_tokens_details":{"reasoning_tokens":560}}}"#);
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 14);
        assert_eq!(u.output_tokens, 59);
    }

    /// A total smaller than prompt + completion, or smaller than the prompt
    /// alone, is a provider's bug: it never lowers the output below
    /// `completion_tokens` and never wraps.
    #[test]
    fn a_total_below_prompt_plus_completion_never_lowers_the_output() {
        for (total, label) in [
            (120u64, "below prompt + completion"),
            (10, "below the prompt alone"),
            (0, "zero"),
        ] {
            let mut p = UsageParser::new();
            p.feed(
                format!(
                    r#"{{"usage":{{"prompt_tokens":100,"completion_tokens":50,"total_tokens":{total}}}}}"#
                )
                .as_bytes(),
            );
            let u = p.finish().usage;
            assert_eq!(u.input_tokens, 100, "{label}");
            assert_eq!(
                u.output_tokens, 50,
                "{label}: the output stays the completion count"
            );
        }
        // The largest total a u64 holds: the gap is huge and is charged, the
        // over-charging side (ADR-8), and nothing wraps or panics.
        let mut p = UsageParser::new();
        p.feed(
            format!(
                r#"{{"usage":{{"prompt_tokens":100,"completion_tokens":50,"total_tokens":{}}}}}"#,
                u64::MAX
            )
            .as_bytes(),
        );
        let u = p.finish().usage;
        assert_eq!(u.output_tokens, u64::MAX - 100);
    }

    /// The same Vertex usage on the final chunk of a stream (the chunk
    /// `stream_options.include_usage` asks for), with the content chunks
    /// before it carrying `"usage": null`.
    #[test]
    fn a_streamed_vertex_final_chunk_is_charged_its_reasoning() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\"usage\":null}\n\n");
        p.feed(b"data: {\"choices\":[],\"usage\":{\"completion_tokens\":59,\"completion_tokens_details\":{\"reasoning_tokens\":560},\"prompt_tokens\":14,\"total_tokens\":633}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 14);
        assert_eq!(u.output_tokens, 619);
        assert_eq!(gemini_2_5_flash().cost(&u), Microusd(1552));
    }

    /// The three figures split across chunks, in either order: the gap is
    /// computed from the figures seen across the whole parse, never from
    /// whichever object is current, the same rule invariant 45 holds for the
    /// cached subset.
    #[test]
    fn the_total_and_the_prompt_count_on_separate_chunks_still_give_the_gap() {
        for chunks in [
            [
                "{\"usage\":{\"prompt_tokens\":14,\"completion_tokens\":59}}",
                "{\"usage\":{\"total_tokens\":633}}",
            ],
            [
                "{\"usage\":{\"total_tokens\":633}}",
                "{\"usage\":{\"prompt_tokens\":14,\"completion_tokens\":59}}",
            ],
            // The prompt count last: until it arrives the whole total reads
            // as output, and the object carrying it must take the prompt back
            // out rather than leave 633.
            [
                "{\"usage\":{\"completion_tokens\":59,\"total_tokens\":633}}",
                "{\"usage\":{\"prompt_tokens\":14}}",
            ],
        ] {
            let mut p = UsageParser::new();
            for c in chunks {
                p.feed(format!("data: {c}\n\n").as_bytes());
            }
            p.feed(b"data: [DONE]\n\n");
            let u = p.finish().usage;
            assert_eq!(u.input_tokens, 14, "{chunks:?}");
            assert_eq!(u.output_tokens, 619, "{chunks:?}");
        }
    }

    /// A total with no prompt count anywhere in the body: the prompt the total
    /// contains is unpriced on the input side, so the whole total is charged
    /// as output, the over-charging side (ADR-8) rather than an input nobody
    /// pays for.
    #[test]
    fn a_total_with_no_prompt_count_is_charged_whole_as_output() {
        let mut p = UsageParser::new();
        p.feed(br#"{"usage":{"completion_tokens":5,"total_tokens":73}}"#);
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 0);
        assert_eq!(u.output_tokens, 73);
    }

    /// Cached tokens beside the Vertex shape. `prompt_tokens` is the GROSS
    /// prompt, cached subset included, and so is the prompt inside
    /// `total_tokens`: the gap is taken against the gross figure, and the
    /// cached subset is netted out of the input exactly as invariant 45 says.
    #[test]
    fn a_vertex_usage_with_cached_tokens_nets_the_cache_and_keeps_the_reasoning() {
        let mut p = UsageParser::new();
        p.feed(br#"{"usage":{"completion_tokens":59,"completion_tokens_details":{"reasoning_tokens":560},"prompt_tokens":1000,"prompt_tokens_details":{"cached_tokens":800},"total_tokens":1619}}"#);
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 200);
        assert_eq!(u.cache_read_tokens, 800);
        assert_eq!(
            u.output_tokens, 619,
            "1619 total less the 1000 gross prompt is 619; netting the cache before the gap would charge 1419"
        );
    }

    /// Invariant 148: the reasoning detail is recorded beside the output and
    /// never added to it, on Vertex's shape and on OpenAI's alike; a reported
    /// zero is `Some(0)`, a usage that names none is `None`, and a later chunk
    /// that reports zero does not erase a count already seen.
    #[test]
    fn the_reasoning_detail_is_recorded_beside_the_output_never_inside_it() {
        let mut p = UsageParser::new();
        p.feed(VERTEX_REASONING_USAGE);
        let u = p.finish().usage;
        assert_eq!(u.reasoning_tokens, Some(560));
        assert_eq!(u.output_tokens, 619, "the output is unchanged");

        let mut p = UsageParser::new();
        p.feed(br#"{"usage":{"prompt_tokens":14,"completion_tokens":619,"completion_tokens_details":{"reasoning_tokens":560},"total_tokens":633}}"#);
        let u = p.finish().usage;
        assert_eq!(u.reasoning_tokens, Some(560));
        assert_eq!(u.output_tokens, 619);

        let mut p = UsageParser::new();
        p.feed(br#"{"usage":{"prompt_tokens":14,"completion_tokens":5,"completion_tokens_details":{"reasoning_tokens":0}}}"#);
        assert_eq!(
            p.finish().usage.reasoning_tokens,
            Some(0),
            "a reported zero"
        );

        let mut p = UsageParser::new();
        p.feed(br#"{"usage":{"prompt_tokens":14,"completion_tokens":5}}"#);
        assert_eq!(p.finish().usage.reasoning_tokens, None, "nothing reported");

        let mut p = UsageParser::new();
        p.feed(br#"{"type":"message","usage":{"input_tokens":10,"output_tokens":20}}"#);
        assert_eq!(
            p.finish().usage.reasoning_tokens,
            None,
            "Anthropic names no reasoning count"
        );

        let mut p = UsageParser::new();
        p.feed(b"data: {\"usage\":{\"completion_tokens\":59,\"completion_tokens_details\":{\"reasoning_tokens\":560}}}\n\n");
        p.feed(b"data: {\"usage\":{\"completion_tokens_details\":{\"reasoning_tokens\":0}}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        assert_eq!(
            p.finish().usage.reasoning_tokens,
            Some(560),
            "last non-zero wins, as for every other figure"
        );
    }

    // ---- Invariant 158: reasoning Amazon Bedrock bills and does not count ----

    /// Amazon Bedrock's OpenAI-compatible endpoint, `openai.gpt-oss-20b-1:0`, one non-streamed
    /// answer, verbatim (R0 of the Bedrock runs, 2026-12-10, eu-central-1): no reasoning count
    /// in `usage`, the reasoning as text inside `<reasoning>` tags in `content`.
    const BEDROCK_GPT_OSS_20B: &str = r#"{"choices":[{"finish_reason":"stop","index":0,"logprobs":null,"message":{"content":"<reasoning>User says: \"Reply with the single word: ready\". The instruction: they want me to reply with the single word \"ready\". There's no extra content. I must respond exactly with \"ready\". The user writes \"Reply with the single word: ready\". So they want me to say \"ready\". I should respond exactly with that word, nothing else. Ensure no extra spaces, only the word. Let's output \"ready\".</reasoning>ready","refusal":null,"role":"assistant"}}],"created":1796908446,"id":"chatcmpl-567a8386-851c-4d6e-a713-c962b27c7d94","model":"openai.gpt-oss-20b-1:0","object":"chat.completion","service_tier":"default","usage":{"completion_tokens":97,"prompt_tokens":74,"total_tokens":171}}"#;
    /// The same endpoint with `logprobs: true` (R0, 2026-12-10), the `logprobs` array dropped:
    /// it named every one of the 52 and 41 output tokens, and every one but the answer's own
    /// text (`yes`; `Yes` and `.`) was reasoning or framing: 51 and 39.
    const BEDROCK_GPT_OSS_20B_LOGPROBS: &str = r#"{"choices":[{"finish_reason":"stop","index":0,"logprobs":null,"message":{"content":"<reasoning>The user asks: \"Is 7 prime? Answer yes or no.\" They want a one word answer, presumably \"yes\" or \"no\". 7 is indeed prime. So answer: yes.</reasoning>yes","refusal":null,"role":"assistant"}}],"created":1796908455,"id":"chatcmpl-60fac697-384d-4929-9f5a-6081941a2bed","model":"openai.gpt-oss-20b-1:0","object":"chat.completion","service_tier":"default","usage":{"completion_tokens":52,"prompt_tokens":77,"total_tokens":129}}"#;
    const BEDROCK_GPT_OSS_120B_LOGPROBS: &str = r#"{"choices":[{"finish_reason":"stop","index":0,"logprobs":null,"message":{"content":"<reasoning>The user asks: \"Is 7 prime? Answer yes or no.\" So answer \"yes\". Should respond with just \"yes\" probably.</reasoning>Yes.","refusal":null,"role":"assistant"}}],"created":1796908455,"id":"chatcmpl-45975cfd-95ca-4ea8-acce-441e60b92268","model":"openai.gpt-oss-120b-1:0","object":"chat.completion","service_tier":"default","usage":{"completion_tokens":41,"prompt_tokens":77,"prompt_tokens_details":{"audio_tokens":0,"cached_tokens":32},"total_tokens":118}}"#;

    #[test]
    fn a_bedrock_gpt_oss_answer_names_its_reasoning_as_an_estimate() {
        let mut p = UsageParser::new();
        p.feed(BEDROCK_GPT_OSS_20B.as_bytes());
        let u = p.finish().usage;
        assert_eq!(u.output_tokens, 97, "the billed output keeps its meaning");
        assert_eq!(u.input_tokens, 74);
        assert_eq!(
            u.reasoning_tokens,
            Some(96),
            "380 of the 385 characters the model wrote were reasoning; 96 of the 97 billed tokens"
        );
        assert!(
            u.reasoning_estimated,
            "Bedrock reported no count: an estimate, and it says so"
        );
    }

    #[test]
    fn the_estimate_matches_the_logprob_measurement() {
        for (body, out, reasoning) in [
            (BEDROCK_GPT_OSS_20B_LOGPROBS, 52, 51),
            (BEDROCK_GPT_OSS_120B_LOGPROBS, 41, 39),
        ] {
            let mut p = UsageParser::new();
            p.feed(body.as_bytes());
            let u = p.finish().usage;
            assert_eq!(u.output_tokens, out);
            assert_eq!(u.reasoning_tokens, Some(reasoning), "{body}");
            assert!(u.reasoning_estimated);
        }
    }

    #[test]
    fn a_reported_reasoning_count_is_never_replaced_by_an_estimate() {
        let mut p = UsageParser::new();
        p.feed(br#"{"choices":[{"index":0,"message":{"content":"<reasoning>a long chain of thought</reasoning>ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":60,"completion_tokens_details":{"reasoning_tokens":50},"total_tokens":70}}"#);
        let u = p.finish().usage;
        assert_eq!(u.reasoning_tokens, Some(50));
        assert!(!u.reasoning_estimated);
        let mut p = UsageParser::new();
        p.feed(br#"{"choices":[{"index":0,"message":{"content":"<reasoning>thinking</reasoning>ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":60,"completion_tokens_details":{"reasoning_tokens":0},"total_tokens":70}}"#);
        let u = p.finish().usage;
        assert_eq!(
            u.reasoning_tokens,
            Some(0),
            "a reported zero is the provider's word"
        );
        assert!(!u.reasoning_estimated);
    }

    #[test]
    fn an_answer_without_reasoning_text_names_no_reasoning() {
        // R3, the second turn through the Bedrock door: a plain answer, 24 output tokens.
        let mut p = UsageParser::new();
        p.feed(br#"{"choices":[{"index":0,"message":{"content":"Order **1042** is **shipped** and is expected to arrive on **Thursday**."}}],"usage":{"prompt_tokens":212,"completion_tokens":24,"total_tokens":236}}"#);
        let u = p.finish().usage;
        assert_eq!(
            u.reasoning_tokens, None,
            "no reasoning text, no invented zero"
        );
        assert!(!u.reasoning_estimated);
    }

    #[test]
    fn a_streamed_reasoning_tag_split_across_deltas_is_read_whole() {
        let mut p = UsageParser::new();
        for piece in [
            "<reas",
            "oning>",
            "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz0123456789ab",
            "</reaso",
            "ning>",
            "ready",
        ] {
            let chunk = serde_json::json!({"choices":[{"index":0,"delta":{"content":piece},"finish_reason":null}]});
            p.feed(format!("data: {chunk}\n\n").as_bytes());
        }
        p.feed(b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":74,\"completion_tokens\":20,\"total_tokens\":94}}\n\ndata: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.output_tokens, 20);
        // 90 reasoning characters, 5 answer characters: 20 x 90 / 95 = 18.9, rounded to 19.
        assert_eq!(u.reasoning_tokens, Some(19));
        assert!(u.reasoning_estimated);
    }

    #[test]
    fn tool_call_arguments_are_answer_not_reasoning() {
        // R3's first turn through the Bedrock door had this shape: reasoning, then a tool call.
        let mut p = UsageParser::new();
        p.feed(br#"{"choices":[{"index":0,"message":{"content":"<reasoning>0123456789012345678901234567890123456789</reasoning>","tool_calls":[{"id":"c1","type":"function","function":{"name":"lookup","arguments":"{\"order_id\":\"1042\"}"}}]}}],"usage":{"prompt_tokens":140,"completion_tokens":42,"total_tokens":182}}"#);
        let u = p.finish().usage;
        // 40 reasoning characters; 6 + 19 tool characters: 42 x 40 / 65 = 25.8, rounded to 26.
        assert_eq!(u.reasoning_tokens, Some(26));
        assert_eq!(u.tool_calls, Some(1));
    }

    #[test]
    fn a_separate_reasoning_field_is_read_too() {
        let mut p = UsageParser::new();
        p.feed(br#"{"choices":[{"index":0,"message":{"reasoning_content":"012345678901234567890123456789","content":"0123456789"}}],"usage":{"prompt_tokens":5,"completion_tokens":40,"total_tokens":45}}"#);
        let u = p.finish().usage;
        assert_eq!(u.reasoning_tokens, Some(30), "40 x 30 / 40");
        assert!(u.reasoning_estimated);
    }

    /// Other reasoning models write `<think>`; it is read like `<reasoning>`, and the two never
    /// close each other.
    #[test]
    fn a_think_tag_is_reasoning_too() {
        let mut p = UsageParser::new();
        p.feed(br#"{"choices":[{"index":0,"message":{"content":"<think>012345678901234567890123456789</think>0123456789"}}],"usage":{"prompt_tokens":5,"completion_tokens":40,"total_tokens":45}}"#);
        let u = p.finish().usage;
        assert_eq!(u.reasoning_tokens, Some(30), "40 x 30 / 40");
        assert!(u.reasoning_estimated);
        assert_eq!(
            split_reasoning_tags("<think>ab</reasoning>cd</think>e"),
            (16, 1),
            "a <reasoning> close inside <think> is text"
        );
        assert_eq!(
            split_reasoning_tags("x<think>a</think>y<reasoning>bc</reasoning>z"),
            (3, 3)
        );
    }

    /// A server that sends the reasoning in both fields (some OpenAI-compatible servers copy
    /// it into `reasoning` beside `reasoning_content`) has its reasoning counted once.
    #[test]
    fn a_reasoning_sent_in_two_fields_is_counted_once() {
        let mut p = UsageParser::new();
        p.feed(br#"{"choices":[{"index":0,"message":{"reasoning_content":"012345678901234567890123456789","reasoning":"012345678901234567890123456789","content":"0123456789"}}],"usage":{"prompt_tokens":5,"completion_tokens":40,"total_tokens":45}}"#);
        let u = p.finish().usage;
        assert_eq!(
            u.reasoning_tokens,
            Some(30),
            "40 x 30 / 40; summed it would be 40 x 60 / 70 = 34"
        );
        let mut p = UsageParser::new();
        p.feed(br#"{"choices":[{"index":0,"message":{"reasoning_content":"","reasoning":"012345678901234567890123456789","content":"0123456789"}}],"usage":{"prompt_tokens":5,"completion_tokens":40,"total_tokens":45}}"#);
        assert_eq!(
            p.finish().usage.reasoning_tokens,
            Some(30),
            "an empty field is no field"
        );
    }

    #[test]
    fn the_estimate_is_bounded_and_rounds_half_up() {
        assert_eq!(estimated_reasoning(0, 10, 0), None, "nothing billed");
        assert_eq!(estimated_reasoning(10, 0, 10), None, "no reasoning text");
        assert_eq!(estimated_reasoning(10, 10, 0), Some(10), "all reasoning");
        assert_eq!(estimated_reasoning(3, 1, 1), Some(2), "1.5 rounds up");
        assert_eq!(
            estimated_reasoning(u64::MAX, u64::MAX, u64::MAX),
            Some(u64::MAX / 2 + 1)
        );
        assert_eq!(
            split_reasoning_tags("a<reasoning>bc"),
            (2, 1),
            "an unclosed tag holds the rest"
        );
        assert_eq!(
            split_reasoning_tags("x<reasoning>ab</reasoning>y<reasoning>c</reasoning>z"),
            (3, 3)
        );
        assert_eq!(
            split_reasoning_tags("</reasoning>ab"),
            (0, 14),
            "a stray close is text"
        );
        assert_eq!(
            split_reasoning_tags("<reasoning>\u{0436}\u{0436}</reasoning>\u{0436}"),
            (2, 1),
            "characters, not bytes"
        );
    }

    #[test]
    fn hostile_reasoning_text_never_panics_and_stays_within_the_output() {
        let pieces = [
            "<reasoning>",
            "</reasoning>",
            "<reas",
            "oning>",
            "\u{0436}",
            "a",
            "\"",
            "\\",
            "\n",
            "",
        ];
        let mut seed: u64 = 0x2026_1210;
        for round in 0..200 {
            let mut text = String::new();
            for _ in 0..(seed % 40) {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                text.push_str(pieces[(seed >> 33) as usize % pieces.len()]);
            }
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let out = (seed >> 40) % 5000;
            let body = serde_json::json!({
                "choices": [{"index": 0, "message": {"content": text}}],
                "usage": {"prompt_tokens": 7, "completion_tokens": out, "total_tokens": 7 + out}
            });
            let mut p = UsageParser::new();
            p.feed(body.to_string().as_bytes());
            let u = p.finish().usage;
            assert_eq!(u.output_tokens, out, "round {round}");
            if let Some(r) = u.reasoning_tokens {
                assert!(r <= out, "round {round}: {r} > {out}");
                assert!(u.reasoning_estimated);
            }
        }
    }

    /// Invariant 148: the reasoning count is informational and prices
    /// nothing, so a usage with and without it costs the same.
    #[test]
    fn the_reasoning_count_prices_nothing() {
        let mut p = UsageParser::new();
        p.feed(VERTEX_REASONING_USAGE);
        let with = p.finish().usage;
        let without = Usage {
            reasoning_tokens: None,
            ..with
        };
        assert_eq!(
            gemini_2_5_flash().cost(&with),
            gemini_2_5_flash().cost(&without)
        );
        assert!(!Usage {
            reasoning_tokens: Some(9),
            ..Usage::default()
        }
        .carries_priced_tokens());
    }

    #[test]
    fn parses_non_streaming_json_usage() {
        let mut p = UsageParser::new();
        p.feed(br#"{"id":"msg_1","usage":{"input_tokens":40,"output_tokens":15}}"#);
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 40);
        assert_eq!(u.output_tokens, 15);
    }

    // -- I1: tool_calls counting (docs/21-tool-runs.md) ---------------------

    #[test]
    fn counts_anthropic_non_streaming_tool_use_blocks() {
        let mut p = UsageParser::new();
        p.feed(
            br#"{"type":"message","content":[
            {"type":"text","text":"let me check"},
            {"type":"tool_use","id":"toolu_1","name":"get_weather","input":{}},
            {"type":"tool_use","id":"toolu_2","name":"get_time","input":{}}
        ],"usage":{"input_tokens":10,"output_tokens":5}}"#,
        );
        let u = p.finish().usage;
        assert_eq!(u.tool_calls, Some(2));
    }

    #[test]
    fn counts_anthropic_streaming_content_block_start_tool_use_events() {
        let mut p = UsageParser::new();
        p.feed(
            b"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}\n\n",
        );
        p.feed(b"data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n");
        p.feed(b"data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"get_weather\"}}\n\n");
        p.feed(b"data: {\"type\":\"content_block_start\",\"index\":2,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_2\",\"name\":\"get_time\"}}\n\n");
        p.feed(b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":20}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.tool_calls, Some(2));
    }

    #[test]
    fn counts_openai_non_streaming_tool_calls_summed_across_choices() {
        let mut p = UsageParser::new();
        p.feed(br#"{"choices":[
            {"index":0,"message":{"role":"assistant","tool_calls":[
                {"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{}"}},
                {"id":"call_2","type":"function","function":{"name":"get_time","arguments":"{}"}}
            ]},"finish_reason":"tool_calls"},
            {"index":1,"message":{"role":"assistant","tool_calls":[
                {"id":"call_3","type":"function","function":{"name":"get_weather","arguments":"{}"}}
            ]},"finish_reason":"tool_calls"}
        ],"usage":{"prompt_tokens":30,"completion_tokens":12}}"#);
        let u = p.finish().usage;
        // 2 tool calls on choice 0 + 1 on choice 1 = 3, summed across choices.
        assert_eq!(u.tool_calls, Some(3));
    }

    #[test]
    fn counts_openai_streaming_distinct_delta_indexes_not_delta_count() {
        let mut p = UsageParser::new();
        // Index 0's arguments stream across three deltas (same tool call);
        // index 1 is a second, distinct tool call. Five deltas total, two
        // distinct indexes - the count must be 2, not 5.
        p.feed(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"\"}}]}}]}\n\n");
        p.feed(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"lat\\\"\"}}]}}]}\n\n");
        p.feed(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\":1}\"}}]}}]}\n\n");
        p.feed(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"call_2\",\"type\":\"function\",\"function\":{\"name\":\"get_time\",\"arguments\":\"\"}}]}}]}\n\n");
        p.feed(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"function\":{\"arguments\":\"{}\"}}]}}]}\n\n");
        p.feed(b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.tool_calls, Some(2));
    }

    /// Regression: `n>1` (multiple choices) each stream their OWN tool_calls
    /// index restarting from 0, so index alone is not a globally unique key.
    /// Two different choices both emitting a tool call at index 0 are two
    /// distinct tool calls - counting must not collapse them into one.
    #[test]
    fn counts_openai_streaming_tool_calls_across_multiple_choices_by_choice_and_index() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get_weather\",\"arguments\":\"\"}}]}},{\"index\":1,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_2\",\"type\":\"function\",\"function\":{\"name\":\"get_time\",\"arguments\":\"\"}}]}}]}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.tool_calls, Some(2));
    }

    #[test]
    fn no_tool_calls_in_a_valid_body_is_zero_not_none() {
        let mut p = UsageParser::new();
        p.feed(br#"{"type":"message","content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":5,"output_tokens":2}}"#);
        let u = p.finish().usage;
        assert_eq!(u.tool_calls, Some(0));
    }

    #[test]
    fn no_tool_calls_in_a_text_only_stream_is_zero_not_none() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.tool_calls, Some(0));
    }

    #[test]
    fn unparseable_body_leaves_tool_calls_none() {
        let mut p = UsageParser::new();
        p.feed(b"not json at all, an upstream error page or a truncated body");
        let u = p.finish().usage;
        assert_eq!(u.tool_calls, None);
    }

    #[test]
    fn empty_body_leaves_tool_calls_none() {
        let p = UsageParser::new();
        let u = p.finish().usage;
        assert_eq!(u.tool_calls, None);
    }

    // -- usage-cap truncation: a dropped byte is no longer silent ----------

    /// The defect this module used to have: a response whose usage block
    /// arrives after `UsageParser::CAP` was silently parsed to
    /// `Usage::default()`, indistinguishable from a body that genuinely
    /// carried no usage. It must now come back marked `truncated`, so the
    /// settle path can tell "nothing was there" from "something was there
    /// and we cut it off" (`crate::settle::settle_amount`).
    #[test]
    fn a_body_whose_usage_block_lands_after_the_cap_is_reported_truncated() {
        let mut p = UsageParser::new();
        // Padding that fills the cap exactly and parses to nothing (no
        // `data:` prefix, not valid JSON on its own).
        let padding = vec![b'x'; UsageParser::CAP];
        p.feed(&padding);
        // The usage block: fed once the cap is already full, so none of it
        // is ever buffered. Anthropic's shape - `message_start` carries
        // input tokens, the final `message_delta` carries the cumulative
        // output tokens - is exactly what a real oversized response would
        // lose past the cut.
        p.feed(
            b"\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":1200}}}\n\n",
        );
        p.feed(b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":842}}\n\n");
        p.feed(b"data: [DONE]\n\n");

        let result = p.finish();
        assert!(
            result.truncated,
            "a body cut at the cap must say so, not parse silently"
        );
        assert_eq!(
            result.usage,
            Usage::default(),
            "the usage block landed entirely after the cap, so nothing was parsed"
        );
    }

    /// Hostile input: a chunk that fills the buffer to exactly `CAP`, not one
    /// byte more. Nothing was ever dropped, so this must not be truncated -
    /// the off-by-one this guards is `>=` vs `>` in `feed`'s cap check.
    #[test]
    fn a_chunk_that_exactly_fills_the_cap_is_not_truncated() {
        let mut p = UsageParser::new();
        let exact = vec![b'x'; UsageParser::CAP];
        p.feed(&exact);
        assert!(
            !p.finish().truncated,
            "every byte offered was buffered; nothing was cut"
        );
    }

    /// Hostile input: once the cap is exactly full (no drop), a zero-byte
    /// chunk arriving after it must not flip `truncated` on its own - it
    /// drops nothing, by definition. Guards against a naive `buf.len() >=
    /// CAP` check treating "at capacity" as "something was cut" regardless
    /// of what (if anything) the next chunk contains.
    #[test]
    fn a_zero_byte_chunk_after_the_cap_is_not_truncated_by_itself() {
        let mut p = UsageParser::new();
        let exact = vec![b'x'; UsageParser::CAP];
        p.feed(&exact);
        p.feed(b"");
        assert!(
            !p.finish().truncated,
            "an empty chunk drops nothing, even once the buffer is full"
        );
    }

    /// Hostile input: a single chunk larger than the whole cap in one call
    /// (no prior `feed`), rather than the cap being approached gradually.
    #[test]
    fn a_single_chunk_larger_than_the_cap_is_truncated() {
        let mut p = UsageParser::new();
        let oversized = vec![b'x'; UsageParser::CAP + 500];
        p.feed(&oversized);
        assert!(
            p.finish().truncated,
            "the first and only chunk already overshot the cap"
        );
    }

    // -- a null usage chunk is not a zero (docs/26-the-openai-door.md) -----

    /// With `stream_options.include_usage` set, the provider's own reference
    /// says "All other chunks will also include a `usage` field, but with a
    /// null value." This pins that a stream shaped exactly that way, `usage:
    /// null` on every chunk but the last, still settles on the last chunk's
    /// real numbers.
    ///
    /// This does NOT pin `merge_usage`'s `.filter(u.is_object())`: `Value::get`
    /// already returns `None` for a JSON `null`, so the filter's removal does
    /// not change this test's result (checked 2026-09-07, see the comment on
    /// the filter itself). What this test actually exercises is that feeding
    /// a null-usage chunk before the real one doesn't otherwise disturb
    /// `UsageParser`'s state, e.g. by tripping some other code path into
    /// treating the run as already settled at zero.
    #[test]
    fn a_stream_with_null_usage_on_every_chunk_but_the_last_still_settles_on_the_last_chunk() {
        let mut p = UsageParser::default();
        p.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\"usage\":null}\n\n");
        p.feed(
            b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\n",
        );
        let u = p.finish();
        assert_eq!(u.usage.input_tokens, 10);
        assert_eq!(u.usage.output_tokens, 5);
    }

    /// The final usage chunk's `choices` is always an empty array (the
    /// provider's own reference); that must read as "zero tool calls
    /// observed", never as "nothing observed at all" (`None`).
    #[test]
    fn the_final_usage_chunks_empty_choices_array_counts_no_tool_calls() {
        let mut p = UsageParser::default();
        p.feed(
            b"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\n",
        );
        let u = p.finish();
        assert_eq!(u.usage.tool_calls, Some(0));
    }

    #[tokio::test]
    async fn stub_sse_stream_yields_frames_and_usage() {
        let stub = StubProvider {
            input_tokens: 100,
            output_tokens: 50,
            sse: true,
            body_override: None,
        };
        let resp = stub.send(HeaderMap::new(), Bytes::new()).await.unwrap();
        let collected: Vec<u8> = {
            let mut acc = Vec::new();
            let mut body = resp.body;
            while let Some(chunk) = body.next().await {
                acc.extend_from_slice(&chunk.unwrap());
            }
            acc
        };
        let text = String::from_utf8(collected).unwrap();
        assert!(text.contains("message_start"));
        assert!(text.contains("[DONE]"));
        // Usage slot is populated after the stream is drained.
        let parsed = resp.usage.lock().unwrap().clone().unwrap();
        assert_eq!(parsed.usage.input_tokens, 100);
        assert_eq!(parsed.usage.output_tokens, 50);
        assert!(
            !parsed.truncated,
            "a few bytes of SSE never comes near the cap"
        );
    }

    #[test]
    fn forward_headers_allowlist_includes_x_api_key() {
        // Anthropic's native auth header. Without this, the OpenAI-style
        // `authorization` header is stripped through fine but Anthropic never
        // sees a key and answers 401 "x-api-key header is required" — this
        // pins the regression at the allowlist-definition level.
        assert!(FORWARD_HEADERS.contains(&"x-api-key"));
    }

    /// End-to-end proof: spin up a real HTTP upstream, send `HttpProvider` a
    /// request carrying `x-api-key`, and assert the upstream actually
    /// received it. This exercises the real header-copy loop in `send`
    /// (not just the allowlist constant), so it can't pass while the loop
    /// itself is broken.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_provider_forwards_x_api_key_to_upstream() {
        use axum::{routing::post, Json, Router};
        use serde_json::{json, Value};

        // Upstream stub: echoes back whichever auth-shaped headers it saw, so
        // the test can assert on what actually crossed the wire.
        async fn echo_auth_headers(headers: HeaderMap) -> Json<Value> {
            let get = |name: &str| {
                headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string()
            };
            Json(json!({
                "x_api_key": get("x-api-key"),
                "authorization": get("authorization"),
            }))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route("/", post(echo_auth_headers));
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let provider = HttpProvider::new(format!("http://{addr}"));

        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", "sk-ant-test-key".parse().unwrap());
        headers.insert("anthropic-version", "2023-06-01".parse().unwrap());

        let resp = provider
            .send(headers, Bytes::from_static(b"{}"))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);

        let mut body = resp.body;
        let mut collected = Vec::new();
        while let Some(chunk) = body.next().await {
            collected.extend_from_slice(&chunk.unwrap());
        }
        let received: Value = serde_json::from_slice(&collected).unwrap();

        // The whole point of this fix: the upstream must see the key.
        assert_eq!(received["x_api_key"], "sk-ant-test-key");
        // No Authorization header was sent in this request, and none should
        // be fabricated.
        assert_eq!(received["authorization"], "");
    }

    // -- invariant 69: a DPoP delegation credential never reaches upstream --

    /// The MEASURED defect (2026-09-27, forge k3d lab, tokenfuse v1.4.0, no
    /// provider key configured): a caller presents a vouchryx delegation
    /// token as `Authorization: DPoP <token>` plus a `dpop` proof header.
    /// `FORWARD_HEADERS` includes `authorization` for the OpenAI door's
    /// pass-through provider key, and until this fix the copy loop forwarded
    /// whatever scheme that header carried, DPoP included. Anthropic
    /// answered `401 "Invalid bearer token"` on a live gateway: it had
    /// received the delegation token, not a provider key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dpop_scheme_authorization_is_never_forwarded_to_upstream() {
        use axum::{routing::post, Json, Router};
        use serde_json::{json, Value};

        async fn echo_auth_headers(headers: HeaderMap) -> Json<Value> {
            let get = |name: &str| {
                headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string()
            };
            Json(json!({
                "authorization": get("authorization"),
                "dpop": get("dpop"),
            }))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route("/", post(echo_auth_headers));
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let provider = HttpProvider::new(format!("http://{addr}"));

        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            "DPoP eyJhbGciOiJFUzI1NiJ9.delegation-token.sig"
                .parse()
                .unwrap(),
        );
        // Not in FORWARD_HEADERS at all (see the const's own doc comment),
        // so it can never cross regardless of scheme; asserted here anyway
        // so this one test pins both halves of invariant 69's rule at the
        // single site that enforces it.
        headers.insert("dpop", "proof-jwt".parse().unwrap());

        let resp = provider
            .send(headers, Bytes::from_static(b"{}"))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);

        let mut body = resp.body;
        let mut collected = Vec::new();
        while let Some(chunk) = body.next().await {
            collected.extend_from_slice(&chunk.unwrap());
        }
        let received: Value = serde_json::from_slice(&collected).unwrap();

        assert_eq!(
            received["authorization"], "",
            "a DPoP-scheme Authorization reached the upstream provider"
        );
        assert_eq!(
            received["dpop"], "",
            "the dpop proof header reached the upstream provider"
        );
    }

    /// The guard beside it: a genuine pass-through provider key,
    /// `Authorization: Bearer <key>` (the OpenAI door's own credential),
    /// must keep working unchanged. Green before and after the fix above;
    /// if this ever goes red the fix over-corrected into stripping a real
    /// provider key rather than only a DPoP-scheme one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_provider_forwards_a_bearer_authorization_to_upstream() {
        use axum::{routing::post, Json, Router};
        use serde_json::{json, Value};

        async fn echo_auth_headers(headers: HeaderMap) -> Json<Value> {
            let get = |name: &str| {
                headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string()
            };
            Json(json!({ "authorization": get("authorization") }))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new().route("/", post(echo_auth_headers));
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let provider = HttpProvider::new(format!("http://{addr}"));

        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            "Bearer sk-test-openai-key".parse().unwrap(),
        );

        let resp = provider
            .send(headers, Bytes::from_static(b"{}"))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);

        let mut body = resp.body;
        let mut collected = Vec::new();
        while let Some(chunk) = body.next().await {
            collected.extend_from_slice(&chunk.unwrap());
        }
        let received: Value = serde_json::from_slice(&collected).unwrap();
        assert_eq!(received["authorization"], "Bearer sk-test-openai-key");
    }

    /// The scheme check is case-insensitive (RFC 7235 §2.1), independent of
    /// `chainproof::dpop_credential`'s own narrower, exact-cased parsing.
    #[test]
    fn dpop_scheme_check_is_case_insensitive() {
        for scheme in ["DPoP", "dpop", "DPOP", "Dpop", "dPoP"] {
            let v: HeaderValue = format!("{scheme} sometoken").parse().unwrap();
            assert!(
                is_dpop_scheme(&v),
                "{scheme:?} was not read as the DPoP auth-scheme"
            );
        }
        for not_dpop in ["Bearer sometoken", "DPoPX sometoken", "DPo sometoken"] {
            let v: HeaderValue = not_dpop.parse().unwrap();
            assert!(
                !is_dpop_scheme(&v),
                "{not_dpop:?} was wrongly read as the DPoP auth-scheme"
            );
        }
        assert!(!is_dpop_scheme(&HeaderValue::from_static("")));
    }

    // -- invariant 55: usage is read from SSE events, not from lines (F06) -

    #[test]
    fn a_multi_line_data_event_is_one_document() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}\n\ndata: {\"type\":\"message_delta\",\ndata: \"usage\":{\"output_tokens\":1000}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 10);
        assert_eq!(u.output_tokens, 1000);
        assert_eq!(
            default_price_book().cost("claude-sonnet", &u),
            Some(Microusd(15030))
        );
    }

    #[test]
    fn a_multi_line_openai_usage_event_is_one_document() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"choices\":[],\ndata: \"usage\":{\"prompt_tokens\":950,\"completion_tokens\":120,\ndata: \"prompt_tokens_details\":{\"cached_tokens\":128}}}\n\ndata: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 822);
        assert_eq!(u.cache_read_tokens, 128);
        assert_eq!(u.output_tokens, 120);
        assert_eq!(u.tool_calls, Some(0));
        let gpt_4o = ModelPrice::per_mtok_usd(2.50, 10.00, 1.25, 2.50);
        assert_eq!(gpt_4o.cost(&u), Microusd(3415));
    }

    #[test]
    fn crlf_endings_frame_events_like_lf() {
        let lf = "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}\n\ndata: {\"type\":\"message_delta\",\ndata: \"usage\":{\"output_tokens\":1000}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
        let crlf = lf.replace('\n', "\r\n");
        let mut p = UsageParser::new();
        p.feed(crlf.as_bytes());
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 10);
        assert_eq!(u.output_tokens, 1000);
    }

    #[test]
    fn a_cr_only_body_frames_events() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"usage\":{\"prompt_tokens\":10}}\r\rdata: {\"usage\":{\"completion_tokens\":5}}\r\rdata: [DONE]\r\r");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 10);
        assert_eq!(u.output_tokens, 5);
    }

    #[test]
    fn a_comment_line_inside_an_event_does_not_split_it_and_one_between_events_is_not_data() {
        // (i) a comment line inside a two-line event does not split it.
        let mut p = UsageParser::new();
        p.feed(b"data: {\"type\":\"message_delta\",\n: keep-alive\ndata: \"usage\":{\"output_tokens\":1000}}\n\n");
        assert_eq!(p.finish().usage.output_tokens, 1000);

        // (ii) a comment line between events that happens to look like a usage object prices
        // nothing: a guard, green on both sides of this change.
        let mut p = UsageParser::new();
        p.feed(b"data: {\"usage\":{\"prompt_tokens\":10}}\n\n:data: {\"usage\":{\"prompt_tokens\":999}}\n\n: {\"usage\":{\"prompt_tokens\":998}}\n\n");
        assert_eq!(p.finish().usage.input_tokens, 10);
    }

    #[test]
    fn data_with_no_space_after_the_colon_is_data() {
        let mut p = UsageParser::new();
        p.feed(b"data:{\"usage\":{\"prompt_tokens\":10,\ndata:\"completion_tokens\":5}}\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 10);
        assert_eq!(u.output_tokens, 5);
    }

    #[test]
    fn data_with_two_spaces_keeps_the_second_space() {
        let text = "data:  {\"usage\":{\"prompt_tokens\":10}}\n\n";
        assert_eq!(
            split_sse_events(text).events,
            vec![" {\"usage\":{\"prompt_tokens\":10}}".to_string()]
        );
        // Held control: the old `.trim()` swallowed any number of leading spaces too, so this
        // half is already green at da0fa34.
        let mut p = UsageParser::new();
        p.feed(text.as_bytes());
        assert_eq!(p.finish().usage.input_tokens, 10);
    }

    #[test]
    fn event_id_and_retry_lines_do_not_touch_the_data() {
        let text = "event: message_delta\nid: 7\nretry: 3000\ndata: {\"type\":\"message_delta\",\ndata: \"usage\":{\"output_tokens\":1000}}\n\n";
        let mut p = UsageParser::new();
        p.feed(text.as_bytes());
        assert_eq!(p.finish().usage.output_tokens, 1000);
        assert_eq!(
            split_sse_events(text).events,
            vec!["{\"type\":\"message_delta\",\n\"usage\":{\"output_tokens\":1000}}".to_string()]
        );
    }

    #[test]
    fn an_empty_data_event_is_not_dispatched_but_marks_the_body_sse() {
        let got = split_sse_events("data:\n\ndata: \n\n");
        assert_eq!(
            got,
            SseEvents {
                events: vec![],
                saw_data_field: true,
                ..Default::default()
            }
        );
        let mut p = UsageParser::new();
        p.feed(b"data:\n\n");
        let parsed = p.finish();
        assert_eq!(parsed.usage, Usage::default());
        assert_eq!(parsed.usage.tool_calls, None);
    }

    #[test]
    fn a_body_ending_without_the_final_blank_line_still_dispatches_its_last_event() {
        // (i)
        let mut p = UsageParser::new();
        p.feed(b"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}\n\ndata: {\"type\":\"message_delta\",\ndata: \"usage\":{\"output_tokens\":1000}}");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 10);
        assert_eq!(u.output_tokens, 1000);

        // (ii) guard, green both sides.
        let mut p = UsageParser::new();
        p.feed(b"data: {\"usage\":{\"prompt_tokens\":10}}");
        assert_eq!(p.finish().usage.input_tokens, 10);
    }

    #[test]
    fn an_event_whose_joined_json_fails_is_skipped_and_its_siblings_are_not() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"usage\":{\"prompt_tokens\":10}}\n\ndata: {\"usage\":{\"completion_tokens\":\ndata: not json}\n\ndata: {\"usage\":\ndata: {\"completion_tokens\":5}}\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 10);
        assert_eq!(u.output_tokens, 5);
        assert_eq!(u.tool_calls, Some(0));
    }

    #[test]
    fn done_as_the_whole_data_of_an_event_is_the_sentinel_and_drops_nothing_else() {
        for done in ["data: [DONE]\n\n", "data: [DONE] \n\n"] {
            let text = format!("data: {{\"type\":\"message_start\",\"message\":{{\"usage\":{{\"input_tokens\":10}}}}}}\n\ndata: {{\"type\":\"message_delta\",\ndata: \"usage\":{{\"output_tokens\":1000}}}}\n\n{done}");
            let mut p = UsageParser::new();
            p.feed(text.as_bytes());
            let u = p.finish().usage;
            assert_eq!(u.input_tokens, 10, "{done:?}");
            assert_eq!(u.output_tokens, 1000, "{done:?}");
            let events = split_sse_events(&text).events;
            assert_eq!(events.len(), 3, "{done:?}");
            assert_eq!(events[2].trim(), "[DONE]", "{done:?}");
        }
    }

    #[test]
    fn an_event_cut_by_the_cap_is_truncated_and_nothing_parsed_from_it_is_priced() {
        let head = b"data: {\"type\":\"message_start\",\ndata: \"message\":{\"usage\":{\"input_tokens\":10}}}\n\n".to_vec();
        let tail =
            b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1000}}\n\n".to_vec();
        let comment_len = UsageParser::CAP - head.len() - 2 - 20;
        let mut comment = Vec::with_capacity(comment_len + 2);
        comment.push(b':');
        comment.extend(std::iter::repeat_n(b'x', comment_len));
        comment.push(b'\n');

        let mut p = UsageParser::new();
        p.feed(&head);
        p.feed(&comment);
        p.feed(&tail);
        let parsed = p.finish();
        assert!(parsed.truncated);
        assert_eq!(parsed.usage.input_tokens, 10);
        assert_eq!(parsed.usage.output_tokens, 0);
        assert_eq!(
            crate::settle::settle_amount(
                &default_price_book(),
                "claude-sonnet",
                Some(parsed),
                Microusd(777),
                1_000
            ),
            (
                Microusd(777),
                Usage::default(),
                crate::settle::CostBasis::EstimateTruncated
            )
        );
    }

    #[test]
    fn a_body_split_at_random_offsets_with_any_line_ending_parses_identically() {
        let lf = "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,\"cache_read_input_tokens\":300}}}\n\n: ping\nevent: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"get_weather\"}}\n\ndata: {\"type\":\"message_delta\",\ndata: \"usage\":{\"output_tokens\":1000}}\n\ndata: [DONE]\n\n";
        let expected = ParsedUsage {
            usage: Usage {
                input_tokens: 10,
                output_tokens: 1000,
                cache_read_tokens: 300,
                cache_write_tokens: 0,
                cache_write_1h_tokens: 0,
                tool_calls: Some(1),
                reasoning_tokens: None,
                reasoning_estimated: false,
            },
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        };
        let mut seed: u64 = 0x2026_0918;
        for _ in 0..200 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let ending = ["\n", "\r\n", "\r"][(seed % 3) as usize];
            let body = lf.replace('\n', ending);

            let mut one_shot = UsageParser::new();
            one_shot.feed(body.as_bytes());
            let one_shot = one_shot.finish();

            let mut chunked = UsageParser::new();
            let bytes = body.as_bytes();
            let mut offset = 0;
            while offset < bytes.len() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let size = 1 + ((seed >> 8) % 37) as usize;
                let end = (offset + size).min(bytes.len());
                chunked.feed(&bytes[offset..end]);
                offset = end;
            }
            let chunked = chunked.finish();
            assert_eq!(chunked, expected, "seed={seed} ending={ending:?}");
            assert_eq!(chunked, one_shot, "seed={seed} ending={ending:?}");
        }
    }

    #[test]
    fn hostile_sse_bodies_never_panic() {
        let literals: [&[u8]; 15] = [
            b"data:",
            b"data: ",
            b"data:  ",
            b"data",
            b":",
            b"event:",
            b"id:",
            b"retry:",
            b"{\"usage\":{\"prompt_tokens\":",
            b"{\"message\":{\"usage\":{\"input_tokens\":",
            b"[DONE]",
            b"\n",
            b"\r",
            b"\r\n",
            b"\n\n",
        ];
        let mut seed: u64 = 0x0918_2026;
        for case in 0..200u32 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let mut body: Vec<u8> = Vec::new();
            let pieces = 1 + (seed % 40);
            for _ in 0..pieces {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                let kind = seed % (literals.len() as u64 + 2);
                if kind == literals.len() as u64 {
                    // 0 to 300 random bytes.
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let n = (seed % 301) as usize;
                    for _ in 0..n {
                        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                        body.push((seed >> 16) as u8);
                    }
                } else if kind == literals.len() as u64 + 1 {
                    // A random decimal.
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    body.extend_from_slice((seed % 1_000_000).to_string().as_bytes());
                } else {
                    body.extend_from_slice(literals[kind as usize]);
                }
            }
            if case == 0 {
                body.push(b':');
                body.extend(std::iter::repeat_n(b'x', 1 << 20));
            }
            if case == 1 {
                body.extend_from_slice(b"data: ");
                body.extend(std::iter::repeat_n(b'{', 1 << 20));
            }

            let text = String::from_utf8_lossy(&body).into_owned();
            let events = split_sse_events(&text);
            for event in &events.events {
                assert!(!event.is_empty(), "case={case}");
                assert!(!event.contains('\r'), "case={case}");
            }

            let mut whole = UsageParser::new();
            whole.feed(&body);
            let whole = whole.finish();

            let mut piecewise = UsageParser::new();
            for byte in &body {
                piecewise.feed(std::slice::from_ref(byte));
            }
            let piecewise = piecewise.finish();

            assert_eq!(whole, piecewise, "case={case}");
        }
    }

    /// A1 (2026-09-18): leading whitespace before the field name stays tolerated, exactly as
    /// the old line parser's `trim_start` always did.
    #[test]
    fn an_indented_data_line_is_still_a_data_field() {
        let text = "  data: {\"usage\":{\"prompt_tokens\":10}}\n\n";
        let mut p = UsageParser::new();
        p.feed(text.as_bytes());
        assert_eq!(p.finish().usage.input_tokens, 10);
        assert!(split_sse_events(text).saw_data_field);
    }

    /// A1: a whitespace-only line is a field line with an empty name after the trim, not a
    /// blank line, so it dispatches nothing and never splits an event.
    #[test]
    fn a_whitespace_only_line_is_a_field_line_not_a_blank_line() {
        let text = "data: {\"usage\":{\"prompt_tokens\":\n   \ndata: 10}}\n\n";
        let mut p = UsageParser::new();
        p.feed(text.as_bytes());
        assert_eq!(p.finish().usage.input_tokens, 10);
        assert_eq!(
            split_sse_events(text).events,
            vec!["{\"usage\":{\"prompt_tokens\":\n10}}".to_string()]
        );
    }

    // -- invariant 45, amended: the OpenAI netting state holds in both orders (F05) ----

    #[test]
    fn a_cached_subset_arriving_after_the_prompt_count_is_netted() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"usage\":{\"prompt_tokens\":950}}\n\n");
        p.feed(b"data: {\"usage\":{\"completion_tokens\":0,\"prompt_tokens_details\":{\"cached_tokens\":128}}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 822);
        assert_eq!(u.cache_read_tokens, 128);
        assert_eq!(u.output_tokens, 0);
        let gpt_4o = ModelPrice::per_mtok_usd(2.50, 10.00, 1.25, 2.50);
        assert_eq!(gpt_4o.cost(&u), Microusd(2215));
    }

    #[test]
    fn a_details_only_object_is_openai_shaped_not_anthropic() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"usage\":{\"prompt_tokens\":950}}\n\n");
        p.feed(b"data: {\"usage\":{\"prompt_tokens_details\":{\"cached_tokens\":128}}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 822);
        assert_eq!(u.cache_read_tokens, 128);
        assert_eq!(u.output_tokens, 0);
    }

    #[test]
    fn the_netting_holds_across_three_events_whatever_the_final_event_carries() {
        let cases: [[&str; 3]; 2] = [
            [
                "{\"usage\":{\"prompt_tokens\":950}}",
                "{\"usage\":{\"prompt_tokens_details\":{\"cached_tokens\":128}}}",
                "{\"usage\":{\"prompt_tokens\":950,\"completion_tokens\":120,\"prompt_tokens_details\":{\"cached_tokens\":128}}}",
            ],
            [
                "{\"usage\":{\"prompt_tokens\":950}}",
                "{\"usage\":{\"prompt_tokens_details\":{\"cached_tokens\":128}}}",
                "{\"usage\":{\"completion_tokens\":120}}",
            ],
        ];
        for (i, events) in cases.iter().enumerate() {
            let mut p = UsageParser::new();
            for event in events {
                p.feed(format!("data: {event}\n\n").as_bytes());
            }
            p.feed(b"data: [DONE]\n\n");
            let u = p.finish().usage;
            assert_eq!(u.input_tokens, 822, "order {i}");
            assert_eq!(u.cache_read_tokens, 128, "order {i}");
            assert_eq!(u.output_tokens, 120, "order {i}");
        }
    }

    #[test]
    fn a_details_only_event_before_any_prompt_count_waits_for_the_prompt() {
        // (i)
        let mut p = UsageParser::new();
        p.feed(b"data: {\"usage\":{\"prompt_tokens_details\":{\"cached_tokens\":128}}}\n\n");
        p.feed(b"data: {\"usage\":{\"prompt_tokens\":950,\"completion_tokens\":120}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 822);
        assert_eq!(u.cache_read_tokens, 128);
        assert_eq!(u.output_tokens, 120);

        // (ii) no prompt count ever.
        let mut p = UsageParser::new();
        p.feed(b"data: {\"usage\":{\"prompt_tokens_details\":{\"cached_tokens\":128}}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 0);
        assert_eq!(u.cache_read_tokens, 128);
        assert_eq!(u.output_tokens, 0);
        assert!(u.carries_priced_tokens());
    }

    #[test]
    fn a_later_zero_completion_count_keeps_the_earlier_positive_one() {
        let mut p = UsageParser::new();
        p.feed(b"data: {\"usage\":{\"prompt_tokens\":950,\"completion_tokens\":120}}\n\n");
        p.feed(b"data: {\"usage\":{\"completion_tokens\":0,\"prompt_tokens_details\":{\"cached_tokens\":128}}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 822);
        assert_eq!(u.cache_read_tokens, 128);
        assert_eq!(u.output_tokens, 120);
    }

    #[test]
    fn a_body_mixing_both_vendors_shapes_is_read_per_object() {
        let mut p = UsageParser::new();
        p.feed(
            b"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}\n\n",
        );
        p.feed(b"data: {\"usage\":{\"prompt_tokens\":950}}\n\n");
        p.feed(b"data: {\"usage\":{\"prompt_tokens_details\":{\"cached_tokens\":128}}}\n\n");
        p.feed(b"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1000}}\n\n");
        p.feed(b"data: {\"usage\":{\"total_tokens\":73}}\n\n");
        p.feed(b"data: [DONE]\n\n");
        let u = p.finish().usage;
        assert_eq!(u.input_tokens, 822);
        assert_eq!(u.cache_read_tokens, 128);
        assert_eq!(u.output_tokens, 1000);
    }

    // -- the provider's last word on usage (tokenfuse#308, invariant 43) -----------------------

    const OPENING: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"stop_reason\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n";
    const FINAL_DELTA: &str = "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":200}}\n\n";
    const OPEN_DELTA: &str = "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":null},\"usage\":{\"output_tokens\":40}}\n\n";
    const STOP: &str = "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";
    const DONE: &str = "data: [DONE]\n\n";

    fn complete(parts: &[&str]) -> bool {
        let mut p = UsageParser::new();
        p.feed(parts.concat().as_bytes());
        p.finish().complete
    }

    #[test]
    fn the_opening_counters_are_never_the_last_word_even_closed_cleanly() {
        assert!(!complete(&[OPENING]));
        assert!(
            !complete(&[OPENING, STOP]),
            "a clean close makes an output figure final; it cannot supply one"
        );
        assert!(!complete(&[OPENING, DONE]));
    }

    #[test]
    fn the_final_delta_is_the_last_word_with_or_without_the_close_behind_it() {
        assert!(complete(&[OPENING, FINAL_DELTA]));
        assert!(complete(&[OPENING, FINAL_DELTA, STOP]));
    }

    #[test]
    fn a_delta_with_no_stop_reason_key_is_the_last_word() {
        assert!(complete(&[
            OPENING,
            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":200}}\n\n"
        ]));
    }

    #[test]
    fn a_delta_that_says_the_message_is_open_is_a_running_figure_until_the_close() {
        assert!(!complete(&[OPENING, OPEN_DELTA]));
        assert!(complete(&[OPENING, OPEN_DELTA, STOP]));
        assert!(complete(&[OPENING, OPEN_DELTA, DONE]));
        assert!(
            complete(&[OPENING, OPEN_DELTA, FINAL_DELTA]),
            "the running figure before it does not take the final one back"
        );
    }

    #[test]
    fn a_final_figure_stays_final_when_a_running_one_arrives_after_it() {
        assert!(complete(&[OPENING, FINAL_DELTA, OPEN_DELTA]));
    }

    #[test]
    fn an_openai_usage_is_the_last_word_only_with_an_output_figure() {
        let prompt_only = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":950}}\n\n";
        assert!(!complete(&[prompt_only]));
        assert!(!complete(&[prompt_only, DONE]));
        let details_only =
            "data: {\"usage\":{\"prompt_tokens_details\":{\"cached_tokens\":128}}}\n\n";
        assert!(!complete(&[details_only, DONE]));
        let with_completion =
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":950,\"completion_tokens\":5}}\n\n";
        assert!(complete(&[with_completion]));
        let with_total =
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":8,\"total_tokens\":8}}\n\n";
        assert!(
            complete(&[with_total]),
            "invariant 80 reads the output from the total, so the total is an output figure"
        );
    }

    #[test]
    fn a_zero_output_figure_is_a_figure() {
        assert!(complete(&[
            OPENING,
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\"},\"usage\":{\"output_tokens\":0}}\n\n"
        ]));
        assert!(complete(&[
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":0}}\n\n"
        ]));
    }

    #[test]
    fn an_openai_usage_on_an_open_choice_is_a_running_figure_until_the_close() {
        let running = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"},\"finish_reason\":null}],\"usage\":{\"prompt_tokens\":950,\"completion_tokens\":40}}\n\n";
        assert!(!complete(&[running]));
        assert!(complete(&[running, DONE]));
        let closing = "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":950,\"completion_tokens\":41}}\n\n";
        assert!(complete(&[running, closing]));
    }

    /// `n > 1`: one choice finished and another did not is a message that has not ended.
    #[test]
    fn one_open_choice_among_finished_ones_keeps_the_figure_running() {
        let mixed = "data: {\"choices\":[{\"index\":0,\"finish_reason\":\"stop\"},{\"index\":1,\"finish_reason\":null}],\"usage\":{\"completion_tokens\":40}}\n\n";
        assert!(!complete(&[mixed]));
    }

    #[test]
    fn a_whole_json_document_is_complete_whatever_it_reports() {
        assert!(complete(&[r#"{"usage":{"input_tokens":10}}"#]));
        assert!(complete(&[r#"{"usage":{"prompt_tokens":10}}"#]));
        assert!(complete(&[r#"{"choices":[]}"#]));
    }

    #[test]
    fn a_body_that_says_nothing_readable_is_not_complete() {
        assert!(!complete(&[""]));
        assert!(!complete(&["not json at all, an upstream error page"]));
        assert!(!complete(&[r#"{"usage":{"input_tokens":10"#]));
    }

    #[test]
    fn a_key_holding_anything_but_a_count_is_not_an_output_figure() {
        for value in ["null", "\"many\"", "-1", "1.5", "[]", "{}", "true"] {
            let anthropic = format!("data: {{\"usage\":{{\"output_tokens\":{value}}}}}\n\n");
            assert!(!complete(&[OPENING, &anthropic, STOP]), "{value}");
            let openai = format!("data: {{\"usage\":{{\"completion_tokens\":{value}}}}}\n\n");
            assert!(!complete(&[&openai, DONE]), "{value}");
        }
    }

    /// The property #309 stands on: a body can break at any byte, and the parser must claim the
    /// last word exactly from the byte the final event's JSON closes on, and never before. A cut
    /// through an event leaves JSON that does not parse, which is skipped; the unterminated last
    /// event is dispatched (`split_sse_events`), so the closing brace is the boundary and not
    /// the blank line after it.
    #[test]
    fn a_stream_cut_at_any_byte_is_complete_exactly_from_its_final_event_on() {
        let anthropic = [OPENING, OPEN_DELTA, FINAL_DELTA, STOP].concat();
        let anthropic_boundary = OPENING.len() + OPEN_DELTA.len() + FINAL_DELTA.trim_end().len();
        let usage_chunk =
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":5}}\n\n";
        let content = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"},\"finish_reason\":null}],\"usage\":null}\n\n";
        let openai = [content, usage_chunk, DONE].concat();
        let openai_boundary = content.len() + usage_chunk.trim_end().len();
        for (stream, boundary) in [(anthropic, anthropic_boundary), (openai, openai_boundary)] {
            for cut in 0..=stream.len() {
                let mut p = UsageParser::new();
                p.feed(&stream.as_bytes()[..cut]);
                assert_eq!(p.finish().complete, cut >= boundary, "cut at byte {cut}");
            }
        }
    }

    /// The stub writes its slot the way the network path does: the usage it read says for
    /// itself, and the usage it declares is whole.
    #[tokio::test]
    async fn the_stub_says_what_it_read_and_its_declared_usage_is_whole() {
        for (body, want) in [
            (r#"{"choices":[]}"#, true),
            (r#"{"usage":{"input_tokens":3}}"#, true),
            ("data: {\"usage\":{\"input_tokens\":3}}\n\n", false),
        ] {
            let stub = StubProvider {
                body_override: Some(body.to_string()),
                ..Default::default()
            };
            let resp = stub.send(HeaderMap::new(), Bytes::new()).await.unwrap();
            let _: Vec<_> = resp.body.collect().await;
            let got = resp.usage.lock().unwrap().clone().unwrap();
            assert_eq!(got.complete, want, "{body}");
        }
    }
}
