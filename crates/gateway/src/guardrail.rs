//! Amazon Bedrock Guardrails on the Converse door (docs/29, section 17).
//!
//! The operator names one guardrail by id and numeric version. The door writes
//! it into every `Converse` and `ConverseStream` call with the trace on,
//! reserves the most it can charge beside the tokens before the call, and
//! settles it from the usage the trace reports, as its own cost row.
//!
//! The trace carries matched values and blocked model output. Nothing here logs
//! any of it, and it reaches a caller only when the operator allows it and the
//! caller asked for it.

use crate::converse::ConverseError;
use crate::eventstream::{encode_event, FrameDecoder};
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex};
use tokenfuse_core::Microusd;

/// Prices in microdollars per 1,000 text units, from the vendor's page
/// (aws.amazon.com/bedrock/pricing). A text unit is up to 1,000 characters.
pub const CONTENT_FILTERS_PER_1000: i64 = 150_000;
pub const DENIED_TOPICS_PER_1000: i64 = 150_000;
pub const SENSITIVE_INFORMATION_PER_1000: i64 = 100_000;
pub const CONTEXTUAL_GROUNDING_PER_1000: i64 = 100_000;
pub const AUTOMATED_REASONING_PER_1000_PER_POLICY: i64 = 170_000;
/// Per image unit processed by the content filters.
pub const CONTENT_FILTER_PER_IMAGE: i64 = 750;
/// Characters in one text unit.
pub const CHARS_PER_TEXT_UNIT: u64 = 1_000;
/// The day the prices above were read from the vendor's page. They are compiled
/// in: a price change is a new release.
pub const PRICES_AS_OF: &str = "2026-12-23";
/// The Automated Reasoning policies the reservation assumes: one guardrail
/// holds at most this many.
const RESERVED_REASONING_POLICIES: i64 = 2;

/// The policies the reservation assumes the guardrail runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policies {
    pub content: bool,
    pub topic: bool,
    pub sensitive_information: bool,
    pub contextual_grounding: bool,
    pub automated_reasoning: bool,
}

impl Policies {
    pub const ALL: Policies = Policies {
        content: true,
        topic: true,
        sensitive_information: true,
        contextual_grounding: true,
        automated_reasoning: true,
    };

    const NONE: Policies = Policies {
        content: false,
        topic: false,
        sensitive_information: false,
        contextual_grounding: false,
        automated_reasoning: false,
    };

    fn per_1000_units(&self) -> i64 {
        let mut p = 0;
        if self.content {
            p += CONTENT_FILTERS_PER_1000;
        }
        if self.topic {
            p += DENIED_TOPICS_PER_1000;
        }
        if self.sensitive_information {
            p += SENSITIVE_INFORMATION_PER_1000;
        }
        if self.contextual_grounding {
            p += CONTEXTUAL_GROUNDING_PER_1000;
        }
        if self.automated_reasoning {
            p += AUTOMATED_REASONING_PER_1000_PER_POLICY * RESERVED_REASONING_POLICIES;
        }
        p
    }
}

/// The operator's guardrail, written into every call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guardrail {
    pub identifier: String,
    pub version: String,
    pub stream_async: bool,
    pub allow_guard_content: bool,
    /// The operator lets a caller who asks for the trace have it. Bedrock puts
    /// the values from before masking in it.
    pub allow_trace: bool,
    pub policies: Policies,
}

fn is_lower_alnum(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// A guardrail id, or a guardrail ARN, as the API reference spells them.
fn is_identifier(s: &str) -> bool {
    if is_lower_alnum(s) {
        return true;
    }
    let parts: Vec<&str> = s.split(':').collect();
    let &[arn, partition, service, region, account, resource] = parts.as_slice() else {
        return false;
    };
    arn == "arn"
        && (partition == "aws" || partition.starts_with("aws-"))
        && service == "bedrock"
        && !region.is_empty()
        && region.len() <= 20
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && resource
            .strip_prefix("guardrail/")
            .is_some_and(is_lower_alnum)
}

/// A published version. `DRAFT` is not one: it changes under the same name, so
/// nothing priced or judged against it stays true.
fn is_numeric_version(s: &str) -> bool {
    !s.is_empty() && s.len() <= 8 && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit())
}

fn refused(why: &str) -> ConverseError {
    ConverseError::validation(format!("request member `guardrailConfig` {why}"))
}

impl Guardrail {
    pub fn new(identifier: &str, version: &str) -> Self {
        Guardrail {
            identifier: identifier.to_string(),
            version: version.to_string(),
            stream_async: false,
            allow_guard_content: false,
            allow_trace: false,
            policies: Policies::ALL,
        }
    }

    /// `TOKENFUSE_CONVERSE_GUARDRAIL`, `..._GUARD_CONTENT`,
    /// `..._GUARDRAIL_STREAM_MODE` and `..._GUARDRAIL_POLICIES`, as the
    /// environment holds them. A value it cannot read is an error, and so is a
    /// companion setting with no guardrail to apply to.
    pub fn from_env_values(
        spec: Option<&str>,
        guard_content: Option<&str>,
        stream_mode: Option<&str>,
        policies: Option<&str>,
        caller_trace: Option<&str>,
    ) -> Result<Option<Self>, String> {
        let Some(spec) = spec else {
            if guard_content.is_some()
                || stream_mode.is_some()
                || policies.is_some()
                || caller_trace.is_some()
            {
                return Err(
                    "TOKENFUSE_CONVERSE_GUARD_CONTENT, TOKENFUSE_CONVERSE_GUARDRAIL_STREAM_MODE, \
                     TOKENFUSE_CONVERSE_GUARDRAIL_POLICIES and TOKENFUSE_CONVERSE_GUARDRAIL_TRACE \
                     need TOKENFUSE_CONVERSE_GUARDRAIL"
                        .to_string(),
                );
            }
            return Ok(None);
        };
        // An ARN carries colons, so the version is what follows the last one.
        let parsed = spec
            .trim()
            .rsplit_once(':')
            .filter(|(id, v)| is_identifier(id) && is_numeric_version(v));
        let Some((identifier, version)) = parsed else {
            return Err(format!(
                "TOKENFUSE_CONVERSE_GUARDRAIL={spec:?} is not <guardrail id or ARN>:<version>, \
                 with a published numeric version (DRAFT is not accepted)"
            ));
        };
        let mut g = Guardrail::new(identifier, version);
        g.allow_guard_content = match guard_content.map(str::trim) {
            None => false,
            Some("allow") => true,
            Some(v) => {
                return Err(format!(
                    "TOKENFUSE_CONVERSE_GUARD_CONTENT={v:?} is not \"allow\""
                ))
            }
        };
        g.allow_trace = match caller_trace.map(str::trim) {
            None => false,
            Some("allow") => true,
            Some(v) => {
                return Err(format!(
                    "TOKENFUSE_CONVERSE_GUARDRAIL_TRACE={v:?} is not \"allow\""
                ))
            }
        };
        g.stream_async = match stream_mode.map(str::trim) {
            None | Some("sync") => false,
            Some("async") => true,
            Some(v) => {
                return Err(format!(
                    "TOKENFUSE_CONVERSE_GUARDRAIL_STREAM_MODE={v:?} is not \"sync\" or \"async\""
                ))
            }
        };
        if let Some(list) = policies {
            let mut p = Policies::NONE;
            for name in list.split(',').map(str::trim) {
                match name {
                    "content" => p.content = true,
                    "topic" => p.topic = true,
                    "sensitive_information" => p.sensitive_information = true,
                    "contextual_grounding" => p.contextual_grounding = true,
                    "automated_reasoning" => p.automated_reasoning = true,
                    _ => {
                        return Err(format!(
                            "TOKENFUSE_CONVERSE_GUARDRAIL_POLICIES names {name:?}; the names are \
                             content, topic, sensitive_information, contextual_grounding and \
                             automated_reasoning"
                        ))
                    }
                }
            }
            g.policies = p;
        }
        Ok(Some(g))
    }

    /// The five guardrail settings as `get` holds them.
    pub fn from_env(
        get: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Result<Option<Self>, String> {
        // A value that is not UTF-8 is a setting nobody can read, never an
        // unset one: it would switch the guardrail off without a word.
        let v = |name: &str| match get(name).map(std::ffi::OsString::into_string) {
            None => Ok(None),
            Some(Ok(v)) => Ok(Some(v)),
            Some(Err(_)) => Err(format!("{name} is not UTF-8 text")),
        };
        Self::from_env_values(
            v("TOKENFUSE_CONVERSE_GUARDRAIL")?.as_deref(),
            v("TOKENFUSE_CONVERSE_GUARD_CONTENT")?.as_deref(),
            v("TOKENFUSE_CONVERSE_GUARDRAIL_STREAM_MODE")?.as_deref(),
            v("TOKENFUSE_CONVERSE_GUARDRAIL_POLICIES")?.as_deref(),
            v("TOKENFUSE_CONVERSE_GUARDRAIL_TRACE")?.as_deref(),
        )
    }

    fn stream_mode(&self) -> &'static str {
        if self.stream_async {
            "async"
        } else {
            "sync"
        }
    }

    /// Check a caller's own `guardrailConfig`: it must name the operator's
    /// pair and nothing that changes what the operator set. Returns the trace
    /// level to send, if the caller asked for the trace.
    pub fn check_caller(
        &self,
        v: &Value,
        stream: bool,
    ) -> Result<Option<&'static str>, ConverseError> {
        let Some(o) = v.as_object() else {
            return Err(refused("must be an object"));
        };
        let known = |k: &str| {
            matches!(k, "guardrailIdentifier" | "guardrailVersion" | "trace")
                || (stream && k == "streamProcessingMode")
        };
        if !o.keys().all(|k| known(k)) {
            return Err(refused("has a member this door does not accept"));
        }
        let text = |k: &str| o.get(k).and_then(Value::as_str);
        if text("guardrailIdentifier") != Some(self.identifier.as_str())
            || text("guardrailVersion") != Some(self.version.as_str())
        {
            return Err(refused(
                "must name the guardrail and version the operator set",
            ));
        }
        if o.contains_key("streamProcessingMode")
            && text("streamProcessingMode") != Some(self.stream_mode())
        {
            return Err(refused(
                "must not change the stream processing mode the operator set",
            ));
        }
        match o.get("trace").map(Value::as_str) {
            None | Some(Some("disabled")) => Ok(None),
            Some(Some("enabled")) => Ok(Some("enabled")),
            Some(Some("enabled_full")) => Ok(Some("enabled_full")),
            _ => Err(refused("has a `trace` that is not a trace setting")),
        }
    }

    /// The `guardrailConfig` the gateway writes. The trace is always on: the
    /// bill is read from it.
    pub fn config_value(&self, trace: Option<&str>, stream: bool) -> Value {
        let mut c = json!({
            "guardrailIdentifier": self.identifier,
            "guardrailVersion": self.version,
            // A caller's level goes on only when the caller may have the trace:
            // otherwise Bedrock is asked for no more than the bill needs.
            "trace": trace.filter(|_| self.allow_trace).unwrap_or("enabled"),
        });
        if stream {
            c["streamProcessingMode"] = json!(self.stream_mode());
        }
        c
    }

    /// What is held for the guardrail before the call: every character it reads
    /// on the way in, and the output ceiling on the way out (`maxTokens` times
    /// the characters a token is taken to stand for), in whole text units, at
    /// every policy it may run. An estimate, not an upper bound: a token can
    /// stand for more characters, and an answer whose trace is whole is charged
    /// what the trace reports, above the hold too.
    pub fn reservation(&self, request: &Value, max_tokens: u64) -> Microusd {
        let mut read = Read::default();
        if let Some(system) = request.get("system").and_then(Value::as_array) {
            system.iter().for_each(|b| read.block(b));
        }
        if let Some(messages) = request.get("messages").and_then(Value::as_array) {
            for m in messages {
                if let Some(content) = m.get("content").and_then(Value::as_array) {
                    content.iter().for_each(|b| read.block(b));
                }
            }
        }
        let output = max_tokens.saturating_mul(crate::estimate::CHARS_PER_TOKEN);
        let units = read
            .chars
            .div_ceil(CHARS_PER_TEXT_UNIT)
            .saturating_add(output.div_ceil(CHARS_PER_TEXT_UNIT));
        let images = if self.policies.content {
            read.images
        } else {
            0
        };
        let text = i64::try_from(units)
            .unwrap_or(i64::MAX)
            .saturating_mul(self.policies.per_1000_units())
            / 1_000;
        let image = i64::try_from(images)
            .unwrap_or(i64::MAX)
            .saturating_mul(CONTENT_FILTER_PER_IMAGE);
        Microusd(text.saturating_add(image))
    }
}

/// What a request puts in front of the guardrail. Tool results, tool inputs
/// and tool definitions are not evaluated by the service.
#[derive(Default)]
struct Read {
    chars: u64,
    images: u64,
}

impl Read {
    fn text(&mut self, v: Option<&Value>) {
        if let Some(s) = v.and_then(Value::as_str) {
            self.chars = self.chars.saturating_add(s.chars().count() as u64);
        }
    }

    fn block(&mut self, b: &Value) {
        self.text(b.get("text"));
        if let Some(g) = b.get("guardContent") {
            self.text(g.get("text").and_then(|t| t.get("text")));
            if g.get("image").is_some() {
                self.images += 1;
            }
        }
        if b.get("image").is_some() {
            self.images += 1;
        }
        self.text(
            b.get("reasoningContent")
                .and_then(|r| r.get("reasoningText"))
                .and_then(|r| r.get("text")),
        );
        if let Some(parts) = b
            .get("citationsContent")
            .and_then(|c| c.get("content"))
            .and_then(Value::as_array)
        {
            parts.iter().for_each(|p| self.text(p.get("text")));
        }
        if let Some(source) = b.get("document").and_then(|d| d.get("source")) {
            self.text(source.get("text"));
            if let Some(parts) = source.get("content").and_then(Value::as_array) {
                parts.iter().for_each(|p| self.text(p.get("text")));
            }
            // A binary document's characters are not known here: its decoded
            // length bounds them.
            if let Some(b64) = source.get("bytes").and_then(Value::as_str) {
                self.chars = self.chars.saturating_add(b64.len() as u64 / 4 * 3);
            }
        }
    }
}

/// How one call's guardrail cost settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settled {
    pub cost: Microusd,
    /// The trace could not be read in full, so the reservation stands.
    pub estimated: bool,
    /// The guardrail stopped the input: Bedrock billed no tokens.
    pub input_blocked: bool,
    /// The guardrail acted: the answer stopped with `guardrail_intervened`.
    pub intervened: bool,
}

#[derive(Default)]
struct Seen {
    decoder: FrameDecoder,
    /// The units the trace priced, and whether it was whole.
    trace: Option<(i64, bool)>,
    has_output_side: bool,
    /// The answer holds a tool call.
    wrote_tool_use: bool,
    /// The answer holds something else, or something this build cannot tell.
    wrote_other: bool,
    stopped_for_tool: bool,
    intervened: bool,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
}

/// One call's guardrail: what was reserved, and what the answer said. It is
/// also what keeps the trace from a caller who did not ask for it.
pub struct Meter {
    reserve: Microusd,
    strip: bool,
    seen: Mutex<Seen>,
}

/// Price the usage of one assessment. `false` means part of it could not be
/// read, and what was read is a lower bound.
fn price_assessment(a: &Value) -> (i64, bool) {
    let Some(usage) = a
        .get("invocationMetrics")
        .and_then(|m| m.get("usage"))
        .and_then(Value::as_object)
    else {
        return (0, false);
    };
    let mut whole = true;
    let mut required = |name: &str| match usage.get(name).and_then(Value::as_u64) {
        Some(n) => i64::try_from(n).unwrap_or(i64::MAX),
        None => {
            whole = false;
            0
        }
    };
    let content = required("contentPolicyUnits");
    let topic = required("topicPolicyUnits");
    let pii = required("sensitiveInformationPolicyUnits");
    let grounding = required("contextualGroundingPolicyUnits");
    required("wordPolicyUnits");
    required("sensitiveInformationPolicyFreeUnits");
    let mut optional = |name: &str| match usage.get(name) {
        None => 0,
        Some(v) => match v.as_u64() {
            Some(n) => i64::try_from(n).unwrap_or(i64::MAX),
            None => {
                whole = false;
                0
            }
        },
    };
    let reasoning = optional("automatedReasoningPolicyUnits");
    let policies = optional("automatedReasoningPolicies");
    let images = optional("contentPolicyImageUnits");
    // Reasoning units with no policy count: the price is per policy.
    if reasoning > 0 && policies == 0 {
        whole = false;
    }
    const KNOWN: [&str; 9] = [
        "contentPolicyUnits",
        "topicPolicyUnits",
        "sensitiveInformationPolicyUnits",
        "contextualGroundingPolicyUnits",
        "wordPolicyUnits",
        "sensitiveInformationPolicyFreeUnits",
        "automatedReasoningPolicyUnits",
        "automatedReasoningPolicies",
        "contentPolicyImageUnits",
    ];
    // A unit kind this build has no price for.
    if usage
        .iter()
        .any(|(k, v)| !KNOWN.contains(&k.as_str()) && v.as_u64() != Some(0))
    {
        whole = false;
    }
    let text = [
        (content, CONTENT_FILTERS_PER_1000),
        (topic, DENIED_TOPICS_PER_1000),
        (pii, SENSITIVE_INFORMATION_PER_1000),
        (grounding, CONTEXTUAL_GROUNDING_PER_1000),
        (
            reasoning.saturating_mul(policies.max(1)),
            AUTOMATED_REASONING_PER_1000_PER_POLICY,
        ),
    ]
    .iter()
    .fold(0i64, |sum, (units, per_1000)| {
        sum.saturating_add(units.saturating_mul(*per_1000) / 1_000)
    });
    let cost = text.saturating_add(images.saturating_mul(CONTENT_FILTER_PER_IMAGE));
    (cost, whole)
}

impl Seen {
    /// Note one block of the answer, or the start or a delta of one: an object
    /// whose only member is `toolUse`, or anything else.
    fn wrote(&mut self, block: Option<&Value>) {
        let tool = block
            .and_then(Value::as_object)
            .is_some_and(|b| b.len() == 1 && b.contains_key("toolUse"));
        if tool {
            self.wrote_tool_use = true;
        } else {
            self.wrote_other = true;
        }
    }

    /// Bedrock does not evaluate the arguments a model writes for a tool, so an
    /// answer of tool use alone has no output assessment and no more to charge.
    fn nothing_to_judge(&self) -> bool {
        self.wrote_tool_use && !self.wrote_other && self.stopped_for_tool
    }

    fn absorb(&mut self, v: &Value) {
        match v.get("stopReason").and_then(Value::as_str) {
            Some("guardrail_intervened") => self.intervened = true,
            Some("tool_use") => self.stopped_for_tool = true,
            _ => {}
        }
        if let Some(output) = v.get("output") {
            match output
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(Value::as_array)
            {
                Some(blocks) => blocks.iter().for_each(|b| self.wrote(Some(b))),
                None => self.wrote_other = true,
            }
        }
        if let Some(usage) = v.get("usage") {
            self.input_tokens = usage.get("inputTokens").and_then(Value::as_u64);
            self.output_tokens = usage.get("outputTokens").and_then(Value::as_u64);
        }
        let Some(guard) = v.get("trace").and_then(|t| t.get("guardrail")) else {
            return;
        };
        // A member this build does not know may hold assessments it would not price.
        const MEMBERS: [&str; 4] = [
            "actionReason",
            "inputAssessment",
            "modelOutput",
            "outputAssessments",
        ];
        let known = guard
            .as_object()
            .is_some_and(|m| m.keys().all(|k| MEMBERS.contains(&k.as_str())));
        let inputs: Vec<&Value> = guard
            .get("inputAssessment")
            .and_then(Value::as_object)
            .map(|m| m.values().collect())
            .unwrap_or_default();
        let mut whole = known && !inputs.is_empty();
        let mut outputs: Vec<&Value> = Vec::new();
        match guard.get("outputAssessments") {
            None => {}
            Some(Value::Object(m)) => {
                for list in m.values() {
                    match list.as_array() {
                        Some(a) => outputs.extend(a),
                        None => whole = false,
                    }
                }
            }
            Some(_) => whole = false,
        }
        self.has_output_side |= !outputs.is_empty();
        let mut cost = 0i64;
        for a in inputs.into_iter().chain(outputs) {
            let (c, ok) = price_assessment(a);
            cost = cost.saturating_add(c);
            whole &= ok;
        }
        // A second trace in one answer is added to the first, never put in its place.
        let (held, held_whole) = self.trace.unwrap_or((0, true));
        self.trace = Some((held.saturating_add(cost), held_whole && whole));
    }
}

/// Take the guardrail's part out of a trace; `true` if there was one.
fn remove_guardrail_trace(o: &mut Map<String, Value>) -> bool {
    let Some(trace) = o.get_mut("trace") else {
        return false;
    };
    let Some(members) = trace.as_object_mut() else {
        o.remove("trace");
        return true;
    };
    let removed = members.remove("guardrail").is_some();
    if members.is_empty() {
        o.remove("trace");
    }
    removed
}

impl Meter {
    /// `strip` is true when the caller did not ask for the trace.
    pub fn new(reserve: Microusd, strip: bool) -> Arc<Self> {
        Arc::new(Meter {
            reserve,
            strip,
            seen: Mutex::new(Seen::default()),
        })
    }

    pub fn reserve(&self) -> Microusd {
        self.reserve
    }

    /// Read a buffered answer. Returns what to relay, or `None` when the trace
    /// must be withheld and the body cannot be read to withhold it.
    pub fn read_answer(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let Ok(mut v) = serde_json::from_slice::<Value>(bytes) else {
            return (!self.strip).then(|| bytes.to_vec());
        };
        self.seen.lock().unwrap().absorb(&v);
        if self.strip && v.as_object_mut().is_some_and(remove_guardrail_trace) {
            return serde_json::to_vec(&v).ok();
        }
        Some(bytes.to_vec())
    }

    /// Read a piece of an event stream and return the frames to relay. A frame
    /// whose trace must be withheld is written again without it; one that
    /// cannot be read to withhold it is not relayed.
    pub fn read_frames(&self, chunk: &[u8]) -> Vec<u8> {
        let mut seen = self.seen.lock().unwrap();
        // Only whole, verified frames arrive here (`ConverseTap` ends the body at
        // a damaged one), so this decoder cannot fail.
        let decoded = seen.decoder.push(chunk);
        let mut out = Vec::with_capacity(chunk.len());
        for frame in decoded.frames {
            let kind = frame.event_type.as_deref();
            if !matches!(kind, Some("metadata" | "messageStop")) {
                let part = match kind {
                    Some("messageStart" | "contentBlockStop") => None,
                    Some("contentBlockStart") => Some("start"),
                    Some("contentBlockDelta") => Some("delta"),
                    _ => Some(""),
                };
                if let Some(part) = part {
                    let v = serde_json::from_slice::<Value>(&frame.payload).ok();
                    seen.wrote(v.as_ref().and_then(|v| v.get(part)));
                }
                out.extend_from_slice(&frame.raw);
                continue;
            }
            let Ok(mut v) = serde_json::from_slice::<Value>(&frame.payload) else {
                if !(self.strip && kind == Some("metadata")) {
                    out.extend_from_slice(&frame.raw);
                }
                continue;
            };
            seen.absorb(&v);
            if self.strip && v.as_object_mut().is_some_and(remove_guardrail_trace) {
                let kind = kind.unwrap_or("metadata");
                out.extend(encode_event(kind, v.to_string().as_bytes()));
            } else {
                out.extend_from_slice(&frame.raw);
            }
        }
        out
    }

    /// What the guardrail is charged for a call the service answered.
    pub fn settle(&self) -> Settled {
        let seen = self.seen.lock().unwrap();
        let input_blocked =
            seen.intervened && seen.input_tokens == Some(0) && seen.output_tokens == Some(0);
        let output_judged =
            seen.output_tokens == Some(0) || seen.has_output_side || seen.nothing_to_judge();
        match seen.trace {
            Some((cost, true)) if output_judged => Settled {
                cost: Microusd(cost),
                estimated: false,
                input_blocked,
                intervened: seen.intervened,
            },
            partial => Settled {
                cost: Microusd(self.reserve.0.max(partial.map_or(0, |(c, _)| c))),
                estimated: true,
                input_blocked,
                intervened: seen.intervened,
            },
        }
    }
}
