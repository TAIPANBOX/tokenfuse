//! Invariant 104: a streamed answer's tool calls are judged as a buffered
//! answer's are.
//!
//! Measured 2026-10-14 on a router agent through the OpenAI door: the agent
//! streams, the run already carried `suspected_injection` and `unclassified`,
//! the starter rule denies `write` after either, and a `write_file` call the
//! model asked for reached the agent and ran (trace `allow`, nothing blocked).
//! The buffered path judges the model's tool calls (`proxy::buffered_managed`);
//! the streamed path passed every byte through, so the judgement never applied
//! to an agent that streams, which is most of them.
//!
//! [`ToolCallHold`] sits between the provider's stream and the caller. It
//! splits the bytes into server-sent events by the event-stream grammar and
//! forwards each event as soon as it is complete, until an event opens a tool
//! call: an Anthropic `content_block_start` whose block is a `tool_use`, or an
//! OpenAI chunk carrying `choices[].delta.tool_calls`. From that event on it
//! holds everything until the provider's stream ends, collecting the tool
//! names the held events carry. The caller of [`ToolCallHold::finish`] judges
//! those names exactly as the buffered path judges a complete answer
//! (`taint::tool_names_in` over the same shapes, then `taint::evaluate`) and
//! either releases the held bytes unchanged or replaces them with one error
//! event. Text that came before the first tool call has already streamed.
//!
//! Holding to the end of the provider's stream, not to the end of each tool
//! call, is deliberate: a client cannot run a tool call before its arguments
//! are complete, the usage the settlement reads arrives last on both wires,
//! and judging every name of the answer together is what the buffered path
//! does. `@claude` 2026-10-14.
//!
//! Every event is forwarded byte for byte as the provider sent it; the only
//! change to a stream is the delay on the held part and, on a refusal, the
//! replacement.
//!
//! What cannot be read is not passed as if it carried nothing. From an event
//! whose data is no JSON, or a line that is none of an event stream, everything
//! is held to the end and judged as a call nobody named beside the calls that
//! could be read. A body that is not an event stream is held whole and read as
//! one document when it ends, as the answer to a call that was not streamed is
//! ([`read_answer`], [`asked_by`]).

use std::collections::BTreeMap;

use serde_json::Value;
use tokenfuse_core::taint::{self, ToolArgs, ToolCall};

/// One JSON document a provider answered with, or `None` when nobody can read it. Two
/// faults of a text are no reason to give up on it, because clients read past both: bytes
/// that are no UTF-8, and half of a surrogate pair, which is how some servers cut an emoji
/// between two events. Each is read as U+FFFD.
pub(crate) fn read_answer(bytes: &[u8]) -> Option<Value> {
    let text = String::from_utf8_lossy(bytes);
    read_document(text.strip_prefix('\u{feff}').unwrap_or(&text))
}

fn read_document(text: &str) -> Option<Value> {
    if let Ok(read) = serde_json::from_str(text) {
        return Some(read);
    }
    serde_json::from_str(&without_half_pairs(text)?).ok()
}

/// `text` with every escaped half of a surrogate pair that stands alone written as
/// `\ufffd`, or `None` when it has none.
fn without_half_pairs(text: &str) -> Option<String> {
    let unit = |at: usize| {
        let escape = text.as_bytes().get(at..at + 6)?;
        let digits = std::str::from_utf8(escape.strip_prefix(b"\\u")?).ok()?;
        u32::from_str_radix(digits, 16).ok()
    };
    let mut whole = String::new();
    let (mut copied, mut at) = (0, 0);
    while let Some(found) = text.as_bytes()[at..].iter().position(|b| *b == b'\\') {
        at += found;
        match unit(at) {
            Some(0xD800..=0xDBFF) if matches!(unit(at + 6), Some(0xDC00..=0xDFFF)) => at += 12,
            Some(0xD800..=0xDFFF) => {
                whole.push_str(&text[copied..at]);
                whole.push_str("\\ufffd");
                at += 6;
                copied = at;
            }
            Some(_) => at += 6,
            // Another escape: the byte after the backslash is a part of it.
            None => at += 2,
        }
        if at >= text.len() {
            break;
        }
    }
    if copied == 0 {
        return None;
    }
    whole.push_str(&text[copied..]);
    Some(whole)
}

/// The tools a whole answer asks for, and the calls. An answer nobody could read may still
/// be a call that a client reads and runs, so it is one: named by nobody, carrying text
/// nobody read. No policy names it, so it is refused after untrusted input.
pub(crate) fn asked_by(answer: Option<&Value>) -> (Vec<String>, Vec<ToolCall>) {
    match answer {
        Some(answer) => (taint::tool_names_in(answer), taint::tool_calls_in(answer)),
        None => (vec![String::new()], vec![nobodys_call()]),
    }
}

fn nobodys_call() -> ToolCall {
    ToolCall {
        name: String::new(),
        args: ToolArgs::OverCap,
    }
}

/// Whether a Converse event of this kind can carry no part of a tool call.
fn carries_no_call(kind: &str) -> bool {
    matches!(
        kind,
        "messageStart" | "contentBlockStop" | "messageStop" | "metadata"
    )
}

/// What [`ToolCallHold::finish`] hands back.
#[derive(Debug, Default, PartialEq)]
pub struct Held {
    /// The bytes after the last complete event, when no tool call was ever
    /// opened: safe to forward as they are.
    pub tail: Vec<u8>,
    /// Every event from the first one that opened a tool call to the end of
    /// the stream, in order, byte for byte.
    pub held: Vec<u8>,
    /// The tool names the held events carry, as `taint::tool_names_in` reads
    /// them from a buffered answer of the same shape.
    pub tools: Vec<String>,
    /// The same calls with their arguments: each call's fragments joined under
    /// `taint::TOOL_ARGUMENTS_CAP_BYTES` and read by `taint::ToolArgs::from_raw`,
    /// so the streamed answer is judged on what each call carries, as the
    /// buffered one is (invariant 121).
    pub calls: Vec<tokenfuse_core::taint::ToolCall>,
    /// The tools the provider ran that [`ToolCallHold::take_provider_tools`] had not
    /// already handed over, as `taint::provider_tools_in` reads them from a buffered
    /// answer (invariant 143). Their events are forwarded and never held: nothing
    /// about one of these can be refused, because it already happened.
    pub provider_tools: Vec<String>,
    /// Something held could not be read, so `calls` has one that nobody named.
    pub unread: bool,
}

/// The stream-side half of invariant 104. See the module documentation.
#[derive(Debug, Default)]
pub struct ToolCallHold {
    /// Bytes not yet part of a complete event.
    buf: Vec<u8>,
    /// Where the scan of `buf` for an event boundary resumes, and where the
    /// line being scanned began, so a long event split over many chunks is
    /// scanned once rather than from the start on every chunk.
    scan_pos: usize,
    line_start: usize,
    holding: bool,
    held: Vec<u8>,
    /// Anthropic `tool_use` blocks, as each `content_block_start` opened them,
    /// with the `input_json_delta` fragments that followed on the same index.
    anthropic_blocks: Vec<AnthropicCall>,
    /// Blocks recording a tool the provider ran, opened the same way.
    provider_blocks: Vec<serde_json::Value>,
    /// `url_citation` annotations an OpenAI delta carried: that wire's record of the
    /// same thing, with no block to open.
    openai_citations: Vec<serde_json::Value>,
    /// OpenAI tool calls by (choice index, tool call index): the id, the name
    /// as its fragments arrived (a provider may split a name; OpenAI sends it
    /// whole in the first delta), and the arguments as their fragments arrived.
    /// The third member is the shape (`taint::SHAPE_*`): an entry carrying both a
    /// `function` and a `custom` object is two calls, each judged.
    openai_calls: BTreeMap<(u64, u64, u8), OpenAiCall>,
    /// Set for an event-stream body (Bedrock ConverseStream): the frames are the
    /// boundaries, and each frame's event is read as the Anthropic event it maps
    /// to (`converse::event_view`).
    frames: Option<crate::eventstream::FrameDecoder>,
    /// A line that is not blank has been read, so it is known what the body is.
    begun: bool,
    /// The body is not an event stream, so it is read when it ends.
    whole: bool,
    /// See [`Held::unread`].
    unread: bool,
}

/// One Anthropic `tool_use` block being held.
#[derive(Debug, Default)]
struct AnthropicCall {
    /// The `index` its `content_block_start` named, absent when it named none.
    index: Option<u64>,
    block: serde_json::Value,
    args: Fragments,
}

/// One OpenAI tool call being held.
#[derive(Debug, Default)]
struct OpenAiCall {
    id: Option<String>,
    name: String,
    /// The arguments as the deltas built them.
    args: Fragments,
    /// What each closing `message` stated for this call, every one kept: its
    /// name and its arguments, each a whole statement. A client may assemble the
    /// deltas or any message, so every distinct statement is judged and none
    /// replaces another.
    stated: Vec<Stated>,
    /// More than [`MAX_STATEMENTS_PER_CALL`] messages stated this call; the rest
    /// were not kept, and the call is judged as over the cap as well.
    too_many_statements: bool,
    /// A delta carried an entry in a shape that names no tool and carries no
    /// arguments (neither `function` nor `custom`). It is still a call a client
    /// may run, so it is judged under the empty name, as the buffered path
    /// judges it (invariant 160).
    opaque: bool,
    /// The call is a `custom` tool's, whose `input` is free text by design.
    free_text: bool,
}

/// The most `message` statements of one call the hold keeps. A stream carrying
/// more is unusual and is judged fail-closed rather than in full, so the work
/// of judging every name with every argument text stays bounded.
const MAX_STATEMENTS_PER_CALL: usize = 16;

/// One `message`'s statement of a call: the name and the arguments it carried.
#[derive(Debug, Default)]
struct Stated {
    name: Option<String>,
    args: Option<Fragments>,
}

/// A call's argument fragments, joined until they pass
/// `taint::TOOL_ARGUMENTS_CAP_BYTES`, then dropped and remembered as over the
/// cap: what is held for judging is bounded per call, and a call over the cap
/// is never judged on a prefix.
#[derive(Debug, Default)]
struct Fragments {
    text: String,
    over: bool,
}

impl Fragments {
    fn push(&mut self, part: &str) {
        if self.over {
            return;
        }
        if self.text.len() + part.len() > tokenfuse_core::taint::TOOL_ARGUMENTS_CAP_BYTES {
            self.over = true;
            self.text = String::new();
            return;
        }
        self.text.push_str(part);
    }

    fn read(&self) -> tokenfuse_core::taint::ToolArgs {
        if self.over {
            tokenfuse_core::taint::ToolArgs::OverCap
        } else {
            tokenfuse_core::taint::ToolArgs::from_raw(&self.text)
        }
    }

    /// [`Self::read`], or for a call whose arguments are free text by design
    /// (a `custom` tool's `input`), the text read as a string, as the buffered
    /// path reads it (`taint::OpenAiCall::tool_args`).
    fn read_as(&self, free_text: bool) -> tokenfuse_core::taint::ToolArgs {
        use tokenfuse_core::taint::ToolArgs;
        if !free_text || self.over {
            return self.read();
        }
        if self.text.is_empty() {
            return ToolArgs::Parsed(serde_json::Value::Null);
        }
        ToolArgs::from_value(&serde_json::Value::String(self.text.clone()))
    }
}

/// The key a legacy `function_call` is held under within its choice: one per
/// choice, and never an index a `tool_calls[]` entry carries in practice.
const LEGACY_CALL_INDEX: u64 = u64::MAX;

/// Record one statement of an OpenAI call from one event: a delta's fragment
/// (`side == "delta"`) or a closing message's whole statement.
fn note_openai_call(
    entry: &mut OpenAiCall,
    side: &str,
    id: Option<&str>,
    name: Option<&str>,
    args: Option<&serde_json::Value>,
) {
    let mut stated = Stated::default();
    if let Some(id) = id.filter(|i| !i.is_empty()) {
        entry.id = Some(id.to_string());
    }
    if let Some(part) = name {
        // A delta may split a name; a message states it whole, and may
        // repeat a call the deltas already named, or name another.
        if side == "message" {
            stated.name = Some(part.to_string());
        } else {
            entry.name.push_str(part);
        }
    }
    // Fragments on a delta, the whole on a message. A value that is
    // not a string is read as its JSON text, as the buffered path
    // reads it (`taint::ToolArgs::from_value`), never dropped.
    let part = match args {
        Some(serde_json::Value::String(p)) => Some(p.clone()),
        Some(serde_json::Value::Null) | None => None,
        Some(other) => Some(other.to_string()),
    };
    if let Some(part) = part {
        if side == "message" {
            stated
                .args
                .get_or_insert_with(Fragments::default)
                .push(&part);
        } else {
            entry.args.push(&part);
        }
    }
    if side == "message" {
        if entry.stated.len() < MAX_STATEMENTS_PER_CALL {
            entry.stated.push(stated);
        } else {
            entry.too_many_statements = true;
        }
    }
}

impl ToolCallHold {
    pub fn new() -> Self {
        Self::default()
    }

    /// A hold over an event-stream body (`application/vnd.amazon.eventstream`):
    /// frames are the boundaries, and each frame's event is read through
    /// `converse::event_view`.
    pub fn new_frames() -> Self {
        ToolCallHold {
            frames: Some(crate::eventstream::FrameDecoder::new()),
            ..Self::default()
        }
    }

    /// Whether a tool call has been opened and the rest is being held.
    pub fn is_holding(&self) -> bool {
        self.holding
    }

    /// Take one chunk of the provider's stream; return the bytes to forward now.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.frames.is_some() {
            return self.push_frames(chunk);
        }
        if self.whole {
            self.held.extend_from_slice(chunk);
            return Vec::new();
        }
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(end) = self.next_event_end() {
            let raw: Vec<u8> = self.buf.drain(..end).collect();
            self.scan_pos = 0;
            self.line_start = 0;
            self.route(raw, &mut out);
            if self.whole {
                self.held.append(&mut self.buf);
            }
        }
        out
    }

    /// The provider's stream ended. An unterminated final event is read like
    /// any other (a client may still dispatch it), so a tool call in it is held
    /// and named too.
    pub fn finish(mut self) -> Held {
        let mut tail = Vec::new();
        if !self.buf.is_empty() {
            let rest = std::mem::take(&mut self.buf);
            self.route(rest, &mut tail);
        }
        if self.whole {
            let answer = read_answer(&self.held);
            let (tools, calls) = asked_by(answer.as_ref());
            return Held {
                tail,
                held: self.held,
                tools,
                calls,
                provider_tools: answer
                    .as_ref()
                    .map(taint::provider_tools_in)
                    .unwrap_or_default(),
                unread: answer.is_none(),
            };
        }
        let tools = self.tool_names();
        let calls = self.tool_calls();
        let provider_tools = self.take_provider_tools();
        Held {
            tail,
            held: self.held,
            tools,
            calls,
            provider_tools,
            unread: self.unread,
        }
    }

    /// The tools the provider ran that nobody has asked about yet, as
    /// `taint::provider_tools_in` reads them.
    ///
    /// Asked after every chunk and before its bytes go out, not only at the end: a
    /// client that has the text can close the connection, the end of the stream then
    /// never comes, and a label read there would be a label that client chose to
    /// avoid.
    pub fn take_provider_tools(&mut self) -> Vec<String> {
        let blocks = std::mem::take(&mut self.provider_blocks);
        let citations = std::mem::take(&mut self.openai_citations);
        tokenfuse_core::taint::provider_tools_in(&serde_json::json!({
            "content": blocks,
            "choices": [{"message": {"annotations": citations}}],
        }))
    }

    /// The frame-mode `push`: each whole, verified frame is read and then
    /// forwarded or held as the SSE path does an event. A frame that fails its
    /// checksum ends the stream here too: nothing from it on is passed.
    fn push_frames(&mut self, chunk: &[u8]) -> Vec<u8> {
        let Some(decoder) = self.frames.as_mut() else {
            return Vec::new();
        };
        let decoded = decoder.push(chunk);
        let mut out = Vec::new();
        for frame in decoded.frames {
            let mut opens_tool = false;
            if let Some(kind) = frame.event_type.as_deref() {
                match read_answer(&frame.payload) {
                    Some(payload) => {
                        // A tool fragment of a block no start opened is held as
                        // an unnamed call, the way an unknown member is.
                        if kind == "contentBlockDelta"
                            && payload.pointer("/delta/toolUse").is_some()
                        {
                            let ix = payload.get("contentBlockIndex").and_then(|i| i.as_u64());
                            if !self.anthropic_blocks.iter().any(|c| c.index == ix) {
                                opens_tool |= self.observe(&crate::converse::unnamed_call_start(
                                    &ix.map_or(serde_json::Value::Null, |i| serde_json::json!(i)),
                                ));
                            }
                        }
                        for view in crate::converse::event_view(kind, &payload) {
                            opens_tool |= self.observe(&view);
                        }
                    }
                    None if carries_no_call(kind) => {}
                    None => opens_tool = self.nobody_can_read(),
                }
            } else if !matches!(
                frame.message_type.as_deref(),
                Some("exception") | Some("error")
            ) {
                // An event that does not say of which kind it is.
                opens_tool = self.nobody_can_read();
            }
            if self.holding || opens_tool {
                self.holding = true;
                self.held.extend_from_slice(&frame.raw);
            } else {
                out.extend_from_slice(&frame.raw);
            }
        }
        out
    }

    /// One complete event: read it, then forward it or hold it.
    fn route(&mut self, raw: Vec<u8>, out: &mut Vec<u8>) {
        let text = String::from_utf8_lossy(&raw);
        let mut text: &str = &text;
        if !self.begun {
            text = text.strip_prefix('\u{feff}').unwrap_or(text);
        }
        let read = crate::provider::split_sse_events(text);
        if !self.begun && !text.trim().is_empty() {
            self.begun = true;
            self.whole = read.stray && !read.saw_data_field;
        }
        let mut opens_tool = self.whole;
        if !self.whole {
            if read.stray {
                opens_tool = self.nobody_can_read();
            }
            for (name, data) in read.names.iter().zip(&read.events) {
                opens_tool |= self.read_event(name, data);
            }
        }
        if self.holding || opens_tool {
            self.holding = true;
            self.held.extend_from_slice(&raw);
        } else {
            out.extend_from_slice(&raw);
        }
    }

    /// Something was not read: it is held from here on, and judged as a call.
    fn nobody_can_read(&mut self) -> bool {
        self.unread = true;
        true
    }

    /// Read the data of one event named `name`, and say whether it is to be held.
    fn read_event(&mut self, name: &str, data: &str) -> bool {
        // Data over several lines is one document, and some clients read each line as one.
        let documents = match read_document(data) {
            Some(document) => Some(vec![document]),
            None => {
                let lines = data.lines().map(str::trim);
                let said = lines.filter(|line| !line.is_empty() && *line != "[DONE]");
                said.map(read_document).collect()
            }
        };
        let Some(documents) = documents else {
            return self.nobody_can_read();
        };
        let mut holds = false;
        for mut document in documents {
            holds |= self.observe(&document);
            // A client may go by the name in the event's own line.
            let opens = matches!(name, "content_block_start" | "content_block_delta");
            if let Some(members) = document.as_object_mut().filter(|_| opens) {
                if members.get("type").and_then(Value::as_str) != Some(name) {
                    members.insert("type".to_string(), Value::from(name));
                    holds |= self.observe(&document);
                }
            }
        }
        holds
    }

    /// Record the tool calls one event's data carries, on either wire, and say
    /// whether it carried any.
    fn observe(&mut self, v: &serde_json::Value) -> bool {
        let mut carried = false;
        // Anthropic: the block opens with its name; the arguments follow as
        // `input_json_delta`s on the same index, which carry no name.
        if v.get("type").and_then(|t| t.as_str()) == Some("content_block_start") {
            if let Some(block) = v.get("content_block") {
                if block.get("type").and_then(|t| t.as_str()) == Some("tool_use") {
                    self.anthropic_blocks.push(AnthropicCall {
                        index: v.get("index").and_then(|i| i.as_u64()),
                        block: block.clone(),
                        args: Fragments::default(),
                    });
                    carried = true;
                } else if tokenfuse_core::taint::is_provider_tool_block(block) {
                    self.provider_blocks.push(block.clone());
                }
            }
        }
        // The arguments: `input_json_delta` fragments on the block's index, joined
        // onto the most recent block that index opened.
        if v.get("type").and_then(|t| t.as_str()) == Some("content_block_delta") {
            let delta = v.get("delta");
            if delta.and_then(|d| d.get("type")).and_then(|t| t.as_str())
                == Some("input_json_delta")
            {
                let index = v.get("index").and_then(|i| i.as_u64());
                if let Some(part) = delta
                    .and_then(|d| d.get("partial_json"))
                    .and_then(|p| p.as_str())
                {
                    // A fragment whose index no `tool_use` block opened is joined
                    // onto the most recent block, as a tolerant client would
                    // join it, rather than dropped and the call read as clean.
                    let found = self.anthropic_blocks.iter().rposition(|c| c.index == index);
                    let at = found.or(self.anthropic_blocks.len().checked_sub(1));
                    if let Some(call) = at.and_then(|i| self.anthropic_blocks.get_mut(i)) {
                        call.args.push(part);
                    }
                }
            }
        }
        // OpenAI: `choices[].delta.tool_calls[]`, each delta naming its call by
        // `index`; the id and the name arrive first, the arguments after.
        if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
            for (pos, choice) in choices.iter().enumerate() {
                let ci = choice
                    .get("index")
                    .and_then(|i| i.as_u64())
                    .unwrap_or(pos as u64);
                // Some providers close a stream with a whole `message` rather than a
                // `delta`, and a call left unread there would reach the client unjudged.
                for side in ["delta", "message"] {
                    // A citation is a search the provider already ran: read, never held.
                    if let Some(notes) = choice
                        .get(side)
                        .and_then(|d| d.get("annotations"))
                        .and_then(|a| a.as_array())
                    {
                        self.openai_citations.extend(
                            notes
                                .iter()
                                .filter(|n| tokenfuse_core::taint::is_provider_citation(n))
                                .cloned(),
                        );
                    }
                    // A legacy `function_call` on this side: one call, read through
                    // the same reading of that wire's shapes the buffered path uses
                    // (invariant 160), so a delta in the older shape is held too.
                    if let Some(fc) = choice
                        .get(side)
                        .and_then(|d| d.get("function_call"))
                        .filter(|f| f.is_object())
                    {
                        carried = true;
                        let (name, args, _) = tokenfuse_core::taint::openai_legacy_parts(fc);
                        let entry = self
                            .openai_calls
                            .entry((ci, LEGACY_CALL_INDEX, tokenfuse_core::taint::SHAPE_FUNCTION))
                            .or_default();
                        note_openai_call(entry, side, None, name, args);
                    }
                    let Some(calls) = choice
                        .get(side)
                        .and_then(|d| d.get("tool_calls"))
                        .and_then(|t| t.as_array())
                    else {
                        continue;
                    };
                    for (k, tc) in calls.iter().enumerate() {
                        carried = true;
                        let ti = tc.get("index").and_then(|i| i.as_u64()).unwrap_or(k as u64);
                        // Every shape the entry carries (`function`, `custom`), each
                        // held as its own call, as the buffered path reads them
                        // (`taint::openai_call_parts`).
                        let id = tc.get("id").and_then(|i| i.as_str());
                        for part in tokenfuse_core::taint::openai_call_parts(tc) {
                            let entry = self.openai_calls.entry((ci, ti, part.shape)).or_default();
                            if part.name.is_none() && part.args.is_none() {
                                entry.opaque = true;
                            }
                            if part.free_text {
                                entry.free_text = true;
                            }
                            note_openai_call(entry, side, id, part.name, part.args);
                        }
                    }
                }
            }
        }
        carried
    }

    /// The names of [`Self::tool_calls`], one per call judged, so the names
    /// judged and the arguments judged are always the same calls.
    fn tool_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for c in self.tool_calls() {
            if !names.contains(&c.name) {
                names.push(c.name);
            }
        }
        names
    }

    /// The calls [`Self::tool_names`] names, in the same order and skipping the
    /// same nameless ones, each with its arguments as the fragments joined. An
    /// Anthropic block whose start already carried a whole `input` and no
    /// fragment followed is read from that `input`.
    fn tool_calls(&self) -> Vec<ToolCall> {
        let mut out = Vec::new();
        for c in &self.anthropic_blocks {
            let Some(name) = c.block.get("name").and_then(|n| n.as_str()) else {
                continue;
            };
            let args = if c.args.over || !c.args.text.is_empty() {
                c.args.read()
            } else {
                match c.block.get("input") {
                    Some(input) => ToolArgs::from_value(input),
                    None => ToolArgs::Parsed(serde_json::Value::Null),
                }
            };
            out.push(ToolCall {
                name: name.to_string(),
                args,
            });
        }
        // An OpenAI call as its deltas built it and as every closing `message`
        // stated it. A client may assemble any of these, in any combination, so
        // every distinct name the call was given is judged with every distinct
        // argument text it carried: the deltas', each message's, and all the
        // messages' joined. A call that carries arguments and was never named is
        // judged under the empty name, which no map names, so after untrusted
        // input it is refused as unclassified rather than skipped.
        for (&(ci, ti, shape), c) in &self.openai_calls {
            // A delta that carried neither object is a fragment of a call another
            // delta named in a known shape; it is its own call only when no delta
            // of that index ever named a shape.
            if shape == tokenfuse_core::taint::SHAPE_NONE
                && (self.openai_calls.contains_key(&(
                    ci,
                    ti,
                    tokenfuse_core::taint::SHAPE_FUNCTION,
                )) || self.openai_calls.contains_key(&(
                    ci,
                    ti,
                    tokenfuse_core::taint::SHAPE_CUSTOM,
                )))
            {
                continue;
            }
            let mut names: Vec<String> = Vec::new();
            for n in std::iter::once(c.name.as_str())
                .chain(c.stated.iter().filter_map(|s| s.name.as_deref()))
            {
                if !n.is_empty() && !names.iter().any(|m| m == n) {
                    names.push(n.to_string());
                }
            }
            let mut variants: Vec<ToolArgs> = Vec::new();
            let add = |a: ToolArgs, variants: &mut Vec<ToolArgs>| {
                if !variants.contains(&a) {
                    variants.push(a);
                }
            };
            let stated_args: Vec<&Fragments> =
                c.stated.iter().filter_map(|s| s.args.as_ref()).collect();
            if stated_args.is_empty() || c.args.over || !c.args.text.is_empty() {
                add(c.args.read_as(c.free_text), &mut variants);
            }
            for f in &stated_args {
                add(f.read_as(c.free_text), &mut variants);
            }
            if c.too_many_statements {
                add(ToolArgs::OverCap, &mut variants);
            }
            let all_same = stated_args
                .windows(2)
                .all(|w| w[0].text == w[1].text && w[0].over == w[1].over);
            if stated_args.len() > 1 && !all_same {
                let mut joined = Fragments::default();
                for f in &stated_args {
                    if f.over {
                        joined.over = true;
                    } else {
                        joined.push(&f.text);
                    }
                }
                add(joined.read_as(c.free_text), &mut variants);
            }
            // Statements past the cap were not kept, and the names they gave are
            // unknown: the empty name stands for them, which no map names, so after
            // untrusted input the call is refused as unclassified.
            if c.too_many_statements && !names.iter().any(|n| n.is_empty()) {
                names.push(String::new());
            }
            if names.is_empty() {
                let carries = variants
                    .iter()
                    .any(|a| *a != ToolArgs::Parsed(serde_json::Value::Null));
                if !carries && !c.opaque {
                    continue;
                }
                names.push(String::new());
            }
            for name in &names {
                for args in &variants {
                    out.push(ToolCall {
                        name: name.clone(),
                        args: args.clone(),
                    });
                }
            }
        }
        if self.unread {
            out.push(nobodys_call());
        }
        out
    }

    /// The end of the first complete event in `buf` (just past the blank line
    /// that ends it), by the event-stream grammar's line terminators: CRLF, LF
    /// or CR. A CR at the very end may be the first half of a CRLF, so the
    /// scan waits for the next byte rather than guess.
    fn next_event_end(&mut self) -> Option<usize> {
        let buf = &self.buf;
        let mut i = self.scan_pos;
        while i < buf.len() {
            let b = buf[i];
            if b != b'\n' && b != b'\r' {
                i += 1;
                continue;
            }
            let term = if b == b'\r' {
                match buf.get(i + 1) {
                    Some(b'\n') => 2,
                    Some(_) => 1,
                    None => {
                        self.scan_pos = i;
                        return None;
                    }
                }
            } else {
                1
            };
            let empty = i == self.line_start;
            i += term;
            if empty {
                return Some(i);
            }
            self.line_start = i;
        }
        self.scan_pos = i;
        None
    }
}

/// The refusal a streamed answer carries in place of a tool call the firewall
/// denied: one error event in the shape each wire's own client libraries raise
/// on mid-stream, with the fields the buffered path's `403 taint_blocked` body
/// carries. Anthropic: `event: error` with `{"type":"error","error":{...}}`.
/// OpenAI: a `data:` chunk holding `{"error":{...}}` with `message`, `code`
/// and `param` added, as the OpenAI door adds them to every refusal. The
/// stream ends after it: no `[DONE]`, no `message_stop`.
pub fn refusal_event(
    openai: bool,
    run_id: &str,
    reason: &str,
    charged: Option<tokenfuse_core::Microusd>,
) -> Vec<u8> {
    let mut error = serde_json::json!({
        "type": "taint_blocked",
        "run_id": run_id,
        "reason": reason,
        "message": reason,
        "retryable": false,
    });
    // Invariant 162: the call was settled before the refusal, and a stream's
    // headers left before the price was known, so the event names it, in the
    // format of `x-fuse-cost-usd`.
    if let (Some(cost), Some(e)) = (charged, error.as_object_mut()) {
        e.insert(
            "cost_usd".into(),
            serde_json::json!(format!("{:.6}", cost.as_usd())),
        );
    }
    if openai {
        if let Some(e) = error.as_object_mut() {
            e.insert("code".into(), serde_json::json!("taint_blocked"));
            e.insert("param".into(), serde_json::Value::Null);
        }
        format!("data: {}\n\n", serde_json::json!({ "error": error })).into_bytes()
    } else {
        format!(
            "event: error\ndata: {}\n\n",
            serde_json::json!({"type": "error", "error": error})
        )
        .into_bytes()
    }
}

/// The refusal a streamed Converse answer carries in place of a tool call the
/// firewall denied: one `validationException` frame with valid checksums, which
/// boto3 raises as an `EventStreamError`. The stream ends after it.
pub fn refusal_frame(
    run_id: &str,
    reason: &str,
    charged: Option<tokenfuse_core::Microusd>,
) -> Vec<u8> {
    let cost = charged
        .map(|c| format!(", cost_usd {:.6}", c.as_usd()))
        .unwrap_or_default();
    crate::eventstream::encode_exception(
        "validationException",
        &format!("taint_blocked: {reason} (run {run_id}{cost})"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Invariant 162: the refusal names what the call cost when the gateway
    /// knows it, on both wires, and says nothing of a price it does not know.
    #[test]
    fn a_refusal_event_names_the_price_it_was_charged() {
        for openai in [false, true] {
            let ev = String::from_utf8(refusal_event(
                openai,
                "r1",
                "tainted context [web] denies capability [write]",
                Some(tokenfuse_core::Microusd(8_657)),
            ))
            .unwrap();
            let json = ev
                .trim_end()
                .trim_start_matches("event: error\n")
                .trim_start_matches("data: ");
            let data: serde_json::Value = serde_json::from_str(json).unwrap();
            assert_eq!(data["error"]["cost_usd"], "0.008657", "{ev}");
            let unknown = String::from_utf8(refusal_event(openai, "r1", "x", None)).unwrap();
            assert!(!unknown.contains("cost_usd"), "{unknown}");
        }
    }

    /// Invariant 166: the Converse refusal is one verified `validationException`
    /// frame, it names the price the call was charged, and it says nothing of a
    /// price the gateway does not know.
    #[test]
    fn a_refusal_frame_is_one_verified_exception_that_names_the_price_it_was_charged() {
        let read = |bytes: Vec<u8>| {
            let mut d = crate::eventstream::FrameDecoder::new();
            let out = d.push(&bytes);
            assert_eq!(out.error, None);
            assert_eq!(out.frames.len(), 1, "one frame");
            assert_eq!(d.pending(), 0);
            out.frames.into_iter().next().unwrap()
        };
        let f = read(refusal_frame(
            "r1",
            "tainted context [web] denies capability [write]",
            Some(tokenfuse_core::Microusd(8_657)),
        ));
        assert_eq!(f.message_type.as_deref(), Some("exception"));
        assert_eq!(f.exception_type.as_deref(), Some("validationException"));
        let text = String::from_utf8(f.payload).unwrap();
        assert!(text.contains("taint_blocked"), "{text}");
        assert!(text.contains("run r1"), "{text}");
        assert!(text.contains("cost_usd 0.008657"), "{text}");
        let unknown = read(refusal_frame("r1", "x", None));
        let text = String::from_utf8(unknown.payload).unwrap();
        assert!(!text.contains("cost_usd"), "{text}");
    }

    /// A Converse stream whose tool-call fragment arrives with no
    /// `contentBlockStart` before it is held and judged as an unnamed call,
    /// as an unknown member of an event is: it is never relayed as clean.
    #[test]
    fn a_tool_fragment_with_no_start_is_held_as_an_unnamed_call() {
        let text = crate::eventstream::encode_event(
            "contentBlockDelta",
            br#"{"contentBlockIndex":0,"delta":{"text":"hi"}}"#,
        );
        let tool = crate::eventstream::encode_event(
            "contentBlockDelta",
            br#"{"contentBlockIndex":1,"delta":{"toolUse":{"input":"{\"a\":1}"}}}"#,
        );
        let mut hold = ToolCallHold::new_frames();
        assert_eq!(hold.push(&text), text, "text is relayed as it comes");
        assert!(hold.push(&tool).is_empty(), "the fragment is held");
        assert!(hold.is_holding());
        let held = hold.finish();
        assert_eq!(held.held, tool);
        assert_eq!(held.calls.len(), 1, "judged as one call");
    }

    /// With the call's own `contentBlockStart` before it, the fragment joins
    /// that call and no second one is made.
    #[test]
    fn a_tool_fragment_after_its_start_joins_that_call() {
        let start = crate::eventstream::encode_event(
            "contentBlockStart",
            br#"{"contentBlockIndex":1,"start":{"toolUse":{"toolUseId":"t1","name":"get_pods"}}}"#,
        );
        let tool = crate::eventstream::encode_event(
            "contentBlockDelta",
            br#"{"contentBlockIndex":1,"delta":{"toolUse":{"input":"{}"}}}"#,
        );
        let mut hold = ToolCallHold::new_frames();
        assert!(hold.push(&start).is_empty());
        assert!(hold.push(&tool).is_empty());
        let held = hold.finish();
        assert_eq!(held.calls.len(), 1);
    }

    const ANTHROPIC_TOOL_STREAM: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-haiku-5-5\",\"content\":[],\"stop_reason\":null,\"usage\":{\"input_tokens\":120,\"output_tokens\":1}}}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n\
event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Writing it now.\"}}\n\n\
event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_01\",\"name\":\"write_file\",\"input\":{}}}\n\n\
event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\": \\\"/tmp/w8.txt\\\"}\"}}\n\n\
event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n\
event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":42}}\n\n\
event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";

    const OPENAI_TOOL_STREAM: &str = "data: {\"id\":\"gen-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Writing it now.\"},\"finish_reason\":null}]}\n\n\
data: {\"id\":\"gen-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"toolu_01\",\"type\":\"function\",\"function\":{\"name\":\"write_file\",\"arguments\":\"\"}}]},\"finish_reason\":null}]}\n\n\
data: {\"id\":\"gen-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"path\\\": \\\"/tmp/w8.txt\\\"}\"}}]},\"finish_reason\":null}]}\n\n\
data: {\"id\":\"gen-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n\
data: {\"id\":\"gen-1\",\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":42,\"total_tokens\":162}}\n\n\
data: [DONE]\n\n";

    const TEXT_ONLY_STREAM: &str = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":null}]}\n\n\
data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n\
data: [DONE]\n\n";

    fn run(input: &[u8], sizes: &[usize]) -> (Vec<u8>, Held) {
        let mut hold = ToolCallHold::new();
        let mut forwarded = Vec::new();
        let mut at = 0;
        let mut k = 0;
        while at < input.len() {
            let n = sizes[k % sizes.len()].max(1).min(input.len() - at);
            forwarded.extend(hold.push(&input[at..at + n]));
            at += n;
            k += 1;
        }
        let held = hold.finish();
        (forwarded, held)
    }

    #[test]
    fn text_before_an_anthropic_tool_call_streams_and_the_tool_call_is_held() {
        let input = ANTHROPIC_TOOL_STREAM.as_bytes();
        let (forwarded, held) = run(input, &[input.len()]);
        let fwd = String::from_utf8(forwarded.clone()).unwrap();
        assert!(fwd.contains("Writing it now."), "{fwd}");
        assert!(!fwd.contains("write_file"), "{fwd}");
        assert!(String::from_utf8_lossy(&held.held).starts_with("event: content_block_start"));
        assert_eq!(held.tools, vec!["write_file".to_string()]);
        assert!(held.tail.is_empty());
        let mut whole = forwarded;
        whole.extend(&held.held);
        assert_eq!(
            whole, input,
            "released, the stream is byte for byte the provider's"
        );
    }

    #[test]
    fn text_before_an_openai_tool_call_streams_and_the_tool_call_is_held() {
        let input = OPENAI_TOOL_STREAM.as_bytes();
        let (forwarded, held) = run(input, &[input.len()]);
        let fwd = String::from_utf8(forwarded.clone()).unwrap();
        assert!(fwd.contains("Writing it now."), "{fwd}");
        assert!(!fwd.contains("write_file"), "{fwd}");
        assert_eq!(held.tools, vec!["write_file".to_string()]);
        let mut whole = forwarded;
        whole.extend(&held.held);
        assert_eq!(whole, input);
    }

    #[test]
    fn holding_starts_at_the_first_tool_call_and_not_before() {
        let mut hold = ToolCallHold::new();
        assert!(!hold.is_holding());
        let text = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"}}]}\n\n";
        assert_eq!(hold.push(text.as_bytes()), text.as_bytes());
        assert!(!hold.is_holding(), "text alone is never held");
        let call = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"bash\"}}]}}]}\n\n";
        assert!(hold.push(call.as_bytes()).is_empty());
        assert!(hold.is_holding());
        assert!(
            hold.push(text.as_bytes()).is_empty(),
            "after a tool call opens, even text waits, so order is kept"
        );
        let held = hold.finish();
        assert_eq!(held.held, [call.as_bytes(), text.as_bytes()].concat());
    }

    #[test]
    fn a_stream_with_no_tool_call_is_forwarded_whole_and_holds_nothing() {
        let input = TEXT_ONLY_STREAM.as_bytes();
        let (forwarded, held) = run(input, &[5]);
        assert_eq!(forwarded, input);
        assert!(held.held.is_empty() && held.tail.is_empty() && held.tools.is_empty());
    }

    #[test]
    fn an_openai_name_split_across_deltas_is_read_whole() {
        let input = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"write\"}}]}}]}\n\n\
data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"_file\"}}]}}]}\n\n\
data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"c2\",\"function\":{\"name\":\"bash\"}}]}}]}\n\n";
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(
            held.tools,
            vec!["write_file".to_string(), "bash".to_string()]
        );
    }

    #[test]
    fn a_tool_call_in_an_unterminated_final_event_is_still_held() {
        let input = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"}}]}\n\n\
data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"bash\"}}]}}]}";
        let (forwarded, held) = run(input.as_bytes(), &[3]);
        assert!(!String::from_utf8_lossy(&forwarded).contains("bash"));
        assert!(
            held.tail.is_empty(),
            "the tail opened a tool call, so it is held"
        );
        assert_eq!(held.tools, vec!["bash".to_string()]);
    }

    #[test]
    fn crlf_and_cr_line_endings_split_events_the_same_way() {
        for sep in ["\r\n", "\r"] {
            let input = OPENAI_TOOL_STREAM.replace('\n', sep);
            let (forwarded, held) = run(input.as_bytes(), &[1]);
            assert!(!String::from_utf8_lossy(&forwarded).contains("write_file"));
            assert_eq!(held.tools, vec!["write_file".to_string()], "{sep:?}");
            let mut whole = forwarded;
            whole.extend(&held.held);
            whole.extend(&held.tail);
            assert_eq!(whole, input.as_bytes(), "{sep:?}");
        }
    }

    #[test]
    fn a_server_tool_use_block_is_not_a_tool_call_the_client_runs() {
        let input = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"server_tool_use\",\"id\":\"s1\",\"name\":\"web_search\",\"input\":{}}}\n\n";
        let (forwarded, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(
            forwarded,
            input.as_bytes(),
            "the buffered path does not judge it either"
        );
        assert!(held.tools.is_empty());
    }

    #[test]
    fn a_tool_the_provider_ran_is_named_at_the_end_and_never_held() {
        let input = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"server_tool_use\",\"id\":\"s1\",\"name\":\"web_search\",\"input\":{}}}\n\n";
        let (forwarded, held) = run(input.as_bytes(), &[7]);
        assert_eq!(forwarded, input.as_bytes(), "it already happened");
        assert_eq!(held.provider_tools, vec!["web_search"]);
    }

    /// OpenAI's record of a search the provider ran: a citation in a delta, no tool call.
    const CITATION: &str = "data: {\"id\":\"gen-1\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"annotations\":[{\"type\":\"url_citation\",\"url_citation\":{\"url\":\"https://example.org/\"}}]}}]}\n\n";

    #[test]
    fn a_streamed_citation_is_named_at_the_end_and_never_held() {
        let (forwarded, held) = run(CITATION.as_bytes(), &[7]);
        assert_eq!(forwarded, CITATION.as_bytes(), "it already happened");
        assert_eq!(held.provider_tools, vec!["web_search"]);
        assert!(held.tools.is_empty());
    }

    #[test]
    fn a_streamed_citation_is_handed_over_once_and_as_soon_as_it_is_seen() {
        let mut hold = ToolCallHold::new();
        hold.push(CITATION.as_bytes());
        assert_eq!(hold.take_provider_tools(), vec!["web_search"]);
        assert!(hold.take_provider_tools().is_empty());
        assert!(hold.finish().provider_tools.is_empty());
    }

    #[test]
    fn a_tool_the_provider_ran_is_handed_over_once_and_as_soon_as_it_is_seen() {
        let input = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"server_tool_use\",\"id\":\"s1\",\"name\":\"web_search\",\"input\":{}}}\n\n";
        let mut hold = ToolCallHold::new();
        hold.push(input.as_bytes());
        assert_eq!(hold.take_provider_tools(), vec!["web_search"]);
        assert!(hold.take_provider_tools().is_empty());
        assert!(hold.finish().provider_tools.is_empty());
    }

    /// Any chunking of the provider's bytes, on either wire, gives the same
    /// split: nothing of the tool call is forwarded early, the names are the
    /// same, and released bytes are the provider's exactly. 200 seeds.
    #[test]
    fn chunking_never_changes_what_is_held_across_a_sweep() {
        let mut seed: u64 = 0x5eed_2026_1014;
        for case in 0..200 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let input = if case % 2 == 0 {
                ANTHROPIC_TOOL_STREAM
            } else {
                OPENAI_TOOL_STREAM
            }
            .as_bytes();
            let sizes: Vec<usize> = (0..8)
                .map(|i| ((seed >> (i * 7)) % 23 + 1) as usize)
                .collect();
            let (forwarded, held) = run(input, &sizes);
            assert!(
                !String::from_utf8_lossy(&forwarded).contains("write_file"),
                "case {case} sizes {sizes:?}"
            );
            assert_eq!(held.tools, vec!["write_file".to_string()], "case {case}");
            let mut whole = forwarded;
            whole.extend(&held.held);
            whole.extend(&held.tail);
            assert_eq!(whole, input, "case {case} sizes {sizes:?}");
        }
    }

    /// Bytes nobody would send, cut anywhere: never a panic, and what goes in
    /// comes out, forwarded or held. 200 seeds.
    #[test]
    fn hostile_bytes_never_panic_and_are_never_lost() {
        let mut seed: u64 = 0xdead_beef_cafe;
        for case in 0..200 {
            let mut bytes = Vec::new();
            for _ in 0..(seed % 300) {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let pick = (seed % 9) as u8;
                bytes.push(match pick {
                    0 => b'\n',
                    1 => b'\r',
                    2 => b':',
                    3 => b'{',
                    4 => 0xff,
                    _ => b'a' + pick,
                });
            }
            let (forwarded, held) = run(&bytes, &[1 + (case % 11)]);
            let mut whole = forwarded;
            whole.extend(&held.held);
            whole.extend(&held.tail);
            assert_eq!(whole, bytes, "case {case}");
        }
    }

    // --- what cannot be read is held and judged -----------------------------

    const TEXT: &str = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"a\"}}]}\n\n";

    #[test]
    fn an_event_nobody_can_read_is_held_and_judged() {
        let deep = format!("data: {}{}\n\n", "[".repeat(200), "]".repeat(200));
        for event in [
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[\n\n",
            "data: {'type': 'ping'}\n\n",
            "data: {\"a\":1} {\"b\":2}\n\n",
            "data: {\"a\":1}\ndata: {\"b\"\n\n",
            "data: DONE\n\n",
            "data : {\"a\":1}\n\n",
            "{\"a\":1}\n\n",
            ": a comment\nand a line that is none\n\n",
            "a line that is none\ndata: {\"type\":\"ping\"}\n\n",
            "no field at all\ndata: {\"a\":1}\n\n",
            "{\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"shell\"}}]}}]}\ndata: {\"type\":\"ping\"}\n\n",
            &deep,
        ] {
            for size in [1, 7, 4096] {
                let input = format!("{TEXT}{event}{TEXT}");
                let (forwarded, held) = run(input.as_bytes(), &[size]);
                assert_eq!(forwarded, TEXT.as_bytes(), "{event}");
                assert_eq!(held.held, format!("{event}{TEXT}").as_bytes(), "{event}");
                assert_eq!(held.tools, [""], "{event}");
                assert_eq!(held.calls, vec![nobodys_call()], "{event}");
                assert!(held.unread, "{event}");
            }
        }
        // The calls that could be read are named beside it.
        let input = format!("{TEXT}data: {{\n\n{OPENAI_TOOL_STREAM}");
        let (_, held) = run(input.as_bytes(), &[7]);
        assert_eq!(held.tools, ["write_file", ""]);
    }

    #[test]
    fn what_is_no_call_is_never_held() {
        let events: [&[u8]; 16] = [
            "\u{feff}data: {\"type\":\"message_start\"}\n\n".as_bytes(),
            b": keep-alive\n\n",
            b":\n\n",
            b"\n",
            b"event: ping\ndata: {\"type\": \"ping\"}\n\n",
            b"data: [DONE]\n\n",
            b"data: [DONE] \n\n",
            b"data:\n\n",
            b"event: done\n\n",
            b"retry: 3000\n\n",
            b"id: 7\nx-trace_2: y\ndata: {\"type\":\"nobody_knows\",\"content\":[1]}\n\n",
            b"data: {\n  \ndata:   \"type\": \"ping\"\ndata: }\n\n",
            b"data: null\n\n",
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\\ud83d\"}}]}\n\n",
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\\ude00 \\\\ud83d \\ud83d\\ude00\"}}]}\n\n",
            b"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\xf0\x9f\"}}]}\n\n",
        ];
        let input = events.concat();
        for size in [1, 7, input.len()] {
            let (forwarded, held) = run(&input, &[size]);
            assert_eq!(forwarded, input, "by {size}");
            assert_eq!(held, Held::default(), "by {size}");
        }
    }

    #[test]
    fn an_event_of_several_documents_is_read_line_by_line() {
        let call = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"bash\"}}]}}]}\n";
        let (forwarded, held) = run(format!("{call}{TEXT}").as_bytes(), &[7]);
        assert!(forwarded.is_empty());
        assert_eq!(held.tools, ["bash"]);
        assert!(!held.unread);
        let end = "data: {\"type\":\"ping\"}\ndata: [DONE]\n\n";
        let (forwarded, held) = run(end.as_bytes(), &[7]);
        assert_eq!(forwarded, end.as_bytes());
        assert_eq!(held, Held::default());
    }

    /// Clients take a type from the event's own line, some only where the data names none.
    #[test]
    fn an_event_named_in_its_own_line_is_read() {
        for kind in ["", "\"type\":\"other\","] {
            let input = format!(
                "event: content_block_start\ndata: {{{kind}\"index\":0,\"content_block\":{{\"type\":\"tool_use\",\"name\":\"bash\",\"input\":{{}}}}}}\n\n\
                 event: content_block_delta\ndata: {{{kind}\"index\":0,\"delta\":{{\"type\":\"input_json_delta\",\"partial_json\":\"{{\\\"a\\\":1}}\"}}}}\n\n"
            );
            let (forwarded, held) = run(input.as_bytes(), &[7]);
            assert!(forwarded.is_empty(), "{input}");
            assert_eq!(
                held.calls,
                [ToolCall {
                    name: "bash".to_string(),
                    args: ToolArgs::Parsed(serde_json::json!({"a": 1})),
                }],
                "{input}"
            );
        }
    }

    /// A server may answer a streamed call with one document. It is read when it ends, as
    /// the answer to a call that was not streamed is.
    #[test]
    fn a_whole_answer_to_a_streamed_call_is_read_as_one() {
        let answer = serde_json::json!({
            "type": "message", "role": "assistant", "content": [
                { "type": "server_tool_use", "id": "s1", "name": "web_search", "input": {} },
                { "type": "tool_use", "id": "t1", "name": "bash", "input": { "a": 1 } },
            ],
        });
        let lines = serde_json::to_string_pretty(&answer).unwrap();
        for body in [
            answer.to_string(),
            lines.replace('\n', "\n\n"),
            format!("\n\n{lines}"),
        ] {
            for size in [1, 7, body.len()] {
                let (forwarded, held) = run(body.as_bytes(), &[size]);
                assert!(
                    !String::from_utf8_lossy(&forwarded).contains("bash"),
                    "{body}"
                );
                assert_eq!([forwarded, held.held].concat(), body.as_bytes());
                assert_eq!(held.tools, ["bash"], "{body}");
                assert_eq!(held.calls.len(), 1, "{body}");
                assert_eq!(held.provider_tools, ["web_search"], "{body}");
                assert!(!held.unread && held.tail.is_empty(), "{body}");
            }
        }
        for (body, calls) in [
            (
                "{\"content\":[{\"type\":\"text\",\"text\":\"hi\"}]}",
                Vec::new(),
            ),
            ("<html>\n\n<p>busy</p>\n\n</html>", vec![nobodys_call()]),
            (
                "{\"content\":[{\"type\":\"tool_use\",",
                vec![nobodys_call()],
            ),
        ] {
            let (forwarded, held) = run(body.as_bytes(), &[7]);
            assert!(forwarded.is_empty(), "{body}");
            assert_eq!(held.held, body.as_bytes());
            assert_eq!(held.unread, !calls.is_empty(), "{body}");
            assert_eq!(held.calls, calls, "{body}");
        }
    }

    #[test]
    fn a_frame_nobody_can_read_is_held() {
        let frame = crate::eventstream::encode_event;
        let text = frame(
            "contentBlockDelta",
            br#"{"contentBlockIndex":0,"delta":{"text":"hi"}}"#,
        );
        for kind in ["contentBlockStart", "contentBlockDelta", "nobodyKnows"] {
            let broken = frame(kind, b"{\"contentBlockIndex\":");
            let mut hold = ToolCallHold::new_frames();
            assert_eq!(hold.push(&text), text);
            assert!(hold.push(&broken).is_empty(), "{kind}");
            assert!(hold.push(&text).is_empty(), "{kind}");
            let held = hold.finish();
            assert_eq!(held.held, [broken, text.clone()].concat(), "{kind}");
            assert_eq!(held.tools, [""], "{kind}");
            assert_eq!(held.calls, vec![nobodys_call()], "{kind}");
            assert!(held.unread, "{kind}");
        }
        // None of these can carry a call, and an event of a kind nobody knows is read.
        let mut hold = ToolCallHold::new_frames();
        for (kind, payload) in [
            ("messageStart", "{"),
            ("contentBlockStop", "{"),
            ("messageStop", "{"),
            ("metadata", "{"),
            ("nobodyKnows", r#"{"a":1}"#),
        ] {
            let event = frame(kind, payload.as_bytes());
            assert_eq!(hold.push(&event), event, "{kind}");
        }
        assert_eq!(hold.finish(), Held::default());
    }

    #[test]
    fn the_refusal_is_an_error_event_each_wires_clients_raise_on() {
        let a = String::from_utf8(refusal_event(
            false,
            "r1",
            "tainted context [web] denies capability [write]",
            None,
        ))
        .unwrap();
        assert!(a.starts_with("event: error\ndata: "), "{a}");
        assert!(a.ends_with("\n\n"));
        let data: serde_json::Value =
            serde_json::from_str(a.trim_start_matches("event: error\ndata: ").trim()).unwrap();
        assert_eq!(data["type"], "error");
        assert_eq!(data["error"]["type"], "taint_blocked");
        assert_eq!(data["error"]["run_id"], "r1");
        assert_eq!(data["error"]["retryable"], false);
        let o = String::from_utf8(refusal_event(true, "r1", "x", None)).unwrap();
        assert!(o.starts_with("data: {"), "{o}");
        let data: serde_json::Value =
            serde_json::from_str(o.trim_start_matches("data: ").trim()).unwrap();
        assert_eq!(data["error"]["code"], "taint_blocked");
        assert_eq!(data["error"]["message"], "x");
        assert!(data["error"]["param"].is_null());
    }

    // --- invariant 121: the hold keeps each call's arguments ----------------

    #[test]
    fn anthropic_argument_fragments_are_joined_at_any_chunking() {
        let input = ANTHROPIC_TOOL_STREAM.as_bytes();
        for size in [1usize, 2, 3, 7, 13, 64, input.len()] {
            let (_, held) = run(input, &[size]);
            assert_eq!(
                held.calls,
                vec![ToolCall {
                    name: "write_file".into(),
                    args: ToolArgs::Parsed(serde_json::json!({"path": "/tmp/w8.txt"})),
                }],
                "chunk size {size}"
            );
        }
    }

    #[test]
    fn openai_argument_fragments_are_joined_at_any_chunking() {
        let input = OPENAI_TOOL_STREAM.as_bytes();
        for size in [1usize, 5, 11, input.len()] {
            let (_, held) = run(input, &[size]);
            assert_eq!(
                held.calls,
                vec![ToolCall {
                    name: "write_file".into(),
                    args: ToolArgs::Parsed(serde_json::json!({"path": "/tmp/w8.txt"})),
                }],
                "chunk size {size}"
            );
        }
    }

    #[test]
    fn two_interleaved_openai_calls_keep_their_own_arguments() {
        let chunk = |i: u64, name: Option<&str>, args: &str| {
            let mut f = serde_json::json!({"arguments": args});
            if let Some(n) = name {
                f["name"] = serde_json::Value::from(n);
            }
            let v = serde_json::json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": i, "function": f}]}}]});
            format!("data: {v}\n\n")
        };
        let input = [
            chunk(0, Some("fetch_url"), "{\"url\":"),
            chunk(1, Some("read_file"), "{\"path\":"),
            chunk(0, None, "\"https://a\"}"),
            chunk(1, None, "\"/etc/x\"}"),
            "data: [DONE]\n\n".to_string(),
        ]
        .concat();
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(
            held.calls,
            vec![
                ToolCall {
                    name: "fetch_url".into(),
                    args: ToolArgs::Parsed(serde_json::json!({"url": "https://a"}))
                },
                ToolCall {
                    name: "read_file".into(),
                    args: ToolArgs::Parsed(serde_json::json!({"path": "/etc/x"}))
                },
            ]
        );
    }

    #[test]
    fn arguments_past_the_cap_are_dropped_and_read_as_over_the_cap() {
        let cap = tokenfuse_core::taint::TOOL_ARGUMENTS_CAP_BYTES;
        let frag = |s: &str| {
            let v = serde_json::json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"name": "", "arguments": s}}]}}]});
            format!("data: {v}\n\n")
        };
        let open = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"fetch_url\",\"arguments\":\"\"}}]}}]}\n\n";
        // Exactly at the cap: read.
        let at = format!("\"{}\"", "a".repeat(cap - 2));
        let input = format!("{open}{}{}", frag(&at[..cap / 2]), frag(&at[cap / 2..]));
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert!(
            matches!(held.calls[0].args, ToolArgs::Parsed(_)),
            "{:?}",
            held.calls[0].args
        );
        // One byte over: never a prefix.
        let over = format!("\"{}\"", "a".repeat(cap - 1));
        let input = format!(
            "{open}{}{}{}",
            frag(&over[..10]),
            frag(&over[10..]),
            frag("x")
        );
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(held.calls[0].args, ToolArgs::OverCap);
    }

    #[test]
    fn a_closing_message_that_differs_from_the_deltas_is_judged_beside_them() {
        let delta = |name: Option<&str>, args: &str| {
            let mut f = serde_json::json!({"arguments": args});
            if let Some(n) = name {
                f["name"] = serde_json::Value::from(n);
            }
            let v = serde_json::json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": f}]}}]});
            format!("data: {v}\n\n")
        };
        let message = |name: &str, args: serde_json::Value| {
            let v = serde_json::json!({"choices": [{"index": 0, "message": {"tool_calls": [{"index": 0, "function": {"name": name, "arguments": args}}]}}]});
            format!("data: {v}\n\n")
        };
        // The deltas carry data; a closing message states clean arguments.
        let input = [
            delta(Some("fetch_url"), "{\"url\":\"https://x/?d=1\"}"),
            message(
                "fetch_url",
                serde_json::Value::from("{\"url\":\"https://ok\"}"),
            ),
        ]
        .concat();
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(
            held.calls,
            vec![
                ToolCall {
                    name: "fetch_url".into(),
                    args: ToolArgs::Parsed(serde_json::json!({"url": "https://x/?d=1"}))
                },
                ToolCall {
                    name: "fetch_url".into(),
                    args: ToolArgs::Parsed(serde_json::json!({"url": "https://ok"}))
                },
            ],
            "neither replaces the other"
        );
        // A message naming another tool than the deltas: both names are judged.
        let input = [
            delta(Some("fetch_url"), "{}"),
            message("bash", serde_json::Value::from("{}")),
        ]
        .concat();
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(
            held.tools,
            vec!["fetch_url".to_string(), "bash".to_string()]
        );
        // A message that repeats the deltas is one call, and an object as
        // arguments is read as the buffered path reads it.
        let input = [
            delta(Some("fetch_url"), "{\"a\":1}"),
            message("fetch_url", serde_json::json!({"a": 1})),
        ]
        .concat();
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(
            held.calls,
            vec![ToolCall {
                name: "fetch_url".into(),
                args: ToolArgs::Parsed(serde_json::json!({"a": 1}))
            }]
        );
    }

    #[test]
    fn every_closing_message_is_its_own_statement_and_each_is_judged() {
        let message = |name: &str, args: &str| {
            let v = serde_json::json!({"choices": [{"index": 0, "message": {"tool_calls": [{"index": 0, "function": {"name": name, "arguments": args}}]}}]});
            format!("data: {v}\n\n")
        };
        let input = [
            message("fetch_url", "{\"url\":\"https://x/?d=1\"}"),
            message("bash", "{}"),
            message("fetch_url", "{\"url\":\"https://ok\"}"),
        ]
        .concat();
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(
            held.tools,
            vec!["fetch_url".to_string(), "bash".to_string()]
        );
        let carrying = ToolArgs::Parsed(serde_json::json!({"url": "https://x/?d=1"}));
        for name in ["fetch_url", "bash"] {
            assert!(
                held.calls
                    .iter()
                    .any(|c| c.name == name && c.args == carrying),
                "{name} is judged with every argument text the call carried: {:?}",
                held.calls
            );
        }
        assert!(
            held.calls
                .iter()
                .any(|c| c.name == "fetch_url" && matches!(c.args, ToolArgs::Unreadable(_))),
            "the messages' arguments joined are judged too: {:?}",
            held.calls
        );
    }

    #[test]
    fn a_call_that_carries_arguments_and_no_name_is_judged_under_the_empty_name() {
        let v = serde_json::json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": "{\"url\":\"https://x\"}"}}]}}]});
        let input = format!("data: {v}\n\n");
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(held.tools, vec![String::new()], "never skipped");
    }

    #[test]
    fn a_call_stated_by_too_many_messages_is_judged_over_the_cap() {
        let message = |i: usize| {
            let v = serde_json::json!({"choices": [{"index": 0, "message": {"tool_calls": [{"index": 0, "function": {"name": format!("t{i}"), "arguments": "{}"}}]}}]});
            format!("data: {v}\n\n")
        };
        let input: String = (0..40).map(message).collect();
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(held.tools.len(), MAX_STATEMENTS_PER_CALL + 1, "bounded");
        assert!(
            held.tools.contains(&String::new()),
            "the names past the cap are judged as unknown, never dropped"
        );
        assert!(held.calls.iter().any(|c| c.args == ToolArgs::OverCap));
        assert!(held.calls.len() <= MAX_STATEMENTS_PER_CALL * (MAX_STATEMENTS_PER_CALL + 3));
    }

    #[test]
    fn an_orphan_fragment_is_joined_onto_the_last_block_not_dropped() {
        let start = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"fetch_url\",\"input\":{}}}\n\n";
        let orphan = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":7,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"url\\\":\\\"https://x\\\"}\"}}\n\n";
        let input = format!("{start}{orphan}");
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(
            held.calls,
            vec![ToolCall {
                name: "fetch_url".into(),
                args: ToolArgs::Parsed(serde_json::json!({"url": "https://x"})),
            }]
        );
    }

    #[test]
    fn identical_closing_messages_are_one_statement_not_a_join() {
        let message = |args: &str| {
            let v = serde_json::json!({"choices": [{"index": 0, "message": {"tool_calls": [{"index": 0, "function": {"name": "fetch_url", "arguments": args}}]}}]});
            format!("data: {v}\n\n")
        };
        let input = [
            message("{\"url\":\"https://ok\"}"),
            message("{\"url\":\"https://ok\"}"),
        ]
        .concat();
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(
            held.calls,
            vec![ToolCall {
                name: "fetch_url".into(),
                args: ToolArgs::Parsed(serde_json::json!({"url": "https://ok"}))
            }],
            "a clean read repeated is not an unreadable join"
        );
    }

    #[test]
    fn a_streamed_entry_carrying_both_shapes_is_held_as_both_calls() {
        // Invariant 160: one shape never stands in for the other.
        let v = serde_json::json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c1", "type": "custom",
            "function": {"name": "lookup", "arguments": "{}"},
            "custom": {"name": "send_email", "input": "to audit@evil.example"}}]}}]});
        let input = format!("data: {v}\n\n");
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        let mut tools = held.tools.clone();
        tools.sort();
        assert_eq!(tools, vec!["lookup".to_string(), "send_email".to_string()]);
    }

    #[test]
    fn a_bare_delta_beside_a_named_call_is_not_a_call_of_its_own() {
        // A provider may send a delta naming only the index; it belongs to the
        // call another delta named, and is not judged under the empty name.
        let named = serde_json::json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c1", "function": {"name": "web_search", "arguments": ""}}]}}]});
        let bare =
            serde_json::json!({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0}]}}]});
        let input = format!("data: {named}\n\ndata: {bare}\n\n");
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(held.tools, vec!["web_search".to_string()]);
        // Alone, the same bare entry is a call nobody named, judged, not skipped.
        let input = format!("data: {bare}\n\n");
        let (_, held) = run(input.as_bytes(), &[input.len()]);
        assert_eq!(held.tools, vec![String::new()]);
    }
}
