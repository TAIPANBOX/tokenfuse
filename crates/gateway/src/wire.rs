//! Which wire shape a door speaks.
//!
//! The gateway serves two front doors and forwards to one upstream endpoint.
//! Everything whose answer depends on which shape a body is written in lives
//! here, so the enforcement path in `proxy.rs` is parameterised by a value
//! rather than copied per vendor. See `docs/26-the-openai-door.md`.

use serde_json::Value;

/// The request/response shape a door speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wire {
    Anthropic,
    OpenAi,
    /// Amazon Bedrock's own Converse API (`docs/29-the-bedrock-converse-door.md`):
    /// the readers see a projection of the request in the Anthropic shape
    /// (`converse::reading_view`), the provider sees the request itself.
    Converse,
}

/// The handful of fields the enforcement path reads out of a request body,
/// whichever shape it arrived in.
#[derive(Debug, Clone)]
pub struct ParsedRequest {
    pub model: String,
    /// The caller's cap on generated tokens, if it gave one.
    pub max_tokens: Option<u64>,
    pub stream: bool,
    /// How many completions are being asked for and therefore billed. Always
    /// 1 on the Anthropic wire, which has no such parameter; `n` on OpenAI,
    /// where the provider's own reference says "you will be charged based on
    /// the number of generated tokens across all of the choices". This is a
    /// caller-controlled multiplier on the money path: a consumer that
    /// multiplies an output-token estimate by it must use saturating
    /// arithmetic, since a plain `*` wraps silently in a release build and a
    /// wrapped reservation under-charges.
    pub completions: u64,
    /// The dearer mode the call asks for, if any: a price its model id does
    /// not show (invariant 171).
    pub mode: crate::pricemode::PriceMode,
}

impl Wire {
    /// The path this door is served on.
    pub fn route_path(self) -> &'static str {
        match self {
            Wire::Anthropic => "/v1/messages",
            Wire::OpenAi => "/v1/chat/completions",
            // One door per model id: the path is the caller's, so this names the
            // family. A proof's `htu` is judged against the call's own path.
            Wire::Converse => "/model/{modelId}/converse",
        }
    }

    /// Which shape this process serves: what the operator declared, else what
    /// the upstream URL's path implies, else Anthropic, which is what every
    /// deployment that predates this code already is.
    pub fn from_declaration(declared: Option<&str>, upstream: Option<&str>) -> Wire {
        match declared.map(str::trim) {
            Some(d) if d.eq_ignore_ascii_case("openai") => return Wire::OpenAi,
            Some(d) if d.eq_ignore_ascii_case("anthropic") => return Wire::Anthropic,
            // Never inferred from the upstream URL: an existing deployment must
            // not change wire on upgrade (docs/29, mutants table).
            Some(d) if d.eq_ignore_ascii_case("converse") => return Wire::Converse,
            // An unrecognised value is not a third shape. main.rs warns about
            // it at startup; here it simply does not win.
            _ => {}
        }
        match upstream {
            Some(u) if u.contains("/chat/completions") => Wire::OpenAi,
            _ => Wire::Anthropic,
        }
    }

    /// The system prompt, wherever this wire keeps it. Used for the semantic
    /// cache's partition key, so a wire whose system prompt this cannot see is
    /// a wire where two different callers share a partition.
    pub fn system_text(self, request: &Value) -> String {
        match self {
            // The readers hold the Converse request as its Anthropic-shaped view.
            Wire::Anthropic | Wire::Converse => match request.get("system") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Array(blocks)) => concat_text_blocks(blocks),
                _ => String::new(),
            },
            // OpenAI has no top-level system field: the prompt is one or more
            // messages, `developer` being the o-series spelling of `system`.
            Wire::OpenAi => {
                let Some(messages) = request.get("messages").and_then(|m| m.as_array()) else {
                    return String::new();
                };
                let mut buf = String::new();
                for m in messages {
                    let role = m.get("role").and_then(|r| r.as_str()).unwrap_or("");
                    if role != "system" && role != "developer" {
                        continue;
                    }
                    let text = match m.get("content") {
                        Some(Value::String(s)) => s.clone(),
                        Some(Value::Array(parts)) => concat_text_blocks(parts),
                        _ => String::new(),
                    };
                    if !text.is_empty() {
                        buf.push_str(&text);
                        buf.push(' ');
                    }
                }
                buf.trim().to_string()
            }
        }
    }

    /// Read the fields the enforcement path needs. Never fails: a body this
    /// cannot read yields defaults that are safe to price against, and the
    /// request goes on to be judged by everything downstream.
    pub fn parse_request(self, value: &Value) -> ParsedRequest {
        let model = value
            .get("model")
            .and_then(|m| m.as_str())
            .unwrap_or("unknown")
            .to_string();
        let stream = value
            .get("stream")
            .and_then(|s| s.as_bool())
            .unwrap_or(false);
        let max_tokens = match self {
            Wire::Anthropic | Wire::Converse => value.get("max_tokens").and_then(|m| m.as_u64()),
            // `max_tokens` is deprecated here and is refused outright by the
            // o-series, so the new name wins when both are present.
            Wire::OpenAi => value
                .get("max_completion_tokens")
                .and_then(|m| m.as_u64())
                .or_else(|| value.get("max_tokens").and_then(|m| m.as_u64())),
        };
        let completions = match self {
            Wire::Anthropic | Wire::Converse => 1,
            Wire::OpenAi => value
                .get("n")
                .and_then(|n| n.as_u64())
                .filter(|n| *n >= 1)
                .unwrap_or(1),
        };
        ParsedRequest {
            model,
            max_tokens,
            stream,
            completions,
            mode: crate::pricemode::PriceMode::of_request(self, value),
        }
    }

    /// The body to forward, when it differs from the body that arrived.
    ///
    /// OpenAI sends no usage in a streamed response unless the request asked
    /// for it, and a run settled from an estimate rather than from measured
    /// usage is the failure this gateway exists to avoid. So a streamed
    /// request that did not answer the question gets `include_usage` added.
    ///
    /// Returns `None` when nothing needs changing, including when the body is
    /// not an object we can safely rewrite: the caller then forwards what it
    /// received, which is always safe.
    ///
    /// A caller who set `include_usage` themselves is never overruled, not
    /// even when they set it to `false`.
    pub fn prepare_upstream_body(self, body: &bytes::Bytes, stream: bool) -> Option<bytes::Bytes> {
        if self != Wire::OpenAi || !stream {
            return None;
        }
        let mut value: Value = serde_json::from_slice(body).ok()?;
        let obj = value.as_object_mut()?;
        match obj.get("stream_options") {
            Some(Value::Object(o)) if o.contains_key("include_usage") => return None,
            Some(Value::Object(_)) | None => {}
            // Present and not an object: the caller sent something we do not
            // understand, and rewriting it would change their request into one
            // they did not make.
            Some(_) => return None,
        }
        let entry = obj
            .entry("stream_options")
            .or_insert_with(|| Value::Object(Default::default()));
        entry
            .as_object_mut()?
            .insert("include_usage".to_string(), Value::Bool(true));
        serde_json::to_vec(&value).ok().map(bytes::Bytes::from)
    }
}

/// Concatenates the `text` field of each text-shaped content block in a
/// content-block array (e.g. `[{"type":"text","text":"..."}]`),
/// space-separated and trimmed. Both wires use this same shape: Anthropic's
/// `system` and message `content` arrays, and OpenAI's message `content`
/// arrays. `pub(crate)` rather than private: `proxy.rs`'s `semantic_core`
/// (a message's `content` field, not the system prompt) reads the same array
/// shape and shares this rather than keeping its own copy.
pub(crate) fn concat_text_blocks(blocks: &[Value]) -> String {
    let mut buf = String::new();
    for b in blocks {
        if let Some(t) = b.get("text").and_then(|t| t.as_str()) {
            buf.push_str(t);
            buf.push(' ');
        }
    }
    buf.trim().to_string()
}

/// Every member of a request, a message, a block and a tool that something here reads.
const READ_MEMBERS: &[&str] = &[
    "arguments",
    "audio_url",
    "content",
    "custom",
    "data",
    "description",
    "document_url",
    "file",
    "file_data",
    "file_id",
    "file_url",
    "filename",
    "format",
    "function",
    "function_call",
    "functions",
    "id",
    "image_url",
    "inference_geo",
    "input",
    "input_audio",
    "input_schema",
    "is_error",
    "max_completion_tokens",
    "max_tokens",
    "media_type",
    "messages",
    "model",
    "n",
    "name",
    "parameters",
    "role",
    "service_tier",
    "source",
    "speed",
    "stream",
    "stream_options",
    "system",
    "temperature",
    "text",
    "tool_call_id",
    "tool_calls",
    "tool_choice",
    "tool_use_id",
    "tools",
    "top_p",
    "type",
    "url",
    "video_url",
];

/// Those that hold more of the same. What a caller names itself is not among them: the
/// arguments of a call, the schema of a tool and the metadata have any names they like.
const HOLDERS: &[&str] = &[
    "audio_url",
    "content",
    "custom",
    "document_url",
    "file",
    "file_url",
    "function",
    "function_call",
    "functions",
    "image_url",
    "input_audio",
    "messages",
    "source",
    "system",
    "tool_calls",
    "tool_choice",
    "tools",
    "video_url",
];

/// The member that a request has in another letter case, where this gateway reads one. A
/// provider that ignores case would read what was judged by nobody.
pub(crate) fn other_spelling(of: &serde_json::Value) -> Option<&'static str> {
    if let Some(items) = of.as_array() {
        return items.iter().find_map(other_spelling);
    }
    tokenfuse_core::onereading::other_spelling(Some(of), READ_MEMBERS).or_else(|| {
        HOLDERS
            .iter()
            .find_map(|name| other_spelling(of.get(name)?))
    })
}

/// What a call carries beside the text of its body (invariant 200).
#[derive(Debug, Default, Clone)]
pub(crate) struct Beside {
    /// The texts a scan of the body does not show: decoded documents and headers.
    pub texts: Vec<String>,
    /// Why one of them could not be read.
    pub unread: Option<&'static str>,
    pub unscanned: Unscanned,
    /// Every document that was seen and is no text, once for each way it may be decoded.
    /// Those that may be read as files are still to be (`crate::files`).
    pub seen: Vec<Seen>,
    /// How many files were read whole.
    pub files: usize,
    /// Which of the texts are of a file, and where it stands.
    pub of_files: Vec<(usize, String)>,
    /// The place in the body that is being read.
    pub at: String,
    /// What is done with files.
    files_are: Files,
    /// What is being read is the answer of a tool.
    in_answer: bool,
    /// How many bytes of text the readings took that only a tolerant reader makes.
    tolerant: usize,
}

/// What is done with the files of a call.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Files {
    /// None is read, and none is decoded for it.
    pub off: bool,
    /// One in the answer of a tool is read, and stays one that is not read for the firewall,
    /// which looks for instructions there and is given no text of a file.
    pub of_tools_stay: bool,
}

/// A document that is no text, as one way to decode it gives it.
#[derive(Debug, Clone)]
pub(crate) struct Seen {
    pub at: String,
    /// All of it, when it may be a file that is read.
    pub bytes: Option<Vec<u8>>,
    /// It stays a document that is not read, whatever its reader says.
    pub stays: bool,
}

/// The most that such readings of one call may take. An address may be read in several ways
/// and each keeps several texts, so without an end to it a large one takes many times its size.
const MOST_TOLERANT: usize = 32 * 1024 * 1024;

/// As much of a file as is kept for its reader: more than it reads, so that it says so.
const MOST_OF_A_FILE: usize = tokenfuse_filetext::MOST + 1;

impl Beside {
    pub fn with(files_are: Files) -> Beside {
        Beside {
            files_are,
            ..Default::default()
        }
    }

    /// Nothing so far, for another reading of what stands here.
    fn another(&self) -> Beside {
        Beside {
            in_answer: self.in_answer,
            ..Beside::with(self.files_are)
        }
    }

    /// Read what stands at `step` from here.
    fn within(&mut self, step: std::fmt::Arguments<'_>, read: impl FnOnce(&mut Beside)) {
        let here = self.at.len();
        let _ = std::fmt::Write::write_fmt(&mut self.at, step);
        read(self);
        self.at.truncate(here);
    }

    fn saw(&mut self, picture: bool, begins: &[u8]) {
        let what = if picture {
            "a picture"
        } else {
            name_of(begins)
        };
        self.unscanned.sent(picture, &self.at, what);
        if !picture {
            self.seen.push(Seen {
                at: self.at.clone(),
                bytes: None,
                stays: self.in_answer && self.files_are.of_tools_stay,
            });
        }
    }

    /// It saw a document that may be a file to read. `bytes` gives `None` for one that
    /// cannot be decoded, and is not asked when no file is read.
    /// What is called a PDF goes to a reader of those, whatever is in it.
    fn saw_file(&mut self, kind: &str, bytes: impl FnOnce() -> Option<Vec<u8>>) {
        if is_called_pdf(kind) {
            return self.saw(false, PDF);
        }
        self.saw(false, tokenfuse_filetext::WORD);
        if let Some(seen) = self.seen.last_mut().filter(|_| !self.files_are.off) {
            seen.bytes = bytes();
        }
    }

    /// Take the documents that another reading of what stands here saw.
    fn saw_too(&mut self, seen: Vec<Seen>) {
        let at = &self.at;
        let here = |seen: Seen| Seen {
            at: at.clone(),
            ..seen
        };
        self.seen.extend(seen.into_iter().map(here));
    }

    /// Where the file stands whose text is the one at `text`.
    pub fn file_of(&self, text: usize) -> Option<&str> {
        let of = self.of_files.iter().find(|(at, _)| *at == text);
        of.map(|(_, place)| place.as_str())
    }
}

/// How many documents of a call are of a known kind that no scanner here reads. A remote
/// one is named by its address or its id, and only the provider sees it.
#[derive(Debug, Default, Clone)]
pub(crate) struct Unscanned {
    pictures: usize,
    remote_pictures: usize,
    documents: usize,
    remote_documents: usize,
    /// How many files were read that have pictures in them.
    files_with_pictures: usize,
    /// Where the first picture stands and what it is, for the one who sent it.
    first_picture: Option<String>,
    /// Each document in its order.
    each: Vec<Unread>,
}

/// A document that nobody read.
#[derive(Debug, Clone)]
struct Unread {
    at: String,
    what: &'static str,
    /// Only the provider sees it.
    remote: bool,
    /// What stood in the way, of a file that is read where it can be.
    why: Option<&'static str>,
    /// To one of its readers it is a picture.
    picture: bool,
}

/// What came of the documents at one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AtPlace {
    /// Each was read whole. `true` when there are pictures in one of them.
    Read(bool),
    /// For this, or because it is of no kind that is read.
    Unread(Option<&'static str>),
}

impl Unscanned {
    fn sent(&mut self, picture: bool, at: &str, what: &'static str) {
        *(if picture {
            &mut self.pictures
        } else {
            &mut self.documents
        }) += 1;
        self.keep(picture, at, what, false);
    }

    fn named(&mut self, picture: bool, at: &str) {
        *(if picture {
            &mut self.remote_pictures
        } else {
            &mut self.remote_documents
        }) += 1;
        let what = if picture {
            "a picture that is only named by its address or id"
        } else {
            "a file that is only named by its address or id"
        };
        self.keep(picture, at, what, true);
    }

    fn keep(&mut self, picture: bool, at: &str, what: &'static str, remote: bool) {
        if picture {
            self.first_picture
                .get_or_insert_with(|| format!("{at}: {what}"));
            return;
        }
        self.each.push(Unread {
            at: at.to_string(),
            what,
            remote,
            why: None,
            picture: false,
        });
    }

    /// What was seen last is a picture too, in another reading of it.
    fn is_a_picture_too(&mut self) {
        if let Some(last) = self.each.last_mut() {
            last.picture = true;
        }
    }

    /// What was sent and read whole is a document that no scanner reads no more. Gives how
    /// many of them there are.
    pub fn settle(&mut self, came: &std::collections::HashMap<String, AtPlace>) -> usize {
        let before = self.each.len();
        let (pictures, first) = (&mut self.files_with_pictures, &mut self.first_picture);
        let alone = &mut self.pictures;
        self.each.retain_mut(|one| {
            let came = came.get(&one.at).filter(|_| !one.remote);
            match came {
                Some(AtPlace::Read(has_pictures)) => {
                    if one.picture {
                        *alone += 1;
                        first.get_or_insert_with(|| format!("{}: a picture", one.at));
                    }
                    if *has_pictures {
                        *pictures += 1;
                        first.get_or_insert_with(|| format!("{}: a picture in a file", one.at));
                    }
                    return false;
                }
                Some(AtPlace::Unread(why)) => one.why = *why,
                None => {}
            }
            true
        });
        let read = before - self.each.len();
        self.documents -= read;
        read
    }

    /// What there is of them, in words. `None` when there is nothing.
    pub fn said(&self) -> Option<String> {
        let kinds = [
            (self.pictures, "picture(s)"),
            (self.remote_pictures, "remote picture(s)"),
            (self.documents, "document(s)"),
            (self.remote_documents, "remote document(s)"),
        ];
        let said = kinds.iter().filter(|(many, _)| *many > 0);
        let mut said: Vec<_> = said.map(|(many, what)| format!("{many} {what}")).collect();
        if self.files_with_pictures > 0 {
            said.push(format!(
                "picture(s) in {} file(s)",
                self.files_with_pictures
            ));
        }
        (!said.is_empty()).then(|| said.join(", "))
    }

    /// Why a scanner that stops calls stops this one, as the operator chose. It names the
    /// place, because a file stays in a conversation and stops every later turn of it too,
    /// and the setting, so that nobody has to switch the scanner off.
    pub fn refused(&self, by: crate::defaults::DlpUnread) -> Option<String> {
        use crate::defaults::DlpUnread;
        let nobody = |what: &str| format!("{what}, that no scanner here reads");
        let (first, lets_go) = match (by, self.each.first(), &self.first_picture) {
            (DlpUnread::Note, ..) => return None,
            (_, Some(Unread { at, what, why, .. }), _) => {
                let first = match why {
                    None => nobody(&format!("{at}: {what}")),
                    Some(why) => {
                        format!("{at}: {what} that is not read whole here, because it {why}")
                    }
                };
                (first, "note")
            }
            (DlpUnread::Refuse, None, Some(picture)) => (nobody(picture), "pictures"),
            _ => return None,
        };
        Some(format!(
            "{first}. Take it out of the conversation or send its \
             text, or let such files go on unread with TOKENFUSE_DLP_UNREAD={lets_go} on the \
             gateway"
        ))
    }
}

const UNREAD_DOCUMENT: &str = "a document that cannot be read as a text";

/// The documents of a request that are written as data, as the texts they hold.
///
/// What its sender calls a text is always read. Anything else is told by its first bytes: a
/// picture, a PDF, an archive and the like are counted, unless they are a text for all that,
/// and what is in them is not read. A PDF that is a text too is counted and read as one. The
/// rest is read in every encoding it may be in. Bytes that are a text in none of them, and
/// letters that are no base64, can be read by nobody.
pub(crate) fn documents_of(request: &serde_json::Value, files: Files) -> Beside {
    let mut out = Beside::with(files);
    read_documents(request, None, &mut out);
    out
}

/// The members in which a request, a message or a block holds a document. The arguments
/// of a call are not among them: what looks like a document there is a value of a tool.
const DOCUMENT_HOLDERS: &[&str] = &[
    "audio_url",
    "content",
    "document_url",
    "file",
    "file_url",
    "image_url",
    "input_audio",
    "messages",
    "source",
    "system",
    "video_url",
];

/// Those of them that hold one document, and not a list of anything.
const ONE_DOCUMENT: &[&str] = &[
    "audio_url",
    "document_url",
    "file",
    "file_url",
    "image_url",
    "input_audio",
    "source",
    "video_url",
];

/// The members that hold a document as an address, each read where it stands.
const ADDRESSES: &[&str] = &["file_data", "url"];

/// `held` is whether the holder around `of` holds one document, and says that it is a
/// picture. Nothing outside of one names a document by an address or an id: the page that a
/// search found has an address too.
fn read_documents(of: &serde_json::Value, held: Option<bool>, out: &mut Beside) {
    if let Some(items) = of.as_array() {
        for (i, item) in items.iter().enumerate() {
            out.within(format_args!("[{i}]"), |out| read_documents(item, held, out));
        }
        return;
    }
    let kind = of.get("type").and_then(|v| v.as_str());
    let role = of.get("role").and_then(|v| v.as_str());
    let outside = out.in_answer;
    out.in_answer |= kind.is_some_and(|kind| kind.ends_with("tool_result"))
        || matches!(role, Some("tool" | "function"));
    let by_id = of.get("file_id").is_some_and(|id| id.is_string());
    if let Some(picture) = held.or((kind == Some("container_upload")).then_some(false)) {
        if by_id {
            out.unscanned.named(picture, &out.at);
        }
    }
    if of.get("type").and_then(|v| v.as_str()) == Some("base64") {
        if let Some(data) = of.get("data").and_then(|v| v.as_str()) {
            let kind = of.get("media_type").and_then(|v| v.as_str());
            read_document(kind.unwrap_or_default(), held == Some(true), data, out);
        }
    }
    for name in ADDRESSES {
        let Some(address) = of.get(name).and_then(|v| v.as_str()) else {
            continue;
        };
        match *name {
            "file_data" => {
                let (documents, seen) = (out.unscanned.documents, out.seen.len());
                read_base64("", held == Some(true), address, out);
                // A provider may go by the name of a file and by nothing else.
                let named = of.get("filename").and_then(|v| v.as_str());
                let is_pdf = named.is_some_and(is_name_of_pdf);
                if is_pdf {
                    out.seen[seen..].iter_mut().for_each(|s| s.bytes = None);
                }
                if is_pdf && out.unscanned.documents == documents {
                    out.saw(false, PDF);
                }
            }
            _ => read_link(address, held, out),
        }
    }
    for name in DOCUMENT_HOLDERS {
        let Some(inner) = of.get(name) else {
            continue;
        };
        // Some servers take an address in the place of the object that holds it.
        let picture = *name == "image_url" || (*name == "source" && kind == Some("image"));
        let held = ONE_DOCUMENT.contains(name).then_some(picture);
        let dot = if out.at.is_empty() { "" } else { "." };
        out.within(format_args!("{dot}{name}"), |out| {
            if let Some(address) = inner.as_str().filter(|_| name.ends_with("_url")) {
                read_link(address, held, out);
            }
            if *name == "input_audio" {
                let member = |name: &str| inner.get(name).and_then(|v| v.as_str());
                if let Some(data) = member("data") {
                    read_base64(member("format").unwrap_or_default(), false, data, out);
                }
            }
            read_documents(inner, held, out);
        });
    }
    out.in_answer = outside;
}

/// Read a document that is written in an address, or count the one it leads to.
fn read_link(address: &str, held: Option<bool>, out: &mut Beside) {
    if read_address(address, false, held == Some(true), out) {
        return;
    }
    if let Some(picture) = held {
        out.unscanned.named(picture, &out.at);
    }
}

/// Read a member that is the base64 of a document, which some callers write as an address.
fn read_base64(kind: &str, picture: bool, written: &str, out: &mut Beside) {
    if !read_address(written, true, picture, out) {
        read_document(kind, picture, written, out);
    }
}

/// Read the document that is written in an address, and say whether it is one of data.
/// `base64` is whether it can be nothing else where it stands. However many readings of it
/// saw a document, it is one.
fn read_address(url: &str, base64: bool, picture: bool, out: &mut Beside) -> bool {
    let one_more = out.unscanned.documents + 1;
    let is_data = read_every_way(url, base64, picture, out);
    let twice = out.unscanned.documents.saturating_sub(one_more);
    out.unscanned.documents -= twice;
    let each = &mut out.unscanned.each;
    each.truncate(each.len().saturating_sub(twice));
    is_data
}

/// An address that names no base64 is a text that stands in the body as it is, but for the
/// characters that are written in percent: only with those does it say more than the body
/// does, unless it is a PDF. Its readers differ in where they look for the word, and some
/// take what follows the comma for base64 without it, so every such reading is one here.
fn read_every_way(url: &str, base64: bool, picture: bool, out: &mut Beside) -> bool {
    let Some((scheme, rest)) = url.trim_start().split_once(':') else {
        return false;
    };
    let Some((says, data)) = rest.split_once(',') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("data") {
        return false;
    }
    let bytes = from_percent(data);
    let letters = String::from_utf8_lossy(&bytes);
    let is_base64 = |part: &str| part.trim().eq_ignore_ascii_case("base64");
    let parts = || says.split(';').skip(1);
    let more_than_the_body = *bytes != *data.as_bytes() || is_printed_pdf(says, &bytes);
    if !parts().last().is_some_and(is_base64) && more_than_the_body {
        read_bytes(says, picture, &bytes, out);
    }
    if base64 || parts().any(is_base64) {
        read_document(says, picture, &letters, out);
        return true;
    }
    // A comma in quotation marks does not end what an address says.
    let word = letters.to_ascii_lowercase().find(";base64,");
    let after_word = word.map(|at| &letters[at + ";base64,".len()..]);
    if let Some(data) = after_word.filter(|_| says.matches('"').count() % 2 == 1) {
        read_document(says, picture, data, out);
    }
    let after_comma = letters.rsplit(',').next();
    let mut all_the_same = out.another();
    let mut read: Vec<String> = Vec::new();
    for data in [Some(&*letters), after_comma, after_word] {
        let data = only_letters(data.unwrap_or_default(), "+/-_");
        if data.is_empty() || read.contains(&data) {
            continue;
        }
        let (texts, seen) = (all_the_same.texts.len(), all_the_same.unscanned.said());
        let files = all_the_same.seen.len();
        read_document("", true, &data, &mut all_the_same);
        // What is called a text is read as one whatever its first bytes are.
        if is_declared_text(says) && all_the_same.unscanned.said() != seen {
            read_document(says, true, &data, &mut all_the_same);
        }
        let new = all_the_same.texts[texts..].iter().map(String::len);
        let files = all_the_same.seen[files..].iter();
        let files = files.filter_map(|seen| seen.bytes.as_ref()).map(Vec::len);
        out.tolerant += new.chain(files).sum::<usize>();
        if out.tolerant > MOST_TOLERANT {
            out.unread = Some(UNREAD_DOCUMENT);
            break;
        }
        read.push(data);
    }
    out.texts.append(&mut all_the_same.texts);
    out.saw_too(all_the_same.seen);
    // Of one document there may be several readings, and it is one. A picture is none that
    // its sender calls a text, even where it stands inside a page.
    let seen = all_the_same.unscanned;
    if let Some(first) = seen.each.first() {
        out.unscanned.sent(false, &out.at, first.what);
        if seen.pictures > 0 || seen.each.iter().any(|one| one.picture) {
            out.unscanned.is_a_picture_too();
        }
    } else if seen.pictures > 0 {
        out.saw(picture && may_be_picture(says), A_PICTURE);
    }
    true
}

/// The bytes of a text in which any may be written in percent. A percent that is followed
/// by no two hex digits is one itself.
fn from_percent(text: &str) -> std::borrow::Cow<'_, [u8]> {
    let mut rest = text.as_bytes();
    if !rest.contains(&b'%') {
        return rest.into();
    }
    let digit = |b: &u8| char::from(*b).to_digit(16);
    let mut bytes = Vec::with_capacity(rest.len());
    while let Some((first, after)) = rest.split_first() {
        let written = match after {
            [high, low, ..] if *first == b'%' => digit(high).zip(digit(low)),
            _ => None,
        };
        bytes.push(written.map_or(*first, |(high, low)| (high * 16 + low) as u8));
        rest = if written.is_some() {
            &after[2..]
        } else {
            after
        };
    }
    bytes.into()
}

/// Read a document written in base64, which its sender calls `kind`. `picture` is whether it
/// stands in a place for a picture.
pub(crate) fn read_document(kind: &str, picture: bool, data: &str, out: &mut Beside) {
    let (pictures, documents) = (out.unscanned.pictures, out.unscanned.documents);
    read_letters(kind, picture, data, out);
    // The two alphabets differ in two letters, and a reader of the older one may pass over
    // those of the other.
    if data.contains(['-', '_']) {
        let mut other = out.another();
        read_letters(kind, picture, &only_letters(data, "+/"), &mut other);
        out.texts.append(&mut other.texts);
        out.saw_too(other.seen);
        // One document in two readings is one, and the stricter of the two kinds.
        let seen = other.unscanned;
        let first = seen.each.first();
        if let Some(first) = first.filter(|_| out.unscanned.documents == documents) {
            let was_picture = out.unscanned.pictures > pictures;
            out.unscanned.pictures = pictures;
            out.unscanned.sent(false, &out.at, first.what);
            if was_picture {
                out.unscanned.is_a_picture_too();
            }
        } else if seen.pictures > 0 && out.unscanned.pictures == pictures {
            out.saw(true, A_PICTURE);
        }
    }
}

/// What a tolerant reader of base64 takes of `data`: letters, digits and `more`. One letter
/// more than whole bytes take says nothing.
fn only_letters(data: &str, more: &str) -> String {
    let of_base64 = |c: &char| c.is_ascii_alphanumeric() || more.contains(*c);
    let mut data: String = data.chars().filter(of_base64).collect();
    data.truncate(data.len() - usize::from(data.len() % 4 == 1));
    data
}

fn read_letters(kind: &str, picture: bool, data: &str, out: &mut Beside) {
    // A large picture is told by its beginning, before the rest is decoded, and a large
    // PDF by its first streams.
    let begins = decoded(data, 24).unwrap_or_default();
    let known = !is_declared_text(kind) && is_known_format(&begins);
    if known && (!may_be_text(&begins) || a_part_is_no_text(data)) {
        if tokenfuse_filetext::is_candidate(&begins) {
            out.saw_file(kind, || decoded(data, MOST_OF_A_FILE.div_ceil(3) * 4));
            return;
        }
        out.saw(
            picture && may_be_picture(kind) && is_picture(&begins),
            &begins,
        );
        return;
    }
    let Some(bytes) = decoded(data, usize::MAX) else {
        out.unread = Some(UNREAD_DOCUMENT);
        return;
    };
    read_bytes(kind, picture, &bytes, out);
}

/// Read the bytes of a document, which its sender calls `kind`.
fn read_bytes(kind: &str, picture: bool, bytes: &[u8], out: &mut Beside) {
    let whole = || Some(bytes[..bytes.len().min(MOST_OF_A_FILE)].to_vec());
    let utf8 = std::str::from_utf8(bytes).is_ok();
    let (little, little_reads) = utf16(bytes, u16::from_le_bytes);
    let (big, big_reads) = utf16(bytes, u16::from_be_bytes);
    if !(utf8 || little_reads || big_reads || is_text_in_bytes(bytes)) {
        // The first line of a PDF can be printed, and what follows it cannot.
        if !is_declared_text(kind) && is_known_format(after_a_few_bytes(bytes)) {
            let begins = after_a_few_bytes(bytes);
            if tokenfuse_filetext::is_candidate(bytes) {
                out.saw_file(kind, whole);
                return;
            }
            out.saw(
                picture && may_be_picture(kind) && is_picture(begins),
                begins,
            );
            return;
        }
        out.unread = Some(UNREAD_DOCUMENT);
    } else if is_printed_pdf(kind, bytes) {
        // What can be seen in it is scanned below, and its text may be compressed.
        out.saw(false, PDF);
    } else if !is_declared_text(kind) && tokenfuse_filetext::is_candidate(bytes) {
        // So may be what is in an archive whose every byte is a letter.
        out.saw_file(kind, whole);
    }
    // Bytes that are no UTF-8 may still have letters of it among them.
    out.texts
        .push(without_zeros(&String::from_utf8_lossy(bytes)));
    if utf8 && !bytes.contains(&0) {
        return;
    }
    out.texts.extend([little, big]);
    // Byte by byte, in the encodings that keep the letters of ASCII where they are. A
    // higher byte is some letter of its own, which joins no number beside it.
    let letters = bytes.iter().map(|b| match b {
        0..=0x7f => char::from(*b),
        _ => char::REPLACEMENT_CHARACTER,
    });
    out.texts.push(letters.filter(|c| *c != '\0').collect());
}

/// Whether a name ends as one of a PDF, in quotation marks or out of them.
fn is_name_of_pdf(name: &str) -> bool {
    let name = String::from_utf8_lossy(&from_percent(name)).to_ascii_lowercase();
    name.trim_end_matches(|c: char| !c.is_ascii_alphanumeric())
        .ends_with("pdf")
}

/// Whether the kind of a document, or the name of a file beside it, is the one of a PDF.
fn is_called_pdf(kind: &str) -> bool {
    let kind = String::from_utf8_lossy(&from_percent(kind)).to_ascii_lowercase();
    let mut parts = kind.split(';');
    let first = parts.next().unwrap_or_default();
    first.contains("pdf") || parts.any(is_name_of_pdf)
}

/// Whether a document that is a text byte by byte is a PDF for all that. Its streams may be
/// compressed and then written in letters, and no scan of those letters finds what they hold.
/// Readers look for the mark of a PDF in the first 1024 bytes, and some repair one that has
/// none, so what is called a PDF is one without it.
fn is_printed_pdf(kind: &str, bytes: &[u8]) -> bool {
    // A comma in the quoted name of a file does not end what an address says, so what comes
    // before the document may be as long as that name.
    let most = if kind.contains('"') { usize::MAX } else { 1024 };
    let begins = &bytes[..bytes.len().min(most)];
    !is_declared_text(kind)
        && (is_called_pdf(kind) || begins.windows(PDF.len()).any(|few| few == PDF))
}

/// Whether the beginning of a document is one of a text in any encoding, as far as it goes.
fn may_be_text(begins: &[u8]) -> bool {
    (is_utf8_so_far(begins) && !begins.contains(&0))
        || is_text_in_bytes(begins)
        || utf16(begins, u16::from_le_bytes).1
        || utf16(begins, u16::from_be_bytes).1
}

/// Whether bytes are UTF-8, but for a character that is cut at their end.
fn is_utf8_so_far(bytes: &[u8]) -> bool {
    match std::str::from_utf8(bytes) {
        Ok(_) => true,
        Err(why) => why.error_len().is_none(),
    }
}

/// Whether a large document shows before its end that all of it is a text in no encoding.
fn a_part_is_no_text(data: &str) -> bool {
    std::iter::successors(Some(4096_usize), |most| most.checked_mul(4))
        .take_while(|most| *most < data.len())
        .filter_map(|most| decoded(data, most))
        .any(|part| {
            let control = |order: fn([u8; 2]) -> u16| {
                let units = part.as_chunks::<2>().0.iter().map(|two| order(*two));
                char::decode_utf16(units).flatten().any(is_control)
            };
            !is_utf8_so_far(&part)
                && !is_text_in_bytes(&part)
                && control(u16::from_le_bytes)
                && control(u16::from_be_bytes)
        })
}

/// A document from its mark on, where a few bytes stand before it: a byte order mark, white
/// space, or before the mark of a PDF anything at all. Its readers pass over those.
fn after_a_few_bytes(bytes: &[u8]) -> &[u8] {
    const FEW: usize = 32;
    let few = &bytes[..bytes.len().min(FEW)];
    if let Some(at) = few.windows(PDF.len()).position(|few| few == PDF) {
        return &bytes[at..];
    }
    let rest = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let blank = rest
        .iter()
        .take(FEW)
        .take_while(|b| b.is_ascii_whitespace());
    &rest[blank.count()..]
}

fn without_zeros(text: &str) -> String {
    text.replace('\0', "")
}

/// Whether its sender says of a document nothing but that it is a picture. The bytes of a
/// picture may hold a PDF too, which a reader of documents finds.
fn may_be_picture(kind: &str) -> bool {
    let kind = kind.split(';').next().unwrap_or_default();
    let kind = kind.trim().to_ascii_lowercase();
    kind.is_empty() || kind.starts_with("image/")
}

/// Whether its sender calls a document a text. Such a document is always read as one.
fn is_declared_text(kind: &str) -> bool {
    let kind = kind.split(';').next().unwrap_or_default();
    let kind = kind.trim().to_ascii_lowercase();
    let ends = ["json", "xml", "yaml", "svg"];
    kind.starts_with("text/") || ends.iter().any(|end| kind.ends_with(end))
}

/// Whether a document is of a known format that is no text, by its first bytes: a
/// picture, a PDF, a sound, a film, an archive, or an office document in either form.
fn is_known_format(bytes: &[u8]) -> bool {
    let first: [&[u8]; 28] = [
        PDF,
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        b"\x1a\x45\xdf\xa3",
        b"FLV\x01",
        b"\0\0\x01\xba",
        b"\0\0\x01\xb3",
        b"#!AMR",
        b"ADIF",
        b"\x30\x26\xb2\x75\x8e\x66\xcf\x11",
        b"OggS",
        b"fLaC",
        b"ID3\x02",
        b"ID3\x03",
        b"ID3\x04",
        b"\xff\xfb",
        b"\xff\xfa",
        b"\xff\xf3",
        b"\xff\xf2",
        b"\xff\xf1",
        b"\xff\xf9",
        b"\x1f\x8b",
        b"7z\xbc\xaf\x27\x1c",
        b"\xfd7zXZ\0",
        b"\x28\xb5\x2f\xfd",
        b"Rar!\x1a\x07",
        b"BZh91AY&SY",
    ];
    let riff = [&b"WAVE"[..], b"AVI "];
    let form = [&b"AIFF"[..], b"AIFC"];
    let atoms = [&b"ftyp"[..], b"moov", b"mdat", b"wide", b"free", b"skip"];
    is_picture(bytes)
        || first.iter().any(|mark| bytes.starts_with(mark))
        || (bytes.starts_with(b"RIFF") && riff.iter().any(|kind| has_at(bytes, 8, kind)))
        || (bytes.starts_with(b"FORM") && form.iter().any(|kind| has_at(bytes, 8, kind)))
        || (bytes.starts_with(b"\0") && atoms.iter().any(|atom| has_at(bytes, 4, atom)))
        // A film in packets of 188 bytes, each with the same first byte.
        || [0, 188, 376].iter().all(|at| has_at(bytes, *at, b"G"))
}

/// What a document of a known format is, for the one who sent it.
fn name_of(bytes: &[u8]) -> &'static str {
    let any = |marks: &[&[u8]]| marks.iter().any(|mark| bytes.starts_with(mark));
    if is_picture(bytes) {
        return "a picture that is not sent as one";
    }
    if any(&[PDF]) {
        return "a PDF";
    }
    if any(&[b"PK", b"\xd0\xcf\x11\xe0"]) {
        return "an office document or an archive";
    }
    if any(&[b"\x1f\x8b", b"7z", b"\xfd7z", b"\x28\xb5", b"Rar!", b"BZh"]) {
        return "an archive";
    }
    if any(&[
        b"OggS", b"fLaC", b"ID3", b"\xff", b"FORM", b"#!AMR", b"ADIF",
    ]) || has_at(bytes, 8, b"WAVE")
    {
        return "a sound";
    }
    "a film or a sound"
}

/// The mark of a PDF.
const PDF: &[u8] = b"%PDF-";

/// The mark of a picture, for one that was told by another reading.
const A_PICTURE: &[u8] = b"GIF89a";

/// Whether a document is a picture, by its first bytes.
fn is_picture(bytes: &[u8]) -> bool {
    let first: [&[u8]; 7] = [
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF87a",
        b"GIF89a",
        b"II*\0",
        b"MM\0*",
        b"\0\0\x01\0",
    ];
    // The brands of HEIC and AVIF. A film has the same beginning and another brand.
    let brands = [&b"heic"[..], b"heix", b"hevc", b"mif1", b"msf1", b"avif"];
    first.iter().any(|mark| bytes.starts_with(mark))
        || (bytes.starts_with(b"RIFF") && has_at(bytes, 8, b"WEBP"))
        || (bytes.starts_with(b"BM") && has_at(bytes, 6, &[0; 4]))
        || (bytes.starts_with(b"\0")
            && has_at(bytes, 4, b"ftyp")
            && brands.iter().any(|brand| has_at(bytes, 8, brand)))
}

fn has_at(bytes: &[u8], at: usize, mark: &[u8]) -> bool {
    bytes.get(at..).is_some_and(|rest| rest.starts_with(mark))
}

/// Whether every byte is one of a text: printable, a tab, the end of a line, or a letter
/// of some encoding above ASCII.
fn is_text_in_bytes(bytes: &[u8]) -> bool {
    let of_a_text = |b: &u8| matches!(b, b'\t' | b'\n' | b'\r' | b' '..=b'~' | 0x80..);
    bytes.iter().all(of_a_text)
}

/// Whether a character is a control that no text has.
fn is_control(c: char) -> bool {
    c.is_control() && !matches!(c, '\t' | '\n' | '\r')
}

/// The text that `bytes` are in UTF-16 of one order, a unit that is none being U+FFFD, and
/// whether they look like one: they begin with the mark of that order or one unit in
/// sixteen is of ASCII or Latin-1, none is a control, and hardly one is no letter at all.
fn utf16(bytes: &[u8], order: fn([u8; 2]) -> u16) -> (String, bool) {
    let units = || bytes.as_chunks::<2>().0.iter().map(|two| order(*two));
    let text: String = char::decode_utf16(units())
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    let no_letter = |c: &char| matches!(*c, '\u{e000}'..='\u{f8ff}' | char::REPLACEMENT_CHARACTER);
    let all = bytes.len() / 2;
    let narrow = units().filter(|unit| *unit < 0x100).count();
    let marked = units().next() == Some(0xfeff);
    let bad = text.chars().filter(no_letter).count();
    let reads = (marked || narrow * 16 >= all) && !text.contains(is_control) && bad <= 1 + all / 32;
    (without_zeros(&text), reads)
}

/// Base64 as the tolerant readers of it take it: of either alphabet, over several lines,
/// with its padding or without. At most the first `most` letters, a multiple of four.
fn decoded(data: &str, most: usize) -> Option<Vec<u8>> {
    use base64::engine::{general_purpose, DecodePaddingMode, GeneralPurpose};
    use base64::Engine as _;
    let config = general_purpose::NO_PAD
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true);
    let plain: Vec<u8> = data
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .take(most)
        .map(|b| match b {
            b'-' => b'+',
            b'_' => b'/',
            b => b,
        })
        .collect();
    let engine = GeneralPurpose::new(&base64::alphabet::STANDARD, config);
    engine.decode(plain).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A large PDF is told by its first streams. What is after them is not decoded, which
    /// shows here because it cannot be.
    /// An address that may be read in many ways takes a bounded number of times its size.
    #[test]
    fn an_address_read_in_many_ways_is_held_within_a_bound() {
        let held = |times: usize| {
            let data = "-_8A".repeat(times);
            let url = format!("data:text/plain,%41,;base64,{data}");
            let told = documents_of(
                &json!({ "content": [
                { "type": "image_url", "image_url": url },
                { "type": "image_url", "image_url": url },
            ] }),
                Default::default(),
            );
            let size: usize = told.texts.iter().map(String::len).sum();
            (size / (2 * url.len()), told.unread)
        };
        assert_eq!(held(1_000).1, None);
        let (times, unread) = held(1_500_000);
        assert_eq!(unread, Some(UNREAD_DOCUMENT));
        assert!(times <= 14, "{times}");
    }

    #[test]
    fn a_large_known_document_is_not_decoded_to_its_end() {
        use base64::Engine as _;
        let read = |bytes: &[u8]| {
            let data = base64::engine::general_purpose::STANDARD.encode(bytes);
            let data = format!("{data}{}", "!".repeat(40_000));
            let source = json!({ "type": "base64", "media_type": "application/pdf", "data": data });
            documents_of(
                &json!({ "content": [{ "type": "document", "source": source }] }),
                Default::default(),
            )
        };
        let head = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\nstream\n";
        let stream = [0x9c, 0, 1, 0xff, 0, 0x03].repeat(2_000);
        let told = read(&[&head[..], &stream].concat());
        assert_eq!((told.texts.len(), told.unread), (0, None));
        assert_eq!(told.unscanned.said().as_deref(), Some("1 document(s)"));
        // As far as it goes this one is a text, so all of it is looked at.
        let words = b"BT (a note) Tj ET\n".repeat(700);
        let told = read(&[&head[..], &words].concat());
        assert_eq!(told.unread, Some(UNREAD_DOCUMENT));
    }

    /// Whatever a judge reads of a request by name has one spelling (invariant 198). The
    /// names are taken from the sources, so a new one cannot be forgotten.
    #[test]
    fn every_name_that_is_read_has_one_spelling() {
        // Of the scan of tools, the part that reads a request: the rest of it reads what
        // a tool server answers.
        let scan = include_str!("../../core/src/mcp.rs");
        let scan = scan.split("pub fn declared_tools(").nth(1).unwrap();
        let scan = scan.split("\n}\n").next().unwrap();
        assert!(scan.contains("get(\"parameters\")"));
        let sources = [
            scan,
            include_str!("wire.rs"),
            include_str!("pricemode.rs"),
            include_str!("declaredscan.rs"),
            include_str!("../../core/src/injection.rs"),
            include_str!("../../core/src/loops.rs"),
            include_str!("../../core/src/taint.rs"),
        ];
        // Members of an answer, which are the provider's.
        let of_an_answer = ["annotations", "choices", "message", "usage"];
        let mut names = std::collections::BTreeSet::new();
        for source in sources {
            let code = source.split("#[cfg(test)]").next().unwrap();
            for asks in ["get(\"", "text(\"", "pointer(\"/"] {
                let asked = code.split(asks).skip(1);
                let asked = asked.filter_map(|rest| rest.split('"').next());
                names.extend(asked.flat_map(|name| name.split('/')));
            }
        }
        assert!(names.contains("messages") && names.contains("data"));
        names.retain(|name| !of_an_answer.contains(name));
        for name in names.iter().chain(HOLDERS).chain(ADDRESSES) {
            assert!(READ_MEMBERS.contains(name), "{name}");
        }
    }

    #[test]
    fn the_anthropic_door_reads_max_tokens_and_never_asks_for_more_than_one_completion() {
        let v = json!({"model": "claude-haiku-4-5", "max_tokens": 64, "stream": true});
        let p = Wire::Anthropic.parse_request(&v);
        assert_eq!(p.model, "claude-haiku-4-5");
        assert_eq!(p.max_tokens, Some(64));
        assert!(p.stream);
        assert_eq!(p.completions, 1);
    }

    #[test]
    fn the_openai_door_prefers_max_completion_tokens_over_the_deprecated_name() {
        let v = json!({"model": "gpt-4o", "max_tokens": 16, "max_completion_tokens": 4096});
        assert_eq!(Wire::OpenAi.parse_request(&v).max_tokens, Some(4096));
    }

    #[test]
    fn the_openai_door_still_reads_the_deprecated_name_when_it_is_the_only_one() {
        let v = json!({"model": "gpt-4o", "max_tokens": 16});
        assert_eq!(Wire::OpenAi.parse_request(&v).max_tokens, Some(16));
    }

    #[test]
    fn a_request_asking_for_several_completions_says_so() {
        let v = json!({"model": "gpt-4o", "n": 4});
        assert_eq!(Wire::OpenAi.parse_request(&v).completions, 4);
    }

    #[test]
    fn a_nonsense_completion_count_is_one_and_never_zero() {
        for bad in [json!(0), json!(-3), json!("4"), json!(null), json!({})] {
            let v = json!({"model": "gpt-4o", "n": bad});
            assert_eq!(
                Wire::OpenAi.parse_request(&v).completions,
                1,
                "n={bad} must fall back to one completion, never zero"
            );
        }
    }

    #[test]
    fn an_output_limit_that_is_not_a_whole_number_is_absent_rather_than_guessed() {
        for bad in [json!("4096"), json!(1.5), json!(-1), json!(null)] {
            let v = json!({"model": "gpt-4o", "max_completion_tokens": bad});
            assert_eq!(Wire::OpenAi.parse_request(&v).max_tokens, None);
        }
    }

    #[test]
    fn a_body_that_is_not_an_object_still_parses_into_safe_defaults() {
        for v in [json!([]), json!("hello"), json!(7), json!(null)] {
            let p = Wire::OpenAi.parse_request(&v);
            assert_eq!(p.model, "unknown");
            assert_eq!(p.max_tokens, None);
            assert!(!p.stream);
            assert_eq!(p.completions, 1);
        }
    }

    #[test]
    fn each_door_knows_its_own_path() {
        assert_eq!(Wire::Anthropic.route_path(), "/v1/messages");
        assert_eq!(Wire::OpenAi.route_path(), "/v1/chat/completions");
    }

    #[test]
    fn a_declared_wire_wins_over_whatever_the_upstream_url_looks_like() {
        let w = Wire::from_declaration(
            Some("openai"),
            Some("https://api.anthropic.com/v1/messages"),
        );
        assert_eq!(w, Wire::OpenAi);
    }

    #[test]
    fn an_undeclared_wire_is_read_off_the_upstream_path() {
        assert_eq!(
            Wire::from_declaration(None, Some("https://api.openai.com/v1/chat/completions")),
            Wire::OpenAi
        );
        assert_eq!(
            Wire::from_declaration(None, Some("https://api.anthropic.com/v1/messages")),
            Wire::Anthropic
        );
    }

    #[test]
    fn an_upstream_that_says_nothing_leaves_every_existing_deployment_where_it_was() {
        assert_eq!(Wire::from_declaration(None, None), Wire::Anthropic);
        assert_eq!(
            Wire::from_declaration(None, Some("http://localhost:9999/proxy")),
            Wire::Anthropic
        );
        assert_eq!(
            Wire::from_declaration(Some(""), Some("http://localhost:9999/proxy")),
            Wire::Anthropic
        );
    }

    #[test]
    fn a_bedrock_upstream_url_alone_never_makes_the_converse_wire() {
        for url in [
            "https://bedrock-runtime.eu-central-1.amazonaws.com",
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/x/converse",
        ] {
            assert_eq!(Wire::from_declaration(None, Some(url)), Wire::Anthropic);
        }
        assert_eq!(
            Wire::from_declaration(Some("converse"), None),
            Wire::Converse
        );
    }

    #[test]
    fn an_unrecognised_declaration_falls_back_rather_than_inventing_a_third_shape() {
        assert_eq!(
            Wire::from_declaration(Some("gemini"), None),
            Wire::Anthropic
        );
    }

    #[test]
    fn a_declaration_is_read_without_regard_to_case() {
        assert_eq!(Wire::from_declaration(Some("OpenAI"), None), Wire::OpenAi);
        assert_eq!(Wire::from_declaration(Some("OPENAI"), None), Wire::OpenAi);
    }

    #[test]
    fn a_declaration_with_stray_whitespace_is_still_a_declaration() {
        assert_eq!(
            Wire::from_declaration(Some("  openai  "), None),
            Wire::OpenAi
        );
        assert_eq!(
            Wire::from_declaration(
                Some("\tanthropic\n"),
                Some("https://api.openai.com/v1/chat/completions")
            ),
            Wire::Anthropic
        );
    }

    #[test]
    fn an_explicit_anthropic_declaration_beats_an_upstream_url_that_looks_like_openai() {
        let w = Wire::from_declaration(
            Some("anthropic"),
            Some("https://api.openai.com/v1/chat/completions"),
        );
        assert_eq!(w, Wire::Anthropic);
    }

    // --- system_text (semantic cache partition key) ---

    #[test]
    fn the_openai_door_finds_the_system_prompt_where_that_wire_keeps_it() {
        let v = json!({"model":"gpt-4o","messages":[
            {"role":"system","content":"You are terse."},
            {"role":"user","content":"hi"}
        ]});
        assert_eq!(Wire::OpenAi.system_text(&v), "You are terse.");
    }

    #[test]
    fn the_o_series_developer_role_is_a_system_prompt_too() {
        let v = json!({"model":"o1","messages":[
            {"role":"developer","content":"Answer in one word."},
            {"role":"user","content":"hi"}
        ]});
        assert_eq!(Wire::OpenAi.system_text(&v), "Answer in one word.");
    }

    #[test]
    fn two_openai_requests_with_different_system_prompts_do_not_share_a_partition() {
        let a = json!({"model":"gpt-4o","messages":[
            {"role":"system","content":"Answer in English."},
            {"role":"user","content":"hi"}]});
        let b = json!({"model":"gpt-4o","messages":[
            {"role":"system","content":"Answer in French."},
            {"role":"user","content":"hi"}]});
        assert_ne!(
            Wire::OpenAi.system_text(&a),
            Wire::OpenAi.system_text(&b),
            "an empty system text on both is how one caller gets the other's answer"
        );
    }

    #[test]
    fn several_system_messages_are_read_in_order_and_joined() {
        let v = json!({"model":"gpt-4o","messages":[
            {"role":"system","content":"Be terse."},
            {"role":"user","content":"hi"},
            {"role":"system","content":"Be polite."}
        ]});
        assert_eq!(Wire::OpenAi.system_text(&v), "Be terse. Be polite.");
    }

    #[test]
    fn an_openai_system_message_carrying_content_parts_is_read_as_text() {
        let v = json!({"model":"gpt-4o","messages":[
            {"role":"system","content":[{"type":"text","text":"Be terse."}]},
            {"role":"user","content":"hi"}
        ]});
        assert_eq!(Wire::OpenAi.system_text(&v), "Be terse.");
    }

    #[test]
    fn the_anthropic_door_reads_the_field_it_always_read() {
        let v = json!({"model":"claude-haiku-4-5","system":"You are terse."});
        assert_eq!(Wire::Anthropic.system_text(&v), "You are terse.");
        let arr = json!({"model":"claude-haiku-4-5",
            "system":[{"type":"text","text":"You are terse."}]});
        assert_eq!(Wire::Anthropic.system_text(&arr), "You are terse.");
    }

    #[test]
    fn a_messages_array_that_is_empty_or_full_of_nonsense_is_read_without_panicking() {
        for bad in [
            json!({"model":"gpt-4o","messages":[]}),
            json!({"model":"gpt-4o","messages":["hi", 3, null, []]}),
            json!({"model":"gpt-4o","messages":{"role":"system"}}),
            json!({"model":"gpt-4o"}),
        ] {
            assert_eq!(Wire::OpenAi.system_text(&bad), "");
        }
    }

    #[test]
    fn a_body_with_no_system_prompt_anywhere_yields_an_empty_string_on_both_doors() {
        let v = json!({"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]});
        assert_eq!(Wire::OpenAi.system_text(&v), "");
        assert_eq!(Wire::Anthropic.system_text(&json!({"model":"x"})), "");
    }

    // --- prepare_upstream_body (stream_options.include_usage injection) ---

    #[test]
    fn a_streamed_openai_request_is_asked_to_report_its_usage() {
        let body = bytes::Bytes::from(r#"{"model":"gpt-4o","stream":true}"#);
        let out = Wire::OpenAi.prepare_upstream_body(&body, true).unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["stream_options"]["include_usage"], json!(true));
    }

    #[test]
    fn a_caller_that_already_answered_the_question_is_not_overruled() {
        for already in [json!(true), json!(false)] {
            let body = bytes::Bytes::from(
                serde_json::json!({"model":"gpt-4o","stream":true,
                    "stream_options":{"include_usage": already}})
                .to_string(),
            );
            assert!(
                Wire::OpenAi.prepare_upstream_body(&body, true).is_none(),
                "include_usage={already} was the caller's choice and stays"
            );
        }
    }

    #[test]
    fn a_stream_options_that_is_not_an_object_is_left_exactly_as_it_came() {
        for odd in [json!("yes"), json!(3), json!([]), json!(null)] {
            let body = bytes::Bytes::from(
                serde_json::json!({"model":"gpt-4o","stream":true,"stream_options": odd})
                    .to_string(),
            );
            assert!(Wire::OpenAi.prepare_upstream_body(&body, true).is_none());
        }
    }

    #[test]
    fn nothing_is_added_to_a_request_that_does_not_stream_or_to_the_other_door() {
        let body = bytes::Bytes::from(r#"{"model":"gpt-4o"}"#);
        assert!(Wire::OpenAi.prepare_upstream_body(&body, false).is_none());
        let anth = bytes::Bytes::from(r#"{"model":"claude-haiku-4-5","stream":true}"#);
        assert!(Wire::Anthropic.prepare_upstream_body(&anth, true).is_none());
    }

    #[test]
    fn a_body_that_is_not_an_object_is_left_alone_rather_than_replaced() {
        let body = bytes::Bytes::from("[1,2,3]");
        assert!(Wire::OpenAi.prepare_upstream_body(&body, true).is_none());
    }

    #[test]
    fn two_openai_requests_with_different_system_prompts_land_in_different_cache_partitions() {
        // Same shape as the pre-existing Anthropic regression test
        // (`system_text_different_array_systems_land_in_different_partitions`
        // in proxy.rs): a unit test on `system_text` alone proves the string
        // differs, but the actual failure mode this task exists to close is
        // two callers sharing a semantic-cache partition. This proves the
        // partition key itself, via the same `SemanticCache::partition_key`
        // the proxy's cache lookup calls at crates/gateway/src/proxy.rs.
        use tokenfuse_core::SemanticCache;

        let a = json!({"model":"gpt-4o","messages":[
            {"role":"system","content":"Answer in English."},
            {"role":"user","content":"hi"}]});
        let b = json!({"model":"gpt-4o","messages":[
            {"role":"system","content":"Answer in French."},
            {"role":"user","content":"hi"}]});

        let partition_a = SemanticCache::partition_key(
            "gpt-4o",
            &Wire::OpenAi.system_text(&a),
            "",
            "",
            "default",
        );
        let partition_b = SemanticCache::partition_key(
            "gpt-4o",
            &Wire::OpenAi.system_text(&b),
            "",
            "",
            "default",
        );
        assert_ne!(
            partition_a, partition_b,
            "two OpenAI callers with different system prompts must not share a cache partition"
        );
    }
}
