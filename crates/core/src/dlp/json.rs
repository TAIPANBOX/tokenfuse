//! Scanning and masking JSON by what it says rather than how it is escaped.
//!
//! [`scan_json`] reads each string value, object key and number of a document
//! decoded, follows JSON written inside a string, and reports where in the
//! original text each finding is. [`mask_json`] replaces those places and
//! nothing else: every other byte, a repeated key and the spelling of a number
//! included, is as it was. A masked number becomes a string, so the result is
//! JSON whenever the input was.
//!
//! What cannot be read or masked is refused ([`CannotMask`]), never passed
//! through: a caller that gets an error must not forward the text.

use std::collections::HashSet;
use std::rc::Rc;
use std::sync::OnceLock;

use regex::Regex;

use super::{join_overlaps, join_scans, scan_open, scan_pii, spans_overlap, Finding};

/// How many times JSON may be written inside a string of other JSON. More than
/// this is refused rather than read as plain text.
pub const MAX_NESTING: usize = 8;

/// What [`scan_json`] found: byte spans of the text it was given. The two lists
/// may overlap; [`mask_json`] then masks both whole, under the secret's name. A span of a number is the
/// whole number. A private key split over several values is one finding in each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JsonFindings {
    pub secrets: Vec<Finding>,
    pub pii: Vec<Finding>,
}

/// Why a text was not scanned or masked. Says nothing of what the text holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CannotMask {
    /// The text is not one JSON document.
    NotJson,
    /// JSON inside a string, more than [`MAX_NESTING`] deep.
    TooDeep,
    /// Two keys of one object would read the same once masked, and a reader
    /// would drop one of the values.
    SameKeys,
}

impl std::fmt::Display for CannotMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CannotMask::NotJson => "the text is not JSON",
            CannotMask::TooDeep => "JSON is nested in strings too deep to be read",
            CannotMask::SameKeys => "masking would give one object two equal keys",
        })
    }
}

impl std::error::Error for CannotMask {}

/// Find secrets and personal data in a JSON document.
pub fn scan_json(text: &str, secrets: bool, pii: bool) -> Result<JsonFindings, CannotMask> {
    let leaves = read(text)?;
    let mut out = JsonFindings::default();
    for (leaf, found) in leaves.iter().zip(find(&leaves, secrets, pii)) {
        out.secrets
            .extend(found.secrets.iter().map(|f| leaf.in_source(f)));
        out.pii.extend(found.pii.iter().map(|f| leaf.in_source(f)));
    }
    Ok(out)
}

/// Replace what [`scan_json`] finds with `[REDACTED:kind]`.
pub fn mask_json(text: &str, secrets: bool, pii: bool) -> Result<String, CannotMask> {
    let leaves = read(text)?;
    let mut masked: Vec<(&Leaf, Vec<Finding>)> = Vec::new();
    for (leaf, found) in leaves.iter().zip(find(&leaves, secrets, pii)) {
        let chosen = join_scans(found.secrets, found.pii);
        if !chosen.is_empty() {
            masked.push((leaf, chosen));
        }
    }
    keys_stay_apart(&leaves, &masked)?;

    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for (leaf, chosen) in &masked {
        for f in chosen {
            let f = leaf.in_source(f);
            out.push_str(&text[done..f.start]);
            out.push_str(&leaf.quote);
            out.push_str(&format!("[REDACTED:{}]", f.kind));
            out.push_str(&leaf.quote);
            done = f.end;
        }
    }
    out.push_str(&text[done..]);
    Ok(out)
}

/// Those of `these` that none of `first` overlaps. Both lists are in order and
/// neither overlaps itself.
fn clear_of(these: Vec<Finding>, first: &[Finding]) -> Vec<Finding> {
    let mut next = 0;
    these
        .into_iter()
        .filter(|f| {
            while first.get(next).is_some_and(|s| s.end <= f.start) {
                next += 1;
            }
            !first.get(next).is_some_and(|s| spans_overlap(s, f))
        })
        .collect()
}

fn keys_stay_apart(leaves: &[Leaf], masked: &[(&Leaf, Vec<Finding>)]) -> Result<(), CannotMask> {
    let mut names: HashSet<(usize, String)> = HashSet::new();
    let mut objects: HashSet<usize> = HashSet::new();
    for (leaf, chosen) in masked {
        let Slot::Key(object) = leaf.slot else {
            continue;
        };
        let mut name = String::new();
        let mut done = 0;
        for f in chosen {
            name.push_str(&leaf.text[done..f.start]);
            name.push_str(&format!("[REDACTED:{}]", f.kind));
            done = f.end;
        }
        name.push_str(&leaf.text[done..]);
        objects.insert(object);
        if !names.insert((object, name)) {
            return Err(CannotMask::SameKeys);
        }
    }
    for leaf in leaves {
        let Slot::Key(object) = leaf.slot else {
            continue;
        };
        if !objects.contains(&object) {
            continue;
        }
        // A masked key's own text is never in `names`, so this finds only a key
        // that was written like the mask from the start.
        if names.contains(&(object, leaf.text.clone())) {
            return Err(CannotMask::SameKeys);
        }
    }
    Ok(())
}

// -- Reading -----------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// A key of the object with this number.
    Key(usize),
    /// A string that is the value of a key, or the whole document.
    Member,
    /// A string in an array.
    Element,
    Number,
}

/// One string or number, decoded.
struct Leaf {
    text: String,
    slot: Slot,
    /// From this text back to the source, one step for each string it is in.
    steps: Vec<Rc<Step>>,
    /// The quotation mark to put around a mask that replaces a bare number, as
    /// it is spelled at this depth. Empty for a string, which has its own.
    quote: String,
}

impl Leaf {
    /// `f`, a finding in this leaf's text, as a finding in the source.
    fn in_source(&self, f: &Finding) -> Finding {
        let (mut start, mut end) = match self.slot {
            // A number is replaced whole: a part of one is no JSON.
            Slot::Number => (0, self.text.len()),
            _ => (f.start, f.end),
        };
        for step in &self.steps {
            (start, end) = (step.back(start).0, step.back(end - 1).1);
        }
        Finding {
            kind: f.kind,
            start,
            end,
        }
    }
}

/// How a decoded string lines up with the text it was written in.
#[derive(Debug)]
struct Step {
    /// Where its content starts there.
    at: usize,
    escapes: Vec<Escape>,
}

#[derive(Debug)]
struct Escape {
    /// The decoded character's bytes.
    decoded: (usize, usize),
    /// The escape's bytes in the text around it.
    written: (usize, usize),
}

impl Step {
    /// The bytes that stand for the decoded byte at `i`: all of an escape, or
    /// the one byte it is.
    fn back(&self, i: usize) -> (usize, usize) {
        let before = self.escapes.partition_point(|e| e.decoded.0 <= i);
        let Some(last) = before.checked_sub(1).map(|n| &self.escapes[n]) else {
            return (self.at + i, self.at + i + 1);
        };
        if i < last.decoded.1 {
            return last.written;
        }
        let at = last.written.1 + (i - last.decoded.1);
        (at, at + 1)
    }
}

fn is_json(text: &str) -> bool {
    serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
}

fn read(text: &str) -> Result<Vec<Leaf>, CannotMask> {
    if !is_json(text) {
        return Err(CannotMask::NotJson);
    }
    let mut reader = Reader::default();
    reader.document(text, &[], 0)?;
    Ok(reader.leaves)
}

#[derive(Default)]
struct Reader {
    leaves: Vec<Leaf>,
    objects: usize,
}

impl Reader {
    /// Read `text`, which is known to be JSON, so only what tells strings,
    /// numbers and keys apart is looked at.
    fn document(&mut self, text: &str, outer: &[Rc<Step>], depth: usize) -> Result<(), CannotMask> {
        let bytes = text.as_bytes();
        // The object each open brace began; `None` for a bracket.
        let mut open: Vec<Option<usize>> = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'{' => {
                    self.objects += 1;
                    open.push(Some(self.objects));
                    i += 1;
                }
                b'[' => {
                    open.push(None);
                    i += 1;
                }
                b'}' | b']' => {
                    open.pop();
                    i += 1;
                }
                b'"' => {
                    let start = i + 1;
                    let end = string_end(bytes, start);
                    i = end + 1;
                    let is_key = text[i..].trim_start().starts_with(':');
                    let slot = match open.last() {
                        Some(Some(object)) if is_key => Slot::Key(*object),
                        Some(None) => Slot::Element,
                        _ => Slot::Member,
                    };
                    self.string(&text[start..end], start, slot, outer, depth)?;
                }
                b'-' | b'0'..=b'9' => {
                    let start = i;
                    while i < bytes.len()
                        && matches!(bytes[i], b'+' | b'-' | b'.' | b'e' | b'E' | b'0'..=b'9')
                    {
                        i += 1;
                    }
                    let mut steps = vec![Rc::new(Step {
                        at: start,
                        escapes: Vec::new(),
                    })];
                    steps.extend_from_slice(outer);
                    let mut quote = "\"".to_string();
                    for _ in 0..depth {
                        quote = quote.replace('\\', r"\\").replace('"', "\\\"");
                    }
                    self.leaf(text[start..i].to_string(), Slot::Number, steps, quote);
                }
                _ => i += 1,
            }
        }
        Ok(())
    }

    fn string(
        &mut self,
        content: &str,
        at: usize,
        slot: Slot,
        outer: &[Rc<Step>],
        depth: usize,
    ) -> Result<(), CannotMask> {
        let (text, escapes) = decode(content, at);
        let mut steps = vec![Rc::new(Step { at, escapes })];
        steps.extend_from_slice(outer);
        let nested = !matches!(slot, Slot::Key(_))
            && text.trim_start().starts_with(['{', '[', '"'])
            && is_json(&text);
        if !nested {
            self.leaf(text, slot, steps, String::new());
            return Ok(());
        }
        if depth == MAX_NESTING {
            return Err(CannotMask::TooDeep);
        }
        self.document(&text, &steps, depth + 1)
    }

    fn leaf(&mut self, text: String, slot: Slot, steps: Vec<Rc<Step>>, quote: String) {
        self.leaves.push(Leaf {
            text,
            slot,
            steps,
            quote,
        });
    }
}

/// Where the string whose content starts at `i` ends: its closing quote.
fn string_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'"' {
        i += if bytes[i] == b'\\' { 2 } else { 1 };
    }
    i.min(bytes.len())
}

/// The content of a string with its escapes read, and where each one was. `at`
/// is where the content starts in the text around it.
fn decode(content: &str, at: usize) -> (String, Vec<Escape>) {
    let mut out = String::with_capacity(content.len());
    let mut escapes = Vec::new();
    let mut i = 0;
    while let Some(next) = content[i..].find('\\') {
        out.push_str(&content[i..i + next]);
        i += next;
        let Some((c, len)) = escape(&content.as_bytes()[i..]) else {
            out.push('\\');
            i += 1;
            continue;
        };
        let from = out.len();
        out.push(c);
        escapes.push(Escape {
            decoded: (from, out.len()),
            written: (at + i, at + i + len),
        });
        i += len;
    }
    out.push_str(&content[i..]);
    (out, escapes)
}

/// The character an escape stands for and its length; `None` where there is
/// none, which a JSON string never has and other text may. Half of a surrogate
/// pair, which is no character, reads as U+FFFD.
fn escape(s: &[u8]) -> Option<(char, usize)> {
    let c = match s.get(1)? {
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'b' => '\u{8}',
        b'f' => '\u{c}',
        b'"' => '"',
        b'\\' => '\\',
        b'/' => '/',
        b'u' => {
            let first = hex4(s, 2)?;
            if (0xD800..0xDC00).contains(&first) && s.get(6..8) == Some(br"\u".as_slice()) {
                if let Some(second) = hex4(s, 8).filter(|n| (0xDC00..0xE000).contains(n)) {
                    let joined = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                    return Some((char::from_u32(joined).unwrap_or('\u{FFFD}'), 12));
                }
            }
            return Some((char::from_u32(first).unwrap_or('\u{FFFD}'), 6));
        }
        _ => return None,
    };
    Some((c, 2))
}

fn hex4(s: &[u8], at: usize) -> Option<u32> {
    s.get(at..at + 4)?
        .iter()
        .try_fold(0, |n, b| char::from(*b).to_digit(16).map(|d| n * 16 + d))
}

// -- Finding -----------------------------------------------------------------

fn find(leaves: &[Leaf], secrets: bool, pii: bool) -> Vec<JsonFindings> {
    let mut found = vec![JsonFindings::default(); leaves.len()];
    if secrets {
        find_secrets(leaves, &mut found);
    }
    if pii {
        for (leaf, found) in leaves.iter().zip(&mut found) {
            // A card is 13 digits or more, and nothing else fits in a number.
            let shortest = if leaf.slot == Slot::Number { 13 } else { 6 };
            if leaf.text.len() >= shortest {
                found.pii = personal_data(&leaf.text, 0);
            }
            if leaf.slot == Slot::Number {
                found.pii.truncate(1);
            }
        }
    }
    found
}

/// Personal data in one string. JSON may be quoted in the middle of other text,
/// where it is not read as JSON, so a string that has a backslash is also read
/// with its escapes decoded once more, and what is found there comes first.
fn personal_data(text: &str, depth: usize) -> Vec<Finding> {
    let plain = scan_pii(text);
    if depth == MAX_NESTING || !text.contains('\\') {
        return plain;
    }
    let (inner, escapes) = decode(text, 0);
    if escapes.is_empty() {
        return plain;
    }
    let step = Step { at: 0, escapes };
    let mut found: Vec<Finding> = personal_data(&inner, depth + 1)
        .into_iter()
        .map(|f| Finding {
            kind: f.kind,
            start: step.back(f.start).0,
            end: step.back(f.end - 1).1,
        })
        .collect();
    found.extend(clear_of(plain, &found));
    found.sort_by_key(|f| f.start);
    found
}

/// Secrets, one string at a time, and a private key that goes on in the strings
/// after the one it begins in.
///
/// A key with no END line takes the rest of its own string. In the strings after
/// it, it takes those that read as more of a key (see [`Next`]) and stops at its
/// END line, at another key, or at the first string that reads as something
/// else. So a document that only mentions a BEGIN line loses nothing after it.
fn find_secrets(leaves: &[Leaf], found: &mut [JsonFindings]) {
    // Set while a key is open: the short strings passed over since, which are
    // part of it only if more of it follows.
    let mut unsure: Option<Vec<usize>> = None;
    for (i, leaf) in leaves.iter().enumerate() {
        if leaf.slot == Slot::Number {
            continue;
        }
        let (mut here, open) = scan_open(&leaf.text);
        if unsure.is_some() && !matches!(leaf.slot, Slot::Key(_)) {
            let taken = match next_of_a_key(&leaf.text) {
                Next::Ends(end) => Some((end, true)),
                Next::GoesOn => Some((leaf.text.len(), false)),
                Next::Unsure => {
                    if let (Some(passed), Slot::Element) = (&mut unsure, leaf.slot) {
                        passed.push(i);
                    }
                    None
                }
                Next::Other => {
                    unsure = None;
                    None
                }
            };
            if let Some((end, ends)) = taken {
                for short in unsure.iter_mut().flat_map(|p| p.drain(..)) {
                    found[short].secrets = vec![Finding {
                        kind: "private_key",
                        start: 0,
                        end: leaves[short].text.len(),
                    }];
                }
                if end > 0 {
                    here.push(Finding {
                        kind: "private_key",
                        start: 0,
                        end,
                    });
                    here = join_overlaps(here);
                }
                if ends {
                    unsure = None;
                }
            }
        }
        if open {
            unsure = Some(Vec::new());
        }
        found[i].secrets = here;
    }
}

/// What the string after an open private key is to that key.
enum Next {
    /// The key ends in it: at this byte its END line is over, or another begins.
    Ends(usize),
    GoesOn,
    /// Too short to tell from a word, a role or a name.
    Unsure,
    Other,
}

fn next_of_a_key(text: &str) -> Next {
    static MARK: OnceLock<Regex> = OnceLock::new();
    let mark =
        MARK.get_or_init(|| Regex::new(r"-----(BEGIN|END) [A-Z0-9 ]*PRIVATE KEY-----").unwrap());
    if let Some(m) = mark.captures(text) {
        let (whole, word) = (m.get(0).unwrap(), m.get(1).unwrap());
        let before = &text[..whole.start()];
        if !before.trim().is_empty() && !reads_as_key(before) {
            return Next::Other;
        }
        return match (word.as_str(), before.trim().is_empty()) {
            ("END", _) => Next::Ends(whole.end()),
            // Another key from the first byte on: nothing here is the old one's.
            (_, true) => Next::Other,
            _ => Next::Ends(whole.start()),
        };
    }
    let body = text.trim();
    if body.is_empty() {
        return Next::Unsure;
    }
    if !reads_as_key(body) {
        return Next::Other;
    }
    let has = |class: fn(&u8) -> bool| body.as_bytes().iter().any(class);
    let mixed =
        has(u8::is_ascii_uppercase) && has(u8::is_ascii_lowercase) && has(u8::is_ascii_digit);
    if body.len() >= 40 || body.ends_with('=') || body.contains(':') || (body.len() >= 16 && mixed)
    {
        Next::GoesOn
    } else {
        Next::Unsure
    }
}

/// Whether every line is what stands between a key's BEGIN and END: a header of
/// an encrypted key, or base64, maybe after a line number.
fn reads_as_key(text: &str) -> bool {
    text.lines().all(|line| {
        let line = line.trim();
        if line.starts_with("Proc-Type:") || line.starts_with("DEK-Info:") {
            return true;
        }
        let mut words = line.split_whitespace().rev();
        let base64 = |w: &str| {
            w.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'\\'))
        };
        words.next().is_none_or(base64)
            && words.all(|w| base64(w) && (w.len() >= 40 || w.bytes().all(|b| b.is_ascii_digit())))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARD: &str = "4111111111111111";

    fn pii(text: &str) -> String {
        mask_json(text, false, true).unwrap()
    }

    fn secrets(text: &str) -> String {
        mask_json(text, true, false).unwrap()
    }

    /// 64 characters of base64, not a key of anything.
    fn line(n: usize) -> String {
        format!("{}{n:04}", "NotARealKey0".repeat(5))
    }

    fn begin(label: &str) -> String {
        format!("-----BEGIN {label}PRIVATE KEY-----")
    }

    fn end(label: &str) -> String {
        format!("-----END {label}PRIVATE KEY-----")
    }

    fn key(label: &str) -> String {
        let (begin, end) = (begin(label), end(label));
        format!("{begin}\n{}\n{}\ndGhlIGVuZA==\n{end}", line(1), line(2))
    }

    fn json(value: impl serde::Serialize) -> String {
        serde_json::to_string(&value).unwrap()
    }

    #[test]
    fn a_value_after_a_line_break_is_masked_and_the_json_stays_whole() {
        for (text, masked) in [
            (
                r#"{"t":"Hi\njane@example.com"}"#,
                r#"{"t":"Hi\n[REDACTED:pii_email]"}"#,
            ),
            (
                r#"{"t":"card:\n4111 1111 1111 1111\tok"}"#,
                r#"{"t":"card:\n[REDACTED:pii_card]\tok"}"#,
            ),
            (
                r#"["\u0434\u0430 jane\u0040example.com \ud83d\ude00"]"#,
                r#"["\u0434\u0430 [REDACTED:pii_email] \ud83d\ude00"]"#,
            ),
            (r#""jane@example.com""#, r#""[REDACTED:pii_email]""#),
        ] {
            assert_eq!(pii(text), masked);
        }
    }

    #[test]
    fn a_masked_number_becomes_a_string() {
        assert_eq!(
            pii(&format!(r#"{{"card":{CARD},"n":[1, {CARD} ]}}"#)),
            r#"{"card":"[REDACTED:pii_card]","n":[1, "[REDACTED:pii_card]" ]}"#
        );
        assert_eq!(pii(CARD), r#""[REDACTED:pii_card]""#);
        assert_eq!(pii(&format!("[-{CARD}]")), r#"["[REDACTED:pii_card]"]"#);
        // A fraction is not a card (invariant 110).
        let fraction = r#"{"p":0.41935483870967744}"#;
        assert_eq!(pii(fraction), fraction);
    }

    #[test]
    fn everything_not_masked_is_left_byte_for_byte() {
        let text = " { \"b\" : 1.50e+3 ,\"a\":\"\\u0041\\/\",\n\"a\":-0, \"to\":\"a@b.example\" , \"z\":[ true,null ] } ";
        assert_eq!(
            pii(text),
            text.replace("a@b.example", "[REDACTED:pii_email]")
        );
        let nothing = r#"{"x":"\u0041", "x": 10000000000000000000000001}"#;
        assert_eq!(mask_json(nothing, true, true).unwrap(), nothing);
    }

    #[test]
    fn a_key_is_masked_and_two_equal_keys_are_refused() {
        assert_eq!(
            pii(r#"{"jane@example.com":1,"other":2}"#),
            r#"{"[REDACTED:pii_email]":1,"other":2}"#
        );
        for text in [
            r#"{"jane@example.com":1,"john@example.com":2}"#,
            r#"{"jane@example.com":1,"[REDACTED:pii_email]":2}"#,
            r#"{"[REDACTED:pii_email]":2,"jane@example.com":1}"#,
        ] {
            assert_eq!(mask_json(text, false, true), Err(CannotMask::SameKeys));
        }
        // Another object's key is not in the way, and a key that was repeated
        // before is not our doing.
        for text in [
            r#"[{"jane@example.com":1},{"john@example.com":2}]"#,
            r#"{"a@b.example":{"a@b.example":1}}"#,
            r#"{"x":1,"x":2,"a@b.example":3}"#,
        ] {
            assert!(mask_json(text, false, true).is_ok(), "{text}");
        }
    }

    #[test]
    fn json_inside_a_string_is_read_and_masked_as_json() {
        let mut text = format!(r#"{{"to":"Hi\njane@example.com","card":{CARD}}}"#);
        let mut masked =
            r#"{"to":"Hi\n[REDACTED:pii_email]","card":"[REDACTED:pii_card]"}"#.to_string();
        for depth in 0..=MAX_NESTING {
            assert_eq!(pii(&text), masked, "depth {depth}");
            text = json([&text]);
            masked = json([&masked]);
        }
        assert_eq!(mask_json(&text, false, true), Err(CannotMask::TooDeep));
        assert_eq!(scan_json(&text, false, true), Err(CannotMask::TooDeep));
    }

    #[test]
    fn a_string_that_only_looks_like_json_is_read_as_text() {
        assert_eq!(
            pii(r#"{"t":"{\"to\": jane@example.com, "}"#),
            r#"{"t":"{\"to\": [REDACTED:pii_email], "}"#
        );
        assert_eq!(
            pii(r#"["[see\njane@example.com"]"#),
            r#"["[see\n[REDACTED:pii_email]"]"#
        );
    }

    /// A tool's answer pasted into a sentence, or JSON one document to a line.
    #[test]
    fn json_quoted_in_other_text_hides_nothing() {
        let quoted = json([json([format!("card\n{CARD}")])]);
        let expected = json([json(["card\n[REDACTED:pii_card]"])]);
        for (before, after) in [
            ("it said ", ""),
            ("", "\n{}"),
            ("C:\\dir \\\u{434} ", " \\u12"),
        ] {
            let text = json([format!("{before}{quoted}{after}")]);
            let masked = json([format!("{before}{expected}{after}")]);
            assert_eq!(pii(&text), masked);
        }
        // A key is never read as JSON, only as text.
        let key = |inner: String| format!("{{{}:1}}", json(inner));
        assert_eq!(
            pii(&key(json([format!("\n{CARD}")]))),
            key(json(["\n[REDACTED:pii_card]"]))
        );
    }

    #[test]
    fn what_is_not_json_is_refused_without_repeating_it() {
        for text in [
            "",
            "jane@example.com",
            r#"{"a":"jane@example.com""#,
            "{} {}",
        ] {
            assert_eq!(mask_json(text, true, true), Err(CannotMask::NotJson));
            assert_eq!(scan_json(text, true, true), Err(CannotMask::NotJson));
        }
        let said = CannotMask::NotJson.to_string() + &format!("{:?}", CannotMask::NotJson);
        assert!(!said.contains("jane"), "{said}");
    }

    #[test]
    fn a_secret_wins_where_personal_data_overlaps_it() {
        let secret = format!("sk-{}", "x1".repeat(12));
        let text = json([format!("{secret}@example.com and jane@example.com")]);
        let found = scan_json(&text, true, true).unwrap();
        assert_eq!(found.secrets.len(), 1);
        assert_eq!(found.pii.len(), 2, "a scan reports both");
        assert_eq!(
            mask_json(&text, true, true).unwrap(),
            r#"["[REDACTED:openai_key] and [REDACTED:pii_email]"]"#
        );
        assert!(!secrets(&text).contains("pii_"));
        assert!(!pii(&text).contains("openai_key"));
        assert_eq!(mask_json(&text, false, false).unwrap(), text);
    }

    #[test]
    fn a_finding_points_at_the_bytes_it_was_written_in() {
        let text = format!(r#"{{"a":"\u0434 jane\u0040example.com","b":"[{CARD}]"}}"#);
        let found = scan_json(&text, true, true).unwrap();
        let read: Vec<&str> = found.pii.iter().map(|f| &text[f.start..f.end]).collect();
        assert_eq!(read, [r"jane\u0040example.com", CARD]);
        assert_eq!(found.secrets, []);
    }

    #[test]
    fn a_private_key_is_masked_whole_whatever_its_kind() {
        for label in ["", "EC ", "RSA ", "OPENSSH ", "ENCRYPTED "] {
            let text = json([format!("before {}\nafter", key(label))]);
            assert_eq!(
                secrets(&text),
                r#"["before [REDACTED:private_key]\nafter"]"#,
                "{label}"
            );
        }
        // Line breaks written as `\n` in the value itself, as in an .env file.
        let one_line = json([key("RSA ").replace('\n', "\\n") + " after"]);
        assert_eq!(secrets(&one_line), r#"["[REDACTED:private_key] after"]"#);
        let two = json([format!("{}\nand\n{}\nafter", key("EC "), key(""))]);
        assert_eq!(
            secrets(&two),
            r#"["[REDACTED:private_key]\nand\n[REDACTED:private_key]\nafter"]"#
        );
        let headers = format!("{}\nProc-Type: 4,ENCRYPTED\n\n{}", begin("RSA "), line(1));
        assert_eq!(
            secrets(&json([headers + "\n" + &end("RSA ")])),
            r#"["[REDACTED:private_key]"]"#
        );
    }

    #[test]
    fn a_private_key_with_no_end_takes_the_rest_of_its_string() {
        let cut = format!("see {}\n{}\nNotAReal", begin(""), line(1));
        assert_eq!(
            secrets(&json([cut.as_str(), "the next value stays"])),
            r#"["see [REDACTED:private_key]","the next value stays"]"#
        );
        assert_eq!(secrets(&json([begin("")])), r#"["[REDACTED:private_key]"]"#);
    }

    #[test]
    fn a_private_key_split_over_values_is_masked_to_its_end() {
        let whole = key("RSA ") + "\nafter";
        let lines: Vec<&str> = whole.lines().collect();
        let mask = "[REDACTED:private_key]";
        assert_eq!(
            secrets(&json(&lines)),
            json([mask, mask, mask, mask, mask, "after"])
        );
        // The short line that comes last, with no padding to tell it by.
        let short = json([begin(""), line(1), "abcd".into(), end(""), "text".into()]);
        assert_eq!(secrets(&short), json([mask, mask, mask, mask, "text"]));
        // Two blocks of one message, as a client splits a long answer: the
        // words around them are the wire's own and must stay.
        let (a, b) = (
            format!("{}\n{}", begin(""), line(1)),
            format!("{}\n{}", line(2), end("")),
        );
        let text = format!(
            r#"[{{"type":"text","text":{}}},{{"type":"text","text":{}}}]"#,
            json(&a),
            json(b + " ok")
        );
        assert_eq!(
            secrets(&text),
            format!(r#"[{{"type":"text","text":"{mask}"}},{{"type":"text","text":"{mask} ok"}}]"#)
        );
    }

    #[test]
    fn a_key_that_never_ends_stops_at_the_first_value_that_is_not_one() {
        let mask = "[REDACTED:private_key]";
        let text = json([
            begin(""),
            line(1),
            "a sentence".into(),
            line(2),
            "user".into(),
        ]);
        assert_eq!(
            secrets(&text),
            json([mask, mask, "a sentence", &line(2), "user"])
        );
        // A line only spoken of, and an END line much later in the talk.
        let talk = json([
            format!("a key starts with {}", begin("")),
            "user".into(),
            "getWeatherForecast".into(),
            "and how does it end, in one line please".into(),
            format!("with {}", end("")),
        ]);
        assert_eq!(
            secrets(&talk),
            json([
                "a key starts with [REDACTED:private_key]".to_string(),
                "user".into(),
                "getWeatherForecast".into(),
                "and how does it end, in one line please".into(),
                format!("with {}", end("")),
            ])
        );
        // Another key begins: that one is masked for its own sake.
        let next = json([begin("EC "), "abcd".into(), key("")]);
        assert_eq!(secrets(&next), json([mask, "abcd", mask]));
        let glued = json([begin("EC "), line(1) + "\n" + &key("")]);
        assert_eq!(secrets(&glued), json([mask.to_string(), mask.repeat(2)]));
    }

    /// Texts built from hostile pieces: the result is JSON, no piece that must
    /// go is left, and what is found lies where a string or number is.
    #[test]
    fn whatever_is_masked_stays_json_and_keeps_nothing() {
        let pieces = [
            "jane@example.com",
            CARD,
            "\n",
            "\"",
            "\\",
            "\u{434}",
            "\u{1F600}",
            " ",
            "{",
            "]",
            "\t4111 1111 1111 1111 ",
            "/",
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut masked_any = 0;
        for round in 0..3_000 {
            let mut value = String::new();
            for _ in 0..8 {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                let pick = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize;
                value.push_str(pieces[pick % pieces.len()]);
                value.push(' ');
            }
            let mut text = format!(r#"{{"v":{},"n":{CARD}}}"#, json(&value));
            if round % 2 == 0 {
                // As a client that writes ASCII only.
                text = text
                    .chars()
                    .map(|c| match c {
                        '\u{434}' => r"\u0434".to_string(),
                        '\u{1F600}' => r"\ud83d\ude00".to_string(),
                        c => c.to_string(),
                    })
                    .collect();
            }
            for _ in 0..round % 3 {
                text = json([&text]);
            }
            let out = pii(&text);
            assert!(is_json(&out), "{text} -> {out}");
            for gone in ["jane", "4111"] {
                assert!(!out.contains(gone), "{text} -> {out}");
            }
            masked_any += usize::from(out.contains("pii_email"));
            assert_eq!(pii(&out), out, "a second pass finds nothing");
        }
        assert!(masked_any > 500, "{masked_any}");
    }

    #[test]
    fn long_hostile_text_is_read_in_time() {
        let n = 40_000;
        for text in [
            json([begin("").repeat(n)]),
            json(vec![begin(""); n]),
            json(vec!["abcd"; n]),
            json([format!("{}{}", begin(""), end("").repeat(n))]),
            json(["jane@example.com ".repeat(n)]),
            json(["\n\"\\".repeat(n)]),
            "[".repeat(n) + &"]".repeat(n),
            format!("[{CARD}{}]", format!(",{CARD}").repeat(n)),
        ] {
            let started = std::time::Instant::now();
            mask_json(&text, true, true).unwrap();
            // Linear work is well under a second in a debug build; quadratic
            // work over 40,000 pieces is minutes.
            assert!(started.elapsed().as_secs() < 20, "{}", &text[..40]);
        }
    }
}
