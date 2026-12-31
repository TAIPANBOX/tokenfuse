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

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::OnceLock;

use regex::Regex;

use super::engine::{Around, Scanner, AROUND};
use super::{is_line_of_key, join_overlaps, join_scans, scan_open, scan_pii, scan_pii_up_to};
use super::{without_prefix, Finding, KEY_HEADERS, KEY_LABEL, LINE, PRIVATE_KEY};

/// How many times JSON may be written inside a string of other JSON. More than
/// this is refused rather than read as plain text.
pub const MAX_NESTING: usize = 8;

/// How much of one document is read, in [`Work`]'s units. More is refused, so no
/// document takes more memory or time than this. It is three times what 16 MiB
/// of text take when every letter in it is an escape.
const MOST_WORK: usize = 8 * 1024 * 1024;
/// What a finding takes of it: at most 131,072 are kept.
const FINDING: usize = 64;
/// How many times a document's length may be held decoded, for JSON and escapes
/// in strings, and what a small one may take in any case.
const MOST_HELD: usize = 3;
const FREELY_HELD: usize = 64 * 1024;
/// A decoded text is lined up with its source at least once in so many bytes.
const MARK_EVERY: usize = 256;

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
    /// JSON inside a string, or escapes of escapes, more than [`MAX_NESTING`]
    /// deep, or less where most of a large document is that deep.
    TooDeep,
    /// More strings, numbers, escapes or findings than are read in one document.
    TooMany,
    /// Two keys of one object would read the same once masked, and a reader
    /// would drop one of the values.
    SameKeys,
}

impl std::fmt::Display for CannotMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CannotMask::NotJson => "the text is not JSON",
            CannotMask::TooDeep => "JSON is nested in strings too deep to be read",
            CannotMask::TooMany => "JSON has too many parts to be read",
            CannotMask::SameKeys => "masking would give one object two equal keys",
        })
    }
}

impl std::error::Error for CannotMask {}

/// Find secrets and personal data in a JSON document. To a [`Scanner`] a word counts
/// beside a number also where the document has it in the name of the field or in a
/// field next to it.
pub fn scan_json<'a>(
    text: &str,
    secrets: bool,
    people: impl Into<People<'a>>,
) -> Result<JsonFindings, CannotMask> {
    let work = Work::on(text, MOST_WORK);
    Ok(find(text, secrets, people.into(), work)?.found)
}

/// [`scan_json`] for a text of any kind: a document of JSON is read as one, and anything
/// else as one string is, as it stands and with its escapes decoded. For what is scanned
/// and not masked.
pub fn scan_text<'a>(
    text: &str,
    secrets: bool,
    people: impl Into<People<'a>>,
) -> Result<JsonFindings, CannotMask> {
    let people = people.into();
    if is_json(text) {
        return scan_json(text, secrets, people);
    }
    let mut work = Work::on(text, MOST_WORK);
    let mut found = JsonFindings::default();
    if secrets {
        (found.secrets, _) = secrets_in(text, 0, &mut work)?;
    }
    found.pii = people.in_both(text, Around::default(), 0, &mut work)?;
    Ok(found)
}

/// Replace what [`scan_json`] finds and may act on ([`Finding::acts`]) with
/// `[REDACTED:kind]`. What is only recorded stays as it is.
pub fn mask_json<'a>(
    text: &str,
    secrets: bool,
    people: impl Into<People<'a>>,
) -> Result<String, CannotMask> {
    let Finder {
        found,
        numbers,
        keys,
        ..
    } = find(text, secrets, people.into(), Work::on(text, MOST_WORK))?;
    keys_stay_apart(text, keys)?;

    let quotes: usize = numbers.iter().map(|(_, depth)| 2 << depth).sum();
    let mut numbers = numbers.into_iter().peekable();
    let found = join_scans(found.secrets, found.pii);
    let taken: usize = found.iter().map(|f| f.end - f.start).sum();
    let put: usize = found
        .iter()
        .map(|f| "[REDACTED:]".len() + f.kind.as_str().len())
        .sum();
    let mut out = String::with_capacity(text.len() - taken + put + quotes);
    let mut done = 0;
    // Nothing in one string or number overlaps what is in another.
    for f in found {
        // A bare number needs quotation marks, as they are spelled at its
        // depth. A string has its own.
        let mut quote = String::new();
        if let Some((_, depth)) = numbers.next_if(|(start, _)| *start == f.start) {
            quote.push('"');
            for _ in 0..depth {
                quote = quote.replace('\\', r"\\").replace('"', "\\\"");
            }
        }
        out.push_str(&text[done..f.start]);
        out.push_str(&quote);
        out.push_str(&format!("[REDACTED:{}]", f.kind));
        out.push_str(&quote);
        done = f.end;
    }
    out.push_str(&text[done..]);
    Ok(out)
}

/// Hand `each` every string and member name of a document in every way [`scan_json`]
/// reads it: decoded, those of JSON inside a string on their own, and each once more
/// with its escapes decoded where it has any. For a judge of a text's shape, who has
/// to see what the scanner sees.
pub fn each_reading(text: &str, each: impl FnMut(&str)) -> Result<(), CannotMask> {
    if !is_json(text) {
        return Err(CannotMask::NotJson);
    }
    let mut work = Work::on(text, MOST_WORK);
    document(text, None, 0, &mut work, &mut Readings(each))
}

struct Readings<F>(F);

impl<F: FnMut(&str)> Readings<F> {
    fn read(&mut self, text: &str, depth: usize, work: &mut Work) -> Result<(), CannotMask> {
        (self.0)(text);
        if let Some((inner, step)) = read_again(text, depth, work)? {
            self.read(&inner, depth + 1, work)?;
            work.release(step.lines_up.holds);
        }
        Ok(())
    }
}

impl<F: FnMut(&str)> Visitor for Readings<F> {
    fn wants(&self, slot: Slot, _: usize) -> bool {
        slot != Slot::Number
    }

    fn leaf(&mut self, leaf: &Leaf, work: &mut Work) -> Result<(), CannotMask> {
        self.read(leaf.text, 0, work)
    }
}

/// `masked` is every key a mask changes: its object, and how it will read.
fn keys_stay_apart(text: &str, masked: Vec<(Object, String)>) -> Result<(), CannotMask> {
    let objects: HashSet<Object> = masked.iter().map(|(object, _)| *object).collect();
    let mut names = HashSet::new();
    for name in masked {
        if !names.insert(name) {
            return Err(CannotMask::SameKeys);
        }
    }
    if names.is_empty() {
        return Ok(());
    }
    let mut work = Work::on(text, MOST_WORK);
    document(text, None, 0, &mut work, &mut Keys { objects, names })
}

/// Looks for a key that was written like a mask from the start: a masked key's
/// own text is never in `names`.
struct Keys {
    objects: HashSet<Object>,
    names: HashSet<(Object, String)>,
}

impl Visitor for Keys {
    fn wants(&self, slot: Slot, len: usize) -> bool {
        match slot {
            Slot::Key(object) => self.objects.contains(&object),
            Slot::Number => false,
            // JSON with a key long enough to be masked.
            _ => len >= SHORTEST_PII,
        }
    }

    fn leaf(&mut self, leaf: &Leaf, _: &mut Work) -> Result<(), CannotMask> {
        match leaf.slot {
            Slot::Key(object) if self.names.contains(&(object, leaf.text.to_string())) => {
                Err(CannotMask::SameKeys)
            }
            _ => Ok(()),
        }
    }
}

// -- Reading -----------------------------------------------------------------

/// An object of the document: where the JSON it is in begins in the source, and
/// where the object begins in that JSON, counted from one.
type Object = (usize, usize);
/// No object.
const NONE: Object = (0, 0);

/// What a string or number is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    /// A key of this object.
    Key(Object),
    /// A string that is the value of a key of this object, or the whole
    /// document.
    Member(Object),
    /// A string in an array.
    Element,
    Number,
}

/// One string or number, decoded. It is gone once it has been looked at: a
/// document has millions of them.
struct Leaf<'a> {
    text: &'a str,
    slot: Slot,
    /// The key it is the value of, as it is written. Only for a member.
    key: &'a str,
    /// What is before and after it in the JSON it is in.
    around: Around<'a>,
    step: Step<'a>,
    /// How many strings it is in.
    depth: usize,
}

impl Leaf<'_> {
    /// `f`, a finding in this leaf's text, as a finding in the source.
    fn in_source(&self, f: &Finding) -> Finding {
        let (start, end) = match self.slot {
            // A number is replaced whole: a part of one is no JSON.
            Slot::Number => (0, self.text.len()),
            _ => (f.start, f.end),
        };
        f.at(self.step.span(start, end))
    }

    fn object(&self) -> Object {
        match self.slot {
            Slot::Key(object) | Slot::Member(object) => object,
            Slot::Element | Slot::Number => NONE,
        }
    }
}

trait Visitor {
    /// Whether to decode a string or number that takes `len` bytes as written.
    /// Decoded it is never longer.
    fn wants(&self, slot: Slot, len: usize) -> bool;
    fn leaf(&mut self, leaf: &Leaf, work: &mut Work) -> Result<(), CannotMask>;
}

/// What may still be read and held.
struct Work {
    /// One for a number or an escape, four for a string, which is searched for
    /// every pattern, and [`FINDING`] for a finding.
    left: usize,
    /// Bytes of decoded text.
    room: usize,
}

impl Work {
    fn on(text: &str, left: usize) -> Self {
        let room = MOST_HELD * text.len() + FREELY_HELD;
        Work { left, room }
    }

    fn spend(&mut self, n: usize) -> Result<(), CannotMask> {
        self.left = self.left.checked_sub(n).ok_or(CannotMask::TooMany)?;
        Ok(())
    }

    /// How many findings there may still be.
    fn findings(&self) -> usize {
        self.left / FINDING
    }

    /// Take room for so many bytes, until [`Work::release`].
    fn hold(&mut self, bytes: usize) -> Result<(), CannotMask> {
        self.room = self.room.checked_sub(bytes).ok_or(CannotMask::TooDeep)?;
        Ok(())
    }

    fn release(&mut self, bytes: usize) {
        self.room += bytes;
    }
}

/// How a decoded string lines up with the text it was written in.
#[derive(Debug)]
struct Step<'a> {
    /// Where its content starts there.
    at: usize,
    /// As it is written.
    content: &'a [u8],
    lines_up: LinesUp,
    /// The string that text was itself decoded from.
    outer: Option<&'a Step<'a>>,
}

/// Where a decoded text and what it was decoded from line up: not for every
/// escape, as a text may have millions, but close enough to each to read on.
#[derive(Debug, Default)]
struct LinesUp {
    /// What the decoded text took of [`Work::hold`].
    holds: usize,
    /// Whether there is an escape at all.
    escapes: bool,
    /// A byte of the decoded text and the one it stands at in the content.
    marks: Vec<(u32, u32)>,
}

impl Step<'_> {
    /// Bytes of the decoded text as bytes of the source.
    fn span(&self, mut start: usize, mut end: usize) -> (usize, usize) {
        let mut step = Some(self);
        while let Some(s) = step {
            (start, end) = (s.back(start).0, s.back(end - 1).1);
            step = s.outer;
        }
        (start, end)
    }

    /// The last mark that is `before`, or where both texts start.
    fn mark(&self, before: impl Fn(usize, usize) -> bool) -> (usize, usize) {
        let marks = &self.lines_up.marks;
        let n = marks.partition_point(|(d, w)| before(*d as usize, *w as usize));
        let last = n.checked_sub(1).map(|n| marks[n]);
        last.map_or((0, 0), |(d, w)| (d as usize, w as usize))
    }

    /// The escape that has byte `i` of the content, not as its first.
    fn escape_over(&self, i: usize) -> Option<(usize, usize)> {
        let (_, mut at) = self.mark(|_, written| written <= i);
        while at < i {
            let len = escape(&self.content[at..]).map_or(1, |(_, len)| len);
            if at + len > i {
                return Some((self.at + at, self.at + at + len));
            }
            at += len;
        }
        None
    }

    /// The bytes that stand for the decoded byte at `i`: all of an escape, or
    /// the one byte it is.
    fn back(&self, i: usize) -> (usize, usize) {
        if !self.lines_up.escapes {
            return (self.at + i, self.at + i + 1);
        }
        let (mut decoded, mut written) = self.mark(|decoded, _| decoded <= i);
        loop {
            let (len, takes) = match escape(&self.content[written..]) {
                Some((c, takes)) => (c.len_utf8(), takes),
                None => (1, 1),
            };
            if i < decoded + len {
                return (self.at + written, self.at + written + takes);
            }
            decoded += len;
            written += takes;
        }
    }
}

fn is_json(text: &str) -> bool {
    serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
}

/// Read `text`, which is known to be JSON, so only what tells strings, numbers
/// and keys apart is looked at.
fn document(
    text: &str,
    outer: Option<&Step>,
    depth: usize,
    work: &mut Work,
    visitor: &mut impl Visitor,
) -> Result<(), CannotMask> {
    let bytes = text.as_bytes();
    // The object each open brace began; `None` for a bracket.
    let mut open: Vec<Option<Object>> = Vec::new();
    let begins = outer.map_or(0, |step| step.span(0, 1).0);
    let mut key = "";
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                open.push(Some((begins, i + 1)));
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
                let at = i + 1;
                let end = string_end(bytes, at);
                i = end + 1;
                let content = &text[at..end];
                let slot = match open.last() {
                    Some(Some(object)) if text[i..].trim_start().starts_with(':') => {
                        key = content;
                        Slot::Key(*object)
                    }
                    Some(None) => Slot::Element,
                    object => Slot::Member(object.copied().flatten().unwrap_or(NONE)),
                };
                if !visitor.wants(slot, content.len()) {
                    continue;
                }
                work.spend(4)?;
                let (decoded, lines_up) = decode(content, work)?;
                let step = Step {
                    at,
                    content: content.as_bytes(),
                    lines_up,
                    outer,
                };
                let nested = !matches!(slot, Slot::Key(_))
                    && decoded.trim_start().starts_with(['{', '[', '"'])
                    && is_json(&decoded);
                let holds = step.lines_up.holds;
                if !nested {
                    visitor.leaf(
                        &Leaf {
                            text: &decoded,
                            slot,
                            key,
                            around: around(text, at, end),
                            step,
                            depth,
                        },
                        work,
                    )?;
                } else if depth == MAX_NESTING {
                    return Err(CannotMask::TooDeep);
                } else {
                    document(&decoded, Some(&step), depth + 1, work, visitor)?;
                }
                work.release(holds);
            }
            b'-' | b'0'..=b'9' => {
                let at = i;
                while i < bytes.len()
                    && matches!(bytes[i], b'+' | b'-' | b'.' | b'e' | b'E' | b'0'..=b'9')
                {
                    i += 1;
                }
                if visitor.wants(Slot::Number, i - at) {
                    work.spend(1)?;
                    visitor.leaf(
                        &Leaf {
                            text: &text[at..i],
                            slot: Slot::Number,
                            key,
                            around: around(text, at, i),
                            step: Step {
                                at,
                                content: &bytes[at..i],
                                lines_up: LinesUp::default(),
                                outer,
                            },
                            depth,
                        },
                        work,
                    )?;
                }
            }
            _ => i += 1,
        }
    }
    Ok(())
}

/// What is before and after `start..end` of `text`, as far as a word may be.
fn around(text: &str, start: usize, end: usize) -> Around<'_> {
    let from = text.ceil_char_boundary(start.saturating_sub(AROUND));
    let to = text.floor_char_boundary(text.len().min(end + AROUND));
    Around {
        before: &text[from..start],
        after: &text[end..to],
    }
}

/// `text` with its escapes read. It may begin or end in the middle of one.
pub(super) fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while let Some(plain) = text[i..].find('\\') {
        out.push_str(&text[i..i + plain]);
        i += plain;
        let (c, len) = escape(&text.as_bytes()[i..]).unwrap_or(('\\', 1));
        out.push(c);
        i += len;
    }
    out.push_str(&text[i..]);
    out
}

/// Where the string whose content starts at `i` ends: its closing quote.
fn string_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'"' {
        i += if bytes[i] == b'\\' { 2 } else { 1 };
    }
    i.min(bytes.len())
}

/// The content of a string with its escapes read, and how the two line up.
fn decode<'a>(content: &'a str, work: &mut Work) -> Result<(Cow<'a, str>, LinesUp), CannotMask> {
    let mut lines_up = LinesUp::default();
    // A text that is no JSON may have backslashes that are no escapes, and then what is
    // read is what stands there: it takes no room.
    let mut backslashes = content.match_indices('\\');
    if !backslashes.any(|(i, _)| escape(&content.as_bytes()[i..]).is_some()) {
        return Ok((Cow::Borrowed(content), lines_up));
    }
    if u32::try_from(content.len()).is_err() {
        return Err(CannotMask::TooMany);
    }
    work.hold(content.len())?;
    lines_up.holds = content.len();
    let mut out = String::with_capacity(content.len());
    let mut i = 0;
    let mut next_mark = MARK_EVERY;
    loop {
        let plain = content[i..].find('\\').unwrap_or(content.len() - i);
        while next_mark <= i + plain {
            // Past an escape the mark is where the plain text begins.
            let at = next_mark.max(i);
            let mark = (out.len() + at - i, at);
            lines_up.marks.push((mark.0 as u32, mark.1 as u32));
            next_mark = at + MARK_EVERY;
        }
        out.push_str(&content[i..i + plain]);
        i += plain;
        if i == content.len() {
            return Ok((Cow::Owned(out), lines_up));
        }
        let Some((c, len)) = escape(&content.as_bytes()[i..]) else {
            out.push('\\');
            i += 1;
            continue;
        };
        work.spend(1)?;
        lines_up.escapes = true;
        out.push(c);
        i += len;
    }
}

/// The character an escape stands for and its length; `None` where there is
/// none, which a JSON string never has and other text may. Half of a surrogate
/// pair, which is no character, reads as U+FFFD.
fn escape(s: &[u8]) -> Option<(char, usize)> {
    if s.first() != Some(&b'\\') {
        return None;
    }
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

/// The fewest bytes personal data takes, `a@b.cc`, and a secret, `eyJa.b.c`.
const SHORTEST_PII: usize = 6;
const SHORTEST_SECRET: usize = 8;
/// A card is 13 digits or more, and nothing else fits in a number.
const SHORTEST_NUMBER: usize = 13;
/// The most digits of any card.
const LONGEST_NUMBER: usize = 19;
/// The fewest bytes of what a [`Scanner`] finds, a code of four digits.
const SHORTEST_BY_SCANNER: usize = 4;
/// How much of a [`Scanner`]'s work is one of [`Work`].
const STEPS: usize = 128;

/// Who looks for personal data.
#[derive(Debug, Clone, Copy)]
pub enum People<'a> {
    Nobody,
    /// [`crate::dlp::scan_pii`], what there was before packs existed.
    BuiltIn,
    /// What the operator's file asks for.
    Scanner(&'a Scanner),
}

impl From<bool> for People<'_> {
    fn from(built_in: bool) -> Self {
        match built_in {
            true => People::BuiltIn,
            false => People::Nobody,
        }
    }
}

impl<'a> From<&'a Scanner> for People<'a> {
    fn from(scanner: &'a Scanner) -> Self {
        People::Scanner(scanner)
    }
}

impl People<'_> {
    /// What is found in plain text, as it stands.
    pub fn scan(self, text: &str) -> Vec<Finding> {
        match self {
            People::Nobody => Vec::new(),
            People::BuiltIn => scan_pii(text),
            People::Scanner(scanner) => scanner.scan(text),
        }
    }

    /// The fewest bytes a string or a number has with something in it.
    fn shortest(&self, slot: Slot) -> usize {
        match (self, slot) {
            (People::Nobody, _) => usize::MAX,
            (People::BuiltIn, Slot::Number) => SHORTEST_NUMBER,
            (People::BuiltIn, _) => SHORTEST_PII,
            (People::Scanner(_), _) => SHORTEST_BY_SCANNER,
        }
    }

    /// What is found in `text` as it is.
    fn find(
        &self,
        text: &str,
        around: Around,
        work: &mut Work,
    ) -> Result<Vec<Finding>, CannotMask> {
        let most = work.findings();
        match self {
            People::Nobody => Ok(Vec::new()),
            People::BuiltIn => {
                let found = scan_pii_up_to(text, most);
                match found.len() > most {
                    true => Err(CannotMask::TooMany),
                    false => Ok(found),
                }
            }
            People::Scanner(scanner) => {
                let found = scanner.scan_value(text, around, most);
                let (found, steps) = found.ok_or(CannotMask::TooMany)?;
                work.spend(steps / STEPS)?;
                Ok(found)
            }
        }
    }

    /// Personal data in one string, in both of its readings.
    fn in_both(
        &self,
        text: &str,
        around: Around,
        depth: usize,
        work: &mut Work,
    ) -> Result<Vec<Finding>, CannotMask> {
        if text.len() < self.shortest(Slot::Element) {
            return Ok(Vec::new());
        }
        let plain = self.find(text, around, work)?;
        let Some((inner, step)) = read_again(text, depth, work)? else {
            return Ok(plain);
        };
        let found = self.in_both(&inner, around, depth + 1, work)?;
        let found = both_readings(plain, &found, &step);
        work.release(step.lines_up.holds);
        Ok(found)
    }
}

/// Invariant 110: a number is what it says, however it is written. The digits of
/// one that is whole and is not written so: `4111111111111111.0` and
/// `4.111111111111111e15` are both `4111111111111111`. With an exponent it has to
/// spell at least the 13 digits of a card itself, or `4.2e15`, which is a
/// magnitude, would be one. `None` for any other.
fn written_out(number: &str) -> Option<String> {
    let number = number.trim_start_matches('-');
    let (mantissa, power) = number.split_once(['e', 'E']).unwrap_or((number, "0"));
    let (whole, decimals) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.len() == number.len() {
        return None;
    }
    let power: i32 = power.parse().ok()?;
    let digits = [whole, decimals].concat();
    let digits = digits.trim_start_matches('0');
    if power != 0 && digits.len() < SHORTEST_NUMBER {
        return None;
    }
    // The value is `digits` and so many zeros more, or fewer.
    let zeros = i64::from(power) - decimals.len() as i64;
    let Ok(more) = usize::try_from(zeros) else {
        let fewer = usize::try_from(-zeros).ok()?;
        let (kept, cut) = digits.split_at_checked(digits.len().checked_sub(fewer)?)?;
        return cut.bytes().all(|b| b == b'0').then(|| kept.to_string());
    };
    (digits.len() + more <= LONGEST_NUMBER).then(|| [digits, &"0".repeat(more)].concat())
}

/// Members that say what an object is. They are words of the format it is in,
/// and never a piece of a key.
const FORMAT_WORDS: [&str; 4] = ["type", "role", "name", "id"];

fn find<'a>(
    text: &str,
    secrets: bool,
    people: People<'a>,
    mut work: Work,
) -> Result<Finder<'a>, CannotMask> {
    if !is_json(text) {
        return Err(CannotMask::NotJson);
    }
    let mut finder = Finder {
        secrets,
        people,
        found: JsonFindings::default(),
        numbers: Vec::new(),
        keys: Vec::new(),
        open: None,
    };
    document(text, None, 0, &mut work, &mut finder)?;
    // A short piece of a key is known for one only later.
    finder.found.secrets.sort_by_key(|f| f.start);
    Ok(finder)
}

struct Finder<'a> {
    secrets: bool,
    people: People<'a>,
    /// In the source, as everything here is.
    found: JsonFindings,
    /// Where a number to mask was found, and how many strings it is in.
    numbers: Vec<(usize, usize)>,
    /// Each key something was found in: its object, and how it reads masked.
    keys: Vec<(Object, String)>,
    open: Option<OpenKey>,
}

/// A private key that has not ended yet.
struct OpenKey {
    /// The object its last piece is a member of.
    object: Object,
    /// The short strings since, which are part of it only if more of it
    /// follows. With each the object it is a member of; an array's have none.
    passed: Vec<(Option<Object>, Finding)>,
    /// What stood before its BEGIN line, as a time does in a log, in each
    /// reading of the string it was in.
    prefixes: Vec<String>,
}

impl Visitor for Finder<'_> {
    fn wants(&self, slot: Slot, len: usize) -> bool {
        match slot {
            Slot::Number => len >= self.people.shortest(slot),
            Slot::Member(_) | Slot::Element if self.open.is_some() => true,
            _ => len >= self.people.shortest(slot) || (self.secrets && len >= SHORTEST_SECRET),
        }
    }

    fn leaf(&mut self, leaf: &Leaf, work: &mut Work) -> Result<(), CannotMask> {
        if leaf.slot == Slot::Number {
            let whole = written_out(leaf.text);
            let text = whole.as_deref().unwrap_or(leaf.text);
            let found = self.people.find(text, leaf.around, work)?;
            if let Some(f) = found.iter().max_by_key(|f| f.strength()) {
                work.spend(FINDING)?;
                let f = leaf.in_source(f);
                if f.acts() {
                    self.numbers.push((f.start, leaf.depth));
                }
                self.found.pii.push(f);
            }
            return Ok(());
        }
        let secrets = match self.secrets {
            true => self.secrets_of(leaf, work)?,
            false => Vec::new(),
        };
        let pii = self.people.in_both(leaf.text, leaf.around, 0, work)?;
        work.spend((secrets.len() + pii.len()) * FINDING)?;
        let in_source = |f: &Finding| leaf.in_source(f);
        self.found.secrets.extend(secrets.iter().map(in_source));
        self.found.pii.extend(pii.iter().map(in_source));
        if let Slot::Key(object) = leaf.slot {
            let chosen = join_scans(secrets, pii);
            if !chosen.is_empty() {
                self.keys.push((object, super::redact(leaf.text, &chosen)));
            }
        }
        Ok(())
    }
}

impl Finder<'_> {
    /// Secrets in one string, and a private key that goes on in the strings
    /// after the one it begins in.
    ///
    /// Of those strings a key takes the ones that read as more of it (see
    /// [`Next`]) and stops at its END line, at another key, or at the first
    /// string that reads as something else.
    fn secrets_of(&mut self, leaf: &Leaf, work: &mut Work) -> Result<Vec<Finding>, CannotMask> {
        let (mut here, prefixes) = secrets_in(leaf.text, 0, work)?;
        if let Some(key) = self
            .open
            .as_mut()
            .filter(|_| !matches!(leaf.slot, Slot::Key(_)))
        {
            let taken = match next_of_a_key(leaf.text, &key.prefixes) {
                Next::Ends(end) => Some((end, true)),
                Next::GoesOn => Some((leaf.text.len(), false)),
                Next::Unsure => {
                    let object = match leaf.slot {
                        Slot::Member(object) => Some(object),
                        _ => None,
                    };
                    let may_be_one = object.is_none_or(|object| {
                        object == key.object && !FORMAT_WORDS.contains(&leaf.key)
                    });
                    if may_be_one && !leaf.text.trim().is_empty() {
                        let (start, end) = leaf.step.span(0, leaf.text.len());
                        let whole = Finding::new(PRIVATE_KEY, start, end);
                        work.spend(FINDING)?;
                        key.passed.push((object, whole));
                    }
                    None
                }
                Next::Other => {
                    self.open = None;
                    None
                }
            };
            if let (Some((end, ends)), Some(key)) = (taken, &mut self.open) {
                let object = leaf.object();
                let of_it = key
                    .passed
                    .drain(..)
                    .filter(|(of, _)| of.is_none_or(|of| of == object));
                self.found.secrets.extend(of_it.map(|(_, f)| f));
                key.object = object;
                if end > 0 {
                    here.push(Finding::new(PRIVATE_KEY, 0, end));
                    here = join_overlaps(here);
                }
                if ends {
                    self.open = None;
                }
            }
        }
        if !prefixes.is_empty() {
            self.open = Some(OpenKey {
                object: leaf.object(),
                passed: Vec::new(),
                prefixes,
            });
        }
        Ok(here)
    }
}

/// Secrets in one string, in both of its readings. For each reading with a
/// private key still open at its end, also what stood before its BEGIN line.
fn secrets_in(
    text: &str,
    depth: usize,
    work: &mut Work,
) -> Result<(Vec<Finding>, Vec<String>), CannotMask> {
    if text.len() < SHORTEST_SECRET {
        return Ok((Vec::new(), Vec::new()));
    }
    let (plain, open) = scan_open(text, work.findings());
    if plain.len() > work.findings() {
        return Err(CannotMask::TooMany);
    }
    let Some((inner, step)) = read_again(text, depth, work)? else {
        return Ok((plain, open.into_iter().collect()));
    };
    let (found, mut prefixes) = secrets_in(&inner, depth + 1, work)?;
    prefixes.extend(open);
    let found = both_readings(plain, &found, &step);
    work.release(step.lines_up.holds);
    Ok((found, prefixes))
}

/// JSON may be quoted in the middle of other text, where it is not read as
/// JSON, so a string that has escapes in it is also read with them decoded once
/// more. `None` if it has none.
fn read_again<'a>(
    text: &'a str,
    depth: usize,
    work: &mut Work,
) -> Result<Option<(Cow<'a, str>, Step<'a>)>, CannotMask> {
    let (inner, lines_up) = decode(text, work)?;
    if !lines_up.escapes {
        return Ok(None);
    }
    if depth == MAX_NESTING {
        return Err(CannotMask::TooDeep);
    }
    let step = Step {
        at: 0,
        content: text.as_bytes(),
        lines_up,
        outer: None,
    };
    Ok(Some((inner, step)))
}

/// What is found in a string as it is and with its escapes decoded, `step`:
/// where the two overlap, all of both. An escape is taken whole or not at all,
/// so in `\njane@example.com` the `n` is part of an address only if the second
/// reading has none that begins after it.
fn both_readings(plain: Vec<Finding>, inner: &[Finding], step: &Step) -> Vec<Finding> {
    let mut found: Vec<Finding> = inner
        .iter()
        .map(|f| f.at(step.span(f.start, f.end)))
        .collect();
    let starts: HashSet<usize> = found.iter().map(|f| f.start).collect();
    found.extend(plain.into_iter().map(|mut f| {
        if let Some((from, to)) = step.escape_over(f.start) {
            f.start = if starts.contains(&to) { to } else { from };
        }
        f
    }));
    join_overlaps(found)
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

/// `line` without the one of `prefixes` it begins with.
fn own<'a>(line: &'a str, prefixes: &[String]) -> &'a str {
    let all = prefixes.iter().map(|prefix| without_prefix(line, prefix));
    all.min_by_key(|own| own.len()).unwrap_or(line)
}

fn next_of_a_key(text: &str, prefixes: &[String]) -> Next {
    let body = own(text, prefixes).trim();
    if body.is_empty() {
        return Next::Unsure;
    }
    static MARK: OnceLock<Regex> = OnceLock::new();
    let mark =
        MARK.get_or_init(|| Regex::new(&format!("-----(BEGIN|END) {KEY_LABEL}-----")).unwrap());
    // Most strings are too short for either line.
    let marked = (text.len() >= "-----END PRIVATE KEY-----".len()).then(|| mark.captures(text));
    if let Some(m) = marked.flatten() {
        let (whole, word) = (m.get(0).unwrap(), m.get(1).unwrap());
        let before = &text[..whole.start()];
        let nothing = own(before, prefixes).trim().is_empty();
        if !nothing && !reads_as_key(before, prefixes) {
            return Next::Other;
        }
        return match (word.as_str(), nothing) {
            ("END", _) => Next::Ends(whole.end()),
            // Another key from the first byte on: nothing here is the old one's.
            (_, true) => Next::Other,
            _ => Next::Ends(whole.start()),
        };
    }
    // Something else before each line, and then a whole one of a key.
    let last_word = |line: &str| {
        let word = line.rsplit(|c: char| c.is_whitespace() || ":|>".contains(c));
        let base64 = |b: u8| b.is_ascii_alphanumeric() || b"+/=".contains(&b);
        let mut word = word.take(1);
        word.any(|word| is_line_of_key(word, LINE) && word.bytes().all(base64))
    };
    if body.lines().all(|line| last_word(line.trim())) {
        return Next::GoesOn;
    }
    // A hash in hex. No line of a key has only these letters.
    let hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
    if !reads_as_key(body, prefixes) || (body.len() >= 32 && body.bytes().all(hex)) {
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

/// Whether every line is what stands between a key's BEGIN and END: a header, or base64, maybe after a line number.
fn reads_as_key(text: &str, prefixes: &[String]) -> bool {
    text.lines().all(|line| {
        let line = own(line, prefixes).trim();
        let header = line.split_once(':').map(|(name, _)| name);
        if header.is_some_and(|name| KEY_HEADERS.split('|').any(|h| h == name)) {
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
    use super::super::{mask_text, scan_pii};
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

    fn mark(word: &str, label: &str) -> String {
        let block = if label == "PGP " { " BLOCK" } else { "" };
        format!("-----{word} {label}PRIVATE KEY{block}-----")
    }

    fn begin(label: &str) -> String {
        mark("BEGIN", label)
    }

    fn end(label: &str) -> String {
        mark("END", label)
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
    fn each_reading_is_every_text_the_scanner_reads() {
        let nested = json(json(serde_json::json!({ "in": "deep" })));
        let text =
            format!(r#"{{"name":["one","t\tw",12345678901234],"j":{nested},"q":"a \\n b"}}"#);
        let mut seen = Vec::new();
        each_reading(&text, |t| seen.push(t.to_string())).unwrap();
        assert_eq!(
            seen,
            ["name", "one", "t\tw", "j", "in", "deep", "q", "a \\n b", "a \n b"]
        );
        assert_eq!(each_reading("{", |_| ()), Err(CannotMask::NotJson));
        let deep = (0..9).fold(json("x"), |inner, _| json(inner));
        assert_eq!(each_reading(&deep, |_| ()), Err(CannotMask::TooDeep));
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

    /// A number is what it says, however it is written.
    #[test]
    fn a_card_is_a_card_however_the_number_is_written() {
        for number in [
            "4111111111111111",
            "4111111111111111.0",
            "4111111111111111.000",
            "4.111111111111111e15",
            "4.111111111111111E+15",
            "4.111111111113e15",
            "41111111111111110e-1",
            "411111111111.1111e4",
            "0.4111111111111111e16",
            "-4111111111111111.0",
            "4111111111111111e0",
        ] {
            let masked = pii(&format!(r#"{{"card":{number},"n":1}}"#));
            assert_eq!(
                masked, r#"{"card":"[REDACTED:pii_card]","n":1}"#,
                "{number}"
            );
        }
        assert_eq!(
            super::super::scan_pii("card 4111111111111111.00 paid").len(),
            1
        );
    }

    #[test]
    fn an_amount_is_no_card() {
        for number in [
            // Fewer digits than a card has: a magnitude, whatever zeros it stands for.
            "4.20000000e15",
            "1.0000000000008e3",
            // Its value is not whole, or is longer or shorter than a card.
            "4111111111111111.5",
            "4.111111111111111e14",
            "4.111111111111111e25",
            "4.111111111111111e99999999999999999999",
            "4.111111111111111e-15",
            "0.0000000000000000",
            "4111111111111112.0",
        ] {
            let text = format!("[{number}]");
            assert_eq!(pii(&text), text);
        }
        assert!(super::super::scan_pii("total 4111111111111111.05").is_empty());
    }

    /// A text that may be JSON is read as JSON, and any other in both of its readings.
    #[test]
    fn a_text_of_any_kind_is_read_as_a_value_is() {
        for text in [
            CARD.to_string(),
            format!("card: {CARD}"),
            r#"{"card":"\u0034111111111111111"}"#.to_string(),
            "card: \"\\u0034111111111111111\"\nother: 1".to_string(),
        ] {
            let found = scan_text(&text, true, true).unwrap();
            assert_eq!(found.pii.len(), 1, "{text}");
            assert!(scan_text(&text, true, false).unwrap().pii.is_empty());
        }
        let read = scan_text("a: b\\c", true, true).unwrap();
        assert_eq!(read, JsonFindings::default());
        let deep = format!("a page of words {}", "\\".repeat(600));
        assert_eq!(scan_text(&deep, true, true), Err(CannotMask::TooDeep));
    }

    /// A page about regular expressions, or a log with JSON escaped in JSON. Only what is
    /// decoded once more takes room, and a backslash that is no escape is not.
    #[test]
    fn a_large_text_with_backslashes_in_it_is_read_to_its_end() {
        let page = |more: &str| {
            let words = "a line of plain words\n".repeat(5_000);
            format!("{words}split(\"\\\\\\\\\") and \\d+ {more}\n")
        };
        assert!(page("").len() > 100_000);
        let read = scan_text(&page(""), true, true);
        assert_eq!(read, Ok(JsonFindings::default()));
        let found = scan_text(&page(&format!("\\u0034{}", &CARD[1..])), true, true).unwrap();
        assert_eq!(found.pii.len(), 1);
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
            r#"["{\"a@b.example\":1}","{\"a@b.example\":1}"]"#,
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

    /// An escape can add a digit to a card and hide it from one of the readings.
    #[test]
    fn what_either_reading_finds_is_masked_whole() {
        for card in ["4111 1111 1111 1111", "411111111111111 1"] {
            let text = json([format!("{card}\\u0031@x.com")]);
            assert_eq!(pii(&text), r#"["[REDACTED:pii_card]"]"#);
        }
        // An escape is masked whole or left whole.
        for (text, masked) in [
            (r"\njane@example.com", r"\n[REDACTED:pii_email]"),
            (r"\t@example.com", "[REDACTED:pii_email]"),
            (
                r"C:\x\u0034 jane@example.com",
                r"C:\x\u0034 [REDACTED:pii_email]",
            ),
        ] {
            assert_eq!(pii(&json([text])), json([masked]));
        }
    }

    /// Whatever way findings overlap, in part, one in another or in a chain, no
    /// byte of any is left, and what is left overlaps nothing.
    #[test]
    fn no_overlap_of_findings_leaves_a_byte_of_one() {
        let kinds = ["private_key", "jwt", "pii_card"];
        let spans: Vec<(usize, usize)> = (0..6)
            .flat_map(|a| (a + 1..=6).map(move |b| (a, b)))
            .collect();
        let finding = |n: usize, (start, end): (usize, usize)| Finding::new(kinds[n], start, end);
        let plain = Step {
            at: 0,
            content: b"abcdef",
            lines_up: LinesUp::default(),
            outer: None,
        };
        for a in &spans {
            for b in &spans {
                for c in &spans {
                    let all = [finding(0, *a), finding(1, *b), finding(2, *c)];
                    let [x, y, z] = all.clone();
                    let mut inner = vec![y.clone(), z.clone()];
                    inner.sort_by_key(|f| f.start);
                    for joined in [
                        join_overlaps(all.to_vec()),
                        join_scans(vec![x.clone(), y.clone()], vec![z.clone()]),
                        join_scans(vec![x.clone()], vec![y, z]),
                        both_readings(vec![x], &inner, &plain),
                    ] {
                        for i in 0..6 {
                            let holds = |f: &&Finding| f.start <= i && i < f.end;
                            let times = joined.iter().filter(holds).count();
                            let expected = usize::from(all.iter().any(|f| holds(&f)));
                            assert_eq!(times, expected, "byte {i} of {all:?}: {joined:?}");
                        }
                    }
                }
            }
        }
    }

    /// The same for texts whose two readings find different things.
    #[test]
    fn nothing_that_either_reading_finds_is_left() {
        let pieces = [
            "4111 1111 1111 1111",
            "411111111111111 1",
            "jane@example.com",
            "@x.com",
            r"\u0031",
            r"\u0040",
            r"\u0061",
            r"\n",
            r"\\",
            " ",
            "1",
            "a",
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut differ = 0;
        for _ in 0..20_000 {
            let mut text = String::new();
            for _ in 0..5 {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                let pick = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize;
                text.push_str(pieces[pick % pieces.len()]);
            }
            let mut work = Work::on(&text, MOST_WORK);
            let masked = People::BuiltIn
                .in_both(&text, Around::default(), 0, &mut work)
                .unwrap();
            let (inner, lines_up) = decode(&text, &mut work).unwrap();
            let step = Step {
                at: 0,
                content: text.as_bytes(),
                lines_up,
                outer: None,
            };
            let plain = scan_pii(&text);
            let again: Vec<Finding> = scan_pii(&inner)
                .iter()
                .map(|f| f.at(step.span(f.start, f.end)))
                .collect();
            differ += usize::from(plain != again && !plain.is_empty());
            for f in plain.iter().chain(&again) {
                for i in f.start..f.end {
                    let hidden = masked.iter().any(|m| m.start <= i && i < m.end);
                    // The letters of an escape an address seems to begin with.
                    let escape = step.escape_over(f.start).is_some_and(|(_, to)| i < to);
                    assert!(hidden || escape, "byte {i} of {text}: {masked:?}");
                }
            }
        }
        assert!(differ > 500, "{differ}");
    }

    #[test]
    fn a_secret_in_json_quoted_in_other_text_is_found() {
        let token = "abcdefghijklmnopqrstuv";
        for quoted in [
            format!(r#"{{"token":"sk-\u0061nt-{token}"}}"#),
            format!(r#"{{"token":"\u0073k-ant-{token}"}}"#),
        ] {
            let text = json([format!("run: {quoted}")]);
            assert_eq!(
                secrets(&text),
                json([r#"run: {"token":"[REDACTED:anthropic_key]"}"#])
            );
        }
        let key = |begin: &str| {
            json([format!(
                "run: {}",
                json([format!("{begin} and then some more")])
            )])
        };
        let begin = begin("").replacen('-', "\\u002d", 1);
        let masked = key("[REDACTED:private_key]");
        assert_eq!(secrets(&key(&begin).replace(r"\\\\u", r"\\u")), masked);
    }

    /// Escapes of escapes, deeper than they are read.
    #[test]
    fn text_escaped_too_many_times_is_refused() {
        let deep = |levels: usize| json([format!("x {}n and more", "\\".repeat(1 << levels))]);
        for (secrets, pii) in [(true, false), (false, true)] {
            assert!(scan_json(&deep(MAX_NESTING - 1), secrets, pii).is_ok());
            assert_eq!(
                mask_json(&deep(MAX_NESTING), secrets, pii),
                Err(CannotMask::TooDeep)
            );
        }
    }

    #[test]
    fn the_shortest_of_everything_is_still_found() {
        assert_eq!(secrets(r#"["eyJa.b.c"]"#), r#"["[REDACTED:jwt]"]"#);
        assert_eq!(pii(r#"["a@b.cc"]"#), r#"["[REDACTED:pii_email]"]"#);
        assert_eq!(pii("[4222222222222]"), r#"["[REDACTED:pii_card]"]"#);
        for (text, masked) in [
            (r#"{"a@b.cc":1}"#, r#"{"[REDACTED:pii_email]":1}"#),
            (r#"["[\"a@b.cc\"]"]"#, r#"["[\"[REDACTED:pii_email]\"]"]"#),
        ] {
            assert_eq!(pii(text), masked);
        }
        let wide: String = CARD
            .chars()
            .map(|c| char::from_u32(c as u32 - '0' as u32 + 0xFF10).unwrap())
            .collect();
        assert_eq!(pii(&json([wide])), r#"["[REDACTED:pii_card]"]"#);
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
        for label in [
            "",
            "EC ",
            "RSA ",
            "OPENSSH ",
            "ENCRYPTED ",
            "PGP ",
            "X25519 ",
        ] {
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

    /// However it was cut: in its first line, at a quotation mark, with the
    /// numbers of its lines, or after the headers it may have.
    #[test]
    fn a_private_key_cut_short_is_masked_as_far_as_it_reads_as_one() {
        let (short, quote) = ("NotARealK", "NotA\"RealKey0NotARealKey0");
        for (label, cut) in [
            ("", short.to_string()),
            ("", "NotARea NotAKe NotARea\nNotAKe".to_string()),
            ("", format!("{short}...\n{}", line(1))),
            ("", format!("{}\npage 2\n{}", line(1), line(2))),
            (
                "",
                format!("X-Made: by hand and with care\\n\\n{}", line(1)),
            ),
            ("", format!("X-Made: by hand and with care\n\n{}", line(1))),
            ("", quote.to_string()),
            ("", format!("{}\n{quote}\nNotA\"Re", line(1))),
            ("", format!("     2\t{}\n     3\tNotAReal", line(1))),
            ("", format!("> {}\n> NotAReal", line(1))),
            ("RSA ", format!("Proc-Type: 4,ENCRYPTED\n\n{}", line(1))),
            (
                "PGP ",
                format!("Version: Made up \"1\"\nComment: x\n\n{}\n=NotA", line(1)),
            ),
        ] {
            let text = json([format!("see {}\n{cut}", begin(label))]);
            assert_eq!(secrets(&text), r#"["see [REDACTED:private_key]"]"#, "{cut}");
        }
    }

    /// Whoever cut a key may say so in the middle of it.
    #[test]
    fn a_note_between_the_lines_of_a_key_is_all_that_is_left() {
        let mask = "[REDACTED:private_key]";
        let note = "[a few lines of it are left out here]";
        for before in ["", "a.pem:1:"] {
            let text = |begin: &str, a: &str, b: &str| {
                format!("{before}{begin}\n{note}\n{a}\n{note}\n{b}")
            };
            let cut = text(&begin(""), &line(1), &line(2));
            let masked = text(mask, mask, mask);
            assert_eq!(secrets(&json([&cut])), json([&masked]));
            // It may go on in the next value, unless a note comes last.
            assert_eq!(
                secrets(&json([cut.clone(), line(3)])),
                json([masked.as_str(), mask])
            );
            let narrow = text(&begin(""), &line(1)[..32], &line(2)[..24]);
            assert_eq!(secrets(&json([narrow])), json([&masked]));
            let prefixed = format!("{before}{}\n{note}\na.pem:7:{}", begin(""), line(1));
            let left = format!("{before}{mask}\n{note}\na.pem:7:{mask}");
            assert_eq!(secrets(&json([prefixed])), json([left]));
            let last = |text: &str| json([format!("{text}\n{note}"), line(3)]);
            assert_eq!(secrets(&last(&cut)), last(&masked));
        }
        let prose = "This is what the first line of such a file looks like.\n\
                     The second has 64 letters and digits, and so on.\n\
                     See https://example.com/docs/keys and NotARealKey0.";
        let text = |begin: &str| json([format!("{begin}\n{prose}")]);
        assert_eq!(secrets(&text(&begin(""))), text(mask));
    }

    /// Letters of other alphabets with no space between them and the key.
    #[test]
    fn a_key_cut_short_close_to_other_letters_is_masked() {
        for (before, after) in [("тіло", ""), ("", "кінець"), ("正文", "结束"), ("é", "é")]
        {
            let cut = format!("{}\n{before}{}{after}\n{}", begin(""), line(1), line(2));
            let masked = secrets(&json([&cut]));
            assert_eq!(masked, r#"["[REDACTED:private_key]"]"#, "{cut}");
        }
        for words in ["début", "nội dung", "clé privée"] {
            let cut = format!("{}\n{words}\n{}\n{words}\n{}", begin(""), line(1), line(2));
            let masked = secrets(&json([&cut]));
            assert_eq!(masked, r#"["[REDACTED:private_key]"]"#, "{cut}");
        }
        let text = |key: &str| json([format!("{key}далі йде звичайний текст")]);
        let key = format!("{}\n{}", begin(""), line(1));
        assert_eq!(secrets(&text(&key)), text("[REDACTED:private_key]"));
    }

    /// As a search or a log prints it: something before each line.
    #[test]
    fn a_key_cut_short_with_a_prefix_on_each_line_is_masked() {
        let mask = "[REDACTED:private_key]";
        let prefixes: [fn(usize) -> String; 6] = [
            |n| format!("src/keys/made_up.pem:{n}:"),
            |n| format!("2026-12-30 10:00:{:02} INFO app ", n + 7),
            |n| format!("{:>3}\t", n + 7),
            |_| "> ".to_string(),
            |n| format!("a.pem{0}{n}{0}", if n == 1 { ':' } else { '-' }),
            |n| format!("{}{n}:", "long/".repeat(100)),
        ];
        for prefix in prefixes {
            let own = [
                "Proc-Type: 4,ENCRYPTED".to_string(),
                String::new(),
                line(1),
                "4abc".to_string(),
                format!("4{}", line(2)),
            ];
            let first = prefix(1) + &begin("RSA ");
            let rest = own.iter().enumerate().map(|(i, l)| prefix(i + 2) + l);
            let lines: Vec<String> = std::iter::once(first).chain(rest).collect();
            let start = prefix(1) + mask;
            let start = start.as_str();
            let cut = lines.join("\n");
            assert_eq!(secrets(&json([&cut])), json([start]), "{cut}");
            let short = format!("{cut}\n{}abcd", prefix(8));
            assert_eq!(secrets(&json([&short])), json([start]), "{short}");
            let split = [start, mask, mask, mask, mask, mask];
            assert_eq!(secrets(&json(&lines)), json(split), "{cut}");
            let ended = [lines[0].clone(), lines[3].clone(), prefix(9) + &end("RSA ")];
            assert_eq!(secrets(&json(ended)), json([start, mask, mask]), "{cut}");
            // What stands before the next key is not of this one.
            let two = [&lines[0], &lines[3], &lines[0], &lines[3]];
            assert_eq!(secrets(&json(two)), json([start, mask, start, mask]));
        }
        let said = |n: usize| format!("so {} said at last: {}", ["one", "two"][n % 2], line(n));
        let cut = format!("it was: {}\n{}\n{}", begin(""), said(1), said(2));
        assert_eq!(secrets(&json([cut])), json([format!("it was: {mask}")]));
        let split = json([begin(""), said(1), said(2)]);
        assert_eq!(secrets(&split), json([mask, mask, mask]));
        // The first string has its line breaks written as escapes.
        let quoted = |key: &str| format!(r"log\na.pem:1:{key}");
        let split = json([
            quoted(&begin("")),
            "a.pem:2:4abc".into(),
            "a.pem:3:abc=".into(),
        ]);
        assert_eq!(secrets(&split), json([quoted(mask).as_str(), mask, mask]));
    }

    #[test]
    fn a_key_cut_to_one_piece_is_masked() {
        for piece in ["MADEUPKEY", "madeup", "12", "début"] {
            let text = json([format!("{}\n{piece}", begin(""))]);
            assert_eq!(secrets(&text), r#"["[REDACTED:private_key]"]"#, "{piece}");
        }
    }

    #[test]
    fn a_begin_line_only_spoken_of_takes_nothing_with_it() {
        let hash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let image = format!("{}=", line(3));
        let said = |begin: &str| {
            json([
                format!("a PEM file starts with {begin} and then base64. Now read this."),
                hash.into(),
                image.clone(),
                line(4),
            ])
        };
        assert_eq!(secrets(&said(&begin(""))), said("[REDACTED:private_key]"));
        // What reads as a line of a key is hidden, the talk around it is not.
        let said = |begin: &str, a: &str, b: &str| {
            json([
                format!("файл починається з {begin}, далі йде тіло: {a}"),
                format!("以{begin}开头的文件后面是正文请阅读并总结然后告诉我们结果：{b}"),
            ])
        };
        let mask = "[REDACTED:private_key]";
        assert_eq!(
            secrets(&said(&begin(""), &line(5), &line(6))),
            said(mask, mask, mask)
        );
        // Nor does a line of base64 right after it belong to a key.
        let next = |begin: &str| {
            json([
                format!("it starts with {begin} and then base64. Now read this."),
                line(4),
            ])
        };
        assert_eq!(secrets(&next(&begin(""))), next("[REDACTED:private_key]"));
        // Words after a key that was cut short are not of it.
        let after = |key: &str| json([format!("{key} (cut). That is all of it.")]);
        let key = format!("{}\n{}\nNotAReal", begin(""), line(1));
        assert_eq!(secrets(&after(&key)), after("[REDACTED:private_key]"));
        // Where a key may go on in the next value, a hash is still not one.
        let last = |begin: &str| json([format!("it starts with {begin}"), hash.into(), line(4)]);
        assert_eq!(secrets(&last(&begin(""))), last("[REDACTED:private_key]"));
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
        // An empty line, and a short one among the members of one object.
        let many = |a: &str, short: &str, b: &str| {
            let mut all = vec![a.to_string()];
            all.extend(vec![short.to_string(); 2_000]);
            all.push(b.to_string());
            json(all)
        };
        assert_eq!(
            secrets(&many(&begin(""), "abcd", &line(1))),
            many(mask, mask, mask)
        );
        let headers = json([
            begin("RSA "),
            "Proc-Type: 4,ENCRYPTED".into(),
            String::new(),
            line(1),
            end("RSA "),
        ]);
        assert_eq!(secrets(&headers), json([mask, mask, "", mask, mask]));
        let members = |parts: [&str; 3]| {
            let [a, b, c] = parts.map(json);
            format!(r#"{{"a":{a},"type":"text","b":{b},"in":{{"x":"abcd"}},"c":{c}}}"#)
        };
        assert_eq!(
            secrets(&members([&begin(""), "abcd", &line(1)])),
            members([mask, mask, mask])
        );
        // A short word of another object than the key was in so far.
        let blocks = |a: &str, b: &str| {
            let (a, b) = (json(a), json(b));
            format!(r#"[{{"text":{a}}},{{"mode":"fast","text":{b}}}]"#)
        };
        assert_eq!(secrets(&blocks(&begin(""), &line(1))), blocks(mask, mask));
        // A secret between two pieces, in a name: findings stay in order.
        let named = format!(
            r#"[{},"abcd",{{"sk-ant-abcdefghijklmnopqrstuv":{}}}]"#,
            json(begin("")),
            json(line(1))
        );
        let found = scan_json(&named, true, true).unwrap().secrets;
        assert_eq!(found.len(), 4, "{found:?}");
        assert!(found.is_sorted_by_key(|f| f.start), "{found:?}");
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
            json([format!(
                "{}{}{}",
                "1".repeat(4_000),
                begin(""),
                "\n1".repeat(n * 25)
            )]),
            json([format!("{}{}\n", "1 ".repeat(2_000), begin("")).repeat(n / 100)]),
            json(["jane@example.com ".repeat(n)]),
            format!("{{{}:0}}", json("jane@example.com ".repeat(n))),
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

    /// Nothing is kept or searched for a value too short to hold anything.
    #[test]
    fn a_million_small_values_take_little_work() {
        for piece in ["\"\"", "0", "{\"\":\"\"}"] {
            let text = format!("[0{}]", format!(",{piece}").repeat(1_000_000));
            let started = std::time::Instant::now();
            let masked = mask_json(&text, true, true).unwrap();
            assert!(masked == text, "{piece}");
            assert!(started.elapsed().as_secs() < 20, "{piece}");
            // A clock is no measure on a busy machine; this is.
            assert!(
                find(&text, true, People::BuiltIn, Work::on(&text, 0)).is_ok(),
                "{piece}"
            );
        }
    }

    /// Every byte, against a list of all of them.
    #[test]
    fn a_long_text_lines_up_with_its_source() {
        let pieces = [
            "a",
            "д",
            r"\n",
            r"\u0434",
            r"\ud83d\ude00",
            r"\x",
            " plain words ",
        ];
        for step_by in [1, 2, 3, 5] {
            let text: String = (0..900)
                .map(|i| pieces[i * step_by * (i / 7 + 1) % 7])
                .collect();
            let text = format!("{text}{}{text}", "z".repeat(1_000));
            let (decoded, lines_up) = decode(&text, &mut Work::on(&text, MOST_WORK)).unwrap();
            assert!(lines_up.marks.len() > 20, "{}", lines_up.marks.len());
            let step = Step {
                at: 5,
                content: text.as_bytes(),
                lines_up,
                outer: None,
            };
            let (mut from, mut at) = (0, 0);
            while from < text.len() {
                let (len, takes) = match escape(&text.as_bytes()[from..]) {
                    Some((c, takes)) => (c.len_utf8(), takes),
                    None => (1, 1),
                };
                for i in at..at + len {
                    assert_eq!(step.back(i), (from + 5, from + takes + 5), "{i}");
                }
                for i in from..from + takes {
                    let over = (i > from).then_some((from + 5, from + takes + 5));
                    assert_eq!(step.escape_over(i), over, "{i}");
                }
                (from, at) = (from + takes, at + len);
            }
            assert_eq!(at, decoded.len());
        }
    }

    #[test]
    fn a_large_document_is_not_held_many_times() {
        let mut text = json(["plain words ".repeat(100_000)]);
        for depth in 0..=MAX_NESTING {
            let expected = match depth > MOST_HELD {
                true => Err(CannotMask::TooDeep),
                false => Ok(text.clone()),
            };
            assert_eq!(mask_json(&text, true, true), expected, "depth {depth}");
            text = json([text]);
        }
        // One after another, not one in another.
        let many = json(vec![json([json([r"a \n b ".repeat(10_000)])]); 20]);
        assert_eq!(mask_json(&many, true, true), Ok(many.clone()));
    }

    #[test]
    fn too_many_findings_are_refused() {
        let most = MOST_WORK / FINDING;
        let address = "a@b.cc ";
        for text in [
            json([address.repeat(most + 1)]),
            json(vec![address; most]),
            json([format!("{} ", begin("")).repeat(most + 1)]),
            format!("[{}{}]", json(begin("")), ",\"ab\"".repeat(1_000_000)),
        ] {
            assert!(
                scan_json(&text, true, true) == Err(CannotMask::TooMany),
                "{}",
                &text[..40]
            );
        }
        assert!(mask_json(&json([address.repeat(most / 2)]), true, true).is_ok());
        // The search stops at one more than it may find.
        let iban = "GB82WEST12345698765432";
        let many = format!("{iban} {iban} {iban}");
        assert_eq!(super::super::scan_pii_up_to(&many, 1).len(), 2);
        assert_eq!(super::super::scan_pii_up_to(&many, 3).len(), 3);
    }

    #[test]
    fn a_document_of_too_many_parts_is_refused() {
        let escapes = json(["\n".repeat(MOST_WORK)]);
        assert_eq!(mask_json(&escapes, true, true), Err(CannotMask::TooMany));
        assert_eq!(scan_json(&escapes, true, true), Err(CannotMask::TooMany));
        // Each thing that is counted, by the least work it takes.
        for (text, least) in [
            (json(["12345678"]), 4),
            (json(["12345"]), 0),
            ("[1234567890123]".to_string(), 1),
            (format!("[{CARD}]"), 1 + FINDING),
            (json(["a@b.example"]), 4 + FINDING),
            (json(["1234567\n"]), 5),
            (json(["1234567\\n"]), 7),
            (json([json(["12345678"])]), 10),
            (json([begin(""), "ab".into()]), 2 * (4 + FINDING)),
        ] {
            let read = |work| find(&text, true, People::BuiltIn, Work::on(&text, work)).map(|_| ());
            assert_eq!(read(least), Ok(()), "{text}");
            if least > 0 {
                assert_eq!(read(least - 1), Err(CannotMask::TooMany), "{text}");
            }
        }
    }

    /// 16 MiB of a long talk, every letter an escape, the whole of it once more
    /// JSON inside a string as a tool answers.
    #[test]
    fn a_long_talk_in_escapes_is_not_too_many() {
        let said = r"\u0434".repeat(100) + r"\n";
        let message = format!(r#"{{"role":"user","content":"{}"}}"#, said.repeat(6));
        let talk = format!("[{message}{}]", format!(",{message}").repeat(4_700));
        assert!(talk.len() > 16 * 1024 * 1024, "{}", talk.len());
        assert_eq!(scan_json(&talk, true, true), Ok(JsonFindings::default()));
        let half = &talk[..talk.len() / 2];
        let half = format!("{}]", &half[..half.rfind(",{").unwrap()]);
        assert!(scan_json(&json([half]), true, true).is_ok());
    }

    /// The largest body a door takes. Run alone, it shows the memory one needs.
    #[test]
    fn sixteen_mebibytes_of_zeros_are_read() {
        let text = format!("[0{}]", ",0".repeat(8 * 1024 * 1024 - 2));
        assert_eq!(scan_json(&text, true, true), Ok(JsonFindings::default()));
    }

    // -- With a scanner ------------------------------------------------------

    fn by(json: &str) -> Scanner {
        Scanner::from_config(json).unwrap()
    }

    /// A number of ten digits is one to mask beside `badge`, and one to record
    /// anywhere else.
    fn badges() -> Scanner {
        by(
            r#"{"version":1,"packs":{"base":"block","auth":"mask","custom":"mask"},
            "rules":[{"kind":"pii_x_badge","pattern":"[0-9]{10}","words":["badge"],
                      "level":"high","without_word":"medium"}]}"#,
        )
    }

    #[test]
    fn a_scanner_reads_the_words_around_a_value() {
        let scanner = badges();
        let mask = |text: &str| mask_json(text, true, &scanner).unwrap();
        for (text, masked) in [
            (
                r#"{"badge":"1234567890"}"#,
                r#"{"badge":"[REDACTED:pii_x_badge]"}"#,
            ),
            (
                r#"{"badge":1234567890}"#,
                r#"{"badge":"[REDACTED:pii_x_badge]"}"#,
            ),
            (
                r#"[{"value":1234567890, "kind":"badge"}]"#,
                r#"[{"value":"[REDACTED:pii_x_badge]", "kind":"badge"}]"#,
            ),
            (
                r#"{"\u0062adge":"a \u0031234567890\n"}"#,
                r#"{"\u0062adge":"a [REDACTED:pii_x_badge]\n"}"#,
            ),
            (
                r#"{"badge":["1234567890",1234567891.0]}"#,
                r#"{"badge":["[REDACTED:pii_x_badge]","[REDACTED:pii_x_badge]"]}"#,
            ),
            (
                r#"{"password":"hunter2 \"Blue\""}"#,
                r#"{"password":"[REDACTED:pii_password]"}"#,
            ),
        ] {
            assert_eq!(mask(text), masked);
            // The same as JSON in a string of other JSON.
            assert_eq!(mask(&json([text])), json([masked]));
        }
    }

    #[test]
    fn what_only_records_is_found_and_not_masked() {
        let scanner = badges();
        let text = r#"{"id":1234567890,"b":"1234567891","card":4111111111111111}"#;
        let found = scan_json(text, true, &scanner).unwrap().pii;
        let acts: Vec<bool> = found.iter().map(Finding::acts).collect();
        assert_eq!(acts, [false, false, true]);
        assert_eq!(&text[found[0].start..found[0].end], "1234567890");
        assert_eq!(
            mask_json(text, true, &scanner).unwrap(),
            r#"{"id":1234567890,"b":"1234567891","card":"[REDACTED:pii_card]"}"#
        );
        // A key that is only recorded is no reason to refuse two that are equal.
        let keys = r#"{"1234567890":1,"1234567891":2}"#;
        assert_eq!(mask_json(keys, true, &scanner).unwrap(), keys);
        // A pack that watches masks nothing.
        let watch = by(r#"{"version":1,"packs":{"base":"shadow"}}"#);
        let text = json(["jane@example.com"]);
        assert_eq!(scan_json(&text, true, &watch).unwrap().pii.len(), 1);
        assert_eq!(mask_json(&text, true, &watch).unwrap(), text);
        assert_eq!(
            mask_text("jane@example.com", true, &watch),
            "jane@example.com"
        );
        assert_eq!(
            mask_text("jane@example.com", true, &scanner),
            "[REDACTED:pii_email]"
        );
    }

    /// What a scanner masks when it has nothing but the base is what is masked
    /// without one, and a card written with wide spaces or digits too.
    #[test]
    fn a_scanner_of_the_base_masks_what_is_masked_without_one() {
        let base = by(r#"{"version":1,"packs":{"base":"block"}}"#);
        for text in [
            r#"{"t":"Hi\njane@example.com"}"#,
            r#"{"t":"card:\n4111 1111 1111 1111\tok","n":[4111111111111111]}"#,
            r#"["jane@example.com","+14155552671","GB82WEST12345698765432"]"#,
            r#"{"jane@example.com":"\"4111111111111111\""}"#,
        ] {
            let masked = mask_json(text, true, true).unwrap();
            assert_eq!(mask_json(text, true, &base).unwrap(), masked);
            assert_eq!(
                scan_json(text, true, &base).unwrap(),
                scan_json(text, true, true).unwrap()
            );
            assert!(!masked.contains("1111") && !masked.contains('@'));
        }
        for card in [
            r"4111\u00a01111\u00a01111\u00a01111",
            "4111\u{a0}1111\u{a0}1111\u{a0}1111",
        ] {
            assert_eq!(
                mask_json(&format!(r#"["\"{card}\""]"#), true, &base).unwrap(),
                r#"["\"[REDACTED:pii_card]\""]"#
            );
        }
        // Escapes in text that is not all JSON, and signs of full width.
        for (text, masked) in [
            (
                r#"["log jane\\u0040example.com"]"#,
                r#"["log [REDACTED:pii_email]"]"#,
            ),
            (
                r#"["log {\"card\":\"4111\\u00a01111\\u00a01111\\u00a01111\"}"]"#,
                r#"["log {\"card\":\"[REDACTED:pii_card]\"}"]"#,
            ),
            (
                "[\"jane\u{FF20}example.com\"]",
                r#"["[REDACTED:pii_email]"]"#,
            ),
        ] {
            assert_eq!(mask_json(text, true, &base).unwrap(), masked);
        }
    }

    #[test]
    fn a_whole_number_written_as_a_fraction_is_read_as_one() {
        let mask = r#"["[REDACTED:pii_card]"]"#;
        for card in [
            "4111111111111111.0",
            "4111111111111111.00",
            "4111111111111111e0",
            "4.111111111111111e15",
            "4.111111111111111E+15",
            "4.111111111113e15",
            "-4111111111111111.0",
        ] {
            assert_eq!(pii(&format!("[{card}]")), mask, "{card}");
        }
        for number in [
            "4.2e15",
            "4.11111111117e15",
            "4111111111111111.5",
            "0.4111111111111111",
            "4111111111111111e-3",
            "4111111111111111e5",
            "4111111111111111e99999999999",
            "4.111111111111111e99999999999999999999",
        ] {
            let text = format!("[{number}]");
            assert_eq!(pii(&text), text);
        }
    }

    #[test]
    fn a_code_of_four_digits_is_long_enough() {
        for (text, masked) in [
            (
                r#"{"otp":4829}"#,
                r#"{"otp":"[REDACTED:pii_one_time_code]"}"#,
            ),
            (
                r#"{"otp":"4829"}"#,
                r#"{"otp":"[REDACTED:pii_one_time_code]"}"#,
            ),
        ] {
            assert_eq!(mask_json(text, true, &badges()).unwrap(), masked);
        }
    }

    /// Reading the words around each of many short values is work too.
    #[test]
    fn what_a_scanner_reads_counts_as_work() {
        let text = json(vec!["1234 words"; 1_000]);
        let read = |people, work| find(&text, true, people, Work::on(&text, work)).map(|_| ());
        let scanner = badges();
        assert_eq!(read(People::BuiltIn, 4_000), Ok(()));
        assert_eq!(
            read(People::Scanner(&scanner), 4_000),
            Err(CannotMask::TooMany)
        );
        assert_eq!(read(People::Scanner(&scanner), 100_000), Ok(()));
    }

    #[test]
    fn a_scanner_that_finds_too_much_is_refused() {
        let base = by(r#"{"version":1,"packs":{"base":"shadow"}}"#);
        let most = MOST_WORK / FINDING;
        for text in [
            json(["jane@example.com ".repeat(most + 1)]),
            json(vec!["jane@example.com"; most + 1]),
        ] {
            assert_eq!(scan_json(&text, false, &base), Err(CannotMask::TooMany));
            assert_eq!(mask_json(&text, false, &base), Err(CannotMask::TooMany));
        }
    }
}
