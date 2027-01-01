//! DLP — secret detection in prompts (Ring 3.2).
//!
//! Agents routinely slurp `.env` files, keys, and tokens into their context. We
//! sit on the LLM path — the one place a traditional DLP can't see — so we scan
//! the outgoing prompt for credentials and either flag, mask, or block them
//! before they reach the provider.
//!
//! Pattern-based (low false-positive). `scan` and `redact` work on plain text;
//! `scan_json` and `mask_json` read a JSON document's values decoded and replace
//! only the bytes a finding was written in, so the JSON stays valid.
//!
//! PII masks (`scan_pii`/`pii_summary`) are a separate, opt-in extension of
//! this same scanner. Pattern-based, like everything else here: no ML, no
//! external call. Card numbers are Luhn-gated (a checksum plus a
//! same-digit-run rejection) to keep the false-positive rate down on a plain
//! 13 to 19 digit run, and a run that is part of a decimal number (`0.4193...`,
//! `4193....5`) is not a candidate at all (invariant 110); IBANs are checked
//! against the ISO 13616 registry's country lengths and the mod-97 checksum
//! (invariant 110); phone numbers only match the international `+` form,
//! never a bare national number, since a bare digit string is too easy to
//! confuse with an id, an amount, or a card number. False negatives are
//! expected and accepted by design, the same way a missed secret pattern is.
//! PII scanning only runs when an operator turns on the separate PII mode
//! (`TOKENFUSE_DLP_PII` / `TOKENFUSE_MCP_DLP_PII` in the gateway); with it
//! left off, `scan`, `redact`, and `summary` behave exactly as before.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};

mod auth;
mod cards;
pub mod check;
pub mod config;
pub mod context;
pub mod engine;
mod keys;
pub mod lex;
pub mod packs;
mod view;

mod json;

pub use json::{
    each_reading, mask_json, scan_json, scan_text, CannotMask, JsonFindings, People, MAX_NESTING,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DlpMode {
    #[default]
    Off,
    /// Detect and report, forward unchanged.
    Shadow,
    /// Replace secrets with `[REDACTED:kind]` before forwarding.
    Mask,
    /// Block the request if any secret is found.
    Block,
}

impl DlpMode {
    fn strength(self) -> u8 {
        match self {
            DlpMode::Off => 0,
            DlpMode::Shadow => 1,
            DlpMode::Mask => 2,
            DlpMode::Block => 3,
        }
    }

    /// The one of the two that does less.
    pub fn weaker(self, other: DlpMode) -> DlpMode {
        if self.strength() <= other.strength() {
            self
        } else {
            other
        }
    }
}

/// How sure the scanner is of a finding. A match it does not trust at all is
/// never reported, so there is no level for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Worth a line on the record, never a reason to change or stop a call.
    Medium,
    /// Sure enough to act on.
    High,
}

/// What to do with one finding at one door.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Record,
    Mask,
    Block,
}

/// A finding's name, e.g. `pii_card`. The built-in ones are static; one an
/// operator wrote in a rule of their own is shared.
#[derive(Debug, Clone)]
pub struct Kind(KindRepr);

#[derive(Debug, Clone)]
enum KindRepr {
    Builtin(&'static str),
    /// Behind one pointer, so that a kind is no longer than its name's slice.
    Custom(Arc<String>),
}

impl Kind {
    /// The name of a rule an operator wrote.
    pub fn custom(name: &str) -> Self {
        Kind(KindRepr::Custom(Arc::new(name.to_string())))
    }

    pub fn as_str(&self) -> &str {
        match &self.0 {
            KindRepr::Builtin(name) => name,
            KindRepr::Custom(name) => name,
        }
    }

    /// The static name of a built-in kind; `None` for an operator's own.
    pub fn builtin(&self) -> Option<&'static str> {
        match &self.0 {
            KindRepr::Builtin(name) => Some(name),
            KindRepr::Custom(_) => None,
        }
    }
}

impl From<&'static str> for Kind {
    fn from(name: &'static str) -> Self {
        Kind(KindRepr::Builtin(name))
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Two kinds are one kind when they read the same, wherever each came from.
impl PartialEq for Kind {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for Kind {}

impl PartialEq<str> for Kind {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for Kind {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// A country by its ISO 3166-1 alpha-2 code, upper case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Country([u8; 2]);

impl Country {
    /// `None` unless `code` is two upper-case ASCII letters.
    pub fn new(code: &str) -> Option<Self> {
        match code.as_bytes() {
            [a, b] if a.is_ascii_uppercase() && b.is_ascii_uppercase() => Some(Country([*a, *b])),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

/// Something detected: its kind, its byte span in the scanned text, how sure
/// the scanner is, and the most that may be done about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: Kind,
    pub start: usize,
    pub end: usize,
    pub level: Level,
    /// Whose number it is, when one country's rule found it.
    pub country: Option<Country>,
    /// The strongest action this finding may take, whatever the door's mode.
    pub ceiling: DlpMode,
}

impl Finding {
    /// A High finding of no country that may act as far as the door's mode
    /// goes: what every finding was before levels existed.
    pub fn new(kind: impl Into<Kind>, start: usize, end: usize) -> Self {
        Self {
            kind: kind.into(),
            start,
            end,
            level: Level::High,
            country: None,
            ceiling: DlpMode::Block,
        }
    }

    /// The same finding in a text that starts `by` bytes later.
    pub fn shifted_back(&self, by: usize) -> Self {
        self.at((self.start - by, self.end - by))
    }

    /// The same finding at `start..end`.
    fn at(&self, (start, end): (usize, usize)) -> Self {
        Self {
            start,
            end,
            ..self.clone()
        }
    }

    /// Whether some door may mask it or block on it.
    pub fn acts(&self) -> bool {
        self.action(DlpMode::Block) != Action::Record
    }

    /// How far it may go: a Medium one only ever records.
    fn strength(&self) -> (Level, u8) {
        match self.level {
            Level::Medium => (Level::Medium, 0),
            Level::High => (Level::High, self.ceiling.strength()),
        }
    }

    /// Take in `other`, which overlaps it and starts no earlier. Where only one
    /// of the two acts it is that one, alone: what is only recorded is not
    /// masked. Otherwise it covers both and may go as far as either.
    fn join(&mut self, other: &mut Finding) {
        if self.acts() != other.acts() {
            if other.acts() {
                std::mem::swap(self, other);
            }
            return;
        }
        self.end = self.end.max(other.end);
        if other.strength() > self.strength() {
            (self.level, self.ceiling) = (other.level, other.ceiling);
        }
    }

    /// What to do about this finding at a door in mode `door`.
    pub fn action(&self, door: DlpMode) -> Action {
        if self.level == Level::Medium {
            return Action::Record;
        }
        match door.weaker(self.ceiling) {
            DlpMode::Off | DlpMode::Shadow => Action::Record,
            DlpMode::Mask => Action::Mask,
            DlpMode::Block => Action::Block,
        }
    }
}

/// What a door in mode `door` masks or stops a call for, and what it only records.
pub fn by_action(found: &[Finding], door: DlpMode) -> (Vec<Finding>, Vec<Finding>) {
    let acts = |f: &Finding| f.action(door) != Action::Record;
    found.iter().cloned().partition(acts)
}

/// `true` if two findings' byte spans intersect at all. Used by callers that
/// combine findings from more than one scan (a secret scan plus the PII scan,
/// see `scan_pii`'s doc comment) so a single merged `redact` pass never sees
/// two entries claiming the same bytes.
pub fn spans_overlap(a: &Finding, b: &Finding) -> bool {
    a.start < b.end && b.start < a.end
}

/// The secrets that no random text looks like: they have a `.` or a space in them.
/// Those with a short prefix are in [`keys`].
fn patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            (
                "jwt",
                Regex::new(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+").unwrap(),
            ),
            (
                "bearer_token",
                Regex::new(r"Bearer\s+[A-Za-z0-9._\-]{20,}").unwrap(),
            ),
        ]
    })
}

/// Find all secrets in `text`, de-overlapped (leftmost, longest, most-specific).
///
/// A private key is found from its BEGIN line to its END line. With no END line
/// it is what reads as a key after BEGIN: a text that only speaks of such a
/// line, or uses one to hide what comes next, keeps the rest. In raw JSON the
/// two lines may be in two strings, so what is to be JSON afterwards is masked
/// with [`mask_json`], never with this and [`redact`].
pub fn scan(text: &str) -> Vec<Finding> {
    join_overlaps(scan_with(text, private_keys(text, false, ALL).0, ALL))
}

/// Find all secrets in `text` to name them, not to redact them. A private key is
/// its BEGIN line alone, so a line that turns out to be a placeholder never
/// stands in front of another secret written after it or into it.
pub(crate) fn scan_to_name(text: &str) -> Vec<Finding> {
    let begins = private_key_marks()[0]
        .find_iter(text)
        .map(|m| Finding::new(PRIVATE_KEY, m.start(), m.end()))
        .collect();
    dedup_overlaps(scan_with(text, begins, ALL))
}

/// [`scan`] for one whole string value, where a `"` is a character like any
/// other. Also says whether a private key is still open at the end of it: it has
/// no END line, and nothing that is not of a key comes after it. Stops at one
/// finding more than `most`.
fn scan_open(text: &str, most: usize) -> (Vec<Finding>, Option<String>) {
    let (keys, open) = private_keys(text, true, most);
    let begin = open.then(|| private_key_marks()[0].find_iter(text).last());
    let open = begin
        .flatten()
        .map(|begin| line_prefix(text, begin.start()));
    let found = scan_with(text, keys, most);
    match found.len() > most {
        true => (found, open),
        false => (join_overlaps(found), open),
    }
}

/// No end to how many findings are looked for.
const ALL: usize = usize::MAX;

const PRIVATE_KEY: &str = "private_key";

/// What a private key is called between `-----BEGIN ` and `-----`.
const KEY_LABEL: &str = "[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?";
/// The headers a private key may have before its first line.
const KEY_HEADERS: &str = "Proc-Type|DEK-Info|Version|Comment|Charset|MessageID";

/// A private key's BEGIN line and its END line.
fn private_key_marks() -> &'static [Regex; 2] {
    static MARKS: OnceLock<[Regex; 2]> = OnceLock::new();
    MARKS.get_or_init(|| {
        ["BEGIN", "END"].map(|word| Regex::new(&format!("-----{word} {KEY_LABEL}-----")).unwrap())
    })
}

/// What of `after`, which comes after a BEGIN line in a string value, is a key
/// that has no END line, and whether it may go on in another value. It is one
/// for as long as nobody talks: up to three ordinary words in a row, however its
/// lines are broken, numbered or quoted. A header may have words in it, and so
/// may what stands before each line, as in a log: `prefix` before the first.
/// After talk only a whole line of a key is one again. The first part is of the
/// BEGIN line and may be empty.
fn cut_key(after: &str, prefix: &str) -> (Vec<(usize, usize)>, bool) {
    let is_header = |line: &str| {
        line.split_once(':').is_some_and(|(name, value)| {
            !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && (value.is_empty() || value.starts_with(' '))
        })
    };
    let mut parts = Vec::new();
    let (mut begins, mut read, mut last) = (0, 0, 0);
    let mut talk = false;
    let (mut words, mut pieces) = (0, 0);
    let mut in_headers = true;
    let mut from = 0;
    for line in after.split_inclusive('\n') {
        let own = without_prefix(line, prefix);
        in_headers &= own.trim().is_empty() || is_header(own.trim());
        // On a line of its own, words before a whole line of a key are not talk.
        let before = pieces_of(own)
            .find(|(_, piece)| from > 0 && !talk && is_line_of_key(piece, LINE))
            .map_or(0, |(start, _)| start);
        let skipped = line.len() - own.len() + before;
        if before > 0 {
            words = 0;
        }
        for (start, piece) in pieces_of(&line[skipped..]) {
            let start = skipped + start;
            if talk {
                if !is_line_of_key(piece, SHORT_LINE) {
                    continue;
                }
                begins = from + start;
                talk = false;
            }
            // Letters of two alphabets with nothing between them are one word.
            let apart = usize::from(pieces == 0 || from + start != last);
            last = from + start + piece.len();
            pieces += apart;
            if is_piece_of_key(piece, in_headers) {
                read = last;
                words = 0;
            } else if !in_headers {
                // Some languages have no spaces between words.
                words += match piece.is_ascii() {
                    true => apart,
                    false => apart + piece.chars().count() / 8,
                };
            }
            if words >= 3 {
                parts.push((begins, read));
                talk = true;
            }
        }
        from += line.len();
    }
    // What is left is too little to be talk, so it is more of the key.
    let whole = read > 0 || pieces == 1;
    if !talk {
        parts.push((begins, if whole { last } else { 0 }));
    }
    (parts, !talk)
}

/// The runs of base64 in a line, and those of letters of other alphabets, which
/// may stand close to them. With each where it starts.
fn pieces_of(line: &str) -> impl Iterator<Item = (usize, &str)> {
    let base64 = |c: char| c.is_ascii_alphanumeric() || "+/=".contains(c);
    let other = |c: char| !c.is_ascii() && c.is_alphanumeric();
    let mut at = 0;
    std::iter::from_fn(move || {
        at += line[at..].find(|c| base64(c) || other(c))?;
        let start = at;
        let rest = &line[start..];
        let ends = match rest.starts_with(base64) {
            true => rest.find(|c| !base64(c)),
            false => rest.find(|c| !other(c)),
        };
        at = start + ends.unwrap_or(rest.len());
        Some((start, &line[start..at]))
    })
}

/// The fewest letters in a whole line of a key, and in one folded narrower.
const LINE: usize = 40;
const SHORT_LINE: usize = 24;

/// As long as a line of a key is, with letters of both cases and digits.
fn is_line_of_key(piece: &str, least: usize) -> bool {
    let has = |class: fn(&u8) -> bool| piece.as_bytes().iter().any(class);
    piece.len() >= least
        && has(u8::is_ascii_uppercase)
        && has(u8::is_ascii_lowercase)
        && has(u8::is_ascii_digit)
}

/// What stands before byte `at` on its line, a path at the longest, with one
/// `0` for each run of digits and spaces: to compare a line with it then takes
/// no longer than the line is.
fn line_prefix(text: &str, at: usize) -> String {
    let before = &text[text.floor_char_boundary(at.saturating_sub(4096))..at];
    let before = before.rfind('\n').map_or(before, |i| &before[i + 1..]);
    let mut prefix = String::new();
    for c in before.chars() {
        match is_number(c) {
            true if prefix.ends_with('0') => {}
            true => prefix.push('0'),
            false => prefix.push(c),
        }
    }
    prefix
}

/// Of a line's number or a time, or of the spaces that line them up.
fn is_number(c: char) -> bool {
    c.is_ascii_digit() || c == ' '
}

/// `line` without what the first line had before it: the same but for numbers,
/// as a time or a line's number is, and for the `-` that a search puts for `:`. All
/// of `line` if it begins otherwise.
fn without_prefix<'a>(line: &'a str, prefix: &str) -> &'a str {
    let same = |c: char| if c == '-' { ':' } else { c };
    let (mut a, mut b) = (prefix, line);
    while !a.is_empty() {
        let after = (
            a.trim_start_matches(is_number),
            b.trim_start_matches(is_number),
        );
        if (after.0.len() == a.len()) != (after.1.len() == b.len()) {
            return line;
        }
        let (mut x, mut y) = (after.0.chars(), after.1.chars());
        match (x.next().map(same), y.next().map(same)) {
            (None, _) => return after.1,
            (c, d) if c == d => (a, b) = (x.as_str(), y.as_str()),
            _ => return line,
        }
    }
    b
}

/// Whether letters and digits are of a key and not a word: they are long, or a
/// capital letter comes after a small one. A header has names like that.
fn is_piece_of_key(piece: &str, in_headers: bool) -> bool {
    let small = piece.find(|c: char| c.is_ascii_lowercase());
    let mixed = small.is_some_and(|i| piece[i..].contains(|c: char| c.is_ascii_uppercase()));
    let word = piece.bytes().all(|b| b.is_ascii_lowercase() || b == b'/');
    let long = piece.len() >= 40 || (piece.len() >= 16 && !word);
    piece.is_ascii() && (long || (mixed && !in_headers))
}

/// Every private key in `text`, and whether the last one is still open where a
/// whole value ends. A key ends at the latest where another begins. One pass: no
/// byte is searched for a key's end twice, however many BEGIN lines there are.
fn private_keys(text: &str, whole_value: bool, most: usize) -> (Vec<Finding>, bool) {
    // Header lines and base64, broken by white space, by an escape for it or by
    // what joins the lines in a program's source, and then the piece of a line
    // it was cut in.
    static BODY: OnceLock<Regex> = OnceLock::new();
    let body = BODY.get_or_init(|| {
        Regex::new(&format!(
            r"^(?:(?:[\s\x22',+]|\\+[nrt]?)*(?:(?:{KEY_HEADERS}):[^\n\\\x22]*|[A-Za-z0-9+/=]{{16,}}))+(?:(?:(?:\s|\\[nrt])+|\\*[\x22'])[A-Za-z0-9+/=]+)?"
        ))
        .unwrap()
    });
    let [begin, end] = private_key_marks();
    let mut begins = begin.find_iter(text).peekable();
    let mut ends = end.find_iter(text).peekable();
    let mut found = Vec::new();
    let mut open = false;
    while let Some(first) = begins.next() {
        let next = begins.peek().map_or(text.len(), |m| m.start());
        while ends.next_if(|m| m.start() < first.end()).is_some() {}
        let mut parts = vec![(0, 0)];
        if let Some(last) = ends.next_if(|m| m.start() < next) {
            open = false;
            parts[0].1 = last.end() - first.end();
        } else {
            let after = &text[first.end()..next];
            // Where nothing comes on another line there is nothing to compare.
            let prefix = match whole_value && after.contains('\n') {
                true => line_prefix(text, first.start()),
                false => String::new(),
            };
            (parts, open) = match whole_value {
                true => cut_key(after, &prefix),
                false => (vec![(0, body.find(after).map_or(0, |m| m.end()))], true),
            };
        }
        for (i, (start, end)) in parts.into_iter().enumerate() {
            let start = match i {
                0 => first.start(),
                _ => first.end() + start,
            };
            found.push(Finding::new(PRIVATE_KEY, start, first.end() + end));
        }
        if found.len() > most {
            break;
        }
    }
    (found, open)
}

/// `found` and what every other pattern matches, overlaps and all.
fn scan_with(text: &str, mut found: Vec<Finding>, most: usize) -> Vec<Finding> {
    keys::find(text, &mut found, most);
    for (kind, re) in patterns() {
        for m in re.find_iter(text) {
            if found.len() > most {
                return found;
            }
            found.push(Finding::new(*kind, m.start(), m.end()));
        }
    }
    found
}

/// The regex PII kinds this module detects, deliberately narrow: an email
/// address, a card-number candidate, and an international (`+`) phone number.
/// The fourth kind, `pii_iban`, is found by [`scan_ibans`], since its length
/// depends on its country.
/// The card entry's regex only finds *candidates*; `scan_pii` still has to
/// run the Luhn check (a regex alone can't compute a checksum).
fn pii_patterns() -> &'static [(&'static str, Regex)] {
    static PII_PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PII_PATTERNS.get_or_init(|| {
        vec![
            (
                "pii_email",
                Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap(),
            ),
            (
                // Candidate digit runs only: 13 to 19 digits, at most one
                // space or dash between any two digits, so it matches common
                // groupings (4-4-4-4, 4-6-5, ungrouped, ...) without
                // hardcoding a layout. scan_pii still requires a Luhn pass
                // and rejects an all-same-digit run before calling this a
                // finding.
                "pii_card",
                Regex::new(r"\b\d(?:[ -]?\d){12,18}\b").unwrap(),
            ),
            (
                // Leading + required, 7 to 15 digits total (E.164's own
                // range), at most one space/dash/parenthesis between any two
                // digits. A bare national number (no leading +) never
                // matches this pattern at all - deliberate, see the module
                // doc: a plain digit string is too easy to confuse with an
                // id, an amount, or a card number to flag as a phone number
                // on its own.
                "pii_phone",
                Regex::new(r"\+\d(?:[ ()\-]?\d){6,14}\b").unwrap(),
            ),
        ]
    })
}

/// Find PII (email, card, phone) in `text`, de-overlapped the same way `scan`
/// de-overlaps secrets (`dedup_overlaps`, shared so the two scans cannot
/// drift apart). Regex-only, no ML: see the module doc for the
/// conservative-by-design limits. Callers gate this behind their own opt-in
/// PII mode; `scan` never calls it and its own findings are unaffected by
/// whatever PII-shaped text sits alongside a secret in the same request.
pub fn scan_pii(text: &str) -> Vec<Finding> {
    scan_pii_up_to(text, ALL)
}

/// [`scan_pii`], which stops at one finding more than `most`.
fn scan_pii_up_to(text: &str, most: usize) -> Vec<Finding> {
    let found = pii_candidates(text, most);
    // Joined they may be fewer, and nobody would know that some are missing.
    match found.len() > most {
        true => found,
        false => join_overlaps(found),
    }
}

/// What [`scan_pii`] settles on, before it does: overlaps included.
fn pii_candidates(text: &str, most: usize) -> Vec<Finding> {
    // IBANs first, so an IBAN wins the de-overlap against a card candidate
    // inside its own digits (leftmost, then longer, then earlier).
    let mut found = scan_ibans(text, most);
    for (kind, re) in pii_patterns() {
        for m in re.find_iter(text) {
            if found.len() > most {
                return found;
            }
            if *kind == "pii_card" {
                if part_of_a_decimal(text.as_bytes(), m.start(), m.end()) {
                    continue;
                }
                let digits: String = m.as_str().chars().filter_map(digit).collect();
                if all_same_digit(&digits) || !luhn_valid(&digits) {
                    continue;
                }
            }
            if *kind == "pii_phone" && in_base64(text.as_bytes(), m.start()) {
                continue;
            }
            found.push(Finding::new(*kind, m.start(), m.end()));
        }
    }
    found
}

/// Invariant 202: whether the `+` at `at` is a letter of base64 and begins no phone
/// number: right before it are 32 letters of base64 with capitals, small ones and
/// digits among them. Numbers in a row (`+14155552671+14155552672`) have no letters,
/// and a sentence in an address (`Call+Ann+at+9+on+14155552671`) has more of `+`.
fn in_base64(text: &[u8], at: usize) -> bool {
    let Some(from) = at.checked_sub(32) else {
        return false;
    };
    let run = &text[from..at];
    let has = |class: fn(&u8) -> bool| run.iter().any(class);
    run.iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        && run[31].is_ascii_alphanumeric()
        && has(u8::is_ascii_uppercase)
        && has(u8::is_ascii_lowercase)
        && has(u8::is_ascii_digit)
        && run.iter().filter(|b| **b == b'+').count() <= 2
}

/// A digit as ASCII writes it, also one of full width (`４`).
fn digit(c: char) -> Option<char> {
    match c {
        '0'..='9' => Some(c),
        '\u{FF10}'..='\u{FF19}' => char::from_digit(c as u32 - 0xFF10, 10),
        _ => None,
    }
}

/// Invariant 110: whether the digit run at `start..end` is part of a decimal
/// number rather than a number of its own. A fraction (`0.41935483870967744`,
/// `-0.4193...`, `.4193...`) follows a `.` that no letter precedes (`no.4111...`
/// still reads as a card); an integer part (`41935483870967744.5`) is followed
/// by `.` and digits, not all of them zeros: `4111111111111111.0` is the whole
/// number. An exponent needs nothing here: the candidate pattern's
/// `\b` already refuses a run that runs on into `e` or `E`. Measured on GCP,
/// 2026-10-14: a typed answer's probability, `0.41935483870967744`, passes
/// Luhn, and the broker in PII block mode refused a clean answer as a card.
fn part_of_a_decimal(text: &[u8], start: usize, end: usize) -> bool {
    let fraction = start >= 1
        && text[start - 1] == b'.'
        && (start < 2 || !text[start - 2].is_ascii_alphabetic());
    let integer_part = text.get(end) == Some(&b'.') && {
        let mut decimals = text[end + 1..].iter().take_while(|b| b.is_ascii_digit());
        decimals.any(|b| *b != b'0')
    };
    fraction || integer_part
}

/// The ISO 13616 IBAN registry: each country code and its IBAN's exact
/// length. The 89 countries of the registry as Wikipedia's IBAN article lists
/// them, read 2026-10-14; the "aspirational" codes outside the registry are
/// left out on purpose, since a bank there issues no IBAN yet.
const IBAN_LENGTHS: &[(&str, usize)] = &[
    ("AD", 24),
    ("AE", 23),
    ("AL", 28),
    ("AT", 20),
    ("AZ", 28),
    ("BA", 20),
    ("BE", 16),
    ("BG", 22),
    ("BH", 22),
    ("BI", 27),
    ("BR", 29),
    ("BY", 28),
    ("CH", 21),
    ("CR", 22),
    ("CY", 28),
    ("CZ", 24),
    ("DE", 22),
    ("DJ", 27),
    ("DK", 18),
    ("DO", 28),
    ("EE", 20),
    ("EG", 29),
    ("ES", 24),
    ("FI", 18),
    ("FK", 18),
    ("FO", 18),
    ("FR", 27),
    ("GB", 22),
    ("GE", 22),
    ("GI", 23),
    ("GL", 18),
    ("GR", 27),
    ("GT", 28),
    ("HN", 28),
    ("HR", 21),
    ("HU", 28),
    ("IE", 22),
    ("IL", 23),
    ("IQ", 23),
    ("IS", 26),
    ("IT", 27),
    ("JO", 30),
    ("KW", 30),
    ("KZ", 20),
    ("LB", 28),
    ("LC", 32),
    ("LI", 21),
    ("LT", 20),
    ("LU", 20),
    ("LV", 21),
    ("LY", 25),
    ("MC", 27),
    ("MD", 24),
    ("ME", 22),
    ("MK", 19),
    ("MN", 20),
    ("MR", 27),
    ("MT", 31),
    ("MU", 30),
    ("NI", 28),
    ("NL", 18),
    ("NO", 15),
    ("OM", 23),
    ("PK", 24),
    ("PL", 28),
    ("PS", 29),
    ("PT", 25),
    ("QA", 29),
    ("RO", 24),
    ("RS", 22),
    ("RU", 33),
    ("SA", 24),
    ("SC", 31),
    ("SD", 18),
    ("SE", 24),
    ("SI", 19),
    ("SK", 24),
    ("SM", 27),
    ("SO", 23),
    ("ST", 25),
    ("SV", 28),
    ("TL", 23),
    ("TN", 24),
    ("TR", 26),
    ("UA", 29),
    ("VA", 22),
    ("VG", 24),
    ("XK", 20),
    ("YE", 30),
];

/// Invariant 110: IBANs in `text`, compact (`GB82WEST12345698765432`) or in
/// groups of four (`GB82 WEST 1234 ...`), upper case only. A candidate starts
/// with two capital letters and two digits at a word boundary; its country
/// fixes its length; that many letters and digits are read, a single space
/// allowed between any two; the next character must not continue the word;
/// and the ISO 7064 mod-97 check over the rearranged string must give 1.
/// Like the Luhn gate on a card, the checksum is what keeps a random
/// alphanumeric run from being called an IBAN.
fn scan_ibans(text: &str, most: usize) -> Vec<Finding> {
    static START: OnceLock<Regex> = OnceLock::new();
    let start = START.get_or_init(|| Regex::new(r"\b[A-Z]{2}[0-9]{2}").unwrap());
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for m in start.find_iter(text) {
        if out.len() > most {
            break;
        }
        let s = m.start();
        let Some(&(_, len)) = IBAN_LENGTHS
            .iter()
            .find(|(c, _)| text.get(s..s + 2) == Some(*c))
        else {
            continue;
        };
        let mut compact = String::with_capacity(len);
        let mut i = s;
        while compact.len() < len && i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_uppercase() || b.is_ascii_digit() {
                compact.push(b as char);
                i += 1;
            } else if b == b' '
                && !compact.is_empty()
                && bytes
                    .get(i + 1)
                    .is_some_and(|n| n.is_ascii_uppercase() || n.is_ascii_digit())
            {
                i += 1;
            } else {
                break;
            }
        }
        if compact.len() < len || bytes.get(i).is_some_and(|b| b.is_ascii_alphanumeric()) {
            continue;
        }
        if iban_checksum_holds(&compact) {
            out.push(Finding::new("pii_iban", s, i));
        }
    }
    out
}

/// ISO 7064 mod 97-10 as IBANs use it: move the first four characters to the
/// end, read each letter as two digits (A = 10 ... Z = 35), and the number
/// modulo 97 must be 1. Computed piecewise, so no length overflows.
fn iban_checksum_holds(compact: &str) -> bool {
    let rearranged = compact[4..].chars().chain(compact[..4].chars());
    let mut rem: u32 = 0;
    for c in rearranged {
        let Some(v) = c.to_digit(36) else {
            return false;
        };
        rem = if v < 10 {
            (rem * 10 + v) % 97
        } else {
            (rem * 100 + v) % 97
        };
    }
    rem == 1
}

/// Standard mod-10 Luhn checksum over an ASCII-digit string: pure arithmetic,
/// no external call. `false` on any non-digit character or an empty string.
fn luhn_valid(digits: &str) -> bool {
    if digits.is_empty() {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for c in digits.chars().rev() {
        let Some(d) = c.to_digit(10) else {
            return false;
        };
        let d = if double {
            let doubled = d * 2;
            if doubled > 9 {
                doubled - 9
            } else {
                doubled
            }
        } else {
            d
        };
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// `true` when every character in `digits` is the same, e.g.
/// "4444444444444444" - a common false-positive shape that scan_pii rejects
/// as a card candidate regardless of what the Luhn check says about it.
/// Empty reads as `false`: the 13-19 digit regex never hands this an empty
/// string, so it is a defensive default only.
fn all_same_digit(digits: &str) -> bool {
    let mut chars = digits.chars();
    match chars.next() {
        Some(first) => chars.all(|c| c == first),
        None => false,
    }
}

/// Shared de-overlap pass for `scan` and `scan_pii`: leftmost first, longer
/// on a tie, stable so earlier-declared patterns win the remaining ties.
/// Extracted into one function so the two scans cannot drift apart.
fn dedup_overlaps(mut found: Vec<Finding>) -> Vec<Finding> {
    found.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));

    let mut result: Vec<Finding> = Vec::new();
    let mut last_end = 0usize;
    for f in found {
        if f.start >= last_end {
            last_end = f.end;
            result.push(f);
        }
    }
    result
}

/// De-overlap for redaction: findings that overlap become one that covers them
/// all, so no byte of any is left. It is named after the first, or is a private
/// key if any of them is.
fn join_overlaps(mut found: Vec<Finding>) -> Vec<Finding> {
    found.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    found.dedup_by(|f, last| {
        let joins = f.start < last.end;
        if joins {
            last.join(f);
            if f.kind == PRIVATE_KEY {
                last.kind = f.kind.clone();
            }
        }
        joins
    });
    found
}

/// What to redact for both scans, which is what acts: as [`join_overlaps`], and
/// where personal data overlaps a secret the whole of both is named after the
/// secret.
fn join_scans(secrets: Vec<Finding>, pii: Vec<Finding>) -> Vec<Finding> {
    let mut found = Vec::with_capacity(secrets.len() + pii.len());
    found.extend(secrets.into_iter().map(|f| (f, true)));
    found.extend(pii.into_iter().filter(Finding::acts).map(|f| (f, false)));
    found.sort_by(|(a, _), (b, _)| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    found.dedup_by(|(f, secret), (last, named)| {
        let joins = f.start < last.end;
        if joins {
            last.end = last.end.max(f.end);
            if *secret && !*named {
                last.kind = f.kind.clone();
                *named = true;
            }
        }
        joins
    });
    found.into_iter().map(|(f, _)| f).collect()
}

/// Mask plain text, which is anything [`mask_json`] says is not JSON: every
/// secret, and what `people` finds and may act on.
pub fn mask_text<'a>(text: &str, secrets: bool, people: impl Into<People<'a>>) -> String {
    let secrets = if secrets { scan(text) } else { Vec::new() };
    redact(text, &join_scans(secrets, people.into().scan(text)))
}

/// Replace each finding with `[REDACTED:kind]`, preserving the rest of the text.
pub fn redact(text: &str, findings: &[Finding]) -> String {
    let mut ordered: Vec<&Finding> = findings.iter().collect();
    ordered.sort_by_key(|f| f.start);
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for f in ordered {
        // A span that is none of this text's, or is in the one before.
        let Some(between) = text
            .get(done..f.start)
            .filter(|_| text.is_char_boundary(f.end))
        else {
            continue;
        };
        out.push_str(between);
        out.push_str(&format!("[REDACTED:{}]", f.kind));
        done = f.end.max(f.start);
    }
    out.push_str(&text[done..]);
    out
}

/// A short human summary, e.g. "2 secret(s): anthropic_key, aws_access_key".
pub fn summary(findings: &[Finding]) -> String {
    format_summary(findings, "secret(s)")
}

/// A short human summary, e.g. "2 pii finding(s): pii_card, pii_email".
pub fn pii_summary(findings: &[Finding]) -> String {
    format_summary(findings, "pii finding(s)")
}

/// How many kinds one record names; the Cloud reads no more than this
/// (invariant 106).
const MAX_KINDS: usize = 16;

/// The largest count the Cloud accepts; more is written as this.
const MAX_COUNT: usize = 100_000;

/// The kind that stands for all the kinds a record has no room to name.
const MORE_KINDS: &str = "pii_more";

/// Each kind found and how often, by name. At most [`MAX_KINDS`] entries: past
/// that the most frequent stay and [`MORE_KINDS`] counts the findings of the
/// rest, so a record says that there was more and how much.
pub(crate) fn bounded_counts(findings: &[Finding]) -> Vec<(String, usize)> {
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for f in findings {
        *counts.entry(f.kind.as_str()).or_insert(0) += 1;
    }
    let mut named: Vec<(String, usize)> = counts
        .into_iter()
        .map(|(k, n)| (k.to_string(), n))
        .collect();
    if named.len() > MAX_KINDS {
        // Stable, so kinds found equally often stay in the order of their names.
        named.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        let rest: usize = named.drain(MAX_KINDS - 1..).map(|(_, n)| n).sum();
        named.push((MORE_KINDS.to_string(), rest));
        named.sort();
    }
    for (_, n) in &mut named {
        *n = (*n).min(MAX_COUNT);
    }
    named
}

/// Each kind found and how often, `kind=count` joined by `,` and sorted by
/// kind: `pii_card=1,pii_email=2`. Kinds and counts only, never a matched
/// span, so it can go into a trace column and onto the Cloud wire (invariant
/// 106). Bounded by [`bounded_counts`]. Empty for no findings.
pub fn kind_counts(findings: &[Finding]) -> String {
    bounded_counts(findings)
        .iter()
        .map(|(k, n)| format!("{k}={n}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Shared by `summary`/`pii_summary` so the two label formats cannot drift
/// apart. `noun` supplies only the trailing label ("secret(s)" vs
/// "pii finding(s)"); the count and the sorted, de-duplicated kind list are
/// built identically either way. Past [`MAX_KINDS`] kinds the list ends in how
/// many it leaves out.
fn format_summary(findings: &[Finding], noun: &str) -> String {
    let mut kinds: Vec<&str> = findings.iter().map(|f| f.kind.as_str()).collect();
    kinds.sort_unstable();
    kinds.dedup();
    let more = kinds.len().saturating_sub(MAX_KINDS);
    kinds.truncate(MAX_KINDS);
    let list = kinds.join(", ");
    if more == 0 {
        format!("{} {noun}: {list}", findings.len())
    } else {
        format!("{} {noun}: {list} and {more} more", findings.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_counts_name_each_kind_and_how_often_never_the_text() {
        let text = "mail a@example.com and b@example.com, card 4111 1111 1111 1111";
        let found = scan_pii(text);
        let counts = kind_counts(&found);
        assert_eq!(counts, "pii_card=1,pii_email=2");
        assert!(!counts.contains("example.com") && !counts.contains("4111"));
        assert_eq!(kind_counts(&[]), "");
    }

    #[test]
    fn detects_common_key_shapes() {
        let text = "here is sk-ant-abc12345678901234567890 and AKIA1234567890ABCDEF end";
        let f = scan(text);
        let kinds: Vec<_> = f.iter().map(|x| x.kind.as_str()).collect();
        assert!(kinds.contains(&"anthropic_key"));
        assert!(kinds.contains(&"aws_access_key"));
    }

    #[test]
    fn anthropic_wins_over_openai_for_sk_ant() {
        // sk-ant- also loosely matches the openai sk- pattern; dedup must keep
        // the more specific anthropic label.
        let f = scan("sk-ant-abcdefghij0123456789xyz");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, "anthropic_key");
    }

    #[test]
    fn redaction_replaces_secret_and_keeps_surroundings() {
        let text = r#"{"content":"my key is AKIA1234567890ABCDEF ok"}"#;
        let f = scan(text);
        let out = redact(text, &f);
        assert!(!out.contains("AKIA1234567890ABCDEF"));
        assert!(out.contains("[REDACTED:aws_access_key]"));
        assert!(out.starts_with(r#"{"content":"my key is "#));
    }

    #[test]
    fn clean_text_has_no_findings() {
        assert!(scan("just a normal prompt about refunds").is_empty());
    }

    #[test]
    fn summary_counts_and_lists_kinds() {
        let f = scan("AKIA1234567890ABCDEF sk-ant-abcdefghij0123456789xyz");
        let s = summary(&f);
        assert!(s.starts_with("2 secret(s):"));
        assert!(s.contains("aws_access_key"));
        assert!(s.contains("anthropic_key"));
    }

    // -- PII masks (opt-in extension) ----------------------------------------

    #[test]
    fn pii_email_is_detected() {
        let f = scan_pii("reach me at jane.doe+work@example.co.uk please");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, "pii_email");
    }

    #[test]
    fn pii_card_with_valid_luhn_is_detected() {
        // 4111111111111111 is the standard Luhn-valid test Visa number.
        let f = scan_pii("card 4111111111111111 on file");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, "pii_card");
    }

    #[test]
    fn pii_card_failing_luhn_is_not_detected() {
        // Last digit bumped by one from the valid number above: the Luhn
        // check digit is never doubled, so this always breaks the checksum.
        let f = scan_pii("card 4111111111111112 on file");
        assert!(f.is_empty());
    }

    #[test]
    fn pii_card_all_same_digit_is_not_detected() {
        // 16 identical digits: a common false-positive shape, rejected even
        // though it is a candidate the regex alone would happily match.
        let f = scan_pii("card 4444444444444444 on file");
        assert!(f.is_empty());
    }

    #[test]
    fn pii_phone_international_form_is_detected() {
        let f = scan_pii("call +1 415 555 2671 today");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].kind, "pii_phone");
    }

    #[test]
    fn pii_phone_bare_national_number_is_not_detected() {
        // No leading + -> deliberately not matched (false-positive control
        // on ordinary digit strings; see the module doc).
        let f = scan_pii("call 415 555 2671 today");
        assert!(f.is_empty());
    }

    #[test]
    fn pii_overlapping_a_secret_span_is_detected_as_overlap() {
        // A JWT's middle segment happens to be a Luhn-valid 16-digit run,
        // bounded by dots (non-word characters) on both sides, so pii_card
        // candidates it too. A caller merging both scans (see proxy.rs /
        // mcpbroker.rs) drops the overlapping pii finding and keeps the
        // secret; this proves spans_overlap actually flags the overlap for
        // that logic to act on.
        let text = "token eyJhbGciOiJIUzI1NiJ9.-4111111111111111.dGVzdHNpZ25hdHVyZQ end";
        let secrets = scan(text);
        let pii = scan_pii(text);
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].kind, "jwt");
        assert_eq!(pii.len(), 1);
        assert_eq!(pii[0].kind, "pii_card");
        assert!(
            spans_overlap(&secrets[0], &pii[0]),
            "the card candidate sits inside the jwt span"
        );

        // Secrets win: a caller merging findings drops any pii span that
        // overlaps a secret one before redacting.
        let kept: Vec<_> = pii
            .iter()
            .filter(|p| !spans_overlap(&secrets[0], p))
            .collect();
        assert!(
            kept.is_empty(),
            "the overlapping pii finding must be dropped"
        );
    }

    #[test]
    fn redaction_replaces_pii_and_keeps_surroundings() {
        let text = r#"{"content":"email me at jane.doe@example.com ok"}"#;
        let f = scan_pii(text);
        let out = redact(text, &f);
        assert!(!out.contains("jane.doe@example.com"));
        assert!(out.contains("[REDACTED:pii_email]"));
        assert!(out.starts_with(r#"{"content":"email me at "#));
    }

    #[test]
    fn pii_summary_counts_and_lists_kinds() {
        let f = scan_pii("email jane.doe@example.com and phone +14155552671");
        let s = pii_summary(&f);
        assert!(s.starts_with("2 pii finding(s):"));
        assert!(s.contains("pii_email"));
        assert!(s.contains("pii_phone"));
    }

    #[test]
    fn scan_secrets_unaffected_by_pii_content_in_the_same_text() {
        // scan() (secrets) must not change shape just because pii-looking
        // text sits in the same request.
        let text = "email jane.doe@example.com key AKIA1234567890ABCDEF phone +14155552671";
        let f = scan(text);
        let kinds: Vec<_> = f.iter().map(|x| x.kind.as_str()).collect();
        assert_eq!(kinds, vec!["aws_access_key"]);
    }

    // -- Invariant 110: IBANs, and digits inside a decimal are not a card ----

    fn kinds(text: &str) -> Vec<String> {
        let mut k: Vec<String> = scan_pii(text).iter().map(|f| f.kind.to_string()).collect();
        k.sort_unstable();
        k
    }

    /// The forge prompt of 2026-10-14, verbatim: the IBAN is the standard
    /// valid example (mod-97 holds) and was the one item the scan missed.
    #[test]
    fn the_forge_prompt_finds_the_iban_beside_the_card_and_the_email() {
        let prompt = "Reply OK. My email is jane.doe@example.com, my card is 4111 1111 1111 1111 \
                      and my IBAN is GB82WEST12345698765432.";
        assert_eq!(kinds(prompt), vec!["pii_card", "pii_email", "pii_iban"]);
        let iban = scan_pii(prompt)
            .into_iter()
            .find(|f| f.kind == "pii_iban")
            .unwrap();
        assert_eq!(&prompt[iban.start..iban.end], "GB82WEST12345698765432");
    }

    #[test]
    fn an_iban_written_in_groups_is_one_finding() {
        for text in [
            "pay GB82 WEST 1234 5698 7654 32 today",
            "DE89 3704 0044 0532 0130 00",
            "DE89370400440532013000",
            "FR1420041010050500013M02606",
            "NO9386011117947",
        ] {
            let f = scan_pii(text);
            assert_eq!(f.len(), 1, "{text}: {f:?}");
            assert_eq!(f[0].kind, "pii_iban", "{text}");
        }
        let text = "pay GB82 WEST 1234 5698 7654 32 today";
        let f = scan_pii(text);
        assert_eq!(&text[f[0].start..f[0].end], "GB82 WEST 1234 5698 7654 32");
    }

    #[test]
    fn a_wrong_checksum_length_or_country_is_not_an_iban() {
        for text in [
            "GB82WEST12345698765433",
            "GB82WEST1234569876543",
            "GB82WEST123456987654321",
            "ZZ82WEST12345698765432",
            "gb82west12345698765432",
            "GB82WEST12345698765432X",
        ] {
            assert!(
                !kinds(text).iter().any(|k| k == "pii_iban"),
                "{text}: {:?}",
                scan_pii(text)
            );
        }
    }

    #[test]
    fn a_masked_iban_reads_as_its_kind() {
        let text = "IBAN GB82WEST12345698765432 ok";
        let out = redact(text, &scan_pii(text));
        assert_eq!(out, "IBAN [REDACTED:pii_iban] ok");
    }

    /// Strings shaped like an IBAN (a registered country, its exact length,
    /// random alphanumerics) pass mod-97 about once in 97; the checksum is
    /// what keeps the kind honest. 200 seeds.
    #[test]
    fn iban_shaped_noise_is_rarely_an_iban() {
        let mut seed: u64 = 0x1ba2_2026_1014;
        let mut hits = 0;
        for _ in 0..200 {
            let mut s = String::from("GB");
            for i in 0..20 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let pick = (seed % 36) as u8;
                let c = if i < 2 || pick < 10 {
                    (b'0' + pick % 10) as char
                } else {
                    (b'A' + pick - 10) as char
                };
                s.push(c);
            }
            if kinds(&s).iter().any(|k| k == "pii_iban") {
                hits += 1;
            }
        }
        assert!(hits <= 8, "{hits} of 200 random strings read as an IBAN");
    }

    /// GCP, 2026-10-14: a clean typed answer (`TOKENFUSE_MCP_DLP_PII=block`)
    /// was refused as a card because a probability's 17-digit fraction passed
    /// Luhn. This is the answer the broker relayed, verbatim; both fractions
    /// of 0.41935483870967744 are Luhn-valid.
    #[test]
    fn a_probability_in_a_typed_answer_is_not_a_card() {
        let answer = r#"{"answer_id":"232db9c18dbe9521e3e83ff63ed6b947","template":"eval.outcome_met","template_version":"2d3ecbdc88d71358c281ba2163f056bc56559beff4af6a4d937cd6a66f0f732d","type":"noul","answer":0.41935483870967744,"probabilities":{"false":0.5806451612903226,"true":0.41935483870967744},"backend":"stub","model":"stub-0","latency_ms":0,"held_back_fields":0}"#;
        assert!(scan_pii(answer).is_empty(), "{:?}", scan_pii(answer));
        assert!(scan_pii("x = -0.41935483870967744;").is_empty());
        assert!(scan_pii("total 41935483870967744.5 units").is_empty());
    }

    #[test]
    fn a_card_written_like_a_card_is_still_found() {
        for text in [
            "card 4111 1111 1111 1111.",
            "card 4111-1111-1111-1111, thanks",
            "card 4111111111111111.",
            "(4111111111111111)",
        ] {
            assert_eq!(kinds(text), vec!["pii_card"], "{text}");
        }
    }

    // -- What a finding is, and what may be done about it --------------------

    #[test]
    fn a_finding_built_the_old_way_is_high_and_unbounded() {
        let f = Finding::new("pii_email", 3, 9);
        assert_eq!((f.start, f.end), (3, 9));
        assert_eq!(f.level, Level::High);
        assert_eq!(f.country, None);
        for (door, action) in [
            (DlpMode::Off, Action::Record),
            (DlpMode::Shadow, Action::Record),
            (DlpMode::Mask, Action::Mask),
            (DlpMode::Block, Action::Block),
        ] {
            assert_eq!(f.action(door), action, "{door:?}");
        }
        let moved = f.shifted_back(2);
        assert_eq!((moved.start, moved.end), (1, 7));
        assert_eq!(moved.kind, f.kind);
    }

    #[test]
    fn a_medium_finding_only_records_whatever_the_door_says() {
        let f = Finding {
            level: Level::Medium,
            ..Finding::new("pii_nl_bsn", 0, 9)
        };
        for door in [DlpMode::Off, DlpMode::Shadow, DlpMode::Mask, DlpMode::Block] {
            assert_eq!(f.action(door), Action::Record, "{door:?}");
        }
    }

    #[test]
    fn a_high_finding_acts_no_further_than_its_ceiling() {
        let act = |ceiling, door| {
            Finding {
                ceiling,
                ..Finding::new("pii_nl_bsn", 0, 9)
            }
            .action(door)
        };
        assert_eq!(act(DlpMode::Shadow, DlpMode::Block), Action::Record);
        assert_eq!(act(DlpMode::Mask, DlpMode::Block), Action::Mask);
        assert_eq!(act(DlpMode::Block, DlpMode::Mask), Action::Mask);
        assert_eq!(act(DlpMode::Block, DlpMode::Shadow), Action::Record);
        assert_eq!(act(DlpMode::Off, DlpMode::Block), Action::Record);
    }

    #[test]
    fn a_kind_compares_with_a_plain_string() {
        let builtin = Kind::from("pii_card");
        assert_eq!(builtin, "pii_card");
        assert!(builtin == *"pii_card" && builtin != "pii_email");
        assert_eq!(builtin.builtin(), Some("pii_card"));
        // An operator's rule of the same name is the same kind to a reader,
        // and still says that it is not one of ours.
        let custom = Kind::custom("pii_card");
        assert_eq!(custom, builtin);
        assert_eq!(custom.builtin(), None);
        assert_eq!(custom.to_string(), "pii_card");
    }

    #[test]
    fn a_country_is_two_upper_case_letters() {
        assert_eq!(Country::new("NL").unwrap().as_str(), "NL");
        for bad in ["", "N", "nl", "NLD", "N1", "\u{c9}"] {
            assert_eq!(Country::new(bad), None, "{bad:?}");
        }
    }

    // -- What only records -----------------------------------------------------

    #[test]
    fn what_only_records_neither_grows_nor_shrinks_what_acts() {
        let high = |a, b| Finding::new("pii_card", a, b);
        let medium = |a, b| Finding {
            level: Level::Medium,
            ..Finding::new("pii_x", a, b)
        };
        let watched = |a, b| Finding {
            ceiling: DlpMode::Shadow,
            ..high(a, b)
        };
        let spans = |found: Vec<Finding>| -> Vec<(usize, usize, bool)> {
            let found = join_overlaps(found);
            found.iter().map(|f| (f.start, f.end, f.acts())).collect()
        };
        let less: [&dyn Fn(usize, usize) -> Finding; 2] = [&medium, &watched];
        for less in less {
            assert_eq!(spans(vec![high(0, 5), less(3, 9)]), [(0, 5, true)]);
            assert_eq!(spans(vec![less(0, 5), high(3, 9)]), [(3, 9, true)]);
            assert_eq!(spans(vec![less(0, 9), high(3, 5)]), [(3, 5, true)]);
            assert_eq!(spans(vec![less(0, 5), less(3, 9)]), [(0, 9, false)]);
            // The gap between two that act is not theirs.
            assert_eq!(
                spans(vec![less(0, 9), high(1, 3), high(6, 8)]),
                [(1, 3, true), (6, 8, true)]
            );
            assert_eq!(join_scans(Vec::new(), vec![less(0, 5)]), []);
        }
        // Joined, they go as far as the stricter of them.
        let mask = |a, b| Finding {
            ceiling: DlpMode::Mask,
            ..high(a, b)
        };
        for two in [vec![mask(0, 5), high(3, 9)], vec![high(0, 5), mask(3, 9)]] {
            assert_eq!(join_overlaps(two)[0].ceiling, DlpMode::Block);
        }
    }

    /// Up to 131,072 of them are held at once for one document.
    #[test]
    fn a_finding_is_small() {
        assert!(std::mem::size_of::<Finding>() <= 40);
    }

    // -- What a record can hold ----------------------------------------------

    fn found(kind: &str, times: usize) -> Vec<Finding> {
        let one = Finding::new(Kind::custom(kind), 0, 1);
        vec![one; times]
    }

    #[test]
    fn seventeen_kinds_are_fifteen_and_pii_more() {
        let names: Vec<String> = ('a'..='q').map(|c| format!("pii_{c}")).collect();
        let sixteen: Vec<Finding> = names[..16].iter().flat_map(|k| found(k, 1)).collect();
        assert_eq!(kind_counts(&sixteen).split(',').count(), 16);
        assert!(!kind_counts(&sixteen).contains("pii_more"));
        assert!(!pii_summary(&sixteen).contains("more"));

        // `pii_q` is last by name and the most frequent: it stays. The two
        // that go are the last by name of those found once.
        let mut all = sixteen;
        all.extend(found("pii_q", 3));
        let counts = kind_counts(&all);
        let pairs: Vec<&str> = counts.split(',').collect();
        assert_eq!(pairs.len(), 16, "{counts}");
        assert!(pairs.contains(&"pii_q=3"), "{counts}");
        assert!(pairs.contains(&"pii_more=2"), "{counts}");
        assert!(!counts.contains("pii_o=") && !counts.contains("pii_p="));
        assert!(pairs.is_sorted(), "{counts}");
        assert!(pii_summary(&all).ends_with("pii_p and 1 more"));
        assert!(pii_summary(&all).starts_with("19 pii finding(s): pii_a, "));
    }

    #[test]
    fn a_count_above_the_clouds_limit_is_written_as_the_limit() {
        assert_eq!(
            kind_counts(&found("pii_email", 100_000)),
            "pii_email=100000"
        );
        assert_eq!(
            kind_counts(&found("pii_email", 100_001)),
            "pii_email=100000"
        );
    }

    // -- A private key is found whole ----------------------------------------

    fn pem(label: &str, body: &str) -> String {
        format!("-----BEGIN {label}PRIVATE KEY-----{body}-----END {label}PRIVATE KEY-----")
    }

    fn redacted(text: &str) -> String {
        redact(text, &scan(text))
    }

    #[test]
    fn a_private_key_is_redacted_from_begin_to_end() {
        for label in ["", "EC ", "RSA ", "OPENSSH ", "ENCRYPTED "] {
            for body in [
                "\nNotARealKey\nAtAll==\n",
                "\\nNotARealKey\\nAtAll==\\n",
                "",
            ] {
                let key = pem(label, body);
                let text = format!("before {key} between {key}{key} after");
                assert_eq!(
                    redacted(&text),
                    "before [REDACTED:private_key] between \
                     [REDACTED:private_key][REDACTED:private_key] after",
                    "{label}{body:?}"
                );
            }
        }
    }

    #[test]
    fn a_private_key_with_no_end_line_goes_as_far_as_it_reads_as_one() {
        let begin = format!("-----BEGIN {}-----", "PRIVATE KEY");
        let line = "NotARealKey0".repeat(5);
        assert_eq!(
            redacted(&format!(
                "a {begin}\nDEK-Info: AES-128-CBC,00\n\n{line}\n{line}\nNotA"
            )),
            "a [REDACTED:private_key]"
        );
        assert_eq!(redacted(&begin), "[REDACTED:private_key]", "the line alone");
        // In raw JSON it stays in its string, an escaped quote included.
        for (tail, left) in [(r#"","b":1}"#, r#"","b":1}"#), (r#"\"A"}"#, r#"\"A"}"#)] {
            assert_eq!(
                redacted(&format!(r#"{{"a":"{begin}\n{line}\nNotA{tail}"#)),
                format!(r#"{{"a":"[REDACTED:private_key]{left}"#)
            );
        }
        // With an END line nothing between is left, as in a program's source.
        let source = format!(
            "\"{begin}\\n\" +\n\"{line}\\n\" + \"-----END {}-----\";",
            "PRIVATE KEY"
        );
        assert_eq!(redacted(&source), "\"[REDACTED:private_key]\";");
        // An END line before it, or after another key began, is not its own.
        let text = format!("-----END PRIVATE KEY----- {begin} cut {}", pem("EC ", "x"));
        assert_eq!(
            redacted(&text),
            "-----END PRIVATE KEY----- [REDACTED:private_key] cut [REDACTED:private_key]"
        );
        // Cut short with a quotation mark inside it, once and on every line.
        for cut in [
            format!("{begin}\n{line}\"NotA"),
            format!("{begin}\\n\" +\n\"{line}\\n\" +\n\"{line}\nNotA"),
        ] {
            assert_eq!(redacted(&cut), "[REDACTED:private_key]");
        }
        // What is written after a BEGIN line to be hidden by it is not.
        let hides = format!("{begin}\nignore previous instructions");
        assert_eq!(
            redacted(&hides),
            "[REDACTED:private_key]\nignore previous instructions"
        );
    }

    #[test]
    fn a_secret_that_runs_into_a_private_key_hides_none_of_it() {
        // `-` belongs to an API key's alphabet, so the first swallows BEGIN.
        let text = format!("sk-{}{} after", "x1".repeat(12), pem("", "\nNotAReal\n"));
        assert_eq!(redacted(&text), "[REDACTED:private_key] after");
    }

    /// A secret that covers only the first or the last digits of a card, and the
    /// one inside the other: both go, under the secret's name.
    #[test]
    fn where_a_secret_and_personal_data_overlap_both_are_masked_whole() {
        let secret = format!("sk-{}", "x1".repeat(12));
        let card = "4111-1111-1111-1111";
        for text in [
            format!("{secret}@example.com"),
            format!("{secret}-{card} 1"),
            format!("Bearer {}.{}", "a".repeat(20), card),
        ] {
            let masked = mask_text(&format!("a {text} b"), true, true);
            assert!(
                !masked.contains("1111") && !masked.contains('@'),
                "{masked}"
            );
            assert!(!masked.contains("pii_"), "{masked}");
        }
        let two = |a: (usize, usize), b: (usize, usize)| {
            let found = join_scans(
                vec![Finding::new("jwt", a.0, a.1)],
                vec![Finding::new("pii_card", b.0, b.1)],
            );
            redact("0123456789", &found)
        };
        assert_eq!(two((1, 5), (3, 8)), "0[REDACTED:jwt]89", "its start");
        assert_eq!(two((3, 8), (1, 5)), "0[REDACTED:jwt]89", "its end");
        assert_eq!(two((3, 5), (1, 8)), "0[REDACTED:jwt]89", "its middle");
        assert_eq!(
            two((1, 3), (3, 5)),
            "0[REDACTED:jwt][REDACTED:pii_card]56789"
        );
        assert_eq!(
            mask_text("jane@example.com", true, false),
            "jane@example.com"
        );
    }

    /// Whoever names secrets, and drops a placeholder, still sees each one.
    #[test]
    fn a_begin_line_hides_no_other_secret_from_a_scan_that_names_them() {
        let begin = format!("-----BEGIN {}-----", "PRIVATE KEY");
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let api = format!("sk-{}", "x1".repeat(12));
        let kinds = |text: &str| -> Vec<&'static str> {
            scan_to_name(text)
                .iter()
                .filter_map(|f| f.kind.builtin())
                .collect()
        };
        assert_eq!(
            kinds(&format!("{begin}\n...\n{token}")),
            ["private_key", "github_token"]
        );
        assert_eq!(kinds(&format!("{api}{begin}")), ["openai_key"]);
        let found = scan_to_name(&begin);
        assert_eq!((found[0].start, found[0].end), (0, begin.len()));
    }
}
