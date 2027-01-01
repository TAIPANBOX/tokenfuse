//! Invariant 202: a key with a short prefix, `sk-`, is a key where it stands apart
//! from what is before it, or where its own structure says so.
//!
//! An agent sends back long random base64url with every turn: the encrypted notes of
//! a reasoning model, their signatures, redacted thinking. Three letters stand in such
//! a text by chance once in 262,144, so `sk-` and twenty letters more were "a key" in
//! every fourth part of a megabyte, and the call was refused. Those fields are not
//! skipped, as a real key can be put in one. What is asked for instead is either
//!
//! - an edge: what comes before is no letter or digit, or is the end of an escape that
//!   nobody decoded (`\n`, `%3D`, a colour of a terminal), or a name and a `_`; or
//! - a structure that random text does not have: what OpenAI writes into each of its
//!   keys, a vendor's longer prefix, the checksum of a GitHub token.
//!
//! A search goes on one letter after a match it did not take, so a key that comes
//! later in the same run is found. It takes time in proportion to the text: a match is
//! looked for with a bound on its length, and what is read ahead of it is remembered in
//! [`Ahead`].

use std::sync::OnceLock;

use regex::{bytes, Regex};

use super::Finding;

struct Shape {
    kind: &'static str,
    /// The shortest it can be. What is [`Shape::more`] after that is of it too.
    shortest: Regex,
    more: fn(u8) -> bool,
    /// Whether it is one even with a letter or a digit right before it.
    glued: fn(&str, usize, &mut Ahead) -> bool,
}

fn shapes() -> &'static [Shape] {
    static SHAPES: OnceLock<Vec<Shape>> = OnceLock::new();
    SHAPES.get_or_init(|| {
        let shape = |kind, shortest: &str, more, glued| Shape {
            kind,
            shortest: Regex::new(shortest).unwrap(),
            more,
            glued,
        };
        // Order matters: of two that start together and end together the first is kept.
        vec![
            shape(
                "anthropic_key",
                r"sk-ant-[A-Za-z0-9_\-]{20}",
                of_base64url,
                |text, at, _| names_its_vendor(&text[at..]),
            ),
            shape(
                "openai_key",
                r"sk-[A-Za-z0-9_\-]{20}",
                of_base64url,
                |text, at, ahead| names_its_vendor(&text[at..]) || ahead.has_mark(text, at),
            ),
            // In base32, which is capital letters and digits, `AKIA` is as common as
            // `sk-` is in base64url. After any other letter it is not.
            shape(
                "aws_access_key",
                r"AKIA[0-9A-Z]{16}",
                |_| false,
                |text, at, _| {
                    let before = text.as_bytes()[..at].last();
                    before.is_none_or(|b| !(b.is_ascii_uppercase() || b.is_ascii_digit()))
                },
            ),
            shape(
                "google_api_key",
                r"AIza[0-9A-Za-z_\-]{35}",
                |_| false,
                |text, at, _| text[at..].starts_with("AIzaSy"),
            ),
            shape(
                "github_token",
                r"gh[pousr]_[A-Za-z0-9]{36}",
                |b| b.is_ascii_alphanumeric(),
                |text, at, _| has_github_checksum(&text.as_bytes()[at + 4..at + 40]),
            ),
            shape(
                "slack_token",
                r"xox[baprs]-[A-Za-z0-9\-]{10}",
                |b| b.is_ascii_alphanumeric() || b == b'-',
                |text, at, _| names_its_vendor(&text[at..]),
            ),
        ]
    })
}

/// Add every key in `text` to `found`, until there is one more than `most`.
pub(super) fn find(text: &str, found: &mut Vec<Finding>, most: usize) {
    let bytes = text.as_bytes();
    for shape in shapes() {
        let mut ahead = Ahead::default();
        let mut from = 0;
        while let Some(m) = shape.shortest.find_at(text, from) {
            let at = m.start();
            if !stands_apart(bytes, at) && !(shape.glued)(text, at, &mut ahead) {
                from = at + 1;
                continue;
            }
            if found.len() > most {
                return;
            }
            let end = run_end(bytes, m.end(), shape.more);
            found.push(Finding::new(shape.kind, at, end));
            from = end;
        }
    }
}

fn of_base64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Where the bytes that are `of` a run end, from `at` on.
fn run_end(bytes: &[u8], at: usize, of: fn(u8) -> bool) -> usize {
    let more = bytes[at..].iter().take_while(|b| of(**b));
    at + more.count()
}

/// Whether what begins at `at` is no part of a run of letters and digits. `-` and `_`
/// are letters of base64url, so after one of them it is what the run looks like that
/// tells: a line, as in `--sk-...`, and a name, as in `my_service_sk-...`, are no
/// random text.
fn stands_apart(bytes: &[u8], at: usize) -> bool {
    let before = &bytes[..at];
    match before.last() {
        Some(b'-' | b'_') => !ends_in_random_text(before, *b"-_"),
        Some(b) if b.is_ascii_alphanumeric() => ends_in_an_escape(before),
        _ => true,
    }
}

/// Whether the last 32 letters are like those of random base64, of which `marks` are
/// the two that are neither letters nor digits: with capitals, small ones and digits
/// among them, and no more than five marks, which 99 of 100 such texts that end in a mark
/// have. Words have more marks between them, or no capitals, or no digits.
pub(super) fn ends_in_random_text(before: &[u8], marks: [u8; 2]) -> bool {
    let Some(from) = before.len().checked_sub(32) else {
        return false;
    };
    let run = &before[from..];
    let has = |class: fn(&u8) -> bool| run.iter().any(class);
    let others = run.iter().filter(|b| !b.is_ascii_alphanumeric());
    others.clone().all(|b| marks.contains(b))
        && others.count() <= 5
        && has(u8::is_ascii_uppercase)
        && has(u8::is_ascii_lowercase)
        && has(u8::is_ascii_digit)
}

/// Whether the last letter or digit is of an escape, in a text that is read as it
/// stands: of a string (`\n`, `\x3d`, `\u003d`, `\012`), of an address (`%3D`, and
/// `%253D` where it was done twice), of a mail (`=3D`), or of a terminal (`[32m`).
fn ends_in_an_escape(before: &[u8]) -> bool {
    static ESCAPE: OnceLock<bytes::Regex> = OnceLock::new();
    let escape = ESCAPE.get_or_init(|| {
        bytes::Regex::new(
            r"(?-u)(?:\\(?:[abefnrtv0]|[0-7]{3}|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4})|%[0-9A-Fa-f]{2,6}|=[0-9A-F]{2}|\[[0-9;?]{1,20}[A-Za-z])$",
        )
        .unwrap()
    });
    escape.is_match(&before[before.len().saturating_sub(24)..])
}

/// Whether a key begins with more than its short prefix: `sk-ant-api03-`, `sk-or-v1-`
/// and hex, `xoxb-` and the number of a workspace.
fn names_its_vendor(key: &str) -> bool {
    static NAMES: OnceLock<Regex> = OnceLock::new();
    NAMES
        .get_or_init(|| {
            Regex::new(
                r"^(?:sk-ant-[a-z]{2,16}[0-9]{2}-|sk-or-v1-[0-9a-f]{20}|xox[baprs]-[0-9]{8,}-)",
            )
            .unwrap()
        })
        .is_match(key)
}

/// What OpenAI writes into each of its keys: `OpenAI` in base64.
const MARK: &str = "T3BlbkFJ";
/// The farthest it stands from `sk-` is 85, in `sk-svcacct-`.
const MARK_WITHIN: usize = 200;
/// The fewest letters after it.
const AFTER_MARK: usize = 20;

/// What a search has read ahead of where it is.
#[derive(Default)]
struct Ahead {
    /// Where the run of base64url that was looked at last ends.
    run: usize,
    /// Where the next mark is, or the end of everything.
    mark: Option<usize>,
}

impl Ahead {
    /// Whether the key that begins at `at` has OpenAI's mark in it. To be asked from
    /// left to right.
    fn has_mark(&mut self, text: &str, at: usize) -> bool {
        if self.run <= at {
            self.run = run_end(text.as_bytes(), at, of_base64url);
        }
        let mark = match self.mark {
            Some(mark) if mark >= at => mark,
            _ => text[at..].find(MARK).map_or(usize::MAX, |i| at + i),
        };
        self.mark = Some(mark);
        mark <= at + MARK_WITHIN && mark + MARK.len() + AFTER_MARK <= self.run
    }
}

/// Whether the last six of a GitHub token's 36 letters are the checksum of the others:
/// their CRC32 in base62, `0-9A-Za-z`, with zeros in front.
fn has_github_checksum(body: &[u8]) -> bool {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let (random, sum) = body.split_at(body.len() - 6);
    let mut left = crc32(random) as usize;
    sum.iter().rev().all(|b| {
        let digit = DIGITS[left % DIGITS.len()];
        left /= DIGITS.len();
        *b == digit
    })
}

/// CRC-32 as zip and Ethernet have it.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for b in bytes {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 == 1 { 0xEDB8_8320 } else { 0 };
        }
    }
    !crc
}

#[cfg(test)]
#[path = "keys/tests.rs"]
mod tests;
