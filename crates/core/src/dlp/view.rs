//! What the scanner of personal data reads: a text with its odd spaces, dashes
//! and wide digits made plain, and the way back to the bytes it was given.
//!
//! Every byte of the view remembers the bytes it came from. A span found in the
//! view therefore maps to one that starts and ends on a whole character. JSON
//! is read before this, one value at a time, by [`super::scan_json`].

use std::borrow::Cow;

/// A readable form of a text with a map back to its bytes.
#[derive(Debug)]
pub struct View<'a> {
    text: Cow<'a, str>,
    /// `None` when the view is the text itself.
    map: Option<Map>,
}

/// For each byte of the view: where its source starts, and how long it is.
#[derive(Debug, Default)]
struct Map {
    start: Vec<usize>,
    len: Vec<u8>,
}

impl Map {
    /// One byte of the view: a character is at most 4.
    fn push(&mut self, start: usize, len: usize) {
        self.start.push(start);
        self.len.push(len as u8);
    }
}

/// How to read a run of characters of no width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hidden {
    /// As nothing.
    Gone,
    /// As a space between a letter and a digit, as nothing elsewhere.
    EdgeOfANumber,
    /// As a space.
    Space,
}

impl Hidden {
    fn is_a_space(self, before: Option<char>, after: char) -> bool {
        match self {
            Hidden::Gone => false,
            Hidden::Space => true,
            Hidden::EdgeOfANumber => before.is_some_and(|b| {
                (b.is_alphabetic() && after.is_ascii_digit())
                    || (b.is_ascii_digit() && after.is_alphabetic())
            }),
        }
    }
}

impl<'a> View<'a> {
    /// Read `text` in one pass. Borrows when there is nothing to make plain. A
    /// character of no width is not there at all.
    pub fn new(text: &'a str) -> Self {
        Self::read(text, Hidden::Gone).0
    }

    /// Every way to read `text`: one, or three when it has characters of no
    /// width. Such a character may stand inside a number, between it and a
    /// letter, or between two numbers, and nobody who reads the text sees which.
    pub fn all(text: &'a str) -> Vec<Self> {
        let (view, hidden) = Self::read(text, Hidden::Gone);
        let mut out = vec![view];
        if hidden {
            out.push(Self::read(text, Hidden::EdgeOfANumber).0);
            out.push(Self::read(text, Hidden::Space).0);
        }
        out
    }

    /// `text` as it is written.
    pub fn as_written(text: &'a str) -> Self {
        Self {
            text: Cow::Borrowed(text),
            map: None,
        }
    }

    /// Whether anything in it is written otherwise than it reads.
    pub fn differs(&self) -> bool {
        self.map.is_some()
    }

    /// The view, and whether the text has a character of no width.
    fn read(text: &'a str, hidden: Hidden) -> (Self, bool) {
        if text.is_ascii() || text.chars().all(|c| plain_form(c) == Some(c)) {
            return (Self::as_written(text), false);
        }
        let mut out = String::with_capacity(text.len());
        let mut map = Map::default();
        let mut any = false;
        // Where a run of them began, and the character before it.
        let mut run: Option<(usize, usize)> = None;
        let mut before = None;
        for (at, c) in text.char_indices() {
            let len = c.len_utf8();
            let Some(c) = plain_form(c) else {
                any = true;
                run = run.or(Some((at, len)));
                continue;
            };
            if let Some((start, len)) = run.take() {
                if hidden.is_a_space(before, c) {
                    out.push(' ');
                    map.push(start, len);
                }
            }
            out.push(c);
            for _ in 0..c.len_utf8() {
                map.push(at, len);
            }
            before = Some(c);
        }
        let view = Self {
            text: Cow::Owned(out),
            map: Some(map),
        };
        (view, any)
    }

    /// The readable text.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The bytes behind `start..end` of the view, which is not empty and lies
    /// inside it.
    pub fn raw_span(&self, start: usize, end: usize) -> (usize, usize) {
        match &self.map {
            None => (start, end),
            Some(map) => {
                let last = end - 1;
                (
                    map.start[start],
                    map.start[last] + usize::from(map.len[last]),
                )
            }
        }
    }
}

/// `c` as the scanner reads it: every width of space is a space, every dash is
/// `-`, a sign of full width (`４`, `＠`) is the ASCII one, and a character of no
/// width is not there at all.
fn plain_form(c: char) -> Option<char> {
    match c {
        // A selector of a variant and a joiner of letters show nothing either.
        '\u{034F}' | '\u{FE00}'..='\u{FE0F}' | '\u{206A}'..='\u{206F}' => None,
        '\u{180B}'..='\u{180D}' | '\u{E0100}'..='\u{E01EF}' => None,
        c if !c.is_ascii() && crate::injection::is_invisible(c) => None,
        '\u{00A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' => Some(' '),
        '\u{1680}' | '\u{3000}' => Some(' '),
        '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE63}' => Some('-'),
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0),
        other => Some(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> String {
        View::new(text).as_str().to_string()
    }

    /// The text behind the first `needle` in the view.
    fn behind<'a>(raw: &'a str, needle: &str) -> &'a str {
        let view = View::new(raw);
        let at = view
            .as_str()
            .find(needle)
            .unwrap_or_else(|| panic!("{needle:?} is not in {:?}", view.as_str()));
        let (start, end) = view.raw_span(at, at + needle.len());
        &raw[start..end]
    }

    #[test]
    fn a_mark_that_shows_nothing_is_not_there() {
        for mark in [
            '\u{00AD}', '\u{034F}', '\u{180E}', '\u{200B}', '\u{200D}', '\u{200E}', '\u{200F}',
            '\u{202A}', '\u{202E}', '\u{2060}', '\u{2061}', '\u{2064}', '\u{2066}', '\u{2069}',
            '\u{FE00}', '\u{FE0F}', '\u{FEFF}',
        ] {
            assert_eq!(read(&format!("4{mark}1{mark}{mark}1")), "411", "{mark:?}");
        }
    }

    #[test]
    fn spaces_and_dashes_of_every_width_read_as_plain_ones() {
        for space in [
            '\u{00A0}', '\u{1680}', '\u{2000}', '\u{200A}', '\u{202F}', '\u{205F}', '\u{3000}',
        ] {
            assert_eq!(read(&format!("1{space}2")), "1 2", "{space:?}");
        }
        for dash in [
            '\u{2010}', '\u{2013}', '\u{2015}', '\u{2212}', '\u{FE63}', '\u{FF0D}',
        ] {
            assert_eq!(read(&format!("1{dash}2")), "1-2", "{dash:?}");
        }
        assert_eq!(read("\u{FF11}\u{FF19}\u{FF0D}\u{FF21}\u{FF20}"), "19-A@");
        assert_eq!(behind("n \u{FF11}\u{FF12}.", "12"), "\u{FF11}\u{FF12}");
    }

    #[test]
    fn a_zero_width_char_inside_a_number_does_not_hide_it() {
        for hidden in ['\u{200B}', '\u{200D}', '\u{2060}', '\u{FEFF}', '\u{00AD}'] {
            let raw = format!("n 1745{hidden}59434 .");
            assert_eq!(read(&raw), "n 174559434 .", "{hidden:?}");
            // Masking takes the hidden character out with the number.
            assert_eq!(behind(&raw, "174559434"), format!("1745{hidden}59434"));
        }
    }

    #[test]
    fn a_text_that_reads_as_it_is_written_is_not_copied() {
        for raw in [r"C:\new\u0041", "\u{e9} C:\\new\\u0041", "\u{434}\u{456}"] {
            let view = View::new(raw);
            assert_eq!(view.as_str(), raw);
            assert!(!view.differs() && matches!(view.text, Cow::Borrowed(_)));
        }
        assert!(View::new("1\u{2013}2").differs());
    }

    /// 200 random texts built from whole characters; every span of every view
    /// must map to bytes that start and end between two of them.
    #[test]
    fn a_span_never_starts_or_ends_inside_a_character() {
        const UNITS: [&str; 10] = [
            "a",
            "7",
            " ",
            "\\",
            "\u{e9}",
            "\u{434}",
            "\u{1F600}",
            "\u{200B}",
            "\u{2013}",
            "\u{FF14}",
        ];
        for seed in 0..200u64 {
            // xorshift64*: any non-zero state, no dependency.
            let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut raw = String::new();
            for _ in 0..24 {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                let pick = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize;
                raw.push_str(UNITS[pick % UNITS.len()]);
            }
            for view in View::all(&raw) {
                let ends: Vec<usize> = view
                    .as_str()
                    .char_indices()
                    .map(|(i, _)| i)
                    .chain([view.as_str().len()])
                    .collect();
                for (i, &start) in ends.iter().enumerate() {
                    for &end in &ends[i + 1..] {
                        let (from, to) = view.raw_span(start, end);
                        assert!(raw.get(from..to).is_some_and(|s| !s.is_empty()), "{raw:?}");
                    }
                }
            }
        }
    }
}
