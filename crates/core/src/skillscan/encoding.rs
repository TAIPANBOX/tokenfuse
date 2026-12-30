//! What a file that is not UTF-8 text is.
//!
//! An agent opens almost anything as text, so a file is taken for one unless its first
//! bytes and every name of it say that it is a picture, a font or an archive.

/// The formats nobody reads as text: where the signature stands, the signature, and the
/// extensions that go with it. Whatever is not here has no certain encoding.
const SIGNATURES: [(usize, &[u8], &[&str]); 19] = [
    (0, b"\x89PNG", &["png"]),
    (0, b"\xff\xd8\xff", &["jpg", "jpeg"]),
    (0, b"GIF8", &["gif"]),
    (0, b"RIFF", &["webp", "wav"]),
    (0, b"\0\0\x01\0", &["ico"]),
    (0, b"%PDF-", &["pdf"]),
    (0, b"PK\x03\x04", ZIPPED),
    (0, b"\x1f\x8b", &["gz", "tgz"]),
    (0, b"OTTO", FONTS),
    (0, b"\0\x01\0\0", FONTS),
    (0, b"true", FONTS),
    (0, b"ttcf", FONTS),
    (0, b"wOFF", &["woff"]),
    (0, b"wOF2", &["woff2"]),
    (0, b"\0asm", &["wasm"]),
    (4, b"ftyp", &["mp4", "m4a", "mov"]),
    (0, b"OggS", &["ogg"]),
    (0, b"ID3", &["mp3"]),
    (0, b"SQLite format 3\0", &["sqlite", "sqlite3", "db"]),
];
const FONTS: &[&str] = &["otf", "ttf", "ttc"];
const ZIPPED: &[&str] = &[
    "zip", "docx", "xlsx", "pptx", "jar", "whl", "epub", "odt", "ods", "odp",
];

/// Whether a file is of one of [`SIGNATURES`]. `head` is its first bytes. The signature
/// and every name have to agree, with a zero byte, which each such format has near its
/// start. They are written by anybody, so what can be read in the file is read all the
/// same.
pub fn is_known_binary(head: &[u8], names: &[&str]) -> bool {
    let family = |(at, mark, family): &(usize, &[u8], &'static [&'static str])| {
        head.get(*at..)
            .is_some_and(|h| h.starts_with(mark))
            .then_some(*family)
    };
    let Some(family) = SIGNATURES.iter().find_map(family) else {
        return false;
    };
    !names.is_empty()
        && head.contains(&0)
        && names
            .iter()
            .all(|name| family.contains(&super::extension(name).as_str()))
}

/// The most characters in a row that a picture or a font holds: a licence, a few fields.
const LONGEST_NOTE: usize = 1024;
/// More readable characters in a row than this are not chance. It is the one measure of
/// what is text here. A share of the file is none: filling thins it out.
const SHORTEST_NOTE: usize = 16;

fn is_readable(c: char) -> bool {
    c.is_whitespace() || !c.is_control() && c != char::REPLACEMENT_CHARACTER
}

/// Two arbitrary bytes are nearly always a character of some script, and the tables of a
/// font are small numbers, so in UTF-16 only ASCII counts, and what draws nothing. The
/// last block of it holds the small negative numbers, too.
fn is_ascii_text(c: char) -> bool {
    matches!(c, ' '..='~')
        || c.is_whitespace()
        || super::hidden::is_invisible(c) && !('\u{ffa0}'..='\u{ffff}').contains(&c)
}

/// The readable pieces of a file that is not text, and where each starts.
pub fn notes(text: &str) -> impl Iterator<Item = (usize, &str)> {
    pieces(text, is_readable).filter(|(_, piece)| is_note(piece))
}

fn is_note(piece: &str) -> bool {
    piece.chars().nth(SHORTEST_NOTE).is_some()
}

fn pieces(text: &str, reads: fn(char) -> bool) -> impl Iterator<Item = (usize, &str)> {
    let mut at = 0;
    text.split_inclusive(move |c| !reads(c)).map(move |piece| {
        at += piece.len();
        (at - piece.len(), piece)
    })
}

/// Whether a text has more to read in it than what a picture or a font says of itself.
pub fn has_long_note(text: &str) -> bool {
    notes(text).any(|(_, note)| note.chars().nth(LONGEST_NOTE).is_some())
}

/// The texts of a file in UTF-16 or UTF-32. Where a mark settles it ([`is_settled`]) it
/// is the whole file. Otherwise it is that and what reads as ASCII in a row, with U+FFFD
/// for the rest, in every encoding and from every byte where there is any: which of them
/// a reader takes is not known, and the most text can be filling.
pub fn wide_texts(bytes: &[u8]) -> Vec<String> {
    let under_mark = by_mark(bytes).map(|(width, big)| decoded(bytes, width, big));
    let mut texts: Vec<String> = under_mark.into_iter().collect();
    if is_settled(bytes) {
        return texts;
    }
    for (width, big) in [(2, false), (2, true), (4, false), (4, true)] {
        for start in 0..width {
            let text = decoded(bytes.get(start..).unwrap_or_default(), width, big);
            let mut any = false;
            let mut kept = String::new();
            for (_, piece) in pieces(&text, is_ascii_text) {
                if is_note(piece) {
                    any = true;
                    kept.push_str(piece);
                } else {
                    let count = piece.chars().count();
                    kept.extend(std::iter::repeat_n(char::REPLACEMENT_CHARACTER, count));
                }
            }
            if any {
                texts.push(kept);
            }
        }
    }
    texts
}

/// What does not decode is U+FFFD, so one bad unit hides nothing.
fn decoded(bytes: &[u8], width: usize, big: bool) -> String {
    let mut text = String::with_capacity(bytes.len() / width);
    if width == 4 {
        text.extend(bytes.chunks(4).map(|unit| {
            let unit = <[u8; 4]>::try_from(unit).unwrap_or([0xff; 4]);
            let code = if big {
                u32::from_be_bytes(unit)
            } else {
                u32::from_le_bytes(unit)
            };
            char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
        }));
    } else {
        // Half a unit at the end is a lone surrogate, which is no character.
        let units = bytes.chunks(2).map(|unit| {
            let unit = <[u8; 2]>::try_from(unit).unwrap_or([0xd8; 2]);
            if big {
                u16::from_be_bytes(unit)
            } else {
                u16::from_le_bytes(unit)
            }
        });
        text.extend(char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)));
    }
    text
}

/// Whether the mark at the start of a file settles its encoding: all of it decodes
/// under the mark, with no zero character. The mark of little-endian UTF-32 settles
/// nothing, because it is that of UTF-16 before a zero character.
pub fn is_settled(bytes: &[u8]) -> bool {
    let noise = ['\0', char::REPLACEMENT_CHARACTER];
    !bytes.starts_with(b"\xff\xfe\0\0")
        && by_mark(bytes).is_some_and(|(width, big)| !decoded(bytes, width, big).contains(noise))
}

/// The bytes of a unit, and whether the high one is first.
fn by_mark(bytes: &[u8]) -> Option<(usize, bool)> {
    match bytes {
        [0xff, 0xfe, 0, 0, ..] => Some((4, false)),
        [0, 0, 0xfe, 0xff, ..] => Some((4, true)),
        [0xff, 0xfe, ..] => Some((2, false)),
        [0xfe, 0xff, ..] => Some((2, true)),
        _ => None,
    }
}
