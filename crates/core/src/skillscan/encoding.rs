//! What a file that is not UTF-8 text is.
//!
//! An agent opens almost anything as text, so a file is taken for one unless its first
//! bytes and every name of it say that it is a picture, a font or an archive.

/// Whether a file is of a format nobody reads as text. `head` is its first bytes.
/// Both have to agree: a name alone or a signature alone is written by anybody.
pub fn is_known_binary(head: &[u8], names: &[&str]) -> bool {
    let has = |at: usize, mark: &[u8]| head.get(at..).is_some_and(|h| h.starts_with(mark));
    let family: &[&str] = if has(0, b"\x89PNG") {
        &["png"]
    } else if has(0, b"\xff\xd8\xff") {
        &["jpg", "jpeg"]
    } else if has(0, b"GIF8") {
        &["gif"]
    } else if has(0, b"RIFF") {
        &["webp", "wav"]
    } else if has(0, b"\0\0\x01\0") {
        &["ico"]
    } else if has(0, b"%PDF-") {
        &["pdf"]
    } else if has(0, b"PK\x03\x04") {
        &[
            "zip", "docx", "xlsx", "pptx", "jar", "whl", "epub", "odt", "ods", "odp",
        ]
    } else if has(0, b"\x1f\x8b") {
        &["gz", "tgz"]
    } else if has(0, b"OTTO") || has(0, b"\0\x01\0\0") || has(0, b"true") || has(0, b"ttcf") {
        &["otf", "ttf", "ttc"]
    } else if has(0, b"wOFF") || has(0, b"wOF2") {
        &["woff", "woff2"]
    } else if has(0, b"\0asm") {
        &["wasm"]
    } else if has(4, b"ftyp") {
        &["mp4", "m4a", "mov"]
    } else if has(0, b"OggS") {
        &["ogg"]
    } else if has(0, b"SQLite format 3\0") {
        &["sqlite", "sqlite3", "db"]
    } else {
        return false;
    };
    !names.is_empty()
        && names
            .iter()
            .all(|name| family.contains(&super::extension(name).as_str()))
}

/// The text of a file in UTF-16 or UTF-32, by its mark or by where its zero bytes are.
/// What does not decode is U+FFFD, so one bad unit hides nothing.
pub fn wide_text(bytes: &[u8]) -> Option<String> {
    let marked = by_mark(bytes);
    let (width, big) = marked.or_else(|| by_zeros(bytes))?;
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
    // Numbers have zeros in the same places, and what they decode to is no text.
    let controls = text
        .chars()
        .filter(|c| c.is_control() && !c.is_whitespace());
    let is_text = marked.is_some() || controls.count() * 20 < text.chars().count();
    is_text.then_some(text)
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

fn by_zeros(bytes: &[u8]) -> Option<(usize, bool)> {
    let head = &bytes[..bytes.len().min(4096)];
    let quarter = head.len() / 4;
    if quarter == 0 {
        return None;
    }
    let mut zeros = [0usize; 4];
    for (i, _) in head.iter().enumerate().filter(|(_, b)| **b == 0) {
        zeros[i % 4] += 1;
    }
    // Some characters of a Latin text are of another script.
    let most = |i: usize| zeros[i] * 10 >= quarter * 7;
    let few = |i: usize| zeros[i] * 10 <= quarter * 3;
    match () {
        () if few(0) && most(2) && most(3) => Some((4, false)),
        () if most(0) && most(1) && few(3) => Some((4, true)),
        () if few(0) && most(1) && few(2) && most(3) => Some((2, false)),
        () if most(0) && few(1) && most(2) && few(3) => Some((2, true)),
        () => None,
    }
}
