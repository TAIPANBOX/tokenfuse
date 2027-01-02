//! Which letters a code or a name stands for.
//!
//! The names are those of the list of Adobe and of the fonts of TeX, with the same letters
//! that other readers give them. A name that is in neither stands for no letter.
use super::object::{hex, is_space, Object, Token, Words};
use crate::Why;
use std::collections::HashMap;
use std::sync::OnceLock;

static NAMES: OnceLock<HashMap<&'static str, String>> = OnceLock::new();

fn names() -> &'static HashMap<&'static str, String> {
    NAMES.get_or_init(|| {
        let pairs = include_str!("glyphs.txt").split([',', '\n']);
        let pairs = pairs.filter_map(|pair| pair.trim().split_once(' '));
        let letters = |codes: &str| codes.split('+').filter_map(letter_of).collect();
        pairs.map(|(name, codes)| (name, letters(codes))).collect()
    })
}

fn letter_of(digits: &str) -> Option<char> {
    let plain = digits.bytes().all(|byte| hex(byte).is_some());
    char::from_u32(u32::from_str_radix(digits, 16).ok().filter(|_| plain)?)
}

/// The letters of a name, by the rules that Adobe gives for it: what follows a point says
/// how a letter looks, and a low line stands between two letters.
pub(super) fn of_name(name: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(name).ok()?;
    let (name, _) = name.split_once('.').unwrap_or((name, ""));
    let mut all = String::new();
    for part in name.split('_') {
        if let Some(letters) = names().get(part) {
            all += letters;
            continue;
        }
        let codes = part.strip_prefix("uni").filter(|codes| codes.len() == 4);
        let codes = codes.or_else(|| {
            let codes = part.strip_prefix('u')?;
            (4..=6).contains(&codes.len()).then_some(codes)
        });
        all.push(letter_of(codes?)?);
    }
    shown(&all)
}

/// Letters that stand for what is shown, or `None` when they name none.
fn shown(letters: &str) -> Option<String> {
    let one = |letter: char| match letter {
        '\t' | '\n' | '\r' => Some(' '),
        // Where the letters of a symbol font are kept, each behind the code it has there.
        '\u{f020}'..='\u{f07e}' => char::from_u32(u32::from(letter) & 0x7f),
        '\u{f0a0}'..='\u{f0ff}' => Some(char::REPLACEMENT_CHARACTER),
        '\u{e000}'..='\u{f8ff}' | '\u{f0000}'.. | '\u{fffd}'..='\u{ffff}' => None,
        letter if letter.is_control() => None,
        letter => Some(letter),
    };
    letters
        .chars()
        .map(one)
        .collect::<Option<String>>()
        .filter(|all| !all.is_empty())
}

/// The letters of a code in an encoding that every reader knows.
pub(super) fn encoded(encoding: &[u8]) -> Option<Vec<Option<String>>> {
    let higher: [&str; 2] = match encoding {
        b"WinAnsiEncoding" => [
            "€•‚ƒ„…†‡ˆ‰Š‹Œ•Ž••‘’“”•–—˜™š›œ•žŸ",
            " ¡¢£¤¥¦§¨©ª«¬-®¯°±²³´µ¶·¸¹º»¼½¾¿ÀÁÂÃÄÅÆÇÈÉÊËÌÍÎÏÐÑÒÓÔÕÖ×ØÙÚÛÜÝÞßàáâãäåæçèéêëìíîïðñòóôõö÷øùúûüýþÿ",
        ],
        b"MacRomanEncoding" => [
            "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü",
            "†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»… ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\u{f8ff}ÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ",
        ],
        // A zero where a code has no letter.
        b"StandardEncoding" => [
            "00000000000000000000000000000000",
            "0¡¢£⁄¥ƒ§¤'“«‹›ﬁﬂ0–†‡·0¶•‚„”»…‰0¿0`´ˆ˜¯˘˙¨0˚¸0˝˛ˇ—0000000000000000Æ0ª0000ŁØŒº00000æ000ı00łøœß0000",
        ],
        _ => return None,
    };
    let standard = encoding == b"StandardEncoding";
    let lower = (0_u8..128).map(|code| match char::from(code) {
        // Their older forms were drawn with these codes.
        '\'' if standard => Some('\u{2019}'),
        '`' if standard => Some('\u{2018}'),
        // No letter has these codes, and a writer that leaves the end of a line in its text
        // has it shown as nothing.
        '\t' | '\n' | '\r' => Some(' '),
        letter => (' '..='~').contains(&letter).then_some(letter),
    });
    let higher = higher.iter().flat_map(|half| half.chars());
    let higher = higher.map(|letter| (!standard || letter != '0').then_some(letter));
    let letters = lower.chain(higher);
    Some(letters.map(|letter| letter.map(String::from)).collect())
}

/// What a table of letters says: for each code the letters, or that it names none.
pub(super) type Table = HashMap<u32, Option<String>>;

/// The letters that a table writes as UTF-16.
fn units(written: &[u8]) -> Option<Vec<u16>> {
    let (pairs, odd) = written.as_chunks::<2>();
    odd.is_empty()
        .then(|| pairs.iter().map(|two| u16::from_be_bytes(*two)).collect())
}

fn of_units(units: &[u16]) -> Option<String> {
    shown(&String::from_utf16(units).ok()?)
}

/// Read a table of letters for codes of `takes` bytes. `entries` is how many more may be
/// kept: a range is short to write and long to keep.
pub(super) fn table(bytes: &[u8], takes: usize, entries: &mut usize) -> Result<Table, Why> {
    let mut words = Words::new(bytes, false, bytes.len(), Why::Font);
    let mut table = Table::new();
    let code = |text: &[u8]| {
        let more = |so_far: u32, byte: &u8| so_far.wrapping_shl(8) | u32::from(*byte);
        (text.len() == takes)
            .then(|| text.iter().fold(0, more))
            .ok_or(Why::Font)
    };
    let mut keep = |code: u32, letters: Option<String>| {
        *entries = entries.checked_sub(1).ok_or(Why::TooLarge)?;
        let before = table.entry(code).or_insert_with(|| letters.clone());
        // Two answers for one code are one for each of two readers.
        if *before != letters {
            *before = None;
        }
        Ok(())
    };
    loop {
        match words.token()? {
            Token::End => break,
            Token::Word(b"begincodespacerange") => {
                // Readers go by the font and not by this.
                while text(&mut words, b"endcodespacerange")?.is_some() {}
            }
            Token::Word(b"beginbfchar") => {
                while let Some(from) = text(&mut words, b"endbfchar")? {
                    let Object::Text(to) = one(&mut words)? else {
                        return Err(Why::Font);
                    };
                    keep(code(&from)?, units(&to).and_then(|to| of_units(&to)))?;
                }
            }
            Token::Word(b"beginbfrange") => {
                while let Some(from) = text(&mut words, b"endbfrange")? {
                    let Object::Text(last) = one(&mut words)? else {
                        return Err(Why::Font);
                    };
                    let (from, last) = (code(&from)?, code(&last)?);
                    if from > last {
                        return Err(Why::Font);
                    }
                    match one(&mut words)? {
                        Object::Text(to) => {
                            let to = units(&to);
                            for (more, code) in (from..=last).enumerate() {
                                keep(code, to.as_deref().and_then(|to| further(to, more)))?;
                            }
                        }
                        Object::Array(each) => {
                            for (code, to) in (from..=last).zip(each) {
                                let Object::Text(to) = to else {
                                    return Err(Why::Font);
                                };
                                keep(code, units(&to).and_then(|to| of_units(&to)))?;
                            }
                        }
                        _ => return Err(Why::Font),
                    }
                }
            }
            Token::Word(
                b"findresource" | b"begin" | b"dict" | b"begincmap" | b"def" | b"dup" | b"pop"
                | b"end" | b"endcmap" | b"currentdict" | b"defineresource" | b"readonly"
                | b"CMapName",
            ) => {}
            Token::Word(_) => return Err(Why::Font),
            begins => drop(words.object(begins)?),
        }
    }
    Ok(table)
}

/// The letters that are `more` further than these, which is said of the last of them.
fn further(to: &[u16], more: usize) -> Option<String> {
    let (last, before) = to.split_last()?;
    let last = last.checked_add(u16::try_from(more).ok()?)?;
    of_units(&[before, &[last]].concat())
}

fn one(words: &mut Words<'_>) -> Result<Object, Why> {
    let begins = words.token()?;
    words.object(begins)
}

/// The next text, or `None` at the word that ends them.
fn text(words: &mut Words<'_>, ends: &[u8]) -> Result<Option<Vec<u8>>, Why> {
    match words.token()? {
        Token::Word(word) if word == ends => Ok(None),
        Token::Value(Object::Text(text)) => Ok(Some(text)),
        _ => Err(Why::Font),
    }
}

/// The letters of the codes of a Type 1 font, which its program names before the part of it
/// that is encrypted. They are written in the one way that the makers of such fonts use, and
/// what is written in another names none.
pub(super) fn of_program(program: &[u8]) -> Option<Vec<Option<String>>> {
    const MARK: &[u8] = b"/Encoding";
    let ends = program.windows(5).position(|few| few == b"eexec")?;
    let clear = program.get(..ends)?;
    let mut marks = clear.windows(MARK.len()).enumerate();
    let (at, _) = marks.find(|(_, few)| *few == MARK)?;
    if marks.any(|(_, few)| few == MARK) {
        return None;
    }
    let mut words = Words::new(clear, false, usize::MAX, Why::Font);
    words.at = at.checked_add(MARK.len())?;
    if !words.rest().first().is_some_and(|byte| is_space(*byte)) {
        return None;
    }
    if words.word(b"StandardEncoding").is_ok() {
        return encoded(b"StandardEncoding");
    }
    words.at = at.checked_add(MARK.len())?;
    if words.size().ok()? != 256 {
        return None;
    }
    words.word(b"array").ok()?;
    for step in [0, 1, 255] {
        (words.size().ok()? == step).then_some(())?;
    }
    for word in [
        &b"{"[..],
        b"1",
        b"index",
        b"exch",
        b"/.notdef",
        b"put",
        b"}",
        b"for",
    ] {
        words.white();
        words.must(word).ok()?;
    }
    let mut letters = vec![None; 256];
    loop {
        match words.token().ok()? {
            Token::Word(b"dup") => {
                let code = words.size().ok()?;
                let Token::Value(Object::Name(name)) = words.token().ok()? else {
                    return None;
                };
                *letters.get_mut(code)? = of_name(&name);
                words.word(b"put").ok()?;
            }
            Token::Word(b"readonly" | b"def") => return Some(letters),
            _ => return None,
        }
    }
}
