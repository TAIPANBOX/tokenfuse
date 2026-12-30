//! Two names of one directory that another machine would take for one.
//!
//! macOS and Windows find `Readme.md` when asked for `README.md`, and macOS finds
//! a name however its accents are encoded. A folder that holds both names reads
//! one way here and another way there, so it has no digest at all. Nothing here
//! changes a digest: a name is hashed exactly as the file system spells it.
//!
//! The comparison is a canonical caseless match. `std` has the case mappings and
//! no normalisation, so the decomposition table stands beside this file as data,
//! read once and only for a name that is not ASCII. A decomposition never changes
//! once Unicode has assigned it.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::OnceLock;

/// The first two names that are the same after case, normalisation and invisible
/// characters are taken away.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub fn same_name<'a>(names: impl Iterator<Item = &'a str>) -> Option<(&'a str, &'a str)> {
    let mut seen: HashMap<Cow<'a, str>, &'a str> = HashMap::new();
    for name in names {
        if let Some(first) = seen.insert(key(name), name) {
            return Some((first, name));
        }
    }
    None
}

/// What is left of a name once the differences another machine may not see are
/// gone.
pub fn key(name: &str) -> Cow<'_, str> {
    if name.is_ascii() {
        return if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
    }
    let visible = name.chars().filter(|c| !invisible(*c));
    Cow::Owned(
        decompose(fold(decompose(visible).into_iter()))
            .into_iter()
            .collect(),
    )
}

/// Zero-width characters, joiners, and the controls of writing direction: two
/// names that differ only in one of these look the same to whoever reviews them.
fn invisible(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// Lower, upper and lower again, one character at a time: the three together
/// bring `ß`, `ẞ` and `SS`, or `ς` and `Σ`, to one spelling, which either alone
/// does not.
fn fold(chars: impl Iterator<Item = char>) -> impl Iterator<Item = char> {
    chars
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
}

pub(super) struct Table {
    pub(super) decomposition: HashMap<char, Vec<char>>,
    /// First, last and class, in order.
    pub(super) classes: Vec<(char, char, u8)>,
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(|| read_table(include_str!("nfd.txt")))
}

/// A line that does not parse is left out, and the test that counts what was read
/// is what goes red.
pub(super) fn read_table(text: &str) -> Table {
    let point = |hex: &str| u32::from_str_radix(hex, 16).ok().and_then(char::from_u32);
    let mut table = Table {
        decomposition: HashMap::new(),
        classes: Vec::new(),
    };
    let items = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .flat_map(|l| l.split("; "));
    for item in items {
        if let Some((from, to)) = item.split_once('=') {
            let to: Option<Vec<char>> = to.split(' ').map(point).collect();
            if let (Some(from), Some(to)) = (point(from), to) {
                table.decomposition.insert(from, to);
            }
        } else if let Some((range, class)) = item.split_once(':') {
            let ends = range
                .split_once('-')
                .and_then(|(a, b)| Some((point(a)?, point(b)?)));
            if let (Some((first, last)), Ok(class)) = (ends, class.parse()) {
                table.classes.push((first, last, class));
            }
        }
    }
    table
}

impl Table {
    fn class(&self, c: char) -> u8 {
        let after = self.classes.partition_point(|(first, _, _)| *first <= c);
        match after.checked_sub(1).map(|i| self.classes[i]) {
            Some((_, last, class)) if c <= last => class,
            _ => 0,
        }
    }
}

/// Canonical decomposition (NFD).
fn decompose(chars: impl Iterator<Item = char>) -> Vec<char> {
    let table = table();
    let mut out: Vec<char> = Vec::new();
    for c in chars {
        match (hangul(c), table.decomposition.get(&c)) {
            (Some(jamo), _) => out.extend(jamo.into_iter().flatten()),
            (None, Some(parts)) => out.extend(parts),
            (None, None) => out.push(c),
        }
    }
    // Marks on one letter are put in the order of their classes.
    for marks in out.chunk_by_mut(|_, next| table.class(*next) != 0) {
        marks.sort_by_key(|c| table.class(*c));
    }
    out
}

/// A Hangul syllable is its parts by arithmetic, so none is in the table.
fn hangul(c: char) -> Option<[Option<char>; 3]> {
    let s = (c as u32).checked_sub(0xAC00).filter(|s| *s < 11_172)?;
    let tail = s % 28;
    Some([
        char::from_u32(0x1100 + s / 588),
        char::from_u32(0x1161 + s % 588 / 28),
        (tail != 0).then(|| char::from_u32(0x11A7 + tail)).flatten(),
    ])
}
