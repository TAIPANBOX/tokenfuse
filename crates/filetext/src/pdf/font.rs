//! What a font says of its letters: which they are, and how wide.
//!
//! A code whose letter is not said is no error until it is shown, and then the file is not
//! read. Some readers go by the table of letters of a font and some by the names it gives
//! them. Where the two differ each is kept.
use super::file::File;
use super::filter;
use super::letters::{self, Table};
use super::object::{Dict, Object};
use crate::{take, Limits, Why};
use std::collections::HashMap;

pub(super) struct Font {
    /// Whether a code takes two bytes.
    pub wide: bool,
    /// Whether it is written from top to bottom.
    pub down: bool,
    table: Table,
    names: Vec<Option<String>>,
    widths: Widths,
}

enum Widths {
    Each(HashMap<u32, f64>, f64),
    /// By the first and the last code, in their order.
    Ranges(Vec<(u32, u32, f64)>, f64),
    Known(&'static [u16; 95]),
}

pub(super) struct Letter<'f> {
    pub by_table: &'f str,
    pub by_name: &'f str,
    /// In parts of the size of the font.
    pub width: f64,
}

/// What a font may take from its file.
pub(super) struct Left<'l> {
    pub limits: &'l Limits,
    pub parts: &'l mut usize,
    pub entries: &'l mut usize,
}

/// The fonts that every reader has, by how their names begin, and how wide their letters
/// are. A file need not say it of them.
fn known(name: &[u8]) -> Option<&'static [u16; 95]> {
    let name = String::from_utf8_lossy(name).to_ascii_lowercase();
    let bold = name.contains("bold");
    let begins = |of: &[&str]| of.iter().any(|of| name.starts_with(of));
    if begins(&["helvetica", "arial"]) {
        return Some(if bold { &HELVETICA_BOLD } else { &HELVETICA });
    }
    if begins(&["times-", "timesnewroman", "times new roman"]) {
        return Some(if bold { &TIMES_BOLD } else { &TIMES });
    }
    begins(&["courier"]).then_some(&COURIER)
}

impl Font {
    pub fn read(file: &File<'_>, says: &Dict, left: &mut Left<'_>) -> Result<Font, Why> {
        let kind = says
            .get("Subtype")
            .and_then(Object::name)
            .unwrap_or_default();
        let wide = match kind {
            b"Type0" => true,
            b"Type1" | b"MMType1" | b"TrueType" | b"Type3" => false,
            _ => return Err(Why::Font),
        };
        // A list may be that of many fonts, and is kept for each.
        take(left.entries, 256)?;
        let takes = if wide { 2 } else { 1 };
        let table = says.get("ToUnicode").and_then(|to| file.number(to));
        let table = match table.and_then(|number| file.objects.get(&number)) {
            Some(stream) if stream.stream.is_some() => {
                let bytes = filter::unpacked(file, stream, left.limits, left.parts)?;
                letters::table(&bytes, takes, left.entries)?
            }
            _ => Table::new(),
        };
        if wide {
            let encoding = says
                .get("Encoding")
                .map(|e| file.at(e))
                .and_then(Object::name);
            let down = match encoding {
                Some(b"Identity-H") => false,
                Some(b"Identity-V") => true,
                _ => return Err(Why::Font),
            };
            return Ok(Font {
                wide,
                down,
                table,
                names: Vec::new(),
                widths: wide_widths(file, says, left)?,
            });
        }
        let names = names(file, says, kind, left)?;
        Ok(Font {
            wide,
            down: false,
            table,
            names,
            widths: widths(file, says, kind),
        })
    }

    /// The letters of a code, or `None` when the font does not say them.
    pub fn letter(&self, code: u32) -> Option<Letter<'_>> {
        let at = usize::try_from(code).ok()?;
        let by_name = self.names.get(at).and_then(Option::as_deref);
        let by_table = match self.table.get(&code) {
            // It says that it is none that can be written.
            Some(None) => return None,
            Some(Some(letters)) => Some(letters.as_str()),
            None => None,
        };
        Some(Letter {
            by_table: by_table.or(by_name)?,
            by_name: by_name.or(by_table)?,
            width: self.width(code, at),
        })
    }

    fn width(&self, code: u32, at: usize) -> f64 {
        match &self.widths {
            Widths::Each(each, other) => each.get(&code).copied().unwrap_or(*other),
            Widths::Ranges(ranges, other) => {
                let after = ranges.partition_point(|(first, _, _)| *first <= code);
                let range = after.checked_sub(1).and_then(|at| ranges.get(at));
                let range = range.filter(|(_, last, _)| code <= *last);
                range.map_or(*other, |(_, _, width)| *width)
            }
            Widths::Known(widths) => {
                let width = at.checked_sub(32).and_then(|at| widths.get(at));
                f64::from(width.copied().unwrap_or(500)) / 1000.0
            }
        }
    }
}

/// The names of the letters of a font of one byte a code.
fn names(
    file: &File<'_>,
    says: &Dict,
    kind: &[u8],
    left: &mut Left<'_>,
) -> Result<Vec<Option<String>>, Why> {
    let encoding = says.get("Encoding").map(|encoding| file.at(encoding));
    if let Some(Object::Name(encoding)) = encoding {
        return Ok(letters::encoded(encoding).unwrap_or_default());
    }
    let encoding = encoding.and_then(Object::dict);
    let base = encoding.and_then(|encoding| encoding.get("BaseEncoding"));
    let base = base.map(|base| file.at(base)).and_then(Object::name);
    let mut names = match base {
        Some(base) => letters::encoded(base),
        None if kind == b"Type3" => None,
        None => of_its_own(file, says, left)?,
    }
    .unwrap_or_default();
    names.resize(256, None);
    let changes = encoding.and_then(|encoding| encoding.get("Differences"));
    let changes = changes.map(|c| file.at(c)).and_then(Object::array);
    let changes = changes.unwrap_or_default();
    take(left.entries, changes.len())?;
    let mut code = 0_usize;
    for change in changes {
        match file.at(change) {
            Object::Name(name) => {
                *names.get_mut(code).ok_or(Why::Font)? = letters::of_name(name);
                code = code.saturating_add(1);
            }
            number => code = number.size().ok_or(Why::Font)?,
        }
    }
    Ok(names)
}

/// The names that a font has when its file says nothing else of them.
fn of_its_own(
    file: &File<'_>,
    says: &Dict,
    left: &mut Left<'_>,
) -> Result<Option<Vec<Option<String>>>, Why> {
    let about = file.dict(says, "FontDescriptor");
    let program = about.and_then(|about| about.get("FontFile"));
    let program = program.and_then(|program| file.objects.get(&file.number(program)?));
    if let Some(program) = program {
        return match filter::unpacked(file, program, left.limits, left.parts) {
            Ok(program) => Ok(letters::of_program(&program)),
            Err(Why::TooLarge) => Err(Why::TooLarge),
            Err(_) => Ok(None),
        };
    }
    let is_inside = |about: &Dict| about.get("FontFile2").or(about.get("FontFile3")).is_some();
    let name = says
        .get("BaseFont")
        .map(|name| file.at(name))
        .and_then(Object::name);
    let is_known = name.is_some_and(|name| known(name).is_some());
    Ok((is_known && !about.is_some_and(is_inside))
        .then(|| letters::encoded(b"StandardEncoding"))
        .flatten())
}

fn widths(file: &File<'_>, says: &Dict, kind: &[u8]) -> Widths {
    let number = |of: &Dict, key: &str| of.get(key).and_then(|n| file.at(n).number());
    // A font of drawings has a measure of its own.
    let measure = says.get("FontMatrix").map(|matrix| file.at(matrix));
    let measure = measure
        .and_then(Object::array)
        .and_then(|matrix| matrix.first());
    let measure = measure.and_then(|first| file.at(first).number());
    let measure = measure.filter(|_| kind == b"Type3").unwrap_or(0.001);
    let first = says
        .get("FirstChar")
        .and_then(|first| file.at(first).size());
    let each = says
        .get("Widths")
        .map(|each| file.at(each))
        .and_then(Object::array);
    let name = says
        .get("BaseFont")
        .map(|name| file.at(name))
        .and_then(Object::name);
    let Some(each) = each else {
        return match name.and_then(known) {
            Some(known) => Widths::Known(known),
            None => Widths::Each(HashMap::new(), 0.5),
        };
    };
    let first = first
        .and_then(|first| u32::try_from(first).ok())
        .unwrap_or(0);
    let each = (first..).zip(each.iter().take(256));
    let each = each.filter_map(|(code, width)| Some((code, file.at(width).number()? * measure)));
    let missing = file.dict(says, "FontDescriptor");
    let missing = missing.and_then(|about| number(about, "MissingWidth"));
    Widths::Each(each.collect(), missing.unwrap_or(0.0) * measure)
}

/// The widths of a font of two bytes a code: of each of a few, or one for many.
fn wide_widths(file: &File<'_>, says: &Dict, left: &mut Left<'_>) -> Result<Widths, Why> {
    let inner = says.get("DescendantFonts").map(|inner| file.at(inner));
    let inner = inner.and_then(Object::array).and_then(|all| all.first());
    let inner = inner.and_then(|inner| file.at(inner).dict());
    let usual = inner.and_then(|inner| file.at(inner.get("DW")?).number());
    let usual = usual.unwrap_or(1000.0) / 1000.0;
    let all = inner.and_then(|inner| file.at(inner.get("W")?).array());
    let all = all.unwrap_or_default();
    take(left.entries, all.len())?;
    let mut all = all.iter().map(|one| file.at(one));
    let mut ranges = Vec::new();
    let code = |object: &Object| object.size().and_then(|code| u32::try_from(code).ok());
    while let (Some(first), Some(next)) = (all.next().and_then(code), all.next()) {
        if let Some(each) = next.array() {
            take(left.entries, each.len())?;
            for (code, width) in (first..).zip(each) {
                let width = file.at(width).number().unwrap_or(0.0);
                ranges.push((code, code, width / 1000.0));
            }
        } else if let (Some(last), Some(width)) = (code(next), all.next().and_then(Object::number))
        {
            ranges.push((first, last, width / 1000.0));
        }
    }
    ranges.sort_by_key(|(first, _, _)| *first);
    Ok(Widths::Ranges(ranges, usual))
}

const COURIER: [u16; 95] = [600; 95];

const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

const HELVETICA_BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667,
    611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556,
    278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

const TIMES: [u16; 95] = [
    250, 333, 408, 500, 500, 833, 778, 180, 333, 333, 500, 564, 250, 333, 250, 278, 500, 500, 500,
    500, 500, 500, 500, 500, 500, 500, 278, 278, 564, 564, 564, 444, 921, 722, 667, 667, 722, 611,
    556, 722, 722, 333, 389, 722, 611, 889, 722, 722, 556, 722, 667, 556, 611, 722, 722, 944, 722,
    722, 611, 333, 278, 333, 469, 500, 333, 444, 500, 444, 500, 444, 333, 500, 500, 278, 278, 500,
    278, 778, 500, 500, 500, 500, 333, 389, 278, 500, 500, 722, 500, 500, 444, 480, 200, 480, 541,
];

const TIMES_BOLD: [u16; 95] = [
    250, 333, 555, 500, 500, 1000, 833, 278, 333, 333, 500, 570, 250, 333, 250, 278, 500, 500, 500,
    500, 500, 500, 500, 500, 500, 500, 333, 333, 570, 570, 570, 500, 930, 722, 667, 722, 722, 667,
    611, 778, 778, 389, 500, 778, 667, 944, 722, 778, 611, 778, 722, 556, 667, 722, 722, 1000, 722,
    722, 667, 333, 278, 333, 581, 500, 333, 500, 556, 444, 556, 444, 333, 500, 556, 278, 333, 556,
    278, 833, 556, 500, 556, 556, 444, 389, 333, 556, 500, 722, 500, 500, 444, 394, 220, 394, 520,
];
