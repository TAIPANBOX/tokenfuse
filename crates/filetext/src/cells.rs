//! The cells of a workbook as a person or a program sees them in their table.
//!
//! A cell names its text by a place in a table of texts, and its look by a place in a table
//! of looks. So neither is beside the other in any part, and a number whose zeros or whose
//! first digits come from its look is in none of them.
use crate::spelled::digits_of;
use crate::words::{put, SHEET};
use crate::{Limits, Why};
use roxmltree::{Document, Node};
use std::collections::HashMap;

/// The longest look that Excel takes.
const LONGEST: usize = 255;

/// What a look does to the digits or the text it is given.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Piece {
    /// Shown as it is.
    Letter(char),
    /// A digit, or what is shown where there is none.
    Digit(Option<char>),
    /// The text of the cell.
    Text,
}

type Look = Vec<Piece>;

/// What the cells of a workbook lead to.
#[derive(Default)]
pub(crate) struct Book {
    texts: Vec<String>,
    /// For each style of a cell, its looks: one for what is above zero, one for the rest.
    looks: Vec<Vec<Look>>,
}

fn is_of_sheet(node: &Node<'_, '_>, name: &str) -> bool {
    let tag = node.tag_name();
    tag.name() == name && tag.namespace().is_some_and(|n| SHEET.contains(&n))
}

/// The text of a cell or of an entry of the table, without what says how it is read aloud.
fn text_of(node: Node<'_, '_>) -> String {
    let texts = node.descendants().filter(|n| is_of_sheet(n, "t"));
    let aloud = |n: &Node<'_, '_>| n.ancestors().any(|n| is_of_sheet(&n, "rPh"));
    let texts = texts.filter(|n| !aloud(n)).flat_map(|n| n.children());
    let texts = texts.filter(Node::is_text);
    texts.filter_map(|n| n.text()).collect()
}

impl Book {
    pub fn take_texts(&mut self, part: &Document<'_>) {
        let entries = part.root_element().children();
        let entries = entries.filter(|n| is_of_sheet(n, "si"));
        self.texts.extend(entries.map(text_of));
    }

    pub fn take_looks(&mut self, part: &Document<'_>) {
        let all = || part.descendants();
        let mut codes: HashMap<&str, Vec<Look>> = HashMap::new();
        for format in all().filter(|n| is_of_sheet(n, "numFmt")) {
            let id = format.attribute("numFmtId").unwrap_or_default();
            let code = format.attribute("formatCode").unwrap_or_default();
            codes.entry(id).or_default().extend(looks(code));
        }
        let styles = all().filter(|n| is_of_sheet(n, "cellXfs"));
        let styles = styles.flat_map(|n| n.children());
        let styles = styles.filter(|n| is_of_sheet(n, "xf"));
        self.looks.extend(styles.map(|n| {
            let code = n.attribute("numFmtId").and_then(|id| codes.get(id));
            code.cloned().unwrap_or_default()
        }));
    }

    /// The rows of a sheet, each on a line, with a tab after each cell.
    pub fn shown(&self, part: &Document<'_>, limits: &Limits) -> Result<String, Why> {
        let mut all = String::new();
        for node in part.descendants() {
            if is_of_sheet(&node, "row") {
                put(&mut all, "\n", limits)?;
            } else if is_of_sheet(&node, "c") {
                self.cell(node, &mut all, limits)?;
            }
        }
        Ok(all)
    }

    fn cell(&self, cell: Node<'_, '_>, to: &mut String, limits: &Limits) -> Result<(), Why> {
        let value = cell.children().find(|n| is_of_sheet(n, "v"));
        let value: String = value
            .into_iter()
            .flat_map(|n| n.children())
            .filter(Node::is_text)
            .filter_map(|n| n.text())
            .collect();
        let kind = cell.attribute("t").unwrap_or("n");
        let index = |text: &str| text.trim().parse::<usize>().ok();
        let inline = cell.children().find(|n| is_of_sheet(n, "is")).map(text_of);
        let text = match kind {
            "s" => index(&value).and_then(|i| self.texts.get(i).map(String::as_str)),
            "inlineStr" => inline.as_deref(),
            _ => Some(value.as_str()),
        };
        // What leads nowhere is shown as it stands.
        let text = text.unwrap_or(&value);
        let style = cell.attribute("s").unwrap_or("0");
        let looks = index(style).and_then(|i| self.looks.get(i));
        let digits = (kind == "n").then(|| digits_of(text)).flatten();
        let mut is_shown = false;
        for look in looks.into_iter().flatten() {
            let shown = match &digits {
                Some(digits) => number(look, digits),
                None if kind == "n" => None,
                None => look.contains(&Piece::Text).then(|| words(look, text)),
            };
            if let Some(shown) = shown {
                put(to, &shown, limits)?;
                put(to, "\t", limits)?;
                is_shown = true;
            }
        }
        if !is_shown {
            put(to, text, limits)?;
            put(to, "\t", limits)?;
        }
        Ok(())
    }
}

/// The looks of a format, which has one for each kind of number. One that shows a date, a
/// part of a number or a number in groups shows no digit that is not stored, and is none.
fn looks(code: &str) -> Vec<Look> {
    if code.len() > LONGEST {
        return Vec::new();
    }
    let mut all = Vec::new();
    let mut look = Some(Look::new());
    let mut letters = code.chars();
    while let Some(letter) = letters.next() {
        let piece = match letter {
            ';' => {
                all.extend(look.replace(Look::new()));
                continue;
            }
            '"' => {
                let quoted = letters.by_ref().take_while(|c| *c != '"');
                let quoted: Look = quoted.map(Piece::Letter).collect();
                look.as_mut().into_iter().for_each(|l| l.extend(&quoted));
                continue;
            }
            // A colour, a condition or a place.
            '[' => {
                letters.by_ref().find(|c| *c == ']');
                continue;
            }
            // As wide as the next letter, or filled with it.
            '_' | '*' => {
                letters.next();
                continue;
            }
            '\\' => letters.next().map(Piece::Letter),
            '0' => Some(Piece::Digit(Some('0'))),
            '#' => Some(Piece::Digit(None)),
            '?' => Some(Piece::Digit(Some(' '))),
            '@' => Some(Piece::Text),
            ' ' | '-' | '+' | '(' | ')' | ':' | '$' | '\'' | '!' | '&' | '~' | '{' | '}' | '='
            | '<' | '>' | '^' => Some(Piece::Letter(letter)),
            _ => None,
        };
        match (piece, look.as_mut()) {
            (Some(piece), Some(look)) => look.push(piece),
            _ => look = None,
        }
    }
    all.extend(look);
    // One that says nothing more than what is stored is not worth a line of its own.
    let says = |look: &Look| {
        let digits = look.iter().filter(|p| matches!(p, Piece::Digit(_)));
        look.iter().any(|p| matches!(p, Piece::Letter(_)))
            || digits.filter(|p| **p == Piece::Digit(Some('0'))).count() > 1
    };
    all.retain(says);
    all
}

/// A whole number as a look shows it: its digits from the last place on, and those that
/// find no place in front of the first one.
fn number(look: &Look, digits: &str) -> Option<String> {
    let places = look.iter().filter(|p| matches!(p, Piece::Digit(_))).count();
    if places == 0 {
        return None;
    }
    let mut digits = digits.chars();
    let mut left = digits.clone().count();
    let mut places = places;
    let mut all = String::new();
    for piece in look {
        match piece {
            Piece::Letter(letter) => all.push(*letter),
            Piece::Text => {}
            Piece::Digit(none) => {
                if left < places {
                    all.extend(*none);
                }
                while left >= places && left > 0 {
                    all.extend(digits.next());
                    left = left.saturating_sub(1);
                }
                places = places.saturating_sub(1);
            }
        }
    }
    Some(all)
}

/// A text as a look shows it.
fn words(look: &Look, text: &str) -> String {
    let mut all = String::new();
    for piece in look {
        match piece {
            Piece::Letter(letter) => all.push(*letter),
            Piece::Text => all.push_str(text),
            Piece::Digit(_) => {}
        }
    }
    all
}
