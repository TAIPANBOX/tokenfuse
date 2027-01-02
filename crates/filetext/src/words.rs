//! The words of a part, joined as its readers join them.
//!
//! A number is often cut: an editor writes a new run wherever a letter was corrected. Two
//! numbers often stand side by side: the cells of a table. So letters are joined within a
//! paragraph and parted between two, for every vocabulary that says what a paragraph is.
use crate::{take, Left, Limits, Why};
use roxmltree::{Document, Node};
use std::collections::{HashMap, HashSet};

const WORD: [&str; 2] = [
    "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "http://purl.oclc.org/ooxml/wordprocessingml/main",
];
const DRAWING: [&str; 2] = [
    "http://schemas.openxmlformats.org/drawingml/2006/main",
    "http://purl.oclc.org/ooxml/drawingml/main",
];
/// What an element says twice, for a reader that knows the newer way and for one that does
/// not.
const TWICE: [&str; 1] = ["http://schemas.openxmlformats.org/markup-compatibility/2006"];
const MATH: [&str; 2] = [
    "http://schemas.openxmlformats.org/officeDocument/2006/math",
    "http://purl.oclc.org/ooxml/officeDocument/math",
];

const OUTLINES: &str = "urn:schemas-microsoft-com:vml";
/// The outlines that Office writes for every picture and every box of the older kind.
const USUAL_OUTLINES: [&str; 2] = ["m@4@5l@4@11@9@11@9@5xe", "m,l,21600r21600,l21600,xe"];
/// What says something of a file, each element a fact of its own.
const PROPERTIES: [&str; 5] = [
    "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
    "http://purl.oclc.org/ooxml/officeDocument/extendedProperties",
    "http://schemas.openxmlformats.org/officeDocument/2006/custom-properties",
    "http://purl.oclc.org/ooxml/officeDocument/customProperties",
    "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
];

/// Which side of the tracked changes is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Both,
    /// As it is once they are accepted.
    After,
    /// As it was before.
    Before,
}

/// What a reader takes of a paragraph. Many a simple one leaves out what it does not know,
/// and the letters around it are one word then.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Takes {
    All,
    /// The texts wherever they stand, and no symbol, formula or hyphen of its own kind.
    Texts,
    /// The texts of the runs and links that stand in the paragraph itself.
    Runs,
}

/// One way to read a part. Its readers differ in each of these, and a number may be one in
/// a single way only.
#[derive(Clone, Copy)]
struct Reading {
    side: Side,
    /// With hidden runs and the codes of fields, which stand between the words that are shown.
    hidden: bool,
    /// Of what is said twice, which is read. `None` is both.
    newer: Option<bool>,
    takes: Takes,
}

impl Reading {
    /// Every way that differs for a part with these elements in it.
    fn all(has: impl Fn(&[Is]) -> bool, of_word: bool) -> Vec<Reading> {
        let changes = has(&[Is::Deleted, Is::DeletedWords, Is::Inserted]);
        let sides: &[Side] = if changes {
            &[Side::Both, Side::After, Side::Before]
        } else {
            &[Side::Both]
        };
        let hidden: &[bool] = if has(&[Is::Code, Is::Hidden, Is::HiddenMark]) {
            &[true, false]
        } else {
            &[true]
        };
        let newer: &[Option<bool>] = if has(&[Is::Newer, Is::Older]) {
            &[None, Some(true), Some(false)]
        } else {
            &[None]
        };
        let mut all = Vec::new();
        for side in sides {
            for hidden in hidden {
                all.extend(newer.iter().map(|newer| Reading {
                    side: *side,
                    hidden: *hidden,
                    newer: *newer,
                    takes: Takes::All,
                }));
            }
        }
        if of_word {
            all.extend([Takes::Texts, Takes::Runs].map(|takes| Reading {
                side: Side::Both,
                hidden: true,
                newer: None,
                takes,
            }));
        }
        all
    }

    /// Whether a reader passes over this element and all that is in it. `inside` is whether
    /// it stands in a paragraph.
    fn leaves_out(self, node: Node<'_, '_>, kind: Is, inside: bool) -> bool {
        let name = node.tag_name().name();
        let of_runs = [
            "r",
            "hyperlink",
            "t",
            "tab",
            "ptab",
            "br",
            "cr",
            "noBreakHyphen",
        ];
        match self.takes {
            Takes::Runs if inside && !(of(node, &WORD) && of_runs.contains(&name)) => return true,
            Takes::Texts if name == "noBreakHyphen" => return true,
            Takes::Texts
                if matches!(kind, Is::Symbol | Is::Formula | Is::DeletedWords | Is::Code) =>
            {
                return true
            }
            _ => {}
        }
        match kind {
            Is::Deleted | Is::DeletedWords => self.side == Side::After,
            Is::Inserted => self.side == Side::Before,
            Is::Code | Is::Hidden | Is::HiddenMark => !self.hidden,
            Is::Newer => self.newer == Some(false),
            Is::Older => self.newer == Some(true),
            _ => false,
        }
    }
}

/// What an element is to a reader of words.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Is {
    Paragraph,
    Words,
    DeletedWords,
    /// The code of a field, which shows something else in its place.
    Code,
    /// A run that is not shown.
    Hidden,
    /// The end of this paragraph is not shown, so the next one goes on in its line.
    HiddenMark,
    /// Said for a newer reader, and for an older one.
    Newer,
    Older,
    Put(char),
    Symbol,
    /// The words of a formula.
    Formula,
    Deleted,
    Inserted,
    Drawing,
    Other,
}

/// Whether an element is of one of these vocabularies.
fn of(node: Node<'_, '_>, names: &[&str]) -> bool {
    let namespace = node.tag_name().namespace();
    namespace.is_some_and(|n| names.contains(&n))
}

fn is(node: Node<'_, '_>) -> Is {
    let tag = node.tag_name();
    if of(node, &WORD) {
        return match tag.name() {
            "p" => Is::Paragraph,
            "t" => Is::Words,
            "delText" => Is::DeletedWords,
            "instrText" | "delInstrText" => Is::Code,
            "r" if is_hidden(node) => Is::Hidden,
            _ if hides(node) && is_mark_of_paragraph(node) => Is::HiddenMark,
            "tab" | "ptab" => Is::Put('\t'),
            "br" | "cr" => Is::Put('\n'),
            "noBreakHyphen" => Is::Put('-'),
            "sym" => Is::Symbol,
            "del" | "moveFrom" => Is::Deleted,
            "ins" | "moveTo" => Is::Inserted,
            _ => Is::Other,
        };
    }
    if of(node, &DRAWING) {
        return match tag.name() {
            "p" => Is::Paragraph,
            "t" => Is::Words,
            "br" => Is::Put('\n'),
            "tab" => Is::Put('\t'),
            // A shape of its own lines may be the outline of a letter.
            "custGeom" => Is::Drawing,
            _ => Is::Other,
        };
    }
    if of(node, &MATH) && tag.name() == "t" {
        return Is::Formula;
    }
    if of(node, &[OUTLINES]) {
        let path = node.attribute("path");
        return match tag.name() {
            "curve" | "polyline" => Is::Drawing,
            "shape" | "shapetype" if path.is_some_and(|p| !USUAL_OUTLINES.contains(&p)) => {
                Is::Drawing
            }
            _ => Is::Other,
        };
    }
    if of(node, &TWICE) {
        return match tag.name() {
            "Choice" => Is::Newer,
            "Fallback" => Is::Older,
            _ => Is::Other,
        };
    }
    Is::Other
}

/// Whether an element says that something is not shown.
fn hides(node: Node<'_, '_>) -> bool {
    let no = || {
        let value = node.attributes().find(|a| a.name() == "val");
        value.is_some_and(|a| ["0", "false", "off"].contains(&a.value()))
    };
    let names = ["vanish", "specVanish", "webHidden"];
    names.contains(&node.tag_name().name()) && of(node, &WORD) && !no()
}

/// Whether a run says of itself that it is not shown.
fn is_hidden(run: Node<'_, '_>) -> bool {
    let says = |node: &Node<'_, '_>| node.tag_name().name() == "rPr" && of(*node, &WORD);
    let says = run.children().find(says);
    says.is_some_and(|says| says.children().any(hides))
}

/// The styles of a file, which may hide a text that does not say so itself. What a style,
/// the one it is based on and the run itself say is put together by rules in which readers
/// differ, so a file that uses one of these is not read. One that only has them is.
#[derive(Default)]
pub(crate) struct Styles {
    hide: Vec<String>,
    /// The styles that are based on each.
    based: HashMap<String, Vec<String>>,
    used: HashSet<String>,
}

impl Styles {
    /// Take what a part says of them.
    pub fn of(&mut self, part: &Document<'_>, left: &mut Left) -> Result<(), Why> {
        let value = |node: Node<'_, '_>, name: &str| {
            let value = node.attributes().find(|a| a.name() == name);
            value.map_or("", |a| a.value()).to_ascii_lowercase()
        };
        for node in part.descendants().filter(|node| of(*node, &WORD)) {
            take(&mut left.steps, 1)?;
            match node.tag_name().name() {
                // The defaults are those of every text.
                "style" if !["", "0", "false", "off"].contains(&&*value(node, "default")) => {
                    self.used.insert(value(node, "styleId"));
                }
                "rStyle" | "pStyle" | "tblStyle" => {
                    self.used.insert(value(node, "val"));
                }
                "basedOn" => {
                    let style = node.parent().map_or(String::new(), |s| value(s, "styleId"));
                    self.based
                        .entry(value(node, "val"))
                        .or_default()
                        .push(style);
                }
                _ if hides(node) => {
                    for around in node.ancestors() {
                        take(&mut left.steps, 1)?;
                        match around.tag_name().name() {
                            "style" => self.hide.push(value(around, "styleId")),
                            "rPrDefault" => {
                                self.hide.push(String::new());
                                self.used.insert(String::new());
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether a text is in a style that hides it.
    pub fn hide_a_text(mut self) -> bool {
        while let Some(style) = self.hide.pop() {
            if self.used.contains(&style) {
                return true;
            }
            self.hide
                .extend(self.based.remove(&style).unwrap_or_default());
        }
        false
    }
}

/// What a part holds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holds {
    /// It is the document.
    Document,
    /// Other words of it: its notes, its headers.
    Words,
    /// What is said of it, or of anything.
    More,
}

pub(crate) struct Words {
    pub texts: Vec<String>,
    /// Whether it is the document and shows a letter or a digit.
    pub has_words: bool,
    pub has_drawings: bool,
}

/// The readings of a part. One that holds the words of a document must be in a vocabulary
/// that is known.
pub(crate) fn of_part(
    part: &Document<'_>,
    holds: Holds,
    limits: &Limits,
    left: &mut Left,
) -> Result<Words, Why> {
    let root = part.root_element();
    let of_word = of(root, &WORD);
    if holds != Holds::More && !of_word {
        return Err(Why::Xml);
    }
    let mut kinds: Vec<Is> = Vec::new();
    for kind in part.descendants().filter(Node::is_element).map(is) {
        take(&mut left.steps, 1)?;
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    let has = |any: &[Is]| any.iter().any(|kind| kinds.contains(kind));
    let words = [
        Is::Paragraph,
        Is::Words,
        Is::Formula,
        Is::DeletedWords,
        Is::Code,
    ];

    let mut texts: Vec<String> = Vec::new();
    let mut add = |text: String, left: &mut Left| -> Result<(), Why> {
        if !text.trim().is_empty() && !texts.contains(&text) {
            take(&mut left.texts, text.len())?;
            texts.push(text);
        }
        Ok(())
    };
    add(apart(part, limits, left)?, left)?;
    if has(&words) {
        for reading in Reading::all(has, of_word) {
            add(written(root, reading, limits, left)?, left)?;
        }
    } else if !of(root, &PROPERTIES) {
        // Nobody says what a paragraph is here.
        let all = part.descendants().filter(Node::is_text);
        let mut joined = String::new();
        for text in all.filter_map(|n| n.text()) {
            put(&mut joined, text, limits)?;
        }
        add(joined, left)?;
    }
    // A page number or a hidden note says nothing of what a picture shows.
    let as_shown = Reading {
        side: Side::After,
        hidden: false,
        newer: None,
        takes: Takes::All,
    };
    let has_words = holds == Holds::Document
        && written(root, as_shown, limits, left)?.contains(char::is_alphanumeric);
    Ok(Words {
        texts,
        has_words,
        has_drawings: has(&[Is::Drawing]),
    })
}

fn put(to: &mut String, text: &str, limits: &Limits) -> Result<(), Why> {
    if to.len().saturating_add(text.len()) > limits.text {
        return Err(Why::TooLarge);
    }
    to.push_str(text);
    Ok(())
}

/// Every text and every value of an attribute, each on a line of its own, whatever it is
/// called. And each name once: whoever makes a file may write in those too.
fn apart(part: &Document<'_>, limits: &Limits, left: &mut Left) -> Result<String, Why> {
    let mut all = String::new();
    let mut line = |text: &str| {
        if text.trim().is_empty() {
            return Ok(());
        }
        put(&mut all, text, limits)?;
        put(&mut all, "\n", limits)
    };
    let mut names = std::collections::BTreeSet::new();
    for node in part.descendants() {
        take(&mut left.steps, 1)?;
        names.insert(node.tag_name().name());
        for attribute in node.attributes() {
            names.insert(attribute.name());
            line(attribute.value())?;
        }
        if node.is_element() {
            // A comment or an instruction cuts no text for a reader of the element.
            let mut own = String::new();
            for child in node.children() {
                take(&mut left.steps, 1)?;
                if child.is_text() {
                    own.push_str(child.text().unwrap_or_default());
                } else if child.is_element() {
                    line(&own)?;
                    own.clear();
                }
            }
            line(&own)?;
        }
        if node.is_comment() {
            line(node.text().unwrap_or_default())?;
        }
        if let Some(says) = node.pi() {
            names.insert(says.target);
            line(says.value.unwrap_or_default())?;
        }
    }
    for node in part.descendants().filter(Node::is_element) {
        // An element gives all that is bound around it, so only one that binds is asked.
        let all = node.range();
        let inside = node.first_child().map_or(all.end, |c| c.range().start);
        let tag = part.input_text().get(all.start..inside);
        if tag.is_none_or(|tag| tag.contains("xmlns")) {
            for bound in node.namespaces() {
                names.extend(bound.name());
                names.insert(bound.uri());
            }
        }
    }
    names.into_iter().try_for_each(line)?;
    Ok(all)
}

/// A paragraph that is being read. One may stand inside another, as the words of a box do,
/// and does not cut the words around it.
#[derive(Default)]
struct Paragraph {
    words: String,
    /// The end of it is no end in this reading.
    goes_on: bool,
}

/// Put a paragraph on a line of its own.
fn put_line(done: &mut String, words: &str, limits: &Limits) -> Result<(), Why> {
    if !done.is_empty() && !done.ends_with('\n') {
        put(done, "\n", limits)?;
    }
    put(done, words, limits)?;
    put(done, "\n", limits)
}

/// The words of a part as one reading has them.
fn written(
    root: Node<'_, '_>,
    reading: Reading,
    limits: &Limits,
    left: &mut Left,
) -> Result<String, Why> {
    let mut done = String::new();
    let mut open: Vec<Paragraph> = Vec::new();
    // A paragraph with no end, and how many stand around it: the next one beside it goes on.
    let mut carried: Option<(usize, String)> = None;
    let mut node = root;
    loop {
        take(&mut left.steps, 1)?;
        let kind = if node.is_element() {
            is(node)
        } else {
            Is::Other
        };
        let hidden = node.is_element() && reading.leaves_out(node, kind, !open.is_empty());
        if hidden && is_mark_of_paragraph(node) {
            if let Some(paragraph) = open.last_mut() {
                paragraph.goes_on = true;
            }
        }
        if kind == Is::Paragraph && !hidden {
            let before = carried.take_if(|(around, _)| *around == open.len());
            open.push(Paragraph {
                words: before.map(|(_, words)| words).unwrap_or_default(),
                goes_on: false,
            });
        } else if !hidden {
            let to = open.last_mut().map_or(&mut done, |p| &mut p.words);
            match kind {
                Is::Put(c) => put(to, c.encode_utf8(&mut [0; 4]), limits)?,
                Is::Symbol => put(to, symbol(node).encode_utf8(&mut [0; 4]), limits)?,
                Is::Words | Is::Formula | Is::DeletedWords | Is::Code => {
                    for text in node.children().filter(Node::is_text) {
                        put(to, text.text().unwrap_or_default(), limits)?;
                    }
                }
                _ => {}
            }
        }
        let mut closes = !hidden;
        if let Some(child) = node.first_child().filter(|_| !hidden) {
            node = child;
            continue;
        }
        // Up to the next one, closing what ends on the way.
        loop {
            if closes && node.is_element() && is(node) == Is::Paragraph {
                let paragraph = open.pop().unwrap_or_default();
                // One inside this that had no end has none to go on in.
                if let Some((_, words)) = carried.take_if(|(around, _)| *around >= open.len()) {
                    put_line(&mut done, &words, limits)?;
                }
                if paragraph.goes_on {
                    carried = Some((open.len(), paragraph.words));
                } else {
                    put_line(&mut done, &paragraph.words, limits)?;
                }
            }
            closes = true;
            if node == root {
                if let Some((_, words)) = carried {
                    put_line(&mut done, &words, limits)?;
                }
                return Ok(done);
            }
            if let Some(next) = node.next_sibling() {
                node = next;
                break;
            }
            node = node.parent().ok_or(Why::Xml)?;
        }
    }
}

/// Whether a change is one of the end of a paragraph: it stands in the properties of the
/// mark that ends it.
fn is_mark_of_paragraph(change: Node<'_, '_>) -> bool {
    let named = |node: Option<Node<'_, '_>>, name: &str| {
        node.is_some_and(|n| n.is_element() && n.tag_name().name() == name)
    };
    let mark = change.parent();
    named(mark, "rPr") && named(mark.and_then(|m| m.parent()), "pPr")
}

/// The letter of a symbol. Its font keeps the letters of ASCII above `F000`.
fn symbol(node: Node<'_, '_>) -> char {
    let code = node.attributes().find(|a| a.name() == "char");
    let code = code.and_then(|a| u32::from_str_radix(a.value(), 16).ok());
    let letter = match code.unwrap_or_default() {
        code @ 0xf020..=0xf07e => code.checked_sub(0xf000),
        0xf000..=0xf0ff | 0..=0x1f => None,
        code => Some(code),
    };
    letter
        .and_then(char::from_u32)
        .unwrap_or(char::REPLACEMENT_CHARACTER)
}
