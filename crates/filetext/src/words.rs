//! The words of a part, joined as its readers join them.
//!
//! A number is often cut: an editor writes a new run wherever a letter was corrected. Two
//! numbers often stand side by side: the cells of a table. So letters are joined within a
//! paragraph and parted between two, for every vocabulary that says what a paragraph is.
use crate::spelled::without_codes;
use crate::{Limits, Why};
use roxmltree::{Document, Node};

pub(crate) const WORD: [&str; 2] = [
    "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "http://purl.oclc.org/ooxml/wordprocessingml/main",
];
pub(crate) const SHEET: [&str; 2] = [
    "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "http://purl.oclc.org/ooxml/spreadsheetml/main",
];
pub(crate) const SLIDES: [&str; 2] = [
    "http://schemas.openxmlformats.org/presentationml/2006/main",
    "http://purl.oclc.org/ooxml/presentationml/main",
];
/// What a chart keeps of its numbers and its names, a point each.
const CHART: [&str; 3] = [
    "http://schemas.openxmlformats.org/drawingml/2006/chart",
    "http://purl.oclc.org/ooxml/drawingml/chart",
    "http://schemas.microsoft.com/office/drawing/2014/chartex",
];
/// Comments that are answered, in a workbook.
const THREADS: [&str; 1] =
    ["http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments"];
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

/// Which side of the tracked changes is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Both,
    /// As it is once they are accepted.
    After,
    /// As it was before.
    Before,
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
}

impl Reading {
    /// Every way that differs for a part with these elements in it.
    fn all(has: impl Fn(&[Is]) -> bool) -> Vec<Reading> {
        let changes = has(&[Is::Deleted, Is::DeletedWords, Is::Inserted]);
        let sides: &[Side] = if changes {
            &[Side::Both, Side::After, Side::Before]
        } else {
            &[Side::Both]
        };
        let hidden: &[bool] = if has(&[Is::Code, Is::Hidden]) {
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
                }));
            }
        }
        all
    }

    fn leaves_out(self, kind: Is) -> bool {
        match kind {
            Is::Deleted | Is::DeletedWords => self.side == Side::After,
            Is::Inserted => self.side == Side::Before,
            Is::Code | Is::Hidden => !self.hidden,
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
    /// A paragraph that holds its words itself, as the value of a cell does.
    Line,
    /// The same at the head or the foot of a page, with codes between the words.
    Edge,
    Words,
    DeletedWords,
    /// The code of a field, which shows something else in its place.
    Code,
    /// A run that is not shown.
    Hidden,
    /// Said for a newer reader, and for an older one.
    Newer,
    Older,
    Put(char),
    Symbol,
    Deleted,
    Inserted,
    Drawing,
    Other,
}

fn is(node: Node<'_, '_>) -> Is {
    let tag = node.tag_name();
    let of = |names: &[&str]| tag.namespace().is_some_and(|n| names.contains(&n));
    if of(&WORD) {
        return match tag.name() {
            "p" => Is::Paragraph,
            "t" => Is::Words,
            "delText" => Is::DeletedWords,
            "instrText" | "delInstrText" => Is::Code,
            "r" if is_hidden(node) => Is::Hidden,
            "tab" | "ptab" => Is::Put('\t'),
            "br" | "cr" => Is::Put('\n'),
            "noBreakHyphen" => Is::Put('-'),
            "sym" => Is::Symbol,
            "del" | "moveFrom" => Is::Deleted,
            "ins" | "moveTo" => Is::Inserted,
            _ => Is::Other,
        };
    }
    if of(&SHEET) {
        return match tag.name() {
            // The last is how a text is read aloud, which stands within the text.
            "si" | "is" | "text" | "rPh" => Is::Paragraph,
            "t" => Is::Words,
            "v" | "f" | "val" | "definedName" => Is::Line,
            "oddHeader" | "evenHeader" | "firstHeader" | "oddFooter" | "evenFooter"
            | "firstFooter" => Is::Edge,
            _ => Is::Other,
        };
    }
    if of(&CHART) && ["v", "f", "pt"].contains(&tag.name()) {
        return Is::Line;
    }
    if (of(&SLIDES) || of(&THREADS)) && tag.name() == "text" {
        return Is::Line;
    }
    if of(&DRAWING) {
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
    if of(&MATH) && tag.name() == "t" {
        return Is::Words;
    }
    if of(&TWICE) {
        return match tag.name() {
            "Choice" => Is::Newer,
            "Fallback" => Is::Older,
            _ => Is::Other,
        };
    }
    Is::Other
}

/// Whether an element stands on a line of its own.
fn is_a_line(kind: Is) -> bool {
    matches!(kind, Is::Paragraph | Is::Line | Is::Edge)
}

/// Whether an element holds a letter or a digit that somebody wrote. The number of a slide
/// and the date on it are put there by the program.
fn has_a_word(node: Node<'_, '_>) -> bool {
    let is_put_in = |node: Node<'_, '_>| {
        let of = node.parent().map(|n| n.tag_name());
        of.is_some_and(|t| t.name() == "fld" && t.namespace().is_some_and(|n| DRAWING.contains(&n)))
    };
    match is(node) {
        Is::Symbol => symbol(node).is_alphanumeric(),
        Is::Words | Is::DeletedWords | Is::Code | Is::Line | Is::Edge => {
            let mut texts = node
                .children()
                .filter(Node::is_text)
                .filter_map(|n| n.text());
            texts.any(|text| text.contains(char::is_alphanumeric)) && !is_put_in(node)
        }
        _ => false,
    }
}

/// Whether a run says of itself that it is not shown.
fn is_hidden(run: Node<'_, '_>) -> bool {
    let named = |node: &Node<'_, '_>, name: &str| {
        let tag = node.tag_name();
        tag.name() == name && tag.namespace().is_some_and(|n| WORD.contains(&n))
    };
    let says = run.children().find(|child| named(child, "rPr"));
    says.is_some_and(|says| {
        says.children().any(|says| {
            let value = says.attributes().find(|a| a.name() == "val");
            let no = value.is_some_and(|a| ["0", "false", "off"].contains(&a.value()));
            named(&says, "vanish") && !no
        })
    })
}

pub(crate) struct Words {
    pub texts: Vec<String>,
    /// Whether it has a letter or a digit that is a word of the document.
    pub has_words: bool,
    pub has_drawings: bool,
}

/// The readings of a part.
pub(crate) fn of(part: &Document<'_>, limits: &Limits) -> Result<Words, Why> {
    let root = part.root_element();
    let mut kinds: Vec<Is> = Vec::new();
    for kind in part.descendants().filter(Node::is_element).map(is) {
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    let has = |any: &[Is]| any.iter().any(|kind| kinds.contains(kind));
    let words = [
        Is::Paragraph,
        Is::Line,
        Is::Edge,
        Is::Words,
        Is::DeletedWords,
        Is::Code,
    ];
    let known = has(&words);
    let has_drawings = has(&[Is::Drawing]);

    let mut texts = vec![apart(part, limits)?];
    if known {
        for reading in Reading::all(has) {
            let text = written(root, reading, limits)?;
            if !texts.contains(&text) {
                texts.push(text);
            }
        }
    } else {
        // Nobody says what a paragraph is here.
        let all = part.descendants().filter(Node::is_text);
        let mut joined = String::new();
        for text in all.filter_map(|n| n.text()) {
            put(&mut joined, text, limits)?;
        }
        texts.push(joined);
    }
    texts.retain(|text| !text.trim().is_empty());
    Ok(Words {
        texts,
        has_words: part.descendants().any(has_a_word),
        has_drawings,
    })
}

pub(crate) fn put(to: &mut String, text: &str, limits: &Limits) -> Result<(), Why> {
    if to.len().saturating_add(text.len()) > limits.text {
        return Err(Why::TooLarge);
    }
    to.push_str(text);
    Ok(())
}

/// Every text and every value of an attribute, each on a line of its own, whatever it is
/// called. And each name once: whoever makes a file may write in those too.
fn apart(part: &Document<'_>, limits: &Limits) -> Result<String, Why> {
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
        names.insert(node.tag_name().name());
        for attribute in node.attributes() {
            names.insert(attribute.name());
            line(attribute.value())?;
        }
        if node.is_text() || node.is_comment() {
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
    /// The end of it is no end on this side of the changes.
    goes_on: bool,
}

/// The words of a part as one reading has them.
fn written(root: Node<'_, '_>, reading: Reading, limits: &Limits) -> Result<String, Why> {
    let mut done = String::new();
    let mut open: Vec<Paragraph> = Vec::new();
    let mut node = root;
    loop {
        let kind = if node.is_element() {
            is(node)
        } else {
            Is::Other
        };
        let hidden = reading.leaves_out(kind);
        if hidden && is_mark_of_paragraph(node) {
            if let Some(paragraph) = open.last_mut() {
                paragraph.goes_on = true;
            }
        }
        if is_a_line(kind) {
            open.push(Paragraph::default());
        }
        if !hidden {
            let to = open.last_mut().map_or(&mut done, |p| &mut p.words);
            match kind {
                Is::Put(c) => put(to, c.encode_utf8(&mut [0; 4]), limits)?,
                Is::Symbol => put(to, symbol(node).encode_utf8(&mut [0; 4]), limits)?,
                Is::Edge => {
                    for text in node
                        .children()
                        .filter(Node::is_text)
                        .filter_map(|n| n.text())
                    {
                        put(to, &without_codes(text), limits)?;
                    }
                }
                Is::Words | Is::DeletedWords | Is::Code | Is::Line => {
                    for text in node.children().filter(Node::is_text) {
                        put(to, text.text().unwrap_or_default(), limits)?;
                    }
                }
                _ => {}
            }
        }
        if let Some(child) = node.first_child().filter(|_| !hidden) {
            node = child;
            continue;
        }
        // Up to the next one, closing what ends on the way.
        loop {
            if node.is_element() && is_a_line(is(node)) {
                let paragraph = open.pop().unwrap_or_default();
                put(&mut done, &paragraph.words, limits)?;
                if !paragraph.goes_on {
                    put(&mut done, "\n", limits)?;
                }
            }
            if node == root {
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
