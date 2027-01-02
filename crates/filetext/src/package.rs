//! An office file: an archive whose parts each say what they are.
use crate::cells::Book;
use crate::{spelled, take, words, xml, zip, Kind, Left, Limits, Outcome, Pictures, Why};
use std::collections::HashMap;

const TYPES: &str = "[Content_Types].xml";
const TYPES_NAMESPACE: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const OFFICE: &str = "application/vnd.openxmlformats-officedocument.";
/// A workbook as a part of another file.
const WORKBOOK: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

/// How many keys of fonts are tried. A document has one for each font in it.
const MOST_KEYS: usize = 256;

/// What the texts of a part are to the document.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// Its words, in one of these vocabularies.
    Words(&'static [&'static str]),
    /// The texts of the cells of a workbook, and their looks.
    Texts,
    Looks,
    /// What its program put there, such as "Click to add a title".
    Patterns,
    Other,
}

impl Holds {
    /// The vocabularies it may be in, when it has to be in one that is known.
    fn known(self) -> Option<&'static [&'static str]> {
        match self {
            Holds::Words(known) => Some(known),
            Holds::Texts | Holds::Looks => Some(&words::SHEET),
            Holds::Patterns | Holds::Other => None,
        }
    }
}

/// What a part is for a reader of text.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Xml(Holds),
    Picture,
    /// Letters to draw with.
    Font,
    Printer,
    /// A workbook of its own, which stands behind a chart.
    Workbook,
    /// A text in letters of two bytes.
    Wide,
    /// What Google keeps in a file for itself, under a key that only Google has.
    Sealed,
    /// The mark of a signature, which is empty.
    Empty,
}

/// The kind of a file by what its main part says it is. One with macros says something else.
fn kind_of(main: &str) -> Option<Kind> {
    match main.strip_prefix(OFFICE)? {
        "wordprocessingml.document.main+xml" | "wordprocessingml.template.main+xml" => {
            Some(Kind::Word)
        }
        "spreadsheetml.sheet.main+xml" | "spreadsheetml.template.main+xml" => Some(Kind::Sheet),
        "presentationml.presentation.main+xml"
        | "presentationml.template.main+xml"
        | "presentationml.slideshow.main+xml" => Some(Kind::Slides),
        _ => None,
    }
}

/// What a part of the vocabularies of an office file holds.
fn holds(part: &str) -> Holds {
    match part {
        "wordprocessingml.document.main+xml"
        | "wordprocessingml.template.main+xml"
        | "wordprocessingml.document.glossary+xml"
        | "wordprocessingml.header+xml"
        | "wordprocessingml.footer+xml"
        | "wordprocessingml.footnotes+xml"
        | "wordprocessingml.endnotes+xml"
        | "wordprocessingml.comments+xml" => Holds::Words(&words::WORD),
        "spreadsheetml.sheet.main+xml"
        | "spreadsheetml.template.main+xml"
        | "spreadsheetml.worksheet+xml"
        | "spreadsheetml.chartsheet+xml"
        | "spreadsheetml.dialogsheet+xml"
        | "spreadsheetml.comments+xml" => Holds::Words(&words::SHEET),
        "spreadsheetml.sharedstrings+xml" => Holds::Texts,
        "spreadsheetml.styles+xml" => Holds::Looks,
        "presentationml.presentation.main+xml"
        | "presentationml.template.main+xml"
        | "presentationml.slideshow.main+xml"
        | "presentationml.slide+xml"
        | "presentationml.notesslide+xml"
        | "presentationml.comments+xml" => Holds::Words(&words::SLIDES),
        "presentationml.slidemaster+xml"
        | "presentationml.slidelayout+xml"
        | "presentationml.notesmaster+xml"
        | "presentationml.handoutmaster+xml" => Holds::Patterns,
        _ => Holds::Other,
    }
}

/// The role of a part by what it says it is. A kind that is not here may hold a text
/// nobody would have looked at.
fn role(kind: &str) -> Option<Role> {
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let kind = kind.to_ascii_lowercase();
    if kind.ends_with("+xml") {
        return Some(Role::Xml(holds(
            kind.strip_prefix(OFFICE).unwrap_or_default(),
        )));
    }
    match kind.as_str() {
        "application/xml"
        | "text/xml"
        | "image/svg"
        | "application/vnd.openxmlformats-officedocument.vmldrawing" => {
            Some(Role::Xml(Holds::Other))
        }
        "image/png" | "image/jpeg" | "image/jpg" | "image/gif" | "image/bmp" | "image/tiff"
        | "image/webp" | "image/x-emf" | "image/x-wmf" | "image/emf" | "image/wmf"
        | "image/vnd.ms-photo" => Some(Role::Picture),
        "application/vnd.openxmlformats-officedocument.obfuscatedfont"
        | "application/x-fontdata"
        | "application/x-font-ttf" => Some(Role::Font),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.printersettings"
        | "application/vnd.openxmlformats-officedocument.spreadsheetml.printersettings"
        | "application/vnd.openxmlformats-officedocument.presentationml.printersettings" => {
            Some(Role::Printer)
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.customproperty" => {
            Some(Role::Wide)
        }
        "application/vnd.openxmlformats-package.digital-signature-origin" => Some(Role::Empty),
        "application/binary" => Some(Role::Sealed),
        WORKBOOK => Some(Role::Workbook),
        _ => None,
    }
}

/// Whether a part begins as a picture does.
fn is_picture(begins: &[u8]) -> bool {
    let first: [&[u8]; 11] = [
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF87a",
        b"GIF89a",
        b"II*\0",
        b"MM\0*",
        b"II\xbc\x01",
        b"BM",
        b"\xd7\xcd\xc6\x9a",
        b"\x01\0\x09\0\0\x03",
        b"\x02\0\x09\0\0\x03",
    ];
    let has_at = |at: usize, mark: &[u8]| {
        let from = begins.get(at..);
        from.is_some_and(|from| from.starts_with(mark))
    };
    first.iter().any(|mark| begins.starts_with(mark))
        || (has_at(0, b"\x01\0\0\0") && has_at(40, b" EMF"))
        || (has_at(0, b"RIFF") && has_at(8, b"WEBP"))
}

/// Whether a part begins as a text, a picture or a file of its own.
fn is_other(begins: &[u8]) -> bool {
    let files: [&[u8]; 3] = [b"PK", b"\xd0\xcf\x11\xe0", b"%PDF-"];
    let is_text = || {
        let read = std::str::from_utf8(begins);
        !begins.contains(&0) && read.map_or_else(|why| why.error_len().is_none(), |_| true)
    };
    files.iter().any(|mark| begins.starts_with(mark)) || is_picture(begins) || is_text()
}

/// Whether a part begins as a font does, as it stands or under one of these keys.
fn is_font(begins: &[u8], keys: &[[u8; 16]]) -> bool {
    let has_mark = |begins: &[u8]| {
        let first: [&[u8]; 6] = [b"\0\x01\0\0", b"OTTO", b"true", b"ttcf", b"wOFF", b"wOF2"];
        first.iter().any(|mark| begins.starts_with(mark))
            || begins.get(34..).is_some_and(|from| from.starts_with(b"LP"))
    };
    let opened = |key: &[u8; 16]| {
        let pairs = begins.iter().zip(key.iter().rev());
        pairs.map(|(byte, key)| byte ^ key).collect::<Vec<u8>>()
    };
    !is_other(begins) && (has_mark(begins) || keys.iter().any(|key| has_mark(&opened(key))))
}

/// The key under which a font is written: the number in braces, which its table gives.
fn font_key(written: &str) -> Option<[u8; 16]> {
    let digits: String = written.chars().filter(char::is_ascii_hexdigit).collect();
    let key = (digits.len() == 32).then(|| u128::from_str_radix(&digits, 16))?;
    key.ok().map(u128::to_be_bytes)
}

/// Whether a part begins as the settings of a printer do: its name, and then the version
/// and the size of what follows.
fn is_printer(begins: &[u8]) -> bool {
    let number = |at: usize| {
        let bytes = begins.get(at..)?.first_chunk::<2>()?;
        Some(u16::from_le_bytes(*bytes))
    };
    !is_other(begins)
        && number(64).is_some_and(|version| (0x0400..=0x0406).contains(&version))
        && number(68).is_some_and(|size| (100..=300).contains(&size))
}

/// Whether the settings of a printer are those of a Mac: two numbers, a size, and a list in
/// XML. It has a document type, so it is no XML here, and it is read as the letters it is.
fn is_printer_of_mac(begins: &[u8]) -> bool {
    let list = begins.get(12..).unwrap_or_default();
    let has = |mark: &[u8]| list.windows(mark.len()).any(|few| few == mark);
    list.starts_with(b"<?xml ") && has(b"<!DOCTYPE plist")
}

/// Whether a part is one that Google keeps for itself: the number of a key, and then what
/// is under it and so has no letters.
fn is_sealed(name: &str, begins: &[u8]) -> bool {
    let sealed = begins.get(5..).unwrap_or_default();
    let read = std::str::from_utf8(sealed);
    ["xl/metadata", "ppt/metadata", "word/metadata"].contains(&name)
        && begins.first() == Some(&0)
        && read.is_err_and(|why| why.error_len().is_some())
}

/// A text in letters of two bytes, when it is nothing else.
fn wide(bytes: &[u8]) -> Option<String> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    let letters = pairs.iter().map(|pair| u16::from_le_bytes(*pair));
    let text = char::decode_utf16(letters).collect::<Result<String, _>>();
    text.ok().filter(|t| rest.is_empty() && !t.contains('\0'))
}

/// What the parts of a package are, by their names and by the ends of their names, all in
/// small letters.
#[derive(Default)]
struct Types {
    by_name: HashMap<String, String>,
    by_end: HashMap<String, String>,
}

impl Types {
    fn read(text: &str, limits: &Limits, left: &mut Left) -> Result<Types, Why> {
        let parsed = xml::parsed(text, limits, left)?;
        let root = parsed.root_element();
        if root.tag_name().namespace() != Some(TYPES_NAMESPACE) || root.tag_name().name() != "Types"
        {
            return Err(Why::Kind);
        }
        let mut types = Types::default();
        for of in root.children().filter(roxmltree::Node::is_element) {
            let (kinds, named) = match of.tag_name().name() {
                "Default" => (&mut types.by_end, of.attribute("Extension")),
                "Override" => (&mut types.by_name, of.attribute("PartName")),
                _ => return Err(Why::Part),
            };
            let named = named.ok_or(Why::Part)?;
            let named = named
                .strip_prefix('/')
                .unwrap_or(named)
                .to_ascii_lowercase();
            let kind = of.attribute("ContentType").ok_or(Why::Part)?;
            // Two answers for one name are one for each of two readers.
            if kinds.insert(named, kind.to_string()).is_some() {
                return Err(Why::Part);
            }
        }
        Ok(types)
    }

    fn of(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        let by_end = || {
            let (_, end) = name.rsplit('/').next()?.rsplit_once('.')?;
            self.by_end.get(end)
        };
        self.by_name.get(&name).or_else(by_end).map(String::as_str)
    }
}

/// The name of the part that is the document.
fn main_part(text: &str, limits: &Limits, left: &mut Left) -> Result<String, Why> {
    let parsed = xml::parsed(text, limits, left)?;
    let mut found = None;
    for of in parsed.root_element().children().filter(|n| n.is_element()) {
        let kind = of.attribute("Type").unwrap_or_default();
        if !kind.ends_with("/officeDocument") {
            continue;
        }
        let target = of.attribute("Target").unwrap_or_default();
        if of.attribute("TargetMode").is_some_and(|m| m != "Internal") || found.is_some() {
            return Err(Why::Part);
        }
        let target = target.strip_prefix('/').unwrap_or(target);
        found = Some(target.to_ascii_lowercase());
    }
    found.ok_or(Why::Kind)
}

/// A part that is given to the reader of its role.
type Part<'e, 'a> = (&'e zip::Entry<'a>, Holds);

/// The parts of a file by what is done with them.
#[derive(Default)]
struct Parts<'e, 'a> {
    xml: Vec<Part<'e, 'a>>,
    workbooks: Vec<&'e zip::Entry<'a>>,
    /// Read as the letters they are, of two bytes or of one.
    wide: Vec<&'e zip::Entry<'a>>,
    letters: Vec<&'e zip::Entry<'a>>,
    /// How each font begins.
    fonts: Vec<Vec<u8>>,
    pictures: bool,
}

impl<'e, 'a> Parts<'e, 'a> {
    /// The roles and the sizes first: nothing is unpacked of a file that is not read.
    fn of(
        entries: &'e [zip::Entry<'a>],
        types: &Types,
        limits: &Limits,
        left: &mut Left,
    ) -> Result<Self, Why> {
        let mut parts = Parts::default();
        let mut sized = |entry: &zip::Entry<'_>| {
            if entry.size > limits.part {
                return Err(Why::TooLarge);
            }
            take(&mut left.parts, entry.size)
        };
        for entry in entries {
            if entry.name.ends_with('/') && entry.size == 0 {
                entry.unpacked()?;
                continue;
            }
            let role = match entry.name {
                TYPES => Role::Xml(Holds::Other),
                name => types.of(name).and_then(role).ok_or(Why::Part)?,
            };
            match role {
                Role::Xml(holds) => {
                    sized(entry)?;
                    let kind = types.of(entry.name);
                    parts.pictures |= kind.is_some_and(|k| k.starts_with("image/"));
                    parts.xml.push((entry, holds));
                }
                Role::Picture if is_picture(&entry.begins()) => parts.pictures = true,
                // The keys of the fonts are in a part that is not read yet.
                Role::Font => parts.fonts.push(entry.begins()),
                Role::Printer if is_printer(&entry.begins()) => {}
                Role::Printer if is_printer_of_mac(&entry.begins()) => {
                    sized(entry)?;
                    parts.letters.push(entry);
                }
                Role::Workbook => {
                    sized(entry)?;
                    parts.workbooks.push(entry);
                }
                Role::Wide => {
                    sized(entry)?;
                    parts.wide.push(entry);
                }
                Role::Sealed if is_sealed(entry.name, &entry.begins()) => {}
                Role::Empty if entry.size == 0 => {
                    entry.unpacked()?;
                }
                _ => return Err(Why::Part),
            }
        }
        Ok(parts)
    }
}

/// What was read of a file so far.
#[derive(Default)]
struct Found {
    texts: Vec<String>,
    has_words: bool,
    pictures: bool,
}

impl Found {
    fn take(&mut self, text: String, left: &mut Left) -> Result<(), Why> {
        take(&mut left.texts, text.len())?;
        self.texts.push(text);
        Ok(())
    }

    /// The workbook behind a chart, by the same rules and out of what is left for all. One
    /// in it is not read: no person puts a chart with a workbook into the one behind a chart.
    fn workbook(&mut self, bytes: &[u8], limits: &Limits, left: &mut Left) -> Result<(), Why> {
        const PDF: &[u8] = b"%PDF-";
        let is_two = bytes.windows(PDF.len()).any(|few| few == PDF);
        let came = match found(bytes, false, limits, left) {
            Ok((Kind::Sheet, came)) if !is_two => came,
            Err(Why::TooLarge) => return Err(Why::TooLarge),
            _ => return Err(Why::Part),
        };
        // What its texts take is taken already.
        self.texts.extend(came.texts);
        self.pictures |= came.pictures;
        self.has_words |= came.has_words;
        Ok(())
    }
}

pub(crate) fn read(bytes: &[u8], limits: &Limits, left: &mut Left) -> Result<Outcome, Why> {
    let (kind, found) = found(bytes, true, limits, left)?;
    Ok(Outcome::Read {
        kind,
        texts: found.texts,
        pictures: match (found.pictures, found.has_words) {
            (false, _) => Pictures::None,
            (true, true) => Pictures::Some,
            (true, false) => Pictures::Only,
        },
    })
}

/// Read a package, which may have a workbook in it or not.
fn found(
    bytes: &[u8],
    may_hold: bool,
    limits: &Limits,
    left: &mut Left,
) -> Result<(Kind, Found), Why> {
    let entries = zip::entries(bytes, limits)?;
    let whole = |name: &str, left: &mut Left| {
        let entry = entries.iter().find(|e| e.name == name);
        let entry = entry.ok_or(Why::Kind)?;
        if entry.size > limits.part {
            return Err(Why::TooLarge);
        }
        take(&mut left.parts, entry.size)?;
        entry.unpacked()
    };
    let types = whole(TYPES, left)?;
    let types = Types::read(xml::text(&types)?, limits, left)?;
    let main = whole("_rels/.rels", left)?;
    let main = main_part(xml::text(&main)?, limits, left)?;
    let kind = types.of(&main).unwrap_or_default().to_ascii_lowercase();
    let kind = kind_of(&kind).ok_or(Why::Kind)?;
    if !entries.iter().any(|e| e.name.to_ascii_lowercase() == main) {
        return Err(Why::Kind);
    }

    let mut parts = Parts::of(&entries, &types, limits, left)?;
    if !may_hold && !parts.workbooks.is_empty() {
        return Err(Why::Part);
    }
    // The cells of a sheet lead to texts and looks that may stand behind it. Two tables of
    // either are one for each of two readers.
    for table in [Holds::Texts, Holds::Looks] {
        if parts.xml.iter().filter(|(_, h)| *h == table).count() > 1 {
            return Err(Why::Part);
        }
    }
    let is_table = |holds: Holds| matches!(holds, Holds::Texts | Holds::Looks);
    parts.xml.sort_by_key(|(_, holds)| !is_table(*holds));

    let mut found = Found {
        pictures: parts.pictures,
        ..Found::default()
    };
    let names: Vec<&str> = entries.iter().map(|entry| entry.name).collect();
    found.take(names.join("\n"), left)?;
    let mut keys = Vec::new();
    let mut book = Book::default();
    for (entry, holds) in parts.xml {
        let unpacked = entry.unpacked()?;
        let parsed = xml::parsed(xml::text(&unpacked)?, limits, left)?;
        let root = parsed.root_element().tag_name();
        let is_known = |known: &[&str]| root.namespace().is_some_and(|n| known.contains(&n));
        if !holds.known().is_none_or(is_known) {
            return Err(Why::Xml);
        }
        // The queries of a workbook: an archive of its own, in letters.
        if root.name() == "DataMashup" {
            return Err(Why::Part);
        }
        if !parts.fonts.is_empty() {
            let all = parsed.descendants().flat_map(|n| n.attributes());
            let of_fonts = all.filter(|a| a.name() == "fontKey");
            let of_fonts = of_fonts.filter_map(|a| font_key(a.value()));
            keys.extend(of_fonts.take(MOST_KEYS.saturating_sub(keys.len())));
        }
        let mut of_part = words::of(&parsed, limits)?;
        match holds {
            Holds::Texts => book.take_texts(&parsed),
            Holds::Looks => book.take_looks(&parsed),
            Holds::Words(_) if kind == Kind::Sheet => {
                let table = book.shown(&parsed, limits)?;
                of_part
                    .texts
                    .extend(Some(table).filter(|t| !t.trim().is_empty()));
            }
            _ => {}
        }
        found.has_words |= of_part.has_words && holds != Holds::Patterns;
        found.pictures |= of_part.has_drawings;
        for text in of_part.texts {
            for other in spelled::others(&text) {
                found.take(other, left)?;
            }
            found.take(text, left)?;
        }
    }
    if !parts.fonts.iter().all(|begins| is_font(begins, &keys)) {
        return Err(Why::Part);
    }
    for entry in parts.wide {
        let text = wide(&entry.unpacked()?).ok_or(Why::Part)?;
        found.take(text, left)?;
    }
    for entry in parts.letters {
        let text = String::from_utf8_lossy(&entry.unpacked()?).into_owned();
        found.take(text, left)?;
    }
    for entry in parts.workbooks {
        found.workbook(&entry.unpacked()?, limits, left)?;
    }
    Ok((kind, found))
}
