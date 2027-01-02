//! An office file: an archive whose parts each say what they are.
use crate::{take, words, xml, zip, Kind, Left, Limits, Outcome, Pictures, Why};
use std::collections::HashMap;

pub(crate) const TYPES: &str = "[Content_Types].xml";
const TYPES_NAMESPACE: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const LEADS_NAMESPACE: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const WORD: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.";

/// How many keys of fonts are tried. A document has one for each font in it.
const MOST_KEYS: usize = 256;

/// What a part is for a reader of text.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// `true` when it is one of those that hold the words of a document.
    Xml(bool),
    Picture,
    /// Letters to draw with.
    Font,
    Printer,
}

/// The role of a part by what it says it is. A kind that is not here may hold a text
/// nobody would have looked at.
fn role(kind: &str) -> Option<Role> {
    let kind = kind.split(';').next().unwrap_or_default().trim();
    let kind = kind.to_ascii_lowercase();
    if let Some(part) = kind.strip_prefix(WORD) {
        let of_words = [
            "document.main+xml",
            "template.main+xml",
            "document.glossary+xml",
            "header+xml",
            "footer+xml",
            "footnotes+xml",
            "endnotes+xml",
            "comments+xml",
        ];
        if of_words.contains(&part) {
            return Some(Role::Xml(true));
        }
    }
    if kind.ends_with("+xml") {
        return Some(Role::Xml(false));
    }
    match kind.as_str() {
        "application/xml"
        | "text/xml"
        | "application/vnd.openxmlformats-officedocument.vmldrawing" => Some(Role::Xml(false)),
        "image/png" | "image/jpeg" | "image/jpg" | "image/gif" | "image/bmp" | "image/tiff"
        | "image/webp" | "image/x-emf" | "image/x-wmf" | "image/emf" | "image/wmf"
        | "image/vnd.ms-photo" => Some(Role::Picture),
        "application/vnd.openxmlformats-officedocument.obfuscatedfont"
        | "application/x-fontdata"
        | "application/x-font-ttf" => Some(Role::Font),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.printersettings" => {
            Some(Role::Printer)
        }
        _ => None,
    }
}

/// Whether the name of a part is one of its role. Some readers go by the name alone: what
/// is a font by its kind and `footer1.xml` by its name is a text to them.
fn is_named_so(role: Role, name: &str) -> bool {
    let ends: &[&str] = match role {
        Role::Xml(_) => return true,
        Role::Picture => &[
            "png", "jpg", "jpeg", "jpe", "gif", "bmp", "tif", "tiff", "emf", "wmf", "webp", "wdp",
        ],
        Role::Font => &["odttf", "ttf", "otf"],
        Role::Printer => &["bin"],
    };
    let end = name.rsplit_once('.').map(|(_, end)| end);
    end.is_some_and(|end| ends.contains(&end.to_ascii_lowercase().as_str()))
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
        b"II\xbc",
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
    // The last is how XML begins in EBCDIC, which some of its readers know.
    let files: [&[u8]; 4] = [b"PK", b"\xd0\xcf\x11\xe0", b"%PDF-", b"\x4c\x6f\xa7\x94"];
    let is_text = || {
        let read = std::str::from_utf8(begins);
        let is_xml = begins.trim_ascii_start().starts_with(b"<");
        let is_utf8 = read.map_or_else(|why| why.error_len().is_none(), |_| true);
        !begins.contains(&0) && (is_utf8 || is_xml)
    };
    files.iter().any(|mark| begins.starts_with(mark))
        || is_picture(begins)
        || is_text()
        || is_wide_text(begins)
}

/// Whether bytes begin as a text in UTF-16 or UTF-32 does, of either order: with its mark,
/// as XML, or with letters that are mostly of ASCII and nothing else between them.
fn is_wide_text(begins: &[u8]) -> bool {
    let twos = || begins.as_chunks::<2>().0.iter();
    let fours = || begins.as_chunks::<4>().0.iter();
    let all: [Vec<u32>; 4] = [
        twos().map(|two| u16::from_le_bytes(*two).into()).collect(),
        twos().map(|two| u16::from_be_bytes(*two).into()).collect(),
        fours().map(|four| u32::from_le_bytes(*four)).collect(),
        fours().map(|four| u32::from_be_bytes(*four)).collect(),
    ];
    let is_space = |unit: &u32| [0x09, 0x0a, 0x0d, 0x20].contains(unit);
    all.iter().any(|units| {
        let first = units.iter().find(|unit| !is_space(unit));
        let narrow = units.iter().filter(|unit| **unit < 0x80).count();
        let of_a_text = |unit: &u32| is_space(unit) || *unit > 0x20;
        units.first() == Some(&0xfeff)
            || first == Some(&0x3c)
            || (narrow > units.len() / 2 && units.iter().all(of_a_text))
    })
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

/// How the settings of a printer begin where Word runs on a Mac: a one, before their size.
const MAC: &[u8] = b"\x01\0\0\0";

/// The settings of a printer as a Mac keeps them: their size and then XML, whose document
/// type is always this one. It brings no entities, so the XML is the same without it.
fn mac_settings(bytes: &[u8]) -> Result<String, Why> {
    const TYPE: &str = "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
                        \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">";
    let says = bytes.strip_prefix(MAC).and_then(|b| b.split_first_chunk());
    let (size, settings) = says.ok_or(Why::Part)?;
    if usize::try_from(u32::from_le_bytes(*size)) != Ok(settings.len()) {
        return Err(Why::Part);
    }
    Ok(xml::text(settings)?.replacen(TYPE, "", 1))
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
        if !is(parsed.root_element(), TYPES_NAMESPACE, "Types") {
            return Err(Why::Kind);
        }
        let mut types = Types::default();
        let all = parsed.root_element().children();
        for of in all.filter(roxmltree::Node::is_element) {
            let (kinds, named) = if is(of, TYPES_NAMESPACE, "Default") {
                (&mut types.by_end, of.attribute("Extension"))
            } else if is(of, TYPES_NAMESPACE, "Override") {
                let named = of.attribute("PartName").and_then(|n| n.strip_prefix('/'));
                (&mut types.by_name, named.filter(|name| is_plain(name)))
            } else {
                return Err(Why::Part);
            };
            let named = named.ok_or(Why::Part)?.to_ascii_lowercase();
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

/// Whether an element is the one of this name in this vocabulary.
fn is(node: roxmltree::Node<'_, '_>, namespace: &str, name: &str) -> bool {
    node.tag_name().namespace() == Some(namespace) && node.tag_name().name() == name
}

/// Whether a name is written as it is: no letter of it stands in percent that needs none,
/// which one reader puts back and another compares as it stands.
fn is_plain(name: &str) -> bool {
    name.split('%').skip(1).all(|after| {
        let digits = after.get(..2).filter(|two| two.is_ascii());
        let byte = digits.and_then(|two| u8::from_str_radix(two, 16).ok());
        byte.is_some_and(|b| !b.is_ascii_alphanumeric() && !b"-._~/\\".contains(&b))
    })
}

/// The name of the part that is the document.
fn main_part(text: &str, limits: &Limits, left: &mut Left) -> Result<String, Why> {
    let parsed = xml::parsed(text, limits, left)?;
    if !is(parsed.root_element(), LEADS_NAMESPACE, "Relationships") {
        return Err(Why::Kind);
    }
    let mut found = None;
    for of in parsed.root_element().children().filter(|n| n.is_element()) {
        if !is(of, LEADS_NAMESPACE, "Relationship") {
            return Err(Why::Part);
        }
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

pub(crate) fn read(bytes: &[u8], limits: &Limits, left: &mut Left) -> Result<Outcome, Why> {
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
    let is_word = kind
        .strip_prefix(WORD)
        .is_some_and(|k| ["document.main+xml", "template.main+xml"].contains(&k));
    if !is_word || !entries.iter().any(|e| e.name.to_ascii_lowercase() == main) {
        return Err(Why::Kind);
    }

    // The roles and the sizes first: no text is unpacked of a file that is not read.
    let mut of_text = Vec::new();
    let mut fonts = Vec::new();
    let mut of_mac = Vec::new();
    let mut pictures = false;
    for entry in &entries {
        if entry.name.ends_with('/') && entry.size == 0 {
            entry.unpacked()?;
            continue;
        }
        let role = match entry.name {
            TYPES => Role::Xml(false),
            name => types.of(name).and_then(role).ok_or(Why::Part)?,
        };
        if !is_named_so(role, entry.name) || !is_plain(entry.name) {
            return Err(Why::Part);
        }
        match role {
            Role::Xml(has_words) => {
                if entry.size > limits.part {
                    return Err(Why::TooLarge);
                }
                take(&mut left.parts, entry.size)?;
                // One that is drawn by its text, and the strokes of a pen.
                let kind = types.of(entry.name).unwrap_or_default();
                let kind = kind.to_ascii_lowercase();
                pictures |= kind.starts_with("image/") || kind.contains("inkml");
                of_text.push((entry, has_words));
            }
            Role::Picture if is_picture(&entry.begins(left)?) => pictures = true,
            Role::Picture => return Err(Why::Part),
            // The keys of the fonts are in a part that is not read yet.
            Role::Font => fonts.push(entry.begins(left)?),
            Role::Printer => {
                let begins = entry.begins(left)?;
                if begins.starts_with(MAC) {
                    if entry.size > limits.part {
                        return Err(Why::TooLarge);
                    }
                    take(&mut left.parts, entry.size)?;
                    of_mac.push(mac_settings(&entry.unpacked()?)?);
                } else if !is_printer(&begins) {
                    return Err(Why::Part);
                }
            }
        }
    }

    let names: Vec<&str> = entries.iter().map(|entry| entry.name).collect();
    let names = names.join("\n");
    take(&mut left.texts, names.len())?;
    let mut texts = vec![names];
    let mut has_words = false;
    let mut keys = Vec::new();
    let mut styles = words::Styles::default();
    for (entry, of_words) in of_text {
        let unpacked = entry.unpacked()?;
        let parsed = xml::parsed(xml::text(&unpacked)?, limits, left)?;
        if !fonts.is_empty() {
            let all = parsed.descendants().flat_map(|n| n.attributes());
            let of_fonts = all.filter(|a| a.name() == "fontKey");
            let of_fonts = of_fonts.filter_map(|a| font_key(a.value()));
            keys.extend(of_fonts.take(MOST_KEYS.saturating_sub(keys.len())));
        }
        let holds = match (of_words, entry.name.eq_ignore_ascii_case(&main)) {
            (_, true) => words::Holds::Document,
            (true, false) => words::Holds::Words,
            (false, false) => words::Holds::More,
        };
        let of_part = words::of_part(&parsed, holds, limits, left)?;
        styles.of(&parsed, left)?;
        has_words |= of_part.has_words;
        pictures |= of_part.has_drawings;
        texts.extend(of_part.texts);
    }
    if styles.hide_a_text() {
        return Err(Why::Style);
    }
    for settings in of_mac {
        let parsed = xml::parsed(&settings, limits, left)?;
        texts.extend(words::of_part(&parsed, words::Holds::More, limits, left)?.texts);
    }
    if !fonts.iter().all(|begins| is_font(begins, &keys)) {
        return Err(Why::Part);
    }
    Ok(Outcome::Read {
        kind: Kind::Word,
        texts,
        pictures: match (pictures, has_words) {
            (false, _) => Pictures::None,
            (true, true) => Pictures::Some,
            (true, false) => Pictures::Only,
        },
    })
}
