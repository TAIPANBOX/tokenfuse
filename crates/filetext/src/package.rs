//! An office file: an archive whose parts each say what they are.
use crate::{take, words, xml, zip, Kind, Left, Limits, Outcome, Pictures, Why};
use std::collections::HashMap;

const TYPES: &str = "[Content_Types].xml";
const TYPES_NAMESPACE: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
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
        | "image/webp" | "image/x-emf" | "image/x-wmf" | "image/emf" | "image/wmf" => {
            Some(Role::Picture)
        }
        "application/vnd.openxmlformats-officedocument.obfuscatedfont"
        | "application/x-fontdata"
        | "application/x-font-ttf" => Some(Role::Font),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.printersettings" => {
            Some(Role::Printer)
        }
        _ => None,
    }
}

/// Whether a part begins as a picture does.
fn is_picture(begins: &[u8]) -> bool {
    let first: [&[u8]; 10] = [
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF87a",
        b"GIF89a",
        b"II*\0",
        b"MM\0*",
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

    // The roles and the sizes first: nothing is unpacked of a file that is not read.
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
        match role {
            Role::Xml(has_words) => {
                if entry.size > limits.part {
                    return Err(Why::TooLarge);
                }
                take(&mut left.parts, entry.size)?;
                let svg = types
                    .of(entry.name)
                    .is_some_and(|k| k.starts_with("image/"));
                pictures |= svg;
                of_text.push((entry, has_words));
            }
            Role::Picture if is_picture(&entry.begins()) => pictures = true,
            Role::Picture => return Err(Why::Part),
            // The keys of the fonts are in a part that is not read yet.
            Role::Font => fonts.push(entry.begins()),
            Role::Printer if is_printer(&entry.begins()) => {}
            Role::Printer if entry.begins().starts_with(MAC) => {
                if entry.size > limits.part {
                    return Err(Why::TooLarge);
                }
                take(&mut left.parts, entry.size)?;
                of_mac.push(mac_settings(&entry.unpacked()?)?);
            }
            Role::Printer => return Err(Why::Part),
        }
    }

    let names: Vec<&str> = entries.iter().map(|entry| entry.name).collect();
    let names = names.join("\n");
    take(&mut left.texts, names.len())?;
    let mut texts = vec![names];
    let mut has_words = false;
    let mut keys = Vec::new();
    for (entry, of_words) in of_text {
        let unpacked = entry.unpacked()?;
        let parsed = xml::parsed(xml::text(&unpacked)?, limits, left)?;
        if !fonts.is_empty() {
            let all = parsed.descendants().flat_map(|n| n.attributes());
            let of_fonts = all.filter(|a| a.name() == "fontKey");
            let of_fonts = of_fonts.filter_map(|a| font_key(a.value()));
            keys.extend(of_fonts.take(MOST_KEYS.saturating_sub(keys.len())));
        }
        let of_part = words::of(&parsed, of_words, limits)?;
        has_words |= of_part.has_words;
        pictures |= of_part.has_drawings;
        for text in of_part.texts {
            take(&mut left.texts, text.len())?;
            texts.push(text);
        }
    }
    for settings in of_mac {
        let parsed = xml::parsed(&settings, limits, left)?;
        for text in words::of(&parsed, false, limits)?.texts {
            take(&mut left.texts, text.len())?;
            texts.push(text);
        }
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
