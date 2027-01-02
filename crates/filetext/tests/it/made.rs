//! Files written byte by byte, so that each trap is one that a writer chose.
use std::io::Write as _;
use tokenfuse_filetext::{read, Left, Limits, Outcome, Why};

/// A card number that is in no account.
pub const CARD: &str = "4111111111111111";

pub const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const WORD: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.";

/// One entry of an archive, with what its header and the directory each say of it.
#[derive(Clone)]
pub struct Entry {
    pub there: Says,
    pub here: Says,
    pub data: Vec<u8>,
    pub after: Vec<u8>,
}

#[derive(Clone)]
pub struct Says {
    pub name: String,
    pub flags: u16,
    pub method: u16,
    pub crc: u32,
    pub packed: u32,
    pub size: u32,
    pub extra: Vec<u8>,
}

pub fn deflated(bytes: &[u8]) -> Vec<u8> {
    let mut to = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    to.write_all(bytes).unwrap();
    to.finish().unwrap()
}

impl Entry {
    fn of(name: &str, method: u16, bytes: &[u8]) -> Entry {
        let data = if method == 8 {
            deflated(bytes)
        } else {
            bytes.to_vec()
        };
        let says = Says {
            name: name.to_string(),
            flags: 0,
            method,
            crc: crc32fast::hash(bytes),
            packed: data.len() as u32,
            size: bytes.len() as u32,
            extra: Vec::new(),
        };
        Entry {
            there: says.clone(),
            here: says,
            data,
            after: Vec::new(),
        }
    }

    pub fn packed(name: &str, bytes: impl AsRef<[u8]>) -> Entry {
        Entry::of(name, 8, bytes.as_ref())
    }

    pub fn stored(name: &str, bytes: impl AsRef<[u8]>) -> Entry {
        Entry::of(name, 0, bytes.as_ref())
    }

    /// As a writer makes it that learns the sizes after the bytes are out.
    pub fn with_descriptor(mut self, marked: bool) -> Entry {
        let says = self.there.clone();
        self.there.flags |= 8;
        self.here.flags |= 8;
        (self.here.crc, self.here.packed, self.here.size) = (0, 0, 0);
        if marked {
            self.after.extend(b"PK\x07\x08");
        }
        for number in [says.crc, says.packed, says.size] {
            self.after.extend(number.to_le_bytes());
        }
        self
    }
}

impl Says {
    fn write(&self, to: &mut Vec<u8>) {
        for number in [20, self.flags, self.method, 0, 0x21] {
            to.extend(number.to_le_bytes());
        }
        for number in [self.crc, self.packed, self.size] {
            to.extend(number.to_le_bytes());
        }
        to.extend((self.name.len() as u16).to_le_bytes());
        to.extend((self.extra.len() as u16).to_le_bytes());
    }
}

/// An archive of these entries, with `between` in front of its directory.
pub fn archive_with(entries: &[Entry], between: &[u8], comment: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut directory = Vec::new();
    for entry in entries {
        let at = out.len() as u32;
        out.extend(b"PK\x03\x04");
        entry.here.write(&mut out);
        out.extend(entry.here.name.as_bytes());
        out.extend(&entry.here.extra);
        out.extend(&entry.data);
        out.extend(&entry.after);
        directory.extend(b"PK\x01\x02\x14\0");
        entry.there.write(&mut directory);
        directory.extend([0; 10]);
        directory.extend(at.to_le_bytes());
        directory.extend(entry.there.name.as_bytes());
        directory.extend(&entry.there.extra);
    }
    out.extend(between);
    let at = out.len() as u32;
    out.extend(&directory);
    out.extend(b"PK\x05\x06\0\0\0\0");
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((directory.len() as u32).to_le_bytes());
    out.extend(at.to_le_bytes());
    out.extend((comment.len() as u16).to_le_bytes());
    out.extend(comment);
    out
}

pub fn archive(entries: &[Entry]) -> Vec<u8> {
    archive_with(entries, b"", b"")
}

/// A document of Word: its body, and parts beside it that say what they are.
pub struct Doc {
    pub document: String,
    /// The name, the kind and the bytes.
    pub parts: Vec<(String, String, Vec<u8>)>,
    pub main_kind: String,
    /// What its parts are, and which of them is the document.
    pub types: fn(String) -> String,
    pub leads: fn(String) -> String,
}

/// An element that holds `inside` in the vocabulary of Word.
pub fn part(root: &str, inside: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n\
         <w:{root} xmlns:w=\"{W}\">{inside}</w:{root}>"
    )
}

pub fn run(text: &str) -> String {
    format!("<w:r><w:t xml:space=\"preserve\">{text}</w:t></w:r>")
}

pub fn paragraph(inside: &str) -> String {
    format!("<w:p>{inside}</w:p>")
}

impl Doc {
    /// A document with these paragraphs in its body.
    pub fn of(body: &str) -> Doc {
        Doc {
            document: part("document", &format!("<w:body>{body}</w:body>")),
            parts: Vec::new(),
            main_kind: format!("{WORD}document.main+xml"),
            types: |types| types,
            leads: |leads| leads,
        }
    }

    pub fn with(mut self, name: &str, kind: &str, bytes: impl AsRef<[u8]>) -> Doc {
        let kind = kind.replace("WORD.", WORD);
        self.parts
            .push((name.to_string(), kind, bytes.as_ref().to_vec()));
        self
    }

    pub fn entries(&self) -> Vec<Entry> {
        let mut kinds = format!(
            "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
             <Override PartName=\"/word/document.xml\" ContentType=\"{}\"/>",
            self.main_kind
        );
        for (name, kind, _) in self.parts.iter().filter(|(_, kind, _)| !kind.is_empty()) {
            kinds += &format!("<Override PartName=\"/{name}\" ContentType=\"{kind}\"/>");
        }
        let types = format!(
            "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">{kinds}</Types>"
        );
        let leads = "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
             <Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>\
             </Relationships>";
        let mut entries = vec![
            Entry::packed("[Content_Types].xml", (self.types)(types)),
            Entry::packed("_rels/.rels", (self.leads)(leads.to_string())),
            Entry::packed("word/document.xml", &self.document),
        ];
        let more = self.parts.iter();
        entries.extend(more.map(|(name, _, bytes)| Entry::packed(name, bytes)));
        entries
    }

    pub fn bytes(&self) -> Vec<u8> {
        archive(&self.entries())
    }
}

pub fn outcome(bytes: &[u8]) -> Outcome {
    read(bytes, &Limits::default(), &mut Left::default())
}

/// The texts of a file that is read.
pub fn texts(bytes: &[u8]) -> Vec<String> {
    match outcome(bytes) {
        Outcome::Read { texts, .. } => texts,
        Outcome::Unread(why) => panic!("not read: {why:?}"),
    }
}

pub fn why(bytes: &[u8]) -> Option<Why> {
    match outcome(bytes) {
        Outcome::Read { .. } => None,
        Outcome::Unread(why) => Some(why),
    }
}

/// Whether a number stands in one of the texts, as a scanner would see it: its digits with
/// at most one space between them.
pub fn holds(texts: &[String], number: &str) -> bool {
    texts
        .iter()
        .any(|text| text.replace(' ', "").contains(number))
}
