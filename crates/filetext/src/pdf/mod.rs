//! A PDF, read when every byte of it is understood.
//!
//! - `file`: its bytes as objects, each where the tables say that it is, and nothing else;
//! - `roles`: what each of its streams is for, from a closed list;
//! - `content`, with `font` and `letters`: what its pages show;
//! - `text`: the readings that are given.
mod content;
mod file;
mod filter;
mod font;
mod letters;
mod object;
mod roles;
mod text;

use crate::{take, zip, Kind, Left, Limits, Outcome, Pictures, Why};
use content::{Reader, Resources};
use file::File;
use object::{Dict, Object};
use std::collections::BTreeSet;

pub(crate) fn read(bytes: &[u8], limits: &Limits, left: &mut Left) -> Result<Outcome, Why> {
    if is_archive(bytes) {
        return Err(Why::Archive);
    }
    let file = File::read(bytes, limits, left)?;
    let roles = roles::of(&file)?;
    let mut pages = text::Pages::default();
    let mut beside = beside(&file);

    let mut reader = Reader::new(&file, limits, left);
    for placed in file
        .objects
        .values()
        .filter(|placed| placed.stream.is_none())
    {
        let Some(says) = placed.what.dict() else {
            continue;
        };
        let parts = parts(&file, says)?;
        if parts.is_empty() {
            continue;
        }
        let resources = Resources {
            own: inherited(&file, says)?,
            outer: None,
        };
        let drawing = reader.page(&parts, resources)?;
        beside += &drawing.beside;
        pages.add(&drawing, limits)?;
    }
    // What the letters of a font draw has the resources of the font.
    let fonts = file
        .objects
        .values()
        .filter_map(|placed| placed.what.dict());
    for (says, drawings) in fonts.filter_map(|says| Some((says, file.dict(says, "CharProcs")?))) {
        for (_, drawing) in drawings.pairs() {
            let Some(number) = file.number(drawing) else {
                continue;
            };
            if reader.read.contains(&number) {
                continue;
            }
            let drawing = reader.form(number, file.dict(says, "Resources"))?;
            beside += &drawing.beside;
            pages.add(&drawing, limits)?;
        }
    }
    for number in &roles.forms {
        if !reader.read.contains(number) {
            let drawing = reader.form(*number, None)?;
            beside += &drawing.beside;
            pages.add(&drawing, limits)?;
        }
    }
    // A part of a page that no page was found to have.
    if !roles.pages.is_subset(&reader.read) {
        return Err(Why::Content);
    }
    for number in &roles.metadata {
        let bytes = reader.unpacked(*number)?;
        beside += &metadata(&bytes, limits, reader.left)?;
    }
    let pictures = roles.pictures || reader.pictures;
    let has_words = pages.has_words;
    if beside.len() > limits.text {
        return Err(Why::TooLarge);
    }
    let texts: Vec<String> = pages.texts().chain([beside]).collect();
    for text in &texts {
        take(&mut left.texts, text.len())?;
    }
    Ok(Outcome::Read {
        kind: Kind::Pdf,
        texts,
        pictures: match (pictures, has_words) {
            (false, _) => Pictures::None,
            (true, true) => Pictures::Some,
            (true, false) => Pictures::Only,
        },
    })
}

/// Whether a reader of archives would find one here. Such a reader goes by the directory at
/// the end, or by the header of each entry wherever it stands, and a comment or a stream
/// that is not packed has room for both. An entry that can be unpacked names one of some
/// twenty ways to do it, so the second byte of that number is zero, which keeps the bytes
/// of a picture from being taken for one.
fn is_archive(bytes: &[u8]) -> bool {
    let entry = |few: &[u8]| few.starts_with(zip::LOCAL) && few.get(9) == Some(&0);
    bytes.windows(10).any(entry) || (file::has(bytes, zip::DIRECTORY) && file::has(bytes, zip::END))
}

/// The streams that a page is drawn by, in their order.
fn parts(file: &File<'_>, says: &Dict) -> Result<Vec<u32>, Why> {
    let Some(contents) = says.get("Contents") else {
        return Ok(Vec::new());
    };
    let is_stream = |number: &u32| {
        let placed = file.objects.get(number);
        placed.is_some_and(|placed| placed.stream.is_some())
    };
    match file.at(contents) {
        // A note has a text there.
        Object::Text(_) | Object::Null => Ok(Vec::new()),
        Object::Array(each) => {
            let each = each.iter().filter(|one| *file.at(one) != Object::Null);
            let each = each.map(|one| file.number(one).filter(is_stream));
            each.collect::<Option<_>>().ok_or(Why::Content)
        }
        _ => {
            let number = file.number(contents).filter(is_stream);
            number.map(|number| vec![number]).ok_or(Why::Content)
        }
    }
}

/// What a page has to draw with: its own, or that of the list it is in.
fn inherited<'f>(file: &'f File<'_>, page: &'f Dict) -> Result<Option<&'f Dict>, Why> {
    const DEEP: usize = 64;
    let mut here = page;
    for _ in 0..DEEP {
        if let Some(own) = here.get("Resources") {
            return Ok(file.at(own).dict());
        }
        match file.dict(here, "Parent") {
            Some(parent) => here = parent,
            None => return Ok(None),
        }
    }
    Err(Why::Layout)
}

/// What a file says beside its pages: each text in it, and each name once.
fn beside(file: &File<'_>) -> String {
    let mut all = String::new();
    let mut names = BTreeSet::new();
    let objects = file.objects.values().map(|placed| &placed.what);
    for object in objects {
        text::within(&mut all, object);
        named(object, &mut names);
    }
    for (key, value) in file.trailers.iter().flat_map(Dict::pairs) {
        text::within(&mut all, value);
        names.insert(key.as_slice());
        named(value, &mut names);
    }
    for name in names {
        text::line(&mut all, name);
    }
    text::line(&mut all, &file.comments);
    all
}

fn named<'f>(object: &'f Object, names: &mut BTreeSet<&'f [u8]>) {
    match object {
        Object::Name(name) => drop(names.insert(name)),
        Object::Array(items) => items.iter().for_each(|item| named(item, names)),
        Object::Dict(says) => says.pairs().for_each(|(key, value)| {
            names.insert(key);
            named(value, names);
        }),
        _ => {}
    }
}

/// What is said of a file in XML, as it stands and as a reader of XML gives it.
fn metadata(bytes: &[u8], limits: &Limits, left: &mut Left) -> Result<String, Why> {
    let mut all = text::decoded(bytes);
    let read = crate::xml::parsed(all.trim_start_matches('\u{feff}'), limits, left);
    let read = read.and_then(|parsed| crate::words::of(&parsed, false, limits));
    let read = match read {
        Ok(read) => read.texts.join("\n"),
        Err(Why::TooLarge) => return Err(Why::TooLarge),
        // Some writers fill it with anything, and all of that stands above.
        Err(_) => String::new(),
    };
    all.push('\n');
    all += &read;
    all.push('\n');
    Ok(all)
}
