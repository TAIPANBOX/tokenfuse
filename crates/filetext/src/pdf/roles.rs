//! What each stream of a file is for.
//!
//! It is told by the key under which anything refers to it, wherever that is, and by what
//! its dictionary says. A stream that has no role from this list may hold a text that
//! nobody would have looked at, and then the file is not read. What is drawn is read,
//! whatever else it is used for.
use super::file::{File, Placed};
use super::object::Object;
use crate::Why;
use std::collections::{BTreeSet, HashMap};

/// What is no part of a page and may hold or make a text of its own.
const OF_THEIR_OWN: [&[u8]; 5] = [b"JS", b"JavaScript", b"XFA", b"EF", b"RichMediaContent"];

/// The key under which something stands, or the object that holds it at its top, whose own
/// keys are those under which it is referred to.
#[derive(Clone, Copy)]
enum Key<'f> {
    Named(&'f [u8]),
    Of(u32),
    Nothing,
}

/// Which object, under which key, and what the dictionary of that key stands under.
type Refers<'f> = (u32, Key<'f>, Key<'f>);

#[derive(Default)]
pub(super) struct Roles {
    /// The parts of pages, each of which must have been read at the end.
    pub pages: BTreeSet<u32>,
    /// What is drawn from a page or by itself.
    pub forms: BTreeSet<u32>,
    pub metadata: BTreeSet<u32>,
    pub pictures: bool,
}

/// What a stream is used for where it is referred to.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Use {
    Page,
    /// The drawing of a letter.
    Drawing,
    Letters,
    Metadata,
    /// Numbers that a page is drawn with, and never text.
    Data,
    Picture,
    /// Its dictionary says it.
    AsItSays,
}

/// What the keys say under which something stands.
#[derive(Clone, Default)]
struct Under {
    /// That it is a list of the drawings of letters.
    drawings: bool,
    /// That it is a list of what a page may draw, by names that say nothing.
    resources: bool,
    uses: BTreeSet<Use>,
}

impl Under {
    fn add(&mut self, key: &[u8]) {
        self.drawings |= key == b"CharProcs";
        self.resources |= matches!(key, b"XObject" | b"Pattern" | b"Shading");
        self.uses.insert(by_key(key));
    }
}

pub(super) fn of(file: &File<'_>) -> Result<Roles, Why> {
    let mut all: Vec<Refers<'_>> = Vec::new();
    for (number, placed) in &file.objects {
        walk(file, &placed.what, Key::Of(*number), Key::Nothing, &mut all)?;
    }
    for says in &file.trailers {
        for (key, value) in says.pairs() {
            walk(file, value, Key::Named(key), Key::Nothing, &mut all)?;
        }
    }
    // What an object is referred to as, which is what its own references are then under.
    let mut named: HashMap<u32, Under> = HashMap::new();
    for (to, key, _) in &all {
        if let Key::Named(key) = key {
            named.entry(*to).or_default().add(key);
        }
    }
    let under = |key: &Key<'_>| match key {
        Key::Named(key) => {
            let mut under = Under::default();
            under.add(key);
            under
        }
        Key::Of(number) => named.get(number).cloned().unwrap_or_default(),
        Key::Nothing => Under::default(),
    };
    let mut uses: HashMap<u32, BTreeSet<Use>> = HashMap::new();
    for (to, key, outer) in &all {
        let this = uses.entry(*to).or_default();
        let outer = under(outer);
        if outer.drawings {
            this.insert(Use::Drawing);
        } else if outer.resources {
            this.insert(Use::AsItSays);
        } else {
            this.extend(under(key).uses);
        }
    }

    let mut roles = Roles::default();
    for (number, placed) in &file.objects {
        if placed.stream.is_none() {
            continue;
        }
        let uses = uses.remove(number).unwrap_or_default();
        role(file, *number, placed, &uses, &mut roles)?;
    }
    Ok(roles)
}

fn by_key(key: &[u8]) -> Use {
    match key {
        b"Contents" => Use::Page,
        b"ToUnicode" => Use::Letters,
        b"Metadata" => Use::Metadata,
        b"FontFile" | b"FontFile2" | b"FontFile3" | b"CIDToGIDMap" | b"CIDSet" | b"ICCBased"
        | b"Indexed" | b"DestOutputProfile" => Use::Data,
        b"SMask" | b"Mask" | b"Thumb" | b"Image" => Use::Picture,
        _ => Use::AsItSays,
    }
}

fn role(
    file: &File<'_>,
    number: u32,
    placed: &Placed<'_>,
    uses: &BTreeSet<Use>,
    roles: &mut Roles,
) -> Result<(), Why> {
    let says = placed.what.dict().ok_or(Why::Layout)?;
    let is = |key: &str, name: &str| {
        let here = says.get(key).map(|here| file.at(here));
        here.and_then(Object::name) == Some(name.as_bytes())
    };
    let is_image = is("Subtype", "Image");
    let is_form = is("Subtype", "Form") || says.get("PatternType").is_some();
    if uses.contains(&Use::Page) {
        roles.pages.insert(number);
    }
    if is_form || uses.contains(&Use::Drawing) {
        roles.forms.insert(number);
    }
    if file.structure.contains(&number) {
        return Ok(());
    }
    let is_metadata = is("Type", "Metadata");
    let is_data = ["FunctionType", "HalftoneType", "ShadingType"]
        .iter()
        .any(|key| says.get(key).is_some());
    let by_itself = is_image || is_form || is_metadata || is_data;
    if is("Type", "EmbeddedFile") || (uses.is_empty() && !by_itself) {
        return Err(Why::Part);
    }
    for of in uses {
        let fits = match of {
            Use::Page | Use::Drawing | Use::Letters | Use::Metadata | Use::Data => true,
            Use::Picture => is_image,
            Use::AsItSays => by_itself,
        };
        if !fits {
            return Err(Why::Part);
        }
    }
    if is_metadata || uses.contains(&Use::Metadata) {
        roles.metadata.insert(number);
    }
    roles.pictures |= is_image && !uses.contains(&Use::Page);
    roles.pictures |= says.get("ShadingType").is_some();
    Ok(())
}

/// Find each reference in an object. Lists say nothing, but for those that begin with the
/// name of what they are.
fn walk<'f>(
    file: &File<'_>,
    object: &'f Object,
    key: Key<'f>,
    outer: Key<'f>,
    all: &mut Vec<Refers<'f>>,
) -> Result<(), Why> {
    match object {
        Object::Ref(number, generation) => {
            if !file.leads(*number, *generation) {
                return Err(Why::Layout);
            }
            all.push((*number, key, outer));
        }
        Object::Array(items) => {
            let key = match items.first() {
                Some(Object::Name(name)) if matches!(name.as_slice(), b"ICCBased" | b"Indexed") => {
                    Key::Named(name)
                }
                _ => key,
            };
            for item in items {
                walk(file, item, key, outer, all)?;
            }
        }
        Object::Dict(says) => {
            for (name, value) in says.pairs() {
                let is_empty = matches!(file.at(value), Object::Null);
                if !is_empty && OF_THEIR_OWN.contains(&name.as_slice()) {
                    return Err(Why::Part);
                }
                walk(file, value, Key::Named(name), key, all)?;
            }
        }
        _ => {}
    }
    Ok(())
}
