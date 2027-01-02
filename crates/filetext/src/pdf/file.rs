//! A PDF as a file in which every byte has one meaning.
//!
//! Some readers go by the tables at its end and some look for its objects from its
//! beginning on, and those that find an error try the other way. So both must give the same:
//! the file is read from its first byte to its last, and what is found must be what the
//! tables name, each object once.
use super::filter;
use super::object::{is_space, Dict, Object, Token, Words};
use crate::{Left, Limits, Why};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// An object, and the bytes after it when it is a stream.
pub(super) struct Placed<'a> {
    pub what: Object,
    pub stream: Option<&'a [u8]>,
    generation: u16,
    /// Where it begins. `None` when it is packed in a stream.
    at: Option<usize>,
}

pub(super) struct File<'a> {
    pub objects: BTreeMap<u32, Placed<'a>>,
    /// What the tables say beside their rows.
    pub trailers: Vec<Dict>,
    pub comments: Vec<u8>,
    /// The streams that hold objects or tables, or say where the first page is.
    pub structure: BTreeSet<u32>,
}

/// Where a table says that an object is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Nowhere,
    At(usize, u16),
    /// The number of the stream it is in, and its index there.
    Packed(u32, usize),
}

/// One table, with the trailer after it.
struct Table {
    at: usize,
    ends: usize,
    rows: Vec<(u32, Place)>,
    says: Dict,
}

const MOST_TABLES: usize = 64;
const TAIL: &[u8] = b"startxref";
const END: &[u8] = b"%%EOF";

fn must(holds: bool) -> Result<(), Why> {
    if holds {
        Ok(())
    } else {
        Err(Why::Layout)
    }
}

pub(super) fn has(bytes: &[u8], few: &[u8]) -> bool {
    bytes.windows(few.len()).any(|here| here == few)
}

/// How an object is found by its number while its file is still being read.
type Places = HashMap<u32, Place>;

/// An object with its number, from its first byte on.
struct Found<'a> {
    number: u32,
    placed: Placed<'a>,
}

fn found<'a>(words: &mut Words<'a>, places: &Places) -> Result<Found<'a>, Why> {
    let at = words.at;
    let number = u32::try_from(words.size()?).map_err(|_| Why::Layout)?;
    let generation = u16::try_from(words.size()?).map_err(|_| Why::Layout)?;
    words.word(b"obj")?;
    let begins = words.token()?;
    let what = words.object(begins)?;
    let mut stream = None;
    match words.token()? {
        Token::Word(b"endobj") => {}
        Token::Word(b"stream") => {
            let says = what.dict().ok_or(Why::Layout)?;
            let length = match says.get("Length") {
                Some(Object::Ref(number, generation)) => {
                    length_at(words.bytes, places, *number, *generation)?
                }
                Some(length) => length.size().ok_or(Why::Layout)?,
                None => return Err(Why::Layout),
            };
            stream = Some(bytes_of_stream(words, length)?);
            words.word(b"endobj")?;
        }
        _ => return Err(Why::Layout),
    }
    let placed = Placed {
        what,
        stream,
        generation,
        at: Some(at),
    };
    Ok(Found { number, placed })
}

/// The length of a stream that was not known before it was written.
fn length_at(bytes: &[u8], places: &Places, number: u32, generation: u16) -> Result<usize, Why> {
    let Some(Place::At(at, here)) = places.get(&number) else {
        return Err(Why::Layout);
    };
    must(*here == generation)?;
    let mut words = Words::new(bytes, false, 1, Why::Layout);
    words.at = *at;
    must(words.size()? == usize::try_from(number).unwrap_or(usize::MAX))?;
    must(words.size()? == usize::from(generation))?;
    words.word(b"obj")?;
    let length = words.size()?;
    words.word(b"endobj")?;
    Ok(length)
}

/// As many bytes as a stream says it has, with nothing but the end of a line before its end.
fn bytes_of_stream<'a>(words: &mut Words<'a>, length: usize) -> Result<&'a [u8], Why> {
    if words.must(b"\r\n").is_err() {
        words.must(b"\n")?;
    }
    let (bytes, _) = words.rest().split_at_checked(length).ok_or(Why::Layout)?;
    // Who looks for its end finds it sooner.
    must(!has(bytes, b"endstream"))?;
    words.at = words.at.saturating_add(length);
    let _ = words.must(b"\r");
    let _ = words.must(b"\n");
    words.must(b"endstream")?;
    Ok(bytes)
}

/// A row of a table: where, which generation, and whether it is in use. Its length is kept
/// by every writer, and the last two bytes end a line.
fn row(words: &mut Words<'_>) -> Result<Place, Why> {
    let (row, _) = words.rest().split_at_checked(18).ok_or(Why::Layout)?;
    let number = |from: usize, to: usize| {
        let digits = row
            .get(from..to)
            .filter(|d| d.iter().all(u8::is_ascii_digit));
        let digits = digits.and_then(|d| std::str::from_utf8(d).ok());
        digits
            .and_then(|d| d.parse::<u64>().ok())
            .ok_or(Why::Layout)
    };
    let (at, generation) = (number(0, 10)?, number(11, 16)?);
    must(row.get(10) == Some(&b' ') && row.get(16) == Some(&b' '))?;
    words.at = words.at.saturating_add(18);
    let ends = words.rest().iter().take(2);
    let ends = ends
        .take_while(|byte| matches!(byte, b' ' | b'\r' | b'\n'))
        .count();
    must(ends > 0)?;
    words.at = words.at.saturating_add(ends);
    match row.get(17) {
        Some(b'f') => Ok(Place::Nowhere),
        Some(b'n') => Ok(Place::At(
            usize::try_from(at).map_err(|_| Why::Layout)?,
            u16::try_from(generation).map_err(|_| Why::Layout)?,
        )),
        _ => Err(Why::Layout),
    }
}

/// The table that begins at `at`, in either of the two forms it has.
fn table(bytes: &[u8], at: usize, limits: &Limits, left: &mut Left) -> Result<Table, Why> {
    let nodes = usize::try_from(limits.nodes).unwrap_or(usize::MAX);
    let mut words = Words::new(bytes, true, nodes, Why::Layout);
    words.at = at;
    words.white();
    let at = words.at;
    must(at < bytes.len())?;
    if words.rest().first().is_some_and(u8::is_ascii_digit) {
        let found = found(&mut words, &Places::new())?;
        let rows = packed_rows(&found.placed, limits, left)?;
        let Object::Dict(says) = found.placed.what else {
            return Err(Why::Layout);
        };
        return Ok(Table {
            at,
            ends: words.at,
            rows,
            says,
        });
    }
    words.word(b"xref")?;
    let mut rows = Vec::new();
    loop {
        let first = match words.token()? {
            Token::Word(b"trailer") => break,
            Token::Value(first) => first.size().ok_or(Why::Layout)?,
            _ => return Err(Why::Layout),
        };
        let many = words.size()?;
        words.white();
        for step in 0..many {
            let number = first.checked_add(step).and_then(|n| u32::try_from(n).ok());
            rows.push((number.ok_or(Why::Layout)?, row(&mut words)?));
        }
    }
    let begins = words.token()?;
    let Object::Dict(says) = words.object(begins)? else {
        return Err(Why::Layout);
    };
    // A comment here is one that nothing would read.
    must(words.said.is_empty())?;
    Ok(Table {
        at,
        ends: words.at,
        rows,
        says,
    })
}

/// The rows of a table that is a stream.
fn packed_rows(
    stream: &Placed<'_>,
    limits: &Limits,
    left: &mut Left,
) -> Result<Vec<(u32, Place)>, Why> {
    let says = stream.what.dict().ok_or(Why::Layout)?;
    must(says.says("Type", "XRef"))?;
    let sizes = |key: &str| {
        let sizes = says.get(key).and_then(Object::array);
        sizes.map(|all| all.iter().map(Object::size).collect::<Option<Vec<_>>>())
    };
    let widths = sizes("W").flatten().ok_or(Why::Layout)?;
    let [of_kind, of_place, of_more] = widths.as_slice() else {
        return Err(Why::Layout);
    };
    must(widths.iter().all(|width| *width <= 8) && *of_place > 0)?;
    let size = says.get("Size").and_then(Object::size).ok_or(Why::Layout)?;
    let index = match sizes("Index") {
        Some(index) => index.ok_or(Why::Layout)?,
        None => vec![0, size],
    };
    // Nothing of the file is known yet, so what its dictionary says stands in it.
    let bytes = filter::unpacked(&File::empty(), stream, limits, &mut left.parts)?;
    let mut rest = bytes.as_slice();
    let mut next = |width: usize| {
        let (field, after) = rest.split_at_checked(width).ok_or(Why::Layout)?;
        rest = after;
        let more = |so_far: u64, byte: &u8| so_far.wrapping_shl(8) | u64::from(*byte);
        usize::try_from(field.iter().fold(0, more)).map_err(|_| Why::Layout)
    };
    let mut rows = Vec::new();
    for pair in index.chunks(2) {
        let [first, many] = pair else {
            return Err(Why::Layout);
        };
        for step in 0..*many {
            let kind = if *of_kind == 0 { 1 } else { next(*of_kind)? };
            let (place, more) = (next(*of_place)?, next(*of_more)?);
            let place = match kind {
                0 => Place::Nowhere,
                1 => Place::At(place, u16::try_from(more).map_err(|_| Why::Layout)?),
                2 => Place::Packed(u32::try_from(place).map_err(|_| Why::Layout)?, more),
                _ => return Err(Why::Layout),
            };
            let number = first.checked_add(step).and_then(|n| u32::try_from(n).ok());
            rows.push((number.ok_or(Why::Layout)?, place));
        }
    }
    must(rest.is_empty())?;
    Ok(rows)
}

/// All tables from the one that the end of the file names, the newest first, and where they
/// say that each object is.
fn tables(
    bytes: &[u8],
    begins: usize,
    limits: &Limits,
    left: &mut Left,
) -> Result<(Vec<Table>, Places), Why> {
    let mut all: Vec<Table> = Vec::new();
    let mut places = Places::new();
    let mut next = Some(begins);
    while let Some(at) = next {
        let of = |says: &Dict, key: &str| match says.get(key) {
            None => Ok(None),
            Some(at) => at.size().map(Some).ok_or(Why::Layout),
        };
        let newest = table(bytes, at, limits, left)?;
        next = of(&newest.says, "Prev")?;
        let mut group = vec![newest];
        // A table for older readers, and beside it one of the objects that it calls free.
        let beside = group
            .first()
            .and_then(|table| of(&table.says, "XRefStm").transpose());
        if let Some(beside) = beside.transpose()? {
            let beside = table(bytes, beside, limits, left)?;
            must(
                beside
                    .says
                    .get("Prev")
                    .is_none_or(|_| of(&beside.says, "Prev") == Ok(next)),
            )?;
            group.push(beside);
        }
        let mut here = Places::new();
        for (number, place) in group.iter().flat_map(|table| &table.rows) {
            let before = here.get(number).copied();
            match before {
                Some(before) if before != Place::Nowhere => {
                    must(*place == Place::Nowhere || *place == before)?;
                }
                _ => {
                    here.insert(*number, *place);
                }
            }
        }
        for (number, place) in here {
            match places.get(&number) {
                None => {
                    places.insert(number, place);
                }
                // It was there and is there no more, or is elsewhere now.
                Some(newer) if place != Place::Nowhere && *newer != place => {
                    return Err(Why::Revised);
                }
                Some(_) => {}
            }
        }
        for table in group {
            if table.says.get("Encrypt").is_some() {
                return Err(Why::Encrypted);
            }
            must(all.len() < MOST_TABLES && all.iter().all(|other| other.at != table.at))?;
            all.push(table);
        }
    }
    places.retain(|_, place| *place != Place::Nowhere);
    Ok((all, places))
}

/// The number between the mark before the end of a file and the end itself.
fn tail(words: &mut Words<'_>) -> Result<usize, Why> {
    words.must(TAIL)?;
    words.white();
    let at = words.size()?;
    words.white();
    words.must(END)?;
    must(words.rest().first().is_none_or(|byte| is_space(*byte)))?;
    Ok(at)
}

impl<'a> File<'a> {
    fn empty() -> File<'a> {
        File {
            objects: BTreeMap::new(),
            trailers: Vec::new(),
            comments: Vec::new(),
            structure: BTreeSet::new(),
        }
    }

    pub fn read(bytes: &'a [u8], limits: &Limits, left: &mut Left) -> Result<File<'a>, Why> {
        let (_, after) = bytes.split_at_checked(1).ok_or(Why::Layout)?;
        must(!has(after, crate::PDF))?;
        let last = bytes.windows(TAIL.len()).rposition(|few| few == TAIL);
        let nodes = usize::try_from(limits.nodes).unwrap_or(usize::MAX);
        let mut words = Words::new(bytes, true, nodes, Why::Layout);
        words.at = last.ok_or(Why::Layout)?;
        let begins = tail(&mut words)?;
        must(words.rest().iter().all(|byte| is_space(*byte)))?;
        let (tables, mut places) = tables(bytes, begins, limits, left)?;
        let newest = tables.first().and_then(|table| table.says.get("Size"));
        let size = newest.and_then(Object::size).ok_or(Why::Layout)?;
        must(
            places
                .keys()
                .all(|n| usize::try_from(*n).is_ok_and(|n| n < size)),
        )?;

        let mut file = File::empty();
        words.at = 0;
        words.must(crate::PDF)?;
        must(
            matches!(words.rest(), [b'1'..=b'2', b'.', b'0'..=b'9', after, ..] if is_space(*after)),
        )?;
        words.at = words.at.saturating_add(3);
        let mut ended = false;
        loop {
            words.blank();
            let at = words.at;
            match words.rest() {
                [] => break,
                [b'0'..=b'9', ..] => {
                    let found = found(&mut words, &places)?;
                    let place = places.remove(&found.number);
                    let is_table = tables.iter().any(|table| table.at == at);
                    if is_table {
                        file.structure.insert(found.number);
                    }
                    match place {
                        Some(Place::At(from, generation)) => {
                            let before = bytes.get(from..at).ok_or(Why::Layout)?;
                            must(generation == found.placed.generation)?;
                            must(before.iter().all(|byte| is_space(*byte)))?;
                        }
                        // A table need not name itself.
                        None => must(is_table)?,
                        _ => return Err(Why::Layout),
                    }
                    must(file.objects.insert(found.number, found.placed).is_none())?;
                    ended = false;
                }
                [b's', ..] => {
                    tail(&mut words)?;
                    ended = true;
                }
                _ => {
                    let table = tables.iter().find(|table| table.at == at);
                    words.at = table.ok_or(Why::Layout)?.ends;
                    ended = false;
                }
            }
        }
        must(ended)?;
        file.unpack(&mut places, &mut words.nodes, limits, left)?;
        must(places.is_empty())?;
        file.trailers = tables.into_iter().map(|table| table.says).collect();
        file.comments.append(&mut words.said);
        file.hints();
        Ok(file)
    }

    /// Add the objects that are packed in streams.
    fn unpack(
        &mut self,
        places: &mut Places,
        nodes: &mut usize,
        limits: &Limits,
        left: &mut Left,
    ) -> Result<(), Why> {
        let is_pack = |placed: &Placed<'_>| {
            let says = placed.what.dict().filter(|_| placed.stream.is_some());
            says.is_some_and(|says| says.says("Type", "ObjStm"))
        };
        let packs = self.objects.iter().filter(|(_, placed)| is_pack(placed));
        let packs: Vec<u32> = packs.map(|(number, _)| *number).collect();
        for pack in packs {
            let stream = self.objects.get(&pack).ok_or(Why::Layout)?;
            let bytes = filter::unpacked(self, stream, limits, &mut left.parts)?;
            let size = |key: &str| {
                let size = stream.what.dict().and_then(|says| says.get(key));
                size.and_then(|size| self.at(size).size())
                    .ok_or(Why::Layout)
            };
            let (many, first) = (size("N")?, size("First")?);
            let mut words = Words::new(&bytes, true, *nodes, Why::Layout);
            let mut heads = Vec::new();
            for _ in 0..many {
                heads.push((words.size()?, words.size()?));
            }
            must(words.at <= first)?;
            let mut inside = Vec::new();
            for (index, (number, at)) in heads.into_iter().enumerate() {
                let at = at.checked_add(first).ok_or(Why::Layout)?;
                // Nothing but white space stands between the end of the last one and it.
                let between = bytes.get(words.at..at).ok_or(Why::Layout)?;
                must(between.iter().all(|byte| is_space(*byte)))?;
                words.at = at;
                let begins = words.token()?;
                let what = words.object(begins)?;
                let number = u32::try_from(number).map_err(|_| Why::Layout)?;
                must(places.remove(&number) == Some(Place::Packed(pack, index)))?;
                inside.push((number, what));
            }
            words.blank();
            must(words.rest().is_empty())?;
            *nodes = words.nodes;
            self.comments.append(&mut words.said);
            self.structure.insert(pack);
            for (number, what) in inside {
                let placed = Placed {
                    what,
                    stream: None,
                    generation: 0,
                    at: None,
                };
                must(self.objects.insert(number, placed).is_none())?;
            }
        }
        Ok(())
    }

    /// The stream that says where the parts of the first page are. Nothing refers to it: the
    /// first object of the file says at which byte it begins.
    fn hints(&mut self) {
        let firsts = self
            .objects
            .values()
            .filter_map(|placed| placed.what.dict());
        let places = firsts
            .filter(|says| says.get("Linearized").is_some())
            .filter_map(|says| says.get("H").and_then(Object::array))
            .flat_map(|places| places.iter().step_by(2).filter_map(Object::size))
            .take(2);
        let places: Vec<usize> = places.collect();
        let begins = |placed: &Placed<'_>| placed.at.is_some_and(|at| places.contains(&at));
        let streams = self.objects.iter().filter(|(_, placed)| {
            let says = placed.what.dict().filter(|_| placed.stream.is_some());
            begins(placed) && says.is_some_and(|says| says.get("S").is_some())
        });
        let numbers: Vec<u32> = streams.map(|(number, _)| *number).collect();
        self.structure.extend(numbers);
    }

    /// What stands here, or what is referred to here. Nothing is null.
    pub fn at<'f>(&'f self, object: &'f Object) -> &'f Object {
        let mut here = object;
        // A reference to a reference is rare, and one that leads to itself is none.
        for _ in 0..8 {
            let Object::Ref(number, _) = here else {
                return here;
            };
            let Some(placed) = self.objects.get(number) else {
                return &Object::Null;
            };
            here = &placed.what;
        }
        &Object::Null
    }

    /// The number of what is referred to here.
    pub fn number(&self, object: &Object) -> Option<u32> {
        let mut number = None;
        let mut here = object;
        for _ in 0..8 {
            let Object::Ref(next, _) = here else {
                break;
            };
            number = Some(*next);
            here = &self.objects.get(next)?.what;
        }
        number
    }

    /// Whether a reference leads to an object of its generation, or to none.
    pub fn leads(&self, number: u32, generation: u16) -> bool {
        let to = self.objects.get(&number);
        to.is_none_or(|to| to.generation == generation)
    }

    /// The dictionary under a key, here or elsewhere.
    pub fn dict<'f>(&'f self, of: &'f Dict, key: &str) -> Option<&'f Dict> {
        self.at(of.get(key)?).dict()
    }
}
