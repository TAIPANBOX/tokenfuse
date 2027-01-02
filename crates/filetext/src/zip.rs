//! An archive in which every byte has one meaning.
//!
//! Readers of a zip go by the directory at its end or by the headers in front of each
//! entry, and pass over what neither names. So here both must say the same, and nothing may
//! stand between, before or after the entries.
use crate::{take, Left, Limits, Why};

pub(crate) const LOCAL: &[u8] = b"PK\x03\x04";
const DIRECTORY: &[u8] = b"PK\x01\x02";
const END: &[u8] = b"PK\x05\x06";
const DESCRIPTOR: &[u8] = b"PK\x07\x08";

/// How many bytes the end of an archive takes, which has no comment here.
const END_TAKES: usize = 22;

/// An entry is followed by its sizes, because its writer did not know them before.
const SIZES_FOLLOW: u16 = 1 << 3;
/// The name of an entry is UTF-8.
const UTF8: u16 = 1 << 11;
/// How hard the packer tried, which says nothing to a reader.
const EFFORT: u16 = 0b110;
/// Encrypted, in the old way and in the strong one.
const ENCRYPTED: u16 = 1 | 1 << 6;

#[derive(Debug)]
pub(crate) struct Entry<'a> {
    pub name: &'a str,
    /// The bytes it unpacks to, as it says.
    pub size: usize,
    packed: &'a [u8],
    deflated: bool,
    crc: u32,
    at: usize,
}

/// Bytes that are read from their beginning on.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, many: usize) -> Result<&'a [u8], Why> {
        let (taken, rest) = self.0.split_at_checked(many).ok_or(Why::Archive)?;
        self.0 = rest;
        Ok(taken)
    }

    fn two(&mut self) -> Result<u16, Why> {
        let two = self.take(2)?.try_into().map_err(|_| Why::Archive)?;
        Ok(u16::from_le_bytes(two))
    }

    fn four(&mut self) -> Result<u32, Why> {
        let four = self.take(4)?.try_into().map_err(|_| Why::Archive)?;
        Ok(u32::from_le_bytes(four))
    }

    /// A size or a place. The largest one says that the real one stands elsewhere.
    fn size(&mut self) -> Result<usize, Why> {
        match self.four()? {
            u32::MAX => Err(Why::Archive),
            size => usize::try_from(size).map_err(|_| Why::Archive),
        }
    }

    fn must(&mut self, mark: &[u8]) -> Result<(), Why> {
        must(self.take(mark.len())? == mark)
    }
}

fn must(holds: bool) -> Result<(), Why> {
    if holds {
        Ok(())
    } else {
        Err(Why::Archive)
    }
}

/// What the directory and the header in front of an entry both say of it.
#[derive(PartialEq, Eq, Clone, Copy)]
struct Says {
    flags: u16,
    method: u16,
    crc: u32,
    packed: usize,
    size: usize,
}

impl Says {
    fn read(from: &mut Bytes<'_>) -> Result<Says, Why> {
        let _needs = from.two()?;
        let flags = from.two()?;
        let method = from.two()?;
        let _when = from.four()?;
        Ok(Says {
            flags,
            method,
            crc: from.four()?,
            packed: from.size()?,
            size: from.size()?,
        })
    }
}

/// The entries of an archive, in the order they stand in it.
pub(crate) fn entries<'a>(bytes: &'a [u8], limits: &Limits) -> Result<Vec<Entry<'a>>, Why> {
    let end_at = bytes.len().checked_sub(END_TAKES).ok_or(Why::Archive)?;
    let (before, end) = bytes.split_at_checked(end_at).ok_or(Why::Archive)?;
    let mut end = Bytes(end);
    end.must(END)?;
    // One disk, which holds all of it.
    must(end.four()? == 0)?;
    let here = end.two()?;
    let many = end.two()?;
    must(here == many && many != u16::MAX)?;
    let directory_takes = end.size()?;
    let directory_at = end.size()?;
    must(end.two()? == 0)?;
    must(directory_at.checked_add(directory_takes) == Some(end_at))?;
    if usize::from(many) > limits.entries {
        return Err(Why::TooLarge);
    }
    let (files, directory) = before.split_at_checked(directory_at).ok_or(Why::Archive)?;

    let mut directory = Bytes(directory);
    let mut listed = Vec::with_capacity(usize::from(many));
    for _ in 0..many {
        listed.push(from_directory(&mut directory, files)?);
    }
    must(directory.0.is_empty() && !listed.is_empty())?;
    listed.sort_by_key(|(entry, _)| entry.at);

    // One name for two readers that see letter case differently.
    let mut names: Vec<String> = listed
        .iter()
        .map(|(entry, _)| entry.name.to_ascii_lowercase())
        .collect();
    names.sort_unstable();
    names.dedup();
    must(names.len() == listed.len())?;

    // Each begins where the last one ends, the first at the first byte.
    let ends = listed.iter().skip(1).map(|(next, _)| next.at);
    let ends: Vec<usize> = ends.chain([directory_at]).collect();
    let mut begins = 0;
    for ((entry, says), ends) in listed.iter().zip(ends) {
        must(entry.at == begins)?;
        let whole = files.get(begins..ends).ok_or(Why::Archive)?;
        follows_its_header(entry, *says, whole)?;
        begins = ends;
    }
    Ok(listed.into_iter().map(|(entry, _)| entry).collect())
}

/// The next entry of the directory, with its bytes still to be found.
fn from_directory<'a>(
    directory: &mut Bytes<'a>,
    files: &'a [u8],
) -> Result<(Entry<'a>, Says), Why> {
    directory.must(DIRECTORY)?;
    let _made_by = directory.two()?;
    let says = Says::read(directory)?;
    let name_takes = directory.two()?;
    let extra_takes = directory.two()?;
    // A comment is a text that no reader of office files shows, and disks are of no use.
    must(directory.two()? == 0 && directory.two()? == 0)?;
    let _kind = directory.take(6)?;
    let at = directory.size()?;
    let name = name(directory.take(usize::from(name_takes))?)?;
    extra(directory.take(usize::from(extra_takes))?)?;
    if says.flags & ENCRYPTED != 0 {
        return Err(Why::Encrypted);
    }
    must(says.flags & !(SIZES_FOLLOW | UTF8 | EFFORT) == 0)?;
    must(matches!(says.method, 0 | 8))?;
    // Where a stored entry ends is known to no reader that goes by its header.
    must(says.method == 8 || says.flags & SIZES_FOLLOW == 0 || says.packed == 0)?;
    must(says.method == 8 || says.packed == says.size)?;

    let mut file = Bytes(files.get(at..).ok_or(Why::Archive)?);
    file.take(26)?;
    let before = usize::from(file.two()?).checked_add(usize::from(file.two()?));
    file.take(before.ok_or(Why::Archive)?)?;
    let entry = Entry {
        name,
        size: says.size,
        packed: file.take(says.packed)?,
        deflated: says.method == 8,
        crc: says.crc,
        at,
    };
    Ok((entry, says))
}

/// Whether the header in front of an entry says what the directory does, and nothing
/// stands after its bytes.
fn follows_its_header(entry: &Entry<'_>, says: Says, whole: &[u8]) -> Result<(), Why> {
    let mut whole = Bytes(whole);
    whole.must(LOCAL)?;
    let here = Says::read(&mut whole)?;
    let later = says.flags & SIZES_FOLLOW != 0;
    let unknown = Says {
        crc: 0,
        packed: 0,
        size: 0,
        ..says
    };
    must(here == says || (later && here == unknown))?;
    let name_takes = whole.two()?;
    let extra_takes = whole.two()?;
    must(whole.take(usize::from(name_takes))? == entry.name.as_bytes())?;
    extra(whole.take(usize::from(extra_takes))?)?;
    whole.take(entry.packed.len())?;
    if later {
        if whole.0.len() == 16 {
            whole.must(DESCRIPTOR)?;
        } else {
            // A sum that is the mark is the mark to a reader that looks for one.
            must(says.crc.to_le_bytes() != *DESCRIPTOR)?;
        }
        must(whole.four()? == says.crc)?;
        must(whole.size()? == says.packed && whole.size()? == says.size)?;
    }
    must(whole.0.is_empty())
}

fn name(bytes: &[u8]) -> Result<&str, Why> {
    let name = std::str::from_utf8(bytes).map_err(|_| Why::Archive)?;
    // Office writes none that is not ASCII, and its readers differ in how they spell one.
    must(name.is_ascii())?;
    must(!name.is_empty() && name.len() <= 512 && !name.starts_with('/'))?;
    must(!name.contains(|c: char| c == '\\' || c.is_control()))?;
    let of_folder = name.strip_suffix('/').unwrap_or(name);
    must(
        of_folder
            .split('/')
            .all(|step| !["", ".", ".."].contains(&step)),
    )?;
    // A piece of a part, which a reader that knows of them puts together with the others.
    let last = name.rsplit('/').next().unwrap_or_default();
    must(!(last.starts_with('[') && last.to_ascii_lowercase().ends_with(".piece")))?;
    Ok(name)
}

/// What more is said of an entry: when it was written, who owns it, and room to grow, each
/// as long as it is and no place for a text. Any other kind may give it another name or
/// other sizes.
fn extra(bytes: &[u8]) -> Result<(), Why> {
    let mut rest = Bytes(bytes);
    while !rest.0.is_empty() {
        let kind = rest.two()?;
        let takes = rest.two()?;
        let says = rest.take(usize::from(takes))?;
        let longest = match kind {
            0x9901 | 0x0017 => return Err(Why::Encrypted),
            // The times of Windows and of Unix, and the numbers of an owner.
            0x000a => 32,
            0x5455 => 13,
            0x5855 | 0x7855 => 12,
            0x7875 => 19,
            // The mark of Java.
            0xcafe => 0,
            // Room to grow, which Office fills with zeros after a mark and a size.
            0xa220 => {
                must(says.iter().skip(4).all(|byte| *byte == 0))?;
                usize::MAX
            }
            _ => return Err(Why::Archive),
        };
        must(says.len() <= longest)?;
    }
    Ok(())
}

impl Entry<'_> {
    /// All of its bytes, which are as many as it says.
    pub fn unpacked(&self) -> Result<Vec<u8>, Why> {
        let bytes = if self.deflated {
            let mut bytes = Vec::with_capacity(self.size);
            inflate(self.packed, self.size, |piece| bytes.extend(piece))?;
            bytes
        } else {
            self.packed.to_vec()
        };
        must(bytes.len() == self.size && crc32fast::hash(&bytes) == self.crc)?;
        Ok(bytes)
    }

    /// Its first bytes, as many as a mark takes, once all of it was unpacked. Where its
    /// bytes end is one thing for a reader that goes by the directory and may be another for
    /// one that goes by the bytes, whatever they are.
    pub fn begins(&self, left: &mut Left) -> Result<Vec<u8>, Why> {
        const MARK: usize = 72;
        take(&mut left.passed, self.size)?;
        let mut sum = crc32fast::Hasher::new();
        let mut begins = Vec::new();
        let mut pass = |bytes: &[u8]| {
            sum.update(bytes);
            let room = MARK.saturating_sub(begins.len());
            begins.extend(bytes.iter().take(room));
        };
        if self.deflated {
            inflate(self.packed, self.size, pass)?;
        } else {
            pass(self.packed);
        }
        must(sum.finalize() == self.crc)?;
        Ok(begins)
    }
}

/// Unpack what is `size` bytes long, all of it and nothing after it, a piece at a time.
fn inflate(packed: &[u8], size: usize, mut give: impl FnMut(&[u8])) -> Result<(), Why> {
    use flate2::{Decompress, FlushDecompress, Status};
    let place = |at: u64| usize::try_from(at).map_err(|_| Why::Archive);
    let mut inflate = Decompress::new(false);
    let mut piece = vec![0; 1 << 15];
    loop {
        let (read, written) = (place(inflate.total_in())?, place(inflate.total_out())?);
        let from = packed.get(read..).ok_or(Why::Archive)?;
        let status = inflate
            .decompress(from, &mut piece, FlushDecompress::None)
            .map_err(|_| Why::Archive)?;
        let (now_read, now_written) = (place(inflate.total_in())?, place(inflate.total_out())?);
        must(now_written <= size)?;
        give(
            piece
                .get(..now_written.saturating_sub(written))
                .ok_or(Why::Archive)?,
        );
        if status == Status::StreamEnd {
            return must(now_read == packed.len() && now_written == size);
        }
        must((now_read, now_written) != (read, written))?;
    }
}
