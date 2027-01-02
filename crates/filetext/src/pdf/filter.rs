//! Streams as they were before they were packed. Each way to pack one must use up all of its
//! bytes and end where it says that it ends, so that no reader finds more in them.
use super::file::{File, Placed};
use super::object::{byte_of, hex, is_space, Dict, Object};
use crate::{take, Limits, Why};

/// How many ways of packing may be laid over each other.
const MOST: usize = 3;

/// The bytes of a stream, and what they cost.
pub(super) fn unpacked(
    file: &File<'_>,
    stream: &Placed<'_>,
    limits: &Limits,
    parts: &mut usize,
) -> Result<Vec<u8>, Why> {
    let (Some(says), Some(raw)) = (stream.what.dict(), stream.stream) else {
        return Err(Why::Layout);
    };
    // Its bytes are in another file.
    if ["F", "FFilter", "FDecodeParms"]
        .iter()
        .any(|key| says.get(key).is_some())
    {
        return Err(Why::Part);
    }
    let filters = each(file, says.get("Filter"));
    let hints = each(file, says.get("DecodeParms"));
    if filters.len() > MOST || hints.len() > filters.len() {
        return Err(Why::Filter);
    }
    let mut bytes = raw.to_vec();
    for (at, filter) in filters.iter().enumerate() {
        let hints = match hints.get(at) {
            None | Some(Object::Null) => None,
            Some(Object::Dict(hints)) => Some(hints),
            _ => return Err(Why::Filter),
        };
        bytes = match filter.name() {
            Some(b"FlateDecode") => {
                let bytes = inflated(&bytes, limits.part)?;
                match hints {
                    Some(hints) => unpredicted(file, bytes, hints)?,
                    None => bytes,
                }
            }
            Some(b"ASCII85Decode") => of_letters(&bytes)?,
            Some(b"ASCIIHexDecode") => of_digits(&bytes)?,
            _ => return Err(Why::Filter),
        };
        take(parts, bytes.len())?;
    }
    if filters.is_empty() {
        take(parts, bytes.len())?;
    }
    if bytes.len() > limits.part {
        return Err(Why::TooLarge);
    }
    Ok(bytes)
}

/// The one thing that stands here, or each of a list.
fn each<'f>(file: &'f File<'_>, here: Option<&'f Object>) -> Vec<&'f Object> {
    match here.map(|here| file.at(here)) {
        None | Some(Object::Null) => Vec::new(),
        Some(Object::Array(items)) => items.iter().map(|item| file.at(item)).collect(),
        Some(one) => vec![one],
    }
}

/// Whether nothing stands here but the end of a line, which some writers count as a part of
/// the stream before it.
fn is_blank(rest: &[u8]) -> bool {
    rest.iter().all(|byte| is_space(*byte))
}

fn inflated(packed: &[u8], most: usize) -> Result<Vec<u8>, Why> {
    use flate2::{Decompress, FlushDecompress, Status};
    const STEP: usize = 1 << 16;
    let mut inflate = Decompress::new(true);
    let mut bytes = Vec::new();
    loop {
        let read = usize::try_from(inflate.total_in()).map_err(|_| Why::Filter)?;
        let before = (read, bytes.len());
        let from = packed.get(read..).ok_or(Why::Filter)?;
        bytes.reserve(STEP);
        let status = inflate
            .decompress_vec(from, &mut bytes, FlushDecompress::None)
            .map_err(|_| Why::Filter)?;
        if bytes.len() > most {
            return Err(Why::TooLarge);
        }
        let read = usize::try_from(inflate.total_in()).map_err(|_| Why::Filter)?;
        if status == Status::StreamEnd {
            let rest = packed.get(read..).ok_or(Why::Filter)?;
            return if is_blank(rest) {
                Ok(bytes)
            } else {
                Err(Why::Filter)
            };
        }
        // It wants more bytes than there are.
        if (read, bytes.len()) == before {
            return Err(Why::Filter);
        }
    }
}

/// Undo that each byte was written as what it is more than its neighbours, which is done to
/// the rows of a table as it is to those of a PNG.
fn unpredicted(file: &File<'_>, bytes: Vec<u8>, hints: &Dict) -> Result<Vec<u8>, Why> {
    let says = |key: &str, unsaid: usize| match hints.get(key).map(|o| file.at(o)) {
        None => Ok(unsaid),
        Some(number) => number.size().ok_or(Why::Filter),
    };
    match says("Predictor", 1)? {
        1 => return Ok(bytes),
        10..=15 => {}
        _ => return Err(Why::Filter),
    }
    let bits = says("Colors", 1)?.checked_mul(says("BitsPerComponent", 8)?);
    let bits = bits
        .filter(|bits| (1..=256).contains(bits))
        .ok_or(Why::Filter)?;
    let row = bits.checked_mul(says("Columns", 1)?).ok_or(Why::Filter)?;
    let (row, back) = (row.div_ceil(8), bits.div_ceil(8));
    let whole = row.checked_add(1).filter(|_| row > 0).ok_or(Why::Filter)?;
    if bytes.len().checked_rem(whole) != Some(0) {
        return Err(Why::Filter);
    }
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut above = vec![0_u8; row];
    for written in bytes.chunks_exact(whole) {
        let (kind, written) = written.split_first().ok_or(Why::Filter)?;
        let mut here: Vec<u8> = Vec::with_capacity(row);
        for (at, (byte, up)) in written.iter().zip(&above).enumerate() {
            let before = at.checked_sub(back);
            let of = |row: &[u8]| before.and_then(|at| row.get(at)).copied().unwrap_or(0);
            let (left, corner) = (of(&here), of(&above));
            let guess = match kind {
                0 => 0,
                1 => left,
                2 => *up,
                3 => left.midpoint(*up),
                4 => nearest(left, *up, corner),
                _ => return Err(Why::Filter),
            };
            here.push(byte.wrapping_add(guess));
        }
        out.extend_from_slice(&here);
        above = here;
    }
    Ok(out)
}

/// The one of three neighbours that is nearest to where they lead.
fn nearest(left: u8, up: u8, corner: u8) -> u8 {
    let leads = i16::from(left)
        .saturating_add(i16::from(up))
        .saturating_sub(i16::from(corner));
    let far = |from: u8| leads.saturating_sub(i16::from(from)).saturating_abs();
    if far(left) <= far(up) && far(left) <= far(corner) {
        left
    } else if far(up) <= far(corner) {
        up
    } else {
        corner
    }
}

fn of_letters(written: &[u8]) -> Result<Vec<u8>, Why> {
    let mut bytes = Vec::with_capacity(written.len());
    let mut five: Vec<u8> = Vec::with_capacity(5);
    let mut rest = written;
    while let Some((letter, after)) = rest.split_first() {
        rest = after;
        match letter {
            b'~' => {
                let after = rest.strip_prefix(b">").ok_or(Why::Filter)?;
                let more = five.len();
                if !is_blank(after) || more == 1 {
                    return Err(Why::Filter);
                }
                if more > 0 {
                    five.resize(5, 84);
                    let four = four_of(&five)?;
                    bytes.extend(four.iter().take(more.saturating_sub(1)));
                }
                return Ok(bytes);
            }
            b'z' if five.is_empty() => bytes.extend([0; 4]),
            b'!'..=b'u' => {
                five.push(letter.saturating_sub(b'!'));
                if five.len() == 5 {
                    bytes.extend(four_of(&five)?);
                    five.clear();
                }
            }
            letter if is_space(*letter) => {}
            _ => return Err(Why::Filter),
        }
    }
    Err(Why::Filter)
}

fn four_of(five: &[u8]) -> Result<[u8; 4], Why> {
    let more = |so_far: u32, digit: &u8| so_far.checked_mul(85)?.checked_add(u32::from(*digit));
    let number = five.iter().try_fold(0, more);
    number.map(u32::to_be_bytes).ok_or(Why::Filter)
}

fn of_digits(written: &[u8]) -> Result<Vec<u8>, Why> {
    let ends = written.iter().position(|byte| *byte == b'>');
    let (digits, after) = written
        .split_at_checked(ends.ok_or(Why::Filter)?)
        .ok_or(Why::Filter)?;
    if !is_blank(after.strip_prefix(b">").unwrap_or(after)) {
        return Err(Why::Filter);
    }
    let digits = digits.iter().filter(|byte| !is_space(**byte));
    let digits: Option<Vec<u8>> = digits.map(|byte| hex(*byte)).collect();
    let digits = digits.ok_or(Why::Filter)?;
    let pairs = digits.chunks(2);
    Ok(pairs
        .map(|two| match two {
            [high, low] => byte_of((*high, *low)),
            _ => two.first().map_or(0, |high| byte_of((*high, 0))),
        })
        .collect())
}
