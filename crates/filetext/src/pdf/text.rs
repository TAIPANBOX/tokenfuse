//! The texts of a file: what its pages show, each in several readings, and what stands
//! beside them.
//!
//! A number may be written in one piece, in several that follow each other, or letter by
//! letter in any order, and two cells of a table are two numbers. Readers draw that line
//! each in their own way, so a page is given as it is written, in its pieces, and as it
//! lies. A finding in any of them counts.
use super::content::{Drawing, Run};
use super::object::Object;
use crate::{Limits, Why};
use std::cmp::Ordering;

/// The letters of a text that is not shown with a font.
pub(super) fn decoded(text: &[u8]) -> String {
    let wide = |rest: &[u8], order: fn([u8; 2]) -> u16| {
        let units = rest.as_chunks::<2>().0.iter().map(|two| order(*two));
        String::from_utf16_lossy(&units.collect::<Vec<u16>>())
    };
    if let Some(rest) = text.strip_prefix(b"\xfe\xff") {
        return wide(rest, u16::from_be_bytes);
    }
    if let Some(rest) = text.strip_prefix(b"\xff\xfe") {
        return wide(rest, u16::from_le_bytes);
    }
    let text: Vec<u8> = text.iter().copied().filter(|byte| *byte != 0).collect();
    // The older encoding has the letters of ASCII where they are, and what is UTF-8 by
    // chance reads the same there.
    String::from_utf8(text).unwrap_or_else(|other| {
        let bytes = other.as_bytes().iter();
        bytes.map(|byte| char::from(*byte)).collect()
    })
}

/// Add a text as a line of its own.
pub(super) fn line(to: &mut String, text: &[u8]) {
    if !text.is_empty() {
        *to += &decoded(text);
        to.push('\n');
    }
}

/// Add each text that is in an object.
pub(super) fn within(to: &mut String, object: &Object) {
    match object {
        Object::Text(text) => line(to, text),
        Object::Array(items) => items.iter().for_each(|item| within(to, item)),
        Object::Dict(says) => says.pairs().for_each(|(_, value)| within(to, value)),
        _ => {}
    }
}

/// The readings of all pages, one text for each way to read them.
#[derive(Default)]
pub(super) struct Pages {
    ways: [String; 9],
    /// Whether any page shows a letter.
    pub has_words: bool,
}

/// A piece of a page: its letters and where they stand.
struct Piece<'p> {
    letters: &'p str,
    run: Run,
}

impl Pages {
    pub fn add(&mut self, drawing: &Drawing, limits: &Limits) -> Result<(), Why> {
        let is_shown = |c: char| !c.is_whitespace() && c != char::REPLACEMENT_CHARACTER;
        self.has_words |= drawing.by_table.contains(is_shown);
        let by_table = || pieces(drawing, &drawing.by_table, |run| &run.by_table);
        let mut all = vec![by_table(), Vec::new(), Vec::new()];
        if let [_, by_name, as_said] = all.as_mut_slice() {
            if drawing.by_name != drawing.by_table {
                *by_name = pieces(drawing, &drawing.by_name, |run| &run.by_name);
            }
            if !drawing.said.is_empty() {
                *as_said = said(by_table(), &drawing.said);
            }
        }
        let mut before: Vec<String> = Vec::new();
        for (pieces, ways) in all.into_iter().zip(self.ways.chunks_mut(3)) {
            for (read, way) in [as_written, in_pieces, as_it_lies].iter().zip(ways) {
                let text = read(&pieces);
                if text.is_empty() || before.contains(&text) {
                    continue;
                }
                *way += &text;
                way.push('\n');
                if way.len() > limits.text {
                    return Err(Why::TooLarge);
                }
                before.push(text);
            }
        }
        Ok(())
    }

    pub fn texts(self) -> impl Iterator<Item = String> {
        self.ways.into_iter().filter(|way| !way.is_empty())
    }
}

/// The runs of a page with their letters, from one of the two texts it has of them.
fn pieces<'p>(
    drawing: &'p Drawing,
    letters: &'p str,
    of: fn(&Run) -> &std::ops::Range<usize>,
) -> Vec<Piece<'p>> {
    let piece = |run: &Run| Piece {
        letters: letters.get(of(run).clone()).unwrap_or_default(),
        run: run.clone(),
    };
    drawing.runs.iter().map(piece).collect()
}

/// The pieces with what is said of some of them in their place.
fn said<'p>(
    pieces: Vec<Piece<'p>>,
    said: &'p [(std::ops::Range<usize>, String)],
) -> Vec<Piece<'p>> {
    let mut all = Vec::with_capacity(pieces.len());
    let mut said = said.iter().peekable();
    for (at, mut piece) in pieces.into_iter().enumerate() {
        while said.peek().is_some_and(|(of, _)| of.end <= at) {
            said.next();
        }
        match said.peek() {
            Some((of, text)) if of.start == at => piece.letters = text,
            Some((of, _)) if of.contains(&at) => {
                // It is as long as all that it stands for.
                if let Some(first) = all.last_mut() {
                    let first: &mut Piece<'_> = first;
                    first.run.width =
                        gap(&first.run, &piece.run) + first.run.width + piece.run.width;
                }
                continue;
            }
            _ => {}
        }
        all.push(piece);
    }
    all
}

/// How far along its line a run begins, and how far up the page that line is.
fn place(run: &Run, along: (f64, f64)) -> (f64, f64) {
    let (x, y) = along;
    (run.x * x + run.y * y, run.y * x - run.x * y)
}

/// How much room there is between the end of a run and the beginning of the next one.
fn gap(one: &Run, next: &Run) -> f64 {
    place(next, one.along).0 - place(one, one.along).0 - one.width
}

/// What stands between two runs: nothing in a word, a space between two, and the end of a
/// line between what has nothing to do with each other.
fn between(one: &Run, next: &Run) -> &'static str {
    let size = one.size.min(next.size);
    let (here, there) = (place(one, one.along).1, place(next, one.along).1);
    let turns = (one.along.0 - next.along.0).abs() + (one.along.1 - next.along.1).abs();
    let gap = gap(one, next);
    if turns > 0.01 || (here - there).abs() > size * 0.5 || !gap.is_finite() {
        return "\n";
    }
    if gap < -size || gap > size * 1.5 {
        "\n"
    } else if gap < size * 0.15 {
        ""
    } else {
        " "
    }
}

/// In the order in which it is written.
fn as_written(pieces: &[Piece<'_>]) -> String {
    let mut text = String::new();
    let mut before: Option<&Run> = None;
    for Piece { letters, run } in pieces {
        if let Some(before) = before.filter(|_| !run.goes_on) {
            text += between(before, run);
        }
        text += letters;
        before = Some(run);
    }
    text
}

fn in_pieces(pieces: &[Piece<'_>]) -> String {
    let pieces: Vec<&str> = pieces.iter().map(|piece| piece.letters).collect();
    pieces.join("\n")
}

/// Line by line from the top, and each from its beginning to its end.
fn as_it_lies(pieces: &[Piece<'_>]) -> String {
    /// Texts that go in one direction lie together.
    fn direction(run: &Run) -> (f64, f64) {
        let parts = |of: f64| (of * 100.0).round() + 0.0;
        (parts(run.along.0), parts(run.along.1))
    }
    let mut all: Vec<&Piece<'_>> = pieces.iter().collect();
    let down = |a: &Run, b: &Run| place(b, b.along).1.total_cmp(&place(a, a.along).1);
    all.sort_by(|a, b| {
        let (one, other) = (direction(&a.run), direction(&b.run));
        let turned = one.0.total_cmp(&other.0);
        let turned = turned.then(one.1.total_cmp(&other.1));
        turned.then_with(|| down(&a.run, &b.run))
    });
    let mut text = String::new();
    let mut rest = all.as_slice();
    while let Some(first) = rest.first() {
        let on_it = rest.iter().take_while(|piece| {
            let size = first.run.size.min(piece.run.size);
            let (here, there) = (
                place(&first.run, first.run.along).1,
                place(&piece.run, piece.run.along).1,
            );
            direction(&first.run) == direction(&piece.run) && (here - there).abs() <= size * 0.5
        });
        // At least the first is on its own line, whatever its numbers are.
        let (line, after) = rest
            .split_at_checked(on_it.count().max(1))
            .unwrap_or((rest, &[]));
        rest = after;
        one_line(&mut text, line.to_vec());
        text.push('\n');
    }
    text
}

fn one_line(text: &mut String, mut line: Vec<&Piece<'_>>) {
    let begins = |piece: &Piece<'_>| place(&piece.run, piece.run.along).0;
    line.sort_by(|a, b| begins(a).total_cmp(&begins(b)));
    let mut before: Option<&Piece<'_>> = None;
    for piece in line {
        if let Some(before) = before {
            let near = (begins(piece) - begins(before)).partial_cmp(&(piece.run.size * 0.2));
            // Drawn twice, a hair apart, to look bold.
            if before.letters == piece.letters && near == Some(Ordering::Less) {
                continue;
            }
            *text += between(&before.run, &piece.run);
        }
        *text += piece.letters;
        before = Some(piece);
    }
}
