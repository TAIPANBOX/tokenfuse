//! What a page draws, as the letters it shows and where each stands.
//!
//! Nothing is asked of a text but what it says: one that is white, tiny, clipped, outside
//! of the page or in a layer that is off is read as any other.
use super::file::File;
use super::filter;
use super::font::{Font, Left as OfFont};
use super::object::{Dict, Object, Token, Words};
use super::text;
use crate::{take, Left, Limits, Why};
use std::collections::{BTreeSet, HashMap};
use std::ops::Range;
use std::rc::Rc;

/// How deep forms may be drawn in forms, and states kept over each other.
const DEEP: usize = 16;
const MOST_KEPT: usize = 4096;
/// How many runs one page may have.
const MOST_RUNS: usize = 1 << 19;
/// What it costs to begin with a stream, however short it is.
const TO_BEGIN: usize = 512;

/// Six numbers that say where a place is when it is moved, turned and stretched.
#[derive(Clone, Copy)]
struct Matrix([f64; 6]);

const AS_IT_IS: Matrix = Matrix([1.0, 0.0, 0.0, 1.0, 0.0, 0.0]);

impl Matrix {
    /// This one, and then the other.
    fn then(self, other: Matrix) -> Matrix {
        let ([a, b, c, d, e, f], [g, h, i, j, k, l]) = (self.0, other.0);
        Matrix([
            a * g + b * i,
            a * h + b * j,
            c * g + d * i,
            c * h + d * j,
            e * g + f * i + k,
            e * h + f * j + l,
        ])
    }

    fn moved(self, x: f64, y: f64) -> Matrix {
        Matrix([1.0, 0.0, 0.0, 1.0, x, y]).then(self)
    }
}

#[derive(Clone)]
struct State {
    place: Matrix,
    font: Option<Rc<Font>>,
    size: f64,
    /// What is added to the width of each letter, and of each space.
    letter: f64,
    word: f64,
    stretch: f64,
    line: f64,
    rise: f64,
}

/// Letters that are shown with nothing between them.
#[derive(Clone)]
pub(super) struct Run {
    pub by_table: Range<usize>,
    pub by_name: Range<usize>,
    /// Where it begins, and the direction in which it goes on.
    pub x: f64,
    pub y: f64,
    pub along: (f64, f64),
    pub width: f64,
    pub size: f64,
    /// Whether nothing was said of its place, so that it goes on where the last one ended.
    pub goes_on: bool,
}

/// What a page or a form that stands by itself shows.
#[derive(Default)]
pub(super) struct Drawing {
    pub by_table: String,
    pub by_name: String,
    pub runs: Vec<Run>,
    /// Which runs are said to be another text, and that text.
    pub said: Vec<(Range<usize>, String)>,
    /// The comments and the texts that are not shown.
    pub beside: String,
}

/// Where the names that a page uses are looked up: in what it has, and then in what the
/// one that draws it has.
#[derive(Clone, Copy)]
pub(super) struct Resources<'r> {
    pub own: Option<&'r Dict>,
    pub outer: Option<&'r Resources<'r>>,
}

impl<'r> Resources<'r> {
    fn find(&self, file: &'r File<'_>, kind: &str, name: &[u8]) -> Option<&'r Object> {
        let here = self.own.and_then(|own| file.dict(own, kind));
        let here = here.and_then(|kind| kind.named(name));
        here.or_else(|| self.outer.and_then(|outer| outer.find(file, kind, name)))
    }
}

pub(super) struct Reader<'f, 'a> {
    pub file: &'f File<'a>,
    limits: &'f Limits,
    pub left: &'f mut Left,
    /// How many letters the tables of all fonts may still name.
    entries: usize,
    unpacked: HashMap<u32, Rc<Vec<u8>>>,
    /// By where its dictionary is kept.
    fonts: HashMap<usize, Rc<Font>>,
    /// The streams that were read as a part of a page.
    pub read: BTreeSet<u32>,
    pub pictures: bool,
}

impl<'f, 'a> Reader<'f, 'a> {
    pub fn new(file: &'f File<'a>, limits: &'f Limits, left: &'f mut Left) -> Reader<'f, 'a> {
        Reader {
            file,
            limits,
            left,
            entries: 2_000_000,
            unpacked: HashMap::new(),
            fonts: HashMap::new(),
            read: BTreeSet::new(),
            pictures: false,
        }
    }

    pub fn unpacked(&mut self, number: u32) -> Result<Rc<Vec<u8>>, Why> {
        if let Some(bytes) = self.unpacked.get(&number) {
            return Ok(Rc::clone(bytes));
        }
        let stream = self.file.objects.get(&number).ok_or(Why::Content)?;
        let bytes = filter::unpacked(self.file, stream, self.limits, &mut self.left.parts)?;
        let bytes = Rc::new(bytes);
        self.unpacked.insert(number, Rc::clone(&bytes));
        Ok(bytes)
    }

    fn font(&mut self, says: &Object) -> Result<Rc<Font>, Why> {
        let says = self.file.at(says).dict().ok_or(Why::Font)?;
        let kept = std::ptr::from_ref(says).addr();
        if let Some(font) = self.fonts.get(&kept) {
            return Ok(Rc::clone(font));
        }
        let mut left = OfFont {
            limits: self.limits,
            parts: &mut self.left.parts,
            entries: &mut self.entries,
        };
        let font = Rc::new(Font::read(self.file, says, &mut left)?);
        self.fonts.insert(kept, Rc::clone(&font));
        Ok(font)
    }

    /// What these streams draw, one after the other, as one page.
    pub fn page(&mut self, parts: &[u32], resources: Resources<'_>) -> Result<Drawing, Why> {
        let mut drawing = Drawing::default();
        let state = State {
            place: AS_IT_IS,
            font: None,
            size: 0.0,
            letter: 0.0,
            word: 0.0,
            stretch: 1.0,
            line: 0.0,
            rise: 0.0,
        };
        self.draw(parts, resources, state, &mut drawing, 0)?;
        Ok(drawing)
    }

    /// What a form draws that no page does.
    pub fn form(&mut self, number: u32, resources: Option<&'f Dict>) -> Result<Drawing, Why> {
        let own = self
            .file
            .objects
            .get(&number)
            .and_then(|form| form.what.dict());
        let own = own.and_then(|own| self.file.dict(own, "Resources"));
        let outer = Resources {
            own: resources,
            outer: None,
        };
        let resources = Resources {
            own,
            outer: Some(&outer),
        };
        self.page(&[number], resources)
    }

    fn draw(
        &mut self,
        parts: &[u32],
        resources: Resources<'_>,
        state: State,
        drawing: &mut Drawing,
        deep: usize,
    ) -> Result<(), Why> {
        if deep > DEEP {
            return Err(Why::TooLarge);
        }
        let mut pen = Pen {
            reader: self,
            resources,
            drawing,
            state,
            kept: Vec::new(),
            at: AS_IT_IS,
            line: AS_IT_IS,
            goes_on: false,
            marks: Vec::new(),
            said: 0,
            deep,
        };
        let mut operands = Vec::new();
        for part in parts {
            let bytes = pen.reader.unpacked(*part)?;
            pen.reader.read.insert(*part);
            take(
                &mut pen.reader.left.work,
                bytes.len().saturating_add(TO_BEGIN),
            )?;
            let most = usize::try_from(pen.reader.limits.nodes).unwrap_or(usize::MAX);
            let mut words = Words::new(&bytes, false, most, Why::Content);
            loop {
                match words.token()? {
                    Token::End => break,
                    Token::Word(operator) => {
                        pen.does(operator, &operands)?;
                        operands.clear();
                        words.nodes = most;
                    }
                    begins => operands.push(words.object(begins)?),
                }
            }
            text::line(&mut pen.drawing.beside, &words.said);
        }
        // What nothing is done with is for nobody to tell.
        if !operands.is_empty() {
            return Err(Why::Content);
        }
        while let Some(mark) = pen.marks.pop() {
            pen.ends(mark);
        }
        Ok(())
    }
}

/// Where a passage begins that is said to be another text, and that text.
type Mark = Option<(usize, String)>;

struct Pen<'p, 'f, 'a> {
    reader: &'p mut Reader<'f, 'a>,
    resources: Resources<'p>,
    drawing: &'p mut Drawing,
    state: State,
    kept: Vec<State>,
    /// Where the next letter stands, and where its line begins.
    at: Matrix,
    line: Matrix,
    goes_on: bool,
    marks: Vec<Mark>,
    /// How many of them are said to be another text.
    said: usize,
    deep: usize,
}

/// The operands, which are numbers and as many as the operator takes.
fn numbers<const N: usize>(operands: &[Object]) -> Result<[f64; N], Why> {
    let all: Option<Vec<f64>> = operands.iter().map(Object::number).collect();
    all.and_then(|all| all.try_into().ok()).ok_or(Why::Content)
}

impl Pen<'_, '_, '_> {
    /// One operator of the list that the format has, with its operands. Any other may mean
    /// one thing to one reader and nothing to another.
    fn does(&mut self, operator: &[u8], operands: &[Object]) -> Result<(), Why> {
        match operator {
            b"Tj" | b"'" | b"\"" | b"TJ" => return self.shows(operator, operands),
            b"BDC" | b"BMC" => self.begins(operands)?,
            b"EMC" => {
                if let Some(mark) = self.marks.pop() {
                    self.ends(mark);
                }
            }
            b"Do" => return self.draws(operands),
            b"Tf" => {
                let [Object::Name(name), size] = operands else {
                    return Err(Why::Content);
                };
                self.state.size = size.number().ok_or(Why::Content)?;
                let font = self.resources.find(self.reader.file, "Font", name);
                // One that is not there is asked for when a letter is shown.
                self.state.font = font.map(|font| self.reader.font(font)).transpose()?;
            }
            b"q" => {
                if self.kept.len() >= MOST_KEPT {
                    return Err(Why::TooLarge);
                }
                self.kept.push(self.state.clone());
            }
            b"Q" => {
                if let Some(kept) = self.kept.pop() {
                    self.state = kept;
                }
            }
            b"cm" => self.state.place = Matrix(numbers(operands)?).then(self.state.place),
            b"BT" => self.starts(AS_IT_IS),
            b"Tm" => self.starts(Matrix(numbers(operands)?)),
            b"Td" | b"TD" => {
                let [x, y] = numbers(operands)?;
                if operator == b"TD" {
                    self.state.line = -y;
                }
                self.starts(self.line.moved(x, y));
            }
            b"T*" => self.next_line(),
            b"Tc" => [self.state.letter] = numbers(operands)?,
            b"Tw" => [self.state.word] = numbers(operands)?,
            b"TL" => [self.state.line] = numbers(operands)?,
            b"Ts" => [self.state.rise] = numbers(operands)?,
            b"Tz" => {
                let [parts] = numbers(operands)?;
                self.state.stretch = parts / 100.0;
            }
            // A curve may be the outline of a letter, and a shade may be anything.
            b"c" | b"v" | b"y" | b"sh" => self.reader.pictures = true,
            b"gs" => {
                let [Object::Name(name)] = operands else {
                    return Err(Why::Content);
                };
                let sets = self.resources.find(self.reader.file, "ExtGState", name);
                let sets = sets.and_then(|sets| self.reader.file.at(sets).dict());
                // It sets a font for some readers, and nothing for others.
                if sets.is_some_and(|sets| sets.get("Font").is_some()) {
                    return Err(Why::Content);
                }
            }
            b"b" | b"B" | b"b*" | b"B*" | b"BX" | b"CS" | b"cs" | b"d" | b"d0" | b"d1" | b"DP"
            | b"ET" | b"EX" | b"f" | b"F" | b"f*" | b"G" | b"g" | b"h" | b"i" | b"j" | b"J"
            | b"K" | b"k" | b"l" | b"m" | b"M" | b"MP" | b"n" | b"re" | b"RG" | b"rg" | b"ri"
            | b"s" | b"S" | b"SC" | b"sc" | b"SCN" | b"scn" | b"Tr" | b"w" | b"W" | b"W*" => {}
            _ => return Err(Why::Content),
        }
        for operand in operands {
            text::within(&mut self.drawing.beside, operand);
        }
        Ok(())
    }

    fn starts(&mut self, at: Matrix) {
        (self.at, self.line) = (at, at);
        self.goes_on = false;
    }

    fn next_line(&mut self) {
        self.starts(self.line.moved(0.0, -self.state.line));
    }

    fn begins(&mut self, operands: &[Object]) -> Result<(), Why> {
        if self.marks.len() >= MOST_KEPT {
            return Err(Why::TooLarge);
        }
        let file = self.reader.file;
        let says = match operands.get(1) {
            Some(Object::Name(name)) => {
                let says = self.resources.find(file, "Properties", name);
                says.and_then(|says| file.at(says).dict())
            }
            says => says.and_then(Object::dict),
        };
        let text = match says.and_then(|says| says.get("ActualText")) {
            Some(text) => match file.at(text) {
                Object::Text(text) => Some(text::decoded(text)),
                _ => return Err(Why::Content),
            },
            None => None,
        };
        if let Some(text) = &text {
            // One text may be said of every letter.
            take(&mut self.reader.left.work, text.len())?;
            take(&mut self.reader.left.texts, text.len())?;
            self.said = self.said.saturating_add(1);
        }
        let mark = text.map(|text| (self.drawing.runs.len(), text));
        self.marks.push(mark);
        Ok(())
    }

    fn ends(&mut self, mark: Mark) {
        let Some((from, text)) = mark else {
            return;
        };
        // The outermost of several stands for all that is in it.
        self.said = self.said.saturating_sub(1);
        if self.said == 0 {
            self.drawing
                .said
                .push((from..self.drawing.runs.len(), text));
        }
    }

    fn draws(&mut self, operands: &[Object]) -> Result<(), Why> {
        let [Object::Name(name)] = operands else {
            return Err(Why::Content);
        };
        let file = self.reader.file;
        let form = self.resources.find(file, "XObject", name);
        let number = form
            .and_then(|form| file.number(form))
            .ok_or(Why::Content)?;
        let form = file.objects.get(&number).ok_or(Why::Content)?;
        let says = form.what.dict().ok_or(Why::Content)?;
        match says
            .get("Subtype")
            .map(|kind| file.at(kind))
            .and_then(Object::name)
        {
            Some(b"Image") => {
                self.reader.pictures = true;
                return Ok(());
            }
            Some(b"Form") => {}
            _ => return Err(Why::Content),
        }
        let moves = match says.get("Matrix").map(|matrix| file.at(matrix)) {
            None => AS_IT_IS,
            Some(Object::Array(six)) => {
                let six: Vec<Object> = six.iter().map(|one| file.at(one).clone()).collect();
                Matrix(numbers(&six)?)
            }
            _ => return Err(Why::Content),
        };
        let mut state = self.state.clone();
        state.place = moves.then(state.place);
        let resources = Resources {
            own: file.dict(says, "Resources"),
            outer: Some(&self.resources),
        };
        let deeper = self.deep.saturating_add(1);
        self.goes_on = false;
        self.reader
            .draw(&[number], resources, state, self.drawing, deeper)
    }

    fn shows(&mut self, operator: &[u8], operands: &[Object]) -> Result<(), Why> {
        let shown = match (operator, operands) {
            (b"\"", [word, letter, shown]) => {
                self.state.word = word.number().ok_or(Why::Content)?;
                self.state.letter = letter.number().ok_or(Why::Content)?;
                self.next_line();
                shown
            }
            (b"'", [shown]) => {
                self.next_line();
                shown
            }
            (b"Tj" | b"TJ", [shown]) => shown,
            _ => return Err(Why::Content),
        };
        let parts = match (operator, shown) {
            (b"TJ", Object::Array(parts)) => parts.as_slice(),
            (b"TJ", _) => return Err(Why::Content),
            (_, Object::Text(_)) => std::slice::from_ref(shown),
            _ => return Err(Why::Content),
        };
        for part in parts {
            match part {
                Object::Text(codes) => self.letters(codes)?,
                number => {
                    let back = number.number().ok_or(Why::Content)?;
                    // So far apart they are two words, and nearer they are two letters.
                    self.goes_on &= back.abs() < 200.0;
                    self.goes(-back / 1000.0 * self.state.size);
                }
            }
        }
        Ok(())
    }

    /// Move on by this much from where the last letter stood.
    fn goes(&mut self, by: f64) {
        let down = self.state.font.as_ref().is_some_and(|font| font.down);
        self.at = if down {
            self.at.moved(0.0, by)
        } else {
            self.at.moved(by * self.state.stretch, 0.0)
        };
    }

    fn letters(&mut self, codes: &[u8]) -> Result<(), Why> {
        if codes.is_empty() {
            return Ok(());
        }
        let font = Rc::clone(self.state.font.as_ref().ok_or(Why::Font)?);
        let takes = if font.wide { 2 } else { 1 };
        let whole = codes.chunks_exact(takes);
        if !whole.remainder().is_empty() {
            return Err(Why::Font);
        }
        let (by_table, by_name) = (self.drawing.by_table.len(), self.drawing.by_name.len());
        let begins = self.at.moved(0.0, self.state.rise).then(self.state.place);
        let mut width = 0.0;
        for code in whole {
            let code = code
                .iter()
                .fold(0, |so_far: u32, byte| so_far << 8 | u32::from(*byte));
            let letter = font.letter(code).ok_or(Why::Font)?;
            self.drawing.by_table += letter.by_table;
            self.drawing.by_name += letter.by_name;
            let space = if code == 32 && !font.wide {
                self.state.word
            } else {
                0.0
            };
            width += letter.width * self.state.size + self.state.letter + space;
        }
        let most = self.reader.limits.text;
        if self.drawing.by_table.len() > most
            || self.drawing.by_name.len() > most
            || self.drawing.runs.len() >= MOST_RUNS
        {
            return Err(Why::TooLarge);
        }
        // The direction of a text of this size, which one below zero turns around.
        let [a, b, c, d, x, y] = begins.0;
        let length = |x: f64, y: f64| x.hypot(y);
        let (size, stretch) = (self.state.size, self.state.stretch);
        let (along, high, sign) = if font.down {
            ((-c, -d), length(a, b), size)
        } else {
            ((a, b), length(c, d), size * stretch)
        };
        let scale = length(along.0, along.1);
        let sign = if sign < 0.0 { -1.0 } else { 1.0 };
        let along = if scale > 0.0 {
            (along.0 / scale * sign, along.1 / scale * sign)
        } else {
            (1.0, 0.0)
        };
        let stretch = if font.down { 1.0 } else { stretch.abs() };
        self.drawing.runs.push(Run {
            by_table: by_table..self.drawing.by_table.len(),
            by_name: by_name..self.drawing.by_name.len(),
            x,
            y,
            along,
            width: width * sign * scale * stretch,
            size: (high * size).abs(),
            goes_on: self.goes_on,
        });
        self.goes(if font.down { -width } else { width });
        self.goes_on = true;
        Ok(())
    }
}
