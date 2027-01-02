//! The objects of a PDF, and the words in which they, its pages and its tables of letters
//! are written. What is not in the grammar is refused and never passed over.
use crate::Why;

pub(super) type Name = Vec<u8>;

/// How deep objects nest. They are read on the stack.
const DEEP: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Object {
    Null,
    Bool,
    Int(i64),
    Real(f64),
    Name(Name),
    Text(Vec<u8>),
    Array(Vec<Object>),
    Dict(Dict),
    /// The number and the generation of another object.
    Ref(u32, u16),
}

/// Its keys in their order, each once.
#[derive(Debug, Clone, PartialEq, Default)]
pub(super) struct Dict(Vec<(Name, Object)>);

impl Dict {
    /// `None` when two values have one key, of which readers take the one or the other.
    fn of(mut pairs: Vec<(Name, Object)>) -> Option<Dict> {
        pairs.sort_by(|(a, _), (b, _)| a.cmp(b));
        let twice = pairs.iter().zip(pairs.iter().skip(1));
        let mut twice = twice.filter(|((a, _), (b, _))| a == b);
        twice.next().is_none().then_some(Dict(pairs))
    }

    /// What stands under a key. Null says the same as nothing.
    pub fn get(&self, key: &str) -> Option<&Object> {
        self.named(key.as_bytes())
    }

    pub fn named(&self, key: &[u8]) -> Option<&Object> {
        let at = self.0.binary_search_by(|(k, _)| k.as_slice().cmp(key));
        let (_, value) = self.0.get(at.ok()?)?;
        (*value != Object::Null).then_some(value)
    }

    pub fn pairs(&self) -> impl Iterator<Item = (&Name, &Object)> {
        self.0.iter().map(|(key, value)| (key, value))
    }

    /// Whether the name under a key is this one.
    pub fn says(&self, key: &str, name: &str) -> bool {
        self.get(key).and_then(Object::name) == Some(name.as_bytes())
    }
}

impl Object {
    pub fn name(&self) -> Option<&[u8]> {
        match self {
            Object::Name(name) => Some(name),
            _ => None,
        }
    }

    pub fn dict(&self) -> Option<&Dict> {
        match self {
            Object::Dict(dict) => Some(dict),
            _ => None,
        }
    }

    pub fn array(&self) -> Option<&[Object]> {
        match self {
            Object::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn number(&self) -> Option<f64> {
        match self {
            // One that is too large for it is written out and read again.
            Object::Int(number) => match i32::try_from(*number) {
                Ok(number) => Some(f64::from(number)),
                Err(_) => number.to_string().parse().ok(),
            },
            Object::Real(number) => Some(*number),
            _ => None,
        }
    }

    /// A whole number that is none below zero.
    pub fn size(&self) -> Option<usize> {
        match self {
            Object::Int(number) => usize::try_from(*number).ok(),
            _ => None,
        }
    }
}

pub(super) enum Token<'a> {
    Value(Object),
    Open,
    Close,
    OpenDict,
    CloseDict,
    /// An operator, or a word of the file around its objects.
    Word(&'a [u8]),
    End,
}

pub(super) fn is_space(byte: u8) -> bool {
    matches!(byte, 0 | b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

fn is_regular(byte: u8) -> bool {
    !is_space(byte) && !b"()<>[]{}/%".contains(&byte)
}

/// The value of a hex digit.
pub(super) fn hex(byte: u8) -> Option<u8> {
    let digit = char::from(byte).to_digit(16)?;
    u8::try_from(digit).ok()
}

/// Bytes that are read word by word.
pub(super) struct Words<'a> {
    pub bytes: &'a [u8],
    pub at: usize,
    /// The comments that were passed, a line each.
    pub said: Vec<u8>,
    /// How many objects may still be read.
    pub nodes: usize,
    /// Whether an object may be one that stands elsewhere.
    refers: bool,
    /// What is said of bytes that are not in the grammar.
    why: Why,
}

impl<'a> Words<'a> {
    pub fn new(bytes: &'a [u8], refers: bool, nodes: usize, why: Why) -> Words<'a> {
        Words {
            bytes,
            at: 0,
            said: Vec::new(),
            nodes,
            refers,
            why,
        }
    }

    pub fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.at..).unwrap_or_default()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.bytes.get(self.at).copied()?;
        self.at = self.at.saturating_add(1);
        Some(byte)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    /// The bytes from here on for which this holds.
    fn run(&mut self, holds: fn(u8) -> bool) -> &'a [u8] {
        let rest = self.rest();
        let many = rest.iter().take_while(|byte| holds(**byte)).count();
        self.at = self.at.saturating_add(many);
        rest.get(..many).unwrap_or_default()
    }

    /// Pass over these bytes, which must be the next ones.
    pub fn must(&mut self, mark: &[u8]) -> Result<(), Why> {
        if !self.rest().starts_with(mark) {
            return Err(self.why);
        }
        self.at = self.at.saturating_add(mark.len());
        Ok(())
    }

    pub fn white(&mut self) {
        self.run(is_space);
    }

    /// Pass over white space and comments.
    pub fn blank(&mut self) {
        self.white();
        while self.peek() == Some(b'%') {
            let line = self.run(|byte| !matches!(byte, b'\r' | b'\n'));
            self.said.extend_from_slice(line);
            self.said.push(b'\n');
            self.white();
        }
    }

    pub fn token(&mut self) -> Result<Token<'a>, Why> {
        self.blank();
        let begins = self.rest();
        let Some(first) = self.next() else {
            return Ok(Token::End);
        };
        let one = || begins.get(..1).unwrap_or_default();
        Ok(match first {
            b'[' => Token::Open,
            b']' => Token::Close,
            b'(' => Token::Value(Object::Text(self.text()?)),
            b'/' => Token::Value(Object::Name(self.name()?)),
            b'<' if self.peek() == Some(b'<') => {
                self.next();
                Token::OpenDict
            }
            b'<' => Token::Value(Object::Text(self.digits()?)),
            b'>' if self.peek() == Some(b'>') => {
                self.next();
                Token::CloseDict
            }
            b'{' | b'}' => Token::Word(one()),
            b')' | b'>' => return Err(self.why),
            _ => {
                let more = self.run(is_regular).len();
                let word = begins.get(..=more).unwrap_or_default();
                match word {
                    b"null" => Token::Value(Object::Null),
                    b"true" | b"false" => Token::Value(Object::Bool),
                    [b'0'..=b'9' | b'+' | b'-' | b'.', ..] => {
                        Token::Value(number(word).ok_or(self.why)?)
                    }
                    word => Token::Word(word),
                }
            }
        })
    }

    fn name(&mut self) -> Result<Name, Why> {
        let written = self.run(is_regular);
        if !written.contains(&b'#') {
            return Ok(written.to_vec());
        }
        let mut name = Vec::with_capacity(written.len());
        let mut rest = written;
        while let Some((first, after)) = rest.split_first() {
            if *first != b'#' {
                name.push(*first);
                rest = after;
                continue;
            }
            let (digits, after) = after.split_first_chunk::<2>().ok_or(self.why)?;
            let [high, low] = digits.map(hex);
            name.push(high.zip(low).map(byte_of).ok_or(self.why)?);
            rest = after;
        }
        Ok(name)
    }

    /// A text in hex digits, of which a last one that is missing is zero.
    fn digits(&mut self) -> Result<Vec<u8>, Why> {
        let mut text = Vec::new();
        let mut high = None;
        loop {
            let byte = self.next().ok_or(self.why)?;
            if byte == b'>' {
                text.extend(high.map(|high| byte_of((high, 0))));
                return Ok(text);
            }
            if is_space(byte) {
                continue;
            }
            let digit = hex(byte).ok_or(self.why)?;
            match high.take() {
                Some(high) => text.push(byte_of((high, digit))),
                None => high = Some(digit),
            }
        }
    }

    /// A text in parentheses.
    fn text(&mut self) -> Result<Vec<u8>, Why> {
        let mut text = Vec::new();
        let mut open = 1_usize;
        loop {
            let byte = self.next().ok_or(self.why)?;
            match byte {
                b'(' => open = open.saturating_add(1),
                b')' => open = open.saturating_sub(1),
                b'\\' => {
                    text.extend(self.escaped()?);
                    continue;
                }
                b'\r' => {
                    self.line_feed();
                    text.push(b'\n');
                    continue;
                }
                _ => {}
            }
            if open == 0 {
                return Ok(text);
            }
            text.push(byte);
        }
    }

    /// The second half of an end of a line, which is one with the first.
    fn line_feed(&mut self) {
        if self.peek() == Some(b'\n') {
            self.next();
        }
    }

    /// What a backslash and the bytes after it stand for.
    fn escaped(&mut self) -> Result<Option<u8>, Why> {
        let byte = self.next().ok_or(self.why)?;
        Ok(Some(match byte {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'b' => 8,
            b'f' => 12,
            b'\n' => return Ok(None),
            b'\r' => {
                self.line_feed();
                return Ok(None);
            }
            b'0'..=b'7' => {
                let mut value = byte & 7;
                for _ in 0..2 {
                    match self.peek() {
                        Some(digit @ b'0'..=b'7') => {
                            // What is more than a byte holds is left out.
                            value = value.wrapping_shl(3) | (digit & 7);
                            self.next();
                        }
                        _ => break,
                    }
                }
                value
            }
            other => other,
        }))
    }

    /// The object that begins with this word.
    pub fn object(&mut self, begins: Token<'a>) -> Result<Object, Why> {
        self.within(begins, 0)
    }

    fn within(&mut self, begins: Token<'a>, deep: usize) -> Result<Object, Why> {
        self.nodes = self.nodes.checked_sub(1).ok_or(Why::TooLarge)?;
        if deep > DEEP {
            return Err(Why::TooLarge);
        }
        let deeper = deep.saturating_add(1);
        match begins {
            Token::Value(Object::Int(number)) if self.refers => {
                let (at, said) = (self.at, self.said.len());
                if let Some(refers) = self.refers_to(number) {
                    return Ok(refers);
                }
                self.at = at;
                self.said.truncate(said);
                Ok(Object::Int(number))
            }
            Token::Value(object) => Ok(object),
            Token::Open => {
                let mut items = Vec::new();
                loop {
                    match self.token()? {
                        Token::Close => return Ok(Object::Array(items)),
                        item => items.push(self.within(item, deeper)?),
                    }
                }
            }
            Token::OpenDict => {
                let mut pairs = Vec::new();
                loop {
                    let key = match self.token()? {
                        Token::CloseDict => break,
                        Token::Value(Object::Name(key)) => key,
                        _ => return Err(self.why),
                    };
                    let value = self.token()?;
                    pairs.push((key, self.within(value, deeper)?));
                }
                Dict::of(pairs).map(Object::Dict).ok_or(self.why)
            }
            _ => Err(self.why),
        }
    }

    /// The rest of a reference that begins with this number.
    fn refers_to(&mut self, number: i64) -> Option<Object> {
        let number = u32::try_from(number).ok()?;
        let Ok(Token::Value(Object::Int(generation))) = self.token() else {
            return None;
        };
        let generation = u16::try_from(generation).ok()?;
        matches!(self.token(), Ok(Token::Word(b"R"))).then_some(Object::Ref(number, generation))
    }

    /// A whole number that is none below zero, and is no reference.
    pub fn size(&mut self) -> Result<usize, Why> {
        match self.token()? {
            Token::Value(number) => number.size().ok_or(self.why),
            _ => Err(self.why),
        }
    }

    pub fn word(&mut self, word: &[u8]) -> Result<(), Why> {
        match self.token()? {
            Token::Word(here) if here == word => Ok(()),
            _ => Err(self.why),
        }
    }
}

pub(super) fn byte_of((high, low): (u8, u8)) -> u8 {
    high.wrapping_shl(4) | low
}

/// A number: a sign, digits, and one point among them.
fn number(word: &[u8]) -> Option<Object> {
    let text = std::str::from_utf8(word).ok()?;
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let plain = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    let (whole, part) = digits.split_once('.').unwrap_or((digits, ""));
    if !plain(whole) || !plain(part) || (whole.is_empty() && part.is_empty()) {
        return None;
    }
    if !digits.contains('.') {
        if let Ok(number) = text.parse() {
            return Some(Object::Int(number));
        }
    }
    text.parse().ok().map(Object::Real)
}
