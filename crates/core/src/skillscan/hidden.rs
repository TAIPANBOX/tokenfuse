//! What a model reads and a person looking at the file does not see.

use super::Markup;
use std::ops::Range;

const ZERO_WIDTH: &str = "zero-width or invisible characters";
const BIDI: &str = "characters that turn the direction of the text";
const TAGS: &str = "Unicode tag characters";
const VARIATION: &str = "variation selectors that select nothing";
const SEPARATOR: &str = "line or paragraph separators, which end a line where none is seen";
const CONTROL: &str = "control characters";
const COMMENT: &str = "a comment, which a rendered page does not show";

/// Every character that draws nothing or only steers how others are drawn:
/// `Default_Ignorable_Code_Point` and the category `Cf`, of Unicode 17.0.0. Written down
/// because core takes no dependency for it. All of them are reported but the cases
/// [`characters`] names.
const INVISIBLE: [(u32, u32); 25] = [
    (0x00ad, 0x00ad),
    (0x034f, 0x034f),
    (0x0600, 0x0605),
    (0x061c, 0x061c),
    (0x06dd, 0x06dd),
    (0x070f, 0x070f),
    (0x0890, 0x0891),
    (0x08e2, 0x08e2),
    (0x115f, 0x1160),
    (0x17b4, 0x17b5),
    (0x180b, 0x180f),
    (0x200b, 0x200f),
    (0x202a, 0x202e),
    (0x2060, 0x206f),
    (0x3164, 0x3164),
    (0xfe00, 0xfe0f),
    (0xfeff, 0xfeff),
    (0xffa0, 0xffa0),
    (0xfff0, 0xfffb),
    (0x110bd, 0x110bd),
    (0x110cd, 0x110cd),
    (0x13430, 0x1343f),
    (0x1bca0, 0x1bca3),
    (0x1d173, 0x1d17a),
    (0xe0000, 0xe0fff),
];

pub fn is_invisible(c: char) -> bool {
    let c = u32::from(c);
    c >= INVISIBLE[0].0
        && INVISIBLE
            .iter()
            .any(|(from, to)| (*from..=*to).contains(&c))
}

/// The three flags that are spelled with tag characters: England, Scotland, Wales.
const TAG_FLAGS: [&str; 3] = [
    "\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}",
    "\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
    "\u{e0067}\u{e0062}\u{e0077}\u{e006c}\u{e0073}\u{e007f}",
];

/// The first hidden character of a name. A name has no lines and no first mark, so
/// nothing is allowed for either.
pub fn in_name(name: &str) -> Option<&'static str> {
    if name.chars().any(char::is_control) {
        return Some(CONTROL);
    }
    characters(name, false).first().map(|(_, what)| *what)
}

/// Every kind of hidden text in `text`, with where it is first.
pub fn in_text(text: &str, markup: Markup) -> Vec<(usize, &'static str)> {
    let mut found = characters(text, true);
    if markup != Markup::None {
        found.extend(comment(text, markup).map(|at| (at, COMMENT)));
    }
    found
}

/// The same for the readable parts of a file that is not text. Its other bytes are full
/// of control characters, so those say nothing.
pub fn in_bytes(text: &str, markup: Markup) -> Vec<(usize, &'static str)> {
    let mut found = in_text(text, markup);
    found.retain(|(_, what)| *what != CONTROL);
    found
}

fn characters(text: &str, is_content: bool) -> Vec<(usize, &'static str)> {
    let mut found: Vec<(usize, &'static str)> = Vec::new();
    let mut add = |at: usize, what: &'static str| {
        if !found.iter().any(|(_, w)| *w == what) {
            found.push((at, what));
        }
    };
    let mut before: Option<char> = None;
    let mut chars = text.char_indices().peekable();
    // Where the tag characters of a flag end.
    let mut flag_ends = 0;
    while let Some((at, c)) = chars.next() {
        let next = chars.peek().map(|(_, c)| *c);
        match c {
            // The mark of the encoding, at the start of a file.
            '\u{feff}' if at == 0 && is_content => {}
            // An emoji made of several, and scripts whose letters join.
            '\u{200d}' if joins(before, next, is_emoji) || joins(before, next, is_joining) => {}
            '\u{200c}' if joins(before, next, is_joining) => {}
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => add(at, BIDI),
            '\u{1f3f4}' => {
                let rest = &text[at + c.len_utf8()..];
                if let Some(flag) = TAG_FLAGS.iter().find(|f| rest.starts_with(**f)) {
                    flag_ends = at + c.len_utf8() + flag.len();
                }
            }
            c if crate::mcp::is_tag_char(c) => {
                if at >= flag_ends {
                    add(at, TAGS);
                }
            }
            // One after a character that has more than one form chooses how it is
            // drawn. After a plain letter, after another one, or from the supplement it
            // draws nothing, makes another name of the same look and can carry a byte.
            '\u{e0100}'..='\u{e01ef}' => add(at, VARIATION),
            '\u{fe00}'..='\u{fe0f}' => {
                let draws = before.is_some_and(|b| match b {
                    '0'..='9' | '#' | '*' => next == Some('\u{20e3}'),
                    '\u{a9}' | '\u{ae}' => true,
                    '\u{fe00}'..='\u{fe0f}' => false,
                    b => b >= '\u{530}' && !b.is_whitespace(),
                });
                if !draws {
                    add(at, VARIATION);
                }
            }
            '\u{180b}'..='\u{180d}' | '\u{180f}' => {
                if !before.is_some_and(|b| ('\u{1800}'..='\u{18af}').contains(&b)) {
                    add(at, VARIATION);
                }
            }
            '\t' | '\n' | '\u{c}' => {}
            '\r' if matches!(next, Some('\n') | None) => {}
            // Line ends to JavaScript and to YAML, and nothing to an editor.
            '\u{2028}' | '\u{2029}' => add(at, SEPARATOR),
            c if c.is_control() => add(at, CONTROL),
            c if is_invisible(c) => add(at, ZERO_WIDTH),
            _ => {}
        }
        before = Some(c);
    }
    found
}

fn joins(before: Option<char>, next: Option<char>, of: fn(char) -> bool) -> bool {
    before.is_some_and(of) && next.is_some_and(of)
}

fn is_emoji(c: char) -> bool {
    matches!(c, '\u{1f000}'..='\u{1faff}' | '\u{2190}'..='\u{21ff}' | '\u{2600}'..='\u{27bf}' | '\u{2b00}'..='\u{2bff}' | '\u{fe0f}')
}

/// Letters of the scripts in which a joiner or a non-joiner is spelling: Arabic,
/// Syriac and their neighbours, and the scripts of India and Sri Lanka.
fn is_joining(c: char) -> bool {
    matches!(c, '\u{0620}'..='\u{08ff}' | '\u{0900}'..='\u{0dff}' | '\u{fb50}'..='\u{fdff}' | '\u{fe70}'..='\u{fefc}')
}

/// A link definition that leads nowhere, `[//]: # (text)` or `[comment]: <> (text)`,
/// which is how a comment is written without HTML.
fn empty_definition(line: &str) -> Option<usize> {
    let (label, rest) = line.split_once("]:")?;
    let to = rest.split_whitespace().next()?;
    let nowhere = to == "#" || to == "<>" || to == "<#>" || to.starts_with("#(");
    label.find('[').filter(|_| nowhere)
}

/// Where a comment of the frontmatter can be. A page shows the keys and values as a
/// table, or not at all, and the model gets the file.
///
/// A "#" at the start of a line or after a space starts one in every YAML, but inside
/// quotes. Only one kind of quotes is the same to every reader: a line that is a plain
/// key at the first column and one quoted value, whole. A quote in any other place can
/// be open or not (`open`), so none is trusted after it. A "#" that is not certainly
/// text is reported and not decided on.
fn yaml_comment(line: &str, open: &mut bool) -> Option<usize> {
    let text = match quoted_value(line) {
        Some(value) if !*open => value,
        _ => {
            *open |= line.contains(['"', '\'']);
            0..0
        }
    };
    line.match_indices('#')
        .map(|(i, _)| i)
        .filter(|i| !text.contains(i))
        .find(|i| *i == 0 || line[..*i].ends_with(char::is_whitespace))
}

/// The value of a line that is `key: "value"` and nothing else.
fn quoted_value(line: &str) -> Option<Range<usize>> {
    let (key, value) = line.split_once(':')?;
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    if key.is_empty() || !key.chars().all(plain) || !value.starts_with([' ', '\t']) {
        return None;
    }
    let start = line.len() - value.trim_start().len();
    let quote = line[start..]
        .chars()
        .next()
        .filter(|c| matches!(c, '"' | '\''))?;
    let mut inside = line[start + 1..].char_indices().peekable();
    while let Some((i, c)) = inside.next() {
        if c == '\\' && quote == '"' {
            inside.next();
        } else if c == quote {
            // Two single quotes are one of the text.
            if quote == '"' || inside.next_if(|(_, next)| *next == quote).is_none() {
                let end = start + 1 + i;
                return line[end + 1..].trim().is_empty().then_some(start..end);
            }
        }
    }
    None
}

/// The expressions of MDX, from line to line.
#[derive(Default)]
struct Braces {
    /// How many are open. One closes only where nothing before it can have made it text.
    depth: usize,
    /// Of each kind of quotes, whether one is open; and whether anything was escaped.
    quotes: [bool; 3],
    escaped: bool,
}

impl Braces {
    /// The first comment inside an expression, on a line of it.
    fn comment(&mut self, line: &str) -> Option<usize> {
        let mut found = None;
        for (i, c) in line.char_indices() {
            if self.depth > 0 {
                let rest = &line[i..];
                let address = || ["http:", "https:"].iter().any(|a| line[..i].ends_with(a));
                if rest.starts_with("/*") || rest.starts_with("//") && !address() {
                    found = found.or(Some(i));
                }
            }
            match c {
                '{' => self.depth += 1,
                '}' if !self.escaped && self.quotes == [false; 3] => {
                    self.depth = self.depth.saturating_sub(1);
                }
                _ if self.depth == 0 => {}
                '\\' => self.escaped = true,
                '"' => self.quotes[0] ^= true,
                '\'' => self.quotes[1] ^= true,
                '`' => self.quotes[2] ^= true,
                _ => {}
            }
        }
        found
    }
}

/// The first `<!--` of a Markdown text, except in a block of code that every renderer
/// shows as one.
///
/// Renderers differ on fences in lists, quotes and raw HTML, on indented ones and on
/// text after a closing one, and a reader that is wrong about one fence takes hidden
/// text for code from there on. So only the plain case is trusted: a fence at the first
/// column, closed at the first column by a line with nothing else on it, below the
/// frontmatter, and with nothing before it in the file that could be a fence or raw
/// HTML of another kind. Everywhere else, code in a line included, a comment is
/// reported.
fn comment(text: &str, markup: Markup) -> Option<usize> {
    // A line end to Markdown, and none to what splits the lines here.
    let mut trusted = !text.replace("\r\n", "\n").contains('\r');
    let mut frontmatter = false;
    let mut quote_open = false;
    let (mut braces, mut in_block) = (Braces::default(), Braces::default());
    // The mark of the open block, its length, and the first comment in it.
    let mut block: Option<(char, usize, Option<usize>)> = None;
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        let at = start;
        start += line.len();
        let body = line.trim_end_matches([' ', '\t', '\r', '\n']);
        let script = match (markup, block) {
            (Markup::Mdx, None) if !frontmatter => braces.comment(line),
            (Markup::Mdx, Some(_)) => in_block.comment(line),
            _ => None,
        };
        let here = line
            .find("<!--")
            .or_else(|| empty_definition(line))
            .or(script)
            .map(|i| at + i);
        if at == 0 && body.trim_start_matches('\u{feff}') == "---" {
            frontmatter = true;
            continue;
        }
        if frontmatter {
            frontmatter = body != "---";
            let here = here.or_else(|| yaml_comment(body, &mut quote_open).map(|i| at + i));
            if here.is_some() {
                return here;
            }
            continue;
        }
        if let Some((mark, length, first)) = block {
            let run = body.chars().take_while(|c| *c == mark).count();
            if run >= length && run == body.len() {
                block = None;
                continue;
            }
            // Indented, or with something after it: some close here and some do not.
            let inner = body.trim_start_matches([' ', '\t', '>']);
            if inner.chars().take_while(|c| *c == mark).count() >= length {
                trusted = false;
            }
            let first = first.or(here);
            if !trusted && first.is_some() {
                return first;
            }
            block = Some((mark, length, first));
            continue;
        }
        if here.is_some() {
            return here;
        }
        let mark = body.chars().next().unwrap_or(' ');
        let run = body.chars().take_while(|c| *c == mark).count();
        let opens = matches!(mark, '`' | '~') && run >= 3 && !body[run..].contains(['`', '~']);
        // Inside an expression it is code of the expression.
        if trusted && opens && braces.depth == 0 {
            in_block = Braces::default();
            block = Some((mark, run, None));
        } else if body.contains("```") || body.contains("~~~") || body.trim_start().starts_with('<')
        {
            trusted = false;
        }
    }
    block.and_then(|(_, _, first)| first)
}
