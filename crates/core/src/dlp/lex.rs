//! Finds number candidates in one pass over the text.
//!
//! The text is cut into atoms, the longest runs of ASCII letters and digits. A
//! layout says how a number may be written: how long each group is, what it is
//! made of and what may stand between two groups. Each atom is tried only
//! against the layouts whose first group has its length, so the work for one
//! atom does not depend on how long the text is.

/// What a group of a number is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chars {
    Digits,
    Upper,
    UpperOrDigit,
    /// Letters of either case and digits. A layout with such a group is for what
    /// has a small letter in it: in capitals the number is of another layout.
    AnyCase,
}

/// One group: a run of exactly `len` characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group {
    pub len: u8,
    pub chars: Chars,
}

/// One way to write a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub groups: &'static [Group],
    /// What may stand between two groups, one character each time.
    pub seps: &'static str,
    /// The same separator throughout.
    pub uniform: bool,
}

/// A stretch of text that fits a layout. No checksum has been looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Candidate {
    /// The layout's place in the list the [`Lexer`] was built from.
    pub layout: usize,
    pub start: usize,
    pub end: usize,
    /// The groups with nothing between them, in capitals.
    pub compact: Vec<u8>,
}

#[derive(Debug)]
struct Atom {
    start: usize,
    end: usize,
    all_digits: bool,
    /// No letter, digit or `_` of any script touches it.
    alone: bool,
    /// The one separator between this atom and the next.
    link: Option<u8>,
}

/// Layouts, filed by the length of their first group.
#[derive(Debug)]
pub(super) struct Lexer {
    layouts: Vec<Layout>,
    by_first_len: Vec<Vec<usize>>,
}

impl Lexer {
    pub fn new(layouts: Vec<Layout>) -> Self {
        let mut by_first_len = vec![Vec::new(); usize::from(u8::MAX) + 1];
        for (i, layout) in layouts.iter().enumerate() {
            if let Some(first) = layout.groups.first() {
                by_first_len[usize::from(first.len)].push(i);
            }
        }
        Self {
            layouts,
            by_first_len,
        }
    }

    /// Every candidate in `text`, and how many groups were compared to find
    /// them. Candidates come by start, then in the order of the layouts.
    pub fn candidates(&self, text: &str) -> (Vec<Candidate>, usize) {
        let atoms = atoms(text);
        let mut out = Vec::new();
        let mut steps = 0;
        for (i, atom) in atoms.iter().enumerate() {
            let Some(layouts) = self.by_first_len.get(atom.end - atom.start) else {
                continue;
            };
            for &layout in layouts {
                if let Some((end, compact)) =
                    fits(text, &atoms, i, &self.layouts[layout], &mut steps)
                {
                    out.push(Candidate {
                        layout,
                        start: atom.start,
                        end,
                        compact,
                    });
                }
            }
        }
        (out, steps)
    }
}

fn atoms(text: &str) -> Vec<Atom> {
    let bytes = text.as_bytes();
    let mut out: Vec<Atom> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        let mut all_digits = true;
        while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
            all_digits &= bytes[i].is_ascii_digit();
            i += 1;
        }
        if let Some(before) = out.last_mut() {
            if start == before.end + 1 && b" .-/+".contains(&bytes[before.end]) {
                before.link = Some(bytes[before.end]);
            }
        }
        let touches = |c: char| c.is_alphanumeric() || c == '_';
        out.push(Atom {
            start,
            end: i,
            all_digits,
            alone: !text[..start].chars().next_back().is_some_and(touches)
                && !text[i..].chars().next().is_some_and(touches),
            link: None,
        });
    }
    out
}

/// Whether the atoms from `first` on are written as `layout` says: where the
/// number ends, and its compact form.
fn fits(
    text: &str,
    atoms: &[Atom],
    first: usize,
    layout: &Layout,
    steps: &mut usize,
) -> Option<(usize, Vec<u8>)> {
    let bytes = text.as_bytes();
    let window = atoms.get(first..first + layout.groups.len())?;
    let mut compact = Vec::new();
    for (atom, group) in window.iter().zip(layout.groups) {
        *steps += 1;
        let run = &bytes[atom.start..atom.end];
        let made_of = |b: &u8| match group.chars {
            Chars::Digits => b.is_ascii_digit(),
            Chars::Upper => b.is_ascii_uppercase(),
            Chars::UpperOrDigit => b.is_ascii_uppercase() || b.is_ascii_digit(),
            Chars::AnyCase => b.is_ascii_alphanumeric(),
        };
        if !atom.alone || run.len() != usize::from(group.len) || !run.iter().all(made_of) {
            return None;
        }
        compact.extend_from_slice(run);
    }
    if layout.groups.iter().any(|g| g.chars == Chars::AnyCase)
        && !compact.iter().any(u8::is_ascii_lowercase)
    {
        return None;
    }
    compact.make_ascii_uppercase();

    let (last, inner) = window.split_last()?;
    let mut links = Vec::with_capacity(inner.len());
    for atom in inner {
        links.push(atom.link.filter(|l| layout.seps.as_bytes().contains(l))?);
    }
    if layout.uniform && links.windows(2).any(|pair| pair[0] != pair[1]) {
        return None;
    }

    // More of the same on either side makes this a piece of a longer number.
    let goes_on = |link: Option<u8>, inside: Option<&u8>, digits: bool| {
        digits
            && link.is_some_and(|l| match inside {
                Some(inside) => l == *inside,
                None => matches!(l, b'.' | b'-' | b'/'),
            })
    };
    let before = first.checked_sub(1).map(|i| &atoms[i]);
    let after = atoms.get(first + window.len());
    if before.is_some_and(|a| goes_on(a.link, links.first(), a.all_digits))
        || after.is_some_and(|a| goes_on(last.link, links.last(), a.all_digits))
    {
        return None;
    }
    if is_a_fraction(bytes, window[0].start) || compact.iter().all(|b| *b == compact[0]) {
        return None;
    }
    Some((last.end, compact))
}

/// Digits after a `.` that no letter precedes: `.25`, `0.25`, but not `no.25`.
fn is_a_fraction(bytes: &[u8], start: usize) -> bool {
    start >= 1 && bytes[start - 1] == b'.' && (start < 2 || !bytes[start - 2].is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn d(len: u8) -> Group {
        Group {
            len,
            chars: Chars::Digits,
        }
    }

    const fn x(len: u8) -> Group {
        Group {
            len,
            chars: Chars::UpperOrDigit,
        }
    }

    const fn u(len: u8) -> Group {
        Group {
            len,
            chars: Chars::Upper,
        }
    }

    const fn layout(groups: &'static [Group], seps: &'static str, uniform: bool) -> Layout {
        Layout {
            groups,
            seps,
            uniform,
        }
    }

    const LAYOUTS: [Layout; 7] = [
        layout(&[d(9)], "", true),
        layout(&[d(3), d(2), d(4)], "- ", true),
        layout(&[x(9)], "", true),
        layout(&[u(3), d(3), d(3), d(3)], "-.", false),
        layout(&[d(2), d(3), d(3), d(3)], " ", true),
        layout(&[d(1), d(2)], "+", true),
        layout(&[d(3), d(4), d(4), d(2)], ". ", true),
    ];

    /// `(layout, matched text)` for every candidate.
    fn read(text: &str) -> Vec<(usize, &str)> {
        Lexer::new(LAYOUTS.to_vec())
            .candidates(text)
            .0
            .into_iter()
            .map(|c| (c.layout, &text[c.start..c.end]))
            .collect()
    }

    #[test]
    fn a_number_is_found_in_each_way_it_is_written() {
        assert_eq!(read("n 536904399."), [(0, "536904399"), (2, "536904399")]);
        assert_eq!(read("536-90-4399"), [(1, "536-90-4399")]);
        assert_eq!(read("536 90 4399"), [(1, "536 90 4399")]);
        assert_eq!(read("AB123456C"), [(2, "AB123456C")]);
        assert_eq!(read("CHE-109.322.551"), [(3, "CHE-109.322.551")]);
        assert_eq!(read("no.536904399").len(), 2, "a label's full stop");
        let lexer = Lexer::new(LAYOUTS.to_vec());
        let (found, _) = lexer.candidates("\u{43d}: 536-90-4399");
        assert_eq!(found[0].compact, b"536904399");
    }

    #[test]
    fn a_number_written_another_way_is_not_found() {
        for text in [
            "536-90 4399",      // two separators where one is asked for
            "536.90.4399",      // a separator the layout does not name
            "536--90-4399",     // two characters between groups
            "ab123456c",        // lower case
            "5369043990",       // one digit more
            "x536904399",       // runs on from a letter
            "\u{436}536904399", // of any script
            "536904399_1",      // and into an underscore
            "555555555",        // one digit throughout
            "0.536904399",      // a fraction
            ".536904399",
        ] {
            assert_eq!(read(text), [], "{text}");
        }
    }

    #[test]
    fn a_number_in_small_letters_is_read_in_capitals_by_a_layout_for_it() {
        const ANY: Group = Group {
            len: 9,
            chars: Chars::AnyCase,
        };
        let lexer = Lexer::new(vec![layout(&[ANY], "", true)]);
        for text in ["ab123456c", "Ab123456C"] {
            let (found, _) = lexer.candidates(text);
            assert_eq!(found.len(), 1, "{text}");
            assert_eq!(found[0].compact, b"AB123456C");
        }
        for text in ["AB123456C", "536904399", "ab12345-c", "aaaaAaaaa"] {
            assert_eq!(lexer.candidates(text).0, [], "{text}");
        }
    }

    #[test]
    fn a_piece_of_a_longer_number_is_not_a_number() {
        assert_eq!(read("536-90-4399-1"), []);
        assert_eq!(read("1-536-90-4399"), []);
        assert_eq!(read("536904399-12"), []);
        assert_eq!(read("7/536904399"), []);
        assert_eq!(read("536904399.5"), []);
        // Another separator, or a word, starts something new.
        assert_eq!(read("1 536-90-4399 7"), [(1, "536-90-4399")]);
        assert_eq!(read("SSN-536-90-4399"), [(1, "536-90-4399")]);
        assert_eq!(read("536904399 12").len(), 2);
    }

    /// Say it the slow way: at every start and every end, does the text between
    /// them read as the layout? No atoms, no index by length.
    fn slow(text: &str) -> Vec<(usize, usize, usize)> {
        let b = text.as_bytes();
        let word = |i: usize| b.get(i).is_some_and(u8::is_ascii_alphanumeric);
        let mut out = Vec::new();
        for start in 0..b.len() {
            for (n, l) in LAYOUTS.iter().enumerate() {
                let mut at = start;
                let mut seps = Vec::new();
                let mut compact = Vec::new();
                let mut ok = start == 0 || !word(start - 1);
                for (g, group) in l.groups.iter().enumerate() {
                    if g > 0 {
                        ok = ok && b.get(at).is_some_and(|s| l.seps.as_bytes().contains(s));
                        seps.push(b.get(at).copied().unwrap_or(0));
                        at += 1;
                    }
                    for _ in 0..group.len {
                        ok = ok
                            && b.get(at).is_some_and(|c| match group.chars {
                                Chars::Digits => c.is_ascii_digit(),
                                Chars::Upper => c.is_ascii_uppercase(),
                                Chars::UpperOrDigit => c.is_ascii_digit() || c.is_ascii_uppercase(),
                                Chars::AnyCase => c.is_ascii_alphanumeric(),
                            });
                        compact.push(b.get(at).copied().unwrap_or(0));
                        at += 1;
                    }
                }
                ok = ok && !word(at) && (!l.uniform || seps.iter().all(|s| *s == seps[0]));
                ok = ok && !compact.iter().all(|c| *c == compact[0]);
                if !ok {
                    continue;
                }
                // The whole run of letters and digits past one separator.
                let left = (start >= 2 && word(start - 2)).then(|| {
                    let from = (0..start - 1).rev().take_while(|i| word(*i)).last();
                    &b[from.unwrap_or(0)..start - 1]
                });
                let right = word(at + 1).then(|| {
                    let to = (at + 1..b.len()).take_while(|i| word(*i)).last();
                    &b[at + 1..=to.unwrap_or(at + 1)]
                });
                let numeric =
                    |r: Option<&[u8]>| r.is_some_and(|r| r.iter().all(u8::is_ascii_digit));
                let joins = |sep: u8, inside: Option<&u8>| match inside {
                    Some(inside) => sep == *inside,
                    None => b".-/".contains(&sep),
                };
                if (numeric(left) && joins(b[start - 1], seps.first()))
                    || (numeric(right) && joins(b[at], seps.last()))
                {
                    continue;
                }
                if start >= 1
                    && b[start - 1] == b'.'
                    && !(start >= 2 && b[start - 2].is_ascii_alphabetic())
                {
                    continue;
                }
                out.push((n, start, at));
            }
        }
        out
    }

    #[test]
    fn the_lexer_agrees_with_a_brute_force_reference() {
        // Halves of numbers: single groups at random almost never make one.
        const PIECES: [&str; 21] = [
            "536-90",
            "-4399",
            "536 90",
            " 4399",
            "536904399",
            "AB123456C",
            "CHE-109",
            ".322.551",
            "12 345",
            " 678 901",
            "756.9217",
            ".0769.85",
            "1+23",
            "7",
            "a",
            " ",
            "-",
            ".",
            "/",
            "+",
            ",\n",
        ];
        let lexer = Lexer::new(LAYOUTS.to_vec());
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut found = [0usize; LAYOUTS.len()];
        for _ in 0..20_000 {
            let mut text = String::new();
            for _ in 0..12 {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                let pick = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize;
                text.push_str(PIECES[pick % PIECES.len()]);
            }
            let fast: Vec<_> = lexer
                .candidates(&text)
                .0
                .iter()
                .map(|c| (c.layout, c.start, c.end))
                .collect();
            assert_eq!(fast, slow(&text), "{text:?}");
            for (n, ..) in fast {
                found[n] += 1;
            }
        }
        // A reference that never finds anything agrees with everything.
        assert!(
            found.iter().all(|n| *n > 50),
            "came up too rarely: {found:?}"
        );
    }

    #[test]
    fn the_work_grows_with_the_text_and_no_faster() {
        let lexer = Lexer::new(LAYOUTS.to_vec());
        for unit in ["1 ", "12 34 56 ", "536-90-4399 ", "123.", "7", "A1-"] {
            let steps = |n: usize| lexer.candidates(&unit.repeat(n)).1;
            assert!(steps(8_000) <= 2 * steps(4_000) + 64, "{unit:?}");
        }
    }
}
