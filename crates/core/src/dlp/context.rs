//! The words beside a number: what tells a tax number from an order number.
//!
//! A word is looked up as its letters alone, lower case and without marks, so
//! `Steuer-ID`, `steuer_id`, `SteuerID` and `STEUER ID` are one word and
//! `Numéro fiscal` is found where a form has `NUMERO FISCAL`. A short word that
//! means something else in small letters (`nie`, `pan`, `tin`) counts only in
//! capitals, except in the name of a field, where nobody writes capitals.

use std::collections::HashMap;

/// How far from a number a word may be, in characters, the word included.
pub(super) const WINDOW: usize = 50;

/// The longest word, in tokens: `numéro d'identification au répertoire` is five.
const MAX_TOKENS: usize = 6;

/// One word of a pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Word<'a> {
    pub text: &'a str,
    /// Counts only in capitals or in a field's name.
    pub acronym: bool,
}

/// A word found beside a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Hit {
    /// The number the word was filed under.
    pub word: usize,
    /// Characters between it and the number.
    pub distance: usize,
    pub before: bool,
    /// It stands after the number and is the name of the value that comes next.
    pub names_next: bool,
    /// Where it stands, to tell whether two hits are one word.
    pub start: usize,
    pub end: usize,
}

/// Words by their letters.
#[derive(Debug, Default)]
pub(super) struct WordBook {
    by_letters: HashMap<String, Vec<Filed>>,
}

/// One word as it is filed.
#[derive(Debug, Clone, Copy)]
struct Filed {
    id: usize,
    acronym: bool,
    /// Run together it is taken as an acronym is: `NI no` is not a `niño`.
    apart: bool,
    /// Short and without marks, so that a word with one is another: a `nino` is
    /// not a `niño`.
    plain: bool,
}

impl WordBook {
    /// File `word` under the number `id`. A word may be filed under several.
    pub fn add(&mut self, word: Word<'_>, id: usize) {
        /// Letters in a word too short to be told from another when run together.
        const SHORT: usize = 4;
        let letters = letters_of(word.text);
        let no_letter = |c: char| !c.is_alphabetic();
        let parts = word.text.trim_matches(no_letter).contains(no_letter);
        let short = letters.chars().count() <= SHORT;
        let filed = Filed {
            id,
            acronym: word.acronym,
            apart: parts && short,
            plain: short && word.text.is_ascii(),
        };
        self.by_letters.entry(letters).or_default().push(filed);
    }
}

/// A run of letters in one case pattern: `customerSsn` is two.
#[derive(Debug)]
struct Token {
    start: usize,
    end: usize,
    /// Its letters in [`Words::letters`].
    letters: (usize, usize),
    capitals: bool,
    /// Whether a letter of it has a mark, which no acronym's has.
    marked: bool,
}

/// The letters of a text, cut into tokens. Built once per text.
#[derive(Debug)]
pub(super) struct Words<'a> {
    text: &'a str,
    letters: String,
    tokens: Vec<Token>,
}

impl<'a> Words<'a> {
    pub fn new(text: &'a str) -> Self {
        let mut out = Self {
            text,
            letters: String::new(),
            tokens: Vec::new(),
        };
        // The token being read, and whether its last letter was a small one.
        let mut open: Option<(Token, bool)> = None;
        for (i, c) in text.char_indices() {
            // A mark written after its letter belongs to it.
            let mark = matches!(c, '\u{300}'..='\u{36F}');
            if !(c.is_alphabetic() || (mark && open.is_some())) {
                out.tokens.extend(open.take().map(|(t, _)| t));
                continue;
            }
            if c.is_uppercase() && open.as_ref().is_some_and(|(_, small)| *small) {
                out.tokens.extend(open.take().map(|(t, _)| t));
            }
            let (token, small) = open.get_or_insert_with(|| {
                let at = out.letters.len();
                let token = Token {
                    start: i,
                    end: i,
                    letters: (at, at),
                    capitals: true,
                    marked: false,
                };
                (token, false)
            });
            token.marked |= mark || matches!(c, '\u{C0}'..='\u{24F}');
            if !mark {
                fold(c, &mut out.letters);
                *small = c.is_lowercase();
                token.capitals &= !*small;
            }
            token.end = i + c.len_utf8();
            token.letters.1 = out.letters.len();
        }
        out.tokens.extend(open.map(|(t, _)| t));
        out
    }

    /// Every word of `book` within `window` characters of `start..end`, and how
    /// many look-ups that took. No token is looked at twice for one number,
    /// so the work is bounded by the window, not by the text.
    pub fn near(
        &self,
        book: &WordBook,
        start: usize,
        end: usize,
        window: usize,
    ) -> (Vec<Hit>, usize) {
        let from = self.text[..start]
            .char_indices()
            .rev()
            .nth(window - 1)
            .map_or(0, |(i, _)| i);
        let to = self.text[end..]
            .char_indices()
            .nth(window)
            .map_or(self.text.len(), |(i, _)| end + i);
        let mut hits = Vec::new();
        let mut steps = 0;
        for (lo, hi, before) in [(from, start, true), (end, to, false)] {
            let first = self.tokens.partition_point(|t| t.start < lo);
            let last = self.tokens.partition_point(|t| t.end <= hi);
            for i in first..last {
                let found = hits.len();
                for j in i..last.min(i + MAX_TOKENS) {
                    if j > i && !self.joined(j - 1, j) {
                        break;
                    }
                    steps += 1;
                    let letters = &self.letters[self.tokens[i].letters.0..self.tokens[j].letters.1];
                    let Some(words) = book.by_letters.get(letters) else {
                        continue;
                    };
                    let (a, b) = (self.tokens[i].start, self.tokens[j].end);
                    let gap = if before {
                        &self.text[b..start]
                    } else {
                        &self.text[end..a]
                    };
                    let distance = gap.chars().count();
                    for filed in words {
                        if self.reads_as(filed, i, j) {
                            hits.push(Hit {
                                word: filed.id,
                                distance,
                                before,
                                names_next: false,
                                start: a,
                                end: b,
                            });
                        }
                    }
                }
                if !before && hits.len() > found {
                    steps += 1;
                    let next = self.begins_a_name(i);
                    hits[found..].iter_mut().for_each(|h| h.names_next = next);
                }
            }
        }
        (hits, steps)
    }

    /// Every word of `book` anywhere in the text: what it is filed under, where
    /// it starts and ends. Of the words that start at one place, the longest.
    pub fn all(&self, book: &WordBook) -> Vec<(usize, usize, usize)> {
        let mut out = Vec::new();
        for i in 0..self.tokens.len() {
            let mut longest = None;
            for j in i..self.tokens.len().min(i + MAX_TOKENS) {
                if j > i && !self.joined(j - 1, j) {
                    break;
                }
                let letters = &self.letters[self.tokens[i].letters.0..self.tokens[j].letters.1];
                let end = self.tokens[j].end;
                let words = book.by_letters.get(letters);
                let found = words.and_then(|words| words.iter().find(|w| self.reads_as(w, i, j)));
                if let Some(filed) = found {
                    longest = Some((filed.id, self.tokens[i].start, end));
                }
            }
            out.extend(longest);
        }
        out
    }

    /// Whether tokens `i` to `j`, whose letters are those of `filed`, are that word.
    fn reads_as(&self, filed: &Filed, i: usize, j: usize) -> bool {
        let tokens = &self.tokens[i..=j];
        let unmarked = tokens.iter().all(|t| !t.marked);
        if !filed.acronym && (!filed.apart || j > i) {
            return unmarked || !filed.plain;
        }
        let capitals = tokens.iter().all(|t| t.capitals);
        unmarked && (capitals || self.names_a_field(tokens[j - i].end))
    }

    /// Whether two neighbouring tokens may be parts of one word: at most one
    /// joining sign and then at most three white spaces between them.
    fn joined(&self, a: usize, b: usize) -> bool {
        let gap = &self.text[self.tokens[a].end..self.tokens[b].start];
        let spaces = gap
            .strip_prefix(['-', '_', '.', '/', '\'', '\u{2019}'])
            .unwrap_or(gap);
        spaces.chars().all(char::is_whitespace) && spaces.chars().count() <= 3
    }

    /// Whether the token, with what is written as one with it, is the name of a
    /// field: `EIN:`, `EIN number:`, `"ein" =`.
    fn begins_a_name(&self, i: usize) -> bool {
        let last = self.tokens.len().min(i + MAX_TOKENS);
        (i..last)
            .take_while(|&j| j == i || self.joined(j - 1, j))
            .any(|j| self.names_a_field(self.tokens[j].end))
    }

    /// Whether the word that ends at `end` is in the name of a field: nothing
    /// but letters, digits and `_` up to a quotation mark or none, and then `:`
    /// or `=`.
    fn names_a_field(&self, end: usize) -> bool {
        const LONGEST: usize = 64;
        let rest = &self.text[end..];
        let name = rest
            .char_indices()
            .take(LONGEST)
            .find(|(_, c)| !(c.is_alphanumeric() || *c == '_'))
            .map_or("", |(i, _)| &rest[i..]);
        let name = name.trim_start_matches('\\');
        let name = name.strip_prefix(['"', '\'']).unwrap_or(name);
        name.chars()
            .take(4)
            .find(|c| !c.is_whitespace())
            .is_some_and(|c| c == ':' || c == '=')
    }
}

/// The letters of `text` as words are compared, run together.
pub(super) fn letters_of(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().filter(|c| c.is_alphabetic()) {
        fold(c, &mut out);
    }
    out
}

/// Add `c` as it is compared: small, and a Latin letter without its marks. The
/// Cyrillic letters that Unicode also writes as a letter and a mark lose it too,
/// so both spellings are one.
fn fold(c: char, out: &mut String) {
    for c in c.to_lowercase() {
        let plain = match c {
            'à'..='å' | 'ā' | 'ă' | 'ą' => "a",
            'æ' => "ae",
            'ç' | 'ć' | 'č' => "c",
            'ď' | 'đ' => "d",
            'è'..='ë' | 'ē' | 'ė' | 'ę' | 'ě' => "e",
            'ì'..='ï' | 'ī' | 'į' => "i",
            'ł' => "l",
            'ñ' | 'ń' | 'ň' => "n",
            'ò'..='ö' | 'ø' | 'ō' | 'ő' => "o",
            'œ' => "oe",
            'ř' => "r",
            'ś' | 'š' => "s",
            'ß' => "ss",
            'ť' => "t",
            'ù'..='ü' | 'ū' | 'ů' | 'ű' => "u",
            'ý' | 'ÿ' => "y",
            'ź' | 'ż' | 'ž' => "z",
            'й' => "и",
            'ї' => "і",
            'ё' => "е",
            '\u{300}'..='\u{36F}' => "",
            other => {
                out.push(other);
                continue;
            }
        };
        out.push_str(plain);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: [(&str, bool); 9] = [
        ("Steuer-ID", false),
        ("numéro de sécurité sociale", false),
        ("BSN", true),
        ("P. IVA", false),
        ("РНОКПП", false),
        ("ідентифікаційний код", false),
        ("fødselsnummer", false),
        ("C.F.", true),
        ("NHS number", false),
    ];

    /// `text` has one `#`, which stands for the number.
    fn read(text: &str) -> Vec<(&'static str, usize, bool)> {
        let mut book = WordBook::default();
        for (id, (text, acronym)) in WORDS.into_iter().enumerate() {
            book.add(Word { text, acronym }, id);
        }
        let at = text.find('#').unwrap();
        let (hits, _) = Words::new(text).near(&book, at, at + 1, WINDOW);
        hits.into_iter()
            .map(|h| (WORDS[h.word].0, h.distance, h.before))
            .collect()
    }

    fn found(text: &str, word: &str) -> bool {
        read(text).iter().any(|(w, ..)| *w == word)
    }

    #[test]
    fn a_word_is_found_however_it_is_joined() {
        for text in [
            "Steuer-ID: #",
            "steuer_id=#",
            "SteuerID #",
            "STEUER ID #",
            "{\"kundeSteuerId\": #}",
            "Steuer- ID #",
        ] {
            assert!(found(text, "Steuer-ID"), "{text}");
        }
        for text in ["P.IVA #", "P. IVA #", "PIVA #", "p.iva #"] {
            assert!(found(text, "P. IVA"), "{text}");
        }
        for text in [
            "Steuer, ID #",
            "Steuer    ID #",
            "Steuer--ID #",
            "Steuerideal #",
        ] {
            assert!(!found(text, "Steuer-ID"), "{text}");
        }
    }

    #[test]
    fn diacritics_and_case_do_not_matter_for_a_phrase() {
        for text in [
            "Numéro de sécurité sociale : #",
            "NUMERO DE SECURITE SOCIALE #",
            "nume\u{301}ro de se\u{301}curite\u{301} sociale #",
        ] {
            assert!(found(text, "numéro de sécurité sociale"), "{text}");
        }
        assert!(found("Fodselsnummer #", "fødselsnummer"));
        for text in [
            "Ідентифікаційний код #",
            "ідентифікаціи\u{306}нии\u{306} код #",
            "рнокпп #",
        ] {
            assert_eq!(read(text).len(), 1, "{text}");
        }
    }

    #[test]
    fn a_short_word_is_not_another_one_with_a_mark_or_without_a_space() {
        let mut book = WordBook::default();
        for (text, acronym) in [("NI no", false), ("NINO", true)] {
            book.add(Word { text, acronym }, 7);
        }
        let found = |text: &str| !Words::new(text).all(&book).is_empty();
        for text in [
            "NI no 1", "NI No. 1", "ni_no: 1", "niNo=1", "NINO 1", "nino: 1",
        ] {
            assert!(found(text), "{text}");
        }
        for text in [
            "el ni\u{F1}o 1",
            "NI\u{D1}O 1",
            "NIN\u{303}O 1",
            "\"ni\u{F1}o\": 1",
            "nino 1",
        ] {
            assert!(!found(text), "{text}");
        }
    }

    #[test]
    fn a_short_word_counts_in_small_letters_and_not_with_a_mark_it_does_not_have() {
        let found = |text: &str, word: &str| {
            let mut book = WordBook::default();
            let (text, acronym) = (Words::new(text), false);
            book.add(
                Word {
                    text: word,
                    acronym,
                },
                7,
            );
            !text.all(&book).is_empty()
        };
        for text in ["nino #", "Nino #", "NINO #"] {
            assert!(found(text, "NINO"), "{text}");
        }
        for text in ["ni\u{F1}o #", "NI\u{D1}O #", "nin\u{303}o: #"] {
            assert!(!found(text, "NINO"), "{text}");
        }
        assert!(found("r\u{10D} #", "r\u{10D}"), "a word that has the mark");
        assert!(found("num\u{E9}ro #", "numero"), "a longer word");
    }

    #[test]
    fn an_acronym_in_lower_case_is_not_a_word() {
        assert!(found("BSN #", "BSN"));
        assert!(found("C.F. #", "C.F."));
        for text in ["bsn #", "Bsn #", "the c.f. #", "BSNX #"] {
            assert_eq!(read(text), [], "{text}");
        }
    }

    #[test]
    fn an_acronym_in_a_field_name_is_a_word_in_any_case() {
        for text in [
            "bsn: #",
            "\"customer_bsn\": \"#\"",
            "\\\"bsn\\\":\\\"#\\\"",
            "customerBsn=#",
            "bsn_1 = #",
            "'bsn' : #",
        ] {
            assert!(found(text, "BSN"), "{text}");
        }
        for text in ["bsn, id: #", "bsn is: #", "bsn \"x\": #"] {
            assert!(!found(text, "BSN"), "{text}");
        }
    }

    #[test]
    fn a_word_fifty_chars_away_counts_and_fifty_one_does_not() {
        // The window holds the word whole: 3 letters and 47 between.
        let before = |n: usize| format!("BSN{}#", ".".repeat(n));
        let after = |n: usize| format!("#{}BSN", ".".repeat(n));
        assert_eq!(read(&before(47)), [("BSN", 47, true)]);
        assert_eq!(read(&before(48)), []);
        assert_eq!(read(&after(47)), [("BSN", 47, false)]);
        assert_eq!(read(&after(48)), []);
        assert_eq!(read(&(".".repeat(20) + &before(47))).len(), 1);
        assert_eq!(read(&(after(47) + "..")).len(), 1);
    }

    #[test]
    fn the_window_counts_chars_not_bytes() {
        // 47 characters of three bytes each.
        assert_eq!(read(&format!("BSN{}#", "\u{2014}".repeat(47))).len(), 1);
        assert_eq!(read(&format!("РНОКПП{}#", "\u{2014}".repeat(44))).len(), 1);
        assert_eq!(read(&format!("РНОКПП{}#", "\u{2014}".repeat(45))), []);
        assert_eq!(read(&format!("#{}РНОКПП", "\u{2014}".repeat(44))).len(), 1);
    }

    #[test]
    fn one_word_filed_twice_is_two_hits_at_one_place() {
        let mut book = WordBook::default();
        let word = Word {
            text: "personnummer",
            acronym: false,
        };
        book.add(word, 7);
        book.add(word, 9);
        let (hits, _) = Words::new("Personnummer: #").near(&book, 14, 15, WINDOW);
        let ids: Vec<usize> = hits.iter().map(|h| h.word).collect();
        assert_eq!(ids, [7, 9]);
        assert_eq!((hits[0].start, hits[0].end), (hits[1].start, hits[1].end));
    }

    #[test]
    fn the_work_for_one_number_does_not_grow_with_the_text() {
        let mut book = WordBook::default();
        book.add(
            Word {
                text: "BSN",
                acronym: true,
            },
            0,
        );
        for unit in ["a ", "aB", "a_", "\u{434} "] {
            let steps = |n: usize| {
                let half = unit.repeat(n);
                let text = format!("{half}#{half}");
                Words::new(&text)
                    .near(&book, half.len(), half.len() + 1, WINDOW)
                    .1
            };
            assert_eq!(steps(200), steps(2_000), "{unit:?}");
            assert!(steps(200) <= 2 * WINDOW * MAX_TOKENS, "{unit:?}");
        }
    }
}
