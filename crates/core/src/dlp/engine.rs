//! Puts a number, its check and the word beside it together, and says once what
//! it is.
//!
//! Every way to read a stretch of text is collected first and settled after, so
//! the answer does not depend on which rule ran first. Three things hold
//! whatever the readings are: one stretch gives one finding, no byte that some
//! reading would mask is left because another reading won, and turning a pack
//! on to watch never weakens one that acts.
//!
//! A long text is read in parts that overlap, so what is held beside it does not
//! grow with it. What is found in the overlap belongs to the part it begins in.

use super::context::{Hit, Word, WordBook, Words, WINDOW};
use super::lex::{Candidate, Layout, Lexer};
use super::packs::{Class, KindSpec, Pack, Verdict};
use super::view::View;
use super::{
    auth, cards, digit, json, pii_candidates, Country, DlpMode, Finding, Kind, Level, ALL,
};
use regex::Regex;
use std::borrow::Cow;
use std::cell::OnceCell;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

/// The kind of a number that fits two countries and a word both use.
pub(super) const SHARED_KIND: &str = "pii_national_id";

/// What the words of a card are filed under. A number's are under its place in
/// [`Scanner::numbers`] and one, a rule's come after all of those, and the words
/// a number shares with other countries last, see [`Scanner::shared_words_of`].
const CARD_WORDS: usize = 0;
const CARD: &str = "pii_card";

/// An operator's own word on what a kind is worth. `None` leaves it as it is,
/// `Some(None)` turns it off.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Earned {
    pub with_word: Option<Option<Level>>,
    pub without_word: Option<Option<Level>>,
}

/// An operator's own pattern.
#[derive(Debug)]
pub(super) struct Rule {
    pub kind: Kind,
    pub pattern: Regex,
    /// The group that is the finding, 0 for all of it.
    pub capture: usize,
    pub words: Vec<String>,
    pub distance: usize,
    pub level: Option<Level>,
    pub without_word: Option<Level>,
}

/// The shortest thing a rule may find: less would mask pieces of everything.
const SHORTEST_BY_RULE: usize = 4;

/// How much of a text is read at once, and how much on either side of it, in
/// bytes: more than the longest number, the farthest word or the longest
/// password takes.
const PART: usize = 32 << 10;
const MARGIN: usize = 4 << 10;

/// How far a password or a code is from its word at the most, in characters.
const REACH_OF_AUTH: usize = 64;

/// The most bytes a character takes in JSON.
const ESCAPED: usize = 12;

/// The JSON a value stands in, just before it and just after it, as it is
/// written: the name of its field is there, and what the fields beside it say.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Around<'a> {
    pub before: &'a str,
    pub after: &'a str,
}

/// As much of what is around a value as any word is looked for in.
pub(super) const AROUND: usize = ESCAPED * (super::config::MAX_DISTANCE + REACH_OF_AUTH);

/// All there is to choose about a scanner.
#[derive(Debug)]
pub(super) struct Settings {
    pub base: DlpMode,
    pub auth: DlpMode,
    pub custom: DlpMode,
    pub packs: Vec<(&'static Pack, DlpMode)>,
    pub levels: BTreeMap<String, Earned>,
    pub window: usize,
    pub skip_known_samples: bool,
    pub rules: Vec<Rule>,
    pub allow: Allowed,
}

impl Default for Settings {
    /// What belongs to no country, as far as the door's own mode goes.
    fn default() -> Self {
        Self {
            base: DlpMode::Block,
            auth: DlpMode::Off,
            custom: DlpMode::Off,
            packs: Vec::new(),
            levels: BTreeMap::new(),
            window: WINDOW,
            skip_known_samples: false,
            rules: Vec::new(),
            allow: Allowed::default(),
        }
    }
}

/// Values that are never a finding, and as which kinds; `*` is any.
#[derive(Debug, Default)]
pub(super) struct Allowed(HashMap<(Form, String), Vec<String>>);

/// How a value of some kind is compared with an allowed one. What sets apart the
/// parts of a number means nothing, and anywhere else it makes another value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Form {
    Number,
    Address,
    Exact,
}

impl Form {
    fn of(kind: &str) -> Self {
        match kind {
            "pii_email" => Form::Address,
            auth::PASSWORD | auth::CODE => Form::Exact,
            _ if kind.starts_with("pii_x_") => Form::Exact,
            _ => Form::Number,
        }
    }

    fn key(self, value: &str) -> (Self, String) {
        let value = match self {
            Form::Number => value
                .chars()
                .filter(|c| !" .-/+".contains(*c))
                .map(|c| c.to_ascii_lowercase())
                .collect(),
            Form::Address => value.trim().to_ascii_lowercase(),
            Form::Exact => value.trim().to_string(),
        };
        (self, value)
    }
}

impl Allowed {
    pub(super) fn add(&mut self, kind: &str, value: &str) {
        let forms = match kind {
            "*" => vec![Form::Number, Form::Address, Form::Exact],
            _ => vec![Form::of(kind)],
        };
        for form in forms {
            let kinds = self.0.entry(form.key(value)).or_default();
            kinds.push(kind.to_string());
        }
    }

    fn has(&self, kind: &str, value: &str) -> bool {
        self.0
            .get(&Form::of(kind).key(value))
            .is_some_and(|kinds| kinds.iter().any(|k| k == "*" || k == kind))
    }
}

#[derive(Debug)]
struct Number {
    spec: &'static KindSpec,
    country: Option<Country>,
    mode: DlpMode,
}

/// A scanner for one choice of packs. Built once, then shared.
#[derive(Debug)]
pub struct Scanner {
    /// The mode of the kinds that belong to no country.
    base: DlpMode,
    /// The mode of passwords and one-time codes.
    auth: DlpMode,
    numbers: Vec<Number>,
    lexer: Lexer,
    /// For each layout of the lexer, the numbers written so.
    owners: Vec<Vec<usize>>,
    book: WordBook,
    levels: BTreeMap<String, Earned>,
    window: usize,
    custom: DlpMode,
    rules: Vec<Rule>,
    allow: Allowed,
    /// How far around a value a word may be, in characters.
    reach: usize,
}

/// The word that speaks for a reading: one of its own first, then one that does
/// not name the next value (`SSN: 1 EIN: 2`), then the nearest, before the number
/// rather than after it, and the longer of two that end at one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Near {
    /// A word that other countries have too.
    shared: bool,
    names_next: bool,
    distance: usize,
    after: bool,
    shortness: Reverse<usize>,
    start: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Custom,
    Iban,
    /// A number that is never a card.
    NoCard,
    Person,
    Email,
    Phone,
    Card,
    Company,
    Secret,
}

/// One way to read one stretch of the text.
#[derive(Debug, Clone)]
struct Reading {
    finding: Finding,
    near: Option<Near>,
    /// Which wins when nothing else decides, the smallest first.
    rank: (Rank, usize),
    /// High with no word at all, so no word for something else makes it less.
    sure: bool,
    /// A person's number, as opposed to a card, an address or a company.
    personal: bool,
}

impl Reading {
    fn strength(&self) -> (Level, u8) {
        self.finding.strength()
    }

    fn acts(&self) -> bool {
        self.finding.acts()
    }
}

/// A stretch of the text that needs no word to be told from the rest: what one
/// of the base patterns or an operator's rule matches.
#[derive(Debug, Clone)]
struct Match {
    start: usize,
    end: usize,
    /// The rule by its place, or the built-in kind.
    by: Result<usize, &'static str>,
}

/// One way to read a part of a value.
struct Sight<'a> {
    view: View<'a>,
    /// Where its numbers and passwords are looked for too, not only `matches`.
    first: bool,
    /// What matches in the view, by its bytes.
    matches: Vec<Match>,
}

/// Where a part is in its value, and what is around that value.
struct Place<'a> {
    /// Where the part begins in the value.
    from: usize,
    /// The stretch of the value this part answers for.
    core: Range<usize>,
    /// The value's length.
    len: usize,
    /// Whether the part has the value's first byte, and its last one.
    opens: bool,
    closes: bool,
    around: &'a dyn Fn() -> &'a (String, String),
}

impl Place<'_> {
    /// What is around the part, once it is asked for.
    fn around(&self) -> (&str, &str) {
        let (before, after) = match self.opens || self.closes {
            true => (self.around)(),
            false => return ("", ""),
        };
        (
            if self.opens { before } else { "" },
            if self.closes { after } else { "" },
        )
    }

    /// Bytes of the value behind `start..end` of `view`.
    fn span(&self, view: &View<'_>, start: usize, end: usize) -> (usize, usize) {
        let (start, end) = view.raw_span(start, end);
        (self.from + start, self.from + end)
    }
}

/// Findings in order, none that overlap, as readings come in.
struct Settled<'a> {
    scanner: &'a Scanner,
    value: &'a str,
    last: Option<Reading>,
    found: Vec<Finding>,
}

impl Settled<'_> {
    /// Take in what one part has, which starts no earlier than the one before.
    fn take(&mut self, readings: Vec<Reading>) {
        let mut stretches: BTreeMap<(usize, Reverse<usize>), Vec<Reading>> = BTreeMap::new();
        for r in readings {
            let span = (r.finding.start, Reverse(r.finding.end));
            stretches.entry(span).or_default().push(r);
        }
        for r in stretches.into_values().filter_map(settle_one) {
            match &mut self.last {
                Some(last) if r.finding.start < last.finding.end => overlap(last, r),
                _ => {
                    let before = self.last.replace(r);
                    self.keep(before);
                }
            }
        }
    }

    fn keep(&mut self, reading: Option<Reading>) {
        let found = reading.map(|r| r.finding);
        let wanted = |f: &Finding| !self.scanner.is_allowed(self.value, f);
        self.found.extend(found.filter(wanted));
    }
}

impl Scanner {
    /// `base` is the mode for an email address, a phone number, an IBAN and a
    /// card; each pack comes with its own. What is off is not looked for.
    pub fn new(base: DlpMode, packs: &[(&'static Pack, DlpMode)]) -> Self {
        Self::build(Settings {
            base,
            packs: packs.to_vec(),
            ..Settings::default()
        })
    }

    pub(super) fn build(settings: Settings) -> Self {
        let mut allow = settings.allow;
        let mut numbers = Vec::new();
        let mut layouts: Vec<Layout> = Vec::new();
        let mut owners: Vec<Vec<usize>> = Vec::new();
        let mut book = WordBook::default();
        for word in cards::WORDS {
            book.add(*word, CARD_WORDS);
        }
        for (pack, mode) in settings
            .packs
            .iter()
            .filter(|(_, mode)| *mode != DlpMode::Off)
        {
            for spec in pack.kinds {
                let number = numbers.len();
                for layout in spec.layouts {
                    match layouts.iter().position(|l| l == layout) {
                        Some(i) => owners[i].push(number),
                        None => {
                            layouts.push(*layout);
                            owners.push(vec![number]);
                        }
                    }
                }
                for word in spec.words {
                    book.add(*word, number + 1);
                }
                if settings.skip_known_samples {
                    for sample in spec.samples {
                        for kind in [spec.kind, SHARED_KIND] {
                            allow.add(kind, sample);
                        }
                    }
                }
                numbers.push(Number {
                    spec,
                    country: pack.country,
                    mode: *mode,
                });
            }
        }
        for (i, rule) in settings.rules.iter().enumerate() {
            for text in &rule.words {
                let word = Word {
                    text,
                    acronym: false,
                };
                book.add(word, numbers.len() + 1 + i);
            }
        }
        let after_rules = numbers.len() + 1 + settings.rules.len();
        for (i, number) in numbers.iter().enumerate() {
            for word in number.spec.shared.iter().flat_map(|group| group.words()) {
                book.add(*word, after_rules + i);
            }
        }
        let rules = settings.rules.iter().map(|rule| rule.distance);
        let reach = rules.chain([settings.window, REACH_OF_AUTH]).max();
        Self {
            reach: reach.unwrap_or(REACH_OF_AUTH),
            base: settings.base,
            auth: settings.auth,
            numbers,
            lexer: Lexer::new(layouts),
            owners,
            book,
            levels: settings.levels,
            window: settings.window,
            custom: settings.custom,
            rules: settings.rules,
            allow,
        }
    }

    /// The same with passwords and one-time codes looked for in `mode`.
    pub fn with_auth(mut self, mode: DlpMode) -> Self {
        self.auth = mode;
        self
    }

    /// Everything found in `text`, in order, no two overlapping.
    pub fn scan(&self, text: &str) -> Vec<Finding> {
        self.scan_value(text, Around::default(), ALL)
            .unwrap_or_default()
            .0
    }

    /// As [`Scanner::scan`] for a value of a JSON document, or `None` if there
    /// are more findings than `most`. Also the work it took: bytes read, groups
    /// and words compared, which does not depend on the machine.
    pub(super) fn scan_value(
        &self,
        value: &str,
        around: Around<'_>,
        most: usize,
    ) -> Option<(Vec<Finding>, usize)> {
        self.scan_in_parts(value, around, most, PART)
    }

    fn scan_in_parts(
        &self,
        value: &str,
        around: Around<'_>,
        most: usize,
        part: usize,
    ) -> Option<(Vec<Finding>, usize)> {
        let mut settled = Settled {
            scanner: self,
            value,
            last: None,
            found: Vec::new(),
        };
        // In the value as it is written, and all of it at once: a match may be
        // longer than a part.
        let (matches, mut steps) = self.matches(value, most);
        if matches.len() > most {
            return None;
        }
        let mut matches = matches.into_iter().peekable();
        let context = OnceCell::new();
        let mut at = 0;
        while at < value.len() {
            // What little would be left goes with this one.
            let end = match value.len() - at <= part + MARGIN {
                true => value.len(),
                false => value.ceil_char_boundary(at + part),
            };
            let mut here = Vec::new();
            while let Some(m) = matches.next_if(|m| m.start < end) {
                here.push(m);
            }
            let around = || context.get_or_init(|| self.context(around));
            let (readings, work) = self.read(value, at..end, here, &around);
            steps += work;
            settled.take(readings);
            at = end;
            if settled.found.len() > most {
                return None;
            }
        }
        let last = settled.last.take();
        settled.keep(last);
        (settled.found.len() <= most).then_some((settled.found, steps))
    }

    /// What is around a value, read, and no more of it than a word may be away.
    fn context(&self, around: Around<'_>) -> (String, String) {
        let bytes = ESCAPED * self.reach;
        let Around { before, after } = around;
        let before = &before[before.floor_char_boundary(before.len().saturating_sub(bytes))..];
        let after = &after[..after.floor_char_boundary(bytes)];
        // Without an escape a character is at most four bytes, and mostly one.
        let last = |text: &str| -> String {
            let from = text.char_indices().rev().nth(self.reach - 1);
            text[from.map_or(0, |(i, _)| i)..].to_string()
        };
        let first = |text: &str| -> String {
            let to = text.char_indices().nth(self.reach);
            text[..to.map_or(text.len(), |(i, _)| i)].to_string()
        };
        let read = |text: &str| match text.contains('\\') {
            true => View::new(&json::unescaped(text)).as_str().to_string(),
            false => View::new(text).as_str().to_string(),
        };
        let (before, after) = match (before.contains('\\'), after.contains('\\')) {
            (true, true) => (last(&read(before)), first(&read(after))),
            (true, _) => (last(&read(before)), read(&first(after))),
            (_, true) => (read(&last(before)), first(&read(after))),
            _ => (read(&last(before)), read(&first(after))),
        };
        (before, after)
    }

    /// What the base patterns and the rules match in `text`, by where it starts,
    /// up to one more than `most`, and the work it took.
    fn matches(&self, text: &str, most: usize) -> (Vec<Match>, usize) {
        let mut out = Vec::new();
        let mut steps = 0;
        if self.base != DlpMode::Off {
            steps += 4 * text.len();
            out.extend(pii_candidates(text, most).into_iter().filter_map(|f| {
                Some(Match {
                    start: f.start,
                    end: f.end,
                    by: Err(f.kind.builtin()?),
                })
            }));
        }
        for (i, rule) in self.rules.iter().enumerate() {
            steps += text.len();
            for whole in rule.pattern.captures_iter(text) {
                if out.len() > most {
                    break;
                }
                let long = |m: &regex::Match| m.as_str().chars().count() >= SHORTEST_BY_RULE;
                if let Some(m) = whole.get(rule.capture).filter(long) {
                    out.push(Match {
                        start: m.start(),
                        end: m.end(),
                        by: Ok(i),
                    });
                }
            }
        }
        out.sort_by_key(|m| m.start);
        (out, steps)
    }

    fn is_allowed(&self, value: &str, found: &Finding) -> bool {
        if self.allow.0.is_empty() {
            return false;
        }
        let part = View::new(&value[found.start..found.end]);
        self.allow.has(found.kind.as_str(), part.as_str())
    }

    /// What the words a number shares with other countries are filed under.
    fn shared_words_of(&self, number: usize) -> usize {
        self.numbers.len() + 1 + self.rules.len() + number
    }

    /// What `kind` is worth with a word beside it and without, where the scanner
    /// itself would say `with` and `without`.
    fn worth(
        &self,
        kind: &str,
        with: Option<Level>,
        without: Option<Level>,
    ) -> (Option<Level>, Option<Level>) {
        let set = self.levels.get(kind).copied().unwrap_or_default();
        (
            set.with_word.unwrap_or(with),
            set.without_word.unwrap_or(without),
        )
    }

    /// Every reading of what begins in `core` of `value`, and the work it took.
    /// `whole` is what matches there in the value as it is written.
    fn read<'a>(
        &self,
        value: &'a str,
        core: Range<usize>,
        mut whole: Vec<Match>,
        around: &'a dyn Fn() -> &'a (String, String),
    ) -> (Vec<Reading>, usize) {
        let from = value.floor_char_boundary(core.start.saturating_sub(MARGIN));
        let to = value.ceil_char_boundary(value.len().min(core.end + MARGIN));
        let part = &value[from..to];
        let place = Place {
            from,
            core,
            len: value.len(),
            opens: from == 0,
            closes: to == value.len(),
            around,
        };
        for m in &mut whole {
            (m.start, m.end) = (m.start - from, m.end - from);
        }
        let mut steps = part.len();
        let mut sights = Vec::new();
        for view in View::all(part) {
            // What reads as it is written has been searched as it is written.
            let matches = match view.differs() {
                true => self.matches(view.as_str(), ALL),
                false => (std::mem::take(&mut whole), 0),
            };
            steps += matches.1;
            sights.push(Sight {
                view,
                first: true,
                matches: matches.0,
            });
        }
        if !whole.is_empty() {
            sights.push(Sight {
                view: View::as_written(part),
                first: false,
                matches: whole,
            });
        }

        // Stretches that are some number and therefore no card, even where the
        // number is not reported for want of a word.
        let mut no_card = HashSet::new();
        let mut numbers = Vec::new();
        for sight in &sights {
            let (candidates, compared) = match sight.first {
                true => self.lexer.candidates(sight.view.as_str()),
                false => Default::default(),
            };
            steps += part.len() + compared;
            let here = self.numbers_in(&sight.view, &place, candidates, &mut steps);
            for (number, start, end, verdict) in &here {
                // A pack that only watches takes no card from a base that acts.
                let watches = acts(self.base) && !acts(self.numbers[*number].mode);
                let shadows = self.numbers[*number].spec.shadows_card;
                if *verdict == Verdict::Valid && shadows && !watches {
                    no_card.insert(place.span(&sight.view, *start, *end));
                }
            }
            numbers.push(here);
        }
        let mut out = Vec::new();
        for (sight, numbers) in sights.iter().zip(numbers) {
            steps += self.read_one(sight, &place, numbers, &no_card, &mut out);
        }
        (out, steps)
    }

    /// The candidates that begin in the core of the part and that some number's
    /// check does not refuse: the number, where it stands and what its check says.
    fn numbers_in(
        &self,
        view: &View<'_>,
        place: &Place<'_>,
        candidates: Vec<Candidate>,
        steps: &mut usize,
    ) -> Vec<(usize, usize, usize, Verdict)> {
        let mut out = Vec::new();
        for c in candidates {
            if !place.core.contains(&place.span(view, c.start, c.end).0) {
                continue;
            }
            for &i in &self.owners[c.layout] {
                *steps += 1;
                let verdict = (self.numbers[i].spec.check)(&c.compact);
                if verdict != Verdict::No {
                    out.push((i, c.start, c.end, verdict));
                }
            }
        }
        out
    }

    fn read_one(
        &self,
        sight: &Sight<'_>,
        place: &Place<'_>,
        numbers: Vec<(usize, usize, usize, Verdict)>,
        no_card: &HashSet<(usize, usize)>,
        out: &mut Vec<Reading>,
    ) -> usize {
        let view = &sight.view;
        let part = view.as_str();
        let mut steps = 0;
        let mut matches = sight.matches.clone();
        matches.retain(|m| {
            place
                .core
                .contains(&place.span(view, m.start, m.start + 1).0)
        });
        if sight.first && self.base != DlpMode::Off {
            let (cards, compared) = cards::written_as_cards(part);
            steps += part.len() + compared;
            let known: HashSet<_> = matches.iter().map(|m| (m.start, m.end)).collect();
            let news = cards.into_iter().filter(|(start, end)| {
                place.core.contains(&place.span(view, *start, *end).0)
                    && !known.contains(&(*start, *end))
            });
            matches.extend(news.map(|(start, end)| Match {
                start,
                end,
                by: Err(CARD),
            }));
        }
        // A password and a code have a digit each.
        let auth =
            sight.first && self.auth != DlpMode::Off && part.contains(|c: char| c.is_ascii_digit());
        if numbers.is_empty() && matches.is_empty() && !auth {
            return steps;
        }

        // The part and what is around it, as one text to look for words in.
        let (before, after) = place.around();
        let shift = before.len();
        let text = match shift + after.len() {
            0 => Cow::Borrowed(part),
            _ => Cow::Owned([before, part, after].concat()),
        };
        let words = Words::new(&text);
        steps += text.len();
        // Where a byte of that text is, the same however the part is read.
        let at = |i: usize| match i.checked_sub(shift) {
            None => i,
            Some(i) if i < part.len() => shift + place.span(view, i, i + 1).0,
            Some(i) => shift + place.len + i - part.len(),
        };
        let nearest = |hits: &[Hit], word: usize| {
            nearest(hits, word).map(|near| Near {
                start: at(near.start),
                ..near
            })
        };
        let hits = |start: usize, end: usize, window: usize| {
            let end = end.min(part.len());
            words.near(&self.book, shift + start, shift + end, window)
        };

        // Numbers of one stretch come one after another; its words are looked up
        // once.
        let mut looked: (usize, usize, Vec<Hit>) = (0, 0, Vec::new());
        for (i, start, end, verdict) in numbers {
            let number = &self.numbers[i];
            let spec = number.spec;
            if (looked.0, looked.1) != (start, end) {
                let (hits, work) = hits(start, end, self.window);
                steps += work;
                looked = (start, end, hits);
            }
            let own = match spec.self_labelled {
                true => Some(Near {
                    shared: false,
                    names_next: false,
                    distance: 0,
                    after: false,
                    shortness: Reverse(end - start),
                    start: at(shift + start),
                }),
                false => nearest(&looked.2, i + 1),
            };
            let mut worth = (
                level(spec.class, verdict, true),
                level(spec.class, verdict, false),
            );
            if verdict == Verdict::Valid {
                worth = self.worth(spec.kind, worth.0, worth.1);
            }
            // Every form has a "tax id" on it: such a word names the number, and only
            // one of its own makes it act.
            let shared = nearest(&looked.2, self.shared_words_of(i));
            let shared = shared.map(|near| Near {
                shared: true,
                ..near
            });
            if own.is_none() {
                worth.0 = worth.0.min(Some(Level::Medium));
            }
            let near = own.or(shared);
            let Some(level) = worth_beside(near, worth.0, worth.1) else {
                continue;
            };
            let personal = spec.class != Class::Organisation;
            let (start, end) = place.span(view, start, end);
            out.push(Reading {
                finding: Finding {
                    kind: spec.kind.into(),
                    start,
                    end,
                    level,
                    country: number.country,
                    ceiling: number.mode,
                },
                near,
                sure: worth.1 == Some(Level::High),
                rank: match (spec.shadows_card, personal) {
                    (true, _) => (Rank::NoCard, i),
                    (_, true) => (Rank::Person, i),
                    (_, false) => (Rank::Company, i),
                },
                personal,
            });
        }

        for m in matches {
            let (start, end) = place.span(view, m.start, m.end);
            let kind = match m.by {
                Err(kind) => kind,
                Ok(i) => {
                    let rule = &self.rules[i];
                    let mut near = None;
                    if !rule.words.is_empty() {
                        let (hits, work) = hits(m.start, m.end, rule.distance);
                        steps += work;
                        near = nearest(&hits, self.numbers.len() + 1 + i);
                    }
                    if let Some(level) = worth_beside(near, rule.level, rule.without_word) {
                        out.push(Reading {
                            finding: Finding {
                                level,
                                ceiling: self.custom,
                                ..Finding::new(rule.kind.clone(), start, end)
                            },
                            near,
                            sure: false,
                            rank: (Rank::Custom, i),
                            personal: false,
                        });
                    }
                    continue;
                }
            };
            let mut near = None;
            let mut alone = Some(Level::High);
            if kind == CARD {
                if no_card.contains(&(start, end)) {
                    continue;
                }
                let (hits, work) = hits(m.start, m.end, self.window);
                steps += work;
                near = nearest(&hits, CARD_WORDS);
                let digits: String = part[m.start..m.end].chars().filter_map(digit).collect();
                alone = Some(cards::level(&digits, false));
            }
            let worth = self.worth(kind, Some(Level::High), alone);
            let Some(level) = worth_beside(near, worth.0, worth.1) else {
                continue;
            };
            out.push(Reading {
                finding: Finding {
                    level,
                    ceiling: self.base,
                    ..Finding::new(kind, start, end)
                },
                near,
                sure: worth.1 == Some(Level::High),
                rank: match kind {
                    "pii_iban" => (Rank::Iban, 0),
                    "pii_email" => (Rank::Email, 0),
                    "pii_phone" => (Rank::Phone, 0),
                    _ => (Rank::Card, 0),
                },
                personal: false,
            });
        }

        if auth {
            // Each word is looked up with at most five after it.
            steps += 6 * text.len();
            // A value of its own has no quotation marks to end it.
            let value = match place.opens && place.closes {
                true => shift..shift + part.len(),
                false => 0..0,
            };
            for (kind, start, end) in auth::secrets_of_people(&text, &words, value) {
                let within = start >= shift && end <= shift + part.len();
                let Some(level) = self.worth(kind, Some(Level::High), None).0 else {
                    continue;
                };
                if !within {
                    continue;
                }
                let (start, end) = place.span(view, start - shift, end - shift);
                if place.core.contains(&start) {
                    out.push(Reading {
                        finding: Finding {
                            level,
                            ceiling: self.auth,
                            ..Finding::new(kind, start, end)
                        },
                        near: None,
                        sure: level == Level::High,
                        rank: (Rank::Secret, 0),
                        personal: false,
                    });
                }
            }
        }
        steps
    }
}

fn acts(mode: DlpMode) -> bool {
    mode.strength() >= DlpMode::Mask.strength()
}

/// What a stretch is worth, given what it is worth beside its word and without.
/// The word never makes it less.
fn worth_beside(near: Option<Near>, with: Option<Level>, without: Option<Level>) -> Option<Level> {
    match near {
        Some(_) => with.max(without),
        None => without,
    }
}

/// The level a number earns; `None` when it is not worth a line.
pub(super) fn level(class: Class, verdict: Verdict, beside_its_word: bool) -> Option<Level> {
    match (class, verdict, beside_its_word) {
        (_, Verdict::No, _) => None,
        (Class::Strong, Verdict::Valid, true) => Some(Level::High),
        (Class::Strong, Verdict::Valid, false) | (Class::Strong, Verdict::Weak, true) => {
            Some(Level::Medium)
        }
        (_, Verdict::Weak, _) | (_, _, false) => None,
        (Class::CheckedNeedsWord | Class::StrictFormat, _, true) => Some(Level::High),
        (Class::FormatOnly | Class::Organisation, _, true) => Some(Level::Medium),
    }
}

/// The hit that speaks for what is filed under `word`.
fn nearest(hits: &[Hit], word: usize) -> Option<Near> {
    hits.iter()
        .filter(|h| h.word == word)
        .map(|h| Near {
            shared: false,
            names_next: h.names_next,
            distance: h.distance,
            after: !h.before,
            shortness: Reverse(h.end - h.start),
            start: h.start,
        })
        .min()
}

/// Two readings that share bytes, the first starting no later. The one that may
/// do more stays; where both may be masked, the finding covers both, so that
/// nothing of either is left.
fn overlap(first: &mut Reading, second: Reading) {
    let end = first.finding.end.max(second.finding.end);
    let start = first.finding.start;
    let whole = first.acts() == second.acts();
    let wins = match second.strength().cmp(&first.strength()) {
        Ordering::Less => false,
        Ordering::Greater => true,
        Ordering::Equal => second.rank < first.rank,
    };
    if wins {
        *first = second;
    }
    if whole {
        first.finding.start = start;
        first.finding.end = end;
    }
}

/// What one stretch is. A pack that only watches may name it, but never makes
/// it less than the packs that act would have made it alone.
fn settle_one(readings: Vec<Reading>) -> Option<Reading> {
    let acting = readings
        .iter()
        .filter(|r| acts(r.finding.ceiling))
        .cloned()
        .collect();
    let all = one_of(readings)?;
    match one_of(acting) {
        Some(acting) if acting.strength() > all.strength() => Some(acting),
        _ => Some(all),
    }
}

/// What one stretch is, out of all the ways to read it. An operator's own rule
/// names it, and never makes it less than it is without the rule.
fn one_of(readings: Vec<Reading>) -> Option<Reading> {
    let (own, rest): (Vec<_>, Vec<_>) =
        readings.into_iter().partition(|r| r.rank.0 == Rank::Custom);
    let rest = known_as(rest);
    let Some(mut named) = own.iter().min_by_key(|r| r.rank).cloned() else {
        return rest;
    };
    let strictest = own.iter().chain(&rest).max_by_key(|r| r.strength())?;
    named.finding.level = strictest.finding.level;
    named.finding.ceiling = strictest.finding.ceiling;
    Some(named)
}

/// What one stretch is by what the scanner itself knows.
fn known_as(mut readings: Vec<Reading>) -> Option<Reading> {
    let sure = readings
        .iter()
        .filter(|r| r.sure)
        .max_by_key(|r| r.strength())
        .cloned();
    // With a word beside it a number is what the nearest word says, and without
    // one what is surest.
    if let Some(near) = readings.iter().filter_map(|r| r.near).min() {
        readings.retain(|r| r.near == Some(near));
    } else {
        let level = readings.iter().map(|r| r.finding.level).max()?;
        readings.retain(|r| r.finding.level == level);
    }
    readings.sort_by_key(|r| r.rank);
    let mut winner = readings.first()?.clone();
    if winner.personal
        && readings
            .iter()
            .any(|r| r.personal && r.finding.kind != winner.finding.kind)
    {
        winner.finding.kind = SHARED_KIND.into();
        winner.finding.country = None;
    }
    // Whichever it is, it may go as far as the strictest of them.
    let strictest = readings.iter().chain(&sure).max_by_key(|r| r.strength())?;
    winner.finding.level = strictest.finding.level;
    winner.finding.ceiling = strictest.finding.ceiling;
    Some(winner)
}

#[cfg(test)]
mod tests {
    use super::super::context::Word;
    use super::super::lex::{Chars, Group};
    use super::super::packs::SharedWords;
    use super::super::{check, redact, scan_pii, Action};
    use super::*;

    const fn digits(len: u8) -> Group {
        Group {
            len,
            chars: Chars::Digits,
        }
    }

    const fn plain(groups: &'static [Group]) -> Layout {
        Layout {
            groups,
            seps: "",
            uniform: false,
        }
    }

    const fn word(text: &'static str) -> Word<'static> {
        Word {
            text,
            acronym: false,
        }
    }

    const TEN: &[Layout] = &[
        plain(&[digits(10)]),
        Layout {
            groups: &[digits(6), digits(4)],
            seps: "-",
            uniform: true,
        },
    ];
    const THIRTEEN: &[Layout] = &[plain(&[digits(13)])];

    fn any(_: &[u8]) -> Verdict {
        Verdict::Valid
    }

    fn even(s: &[u8]) -> Verdict {
        match s.last() {
            Some(b) if b % 2 == 0 => Verdict::Valid,
            _ => Verdict::Weak,
        }
    }

    fn ean(s: &[u8]) -> Verdict {
        if check::ean13(s) {
            Verdict::Valid
        } else {
            Verdict::No
        }
    }

    const fn spec(kind: &'static str, class: Class, words: &'static [Word<'static>]) -> KindSpec {
        KindSpec {
            kind,
            class,
            layouts: TEN,
            check: any,
            words,
            sources: &[],
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &[],
        }
    }

    static AA: Pack = Pack {
        id: "aa",
        country: Some(Country(*b"AA")),
        kinds: &[
            KindSpec {
                check: even,
                shared: &[SharedWords::NationalId],
                ..spec("pii_aa_strong", Class::Strong, &[word("alpha")])
            },
            spec("pii_aa_format", Class::FormatOnly, &[word("gamma")]),
            spec("pii_aa_firm", Class::Organisation, &[word("firm")]),
            KindSpec {
                layouts: THIRTEEN,
                check: ean,
                shadows_card: true,
                ..spec("pii_aa_ean", Class::CheckedNeedsWord, &[word("ean")])
            },
        ],
    };
    static BB: Pack = Pack {
        id: "bb",
        country: Some(Country(*b"BB")),
        kinds: &[KindSpec {
            shared: &[SharedWords::NationalId],
            ..spec("pii_bb_strict", Class::StrictFormat, &[word("beta")])
        }],
    };

    fn both(aa: DlpMode, bb: DlpMode) -> Scanner {
        Scanner::new(DlpMode::Block, &[(&AA, aa), (&BB, bb)])
    }

    /// Kind and level of everything found in `text`.
    fn read(text: &str) -> Vec<(String, Level)> {
        both(DlpMode::Block, DlpMode::Block)
            .scan(text)
            .into_iter()
            .map(|f| (f.kind.to_string(), f.level))
            .collect()
    }

    fn one(kind: &str, level: Level) -> Vec<(String, Level)> {
        vec![(kind.to_string(), level)]
    }

    #[test]
    fn a_number_has_the_level_of_its_class() {
        assert_eq!(read("alpha 1234567890"), one("pii_aa_strong", Level::High));
        assert_eq!(read("1234567890"), one("pii_aa_strong", Level::Medium));
        assert_eq!(
            read("alpha 1234567891"),
            one("pii_aa_strong", Level::Medium),
            "a wrong check digit beside the word"
        );
        assert_eq!(read("1234567891"), []);
        assert_eq!(read("beta 1234567891"), one("pii_bb_strict", Level::High));
        assert_eq!(
            read("gamma 1234567891"),
            one("pii_aa_format", Level::Medium)
        );
        assert_eq!(read("firm 1234567891"), one("pii_aa_firm", Level::Medium));
    }

    #[test]
    fn a_word_before_the_number_beats_one_as_far_after_it() {
        for (text, kind) in [
            ("beta 1234567890 alpha", "pii_bb_strict"),
            ("alpha 1234567890 beta", "pii_aa_strong"),
            ("beta   1234567890 alpha", "pii_aa_strong"),
        ] {
            assert_eq!(read(text), one(kind, Level::High), "{text}");
        }
    }

    #[test]
    fn a_shared_word_with_two_fitting_formats_is_a_national_id() {
        let found = both(DlpMode::Block, DlpMode::Block).scan("national id: 123456-7890");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "pii_national_id");
        assert_eq!(found[0].country, None);
        assert_eq!(found[0].level, Level::Medium);
        // A word of its own that is nearer settles it.
        assert_eq!(
            read("national id, beta 1234567890"),
            one("pii_bb_strict", Level::High)
        );
    }

    /// One that is nearer takes nothing from a word of its own farther away.
    #[test]
    fn a_shared_word_does_not_displace_one_of_its_own() {
        for text in [
            "gamma alpha, national id 1234567890",
            "alpha 1234567890 national id",
        ] {
            assert_eq!(read(text), one("pii_aa_strong", Level::High), "{text}");
        }
        let text = "beta of 1 May, national id 1234567890";
        assert_eq!(read(text), one("pii_bb_strict", Level::High));
    }

    /// The name of the next field stands nearer to a number than its own does.
    #[test]
    fn the_name_of_the_next_value_does_not_name_this_one() {
        let scanner = Scanner::new(DlpMode::Off, &[(&AA, DlpMode::Block)]);
        let person = ("pii_aa_strong", Level::High);
        let firm = ("pii_aa_firm", Level::Medium);
        for (text, expected) in [
            ("alpha: 1234567890 firm: 9876543211", vec![person, firm]),
            ("alpha = 1234567890 firm = 9876543211", vec![person, firm]),
            ("alpha: 1234567890 firm no: 9876543211", vec![person, firm]),
            ("alpha 1234567890 firm 9876543211", vec![person, firm]),
            (
                r#"{"alpha": "1234567890","firm" : "9876543211"}"#,
                vec![person, firm],
            ),
            ("firm: 1234567890 alpha: 9876543212", vec![firm, person]),
            // The only word there is still names the number.
            ("1234567890 alpha:", vec![person]),
            ("1234567890 firm:", vec![firm]),
            // And so does one after it that begins nothing.
            ("alpha of 1 May: 1234567890 (firm)", vec![firm]),
        ] {
            let found = scanner.scan(text);
            let found: Vec<_> = found.iter().map(|f| (f.kind.as_str(), f.level)).collect();
            assert_eq!(found, expected, "{text}");
        }
    }

    /// A word that every form has beside some number says what a number may be.
    /// It takes a word of the country to act on it.
    #[test]
    fn only_a_word_of_its_own_makes_a_number_act() {
        let aa = Scanner::new(DlpMode::Off, &[(&AA, DlpMode::Block)]);
        let bb = Scanner::new(DlpMode::Off, &[(&BB, DlpMode::Block)]);
        for (scanner, kind, own) in [
            (&aa, "pii_aa_strong", "alpha"),
            (&bb, "pii_bb_strict", "beta"),
        ] {
            for (text, level) in [
                ("national id 1234567890".to_string(), Level::Medium),
                (format!("{own} 1234567890"), Level::High),
                (format!("{own}, national id 1234567890"), Level::High),
                (format!("national id 1234567890 {own}"), Level::High),
            ] {
                let found = scanner.scan(&text);
                assert_eq!(found.len(), 1, "{text}");
                assert_eq!(
                    (found[0].kind.as_str(), found[0].level),
                    (kind, level),
                    "{text}"
                );
            }
        }
    }

    /// Whatever a second pack is there to do, the first still does its own, also
    /// where one word belongs to both.
    #[test]
    fn a_pack_that_watches_does_not_weaken_one_that_acts() {
        static CC: Pack = Pack {
            id: "cc",
            country: None,
            kinds: &[spec("pii_cc_strict", Class::StrictFormat, &[word("alpha")])],
        };
        for (aa, cc, expected) in [
            (DlpMode::Block, DlpMode::Shadow, Action::Block),
            (DlpMode::Shadow, DlpMode::Block, Action::Block),
            (DlpMode::Shadow, DlpMode::Shadow, Action::Record),
        ] {
            let scanner = Scanner::new(DlpMode::Off, &[(&AA, aa), (&CC, cc)]);
            let found = scanner.scan("alpha 1234567890");
            assert_eq!(found.len(), 1, "{aa:?} {cc:?}");
            assert_eq!(found[0].action(DlpMode::Block), expected, "{aa:?} {cc:?}");
        }
    }

    /// The nearest word names the number, and a pack that watches may own it.
    /// What the number is without that pack still holds.
    #[test]
    fn a_word_of_a_pack_that_watches_takes_nothing_away() {
        let find = |aa, bb, text: &str| {
            let found = both(aa, bb).scan(text);
            assert_eq!(found.len(), 1, "{text} {found:?}");
            found[0].action(DlpMode::Block)
        };
        let text = "beta or alpha 1234567890";
        assert_eq!(find(DlpMode::Shadow, DlpMode::Block, text), Action::Block);
        assert_eq!(find(DlpMode::Shadow, DlpMode::Mask, text), Action::Mask);
        assert_eq!(find(DlpMode::Shadow, DlpMode::Shadow, text), Action::Record);
        // Both act: the nearest word says what it is.
        let text = "beta or firm 1234567890";
        assert_eq!(find(DlpMode::Block, DlpMode::Block, text), Action::Record);
    }

    #[test]
    fn a_networks_card_beside_another_word_is_still_a_card_to_act_on() {
        static CC: Pack = Pack {
            id: "cc",
            country: None,
            kinds: &[KindSpec {
                layouts: &[plain(&[digits(16)])],
                ..spec("pii_cc_firm", Class::Organisation, &[word("firm")])
            }],
        };
        for text in ["firm 4111111111111111", "card or firm 4111111111111111"] {
            let found = Scanner::new(DlpMode::Mask, &[(&CC, DlpMode::Mask)]).scan(text);
            assert_eq!(found.len(), 1, "{text}");
            assert_eq!(found[0].action(DlpMode::Block), Action::Mask, "{text}");
        }
    }

    #[test]
    fn a_pack_that_is_off_scans_nothing() {
        let text = "alpha 1234567890, card 4111111111111111";
        assert_eq!(
            Scanner::new(DlpMode::Off, &[(&AA, DlpMode::Off)]).scan(text),
            []
        );
        let base = Scanner::new(DlpMode::Mask, &[(&AA, DlpMode::Off)]).scan(text);
        assert_eq!(base.len(), 1);
        assert_eq!(
            (base[0].kind.as_str(), base[0].ceiling),
            ("pii_card", DlpMode::Mask)
        );
        let pack = Scanner::new(DlpMode::Off, &[(&AA, DlpMode::Block)]).scan(text);
        assert_eq!(pack.len(), 1);
        assert_eq!(pack[0].kind, "pii_aa_strong");
        assert_eq!(pack[0].country, Country::new("AA"));
    }

    #[test]
    fn a_number_that_shadows_a_card_is_never_one() {
        let both_pass = (0..100_000)
            .map(|n| format!("75692170{n:05}"))
            .find(|n| check::luhn(n.as_bytes()) && check::ean13(n.as_bytes()))
            .unwrap();
        assert_eq!(read(&both_pass), []);
        assert_eq!(read(&format!("card {both_pass}")), []);
        assert_eq!(
            read(&format!("ean {both_pass}")),
            one("pii_aa_ean", Level::High)
        );
        // Unless its pack only watches: then the card is what it was.
        let text = format!("card {both_pass}");
        let found = both(DlpMode::Shadow, DlpMode::Off).scan(&text);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].action(DlpMode::Block), Action::Block);
    }

    #[test]
    fn a_card_needs_a_network_or_its_word() {
        assert_eq!(read("4111111111111111"), one("pii_card", Level::High));
        // Luhn holds and no network starts so.
        assert_eq!(read("1111111111111117"), one("pii_card", Level::Medium));
        assert_eq!(read("card 1111111111111117"), one("pii_card", Level::High));
    }

    fn settled(readings: Vec<Reading>) -> Vec<Finding> {
        let scanner = Scanner::new(DlpMode::Off, &[]);
        let mut settled = Settled {
            scanner: &scanner,
            value: "",
            last: None,
            found: Vec::new(),
        };
        settled.take(readings);
        let last = settled.last.take();
        settled.keep(last);
        settled.found
    }

    fn reading(
        kind: &'static str,
        span: (usize, usize),
        level: Level,
        ceiling: DlpMode,
    ) -> Reading {
        Reading {
            finding: Finding {
                level,
                ceiling,
                ..Finding::new(kind, span.0, span.1)
            },
            near: None,
            sure: false,
            rank: (Rank::Person, 0),
            personal: false,
        }
    }

    #[test]
    fn readings_that_overlap_leave_no_byte_that_one_would_mask() {
        use DlpMode::{Block, Mask, Shadow};
        use Level::{High, Medium};
        let spans = |a, b| -> Vec<(String, usize, usize)> {
            settled(vec![a, b])
                .into_iter()
                .map(|f| (f.kind.to_string(), f.start, f.end))
                .collect()
        };
        let a = |span, level, mode| reading("pii_a", span, level, mode);
        let b = |span, level, mode| reading("pii_b", span, level, mode);
        let is = |kind: &str, start, end| vec![(kind.to_string(), start, end)];
        assert_eq!(
            spans(a((0, 6), High, Block), b((4, 9), High, Block)),
            is("pii_a", 0, 9)
        );
        assert_eq!(
            spans(a((0, 9), High, Block), b((4, 6), High, Mask)),
            is("pii_a", 0, 9)
        );
        assert_eq!(
            spans(a((0, 6), High, Mask), b((4, 9), High, Block)),
            is("pii_b", 0, 9)
        );
        assert_eq!(
            spans(a((0, 9), Medium, Block), b((4, 6), High, Block)),
            is("pii_b", 4, 6)
        );
        assert_eq!(
            spans(a((0, 9), High, Shadow), b((4, 6), High, Block)),
            is("pii_b", 4, 6)
        );
        assert_eq!(
            spans(a((0, 6), High, Block), b((4, 9), Medium, Block)),
            is("pii_a", 0, 6)
        );
        assert_eq!(
            spans(a((0, 4), High, Block), b((4, 9), High, Block)).len(),
            2
        );
    }

    #[test]
    fn passwords_and_codes_are_looked_for_only_when_asked() {
        let text = "password: hunter2-Blue, OTP 482913";
        let scanner = Scanner::new(DlpMode::Off, &[]);
        assert_eq!(scanner.scan(text), []);
        let found = scanner.with_auth(DlpMode::Mask).scan(text);
        let kinds: Vec<&str> = found.iter().map(|f| f.kind.as_str()).collect();
        assert_eq!(kinds, ["pii_password", "pii_one_time_code"]);
        assert!(found.iter().all(|f| f.ceiling == DlpMode::Mask));
    }

    #[test]
    fn a_card_with_its_code_after_it_is_found() {
        assert_eq!(
            read("4111 1111 1111 1111 123"),
            one("pii_card", Level::High)
        );
    }

    /// As a value of a JSON document, with what is before and after it there.
    fn in_json(scanner: &Scanner, before: &str, value: &str, after: &str) -> Vec<Finding> {
        let around = Around { before, after };
        scanner.scan_value(value, around, ALL).unwrap().0
    }

    #[test]
    fn what_is_around_a_value_says_what_it_is_and_is_not_in_it() {
        let scanner = both(DlpMode::Block, DlpMode::Block);
        for (before, after) in [
            (r#"{"customer_beta":""#, r#"","x":1}"#),
            (r#"{"kind":"beta","value":""#, r#""}"#),
            (r#"{"value":""#, r#"","kind":"beta"}"#),
            (r#"{"\u0062eta":""#, r#""}"#),
            (r#"{"value":""#, r#"","kind":"\u0062eta"}"#),
            ("{\"beta\u{a0}\":\"", "\"}"),
        ] {
            let found = in_json(&scanner, before, "1234567891", after);
            assert_eq!(found.len(), 1, "{before} {after}");
            assert_eq!((found[0].start, found[0].end), (0, 10));
            assert_eq!(found[0].kind, "pii_bb_strict");
        }
        assert_eq!(in_json(&scanner, r#"{"id":""#, "1234567891", r#""}"#), []);
        // Farther than a word is looked for, on either side.
        let far = "x ".repeat(40);
        let (before, after) = (format!("beta {far}"), format!("{far} beta"));
        assert_eq!(in_json(&scanner, &before, "1234567891", &after), []);
        // What is around it is not in it, and its own words still count.
        let card = "4111111111111111";
        assert_eq!(in_json(&scanner, card, "x 1", card), []);
        let found = in_json(&scanner, card, "\u{e9} beta 1234567891", card);
        assert_eq!((found[0].start, found[0].end), (8, 18));
    }

    #[test]
    fn a_password_that_is_all_of_a_field_is_found_to_its_end() {
        let scanner = Scanner::new(DlpMode::Off, &[]).with_auth(DlpMode::Mask);
        for value in ["hunter2-Blue", "pa\"ss 1 wo\"rd", "it's 1 Kettle"] {
            let found = in_json(&scanner, r#"{"password":""#, value, r#"","a":"b"}"#);
            assert_eq!(found.len(), 1, "{value}");
            assert_eq!((found[0].start, found[0].end), (0, value.len()), "{value}");
        }
        let found = in_json(&scanner, r#"{"otp_code":""#, "482913", r#""}"#);
        assert_eq!(found.len(), 1);
        assert_eq!(
            in_json(&scanner, r#"{"colour":""#, "hunter2-Blue", "\"}"),
            []
        );
        // Said in the value itself, it is no more than its own word.
        let found = in_json(&scanner, r#"{"a":""#, "password: hunter2-Blue ok", "\"}");
        assert_eq!((found[0].start, found[0].end), (10, 22));
        // The word is in the value, and what it speaks of is in the next one.
        let after = r#"","x":"hunter2-Blue"}"#;
        assert_eq!(in_json(&scanner, r#"{"a":""#, "1 password", after), []);
    }

    #[test]
    fn a_character_of_no_width_hides_neither_a_number_nor_its_edge() {
        for hidden in ["\u{200B}", "\u{FEFF}", "\u{AD}"] {
            for text in [
                format!("41111111{hidden}11111111"),
                format!("id{hidden}4111111111111111{hidden}x"),
                format!("beta{hidden}1234567891{hidden}5"),
                format!("beta{hidden}12345{hidden}{hidden}67891"),
                format!("id{hidden}4111{hidden}{hidden}111111{hidden}111111"),
                format!("GB82WEST1234{hidden}5698765432"),
                format!("to jane{hidden}4567@example.com"),
            ] {
                let found = both(DlpMode::Block, DlpMode::Block).scan(&text);
                assert_eq!(found.len(), 1, "{text:?} {found:?}");
                let masked = redact(&text, &found);
                assert!(
                    !["1111", "4567", "GB82", "jane"]
                        .iter()
                        .any(|left| masked.contains(left)),
                    "{masked}"
                );
            }
        }
    }

    /// With no pack on, the scanner finds what `scan_pii` finds. Where two of
    /// its findings overlap it may cover more, never less.
    #[test]
    fn the_base_scanner_agrees_with_the_legacy_scan_on_plain_text() {
        const PIECES: [&str; 16] = [
            "jane.doe@example.com",
            "+44 20 7946 0958",
            "+14155552671",
            "4111 1111 1111 1111",
            "5500005555555559",
            "378282246310005",
            "GB82WEST12345698765432",
            "GB82 WEST 1234 5698 7654 32",
            "0.41935483870967744",
            "1111111111111117",
            "12345",
            "x",
            "card",
            "-",
            ".",
            "\n",
        ];
        let scanner = Scanner::new(DlpMode::Block, &[]);
        let mut seed = 7u64;
        let mut next = |n: usize| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        let (mut same, mut found_any) = (0, 0);
        for _ in 0..2_000 {
            let mut text = String::new();
            for _ in 0..1 + next(8) {
                text.push_str(PIECES[next(PIECES.len())]);
                text.push_str([" ", "", ", "][next(3)]);
            }
            let old = scan_pii(&text);
            let new = scanner.scan(&text);
            for f in &old {
                assert!(
                    new.iter().any(|n| n.start <= f.start && f.end <= n.end)
                        || new
                            .iter()
                            .any(|n| n.level == Level::High && n.start < f.end && f.start < n.end),
                    "{text:?}: {f:?} is not in {new:?}"
                );
            }
            let plain = |fs: &[Finding]| -> Vec<(String, usize, usize)> {
                fs.iter()
                    .map(|f| (f.kind.to_string(), f.start, f.end))
                    .collect()
            };
            let raw = pii_candidates(&text, ALL);
            let cards = cards::written_as_cards(&text).0;
            let known = |card: &(usize, usize)| raw.iter().any(|f| (f.start, f.end) == *card);
            if raw.len() == old.len() && cards.iter().all(known) {
                assert_eq!(plain(&old), plain(&new), "{text:?}");
                same += 1;
                found_any += usize::from(!old.is_empty());
            }
        }
        assert!(same > 500 && found_any > 300, "{same} {found_any}");
    }

    #[test]
    fn the_scan_is_linear_in_steps() {
        let scanner = both(DlpMode::Block, DlpMode::Block);
        for unit in [
            "1",
            "1 ",
            "12 34 56 ",
            "1.",
            "\\u0031",
            "beta 1234567890 ",
            "1234567890 ",
            "\\",
            "\"",
            "a@a.aa ",
            "AA00",
            "a\u{200B}",
        ] {
            let steps = |bytes: usize| {
                let text = unit.repeat(bytes / unit.len());
                scanner.scan_value(&text, Around::default(), ALL).unwrap().1
            };
            let (one, two) = (steps(16 << 10), steps(32 << 10));
            assert!(two <= 2 * one + 4096, "{unit:?}: {one} then {two}");
            assert!(one <= 96 * (16 << 10), "{unit:?}: {one}");
        }
    }

    /// Reading a text in parts changes nothing, wherever the parts are cut.
    #[test]
    fn a_text_in_parts_reads_as_it_does_whole() {
        const PIECES: [&str; 18] = [
            "beta 1234567891",
            "1234567890 alpha",
            "123456-7890",
            "national id",
            "card 1111111111111117",
            "4111 1111 1111 1111 12/27 123",
            "4111\u{a0}1111\u{a0}1111\u{a0}1111",
            "41111111\u{200B}11111111",
            "jane.doe@example.com",
            "+44 20 7946 0958",
            "GB82 WEST 1234 5698 7654 32",
            "password: hunter2-Blue-Kettle",
            "OTP 482913",
            "\u{FF14}111111111111111",
            "\u{434}\u{443}\u{436}\u{435} \u{434}\u{43e}\u{432}\u{433}\u{435}",
            "words that say nothing",
            "0.41935483870967744",
            "\n",
        ];
        let scanner = both(DlpMode::Block, DlpMode::Mask).with_auth(DlpMode::Block);
        let mut seed = 11u64;
        let mut next = |n: usize| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        let around = Around {
            before: r#"{"beta":""#,
            after: r#"","kind":"beta"}"#,
        };
        let mut cut_through = 0;
        for _ in 0..40 {
            let mut text = String::new();
            while text.len() < 3 * MARGIN {
                text.push_str(PIECES[next(PIECES.len())]);
                text.push_str([" ", ", ", "; "][next(3)]);
            }
            let whole = scanner.scan_in_parts(&text, around, ALL, text.len());
            let whole = whole.unwrap().0;
            for part in [64, 777, MARGIN] {
                let found = scanner.scan_in_parts(&text, around, ALL, part);
                assert_eq!(found.unwrap().0, whole, "{part}: {text:?}");
            }
            let cuts = |f: &&Finding| f.start / 64 != (f.end - 1) / 64;
            cut_through += whole.iter().filter(cuts).count();
        }
        assert!(cut_through > 1_000, "{cut_through}");
    }

    /// A rule may match more than a part, and is not cut where a part ends.
    #[test]
    fn a_match_longer_than_a_part_is_found_whole() {
        let json = r#"{"version":1,"packs":{"custom":"block"},
            "rules":[{"kind":"pii_x_note","pattern":"NOTE[a-z ]+END","level":"high"}]}"#;
        let scanner = Scanner::from_config(json).unwrap();
        for hidden in ["", "\u{200B}"] {
            let text = format!("x{hidden} NOTE {}END y", "talk ".repeat(4 * MARGIN));
            let found = scanner.scan_in_parts(&text, Around::default(), ALL, 512);
            let found = found.unwrap().0;
            let span = (text.find("NOTE").unwrap(), text.len() - 2);
            assert_eq!(found.len(), 1);
            assert_eq!((found[0].start, found[0].end), span);
        }
    }

    #[test]
    fn more_findings_than_may_be_are_none() {
        let scanner = both(DlpMode::Block, DlpMode::Block);
        for (one, around) in [
            ("jane@example.com ", ""),
            ("beta 1234567891 ", ""),
            // Two matches of one stretch are counted before they are one.
            ("GB82WEST12345698765432 ", ""),
        ] {
            let around = Around {
                before: around,
                after: around,
            };
            let count = |n: usize, most| {
                let found = scanner.scan_value(&one.repeat(n), around, most);
                found.map(|(found, _)| found.len())
            };
            assert_eq!(count(5, 5), Some(5), "{one}");
            assert_eq!(count(6, 5), None, "{one}");
        }
    }
}
