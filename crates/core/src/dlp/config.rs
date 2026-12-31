//! What an operator may set about personal data, read from one JSON file.
//!
//! Everything is checked before a scanner exists: a name that means nothing, a
//! pattern that costs too much, a word that could never match. A reason names
//! the place and never repeats a value, since the values an operator allows may
//! be somebody's own.

use super::context::{Word, WordBook, Words, WINDOW};
use super::engine::{level, Earned, Rule, Scanner, Settings, SHARED_KIND};
use super::packs::{self, Pack, Verdict};
use super::{auth, DlpMode, Kind, Level};
use regex::RegexBuilder;
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::{BTreeMap, HashSet};
use std::marker::PhantomData;

/// The largest file that is read.
pub const MAX_BYTES: usize = 256 << 10;
const MAX_RULES: usize = 64;
const MAX_PATTERN: usize = 256;
/// What one pattern may take when compiled.
const MAX_COMPILED: usize = 1 << 20;
const MAX_WORDS: usize = 32;
const MAX_WORD: usize = 64;
pub(super) const MAX_DISTANCE: usize = 300;
const MAX_ALLOWED: usize = 10_000;
const MAX_VALUE: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u32,
    #[serde(default, deserialize_with = "each_once")]
    packs: BTreeMap<String, DlpMode>,
    #[serde(default, deserialize_with = "each_once")]
    levels: BTreeMap<String, LevelsOf>,
    #[serde(default = "default_window")]
    context_window: usize,
    #[serde(default)]
    skip_known_samples: bool,
    #[serde(default)]
    rules: Vec<RuleOf>,
    #[serde(default)]
    allow: Vec<Allow>,
}

fn default_window() -> usize {
    WINDOW
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum LevelOf {
    Off,
    Medium,
    High,
}

impl LevelOf {
    fn level(self) -> Option<Level> {
        match self {
            LevelOf::Off => None,
            LevelOf::Medium => Some(Level::Medium),
            LevelOf::High => Some(Level::High),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LevelsOf {
    with_word: Option<LevelOf>,
    without_word: Option<LevelOf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleOf {
    kind: String,
    pattern: String,
    #[serde(default)]
    words: Vec<String>,
    #[serde(default = "default_window")]
    distance: usize,
    level: LevelOf,
    without_word: Option<LevelOf>,
    #[serde(default)]
    capture: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Allow {
    kind: String,
    values: Vec<String>,
}

/// A map in which a key given twice is an error: JSON would let the second
/// quietly take the place of the first.
fn each_once<'de, D, V>(from: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct EachOnce<V>(PhantomData<V>);
    impl<'de, V: Deserialize<'de>> Visitor<'de> for EachOnce<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some(key) = map.next_key::<String>()? {
                if out.contains_key(&key) {
                    let key = shown(&key);
                    return Err(A::Error::custom(format!("{key} is given twice")));
                }
                let value = map.next_value()?;
                out.insert(key, value);
            }
            Ok(out)
        }
    }
    from.deserialize_map(EachOnce(PhantomData))
}

impl Scanner {
    /// The scanner an operator's file asks for, or why there is none.
    pub fn from_config(json: &str) -> Result<Self, String> {
        from_config(json, packs::ALL)
    }
}

fn from_config(json: &str, all: &[&'static Pack]) -> Result<Scanner, String> {
    if json.len() > MAX_BYTES {
        return Err(format!("it is larger than {MAX_BYTES} bytes"));
    }
    let file: File = serde_json::from_str(json).map_err(|e| unread(&e))?;
    if file.version != 1 {
        return Err("version: only 1 is known".into());
    }
    within("context_window", file.context_window)?;
    let mut settings = Settings {
        window: file.context_window,
        skip_known_samples: file.skip_known_samples,
        ..Settings::default()
    };

    let mut custom = DlpMode::Off;
    for (id, mode) in file.packs {
        match id.as_str() {
            "base" => settings.base = mode,
            "auth" => settings.auth = mode,
            "custom" => custom = mode,
            _ => match all.iter().find(|p| p.id == id) {
                Some(pack) => settings.packs.push((pack, mode)),
                None => return Err(format!("packs: there is no pack {}", shown(&id))),
            },
        }
    }
    // The order that settles a tie is the registry's, not the file's.
    settings
        .packs
        .sort_by_key(|(pack, _)| all.iter().position(|p| p.id == pack.id));

    let in_packs = |kind: &str| all.iter().any(|p| p.kinds.iter().any(|k| k.kind == kind));
    for (kind, levels) in file.levels {
        let (with, without) = match kind.as_str() {
            "pii_card" => (true, true),
            "pii_email" | "pii_phone" | "pii_iban" => (false, true),
            auth::PASSWORD | auth::CODE => (true, false),
            _ if in_packs(&kind) => (true, true),
            _ => return Err(format!("levels: there is no kind {}", shown(&kind))),
        };
        if levels.with_word.is_some() && !with {
            return Err(format!(
                "levels: `{kind}` needs no word, set `without_word`"
            ));
        }
        if levels.without_word.is_some() && !without {
            return Err(format!(
                "levels: `{kind}` is never found without a word, set `with_word`"
            ));
        }
        let earned = Earned {
            with_word: levels.with_word.map(LevelOf::level),
            without_word: levels.without_word.map(LevelOf::level),
        };
        let without = earned.without_word.unwrap_or(alone(&kind, all));
        if earned.with_word.is_some_and(|with| with < without) {
            return Err(format!(
                "levels: `{kind}` with a word is less than without one, set `without_word` too"
            ));
        }
        settings.levels.insert(kind, earned);
    }

    if file.rules.len() > MAX_RULES {
        return Err(format!("rules: more than {MAX_RULES}"));
    }
    if !file.rules.is_empty() && custom == DlpMode::Off {
        return Err("rules: there are some and the pack `custom` is off".into());
    }
    let mut names = HashSet::new();
    for (i, rule) in file.rules.into_iter().enumerate() {
        let name = rule.kind.clone();
        let rule = checked(rule).map_err(|why| format!("rules[{i}]: {why}"))?;
        if !names.insert(name) {
            return Err(format!("rules[{i}]: a rule before it has the same kind"));
        }
        settings.rules.push(rule);
    }
    settings.custom = custom;

    let mut allowed = 0;
    for (i, allow) in file.allow.into_iter().enumerate() {
        let known = matches!(
            allow.kind.as_str(),
            "*" | "pii_card" | "pii_email" | "pii_phone" | "pii_iban"
        ) || [SHARED_KIND, auth::PASSWORD, auth::CODE].contains(&allow.kind.as_str())
            || names.contains(&allow.kind)
            || in_packs(&allow.kind);
        if !known {
            return Err(format!(
                "allow[{i}]: there is no kind {}",
                shown(&allow.kind)
            ));
        }
        allowed += allow.values.len();
        if allowed > MAX_ALLOWED {
            return Err(format!("allow: more than {MAX_ALLOWED} values"));
        }
        for (n, value) in allow.values.iter().enumerate() {
            let says_something = value.contains(|c: char| !" .-/+".contains(c));
            if !says_something || value.chars().count() > MAX_VALUE {
                return Err(format!(
                    "allow[{i}].values[{n}]: it is empty or longer than {MAX_VALUE} characters"
                ));
            }
            settings.allow.add(&allow.kind, value);
        }
    }
    Ok(Scanner::build(settings))
}

/// The most `kind` is worth without a word when the file does not say.
fn alone(kind: &str, all: &[&'static Pack]) -> Option<Level> {
    let specs = all.iter().flat_map(|pack| pack.kinds);
    match kind {
        "pii_card" => Some(Level::High),
        _ => specs
            .filter(|spec| spec.kind == kind)
            .filter_map(|spec| level(spec.class, Verdict::Valid, false))
            .max(),
    }
}

/// A name out of the file as an error may show it: what stands there may be a
/// value put in the wrong place.
fn shown(name: &str) -> String {
    let plain = |c: char| c.is_ascii_lowercase() || c == '_' || c == '*';
    match (1..=32).contains(&name.len()) && name.chars().all(plain) {
        true => format!("`{name}`"),
        false => "a name that is none of those known".to_string(),
    }
}

/// Why a file could not be read. What the parser says of a wrong value has the
/// value in it, so only what it says of a name or of the JSON itself is kept.
fn unread(error: &serde_json::Error) -> String {
    let said = error.to_string();
    if let Some(rest) = said.strip_prefix("unknown field `") {
        // The names that are known come after the one that is not.
        let (name, known) = rest
            .rsplit_once("`, expected ")
            .unwrap_or((rest, "another"));
        return format!("unknown field {}, expected {known}", shown(name));
    }
    let of_a_name = [
        "missing field",
        "duplicate field",
        "`",
        "a name that is none",
    ];
    if !error.is_data() || of_a_name.iter().any(|start| said.starts_with(start)) {
        return said;
    }
    format!(
        "a value of the wrong type, or not one of those known, at line {} column {}",
        error.line(),
        error.column()
    )
}

fn within(what: &str, distance: usize) -> Result<(), String> {
    if (1..=MAX_DISTANCE).contains(&distance) {
        Ok(())
    } else {
        Err(format!("{what}: it is not from 1 to {MAX_DISTANCE}"))
    }
}

fn checked(rule: RuleOf) -> Result<Rule, String> {
    let name = rule.kind.strip_prefix("pii_x_").unwrap_or("");
    let plain = |c: char| c.is_ascii_lowercase() || c == '_';
    if !(1..=22).contains(&name.len()) || !name.chars().all(plain) || name == "more" {
        return Err(
            "kind: it is not `pii_x_` and 1 to 22 of a-z and `_`, or it is `pii_x_more`".into(),
        );
    }
    if rule.pattern.len() > MAX_PATTERN {
        return Err(format!("pattern: it is longer than {MAX_PATTERN} bytes"));
    }
    let pattern = RegexBuilder::new(&rule.pattern)
        .size_limit(MAX_COMPILED)
        .build()
        .map_err(|e| match e {
            regex::Error::CompiledTooBig(_) => "pattern: it is too large when compiled".to_string(),
            _ => "pattern: it is not a regular expression this scanner reads".to_string(),
        })?;
    if pattern.is_match("") {
        return Err("pattern: it matches an empty text".into());
    }
    if rule.capture >= pattern.captures_len() {
        return Err("capture: the pattern has no such group".into());
    }
    within("distance", rule.distance)?;
    if rule.words.len() > MAX_WORDS {
        return Err(format!("words: more than {MAX_WORDS}"));
    }
    for (n, word) in rule.words.iter().enumerate() {
        if word.chars().count() > MAX_WORD {
            return Err(format!(
                "words[{n}]: it is longer than {MAX_WORD} characters"
            ));
        }
        if !can_be_found(word) {
            return Err(format!(
                "words[{n}]: no text has it as one word; use letters, at most six parts"
            ));
        }
    }
    let level = rule.level.level();
    if rule.without_word.is_some_and(|set| set.level() > level) {
        return Err("level: with a word it is less than without one".into());
    }
    Ok(Rule {
        kind: Kind::custom(&rule.kind),
        pattern,
        capture: rule.capture,
        distance: rule.distance,
        level,
        without_word: match rule.without_word {
            Some(set) => set.level(),
            None if rule.words.is_empty() => level,
            None => None,
        },
        words: rule.words,
    })
}

/// Whether a word is found in a text that is nothing else.
fn can_be_found(word: &str) -> bool {
    let mut book = WordBook::default();
    book.add(
        Word {
            text: word,
            acronym: false,
        },
        0,
    );
    let words = Words::new(word);
    let whole = |(_, start, end): &(usize, usize, usize)| {
        !word[..*start].contains(char::is_alphabetic) && !word[*end..].contains(char::is_alphabetic)
    };
    words.all(&book).iter().any(whole)
}

#[cfg(test)]
mod tests {
    use super::super::context::Word;
    use super::super::lex::{Chars, Group, Layout};
    use super::super::packs::{Class, KindSpec, Verdict};
    use super::super::{Action, Finding};
    use super::*;

    static AA: Pack = Pack {
        id: "aa",
        country: None,
        kinds: &[KindSpec {
            kind: "pii_aa_id",
            class: Class::FormatOnly,
            sources: &[],
            layouts: &[Layout {
                groups: &[Group {
                    len: 10,
                    chars: Chars::Digits,
                }],
                seps: "",
                uniform: false,
            }],
            check: |_| Verdict::Valid,
            words: &[Word {
                text: "alpha",
                acronym: false,
            }],
            shared: &[],
            self_labelled: false,
            shadows_card: false,
            samples: &["1234567890"],
        }],
    };

    fn scanner(json: &str) -> Scanner {
        from_config(json, &[&AA]).unwrap()
    }

    fn scan(json: &str, text: &str) -> Vec<Finding> {
        scanner(json).scan(text)
    }

    fn levels(json: &str, text: &str) -> Vec<(String, Level)> {
        scan(json, text)
            .into_iter()
            .map(|f| (f.kind.to_string(), f.level))
            .collect()
    }

    #[test]
    fn an_empty_config_is_the_base_pack_at_the_doors_mode() {
        let found = scan(
            r#"{"version":1}"#,
            "jane@example.com, alpha 1234567890, password: abc12345",
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "pii_email");
        assert_eq!(found[0].action(DlpMode::Block), Action::Block);
        assert_eq!(found[0].action(DlpMode::Mask), Action::Mask);
    }

    #[test]
    fn a_pack_mode_cannot_exceed_the_door() {
        for (pack, door, action) in [
            ("block", DlpMode::Shadow, Action::Record),
            ("block", DlpMode::Mask, Action::Mask),
            ("shadow", DlpMode::Block, Action::Record),
            ("mask", DlpMode::Block, Action::Mask),
        ] {
            let json = format!(
                r#"{{"version":1,"packs":{{"aa":"{pack}"}},
                    "levels":{{"pii_aa_id":{{"with_word":"high"}}}}}}"#
            );
            let found = scan(&json, "alpha 1234567890");
            assert_eq!(found[0].action(door), action, "{pack} at {door:?}");
        }
    }

    #[test]
    fn a_level_override_raises_only_the_named_kind() {
        let text = "alpha 1234567890, 1111111111111117";
        let high = |k: &str| (k.to_string(), Level::High);
        let medium = |k: &str| (k.to_string(), Level::Medium);
        assert_eq!(
            levels(r#"{"version":1,"packs":{"aa":"block"}}"#, text),
            [medium("pii_aa_id"), medium("pii_card")]
        );
        assert_eq!(
            levels(
                r#"{"version":1,"packs":{"aa":"block"},
                    "levels":{"pii_aa_id":{"with_word":"high"}}}"#,
                text
            ),
            [high("pii_aa_id"), medium("pii_card")]
        );
        assert_eq!(
            levels(
                r#"{"version":1,"packs":{"aa":"block"},
                    "levels":{"pii_card":{"without_word":"off"},"pii_aa_id":{"without_word":"high"}}}"#,
                "1234567890, 1111111111111117"
            ),
            [high("pii_aa_id")]
        );
    }

    /// A word beside a number is one more reason to act, never one less.
    #[test]
    fn a_word_beside_a_number_never_makes_it_less() {
        for levels in [
            r#""pii_card":{"with_word":"medium"}"#,
            r#""pii_card":{"with_word":"off"}"#,
            r#""pii_card":{"with_word":"medium","without_word":"high"}"#,
            r#""pii_aa_id":{"with_word":"medium","without_word":"high"}"#,
            r#""pii_aa_id":{"with_word":"off","without_word":"medium"}"#,
        ] {
            let json = format!(r#"{{"version":1,"levels":{{{levels}}}}}"#);
            let error = from_config(&json, &[&AA]).expect_err(levels);
            assert!(error.contains("less than without one"), "{levels}: {error}");
        }
        let rule = |fields: &str| {
            format!(
                r#"{{"version":1,"packs":{{"custom":"mask"}},"rules":[{{"kind":"pii_x_a","pattern":"[0-9]{{8}}","words":["alpha"],{fields}}}]}}"#
            )
        };
        let json = rule(r#""level":"medium","without_word":"high""#);
        let error = from_config(&json, &[&AA]).unwrap_err();
        assert!(error.contains("less than without one"), "{error}");
        // What is raised without a word is as high with one.
        let json = r#"{"version":1,"packs":{"aa":"block"},
            "levels":{"pii_aa_id":{"without_word":"high"}}}"#;
        for text in ["1234567890", "alpha 1234567890"] {
            assert_eq!(levels(json, text), [("pii_aa_id".to_string(), Level::High)]);
        }
        // Both may be made less together.
        let json =
            r#"{"version":1,"levels":{"pii_card":{"with_word":"medium","without_word":"medium"}}}"#;
        let card = [("pii_card".to_string(), Level::Medium)];
        assert_eq!(levels(json, "card 4111111111111111"), card);
    }

    #[test]
    fn the_window_is_as_wide_as_the_file_says() {
        let text = "alpha .......... 1234567890";
        let with =
            |n: usize| format!(r#"{{"version":1,"packs":{{"aa":"block"}},"context_window":{n}}}"#);
        assert_eq!(scan(&with(17), text).len(), 1);
        assert_eq!(scan(&with(16), text).len(), 0);
    }

    #[test]
    fn an_allowed_value_yields_nothing_and_no_other_kind_takes_its_place() {
        let text = "card 4111-1111-1111-1111, Support@Acme.example, jane@acme.example";
        let json = r#"{"version":1,"allow":[
            {"kind":"*","values":["4111 1111 1111 1111"]},
            {"kind":"pii_email","values":["support@acme.example"]}]}"#;
        let found = scan(json, text);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(&text[found[0].start..found[0].end], "jane@acme.example");
        // Allowed as something else is not allowed.
        let json = r#"{"version":1,"allow":[{"kind":"pii_phone","values":["jane@acme.example"]}]}"#;
        assert_eq!(scan(json, "jane@acme.example").len(), 1);
    }

    #[test]
    fn a_known_sample_is_found_unless_the_switch_is_on() {
        let json = |skip: bool| {
            format!(r#"{{"version":1,"packs":{{"aa":"block"}},"skip_known_samples":{skip}}}"#)
        };
        assert_eq!(scan(&json(false), "alpha 1234567890").len(), 1);
        assert_eq!(scan(&json(true), "alpha 1234567890").len(), 0);
        assert_eq!(scan(&json(true), "alpha 1234567891").len(), 1);
    }

    #[test]
    fn a_custom_rule_wins_its_span() {
        let json = r#"{"version":1,"packs":{"aa":"block","custom":"mask"},"rules":[
            {"kind":"pii_x_contract","pattern":"[0-9]{10}","level":"high"}]}"#;
        let found = scan(json, "alpha 1234567890");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "pii_x_contract");
        assert_eq!(found[0].action(DlpMode::Block), Action::Mask);
    }

    #[test]
    fn a_custom_rule_with_words_needs_one_and_masks_its_group() {
        let json = r#"{"version":1,"packs":{"custom":"block"},"rules":[
            {"kind":"pii_x_contract","pattern":"ACME-([0-9]{4}-[0-9]{5})","words":["contract no"],
             "distance":20,"level":"high","capture":1}]}"#;
        let text = "Contract No: ACME-2026-12345";
        let found = scan(json, text);
        assert_eq!(found.len(), 1);
        assert_eq!(&text[found[0].start..found[0].end], "2026-12345");
        assert_eq!(scan(json, "order ACME-2026-12345"), []);
    }

    /// Every reason to refuse, and that the reason says where.
    #[test]
    fn every_malformed_config_is_refused_with_its_reason() {
        let rule = |fields: &str| {
            format!(
                r#"{{"version":1,"packs":{{"custom":"mask"}},"rules":[{{"kind":"pii_x_a","pattern":"[0-9]{{8}}","level":"high"{fields}}}]}}"#
            )
        };
        let named = |kind: &str, pattern: &str| {
            format!(
                r#"{{"version":1,"packs":{{"custom":"mask"}},"rules":[{{"kind":"{kind}","pattern":"{pattern}","level":"high"}}]}}"#
            )
        };
        let many = |n: usize, one: &str| vec![one; n].join(",");
        let cases: Vec<(String, &str)> =
            vec![
            ("".into(), "EOF"),
            ("[]".into(), "wrong type"),
            ("{}".into(), "version"),
            (r#"{"version":2}"#.into(), "version"),
            (r#"{"version":1,"pack":{}}"#.into(), "unknown field"),
            (r#"{"version":1,"packs":{"zz":"mask"}}"#.into(), "`zz`"),
            (r#"{"version":1,"packs":{"aa":"on"}}"#.into(), "not one of those"),
            (
                r#"{"version":1,"packs":{"aa":"mask","aa":"off"}}"#.into(),
                "`aa` is given twice",
            ),
            (
                r#"{"version":1,"levels":{"pii_zz":{"with_word":"high"}}}"#.into(),
                "`pii_zz`",
            ),
            (
                r#"{"version":1,"levels":{"pii_email":{"with_word":"high"}}}"#.into(),
                "without_word",
            ),
            (
                r#"{"version":1,"levels":{"pii_password":{"without_word":"high"}}}"#.into(),
                "with_word",
            ),
            (
                r#"{"version":1,"levels":{"pii_card":{"word":"high"}}}"#.into(),
                "unknown field",
            ),
            (r#"{"version":1,"context_window":0}"#.into(), "context_window"),
            (r#"{"version":1,"context_window":301}"#.into(), "context_window"),
            (named("pii_contract", "[0-9]{8}"), "rules[0]: kind"),
            (named("pii_x_", "[0-9]{8}"), "rules[0]: kind"),
            (named("pii_x_more", "[0-9]{8}"), "rules[0]: kind"),
            (named("pii_x_A", "[0-9]{8}"), "rules[0]: kind"),
            (named(&format!("pii_x_{}", "a".repeat(23)), "[0-9]{8}"), "rules[0]: kind"),
            (named("pii_x_a", "[0-9"), "rules[0]: pattern"),
            (named("pii_x_a", "[0-9]*"), "empty"),
            (named("pii_x_a", &"a".repeat(257)), "longer than 256"),
            (rule(r#","capture":1"#), "capture"),
            (rule(r#","distance":0"#), "distance"),
            (rule(r#","distance":301"#), "distance"),
            (rule(r#","words":["42"]"#), "words[0]"),
            (rule(r#","words":["ok","one, two"]"#), "words[1]"),
            (rule(r#","words":["a b c d e f g"]"#), "words[0]"),
            (rule(&format!(r#","words":["{}"]"#, "a".repeat(65))), "words[0]"),
            (rule(&format!(r#","words":[{}]"#, many(33, r#""a""#))), "words: more"),
            (rule(r#","unknown":1"#), "unknown field"),
            (
                r#"{"version":1,"rules":[{"kind":"pii_x_a","pattern":"[0-9]{8}","level":"high"}]}"#
                    .into(),
                "`custom` is off",
            ),
            (
                format!(
                    r#"{{"version":1,"packs":{{"custom":"mask"}},"rules":[{}]}}"#,
                    many(2, r#"{"kind":"pii_x_a","pattern":"[0-9]{8}","level":"high"}"#)
                ),
                "same kind",
            ),
            (
                format!(
                    r#"{{"version":1,"packs":{{"custom":"mask"}},"rules":[{}]}}"#,
                    many(65, r#"{"kind":"pii_x_a","pattern":"[0-9]{8}","level":"high"}"#)
                ),
                "more than 64",
            ),
            (
                r#"{"version":1,"allow":[{"kind":"pii_zz","values":["a"]}]}"#.into(),
                "allow[0]",
            ),
            (
                r#"{"version":1,"allow":[{"kind":"*","values":["a"," - "]}]}"#.into(),
                "allow[0].values[1]",
            ),
            (
                format!(
                    r#"{{"version":1,"allow":[{{"kind":"*","values":["{}"]}}]}}"#,
                    "a".repeat(129)
                ),
                "allow[0].values[0]",
            ),
            (
                format!(
                    r#"{{"version":1,"allow":[{{"kind":"*","values":[{}]}}]}}"#,
                    many(10_001, r#""a""#)
                ),
                "more than 10000",
            ),
            (format!("{}{}", r#"{"version":1}"#, " ".repeat(MAX_BYTES)), "larger"),
        ];
        for (json, reason) in cases {
            let shown = &json[..json.len().min(120)];
            let error = from_config(&json, &[&AA]).expect_err(shown);
            assert!(error.contains(reason), "{shown}: {error}");
        }
    }

    #[test]
    fn a_pattern_too_large_to_compile_is_refused() {
        let json = r#"{"version":1,"packs":{"custom":"mask"},"rules":[
            {"kind":"pii_x_a","pattern":"(?:\\pL{100}){100}","level":"high"}]}"#;
        let error = from_config(json, &[&AA]).unwrap_err();
        assert!(error.contains("too large"), "{error}");
    }

    #[test]
    fn a_refusal_never_repeats_a_value() {
        let long = format!(r#"["jane@example.com{}"]"#, "x".repeat(200));
        for values in [
            long.as_str(),
            r#""jane@example.com""#,
            "[5550001234]",
            "5550001234",
        ] {
            let json = format!(r#"{{"version":1,"allow":[{{"kind":"*","values":{values}}}]}}"#);
            let error = from_config(&json, &[&AA]).unwrap_err();
            assert!(!error.contains("jane") && !error.contains("555"), "{error}");
        }
        let error = from_config(r#"{"version":1,"packs":{"aa":"jane"}}"#, &[&AA]).unwrap_err();
        assert!(!error.contains("jane"), "{error}");
        // Nor what stands where a name should.
        for json in [
            r#"{"version":1,"allow":[{"kind":"NAME","values":["x"]}]}"#,
            r#"{"version":1,"packs":{"NAME":"mask"}}"#,
            r#"{"version":1,"packs":{"NAME":"mask","NAME":"off"}}"#,
            r#"{"version":1,"levels":{"NAME":{}}}"#,
            r#"{"version":1,"levels":{"pii_card":{"NAME":"high"}}}"#,
            r#"{"version":1,"NAME":1}"#,
        ] {
            let long = "a".repeat(33);
            for name in ["jane@example.com", "4111111111111111", "a `jane` b", &long] {
                let error = from_config(&json.replace("NAME", name), &[&AA]).unwrap_err();
                let kept = ["jane", "4111", &long].iter().any(|v| error.contains(v));
                assert!(!kept, "{json} with {name}: {error}");
            }
        }
    }

    #[test]
    fn an_allowed_address_or_password_is_that_one_and_no_other() {
        let json = r#"{"version":1,"packs":{"auth":"block"},"allow":[
            {"kind":"*","values":["jane.doe@acme.example","Demo-12345"]}]}"#;
        assert_eq!(scan(json, "Jane.Doe@acme.example"), []);
        assert_eq!(scan(json, "janedoe@acme.example").len(), 1);
        assert_eq!(scan(json, "jane-doe@acme.example").len(), 1);
        assert_eq!(scan(json, "password: Demo-12345"), []);
        assert_eq!(scan(json, "password: demo12345").len(), 1);
    }

    #[test]
    fn a_custom_rule_names_a_card_and_never_makes_it_less() {
        let json = r#"{"version":1,"packs":{"custom":"mask"},"rules":[
            {"kind":"pii_x_order","pattern":"[0-9]{16}","level":"medium"}]}"#;
        let found = scan(json, "card 4111111111111111");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "pii_x_order");
        assert_eq!(found[0].level, Level::High);
        assert_eq!(found[0].action(DlpMode::Block), Action::Block);
    }
}
