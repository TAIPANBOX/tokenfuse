//! Retired models and the model that actually answered (invariant 156).
//!
//! A vendor retires a model on a date and then either refuses the old id
//! (OpenAI, Anthropic, Vertex AI: an HTTP 404) or serves it with another model
//! and bills that model's price (the Gemini API). The price book carries each
//! row's [`tokenfuse_core::Lifecycle`]; this module turns it into what a caller
//! and an operator see: the `x-fuse-model-retired` answer header, one log line
//! per model per process, and the names on `GET /v1/price-book`.
//!
//! It also reads the model name a provider says answered, and lets that name
//! only RAISE a charge. A name that is the id asked for, a dated snapshot of
//! it (`gpt-4o-2024-08-06` for `gpt-4o`), the same id under a provider prefix
//! (`google/`, `models/`, `anthropic/`, `openai/`, a Bedrock region), or the
//! replacement the book already prices it as, changes nothing. Any other name
//! the book prices is a substitution, and the call is charged the dearer of the
//! two: an upstream that names a cheaper model cannot lower what a call costs,
//! and one that served a dearer model silently is charged as the provider will
//! bill it. A name the book does not price is charged at the book's fallback,
//! dearer than all but the rows invariant 99 names (ADR-8: an unknown model is never the cheap one),
//! and logged. A priced name that is a dated snapshot of the id asked for and
//! costs the same (Anthropic answers `claude-haiku-4-5` with
//! `claude-haiku-4-5-20251001`, and the book holds both at one price) is the
//! same model, not a substitution.
//!
//! The Gemini API's OpenAI-compatible endpoint may name the replacement after
//! a reroute or keep the id asked for, and both are handled: the book prices a
//! rerouted id as its replacement whatever the answer says, and an answer that
//! names the id asked for after the step is charged the dearer of the id's own
//! row and the replacement, since that answer says the reroute did not happen.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use serde::Serialize;
use tokenfuse_core::{AfterRetirement, Lifecycle, Phase, PriceBook};

use crate::settle::Instants;

/// The provider prefixes an id may carry on one platform and not another.
const PREFIXES: &[&str] = &[
    "google/",
    "models/",
    "anthropic/",
    "openai/",
    "global.",
    "us.",
    "us-gov.",
    "eu.",
    "jp.",
    "apac.",
    "au.",
    "in.",
];

fn strip_prefixes(mut id: &str) -> &str {
    loop {
        match PREFIXES.iter().find(|p| id.starts_with(*p)) {
            Some(p) => id = &id[p.len()..],
            None => return id,
        }
    }
}

/// Whether `answered` names `requested`: the same id, a dated snapshot of it
/// (a `-` or `@` followed by a date or a version in one of three shapes:
/// eight digits `-20250929` / `@20251101`, `-YYYY-MM-DD` `-2024-08-06`, or three
/// digits `-001`), or either under a provider prefix.
/// `gpt-4o-mini-2024-07-18` does not name `gpt-4o`, and neither does
/// `gpt-4o-1-2-3`.
pub fn names_the_same_model(requested: &str, answered: &str) -> bool {
    let r = strip_prefixes(requested);
    let a = strip_prefixes(answered);
    if r == a {
        return true;
    }
    let Some(suffix) = a.strip_prefix(r) else {
        return false;
    };
    let mut chars = suffix.chars();
    matches!(chars.next(), Some('-') | Some('@')) && is_snapshot_tag(&suffix[1..])
}

/// `20250929`, `2024-08-06` or `001`.
fn is_snapshot_tag(tag: &str) -> bool {
    let b = tag.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    match b.len() {
        8 => digits(0..8),
        10 => digits(0..4) && b[4] == b'-' && digits(5..7) && b[7] == b'-' && digits(8..10),
        3 => digits(0..3),
        _ => false,
    }
}

/// What one answering name is, against the id asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answered {
    /// The id asked for, a snapshot of it, or the same id under a prefix.
    Same,
    /// The model the book says serves the id now (a reroute it expects).
    Replacement,
    /// Another model the book prices: the call is charged the dearer.
    Substituted,
    /// Another model the book does not price: logged, nothing changes.
    Unpriced,
}

/// Classify `answered` against `requested` at `at_millis`.
pub fn classify(prices: &PriceBook, requested: &str, answered: &str, at_millis: i64) -> Answered {
    if answered == requested {
        return Answered::Same;
    }
    let replacement = prices.served_by_at(requested, at_millis);
    // A name the book prices is judged by the book, never by the name
    // heuristics: `claude-sonnet-5-5` answering `claude-sonnet-5`, or a
    // regional Bedrock id answering a global one, is another row with its own
    // price, and the charge takes the dearer of the two (a dated snapshot the
    // book also prices costs the same, so the max changes nothing).
    if prices.is_known(answered) {
        return if replacement.as_deref() == Some(answered) {
            Answered::Replacement
        } else if names_the_same_model(requested, answered)
            && prices.rows_agree(requested, answered)
        {
            // An alias and its dated snapshot, held as two rows at one price.
            Answered::Same
        } else {
            Answered::Substituted
        };
    }
    if names_the_same_model(requested, answered) {
        return Answered::Same;
    }
    if replacement.is_some_and(|t| names_the_same_model(&t, answered)) {
        return Answered::Replacement;
    }
    Answered::Unpriced
}

/// What may raise a settlement of a call to `requested` (the caller takes the
/// dearer of the book's price and each of these).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Raising {
    /// Models whose dated price is taken: a substituted answering model the
    /// book prices, an answering name it does not (priced at the fallback),
    /// and, for a 2xx answer to an id the vendor said it refuses after its
    /// date, every answering model and the named replacement.
    pub models: Vec<String>,
    /// The answer named the id asked for after the step that reroutes it:
    /// the id's own row is taken too, because the reroute did not happen.
    pub own_row: bool,
}

/// What raises a settlement of a call to `requested`. Each finding is logged
/// once per process.
pub fn raising_models(
    prices: &PriceBook,
    requested: &str,
    answered: &[String],
    at: Instants,
) -> Raising {
    let mut out: Vec<String> = Vec::new();
    let mut own_row = false;
    let rerouted = prices.served_by_at(requested, at.settled).is_some();
    for name in answered {
        match classify(prices, requested, name, at.settled) {
            Answered::Same => own_row |= rerouted,
            Answered::Replacement => note(Kind::Rerouted, requested, name),
            Answered::Substituted => {
                note(Kind::Substituted, requested, name);
                out.push(name.clone());
            }
            Answered::Unpriced => {
                note(Kind::Unpriced, requested, name);
                if !out.contains(name) {
                    out.push(name.clone());
                }
            }
        }
    }
    if at.answered_2xx {
        // From the far side of the date only: inside its window a 2xx is the
        // vendor still serving the id (or another platform that sells the same
        // id), not an anomaly.
        if let Some((r, phase)) = prices.retirement_at(requested, at.settled) {
            if r.then == AfterRetirement::Refused && phase == Phase::After {
                note(Kind::AnsweredAfterRefusal, requested, "");
                for name in answered {
                    if prices.is_known(name) && !out.contains(name) {
                        out.push(name.clone());
                    }
                }
                if let Some(rep) = r.replacement.as_ref().filter(|r| prices.is_known(r)) {
                    if !out.contains(rep) {
                        out.push(rep.clone());
                    }
                }
            }
        }
    }
    Raising {
        models: out,
        own_row,
    }
}

/// The `x-fuse-model-retired` header for a call to `model` at `at_millis`,
/// `None` while no retirement has begun anywhere: `on=<date>` (or
/// `on=in-effect`), then `served-by=<id>` for a reroute or `refused` (and
/// `replacement=<id>` when the vendor names one). Logged once per model.
pub fn retired_header(prices: &PriceBook, model: &str, at_millis: i64) -> Option<String> {
    let (r, phase) = prices.retirement_at(model, at_millis)?;
    if phase == Phase::Before {
        return None;
    }
    let on =
        r.on.map(|d| d.to_string())
            .unwrap_or_else(|| "in-effect".into());
    let tail = match &r.then {
        AfterRetirement::ServedBy(target) => match prices.served_by_at(model, at_millis) {
            Some(t) => format!("served-by={t}"),
            // The operator's own row prices the id: the vendor still serves it
            // with the target, and the charge is the operator's row.
            None if !prices.priced_by_replacement(model) => {
                format!("served-by={target}; priced-by=operator-row")
            }
            None => "served-by=unpriced".into(),
        },
        AfterRetirement::Refused => match &r.replacement {
            Some(rep) => format!("refused; replacement={rep}"),
            None => "refused".into(),
        },
    };
    note(Kind::Retired, model, "");
    Some(format!("on={on}; {tail}"))
}

/// What a log line and a `GET /v1/price-book` entry says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A call to a retired id.
    Retired,
    /// The answer named the replacement the book expects.
    Rerouted,
    /// The answer named another model the book prices.
    Substituted,
    /// The answer named a model the book does not price.
    Unpriced,
    /// A 2xx answer to an id the vendor said it refuses.
    AnsweredAfterRefusal,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Retired => "retired",
            Kind::Rerouted => "rerouted",
            Kind::Substituted => "substituted",
            Kind::Unpriced => "unpriced_answer",
            Kind::AnsweredAfterRefusal => "answered_after_refusal",
        }
    }
}

/// The most findings remembered (the set starts over past it).
pub const SEEN_CAP: usize = 8192;

struct Seen {
    set: HashSet<(Kind, String, String)>,
    /// Findings in the order first seen, for the report (bounded by the set).
    order: Vec<(Kind, String, String)>,
    total: u64,
}

fn seen() -> &'static Mutex<Seen> {
    static SEEN: OnceLock<Mutex<Seen>> = OnceLock::new();
    SEEN.get_or_init(|| {
        Mutex::new(Seen {
            set: HashSet::new(),
            order: Vec::new(),
            total: 0,
        })
    })
}

/// An id as a log line or report prints it: a control, bidirectional or
/// zero-width character becomes `?`, and it is cut at 256 characters.
pub fn shown(id: &str) -> String {
    id.chars()
        .take(256)
        .map(|c| {
            if c.is_control()
                || ('\u{200b}'..='\u{200f}').contains(&c)
                || ('\u{202a}'..='\u{202e}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c)
            {
                '?'
            } else {
                c
            }
        })
        .collect()
}

fn note(kind: Kind, requested: &str, answered: &str) {
    let key = (kind, shown(requested), shown(answered));
    let mut s = seen().lock().unwrap();
    if s.set.contains(&key) {
        return;
    }
    if s.set.len() >= SEEN_CAP {
        s.set.clear();
        s.order.clear();
    }
    s.set.insert(key.clone());
    s.order.push(key.clone());
    s.total += 1;
    drop(s);
    let (_, requested, answered) = key;
    match kind {
        Kind::Retired => tracing::warn!(
            model = %requested,
            "model retired: the vendor has retired this id; see x-fuse-model-retired and GET /v1/price-book"
        ),
        Kind::Rerouted => tracing::info!(
            model = %requested, answered = %answered,
            "model rerouted: the provider answered with the replacement the price book expects"
        ),
        Kind::Substituted => tracing::warn!(
            model = %requested, answered = %answered,
            "model substituted: the provider answered with another model; charged at the dearer of the two"
        ),
        Kind::Unpriced => tracing::warn!(
            model = %requested, answered = %answered,
            "model substituted: the provider answered with a model the price book does not price; charged at the dearer of the model asked for and the fallback"
        ),
        Kind::AnsweredAfterRefusal => tracing::warn!(
            model = %requested,
            "model retired: a 2xx answer to an id the vendor said it refuses; charged at the dearest of the id, the answering model and the replacement"
        ),
    }
}

/// The findings this process has made, at most `limit`, in the order first
/// seen, and how many there were.
pub fn findings(limit: usize) -> (Vec<(Kind, String, String)>, u64) {
    let s = seen().lock().unwrap();
    (s.order.iter().take(limit).cloned().collect(), s.total)
}

/// One row's lifecycle as the artifact and `GET /v1/price-book` publish it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LifecycleRow {
    pub model: String,
    /// `not_announced` or `retires`.
    pub status: &'static str,
    /// The vendor's date, `in-effect` for one already in effect when read,
    /// `None` when no retirement is announced.
    pub retires_on: Option<String>,
    /// `served_by` or `refused` after the date; `None` when not announced.
    pub after: Option<&'static str>,
    /// The model that serves the id after the date, for a reroute.
    pub served_by: Option<String>,
    /// The model the vendor recommends instead, for a refusal.
    pub replacement: Option<String>,
}

/// Every lifecycle in the book, sorted by model.
pub fn lifecycle_rows(prices: &PriceBook) -> Vec<LifecycleRow> {
    prices
        .lifecycle_entries()
        .into_iter()
        .map(|(model, l)| match l {
            Lifecycle::NotAnnounced => LifecycleRow {
                model: model.to_string(),
                status: "not_announced",
                retires_on: None,
                after: None,
                served_by: None,
                replacement: None,
            },
            Lifecycle::Retires(r) => LifecycleRow {
                model: model.to_string(),
                status: "retires",
                retires_on: Some(
                    r.on.map(|d| d.to_string())
                        .unwrap_or_else(|| "in-effect".into()),
                ),
                after: Some(match r.then {
                    AfterRetirement::ServedBy(_) => "served_by",
                    AfterRetirement::Refused => "refused",
                }),
                served_by: match &r.then {
                    AfterRetirement::ServedBy(t) => Some(t.clone()),
                    AfterRetirement::Refused => None,
                },
                replacement: r.replacement.clone(),
            },
        })
        .collect()
}

/// One finding as `GET /v1/price-book` lists it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FindingRow {
    pub kind: &'static str,
    pub model: String,
    /// The answering model's name, empty where the finding names none.
    pub answered: String,
}

/// The most findings `GET /v1/price-book` lists; the total stands beside.
pub const MAX_FINDINGS_SHOWN: usize = 100;

/// This process's findings for the report, and their total.
pub fn finding_rows() -> (Vec<FindingRow>, u64) {
    let (list, total) = findings(MAX_FINDINGS_SHOWN);
    (
        list.into_iter()
            .map(|(k, m, a)| FindingRow {
                kind: k.as_str(),
                model: m,
                answered: a,
            })
            .collect(),
        total,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokenfuse_core::{Day, Lifecycle, ModelPrice, Retirement};

    fn at(ms: i64) -> Instants {
        Instants {
            admitted: ms,
            settled: ms,
            answered_2xx: true,
        }
    }

    /// A dated snapshot, a provider prefix and the id itself name the model
    /// asked for; another model whose name starts with it does not.
    #[test]
    fn a_snapshot_or_a_prefix_names_the_same_model_and_a_longer_name_does_not() {
        for (requested, answered) in [
            ("gpt-4o", "gpt-4o"),
            ("gpt-4o", "gpt-4o-2024-08-06"),
            ("claude-sonnet-4-5", "claude-sonnet-4-5-20250929"),
            ("claude-opus-4-5", "claude-opus-4-5@20251101"),
            ("gemini-2.5-flash", "gemini-2.5-flash-001"),
            ("google/gemini-3.8-flash", "gemini-3.8-flash"),
            ("gemini-3.8-flash", "models/gemini-3.8-flash"),
            ("anthropic/claude-opus-4.7", "claude-opus-4.7"),
            (
                "anthropic.claude-haiku-4-5",
                "eu.anthropic.claude-haiku-4-5",
            ),
            (
                "anthropic.claude-sonnet-5-6",
                "in.anthropic.claude-sonnet-5-6",
            ),
        ] {
            assert!(
                names_the_same_model(requested, answered),
                "{requested} / {answered}"
            );
        }
        for (requested, answered) in [
            ("gpt-4o", "gpt-4o-mini"),
            ("gpt-4o", "gpt-4o-mini-2024-07-18"),
            ("gemini-2.5-pro", "gemini-3.8-flash"),
            ("gpt-4o", "gpt-4o-"),
            ("gpt-4o", "gpt-4o--"),
            ("o1", "o1-pro"),
            ("gpt-4o", "gpt-4o-1-2-3"),
            ("gpt-4o", "gpt-4o-12345"),
            ("gpt-4o", "gpt-4o-2024-8-06"),
            ("gpt-4o", "gpt-4o-1"),
        ] {
            assert!(
                !names_the_same_model(requested, answered),
                "{requested} / {answered}"
            );
        }
    }

    fn book() -> PriceBook {
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd, 0.0, 0.0);
        let mut b = PriceBook::new()
            .with("old", p(1.0))
            .with("new", p(2.0))
            .with("cheap", p(0.1))
            .with("dear", p(9.0))
            .with("gone", p(3.0))
            .with("instead", p(5.0));
        b.insert_lifecycle(
            "old",
            Lifecycle::Retires(Retirement {
                on: Some(Day::new(2026, 12, 1)),
                then: AfterRetirement::ServedBy("new".into()),
                replacement: None,
            }),
        );
        b.insert_lifecycle(
            "gone",
            Lifecycle::Retires(Retirement {
                on: Some(Day::new(2026, 10, 20)),
                then: AfterRetirement::Refused,
                replacement: Some("instead".into()),
            }),
        );
        b
    }

    const AFTER: i64 = 1_800_000_000_000; // 2027-01-15

    /// A cheaper answering model never lowers the charge, a dearer one
    /// raises it, an unpriced one changes nothing, and the replacement the
    /// book expects is not a substitution.
    #[test]
    fn an_answering_name_can_only_raise_the_charge() {
        let b = book();
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let models = |requested: &str, answered: &[&str], ms: i64| {
            raising_models(&b, requested, &names(answered), at(ms)).models
        };
        assert_eq!(models("old", &["cheap"], AFTER), vec!["cheap".to_string()]);
        assert_eq!(models("old", &["dear"], AFTER), vec!["dear".to_string()]);
        assert!(models("old", &["new"], AFTER).is_empty());
        assert_eq!(classify(&b, "old", "new", AFTER), Answered::Replacement);
        assert_eq!(classify(&b, "old", "new", 0), Answered::Substituted);
    }

    /// A 2xx answer to an id the vendor refuses after its date raises the
    /// charge to the dearest of the answering model and the replacement;
    /// before the date, or on a refusal, it does not.
    #[test]
    fn a_2xx_after_a_refusal_date_raises_to_the_replacement() {
        let b = book();
        assert_eq!(
            raising_models(&b, "gone", &[], at(AFTER)).models,
            vec!["instead".to_string()]
        );
        let refused = Instants {
            answered_2xx: false,
            ..at(AFTER)
        };
        assert!(raising_models(&b, "gone", &[], refused).models.is_empty());
        assert!(raising_models(&b, "gone", &[], at(0)).models.is_empty());
    }

    /// Inside the refusal date's window (its earliest to its latest instant
    /// across time zones) a 2xx is the vendor still serving the id, or another
    /// platform that sells the same id: not charged as the replacement.
    #[test]
    fn a_2xx_inside_the_refusal_dates_window_is_charged_as_usual() {
        let b = book();
        let window = Day::new(2026, 10, 20).earliest_millis() + 1;
        assert_eq!(
            b.retirement_at("gone", window).map(|(_, p)| p),
            Some(Phase::Window)
        );
        assert!(raising_models(&b, "gone", &[], at(window))
            .models
            .is_empty());
    }

    /// A name the book does not price is charged at the book's fallback
    /// (ADR-8): an unknown answering model is never cheap.
    #[test]
    fn an_unpriced_answering_name_raises_to_the_fallback() {
        let b = book();
        let names = vec!["nobody-priced-this".to_string()];
        assert_eq!(
            raising_models(&b, "old", &names, at(AFTER)).models,
            names,
            "the unpriced name is taken, and priced at the fallback"
        );
    }

    /// An answer that names the id asked for after the step that reroutes it
    /// says the reroute did not happen: the id's own row is taken too.
    #[test]
    fn an_answer_naming_the_rerouted_id_takes_its_own_row_too() {
        let b = book();
        for answered in ["old", "old-20261201"] {
            let r = raising_models(&b, "old", &[answered.to_string()], at(AFTER));
            assert!(r.own_row, "{answered}");
            assert!(r.models.is_empty(), "{answered}");
        }
        // Before the step there is no reroute to doubt.
        assert!(!raising_models(&b, "old", &["old".to_string()], at(0)).own_row);
        // The replacement's own name is not a doubt either.
        assert!(!raising_models(&b, "old", &["new".to_string()], at(AFTER)).own_row);
    }

    /// Anthropic answers an alias with its dated snapshot, and the shipped
    /// book holds both rows at one price: the same model, never a
    /// substitution, and nothing to raise or report.
    #[test]
    fn an_alias_answered_by_its_dated_snapshot_at_one_price_is_the_same_model() {
        let b = crate::pricebook::default_price_book();
        for (requested, answered) in [
            ("claude-haiku-4-5", "claude-haiku-4-5-20251001"),
            ("claude-sonnet-4-5", "claude-sonnet-4-5-20250929"),
            ("claude-opus-4-5", "claude-opus-4-5-20251101"),
        ] {
            assert!(b.is_known(answered), "{answered} is a row of the book");
            assert_eq!(
                classify(&b, requested, answered, AFTER),
                Answered::Same,
                "{requested} / {answered}"
            );
            assert_eq!(
                raising_models(&b, requested, &[answered.to_string()], at(0)),
                Raising::default()
            );
        }
    }

    /// An operator's row for a rerouted id is the price; the header still
    /// says what serves the id, and that the operator's row prices it.
    #[test]
    fn the_header_names_an_operators_row_rather_than_unpriced() {
        let mut b = book();
        b.insert("old", ModelPrice::per_mtok_usd(7.0, 7.0, 0.0, 0.0));
        assert_eq!(
            retired_header(&b, "old", AFTER).as_deref(),
            Some("on=2026-12-01; served-by=new; priced-by=operator-row")
        );
    }

    #[test]
    fn the_retired_header_names_the_date_and_what_follows() {
        let b = book();
        assert_eq!(retired_header(&b, "old", 0), None);
        assert_eq!(
            retired_header(&b, "old", AFTER).as_deref(),
            Some("on=2026-12-01; served-by=new")
        );
        assert_eq!(
            retired_header(&b, "gone", AFTER).as_deref(),
            Some("on=2026-10-20; refused; replacement=instead")
        );
        assert_eq!(retired_header(&b, "new", AFTER), None);
    }

    /// A name the shipped book prices is judged by the book, not by the name
    /// heuristics: a newer model whose id extends the one asked for, a
    /// regional id for a global one and a Vertex id for a Gemini API one are
    /// substitutions (charged at the dearer), not snapshots.
    #[test]
    fn a_priced_near_name_is_a_substitution_not_a_snapshot() {
        let b = crate::pricebook::default_price_book();
        for (requested, answered) in [
            ("claude-sonnet-5", "claude-sonnet-5-5"),
            ("claude-fable-5", "claude-fable-5-1"),
            (
                "global.anthropic.claude-sonnet-5-5",
                "eu.anthropic.claude-sonnet-5-5",
            ),
            ("gemini-3.8-flash", "google/gemini-3.8-flash"),
        ] {
            assert_eq!(
                classify(&b, requested, answered, AFTER),
                Answered::Substituted,
                "{requested} / {answered}"
            );
        }
        assert_eq!(
            classify(&b, "gpt-6-luna", "gpt-6-luna-2026-11-01", AFTER),
            Answered::Same
        );
    }

    #[test]
    fn a_hostile_name_is_cut_and_its_hiding_characters_shown() {
        assert_eq!(shown("a\u{1b}[31mb\u{202e}c"), "a?[31mb?c");
        assert_eq!(shown(&"x".repeat(1000)).len(), 256);
    }
}
