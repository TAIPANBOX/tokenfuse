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
//! bill it. A name the book does not price changes nothing and is logged.
//!
//! Whether the Gemini API's OpenAI-compatible endpoint names the replacement
//! after a reroute, or keeps the id asked for, was not measured (a paid call).
//! Both are handled: the book prices a rerouted id as its replacement whatever
//! the answer says.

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
    "eu.",
    "jp.",
    "apac.",
    "au.",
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
/// (a suffix of `-` or `@` followed only by digits and `-`, such as
/// `-2024-08-06`, `-20250929`, `@20251101` or `-001`), or either under a
/// provider prefix. `gpt-4o-mini-2024-07-18` does not name `gpt-4o`.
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
    matches!(chars.next(), Some('-') | Some('@'))
        && suffix.len() > 1
        && suffix[1..].chars().all(|c| c.is_ascii_digit() || c == '-')
        && suffix[1..].chars().any(|c| c.is_ascii_digit())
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

/// The models whose price may raise a settlement of a call to `requested`
/// (the caller takes the dearer of the book's price and each of these). A
/// substituted answering model the book prices; and, for a 2xx answer to an
/// id the vendor said it refuses after a date, every priced answering model
/// and the named replacement. Each finding is logged once per process.
pub fn raising_models(
    prices: &PriceBook,
    requested: &str,
    answered: &[String],
    at: Instants,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for name in answered {
        match classify(prices, requested, name, at.settled) {
            Answered::Same => {}
            Answered::Replacement => note(Kind::Rerouted, requested, name),
            Answered::Substituted => {
                note(Kind::Substituted, requested, name);
                out.push(name.clone());
            }
            Answered::Unpriced => note(Kind::Unpriced, requested, name),
        }
    }
    if at.answered_2xx {
        if let Some((r, phase)) = prices.retirement_at(requested, at.settled) {
            if r.then == AfterRetirement::Refused && phase != Phase::Before {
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
    out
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
        AfterRetirement::ServedBy(_) => match prices.served_by_at(model, at_millis) {
            Some(t) => format!("served-by={t}"),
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
            "model substituted: the provider answered with a model the price book does not price; charge unchanged"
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
        assert_eq!(
            raising_models(&b, "old", &names(&["cheap"]), at(AFTER)),
            vec!["cheap".to_string()]
        );
        assert_eq!(
            raising_models(&b, "old", &names(&["dear"]), at(AFTER)),
            vec!["dear".to_string()]
        );
        assert!(raising_models(&b, "old", &names(&["nobody-priced-this"]), at(AFTER)).is_empty());
        assert!(
            raising_models(&b, "old", &names(&["new", "old-2026-01-01"]), at(AFTER)).is_empty()
        );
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
            raising_models(&b, "gone", &[], at(AFTER)),
            vec!["instead".to_string()]
        );
        let refused = Instants {
            answered_2xx: false,
            ..at(AFTER)
        };
        assert!(raising_models(&b, "gone", &[], refused).is_empty());
        assert!(raising_models(&b, "gone", &[], at(0)).is_empty());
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
