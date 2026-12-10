//! `GET /v1/price-book`: which price book this gateway charges calls at
//! (invariant 85).
//!
//! WHY
//!
//! `TOKENFUSE_PRICE_BOOK` (invariant 79) replaces built-in rows or adds rows
//! at startup, and until this route the only record of what it did was one
//! `info` line in the startup log naming two counts. An operator who wants to
//! know whether their negotiated rate is live, or which model ids their
//! callers send that the book has no row for (and so are charged at the
//! fallback, up to five times a list price), had to find that line or read
//! `x-fuse-price` off individual answers.
//!
//! This answers both from the process itself: the merged book's size, the
//! built-in book's size, which model ids the operator's file replaced and
//! which it added, the fallback rates, the long-prompt tiers in effect and
//! the ids whose tier the operator's file dropped (invariant 99), and the
//! model ids a call has been priced at the fallback for since this process
//! started.
//!
//! WHAT IT IS NOT
//!
//! It is not the rates of every row: those are published, per release, in
//! `contracts/tokenfuse-constants.json` (`price_book`), and an operator's own
//! rows are in the operator's own file. It carries no run, key or prompt.
//! The fallback list is caller-supplied model ids, so it sits behind the same
//! admin gate as `/v1/runs` (invariant 41) and is bounded (see
//! [`MAX_FALLBACK_MODELS_SHOWN`]).

use crate::state::AppState;
use axum::extract::State;
use axum::Json;
use serde::Serialize;
use tokenfuse_core::timefmt::ts_millis_to_rfc3339;
use tokenfuse_core::{
    AfterRetirement, Day, Lifecycle, LongContext, ModelPrice, PriceBook, PriceStep, Retirement,
    Schedule, MAX_SERVED_BY_DEPTH,
};

/// How many fallback-priced model ids the report lists. They are caller
/// chosen, so the list is bounded in count here and in length below; the
/// total beside it says how many there were.
pub const MAX_FALLBACK_MODELS_SHOWN: usize = 100;

/// The longest model id the report prints in full. A caller can send any
/// string as a model id; a longer one is cut at a character boundary and
/// marked.
pub const MAX_MODEL_ID_SHOWN: usize = 256;

/// What `TOKENFUSE_PRICE_BOOK` did to the built-in book, kept from startup.
/// Sorted model ids, so the report reads the same on every call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OperatorRows {
    pub overridden: Vec<String>,
    pub added: Vec<String>,
    /// Overridden ids whose built-in long-prompt tier the operator's row
    /// dropped (invariant 99).
    pub long_context_dropped: Vec<String>,
    /// Overridden ids whose built-in dated schedule the operator's row
    /// dropped (invariant 157).
    pub schedule_dropped: Vec<String>,
}

/// Where the book this process prices with came from, fixed at startup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PriceBookSource {
    /// Rows in the built-in book before any operator file.
    pub built_in_rows: usize,
    /// `None` when `TOKENFUSE_PRICE_BOOK` was unset or blank.
    pub operator: Option<OperatorRows>,
}

/// One rate row in the published book's own column names.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Rates {
    pub input_per_mtok_microusd: i64,
    pub output_per_mtok_microusd: i64,
    pub cache_read_per_mtok_microusd: i64,
    pub cache_write_per_mtok_microusd: i64,
    pub cache_write_1h_per_mtok_microusd: i64,
}

impl From<ModelPrice> for Rates {
    fn from(p: ModelPrice) -> Self {
        Rates {
            input_per_mtok_microusd: p.input_per_mtok.0,
            output_per_mtok_microusd: p.output_per_mtok.0,
            cache_read_per_mtok_microusd: p.cache_read_per_mtok.0,
            cache_write_per_mtok_microusd: p.cache_write_per_mtok.0,
            cache_write_1h_per_mtok_microusd: p.cache_write_1h_per_mtok.0,
        }
    }
}

/// One dated step of a row's price (invariant 157).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StepRow {
    /// The first day of this price, as the vendor writes it.
    pub from: String,
    /// The time zone the vendor's page gives for `from`; `None` where it
    /// gives none, which is every step in the shipped book as read on
    /// 2026-12-10 (the Gemini API's pricing, billing and deprecations pages
    /// write "through December 31, 2026" and "starting January 1, 2027" with
    /// no zone). A date with no zone has begun somewhere at
    /// `window_starts_utc` (midnight at UTC+14) and everywhere at
    /// `window_ends_utc` (midnight at UTC-12), and a call between the two is
    /// charged the dearer of the two prices (invariant 156): the conservative
    /// side, kept because no vendor names the instant.
    pub vendor_time_zone: Option<String>,
    /// The first instant at which `from` has begun somewhere on Earth.
    pub window_starts_utc: String,
    /// The instant by which `from` has begun everywhere on Earth.
    pub window_ends_utc: String,
    pub rates: Rates,
    /// The step's long-prompt tier, if it has one.
    pub long_context: Option<LongContextStep>,
}

/// A step's tier: the threshold and the long rate.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LongContextStep {
    pub above_prompt_tokens: u64,
    pub rates: Rates,
}

/// One row's schedule (invariant 157): when its price ends and what follows.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ScheduleRow {
    pub model: String,
    /// `not_announced`, `steps`, or `follows`: an id the vendor reroutes is
    /// priced as the model that serves it, so its price moves on that model's
    /// steps (those from the reroute's date on), which this row then carries.
    pub status: &'static str,
    /// For `follows`, the model whose dated price the id is charged at.
    pub via: Option<String>,
    /// The last day of the row's current price, `None` when no change is
    /// announced (the day before the first step).
    pub price_ends: Option<String>,
    pub steps: Vec<StepRow>,
}

/// Every schedule in the book, sorted by model. An id with no steps of its
/// own that the book prices as the model serving it after a reroute follows
/// that model's steps from the reroute's date on (`gemini-3.7-flash` is
/// charged 3.8 Flash's 1.50 from 2027-01-01, and says so here), and when the
/// model serving it is priced apart from the id's own row on the reroute's
/// date, the reroute is itself a step: the id's price ends the day before it.
pub fn schedule_rows(book: &PriceBook) -> Vec<ScheduleRow> {
    let step_rows = |steps: &[&PriceStep]| -> Vec<StepRow> {
        steps
            .iter()
            .map(|s| StepRow {
                from: s.from.to_string(),
                vendor_time_zone: None,
                window_starts_utc: ts_millis_to_rfc3339(s.from.earliest_millis()),
                window_ends_utc: ts_millis_to_rfc3339(s.from.latest_millis()),
                rates: Rates::from(s.price),
                long_context: s.long.map(|t| LongContextStep {
                    above_prompt_tokens: t.above_prompt_tokens,
                    rates: Rates::from(t.price),
                }),
            })
            .collect()
    };
    book.schedule_entries()
        .into_iter()
        .map(|(model, sch)| match sch {
            Schedule::NotAnnounced => match followed(book, model) {
                Some((via, steps)) => ScheduleRow {
                    model: model.to_string(),
                    status: "follows",
                    price_ends: steps.first().map(|s| day_before(s.from).to_string()),
                    steps: step_rows(&steps.iter().collect::<Vec<_>>()),
                    via: Some(via),
                },
                None => ScheduleRow {
                    model: model.to_string(),
                    status: "not_announced",
                    via: None,
                    price_ends: None,
                    steps: Vec::new(),
                },
            },
            Schedule::Steps(steps) => ScheduleRow {
                model: model.to_string(),
                status: "steps",
                via: None,
                price_ends: steps.first().map(|s| day_before(s.from).to_string()),
                steps: step_rows(&steps.iter().collect::<Vec<_>>()),
            },
        })
        .collect()
}

/// The model a rerouted id is priced as once every reroute it is in has
/// taken effect, and the steps its price takes from the first reroute's date
/// on, link by link along the chain `served_by_at` walks: each reroute, when
/// the model serving the id from that date is priced apart from the one
/// before it (an id at 0.25 served by a model at 0.30 changes price on the
/// day of the reroute; no reroute in the shipped book does, as read on
/// 2026-12-10), and each serving model's own steps while it serves. `None`
/// for an id the book does not price by its replacement (none announced, a
/// refusal, or an operator's row).
fn followed(book: &PriceBook, model: &str) -> Option<(String, Vec<PriceStep>)> {
    if !matches!(
        book.lifecycle(model)?,
        Lifecycle::Retires(Retirement {
            then: AfterRetirement::ServedBy(_),
            ..
        })
    ) || !book.priced_by_replacement(model)
    {
        return None;
    }
    let via = book.served_by_at(model, i64::MAX)?;
    // The chain, each link with the day it starts serving (`None`: already).
    let mut chain: Vec<(String, Option<Day>)> = vec![(model.to_string(), None)];
    while chain.len() <= usize::from(MAX_SERVED_BY_DEPTH) {
        let current = &chain[chain.len() - 1].0;
        let Some(Lifecycle::Retires(Retirement {
            on,
            then: AfterRetirement::ServedBy(next),
            ..
        })) = book.lifecycle(current)
        else {
            break;
        };
        let seen = chain.iter().any(|(id, _)| id == next);
        if !book.priced_by_replacement(current) || !book.is_known(next) || seen {
            break;
        }
        chain.push((next.clone(), *on));
    }
    // The link serving the id on vendor day `d`: every reroute up to it has
    // a date on or before `d`.
    let serving = |d: Day| -> usize {
        let started = |(_, on): &&(String, Option<Day>)| on.is_none_or(|o| o <= d);
        chain.iter().skip(1).take_while(started).count()
    };
    // Every day the price can change: each reroute, and each link's own
    // steps on days it serves.
    let mut days: Vec<(Day, bool)> = Vec::new();
    for (i, (id, on)) in chain.iter().enumerate().skip(1) {
        days.extend(on.map(|d| (d, false)));
        if let Some(Schedule::Steps(steps)) = book.schedule(id) {
            let own = steps.iter().map(|s| s.from).filter(|d| serving(*d) == i);
            days.extend(own.map(|d| (d, true)));
        }
    }
    days.sort();
    let mut steps: Vec<PriceStep> = Vec::new();
    let mut before = price_on(book, model, Day::new(1970, 1, 1))?;
    for (d, own_step) in days {
        let now = price_on(book, &chain[serving(d)].0, d)?;
        let already = steps.last().is_some_and(|s| s.from == d);
        if !already && (own_step || now != before) {
            steps.push(PriceStep {
                from: d,
                price: now.0,
                long: now.1,
            });
        }
        before = now;
    }
    Some((via, steps))
}

/// A row's price and long-prompt tier as its schedule has them on day `d`
/// (the latest step from `d` or before, else the row), by the vendor's date.
fn price_on(book: &PriceBook, model: &str, d: Day) -> Option<(ModelPrice, Option<LongContext>)> {
    let mut current = (book.price(model)?, book.long_context(model));
    if let Some(Schedule::Steps(steps)) = book.schedule(model) {
        for s in steps.iter().take_while(|s| s.from <= d) {
            current = (s.price, s.long);
        }
    }
    Some(current)
}

/// The calendar day before `d`.
pub fn day_before(d: Day) -> Day {
    let days = d.days_since_epoch() - 1;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    Day::new((y + i64::from(month <= 2)) as i32, month, day)
}

/// One long-prompt tier in effect: the long rate a call to `model` pays when
/// its prompt is above `above_prompt_tokens` (invariant 99).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LongContextRow {
    pub model: String,
    pub above_prompt_tokens: u64,
    #[serde(flatten)]
    pub rates: Rates,
}

/// One id's cache floor (invariant 155): the shortest prompt its platform
/// caches, `None` where the vendor names none.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CacheFloorRow {
    pub model: String,
    pub min_prompt_tokens: Option<u32>,
}

/// The answer.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PriceBookReport {
    /// Rows in the book calls are priced with: built-in plus the operator's.
    pub rows: usize,
    /// Rows the binary ships with.
    pub built_in_rows: usize,
    /// Whether `TOKENFUSE_PRICE_BOOK` named a file this process applied.
    pub operator_file: bool,
    /// Built-in rows the operator's file replaced.
    pub overridden: usize,
    /// Rows the operator's file added for ids the built-in book lacks.
    pub added: usize,
    pub overridden_models: Vec<String>,
    pub added_models: Vec<String>,
    /// The rate an id with no row is charged at; `null` for a book with no
    /// fallback (a test book; the shipped one always has one).
    pub fallback: Option<Rates>,
    /// Every long-prompt tier in the book calls are priced with, sorted by
    /// model. An id the operator's file replaced has none (invariant 99).
    pub long_context: Vec<LongContextRow>,
    /// The ids whose built-in tier the operator's file dropped, sorted.
    pub long_context_dropped_models: Vec<String>,
    /// The ids whose built-in dated schedule the operator's file dropped,
    /// sorted (invariant 157): their announced price change no longer applies.
    pub schedule_dropped_models: Vec<String>,
    /// Every cache floor in the book, sorted by model (invariant 155). An
    /// operator's row keeps the built-in floor, because a floor is not a
    /// price; an id only the operator's file names has none.
    pub cache_floor: Vec<CacheFloorRow>,
    /// Every row's lifecycle, sorted by model (invariant 156).
    pub lifecycle: Vec<crate::modelwatch::LifecycleRow>,
    /// Every row's schedule, sorted by model (invariant 157): when its price
    /// ends and the dated prices that follow. An operator's row has none.
    pub schedule: Vec<ScheduleRow>,
    /// What this process has seen of retired ids and of the model a provider
    /// said answered (invariant 156), in the order first seen, at most
    /// [`crate::modelwatch::MAX_FINDINGS_SHOWN`].
    pub model_findings: Vec<crate::modelwatch::FindingRow>,
    pub model_findings_total: u64,
    /// Model ids a call has been charged at the fallback for since this
    /// process started, sorted, at most [`MAX_FALLBACK_MODELS_SHOWN`].
    pub fallback_models_seen: Vec<String>,
    /// How many there were in all. The set is the once-per-model warning's
    /// memory, which is emptied past 8,192 ids (`state::CLAMP_LOG_CAP`), so
    /// this counts since that last happened, never more than it can know.
    pub fallback_models_seen_total: usize,
    /// `price_fallback` events not written because the call named no agent
    /// (agent-passport SPEC 6.1): the bus skips such a call, and this is
    /// where the count is seen.
    pub fallback_events_unreported: u64,
    /// One sentence for an operator reading this by eye.
    pub detail: String,
}

/// Cut `id` to [`MAX_MODEL_ID_SHOWN`] bytes at a character boundary.
pub(crate) fn shown(id: &str) -> String {
    if id.len() <= MAX_MODEL_ID_SHOWN {
        return id.to_string();
    }
    let mut end = MAX_MODEL_ID_SHOWN;
    while !id.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... ({} bytes)", &id[..end], id.len())
}

/// Build the report. Pure, so a test can hand it any source and any set.
pub fn report(
    rows: usize,
    fallback: Option<ModelPrice>,
    long_context: Vec<(String, LongContext)>,
    source: &PriceBookSource,
    mut fallback_seen: Vec<String>,
) -> PriceBookReport {
    fallback_seen.sort();
    let total = fallback_seen.len();
    let seen: Vec<String> = fallback_seen
        .iter()
        .take(MAX_FALLBACK_MODELS_SHOWN)
        .map(|m| shown(m))
        .collect();
    let (overridden_models, added_models, long_context_dropped_models) = match &source.operator {
        Some(op) => (
            op.overridden.clone(),
            op.added.clone(),
            op.long_context_dropped.clone(),
        ),
        None => (Vec::new(), Vec::new(), Vec::new()),
    };
    let long_context = long_context
        .into_iter()
        .map(|(model, t)| LongContextRow {
            model,
            above_prompt_tokens: t.above_prompt_tokens,
            rates: Rates::from(t.price),
        })
        .collect();
    let detail = match &source.operator {
        None => format!(
            "the built-in book ({} rows) is the whole book; TOKENFUSE_PRICE_BOOK is not set",
            source.built_in_rows
        ),
        Some(op) => format!(
            "TOKENFUSE_PRICE_BOOK replaced {} built-in row(s) and added {}; {} rows in all",
            op.overridden.len(),
            op.added.len(),
            rows
        ),
    };
    let detail = if total == 0 {
        format!("{detail}. No call has been charged at the fallback since this process started.")
    } else {
        format!(
            "{detail}. {total} model id(s) with no row have been charged at the fallback; \
             add a row for each with TOKENFUSE_PRICE_BOOK."
        )
    };
    PriceBookReport {
        rows,
        built_in_rows: source.built_in_rows,
        operator_file: source.operator.is_some(),
        overridden: overridden_models.len(),
        added: added_models.len(),
        overridden_models,
        added_models,
        fallback: fallback.map(Rates::from),
        long_context,
        long_context_dropped_models,
        schedule_dropped_models: source
            .operator
            .as_ref()
            .map(|op| op.schedule_dropped.clone())
            .unwrap_or_default(),
        cache_floor: Vec::new(),
        lifecycle: Vec::new(),
        schedule: Vec::new(),
        model_findings: Vec::new(),
        model_findings_total: 0,
        fallback_models_seen: seen,
        fallback_models_seen_total: total,
        fallback_events_unreported: 0,
        detail,
    }
}

/// `GET /v1/price-book`.
pub async fn price_book(State(st): State<AppState>) -> Json<PriceBookReport> {
    let mut r = report(
        st.prices.entries().len(),
        st.prices.fallback(),
        st.prices
            .long_context_entries()
            .into_iter()
            .map(|(m, t)| (m.to_string(), t))
            .collect(),
        &st.price_book_source,
        st.fallback_models_seen(),
    );
    r.fallback_events_unreported = st.price_fallback_unreported();
    r.cache_floor = st
        .prices
        .cache_floor_entries()
        .into_iter()
        .map(|(model, f)| CacheFloorRow {
            model: model.to_string(),
            min_prompt_tokens: f.tokens(),
        })
        .collect();
    r.lifecycle = crate::modelwatch::lifecycle_rows(&st.prices);
    r.schedule = schedule_rows(&st.prices);
    (r.model_findings, r.model_findings_total) = crate::modelwatch::finding_rows();
    Json(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A caller-chosen model id is bounded in the report, in count and in
    /// length, whatever the caller sent, and a multi-byte character at the
    /// cut never panics.
    #[test]
    fn caller_chosen_ids_are_bounded_in_count_and_length() {
        let mut ids: Vec<String> = (0..500).map(|i| format!("m-{i:03}")).collect();
        ids.push(format!("a{}", "é".repeat(300)));
        ids.push("x".repeat(1_000_000));
        let r = report(1, None, Vec::new(), &PriceBookSource::default(), ids);
        assert_eq!(r.fallback_models_seen_total, 502);
        assert_eq!(r.fallback_models_seen.len(), MAX_FALLBACK_MODELS_SHOWN);
        for id in &r.fallback_models_seen {
            assert!(id.len() <= MAX_MODEL_ID_SHOWN + 32, "{} bytes", id.len());
        }
        let long = report(
            1,
            None,
            Vec::new(),
            &PriceBookSource::default(),
            vec![format!("a{}", "é".repeat(300)), "x".repeat(1_000_000)],
        );
        // 601 bytes, and byte 256 falls inside an "é": the cut steps back.
        assert!(long.fallback_models_seen[0].ends_with("(601 bytes)"));
        assert!(long.fallback_models_seen[0].starts_with(&format!("a{}", "é".repeat(127))));
        assert!(long.fallback_models_seen[1].ends_with("(1000000 bytes)"));
    }
}

#[cfg(test)]
mod schedule_tests {
    use super::{day_before, schedule_rows};
    use tokenfuse_core::Day;

    /// A rerouted id is charged at the model that serves it, so its published
    /// schedule is that model's: `gemini-3.7-flash` and `gemini-2.5-pro`
    /// follow 3.8 Flash to 1.50 on 2027-01-01, `gemini-3.5-flash` follows 3.6
    /// Flash, and a row with no reroute and no step still says none is
    /// announced.
    #[test]
    fn a_rerouted_id_publishes_the_schedule_it_is_charged_on() {
        let rows = schedule_rows(&crate::pricebook::default_price_book());
        let row = |id: &str| rows.iter().find(|r| r.model == id).cloned().unwrap();
        for (id, via) in [
            ("gemini-3.7-flash", "gemini-3.8-flash"),
            ("gemini-2.5-pro", "gemini-3.8-flash"),
            ("gemini-3.5-flash", "gemini-3.6-flash"),
        ] {
            let r = row(id);
            assert_eq!(r.status, "follows", "{id}");
            assert_eq!(r.via.as_deref(), Some(via), "{id}");
            assert_eq!(r.price_ends.as_deref(), Some("2026-12-31"), "{id}");
            assert_eq!(r.steps[0].from, "2027-01-01", "{id}");
            assert_eq!(r.steps[0].rates.input_per_mtok_microusd, 1_500_000, "{id}");
        }
        let luna = row("gpt-6-luna");
        assert_eq!(
            (luna.status, luna.via, luna.price_ends),
            ("not_announced", None, None)
        );
        // A refused id is not priced as its replacement, so it follows nothing.
        assert_eq!(row("gpt-4o").status, "not_announced");
    }

    /// A reroute to a model priced apart from the id's own row changes the
    /// id's price on the reroute's date: `old` at 0.25 is served by `new` at
    /// 0.30 from 2027-05-07, so its price ends on 2027-05-06 and the step
    /// carries `new`'s rate, then `new`'s own steps after it. A reroute to a
    /// model priced the same adds no step.
    #[test]
    fn a_reroute_to_a_model_priced_apart_ends_the_price_the_day_before() {
        use tokenfuse_core::{
            AfterRetirement, Lifecycle, ModelPrice, PriceBook, PriceStep, Retirement, Schedule,
        };
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd * 6.0, usd / 10.0, usd);
        let mut book = PriceBook::new()
            .with("old", p(0.25))
            .with("new", p(0.30))
            .with("same", p(0.30))
            .with("twin", p(0.30));
        for id in ["old", "new", "same", "twin"] {
            book.insert_schedule(id, Schedule::NotAnnounced);
        }
        assert!(book.insert_schedule(
            "new",
            Schedule::Steps(vec![PriceStep {
                from: Day::new(2027, 9, 1),
                price: p(0.60),
                long: None,
            }])
        ));
        let reroute = |to: &str| {
            Lifecycle::Retires(Retirement {
                on: Some(Day::new(2027, 5, 7)),
                then: AfterRetirement::ServedBy(to.to_string()),
                replacement: None,
            })
        };
        assert!(book.insert_lifecycle("old", reroute("new")));
        assert!(book.insert_lifecycle("twin", reroute("same")));
        let rows = schedule_rows(&book);
        let row = |id: &str| rows.iter().find(|r| r.model == id).cloned().unwrap();
        let old = row("old");
        assert_eq!(old.status, "follows");
        assert_eq!(old.via.as_deref(), Some("new"));
        assert_eq!(old.price_ends.as_deref(), Some("2027-05-06"));
        assert_eq!(
            old.steps
                .iter()
                .map(|s| (s.from.as_str(), s.rates.input_per_mtok_microusd))
                .collect::<Vec<_>>(),
            [("2027-05-07", 300_000), ("2027-09-01", 600_000)]
        );
        let twin = row("twin");
        assert_eq!((twin.status, twin.price_ends), ("follows", None));
        assert!(twin.steps.is_empty());
    }

    /// A chain of reroutes publishes the price each link charges: `old` is
    /// served by `mid` from 2027-01-15 and `mid` by `new` from 2027-06-01, so
    /// `old` pays `mid`'s 0.30 from 2027-01-15, `mid`'s own step to 0.35 on
    /// 2027-03-01, `new`'s 0.50 from 2027-06-01 and `new`'s step to 0.60 on
    /// 2027-09-01. Each published step is what `cost_at` charges once its
    /// date has begun everywhere, and the day before it the previous price.
    #[test]
    fn a_chain_of_reroutes_publishes_what_each_link_charges() {
        use tokenfuse_core::{
            AfterRetirement, Lifecycle, ModelPrice, PriceBook, PriceStep, Retirement, Schedule,
            Usage,
        };
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd * 6.0, usd / 10.0, usd);
        let mut book = PriceBook::new()
            .with("old", p(0.25))
            .with("mid", p(0.30))
            .with("new", p(0.50));
        for id in ["old", "mid", "new"] {
            book.insert_schedule(id, Schedule::NotAnnounced);
        }
        let step = |from: Day, usd: f64| {
            Schedule::Steps(vec![PriceStep {
                from,
                price: p(usd),
                long: None,
            }])
        };
        assert!(book.insert_schedule("mid", step(Day::new(2027, 3, 1), 0.35)));
        assert!(book.insert_schedule("new", step(Day::new(2027, 9, 1), 0.60)));
        let reroute = |on: Day, to: &str| {
            Lifecycle::Retires(Retirement {
                on: Some(on),
                then: AfterRetirement::ServedBy(to.to_string()),
                replacement: None,
            })
        };
        assert!(book.insert_lifecycle("old", reroute(Day::new(2027, 1, 15), "mid")));
        assert!(book.insert_lifecycle("mid", reroute(Day::new(2027, 6, 1), "new")));
        let rows = schedule_rows(&book);
        let old = rows.iter().find(|r| r.model == "old").cloned().unwrap();
        assert_eq!(old.status, "follows");
        assert_eq!(old.via.as_deref(), Some("new"));
        assert_eq!(old.price_ends.as_deref(), Some("2027-01-14"));
        let published: Vec<_> = old
            .steps
            .iter()
            .map(|s| (s.from.as_str(), s.rates.input_per_mtok_microusd))
            .collect();
        assert_eq!(
            published,
            [
                ("2027-01-15", 300_000),
                ("2027-03-01", 350_000),
                ("2027-06-01", 500_000),
                ("2027-09-01", 600_000),
            ]
        );
        let usage = Usage {
            input_tokens: 1_000_000,
            ..Usage::default()
        };
        let charged = |at: i64| book.cost_at("old", &usage, at).unwrap().0;
        let mut before = 250_000;
        for (s, (_, rate)) in old.steps.iter().zip(&published) {
            let day = |iso: &str| {
                let n = |r: std::ops::Range<usize>| iso[r].parse::<u8>().unwrap();
                Day::new(iso[0..4].parse().unwrap(), n(5..7), n(8..10))
            };
            let d = day(&s.from);
            assert_eq!(charged(d.latest_millis() + 1), *rate, "{}", s.from);
            assert_eq!(charged(d.earliest_millis() - 1), before, "{}", s.from);
            before = *rate;
        }
    }

    /// Every published step names the window its date takes effect across
    /// and says the vendor gave no time zone: 3.8 Flash's 1.50 from
    /// 2027-01-01 is charged as the dearer side from 10:00 UTC on 2026-12-31
    /// and is in effect everywhere from 12:00 UTC on 2027-01-01.
    #[test]
    fn each_step_publishes_its_window_and_says_the_vendor_named_no_zone() {
        let rows = schedule_rows(&crate::pricebook::default_price_book());
        let flash = rows.iter().find(|r| r.model == "gemini-3.8-flash").unwrap();
        let step = &flash.steps[0];
        assert_eq!(step.from, "2027-01-01");
        assert_eq!(step.vendor_time_zone, None);
        assert_eq!(step.window_starts_utc, "2026-12-31T10:00:00Z");
        assert_eq!(step.window_ends_utc, "2027-01-01T12:00:00Z");
        for r in &rows {
            for s in &r.steps {
                assert!(s.window_starts_utc < s.window_ends_utc, "{}", r.model);
                assert_eq!(s.vendor_time_zone, None, "{}", r.model);
            }
        }
    }

    /// The day before a date, across a month, a year and a leap day.
    #[test]
    fn the_day_before_crosses_months_years_and_leap_days() {
        assert_eq!(day_before(Day::new(2027, 1, 1)), Day::new(2026, 12, 31));
        assert_eq!(day_before(Day::new(2027, 1, 12)), Day::new(2027, 1, 11));
        assert_eq!(day_before(Day::new(2024, 3, 1)), Day::new(2024, 2, 29));
        assert_eq!(day_before(Day::new(2027, 3, 1)), Day::new(2027, 2, 28));
        assert_eq!(day_before(Day::new(1970, 1, 1)), Day::new(1969, 12, 31));
    }
}
