//! `tokenfuse cache-floor`: the workloads whose prompts are too short ever to
//! reach the cached rate, and what leaving them there costs a year
//! (invariant 155).
//!
//! WHY
//!
//! Every vendor caches a prompt's prefix only above a minimum length, and
//! below it says nothing: the request is served, the usage reports zero
//! cached tokens, and the full input rate is billed on every call however
//! often the same prefix is sent. The minimum moves with the model and the
//! platform (512 tokens on Claude Opus 5.5, 4,096 on Gemini 3.8 Flash through
//! the Gemini API, 6,144 for the same model on Vertex AI), and a model the
//! vendor reroutes can move it under a running workload: a 2,900-token prompt
//! to `gemini-2.5-pro` was cacheable until 2026-12-01, when the Gemini API
//! started serving that id with `gemini-3.8-flash`, whose floor is 4,096.
//! Anthropic and OpenAI both advise expanding a stable prefix that falls just
//! short of the minimum. This report finds the workloads where that advice
//! applies and prices it, from the counters the trace already keeps.
//!
//! WHAT IT READS
//!
//! Admitted calls (`decision = 'allow'`) in the Parquet trace, grouped by key,
//! agent and model. A call's prompt length is what a vendor's floor counts:
//! input, cache reads and cache writes (`Usage::prompt_tokens`). A row whose
//! three counters are all zero was settled without usage (an estimate, a cut
//! body, a closure) and its prompt is unknown: it is counted as unmeasured and
//! never judged. A trace that exists and cannot be read is an error, not an
//! empty report. The floor is
//! the price book's ([`tokenfuse_core::PriceBook::cache_floor`]), the same book
//! `serve` prices with, an operator's `TOKENFUSE_PRICE_BOOK` rows included.
//!
//! WHAT THE YEARLY FIGURE IS
//!
//! A padded prefix is cached only while the platform keeps it, and only once
//! an earlier call's answer has begun, so whether a call would read it or
//! write it depends on when the workload called before. The report reads that
//! from the trace: within a workload, sorted by `ts_millis`, a call READS the
//! padded prefix when the prefix is alive (the latest earlier call, which
//! wrote or read it, is less than the platform's cache lifetime
//! ([`cache_ttl`]) before it) and readable (the write that made it is at
//! least [`MIN_READ_DELAY_SECONDS`] before it). A read refreshes the
//! lifetime, as the vendors' pages say a cache hit does, so calls at 0, 299
//! and 302 seconds read twice. Every other call WRITES it: the first, every
//! call after a pause of a lifetime or more, and every call of a burst sent
//! together, since none of them can read what the others have not yet
//! written. The trace keeps no latency, so the delay is a fixed figure,
//! printed with the report.
//!
//! Every call is priced at the rates of its own instant
//! ([`tokenfuse_core::PriceBook::rate_at`], the rate `serve` charges): the
//! row's dated schedule (Gemini 3.8 Flash at 0.75 a Mtok through 2026-12-31
//! and 1.50 from 2027-01-01) and, for an id the vendor has rerouted, the
//! model that serves it that day (`gemini-2.5-pro`, served by 3.8 Flash
//! since 2026-12-01, at 3.8 Flash's 1.50 from 2027-01-01, though its own
//! row holds 0.75). Inside a step's window,
//! where a date with no time zone has begun somewhere and not everywhere
//! (invariant 156), the call takes the side `serve` charges, the dearer for
//! its own counters. For a call whose prompt `L` is below the floor `F`:
//!
//! - today it costs what its counters say: input at the input rate, cache
//!   reads at the cached rate, cache writes at the write rate (the 1-hour
//!   subset at the 1-hour rate, as `ModelPrice::cost` prices it), because a
//!   call below the book's floor may still have been cached by a platform
//!   whose floor was lower when it ran; on a platform that caches below the
//!   book's floor by itself ([`implicit_cache`]), a call that finds its
//!   prefix alive costs no more than that platform's own cache leaves it:
//!   all but the trailing `T` tokens (and at least `D`) at the cached rate,
//!   from the prompt length the platform starts caching at;
//! - padded, a read costs `F x cache_read + D x input` and a write costs
//!   `F x cache_write + D x input`, where `D` is the dynamic tail that stays
//!   uncached (`--dynamic-tokens`, default 0, capped at `L`); on a platform
//!   that leaves a trailing window `T` uncached, the padded prompt `F + D`
//!   keeps `max(T, D)` of its tokens at the input rate. The write is
//!   the default (5-minute) write: 1.25x input on Claude and GPT-5.6 and
//!   later, the input rate where the vendor charges no write fee (Gemini).
//!   A write rate below the input rate (an operator's row of zero, or a
//!   platform that lists none) is taken at the input rate, so a padded write
//!   is never priced cheaper than sending the same tokens uncached.
//!
//! The saving is today's cost less the padded cost, summed with its sign over
//! the workload's calls below the floor. A dense workload reads on nearly
//! every call and saves nearly `L x input - F x cache_read` a call; a sparse
//! one writes on every call and padding costs more than it saves, which the
//! report shows as a negative figure and "padding does not pay". The sum is
//! scaled to 365 days over the workload's own window: the span from its
//! first call to the trace's last call, rounded UP to whole days, at least
//! one, printed beside the workload. A workload that began on the last day of
//! a thirty-day trace is scaled from its one day, not spread over thirty it
//! did not exist for; one that went quiet keeps its silence in the window.
//! The report also prints the trace's own span. A periodic workload seen over
//! few periods is overstated by up to N/(N-1). A vendor's cache storage fee
//! is not counted.
//! Cost metering itself does not change: the provider bills what it bills,
//! and the gateway settles what the provider reports.
//!
//! WHICH FLOOR THE BOOK FOLLOWS
//!
//! The book's floor is the vendor's written one: 4,096 tokens for Gemini 3
//! and Gemini 4 on the Gemini API (<https://ai.google.dev/gemini-api/docs/caching>,
//! read 2026-12-10). The API does more than its page: on 2026-12-10, through
//! a new project, `gemini-3.8-flash` reported `cachedContentTokenCount` on
//! repeated prompts of every size from 2,540 tokens up and none at 2,069,
//! and the cached count was the prompt less 2,030 to 2,041 tokens at every
//! size (six sizes from 2,069 to 4,592, four calls each and one more after a
//! 370-second pause; `@measured Gemini API usageMetadata, 30 calls, 2026-12-10`).
//! That is the trailing window the same page states for Gemini 4 ("every
//! request recomputes at least a trailing 2,050-token window at standard
//! input rates"). This report prices both sides of a call by what the
//! platform does ([`implicit_cache`]): `gemini-3.8-flash` and every Gemini API
//! id it serves (`gemini-3.7-flash`, and `gemini-2.5-pro` from 2026-12-01)
//! from 2,540 tokens with a trailing 2,030 uncached, the smallest tail
//! measured, so today's call is priced at the most the platform was seen to
//! cache and the saving claimed is the smaller; Gemini 4 on the Gemini API
//! with the page's 2,050 from its 4,096. Every other Gemini 3 id on the
//! Gemini API, and every Vertex AI id, is priced by the page's floor alone
//! (`@claude 2026-12-10`). A workload between the measured start and the
//! written floor is still listed as short of the book's floor, and the
//! figure says whether padding pays: on Inbox Hero's shape it does not.
//! The price book publishes the same behaviour beside the written floor, in
//! each row's answers (`platform_caches`, with its source), so a reader sees
//! both figures and which one this report used.
//!
//! A RATE THAT CHANGES AFTER THE TRACE
//!
//! A trace is priced at the rates of its own dates and scaled to a year, so
//! a December trace would carry December's rate into a year the book knows
//! is dearer. Each workload names the first dated change after the trace
//! (`next_rates_on`: a step of its row, a reroute, or a step of the model
//! serving it) and the same year priced at the rates from that day
//! (`yearly_then`). Inside a step's 26-hour window a call is priced at the
//! dearer side, as `serve` charges it (invariant 157); for a saving that is
//! the larger figure, so a trace that falls in a window overstates the saving
//! for those hours.
//!
//! The lifetimes are assumptions, printed with every workload, as a review of
//! this report read the vendors' prompt-caching pages on 2026-12-09: Claude on
//! the Claude API and through OpenRouter 5 minutes, refreshed by each read
//! (docs.anthropic.com/en/docs/build-with-claude/prompt-caching); Bedrock 5
//! minutes (docs.aws.amazon.com/bedrock/latest/userguide/prompt-caching.html);
//! OpenAI 30 minutes, the minimum lifetime for GPT-5.6 and later, whose write
//! is 1.25x input (platform.openai.com/docs/guides/prompt-caching); Gemini's
//! implicit cache is best effort for up to 24 hours
//! (ai.google.dev/gemini-api/docs/caching), so it takes 5 minutes here, the
//! shortest lifetime of the four (on 2026-12-10, after a 370-second pause,
//! `gemini-3.8-flash` still read its cache at three sizes of six); every
//! other platform 5 minutes. A workload's
//! calls are judged against its own earlier calls only, though a platform's
//! cache is shared by every caller sending the same prefix.
//!
//! A row whose cached rate is zero (an operator's price row) cannot price a
//! read: its calls are counted as unpriced and add nothing to the figure.
//! A call is judged by the floor of the model that serves the id at its
//! instant ([`tokenfuse_core::PriceBook::served_by_at`]), else the row's own;
//! the finding prints the floor at the workload's latest call. A floor the
//! book holds is the one read on its date: calls made before a vendor moved
//! the floor of a model it still serves itself are judged by today's (the
//! book keeps one floor per row, not a dated history of floors).

use std::collections::BTreeMap;

use serde::Serialize;
use tokenfuse_core::{
    AfterRetirement, CacheFloor, Day, Lifecycle, Microusd, PriceBook, Retirement, Schedule, Usage,
    MAX_SERVED_BY_DEPTH,
};

use crate::sqlq::{query, str_at};

/// One day, in the trace's milliseconds.
pub const DAY_MILLIS: i64 = 86_400_000;

/// The days the window is scaled to.
pub const YEAR_DAYS: i64 = 365;

/// One admitted call, as the report reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub ts_millis: i64,
    pub key_id: String,
    pub agent_id: String,
    pub model: String,
    /// Uncached input tokens (the trace's `input_tokens`, net of the cached
    /// and written subsets).
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    /// The subset of `cache_write_tokens` written on the 1-hour lifetime.
    pub cache_write_1h_tokens: u64,
}

impl Call {
    /// Input, cache reads and cache writes: what a vendor's floor counts.
    pub fn prompt_tokens(&self) -> u64 {
        prompt_of(
            self.input_tokens,
            self.cache_read_tokens,
            self.cache_write_tokens,
        )
    }

    /// No usage was recorded for the call: its prompt is unknown.
    pub fn is_unmeasured(&self) -> bool {
        self.input_tokens == 0 && self.cache_read_tokens == 0 && self.cache_write_tokens == 0
    }

    /// The call's prompt counters as a usage, for the rate of its instant
    /// (the output is the same padded or not, so it is left out).
    pub fn usage(&self) -> Usage {
        Usage {
            input_tokens: self.input_tokens,
            cache_read_tokens: self.cache_read_tokens,
            cache_write_tokens: self.cache_write_tokens,
            cache_write_1h_tokens: self.cache_write_1h_tokens,
            ..Usage::default()
        }
    }
}

/// A call's prompt length from the trace's three counters, saturating. The
/// trace's input count is net of the cached and written subsets for every
/// wire (invariants 45 and 99), so the three add to the prompt the vendor saw.
/// The 1-hour write is a subset of the writes and is not added again.
pub fn prompt_of(input: u64, cache_read: u64, cache_write: u64) -> u64 {
    input.saturating_add(cache_read).saturating_add(cache_write)
}

/// How long a platform keeps a cached prefix, as this report assumes it.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct CacheTtl {
    /// The platform the lifetime is read from the model id for.
    pub platform: &'static str,
    pub seconds: u64,
}

/// How long after an earlier call a padded prefix it wrote can be read: a
/// cache entry exists once that call's answer has begun. The trace keeps no
/// latency, so this is a fixed figure, printed with the report.
pub const MIN_READ_DELAY_SECONDS: u64 = 5;

const FIVE_MINUTES: u64 = 300;
const THIRTY_MINUTES: u64 = 1_800;

/// The cache lifetime assumed for a model id's platform (see the module doc).
pub fn cache_ttl(model: &str) -> CacheTtl {
    let m = model.to_ascii_lowercase();
    let (platform, seconds) = if m.starts_with("openai/")
        || m.starts_with("gpt-")
        || m.starts_with("o1")
        || m.starts_with("o3")
        || m.starts_with("o4")
    {
        ("openai", THIRTY_MINUTES)
    } else if m.starts_with("anthropic/") || m.starts_with("claude-") {
        ("anthropic", FIVE_MINUTES)
    } else if m.contains("anthropic.") || m.contains("amazon.") {
        ("bedrock", FIVE_MINUTES)
    } else if m.starts_with("gemini-") || m.starts_with("google/") {
        ("gemini", FIVE_MINUTES)
    } else {
        ("other", FIVE_MINUTES)
    };
    CacheTtl { platform, seconds }
}

/// A platform that caches a prompt by itself, below the book's floor or
/// beside it, and leaves a trailing window at the input rate (see the module
/// doc, WHICH FLOOR THE BOOK FOLLOWS).
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ImplicitCache {
    /// The shortest prompt the platform caches part of.
    pub from_prompt_tokens: u64,
    /// The trailing tokens of every prompt it bills at the input rate.
    pub uncached_tail_tokens: u64,
    /// Where the two figures come from.
    pub source: &'static str,
}

const GEMINI_3_8_FLASH_MEASURED: ImplicitCache = ImplicitCache {
    from_prompt_tokens: 2_540,
    uncached_tail_tokens: 2_030,
    source: "measured on the Gemini API on 2026-12-10: usageMetadata.cachedContentTokenCount, 30 calls through one new project",
};

const GEMINI_4_STATED: ImplicitCache = ImplicitCache {
    from_prompt_tokens: 4_096,
    uncached_tail_tokens: 2_050,
    source: "https://ai.google.dev/gemini-api/docs/caching, read 2026-12-10",
};

/// How the platform of the model that serves a call caches by itself, `None`
/// where this report knows of nothing beyond the book's floor.
pub fn implicit_cache(served: &str) -> Option<ImplicitCache> {
    if served == "gemini-3.8-flash" {
        Some(GEMINI_3_8_FLASH_MEASURED)
    } else if served.starts_with("gemini-4-") {
        Some(GEMINI_4_STATED)
    } else {
        None
    }
}

/// The platform cache of the model serving `model` at `at_millis`.
fn implicit_at(book: &PriceBook, model: &str, at_millis: i64) -> Option<ImplicitCache> {
    let served = book.served_by_at(model, at_millis);
    implicit_cache(served.as_deref().unwrap_or(model))
}

/// One workload: a key, an agent and a model.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub key_id: String,
    pub agent_id: String,
    pub model: String,
    /// The floor in tokens at the workload's latest call, the floor of the
    /// model serving the id then; `None` when the vendor names none or the
    /// book has no row for the model, and then nothing is judged. Each call is
    /// judged by the floor at its own instant.
    pub floor_tokens: Option<u32>,
    /// The cache lifetime the reads and writes were judged by.
    pub cache_ttl: CacheTtl,
    /// How the platform serving the id at the workload's latest call caches
    /// by itself, when it does ([`implicit_cache`]).
    pub implicit_cache: Option<ImplicitCache>,
    pub calls: u64,
    /// Calls with no token counts (settled without usage): never judged.
    pub unmeasured_calls: u64,
    /// The mean prompt of the measured calls.
    pub mean_prompt_tokens: u64,
    /// Calls whose prompt is below the floor (a prompt of exactly the floor
    /// is cacheable: the vendors write "at least").
    pub below_floor_calls: u64,
    /// `below_floor_calls` per thousand measured calls, rounded down.
    pub below_floor_permille: u32,
    /// Of the calls below the floor, those that follow the workload's
    /// previous call within the cache lifetime: padded, they read the prefix.
    /// The rest would write it.
    pub would_read_calls: u64,
    /// Calls below the floor whose row has no cached rate, so a read cannot
    /// be priced: they add nothing to the figures.
    pub unpriced_calls: u64,
    /// The workload's own window, from its first call to the end of the
    /// trace, rounded up to whole days, at least one: the number its yearly
    /// figure is scaled by.
    pub window_days: i64,
    /// What padding to the floor would have saved over the workload's window,
    /// with its sign: negative when padding costs more than it saves.
    pub window_saving_microusd: i64,
    /// The same, scaled to a year.
    pub yearly_saving_microusd: i64,
    /// The first day after the trace on which a dated change the book holds
    /// moves the rates this workload is charged at (a step of its row, a
    /// reroute, or a step of the model serving it), `None` when none is
    /// announced.
    pub next_rates_on: Option<String>,
    /// `yearly_saving_microusd` with every call priced at the rates from
    /// `next_rates_on` on, `None` when it is `None`.
    pub yearly_saving_then_microusd: Option<i64>,
    /// The yearly figure is above zero.
    pub padding_pays: bool,
    /// Half or more of the workload's measured calls are below a stated floor.
    pub short_of_floor: bool,
}

/// The whole answer.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Report {
    /// The window the trace covers, rounded up to whole days, at least one.
    /// Each workload is scaled by its own window ([`Finding::window_days`]),
    /// from its first call to the end of the trace, which is this one for a
    /// workload present from the trace's first day.
    pub window_days: i64,
    /// The uncached tail assumed per call.
    pub dynamic_tokens: u64,
    /// How long after an earlier call a padded prefix can be read
    /// ([`MIN_READ_DELAY_SECONDS`]).
    pub min_read_delay_seconds: u64,
    /// Workloads: those short of their floor first, then the largest saving.
    pub findings: Vec<Finding>,
}

#[derive(Default)]
struct Acc<'a> {
    calls: Vec<&'a Call>,
}

/// What padding one below-floor call to `floor` saves, as a signed numerator
/// in micro-USD x 1,000,000; `None` when the row cannot price a read. Today's
/// cost is read from the call's own counters, so a call that was already
/// cached is not priced as if it were not. Both sides are priced at the
/// rates of the call's own instant ([`PriceBook::rate_at`]): the row's dated
/// schedule, and the model that serves the id that day when the vendor has
/// rerouted it, the same rates `serve` charged the call at. On a platform
/// that caches by itself (`implicit`), a call that finds its prefix alive
/// costs today no more than that cache leaves it, and the padded prompt
/// keeps the platform's trailing window at the input rate.
fn saving_numerator(
    book: &PriceBook,
    c: &Call,
    floor: u32,
    dynamic: u64,
    reads: bool,
    implicit: Option<ImplicitCache>,
) -> Option<i128> {
    let p = book.rate_at(&c.model, &c.usage(), c.ts_millis)?;
    if p.cache_read_per_mtok.0 <= 0 {
        return None;
    }
    let n = |tokens: u64, rate: Microusd| (tokens as i128).saturating_mul(rate.0 as i128);
    let five_minute = c.cache_write_tokens.saturating_sub(c.cache_write_1h_tokens);
    let counted = n(c.input_tokens, p.input_per_mtok)
        .saturating_add(n(c.cache_read_tokens, p.cache_read_per_mtok))
        .saturating_add(n(five_minute, p.cache_write_per_mtok))
        .saturating_add(n(c.cache_write_1h_tokens, p.cache_write_1h_per_mtok));
    let prompt = c.prompt_tokens();
    let dynamic = dynamic.min(prompt);
    // What a split of `tokens` costs with its last `uncached` at the input
    // rate and the rest at `rate`.
    let split = |tokens: u64, uncached: u64, rate: Microusd| {
        let uncached = uncached.min(tokens);
        n(tokens - uncached, rate).saturating_add(n(uncached, p.input_per_mtok))
    };
    let today = match implicit {
        Some(ic) if reads && prompt >= ic.from_prompt_tokens => {
            let own = split(
                prompt,
                ic.uncached_tail_tokens.max(dynamic),
                p.cache_read_per_mtok,
            );
            counted.min(own)
        }
        _ => counted,
    };
    let prefix_rate = if reads {
        p.cache_read_per_mtok
    } else {
        p.cache_write_per_mtok.max(p.input_per_mtok)
    };
    let window = implicit.map_or(0, |ic| ic.uncached_tail_tokens);
    let tail = window.max(dynamic);
    let padded = split((floor as u64).saturating_add(dynamic), tail, prefix_rate);
    Some(today.saturating_sub(padded))
}

/// A signed numerator to micro-USD, rounded down (toward the smaller saving).
fn to_microusd(n: i128) -> i64 {
    n.div_euclid(1_000_000)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Whole days in a span of milliseconds, rounded up, at least one: the
/// number a window is printed as and scaled by alike.
pub fn window_days(span: i64) -> i64 {
    let span = span.max(0);
    (span / DAY_MILLIS + i64::from(span % DAY_MILLIS != 0)).max(1)
}

/// The floor that judges a call: the one of the model that serves the id at
/// the call's instant ([`PriceBook::served_by_at`]), else the row's own.
fn floor_at(book: &PriceBook, model: &str, at_millis: i64) -> Option<u32> {
    book.served_by_at(model, at_millis)
        .and_then(|served| book.cache_floor(&served))
        .or_else(|| book.cache_floor(model))
        .and_then(CacheFloor::tokens)
}

/// The first day after `after_millis` on which a dated change the book holds
/// applies to what `model` is charged as: a step of its own schedule, the
/// date of a reroute, or a step of the model serving it after one, followed
/// as far as [`PriceBook::cost_at`] follows a chain. `None` when the book
/// holds none after it.
fn next_change(book: &PriceBook, model: &str, after_millis: i64) -> Option<Day> {
    let mut days = Vec::new();
    let mut seen = vec![model.to_string()];
    // The walk `served_by_at` takes: at most MAX_SERVED_BY_DEPTH moves, each
    // to a priced id not visited before, from a row priced by its
    // replacement.
    while let Some(id) = seen.last().cloned() {
        if let Some(Schedule::Steps(steps)) = book.schedule(&id) {
            days.extend(steps.iter().map(|s| s.from));
        }
        let Some(Lifecycle::Retires(Retirement {
            on,
            then: AfterRetirement::ServedBy(next),
            ..
        })) = book.lifecycle(&id)
        else {
            break;
        };
        let moves = seen.len() <= usize::from(MAX_SERVED_BY_DEPTH)
            && book.priced_by_replacement(&id)
            && book.is_known(next)
            && !seen.contains(next);
        if !moves {
            break;
        }
        days.extend(*on);
        seen.push(next.clone());
    }
    let later = |d: &Day| d.earliest_millis() > after_millis;
    days.into_iter().filter(later).min()
}

/// Group the calls, judge each workload against its floor, and price the
/// shortfall. Pure: the CLI loads the calls and the book, then calls this.
pub fn analyze(calls: &[Call], book: &PriceBook, dynamic_tokens: u64) -> Report {
    let (first, last) = calls.iter().fold((i64::MAX, i64::MIN), |(lo, hi), c| {
        (lo.min(c.ts_millis), hi.max(c.ts_millis))
    });
    let span = if calls.is_empty() {
        0
    } else {
        last.saturating_sub(first)
    };
    // Rounded up to whole days, at least one; printed and scaled by alike.
    let days = window_days(span);
    let mut groups: BTreeMap<(String, String, String), Acc> = BTreeMap::new();
    for c in calls {
        groups
            .entry((c.key_id.clone(), c.agent_id.clone(), c.model.clone()))
            .or_default()
            .calls
            .push(c);
    }
    let mut findings: Vec<Finding> = groups
        .into_iter()
        .map(|((key_id, agent_id, model), mut a)| {
            // Stable, so calls at one instant keep the trace's order.
            a.calls.sort_by_key(|c| c.ts_millis);
            let ttl = cache_ttl(&model);
            let ttl_millis = (ttl.seconds as i64).saturating_mul(1_000);
            let (mut unmeasured, mut prompt_sum, mut below) = (0u64, 0u128, 0u64);
            let (mut reads_n, mut unpriced, mut saving_num) = (0u64, 0u64, 0i128);
            let delay_millis = (MIN_READ_DELAY_SECONDS as i64).saturating_mul(1_000);
            // The padded prefix as the workload's calls leave it. A call
            // that finds it alive (the last call that wrote or read it less
            // than the lifetime ago) and readable (the write that made it at
            // least the read delay ago) reads it, and a read refreshes it,
            // as the vendors' pages say a hit does; every other call writes
            // it: the first, every call after a pause of a lifetime or more,
            // and every call of a burst sent together. Any call of the
            // workload, measured or not, writes or refreshes the prefix.
            let mut readable_from: Option<i64> = None;
            let mut touched: Option<i64> = None;
            let mut floor_tokens = None;
            let mut implicit = None;
            // The same calls at the rates from the next dated change on.
            let next = next_change(book, &model, last);
            let then_at = next.map(Day::latest_millis);
            let floor_then = then_at.and_then(|t| floor_at(book, &model, t));
            let implicit_then = then_at.and_then(|t| implicit_at(book, &model, t));
            let mut then_num = 0i128;
            let price_then = |c: &Call, t: i64, floor: u32, reads: bool| {
                let mut moved = c.clone();
                moved.ts_millis = t;
                saving_numerator(book, &moved, floor, dynamic_tokens, reads, implicit_then)
            };
            for c in a.calls.iter() {
                let alive = touched.is_some_and(|p| c.ts_millis.saturating_sub(p) < ttl_millis);
                let reads = alive && readable_from.is_some_and(|r| r <= c.ts_millis);
                if !alive {
                    readable_from = Some(c.ts_millis.saturating_add(delay_millis));
                }
                touched = Some(c.ts_millis);
                // The floor of the model serving the id at this call; the
                // finding carries the floor at the workload's latest call.
                floor_tokens = floor_at(book, &model, c.ts_millis);
                implicit = implicit_at(book, &model, c.ts_millis);
                if c.is_unmeasured() {
                    unmeasured += 1;
                    continue;
                }
                let prompt = c.prompt_tokens();
                prompt_sum += prompt as u128;
                if let (Some(t), Some(f)) = (then_at, floor_then) {
                    if prompt < f as u64 {
                        let s = price_then(c, t, f, reads);
                        then_num = then_num.saturating_add(s.unwrap_or(0));
                    }
                }
                if let Some(floor) = floor_tokens {
                    if prompt < floor as u64 {
                        below += 1;
                        match saving_numerator(book, c, floor, dynamic_tokens, reads, implicit) {
                            Some(s) => {
                                reads_n += u64::from(reads);
                                saving_num = saving_num.saturating_add(s);
                            }
                            None => unpriced += 1,
                        }
                    }
                }
            }
            let calls_n = a.calls.len() as u64;
            // The workload's own window: from its first call to the end of
            // the trace, so a workload that began late is not spread over
            // days it did not exist, and one that went quiet keeps its
            // silence in the figure.
            let own_first = a.calls.first().map_or(first, |c| c.ts_millis);
            let own_days = window_days(last.saturating_sub(own_first));
            let yearly_num = saving_num.saturating_mul(YEAR_DAYS as i128) / own_days as i128;
            let measured = calls_n - unmeasured;
            let per = |n: u128| {
                if measured == 0 {
                    0
                } else {
                    n / measured as u128
                }
            };
            let yearly = to_microusd(yearly_num);
            let then_yearly_num = then_num.saturating_mul(YEAR_DAYS as i128) / own_days as i128;
            let yearly_then = then_at.map(|_| to_microusd(then_yearly_num));
            Finding {
                floor_tokens,
                cache_ttl: ttl,
                implicit_cache: implicit,
                calls: calls_n,
                unmeasured_calls: unmeasured,
                mean_prompt_tokens: per(prompt_sum).min(u64::MAX as u128) as u64,
                below_floor_calls: below,
                below_floor_permille: per(below as u128 * 1000) as u32,
                would_read_calls: reads_n,
                unpriced_calls: unpriced,
                window_days: own_days,
                window_saving_microusd: to_microusd(saving_num),
                yearly_saving_microusd: yearly,
                next_rates_on: next.map(|d| d.to_string()),
                yearly_saving_then_microusd: yearly_then,
                padding_pays: yearly > 0,
                short_of_floor: floor_tokens.is_some() && below > 0 && below * 2 >= measured,
                key_id,
                agent_id,
                model,
            }
        })
        .collect();
    // Short workloads first, a negative figure included (padding not paying
    // is the answer for that workload), then the largest saving.
    findings.sort_by(|a, b| {
        b.short_of_floor
            .cmp(&a.short_of_floor)
            .then_with(|| b.yearly_saving_microusd.cmp(&a.yearly_saving_microusd))
            .then_with(|| {
                (&a.key_id, &a.agent_id, &a.model).cmp(&(&b.key_id, &b.agent_id, &b.model))
            })
    });
    Report {
        window_days: days,
        dynamic_tokens,
        min_read_delay_seconds: MIN_READ_DELAY_SECONDS,
        findings,
    }
}

/// A token counter read from the trace: `UInt64` as the sink writes it, or
/// `Int64`, negative read as zero; null is zero.
fn counter(col: &dyn datafusion::arrow::array::Array, i: usize) -> Result<u64, String> {
    use datafusion::arrow::array::{Int64Array, UInt64Array};
    if col.is_null(i) {
        return Ok(0);
    }
    if let Some(a) = col.as_any().downcast_ref::<UInt64Array>() {
        return Ok(a.value(i));
    }
    if let Some(a) = col.as_any().downcast_ref::<Int64Array>() {
        return Ok(a.value(i).max(0) as u64);
    }
    Err(format!(
        "cache-floor: a token column has type {}",
        col.data_type()
    ))
}

/// Load the admitted calls from the trace in `dir`. The counters are read as
/// the sink wrote them (`UInt64`), never cast, so a hostile count above
/// `i64::MAX` saturates instead of failing the query.
pub async fn load_calls(dir: &str) -> Result<Vec<Call>, Box<dyn std::error::Error>> {
    use datafusion::arrow::array::{Array, Int64Array};
    let sql = "select ts_millis, coalesce(key_id, '') as key_id, \
               coalesce(agent_id, '') as agent_id, model, \
               input_tokens, cache_read_tokens, cache_write_tokens, \
               cache_write_1h_tokens \
               from calls where decision = 'allow'";
    let batches = query(sql, dir).await?;
    let mut out = Vec::new();
    for b in &batches {
        let ts = b
            .column(0)
            .as_any()
            .downcast_ref::<Int64Array>()
            .ok_or("cache-floor: ts_millis is not Int64")?;
        for i in 0..b.num_rows() {
            out.push(Call {
                ts_millis: ts.value(i),
                key_id: str_at(b.column(1).as_ref(), i),
                agent_id: str_at(b.column(2).as_ref(), i),
                model: str_at(b.column(3).as_ref(), i),
                input_tokens: counter(b.column(4).as_ref(), i)?,
                cache_read_tokens: counter(b.column(5).as_ref(), i)?,
                cache_write_tokens: counter(b.column(6).as_ref(), i)?,
                cache_write_1h_tokens: counter(b.column(7).as_ref(), i)?,
            });
        }
    }
    Ok(out)
}

/// The CLI's arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Args {
    pub json: bool,
    pub dynamic_tokens: u64,
}

/// `--json` and `--dynamic-tokens <n>`; anything else is refused by name.
pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => out.json = true,
            "--dynamic-tokens" => {
                let v = it.next().ok_or("--dynamic-tokens needs a number")?;
                out.dynamic_tokens = v.parse().map_err(|_| {
                    format!("--dynamic-tokens {v:?} is not a whole number of tokens")
                })?;
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(out)
}

/// The book `serve` prices with: the built-in one and the operator's file.
fn book() -> Result<PriceBook, Box<dyn std::error::Error>> {
    let mut book = crate::pricebook::default_price_book();
    if let Some(file) = crate::pricefile::from_env()? {
        file.apply(&mut book);
    }
    Ok(book)
}

/// Load, judge and print. A trace directory that does not exist yet reads as
/// no calls; one that exists and cannot be read is an error.
pub async fn run(dir: &str, args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args(args)?;
    let calls = if std::path::Path::new(dir).exists() {
        load_calls(dir).await?
    } else {
        Vec::new()
    };
    let report = analyze(&calls, &book()?, args.dynamic_tokens);
    if args.json {
        println!("{}", to_json(&report)?);
        return Ok(());
    }
    print!("{}", render(dir, &report));
    Ok(())
}

/// The report as JSON, safe on a terminal ([`escaped_json`]).
pub fn to_json(report: &Report) -> Result<String, serde_json::Error> {
    Ok(escaped_json(&serde_json::to_string_pretty(report)?))
}

/// A JSON document with every character that can hide or reorder text
/// on a terminal escaped as `\uXXXX`: serde escapes only U+0000..U+001F, so
/// a C1 control (U+009B opens an escape sequence on many terminals) or a
/// bidirectional override in an agent id or a model name would otherwise
/// reach the operator's terminal raw. Such characters occur only inside JSON
/// strings (the structure is ASCII), so escaping them keeps the document
/// valid and the ids it carries unchanged.
pub(crate) fn escaped_json(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if is_hiding(c) && !c.is_ascii() {
            // A character above U+FFFF is two UTF-16 units in JSON.
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A control character, a line separator, or one a reader cannot see or that
/// reorders the text around it (the one list, `injection::is_invisible`).
fn is_hiding(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{2028}' | '\u{2029}')
        || tokenfuse_core::injection::is_invisible(c)
}

/// The longest key, agent or model id the table prints in full.
const MAX_SHOWN: usize = 128;

/// A caller-chosen id as the table prints it: a control, bidirectional or
/// zero-width character becomes `?`, so an agent id or model name cannot
/// write escape sequences to the operator's terminal, and a long one is cut
/// at [`MAX_SHOWN`] characters and marked. The JSON form carries the id as
/// sent, escaped by the encoder.
pub(crate) fn shown(id: &str) -> String {
    let hidden = |c: char| is_hiding(c) || c.is_whitespace();
    let mut out: String = id
        .chars()
        .take(MAX_SHOWN)
        .map(|c| if hidden(c) { '?' } else { c })
        .collect();
    if id.chars().nth(MAX_SHOWN).is_some() {
        out.push_str("...");
    }
    out
}

/// A signed micro-USD figure as dollars: `$1.500000` or `-$1.500000`.
fn dollars(m: i64) -> String {
    if m < 0 {
        format!("-{}", Microusd(m.saturating_neg()))
    } else {
        Microusd(m).to_string()
    }
}

/// The human table.
pub fn render(dir: &str, r: &Report) -> String {
    let mut s = format!(
        "TokenFuse cache floor, from {dir}: {} day window, {} uncached tokens per call assumed, a padded prefix readable {}s after the call that wrote it, each call priced at its own date\n",
        r.window_days, r.dynamic_tokens, r.min_read_delay_seconds
    );
    if r.findings.is_empty() {
        s.push_str("  no admitted calls in the trace yet.\n");
        return s;
    }
    for f in &r.findings {
        let floor = f
            .floor_tokens
            .map_or_else(|| "none named".to_string(), |n| n.to_string());
        let verdict = if f.below_floor_calls == 0 {
            String::new()
        } else if f.unpriced_calls == f.below_floor_calls {
            " (unpriced: no cached rate)".to_string()
        } else if f.padding_pays {
            String::new()
        } else {
            " (padding does not pay)".to_string()
        };
        let platform = f.implicit_cache.map_or_else(String::new, |ic| {
            format!(
                " platform_caches_from={} uncached_tail={}",
                ic.from_prompt_tokens, ic.uncached_tail_tokens
            )
        });
        let then = match (&f.next_rates_on, f.yearly_saving_then_microusd) {
            (Some(day), Some(y)) => format!(" next_rates_on={day} yearly_then={}", dollars(y)),
            _ => String::new(),
        };
        s.push_str(&format!(
            "  {} key={} agent={} model={} floor={} ttl={}s{} calls={} unmeasured={} mean_prompt={} below={}.{}% would_read={}/{} days={}{} yearly={}{}\n",
            if f.short_of_floor { "SHORT" } else { "ok   " },
            shown(&f.key_id),
            shown(&f.agent_id),
            shown(&f.model),
            floor,
            f.cache_ttl.seconds,
            platform,
            f.calls,
            f.unmeasured_calls,
            f.mean_prompt_tokens,
            f.below_floor_permille / 10,
            f.below_floor_permille % 10,
            f.would_read_calls,
            f.below_floor_calls,
            f.window_days,
            then,
            dollars(f.yearly_saving_microusd),
            verdict,
        ));
    }
    s.push_str(
        "  SHORT: half or more of the calls are below the floor the vendor writes.\n  \
         platform_caches_from, uncached_tail: a platform that caches by itself from that prompt length,\n  \
         all but its last uncached_tail tokens; today's and the padded calls are priced as it caches.\n  \
         would_read: calls below the floor that find the padded prefix written at least the read delay\n  \
         before them and used less than the platform's cache lifetime (ttl) before them; the rest write it.\n  \
         days: the workload's window, from its first call to the end of the trace.\n  \
         yearly: what padding the stable prefix to the floor saves a year, reads at the cached rate,\n  \
         writes at the write rate, the uncached tail at the input rate, each at the rates of the call's\n  \
         date and of the model serving the id that day; negative when it costs more.\n  \
         next_rates_on, yearly_then: the first day after the trace that a dated change the book holds\n  \
         applies to the workload, and the same year priced at the rates from that day on.\n",
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pricebook::default_price_book;
    use tokenfuse_core::{Day, ModelPrice};

    fn call(ts: i64, model: &str, prompt: u64) -> Call {
        Call {
            ts_millis: ts,
            key_id: "k".into(),
            agent_id: "agent://acme/inbox".into(),
            model: model.into(),
            input_tokens: prompt,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            cache_write_1h_tokens: 0,
        }
    }

    /// `n` calls of `prompt` tokens, `gap` milliseconds apart.
    fn stream(n: i64, gap: i64, model: &str, prompt: u64) -> Vec<Call> {
        (0..n).map(|i| call(i * gap, model, prompt)).collect()
    }

    /// Inbox Hero's rate: 300 million emails a year is about 9.5 calls a
    /// second, one every 105 ms, far inside any cache lifetime. 2,900-token
    /// prompts to `gemini-2.5-pro` on the Gemini API, served by 3.8 Flash
    /// since 2026-12-01 (floor 4,096; input 0.75, cached 0.075, write 0.75
    /// per Mtok). Each of 1,000 calls costs 2,900 x 0.75 = 2,175 micro-USD.
    /// Padded, the 48 calls of the first five seconds write the prefix (no
    /// earlier answer has begun yet), 4,096 x 0.75 = 3,072 (saving -897), and
    /// the other 952 read it, 4,096 x 0.075 = 307.2 (saving 1,867.8 each):
    /// 952 x 1,867.8 - 48 x 897 = 1,735,089.6 micro-USD for the window, and
    /// x 365 = 633,307,704 a year.
    #[test]
    fn a_dense_stream_reads_the_padded_prefix_on_every_call_but_the_first() {
        let calls = stream(1_000, 105, "gemini-2.5-pro", 2_900);
        let r = analyze(&calls, &default_price_book(), 0);
        assert_eq!(r.window_days, 1);
        let f = &r.findings[0];
        assert_eq!(f.floor_tokens, Some(4_096));
        assert_eq!(f.cache_ttl.seconds, 300);
        assert_eq!(
            (f.calls, f.mean_prompt_tokens, f.below_floor_calls),
            (1_000, 2_900, 1_000)
        );
        assert_eq!(f.would_read_calls, 952);
        assert!(f.short_of_floor && f.padding_pays);
        assert_eq!(f.window_saving_microusd, 1_735_089);
        assert_eq!(f.yearly_saving_microusd, 633_307_704);
    }

    /// Ten of the same calls a day, one every 2.4 hours: the prefix is gone
    /// before the next call, so every padded call writes it, 3,072 against
    /// 2,175 today: -897 a call, -8,970 for the day and -3,274,050 a year.
    /// Lengthening the prompt does not pay.
    #[test]
    fn a_sparse_workload_writes_on_every_call_and_padding_does_not_pay() {
        let calls = stream(10, DAY_MILLIS / 10, "gemini-2.5-pro", 2_900);
        let r = analyze(&calls, &default_price_book(), 0);
        assert_eq!(r.window_days, 1);
        let f = &r.findings[0];
        assert!(f.short_of_floor);
        assert_eq!(f.would_read_calls, 0);
        assert_eq!(f.window_saving_microusd, -8_970);
        assert_eq!(f.yearly_saving_microusd, -3_274_050);
        assert!(!f.padding_pays);
        let text = render("/t", &r);
        assert!(
            text.contains("yearly=-$3.274050 (padding does not pay)"),
            "{text}"
        );
    }

    /// A call reads only if the previous one is less than the lifetime ago:
    /// 299.999 s reads, 300 s writes (Gemini's assumed 5 minutes). And only
    /// if it is at least the read delay ago: 5 s reads, 4.999 s writes.
    #[test]
    fn a_call_one_lifetime_after_the_last_writes_and_one_millisecond_sooner_reads() {
        let book = default_price_book();
        let reads = analyze(&stream(2, 299_999, "gemini-2.5-pro", 2_900), &book, 0);
        assert_eq!(reads.findings[0].would_read_calls, 1);
        let writes = analyze(&stream(2, 300_000, "gemini-2.5-pro", 2_900), &book, 0);
        assert_eq!(writes.findings[0].would_read_calls, 0);
        let ready = analyze(&stream(2, 5_000, "gemini-2.5-pro", 2_900), &book, 0);
        assert_eq!(ready.findings[0].would_read_calls, 1);
        let early = analyze(&stream(2, 4_999, "gemini-2.5-pro", 2_900), &book, 0);
        assert_eq!(early.findings[0].would_read_calls, 0);
    }

    /// The Inbox Hero trace of 2027-01-12, as `tokenfuse sql` writes it:
    /// 820,800 calls in a day to each of `gemini-3.8-flash` and
    /// `gemini-2.5-pro` (which the Gemini API serves with 3.8 Flash), one
    /// every 2/19 of a second (9.5 a second), 2,900-token prompts, 1,400 of
    /// them assumed uncached. On that date 3.8 Flash costs 1.50 a Mtok in,
    /// 0.15 cached (the step of 2027-01-01). The Gemini API caches these
    /// prompts though they are below the 4,096 Google writes: all but the
    /// last 2,030 tokens of a prompt from 2,540 up, as measured on 2026-12-10
    /// ([`implicit_cache`]). So a call that follows the last within the
    /// lifetime costs 870 x 0.15 + 2,030 x 1.50 = 3,175.5 micro-USD today,
    /// not 4,350; padded to 4,096 + 1,400 it still leaves 2,030 uncached,
    /// 3,466 x 0.15 + 2,030 x 1.50 = 3,564.9 (saving -389.4). The 48 calls of
    /// the first five seconds write, 4,350 against 5,496 x 1.50 = 8,244
    /// (saving -3,894): 820,752 x -389.4 - 48 x 3,894 = -319,787,740.8 for
    /// the day, -$116,722.525392 a year. Padding does not pay. Priced as if
    /// nothing below 4,096 were cached, the report gave +$489,915.796608.
    #[test]
    fn the_inbox_hero_january_trace_is_priced_at_the_january_rate() {
        let base: i64 = 1_799_712_000_000;
        let mut calls = Vec::with_capacity(2 * 820_800);
        for i in 0..820_800i64 {
            for (model, key) in [
                ("gemini-3.8-flash", "inbox-key-flash"),
                ("gemini-2.5-pro", "inbox-key-pro"),
            ] {
                let mut c = call(base + (i * 1_000 * 2) / 19, model, 2_900);
                c.key_id = key.into();
                c.agent_id = "agent://synthetic/inbox-hero".into();
                calls.push(c);
            }
        }
        let r = analyze(&calls, &default_price_book(), 1_400);
        assert_eq!(r.window_days, 1);
        assert_eq!(r.findings.len(), 2);
        for f in &r.findings {
            println!(
                "Inbox Hero 2027-01-12 {}: yearly {} over {} day(s), {}/{} reads",
                f.model,
                dollars(f.yearly_saving_microusd),
                f.window_days,
                f.would_read_calls,
                f.below_floor_calls
            );
            assert_eq!(f.floor_tokens, Some(4_096), "{}", f.model);
            assert_eq!(f.window_days, 1, "{}", f.model);
            assert_eq!(
                (f.below_floor_calls, f.would_read_calls),
                (820_800, 820_752),
                "{}",
                f.model
            );
            assert_eq!(f.window_saving_microusd, -319_787_741, "{}", f.model);
            assert_eq!(f.yearly_saving_microusd, -116_722_525_392, "{}", f.model);
            assert!(f.short_of_floor && !f.padding_pays, "{}", f.model);
        }
        let text = render("/t", &r);
        let verdict = "yearly=-$116722.525392 (padding does not pay)";
        assert_eq!(text.matches(verdict).count(), 2, "{text}");
    }

    /// The Gemini API's own cache on 3.8 Flash in December (0.75 in, 0.075
    /// cached): two 2,900-token calls ten seconds apart. The first writes:
    /// 2,175 today, 4,096 x 0.75 = 3,072 padded (-897). The second finds the
    /// prompt cached but for its last 2,030 tokens, 870 x 0.075 + 2,030 x
    /// 0.75 = 1,587.75 today; padded it keeps the same 2,030 uncached,
    /// 2,066 x 0.075 + 2,030 x 0.75 = 1,677.45 (-89.7): -986.7, so -987 for
    /// the window. At 2,500 tokens, below the 2,540 the API was measured
    /// caching from, the second call pays 1,875 today and padding saves
    /// 197.55 on it: -1,197 + 197.55 = -999.45, so -1,000. A call whose
    /// counters show more cached than the platform's model (2,000 of 2,900
    /// read, 825 today) is priced by its counters: 825 - 1,677.45 = -852.45.
    #[test]
    fn a_platform_that_caches_below_the_floor_is_priced_as_it_caches() {
        let book = default_price_book();
        let dec = 1_798_632_000_000;
        let pair = |prompt: u64| {
            let calls = [
                call(dec, "gemini-3.8-flash", prompt),
                call(dec + 10_000, "gemini-3.8-flash", prompt),
            ];
            let f = analyze(&calls, &book, 0).findings[0].clone();
            assert_eq!(f.would_read_calls, 1, "{prompt}");
            f.window_saving_microusd
        };
        assert_eq!(pair(2_900), -987);
        assert_eq!(pair(2_500), -1_000);
        let mut cached = call(dec + 10_000, "gemini-3.8-flash", 900);
        cached.cache_read_tokens = 2_000;
        let alone = analyze(&[call(dec, "gemini-3.8-flash", 2_900), cached], &book, 0);
        assert_eq!(alone.findings[0].window_saving_microusd, -897 - 853);
    }

    /// A trace is priced at the rates of its own dates, and a December trace
    /// scaled to a year would carry December's rate past the day the book
    /// knows it doubles. Ten calls ten seconds apart to `gemini-3.6-flash`
    /// (no platform cache named; floor 4,096) on 2026-12-30 save 15,913.2 a
    /// day at 0.75 / 0.075 (one write, nine reads), 5,808,318 a year; the
    /// finding names 2027-01-01, when 3.6 Flash goes to 1.50 / 0.15, and the
    /// year at those rates, exactly twice: 11,616,636. A trace after the step
    /// names none.
    #[test]
    fn a_trace_before_a_known_rate_change_names_it_and_prices_the_year_after() {
        let book = default_price_book();
        let at = |day: Day| -> Vec<Call> {
            let start = day.latest_millis();
            stream(10, 10_000, "gemini-3.6-flash", 2_900)
                .into_iter()
                .map(|c| Call {
                    ts_millis: start + c.ts_millis,
                    ..c
                })
                .collect()
        };
        let dec = analyze(&at(Day::new(2026, 12, 30)), &book, 0);
        let f = &dec.findings[0];
        assert_eq!(f.yearly_saving_microusd, 5_808_318);
        assert_eq!(f.next_rates_on.as_deref(), Some("2027-01-01"));
        assert_eq!(f.yearly_saving_then_microusd, Some(11_616_636));
        let text = render("/t", &dec);
        assert!(
            text.contains("next_rates_on=2027-01-01 yearly_then=$11.616636 yearly=$5.808318"),
            "{text}"
        );
        let jan = analyze(&at(Day::new(2027, 1, 2)), &book, 0);
        assert_eq!(jan.findings[0].next_rates_on, None);
        assert_eq!(jan.findings[0].yearly_saving_then_microusd, None);
        assert!(!render("/t", &jan).contains("next_rates_on="));
    }

    /// The platforms this report knows to cache by themselves: 3.8 Flash on
    /// the Gemini API as measured, and every Gemini API id it serves on the
    /// day (`gemini-3.7-flash` already, `gemini-2.5-pro` from 2026-12-01);
    /// Gemini 4 on the Gemini API as its page states. Vertex AI's ids and the
    /// other Gemini 3 rows have none, and the finding names the one it used.
    #[test]
    fn the_platform_caches_of_the_gemini_api_are_named() {
        let measured = implicit_cache("gemini-3.8-flash").unwrap();
        assert_eq!(
            (measured.from_prompt_tokens, measured.uncached_tail_tokens),
            (2_540, 2_030)
        );
        let stated = implicit_cache("gemini-4-neon").unwrap();
        assert_eq!(
            (stated.from_prompt_tokens, stated.uncached_tail_tokens),
            (4_096, 2_050)
        );
        for id in [
            "google/gemini-3.8-flash",
            "google/gemini-4-neon",
            "gemini-3.6-flash",
            "gemini-3.8-flash-cyber",
            "claude-haiku-4-5",
        ] {
            assert_eq!(implicit_cache(id), None, "{id}");
        }
        let book = default_price_book();
        let dec = 1_798_632_000_000;
        assert_eq!(implicit_at(&book, "gemini-3.7-flash", dec), Some(measured));
        assert_eq!(implicit_at(&book, "gemini-2.5-pro", dec), Some(measured));
        assert_eq!(implicit_at(&book, "gemini-2.5-pro", 0), None);
        let r = analyze(&[call(dec, "gemini-2.5-pro", 2_900)], &book, 0);
        assert_eq!(r.findings[0].implicit_cache, Some(measured));
        let text = render("/t", &r);
        assert!(
            text.contains("ttl=300s platform_caches_from=2540 uncached_tail=2030 calls=1"),
            "{text}"
        );
    }

    /// Gemini 4 on the Gemini API recomputes a trailing 2,050-token window
    /// at the input rate on every request, as Google's caching page states,
    /// so a padded read leaves those tokens uncached. Two 3,000-token calls
    /// to `gemini-4-carbon` (4.00 in, 0.20 cached) ten seconds apart: the
    /// write costs 12,000 today against 16,384 padded (-4,384); the read
    /// 12,000 against 2,046 x 0.20 + 2,050 x 4.00 = 8,609.2 (+3,390.8), not
    /// the 4,096 x 0.20 = 819.2 a read of the whole prefix would cost:
    /// -993.2, so -994 for the window.
    #[test]
    fn a_padded_gemini_4_read_leaves_its_trailing_window_uncached() {
        let calls = [
            call(0, "gemini-4-carbon", 3_000),
            call(10_000, "gemini-4-carbon", 3_000),
        ];
        let f = &analyze(&calls, &default_price_book(), 0).findings[0];
        assert_eq!(f.floor_tokens, Some(4_096));
        assert_eq!(f.would_read_calls, 1);
        assert_eq!(f.window_saving_microusd, -994);
    }

    /// One call on each side of 3.8 Flash's step, outside its window: on
    /// 2026-12-30 a lone 2,900-token call writes at December's 0.75, 2,175 -
    /// 3,072 = -897; on 2027-01-02 at January's 1.50, 4,350 - 6,144 = -1,794.
    /// `gemini-2.5-pro`, whose own row holds 0.75 and no step, is served by
    /// 3.8 Flash since 2026-12-01 and so costs 1.50 on 2027-01-02 too.
    #[test]
    fn each_call_is_priced_at_its_own_date_and_by_what_serves_it() {
        let book = default_price_book();
        let lone = |ts: i64, model: &str| {
            analyze(&[call(ts, model, 2_900)], &book, 0).findings[0].window_saving_microusd
        };
        assert_eq!(lone(1_798_632_000_000, "gemini-3.8-flash"), -897);
        assert_eq!(lone(1_798_891_200_000, "gemini-3.8-flash"), -1_794);
        assert_eq!(lone(1_798_632_000_000, "gemini-2.5-pro"), -897);
        assert_eq!(lone(1_798_891_200_000, "gemini-2.5-pro"), -1_794);
    }

    /// A call is judged by the floor of the model serving the id at its
    /// instant: a 2,000-token prompt to `old` (floor 1,024) is not short
    /// before `old` is rerouted to `new` (floor 4,096) and is short after.
    #[test]
    fn a_call_is_judged_by_the_floor_of_the_model_serving_it_that_day() {
        use tokenfuse_core::{AfterRetirement, Day, Lifecycle, Retirement};
        let on = Day::new(2027, 1, 1);
        let mut book = tokenfuse_core::PriceBook::new()
            .with("old", ModelPrice::per_mtok_usd(1.0, 5.0, 0.1, 1.25))
            .with("new", ModelPrice::per_mtok_usd(1.0, 5.0, 0.1, 1.25));
        assert!(book.insert_cache_floor("old", CacheFloor::Tokens(1_024)));
        assert!(book.insert_cache_floor("new", CacheFloor::Tokens(4_096)));
        assert!(book.insert_lifecycle(
            "old",
            Lifecycle::Retires(Retirement {
                on: Some(on),
                then: AfterRetirement::ServedBy("new".into()),
                replacement: None,
            })
        ));
        let before = analyze(&[call(on.earliest_millis() - 1, "old", 2_000)], &book, 0);
        assert_eq!(before.findings[0].floor_tokens, Some(1_024));
        assert_eq!(before.findings[0].below_floor_calls, 0);
        let after = analyze(&[call(on.latest_millis(), "old", 2_000)], &book, 0);
        assert_eq!(after.findings[0].floor_tokens, Some(4_096));
        assert_eq!(after.findings[0].below_floor_calls, 1);
    }

    /// A workload that began on the last day of a thirty-day trace is scaled
    /// from its own day: two calls ten seconds apart save 1,867.8 - 897 =
    /// 970.8, which is 354,342 a year, not the 11,811 that spreading it over
    /// the trace's thirty days gave.
    #[test]
    fn a_workload_is_scaled_from_its_first_call_to_the_end_of_the_trace() {
        let mut other = call(0, "gemini-3.8-flash", 9_000);
        other.agent_id = "agent://acme/other".into();
        let mut other_end = other.clone();
        other_end.ts_millis = 30 * DAY_MILLIS - 1;
        let r = analyze(
            &[
                other,
                call(29 * DAY_MILLIS, "gemini-2.5-pro", 2_900),
                call(29 * DAY_MILLIS + 10_000, "gemini-2.5-pro", 2_900),
                other_end,
            ],
            &default_price_book(),
            0,
        );
        assert_eq!(r.window_days, 30);
        let late = r
            .findings
            .iter()
            .find(|f| f.model == "gemini-2.5-pro")
            .unwrap();
        assert_eq!(late.window_days, 1);
        assert_eq!(late.window_saving_microusd, 970);
        assert_eq!(late.yearly_saving_microusd, 354_342);
        let early = r
            .findings
            .iter()
            .find(|f| f.model == "gemini-3.8-flash")
            .unwrap();
        assert_eq!(early.window_days, 30);
    }

    /// A read refreshes the prefix: calls at 0, 299 and 302 seconds on a
    /// 5-minute platform. The second reads what the first wrote and keeps it
    /// alive, so the third, 302 seconds after the write but 3 after the
    /// read, reads it too.
    #[test]
    fn a_read_refreshes_the_padded_prefix() {
        let calls = [
            call(0, "gemini-2.5-pro", 2_900),
            call(299_000, "gemini-2.5-pro", 2_900),
            call(302_000, "gemini-2.5-pro", 2_900),
        ];
        let r = analyze(&calls, &default_price_book(), 0);
        assert_eq!(r.findings[0].would_read_calls, 2);
    }

    /// A hundred calls sent together each hour: none can read what the others
    /// have not yet written, so all write, and padding does not pay. A call
    /// ten seconds after a burst reads what the burst wrote.
    #[test]
    fn calls_sent_together_all_write_the_prefix() {
        let book = default_price_book();
        let burst: Vec<Call> = (0..3)
            .flat_map(|h| (0..100).map(move |_| call(h * 3_600_000, "claude-haiku-4-5", 3_000)))
            .collect();
        let r = analyze(&burst, &book, 0);
        assert_eq!(r.min_read_delay_seconds, 5);
        let f = &r.findings[0];
        assert_eq!((f.below_floor_calls, f.would_read_calls), (300, 0));
        assert!(!f.padding_pays);
        let mut then = burst.clone();
        then.push(call(10_000, "claude-haiku-4-5", 3_000));
        assert_eq!(analyze(&then, &book, 0).findings[0].would_read_calls, 1);
    }

    /// The calls are judged in time order whatever order the trace gives
    /// them: ten seconds apart given latest first, the later one still reads;
    /// ten minutes apart, neither does.
    #[test]
    fn calls_are_judged_in_time_order_not_trace_order() {
        let book = default_price_book();
        let close = [
            call(10_000, "gemini-2.5-pro", 2_900),
            call(0, "gemini-2.5-pro", 2_900),
        ];
        assert_eq!(analyze(&close, &book, 0).findings[0].would_read_calls, 1);
        let far = [
            call(600_000, "gemini-2.5-pro", 2_900),
            call(0, "gemini-2.5-pro", 2_900),
        ];
        assert_eq!(analyze(&far, &book, 0).findings[0].would_read_calls, 0);
    }

    /// An operator's row whose write rate is zero does not make a padded
    /// write free: it is priced at the input rate. One 3,000-token call on
    /// Claude Haiku 4.5 (input 1.00): 3,000 today, 4,096 padded: -1,096.
    #[test]
    fn a_write_rate_below_the_input_rate_is_taken_at_the_input_rate() {
        let mut book = default_price_book();
        book.insert(
            "claude-haiku-4-5",
            ModelPrice::per_mtok_usd(1.0, 5.0, 0.1, 0.0),
        );
        let r = analyze(&[call(0, "claude-haiku-4-5", 3_000)], &book, 0);
        assert_eq!(r.findings[0].window_saving_microusd, -1_096);
    }

    /// The lifetime is the platform's: OpenAI 30 minutes, Claude, Bedrock and
    /// Gemini 5.
    #[test]
    fn each_platform_has_its_cache_lifetime() {
        for (id, platform, seconds) in [
            ("gpt-6.1-sol", "openai", 1_800),
            ("openai/gpt-6.1-sol", "openai", 1_800),
            ("claude-haiku-4-5", "anthropic", 300),
            ("anthropic/claude-opus-4.7", "anthropic", 300),
            ("anthropic.claude-opus-4-7", "bedrock", 300),
            (
                "us.anthropic.claude-haiku-4-5-20251001-v1:0",
                "bedrock",
                300,
            ),
            ("gemini-2.5-pro", "gemini", 300),
            ("google/gemini-3.8-flash", "gemini", 300),
            ("kimi-k3", "other", 300),
        ] {
            assert_eq!(cache_ttl(id), CacheTtl { platform, seconds }, "{id}");
        }
        // Twenty minutes apart: an OpenAI prefix is still there, Claude's is not.
        let book = default_price_book();
        let gpt = analyze(&stream(2, 1_200_000, "gpt-6.1-sol", 900), &book, 0);
        assert_eq!(gpt.findings[0].would_read_calls, 1);
        let claude = analyze(&stream(2, 1_200_000, "claude-haiku-4-5", 3_000), &book, 0);
        assert_eq!(claude.findings[0].would_read_calls, 0);
    }

    /// A prompt of exactly the floor is cacheable, one token less is not.
    #[test]
    fn a_prompt_at_the_floor_is_not_below_it_and_one_token_less_is() {
        let book = default_price_book();
        let at = analyze(&[call(0, "gemini-3.8-flash", 4_096)], &book, 0);
        assert_eq!(at.findings[0].below_floor_calls, 0);
        assert!(!at.findings[0].short_of_floor);
        assert_eq!(at.findings[0].yearly_saving_microusd, 0);
        let under = analyze(&[call(0, "gemini-3.8-flash", 4_095)], &book, 0);
        assert_eq!(under.findings[0].below_floor_calls, 1);
        assert!(under.findings[0].short_of_floor);
    }

    /// Every control, bidirectional, zero-width or space character an id may
    /// carry is printed as `?`, so an id cannot forge a field of the table.
    #[test]
    fn every_hiding_or_field_forging_character_is_printed_as_a_question_mark() {
        for c in [
            '\u{1b}', '\u{9b}', '\n', ' ', '\u{2028}', '\u{2029}', '\u{061c}', '\u{2060}',
            '\u{feff}', '\u{200b}', '\u{202e}', '\u{2066}',
        ] {
            assert_eq!(shown(&format!("a{c}b")), "a?b", "{:?}", c);
        }
    }

    #[test]
    fn a_prompt_counts_its_cache_reads_and_writes() {
        assert_eq!(prompt_of(100, 3_000, 1_000), 4_100);
        assert_eq!(prompt_of(u64::MAX, 1, 1), u64::MAX);
    }

    /// DeepSeek names no minimum, and a model the book does not know has no
    /// floor: neither is judged.
    #[test]
    fn a_model_with_no_named_floor_is_never_judged() {
        let book = default_price_book();
        let r = analyze(
            &[
                call(0, "deepseek-flash", 10),
                call(0, "nobody-priced-this", 10),
            ],
            &book,
            0,
        );
        assert_eq!(r.findings.len(), 2);
        for f in &r.findings {
            assert_eq!(f.floor_tokens, None, "{}", f.model);
            assert_eq!(f.below_floor_calls, 0);
            assert!(!f.short_of_floor);
            assert_eq!(f.yearly_saving_microusd, 0);
        }
    }

    /// 500 of each call's tokens stay uncached at the input rate, 375 micro-USD
    /// on a read and on a write. Ten calls ten seconds apart: one writes, 2,175 -
    /// (3,072 + 375) = -1,272, nine read, 2,175 - (307.2 + 375) = 1,492.8 each:
    /// 12,163.2 for the window.
    #[test]
    fn the_dynamic_tail_is_paid_at_the_input_rate() {
        let calls = stream(10, 10_000, "gemini-2.5-pro", 2_900);
        let r = analyze(&calls, &default_price_book(), 500);
        assert_eq!(r.findings[0].window_saving_microusd, 12_163);
        assert_eq!(r.dynamic_tokens, 500);
    }

    /// The uncached tail is never longer than the prompt: 10,000 assumed on a
    /// 2,900-token call is 2,900. Two calls: the write saves 2,175 - (3,072 +
    /// 2,175) = -3,072, the read 2,175 - (307.2 + 2,175) = -307.2: -3,379.2,
    /// rounded down to -3,380.
    #[test]
    fn a_dynamic_tail_longer_than_the_prompt_is_cut_to_the_prompt() {
        let calls = stream(2, 10_000, "gemini-2.5-pro", 2_900);
        let r = analyze(&calls, &default_price_book(), 10_000);
        assert_eq!(r.findings[0].window_saving_microusd, -3_380);
        assert!(!r.findings[0].padding_pays);
    }

    /// A 100-token prompt on 3.8 Flash costs 75 micro-USD; padded to 4,096 it
    /// costs 1,677.45 even when read (the Gemini API leaves its last 2,030
    /// tokens uncached). Short of the floor, and padding costs more.
    #[test]
    fn padding_that_costs_more_than_it_saves_is_reported_as_not_paying() {
        let calls = stream(2, 10_000, "gemini-3.8-flash", 100);
        let r = analyze(&calls, &default_price_book(), 0);
        let f = &r.findings[0];
        assert!(f.short_of_floor);
        assert_eq!(f.would_read_calls, 1);
        assert!(f.yearly_saving_microusd < 0 && !f.padding_pays);
    }

    /// A window of ten days scales by 36.5: two calls ten seconds apart
    /// save 1,867.8 - 897 = 970.8, which is 35,434.2 a year, rounded down.
    #[test]
    fn the_window_is_scaled_to_a_year() {
        let r = analyze(
            &[
                call(0, "gemini-2.5-pro", 2_900),
                call(10_000, "gemini-2.5-pro", 2_900),
                call(10 * DAY_MILLIS, "gemini-3.8-flash", 9_000),
            ],
            &default_price_book(),
            0,
        );
        assert_eq!(r.window_days, 10);
        let f = r
            .findings
            .iter()
            .find(|f| f.model == "gemini-2.5-pro")
            .unwrap();
        assert_eq!(f.yearly_saving_microusd, 35_434);
    }

    /// Half or more below is short; less than half is not.
    #[test]
    fn a_workload_is_short_when_half_or_more_of_its_calls_are() {
        let book = default_price_book();
        let r = |sizes: &[u64]| {
            let calls: Vec<Call> = sizes
                .iter()
                .map(|n| call(0, "gemini-3.8-flash", *n))
                .collect();
            analyze(&calls, &book, 0).findings[0].short_of_floor
        };
        assert!(!r(&[100, 9_000, 9_000]));
        assert!(r(&[100, 9_000]));
        assert!(r(&[100, 100, 9_000]));
    }

    /// One workload with a call above the floor and two below it. The call
    /// above the floor keeps the prefix alive, so the first short call ten
    /// seconds later reads it: 3,000 x 1.00 - 4,096 x 0.10 = 2,590.4 on
    /// Claude Haiku 4.5. The second, ten minutes later, writes it: 3,000 -
    /// 4,096 x 1.25 = -2,120. Only the two below the floor are priced: 470.4.
    #[test]
    fn a_workload_mixing_long_and_short_prompts_prices_only_the_short_ones() {
        let r = analyze(
            &[
                call(0, "claude-haiku-4-5", 9_000),
                call(10_000, "claude-haiku-4-5", 3_000),
                call(610_000, "claude-haiku-4-5", 3_000),
            ],
            &default_price_book(),
            0,
        );
        let f = &r.findings[0];
        assert_eq!(
            (f.calls, f.below_floor_calls, f.would_read_calls),
            (3, 2, 1)
        );
        assert!(f.short_of_floor);
        assert_eq!(f.window_saving_microusd, 470);
    }

    /// A call below the floor that wrote 3,000 tokens to the cache costs them
    /// at the write rate today: 500 x 1.00 + 3,000 x 1.25 = 4,250 on Claude
    /// Haiku 4.5. Two such calls ten seconds apart: the padded write saves 4,250
    /// - 5,120 = -870, the read 4,250 - 409.6 = 3,840.4: 2,970.4.
    #[test]
    fn a_call_that_wrote_to_the_cache_is_priced_at_the_write_rate() {
        let mut c = call(0, "claude-haiku-4-5", 500);
        c.cache_write_tokens = 3_000;
        let mut later = c.clone();
        later.ts_millis = 10_000;
        let r = analyze(&[c, later], &default_price_book(), 0);
        assert_eq!(r.findings[0].below_floor_calls, 2);
        assert_eq!(r.findings[0].window_saving_microusd, 2_970);
    }

    /// The same writes made on the 1-hour lifetime cost 2.00 a Mtok, not 1.25,
    /// as `ModelPrice::cost` prices them: 500 + 3,000 x 2.00 = 6,500 a call.
    /// Padded: 6,500 - 5,120 = 1,380 and 6,500 - 409.6 = 6,090.4: 7,470.4.
    #[test]
    fn a_one_hour_cache_write_is_priced_at_the_one_hour_rate() {
        let mut c = call(0, "claude-haiku-4-5", 500);
        c.cache_write_tokens = 3_000;
        c.cache_write_1h_tokens = 3_000;
        let book = default_price_book();
        let mut later = c.clone();
        later.ts_millis = 10_000;
        let r = analyze(&[c, later], &book, 0);
        assert_eq!(r.findings[0].window_saving_microusd, 7_470);
        // The same as the book's own cost of the call, twice, less the padded calls.
        let usage = tokenfuse_core::Usage {
            input_tokens: 500,
            cache_write_tokens: 3_000,
            cache_write_1h_tokens: 3_000,
            ..Default::default()
        };
        assert_eq!(book.cost("claude-haiku-4-5", &usage), Some(Microusd(6_500)));
    }

    /// An operator's row with no cached rate cannot price a read: padding
    /// would read as free. Those calls are counted as unpriced and add nothing.
    #[test]
    fn a_row_with_no_cached_rate_is_unpriced_never_free() {
        let mut book = default_price_book();
        book.insert(
            "gemini-2.5-pro",
            ModelPrice::per_mtok_usd(0.75, 3.75, 0.0, 0.75),
        );
        let r = analyze(&stream(10, 105, "gemini-2.5-pro", 2_900), &book, 0);
        let f = &r.findings[0];
        assert_eq!(f.floor_tokens, Some(4_096), "the floor survives the row");
        assert_eq!((f.below_floor_calls, f.unpriced_calls), (10, 10));
        assert_eq!(f.yearly_saving_microusd, 0);
        assert!(!f.padding_pays);
        assert!(render("/t", &r).contains("(unpriced: no cached rate)"));
    }

    /// Workloads are kept apart by key, agent and model: short ones first, then
    /// the largest saving.
    #[test]
    fn workloads_are_grouped_by_key_agent_and_model() {
        let mut other = call(0, "gemini-2.5-pro", 3_500);
        other.agent_id = "agent://acme/other".into();
        let mut other2 = other.clone();
        other2.ts_millis = 10_000;
        let r = analyze(
            &[
                call(0, "gemini-2.5-pro", 2_900),
                call(10_000, "gemini-2.5-pro", 2_900),
                other,
                other2,
                call(0, "gemini-3.8-flash", 9_000),
            ],
            &default_price_book(),
            0,
        );
        assert_eq!(r.findings.len(), 3);
        // Both gemini-2.5-pro prompts are short of its 4,096 floor; the longer
        // one bills more uncached input today, so padding it saves more.
        assert_eq!(r.findings[0].agent_id, "agent://acme/other");
        assert_eq!(r.findings[1].agent_id, "agent://acme/inbox");
        assert!(r.findings[0].yearly_saving_microusd > r.findings[1].yearly_saving_microusd);
        assert_eq!(r.findings[2].model, "gemini-3.8-flash");
    }

    #[test]
    fn arguments_are_read_or_refused_by_name() {
        let a = |v: &[&str]| parse_args(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&[]).unwrap(), Args::default());
        assert_eq!(
            a(&["--json", "--dynamic-tokens", "250"]).unwrap(),
            Args {
                json: true,
                dynamic_tokens: 250
            }
        );
        assert!(a(&["--dynamic-tokens"]).is_err());
        assert!(a(&["--dynamic-tokens", "-3"]).is_err());
        assert!(a(&["--yearly"]).unwrap_err().contains("--yearly"));
    }

    /// Hostile counts and timestamps never panic, never count more reads than
    /// calls below the floor or more of those than calls, and say padding
    /// pays exactly when the yearly figure is above zero.
    #[test]
    fn hostile_traces_never_panic_or_miscount() {
        let book = default_price_book();
        let models = [
            "gemini-2.5-pro",
            "claude-opus-4-7",
            "gpt-6.1-sol",
            "kimi-k3",
            "?",
        ];
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..200 {
            let n = (next() % 20) as usize;
            let calls: Vec<Call> = (0..n)
                .map(|_| {
                    let prompt = match next() % 4 {
                        0 => u64::MAX,
                        1 => 0,
                        _ => next() % 20_000,
                    };
                    let ts = match next() % 3 {
                        0 => next() as i64,
                        1 => (next() % 1_000_000) as i64,
                        _ => i64::MIN,
                    };
                    let mut c = call(ts, models[(next() % 5) as usize], prompt);
                    c.cache_read_tokens = [0, u64::MAX, next() % 5_000][(next() % 3) as usize];
                    c.cache_write_tokens = [0, u64::MAX, next() % 5_000][(next() % 3) as usize];
                    c.cache_write_1h_tokens = [0, u64::MAX, next() % 5_000][(next() % 3) as usize];
                    c
                })
                .collect();
            let r = analyze(&calls, &book, next() % 10_000);
            assert!(r.window_days >= 1);
            for f in &r.findings {
                assert!(f.would_read_calls + f.unpriced_calls <= f.below_floor_calls);
                assert!(f.below_floor_calls + f.unmeasured_calls <= f.calls);
                assert!(f.below_floor_permille <= 1_000);
                assert_eq!(f.padding_pays, f.yearly_saving_microusd > 0);
            }
            assert!(to_json(&r).is_ok());
        }
    }

    /// Key, agent and model ids are the caller's: the table never prints a
    /// control or bidirectional character from them, and cuts a long one.
    #[test]
    fn a_hostile_id_cannot_write_to_the_operators_terminal() {
        let mut c = call(0, "gemini-2.5-pro", 2_900);
        c.agent_id = "agent://x/\u{1b}[2J\u{202e}evil".into();
        c.key_id = "k".repeat(1_000);
        let text = render("/t", &analyze(&[c], &default_price_book(), 0));
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{text:?}"
        );
        assert!(text.contains("agent=agent://x/?[2J?evil"), "{text}");
        assert!(
            text.contains(&format!("key={}...", "k".repeat(128))),
            "{text}"
        );
    }

    /// The JSON carries an id as sent, but a C1 control, a bidirectional
    /// override, a soft hyphen or a tag character in it is escaped, so
    /// `--json` on a terminal writes none of them.
    #[test]
    fn the_json_escapes_what_could_hide_text_and_keeps_the_id() {
        let id = "agent://x/\u{9b}2J\u{202e}evil\u{2028}\u{200b}\u{ad}\u{e0041}";
        let mut c = call(0, "gemini-2.5-pro", 2_900);
        c.agent_id = id.into();
        c.model = "gemini-2.5-pro".into();
        let text = to_json(&analyze(&[c], &default_price_book(), 0)).unwrap();
        for raw in [
            '\u{9b}',
            '\u{202e}',
            '\u{2028}',
            '\u{200b}',
            '\u{ad}',
            '\u{e0041}',
        ] {
            assert!(
                !text.contains(raw),
                "{raw:?} reached the JSON raw: {text:?}"
            );
        }
        assert!(
            text.contains("\\u009b") && text.contains("\\u202e"),
            "{text}"
        );
        // A tag character above U+FFFF is two UTF-16 units, as JSON spells it.
        assert!(text.contains("\\udb40\\udc41"), "{text}");
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["findings"][0]["agent_id"], id);
    }

    #[test]
    fn the_table_names_a_short_workload_and_its_yearly_cost() {
        // Ten calls ten seconds apart: one write, nine reads, 9 x 1,867.8 -
        // 897 = 15,913.2 for the day, 5,808,318 a year.
        let calls = stream(10, 10_000, "gemini-2.5-pro", 2_900);
        let text = render("/trace", &analyze(&calls, &default_price_book(), 0));
        assert!(
            text.contains(
                "SHORT key=k agent=agent://acme/inbox model=gemini-2.5-pro floor=4096 ttl=300s"
            ),
            "{text}"
        );
        assert!(text.contains("below=100.0% would_read=9/10"), "{text}");
        assert!(text.contains("yearly=$5.808318\n"), "{text}");
        assert!(render("/t", &analyze(&[], &default_price_book(), 0)).contains("no admitted calls"));
    }
}
