//! Token usage and per-model pricing.
//!
//! Prices are expressed as microdollars per 1,000,000 tokens ("per Mtok"),
//! matching how providers publish their rates. Cache read/write are priced
//! separately on purpose: with agent loops that reuse a cached prefix, folding
//! them into the input rate would skew the accounting by a large multiple.

use crate::money::Microusd;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Token counts for a single LLM call, as reported by the provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    /// Every cache-creation token, on either TTL: the total the provider
    /// reports as `cache_creation_input_tokens`, and the figure the trace
    /// keeps.
    pub cache_write_tokens: u64,
    /// The subset of `cache_write_tokens` written with the 1-hour TTL
    /// (`usage.cache_creation.ephemeral_1h_input_tokens`), which Anthropic
    /// bills at 2x input against 1.25x for the 5-minute default. Zero when
    /// the provider reports no breakdown. `#[serde(default)]` because a
    /// gateway older than this field posts usage without it (tokenfuse#282).
    #[serde(default)]
    pub cache_write_1h_tokens: u64,
    /// Number of tool calls the model emitted in this response (I1, an
    /// observed metric only - see docs/21-tool-runs.md). `None` only when the
    /// response body never parsed as JSON at all; a successfully parsed body
    /// with no tool calls is `Some(0)`, never a guess. Deliberately NOT read
    /// by [`ModelPrice::cost`]: this rides alongside the priced token counts
    /// but is not itself priced.
    pub tool_calls: Option<u32>,
    /// The reasoning tokens the provider reported as a detail of its output
    /// (`completion_tokens_details.reasoning_tokens` on the OpenAI shape and on
    /// Vertex AI's OpenAI-compatible endpoint). Informational only, exactly
    /// like `tool_calls`: [`ModelPrice::cost`] never reads it, because the
    /// output count already holds every reasoning token the provider bills
    /// (invariant 80). `None` when the usage named no reasoning count, a
    /// reported zero is `Some(0)`. Skipped on the wire when `None`, so a
    /// record without it serialises as it did before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    /// Whether `reasoning_tokens` is the gateway's estimate rather than a
    /// count the provider reported (invariant 158). Amazon Bedrock's
    /// OpenAI-compatible endpoint names no reasoning count for gpt-oss: it
    /// returns the reasoning as text inside `<reasoning>` tags in the answer
    /// and bills it inside `completion_tokens`, so the parser splits the
    /// billed output by the share of text that was reasoning. `false` for a
    /// reported count and when there is no count at all. Informational, like
    /// `reasoning_tokens`: nothing is priced from it. Skipped on the wire when
    /// `false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reasoning_estimated: bool,
}

impl Usage {
    /// Whether this usage holds anything a price book prices: any of the four
    /// token counts nonzero. `tool_calls` is deliberately not read here, for
    /// the same reason [`ModelPrice::cost`] does not read it: it is an
    /// observation that rides alongside the counts, not a count itself.
    ///
    /// This is the question "did the body carry usage" that settlement asks
    /// before it trusts a parsed amount. Asking it as `!= Usage::default()`
    /// stopped being the same question when `tool_calls` was added: a body
    /// with no usage block still parses as JSON, the tool-call counter answers
    /// `Some(0)`, and a struct with every count zero is no longer default. The
    /// gateway settled such a call as parsed, at the cost of zero tokens, which
    /// is zero (tokenfuse#283). The four fields are enumerated here, next to
    /// `cost`'s own list, so a fifth priced field is added to both in one file.
    pub fn carries_priced_tokens(&self) -> bool {
        self.input_tokens > 0
            || self.output_tokens > 0
            || self.cache_read_tokens > 0
            || self.cache_write_tokens > 0
            || self.cache_write_1h_tokens > 0
    }

    /// The prompt's length as a vendor's prompt-length tier counts it: every
    /// input token, cache reads and cache writes included (invariant 99).
    /// Anthropic's page for Haiku 5.5: "A request's prompt length counts all
    /// of its input tokens, including cache reads and cache writes." For an
    /// OpenAI-shaped usage this is the gross `prompt_tokens` again, since the
    /// parser netted the cached and written subsets out of `input_tokens`.
    /// `cache_write_1h_tokens` is a subset of `cache_write_tokens` and is not
    /// added twice. Saturating: an absurd count is above every threshold.
    pub fn prompt_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_write_tokens)
    }
}

/// Per-model price, in microdollars per million tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelPrice {
    pub input_per_mtok: Microusd,
    pub output_per_mtok: Microusd,
    pub cache_read_per_mtok: Microusd,
    /// The 5-minute cache write, the default TTL.
    pub cache_write_per_mtok: Microusd,
    /// The 1-hour cache write. Anthropic prices it at 2x input where the
    /// 5-minute write is 1.25x, so [`ModelPrice::per_mtok_usd`] derives it as
    /// 1.6x the 5-minute rate, exact for every model in the book; a book
    /// entry names its own with [`ModelPrice::with_cache_write_1h_usd`].
    /// `#[serde(default)]` so a price posted by an older gateway still reads;
    /// a zero here prices a 1-hour write at nothing, which is why the
    /// constructor never leaves it zero (tokenfuse#282).
    #[serde(default)]
    pub cache_write_1h_per_mtok: Microusd,
}

impl ModelPrice {
    /// Build a price from USD-per-Mtok figures (the units providers publish).
    pub fn per_mtok_usd(input: f64, output: f64, cache_read: f64, cache_write: f64) -> Self {
        ModelPrice {
            input_per_mtok: Microusd::from_usd(input),
            output_per_mtok: Microusd::from_usd(output),
            cache_read_per_mtok: Microusd::from_usd(cache_read),
            cache_write_per_mtok: Microusd::from_usd(cache_write),
            cache_write_1h_per_mtok: Microusd::from_usd(cache_write * 1.6),
        }
    }

    /// Name the 1-hour cache-write rate outright, for a book entry whose
    /// provider does not follow the 1.6x ratio.
    pub fn with_cache_write_1h_usd(mut self, cache_write_1h: f64) -> Self {
        self.cache_write_1h_per_mtok = Microusd::from_usd(cache_write_1h);
        self
    }

    /// Price a usage record. Saturating throughout: an absurd token count
    /// prices at the ceiling, never at a negative or a wrapped-small figure.
    ///
    /// The direction matters and is not symmetric. Over-charging an impossible
    /// request refuses it, which is the safe answer for a request nobody can
    /// pay for. Under-charging it serves it, and a negative cost passes every
    /// budget check there is: measured on 2026-09-07, `output_tokens = 1e18`
    /// priced at -3446744073709551616 micro-usd and the gateway forwarded a
    /// call it should have refused. Same reasoning as ADR-8's fallback price.
    ///
    /// **Rounds once, on the sum, toward over-charging (invariant 67).** Each
    /// part's raw numerator (`tokens * price_per_mtok`, not yet divided by
    /// `1_000_000`) is kept in full and summed before any division happens;
    /// only the final total is divided, and a positive remainder rounds that
    /// total UP by one micro-USD, never down. Dividing (and so flooring) each
    /// part on its own, the shape this function had until this fix, under-
    /// charged a call by up to just under one micro-USD per part: a real
    /// `gpt-4o-mini` call (13 input, 2 completion tokens, $0.15/$0.60 per
    /// Mtok) prices to 13 x 0.15 + 2 x 0.60 = 3.15 micro-USD, and the old code
    /// answered 2 (`floor(1.95) + floor(1.20)`), not 4, measured on a live
    /// cluster 2026-09-27 (tokenfuse#341). Rounding per part and rounding the
    /// sum can also disagree even when neither is the old floor: two parts
    /// each worth exactly half a micro-USD floor to zero apiece but sum to
    /// one whole micro-USD, which only rounding the sum, once, ever sees.
    pub fn cost(&self, usage: &Usage) -> Microusd {
        // The raw numerator for one part: `tokens * price_per_mtok`, still
        // scaled by the implicit `/ 1_000_000` every price in this module
        // carries (a "per Mtok" price times a token count that has not yet
        // been divided down to Mtok units). Saturating so that a single
        // absurd part cannot wrap before the parts are ever summed.
        let numerator = |tokens: u64, price: Microusd| -> i128 {
            (tokens as i128).saturating_mul(price.0 as i128)
        };
        // The 1-hour subset is priced at its own rate and taken out of the
        // total so no written token is counted twice; a subset past the total
        // (a provider's bug) leaves nothing on the 5-minute side and prices the
        // subset in full, the over-charging direction.
        let five_minute = usage
            .cache_write_tokens
            .saturating_sub(usage.cache_write_1h_tokens);
        // Every part summed BEFORE dividing, so a fractional remainder in one
        // part is not lost before it has a chance to combine with another's.
        // `saturating_add` on `i128` (whose range is roughly 1.7e38, vastly
        // larger than the largest single `saturating_mul` above can produce)
        // means this sum cannot itself wrap even at five near-maximal parts.
        let total_numerator = numerator(usage.input_tokens, self.input_per_mtok)
            .saturating_add(numerator(usage.output_tokens, self.output_per_mtok))
            .saturating_add(numerator(usage.cache_read_tokens, self.cache_read_per_mtok))
            .saturating_add(numerator(five_minute, self.cache_write_per_mtok))
            .saturating_add(numerator(
                usage.cache_write_1h_tokens,
                self.cache_write_1h_per_mtok,
            ));
        // Clamp before dividing, not after: a negative sum (a misconfigured
        // negative rate, invariant unchanged from before this fix) must floor
        // at zero, never ceil to one.
        let clamped = total_numerator.clamp(0, i128::MAX);
        let quotient = clamped / 1_000_000;
        let remainder = clamped % 1_000_000;
        let ceiled = if remainder > 0 {
            quotient + 1
        } else {
            quotient
        };
        Microusd(ceiled.clamp(0, i64::MAX as i128) as i64)
    }
}

/// A model's long-prompt rate (invariant 99): a call whose prompt
/// ([`Usage::prompt_tokens`]) is ABOVE `above_prompt_tokens` is priced whole,
/// output included, at `price`; at or below it, at the model's base rate.
/// That is how every vendor that sells a model at two rates by prompt length
/// writes it (Anthropic for Haiku 5.5 above 100,000; OpenAI above 272K;
/// Google above 200K): the threshold decides the rate for the whole request,
/// never a split of one request between two rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LongContext {
    pub above_prompt_tokens: u64,
    pub price: ModelPrice,
}

impl LongContext {
    /// Whether this usage is priced at the long rate: its prompt is strictly
    /// ABOVE the threshold, so a prompt of exactly the threshold is the base
    /// rate. The one copy of the rule: an undated row's tier and a dated
    /// step's tier both ask it.
    pub fn applies(&self, usage: &Usage) -> bool {
        usage.prompt_tokens() > self.above_prompt_tokens
    }
}

/// The shortest prompt a vendor caches for a model on the platform an id
/// reaches (invariant 155). A prompt below it is processed with no caching and
/// no error, so the provider reports zero cached tokens however often the
/// same prefix is sent: Anthropic, "Shorter prompts cannot be cached, even if
/// marked with `cache_control`"; Google and OpenAI state the same. A floor is a
/// fact about the platform, not a price: it never changes what a call costs,
/// and an operator's price row (`TOKENFUSE_PRICE_BOOK`) does not remove it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheFloor {
    /// The vendor writes that a prompt shorter than this many tokens is not
    /// cached. A platform may cache more than its page says (`tokenfuse
    /// cache-floor` prices the Gemini API as measured); the book keeps the
    /// written figure.
    Tokens(u32),
    /// The vendor's page states no minimum, or says it varies by request.
    NotStated,
}

impl CacheFloor {
    /// The higher of two floors, for an id that may reach either of two
    /// platforms (an OpenRouter id served by Anthropic or by Bedrock). A
    /// stated floor outranks an unstated one, because the stated one is the
    /// only figure there is.
    pub fn higher(self, other: CacheFloor) -> CacheFloor {
        match (self, other) {
            (CacheFloor::Tokens(a), CacheFloor::Tokens(b)) => CacheFloor::Tokens(a.max(b)),
            (CacheFloor::Tokens(a), CacheFloor::NotStated)
            | (CacheFloor::NotStated, CacheFloor::Tokens(a)) => CacheFloor::Tokens(a),
            (CacheFloor::NotStated, CacheFloor::NotStated) => CacheFloor::NotStated,
        }
    }

    /// The floor in tokens, `None` when the vendor states none.
    pub fn tokens(self) -> Option<u32> {
        match self {
            CacheFloor::Tokens(n) => Some(n),
            CacheFloor::NotStated => None,
        }
    }
}

/// A calendar date as a vendor writes it, with no time zone (invariant 156).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Day {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

/// One day in milliseconds.
const DAY_MS: i64 = 86_400_000;
/// One hour in milliseconds.
const HOUR_MS: i64 = 3_600_000;

impl Day {
    pub const fn new(year: i32, month: u8, day: u8) -> Day {
        Day { year, month, day }
    }

    /// Days since 1970-01-01 in the proleptic Gregorian calendar (Howard
    /// Hinnant's `days_from_civil`).
    pub fn days_since_epoch(self) -> i64 {
        let m = self.month as i64;
        let d = self.day as i64;
        let y = self.year as i64 - i64::from(m <= 2);
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    /// The first instant at which this date has begun somewhere on Earth:
    /// midnight at UTC+14, which is 10:00 UTC the day before.
    pub fn earliest_millis(self) -> i64 {
        self.days_since_epoch() * DAY_MS - 14 * HOUR_MS
    }

    /// The instant by which this date has begun everywhere on Earth:
    /// midnight at UTC-12, which is 12:00 UTC the same day.
    pub fn latest_millis(self) -> i64 {
        self.days_since_epoch() * DAY_MS + 12 * HOUR_MS
    }
}

impl std::fmt::Display for Day {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Where an instant falls against a dated step (invariant 156). A date with
/// no zone begins somewhere between [`Day::earliest_millis`] and
/// [`Day::latest_millis`]; inside that window a call is priced at the dearer
/// of the two sides, so a raise starts at the earliest instant and a cut at
/// the latest, which is ADR-8's side either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Before,
    Window,
    After,
}

impl Phase {
    /// `on: None` is a step already in effect when it was read.
    pub fn of(on: Option<Day>, at_millis: i64) -> Phase {
        match on {
            None => Phase::After,
            Some(d) if at_millis < d.earliest_millis() => Phase::Before,
            Some(d) if at_millis < d.latest_millis() => Phase::Window,
            Some(_) => Phase::After,
        }
    }
}

/// What happens to calls to a retired id (invariant 156).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AfterRetirement {
    /// The vendor serves the old id with another model and bills that
    /// model's price (the Gemini API's reroutes).
    ServedBy(String),
    /// The vendor refuses the old id (an HTTP 404): nothing is served and
    /// nothing is billed.
    Refused,
}

/// A row's retirement as the vendor announced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retirement {
    /// The vendor's date (the earliest it gives), or `None` for a
    /// retirement already in effect when it was read.
    pub on: Option<Day>,
    pub then: AfterRetirement,
    /// The model the vendor recommends instead, for a refusal; advisory.
    pub replacement: Option<String>,
}

/// Whether a row's model is retiring (invariant 156).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifecycle {
    /// The vendor has announced no retirement for the model.
    NotAnnounced,
    Retires(Retirement),
}

/// A dated change of a row's price (invariant 157): from `from` on, the row
/// is priced at `price`, with `long` its long-prompt tier (or none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceStep {
    pub from: Day,
    pub price: ModelPrice,
    pub long: Option<LongContext>,
}

impl PriceStep {
    fn cost(&self, usage: &Usage) -> Microusd {
        match self.long {
            Some(t) if t.applies(usage) => t.price.cost(usage),
            _ => self.price.cost(usage),
        }
    }
}

/// When a row's price changes (invariant 157).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Schedule {
    /// The vendor has announced no change: the row's price stands.
    NotAnnounced,
    /// The row's price holds until the first step; each step holds until
    /// the next. Sorted by date.
    Steps(Vec<PriceStep>),
}

/// Of two rates, the one that costs `usage` more; the first on a tie, as
/// `Microusd::max` keeps either of two equal costs.
fn dearer_for(usage: &Usage, a: ModelPrice, b: ModelPrice) -> ModelPrice {
    if b.cost(usage) > a.cost(usage) {
        b
    } else {
        a
    }
}

/// How two rates that both apply inside a step's window become one:
/// [`dearer_for`] for a charge, [`dearer_in_each_column`] for a list price.
type Pick = fn(&Usage, ModelPrice, ModelPrice) -> ModelPrice;

/// The dearer of two rates column by column, whatever the usage: the one rate
/// a published price can name for an id while both sides of a step apply.
fn dearer_in_each_column(_: &Usage, a: ModelPrice, b: ModelPrice) -> ModelPrice {
    ModelPrice {
        input_per_mtok: a.input_per_mtok.max(b.input_per_mtok),
        output_per_mtok: a.output_per_mtok.max(b.output_per_mtok),
        cache_read_per_mtok: a.cache_read_per_mtok.max(b.cache_read_per_mtok),
        cache_write_per_mtok: a.cache_write_per_mtok.max(b.cache_write_per_mtok),
        cache_write_1h_per_mtok: a.cache_write_1h_per_mtok.max(b.cache_write_1h_per_mtok),
    }
}

/// The longest chain of `ServedBy` the book follows; a longer chain, or a
/// cycle, is priced as the id itself.
pub const MAX_SERVED_BY_DEPTH: u8 = 4;

/// A lookup of model name -> price, with an optional conservative fallback for
/// unknown models (ADR-8: unknown model -> price at the most expensive known
/// model, so we never under-charge a run we can't identify).
///
/// A model may also carry one [`LongContext`] tier. [`PriceBook::cost`] is the
/// one tier-aware path and every production cost goes through it;
/// [`PriceBook::price`] answers the BASE rate, the rate a short prompt pays.
#[derive(Debug, Clone, Default)]
pub struct PriceBook {
    prices: HashMap<String, ModelPrice>,
    long_context: HashMap<String, LongContext>,
    cache_floor: HashMap<String, CacheFloor>,
    lifecycle: HashMap<String, Lifecycle>,
    /// The ids whose `ServedBy` step prices them as their replacement. An
    /// operator's row ([`PriceBook::insert`] after the lifecycle) is the
    /// whole price for its id and takes the id out, keeping the lifecycle as
    /// a fact.
    priced_by_replacement: std::collections::HashSet<String>,
    schedule: HashMap<String, Schedule>,
    /// The ids whose row is an operator's own figure, not a vendor's list.
    operator_rows: std::collections::HashSet<String>,
    fallback: Option<ModelPrice>,
}

impl PriceBook {
    pub fn new() -> Self {
        PriceBook::default()
    }

    /// Put a base rate in the book. It REPLACES the model's whole price: a
    /// long-prompt tier the model carried is dropped with the old row, so a
    /// row inserted later (an operator's, `TOKENFUSE_PRICE_BOOK`) is the price
    /// at every prompt length. Add a tier after the row with
    /// [`PriceBook::insert_long_context`].
    pub fn insert(&mut self, model: impl Into<String>, price: ModelPrice) {
        let model = model.into();
        self.long_context.remove(&model);
        self.priced_by_replacement.remove(&model);
        self.schedule.remove(&model);
        self.operator_rows.remove(&model);
        self.prices.insert(model, price);
    }

    /// [`PriceBook::insert`] for a row an operator wrote: the whole price for
    /// the id where they run, any residency uplift included, which
    /// [`PriceBook::is_operator_row`] then says.
    pub fn insert_operator_row(&mut self, model: impl Into<String>, price: ModelPrice) {
        let model = model.into();
        self.insert(model.clone(), price);
        self.operator_rows.insert(model);
    }

    /// Whether the row for `model` is an operator's own.
    pub fn is_operator_row(&self, model: &str) -> bool {
        self.operator_rows.contains(model)
    }

    /// Give a model in the book a long-prompt tier, replacing any it had.
    /// Ignored for a model with no base row: a tier is a second rate for a
    /// known model, and an unknown model is priced at the fallback, which has
    /// no tier (returns whether the tier was kept).
    pub fn insert_long_context(&mut self, model: &str, tier: LongContext) -> bool {
        if !self.prices.contains_key(model) {
            return false;
        }
        // A schedule whose steps name no tier was accepted for a row without
        // one; giving the row a tier afterwards would leave those steps
        // dropping it on their date, which `insert_schedule` refuses. Refused
        // here too, whichever order the two are called in.
        if let Some(Schedule::Steps(steps)) = self.schedule.get(model) {
            if steps.iter().any(|step| step.long.is_none()) {
                return false;
            }
        }
        self.long_context.insert(model.to_string(), tier);
        true
    }

    pub fn with_long_context(
        mut self,
        model: &str,
        above_prompt_tokens: u64,
        price: ModelPrice,
    ) -> Self {
        self.insert_long_context(
            model,
            LongContext {
                above_prompt_tokens,
                price,
            },
        );
        self
    }

    /// Give a model in the book its cache floor, replacing any it had.
    /// Ignored for a model with no base row, as a tier is: an unknown model
    /// is priced at the fallback and nothing is known about its platform
    /// (returns whether the floor was kept). [`PriceBook::insert`] leaves a
    /// floor in place, because a floor is not a price.
    pub fn insert_cache_floor(&mut self, model: &str, floor: CacheFloor) -> bool {
        if !self.prices.contains_key(model) {
            return false;
        }
        self.cache_floor.insert(model.to_string(), floor);
        true
    }

    /// The model's cache floor, `None` when the book holds none for it (an
    /// unknown model, or a row nobody gave one).
    pub fn cache_floor(&self, model: &str) -> Option<CacheFloor> {
        self.cache_floor.get(model).copied()
    }

    /// Every cache floor in the book, sorted by model name (for the published
    /// artifact and `GET /v1/price-book`).
    pub fn cache_floor_entries(&self) -> Vec<(&str, CacheFloor)> {
        let mut out: Vec<(&str, CacheFloor)> = self
            .cache_floor
            .iter()
            .map(|(m, f)| (m.as_str(), *f))
            .collect();
        out.sort_by(|a, b| a.0.cmp(b.0));
        out
    }

    /// Give a model in the book its lifecycle (invariant 156), replacing any
    /// it had. Ignored for a model with no base row, as a floor is; kept by
    /// [`PriceBook::insert`], because a retirement is not a price.
    pub fn insert_lifecycle(&mut self, model: &str, lifecycle: Lifecycle) -> bool {
        if !self.prices.contains_key(model) {
            return false;
        }
        if matches!(
            lifecycle,
            Lifecycle::Retires(Retirement {
                then: AfterRetirement::ServedBy(_),
                ..
            })
        ) {
            self.priced_by_replacement.insert(model.to_string());
        } else {
            self.priced_by_replacement.remove(model);
        }
        self.lifecycle.insert(model.to_string(), lifecycle);
        true
    }

    /// Give a model in the book its price schedule (invariant 157), replacing
    /// any it had; the steps are sorted by date. Refused, leaving the book as
    /// it was, for a model with no base row, for two steps on one date (which
    /// would be read in table order), and for a step with no long-prompt tier
    /// on a row that has one (which would price every long prompt at the
    /// step's base rate). [`PriceBook::insert`] drops it: an operator's row is
    /// the whole price for its id, on every date.
    pub fn insert_schedule(&mut self, model: &str, schedule: Schedule) -> bool {
        if !self.prices.contains_key(model) {
            return false;
        }
        let schedule = match schedule {
            Schedule::Steps(mut steps) => {
                // No steps is not a schedule: `NotAnnounced` says that.
                if steps.is_empty() {
                    return false;
                }
                steps.sort_by_key(|s| s.from);
                if steps.windows(2).any(|w| w[0].from == w[1].from) {
                    return false;
                }
                if self.long_context.contains_key(model) && steps.iter().any(|s| s.long.is_none()) {
                    return false;
                }
                Schedule::Steps(steps)
            }
            other => other,
        };
        self.schedule.insert(model.to_string(), schedule);
        true
    }

    /// The model's schedule, `None` when the book holds none for it (an
    /// unknown model, or an operator's row).
    pub fn schedule(&self, model: &str) -> Option<&Schedule> {
        self.schedule.get(model)
    }

    /// Every schedule in the book, sorted by model name.
    pub fn schedule_entries(&self) -> Vec<(&str, &Schedule)> {
        let mut out: Vec<(&str, &Schedule)> =
            self.schedule.iter().map(|(m, s)| (m.as_str(), s)).collect();
        out.sort_by(|a, b| a.0.cmp(b.0));
        out
    }

    /// The row's own cost at `at_millis` (invariant 157), without following
    /// a reroute: the row's price before its first step, each step's from its
    /// date on, and inside a step's window the dearer of the two sides. What
    /// the id costs where the vendor serves it itself, so it is also taken
    /// where an answer says a reroute did not happen (invariant 156).
    pub fn own_cost_at(&self, model: &str, usage: &Usage, at_millis: i64) -> Option<Microusd> {
        let mut current = self.cost(model, usage)?;
        if let Some(Schedule::Steps(steps)) = self.schedule.get(model) {
            for step in steps {
                match Phase::of(Some(step.from), at_millis) {
                    Phase::Before => break,
                    // Two windows a day apart overlap, so a step in its
                    // window does not end the walk: the next may be too.
                    Phase::Window => current = current.max(step.cost(usage)),
                    Phase::After => current = step.cost(usage),
                }
            }
        }
        Some(current)
    }

    /// The model's retirement and where `at_millis` falls against it, `None`
    /// when no retirement is announced.
    pub fn retirement_at(&self, model: &str, at_millis: i64) -> Option<(&Retirement, Phase)> {
        match self.lifecycle.get(model) {
            Some(Lifecycle::Retires(r)) => Some((r, Phase::of(r.on, at_millis))),
            _ => None,
        }
    }

    /// The model's lifecycle, `None` when the book holds none for it.
    pub fn lifecycle(&self, model: &str) -> Option<&Lifecycle> {
        self.lifecycle.get(model)
    }

    /// Every lifecycle in the book, sorted by model name.
    pub fn lifecycle_entries(&self) -> Vec<(&str, &Lifecycle)> {
        let mut out: Vec<(&str, &Lifecycle)> = self
            .lifecycle
            .iter()
            .map(|(m, l)| (m.as_str(), l))
            .collect();
        out.sort_by(|a, b| a.0.cmp(b.0));
        out
    }

    /// The model that serves a call to `model` at `at_millis`: the end of its
    /// `ServedBy` chain once each step has begun everywhere is past its
    /// window's start, `None` when the id serves itself. A target the book
    /// does not price, a cycle and a chain past [`MAX_SERVED_BY_DEPTH`] stop
    /// the walk where they are.
    pub fn served_by_at(&self, model: &str, at_millis: i64) -> Option<String> {
        let mut current = model.to_string();
        let mut moved = false;
        let mut seen = vec![model.to_string()];
        for _ in 0..MAX_SERVED_BY_DEPTH {
            match self.lifecycle.get(&current) {
                Some(Lifecycle::Retires(Retirement {
                    on,
                    then: AfterRetirement::ServedBy(t),
                    ..
                })) if Phase::of(*on, at_millis) != Phase::Before
                    && self.priced_by_replacement.contains(&current)
                    && self.prices.contains_key(t)
                    && !seen.contains(t) =>
                {
                    current = t.clone();
                    seen.push(t.clone());
                    moved = true;
                }
                _ => break,
            }
        }
        moved.then_some(current)
    }

    /// The cost of a call made at `at_millis` (invariants 156 and 157). A
    /// row's own price follows its schedule. A retired id
    /// that the vendor serves with another model is priced as that model from
    /// the step on, and inside the step's window at the dearer of the two. A
    /// chain the book cannot follow to its end (a cycle, an unpriced target,
    /// a chain past [`MAX_SERVED_BY_DEPTH`]) is priced at the dearest id it
    /// visited, never at the cheapest. Every production cost goes through
    /// here; [`PriceBook::cost`] is the undated row.
    pub fn cost_at(&self, model: &str, usage: &Usage, at_millis: i64) -> Option<Microusd> {
        let mut visited = Vec::new();
        match self.walk(model, usage, at_millis, &mut visited)? {
            Ok(c) | Err(c) => Some(c),
        }
    }

    /// The rate [`PriceBook::cost_at`] bills `usage` at, at `at_millis`: the
    /// row's own price by its schedule, followed through a reroute to the
    /// model that serves the id that day, and inside a step's window the side
    /// that costs this usage more. A report that prices something other than
    /// the call itself (`tokenfuse cache-floor` prices a padded prompt beside
    /// the one that was sent) asks this for the rates of the call's own date;
    /// the cost of the usage at the rate answered is always `cost_at`'s
    /// (`rate_at_bills_what_cost_at_charges` holds the two together).
    pub fn rate_at(&self, model: &str, usage: &Usage, at_millis: i64) -> Option<ModelPrice> {
        let mut visited = Vec::new();
        match self.walk_rate(model, usage, at_millis, &mut visited, dearer_for)? {
            Ok(p) | Err(p) => Some(p),
        }
    }

    /// The one rate a price list can name for `model` at `at_millis`, for a
    /// prompt as long as `usage`'s (invariant 178). It is [`PriceBook::rate_at`]
    /// on every day but those of a step's window, where that one answers the
    /// side dearer for the call at hand, so two calls of one minute could name
    /// two rates; this answers the dearer side of each column. Beyond its
    /// prompt-length tier the answer does not depend on `usage`. It prices a
    /// report, never a charge.
    pub fn list_rate_at(&self, model: &str, usage: &Usage, at_millis: i64) -> Option<ModelPrice> {
        let mut visited = Vec::new();
        match self.walk_rate(model, usage, at_millis, &mut visited, dearer_in_each_column)? {
            Ok(p) | Err(p) => Some(p),
        }
    }

    /// The row's own rate at `at_millis`, without following a reroute; the
    /// rate [`PriceBook::own_cost_at`] prices `usage` at.
    pub fn own_rate_at(&self, model: &str, usage: &Usage, at_millis: i64) -> Option<ModelPrice> {
        self.own_rate(model, usage, at_millis, dearer_for)
    }

    fn own_rate(
        &self,
        model: &str,
        usage: &Usage,
        at_millis: i64,
        pick: Pick,
    ) -> Option<ModelPrice> {
        let mut current = self.price_for(model, usage)?;
        if let Some(Schedule::Steps(steps)) = self.schedule.get(model) {
            for step in steps {
                let rate = match step.long {
                    Some(t) if t.applies(usage) => t.price,
                    _ => step.price,
                };
                match Phase::of(Some(step.from), at_millis) {
                    Phase::Before => break,
                    Phase::Window => current = pick(usage, current, rate),
                    Phase::After => current = rate,
                }
            }
        }
        Some(current)
    }

    /// [`PriceBook::walk`] answering the rate instead of the cost.
    fn walk_rate(
        &self,
        model: &str,
        usage: &Usage,
        at_millis: i64,
        visited: &mut Vec<String>,
        pick: Pick,
    ) -> Option<Result<ModelPrice, ModelPrice>> {
        let own = self.own_rate(model, usage, at_millis, pick)?;
        visited.push(model.to_string());
        let Some(Lifecycle::Retires(Retirement {
            on,
            then: AfterRetirement::ServedBy(target),
            ..
        })) = self.lifecycle.get(model)
        else {
            return Some(Ok(own));
        };
        let phase = Phase::of(*on, at_millis);
        if phase == Phase::Before || !self.priced_by_replacement.contains(model) {
            return Some(Ok(own));
        }
        if visited.len() > MAX_SERVED_BY_DEPTH as usize
            || visited.iter().any(|v| v == target)
            || !self.prices.contains_key(target)
        {
            return Some(Err(own));
        }
        Some(
            match self.walk_rate(target, usage, at_millis, visited, pick)? {
                Ok(served) if phase == Phase::Window => Ok(pick(usage, own, served)),
                Ok(served) => Ok(served),
                Err(dearest) => Err(pick(usage, own, dearest)),
            },
        )
    }

    /// Whether two ids carry the same price: the same base row, the same
    /// long-prompt tier and the same dated steps. Compares rows; prices no
    /// call.
    pub fn rows_agree(&self, a: &str, b: &str) -> bool {
        self.prices.get(a) == self.prices.get(b)
            && self.long_context.get(a) == self.long_context.get(b)
            && self.schedule.get(a) == self.schedule.get(b)
    }

    /// Whether the book prices `model` as the model that serves it after its
    /// step. False for an id an operator's row has priced since.
    pub fn priced_by_replacement(&self, model: &str) -> bool {
        self.priced_by_replacement.contains(model)
    }

    /// `Ok` with the cost when the chain ended where the book says, `Err`
    /// with the dearest cost seen when it could not be followed.
    fn walk(
        &self,
        model: &str,
        usage: &Usage,
        at_millis: i64,
        visited: &mut Vec<String>,
    ) -> Option<Result<Microusd, Microusd>> {
        let own = self.own_cost_at(model, usage, at_millis)?;
        visited.push(model.to_string());
        let Some(Lifecycle::Retires(Retirement {
            on,
            then: AfterRetirement::ServedBy(target),
            ..
        })) = self.lifecycle.get(model)
        else {
            return Some(Ok(own));
        };
        let phase = Phase::of(*on, at_millis);
        if phase == Phase::Before || !self.priced_by_replacement.contains(model) {
            return Some(Ok(own));
        }
        if visited.len() > MAX_SERVED_BY_DEPTH as usize
            || visited.iter().any(|v| v == target)
            || !self.prices.contains_key(target)
        {
            return Some(Err(own));
        }
        let combine = |served: Microusd| match phase {
            Phase::Window => own.max(served),
            _ => served,
        };
        Some(match self.walk(target, usage, at_millis, visited)? {
            Ok(served) => Ok(combine(served)),
            Err(dearest) => Err(own.max(dearest)),
        })
    }

    /// The model's long-prompt tier, if it has one. An unknown model has none.
    pub fn long_context(&self, model: &str) -> Option<LongContext> {
        self.long_context.get(model).copied()
    }

    /// Every long-prompt tier in the book, sorted by model name (for the
    /// published artifact and `GET /v1/price-book`, for the reason
    /// [`PriceBook::entries`] sorts).
    pub fn long_context_entries(&self) -> Vec<(&str, LongContext)> {
        let mut out: Vec<(&str, LongContext)> = self
            .long_context
            .iter()
            .map(|(m, t)| (m.as_str(), *t))
            .collect();
        out.sort_by(|a, b| a.0.cmp(b.0));
        out
    }

    pub fn with(mut self, model: impl Into<String>, price: ModelPrice) -> Self {
        self.insert(model, price);
        self
    }

    /// Set the fallback used for models not present in the book.
    pub fn with_fallback(mut self, price: ModelPrice) -> Self {
        self.fallback = Some(price);
        self
    }

    /// BASE price for a model: exact match first, then fallback if
    /// configured. Not tier-aware: a long prompt on a model with a
    /// [`LongContext`] tier is priced by [`PriceBook::price_for`] /
    /// [`PriceBook::cost`], never by this.
    pub fn price(&self, model: &str) -> Option<ModelPrice> {
        self.prices.get(model).copied().or(self.fallback)
    }

    /// Whether the model was priced by an exact entry (vs. the fallback). The
    /// gateway flags fallback-priced calls so reports can surface them.
    pub fn is_known(&self, model: &str) -> bool {
        self.prices.contains_key(model)
    }

    /// Every exact entry in the book, sorted by model name.
    ///
    /// Sorted rather than left in the `HashMap`'s own order because the caller
    /// this exists for (`gateway::constants`) serialises the result into a
    /// committed file that a gate compares byte for byte: an iteration order
    /// that varies per process would make that file disagree with itself on
    /// every run, and the gate would then be noise rather than a check.
    pub fn entries(&self) -> Vec<(&str, ModelPrice)> {
        let mut out: Vec<(&str, ModelPrice)> =
            self.prices.iter().map(|(m, p)| (m.as_str(), *p)).collect();
        out.sort_by(|a, b| a.0.cmp(b.0));
        out
    }

    /// The conservative fallback applied to models with no exact entry
    /// (ADR-8), or `None` when the book has none.
    pub fn fallback(&self) -> Option<ModelPrice> {
        self.fallback
    }

    /// The rate this usage is priced at: the model's long-prompt tier when
    /// the prompt is ABOVE its threshold (strictly: a prompt of exactly the
    /// threshold is the base rate, as "prompts up to 100,000 tokens" reads),
    /// else the base rate, else the fallback.
    pub fn price_for(&self, model: &str, usage: &Usage) -> Option<ModelPrice> {
        match self.long_context.get(model) {
            Some(t) if t.applies(usage) => Some(t.price),
            _ => self.price(model),
        }
    }

    /// The cost of a call, the prompt-length tier applied. Every production
    /// cost goes through here (the pre-flight estimate, the settlement, the
    /// router's savings), so this is the one place a tier is chosen.
    pub fn cost(&self, model: &str, usage: &Usage) -> Option<Microusd> {
        self.price_for(model, usage).map(|p| p.cost(usage))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cache_floor_is_kept_only_for_a_known_model_and_survives_a_new_price() {
        let mut book = PriceBook::new().with("m", sonnet());
        assert!(book.insert_cache_floor("m", CacheFloor::Tokens(1024)));
        assert!(!book.insert_cache_floor("unknown", CacheFloor::Tokens(1024)));
        assert_eq!(book.cache_floor("unknown"), None);
        book.insert("m", sonnet());
        assert_eq!(book.cache_floor("m"), Some(CacheFloor::Tokens(1024)));
        book.insert("a", sonnet());
        book.insert_cache_floor("a", CacheFloor::NotStated);
        assert_eq!(
            book.cache_floor_entries(),
            vec![
                ("a", CacheFloor::NotStated),
                ("m", CacheFloor::Tokens(1024))
            ]
        );
    }

    #[test]
    fn a_day_counts_from_the_epoch_and_begins_across_a_26_hour_window() {
        assert_eq!(Day::new(1970, 1, 1).days_since_epoch(), 0);
        assert_eq!(Day::new(2000, 3, 1).days_since_epoch(), 11_017);
        // 2026-12-01 is 20,788 days after the epoch (1,796,083,200 seconds).
        let d = Day::new(2026, 12, 1);
        assert_eq!(d.days_since_epoch() * 86_400, 1_796_083_200);
        // Midnight at UTC+14 is 10:00 UTC the day before; at UTC-12, 12:00 UTC.
        assert_eq!(d.earliest_millis(), 1_796_083_200_000 - 14 * 3_600_000);
        assert_eq!(d.latest_millis(), 1_796_083_200_000 + 12 * 3_600_000);
        assert_eq!(d.to_string(), "2026-12-01");
        assert_eq!(
            Day::new(2024, 2, 29).days_since_epoch() + 1,
            Day::new(2024, 3, 1).days_since_epoch()
        );
    }

    #[test]
    fn a_phase_is_before_the_window_inside_it_or_after_it() {
        let d = Day::new(2026, 12, 1);
        assert_eq!(Phase::of(Some(d), d.earliest_millis() - 1), Phase::Before);
        assert_eq!(Phase::of(Some(d), d.earliest_millis()), Phase::Window);
        assert_eq!(Phase::of(Some(d), d.latest_millis() - 1), Phase::Window);
        assert_eq!(Phase::of(Some(d), d.latest_millis()), Phase::After);
        assert_eq!(Phase::of(None, i64::MIN), Phase::After);
    }

    fn retires(on: Option<Day>, to: &str) -> Lifecycle {
        Lifecycle::Retires(Retirement {
            on,
            then: AfterRetirement::ServedBy(to.into()),
            replacement: None,
        })
    }

    /// A rerouted id is priced as its replacement from the step on, as
    /// itself before, and at the dearer of the two inside the window, both
    /// when the replacement is dearer and when it is cheaper.
    #[test]
    fn a_rerouted_id_is_priced_as_its_replacement_from_the_step() {
        let cheap = ModelPrice::per_mtok_usd(1.0, 1.0, 0.0, 0.0);
        let dear = ModelPrice::per_mtok_usd(3.0, 3.0, 0.0, 0.0);
        let d = Day::new(2026, 12, 1);
        let u = Usage {
            input_tokens: 1_000_000,
            ..Usage::default()
        };
        for (old, new) in [(cheap, dear), (dear, cheap)] {
            let mut book = PriceBook::new().with("old", old).with("new", new);
            assert!(book.insert_lifecycle("old", retires(Some(d), "new")));
            let at = |t: i64| book.cost_at("old", &u, t).unwrap();
            assert_eq!(at(d.earliest_millis() - 1), old.cost(&u));
            assert_eq!(at(d.earliest_millis()), old.cost(&u).max(new.cost(&u)));
            assert_eq!(at(d.latest_millis() - 1), old.cost(&u).max(new.cost(&u)));
            assert_eq!(at(d.latest_millis()), new.cost(&u));
            assert_eq!(book.served_by_at("old", d.earliest_millis() - 1), None);
            assert_eq!(
                book.served_by_at("old", d.latest_millis()),
                Some("new".into())
            );
            // The undated row is unchanged.
            assert_eq!(book.cost("old", &u), Some(old.cost(&u)));
        }
    }

    /// A chain of reroutes is followed; a cycle, an unpriced target and a
    /// refusal leave the id at its own price; a lifecycle survives a new
    /// price and is kept only for a priced id.
    #[test]
    fn chains_cycles_refusals_and_unknown_targets() {
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd, 0.0, 0.0);
        let u = Usage {
            input_tokens: 1_000_000,
            ..Usage::default()
        };
        let mut book = PriceBook::new()
            .with("a", p(1.0))
            .with("b", p(2.0))
            .with("c", p(3.0))
            .with("x", p(5.0))
            .with("y", p(6.0))
            .with("r", p(7.0))
            .with("lost", p(8.0));
        book.insert_lifecycle("a", retires(None, "b"));
        book.insert_lifecycle("b", retires(None, "c"));
        assert_eq!(book.cost_at("a", &u, 0), Some(p(3.0).cost(&u)));
        assert_eq!(book.served_by_at("a", 0), Some("c".into()));
        book.insert_lifecycle("x", retires(None, "y"));
        book.insert_lifecycle("y", retires(None, "x"));
        // A cycle is priced at the dearest id it visited (y at 6), from
        // either end.
        assert_eq!(book.cost_at("x", &u, 0), Some(p(6.0).cost(&u)));
        assert_eq!(book.cost_at("y", &u, 0), Some(p(6.0).cost(&u)));
        book.insert_lifecycle(
            "r",
            Lifecycle::Retires(Retirement {
                on: None,
                then: AfterRetirement::Refused,
                replacement: Some("c".into()),
            }),
        );
        assert_eq!(book.cost_at("r", &u, 0), Some(p(7.0).cost(&u)));
        assert_eq!(book.served_by_at("r", 0), None);
        book.insert_lifecycle("lost", retires(None, "nobody-priced-this"));
        assert_eq!(book.cost_at("lost", &u, 0), Some(p(8.0).cost(&u)));
        assert!(!book.insert_lifecycle("unknown", Lifecycle::NotAnnounced));
        // An operator's row for a rerouted id is its whole price: the
        // retirement stays as a fact and no longer prices it as the target.
        book.insert("a", p(1.5));
        assert!(matches!(book.lifecycle("a"), Some(Lifecycle::Retires(_))));
        assert_eq!(book.cost_at("a", &u, 0), Some(p(1.5).cost(&u)));
        assert_eq!(book.served_by_at("a", 0), None);
        assert_eq!(book.lifecycle_entries().len(), 6);
    }

    /// Invariant 157: a dated price change. Before the step's window the row's
    /// price, after it the step's, inside it the dearer of the two, for a
    /// raise and for a cut alike; an operator's row drops the schedule.
    #[test]
    fn a_scheduled_price_takes_effect_on_its_date() {
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd, 0.0, 0.0);
        let u = Usage {
            input_tokens: 1_000_000,
            ..Usage::default()
        };
        let d = Day::new(2027, 1, 1);
        for (before, after) in [(1.0, 2.0), (2.0, 1.0)] {
            let mut book = PriceBook::new().with("m", p(before));
            assert!(book.insert_schedule(
                "m",
                Schedule::Steps(vec![PriceStep {
                    from: d,
                    price: p(after),
                    long: None,
                }])
            ));
            let at = |t: i64| book.cost_at("m", &u, t).unwrap();
            let dearer = p(before).cost(&u).max(p(after).cost(&u));
            assert_eq!(at(d.earliest_millis() - 1), p(before).cost(&u));
            assert_eq!(at(d.earliest_millis()), dearer);
            assert_eq!(at(d.latest_millis() - 1), dearer);
            assert_eq!(at(d.latest_millis()), p(after).cost(&u));
            assert_eq!(book.cost("m", &u), Some(p(before).cost(&u)));
        }
        let mut book = PriceBook::new().with("m", p(1.0));
        book.insert_schedule(
            "m",
            Schedule::Steps(vec![PriceStep {
                from: d,
                price: p(2.0),
                long: None,
            }]),
        );
        book.insert("m", p(3.0));
        assert_eq!(book.schedule("m"), None);
        assert_eq!(
            book.cost_at("m", &u, d.latest_millis()),
            Some(p(3.0).cost(&u))
        );
        assert!(!book.insert_schedule("nobody", Schedule::NotAnnounced));
    }

    /// Steps are sorted, a later step overrides an earlier one, a step's own
    /// tier applies above its threshold, and a rerouted id follows its
    /// replacement's schedule.
    #[test]
    fn steps_are_ordered_carry_their_tier_and_reach_a_rerouted_id() {
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd, 0.0, 0.0);
        let short = Usage {
            input_tokens: 1_000_000,
            ..Usage::default()
        };
        let long = Usage {
            input_tokens: 3_000_000,
            ..Usage::default()
        };
        let (d1, d2) = (Day::new(2027, 1, 1), Day::new(2027, 6, 1));
        let mut book = PriceBook::new().with("new", p(1.0)).with("old", p(9.0));
        book.insert_schedule(
            "new",
            Schedule::Steps(vec![
                PriceStep {
                    from: d2,
                    price: p(3.0),
                    long: None,
                },
                PriceStep {
                    from: d1,
                    price: p(2.0),
                    long: Some(LongContext {
                        above_prompt_tokens: 2_000_000,
                        price: p(4.0),
                    }),
                },
            ]),
        );
        let between = d1.latest_millis() + 1;
        assert_eq!(
            book.cost_at("new", &short, between),
            Some(p(2.0).cost(&short))
        );
        assert_eq!(
            book.cost_at("new", &long, between),
            Some(p(4.0).cost(&long))
        );
        assert_eq!(
            book.cost_at("new", &short, d2.latest_millis()),
            Some(p(3.0).cost(&short))
        );
        book.insert_lifecycle(
            "old",
            Lifecycle::Retires(Retirement {
                on: None,
                then: AfterRetirement::ServedBy("new".into()),
                replacement: None,
            }),
        );
        assert_eq!(
            book.cost_at("old", &short, between),
            Some(p(2.0).cost(&short))
        );
        assert_eq!(book.schedule_entries().len(), 1);
    }

    /// A dated step's own tier starts one token over its threshold, as an
    /// undated row's does: a prompt of exactly the threshold is the step's
    /// base rate. The rule is one function (`LongContext::applies`), and this
    /// is the test that reads it through a step rather than an undated row.
    #[test]
    fn a_dated_steps_tier_starts_one_token_over_its_threshold() {
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd, 0.0, 0.0);
        let d = Day::new(2027, 1, 1);
        let mut book = PriceBook::new().with("m", p(1.0));
        assert!(book.insert_schedule(
            "m",
            Schedule::Steps(vec![PriceStep {
                from: d,
                price: p(2.0),
                long: Some(LongContext {
                    above_prompt_tokens: 100_000,
                    price: p(4.0),
                }),
            }])
        ));
        let at = Usage {
            input_tokens: 100_000,
            ..Usage::default()
        };
        let over = Usage {
            input_tokens: 100_001,
            ..Usage::default()
        };
        let after = d.latest_millis();
        assert_eq!(book.cost_at("m", &at, after), Some(Microusd(200_000)));
        assert_eq!(book.cost_at("m", &over, after), Some(Microusd(400_004)));
    }

    /// Two steps a day apart overlap for two hours of their windows; a call
    /// there is charged the dearest of every step it is in reach of, and two
    /// steps on one date are refused rather than read in table order.
    #[test]
    fn overlapping_windows_charge_the_dearest_step_in_reach() {
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd, 0.0, 0.0);
        let u = Usage {
            input_tokens: 1_000_000,
            ..Usage::default()
        };
        let (d, next) = (Day::new(2027, 1, 1), Day::new(2027, 1, 2));
        let mut book = PriceBook::new().with("m", p(1.0));
        assert!(book.insert_schedule(
            "m",
            Schedule::Steps(vec![
                PriceStep {
                    from: d,
                    price: p(2.0),
                    long: None,
                },
                PriceStep {
                    from: next,
                    price: p(3.0),
                    long: None,
                },
            ])
        ));
        // D 11:00 UTC is in D's window and in D+1's.
        let both = d.latest_millis() - 3_600_000;
        assert!(both >= next.earliest_millis());
        assert_eq!(book.cost_at("m", &u, both), Some(p(3.0).cost(&u)));
        assert!(!book.insert_schedule(
            "m",
            Schedule::Steps(vec![
                PriceStep {
                    from: d,
                    price: p(3.0),
                    long: None,
                },
                PriceStep {
                    from: d,
                    price: p(2.0),
                    long: None,
                },
            ])
        ));
        assert_eq!(
            book.cost_at("m", &u, next.latest_millis()),
            Some(p(3.0).cost(&u)),
            "the refused schedule left the earlier one in place"
        );
    }

    /// A step on a row that has a long-prompt tier must name its own tier: a
    /// step with none would price every long prompt at the step's base rate.
    /// A tier given to a row after a schedule whose steps name none is
    /// refused, as the schedule would be in the other order; and an empty
    /// list of steps is not a schedule.
    #[test]
    fn a_tier_after_a_tierless_schedule_and_an_empty_schedule_are_refused() {
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd, 0.0, 0.0);
        let mut b = PriceBook::new().with("m", p(1.0));
        assert!(b.insert_schedule(
            "m",
            Schedule::Steps(vec![PriceStep {
                from: Day::new(2027, 1, 1),
                price: p(2.0),
                long: None,
            }]),
        ));
        let tier = LongContext {
            above_prompt_tokens: 200_000,
            price: p(4.0),
        };
        assert!(!b.insert_long_context("m", tier));
        assert_eq!(b.long_context("m"), None);
        assert!(!b.insert_schedule("m", Schedule::Steps(Vec::new())));
        assert!(matches!(b.schedule("m"), Some(Schedule::Steps(s)) if s.len() == 1));
    }

    #[test]
    fn a_step_that_would_drop_the_rows_long_tier_is_refused() {
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd, 0.0, 0.0);
        let d = Day::new(2027, 1, 1);
        let mut book = PriceBook::new().with("m", p(1.0));
        assert!(book.insert_long_context(
            "m",
            LongContext {
                above_prompt_tokens: 200_000,
                price: p(2.0),
            }
        ));
        assert!(!book.insert_schedule(
            "m",
            Schedule::Steps(vec![PriceStep {
                from: d,
                price: p(1.5),
                long: None,
            }])
        ));
        assert_eq!(book.schedule("m"), None);
        assert!(book.insert_schedule(
            "m",
            Schedule::Steps(vec![PriceStep {
                from: d,
                price: p(1.5),
                long: Some(LongContext {
                    above_prompt_tokens: 200_000,
                    price: p(3.0),
                }),
            }])
        ));
    }

    #[test]
    fn the_higher_of_two_floors_prefers_a_stated_one() {
        use CacheFloor::{NotStated, Tokens};
        assert_eq!(Tokens(2048).higher(Tokens(4096)), Tokens(4096));
        assert_eq!(Tokens(4096).higher(Tokens(2048)), Tokens(4096));
        assert_eq!(NotStated.higher(Tokens(512)), Tokens(512));
        assert_eq!(Tokens(512).higher(NotStated), Tokens(512));
        assert_eq!(NotStated.higher(NotStated), NotStated);
        assert_eq!(Tokens(512).tokens(), Some(512));
        assert_eq!(NotStated.tokens(), None);
    }

    fn sonnet() -> ModelPrice {
        // Illustrative rates ($/Mtok): input 3, output 15, cache read 0.3, write 3.75.
        ModelPrice::per_mtok_usd(3.0, 15.0, 0.30, 3.75)
    }

    #[test]
    fn cost_sums_all_four_token_kinds() {
        let price = sonnet();
        let usage = Usage {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            cache_read_tokens: 1_000_000,
            cache_write_tokens: 1_000_000,
            ..Default::default()
        };
        // 3 + 15 + 0.30 + 3.75 = 22.05 USD
        assert_eq!(price.cost(&usage), Microusd::from_usd(22.05));
    }

    /// tokenfuse#282, the INT-2 call of the 1.0 proving run: Claude Code
    /// through the gateway on claude-haiku-4-5, 10 input, 192 output and
    /// 140,373 cache-creation tokens, every one of them a 1-hour write.
    /// Anthropic bills a 1-hour cache write at 2x input (2.00 USD/Mtok on
    /// haiku), a 5-minute one at 1.25x (1.25): Claude Code's own figure for
    /// the call was 0.281716 USD; the gateway said 0.176436, the whole write
    /// priced at the 5-minute rate, 37 percent short.
    #[test]
    fn a_one_hour_cache_write_is_priced_at_the_one_hour_rate() {
        let haiku = ModelPrice::per_mtok_usd(1.00, 5.00, 0.10, 1.25);
        let usage = Usage {
            input_tokens: 10,
            output_tokens: 192,
            cache_write_tokens: 140_373,
            cache_write_1h_tokens: 140_373,
            ..Default::default()
        };
        // 10 x 1.00 + 192 x 5.00 + 140,373 x 2.00 per Mtok = 0.000010 + 0.000960 + 0.280746
        assert_eq!(haiku.cost(&usage), Microusd(281_716));
        let five_minute_only = Usage {
            cache_write_1h_tokens: 0,
            ..usage
        };
        assert_eq!(five_minute_only.cache_write_tokens, 140_373);
        // 140,373 x 1.25 + 10 x 1.00 + 192 x 5.00 per Mtok = 176,436.25 micro-USD.
        // Invariant 67 rounds the SUM once, toward over-charging: 176,436.25
        // ceils to 176,437, a figure the old per-part-floor code could never
        // produce (it floored this same part alone to 176,436 and lost the
        // 0.25). This is the one pre-existing exact-value assertion in this
        // file whose number changes under the fix; every other one in this
        // module lands on a whole micro-USD already and is unaffected.
        assert_eq!(haiku.cost(&five_minute_only), Microusd(176_437));
    }

    /// The total stays the total: `cache_write_tokens` counts every written
    /// token and `cache_write_1h_tokens` names the subset of it on the longer
    /// TTL, so a mixed write prices each part at its own rate and nothing is
    /// counted twice.
    #[test]
    fn a_mixed_cache_write_prices_each_ttl_once() {
        let haiku = ModelPrice::per_mtok_usd(1.00, 5.00, 0.10, 1.25);
        let usage = Usage {
            cache_write_tokens: 1_000_000,
            cache_write_1h_tokens: 400_000,
            ..Default::default()
        };
        // 600,000 x 1.25 + 400,000 x 2.00 per Mtok = 0.75 + 0.80
        assert_eq!(haiku.cost(&usage), Microusd::from_usd(1.55));
    }

    /// A 1-hour subset larger than the total is a provider bug; it prices in
    /// the over-charging direction (all of it at the 1-hour rate, nothing
    /// negative), the ADR-8 rule for anything the gateway cannot make sense of.
    #[test]
    fn a_one_hour_subset_past_the_total_never_prices_negative() {
        let haiku = ModelPrice::per_mtok_usd(1.00, 5.00, 0.10, 1.25);
        let usage = Usage {
            cache_write_tokens: 100_000,
            cache_write_1h_tokens: 150_000,
            ..Default::default()
        };
        assert_eq!(haiku.cost(&usage), Microusd::from_usd(0.30));
    }

    /// The 1-hour rate is 1.6x the 5-minute one by default, which is exactly
    /// Anthropic's published ratio (1.25x input against 2x input) for every
    /// model in the book; a book entry may still name its own.
    #[test]
    fn the_one_hour_write_rate_defaults_to_anthropics_ratio_and_can_be_named() {
        let haiku = ModelPrice::per_mtok_usd(1.00, 5.00, 0.10, 1.25);
        assert_eq!(haiku.cache_write_1h_per_mtok, Microusd::from_usd(2.00));
        let sonnet = ModelPrice::per_mtok_usd(3.00, 15.00, 0.30, 3.75);
        assert_eq!(sonnet.cache_write_1h_per_mtok, Microusd::from_usd(6.00));
        let named = haiku.with_cache_write_1h_usd(9.99);
        assert_eq!(named.cache_write_1h_per_mtok, Microusd::from_usd(9.99));
        assert_eq!(named.cache_write_per_mtok, Microusd::from_usd(1.25));
    }

    /// A usage whose only nonzero count is the 1-hour subset still carries
    /// priced tokens (a provider that reported the subset and not the total
    /// would otherwise settle on the estimate as if it had reported nothing).
    #[test]
    fn a_one_hour_only_usage_carries_priced_tokens() {
        let usage = Usage {
            cache_write_1h_tokens: 5,
            ..Default::default()
        };
        assert!(usage.carries_priced_tokens());
    }

    #[test]
    fn cache_is_priced_separately_from_input() {
        let price = sonnet();
        let cached = Usage {
            cache_read_tokens: 1_000_000,
            ..Default::default()
        };
        let fresh = Usage {
            input_tokens: 1_000_000,
            ..Default::default()
        };
        // Cache read must be an order of magnitude cheaper than fresh input.
        assert!(price.cost(&cached) < price.cost(&fresh));
        assert_eq!(price.cost(&cached), Microusd::from_usd(0.30));
    }

    #[test]
    fn large_token_counts_do_not_overflow() {
        let price = ModelPrice::per_mtok_usd(15.0, 75.0, 0.0, 0.0);
        let usage = Usage {
            input_tokens: 5_000_000_000,
            ..Default::default()
        };
        // 5e9 tokens * $15/Mtok = $75,000
        assert_eq!(price.cost(&usage), Microusd::from_usd(75_000.0));
    }

    #[test]
    fn unknown_model_uses_fallback_when_set() {
        let book = PriceBook::new()
            .with("known", sonnet())
            .with_fallback(ModelPrice::per_mtok_usd(15.0, 75.0, 1.5, 18.75));
        assert!(book.is_known("known"));
        assert!(!book.is_known("mystery-model"));
        assert!(book.price("mystery-model").is_some());
    }

    #[test]
    fn unknown_model_without_fallback_is_none() {
        let book = PriceBook::new().with("known", sonnet());
        assert!(book.price("mystery-model").is_none());
    }

    /// I1: `tool_calls` is an observed metric, not a priced dimension - a
    /// response with many tool calls but the same token counts must cost
    /// exactly the same as one with none.
    #[test]
    fn tool_calls_does_not_affect_cost() {
        let price = sonnet();
        let no_tools = Usage {
            input_tokens: 1_000,
            output_tokens: 500,
            tool_calls: Some(0),
            ..Default::default()
        };
        let many_tools = Usage {
            input_tokens: 1_000,
            output_tokens: 500,
            tool_calls: Some(7),
            ..Default::default()
        };
        assert_eq!(price.cost(&no_tools), price.cost(&many_tools));
    }

    #[test]
    fn a_cost_is_never_negative_however_many_tokens_are_claimed() {
        let p = sonnet();
        for tokens in [1e17 as u64, 1e18 as u64, u64::MAX / 2, u64::MAX] {
            let usage = Usage {
                output_tokens: tokens,
                ..Default::default()
            };
            let c = p.cost(&usage);
            assert!(
                c.0 >= 0,
                "output_tokens={tokens} priced at {} micro-usd: a negative cost \
                 passes every budget check there is",
                c.0
            );
        }
    }

    #[test]
    fn an_unpayable_request_saturates_at_the_top_rather_than_wrapping_to_the_bottom() {
        let p = sonnet();
        let huge = Usage {
            output_tokens: u64::MAX,
            ..Default::default()
        };
        let ordinary = Usage {
            output_tokens: 1_000_000,
            ..Default::default()
        };
        assert!(
            p.cost(&huge).0 > p.cost(&ordinary).0,
            "the most expensive request must not be the cheapest"
        );
        assert_eq!(
            p.cost(&huge).0,
            i64::MAX,
            "saturating, not merely non-negative"
        );
    }

    #[test]
    fn every_token_field_saturates_and_the_sum_of_four_maxima_does_not_wrap() {
        let p = sonnet();
        let all = Usage {
            input_tokens: u64::MAX,
            output_tokens: u64::MAX,
            cache_read_tokens: u64::MAX,
            cache_write_tokens: u64::MAX,
            cache_write_1h_tokens: u64::MAX,
            ..Default::default()
        };
        assert_eq!(p.cost(&all).0, i64::MAX);
    }

    #[test]
    fn ordinary_prices_are_exactly_what_they_always_were() {
        // The fix must not move a single real figure. These are the numbers the
        // existing tests in this module already assert, restated here so a future
        // saturating-arithmetic change cannot quietly round them.
        let p = sonnet();
        let u = Usage {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            ..Default::default()
        };
        assert_eq!(p.cost(&u).0, 3_000_000 + 15_000_000);
    }

    /// Every field of `ModelPrice` is `pub`, so a misconfigured negative rate
    /// is constructible on the public surface without going through
    /// `per_mtok_usd`. Without the `clamp(0, ..)` lower bound in `cost`, that
    /// negative rate would produce a negative cost by a second route, the same
    /// failure this fix closes for an overflowing token count.
    #[test]
    fn a_negative_rate_never_produces_a_negative_cost() {
        let p = ModelPrice {
            input_per_mtok: Microusd(-5_000_000),
            output_per_mtok: Microusd(0),
            cache_read_per_mtok: Microusd(0),
            cache_write_per_mtok: Microusd(0),
            cache_write_1h_per_mtok: Microusd(0),
        };
        let usage = Usage {
            input_tokens: 1_000_000,
            ..Default::default()
        };
        assert_eq!(
            p.cost(&usage).0,
            0,
            "a negative rate must clamp to zero, not produce a negative cost"
        );
    }

    // -- invariant 67: the sum rounds once, toward over-charging ------------
    //
    // Defect measured 2026-09-27 on a live cluster: a real `gpt-4o-mini` call,
    // prompt_tokens 13, completion_tokens 2, was answered
    // `x-fuse-cost-usd: 0.000002` (2 micro-USD). The price book prices
    // gpt-4o-mini at $0.15/$0.60 per Mtok, so the exact cost is
    // 13 x 0.15 + 2 x 0.60 = 1.95 + 1.20 = 3.15 micro-USD, which any honest
    // rounding rule must not answer with less than 4. `ModelPrice::cost`
    // floored each of up to five parts separately before summing them, so a
    // call could lose up to just under one micro-USD per part - the safe
    // direction is named in this function's own doc as over-charging, and
    // flooring is the opposite of that, systematically.

    /// The exact case from the live measurement. Red against the unfixed
    /// per-part-floor code, which prices this call at 2 micro-USD
    /// (floor(1.95) + floor(1.20) = 1 + 1): `left: 4 right: 2`.
    #[test]
    fn the_measured_gpt_4o_mini_call_ceils_to_four_micro_usd_not_two() {
        let gpt_4o_mini = ModelPrice::per_mtok_usd(0.15, 0.60, 0.075, 0.15);
        let usage = Usage {
            input_tokens: 13,
            output_tokens: 2,
            ..Default::default()
        };
        // 13 x 150,000 + 2 x 600,000 = 1,950,000 + 1,200,000 = 3,150,000
        // (micro-USD, still x1e6): 3.15 micro-USD, which must ceil to 4, not
        // floor (or floor-per-part) to 2 or 3.
        assert_eq!(
            gpt_4o_mini.cost(&usage).0,
            4,
            "13 in / 2 out on gpt-4o-mini: 3.15 micro-USD must round up to 4"
        );
    }

    /// A guard, in the sense invariant 66 already uses the word: a call whose
    /// every part divides `1_000_000` exactly has nothing to round, and a
    /// wrong rounding rule that only ever adds could still pass this one by
    /// accident. It holds under the unfixed code too (both are floors of an
    /// already-whole number), and it stays here so a later change cannot
    /// start rounding a call that never needed it without this catching it.
    #[test]
    fn a_call_whose_every_part_divides_exactly_rounds_nothing() {
        let price = ModelPrice::per_mtok_usd(3.0, 15.0, 0.30, 3.75);
        let usage = Usage {
            input_tokens: 2_000_000,
            output_tokens: 1_000_000,
            cache_read_tokens: 500_000,
            cache_write_tokens: 400_000,
            ..Default::default()
        };
        // 2,000,000 x 3.00 + 1,000,000 x 15.00 + 500,000 x 0.30 + 400,000 x 3.75
        //   = 6.00 + 15.00 + 0.15 + 1.50 = 22.65 USD, exactly, per part and
        // as a sum: nothing here has a fractional micro-USD to round away.
        assert_eq!(price.cost(&usage), Microusd::from_usd(22.65));
    }

    /// Two parts that are each fractional on their own can still sum to a
    /// whole micro-USD, and rounding must happen on the SUM, once, or this
    /// case is priced wrong in both directions: ceiling each part before
    /// summing over-charges (a mutant this test is designed to catch), and
    /// the original per-part floor under-charges. Each part here is exactly
    /// half a micro-USD (500,000 of the 1,000,000 a Mtok-price is scaled by),
    /// so flooring each part alone (the original defect) prices the call at
    /// 0, ceiling each part alone (a plausible wrong fix) prices it at 2, and
    /// rounding the 1,000,000 (one whole micro-USD) sum once is the only rule
    /// that lands on the true answer, 1.
    #[test]
    fn two_inexact_parts_that_sum_to_a_whole_micro_usd_round_only_once() {
        let price = ModelPrice {
            input_per_mtok: Microusd(500_000),
            output_per_mtok: Microusd(500_000),
            cache_read_per_mtok: Microusd(0),
            cache_write_per_mtok: Microusd(0),
            cache_write_1h_per_mtok: Microusd(0),
        };
        let usage = Usage {
            input_tokens: 1,
            output_tokens: 1,
            ..Default::default()
        };
        // input: 1 x 500,000 = 500,000 (0.5 micro-USD alone); output the same.
        // Summed raw: 1,000,000, which is exactly 1 micro-USD - a whole
        // number that per-part rounding, in either direction, cannot see.
        assert_eq!(
            price.cost(&usage).0,
            1,
            "two half-micro-USD parts sum to exactly one whole micro-USD; \
             rounding must happen on the sum, not on each part"
        );
    }

    /// Every one of the five priced parts contributes a distinct, mutually
    /// prime-ish amount, so dropping any single one from the sum changes the
    /// total - the mutant this test exists to catch (`saturating_add` of one
    /// term quietly deleted, or one term's price zeroed by a copy/paste slip).
    #[test]
    fn every_one_of_the_five_priced_parts_is_summed() {
        let price = ModelPrice::per_mtok_usd(3.0, 15.0, 0.30, 3.75);
        let full = Usage {
            input_tokens: 17,
            output_tokens: 29,
            cache_read_tokens: 41,
            cache_write_tokens: 53,
            cache_write_1h_tokens: 11,
            ..Default::default()
        };
        let total = price.cost(&full).0;
        for (name, tweaked) in [
            (
                "input",
                Usage {
                    input_tokens: 0,
                    ..full
                },
            ),
            (
                "output",
                Usage {
                    output_tokens: 0,
                    ..full
                },
            ),
            (
                "cache_read",
                Usage {
                    cache_read_tokens: 0,
                    ..full
                },
            ),
            (
                "cache_write (five-minute remainder)",
                Usage {
                    cache_write_tokens: full.cache_write_1h_tokens,
                    ..full
                },
            ),
            (
                "cache_write_1h",
                Usage {
                    cache_write_1h_tokens: 0,
                    ..full
                },
            ),
        ] {
            let dropped = price.cost(&tweaked).0;
            assert_ne!(
                dropped, total,
                "zeroing the {name} part must change the total; it did not, \
                 so that part is not reaching the sum"
            );
        }
    }

    /// A large but non-saturating case, chosen so every one of the five raw
    /// numerators (`tokens * price`, before dividing by `1_000_000`) is
    /// itself in the tens of trillions: summing five such numerators in
    /// `i128` before dividing is nowhere near overflowing `i128` (whose
    /// range is roughly 1.7e38), but it is a wider intermediate than the old
    /// code ever built (which divided each part down to at most `i64::MAX`
    /// before summing four already-small `i64`s). This pins that the wider
    /// intermediate still lands on the exact figure a `u128` reference
    /// computation gives, with no overflow, no panic, and no saturation
    /// clipping a number nowhere near the ceiling.
    #[test]
    fn a_large_multi_part_case_sums_exactly_with_no_overflow() {
        let price = ModelPrice::per_mtok_usd(3.0, 15.0, 0.30, 3.75);
        let usage = Usage {
            input_tokens: 10_000_000_000,
            output_tokens: 20_000_000_000,
            cache_read_tokens: 30_000_000_000,
            cache_write_tokens: 40_000_000_000,
            cache_write_1h_tokens: 15_000_000_000,
            ..Default::default()
        };
        // Reference computed independently in u128, not by re-deriving the
        // production formula: each token count times its Mtok price, summed,
        // divided by 1_000_000 with a manual ceiling.
        let five_minute = usage.cache_write_tokens - usage.cache_write_1h_tokens;
        let numerator: u128 = u128::from(usage.input_tokens) * 3_000_000
            + u128::from(usage.output_tokens) * 15_000_000
            + u128::from(usage.cache_read_tokens) * 300_000
            + u128::from(five_minute) * 3_750_000
            + u128::from(usage.cache_write_1h_tokens) * 6_000_000;
        let (q, r) = (numerator / 1_000_000, numerator % 1_000_000);
        let expected = if r > 0 { q + 1 } else { q };
        assert!(
            expected < i64::MAX as u128,
            "test setup error: this case is meant to be large but non-saturating"
        );
        assert_eq!(price.cost(&usage).0 as u128, expected);
    }

    // -- invariant 99: a prompt-length tier ---------------------------------
    //
    // A test book written out here, not the shipped one: base 1 / 5 / 0.10 /
    // 1.25, long 2 / 10 / 0.20 / 2.50 above 100,000 prompt tokens.
    fn tiered() -> PriceBook {
        let base = ModelPrice {
            input_per_mtok: Microusd(1_000_000),
            output_per_mtok: Microusd(5_000_000),
            cache_read_per_mtok: Microusd(100_000),
            cache_write_per_mtok: Microusd(1_250_000),
            cache_write_1h_per_mtok: Microusd(2_000_000),
        };
        let long = ModelPrice {
            input_per_mtok: Microusd(2_000_000),
            output_per_mtok: Microusd(10_000_000),
            cache_read_per_mtok: Microusd(200_000),
            cache_write_per_mtok: Microusd(2_500_000),
            cache_write_1h_per_mtok: Microusd(4_000_000),
        };
        PriceBook::new()
            .with("m", base)
            .with_long_context("m", 100_000, long)
            .with_fallback(ModelPrice::per_mtok_usd(15.0, 75.0, 1.5, 18.75))
    }

    /// 100,000 input tokens is "up to 100,000": the base rate, 100,000 x 1 =
    /// 100,000 micro-USD. 100,001 is over: 100,001 x 2 = 200,002.
    #[test]
    fn a_prompt_at_the_threshold_is_base_and_one_token_over_is_long() {
        let book = tiered();
        let at = Usage {
            input_tokens: 100_000,
            ..Default::default()
        };
        let over = Usage {
            input_tokens: 100_001,
            ..Default::default()
        };
        assert_eq!(book.cost("m", &at), Some(Microusd(100_000)));
        assert_eq!(book.cost("m", &over), Some(Microusd(200_002)));
        // `price` stays the base rate whatever the prompt; it is not the
        // tier-aware path.
        assert_eq!(book.price("m").unwrap().input_per_mtok, Microusd(1_000_000));
    }

    /// 40,000 input + 40,000 cache read + 20,001 cache write = 100,001, over
    /// the line, though no single part is: 40,000 x 2 + 40,000 x 0.20 +
    /// 20,001 x 2.50 = 80,000 + 8,000 + 50,002.5 = 138,002.5, ceiled to
    /// 138,003. At the base rate it would be 40,000 + 4,000 + 25,001.25 =
    /// 69,002 (ceiled).
    #[test]
    fn cache_reads_and_writes_count_toward_the_prompt() {
        let book = tiered();
        let usage = Usage {
            input_tokens: 40_000,
            cache_read_tokens: 40_000,
            cache_write_tokens: 20_001,
            ..Default::default()
        };
        assert_eq!(usage.prompt_tokens(), 100_001);
        assert_eq!(book.cost("m", &usage), Some(Microusd(138_003)));
        // The 1-hour subset is inside the write total and not counted twice.
        let with_1h = Usage {
            cache_write_1h_tokens: 20_001,
            ..usage
        };
        assert_eq!(with_1h.prompt_tokens(), 100_001);
    }

    /// Over the line, output is priced at the long rate too: 100,001 x 2 +
    /// 1,000 x 10 = 200,002 + 10,000 = 210,002. Input alone at the long rate
    /// would be 200,002 + 5,000 = 205,002.
    #[test]
    fn the_long_rate_prices_every_part_including_output() {
        let book = tiered();
        let usage = Usage {
            input_tokens: 100_001,
            output_tokens: 1_000,
            ..Default::default()
        };
        assert_eq!(book.cost("m", &usage), Some(Microusd(210_002)));
        // A long OUTPUT does not move a short prompt: 10 x 1 + 500,000 x 5.
        let long_answer = Usage {
            input_tokens: 10,
            output_tokens: 500_000,
            ..Default::default()
        };
        assert_eq!(book.cost("m", &long_answer), Some(Microusd(2_500_010)));
    }

    /// A model with no row has no tier and prices at the fallback at any
    /// length; a tier for a model with no row is not kept.
    #[test]
    fn an_unknown_model_has_no_tier() {
        let mut book = tiered();
        let long = Usage {
            input_tokens: 1_000_000,
            ..Default::default()
        };
        assert!(book.long_context("unknown").is_none());
        assert_eq!(book.cost("unknown", &long), Some(Microusd(15_000_000)));
        let kept = book.insert_long_context(
            "unknown",
            LongContext {
                above_prompt_tokens: 1,
                price: ModelPrice::per_mtok_usd(0.0, 0.0, 0.0, 0.0),
            },
        );
        assert!(!kept);
        assert_eq!(book.cost("unknown", &long), Some(Microusd(15_000_000)));
    }

    /// A row inserted after the tier is the whole price: the tier is dropped.
    #[test]
    fn a_row_inserted_after_a_tier_drops_the_tier() {
        let mut book = tiered();
        book.insert("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.30, 3.75));
        assert!(book.long_context("m").is_none());
        let long = Usage {
            input_tokens: 200_000,
            ..Default::default()
        };
        assert_eq!(book.cost("m", &long), Some(Microusd(600_000)));
        assert!(book.long_context_entries().is_empty());
    }

    /// A seeded sweep over prompt sizes around the line: the cost is always
    /// the base cost at or below it and the long cost above, and never less
    /// than the base cost.
    #[test]
    fn the_tier_is_chosen_by_the_prompt_alone_across_a_sweep() {
        let book = tiered();
        let base = book.price("m").unwrap();
        let long = book.long_context("m").unwrap().price;
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..200 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let usage = Usage {
                input_tokens: x % 120_000,
                cache_read_tokens: (x >> 20) % 30_000,
                cache_write_tokens: (x >> 40) % 30_000,
                output_tokens: (x >> 8) % 5_000,
                ..Default::default()
            };
            let want = if usage.prompt_tokens() > 100_000 {
                long.cost(&usage)
            } else {
                base.cost(&usage)
            };
            assert_eq!(book.cost("m", &usage), Some(want), "{usage:?}");
            assert!(want >= base.cost(&usage));
        }
    }

    /// `rate_at` is the rate `cost_at` bills at: over a book with dated
    /// steps (windows overlapping), a long-prompt tier, reroutes before, in
    /// and after their window, a cycle and an unpriced target, the cost of a
    /// usage at the rate answered is `cost_at`'s at every instant swept, and
    /// the own rate is `own_cost_at`'s.
    #[test]
    fn rate_at_bills_what_cost_at_charges() {
        let p = |i: f64, o: f64, r: f64, w: f64| ModelPrice::per_mtok_usd(i, o, r, w);
        let (d1, d2, d3) = (
            Day::new(2027, 1, 1),
            Day::new(2027, 1, 2),
            Day::new(2027, 3, 1),
        );
        let mut book = PriceBook::new()
            .with("new", p(1.0, 5.0, 0.1, 1.25))
            .with("old", p(3.0, 2.0, 0.3, 3.75))
            .with("a", p(2.0, 2.0, 0.2, 2.0))
            .with("b", p(4.0, 1.0, 0.4, 4.0))
            .with("lost", p(6.0, 6.0, 0.6, 6.0))
            .with_long_context("new", 50_000, p(2.0, 10.0, 0.2, 2.5));
        assert!(book.insert_schedule(
            "new",
            Schedule::Steps(vec![
                PriceStep {
                    from: d1,
                    price: p(1.5, 4.0, 0.15, 1.5),
                    long: Some(LongContext {
                        above_prompt_tokens: 50_000,
                        price: p(3.0, 8.0, 0.3, 3.0),
                    }),
                },
                PriceStep {
                    from: d2,
                    price: p(0.5, 9.0, 0.05, 0.5),
                    long: Some(LongContext {
                        above_prompt_tokens: 50_000,
                        price: p(1.0, 18.0, 0.1, 1.0),
                    }),
                },
            ])
        ));
        let retires = |to: &str, on: Option<Day>| {
            Lifecycle::Retires(Retirement {
                on,
                then: AfterRetirement::ServedBy(to.to_string()),
                replacement: None,
            })
        };
        assert!(book.insert_lifecycle("old", retires("new", Some(d3))));
        assert!(book.insert_lifecycle("a", retires("b", Some(d1))));
        assert!(book.insert_lifecycle("b", retires("a", Some(d1))));
        assert!(book.insert_lifecycle("lost", retires("nobody", None)));
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let instants = [
            0,
            d1.earliest_millis() - 1,
            d1.earliest_millis(),
            d2.earliest_millis(),
            d1.latest_millis() - 1,
            d1.latest_millis(),
            d2.latest_millis(),
            d3.earliest_millis(),
            d3.latest_millis() - 1,
            d3.latest_millis(),
            i64::MAX,
        ];
        for _ in 0..200 {
            let usage = Usage {
                input_tokens: next() % 80_000,
                output_tokens: next() % 20_000,
                cache_read_tokens: next() % 20_000,
                cache_write_tokens: next() % 10_000,
                ..Default::default()
            };
            for model in ["new", "old", "a", "b", "lost", "unknown"] {
                for &t in &instants {
                    assert_eq!(
                        book.rate_at(model, &usage, t).map(|r| r.cost(&usage)),
                        book.cost_at(model, &usage, t),
                        "{model} at {t} for {usage:?}"
                    );
                    assert_eq!(
                        book.own_rate_at(model, &usage, t).map(|r| r.cost(&usage)),
                        book.own_cost_at(model, &usage, t),
                        "{model} own at {t} for {usage:?}"
                    );
                }
            }
        }
        // The rerouted id is priced as what serves it: after its window the
        // rate is `new`'s own on that day, the second step's.
        let short = Usage {
            input_tokens: 1_000,
            ..Usage::default()
        };
        assert_eq!(
            book.rate_at("old", &short, d3.latest_millis()),
            Some(p(0.5, 9.0, 0.05, 0.5))
        );
        assert_eq!(book.rate_at("old", &short, 0), Some(p(3.0, 2.0, 0.3, 3.75)));
    }

    /// A list price is one figure per id, instant and prompt tier: inside a
    /// step's window two calls that differ only in their mix of input and
    /// output are charged at two rates, and the list names one, the dearer side
    /// of each column. Outside every window it is the charged rate.
    #[test]
    fn a_list_rate_is_one_rate_for_every_call_of_an_instant() {
        let p = |i: f64, o: f64, r: f64, w: f64| ModelPrice::per_mtok_usd(i, o, r, w);
        let day = Day::new(2027, 1, 1);
        let mut book = PriceBook::new().with("m", p(1.0, 9.0, 0.1, 1.25));
        assert!(book.insert_schedule(
            "m",
            Schedule::Steps(vec![PriceStep {
                from: day,
                price: p(3.0, 4.0, 0.05, 2.0),
                long: None,
            }])
        ));
        let asks = Usage {
            input_tokens: 1_000,
            ..Usage::default()
        };
        let answers = Usage {
            output_tokens: 1_000,
            ..Usage::default()
        };
        let inside = day.earliest_millis();
        assert_ne!(
            book.rate_at("m", &asks, inside),
            book.rate_at("m", &answers, inside),
            "the charge depends on the call"
        );
        let dearer = ModelPrice {
            input_per_mtok: Microusd(3_000_000),
            output_per_mtok: Microusd(9_000_000),
            cache_read_per_mtok: Microusd(100_000),
            cache_write_per_mtok: Microusd(2_000_000),
            cache_write_1h_per_mtok: p(3.0, 4.0, 0.05, 2.0)
                .cache_write_1h_per_mtok
                .max(p(1.0, 9.0, 0.1, 1.25).cache_write_1h_per_mtok),
        };
        for usage in [&asks, &answers] {
            assert_eq!(book.list_rate_at("m", usage, inside), Some(dearer));
            for outside in [inside - 1, day.latest_millis()] {
                assert_eq!(
                    book.list_rate_at("m", usage, outside),
                    book.rate_at("m", usage, outside)
                );
            }
        }
    }
}
