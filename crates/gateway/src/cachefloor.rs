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
//! A padded prefix is cached only while the platform keeps it, so whether a
//! call would read it or write it depends on how long ago the workload last
//! called. The report reads that from the trace: within a workload, sorted by
//! `ts_millis`, a call that follows the previous call by less than the
//! platform's cache lifetime ([`cache_ttl`]) would READ the padded prefix,
//! and any other call (the first, and every call after a pause at least that
//! long) would WRITE it. For a call whose prompt `L` is below the floor `F`:
//!
//! - today it costs what its counters say: input at the input rate, cache
//!   reads at the cached rate, cache writes at the write rate (the 1-hour
//!   subset at the 1-hour rate, as `ModelPrice::cost` prices it), because a
//!   call below the book's floor may still have been cached by a platform
//!   whose floor was lower when it ran;
//! - padded, a read costs `F x cache_read + D x input` and a write costs
//!   `F x cache_write + D x input`, where `D` is the dynamic tail that stays
//!   uncached (`--dynamic-tokens`, default 0, capped at `L`). The write is
//!   the default (5-minute) write: 1.25x input on Claude and GPT-5.6 and
//!   later, the input rate where the vendor charges no write fee (Gemini).
//!
//! The saving is today's cost less the padded cost, summed with its sign over
//! the workload's calls below the floor. A dense workload reads on nearly
//! every call and saves nearly `L x input - F x cache_read` a call; a sparse
//! one writes on every call and padding costs more than it saves, which the
//! report shows as a negative figure and "padding does not pay". The sum over
//! the trace's window is scaled to 365 days; the window is the span from the
//! first call to the last rounded UP to whole days, at least one, and that
//! same number is printed. A periodic workload seen over few periods is
//! overstated by up to N/(N-1). A vendor's cache storage fee is not counted.
//! Cost metering itself does not change: the provider bills what it bills,
//! and the gateway settles what the provider reports.
//!
//! The lifetimes are assumptions, printed with every workload: Claude on the
//! Claude API, on Bedrock and through OpenRouter 5 minutes (refreshed by each
//! read), OpenAI 30 minutes, and Gemini and every other platform 5 minutes.
//! `@claude` 2026-12-09: the Claude, Bedrock and OpenAI lifetimes are a review
//! of this report's first version, made that day; the vendors' pages could not
//! be opened from the machine that wrote it. Gemini's implicit cache names no
//! lifetime the review could quote, so it takes the shortest one here: a
//! shorter lifetime grants fewer reads, so the figure can only be understated.
//! A workload's calls are judged against its own previous call only, though a
//! platform's cache is shared by every caller sending the same prefix: that
//! too can only understate the reads.
//!
//! A row whose cached rate is zero (an operator's price row) cannot price a
//! read: its calls are counted as unpriced and add nothing to the figure.
//! A floor is the one the book holds today: calls made before a vendor moved
//! it (`gemini-2.5-pro` on the Gemini API was 2,048 until 2026-12-01) are
//! judged by today's.

use std::collections::BTreeMap;

use serde::Serialize;
use tokenfuse_core::{CacheFloor, Microusd, PriceBook};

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

/// One workload: a key, an agent and a model.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub key_id: String,
    pub agent_id: String,
    pub model: String,
    /// The floor in tokens; `None` when the vendor names none or the book
    /// has no row for the model, and then nothing is judged.
    pub floor_tokens: Option<u32>,
    /// The cache lifetime the reads and writes were judged by.
    pub cache_ttl: CacheTtl,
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
    /// What padding to the floor would have saved over the trace's window,
    /// with its sign: negative when padding costs more than it saves.
    pub window_saving_microusd: i64,
    /// The same, scaled to a year.
    pub yearly_saving_microusd: i64,
    /// The yearly figure is above zero.
    pub padding_pays: bool,
    /// Half or more of the workload's measured calls are below a stated floor.
    pub short_of_floor: bool,
}

/// The whole answer.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Report {
    /// The window the trace covers, rounded up to whole days, at least one:
    /// the number the yearly figures are scaled by.
    pub window_days: i64,
    /// The uncached tail assumed per call.
    pub dynamic_tokens: u64,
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
/// cached is not priced as if it were not.
fn saving_numerator(
    book: &PriceBook,
    c: &Call,
    floor: u32,
    dynamic: u64,
    reads: bool,
) -> Option<i128> {
    let p = book.price(&c.model)?;
    if p.cache_read_per_mtok.0 <= 0 {
        return None;
    }
    let n = |tokens: u64, rate: Microusd| (tokens as i128).saturating_mul(rate.0 as i128);
    let five_minute = c.cache_write_tokens.saturating_sub(c.cache_write_1h_tokens);
    let today = n(c.input_tokens, p.input_per_mtok)
        .saturating_add(n(c.cache_read_tokens, p.cache_read_per_mtok))
        .saturating_add(n(five_minute, p.cache_write_per_mtok))
        .saturating_add(n(c.cache_write_1h_tokens, p.cache_write_1h_per_mtok));
    let prefix_rate = if reads {
        p.cache_read_per_mtok
    } else {
        p.cache_write_per_mtok
    };
    let padded = n(floor as u64, prefix_rate)
        .saturating_add(n(dynamic.min(c.prompt_tokens()), p.input_per_mtok));
    Some(today.saturating_sub(padded))
}

/// A signed numerator to micro-USD, rounded down (toward the smaller saving).
fn to_microusd(n: i128) -> i64 {
    n.div_euclid(1_000_000)
        .clamp(i64::MIN as i128, i64::MAX as i128) as i64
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
    let days = (span / DAY_MILLIS + i64::from(span % DAY_MILLIS != 0)).max(1);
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
            let floor_tokens = book.cache_floor(&model).and_then(CacheFloor::tokens);
            let ttl = cache_ttl(&model);
            let ttl_millis = (ttl.seconds as i64).saturating_mul(1_000);
            let (mut unmeasured, mut prompt_sum, mut below) = (0u64, 0u128, 0u64);
            let (mut reads_n, mut unpriced, mut saving_num) = (0u64, 0u64, 0i128);
            let mut previous: Option<i64> = None;
            for c in &a.calls {
                // Any call of the workload, measured or not, keeps the
                // padded prefix alive for the next one.
                let reads = previous.is_some_and(|p| c.ts_millis.saturating_sub(p) < ttl_millis);
                previous = Some(c.ts_millis);
                if c.is_unmeasured() {
                    unmeasured += 1;
                    continue;
                }
                let prompt = c.prompt_tokens();
                prompt_sum += prompt as u128;
                if let Some(floor) = floor_tokens {
                    if prompt < floor as u64 {
                        below += 1;
                        match saving_numerator(book, c, floor, dynamic_tokens, reads) {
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
            let yearly_num = saving_num.saturating_mul(YEAR_DAYS as i128) / days as i128;
            let measured = calls_n - unmeasured;
            let per = |n: u128| {
                if measured == 0 {
                    0
                } else {
                    n / measured as u128
                }
            };
            let yearly = to_microusd(yearly_num);
            Finding {
                floor_tokens,
                cache_ttl: ttl,
                calls: calls_n,
                unmeasured_calls: unmeasured,
                mean_prompt_tokens: per(prompt_sum).min(u64::MAX as u128) as u64,
                below_floor_calls: below,
                below_floor_permille: per(below as u128 * 1000) as u32,
                would_read_calls: reads_n,
                unpriced_calls: unpriced,
                window_saving_microusd: to_microusd(saving_num),
                yearly_saving_microusd: yearly,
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

/// The report as JSON, with every character that can hide or reorder text
/// on a terminal escaped as `\uXXXX`: serde escapes only U+0000..U+001F, so
/// a C1 control (U+009B opens an escape sequence on many terminals) or a
/// bidirectional override in an agent id or a model name would otherwise
/// reach the operator's terminal raw. Such characters occur only inside JSON
/// strings (the structure is ASCII), so escaping them keeps the document
/// valid and the ids it carries unchanged.
pub fn to_json(report: &Report) -> Result<String, serde_json::Error> {
    let raw = serde_json::to_string_pretty(report)?;
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if is_hiding(c) && !c.is_ascii() {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

/// A control, bidirectional, zero-width or line-separating character.
fn is_hiding(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}' | '\u{2060}' | '\u{feff}' | '\u{2028}' | '\u{2029}'
        )
        || ('\u{200b}'..='\u{200f}').contains(&c)
        || ('\u{202a}'..='\u{202e}').contains(&c)
        || ('\u{2066}'..='\u{2069}').contains(&c)
}

/// The longest key, agent or model id the table prints in full.
const MAX_SHOWN: usize = 128;

/// A caller-chosen id as the table prints it: a control, bidirectional or
/// zero-width character becomes `?`, so an agent id or model name cannot
/// write escape sequences to the operator's terminal, and a long one is cut
/// at [`MAX_SHOWN`] characters and marked. The JSON form carries the id as
/// sent, escaped by the encoder.
fn shown(id: &str) -> String {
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
        "TokenFuse cache floor, from {dir}: {} day window, {} uncached tokens per call assumed\n",
        r.window_days, r.dynamic_tokens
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
        s.push_str(&format!(
            "  {} key={} agent={} model={} floor={} ttl={}s calls={} unmeasured={} mean_prompt={} below={}.{}% would_read={}/{} yearly={}{}\n",
            if f.short_of_floor { "SHORT" } else { "ok   " },
            shown(&f.key_id),
            shown(&f.agent_id),
            shown(&f.model),
            floor,
            f.cache_ttl.seconds,
            f.calls,
            f.unmeasured_calls,
            f.mean_prompt_tokens,
            f.below_floor_permille / 10,
            f.below_floor_permille % 10,
            f.would_read_calls,
            f.below_floor_calls,
            dollars(f.yearly_saving_microusd),
            verdict,
        ));
    }
    s.push_str(
        "  SHORT: half or more of the calls are below the floor, so their prefix is never cached.\n  \
         would_read: calls below the floor that follow the workload's previous call within the\n  \
         platform's cache lifetime (ttl), so a padded prefix would be read; the rest would write it.\n  \
         yearly: what padding the stable prefix to the floor saves a year, reads at the cached rate,\n  \
         writes at the write rate, the uncached tail at the input rate; negative when it costs more.\n",
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pricebook::default_price_book;
    use tokenfuse_core::ModelPrice;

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
    /// Padded, the first writes the prefix, 4,096 x 0.75 = 3,072 (saving
    /// -897), and the other 999 read it, 4,096 x 0.075 = 307.2 (saving 1,867.8
    /// each): 999 x 1,867.8 - 897 = 1,865,035.2 micro-USD for the window, and
    /// x 365 = 680,737,848 a year.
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
        assert_eq!(f.would_read_calls, 999);
        assert!(f.short_of_floor && f.padding_pays);
        assert_eq!(f.window_saving_microusd, 1_865_035);
        assert_eq!(f.yearly_saving_microusd, 680_737_848);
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
    /// 299.999 s reads, 300 s writes (Gemini's assumed 5 minutes).
    #[test]
    fn a_call_one_lifetime_after_the_last_writes_and_one_millisecond_sooner_reads() {
        let book = default_price_book();
        let reads = analyze(&stream(2, 299_999, "gemini-2.5-pro", 2_900), &book, 0);
        assert_eq!(reads.findings[0].would_read_calls, 1);
        let writes = analyze(&stream(2, 300_000, "gemini-2.5-pro", 2_900), &book, 0);
        assert_eq!(writes.findings[0].would_read_calls, 0);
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
    /// on a read and on a write. Ten calls at one instant: one writes, 2,175 -
    /// (3,072 + 375) = -1,272, nine read, 2,175 - (307.2 + 375) = 1,492.8 each:
    /// 12,163.2 for the window.
    #[test]
    fn the_dynamic_tail_is_paid_at_the_input_rate() {
        let calls: Vec<Call> = (0..10).map(|_| call(0, "gemini-2.5-pro", 2_900)).collect();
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
        let calls: Vec<Call> = (0..2).map(|_| call(0, "gemini-2.5-pro", 2_900)).collect();
        let r = analyze(&calls, &default_price_book(), 10_000);
        assert_eq!(r.findings[0].window_saving_microusd, -3_380);
        assert!(!r.findings[0].padding_pays);
    }

    /// A 100-token prompt on 3.8 Flash costs 75 micro-USD; padded to 4,096 it
    /// costs 307.2 even when read. Short of the floor, and padding costs more.
    #[test]
    fn padding_that_costs_more_than_it_saves_is_reported_as_not_paying() {
        let calls: Vec<Call> = (0..2).map(|_| call(0, "gemini-3.8-flash", 100)).collect();
        let r = analyze(&calls, &default_price_book(), 0);
        let f = &r.findings[0];
        assert!(f.short_of_floor);
        assert_eq!(f.would_read_calls, 1);
        assert!(f.yearly_saving_microusd < 0 && !f.padding_pays);
    }

    /// A window of ten days scales by 36.5: two calls a millisecond apart
    /// save 1,867.8 - 897 = 970.8, which is 35,434.2 a year, rounded down.
    #[test]
    fn the_window_is_scaled_to_a_year() {
        let r = analyze(
            &[
                call(0, "gemini-2.5-pro", 2_900),
                call(1, "gemini-2.5-pro", 2_900),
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
    /// above the floor keeps the prefix alive, so the first short call a
    /// second later reads it: 3,000 x 1.00 - 4,096 x 0.10 = 2,590.4 on
    /// Claude Haiku 4.5. The second, ten minutes later, writes it: 3,000 -
    /// 4,096 x 1.25 = -2,120. Only the two below the floor are priced: 470.4.
    #[test]
    fn a_workload_mixing_long_and_short_prompts_prices_only_the_short_ones() {
        let r = analyze(
            &[
                call(0, "claude-haiku-4-5", 9_000),
                call(1_000, "claude-haiku-4-5", 3_000),
                call(601_000, "claude-haiku-4-5", 3_000),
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
    /// Haiku 4.5. Two such calls at one instant: the padded write saves 4,250
    /// - 5,120 = -870, the read 4,250 - 409.6 = 3,840.4: 2,970.4.
    #[test]
    fn a_call_that_wrote_to_the_cache_is_priced_at_the_write_rate() {
        let mut c = call(0, "claude-haiku-4-5", 500);
        c.cache_write_tokens = 3_000;
        let r = analyze(&[c.clone(), c], &default_price_book(), 0);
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
        let r = analyze(&[c.clone(), c.clone()], &book, 0);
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
        other2.ts_millis = 1;
        let r = analyze(
            &[
                call(0, "gemini-2.5-pro", 2_900),
                call(1, "gemini-2.5-pro", 2_900),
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

    /// The JSON carries an id as sent, but a C1 control or a bidirectional
    /// override in it is escaped, so `--json` on a terminal writes neither.
    #[test]
    fn the_json_escapes_what_could_hide_text_and_keeps_the_id() {
        let id = "agent://x/\u{9b}2J\u{202e}evil\u{2028}\u{200b}";
        let mut c = call(0, "gemini-2.5-pro", 2_900);
        c.agent_id = id.into();
        c.model = "gemini-2.5-pro".into();
        let text = to_json(&analyze(&[c], &default_price_book(), 0)).unwrap();
        for raw in ['\u{9b}', '\u{202e}', '\u{2028}', '\u{200b}'] {
            assert!(
                !text.contains(raw),
                "{raw:?} reached the JSON raw: {text:?}"
            );
        }
        assert!(
            text.contains("\\u009b") && text.contains("\\u202e"),
            "{text}"
        );
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["findings"][0]["agent_id"], id);
    }

    #[test]
    fn the_table_names_a_short_workload_and_its_yearly_cost() {
        // Ten calls at one instant: one write, nine reads, 9 x 1,867.8 - 897 =
        // 15,913.2 for the day, 5,808,318 a year.
        let calls: Vec<Call> = (0..10).map(|_| call(0, "gemini-2.5-pro", 2_900)).collect();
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
