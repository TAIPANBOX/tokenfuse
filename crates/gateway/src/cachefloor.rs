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
//! For a call whose prompt `L` is below the floor `F`, the call costs what its
//! counters say today: `input x in + cache_read x read + cache_write x write`
//! (a call below the book's floor may still have been cached, by a platform
//! whose floor was lower when it ran). Padded so that its prefix reaches `F`
//! and is then read from the cache, it costs `F x read + D x in`, where `D` is the
//! dynamic tail that stays uncached (`--dynamic-tokens`, default 0, capped at
//! `L`). The saving is the difference, never below zero: where padding costs
//! more than it saves, the figure is zero and the workload is still reported
//! short of the floor. The sum over the trace's window is scaled to 365 days;
//! the window is the span from the first call to the last rounded UP to whole
//! days, at least one, and that same number is printed. A periodic workload
//! seen over few periods is overstated by up to N/(N-1) (two daily calls one
//! day apart read as two a day). It is the steady state: the
//! one cache write per cache lifetime that starts each cached prefix is not
//! counted, and neither is a vendor's cache storage fee. Cost metering itself
//! does not change: the provider bills what it bills, and the gateway settles
//! what the provider reports.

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
pub fn prompt_of(input: u64, cache_read: u64, cache_write: u64) -> u64 {
    input.saturating_add(cache_read).saturating_add(cache_write)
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
    /// What padding to the floor would have saved over the trace's window.
    pub window_saving_microusd: i64,
    /// The same, scaled to a year: the cost of leaving the workload short.
    pub yearly_saving_microusd: i64,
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
    /// Workloads, the costliest first.
    pub findings: Vec<Finding>,
}

#[derive(Default)]
struct Acc {
    calls: u64,
    unmeasured: u64,
    prompt_sum: u128,
    below: u64,
    /// Summed `tokens x price-per-Mtok` numerators, not yet divided.
    saving_num: i128,
}

/// What padding one below-floor call to `floor` saves, as a numerator in
/// micro-USD x 1,000,000; zero when padding costs more. Today's cost is read
/// from the call's own counters, so a call that was already cached is not
/// priced as if it were not.
fn saving_numerator(book: &PriceBook, c: &Call, floor: u32, dynamic: u64) -> i128 {
    let Some(p) = book.price(&c.model) else {
        return 0;
    };
    let input = p.input_per_mtok.0 as i128;
    let read = p.cache_read_per_mtok.0 as i128;
    let write = p.cache_write_per_mtok.0 as i128;
    let today = (c.input_tokens as i128)
        .saturating_mul(input)
        .saturating_add((c.cache_read_tokens as i128).saturating_mul(read))
        .saturating_add((c.cache_write_tokens as i128).saturating_mul(write));
    let padded = (floor as i128)
        .saturating_mul(read)
        .saturating_add((dynamic.min(c.prompt_tokens()) as i128).saturating_mul(input));
    today.saturating_sub(padded).max(0)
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
        let acc = groups
            .entry((c.key_id.clone(), c.agent_id.clone(), c.model.clone()))
            .or_default();
        acc.calls += 1;
        if c.is_unmeasured() {
            acc.unmeasured += 1;
            continue;
        }
        let prompt = c.prompt_tokens();
        acc.prompt_sum += prompt as u128;
        if let Some(CacheFloor::Tokens(floor)) = book.cache_floor(&c.model) {
            if prompt < floor as u64 {
                acc.below += 1;
                acc.saving_num =
                    acc.saving_num
                        .saturating_add(saving_numerator(book, c, floor, dynamic_tokens));
            }
        }
    }
    let to_microusd = |n: i128| -> i64 { (n / 1_000_000).clamp(0, i64::MAX as i128) as i64 };
    let mut findings: Vec<Finding> = groups
        .into_iter()
        .map(|((key_id, agent_id, model), a)| {
            let floor_tokens = book.cache_floor(&model).and_then(CacheFloor::tokens);
            let yearly_num = a.saving_num.saturating_mul(YEAR_DAYS as i128) / days as i128;
            let measured = a.calls - a.unmeasured;
            let per = |n: u128| {
                if measured == 0 {
                    0
                } else {
                    n / measured as u128
                }
            };
            Finding {
                floor_tokens,
                calls: a.calls,
                unmeasured_calls: a.unmeasured,
                mean_prompt_tokens: per(a.prompt_sum).min(u64::MAX as u128) as u64,
                below_floor_calls: a.below,
                below_floor_permille: per(a.below as u128 * 1000) as u32,
                window_saving_microusd: to_microusd(a.saving_num),
                yearly_saving_microusd: to_microusd(yearly_num),
                short_of_floor: floor_tokens.is_some() && a.below > 0 && a.below * 2 >= measured,
                key_id,
                agent_id,
                model,
            }
        })
        .collect();
    findings.sort_by(|a, b| {
        b.yearly_saving_microusd
            .cmp(&a.yearly_saving_microusd)
            .then_with(|| b.short_of_floor.cmp(&a.short_of_floor))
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
               input_tokens, cache_read_tokens, cache_write_tokens \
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
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    print!("{}", render(dir, &report));
    Ok(())
}

/// The longest key, agent or model id the table prints in full.
const MAX_SHOWN: usize = 128;

/// A caller-chosen id as the table prints it: a control, bidirectional or
/// zero-width character becomes `?`, so an agent id or model name cannot
/// write escape sequences to the operator's terminal, and a long one is cut
/// at [`MAX_SHOWN`] characters and marked. The JSON form carries the id as
/// sent, escaped by the encoder.
fn shown(id: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || c.is_whitespace()
            || matches!(c, '\u{061c}' | '\u{2060}' | '\u{feff}')
            || ('\u{200b}'..='\u{200f}').contains(&c)
            || ('\u{202a}'..='\u{202e}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c)
    };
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
        s.push_str(&format!(
            "  {} key={} agent={} model={} floor={} calls={} unmeasured={} mean_prompt={} below={}.{}% yearly={}\n",
            if f.short_of_floor { "SHORT" } else { "ok   " },
            shown(&f.key_id),
            shown(&f.agent_id),
            shown(&f.model),
            floor,
            f.calls,
            f.unmeasured_calls,
            f.mean_prompt_tokens,
            f.below_floor_permille / 10,
            f.below_floor_permille % 10,
            Microusd(f.yearly_saving_microusd),
        ));
    }
    s.push_str(
        "  SHORT: half or more of the calls are below the floor, so their prefix is never cached;\n  \
         yearly is what padding the stable prefix to the floor would save at the cached rate.\n",
    );
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pricebook::default_price_book;

    fn call(ts: i64, model: &str, prompt: u64) -> Call {
        Call {
            ts_millis: ts,
            key_id: "k".into(),
            agent_id: "agent://acme/inbox".into(),
            model: model.into(),
            input_tokens: prompt,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
        }
    }

    /// The workload that started this: 2,900-token prompts to `gemini-2.5-pro`
    /// on the Gemini API, served by 3.8 Flash since 2026-12-01 (floor 4,096,
    /// input 0.75, cached 0.075 per Mtok). Ten calls over one day. A call
    /// costs 2,900 x 0.75 = 2,175 micro-USD; padded to 4,096 and read from
    /// the cache, 4,096 x 0.075 = 307.2. The difference, 1,867.8, times ten is
    /// 18,678 micro-USD for the day, and 6,817,470 for 365 days.
    #[test]
    fn the_inbox_workload_is_short_of_the_floor_with_its_yearly_cost() {
        let calls: Vec<Call> = (0..10)
            .map(|i| call(i * DAY_MILLIS / 9, "gemini-2.5-pro", 2_900))
            .collect();
        let r = analyze(&calls, &default_price_book(), 0);
        assert_eq!(r.window_days, 1);
        let f = &r.findings[0];
        assert_eq!(f.floor_tokens, Some(4_096));
        assert_eq!(
            (f.calls, f.mean_prompt_tokens, f.below_floor_calls),
            (10, 2_900, 10)
        );
        assert_eq!(f.below_floor_permille, 1_000);
        assert!(f.short_of_floor);
        assert_eq!(f.window_saving_microusd, 18_678);
        assert_eq!(f.yearly_saving_microusd, 6_817_470);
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
            '\u{1b}', '\n', ' ', '\u{2028}', '\u{2029}', '\u{061c}', '\u{2060}', '\u{feff}',
            '\u{200b}', '\u{202e}', '\u{2066}',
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

    /// 500 of each call's tokens stay uncached at the input rate: 2,175 -
    /// (307.2 + 375) = 1,492.8 a call, 14,928 for ten.
    #[test]
    fn the_dynamic_tail_is_paid_at_the_input_rate() {
        let calls: Vec<Call> = (0..10).map(|_| call(0, "gemini-2.5-pro", 2_900)).collect();
        let r = analyze(&calls, &default_price_book(), 500);
        assert_eq!(r.findings[0].window_saving_microusd, 14_928);
        assert_eq!(r.dynamic_tokens, 500);
    }

    /// A 100-token prompt on 3.8 Flash costs 75 micro-USD; padded to 4,096 it
    /// would cost 307.2 at the cached rate. Short of the floor, nothing saved.
    #[test]
    fn padding_that_costs_more_than_it_saves_saves_nothing() {
        let r = analyze(
            &[call(0, "gemini-3.8-flash", 100)],
            &default_price_book(),
            0,
        );
        assert!(r.findings[0].short_of_floor);
        assert_eq!(r.findings[0].yearly_saving_microusd, 0);
    }

    /// A window of ten days scales by 36.5: one call saving 1,867.8 is
    /// 68,174.7 a year, rounded down.
    #[test]
    fn the_window_is_scaled_to_a_year() {
        let r = analyze(
            &[
                call(0, "gemini-2.5-pro", 2_900),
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
        assert_eq!(f.yearly_saving_microusd, 68_174);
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

    /// Workloads are kept apart by key, agent and model, the costliest first.
    #[test]
    fn workloads_are_grouped_by_key_agent_and_model() {
        let mut other = call(0, "gemini-2.5-pro", 3_500);
        other.agent_id = "agent://acme/other".into();
        let r = analyze(
            &[
                call(0, "gemini-2.5-pro", 2_900),
                other,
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

    /// Hostile counts and timestamps never panic, never report a negative
    /// saving, and never count more calls below the floor than there are.
    #[test]
    fn hostile_traces_never_panic_or_go_negative() {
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
                    let mut c = call(next() as i64, models[(next() % 5) as usize], prompt);
                    c.cache_read_tokens = [0, u64::MAX, next() % 5_000][(next() % 3) as usize];
                    c.cache_write_tokens = [0, u64::MAX, next() % 5_000][(next() % 3) as usize];
                    c
                })
                .collect();
            let r = analyze(&calls, &book, next() % 10_000);
            assert!(r.window_days >= 1);
            for f in &r.findings {
                assert!(f.yearly_saving_microusd >= 0 && f.window_saving_microusd >= 0);
                assert!(f.below_floor_calls + f.unmeasured_calls <= f.calls);
                assert!(f.below_floor_permille <= 1_000);
            }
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

    #[test]
    fn the_table_names_a_short_workload_and_its_yearly_cost() {
        let calls: Vec<Call> = (0..10).map(|_| call(0, "gemini-2.5-pro", 2_900)).collect();
        let text = render("/trace", &analyze(&calls, &default_price_book(), 0));
        assert!(
            text.contains("SHORT key=k agent=agent://acme/inbox model=gemini-2.5-pro floor=4096"),
            "{text}"
        );
        assert!(text.contains("below=100.0%"), "{text}");
        assert!(text.contains(&Microusd(6_817_470).to_string()), "{text}");
        assert!(render("/t", &analyze(&[], &default_price_book(), 0)).contains("no admitted calls"));
    }
}
