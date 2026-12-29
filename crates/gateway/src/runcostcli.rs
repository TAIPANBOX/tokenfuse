//! `tokenfuse run-cost --traces <dir-or-glob> --run <id> [--json]`
//!
//! What one run cost, by component and by step (invariant 182): input, cache
//! reads and writes, output, calls settled with no token counts, and guardrail
//! charges, adding up to the run's recorded cost to the microdollar. Beside
//! them, never among them, an estimate of what tool results cost.
//!
//! Read-only, over the same trace as `tokenfuse sql`. The split of a call is
//! `focus-export --spec 1.5`'s own ([`crate::focusexport::run_cost_row`]), at the
//! rates of the gateway's price book (`TOKENFUSE_PRICE_BOOK`), and the sums are
//! [`tokenfuse_core::runcost`]. The rows are read one batch at a time, so a trace
//! of any size is held only as its run's steps. The keys of the JSON are
//! described in `docs/run-cost.md`.

use std::fmt::Write as _;
use std::io::Write as _;

use datafusion::common::ScalarValue;
use futures::StreamExt;
use tokenfuse_core::runcost::{usd, Component, Figures, RunCost};

use crate::cachefloor::{escaped_json, shown};
use crate::focusexport::{records_in, run_cost_row, ExportPrices, SELECT_RECORDS};
use crate::sqlq::query_stream_with;

const USAGE: &str = "usage: tokenfuse run-cost --traces <dir-or-glob> --run <id> [--json]";

/// Parsed `tokenfuse run-cost` flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub traces: String,
    pub run: String,
    /// Print the JSON other tools read instead of the table.
    pub json: bool,
}

/// Parse the flags. A flag that is not known, is given twice or has no value is
/// refused: a program that reads the output must not get another shape, or
/// another run, than the one it asked for.
pub fn parse_args(args: &[String]) -> Result<Args, String> {
    let (mut traces, mut run, mut json) = (None, None, false);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let slot = match flag.as_str() {
            "--traces" => &mut traces,
            "--run" => &mut run,
            "--json" => {
                json = true;
                continue;
            }
            other => return Err(format!("unknown argument '{}'; {USAGE}", shown(other))),
        };
        let value = it
            .next()
            .ok_or_else(|| format!("{flag} needs a value; {USAGE}"))?;
        if slot.replace(value.clone()).is_some() {
            return Err(format!("{flag} is given twice; {USAGE}"));
        }
    }
    let run = run.ok_or_else(|| format!("missing --run <id>; {USAGE}"))?;
    if run.is_empty() {
        return Err(format!(
            "--run is empty, and calls made with no run id belong to no run; {USAGE}"
        ));
    }
    Ok(Args {
        traces: traces.ok_or_else(|| format!("missing --traces <dir-or-glob>; {USAGE}"))?,
        run,
        json,
    })
}

/// Read the run and print what it cost. A run the trace does not hold, and a
/// trace that cannot be read, are errors, and then nothing is printed on
/// standard output.
pub async fn run(args: &Args) -> Result<(), String> {
    let cost = load(args).await?;
    let text = if args.json {
        let raw = serde_json::to_string_pretty(&cost).map_err(|e| e.to_string())?;
        escaped_json(&raw) + "\n"
    } else {
        render(&cost)
    };
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| format!("could not write the answer: {e}"))
}

async fn load(args: &Args) -> Result<RunCost, String> {
    let traces = &args.traces;
    let unread = |e: String| format!("could not read traces at '{traces}': {e}");
    // A path that is not there would read as a trace that holds no such run. A
    // glob or a URL is left to the reader.
    if !traces.contains(['*', '?', '[']) && !traces.contains("://") {
        std::fs::metadata(traces).map_err(|e| unread(e.to_string()))?;
    }
    let prices = ExportPrices::load()?;
    // The run id is somebody else's text: a value, never part of the SQL.
    let mut stream = query_stream_with(
        &format!("{SELECT_RECORDS} where run_id = $1"),
        vec![ScalarValue::from(args.run.as_str())],
        traces,
    )
    .await
    .map_err(|e| unread(e.to_string()))?;
    let mut cost = RunCost::new(&args.run);
    while let Some(batch) = stream.next().await {
        let batch = batch.map_err(|e| unread(e.to_string()))?;
        for rec in records_in(&batch).map_err(|e| unread(e.to_string()))? {
            cost.add(&run_cost_row(&rec, &prices))
                .map_err(|e| format!("run '{}': {e}", shown(&args.run)))?;
        }
    }
    if cost.is_empty() {
        return Err(format!(
            "no calls of run '{}' in the trace at '{traces}'",
            shown(&args.run)
        ));
    }
    Ok(cost)
}

fn count(n: Option<u64>) -> String {
    n.map_or_else(|| "-".to_string(), |n| n.to_string())
}

/// The table for a person. Every text the caller of the gateway wrote goes
/// through [`shown`].
fn render(cost: &RunCost) -> String {
    let t = cost.total();
    let mut s = String::new();
    // Writing to a String does not fail.
    let _ = writeln!(s, "TokenFuse run cost: {}", shown(cost.run_id()));
    let _ = writeln!(
        s,
        "  {} call(s): {} sent, {} from the cache, {} blocked, {} other; {} guardrail charge(s)",
        t.calls, t.sent_calls, t.cache_hits, t.blocked_calls, t.other_calls, t.guardrail_charges
    );
    let models: Vec<String> = t.models.iter().map(|m| shown(m)).collect();
    if !models.is_empty() {
        let _ = writeln!(s, "  models: {}", models.join(", "));
    }
    let _ = writeln!(s, "\n  {:<22} {:>14} {:>18}", "COMPONENT", "TOKENS", "USD");
    for c in Component::ALL {
        let part = t.components.get(c);
        if part.cost.0 == 0 && part.tokens.unwrap_or(0) == 0 {
            continue;
        }
        let _ = writeln!(
            s,
            "  {:<22} {:>14} {:>18}",
            c.name(),
            count(part.tokens),
            usd(part.cost.0)
        );
    }
    let _ = writeln!(s, "  {:<22} {:>14} {:>18}", "total", "", usd(t.cost.0));

    let est = &t.tool_results_estimate;
    let _ = match est.cost.0 {
        Some(m) => writeln!(
            s,
            "\n  estimate, already inside the input above: tool results {} USD \
             (measured on {} of {} sent calls)",
            usd(m),
            est.measured_calls,
            est.sent_calls
        ),
        None => writeln!(
            s,
            "\n  estimate of tool results: none (measured on {} of {} sent calls)",
            est.measured_calls, est.sent_calls
        ),
    };
    if t.fallback_priced_calls > 0 {
        let _ = writeln!(
            s,
            "  {} call(s) were priced at the fallback rate: the price book had no row for their model",
            t.fallback_priced_calls
        );
    }
    if t.price_row_missing_calls > 0 {
        let _ = writeln!(
            s,
            "  {} call(s) were priced from a price-book row this book does not have: their cost is \
             right and its split is at the fallback's rates. Run this with the gateway's \
             TOKENFUSE_PRICE_BOOK",
            t.price_row_missing_calls
        );
    }

    let _ = writeln!(
        s,
        "\n  {:>6} {:>6} {:>8} {:>18} {:>14} {:>14}",
        "STEP", "SENT", "BLOCKED", "USD", "TOOL NEW~", "TOOL RESENT~"
    );
    for (step, f) in cost.steps() {
        let _ = writeln!(s, "{}", step_line(step, f));
    }
    s.push_str("  ~ estimated tokens of tool results; - where not measured\n");
    s
}

fn step_line(step: u32, f: &Figures) -> String {
    let est = &f.tool_results_estimate;
    format!(
        "  {:>6} {:>6} {:>8} {:>18} {:>14} {:>14}",
        step,
        f.sent_calls,
        f.blocked_calls,
        usd(f.cost.0),
        count(est.new_tokens_est),
        count(est.resent_tokens_est)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Args, String> {
        parse_args(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn the_flags_are_read_in_any_order() {
        let want = Args {
            traces: "./data".into(),
            run: "--json".into(),
            json: true,
        };
        // A run id is whatever its caller called it.
        assert_eq!(
            parse(&["--json", "--run", "--json", "--traces", "./data"]),
            Ok(want)
        );
    }

    #[test]
    fn a_flag_that_cannot_be_used_is_refused() {
        for (args, says) in [
            (&["--traces", "d"][..], "missing --run"),
            (&["--run", "r"][..], "missing --traces"),
            (&["--traces", "d", "--run"][..], "--run needs a value"),
            (&["--traces", "d", "--run", ""][..], "belong to no run"),
            (
                &["--traces", "d", "--run", "a", "--run", "b"][..],
                "--run is given twice",
            ),
            (
                &["--traces", "d", "--run", "r", "--jsn\u{1b}[2J"][..],
                "unknown argument '--jsn?[2J'",
            ),
        ] {
            let refused = parse(args).unwrap_err();
            assert!(refused.contains(says), "{args:?}: {refused}");
        }
    }
}
