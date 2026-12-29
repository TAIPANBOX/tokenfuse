//! `tokenfuse run-cost` (invariant 182), over the real binary, and
//! `contracts/fixtures/run-cost/`, the trace and the answers other products
//! compare their own reading with.
//!
//! The plain run only reads the published files. To write them again, on
//! purpose:
//!
//! ```text
//! cargo test -p tokenfuse-gateway --test it -- --ignored --exact \
//!     run_cost::regenerate_the_published_run_cost_fixture
//! ```

use crate::focus_carries_cache_and_reasoning::{col, export, micro};
use crate::outcome_fixture::{parquet_rows, row, scratch, segment, tokenfuse};
use datafusion::arrow::array::{Int64Array, StringArray, UInt32Array, UInt64Array};
use datafusion::arrow::datatypes::{DataType, Field, Schema};
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::parquet::arrow::ArrowWriter;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use tokenfuse_gateway::sink::{CallRecord, EventSink, ParquetSink};

const HAIKU: &str = "claude-haiku-4-5";
const SONNET: &str = "claude-sonnet-4-5";
const GPT: &str = "gpt-4o";

const COMPONENTS: [&str; 8] = [
    "input",
    "cache_read",
    "cache_write_5m",
    "cache_write_1h",
    "input_cache_unknown",
    "output",
    "unmetered",
    "guardrail",
];

/// Each run of the published trace and the file that holds its answer.
const PUBLISHED: [(&str, &str); 3] = [
    ("run-components", "expected.json"),
    ("run-no-estimate", "expected-no-estimate.json"),
    ("run-gaps", "expected-gaps.json"),
];

fn published() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/fixtures/run-cost")
}

/// The published file `name`; a missing one is a failure that says so.
fn file(name: &str) -> PathBuf {
    let path = published().join(name);
    assert!(
        path.is_file(),
        "{} is missing: the published run-cost fixture is incomplete",
        path.display()
    );
    path
}

fn text(name: &str) -> String {
    std::fs::read_to_string(file(name)).unwrap()
}

/// A row of a kind that carries no count and no price: a refusal, a cache hit
/// or a guardrail's charge.
fn uncounted(decision: &str, row: CallRecord) -> CallRecord {
    CallRecord {
        decision: decision.into(),
        input_tokens: 0,
        output_tokens: 0,
        tool_calls: None,
        price_basis: None,
        cache_read_tokens: None,
        cache_write_tokens: None,
        cache_write_1h_tokens: None,
        ..row
    }
}

fn estimated(total: u64, new: u64, count: u32, row: CallRecord) -> CallRecord {
    CallRecord {
        tool_result_tokens_est: Some(total),
        tool_result_new_tokens_est: Some(new),
        tool_result_count: Some(count),
        ..row
    }
}

/// The published trace, in the order it stands in the file.
fn records() -> Vec<CallRecord> {
    let run = "run-components";
    let mut trace = vec![
        // A prompt cached for five minutes and for an hour, and no tool result
        // yet: a measured zero.
        estimated(
            0,
            0,
            0,
            CallRecord {
                input_tokens: 1_203,
                output_tokens: 317,
                cache_write_tokens: Some(4_096),
                cache_write_1h_tokens: Some(1_000),
                ..row(run, 1, 0, HAIKU, 8_658, "")
            },
        ),
        // It reads the cache and two tool results, and a guardrail is charged
        // beside it.
        estimated(
            1_500,
            1_500,
            2,
            CallRecord {
                input_tokens: 1_851,
                output_tokens: 209,
                cache_read_tokens: Some(4_096),
                ..row(run, 2, 5, HAIKU, 3_306, "")
            },
        ),
        CallRecord {
            price_mode: None,
            ..uncounted("guardrail", row(run, 2, 6, HAIKU, 750, ""))
        },
        // Blocked: the cost is the estimate that was never charged.
        uncounted("budget_exceeded", row(run, 3, 10, HAIKU, 9_000_000, "")),
        // The first results are sent again beside two new ones.
        estimated(
            3_100,
            1_600,
            4,
            CallRecord {
                input_tokens: 2_777,
                output_tokens: 401,
                cache_read_tokens: Some(4_096),
                ..row(run, 4, 15, SONNET, 15_575, "")
            },
        ),
        uncounted("cache_hit", row(run, 5, 20, SONNET, 0, "")),
        // Sent while the estimate was off.
        CallRecord {
            input_tokens: 900,
            output_tokens: 100,
            ..row(run, 6, 25, GPT, 3_250, "case_resolved")
        },
    ];
    for step in 1..=3u32 {
        let second = 30 + i64::from(step);
        trace.push(row("run-no-estimate", step, second, HAIKU, 2_700, ""));
    }
    let run = "run-gaps";
    trace.extend([
        // Written before the trace had cache counts and a price basis.
        CallRecord {
            input_tokens: 1_000,
            output_tokens: 200,
            cache_read_tokens: None,
            cache_write_tokens: None,
            cache_write_1h_tokens: None,
            price_basis: None,
            price_mode: None,
            ..row(run, 1, 40, HAIKU, 2_000, "")
        },
        // Settled on the estimate: a cost and no counts.
        estimated(
            700,
            700,
            1,
            CallRecord {
                input_tokens: 0,
                output_tokens: 0,
                cache_read_tokens: None,
                cache_write_tokens: None,
                cache_write_1h_tokens: None,
                ..row(run, 2, 45, HAIKU, 64_000, "")
            },
        ),
        // A model the price book does not list.
        CallRecord {
            input_tokens: 500,
            output_tokens: 100,
            price_basis: Some("fallback".into()),
            ..row(run, 3, 50, "example-unlisted-model", 45_001, "")
        },
        CallRecord {
            price_mode: None,
            ..uncounted("guardrail_estimated", row(run, 3, 51, HAIKU, 3_000, ""))
        },
        // Priced from a row of the gateway's own price-book file, which whoever
        // runs this command did not give it.
        CallRecord {
            input_tokens: 400,
            output_tokens: 50,
            ..row(run, 4, 55, "example/house-model", 777, "")
        },
    ]);
    trace
}

/// The real binary, whatever it answers.
fn answer(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .args(args)
        .env_remove("TOKENFUSE_PRICE_BOOK")
        .output()
        .expect("tokenfuse runs")
}

fn run_cost_text(traces: &Path, run: &str) -> String {
    let traces = traces.to_str().unwrap();
    tokenfuse(&["run-cost", "--traces", traces, "--run", run, "--json"])
}

fn run_cost(traces: &Path, run: &str) -> Value {
    let said = run_cost_text(traces, run);
    serde_json::from_str(&said).unwrap_or_else(|e| panic!("run-cost of {run}: {e}: {said:?}"))
}

/// What a reader may rely on in every answer: the components of the run, and of
/// each step, add up to its cost, and the steps to the run.
fn adds_up(answer: &Value) -> i64 {
    let of = |f: &Value| -> i64 {
        let parts: i64 = COMPONENTS
            .iter()
            .map(|c| f["components"][c]["cost_microusd"].as_i64().unwrap())
            .sum();
        assert_eq!(f["cost_microusd"].as_i64(), Some(parts), "{f}");
        parts
    };
    let steps: i64 = answer["steps"].as_array().unwrap().iter().map(of).sum();
    assert_eq!(steps, of(answer), "the steps are not the run");
    steps
}

#[test]
fn the_published_run_cost_fixture_is_what_the_binary_prints() {
    for (run, expected) in PUBLISHED {
        assert_eq!(
            run_cost_text(&file("calls.parquet"), run),
            text(expected),
            "{expected} is not what the binary prints for {run}"
        );
    }
}

#[test]
fn the_published_trace_holds_the_rows_this_file_describes() {
    let published = parquet_rows(&file("calls.parquet"));
    let dir = scratch("run-cost-rows");
    let written = parquet_rows(&segment(&dir, records()));
    let _ = std::fs::remove_dir_all(&dir);
    let lines: Vec<Map<String, Value>> = text("calls.ndjson")
        .lines()
        .map(|l| serde_json::from_str(l).expect("one JSON object a line"))
        .collect();
    assert_eq!(lines, published, "calls.ndjson is not calls.parquet");
    assert_eq!(published.len(), written.len(), "rows in calls.parquet");
    for (i, (have, want)) in published.iter().zip(&written).enumerate() {
        // Columns added to the trace later are not in the file (invariant 6).
        for (column, value) in have {
            assert_eq!(Some(value), want.get(column), "row {}, {column}", i + 1);
        }
    }
}

/// `SHA256SUMS` over the published files, as `sha256sum` writes it.
fn sums() -> String {
    let mut names = vec!["calls.ndjson", "calls.parquet"];
    names.extend(PUBLISHED.map(|(_, name)| name));
    names.sort_unstable();
    names
        .iter()
        .map(|n| {
            let hex: String = Sha256::digest(std::fs::read(file(n)).unwrap())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            format!("{hex}  {n}\n")
        })
        .collect()
}

#[test]
fn the_published_hashes_are_the_files_own() {
    assert_eq!(
        text("SHA256SUMS"),
        sums(),
        "SHA256SUMS is not of these files"
    );
}

/// The figures worked out by hand from [`records`]: the run's cost, its
/// components in the order of [`COMPONENTS`], its sent, measured and priced
/// calls, and the estimate.
#[test]
fn the_published_figures_are_the_ones_worked_out_by_hand() {
    let trace = file("calls.parquet");
    let figures = |run: &str| {
        let a = run_cost(&trace, run);
        let cost = adds_up(&a);
        let parts = COMPONENTS.map(|c| a["components"][c]["cost_microusd"].as_i64().unwrap());
        let est = &a["tool_results_estimate"];
        let calls = ["sent_calls", "measured_calls", "priced_calls"]
            .map(|k| est[k].as_u64().unwrap_or(u64::MAX));
        (cost, parts, calls, est["cost_microusd_est"].as_i64())
    };
    // Step 1: 1203 + 3096 x 1.25 + 1000 x 2 + 317 x 5 = 8658, exactly.
    // Step 2: 1851 + 4096 x 0.1 + 209 x 5 = 3305.6, charged 3306: shares 1851,
    //   409 and 1045 and one left over, which the heaviest takes, so 1852.
    // Step 4: 2777 x 3 + 4096 x 0.3 + 401 x 15 = 15574.8, charged 15575: 8331,
    //   1228, 6015 and one left over, so 8332.
    // Step 6: 900 x 2.5 + 100 x 10 = 3250.
    // Estimate: 1500/5947 of 2261 = 570, and 3100/6873 of 9560 = 4311.
    assert_eq!(
        figures("run-components"),
        (
            8_658 + 3_306 + 750 + 15_575 + 3_250,
            [
                1_203 + 1_852 + 8_332 + 2_250,
                409 + 1_228,
                3_870,
                2_000,
                0,
                1_585 + 1_045 + 6_015 + 1_000,
                0,
                750
            ],
            [4, 3, 3],
            Some(570 + 4_311)
        )
    );
    assert_eq!(
        figures("run-no-estimate"),
        (8_100, [3_600, 0, 0, 0, 0, 4_500, 0, 0], [3, 0, 0], None)
    );
    let (cost, parts, calls, estimate) = figures("run-gaps");
    assert_eq!(cost, 2_000 + 64_000 + 45_001 + 3_000 + 777);
    assert_eq!((parts[4], parts[6], parts[7]), (1_000, 64_000, 3_000));
    assert_eq!((calls, estimate), ([4, 1, 0], None));
    let gaps = run_cost(&trace, "run-gaps");
    assert_eq!(gaps["fallback_priced_calls"], 1);
    assert_eq!(gaps["price_row_missing_calls"], 1);
    assert!(gaps["components"]["unmetered"]["tokens"].is_null());
}

/// Per step and component, what the rows of `focus-export --spec 1.5` say.
fn from_the_export(traces: &Path, tag: &str) -> BTreeMap<(String, String, String), i64> {
    let dir = scratch(tag);
    let (_, rows) = export(traces, &dir.join("focus.csv"), Some("1.5"));
    let _ = std::fs::remove_dir_all(&dir);
    let mut out = BTreeMap::new();
    for r in &rows {
        let component = match (col(r, "SkuId").rsplit_once('/'), col(r, "x_cost_only")) {
            (Some((_, kind)), _) => kind.replace('-', "_"),
            (None, "true") => "guardrail".to_string(),
            (None, _) => "unmetered".to_string(),
        };
        let key = |name: &str| col(r, name).to_string();
        *out.entry((key("x_run_id"), key("x_step"), component))
            .or_insert(0) += micro(col(r, "EffectiveCost"));
    }
    out.retain(|_, cost| *cost != 0);
    out
}

#[test]
fn a_run_is_split_exactly_as_the_1_5_export_splits_it() {
    let outcomes = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../contracts/fixtures/outcomes/calls.parquet");
    for (trace, tag) in [
        (file("calls.parquet"), "run-cost-export"),
        (outcomes, "run-cost-export-outcomes"),
    ] {
        let want = from_the_export(&trace, tag);
        let mut runs: Vec<&String> = want.keys().map(|(run, _, _)| run).collect();
        runs.dedup();
        assert!(runs.len() >= 3, "{runs:?}");
        let mut have = BTreeMap::new();
        for run in runs {
            let answer = run_cost(&trace, run);
            adds_up(&answer);
            for step in answer["steps"].as_array().unwrap() {
                for c in COMPONENTS {
                    let cost = step["components"][c]["cost_microusd"].as_i64().unwrap();
                    let key = (run.clone(), step["step"].to_string(), c.to_string());
                    have.insert(key, cost);
                }
            }
        }
        have.retain(|_, cost| *cost != 0);
        assert_eq!(have, want, "{}", trace.display());
    }
}

/// The other published set, a trace this command had no part in writing: its
/// runs, added up by their label, are the figures published there.
#[test]
fn the_runs_of_the_outcome_fixture_add_up_to_its_published_figures() {
    let set = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/fixtures/outcomes");
    let trace = set.join("calls.parquet");
    let mut label: BTreeMap<String, (u64, Option<String>)> = BTreeMap::new();
    for r in parquet_rows(&trace) {
        let (step, tag) = (r["step"].as_u64().unwrap(), r["outcome"].as_str().unwrap());
        let at = label
            .entry(r["run_id"].as_str().unwrap().to_string())
            .or_insert((0, None));
        if !tag.is_empty() && step >= at.0 {
            *at = (step, Some(tag.to_string()));
        }
    }
    let mut have: BTreeMap<Option<String>, (u64, i64, u64, u64)> = BTreeMap::new();
    for (run, (_, tag)) in label {
        let a = run_cost(&trace, &run);
        let sum = have.entry(tag).or_default();
        sum.0 += 1;
        sum.1 += adds_up(&a);
        sum.2 += a["calls"].as_u64().unwrap();
        sum.3 += a["blocked_calls"].as_u64().unwrap();
    }
    let expected: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(set.join("expected.json")).unwrap()).unwrap();
    let want: BTreeMap<_, _> = expected
        .iter()
        .map(|r| {
            let n = |key: &str| r[key].as_u64().unwrap();
            let cost = r["total_cost_microusd"].as_i64().unwrap();
            (
                r["outcome"].as_str().map(str::to_string),
                (n("runs"), cost, n("calls"), n("blocked_calls")),
            )
        })
        .collect();
    assert_eq!(have, want);
}

/// Write `records` with a segment for every `threshold` rows.
fn trace_of(tag: &str, threshold: usize, records: Vec<CallRecord>) -> PathBuf {
    let dir = scratch(tag);
    let sink = ParquetSink::new(&dir, threshold).unwrap();
    for r in records {
        sink.record(r);
    }
    sink.flush();
    dir
}

/// A gateway starts a new file at a threshold and at every restart, wherever a
/// run stands.
#[test]
fn a_run_spread_over_many_files_reads_as_one() {
    let dir = trace_of("run-cost-spread", 2, records());
    let files = std::fs::read_dir(&dir).unwrap().count();
    assert_eq!(files, records().len().div_ceil(2));
    for (run, expected) in PUBLISHED {
        assert_eq!(run_cost_text(&dir, run), text(expected), "{run}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_large_trace_gives_the_run_and_nothing_of_the_others() {
    let rows: Vec<CallRecord> = (0..30_000u32)
        .map(|i| {
            let run = format!("run-{}", i % 10);
            row(&run, i / 10 + 1, 0, HAIKU, 1_000 + i64::from(i), "")
        })
        .collect();
    let want: i64 = rows
        .iter()
        .filter(|r| r.run_id == "run-7")
        .map(|r| r.cost_microusd)
        .sum();
    let dir = trace_of("run-cost-large", 1_000, rows);
    let answer = run_cost(&dir, "run-7");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(adds_up(&answer), want);
    let steps: Vec<u64> = answer["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["step"].as_u64().unwrap())
        .collect();
    assert_eq!(steps, (1..=3_000).collect::<Vec<u64>>());
}

/// Exit 1, a reason on standard error and nothing on standard output, so that no
/// reader takes half an answer for one.
fn refused(args: &[&str]) -> String {
    let done = answer(args);
    assert_eq!(done.status.code(), Some(1), "{args:?}: {done:?}");
    assert!(done.stdout.is_empty(), "{args:?}: {done:?}");
    String::from_utf8(done.stderr).unwrap()
}

#[test]
fn a_run_the_trace_does_not_hold_is_an_error_that_names_it() {
    let trace = file("calls.parquet");
    let trace = trace.to_str().unwrap();
    // One letter short of a run that is there, and in another case.
    for run in ["run-component", "RUN-COMPONENTS", "run-components "] {
        for json in [&["--json"][..], &[]] {
            let mut args = vec!["run-cost", "--traces", trace, "--run", run];
            args.extend(json);
            let said = refused(&args);
            let named = format!("no calls of run '{}'", run.replace(' ', "?"));
            assert!(said.contains(&named), "{said}");
        }
    }
}

#[test]
fn calls_made_with_no_run_id_are_in_no_run() {
    let nameless = row("", 1, 0, HAIKU, 5_000, "");
    let dir = trace_of(
        "run-cost-nameless",
        10,
        vec![nameless, row("r", 1, 1, HAIKU, 70, "")],
    );
    let said = refused(&["run-cost", "--traces", dir.to_str().unwrap(), "--run", ""]);
    let answer = run_cost(&dir, "r");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(said.contains("belong to no run"), "{said}");
    assert_eq!(adds_up(&answer), 70);
}

#[test]
fn a_trace_that_cannot_be_read_is_an_error() {
    let dir = scratch("run-cost-unreadable");
    let at = dir.to_str().unwrap();
    let empty = refused(&["run-cost", "--traces", at, "--run", "r"]);
    assert!(empty.contains("no calls of run 'r'"), "{empty}");
    // A whole segment beside a cut one: the run is not told short.
    let whole = segment(&dir, vec![row("r", 1, 0, HAIKU, 70, "")]);
    let bytes = std::fs::read(&whole).unwrap();
    std::fs::write(dir.join("cut.parquet"), &bytes[..bytes.len() / 2]).unwrap();
    let cut = refused(&["run-cost", "--traces", at, "--run", "r"]);
    assert!(cut.contains("could not read traces"), "{cut}");
    std::fs::remove_dir_all(&dir).unwrap();
    let gone = refused(&["run-cost", "--traces", at, "--run", "r"]);
    assert!(gone.contains("could not read traces"), "{gone}");
    let typo = refused(&["run-cost", "--traces", at, "--run", "r", "--jsn"]);
    assert!(typo.contains("unknown argument '--jsn'"), "{typo}");
}

/// A file of the first eight columns, from before the trace had agents, cache
/// counts, a price basis or an estimate.
#[test]
fn a_trace_from_before_the_newer_columns_still_adds_up() {
    let columns = [
        ("ts_millis", DataType::Int64),
        ("run_id", DataType::Utf8),
        ("model", DataType::Utf8),
        ("decision", DataType::Utf8),
        ("input_tokens", DataType::UInt64),
        ("output_tokens", DataType::UInt64),
        ("cost_microusd", DataType::Int64),
        ("step", DataType::UInt32),
    ];
    let schema = Arc::new(Schema::new(
        columns
            .map(|(name, kind)| Field::new(name, kind, false))
            .to_vec(),
    ));
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![
            Arc::new(Int64Array::from(vec![1i64, 2])),
            Arc::new(StringArray::from(vec!["old", "old"])),
            Arc::new(StringArray::from(vec![HAIKU, HAIKU])),
            Arc::new(StringArray::from(vec!["allow", "budget_exceeded"])),
            Arc::new(UInt64Array::from(vec![1_000u64, 0])),
            Arc::new(UInt64Array::from(vec![200u64, 0])),
            Arc::new(Int64Array::from(vec![2_001i64, 500])),
            Arc::new(UInt32Array::from(vec![1u32, 2])),
        ],
    )
    .unwrap();
    let dir = scratch("run-cost-old");
    let out = std::fs::File::create(dir.join("calls-old.parquet")).unwrap();
    let mut writer = ArrowWriter::try_new(out, schema, None).unwrap();
    writer.write(&batch).unwrap();
    writer.close().unwrap();

    let a = run_cost(&dir, "old");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(adds_up(&a), 2_001);
    let parts = &a["components"];
    // Equal weights, and the odd microdollar on the first of them.
    assert_eq!(parts["input_cache_unknown"]["cost_microusd"], 1_001);
    assert_eq!(parts["input_cache_unknown"]["tokens"], 1_000);
    assert_eq!(parts["output"]["cost_microusd"], 1_000);
    let est = &a["tool_results_estimate"];
    assert_eq!(
        (&est["measured_calls"], &est["sent_calls"]),
        (&0.into(), &1.into())
    );
    assert!(est["tokens_est"].is_null(), "{est}");
}

/// Whoever calls the gateway names the run, the model and nothing else here.
#[test]
fn a_run_id_is_a_value_and_never_sql_or_a_terminal_command() {
    let ids = [
        "x",
        "x' or '1'='1",
        "x'; drop table calls; --",
        "$1",
        "%",
        "x\u{1b}[2J\u{202e}\u{9b}31m",
        "запуск-1",
    ];
    let model = "claude-haiku-4-5\u{1b}]0;x\u{7}\u{202e}";
    let rows: Vec<CallRecord> = ids
        .iter()
        .zip(1i64..)
        .map(|(id, i)| row(id, 1, i, model, 1_000 * i, ""))
        .collect();
    let dir = trace_of("run-cost-hostile", 100, rows);
    let at = dir.to_str().unwrap();
    let raw = ['\u{1b}', '\u{7}', '\u{9b}', '\u{202e}'];
    for (id, i) in ids.iter().zip(1i64..) {
        let json = run_cost_text(&dir, id);
        let table = tokenfuse(&["run-cost", "--traces", at, "--run", id]);
        assert!(!json.contains(raw), "{json:?}");
        assert!(!table.contains(raw), "{table:?}");
        let a: Value = serde_json::from_str(&json).expect("run-cost prints JSON");
        assert_eq!((a["run_id"].as_str(), adds_up(&a)), (Some(*id), 1_000 * i));
        assert_eq!(a["models"][0], model);
    }
    let missing = refused(&["run-cost", "--traces", at, "--run", "y\u{1b}[2J\u{202e}"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!missing.contains(raw), "{missing:?}");
}

#[test]
fn the_table_says_what_is_an_estimate_and_what_was_priced_at_the_fallback() {
    let trace = file("calls.parquet");
    let table = |run: &str| {
        let at = trace.to_str().unwrap();
        tokenfuse(&["run-cost", "--traces", at, "--run", run])
    };
    let whole = table("run-components");
    for said in [
        "0.031539",
        "tool results 0.004881 USD (measured on 3 of 4 sent calls)",
        "estimate, already inside the input above",
        "1 blocked",
        "1 guardrail charge(s)",
    ] {
        assert!(whole.contains(said), "{said}: {whole}");
    }
    assert!(!whole.contains("fallback"), "{whole}");
    let gaps = table("run-gaps");
    for said in [
        "1 call(s) were priced at the fallback rate",
        "1 call(s) were priced from a price-book row this book does not have",
        "estimate of tool results: none (measured on 1 of 4 sent calls)",
    ] {
        assert!(gaps.contains(said), "{said}: {gaps}");
    }
}

/// Writes the published files. Never part of the plain run.
#[test]
#[ignore = "writes contracts/fixtures/run-cost; run it on purpose"]
fn regenerate_the_published_run_cost_fixture() {
    let dir = published();
    std::fs::create_dir_all(&dir).unwrap();
    let traces = scratch("run-cost-regenerate");
    let parquet = dir.join("calls.parquet");
    std::fs::copy(segment(&traces, records()), &parquet).unwrap();
    let _ = std::fs::remove_dir_all(&traces);
    let ndjson: String = parquet_rows(&parquet)
        .into_iter()
        .map(|row| format!("{}\n", Value::Object(row)))
        .collect();
    std::fs::write(dir.join("calls.ndjson"), ndjson).unwrap();
    for (run, expected) in PUBLISHED {
        std::fs::write(dir.join(expected), run_cost_text(&parquet, run)).unwrap();
    }
    std::fs::write(dir.join("SHA256SUMS"), sums()).unwrap();
}
