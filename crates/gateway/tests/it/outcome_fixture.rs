//! `contracts/fixtures/outcomes/`: one published trace that this repository,
//! verdryx and costcrew all reduce to the same cost per outcome, so that a
//! drift between them shows in a test. verdryx and costcrew hold byte copies.
//!
//! `calls.parquet` is written by the gateway's own [`ParquetSink`] from
//! [`records`] below; every other file is what the real `tokenfuse` binary (or
//! the parquet read back) makes of it. The plain run only reads. To write the
//! files again, on purpose:
//!
//! ```text
//! cargo test -p tokenfuse-gateway --test it -- --ignored --exact \
//!     outcome_fixture::regenerate_the_published_outcome_fixture
//! ```

use crate::focus_carries_cache_and_reasoning::{col, fields, micro, Row};
use datafusion::arrow::array::{Array, Int64Array, StringArray, UInt32Array, UInt64Array};
use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use tokenfuse_gateway::sink::{CallRecord, EventSink, ParquetSink};

/// 2026-11-02T09:00:00Z.
const START: i64 = 1_793_610_000_000;

const HAIKU: &str = "claude-haiku-4-5";
const SONNET: &str = "claude-sonnet-4-5";
const GPT: &str = "gpt-4o";
const GEMINI: &str = "google/gemini-2.5-flash";
const NOVA: &str = "amazon.nova-micro-v1:0";

/// The billing account of the two exports; a fixture id, not an account.
const ACCOUNT_ID: &str = "acct-outcomes-fixture";
const ACCOUNT_NAME: &str = "Outcomes Fixture Account";

fn published() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts/fixtures/outcomes")
}

/// The published file `name`; a missing one is a failure that says so.
fn file(name: &str) -> PathBuf {
    let path = published().join(name);
    assert!(
        path.is_file(),
        "{} is missing: the published outcome fixture is incomplete",
        path.display()
    );
    path
}

pub(crate) fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tf-outcome-fixture-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// An admitted call that settled on counted tokens: run, step, seconds after
/// [`START`], model, microdollars, outcome label.
pub(crate) fn row(
    run: &str,
    step: u32,
    second: i64,
    model: &str,
    cost: i64,
    label: &str,
) -> CallRecord {
    CallRecord {
        ts_millis: START + second * 1_000,
        run_id: run.into(),
        model: model.into(),
        decision: "allow".into(),
        input_tokens: 1_200,
        output_tokens: 300,
        cost_microusd: cost,
        step,
        agent_id: "agent://example.test/support-bot".into(),
        saved_microusd: 0,
        parent_run_id: String::new(),
        on_behalf_of: String::new(),
        outcome: label.into(),
        key_id: "key-fixture-1".into(),
        unit: "support".into(),
        tool_calls: Some(1),
        tools_offered: None,
        tools_would_prune: None,
        pruned_schema_tokens_est: None,
        identity_reason: None,
        pii_findings: None,
        price_basis: Some("known".into()),
        cache_read_tokens: Some(0),
        cache_write_tokens: Some(0),
        cache_write_1h_tokens: Some(0),
        reasoning_tokens: None,
        reasoning_basis: None,
        provider_name: Some("Example Provider".into()),
        invoice_issuer_name: None,
        tool_result_tokens_est: None,
        tool_result_new_tokens_est: None,
        tool_result_count: None,
        price_mode: Some("standard".into()),
    }
}

/// The trace, in the order it stands in the file.
fn records() -> Vec<CallRecord> {
    vec![
        // Two labels: the last by step wins.
        row("run-two-labels", 1, 0, HAIKU, 1_204_999, "escalated"),
        row("run-two-labels", 2, 5, HAIKU, 2_005_003, "case_resolved"),
        // A label on an early step, the later steps empty.
        row("run-early-label", 1, 10, SONNET, 704_999, "case_resolved"),
        row("run-early-label", 2, 15, SONNET, 355_501, ""),
        row("run-early-label", 3, 20, SONNET, 12_345, ""),
        // No label at all.
        row("run-no-label", 1, 25, GPT, 90_004, ""),
        row("run-no-label", 2, 30, GPT, 5_499, ""),
        // The last call is blocked. Its cost is the estimate that was never
        // charged, and its label still counts.
        row("run-ends-blocked", 1, 35, HAIKU, 410_007, "case_resolved"),
        CallRecord {
            decision: "budget_exceeded".into(),
            input_tokens: 0,
            output_tokens: 0,
            tool_calls: None,
            price_basis: None,
            cache_read_tokens: None,
            cache_write_tokens: None,
            cache_write_1h_tokens: None,
            ..row("run-ends-blocked", 2, 40, HAIKU, 9_000_000, "abandoned")
        },
        // A guardrail charge: a second row on the step it was charged for.
        row("run-guardrail", 1, 45, NOVA, 3_333, "escalated"),
        CallRecord {
            decision: "guardrail".into(),
            input_tokens: 0,
            output_tokens: 0,
            tool_calls: None,
            price_basis: None,
            price_mode: None,
            cache_read_tokens: None,
            cache_write_tokens: None,
            cache_write_1h_tokens: None,
            ..row("run-guardrail", 1, 46, NOVA, 750, "escalated")
        },
        // Out of step order, in the file and in time: a reader that takes
        // the last row of the file, or the latest `ts_millis`, answers
        // `escalated`.
        row("run-out-of-order", 3, 55, HAIKU, 101_001, "case_resolved"),
        row("run-out-of-order", 1, 60, HAIKU, 55_555, "escalated"),
        row("run-out-of-order", 2, 50, HAIKU, 77_777, ""),
        // Three models in one run.
        row("run-three-models", 1, 65, HAIKU, 4_999, ""),
        row("run-three-models", 2, 70, SONNET, 1_455_015, ""),
        row("run-three-models", 3, 75, GPT, 37_505, "case_resolved"),
        // A cached part and a reasoning part.
        CallRecord {
            cache_read_tokens: Some(800),
            cache_write_tokens: Some(100),
            reasoning_tokens: Some(560),
            reasoning_basis: Some("reported".into()),
            ..row("run-cached-reasoning", 1, 80, GEMINI, 2_345, "")
        },
        CallRecord {
            cache_read_tokens: Some(900),
            reasoning_tokens: Some(64),
            reasoning_basis: Some("reported".into()),
            ..row(
                "run-cached-reasoning",
                2,
                85,
                GEMINI,
                1_115,
                "case_resolved",
            )
        },
    ]
}

/// Write `records` through the gateway's sink and return the one segment.
pub(crate) fn segment(dir: &Path, records: Vec<CallRecord>) -> PathBuf {
    let sink = ParquetSink::new(dir, 1_000).unwrap();
    for r in records {
        sink.record(r);
    }
    sink.flush();
    let mut segments: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(segments.len(), 1, "one flush, one segment");
    segments.remove(0)
}

/// Every row of a parquet file, in file order, every column by name. NULL is
/// JSON null.
pub(crate) fn parquet_rows(path: &Path) -> Vec<Map<String, Value>> {
    let file = std::fs::File::open(path).unwrap();
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)
        .expect("a parquet file")
        .build()
        .unwrap();
    let mut rows = Vec::new();
    for batch in reader {
        let batch = batch.unwrap();
        let schema = batch.schema();
        for i in 0..batch.num_rows() {
            let mut out = Map::new();
            for (field, column) in schema.fields().iter().zip(batch.columns()) {
                let any = column.as_any();
                let value = if column.is_null(i) {
                    Value::Null
                } else if let Some(a) = any.downcast_ref::<Int64Array>() {
                    a.value(i).into()
                } else if let Some(a) = any.downcast_ref::<UInt64Array>() {
                    a.value(i).into()
                } else if let Some(a) = any.downcast_ref::<UInt32Array>() {
                    a.value(i).into()
                } else if let Some(a) = any.downcast_ref::<StringArray>() {
                    a.value(i).into()
                } else {
                    panic!("{}: a type this test does not read", field.name())
                };
                out.insert(field.name().clone(), value);
            }
            rows.push(out);
        }
    }
    rows
}

/// The real binary over `traces`, with nothing from the environment in it.
pub(crate) fn tokenfuse(args: &[&str]) -> String {
    let done = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .args(args)
        .env_remove("TOKENFUSE_PRICE_BOOK")
        .env_remove("TOKENFUSE_BILLING_ACCOUNT_ID")
        .env_remove("TOKENFUSE_BILLING_ACCOUNT_NAME")
        .output()
        .expect("tokenfuse runs");
    assert!(done.status.success(), "tokenfuse {args:?}: {done:?}");
    String::from_utf8(done.stdout).unwrap()
}

fn outcomes_of(traces: &Path) -> String {
    tokenfuse(&["outcomes", "--traces", traces.to_str().unwrap(), "--json"])
}

/// The export of `traces`: the default shape, or `--spec 1.5`.
fn export_of(traces: &Path, ratified: bool) -> String {
    let dir = scratch(if ratified {
        "export-15"
    } else {
        "export-default"
    });
    let out = dir.join("focus.csv");
    let mut args = vec![
        "focus-export",
        "--traces",
        traces.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ];
    if ratified {
        args.extend([
            "--spec",
            "1.5",
            "--billing-account-id",
            ACCOUNT_ID,
            "--billing-account-name",
            ACCOUNT_NAME,
        ]);
    }
    tokenfuse(&args);
    let csv = std::fs::read_to_string(&out).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    csv
}

#[test]
fn the_published_outcome_fixture_is_what_the_binary_prints() {
    let expected = std::fs::read_to_string(file("expected.json")).unwrap();
    assert_eq!(
        outcomes_of(&file("calls.parquet")),
        expected,
        "expected.json is not what the binary prints over calls.parquet"
    );
}

#[test]
fn the_published_default_export_is_what_the_binary_writes() {
    let published = std::fs::read_to_string(file("export-default.csv")).unwrap();
    assert_eq!(export_of(&file("calls.parquet"), false), published);
}

#[test]
fn the_published_1_5_export_is_what_the_binary_writes() {
    let published = std::fs::read_to_string(file("export-1.5.csv")).unwrap();
    assert_eq!(export_of(&file("calls.parquet"), true), published);
}

#[test]
fn the_ndjson_holds_the_rows_of_the_parquet_file() {
    let rows = parquet_rows(&file("calls.parquet"));
    let text = std::fs::read_to_string(file("calls.ndjson")).unwrap();
    let lines: Vec<Map<String, Value>> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("one JSON object a line"))
        .collect();
    assert_eq!(
        lines.len(),
        rows.len(),
        "calls.ndjson and calls.parquet differ in rows"
    );
    for (i, (line, row)) in lines.iter().zip(&rows).enumerate() {
        assert_eq!(
            line,
            row,
            "calls.ndjson line {} is not the parquet row",
            i + 1
        );
    }
}

/// The published rows are the ones [`records`] writes through the sink today.
/// Columns appended to the trace after the file was written are not in it, and
/// that is allowed: the trace only grows at its end (invariant 6).
#[test]
fn the_published_parquet_holds_the_rows_this_file_describes() {
    let published = parquet_rows(&file("calls.parquet"));
    let dir = scratch("rows");
    let written = parquet_rows(&segment(&dir, records()));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(published.len(), written.len(), "rows in calls.parquet");
    for (i, (have, want)) in published.iter().zip(&written).enumerate() {
        for (column, value) in have {
            assert_eq!(Some(value), want.get(column), "row {}, {column}", i + 1);
        }
    }
    let schema = ParquetSink::schema();
    let names: Vec<&String> = schema.fields().iter().map(|f| f.name()).collect();
    for column in published[0].keys() {
        assert!(names.contains(&column), "{column} is not a trace column");
    }
    assert!(published[0].contains_key("price_mode"), "the file is short");
}

/// Per outcome, computed by hand from [`records`] and held beside the binary's
/// own answer: `(runs, calls, blocked, microdollars)`.
const BY_HAND: [(Option<&str>, u64, u64, u64, i64); 4] = [
    (Some("abandoned"), 1, 2, 1, 410_007),
    (Some("case_resolved"), 5, 13, 0, 6_018_159),
    (Some("escalated"), 1, 1, 0, 4_083),
    (None, 1, 2, 0, 95_503),
];

fn expected() -> Vec<(Option<String>, u64, u64, u64, i64)> {
    let rows: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(file("expected.json")).unwrap()).unwrap();
    rows.iter()
        .map(|r| {
            (
                r["outcome"].as_str().map(str::to_string),
                r["runs"].as_u64().unwrap(),
                r["calls"].as_u64().unwrap(),
                r["blocked_calls"].as_u64().unwrap(),
                r["total_cost_microusd"].as_i64().unwrap(),
            )
        })
        .collect()
}

#[test]
fn the_expected_figures_are_the_ones_the_runs_add_up_to() {
    let by_hand: Vec<_> = BY_HAND
        .iter()
        .map(|(o, a, b, c, d)| (o.map(str::to_string), *a, *b, *c, *d))
        .collect();
    assert_eq!(expected(), by_hand, "expected.json");
    // A reader that rounds each call to cents before it adds gets another
    // figure, so summing in anything but microdollars shows.
    let in_cents: i64 = records()
        .iter()
        .filter(|r| r.decision != "budget_exceeded")
        .map(|r| (r.cost_microusd + 5_000) / 10_000 * 10_000)
        .sum();
    let exact: i64 = BY_HAND.iter().map(|r| r.4).sum();
    assert_ne!(in_cents, exact);
}

/// Each run's cost under the label of its last labelled step, from an export's
/// own columns, as a reader of the CSV does it.
fn by_outcome(csv: &str, cost: &str) -> BTreeMap<Option<String>, i64> {
    let mut lines = csv.lines();
    let header = fields(lines.next().expect("a header"));
    let rows: Vec<Row> = lines
        .map(|l| header.iter().cloned().zip(fields(l)).collect())
        .collect();
    let mut label: BTreeMap<&str, (u32, &str)> = BTreeMap::new();
    for r in &rows {
        let (run, tag) = (col(r, "x_run_id"), col(r, "x_outcome"));
        let step: u32 = col(r, "x_step").parse().unwrap();
        if !tag.is_empty() && label.get(run).is_none_or(|(s, _)| step >= *s) {
            label.insert(run, (step, tag));
        }
    }
    let mut out = BTreeMap::new();
    for r in &rows {
        let tag = label.get(col(r, "x_run_id")).map(|(_, t)| t.to_string());
        *out.entry(tag).or_insert(0) += micro(col(r, cost));
    }
    out
}

#[test]
fn each_outcomes_cost_in_both_exports_sums_to_the_expected_figure() {
    let want: BTreeMap<Option<String>, i64> = expected().into_iter().map(|r| (r.0, r.4)).collect();
    let default = std::fs::read_to_string(file("export-default.csv")).unwrap();
    assert_eq!(
        by_outcome(&default, "BilledCost"),
        want,
        "export-default.csv"
    );
    let ratified = std::fs::read_to_string(file("export-1.5.csv")).unwrap();
    assert_eq!(
        by_outcome(&ratified, "EffectiveCost"),
        want,
        "export-1.5.csv"
    );
}

/// Writes the published files. Never part of the plain run.
#[test]
#[ignore = "writes contracts/fixtures/outcomes; run it on purpose"]
fn regenerate_the_published_outcome_fixture() {
    let dir = published();
    std::fs::create_dir_all(&dir).unwrap();
    let traces = scratch("regenerate");
    let parquet = dir.join("calls.parquet");
    std::fs::copy(segment(&traces, records()), &parquet).unwrap();
    let _ = std::fs::remove_dir_all(&traces);
    let ndjson: String = parquet_rows(&parquet)
        .into_iter()
        .map(|row| format!("{}\n", Value::Object(row)))
        .collect();
    std::fs::write(dir.join("calls.ndjson"), ndjson).unwrap();
    std::fs::write(dir.join("expected.json"), outcomes_of(&parquet)).unwrap();
    std::fs::write(dir.join("export-default.csv"), export_of(&parquet, false)).unwrap();
    std::fs::write(dir.join("export-1.5.csv"), export_of(&parquet, true)).unwrap();
}
