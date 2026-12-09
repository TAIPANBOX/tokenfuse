//! Invariant 155 end to end: a Parquet trace written by the real sink, then
//! the real `tokenfuse cache-floor` binary over it. The trace holds the
//! workload that started this (2,900-token prompts to `gemini-2.5-pro`, which
//! the Gemini API has served with `gemini-3.8-flash` since 2026-12-01, floor
//! 4,096), an OpenAI workload whose prompts clear their 1,024 floor once its
//! cached tokens are counted, a refused call that must not be read, and a
//! DeepSeek workload whose vendor names no floor.

use std::process::Command;
use std::sync::Arc;
use tokenfuse_gateway::sink::{CallRecord, EventSink, ParquetSink};

const DAY: i64 = 86_400_000;

#[allow(clippy::too_many_arguments)]
fn record(
    ts: i64,
    key: &str,
    agent: &str,
    model: &str,
    decision: &str,
    input: u64,
    cache_read: Option<u64>,
    cache_write: Option<u64>,
) -> CallRecord {
    CallRecord {
        ts_millis: ts,
        run_id: format!("run-{ts}"),
        model: model.to_string(),
        decision: decision.to_string(),
        input_tokens: input,
        output_tokens: 100,
        cost_microusd: 1,
        step: 1,
        agent_id: agent.to_string(),
        saved_microusd: 0,
        parent_run_id: String::new(),
        on_behalf_of: String::new(),
        outcome: String::new(),
        key_id: key.to_string(),
        unit: String::new(),
        tool_calls: Some(0),
        tools_offered: None,
        tools_would_prune: None,
        pruned_schema_tokens_est: None,
        identity_reason: None,
        pii_findings: None,
        price_basis: Some("known".to_string()),
        cache_read_tokens: cache_read,
        cache_write_tokens: cache_write,
        cache_write_1h_tokens: None,
        reasoning_tokens: None,
    }
}

fn write_trace(dir: &std::path::Path) {
    let sink = Arc::new(ParquetSink::new(dir, 1).unwrap());
    let base = 1_765_000_000_000;
    for i in 0..10 {
        sink.record(record(
            base + i * DAY / 9,
            "inbox-key",
            "agent://acme/inbox-hero",
            "gemini-2.5-pro",
            "allow",
            2_900,
            Some(0),
            Some(0),
        ));
    }
    // 200 uncached, 1,000 read from the cache: a 1,200-token prompt, above
    // gpt-6.1-sol's 1,024 floor although its input count alone is below it.
    for i in 0..4 {
        sink.record(record(
            base + i,
            "ops-key",
            "agent://acme/ops",
            "gpt-6.1-sol",
            "allow",
            200,
            Some(1_000),
            None,
        ));
    }
    // A refusal is not a call the provider served, so it is not read.
    sink.record(record(
        base + 1,
        "ops-key",
        "agent://acme/ops",
        "gpt-6.1-sol",
        "budget_exceeded",
        10,
        None,
        None,
    ));
    sink.record(record(
        base + 2,
        "ds-key",
        "agent://acme/ds",
        "deepseek-flash",
        "allow",
        50,
        None,
        None,
    ));
    drop(sink);
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tokenfuse-cache-floor-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn run(dir: &std::path::Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .arg("cache-floor")
        .args(extra)
        .env("TOKENFUSE_DATA_DIR", dir)
        .env_remove("TOKENFUSE_PRICE_BOOK")
        .output()
        .expect("the binary runs")
}

#[test]
fn the_binary_flags_the_workload_short_of_its_cache_floor_with_its_yearly_cost() {
    let dir = scratch("json");
    write_trace(&dir);
    let out = run(&dir, &["--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON");
    let findings = doc["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 3, "{doc}");
    let inbox = &findings[0];
    assert_eq!(inbox["model"], "gemini-2.5-pro", "{doc}");
    assert_eq!(inbox["key_id"], "inbox-key");
    assert_eq!(inbox["agent_id"], "agent://acme/inbox-hero");
    assert_eq!(inbox["floor_tokens"], 4_096);
    assert_eq!(inbox["calls"], 10);
    assert_eq!(inbox["mean_prompt_tokens"], 2_900);
    assert_eq!(inbox["below_floor_permille"], 1_000);
    assert_eq!(inbox["short_of_floor"], true);
    // 10 x (2,900 x 0.75 - 4,096 x 0.075) = 18,678 micro-USD over one day.
    assert_eq!(inbox["window_saving_microusd"], 18_678);
    assert_eq!(inbox["yearly_saving_microusd"], 6_817_470);
    let ops = findings
        .iter()
        .find(|f| f["model"] == "gpt-6.1-sol")
        .unwrap();
    assert_eq!(ops["calls"], 4, "the refusal is not read: {doc}");
    assert_eq!(ops["mean_prompt_tokens"], 1_200);
    assert_eq!(ops["below_floor_calls"], 0);
    assert_eq!(ops["short_of_floor"], false);
    let ds = findings
        .iter()
        .find(|f| f["model"] == "deepseek-flash")
        .unwrap();
    assert!(ds["floor_tokens"].is_null(), "{doc}");
    assert_eq!(ds["short_of_floor"], false);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_table_says_short_and_names_the_yearly_cost() {
    let dir = scratch("text");
    write_trace(&dir);
    let out = run(&dir, &[]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains(
            "SHORT key=inbox-key agent=agent://acme/inbox-hero model=gemini-2.5-pro floor=4096"
        ),
        "{text}"
    );
    assert!(text.contains("yearly=$6.817470"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_unknown_argument_is_refused_and_a_missing_trace_is_no_calls() {
    let dir = scratch("missing");
    let out = run(&dir, &["--nope"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--nope"));
    let out = run(&dir, &[]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("no admitted calls"));
}
