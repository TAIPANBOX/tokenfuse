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
    record_1h(
        ts,
        key,
        agent,
        model,
        decision,
        input,
        cache_read,
        cache_write,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn record_1h(
    ts: i64,
    key: &str,
    agent: &str,
    model: &str,
    decision: &str,
    input: u64,
    cache_read: Option<u64>,
    cache_write: Option<u64>,
    cache_write_1h: Option<u64>,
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
        cache_write_1h_tokens: cache_write_1h,
        reasoning_tokens: None,
        reasoning_basis: None,
        provider_name: None,
        invoice_issuer_name: None,
        tool_result_tokens_est: None,
        tool_result_new_tokens_est: None,
        tool_result_count: None,
        price_mode: None,
    }
}

fn write_trace(dir: &std::path::Path) {
    let sink = Arc::new(ParquetSink::new(dir, 1).unwrap());
    let base = 1_765_000_000_000;
    for i in 0..10 {
        sink.record(record(
            base + i * DAY / 10,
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
    // Ten calls 2.4 hours apart: the 5-minute cache is gone before each
    // call, so every padded call writes the prefix, 4,096 x 0.75 = 3,072
    // micro-USD against 2,900 x 0.75 = 2,175 today: -897 a call.
    assert_eq!(inbox["cache_ttl"]["seconds"], 300);
    assert_eq!(inbox["would_read_calls"], 0);
    assert_eq!(inbox["window_saving_microusd"], -8_970);
    assert_eq!(inbox["yearly_saving_microusd"], -3_274_050);
    assert_eq!(inbox["padding_pays"], false);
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
    assert!(
        text.contains("yearly=-$3.274050 (padding does not pay)"),
        "{text}"
    );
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

fn json_of(dir: &std::path::Path) -> serde_json::Value {
    let out = run(dir, &["--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("JSON")
}

/// A trace directory that exists and cannot be read is an error, never an
/// empty report: a corrupt segment reads as "no admitted calls" otherwise.
#[test]
fn a_trace_that_cannot_be_read_is_an_error_not_an_empty_report() {
    let dir = scratch("corrupt");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("calls-0.parquet"), b"this is not parquet").unwrap();
    let out = run(&dir, &[]);
    assert!(
        !out.status.success(),
        "a corrupt trace was reported: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A counter above `i64::MAX` (a hostile provider count the parser kept)
/// does not fail the read and empty the report: it saturates.
#[test]
fn a_counter_above_i64_max_is_read_not_a_failed_report() {
    let dir = scratch("huge");
    let sink = Arc::new(ParquetSink::new(&dir, 1).unwrap());
    let base = 1_765_000_000_000;
    sink.record(record(
        base,
        "k",
        "agent://acme/a",
        "gemini-3.8-flash",
        "allow",
        u64::MAX,
        Some(0),
        Some(0),
    ));
    sink.record(record(
        base + 1,
        "k",
        "agent://acme/b",
        "gemini-3.8-flash",
        "allow",
        2_000,
        Some(0),
        Some(0),
    ));
    drop(sink);
    let doc = json_of(&dir);
    let findings = doc["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{doc}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A call below the floor that was nonetheless read from the cache (a
/// platform whose floor was lower when it ran) is priced at what it cost:
/// 100 x 0.75 + 2,800 x 0.075 = 285 micro-USD. Alone in its workload, the
/// padded call would write the prefix, 4,096 x 0.75 = 3,072: -2,787.
#[test]
fn a_call_already_read_from_the_cache_is_priced_at_what_it_cost() {
    let dir = scratch("cached");
    let sink = Arc::new(ParquetSink::new(&dir, 1).unwrap());
    sink.record(record(
        1_765_000_000_000,
        "k",
        "agent://acme/a",
        "gemini-2.5-pro",
        "allow",
        100,
        Some(2_800),
        Some(0),
    ));
    drop(sink);
    let doc = json_of(&dir);
    let f = &doc["findings"][0];
    assert_eq!(f["below_floor_calls"], 1, "{doc}");
    assert_eq!(f["window_saving_microusd"], -2_787, "{doc}");
    assert_eq!(f["yearly_saving_microusd"], -1_017_255, "{doc}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A row settled without usage carries no token counts: its prompt is not
/// zero, it is unknown, so the workload is not called short for it.
#[test]
fn a_row_with_no_token_counts_is_unmeasured_not_a_short_prompt() {
    let dir = scratch("unmeasured");
    let sink = Arc::new(ParquetSink::new(&dir, 1).unwrap());
    for i in 0..3 {
        sink.record(record(
            1_765_000_000_000 + i,
            "k",
            "agent://acme/a",
            "gemini-3.8-flash",
            "allow",
            0,
            None,
            None,
        ));
    }
    sink.record(record(
        1_765_000_000_010,
        "k",
        "agent://acme/a",
        "gemini-3.8-flash",
        "allow",
        9_000,
        Some(0),
        Some(0),
    ));
    drop(sink);
    let doc = json_of(&dir);
    let f = &doc["findings"][0];
    assert_eq!(f["calls"], 4, "{doc}");
    assert_eq!(f["unmeasured_calls"], 3, "{doc}");
    assert_eq!(f["mean_prompt_tokens"], 9_000, "{doc}");
    assert_eq!(f["below_floor_calls"], 0, "{doc}");
    assert_eq!(f["short_of_floor"], false, "{doc}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The window printed is the window scaled by: a day and a half is two days,
/// both on the page and in the yearly figure: the short call writes the
/// prefix (-897), so -897 x 365 / 2 = -163,702.5, rounded down.
#[test]
fn the_window_printed_is_the_window_scaled_by() {
    let dir = scratch("window");
    let sink = Arc::new(ParquetSink::new(&dir, 1).unwrap());
    let base = 1_765_000_000_000;
    for ts in [base, base + DAY + DAY / 2] {
        sink.record(record(
            ts,
            "k",
            "agent://acme/a",
            "gemini-2.5-pro",
            "allow",
            if ts == base { 2_900 } else { 9_000 },
            Some(0),
            Some(0),
        ));
    }
    drop(sink);
    let doc = json_of(&dir);
    assert_eq!(doc["window_days"], 2, "{doc}");
    assert_eq!(
        doc["findings"][0]["yearly_saving_microusd"], -163_703,
        "{doc}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Inbox Hero's rate, 9.5 calls a second (one every 105 ms), read from a
/// real trace: the 48 calls of the first five seconds write the padded prefix
/// and the other 152 read it. 152 x (2,175 - 307.2) - 48 x 897 = 240,849.6
/// micro-USD for the window, 87,910,104 a year.
#[test]
fn a_dense_stream_in_the_trace_pays_for_its_padding() {
    let dir = scratch("dense");
    let sink = Arc::new(ParquetSink::new(&dir, 1).unwrap());
    for i in 0..200 {
        sink.record(record(
            1_765_000_000_000 + i * 105,
            "inbox-key",
            "agent://acme/inbox-hero",
            "gemini-2.5-pro",
            "allow",
            2_900,
            Some(0),
            Some(0),
        ));
    }
    drop(sink);
    let doc = json_of(&dir);
    let f = &doc["findings"][0];
    assert_eq!(f["would_read_calls"], 152, "{doc}");
    assert_eq!(f["window_saving_microusd"], 240_849, "{doc}");
    assert_eq!(f["yearly_saving_microusd"], 87_910_104, "{doc}");
    assert_eq!(doc["min_read_delay_seconds"], 5, "{doc}");
    assert_eq!(f["padding_pays"], true, "{doc}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The trace's 1-hour cache writes are read and priced at the 1-hour rate:
/// two Claude Haiku 4.5 calls of 500 input and 3,000 written on the 1-hour
/// lifetime, ten seconds apart, cost 500 + 3,000 x 2.00 = 6,500 each. Padded: one writes (6,500 -
/// 5,120 = 1,380), one reads (6,500 - 409.6 = 6,090.4): 7,470.4.
#[test]
fn the_traces_one_hour_cache_writes_are_priced_at_their_rate() {
    let dir = scratch("one-hour");
    let sink = Arc::new(ParquetSink::new(&dir, 1).unwrap());
    for i in 0..2 {
        sink.record(record_1h(
            1_765_000_000_000 + i * 10_000,
            "k",
            "agent://acme/a",
            "claude-haiku-4-5",
            "allow",
            500,
            Some(0),
            Some(3_000),
            Some(3_000),
        ));
    }
    drop(sink);
    let doc = json_of(&dir);
    assert_eq!(doc["findings"][0]["window_saving_microusd"], 7_470, "{doc}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A C1 control or a bidirectional override in an agent id reaches the JSON
/// escaped, never raw, and the id reads back as sent.
#[test]
fn the_json_never_writes_a_hiding_character_raw() {
    let dir = scratch("escape");
    let id = "agent://x/\u{9b}2J\u{202e}evil";
    let sink = Arc::new(ParquetSink::new(&dir, 1).unwrap());
    sink.record(record(
        1_765_000_000_000,
        "k",
        id,
        "gemini-2.5-pro",
        "allow",
        2_900,
        Some(0),
        Some(0),
    ));
    drop(sink);
    let out = run(&dir, &["--json"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        !text.contains('\u{9b}') && !text.contains('\u{202e}'),
        "{text:?}"
    );
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["findings"][0]["agent_id"], id);
    let _ = std::fs::remove_dir_all(&dir);
}
