//! Invariants 176 and 177, end to end: the trace and the default FOCUS export
//! say what part of a call's input was tool results, as an estimate that is off
//! until asked for, and say which price mode the call was priced in.
//!
//! The real path: `app()`, the real `HttpProvider` against a local upstream, a
//! Parquet trace, then the real `tokenfuse focus-export` over that trace.
//!
//! The estimate is 4 characters to a token, each result rounded up on its own.

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use tokenfuse_core::{Ledger, Mode, Policy};
use tokenfuse_gateway::defaults::ToolResultTokensMode;
use tokenfuse_gateway::provider::HttpProvider;
use tokenfuse_gateway::sink::{EventSink, ParquetSink};
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wire::Wire;
use tower::ServiceExt;

const ANTHROPIC: &str = r#"{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-6","content":[{"type":"text","text":"hi"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":20}}"#;
const ANTHROPIC_STANDARD: &str = r#"{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-6","content":[{"type":"text","text":"hi"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":20,"speed":"standard"}}"#;
const OPENAI: &str = r#"{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":950,"completion_tokens":120,"total_tokens":1070}}"#;

/// A streamed answer: the input counted on `message_start`, the output on the
/// closing `message_delta`.
const ANTHROPIC_STREAM: &str = concat!(
    "event: message_start\n",
    r#"data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-6","content":[],"usage":{"input_tokens":10,"output_tokens":1}}}"#,
    "\n\nevent: content_block_start\n",
    r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
    "\n\nevent: content_block_delta\n",
    r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}"#,
    "\n\nevent: content_block_stop\n",
    r#"data: {"type":"content_block_stop","index":0}"#,
    "\n\nevent: message_delta\n",
    r#"data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":20}}"#,
    "\n\nevent: message_stop\n",
    r#"data: {"type":"message_stop"}"#,
    "\n\n",
);

const ESTIMATES: [&str; 3] = [
    "x_tool_result_tokens_est",
    "x_tool_result_new_tokens_est",
    "x_tool_result_count",
];

/// Serves one HTTP answer on a local port and returns its address.
async fn upstream(body: &'static str) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 16384];
        // Never parsed; drained so the client's write completes first.
        #[allow(clippy::unused_io_amount)]
        socket.read(&mut request).await.unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            if body.starts_with("event:") {
                "text/event-stream"
            } else {
                "application/json"
            },
            body.len()
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(body.as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    address
}

/// One call through the router to an upstream answering `answer`, into `sink`.
/// `mode` is `None` for a gateway nobody told anything about tool results.
struct Sent {
    wire: Wire,
    run: &'static str,
    mode: Option<ToolResultTokensMode>,
    body: Value,
    answer: &'static str,
    budget: &'static str,
}

async fn call(sink: Arc<ParquetSink>, sent: Sent) -> StatusCode {
    let address = upstream(sent.answer).await;
    let mut st = AppState::new(
        Arc::new(Ledger::new()),
        Arc::new(tokenfuse_gateway::pricebook::default_price_book()),
        Arc::new(Policy {
            mode: Mode::Enforce,
            ..Default::default()
        }),
        Arc::new(HttpProvider::new(format!("http://{address}"))),
        "tool-results",
    )
    .with_wire(sent.wire)
    .with_sink(sink);
    if let Some(mode) = sent.mode {
        st = st.with_tool_result_tokens(mode);
    }
    let path = match sent.wire {
        Wire::OpenAi => "/v1/chat/completions",
        _ => "/v1/messages",
    };
    let request = Request::post(path)
        .header("content-type", "application/json")
        .header("x-fuse-run-id", sent.run)
        .header("x-fuse-budget-usd", sent.budget)
        .body(Body::from(sent.body.to_string()))
        .unwrap();
    let response = tokenfuse_gateway::app(st).oneshot(request).await.unwrap();
    let status = response.status();
    let _ = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    status
}

/// Two tool results, one before the last assistant turn (10 characters) and one
/// after it (5 and 8 characters of text, beside an image that is not text).
fn two_results() -> Value {
    json!({
        "model": "claude-opus-5-6",
        "max_tokens": 1000,
        "messages": [
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "t1", "name": "get", "input": {}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": "xxxxxxxxxx"}
            ]},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "t2", "name": "read", "input": {}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t2", "content": [
                    {"type": "text", "text": "aaaaa"},
                    {"type": "text", "text": "bbbbbbbb"},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png",
                        "data": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="}}
                ]}
            ]}
        ]
    })
}

fn no_results() -> Value {
    json!({
        "model": "claude-opus-5-6",
        "max_tokens": 1000,
        "messages": [{"role": "user", "content": "hi"}]
    })
}

fn anthropic(run: &'static str, mode: Option<ToolResultTokensMode>, body: Value) -> Sent {
    Sent {
        wire: Wire::Anthropic,
        run,
        mode,
        body,
        answer: ANTHROPIC,
        budget: "5",
    }
}

/// RFC 4180 fields of one CSV line.
fn fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', _) => quoted = !quoted,
            (',', false) => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

type Row = BTreeMap<String, String>;

/// The default export of `traces`, written by the real binary.
fn export(traces: &Path, out: &Path) -> (Vec<String>, Vec<Row>) {
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .arg("focus-export")
        .arg("--traces")
        .arg(traces)
        .arg("--out")
        .arg(out)
        .env_remove("TOKENFUSE_UPSTREAM")
        .env_remove("TOKENFUSE_PRICE_BOOK")
        .status()
        .expect("the export runs");
    assert!(status.success(), "focus-export exited {status}");
    let csv = std::fs::read_to_string(out).unwrap();
    let mut lines = csv.lines();
    let header = fields(lines.next().expect("a header"));
    let rows = lines
        .map(|l| {
            let v = fields(l);
            assert_eq!(v.len(), header.len(), "a row as wide as the header: {l}");
            header.iter().cloned().zip(v).collect()
        })
        .collect();
    (header, rows)
}

fn col<'a>(row: &'a Row, name: &str) -> &'a str {
    row.get(name)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("the export has no {name} column: {row:?}"))
}

fn one<'a>(rows: &'a [Row], run: &str) -> &'a Row {
    let found: Vec<&Row> = rows.iter().filter(|r| col(r, "x_run_id") == run).collect();
    assert_eq!(found.len(), 1, "one row for {run}: {rows:?}");
    found[0]
}

fn estimates(row: &Row) -> [&str; 3] {
    ESTIMATES.map(|c| col(row, c))
}

fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tf-tool-results-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("traces")).unwrap();
    dir
}

fn sink_in(traces: &Path) -> Arc<ParquetSink> {
    Arc::new(ParquetSink::new(traces.to_str().unwrap(), 1).unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_says_how_much_of_its_input_was_tool_results_only_when_asked() {
    let dir = scratch("estimate");
    let traces = dir.join("traces");
    let sink = sink_in(&traces);
    let on = Some(ToolResultTokensMode::Estimate);
    for sent in [
        anthropic("run-on", on, two_results()),
        anthropic("run-unset", None, two_results()),
        anthropic("run-off", Some(ToolResultTokensMode::Off), two_results()),
        anthropic("run-none", on, no_results()),
    ] {
        assert_eq!(call(sink.clone(), sent).await, StatusCode::OK);
    }
    sink.flush();

    let (header, rows) = export(&traces, &dir.join("focus.csv"));
    assert_eq!(header.len(), 42, "{header:?}");
    assert_eq!(
        &header[36..],
        [
            "x_step",
            "x_cost_only",
            "x_price_mode",
            "x_tool_result_tokens_est",
            "x_tool_result_new_tokens_est",
            "x_tool_result_count",
        ],
        "appended after x_reasoning_basis, in order"
    );

    let on = one(&rows, "run-on");
    // ceil(10/4) = 3 for the old result, ceil(13/4) = 4 for the new one.
    assert_eq!(estimates(on), ["7", "4", "2"]);
    assert_eq!(
        col(on, "x_tokens_in"),
        "10",
        "the billed input is the provider's"
    );
    assert_eq!(col(on, "x_step"), "1");
    assert_eq!(col(on, "x_cost_only"), "false");
    assert_eq!(col(on, "x_price_mode"), "standard");

    for run in ["run-unset", "run-off"] {
        let row = one(&rows, run);
        assert_eq!(estimates(row), ["", "", ""], "{run}: not measured is blank");
        assert_eq!(
            col(row, "x_price_mode"),
            "standard",
            "{run}: always written"
        );
    }
    assert_eq!(
        estimates(one(&rows, "run-none")),
        ["0", "0", "0"],
        "measured, and there were none"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tool_message_on_the_openai_wire_is_a_tool_result() {
    let dir = scratch("openai");
    let traces = dir.join("traces");
    let sink = sink_in(&traces);
    let body = json!({
        "model": "gpt-4o",
        "max_tokens": 1000,
        "messages": [
            {"role": "user", "content": "go"},
            {"role": "assistant", "content": null, "tool_calls": [
                {"id": "a", "type": "function", "function": {"name": "f", "arguments": "{}"}},
                {"id": "b", "type": "function", "function": {"name": "g", "arguments": "{}"}}
            ]},
            {"role": "tool", "tool_call_id": "a", "content": "123456789"},
            {"role": "tool", "tool_call_id": "b", "content": "1"}
        ]
    });
    let status = call(
        sink.clone(),
        Sent {
            wire: Wire::OpenAi,
            run: "run-openai",
            mode: Some(ToolResultTokensMode::Estimate),
            body,
            answer: OPENAI,
            budget: "5",
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    sink.flush();

    let (_, rows) = export(&traces, &dir.join("focus.csv"));
    // ceil(9/4) = 3 and ceil(1/4) = 1, both after the last assistant turn.
    assert_eq!(estimates(one(&rows, "run-openai")), ["4", "4", "2"]);
    assert_eq!(col(one(&rows, "run-openai"), "x_tokens_in"), "950");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_says_the_price_mode_it_was_priced_in() {
    let dir = scratch("mode");
    let traces = dir.join("traces");
    let sink = sink_in(&traces);
    let asking = |extra: Value| {
        let mut body = no_results();
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        body
    };
    let both = json!({"speed": "fast", "inference_geo": "us"});
    // The answer says nothing, so the request's word stands.
    let fast = anthropic("run-fast", None, asking(json!({"speed": "fast"})));
    let resident = anthropic("run-fast-resident", None, asking(both.clone()));
    // The answer says the call was served at the standard speed.
    let mut served_standard = anthropic("run-served-standard", None, asking(both.clone()));
    served_standard.answer = ANTHROPIC_STANDARD;
    for sent in [fast, resident, served_standard] {
        assert_eq!(call(sink.clone(), sent).await, StatusCode::OK);
    }
    // Refused before it was sent: the mode its estimate was priced in.
    let mut refused = anthropic(
        "run-refused",
        Some(ToolResultTokensMode::Estimate),
        asking(both),
    );
    refused.budget = "0.000001";
    assert_eq!(
        call(sink.clone(), refused).await,
        StatusCode::PAYMENT_REQUIRED
    );
    sink.flush();

    let (_, rows) = export(&traces, &dir.join("focus.csv"));
    for (run, mode) in [
        ("run-fast", "fast"),
        ("run-fast-resident", "fast+resident"),
        ("run-served-standard", "standard+resident"),
        ("run-refused", "fast+resident"),
    ] {
        assert_eq!(col(one(&rows, run), "x_price_mode"), mode, "{run}");
    }
    let refused = one(&rows, "run-refused");
    assert_eq!(col(refused, "x_blocked"), "true");
    assert_eq!(
        estimates(refused),
        ["", "", ""],
        "a call that was never sent carries no estimate"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The streamed path settles in a different place; its row says the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_call_carries_the_estimate_and_the_price_mode() {
    let dir = scratch("stream");
    let traces = dir.join("traces");
    let sink = sink_in(&traces);
    let mut body = two_results();
    body["stream"] = json!(true);
    body["speed"] = json!("fast");
    let mut sent = anthropic("run-stream", Some(ToolResultTokensMode::Estimate), body);
    sent.answer = ANTHROPIC_STREAM;
    assert_eq!(call(sink.clone(), sent).await, StatusCode::OK);
    sink.flush();

    let (_, rows) = export(&traces, &dir.join("focus.csv"));
    let row = one(&rows, "run-stream");
    assert_eq!(estimates(row), ["7", "4", "2"]);
    assert_eq!(col(row, "x_price_mode"), "fast");
    assert_eq!(col(row, "x_tokens_in"), "10");
    assert_eq!(
        col(row, "x_tokens_out"),
        "20",
        "the stream settled on its usage"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A trace segment written before these columns existed (the twelve columns of
/// the first P3 trace) beside one the current gateway wrote.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_segment_written_before_the_columns_existed_exports_them_blank() {
    use datafusion::arrow::array::{Int64Array, StringArray, UInt32Array, UInt64Array};
    use datafusion::arrow::datatypes::{DataType, Field, Schema};
    use datafusion::arrow::record_batch::RecordBatch;
    use datafusion::parquet::arrow::ArrowWriter;

    let dir = scratch("old");
    let traces = dir.join("traces");
    let old = Arc::new(Schema::new(vec![
        Field::new("ts_millis", DataType::Int64, false),
        Field::new("run_id", DataType::Utf8, false),
        Field::new("model", DataType::Utf8, false),
        Field::new("decision", DataType::Utf8, false),
        Field::new("input_tokens", DataType::UInt64, false),
        Field::new("output_tokens", DataType::UInt64, false),
        Field::new("cost_microusd", DataType::Int64, false),
        Field::new("step", DataType::UInt32, false),
        Field::new("agent_id", DataType::Utf8, false),
        Field::new("saved_microusd", DataType::Int64, false),
        Field::new("parent_run_id", DataType::Utf8, false),
        Field::new("on_behalf_of", DataType::Utf8, false),
    ]));
    let batch = RecordBatch::try_new(
        old.clone(),
        vec![
            Arc::new(Int64Array::from(vec![0i64])),
            Arc::new(StringArray::from(vec!["run-old"])),
            Arc::new(StringArray::from(vec!["claude-opus-5-6"])),
            Arc::new(StringArray::from(vec!["allow"])),
            Arc::new(UInt64Array::from(vec![10u64])),
            Arc::new(UInt64Array::from(vec![20u64])),
            Arc::new(Int64Array::from(vec![440i64])),
            Arc::new(UInt32Array::from(vec![3u32])),
            Arc::new(StringArray::from(vec![""])),
            Arc::new(Int64Array::from(vec![0i64])),
            Arc::new(StringArray::from(vec![""])),
            Arc::new(StringArray::from(vec![""])),
        ],
    )
    .unwrap();
    {
        let file = std::fs::File::create(traces.join("calls-old.parquet")).unwrap();
        let mut w = ArrowWriter::try_new(file, old, None).unwrap();
        w.write(&batch).unwrap();
        w.close().unwrap();
    }
    let sink = sink_in(&traces);
    let new = anthropic(
        "run-new",
        Some(ToolResultTokensMode::Estimate),
        two_results(),
    );
    assert_eq!(call(sink.clone(), new).await, StatusCode::OK);
    sink.flush();

    let (_, rows) = export(&traces, &dir.join("focus.csv"));
    let old_row = one(&rows, "run-old");
    assert_eq!(
        col(old_row, "x_step"),
        "3",
        "the step was always in the trace"
    );
    assert_eq!(col(old_row, "x_cost_only"), "false");
    assert_eq!(
        col(old_row, "x_price_mode"),
        "",
        "the mode was never recorded"
    );
    assert_eq!(estimates(old_row), ["", "", ""]);
    assert_eq!(estimates(one(&rows, "run-new")), ["7", "4", "2"]);
    let _ = std::fs::remove_dir_all(&dir);
}
