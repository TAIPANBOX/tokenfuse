//! Invariant 158, end to end: a call through the Bedrock door is filed under the
//! party that sells it and sends the invoice (AWS), published by the model's
//! vendor (OpenAI for gpt-oss), and its reasoning is named in the FOCUS export.
//!
//! R3 of the Bedrock runs (2026-12-10, tokenfuse v1.29.0 behind Amazon Bedrock's
//! OpenAI-compatible endpoint in eu-central-1) found every Bedrock row naming
//! OpenAI as provider, publisher and invoice issuer, and `x_reasoning_tokens`
//! blank, while R0 had measured about 96 of a one-word answer's 97 output
//! tokens as reasoning text. The upstream body below is R0's, verbatim.
//!
//! The real path: the router and `HttpProvider` against a local upstream, a
//! Parquet trace behind the sink the binary composes, then the real
//! `tokenfuse focus-export`; and the binary itself, started with a Bedrock
//! upstream and with a mistyped seller.

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokenfuse_core::{Ledger, Mode, ModelPrice, Policy, PriceBook};
use tokenfuse_gateway::provider::HttpProvider;
use tokenfuse_gateway::sink::{EventSink, ParquetSink, ProviderNameSink};
use tokenfuse_gateway::{state::AppState, wire::Wire};
use tower::ServiceExt;

const MODEL: &str = "openai.gpt-oss-20b-1:0";

/// The upstream R3 ran the Bedrock door against (`gateway-bedrock.log`).
const BEDROCK_URL: &str =
    "https://bedrock-runtime.eu-central-1.amazonaws.com/openai/v1/chat/completions";

/// R0's answer from that endpoint, verbatim (`probe-openai.gpt-oss-20b-1:0.json`).
const R0_BODY: &str = r#"{"choices":[{"finish_reason":"stop","index":0,"logprobs":null,"message":{"content":"<reasoning>User says: \"Reply with the single word: ready\". The instruction: they want me to reply with the single word \"ready\". There's no extra content. I must respond exactly with \"ready\". The user writes \"Reply with the single word: ready\". So they want me to say \"ready\". I should respond exactly with that word, nothing else. Ensure no extra spaces, only the word. Let's output \"ready\".</reasoning>ready","refusal":null,"role":"assistant"}}],"created":1796908446,"id":"chatcmpl-567a8386-851c-4d6e-a713-c962b27c7d94","model":"openai.gpt-oss-20b-1:0","object":"chat.completion","service_tier":"default","usage":{"completion_tokens":97,"prompt_tokens":74,"total_tokens":171}}"#;

/// The same answer streamed: the reasoning tag split across deltas, the usage
/// on the last chunk.
fn streamed_body() -> String {
    let mut out = String::new();
    for piece in [
        "<reas",
        "oning>User says: reply with the single word ready. So answer ready, nothing else.",
        "</reason",
        "ing>",
        "ready",
    ] {
        let chunk = json!({"choices":[{"index":0,"delta":{"content":piece},"finish_reason":null}]});
        out.push_str(&format!("data: {chunk}\n\n"));
    }
    out.push_str("data: {\"choices\":[],\"usage\":{\"completion_tokens\":30,\"prompt_tokens\":74,\"total_tokens\":104}}\n\ndata: [DONE]\n\n");
    out
}

/// Serves one HTTP answer on a local port and returns its address.
async fn upstream(content_type: &'static str, body: String) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 8192];
        // Never parsed; drained so the client's write completes first.
        #[allow(clippy::unused_io_amount)]
        socket.read(&mut request).await.unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(body.as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    address
}

/// One call through the router to an upstream answering `body`, into `sink`.
async fn call(
    sink: Arc<dyn EventSink>,
    run: &str,
    stream: bool,
    content_type: &'static str,
    body: String,
) {
    let address = upstream(content_type, body).await;
    let prices = PriceBook::new().with(MODEL, ModelPrice::per_mtok_usd(0.07, 0.30, 0.07, 0.07));
    let st = AppState::new(
        Arc::new(Ledger::new()),
        Arc::new(prices),
        Arc::new(Policy {
            mode: Mode::Enforce,
            ..Default::default()
        }),
        Arc::new(HttpProvider::new(format!("http://{address}"))),
        "bedrock-rows",
    )
    .with_wire(Wire::OpenAi)
    .with_sink(sink);
    let response = tokenfuse_gateway::app(st)
        .oneshot(
            Request::post("/v1/chat/completions")
                .header("content-type", "application/json")
                .header("x-fuse-run-id", run)
                .header("x-fuse-budget-usd", "1")
                .body(Body::from(
                    json!({
                        "model": MODEL,
                        "max_tokens": 1000,
                        "stream": stream,
                        "messages": [{"role": "user", "content": "Reply with the single word: ready"}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let _ = to_bytes(response.into_body(), usize::MAX).await.unwrap();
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

/// The default export of `traces`, written by the real binary, keyed by run.
fn export(traces: &Path, out: &Path) -> BTreeMap<String, Row> {
    let status = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .args([
            "focus-export",
            "--traces",
            traces.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .env_remove("TOKENFUSE_UPSTREAM")
        .env_remove("TOKENFUSE_UPSTREAM_PROVIDER")
        .env_remove("TOKENFUSE_PRICE_BOOK")
        .output()
        .expect("the export runs");
    assert!(
        status.status.success(),
        "focus-export exited {}: {}",
        status.status,
        String::from_utf8_lossy(&status.stderr)
    );
    let csv = std::fs::read_to_string(out).unwrap();
    let mut lines = csv.lines();
    let header = fields(lines.next().expect("a header"));
    lines
        .map(|l| {
            let row: Row = header.iter().cloned().zip(fields(l)).collect();
            (row["x_run_id"].clone(), row)
        })
        .collect()
}

fn parties(row: &Row) -> (&str, &str, &str) {
    (
        row["ProviderName"].as_str(),
        row["PublisherName"].as_str(),
        row["InvoiceIssuerName"].as_str(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bedrock_call_is_filed_under_aws_and_names_its_reasoning() {
    let dir = std::env::temp_dir().join(format!("tf-bedrock-rows-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let traces = dir.join("traces");
    std::fs::create_dir_all(&traces).unwrap();
    let parquet = Arc::new(ParquetSink::new(traces.to_str().unwrap(), 1).unwrap());
    // The seller as `serve` decides it from the upstream R3 configured.
    let seller = tokenfuse_gateway::billingparty::from_config(None, Some(BEDROCK_URL))
        .unwrap()
        .expect("a Bedrock upstream names its seller");
    let sink: Arc<dyn EventSink> = Arc::new(ProviderNameSink::new(parquet.clone(), seller));

    call(
        sink.clone(),
        "r0-buffered",
        false,
        "application/json",
        R0_BODY.to_string(),
    )
    .await;
    call(
        sink.clone(),
        "r0-streamed",
        true,
        "text/event-stream",
        streamed_body(),
    )
    .await;
    sink.flush();

    let rows = export(&traces, &dir.join("focus.csv"));
    let buffered = &rows["r0-buffered"];
    assert_eq!(
        parties(buffered),
        ("AWS", "OpenAI", "AWS"),
        "AWS sells gpt-oss on Bedrock and sends the invoice; OpenAI made the model"
    );
    assert_eq!(
        buffered["x_tokens_out"], "97",
        "the billed output keeps its meaning"
    );
    assert_eq!(
        buffered["x_reasoning_tokens"], "96",
        "R0: about 96 of the 97 output tokens were reasoning text"
    );
    assert_eq!(buffered["x_reasoning_basis"], "estimated");
    // 74 x 0.07 + 97 x 0.30 per Mtok = 34.28, ceiled to 35 micro-USD (invariant 67): the
    // reasoning is billed inside the output, never added to it.
    assert_eq!(buffered["BilledCost"], "0.000035");

    let streamed = &rows["r0-streamed"];
    assert_eq!(parties(streamed), ("AWS", "OpenAI", "AWS"));
    assert_eq!(streamed["x_tokens_out"], "30");
    // 75 reasoning characters and 5 answer characters: 30 x 75 / 80 = 28.1, so 28.
    assert_eq!(streamed["x_reasoning_tokens"], "28");
    assert_eq!(streamed["x_reasoning_basis"], "estimated");
    std::fs::remove_dir_all(&dir).ok();
}

const CEILING: Duration = Duration::from_secs(15);

/// The binary decides the seller from its upstream's configuration and stamps
/// it on the trace: a gateway behind a local proxy to Bedrock, named by
/// `TOKENFUSE_UPSTREAM_PROVIDER`, writes rows the export files under AWS, with
/// the invoice issuer `TOKENFUSE_UPSTREAM_INVOICE_ISSUER` names apart. And
/// the same binary started with a plain Bedrock URL says it read AWS from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binary_writes_the_configured_seller_on_every_row() {
    let dir = std::env::temp_dir().join(format!("tf-bedrock-bin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let traces = dir.join("traces");
    std::fs::create_dir_all(&traces).unwrap();
    let address = upstream("application/json", R0_BODY.to_string()).await;
    let gateway = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .env("TOKENFUSE_PROFILE", "observe")
        .env(
            "TOKENFUSE_UPSTREAM",
            format!("http://{address}/openai/v1/chat/completions"),
        )
        .env("TOKENFUSE_WIRE", "openai")
        .env("TOKENFUSE_UPSTREAM_PROVIDER", "AWS")
        .env(
            "TOKENFUSE_UPSTREAM_INVOICE_ISSUER",
            "Amazon Web Services EMEA SARL",
        )
        .env("TOKENFUSE_DATA_DIR", &traces)
        .env("TOKENFUSE_ADDR", &gateway)
        .env_remove("TOKENFUSE_ALLOW_STUB")
        .env_remove("TOKENFUSE_CLIENT_KEYS")
        .env_remove("TOKENFUSE_IDENTITY_MAP")
        .env_remove("TOKENFUSE_PRICE_BOOK")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the gateway starts");
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            tx.send(line).ok();
        }
    });
    let mut seller_line = None;
    let deadline = Instant::now() + CEILING;
    loop {
        let line = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|_| {
                child.kill().ok();
                panic!("the gateway did not start listening")
            });
        if line.contains("seller and invoice issuer") {
            seller_line = Some(line.clone());
        }
        if line.contains("tokenfuse gateway listening") {
            break;
        }
    }
    let request = json!({
        "model": MODEL,
        "max_tokens": 1000,
        "messages": [{"role": "user", "content": "hi"}]
    });
    let response = reqwest::Client::new()
        .post(format!("http://{gateway}/v1/chat/completions"))
        .header("x-fuse-run-id", "bin-bedrock")
        .header("x-fuse-budget-usd", "1")
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    // The trace reaches disk on the two-second flush (invariant 39); a
    // segment that has appeared may still be being written, so the gateway is
    // stopped only after a second more, and SIGTERM flushes what it holds.
    let deadline = Instant::now() + CEILING;
    while std::fs::read_dir(&traces).unwrap().count() == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .ok();
    let deadline = Instant::now() + CEILING;
    while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    child.kill().ok();
    child.wait().ok();
    let line = seller_line.expect("the startup log names the seller");
    assert!(line.contains("AWS"), "{line}");
    let rows = export(&traces, &dir.join("focus.csv"));
    let row = &rows["bin-bedrock"];
    assert_eq!(
        parties(row),
        ("AWS", "OpenAI", "Amazon Web Services EMEA SARL"),
        "the invoice issuer named apart reaches InvoiceIssuerName"
    );
    assert_eq!(row["x_reasoning_tokens"], "96");
    assert_eq!(row["x_reasoning_basis"], "estimated");

    // With no override, the Bedrock URL itself names AWS at startup.
    let mut child = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .env("TOKENFUSE_PROFILE", "observe")
        .env("TOKENFUSE_UPSTREAM", BEDROCK_URL)
        .env("TOKENFUSE_ADDR", "127.0.0.1:0")
        .env_remove("TOKENFUSE_UPSTREAM_PROVIDER")
        .env_remove("TOKENFUSE_UPSTREAM_INVOICE_ISSUER")
        .env_remove("TOKENFUSE_DATA_DIR")
        .env_remove("TOKENFUSE_CLIENT_KEYS")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the gateway starts");
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line.contains("seller and invoice issuer") || line.contains("listening") {
                tx.send(line).ok();
            }
        }
    });
    let first = rx.recv_timeout(CEILING);
    child.kill().ok();
    child.wait().ok();
    let first = first.expect("the gateway logged its seller before listening");
    assert!(
        first.contains("seller and invoice issuer") && first.contains("AWS"),
        "{first}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// An upstream whose host names no seller (a custom domain, a proxy, an IP
/// address) is said at startup as a warning naming the host and the variable
/// that fixes it, because every row then names the model's vendor.
#[test]
fn an_unrecognized_upstream_is_warned_about_at_startup() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .env("TOKENFUSE_PROFILE", "observe")
        .env(
            "TOKENFUSE_UPSTREAM",
            "http://llm.corp.example:4000/v1/chat/completions",
        )
        .env("TOKENFUSE_WIRE", "openai")
        .env("TOKENFUSE_ADDR", "127.0.0.1:0")
        .env_remove("TOKENFUSE_UPSTREAM_PROVIDER")
        .env_remove("TOKENFUSE_DATA_DIR")
        .env_remove("TOKENFUSE_CLIENT_KEYS")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the gateway starts");
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line.contains("TOKENFUSE_UPSTREAM_PROVIDER") || line.contains("listening") {
                tx.send(line).ok();
            }
        }
    });
    let first = rx.recv_timeout(CEILING);
    child.kill().ok();
    child.wait().ok();
    let first = first.expect("the gateway logged before listening");
    assert!(
        first.contains("WARN")
            && first.contains("llm.corp.example")
            && first.contains("TOKENFUSE_UPSTREAM_PROVIDER"),
        "{first}"
    );
}

/// A seller name nobody can put on an invoice row stops the gateway, naming the
/// variable, before it listens.
#[test]
fn a_mistyped_seller_refuses_to_start() {
    for bad in ["\u{0436}", "a\tb"] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
            .env("TOKENFUSE_PROFILE", "observe")
            .env("TOKENFUSE_UPSTREAM", BEDROCK_URL)
            .env("TOKENFUSE_UPSTREAM_PROVIDER", bad)
            .env("TOKENFUSE_ADDR", "127.0.0.1:0")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the gateway starts");
        let deadline = Instant::now() + CEILING;
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break Some(s);
            }
            if Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let Some(status) = status else {
            child.kill().ok();
            child.wait().ok();
            panic!("{bad:?}: the gateway kept running with an unusable seller");
        };
        let mut stderr = String::new();
        std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).ok();
        assert_eq!(status.code(), Some(2), "{bad:?}: {stderr}");
        assert!(
            stderr.contains("TOKENFUSE_UPSTREAM_PROVIDER"),
            "{bad:?}: {stderr}"
        );
    }
}
