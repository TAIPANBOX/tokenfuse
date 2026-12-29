//! Invariant 181, the seam the unit tests in `otel.rs` cannot see: the real
//! binary reads `TOKENFUSE_OTLP_SEMCONV` and the span it sends to a collector
//! is written in the names that word chose.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use axum::{routing::post, Router};
use serde_json::{json, Value};
use tokio::sync::mpsc;

const CEILING: Duration = Duration::from_secs(20);
const AGENT: &str = "agent://acme.example/support/triage";

/// The gateway, killed when the test ends however it ends.
struct Gateway(Child);

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_addr() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

/// One call through a gateway started with `semconv`, and the span a collector
/// received for it, with the gateway's own log beside it.
async fn span_of_one_call(semconv: Option<&str>) -> (Value, String) {
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let collector = Router::new().route(
        "/v1/traces",
        post(move |body: String| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(body);
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector_addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, collector).await.unwrap() });

    let addr = free_addr();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tokenfuse"));
    cmd.env("TOKENFUSE_PROFILE", "observe")
        .env("TOKENFUSE_ALLOW_STUB", "1")
        .env("TOKENFUSE_ADDR", &addr)
        .env(
            "TOKENFUSE_OTLP_ENDPOINT",
            format!("http://{collector_addr}"),
        )
        .env_remove("TOKENFUSE_OTLP_SEMCONV")
        .env_remove("TOKENFUSE_UPSTREAM")
        .env_remove("TOKENFUSE_CLIENT_KEYS")
        .env_remove("TOKENFUSE_IDENTITY_MAP")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(word) = semconv {
        cmd.env("TOKENFUSE_OTLP_SEMCONV", word);
    }
    let mut child = Gateway(cmd.spawn().expect("the tokenfuse binary starts"));

    let log = Arc::new(Mutex::new(String::new()));
    let (ready_tx, mut ready_rx) = mpsc::unbounded_channel::<()>();
    let stdout = child.0.stdout.take().expect("stdout piped");
    let written = log.clone();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let listening = line.contains("tokenfuse gateway listening");
            written.lock().unwrap().push_str(&line);
            written.lock().unwrap().push('\n');
            if listening {
                let _ = ready_tx.send(());
            }
        }
    });
    tokio::time::timeout(CEILING, ready_rx.recv())
        .await
        .expect("the gateway listens in time")
        .expect("the gateway listens before it exits");

    let answer = reqwest::Client::new()
        .post(format!("http://{addr}/v1/messages"))
        .header("x-fuse-run-id", "otlp-names")
        .header("x-fuse-budget-usd", "1")
        .header("x-fuse-agent-id", AGENT)
        .json(&json!({
            "model": "claude-haiku-5-5",
            "max_tokens": 16,
            "messages": [{"role": "user", "content": "PROMPT-TEXT-NOT-FOR-SPANS"}]
        }))
        .send()
        .await
        .expect("the gateway answers");
    assert_eq!(answer.status(), 200);
    let _ = answer.bytes().await;

    let body = tokio::time::timeout(CEILING, rx.recv())
        .await
        .expect("a span reaches the collector in time")
        .expect("the collector is up");
    assert!(!body.contains("PROMPT-TEXT-NOT-FOR-SPANS"), "{body}");
    let sent: Value = serde_json::from_str(&body).expect("the export is JSON");
    let span = sent["resourceSpans"][0]["scopeSpans"][0]["spans"][0].clone();
    let log = log.lock().unwrap().clone();
    (span, log)
}

fn text<'a>(span: &'a Value, key: &str) -> Option<&'a str> {
    span["attributes"]
        .as_array()
        .expect("a span has attributes")
        .iter()
        .find(|a| a["key"] == key)
        .and_then(|a| a["value"]["stringValue"].as_str())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binary_writes_the_names_the_variable_chose() {
    let (span, _) = span_of_one_call(Some("latest")).await;
    assert_eq!(span["name"], "chat claude-haiku-5-5");
    assert_eq!(text(&span, "tokenfuse.semconv"), Some("latest"));
    assert_eq!(text(&span, "gen_ai.system"), None);
    assert_eq!(text(&span, "gen_ai.agent.id"), Some(AGENT));

    let (span, _) = span_of_one_call(None).await;
    assert_eq!(span["name"], "llm.call");
    assert_eq!(text(&span, "tokenfuse.semconv"), Some("transition"));
    assert_eq!(text(&span, "gen_ai.system"), Some("anthropic"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mistyped_word_keeps_the_old_names_and_is_said() {
    let (span, log) = span_of_one_call(Some("lattest")).await;
    assert_eq!(span["name"], "llm.call");
    assert_eq!(text(&span, "tokenfuse.semconv"), Some("transition"));
    assert!(
        log.contains("TOKENFUSE_OTLP_SEMCONV") && log.contains("lattest"),
        "the log does not name the variable and the value: {log}"
    );
}
