//! Invariant 196: a call refused because the policy plane is away for now is still
//! refused, and says that it may be tried again. A verdict never says so, nor does an
//! answer that would be the same next time.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokenfuse_core::{Ledger, Mode, Policy};
use tokenfuse_gateway::provider::StubProvider;
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wardryx::{FailMode, Wardryx, WardryxMode};
use tower::ServiceExt;

use super::silent_peers::{answering, ask, broker, call, head, response, silent, talking};

/// Port 1 refuses every connection on the machines this runs on.
const NOBODY: &str = "http://127.0.0.1:1";

/// Each policy plane, and whether what is wrong with it passes by itself.
async fn planes() -> Vec<(&'static str, String, bool)> {
    let deny = head("application/json") + r#"{"decision":"deny","reason":"no"}"#;
    let odd = head("application/json") + r#"{"decision":"perhaps"}"#;
    vec![
        ("nobody there", NOBODY.to_string(), true),
        ("no answer in time", silent().await.0, true),
        (
            "a 503",
            answering(response("503 Service Unavailable", "{}")).await,
            true,
        ),
        (
            "a 429",
            answering(response("429 Too Many Requests", "{}")).await,
            true,
        ),
        (
            "a wrong key",
            answering(response("401 Unauthorized", "{}")).await,
            false,
        ),
        ("a decision nobody knows", answering(odd).await, false),
        ("a deny", answering(deny).await, false),
    ]
}

fn enforcing(url: &str) -> Arc<Wardryx> {
    Arc::new(Wardryx::new(
        WardryxMode::Enforce,
        FailMode::Closed,
        url,
        None,
        Duration::from_millis(500),
        Duration::ZERO,
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_llm_call_says_whether_its_refusal_passes() {
    for (what, url, passes) in planes().await {
        let st = AppState::new(
            Arc::new(Ledger::new()),
            Arc::new(tokenfuse_gateway::pricebook::default_price_book()),
            Arc::new(Policy {
                mode: Mode::Enforce,
                ..Default::default()
            }),
            Arc::new(StubProvider::default()),
            "policy-plane-away",
        )
        .with_wardryx(enforcing(&url));
        let body = json!({
            "model": "claude-haiku-5-5", "max_tokens": 10,
            "messages": [{ "role": "user", "content": "hi" }],
        });
        let asked = Request::post("/v1/messages")
            .header("x-fuse-run-id", "run-away")
            .header("x-fuse-agent-id", "agent://acme.example/deployer")
            .header("x-fuse-budget-usd", "1")
            .body(Body::from(body.to_string()))
            .unwrap();
        let resp = tokenfuse_gateway::app(st).oneshot(asked).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{what}");
        let wait = resp.headers().get("retry-after").cloned();
        assert_eq!(
            wait.as_ref().map(|v| v.to_str().unwrap()),
            passes.then_some("5"),
            "{what}"
        );
        // Without it the SDKs of the providers give up on any 403.
        let again = resp.headers().get("x-should-retry");
        assert_eq!(
            again.map(|v| v.to_str().unwrap()),
            passes.then_some("true"),
            "{what}"
        );
        let said = resp.into_body().collect().await.unwrap().to_bytes();
        let said: Value = serde_json::from_slice(&said).unwrap();
        assert_eq!(said["error"]["retryable"], json!(passes), "{what}: {said}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_brokered_call_says_whether_its_refusal_passes() {
    for (what, url, passes) in planes().await {
        let (up, hits) = talking().await;
        let mut st = broker(&up);
        st.wardryx = enforcing(&url);
        let out = ask(&st, call()).await;
        assert_said(what, &out.reply["error"], passes);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "{what}: it was sent");
    }
}

/// The gateway that judges the taint of a call can be away too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_the_taint_gate_did_not_judge_says_whether_that_passes() {
    let stop = head("application/json") + r#"{"decision":"deny","reason":"tainted"}"#;
    for (what, url, passes) in [
        ("nobody there", NOBODY.to_string(), true),
        ("no answer in time", silent().await.0, true),
        (
            "a 503",
            answering(response("503 Service Unavailable", "{}")).await,
            true,
        ),
        (
            "a wrong key",
            answering(response("401 Unauthorized", "{}")).await,
            false,
        ),
        ("a stop", answering(stop).await, false),
    ] {
        let (up, hits) = talking().await;
        let mut st = broker(&up);
        st.taint_gateway = Some(url);
        st.taint_failclosed = true;
        let out = ask(&st, call()).await;
        assert_said(what, &out.reply["error"], passes);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "{what}: it was sent");
    }
}

fn assert_said(what: &str, error: &Value, passes: bool) {
    assert_eq!(error["code"], -32004, "{what}: {error}");
    let data = json!({
        "kind": "policy_unavailable", "may_have_run": false, "retry_after_s": 5,
    });
    if passes {
        assert_eq!(error["data"], data, "{what}: {error}");
    } else {
        assert!(error.get("data").is_none(), "{what}: {error}");
        let words = error["message"].as_str().unwrap();
        assert!(!words.contains("repeated"), "{what}: {words}");
    }
}
