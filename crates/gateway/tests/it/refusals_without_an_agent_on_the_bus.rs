//! A call that names no agent gets the same record of a refusal, a shadow
//! verdict or a failure as a call that does: filed under
//! `refusedkeys::UNIDENTIFIED_CALLER`, the subject reserved for the absence.
//!
//! The mirror of the fault invariant 152 closed for `taint_raised`. A call with
//! no `x-fuse-agent-id` and no proven chain was refused 403 `taint_blocked`
//! and the bus held nothing: `taint_block` and `taint_shadow` were handed an
//! empty subject, and the exporter skipped them as `SkippedNoAgentId`. The same
//! held for every other refusal the request path writes (`dlp_block`,
//! `breaker_tripped`, the over-cap chain's `identity_mismatch`), for the shadow
//! findings beside them, and for `dependency_failed`.
//!
//! What stays as it was, held by the last two tests here: a call that names
//! its agent is filed under it, never the reserved subject; and
//! `price_fallback`, which is not a refusal, still leaves an unnamed call
//! uncounted on the bus so the next call that names an agent writes the model.

use async_trait::async_trait;
use axum::body::{to_bytes, Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokenfuse_core::taint::FirewallMode;
use tokenfuse_core::{DlpMode, Ledger, Mode, Policy};
use tokenfuse_gateway::events::EventExporter;
use tokenfuse_gateway::firewall::FirewallConfig;
use tokenfuse_gateway::provider::{Provider, ProviderError, ProviderResponse, UsageSlot};
use tokenfuse_gateway::refusedkeys::UNIDENTIFIED_CALLER;
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wire::Wire;
use tower::ServiceExt;

const AGENT: &str = "agent://test.local/router";
const SECRET: &str = "AKIA1234567890ABCDEF";

/// The router's log tool is a source labelled `logs`, and a run carrying it
/// may not write.
const LAB_POLICY: &str = r#"{"mode":"enforce",
    "sources":{"router_logs":["logs"]},
    "capabilities":{"write_file":"write"},
    "rules":[{"name":"no-write-after-logs","when_any":["logs"],"deny":["write"]}]}"#;

const ASKS_TO_WRITE: &str = r#"{"id":"c","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"id":"call_w","type":"function","function":{"name":"write_file","arguments":"{}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#;
const PLAIN: &str = r#"{"id":"c","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#;

/// One answer per call: a body, or a connection that was never made.
#[derive(Clone, Copy)]
enum Reply {
    Body(&'static str),
    NotSent,
}

struct QueueProvider {
    replies: Mutex<VecDeque<Reply>>,
}

#[async_trait]
impl Provider for QueueProvider {
    async fn send(
        &self,
        _headers: HeaderMap,
        _body: Bytes,
    ) -> Result<ProviderResponse, ProviderError> {
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("a reply for every call");
        let body = match reply {
            Reply::Body(b) => b,
            Reply::NotSent => return Err(ProviderError::NotSent("connection refused".into())),
        };
        let slot: UsageSlot = Arc::new(Mutex::new(None));
        let writer = Arc::clone(&slot);
        let stream = async_stream::try_stream! {
            let mut parser = tokenfuse_gateway::provider::UsageParser::new();
            parser.feed(body.as_bytes());
            yield Bytes::from_static(body.as_bytes());
            *writer.lock().unwrap() = Some(parser.finish());
        };
        Ok(ProviderResponse {
            status: 200,
            content_type: Some("application/json".to_string()),
            body: Box::pin(stream),
            usage: slot,
        })
    }
}

fn bus(tag: &str) -> (Arc<EventExporter>, PathBuf) {
    let dir = std::env::temp_dir().join(format!("tf-anon-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("events.ndjson");
    let _ = std::fs::remove_file(&path);
    (
        Arc::new(EventExporter::open(path.to_str().unwrap()).unwrap()),
        path,
    )
}

fn gateway(mode: Mode, firewall: &str, replies: &[Reply], tag: &str) -> (AppState, PathBuf) {
    let (exp, path) = bus(tag);
    let st = AppState::new(
        Arc::new(Ledger::new()),
        Arc::new(tokenfuse_gateway::pricebook::default_price_book()),
        Arc::new(Policy {
            mode,
            ..Default::default()
        }),
        Arc::new(QueueProvider {
            replies: Mutex::new(replies.iter().copied().collect()),
        }),
        "anon-refusals-test",
    )
    .with_wire(Wire::OpenAi)
    .with_firewall(Arc::new(FirewallConfig::from_json(firewall).unwrap()))
    .with_events(exp);
    (st, path)
}

struct Call<'a> {
    run: &'a str,
    agent: Option<&'a str>,
    model: &'a str,
    budget: &'a str,
    history: bool,
    prompt: &'a str,
    headers: Vec<(&'a str, String)>,
}

impl<'a> Call<'a> {
    fn new(run: &'a str) -> Self {
        Call {
            run,
            agent: None,
            model: "anthropic/claude-haiku-5.5",
            budget: "5",
            history: false,
            prompt: "look at the router",
            headers: Vec::new(),
        }
    }

    fn request(&self) -> Request<Body> {
        let mut messages = vec![serde_json::json!({"role": "user", "content": self.prompt})];
        if self.history {
            messages.push(
                serde_json::json!({"role": "assistant", "tool_calls": [{"id": "call_l",
                "type": "function", "function": {"name": "router_logs", "arguments": "{}"}}]}),
            );
            messages.push(
                serde_json::json!({"role": "tool", "tool_call_id": "call_l", "content": "3 drops"}),
            );
        }
        let body =
            serde_json::json!({"model": self.model, "max_tokens": 100, "messages": messages});
        let mut req = Request::post("/v1/chat/completions")
            .header("content-type", "application/json")
            .header("x-fuse-run-id", self.run)
            .header("x-fuse-budget-usd", self.budget);
        if let Some(a) = self.agent {
            req = req.header("x-fuse-agent-id", a);
        }
        for (k, v) in &self.headers {
            req = req.header(*k, v.as_str());
        }
        req.body(Body::from(body.to_string())).unwrap()
    }
}

async fn send(st: &AppState, req: Request<Body>) -> StatusCode {
    let resp = tokenfuse_gateway::app(st.clone())
        .oneshot(req)
        .await
        .unwrap();
    let status = resp.status();
    let _ = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    status
}

fn of_type(path: &Path, kind: &str) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|e| e["type"] == kind)
        .collect()
}

/// Exactly one `kind`, filed under the reserved subject, naming `run` when given.
fn assert_filed_unidentified(path: &Path, kind: &str, run: Option<&str>) -> serde_json::Value {
    let found = of_type(path, kind);
    assert_eq!(
        found.len(),
        1,
        "one {kind} for a call that names no agent, got {found:?}"
    );
    let ev = found.into_iter().next().unwrap();
    assert_eq!(ev["agent_id"], UNIDENTIFIED_CALLER, "{ev}");
    if let Some(run) = run {
        assert_eq!(ev["run_id"], run, "{ev}");
    }
    ev
}

#[tokio::test]
async fn a_refused_tool_call_that_names_no_agent_is_on_the_bus() {
    let (st, path) = gateway(
        Mode::Enforce,
        LAB_POLICY,
        &[Reply::Body(ASKS_TO_WRITE)],
        "block",
    );
    let mut call = Call::new("anon-block");
    call.history = true;
    assert_eq!(send(&st, call.request()).await, StatusCode::FORBIDDEN);
    let ev = assert_filed_unidentified(&path, "taint_block", Some("anon-block"));
    assert_eq!(
        ev["data"]["tools"],
        serde_json::json!(["write_file"]),
        "{ev}"
    );
}

#[tokio::test]
async fn a_shadow_verdict_that_names_no_agent_is_on_the_bus() {
    let shadow = LAB_POLICY.replace(r#""mode":"enforce""#, r#""mode":"shadow""#);
    let (st, path) = gateway(
        Mode::Enforce,
        &shadow,
        &[Reply::Body(ASKS_TO_WRITE)],
        "shadow",
    );
    assert_eq!(st.firewall.mode, FirewallMode::Shadow);
    let mut call = Call::new("anon-shadow");
    call.history = true;
    assert_eq!(send(&st, call.request()).await, StatusCode::OK);
    assert_filed_unidentified(&path, "taint_shadow", Some("anon-shadow"));
}

#[tokio::test]
async fn a_secret_refused_for_a_call_that_names_no_agent_is_on_the_bus() {
    let (st, path) = gateway(Mode::Enforce, LAB_POLICY, &[], "dlp-block");
    let mut call = Call::new("anon-dlp");
    let prompt = format!("the key is {SECRET}");
    call.prompt = &prompt;
    assert_eq!(send(&st, call.request()).await, StatusCode::FORBIDDEN);
    assert_filed_unidentified(&path, "dlp_block", Some("anon-dlp"));
}

#[tokio::test]
async fn a_secret_let_through_for_a_call_that_names_no_agent_is_on_the_bus() {
    let (st, path) = gateway(
        Mode::Enforce,
        LAB_POLICY,
        &[Reply::Body(PLAIN)],
        "dlp-shadow",
    );
    let st = st.with_dlp(DlpMode::Shadow);
    let mut call = Call::new("anon-dlp-shadow");
    let prompt = format!("the key is {SECRET}");
    call.prompt = &prompt;
    assert_eq!(send(&st, call.request()).await, StatusCode::OK);
    let ev = assert_filed_unidentified(&path, "dlp_shadow", Some("anon-dlp-shadow"));
    assert!(!ev.to_string().contains(SECRET), "never the secret: {ev}");
}

#[tokio::test]
async fn a_budget_refusal_that_names_no_agent_is_on_the_bus() {
    let (st, path) = gateway(Mode::Enforce, LAB_POLICY, &[], "breaker");
    let mut call = Call::new("anon-budget");
    call.budget = "0.000001";
    assert_eq!(
        send(&st, call.request()).await,
        StatusCode::PAYMENT_REQUIRED
    );
    let ev = assert_filed_unidentified(&path, "breaker_tripped", Some("anon-budget"));
    assert_eq!(ev["data"]["reason"], "budget_exceeded", "{ev}");
}

#[tokio::test]
async fn a_budget_would_block_that_names_no_agent_is_on_the_bus() {
    let (st, path) = gateway(
        Mode::Shadow,
        LAB_POLICY,
        &[Reply::Body(PLAIN)],
        "breaker-shadow",
    );
    let mut call = Call::new("anon-budget-shadow");
    call.budget = "0.000001";
    assert_eq!(send(&st, call.request()).await, StatusCode::OK);
    assert_filed_unidentified(&path, "breaker_shadow", Some("anon-budget-shadow"));
}

#[tokio::test]
async fn a_provider_failure_for_a_call_that_names_no_agent_is_on_the_bus() {
    let (st, path) = gateway(Mode::Enforce, LAB_POLICY, &[Reply::NotSent], "dependency");
    let call = Call::new("anon-provider");
    assert_eq!(send(&st, call.request()).await, StatusCode::BAD_GATEWAY);
    let ev = assert_filed_unidentified(&path, "dependency_failed", Some("anon-provider"));
    assert_eq!(ev["data"]["dependency"], "provider", "{ev}");
}

#[tokio::test]
async fn an_over_cap_chain_that_names_no_agent_is_on_the_bus() {
    let (st, path) = gateway(Mode::Enforce, LAB_POLICY, &[], "over-cap");
    let mut call = Call::new("anon-chain");
    let chain = (0..40)
        .map(|i| format!("agent://acme/a{i}"))
        .collect::<Vec<_>>()
        .join(",");
    call.headers.push(("x-fuse-on-behalf-of", chain));
    assert_eq!(send(&st, call.request()).await, StatusCode::BAD_REQUEST);
    let ev = assert_filed_unidentified(&path, "identity_mismatch", Some("anon-chain"));
    assert_eq!(ev["data"]["entries"], 40, "{ev}");
}

#[tokio::test]
async fn a_tool_check_refusal_that_names_no_agent_is_on_the_bus() {
    let (st, path) = gateway(Mode::Enforce, LAB_POLICY, &[Reply::Body(PLAIN)], "check");
    let mut call = Call::new("anon-check");
    call.history = true;
    assert_eq!(send(&st, call.request()).await, StatusCode::OK);
    let check = Request::post("/v1/fuse/check-tool-call")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"run_id": "anon-check", "tool": "write_file"}).to_string(),
        ))
        .unwrap();
    let resp = tokenfuse_gateway::app(st.clone())
        .oneshot(check)
        .await
        .unwrap();
    let body: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(body["decision"], "deny", "{body}");
    assert_filed_unidentified(&path, "taint_block", Some("anon-check"));
}

#[tokio::test]
async fn a_call_that_names_its_agent_is_filed_under_it_and_never_the_reserved_subject() {
    let (st, path) = gateway(
        Mode::Enforce,
        LAB_POLICY,
        &[Reply::Body(ASKS_TO_WRITE)],
        "named",
    );
    let mut call = Call::new("named-block");
    call.history = true;
    call.agent = Some(AGENT);
    assert_eq!(send(&st, call.request()).await, StatusCode::FORBIDDEN);
    let found = of_type(&path, "taint_block");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["agent_id"], AGENT, "{}", found[0]);
}

#[tokio::test]
async fn a_fallback_price_for_a_call_that_names_no_agent_is_left_for_a_named_call() {
    let (st, path) = gateway(
        Mode::Enforce,
        LAB_POLICY,
        &[Reply::Body(PLAIN), Reply::Body(PLAIN)],
        "fallback",
    );
    let mut anon = Call::new("anon-fallback");
    anon.model = "no-such-model-anywhere";
    assert_eq!(send(&st, anon.request()).await, StatusCode::OK);
    assert!(
        of_type(&path, "price_fallback").is_empty(),
        "a fallback price is not a refusal, and an unnamed call leaves the model unreported"
    );
    let mut named = Call::new("named-fallback");
    named.model = "no-such-model-anywhere";
    named.agent = Some(AGENT);
    assert_eq!(send(&st, named.request()).await, StatusCode::OK);
    let found = of_type(&path, "price_fallback");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["agent_id"], AGENT, "{}", found[0]);
}

/// Every call that names no agent shares one subject, so the bus carries at
/// most `UNIDENTIFIED_EVENTS_PER_MINUTE` of them a minute and counts the rest,
/// the ceiling the refused-key events on the same subject already had. A
/// named agent's refusal in the same minute is still written.
#[tokio::test]
async fn the_reserved_subject_carries_at_most_sixty_events_a_minute() {
    let (exp, path) = bus("ceiling");
    let st = gateway(Mode::Enforce, LAB_POLICY, &[], "ceiling-unused")
        .0
        .with_events(Arc::clone(&exp));
    let prompt = format!("the key is {SECRET}");
    let cap = tokenfuse_core::agent_event::UNIDENTIFIED_EVENTS_PER_MINUTE as usize;
    let sent = 2 * cap + 10;
    for i in 0..sent {
        let run = format!("anon-flood-{i}");
        let mut call = Call::new(&run);
        call.prompt = &prompt;
        assert_eq!(send(&st, call.request()).await, StatusCode::FORBIDDEN);
    }
    let mut named = Call::new("named-in-the-flood");
    named.prompt = &prompt;
    named.agent = Some(AGENT);
    assert_eq!(send(&st, named.request()).await, StatusCode::FORBIDDEN);

    let blocks = of_type(&path, "dlp_block");
    let anonymous = blocks
        .iter()
        .filter(|e| e["agent_id"] == UNIDENTIFIED_CALLER)
        .count();
    let by_name = blocks.iter().filter(|e| e["agent_id"] == AGENT).count();
    // The calls take well under a minute, but may cross one minute boundary,
    // which opens a second window: at most two minutes' worth is ever written.
    assert!(
        anonymous >= cap && anonymous <= 2 * cap,
        "the reserved subject carries the ceiling and no more: {anonymous} of {sent}"
    );
    assert_eq!(
        exp.unidentified_capped_count() as usize,
        sent - anonymous,
        "every refusal past the ceiling is counted"
    );
    assert_eq!(by_name, 1, "a named agent is never held by the ceiling");
}

/// Fill the reserved subject's minute with anonymous secret refusals.
async fn fill_the_ceiling(st: &AppState, key: Option<&str>) {
    let prompt = format!("the key is {SECRET}");
    for i in 0..tokenfuse_core::agent_event::UNIDENTIFIED_EVENTS_PER_MINUTE {
        let run = format!("anon-fill-{i}");
        let mut call = Call::new(&run);
        call.prompt = &prompt;
        if let Some(k) = key {
            call.headers.push(("x-fuse-key", k.to_string()));
        }
        assert_eq!(send(st, call.request()).await, StatusCode::FORBIDDEN);
    }
}

/// A label a run gains is on the bus even when the anonymous minute is full
/// (invariant 152). Dropping it would leave the label on the run with no
/// record, and the next call that names an agent finds nothing new to write:
/// the fault #556 closed, reopened by anyone who sends sixty refusals first.
#[tokio::test]
async fn a_label_an_anonymous_run_gains_is_on_the_bus_past_the_ceiling() {
    let (st, path) = gateway(
        Mode::Enforce,
        LAB_POLICY,
        &[Reply::Body(PLAIN)],
        "raised-past-cap",
    );
    fill_the_ceiling(&st, None).await;
    let mut call = Call::new("anon-label-past-cap");
    call.history = true;
    assert_eq!(send(&st, call.request()).await, StatusCode::OK);
    let raised: Vec<_> = of_type(&path, "taint_raised")
        .into_iter()
        .filter(|e| e["run_id"] == "anon-label-past-cap")
        .collect();
    assert_eq!(
        raised.len(),
        1,
        "the label is on the bus however full the anonymous minute is: {raised:?}"
    );
    assert_eq!(
        raised[0]["data"]["added"],
        serde_json::json!(["logs"]),
        "{}",
        raised[0]
    );
}

/// A refused client key keeps its own budget (invariant 105): the shared
/// anonymous ceiling never eats it, so sixty small refusals cannot hide a key
/// scan.
#[tokio::test]
async fn a_refused_key_is_on_the_bus_past_the_anonymous_ceiling() {
    const GOOD: &str = "sk-good-key-for-the-ceiling";
    let (st, path) = gateway(Mode::Enforce, LAB_POLICY, &[], "refused-key-past-cap");
    let st = st.with_client_keys(Arc::new(
        tokenfuse_gateway::clientkeys::ClientKeys::from_spec(&format!("{GOOD}:billing")).unwrap(),
    ));
    fill_the_ceiling(&st, Some(GOOD)).await;
    let mut probe = Call::new("anon-key-probe");
    probe
        .headers
        .push(("x-fuse-key", "sk-somebody-elses-guess".to_string()));
    assert_eq!(send(&st, probe.request()).await, StatusCode::UNAUTHORIZED);
    let refused: Vec<_> = of_type(&path, "identity_mismatch")
        .into_iter()
        .filter(|e| e["data"]["reason"] == "unknown_key")
        .collect();
    assert_eq!(
        refused.len(),
        1,
        "the key scan keeps its own budget: {refused:?}"
    );
    assert_eq!(
        refused[0]["agent_id"], UNIDENTIFIED_CALLER,
        "{}",
        refused[0]
    );
}
