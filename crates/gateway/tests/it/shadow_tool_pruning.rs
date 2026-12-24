//! Integration test for shadow tool-pruning measurement (W2a, invariant 61).
//!
//! Follows the pattern `tests/it/wardryx.rs` already uses for a fake wardryx PDP
//! (a tiny stub axum server) and `tests/it/router.rs`'s `CapturingProvider` for a
//! fake upstream that records the exact bytes it was asked to forward, so
//! this file can assert the forwarded body is byte-identical to what the
//! client sent.
//!
//! Deviation from the letter of the brief, recorded rather than silently
//! worked around: the brief asks for the captured-tracing helper in
//! `testlog.rs` for the two tests that assert on a warn line. That module is
//! `pub(crate)` inside `tokenfuse-gateway` and is therefore invisible to this
//! file, which is compiled against the already-built library the way every
//! integration test is. This file carries its own capture (`LogCapture`), the
//! minimum needed to read a `tracing::warn!` line back, rather than widening
//! `testlog`'s visibility for one caller outside the crate.
//!
//! The capture is scoped to the request futures of the test that reads it,
//! never installed as the process-wide default. This file used to install a
//! global subscriber and count every WARN line in it, which was safe only
//! while it was a binary of its own: inside the crate's one test binary
//! (invariant 78) every other module's warnings would have landed in the same
//! buffer and been counted. The warn lines these tests read are emitted while
//! the gateway answers the request, inline in the `oneshot` future, so a
//! dispatcher attached to that future sees all of them and nothing else.

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::post;
use axum::{Json, Router as AxumRouter};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokenfuse_core::{Ledger, Mode, ModelPrice, Policy, PriceBook};
use tokenfuse_gateway::defaults::ToolsPruneMode;
use tokenfuse_gateway::provider::{
    ParsedUsage, Provider, ProviderError, ProviderResponse, UsageSlot,
};
use tokenfuse_gateway::sink::{CallRecord, EventSink};
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wardryx::{FailMode, Wardryx, WardryxMode};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;

// --- local tracing capture (see this file's module doc for why it is not `crate::testlog`) ---

#[derive(Clone)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// A tracing capture of one test's own. Attach it to a future with
/// `.with_subscriber(log.dispatch())`; nothing outside that future writes here.
struct LogCapture {
    buf: Arc<Mutex<Vec<u8>>>,
    dispatch: tracing::Dispatch,
}

impl LogCapture {
    fn new() -> Self {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(Captured(Arc::clone(&buf)))
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        LogCapture {
            buf,
            dispatch: tracing::Dispatch::new(subscriber),
        }
    }

    fn dispatch(&self) -> tracing::Dispatch {
        self.dispatch.clone()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.buf.lock().unwrap()).to_string()
    }
}

// --- fake wardryx PDP: /v1/decide (always allow) + /v1/filter-tools ---

#[derive(Clone)]
struct WardryxStub {
    filter_status: Arc<Mutex<u16>>,
    filter_response: Arc<Mutex<Value>>,
    filter_calls: Arc<AtomicUsize>,
    last_filter_request: Arc<Mutex<Option<Value>>>,
}

impl WardryxStub {
    fn new(filter_response: Value) -> Self {
        WardryxStub {
            filter_status: Arc::new(Mutex::new(200)),
            filter_response: Arc::new(Mutex::new(filter_response)),
            filter_calls: Arc::new(AtomicUsize::new(0)),
            last_filter_request: Arc::new(Mutex::new(None)),
        }
    }

    fn with_status(status: u16) -> Self {
        let s = WardryxStub::new(json!({}));
        *s.filter_status.lock().unwrap() = status;
        s
    }
}

async fn decide(Json(_body): Json<Value>) -> Json<Value> {
    Json(json!({"decision": "allow", "policy_version": "v1", "cacheable": true}))
}

async fn filter_tools(
    State(stub): State<WardryxStub>,
    Json(body): Json<Value>,
) -> axum::response::Response {
    stub.filter_calls.fetch_add(1, Ordering::SeqCst);
    *stub.last_filter_request.lock().unwrap() = Some(body);
    let status = *stub.filter_status.lock().unwrap();
    let payload = stub.filter_response.lock().unwrap().clone();
    (StatusCode::from_u16(status).unwrap(), Json(payload)).into_response()
}

use axum::response::IntoResponse;

fn wardryx_router(stub: WardryxStub) -> AxumRouter {
    AxumRouter::new()
        .route("/v1/decide", post(decide))
        .route("/v1/filter-tools", post(filter_tools))
        .with_state(stub)
}

async fn spawn_server(router: AxumRouter) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l, router).await;
    });
    format!("http://{addr}")
}

// --- fake upstream: captures the exact bytes it was asked to forward (tests/it/router.rs's pattern) ---

#[derive(Clone, Default)]
struct CapturedBody(Arc<Mutex<Option<Bytes>>>);

struct CapturingProvider {
    captured: CapturedBody,
}

#[async_trait]
impl Provider for CapturingProvider {
    async fn send(
        &self,
        _headers: HeaderMap,
        body: Bytes,
    ) -> Result<ProviderResponse, ProviderError> {
        *self.captured.0.lock().unwrap() = Some(body);
        let usage = tokenfuse_core::Usage {
            input_tokens: 100,
            output_tokens: 50,
            ..Default::default()
        };
        let slot: UsageSlot = Arc::new(Mutex::new(Some(ParsedUsage {
            usage,
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        })));
        let chunk = Bytes::from_static(br#"{"stub":true}"#);
        let stream = futures::stream::once(async move { Ok(chunk) });
        Ok(ProviderResponse {
            status: 200,
            content_type: Some("application/json".to_string()),
            body: Box::pin(stream),
            usage: slot,
        })
    }
}

#[derive(Clone, Default)]
struct RecordingSink {
    records: Arc<Mutex<Vec<CallRecord>>>,
}

impl RecordingSink {
    fn last(&self) -> CallRecord {
        self.records.lock().unwrap().last().cloned().unwrap()
    }
}

impl EventSink for RecordingSink {
    fn record(&self, rec: CallRecord) {
        self.records.lock().unwrap().push(rec);
    }
    fn flush(&self) {}
}

fn state(
    wardryx: Wardryx,
    tools_prune: ToolsPruneMode,
    captured: CapturedBody,
    sink: RecordingSink,
) -> AppState {
    let prices = PriceBook::new().with(
        "test-model",
        ModelPrice::per_mtok_usd(3.0, 15.0, 0.30, 3.75),
    );
    AppState::new(
        Arc::new(Ledger::new()),
        Arc::new(prices),
        Arc::new(Policy {
            mode: Mode::Enforce,
            ..Default::default()
        }),
        Arc::new(CapturingProvider { captured }),
        "shadow-prune-test-policy",
    )
    .with_wardryx(Arc::new(wardryx))
    .with_tools_prune(tools_prune)
    .with_sink(Arc::new(sink))
}

/// Three declared tools, Anthropic shape: `wire_transfer` is the one the
/// fake wardryx below denies.
fn anthropic_body() -> String {
    json!({
        "model": "test-model",
        "max_tokens": 100,
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [
            {"name": "lookup", "description": "read only", "input_schema": {}},
            {"name": "wire_transfer", "description": "move money", "input_schema": {"type": "object"}},
            {"name": "send_email", "description": "notify", "input_schema": {}}
        ]
    })
    .to_string()
}

/// The same three tools, OpenAI shape.
fn openai_body() -> String {
    json!({
        "model": "test-model",
        "max_tokens": 100,
        "messages": [{"role": "user", "content": "hi"}],
        "tools": [
            {"type": "function", "function": {"name": "lookup", "description": "read only"}},
            {"type": "function", "function": {"name": "wire_transfer", "description": "move money", "parameters": {"type": "object"}}},
            {"type": "function", "function": {"name": "send_email", "description": "notify"}}
        ]
    })
    .to_string()
}

fn request(body: &str) -> Request<Body> {
    Request::post("/v1/messages")
        .header("x-fuse-run-id", "shadow-prune-run")
        .header("x-fuse-agent-id", "agent://shadow-prune-test/caller")
        .header("x-fuse-budget-usd", "5.0")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn deny_wire_transfer_response() -> Value {
    json!({
        "allowed": ["lookup", "send_email"],
        "denied": [{"name": "wire_transfer", "policy": "no-money-moves", "rule": "deny_tool"}],
        "policy_version": "v1"
    })
}

// --- the tests ---

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_makes_no_filter_call() {
    let stub = WardryxStub::new(deny_wire_transfer_response());
    let url = spawn_server(wardryx_router(stub.clone())).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let wardryx = Wardryx::new(
        WardryxMode::Shadow,
        FailMode::Open,
        url,
        None,
        Duration::from_millis(500),
        Duration::from_secs(0), // no caching, so a real call would be visible
    );
    // TOKENFUSE_TOOLS_PRUNE unset (Off): the setting, not the wardryx mode,
    // gates the filter-tools call.
    let st = state(
        wardryx,
        ToolsPruneMode::Off,
        CapturedBody::default(),
        RecordingSink::default(),
    );
    let app = tokenfuse_gateway::app(st);

    let resp = app.oneshot(request(&anthropic_body())).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        stub.filter_calls.load(Ordering::SeqCst),
        0,
        "off must never call /v1/filter-tools"
    );
    assert!(resp.headers().get("x-fuse-tools-would-prune").is_none());
}

async fn shadow_pruning_never_changes_the_forwarded_body_for(body: String) {
    let stub = WardryxStub::new(deny_wire_transfer_response());
    let url = spawn_server(wardryx_router(stub.clone())).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let wardryx = Wardryx::new(
        WardryxMode::Shadow,
        FailMode::Open,
        url,
        None,
        Duration::from_millis(500),
        Duration::from_secs(0),
    );
    let captured = CapturedBody::default();
    let st = state(
        wardryx,
        ToolsPruneMode::Shadow,
        captured.clone(),
        RecordingSink::default(),
    );
    let app = tokenfuse_gateway::app(st);

    let resp = app.oneshot(request(&body)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        stub.filter_calls.load(Ordering::SeqCst),
        1,
        "shadow with tools declared must call filter-tools exactly once"
    );

    let sent = captured
        .0
        .lock()
        .unwrap()
        .clone()
        .expect("the provider was called");
    assert_eq!(
        sent.as_ref(),
        body.as_bytes(),
        "shadow pruning must never change the forwarded body, byte for byte"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_pruning_never_changes_the_forwarded_body_anthropic() {
    shadow_pruning_never_changes_the_forwarded_body_for(anthropic_body()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_pruning_never_changes_the_forwarded_body_openai() {
    shadow_pruning_never_changes_the_forwarded_body_for(openai_body()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_records_the_tools_the_policy_would_remove() {
    let stub = WardryxStub::new(deny_wire_transfer_response());
    let url = spawn_server(wardryx_router(stub.clone())).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let wardryx = Wardryx::new(
        WardryxMode::Shadow,
        FailMode::Open,
        url,
        None,
        Duration::from_millis(500),
        Duration::from_secs(0),
    );
    let sink = RecordingSink::default();
    let st = state(
        wardryx,
        ToolsPruneMode::Shadow,
        CapturedBody::default(),
        sink.clone(),
    );
    let app = tokenfuse_gateway::app(st);

    let body = anthropic_body();
    let resp = app.oneshot(request(&body)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // The denied tool's element, serialized, is the second element of the
    // "tools" array in `anthropic_body()`. Mirrors
    // `estimate::CHARS_PER_TOKEN` (4), which is `pub(crate)` and so not
    // importable from this file.
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let denied_el = &parsed["tools"][1];
    let denied_len = serde_json::to_string(denied_el).unwrap().len();
    let expected_tokens = (denied_len as u64) / 4;

    let rec = sink.last();
    assert_eq!(rec.tools_offered, Some(3));
    assert_eq!(rec.tools_would_prune, Some(1));
    assert_eq!(rec.pruned_schema_tokens_est, Some(expected_tokens));

    let header = resp
        .headers()
        .get("x-fuse-tools-would-prune")
        .expect("the header must be present on a successful measurement")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(header, format!("1;est_tokens={expected_tokens}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wardryx_without_the_route_is_named_once_and_measures_nothing() {
    let log = LogCapture::new();

    let stub = WardryxStub::with_status(404);
    let url = spawn_server(wardryx_router(stub.clone())).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let wardryx = Wardryx::new(
        WardryxMode::Shadow,
        FailMode::Open,
        url,
        None,
        Duration::from_millis(500),
        Duration::from_secs(0), // no caching: both calls really hit the wire
    );
    let sink = RecordingSink::default();
    let st = state(
        wardryx,
        ToolsPruneMode::Shadow,
        CapturedBody::default(),
        sink.clone(),
    );
    let app = tokenfuse_gateway::app(st.clone());

    // First call.
    let resp1 = app
        .clone()
        .oneshot(request(&anthropic_body()))
        .with_subscriber(log.dispatch())
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let rec1 = sink.last();
    assert_eq!(rec1.tools_offered, None);
    assert_eq!(rec1.tools_would_prune, None);
    assert_eq!(rec1.pruned_schema_tokens_est, None);
    assert!(resp1.headers().get("x-fuse-tools-would-prune").is_none());

    // Second call, a fresh run id so nothing about the ledger interferes.
    let mut req2 = request(&anthropic_body());
    *req2.headers_mut().get_mut("x-fuse-run-id").unwrap() = "shadow-prune-run-2".parse().unwrap();
    let resp2 = app
        .oneshot(req2)
        .with_subscriber(log.dispatch())
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let rec2 = sink.last();
    assert_eq!(rec2.tools_offered, None);
    assert_eq!(rec2.tools_would_prune, None);
    assert_eq!(rec2.pruned_schema_tokens_est, None);
    assert!(resp2.headers().get("x-fuse-tools-would-prune").is_none());

    assert_eq!(
        stub.filter_calls.load(Ordering::SeqCst),
        2,
        "both calls reached the wire"
    );

    let log = log.text();
    let warn_lines: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("WARN") && l.contains("/v1/filter-tools"))
        .collect();
    assert_eq!(
        warn_lines.len(),
        1,
        "exactly one warn line naming /v1/filter-tools for the process lifetime, got:\n{log}"
    );
    // And it says WHY: a 404 is its own kind, never read as one more refusal
    // of a route that exists, which would send an operator after a broken
    // wardryx when this one simply predates the route.
    assert!(
        warn_lines[0].contains("has no /v1/filter-tools route"),
        "the line says the route is missing, got: {}",
        warn_lines[0]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filter_outage_in_shadow_costs_only_a_warn_line() {
    let log = LogCapture::new();

    let stub = WardryxStub::with_status(500);
    let url = spawn_server(wardryx_router(stub.clone())).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let wardryx = Wardryx::new(
        WardryxMode::Shadow,
        FailMode::Open,
        url,
        None,
        Duration::from_millis(500),
        Duration::from_secs(0),
    );
    let sink = RecordingSink::default();
    let st = state(
        wardryx,
        ToolsPruneMode::Shadow,
        CapturedBody::default(),
        sink.clone(),
    );
    let app = tokenfuse_gateway::app(st);

    let resp = app
        .oneshot(request(&anthropic_body()))
        .with_subscriber(log.dispatch())
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a filter outage in shadow must never block the call"
    );

    let rec = sink.last();
    assert_eq!(rec.tools_offered, None);
    assert_eq!(rec.tools_would_prune, None);
    assert_eq!(rec.pruned_schema_tokens_est, None);
    assert!(resp.headers().get("x-fuse-tools-would-prune").is_none());

    let log = log.text();
    let warn_lines: Vec<&str> = log.lines().filter(|l| l.contains("WARN")).collect();
    assert_eq!(
        warn_lines.len(),
        1,
        "exactly one warn line for the outage, got:\n{log}"
    );
}

/// A shadow gateway with its decision cache on, for the two cache tests below.
fn cached_wardryx(url: String) -> Wardryx {
    Wardryx::new(
        WardryxMode::Shadow,
        FailMode::Open,
        url,
        None,
        Duration::from_millis(500),
        Duration::from_secs(60),
    )
}

/// A request for `agent` under `run`, declaring `tools` (Anthropic shape).
fn request_as(agent: &str, run: &str, tools: Value) -> Request<Body> {
    let body = json!({
        "model": "test-model",
        "max_tokens": 100,
        "messages": [{"role": "user", "content": "hi"}],
        "tools": tools
    })
    .to_string();
    Request::post("/v1/messages")
        .header("x-fuse-run-id", run)
        .header("x-fuse-agent-id", agent)
        .header("x-fuse-budget-usd", "5.0")
        .body(Body::from(body))
        .unwrap()
}

/// Bytes are the finest unit this measurement has, so the estimate divides the
/// SUM of the denied schemas once, the way `estimate_cost` divides a whole
/// body, rather than truncating each tool and losing up to three bytes per
/// denied tool before summing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_estimate_rounds_once_over_the_summed_bytes() {
    let stub = WardryxStub::new(json!({
        "allowed": ["lookup"],
        "denied": [
            {"name": "t_one", "policy": "p", "rule": "deny_tool"},
            {"name": "t_two", "policy": "p", "rule": "deny_tool"}
        ],
        "policy_version": "v1"
    }));
    let url = spawn_server(wardryx_router(stub.clone())).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let wardryx = Wardryx::new(
        WardryxMode::Shadow,
        FailMode::Open,
        url,
        None,
        Duration::from_millis(500),
        Duration::from_secs(0),
    );
    let sink = RecordingSink::default();
    let st = state(
        wardryx,
        ToolsPruneMode::Shadow,
        CapturedBody::default(),
        sink.clone(),
    );
    let app = tokenfuse_gateway::app(st);

    let tools = json!([
        {"name": "lookup", "description": "read only", "input_schema": {}},
        {"name": "t_one", "description": "d"},
        {"name": "t_two", "description": "dd"}
    ]);
    let one = serde_json::to_string(&tools[1]).unwrap().len() as u64;
    let two = serde_json::to_string(&tools[2]).unwrap().len() as u64;
    // The fixture proves something only while the two roundings disagree on it.
    assert_ne!(
        (one + two) / 4,
        one / 4 + two / 4,
        "the fixture no longer tells rounding once from rounding per tool: {one} + {two}"
    );

    let resp = app
        .oneshot(request_as(
            "agent://shadow-prune-test/caller",
            "shadow-prune-round",
            tools,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rec = sink.last();
    assert_eq!(rec.tools_would_prune, Some(2));
    assert_eq!(
        rec.pruned_schema_tokens_est,
        Some((one + two) / 4),
        "the denied schemas' bytes are summed, then divided once"
    );
}

/// wardryx refuses a filter question that names no agent (`400 agent_id is
/// required`), so asking it costs a round trip that cannot succeed and would
/// spend the once-per-process warning on a request shape rather than an
/// outage. With no `x-fuse-agent-id` nothing is asked and nothing is measured.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadow_with_no_agent_id_asks_nothing_and_measures_nothing() {
    let stub = WardryxStub::new(deny_wire_transfer_response());
    let url = spawn_server(wardryx_router(stub.clone())).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let wardryx = Wardryx::new(
        WardryxMode::Shadow,
        FailMode::Open,
        url,
        None,
        Duration::from_millis(500),
        Duration::from_secs(0),
    );
    let sink = RecordingSink::default();
    let st = state(
        wardryx,
        ToolsPruneMode::Shadow,
        CapturedBody::default(),
        sink.clone(),
    );
    let app = tokenfuse_gateway::app(st);

    let mut req = request(&anthropic_body());
    req.headers_mut().remove("x-fuse-agent-id");
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        stub.filter_calls.load(Ordering::SeqCst),
        0,
        "a filter question with no subject is never sent"
    );
    let rec = sink.last();
    assert_eq!(rec.tools_offered, None);
    assert_eq!(rec.tools_would_prune, None);
    assert_eq!(rec.pruned_schema_tokens_est, None);
    assert!(resp.headers().get("x-fuse-tools-would-prune").is_none());
}

/// With the cache on, the same agent declaring the same tool set, in any
/// order, is answered from the cache: one filter call for two requests, and
/// both rows carry the same measurement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_tool_set_is_answered_from_the_cache() {
    let stub = WardryxStub::new(deny_wire_transfer_response());
    let url = spawn_server(wardryx_router(stub.clone())).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let sink = RecordingSink::default();
    let st = state(
        cached_wardryx(url),
        ToolsPruneMode::Shadow,
        CapturedBody::default(),
        sink.clone(),
    );
    let app = tokenfuse_gateway::app(st);

    let agent = "agent://shadow-prune-test/caller";
    let first = json!([
        {"name": "lookup", "description": "read only", "input_schema": {}},
        {"name": "wire_transfer", "description": "move money", "input_schema": {"type": "object"}},
        {"name": "send_email", "description": "notify", "input_schema": {}}
    ]);
    let reordered = json!([first[2].clone(), first[0].clone(), first[1].clone()]);

    let resp1 = app
        .clone()
        .oneshot(request_as(agent, "shadow-prune-cache-1", first))
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    let rec1 = sink.last();
    let resp2 = app
        .oneshot(request_as(agent, "shadow-prune-cache-2", reordered))
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let rec2 = sink.last();

    assert_eq!(
        stub.filter_calls.load(Ordering::SeqCst),
        1,
        "the second request was answered from the cache"
    );
    assert_eq!(rec1.tools_would_prune, Some(1));
    assert_eq!(rec2.tools_offered, rec1.tools_offered);
    assert_eq!(rec2.tools_would_prune, rec1.tools_would_prune);
    assert_eq!(rec2.pruned_schema_tokens_est, rec1.pruned_schema_tokens_est);
}

/// The cache key is the agent AND the tool set: another agent with the same
/// tools, or the same agent with another tool set, is asked afresh, so one
/// agent's answer never stands in for another's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cache_never_answers_for_another_agent_or_another_tool_set() {
    let stub = WardryxStub::new(deny_wire_transfer_response());
    let url = spawn_server(wardryx_router(stub.clone())).await;
    tokio::time::sleep(Duration::from_millis(150)).await;

    let sink = RecordingSink::default();
    let st = state(
        cached_wardryx(url),
        ToolsPruneMode::Shadow,
        CapturedBody::default(),
        sink.clone(),
    );
    let app = tokenfuse_gateway::app(st);

    let three = json!([
        {"name": "lookup", "description": "read only", "input_schema": {}},
        {"name": "wire_transfer", "description": "move money", "input_schema": {"type": "object"}},
        {"name": "send_email", "description": "notify", "input_schema": {}}
    ]);
    let two = json!([three[0].clone(), three[2].clone()]);

    for (agent, run, tools) in [
        (
            "agent://shadow-prune-test/caller",
            "shadow-prune-key-1",
            three.clone(),
        ),
        (
            "agent://shadow-prune-test/other",
            "shadow-prune-key-2",
            three,
        ),
        (
            "agent://shadow-prune-test/caller",
            "shadow-prune-key-3",
            two,
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(request_as(agent, run, tools))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    assert_eq!(
        stub.filter_calls.load(Ordering::SeqCst),
        3,
        "another agent, or another tool set, is never answered from the cache"
    );
}
