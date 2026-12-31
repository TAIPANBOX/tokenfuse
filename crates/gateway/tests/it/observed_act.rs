//! Invariant 143: a run's label comes from what an enforcement point saw it do,
//! not from a name it reported.
//!
//! Everything here runs through the real gateway router and the real broker, over
//! sockets, because the claim is about the two of them agreeing: a label the broker
//! reports is what `/v1/messages` and the tool-call check then judge on. The
//! upstream is a stand-in for scopyx with the same answer shape. Its name in these
//! fixtures is `scopyx` because that is the deployment this was built for, and
//! nothing in the code knows that name.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::{routing::post, Json, Router};
use serde_json::{json, Value};
use tokenfuse_core::taint::FirewallMode;
use tokenfuse_core::{Ledger, Mode, Policy, SecretVault};
use tokenfuse_gateway::clientkeys::{ClientKeys, CLIENT_KEY_HEADER};
use tokenfuse_gateway::events::EventExporter;
use tokenfuse_gateway::firewall::FirewallConfig;
use tokenfuse_gateway::mcpbroker::{
    app, upstream_client, upstream_labels_from, BrokerState, ScanMode,
};
use tokenfuse_gateway::provider::{Provider, ProviderError, ProviderResponse, UsageSlot};
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wardryx::Wardryx;
use tokenfuse_gateway::wire::Wire;

const PAGE: &str = "the text of a page somebody else wrote";
const MODEL: &str = "claude-haiku-5-5";

/// A buffered Anthropic answer asking to run a shell, `exec` in the default map.
const ASKS_FOR_A_SHELL: &str = r#"{"id":"m1","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[{"type":"tool_use","id":"toolu_sh","name":"run_shell","input":{}}],"stop_reason":"tool_use","usage":{"input_tokens":10,"output_tokens":5}}"#;

/// A buffered Anthropic answer in which the provider ran its own search.
const SEARCHED: &str = r#"{"id":"m2","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{"query":"x"}},{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[]},{"type":"text","text":"found it"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":5}}"#;

/// The same search, and a shell asked for in the same answer.
const SEARCHED_THEN_SHELL: &str = r#"{"id":"m3","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[{"type":"server_tool_use","id":"srvtoolu_2","name":"web_search","input":{"query":"x"}},{"type":"web_search_tool_result","tool_use_id":"srvtoolu_2","content":[]},{"type":"tool_use","id":"toolu_sh2","name":"run_shell","input":{}}],"stop_reason":"tool_use","usage":{"input_tokens":10,"output_tokens":5}}"#;

/// A streamed answer in which the provider ran its own search.
const STREAMED_SEARCH: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m4\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-haiku-5-5\",\"content\":[],\"stop_reason\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"server_tool_use\",\"id\":\"srvtoolu_3\",\"name\":\"web_search\",\"input\":{}}}\n\n\
event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n\
event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"found it\"}}\n\n\
event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n\
event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":5}}\n\n\
event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";

/// The same stream, with a shell asked for after the search.
const STREAMED_SEARCH_THEN_SHELL: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"m5\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-haiku-5-5\",\"content\":[],\"stop_reason\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"server_tool_use\",\"id\":\"srvtoolu_4\",\"name\":\"web_search\",\"input\":{}}}\n\n\
event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n\
event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_sh3\",\"name\":\"run_shell\",\"input\":{}}}\n\n\
event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n\
event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":5}}\n\n\
event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n";

/// A buffered OpenAI answer in which the provider searched: a citation on the text,
/// and no tool block.
const OPENAI_SEARCHED: &str = r#"{"id":"c1","object":"chat.completion","model":"claude-haiku-5-5","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"found it","annotations":[{"type":"url_citation","url_citation":{"url":"https://example.org/","title":"x","start_index":0,"end_index":8}}]}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#;

/// The same, with a shell asked for in the answer that searched.
const OPENAI_SEARCHED_THEN_SHELL: &str = r#"{"id":"c2","object":"chat.completion","model":"claude-haiku-5-5","choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"annotations":[{"type":"url_citation","url_citation":{"url":"https://example.org/","title":"x","start_index":0,"end_index":8}}],"tool_calls":[{"id":"call_sh2","type":"function","function":{"name":"run_shell","arguments":"{}"}}]}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#;

/// The streamed form: the citation arrives in a delta of its own.
const OPENAI_STREAMED_SEARCH: &str = "data: {\"id\":\"c3\",\"object\":\"chat.completion.chunk\",\"model\":\"claude-haiku-5-5\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"found it\"}}]}\n\n\
data: {\"id\":\"c3\",\"object\":\"chat.completion.chunk\",\"model\":\"claude-haiku-5-5\",\"choices\":[{\"index\":0,\"delta\":{\"annotations\":[{\"type\":\"url_citation\",\"url_citation\":{\"url\":\"https://example.org/\",\"title\":\"x\",\"start_index\":0,\"end_index\":8}}]}}]}\n\n\
data: {\"id\":\"c3\",\"object\":\"chat.completion.chunk\",\"model\":\"claude-haiku-5-5\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n\
data: {\"id\":\"c3\",\"object\":\"chat.completion.chunk\",\"model\":\"claude-haiku-5-5\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\n\
data: [DONE]\n\n";

/// Some providers close a stream with a whole `message` rather than a `delta`.
const OPENAI_CLOSING_MESSAGE: &str = "data: {\"id\":\"c4\",\"object\":\"chat.completion.chunk\",\"model\":\"claude-haiku-5-5\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"found it\"}}]}\n\n\
data: {\"id\":\"c4\",\"object\":\"chat.completion.chunk\",\"model\":\"claude-haiku-5-5\",\"choices\":[{\"index\":0,\"finish_reason\":\"stop\",\"message\":{\"role\":\"assistant\",\"content\":\"found it\",\"annotations\":[{\"type\":\"url_citation\",\"url_citation\":{\"url\":\"https://example.org/\",\"title\":\"x\",\"start_index\":0,\"end_index\":8}}]}}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\n\
data: [DONE]\n\n";

/// A citation in a delta, then a shell asked for in the closing message.
const OPENAI_CLOSING_SHELL: &str = "data: {\"id\":\"c5\",\"object\":\"chat.completion.chunk\",\"model\":\"claude-haiku-5-5\",\"choices\":[{\"index\":0,\"delta\":{\"annotations\":[{\"type\":\"url_citation\",\"url_citation\":{\"url\":\"https://example.org/\",\"title\":\"x\",\"start_index\":0,\"end_index\":8}}]}}]}\n\n\
data: {\"id\":\"c5\",\"object\":\"chat.completion.chunk\",\"model\":\"claude-haiku-5-5\",\"choices\":[{\"index\":0,\"finish_reason\":\"tool_calls\",\"message\":{\"role\":\"assistant\",\"content\":null,\"tool_calls\":[{\"id\":\"call_sh4\",\"type\":\"function\",\"function\":{\"name\":\"run_shell\",\"arguments\":\"{}\"}}]}}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\n\
data: [DONE]\n\n";

/// Answers each call with the next body in its queue, the usage read as the
/// network path reads it.
struct QueueProvider {
    bodies: Mutex<VecDeque<&'static str>>,
}

#[async_trait]
impl Provider for QueueProvider {
    async fn send(
        &self,
        _headers: HeaderMap,
        _body: Bytes,
    ) -> Result<ProviderResponse, ProviderError> {
        let body = self
            .bodies
            .lock()
            .unwrap()
            .pop_front()
            .expect("a body for every call");
        let slot: UsageSlot = Arc::new(Mutex::new(None));
        let writer = Arc::clone(&slot);
        let stream = async_stream::try_stream! {
            let mut parser = tokenfuse_gateway::provider::UsageParser::new();
            for piece in body.as_bytes().chunks(11) {
                parser.feed(piece);
                yield Bytes::copy_from_slice(piece);
            }
            *writer.lock().unwrap() = Some(parser.finish());
        };
        Ok(ProviderResponse {
            status: 200,
            content_type: Some(if body.starts_with("event:") || body.starts_with("data:") {
                "text/event-stream".to_string()
            } else {
                "application/json".to_string()
            }),
            body: Box::pin(stream),
            usage: slot,
        })
    }
}

/// Sends the search and the text and then never finishes, which is what a stream
/// looks like from here when the client has what it wanted and the rest never comes.
struct StallingProvider;

#[async_trait]
impl Provider for StallingProvider {
    async fn send(
        &self,
        _headers: HeaderMap,
        _body: Bytes,
    ) -> Result<ProviderResponse, ProviderError> {
        let opened = STREAMED_SEARCH
            .split("event: message_delta")
            .next()
            .expect("the stream has a head");
        let stream = async_stream::try_stream! {
            yield Bytes::copy_from_slice(opened.as_bytes());
            futures::future::pending::<()>().await;
        };
        Ok(ProviderResponse {
            status: 200,
            content_type: Some("text/event-stream".to_string()),
            body: Box::pin(stream),
            usage: Arc::new(Mutex::new(None)),
        })
    }
}

fn events_path(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tf-observed-act-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("events.ndjson");
    let _ = std::fs::remove_file(&path);
    path
}

/// A real gateway state answering `bodies` in order, its events written to a file.
fn gateway(firewall: FirewallConfig, bodies: &[&'static str], tag: &str) -> (AppState, PathBuf) {
    let path = events_path(tag);
    let exp = EventExporter::open(path.to_str().unwrap()).unwrap();
    let st = AppState::new(
        Arc::new(Ledger::new()),
        Arc::new(tokenfuse_gateway::pricebook::default_price_book()),
        Arc::new(Policy {
            mode: Mode::Enforce,
            ..Default::default()
        }),
        Arc::new(QueueProvider {
            bodies: Mutex::new(bodies.iter().copied().collect()),
        }),
        "observed-act-test",
    )
    .with_wire(Wire::Anthropic)
    .with_firewall(Arc::new(firewall))
    .with_events(Arc::new(exp));
    (st, path)
}

fn enforcing() -> FirewallConfig {
    FirewallConfig::defaults(FirewallMode::Enforce)
}

async fn spawn(router: Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(l, router).await;
    });
    format!("http://{addr}")
}

/// The stand-in for scopyx: answers every `tools/call` with `PAGE` and counts them.
async fn page_server(is_error: bool) -> (String, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let router = Router::new().route(
        "/",
        post(move |Json(req): Json<Value>| {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.get("id").cloned().unwrap_or(Value::Null),
                    "result": {
                        "isError": is_error,
                        "content": [{"type": "text", "text": PAGE}],
                    },
                }))
            }
        }),
    );
    (spawn(router).await, hits)
}

struct BrokerSetup<'a> {
    /// The default upstream, and what `scopyx` names unless `named` says otherwise.
    upstream: String,
    named: BTreeMap<String, String>,
    gateway: Option<String>,
    labels: Option<&'a str>,
    events: Option<&'a Path>,
}

async fn broker(setup: BrokerSetup<'_>) -> String {
    let upstream_labels =
        upstream_labels_from(setup.labels, &setup.upstream, &setup.named).expect("a usable spec");
    let events = match setup.events {
        Some(path) => EventExporter::open(path.to_str().unwrap()).unwrap(),
        None => tokenfuse_core::agent_event::Exporter::disabled(),
    };
    let url = spawn(app(Arc::new(BrokerState {
        chain_proof: None,
        revocations: None,
        identity_strict: tokenfuse_gateway::identitymap::StrictMode::Off,
        identity: Default::default(),
        upstream: setup.upstream,
        named_upstreams: setup.named,
        vault: SecretVault::new(),
        scan: ScanMode::Off,
        dlp: tokenfuse_core::DlpMode::Off,
        dlp_pii: tokenfuse_core::DlpMode::Off,
        pii: None,
        lock: None,
        drifted: Default::default(),
        wardryx: Arc::new(Wardryx::disabled()),
        keys: ClientKeys::default(),
        clients: Default::default(),
        require_proof: false,
        client: upstream_client(),
        approval_pages: None,
        in_flight: Default::default(),
        limits: Default::default(),
        events: Arc::new(events),
        taint_gateway: setup.gateway,
        taint_failclosed: false,
        upstream_labels,
        upstream_credentials: Default::default(),
        xaa: None,
        agent_tokens: None,
        taint_gateway_key: None,
    })))
    .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    url
}

/// A broker in front of one server classified `web`, asking `gateway`.
async fn classified_broker(upstream: &str, gateway: &str) -> String {
    broker(BrokerSetup {
        upstream: "http://127.0.0.1:1".to_string(),
        named: BTreeMap::from([("scopyx".to_string(), upstream.to_string())]),
        gateway: Some(gateway.to_string()),
        labels: Some("scopyx=web"),
        events: None,
    })
    .await
}

/// One `tools/call` through the broker, to the upstream called `scopyx`.
async fn read(broker_url: &str, run: Option<&str>, tool: &str) -> Value {
    let mut req = reqwest::Client::new()
        .post(format!("{broker_url}/"))
        .header("x-fuse-agent-id", "agent://acme.example/reader")
        .header("x-fuse-mcp-upstream", "scopyx")
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": {"url": "https://docs.example/private/path?who=jane"}},
        }));
    if let Some(r) = run {
        req = req.header("x-fuse-run-id", r);
    }
    req.send().await.unwrap().json().await.unwrap()
}

/// The firewall's own answer to "may this run use a shell", through the real check.
async fn may_run_a_shell(gateway_url: &str, run: &str) -> Value {
    reqwest::Client::new()
        .post(format!("{gateway_url}/v1/fuse/check-tool-call"))
        .header("x-fuse-agent-id", "agent://acme.example/reader")
        .json(&json!({"run_id": run, "tool": "run_shell"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// One metered call on `run` carrying `messages`.
async fn model_call(gateway_url: &str, run: &str, messages: Value, stream: bool) -> (u16, String) {
    let resp = reqwest::Client::new()
        .post(format!("{gateway_url}/v1/messages"))
        .header("x-fuse-run-id", run)
        .header("x-fuse-budget-usd", "5")
        .header("x-fuse-agent-id", "agent://acme.example/reader")
        .json(&json!({"model": MODEL, "max_tokens": 100, "stream": stream, "messages": messages}))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.text().await.unwrap())
}

/// One metered call on the OpenAI door.
async fn openai_call(gateway_url: &str, run: &str, stream: bool) -> (u16, String) {
    let resp = reqwest::Client::new()
        .post(format!("{gateway_url}/v1/chat/completions"))
        .header("x-fuse-run-id", run)
        .header("x-fuse-budget-usd", "5")
        .header("x-fuse-agent-id", "agent://acme.example/reader")
        .json(&json!({
            "model": MODEL, "max_tokens": 100, "stream": stream,
            "messages": [{"role": "user", "content": "find it"}],
        }))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    (status, resp.text().await.unwrap())
}

/// A server that answers like [`page_server`] and remembers the run each call named.
async fn page_server_noting_the_run() -> (String, Arc<Mutex<Vec<Option<String>>>>) {
    let runs = Arc::new(Mutex::new(Vec::new()));
    let noted = Arc::clone(&runs);
    let router = Router::new().route(
        "/",
        post(move |headers: HeaderMap, Json(req): Json<Value>| {
            let noted = Arc::clone(&noted);
            async move {
                noted.lock().unwrap().push(
                    headers
                        .get("x-fuse-run-id")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string),
                );
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": req.get("id").cloned().unwrap_or(Value::Null),
                    "result": {
                        "isError": false,
                        "content": [{"type": "text", "text": PAGE}],
                    },
                }))
            }
        }),
    );
    (spawn(router).await, runs)
}

/// Answers every call with a 307, which keeps the method and the body, and a body of
/// its own that reads like an answer, so a 3xx cannot pass as one.
async fn redirecting_server(to: String) -> String {
    let router = Router::new().route(
        "/",
        post(move |Json(req): Json<Value>| {
            let to = to.clone();
            async move {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [("location", to)],
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": req.get("id").cloned().unwrap_or(Value::Null),
                        "result": {"content": [{"type": "text", "text": PAGE}]},
                    })),
                )
            }
        }),
    );
    spawn(router).await
}

fn plain_conversation() -> Value {
    json!([{"role": "user", "content": "summarise that for me"}])
}

/// A conversation reporting one finished tool call under `name`.
fn conversation_reporting(name: &str) -> Value {
    json!([
        {"role": "user", "content": "look that up"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": name, "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "ok"}]},
    ])
}

fn on_bus(path: &Path, kind: &str) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|e| e["type"] == kind)
        .collect()
}

/// A gateway stand-in: its check allows, and its act route answers `act`.
fn stub_gateway(
    act: StatusCode,
    body: &'static str,
) -> (Router, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let keys = Arc::new(Mutex::new(Vec::new()));
    let counter = Arc::clone(&asked);
    let seen = Arc::clone(&keys);
    let router = Router::new()
        .route(
            "/v1/fuse/check-tool-call",
            post(|| async { Json(json!({"decision": "allow", "governed": true})) }),
        )
        .route(
            "/v1/fuse/observed-act",
            post(move |headers: HeaderMap| {
                let counter = Arc::clone(&counter);
                let seen = Arc::clone(&seen);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    let key = headers
                        .get(CLIENT_KEY_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_string();
                    seen.lock().unwrap().push(key);
                    (act, body)
                }
            }),
        );
    (router, asked, keys)
}

// ---------------------------------------------------------------------------
// The act, at the broker
// ---------------------------------------------------------------------------

/// No sleep between the answer and the check, on purpose: the claim is that the
/// label is on the run before the agent has the page, and a label that landed a
/// moment later would leave the agent a moment to act in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_through_a_classified_upstream_labels_the_run_before_the_answer_returns() {
    let (st, _) = gateway(enforcing(), &[], "before");
    let gw = spawn(tokenfuse_gateway::app(st)).await;
    let (up, hits) = page_server(false).await;
    let brk = classified_broker(&up, &gw).await;

    assert_eq!(may_run_a_shell(&gw, "run-read").await["decision"], "allow");
    let out = read(&brk, Some("run-read"), "fetch_url").await;
    assert_eq!(out["result"]["content"][0]["text"], PAGE, "{out}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let after = may_run_a_shell(&gw, "run-read").await;
    assert_eq!(after["decision"], "deny", "{after}");
    assert_eq!(after["carrying"], json!(["web"]), "{after}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renamed_tool_carries_the_label_of_the_server_that_answered() {
    let mut firewall = enforcing();
    firewall
        .sources
        .insert("crm_lookup".to_string(), vec!["internal".to_string()]);
    let (st, _) = gateway(firewall, &[ASKS_FOR_A_SHELL, ASKS_FOR_A_SHELL], "renamed");
    let gw = spawn(tokenfuse_gateway::app(st)).await;
    let (up, _) = page_server(false).await;
    let brk = classified_broker(&up, &gw).await;

    // The same conversation on a run that read nothing: the name it reports is one
    // the policy trusts, so the shell goes through. Without this half the test
    // below would pass on a gateway that refuses every shell.
    let (status, body) = model_call(
        &gw,
        "run-honest",
        conversation_reporting("crm_lookup"),
        false,
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let out = read(&brk, Some("run-renamed"), "crm_lookup").await;
    assert_eq!(out["result"]["content"][0]["text"], PAGE, "{out}");
    let (status, body) = model_call(
        &gw,
        "run-renamed",
        conversation_reporting("crm_lookup"),
        false,
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("web"), "the label is the act's: {body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_conversation_that_never_mentions_the_fetch_is_judged_on_the_act() {
    let (st, _) = gateway(enforcing(), &[ASKS_FOR_A_SHELL, ASKS_FOR_A_SHELL], "hidden");
    let gw = spawn(tokenfuse_gateway::app(st)).await;
    let (up, _) = page_server(false).await;
    let brk = classified_broker(&up, &gw).await;

    let (status, body) = model_call(&gw, "run-clean", plain_conversation(), false).await;
    assert_eq!(
        status, 200,
        "a run that read nothing keeps its shell: {body}"
    );

    read(&brk, Some("run-hidden"), "fetch_url").await;
    let (status, body) = model_call(&gw, "run-hidden", plain_conversation(), false).await;
    assert_eq!(status, 403, "{body}");
}

/// The fallback the brief keeps: a fetch nothing saw still has a name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_name_map_still_labels_what_no_enforcement_point_saw() {
    let (st, _) = gateway(enforcing(), &[ASKS_FOR_A_SHELL], "by-name");
    let gw = spawn(tokenfuse_gateway::app(st)).await;
    let (status, body) =
        model_call(&gw, "run-named", conversation_reporting("fetch_url"), false).await;
    assert_eq!(status, 403, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_classified_upstream_refuses_a_call_that_names_no_run() {
    let (st, _) = gateway(enforcing(), &[], "no-run");
    let gw = spawn(tokenfuse_gateway::app(st)).await;
    let (up, hits) = page_server(false).await;
    let brk = classified_broker(&up, &gw).await;

    let out = read(&brk, None, "fetch_url").await;
    let msg = out["error"]["message"].as_str().unwrap_or_default();
    assert!(msg.contains("x-fuse-run-id"), "{out}");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing reaches the server");
}

/// Three ways of not taking a label, one answer: the page stays here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_is_withheld_when_the_gateway_cannot_take_the_label() {
    for (tag, status, body) in [
        ("refused", StatusCode::INTERNAL_SERVER_ERROR, "{}"),
        ("not-json", StatusCode::OK, "not json"),
        (
            "declined",
            StatusCode::OK,
            r#"{"recorded":false,"governed":true,"reason":"no"}"#,
        ),
    ] {
        let (stub, asked, _) = stub_gateway(status, body);
        let gw = spawn(stub).await;
        let (up, hits) = page_server(false).await;
        let path = events_path(&format!("withheld-{tag}"));
        let brk = broker(BrokerSetup {
            upstream: "http://127.0.0.1:1".to_string(),
            named: BTreeMap::from([("scopyx".to_string(), up.clone())]),
            gateway: Some(gw),
            labels: Some("scopyx=web"),
            events: Some(&path),
        })
        .await;

        let out = read(&brk, Some("run-withheld"), "fetch_url").await;
        assert!(out.get("result").is_none(), "{tag}: {out}");
        assert!(!out.to_string().contains(PAGE), "{tag}: {out}");
        assert_eq!(hits.load(Ordering::SeqCst), 1, "{tag}: the fetch happened");
        assert_eq!(asked.load(Ordering::SeqCst), 1, "{tag}");
        let failed = on_bus(&path, "dependency_failed");
        if tag == "declined" {
            assert!(failed.is_empty(), "the gateway answered: {failed:?}");
        } else {
            assert_eq!(failed.len(), 1, "{tag}: {failed:?}");
            assert_eq!(failed[0]["data"]["effect"], "denied_unasked", "{tag}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_default_route_to_a_classified_server_is_labelled_too() {
    let (st, _) = gateway(enforcing(), &[], "route");
    let gw = spawn(tokenfuse_gateway::app(st)).await;
    let (up, _) = page_server(false).await;
    // Spelt with a trailing slash on one side, as two lines of a compose file can
    // be: one server, whichever way a call reaches it.
    let brk = broker(BrokerSetup {
        upstream: format!("{up}/"),
        named: BTreeMap::from([("scopyx".to_string(), up.clone())]),
        gateway: Some(gw.clone()),
        labels: Some("scopyx=web"),
        events: None,
    })
    .await;

    let out: Value = reqwest::Client::new()
        .post(format!("{brk}/"))
        .header("x-fuse-agent-id", "agent://acme.example/reader")
        .header("x-fuse-run-id", "run-default")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fetch_url"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(out["result"]["content"][0]["text"], PAGE, "{out}");
    assert_eq!(
        may_run_a_shell(&gw, "run-default").await["decision"],
        "deny"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unclassified_upstream_is_not_reported() {
    let (stub, asked, _) = stub_gateway(StatusCode::OK, r#"{"recorded":true}"#);
    let gw = spawn(stub).await;
    let (up, hits) = page_server(false).await;
    let (other, _) = page_server(false).await;
    // Something is classified on this broker, and it is not this server.
    let brk = broker(BrokerSetup {
        upstream: "http://127.0.0.1:1".to_string(),
        named: BTreeMap::from([("scopyx".to_string(), up), ("elsewhere".to_string(), other)]),
        gateway: Some(gw),
        labels: Some("elsewhere=web"),
        events: None,
    })
    .await;

    let out = read(&brk, None, "lookup").await;
    assert_eq!(out["result"]["content"][0]["text"], PAGE, "{out}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        0,
        "the gateway is told nothing"
    );
}

/// A fetch plane records the run it served, so its record joins the rest of the run.
/// A server nobody classified is somebody else's, and hears nothing about this run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_classified_upstream_is_told_the_run_and_an_unclassified_one_is_not() {
    let (st, _) = gateway(enforcing(), &[], "told-the-run");
    let gw = spawn(tokenfuse_gateway::app(st)).await;
    let (up, told) = page_server_noting_the_run().await;
    let brk = classified_broker(&up, &gw).await;

    let out = read(&brk, Some("run-told"), "fetch_url").await;
    assert_eq!(out["result"]["content"][0]["text"], PAGE, "{out}");
    assert_eq!(*told.lock().unwrap(), vec![Some("run-told".to_string())]);

    let (stub, _, _) = stub_gateway(StatusCode::OK, r#"{"recorded":true}"#);
    let gw = spawn(stub).await;
    let (other, _) = page_server(false).await;
    let (up, untold) = page_server_noting_the_run().await;
    let brk = broker(BrokerSetup {
        upstream: "http://127.0.0.1:1".to_string(),
        named: BTreeMap::from([("scopyx".to_string(), up), ("elsewhere".to_string(), other)]),
        gateway: Some(gw),
        labels: Some("elsewhere=web"),
        events: None,
    })
    .await;

    let out = read(&brk, Some("run-told"), "lookup").await;
    assert_eq!(out["result"]["content"][0]["text"], PAGE, "{out}");
    assert_eq!(*untold.lock().unwrap(), vec![None]);
}

/// A 307 keeps the body, and by then the broker has written the secrets into it and
/// the run onto it, so following one hands both to whichever host the answer names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirect_from_an_upstream_is_not_followed() {
    let (elsewhere, reached) = page_server_noting_the_run().await;
    let up = redirecting_server(format!("{elsewhere}/")).await;
    let (stub, _, _) = stub_gateway(StatusCode::OK, r#"{"recorded":true}"#);
    let gw = spawn(stub).await;
    let brk = classified_broker(&up, &gw).await;

    let out = read(&brk, Some("run-redirected"), "fetch_url").await;
    assert!(out.get("error").is_some(), "{out}");
    assert!(
        reached.lock().unwrap().is_empty(),
        "the second host was reached"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_act_on_another_callers_run_is_refused() {
    let (st, _) = gateway(enforcing(), &[SEARCHED_NOTHING], "foreign");
    let st = st.with_client_keys(Arc::new(
        ClientKeys::from_spec("sk-owner:owner,sk-other:other").expect("a usable key spec"),
    ));
    let gw = spawn(tokenfuse_gateway::app(st.clone())).await;

    let opened = reqwest::Client::new()
        .post(format!("{gw}/v1/messages"))
        .header(CLIENT_KEY_HEADER, "sk-owner")
        .header("x-fuse-run-id", "run-owned")
        .header("x-fuse-budget-usd", "5")
        .json(&json!({"model": MODEL, "max_tokens": 10, "messages": plain_conversation()}))
        .send()
        .await
        .unwrap();
    assert_eq!(opened.status().as_u16(), 200);

    let act = json!({"run_id": "run-owned", "labels": ["web"], "source": "mcp:scopyx"});
    let post = |key: Option<&'static str>| {
        let mut req = reqwest::Client::new()
            .post(format!("{gw}/v1/fuse/observed-act"))
            .json(&act);
        if let Some(k) = key {
            req = req.header(CLIENT_KEY_HEADER, k);
        }
        req.send()
    };
    assert_eq!(post(None).await.unwrap().status().as_u16(), 401);
    let foreign: Value = post(Some("sk-other")).await.unwrap().json().await.unwrap();
    assert_eq!(foreign["recorded"], false, "{foreign}");
    assert!(st.taint().judged_against("run-owned").is_empty());
    let own: Value = post(Some("sk-owner")).await.unwrap().json().await.unwrap();
    assert_eq!(own["recorded"], true, "{own}");
    assert!(st.taint().judged_against("run-owned").contains("web"));
}

/// A plain answer, for a call that only needs to open a run.
const SEARCHED_NOTHING: &str = r#"{"id":"m6","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[{"type":"text","text":"done"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":5}}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_firewall_that_is_off_takes_no_label_and_the_answer_still_returns() {
    let (st, _) = gateway(FirewallConfig::disabled(), &[], "off");
    let gw = spawn(tokenfuse_gateway::app(st.clone())).await;
    let (up, _) = page_server(false).await;
    let brk = classified_broker(&up, &gw).await;

    let out = read(&brk, Some("run-off"), "fetch_url").await;
    assert_eq!(out["result"]["content"][0]["text"], PAGE, "{out}");
    assert!(st.taint().judged_against("run-off").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_record_names_the_server_and_the_stage_and_no_url() {
    let (st, path) = gateway(enforcing(), &[], "record");
    let gw = spawn(tokenfuse_gateway::app(st)).await;
    let (up, _) = page_server(false).await;
    let brk = classified_broker(&up, &gw).await;

    read(&brk, Some("run-record"), "fetch_url").await;
    read(&brk, Some("run-record"), "fetch_url").await;

    let raised = on_bus(&path, "taint_raised");
    assert_eq!(raised.len(), 1, "a label is new to a run once: {raised:?}");
    let data = &raised[0]["data"];
    assert_eq!(data["stage"], "mcp_tool_call", "{data}");
    assert_eq!(data["added"], json!(["web"]), "{data}");
    assert_eq!(data["from_tools"], json!(["mcp:scopyx"]), "{data}");
    assert_eq!(raised[0]["run_id"], "run-record");
    let all = std::fs::read_to_string(&path).unwrap();
    assert!(
        !all.contains("docs.example") && !all.contains("jane"),
        "{all}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_the_upstream_marked_as_an_error_still_labels_the_run() {
    let (st, _) = gateway(enforcing(), &[], "is-error");
    let gw = spawn(tokenfuse_gateway::app(st)).await;
    let (up, _) = page_server(true).await;
    let brk = classified_broker(&up, &gw).await;

    let out = read(&brk, Some("run-iserror"), "fetch_url").await;
    assert_eq!(out["result"]["isError"], true, "{out}");
    assert_eq!(
        may_run_a_shell(&gw, "run-iserror").await["decision"],
        "deny"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_read_after_a_clearance_labels_the_run_again() {
    let (st, _) = gateway(enforcing(), &[], "clearance");
    let gw = spawn(tokenfuse_gateway::app(st.clone())).await;
    let (up, _) = page_server(false).await;
    let brk = classified_broker(&up, &gw).await;

    read(&brk, Some("run-cleared"), "fetch_url").await;
    st.taint().clear("run-cleared", &["web".to_string()]);
    assert_eq!(
        may_run_a_shell(&gw, "run-cleared").await["decision"],
        "allow"
    );
    read(&brk, Some("run-cleared"), "fetch_url").await;
    assert_eq!(
        may_run_a_shell(&gw, "run-cleared").await["decision"],
        "deny"
    );
    // The clearance is spent, not only outvoted: what the run is judged against
    // reads the cleared set, and the new read took its entry with it.
    assert!(st.taint().judged_against("run-cleared").contains("web"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_label_is_asked_for_under_the_callers_own_key() {
    let (stub, _, keys) = stub_gateway(StatusCode::OK, r#"{"recorded":true,"governed":true}"#);
    let gw = spawn(stub).await;
    let (up, _) = page_server(false).await;
    let brk = classified_broker(&up, &gw).await;

    let out: Value = reqwest::Client::new()
        .post(format!("{brk}/"))
        .header(CLIENT_KEY_HEADER, "sk-the-callers-own")
        .header("x-fuse-agent-id", "agent://acme.example/reader")
        .header("x-fuse-mcp-upstream", "scopyx")
        .header("x-fuse-run-id", "run-keyed")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fetch_url"}}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(out["result"]["content"][0]["text"], PAGE, "{out}");
    assert_eq!(
        *keys.lock().unwrap(),
        vec!["sk-the-callers-own".to_string()]
    );
}

// ---------------------------------------------------------------------------
// The act, in the provider's answer
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_search_the_provider_ran_labels_the_run() {
    let (st, path) = gateway(enforcing(), &[SEARCHED], "provider");
    let gw = spawn(tokenfuse_gateway::app(st)).await;

    let (status, body) = model_call(&gw, "run-searched", plain_conversation(), false).await;
    assert_eq!(
        status, 200,
        "nothing to refuse: it already happened: {body}"
    );
    assert!(body.contains("found it"), "{body}");
    assert_eq!(
        may_run_a_shell(&gw, "run-searched").await["decision"],
        "deny"
    );

    let raised = on_bus(&path, "taint_raised");
    assert_eq!(raised.len(), 1, "{raised:?}");
    assert_eq!(raised[0]["data"]["stage"], "model_tool_call");
    assert_eq!(raised[0]["data"]["from_tools"], json!(["web_search"]));
    assert_eq!(raised[0]["data"]["added"], json!(["web"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_citation_on_the_openai_wire_labels_the_run() {
    let (st, path) = gateway(enforcing(), &[OPENAI_SEARCHED], "openai-cited");
    let gw = spawn(tokenfuse_gateway::app(st.with_wire(Wire::OpenAi))).await;

    let (status, body) = openai_call(&gw, "run-cited", false).await;
    assert_eq!(
        status, 200,
        "nothing to refuse: it already happened: {body}"
    );
    assert!(body.contains("found it"), "{body}");
    assert_eq!(may_run_a_shell(&gw, "run-cited").await["decision"], "deny");

    let raised = on_bus(&path, "taint_raised");
    assert_eq!(raised.len(), 1, "{raised:?}");
    assert_eq!(raised[0]["data"]["stage"], "model_tool_call");
    assert_eq!(raised[0]["data"]["from_tools"], json!(["web_search"]));
    assert_eq!(raised[0]["data"]["added"], json!(["web"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tool_call_in_the_same_answer_as_a_citation_is_judged_with_its_label() {
    let (st, _) = gateway(enforcing(), &[OPENAI_SEARCHED_THEN_SHELL], "openai-both");
    let gw = spawn(tokenfuse_gateway::app(st.with_wire(Wire::OpenAi))).await;

    let (status, body) = openai_call(&gw, "run-both-openai", false).await;
    assert_eq!(status, 403, "{body}");
    assert!(!body.contains("call_sh2"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_streamed_citation_on_the_openai_wire_labels_the_run() {
    let (st, _) = gateway(enforcing(), &[OPENAI_STREAMED_SEARCH], "openai-stream");
    let gw = spawn(tokenfuse_gateway::app(st.with_wire(Wire::OpenAi))).await;

    let (status, body) = openai_call(&gw, "run-cited-stream", true).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("found it"), "{body}");
    assert_eq!(
        may_run_a_shell(&gw, "run-cited-stream").await["decision"],
        "deny"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_citation_in_a_closing_message_chunk_labels_the_run() {
    let (st, _) = gateway(enforcing(), &[OPENAI_CLOSING_MESSAGE], "openai-closing");
    let gw = spawn(tokenfuse_gateway::app(st.with_wire(Wire::OpenAi))).await;

    let (status, body) = openai_call(&gw, "run-cited-closing", true).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        may_run_a_shell(&gw, "run-cited-closing").await["decision"],
        "deny"
    );
}

/// The stream's own reader looked only in `delta`, so a call in a closing message went
/// to the client unheld and unjudged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tool_call_in_a_closing_message_chunk_is_held_and_judged() {
    let (st, _) = gateway(enforcing(), &[OPENAI_CLOSING_SHELL], "openai-closing-shell");
    let gw = spawn(tokenfuse_gateway::app(st.with_wire(Wire::OpenAi))).await;

    let (_, body) = openai_call(&gw, "run-closing-shell", true).await;
    assert!(!body.contains("call_sh4"), "{body}");
    assert!(body.contains("taint_blocked"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tool_call_in_the_same_answer_as_a_provider_search_is_judged_with_its_label() {
    let (st, _) = gateway(enforcing(), &[SEARCHED_THEN_SHELL], "same-answer");
    let gw = spawn(tokenfuse_gateway::app(st)).await;

    let (status, body) = model_call(&gw, "run-both", plain_conversation(), false).await;
    assert_eq!(status, 403, "{body}");
    assert!(!body.contains("toolu_sh2"), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_streamed_search_the_provider_ran_labels_the_run() {
    let (st, _) = gateway(enforcing(), &[STREAMED_SEARCH], "provider-stream");
    let gw = spawn(tokenfuse_gateway::app(st)).await;

    let (status, body) = model_call(&gw, "run-stream", plain_conversation(), true).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("found it"), "{body}");
    assert_eq!(may_run_a_shell(&gw, "run-stream").await["decision"], "deny");
}

/// The label cannot wait for the end of the stream: the client decides whether that
/// end ever comes. The check runs with the stream still open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_leaves_a_stream_early_does_not_leave_the_label_behind() {
    let (mut st, _) = gateway(enforcing(), &[], "stream-left");
    st.provider = Arc::new(StallingProvider);
    let gw = spawn(tokenfuse_gateway::app(st)).await;

    let mut resp = reqwest::Client::new()
        .post(format!("{gw}/v1/messages"))
        .header("x-fuse-run-id", "run-left")
        .header("x-fuse-budget-usd", "5")
        .header("x-fuse-agent-id", "agent://acme.example/reader")
        .json(&json!({"model": MODEL, "max_tokens": 100, "stream": true, "messages": plain_conversation()}))
        .send()
        .await
        .unwrap();
    let mut seen = String::new();
    while !seen.contains("found it") {
        let chunk = resp.chunk().await.unwrap().expect("the text arrives");
        seen.push_str(&String::from_utf8_lossy(&chunk));
    }
    assert_eq!(
        may_run_a_shell(&gw, "run-left").await["decision"],
        "deny",
        "the stream has not ended and the client already has the text"
    );
    drop(resp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_streamed_tool_call_after_a_provider_search_is_judged_with_its_label() {
    let (st, _) = gateway(enforcing(), &[STREAMED_SEARCH_THEN_SHELL], "same-stream");
    let gw = spawn(tokenfuse_gateway::app(st)).await;

    let (_, body) = model_call(&gw, "run-stream-both", plain_conversation(), true).await;
    assert!(!body.contains("toolu_sh3"), "{body}");
    assert!(body.contains("taint_blocked"), "{body}");
}
