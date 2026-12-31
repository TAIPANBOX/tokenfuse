//! A peer that takes the connection and says nothing does not hold the broker
//! (CLAUDE.md invariant 187): the upstream of a tool call, the name server, the
//! taint gateway, and the revocation feed.
//!
//! Every wait here is bounded, so a missing limit is a failed test and never a
//! hung job. The two name-server tests run on tokio's paused clock: no socket is
//! opened, and the production limits pass in no time.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde_json::{json, Value};
use tokenfuse_core::SecretVault;
use tokenfuse_delegation::revocations::{FailMode, Install, Revocations, Snapshot};
use tokenfuse_gateway::clientkeys::ClientKeys;
use tokenfuse_gateway::mcpbroker::{
    process_call, upstream_client, upstream_labels_from, BrokerState, CallContext, Limits, Outcome,
    ScanMode,
};
use tokenfuse_gateway::revocations::{fetch, hook, spawn_poller, Feed, FETCH_LIMIT};
use tokenfuse_gateway::wardryx::{FailMode as PolicyFailMode, Wardryx, WardryxMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The limit most tests give a silent peer.
pub(super) const SHORT: Duration = Duration::from_millis(300);

/// How long a test waits for something the limit should have ended long before.
pub(super) const BOUND: Duration = Duration::from_secs(5);

const MAY_HAVE_RUN: &str =
    "this call may have run, so do not repeat it before checking whether it did";

pub(super) async fn within<T>(what: &str, f: impl Future<Output = T>) -> T {
    match tokio::time::timeout(BOUND, f).await {
        Ok(v) => v,
        Err(_) => panic!("{what}: still waiting after {BOUND:?}"),
    }
}

/// `check` becomes true before [`BOUND`] passes.
pub(super) async fn eventually(what: &str, check: impl Fn() -> bool) {
    within(what, async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
}

fn now_secs() -> i64 {
    tokenfuse_gateway::sink::now_millis() / 1000
}

// --- peers ---

/// What a peer does with a connection once it has sent its pieces.
#[derive(Clone, Copy)]
pub(super) enum After {
    Hold,
    Close,
}

/// A server that reads one request per connection, sends `pieces`, each after its
/// gap, and then holds the connection open or closes it.
pub(super) async fn peer(
    pieces: Vec<(Duration, String)>,
    after: After,
) -> (String, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let pieces = pieces.clone();
            tokio::spawn(async move {
                read_request(&mut sock).await;
                for (gap, piece) in pieces {
                    tokio::time::sleep(gap).await;
                    let _ = sock.write_all(piece.as_bytes()).await;
                }
                match after {
                    After::Hold => std::future::pending::<()>().await,
                    After::Close => {
                        let _ = sock.shutdown().await;
                    }
                }
            });
        }
    });
    (url, hits)
}

/// One HTTP request whose body, when it has one, is a JSON object.
async fn read_request(sock: &mut tokio::net::TcpStream) {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match sock.read(&mut buf).await {
            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
            _ => return,
        }
        let asked = seen.starts_with(b"GET ") && seen.ends_with(b"\r\n\r\n");
        if asked || seen.ends_with(b"}") {
            return;
        }
    }
}

/// A response that ends when the connection does, so it can be sent in pieces.
pub(super) fn head(content_type: &str) -> String {
    format!("HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\nconnection: close\r\n\r\n")
}

pub(super) fn answer() -> String {
    json!({ "jsonrpc": "2.0", "id": 7, "result": { "content": "done" } }).to_string()
}

/// An upstream that never says a word.
pub(super) async fn silent() -> (String, Arc<AtomicUsize>) {
    peer(Vec::new(), After::Hold).await
}

/// An upstream that answers at once.
pub(super) async fn talking() -> (String, Arc<AtomicUsize>) {
    peer(
        vec![(Duration::ZERO, head("application/json") + &answer())],
        After::Close,
    )
    .await
}

// --- the broker ---

pub(super) fn broker(upstream: &str) -> BrokerState {
    BrokerState {
        chain_proof: None,
        revocations: None,
        identity_strict: tokenfuse_gateway::identitymap::StrictMode::Off,
        identity: Default::default(),
        upstream: upstream.to_string(),
        named_upstreams: BTreeMap::new(),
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
        limits: Limits {
            upstream_silence: SHORT,
            gateway_answer: SHORT,
            ..Limits::default()
        },
        events: Arc::new(tokenfuse_core::agent_event::Exporter::disabled()),
        taint_gateway: None,
        taint_failclosed: false,
        upstream_labels: Default::default(),
        upstream_credentials: Default::default(),
        xaa: None,
        agent_tokens: None,
        taint_gateway_key: None,
    }
}

pub(super) fn caller() -> CallContext {
    CallContext {
        agent_id: Some("agent://acme.example/deployer".to_string()),
        run_id: Some("run-7".to_string()),
        ..CallContext::default()
    }
}

pub(super) fn call() -> Value {
    json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": { "name": "deploy", "arguments": { "env": "prod" } }
    })
}

pub(super) async fn ask(st: &BrokerState, req: Value) -> Outcome {
    within("the broker's answer", process_call(st, req, &caller())).await
}

/// The error of a `tools/call` that may have run, with `what` before the fixed words.
pub(super) fn unknown_outcome(what: &str) -> Value {
    json!({
        "code": -32000,
        "message": format!("{what}; {MAY_HAVE_RUN}"),
        "data": { "kind": "outcome_unknown", "may_have_run": true },
    })
}

const SILENT_300: &str = "the upstream did not answer in time: it sent nothing for 300ms";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tool_call_the_upstream_never_answers_says_it_may_have_run() {
    let (up, hits) = silent().await;
    let out = ask(&broker(&up), call()).await;
    assert_eq!(
        out.reply["error"],
        unknown_outcome(SILENT_300),
        "{}",
        out.reply
    );
    assert_eq!(out.reply["id"], json!(7));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "the broker does not repeat it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_that_goes_silent_inside_its_answer_is_given_up_on() {
    let half = head("application/json") + &answer()[..20];
    let (up, _) = peer(vec![(Duration::ZERO, half)], After::Hold).await;
    let out = ask(&broker(&up), call()).await;
    assert_eq!(
        out.reply["error"],
        unknown_outcome(SILENT_300),
        "{}",
        out.reply
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listing_the_upstream_never_answers_does_not_say_something_ran() {
    let (up, _) = silent().await;
    let req = json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/list" });
    let out = ask(&broker(&up), req).await;
    assert_eq!(
        out.reply["error"],
        json!({ "code": -32000, "message": SILENT_300 }),
        "{}",
        out.reply
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_notification_the_upstream_never_takes_is_a_bad_gateway() {
    let (up, _) = silent().await;
    let req = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    let out = ask(&broker(&up), req).await;
    assert_eq!(out.status, Some(axum::http::StatusCode::BAD_GATEWAY));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_that_keeps_sending_is_not_cut() {
    // Seven gaps of a quarter of a second under a limit of one: longer in all than the
    // limit, and never silent for as long as it.
    let gap = Duration::from_millis(250);
    let mut pieces = vec![(Duration::ZERO, head("text/event-stream"))];
    pieces.extend((0..6).map(|_| (gap, ": still working\n\n".to_string())));
    pieces.push((gap, format!("data: {}\n\n", answer())));
    let (up, _) = peer(pieces, After::Close).await;
    let mut st = broker(&up);
    st.limits.upstream_silence = Duration::from_secs(1);
    let out = ask(&st, call()).await;
    assert_eq!(
        out.reply["result"]["content"],
        json!("done"),
        "{}",
        out.reply
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_is_here_is_the_answer_though_its_stream_stays_open() {
    // What comes before the answer is never relayed, a server's own request that reuses
    // the id included, and does not end the reading either.
    let before = json!({ "jsonrpc": "2.0", "id": 7, "method": "ping" });
    let first = head("text/event-stream") + &format!(": hello\n\ndata: {before}\n\n");
    let then = format!("data: {}\n\n", answer());
    let pieces = vec![(Duration::ZERO, first), (Duration::from_millis(200), then)];
    let (up, _) = peer(pieces, After::Hold).await;
    let mut st = broker(&up);
    // Far past what this test waits: the answer itself ends the reading.
    st.limits.upstream_silence = Duration::from_secs(60);
    let out = ask(&st, call()).await;
    assert_eq!(
        out.reply["result"]["content"],
        json!("done"),
        "{}",
        out.reply
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upstream_that_drips_for_ever_is_cut_at_the_total_limit() {
    let gap = Duration::from_millis(100);
    let mut pieces = vec![(Duration::ZERO, head("text/event-stream"))];
    pieces.extend((0..200).map(|_| (gap, ":\n\n".to_string())));
    let (up, _) = peer(pieces, After::Hold).await;
    let mut st = broker(&up);
    st.limits.upstream_silence = Duration::from_secs(2);
    st.limits.upstream_total = Duration::from_millis(2500);
    let out = ask(&st, call()).await;
    assert_eq!(
        out.reply["error"],
        unknown_outcome("the upstream did not finish in time: its answer was not whole after 2.5s"),
        "{}",
        out.reply
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_over_the_byte_cap_is_refused_and_one_at_the_cap_is_not() {
    let (up, _) = talking().await;
    let mut st = broker(&up);
    let size = answer().len();
    st.limits.upstream_body = size;
    let at_the_cap = ask(&st, call()).await;
    assert_eq!(
        at_the_cap.reply["result"]["content"],
        json!("done"),
        "{}",
        at_the_cap.reply
    );
    st.limits.upstream_body = size - 1;
    let over = ask(&st, call()).await;
    let what = format!("the upstream's answer is over the {}-byte cap", size - 1);
    assert_eq!(
        over.reply["error"],
        unknown_outcome(&what),
        "{}",
        over.reply
    );
}

/// A response with a body of its own length, for the statuses and the broken documents.
pub(super) fn response(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n{body}",
        body.len()
    )
}

pub(super) async fn answering(whole: String) -> String {
    peer(vec![(Duration::ZERO, whole)], After::Close).await.0
}

/// The error of `req` through an upstream that answers `whole`, checked to have words that
/// start with `starts`.
async fn error_of(whole: String, req: Value, starts: &str) -> Value {
    let up = answering(whole).await;
    let out = ask(&broker(&up), req).await;
    let error = out.reply["error"].clone();
    let message = error["message"].as_str().unwrap_or_default();
    assert!(message.starts_with(starts), "{starts:?}: {}", out.reply);
    error
}

fn assert_may_have_run(error: &Value) {
    let message = error["message"].as_str().unwrap_or_default();
    assert!(message.ends_with(MAY_HAVE_RUN), "{error}");
    assert_eq!(
        error["data"],
        json!({ "kind": "outcome_unknown", "may_have_run": true }),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_status_that_may_hide_a_run_says_so_and_a_refusal_does_not() {
    // 504 is a proxy that stopped waiting for a tool that goes on running.
    for status in ["500 No", "502 No", "503 No", "504 No", "408 No"] {
        let error = error_of(response(status, ""), call(), "upstream error: ").await;
        assert_may_have_run(&error);
    }
    for status in [
        "307 No", "400 No", "401 No", "403 No", "404 No", "406 No", "429 No",
    ] {
        let error = error_of(response(status, ""), call(), "upstream error: ").await;
        assert!(error.get("data").is_none(), "{status}: {error}");
        assert!(
            !error.to_string().contains("may have run"),
            "{status}: {error}"
        );
    }
    // Only a tool call runs a tool.
    let listing = json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/list" });
    let error = error_of(response("504 No", ""), listing, "upstream error: ").await;
    assert!(error.get("data").is_none(), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_that_ends_without_the_answer_says_the_call_may_have_run() {
    let progress = json!({ "jsonrpc": "2.0", "method": "notifications/progress" });
    let whole = format!("{}data: {progress}\n\n", head("text/event-stream"));
    let error = error_of(whole, call(), "upstream event stream carried no response").await;
    assert_may_have_run(&error);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_is_not_whole_json_says_the_call_may_have_run() {
    let cut = response("200 OK", &answer()[..30]);
    let error = error_of(cut, call(), "bad upstream json: ").await;
    assert_may_have_run(&error);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_stream_says_before_its_answer_does_not_count_towards_the_cap() {
    let progress = json!({ "jsonrpc": "2.0", "method": "notifications/progress" });
    let told = format!("data: {progress}\n\n");
    let last = format!("data: {}\n\n", answer());
    let whole = head("text/event-stream") + &told.repeat(50) + &last;
    let (up, _) = peer(vec![(Duration::ZERO, whole)], After::Close).await;
    let mut st = broker(&up);
    let largest = told.len().max(last.len());
    st.limits.upstream_body = largest;
    let out = ask(&st, call()).await;
    assert_eq!(
        out.reply["result"]["content"],
        json!("done"),
        "{}",
        out.reply
    );
    // One event over the cap is refused, whichever it is.
    st.limits.upstream_body = largest - 1;
    let out = ask(&st, call()).await;
    let what = format!("the upstream's answer is over the {}-byte cap", largest - 1);
    assert_eq!(out.reply["error"], unknown_outcome(&what), "{}", out.reply);
}

/// A key as it may stand in an upstream's URL.
const MARK: &str = "MARKED-SECRET";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_failure_shows_the_key_in_an_upstreams_url() {
    let close = peer(Vec::new(), After::Close).await.0;
    let half = head("application/json").replace("connection: close", "content-length: 999");
    let half = peer(vec![(Duration::ZERO, half + "{")], After::Close)
        .await
        .0;
    let refusal = "HTTP/1.1 500 No\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    let refusing = peer(vec![(Duration::ZERO, refusal.to_string())], After::Close)
        .await
        .0;
    let dir = std::env::temp_dir().join(format!("tf-silent-peers-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (tag, up) in [
        ("refused", "http://127.0.0.1:1".to_string()),
        ("closed", close),
        ("half", half),
        ("status", refusing),
        ("silent", silent().await.0),
    ] {
        let secret = up.replace("http://", &format!("http://u:{MARK}@"));
        let mut st = broker(&format!("{secret}/mcp?key={MARK}"));
        let events = dir.join(format!("{tag}.ndjson"));
        let _ = std::fs::remove_file(&events);
        let exporter = tokenfuse_core::agent_event::Exporter::open(events.to_str().unwrap());
        st.events = Arc::new(exporter.unwrap());
        let mut ctx = caller();
        ctx.event_agent_id = ctx.agent_id.clone();
        let out = within("the broker's answer", process_call(&st, call(), &ctx)).await;
        assert!(out.reply.get("error").is_some(), "{tag}: {}", out.reply);
        assert!(
            !out.reply.to_string().contains(MARK),
            "{tag}: {}",
            out.reply
        );
        let bus = std::fs::read_to_string(&events).unwrap_or_default();
        assert!(
            bus.contains(&format!("{up}/mcp\"")),
            "{tag}: the record names the server: {bus:?}"
        );
        assert!(!bus.contains(MARK), "{tag}: {bus}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_lost_after_it_was_sent_says_it_may_have_run() {
    // The connection closes with no answer: as unknown as silence, and sooner.
    let (up, _) = peer(Vec::new(), After::Close).await;
    let out = ask(&broker(&up), call()).await;
    let message = out.reply["error"]["message"].as_str().unwrap_or_default();
    assert!(message.starts_with("upstream error: "), "{}", out.reply);
    assert!(message.ends_with(MAY_HAVE_RUN), "{}", out.reply);
    assert_eq!(
        out.reply["error"]["data"],
        json!({ "kind": "outcome_unknown", "may_have_run": true }),
        "{}",
        out.reply
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_that_never_left_does_not_say_it_may_have_run() {
    // Port 1 refuses every connection on the machines this runs on.
    let out = ask(&broker("http://127.0.0.1:1"), call()).await;
    let message = out.reply["error"]["message"].as_str().unwrap_or_default();
    assert!(message.starts_with("upstream error: "), "{}", out.reply);
    assert!(!message.contains("may have run"), "{}", out.reply);
    assert!(out.reply["error"].get("data").is_none(), "{}", out.reply);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approved_call_that_got_no_answer_is_not_told_to_repeat() {
    // The repeat of a held call, let through by the approval wardryx kept for it. That
    // approval is spent now, whatever the upstream did with the call (invariant 179).
    let allowed = json!({
        "decision": "allow",
        "policy_version": "test-v1",
        "approval_id": "appr-7",
        "approval_delivery": "retry",
    })
    .to_string();
    let (pdp, asked) = peer(
        vec![(Duration::ZERO, head("application/json") + &allowed)],
        After::Close,
    )
    .await;
    let (up, _) = silent().await;
    let mut st = broker(&up);
    st.wardryx = Arc::new(Wardryx::new(
        WardryxMode::Enforce,
        PolicyFailMode::Closed,
        pdp,
        None,
        Duration::from_secs(2),
        Duration::ZERO,
    ));
    let out = ask(&st, call()).await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert_eq!(
        out.reply["error"],
        unknown_outcome(SILENT_300),
        "{}",
        out.reply
    );
    let text = out.reply.to_string();
    assert!(
        !text.contains("retry") && !text.contains("same_call"),
        "{text}"
    );
}

// --- the taint gateway ---

/// Everything the code under test logs on this thread while the guard lives.
#[derive(Clone, Default)]
pub(super) struct Logged(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logged {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logged {
    pub(super) fn here(&self) -> tracing::subscriber::DefaultGuard {
        let sink = self.clone();
        tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(move || sink.clone())
                .with_ansi(false)
                .finish(),
        )
    }
    pub(super) fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// The records of `kind` in an events file.
fn on_bus(path: &std::path::Path, kind: &str) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|e| e["type"] == kind)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_taint_gateway_leaves_the_call_to_the_failmode() {
    let dir = std::env::temp_dir().join(format!("tf-silent-gate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for failclosed in [false, true] {
        let (gateway, asked) = silent().await;
        let (up, hits) = talking().await;
        let mut st = broker(&up);
        // Its URL may hold a key as well.
        let user = format!("u:{MARK}");
        st.taint_gateway = Some(gateway.replace("http://", &format!("http://{user}@")));
        st.taint_failclosed = failclosed;
        let events = dir.join(format!("{failclosed}.ndjson"));
        let _ = std::fs::remove_file(&events);
        let exporter = tokenfuse_core::agent_event::Exporter::open(events.to_str().unwrap());
        st.events = Arc::new(exporter.unwrap());
        let mut ctx = caller();
        ctx.event_agent_id = ctx.agent_id.clone();
        let log = Logged::default();
        let guard = log.here();
        let out = within("the broker's answer", process_call(&st, call(), &ctx)).await;
        drop(guard);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        let effect = if failclosed {
            assert_eq!(
                out.reply["error"]["message"],
                json!(
                    "blocked: the taint gate did not answer in time; nothing was sent, so the \
                     call can be repeated in a moment"
                ),
                "{}",
                out.reply
            );
            assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing was forwarded");
            "denied_unasked"
        } else {
            assert_eq!(
                out.reply["result"]["content"],
                json!("done"),
                "{}",
                out.reply
            );
            let calls = on_bus(&events, "tool_call");
            assert_eq!(calls.len(), 1, "{calls:?}");
            assert_eq!(calls[0]["data"]["decision"], json!("allowed-ungoverned"));
            "allowed_ungoverned"
        };
        let failed = on_bus(&events, "dependency_failed");
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(failed[0]["data"]["effect"], json!(effect));
        assert_eq!(
            failed[0]["data"]["detail"],
            json!(format!(
                "mcp broker: the taint gate at {gateway}/v1/fuse/check-tool-call did not answer \
                 in time"
            ))
        );
        // The bus is off by default; the log is not.
        let text = log.text();
        let said = text
            .lines()
            .find(|l| l.contains("the taint gate did not answer in time"));
        assert!(
            said.is_some_and(|l| l.contains("WARN") && l.contains(effect)),
            "{text}"
        );
        assert!(!text.contains(MARK), "{text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_withheld_by_a_silent_label_gateway_says_the_call_has_run() {
    let (gateway, _) = silent().await;
    let (up, hits) = talking().await;
    let mut st = broker(&up);
    st.upstream_labels =
        upstream_labels_from(Some("default=web"), &up, &BTreeMap::new()).expect("a usable spec");
    let user = format!("u:{MARK}");
    st.taint_gateway = Some(gateway.replace("http://", &format!("http://{user}@")));
    let events = std::env::temp_dir().join(format!("tf-silent-label-{}", std::process::id()));
    let _ = std::fs::remove_file(&events);
    let exporter = tokenfuse_core::agent_event::Exporter::open(events.to_str().unwrap());
    st.events = Arc::new(exporter.unwrap());
    let mut ctx = caller();
    ctx.event_agent_id = ctx.agent_id.clone();
    let out = within("the broker's answer", process_call(&st, call(), &ctx)).await;
    let failed = on_bus(&events, "dependency_failed");
    // The gate before the call was silent as well, and let it through.
    assert_eq!(failed.len(), 2, "{failed:?}");
    let detail = failed[1]["data"]["detail"].as_str().unwrap_or_default();
    assert!(
        detail.starts_with(&format!("mcp broker: the label gateway at {gateway}/")),
        "{detail}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(out.reply.get("result").is_none(), "{}", out.reply);
    assert_eq!(
        out.reply["error"]["message"],
        json!(
            "blocked: the label gateway did not answer in time; the call has run and its answer \
             is withheld"
        ),
        "{}",
        out.reply
    );
}

// --- a name server that never answers ---

struct NeverResolves;

impl reqwest::dns::Resolve for NeverResolves {
    fn resolve(&self, _: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(std::future::pending())
    }
}

/// The client every part of the gateway starts from, asking a name server that is
/// never heard from.
fn client_with_no_name_server() -> reqwest::Client {
    tokenfuse_gateway::tls::client_builder(&tokenfuse_gateway::tls::Roots::Public)
        .no_proxy()
        .dns_resolver(Arc::new(NeverResolves))
        .build()
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_name_that_never_resolves_ends_the_call_at_the_connect_limit() {
    let mut st = broker("http://tools.example/mcp");
    st.client = client_with_no_name_server();
    // The production limits: the clock is paused and jumps to the next timer.
    st.limits = Limits::default();
    let began = tokio::time::Instant::now();
    let ctx = caller();
    let answered =
        tokio::time::timeout(Duration::from_secs(3600), process_call(&st, call(), &ctx)).await;
    let Ok(out) = answered else {
        panic!("the name lookup held the call for an hour");
    };
    let took = began.elapsed();
    assert!(
        took >= Duration::from_secs(10) && took < Duration::from_secs(11),
        "the lookup is part of the connection and ends with its limit: {took:?}"
    );
    let message = out.reply["error"]["message"].as_str().unwrap_or_default();
    assert!(message.starts_with("upstream error: "), "{}", out.reply);
    assert!(
        !message.contains("may have run"),
        "nothing was sent: {}",
        out.reply
    );
}

#[tokio::test(start_paused = true)]
async fn a_name_that_never_resolves_ends_a_poll_at_its_limit() {
    let client = client_with_no_name_server();
    let began = tokio::time::Instant::now();
    let fetched = tokio::time::timeout(
        Duration::from_secs(3600),
        fetch(
            &client,
            "http://vouchryx.example/v1/revocations",
            FETCH_LIMIT,
        ),
    )
    .await;
    assert!(
        matches!(&fetched, Ok(Err(why)) if why.ends_with("no answer within 5s")),
        "the poll must fail rather than wait, and say why: {fetched:?}"
    );
    let took = began.elapsed();
    assert!(took < FETCH_LIMIT + Duration::from_secs(1), "{took:?}");
}

// --- the revocation feed ---

/// A revocation server: the first `hang` connections get no answer, every later one
/// gets `body` after `delay`. The second cell is the second the first request arrived.
async fn feed_server(
    hang: usize,
    delay: Duration,
    body: String,
) -> (String, Arc<AtomicUsize>, Arc<AtomicI64>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/revocations", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let first_asked = Arc::new(AtomicI64::new(0));
    let (counter, asked) = (Arc::clone(&hits), Arc::clone(&first_asked));
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            let body = body.clone();
            let asked = Arc::clone(&asked);
            tokio::spawn(async move {
                read_request(&mut sock).await;
                let _ = asked.compare_exchange(0, now_secs(), Ordering::SeqCst, Ordering::SeqCst);
                if n < hang {
                    std::future::pending::<()>().await;
                }
                tokio::time::sleep(delay).await;
                let reply = head("application/json") + &body;
                let _ = sock.write_all(reply.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (url, hits, first_asked)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_answer_is_read_no_further_than_its_cap() {
    // Five MiB and then silence, so reading past the four it may have ends in a timeout.
    let much = head("application/json") + &" ".repeat(5 << 20);
    let (url, _) = peer(vec![(Duration::ZERO, much)], After::Hold).await;
    let fetched = within(
        "the fetch",
        fetch(&upstream_client(), &url, Duration::from_secs(3)),
    )
    .await;
    assert_eq!(
        fetched.err(),
        Some(format!("{url}: the answer is over the 4194304-byte cap"))
    );
}

/// A fail-closed cache that may be sixty seconds old, holding an empty list fetched
/// at `at`.
fn held_since(at: i64) -> Arc<RwLock<Revocations>> {
    let mut cache = Revocations::new(60, FailMode::Closed);
    let empty = Snapshot::from_json(&json!({ "as_of": at, "revocations": [] }).to_string());
    assert_eq!(cache.install(empty.unwrap(), at), Install::Applied);
    Arc::new(RwLock::new(cache))
}

fn list_with_one_dead_token(as_of: i64) -> String {
    json!({ "as_of": as_of, "revocations": [{ "jti": "tok-dead" }] }).to_string()
}

fn refuses(feed: &Feed, jti: &str, now: i64) -> bool {
    hook(feed, now)(jti, "user://acme.example/alice", now - 10)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_list_is_fresh_again_after_one_hung_answer() {
    let began = now_secs();
    let (url, _, _) = feed_server(1, Duration::ZERO, list_with_one_dead_token(began)).await;
    let cache = held_since(began - 40);
    let feed: Feed = Some(Arc::clone(&cache));
    spawn_poller(cache, upstream_client(), url, 50, SHORT);
    eventually("the poll after the hung one", || {
        refuses(&feed, "tok-dead", now_secs())
    })
    .await;
    // Thirty seconds on, the list held at the start would be seventy seconds old and
    // would refuse this one too.
    assert!(
        !refuses(&feed, "tok-live", now_secs() + 30),
        "the age starts again with the list that arrived"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_feed_is_refused_from_the_same_second_as_no_feed_at_all() {
    // Held for a while already, so a failed poll that renewed the age would show.
    let fetched = now_secs() - 30;
    let (url, hits, _) = feed_server(usize::MAX, Duration::ZERO, String::new()).await;
    let cache = held_since(fetched);
    let polled: Feed = Some(Arc::clone(&cache));
    let untouched: Feed = Some(held_since(fetched));
    spawn_poller(
        cache,
        upstream_client(),
        url,
        50,
        Duration::from_millis(100),
    );
    eventually("three polls of a server that answers none", || {
        hits.load(Ordering::SeqCst) >= 3
    })
    .await;
    for later in 0..=70 {
        assert_eq!(
            refuses(&polled, "tok-1", fetched + later),
            refuses(&untouched, "tok-1", fetched + later),
            "{later} s after the last list"
        );
    }
    assert!(!refuses(&polled, "tok-1", fetched + 60));
    assert!(refuses(&polled, "tok-1", fetched + 61), "closed, not open");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_answer_is_as_old_as_the_question() {
    let began = now_secs();
    let slow = Duration::from_millis(1200);
    let (url, _, asked) = feed_server(0, slow, list_with_one_dead_token(began)).await;
    let cache = held_since(began - 40);
    let feed: Feed = Some(Arc::clone(&cache));
    spawn_poller(
        Arc::clone(&cache),
        upstream_client(),
        url,
        50,
        Duration::from_secs(4),
    );
    eventually("the slow answer", || refuses(&feed, "tok-dead", now_secs())).await;
    let age_when_asked = cache
        .read()
        .unwrap()
        .age_secs(asked.load(Ordering::SeqCst))
        .unwrap();
    assert!(
        age_when_asked >= 0,
        "the list was dated {} s after it was asked for, so it would go stale that much late",
        -age_when_asked
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn polls_missed_while_one_hung_are_not_made_up_for() {
    let (url, hits, _) = feed_server(1, Duration::ZERO, list_with_one_dead_token(now_secs())).await;
    // One hung poll of 600 ms at an interval of 10 ms leaves sixty behind.
    spawn_poller(
        held_since(now_secs()),
        upstream_client(),
        url,
        10,
        Duration::from_millis(600),
    );
    eventually("the poll after the hung one", || {
        hits.load(Ordering::SeqCst) >= 2
    })
    .await;
    let back = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let asked = hits.load(Ordering::SeqCst) as u128;
    let at_the_interval = back.elapsed().as_millis() / 10;
    assert!(
        asked <= at_the_interval + 10,
        "{asked} polls where the interval allows {at_the_interval}"
    );
}

// --- an answer with no end, and an address in an error (invariant 189) ---

/// A policy plane, or a taint gateway, that says yes and then sends more blanks than any
/// limit of a decision. Read whole, it is a valid answer.
async fn endless() -> String {
    let yes = r#"{"decision":"allow","policy_version":"test-v1"}"#;
    let body = head("application/json") + yes + &" ".repeat(17 * 1024 * 1024);
    peer(vec![(Duration::ZERO, body)], After::Close).await.0
}

/// The failmode decides a call whose policy or whose taint gate answers with a flood, as it
/// decides one with no answer at all: shut refuses, and open lets it through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_endless_decision_is_no_decision() {
    let flood = endless().await;
    for closed in [true, false] {
        let (up, hits) = talking().await;
        let mut st = broker(&up);
        st.limits.gateway_answer = Duration::from_secs(4);
        st.taint_gateway = Some(flood.clone());
        st.taint_failclosed = closed;
        let out = ask(&st, call()).await;
        let refused = out.reply["error"]["message"].as_str().unwrap_or_default();
        assert_eq!(
            refused.contains("over the 1048576-byte cap"),
            closed,
            "{}",
            out.reply
        );
        assert_eq!(hits.load(Ordering::SeqCst), usize::from(!closed));

        let (up, hits) = talking().await;
        let mut st = broker(&up);
        st.wardryx = Arc::new(Wardryx::new(
            WardryxMode::Enforce,
            if closed {
                PolicyFailMode::Closed
            } else {
                PolicyFailMode::Open
            },
            &flood,
            None,
            Duration::from_secs(4),
            Duration::ZERO,
        ));
        let out = ask(&st, call()).await;
        assert_eq!(out.reply.get("error").is_some(), closed, "{}", out.reply);
        assert_eq!(hits.load(Ordering::SeqCst), usize::from(!closed));
    }
}

#[tokio::test]
async fn a_provider_that_cannot_be_reached_is_named_without_its_url() {
    use tokenfuse_gateway::provider::{HttpProvider, Provider};
    // Nobody listens on port 1.
    let provider = HttpProvider::new("http://u:MARK@127.0.0.1:1/v1?key=MARK");
    let sent = provider
        .send(Default::default(), bytes::Bytes::from_static(b"{}"))
        .await;
    let why = sent.err().expect("not reached").to_string();
    assert!(!why.contains("MARK"), "{why}");
}

// --- more calls at once than the broker holds (invariant 190) ---

pub(super) async fn served(st: BrokerState) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = tokenfuse_gateway::mcpbroker::app(Arc::new(st));
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

async fn post(url: &str, req: &Value) -> (u16, String) {
    let sent = reqwest::Client::new()
        .post(url)
        .header("x-fuse-agent-id", "agent://acme.example/deployer")
        .json(req)
        .send();
    let answer = within("the broker's answer", sent).await.unwrap();
    (answer.status().as_u16(), answer.text().await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_over_the_limit_is_refused_before_the_policy_or_the_upstream_hears_of_it() {
    let (up, reached) = silent().await;
    let (policy, asked) = peer(
        vec![(
            Duration::ZERO,
            head("application/json") + r#"{"decision":"allow","reason":"ok"}"#,
        )],
        After::Close,
    )
    .await;
    let mut st = broker(&up);
    st.limits.calls = 2;
    st.limits.upstream_silence = Duration::from_secs(2);
    st.wardryx = Arc::new(Wardryx::new(
        WardryxMode::Enforce,
        PolicyFailMode::Closed,
        &policy,
        None,
        BOUND,
        Duration::ZERO,
    ));
    let url = served(st).await;
    let first: Vec<_> = (0..2)
        .map(|_| {
            let url = url.clone();
            tokio::spawn(async move { post(&url, &call()).await })
        })
        .collect();
    eventually("both calls to be with the upstream", || {
        reached.load(Ordering::SeqCst) == 2
    })
    .await;
    let policy_heard = asked.load(Ordering::SeqCst);

    let (status, said) = post(&url, &call()).await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&said).unwrap(),
        json!({
            "jsonrpc": "2.0", "id": 7,
            "error": {
                "code": -32011,
                "message": "the broker is at its limit of 2 calls at once; this call was not \
                            sent, so it can be repeated in a moment",
                "data": { "kind": "busy", "may_have_run": false, "retry_after_s": 1 },
            },
        })
    );
    let notification = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    let (status, said) = post(&url, &notification).await;
    assert_eq!(status, 503, "{said}");
    assert_eq!(reached.load(Ordering::SeqCst), 2, "nothing was sent");
    assert_eq!(
        asked.load(Ordering::SeqCst),
        policy_heard,
        "nothing was asked"
    );

    // Both places are free once their calls are answered.
    for one in first {
        assert!(one.await.unwrap().1.contains("may have run"));
    }
    let (_, said) = post(&url, &call()).await;
    assert!(said.contains("may have run"), "{said}");
}

/// One HTTP/2 frame with a payload of less than 256 bytes.
pub(super) fn frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0, 0, payload.len() as u8, kind, flags, 0, 0, 0, stream];
    f.extend_from_slice(payload);
    f
}

/// The header block of a POST of JSON to `/` with `more` fields.
pub(super) fn post_fields(more: &[(&str, &str)]) -> Vec<u8> {
    let mut fields = vec![0x83, 0x84, 0x86, 0x41, 1, b'x'];
    for (name, value) in [("content-type", "application/json")].iter().chain(more) {
        fields.push(0);
        for text in [name, value] {
            fields.push(text.len() as u8);
            fields.extend_from_slice(text.as_bytes());
        }
    }
    fields
}

/// One HTTP/2 connection carries many calls and answers a PING whatever its client does with
/// their answers, so nothing about the connection itself would ever give the places back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_http2_client_that_takes_no_answer_gives_its_place_back() {
    // More than the one piece the HTTP library takes before it asks for a window.
    let result = "x".repeat(1 << 20);
    let body = json!({ "jsonrpc": "2.0", "id": 7, "result": { "content": result } }).to_string();
    let (up, reached) = peer(
        vec![(Duration::ZERO, head("application/json") + &body)],
        After::Close,
    )
    .await;
    let mut st = broker(&up);
    st.limits.calls = 1;
    st.limits.client_takes = Duration::from_secs(1);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // The server the broker has in production, with its own limits far away.
    tokio::spawn(tokenfuse_inbound::serve(
        listener,
        tokenfuse_gateway::mcpbroker::app(Arc::new(st)),
        tokenfuse_inbound::Limits::default(),
        std::future::pending(),
    ));

    // SETTINGS with an initial window of 0, then a POST whose answer has no window.
    let mut asked = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    asked.extend(frame(4, 0, 0, &[0, 4, 0, 0, 0, 0]));
    let fields = post_fields(&[("x-fuse-agent-id", "agent://acme.example/deployer")]);
    asked.extend(frame(1, 4, 1, &fields));
    asked.extend(frame(0, 1, 1, call().to_string().as_bytes()));
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(&asked).await.unwrap();
    eventually("the call to be with the upstream", || {
        reached.load(Ordering::SeqCst) == 1
    })
    .await;

    let url = format!("http://{addr}");
    let (_, said) = post(&url, &call()).await;
    assert!(
        said.contains("\"busy\""),
        "{}",
        &said[..said.len().min(200)]
    );
    let again = within("the place to be free again", async {
        loop {
            let (_, said) = post(&url, &call()).await;
            if !said.contains("\"busy\"") {
                break said;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    assert!(again.await.len() > result.len());

    // The client is still there: it is asked for a sign of life and answers, and so are we.
    sock.write_all(&frame(6, 0, 0, b"stillup?")).await.unwrap();
    let pong = frame(6, 1, 0, b"stillup?");
    let mut said = Vec::new();
    within("the answer to a PING", async {
        while !said.windows(pong.len()).any(|w| w == pong) {
            assert_ne!(sock.read_buf(&mut said).await.unwrap(), 0, "it ended");
        }
    })
    .await;
}

/// A "no" leaves no record on the bus, so the log is where an operator reads whose call it was.
#[tokio::test]
async fn a_call_its_user_declined_is_in_the_log_with_its_agent_and_tool() {
    let (up, hits) = talking().await;
    let mut req = call();
    req["params"]["inputResponses"] = json!({ "io.taipanbox/approval": { "action": "decline" } });
    let log = Logged::default();
    let guard = log.here();
    let out = ask(&broker(&up), req).await;
    drop(guard);
    assert_eq!(out.reply["error"]["code"], -32004, "{}", out.reply);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let text = log.text();
    let said = text.lines().find(|l| l.contains("did not approve"));
    assert!(
        said.is_some_and(
            |l| l.contains("agent=\"agent://acme.example/deployer\"") && l.contains("tool=deploy")
        ),
        "{text}"
    );
}

/// The place is the answer's, not the call's: an answer nobody takes is still in memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_place_is_kept_until_the_client_has_taken_the_answer() {
    let result = "x".repeat(32 * 1024 * 1024);
    let body = json!({ "jsonrpc": "2.0", "id": 7, "result": { "content": result } }).to_string();
    let (up, reached) = peer(
        vec![(Duration::ZERO, head("application/json") + &body)],
        After::Close,
    )
    .await;
    let mut st = broker(&up);
    st.limits.calls = 1;
    st.limits.upstream_silence = BOUND;
    let url = served(st).await;
    let mut idle = tokio::net::TcpStream::connect(url.trim_start_matches("http://"))
        .await
        .unwrap();
    let req = call().to_string();
    let asked = format!(
        "POST / HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\n\
         x-fuse-agent-id: agent://acme.example/deployer\r\ncontent-length: {}\r\n\r\n{req}",
        req.len()
    );
    idle.write_all(asked.as_bytes()).await.unwrap();
    // The first bytes of the answer are here, so the call itself is over.
    let mut first = [0u8; 12];
    within("the answer to begin", idle.read_exact(&mut first))
        .await
        .unwrap();
    assert_eq!(&first, b"HTTP/1.1 200");
    let (_, said) = post(&url, &call()).await;
    assert!(
        said.contains("\"busy\""),
        "{}",
        &said[..said.len().min(200)]
    );
    assert_eq!(reached.load(Ordering::SeqCst), 1);

    drop(idle);
    let again = within("the place to be free again", async {
        loop {
            let (_, said) = post(&url, &call()).await;
            if !said.contains("\"busy\"") {
                break said;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    assert!(again.await.len() > result.len());
}
