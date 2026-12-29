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
use std::sync::{Arc, RwLock};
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
const SHORT: Duration = Duration::from_millis(300);

/// How long a test waits for something the limit should have ended long before.
const BOUND: Duration = Duration::from_secs(5);

const MAY_HAVE_RUN: &str =
    "this call may have run, so do not repeat it before checking whether it did";

async fn within<T>(what: &str, f: impl Future<Output = T>) -> T {
    match tokio::time::timeout(BOUND, f).await {
        Ok(v) => v,
        Err(_) => panic!("{what}: still waiting after {BOUND:?}"),
    }
}

/// `check` becomes true before [`BOUND`] passes.
async fn eventually(what: &str, check: impl Fn() -> bool) {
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
enum After {
    Hold,
    Close,
}

/// A server that reads one request per connection, sends `pieces`, each after its
/// gap, and then holds the connection open or closes it.
async fn peer(pieces: Vec<(Duration, String)>, after: After) -> (String, Arc<AtomicUsize>) {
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
fn head(content_type: &str) -> String {
    format!("HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\nconnection: close\r\n\r\n")
}

fn answer() -> String {
    json!({ "jsonrpc": "2.0", "id": 7, "result": { "content": "done" } }).to_string()
}

/// An upstream that never says a word.
async fn silent() -> (String, Arc<AtomicUsize>) {
    peer(Vec::new(), After::Hold).await
}

/// An upstream that answers at once.
async fn talking() -> (String, Arc<AtomicUsize>) {
    peer(
        vec![(Duration::ZERO, head("application/json") + &answer())],
        After::Close,
    )
    .await
}

// --- the broker ---

fn broker(upstream: &str) -> BrokerState {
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
        lock: None,
        drifted: Default::default(),
        wardryx: Arc::new(Wardryx::disabled()),
        keys: ClientKeys::default(),
        clients: Default::default(),
        require_proof: false,
        client: upstream_client(),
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

fn caller() -> CallContext {
    CallContext {
        agent_id: Some("agent://acme.example/deployer".to_string()),
        run_id: Some("run-7".to_string()),
        ..CallContext::default()
    }
}

fn call() -> Value {
    json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": { "name": "deploy", "arguments": { "env": "prod" } }
    })
}

async fn ask(st: &BrokerState, req: Value) -> Outcome {
    within("the broker's answer", process_call(st, req, &caller())).await
}

/// The error of a `tools/call` that may have run, with `what` before the fixed words.
fn unknown_outcome(what: &str) -> Value {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_taint_gateway_leaves_the_call_to_the_failmode() {
    for failclosed in [false, true] {
        let (gateway, asked) = silent().await;
        let (up, hits) = talking().await;
        let mut st = broker(&up);
        st.taint_gateway = Some(gateway);
        st.taint_failclosed = failclosed;
        let out = ask(&st, call()).await;
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        if failclosed {
            assert_eq!(
                out.reply["error"]["message"],
                json!("blocked: the taint gate did not answer in time"),
                "{}",
                out.reply
            );
            assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing was forwarded");
        } else {
            assert_eq!(
                out.reply["result"]["content"],
                json!("done"),
                "{}",
                out.reply
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_withheld_by_a_silent_label_gateway_says_the_call_has_run() {
    let (gateway, _) = silent().await;
    let (up, hits) = talking().await;
    let mut st = broker(&up);
    st.upstream_labels =
        upstream_labels_from(Some("default=web"), &up, &BTreeMap::new()).expect("a usable spec");
    st.taint_gateway = Some(gateway);
    let out = ask(&st, call()).await;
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
        matches!(fetched, Ok(Err(_))),
        "the poll must fail rather than wait: {fetched:?}"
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
