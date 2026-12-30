//! How a brokered call ended is on the bus once (CLAUDE.md invariant 192), the broker's
//! door is before the body of a call (invariant 193), and what a policy plane without the
//! withdraw route leaves in the log (invariant 191).

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokenfuse_core::agent_event::Exporter;
use tokenfuse_gateway::clientkeys::ClientKeys;
use tokenfuse_gateway::heldinput::{ask_the_user, ApprovalPages, HeldFor};
use tokenfuse_gateway::mcpbroker::{process_call, BrokerState, CallContext, Outcome, SessionId};
use tokenfuse_gateway::wardryx::{FailMode, Wardryx, WardryxMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

use super::silent_peers::{
    answer, answering, ask, broker, call, caller, eventually, frame, head, peer, post_fields,
    response, served, silent, talking, unknown_outcome, within, After, Logged, BOUND, SHORT,
};

const AGENT: &str = "agent://acme.example/deployer";

/// The bus of one broker.
struct Bus(PathBuf);

impl Bus {
    fn of(st: &mut BrokerState) -> Bus {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let file = format!(
            "tf-brokered-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        );
        let path = std::env::temp_dir().join(file);
        let _ = std::fs::remove_file(&path);
        st.events = Arc::new(Exporter::open(path.to_str().unwrap()).unwrap());
        Bus(path)
    }

    /// The records about tool calls, in the order they were written.
    fn calls(&self) -> Vec<Value> {
        std::fs::read_to_string(&self.0)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|e| e["type"].as_str().unwrap().starts_with("tool_call"))
            .collect()
    }

    /// Their types, with the word of an outcome and whether a cancelled call may have run.
    fn story(&self) -> Vec<String> {
        self.calls()
            .iter()
            .map(|e| match e["type"].as_str().unwrap() {
                "tool_call_outcome" => format!("ended {}", e["data"]["outcome"]),
                "tool_call_cancelled" => format!("cancelled {}", e["data"]["may_have_run"]),
                other => other.to_string(),
            })
            .collect()
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

const CALL: &str = "tool_call";
const UNKNOWN: &str = "ended \"unknown\"";
const ABANDONED: &str = "ended \"abandoned\"";
const CANCELLED: &str = "cancelled true";
const NEVER_SENT: &str = "cancelled false";

/// The caller of these tests: its records are filed under the agent it names.
fn agent() -> CallContext {
    CallContext {
        event_agent_id: Some(AGENT.to_string()),
        ..caller()
    }
}

fn cancel(id: Value) -> Value {
    json!({
        "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": id, "reason": "MARK: the user closed the tab" },
    })
}

fn in_background(st: &Arc<BrokerState>, req: Value, ctx: CallContext) -> JoinHandle<Outcome> {
    let st = Arc::clone(st);
    tokio::spawn(async move { process_call(&st, req, &ctx).await })
}

fn enforcing(url: &str, key: Option<&str>) -> Arc<Wardryx> {
    Arc::new(Wardryx::new(
        WardryxMode::Enforce,
        FailMode::Closed,
        url,
        key.map(str::to_string),
        BOUND,
        Duration::ZERO,
    ))
}

// --- no answer ---

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_way_to_get_no_answer_is_one_unknown_outcome() {
    let half = head("application/json") + &answer()[..20];
    let ours = json!({ "jsonrpc": "2.0", "id": 7, "result": {
        "resultType": "input_required", "inputRequests": { "io.taipanbox/approval": {} },
    } });
    let cases = [
        ("silence", silent().await.0),
        (
            "silence inside the answer",
            peer(vec![(Duration::ZERO, half)], After::Hold).await.0,
        ),
        (
            "a closed connection",
            peer(Vec::new(), After::Close).await.0,
        ),
        (
            "a proxy's 504",
            answering(response("504 Gateway Timeout", "{}")).await,
        ),
        (
            "half a document",
            answering(response("200 OK", "{\"jsonrpc\":")).await,
        ),
        (
            "a stream with no answer in it",
            answering(head("text/event-stream") + ": hello\n\n").await,
        ),
        (
            "an answer under the broker's names",
            answering(response("200 OK", &ours.to_string())).await,
        ),
    ];
    for (what, up) in cases {
        let mut st = broker(&up);
        let bus = Bus::of(&mut st);
        let out = within(what, process_call(&st, call(), &agent())).await;
        assert_eq!(
            out.reply["error"]["data"]["may_have_run"],
            json!(true),
            "{what}: {}",
            out.reply
        );
        assert_eq!(bus.story(), [CALL, UNKNOWN], "{what}");
    }
}

/// The members are agent-passport SPEC 6.2's, the id joins the records, and the envelope is
/// that of the `tool_call` record they follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_records_of_one_call_are_the_specs_and_share_an_id() {
    let mut st = broker(&silent().await.0.replace("http://", "http://u:MARK@"));
    st.limits.after_cancel = SHORT;
    st.limits.upstream_silence = Duration::from_secs(1);
    let shown = tokenfuse_gateway::peer::shown_url(&st.upstream);
    let bus = Bus::of(&mut st);
    let st = Arc::new(st);
    let mut ctx = agent();
    ctx.on_behalf_of = vec!["user://acme.example/ann".to_string()];
    let chain = ctx.on_behalf_of.clone();
    let asked = in_background(&st, call(), ctx);
    eventually("the call to be sent", || bus.calls().len() == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let ctx = CallContext {
        on_behalf_of: chain,
        ..agent()
    };
    in_background(&st, cancel(json!(7)), ctx);
    within("the call", asked).await.unwrap();

    let records = bus.calls();
    assert_eq!(bus.story(), [CALL, CANCELLED, ABANDONED]);
    let id = records[0]["data"]["call_id"].as_str().unwrap();
    assert!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "{id}"
    );
    assert_eq!(
        records[1]["data"],
        json!({ "call_id": id, "tool": "deploy", "upstream": shown, "may_have_run": true })
    );
    assert_eq!(
        records[2]["data"],
        json!({
            "call_id": id, "tool": "deploy", "upstream": shown,
            "may_have_run": true, "outcome": "abandoned",
        })
    );
    assert_eq!(records[1]["severity"], "low");
    assert_eq!(records[2]["severity"], "medium");
    for r in &records {
        assert!(!r.to_string().contains("MARK"), "{r}");
        for member in ["agent_id", "run_id", "on_behalf_of", "source"] {
            assert_eq!(r[member], records[0][member], "{member}");
        }
    }
    assert_eq!(records[0]["agent_id"], AGENT);
    assert_eq!(records[0]["run_id"], "run-7");

    // Another call, another id, whatever its JSON-RPC id is.
    within("the second call", process_call(&st, call(), &agent())).await;
    let second = &bus.calls()[3];
    assert_eq!(second["type"], CALL);
    assert_ne!(second["data"]["call_id"], json!(id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_a_refusal_and_a_call_that_reached_nobody_have_no_outcome() {
    let stream = head("text/event-stream") + &format!("data: {}\n\n", answer());
    let refused = json!({ "jsonrpc": "2.0", "id": 7, "error": { "code": 1, "message": "no" } });
    let cases = [
        ("an answer", talking().await.0),
        (
            "an answer whose stream stays open",
            peer(vec![(Duration::ZERO, stream)], After::Hold).await.0,
        ),
        (
            "an error of the server",
            answering(response("200 OK", &refused.to_string())).await,
        ),
        ("a 403", answering(response("403 Forbidden", "{}")).await),
        ("a 404", answering(response("404 Not Found", "")).await),
        // Port 1 refuses every connection on the machines this runs on.
        ("no connection", "http://127.0.0.1:1".to_string()),
    ];
    for (what, up) in cases {
        let mut st = broker(&up);
        let bus = Bus::of(&mut st);
        within(what, process_call(&st, call(), &agent())).await;
        assert_eq!(bus.story(), [CALL], "{what}");
    }

    // A call with no id is answered by its status alone.
    let mut st = broker(&answering(response("202 Accepted", "")).await);
    let bus = Bus::of(&mut st);
    let mut req = call();
    req.as_object_mut().unwrap().remove("id");
    within("a notification", process_call(&st, req, &agent())).await;
    assert_eq!(bus.story(), [CALL], "a notification");

    // And one the policy refused was never sent.
    let deny = head("application/json") + r#"{"decision":"deny","reason":"no"}"#;
    let (up, hits) = silent().await;
    let mut st = broker(&up);
    st.wardryx = enforcing(&answering(deny).await, None);
    let bus = Bus::of(&mut st);
    ask(&st, call()).await;
    assert!(bus.calls().iter().all(|e| e["type"] == CALL));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

// --- a caller that leaves ---

/// The head of a POST of the agent, with `more` header lines, for a body of `length` bytes.
fn post_head(length: usize, more: &str) -> String {
    format!(
        "POST / HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\n\
         x-fuse-agent-id: {AGENT}\r\nx-fuse-run-id: run-7\r\n{more}\
         content-length: {length}\r\n\r\n"
    )
}

async fn connected(url: &str) -> tokio::net::TcpStream {
    tokio::net::TcpStream::connect(url.trim_start_matches("http://"))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_that_disconnects_leaves_one_abandoned_outcome() {
    let (up, hits) = silent().await;
    let mut st = broker(&up);
    st.limits.upstream_silence = Duration::from_secs(60);
    let bus = Bus::of(&mut st);
    let url = served(st).await;
    let mut client = connected(&url).await;
    let req = call().to_string();
    let asked = post_head(req.len(), "") + &req;
    client.write_all(asked.as_bytes()).await.unwrap();
    eventually("the call to be with the upstream", || {
        hits.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(
        bus.story(),
        [CALL],
        "nothing is said while it is waited for"
    );
    drop(client);
    eventually("the outcome", || bus.calls().len() == 2).await;
    assert_eq!(bus.story(), [CALL, ABANDONED]);
    let records = bus.calls();
    assert_eq!(records[0]["data"]["call_id"], records[1]["data"]["call_id"]);
}

// --- a caller that cancels ---

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_call_with_no_answer_is_abandoned_soon_after() {
    let (up, hits) = silent().await;
    let mut st = broker(&up);
    st.limits.upstream_silence = Duration::from_secs(60);
    st.limits.after_cancel = Duration::from_millis(200);
    let bus = Bus::of(&mut st);
    let st = Arc::new(st);
    let asked = in_background(&st, call(), agent());
    eventually("the call to be with the upstream", || {
        hits.load(Ordering::SeqCst) == 1
    })
    .await;
    // Said twice, recorded once.
    for _ in 0..2 {
        in_background(&st, cancel(json!(7)), agent());
    }
    let out = within("the cancelled call", asked).await.unwrap();
    assert_eq!(
        out.reply["error"],
        unknown_outcome(
            "the caller cancelled this call, and the upstream did not answer within 200ms of that"
        ),
        "{}",
        out.reply
    );
    assert_eq!(bus.story(), [CALL, CANCELLED, ABANDONED]);
    eventually("the upstream to be told of both", || {
        hits.load(Ordering::SeqCst) == 3
    })
    .await;
    assert_eq!(bus.story(), [CALL, CANCELLED, ABANDONED]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_still_comes_after_the_cancel_is_the_answer() {
    let late = head("application/json") + &answer();
    let (up, hits) = peer(vec![(Duration::from_millis(600), late)], After::Close).await;
    let mut st = broker(&up);
    st.limits.upstream_silence = BOUND;
    let bus = Bus::of(&mut st);
    let st = Arc::new(st);
    let asked = in_background(&st, call(), agent());
    eventually("the call to be with the upstream", || {
        hits.load(Ordering::SeqCst) == 1
    })
    .await;
    in_background(&st, cancel(json!(7)), agent());
    let out = within("the answer", asked).await.unwrap();
    assert_eq!(out.reply["result"]["content"], "done", "{}", out.reply);
    assert_eq!(bus.story(), [CALL, CANCELLED]);

    // Now it is answered, and there is nothing left to cancel.
    within(
        "a late cancel",
        process_call(&st, cancel(json!(7)), &agent()),
    )
    .await;
    assert_eq!(bus.story(), [CALL, CANCELLED]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_that_cancels_and_leaves_is_recorded_in_that_order() {
    let (up, hits) = silent().await;
    let mut st = broker(&up);
    st.limits.upstream_silence = Duration::from_secs(60);
    st.limits.after_cancel = Duration::from_secs(60);
    let bus = Bus::of(&mut st);
    let st = Arc::new(st);
    let asked = in_background(&st, call(), agent());
    eventually("the call to be with the upstream", || {
        hits.load(Ordering::SeqCst) == 1
    })
    .await;
    in_background(&st, cancel(json!(7)), agent());
    eventually("the cancel", || bus.calls().len() == 2).await;
    asked.abort();
    eventually("the outcome", || bus.calls().len() == 3).await;
    assert_eq!(bus.story(), [CALL, CANCELLED, ABANDONED]);
}

/// Every client counts its requests from the start, so an id alone names somebody else's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_cancels_a_call_that_is_not_theirs() {
    let of = |s: &str| Some(SessionId::Held(s.to_string()));
    let mine = || CallContext {
        principal: "key:a".to_string(),
        session: of("s-1"),
        ..agent()
    };
    let others = [
        (
            "another agent",
            json!(7),
            CallContext {
                agent_id: Some("agent://acme.example/other".to_string()),
                ..mine()
            },
        ),
        (
            "another run",
            json!(7),
            CallContext {
                run_id: Some("run-8".to_string()),
                ..mine()
            },
        ),
        (
            "no run",
            json!(7),
            CallContext {
                run_id: None,
                ..mine()
            },
        ),
        (
            "another credential",
            json!(7),
            CallContext {
                principal: "key:b".to_string(),
                ..mine()
            },
        ),
        (
            "another session",
            json!(7),
            CallContext {
                session: of("s-2"),
                ..mine()
            },
        ),
        (
            "no session",
            json!(7),
            CallContext {
                session: None,
                ..mine()
            },
        ),
        (
            "another person",
            json!(7),
            CallContext {
                on_behalf_of: vec!["user://acme.example/bob".to_string()],
                ..mine()
            },
        ),
        (
            "another server",
            json!(7),
            CallContext {
                upstream: Some("other".to_string()),
                ..mine()
            },
        ),
        ("the text of the number", json!("7"), mine()),
        ("another id", json!(8), mine()),
        ("no id", json!(null), mine()),
        ("a list", json!([7]), mine()),
    ];
    let (up, hits) = silent().await;
    let mut st = broker(&up);
    st.limits.upstream_silence = Duration::from_millis(1500);
    st.named_upstreams
        .insert("other".to_string(), format!("{up}/other"));
    st.limits.after_cancel = Duration::ZERO;
    let bus = Bus::of(&mut st);
    let st = Arc::new(st);
    let asked = in_background(&st, call(), mine());
    eventually("the call to be with the upstream", || {
        hits.load(Ordering::SeqCst) == 1
    })
    .await;
    let sent = others.len();
    for (_, id, ctx) in others {
        in_background(&st, cancel(id), ctx);
    }
    eventually("every cancel to be passed on", || {
        hits.load(Ordering::SeqCst) == 1 + sent
    })
    .await;
    within("the call", asked).await.unwrap();
    assert_eq!(bus.story(), [CALL, UNKNOWN]);

    // The one whose call it is, with the same words.
    let asked = in_background(&st, call(), mine());
    eventually("the second call to be sent", || {
        hits.load(Ordering::SeqCst) == 2 + sent
    })
    .await;
    in_background(&st, cancel(json!(7)), mine());
    within("the call", asked).await.unwrap();
    assert_eq!(bus.story()[2..], [CALL, CANCELLED, ABANDONED]);
}

/// Two copies of an agent that name neither a run nor a session are one caller to the
/// broker, and two calls under one name are one name. Neither is guessed about.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_that_could_mean_two_calls_cancels_neither() {
    let unnamed = || CallContext {
        run_id: None,
        ..agent()
    };
    for (what, calls, ctx) in [
        ("no run and no session", 1, unnamed as fn() -> CallContext),
        ("two calls with one id", 2, agent as fn() -> CallContext),
    ] {
        let (up, hits) = silent().await;
        let mut st = broker(&up);
        st.limits.upstream_silence = Duration::from_secs(1);
        st.limits.after_cancel = Duration::ZERO;
        let bus = Bus::of(&mut st);
        let st = Arc::new(st);
        let asked: Vec<_> = (0..calls)
            .map(|_| in_background(&st, call(), ctx()))
            .collect();
        eventually("the calls to be with the upstream", || {
            hits.load(Ordering::SeqCst) == calls
        })
        .await;
        in_background(&st, cancel(json!(7)), ctx());
        for one in asked {
            within(what, one).await.unwrap();
        }
        let mut story = bus.story();
        story.sort();
        let mut expected = vec![UNKNOWN; calls];
        expected.extend(vec![CALL; calls]);
        assert_eq!(story, expected, "{what}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_cancelled_while_it_is_judged_is_never_sent() {
    let allow = head("application/json") + r#"{"decision":"allow","reason":"ok"}"#;
    let (policy, judged) = peer(vec![(Duration::from_millis(500), allow)], After::Close).await;
    let (up, hits) = talking().await;
    let mut st = broker(&up);
    st.wardryx = enforcing(&policy, None);
    let bus = Bus::of(&mut st);
    let st = Arc::new(st);
    let asked = in_background(&st, call(), agent());
    eventually("the policy to be asked", || {
        judged.load(Ordering::SeqCst) == 1
    })
    .await;
    within("the cancel", process_call(&st, cancel(json!(7)), &agent())).await;
    let out = within("the call", asked).await.unwrap();
    assert_eq!(
        out.reply["error"],
        json!({
            "code": -32000,
            "message": "the caller cancelled this call before it was sent; nothing was sent",
        })
    );
    assert_eq!(bus.story(), [CALL, NEVER_SENT]);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "the cancel, and no call");
}

/// Over HTTP/2 one connection carries both, and a client leaves a call by resetting its
/// stream while the connection stays open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_and_a_reset_on_one_http2_connection_are_recorded() {
    let (up, hits) = silent().await;
    let mut st = broker(&up);
    st.limits.upstream_silence = Duration::from_secs(60);
    st.limits.after_cancel = Duration::from_secs(60);
    let bus = Bus::of(&mut st);
    let url = served(st).await;
    let fields = post_fields(&[("x-fuse-agent-id", AGENT), ("x-fuse-run-id", "run-7")]);
    let request = |stream: u8, req: Value| {
        let mut sent = frame(1, 4, stream, &fields);
        sent.extend(frame(0, 1, stream, req.to_string().as_bytes()));
        sent
    };
    let mut client = connected(&url).await;
    let mut asked = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    asked.extend(frame(4, 0, 0, &[]));
    asked.extend(request(1, call()));
    client.write_all(&asked).await.unwrap();
    eventually("the call to be with the upstream", || {
        hits.load(Ordering::SeqCst) == 1
    })
    .await;
    client
        .write_all(&request(3, cancel(json!(7))))
        .await
        .unwrap();
    eventually("the cancel", || bus.calls().len() == 2).await;
    // RST_STREAM of the call, with CANCEL.
    client
        .write_all(&frame(3, 0, 1, &[0, 0, 0, 8]))
        .await
        .unwrap();
    eventually("the outcome", || bus.calls().len() == 3).await;
    assert_eq!(bus.story(), [CALL, CANCELLED, ABANDONED]);
}

/// An id and a tool name may be as long as a body. What is kept for a call is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_id_over_the_cap_names_nothing_and_a_tool_name_is_cut_alike_in_every_record() {
    for (length, names_it) in [(256, true), (257, false)] {
        let (up, hits) = silent().await;
        let mut st = broker(&up);
        st.limits.upstream_silence = Duration::from_secs(1);
        st.limits.after_cancel = Duration::ZERO;
        let bus = Bus::of(&mut st);
        let st = Arc::new(st);
        let id = json!("x".repeat(length));
        let mut req = call();
        req["id"] = id.clone();
        // Two bytes a character, and an odd place to cut at.
        req["params"]["name"] = json!(format!("a{}", "\u{e9}".repeat(200)));
        let asked = in_background(&st, req, agent());
        eventually("the call to be with the upstream", || {
            hits.load(Ordering::SeqCst) == 1
        })
        .await;
        in_background(&st, cancel(id), agent());
        within("the call", asked).await.unwrap();
        let story: &[&str] = if names_it {
            &[CALL, CANCELLED, ABANDONED]
        } else {
            &[CALL, UNKNOWN]
        };
        assert_eq!(bus.story(), story, "{length}");
        for r in bus.calls() {
            assert_eq!(r["data"]["tool"], format!("a{}", "\u{e9}".repeat(127)));
        }
    }
}

/// The log is where an operator reads these when the bus is off, and a tool's name is the
/// caller's text: it writes no line of its own.
#[tokio::test]
async fn a_tool_name_writes_no_line_of_the_log() {
    let mut named = call();
    named["params"]["name"] = json!("deploy\nFORGED");
    let log = Logged::default();
    let guard = log.here();

    // Cancelled, and then without an answer.
    let (up, hits) = silent().await;
    let mut st = broker(&up);
    st.limits.after_cancel = Duration::ZERO;
    let st = Arc::new(st);
    let asked = in_background(&st, named.clone(), agent());
    eventually("the call to be with the upstream", || {
        hits.load(Ordering::SeqCst) == 1
    })
    .await;
    in_background(&st, cancel(json!(7)), agent());
    within("the call", asked).await.unwrap();
    // Dropped.
    let asked = in_background(&st, named.clone(), agent());
    eventually("the second call", || hits.load(Ordering::SeqCst) == 3).await;
    asked.abort();
    let _ = asked.await;
    // A cancel of nothing.
    within("a cancel", process_call(&st, cancel(json!(9)), &agent())).await;
    // Declined: withdrawn, refused by the policy plane, and with a state of nobody's.
    for (status, body, state) in [
        ("200 OK", "{}", None),
        (
            "409 Conflict",
            r#"{"error":"approval was already decided"}"#,
            None,
        ),
        ("200 OK", "{}", Some("tbx1.appr-7")),
    ] {
        let mut st = broker(&up);
        st.wardryx = enforcing(&answering(response(status, body)).await, None);
        let mut req = declined();
        req["params"]["name"] = named["params"]["name"].clone();
        if let Some(state) = state {
            req["params"]["requestState"] = json!(state);
        }
        ask(&st, req).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    drop(guard);
    let text = log.text();
    for said in [
        "the caller cancelled a tool call",
        "no answer from the upstream",
        "the caller left, or this broker stopped",
        "a cancellation names no one call",
        "did not approve a held tool call",
        "a declined approval is withdrawn",
        "a declined approval was not withdrawn and stays",
        "did not make its state for this caller",
    ] {
        assert!(text.contains(said), "{said}: {text}");
    }
    assert!(!text.lines().any(|l| l.starts_with("FORGED")), "{text}");
}

// --- the door before the body (invariant 193) ---

/// What the peer of `sock` answers, read until it says no more.
async fn said_to(sock: &mut tokio::net::TcpStream, limit: Duration) -> String {
    let mut said = Vec::new();
    let read = async {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = sock.read(&mut buf).await {
            said.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&said);
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length: ")?
                            .parse()
                            .ok()
                    })
                    .unwrap_or(0usize);
                if body.len() >= length {
                    break;
                }
            }
        }
    };
    let ended = tokio::time::timeout(limit, read).await;
    assert!(ended.is_ok(), "no answer within {limit:?}");
    String::from_utf8(said).unwrap()
}

fn behind_a_key(up: &str) -> BrokerState {
    let mut st = broker(up);
    st.keys = ClientKeys::from_spec("s3cret:one").expect("a usable key spec");
    st.limits.calls = 1;
    st
}

const KEY: &str = "x-fuse-key: s3cret\r\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_is_refused_with_its_body_unread_and_takes_no_place() {
    let (up, _) = talking().await;
    let url = served(behind_a_key(&up)).await;
    let mut strangers = Vec::new();
    for _ in 0..3 {
        let mut stranger = connected(&url).await;
        // A body is promised and none of it is sent.
        stranger
            .write_all(post_head(1 << 20, "").as_bytes())
            .await
            .unwrap();
        let said = said_to(&mut stranger, BOUND).await;
        assert!(said.starts_with("HTTP/1.1 401 "), "{said}");
        strangers.push(stranger);
    }
    let mut admitted = connected(&url).await;
    let req = call().to_string();
    let asked = post_head(req.len(), KEY) + &req;
    admitted.write_all(asked.as_bytes()).await.unwrap();
    let said = said_to(&mut admitted, BOUND).await;
    assert!(said.contains("\"done\""), "{said}");
}

/// An admitted caller has a place while its body is on the way, and no longer than the
/// client limit of the server the broker runs on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_body_holds_a_place_for_no_longer_than_its_limit() {
    let (up, hits) = talking().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(tokenfuse_inbound::serve(
        listener,
        tokenfuse_gateway::mcpbroker::app(Arc::new(behind_a_key(&up))),
        tokenfuse_inbound::Limits {
            body: Duration::from_secs(2),
            ..Default::default()
        },
        std::future::pending(),
    ));
    let mut slow = connected(&url).await;
    let begun = post_head(1 << 20, KEY) + "{\"jsonrpc\":";
    slow.write_all(begun.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let req = call().to_string();
    let asked = post_head(req.len(), KEY) + &req;
    let mut other = connected(&url).await;
    other.write_all(asked.as_bytes()).await.unwrap();
    let said = said_to(&mut other, BOUND).await;
    assert!(
        said.contains("\"busy\"") && said.contains("\"id\":7"),
        "{said}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let said = said_to(&mut slow, BOUND).await;
    assert!(said.starts_with("HTTP/1.1 408 "), "{said}");
    let mut again = connected(&url).await;
    again.write_all(asked.as_bytes()).await.unwrap();
    let said = said_to(&mut again, BOUND).await;
    assert!(said.contains("\"done\""), "{said}");
}

/// The pace is asked for long before the client limit of the server, which is not set here.
/// The figures are in the tests of `tokenfuse_inbound::paced`, over a paused clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_that_stops_coming_gives_its_place_back_in_seconds() {
    let (up, _) = talking().await;
    let url = served(behind_a_key(&up)).await;
    let mut slow = connected(&url).await;
    let begun = post_head(1 << 20, KEY) + "{\"jsonrpc\":";
    slow.write_all(begun.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let req = call().to_string();
    let asked = post_head(req.len(), KEY) + &req;
    let mut other = connected(&url).await;
    other.write_all(asked.as_bytes()).await.unwrap();
    let said = said_to(&mut other, BOUND).await;
    assert!(said.contains("\"busy\""), "{said}");

    let said = said_to(&mut slow, Duration::from_secs(8)).await;
    assert!(said.starts_with("HTTP/1.1 408 "), "{said}");
    assert!(said.contains("\"request_timeout\""), "{said}");
    let mut again = connected(&url).await;
    again.write_all(asked.as_bytes()).await.unwrap();
    let said = said_to(&mut again, BOUND).await;
    assert!(said.contains("\"done\""), "{said}");
}

/// A call over the limit is refused by its id when its body is small and here. Any other
/// is refused by its status, and its body is not read to the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_call_over_the_limit_is_not_read_to_the_end() {
    let (up, hits) = silent().await;
    let mut st = behind_a_key(&up);
    st.limits.upstream_silence = Duration::from_secs(60);
    let url = served(st).await;
    let req = call().to_string();
    let mut first = connected(&url).await;
    first
        .write_all((post_head(req.len(), KEY) + &req).as_bytes())
        .await
        .unwrap();
    eventually("the first call to be with the upstream", || {
        hits.load(Ordering::SeqCst) == 1
    })
    .await;
    let big = post_head(8 << 20, KEY) + &" ".repeat(80 * 1024);
    for (what, asked) in [
        ("a big body", big),
        ("a body that never comes", post_head(9, KEY)),
    ] {
        let mut over = connected(&url).await;
        over.write_all(asked.as_bytes()).await.unwrap();
        let said = said_to(&mut over, Duration::from_secs(9)).await;
        assert!(said.starts_with("HTTP/1.1 503 "), "{what}: {said}");
        assert!(said.contains("\r\nretry-after: 1\r\n"), "{what}: {said}");
        let body: Value = serde_json::from_str(said.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(body["id"], Value::Null, "{what}");
        assert_eq!(body["error"]["code"], -32011, "{what}");
        assert_eq!(body["error"]["data"]["may_have_run"], false, "{what}");
    }
}

/// What a caller that is admitted gets for a body the broker cannot use, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_that_is_no_call_is_refused_by_its_type_its_json_and_its_size() {
    let (up, hits) = talking().await;
    let url = served(broker(&up)).await;
    let http = reqwest::Client::new();
    let json = "application/json";
    // The default cap is 16 MiB.
    let over = format!("\"{}\"", "x".repeat(16 << 20));
    for (what, kind, body, status) in [
        ("no JSON type", "text/plain", call().to_string(), 415),
        ("no JSON", json, "{\"jsonrpc\":".to_string(), 400),
        ("over the cap", json, over, 413),
    ] {
        let sent = http
            .post(&url)
            .header("content-type", kind)
            .body(body)
            .send();
        let answer = within(what, sent).await.unwrap();
        assert_eq!(answer.status().as_u16(), status, "{what}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

// --- a decline and a policy plane that cannot be told (invariant 191) ---

/// The state of a question about `appr-7` asked for a call of `agent` through `principal`.
fn made_for(agent: &str, principal: &str) -> Value {
    let mut req = call();
    req["params"]["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": { "elicitation": { "url": {} } },
    });
    let pages = ApprovalPages::from(Some("https://console.example")).unwrap();
    let whom = HeldFor { agent, principal };
    let asked = ask_the_user(pages.as_ref(), &req, &json!(7), "appr-7", whom);
    asked.expect("a question")["result"]["requestState"].clone()
}

fn declined() -> Value {
    let mut req = call();
    req["params"]["inputResponses"] = json!({ "io.taipanbox/approval": { "action": "decline" } });
    req["params"]["requestState"] = made_for(AGENT, "");
    req
}

/// One thread, so that what the background task logs is captured too.
#[tokio::test]
async fn a_withdrawal_that_fails_is_a_warning_and_what_never_works_is_said_once() {
    let router_404 = response("404 Not Found", "404 page not found\n");
    let theirs_404 = response("404 Not Found", r#"{"error":"approval not found"}"#);
    let no_token = response("403 Forbidden", r#"{"error":"agent_token_required"}"#);
    let closed = response(
        "409 Conflict",
        r#"{"error":"approval was already decided"}"#,
    );
    for (answer, why, lines) in [
        (router_404, "no withdraw route", 1),
        (no_token, "only with the agent's own token", 1),
        (theirs_404, "approval not found", 2),
        (closed, "approval was already decided", 2),
    ] {
        let (policy, heard) = peer(vec![(Duration::ZERO, answer)], After::Close).await;
        let (up, hits) = talking().await;
        let mut st = broker(&up);
        st.wardryx = enforcing(&policy, None);
        let log = Logged::default();
        let guard = log.here();
        for n in 1..=2 {
            let out = ask(&st, declined()).await;
            assert_eq!(out.reply["error"]["code"], -32004, "{}", out.reply);
            eventually("the withdrawal", || heard.load(Ordering::SeqCst) == n).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        drop(guard);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        let text = log.text();
        let said: Vec<_> = text
            .lines()
            .filter(|l| l.contains("was not withdrawn"))
            .collect();
        assert_eq!(said.len(), lines, "{why}: {text}");
        for line in said {
            for part in [why, "WARN", AGENT, "tool=deploy", "approval_id=appr-7"] {
                assert!(line.contains(part), "{part}: {line}");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_plane_that_hangs_does_not_delay_the_refusal() {
    let (policy, heard) = silent().await;
    let (up, _) = talking().await;
    let mut st = broker(&up);
    st.wardryx = enforcing(&policy, None);
    let began = std::time::Instant::now();
    // More of them than are sent at once.
    for _ in 0..20 {
        let out = ask(&st, declined()).await;
        assert_eq!(out.reply["error"]["code"], -32004, "{}", out.reply);
    }
    assert!(began.elapsed() < Duration::from_secs(2));
    eventually("the withdrawals", || heard.load(Ordering::SeqCst) == 16).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(heard.load(Ordering::SeqCst), 16, "no more than 16 at once");
}
