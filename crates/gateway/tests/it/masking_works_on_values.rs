//! Invariant 194: what DLP finds is masked in the values of a JSON body and never in its
//! text, so what goes on is whole, and a body that cannot be masked does not go.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::post;
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokenfuse_core::{DlpMode, Ledger, Mode, Policy, RunSnapshot};
use tokenfuse_gateway::events::EventExporter;
use tokenfuse_gateway::mcpbroker::process_call;
use tokenfuse_gateway::provider::{Provider, ProviderError, ProviderResponse, StubProvider};
use tokenfuse_gateway::sink::{CallRecord, EventSink};
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wire::Wire;
use tower::ServiceExt;

use super::silent_peers::{answering, ask, broker, call, caller, head, peer, response, After};

const CARD: &str = "4111111111111111";
const MASKED_CARD: &str = "[REDACTED:pii_card]";

/// The body of an invented key: base64 letters that decode to nothing.
const KEY_LINES: [&str; 2] = ["MADEUPKEYLINEONEaaaaaaaa", "MADEUPKEYLINETWObbbbbbbb"];
const KEY_BEGINS: &str = "-----BEGIN PRIVATE KEY-----";
const KEY_ENDS: &str = "-----END PRIVATE KEY-----";

fn key(newline: &str) -> String {
    [KEY_BEGINS, KEY_LINES[0], KEY_LINES[1], KEY_ENDS].join(newline)
}

fn assert_no_key(what: &str, text: &str) {
    for left in ["MADEUPKEYLINE", "BEGIN PRIVATE KEY", "END PRIVATE KEY"] {
        assert!(!text.contains(left), "{what}: {left} is in {text}");
    }
}

/// Texts that hold a key, as the blocks of one message.
fn blocks_with_a_key() -> Vec<(&'static str, Vec<String>)> {
    let whole = key("\n");
    vec![
        ("a whole key", vec![format!("here:\n{whole}\nthat is all")]),
        ("CRLF", vec![key("\r\n")]),
        ("escaped line ends", vec![key("\\n")]),
        (
            "a key cut short",
            vec![[KEY_BEGINS, KEY_LINES[0], KEY_LINES[1]].join("\n")],
        ),
        ("two keys", vec![format!("{whole}\nand\n{whole}")]),
        (
            "a key over two blocks",
            vec![
                [KEY_BEGINS, KEY_LINES[0]].join("\n"),
                [KEY_LINES[1], KEY_ENDS].join("\n"),
            ],
        ),
        (
            "JSON in a string",
            vec![json!({ "tls": { "key": whole } }).to_string()],
        ),
    ]
}

fn text_blocks(texts: &[String]) -> Value {
    texts
        .iter()
        .map(|text| json!({ "type": "text", "text": text }))
        .collect()
}

// --- the LLM door ---

/// Answers every call and keeps the bodies it was sent.
#[derive(Default)]
struct Kept {
    sent: Arc<Mutex<Vec<String>>>,
    stub: StubProvider,
}

#[async_trait]
impl Provider for Kept {
    async fn send(
        &self,
        headers: HeaderMap,
        body: Bytes,
    ) -> Result<ProviderResponse, ProviderError> {
        let text = String::from_utf8_lossy(&body).into_owned();
        self.sent.lock().unwrap().push(text);
        self.stub.send(headers, body).await
    }
}

#[derive(Default, Clone)]
struct Rows(Arc<Mutex<Vec<Value>>>);

impl EventSink for Rows {
    fn record(&self, rec: CallRecord) {
        let row = serde_json::to_value(&rec).unwrap();
        self.0.lock().unwrap().push(row);
    }
    fn flush(&self) {}
}

pub struct Said {
    pub status: StatusCode,
    pub note: String,
    /// What a mode that lets every call through says it would have stopped.
    pub would: String,
    pub body: Value,
    pub sent: Vec<String>,
    rows: Vec<Value>,
    bus: Vec<Value>,
    /// The budget of the run after the call.
    pub run: Option<RunSnapshot>,
}

fn bus_file() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("tf-values-{}-{n}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

async fn prompt(dlp: DlpMode, pii: DlpMode, body: &str) -> Said {
    at_a_door(Wire::Anthropic, dlp, pii, body.as_bytes()).await
}

/// `body` at the door of `wire`, whose scanners are set to `dlp` and `pii`.
pub async fn at_a_door(wire: Wire, dlp: DlpMode, pii: DlpMode, body: &[u8]) -> Said {
    at(tokenfuse_gateway::app, wire, dlp, pii, body).await
}

/// [`at_a_door`] of the gateway that `app` makes.
async fn at(
    app: fn(AppState) -> Router,
    wire: Wire,
    dlp: DlpMode,
    pii: DlpMode,
    body: &[u8],
) -> Said {
    let set = |st: AppState| st.with_dlp(dlp).with_dlp_pii(pii);
    through(app, wire, Mode::Shadow, &set, Some("run-masking"), body).await
}

/// `body` through the door of `wire` in the gateway that `app` makes, with the budget in
/// `mode` and everything else as `set` leaves it, as a call of `run`.
pub async fn through(
    app: fn(AppState) -> Router,
    wire: Wire,
    mode: Mode,
    set: &dyn Fn(AppState) -> AppState,
    run: Option<&str>,
    body: &[u8],
) -> Said {
    let provider = Kept::default();
    let sent = Arc::clone(&provider.sent);
    let rows = Rows::default();
    let bus = bus_file();
    let st = AppState::new(
        Arc::new(Ledger::new()),
        Arc::new(tokenfuse_gateway::pricebook::default_price_book()),
        Arc::new(Policy {
            mode,
            ..Default::default()
        }),
        Arc::new(provider),
        "masking-test",
    )
    .with_wire(wire)
    .with_require_run_id(false)
    .with_sink(Arc::new(rows.clone()))
    .with_events(Arc::new(
        EventExporter::open(bus.to_str().unwrap()).unwrap(),
    ));
    let st = set(st);
    let ledger = Arc::clone(&st.ledger);
    let path = match wire {
        Wire::OpenAi => "/v1/chat/completions",
        _ => "/v1/messages",
    };
    let mut asked = Request::post(path)
        .header("content-type", "application/json")
        .header("x-fuse-agent-id", "agent://acme.example/writer")
        .header("x-fuse-budget-usd", "1000");
    if let Some(run) = run {
        asked = asked.header("x-fuse-run-id", run);
    }
    let asked = asked.body(Body::from(body.to_vec())).unwrap();
    let resp = app(st).oneshot(asked).await.unwrap();
    let status = resp.status();
    let told = |name: &str| {
        let told = resp.headers().get(name);
        told.map_or("", |v| v.to_str().unwrap()).to_string()
    };
    let (note, would) = (told("x-fuse-dlp"), told("x-fuse-would-block"));
    let said = resp.into_body().collect().await.unwrap().to_bytes();
    let events = std::fs::read_to_string(&bus).unwrap_or_default();
    let _ = std::fs::remove_file(&bus);
    let sent = sent.lock().unwrap().clone();
    let rows = rows.0.lock().unwrap().clone();
    Said {
        status,
        note,
        would,
        body: serde_json::from_slice(&said).unwrap_or(Value::Null),
        sent,
        rows,
        bus: events
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect(),
        run: match run {
            Some(run) => ledger.snapshot(run).await,
            None => None,
        },
    }
}

/// A prompt whose last tool call has the arguments `input`, written as they stand.
fn with_input(input: &str) -> String {
    format!(
        "{{\"model\":\"claude-haiku-5-5\",\"max_tokens\":10,\"messages\":[\
         {{\"role\":\"user\",\"content\":\"pay\"}},\
         {{\"role\":\"assistant\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"t1\",\
         \"name\":\"pay\",\"input\":{input}}}]}},\
         {{\"role\":\"user\",\"content\":[{{\"type\":\"tool_result\",\"tool_use_id\":\"t1\",\
         \"content\":\"ok\"}}]}}]}}"
    )
}

#[tokio::test]
async fn a_masked_prompt_is_the_same_body_but_for_what_was_masked() {
    let around = |card: &str| {
        with_input(&format!(
            "{{\"n\":123456789012345678901234567890, \"p\":1.10, \"card\":{card},\"z\":\"\\u0041\"}}"
        ))
    };
    for (what, card) in [
        ("a number", CARD.to_string()),
        ("a string", format!("\"{CARD}\"")),
        ("an escape", format!("\"\\u0034{}\"", &CARD[1..])),
    ] {
        let said = prompt(DlpMode::Off, DlpMode::Mask, &around(&card)).await;
        assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
        assert_eq!(said.sent, [around(&format!("\"{MASKED_CARD}\""))], "{what}");
    }
}

/// Invariant 202: an agent sends the encrypted notes of a model back with every turn, and
/// the short prefix of a key stands in such a text by chance. The notes go on as they
/// are, and are still read: a key that somebody put in them is found.
#[tokio::test]
async fn the_encrypted_notes_of_a_model_go_on_and_a_key_in_them_does_not() {
    let random = "Xy0aZ9bY8cX7dW6eV5fU4gT3hS2iR1jQ";
    let notes = |inside: &str| format!("gAAAAABn{random}{inside}{random}");
    let by_chance = notes("sk-Jk6Lm_7No8-Pq9Rs0TuVw1Xy");
    let hidden = notes(&format!("sk-proj-{random}T3BlbkFJ"));
    let body = |wire: Wire, notes: &str| {
        let said = match wire {
            Wire::OpenAi => json!({ "role": "assistant", "content": "ok", "reasoning_details": [
                { "type": "reasoning.encrypted", "data": notes, "id": "rs_1" },
            ] }),
            _ => json!({ "role": "assistant", "content": [
                { "type": "thinking", "thinking": "", "signature": notes },
                { "type": "redacted_thinking", "data": notes },
                { "type": "text", "text": "ok" },
            ] }),
        };
        let asks = json!({ "role": "user", "content": "go on" });
        let messages = [asks.clone(), said, asks];
        json!({ "model": "claude-haiku-5-5", "max_tokens": 10, "messages": messages }).to_string()
    };
    for wire in [Wire::Anthropic, Wire::OpenAi] {
        let kept = body(wire, &by_chance);
        for mode in [DlpMode::Mask, DlpMode::Block] {
            let said = at_a_door(wire, mode, mode, kept.as_bytes()).await;
            assert_eq!(said.status, StatusCode::OK, "{mode:?}: {}", said.body);
            assert_eq!(said.sent, std::slice::from_ref(&kept), "{mode:?}");
        }
        let leaks = body(wire, &hidden);
        let said = at_a_door(wire, DlpMode::Block, DlpMode::Off, leaks.as_bytes()).await;
        assert_eq!(said.status, StatusCode::FORBIDDEN, "{}", said.body);
        assert!(said.sent.is_empty());
    }
}

/// An OpenAI prompt with a card and a token in every place that door has for a text, and
/// with a card written as a number in the arguments of a call. `more` stands at its end.
fn openai_prompt(card: &str, number: &str, token: &str, more: &str) -> String {
    format!(
        "{{ \"model\":\"gpt-4o\", \"max_completion_tokens\":10,\"n\":1,\"messages\":[\
         {{\"role\":\"system\",\"content\":\"the card is {card}\"}},\
         {{\"role\":\"user\",\"content\":[{{\"type\":\"text\",\"text\":\"pay, {token}\"}}]}},\
         {{\"role\":\"assistant\",\"content\":null,\"tool_calls\":[{{\"id\":\"c1\",\
         \"type\":\"function\",\"function\":{{\"name\":\"pay\",\
         \"arguments\":\"{{\\\"card\\\":{number},\\\"amount\\\":1200}}\"}}}}]}},\
         {{\"role\":\"tool\",\"tool_call_id\":\"c1\",\"content\":\"paid with {card}\"}}]{more}}}"
    )
}

/// The whole body that leaves the OpenAI door. A streamed call that does not ask for its
/// usage is written anew to ask for it, so there the members are compared.
#[tokio::test]
async fn a_masked_openai_prompt_is_the_same_body_but_for_what_was_masked() {
    let asks_usage = ",\"stream\":true,\"stream_options\":{\"include_usage\":true}";
    for (what, more, written_anew) in [
        ("whole", "", false),
        ("not streamed", ",\"stream\":false", false),
        ("streamed with its usage", asks_usage, false),
        ("streamed", ",\"stream\":true", true),
    ] {
        let body = openai_prompt(CARD, CARD, &token_with("1234"), more);
        let masked = |more: &str| {
            let number = format!("\\\"{MASKED_CARD}\\\"");
            openai_prompt(MASKED_CARD, &number, "[REDACTED:bearer_token]", more)
        };
        let mask = DlpMode::Mask;
        let said = at_a_door(Wire::OpenAi, mask, mask, body.as_bytes()).await;
        assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
        assert_eq!(said.sent.len(), 1, "{what}");
        if written_anew {
            let read = |text: &str| serde_json::from_str::<Value>(text).unwrap();
            assert_eq!(read(&said.sent[0]), read(&masked(asks_usage)), "{what}");
        } else {
            assert_eq!(said.sent, [masked(more)], "{what}");
        }
    }
}

#[tokio::test]
async fn a_prompt_that_cannot_be_masked_is_refused_and_recorded() {
    let two = format!("{{\"{CARD}\":1,\"5555555555554444\":2}}");
    let said = prompt(DlpMode::Off, DlpMode::Mask, &with_input(&two)).await;
    assert_refused("two names that would be one", &said);
    let why = said.body["error"]["reason"].as_str().unwrap();
    assert!(why.contains("could not be masked"), "{why}");
}

/// One document of JSON in UTF-8 is what a scanner reads, so a door with a scanner that
/// masks or blocks takes nothing else, whether or not a scan of the text would find
/// something. It is a malformed request and no finding, so nothing records a block. A
/// shadow door takes it, unchanged, and says that it was not read.
#[tokio::test]
async fn a_prompt_that_is_not_one_json_document_is_let_through_in_shadow_mode_only() {
    let prompt = with_input("{}");
    let utf16: Vec<u8> = prompt.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut not_utf8 = prompt.clone().into_bytes();
    let at = prompt.find("pay").unwrap();
    not_utf8[at] = 0xff;
    for (what, body) in [
        (
            "a byte order mark",
            format!("\u{feff}{prompt}").into_bytes(),
        ),
        ("UTF-16", utf16),
        ("a byte that is not UTF-8", not_utf8),
        ("two documents", format!("{prompt} {prompt}").into_bytes()),
        ("text", b"hello".to_vec()),
        ("text with a card", format!("card {CARD}").into_bytes()),
        ("nothing", Vec::new()),
    ] {
        for wire in [Wire::Anthropic, Wire::OpenAi] {
            for mode in [DlpMode::Shadow, DlpMode::Mask, DlpMode::Block] {
                for (dlp, pii) in [(mode, DlpMode::Off), (DlpMode::Off, mode)] {
                    let what = format!("{what}, {wire:?}, secrets {dlp:?}, PII {pii:?}");
                    let said = at_a_door(wire, dlp, pii, &body).await;
                    if mode == DlpMode::Shadow {
                        assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
                        assert_eq!(said.sent, [String::from_utf8_lossy(&body)], "{what}");
                        let note = &said.note;
                        assert!(note.contains("not scanned to its end"), "{what}: {note}");
                    } else {
                        assert_malformed(&what, wire, &said);
                    }
                }
            }
        }
    }
}

#[tokio::test]
async fn a_prompt_blocked_for_pii_is_recorded_as_one_blocked_for_a_secret() {
    let body = with_input(&format!("{{\"card\":\"{CARD}\"}}"));
    let said = prompt(DlpMode::Off, DlpMode::Block, &body).await;
    assert_refused("pii", &said);
    let body = with_input(&json!({ "tls": key("\n") }).to_string());
    let said = prompt(DlpMode::Block, DlpMode::Off, &body).await;
    assert_refused("a secret", &said);
}

/// Refused with 400 in the shape of the door, with nothing sent and nothing recorded.
pub fn assert_malformed(what: &str, wire: Wire, said: &Said) {
    assert_eq!(
        said.status,
        StatusCode::BAD_REQUEST,
        "{what}: {}",
        said.body
    );
    assert!(said.sent.is_empty(), "{what}: {:?}", said.sent);
    assert!(said.rows.is_empty(), "{what}: {:?}", said.rows);
    assert!(said.bus.is_empty(), "{what}: {:?}", said.bus);
    assert_eq!(said.note, "", "{what}");
    let error = said.body["error"].as_object().unwrap();
    assert_eq!(error["type"], "invalid_request_error", "{what}");
    let why = error["message"].as_str().unwrap();
    assert!(
        why.contains("not one JSON document in UTF-8"),
        "{what}: {why}"
    );
    assert_eq!(error.contains_key("code"), wire == Wire::OpenAi, "{what}");
    assert_eq!(
        said.body["type"] == "error",
        wire == Wire::Anthropic,
        "{what}"
    );
    assert!(
        !said.body.to_string().contains(CARD),
        "{what}: {}",
        said.body
    );
}

/// Refused with nothing sent, one row in the trace and one event on the bus, and none of
/// them shows what was found.
pub fn assert_refused(what: &str, said: &Said) {
    assert_eq!(said.status, StatusCode::FORBIDDEN, "{what}: {}", said.body);
    assert!(said.sent.is_empty(), "{what}: {:?}", said.sent);
    let decisions: Vec<_> = said.rows.iter().map(|r| r["decision"].clone()).collect();
    assert_eq!(decisions, [json!("dlp_blocked")], "{what}");
    let on_bus: Vec<_> = said.bus.iter().map(|e| e["type"].clone()).collect();
    assert_eq!(on_bus, [json!("dlp_block")], "{what}");
    assert_eq!(
        said.bus[0]["agent_id"],
        json!("agent://acme.example/writer"),
        "{what}"
    );
    let shown = format!("{} {:?} {}", said.body, said.rows, said.bus[0]["data"]);
    assert!(!shown.contains(CARD), "{what}: {shown}");
    assert_no_key(what, &shown);
}

#[tokio::test]
async fn no_part_of_a_private_key_goes_to_the_model_in_mask_mode() {
    for (what, texts) in blocks_with_a_key() {
        let body = json!({
            "model": "claude-haiku-5-5",
            "max_tokens": 10,
            "messages": [{ "role": "user", "content": text_blocks(&texts) }],
        });
        let said = prompt(DlpMode::Mask, DlpMode::Off, &body.to_string()).await;
        assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
        assert_eq!(said.sent.len(), 1, "{what}");
        assert_no_key(what, &said.sent[0]);
        let sent: Value = serde_json::from_str(&said.sent[0]).unwrap();
        assert_eq!(sent["max_tokens"], 10, "{what}");
        assert_eq!(sent["messages"][0]["role"], "user", "{what}: {sent}");
    }
}

/// JSON written in a string `depth` times over, around a text nobody would mind.
fn nested(depth: usize) -> Value {
    (0..depth).fold(
        json!({ "a": 1 }),
        |inner, _| json!({ "in": inner.to_string() }),
    )
}

/// Eight times is read, and nine is more than a scanner reads.
#[tokio::test]
async fn what_a_scanner_cannot_read_is_let_through_in_shadow_mode_only() {
    for (mode, depth, passes) in [
        (DlpMode::Mask, 8, true),
        (DlpMode::Mask, 9, false),
        (DlpMode::Block, 9, false),
        (DlpMode::Shadow, 9, true),
    ] {
        let what = format!("{mode:?} {depth}");
        let body = with_input(&nested(depth).to_string());
        for (dlp, pii) in [(mode, DlpMode::Off), (DlpMode::Off, mode)] {
            let said = prompt(dlp, pii, &body).await;
            if passes {
                assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
                assert_eq!(said.sent, [body.as_str()], "{what}");
                let told = said.note.contains("not scanned to its end");
                assert_eq!(told, mode == DlpMode::Shadow, "{what}: {}", said.note);
            } else {
                assert_refused(&what, &said);
                let why = &said.body["error"]["reason"];
                assert_eq!(
                    why, "JSON nested in strings too deep to be scanned",
                    "{what}"
                );
            }
        }

        let (url, kept) = keeping().await;
        let mut st = broker(&url);
        st.dlp_pii = mode;
        let out = ask(&st, call_with(nested(depth))).await;
        assert_eq!(out.reply.get("result").is_some(), passes, "{what}");
        assert_eq!(kept.lock().unwrap().len(), usize::from(passes), "{what}");
        assert_told(&what, mode, "arguments", &out.reply);

        let result = json!({ "structuredContent": nested(depth) }).to_string();
        let reply = format!("{{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{result}}}");
        let mut st = broker(&answering(response("200 OK", &reply)).await);
        st.dlp_pii = mode;
        let out = ask(&st, call()).await;
        assert_eq!(out.reply.get("result").is_some(), passes, "{what}");
        if !passes {
            let words = out.reply["error"]["message"].as_str().unwrap();
            assert!(words.contains("has run"), "{what}: {words}");
        }
        assert_told(&what, mode, "answer", &out.reply);
    }
}

/// More escapes in one text than a scanner reads parts of a document. The door here takes
/// a larger body than it does by default.
#[tokio::test]
async fn what_has_too_many_parts_is_let_through_in_shadow_mode_only() {
    fn roomy(st: AppState) -> Router {
        Router::new()
            .route("/v1/messages", post(tokenfuse_gateway::proxy::messages))
            .layer(DefaultBodyLimit::disable())
            .with_state(st)
    }
    let many = json!({ "text": "\n".repeat(8_400_000) });
    let body = with_input(&many.to_string());
    let answer = json!({ "jsonrpc": "2.0", "id": 7, "result": { "structuredContent": many } });
    let short = json!({ "jsonrpc": "2.0", "id": 7, "result": { "content": [] } });
    for mode in [DlpMode::Shadow, DlpMode::Mask, DlpMode::Block] {
        let what = format!("{mode:?}");
        let passes = mode == DlpMode::Shadow;
        let said = at(roomy, Wire::Anthropic, DlpMode::Off, mode, body.as_bytes()).await;
        if passes {
            assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
            assert!(said.sent == [body.as_str()], "{what}: it was changed");
            assert!(
                said.note.contains("too many parts"),
                "{what}: {}",
                said.note
            );
        } else {
            assert_refused(&what, &said);
            let why = said.body["error"]["reason"].as_str().unwrap();
            assert!(why.contains("too many parts"), "{what}: {why}");
        }

        for (part, arguments, reply) in [
            ("arguments", &many, &short),
            ("answer", &json!({}), &answer),
        ] {
            let whole = response("200 OK", &reply.to_string());
            let (url, hits) = peer(vec![(Duration::ZERO, whole)], After::Close).await;
            let mut st = broker(&url);
            st.limits.upstream_silence = Duration::from_secs(60);
            st.dlp_pii = mode;
            let out = process_call(&st, call_with(arguments.clone()), &caller()).await;
            let what = format!("{what}, {part}");
            let got = out.reply.get("result").is_some();
            assert_eq!(got, passes, "{what}: {}", out.reply["error"]);
            let sent = usize::from(passes || part == "answer");
            assert_eq!(hits.load(Ordering::SeqCst), sent, "{what}");
            let told = &out.reply["_tokenfuse"]["dlp_unread"];
            if passes {
                assert_eq!(told, &json!([part]), "{what}");
            } else {
                assert!(told.is_null(), "{what}: {told}");
                let error = &out.reply["error"];
                assert_eq!(error["code"], -32006, "{what}: {error}");
                let words = error["message"].as_str().unwrap();
                assert!(words.contains("too many parts"), "{what}: {words}");
                assert_eq!(
                    words.contains("has run"),
                    part == "answer",
                    "{what}: {words}"
                );
            }
        }
    }
}

/// A text that only speaks of a key keeps what it goes on to say.
#[tokio::test]
async fn a_text_that_mentions_a_key_keeps_the_words_after_it() {
    let (before, after) = (
        "A key file starts with ",
        "and then come the lines of the key",
    );
    let text = format!("{before}{KEY_BEGINS} {after}");
    let kept = |what: &str, text: &Value| {
        let text = text.as_str().unwrap();
        assert!(
            text.starts_with(before) && text.ends_with(after),
            "{what}: {text}"
        );
        assert!(text.contains("[REDACTED:private_key]"), "{what}: {text}");
        assert_no_key(what, text);
    };
    let body = with_input(&json!({ "text": text }).to_string());
    let said = prompt(DlpMode::Mask, DlpMode::Off, &body).await;
    let sent: Value = serde_json::from_str(&said.sent[0]).unwrap();
    kept(
        "a prompt",
        &sent["messages"][1]["content"][0]["input"]["text"],
    );
    let result = json!({ "content": [{ "type": "text", "text": text }] });
    for (what, url) in both_ways(&result).await {
        let mut st = broker(&url);
        st.dlp = DlpMode::Shadow;
        let out = ask(&st, call()).await;
        kept(what, &out.reply["result"]["content"][0]["text"]);
    }
}

/// Shadow says which part it let through unread, and no other mode has one to name.
fn assert_told(what: &str, mode: DlpMode, part: &str, reply: &Value) {
    let told = if mode == DlpMode::Shadow {
        json!([part])
    } else {
        Value::Null
    };
    assert_eq!(reply["_tokenfuse"]["dlp_unread"], told, "{what}: {reply}");
}

// --- the broker ---

/// A server writes what it likes into its answer. The broker's own note is there anyway.
#[tokio::test]
async fn a_note_is_written_whatever_the_server_put_in_its_place() {
    for (theirs, kept) in [
        (json!("mine"), Value::Null),
        (json!([1]), Value::Null),
        (Value::Null, Value::Null),
        (json!({ "their": 1 }), json!(1)),
    ] {
        let answer = json!({
            "jsonrpc": "2.0", "id": 7, "_tokenfuse": theirs,
            "result": { "content": [{ "type": "text", "text": format!("card {CARD}") }] },
        });
        let whole = response("200 OK", &answer.to_string());
        let (url, _) = peer(vec![(Duration::ZERO, whole)], After::Close).await;
        let mut st = broker(&url);
        st.dlp_pii = DlpMode::Shadow;
        let reply = ask(&st, call()).await.reply;
        let note = &reply["_tokenfuse"];
        assert_eq!(
            note["dlp_pii"], "found 1 pii finding(s): pii_card",
            "{reply}"
        );
        assert_eq!(note["their"], kept, "{reply}");
    }
}

/// An MCP server that keeps the calls it was sent.
async fn keeping() -> (String, Arc<Mutex<Vec<Value>>>) {
    let kept = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::clone(&kept);
    let app = Router::new().route(
        "/",
        post(move |axum::Json(req): axum::Json<Value>| {
            let calls = Arc::clone(&calls);
            async move {
                let id = req["id"].clone();
                calls.lock().unwrap().push(req);
                axum::Json(json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [] } }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (url, kept)
}

fn call_with(arguments: Value) -> Value {
    let mut req = call();
    req["params"]["arguments"] = arguments;
    req
}

#[tokio::test]
async fn arguments_are_masked_whatever_a_card_is_written_as() {
    let (url, kept) = keeping().await;
    let mut st = broker(&url);
    st.dlp_pii = DlpMode::Mask;
    let nested = json!({ "card": CARD.parse::<u64>().unwrap() }).to_string();
    let out = ask(
        &st,
        call_with(json!({
            "n": CARD.parse::<u64>().unwrap(), "s": CARD, "nested": nested, "amount": 1200,
        })),
    )
    .await;
    assert_eq!(out.reply["result"], json!({ "content": [] }));
    let kept = kept.lock().unwrap();
    let args = &kept[0]["params"]["arguments"];
    assert_eq!(args["n"], json!(MASKED_CARD));
    assert_eq!(args["s"], json!(MASKED_CARD));
    assert_eq!(args["amount"], json!(1200));
    assert_eq!(kept[0]["params"]["name"], "deploy");
    let nested: Value = serde_json::from_str(args["nested"].as_str().unwrap()).unwrap();
    assert_eq!(nested, json!({ "card": MASKED_CARD }));
}

#[tokio::test]
async fn a_call_whose_arguments_cannot_be_masked_is_not_made() {
    let (url, kept) = keeping().await;
    let mut st = broker(&url);
    st.dlp_pii = DlpMode::Mask;
    let out = ask(&st, call_with(json!({ CARD: 1, "5555555555554444": 2 }))).await;
    assert_eq!(out.reply["error"]["code"], -32006, "{}", out.reply);
    assert!(!out.reply.to_string().contains(CARD), "{}", out.reply);
    assert!(kept.lock().unwrap().is_empty());
}

/// A tool's answer to call 7, as JSON and as a stream.
async fn both_ways(result: &Value) -> [(&'static str, String); 2] {
    let reply = json!({ "jsonrpc": "2.0", "id": 7, "result": result }).to_string();
    let streamed = head("text/event-stream")
        + "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n"
        + &format!("data: {reply}\n\n");
    [
        ("json", answering(response("200 OK", &reply)).await),
        ("a stream", answering(streamed).await),
    ]
}

#[tokio::test]
async fn an_answer_is_masked_whatever_a_card_is_written_as() {
    let result = json!({
        "content": [{ "type": "text", "text": format!("paid with {CARD}") }],
        "structuredContent": { "card": CARD.parse::<u64>().unwrap(), "amount": 12 },
    });
    for (what, url) in both_ways(&result).await {
        let mut st = broker(&url);
        st.dlp_pii = DlpMode::Mask;
        let out = ask(&st, call()).await;
        assert_eq!(
            out.reply,
            json!({ "jsonrpc": "2.0", "id": 7, "result": {
                "content": [{ "type": "text", "text": format!("paid with {MASKED_CARD}") }],
                "structuredContent": { "card": MASKED_CARD, "amount": 12 },
            } }),
            "{what}"
        );
    }
}

#[tokio::test]
async fn an_answer_that_cannot_be_masked_is_withheld_and_says_that_the_call_ran() {
    let result = json!({ "structuredContent": { CARD: 1, "5555555555554444": 2 } });
    for (what, url) in both_ways(&result).await {
        let mut st = broker(&url);
        st.dlp_pii = DlpMode::Mask;
        let out = ask(&st, call()).await;
        let error = &out.reply["error"];
        assert_eq!(error["code"], -32006, "{what}: {}", out.reply);
        assert!(
            error["message"].as_str().unwrap().contains("has run"),
            "{what}: {error}"
        );
        assert_eq!(out.reply["id"], 7, "{what}");
        assert!(!out.reply.to_string().contains(CARD), "{what}");
    }
}

#[tokio::test]
async fn no_part_of_a_private_key_comes_back_from_a_tool() {
    for (block, texts) in blocks_with_a_key() {
        for (how, url) in both_ways(&json!({ "content": text_blocks(&texts) })).await {
            let mut st = broker(&url);
            st.dlp = DlpMode::Block;
            let out = ask(&st, call()).await;
            let what = format!("{block}, {how}");
            assert!(out.reply.get("result").is_some(), "{what}: {}", out.reply);
            assert_no_key(&what, &out.reply.to_string());
        }
    }
}

/// The name of the field alone reads as a line of a key.
#[tokio::test]
async fn a_key_cut_short_does_not_take_the_field_after_it() {
    let result = json!({ "structuredContent": {
        "a_key": KEY_BEGINS, "theNameOfThisFieldIsLong": "this stays as it was",
    } });
    for (what, url) in both_ways(&result).await {
        for mode in [DlpMode::Shadow, DlpMode::Block] {
            let mut st = broker(&url);
            st.dlp = mode;
            let out = ask(&st, call()).await;
            assert_eq!(
                out.reply["result"]["structuredContent"],
                json!({ "a_key": "[REDACTED:private_key]", "theNameOfThisFieldIsLong": "this stays as it was" }),
                "{what} {mode:?}: {}",
                out.reply
            );
        }
    }
}

/// The caller finds its call by its id, and a long number there can read as a card.
#[tokio::test]
async fn the_id_of_a_call_is_never_masked_or_judged() {
    let id: u64 = CARD.parse().unwrap();
    for mode in [DlpMode::Mask, DlpMode::Block] {
        let (url, _) = keeping().await;
        let mut st = broker(&url);
        st.dlp_pii = mode;
        let mut req = call();
        req["id"] = json!(id);
        let out = ask(&st, req).await;
        assert_eq!(
            out.reply,
            json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [] } })
        );
    }
}

// --- both scanners over one value ---

const PII_MODES: [DlpMode; 4] = [DlpMode::Off, DlpMode::Shadow, DlpMode::Mask, DlpMode::Block];
/// The broker's secret scanner has no `mask`: `TOKENFUSE_MCP_DLP` refuses the word.
const BROKER_SECRET_MODES: [DlpMode; 3] = [DlpMode::Off, DlpMode::Shadow, DlpMode::Block];

/// An invented token with a card in it, so that one finding lies over the other.
fn token_with(card: &str) -> String {
    format!("Bearer made-up-token-{card}-of-a-test")
}

/// What becomes of [`token_with`] a card when each finding is masked or left.
fn left(secret_masked: bool, card_masked: bool) -> String {
    if secret_masked {
        "[REDACTED:bearer_token]".to_string()
    } else if card_masked {
        token_with(MASKED_CARD)
    } else {
        token_with(CARD)
    }
}

/// A finding that is only reported must not keep the other one from being masked or from
/// stopping the call.
#[tokio::test]
async fn each_scanner_of_a_prompt_does_its_part_whatever_the_other_is_set_to() {
    for dlp in PII_MODES {
        for pii in PII_MODES {
            let what = format!("secrets {dlp:?}, PII {pii:?}");
            let body = |note: String| with_input(&json!({ "note": note }).to_string());
            let said = prompt(dlp, pii, &body(token_with(CARD))).await;
            if dlp == DlpMode::Block || pii == DlpMode::Block {
                assert_refused(&what, &said);
            } else {
                assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
                let goes = body(left(dlp == DlpMode::Mask, pii == DlpMode::Mask));
                assert_eq!(said.sent, [goes], "{what}");
            }
        }
    }
}

#[tokio::test]
async fn each_scanner_of_the_arguments_does_its_part_whatever_the_other_is_set_to() {
    for dlp in BROKER_SECRET_MODES {
        for pii in PII_MODES {
            let what = format!("secrets {dlp:?}, PII {pii:?}");
            let (url, kept) = keeping().await;
            let mut st = broker(&url);
            st.dlp = dlp;
            st.dlp_pii = pii;
            let out = ask(&st, call_with(json!({ "note": token_with(CARD) }))).await;
            let kept = kept.lock().unwrap();
            if dlp == DlpMode::Block || pii == DlpMode::Block {
                let code = if dlp == DlpMode::Block {
                    -32002
                } else {
                    -32006
                };
                assert_eq!(out.reply["error"]["code"], code, "{what}: {}", out.reply);
                assert!(!out.reply.to_string().contains(CARD), "{what}");
                assert!(kept.is_empty(), "{what}");
            } else {
                assert_eq!(
                    kept[0]["params"]["arguments"]["note"],
                    json!(left(false, pii == DlpMode::Mask)),
                    "{what}"
                );
            }
        }
    }
}

/// A secret in an answer is masked in `shadow` and `block` alike.
#[tokio::test]
async fn each_scanner_of_an_answer_does_its_part_whatever_the_other_is_set_to() {
    let result = json!({ "content": [{ "type": "text", "text": token_with(CARD) }] });
    for dlp in BROKER_SECRET_MODES {
        for pii in PII_MODES {
            for (how, url) in both_ways(&result).await {
                let what = format!("secrets {dlp:?}, PII {pii:?}, {how}");
                let mut st = broker(&url);
                st.dlp = dlp;
                st.dlp_pii = pii;
                let out = ask(&st, call()).await;
                if pii == DlpMode::Block {
                    let code = &out.reply["error"]["code"];
                    assert_eq!(code, -32006, "{what}: {}", out.reply);
                    assert!(!out.reply.to_string().contains(CARD), "{what}");
                } else {
                    assert_eq!(
                        out.reply["result"]["content"][0]["text"],
                        json!(left(dlp != DlpMode::Off, pii == DlpMode::Mask)),
                        "{what}"
                    );
                }
            }
        }
    }
}

/// Raw text may be JSON, and a finding there can begin in one value and end in another. So
/// no code replaces findings in a text by hand but the one that quotes from a document for
/// the record and sends none on.
#[test]
fn nobody_masks_raw_text_by_hand() {
    fn sources(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for one in std::fs::read_dir(&crates).unwrap() {
        let src = one.unwrap().path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }
    let mut callers = Vec::new();
    for file in files {
        let name = file.strip_prefix(&crates).unwrap().to_str().unwrap();
        if name.starts_with("core/src/dlp") {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        for line in text.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for word in line.split(|c: char| !c.is_alphanumeric() && c != '_') {
                if word == "redact" || word == "mask_text" {
                    callers.push(format!("{word} in {name}"));
                }
            }
        }
    }
    assert_eq!(callers, ["redact in core/src/injection.rs"]);
}
