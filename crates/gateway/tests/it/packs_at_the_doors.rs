//! Invariant 201: with an operator's file, every door looks for the personal numbers of
//! the countries the file turns on, acts on those it is sure of and records the others.
//! Without a file it scans as it did before.

use std::sync::Arc;

use axum::http::StatusCode;
use base64::Engine as _;
use serde_json::{json, Value};
use tokenfuse_core::dlp::engine::Scanner;
use tokenfuse_core::{DlpMode, Mode};
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wire::Wire;

use super::masking_works_on_values::{assert_refused, through, Said};
use super::silent_peers::{answering, ask, broker, call, response};

/// An example number, and the word that makes it a person's.
const BSN: &str = "174559434";
const PERSON: &str = "BSN 174559434";
const MASKED_PERSON: &str = "BSN [REDACTED:pii_nl_bsn]";
/// The number of a company, which is recorded and never acted on.
const COMPANY: &str = "KVK-nummer 12345678";
const FOUND_COMPANY: &str = "found 1 pii finding(s): pii_nl_kvk";
const PII_CODE: i64 = -32006;

/// What a file that lets the Dutch pack go as far as `ceiling` gives.
fn dutch(ceiling: &str) -> Option<Arc<Scanner>> {
    let file = json!({ "version": 1, "packs": { "nl": ceiling } }).to_string();
    Some(Arc::new(Scanner::from_config(&file).unwrap()))
}

fn asks(content: Value) -> String {
    json!({
        "model": "claude-haiku-5-5", "max_tokens": 10,
        "messages": [{ "role": "user", "content": content }],
    })
    .to_string()
}

async fn prompt(mode: DlpMode, file: Option<Arc<Scanner>>, body: &str) -> Said {
    let set = |st: AppState| {
        st.with_dlp(DlpMode::Off)
            .with_dlp_pii(mode)
            .with_pii(file.clone())
    };
    let app = tokenfuse_gateway::app;
    let run = Some("run-packs");
    through(
        app,
        Wire::Anthropic,
        Mode::Shadow,
        &set,
        run,
        body.as_bytes(),
    )
    .await
}

fn assert_stopped(what: &str, said: &Said) {
    assert_refused(what, said);
    let shown = said.body.to_string();
    assert!(shown.contains("pii_nl_bsn"), "{what}: {shown}");
    assert!(!shown.contains(BSN), "{what}: {shown}");
    assert!(!shown.contains("pii_nl_kvk"), "{what}: {shown}");
}

/// What a door does about a number it is sure of: the weaker of its own mode and of how
/// far the file lets the pack go.
#[derive(Debug, PartialEq)]
enum Does {
    Stops,
    Masks,
    Records,
    Nothing,
}

const EACH: [(DlpMode, Option<&str>, Does); 9] = [
    (DlpMode::Block, Some("block"), Does::Stops),
    (DlpMode::Mask, Some("block"), Does::Masks),
    (DlpMode::Block, Some("mask"), Does::Masks),
    (DlpMode::Shadow, Some("block"), Does::Records),
    (DlpMode::Block, Some("shadow"), Does::Records),
    (DlpMode::Block, Some("off"), Does::Nothing),
    (DlpMode::Off, Some("block"), Does::Nothing),
    (DlpMode::Block, None, Does::Nothing),
    (DlpMode::Mask, None, Does::Nothing),
];

#[tokio::test]
async fn a_prompt_with_a_persons_number_is_treated_as_the_file_says() {
    let body = asks(json!(PERSON));
    for (mode, file, does) in EACH {
        let what = format!("{mode:?} {file:?}");
        let said = prompt(mode, file.and_then(dutch), &body).await;
        if does == Does::Stops {
            assert_stopped(&what, &said);
            continue;
        }
        assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
        let (sent, note) = match does {
            Does::Masks => (
                asks(json!(MASKED_PERSON)),
                "masked 1 pii finding(s): pii_nl_bsn",
            ),
            Does::Records => (body.clone(), "found 1 pii finding(s): pii_nl_bsn"),
            _ => (body.clone(), ""),
        };
        assert_eq!(said.sent, [sent], "{what}");
        assert_eq!(said.note, note, "{what}");
    }
}

#[tokio::test]
async fn a_number_the_door_is_not_sure_of_is_recorded_and_goes_on() {
    let alone = asks(json!(COMPANY));
    for mode in [DlpMode::Shadow, DlpMode::Mask, DlpMode::Block] {
        let said = prompt(mode, dutch("block"), &alone).await;
        assert_eq!(said.status, StatusCode::OK, "{mode:?}: {}", said.body);
        assert_eq!(said.sent, std::slice::from_ref(&alone), "{mode:?}");
        assert_eq!(said.note, FOUND_COMPANY, "{mode:?}");
    }

    // Beside one that is acted on, it is neither masked nor a reason of the refusal.
    let both = |person: &str| asks(json!(format!("{person}. The company: {COMPANY}")));
    let said = prompt(DlpMode::Mask, dutch("block"), &both(PERSON)).await;
    assert_eq!(said.sent, [both(MASKED_PERSON)], "{}", said.body);
    let note = format!("masked 1 pii finding(s): pii_nl_bsn; {FOUND_COMPANY}");
    assert_eq!(said.note, note);
    let said = prompt(DlpMode::Block, dutch("block"), &both(PERSON)).await;
    assert_stopped("both", &said);
}

/// Nothing can be masked in a document, so what is to be masked stops the call there, and
/// what is only recorded does not.
#[tokio::test]
async fn a_document_beside_the_prompt_is_read_by_the_same_scanner() {
    let document = |text: &str| {
        let data = base64::engine::general_purpose::STANDARD.encode(text);
        let source = json!({ "type": "base64", "media_type": "text/plain", "data": data });
        asks(json!([{ "type": "document", "source": source }]))
    };
    for mode in [DlpMode::Mask, DlpMode::Block] {
        let said = prompt(mode, dutch("block"), &document(PERSON)).await;
        assert_stopped(&format!("{mode:?}"), &said);
        let company = document(COMPANY);
        let said = prompt(mode, dutch("block"), &company).await;
        assert_eq!(said.sent, [company], "{mode:?}: {}", said.body);
        assert_eq!(said.note, FOUND_COMPANY, "{mode:?}");
        let person = document(PERSON);
        let said = prompt(mode, None, &person).await;
        assert_eq!(said.sent, [person], "{mode:?}, no file: {}", said.body);
    }
}

/// The files that the documentation shows are read as they stand there, and the stricter
/// one does what is said of it, its price included.
#[tokio::test]
async fn the_files_in_the_documentation_do_what_it_says() {
    const DOC: &str = include_str!("../../../../docs/13-security-hardening.md");
    let blocks = DOC.split("```json\n").skip(1);
    let blocks = blocks.map(|b| b.split("```").next().unwrap());
    let files: Vec<_> = blocks.filter(|b| b.contains("\"packs\"")).collect();
    assert_eq!(files.len(), 2);
    let read = |file: &str| Some(Arc::new(Scanner::from_config(file).unwrap()));
    assert!(read(files[0]).is_some());
    let strict = read(files[1]);
    // The second number is an order's, and its digits happen to pass the check.
    for (text, number) in [("see 174559434", BSN), ("order 123456782", "123456782")] {
        let body = asks(json!(text));
        let masked = asks(json!(text.replace(number, "[REDACTED:pii_nl_bsn]")));
        let said = prompt(DlpMode::Mask, strict.clone(), &body).await;
        assert_eq!(said.sent, [masked], "{text}: {}", said.body);
        let said = prompt(DlpMode::Mask, dutch("mask"), &body).await;
        assert_eq!(said.sent, [body], "{text}: {}", said.body);
    }
}

// --- the broker ---

fn call_with(text: &str) -> Value {
    let mut call = call();
    call["params"]["arguments"] = json!({ "to": text });
    call
}

fn answer_with(text: &str) -> String {
    let result = json!({ "content": [{ "type": "text", "text": text }] });
    let answer = json!({ "jsonrpc": "2.0", "id": 7, "result": result });
    response("200 OK", &answer.to_string())
}

/// The reply to a call that carries `asked`, from a server that answers `answered`.
async fn brokered(mode: DlpMode, file: Option<Arc<Scanner>>, asked: &str, answered: &str) -> Value {
    let mut st = broker(&answering(answer_with(answered)).await);
    st.dlp_pii = mode;
    st.pii = file;
    ask(&st, call_with(asked)).await.reply
}

fn assert_withheld(what: &str, reply: &Value) {
    assert_eq!(reply["error"]["code"], PII_CODE, "{what}: {reply}");
    let shown = reply.to_string();
    assert!(shown.contains("pii_nl_bsn"), "{what}: {shown}");
    assert!(!shown.contains(BSN), "{what}: {shown}");
    assert!(!shown.contains("pii_nl_kvk"), "{what}: {shown}");
}

#[tokio::test]
async fn an_answer_of_a_tool_is_treated_as_the_file_says() {
    for (mode, file, does) in EACH {
        let what = format!("{mode:?} {file:?}");
        let reply = brokered(mode, file.and_then(dutch), "nobody", PERSON).await;
        if does == Does::Stops {
            assert_withheld(&what, &reply);
            continue;
        }
        let told = match does {
            Does::Records => json!("found 1 pii finding(s): pii_nl_bsn"),
            _ => Value::Null,
        };
        let text = match does {
            Does::Masks => MASKED_PERSON,
            _ => PERSON,
        };
        assert_eq!(reply["result"]["content"][0]["text"], text, "{what}");
        assert_eq!(reply["_tokenfuse"]["dlp_pii"], told, "{what}: {reply}");
    }
}

#[tokio::test]
async fn a_call_of_a_tool_is_treated_as_the_file_says() {
    for (mode, file, does) in EACH {
        let what = format!("{mode:?} {file:?}");
        let reply = brokered(mode, file.and_then(dutch), PERSON, "done").await;
        if does == Does::Stops {
            assert_withheld(&what, &reply);
        } else {
            let text = &reply["result"]["content"][0]["text"];
            assert_eq!(text, "done", "{what}: {reply}");
        }
    }
}

/// What reaches the server of a call, and what comes back of its answer, when one number
/// is acted on and another is only recorded.
#[tokio::test]
async fn the_broker_masks_what_it_is_sure_of_and_records_the_rest() {
    let both = |person: &str| format!("{person}. The company: {COMPANY}");
    for mode in [DlpMode::Mask, DlpMode::Block] {
        let reply = brokered(mode, dutch("block"), COMPANY, COMPANY).await;
        let text = &reply["result"]["content"][0]["text"];
        assert_eq!(text, COMPANY, "{mode:?}: {reply}");
        assert_eq!(reply["_tokenfuse"]["dlp_pii"], FOUND_COMPANY, "{mode:?}");
    }
    let reply = brokered(DlpMode::Mask, dutch("block"), "nobody", &both(PERSON)).await;
    let text = &reply["result"]["content"][0]["text"];
    assert_eq!(*text, both(MASKED_PERSON), "{reply}");
    assert_eq!(reply["_tokenfuse"]["dlp_pii"], FOUND_COMPANY, "{reply}");
    for (asked, answered) in [(PERSON, "done"), ("nobody", PERSON)] {
        let reply = brokered(DlpMode::Block, dutch("block"), &both(asked), answered).await;
        assert_withheld("both", &reply);
    }
}

/// The server is sent the masked call, not the one that came.
#[tokio::test]
async fn the_server_is_sent_a_call_with_the_number_masked() {
    let (url, kept) = super::what_is_sent_is_what_was_judged::tools().await;
    let mut st = broker(&url);
    st.dlp_pii = DlpMode::Mask;
    st.pii = dutch("block");
    for (asked, sent) in [(PERSON, MASKED_PERSON), (COMPANY, COMPANY)] {
        let reply = ask(&st, call_with(asked)).await.reply;
        assert!(reply.get("result").is_some(), "{asked}: {reply}");
        let last = kept.lock().unwrap().last().cloned().unwrap();
        assert_eq!(last["params"]["arguments"]["to"], sent, "{asked}");
    }
}

/// The gateway judges a call by its own file, so the broker shows it a text handle with a
/// number in it, whatever the mode of the broker is.
#[tokio::test]
async fn a_number_in_a_handle_is_shown_to_the_gateway() {
    use super::what_is_sent_is_what_was_judged::{server, tools};
    for (file, id, shown) in [
        (dutch("block"), PERSON, true),
        (dutch("block"), "9d1c-77", false),
        (dutch("block"), COMPANY, false),
        (None, "jane@example.com", true),
    ] {
        let (url, _) = tools().await;
        let allow = |_: &Value| json!({ "decision": "allow", "governed": true });
        let (gateway, asked) = server("/v1/fuse/check-tool-call", allow).await;
        let mut st = broker(&url);
        st.pii = file;
        st.taint_gateway = Some(gateway);
        let mut call = call();
        call["id"] = json!(id);
        ask(&st, call).await;
        let asked = asked.lock().unwrap()[0].clone();
        let at = asked["arguments"].get("id");
        assert_eq!(at.is_some(), shown, "{id}: {asked}");
    }
}
