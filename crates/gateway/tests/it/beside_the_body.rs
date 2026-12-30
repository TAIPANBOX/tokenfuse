//! Invariant 200: what an LLM door sends in a form that hides it from a scan of the body
//! (a document in base64, a header) is scanned as the text it holds.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine as _;
use serde_json::{json, Value};
use tokenfuse_core::{DlpMode, Ledger, Mode, Policy};
use tokenfuse_gateway::provider::{Provider, ProviderError, ProviderResponse, StubProvider};
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wire::Wire;
use tower::ServiceExt;

use super::masking_works_on_values::{assert_refused, at_a_door, Said};

const CARD: &str = "4111111111111111";
/// Every setting of the PII scanner that lets nothing through unread, and shadow.
const MODES: [DlpMode; 3] = [DlpMode::Shadow, DlpMode::Mask, DlpMode::Block];

fn encoded(text: impl AsRef<[u8]>) -> String {
    base64::engine::general_purpose::STANDARD.encode(text)
}

fn asks(content: Value) -> String {
    json!({
        "model": "gpt-4o", "max_tokens": 10,
        "messages": [{ "role": "user", "content": content }],
    })
    .to_string()
}

fn document(kind: &str, data: &str) -> Value {
    json!({ "type": "document", "source": { "type": "base64", "media_type": kind, "data": data } })
}

/// One document in every place a door has for it.
fn placed(kind: &str, data: &str) -> Vec<(Wire, String)> {
    let one = document(kind, data);
    let url = format!("data:{kind};base64,{data}");
    let file = json!({ "type": "file", "file": { "filename": "a", "file_data": url } });
    let picture = json!({ "type": "image_url", "image_url": { "url": url } });
    let in_a_result = json!({ "type": "tool_result", "tool_use_id": "t", "content": [one] });
    vec![
        (Wire::Anthropic, asks(json!([one]))),
        (Wire::Anthropic, asks(json!([in_a_result]))),
        (Wire::OpenAi, asks(json!([file]))),
        (Wire::OpenAi, asks(json!([picture]))),
    ]
}

async fn scanned(wire: Wire, mode: DlpMode, body: &str) -> Said {
    at_a_door(wire, DlpMode::Off, mode, body.as_bytes()).await
}

/// It is found in every mode. Nothing can mask it there, so `mask` stops the call.
#[tokio::test]
async fn a_text_document_beside_the_prompt_is_scanned() {
    let plain = format!("the card is {CARD}");
    let text = encoded(&plain);
    let without_padding = text.trim_end_matches('=').to_string();
    let lines = format!("{}\r\n{}", &text[..8], &text[8..]);
    let escaped = encoded(r#"{"card":"\u0034111111111111111"}"#);
    for (kind, data) in [
        ("text/plain", &text),
        ("TEXT/Markdown; charset=utf-8", &text),
        ("application/json", &escaped),
        ("application/vnd.acme+json", &escaped),
        ("application/octet-stream", &text),
        ("", &text),
        ("text/plain", &without_padding),
        ("text/plain", &lines),
    ] {
        for (wire, body) in placed(kind, data) {
            for mode in MODES {
                let what = format!("{kind}, {wire:?}, {mode:?}");
                let said = scanned(wire, mode, &body).await;
                if mode == DlpMode::Shadow {
                    assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
                    assert_eq!(said.sent, [body.clone()], "{what}");
                    assert_eq!(said.note, "found 1 pii finding(s): pii_card", "{what}");
                } else {
                    assert_refused(&what, &said);
                }
            }
        }
    }
    // A file with no word of what it is.
    let bare = asks(json!([{ "type": "file", "file": { "file_data": text } }]));
    let said = scanned(Wire::OpenAi, DlpMode::Block, &bare).await;
    assert_refused("bare", &said);
}

#[tokio::test]
async fn a_text_document_nobody_can_read_is_let_through_in_shadow_only() {
    let utf16: Vec<u8> = CARD.encode_utf16().flat_map(u16::to_le_bytes).collect();
    for (kind, data) in [
        ("text/plain", "%%%%".to_string()),
        ("text/csv", encoded([0xff, 0xfe, 0x41])),
        ("application/json", encoded(utf16)),
        ("application/octet-stream", "not base64!".to_string()),
    ] {
        for (wire, body) in placed(kind, &data) {
            for mode in MODES {
                let what = format!("{kind}, {wire:?}, {mode:?}");
                let said = scanned(wire, mode, &body).await;
                if mode == DlpMode::Shadow {
                    assert_eq!(said.sent, [body.clone()], "{what}");
                    let note = &said.note;
                    assert!(note.contains("not scanned to its end"), "{what}: {note}");
                } else {
                    assert_refused(&what, &said);
                }
            }
        }
    }
}

/// No scanner here reads these, and what is only a text to its tool is no document.
#[tokio::test]
async fn a_picture_goes_on_as_it_came() {
    let bytes = encoded([0x89, 0x50, 0x4e, 0x47, 0xff, 0x00]);
    let mut bodies = Vec::new();
    for kind in ["image/png", "application/pdf", "audio/wav", "video/mp4"] {
        bodies.extend(placed(kind, &bytes));
    }
    // A document of an office is not a text.
    bodies.extend(placed("application/msword", &bytes));
    bodies.extend(placed("text/plain", &encoded("a clean note")));
    let call = json!({ "type": "tool_use", "id": "t", "name": "save", "input": {
        "type": "base64", "media_type": "text/plain", "data": "%%%%",
        "url": "data:text/plain;base64,%%%%",
    } });
    bodies.push((Wire::Anthropic, asks(json!([call]))));
    let link = json!({ "type": "image_url", "image_url": { "url": "https://a.example/b.png" } });
    bodies.push((Wire::OpenAi, asks(json!([link]))));
    for (wire, body) in bodies {
        for mode in MODES {
            let said = scanned(wire, mode, &body).await;
            assert_eq!(said.status, StatusCode::OK, "{body}: {}", said.body);
            assert_eq!(said.sent, [body.clone()]);
            assert_eq!(said.note, "", "{body}");
        }
    }
}

#[derive(Default)]
struct Calls(Arc<Mutex<usize>>, StubProvider);

#[async_trait]
impl Provider for Calls {
    async fn send(&self, h: HeaderMap, body: Bytes) -> Result<ProviderResponse, ProviderError> {
        *self.0.lock().unwrap() += 1;
        self.1.send(h, body).await
    }
}

/// The provider reads the headers a door passes on. Its credential is no finding.
#[tokio::test]
async fn a_forwarded_header_is_scanned() {
    let secret = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    for (name, value, goes_on) in [
        ("anthropic-beta", format!("a-{secret} {secret}"), false),
        ("openai-organization", secret.clone(), false),
        ("anthropic-beta", "files-api-2025-04-14".to_string(), true),
        ("x-api-key", secret.clone(), true),
        ("x-not-passed-on", secret.clone(), true),
    ] {
        for mode in [DlpMode::Mask, DlpMode::Block] {
            let provider = Calls::default();
            let calls = Arc::clone(&provider.0);
            let st = AppState::new(
                Arc::new(Ledger::new()),
                Arc::new(tokenfuse_gateway::pricebook::default_price_book()),
                Arc::new(Policy {
                    mode: Mode::Shadow,
                    ..Default::default()
                }),
                Arc::new(provider),
                "beside-test",
            )
            .with_dlp(mode);
            let asked = Request::post("/v1/messages")
                .header("content-type", "application/json")
                .header("x-fuse-run-id", "run-header")
                .header(name, &value)
                .body(Body::from(asks(json!("hi"))))
                .unwrap();
            let resp = tokenfuse_gateway::app(st).oneshot(asked).await.unwrap();
            assert_eq!(resp.status() == StatusCode::OK, goes_on, "{name}, {mode:?}");
            assert_eq!(*calls.lock().unwrap(), usize::from(goes_on), "{name}");
        }
    }
}
