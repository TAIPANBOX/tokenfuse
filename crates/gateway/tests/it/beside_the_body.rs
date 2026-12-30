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

/// What the sender calls a document does not decide whether it is read.
#[tokio::test]
async fn a_text_is_read_whatever_it_is_called() {
    let text = format!("the card is {CARD}");
    let utf16: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let big_endian: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
    let marked = [&[0xff, 0xfe][..], &utf16].concat();
    let svg = format!("<svg><text>{CARD}</text></svg>");
    let one_bad_byte = [text.as_bytes(), &[0xff]].concat();
    for (kind, data) in [
        ("image/png", encoded(&text)),
        ("application/pdf", encoded(&text)),
        ("audio/wav", encoded(format!("GIF89a {text}"))),
        ("image/svg+xml", encoded(svg)),
        ("text/plain", encoded(&utf16)),
        ("application/octet-stream", encoded(big_endian)),
        ("image/png", encoded(marked)),
        ("image/png", encoded(&one_bad_byte)),
        ("application/octet-stream", encoded(&one_bad_byte)),
        ("text/plain", encoded(&one_bad_byte)),
        (
            "image/gif",
            encoded([&b"GIF89a "[..], &one_bad_byte].concat()),
        ),
    ] {
        for (wire, body) in placed(kind, &data) {
            let what = format!("{kind}, {wire:?}");
            let said = scanned(wire, DlpMode::Shadow, &body).await;
            assert_eq!(said.sent, [body.clone()], "{what}");
            let note = &said.note;
            assert!(note.contains("pii_card"), "{what}: {note}");
            assert_refused(&what, &scanned(wire, DlpMode::Mask, &body).await);
        }
    }
    let clean = "https://a.example/a.pdf";
    let holds = format!("data:text/plain;base64,{}", encoded(&text));
    for (what, wire, content) in [
        (
            "a file and an address, the file",
            Wire::OpenAi,
            json!([{ "type": "file", "file": { "file_data": holds, "url": clean } }]),
        ),
        (
            "a file and an address, the address",
            Wire::OpenAi,
            json!([{ "type": "file", "file": { "file_data": clean, "url": holds } }]),
        ),
    ] {
        let said = scanned(wire, DlpMode::Block, &asks(content)).await;
        assert_refused(what, &said);
    }
}

/// The names of a document have one spelling, as every name that is read has.
#[tokio::test]
async fn a_document_is_named_in_one_spelling() {
    let data = encoded(CARD);
    let source = json!({ "type": "base64", "media_type": "text/plain", "Data": data });
    let file = json!({ "File_Data": format!("data:text/plain;base64,{data}") });
    for (wire, content) in [
        (
            Wire::Anthropic,
            json!([{ "type": "document", "source": source }]),
        ),
        (Wire::OpenAi, json!([{ "type": "file", "file": file }])),
        (Wire::OpenAi, json!([{ "type": "file", "File": file }])),
    ] {
        let said = scanned(wire, DlpMode::Mask, &asks(content)).await;
        assert_eq!(said.status, StatusCode::BAD_REQUEST, "{}", said.body);
        assert!(said.sent.is_empty());
    }
}

#[tokio::test]
async fn a_document_nobody_can_read_is_let_through_in_shadow_only() {
    for (kind, data) in [
        ("text/plain", "%%%%".to_string()),
        ("application/octet-stream", "not base64!".to_string()),
        ("image/png", "not base64!".to_string()),
        ("", "not base64!".to_string()),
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

/// The first bytes of a picture.
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

/// A clean document goes on in every mode, whatever it is written in, and what is only a
/// text to its tool is no document.
#[tokio::test]
async fn a_document_with_nothing_to_find_goes_on_as_it_came() {
    let mut bodies = Vec::new();
    for kind in ["image/png", "text/plain", "application/octet-stream", ""] {
        bodies.extend(placed(kind, &encoded(PNG)));
    }
    // Neither UTF-8 nor UTF-16, and with nothing in it to find.
    let unknown = encoded([0x01, 0xff, 0xfe, 0x41, 0x9d]);
    let of_windows = encoded(b"caf\xe9, 12,50 \x80");
    let archive = encoded(b"\x1f\x8b\x08\0\xff\xfe\x41");
    for kind in [
        "text/csv",
        "image/x-raw",
        "application/pdf",
        "application/x-acme",
        "",
    ] {
        bodies.extend(placed(kind, &unknown));
        bodies.extend(placed(kind, &of_windows));
        bodies.extend(placed(kind, &archive));
    }
    // An office document in each of its two forms.
    bodies.extend(placed(
        "application/msword",
        &encoded(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
    ));
    let zip = b"PK\x03\x04\x14\0\0\0\x08\0\xff\xfe";
    bodies.extend(placed(
        "application/vnd.openxmlformats-officedocument",
        &encoded(zip),
    ));
    bodies.extend(placed("text/plain", &encoded("a clean note")));
    let wide: Vec<u8> = "a clean note"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    bodies.extend(placed("text/plain", &encoded(wide)));
    let call = json!({ "type": "tool_use", "id": "t", "name": "save", "input": {
        "type": "base64", "media_type": "text/plain", "data": "%%%%",
        "url": "data:text/plain;base64,%%%%",
    } });
    bodies.push((Wire::Anthropic, asks(json!([call]))));
    let written = json!({ "type": "document", "source": {
        "type": "text", "media_type": "text/plain", "data": "a note as it is",
    } });
    bodies.push((Wire::Anthropic, asks(json!([written]))));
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
