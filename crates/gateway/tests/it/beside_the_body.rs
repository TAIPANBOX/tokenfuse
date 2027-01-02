//! Invariant 200: what an LLM door sends in a form that hides it from a scan of the body
//! (a document in base64, a header) is scanned as the text it holds.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine as _;
use serde_json::{json, Value};
use tokenfuse_core::{DlpMode, Ledger, Mode, Policy};
use tokenfuse_gateway::defaults::DlpUnread;
use tokenfuse_gateway::provider::{Provider, ProviderError, ProviderResponse, StubProvider};
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wire::Wire;
use tower::ServiceExt;

use super::masking_works_on_values::{assert_refused, at_a_door, through, Said};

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
                    assert_eq!(said.sent, std::slice::from_ref(&body), "{what}");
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

/// Text in UTF-16 of either order.
fn wide(text: &str, order: fn(u16) -> [u8; 2]) -> Vec<u8> {
    text.encode_utf16().flat_map(order).collect()
}

/// Whatever it is called and whatever encoding it is in.
#[tokio::test]
async fn a_text_is_read_whatever_it_is_called() {
    let text = format!("the card is {CARD}");
    let little = wide(&text, u16::to_le_bytes);
    let marked = [&[0xff, 0xfe][..], &little].concat();
    let one_bad_byte = [text.as_bytes(), &[0xff]].concat();
    // The digits of full width, which only a reading in the right encoding shows.
    let full = CARD.replace('4', "\u{ff14}").replace('1', "\u{ff11}");
    let full_and_a_bad_byte = [full.as_bytes(), &[b' ', 0xff]].concat();
    let one_bad_unit = |order: fn(u16) -> [u8; 2]| {
        let bad = order(0xd800);
        [wide(&format!("\u{feff}{full} a"), order), bad.to_vec()].concat()
    };
    let mut documents = vec![
        ("image/png", text.clone().into_bytes()),
        ("application/pdf", text.clone().into_bytes()),
        (
            "image/svg+xml",
            format!("<svg><text>{CARD}</text></svg>").into_bytes(),
        ),
        ("text/plain", little.clone()),
        ("application/x-acme", wide(&text, u16::to_be_bytes)),
        ("image/png", marked),
        ("image/png", one_bad_byte.clone()),
        ("application/octet-stream", one_bad_byte.clone()),
        ("text/plain", one_bad_byte.clone()),
        ("text/plain", full_and_a_bad_byte.clone()),
        ("application/x-acme", full_and_a_bad_byte),
        ("text/plain", one_bad_unit(u16::to_le_bytes)),
        ("application/x-acme", one_bad_unit(u16::to_be_bytes)),
        // It begins as a picture does, and is a text.
        ("audio/wav", format!("GIF89a {text}").into_bytes()),
        ("image/gif", [&b"GIF89a "[..], &one_bad_byte].concat()),
        ("application/pdf", format!("%PDF-1.7\n{text}").into_bytes()),
        (
            "image/gif",
            [&b"GIF89a caf\xe9 "[..], text.as_bytes()].concat(),
        ),
        ("image/gif", [&b"GIF89a"[..], &little].concat()),
        (
            "image/gif",
            [&b"GIF89a"[..], &wide(&text, u16::to_be_bytes)].concat(),
        ),
        // The mark of a PDF after a few other bytes, and no PDF.
        ("application/pdf", format!("\n%PDF-1.7 {text}").into_bytes()),
        // Declared as a text, so read as one whatever it begins with.
        ("text/plain", format!("GIF89a {text}").into_bytes()),
        ("TEXT/csv; header=no", format!("%PDF- {text}").into_bytes()),
        ("application/json", format!("GIF89a {text}").into_bytes()),
        ("application/x-yaml", format!("GIF89a {text}").into_bytes()),
        ("image/svg+xml", format!("GIF89a {text}").into_bytes()),
        (
            "text/plain",
            [&b"\xff\xd8\xff "[..], text.as_bytes()].concat(),
        ),
        ("text/plain", [&b"GIF89a "[..], &one_bad_byte[..]].concat()),
    ];
    // A letter of an older encoding right before and after what is to be found. The last
    // two are a letter in UTF-8 too, and the byte at the end is not.
    for found in [CARD, "GB82WEST12345698765432", "+442071838750"] {
        for letter in [&[0xe9][..], &[0xa0], &[0xc3, 0xa9]] {
            let found = found.as_bytes();
            let before = [&b"a "[..], letter, found, b" b \xff"].concat();
            let after = [&b"a "[..], found, letter, b" b \xff"].concat();
            documents.extend([("text/plain", before), ("application/x-acme", after)]);
        }
    }
    for (kind, bytes) in documents {
        for (wire, body) in placed(kind, &encoded(&bytes)) {
            let what = format!("{kind}, {wire:?}, {bytes:?}");
            let said = scanned(wire, DlpMode::Shadow, &body).await;
            assert_eq!(said.sent, std::slice::from_ref(&body), "{what}");
            let note = &said.note;
            assert!(note.contains("pii finding(s)"), "{what}: {note}");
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

/// Text with every letter and digit written as its bytes in percent.
fn percent(text: &str) -> String {
    text.bytes().map(|b| format!("%{b:02X}")).collect()
}

/// An address of data without base64 is a text whose letters may be written in percent,
/// and base64 may be written in percent too.
#[tokio::test]
async fn a_percent_encoded_address_is_read() {
    let text = format!("the card is {CARD}");
    let all = percent(&text);
    let escaped = percent(r#"{"card":"\u0034111111111111111"}"#);
    let digits = CARD.replace('4', "%34");
    let base64 = encoded(&text).replace('a', "%61").replace('=', "%3d");
    for (what, address) in [
        ("every letter", format!("data:text/plain,{all}")),
        ("no kind", format!("data:,{all}")),
        ("another case", format!(" DATA:Text/Plain,{all}")),
        ("a charset", format!("data:text/html;charset=utf-8,{all}")),
        ("one digit", format!("data:text/plain,a card {digits}")),
        ("the space before it", format!("data:,card%20{CARD}")),
        ("JSON", format!("data:application/json,{escaped}")),
        ("called a picture", format!("data:image/png,{all}")),
        (
            "a percent that is none",
            format!("data:,100% %zz %4x {digits} %"),
        ),
        ("base64", format!("data:text/plain;base64,{base64}")),
    ] {
        for (wire, body) in at_every_address(&address) {
            let what = format!("{what}, {wire:?}, {body}");
            let said = scanned(wire, DlpMode::Shadow, &body).await;
            assert_eq!(said.sent, std::slice::from_ref(&body), "{what}");
            let note = &said.note;
            assert!(note.contains("pii finding(s)"), "{what}: {note}");
            for mode in [DlpMode::Mask, DlpMode::Block] {
                assert_refused(&what, &scanned(wire, mode, &body).await);
            }
        }
    }
    for nobody_reads in [
        "data:text/plain;name=\"a,b\";base64,not base64!",
        "data:text/plain;base64;charset=utf-8,not base64!",
    ] {
        for (wire, body) in at_every_address(nobody_reads) {
            assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
        }
    }
    for clean in [
        "data:image/svg+xml,%3Csvg%3E%3C/svg%3E",
        "data:text/plain,100%",
        "data:,a%20note",
    ] {
        for (wire, body) in at_every_address(clean) {
            let said = scanned(wire, DlpMode::Block, &body).await;
            assert_eq!(said.sent, std::slice::from_ref(&body), "{clean}");
            assert_eq!(said.note, "", "{clean}");
        }
    }
    // What is written as it is, is a text of the body, and is masked there.
    let plain = format!("data:text/plain,the card is {CARD}");
    for (wire, body) in at_every_address(&plain) {
        let said = scanned(wire, DlpMode::Mask, &body).await;
        assert_eq!(said.status, StatusCode::OK, "{}", said.body);
        assert!(!said.sent[0].contains(CARD), "{}", said.sent[0]);
    }
}

/// Readers of an address differ: one looks for the word base64 anywhere, and one takes
/// what follows the comma for base64 whatever stands before it. Whatever one of them can
/// read is read here.
#[tokio::test]
async fn an_address_is_read_as_every_reader_of_it_reads_it() {
    let text = encoded(format!("the card is {CARD}"));
    for begins in [
        "data:text/plain;base64;charset=utf-8,",
        "data:text/plain; BASE64 ;charset=utf-8,",
        "data:text/plain;name=\"a,b\";base64,",
        "data:base64,",
        "data:text/plain,",
        "data:image/png,",
        "data:,",
    ] {
        let address = format!("{begins}{text}");
        for (wire, body) in at_every_address(&address) {
            assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
        }
        for content in base64_or_an_address(&address) {
            let body = asks(content);
            let said = scanned(Wire::OpenAi, DlpMode::Block, &body).await;
            assert_refused(&body, &said);
        }
    }
    // Some pass over letters that are none of base64, and stop where it ends.
    let one_line = text.trim_end_matches('=');
    let (begins, ends) = one_line.split_at(8);
    let (begins_of_text, ends_of_text) = (begins, ends);
    for written in [
        format!("data:,{text},"),
        format!("data:,{text},AAAA"),
        format!("data:,={text}"),
        format!("data:,{begins}-_-_{ends}"),
        format!("data:,{one_line}{}", &"AAAAA"[..5 - one_line.len() % 4]),
        format!("data:,{begins}!{ends}"),
        format!("data:,{begins},{ends}"),
        format!("data:x;name=\"a,b\";Base64,{text},AAAA"),
        // And for some the word counts only at the end of what an address says.
        format!("data:text/plain;base64;charset=utf-8,{}", percent(CARD)),
    ] {
        for (wire, body) in at_every_address(&written) {
            let said = scanned(wire, DlpMode::Shadow, &body).await;
            assert!(
                said.note.contains("pii finding(s)"),
                "{body}: {}",
                said.note
            );
            assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
        }
    }
    // A PDF is one without the word too.
    let pdf = encoded(b"%PDF-1.4\n\x9c\0\x01\xff");
    let (begins, ends) = pdf.split_at(8);
    for address in [
        format!("data:,{pdf}"),
        format!("data:text/plain,{pdf}"),
        format!("data:,AAAA,{pdf}"),
        format!("data:,{pdf}!"),
        format!("data:,{begins}!{ends}"),
        format!("data:,!;base64,{pdf}"),
        format!("data:,{}-{}", &pdf[..4], &pdf[4..]),
    ] {
        for (wire, body) in at_every_address(&address) {
            let said = scanned(wire, DlpMode::Shadow, &body).await;
            assert_noted(&body, &body, &said, "not scanned: 1 document(s)");
            assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
        }
    }
    for (wire, body) in placed("", &format!("{}-{}", &pdf[..4], &pdf[4..])) {
        assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
    }
    // A text with the mark of a picture is one where its sender calls it a text, and a
    // picture is one whatever stands among its letters.
    let marked = encoded([b"GIF89a\0\x01\x02 the card is ", CARD.as_bytes()].concat());
    for (wire, body) in at_every_address(&format!("data:text/plain,{marked}!")) {
        assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
    }
    let picture = encoded(PNG);
    let (begins, ends) = picture.split_at(4);
    for address in [
        format!("data:,{picture}!"),
        format!("data:,!;base64,{picture}"),
        format!("data:,{begins}-{ends}"),
    ] {
        let marked = asks(json!([{ "type": "image_url", "image_url": address }]));
        let said = scanned(Wire::OpenAi, DlpMode::Block, &marked).await;
        assert_noted("a picture", &marked, &said, "not scanned: 1 picture(s)");
    }
    // The letters of the other alphabet, which some pass over.
    let mixed = format!("{begins_of_text}-_-{ends_of_text}");
    let mut bodies = placed("text/plain", &mixed);
    bodies.extend(placed("", &mixed));
    let all = base64_or_an_address(&mixed).map(|content| (Wire::OpenAi, asks(content)));
    bodies.extend(all);
    for (wire, body) in bodies {
        let said = scanned(wire, DlpMode::Shadow, &body).await;
        assert!(said.note.contains("pii finding(s)"), "{body}");
        assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
    }
    for nobody_reads in [
        "data:text/plain;name=\"a,b\";base64,not base64!",
        "data:text/plain;base64;charset=utf-8,not base64!",
    ] {
        for (wire, body) in at_every_address(nobody_reads) {
            assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
        }
    }
    // What is called a text and is a picture is a document that nobody read.
    for address in [
        format!("data:text/plain,{picture}"),
        format!("data:text/plain,{picture}!data:"),
        format!("data:text/plain,{picture}!data:,"),
        format!("data:text/plain,data:,{picture}"),
        format!("data:text/html,<img src=\"data:image/png;base64,{picture}\">"),
        format!("data:text/plain,!;base64,{picture}!data:"),
    ] {
        for (wire, body) in at_every_address(&address) {
            let said = scanned(wire, DlpMode::Shadow, &body).await;
            assert_noted(&body, &body, &said, "not scanned: 1 document(s)");
            assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
        }
    }
    // In a member that is base64 by its contract, an address of anything else is a
    // document nobody can read, with a percent in it or without.
    let in_percent = format!("data:text/plain,{}", percent(&format!("a card {CARD}")));
    for address in ["data:text/plain,a note!", "data:,a%20note!", &in_percent] {
        for content in base64_or_an_address(address) {
            let body = asks(content);
            let said = scanned(Wire::OpenAi, DlpMode::Block, &body).await;
            assert_refused(&body, &said);
        }
    }
}

/// The members that hold base64, or an address of it.
fn base64_or_an_address(written: &str) -> [Value; 2] {
    [
        json!([{ "type": "file", "file": { "file_data": written } }]),
        json!([{ "type": "input_audio", "input_audio": { "data": written, "format": "wav" } }]),
    ]
}

/// One address in every place a door has for it.
fn at_every_address(url: &str) -> Vec<(Wire, String)> {
    let by_address = json!({ "type": "image", "source": { "type": "url", "url": url } });
    let in_a_result = json!({ "type": "tool_result", "tool_use_id": "t", "content": [by_address] });
    let mut all = vec![
        (Wire::Anthropic, asks(json!([by_address]))),
        (Wire::Anthropic, asks(json!([in_a_result]))),
    ];
    for kind in ["image_url", "video_url", "audio_url"] {
        for holds in [json!({ "url": url }), json!(url)] {
            all.push((Wire::OpenAi, asks(json!([{ "type": kind, kind: holds }]))));
        }
    }
    all
}

/// A sound and a film are documents too: a text that is called one is read.
#[tokio::test]
async fn a_text_that_is_called_a_sound_or_a_film_is_read() {
    let text = encoded(format!("the card is {CARD}"));
    let whole = format!("data:audio/wav;base64,{text}");
    let sound = |data: &str| json!([{ "type": "input_audio", "input_audio": { "data": data, "format": "wav" } }]);
    let film = |url: &str| json!([{ "type": "video_url", "video_url": { "url": url } }]);
    for content in [
        sound(&text),
        sound(&whole),
        film(&format!("data:video/mp4;base64,{text}")),
        json!([{ "type": "video_url", "video_url": whole }]),
        json!([{ "type": "input_audio", "input_audio": { "data": text } }]),
    ] {
        let body = asks(content);
        let said = scanned(Wire::OpenAi, DlpMode::Shadow, &body).await;
        assert_eq!(said.note, "found 1 pii finding(s): pii_card", "{body}");
        assert_refused(&body, &scanned(Wire::OpenAi, DlpMode::Block, &body).await);
    }
    let clean = asks(sound(&encoded(b"RIFF\x24\0\0\0WAVEfmt \0\x01\xff\x02")));
    let said = scanned(Wire::OpenAi, DlpMode::Shadow, &clean).await;
    assert_eq!(said.sent, std::slice::from_ref(&clean));
}

/// What the scan of declared tools reads of a tool has one spelling too, and so has a
/// sound or a film.
#[tokio::test]
async fn a_tool_is_described_in_one_spelling() {
    let schema = json!({ "type": "object", "properties": { "Description": { "type": "string" } } });
    let anthropic =
        |name: &str, schema_name: &str| json!([{ "name": "a", name: "b", schema_name: schema }]);
    let openai = |name: &str, schema_name: &str| {
        let function = json!({ "name": "a", name: "b", schema_name: schema });
        json!([{ "type": "function", "function": function }])
    };
    let with = |tools: Value| {
        json!({ "model": "gpt-4o", "max_tokens": 10, "tools": tools, "messages": [{ "role": "user", "content": "hi" }] }).to_string()
    };
    for (wire, goes_on, body) in [
        (
            Wire::Anthropic,
            true,
            with(anthropic("description", "input_schema")),
        ),
        (
            Wire::Anthropic,
            false,
            with(anthropic("Description", "input_schema")),
        ),
        (
            Wire::Anthropic,
            false,
            with(anthropic("description", "Input_Schema")),
        ),
        (
            Wire::OpenAi,
            true,
            with(openai("description", "parameters")),
        ),
        (
            Wire::OpenAi,
            false,
            with(openai("DESCRIPTION", "parameters")),
        ),
        (
            Wire::OpenAi,
            false,
            with(openai("description", "Parameters")),
        ),
        (
            Wire::OpenAi,
            false,
            asks(json!([{ "type": "input_audio", "Input_Audio": { "data": "AA==" } }])),
        ),
        (
            Wire::OpenAi,
            false,
            asks(json!([{ "type": "video_url", "Video_Url": { "url": "https://a.example/a" } }])),
        ),
        (
            Wire::OpenAi,
            false,
            asks(json!([{ "type": "input_audio", "input_audio": { "Data": "AA==" } }])),
        ),
    ] {
        let said = scanned(wire, DlpMode::Block, &body).await;
        let status = if goes_on {
            StatusCode::OK
        } else {
            StatusCode::BAD_REQUEST
        };
        assert_eq!(said.status, status, "{body}: {}", said.body);
        assert_eq!(said.sent.len(), usize::from(goes_on), "{body}");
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
    let mut documents = vec![
        ("text/plain", "%%%%".to_string()),
        ("application/octet-stream", "not base64!".to_string()),
        ("image/png", "not base64!".to_string()),
        ("", "not base64!".to_string()),
        // It says that it is a text, and it is none.
        ("text/plain", encoded(PNG)),
        ("text/csv", encoded(GZIP)),
        (
            "text/plain",
            encoded(b"\xef\xbb\xbf%PDF-1.7\n%\xe2\xe3\xcf\xd3\n\x9c\0\x01\xff"),
        ),
        // The mark of a PDF too far from the beginning.
        (
            "application/pdf",
            encoded([&[0x01, 0xff].repeat(50)[..], b"%PDF-1.7\n\x9c\0\x01\xff"].concat()),
        ),
    ];
    // Bytes of no known format that are a text in no encoding.
    let mixed: Vec<u8> = (0..96u32).map(|i| (i * i * 37 + i * 91) as u8).collect();
    for kind in ["text/csv", "image/x-raw", "application/x-acme", ""] {
        documents.push((kind, encoded([0x01, 0xff, 0xfe, 0x41, 0x9d])));
        documents.push((kind, encoded(&mixed)));
    }
    for (kind, data) in documents {
        for (wire, body) in placed(kind, &data) {
            for mode in MODES {
                let what = format!("{kind}, {wire:?}, {mode:?}");
                let said = scanned(wire, mode, &body).await;
                if mode == DlpMode::Shadow {
                    assert_eq!(said.sent, std::slice::from_ref(&body), "{what}");
                    let note = &said.note;
                    assert!(note.contains("not scanned to its end"), "{what}: {note}");
                } else {
                    assert_refused(&what, &said);
                }
            }
        }
    }
}

/// The first bytes of an archive and of a picture.
const GZIP: &[u8] = b"\x1f\x8b\x08\0\xff\xfe\x41";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

/// A clean document goes on in every mode, whatever it is written in, and what is only a
/// text to its tool is no document.
#[tokio::test]
async fn a_document_with_nothing_to_find_goes_on_as_it_came() {
    let mut bodies = Vec::new();
    let of_windows = encoded(b"Caf\xe9, 12,50 \x80\r\n\tM\xfcller");
    let letter = "\u{442}\u{430}\u{43a}, caf\u{e9} 12,50";
    let marked = format!("\u{feff}{letter}");
    for kind in ["text/csv", "image/x-raw", "application/x-acme", ""] {
        bodies.extend(placed(kind, &of_windows));
        for text in [letter, &marked] {
            bodies.extend(placed(kind, &encoded(wide(text, u16::to_le_bytes))));
            bodies.extend(placed(kind, &encoded(wide(text, u16::to_be_bytes))));
        }
    }
    bodies.extend(placed("text/plain", &encoded("a clean note")));
    let zeros = wide("a clean note", u16::to_le_bytes);
    bodies.extend(placed("text/plain", &encoded(zeros)));
    let call = json!({ "type": "tool_use", "id": "t", "name": "save", "input": {
        "type": "base64", "media_type": "text/plain", "data": "%%%%",
        "url": "data:text/plain;base64,%%%%",
        "source": { "type": "file", "file_id": "file_1" },
    } });
    bodies.push((Wire::Anthropic, asks(json!([call]))));
    let written = json!({ "type": "document", "source": {
        "type": "text", "media_type": "text/plain", "data": "a note as it is",
    } });
    bodies.push((Wire::Anthropic, asks(json!([written]))));
    // What a search of the provider found is no document that the caller sends.
    let found = json!({ "type": "web_search_tool_result", "tool_use_id": "t", "content": [
        { "type": "web_search_result", "url": "https://a.example/b", "title": "a" },
    ] });
    bodies.push((Wire::Anthropic, asks(json!([found]))));
    let quoted = json!({ "type": "search_result", "source": "https://a.example/b", "title": "a",
        "content": [{ "type": "text", "text": "a note" }] });
    bodies.push((Wire::Anthropic, asks(json!([quoted]))));
    for (wire, body) in bodies {
        for mode in MODES {
            let said = scanned(wire, mode, &body).await;
            assert_eq!(said.status, StatusCode::OK, "{body}: {}", said.body);
            assert_eq!(said.sent, std::slice::from_ref(&body));
            assert_eq!(said.note, "", "{body}");
        }
    }
}

fn image(kind: &str, data: &str) -> Value {
    json!({ "type": "image", "source": { "type": "base64", "media_type": kind, "data": data } })
}

/// One picture in every place a door has for it.
fn pictured(kind: &str, data: &str) -> Vec<(Wire, String)> {
    let one = image(kind, data);
    let url = format!("data:{kind};base64,{data}");
    let by_object = json!({ "type": "image_url", "image_url": { "url": url } });
    let by_address = json!({ "type": "image_url", "image_url": url });
    let in_a_result = json!({ "type": "tool_result", "tool_use_id": "t", "content": [one] });
    vec![
        (Wire::Anthropic, asks(json!([one]))),
        (Wire::Anthropic, asks(json!([in_a_result]))),
        (Wire::OpenAi, asks(json!([by_object]))),
        (Wire::OpenAi, asks(json!([by_address]))),
    ]
}

/// Pictures by their first bytes.
fn pictures() -> Vec<Vec<u8>> {
    // The zeros are no letter in any encoding.
    let end = b"\0\x01\xff\x02\0\0\0";
    let starts: [&[u8]; 11] = [
        PNG,
        b"\xff\xd8\xff\xe0\0\x10JFIF",
        // One whose size reads as letters.
        b"GIF89a@@ABC DEFGHIJ",
        b"GIF87a",
        b"RIFF\x24\0\0\0WEBPVP8 ",
        b"BM\x46\0\0\0\0\0\0\0\x36",
        b"II*\0\x08\0\0\0",
        b"MM\0*\0\0\0\x08",
        b"\0\0\x01\0\x01\0",
        b"\0\0\0\x18ftypheic",
        // White space before the mark, which readers pass over.
        b"\r\n\x89PNG\r\n\x1a\n\0",
    ];
    starts.map(|start| [start, end].concat()).to_vec()
}

/// Documents of a known format that is neither a text nor a picture.
fn formats() -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = [
        GZIP,
        b"7z\xbc\xaf\x27\x1c\0\x04",
        // An office document in each of its two forms.
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        b"PK\x03\x04\x14\0\0\0\x08\0\xff\xfe",
        b"ID3\x04\0\0\x01\xff\x02",
        // A sound with a checksum in its frames.
        b"\xff\xfa\x90\0\0\x01\xff\x02",
        b"RIFF\x24\0\0\0WAVEfmt \0\x01\xff\x02",
        b"OggS\0\x02\0\x01\xff",
        b"\0\0\0\x18ftypmp42\0\x01\xff\x02",
        b"\x1a\x45\xdf\xa3\x01\0\xff\x02",
        b"FLV\x01\x05\0\0\0\x09\xff",
        b"\0\0\x01\xba\x44\0\xff\x02",
        b"\0\0\x01\xb3\x14\0\xff\x02\0\0",
        b"FORM\0\0\x01\x24AIFFCOMM\0\0\0\x12\xff",
        b"#!AMR\n\x3c\0\xff\x02\0\0",
        b"ADIF\0\x01\xff\x02\0\0\0",
        b"\0\0\0\x08wide\0\0\x01\xff\x02\0\0",
        b"\0\0\x01\x08moov\0\0\x01\xff\x02\0\0",
        b"\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9\0\xaa\0\x62\xce\x6c\x1e\x02\0\0\0\0\0\0",
    ]
    .map(<[u8]>::to_vec)
    .to_vec();
    // A film in packets.
    let mut packets = [&[0x47, 0x40, 0, 0x10][..], &[0xff; 184]]
        .concat()
        .repeat(3);
    packets.push(0x47);
    all.push(packets);
    // A PDF: its first line can be printed, and so can the mark after it in some.
    for mark in [
        &b"%\xe2\xe3\xcf\xd3\n"[..],
        b"%\xc3\xa4\xc3\xbc\xc3\xb6\xc3\x9f\n",
        b"",
    ] {
        let rest = b"1 0 obj\n<</Length 4>>\nstream\n\x9c\0\x01\xff";
        all.push([&b"%PDF-1.4\n"[..], mark, rest].concat());
    }
    // Some programs write a few bytes before the mark, and readers pass over them.
    for first in [
        &b"\xef\xbb\xbf"[..],
        b"\n",
        b" \r\n\t",
        b"\0\x01",
        b"HTTP/1.1 200\r\n\r\n",
    ] {
        let rest = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\nstream\n\x9c\0\x01\xff";
        all.push([first, rest].concat());
    }
    all
}

/// A call whose unread documents are treated as `unread` says.
async fn treated(wire: Wire, mode: DlpMode, unread: DlpUnread, body: &str) -> Said {
    let set = move |st: AppState| {
        st.with_dlp(DlpMode::Off)
            .with_dlp_pii(mode)
            .with_dlp_unread(unread)
    };
    let run = Some("run-unread");
    through(
        tokenfuse_gateway::app,
        wire,
        Mode::Shadow,
        &set,
        run,
        body.as_bytes(),
    )
    .await
}

/// It goes on as it came, and the answer says what nobody read of it.
fn assert_noted(what: &str, body: &str, said: &Said, note: &str) {
    assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
    assert_eq!(said.sent, [body], "{what}");
    assert_eq!(said.note, note, "{what}");
}

/// A picture is no text, and most agents that see a screen send one. Nobody reads it, and
/// the answer says so.
#[tokio::test]
async fn a_picture_goes_on_and_says_so() {
    for bytes in pictures() {
        for kind in ["image/png", "Image/x-acme", ""] {
            for (wire, body) in pictured(kind, &encoded(&bytes)) {
                for mode in MODES {
                    let what = format!("{kind}, {wire:?}, {mode:?}, {bytes:?}");
                    let said = scanned(wire, mode, &body).await;
                    assert_noted(&what, &body, &said, "not scanned: 1 picture(s)");
                }
            }
        }
    }
    let two = json!([image("image/png", &encoded(PNG)), image("", &encoded(PNG))]);
    let said = scanned(Wire::Anthropic, DlpMode::Block, &asks(two.clone())).await;
    assert_noted("two", &asks(two), &said, "not scanned: 2 picture(s)");
    // Beside what was found.
    let found = json!([
        image("image/png", &encoded(PNG)),
        document("text/plain", &encoded(CARD)),
    ]);
    let said = scanned(Wire::Anthropic, DlpMode::Shadow, &asks(found.clone())).await;
    let note = "found 1 pii finding(s): pii_card; not scanned: 1 picture(s)";
    assert_noted("found", &asks(found.clone()), &said, note);
    let said = scanned(Wire::Anthropic, DlpMode::Block, &asks(found)).await;
    assert_refused("found", &said);
}

/// The bytes of a picture may hold a PDF, and a reader of documents finds it there. So
/// what is not sent as a picture is none.
#[tokio::test]
async fn a_picture_sent_as_a_document_is_one() {
    let data = encoded([PNG, b"\0\xff%PDF-1.4\n\x9c\0\x01\xff"].concat());
    let mut bodies = placed("application/pdf", &data);
    bodies.extend(pictured("application/pdf", &data));
    bodies.push((Wire::Anthropic, asks(json!([document("image/png", &data)]))));
    bodies.push((Wire::Anthropic, asks(json!([document("", &data)]))));
    let file = json!({ "type": "file", "file": { "file_data": data } });
    bodies.push((Wire::OpenAi, asks(json!([file]))));
    for (wire, body) in bodies {
        let said = scanned(wire, DlpMode::Shadow, &body).await;
        assert_noted(&body, &body, &said, "not scanned: 1 document(s)");
        assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
    }
}

/// A scanner that stops a call stops a document it cannot read, whatever door it is at.
#[tokio::test]
async fn a_document_no_scanner_reads_is_refused_where_a_scanner_stops() {
    for bytes in formats() {
        for kind in ["application/pdf", "image/png", ""] {
            for (wire, body) in placed(kind, &encoded(&bytes)) {
                let what = format!("{kind}, {wire:?}, {bytes:?}");
                let said = scanned(wire, DlpMode::Shadow, &body).await;
                assert_noted(&what, &body, &said, "not scanned: 1 document(s)");
                for mode in [DlpMode::Mask, DlpMode::Block] {
                    let said = scanned(wire, mode, &body).await;
                    assert_refused(&what, &said);
                    let why = said.body["error"]["reason"].as_str().unwrap();
                    let word = bytes.starts_with(b"PK\x03\x04");
                    let says = if word && kind != "application/pdf" {
                        "not read whole here"
                    } else {
                        "no scanner here reads"
                    };
                    assert!(why.contains(says), "{what}: {why}");
                }
            }
        }
    }
    let pdf = encoded(b"%PDF-1.4\n\x9c\0\x01\xff");
    let body = asks(json!([document("application/pdf", &pdf)]));
    for (secrets, pii, goes_on) in [
        (DlpMode::Block, DlpMode::Off, false),
        (DlpMode::Mask, DlpMode::Shadow, false),
        (DlpMode::Shadow, DlpMode::Block, false),
        (DlpMode::Shadow, DlpMode::Off, true),
        (DlpMode::Off, DlpMode::Off, true),
    ] {
        let said = at_a_door(Wire::Anthropic, secrets, pii, body.as_bytes()).await;
        assert_eq!(
            said.sent.len(),
            usize::from(goes_on),
            "{secrets:?}, {pii:?}"
        );
    }
}

/// A PDF may be written with no byte that cannot be printed, and its text compressed inside
/// all the same: the card stands in this one and in none of its letters. So it is a PDF, and
/// what can be seen in it is scanned as well.
#[tokio::test]
async fn a_pdf_of_printable_bytes_is_a_pdf() {
    let armoured = "%PDF-1.4\n4 0 obj\n<</Filter [/ASCII85Decode /FlateDecode] /Length 60>>\n\
                    stream\nGhR3G;:'MC<%p.,#Y@rK2c;=g0Mi$H;:%j//4rbn0gl26$6`OZXs!d#iX;X~>\n\
                    endstream\nendobj\n";
    let noted = "not scanned: 1 document(s)";
    let after = format!("\n{armoured}");
    let late = format!("{}\n{armoured}", "a line before it. ".repeat(50));
    let older = [armoured.as_bytes(), b"%\x93\x8c\x8b\x9e\n"].concat();
    for bytes in [
        armoured.as_bytes(),
        after.as_bytes(),
        late.as_bytes(),
        &older,
    ] {
        for kind in ["application/pdf", "image/png", ""] {
            for (wire, body) in placed(kind, &encoded(bytes)) {
                let what = format!("{kind}, {wire:?}");
                let said = scanned(wire, DlpMode::Shadow, &body).await;
                assert_noted(&what, &body, &said, noted);
                for mode in [DlpMode::Mask, DlpMode::Block] {
                    let said = scanned(wire, mode, &body).await;
                    assert_refused(&what, &said);
                    let why = said.body["error"]["reason"].as_str().unwrap();
                    assert!(why.contains("a PDF, that no scanner here"), "{what}: {why}");
                }
            }
        }
    }
    // What is called a PDF is one with no mark of it: some readers repair such a file.
    let (_, unmarked) = armoured.split_once('\n').unwrap();
    for kind in ["application/pdf", "Application/X-PDF; a=b"] {
        for (wire, body) in placed(kind, &encoded(unmarked)) {
            let said = scanned(wire, DlpMode::Shadow, &body).await;
            assert_noted(kind, &body, &said, noted);
            assert_refused(kind, &scanned(wire, DlpMode::Block, &body).await);
        }
    }
    // So is what only the name of its file calls one, whatever else is said of it.
    let data = encoded(unmarked);
    let octets = format!("data:application/octet-stream;base64,{data}");
    let text = format!("data:text/plain;base64,{data}");
    for written in [&data, &octets, &text] {
        let file = json!({ "filename": "A bill.PDF", "file_data": written });
        let body = asks(json!([{ "type": "file", "file": file }]));
        let said = scanned(Wire::OpenAi, DlpMode::Shadow, &body).await;
        assert_noted(&body, &body, &said, noted);
        assert_refused(&body, &scanned(Wire::OpenAi, DlpMode::Block, &body).await);
    }
    // However that name is written.
    for says in [
        "application/%70df",
        ";name='a.pdf.'",
        ";name=\"a;b.PDF\"",
        ";name=a%2Epd%66",
    ] {
        for (wire, body) in at_every_address(&format!("data:{says};base64,{data}")) {
            let said = scanned(wire, DlpMode::Shadow, &body).await;
            assert_noted(&body, &body, &said, noted);
        }
    }
    // One document is one, by whatever it was told and in however many readings.
    let whole = encoded(armoured);
    let file = |name: &str, data: &str| {
        let file = json!({ "filename": name, "file_data": data });
        asks(json!([{ "type": "file", "file": file }]))
    };
    for data in [
        whole.clone(),
        format!("data:application/pdf,{whole}"),
        format!("data:application/pdf;base64;charset=x,{whole}"),
        format!("data:;name=a.pdf,{whole}"),
    ] {
        let body = file("a.pdf", &data);
        let said = scanned(Wire::OpenAi, DlpMode::Shadow, &body).await;
        assert_noted(&body, &body, &said, noted);
    }
    // And a name that only speaks of one calls nothing a PDF.
    for (name, says) in [
        ("a.pdf.txt", ""),
        ("a", "application/x-acme;name=about-pdf.txt"),
    ] {
        let body = file(name, &format!("data:{says};base64,{data}"));
        let said = scanned(Wire::OpenAi, DlpMode::Block, &body).await;
        assert_noted(&body, &body, &said, "");
    }
    // As it stands in an address, with nothing in percent.
    let long = format!(";name=\"a,{}\"", "b".repeat(1100));
    for says in ["application/pdf", "", &long] {
        for (wire, body) in at_every_address(&format!("data:{says},{armoured}")) {
            let said = scanned(wire, DlpMode::Shadow, &body).await;
            assert_noted(&body, &body, &said, noted);
            assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
        }
    }
    let shown = encoded(format!("{armoured}% {CARD}\n"));
    for (wire, body) in placed("application/pdf", &shown) {
        let said = scanned(wire, DlpMode::Shadow, &body).await;
        let note = format!("found 1 pii finding(s): pii_card; {noted}");
        assert_noted("shown", &body, &said, &note);
    }
    // What its sender calls a text is one.
    for (wire, body) in placed("text/plain", &encoded(armoured)) {
        let said = scanned(wire, DlpMode::Block, &body).await;
        assert_noted("a text", &body, &said, "");
    }
}

/// A file stays in a conversation, so every later turn stops at it too. What it is, where
/// it stands and what to set are in the answer, and the setting lets the conversation go on.
#[tokio::test]
async fn a_file_in_a_conversation_is_named_at_every_turn() {
    let pdf = encoded(b"%PDF-1.4\n\x9c\0\x01\xff");
    let ask = |file: Value| json!([{ "type": "text", "text": "what is in it?" }, file]);
    let url = format!("data:application/pdf;base64,{pdf}");
    let upload = json!({ "type": "document", "source": { "type": "file", "file_id": "f" } });
    let sent = json!({ "type": "file", "file": { "filename": "a.pdf", "file_data": url } });
    for (wire, file, what, at) in [
        (
            Wire::Anthropic,
            document("application/pdf", &pdf),
            "a PDF",
            "source",
        ),
        (
            Wire::Anthropic,
            upload,
            "only named by its address or id",
            "source",
        ),
        (Wire::OpenAi, sent, "a PDF", "file"),
    ] {
        let mut messages = vec![json!({ "role": "user", "content": ask(file) })];
        for turn in 0..3 {
            let body = json!({ "model": "gpt-4o", "max_tokens": 10, "messages": messages });
            let body = body.to_string();
            let said = scanned(wire, DlpMode::Block, &body).await;
            assert_refused(&format!("turn {turn}"), &said);
            let why = said.body["error"]["reason"].as_str().unwrap();
            for part in [&format!("messages[0].content[1].{at}: "), what] {
                assert!(why.contains(part), "turn {turn}: {why}");
            }
            assert!(why.contains("TOKENFUSE_DLP_UNREAD=note"), "{why}");
            let said = treated(wire, DlpMode::Block, DlpUnread::Note, &body).await;
            assert_eq!(said.sent, [body], "turn {turn}");
            messages.push(json!({ "role": "assistant", "content": "a letter" }));
            messages.push(json!({ "role": "user", "content": "and then?" }));
        }
    }
    let picture = asks(json!([image("image/png", &encoded(PNG))]));
    let said = treated(Wire::Anthropic, DlpMode::Block, DlpUnread::Refuse, &picture).await;
    let why = said.body["error"]["reason"].as_str().unwrap();
    assert!(
        why.contains("messages[0].content[0].source: a picture"),
        "{why}"
    );
    assert!(why.contains("TOKENFUSE_DLP_UNREAD=pictures"), "{why}");
}

/// A document that is named and not sent is read by the provider alone.
#[tokio::test]
async fn a_document_by_address_is_refused_as_one_sent_whole() {
    let url = "https://a.example/b";
    let by_url = json!({ "type": "url", "url": url });
    let by_id = json!({ "type": "file", "file_id": "file_1" });
    let of = |kind: &str, source: &Value| json!({ "type": kind, "source": source });
    let result =
        |block: Value| json!({ "type": "tool_result", "tool_use_id": "t", "content": [block] });
    for (wire, picture, block) in [
        (Wire::Anthropic, true, of("image", &by_url)),
        (Wire::Anthropic, true, of("image", &by_id)),
        (Wire::Anthropic, true, result(of("image", &by_url))),
        (Wire::Anthropic, false, of("document", &by_url)),
        (Wire::Anthropic, false, of("document", &by_id)),
        (Wire::Anthropic, false, result(of("document", &by_id))),
        (
            Wire::Anthropic,
            false,
            json!({ "type": "container_upload", "file_id": "file_1" }),
        ),
        (
            Wire::OpenAi,
            true,
            json!({ "type": "image_url", "image_url": { "url": url } }),
        ),
        (
            Wire::OpenAi,
            true,
            json!({ "type": "image_url", "image_url": url }),
        ),
        (
            Wire::OpenAi,
            false,
            json!({ "type": "file", "file": { "file_id": "file_1" } }),
        ),
        (
            Wire::OpenAi,
            false,
            json!({ "type": "video_url", "video_url": { "url": url } }),
        ),
        (
            Wire::OpenAi,
            false,
            json!({ "type": "audio_url", "audio_url": url }),
        ),
        (
            Wire::OpenAi,
            false,
            json!({ "type": "document_url", "document_url": url }),
        ),
        (
            Wire::OpenAi,
            false,
            json!({ "type": "file_url", "file_url": { "url": url } }),
        ),
    ] {
        let body = asks(json!([block]));
        let kind = if picture { "picture" } else { "document" };
        let note = format!("not scanned: 1 remote {kind}(s)");
        for mode in MODES {
            let said = scanned(wire, mode, &body).await;
            if picture || mode == DlpMode::Shadow {
                assert_noted(&body, &body, &said, &note);
            } else {
                assert_refused(&body, &said);
            }
        }
    }
}

/// `note` lets go what is of a known format, `refuse` lets go nothing, and neither changes
/// what happens to bytes of no format, or in shadow.
#[tokio::test]
async fn the_switch_opens_known_formats_only() {
    let picture = ("image/png", encoded(PNG), "not scanned: 1 picture(s)");
    let pdf = encoded(b"%PDF-1.4\n\x9c\0\x01\xff");
    let pdf = ("application/pdf", pdf, "not scanned: 1 document(s)");
    for (unread, opens) in [
        (DlpUnread::Refuse, [false, false]),
        (DlpUnread::Pictures, [true, false]),
        (DlpUnread::Note, [true, true]),
    ] {
        for ((kind, data, note), goes_on) in [&picture, &pdf].into_iter().zip(opens) {
            let bodies = match *kind {
                "image/png" => pictured(kind, data),
                _ => placed(kind, data),
            };
            for (wire, body) in bodies {
                for mode in MODES {
                    let what = format!("{unread:?}, {kind}, {wire:?}, {mode:?}");
                    let said = treated(wire, mode, unread, &body).await;
                    if goes_on || mode == DlpMode::Shadow {
                        assert_noted(&what, &body, &said, note);
                    } else {
                        assert_refused(&what, &said);
                    }
                }
            }
        }
        for data in [encoded([0x01, 0xff, 0xfe, 0x41, 0x9d]), "%%%%".to_string()] {
            for (wire, body) in placed("application/x-acme", &data) {
                let what = format!("{unread:?}, {wire:?}");
                let said = treated(wire, DlpMode::Block, unread, &body).await;
                assert_refused(&what, &said);
            }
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
