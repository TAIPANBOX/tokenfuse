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
            format!("data:,100% %zz %4 {digits} %"),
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
    let nobody_reads = "data:application/x-acme,%01%FF%FE%41%9D";
    for (wire, body) in at_every_address(nobody_reads) {
        assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
    }
    for clean in [
        "data:image/svg+xml,%3Csvg%3E%3C/svg%3E",
        "data:text/plain,100%",
        "data:,a%20note",
        "https://a.example/b%20c,d.png",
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
    for written in [
        format!("data:,{text},"),
        format!("data:,{text},AAAA"),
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
    let nobody_reads = "data:text/plain;name=\"a,b\";base64,not base64!";
    for (wire, body) in at_every_address(nobody_reads) {
        assert_refused(&body, &scanned(wire, DlpMode::Block, &body).await);
    }
    // A picture inside a page that is written in an address is no document of its own.
    let page = "data:text/html,<img src=\"data:image/gif;base64,R0lGODlhAQABAAAAACw=\">";
    for (wire, body) in at_every_address(page) {
        let said = scanned(wire, DlpMode::Block, &body).await;
        assert_eq!(said.sent, std::slice::from_ref(&body), "{}", said.body);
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
    for kind in ["image/png", "application/octet-stream", ""] {
        bodies.extend(placed(kind, &encoded(PNG)));
    }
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
    for kind in ["application/gzip", "application/x-acme", ""] {
        bodies.extend(placed(kind, &encoded(GZIP)));
        bodies.extend(placed(kind, &encoded(b"7z\xbc\xaf\x27\x1c\0\x04")));
    }
    // A PDF: its first line can be printed, and so can the mark after it in some.
    let after: [(&[u8], &[u8]); 4] = [
        (b"%\xe2\xe3\xcf\xd3\n", b"\x9c\0\x01\xff"),
        (b"%\xc3\xa4\xc3\xbc\xc3\xb6\xc3\x9f\n", b"\x9c\0\x01\xff"),
        (b"", b"\x9c\0\x01\xff"),
        (b"", b"BT (a note) Tj ET"),
    ];
    for (mark, stream) in after {
        let object = b"1 0 obj\n<</Length 4>>\nstream\n";
        let pdf = [&b"%PDF-1.4\n"[..], mark, object, stream].concat();
        bodies.extend(placed("application/pdf", &encoded(&pdf)));
        bodies.extend(placed("", &encoded(&pdf)));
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
        let pdf = encoded([first, rest].concat());
        bodies.extend(placed("application/pdf", &pdf));
        bodies.extend(placed("", &pdf));
    }
    let spaced = [&b"\r\n"[..], PNG, b"\0\x01\xff\x02"].concat();
    bodies.extend(placed("image/png", &encoded(spaced)));
    // A sound with a checksum in its frames.
    let sound = b"\xff\xfa\x90\0\0\x01\xff\x02";
    bodies.extend(placed("audio/mpeg", &encoded(sound)));
    // A small picture whose size reads as letters.
    let gif = b"GIF89a@@ABC DEFGHIJ\0\x01\xff\x02";
    bodies.extend(placed("image/gif", &encoded(gif)));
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
    let zeros = wide("a clean note", u16::to_le_bytes);
    bodies.extend(placed("text/plain", &encoded(zeros)));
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
            assert_eq!(said.sent, std::slice::from_ref(&body));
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
