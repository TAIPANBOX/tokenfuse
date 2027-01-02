//! Invariant 203: the text of a file is read where a scanner looks at a prompt, and a file
//! that is not read whole is one that nobody read.

use axum::http::StatusCode;
use base64::Engine as _;
use serde_json::{json, Value};
use tokenfuse_core::{DlpMode, Mode};
use tokenfuse_gateway::defaults::DlpUnread;
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wire::Wire;

use super::masking_works_on_values::{assert_refused, through, Said};

/// Half a card number in each of two runs, as an editor leaves it. No letter of the file
/// has it whole.
const HALVES: [&str; 2] = ["41111111", "11111111"];
const OFFICE: &str = "application/vnd.openxmlformats-officedocument.";
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

fn crc(bytes: &[u8]) -> u32 {
    let of_one = |crc: u32, byte: &u8| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 * (crc & 1))
        })
    };
    !bytes.iter().fold(!0, of_one)
}

/// An archive in which nothing is packed.
fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    for (name, bytes) in entries {
        let at = out.len() as u32;
        let mut says = vec![20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0];
        for number in [crc(bytes), bytes.len() as u32, bytes.len() as u32] {
            says.extend(number.to_le_bytes());
        }
        says.extend((name.len() as u32).to_le_bytes());
        out.extend(b"PK\x03\x04");
        out.extend(&says);
        out.extend(name.as_bytes());
        out.extend(*bytes);
        directory.extend(b"PK\x01\x02\x14\0");
        directory.extend(&says);
        directory.extend([0; 10]);
        directory.extend(at.to_le_bytes());
        directory.extend(name.as_bytes());
    }
    let at = out.len() as u32;
    out.extend(&directory);
    out.extend(b"PK\x05\x06\0\0\0\0");
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((directory.len() as u32).to_le_bytes());
    out.extend(at.to_le_bytes());
    out.extend([0, 0]);
    out
}

/// An office file of these parts, each with its name, its kind and its bytes. The first is
/// the document.
fn office(parts: &[(&str, &str, &[u8])]) -> Vec<u8> {
    let kinds: String = parts
        .iter()
        .map(|(name, kind, _)| {
            let kind = kind.replace("OFFICE.", OFFICE);
            format!("<Override PartName=\"/{name}\" ContentType=\"{kind}\"/>")
        })
        .collect();
    let types = format!(
        "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>{kinds}</Types>"
    );
    let leads = format!(
        "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
         <Relationship Id=\"a\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"{}\"/></Relationships>",
        parts[0].0
    );
    let mut entries = vec![
        ("[Content_Types].xml", types.as_bytes()),
        ("_rels/.rels", leads.as_bytes()),
    ];
    entries.extend(parts.iter().map(|(name, _, bytes)| (*name, *bytes)));
    archive(&entries)
}

/// A file of Word with these runs in one paragraph, and one part more.
pub fn word(runs: &[&str], more: Option<(&str, &str, &[u8])>) -> Vec<u8> {
    let runs: String = runs
        .iter()
        .map(|text| format!("<w:r><w:t>{text}</w:t></w:r>"))
        .collect();
    let document = format!(
        "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">\
         <w:body><w:p>{runs}</w:p></w:body></w:document>"
    );
    let kind = "OFFICE.wordprocessingml.document.main+xml";
    let mut parts = vec![("word/document.xml", kind, document.as_bytes())];
    parts.extend(more);
    office(&parts)
}

/// A workbook with this number in its one cell, and one part more.
pub fn workbook(number: &str, more: Option<(&str, &str, &[u8])>) -> Vec<u8> {
    let main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let book = format!("<workbook xmlns=\"{main}\"/>");
    let sheet = format!(
        "<worksheet xmlns=\"{main}\"><sheetData><row><c><v>{number}</v></c></row></sheetData></worksheet>"
    );
    let mut parts = vec![
        (
            "xl/workbook.xml",
            "OFFICE.spreadsheetml.sheet.main+xml",
            book.as_bytes(),
        ),
        (
            "xl/worksheets/a.xml",
            "OFFICE.spreadsheetml.worksheet+xml",
            sheet.as_bytes(),
        ),
    ];
    parts.extend(more);
    office(&parts)
}

/// A presentation with these runs in one shape of its slide, and a workbook behind a chart.
fn slides(runs: &[&str], book: &[u8]) -> Vec<u8> {
    let main = "http://schemas.openxmlformats.org/presentationml/2006/main";
    let show = format!("<p:presentation xmlns:p=\"{main}\"/>");
    let runs: String = runs
        .iter()
        .map(|text| format!("<a:r><a:t>{text}</a:t></a:r>"))
        .collect();
    let slide = format!(
        "<p:sld xmlns:p=\"{main}\" xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\">\
         <p:txBody><a:p>{runs}</a:p></p:txBody></p:sld>"
    );
    office(&[
        (
            "ppt/presentation.xml",
            "OFFICE.presentationml.presentation.main+xml",
            show.as_bytes(),
        ),
        (
            "ppt/slides/a.xml",
            "OFFICE.presentationml.slide+xml",
            slide.as_bytes(),
        ),
        ("ppt/embeddings/a.xlsx", "OFFICE.spreadsheetml.sheet", book),
    ])
}

fn with_picture(runs: &[&str]) -> Vec<u8> {
    word(runs, Some(("word/media/a.png", "image/png", PNG)))
}

fn with_macro(runs: &[&str]) -> Vec<u8> {
    let kind = "application/vnd.ms-office.vbaProject";
    word(
        runs,
        Some(("word/vbaProject.bin", kind, b"\xd0\xcf\x11\xe0")),
    )
}

fn encoded(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn asks(content: &Value) -> String {
    json!({
        "model": "gpt-4o", "max_tokens": 10,
        "messages": [{ "role": "user", "content": content }],
    })
    .to_string()
}

/// A file in every place a door has for it, and how that place is named.
fn placed(bytes: &[u8]) -> Vec<(Wire, String)> {
    placed_as(
        &format!("{OFFICE}wordprocessingml.document"),
        "a.docx",
        bytes,
    )
}

fn placed_as(kind: &str, name: &str, bytes: &[u8]) -> Vec<(Wire, String)> {
    let data = encoded(bytes);
    let source = |kind: &str, data: &str| json!({ "type": "document", "source": { "type": "base64", "media_type": kind, "data": data } });
    let one = source(kind, &data);
    let in_a_result = json!({ "type": "tool_result", "tool_use_id": "t", "content": [one] });
    let by_address = format!("data:{kind};base64,{data}");
    let at = json!({ "type": "document", "source": { "type": "url", "url": by_address } });
    let file =
        |data: &str| json!({ "type": "file", "file": { "filename": name, "file_data": data } });
    let picture = json!({ "type": "image_url", "image_url": { "url": by_address } });
    vec![
        (Wire::Anthropic, asks(&json!([one]))),
        (Wire::Anthropic, asks(&json!([source("", &data)]))),
        (
            Wire::Anthropic,
            asks(&json!([source("application/zip", &data)])),
        ),
        (Wire::Anthropic, asks(&json!([in_a_result]))),
        (Wire::Anthropic, asks(&json!([at]))),
        (Wire::OpenAi, asks(&json!([file(&data)]))),
        (Wire::OpenAi, asks(&json!([file(&by_address)]))),
        (Wire::OpenAi, asks(&json!([picture]))),
    ]
}

/// A call with the scanner of personal data in `mode`.
async fn treated(wire: Wire, mode: DlpMode, unread: DlpUnread, reads: bool, body: &str) -> Said {
    let set = move |st: AppState| {
        st.with_dlp(DlpMode::Off)
            .with_dlp_pii(mode)
            .with_dlp_unread(unread)
            .with_dlp_files(reads)
    };
    let app = tokenfuse_gateway::app;
    through(
        app,
        wire,
        Mode::Shadow,
        &set,
        Some("run-files"),
        body.as_bytes(),
    )
    .await
}

async fn by_default(wire: Wire, mode: DlpMode, body: &str) -> Said {
    treated(wire, mode, DlpUnread::default(), true, body).await
}

fn assert_goes_on(what: &str, body: &str, said: &Said, note: &str) {
    assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
    assert_eq!(said.sent, [body], "{what}");
    assert_eq!(said.note, note, "{what}");
}

fn reason(said: &Said) -> &str {
    said.body["error"]["reason"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn a_clean_file_goes_on_and_says_it_was_read() {
    for (wire, body) in placed(&word(&["A clean ", "letter."], None)) {
        for mode in [DlpMode::Shadow, DlpMode::Mask, DlpMode::Block] {
            let said = by_default(wire, mode, &body).await;
            assert_goes_on(&format!("{mode:?}, {body}"), &body, &said, "read 1 file(s)");
        }
    }
}

/// It cannot be masked in a file, so a mask refuses it as a block does.
#[tokio::test]
async fn a_file_with_a_number_is_refused_for_the_number() {
    for (wire, body) in placed(&word(&HALVES, None)) {
        for mode in [DlpMode::Mask, DlpMode::Block] {
            let said = by_default(wire, mode, &body).await;
            assert_refused(&body, &said);
            let why = reason(&said);
            let named = why.contains("pii_card") && why.contains(", in the file at messages[0]");
            assert!(named, "{body}: {why}");
        }
        let said = by_default(wire, DlpMode::Shadow, &body).await;
        let note = "found 1 pii finding(s): pii_card; read 1 file(s)";
        assert_goes_on(&body, &body, &said, note);
    }
}

#[tokio::test]
async fn a_file_not_read_whole_is_refused_as_before_and_says_why() {
    let mut cut = word(&["A letter."], None);
    cut.truncate(cut.len() - 1);
    let twice = [word(&["A letter."], None), b"more".to_vec()].concat();
    let other = archive(&[("a.txt", b"a")]);
    for (bytes, says) in [
        (with_macro(&["A letter."]), "because it holds a macro"),
        (cut, "because it is packed in a way"),
        (twice, "because it is packed in a way"),
        (other, ", that no scanner here reads"),
    ] {
        for (wire, body) in placed(&bytes) {
            for mode in [DlpMode::Mask, DlpMode::Block] {
                let said = by_default(wire, mode, &body).await;
                assert_refused(&body, &said);
                let why = reason(&said);
                let named = why.contains(says) && why.contains("TOKENFUSE_DLP_UNREAD=note");
                assert!(named, "{body}: {why}");
            }
            for (mode, unread) in [
                (DlpMode::Shadow, DlpUnread::default()),
                (DlpMode::Block, DlpUnread::Note),
            ] {
                let said = treated(wire, mode, unread, true, &body).await;
                assert_goes_on(&body, &body, &said, "not scanned: 1 document(s)");
            }
        }
    }
    // One that is not read whole is none that was read, beside one that was.
    let source = |bytes: &[u8]| json!({ "type": "document", "source": { "type": "base64", "data": encoded(bytes) } });
    let two = asks(&json!([
        source(&word(&["A letter."], None)),
        source(&with_macro(&["a"]))
    ]));
    let said = by_default(Wire::Anthropic, DlpMode::Shadow, &two).await;
    let note = "read 1 file(s); not scanned: 1 document(s)";
    assert_goes_on("two", &two, &said, note);
    let said = by_default(Wire::Anthropic, DlpMode::Block, &two).await;
    assert!(reason(&said).contains("content[1]"), "{}", said.body);
}

/// The text is read and a picture beside it is not. A file that is a picture alone is a
/// scan, and nobody read any of it.
#[tokio::test]
async fn a_picture_in_a_file_follows_the_switch() {
    use DlpUnread::{Note, Pictures, Refuse};
    for (wire, body) in placed(&with_picture(&["A letter."])) {
        for by in [Pictures, Note] {
            let said = treated(wire, DlpMode::Block, by, true, &body).await;
            let note = "read 1 file(s); not scanned: picture(s) in 1 file(s)";
            assert_goes_on(&body, &body, &said, note);
        }
        let said = treated(wire, DlpMode::Block, Refuse, true, &body).await;
        assert_refused(&body, &said);
        assert!(
            reason(&said).contains("a picture in a file"),
            "{}",
            said.body
        );
    }
    for (wire, body) in placed(&with_picture(&HALVES)) {
        let said = treated(wire, DlpMode::Block, Note, true, &body).await;
        assert_refused(&body, &said);
    }
    for (wire, body) in placed(&with_picture(&[])) {
        for by in [Pictures, Refuse] {
            let said = treated(wire, DlpMode::Block, by, true, &body).await;
            assert_refused(&body, &said);
            let why = reason(&said);
            assert!(why.contains("a picture and no text beside it"), "{why}");
        }
        let said = treated(wire, DlpMode::Block, Note, true, &body).await;
        assert_goes_on(&body, &body, &said, "not scanned: 1 document(s)");
    }
}

/// Each in its own way: a cell that keeps the number with an exponent, a shape that has it
/// in two runs, and a chart whose workbook has it.
#[tokio::test]
async fn a_workbook_and_a_presentation_are_read() {
    let (number, clean) = ("4.111111111111111E15", workbook("1250", None));
    let of_book = (format!("{OFFICE}spreadsheetml.sheet"), "a.xlsx");
    let of_slides = (format!("{OFFICE}presentationml.presentation"), "a.pptx");
    let macros = Some((
        "xl/vbaProject.bin",
        "application/vnd.ms-office.vbaProject",
        b"\xd0\xcf\x11\xe0" as &[u8],
    ));
    for ((kind, name), bytes, finds) in [
        (&of_book, clean.clone(), Ok(false)),
        (&of_book, workbook(number, None), Ok(true)),
        (&of_book, workbook("1250", macros), Err("holds a macro")),
        (&of_slides, slides(&["A ", "title."], &clean), Ok(false)),
        (&of_slides, slides(&HALVES, &clean), Ok(true)),
        (
            &of_slides,
            slides(&["A title."], &workbook(number, None)),
            Ok(true),
        ),
        (
            &of_slides,
            slides(&["A title."], &workbook("1", macros)),
            Err("an embedded file"),
        ),
    ] {
        for (wire, body) in placed_as(kind, name, &bytes) {
            let said = by_default(wire, DlpMode::Mask, &body).await;
            let says = match finds {
                Ok(false) => {
                    assert_goes_on(name, &body, &said, "read 1 file(s)");
                    continue;
                }
                Ok(true) => "pii_card",
                Err(why) => why,
            };
            assert_refused(&body, &said);
            assert!(reason(&said).contains(says), "{name}: {}", reason(&said));
        }
    }
}

#[tokio::test]
async fn with_files_off_no_file_is_read() {
    for (wire, body) in placed(&word(&HALVES, None)) {
        let said = treated(wire, DlpMode::Block, DlpUnread::default(), false, &body).await;
        assert_refused(&body, &said);
        let why = reason(&said);
        assert!(why.contains("that no scanner here reads"), "{why}");
        let said = treated(wire, DlpMode::Block, DlpUnread::Note, false, &body).await;
        assert_goes_on(&body, &body, &said, "not scanned: 1 document(s)");
    }
}

/// A file whose bytes or whose name are also those of a PDF is one to a reader of PDF, who
/// finds another text in it than a reader of Word does.
#[tokio::test]
async fn a_file_that_may_be_a_pdf_is_not_read() {
    let clean = word(&["A letter."], None);
    let hidden = [PNG, b"%PDF-1.4\n1 0 obj\nstream\n\x9c\0\x01\xff"].concat();
    let both = word(
        &["A letter."],
        Some(("word/media/a.png", "image/png", &hidden)),
    );
    let source = |kind: &str, bytes: &[u8]| json!({ "type": "document", "source": { "type": "base64", "media_type": kind, "data": encoded(bytes) } });
    let file = |bytes: &[u8]| json!({ "type": "file", "file": { "filename": "a.pdf", "file_data": encoded(bytes) } });
    for (wire, content) in [
        (Wire::Anthropic, source("", &both)),
        (Wire::Anthropic, source("application/pdf", &clean)),
        (Wire::OpenAi, file(&clean)),
    ] {
        let body = asks(&json!([content]));
        assert_refused(&body, &by_default(wire, DlpMode::Block, &body).await);
        let said = by_default(wire, DlpMode::Shadow, &body).await;
        assert_goes_on(&body, &body, &said, "not scanned: 1 document(s)");
    }
}

/// An address that its readers decode each in their own way is one document for all that,
/// and one beside it that nobody read is still counted.
#[tokio::test]
async fn a_file_in_several_readings_is_one() {
    let kind = format!("{OFFICE}wordprocessingml.document");
    let data = encoded(&word(&["A letter."], None));
    let at = |url: String| json!({ "type": "image_url", "image_url": { "url": url } });
    let plain = at(format!("data:{kind},{data}"));
    let quoted = at(format!("data:{kind};name=\"a,b\";base64,{data}"));
    for address in [plain, quoted] {
        let alone = asks(&json!([address]));
        let said = by_default(Wire::OpenAi, DlpMode::Block, &alone).await;
        assert_goes_on(&alone, &alone, &said, "read 1 file(s)");
        let unread = at(format!("data:;base64,{}", encoded(&with_macro(&["a"]))));
        let two = asks(&json!([address, unread]));
        let said = by_default(Wire::OpenAi, DlpMode::Shadow, &two).await;
        let note = "read 1 file(s); not scanned: 1 document(s)";
        assert_goes_on(&two, &two, &said, note);
    }
    // The two alphabets of base64 give two readers two files, and one of them is none.
    let bytes = word(&["A letter."], None);
    let other = encoded(&bytes).replace('+', "-").replace('/', "_");
    assert!(other.contains(['-', '_']));
    let body =
        asks(&json!([{ "type": "document", "source": { "type": "base64", "data": other } }]));
    assert_refused(
        &body,
        &by_default(Wire::Anthropic, DlpMode::Block, &body).await,
    );
    let said = by_default(Wire::Anthropic, DlpMode::Shadow, &body).await;
    assert_goes_on(&body, &body, &said, "not scanned: 1 document(s)");
}
