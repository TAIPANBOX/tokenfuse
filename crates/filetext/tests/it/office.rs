//! What stands in a document of Word is found wherever it stands.
use crate::made::*;
use tokenfuse_filetext::{Outcome, Pictures, Why};

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0";

/// The body as it is written: the longest text that has each of its paragraphs on a line.
fn found_in_lines(body: &str, line: &str) -> bool {
    let texts = texts(&Doc::of(body).bytes());
    texts.iter().any(|text| text.lines().any(|l| l == line))
}

#[test]
fn a_clean_document_is_read() {
    let of_part = |root: &str, text: &str| part(root, &paragraph(&run(text)));
    let note = |root: &str, one: &str, text: &str| {
        let inside = format!("<w:{one} w:id=\"1\">{}</w:{one}>", paragraph(&run(text)));
        part(root, &inside)
    };
    let cell = |text: &str| format!("<w:tc>{}</w:tc>", paragraph(&run(text)));
    let table = format!(
        "<w:tbl><w:tr>{}{}</w:tr></w:tbl>",
        cell("left"),
        cell("right")
    );
    let doc = Doc::of(&format!("{}{table}", paragraph(&run("the body"))))
        .with(
            "word/header1.xml",
            "WORD.header+xml",
            of_part("hdr", "the header"),
        )
        .with(
            "word/footer1.xml",
            "WORD.footer+xml",
            of_part("ftr", "the footer"),
        )
        .with(
            "word/footnotes.xml",
            "WORD.footnotes+xml",
            note("footnotes", "footnote", "a footnote"),
        )
        .with(
            "word/comments.xml",
            "WORD.comments+xml",
            note("comments", "comment", "a comment"),
        );
    let Outcome::Read {
        texts, pictures, ..
    } = outcome(&doc.bytes())
    else {
        panic!("not read");
    };
    assert_eq!(pictures, Pictures::None);
    let lines: Vec<&str> = texts.iter().flat_map(|t| t.lines()).collect();
    for said in [
        "the body",
        "left",
        "right",
        "the header",
        "the footer",
        "a footnote",
        "a comment",
    ] {
        assert!(lines.contains(&said), "{said}: {texts:?}");
    }
}

#[test]
fn a_number_over_several_runs_is_one() {
    let body = format!(
        "{}<w:proofErr w:type=\"spellStart\"/>{}<w:bookmarkStart w:id=\"0\" w:name=\"b\"/>{}",
        run("41111"),
        run("111111"),
        run("11111")
    );
    assert!(found_in_lines(&paragraph(&body), CARD));
    // A box that stands within a number has a paragraph of its own.
    let inside = format!(
        "<w:r><w:pict><w:txbxContent>{}</w:txbxContent></w:pict></w:r>",
        paragraph(&run("a box"))
    );
    let body = format!("{}{inside}{}", run("41111111"), run("11111111"));
    assert!(found_in_lines(&paragraph(&body), CARD));
    assert!(found_in_lines(&paragraph(&body), "a box"));
}

/// The code of a field and a hidden run stand in the number and are not shown.
#[test]
fn a_number_is_one_as_it_is_shown() {
    let code = "<w:r><w:instrText> HYPERLINK \"a\" </w:instrText></w:r>";
    let hidden = "<w:r><w:rPr><w:vanish/></w:rPr><w:t>, note, </w:t></w:r>";
    for between in [code, hidden] {
        let body = format!("{}{between}{}", run("41111111"), run("11111111"));
        assert!(found_in_lines(&paragraph(&body), CARD), "{between}");
    }
    let mc = "xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\"";
    let twice = format!(
        "{}<mc:AlternateContent {mc}><mc:Choice Requires=\"a\">{}</mc:Choice>\
         <mc:Fallback>{}</mc:Fallback></mc:AlternateContent>{}",
        run("4111"),
        run("11111111"),
        run("-"),
        run("1111")
    );
    assert!(found_in_lines(&paragraph(&twice), CARD));
    // A change and what is said twice differ each on its own.
    let changed = format!(
        "<w:ins w:id=\"1\">{}</w:ins><w:del w:id=\"2\"><w:r><w:delText>-</w:delText></w:r></w:del>{twice}",
        run("4111")
    );
    let changed = changed.replacen(
        "<w:t xml:space=\"preserve\">4111</w:t></w:r><mc",
        "<w:t></w:t></w:r><mc",
        1,
    );
    for line in [CARD, "4111-1111"] {
        assert!(found_in_lines(&paragraph(&changed), line), "{line}");
    }
    // A run that says it is not hidden is shown, and what is hidden is read.
    let shown = "<w:r><w:rPr><w:vanish w:val=\"0\"/></w:rPr><w:t>11111111</w:t></w:r>";
    assert!(found_in_lines(
        &paragraph(&format!("{}{shown}", run("41111111"))),
        CARD
    ));
    let hidden = format!("<w:r><w:rPr><w:vanish/></w:rPr><w:t>{CARD}</w:t></w:r>");
    assert!(found_in_lines(&paragraph(&hidden), CARD));
}

#[test]
fn two_neighbours_do_not_become_one() {
    let half = paragraph(&run("41111111"));
    let cells = format!("<w:tbl><w:tr><w:tc>{half}</w:tc><w:tc>{half}</w:tc></w:tr></w:tbl>");
    for body in [format!("{half}{half}"), cells] {
        let all = texts(&Doc::of(&body).bytes());
        assert!(!holds(&all, "4111111141111111"), "{all:?}");
    }
    let tab = "<w:r><w:tab/></w:r>";
    let apart = format!("{}{tab}{}", run("41111111"), run("41111111"));
    assert!(!holds(
        &texts(&Doc::of(&paragraph(&apart)).bytes()),
        "4111111141111111"
    ));
}

#[test]
fn a_number_is_found_wherever_it_stands() {
    let here = paragraph(&run(CARD));
    let of_part = |root: &str| part(root, &format!("<w:x>{here}</w:x>"));
    let clean = || Doc::of(&paragraph(&run("clean")));
    let a = "http://schemas.openxmlformats.org/drawingml/2006/main";
    let drawing = format!("<w:r><w:drawing><a:p xmlns:a=\"{a}\"><a:r><a:t>4111111</a:t></a:r><a:r><a:t>111111111</a:t></a:r></a:p></w:drawing></w:r>");
    let m = "http://schemas.openxmlformats.org/officeDocument/2006/math";
    let bodies = [
        ("a box of an older kind", format!("<w:r><w:pict><v:textbox xmlns:v=\"urn:schemas-microsoft-com:vml\"><w:txbxContent>{here}</w:txbxContent></v:textbox></w:pict></w:r>")),
        ("a shape", drawing),
        ("the code of a field", format!("<w:r><w:instrText>HYPERLINK \"tel:{CARD}\"</w:instrText></w:r>")),
        ("a control", format!("<w:sdt><w:sdtContent>{}</w:sdtContent></w:sdt>", run(CARD))),
        ("other words for a picture", format!("<w:r><w:drawing><p:docPr xmlns:p=\"urn:p\" descr=\"card {CARD}\"/></w:drawing></w:r>")),
        ("a formula", format!("<m:oMath xmlns:m=\"{m}\"><m:r><m:t>{CARD}</m:t></m:r></m:oMath>")),
        ("a comment of the markup", format!("<!-- {CARD} -->")),
        ("CDATA", format!("<w:r><w:t><![CDATA[{CARD}]]></w:t></w:r>")),
        ("references", run(&CARD.replace('4', "&#52;").replace("1", "&#x31;"))),
        ("symbols", CARD.chars().map(|c| format!("<w:r><w:sym w:font=\"a\" w:char=\"F0{:X}\"/></w:r>", c as u32)).collect()),
        ("symbols by their own code", CARD.chars().map(|c| format!("<w:r><w:sym w:font=\"a\" w:char=\"00{:X}\"/></w:r>", c as u32)).collect()),
        ("deleted", format!("<w:del w:id=\"1\"><w:r><w:delText>{CARD}</w:delText></w:r></w:del>")),
    ];
    for (what, body) in bodies {
        let bytes = Doc::of(&paragraph(&body)).bytes();
        assert!(holds(&texts(&bytes), CARD), "{what}");
    }
    let xml = format!("<a b=\"{CARD}\"/>");
    let parts = [
        ("word/header1.xml", "WORD.header+xml", of_part("hdr")),
        ("word/footer1.xml", "WORD.footer+xml", of_part("ftr")),
        (
            "word/footnotes.xml",
            "WORD.footnotes+xml",
            of_part("footnotes"),
        ),
        (
            "word/endnotes.xml",
            "WORD.endnotes+xml",
            of_part("endnotes"),
        ),
        (
            "word/comments.xml",
            "WORD.comments+xml",
            of_part("comments"),
        ),
        (
            "word/glossary/document.xml",
            "WORD.document.glossary+xml",
            of_part("glossaryDocument"),
        ),
        (
            "word/settings.xml",
            "WORD.settings+xml",
            part(
                "settings",
                &format!("<w:docVar w:name=\"a\" w:val=\"{CARD}\"/>"),
            ),
        ),
        (
            "docProps/core.xml",
            "application/vnd.openxmlformats-package.core-properties+xml",
            format!("<a><title>{CARD}</title></a>"),
        ),
        (
            "docProps/app.xml",
            "application/vnd.openxmlformats-officedocument.extended-properties+xml",
            format!("<a><Company>{CARD}</Company></a>"),
        ),
        (
            "docProps/custom.xml",
            "application/vnd.openxmlformats-officedocument.custom-properties+xml",
            format!("<a><b>{CARD}</b></a>"),
        ),
        ("customXml/item1.xml", "application/xml", xml.clone()),
        (
            "word/_rels/document.xml.rels",
            "application/vnd.openxmlformats-package.relationships+xml",
            format!("<a Target=\"https://a.example/{CARD}\" TargetMode=\"External\"/>"),
        ),
        // A part that nothing leads to, and one whose numbers are in two elements.
        ("word/nobody.xml", "application/vnd.acme+xml", xml),
        (
            "word/split.xml",
            "application/vnd.acme+xml",
            "<a><b>41111111</b><b>11111111</b></a>".into(),
        ),
    ];
    for (name, kind, bytes) in parts {
        let bytes = clean().with(name, kind, bytes).bytes();
        assert!(holds(&texts(&bytes), CARD), "{name}");
    }
}

/// Readers differ in which side of a tracked change they give, and each side is a number.
#[test]
fn a_deleted_number_and_its_replacement_are_both_found() {
    let del = |t: &str| format!("<w:del w:id=\"1\"><w:r><w:delText>{t}</w:delText></w:r></w:del>");
    let ins = |t: &str| format!("<w:ins w:id=\"2\">{}</w:ins>", run(t));
    let body = format!(
        "{}{}{}{}",
        run("4111111111"),
        del("111111"),
        ins("222222"),
        run(" end")
    );
    let body = paragraph(&body);
    assert!(found_in_lines(&body, "4111111111111111 end"));
    assert!(found_in_lines(&body, "4111111111222222 end"));
    // The end of a paragraph that is deleted joins it with the next one.
    let mark = "<w:pPr><w:rPr><w:del w:id=\"3\"/></w:rPr></w:pPr>";
    let body = format!(
        "<w:p>{mark}{}</w:p>{}",
        run("41111111"),
        paragraph(&run("11111111"))
    );
    assert!(found_in_lines(&body, CARD));
    assert!(found_in_lines(&body, "41111111"));
}

#[test]
fn a_prefix_is_not_a_namespace() {
    let halves = |p: &str| {
        format!("<{p}:body><{p}:p><{p}:r><{p}:t>41111111</{p}:t></{p}:r><{p}:r><{p}:t>11111111</{p}:t></{p}:r></{p}:p></{p}:body>")
    };
    let mut doc = Doc::of("");
    doc.document = format!("<x:document xmlns:x=\"{W}\">{}</x:document>", halves("x"));
    assert!(holds(&texts(&doc.bytes()), CARD));
    let strict = "http://purl.oclc.org/ooxml/wordprocessingml/main";
    doc.document = format!(
        "<w:document xmlns:w=\"{strict}\">{}</w:document>",
        halves("w")
    );
    assert!(holds(&texts(&doc.bytes()), CARD));
    doc.document = format!(
        "<w:document xmlns:w=\"urn:other\">{}</w:document>",
        halves("w")
    );
    assert_eq!(why(&doc.bytes()), Some(Why::Xml));
}

#[test]
fn xml_that_says_more_than_it_shows_is_not_read() {
    let with = |document: String| {
        let mut doc = Doc::of("");
        doc.document = document;
        why(&doc.bytes())
    };
    let plain = part("document", &paragraph(&run("&a;")));
    let plain = plain.split_once("?>").unwrap().1.to_string();
    let named = format!("<!DOCTYPE a [<!ENTITY a \"{CARD}\">]>{plain}");
    assert_eq!(with(named), Some(Why::Xml));
    let clean = plain.replace("&a;", "a");
    assert_eq!(with(format!("<!DOCTYPE a>{clean}")), Some(Why::Xml));
    assert_eq!(with(clean.clone()), None);
    assert_eq!(with(format!("\u{feff}{clean}")), None);
    for (encoding, read) in [
        ("utf-8", true),
        ("US-ASCII", true),
        ("ISO-8859-1", false),
        ("UTF-7", false),
    ] {
        let said = format!("<?xml version='1.0' encoding='{encoding}'?>{clean}");
        assert_eq!(with(said), (!read).then_some(Why::Xml), "{encoding}");
    }
    assert_eq!(with(format!("{clean}more")), Some(Why::Xml));
    let mut doc = Doc::of("");
    let wide: Vec<u8> = clean.encode_utf16().flat_map(u16::to_le_bytes).collect();
    doc = doc.with("customXml/a.xml", "application/xml", wide);
    assert_eq!(why(&doc.bytes()), Some(Why::Xml));
}

/// A file that is one of Word and has a PDF in it is a PDF to a reader of those.
#[test]
fn a_file_that_is_a_pdf_too_is_not_read() {
    let picture = [b"\x89PNG\r\n\x1a\n" as &[u8], b"%PDF-1.4\n1 0 obj"].concat();
    let doc = Doc::of(&paragraph(&run("a"))).with("word/media/a.png", "image/png", &picture);
    let mut entries = doc.entries();
    assert_eq!(why(&archive(&entries)), None);
    let last = entries.len() - 1;
    entries[last] = Entry::stored("word/media/a.png", &picture);
    assert_eq!(why(&archive(&entries)), Some(Why::Archive));
}

/// A name is not shown, and it is in the file for all that.
#[test]
fn a_number_in_a_name_is_found() {
    for inside in [
        format!("<w:c{CARD}/>"),
        format!("<w:a w:c-{CARD}=\"\"/>"),
        format!("<?c-{CARD} a?>"),
        format!("<w:a xmlns:c=\"urn:{CARD}\"/>"),
        format!("<w:a xmlns:c-{CARD}='urn:a'/>"),
        format!("<w:a w:b='>' xmlns:c='urn:\"{CARD}'><w:d/></w:a>"),
        "<w:a xmlns:c='urn:&#52;111111111111111'>a</w:a>".to_string(),
    ] {
        let found = texts(&Doc::of(&inside).bytes());
        assert!(
            found.iter().any(|t| t.contains(CARD)),
            "{inside}: {found:?}"
        );
    }
    let name = format!("word/media/{CARD}.png");
    let doc = Doc::of("").with(&name, "image/png", b"\x89PNG\r\n\x1a\n");
    assert!(holds(&texts(&doc.bytes()), CARD));
}

/// What is no text to read is what it is called, as far as its beginning says.
/// Word on a Mac keeps the settings of a printer as XML behind their size.
#[test]
fn the_printer_of_a_mac_is_read() {
    let settings = |doctype: &str, more: u32| {
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{doctype}\n<plist version=\"1.0\"><dict>\
             <key>com.apple.print.PageFormat.FormattingPrinter</key>\
             <string>{CARD}</string></dict></plist>\n"
        );
        let mut bytes = vec![1, 0, 0, 0];
        bytes.extend((xml.len() as u32 + more).to_le_bytes());
        bytes.extend(xml.as_bytes());
        let kind = "WORD.printerSettings";
        Doc::of(&paragraph(&run("a")))
            .with("word/printerSettings1.bin", kind, bytes)
            .bytes()
    };
    let apple = "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
                 \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">";
    assert!(holds(&texts(&settings(apple, 0)), CARD));
    assert_eq!(why(&settings(apple, 1)), Some(Why::Part));
    let own = "<!DOCTYPE plist [<!ENTITY a \"4111\">]>";
    assert_eq!(why(&settings(own, 0)), Some(Why::Xml));
}

#[test]
fn a_font_and_a_printer_are_what_they_are_called() {
    const FONT: &str = "application/vnd.openxmlformats-officedocument.obfuscatedFont";
    let font = b"\0\x01\0\0\0\x11\x01\0\0\x04\0\x10DSIG\xff\0\0\0a font of its own";
    let key: Vec<u8> = (1..=16).map(|i| i * 7).collect();
    let under = |(i, byte): (usize, &u8)| {
        if i < 32 {
            byte ^ key[15 - i % 16]
        } else {
            *byte
        }
    };
    let hidden: Vec<u8> = font.iter().enumerate().map(under).collect();
    let hex: String = key.iter().map(|b| format!("{b:02X}")).collect();
    let (a, b) = hex.split_at(8);
    let table = |key: &str| {
        let font = format!("<w:font w:name=\"a\"><w:embedRegular w:fontKey=\"{key}\"/></w:font>");
        part("fonts", &font)
    };
    let with = |key: &str, bytes: &[u8]| {
        let doc = Doc::of(&paragraph(&run("a")));
        let doc = doc.with("word/fonts/font1.odttf", FONT, bytes);
        why(&doc
            .with("word/fontTable.xml", "WORD.fontTable+xml", table(key))
            .bytes())
    };
    let written = format!("{{{a}-{b}}}");
    assert_eq!(with(&written, &hidden), None);
    assert_eq!(with("", font), None);
    for (key, bytes) in [
        ("", &*hidden),
        ("{00}", &hidden),
        (&written, b"\x89PNG\r\n\x1a\n\0\0\0"),
        (&written, b"%!PS\0\0\0\0\0\0\0\0\0\0"),
        (&written, b""),
    ] {
        assert_eq!(with(key, bytes), Some(Why::Part), "{key}, {bytes:?}");
    }
    let settings = |version: u16, size: u16| {
        let mut bytes = vec![0; 64];
        bytes[..8].copy_from_slice(b"P\0r\0i\0n\0");
        for number in [version, 1, size, 0] {
            bytes.extend(number.to_le_bytes());
        }
        let kind = "WORD.printerSettings";
        let doc = Doc::of(&paragraph(&run("a"))).with("word/printerSettings1.bin", kind, bytes);
        why(&doc.bytes())
    };
    assert_eq!(settings(0x0401, 220), None);
    for (version, size) in [(0, 220), (0x0401, 0), (0x0401, 9000)] {
        assert_eq!(
            settings(version, size),
            Some(Why::Part),
            "{version}, {size}"
        );
    }
}

#[test]
fn a_part_of_an_unknown_kind_is_not_read() {
    let ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
    for (name, kind) in [
        (
            "word/vbaProject.bin",
            "application/vnd.ms-office.vbaProject",
        ),
        (
            "word/embeddings/oleObject1.bin",
            "application/vnd.openxmlformats-officedocument.oleObject",
        ),
        (
            "word/embeddings/a.xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        ),
        ("word/afchunk1.html", "text/html"),
        ("word/afchunk1.txt", "text/plain"),
        ("word/media/a.mp4", "video/mp4"),
        ("word/media/a.svgz", "image/x-acme"),
        ("word/unnamed.bin", ""),
        (
            "word/printerSettings1.bin",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.printerSettings",
        ),
        // Letters to draw with, and it is a text.
        (
            "word/fonts/font1.odttf",
            "application/vnd.openxmlformats-officedocument.obfuscatedFont",
        ),
    ] {
        let mut bytes: &[u8] = ole;
        if name.ends_with("odttf") {
            bytes = b"The card is 4111111111111111 and it is no font at all.";
        }
        if name.ends_with("Settings1.bin") {
            bytes = b"PK\x03\x04\x14\0\0\0\x08\0 an archive of its own";
        }
        let doc = Doc::of("").with(name, kind, bytes);
        assert_eq!(why(&doc.bytes()), Some(Why::Part), "{name}");
    }
}

#[test]
fn a_picture_in_a_document_is_a_picture() {
    let pictures = |doc: Doc| match outcome(&doc.bytes()) {
        Outcome::Read { pictures, .. } => Ok(pictures),
        Outcome::Unread(why) => Err(why),
    };
    let words = || Doc::of(&paragraph(&run("a text")));
    let scan = || Doc::of(&paragraph("<w:r><w:drawing/></w:r>"));
    let name = "word/media/image1.png";
    assert_eq!(pictures(words()), Ok(Pictures::None));
    assert_eq!(
        pictures(words().with(name, "image/png", PNG)),
        Ok(Pictures::Some)
    );
    // With no word beside it nobody can tell what it says.
    assert_eq!(
        pictures(scan().with(name, "image/png", PNG)),
        Ok(Pictures::Only)
    );
    let text = "the card is 4111111111111111";
    assert_eq!(
        pictures(words().with(name, "image/png", text)),
        Err(Why::Part)
    );
    let svg = format!("<svg><text>{CARD}</text></svg>");
    let doc = words().with("word/media/a.svg", "image/svg+xml", svg);
    assert!(holds(&texts(&doc.bytes()), CARD));
    assert_eq!(pictures(doc), Ok(Pictures::Some));
}

#[test]
fn a_package_that_is_no_document_is_not_read() {
    let office = "application/vnd.openxmlformats-officedocument.";
    for kind in [
        format!("{office}spreadsheetml.sheet.main+xml"),
        format!("{office}presentationml.presentation.main+xml"),
        "application/vnd.ms-word.document.macroEnabled.main+xml".to_string(),
    ] {
        let mut doc = Doc::of("");
        doc.main_kind = kind.clone();
        assert_eq!(why(&doc.bytes()), Some(Why::Kind), "{kind}");
    }
    let mut template = Doc::of("");
    template.main_kind = template.main_kind.replace("document.main", "template.main");
    assert_eq!(why(&template.bytes()), None);
    let entries = Doc::of("").entries();
    for without in 0..3 {
        let mut entries = entries.clone();
        entries.remove(without);
        assert_eq!(why(&archive(&entries)), Some(Why::Kind), "{without}");
    }
    assert_eq!(
        why(&archive(&[Entry::packed("a.txt", CARD)])),
        Some(Why::Kind)
    );
    assert_eq!(why(b"%PDF-1.7\n"), Some(Why::Kind));
    assert_eq!(why(b""), Some(Why::Kind));
}

/// On the stack of a thread of the gateway.
#[test]
fn a_deep_or_wide_part_is_refused_without_a_crash() {
    let deep = |many: usize| format!("{}{}", "<a>".repeat(many), "</a>".repeat(many));
    let wide = |many: usize| {
        let names: String = (0..many).map(|i| format!(" a{i}=\"\"")).collect();
        format!("<a{names}/>")
    };
    // Each element around the others binds its own prefixes, and each of them gets them all.
    let bound = |one: &str| {
        let names: String = (0..4000).map(|i| format!(" xmlns:a{i}=\"{i}\"")).collect();
        format!("<a{names}>{}</a>", one.repeat(10_000))
    };
    let read = move || {
        let of = |xml: String| {
            let doc = Doc::of("").with("customXml/item1.xml", "application/xml", xml);
            why(&doc.bytes())
        };
        assert_eq!(of(deep(256)), None);
        assert_eq!(of(deep(257)), Some(Why::TooLarge));
        assert_eq!(of(deep(900_000)), Some(Why::TooLarge));
        assert_eq!(of(wide(1000)), None);
        assert_eq!(of(wide(100_000)), Some(Why::TooLarge));
        assert_eq!(of(bound("<b xmlns:c=\"c\"/>")), Some(Why::TooLarge));
        // And each name is looked up among all that are bound.
        assert_eq!(of(bound("<b/>")), None);
        assert_eq!(of(bound(&"<a1:b/>".repeat(20))), Some(Why::TooLarge));
        // What is quoted or in a comment opens nothing.
        assert_eq!(
            of(format!(
                "<a b='{}'><!--{}--></a>",
                ">".repeat(900),
                "<a>".repeat(900)
            )),
            None
        );
    };
    let small = std::thread::Builder::new().stack_size(2 << 20);
    small.spawn(read).unwrap().join().unwrap();
}
