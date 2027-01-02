//! What is read of a PDF. Each file is written here, and each trap in it is the only one.
use crate::made::{archive, holds, outcome, texts, why, Entry, CARD};
use crate::made_pdf::*;
use tokenfuse_filetext::{read, Kind, Left, Limits, Outcome, Pictures, Why};

const QUARTERS: [&str; 4] = ["4111", "1111", "1111", "1111"];

fn a_card() -> Pdf {
    Pdf::of(shown(CARD))
}

fn assert_found(what: &str, file: &Pdf) {
    for bytes in [file.bytes(), file.packed()] {
        match outcome(&bytes) {
            Outcome::Read { texts, .. } => assert!(holds(&texts, CARD), "{what}: {texts:?}"),
            Outcome::Unread(why) => panic!("{what}: {why:?}"),
        }
    }
}

fn assert_unread(what: &str, file: &Pdf, because: Why) {
    assert_eq!(why(&file.bytes()), Some(because), "{what}");
}

fn pictures(file: &Pdf) -> Pictures {
    match outcome(&file.bytes()) {
        Outcome::Read { pictures, .. } => pictures,
        Outcome::Unread(why) => panic!("not read: {why:?}"),
    }
}

fn instead(bytes: &[u8], of: &str, with: &str) -> Vec<u8> {
    let at = bytes.windows(of.len()).position(|few| few == of.as_bytes());
    let at = at.expect("what is changed stands there");
    [&bytes[..at], with.as_bytes(), &bytes[at + of.len()..]].concat()
}

#[test]
fn a_clean_pdf_is_read() {
    let file = Pdf::drawing(stream(
        "/Filter/FlateDecode",
        flated(shown("A clean letter.")),
    ));
    for bytes in [file.bytes(), file.packed()] {
        let Outcome::Read {
            kind,
            texts,
            pictures,
        } = outcome(&bytes)
        else {
            panic!("{:?}", outcome(&bytes));
        };
        assert_eq!((kind, pictures), (Kind::Pdf, Pictures::None));
        assert!(
            texts.iter().any(|t| t.contains("A clean letter.")),
            "{texts:?}"
        );
        assert!(!holds(&texts, CARD));
    }
}

/// As ReportLab writes one: every byte can be printed, and no letter of the file is one of
/// the text.
#[test]
fn a_pdf_of_printable_bytes_is_read() {
    let packed = in_letters(&flated(shown(CARD)));
    let file = Pdf::drawing(stream("/Filter[/ASCII85Decode/FlateDecode]", packed));
    assert_found("letters", &file);
}

#[test]
fn a_number_split_by_kerning_is_one() {
    let [a, b, c, d] = QUARTERS;
    for content in [
        format!("BT /F1 12 Tf 72 700 Td [({a})-20({b})35({c})-120({d})] TJ ET"),
        format!("BT /F1 12 Tf 72 700 Td ({a}) Tj ({b}) Tj /F1 12 Tf ({c}) Tj 1 g ({d}) Tj ET"),
        // Letters that stand apart are written so as well.
        format!("BT /F1 12 Tf 3 Tc 72 700 Td ({CARD}) Tj ET"),
    ] {
        let texts = texts(&Pdf::of(&content).bytes());
        assert!(
            texts.iter().any(|t| t.contains(CARD)),
            "{content}: {texts:?}"
        );
    }
}

/// Each letter in its place, in the order they are read or in another, and upright or not.
#[test]
fn a_number_placed_letter_by_letter_is_one() {
    let one = |i: usize, digit: char, matrix: &str| {
        let along = i as f64 * 12.0 * 0.556;
        let (x, y) = if matrix == "1 0 0 1" {
            (72.0 + along, 700.0)
        } else {
            (300.0, 72.0 + along)
        };
        format!("BT /F1 12 Tf {matrix} {x:.3} {y:.3} Tm ({digit}) Tj ET\n")
    };
    for matrix in ["1 0 0 1", "0 1 -1 0"] {
        let written: Vec<String> = CARD
            .chars()
            .enumerate()
            .map(|(i, c)| one(i, c, matrix))
            .collect();
        let mut other = written.clone();
        other.rotate_left(5);
        other.swap(2, 9);
        for content in [written.concat(), other.concat()] {
            let texts = texts(&Pdf::of(&content).bytes());
            assert!(
                texts.iter().any(|t| t.contains(CARD)),
                "{content}: {texts:?}"
            );
        }
    }
}

/// Drawn twice, a hair apart, so that it looks bold.
#[test]
fn a_number_drawn_twice_is_one() {
    let mut content = String::new();
    for (i, digit) in CARD.chars().enumerate() {
        for more in [0.0, 0.3] {
            let x = 72.0 + more + i as f64 * 12.0 * 0.556;
            content += &format!("BT /F1 12 Tf {x:.3} 700 Td ({digit}) Tj ET\n");
        }
    }
    let texts = texts(&Pdf::of(&content).bytes());
    assert!(texts.iter().any(|t| t.contains(CARD)), "{texts:?}");
}

#[test]
fn two_neighbours_do_not_become_one() {
    for content in [
        // Two cells of a row, two lines, and two lines by the older operators.
        "BT /F1 12 Tf 72 700 Td (41111111) Tj 120 0 Td (11111111) Tj ET",
        "BT /F1 12 Tf 72 700 Td (41111111) Tj 0 -14 Td (11111111) Tj ET",
        "BT /F1 12 Tf 14 TL 72 700 Td (41111111) Tj (11111111) ' ET",
        "BT /F1 12 Tf 72 700 Td [(41111111)-4000(11111111)] TJ ET",
        "BT /F1 12 Tf 72 700 Td (41111111) Tj ET BT /F1 12 Tf 72 600 Td (11111111) Tj ET",
    ] {
        let texts = texts(&Pdf::of(content).bytes());
        assert!(texts.iter().any(|t| t.contains("41111111")), "{texts:?}");
        assert!(!holds(&texts, CARD), "{content}: {texts:?}");
    }
}

#[test]
fn a_number_in_hex_or_octal_is_read() {
    let hex: String = CARD.bytes().map(|b| format!("{b:02x}")).collect();
    let octal: String = CARD.bytes().map(|b| format!("\\{b:03o}")).collect();
    for written in [
        format!("<{hex}>"),
        format!("({octal})"),
        format!("({})", "4111\\\n111111111111"),
    ] {
        let file = Pdf::of(format!("BT /F1 12 Tf 72 700 Td {written} Tj ET"));
        assert_found(&written, &file);
    }
}

#[test]
fn a_page_in_parts_is_one() {
    let parts = |a: &str, b: &str| {
        a_card()
            .with(4, "[8 0 R 9 0 R]")
            .with(8, stream("", a))
            .with(9, stream("", b))
    };
    assert_found(
        "parts",
        &parts("BT /F1 12 Tf 72 700 Td (41111111) Tj", "(11111111) Tj ET"),
    );
    // Readers join the parts with something between them or with nothing.
    let cut = parts("BT /F1 12 Tf 72 700 Td (41111111", "11111111) Tj ET");
    assert_unread("cut", &cut, Why::Content);
}

#[test]
fn hidden_text_is_read() {
    for before in [
        "3 Tr",
        "1 g",
        "0 0 0 rg",
        "0.01 0 0 0.01 9000 9000 Tm",
        "0 0 0 0 0 0 Tm",
        "/OC /off BDC",
    ] {
        let after = if before.ends_with("BDC") { "EMC" } else { "" };
        assert_found(
            before,
            &Pdf::of(format!("BT /F1 12 Tf {before} ({CARD}) Tj {after} ET")),
        );
    }
    assert_found(
        "clipped",
        &Pdf::of(format!("q 0 0 1 1 re W n {} Q", shown(CARD))),
    );
}

#[test]
fn text_outside_the_pages_is_read() {
    let clean = || Pdf::of(shown("A letter."));
    let wide: String = CARD.bytes().map(|b| format!("00{b:02X}")).collect();
    let note = |says: &str| {
        clean().page("", "/Annots[8 0 R]").with(
            8,
            format!("<</Type/Annot/Subtype/Text/Rect[0 0 9 9]{says}>>"),
        )
    };
    let meta = format!("<?xpacket begin='' id='a'?><x:xmpmeta xmlns:x='adobe:ns:meta/'><a>4111<b/>&#49;111</a><a>{CARD}</a></x:xmpmeta><?xpacket end='w'?>");
    for (what, file) in [
        ("a note", note(&format!("/Contents({CARD})"))),
        ("in UTF-16", note(&format!("/Contents<FEFF{wide}>"))),
        ("a field", note(&format!("/FT/Tx/T(a)/V({CARD})"))),
        (
            "a link",
            note(&format!("/A<</S/URI/URI(http://a.example/{CARD})>>")),
        ),
        (
            "a property",
            clean()
                .with(8, format!("<</Title({CARD})>>"))
                .trailing("/Info 8 0 R"),
        ),
        ("a name", clean().with(8, format!("<</K/A{CARD}>>"))),
        ("a key", clean().with(8, format!("<</A{CARD} 1>>"))),
        (
            "the trailer",
            clean().trailing(&format!("/Info<</Title({CARD})>>")),
        ),
        (
            "metadata",
            clean()
                .with(1, "<</Type/Catalog/Pages 2 0 R/Metadata 8 0 R>>")
                .with(8, stream("/Type/Metadata/Subtype/XML", meta)),
        ),
        (
            "another text",
            Pdf::of(format!(
                "/Span<</ActualText({CARD})>> BDC {} EMC",
                shown("x")
            )),
        ),
        (
            "a comment in a page",
            Pdf::of(format!("% {CARD}\n{}", shown("x"))),
        ),
    ] {
        assert_found(what, &file);
    }
    let bytes = clean().bytes();
    let bytes = instead(&bytes, "%%EOF", &format!("% {CARD}\n%%EOF"));
    assert_eq!(why(&bytes), Some(Why::Layout));
    // A comment before the objects, as Ghostscript writes how it was called.
    let (body, _) = clean().body();
    let mut out = body[..15].to_vec();
    out.extend(format!("%%Invocation: {CARD}\n").bytes());
    let more = out.len() - 15;
    out.extend(&body[15..]);
    let at = clean()
        .body()
        .1
        .into_iter()
        .map(|(n, at)| (n, at + more))
        .collect();
    finish(&mut out, &at, "/Root 1 0 R");
    assert!(holds(&texts(&out), CARD));
}

/// What is said of a passage stands for the letters it is drawn with, for some readers.
#[test]
fn a_number_half_of_which_is_said_is_one() {
    for tag in ["/Span<</ActualText(1111)>> BDC", "/Span /P0 BDC"] {
        let content =
            format!("BT /F1 12 Tf 72 700 Td (41111111) Tj {tag} (ab) Tj (cd) Tj EMC (1111) Tj ET");
        let file = Pdf::of(content)
            .page("/Properties<</P0 8 0 R>>", "")
            .with(8, "<</ActualText(1111)>>");
        assert_found(tag, &file);
    }
}

#[test]
fn text_in_a_form_a_pattern_and_an_appearance_is_read() {
    let own = "/Resources<</Font<</F1 5 0 R>>>>";
    let form = stream(
        &format!("/Type/XObject/Subtype/Form/BBox[0 0 9 9]{own}"),
        shown(CARD),
    );
    let bare = stream("/Subtype/Form/BBox[0 0 9 9]", shown(CARD));
    let tile = stream(
        &format!("/PatternType 1/PaintType 1/TilingType 1/BBox[0 0 9 9]/XStep 9/YStep 9{own}"),
        shown(CARD),
    );
    let clean = |draws: &str| Pdf::of(format!("{draws} {}", shown("A letter.")));
    for (what, file) in [
        (
            "a form",
            clean("/X0 Do")
                .page("/XObject<</X0 8 0 R>>", "")
                .with(8, &form),
        ),
        (
            "a form that is not drawn",
            clean("").page("/XObject<</X0 8 0 R>>", "").with(8, &form),
        ),
        // Without resources of its own it has those of the page.
        (
            "a bare form",
            clean("/X0 Do")
                .page("/XObject<</X0 8 0 R>>", "")
                .with(8, &bare),
        ),
        (
            "a pattern",
            clean("").page("/Pattern<</P0 8 0 R>>", "").with(8, tile),
        ),
        (
            "an appearance",
            clean("")
                .page("", "/Annots[<</Subtype/Widget/AP<</N 8 0 R>>>>]")
                .with(8, &form),
        ),
        (
            "a mask",
            clean("")
                .page("/ExtGState<</G0<</SMask<</S/Luminosity/G 8 0 R>>>>>>", "")
                .with(8, &form),
        ),
    ] {
        assert_found(what, &file);
    }
    let alone = clean("").page("/XObject<</X0 8 0 R>>", "").with(8, &bare);
    assert_unread("a bare form that is not drawn", &alone, Why::Font);
}

/// A form is drawn where it stands, so a number may be half in it.
#[test]
fn a_number_half_in_a_form_is_one() {
    let half = stream(
        "/Subtype/Form/BBox[0 0 99 99]/Matrix[1 0 0 1 2 0]",
        "BT /F1 12 Tf 98 0 Td (11111111) Tj ET",
    );
    let content = "BT /F1 12 Tf 99.94 700 Td (41111111) Tj ET q 1 0 0 1 53.3 700 cm /X0 Do Q";
    let file = Pdf::of(content)
        .page("/XObject<</X0 8 0 R>>", "")
        .with(8, half);
    assert_found("half", &file);
}

#[test]
fn an_older_version_of_an_object_is_not_read() {
    for (old, new) in [(CARD, "A letter."), ("A letter.", CARD)] {
        let file = Pdf::of(shown(old));
        let mut bytes = file.bytes();
        let before = bytes.windows(5).position(|few| few == b"xref\n").unwrap();
        let at = bytes.len();
        bytes.extend(b"4 0 obj\n");
        bytes.extend(stream("", shown(new)));
        let table = bytes.len() + 8;
        bytes.extend(format!("\nendobj\nxref\n4 1\n{at:010} 00000 n \ntrailer\n<</Size 6/Root 1 0 R/Prev {before}>>\nstartxref\n{table}\n%%EOF\n").bytes());
        assert_eq!(why(&bytes), Some(Why::Revised), "{new}");
    }
    // One that is taken away.
    let mut bytes = a_card().bytes();
    let before = bytes.windows(5).position(|few| few == b"xref\n").unwrap();
    let table = bytes.len();
    bytes.extend(format!("xref\n4 1\n0000000000 00001 f \ntrailer\n<</Size 6/Root 1 0 R/Prev {before}>>\nstartxref\n{table}\n%%EOF\n").bytes());
    assert_eq!(why(&bytes), Some(Why::Revised));
}

/// A file whose first page stands first has two tables, and repeats nothing.
#[test]
fn a_file_with_two_tables_is_read() {
    let file = a_card();
    let (body, at) = file.body();
    let first = 15;
    let head = |second: usize| {
        let mut rows = String::new();
        for number in 4..6 {
            rows += &format!("{:010} 00000 n \n", at[&number] + 400);
        }
        let all = format!("xref\n4 2\n{rows}trailer\n<</Size 6/Root 1 0 R/Prev {second:010}>>\nstartxref\n0\n%%EOF\n");
        format!("{all}%{}\n", " ".repeat(400 - 2 - all.len()))
    };
    let second = body.len() + 400;
    let mut out = body[..first].to_vec();
    out.extend(head(second).bytes());
    out.extend(&body[first..]);
    out.extend(b"xref\n0 4\n0000000000 65535 f \n");
    for number in 1..4 {
        out.extend(format!("{:010} 00000 n \n", at[&number] + 400).bytes());
    }
    out.extend(format!("trailer\n<</Size 4>>\nstartxref\n{first}\n%%EOF\n").bytes());
    assert!(holds(&texts(&out), CARD));
}

/// As Word saves one: a second table that names nothing, and a stream with the objects that
/// the first one calls free.
#[test]
fn a_file_with_a_table_beside_its_table_is_read() {
    let file = a_card().with(8, "<</Title(a)>>");
    let (mut out, mut at) = file.body();
    let hidden = at.remove(&8).unwrap();
    let stream_at = out.len();
    let rows = [
        1,
        (hidden >> 8) as u8,
        hidden as u8,
        1,
        (stream_at >> 8) as u8,
        stream_at as u8,
    ];
    out.extend(b"9 0 obj\n");
    out.extend(stream(
        "/Type/XRef/Size 10/W[1 2 0]/Index[8 2]/Root 1 0 R",
        rows,
    ));
    out.extend(b"\nendobj\n");
    let first = out.len();
    at.insert(7, 0);
    at.remove(&7);
    finish(&mut out, &at, "/Root 1 0 R");
    let table = out.len();
    out.extend(format!("xref\n0 0\ntrailer\n<</Size 10/Root 1 0 R/Prev {first}/XRefStm {stream_at}>>\nstartxref\n{table}\n%%EOF").bytes());
    assert!(holds(&texts(&out), CARD));
}

#[test]
fn an_object_the_table_does_not_name_is_not_read() {
    let file = a_card().with(8, "<</Title(a)>>");
    let whole = file.bytes();
    let (_, at) = file.body();
    let row = |at: usize| format!("{at:010} 00000 n");
    let free = "0000000000 00000 f";
    for (what, bytes) in [
        ("not named", instead(&whole, &row(at[&8]), free)),
        ("elsewhere", instead(&whole, &row(at[&8]), &row(at[&8] + 1))),
        ("another", instead(&whole, &row(at[&8]), &row(at[&5]))),
        (
            "another generation",
            instead(&whole, &row(at[&8]), &format!("{:010} 00001 n", at[&8])),
        ),
        ("twice", instead(&whole, "8 0 obj", "5 0 obj")),
        ("past the size", instead(&whole, "/Size 9", "/Size 5")),
    ] {
        assert_eq!(why(&bytes), Some(Why::Layout), "{what}");
    }
    let dangling = a_card().with(8, "<</A 5 1 R>>");
    assert_unread("a reference to another generation", &dangling, Why::Layout);
}

#[test]
fn bytes_that_belong_to_nothing_are_not_read() {
    let whole = a_card().bytes();
    assert_eq!(why(&whole), None);
    let zip = archive(&[Entry::stored("a.txt", CARD)]);
    for (what, bytes) in [
        (
            "between",
            instead(&whole, "endobj\n2 0", "endobj\nxyz\n2 0"),
        ),
        ("after", [&whole[..], CARD.as_bytes()].concat()),
        ("an archive after", [&whole[..], &zip].concat()),
        ("no end", whole[..whole.len() - 6].to_vec()),
        (
            "in an object",
            instead(&whole, "/Count 1>>\nendobj", "/Count 1>>\n4111\nendobj"),
        ),
        (
            "a key twice",
            instead(&whole, "/Count 1", "/Count 1/Count 1"),
        ),
        (
            "two heads",
            instead(&whole, "endobj\n2 0", "endobj\n%PDF-1.4\n2 0"),
        ),
    ] {
        assert_eq!(why(&bytes), Some(Why::Layout), "{what}");
    }
    let before = [b"\n", &whole[..]].concat();
    assert_eq!(why(&before), Some(Why::Kind));
}

/// An archive is found from its end, and by some readers from any place. A comment is a
/// place for one, and so is a stream that is not packed.
#[test]
fn a_file_that_is_an_archive_too_is_not_read() {
    let zip = archive(&[Entry::stored("a.txt", "A letter.")]);
    let in_a_stream = Pdf::drawing(stream("", [b"%", &zip[..], b"\n"].concat()));
    assert_unread("a stream", &in_a_stream, Why::Archive);
    let whole = a_card().bytes();
    let (body, at) = a_card().body();
    for entry in [&zip[..], &zip[..40]] {
        let mut out = body.clone();
        out.extend([b"%", entry, b"\n"].concat());
        finish(&mut out, &at, "/Root 1 0 R");
        assert_eq!(why(&out), Some(Why::Archive));
    }
    // Two letters of a name are no archive.
    assert_eq!(why(&instead(&whole, "endobj\n2 0", "endobj\n2 0")), None);
}

#[test]
fn a_stream_of_another_length_is_not_read() {
    let says = |length: usize| {
        let content = shown(CARD);
        format!("<</Length {length}>>\nstream\n{content}\nendstream")
    };
    let right = shown(CARD).len();
    let of = |length| Pdf::drawing(says(length).into_bytes());
    assert_found("right", &of(right));
    for length in [0, right - 3, right + 3, 1 << 20] {
        assert_unread(&format!("{length}"), &of(length), Why::Layout);
    }
    // Who looks for the end of a stream finds another one.
    let two = Pdf::of(format!("% endstream endobj\n{}", shown(CARD)));
    assert_unread("two ends", &two, Why::Layout);
    let later = format!("<</Length 8 0 R>>\nstream\n{}\nendstream", shown(CARD));
    let later = Pdf::drawing(later.into_bytes()).with(8, right.to_string());
    assert!(holds(&texts(&later.bytes()), CARD));
}

#[test]
fn objects_in_a_stream_are_read() {
    let file = a_card()
        .with(8, format!("<</Title({CARD})>>"))
        .with(4, stream("", shown("a")));
    let bytes = file.packed();
    assert!(holds(&texts(&bytes), CARD));
    // The table gives each its place in the stream.
    let says = |rows: [u8; 8]| {
        let pack = stream("/Type/ObjStm/N 2/First 8", "8 0 9 2 1 2 ");
        let file = a_card().with(7, pack);
        let (mut out, mut at) = file.body();
        at.insert(10, out.len());
        let mut all = Vec::new();
        for number in 0..8 {
            let at = at.get(&number).copied().unwrap_or(0);
            all.extend([u8::from(at > 0), (at >> 8) as u8, at as u8, 0]);
        }
        all.extend(rows);
        let table = at[&10];
        all.extend([1, (table >> 8) as u8, table as u8, 0]);
        out.extend(b"10 0 obj\n");
        out.extend(stream("/Type/XRef/Size 11/W[1 2 1]/Root 1 0 R", all));
        out.extend(format!("\nendobj\nstartxref\n{table}\n%%EOF\n").bytes());
        why(&out)
    };
    assert_eq!(says([2, 0, 7, 0, 2, 0, 7, 1]), None);
    assert_eq!(says([2, 0, 7, 1, 2, 0, 7, 0]), Some(Why::Layout));
    assert_eq!(says([2, 0, 7, 0, 0, 0, 0, 0]), Some(Why::Layout));
    assert_eq!(says([2, 0, 7, 0, 2, 0, 5, 1]), Some(Why::Layout));
}

#[test]
fn a_chain_of_filters_is_read_and_an_unknown_one_is_not() {
    let text = shown(CARD);
    let hex = |bytes: &[u8]| {
        let digits: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
        format!("{digits}>").into_bytes()
    };
    let file =
        |filter: &str, bytes: Vec<u8>| Pdf::drawing(stream(&format!("/Filter{filter}"), bytes));
    assert_found(
        "letters",
        &file("/ASCII85Decode", in_letters(text.as_bytes())),
    );
    assert_found("hex", &file("[/ASCIIHexDecode]", hex(text.as_bytes())));
    let three = hex(&in_letters(&flated(&text)));
    assert_found(
        "three",
        &file("[/ASCIIHexDecode/ASCII85Decode/FlateDecode]", three),
    );
    // A line may end between a stream and its end.
    let line = [flated(&text), b"\r\n".to_vec()].concat();
    assert_found("a line more", &file("/FlateDecode", line));
    let cut = flated(&text);
    let cut = cut[..cut.len() - 5].to_vec();
    for (what, filter, bytes) in [
        ("unknown", "/Mine", text.clone().into_bytes()),
        ("another", "/Crypt", text.clone().into_bytes()),
        (
            "more",
            "/FlateDecode",
            [flated(&text), b"(4111)".to_vec()].concat(),
        ),
        ("cut", "/FlateDecode", cut),
        ("no end", "/ASCII85Decode", b"9jqo^".to_vec()),
        ("no letters", "/ASCII85Decode", b"9j\x80o^~>".to_vec()),
        ("after the end", "/ASCIIHexDecode", b"41>41".to_vec()),
        ("a picture", "/DCTDecode", b"\xff\xd8\xff".to_vec()),
    ] {
        assert_unread(what, &file(filter, bytes), Why::Filter);
    }
}

#[test]
fn a_font_without_a_table_is_read_when_its_letters_are_named() {
    let named = "/Differences[48/zero/one 50/two.alt/uni0033/u0034]";
    let code = |digits: &str| Pdf::of(shown(digits));
    let font = |says: &str| format!("<</Type/Font/Subtype/Type1/BaseFont/{says}>>");
    let embedded = "AAAAAA+A/FontDescriptor<</Flags 4/FontFile2 8 0 R>>";
    for (what, file) in [
        ("standard", a_card().with(5, font("Times-Roman"))),
        (
            "of a Mac",
            a_card()
                .with(5, font(&format!("{embedded}/Encoding/MacRomanEncoding")))
                .with(8, stream("", "a")),
        ),
        (
            "named",
            code("4111111111111111").with(
                5,
                font(&format!(
                    "A/Encoding<</BaseEncoding/WinAnsiEncoding{named}>>"
                )),
            ),
        ),
        // Its codes are not those of its letters.
        (
            "moved",
            code("ABBBBBBBBBBBBBBB").with(5, font("A/Encoding<</Differences[65/four/one]>>")),
        ),
    ] {
        assert_found(what, &file);
    }
    for (what, says) in [
        (
            "a name of nothing",
            "A/Encoding<</Differences[48/g16/g17/g18/g19/g20]>>".to_string(),
        ),
        ("no encoding", embedded.to_string()),
        (
            "a symbol",
            "Symbol/Encoding<</BaseEncoding/MacExpertEncoding>>".to_string(),
        ),
    ] {
        let file = a_card().with(5, font(&says)).with(8, stream("", "a"));
        // 8 is no font where nothing says that it is one.
        let file = if says.contains("8 0 R") {
            file
        } else {
            file.with(8, "1")
        };
        assert_unread(what, &file, Why::Font);
    }
    // What is not shown is not asked for.
    let file = code("A").with(
        5,
        font("A/Encoding<</BaseEncoding/WinAnsiEncoding/Differences[48/g16]>>"),
    );
    assert_eq!(why(&file.bytes()), None);
}

/// As TeX writes one: the names of the letters stand in the font itself.
#[test]
fn a_font_that_names_its_letters_itself_is_read() {
    let program = |names: &str| {
        let clear = format!("%!PS-AdobeFont-1.0: A 1\n11 dict begin\n/FontName /A def\n/Encoding {names} def\ncurrentfile eexec\n");
        let says = format!("/Length1 {}/Length2 4/Length3 0", clear.len());
        stream(&says, [clear.as_bytes(), b"\xff\0\xfe\x01"].concat())
    };
    let file = |names: &str| {
        Pdf::of(shown("ABBBBBBBBBBBBBBB"))
            .with(5, "<</Type/Font/Subtype/Type1/BaseFont/AAAAAA+A/FontDescriptor<</Flags 4/FontFile 8 0 R>>>>")
            .with(8, program(names))
    };
    let empty = "256 array\n0 1 255 {1 index exch /.notdef put} for\n";
    assert_found(
        "named",
        &file(&format!(
            "{empty}dup 65 /four put\ndup 66 /one put\nreadonly"
        )),
    );
    assert_unread(
        "not all",
        &file(&format!("{empty}dup 65 /four put\nreadonly")),
        Why::Font,
    );
    assert_unread(
        "by a rule",
        &file(&format!("{empty}65 /four exch put\nreadonly")),
        Why::Font,
    );
    let standard = Pdf {
        ..file("StandardEncoding").with(4, stream("", shown(CARD)))
    };
    assert_found("standard", &standard);
}

#[test]
fn a_two_byte_font_is_read_by_its_table() {
    let codes: String = CARD.bytes().map(|b| format!("{:04X}", b - 48)).collect();
    let content = format!("BT /F1 12 Tf 72 700 Td <{codes}> Tj ET");
    let file = |encoding: &str, table: Option<&str>| wide(Pdf::of(&content), encoding, table);
    for (what, inside) in [
        (
            "one by one",
            "2 beginbfchar\n<0001> <0031>\n<0004> <0034>\nendbfchar",
        ),
        (
            "a range",
            "1 beginbfrange\n<0000> <0009> <0030>\nendbfrange",
        ),
        (
            "a list",
            "1 beginbfrange\n<0001> <0004> [<0031> <0032> <0033> <0034>]\nendbfrange",
        ),
    ] {
        for encoding in ["Identity-H", "Identity-V"] {
            assert_found(what, &file(encoding, Some(&table(2, inside))));
        }
    }
    let all = table(2, "1 beginbfrange\n<0000> <0009> <0030>\nendbfrange");
    assert_unread("no table", &file("Identity-H", None), Why::Font);
    assert_unread("another", &file("90ms-RKSJ-H", Some(&all)), Why::Font);
    let odd = wide(
        Pdf::of("BT /F1 12 Tf <000100> Tj ET"),
        "Identity-H",
        Some(&all),
    );
    assert_unread("odd", &odd, Why::Font);
}

#[test]
fn a_table_of_letters_that_names_no_letter_is_not_read() {
    let file = |inside: &str| {
        let codes = "BT /F1 12 Tf 72 700 Td <00010002> Tj ET";
        wide(Pdf::of(codes), "Identity-H", Some(&table(2, inside)))
    };
    let of = |to: &str| format!("2 beginbfchar\n<0001> <0031>\n<0002> {to}\nendbfchar");
    assert_eq!(why(&file(&of("<0032>")).bytes()), None);
    assert_eq!(why(&file(&of("<00660069>")).bytes()), None);
    for (what, inside) in [
        ("private", of("<E001>")),
        ("no letter", of("<FFFD>")),
        ("empty", of("<>")),
        ("a control", of("<0001>")),
        ("half a letter", of("<D800>")),
        ("a name", of("/two")),
        (
            "not there",
            "1 beginbfchar\n<0001> <0031>\nendbfchar".to_string(),
        ),
        (
            "two letters for one",
            format!("{}\n1 beginbfchar\n<0002> <0033>\nendbfchar", of("<0032>")),
        ),
        (
            "another length",
            "1 beginbfrange\n<01> <02> <0031>\nendbfrange".to_string(),
        ),
        (
            "of another table",
            format!("/Other usecmap\n{}", of("<0032>")),
        ),
        (
            "backwards",
            "1 beginbfrange\n<0009> <0001> <0031>\nendbfrange".to_string(),
        ),
    ] {
        assert_unread(what, &file(&inside), Why::Font);
    }
}

/// Some readers go by the names of the letters and some by the table. Each reading is given.
#[test]
fn a_table_against_the_names_is_read_both_ways() {
    let said = |digits: &str, letters: &str| {
        let mut inside = String::new();
        for (code, letter) in digits.bytes().zip(letters.bytes()) {
            inside += &format!("<{code:02X}> <{letter:04X}>\n");
        }
        let table = table(1, &format!("2 beginbfchar\n{inside}endbfchar"));
        let shown = format!(
            "BT /F1 12 Tf 72 700 Td ({}) Tj ET",
            CARD.replace('4', &digits[..1]).replace('1', &digits[1..])
        );
        Pdf::of(shown)
            .with(5, "<</Type/Font/Subtype/TrueType/BaseFont/A/Encoding/WinAnsiEncoding/ToUnicode 6 0 R>>")
            .with(6, stream("", table))
    };
    assert_found("by the table", &said("ab", "41"));
    assert_found("by the names", &said("41", "ab"));
}

/// The letters of such a font are drawings, and it names them as any other does.
#[test]
fn a_font_of_drawings_is_read_when_its_letters_are_named() {
    let font = |says: &str| {
        a_card()
            .with(5, format!("<</Type/Font/Subtype/Type3/FontBBox[0 0 1 1]/FontMatrix[1 0 0 1 0 0]/FirstChar 49/LastChar 52/Widths[1 1 1 1]/CharProcs<</a 8 0 R/b 8 0 R>>{says}>>"))
            .with(8, stream("", "1 0 0 0 1 1 d1 0 0 1 1 re f"))
    };
    assert_found("named", &font("/Encoding<</Differences[49/one 52/four]>>"));
    assert_unread(
        "not named",
        &font("/Encoding<</Differences[49/a 52/b]>>"),
        Why::Font,
    );
    // And a drawing may hold a text of its own.
    let inside = stream("", format!("1 0 d0 {}", shown(CARD)));
    let file = Pdf::of(shown("1"))
        .with(5, "<</Type/Font/Subtype/Type3/FontMatrix[1 0 0 1 0 0]/CharProcs<</a 8 0 R>>/Resources<</Font<</F1 7 0 R>>>>/Encoding<</Differences[49/one]>>>>")
        .with(7, "<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>")
        .with(8, inside);
    assert_found("inside", &file);
}

#[test]
fn a_stream_with_no_role_is_not_read() {
    for (what, file) in [
        ("nothing leads to it", a_card().with(8, stream("", CARD))),
        (
            "of an unknown use",
            a_card().with(8, stream("", CARD)).page("", "/Mine 8 0 R"),
        ),
        (
            "no kind",
            a_card()
                .with(8, stream("", CARD))
                .page("/XObject<</X0 8 0 R>>", ""),
        ),
        (
            "an attachment",
            a_card()
                .with(8, stream("/Type/EmbeddedFile", CARD))
                .page("", "/AF<</EF<</F 8 0 R>>>>"),
        ),
        (
            "a script",
            a_card().with(8, "<</S/JavaScript/JS(app.alert)>>"),
        ),
        ("a form of its own", a_card().with(8, "<</XFA(a)>>")),
        (
            "bytes elsewhere",
            a_card().with(4, stream("/F(a.txt)", shown(CARD))),
        ),
    ] {
        assert_unread(what, &file, Why::Part);
    }
    // What is drawn is read whatever else it is.
    let both = a_card().with(8, "<</FontFile2 4 0 R>>");
    assert_found("a font too", &both);
}

#[test]
fn a_page_called_an_image_is_read_as_a_page() {
    let says = "/Type/XObject/Subtype/Image/Width 1/Height 1";
    let file = Pdf::drawing(stream(says, shown(CARD)));
    assert_found("called an image", &file);
}

#[test]
fn what_draws_a_page_in_an_unknown_way_is_not_read() {
    for content in [
        "BI /W 1 /H 1 ID \x01 EI (4111) Tj".to_string(),
        format!("{} xyz", shown(CARD)),
        format!("{} >>", shown(CARD)),
        "BT /F1 12 Tf 12 Tj ET".to_string(),
        "BT /F1 12 Tf (4111 Tj ET".to_string(),
        "/X9 Do".to_string(),
    ] {
        assert_unread(&content, &Pdf::of(&content), Why::Content);
    }
    for content in ["BT (4111) Tj ET", "BT /F9 12 Tf (4111) Tj ET"] {
        assert_unread(content, &Pdf::of(content), Why::Font);
    }
}

#[test]
fn a_picture_and_a_curve_are_pictures() {
    let image = stream(
        "/Subtype/Image/Width 1/Height 1/Filter/DCTDecode",
        b"\xff\xd8\xff",
    );
    let with_image = |content: &str| {
        Pdf::of(content)
            .page("/XObject<</I0 8 0 R>>", "")
            .with(8, &image)
    };
    let letter = shown("A letter.");
    assert_eq!(
        pictures(&Pdf::of(format!("0 0 9 9 re f 0 0 m 9 9 l S {letter}"))),
        Pictures::None
    );
    assert_eq!(
        pictures(&Pdf::of(format!("0 0 m 1 1 2 2 3 3 c S {letter}"))),
        Pictures::Some
    );
    assert_eq!(
        pictures(&Pdf::of(format!("/S0 sh {letter}"))),
        Pictures::Some
    );
    assert_eq!(
        pictures(&with_image(&format!("/I0 Do {letter}"))),
        Pictures::Some
    );
    // A scan: nothing but what stands beside the page is a text.
    let scan = with_image("/I0 Do")
        .with(9, "<</Title(A scan)>>")
        .trailing("/Info 9 0 R");
    assert_eq!(pictures(&scan), Pictures::Only);
    assert_eq!(pictures(&Pdf::of("")), Pictures::None);
}

#[test]
fn an_encrypted_pdf_is_not_read() {
    for file in [
        a_card().trailing("/Encrypt 8 0 R"),
        a_card().trailing("/Encrypt<</V 1>>"),
    ] {
        let file = file.with(8, "<</Filter/Standard/V 1/R 2/O(a)/U(b)/P -4>>");
        assert_unread("a table", &file, Why::Encrypted);
        assert_eq!(why(&file.packed()), Some(Why::Encrypted));
    }
}

#[test]
fn what_is_deep_or_turns_in_a_circle_ends() {
    let small = std::thread::Builder::new().stack_size(2 << 20);
    let run = small.spawn(|| {
        let deep = "[".repeat(100_000);
        assert_unread("nested", &a_card().with(8, &deep), Why::TooLarge);
        assert_unread("nested in a page", &Pdf::of(&deep), Why::TooLarge);
        let form = stream("/Subtype/Form/Resources<</XObject<</X0 8 0 R>>>>", "/X0 Do");
        let own = Pdf::of("/X0 Do")
            .page("/XObject<</X0 8 0 R>>", "")
            .with(8, form);
        assert_unread("a form in itself", &own, Why::TooLarge);
        let twice = |to: u32| {
            stream(
                &format!("/Subtype/Form/Resources<</XObject<</X0 {to} 0 R>>>>"),
                "/X0 Do ".repeat(40),
            )
        };
        let mut many = Pdf::of("/X0 Do").page("/XObject<</X0 8 0 R>>", "");
        for number in 8..18 {
            many = many.with(number, twice(number + 1));
        }
        let many = many.with(18, stream("/Subtype/Form", "0 0 1 1 re"));
        assert_unread("a form in many", &many, Why::TooLarge);
        let wide_table = table(
            2,
            &"1 beginbfrange\n<0000> <FFFF> <0000>\nendbfrange\n".repeat(99),
        );
        let many = wide(
            Pdf::of("BT /F1 1 Tf <0041> Tj ET"),
            "Identity-H",
            Some(&wide_table),
        );
        assert_unread("a table of many", &many, Why::TooLarge);
        let parent = a_card()
            .with(2, "<</Type/Pages/Kids[3 0 R]/Count 1/Parent 2 0 R>>")
            .with(3, "<</Type/Page/Parent 2 0 R/Contents 4 0 R>>");
        assert!(why(&parent.bytes()).is_some());
        let whole = a_card().bytes();
        let at = whole.windows(5).position(|few| few == b"xref\n").unwrap();
        let round = instead(&whole, "/Root 1 0 R", &format!("/Root 1 0 R/Prev {at}"));
        assert_eq!(why(&round), Some(Why::Layout));
    });
    run.unwrap().join().unwrap();
}

#[test]
fn a_pdf_at_a_limit_is_not_read_in_part() {
    let text = format!("{} {}", "a ".repeat(400), shown(CARD));
    let text = text.replace("a ", "0 g ");
    let file = Pdf::drawing(stream("/Filter/FlateDecode", flated(&text))).bytes();
    let came = |limits: &Limits, left: &mut Left| match read(&file, limits, left) {
        Outcome::Read { texts, .. } => holds(&texts, CARD),
        Outcome::Unread(why) => {
            assert_eq!(why, Why::TooLarge);
            false
        }
    };
    let all = Limits::default();
    let part = |part| Limits {
        part,
        ..all.clone()
    };
    assert!(came(&part(text.len()), &mut Left::default()));
    assert!(!came(&part(text.len() - 1), &mut Left::default()));
    assert!(!came(
        &Limits {
            file: file.len() - 1,
            ..all.clone()
        },
        &mut Left::default()
    ));
    assert!(!came(
        &Limits {
            text: 15,
            ..all.clone()
        },
        &mut Left::default()
    ));
    assert!(!came(
        &Limits {
            nodes: 9,
            ..all.clone()
        },
        &mut Left::default()
    ));
    assert!(!came(
        &all,
        &mut Left {
            parts: text.len() - 1,
            ..Left::default()
        }
    ));
    assert!(!came(
        &all,
        &mut Left {
            texts: 15,
            ..Left::default()
        }
    ));
    assert!(!came(
        &all,
        &mut Left {
            work: text.len() - 1,
            ..Left::default()
        }
    ));
}
