//! What stands in a workbook is found wherever it stands, and as its table shows it.
use crate::made::*;
use tokenfuse_filetext::{read, Kind, Left, Limits, Outcome, Pictures, Why};

/// A cell that leads to a text of the table.
fn text_at(index: usize) -> String {
    format!("<c r=\"A1\" t=\"s\"><v>{index}</v></c>")
}

/// A cell of this style.
fn styled(style: usize, kind: &str, value: &str) -> String {
    format!("<c r=\"A1\" s=\"{style}\" t=\"{kind}\"><v>{value}</v></c>")
}

fn inline(inside: &str) -> String {
    format!("<c r=\"A1\" t=\"inlineStr\"><is>{inside}</is></c>")
}

fn plain() -> Doc {
    Doc::book(&row(&[text_at(0)]), "<si><t>clean</t></si>")
}

/// The table of the one sheet with these formats, one for each style.
fn shown(formats: &[&str], rows: &str, texts: &str) -> Vec<String> {
    let of = |(i, code): (usize, &&str)| {
        format!("<numFmt numFmtId=\"{}\" formatCode=\"{code}\"/>", i + 164)
    };
    let codes: String = formats.iter().enumerate().map(of).collect();
    let styles = (0..formats.len()).map(|i| format!("<xf numFmtId=\"{}\"/>", i + 164));
    let styles: String = styles.collect();
    let looks = format!("<styleSheet xmlns=\"{S}\"><numFmts>{codes}</numFmts><cellStyleXfs><xf numFmtId=\"0\"/></cellStyleXfs><cellXfs>{styles}</cellXfs></styleSheet>");
    let doc = Doc::book(rows, texts).with("xl/styles.xml", "SHEET.styles+xml", looks);
    crate::made::texts(&doc.bytes())
}

#[test]
fn a_workbook_is_read() {
    let rows = [
        row(&[text_at(0), text_at(1)]),
        row(&[cell("1250"), inline("<t>a note</t>")]),
        "<row r=\"3\" hidden=\"1\"><c r=\"A3\"><f>SUM(A1:A2)</f><v>7</v></c></row>".to_string(),
    ];
    let doc = Doc::book(&rows.concat(), "<si><t>Client</t></si><si><t>Jane</t></si>");
    let Outcome::Read {
        kind,
        texts,
        pictures,
    } = outcome(&doc.bytes())
    else {
        panic!("not read: {:?}", why(&doc.bytes()));
    };
    assert_eq!((kind, pictures), (Kind::Sheet, Pictures::None));
    for line in [
        "Client\tJane\t",
        "1250\ta note\t",
        "7\t",
        "SUM(A1:A2)",
        "One",
    ] {
        assert!(has_line(&texts, line), "{line}: {texts:?}");
    }
    let mut template = doc;
    template.main_kind = format!("{OFFICE}spreadsheetml.template.main+xml");
    assert_eq!(why(&template.bytes()), None);
}

#[test]
fn a_number_in_a_workbook_is_found_wherever_it_stands() {
    let whole = format!("<t>{CARD}</t>");
    let runs = "<r><rPr><b/></rPr><t>41111111</t></r><r><t>11111111</t></r>";
    // How a text is read aloud stands within it and does not cut it.
    let aloud = "<r><t>41111111</t></r><rPh sb=\"0\" eb=\"1\"><t>a</t></rPh><r><t>11111111</t></r>";
    for inside in [&whole as &str, runs, aloud] {
        let bytes = Doc::book(&row(&[text_at(0)]), &format!("<si>{inside}</si>")).bytes();
        assert!(has_line(&texts(&bytes), CARD), "{inside}");
        assert!(has_line(&texts(&bytes), &format!("{CARD}\t")), "{inside}");
        let bytes = Doc::book(&row(&[inline(inside)]), "").bytes();
        assert!(has_line(&texts(&bytes), &format!("{CARD}\t")), "{inside}");
    }
    let of_text = |t: &str| format!("<c r=\"A1\" t=\"str\"><f>A2&amp;\"{t}\"</f><v>{t}</v></c>");
    for cells in [cell(CARD), of_text(CARD)] {
        let bytes = Doc::book(&row(&[cells]), "").bytes();
        assert!(has_line(&texts(&bytes), CARD));
    }
    // What is beside the cells of a sheet.
    for beside in [
        format!("<dataValidation><formula1>\"{CARD},1\"</formula1></dataValidation>"),
        format!("<hyperlink ref=\"A1\" display=\"{CARD}\"/>"),
        format!("<oddHeader>&amp;L{CARD}</oddHeader>"),
        "<oddFooter>&amp;C&amp;\"Arial,Bold\"41111111&amp;B&amp;K01+000&amp;I11111111&amp;R&amp;P</oddFooter>".to_string(),
        "<evenHeader>&amp;12 41111111&amp;KFF0000&amp;\"-\"11111111</evenHeader>".to_string(),
    ] {
        let bytes = Doc::book(&format!("</sheetData>{beside}<sheetData>"), "").bytes();
        assert!(holds(&texts(&bytes), CARD), "{beside}");
    }
    let sheet = |inside: &str| format!("<worksheet xmlns=\"{S}\">{inside}</worksheet>");
    let comment = format!(
        "<comments xmlns=\"{S}\"><comment ref=\"A1\"><text>{runs}</text></comment></comments>"
    );
    let c = "http://schemas.openxmlformats.org/drawingml/2006/chart";
    let chart = |cache: &str| {
        format!("<c:chart xmlns:c=\"{c}\" xmlns:a=\"{A}\"><a:p><a:r><a:t>t</a:t></a:r></a:p><c:{cache}><c:pt idx=\"0\"><c:v>{CARD}</c:v></c:pt></c:{cache}></c:chart>")
    };
    let threads = "http://schemas.microsoft.com/office/spreadsheetml/2018/threadedcomments";
    for (name, kind, bytes) in [
        ("xl/worksheets/sheet2.xml", "SHEET.worksheet+xml", sheet(&format!("<sheetPr/>{}", row(&[cell(CARD)])))),
        ("xl/comments1.xml", "SHEET.comments+xml", comment),
        ("xl/threadedComments/a.xml", "application/vnd.ms-excel.threadedcomments+xml", format!("<ThreadedComments xmlns=\"{threads}\"><threadedComment><text>{CARD}</text></threadedComment></ThreadedComments>")),
        ("xl/tables/table1.xml", "SHEET.table+xml", format!("<table xmlns=\"{S}\"><tableColumn name=\"{CARD}\"/></table>")),
        ("xl/charts/chart1.xml", "application/vnd.openxmlformats-officedocument.drawingml.chart+xml", chart("strCache")),
        ("xl/charts/chart2.xml", "application/vnd.openxmlformats-officedocument.drawingml.chart+xml", chart("numCache")),
        ("xl/pivotCache/records1.xml", "SHEET.pivotCacheRecords+xml", format!("<pivotCacheRecords xmlns=\"{S}\"><r><n v=\"{CARD}\"/></r></pivotCacheRecords>")),
        ("xl/pivotCache/definition1.xml", "SHEET.pivotCacheDefinition+xml", format!("<pivotCacheDefinition xmlns=\"{S}\"><sharedItems><s v=\"{CARD}\"/></sharedItems></pivotCacheDefinition>")),
        ("xl/externalLinks/a.xml", "SHEET.externalLink+xml", format!("<externalLink xmlns=\"{S}\"><sheetData><row><cell r=\"A1\"><v>{CARD}</v></cell></row></sheetData></externalLink>")),
        ("xl/connections.xml", "SHEET.connections+xml", format!("<connections xmlns=\"{S}\"><connection connectionString=\"Pwd={CARD}\"/></connections>")),
        ("xl/queryTables/a.xml", "SHEET.queryTable+xml", format!("<queryTable xmlns=\"{S}\" name=\"{CARD}\"/>")),
        ("xl/drawings/drawing1.xml", "application/vnd.openxmlformats-officedocument.drawing+xml", format!("<d:x xmlns:d=\"urn:d\" xmlns:a=\"{A}\"><a:p><a:r><a:t>41111111</a:t></a:r><a:r><a:t>11111111</a:t></a:r></a:p></d:x>")),
        ("xl/drawings/vmlDrawing1.vml", "application/vnd.openxmlformats-officedocument.vmlDrawing", format!("<xml><div>{CARD}</div></xml>")),
        ("xl/drawings/_rels/a.xml.rels", "application/vnd.openxmlformats-package.relationships+xml", format!("<a Target=\"https://a.example/{CARD}\"/>")),
        ("customXml/item1.xml", "application/xml", format!("<a>{CARD}</a>")),
    ] {
        let bytes = plain().with(name, kind, bytes).bytes();
        assert!(holds(&texts(&bytes), CARD), "{name}");
    }
    let mut named = plain();
    named.document = format!("<workbook xmlns=\"{S}\"><sheet name=\"a\" state=\"veryHidden\"/><definedName name=\"a\">\"{CARD}\"</definedName></workbook>");
    assert!(holds(&texts(&named.bytes()), CARD));
}

/// A scanner takes a space between two digits for nothing, and a tab or a line for an end.
#[test]
fn two_cells_do_not_become_one_number() {
    let half = "41111111";
    let entries = format!("<si><t>{half}</t></si>").repeat(2);
    for rows in [
        row(&[cell(half), cell(half)]),
        row(&[cell(half)]).repeat(2),
        row(&[text_at(0), text_at(1)]),
        row(&[inline(&format!("<t>{half}</t>")), cell(half)]),
        format!("<row><c r=\"A1\"><f>{half}</f><v>{half}</v></c></row>"),
    ] {
        let all = texts(&Doc::book(&rows, &entries).bytes());
        let sixteen = format!("{half}{half}");
        assert!(!holds(&all, &sixteen), "{rows}: {all:?}");
    }
    // Nor do two points of a chart, or two names.
    let chart = "http://schemas.openxmlformats.org/drawingml/2006/chart";
    let chart = format!("<c:n xmlns:c=\"{chart}\"><c:pt><c:v>{half}</c:v></c:pt><c:pt><c:v>{half}</c:v></c:pt></c:n>");
    let kind = "application/vnd.openxmlformats-officedocument.drawingml.chart+xml";
    let mut doc = plain().with("xl/charts/a.xml", kind, chart);
    let name = format!("<definedName name=\"a\">{half}</definedName>");
    doc.document = format!("<workbook xmlns=\"{S}\">{name}{name}</workbook>");
    assert!(!holds(&texts(&doc.bytes()), &format!("{half}{half}")));
    // A number over four cells is four numbers.
    let quarters: Vec<String> = ["4111", "1111", "1111", "1111"].map(cell).into();
    assert!(!holds(
        &texts(&Doc::book(&row(&quarters), "").bytes()),
        CARD
    ));
}

#[test]
fn a_number_with_an_exponent_is_written_out() {
    for number in [
        "4.111111111111111E15",
        "4.111111111111111E+15",
        "4.1111111111111110e15",
        "0.4111111111111111E016",
        "41111111111111110e-1",
        "411111111111.1111E4",
    ] {
        let bytes = Doc::book(&row(&[cell(number)]), "").bytes();
        let all = texts(&bytes);
        assert!(has_line(&all, CARD), "{number}: {all:?}");
        assert!(has_line(&all, number), "{number}");
        // In a formula, and as a value that is kept apart from its cell.
        let formula = format!("<row><c><f>-{number}+1</f><v>1</v></c></row>");
        let all = texts(&Doc::book(&formula, "").bytes());
        assert!(has_line(&all, &format!("-{CARD}+1")), "{all:?}");
        let cache = format!("<a xmlns=\"{S}\"><n v=\"{number}\"/></a>");
        let doc = plain().with("xl/a.xml", "SHEET.pivotCacheRecords+xml", cache);
        assert!(has_line(&texts(&doc.bytes()), CARD));
    }
    for (number, other) in [
        // No whole number, or one of no person.
        ("4.111111111111111E14", "411111111111111.1"),
        ("4.5E-7", "0.00000045"),
        ("1E41", "10000000"),
        ("1E99999999999", "10000000"),
        // Letters that only look like it.
        ("A4E2", "400"),
        ("4E2B", "400"),
        ("4.1.1E5", "411000"),
    ] {
        let all = texts(&Doc::book(&row(&[cell(number)]), "").bytes());
        assert!(!holds(&all, other), "{number}: {all:?}");
    }
    let all = texts(&Doc::book(&row(&[cell("0E0"), cell("120e-1")]), "").bytes());
    assert!(has_line(&all, "0\t12\t"), "{all:?}");
}

/// A person sees zeros and first digits that are in the look of a cell only.
#[test]
fn a_number_is_read_as_its_cell_shows_it() {
    for (format, stored, seen) in [
        ("000\\-00\\-0000", "12345678", "012-34-5678"),
        ("000-00-0000", "123456789", "123-45-6789"),
        ("&quot;+380&quot;000000000", "441234567", "+380441234567"),
        ("&quot;4111&quot;000000000000", "111111111111", CARD),
        (
            "[$-409]0000\\ 0000\\ 0000\\ 0000;@",
            "4111111111111111",
            "4111 1111 1111 1111",
        ),
        ("0000", "4111111111111111", CARD),
        ("00000000", "1.2345E4", "00012345"),
        ("(###)_) ###*x-####", "5551234567", "(555) 123-4567"),
        ("\\(##\\)#", "7", "()7"),
        ("??\\-0", "5", "  -5"),
    ] {
        let rows = row(&[text_at(0), styled(0, "n", stored)]);
        let all = shown(&[format], &rows, "<si><t>SSN</t></si>");
        assert!(
            has_line(&all, &format!("SSN\t{seen}\t")),
            "{format}: {all:?}"
        );
        assert!(has_line(&all, stored), "{format}");
    }
    // A text has a look too, and one of each kind is shown.
    let rows = row(&[styled(1, "s", "0"), styled(1, "n", "5")]);
    let all = shown(
        &["0.00", "00;\\-00;0;&quot;4111&quot;@"],
        &rows,
        "<si><t>111111111111</t></si>",
    );
    assert!(has_line(&all, &format!("{CARD}\t05\t-05\t")), "{all:?}");
    // What these show is stored, or is a date.
    let long = format!("000{}", "\\-".repeat(200));
    for format in [
        "General",
        "0",
        "#,##0",
        "0.00",
        "yyyy\\-mm\\-dd",
        "0.0E+00",
        "# ?/?",
        &long,
    ] {
        let all = shown(&[format], &row(&[styled(0, "n", "12")]), "");
        assert!(has_line(&all, "12\t"), "{format}: {all:?}");
    }
    for value in ["-12", "1.5", "a", ""] {
        let all = shown(&["0000"], &row(&[styled(0, "n", value), cell("1")]), "");
        assert!(
            has_line(&all, &format!("{value}\t0001\t")),
            "{value}: {all:?}"
        );
    }
}

/// `_x0034_` is a 4 to Excel.
#[test]
fn a_letter_that_is_written_as_its_code_is_read() {
    for (text, seen) in [
        ("_x0034_111111111111111", CARD),
        ("4111_x0031_11111111111", CARD),
        ("_x0034__x0031_11111111111111", CARD),
        ("_x005F_x0034_1", "_x0034_1"),
        ("_x003_ _xZZZZ_ _x0041", "_x003_ _xZZZZ_ _x0041"),
    ] {
        let bytes = Doc::book(&row(&[text_at(0)]), &format!("<si><t>{text}</t></si>")).bytes();
        let all = texts(&bytes);
        assert!(has_line(&all, seen), "{text}: {all:?}");
        assert!(has_line(&all, text), "{text}");
    }
}

#[test]
fn a_cell_that_leads_nowhere_is_read_as_it_stands() {
    let all = texts(&Doc::book(&row(&[text_at(9), cell("5")]), "<si><t>a</t></si>").bytes());
    assert!(has_line(&all, "9\t5\t"), "{all:?}");
}

/// Its words must be in a vocabulary that is known, and its tables must be one each.
#[test]
fn a_workbook_that_two_readers_read_differently_is_not_read() {
    let other = "<sst xmlns=\"urn:other\"><si><t>a</t></si></sst>";
    let texts = format!("<sst xmlns=\"{S}\"><si><t>a</t></si></sst>");
    let doc = |bytes: &str| {
        let doc = Doc::book(&row(&[text_at(0)]), "");
        doc.with("xl/a.xml", "SHEET.sharedStrings+xml", bytes)
    };
    assert_eq!(why(&doc(&texts).bytes()), None);
    assert_eq!(why(&doc(other).bytes()), Some(Why::Xml));
    let twice = doc(&texts).with("xl/b.xml", "SHEET.sharedStrings+xml", &texts);
    assert_eq!(why(&twice.bytes()), Some(Why::Part));
    let looks = format!("<styleSheet xmlns=\"{S}\"/>");
    let once = plain().with("xl/a.xml", "SHEET.styles+xml", &looks);
    assert_eq!(why(&once.bytes()), None);
    let twice = once.with("xl/b.xml", "SHEET.styles+xml", &looks);
    assert_eq!(why(&twice.bytes()), Some(Why::Part));
    let sheet = "<worksheet xmlns=\"urn:other\"/>";
    let doc = plain().with("xl/b.xml", "SHEET.worksheet+xml", sheet);
    assert_eq!(why(&doc.bytes()), Some(Why::Xml));
    let strict = "http://purl.oclc.org/ooxml/spreadsheetml/main";
    let sheet = format!(
        "<worksheet xmlns=\"{strict}\">{}</worksheet>",
        row(&[text_at(0)])
    );
    let doc = plain().with("xl/b.xml", "SHEET.worksheet+xml", sheet);
    assert!(has_line(&crate::made::texts(&doc.bytes()), "clean\t"));
}

#[test]
fn a_part_of_a_workbook_that_is_no_text_is_not_read() {
    let ole: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";
    let wide = |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let sealed = [b"\0\xc5\x16\xdae\xff" as &[u8], &[0x93; 40]].concat();
    let words = [b"\0\xc5\x16\xdae" as &[u8], CARD.as_bytes()].concat();
    let property = "SHEET.customProperty";
    let queries =
        "<DataMashup xmlns=\"http://schemas.microsoft.com/DataMashup\">AAAAABcD</DataMashup>";
    for (name, kind, bytes, unread) in [
        (
            "xl/vbaProject.bin",
            "application/vnd.ms-office.vbaProject",
            ole,
            true,
        ),
        (
            "xl/activeX/activeX1.bin",
            "application/vnd.ms-office.activeX",
            ole,
            true,
        ),
        (
            "xl/worksheets/sheet1.bin",
            "application/vnd.ms-excel.worksheet",
            b"\x81\x01\0",
            true,
        ),
        (
            "xl/model/item.data",
            "application/vnd.openxmlformats-officedocument.model+data",
            b"\0\x01",
            true,
        ),
        (
            "customXml/item1.xml",
            "application/xml",
            queries.as_bytes(),
            true,
        ),
        // What an add-in keeps in a sheet is a text, when it is one.
        ("xl/a.bin", property, &wide("a text"), false),
        ("xl/a.bin", property, &wide("a text")[1..], true),
        ("xl/a.bin", property, &wide("a\0text"), true),
        ("xl/a.bin", property, b"\0\xd8a\0", true),
        // What Google keeps for itself has no letters in it.
        ("xl/metadata", "application/binary", &sealed, false),
        ("xl/other", "application/binary", &sealed, true),
        ("xl/metadata", "application/binary", &words, true),
        ("xl/metadata", "application/binary", &sealed[1..], true),
        (
            "_xmlsignatures/origin.sigs",
            "application/vnd.openxmlformats-package.digital-signature-origin",
            b"",
            false,
        ),
        (
            "_xmlsignatures/origin.sigs",
            "application/vnd.openxmlformats-package.digital-signature-origin",
            b"a",
            true,
        ),
    ] {
        let doc = plain().with(name, kind, bytes);
        let expected = unread.then_some(Why::Part);
        assert_eq!(why(&doc.bytes()), expected, "{name} {bytes:?}");
    }
    let doc = plain().with("xl/a.bin", property, wide(CARD));
    assert!(holds(&texts(&doc.bytes()), CARD));
}

/// Those of a Mac are a list with names and numbers in it, so they are read.
#[test]
fn the_settings_of_a_printer_are_no_hiding_place() {
    let list = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"a\">\n<plist>{CARD}</plist>");
    let mac = [b"\x02\0\0\0\x01\0\0\0\xaa\x19\0\0", list.as_bytes()].concat();
    let text = [b"\x02\0\0\0\x01\0\0\0\xaa\x19\0\0", CARD.as_bytes()].concat();
    for kind in ["SHEET.printerSettings", "SLIDES.printerSettings"] {
        let with = |bytes: &[u8]| plain().with("xl/printerSettings/a.bin", kind, bytes);
        assert!(holds(&texts(&with(&mac).bytes()), CARD), "{kind}");
        assert_eq!(why(&with(&text).bytes()), Some(Why::Part), "{kind}");
    }
}

#[test]
fn a_picture_in_a_workbook_is_a_picture() {
    let png = b"\x89PNG\r\n\x1a\n";
    let pictures = |doc: Doc| match outcome(&doc.with("xl/media/a.png", "image/png", png).bytes()) {
        Outcome::Read { pictures, .. } => pictures,
        Outcome::Unread(why) => panic!("{why:?}"),
    };
    assert_eq!(pictures(plain()), Pictures::Some);
    assert_eq!(pictures(Doc::book(&row(&[cell("5")]), "")), Pictures::Some);
    assert_eq!(pictures(Doc::book("", "")), Pictures::Only);
}

/// Many cells may lead to one long text, and a small file is then a large one.
#[test]
fn a_text_that_many_cells_lead_to_is_counted_each_time() {
    let long = format!("<si><t>{}</t></si>", "a".repeat(1000));
    let book = |many: usize| Doc::book(&row(&vec![text_at(0); many]), &long).bytes();
    let limits = Limits {
        text: 100_000,
        ..Limits::default()
    };
    let came = |many: usize| read(&book(many), &limits, &mut Left::default());
    assert!(matches!(came(90), Outcome::Read { .. }));
    assert_eq!(came(101), Outcome::Unread(Why::TooLarge));
    let mut left = Left {
        texts: 50_000,
        ..Left::default()
    };
    let came = read(&book(90), &limits, &mut left);
    assert_eq!(came, Outcome::Unread(Why::TooLarge));
}
