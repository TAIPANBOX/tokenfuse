//! The workbook behind a chart is read by the rules for a file of its own.
use crate::made::*;
use tokenfuse_filetext::{read, Left, Limits, Outcome, Pictures, Why};

const WORKBOOK: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

/// One file of each kind with this behind its chart.
fn around(bytes: &[u8]) -> [Vec<u8>; 3] {
    [
        (Doc::of(&paragraph(&run("a"))), "word/embeddings/a.xlsx"),
        (Doc::book(&row(&[cell("1")]), ""), "xl/embeddings/a.xlsx"),
        (Doc::slides(&shape(&["a"])), "ppt/embeddings/a.xlsx"),
    ]
    .map(|(doc, name)| doc.with(name, WORKBOOK, bytes).bytes())
}

#[test]
fn the_workbook_behind_a_chart_is_read() {
    let book = Doc::book(&row(&[cell(CARD)]), "").bytes();
    for file in around(&book) {
        assert!(has_line(&texts(&file), &format!("{CARD}\t")));
    }
    let png = b"\x89PNG\r\n\x1a\n";
    let book = Doc::book(&row(&[cell("1")]), "").with("xl/media/a.png", "image/png", png);
    for file in around(&book.bytes()) {
        let Outcome::Read { pictures, .. } = outcome(&file) else {
            panic!("not read");
        };
        assert_eq!(pictures, Pictures::Some);
    }
}

#[test]
fn a_file_in_a_file_that_is_not_read_whole_is_not_read() {
    let book = || Doc::book(&row(&[cell("1")]), "");
    let cut = |bytes: Vec<u8>| bytes[..bytes.len() - 1].to_vec();
    let within =
        Doc::book(&row(&[cell("1")]), "").with("xl/embeddings/b.xlsx", WORKBOOK, book().bytes());
    let with_macro = book().with(
        "xl/vbaProject.bin",
        "application/vnd.ms-office.vbaProject",
        b"\xd0\xcf",
    );
    let mut pdf = book()
        .with("xl/media/a.png", "image/png", b"\x89PNG\r\n\x1a\n%PDF-1.4")
        .entries();
    let last = pdf.len() - 1;
    pdf[last] = Entry::stored("xl/media/a.png", b"\x89PNG\r\n\x1a\n%PDF-1.4");
    for (what, bytes) in [
        ("cut", cut(book().bytes())),
        ("with another one in it", within.bytes()),
        ("with a macro", with_macro.bytes()),
        ("a PDF too", archive(&pdf)),
        ("a document", Doc::of("").bytes()),
        ("an older one", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".to_vec()),
        ("nothing", Vec::new()),
    ] {
        for file in around(&bytes) {
            assert_eq!(why(&file), Some(Why::Part), "{what}");
        }
    }
    // A file of another kind in a file is not read, whatever it is called.
    let kind = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
    let doc = Doc::of("").with("word/embeddings/a.docx", kind, Doc::of("").bytes());
    assert_eq!(why(&doc.bytes()), Some(Why::Part));
}

/// What a file takes is taken from one purse, with what stands in it.
#[test]
fn a_file_in_a_file_takes_from_what_is_left_for_both() {
    let text = format!("<si><t>{}</t></si>", "a".repeat(10_000));
    let [file, ..] = around(&Doc::book("", &text).bytes());
    let needs = |left: &Left| {
        matches!(
            read(&file, &Limits::default(), &mut left.clone()),
            Outcome::Read { .. }
        )
    };
    assert!(needs(&Left {
        texts: 25_000,
        parts: 25_000,
        ..Left::default()
    }));
    assert!(!needs(&Left {
        texts: 15_000,
        ..Left::default()
    }));
    assert!(!needs(&Left {
        parts: 9_000,
        ..Left::default()
    }));
}
