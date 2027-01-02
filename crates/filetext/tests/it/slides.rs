//! What stands in a presentation is found wherever it stands.
use crate::made::*;
use tokenfuse_filetext::{Kind, Outcome, Pictures, Why};

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";

fn field(kind: &str, text: &str) -> String {
    format!("<p:sp><p:txBody><a:p><a:fld type=\"{kind}\"><a:t>{text}</a:t></a:fld></a:p></p:txBody></p:sp>")
}

#[test]
fn a_presentation_is_read() {
    let notes = of_slides("notes", &shape(&["what to say"]));
    let hidden =
        of_slides("sld", &shape(&["a hidden one"])).replacen("<p:sld ", "<p:sld show=\"0\" ", 1);
    let doc = Doc::slides(&shape(&["a ", "title"]))
        .with("ppt/slides/slide2.xml", "SLIDES.slide+xml", hidden)
        .with("ppt/notesSlides/a.xml", "SLIDES.notesSlide+xml", notes);
    for main in ["presentation", "template", "slideshow"] {
        let mut doc = Doc {
            parts: doc.parts.clone(),
            ..Doc::slides("")
        };
        doc.main_kind = format!("{OFFICE}presentationml.{main}.main+xml");
        let Outcome::Read {
            kind,
            texts,
            pictures,
        } = outcome(&doc.bytes())
        else {
            panic!("not read: {:?}", why(&doc.bytes()));
        };
        assert_eq!((kind, pictures), (Kind::Slides, Pictures::None));
        for line in ["a title", "what to say", "a hidden one"] {
            assert!(has_line(&texts, line), "{line}: {texts:?}");
        }
    }
}

#[test]
fn a_number_in_a_presentation_is_found_wherever_it_stands() {
    let halves = shape(&["41111111", "11111111"]);
    let runs = "<a:r><a:t>41111111</a:t></a:r><a:r><a:t>11111111</a:t></a:r>";
    let split = |root: &str| of_slides(root, &halves);
    let d = "http://schemas.openxmlformats.org/drawingml/2006/diagram";
    let diagram = format!("<d:dataModel xmlns:d=\"{d}\" xmlns:a=\"{A}\"><d:pt><d:t><a:p>{runs}</a:p></d:t></d:pt></d:dataModel>");
    let c = "http://schemas.openxmlformats.org/drawingml/2006/chart";
    for (name, kind, bytes) in [
        ("ppt/slides/slide2.xml", "SLIDES.slide+xml", split("sld")),
        (
            "ppt/notesSlides/a.xml",
            "SLIDES.notesSlide+xml",
            split("notes"),
        ),
        (
            "ppt/slideMasters/a.xml",
            "SLIDES.slideMaster+xml",
            split("sldMaster"),
        ),
        (
            "ppt/slideLayouts/a.xml",
            "SLIDES.slideLayout+xml",
            split("sldLayout"),
        ),
        (
            "ppt/notesMasters/a.xml",
            "SLIDES.notesMaster+xml",
            split("notesMaster"),
        ),
        (
            "ppt/handoutMasters/a.xml",
            "SLIDES.handoutMaster+xml",
            split("handoutMaster"),
        ),
        (
            "ppt/comments/a.xml",
            "SLIDES.comments+xml",
            format!("<p:cmLst xmlns:p=\"{P}\"><p:cm><p:text>{CARD}</p:text></p:cm></p:cmLst>"),
        ),
        (
            "ppt/comments/b.xml",
            "application/vnd.ms-powerpoint.comments+xml",
            format!("<c:cm xmlns:c=\"urn:c\" xmlns:a=\"{A}\"><c:txBody><a:p>{runs}</a:p></c:txBody></c:cm>"),
        ),
        (
            "ppt/commentAuthors.xml",
            "SLIDES.commentAuthors+xml",
            format!("<p:a xmlns:p=\"{P}\" name=\"{CARD}\"/>"),
        ),
        (
            "ppt/diagrams/data1.xml",
            "application/vnd.openxmlformats-officedocument.drawingml.diagramData+xml",
            diagram,
        ),
        (
            "ppt/charts/chart1.xml",
            "application/vnd.openxmlformats-officedocument.drawingml.chart+xml",
            format!("<c:c xmlns:c=\"{c}\"><c:v>4.111111111111111E15</c:v></c:c>"),
        ),
        (
            "ppt/tags/tag1.xml",
            "SLIDES.tags+xml",
            format!("<p:tagLst xmlns:p=\"{P}\"><p:tag name=\"a\" val=\"{CARD}\"/></p:tagLst>"),
        ),
    ] {
        let doc = Doc::slides(&shape(&["clean"])).with(name, kind, bytes);
        assert!(holds(&texts(&doc.bytes()), CARD), "{name}");
    }
    // Other words for a picture.
    let named =
        format!("<p:pic><p:nvPicPr><p:cNvPr id=\"1\" descr=\"{CARD}\"/></p:nvPicPr></p:pic>");
    assert!(holds(&texts(&Doc::slides(&named).bytes()), CARD));
}

#[test]
fn two_cells_of_a_slide_do_not_become_one_number() {
    let cell = "<a:tc><a:txBody><a:p><a:r><a:t>41111111</a:t></a:r></a:p></a:txBody></a:tc>";
    let table = format!("<a:tbl><a:tr>{cell}{cell}</a:tr></a:tbl>");
    for shapes in [table, shape(&["41111111"]).repeat(2)] {
        let all = texts(&Doc::slides(&shapes).bytes());
        assert!(!holds(&all, "4111111141111111"), "{all:?}");
    }
}

/// Each slide of a scan is a picture, and its layout says "Click to add a title".
#[test]
fn a_presentation_of_pictures_has_no_words_of_its_own() {
    let pictures = |shapes: &str| {
        let doc = Doc::slides(shapes)
            .with("ppt/media/a.png", "image/png", PNG)
            .with(
                "ppt/slideLayouts/a.xml",
                "SLIDES.slideLayout+xml",
                of_slides("sldLayout", &shape(&["Click to add a title"])),
            )
            .with(
                "ppt/notesSlides/a.xml",
                "SLIDES.notesSlide+xml",
                of_slides("notes", &field("slidenum", "7")),
            );
        match outcome(&doc.bytes()) {
            Outcome::Read { pictures, .. } => pictures,
            Outcome::Unread(why) => panic!("{why:?}"),
        }
    };
    assert_eq!(pictures(""), Pictures::Only);
    assert_eq!(pictures(&field("slidenum", "1")), Pictures::Only);
    assert_eq!(pictures(&shape(&["a title"])), Pictures::Some);
}

#[test]
fn a_slide_in_no_known_vocabulary_is_not_read() {
    let doc = Doc::slides("").with(
        "ppt/a.xml",
        "SLIDES.slide+xml",
        "<sld xmlns=\"urn:other\"/>",
    );
    assert_eq!(why(&doc.bytes()), Some(Why::Xml));
    let strict = "<sld xmlns=\"http://purl.oclc.org/ooxml/presentationml/main\"/>";
    let doc = Doc::slides("").with("ppt/a.xml", "SLIDES.slide+xml", strict);
    assert_eq!(why(&doc.bytes()), None);
}
