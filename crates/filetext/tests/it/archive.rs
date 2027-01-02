//! An archive that two readers could read differently is read by none.
use crate::made::*;
use tokenfuse_filetext::{read, Left, Limits, Outcome, Why};

fn plain() -> Vec<Entry> {
    Doc::of(&paragraph(&run("a clean text"))).entries()
}

/// Change the entry of the document and say why it is not read then.
fn changed(change: impl FnOnce(&mut Entry)) -> Option<Why> {
    let mut entries = plain();
    change(&mut entries[2]);
    why(&archive(&entries))
}

#[test]
fn a_local_header_that_differs_is_not_read() {
    assert_eq!(changed(|_| ()), None);
    assert_eq!(
        changed(|e| e.here.name = "word/documenT.xml".into()),
        Some(Why::Archive)
    );
    assert_eq!(changed(|e| e.here.crc ^= 1), Some(Why::Archive));
    assert_eq!(changed(|e| e.here.size += 1), Some(Why::Archive));
    assert_eq!(changed(|e| e.here.packed -= 1), Some(Why::Archive));
    assert_eq!(changed(|e| e.here.method = 0), Some(Why::Archive));
    assert_eq!(changed(|e| e.here.flags |= 1 << 11), Some(Why::Archive));
}

#[test]
fn an_entry_with_a_descriptor_is_read() {
    for marked in [true, false] {
        let entries: Vec<Entry> = plain()
            .into_iter()
            .map(|e| e.with_descriptor(marked))
            .collect();
        assert_eq!(why(&archive(&entries)), None, "{marked}");
        for at in 0..12 {
            let mut entries = entries.clone();
            let after = &mut entries[2].after;
            let last = after.len() - 1 - at;
            after[last] ^= 1;
            assert_eq!(
                why(&archive(&entries)),
                Some(Why::Archive),
                "{marked}, {at}"
            );
        }
    }
    // Without its sizes in front, where a stored one ends is known only to the directory.
    let stored = Entry::stored("docs/a.xml", "<a/>").with_descriptor(true);
    let mut entries = plain();
    entries.push(stored);
    assert_eq!(why(&archive(&entries)), Some(Why::Archive));
}

#[test]
fn two_entries_of_one_name_are_not_read() {
    for name in ["word/document.xml", "word/DOCUMENT.xml"] {
        let mut entries = plain();
        entries.push(Entry::packed(name, part("document", "")));
        assert_eq!(why(&archive(&entries)), Some(Why::Archive), "{name}");
    }
}

#[test]
fn bytes_that_belong_to_no_entry_are_not_read() {
    let whole = archive(&plain());
    assert_eq!(why(&whole), None);
    let end = whole[whole.len() - 22..].to_vec();
    for (what, bytes) in [
        ("between", archive_with(&plain(), b"\0", b"")),
        ("a comment", archive_with(&plain(), b"", b"a note")),
        ("after", [&whole[..], b"\0"].concat()),
        ("a second end", [&whole[..], &end].concat()),
        ("cut", whole[..whole.len() - 1].to_vec()),
    ] {
        assert_eq!(why(&bytes), Some(Why::Archive), "{what}");
    }
    assert_eq!(why(&[b"\0", &whole[..]].concat()), Some(Why::Kind));
    // An entry that only its own header names, in front of the others.
    let mut entries = plain();
    entries.insert(0, Entry::packed("a.xml", CARD));
    let mut hidden = archive(&entries);
    let end = hidden.len() - 22;
    let takes = u32::from_le_bytes(hidden[end + 12..end + 16].try_into().unwrap());
    let directory = end - takes as usize;
    let first = 46 + "a.xml".len();
    hidden.drain(directory..directory + first);
    let end = hidden.len() - 22;
    let many = (entries.len() as u16 - 1).to_le_bytes();
    hidden[end + 8..end + 10].copy_from_slice(&many);
    hidden[end + 10..end + 12].copy_from_slice(&many);
    hidden[end + 12..end + 16].copy_from_slice(&(takes - first as u32).to_le_bytes());
    assert_eq!(why(&hidden), Some(Why::Archive));
    let mut entries = plain();
    entries[0].after = b"more".to_vec();
    assert_eq!(why(&archive(&entries)), Some(Why::Archive));
}

#[test]
fn an_encrypted_or_zip64_archive_is_not_read() {
    let both = |flags: u16| {
        changed(|e| {
            e.here.flags |= flags;
            e.there.flags |= flags;
        })
    };
    assert_eq!(both(1), Some(Why::Encrypted));
    assert_eq!(both(1 << 6), Some(Why::Encrypted));
    assert_eq!(both(1 << 5), Some(Why::Archive));
    assert_eq!(both(0b110), None);
    let extra = |bytes: &[u8]| changed(|e| e.there.extra = bytes.to_vec());
    assert_eq!(
        extra(b"\x01\x99\x07\0\x02\0AE\x03\x08\0"),
        Some(Why::Encrypted)
    );
    assert_eq!(extra(b"\x01\0\x08\0\0\0\0\0\0\0\0\0"), Some(Why::Archive));
    // A name in another encoding, which some readers take in the place of the name.
    assert_eq!(extra(b"up\x06\0\x01\0\0\0\0a"), Some(Why::Archive));
    assert_eq!(extra(b"UT\x05\0\x01\0\0\0\0"), None);
    assert_eq!(extra(b"UT"), Some(Why::Archive));
    // No room for a text in what is said of a time or in the room to grow.
    let long = [&b"UT\x10\0"[..], b"4111111111111111"].concat();
    assert_eq!(extra(&long), Some(Why::Archive));
    assert_eq!(extra(b"\x20\xa2\x08\0\x28\xa0\x04\0\0\0\0\0"), None);
    assert_eq!(
        extra(b"\x20\xa2\x08\0\x28\xa0\x04\0\0\0a\0"),
        Some(Why::Archive)
    );
    assert_eq!(changed(|e| e.there.size = u32::MAX), Some(Why::Archive));
}

#[test]
fn an_entry_that_inflates_past_its_size_is_not_read() {
    let sizes = |by: i64| {
        changed(|e| {
            let size = (i64::from(e.there.size) + by) as u32;
            (e.there.size, e.here.size) = (size, size);
        })
    };
    assert_eq!(sizes(-1), Some(Why::Archive));
    assert_eq!(sizes(1), Some(Why::Archive));
    let crc = changed(|e| {
        e.there.crc ^= 1;
        e.here.crc ^= 1;
    });
    assert_eq!(crc, Some(Why::Archive));
    let more = changed(|e| {
        e.data.extend(b"more");
        e.there.packed += 4;
        e.here.packed += 4;
    });
    assert_eq!(more, Some(Why::Archive));
    // A folder is an entry of nothing, and its bytes are none either.
    let mut entries = plain();
    entries.push(Entry::stored("word/", ""));
    assert_eq!(why(&archive(&entries)), None);
    let mut folder = Entry::packed("docs/", "");
    folder.data.extend(CARD.as_bytes());
    (folder.there.packed, folder.here.packed) = (18, 18);
    entries.push(folder);
    assert_eq!(why(&archive(&entries)), Some(Why::Archive));
}

#[test]
fn a_name_that_leads_elsewhere_is_not_read() {
    for name in [
        "../a.xml",
        "/a.xml",
        "a\\b.xml",
        "a/./b.xml",
        "a\nb.xml",
        "caf\u{e9}.xml",
        "a//b.xml",
        "word/footer1.xml/[0].piece",
        "word/footer1.xml/[1].LAST.piece",
    ] {
        let mut entries = plain();
        let mut entry = Entry::packed(name, "<a/>");
        // A name that is not ASCII, and says so.
        if !name.is_ascii() {
            (entry.here.flags, entry.there.flags) = (1 << 11, 1 << 11);
        }
        entries.push(entry);
        assert_eq!(why(&archive(&entries)), Some(Why::Archive), "{name}");
    }
}

/// What a file says of its sizes is enough to refuse it.
#[test]
fn a_bomb_is_refused_before_it_is_unpacked() {
    let mut doc = Doc::of("");
    for i in 0..20 {
        doc = doc.with(&format!("customXml/item{i}.xml"), "application/xml", "<a/>");
    }
    let mut entries = doc.entries();
    for entry in entries.iter_mut().skip(3) {
        (entry.there.size, entry.here.size) = (8 << 20, 8 << 20);
    }
    let limits = Limits::default();
    let out = read(&archive(&entries), &limits, &mut Left::default());
    assert_eq!(out, Outcome::Unread(Why::TooLarge));
    (entries[3].there.size, entries[3].here.size) = ((8 << 20) + 1, (8 << 20) + 1);
    let out = read(&archive(&entries[..4]), &limits, &mut Left::default());
    // The types name parts that are not there, which is no harm.
    assert_eq!(out, Outcome::Unread(Why::TooLarge));
}

/// At a limit there is no text at all, and one file takes from what the next may.
#[test]
fn a_file_at_a_limit_is_not_read_in_part() {
    let words = format!("{}{CARD}", "a word ".repeat(100));
    let bytes = Doc::of(&paragraph(&run(&words))).bytes();
    let document = plain().len();
    let whole = Limits::default();
    let all = Left::default();
    let mut left = all.clone();
    let Outcome::Read { texts, .. } = read(&bytes, &whole, &mut left) else {
        panic!("not read");
    };
    assert!(holds(&texts, CARD));
    let took = (
        all.parts - left.parts,
        all.texts - left.texts,
        all.names - left.names,
        all.steps - left.steps,
    );
    assert!(took.0 > 0 && took.1 > 0 && took.2 > 0 && took.3 > 0);
    let longest = texts.iter().map(String::len).max().unwrap();
    let largest = Doc::of(&paragraph(&run(&words))).document.len();
    let most = |change: &dyn Fn(&mut Limits, &mut Left)| {
        let (mut limits, mut left) = (whole.clone(), all.clone());
        change(&mut limits, &mut left);
        match read(&bytes, &limits, &mut left) {
            Outcome::Read { texts: again, .. } => {
                assert_eq!(again, texts);
                None
            }
            Outcome::Unread(why) => Some(why),
        }
    };
    type Change<'a> = Box<dyn Fn(&mut Limits, &mut Left, usize) + 'a>;
    let cases: Vec<(&str, usize, Change)> = vec![
        ("file", bytes.len(), Box::new(|l, _, n| l.file = n)),
        ("part", largest, Box::new(|l, _, n| l.part = n)),
        ("text", longest, Box::new(|l, _, n| l.text = n)),
        ("entries", document, Box::new(|l, _, n| l.entries = n)),
        ("depth", 5, Box::new(|l, _, n| l.depth = n)),
        ("parts", took.0, Box::new(|_, l, n| l.parts = n)),
        ("steps", took.3, Box::new(|_, l, n| l.steps = n)),
        ("texts", took.1, Box::new(|_, l, n| l.texts = n)),
        ("names", took.2, Box::new(|_, l, n| l.names = n)),
    ];
    for (what, enough, change) in cases {
        assert_eq!(most(&|l, r| change(l, r, enough)), None, "{what}");
        let short = most(&|l, r| change(l, r, enough - 1));
        assert_eq!(short, Some(Why::TooLarge), "{what}");
    }
    assert_eq!(most(&|l, _| l.nodes = 5), Some(Why::TooLarge));
}

/// Where the bytes of a picture end is asked of the picture too. Behind its end a reader
/// that goes by the headers finds another entry.
#[test]
fn a_picture_is_unpacked_to_its_end() {
    let png = [b"\x89PNG\r\n\x1a\n".to_vec(), vec![7; 400]].concat();
    let with = |change: &dyn Fn(&mut Entry)| {
        let doc = Doc::of(&paragraph(&run("a clean text")));
        let mut entries = doc
            .with("word/media/image1.png", "image/png", &png)
            .entries();
        change(entries.last_mut().unwrap());
        why(&archive(&entries))
    };
    assert_eq!(with(&|_| ()), None);
    let hidden = |e: &mut Entry| {
        let end = (crc32fast::hash(&png), e.data.len() as u32, png.len() as u32);
        e.data.extend(b"PK\x07\x08");
        for number in [end.0, end.1, end.2] {
            e.data.extend(number.to_le_bytes());
        }
        let document = part("document", &paragraph(&run(CARD)));
        let whole = archive(&[Entry::packed("word/document.xml", document)]);
        let directory = whole
            .windows(4)
            .position(|few| few == b"PK\x01\x02")
            .unwrap();
        e.data.extend(&whole[..directory]);
        e.there.packed = e.data.len() as u32;
        *e = e.clone().with_descriptor(true);
    };
    assert_eq!(with(&hidden), Some(Why::Archive));
    let early = |e: &mut Entry| {
        e.data.push(0);
        (e.there.packed, e.here.packed) = (e.there.packed + 1, e.here.packed + 1);
    };
    assert_eq!(with(&early), Some(Why::Archive));
    let other_sum = |e: &mut Entry| (e.there.crc, e.here.crc) = (1, 1);
    assert_eq!(with(&other_sum), Some(Why::Archive));
    let stored = |e: &mut Entry| {
        *e = Entry::stored("word/media/image1.png", &png);
        other_sum(e);
    };
    assert_eq!(with(&stored), Some(Why::Archive));
    let longer = |e: &mut Entry| (e.there.size, e.here.size) = (401, 401);
    assert_eq!(with(&longer), Some(Why::Archive));
    // And what all of them unpack to is bounded.
    let bytes = Doc::of(&paragraph(&run("a"))).with("word/media/image1.png", "image/png", &png);
    for (passed, comes) in [(408, None), (407, Some(Why::TooLarge))] {
        let mut left = Left {
            passed,
            ..Left::default()
        };
        let out = read(&bytes.bytes(), &Limits::default(), &mut left);
        assert_eq!(
            matches!(out, Outcome::Unread(Why::TooLarge)),
            comes.is_some()
        );
    }
}
