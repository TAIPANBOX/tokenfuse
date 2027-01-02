//! Files that were good and are spoilt by chance, from fixed seeds.
use crate::made::*;
use crate::made_pdf::{flated, shown, stream, Pdf};
use tokenfuse_filetext::Outcome;

struct Chance(u64);

impl Chance {
    fn below(&mut self, most: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % most.max(1) as u64) as usize
    }
}

/// The file with a bit, a byte or a few of them changed.
fn spoilt(whole: &[u8], seed: u64) -> Vec<u8> {
    let mut chance = Chance(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut bytes = whole.to_vec();
    let at = chance.below(bytes.len());
    let to = (at + 1 + chance.below(40)).min(bytes.len());
    match chance.below(4) {
        0 => bytes[at] ^= 1 << chance.below(8),
        1 => bytes[at] = chance.below(256) as u8,
        2 => drop(bytes.drain(at..to)),
        _ => {
            let again = bytes[at..to].to_vec();
            bytes.splice(at..at, again);
        }
    }
    bytes
}

fn a_file() -> Vec<u8> {
    let notes = part("footnotes", &paragraph(&run("a note")));
    Doc::of(&paragraph(&run(&format!("the card is {CARD}"))))
        .with(
            "word/footnotes.xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.footnotes+xml",
            notes,
        )
        .bytes()
}

/// A PDF with its texts in a page that is packed, in one that is not, and beside them.
fn a_pdf() -> Pdf {
    let page = shown(&format!("the card is {CARD}"));
    Pdf::of(shown("a letter"))
        .with(4, "[8 0 R 9 0 R]")
        .with(8, stream("/Filter/FlateDecode", flated(page)))
        .with(9, stream("", shown("and a line")))
        .with(10, "<</Title(a title)>>")
        .trailing("/Info 10 0 R")
}

#[test]
fn no_part_of_a_file_is_read_as_the_file() {
    for whole in [a_file(), a_pdf().bytes(), a_pdf().packed()] {
        // A PDF may end with its last mark, or with a line after it.
        let ends = whole.trim_ascii_end().len();
        for cut in 0..ends {
            let out = outcome(&whole[..cut]);
            assert!(matches!(out, Outcome::Unread(_)), "{cut}");
        }
    }
}

/// A PDF has no sum over its bytes, so one that is changed may say something else. It is
/// read as the text it then has, and never as less of it: what stands in a packed part is
/// whole or the file is not read, and no change of a byte takes the number away in silence.
#[test]
fn a_spoilt_pdf_never_loses_its_number_in_silence() {
    for whole in [a_pdf().bytes(), a_pdf().packed()] {
        let mut read = 0;
        for seed in 1..=4000_u64 {
            let bytes = spoilt(&whole, seed);
            if let Outcome::Read { texts, .. } = outcome(&bytes) {
                read += 1;
                assert!(holds(&texts, CARD), "{seed}: {texts:?}");
            }
        }
        assert!(read > 0);
    }
}

/// Every byte of an archive is accounted for, so a file that is changed is read only when it
/// still says all that it said.
#[test]
fn a_spoilt_file_never_loses_a_word_in_silence() {
    let whole = a_file();
    let said = texts(&whole);
    let mut read = 0;
    for seed in 1..=4000_u64 {
        let bytes = spoilt(&whole, seed);
        if let Outcome::Read { texts, .. } = outcome(&bytes) {
            read += 1;
            assert_eq!(texts, said, "{seed}");
        }
    }
    // The times of the entries and the like say nothing to a reader.
    assert!(read > 0);
}
