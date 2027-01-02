//! Files that were good and are spoilt by chance, from fixed seeds.
use crate::made::*;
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

#[test]
fn no_part_of_a_file_is_read_as_the_file() {
    let whole = a_file();
    for cut in 0..whole.len() {
        let out = outcome(&whole[..cut]);
        assert!(matches!(out, Outcome::Unread(_)), "{cut}");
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
        let mut chance = Chance(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let mut bytes = whole.clone();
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
        if let Outcome::Read { texts, .. } = outcome(&bytes) {
            read += 1;
            assert_eq!(texts, said, "{seed}");
        }
    }
    // The times of the entries and the like say nothing to a reader.
    assert!(read > 0);
}
