//! The files of a call, read where a scanner looks at it (CLAUDE.md invariant 203).
//!
//! Reading one is work for a processor and not for the threads that serve calls, and it
//! takes memory. So it is done apart from them, and few calls do it at a time.
use crate::wire::{AtPlace, Beside, Seen};
use std::collections::HashMap;
use tokenfuse_filetext::{Left, Limits, Outcome, Pictures, Why};

/// How many calls read their files at a time. The others wait for their turn.
static TURNS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

type Reader = fn(&[u8], &Limits, &mut Left) -> Outcome;

/// Read the files that were seen, and keep what is in them as texts of the call. One that
/// is not read whole stays what it was, a document that no scanner reads.
pub(crate) async fn read_all(beside: &mut Beside) {
    read_with(beside, tokenfuse_filetext::read).await;
}

async fn read_with(beside: &mut Beside, reader: Reader) {
    let seen = std::mem::take(&mut beside.seen);
    if seen.iter().all(|one| one.bytes.is_none()) {
        return;
    }
    let places: Vec<String> = seen.iter().map(|one| one.at.clone()).collect();
    // The turn goes with the work: a client that hangs up does not end it.
    let turn = TURNS.acquire().await;
    let work = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        each(seen, reader)
    });
    let (came, texts) = work.await.unwrap_or_else(|why| {
        tracing::error!(%why, "the reader of files failed, and its files are not read");
        let failed = AtPlace::Unread(Some(Why::Failed.said()));
        let came = places.into_iter().map(|at| (at, failed));
        (came.collect(), Vec::new())
    });
    for (at, text) in texts {
        beside.of_files.push((beside.texts.len(), at));
        beside.texts.push(text);
    }
    beside.files += beside.unscanned.settle(&came);
}

/// What came of each place, and the texts with the places they are from.
type Came = (HashMap<String, AtPlace>, Vec<(String, String)>);

fn each(seen: Vec<Seen>, reader: Reader) -> Came {
    let limits = Limits::default();
    let mut left = Left::default();
    // One file may be sent at every turn of a conversation, and is read once.
    let mut known: HashMap<Vec<u8>, AtPlace> = HashMap::new();
    let mut came: HashMap<String, AtPlace> = HashMap::new();
    let mut texts = Vec::new();
    for Seen { at, bytes } in seen {
        let this = match bytes {
            None => AtPlace::Unread(None),
            Some(bytes) => match known.get(&bytes) {
                Some(came) => *came,
                None => {
                    let this = match reader(&bytes, &limits, &mut left) {
                        Outcome::Unread(Why::Kind) => AtPlace::Unread(None),
                        Outcome::Unread(why) => AtPlace::Unread(Some(why.said())),
                        Outcome::Read {
                            texts: read,
                            pictures,
                            ..
                        } => {
                            texts.extend(read.into_iter().map(|text| (at.clone(), text)));
                            match pictures {
                                Pictures::None => AtPlace::Read(false),
                                Pictures::Some => AtPlace::Read(true),
                                Pictures::Only => AtPlace::Unread(Some(ONLY_PICTURES)),
                            }
                        }
                    };
                    known.insert(bytes, this);
                    this
                }
            },
        };
        // One document that may be decoded in two ways is read when both are.
        came.entry(at)
            .and_modify(|so_far| *so_far = stricter(*so_far, this))
            .or_insert(this);
    }
    (came, texts)
}

/// A scan, as far as anybody can tell.
const ONLY_PICTURES: &str = "has a picture and no text beside it";

fn stricter(one: AtPlace, other: AtPlace) -> AtPlace {
    match (one, other) {
        (AtPlace::Read(a), AtPlace::Read(b)) => AtPlace::Read(a || b),
        (AtPlace::Read(_), unread) | (unread, _) => unread,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holding(files: &[&[u8]]) -> Beside {
        use base64::Engine as _;
        let data = |bytes: &&[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let source = |bytes| serde_json::json!({ "type": "document", "source": { "type": "base64", "data": data(bytes) } });
        let blocks: Vec<_> = files.iter().map(source).collect();
        crate::wire::documents_of(&serde_json::json!({ "content": blocks }))
    }

    const A: &[u8] = b"PK\x03\x04\xff\xfe a file";
    const B: &[u8] = b"PK\x03\x04\xff\xfe another";

    /// Gives its bytes as they stand, and takes half of what is left.
    fn letters(bytes: &[u8], _: &Limits, left: &mut Left) -> Outcome {
        left.parts /= 2;
        let said = format!("{} {}", left.parts, String::from_utf8_lossy(&bytes[6..]));
        Outcome::Read {
            kind: tokenfuse_filetext::Kind::Word,
            texts: vec![said],
            pictures: Pictures::None,
        }
    }

    #[tokio::test]
    async fn a_file_sent_twice_is_read_once() {
        let mut beside = holding(&[A, B, A]);
        assert_eq!(beside.unscanned.said().as_deref(), Some("3 document(s)"));
        read_with(&mut beside, letters).await;
        // And what one file takes is not there for the next.
        let (half, quarter) = (32 << 20, 16 << 20);
        let read = [format!("{half}  a file"), format!("{quarter}  another")];
        assert_eq!(beside.texts, read);
        assert_eq!(beside.file_of(1), Some("content[1].source"));
        assert_eq!((beside.files, beside.unscanned.said()), (3, None));
    }

    #[tokio::test]
    async fn a_reader_that_fails_has_read_nothing() {
        fn fails(_: &[u8], _: &Limits, _: &mut Left) -> Outcome {
            panic!("as a reader may")
        }
        let mut beside = holding(&[A]);
        read_with(&mut beside, fails).await;
        assert_eq!((beside.files, beside.texts.len()), (0, 0));
        let why = beside.unscanned.refused(Default::default()).unwrap();
        assert!(why.contains("because it could not be read"), "{why}");
        // The next call is read.
        let mut beside = holding(&[A]);
        read_with(&mut beside, letters).await;
        assert_eq!(beside.files, 1);
    }

    /// The threads that serve calls do not wait for a file to be read.
    #[tokio::test]
    async fn a_file_is_read_beside_the_calls_that_are_served() {
        static SERVED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        fn waits(bytes: &[u8], limits: &Limits, left: &mut Left) -> Outcome {
            for _ in 0..1000 {
                if SERVED.load(std::sync::atomic::Ordering::SeqCst) {
                    return letters(bytes, limits, left);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Outcome::Unread(Why::Failed)
        }
        let mut beside = holding(&[A]);
        let other = async { SERVED.store(true, std::sync::atomic::Ordering::SeqCst) };
        tokio::join!(read_with(&mut beside, waits), other);
        assert_eq!(beside.files, 1);
    }

    /// Two alphabets give two files, and the stricter answer is the one of the document.
    #[tokio::test]
    async fn a_file_in_two_readings_is_read_when_both_are() {
        fn one_of_them(bytes: &[u8], limits: &Limits, left: &mut Left) -> Outcome {
            if bytes.len().is_multiple_of(2) {
                return Outcome::Unread(Why::Archive);
            }
            letters(bytes, limits, left)
        }
        let source = |data: &str| serde_json::json!({ "content": [{ "type": "document", "source": { "type": "base64", "data": data } }] });
        for (data, files) in [("UEsDBP/+YWJj", 1), ("UEsDBP/+YWJj_-__", 0)] {
            let mut beside = crate::wire::documents_of(&source(data));
            assert_eq!(beside.unscanned.said().as_deref(), Some("1 document(s)"));
            read_with(&mut beside, one_of_them).await;
            assert_eq!(beside.files, files, "{data}");
        }
    }
}
