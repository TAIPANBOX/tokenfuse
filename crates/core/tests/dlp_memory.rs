//! What `scan_json` and `mask_json` hold at their peak beyond the text they are
//! given, with a scanner and without one, counted by the allocator. A deployment
//! plans its memory by it, so the bounds are hard. Its own file: nothing else may
//! allocate while it counts.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::Instant;
use tokenfuse_core::dlp::engine::Scanner;
use tokenfuse_core::dlp::{mask_json, scan_json};

struct Counting;

static NOW: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn more(n: usize) {
    PEAK.fetch_max(NOW.fetch_add(n, Relaxed) + n, Relaxed);
}

// SAFETY: every call goes to the system's allocator as it came.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        more(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        NOW.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(at, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn peak<T>(run: impl FnOnce() -> T) -> (usize, T) {
    let before = NOW.load(Relaxed);
    PEAK.store(before, Relaxed);
    let out = run();
    (PEAK.load(Relaxed) - before, out)
}

/// `[piece,piece,...]` of about `size` bytes.
fn array(piece: &str, size: usize) -> String {
    let n = size / (piece.len() + 1);
    format!("[{}{piece}]", format!("{piece},").repeat(n - 1))
}

fn string(piece: &str, size: usize) -> String {
    format!("[\"{}\"]", piece.repeat(size / piece.len()))
}

/// JSON in a string of JSON, `times` over.
fn nested(mut text: String, times: usize) -> String {
    for _ in 0..times {
        text = serde_json::to_string(&[text]).unwrap();
    }
    text
}

fn shapes(size: usize) -> Vec<(&'static str, String)> {
    let mut keys = String::from("{");
    let mut addresses = String::from("{");
    for i in 0..size / 16 {
        keys.push_str(&format!("\"k{i:07}\":\"v\","));
        addresses.push_str(&format!("\"a{i:06}@b.cc\":0,"));
    }
    let begin = &format!("-----{} PRIVATE KEY-----", "BEGIN");
    vec![
        ("strings of 8", array("\"abcdefgh\"", size)),
        ("strings of 6", array("\"abcdef\"", size)),
        ("numbers of 13 digits", array("1234567890123", size)),
        ("one string of \\uXXXX", string(r"\u0434", size)),
        ("one string of \\n", string(r"\n", size)),
        (
            "a \\n every 64 letters",
            string(&("a".repeat(62) + r"\n"), size),
        ),
        (
            "JSON in strings, 1 deep",
            nested(string("words and ", size), 1),
        ),
        (
            "JSON in strings, 2 deep",
            nested(string("words and ", size), 2),
        ),
        (
            "JSON in strings, 3 deep",
            nested(string("words and ", size), 3),
        ),
        (
            "JSON in strings, 8 deep",
            nested(string("words and ", size), 8),
        ),
        (
            "strings of 8, 2 deep",
            nested(array("\"abcdefgh\"", size / 2), 2),
        ),
        ("short keys", keys + "\"\":0}"),
        ("addresses, an array", array("\"a@b.cc\"", size)),
        ("addresses, one string", string("a@b.cc ", size)),
        ("addresses, keys", addresses + "\"\":0}"),
        (
            "an address in 100 bytes",
            string(&("words ".repeat(15) + "a@b.cc. "), size),
        ),
        (
            "addresses, 3 deep",
            nested(array("\"a@b.cc\"", size / 3), 3),
        ),
        ("cards, 3 deep", nested(array("4111111111111111", size), 3)),
        ("cards, an array", array("4111111111111111", size)),
        ("numbers of 10 digits", array("1234567890", size)),
        ("one letter words", string("a 1 ", size)),
        ("wide spaces", string("1234\u{a0}567890 \u{434} ", size)),
        ("spaces of no width", string("a\u{200b}1\u{200b}", size)),
        ("BEGIN lines", string(begin, size)),
        (
            "a key left open, then \"ab\"",
            format!("[\"{begin}\",{}", &array("\"ab\"", size)[1..]),
        ),
    ]
}

/// No shape may hold more than this: decoded text goes by the length of the
/// document, and findings have a number they may not pass.
fn bound(text: &str) -> usize {
    text.len() * 13 / 4 + 13 * 1024 * 1024
}

/// The same with everything a scanner may be asked to look for.
fn scanner() -> Scanner {
    Scanner::from_config(
        r#"{"version":1,"packs":{"base":"block","auth":"block","custom":"block",
              "ua":"block","de":"block","us":"block","gb":"block","ch":"block",
              "nl":"block","ie":"block","fr":"block","es":"block","it":"block",
              "dk":"block","se":"block","no":"block"},
            "rules":[{"kind":"pii_x_badge","pattern":"[0-9]{10}","words":["badge"],
                      "level":"high","without_word":"medium"}]}"#,
    )
    .unwrap()
}

fn measure(mib: usize, by: Option<&Scanner>) {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let find = |text: &str| match by {
        Some(scanner) => scan_json(text, true, scanner),
        None => scan_json(text, true, true),
    };
    let write = |text: &str| match by {
        Some(scanner) => mask_json(text, true, scanner),
        None => mask_json(text, true, true),
    };
    // The patterns and their caches are built once and stay.
    let before = NOW.load(Relaxed);
    for (_, text) in shapes(256 * 1024) {
        let _ = (find(&text), write(&text));
    }
    let stays = NOW.load(Relaxed).saturating_sub(before);
    println!("PEAK | patterns and caches, once | {stays} bytes |");
    let who = if by.is_some() { "scanner, " } else { "" };
    let mut over = Vec::new();
    for (name, text) in shapes(mib * 1024 * 1024) {
        let times = |peak: usize| peak as f64 / text.len() as f64;
        let (scan, found) = peak(|| find(&text));
        let started = Instant::now();
        let (mask, masked) = peak(|| write(&text));
        let took = started.elapsed().as_secs_f64();
        let end = found.err().or(masked.err());
        let end = end.map_or("read".to_string(), |e| format!("{e:?}"));
        println!(
            "PEAK | {who}{name} | {mib} MiB | {:.2} | {:.2} | {end} | {took:.1} s |",
            times(scan),
            times(mask)
        );
        if scan.max(mask) > bound(&text) {
            over.push(name);
        }
    }
    assert!(over.is_empty(), "{over:?}");
}

#[test]
fn the_peak_is_a_few_times_the_text() {
    measure(2, None);
}

#[test]
fn the_peak_with_a_scanner_is_a_few_times_the_text() {
    measure(2, Some(&scanner()));
}

/// Minutes in a debug build.
#[test]
#[ignore = "slow; run with --ignored"]
fn the_peak_is_a_few_times_a_large_text() {
    measure(16, None);
    measure(16, Some(&scanner()));
}
