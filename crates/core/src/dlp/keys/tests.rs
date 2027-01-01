//! Every key here is invented: its letters are counted out, and no vendor gave it.

use super::super::{mask_text, redact, scan, scan_json, scan_open, scan_pii, scan_to_name};
use super::*;

/// The letters of random text in `alphabet`, the same in every run.
fn noise(alphabet: &[u8], letters: usize) -> String {
    assert!(alphabet.len().is_power_of_two());
    let bits = alphabet.len().trailing_zeros();
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut out = String::with_capacity(letters + 64);
    while out.len() < letters {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let mut word = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        for _ in 0..64 / bits {
            // The high bits are the good ones.
            out.push(char::from(alphabet[(word >> (64 - bits)) as usize]));
            word <<= bits;
        }
    }
    out
}

const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const HEX: &[u8] = b"0123456789abcdef";

/// So many letters and digits of both cases, never two alike beside each other.
fn letters(n: usize) -> String {
    let all = b"a1Bc2De3Fg4Hi5Jk6Lm7No8Pq9Rs0Tu";
    (0..n).map(|i| char::from(all[i % all.len()])).collect()
}

fn hex(n: usize) -> String {
    (0..n).map(|i| char::from(HEX[i * 7 % 16])).collect()
}

/// Keys that say who gave them in more than a short prefix.
fn known_by_structure() -> Vec<(&'static str, String)> {
    let a = |n| letters(n);
    vec![
        // OpenAI's four, with the mark at each place it is known to stand.
        ("openai_key", format!("sk-{}T3BlbkFJ{}", a(20), a(20))),
        ("openai_key", format!("sk-proj-{}T3BlbkFJ{}", a(58), a(58))),
        ("openai_key", format!("sk-proj-{}T3BlbkFJ{}", a(74), a(74))),
        (
            "openai_key",
            format!("sk-svcacct-{}T3BlbkFJ{}", a(74), a(74)),
        ),
        ("openai_key", format!("sk-admin-{}T3BlbkFJ{}", a(58), a(58))),
        ("openai_key", format!("sk-or-v1-{}", hex(64))),
        ("anthropic_key", format!("sk-ant-api03-{}AA", a(93))),
        ("anthropic_key", format!("sk-ant-admin01-{}AA", a(93))),
        ("anthropic_key", format!("sk-ant-oat01-{}AA", a(93))),
        ("aws_access_key", format!("AKIA{}", AWS)),
        ("google_api_key", format!("AIzaSy{}", a(33))),
        // CRC32 of the thirty letters is 0x8b657f68.
        ("github_token", github("ghp_")),
        ("github_token", github("ghs_")),
        (
            "slack_token",
            format!("xoxb-{}-{}-{}", "1".repeat(12), "2".repeat(13), a(24)),
        ),
    ]
}

/// What a key id of AWS is after its prefix.
const AWS: &str = "QWERTYUIOP234567";

/// A token with the checksum GitHub gives it.
fn github(prefix: &str) -> String {
    format!("{prefix}{GITHUB_BODY}{GITHUB_SUM}")
}
const GITHUB_BODY: &str = "a1Bc2De3Fg4Hi5Jk6Lm7No8Pq9Rs0T";
const GITHUB_SUM: &str = "2YGskC";

/// Keys that are `sk-` and letters, as many vendors and a gateway's own are, and those
/// of a known prefix with nothing else to know them by.
fn known_by_prefix() -> Vec<(&'static str, String)> {
    vec![
        ("openai_key", format!("sk-{}", hex(32))),
        ("openai_key", format!("sk-{}", letters(22))),
        ("openai_key", format!("sk-{}", letters(48))),
        ("openai_key", format!("sk-None-{}", letters(40))),
        ("openai_key", format!("sk-proj-{}", letters(40))),
        ("openai_key", "sk-gateway-per-agent-0123456789".to_string()),
        ("anthropic_key", format!("sk-ant-{}", letters(24))),
        ("google_api_key", format!("AIza{}", letters(35))),
        ("github_token", format!("ghp_{}", letters(36))),
        ("slack_token", format!("xoxp-{}", letters(12))),
    ]
}

fn every_key() -> Vec<(&'static str, String)> {
    [known_by_structure(), known_by_prefix()].concat()
}

type Found = (String, usize, usize);
const NOTHING: [Found; 0] = [];

/// What is found in `text`, and where.
fn found(text: &str) -> Vec<Found> {
    let found = scan(text).into_iter();
    found
        .map(|f| (f.kind.to_string(), f.start, f.end))
        .collect()
}

#[track_caller]
fn finds(before: &str, (kind, key): &(&'static str, String), after: &str) {
    let text = format!("{before}{key}{after}");
    let end = before.len() + key.len();
    assert_eq!(
        found(&text),
        [(kind.to_string(), before.len(), end)],
        "{text}"
    );
    assert_eq!(scan_to_name(&text)[0].start, before.len(), "{text}");
}

// --- what is no key ---

#[test]
fn random_base64url_has_no_key_in_it() {
    let text = noise(BASE64URL, 8 << 20);
    // It is what the fault was: the short prefix and twenty letters, many times.
    let prefixes = text.match_indices("sk-").count();
    assert!(prefixes > 16, "{prefixes}");
    assert_eq!(found(&text), NOTHING);
    assert!(scan_pii(&text).is_empty());
}

#[test]
fn other_random_text_has_no_key_in_it() {
    for (alphabet, prefix, letters) in [
        (BASE32, "AKIA", 8 << 20),
        (BASE64, "", 2 << 20),
        (HEX, "", 1 << 20),
    ] {
        let text = noise(alphabet, letters);
        assert!(prefix.is_empty() || text.contains(prefix));
        assert_eq!(found(&text), NOTHING);
        assert!(scan_pii(&text).is_empty());
    }
}

#[test]
fn the_notes_of_a_reasoning_model_are_no_key() {
    let notes = format!(
        "gAAAAABn{}{}{}",
        letters(40),
        "sk-Xy0_-aZ9bY8cX7dW6eV5fU4",
        letters(40)
    );
    for field in ["data", "encrypted_content", "signature", "thinking"] {
        let body = format!(r#"{{"reasoning_details":[{{"type":"x","{field}":"{notes}"}}]}}"#);
        assert!(scan_json(&body, true, true).unwrap().secrets.is_empty());
    }
}

#[test]
fn a_word_that_ends_in_the_prefix_is_no_key() {
    for text in [
        "risk-management-process-standards",
        "see task-admin-dashboard-settings-page",
        "/docs/disk-encryption-and-recovery-keys",
        "the-desk-ant-farm-instructions-2026",
        "[ask-me-anything-about-the-new-release",
        "task-ant-colony-optimisation-solver",
    ] {
        assert_eq!(found(text), NOTHING, "{text}");
    }
}

#[test]
fn a_short_prefix_inside_a_run_is_no_key() {
    for (_, key) in known_by_prefix() {
        let long = letters(32);
        let after_a_line = ["_", "-", "--", "_-"].map(|line| format!("{long}{line}"));
        for before in ["x".into(), "7".into(), long.clone()]
            .into_iter()
            .chain(after_a_line)
        {
            let text = format!("{before}{key}");
            assert_eq!(found(&text), NOTHING, "{text}");
        }
    }
    // A workspace is a longer number than that.
    assert_eq!(found("qxoxb-1-abcdefghijkl"), NOTHING);
    assert_eq!(found(&format!("234567AKIA{AWS}")), NOTHING);
    assert_eq!(found(&format!("XAKIA{AWS}")), NOTHING);
}

#[test]
fn a_github_token_inside_a_run_is_one_only_with_its_checksum() {
    let good = github("ghp_");
    finds("x", &("github_token", good.clone()), "");
    for i in [4, 20, 33, 34, 39] {
        let mut bad = good.clone().into_bytes();
        bad[i] = if bad[i] == b'z' { b'y' } else { b'z' };
        let bad = String::from_utf8(bad).unwrap();
        assert_eq!(found(&format!("x{bad}")), NOTHING, "{bad}");
        // On its own its prefix is enough, whatever its checksum is.
        finds(" ", &("github_token", bad), "");
    }
}

#[test]
fn the_checksum_is_the_one_github_uses() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
    // A checksum that is small has zeros in front.
    let small = (0..200_000_u32)
        .map(|n| format!("{n:030}"))
        .find(|body| crc32(body.as_bytes()) < 62 * 62 * 62)
        .unwrap();
    let digits = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let sum = crc32(small.as_bytes()) as usize;
    let of = |n: usize| char::from(digits[n % 62]);
    let sum: String = [of(sum / 3844), of(sum / 62), of(sum)].iter().collect();
    assert!(has_github_checksum(format!("{small}000{sum}").as_bytes()));
}

// --- what is one ---

#[test]
fn a_key_that_stands_apart_is_found() {
    for key in every_key() {
        for before in [
            "",
            "\"",
            "'",
            "`",
            "=",
            "OPENAI_API_KEY=",
            ":",
            "key: ",
            "\n",
            "\t",
            "(",
            "[",
            "<",
            ",",
            "|",
            "@",
            "https://a.example/?k=",
            "https://a.example/",
            "+",
            "-",
            "--",
            "_",
            "say __",
            "my_",
            "backup-",
            "MY_SERVICE_2_OPENAI_KEY_FOR_ALL_OF_THE_TESTS_",
            "MyService_OpenAi_Key_2_For_All_Of_The_Tests_",
            "the-key-of-a-service-with-a-long-name-2-",
            "thekeyofaservicewithalongname2withoutcapitals_",
            "THEKEYOFASERVICEWITHALONGNAME2WITHOUTSMALLONES_",
            "aServiceWithANameOfMoreThanThirtyTwo_",
            "----------------------------------------",
            "~~",
            "**",
            "ключ",
            "鍵",
            "é",
            "-----END CERTIFICATE-----",
        ] {
            finds(before, &key, "\" and more");
        }
    }
}

#[test]
fn a_key_after_an_escape_nobody_decoded_is_found() {
    for key in every_key() {
        for before in [
            r"a\n",
            r"a\r",
            r"a\t",
            r"a\b",
            r"a\f",
            r"a\0",
            r"a\v",
            r"a\a",
            r"a\e",
            r"a\012",
            r"a\x3d",
            r"a\x3D",
            r"a\u003d",
            r"a\\n",
            r"a\n-",
            "k%3D",
            "k%3d",
            "k%253D",
            "k%25253D",
            "k=3D",
            r"\x1b[32m",
            "\u{1b}[0m",
            "\u{1b}[1;31m",
            "\u{1b}[38;2;255;100;150m",
            "\u{1b}[0K",
        ] {
            finds(before, &key, "");
        }
    }
}

#[test]
fn a_letter_that_only_looks_like_an_escape_is_none() {
    let key = format!("sk-{}", letters(24));
    for before in ["n", "3D", "a%zz3D", "[m", "[32", "u003d", r"\q", "=3d"] {
        assert_eq!(found(&format!("{before}{key}")), NOTHING, "{before}");
    }
}

#[test]
fn a_key_with_a_structure_is_found_inside_a_run() {
    for key in known_by_structure() {
        for before in [
            "x",
            "token",
            &format!("{}_", letters(40)),
            &format!("gAAAA{}q", letters(300)),
        ] {
            finds(before, &key, "");
        }
    }
}

#[test]
fn a_key_hidden_in_encrypted_notes_is_found() {
    // A false one stands right before it, and may not hide it.
    let notes = format!("gAAAA{}sk-{}q", noise(BASE32, 50), letters(7));
    for (kind, key) in known_by_structure() {
        let body = format!(r#"{{"encrypted_content":"{notes}{key}"}}"#);
        let secrets = scan_json(&body, true, false).unwrap().secrets;
        assert!(secrets.iter().any(|f| f.kind == kind), "{key}");
        let left = redact(&body, &secrets);
        assert!(!left.contains(&key[key.len() - 20..]), "{left}");
    }
}

#[test]
fn a_false_match_does_not_hide_the_key_after_it() {
    let key = ("anthropic_key", format!("sk-ant-api03-{}AA", letters(93)));
    finds(&format!("q{}sk-{}", letters(9), letters(5)), &key, "");
    // The false one is of the same vendor, and takes some of the letters of the key.
    let key = ("openai_key", format!("sk-or-v1-{}", hex(64)));
    finds(&format!("q{}sk-{}", letters(9), letters(5)), &key, "");
    // Two that are glued, and one that stands apart after them.
    let bare = ("openai_key", format!("sk-{}", letters(24)));
    finds(
        &format!("qsk-{}qsk-{} ", letters(30), letters(30)),
        &bare,
        "",
    );
}

#[test]
fn the_mark_of_openai_is_looked_for_in_the_key_and_near() {
    let with = |between: usize, after: usize| {
        format!("qsk-{}T3BlbkFJ{}", letters(between), letters(after))
    };
    let is_found = |text: &str| !found(text).is_empty();
    // `sk-` is three, so the mark is two hundred from the start of it.
    assert!(is_found(&with(197, 20)));
    assert!(!is_found(&with(198, 20)));
    assert!(!is_found(&with(20, 19)));
    // What ends the run ends the key.
    assert!(!is_found(&format!(
        "qsk-{} T3BlbkFJ{}",
        letters(30),
        letters(30)
    )));
    assert!(!is_found(&format!(
        "qsk-{}T3BlbkFJ{}.{}",
        letters(30),
        letters(9),
        letters(30)
    )));
    // The one it is asked about first has none near, the next has.
    let two = format!("qsk-{}{}", letters(300), with(20, 20));
    assert_eq!(found(&two).len(), 1);
    assert_eq!(found(&two)[0].1, 305);
    // What was read ahead for one run says nothing about the next.
    let two = format!("qsk-{} x{}", letters(30), &with(20, 20)[1..]);
    assert_eq!(found(&two), [("openai_key".into(), 36, two.len())]);
    let old = format!("{}. {}sk-{}", with(20, 5), letters(40), letters(40));
    assert_eq!(found(&old), NOTHING);
}

#[test]
fn a_bearer_token_is_named_as_before() {
    let text = format!("Authorization: Bearer sk-{}", letters(40));
    assert_eq!(found(&text), [("bearer_token".into(), 15, text.len())]);
}

#[test]
fn all_of_a_key_is_masked() {
    for (kind, key) in every_key() {
        let text = format!("KEY={key} end");
        let masked = mask_text(&text, true, false);
        assert_eq!(masked, format!("KEY=[REDACTED:{kind}] end"));
    }
}

#[test]
fn a_search_stops_at_one_more_than_it_may_find() {
    let text = format!("sk-{} ", letters(24)).repeat(50);
    assert_eq!(scan_open(&text, 9).0.len(), 10);
}

/// Most have tens of thousands of matches that are not taken.
#[test]
fn hostile_text_takes_time_in_proportion() {
    let (short, long) = (letters(22), letters(25));
    let many = |unit: &str| unit.repeat((2 << 20) / unit.len());
    for text in [
        many("sk-"),
        many("sk-ant-"),
        many(&format!("xsk-{long}T3BlbkFJ.")),
        many(&format!("xsk-{short}")) + "T3BlbkFJ",
        many("T3BlbkFJ"),
        many("AIza"),
        many("xoxb-1"),
        many(&format!("ghp_{}", letters(36))),
        many("-"),
        many("q"),
    ] {
        let text = format!("{}{text}sk-{short}", letters(40));
        let started = std::time::Instant::now();
        scan(&text);
        // In proportion it is a second or two in a debug build, and otherwise hours.
        assert!(started.elapsed().as_secs() < 60, "{}", &text[40..80]);
    }
}

// --- phone numbers ---

#[test]
fn a_plus_inside_base64_begins_no_phone_number() {
    let run = letters(32);
    assert!(scan_pii(&format!("{run}+14155552671/{run}")).is_empty());
    assert!(scan_pii(&format!("ab/+{run}+14155552671+{run}")).is_empty());
    for after in ["", " ", "\"", "=", ","] {
        assert_eq!(scan_pii(&format!("{run}+14155552671{after}")).len(), 1);
    }
    for before in [
        "",
        "call",
        "tel:",
        "wa.me/",
        "?to=",
        &format!("{run}/"),
        &format!("{run}="),
        &format!("{} ", run),
        &run[1..],
        &"a".repeat(40),
        "Please+call+Ann+at+10am+or+later+on",
    ] {
        let text = format!("{before}+14155552671/ok");
        let found = scan_pii(&text);
        assert_eq!(found.len(), 1, "{text}");
        let end = text.len() - "/ok".len();
        assert_eq!((found[0].start, found[0].end), (before.len(), end));
    }
}

#[test]
fn phone_numbers_in_a_row_are_all_found() {
    let text = "+14155552671+14155552672+14155552673+14155552674";
    assert_eq!(scan_pii(text).len(), 4);
}
