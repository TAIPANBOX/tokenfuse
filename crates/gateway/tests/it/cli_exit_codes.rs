//! Invariant 197: a `tokenfuse` report that failed says so in its exit code, because a
//! script reads that and not the words on stderr. A trace that cannot be read is such a
//! failure, and not an empty trace.

use std::process::Command;

use tokenfuse_gateway::sink::{EventSink, ParquetSink};

use super::focus_1_5_is_the_ratified_shape::sent;

fn code_of(args: &[&str], data: &std::path::Path) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .args(args)
        .env("TOKENFUSE_DATA_DIR", data)
        .env_remove("TOKENFUSE_UPSTREAM")
        .output()
        .expect("the tokenfuse binary runs");
    let words = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code(), words)
}

#[test]
fn a_report_that_failed_exits_non_zero_and_one_that_did_not_exits_0() {
    let nothing = std::env::temp_dir().join(format!("tf-exit-codes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&nothing);
    for (args, code) in [
        (&["sql", "select nothing from nowhere"][..], 1),
        (&["backtest", "--max-steps", "3"], 1),
        (&["compliance", "--scan-report", "/no/such/report.json"], 1),
        // Asked for nothing that can be done.
        (&["sql"], 2),
        (&["backtest"], 2),
        // Nothing recorded yet is an answer, not a failure.
        (&["savings"], 0),
        (&["compliance", "--json"], 0),
    ] {
        let (got, words) = code_of(args, &nothing);
        assert_eq!(got, Some(code), "{args:?}: {words}");
        assert!(code == 0 || !words.is_empty(), "{args:?}");
    }
}

/// Every report over a trace of one readable file and `broken`, which must be named.
fn assert_named(what: &str, broken: &[u8]) {
    let dir = std::env::temp_dir().join(format!("tf-broken-{}-{what}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sink = ParquetSink::new(&dir, 1).unwrap();
    sink.record(sent("r1", "claude-haiku-5-5", "", [10, 0, 0, 0, 5], 1_000));
    drop(sink);
    let reports: [&[&str]; 5] = [
        &["savings"],
        &["compliance"],
        &["compliance", "--json"],
        &["compliance", "--markdown"],
        &["backtest", "--max-steps", "3"],
    ];
    for args in reports {
        let (got, words) = code_of(args, &dir);
        assert_eq!(got, Some(0), "{what}, whole, {args:?}: {words}");
    }
    let file = dir.join("calls-broken.parquet");
    std::fs::write(&file, broken).unwrap();
    for args in reports {
        let (got, words) = code_of(args, &dir);
        assert_eq!(got, Some(1), "{what}, {args:?}: {words}");
        assert!(
            words.contains(file.to_str().unwrap()),
            "{what}, {args:?} names the file: {words}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_trace_that_cannot_be_read_is_not_an_empty_one() {
    assert_named("cut-short", b"PAR1");
    // The reader takes the words before the last four bytes for a length.
    assert_named("no-parquet", b"PAR1 and nothing a reader knows PAR1");
    assert_named("empty", b"");
}

#[test]
fn a_damaged_scan_report_is_named_with_its_line() {
    let dir = std::env::temp_dir().join(format!("tf-broken-scan-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("scan.json");
    std::fs::write(&file, "{\n  \"findings\": oops\n}\n").unwrap();
    let file = file.to_str().unwrap();
    let (got, words) = code_of(&["compliance", "--scan-report", file], &dir);
    assert_eq!(got, Some(1), "{words}");
    assert!(words.contains(file) && words.contains("line 2"), "{words}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_report_with_no_trace_says_that_there_is_none() {
    let nothing = std::env::temp_dir().join(format!("tf-no-trace-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&nothing);
    for args in [
        &["savings"][..],
        &["compliance"],
        &["compliance", "--json"],
        &["compliance", "--markdown"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
            .args(args)
            .env("TOKENFUSE_DATA_DIR", &nothing)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        let said = [out.stdout, out.stderr].concat();
        let said = String::from_utf8_lossy(&said);
        assert!(said.contains("no trace yet at"), "{args:?}: {said}");
    }
}
