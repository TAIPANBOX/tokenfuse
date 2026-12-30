//! Invariant 197: a `tokenfuse` report that failed says so in its exit code, because a
//! script reads that and not the words on stderr.

use std::process::Command;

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
        assert_eq!(words.is_empty(), code == 0, "{args:?}: {words}");
    }
}
