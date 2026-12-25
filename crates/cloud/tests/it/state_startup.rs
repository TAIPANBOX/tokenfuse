//! A state file the control plane cannot use stops it, and stays stopped
//! (CLAUDE.md invariant 172).
//!
//! Runs the real `tokenfuse-cloud` binary, the technique `cors_startup.rs`
//! uses: the process either exits, which is the refusal, or reports that it is
//! listening, which means it started.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokenfuse_cloud::Store;

const FLAG: &str = "TOKENFUSE_CLOUD_START_EMPTY";

/// `None` means it listened (and was killed); `Some(code)` means it exited.
fn start(data: &Path, start_empty: bool) -> (Option<i32>, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tokenfuse-cloud"));
    cmd.env_remove("TOKENFUSE_CLOUD_KEYS")
        .env_remove("TOKENFUSE_CLOUD_CORS_ORIGINS")
        .env_remove(FLAG)
        .env("TOKENFUSE_CLOUD_DATA", data)
        .env("TOKENFUSE_CLOUD_HOST", "127.0.0.1")
        .env("PORT", "0")
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if start_empty {
        cmd.env(FLAG, "1");
    }
    let mut child = cmd.spawn().expect("spawn tokenfuse-cloud");

    let (tx, rx) = mpsc::channel::<String>();
    for stream in [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut log = String::new();
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            while let Ok(line) = rx.recv_timeout(Duration::from_millis(200)) {
                log.push_str(&line);
                log.push('\n');
            }
            return (status.code(), log);
        }
        if let Ok(line) = rx.recv_timeout(Duration::from_millis(100)) {
            log.push_str(&line);
            log.push('\n');
            if line.contains("listening on") {
                let _ = child.kill();
                let _ = child.wait();
                return (None, log);
            }
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the control plane neither listened nor exited, log:\n{log}");
        }
    }
}

/// An empty scratch directory of its own.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tf-state-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The files set aside next to `state.json`, with their contents.
fn set_aside(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("state.json.corrupt-")
        })
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    found.sort();
    found
}

fn write_good_state(path: &Path) {
    let store = Store::new();
    store.set_budget("acme", "r1", 500_000);
    store.save(path).expect("save");
}

const BROKEN: &[u8] = b"{\"orgs\": {\"acme\": ";

#[test]
fn a_corrupt_state_file_is_set_aside_and_the_start_is_refused() {
    for (name, bytes) in [("truncated", BROKEN), ("empty", &b""[..])] {
        let dir = scratch(&format!("corrupt-{name}"));
        let data = dir.join("state.json");
        std::fs::write(&data, bytes).unwrap();

        let (code, log) = start(&data, false);

        assert_eq!(code, Some(2), "{name}: a corrupt file must exit 2:\n{log}");
        assert!(!data.exists(), "{name}: the file is set aside:\n{log}");
        let kept = set_aside(&dir);
        assert_eq!(kept.len(), 1, "{name}: {kept:?}\n{log}");
        assert_eq!(kept[0].1, bytes, "{name}: the bytes are kept as they were");
        assert!(
            log.contains(&kept[0].0) && log.contains(FLAG),
            "{name}: the refusal names the kept file and the way out:\n{log}"
        );
    }
}

#[test]
fn a_restart_after_the_file_was_set_aside_is_refused_until_it_is_restored() {
    let dir = scratch("restart");
    let data = dir.join("state.json");
    std::fs::write(&data, BROKEN).unwrap();
    let (first, _) = start(&data, false);
    assert_eq!(first, Some(2));

    for attempt in 0..2 {
        let (code, log) = start(&data, false);
        assert_eq!(code, Some(2), "restart {attempt} must be refused:\n{log}");
        assert!(!data.exists(), "no empty state was written:\n{log}");
        assert!(log.contains("state.json.corrupt-"), "{log}");
    }

    write_good_state(&data);
    let (code, log) = start(&data, false);
    assert_eq!(code, None, "a restored file starts:\n{log}");
    assert_eq!(set_aside(&dir).len(), 1, "the kept file is not touched");
}

#[test]
fn the_start_empty_flag_starts_and_leaves_the_kept_file_and_a_state_file() {
    let dir = scratch("flag");
    let data = dir.join("state.json");
    std::fs::write(&data, BROKEN).unwrap();
    let (first, _) = start(&data, false);
    assert_eq!(first, Some(2));

    let (code, log) = start(&data, true);
    assert_eq!(code, None, "the flag starts empty:\n{log}");
    assert!(
        log.contains("STARTING WITH EMPTY STATE"),
        "an empty start is loud:\n{log}"
    );
    assert!(data.exists(), "the empty state is written at once:\n{log}");
    assert_eq!(set_aside(&dir).len(), 1);

    let (code, log) = start(&data, false);
    assert_eq!(code, None, "and the flag is not needed again:\n{log}");
}

#[test]
fn the_start_empty_flag_on_a_corrupt_file_still_keeps_the_file() {
    let dir = scratch("flag-first");
    let data = dir.join("state.json");
    std::fs::write(&data, BROKEN).unwrap();

    let (code, log) = start(&data, true);
    assert_eq!(code, None, "{log}");
    let kept = set_aside(&dir);
    assert_eq!(kept.len(), 1, "{log}");
    assert_eq!(kept[0].1, BROKEN);
}

#[test]
fn the_start_empty_flag_does_not_wipe_a_good_state_file() {
    let dir = scratch("flag-good");
    let data = dir.join("state.json");
    write_good_state(&data);
    let before = std::fs::read(&data).unwrap();

    let (code, log) = start(&data, true);

    assert_eq!(code, None, "{log}");
    assert_eq!(std::fs::read(&data).unwrap(), before, "{log}");
    assert!(log.contains(FLAG), "a left-over flag is said:\n{log}");
}

#[test]
fn a_file_set_aside_earlier_is_not_overwritten() {
    let dir = scratch("no-clobber");
    let data = dir.join("state.json");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for second in now.saturating_sub(5)..now + 120 {
        std::fs::write(dir.join(format!("state.json.corrupt-{second}")), b"older").unwrap();
    }
    std::fs::write(&data, BROKEN).unwrap();

    let (code, log) = start(&data, false);

    assert_eq!(code, Some(2), "{log}");
    let kept = set_aside(&dir);
    assert_eq!(kept.len(), 126, "one more file than before:\n{log}");
    assert_eq!(kept.iter().filter(|(_, b)| b == b"older").count(), 125);
    assert_eq!(kept.iter().filter(|(_, b)| b == BROKEN).count(), 1);
}

#[test]
fn a_state_file_that_cannot_be_read_refuses_and_stays_where_it_is() {
    // A directory at the path: reading it fails with an I/O error that is not
    // "not found", whoever runs the test.
    let dir = scratch("unreadable");
    let data = dir.join("state.json");
    std::fs::create_dir(&data).unwrap();

    for start_empty in [false, true] {
        let (code, log) = start(&data, start_empty);
        assert_eq!(code, Some(2), "start_empty={start_empty}:\n{log}");
        assert!(data.is_dir(), "left where it is:\n{log}");
        assert!(set_aside(&dir).is_empty(), "not renamed:\n{log}");
    }
}

#[cfg(unix)]
#[test]
fn a_state_file_without_read_permission_refuses_and_is_not_renamed() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("eacces");
    let data = dir.join("state.json");
    write_good_state(&data);
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o000)).unwrap();
    // A process that reads through permissions (root) cannot show this.
    if std::fs::read(&data).is_ok() {
        return;
    }

    let (code, log) = start(&data, false);

    assert_eq!(code, Some(2), "{log}");
    assert!(data.exists(), "{log}");
    assert!(set_aside(&dir).is_empty(), "{log}");
}

#[test]
fn a_first_start_and_an_existing_good_file_start_as_before() {
    let empty_volume = scratch("first");
    let (code, log) = start(&empty_volume.join("state.json"), false);
    assert_eq!(code, None, "an empty volume is a first start:\n{log}");
    assert!(!empty_volume.join("state.json").exists(), "{log}");

    let dir = scratch("first-nodir");
    let (code, log) = start(&dir.join("not-yet").join("state.json"), false);
    assert_eq!(code, None, "a missing directory is a first start:\n{log}");

    let dir = scratch("good");
    let data = dir.join("state.json");
    write_good_state(&data);
    let (code, log) = start(&data, false);
    assert_eq!(code, None, "a good file starts:\n{log}");
    assert!(set_aside(&dir).is_empty(), "{log}");
}
