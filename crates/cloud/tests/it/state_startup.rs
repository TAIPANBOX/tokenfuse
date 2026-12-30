//! A state file the control plane cannot use stops it, and stays stopped
//! (CLAUDE.md invariant 172).
//!
//! Runs the real `tokenfuse-cloud` binary, the technique `cors_startup.rs`
//! uses: the process either exits, which is the refusal, or reports that it is
//! listening, which means it started.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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

/// A control plane that is listening, on a port of its own.
fn run(data: &Path) -> (Child, String) {
    run_with(data, &[])
}

fn run_with(data: &Path, more: &[(&str, &str)]) -> (Child, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tokenfuse-cloud"))
        .envs(more.iter().copied())
        .env_remove("TOKENFUSE_CLOUD_CORS_ORIGINS")
        .env_remove(FLAG)
        .env("TOKENFUSE_CLOUD_KEYS", "k1:acme:admin")
        .env("TOKENFUSE_CLOUD_DATA", data)
        .env("TOKENFUSE_CLOUD_HOST", "127.0.0.1")
        .env("PORT", "0")
        .env("RUST_LOG", "info")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn tokenfuse-cloud");
    let stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        let Ok(line) = rx.recv_timeout(Duration::from_millis(100)) else {
            continue;
        };
        if let Some(at) = line.find("listening on ") {
            let addr = line[at + "listening on ".len()..]
                .split_whitespace()
                .next()
                .expect("an address")
                .to_string();
            // Keep draining so the plane never blocks on its own log.
            std::thread::spawn(move || while rx.recv().is_ok() {});
            return (child, addr);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("the control plane never listened");
}

fn set_budget(addr: &str, run: &str) {
    let body = r#"{"budget_usd":0.5}"#;
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "POST /v1/runs/{run}/budget HTTP/1.1\r\nHost: {addr}\r\n\
         Authorization: Bearer k1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("send");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("answer");
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

fn holds(data: &Path, needle: &str) -> bool {
    std::fs::read_to_string(data).is_ok_and(|s| s.contains(needle))
}

#[test]
fn a_change_reaches_the_state_file_while_the_plane_runs() {
    let dir = scratch("autosave");
    let data = dir.join("state.json");
    let (mut child, addr) = run(&data);

    set_budget(&addr, "saved-while-running");

    let deadline = Instant::now() + Duration::from_secs(15);
    while !holds(&data, "saved-while-running") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    let store = Store::new();
    store.load(&data).expect("the file the plane wrote loads");
    assert!(holds(&data, "saved-while-running"));
}

#[cfg(unix)]
#[test]
fn a_change_made_just_before_sigterm_is_saved() {
    let dir = scratch("sigterm");
    let data = dir.join("state.json");
    let (mut child, addr) = run(&data);
    // The first autosave pass is behind us; the next is two seconds away.
    std::thread::sleep(Duration::from_millis(300));

    set_budget(&addr, "saved-at-the-stop");
    let sent = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(sent.success());

    let deadline = Instant::now() + Duration::from_secs(9);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the control plane did not stop within nine seconds of SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(0), "a requested stop is a clean exit");
    assert!(holds(&data, "saved-at-the-stop"), "the last change is kept");
}

/// An open connection that sends nothing must not hold the stop past the
/// supervisor's patience.
#[cfg(unix)]
#[test]
fn an_open_stream_does_not_hold_the_stop() {
    let dir = scratch("sigterm-stream");
    let data = dir.join("state.json");
    let (mut child, addr) = run(&data);
    let mut stream = TcpStream::connect(&addr).expect("connect");
    write!(
        stream,
        "GET /v1/stream HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer k1\r\n\r\n"
    )
    .expect("send");
    let mut first = [0u8; 12];
    stream.read_exact(&mut first).expect("a stream opens");
    assert_eq!(&first, b"HTTP/1.1 200");

    set_budget(&addr, "saved-with-a-stream-open");
    let sent = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(sent.success());

    let deadline = Instant::now() + Duration::from_secs(9);
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("an open stream held the stop past nine seconds");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(0));
    assert!(holds(&data, "saved-with-a-stream-open"));
}

#[cfg(unix)]
#[test]
fn a_corrupt_file_that_cannot_be_set_aside_refuses_even_with_the_flag() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("cannot-set-aside");
    let data = dir.join("state.json");
    std::fs::write(&data, BROKEN).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    // A process that writes through permissions (root) cannot show this.
    if std::fs::write(dir.join("probe"), b"x").is_ok() {
        return;
    }

    for start_empty in [false, true] {
        let (code, log) = start(&data, start_empty);
        assert_eq!(code, Some(2), "start_empty={start_empty}:\n{log}");
        assert_eq!(std::fs::read(&data).unwrap(), BROKEN, "{log}");
        assert!(set_aside(&dir).is_empty(), "{log}");
        assert!(log.contains("by hand"), "says what to do:\n{log}");
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// A client that opens a connection and never finishes a request's head is given up on, at
/// the limit the operator set (gateway CLAUDE.md invariant 189). Without that wiring the
/// connection is there until the client goes, so the read is bounded.
#[test]
fn a_connection_that_never_finishes_a_head_is_ended() {
    const LIMIT: &str = "TOKENFUSE_REQUEST_HEAD_TIMEOUT_SECS";
    let data = scratch("slow-head").join("state.json");
    let refused = Command::new(env!("CARGO_BIN_EXE_tokenfuse-cloud"))
        .env("TOKENFUSE_CLOUD_DATA", &data)
        .env("PORT", "0")
        .env(LIMIT, "soon")
        .output()
        .expect("spawn tokenfuse-cloud");
    assert_eq!(refused.status.code(), Some(2));
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(said.contains(LIMIT) && said.contains("soon"), "{said}");

    let (mut child, addr) = run_with(&data, &[(LIMIT, "1")]);
    let mut slow = TcpStream::connect(&addr).expect("connect");
    slow.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("a bound");
    write!(slow, "GET /healthz HTTP/1.1\r\nHost: ").expect("send");
    let ended = match slow.read_to_end(&mut Vec::new()) {
        Ok(_) => true,
        Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
    };
    let _ = child.kill();
    let _ = child.wait();
    assert!(ended, "the connection is still open");
}
