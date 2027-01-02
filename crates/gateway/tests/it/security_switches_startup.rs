//! CLAUDE.md invariant 98, the seam the unit tests in `defaults.rs` cannot
//! see. `defaults::*_from` proves each parser; nothing there proves that
//! `main.rs` READS the variable through the parser, before the listener
//! binds, in each process. Deleting one call leaves every unit test green.
//! These run the real binary, one per process that reads a changed switch:
//! `serve` (the LLM proxy) and `mcp-broker`.
//!
//! The same shape as `firewall_mode_startup.rs` (invariant 94): a value the
//! process cannot read exits 2 naming the variable, the value and the words
//! it accepts, and never reaches its listening line.

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_tokenfuse")
}

const GATEWAY_LISTENING: &str = "tokenfuse gateway listening";
const BROKER_LISTENING: &str = "mcp credential-broker listening";
const CEILING: Duration = Duration::from_secs(10);

fn free_addr() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    drop(l);
    a.to_string()
}

/// `tokenfuse` with a stub provider (the gateway refuses to start without
/// an upstream or the stub opt-in) and nothing else from this shell.
fn gateway(extra: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new(bin());
    cmd.env("TOKENFUSE_PROFILE", "observe");
    cmd.env_remove("TOKENFUSE_UPSTREAM")
        .env_remove("TOKENFUSE_CLIENT_KEYS")
        .env_remove("TOKENFUSE_IDENTITY_MAP")
        .env("TOKENFUSE_ALLOW_STUB", "1")
        .env("TOKENFUSE_ADDR", free_addr());
    for (k, v) in extra {
        cmd.env(k, v);
    }
    cmd
}

/// `tokenfuse mcp-broker` with an upstream set, so the run gets past the
/// broker's own "no upstream" path and reaches the switches under test.
fn broker(extra: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new(bin());
    cmd.env("TOKENFUSE_PROFILE", "observe");
    cmd.arg("mcp-broker")
        .env("TOKENFUSE_MCP_UPSTREAM", "http://127.0.0.1:1")
        .env("TOKENFUSE_MCP_ADDR", free_addr())
        .env_remove("TOKENFUSE_MCP_KEYS")
        .env_remove("TOKENFUSE_MCP_CLIENT_IDS")
        .env_remove("TOKENFUSE_MCP_REQUIRE_PROOF")
        .env_remove("TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES");
    for (k, v) in extra {
        cmd.env(k, v);
    }
    cmd
}

fn spawn(mut cmd: Command) -> Child {
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn the tokenfuse binary")
}

/// The exit status if the process ends before the deadline, else `None`.
fn exits_within(child: &mut Child) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + CEILING;
    loop {
        if let Some(s) = child.try_wait().unwrap() {
            return Some(s);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// True when the process prints its listening line before the deadline.
fn listens_within(child: &mut Child, needle: &'static str) -> bool {
    let stdout = child.stdout.take().expect("stdout piped");
    let (tx, rx) = mpsc::channel::<()>();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line.contains(needle) {
                tx.send(()).ok();
            }
        }
    });
    rx.recv_timeout(CEILING).is_ok()
}

fn stderr_of(child: &mut Child) -> String {
    let mut out = String::new();
    child.stderr.take().unwrap().read_to_string(&mut out).ok();
    out
}

/// Asserts a refusal: exit 2, and the message names the variable, the value
/// and the words it accepts.
fn assert_refused(mut child: Child, name: &str, value: &str, words: &str) {
    let Some(status) = exits_within(&mut child) else {
        child.kill().ok();
        child.wait().ok();
        panic!("{name}={value}: the process kept running instead of refusing to start");
    };
    let stderr = stderr_of(&mut child);
    assert_eq!(status.code(), Some(2), "stderr was: {stderr}");
    assert!(
        stderr.contains(name),
        "stderr did not name {name}: {stderr}"
    );
    assert!(
        stderr.contains(value),
        "stderr did not name the value: {stderr}"
    );
    assert!(
        stderr.contains(words),
        "stderr did not name the words {words}: {stderr}"
    );
}

/// RED-FIRST (invariant 98): before `main.rs`'s `serve()` read
/// `TOKENFUSE_DLP_PII` through a refusing parser, `blcok` read as `off` and
/// the gateway came up listening with the PII masks off. Against the unfixed
/// binary this panics with "kept running".
#[test]
fn a_mistyped_dlp_pii_stops_the_gateway_before_it_serves() {
    let child = spawn(gateway(&[("TOKENFUSE_DLP_PII", "blcok")]));
    assert_refused(child, "TOKENFUSE_DLP_PII", "blcok", "off|shadow|mask|block");
}

/// A switch that says which unread documents go on cannot be guessed.
#[test]
fn a_mistyped_dlp_unread_stops_the_gateway_before_it_serves() {
    let child = spawn(gateway(&[("TOKENFUSE_DLP_UNREAD", "notes")]));
    assert_refused(
        child,
        "TOKENFUSE_DLP_UNREAD",
        "notes",
        "refuse|pictures|note",
    );
}

/// Nor whether files are read.
#[test]
fn a_mistyped_dlp_files_stops_the_gateway_before_it_serves() {
    let child = spawn(gateway(&[("TOKENFUSE_DLP_FILES", "on")]));
    assert_refused(child, "TOKENFUSE_DLP_FILES", "on", "read|off");
}

#[test]
fn an_empty_dlp_pii_still_starts_the_gateway() {
    let mut child = spawn(gateway(&[("TOKENFUSE_DLP_PII", "")]));
    let seen = listens_within(&mut child, GATEWAY_LISTENING);
    child.kill().ok();
    child.wait().ok();
    assert!(
        seen,
        "an empty TOKENFUSE_DLP_PII must still start the gateway"
    );
}

/// A file about personal data that cannot be used stops the gateway and the broker, with
/// the scan itself off too.
#[test]
fn a_pii_config_that_cannot_be_read_stops_the_process() {
    let path =
        std::env::temp_dir().join(format!("tokenfuse-pii-start-{}.json", std::process::id()));
    std::fs::write(&path, r#"{"version":1,"packs":{"atlantis":"block"}}"#).unwrap();
    let path = path.to_str().unwrap();
    for file in [path, "/nowhere/pii.json"] {
        for mode in ["off", "block"] {
            let child = spawn(gateway(&[
                ("TOKENFUSE_PII_CONFIG", file),
                ("TOKENFUSE_DLP_PII", mode),
            ]));
            assert_refused(child, "TOKENFUSE_PII_CONFIG", file, "refusing to start");
            let child = spawn(broker(&[
                ("TOKENFUSE_MCP_PII_CONFIG", file),
                ("TOKENFUSE_MCP_DLP_PII", mode),
            ]));
            assert_refused(child, "TOKENFUSE_MCP_PII_CONFIG", file, "refusing to start");
        }
    }
    std::fs::remove_file(path).ok();
}

/// RED-FIRST (invariant 98): before `mcp_broker()` read `TOKENFUSE_MCP_SCAN`
/// through a refusing parser, `blcok` read as `warn` and the broker served
/// with scan findings only logged. Against the unfixed binary this panics
/// with "kept running".
#[test]
fn a_mistyped_mcp_scan_stops_the_broker_before_it_serves() {
    let child = spawn(broker(&[("TOKENFUSE_MCP_SCAN", "blcok")]));
    assert_refused(child, "TOKENFUSE_MCP_SCAN", "blcok", "off|warn|block");
}

#[test]
fn an_empty_mcp_scan_still_starts_the_broker() {
    let mut child = spawn(broker(&[("TOKENFUSE_MCP_SCAN", "")]));
    let seen = listens_within(&mut child, BROKER_LISTENING);
    child.kill().ok();
    child.wait().ok();
    assert!(
        seen,
        "an empty TOKENFUSE_MCP_SCAN must still start the broker"
    );
}

/// Invariant 187. The broker's limits on an upstream: a value it cannot read stops it,
/// zero included, because there is no "no limit".
#[test]
fn an_unreadable_upstream_limit_stops_the_broker_before_it_serves() {
    for (name, words) in [
        ("TOKENFUSE_MCP_UPSTREAM_TIMEOUT_SECS", "seconds"),
        ("TOKENFUSE_MCP_UPSTREAM_TOTAL_TIMEOUT_SECS", "seconds"),
        ("TOKENFUSE_MCP_UPSTREAM_MAX_BODY_BYTES", "bytes"),
        ("TOKENFUSE_MCP_MAX_CONCURRENT_CALLS", "calls"),
        ("TOKENFUSE_REQUEST_HEAD_TIMEOUT_SECS", "seconds"),
        ("TOKENFUSE_REQUEST_BODY_TIMEOUT_SECS", "seconds"),
    ] {
        for bad in ["soon", "0"] {
            let child = spawn(broker(&[(name, bad)]));
            let words = format!("a positive whole number of {words}");
            assert_refused(child, name, bad, &words);
        }
    }
}

/// One `tools/call` through a real broker whose upstream takes the connection and never
/// answers, under the timeout an operator set to a second. Without that wiring the wait
/// is the default ten minutes, so the read is bounded. `at` makes the upstream's URL out
/// of its host and port. Returns the answer, and all that the broker wrote.
fn call_a_silent_upstream(at: impl Fn(&str) -> String, more: &[(&str, &str)]) -> (String, String) {
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_url = at(&upstream.local_addr().unwrap().to_string());
    thread::spawn(move || {
        // Every connection is kept and never answered.
        let _held: Vec<_> = upstream.incoming().collect();
    });
    let addr = free_addr();
    let mut env = vec![
        ("TOKENFUSE_MCP_UPSTREAM", upstream_url.as_str()),
        ("TOKENFUSE_MCP_ADDR", addr.as_str()),
        ("TOKENFUSE_MCP_UPSTREAM_TIMEOUT_SECS", "1"),
    ];
    env.extend_from_slice(more);
    let mut child = spawn(broker(&env));
    let (tx, lines) = mpsc::channel::<String>();
    let stdout = child.stdout.take().expect("stdout piped");
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            tx.send(line).ok();
        }
    });
    let mut wrote = String::new();
    while let Ok(line) = lines.recv_timeout(CEILING) {
        wrote.push_str(&line);
        wrote.push('\n');
        if line.contains(BROKER_LISTENING) {
            break;
        }
    }
    let mut reply = Vec::new();
    if wrote.contains(BROKER_LISTENING) {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deploy"}}"#;
        let mut sock = std::net::TcpStream::connect(&addr).unwrap();
        sock.set_read_timeout(Some(CEILING)).unwrap();
        let request = format!(
            "POST / HTTP/1.1\r\nhost: {addr}\r\ncontent-type: application/json\r\n\
             x-fuse-agent-id: agent://acme.example/deployer\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        std::io::Write::write_all(&mut sock, request.as_bytes()).unwrap();
        // What came before the read timed out stays in `reply`.
        sock.read_to_end(&mut reply).ok();
    }
    child.kill().ok();
    child.wait().ok();
    // The pipe is closed now, so this ends.
    for line in lines {
        wrote.push_str(&line);
        wrote.push('\n');
    }
    wrote.push_str(&stderr_of(&mut child));
    (String::from_utf8_lossy(&reply).into_owned(), wrote)
}

#[test]
fn the_upstream_timeout_an_operator_sets_ends_a_silent_call() {
    let (reply, wrote) = call_a_silent_upstream(|host| format!("http://{host}"), &[]);
    assert!(
        reply.contains("it sent nothing for 1s; this call may have run"),
        "the answer was {reply:?}, and the broker wrote: {wrote}"
    );
}

/// An upstream's URL may hold a key. It is in no line the broker writes, in no answer and
/// in no record.
#[test]
fn a_key_in_an_upstreams_url_reaches_no_log_answer_or_record() {
    const MARK: &str = "MARKED-SECRET";
    let events =
        std::env::temp_dir().join(format!("tf-upstream-url-{}.ndjson", std::process::id()));
    std::fs::remove_file(&events).ok();
    let user = format!("u:{MARK}");
    // An entry with its name left out, which the broker skips and says so.
    let nameless = format!("https://{user}@tools.example/mcp");
    let (reply, wrote) = call_a_silent_upstream(
        |host| format!("http://{user}@{host}/mcp?key={MARK}"),
        &[
            ("TOKENFUSE_EVENTS_PATH", events.to_str().unwrap()),
            ("TOKENFUSE_MCP_UPSTREAMS", nameless.as_str()),
        ],
    );
    let bus = std::fs::read_to_string(&events).unwrap_or_default();
    // Each was written, so its silence about the key means something.
    assert!(reply.contains("may have run"), "{reply:?}: {wrote}");
    assert!(wrote.contains("no answer from the upstream"), "{wrote}");
    assert!(
        wrote.contains("ignoring malformed entry number 1 (want name=url)"),
        "{wrote}"
    );
    assert!(bus.contains("tool_call"), "{bus:?}");
    for (what, text) in [("answer", &reply), ("log", &wrote), ("record", &bus)] {
        assert!(!text.contains(MARK), "the {what} holds the key: {text}");
    }
}

/// Invariant 189. Both servers of this binary give up on a client that opens a connection
/// and never finishes a request's head, at the limit the operator set. Without that wiring
/// the connection is there until the client goes, so the read is bounded.
#[test]
fn both_servers_end_a_connection_that_never_finishes_a_head() {
    let limit = ("TOKENFUSE_REQUEST_HEAD_TIMEOUT_SECS", "1");
    let child = spawn(gateway(&[(limit.0, "0")]));
    assert_refused(child, limit.0, "0", "a positive whole number of seconds");
    for (listening, name) in [
        (GATEWAY_LISTENING, "TOKENFUSE_ADDR"),
        (BROKER_LISTENING, "TOKENFUSE_MCP_ADDR"),
    ] {
        let addr = free_addr();
        let env = [limit, (name, addr.as_str())];
        let mut child = spawn(if listening == GATEWAY_LISTENING {
            gateway(&env)
        } else {
            broker(&env)
        });
        let started = listens_within(&mut child, listening);
        let ended = started && {
            let mut sock = std::net::TcpStream::connect(&addr).unwrap();
            sock.set_read_timeout(Some(CEILING)).unwrap();
            std::io::Write::write_all(&mut sock, b"POST / HTTP/1.1\r\nhost: ").unwrap();
            // The end of the stream and a reset are both an end; a timeout of the read is not.
            match sock.read_to_end(&mut Vec::new()) {
                Ok(_) => true,
                Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
            }
        };
        child.kill().ok();
        child.wait().ok();
        assert!(started, "{name}: never listened");
        assert!(ended, "{name}: the connection is still open");
    }
}

/// Invariant 191. A base that could not stand in front of an approval's page stops the
/// broker, without the value in what it says; a good one starts it.
#[test]
fn an_approval_page_base_that_is_no_plain_address_stops_the_broker() {
    const BASE: &str = "TOKENFUSE_APPROVAL_URL_BASE";
    for bad in ["https://u:MARK@console.example", "console.example/MARK"] {
        let mut child = spawn(broker(&[(BASE, bad)]));
        let status = exits_within(&mut child);
        child.kill().ok();
        child.wait().ok();
        let said = stderr_of(&mut child);
        assert_eq!(status.and_then(|s| s.code()), Some(2), "{bad}: {said}");
        assert!(said.contains(BASE) && !said.contains("MARK"), "{said}");
    }
    let mut child = spawn(broker(&[(BASE, "https://console.example")]));
    let started = listens_within(&mut child, BROKER_LISTENING);
    child.kill().ok();
    child.wait().ok();
    assert!(started, "a plain https base starts the broker");
}
