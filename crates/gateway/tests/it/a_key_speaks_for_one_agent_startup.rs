//! Seam test for CLAUDE.md invariant 159: `IdentityMap` refuses a key entry
//! that can speak as more than one agent unless the entry says
//! `"shared": true`, and this file runs the real binary for the one thing only
//! the binary can show: the gateway does not start on such a map, says which
//! key and how to opt in, and starts on the same map with the opt-in written.
//!
//! The map is the shape both launchers minted for the operator's agents on
//! 2026-12-10, when one agent's key admitted a call naming another agent.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const LISTENING_NEEDLE: &str = "tokenfuse gateway listening";
const CEILING: Duration = Duration::from_secs(10);

const MINTED: &str = r#"{"units":[{"id":"agents","name":"The operator agents"}],
"keys":[{"key_id":"agents","unit":"agents","agents":["agent://acme.example/agents/*"]}]}"#;

fn free_addr() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    drop(l);
    a.to_string()
}

fn spawn_with_map(label: &str, map: &str) -> Child {
    let path = std::env::temp_dir().join(format!(
        "tf-one-agent-key-{label}-{}.json",
        std::process::id()
    ));
    std::fs::write(&path, map).unwrap();
    Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .env("TOKENFUSE_PROFILE", "observe")
        .env_remove("TOKENFUSE_UPSTREAM")
        .env_remove("TOKENFUSE_FIREWALL_CONFIG")
        .env("TOKENFUSE_CLIENT_KEYS", "s3cret-agents-key:agents")
        .env("TOKENFUSE_IDENTITY_MAP", &path)
        .env("TOKENFUSE_ALLOW_STUB", "1")
        .env("TOKENFUSE_ADDR", free_addr())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn the tokenfuse binary")
}

/// RED-FIRST: before invariant 159 the map loaded and the gateway listened.
#[test]
fn a_key_that_speaks_for_every_agent_under_a_prefix_stops_the_gateway() {
    let mut child = spawn_with_map("refused", MINTED);
    let deadline = Instant::now() + CEILING;
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break Some(s);
        }
        if Instant::now() >= deadline {
            break None;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let Some(status) = status else {
        child.kill().ok();
        child.wait().ok();
        panic!("a key bound to agents/* without \"shared\": true: the gateway kept serving");
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).ok();
    assert_eq!(status.code(), Some(2), "stderr was: {stderr}");
    assert!(
        stderr.contains("TOKENFUSE_IDENTITY_MAP"),
        "stderr names the variable: {stderr}"
    );
    assert!(
        stderr.contains("\"agents\""),
        "stderr names the key: {stderr}"
    );
    assert!(
        stderr.contains("\"shared\": true"),
        "stderr names the opt-in: {stderr}"
    );
}

/// The guard: the explicit opt-in starts, so the refusal is about the missing
/// word and not about the binding.
#[test]
fn the_same_key_marked_shared_starts_and_says_it_is_shared() {
    let map = MINTED.replacen(
        r#""unit":"agents","#,
        r#""unit":"agents","shared":true,"#,
        1,
    );
    let mut child = spawn_with_map("shared", &map);
    let stdout = child.stdout.take().expect("stdout piped");
    let stderr = child.stderr.take().expect("stderr piped");
    let (tx, rx) = mpsc::channel::<String>();
    let tx2 = tx.clone();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            tx.send(line).ok();
        }
    });
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            tx2.send(line).ok();
        }
    });
    let deadline = Instant::now() + CEILING;
    let mut seen = Vec::new();
    let mut listening = false;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(line) => {
                if line.contains(LISTENING_NEEDLE) {
                    listening = true;
                }
                seen.push(line);
                if listening && seen.iter().any(|l| l.contains("is shared")) {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    child.kill().ok();
    child.wait().ok();
    assert!(listening, "a shared key must still start: {seen:#?}");
    assert!(
        seen.iter()
            .any(|l| l.contains("`agents`") && l.contains("is shared")),
        "startup names the shared key: {seen:#?}"
    );
}
