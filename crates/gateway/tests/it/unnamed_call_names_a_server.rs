//! A call that names no MCP server is refused when several are named and none is the
//! default (CLAUDE.md invariant 188), over the real binary: which server is the default
//! is decided where the broker reads its environment.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const LISTENING: &str = "mcp credential-broker listening";
const CEILING: Duration = Duration::from_secs(10);

/// An MCP server that answers every request with its own name, and counts them.
fn server(who: &'static str) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    thread::spawn(move || {
        for sock in listener.incoming().map_while(Result::ok) {
            counter.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || answer(sock, who));
        }
    });
    (url, hits)
}

fn answer(mut sock: TcpStream, who: &str) {
    sock.set_read_timeout(Some(CEILING)).unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    // Every request body here is one JSON object, so it ends at its closing brace.
    while !seen.ends_with(b"}") {
        match sock.read(&mut buf) {
            Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
            _ => return,
        }
    }
    let body = json!({"jsonrpc": "2.0", "id": 7, "result": {"served_by": who}}).to_string();
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
         connection: close\r\n\r\n",
        body.len()
    );
    sock.write_all((head + &body).as_bytes()).ok();
}

fn command(env: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tokenfuse"));
    cmd.arg("mcp-broker");
    for name in [
        "TOKENFUSE_MCP_UPSTREAM",
        "TOKENFUSE_MCP_UPSTREAMS",
        "TOKENFUSE_MCP_UPSTREAM_LABELS",
        "TOKENFUSE_MCP_UPSTREAM_CREDENTIALS",
        "TOKENFUSE_MCP_TAINT_GATEWAY",
        "TOKENFUSE_MCP_KEYS",
        "TOKENFUSE_MCP_CLIENT_IDS",
        "TOKENFUSE_MCP_SECRETS",
        "TOKENFUSE_MCP_SECRET_SCOPES",
        "TOKENFUSE_MCP_REQUIRE_PROOF",
        "TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES",
        "TOKENFUSE_MCP_STDIO",
        "RUST_LOG",
    ] {
        cmd.env_remove(name);
    }
    cmd.env("TOKENFUSE_PROFILE", "observe")
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd
}

fn lines_of(from: impl Read + Send + 'static) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(from).lines().map_while(Result::ok) {
            tx.send(line).ok();
        }
    });
    rx
}

/// A running broker, killed when the test lets go of it.
struct Broker {
    child: Child,
    addr: String,
    /// What it wrote to its log before it listened.
    wrote: String,
    /// Its stderr, where the lines about the environment go.
    err: mpsc::Receiver<String>,
    _out: mpsc::Receiver<String>,
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

impl Broker {
    fn start(env: &[(&str, &str)]) -> Broker {
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = free.local_addr().unwrap().to_string();
        drop(free);
        let mut child = command(env)
            .env("TOKENFUSE_MCP_ADDR", &addr)
            .spawn()
            .expect("spawn mcp-broker");
        let out = lines_of(child.stdout.take().unwrap());
        let err = lines_of(child.stderr.take().unwrap());
        let mut wrote = String::new();
        loop {
            let Ok(line) = out.recv_timeout(CEILING) else {
                child.kill().ok();
                let said: Vec<String> = err.try_iter().collect();
                panic!("the broker did not listen: {wrote}{said:?}");
            };
            wrote.push_str(&line);
            wrote.push('\n');
            if line.contains(LISTENING) {
                break;
            }
        }
        Broker {
            child,
            addr,
            wrote,
            err,
            _out: out,
        }
    }

    fn call(&self, upstream: Option<&str>, message: &Value) -> Value {
        let body = message.to_string();
        let named = upstream
            .map(|n| format!("x-fuse-mcp-upstream: {n}\r\n"))
            .unwrap_or_default();
        let request = format!(
            "POST /mcp HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\n{named}\
             content-length: {}\r\nconnection: close\r\n\r\n{body}",
            self.addr,
            body.len()
        );
        let mut sock = TcpStream::connect(&self.addr).unwrap();
        sock.set_read_timeout(Some(CEILING)).unwrap();
        sock.write_all(request.as_bytes()).unwrap();
        let mut reply = Vec::new();
        sock.read_to_end(&mut reply).ok();
        let reply = String::from_utf8_lossy(&reply).into_owned();
        let (_, json) = reply.split_once("\r\n\r\n").unwrap_or_default();
        serde_json::from_str(json).unwrap_or_else(|e| panic!("{e}: {reply:?}"))
    }
}

fn message(method: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": {"name": "deploy"}})
}

fn assert_asked_to_name_one(reply: &Value) {
    assert_eq!(reply["error"]["code"], json!(-32005), "{reply}");
    let why = reply["error"]["message"].as_str().unwrap_or_default();
    for part in [
        "\"alpha\", \"zeta\"",
        "X-Fuse-Mcp-Upstream",
        "TOKENFUSE_MCP_UPSTREAM",
    ] {
        assert!(why.contains(part), "{part} is not in {why:?}");
    }
}

#[test]
fn an_unnamed_call_is_refused_before_any_server_hears_it() {
    let (alpha, alpha_hits) = server("alpha");
    let (zeta, zeta_hits) = server("zeta");
    let both = format!("zeta={zeta},alpha={alpha}");
    let broker = Broker::start(&[
        ("TOKENFUSE_MCP_UPSTREAMS", &both),
        ("TOKENFUSE_MCP_SECRETS", "k=brokered-value"),
        ("TOKENFUSE_MCP_SECRET_SCOPES", "k=tools:other"),
    ]);
    for method in ["tools/list", "initialize", "resources/read"] {
        assert_asked_to_name_one(&broker.call(None, &message(method)));
    }
    // A handle this tool may not resolve. Were the secret looked at first, the answer
    // would be the scope refusal (-32008) and not the question of which server.
    let mut call = message("tools/call");
    call["params"]["arguments"] = json!({"token": "{{secret:k}}"});
    assert_asked_to_name_one(&broker.call(None, &call));
    assert_eq!(alpha_hits.load(Ordering::SeqCst), 0);
    assert_eq!(zeta_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn a_named_call_reaches_the_server_it_names() {
    let (alpha, alpha_hits) = server("alpha");
    let (zeta, _) = server("zeta");
    let both = format!("zeta={zeta},alpha={alpha}");
    let broker = Broker::start(&[("TOKENFUSE_MCP_UPSTREAMS", &both)]);
    let reply = broker.call(Some("zeta"), &message("tools/list"));
    assert_eq!(reply["result"]["served_by"], json!("zeta"), "{reply}");
    assert_eq!(alpha_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn one_named_server_takes_an_unnamed_call() {
    let (zeta, _) = server("zeta");
    let one = format!("zeta={zeta}");
    let broker = Broker::start(&[("TOKENFUSE_MCP_UPSTREAMS", &one)]);
    let reply = broker.call(None, &message("tools/list"));
    assert_eq!(reply["result"]["served_by"], json!("zeta"), "{reply}");
}

#[test]
fn a_configured_default_takes_an_unnamed_call() {
    let (own, _) = server("default");
    let (alpha, alpha_hits) = server("alpha");
    let (zeta, zeta_hits) = server("zeta");
    let both = format!("zeta={zeta},alpha={alpha}");
    let broker = Broker::start(&[
        ("TOKENFUSE_MCP_UPSTREAM", &own),
        ("TOKENFUSE_MCP_UPSTREAMS", &both),
    ]);
    let reply = broker.call(None, &message("tools/list"));
    assert_eq!(reply["result"]["served_by"], json!("default"), "{reply}");
    assert_eq!(alpha_hits.load(Ordering::SeqCst), 0);
    assert_eq!(zeta_hits.load(Ordering::SeqCst), 0);
}

#[test]
fn the_start_up_log_names_the_servers_a_call_may_name_and_no_url() {
    let broker = Broker::start(&[(
        "TOKENFUSE_MCP_UPSTREAMS",
        "zeta=http://127.0.0.1:1/zeta-path,alpha=http://127.0.0.1:1/alpha-path",
    )]);
    let line = broker
        .wrote
        .lines()
        .find(|l| l.contains("no default mcp upstream"))
        .unwrap_or_else(|| panic!("nothing says there is no default: {}", broker.wrote));
    assert!(line.contains("\"alpha\", \"zeta\""), "{line}");
    assert!(!line.contains("-path"), "{line}");
}

/// A URL written where `name=url` belongs splits at the first `=` of its query, and what
/// stands before it is its user info. It is no name, so no caller and no log sees it.
#[test]
fn an_entry_whose_name_is_a_url_is_never_listed() {
    const MARK: &str = "MARKED-SECRET";
    let user = format!("u:{MARK}");
    let entries = format!(
        "zeta=http://127.0.0.1:1,alpha=http://127.0.0.1:1,https://{user}@tools.example/mcp?key=v"
    );
    let broker = Broker::start(&[("TOKENFUSE_MCP_UPSTREAMS", &entries)]);
    let reply = broker.call(None, &message("tools/list"));
    assert_asked_to_name_one(&reply);
    assert!(!reply.to_string().contains(MARK), "{reply}");
    assert!(!broker.wrote.contains(MARK), "{}", broker.wrote);
    // The line about the skipped entry was written before the listener bound.
    let said = broker.err.recv_timeout(CEILING).expect("a line on stderr");
    assert!(
        said.contains("ignoring malformed entry number 3 (want name=url)"),
        "{said}"
    );
    assert!(!said.contains(MARK), "{said}");
}

/// `default` in a per-upstream list meant the first name while the first name was the
/// default. With no default it names nothing, and a credential or a label nobody gets is
/// refused at start like any other unknown name.
#[test]
fn a_per_upstream_list_cannot_name_a_default_there_is_not() {
    let token = std::env::temp_dir().join(format!("tf-no-default-{}", std::process::id()));
    std::fs::write(&token, "upstream-token\n").unwrap();
    let credential = format!("default={}", token.display());
    for (name, value) in [
        ("TOKENFUSE_MCP_UPSTREAM_CREDENTIALS", credential.as_str()),
        ("TOKENFUSE_MCP_UPSTREAM_LABELS", "default=web"),
    ] {
        let mut child = command(&[
            (
                "TOKENFUSE_MCP_UPSTREAMS",
                "zeta=http://127.0.0.1:1/z,alpha=http://127.0.0.1:1/a",
            ),
            (name, value),
            ("TOKENFUSE_MCP_ADDR", "127.0.0.1:0"),
        ])
        .spawn()
        .expect("spawn mcp-broker");
        let until = Instant::now() + CEILING;
        while child.try_wait().unwrap().is_none() && Instant::now() < until {
            thread::sleep(Duration::from_millis(20));
        }
        child.kill().ok();
        let out = child.wait_with_output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{name}: {said}");
        assert!(
            said.contains("\"default\" names no configured upstream"),
            "{name}: {said}"
        );
    }
    std::fs::remove_file(&token).ok();
}

/// stdio has no header to name a server with, so the answer says what the operator sets.
#[test]
fn over_stdio_the_refusal_says_how_a_default_is_set() {
    let (alpha, alpha_hits) = server("alpha");
    let (zeta, zeta_hits) = server("zeta");
    let both = format!("zeta={zeta},alpha={alpha}");
    let mut child = command(&[("TOKENFUSE_MCP_UPSTREAMS", &both)])
        .arg("--stdio")
        .spawn()
        .expect("spawn mcp-broker --stdio");
    let out = lines_of(child.stdout.take().unwrap());
    writeln!(child.stdin.take().unwrap(), "{}", message("initialize")).unwrap();
    let line = out.recv_timeout(CEILING);
    child.kill().ok();
    child.wait().ok();
    let reply: Value = serde_json::from_str(&line.expect("an answer")).unwrap();
    assert_asked_to_name_one(&reply);
    assert_eq!(alpha_hits.load(Ordering::SeqCst), 0);
    assert_eq!(zeta_hits.load(Ordering::SeqCst), 0);
}
