//! Invariant 167 (tokenfuse#593): on the Converse door in
//! `TOKENFUSE_CONVERSE_AUTH=assume-role-per-agent`, each agent's calls are
//! signed with SigV4 under its own session of one role, `RoleSessionName`
//! derived from the agent id, so AWS bills two agents behind one gateway as
//! two principals (`assumed-role/<role>/<session>` in CUR's
//! `line_item_iam_principal`). Through the real router and a real
//! `HttpProvider`, against a stand-in for STS that issues a credential per
//! session and a stand-in for Bedrock that checks every signature.

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode, Uri};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokenfuse_core::{Ledger, Microusd, Mode, Policy};
use tokenfuse_gateway::awsauth::{self, Credentials, RoleConfig, RolePerAgent, SignInput};
use tokenfuse_gateway::clientkeys::ClientKeys;
use tokenfuse_gateway::identitymap::{IdentityMap, StrictMode};
use tokenfuse_gateway::provider::HttpProvider;
use tokenfuse_gateway::state::{AppState, ConverseSettings};
use tokenfuse_gateway::unitledger::UnitLedger;
use tokenfuse_gateway::wire::Wire;
use tower::ServiceExt;

const MODEL: &str = "eu.amazon.nova-2-lite-v1:0";
const GATE_KEY: &str = "sk-gateway-per-agent-0123456789";
/// The key the identity map binds to agent A, and the one it binds to agent B.
const KEY_A: &str = "sk-gateway-per-agent-flint-000001";
const KEY_B: &str = "sk-gateway-per-agent-beryl-000002";
const ROLE: &str = "arn:aws:iam::123456789012:role/tokenfuse-bedrock-agents";
const BASE_ID: &str = "gateway-base-key-id-for-tests";
const BASE_SECRET: &str = "gateway-base-secret-not-a-real-one";
const REGION: &str = "eu-central-1";
/// 2026-12-19T00:00:00Z: the clock every signature here is made at.
const NOW: u64 = 1_797_638_400;
const AGENT_A: &str = "agent://acme.example/routers/flint";
const AGENT_B: &str = "agent://acme.example/routers/beryl";

// ---------------------------------------------------------------------------
// The stand-ins
// ---------------------------------------------------------------------------

/// One call a stand-in received, with what its signature checked out as.
#[derive(Clone, Debug)]
struct Signed {
    access_key_id: String,
    session_token: Option<String>,
    signature_ok: bool,
    authorization: String,
    form: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone, Default)]
struct Aws {
    sts: Arc<Mutex<Vec<Signed>>>,
    bedrock: Arc<Mutex<Vec<Signed>>>,
    /// The role's trust policy refuses a session that names a source identity.
    refuse_source_identity: Arc<Mutex<bool>>,
    /// Session name to the credential this STS issued for it.
    issued: Arc<Mutex<HashMap<String, Credentials>>>,
    refuse_sts: Arc<Mutex<bool>>,
}

fn header(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

/// Recompute the signature the caller should have sent, with `creds`.
fn check(
    h: &HeaderMap,
    uri: &Uri,
    body: &[u8],
    service: &str,
    creds: Option<&Credentials>,
) -> (bool, String) {
    let authorization = header(h, "authorization").unwrap_or_default();
    let Some(creds) = creds else {
        return (false, authorization);
    };
    let host = header(h, "host").unwrap_or_default();
    let url = reqwest::Url::parse(&format!("http://{host}{}", uri.path())).unwrap();
    let date = header(h, "x-amz-date").unwrap_or_default();
    let content_type = header(h, "content-type").unwrap_or_default();
    let expect = awsauth::sign(
        &SignInput {
            method: "POST",
            url: &url,
            headers: &[("content-type", content_type.as_str())],
            body,
            region: REGION,
            service,
            amz_date: &date,
        },
        creds,
    );
    let want = expect
        .iter()
        .find(|(k, _)| *k == "authorization")
        .map(|(_, v)| v.clone())
        .unwrap();
    (want == authorization, authorization)
}

fn access_key_of(authorization: &str) -> String {
    authorization
        .split("Credential=")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .unwrap_or("")
        .to_string()
}

fn form_of(body: &[u8]) -> HashMap<String, String> {
    String::from_utf8_lossy(body)
        .split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| {
            (
                k.to_string(),
                v.replace("%3A", ":")
                    .replace("%2F", "/")
                    .replace("%2B", "+"),
            )
        })
        .collect()
}

async fn fake_sts(State(aws): State<Aws>, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let base = Credentials::new(BASE_ID, BASE_SECRET, None).unwrap();
    let (signature_ok, authorization) = check(&headers, &uri, &body, "sts", Some(&base));
    let form = form_of(&body);
    aws.sts.lock().unwrap().push(Signed {
        access_key_id: access_key_of(&authorization),
        session_token: header(&headers, "x-amz-security-token"),
        signature_ok,
        authorization,
        form: form.clone(),
        body: body.to_vec(),
    });
    if *aws.refuse_sts.lock().unwrap()
        || (*aws.refuse_source_identity.lock().unwrap() && form.contains_key("SourceIdentity"))
    {
        return Response::builder()
            .status(403)
            .body(Body::from(
                "<ErrorResponse><Error><Code>AccessDenied</Code><Message>not authorized \
                 to perform sts:AssumeRole</Message></Error></ErrorResponse>",
            ))
            .unwrap();
    }
    let session = form.get("RoleSessionName").cloned().unwrap_or_default();
    let n = aws.issued.lock().unwrap().len();
    let id = format!("ASIASESSION{n:08}");
    let secret = format!("secret-of-{session}");
    let token = format!("token-of-{session}");
    aws.issued.lock().unwrap().insert(
        session.clone(),
        Credentials::new(&id, &secret, Some(&token)).unwrap(),
    );
    let xml = format!(
        "<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>{id}</AccessKeyId>\
         <SecretAccessKey>{secret}</SecretAccessKey><SessionToken>{token}</SessionToken>\
         <Expiration>2026-12-19T00:15:00Z</Expiration></Credentials><AssumedRoleUser>\
         <Arn>arn:aws:sts::123456789012:assumed-role/tokenfuse-bedrock-agents/{session}</Arn>\
         </AssumedRoleUser></AssumeRoleResult></AssumeRoleResponse>"
    );
    Response::builder()
        .status(200)
        .header("content-type", "text/xml")
        .body(Body::from(xml))
        .unwrap()
}

async fn fake_bedrock(
    State(aws): State<Aws>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let authorization = header(&headers, "authorization").unwrap_or_default();
    let id = access_key_of(&authorization);
    let creds = aws
        .issued
        .lock()
        .unwrap()
        .values()
        .find(|c| c.access_key_id == id)
        .cloned();
    let (signature_ok, authorization) = check(&headers, &uri, &body, "bedrock", creds.as_ref());
    aws.bedrock.lock().unwrap().push(Signed {
        access_key_id: id,
        session_token: header(&headers, "x-amz-security-token"),
        signature_ok,
        authorization,
        form: HashMap::new(),
        body: body.to_vec(),
    });
    let answer = json!({
        "output": {"message": {"role": "assistant", "content": [{"text": "ok"}]}},
        "stopReason": "end_turn",
        "usage": {"inputTokens": 5, "outputTokens": 2, "totalTokens": 7},
        "metrics": {"latencyMs": 10}
    });
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Body::from(answer.to_string()))
        .unwrap()
}

async fn spawn(aws: &Aws) -> (String, String) {
    let sts = Router::new()
        .route("/", post(fake_sts))
        .with_state(aws.clone());
    let bedrock = Router::new()
        .route("/{*rest}", post(fake_bedrock))
        .with_state(aws.clone());
    let mut out = Vec::new();
    for router in [sts, bedrock] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        out.push(format!("http://{addr}"));
    }
    (out.remove(0), out.remove(0))
}

fn base_credentials_file(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tf-per-agent-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("base.json");
    std::fs::write(
        &path,
        json!({"Version": 1, "AccessKeyId": BASE_ID, "SecretAccessKey": BASE_SECRET}).to_string(),
    )
    .unwrap();
    path
}

struct Door {
    st: AppState,
    aws: Aws,
}

/// The door; `bound` gives each agent a client key the identity map binds to
/// it under strict enforce, otherwise one key and no map.
async fn door(tag: &str, bound: bool) -> Door {
    door_with(tag, bound, false, false).await
}

/// [`door`] with a session per run, and the gateway's own `requestMetadata`.
async fn door_with(tag: &str, bound: bool, per_run: bool, metadata: bool) -> Door {
    let aws = Aws::default();
    let (sts, bedrock) = spawn(&aws).await;
    let role = RolePerAgent::new(
        RoleConfig {
            role_arn: ROLE.to_string(),
            credentials_file: base_credentials_file(tag),
            sts_endpoint: sts,
            region: REGION.to_string(),
            session_seconds: 900,
        },
        &tokenfuse_gateway::tls::Roots::Public,
    )
    .with_clock(Arc::new(|| NOW));
    let role = if per_run {
        role.with_run_sessions()
    } else {
        role
    };
    let provider = HttpProvider::new(bedrock).with_role_per_agent(Arc::new(role));
    let st = AppState::new(
        Arc::new(Ledger::new()),
        Arc::new(tokenfuse_gateway::pricebook::default_price_book()),
        Arc::new(Policy {
            mode: Mode::Enforce,
            ..Default::default()
        }),
        Arc::new(provider),
        "bedrock-per-agent-principal",
    )
    .with_client_keys(Arc::new(
        ClientKeys::from_spec(&format!("{GATE_KEY}:billing,{KEY_A}:key-a,{KEY_B}:key-b")).unwrap(),
    ))
    .with_wire(Wire::Converse)
    .with_converse(ConverseSettings {
        default_max_tokens: 64,
        upstream_region: Some(REGION.to_string()),
        guardrail: None,
        request_metadata: metadata,
    });
    let st = if bound {
        let path = base_credentials_file(tag).with_file_name("identity.json");
        std::fs::write(
            &path,
            json!({
                "units": [{"id": "routers"}],
                "keys": [
                    {"key_id": "key-a", "unit": "routers", "agents": [AGENT_A]},
                    {"key_id": "key-b", "unit": "routers", "agents": [AGENT_B]}
                ]
            })
            .to_string(),
        )
        .unwrap();
        let map = IdentityMap::from_path(&path).expect("the map loads");
        st.with_identity(
            Arc::new(map),
            StrictMode::Enforce,
            Arc::new(UnitLedger::new(HashMap::from([(
                "routers".to_string(),
                Microusd::from_usd(1000.0),
            )]))),
        )
    } else {
        st
    };
    Door { st, aws }
}

async fn converse(
    st: &AppState,
    key: &str,
    agent: Option<&str>,
    run: &str,
) -> (StatusCode, HeaderMap, Value) {
    let path = format!("/model/{}/converse", MODEL.replace(':', "%3A"));
    let mut req = Request::post(path.as_str())
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {key}"))
        .header("x-fuse-run-id", run)
        .header("x-fuse-budget-usd", "5");
    if let Some(a) = agent {
        req = req.header("x-fuse-agent-id", a);
    }
    let body = json!({
        "messages": [{"role": "user", "content": [{"text": "hello"}]}],
        "requestMetadata": {"agent": "forged", "ticket": "T-1"}
    });
    let resp = tokenfuse_gateway::app(st.clone())
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, v)
}

async fn reserved_and_spent(st: &AppState, run: &str) -> (Microusd, Microusd) {
    st.ledger
        .snapshot(run)
        .await
        .map(|s| (s.reserved, s.spent))
        .unwrap_or((Microusd::ZERO, Microusd::ZERO))
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn two_agents_behind_one_gateway_sign_as_two_principals() {
    let d = door("two", true).await;
    let (a, _, _) = converse(&d.st, KEY_A, Some(AGENT_A), "run-a").await;
    let (b, _, _) = converse(&d.st, KEY_B, Some(AGENT_B), "run-b").await;
    assert_eq!(a, StatusCode::OK);
    assert_eq!(b, StatusCode::OK);

    // STS was asked once per agent, for the configured role, signed with the base credential.
    let sts = d.aws.sts.lock().unwrap().clone();
    assert_eq!(sts.len(), 2, "{sts:?}");
    let sessions: Vec<String> = sts
        .iter()
        .map(|s| s.form.get("RoleSessionName").cloned().unwrap_or_default())
        .collect();
    assert_eq!(
        sessions,
        vec![
            "acme.example+routers+flint".to_string(),
            "acme.example+routers+beryl".to_string()
        ]
    );
    for s in &sts {
        assert!(
            s.signature_ok,
            "STS saw a bad signature: {}",
            s.authorization
        );
        assert_eq!(s.access_key_id, BASE_ID);
        assert_eq!(s.form.get("RoleArn").map(String::as_str), Some(ROLE));
        assert_eq!(s.form.get("Action").map(String::as_str), Some("AssumeRole"));
        assert!(!s.body.is_empty());
    }

    // Bedrock saw two calls, each signed under its own agent's session: two principals.
    let calls = d.aws.bedrock.lock().unwrap().clone();
    assert_eq!(calls.len(), 2, "{calls:?}");
    let issued = d.aws.issued.lock().unwrap().clone();
    let a_creds = &issued["acme.example+routers+flint"];
    let b_creds = &issued["acme.example+routers+beryl"];
    assert_eq!(calls[0].access_key_id, a_creds.access_key_id);
    assert_eq!(calls[1].access_key_id, b_creds.access_key_id);
    assert_ne!(calls[0].access_key_id, calls[1].access_key_id);
    assert_eq!(calls[0].session_token.as_deref(), a_creds.session_token());
    assert_eq!(calls[1].session_token.as_deref(), b_creds.session_token());
    for c in &calls {
        assert!(
            c.signature_ok,
            "Bedrock saw a bad signature: {}",
            c.authorization
        );
        assert!(c.authorization.starts_with("AWS4-HMAC-SHA256 Credential="));
        assert!(
            !c.authorization.contains(KEY_A) && !c.authorization.contains(KEY_B),
            "the caller's gateway key never reaches Bedrock"
        );
        assert!(c
            .authorization
            .contains("/eu-central-1/bedrock/aws4_request"));
    }

    // requestMetadata names the agent the door resolved, never what the caller wrote.
    let meta =
        |c: &Signed| serde_json::from_slice::<Value>(&c.body).unwrap()["requestMetadata"].clone();
    assert_eq!(meta(&calls[0])["agent"], AGENT_A);
    assert_eq!(meta(&calls[1])["agent"], AGENT_B);
    assert_eq!(meta(&calls[0])["ticket"], "T-1");
    assert_eq!(meta(&calls[0])["team"], "routers");
}

#[tokio::test]
async fn an_agents_session_is_held_and_not_asked_for_again() {
    let d = door("held", true).await;
    for i in 0..3 {
        let (s, _, _) = converse(&d.st, KEY_A, Some(AGENT_A), &format!("run-held-{i}")).await;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(
        d.aws.sts.lock().unwrap().len(),
        1,
        "one session for one agent"
    );
    let calls = d.aws.bedrock.lock().unwrap().clone();
    assert_eq!(calls.len(), 3);
    assert!(calls
        .iter()
        .all(|c| c.access_key_id == calls[0].access_key_id && c.signature_ok));
}

#[tokio::test]
async fn a_call_that_names_no_agent_is_refused_before_anything_is_reserved_or_sent() {
    let d = door("noagent", false).await;
    let (status, headers, body) = converse(&d.st, GATE_KEY, None, "run-noagent").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        headers
            .get("x-amzn-errortype")
            .and_then(|v| v.to_str().ok()),
        Some("AccessDeniedException")
    );
    assert!(
        body["message"]
            .as_str()
            .unwrap_or("")
            .contains("names no agent"),
        "{body}"
    );
    assert!(d.aws.sts.lock().unwrap().is_empty());
    assert!(d.aws.bedrock.lock().unwrap().is_empty());
    assert_eq!(
        reserved_and_spent(&d.st, "run-noagent").await,
        (Microusd::ZERO, Microusd::ZERO)
    );
}

#[tokio::test]
async fn a_role_sts_refuses_sends_nothing_to_bedrock_and_charges_nothing() {
    let d = door("refused", true).await;
    *d.aws.refuse_sts.lock().unwrap() = true;
    let (status, _, body) = converse(&d.st, KEY_A, Some(AGENT_A), "run-refused").await;
    assert!(status.is_server_error(), "{status} {body}");
    let text = body.to_string();
    assert!(
        !text.contains("not authorized"),
        "STS's message is not echoed: {text}"
    );
    assert_eq!(d.aws.sts.lock().unwrap().len(), 1);
    assert!(d.aws.bedrock.lock().unwrap().is_empty());
    assert_eq!(
        reserved_and_spent(&d.st, "run-refused").await,
        (Microusd::ZERO, Microusd::ZERO)
    );
}

#[tokio::test]
async fn an_agent_named_only_by_a_header_is_never_signed_for() {
    // No identity map: the agent id is the caller's header, so signing for it
    // would let one caller bill as any agent.
    let d = door("header", false).await;
    let (status, headers, body) = converse(&d.st, GATE_KEY, Some(AGENT_A), "run-header").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        headers
            .get("x-amzn-errortype")
            .and_then(|v| v.to_str().ok()),
        Some("AccessDeniedException")
    );
    assert!(
        body["message"]
            .as_str()
            .unwrap_or("")
            .contains("bound to the credential"),
        "{body}"
    );
    // A key the map binds to agent A cannot name agent B.
    let bound = door("header-bound", true).await;
    let (status, _, body) = converse(&bound.st, KEY_A, Some(AGENT_B), "run-other").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(d.aws.sts.lock().unwrap().is_empty());
    assert!(bound.aws.sts.lock().unwrap().is_empty());
    assert!(d.aws.bedrock.lock().unwrap().is_empty());
    assert!(bound.aws.bedrock.lock().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Startup, read by the real binary
// ---------------------------------------------------------------------------

fn start_with(extra: &[(&str, &str)]) -> (Option<i32>, String) {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tokenfuse"));
    for name in [
        "TOKENFUSE_UPSTREAM",
        "TOKENFUSE_UPSTREAM_KEY_FILE",
        "TOKENFUSE_UPSTREAM_AUTH",
        "TOKENFUSE_ALLOW_STUB",
        awsauth::AUTH_VAR,
        awsauth::ROLE_ARN_VAR,
        awsauth::CREDENTIALS_FILE_VAR,
        awsauth::STS_ENDPOINT_VAR,
        awsauth::REGION_VAR,
        awsauth::SESSION_SECONDS_VAR,
    ] {
        cmd.env_remove(name);
    }
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    cmd.env("TOKENFUSE_PROFILE", "observe")
        .env("TOKENFUSE_WIRE", "converse")
        .env("TOKENFUSE_ADDR", format!("127.0.0.1:{port}"));
    for (k, v) in extra {
        cmd.env(k, v);
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the tokenfuse binary starts");
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    let code = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status.code().unwrap_or(-1));
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut out = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut out);
    }
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut out);
    }
    (code, out)
}

#[test]
fn the_binary_starts_signing_per_agent_only_on_a_whole_configuration() {
    let base = base_credentials_file("startup");
    let base = base.to_str().unwrap();
    let key = base_credentials_file("startup-key").with_file_name("bedrock.key");
    std::fs::write(&key, "bedrock-api-key-0000\n").unwrap();
    let key = key.to_str().unwrap();
    let https = "https://bedrock-runtime.eu-central-1.amazonaws.com";
    let on = [
        ("TOKENFUSE_UPSTREAM", https),
        (awsauth::AUTH_VAR, "assume-role-per-agent"),
        (awsauth::ROLE_ARN_VAR, ROLE),
        (awsauth::CREDENTIALS_FILE_VAR, base),
    ];
    type Env<'a> = Vec<(&'a str, &'a str)>;
    fn without<'a>(on: &[(&'a str, &'a str)], name: &str) -> Vec<(&'a str, &'a str)> {
        on.iter().copied().filter(|(k, _)| *k != name).collect()
    }
    let mut beside_key: Env = on.to_vec();
    beside_key.push(("TOKENFUSE_UPSTREAM_KEY_FILE", key));
    let mut mistyped: Env = on.to_vec();
    mistyped.push((awsauth::AUTH_VAR, "assume-role"));
    let cases: Vec<(&str, Env, &str)> = vec![
        (
            "beside a key file",
            beside_key,
            "TOKENFUSE_UPSTREAM_KEY_FILE",
        ),
        (
            "no role",
            without(&on, awsauth::ROLE_ARN_VAR),
            awsauth::ROLE_ARN_VAR,
        ),
        (
            "no base credentials",
            without(&on, awsauth::CREDENTIALS_FILE_VAR),
            awsauth::CREDENTIALS_FILE_VAR,
        ),
        ("a mistyped mode", mistyped, awsauth::AUTH_VAR),
        (
            "a role setting with the key mode",
            vec![
                ("TOKENFUSE_UPSTREAM", https),
                ("TOKENFUSE_UPSTREAM_KEY_FILE", key),
                (awsauth::ROLE_ARN_VAR, ROLE),
            ],
            awsauth::ROLE_ARN_VAR,
        ),
    ];
    for (what, env, names) in cases {
        let (code, out) = start_with(&env);
        assert_eq!(code, Some(2), "{what}: {out}");
        assert!(out.contains(names), "{what}: {out}");
        assert!(
            !out.contains(BASE_SECRET),
            "{what}: the base secret is never printed"
        );
    }
    // The whole configuration starts and says which role it signs under.
    let (code, out) = start_with(&on);
    assert_eq!(code, None, "a whole per-agent configuration starts: {out}");
    assert!(out.contains("tokenfuse-bedrock-agents"), "{out}");
    assert!(!out.contains(BASE_SECRET));
}

// ---------------------------------------------------------------------------
// TOKENFUSE_CONVERSE_SESSION_IDENTITY=run, and the gateway's requestMetadata
// ---------------------------------------------------------------------------

fn form(d: &Door, field: &str) -> Vec<String> {
    d.aws
        .sts
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.form.get(field).cloned().unwrap_or_default())
        .collect()
}

#[tokio::test]
async fn each_run_has_its_own_session_named_for_the_run_and_its_source_identity() {
    let d = door_with("per-run", true, true, false).await;
    for run in ["task-7", "task-8", "task-7"] {
        let (s, _, body) = converse(&d.st, KEY_A, Some(AGENT_A), run).await;
        assert_eq!(s, StatusCode::OK, "{body}");
    }
    // Two runs, two sessions; the second call of the first run used its own.
    assert_eq!(form(&d, "RoleSessionName"), ["task-7", "task-8"]);
    assert_eq!(form(&d, "SourceIdentity"), ["flint", "flint"]);
    let calls = d.aws.bedrock.lock().unwrap().clone();
    assert_eq!(calls.len(), 3);
    assert!(calls.iter().all(|c| c.signature_ok));
    assert_ne!(calls[0].access_key_id, calls[1].access_key_id);
    assert_eq!(calls[0].access_key_id, calls[2].access_key_id);
}

#[tokio::test]
async fn a_name_sts_would_not_take_is_refused_and_never_cut() {
    let d = door_with("bad-name", true, true, false).await;
    let long = "r".repeat(65);
    for (i, run) in [long.as_str(), "r", "task:7"].iter().enumerate() {
        let (s, h, body) = converse(&d.st, KEY_A, Some(AGENT_A), run).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{i}: {body}");
        assert_eq!(
            header(&h, "x-amzn-errortype").as_deref(),
            Some("AccessDeniedException")
        );
        let m = body["message"].as_str().unwrap_or_default();
        assert!(m.contains("run id"), "{m}");
        assert_eq!(
            reserved_and_spent(&d.st, run).await,
            (Microusd::ZERO, Microusd::ZERO)
        );
    }
    assert!(d.aws.sts.lock().unwrap().is_empty(), "STS was not asked");
    assert!(d.aws.bedrock.lock().unwrap().is_empty());
    let long_agent = format!("agent://acme.example/routers/{}", "a".repeat(65));
    for bad in [
        long_agent.as_str(),
        "agent://acme.example/routers/x",
        "agent://acme.example",
        "routers/flint",
    ] {
        let e = awsauth::run_identity(bad, "task-7").expect_err(bad);
        assert!(e.contains("agent"), "{e}");
    }
    assert_eq!(
        awsauth::run_identity("agent://h.example/observe/pico-router", "task-7"),
        Ok(("task-7".to_string(), "pico-router".to_string()))
    );
}

#[tokio::test]
async fn a_run_session_sts_refuses_never_falls_back_to_a_shared_one() {
    let d = door_with("no-fallback", true, true, false).await;
    *d.aws.refuse_source_identity.lock().unwrap() = true;
    let (status, _, body) = converse(&d.st, KEY_A, Some(AGENT_A), "task-7").await;
    assert!(status.is_server_error(), "{status} {body}");
    assert!(
        d.aws.bedrock.lock().unwrap().is_empty(),
        "nothing went to Bedrock under any credential"
    );
    assert_eq!(
        reserved_and_spent(&d.st, "task-7").await,
        (Microusd::ZERO, Microusd::ZERO)
    );
}

#[test]
fn the_session_identity_setting_refuses_what_it_cannot_honour() {
    use awsauth::SessionIdentity::{Agent, Run, Shared};
    let from = awsauth::session_identity_from;
    assert_eq!(from(None, true, false), Ok(Shared));
    assert_eq!(from(None, true, true), Ok(Agent));
    assert_eq!(from(Some("shared"), true, false), Ok(Shared));
    assert_eq!(from(Some("agent"), true, true), Ok(Agent));
    assert_eq!(from(Some("run"), true, true), Ok(Run));
    for (v, signs) in [
        ("", true),
        ("Run", true),
        ("per-run", true),
        ("shared", true),
        ("agent", false),
        ("run", false),
    ] {
        assert!(from(Some(v), true, signs).is_err(), "{v:?} {signs}");
    }
    assert!(from(Some("shared"), false, false).is_err(), "another wire");
    let meta = awsauth::request_metadata_from;
    assert_eq!(meta(None, true), Ok(false));
    assert_eq!(meta(Some("off"), true), Ok(false));
    assert_eq!(meta(Some("on"), true), Ok(true));
    assert!(meta(Some("yes"), true).is_err());
    assert!(meta(Some("on"), false).is_err());
}

#[tokio::test]
async fn the_gateways_request_metadata_is_all_there_is_and_the_callers_is_dropped() {
    let d = door_with("metadata", true, false, true).await;
    let (s, _, body) = converse(&d.st, KEY_A, Some(AGENT_A), "task-7").await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let calls = d.aws.bedrock.lock().unwrap().clone();
    let sent: Value = serde_json::from_slice(&calls[0].body).unwrap();
    // The caller wrote `agent: forged` and `ticket: T-1`.
    assert_eq!(
        sent["requestMetadata"],
        json!({"agent": AGENT_A, "run": "task-7", "step": "1", "team": "routers"})
    );
    assert!(calls[0].signature_ok);
}

#[test]
fn a_metadata_value_bedrock_would_not_take_is_left_out_and_counted() {
    let body = br#"{"messages":[],"requestMetadata":{"agent":"forged","note":"n"}}"#;
    let (out, omitted) =
        awsauth::gateway_request_metadata(body, "agent://a/b", "run(1)", 3, &"t".repeat(257))
            .unwrap();
    let out: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        out["requestMetadata"],
        json!({"agent": "agent://a/b", "step": "3"})
    );
    assert_eq!(omitted, 2);
}

#[tokio::test]
async fn a_run_session_is_never_served_to_another_agent() {
    let aws = Aws::default();
    let (sts, _) = spawn(&aws).await;
    let role = RolePerAgent::new(
        RoleConfig {
            role_arn: ROLE.to_string(),
            credentials_file: base_credentials_file("two-agents-one-run"),
            sts_endpoint: sts,
            region: REGION.to_string(),
            session_seconds: 900,
        },
        &tokenfuse_gateway::tls::Roots::Public,
    )
    .with_clock(Arc::new(|| NOW))
    .with_run_sessions();
    role.credentials_for_run(AGENT_A, "task-7").await.unwrap();
    role.credentials_for_run(AGENT_B, "task-7").await.unwrap();
    role.credentials_for_run(AGENT_A, "task-7").await.unwrap();
    assert_eq!(aws.sts.lock().unwrap().len(), 2);
    assert_eq!(role.held_sessions(), 2);
}

fn now_ms() -> i64 {
    tokenfuse_gateway::sink::now_millis()
}

#[tokio::test]
async fn a_refused_call_leaves_nothing_on_the_unit() {
    // A run id STS would not take, on a session per run.
    let d = door_with("unit-run", true, true, false).await;
    let (status, _, body) = converse(&d.st, KEY_A, Some(AGENT_A), "task:7").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(d.st.units.reserved("routers", now_ms()), Microusd::ZERO);
    // An agent the credential does not vouch for, on a session per agent.
    let d = door_with("unit-agent", false, false, false).await;
    let path = base_credentials_file("unit-agent").with_file_name("units.json");
    std::fs::write(
        &path,
        json!({"units": [{"id": "routers"}],
               "keys": [{"key_id": "billing", "unit": "routers", "shared": true}]})
        .to_string(),
    )
    .unwrap();
    let st = d.st.clone().with_identity(
        Arc::new(IdentityMap::from_path(&path).expect("the map loads")),
        StrictMode::Warn,
        Arc::new(UnitLedger::new(HashMap::from([(
            "routers".to_string(),
            Microusd::from_usd(1000.0),
        )]))),
    );
    let (status, _, body) = converse(&st, GATE_KEY, Some(AGENT_A), "task-7").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(st.units.reserved("routers", now_ms()), Microusd::ZERO);
}

fn run_role(tag: &str, sts: String, clock: Arc<std::sync::atomic::AtomicU64>) -> RolePerAgent {
    RolePerAgent::new(
        RoleConfig {
            role_arn: ROLE.to_string(),
            credentials_file: base_credentials_file(tag),
            sts_endpoint: sts,
            region: REGION.to_string(),
            session_seconds: 900,
        },
        &tokenfuse_gateway::tls::Roots::Public,
    )
    .with_clock(Arc::new(move || {
        clock.load(std::sync::atomic::Ordering::SeqCst)
    }))
    .with_run_sessions()
}

#[tokio::test]
async fn first_calls_of_one_run_made_together_ask_sts_once() {
    let aws = Aws::default();
    let (sts, _) = spawn(&aws).await;
    let clock = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
    let role = run_role("together", sts, clock);
    let asked = (0..8).map(|_| role.credentials_for_run(AGENT_A, "task-7"));
    for got in futures::future::join_all(asked).await {
        got.unwrap();
    }
    assert_eq!(aws.sts.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_refusal_by_sts_is_held_for_a_few_seconds() {
    let aws = Aws::default();
    let (sts, _) = spawn(&aws).await;
    *aws.refuse_sts.lock().unwrap() = true;
    let clock = Arc::new(std::sync::atomic::AtomicU64::new(NOW));
    let role = run_role("held-refusal", sts, clock.clone());
    for _ in 0..3 {
        role.credentials_for_run(AGENT_A, "task-7")
            .await
            .unwrap_err();
    }
    assert_eq!(aws.sts.lock().unwrap().len(), 1, "one refusal, asked once");
    *aws.refuse_sts.lock().unwrap() = false;
    clock.store(NOW + 6, std::sync::atomic::Ordering::SeqCst);
    role.credentials_for_run(AGENT_A, "task-7").await.unwrap();
    assert_eq!(aws.sts.lock().unwrap().len(), 2);
}
