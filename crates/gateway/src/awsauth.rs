//! A role per agent on the Bedrock Converse door (invariant 167, tokenfuse#593).
//!
//! With one Bedrock API key every agent behind a gateway bills as the one AWS
//! principal behind that key, so AWS's own cost data (CUR 2.0's
//! `line_item_iam_principal`) cannot tell two agents apart. In this mode the
//! gateway holds base AWS credentials, asks STS for a role session per agent
//! with `RoleSessionName` derived from the agent id the door resolved, and
//! signs each Bedrock call with SigV4 under that session. CUR then carries
//! `assumed-role/<role>/<session name>` per agent.
//!
//! Off unless `TOKENFUSE_CONVERSE_AUTH=assume-role-per-agent`. The static key
//! (`TOKENFUSE_UPSTREAM_KEY_FILE`, option 1) is the default and is unchanged.
//! Everything here is pure except [`RolePerAgent::credentials_for`], which talks
//! to STS; the clock is injected.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

type HmacSha256 = Hmac<Sha256>;

/// The mode switch: `key` (the default) or `assume-role-per-agent`.
pub const AUTH_VAR: &str = "TOKENFUSE_CONVERSE_AUTH";
/// The role every agent's session assumes.
pub const ROLE_ARN_VAR: &str = "TOKENFUSE_CONVERSE_ROLE_ARN";
/// The gateway's own base credentials, in the `credential_process` JSON shape.
pub const CREDENTIALS_FILE_VAR: &str = "TOKENFUSE_CONVERSE_AWS_CREDENTIALS_FILE";
/// The STS origin; default `https://sts.<region>.amazonaws.com`.
pub const STS_ENDPOINT_VAR: &str = "TOKENFUSE_CONVERSE_STS_ENDPOINT";
/// The SigV4 region; default the region of the bedrock-runtime upstream.
pub const REGION_VAR: &str = "TOKENFUSE_CONVERSE_SIGNING_REGION";
/// The session length asked of STS, 900 to 3600 seconds; default 900.
pub const SESSION_SECONDS_VAR: &str = "TOKENFUSE_CONVERSE_SESSION_SECONDS";

/// The names only read in `assume-role-per-agent` mode.
const ROLE_ONLY_VARS: &[&str] = &[
    ROLE_ARN_VAR,
    CREDENTIALS_FILE_VAR,
    STS_ENDPOINT_VAR,
    REGION_VAR,
    SESSION_SECONDS_VAR,
];

/// How long a refusal by STS is answered from memory: a misconfigured role
/// must not turn every call into an STS call.
const REFUSAL_HOLD_SECS: u64 = 5;
/// The most role sessions held at once; past it the one that ends soonest goes.
pub const CACHE_CAP: usize = 4096;
/// A held session is not used in its last minute.
const REFRESH_MARGIN_SECS: u64 = 60;
/// The most of an STS answer that is read.
const STS_MAX_BODY: usize = 64 * 1024;
/// The length STS allows a `RoleSessionName` (2 to 64).
pub const SESSION_NAME_MAX: usize = 64;

/// What `assume-role-per-agent` mode needs, read once at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleConfig {
    pub role_arn: String,
    pub credentials_file: PathBuf,
    pub sts_endpoint: String,
    pub region: String,
    pub session_seconds: u64,
}

fn blank_to_none(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Reads the mode and, in `assume-role-per-agent`, its settings. `Ok(None)` is
/// the static-key mode. Every refusal names the variable it is about and never
/// a credential.
pub fn from_vars(
    get: &dyn Fn(&str) -> Option<String>,
    wire_is_converse: bool,
    upstream_region: Option<&str>,
    key_file_set: bool,
) -> Result<Option<RoleConfig>, String> {
    let mode = blank_to_none(get(AUTH_VAR));
    let per_agent = match mode.as_deref().map(str::to_ascii_lowercase).as_deref() {
        None | Some("key") => false,
        Some("assume-role-per-agent") => true,
        Some(_) => {
            return Err(format!(
                "{AUTH_VAR} must be \"key\" or \"assume-role-per-agent\"; got {:?}",
                mode.unwrap_or_default()
            ))
        }
    };
    if !per_agent {
        for name in ROLE_ONLY_VARS {
            if blank_to_none(get(name)).is_some() {
                return Err(format!(
                    "{name} is set but {AUTH_VAR} is not \"assume-role-per-agent\": it is read \
                     only in that mode"
                ));
            }
        }
        return Ok(None);
    }
    if !wire_is_converse {
        return Err(format!(
            "{AUTH_VAR}=assume-role-per-agent is for the Bedrock Converse door, and \
             TOKENFUSE_WIRE is not \"converse\""
        ));
    }
    if key_file_set {
        return Err(format!(
            "{AUTH_VAR}=assume-role-per-agent and TOKENFUSE_UPSTREAM_KEY_FILE are both set: \
             the door signs every call under the agent's role session, so a static Bedrock key \
             would be a second credential"
        ));
    }
    let role_arn = blank_to_none(get(ROLE_ARN_VAR))
        .ok_or_else(|| format!("{AUTH_VAR}=assume-role-per-agent needs {ROLE_ARN_VAR}"))?;
    if !valid_role_arn(&role_arn) {
        return Err(format!(
            "{ROLE_ARN_VAR} is not an IAM role ARN (arn:aws:iam::<12 digits>:role/<name>)"
        ));
    }
    let file = blank_to_none(get(CREDENTIALS_FILE_VAR))
        .ok_or_else(|| format!("{AUTH_VAR}=assume-role-per-agent needs {CREDENTIALS_FILE_VAR}"))?;
    let credentials_file = PathBuf::from(file);
    read_credentials_file(&credentials_file)
        .map_err(|e| format!("{CREDENTIALS_FILE_VAR} cannot be used: {e}"))?;
    let region = match blank_to_none(get(REGION_VAR)) {
        Some(r) if valid_region(&r) => r,
        Some(_) => return Err(format!("{REGION_VAR} is not an AWS region name")),
        None => match upstream_region {
            Some(r) => r.to_string(),
            None => {
                return Err(format!(
                    "the upstream is not a bedrock-runtime.<region>.amazonaws.com origin, so \
                     {REGION_VAR} must name the region to sign for"
                ))
            }
        },
    };
    let sts_endpoint = match blank_to_none(get(STS_ENDPOINT_VAR)) {
        Some(e) => {
            let e = e.trim_end_matches('/').to_string();
            if !origin_https_or_loopback(&e) {
                return Err(format!(
                    "{STS_ENDPOINT_VAR} must be an https origin (plain http only to a loopback \
                     host), with no path"
                ));
            }
            e
        }
        None => format!("https://sts.{region}.amazonaws.com"),
    };
    let session_seconds = match blank_to_none(get(SESSION_SECONDS_VAR)) {
        None => 900,
        Some(s) => match s.parse::<u64>() {
            Ok(n) if (900..=3600).contains(&n) => n,
            _ => {
                return Err(format!(
                    "{SESSION_SECONDS_VAR} must be a whole number of seconds from 900 to 3600"
                ))
            }
        },
    };
    Ok(Some(RoleConfig {
        role_arn,
        credentials_file,
        sts_endpoint,
        region,
        session_seconds,
    }))
}

fn valid_region(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= 32
        && r.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `arn:<partition>:iam::<12 digits>:role/<path and name>`.
pub fn valid_role_arn(arn: &str) -> bool {
    if arn.len() > 2048 {
        return false;
    }
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    if parts.len() != 6 {
        return false;
    }
    let partition_ok = matches!(parts[1], "aws" | "aws-cn" | "aws-us-gov" | "aws-eusc");
    let account_ok = parts[4].len() == 12 && parts[4].bytes().all(|b| b.is_ascii_digit());
    let Some(name) = parts[5].strip_prefix("role/") else {
        return false;
    };
    let name_ok = !name.is_empty()
        && !name.ends_with('/')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-/".contains(&b));
    parts[0] == "arn"
        && partition_ok
        && parts[2] == "iam"
        && parts[3].is_empty()
        && account_ok
        && name_ok
}

fn origin_https_or_loopback(e: &str) -> bool {
    let rest = if let Some(r) = e.strip_prefix("https://") {
        r
    } else if let Some(r) = e.strip_prefix("http://") {
        let host = match r.strip_prefix('[') {
            Some(v6) => v6.split(']').next().unwrap_or(""),
            None => r.split(':').next().unwrap_or(""),
        };
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host == "::1"
            || host
                .parse::<std::net::Ipv4Addr>()
                .is_ok_and(|a| a.is_loopback());
        if !loopback {
            return false;
        }
        r
    } else {
        return false;
    };
    !rest.is_empty() && !rest.contains(['/', '?', '#', '@', '\\'])
}

// ---------------------------------------------------------------------------
// The session name
// ---------------------------------------------------------------------------

/// The `RoleSessionName` for an agent id: STS allows 2 to 64 characters of
/// `[A-Za-z0-9+=,.@_-]`.
///
/// `agent://` is dropped; an id that does not start with it is marked by a
/// leading `@`. Letters, digits and `.,-_` stay, `/` becomes `+`, and every
/// other byte (`+`, `=`, `@` and every non-ASCII byte included) is written
/// `=XX`, two upper-case hex digits. So `agent://acme.example/routers/flint`
/// is `acme.example+routers+flint`. That form is injective, and `==` never
/// occurs in it, because `=` is always followed by two hex digits.
///
/// A form shorter than 2 or longer than 64 is written instead as its first
/// characters, `==`, and 21 hex digits of SHA-256 over the whole agent id,
/// 64 characters at most. The `==` keeps those apart from every short form;
/// two such ids share a name only if their SHA-256 shares 84 bits.
pub fn session_name(agent_id: &str) -> String {
    let (mut out, body) = match agent_id.strip_prefix("agent://") {
        Some(rest) => (String::new(), rest),
        None => (String::from("@"), agent_id),
    };
    for b in body.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b',' | b'-' | b'_' => {
                out.push(b as char)
            }
            b'/' => out.push('+'),
            _ => out.push_str(&format!("={b:02X}")),
        }
    }
    if (2..=SESSION_NAME_MAX).contains(&out.len()) {
        return out;
    }
    let digest = hex(&Sha256::digest(agent_id.as_bytes()));
    let mut head: String = out.chars().take(SESSION_NAME_MAX - 2 - 21).collect();
    head.push_str("==");
    head.push_str(&digest[..21]);
    head
}

/// Whether `s` is a session name STS accepts.
pub fn valid_session_name(s: &str) -> bool {
    (2..=SESSION_NAME_MAX).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
}

// ---------------------------------------------------------------------------
// Session identity
// ---------------------------------------------------------------------------

/// An environment value as text; a value that is not UTF-8 is still a value.
pub fn env_text(v: Option<std::ffi::OsString>) -> Option<String> {
    v.map(|v| v.to_string_lossy().into_owned())
}

/// Whose identity a call carries to AWS.
pub const SESSION_IDENTITY_VAR: &str = "TOKENFUSE_CONVERSE_SESSION_IDENTITY";
/// `on` makes the gateway write `requestMetadata` itself.
pub const REQUEST_METADATA_VAR: &str = "TOKENFUSE_CONVERSE_REQUEST_METADATA";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionIdentity {
    Shared,
    Agent,
    Run,
}

impl SessionIdentity {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionIdentity::Shared => "shared",
            SessionIdentity::Agent => "agent",
            SessionIdentity::Run => "run",
        }
    }
}

/// The mode in effect, from the setting and from whether the door signs per
/// agent (`TOKENFUSE_CONVERSE_AUTH`). Unset keeps what that setting does; a
/// value that setting cannot honour, or an unknown one, is refused.
pub fn session_identity_from(
    value: Option<&str>,
    wire_is_converse: bool,
    signs_per_agent: bool,
) -> Result<SessionIdentity, String> {
    let by_auth = if signs_per_agent {
        SessionIdentity::Agent
    } else {
        SessionIdentity::Shared
    };
    let Some(value) = value else {
        return Ok(by_auth);
    };
    if !wire_is_converse {
        return Err(format!(
            "{SESSION_IDENTITY_VAR} is read only with TOKENFUSE_WIRE=converse"
        ));
    }
    let asked = match value {
        "shared" => SessionIdentity::Shared,
        "agent" => SessionIdentity::Agent,
        "run" => SessionIdentity::Run,
        other => {
            return Err(format!(
                "{SESSION_IDENTITY_VAR}={other:?} is not shared, agent or run"
            ))
        }
    };
    if (asked == SessionIdentity::Shared) == signs_per_agent {
        return Err(format!(
            "{SESSION_IDENTITY_VAR}={value} does not fit {AUTH_VAR}: shared needs a door \
             that does not sign per agent, agent and run need {AUTH_VAR}=assume-role-per-agent"
        ));
    }
    Ok(asked)
}

/// Whether the gateway writes `requestMetadata`: `on`, `off` or unset.
pub fn request_metadata_from(value: Option<&str>, wire_is_converse: bool) -> Result<bool, String> {
    match value {
        None | Some("off") => Ok(false),
        Some("on") if wire_is_converse => Ok(true),
        Some("on") => Err(format!(
            "{REQUEST_METADATA_VAR} is read only with TOKENFUSE_WIRE=converse"
        )),
        Some(other) => Err(format!("{REQUEST_METADATA_VAR}={other:?} is not on or off")),
    }
}

/// `RoleSessionName` (the run id) and `SourceIdentity` (the last part of the
/// agent id) of a run's session. A name STS would not take is refused with
/// the reason, never cut or rewritten: two runs must not share a name.
pub fn run_identity(agent_id: &str, run_id: &str) -> Result<(String, String), &'static str> {
    if !valid_session_name(run_id) {
        return Err(
            "this door names the AWS role session for the run, and the run id is not a name \
             STS accepts: 2 to 64 of A-Z a-z 0-9 and + = , . @ _ -",
        );
    }
    let source = agent_id
        .strip_prefix("agent://")
        .and_then(|rest| rest.rsplit_once('/'))
        .map(|(_, last)| last)
        .filter(|last| valid_session_name(last))
        .ok_or(
            "this door sends the last part of the agent id as the AWS source identity, and \
             the agent id has none STS accepts: 2 to 64 of A-Z a-z 0-9 and + = , . @ _ -",
        )?;
    Ok((run_id.to_string(), source.to_string()))
}

/// Whether Bedrock takes `v` as a `requestMetadata` value.
fn metadata_fits(v: &str) -> bool {
    v.len() <= 256
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" \t\n\r:_@$#=/+,-.".contains(&b))
}

/// The body with `requestMetadata` written by the gateway alone: whatever the
/// caller put there is dropped, so nothing of its own reaches AWS's invocation
/// log. A value Bedrock would not take is left out, never cut or rewritten; the
/// count of those is returned. An empty value is one the gateway does not know.
pub fn gateway_request_metadata(
    body: &[u8],
    agent_id: &str,
    run_id: &str,
    step: u32,
    team: &str,
) -> Result<(Vec<u8>, u64), String> {
    let mut v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("the body is not JSON: {e}"))?;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| "the body is not a JSON object".to_string())?;
    let step = step.to_string();
    let mut meta = serde_json::Map::new();
    let mut omitted = 0;
    for (key, value) in [
        ("agent", agent_id),
        ("run", run_id),
        ("step", step.as_str()),
        ("team", team),
    ] {
        if value.is_empty() {
            continue;
        }
        if metadata_fits(value) {
            meta.insert(key.to_string(), value.into());
        } else {
            omitted += 1;
        }
    }
    if meta.is_empty() {
        obj.remove("requestMetadata");
    } else {
        obj.insert("requestMetadata".to_string(), meta.into());
    }
    let out = serde_json::to_vec(&v).map_err(|e| e.to_string())?;
    Ok((out, omitted))
}

// ---------------------------------------------------------------------------
// requestMetadata
// ---------------------------------------------------------------------------

/// Bedrock's pattern for a `requestMetadata` value: `[a-zA-Z0-9\s:_@$#=/+,-.]{0,256}`.
fn metadata_value(v: &str) -> String {
    let ok = v.len() <= 256
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" \t\n\r:_@$#=/+,-.".contains(&b));
    if ok {
        v.to_string()
    } else {
        session_name(v)
    }
}

/// The body with `requestMetadata.agent` set to the agent and
/// `requestMetadata.team` to its unit (removed when there is none). The
/// gateway's word replaces a caller's for these two keys; the caller's other
/// keys stay. Bedrock takes at most 16 entries, so more is refused here.
pub fn with_request_metadata(body: &[u8], agent_id: &str, team: &str) -> Result<Vec<u8>, String> {
    let mut v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("the body is not JSON: {e}"))?;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| "the body is not a JSON object".to_string())?;
    let meta = obj
        .entry("requestMetadata")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    let meta = meta
        .as_object_mut()
        .ok_or_else(|| "requestMetadata is not an object".to_string())?;
    meta.insert(
        "agent".to_string(),
        serde_json::Value::String(metadata_value(agent_id)),
    );
    if team.is_empty() {
        meta.remove("team");
    } else {
        meta.insert(
            "team".to_string(),
            serde_json::Value::String(metadata_value(team)),
        );
    }
    if meta.len() > 16 {
        return Err(format!(
            "requestMetadata has {} entries with the gateway's agent and team; Bedrock takes 16",
            meta.len()
        ));
    }
    serde_json::to_vec(&v).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

/// An AWS credential. `Debug` names the access key id and nothing else.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Credentials {
    pub fn new(
        access_key_id: &str,
        secret_access_key: &str,
        session_token: Option<&str>,
    ) -> Result<Credentials, String> {
        for (name, v) in [
            ("AccessKeyId", Some(access_key_id)),
            ("SecretAccessKey", Some(secret_access_key)),
            ("SessionToken", session_token),
        ] {
            let Some(v) = v else { continue };
            if v.is_empty() || v.len() > 4096 || !v.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(format!("{name} is empty or not printable ASCII"));
            }
        }
        Ok(Credentials {
            access_key_id: access_key_id.to_string(),
            secret_access_key: secret_access_key.to_string(),
            session_token: session_token.map(str::to_string),
        })
    }

    pub fn session_token(&self) -> Option<&str> {
        self.session_token.as_deref()
    }
}

/// Reads credentials in the JSON shape `credential_process` and
/// `aws configure export-credentials` print: `AccessKeyId`, `SecretAccessKey`,
/// an optional `SessionToken`, and `Version` (1) and `Expiration`, which are
/// accepted and not read. Any other member is refused.
pub fn parse_credentials_json(text: &str) -> Result<Credentials, String> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|_| "not a JSON object".to_string())?;
    let o = v
        .as_object()
        .ok_or_else(|| "not a JSON object".to_string())?;
    for k in o.keys() {
        if !matches!(
            k.as_str(),
            "Version" | "AccessKeyId" | "SecretAccessKey" | "SessionToken" | "Expiration"
        ) {
            return Err(format!("unknown member {k:?}"));
        }
    }
    if let Some(version) = o.get("Version") {
        if version.as_u64() != Some(1) {
            return Err("Version must be 1".to_string());
        }
    }
    let s = |k: &str| o.get(k).and_then(|x| x.as_str());
    let id = s("AccessKeyId").ok_or_else(|| "no AccessKeyId".to_string())?;
    let secret = s("SecretAccessKey").ok_or_else(|| "no SecretAccessKey".to_string())?;
    if o.get("SessionToken").is_some_and(|t| !t.is_string()) {
        return Err("SessionToken is not a string".to_string());
    }
    Credentials::new(id, secret, s("SessionToken"))
}

/// The base credentials, read again at every STS call so a rotated file is used
/// at once. At most 64 KiB is read.
pub fn read_credentials_file(path: &Path) -> Result<Credentials, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > 64 * 1024 {
        return Err("the file is over 64 KiB".to_string());
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    parse_credentials_json(&text)
}

// ---------------------------------------------------------------------------
// SigV4
// ---------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// `kSigning` of SigV4 for a day (`YYYYMMDD`), region and service.
pub fn signing_key(secret: &str, date8: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac(format!("AWS4{secret}").as_bytes(), date8.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    hmac(&k_service, b"aws4_request")
}

/// `YYYYMMDDTHHMMSSZ` for a Unix second, in UTC.
pub fn amz_date(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        (rem / 60) % 60,
        rem % 60
    )
}

/// RFC 3986 encoding of every byte outside `A-Za-z0-9-_.~`, and of `/` too
/// unless `keep_slash`.
fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) || (keep_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let digit = |c: u8| (c as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (digit(bytes[i + 1]), digit(bytes[i + 2])) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The canonical URI of SigV4. Every service but S3 encodes the path a second
/// time: the `%3A` of a Bedrock model id is signed as `%253A`, as botocore
/// signs it.
pub fn canonical_uri(url: &reqwest::Url) -> String {
    uri_encode(url.path(), true)
}

/// What a SigV4 signature covers.
pub struct SignInput<'a> {
    pub method: &'a str,
    pub url: &'a reqwest::Url,
    /// The headers to sign beside `host` and `x-amz-date` (and
    /// `x-amz-security-token` for a session), names in lower case.
    pub headers: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
    pub region: &'a str,
    pub service: &'a str,
    pub amz_date: &'a str,
}

/// The host header the URL implies: the host, and the port when it is not the
/// scheme's default.
pub fn host_header(url: &reqwest::Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

/// The headers to add to the request: `x-amz-date`, `x-amz-security-token`
/// when the credential is a session, and `authorization`.
pub fn sign(input: &SignInput<'_>, creds: &Credentials) -> Vec<(&'static str, String)> {
    let date8 = &input.amz_date[..8];
    let mut headers: Vec<(String, String)> = input
        .headers
        .iter()
        .map(|(k, v)| {
            (
                k.to_ascii_lowercase(),
                v.split_whitespace().collect::<Vec<_>>().join(" "),
            )
        })
        .collect();
    headers.push(("host".to_string(), host_header(input.url)));
    headers.push(("x-amz-date".to_string(), input.amz_date.to_string()));
    if let Some(t) = creds.session_token() {
        headers.push(("x-amz-security-token".to_string(), t.to_string()));
    }
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let mut query: Vec<(String, String)> = input
        .url
        .query()
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (
                uri_encode(&percent_decode(k), false),
                uri_encode(&percent_decode(v), false),
            )
        })
        .collect();
    query.sort();
    let canonical_query = query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical_uri = canonical_uri(input.url);
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        input.method,
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        hex(&Sha256::digest(input.body))
    );
    let scope = format!("{date8}/{}/{}/aws4_request", input.region, input.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        input.amz_date,
        scope,
        hex(&Sha256::digest(canonical_request.as_bytes()))
    );
    let key = signing_key(&creds.secret_access_key, date8, input.region, input.service);
    let signature = hex(&hmac(&key, string_to_sign.as_bytes()));
    let mut out = vec![("x-amz-date", input.amz_date.to_string())];
    if let Some(t) = creds.session_token() {
        out.push(("x-amz-security-token", t.to_string()));
    }
    out.push((
        "authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            creds.access_key_id
        ),
    ));
    out
}

// ---------------------------------------------------------------------------
// STS
// ---------------------------------------------------------------------------

fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(xml[start..end].trim())
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The credentials of an `AssumeRoleResponse`.
pub fn parse_assume_role_response(xml: &str) -> Result<Credentials, String> {
    let section = xml_text(xml, "Credentials")
        .ok_or_else(|| "the answer carries no Credentials".to_string())?;
    let get = |tag: &str| {
        xml_text(section, tag)
            .map(xml_unescape)
            .ok_or_else(|| format!("the answer's Credentials carry no {tag}"))
    };
    let id = get("AccessKeyId")?;
    let secret = get("SecretAccessKey")?;
    let token = get("SessionToken")?;
    Credentials::new(&id, &secret, Some(&token))
}

/// The error code of an STS error answer, when it names one in the shape a
/// code takes (letters, digits, `.` and `_`); never its message.
fn sts_error_code(xml: &str) -> String {
    xml_text(xml, "Code")
        .filter(|c| {
            c.len() <= 64
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        })
        .unwrap_or("no code")
        .to_string()
}

#[derive(Clone)]
struct Held {
    creds: Credentials,
    until: u64,
}

/// The role sessions of the agents behind this gateway.
pub struct RolePerAgent {
    cfg: RoleConfig,
    client: reqwest::Client,
    held: std::sync::Mutex<HashMap<String, Held>>,
    /// One AssumeRole per session at a time.
    flights: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// STS's refusals, held for [`REFUSAL_HOLD_SECS`]: until when, and why.
    refused: std::sync::Mutex<HashMap<String, (u64, String)>>,
    per_run: bool,
    now: Arc<dyn Fn() -> u64 + Send + Sync>,
}

fn wall_clock() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl RolePerAgent {
    pub fn new(cfg: RoleConfig, roots: &crate::tls::Roots) -> RolePerAgent {
        let mut builder = crate::tls::client_builder(roots)
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none());
        if !cfg.sts_endpoint.starts_with("https://") {
            builder = builder.no_proxy();
        }
        let client = builder
            .build()
            .expect("the STS client builds: only its TLS, timeouts and redirects are set");
        RolePerAgent {
            cfg,
            client,
            held: std::sync::Mutex::new(HashMap::new()),
            flights: std::sync::Mutex::new(HashMap::new()),
            refused: std::sync::Mutex::new(HashMap::new()),
            per_run: false,
            now: Arc::new(wall_clock),
        }
    }

    /// Sessions are one per agent and run, named for the run.
    pub fn with_run_sessions(mut self) -> RolePerAgent {
        self.per_run = true;
        self
    }

    /// Whether sessions are one per agent and run.
    pub fn signs_per_run(&self) -> bool {
        self.per_run
    }

    /// The clock, in Unix seconds, for tests.
    pub fn with_clock(mut self, now: Arc<dyn Fn() -> u64 + Send + Sync>) -> RolePerAgent {
        self.now = now;
        self
    }

    pub fn region(&self) -> &str {
        &self.cfg.region
    }

    pub fn role_arn(&self) -> &str {
        &self.cfg.role_arn
    }

    pub fn now(&self) -> u64 {
        (self.now)()
    }

    /// How many role sessions are held.
    pub fn held_sessions(&self) -> usize {
        self.held.lock().expect("not poisoned").len()
    }

    /// The session held for `key`, if it has more than the margin left.
    fn cached(&self, key: &str) -> Option<Credentials> {
        let now = self.now();
        self.held
            .lock()
            .expect("not poisoned")
            .get(key)
            .filter(|h| h.until > now.saturating_add(REFRESH_MARGIN_SECS))
            .map(|h| h.creds.clone())
    }

    /// The credentials of `session`'s role session: held until a minute before
    /// it ends, asked of STS otherwise. An error names no credential.
    pub async fn credentials_for(&self, session: &str) -> Result<Credentials, String> {
        self.assume(session, session, None).await
    }

    /// The credentials of the session of `agent_id`'s run `run_id`, carrying the
    /// agent's source identity. Held under the run AND the agent, so it is
    /// served to no other run and no other agent.
    pub async fn credentials_for_run(
        &self,
        agent_id: &str,
        run_id: &str,
    ) -> Result<Credentials, String> {
        let (session, source) = run_identity(agent_id, run_id)?;
        // A valid session name has no newline: the key splits one way only, and
        // is never an agent session's.
        let key = format!("{run_id}\n{agent_id}");
        self.assume(&key, &session, Some(&source)).await
    }

    async fn assume(
        &self,
        key: &str,
        session: &str,
        source: Option<&str>,
    ) -> Result<Credentials, String> {
        if !valid_session_name(session) {
            return Err("the session name is not one STS accepts".to_string());
        }
        if let Some(creds) = self.cached(key) {
            return Ok(creds);
        }
        let flight = {
            let mut flights = self.flights.lock().expect("not poisoned");
            if flights.len() >= CACHE_CAP {
                flights.retain(|_, f| Arc::strong_count(f) > 1);
            }
            flights.entry(key.to_string()).or_default().clone()
        };
        let _turn = flight.lock().await;
        // Whoever had the turn before may have answered this call too.
        if let Some(creds) = self.cached(key) {
            return Ok(creds);
        }
        let now = self.now();
        if let Some((until, why)) = self.refused.lock().expect("not poisoned").get(key) {
            if now < *until {
                return Err(why.clone());
            }
        }
        let base = read_credentials_file(&self.cfg.credentials_file)
            .map_err(|e| format!("{CREDENTIALS_FILE_VAR} cannot be read: {e}"))?;
        let form = format!(
            "Action=AssumeRole&DurationSeconds={}&RoleArn={}&RoleSessionName={}&Version=2011-06-15",
            self.cfg.session_seconds,
            uri_encode(&self.cfg.role_arn, false),
            uri_encode(session, false),
        );
        let form = match source {
            Some(source) => format!("{form}&SourceIdentity={}", uri_encode(source, false)),
            None => form,
        };
        let url = reqwest::Url::parse(&format!("{}/", self.cfg.sts_endpoint))
            .map_err(|e| format!("the STS endpoint is not a URL: {e}"))?;
        let content_type = "application/x-www-form-urlencoded; charset=utf-8";
        let stamp = amz_date(now);
        let signed = sign(
            &SignInput {
                method: "POST",
                url: &url,
                headers: &[("content-type", content_type)],
                body: form.as_bytes(),
                region: &self.cfg.region,
                service: "sts",
                amz_date: &stamp,
            },
            &base,
        );
        let mut req = self
            .client
            .post(url)
            .header("content-type", content_type)
            .body(form);
        for (k, v) in signed {
            req = req.header(k, v);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("STS could not be reached: {}", e.without_url()))?;
        let status = resp.status().as_u16();
        let mut body = Vec::new();
        let mut stream = resp.bytes_stream();
        use futures::StreamExt as _;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| format!("STS's answer broke: {}", e.without_url()))?;
            if body.len() + chunk.len() > STS_MAX_BODY {
                return Err("STS's answer is over 64 KiB".to_string());
            }
            body.extend_from_slice(&chunk);
        }
        let text = String::from_utf8_lossy(&body);
        if status != 200 {
            let why = format!(
                "STS refused AssumeRole with {status} ({})",
                sts_error_code(&text)
            );
            let mut refused = self.refused.lock().expect("not poisoned");
            if refused.len() >= CACHE_CAP {
                refused.retain(|_, (until, _)| now < *until);
                if refused.len() >= CACHE_CAP {
                    refused.clear();
                }
            }
            refused.insert(
                key.to_string(),
                (now.saturating_add(REFUSAL_HOLD_SECS), why.clone()),
            );
            return Err(why);
        }
        let creds = parse_assume_role_response(&text)?;
        let mut held = self.held.lock().expect("not poisoned");
        if held.len() >= CACHE_CAP && !held.contains_key(key) {
            held.retain(|_, h| h.until > now);
            if held.len() >= CACHE_CAP {
                if let Some(first) = held
                    .iter()
                    .min_by_key(|(_, h)| h.until)
                    .map(|(k, _)| k.clone())
                {
                    held.remove(&first);
                }
            }
        }
        // STS grants exactly the `DurationSeconds` asked or refuses, so the
        // setting is when these credentials end.
        held.insert(
            key.to_string(),
            Held {
                creds: creds.clone(),
                until: now.saturating_add(self.cfg.session_seconds),
            },
        );
        Ok(creds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| map.get(k).cloned()
    }

    fn creds_file(tag: &str, text: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("tf-awsauth-{}-{tag}.json", std::process::id()));
        std::fs::write(&p, text).unwrap();
        p
    }

    const ROLE: &str = "arn:aws:iam::123456789012:role/tokenfuse-bedrock-agents";

    #[test]
    fn the_aws_signing_key_is_the_documented_one() {
        // The example of AWS's SigV4 documentation.
        let key = signing_key(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830",
            "us-east-1",
            "iam",
        );
        assert_eq!(
            hex(&key),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
    }

    #[test]
    fn the_aws_documented_request_signs_to_its_documented_signature() {
        // AWS's SigV4 example: GET iam ListUsers at 20150830T123600Z.
        let url =
            reqwest::Url::parse("https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08")
                .unwrap();
        let creds = Credentials::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
        )
        .unwrap();
        let out = sign(
            &SignInput {
                method: "GET",
                url: &url,
                headers: &[(
                    "content-type",
                    "application/x-www-form-urlencoded; charset=utf-8",
                )],
                body: b"",
                region: "us-east-1",
                service: "iam",
                amz_date: "20150830T123600Z",
            },
            &creds,
        );
        let auth = out.iter().find(|(k, _)| *k == "authorization").unwrap();
        assert_eq!(
            auth.1,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, \
             Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
        assert!(!out.iter().any(|(k, _)| *k == "x-amz-security-token"));
    }

    #[test]
    fn a_session_credential_signs_its_token_and_sends_it() {
        let url =
            reqwest::Url::parse("https://bedrock-runtime.eu-central-1.amazonaws.com/model/amazon.nova-micro-v1%3A0/converse")
                .unwrap();
        let with = Credentials::new("ASIAEXAMPLE", "secret", Some("tok")).unwrap();
        let without = Credentials::new("ASIAEXAMPLE", "secret", None).unwrap();
        let input = SignInput {
            method: "POST",
            url: &url,
            headers: &[("content-type", "application/json")],
            body: b"{}",
            region: "eu-central-1",
            service: "bedrock",
            amz_date: "20261219T120000Z",
        };
        let a = sign(&input, &with);
        let b = sign(&input, &without);
        let auth = |o: &[(&str, String)]| {
            o.iter()
                .find(|(k, _)| *k == "authorization")
                .unwrap()
                .1
                .clone()
        };
        assert!(
            auth(&a).contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token,")
        );
        assert!(auth(&b).contains("SignedHeaders=content-type;host;x-amz-date,"));
        assert_ne!(auth(&a), auth(&b));
        assert!(a.contains(&("x-amz-security-token", "tok".to_string())));
        assert!(
            auth(&a).contains("Credential=ASIAEXAMPLE/20261219/eu-central-1/bedrock/aws4_request")
        );
    }

    #[test]
    fn the_model_ids_colon_is_signed_encoded_twice() {
        let url = reqwest::Url::parse("https://h.example/model/amazon.nova-micro-v1%3A0/converse")
            .unwrap();
        assert_eq!(
            canonical_uri(&url),
            "/model/amazon.nova-micro-v1%253A0/converse"
        );
    }

    #[test]
    fn amz_date_is_utc_across_leap_days_and_years() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1_440_938_160), "20150830T123600Z");
        assert_eq!(amz_date(951_782_400), "20000229T000000Z");
        assert_eq!(amz_date(1_798_761_599), "20261231T235959Z");
    }

    #[test]
    fn an_agent_id_becomes_a_readable_session_name() {
        assert_eq!(
            session_name("agent://acme.example/routers/flint"),
            "acme.example+routers+flint"
        );
        assert_eq!(session_name("agent://a/b+c"), "a+b=2Bc");
        assert_eq!(session_name("flint"), "@flint");
        assert_eq!(session_name("agent://a=b"), "a=3Db");
        assert_eq!(session_name("agent://x@y"), "x=40y");
        // `/` and `+` are two agents, never one session.
        assert_ne!(session_name("agent://a/b"), session_name("agent://a+b"));
    }

    #[test]
    fn a_short_or_long_session_name_is_hashed_and_kept_apart() {
        let one = session_name("agent://a");
        assert!(one.starts_with("a=="), "{one}");
        assert_eq!(one.len(), 1 + 2 + 21);
        let long = format!("agent://{}", "x".repeat(100));
        let name = session_name(&long);
        assert_eq!(name.len(), SESSION_NAME_MAX);
        assert!(name.contains("=="));
        assert_ne!(name, session_name(&format!("agent://{}", "x".repeat(101))));
        assert!(valid_session_name(&one) && valid_session_name(&name));
    }

    /// A deterministic generator, so the sweep is the same on every run.
    fn next(seed: &mut u64) -> u64 {
        *seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *seed >> 33
    }

    #[test]
    fn session_names_are_valid_and_distinct_across_a_sweep() {
        let alphabet: Vec<char> = "ab/.:+=@-_ é%AZ09".chars().collect();
        let mut seed = 593u64;
        let mut seen: HashMap<String, String> = HashMap::new();
        for round in 0..200 {
            let len = (next(&mut seed) % 90) as usize;
            let body: String = (0..len)
                .map(|_| alphabet[(next(&mut seed) as usize) % alphabet.len()])
                .collect();
            let id = if round % 3 == 0 {
                body.clone()
            } else {
                format!("agent://{body}")
            };
            let name = session_name(&id);
            assert!(
                valid_session_name(&name),
                "seed round {round}: {id:?} -> {name:?}"
            );
            if let Some(other) = seen.insert(name.clone(), id.clone()) {
                assert_eq!(other, id, "two agent ids share the session name {name}");
            }
        }
    }

    #[test]
    fn request_metadata_carries_the_gateways_agent_and_team() {
        let body =
            br#"{"messages":[],"requestMetadata":{"agent":"forged","team":"forged","run":"r1"}}"#;
        let out: serde_json::Value = serde_json::from_slice(
            &with_request_metadata(body, "agent://acme/flint", "routers").unwrap(),
        )
        .unwrap();
        assert_eq!(out["requestMetadata"]["agent"], "agent://acme/flint");
        assert_eq!(out["requestMetadata"]["team"], "routers");
        assert_eq!(out["requestMetadata"]["run"], "r1");
        let no_team: serde_json::Value =
            serde_json::from_slice(&with_request_metadata(body, "agent://acme/flint", "").unwrap())
                .unwrap();
        assert!(no_team["requestMetadata"].get("team").is_none());
        let fresh: serde_json::Value =
            serde_json::from_slice(&with_request_metadata(b"{}", "agent://a/\u{e9}", "").unwrap())
                .unwrap();
        assert_eq!(
            fresh["requestMetadata"]["agent"],
            session_name("agent://a/\u{e9}")
        );
        let mut many = serde_json::Map::new();
        for i in 0..15 {
            many.insert(format!("k{i}"), serde_json::Value::String("v".into()));
        }
        let crowded = serde_json::json!({ "requestMetadata": many }).to_string();
        assert!(with_request_metadata(crowded.as_bytes(), "agent://a/b", "t").is_err());
    }

    #[test]
    fn the_mode_is_closed_by_default_and_every_fault_refuses() {
        let file = creds_file(
            "ok",
            r#"{"Version":1,"AccessKeyId":"AKIAEXAMPLE","SecretAccessKey":"s","SessionToken":"t","Expiration":"2026-12-19T12:00:00Z"}"#,
        );
        let f = file.to_str().unwrap();
        let region = Some("eu-central-1");
        // Unset and `key` are the static key.
        assert_eq!(from_vars(&vars(&[]), true, region, true), Ok(None));
        assert_eq!(
            from_vars(&vars(&[(AUTH_VAR, "KEY")]), true, region, true),
            Ok(None)
        );
        // A role setting without the mode is refused, not ignored.
        assert!(from_vars(&vars(&[(ROLE_ARN_VAR, ROLE)]), true, region, true).is_err());
        assert!(from_vars(&vars(&[(AUTH_VAR, "assume-role")]), true, region, false).is_err());
        let on = |extra: &[(&'static str, &'static str)]| {
            let mut v = vec![
                (AUTH_VAR, "assume-role-per-agent"),
                (ROLE_ARN_VAR, ROLE),
                (CREDENTIALS_FILE_VAR, f),
            ];
            v.extend_from_slice(extra);
            v
        };
        let good = from_vars(&vars(&on(&[])), true, region, false)
            .unwrap()
            .unwrap();
        assert_eq!(good.region, "eu-central-1");
        assert_eq!(good.sts_endpoint, "https://sts.eu-central-1.amazonaws.com");
        assert_eq!(good.session_seconds, 900);
        assert!(
            from_vars(&vars(&on(&[])), false, region, false).is_err(),
            "another wire"
        );
        assert!(
            from_vars(&vars(&on(&[])), true, region, true).is_err(),
            "and a key file"
        );
        assert!(
            from_vars(&vars(&on(&[])), true, None, false).is_err(),
            "no region"
        );
        assert!(from_vars(&vars(&on(&[(REGION_VAR, "eu-west-1")])), true, None, false).is_ok());
        assert!(from_vars(
            &vars(&on(&[(ROLE_ARN_VAR, "arn:aws:iam::12:role/x")])),
            true,
            region,
            false
        )
        .is_err());
        assert!(from_vars(
            &vars(&on(&[(CREDENTIALS_FILE_VAR, "/nonexistent/x")])),
            true,
            region,
            false
        )
        .is_err());
        assert!(from_vars(
            &vars(&on(&[(STS_ENDPOINT_VAR, "http://sts.example")])),
            true,
            region,
            false
        )
        .is_err());
        assert!(from_vars(
            &vars(&on(&[(STS_ENDPOINT_VAR, "https://sts.example/path")])),
            true,
            region,
            false
        )
        .is_err());
        assert!(from_vars(
            &vars(&on(&[(STS_ENDPOINT_VAR, "http://127.0.0.1:9")])),
            true,
            region,
            false
        )
        .is_ok());
        assert!(from_vars(
            &vars(&on(&[(SESSION_SECONDS_VAR, "899")])),
            true,
            region,
            false
        )
        .is_err());
        assert!(from_vars(
            &vars(&on(&[(SESSION_SECONDS_VAR, "3601")])),
            true,
            region,
            false
        )
        .is_err());
        assert_eq!(
            from_vars(
                &vars(&on(&[(SESSION_SECONDS_VAR, "3600")])),
                true,
                region,
                false
            )
            .unwrap()
            .unwrap()
            .session_seconds,
            3600
        );
    }

    #[test]
    fn a_credentials_file_is_read_closed_world_and_never_printed() {
        assert!(parse_credentials_json(r#"{"AccessKeyId":"A","SecretAccessKey":"S"}"#).is_ok());
        assert!(
            parse_credentials_json(r#"{"AccessKeyId":"A","SecretAccessKey":"S","Extra":1}"#)
                .is_err()
        );
        assert!(parse_credentials_json(r#"{"AccessKeyId":"A"}"#).is_err());
        assert!(
            parse_credentials_json(r#"{"Version":2,"AccessKeyId":"A","SecretAccessKey":"S"}"#)
                .is_err()
        );
        assert!(parse_credentials_json(r#"{"AccessKeyId":"A","SecretAccessKey":"S S"}"#).is_err());
        assert!(parse_credentials_json("[]").is_err());
        let c = parse_credentials_json(
            r#"{"AccessKeyId":"AKIAX","SecretAccessKey":"topsecret","SessionToken":"tok"}"#,
        )
        .unwrap();
        let shown = format!("{c:?}");
        assert!(
            shown.contains("AKIAX") && !shown.contains("topsecret") && !shown.contains("tok\"")
        );
    }

    #[test]
    fn an_assume_role_answer_yields_its_credentials_and_an_error_names_only_its_code() {
        let xml = "<AssumeRoleResponse><AssumeRoleResult><Credentials>\
                   <AccessKeyId>ASIA1</AccessKeyId><SecretAccessKey>sec</SecretAccessKey>\
                   <SessionToken>a&amp;b</SessionToken><Expiration>2026-12-19T12:15:00Z</Expiration>\
                   </Credentials><AssumedRoleUser><Arn>x</Arn></AssumedRoleUser></AssumeRoleResult></AssumeRoleResponse>";
        let c = parse_assume_role_response(xml).unwrap();
        assert_eq!(c.access_key_id, "ASIA1");
        assert_eq!(c.session_token(), Some("a&b"));
        assert!(parse_assume_role_response("<x/>").is_err());
        assert_eq!(
            sts_error_code(
                "<Error><Code>AccessDenied</Code><Message>secret detail</Message></Error>"
            ),
            "AccessDenied"
        );
        assert_eq!(sts_error_code("<Code>has space</Code>"), "no code");
    }

    #[test]
    fn hostile_xml_never_panics() {
        let mut seed = 7u64;
        let pieces = [
            "<Credentials>",
            "</Credentials>",
            "<AccessKeyId>",
            "</AccessKeyId>",
            "<SecretAccessKey>",
            "</SessionToken>",
            "<SessionToken>",
            "&amp;",
            "x",
            "\u{e9}",
            "<",
            ">",
        ];
        for _ in 0..200 {
            let n = (next(&mut seed) % 20) as usize;
            let s: String = (0..n)
                .map(|_| pieces[(next(&mut seed) as usize) % pieces.len()])
                .collect();
            let _ = parse_assume_role_response(&s);
            let _ = sts_error_code(&s);
            let _ = percent_decode(&s);
        }
        assert_eq!(percent_decode("a%3Ab%"), "a:b%");
        assert_eq!(percent_decode("%4"), "%4");
    }

    #[test]
    fn role_arns_are_checked_by_their_shape() {
        assert!(valid_role_arn(ROLE));
        assert!(valid_role_arn(
            "arn:aws:iam::123456789012:role/path/to/name"
        ));
        assert!(!valid_role_arn("arn:aws:iam::123456789012:user/name"));
        assert!(!valid_role_arn(
            "arn:aws:iam:eu-central-1:123456789012:role/name"
        ));
        assert!(!valid_role_arn("arn:aws:iam::123456789012:role/"));
        assert!(!valid_role_arn("arn:aws:iam::123456789012:role/a b"));
    }
}
