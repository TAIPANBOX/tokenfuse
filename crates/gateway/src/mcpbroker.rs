//! MCP credential-broker: a JSON-RPC proxy an agent points its MCP client at.
//!
//! Jobs at the boundary between the agent and a real MCP server:
//!
//! 1. **Credential brokering** - on `tools/call`, replace `{{secret:NAME}}`
//!    handles in its arguments and `_meta` with real secrets from the vault *just before*
//!    forwarding. The agent (and the LLM prompt, trace, and memory) only ever
//!    holds handles; the secret appears only on the wire to the MCP server.
//! 2. **Policy gate (the second PEP, docs/23)** - on `tools/call`, put the call
//!    to the same Wardryx PDP the LLM path uses, BEFORE injecting secrets or
//!    forwarding, so a `deny_tool` (or `deny_if_unattested`, or an approval
//!    `hold`) policy enforces at the MCP layer too. Off unless Wardryx is
//!    configured. The broker holds no signer and mutates nothing: a deny/hold
//!    is a JSON-RPC refusal. Each gated call emits one `tool_call` audit event.
//! 3. **Live poisoning + rug-pull scan** - on `tools/list`, run the
//!    tool-description scanner and diff against a pinned lockfile. Then, with
//!    Wardryx enforcing and the caller named, leave out of the listing the
//!    tools Wardryx refuses that agent outright (`deny_tool`, or outside an
//!    `allow_tool` list), and nothing else (invariant 146, see
//!    `narrow_listing`).
//! 4. **DLP** - block raw secrets in outgoing args and **redact** secrets in tool
//!    responses so a result can't leak a credential into the model's context.
//!
//! A request selects one of several **named upstreams** with `X-Fuse-Mcp-Upstream`
//! (`TOKENFUSE_MCP_UPSTREAMS="name=url,…"`); no header uses the default
//! `TOKENFUSE_MCP_UPSTREAM`, or the only named one, and is refused with the list
//! of names when there are several and no default. An unknown name is refused,
//! never re-routed.
//!
//! Two transports share [`process`]: HTTP (`app`, default `127.0.0.1:4200`) and
//! **stdio** (`run_stdio`, for MCP clients that launch a server as a subprocess).
//! Config: `TOKENFUSE_MCP_UPSTREAM`(S), `_SECRETS` (`name=val,…`), `_SCAN`
//! (`off|warn|block`), `_DLP` (`off|warn|block`), `_DLP_PII` (`off|shadow|
//! mask|block`, a separate opt-in PII extension of `_DLP`, see
//! `tokenfuse_core::dlp`'s module doc), `_LOCK` (rug-pull baseline), `_ADDR`,
//! `_KEYS` (the broker's own client credentials, off unless set), `_STDIO`,
//! `_ALLOW_OPEN_BIND` (opt out of the refusal below, off unless set),
//! `_UPSTREAM_TIMEOUT_SECS` (how long an upstream may send nothing, 600 unless set,
//! invariant 187), `_UPSTREAM_TOTAL_TIMEOUT_SECS` and `_UPSTREAM_MAX_BODY_BYTES` (the
//! most time and bytes one answer may take, 14400 and 64 MiB unless set), `_UPSTREAM_LABELS` (what an upstream's output carries, invariant 143),
//! `_SECRET_SCOPES` (which agent ids and/or tool names may resolve which
//! secret, off unless set, see [`BrokerState::vault`] and
//! `docs/23-mcp-broker-v2.md` section 4), `_REQUIRE_SECRET_SCOPES` (refuse to
//! start if any configured secret has no scope rule, on under the governed profile),
//! `_CLIENT_IDS` + `_PROOF_URL` + `_REQUIRE_PROOF` (the proof door, off unless
//! set, see [`crate::mcpdoor`] and `docs/24-mcp-proof-door.md`), plus the
//! shared `TOKENFUSE_WARDRYX_*` for the policy gate.
//! Run: `tokenfuse mcp-broker` (or `mcp-broker --stdio`).
//!
//! **What is on the door.** Whatever reaches this port can have handles
//! resolved against the whole vault, so three things guard it: the loopback
//! default, optional client credentials ([`BrokerState::keys`], a shared
//! secret, off unless configured), and optional proof of possession
//! ([`BrokerState::clients`], CIMD client ids plus RFC 9449 proofs, off unless
//! configured, and the stronger of the two). Widening the bind with something
//! configured warns (see [`bind_exposure_warning`]); widening it with NOTHING
//! configured REFUSES to start (see [`refuse_open_bind`], which asks
//! [`something_on_the_door`]), unless the operator opts in with
//! `TOKENFUSE_MCP_ALLOW_OPEN_BIND`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{FromRequest, Request, State};
use axum::http::header::WWW_AUTHENTICATE;
use axum::http::HeaderValue;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokenfuse_core::agent_event::{EventType, Exporter as EventExporter};
use tokenfuse_core::mcp::{self, Lock};
use tokenfuse_core::{dlp, inject_secrets, DlpMode, SecretVault};

use crate::brokeredcall::{shown_tool, Brokered, InFlight, Named, Record};
use crate::clientkeys::{ClientKeys, CLIENT_KEY_HEADER};
use crate::wardryx::{
    quoted, DecideContext, ListAnswer, ToolCall, Wardryx, WardryxDecision, WardryxMode, Withdrawal,
};
use tokenfuse_core::agent_event::{
    dependency_failed_data, Dependency, DependencyEffect, DependencyStage,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanMode {
    Off,
    Warn,
    Block,
}

pub struct BrokerState {
    /// The default upstream MCP server, or empty when there is none (invariant
    /// 188). Used when a request names no upstream
    /// (via `X-Fuse-Mcp-Upstream`), and the only upstream on the stdio
    /// transport (which has no per-message header channel). Kept as its own
    /// field, distinct from [`named_upstreams`](Self::named_upstreams), so the
    /// existing single-upstream config (`TOKENFUSE_MCP_UPSTREAM`) keeps working
    /// unchanged.
    pub upstream: String,
    /// Additional named upstreams (`TOKENFUSE_MCP_UPSTREAMS="name=url,..."`).
    /// A request selects one by its `X-Fuse-Mcp-Upstream` header. An unknown
    /// name is refused, never silently sent to the default: forwarding a
    /// request (and its injected secrets) to the wrong server is exactly the
    /// mistake this refusal prevents.
    pub named_upstreams: BTreeMap<String, String>,
    /// Named secrets the broker can inject, and the optional per-secret
    /// [`tokenfuse_core::ScopeRule`]s (`TOKENFUSE_MCP_SECRET_SCOPES`) that
    /// narrow WHICH agent id and/or tool may resolve which. A secret with no
    /// rule resolves for any agent, any tool: the only behaviour before
    /// scoping existed, and still the default for a secret named in no
    /// `TOKENFUSE_MCP_SECRET_SCOPES` entry. See `docs/23-mcp-broker-v2.md`
    /// section 4 and [`process`]'s injection step.
    pub vault: SecretVault,
    pub scan: ScanMode,
    /// Scan outgoing tool-call args for raw secrets the agent pasted directly
    /// (not via a `{{secret:}}` handle). Off｜Shadow(=warn)｜Block.
    pub dlp: DlpMode,
    /// PII masks: a separate, opt-in extension of `dlp` (email/card/phone,
    /// regex-only, see `tokenfuse_core::dlp`'s module doc). Switches
    /// independently of `dlp` - Off by default, so an existing deployment
    /// sees no behavior change until it opts in.
    pub dlp_pii: DlpMode,
    /// What looks for personal data when the operator has given a file
    /// (`TOKENFUSE_MCP_PII_CONFIG`, [`crate::piiconfig`]). `None` scans as before
    /// packs existed.
    pub pii: Option<Arc<dlp::engine::Scanner>>,
    /// Baseline of pinned tool fingerprints; a changed description on
    /// `tools/list` is a rug-pull. `None` disables the check.
    pub lock: Option<Lock>,
    /// Tools this process has seen drift from [`lock`](Self::lock), per
    /// upstream (invariant 91). Process-local and empty at start.
    pub drifted: DriftedTools,
    /// The second Policy Enforcement Point (docs/23): every `tools/call` is
    /// put to Wardryx's `decide()`, the same PDP the LLM path uses, so a
    /// `deny_tool` policy now enforces at the MCP layer too. `Wardryx::disabled`
    /// (mode Off) by default, in which case the broker forwards exactly as
    /// before. The broker holds no signer and never mutates a plane: a deny or
    /// hold is a refusal returned to the caller, nothing more.
    pub wardryx: Arc<Wardryx>,
    /// Client credentials for the broker's own door (`TOKENFUSE_MCP_KEYS`), in
    /// the same `secret:key_id,...` form and resolved by the same
    /// [`ClientKeys`] the gateway uses for `TOKENFUSE_CLIENT_KEYS`. Reused
    /// rather than re-invented, including its documented decision to look a
    /// secret up in a plain `HashMap`: moving to a constant-time comparison is
    /// a posture change that belongs across every plane at once, not smuggled
    /// into one of them.
    ///
    /// Empty (the default) means the broker authenticates nobody, exactly as
    /// it always has, so no loopback deployment breaks on upgrade. Set, and
    /// every JSON-RPC call must present a known credential in
    /// [`CLIENT_KEY_HEADER`].
    pub keys: ClientKeys,
    /// The other door: CIMD clients admitted by RFC 9449 proof of possession
    /// rather than by a shared secret (`TOKENFUSE_MCP_CLIENT_IDS`,
    /// `TOKENFUSE_MCP_PROOF_URL`). Disabled by default, so a broker that
    /// configures nothing here behaves exactly as it always has.
    ///
    /// It sits BESIDE [`keys`](Self::keys) rather than replacing it, and the
    /// composition rule is [`crate::mcpdoor::admit`]'s: a caller that presents a
    /// proof is judged by it, a caller that presents none falls through to the
    /// bearer door while one is configured, and
    /// [`require_proof`](Self::require_proof) is how an operator ends that.
    pub clients: crate::mcpdoor::ClientRegistry,
    /// `TOKENFUSE_MCP_REQUIRE_PROOF`: a bearer credential alone stops being
    /// enough. Off by default; a captured `x-fuse-key` header keeps working
    /// until an operator says otherwise, which is what makes the proof door an
    /// addition rather than a breaking change.
    pub require_proof: bool,
    /// The delegation issuer's keys, or `None` when no issuer is configured,
    /// which is the default and leaves every chain a claim.
    pub chain_proof: crate::chainproof::ChainProof,
    /// `TOKENFUSE_IDENTITY_STRICT`, the SAME dial the LLM door reads and with the
    /// same three values. One vocabulary across both doors rather than a
    /// `TOKENFUSE_MCP_`-namespaced twin: this is not a broker-specific knob, it
    /// is the estate's answer to "the credential and the claim disagree", and
    /// giving it a second name is how one question ends up with two answers.
    pub identity_strict: crate::identitymap::StrictMode,
    /// `TOKENFUSE_IDENTITY_MAP`, the same map the LLM door reads (invariant
    /// 159): a static key it names speaks only for the agents its entry names.
    /// Empty (the default) binds nothing, as at the LLM door.
    pub identity: Arc<crate::identitymap::IdentityMap>,
    /// The revocation list this door polls, or `None` when it polls none.
    /// `None` is the check being off, which is what both doors did for the
    /// whole life of the cache: they passed a literal `false`.
    pub revocations: crate::revocations::Feed,
    pub client: reqwest::Client,
    /// Where a person approves a held call, when the operator said (invariant 191).
    pub approval_pages: Option<crate::heldinput::ApprovalPages>,
    /// How long this broker waits for a peer that says nothing (invariant 187).
    pub limits: Limits,
    /// The tool calls under way, for a cancellation to name (invariant 192).
    pub in_flight: InFlight,
    /// Agent-event NDJSON exporter (agent-passport SPEC.md §6). Disabled by
    /// default; see `crate::events::from_env`. Emits `mcp_drift` (rug-pull) and
    /// `tool_call` (one per Wardryx-gated `tools/call`) -- see [`process`].
    pub events: Arc<EventExporter>,
    /// Base URL of the gateway whose firewall judges a `tools/call`
    /// (docs/07 B.7 level 3), e.g. `http://127.0.0.1:4100`. `None` disables
    /// the taint gate here and the broker says so on refusal paths.
    ///
    /// The broker ASKS rather than judging, and that is the design rather than
    /// laziness: `tokenfuse mcp-broker` is a separate process invocation with
    /// its own state, so a taint map of its own would be a second answer about
    /// one run, and an operator reading a refusal at one door and a permission
    /// at the other has no way to tell which was right. One judge,
    /// `/v1/fuse/check-tool-call`, reached from both.
    pub taint_gateway: Option<String>,
    /// What to do when that gateway cannot be reached: `false` (the default)
    /// lets the call through and RECORDS that nothing governed it, matching
    /// the LLM path's own `failmode=open` and its `dependency_failed` with
    /// `effect: allowed_ungoverned`. `true` refuses instead.
    pub taint_failclosed: bool,
    /// The third door (W3-tokenfuse, see [`crate::xaadoor`]): a vouchryx XAA
    /// bearer access token. `None` (the default) leaves every
    /// `Authorization: Bearer` request exactly as it was before this
    /// existed.
    pub xaa: crate::xaadoor::Xaa,
    /// The agent-token door (`TOKENFUSE_AGENT_TOKENS`, [`crate::agenttoken`]),
    /// judged first and alone. `None` (the default) changes nothing.
    pub agent_tokens: crate::agenttoken::Tokens,
    /// The broker's OWN gateway client key (`TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE`),
    /// used only to relay an agent token to the taint gateway's
    /// `/v1/fuse/check-tool-call`, which answers it about the token's runs and
    /// no others. A caller admitted by a client key is still asked about with
    /// that caller's own key (invariant 118).
    pub taint_gateway_key: Option<String>,
    /// What the output of each upstream carries, as the operator classified it
    /// (`TOKENFUSE_MCP_UPSTREAM_LABELS`, invariant 143). Empty by default, and
    /// then nothing here reports anything and nothing is refused for it.
    pub upstream_labels: UpstreamLabels,
    /// The credential the broker sends to each upstream, read from a file the
    /// operator mounted (`TOKENFUSE_MCP_UPSTREAM_CREDENTIALS`, tokenfuse#364).
    /// Empty by default, and then the broker sends no credential, as before.
    pub upstream_credentials: UpstreamCredentials,
}

/// How long the broker waits while an upstream sends nothing, when
/// `TOKENFUSE_MCP_UPSTREAM_TIMEOUT_SECS` names no other time. Ten minutes, what the
/// model vendors' own clients allow a call: a tool may run long and say nothing until
/// it is done, and cutting one off leaves its outcome unknown.
pub const DEFAULT_UPSTREAM_SILENCE: Duration = Duration::from_secs(600);

/// The most time one upstream request may take, its answer included, when
/// `TOKENFUSE_MCP_UPSTREAM_TOTAL_TIMEOUT_SECS` names no other. Four hours: longer than a
/// tool that anybody waits for, and an end for one that sends a byte now and then.
pub const DEFAULT_UPSTREAM_TOTAL: Duration = Duration::from_secs(4 * 60 * 60);

/// The most bytes of one upstream answer the broker holds, when
/// `TOKENFUSE_MCP_UPSTREAM_MAX_BODY_BYTES` names no other: 64 MiB, four times what the
/// gateway takes as a request.
pub const DEFAULT_UPSTREAM_BODY: usize = 64 * 1024 * 1024;

/// How many calls the HTTP transport works on at once, when
/// `TOKENFUSE_MCP_MAX_CONCURRENT_CALLS` names no other number. With the body cap it is the
/// ceiling on what upstream answers can hold: 128 of 64 MiB.
pub const DEFAULT_CALLS: usize = 128;

/// How long the taint gateway may take over one question. It answers from its own
/// memory, so this is long already; past it the gate's failmode decides.
pub const DEFAULT_GATEWAY_ANSWER: Duration = Duration::from_secs(5);

/// The most bytes of one answer of the taint gateway that are held (invariant 189). It is a
/// decision and a sentence; more than this is no answer, and the gate's failmode decides.
pub const GATEWAY_ANSWER_MAX: usize = 1024 * 1024;

/// How long the broker still waits for the answer to a call its caller cancelled (invariant
/// 192). A server may have been done already; past this nobody is waiting, and the place
/// is free for another call.
pub const DEFAULT_AFTER_CANCEL: Duration = Duration::from_secs(5);

/// How much of a call over [`Limits::calls`] is read, and for how long, to find the id its
/// refusal answers (invariant 193). No place is held for it.
const REFUSED_BODY_MAX: usize = 64 * 1024;
const REFUSED_BODY_WAIT: Duration = Duration::from_secs(5);

/// The broker's waits on its peers (invariant 187). Wardryx has its own
/// ([`Wardryx`]), and the connection itself is [`crate::tls::CONNECT_LIMIT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The longest an upstream may send NOTHING: until its answer begins, and then
    /// between two pieces of its body. It is not a limit on the whole answer, so an
    /// upstream that keeps sending, an event stream with progress or keep-alive
    /// comments included, is never cut by it.
    pub upstream_silence: Duration,
    /// The most time one request may take, from sending it to the last byte of its
    /// answer, however steadily that comes.
    pub upstream_total: Duration,
    /// The most bytes of one answer that are held: of a document, or of one event of a
    /// stream.
    pub upstream_body: usize,
    /// The longest one question to the taint gateway may take, its answer included.
    pub gateway_answer: Duration,
    /// The most calls [`app`] works on at once (invariant 190). A call counts until its
    /// answer has gone out. stdio works on one at a time whatever this says.
    pub calls: usize,
    /// How long [`app`] keeps an answer, and the place of its call, for a client that takes
    /// nothing of it. The limit every server has (invariant 189), here for an HTTP/2 stream.
    pub client_takes: Duration,
    /// How long the answer to a cancelled call is still waited for.
    pub after_cancel: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            upstream_silence: DEFAULT_UPSTREAM_SILENCE,
            upstream_total: DEFAULT_UPSTREAM_TOTAL,
            upstream_body: DEFAULT_UPSTREAM_BODY,
            gateway_answer: DEFAULT_GATEWAY_ANSWER,
            calls: DEFAULT_CALLS,
            client_takes: tokenfuse_inbound::DEFAULT_BODY,
            after_cancel: DEFAULT_AFTER_CANCEL,
        }
    }
}

impl Limits {
    /// When a request that starts now must have its whole answer.
    fn deadline(&self) -> tokio::time::Instant {
        let now = tokio::time::Instant::now();
        // A number of seconds no clock can add is as good as a century.
        now.checked_add(self.upstream_total)
            .unwrap_or_else(|| now + Duration::from_secs(100 * 365 * 24 * 60 * 60))
    }

    /// How long the next wait on the upstream may be, or that its time is over.
    fn next_wait(&self, deadline: tokio::time::Instant) -> Result<Duration, Lost> {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(Lost::Overlong(self.upstream_total));
        }
        Ok(left.min(self.upstream_silence))
    }

    /// Which of the two clocks ended a wait.
    fn expired(&self, deadline: tokio::time::Instant) -> Lost {
        self.next_wait(deadline)
            .err()
            .unwrap_or(Lost::Silent(self.upstream_silence))
    }
}

/// The name a classification uses for the default upstream, which has no other.
/// A named upstream called this wins: it is the one the operator wrote down.
pub const DEFAULT_UPSTREAM_NAME: &str = "default";

/// The variable that classifies upstreams (invariant 143).
pub const UPSTREAM_LABELS_VAR: &str = "TOKENFUSE_MCP_UPSTREAM_LABELS";

/// One upstream an operator said something about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedUpstream {
    /// The name the record carries: `name=` in the classification.
    pub name: String,
    /// The labels its output carries, sorted.
    pub labels: Vec<String>,
}

/// Classified upstreams by SERVER, keyed by [`upstream_key`] and never by the name
/// a request selected: a server reachable by a name and by the default route, or
/// by two names, is one server, and a call that took the route nobody classified
/// would otherwise read the same page with no label.
pub type UpstreamLabels = BTreeMap<String, ClassifiedUpstream>;

/// The form of an upstream URL a classification is looked up by, so `http://s:1`
/// and `http://s:1/` are one server.
fn upstream_key(url: &str) -> String {
    reqwest::Url::parse(url)
        .map(|u| u.to_string())
        .unwrap_or_else(|_| url.to_string())
}

/// Read `TOKENFUSE_MCP_UPSTREAM_LABELS`: `name=label|label,name=label`.
///
/// ONE bad entry refuses the whole value, the conclusion
/// `TOKENFUSE_MCP_SECRET_SCOPES` reached for the same reason: a dropped entry here
/// would silently unclassify the server it was written for, and the operator would
/// go on believing its reads are labelled.
///
/// A name no upstream carries is refused rather than ignored, for the same reason,
/// and so is an entry with no labels: an upstream classified as carrying nothing is
/// a half-finished config, and reading it as trusted would launder its output
/// (`labels_for_tools` refuses the same reading of an empty source).
pub fn upstream_labels_from(
    spec: Option<&str>,
    default_upstream: &str,
    named: &BTreeMap<String, String>,
) -> Result<UpstreamLabels, String> {
    let mut out = UpstreamLabels::new();
    let Some(spec) = spec.filter(|s| !s.trim().is_empty()) else {
        return Ok(out);
    };
    for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let Some((name, labels)) = entry.split_once('=') else {
            return Err(format!(
                "{UPSTREAM_LABELS_VAR}: entry {entry:?} is not name=label|label"
            ));
        };
        let name = name.trim();
        let url = match named.get(name) {
            Some(url) => url.as_str(),
            None if name == DEFAULT_UPSTREAM_NAME && !default_upstream.is_empty() => {
                default_upstream
            }
            None => {
                return Err(format!(
                    "{UPSTREAM_LABELS_VAR}: {name:?} names no configured upstream \
                     (TOKENFUSE_MCP_UPSTREAMS, or {DEFAULT_UPSTREAM_NAME:?} for \
                     TOKENFUSE_MCP_UPSTREAM)"
                ))
            }
        };
        let labels: Vec<String> = labels
            .split('|')
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        if labels.is_empty() {
            return Err(format!(
                "{UPSTREAM_LABELS_VAR}: {name:?} names no label, and an upstream nobody \
                 classified is not a trusted one"
            ));
        }
        let held = out
            .entry(upstream_key(url))
            .or_insert_with(|| ClassifiedUpstream {
                name: name.to_string(),
                labels: Vec::new(),
            });
        held.labels.extend(labels);
        held.labels.sort();
        held.labels.dedup();
    }
    Ok(out)
}

/// The variable naming a credential file per upstream (tokenfuse#364).
pub const UPSTREAM_CREDENTIALS_VAR: &str = "TOKENFUSE_MCP_UPSTREAM_CREDENTIALS";

/// The longest credential a file may hold: 4 KiB, the agent token's own cap.
pub const UPSTREAM_CREDENTIAL_CAP_BYTES: usize = 4096;

/// The `Authorization: Bearer` value the broker sends to an upstream, by server
/// ([`upstream_key`]), never by the name a request selected, as the labels are
/// held. The value is marked sensitive, so a `Debug` print never shows it.
pub type UpstreamCredentials = BTreeMap<String, reqwest::header::HeaderValue>;

/// Read `TOKENFUSE_MCP_UPSTREAM_CREDENTIALS`: `name=/path,name=/path`, the name an
/// upstream of `TOKENFUSE_MCP_UPSTREAMS` or `default` for `TOKENFUSE_MCP_UPSTREAM`.
/// Each file holds one bearer token on its first line, which the broker sends to
/// that upstream as `Authorization: Bearer <token>` and nowhere else. It is never
/// taken from the caller.
///
/// ONE bad entry refuses the whole value, as the labels do: an entry dropped here
/// would leave its upstream answering 401 to every call while the broker looked
/// configured. A malformed entry, a name no upstream carries, a name given twice,
/// a file that cannot be read, an empty one, one over 4 KiB and one whose token
/// is not a valid header value each refuse, naming the variable and the file and
/// never the token.
pub fn upstream_credentials_from(
    spec: Option<&str>,
    default_upstream: &str,
    named: &BTreeMap<String, String>,
    read: impl Fn(&str) -> std::io::Result<String>,
) -> Result<UpstreamCredentials, String> {
    let mut out = UpstreamCredentials::new();
    let Some(spec) = spec.filter(|s| !s.trim().is_empty()) else {
        return Ok(out);
    };
    let mut seen = std::collections::BTreeSet::new();
    for entry in spec.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let Some((name, path)) = entry.split_once('=') else {
            return Err(format!(
                "{UPSTREAM_CREDENTIALS_VAR}: entry {entry:?} is not name=/path/to/file"
            ));
        };
        let (name, path) = (name.trim(), path.trim());
        if path.is_empty() {
            return Err(format!(
                "{UPSTREAM_CREDENTIALS_VAR}: {name:?} names no file"
            ));
        }
        let url = match named.get(name) {
            Some(url) => url.as_str(),
            None if name == DEFAULT_UPSTREAM_NAME && !default_upstream.is_empty() => {
                default_upstream
            }
            None => {
                return Err(format!(
                    "{UPSTREAM_CREDENTIALS_VAR}: {name:?} names no configured upstream \
                     (TOKENFUSE_MCP_UPSTREAMS, or {DEFAULT_UPSTREAM_NAME:?} for \
                     TOKENFUSE_MCP_UPSTREAM)"
                ))
            }
        };
        if !seen.insert(name.to_string()) {
            return Err(format!(
                "{UPSTREAM_CREDENTIALS_VAR}: {name:?} is named twice"
            ));
        }
        let raw = read(path).map_err(|e| {
            format!(
                "{UPSTREAM_CREDENTIALS_VAR}: the file for {name:?} ({path}) cannot be read: {e}"
            )
        })?;
        if raw.len() > UPSTREAM_CREDENTIAL_CAP_BYTES {
            return Err(format!(
                "{UPSTREAM_CREDENTIALS_VAR}: the file for {name:?} ({path}) is over \
                 {UPSTREAM_CREDENTIAL_CAP_BYTES} bytes"
            ));
        }
        let token = raw.lines().next().unwrap_or_default().trim();
        if token.is_empty() {
            return Err(format!(
                "{UPSTREAM_CREDENTIALS_VAR}: the file for {name:?} ({path}) holds no token"
            ));
        }
        let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| {
                format!(
                    "{UPSTREAM_CREDENTIALS_VAR}: the token in the file for {name:?} ({path}) \
                     is not a valid header value"
                )
            })?;
        value.set_sensitive(true);
        let key = upstream_key(url);
        if out.contains_key(&key) {
            return Err(format!(
                "{UPSTREAM_CREDENTIALS_VAR}: {name:?} is the same server as another entry, \
                 and one server takes one credential"
            ));
        }
        out.insert(key, value);
    }
    Ok(out)
}

/// A classification with no gateway to tell (invariant 143): every call to such an
/// upstream would have to be refused, or labelled nowhere, so the broker refuses
/// to start rather than look configured. `None` means it may start.
pub fn refuse_labels_without_a_gateway(
    labels: &UpstreamLabels,
    taint_gateway: Option<&str>,
) -> Option<String> {
    if labels.is_empty() || taint_gateway.is_some_and(|g| !g.trim().is_empty()) {
        return None;
    }
    Some(format!(
        "{UPSTREAM_LABELS_VAR} is set and TOKENFUSE_MCP_TAINT_GATEWAY is not: a label lives \
         on the gateway's run, and this broker has no gateway to put it on"
    ))
}

/// Per-request context the HTTP transport reads off headers and the stdio
/// transport leaves empty. Keeps [`process`] transport-agnostic: everything
/// header-shaped lives here, so stdio simply passes `CallContext::default()`.
#[derive(Default)]
pub struct CallContext {
    /// `X-Fuse-Agent-Id` (agent-passport SPEC.md §3.2). Required for the
    /// Wardryx gate to attribute a `tools/call` to an agent and for any event
    /// to carry a real `agent_id`; absent on stdio.
    pub agent_id: Option<String>,
    /// `X-Fuse-Mcp-Upstream`: selects a [`named_upstreams`](BrokerState::named_upstreams)
    /// entry. Absent -> the default upstream.
    pub upstream: Option<String>,
    /// `x-fuse-on-behalf-of` (comma-separated, root first), forwarded to the
    /// PDP so a delegation-scoped policy can match.
    pub on_behalf_of: Vec<String>,
    /// `x-fuse-run-id`. Required by the taint gate and by nothing else here.
    ///
    /// Taint is per RUN, so without it the gate has nothing to judge against.
    /// The MCP protocol carries no run identity of its own, which is why this
    /// is a header the client has to send rather than something the broker can
    /// work out. Absent on stdio, which has no header channel at all.
    pub run_id: Option<String>,
    /// Whether THIS broker verified a delegation token and took
    /// [`on_behalf_of`](CallContext::on_behalf_of) from it rather than from the
    /// header. Set by [`crate::chainproof::resolve`] and by nothing else.
    pub chain_proven: bool,
    /// The agent a PROVEN chain named, or `None` when nothing was proved. Kept
    /// beside the header rather than folded into it, because the whole question
    /// this door now asks is whether the two AGREE.
    pub proven_actor: Option<String>,
    /// The identity a security RECORD is filed under: the header when the
    /// caller sent one, otherwise the agent a PROVEN chain named.
    ///
    /// Deliberately NOT [`agent_id`](CallContext::agent_id), which still
    /// governs whether this door demands an identity at all and what the PDP is
    /// told. Records only, same as the proxy door.
    pub event_agent_id: Option<String>,
    /// What proved the chain, when something did. SPEC 5.2, and the reason it
    /// sits here rather than being rebuilt at each emit: `chain_proven` is a
    /// derived boolean, and a record that carries the boolean without the proof
    /// cannot be audited back to the token.
    pub delegation_proof: Option<tokenfuse_core::agent_event::DelegationProof>,
    /// The attestation method the PDP is told for a `deny_if_unattested`
    /// policy, derived from the door that admitted the call
    /// ([`crate::attestation`], invariant 116). Never the caller's
    /// `x-fuse-attestation-method` header, which is ignored.
    pub attestation_method: Option<String>,
    /// `x-fuse-approval-token`: an operator-granted token that lets a
    /// previously-held `tools/call` through, verified by the PDP exactly as on
    /// the LLM path.
    pub approval_token: Option<String>,
    /// The MCP session this call belongs to, if any (invariant 77).
    pub session: Option<SessionId>,
    /// `MCP-Protocol-Version`, sent upstream as it came (HTTP) or as the
    /// upstream's `initialize` result named it (stdio).
    pub protocol_version: Option<String>,
    /// The door credential this call was admitted by (`key:<key_id>`,
    /// `proof:<client_id>`, `xaa:<client_id>`), empty when the door is open.
    /// A session is bound to it, so one caller cannot ride another's session.
    pub principal: String,
    /// The caller's own `x-fuse-key`, passed to the gateway's
    /// `/v1/fuse/check-tool-call` so the gateway answers it about its own run
    /// and nobody else's (invariant 118). Never logged, never sent upstream.
    pub gateway_key: Option<String>,
    /// The agent token that admitted the call, relayed to the taint gateway
    /// beside the broker's own key so it is answered about the token's runs.
    /// Never logged, never sent upstream.
    pub gateway_token: Option<String>,
    /// How the door knew the agent, for the policy plane: `agent-token`,
    /// `client-key` or `none`, from the door and never from a header.
    pub identity_source: Option<String>,
    /// The agent's own token, as presented, when it admitted this call
    /// (invariant 140). Read by the policy question only.
    pub agent_token: Option<String>,
    /// The agent's DPoP proof, as presented, for the policy question (invariant 140).
    pub agent_dpop_proof: Option<String>,
}

/// Where a call's session id came from, which decides whether it is trusted.
#[derive(Clone, Debug)]
pub enum SessionId {
    /// From a client's `Mcp-Session-Id` header: an id this broker issued,
    /// verified against the call's upstream and credential before any of it
    /// is forwarded (`crate::mcpsession`).
    Presented(String),
    /// The upstream's own id, held by the broker itself on stdio.
    Held(String),
}

/// What [`process_call`] did with one message, for a transport to answer with.
#[derive(Debug)]
pub struct Outcome {
    /// The JSON-RPC answer. `Value::Null` when the message was a notification
    /// the upstream accepted: a notification is never answered.
    pub reply: Value,
    /// The message was a notification (a request with no `id`).
    pub notification: bool,
    /// The HTTP status the HTTP transport answers with, `None` for 200 (or
    /// 202 for an accepted notification).
    pub status: Option<axum::http::StatusCode>,
    /// The session id the upstream named on its response, as it sent it, with
    /// the upstream URL that issued it.
    pub upstream_session: Option<(String, String)>,
}

/// JSON-RPC code for a call refused because the broker is at [`Limits::calls`].
const BUSY_RPC_CODE: i64 = -32011;

/// The places for calls at once, one set per [`app`].
type Slots = Arc<tokio::sync::Semaphore>;

/// The answer to a call over [`Limits::calls`] (invariant 190). It says that nothing was
/// sent, because the other error with no answer, `outcome_unknown`, says the opposite.
fn busy(id: &Value, calls: usize) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": BUSY_RPC_CODE,
            "message": format!(
                "the broker is at its limit of {calls} calls at once; this call was not sent, \
                 so it can be repeated in a moment"
            ),
            "data": { "kind": "busy", "may_have_run": false, "retry_after_s": 1 },
        },
    })
}

/// JSON-RPC code for a session this broker cannot carry: one it did not issue
/// for this upstream and credential, or one the upstream no longer knows.
const SESSION_RPC_CODE: i64 = -32010;

pub fn app(state: Arc<BrokerState>) -> Router {
    // Bound the JSON-RPC body a client can force the broker to buffer.
    let max_body = std::env::var("TOKENFUSE_MAX_BODY_BYTES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(16 * 1024 * 1024);
    let slots: Slots = Arc::new(tokio::sync::Semaphore::new(state.limits.calls));
    let mut router = Router::new()
        .route("/", post(handle))
        .route("/mcp", post(handle))
        .route("/healthz", get(|| async { "ok" }));
    // RFC 9728: one document for whichever of the two doors is on, the agent door
    // (invariant 123) and XAA (invariant 62). With both off these paths are never
    // registered, so they answer axum's own 404 exactly as before. Registered once,
    // so the two doors share a route rather than colliding on it.
    let agent = crate::resourcemeta::agent_door(&state.chain_proof, &state.agent_tokens);
    let xaa = state.xaa.as_deref();
    if let Some(body) = crate::resourcemeta::document(agent.as_ref(), xaa) {
        let resource = match (&agent, xaa) {
            (Some(a), _) => Some(a.resource.clone()),
            (None, Some(x)) => Some(x.resource.clone()),
            (None, None) => None,
        };
        router = router.route(
            "/.well-known/oauth-protected-resource",
            get({
                let body = body.clone();
                move || async move { Json(body) }
            }),
        );
        if let Some(suffixed) = resource
            .as_deref()
            .and_then(crate::xaadoor::resource_metadata_path)
        {
            router = router.route(&suffixed, get(move || async move { Json(body) }));
        }
    }
    router
        .layer(axum::extract::DefaultBodyLimit::max(max_body))
        .layer(axum::Extension(slots))
        .with_state(state)
}

/// The startup warning for a bind that is not loopback, or `None` when it is.
///
/// The broker's default bind is `127.0.0.1:4200`, and until this existed that
/// default was the ONLY thing protecting it: `TOKENFUSE_MCP_ADDR` widened the
/// bind silently, and anything that reached the port could have
/// `{{secret:NAME}}` handles resolved against the whole vault and forwarded to
/// any configured upstream.
///
/// Deliberately the same shape and voice as the Cloud's own check in
/// `crates/cloud/src/main.rs`, including its loopback set (`127.0.0.1`,
/// `localhost`, `::1`) rather than a cleverer one: a bind to `127.0.0.2` warns
/// although it is also loopback, which costs one false warning, while the two
/// planes disagreeing about what "exposed" means would cost more than that.
/// Unlike the Cloud's, this one is a pure function, so the condition is
/// testable without starting a listener.
///
/// `auth_configured` is what makes the warning worth reading twice: a wide bind
/// is a decision, a wide bind with nothing on the door is a mistake, and an
/// operator who has configured credentials must not be told to configure them.
///
/// This is now only HALF of what guards a non-loopback bind: it still fires,
/// unchanged, whenever the process is allowed to start at all with one (auth
/// configured, or [`refuse_open_bind`] below was opted out of). The harder
/// case, nothing on the door and no opt-out, is [`refuse_open_bind`]'s to
/// decide, and it runs first.
pub fn bind_exposure_warning(addr: &str, auth_configured: bool) -> Option<String> {
    let addr = addr.trim();
    // "host:port" -> host, tolerating "[::1]:4200" and bare "::1:4200".
    let host = addr
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(addr)
        .trim_matches(['[', ']']);
    if matches!(host, "127.0.0.1" | "localhost" | "::1") {
        return None;
    }
    let mut w = format!(
        "binding the MCP credential-broker to a non-loopback address ({addr}): it is now \
         reachable from the network, and anything that reaches it can have {{{{secret:NAME}}}} \
         handles resolved against the whole vault and forwarded to a configured upstream. \
         Ensure a firewall closes this port and remote access goes through a tunnel, not a \
         raw open port."
    );
    if !auth_configured {
        w.push_str(
            " No client credentials are configured either, so this port authenticates \
             nobody: set TOKENFUSE_MCP_KEYS=\"secret:key_id,...\" to require one, or \
             TOKENFUSE_MCP_CLIENT_IDS to require a proof of possession instead, which is \
             the stronger of the two.",
        );
    }
    Some(w)
}

/// Whether anything at all guards the broker's door.
///
/// One named answer, used for both [`bind_exposure_warning`] and
/// [`refuse_open_bind`], because "is there anything on the door" is now a
/// question about THREE variables and a call site that remembered only the
/// older ones would refuse to start a deployment whose door carries the
/// STRONGEST credential, or would leave a bind open when XAA is the only
/// thing configured. That is not hypothetical: `auth_configured` meant
/// `TOKENFUSE_MCP_KEYS` alone until the proof door existed, and every reader of
/// those two functions had that in their head.
///
/// `xaa_on` (W3-tokenfuse) is a plain `bool` rather than `&crate::xaadoor::Xaa`,
/// because the only fact this function needs is presence, and a caller
/// testing the loopback/open-bind cases without building a real `XaaDoor`
/// should not have to.
#[must_use]
pub fn something_on_the_door(
    keys: &ClientKeys,
    clients: &crate::mcpdoor::ClientRegistry,
    xaa_on: bool,
) -> bool {
    keys.enabled() || clients.enabled() || xaa_on
}

/// Whether `addr` ("host:port") names a loopback interface, for the startup
/// refusal below. `pub(crate)` because `crate::adminkeys` reuses this exact
/// answer for the gateway's own observability/kill routes rather than
/// re-implementing a second loopback check that could drift from this one.
///
/// Deliberately NOT [`bind_exposure_warning`]'s host set. That set is a
/// pure string match, chosen there to agree with the Cloud plane's own check
/// byte for byte, at the cost of one false warning on `127.0.0.2` (loopback,
/// but not `127.0.0.1`) -- a cost worth paying for a message that only ever
/// says more than it needs to. A REFUSAL is not a message, it is whether the
/// process runs at all, and it is wrong in both directions: undercounting
/// loopback (treating `127.0.0.2` or a bare `::1` as "exposed") breaks a
/// deployment that was never reachable from the network, and overcounting it
/// would start one that is. So this asks the standard library instead:
/// `IpAddr::is_loopback` knows the whole of `127.0.0.0/8` is loopback, not
/// just the one address a string match would name, and knows `::1` without
/// having to spell it out beside "localhost", which is handled separately
/// because it is a name, not something `IpAddr::parse` accepts.
pub(crate) fn is_loopback(addr: &str) -> bool {
    let addr = addr.trim();
    let host = addr
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(addr)
        .trim_matches(['[', ']']);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Whether the broker must refuse to start for this bind, or `None` to
/// proceed exactly as before (which may still print
/// [`bind_exposure_warning`]).
///
/// Decided 2026-08-05 (audit) / 2026-08-06 (the call): a non-loopback bind
/// with no broker authentication configured refuses to start, because that
/// is the one combination with nothing at all guarding the vault, not a
/// wide-bind warning an operator can read and keep going. A wide bind WITH
/// credentials configured is unaffected, a decision this repository already
/// lets an operator make; see [`bind_exposure_warning`]. The explicit
/// opt-out, `TOKENFUSE_MCP_ALLOW_OPEN_BIND`, is for the operator who has
/// made the open-bind decision anyway; it silences the refusal, not the
/// warning, see `opting_out_of_the_refusal_does_not_silence_the_warning`
/// below.
///
/// This is a breaking change for a deployment that was relying on the
/// silent widen, which is exactly why it stayed a warning until the owner
/// made the call: see docs/12's "still open" note, now closed.
pub fn refuse_open_bind(
    addr: &str,
    auth_configured: bool,
    allow_open_bind: bool,
) -> Option<String> {
    if auth_configured || allow_open_bind || is_loopback(addr) {
        return None;
    }
    Some(format!(
        "refusing to start: the MCP credential-broker is bound to {addr}, which is not \
         loopback, and nothing is configured on its door (neither TOKENFUSE_MCP_KEYS nor \
         TOKENFUSE_MCP_CLIENT_IDS is set). Anything that reaches this address could have \
         {{{{secret:NAME}}}} handles resolved against the whole vault and forwarded to a \
         configured upstream. Set TOKENFUSE_MCP_CLIENT_IDS to require a proof of possession \
         (the stronger of the two: nothing an operator holds is worth stealing), or \
         TOKENFUSE_MCP_KEYS=\"secret:key_id,...\" to require a shared credential, or bind to \
         loopback instead (TOKENFUSE_MCP_ADDR=127.0.0.1:4200, the default), or, if you have \
         deliberately decided to run the broker open, set TOKENFUSE_MCP_ALLOW_OPEN_BIND=1."
    ))
}

/// The startup message for how many configured secrets no
/// `TOKENFUSE_MCP_SECRET_SCOPES` rule holds to an agent or a tool, or `None`
/// when the vault is empty or every configured secret is scoped.
///
/// An unscoped secret is resolvable by ANY agent, ANY tool (invariant 23,
/// CLAUDE.md). That must never be silent, so this fires whenever it applies
/// rather than only above some threshold. A warning alone is a message, not a
/// control: [`refuse_unscoped_secrets`] is the control, on under the governed
/// profile.
pub fn unscoped_secrets_warning(vault: &SecretVault) -> Option<String> {
    let unscoped = vault.unscoped_names();
    if unscoped.is_empty() {
        return None;
    }
    Some(format!(
        "mcp broker: {} of {} configured secret(s) are resolvable by any agent, any tool, \
         because TOKENFUSE_MCP_SECRET_SCOPES has no rule for them or a rule that names no agent \
         and no tool: {}. Add agents: or tools: to narrow them, or set TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES=1 to refuse to start until \
         every secret is scoped.",
        unscoped.len(),
        vault.len(),
        unscoped.join(", ")
    ))
}

/// Whether the broker must refuse to start because
/// `TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES` is on and at least one configured
/// secret is held to no agent and no tool, or `None` to proceed (which may
/// still print [`unscoped_secrets_warning`]).
///
/// `require_scopes` is on under the governed profile and off under observe
/// unless the variable says otherwise
/// (`defaults::require_secret_scopes_under`). Off never refuses.
pub fn refuse_unscoped_secrets(vault: &SecretVault, require_scopes: bool) -> Option<String> {
    if !require_scopes {
        return None;
    }
    let unscoped = vault.unscoped_names();
    if unscoped.is_empty() {
        return None;
    }
    Some(format!(
        "refusing to start: every secret must be scoped (TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES, \
         on by default under the governed profile) and for {} of {} configured secret(s) \
         TOKENFUSE_MCP_SECRET_SCOPES has no rule, or a rule that names no agent and no tool: {}. \
         Add agents: or tools: for each (or drop it from TOKENFUSE_MCP_SECRETS), or set TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES=0 to \
         run with unscoped secrets allowed.",
        unscoped.len(),
        vault.len(),
        unscoped.join(", ")
    ))
}

/// The broker's own gateway client key, read from the file
/// `TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE` names (invariant 123): `Ok(None)`
/// when the variable is unset or blank, the trimmed first line otherwise, and
/// `Err` naming the variable and the path, never the key, when the file cannot
/// be read or holds nothing. A file and never a plain value, so the key is not
/// in the process's environment or a command line.
pub fn taint_gateway_key_from(
    path: Option<&str>,
    read: impl FnOnce(&str) -> std::io::Result<String>,
) -> Result<Option<String>, String> {
    let Some(path) = path.map(str::trim).filter(|p| !p.is_empty()) else {
        return Ok(None);
    };
    let raw = read(path).map_err(|e| {
        format!("tokenfuse: TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE ({path}) cannot be read: {e}")
    })?;
    let key = raw.lines().next().unwrap_or_default().trim().to_string();
    if key.is_empty() {
        return Err(format!(
            "tokenfuse: TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE ({path}) holds no key"
        ));
    }
    Ok(Some(key))
}

/// The startup refusal for a broker that admits agent tokens and asks a taint
/// gateway about tool calls but holds no key of its own to ask with (invariant
/// 129), or `None` when there is nothing to refuse.
///
/// [`taint_gate`] relays a call an agent token admitted only beside the
/// broker's own key, so without one the check goes out with no credential at
/// all. A gateway with client keys answers that `401`, and
/// `TOKENFUSE_MCP_TAINT_FAILMODE` then decides the call with nothing judging
/// it: open, the default, forwards it, and the only trace is a
/// `dependency_failed` event. A configuration that cannot do what it names is
/// refused here, before the listener binds, rather than discovered call by call.
pub fn refuse_agent_tokens_without_relay_key(
    agent_tokens: &crate::agenttoken::Tokens,
    taint_gateway: Option<&str>,
    relay_key: Option<&str>,
) -> Option<String> {
    let mode = agent_tokens.as_ref()?.mode().as_str();
    if taint_gateway.is_none_or(|g| g.trim().is_empty()) || relay_key.is_some() {
        return None;
    }
    Some(format!(
        "refusing to start: {}={mode} and TOKENFUSE_MCP_TAINT_GATEWAY names a taint gateway, \
         but TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE is not set. Without the broker's own key a \
         call an agent token admitted is sent to the tool-call check with no credential, a \
         gateway with client keys answers 401, and TOKENFUSE_MCP_TAINT_FAILMODE decides the call \
         with nothing judging it (open, the default, forwards it). Set \
         TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE to a file holding the broker's key (key id `{}` in \
         the gateway's TOKENFUSE_CLIENT_KEYS), or unset TOKENFUSE_MCP_TAINT_GATEWAY.",
        crate::agenttoken::SWITCH,
        crate::agenttoken::BROKER_KEY_ID,
    ))
}

/// The startup warning for a broker with BOTH doors configured and the bearer
/// one still open, or `None` when there is nothing to say.
///
/// Adding a CIMD client while `TOKENFUSE_MCP_KEYS` is still set is the migration
/// state, and it is a real posture: it is how an operator moves the first client
/// across without breaking the rest. What it must not be is silent. An operator
/// who has just configured proof of possession will otherwise believe the shared
/// secret is gone, and a captured `x-fuse-key` header opens this broker for as
/// long as they believe it.
///
/// Fires whenever it applies rather than above some threshold, for the reason
/// [`unscoped_secrets_warning`] gives about its own default: the weaker
/// behaviour is the one that has to announce itself.
pub fn bearer_door_still_open_warning(
    keys_configured: bool,
    clients_configured: bool,
    require_proof: bool,
) -> Option<String> {
    if !(keys_configured && clients_configured) || require_proof {
        return None;
    }
    Some(
        "mcp broker: both doors are configured and the bearer one is still open. A call with a \
         known TOKENFUSE_MCP_KEYS credential and no DPoP proof is still served, so a captured \
         x-fuse-key header remains a way in. That is the migration state, not the destination: \
         set TOKENFUSE_MCP_REQUIRE_PROOF=1 once every client presents a proof, and the shared \
         secret stops being enough."
            .to_string(),
    )
}

/// Whether the broker must refuse to start because it has been told to require a
/// proof and given no clients that could produce one.
///
/// `TOKENFUSE_MCP_REQUIRE_PROOF=1` with no `TOKENFUSE_MCP_CLIENT_IDS` is a door
/// nothing can ever open: every call is refused, including the operator's own
/// health checks against the JSON-RPC routes. Refusing at startup says so at the
/// moment somebody can fix it, rather than at the first refused call in
/// production. Same posture as [`refuse_unscoped_secrets`] and
/// [`refuse_open_bind`]: the process does not run in a configuration that cannot
/// do what it was asked.
pub fn refuse_proof_with_no_clients(
    clients_configured: bool,
    require_proof: bool,
) -> Option<String> {
    if !require_proof || clients_configured {
        return None;
    }
    Some(
        "refusing to start: TOKENFUSE_MCP_REQUIRE_PROOF is set and TOKENFUSE_MCP_CLIENT_IDS \
         configures no client, so no call could ever present a proof this broker would accept \
         and every request would be refused. Configure the clients that may reach this broker, \
         or unset TOKENFUSE_MCP_REQUIRE_PROOF to keep the bearer door open."
            .to_string(),
    )
}

/// JSON-RPC error response with the same id as the request.
/// Read an upstream MCP server's answer by its content type (invariant 76).
///
/// A streamable HTTP server may answer a POST as `text/event-stream`, which is
/// the official Python SDK's default, so the reply to request `id` is the
/// first event whose data is a JSON-RPC response (a `result` or an `error`)
/// carrying that id. A server request or a notification on the same stream is
/// not the response even when it reuses the id, and the broker, which answers
/// with one JSON document, relays neither. Anything else is read as one JSON
/// document, as it always was, whatever the content type says.
pub(crate) fn upstream_reply(
    content_type: &str,
    bytes: &[u8],
    id: &Value,
) -> Result<Value, String> {
    if crate::mcpclient::content_type_matches(content_type, "text/event-stream") {
        let text = String::from_utf8_lossy(bytes);
        return crate::mcpclient::parse_sse_frames(&text)
            .into_iter()
            .find(|frame| {
                frame.get("id") == Some(id)
                    && (frame.get("result").is_some() || frame.get("error").is_some())
            })
            .ok_or_else(|| {
                format!("upstream event stream carried no response to request id {id}")
            });
    }
    serde_json::from_slice(bytes).map_err(|e| format!("bad upstream json: {e}"))
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

/// The refusal of a call that nothing judged because whoever judges it is away for
/// now (invariant 196). Closed like every other `-32004`, and it says that nothing
/// was sent, so the same call may be tried again.
fn not_judged(id: &Value, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32004,
            "message": format!("{message}; nothing was sent, so the call can be repeated in a moment"),
            "data": {
                "kind": "policy_unavailable",
                "may_have_run": false,
                "retry_after_s": crate::wardryx::AWAY_RETRY_AFTER_SECS,
            },
        },
    })
}

/// A question that got no answer it can be judged by: what happened, and whether
/// that passes by itself (invariant 196).
struct Unanswered {
    what: String,
    may_pass: bool,
}

/// Why [`taint_gate`] stopped a call.
struct Stopped {
    message: String,
    /// The gate gave no answer, for a reason that passes.
    may_pass: bool,
}

impl Stopped {
    /// A refusal that would be the same next time.
    fn for_good(message: impl Into<String>) -> Stopped {
        Stopped {
            message: message.into(),
            may_pass: false,
        }
    }
}

/// How a request to an upstream ended without a whole answer.
enum Lost {
    /// No connection was made, so the upstream received nothing.
    Unreached(String),
    /// Nothing came for this long. The upstream may have the request.
    Silent(Duration),
    /// It kept sending, and its answer was not whole after this long.
    Overlong(Duration),
    /// Its answer is over this many bytes.
    TooLarge(usize),
    /// The exchange broke after it may have begun, or ended with something that is not
    /// an answer.
    Broken(String),
    /// Its caller cancelled the call, and this long after that there was no answer.
    TakenBack(Duration),
}

impl Lost {
    /// What a failed send means. A connect error is proof that no byte of the request
    /// left this process, because the client follows no redirect; so is one from
    /// building the request.
    /// The words carry no URL: an upstream's may hold a key.
    fn from_send(e: reqwest::Error) -> Lost {
        let unreached = e.is_connect() || e.is_builder();
        let what = format!("upstream error: {}", e.without_url());
        if unreached {
            Lost::Unreached(what)
        } else {
            Lost::Broken(what)
        }
    }

    /// Whether the upstream may have run a tool for this request. Only a `tools/call`
    /// runs one, and only an upstream that was reached.
    fn may_have_run(&self, method: &str) -> bool {
        method == "tools/call" && !matches!(self, Lost::Unreached(_))
    }

    fn words(&self) -> String {
        match self {
            Lost::Unreached(what) | Lost::Broken(what) => what.clone(),
            Lost::Silent(limit) => {
                format!("the upstream did not answer in time: it sent nothing for {limit:?}")
            }
            Lost::Overlong(limit) => format!(
                "the upstream did not finish in time: its answer was not whole after {limit:?}"
            ),
            Lost::TooLarge(cap) => format!("the upstream's answer is over the {cap}-byte cap"),
            Lost::TakenBack(grace) => format!(
                "the caller cancelled this call, and the upstream did not answer within {grace:?} \
                 of that"
            ),
        }
    }
}

/// The words a lost `tools/call` ends with. They never ask for a repeat, and no
/// `retry` member goes with them (invariant 179): a second call may be a second run,
/// and an approval this call used is spent.
const MAY_HAVE_RUN: &str =
    "this call may have run, so do not repeat it before checking whether it did";

/// The answer to a request whose upstream gave none (invariant 187). A `tools/call`
/// the upstream may have received is said to have an unknown outcome; one it cannot
/// have received, and any other method, is not.
fn lost_answer(id: &Value, method: &str, lost: &Lost) -> Value {
    let what = lost.words();
    if !lost.may_have_run(method) {
        return rpc_error(id, -32000, &what);
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32000,
            "message": format!("{what}; {MAY_HAVE_RUN}"),
            "data": { "kind": "outcome_unknown", "may_have_run": true },
        },
    })
}

/// `wait` on the upstream, or its end once the caller has cancelled the call and `grace` has
/// passed (invariant 192). Only a `tools/call` can be cancelled.
async fn unless_taken_back<T>(
    call: Option<&Brokered<'_>>,
    grace: Duration,
    wait: impl std::future::Future<Output = Result<T, Lost>>,
) -> Result<T, Lost> {
    let Some(call) = call else {
        return wait.await;
    };
    tokio::select! {
        biased;
        ended = wait => ended,
        () = call.taken_back(grace) => Err(Lost::TakenBack(grace)),
    }
}

/// A lost answer in the broker's own log, which is there when the bus is not. `upstream` is
/// [`upstream_target`]'s name and never the URL.
fn log_lost(tool: &str, method: &str, upstream: &str, lost: &Lost) {
    tracing::warn!(
        tool = %quoted(tool),
        method = %quoted(method),
        upstream = %upstream,
        may_have_run = lost.may_have_run(method),
        "mcp broker: no answer from the upstream: {}",
        lost.words()
    );
}

/// Where each event of a stream ends, found as the bytes come: every byte is looked at
/// once, so a stream that comes in many pieces costs no more than one that comes whole.
/// An event ends at an empty line, and a line at CR, LF or CRLF, as in
/// `provider::split_sse_events`.
struct EventEnds {
    line_is_empty: bool,
    after_cr: bool,
}

impl EventEnds {
    fn new() -> Self {
        EventEnds {
            line_is_empty: true,
            after_cr: false,
        }
    }

    /// How much of `piece`, the next bytes of the stream, belongs to the event being read,
    /// when that event ends in it. What is left of the piece is asked about again.
    fn end_in(&mut self, piece: &[u8]) -> Option<usize> {
        for (at, &b) in piece.iter().enumerate() {
            let second_half = b == b'\n' && self.after_cr;
            self.after_cr = b == b'\r';
            if second_half {
                continue;
            }
            let line_ends = b == b'\r' || b == b'\n';
            if line_ends && self.line_is_empty {
                return Some(at + 1);
            }
            self.line_is_empty = line_ends;
        }
        None
    }
}

/// Collect the body of an upstream's answer to request `id`, within the broker's limits
/// (invariant 187). The silence clock starts again with every piece; `deadline` does not.
///
/// Of an event stream one event is held at a time, and the reading ends with the one that
/// answers `id`, which is the one [`upstream_reply`] takes from the whole stream. An event
/// before it (progress, a log line, a server's own request) was never relayed, so it is let
/// go once it has been read and does not count towards the byte cap; what follows the
/// answer was never relayed either, and a server may leave the stream open.
async fn collect_body(
    mut upstream: reqwest::Response,
    limits: &Limits,
    deadline: tokio::time::Instant,
    content_type: &str,
    id: &Value,
) -> Result<Vec<u8>, Lost> {
    let mut events = crate::mcpclient::content_type_matches(content_type, "text/event-stream")
        .then(EventEnds::new);
    let mut body = Vec::new();
    loop {
        // Asked before each piece: a wait that is over at once is never timed out.
        let wait = limits.next_wait(deadline)?;
        let piece = match tokio::time::timeout(wait, upstream.chunk()).await {
            Ok(Ok(Some(piece))) => piece,
            Ok(Ok(None)) => return Ok(body),
            Ok(Err(e)) => {
                return Err(Lost::Broken(format!("upstream read: {}", e.without_url())));
            }
            Err(_) => return Err(limits.expired(deadline)),
        };
        let mut rest = &piece[..];
        loop {
            let end = events.as_mut().and_then(|e| e.end_in(rest));
            let (part, after) = rest.split_at(end.unwrap_or(rest.len()));
            if body.len() + part.len() > limits.upstream_body {
                return Err(Lost::TooLarge(limits.upstream_body));
            }
            body.extend_from_slice(part);
            if end.is_none() {
                break;
            }
            if upstream_reply(content_type, &body, id).is_ok() {
                return Ok(body);
            }
            body.clear();
            rest = after;
        }
    }
}

/// Whether an upstream's refusal leaves open that the tool ran. A 5xx is as often the word
/// of a proxy that stopped waiting (504) or lost its server (502) as the server's own, and
/// 408 is a server that stopped waiting. The other 4xx refuse a request before it is acted
/// on, 429 among them: it says that the request was turned away for coming too soon.
fn may_have_run_behind(status: reqwest::StatusCode) -> bool {
    status.is_server_error() || status == reqwest::StatusCode::REQUEST_TIMEOUT
}

/// The wait a held call suggests before it is repeated, in seconds. A person
/// takes longer than this to decide, so it paces an agent's repeats and
/// promises nothing about when the approval comes.
const HELD_RETRY_AFTER_SECS: u64 = 15;

/// The answer to a held call that wardryx will open when the agent repeats it
/// (invariant 179): the hold's usual message and code, then fixed sentences and
/// a machine-readable `data`. No word of either comes from the policy plane or
/// the agent, save the cleaned approval id and reason already in `message`, and
/// no approval token is ever part of it.
///
/// `presented_token` is whether this call carried `x-fuse-approval-token`:
/// wardryx applies a kept grant only to a repeat that presents none, so a
/// client that sends the header on every call is told to leave it off.
fn held_for_a_repeat(id: &Value, message: &str, approval_id: &str, presented_token: bool) -> Value {
    let without = if presented_token {
        "; send the retry without x-fuse-approval-token"
    } else {
        ""
    };
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32004,
            "message": format!(
                "{message}; after a person approves it, retry this same call with the same \
                 arguments: the approval opens it once, and a changed call is held again as a \
                 new one{without}"
            ),
            "data": {
                "kind": "approval_required",
                "approval_id": approval_id,
                "retry": "same_call",
                "retry_after_s": HELD_RETRY_AFTER_SECS,
            },
        },
    })
}

/// JSON-RPC's own code for a message that is not a valid request object.
const INVALID_REQUEST_RPC_CODE: i64 = -32600;

/// A batch, refused whole (invariant 142). MCP removed batching in its
/// 2025-06-18 revision, so the remedy is the one the protocol already expects.
const BATCH_RPC_MESSAGE: &str =
    "invalid request: a JSON-RPC batch is not accepted; send each message on its own";

/// A bare string, number, boolean or null: no message at all.
const NOT_AN_OBJECT_RPC_MESSAGE: &str = "invalid request: not a JSON-RPC object";

/// An object whose `method` is there and is not a string.
const METHOD_RPC_MESSAGE: &str = "invalid request: the JSON-RPC method is not a string";

/// An object that is neither a request nor a client's answer to one.
const NO_METHOD_RPC_MESSAGE: &str =
    "invalid request: a JSON-RPC message with no method is an answer, and this one is none";

/// A `tools/call` that names no tool this broker can read.
const TOOL_NAME_RPC_MESSAGE: &str =
    "invalid request: a tools/call names its tool in params.name, as a string";

/// An object with a known member name in another spelling.
const SPELLING_RPC_MESSAGE: &str =
    "invalid request: a member name differs from one of the protocol's only in letter case";

/// The members of a message that say what it is.
const MESSAGE_MEMBERS: &[&str] = &["jsonrpc", "id", "method", "params", "result", "error"];

/// The members of its `params` that a gate reads.
const PARAMS_MEMBERS: &[&str] = &["name", "arguments", "_meta"];

/// The members of one listed tool that a scan reads.
const TOOL_MEMBERS: &[&str] = &["name", "description", "inputSchema"];

/// See [`tokenfuse_core::onereading::other_spelling`].
fn has_other_spelling(of: Option<&Value>, known: &[&str]) -> bool {
    tokenfuse_core::onereading::other_spelling(of, known).is_some()
}

/// [`has_other_spelling`], for everything of an upstream's answer that the broker reads.
fn answer_has_other_spelling(method: &str, answer: &Value) -> bool {
    if has_other_spelling(Some(answer), MESSAGE_MEMBERS) {
        return true;
    }
    if method != "tools/list" {
        return false;
    }
    let tools = answer.pointer("/result/tools").and_then(Value::as_array);
    has_other_spelling(answer.get("result"), &["tools"])
        || tools.is_some_and(|tools| {
            tools
                .iter()
                .any(|tool| has_other_spelling(Some(tool), TOOL_MEMBERS))
        })
}

/// Why `req` cannot be judged, or `None` when it is one message the broker
/// reads the way an upstream will (invariant 142).
///
/// Every check this broker makes keys on `method` read from one JSON object:
/// the Wardryx decision, the identity requirement, drift, the taint gate, the
/// argument scans, the `tool_call` record, and the `tools/list` scans. A batch
/// is an array, so its `method` read as empty, all of them were skipped, and
/// the array was forwarded as it came. A `method` that is not a string reads as
/// empty here and may read as something else upstream, and so does a known name
/// in another spelling. An object with no `method` is a JSON-RPC response, a
/// client answering the server's own request, and is carried when it has what a
/// response has. A tool is judged by its name, so a `tools/call` has one in a
/// string.
fn unjudgeable(req: &Value) -> Option<&'static str> {
    if has_other_spelling(Some(req), MESSAGE_MEMBERS)
        || has_other_spelling(req.get("params"), PARAMS_MEMBERS)
    {
        return Some(SPELLING_RPC_MESSAGE);
    }
    match req {
        Value::Object(message) => match message.get("method") {
            Some(Value::String(method)) => {
                let named = || req.pointer("/params/name").is_some_and(Value::is_string);
                (method == "tools/call" && !named()).then_some(TOOL_NAME_RPC_MESSAGE)
            }
            Some(_) => Some(METHOD_RPC_MESSAGE),
            None => {
                let answers = message.contains_key("result") || message.contains_key("error");
                (!answers).then_some(NO_METHOD_RPC_MESSAGE)
            }
        },
        Value::Array(_) => Some(BATCH_RPC_MESSAGE),
        _ => Some(NOT_AN_OBJECT_RPC_MESSAGE),
    }
}

/// `" (reason)"` when the PDP gave a reason, else empty -- so a block message
/// reads cleanly whether or not Wardryx explained itself.
fn reason_suffix(reason: &Option<String>) -> String {
    match reason.as_deref().map(cleaned_reason) {
        Some(r) if !r.is_empty() => format!(" ({r})"),
        _ => String::new(),
    }
}

/// The longest reason a refusal quotes, in characters. A reason is text a
/// policy service wrote and a model reads, so it is capped.
const HOLD_REASON_MAX_CHARS: usize = 200;

/// `text` as one line a refusal can quote: control and hidden characters
/// removed (the list the detector and the sanitiser share), whitespace
/// collapsed, and at most [`HOLD_REASON_MAX_CHARS`] characters, cut with an
/// ellipsis. Used for the PDP's reason and for the approval id alike.
fn cleaned_reason(text: &str) -> String {
    let kept: String = text
        .chars()
        .filter_map(|c| {
            if c.is_whitespace() {
                Some(' ')
            } else if c.is_control() || tokenfuse_core::injection::is_invisible(c) {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    let one_line = kept.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() <= HOLD_REASON_MAX_CHARS {
        return one_line;
    }
    let mut cut: String = one_line.chars().take(HOLD_REASON_MAX_CHARS).collect();
    cut.push('…');
    cut
}

/// RPC code for a refused call to a tool whose definition changed after it
/// was pinned: the rug-pull code `tools/list` already answers with.
const DRIFT_RPC_CODE: i64 = -32003;

/// The `data.decision` a refused drifted-tool call is recorded with. Not a
/// PDP word (`allow|deny|hold`): no policy judged this call, the broker's own
/// lock did.
const DRIFT_DECISION: &str = "refused-tool-changed";

/// Tools whose definition this process has seen differ from the pinned lock,
/// keyed by (upstream URL, tool name) (invariant 91). The value is whether the
/// warn-mode log line for the pair has been written.
#[derive(Default)]
pub struct DriftedTools(std::sync::Mutex<std::collections::HashMap<(String, String), bool>>);

impl DriftedTools {
    /// Fold one `tools/list` answer from `upstream` into the state: a listed
    /// tool that changed is marked, a listed tool that matches the lock is
    /// cleared, a tool the listing does not mention keeps what it had (a
    /// paginated listing must not clear its other pages).
    fn observe(&self, upstream: &str, listed: &[String], changed: &[String]) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for name in listed {
            let key = (upstream.to_string(), name.clone());
            if changed.contains(name) {
                m.entry(key).or_insert(false);
            } else {
                m.remove(&key);
            }
        }
    }

    /// Whether `tool` on `upstream` is marked. With `first_warn`, also reports
    /// (once per pair) that this is the first time it is asked about.
    fn is_drifted(&self, upstream: &str, tool: &str) -> bool {
        let m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.contains_key(&(upstream.to_string(), tool.to_string()))
    }

    /// True the first time it is called for the pair, false afterwards.
    fn first_warning(&self, upstream: &str, tool: &str) -> bool {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match m.get_mut(&(upstream.to_string(), tool.to_string())) {
            Some(warned) if !*warned => {
                *warned = true;
                true
            }
            _ => false,
        }
    }
}

/// The `tool_call` record of a call refused because its tool changed since it
/// was pinned. One record, and the decision is the broker's own word rather
/// than a PDP's.
fn emit_tool_call_refused(
    st: &BrokerState,
    call_id: &str,
    agent_id: Option<&str>,
    run_id: Option<&str>,
    chain: Option<tokenfuse_core::agent_event::ChainOnRecord<'_>>,
    tool: &str,
    upstream: &str,
) {
    let outcome = st.events.emit(
        EventType::ToolCall,
        crate::sink::now_millis(),
        agent_id,
        run_id,
        chain,
        json!({
            "call_id": call_id,
            "tool": shown_tool(tool),
            "upstream": crate::peer::shown_url(upstream),
            "decision": DRIFT_DECISION,
        }),
    );
    crate::events::log_outcome(EventType::ToolCall, outcome);
}

/// Emit one `tool_call` audit event for a `tools/call` this broker acted on,
/// whether or not a policy gate judged it: a brokered call is an action that
/// happened, and a PDP deciding it is a separate fact.
///
/// Called unconditionally rather than behind a `if let Some(agent_id)`, and the
/// difference is what an operator can see. Agent-passport SPEC.md §6.1 forbids
/// a fabricated `agent_id`, so a call attributable to nobody is counted and
/// skipped by [`tokenfuse_core::agent_event::build`], never faked; a guard here
/// would make that same call a line of code that never runs, and a counter is
/// readable where an unentered branch is not.
///
/// In shadow mode the recorded `decision` is `would-<decision>`, matching the
/// `x-fuse-wardryx` header convention, so a shadow rollout's audit trail never
/// reads as if a call was actually enforced.
#[allow(clippy::too_many_arguments)]
fn emit_tool_call(
    st: &BrokerState,
    // What joins this record to the two that may follow it (invariant 192).
    call_id: &str,
    agent_id: Option<&str>,
    // Invariant 108: the run the caller named in `x-fuse-run-id`, so a per-run
    // or per-agent egress policy can be written from the bus; `None` when the
    // call named none, never one made up.
    run_id: Option<&str>,
    chain: Option<tokenfuse_core::agent_event::ChainOnRecord<'_>>,
    tool: &str,
    upstream: &str,
    // `None` means nothing judged this call. Distinct from `Allow`, and the
    // distinction is the whole honesty of the record: a call the gate could not
    // attribute was forwarded, and writing `allow` for it would say a policy
    // decided something no policy was asked about. Same word the dependency
    // plane already uses for the same fact.
    decision: Option<WardryxDecision>,
    mode: WardryxMode,
) {
    let decision_str = match (decision, mode) {
        (None, _) => "allowed-ungoverned".to_string(),
        (Some(d), WardryxMode::Shadow) => format!("would-{}", d.as_wire_str()),
        (Some(d), _) => d.as_wire_str().to_string(),
    };
    let outcome = st.events.emit(
        EventType::ToolCall,
        crate::sink::now_millis(),
        agent_id,
        run_id,
        // Measured 2026-08-26: this passed `None` while the PDP one screen up
        // was told the whole chain. The per-action audit record of a DELEGATED
        // tool call said nothing about whose delegation it was.
        chain,
        json!({
            "call_id": call_id,
            "tool": shown_tool(tool),
            "upstream": crate::peer::shown_url(upstream),
            "decision": decision_str,
        }),
    );
    crate::events::log_outcome(EventType::ToolCall, outcome);
}

/// Take up a `tools/call` (invariant 192). Its further records have the envelope of its
/// `tool_call` record. `id` is `None` for a notification, which nobody can cancel.
fn begin<'a>(
    st: &'a BrokerState,
    ctx: &CallContext,
    tool: &str,
    upstream_url: &str,
    id: Option<&Value>,
) -> Brokered<'a> {
    st.in_flight.begin(
        id.and_then(|id| Named::of(ctx, upstream_url, id)),
        Arc::clone(&st.events),
        Record {
            agent: ctx
                .event_agent_id
                .as_deref()
                .or(attributed_agent(ctx))
                .map(str::to_string),
            run: record_run_id(ctx).map(str::to_string),
            on_behalf_of: ctx.on_behalf_of.clone(),
            proof: ctx.delegation_proof.clone(),
            tool: shown_tool(tool).to_string(),
            upstream: crate::peer::shown_url(upstream_url),
        },
    )
}

/// The run the policy plane is asked under: the broker has no run of its own, and a hold
/// is withdrawn under the run it was made for.
fn policy_run(agent_id: &str) -> String {
    format!("mcp:{agent_id}")
}

fn held_for<'a>(ctx: &'a CallContext, agent: &'a str) -> crate::heldinput::HeldFor<'a> {
    crate::heldinput::HeldFor {
        agent,
        principal: &ctx.principal,
    }
}

/// Withdraw the approval a user declined (invariant 191). The client sent `state`, and it
/// names an approval only if this broker made it for a call of this agent through this
/// credential. So a caller withdraws what it was itself asked about and nothing it has only
/// heard of, also where the agent is no more than a header. A caller whose credential does
/// not speak for the agent it names withdraws nothing, in every mode.
fn withdraw_declined(st: &BrokerState, ctx: &CallContext, state: &str, tool: &str) {
    if st.wardryx.mode != WardryxMode::Enforce {
        return;
    }
    let Some(agent_id) = attributed_agent(ctx) else {
        return;
    };
    if identity_contradicted(ctx) || key_binding_mismatch(st, ctx).is_some() {
        tracing::warn!(
            agent = %quoted(agent_id),
            tool = %quoted(tool),
            "mcp broker: a declined approval was not withdrawn: the credential of this call \
             does not speak for the agent it names"
        );
        return;
    }
    let Some(approval_id) = crate::heldinput::approval_of(held_for(ctx, agent_id), state) else {
        tracing::warn!(
            agent = %quoted(agent_id),
            tool = %quoted(tool),
            "mcp broker: a declined approval was not withdrawn: this broker did not make its \
             state for this caller, or made it before it was restarted"
        );
        return;
    };
    st.wardryx.withdraw_in_background(Withdrawal {
        approval_id: approval_id.to_string(),
        agent_id: agent_id.to_string(),
        run_id: policy_run(agent_id),
        agent_token: ctx.agent_token.clone(),
        agent_dpop_proof: ctx.agent_dpop_proof.clone(),
        tool: tool.to_string(),
    });
}

/// The run a `tool_call` record names (invariant 108): the caller's
/// `x-fuse-run-id`, an empty one being none.
fn record_run_id(ctx: &CallContext) -> Option<&str> {
    ctx.run_id.as_deref().filter(|r| !r.is_empty())
}

/// The agent id this request can be attributed to, or `None`.
///
/// A header that is present but blank is `None`: an empty string names nobody,
/// and treating it as an identity would put an empty subject in front of the
/// PDP and an empty `agent_id` in an audit event. The LLM path reads it the
/// same way (`proxy::messages` tests `agent_id.is_empty()`).
/// The chain and its proof, as one value, for every record this door writes.
///
/// A function rather than a construction repeated at each emit: `CallContext`
/// holds `on_behalf_of` and `delegation_proof` as separate fields, which is the
/// two-sibling shape `ChainOnRecord` exists to abolish, and the only defence
/// against a site setting one and forgetting the other is that nothing builds
/// the pair by hand.
fn chain_on_record(ctx: &CallContext) -> Option<tokenfuse_core::agent_event::ChainOnRecord<'_>> {
    (!ctx.on_behalf_of.is_empty()).then(|| match ctx.delegation_proof.as_ref() {
        Some(p) => tokenfuse_core::agent_event::ChainOnRecord::proven(&ctx.on_behalf_of, p),
        None => tokenfuse_core::agent_event::ChainOnRecord::claimed(&ctx.on_behalf_of),
    })
}

fn attributed_agent(ctx: &CallContext) -> Option<&str> {
    ctx.agent_id
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.is_empty())
}

/// Whether this request must be refused for want of an identity: the policy
/// gate is ENFORCING, the request is a `tools/call` (the only method the gate
/// covers), and it names no agent.
///
/// One predicate, called by both transports, so the two cannot drift. The HTTP
/// transport answers it with [`crate::proxy::identity_required`], byte for byte
/// the 400 the LLM path returns for the same missing header; stdio answers with
/// the JSON-RPC equivalent ([`IDENTITY_RPC_CODE`]), because a subprocess
/// transport has no status line to carry one.
///
/// Enforce only, mirroring the LLM path exactly: shadow mode blocks nothing by
/// definition, so it keeps observing with whatever attribution it was given,
/// and a broker with no Wardryx configured (the default) is untouched.
fn needs_identity(st: &BrokerState, req: &Value, ctx: &CallContext) -> bool {
    st.wardryx.mode == WardryxMode::Enforce
        && req.get("method").and_then(|m| m.as_str()) == Some("tools/call")
        && attributed_agent(ctx).is_none()
}

/// Whether the credential and the claim disagree about who is calling.
///
/// `chainproof::resolve` already refuses a declared CHAIN that contradicts the
/// verified one. This is that rule one field over, and the LLM door got it
/// first: a caller could present the triage agent's token, name itself
/// `agent://acme/other` in the header, and every record and policy decision was
/// made about `other` while the credential vouched for `triage`.
///
/// Only against a PROVEN chain. A claimed one is the caller's own writing on
/// both sides, so a disagreement there is a caller disagreeing with itself and
/// says nothing about authority.
fn identity_contradicted(ctx: &CallContext) -> bool {
    let (Some(header), Some(leaf)) = (attributed_agent(ctx), ctx.proven_actor.as_deref()) else {
        return false;
    };
    header != leaf
}

/// Invariant 159 at this door: the reason a static key may not speak for the
/// agent this call acts as, or `None`. Asked of every call a static key
/// admitted (`key:<key_id>`), exactly as the LLM door asks it: the agent is the
/// header when the caller sent one, otherwise the agent a proven chain named
/// (a header naming a different agent than that chain is refused before this,
/// by [`identity_contradicted`]), and a call naming no agent at all under a key
/// the map binds is `agent_id_missing`. A token, a proof of possession or XAA
/// names its agent in the credential and is not asked.
fn key_binding_mismatch(st: &BrokerState, ctx: &CallContext) -> Option<&'static str> {
    let key_id = ctx.principal.strip_prefix("key:")?;
    st.identity
        .resolve(key_id, key_bound_agent(ctx))
        .mismatch
        .map(|m| m.reason)
}

/// The agent a static key is asked to speak for: the header, else the agent a
/// proven chain named, else nobody (`""`).
fn key_bound_agent(ctx: &CallContext) -> &str {
    attributed_agent(ctx)
        .or(ctx.proven_actor.as_deref())
        .unwrap_or_default()
}

/// Write the key's refusal down, once: one warn line and one
/// `identity_mismatch` on the bus naming the key, the agent it named and why,
/// under `warn` as well as `enforce`, as the LLM door records it.
fn record_key_binding_mismatch(st: &BrokerState, ctx: &CallContext, reason: &str) {
    let key_id = ctx.principal.strip_prefix("key:").unwrap_or_default();
    tracing::warn!(
        key_id,
        agent = key_bound_agent(ctx),
        reason,
        "mcp broker: a static key spoke for an agent its identity-map entry does not name"
    );
    let outcome = st.events.emit(
        EventType::IdentityMismatch,
        crate::sink::now_millis(),
        Some(crate::refusedkeys::subject_or_unidentified(
            ctx.event_agent_id.as_deref().unwrap_or_default(),
        )),
        ctx.run_id.as_deref(),
        chain_on_record(ctx),
        json!({
            "reason": reason,
            "key_id": key_id,
            "agent_id": key_bound_agent(ctx),
        }),
    );
    crate::events::log_outcome(EventType::IdentityMismatch, outcome);
}

/// JSON-RPC code for "this call names no agent, so the policy gate could not
/// judge it". Distinct from `-32004` (the PDP denied or held) on purpose: a
/// refusal because the gate could not RUN is a different fact from a refusal
/// the gate decided, and a client that retries on one should not retry on the
/// other.
const IDENTITY_RPC_CODE: i64 = -32007;

/// The stdio wording of the same refusal. Names the header, like the LLM
/// path's body does, because the caller can only fix what they are told about.
const IDENTITY_RPC_MESSAGE: &str =
    "blocked: policy enforcement is on and this call carries no agent identity; \
     send one in `x-fuse-agent-id`";

/// Write the contradiction down, once, wherever the call arrived from.
///
/// A function because the HTTP transport refuses BEFORE `process` runs, so a
/// record made only inside `process` would exist for stdio and not for HTTP.
/// That is the shape of defect this whole wave was about, and it nearly went in
/// while fixing it.
///
/// The record goes out under `warn` as well as `enforce`: `warn` exists to make
/// a thing visible before it is enforced, and a mismatch nobody can see is the
/// state being corrected.
fn record_identity_contradiction(st: &BrokerState, ctx: &CallContext) {
    tracing::warn!(
        claimed = ?attributed_agent(ctx),
        proven = ?ctx.proven_actor,
        "mcp broker: the delegation token proves a different agent than the header claims"
    );
    let outcome = st.events.emit(
        EventType::IdentityMismatch,
        crate::sink::now_millis(),
        ctx.event_agent_id.as_deref().or(attributed_agent(ctx)),
        ctx.run_id.as_deref(),
        chain_on_record(ctx),
        json!({
            "reason": "agent_id_contradicts_proven_chain",
            "agent_id": attributed_agent(ctx),
            "proven_actor": ctx.proven_actor,
        }),
    );
    crate::events::log_outcome(EventType::IdentityMismatch, outcome);
}

/// JSON-RPC code for "the credential and the claim disagree about who is
/// calling".
///
/// Distinct from `-32007` (no agent id at all) and from `-32004` (the PDP
/// decided), because it is a third fact: an identity WAS presented, twice, and
/// the two do not match. A client that fixes one of those by sending a header
/// would be making this one worse.
const IDENTITY_CONTRADICTION_RPC_CODE: i64 = -32009;

/// The wording, which names both halves. A caller told only "identity mismatch"
/// cannot tell whether to fix its header or its token.
const IDENTITY_CONTRADICTION_RPC_MESSAGE: &str =
    "blocked: the delegation token proves this call acts for a different agent \
     than `x-fuse-agent-id` claims; the two must agree";

/// JSON-RPC code for "a `{{secret:NAME}}` handle names a secret that HAS a
/// `TOKENFUSE_MCP_SECRET_SCOPES` rule, and this call's (agent, tool) does not
/// satisfy it". Distinct from `-32004` (Wardryx denied the TOOL): this is the
/// secret vault's own decision and fires whether or not Wardryx is
/// configured at all. Distinct from `-32007` (no agent id at all): this call
/// DID present an identity, just not one (or a tool) the rule admits.
const SECRET_SCOPE_RPC_CODE: i64 = -32008;

/// The shared `401`, with `WWW-Authenticate` added when XAA is on
/// (invariant 30's composition rule applied to the header: the shared
/// function itself, `proxy::unauthorized_response`, is not touched, so the
/// LLM proxy's own two call sites are unaffected).
fn unauthorized(st: &BrokerState) -> Response {
    let mut resp = crate::proxy::unauthorized_response();
    if let Some(xaa) = &st.xaa {
        if let Ok(v) = HeaderValue::from_str(&crate::xaadoor::www_authenticate_value(xaa)) {
            resp.headers_mut().insert(WWW_AUTHENTICATE, v);
        }
    }
    resp
}

/// The agent door's own refusal at this broker: a presented agent token that did
/// not verify (`token_refused`), or a call with no credential the door accepts
/// under `require`. The challenge is the DPoP scheme naming the protected resource
/// document (RFC 9728 section 5.1), built from the configured resource and never
/// from a `Host` header. `error="invalid_token"` goes only with a presented token
/// (RFC 6750 section 3.1). The body is the agent door's own, as at the LLM door.
fn agent_refusal(st: &BrokerState, token_refused: bool) -> Response {
    let challenge = match crate::resourcemeta::agent_door(&st.chain_proof, &st.agent_tokens) {
        Some(door) => crate::resourcemeta::agent_challenge(&door, token_refused),
        None if token_refused => "DPoP algs=\"ES256\", error=\"invalid_token\"".to_string(),
        None => "DPoP algs=\"ES256\"".to_string(),
    };
    if token_refused {
        crate::agenttoken::refused_response_with(&challenge)
    } else {
        crate::agenttoken::required_response_with(
            &challenge,
            crate::agenttoken::BROKER_STATIC_KEYS_VAR,
        )
    }
}

/// The classic door's delegation-chain refusal (`chainproof::resolve`'s
/// `Chain::Refused`), which is a chain PROOF failing, never the broker's own
/// door credential: `unauthorized` above answers those. Until this existed
/// both shared `unauthorized`'s wording, so a caller whose delegation token
/// was refused, on a broker that never configured `TOKENFUSE_MCP_KEYS`, was
/// told to fix a client credential that was never in play (the same defect
/// `proxy::delegation_refused_response`'s doc names on the LLM door).
///
/// Still carries `WWW-Authenticate` when XAA is on, same as `unauthorized`:
/// invariant 62's "every 401 this broker gives while XAA is on carries
/// `WWW-Authenticate`" is about the HEADER, not about which body accompanies
/// it, and this is still a refusal an OAuth client may want pointed at the
/// resource metadata.
fn delegation_refused(st: &BrokerState) -> Response {
    let mut resp = crate::proxy::delegation_refused_response();
    if let Some(xaa) = &st.xaa {
        if let Ok(v) = HeaderValue::from_str(&crate::xaadoor::www_authenticate_value(xaa)) {
            resp.headers_mut().insert(WWW_AUTHENTICATE, v);
        }
    }
    resp
}

/// `Authorization: Bearer <credential>`, trimmed, `None` if blank or if the
/// scheme is not `bearer`. The scheme is matched case-insensitively (RFC
/// 7235 section 2.1: `auth-scheme` is a token, and tokens are compared
/// case-insensitively), unlike [`crate::chainproof::dpop_credential`]'s
/// two-case check for `DPoP`/`dpop`, because that function only ever needs
/// to agree with clients this codebase already controls the wording for,
/// while a Bearer credential here comes from an arbitrary MCP client
/// following the RFC. A scheme that is not bearer (`DPoP`, `Basic`, ...) is
/// simply not matched here and falls through to the existing path unchanged.
fn bearer_credential(authorization: Option<&str>) -> Option<String> {
    let v = authorization?;
    let space = v.find(' ')?;
    let (scheme, rest) = v.split_at(space);
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let rest = rest.trim();
    (!rest.is_empty()).then(|| rest.to_string())
}

/// Invariant 51's refusal (`x-fuse-on-behalf-of` over `MAX_CHAIN_ENTRIES`),
/// factored out so both the classic doors and the XAA door give the exact
/// same 400 `on_behalf_of_over_cap` plus one `identity_mismatch` event,
/// rather than one door's copy drifting from the other's.
///
/// `Ok(declared)` to proceed; `Err(response)` to return it immediately.
///
/// `Response` (axum's `http::Response<Body>`) is over clippy's 128-byte
/// default, and boxing it would only move the cost to every caller that
/// wants the body back out: this helper is called at most twice per
/// request, from `handle` alone, never in a hot loop, so the size is not
/// worth the indirection.
#[allow(clippy::result_large_err)]
fn declared_chain_or_refuse(
    st: &BrokerState,
    header: &impl Fn(&str) -> Option<String>,
) -> Result<Vec<String>, Response> {
    match crate::chainproof::declared_chain(header("x-fuse-on-behalf-of").as_deref()) {
        Ok(chain) => Ok(chain),
        Err(over) => {
            tracing::warn!(
                entries = over.entries,
                cap = crate::chainproof::MAX_CHAIN_ENTRIES,
                "mcp broker: refused a call whose x-fuse-on-behalf-of carries more entries \
                 than the Agent Passport chain holds"
            );
            let agent = header("x-fuse-agent-id")
                .map(|h| h.trim().to_string())
                .unwrap_or_default();
            let run = header("x-fuse-run-id");
            let outcome = st.events.emit(
                EventType::IdentityMismatch,
                crate::sink::now_millis(),
                Some(&agent),
                run.as_deref(),
                None,
                crate::proxy::on_behalf_of_over_cap_data("", &agent, over.entries),
            );
            crate::events::log_outcome(EventType::IdentityMismatch, outcome);
            Err(crate::proxy::on_behalf_of_over_cap(over.entries))
        }
    }
}

/// The identity checks and the forward, shared by every door that reaches
/// this far: `handle`'s classic-door tail and its XAA branch both build a
/// [`CallContext`] their own way and then call this once.
///
/// The body has not been read when this begins: the door judged the headers alone
/// (invariant 193).
async fn finish(st: &BrokerState, slots: &Slots, req: Request, ctx: CallContext) -> Response {
    // The HTTP shape of the contradiction, so a caller of this transport gets a
    // 403 with both names rather than a JSON-RPC envelope. `process` still
    // makes the record and answers stdio, and its check runs whichever way the
    // call arrives: this only upgrades the refusal, the same way
    // `needs_identity` below upgrades the no-identity one.
    if identity_contradicted(&ctx) && st.identity_strict == crate::identitymap::StrictMode::Enforce
    {
        record_identity_contradiction(st, &ctx);
        return crate::proxy::identity_contradicted(
            attributed_agent(&ctx).unwrap_or_default(),
            ctx.proven_actor.as_deref().unwrap_or_default(),
        );
    }
    // With the policy gate enforcing, a call that names no agent is refused in one of two
    // ways by its method, so what its key may speak for is asked once that is known.
    let method_decides =
        st.wardryx.mode == WardryxMode::Enforce && attributed_agent(&ctx).is_none();
    if !method_decides {
        if let Some(refused) = key_refusal(st, &ctx) {
            return refused;
        }
    }
    // Before the body, so that what callers send is bounded as what upstreams answer is, and
    // before the policy is asked: a grant is spent on the call it opens (invariant 179), and
    // a call refused here must not spend one. Taken without waiting, so what is over the
    // limit is refused and never queued.
    let slot = Arc::clone(slots).try_acquire_owned().ok();
    let req = if slot.is_some() {
        Some(req)
    } else {
        if_short(req).await
    };
    let Some(req) = req else {
        // No id to answer under, and no word on whether it was a notification: the status
        // says it.
        let status = Some(axum::http::StatusCode::SERVICE_UNAVAILABLE);
        return over_the_limit(st, &ctx, &Value::Null, false, status);
    };
    // A place is held for this body, so it has to keep coming.
    let (parts, body) = req.into_parts();
    let (body, late) = tokenfuse_inbound::paced(body);
    // axum's own refusals of a body: its type, its size and its JSON.
    let read = Json::<Value>::from_request(Request::from_parts(parts, body), &()).await;
    let req = match read {
        Ok(Json(req)) => req,
        Err(_) if late.load(std::sync::atomic::Ordering::Relaxed) => {
            return tokenfuse_inbound::too_late("the request body came too slowly");
        }
        Err(refused) => return refused.into_response(),
    };
    // Refused here rather than inside `process` so the answer is the LLM
    // path's own 400, produced by the LLM path's own function. `process`
    // refuses too (it is `pub` and stdio calls it directly); this only
    // upgrades the refusal to the shape a caller of the HTTP transport
    // already knows.
    if needs_identity(st, &req, &ctx) {
        tracing::warn!(
            "mcp broker: refusing a tools/call with no x-fuse-agent-id, the policy gate \
             cannot judge a call it cannot attribute"
        );
        return crate::proxy::identity_required();
    }
    if method_decides {
        if let Some(refused) = key_refusal(st, &ctx) {
            return refused;
        }
    }
    let Some(slot) = slot else {
        let id = req.get("id").unwrap_or(&Value::Null);
        let notification = req.get("method").is_some() && req.get("id").is_none();
        let status = notification.then_some(axum::http::StatusCode::SERVICE_UNAVAILABLE);
        return over_the_limit(st, &ctx, id, notification, status);
    };
    let out = process_call(st, req, &ctx).await;
    http_answer(out, &ctx.principal, slot, st.limits.client_takes)
}

/// Invariant 159: a static key speaks only for the agents its map entry
/// names, before the policy is asked about the agent it named or anything
/// is forwarded. The LLM door's own 403 and the same strict dial.
fn key_refusal(st: &BrokerState, ctx: &CallContext) -> Option<Response> {
    let reason = key_binding_mismatch(st, ctx)?;
    if st.identity_strict != crate::identitymap::StrictMode::Off {
        record_key_binding_mismatch(st, ctx, reason);
    }
    (st.identity_strict == crate::identitymap::StrictMode::Enforce)
        .then(|| crate::proxy::identity_block(ctx.run_id.as_deref().unwrap_or_default(), reason))
}

/// The refusal of a call over [`Limits::calls`] (invariant 190).
fn over_the_limit(
    st: &BrokerState,
    ctx: &CallContext,
    id: &Value,
    notification: bool,
    status: Option<axum::http::StatusCode>,
) -> Response {
    tracing::warn!(
        limit = st.limits.calls,
        "mcp broker: refused a call over TOKENFUSE_MCP_MAX_CONCURRENT_CALLS; nothing was sent"
    );
    let out = Outcome {
        reply: busy(id, st.limits.calls),
        notification,
        status,
        upstream_session: None,
    };
    let mut answer = http_answer(out, &ctx.principal, (), st.limits.client_takes);
    if status.is_some() {
        let soon = axum::http::HeaderValue::from_static("1");
        answer
            .headers_mut()
            .insert(axum::http::header::RETRY_AFTER, soon);
    }
    answer
}

/// `req` with its body in memory, or `None` when that is not both small and here soon
/// (invariant 193). For a call that is refused whatever it says.
async fn if_short(req: Request) -> Option<Request> {
    let (parts, body) = req.into_parts();
    let whole = axum::body::to_bytes(body, REFUSED_BODY_MAX);
    let body = tokio::time::timeout(REFUSED_BODY_WAIT, whole)
        .await
        .ok()?
        .ok()?;
    Some(Request::from_parts(parts, body.into()))
}

/// The HTTP shape of an [`Outcome`] (invariant 77): an accepted notification
/// is `202` with no body; any other notification is an error status, since it
/// has no id to put an error under; a request is its JSON-RPC answer, `200`
/// unless the outcome named a status. A session the upstream named goes back
/// bound to that upstream and to `principal`. `slot` is kept until the client has taken the
/// answer, because until then this process holds it; both go when it takes nothing for `idle`.
fn http_answer<S: Send + 'static>(
    out: Outcome,
    principal: &str,
    slot: S,
    idle: Duration,
) -> Response {
    let mut resp = if out.notification && out.reply.is_null() {
        axum::http::StatusCode::ACCEPTED.into_response()
    } else {
        let status = match out.status {
            Some(s) => s,
            None if out.notification => axum::http::StatusCode::BAD_REQUEST,
            None => axum::http::StatusCode::OK,
        };
        let body = tokenfuse_inbound::held(out.reply.to_string().into(), slot, idle);
        let json = [(axum::http::header::CONTENT_TYPE, "application/json")];
        (status, json, body).into_response()
    };
    if let Some((upstream, sid)) = out.upstream_session {
        let binding = crate::mcpsession::Binding {
            upstream: &upstream,
            principal,
        };
        if let Some(v) = crate::mcpsession::wrap(binding, &sid)
            .and_then(|w| axum::http::HeaderValue::from_str(&w).ok())
        {
            resp.headers_mut()
                .insert(crate::mcpsession::SESSION_HEADER, v);
        }
    }
    resp
}

/// HTTP handler - delegates to the transport-agnostic [`process`]. Reads the
/// `x-fuse-*` headers into a [`CallContext`]: `X-Fuse-Agent-Id`
/// (agent-passport SPEC.md §3.2) so an event raised for this request can carry
/// the required `agent_id` (without it, events are skipped, not fabricated),
/// `X-Fuse-Mcp-Upstream` to pick a named upstream, and the delegation and
/// approval headers the Wardryx gate forwards to the PDP. The attestation the
/// PDP is told is derived from the door instead ([`crate::attestation`]).
///
/// # The XAA door (W3-tokenfuse), before and instead of the classic two
///
/// When [`BrokerState::xaa`] is on and the request carries a usable
/// `Authorization: Bearer` credential, that credential alone judges this
/// request: [`crate::mcpdoor::admit`] is never called and
/// [`crate::chainproof::resolve`] is never consulted. See `crate::xaadoor`'s
/// module doc for why this is a third door rather than a case of either
/// existing one.
async fn handle(
    State(st): State<Arc<BrokerState>>,
    axum::Extension(slots): axum::Extension<Slots>,
    req: Request,
) -> Response {
    // The body stays unread until the caller is known: `finish` reads it (invariant 193).
    let (uri, headers) = (req.uri().clone(), req.headers().clone());
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let now = crate::sink::now_millis() / 1000;
    crate::attestation::note_ignored_header(&headers, "mcp_broker");

    // The agent-token door, judged before every other door and alone: a token
    // that does not verify is a refusal, never a fall-back to another door.
    match crate::agenttoken::admit(
        &st.agent_tokens,
        &st.chain_proof,
        &st.revocations,
        &headers,
        uri.path(),
        now,
    ) {
        crate::agenttoken::Door::Refused(why) => {
            crate::agenttoken::log_refusal("mcp_broker", why);
            return agent_refusal(&st, true);
        }
        crate::agenttoken::Door::Admitted(agent) => {
            // The token names the agent; a header naming another is refused
            // in every strict mode, never reconciled.
            if let Some(claimed) = header("x-fuse-agent-id")
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty() && *h != agent.subject)
            {
                tracing::warn!(
                    proven = %quoted(&agent.subject),
                    claimed = %quoted(&claimed),
                    "mcp broker: refused a header naming another agent than its token"
                );
                return crate::agenttoken::contradicted_response(&agent.subject, &claimed);
            }
            let declared = match declared_chain_or_refuse(&st, &header) {
                Ok(d) => d,
                Err(resp) => return resp,
            };
            // The token proves the agent and acts for nobody; a person's
            // delegation rides beside it in its own header, held to the
            // token's key and agent, and is then the chain (invariant 147).
            // Without one, a declared chain stays a claim, as it is beside a
            // client key.
            let resolved = crate::chainproof::resolve_at_door(
                &st.chain_proof,
                Some(&agent),
                &crate::chainproof::presented(&headers),
                "POST",
                uri.path(),
                &declared,
                now,
                crate::revocations::hook(&st.revocations, now),
                &st.agent_tokens,
            );
            let proven_actor = crate::chainproof::proven_actor(&resolved).map(str::to_string);
            let (on_behalf_of, delegation_proof) = match resolved {
                crate::chainproof::Chain::Refused(why) => {
                    crate::chainproof::log_delegation_refusal("mcp_broker", why);
                    return delegation_refused(&st);
                }
                crate::chainproof::Chain::Proven { chain, proof } => (chain, Some(proof)),
                crate::chainproof::Chain::Claimed(chain) => (chain, None),
            };
            let chain_proven = delegation_proof.is_some();
            let token = crate::chainproof::dpop_credential(header("authorization").as_deref())
                .map(str::to_string);
            // The token the policy plane is shown (invariant 140), within the cap.
            let pdp_token = token.as_deref().and_then(crate::agenttoken::for_pdp);
            // The DPoP proof the door verified this call with, as presented (invariant 140).
            let pdp_proof = crate::agenttoken::proof_for_pdp(&headers);
            let ctx = CallContext {
                agent_id: Some(agent.subject.clone()),
                // The agent a proven delegation names last, which is the
                // token's own agent by construction; none without one.
                proven_actor,
                event_agent_id: Some(agent.subject.clone()),
                upstream: header("x-fuse-mcp-upstream"),
                run_id: header("x-fuse-run-id"),
                on_behalf_of,
                chain_proven,
                delegation_proof,
                // The proof of possession was verified at this door.
                attestation_method: Some(crate::attestation::from_door(true).to_string()),
                approval_token: header("x-fuse-approval-token"),
                session: header(crate::mcpsession::SESSION_HEADER).map(SessionId::Presented),
                protocol_version: header(crate::mcpsession::PROTOCOL_VERSION_HEADER),
                principal: crate::runowners::token_principal(&agent.subject),
                gateway_key: None,
                gateway_token: token,
                identity_source: Some(crate::agenttoken::IDENTITY_AGENT_TOKEN.to_string()),
                agent_token: pdp_token,
                agent_dpop_proof: pdp_proof,
            };
            return finish(&st, &slots, req, ctx).await;
        }
        crate::agenttoken::Door::NotPresented => {}
    }

    if let Some(xaa) = &st.xaa {
        if let Some(credential) = bearer_credential(header("authorization").as_deref()) {
            // Judged by this door ALONE: a second credential alongside it is
            // not a fall-back opportunity, it is confusion or a probe, and
            // `mcpdoor`'s own composition rule (invariant 30) already treats
            // "presented a proof, judged by it" the same way one door over.
            if header(CLIENT_KEY_HEADER).is_some()
                || header(crate::mcpdoor::PROOF_HEADER).is_some()
                || headers.contains_key(crate::chainproof::DELEGATION_HEADER)
            {
                tracing::warn!(
                    "mcp broker: refused a call presenting an XAA bearer token alongside \
                     another credential"
                );
                return unauthorized(&st);
            }
            let verified = match tokenfuse_delegation::verify_access_token(
                &xaa.cfg,
                &credential,
                now,
                crate::revocations::hook(&st.revocations, now),
            ) {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(reason = ?e, "mcp broker: refused an XAA bearer token");
                    return unauthorized(&st);
                }
            };
            // Order: the door judges first (above), then the same over-cap
            // refusal every door gives (invariant 51), then the disagreement
            // refusal (invariant 31) - never the other way, so a caller
            // cannot use a garbage header to learn anything about a token
            // this door has not yet verified.
            let declared = match declared_chain_or_refuse(&st, &header) {
                Ok(d) => d,
                Err(resp) => return resp,
            };
            if !declared.is_empty() && !crate::chainproof::same_chain(&declared, &verified.chain) {
                tracing::warn!("mcp broker: refused an XAA token whose declared chain disagreed");
                return unauthorized(&st);
            }
            tracing::debug!(
                agent = %verified.agent,
                client_id = %verified.client_id,
                "mcp broker: admitted by XAA bearer token"
            );
            // Identity from the credential (invariant 15's rule): the header
            // when the caller sent a non-blank one, otherwise the token's own
            // agent. Unlike the classic branch below, `agent_id` itself (not
            // only `event_agent_id`) gets this fallback, because here the
            // credential IS the strongest identity signal this request
            // carries; a header naming a DIFFERENT agent still goes through
            // the existing contradiction path in `finish`, unchanged.
            let header_agent = header("x-fuse-agent-id")
                .map(|h| h.trim().to_string())
                .filter(|s| !s.is_empty());
            let ctx = CallContext {
                agent_id: header_agent
                    .clone()
                    .or_else(|| Some(verified.agent.clone())),
                proven_actor: Some(verified.agent.clone()),
                event_agent_id: header_agent.or_else(|| Some(verified.agent.clone())),
                upstream: header("x-fuse-mcp-upstream"),
                run_id: header("x-fuse-run-id"),
                on_behalf_of: verified.chain,
                chain_proven: true,
                // Never `Some`, even though `chain_proven` is true: SPEC 5.2's
                // proof is holder-bound and a bearer token has no holder. See
                // `crate::xaadoor`'s module doc and the invariant this change
                // adds.
                delegation_proof: None,
                // A bearer token proves no possession, so nothing is attested
                // (invariant 116).
                attestation_method: Some(crate::attestation::NONE.to_string()),
                approval_token: header("x-fuse-approval-token"),
                session: header(crate::mcpsession::SESSION_HEADER).map(SessionId::Presented),
                protocol_version: header(crate::mcpsession::PROTOCOL_VERSION_HEADER),
                principal: format!("xaa:{}", verified.client_id),
                // A client key beside an XAA token is refused above.
                gateway_key: None,
                gateway_token: None,
                // A credential vouchryx minted for a person and an agent, not
                // the agent's own token.
                identity_source: Some(crate::agenttoken::IDENTITY_CLIENT_KEY.to_string()),
                agent_token: None,
                agent_dpop_proof: None,
            };
            return finish(&st, &slots, req, ctx).await;
        }
    }

    // The broker's own door, before anything else looks at this request. An
    // unauthenticated caller must reach no vault, no upstream and no scanner.
    //
    // Off unless `TOKENFUSE_MCP_KEYS` is configured, so a loopback deployment
    // is untouched. No byte of the body has been read by the time this runs
    // (invariant 193). The check lives here rather than in a `route_layer` so a
    // future route reaching this handler cannot be added without it.
    // `door_proof`: whether the door itself verified a proof of possession on
    // this request, one of the two facts the attestation method is derived
    // from (invariant 116).
    let (principal, door_proof, static_listed) = match crate::mcpdoor::admit(
        crate::mcpdoor::Door {
            keys: &st.keys,
            clients: &st.clients,
            require_proof: st.require_proof,
        },
        header(CLIENT_KEY_HEADER).as_deref(),
        header(crate::mcpdoor::PROOF_HEADER).as_deref(),
        uri.path(),
        now,
    ) {
        crate::mcpdoor::Admission::Refused(why) => {
            // Never echo what was presented, not even truncated, and never let
            // the WIRE distinguish these: every one is the same 401. The reason
            // is for the operator's log, where an attacker is not reading, and
            // it matters there because "your proof was replayed" and "no client
            // published that key" send somebody to different places.
            tracing::warn!(reason = ?why, "mcp broker: refused a call at the door");
            return unauthorized(&st);
        }
        // W3-tokenfuse: with XAA configured, a caller presenting none of the
        // three door credentials must not be treated as "neither door is
        // configured". A delegation token (`Authorization: DPoP` plus a
        // `dpop` proof) is a CHAIN PROOF, not a door credential, so it does
        // not open this door either: `chainproof::resolve` below still reads
        // it, but only after this arm has already refused the request.
        crate::mcpdoor::Admission::Open if st.xaa.is_some() => {
            tracing::warn!("mcp broker: refused a call with no credential while XAA is configured");
            // Under `require` the caller is told what the agent door wants, as a
            // call with no credential is told with XAA off.
            if crate::agenttoken::required(&st.agent_tokens) {
                return agent_refusal(&st, false);
            }
            return unauthorized(&st);
        }
        crate::mcpdoor::Admission::Proof(client_id) => {
            tracing::debug!(%client_id, "mcp broker: admitted by proof of possession");
            (format!("proof:{client_id}"), true, false)
        }
        // What a session is bound to (invariant 77): the key's id, never the
        // secret that resolved to it. Under require, the key is admitted only
        // when `TOKENFUSE_MCP_AGENT_TOKENS_STATIC_KEYS` lists it (invariant 139).
        crate::mcpdoor::Admission::Bearer(key_id) => {
            let listed = crate::agenttoken::static_key_listed(&st.agent_tokens, &key_id);
            (format!("key:{key_id}"), false, listed)
        }
        crate::mcpdoor::Admission::Open => (String::new(), false, false),
    };
    // `require` (invariant 123) closes the static key door and the open one; a
    // client that proved possession of a key it published stays admitted, and so
    // does a static key the broker's list names (invariant 139).
    if crate::agenttoken::required(&st.agent_tokens) && !door_proof && !static_listed {
        tracing::warn!(
            "mcp broker: refused a call with no agent token while TOKENFUSE_AGENT_TOKENS=require"
        );
        return agent_refusal(&st, false);
    }
    let identity_source =
        crate::agenttoken::identity_source(false, !principal.is_empty()).to_string();
    // The same parse and the same cap as the LLM door (tokenfuse#297): a
    // chain longer than SPEC 5.1 allows is refused here, before the chain is
    // resolved, the policy asked or the upstream reached, with the LLM path's
    // own 400 and one identity_mismatch carrying the length, not the chain.
    let declared = match declared_chain_or_refuse(&st, &header) {
        Ok(d) => d,
        Err(resp) => return resp,
    };

    // Who this caller acts FOR, and whether anybody proved it. The rule is in
    // `chainproof` because the LLM proxy applies the same one, and a rule
    // written twice becomes two rules.
    let resolved = crate::chainproof::resolve_at_door(
        &st.chain_proof,
        // No agent token admitted this call, so a delegation in the second
        // header is refused there (invariant 147) and `Authorization` is read
        // as it always was.
        None,
        &crate::chainproof::presented(&headers),
        "POST",
        uri.path(),
        &declared,
        now,
        crate::revocations::hook(&st.revocations, now),
        &st.agent_tokens,
    );
    let proven_actor = crate::chainproof::proven_actor(&resolved).map(str::to_string);
    let (on_behalf_of, delegation_proof) = match resolved {
        crate::chainproof::Chain::Refused(why) => {
            // The wire answer is cause-free and no longer the door's own
            // client-credential 401 (see `proxy::delegation_refused_response`);
            // the operator's log still gets the precise cause.
            crate::chainproof::log_delegation_refusal("mcp_broker", why);
            return delegation_refused(&st);
        }
        crate::chainproof::Chain::Proven { chain, proof } => (chain, Some(proof)),
        crate::chainproof::Chain::Claimed(chain) => (chain, None),
    };
    let chain_proven = delegation_proof.is_some();
    // Same rule as the proxy door, derived from the same function: the header
    // when the caller sent one, otherwise the agent a PROVEN chain named. See
    // `chainproof::proven_actor`.
    // Trimmed, like `attributed_agent`, so the PDP and the record cannot end up
    // judging and filing two different spellings of one id. Untrimmed, a
    // whitespace-only header also counted as "the caller sent one" and wrote a
    // record under a blank subject where this door used to skip it.
    let event_agent_id = match header("x-fuse-agent-id") {
        Some(h) if !h.trim().is_empty() => Some(h.trim().to_string()),
        _ => proven_actor.clone(),
    };

    let ctx = CallContext {
        delegation_proof,
        agent_id: header("x-fuse-agent-id"),
        proven_actor: proven_actor.clone(),
        event_agent_id,
        upstream: header("x-fuse-mcp-upstream"),
        run_id: header("x-fuse-run-id"),
        on_behalf_of,
        chain_proven,
        // From the door, never from the caller (invariant 116).
        attestation_method: Some(
            crate::attestation::from_door(door_proof || chain_proven).to_string(),
        ),
        approval_token: header("x-fuse-approval-token"),
        session: header(crate::mcpsession::SESSION_HEADER).map(SessionId::Presented),
        protocol_version: header(crate::mcpsession::PROTOCOL_VERSION_HEADER),
        principal,
        gateway_key: header(CLIENT_KEY_HEADER),
        gateway_token: None,
        identity_source: Some(identity_source),
        agent_token: None,
        agent_dpop_proof: None,
    };
    finish(&st, &slots, req, ctx).await
}

/// The names a caller may put in `X-Fuse-Mcp-Upstream`, quoted and sorted. Names
/// only, never a URL. Every caller the door admits may name every configured
/// upstream, so the list holds nothing from it.
pub fn upstream_names(named: &BTreeMap<String, String>) -> String {
    let quoted: Vec<String> = named.keys().map(|n| format!("{n:?}")).collect();
    quoted.join(", ")
}

/// Resolve which upstream URL this request forwards to. A named upstream
/// (`X-Fuse-Mcp-Upstream`) must exist in [`BrokerState::named_upstreams`];
/// an unknown name is refused (returned as `Err(rpc_error)`) rather than
/// falling back to the default, so a request and its injected secrets can
/// never be forwarded to a server the operator did not configure. No header
/// -> the default upstream, and with no default (several named upstreams and no
/// `TOKENFUSE_MCP_UPSTREAM`, an empty [`BrokerState::upstream`]) a refusal that
/// lists the names, before any upstream or secret is touched (invariant 188).
fn resolve_upstream<'a>(
    st: &'a BrokerState,
    ctx: &CallContext,
    id: &Value,
) -> Result<&'a str, Value> {
    match ctx.upstream.as_deref() {
        None if st.upstream.is_empty() => {
            let names = upstream_names(&st.named_upstreams);
            tracing::warn!("mcp broker: refused a call that names no upstream, of {names}");
            Err(rpc_error(
                id,
                -32005,
                &format!(
                    "no mcp upstream named and there is no default: name one of {names} in the \
                     X-Fuse-Mcp-Upstream header (or the operator sets TOKENFUSE_MCP_UPSTREAM \
                     to make one the default)"
                ),
            ))
        }
        None => Ok(&st.upstream),
        Some(name) => st
            .named_upstreams
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| {
                rpc_error(
                    id,
                    -32005,
                    &format!("unknown mcp upstream {name:?} (X-Fuse-Mcp-Upstream)"),
                )
            }),
    }
}

/// The upstream server name the policy plane is told this call routes to: the
/// name the request selected with `X-Fuse-Mcp-Upstream` when it selected one,
/// else the host (and port) of the default upstream's URL. Never the whole URL:
/// a URL can carry credentials in its userinfo and a path or query that says
/// nothing about WHICH server it is.
fn upstream_target(ctx: &CallContext, resolved_url: &str) -> String {
    if let Some(name) = ctx.upstream.as_deref() {
        return name.to_string();
    }
    match reqwest::Url::parse(resolved_url) {
        Ok(u) => match (u.host_str(), u.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            _ => String::new(),
        },
        Err(_) => String::new(),
    }
}

/// What a `tools/call` carries to the server, as a member of the firewall's question
/// (invariant 121): its arguments, and where anything a server could read stands beside
/// them, the rest of the message with them. `version` goes in a header of it.
///
/// Whole, or flagged as left out: a prefix of a JSON document is not one, and the gateway
/// judges a flagged call exactly as one over the cap.
fn carried_by(
    call: &Value,
    version: Option<&str>,
    file: Option<&dlp::engine::Scanner>,
) -> Option<(&'static str, Value)> {
    use tokenfuse_core::taint::{fits_the_cap, ToolArgs};
    type Members<'a> = Vec<(&'a String, &'a Value)>;
    fn but<'a>(of: Option<&'a Value>, known: impl Fn(&str, &Value) -> bool) -> Members<'a> {
        let members = of.and_then(Value::as_object).into_iter().flatten();
        members.filter(|(name, v)| !known(name, v)).collect()
    }
    fn object(members: Members<'_>) -> serde_json::Map<String, Value> {
        let owned = members
            .into_iter()
            .map(|(name, v)| (name.clone(), v.clone()));
        owned.collect()
    }
    let left_out = Some(("arguments_truncated", Value::Bool(true)));
    let params = call.get("params");
    let arguments = params.and_then(|p| p.get("arguments"));
    // What is known here says which call this is, and is judged as that: the tool by its
    // name, a handle by `scan_message`.
    let top = but(Some(call), |name, v| match name {
        "method" | "params" => true,
        "jsonrpc" => v == "2.0",
        "id" => is_only_a_handle(v, file),
        _ => false,
    });
    let meta = but(params.and_then(|p| p.get("_meta")), |name, v| {
        name == "progressToken" && is_only_a_handle(v, file)
    });
    let inside = but(params, |name, v| match name {
        "name" | "arguments" => true,
        "_meta" => v.is_object(),
        _ => false,
    });
    let version = version
        .map(Value::from)
        .filter(|v| !is_only_a_handle(v, file));
    if top.is_empty() && meta.is_empty() && inside.is_empty() && version.is_none() {
        return match arguments {
            Some(arguments) if !fits_the_cap(arguments) => left_out,
            arguments => arguments.map(|a| ("arguments", a.clone())),
        };
    }
    if !fits_the_cap(call) {
        return left_out;
    }
    // Arguments sent as JSON text are read as what they hold, as they are when they come
    // alone. Text nobody can read refuses the same call by itself, and would be one more
    // string in the rest of the message, so then the question is about it alone.
    let arguments = match arguments.map(|a| (a, ToolArgs::from_value(a))) {
        None => None,
        Some((_, ToolArgs::Parsed(read))) => Some(read),
        Some((sent, _)) => return Some(("arguments", sent.clone())),
    };
    let mut rest = object(inside);
    if !meta.is_empty() {
        rest.insert("_meta".to_string(), Value::Object(object(meta)));
    }
    if let Some(arguments) = arguments {
        rest.insert("arguments".to_string(), arguments);
    }
    let mut whole = object(top);
    whole.insert("params".to_string(), Value::Object(rest));
    if let Some(version) = version {
        whole.insert("MCP-Protocol-Version".to_string(), version);
    }
    Some(("arguments", Value::Object(whole)))
}

/// Whether what stands where a handle does is one and no more: a number, or a text with
/// nothing in it that the rules on a call's arguments look for. A number that reads as a
/// card is no finding in a text handle, as in `scan_message`. The scanner of the broker's
/// `file` looks too, whatever the mode here is: the gateway is the one that judges.
fn is_only_a_handle(v: &Value, file: Option<&dlp::engine::Scanner>) -> bool {
    use tokenfuse_core::taint::argument_findings;
    let carries = || {
        let in_packs = file.map(|file| argument_findings(v, file));
        [argument_findings(v, true), in_packs.unwrap_or_default()].concat()
    };
    v.is_null() || v.is_number() || (v.is_string() && carries().iter().all(|f| f == CARD))
}

/// Ask the gateway's firewall whether this `tools/call` may proceed
/// (docs/07 B.7 level 3).
///
/// `Ok(())` means proceed. `Err(message)` means refuse, with the message
/// already written for a JSON-RPC error. The gate is off, and this returns
/// `Ok(())`, when no gateway is configured.
///
/// # Two ways to have no answer, and they are not the same
///
/// **No run id.** Taint is per run and MCP carries no run identity, so a call
/// without `x-fuse-run-id` is one the gate cannot judge. Refused when the gate
/// is fail-closed, allowed otherwise, and either way it is not silence: the
/// same shape the Wardryx gate above already takes about an unattributed call.
///
/// **The gateway did not answer**, or answered outside 2xx (a gateway with
/// client keys refuses a check that carries none with 401). See
/// [`taint_gate_unanswered`]: recorded, and then the gate's own failmode.
async fn taint_gate(
    st: &BrokerState,
    ctx: &CallContext,
    tool: &str,
    call: &Value,
) -> Result<(), Stopped> {
    let Some(base) = st.taint_gateway.as_deref() else {
        return Ok(());
    };
    if tool.is_empty() {
        return Ok(());
    }
    let Some(run_id) = ctx.run_id.as_deref().filter(|r| !r.is_empty()) else {
        return if st.taint_failclosed {
            Err(Stopped::for_good(
                "blocked: the taint gate needs x-fuse-run-id and this call carries none",
            ))
        } else {
            Ok(())
        };
    };

    let url = format!("{}/v1/fuse/check-tool-call", base.trim_end_matches('/'));
    let mut payload = serde_json::json!({
        "run_id": run_id,
        "tool": tool,
        "via": "mcp",
    });
    if let Some((member, carried)) =
        carried_by(call, ctx.protocol_version.as_deref(), st.pii.as_deref())
    {
        payload[member] = carried;
    }
    // The gateway reads JSON to a limited depth, and the question is deeper than the call.
    // One it cannot read would go unanswered, so its arguments count as left out. So do
    // those that no longer fit: JSON text can be longer once it is read.
    let arguments = payload.get("arguments");
    let fits = arguments.is_none_or(tokenfuse_core::taint::fits_the_cap);
    if !fits || serde_json::from_str::<Value>(&payload.to_string()).is_err() {
        if let Some(question) = payload.as_object_mut() {
            question.remove("arguments");
        }
        payload["arguments_truncated"] = Value::Bool(true);
    }
    let answer = match ask_gateway(st, ctx, &url, &payload).await {
        Ok(a) => a,
        Err(what) => return taint_gate_unanswered(st, ctx, run_id, &url, &what),
    };

    if answer.get("decision").and_then(|d| d.as_str()) == Some("deny") {
        let reason = answer
            .get("reason")
            .and_then(|r| r.as_str())
            .unwrap_or("tainted context denies this capability");
        return Err(Stopped::for_good(format!("blocked: {reason}")));
    }
    Ok(())
}

/// One question to the gateway's firewall, under the caller's own credential.
/// `Err` says how there was no answer, one later than [`Limits::gateway_answer`]
/// included (invariant 187): the agent's call waits on this.
async fn ask_gateway(
    st: &BrokerState,
    ctx: &CallContext,
    url: &str,
    payload: &Value,
) -> Result<Value, Unanswered> {
    match tokio::time::timeout(
        st.limits.gateway_answer,
        ask_gateway_unbounded(st, ctx, url, payload),
    )
    .await
    {
        Ok(answer) => answer,
        Err(_) => Err(Unanswered {
            what: "did not answer in time".to_string(),
            may_pass: true,
        }),
    }
}

async fn ask_gateway_unbounded(
    st: &BrokerState,
    ctx: &CallContext,
    url: &str,
    payload: &Value,
) -> Result<Value, Unanswered> {
    let unanswered = |what: String, may_pass: bool| Unanswered { what, may_pass };
    // Serialized by hand rather than through reqwest's `json` feature: that
    // feature is not on this crate's copy of reqwest, and turning it on for one
    // call would add a codec to the dependency that carries every provider
    // request in this process.
    let mut req = st
        .client
        .post(url)
        .header("content-type", "application/json")
        .body(payload.to_string());
    // The RECORD identity, so the gateway's own taint events for this call are
    // filed under the agent a proven chain named rather than skipped. That
    // handler uses this header for nothing but the event: its `unit` is empty
    // by construction.
    if let Some(aid) = ctx.event_agent_id.as_deref() {
        req = req.header("x-fuse-agent-id", aid);
    }
    // The caller's own key, because the gateway answers a keyed caller only
    // about its own runs (invariant 118). The broker has no key of its own to
    // ask with, by design: one would make it an oracle for every run.
    if let Some(key) = ctx.gateway_key.as_deref() {
        req = req.header(CLIENT_KEY_HEADER, key);
    } else if let (Some(token), Some(key)) = (
        ctx.gateway_token.as_deref(),
        st.taint_gateway_key.as_deref(),
    ) {
        // A call an agent token admitted: the broker's own key and the
        // caller's token, which the check verifies again (all but the proof
        // this broker already checked) and answers about the token's runs
        // only (invariant 123).
        req = req
            .header(CLIENT_KEY_HEADER, key)
            .header("authorization", format!("DPoP {token}"));
    }
    // An answer outside 2xx is no answer. It used to be read as JSON like any
    // other, and a gateway's `401 {"error":"unauthorized"}` carries no
    // `decision`, so it was taken for "not deny" and the call went through
    // with nothing recorded (invariant 118).
    match req.send().await {
        Ok(r) if r.status().is_success() => {
            let body = crate::peer::read_capped(r, GATEWAY_ANSWER_MAX, st.limits.gateway_answer)
                .await
                .map_err(|what| {
                    let what = format!("answered and the answer could not be used: {what}");
                    unanswered(what, true)
                })?;
            serde_json::from_slice(&body)
                .map_err(|_| unanswered("answered with a body that is not JSON".into(), false))
        }
        Ok(r) => {
            let status = r.status().as_u16();
            Err(unanswered(
                format!("answered {status}"),
                crate::peer::may_pass(status),
            ))
        }
        Err(_) => Err(unanswered("could not be reached".into(), true)),
    }
}

/// The client the broker reaches its upstreams and the planes beside it with.
///
/// It follows no redirect. A 307 keeps the body, which by then holds the secrets the
/// broker wrote into it, and reqwest strips only five headers on a cross-host redirect,
/// so following one hands the secrets, the client key and the run to whichever host the
/// answer names (invariant 143).
pub fn upstream_client() -> reqwest::Client {
    crate::tls::client_builder(&crate::tls::Roots::Public)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("a client with nothing configured but its redirects builds")
}

/// The upstream this call reaches, when the operator classified it.
fn classified<'a>(st: &'a BrokerState, upstream_url: &str) -> Option<&'a ClassifiedUpstream> {
    if st.upstream_labels.is_empty() {
        return None;
    }
    st.upstream_labels.get(&upstream_key(upstream_url))
}

/// Put what a classified upstream just answered on the caller's run, before the
/// answer is handed back (invariant 143).
///
/// `Ok(())` means the answer may go. Everything else withholds it, and unlike
/// [`taint_gate`] there is no fail-open mode: the call has happened and the page is
/// in this process, so the choice here is whether it reaches a run nothing labelled.
/// `TOKENFUSE_MCP_TAINT_FAILMODE` is older than this and open by default so that
/// turning the gate on broke nothing. A classification is new configuration, so
/// closed breaks nothing either.
///
/// The labels come from the upstream and the tool name is not an argument here,
/// on purpose: `scripts/taint-comes-from-the-act.sh` holds that.
async fn report_observed_act(
    st: &BrokerState,
    ctx: &CallContext,
    up: &ClassifiedUpstream,
) -> Result<(), String> {
    let run_id = record_run_id(ctx).unwrap_or_default();
    let Some(base) = st.taint_gateway.as_deref() else {
        return Err(
            "blocked: this upstream's output carries a label and no gateway can take it".into(),
        );
    };
    let url = format!(
        "{}{}",
        base.trim_end_matches('/'),
        crate::observedact::OBSERVED_ACT_PATH
    );
    let payload = serde_json::json!({
        "run_id": run_id,
        "labels": up.labels,
        "source": format!("mcp:{}", up.name),
    });
    let answer = match ask_gateway(st, ctx, &url, &payload).await {
        Ok(a) => a,
        Err(Unanswered { what, .. }) => {
            record_gateway_unanswered(
                st,
                ctx,
                run_id,
                DependencyEffect::DeniedUnasked,
                &format!(
                    "mcp broker: the label gateway at {} {what}",
                    crate::peer::shown_url(&url)
                ),
            );
            return Err(format!("blocked: the label gateway {what}"));
        }
    };
    let recorded = answer.get("recorded").and_then(|r| r.as_bool()) == Some(true);
    let ungoverned = answer.get("governed").and_then(|g| g.as_bool()) == Some(false);
    if recorded || ungoverned {
        return Ok(());
    }
    let reason = answer
        .get("reason")
        .and_then(|r| r.as_str())
        .unwrap_or("the gateway did not take this upstream's label");
    Err(format!("blocked: {reason}"))
}

/// The taint gate gave no answer: it could not be reached, or it answered
/// outside 2xx, or its body was not JSON (`what` says which).
///
/// Recorded as a `dependency_failed` naming the policy plane, exactly as the
/// LLM path records its own unreachable PDP, because it is the same fact through
/// a second door: a call proceeded, or was refused, and nothing governed it. A
/// broker that swallowed this would leave an operator unable to tell a quiet
/// week from a week the gate was down, or refusing to answer it.
fn taint_gate_unanswered(
    st: &BrokerState,
    ctx: &CallContext,
    run_id: &str,
    url: &str,
    unanswered: &Unanswered,
) -> Result<(), Stopped> {
    let what = &unanswered.what;
    let effect = if st.taint_failclosed {
        DependencyEffect::DeniedUnasked
    } else {
        DependencyEffect::AllowedUngoverned
    };
    // In the log too: the bus is off unless an operator named a file for it, and a call
    // let through ungoverned must not be something nobody was told.
    tracing::warn!(
        effect = effect.as_wire_str(),
        "mcp broker: the taint gate {what}, so its failmode decided this call"
    );
    record_gateway_unanswered(
        st,
        ctx,
        run_id,
        effect,
        &format!(
            "mcp broker: the taint gate at {} {what}",
            crate::peer::shown_url(url)
        ),
    );
    if st.taint_failclosed {
        Err(Stopped {
            message: format!("blocked: the taint gate {what}"),
            may_pass: unanswered.may_pass,
        })
    } else {
        Ok(())
    }
}

/// The gateway's firewall could not be asked, on the bus as what it is: a call
/// nothing governed.
fn record_gateway_unanswered(
    st: &BrokerState,
    ctx: &CallContext,
    run_id: &str,
    effect: DependencyEffect,
    detail: &str,
) {
    let outcome = st.events.emit(
        EventType::DependencyFailed,
        crate::sink::now_millis(),
        ctx.event_agent_id.as_deref(),
        Some(run_id),
        chain_on_record(ctx),
        dependency_failed_data(
            Dependency::PolicyPlane,
            DependencyStage::Decide,
            effect,
            detail,
        ),
    );
    crate::events::log_outcome(EventType::DependencyFailed, outcome);
}

/// The `_tokenfuse` member a shadow broker writes on a `tools/list` answer: how
/// many listed tools an enforcing broker would leave out (invariant 146).
const WOULD_HIDE_MEMBER: &str = "tools_would_hide";

/// The names a `tools/list` answer lists, in its order and each once, for the
/// policy question (invariant 146). Only `result.tools[]`, which is what an MCP
/// client reads, and only an element whose `name` is a string: anything else
/// cannot be called by name, so it is not asked about and is never left out.
fn listed_tool_names(answer: &Value) -> Vec<String> {
    let Some(tools) = answer.pointer("/result/tools").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    tools
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .filter(|name| seen.insert(*name))
        .map(str::to_string)
        .collect()
}

/// Whether one element of `result.tools[]` is a tool `hide` names.
fn named_in(tool: &Value, hide: &BTreeSet<String>) -> bool {
    tool.get("name")
        .and_then(Value::as_str)
        .is_some_and(|name| hide.contains(name))
}

/// Leave every tool `hide` names out of `answer`'s `result.tools[]`, keeping the
/// order of the rest, and say how many went.
fn leave_out(answer: &mut Value, hide: &BTreeSet<String>) -> usize {
    let Some(tools) = answer
        .pointer_mut("/result/tools")
        .and_then(Value::as_array_mut)
    else {
        return 0;
    };
    let before = tools.len();
    tools.retain(|t| !named_in(t, hide));
    before - tools.len()
}

/// How many elements of `answer`'s `result.tools[]` a name in `hide` names.
fn count_named(answer: &Value, hide: &BTreeSet<String>) -> usize {
    let Some(tools) = answer.pointer("/result/tools").and_then(Value::as_array) else {
        return 0;
    };
    tools.iter().filter(|t| named_in(t, hide)).count()
}

/// Narrow a `tools/list` answer to what the policy does not refuse outright
/// (invariant 146). Wardryx decides, through [`Wardryx::tools_refused_outright`]:
/// a tool `deny_tool` names or an `allow_tool` list leaves out, refused whatever
/// a person approves. Under enforce those tools are left out, under shadow
/// every tool stays and `_tokenfuse.tools_would_hide` says how many would go,
/// and off asks nothing.
///
/// A tool the agent holds no grant for stays listed, because its call is the
/// one wardryx holds for a person (`when_no_grant`), and a person can only be
/// asked about a tool the agent can see. With no agent id there is no subject
/// to ask about, so the answer goes back as the upstream sent it; stdio is
/// always that case. An answer wardryx could not give leaves the list whole in
/// every failmode: the list is what an agent may try and decides nothing, and
/// every call is still judged at the gate, where the failmode applies.
async fn narrow_listing(st: &BrokerState, ctx: &CallContext, answer: &mut Value) {
    if st.wardryx.mode == WardryxMode::Off {
        return;
    }
    let Some(agent) = attributed_agent(ctx) else {
        return;
    };
    let names = listed_tool_names(answer);
    if names.is_empty() {
        return;
    }
    // The run id the policy gate sends for this agent, so both questions name
    // the same subject.
    let run = format!("mcp:{agent}");
    let asked = st.wardryx.tools_refused_outright(agent, &run, &names);
    let hide = match asked.await {
        ListAnswer::Hide(hide) => hide,
        ListAnswer::NoAnswer => return,
    };
    if st.wardryx.mode == WardryxMode::Enforce {
        if !hide.is_empty() {
            let left_out = leave_out(answer, &hide);
            tracing::info!(
                agent = %quoted(agent),
                tools = ?hide,
                left_out,
                "mcp broker: tools/list leaves out the tools the policy refuses outright"
            );
        }
        return;
    }
    let would = count_named(answer, &hide);
    if would > 0 {
        tracing::info!(
            agent = %quoted(agent),
            tools = ?hide,
            would,
            "mcp broker: shadow, tools/list would leave out the tools the policy refuses outright"
        );
    }
    note(answer, WOULD_HIDE_MEMBER, json!(would));
}

/// Write one note of this broker in the `_tokenfuse` member of an answer, beside those
/// that are there. A server can put anything there, and what is no object would leave no
/// place for a note, so it makes room for one: a note that is lost reads as nothing to say.
fn note(answer: &mut Value, name: &str, said: Value) {
    let Some(answer) = answer.as_object_mut() else {
        return;
    };
    let notes = answer.entry("_tokenfuse").or_insert(Value::Null);
    if !notes.is_object() {
        *notes = json!({});
    }
    notes[name] = said;
}

/// Broker a single JSON-RPC request and return the response - shared by the HTTP
/// and stdio transports. Injects secrets, scans, forwards, and redacts.
///
/// `agent_id`: the caller's `X-Fuse-Agent-Id`, when known - the HTTP
/// transport ([`handle`]) reads it off the request headers; the stdio
/// transport ([`run_stdio`]) has no per-message header channel and always
/// passes `None`, so a stdio-transport rug-pull is detected and logged
/// (`tracing::warn!`, unchanged) but its `mcp_drift` agent-event is skipped
/// (agent-passport SPEC.md §6.1 requires `agent_id`; see
/// `tokenfuse_core::agent_event::build`) and counted - a known, documented
/// gap rather than a fabricated identity.
///
/// With the Wardryx gate ENFORCING, an unattributed `tools/call` is refused
/// here rather than passed through: see [`needs_identity`]. That makes an
/// enforcing broker unusable over stdio, which is the honest consequence of
/// a transport with no identity channel and a policy that keys on identity.
/// Shadow mode and an unconfigured broker are unaffected.
pub async fn process(st: &BrokerState, req: Value, ctx: &CallContext) -> Value {
    process_call(st, req, ctx).await.reply
}

/// [`process`], plus what a transport needs beyond the JSON-RPC answer: the
/// HTTP status, whether the message was a notification, and the session id
/// the upstream named (invariant 77).
pub async fn process_call(st: &BrokerState, req: Value, ctx: &CallContext) -> Outcome {
    // First, before an upstream is resolved or a secret read (invariant 142):
    // both transports arrive here, and a message whose `method` cannot be read
    // from one object would otherwise pass every check below unjudged.
    if let Some(why) = unjudgeable(&req) {
        tracing::warn!(reason = %why, "mcp broker: refused a message it cannot judge; nothing was forwarded");
        return Outcome {
            reply: rpc_error(&Value::Null, INVALID_REQUEST_RPC_CODE, why),
            notification: false,
            status: Some(axum::http::StatusCode::BAD_REQUEST),
            upstream_session: None,
        };
    }
    // A notification is a request with no `id`; JSON-RPC answers it with
    // nothing at all.
    let notification = req.get("method").is_some() && req.get("id").is_none();
    let mut out = Outcome {
        reply: Value::Null,
        notification,
        status: None,
        upstream_session: None,
    };
    out.reply = process_into(st, req, ctx, &mut out).await;
    out
}

async fn process_into(
    st: &BrokerState,
    mut req: Value,
    ctx: &CallContext,
    out: &mut Outcome,
) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req
        .get("method")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();
    let agent_id = attributed_agent(ctx);
    let record_agent_id = ctx.event_agent_id.as_deref().or(agent_id);

    // The stdio answer to the same contradiction the HTTP transport refuses one
    // screen up. Both, because stdio has no header channel for the transport to
    // guard and a caller reaching `process` directly must get the same verdict:
    // this is the whole shape of defect this wave was about, and leaving one of
    // two paths would be committing it while fixing it.
    if identity_contradicted(ctx) && st.identity_strict != crate::identitymap::StrictMode::Off {
        record_identity_contradiction(st, ctx);
        if st.identity_strict == crate::identitymap::StrictMode::Enforce {
            return rpc_error(
                &id,
                IDENTITY_CONTRADICTION_RPC_CODE,
                IDENTITY_CONTRADICTION_RPC_MESSAGE,
            );
        }
    }
    // What a client brings back from a held call's question (invariant 191) is taken out
    // before anything reads or forwards the message.
    let brought = crate::heldinput::take_ours(&mut req);
    // The tool this call names, read once here so both the Wardryx gate
    // below and secret-scope resolution at the injection step (which runs
    // whether or not Wardryx is configured) see the same value. Empty when
    // `params.name` is absent or not a string: a [`tokenfuse_core::ScopeRule`]
    // reads an empty tool as "names no tool", never as "any tool".
    let tool = req
        .get("params")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("")
        .to_string();
    // It opens nothing; a "no" ends this request, with the gate off too, because the client
    // said that its user does not want the call.
    if brought.refused && method == "tools/call" {
        tracing::warn!(
            agent = record_agent_id.unwrap_or_default(),
            tool = %quoted(&tool),
            "mcp broker: the client's user did not approve a held tool call"
        );
        if let Some(state) = &brought.declined {
            withdraw_declined(st, ctx, state, &tool);
        }
        return rpc_error(
            &id,
            -32004,
            "blocked: this call needs an approval, and the user it was asked of declined or \
             cancelled; nothing was sent",
        );
    }

    // Which real MCP server this request forwards to. Resolved up front so an
    // unknown named upstream is refused before any secret is injected.
    let upstream_url = match resolve_upstream(st, ctx, &id) {
        Ok(u) => u.to_string(),
        Err(e) => return e,
    };

    // The session this call rides in, checked against the upstream it is
    // about to reach and the credential it came with, before any secret is
    // resolved (invariant 77). A presented id this broker did not issue for
    // exactly that pair is 404, the answer that sends an MCP client back to
    // `initialize`, and nothing is forwarded.
    let upstream_session = match &ctx.session {
        None => None,
        Some(SessionId::Held(s)) => Some(s.clone()),
        Some(SessionId::Presented(p)) => {
            let binding = crate::mcpsession::Binding {
                upstream: &upstream_url,
                principal: &ctx.principal,
            };
            match crate::mcpsession::unwrap(binding, p) {
                Some(s) => Some(s.to_string()),
                None => {
                    tracing::warn!(
                        "mcp broker: refused an Mcp-Session-Id this broker did not issue for \
                         this upstream and credential"
                    );
                    out.status = Some(axum::http::StatusCode::NOT_FOUND);
                    return rpc_error(
                        &id,
                        SESSION_RPC_CODE,
                        "unknown mcp session (Mcp-Session-Id): initialize a new one",
                    );
                }
            }
        }
    };

    // In shadow mode the Wardryx gate records what it WOULD have done and lets
    // the call through; this carries that verdict to the response annotation.
    let mut wardryx_shadow: Option<&'static str> = None;
    // What a shadow scanner let through without reading it to its end.
    let mut unread: Vec<&'static str> = Vec::new();

    // The classification this call falls under, by the server it reaches and
    // never by the tool it names (invariant 143).
    let observed = (method == "tools/call")
        .then(|| classified(st, &upstream_url))
        .flatten();

    // From here to the end of the wait for the upstream, however that comes: dropped with
    // this future, it says that the caller left.
    let brokered =
        (method == "tools/call").then(|| begin(st, ctx, &tool, &upstream_url, req.get("id")));
    let call_id = brokered.as_ref().map(Brokered::call_id).unwrap_or_default();

    // 1. What refuses a tool call before anything in it is read.
    if method == "tools/call" {
        // A label lives on a run, so a read of a classified upstream that names
        // none is a read the label cannot follow. Refused before anything is
        // forwarded, whatever the taint gate's own fail mode says: the header is
        // the caller's to send, and leaving it off must not be the way out.
        if observed.is_some() && record_run_id(ctx).is_none() {
            tracing::warn!(tool = %quoted(&tool), "mcp broker: refused a call to a classified upstream with no x-fuse-run-id");
            return rpc_error(
                &id,
                -32004,
                "blocked: this upstream's output carries a label and this call names no run \
                 (x-fuse-run-id)",
            );
        }
        // A tool this process has seen change since it was pinned (invariant
        // 91). First, before any argument is read or any secret resolved: the
        // cheapest refusal is the one that happens first. Block refuses, warn
        // says so once and forwards, and with scan off or no lock nothing is
        // ever marked.
        if st.lock.is_some() && st.drifted.is_drifted(&upstream_url, &tool) {
            if st.scan == ScanMode::Block {
                tracing::warn!(tool = %quoted(&tool), "mcp broker: refused a call to a tool whose definition changed since it was pinned");
                emit_tool_call_refused(
                    st,
                    call_id,
                    record_agent_id,
                    record_run_id(ctx),
                    chain_on_record(ctx),
                    &tool,
                    &upstream_url,
                );
                return rpc_error(
                    &id,
                    DRIFT_RPC_CODE,
                    &format!(
                        "blocked: tool {tool:?} changed since it was pinned (rug-pull); \
                         re-pin the lock to approve the new definition"
                    ),
                );
            }
            if st.drifted.first_warning(&upstream_url, &tool) {
                tracing::warn!(tool = %quoted(&tool), "mcp broker: forwarding a call to a tool whose definition changed since it was pinned (scan is not block)");
            }
        }
    }

    // 2. DLP on every message, before a secret of the vault is in it.
    let version = ctx.protocol_version.as_deref();
    if let Err((code, why)) = judge_message(st, &method, &mut req, version, &mut unread) {
        if req.get("method").is_none() {
            // The client's answer to a question of the server. The id is the server's, and
            // an error under it would read as the answer to a call of the client.
            out.status = Some(axum::http::StatusCode::BAD_REQUEST);
            return rpc_error(&Value::Null, code, &why);
        }
        return rpc_error(&id, code, &why);
    }

    // A caller takes one of its own calls back (invariant 192). The message still goes to
    // the upstream, which is the one that can stop the tool.
    if method == "notifications/cancelled" && out.notification {
        let named = req
            .get("params")
            .and_then(|p| Named::of(ctx, &upstream_url, p.get("requestId")?));
        if !named.is_some_and(|named| st.in_flight.take_back(&named)) {
            tracing::info!(
                agent = %quoted(record_agent_id.unwrap_or_default()),
                "mcp broker: a cancellation names no one call of its caller that is still \
                 waited for, so it is passed on and not recorded"
            );
        }
    }

    // 3. The gates of a tool call and its secrets.
    if method == "tools/call" {
        // The second PEP: put this tools/call to the same Wardryx PDP the LLM
        // path uses (proxy::messages), so a `deny_tool` (or `deny_if_unattested`,
        // or an approval `hold`) policy enforces at the MCP layer too. Runs
        // BEFORE secret injection and forwarding, so a denied tool never gets a
        // real secret and never reaches the upstream. The broker holds no
        // signer and mutates nothing: a deny/hold is a JSON-RPC refusal, the
        // same shape every other block here uses.
        // The agent firewall, docs/07 B.7 level 3. Before the Wardryx gate and
        // before secret injection: a tool a tainted context may not use must
        // not reach a real credential, and the cheapest refusal is the one
        // that happens first.
        // What the call carries goes with the question (invariant 121), after the DLP and
        // PII steps above and before secret injection: the check judges what the agent
        // wrote, a `{{secret:NAME}}` handle and not the vault's value.
        if let Err(stopped) = taint_gate(st, ctx, &tool, &req).await {
            tracing::warn!(tool = %quoted(&tool), "mcp broker: taint gate refused tool call");
            if stopped.may_pass {
                return not_judged(&id, &stopped.message);
            }
            return rpc_error(&id, -32004, &stopped.message);
        }

        // Whether the policy gate below already wrote this call's `tool_call`
        // record. Exactly one record per call is the whole point: the gate
        // writes one carrying the decision a PDP actually gave, including for
        // the deny and the hold, which refuse from inside it; every other route
        // to the upstream falls through to the emit at the end of this block. A
        // doubled audit trail is a wrong one, because it says the agent called
        // the tool twice.
        let mut judged_and_recorded = false;

        if st.wardryx.mode != WardryxMode::Off {
            match agent_id {
                Some(aid) => {
                    let dctx = DecideContext {
                        agent_id: aid.to_string(),
                        // The broker has no run/budget/step state; a stable
                        // per-agent id is enough for the tool/attestation rules,
                        // which key on the agent target and tool names, not the
                        // run. Cost/steps/model/domains have no broker-side
                        // equivalent and are sent empty (Wardryx reads empty as
                        // "nothing to restrict", never as a denial).
                        run_id: policy_run(aid),
                        on_behalf_of: ctx.on_behalf_of.clone(),
                        chain_proven: ctx.chain_proven,
                        tool_names: if tool.is_empty() {
                            Vec::new()
                        } else {
                            vec![tool.clone()]
                        },
                        steps: 0,
                        domains: Vec::new(),
                        model: String::new(),
                        est_cost_usd: 0.0,
                        attestation_method: ctx.attestation_method.clone(),
                        identity_source: ctx.identity_source.clone(),
                        agent_token: ctx.agent_token.clone(),
                        agent_dpop_proof: ctx.agent_dpop_proof.clone(),
                        approval_token: ctx.approval_token.clone(),
                        // The call itself, as the agent sent it: this is the
                        // site that runs BEFORE secret injection, so a
                        // `{{secret:NAME}}` handle goes to the PDP as that
                        // text and the value never does. See `ToolCall`.
                        tool_call: Some(ToolCall::new(
                            &tool,
                            req.get("params").and_then(|p| p.get("arguments")),
                            &upstream_target(ctx, &upstream_url),
                        )),
                    };
                    let outcome = st.wardryx.decide(dctx).await;
                    emit_tool_call(
                        st,
                        call_id,
                        record_agent_id,
                        record_run_id(ctx),
                        chain_on_record(ctx),
                        &tool,
                        &upstream_url,
                        Some(outcome.decision),
                        st.wardryx.mode,
                    );
                    judged_and_recorded = true;
                    if st.wardryx.mode == WardryxMode::Enforce {
                        match outcome.decision {
                            WardryxDecision::Deny if outcome.may_pass => {
                                tracing::warn!(tool = %quoted(&tool), "mcp broker: wardryx is away, so the tool call is refused unjudged");
                                return not_judged(
                                    &id,
                                    &format!(
                                        "blocked: no policy decided about tool {tool:?}{}",
                                        reason_suffix(&outcome.reason)
                                    ),
                                );
                            }
                            WardryxDecision::Deny => {
                                tracing::warn!(tool = %quoted(&tool), "mcp broker: wardryx denied tool call");
                                return rpc_error(
                                    &id,
                                    -32004,
                                    &format!(
                                        "blocked: policy denied tool {tool:?}{}",
                                        reason_suffix(&outcome.reason)
                                    ),
                                );
                            }
                            WardryxDecision::Hold => {
                                // The broker can't run the approval ceremony, so
                                // a hold is a refusal-with-reason here. The
                                // approval Wardryx created is granted by a
                                // person, and the call is then either repeated
                                // as it was, when Wardryx said it applies the
                                // grant to the repeat, or retried with
                                // x-fuse-approval-token (invariant 179).
                                tracing::warn!(tool = %quoted(&tool), "mcp broker: wardryx held tool call (approval required)");
                                let approval = outcome
                                    .approval_id
                                    .as_deref()
                                    .map(cleaned_reason)
                                    .filter(|a| !a.is_empty());
                                let appr = approval
                                    .as_deref()
                                    .map(|a| format!(" (approval {a})"))
                                    .unwrap_or_default();
                                let message = format!(
                                    "blocked: tool {tool:?} requires approval{appr}{}",
                                    reason_suffix(&outcome.reason)
                                );
                                // Only when repeating the call as it was opens it: with no
                                // token, which would keep the grant from the repeat, and
                                // with nothing of the upstream's own rounds, which this
                                // answer has no place to give back. And once per call: a
                                // client that agreed to open the page is told to wait, or
                                // one that agrees by itself would come back without a pause.
                                let repeat_opens = outcome.retry_same_call
                                    && ctx.approval_token.is_none()
                                    && !brought.of_others
                                    && !brought.asked
                                    && !out.notification;
                                if let Some(question) = outcome
                                    .approval_id
                                    .as_deref()
                                    .filter(|_| repeat_opens)
                                    .and_then(|a| {
                                        crate::heldinput::ask_the_user(
                                            st.approval_pages.as_ref(),
                                            &req,
                                            &id,
                                            a,
                                            held_for(ctx, aid),
                                        )
                                    })
                                {
                                    return question;
                                }
                                return match approval {
                                    Some(approval) if outcome.retry_same_call => held_for_a_repeat(
                                        &id,
                                        &message,
                                        &approval,
                                        ctx.approval_token.is_some(),
                                    ),
                                    _ => rpc_error(&id, -32004, &message),
                                };
                            }
                            WardryxDecision::Allow => {}
                        }
                    } else {
                        // Shadow: never block; carry the would-decision to the
                        // response so an operator can see what enforce would do.
                        wardryx_shadow = Some(outcome.decision.as_wire_str());
                    }
                }
                None if st.wardryx.mode == WardryxMode::Enforce => {
                    // No agent id, and the gate is enforcing. This used to skip
                    // the PDP call and carry on into secret injection, on the
                    // reasoning that an empty agent id would match no policy
                    // anyway. That is an assumption about another service's
                    // behaviour, and it is false for exactly the policy this
                    // gate was added for: a tool-scoped `deny_tool` (docs/23)
                    // is bypassed by dropping one header the caller writes.
                    //
                    // So refuse, the way the LLM path already does
                    // (`proxy::messages` -> `identity_required`). The HTTP
                    // transport turns this into that same 400 before we get
                    // here; this is the answer for stdio, and for any direct
                    // caller of `process`.
                    tracing::warn!(
                        "mcp broker: refusing a tools/call with no x-fuse-agent-id, the policy \
                         gate cannot judge a call it cannot attribute"
                    );
                    return rpc_error(&id, IDENTITY_RPC_CODE, IDENTITY_RPC_MESSAGE);
                }
                None => {
                    // Shadow: blocks nothing by definition, so an unattributed
                    // call is observed with whatever attribution it has and
                    // forwarded. Same posture as the LLM path's shadow mode.
                    tracing::warn!(
                        "mcp broker: wardryx shadow gate skipped, no x-fuse-agent-id on this \
                         tools/call"
                    );
                    // No record here, and that is not a gap: `judged_and_recorded`
                    // stays false, so this call is recorded by the emit at the
                    // end of this block, with the same `None` decision and after
                    // the refusals below have had their say. Writing it here
                    // instead would file a record for a call the secret vault is
                    // about to refuse.
                }
            }
        }

        if let Some(params) = req.get_mut("params") {
            let inj = inject_secrets(params, &st.vault, agent_id, &tool);
            if inj.replaced > 0 {
                tracing::info!(count = inj.replaced, "mcp broker: injected secrets");
            }
            if !inj.missing.is_empty() {
                tracing::warn!(missing = ?inj.missing, "mcp broker: unknown secret handles");
            }
            if !inj.refused.is_empty() {
                // A secret exists but its TOKENFUSE_MCP_SECRET_SCOPES rule
                // does not admit this (agent, tool). Refuse the WHOLE call,
                // the same posture as the Wardryx deny above, rather than
                // forwarding it with the handle left as a placeholder: a
                // "leave it unsubstituted but still forward" call still
                // reaches the upstream MCP server and may still trigger
                // whatever side effect that tool has, with a syntactically
                // broken credential standing in for a real one. An agent
                // with no authorization for this secret has no business
                // causing that tool to run at all, so the call never
                // leaves the broker. Never log the secret VALUE: `inj.refused`
                // only ever carries names, never values, same as `missing`.
                tracing::warn!(
                    secrets = ?inj.refused,
                    agent_id = agent_id.unwrap_or(""),
                    tool = %quoted(&tool),
                    "mcp broker: secret handle scope-denied for this agent/tool"
                );
                return rpc_error(
                    &id,
                    SECRET_SCOPE_RPC_CODE,
                    &format!(
                        "blocked: secret(s) {:?} are not scoped to agent {:?} and tool {:?}",
                        inj.refused,
                        agent_id.unwrap_or("<none>"),
                        tool
                    ),
                );
            }
            if let Some((name, path)) = inj.misplaced.first() {
                // The caller may use this secret, and not here: outside the
                // arguments and `_meta`, or not at a path its rule names.
                // Refused for the same reason as above, and said apart from
                // it, because the agent and the tool are not what is wrong.
                tracing::warn!(
                    secret = %quoted(name),
                    path = ?path,
                    count = inj.misplaced.len(),
                    agent_id = agent_id.unwrap_or(""),
                    tool = %quoted(&tool),
                    "mcp broker: secret handle where the secret may not stand"
                );
                return rpc_error(
                    &id,
                    SECRET_SCOPE_RPC_CODE,
                    &format!(
                        "blocked: secret {name:?} may not stand at {path:?}: a secret stands in \
                         the arguments or _meta of a call, and one whose rule names paths only at \
                         one of them, whole or after \"Bearer \""
                    ),
                );
            }
        }

        // Nothing judged this call, and it is about to be brokered. Whether a
        // POLICY decided it is a separate fact from whether it OCCURRED, and
        // this is the site that keeps the second one. Measured 2026-08-27 on
        // the release binary: `emit_tool_call` was reachable only from inside
        // the wardryx branch, so a broker with no PDP configured, which is the
        // DEFAULT, brokered tool calls and kept no per-action audit trail
        // whatsoever. `allowed-ungoverned` is the same word the dependency
        // plane and the firewall's own check endpoint already use for the same
        // fact, and it is deliberately not `allow`: recording a governance gap
        // as a permission is the mistake all three exist to refuse.
        //
        // The position is the rest of the claim. Every refusal that happens
        // BEFORE the upstream is contacted has already returned above (the DLP
        // block, the taint gate, the identity refusals, the PDP's own deny and
        // hold, an unknown named upstream, a scope-denied secret), so no record
        // written here says a call happened that did not. What it does not
        // cover, and what the gated site above does not cover either, is a
        // forward that fails at the transport: this is written before the POST.
        // How such a call ended is a record of its own (invariant 192).
        if !judged_and_recorded {
            emit_tool_call(
                st,
                call_id,
                record_agent_id,
                record_run_id(ctx),
                chain_on_record(ctx),
                &tool,
                &upstream_url,
                None,
                st.wardryx.mode,
            );
        }
    }

    // Forward to the real MCP server (serialize by hand - reqwest's json feature
    // isn't enabled in this crate).
    let payload = match serde_json::to_vec(&req) {
        Ok(p) => p,
        Err(e) => return rpc_error(&id, -32000, &format!("encode error: {e}")),
    };
    let mut forward = st
        .client
        .post(&upstream_url)
        .header("content-type", "application/json")
        // Named rather than left to reqwest's default `*/*`, which the MCP
        // Python SDK 1.x answers 406 (invariant 76).
        .header("accept", crate::mcpclient::MCP_ACCEPT);
    // The session and the negotiated version, so a stateful server knows the
    // call (invariant 77).
    if let Some(s) = &upstream_session {
        forward = forward.header(crate::mcpsession::SESSION_HEADER, s);
    }
    if let Some(v) = &ctx.protocol_version {
        forward = forward.header(crate::mcpsession::PROTOCOL_VERSION_HEADER, v);
    }
    // The upstream's own credential, from the operator's file and never from the
    // caller (tokenfuse#364). Keyed by server, so every name that reaches it sends it.
    if let Some(credential) = st.upstream_credentials.get(&upstream_key(&upstream_url)) {
        forward = forward.header(reqwest::header::AUTHORIZATION, credential.clone());
    }
    // The run, to a server the operator classified and to nothing else (invariant 143).
    // A classified server is a plane of this deployment, and this is what joins its own
    // record to the run. A server nobody classified is somebody else's.
    if observed.is_some() {
        if let Some(run) =
            record_run_id(ctx).and_then(|r| reqwest::header::HeaderValue::from_str(r).ok())
        {
            forward = forward.header("x-fuse-run-id", run);
        }
    }
    // Cancelled while it was being judged: it has not left, and it does not leave now.
    if brokered.as_ref().is_some_and(|call| !call.leave()) {
        return rpc_error(
            &id,
            -32000,
            "the caller cancelled this call before it was sent; nothing was sent",
        );
    }
    // Every wait on the upstream that ends with no answer ends here: in the log, on the
    // bus, and in what the agent is told.
    let no_answer = |lost: Lost| {
        log_lost(&tool, &method, &upstream_target(ctx, &upstream_url), &lost);
        if let Some(call) = &brokered {
            if lost.may_have_run(&method) {
                call.lost();
            } else {
                call.over();
            }
        }
        lost_answer(&id, &method, &lost)
    };
    let after_cancel = st.limits.after_cancel;
    let deadline = st.limits.deadline();
    let wait = st.limits.upstream_silence.min(st.limits.upstream_total);
    let send = async {
        match tokio::time::timeout(wait, forward.body(payload).send()).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(Lost::from_send(e)),
            Err(_) => Err(st.limits.expired(deadline)),
        }
    };
    let upstream = match unless_taken_back(brokered.as_ref(), after_cancel, send).await {
        Ok(r) => r,
        Err(lost) => {
            if out.notification {
                out.status = Some(axum::http::StatusCode::BAD_GATEWAY);
            }
            return no_answer(lost);
        }
    };
    // A refusal is an answer, and a notification gets no other than its status.
    let status = upstream.status();
    let refused = !status.is_success() && !may_have_run_behind(status);
    if let Some(call) = brokered
        .as_ref()
        .filter(|_| refused || (out.notification && status.is_success()))
    {
        call.over();
    }
    // Relayed whenever the upstream names one, which the SDK does on every
    // response of a session, not only on `initialize`.
    if let Some(sid) = upstream
        .headers()
        .get(crate::mcpsession::SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        if crate::mcpsession::is_valid_id(sid) {
            out.upstream_session = Some((upstream_url.clone(), sid.to_string()));
        } else {
            tracing::warn!(
                "mcp broker: the upstream named a session id a header cannot carry; not relayed"
            );
        }
    }
    // Not followed, and not an answer either, whatever its body looks like:
    // `error_for_status_ref` below passes a 3xx.
    if upstream.status().is_redirection() {
        if out.notification {
            out.status = Some(axum::http::StatusCode::BAD_GATEWAY);
        }
        let status = upstream.status();
        return rpc_error(
            &id,
            -32000,
            &format!("upstream error: answered {status}, and this broker follows no redirect"),
        );
    }
    if let Err(e) = upstream.error_for_status_ref() {
        let status = upstream.status();
        // The upstream no longer knows this session (it restarted, or the
        // session expired): the client must open a new one, and 404 is how
        // the protocol tells it to.
        if status == reqwest::StatusCode::NOT_FOUND && upstream_session.is_some() {
            out.status = Some(axum::http::StatusCode::NOT_FOUND);
            return rpc_error(
                &id,
                SESSION_RPC_CODE,
                "the upstream no longer knows this mcp session: initialize a new one",
            );
        }
        // A notification gets no JSON-RPC answer, so its refusal is the
        // status itself.
        if out.notification {
            out.status = axum::http::StatusCode::from_u16(status.as_u16()).ok();
        }
        let refused = format!("upstream error: {}", e.without_url());
        if may_have_run_behind(status) {
            return no_answer(Lost::Broken(refused));
        }
        return rpc_error(&id, -32000, &refused);
    }
    if out.notification {
        // Accepted, and answered with nothing: the upstream's 202 has no body
        // to read, and there is no tool list or result in it to check.
        return Value::Null;
    }
    let content_type = upstream
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let answer = collect_body(upstream, &st.limits, deadline, &content_type, &id);
    let bytes = match unless_taken_back(brokered.as_ref(), after_cancel, answer).await {
        Ok(b) => b,
        Err(lost) => return no_answer(lost),
    };
    let mut out: Value = match upstream_reply(&content_type, &bytes, &id) {
        Ok(v) => v,
        // It took the request and what it sent back is not an answer: a document cut
        // short, or a stream that ended before the answer came.
        Err(what) => return no_answer(Lost::Broken(what)),
    };
    if answer_has_other_spelling(&method, &out) {
        return no_answer(Lost::Broken(
            "the upstream's answer has a member name that differs from one of the protocol's \
             only in letter case"
                .to_string(),
        ));
    }
    // The names of a held call's question are the broker's own (invariant 191), so an answer
    // that uses one is none. Any other is the end of this call, whatever is made of it below.
    let uses_ours = crate::heldinput::uses_ours(&out);
    if let Some(call) = &brokered {
        if uses_ours {
            call.lost();
        } else {
            call.over();
        }
    }

    // The act the agent cannot rename: this server answered this call, so the run
    // carries what its output carries before the answer leaves this process. Any
    // answer counts, `isError` included: that flag is the upstream's word about
    // what happened, the text still reaches the model, and scopyx itself sets it on
    // a page it refused after fetching.
    if let Some(up) = observed {
        if let Err(msg) = report_observed_act(st, ctx, up).await {
            tracing::warn!(tool = %quoted(&tool), "mcp broker: withheld an answer whose label could not be recorded");
            // Said, because every other `blocked:` refuses a call before it runs.
            return rpc_error(
                &id,
                -32004,
                &format!("{msg}; the call has run and its answer is withheld"),
            );
        }
    }

    if uses_ours {
        let what = "the upstream's answer uses a name that is reserved for the broker";
        return no_answer(Lost::Broken(what.to_string()));
    }

    // 2. Poisoning + rug-pull checks on tool listings.
    if method == "tools/list" && st.scan != ScanMode::Off {
        // The result is what a client reads, whatever else the answer has.
        let tools = mcp::parse_tools(out.get("result").unwrap_or(&out));

        // Rug-pull: a tool's description/schema changed vs. the pinned lock.
        if let Some(lock) = &st.lock {
            let drifts = mcp::diff(&tools, lock);
            // A lock this build cannot compare is not a rug pull, and must not
            // be blocked as one. It IS worth saying out loud: the operator
            // configured TOKENFUSE_MCP_LOCK and is getting no rug-pull
            // detection from it until they re-pin.
            for d in &drifts {
                if let mcp::Drift::LockNotComparable(provenance) = d {
                    tracing::warn!(
                        lock = %provenance,
                        "mcp broker: the pinned lock cannot be compared with this build's \
                         fingerprints, so rug-pull detection is OFF until it is re-pinned \
                         (tokenfuse mcp-scan --lock <file> --write-lock)"
                    );
                }
            }
            let changed: Vec<String> = drifts
                .into_iter()
                .filter_map(|d| match d {
                    mcp::Drift::Changed(name) => Some(name),
                    _ => None,
                })
                .collect();
            // Recorded before the listing is judged: block mode returns just
            // below, and the next `tools/call` must still see it (invariant 91).
            let listed: Vec<String> = tools.iter().map(|t| t.name.clone()).collect();
            st.drifted.observe(&upstream_url, &listed, &changed);
            if !changed.is_empty() {
                tracing::warn!(tools = ?changed, "mcp broker: rug-pull (tool definition changed)");
                let outcome = st.events.emit(
                    EventType::McpDrift,
                    crate::sink::now_millis(),
                    // The RECORD identity and the chain, not the header alone.
                    // This is a CRITICAL-severity security record and it was
                    // being dropped for a proven caller that sent no header,
                    // which is the measured defect this wave exists to close,
                    // surviving on the one event type where it costs most.
                    record_agent_id,
                    None,
                    chain_on_record(ctx),
                    json!({ "tools_changed": changed }),
                );
                crate::events::log_outcome(EventType::McpDrift, outcome);
                if st.scan == ScanMode::Block {
                    return rpc_error(
                        &id,
                        -32003,
                        &format!(
                            "blocked: tool definition changed (rug-pull): {}",
                            changed.join(", ")
                        ),
                    );
                }
            }
        }

        let findings = mcp::scan_injection(&tools);
        if !findings.is_empty() {
            tracing::warn!(count = findings.len(), findings = ?findings, "mcp broker: tool poisoning");
            if st.scan == ScanMode::Block {
                return rpc_error(
                    &id,
                    -32001,
                    &format!("blocked: {} poisoned tool description(s)", findings.len()),
                );
            }
            // In warn mode, annotate the response without breaking the client.
            note(&mut out, "mcp_findings", json!(findings.len()));
        }
    }

    // 2b. What the agent is shown (invariant 146). After the scans, which judge
    // the whole listing the upstream sent: a poisoned or changed tool is the
    // server's fault whether or not this agent would see it.
    if method == "tools/list" {
        narrow_listing(st, ctx, &mut out).await;
    }

    // Shadow mode: surface what the Wardryx gate WOULD have done, having let
    // the call through. Never clobbers an existing `_tokenfuse` annotation.
    if let Some(would) = wardryx_shadow {
        note(&mut out, "wardryx", json!(format!("would-{would}")));
    }

    // 3. Redact secrets (and, if enabled, pii) in the response body so a tool
    //    result can't leak a credential - or now, PII - into the model's
    //    context. Guarded so an unused DLP (both modes Off, the default)
    //    never even serializes `out` to scan it.
    if st.dlp != DlpMode::Off || st.dlp_pii != DlpMode::Off {
        // The id is the caller's own, sent back so that it finds its call. A long
        // number there can read as a card, so it is neither judged nor masked.
        let own_id = match out.get_mut("id") {
            Some(there) if *there == id => Some(there.take()),
            _ => None,
        };
        let refused = clean_answer(st, &method, &mut out, &mut unread);
        if let Some((code, why)) = refused {
            return rpc_error(&id, code, &why);
        }
        if let (Some(own_id), Some(there)) = (own_id, out.get_mut("id")) {
            *there = own_id;
        }
    }
    // Silence would read as nothing found (invariant 194).
    if !unread.is_empty() {
        note(&mut out, "dlp_unread", json!(unread));
    }

    out
}

/// JSON-RPC code of a call stopped for a secret written in it.
const SECRET_RPC_CODE: i64 = -32002;

/// JSON-RPC code of a call, or an answer, stopped for PII in it.
const PII_RPC_CODE: i64 = -32006;

/// Who looks for personal data in what passes through.
fn people(st: &BrokerState) -> dlp::People<'_> {
    crate::piiconfig::people(st.dlp_pii, &st.pii)
}

/// The secrets in the values of one JSON text (invariant 194), or why a scanner in
/// this `mode` must not let the text through: it could not read it. Shadow lets it
/// through and puts `part`, what the text is, on `unread`.
fn secrets_in(
    text: &str,
    mode: DlpMode,
    part: &'static str,
    unread: &mut Vec<&'static str>,
) -> Result<Vec<dlp::Finding>, &'static str> {
    match dlp::scan_json(text, true, false) {
        Ok(found) => Ok(found.secrets),
        Err(why) => let_through(mode, part, why, unread).map(|()| dlp::scan(text)),
    }
}

/// [`secrets_in`], for PII.
fn pii_in(
    st: &BrokerState,
    text: &str,
    part: &'static str,
    unread: &mut Vec<&'static str>,
) -> Result<Vec<dlp::Finding>, &'static str> {
    let people = people(st);
    match dlp::scan_json(text, false, people) {
        Ok(found) => Ok(found.pii),
        Err(why) => let_through(st.dlp_pii, part, why, unread).map(|()| people.scan(text)),
    }
}

/// Whether a scanner in this `mode` lets through a `part` it could not read, or `why`
/// it does not. What goes through is then on `unread` and in the log, once however many
/// scanners let it: silence would read as nothing found.
fn let_through(
    mode: DlpMode,
    part: &'static str,
    why: dlp::CannotMask,
    unread: &mut Vec<&'static str>,
) -> Result<(), &'static str> {
    let why = crate::proxy::why_unread(why);
    if mode != DlpMode::Shadow {
        return Err(why);
    }
    if !unread.contains(&part) {
        tracing::warn!(
            part,
            "mcp broker: a shadow scanner lets through what it could not scan to its end: {why}"
        );
        unread.push(part);
    }
    Ok(())
}

/// What is left of `text` once its secrets, its PII or both are masked, or `None`
/// when they cannot be. The caller then stops: the text it started with still holds
/// what was found (invariant 194).
fn masked(text: &str, secrets: bool, people: dlp::People<'_>) -> Option<Value> {
    let clean = dlp::mask_json(text, secrets, people).ok()?;
    serde_json::from_str(&clean).ok()
}

/// Whether one of `acted` is a reason to refuse in this `mode`, and not to mask.
fn stops(acted: &[dlp::Finding], mode: DlpMode) -> bool {
    acted.iter().any(|f| f.action(mode) == dlp::Action::Block)
}

/// The kind of a finding that a handle is not asked about.
const CARD: &str = "pii_card";

/// Scan one message of a client before it goes to a server (invariant 199): the whole of
/// it as it will be sent, whatever its method, and `version`, which goes in a header beside
/// it. PII is masked in place where the mode masks. `Err` is the code and the words of the
/// refusal; a refused message is not sent.
fn judge_message(
    st: &BrokerState,
    method: &str,
    req: &mut Value,
    version: Option<&str>,
    unread: &mut Vec<&'static str>,
) -> Result<(), (i64, String)> {
    if st.dlp == DlpMode::Off && st.dlp_pii == DlpMode::Off {
        return Ok(());
    }
    let handles = take_handles(req, method);
    let texts = handles.iter().filter_map(|(_, handle)| handle.as_str());
    let texts: Vec<&str> = texts.chain(version).collect();
    let judged = scan_message(st, method, req, &texts, unread);
    put_back(req, handles);
    judged
}

/// Where a handle of a message stands: the object and the member.
type Place = (&'static str, &'static str);

/// Take out of `req` what a client or a server finds one of its messages by: a message's
/// id, the token of its progress, and in two notifications the one they are about. Only a
/// number or a text is a handle. Anything else there is a part of the message.
fn take_handles(req: &mut Value, method: &str) -> Vec<(Place, Value)> {
    let about = match method {
        "notifications/cancelled" => Some(("/params", "requestId")),
        "notifications/progress" => Some(("/params", "progressToken")),
        _ => None,
    };
    let mut taken = Vec::new();
    for (object, member) in [("", "id"), ("/params/_meta", "progressToken")]
        .into_iter()
        .chain(about)
    {
        let Some(object_there) = req.pointer_mut(object).and_then(Value::as_object_mut) else {
            continue;
        };
        if object_there
            .get(member)
            .is_some_and(|v| v.is_string() || v.is_number())
        {
            let handle = object_there.remove(member).unwrap_or_default();
            taken.push(((object, member), handle));
        }
    }
    taken
}

fn put_back(req: &mut Value, handles: Vec<(Place, Value)>) {
    for ((object, member), handle) in handles {
        if let Some(there) = req.pointer_mut(object).and_then(Value::as_object_mut) {
            there.insert(member.to_string(), handle);
        }
    }
}

/// [`judge_message`], with the handles out of `req` and those of them that are texts in
/// `handles`. A number among them is not judged: it counts messages or is a time, and one
/// in ten of those reads as a card. A text can hold anything, so it is, but for that one
/// kind. It is never masked, because its owner would not find the message again.
fn scan_message(
    st: &BrokerState,
    method: &str,
    req: &mut Value,
    handles: &[&str],
    unread: &mut Vec<&'static str>,
) -> Result<(), (i64, String)> {
    const HANDLES: &str = "an id, a progress token or the protocol version";
    let (what, holds, part) = if method == "tools/call" {
        ("tool arguments", "tool arguments hold", "arguments")
    } else {
        ("the message", "the message holds", "message")
    };
    let not_read = |code: i64, why: &str| (code, format!("blocked: {holds} {why}"));
    let text = req.to_string();
    let handles = Value::from(handles).to_string();
    if st.dlp != DlpMode::Off {
        for (text, what) in [(&text, what), (&handles, HANDLES)] {
            let found = secrets_in(text, st.dlp, part, unread)
                .map_err(|why| not_read(SECRET_RPC_CODE, why))?;
            if found.is_empty() {
                continue;
            }
            let summary = dlp::summary(&found);
            tracing::warn!(secrets = %summary, "mcp broker: raw secret in {what}");
            if st.dlp == DlpMode::Block {
                let why = format!("blocked: raw secret in {what} ({summary})");
                return Err((SECRET_RPC_CODE, why));
            }
        }
    }
    if st.dlp_pii == DlpMode::Off {
        return Ok(());
    }
    for (text, what, can_mask) in [(&handles, HANDLES, false), (&text, what, true)] {
        let mut found =
            pii_in(st, text, part, unread).map_err(|why| not_read(PII_RPC_CODE, why))?;
        found.retain(|f| can_mask || f.kind != CARD);
        if found.is_empty() {
            continue;
        }
        tracing::warn!(pii = %dlp::pii_summary(&found), "mcp broker: pii in {what}");
        // What is only recorded is no reason of a refusal and is not masked.
        let (acted, _) = dlp::by_action(&found, st.dlp_pii);
        let summary = dlp::pii_summary(&acted);
        let why = format!("blocked: pii in {what} ({summary})");
        if stops(&acted, st.dlp_pii) {
            return Err((PII_RPC_CODE, why));
        }
        if !acted.is_empty() {
            let clean = can_mask.then(|| masked(text, false, people(st))).flatten();
            match clean.filter(|clean| is_named_as(req, clean)) {
                Some(clean) => *req = clean,
                None => {
                    let why = format!("{why} that could not be masked");
                    return Err((PII_RPC_CODE, why));
                }
            }
        }
    }
    Ok(())
}

/// Whether two messages have one method and one name of what they ask for. The gates judge
/// a message by both, so a mask changes neither.
fn is_named_as(req: &Value, clean: &Value) -> bool {
    let same = |at| req.pointer(at) == clean.pointer(at);
    same("/method") && same("/params/name")
}

/// Take the secrets, and in PII mask mode the PII, out of a tool's answer. `Some` is
/// the code and the words of the refusal that takes the answer's place.
fn clean_answer(
    st: &BrokerState,
    method: &str,
    out: &mut Value,
    unread: &mut Vec<&'static str>,
) -> Option<(i64, String)> {
    // Said of a call, because every other `blocked:` refuses one before it runs.
    let withheld = if method == "tools/call" {
        "the call has run and its answer is withheld"
    } else {
        "the answer is withheld"
    };
    let text = out.to_string();
    let not_read = |code, why| {
        let why = format!("blocked: the tool response holds {why}; {withheld}");
        Some((code, why))
    };
    let secrets = if st.dlp == DlpMode::Off {
        Vec::new()
    } else {
        match secrets_in(&text, st.dlp, "answer", unread) {
            Ok(found) => found,
            Err(why) => return not_read(SECRET_RPC_CODE, why),
        }
    };
    if !secrets.is_empty() {
        tracing::warn!(secrets = %dlp::summary(&secrets), "mcp broker: redacted secrets in tool response");
    }
    let pii = if st.dlp_pii == DlpMode::Off {
        Vec::new()
    } else {
        match pii_in(st, &text, "answer", unread) {
            Ok(found) => found,
            Err(why) => return not_read(PII_RPC_CODE, why),
        }
    };
    let (acted, recorded) = dlp::by_action(&pii, st.dlp_pii);
    let pii_summary = dlp::pii_summary(&acted);
    if !pii.is_empty() {
        tracing::warn!(pii = %dlp::pii_summary(&pii), "mcp broker: pii in tool response");
        if stops(&acted, st.dlp_pii) {
            return Some((
                PII_RPC_CODE,
                format!("blocked: pii in tool response ({pii_summary})"),
            ));
        }
    }
    let people = match acted.is_empty() {
        true => dlp::People::Nobody,
        false => self::people(st),
    };
    if !acted.is_empty() || !secrets.is_empty() {
        let Some(clean) = masked(&text, !secrets.is_empty(), people) else {
            let (code, what) = if secrets.is_empty() {
                (
                    PII_RPC_CODE,
                    format!("pii in tool response ({pii_summary})"),
                )
            } else {
                let summary = dlp::summary(&secrets);
                (
                    SECRET_RPC_CODE,
                    format!("secret in tool response ({summary})"),
                )
            };
            return Some((
                code,
                format!("blocked: {what} that could not be masked; {withheld}"),
            ));
        };
        *out = clean;
    }
    if !recorded.is_empty() {
        let summary = dlp::pii_summary(&recorded);
        note(out, "dlp_pii", json!(format!("found {summary}")));
    }
    None
}

/// Run the broker over **stdio** - newline-delimited JSON-RPC on stdin/stdout,
/// for MCP clients that launch a server as a subprocess. Each request is brokered
/// via [`process`] and forwarded to the configured HTTP upstream. Logs must go to
/// stderr (stdout is the protocol channel).
pub async fn run_stdio(state: Arc<BrokerState>) -> std::io::Result<()> {
    run_lines(
        state,
        tokio::io::BufReader::new(tokio::io::stdin()),
        tokio::io::stdout(),
    )
    .await
}

/// The stdio transport over any line source and sink: [`run_stdio`] hands it
/// stdin and stdout, a test hands it bytes in memory.
pub async fn run_lines<R, W>(
    state: Arc<BrokerState>,
    input: R,
    mut stdout: W,
) -> std::io::Result<()>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let mut lines = input.lines();
    // One process is one client, so the broker holds the upstream's session
    // itself (invariant 77): stdio has no header to carry it back and forth.
    let mut session: Option<String> = None;
    let mut protocol_version: Option<String> = None;
    while let Some(line) = lines.next_line().await? {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(line) {
            Ok(req) => {
                let initialize = req.get("method").and_then(Value::as_str) == Some("initialize");
                if initialize {
                    // A new `initialize` opens a new session; the old one is
                    // not sent with it.
                    session = None;
                    protocol_version = None;
                }
                // stdio has no per-message header channel, so the rest of the
                // CallContext is empty here: no agent_id (mcp_drift is
                // skipped, and an ENFORCING Wardryx gate refuses the call
                // outright rather than skipping, see `process`) and no named
                // upstream (the default one is always used).
                let ctx = CallContext {
                    session: session.clone().map(SessionId::Held),
                    protocol_version: protocol_version.clone(),
                    ..CallContext::default()
                };
                let out = process_call(&state, req, &ctx).await;
                if let Some((_, sid)) = out.upstream_session {
                    session = Some(sid);
                }
                if initialize {
                    protocol_version = out.reply["result"]["protocolVersion"]
                        .as_str()
                        .filter(|v| crate::mcpsession::is_valid_id(v))
                        .map(str::to_string);
                }
                if out.notification {
                    // JSON-RPC answers a notification with nothing, so a
                    // refusal of one can only be logged.
                    if !out.reply.is_null() {
                        tracing::warn!(reply = %out.reply, "mcp broker: a notification was not accepted");
                    }
                    continue;
                }
                out.reply
            }
            Err(e) => rpc_error(&Value::Null, -32700, &format!("parse error: {e}")),
        };
        let mut buf = serde_json::to_vec(&resp).unwrap_or_default();
        buf.push(b'\n');
        stdout.write_all(&buf).await?;
        stdout.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Invariant 76: what an upstream answers is read by its content type.

    #[test]
    fn a_json_reply_is_read_as_json_with_or_without_a_content_type() {
        let body = br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
        for ct in ["application/json", "Application/JSON; charset=utf-8", ""] {
            let v = upstream_reply(ct, body, &json!(1)).unwrap();
            assert_eq!(v["result"]["ok"], json!(true), "content type {ct:?}");
        }
    }

    #[test]
    fn an_event_stream_reply_yields_the_response_to_this_request() {
        let body = concat!(
            ": keep-alive\r\n\r\n",
            "event: message\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\r\n\r\n",
            "event: message\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"sampling/createMessage\",\"params\":{}}\r\n\r\n",
            "event: message\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"answer\":42}}\r\n\r\n",
        );
        for ct in ["text/event-stream", "Text/Event-Stream; charset=utf-8"] {
            let v = upstream_reply(ct, body.as_bytes(), &json!(7)).unwrap();
            assert_eq!(v["result"]["answer"], json!(42), "content type {ct:?}");
            assert!(
                v.get("method").is_none(),
                "a server request is not the response: {v}"
            );
        }
    }

    #[test]
    fn an_error_frame_is_a_response_too() {
        let body = "data: {\"jsonrpc\":\"2.0\",\"id\":\"a\",\"error\":{\"code\":-32601,\"message\":\"no\"}}\n\n";
        let v = upstream_reply("text/event-stream", body.as_bytes(), &json!("a")).unwrap();
        assert_eq!(v["error"]["code"], json!(-32601));
    }

    #[test]
    fn a_response_to_another_request_is_not_this_ones() {
        let body = "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n\n";
        let e = upstream_reply("text/event-stream", body.as_bytes(), &json!(1)).unwrap_err();
        assert!(e.contains("no response to request id 1"), "{e}");
    }

    #[test]
    fn hostile_reply_bodies_never_panic() {
        let mut seed: u64 = 0x2026_1005;
        for _ in 0..200 {
            let mut body = Vec::new();
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = (seed >> 33) % 512;
            for _ in 0..len {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                // Bias toward the bytes the SSE grammar and JSON care about.
                let pick = (seed >> 40) as usize;
                let alphabet = b"data: {}\"id:\r\n,[]1\x00\xff\xfe";
                body.push(if pick.is_multiple_of(4) {
                    (seed >> 24) as u8
                } else {
                    alphabet[pick % alphabet.len()]
                });
            }
            for ct in ["text/event-stream", "application/json", ""] {
                let _ = upstream_reply(ct, &body, &json!(1));
            }
        }
    }

    #[test]
    fn a_loopback_bind_says_nothing() {
        for addr in [
            "127.0.0.1:4200",
            "localhost:4200",
            "[::1]:4200",
            "::1:4200",
            "127.0.0.1:0",
            " 127.0.0.1:4200 ",
        ] {
            assert_eq!(
                bind_exposure_warning(addr, false),
                None,
                "the default bind is the normal case and must be silent: {addr:?}"
            );
        }
    }

    #[test]
    fn a_non_loopback_bind_warns() {
        for addr in [
            "0.0.0.0:4200",
            "[::]:4200",
            "192.168.1.5:4200",
            "10.0.0.4:80",
        ] {
            let w = bind_exposure_warning(addr, true)
                .unwrap_or_else(|| panic!("a non-loopback bind must warn: {addr:?}"));
            assert!(
                w.contains("firewall"),
                "the warning must say what to do about it, in the Cloud's voice: {w:?}"
            );
        }
    }

    /// The dangerous combination is not a wide bind, it is a wide bind with
    /// nothing on the door. The warning has to distinguish them, or an
    /// operator who HAS configured keys learns to ignore it.
    #[test]
    fn the_warning_says_whether_anything_authenticates() {
        let unauthenticated =
            bind_exposure_warning("0.0.0.0:4200", false).expect("non-loopback warns");
        assert!(
            unauthenticated.contains("TOKENFUSE_MCP_KEYS"),
            "with no keys configured the warning must name the variable that fixes it: \
             {unauthenticated:?}"
        );
        let authenticated =
            bind_exposure_warning("0.0.0.0:4200", true).expect("non-loopback still warns");
        assert!(
            !authenticated.contains("TOKENFUSE_MCP_KEYS"),
            "with keys configured, telling the operator to configure keys is noise: \
             {authenticated:?}"
        );
    }

    // --- refuse_open_bind ---------------------------------------------
    //
    // The owner decided (2026-08-05 audit, decided 2026-08-06) that a
    // non-loopback bind with no broker authentication must REFUSE to start,
    // not just warn: the warning above was recommended but deliberately not
    // turned into a refusal, because that breaks a running deployment at
    // boot and is a decision, not a fix. It has now been made.

    /// `is_loopback` answers the harder question `bind_exposure_warning`
    /// deliberately does not: a REFUSAL is consequential in both directions
    /// (undercounting loopback breaks a deployment that was never exposed;
    /// overcounting it starts one that is), so it asks the standard library
    /// rather than matching a fixed set of strings. 127.0.0.1 is not the
    /// whole of 127.0.0.0/8, and ::1 is a literal a string match has to
    /// spell out separately from "localhost".
    #[test]
    fn loopback_is_the_standard_librarys_answer_not_a_string_match() {
        for addr in ["127.0.0.1:4200", "127.0.0.2:4200", "127.255.255.255:4200"] {
            assert!(
                is_loopback(addr),
                "the whole of 127.0.0.0/8 is loopback: {addr:?}"
            );
        }
        for addr in ["[::1]:4200", "::1:4200", "localhost:4200", "LOCALHOST:4200"] {
            assert!(is_loopback(addr), "{addr:?} is loopback");
        }
        for addr in [
            "0.0.0.0:4200",
            "[::]:4200",
            "192.168.1.5:4200",
            "10.0.0.4:80",
        ] {
            assert!(
                !is_loopback(addr),
                "{addr:?} is the unspecified address or a LAN address, not loopback"
            );
        }
    }

    #[test]
    fn a_loopback_bind_is_never_refused() {
        for auth_configured in [false, true] {
            for allow_open_bind in [false, true] {
                assert_eq!(
                    refuse_open_bind("127.0.0.1:4200", auth_configured, allow_open_bind),
                    None,
                    "the default bind must start exactly as it does today regardless of \
                     auth_configured={auth_configured} or allow_open_bind={allow_open_bind}"
                );
            }
        }
    }

    /// The decided behaviour: a wide-open bind with nothing on the door
    /// refuses to start, naming the address, the missing configuration, and
    /// the opt-out, so an operator reading the error can act on it without
    /// reading source code.
    #[test]
    fn an_open_bind_with_no_keys_refuses_to_start() {
        let refusal = refuse_open_bind("0.0.0.0:4200", false, false)
            .expect("a non-loopback bind with no auth and no opt-out must refuse to start");
        assert!(
            refusal.contains("0.0.0.0:4200"),
            "the refusal must name the address that was bound: {refusal:?}"
        );
        assert!(
            refusal.contains("TOKENFUSE_MCP_KEYS"),
            "the refusal must name the missing configuration: {refusal:?}"
        );
        assert!(
            refusal.contains("TOKENFUSE_MCP_ALLOW_OPEN_BIND"),
            "the refusal must name the opt-out: {refusal:?}"
        );
    }

    /// The case the existing warning already covers must stay a warning, not
    /// become a refusal: a wide bind WITH credentials configured is a
    /// decision, not a mistake.
    #[test]
    fn configured_auth_avoids_the_refusal_leaving_only_the_warning() {
        assert_eq!(
            refuse_open_bind("0.0.0.0:4200", true, false),
            None,
            "auth configured must not refuse to start"
        );
    }

    /// The explicit opt-out for an operator who genuinely wants an open
    /// bind: TOKENFUSE_MCP_ALLOW_OPEN_BIND lets the broker start anyway.
    #[test]
    fn the_operator_can_opt_out_of_the_refusal() {
        assert_eq!(
            refuse_open_bind("0.0.0.0:4200", false, true),
            None,
            "TOKENFUSE_MCP_ALLOW_OPEN_BIND must let a deliberately open bind start"
        );
    }

    /// Opting out of the refusal is not the same as opting out of the
    /// warning: an operator who has decided to run the broker open still
    /// needs to be told what that means every time the process starts.
    #[test]
    fn opting_out_of_the_refusal_does_not_silence_the_warning() {
        assert_eq!(refuse_open_bind("0.0.0.0:4200", false, true), None);
        let warning = bind_exposure_warning("0.0.0.0:4200", false)
            .expect("the warning still fires once the refusal is opted out of");
        assert!(warning.contains("TOKENFUSE_MCP_KEYS"));
    }

    // --- unscoped_secrets_warning / refuse_unscoped_secrets ---------------
    //
    // Invariant 23 (CLAUDE.md): an unscoped secret is resolvable by any
    // agent, any tool, which is a real risk that must never be silent.
    // `unscoped_secrets_warning` is the always-on visibility;
    // `refuse_unscoped_secrets` is the control beside it, on under the governed
    // profile unless `TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES` says otherwise.

    fn a_vault_with(secrets: &[(&str, &str)]) -> tokenfuse_core::SecretVault {
        let mut vault = tokenfuse_core::SecretVault::new();
        for (name, value) in secrets {
            vault.insert(*name, *value);
        }
        vault
    }

    #[test]
    fn an_empty_vault_warns_about_nothing() {
        assert_eq!(unscoped_secrets_warning(&a_vault_with(&[])), None);
    }

    #[test]
    fn a_fully_scoped_vault_warns_about_nothing() {
        let mut vault = a_vault_with(&[("gh", "ghp_REAL")]);
        vault.set_scope("gh", tokenfuse_core::ScopeRule::agents(["agent-a"]));
        assert_eq!(unscoped_secrets_warning(&vault), None);
    }

    #[test]
    fn an_unscoped_secret_is_named_in_the_warning() {
        let vault = a_vault_with(&[("gh", "ghp_REAL"), ("stripe", "sk_REAL")]);
        let warning = unscoped_secrets_warning(&vault).expect("an unscoped secret must warn");
        assert!(warning.contains("gh"), "{warning:?}");
        assert!(warning.contains("stripe"), "{warning:?}");
        assert!(
            warning.contains("TOKENFUSE_MCP_SECRET_SCOPES"),
            "the warning must name the variable that fixes it: {warning:?}"
        );
    }

    #[test]
    fn require_scopes_off_never_refuses_even_with_unscoped_secrets() {
        let vault = a_vault_with(&[("gh", "ghp_REAL")]);
        assert_eq!(
            refuse_unscoped_secrets(&vault, false),
            None,
            "off must never refuse"
        );
    }

    #[test]
    fn require_scopes_with_an_empty_vault_never_refuses() {
        assert_eq!(
            refuse_unscoped_secrets(&a_vault_with(&[]), true),
            None,
            "nothing configured means nothing to refuse"
        );
    }

    /// The decided behaviour: strict mode with an unscoped secret refuses to
    /// start, naming the secret, the switch that caused it, and how to fix
    /// it, so an operator can act without reading source.
    #[test]
    fn require_scopes_refuses_to_start_when_a_secret_is_unscoped() {
        let vault = a_vault_with(&[("gh", "ghp_REAL")]);
        let refusal = refuse_unscoped_secrets(&vault, true)
            .expect("strict mode with an unscoped secret must refuse to start");
        assert!(refusal.contains("gh"), "{refusal:?}");
        assert!(
            refusal.contains("TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES"),
            "the refusal must name the switch that caused it: {refusal:?}"
        );
        assert!(
            refusal.contains("TOKENFUSE_MCP_SECRET_SCOPES"),
            "the refusal must name how to fix it: {refusal:?}"
        );
    }

    /// The mirror image: every secret scoped means strict mode starts
    /// cleanly, same as if it were never turned on.
    #[test]
    fn require_scopes_starts_cleanly_when_every_secret_is_scoped() {
        let mut vault = a_vault_with(&[("gh", "ghp_REAL")]);
        vault.set_scope("gh", tokenfuse_core::ScopeRule::agents(["agent-a"]));
        assert_eq!(
            refuse_unscoped_secrets(&vault, true),
            None,
            "every secret scoped must start cleanly even under strict mode"
        );
    }
    // --- the proof door's own startup messages -------------------------
    //
    // Invariant 30 (CLAUDE.md). The proof door is a SECOND way to put
    // something on the broker's door, so the two conditions that already
    // decide whether the process may start have to know about it, and the
    // migration state where both doors are open must not be silent.

    /// A proof door is something on the door. Before it existed,
    /// `auth_configured` meant `TOKENFUSE_MCP_KEYS` and nothing else, so an
    /// operator who had configured only the STRONGER credential would have been
    /// refused to start for want of the weaker one.
    #[test]
    fn a_proof_door_counts_as_something_on_the_door() {
        let no_keys = ClientKeys::default();
        let keys = ClientKeys::from_spec("sk-broker-abc:tool-user").expect("a usable spec");
        let no_clients = crate::mcpdoor::ClientRegistry::default();
        // A real document, so this asserts the case that is actually new rather
        // than only the two that already worked.
        let clients = crate::mcpdoor::ClientRegistry::from_spec(
            r#"[{"client_id":"https://release-bot.acme.example/c.json","jwks":{"keys":[
                 {"kty":"EC","crv":"P-256",
                  "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                  "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}}]"#,
            "https://mcp.acme.example",
        )
        .expect("a usable client spec");
        assert!(!something_on_the_door(&no_keys, &no_clients, false));
        assert!(something_on_the_door(&keys, &no_clients, false));
        assert!(
            something_on_the_door(&no_keys, &clients, false),
            "a proof door with no shared secret beside it is still a door"
        );
        assert_eq!(
            refuse_open_bind(
                "0.0.0.0:4200",
                something_on_the_door(&no_keys, &clients, false),
                false
            ),
            None,
            "an operator who configured only the stronger credential must not be refused \
             to start for want of the weaker one"
        );
        // And the refusal follows from it, which is the only reason it matters.
        assert!(refuse_open_bind(
            "0.0.0.0:4200",
            something_on_the_door(&no_keys, &no_clients, false),
            false
        )
        .is_some());
        assert_eq!(
            refuse_open_bind(
                "0.0.0.0:4200",
                something_on_the_door(&keys, &no_clients, false),
                false
            ),
            None
        );
    }

    /// W3-tokenfuse: XAA is a third way to put something on the door, counted
    /// even when neither of the other two is configured, which is what makes
    /// `refuse_open_bind` stop refusing a non-loopback bind whose only door
    /// is XAA.
    #[test]
    fn something_on_the_door_counts_the_xaa_door() {
        let no_keys = ClientKeys::default();
        let no_clients = crate::mcpdoor::ClientRegistry::default();
        assert!(!something_on_the_door(&no_keys, &no_clients, false));
        assert!(
            something_on_the_door(&no_keys, &no_clients, true),
            "XAA alone must count as something on the door"
        );
        assert_eq!(
            refuse_open_bind(
                "0.0.0.0:4200",
                something_on_the_door(&no_keys, &no_clients, true),
                false
            ),
            None,
            "a non-loopback bind whose only door is XAA must not be refused"
        );
    }

    /// Both refusal and warning have to name BOTH ways out, or an operator who
    /// intends to use the proof door is told to configure a shared secret they
    /// have deliberately chosen not to have.
    #[test]
    fn the_open_bind_messages_name_both_ways_to_put_something_on_the_door() {
        let refusal = refuse_open_bind("0.0.0.0:4200", false, false).expect("refuses");
        assert!(refusal.contains("TOKENFUSE_MCP_KEYS"), "{refusal:?}");
        assert!(refusal.contains("TOKENFUSE_MCP_CLIENT_IDS"), "{refusal:?}");
        let warning = bind_exposure_warning("0.0.0.0:4200", false).expect("warns");
        assert!(warning.contains("TOKENFUSE_MCP_KEYS"), "{warning:?}");
        assert!(warning.contains("TOKENFUSE_MCP_CLIENT_IDS"), "{warning:?}");
    }

    /// With both doors configured, a captured `x-fuse-key` header still opens
    /// this broker. That is the migration state and it is a real posture; what
    /// it must not be is silent, because an operator who has just added a proof
    /// door will otherwise believe the bearer one is gone.
    #[test]
    fn both_doors_configured_says_out_loud_that_the_bearer_one_is_still_open() {
        let w = bearer_door_still_open_warning(true, true, false)
            .expect("both doors open must be said out loud");
        assert!(w.contains("TOKENFUSE_MCP_REQUIRE_PROOF"), "{w:?}");
    }

    #[test]
    fn one_door_alone_or_a_closed_bearer_door_warns_about_nothing() {
        for (keys, clients, require_proof) in [
            (true, false, false),  // bearer only: the world before this existed
            (false, true, false),  // proof only: nothing weaker is open
            (false, false, false), // nothing configured at all
            (true, true, true),    // both configured, bearer closed by the switch
        ] {
            assert_eq!(
                bearer_door_still_open_warning(keys, clients, require_proof),
                None,
                "keys={keys} clients={clients} require_proof={require_proof}"
            );
        }
    }

    /// `TOKENFUSE_MCP_REQUIRE_PROOF=1` with no client documents configured is a
    /// broker nothing can ever get into. Refusing to start says so at the
    /// moment the operator can fix it, rather than at the first refused call.
    #[test]
    fn requiring_a_proof_with_no_clients_configured_refuses_to_start() {
        let refusal =
            refuse_proof_with_no_clients(false, true).expect("a door nobody can open must refuse");
        assert!(refusal.contains("TOKENFUSE_MCP_CLIENT_IDS"), "{refusal:?}");
        assert!(
            refusal.contains("TOKENFUSE_MCP_REQUIRE_PROOF"),
            "{refusal:?}"
        );
    }

    #[test]
    fn requiring_a_proof_with_clients_configured_starts_cleanly() {
        assert_eq!(refuse_proof_with_no_clients(true, true), None);
        assert_eq!(
            refuse_proof_with_no_clients(false, false),
            None,
            "the default asks for nothing and refuses nothing"
        );
    }

    /// The broker's own gateway key comes from a file: unset is no key, a
    /// file is its first line trimmed, and a file that cannot be read or holds
    /// nothing refuses with the variable and the path and never the key.
    fn upstreams() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("scopyx".to_string(), "http://scopyx:4300".to_string()),
            ("archive".to_string(), "http://archive:4390/mcp".to_string()),
        ])
    }

    #[test]
    fn with_no_classification_nothing_is_classified() {
        for spec in [None, Some(""), Some("   ")] {
            assert_eq!(
                upstream_labels_from(spec, "http://d:1", &upstreams()),
                Ok(UpstreamLabels::new()),
                "{spec:?}"
            );
        }
    }

    #[test]
    fn a_classification_is_held_by_the_server_and_not_by_the_name() {
        let held = upstream_labels_from(
            Some("scopyx=web|file, archive=internal"),
            "http://d:1",
            &upstreams(),
        )
        .expect("a usable spec");
        let scopyx = &held[&upstream_key("http://scopyx:4300")];
        assert_eq!(scopyx.name, "scopyx");
        assert_eq!(scopyx.labels, vec!["file", "web"]);
        assert!(held.contains_key(&upstream_key("http://scopyx:4300/")));
        assert_eq!(
            held[&upstream_key("http://archive:4390/mcp")].labels,
            vec!["internal"]
        );

        // Two names for one server are one classification, and it carries both.
        let mut aliased = upstreams();
        aliased.insert("web".to_string(), "http://scopyx:4300/".to_string());
        let one =
            upstream_labels_from(Some("scopyx=web,web=file"), "http://d:1", &aliased).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(
            one.values().next().unwrap().labels,
            vec!["file", "web"],
            "the union, because a call may take either name"
        );
    }

    #[test]
    fn the_default_upstream_is_classified_by_its_reserved_name() {
        let held = upstream_labels_from(Some("default=web"), "http://d:1", &upstreams()).unwrap();
        assert_eq!(held[&upstream_key("http://d:1")].name, "default");

        // A named upstream called `default` is the one the operator wrote down.
        let mut named = upstreams();
        named.insert("default".to_string(), "http://other:2".to_string());
        let held = upstream_labels_from(Some("default=web"), "http://d:1", &named).unwrap();
        assert!(held.contains_key(&upstream_key("http://other:2")));
        assert!(!held.contains_key(&upstream_key("http://d:1")));
    }

    #[test]
    fn one_bad_entry_refuses_the_whole_classification() {
        for (spec, names) in [
            ("scopyx=web,nosuch=web", "nosuch"),
            ("scopyx=web,archive", "archive"),
            ("scopyx=web,archive=", "archive"),
            ("scopyx=||", "scopyx"),
            ("=web", "\"\""),
        ] {
            let refusal =
                upstream_labels_from(Some(spec), "http://d:1", &upstreams()).expect_err(spec);
            assert!(refusal.contains(UPSTREAM_LABELS_VAR), "{spec}: {refusal}");
            assert!(refusal.contains(names), "{spec}: {refusal}");
        }
    }

    #[test]
    fn a_classification_with_no_gateway_is_refused_and_an_empty_one_never_is() {
        let held = upstream_labels_from(Some("scopyx=web"), "http://d:1", &upstreams()).unwrap();
        for gateway in [None, Some(""), Some("  ")] {
            let refusal = refuse_labels_without_a_gateway(&held, gateway).expect("refused");
            assert!(refusal.contains(UPSTREAM_LABELS_VAR), "{refusal}");
            assert!(refusal.contains("TOKENFUSE_MCP_TAINT_GATEWAY"), "{refusal}");
        }
        assert_eq!(
            refuse_labels_without_a_gateway(&held, Some("http://g:1")),
            None
        );
        assert_eq!(
            refuse_labels_without_a_gateway(&UpstreamLabels::new(), None),
            None
        );
    }

    #[test]
    fn a_hostile_classification_never_panics_and_never_half_applies() {
        // 200 seeded values built from the bytes the grammar cares about. Each is
        // refused whole or read whole: an entry the expected parse below calls bad
        // must never leave the others standing.
        let mut seed: u64 = 0x1ab3_1104_2026_0001;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let alphabet = [
            "scopyx", "archive", "default", "nosuch", "=", "|", ",", " ", "web", "",
        ];
        for case in 0..200 {
            let spec: String = (0..(next() % 9))
                .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                .collect();
            let got = upstream_labels_from(Some(&spec), "http://d:1", &upstreams());
            let bad_entry = spec
                .split(',')
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .any(|e| match e.split_once('=') {
                    None => true,
                    Some((name, labels)) => {
                        !["scopyx", "archive", "default"].contains(&name.trim())
                            || labels.split('|').all(|l| l.trim().is_empty())
                    }
                });
            assert_eq!(got.is_err(), bad_entry, "case {case}: {spec:?}");
        }
    }

    #[test]
    fn the_brokers_own_gateway_key_is_read_from_a_file_and_never_named() {
        assert_eq!(taint_gateway_key_from(None, |_| unreachable!()), Ok(None));
        assert_eq!(
            taint_gateway_key_from(Some("  "), |_| unreachable!()),
            Ok(None)
        );
        assert_eq!(
            taint_gateway_key_from(Some("/k"), |_| Ok("  sk-broker-1  \nrest\n".to_string())),
            Ok(Some("sk-broker-1".to_string()))
        );
        let empty = taint_gateway_key_from(Some("/k"), |_| Ok("\n".to_string())).unwrap_err();
        assert!(
            empty.contains("TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE"),
            "{empty}"
        );
        let gone = taint_gateway_key_from(Some("/nope"), |_| {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "gone"))
        })
        .unwrap_err();
        assert!(gone.contains("/nope"), "{gone}");
    }

    /// Invariant 129: agent tokens on and a taint gateway named, with no key of
    /// the broker's own to relay a token with, is refused in either mode, and
    /// the refusal names the variable that fixes it and never a key. Every other
    /// combination starts as it did.
    #[test]
    fn agent_tokens_and_a_taint_gateway_need_the_brokers_own_key() {
        use crate::agenttoken::{AgentTokens, Mode};
        let on = |mode| -> crate::agenttoken::Tokens { Some(Arc::new(AgentTokens::new(mode))) };
        let gateway = Some("http://127.0.0.1:4100");
        for mode in [Mode::Accept, Mode::Require] {
            let refusal = refuse_agent_tokens_without_relay_key(&on(mode), gateway, None)
                .unwrap_or_else(|| panic!("{mode:?} with a taint gateway and no key must refuse"));
            for name in [
                "TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE",
                "TOKENFUSE_MCP_TAINT_GATEWAY",
                "TOKENFUSE_AGENT_TOKENS",
                mode.as_str(),
            ] {
                assert!(refusal.contains(name), "{mode:?}: {refusal}");
            }
            assert_eq!(
                refuse_agent_tokens_without_relay_key(&on(mode), gateway, Some("sk-broker-1")),
                None,
                "{mode:?} with the broker's own key starts"
            );
            assert_eq!(
                refuse_agent_tokens_without_relay_key(&on(mode), None, None),
                None,
                "{mode:?} with no taint gateway has nothing to relay to"
            );
            assert_eq!(
                refuse_agent_tokens_without_relay_key(&on(mode), Some("  "), None),
                None,
                "{mode:?}: a blank gateway is no gateway, as main.rs reads it"
            );
        }
        assert_eq!(
            refuse_agent_tokens_without_relay_key(&None, gateway, None),
            None,
            "agent tokens off: a taint gateway asked with the caller's own key, as before"
        );
    }

    // --- tokenfuse#364: TOKENFUSE_MCP_UPSTREAM_CREDENTIALS ---------------------

    fn named() -> BTreeMap<String, String> {
        [("tickets".to_string(), "http://tickets:9000".to_string())]
            .into_iter()
            .collect()
    }

    fn read_ok(p: &str) -> std::io::Result<String> {
        match p {
            "/a" => Ok("tok-a\n".to_string()),
            "/t" => Ok("  tok-t  \nsecond line ignored\n".to_string()),
            "/empty" => Ok("\n".to_string()),
            "/bad" => Ok("tok\u{7}bell".to_string()),
            "/huge" => Ok("x".repeat(UPSTREAM_CREDENTIAL_CAP_BYTES + 1)),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such file",
            )),
        }
    }

    #[test]
    fn unset_or_blank_credentials_send_nothing() {
        for spec in [None, Some(""), Some("  ")] {
            assert!(
                upstream_credentials_from(spec, "http://d", &named(), read_ok)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn each_upstream_gets_its_own_bearer_token_keyed_by_server() {
        let c = upstream_credentials_from(
            Some("default=/a, tickets=/t"),
            "http://d",
            &named(),
            read_ok,
        )
        .unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(
            c[&upstream_key("http://d")].to_str().unwrap(),
            "Bearer tok-a"
        );
        assert_eq!(
            c[&upstream_key("http://tickets:9000/")].to_str().unwrap(),
            "Bearer tok-t"
        );
        assert!(
            c.values().all(|v| v.is_sensitive()),
            "never printed by Debug"
        );
    }

    #[test]
    fn one_bad_entry_refuses_the_whole_value_and_never_names_the_token() {
        let cases = [
            ("tickets", "is not name=/path/to/file"),
            ("tickets=", "names no file"),
            ("ghost=/a", "names no configured upstream"),
            ("tickets=/t,tickets=/a", "is named twice"),
            ("tickets=/missing", "cannot be read"),
            ("tickets=/empty", "holds no token"),
            ("tickets=/bad", "is not a valid header value"),
            ("tickets=/huge", "is over"),
        ];
        for (spec, why) in cases {
            let err = upstream_credentials_from(Some(spec), "http://d", &named(), read_ok)
                .expect_err(spec);
            assert!(err.contains(UPSTREAM_CREDENTIALS_VAR), "{spec}: {err}");
            assert!(err.contains(why), "{spec}: {err}");
            assert!(
                !err.contains("tok-"),
                "{spec}: the token is never named: {err}"
            );
        }
    }

    #[test]
    fn two_names_for_one_server_are_one_credential_and_refused_twice() {
        let named: BTreeMap<String, String> = [("same".to_string(), "http://d/".to_string())]
            .into_iter()
            .collect();
        let err =
            upstream_credentials_from(Some("default=/a,same=/t"), "http://d", &named, read_ok)
                .unwrap_err();
        assert!(err.contains("same server"), "{err}");
    }

    /// Reading a stream piece by piece and stopping at the answer gives the answer the
    /// whole stream gives, wherever the pieces are cut and whichever line end it uses.
    #[test]
    fn the_answer_found_piece_by_piece_is_the_one_the_whole_stream_holds() {
        const SSE: &str = "text/event-stream";
        let id = json!(7);
        let answer = r#"{"jsonrpc":"2.0","id":7,"result":{"n":1}}"#;
        let late = r#"{"jsonrpc":"2.0","id":7,"result":{"n":2}}"#;
        let ping = r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#;
        let (first_half, second_half) = answer.split_at(answer.find(",\"id").unwrap() + 1);
        let streams = [
            format!("data: {answer}\n\ndata: {late}\n\n"),
            format!("\n\n: hi\n\n\nevent: message\ndata: {ping}\n\nid: 1\ndata: {answer}\n\n"),
            format!("data: {first_half}\ndata: {second_half}\n\ndata: {late}\n\n"),
            format!("data: {ping}\n \ndata: x\n\ndata:{answer}\n\n"),
        ];
        for stream in &streams {
            for end in ["\n", "\r\n", "\r"] {
                let bytes = stream.replace('\n', end).into_bytes();
                let whole = upstream_reply(SSE, &bytes, &id).expect("an answer");
                for cut in 0..=bytes.len() {
                    let mut events = EventEnds::new();
                    let mut event = Vec::new();
                    let mut found = None;
                    for mut piece in [&bytes[..cut], &bytes[cut..]] {
                        while let Some(end) = events.end_in(piece) {
                            event.extend_from_slice(&piece[..end]);
                            let reply = upstream_reply(SSE, &event, &id).ok();
                            found = found.or(reply);
                            event.clear();
                            piece = &piece[end..];
                        }
                        event.extend_from_slice(piece);
                    }
                    assert_eq!(
                        found.as_ref(),
                        Some(&whole),
                        "{end:?} cut at {cut}: {stream}"
                    );
                }
            }
        }
        // An event that has not ended is not an answer yet.
        let open = format!("data: {answer}\n");
        assert_eq!(EventEnds::new().end_in(open.as_bytes()), None);
    }
}
