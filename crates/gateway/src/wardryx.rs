//! Wardryx enforcement hook: a PEP (Policy Enforcement Point) for the
//! Wardryx service, a PDP (Policy Decision Point).
//!
//! TokenFuse's gateway is already the one hot-path interception point
//! between an agent and the LLM provider (ADR-4: enforcement happens before
//! forwarding). This module lets it enforce decisions Wardryx makes: before
//! a request is forwarded, the gateway asks "should this specific agent
//! action happen right now" and blocks or holds accordingly.
//!
//! This is DEFENSIVE, not offensive. It can only block or hold an
//! operator's own in-flight agent action; it never performs an action on
//! anyone's behalf.
//!
//! Wired into `proxy::messages` immediately after the custom WASM policy
//! block and before the budget `reserve()` gate (see that function for the
//! exact insertion point). `Off` (the default, and whatever
//! `TOKENFUSE_WARDRYX_URL` unset forces) is a true no-op: no allocation, no
//! network call.
//!
//! Modes:
//! - `off` (default): the hook never runs.
//! - `shadow`: always consults the PDP (subject to the cache) and reports
//!   the decision via the `x-fuse-wardryx` response header, but never blocks.
//! - `enforce`: a `deny`/`hold` decision short-circuits the request with an
//!   HTTP 403.
//!
//! `FailMode` governs what happens when the PDP can't be reached in time, or
//! answers without a verdict (a status outside 2xx): `open` treats an outage
//! as `allow`, `closed` as `deny`. It only changes which decision is
//! synthesized; the mode above still decides whether that decision can
//! actually block. Unset, it is `closed` under `enforce` and `open` otherwise
//! (invariant 117, `defaults::wardryx_failmode_from`).
//!
//! A short-TTL in-memory cache keyed by `(agent_id, sorted tool-set hash,
//! attestation_method)` skips the network round trip on repeat calls in a hot
//! loop. It is a
//! simple time-based cache, not a policy_version-aware invalidation scheme;
//! a poller that proactively drops cache entries on a policy_version change
//! is a documented future enhancement, not required for this wave. `hold`
//! decisions are never cached, since a cached one would let a caller replay
//! a stale `approval_id`.
//!
//! The cache key is coarser than the full `DecideContext`: it never varies
//! by `est_cost_usd`, `steps`, or `domains`. That used to be a real gap -- a
//! cache hit inside the TTL window could reuse a decision made against an
//! earlier value of all three, so a burst of calls faster than the TTL
//! (default 3s) could reuse an `allow` cached before a step count crossed a
//! policy's `max_steps`, before a domain left `allow_domains`, or before a
//! cost crossed `require_human_above_usd`, quietly bypassing all three caps
//! for the rest of the window. This is now resolved: every `/v1/decide`
//! response carries a `cacheable` flag (see `DecideWireResponse`), computed
//! by Wardryx from the matched policy set, not guessed at here. `cacheable`
//! is `true` only when the decision is a pure function of `(agent_id,
//! tool_names)` -- no matched policy sets `max_steps`, `allow_domains`, or
//! `require_human_above_usd` -- and `false` whenever a matched policy
//! depends on per-request state that can differ on the very next call, even
//! if the specific rule that produced this decision was something else
//! entirely (a `deny_tool` hit, say). `Cache::put` only ever stores a
//! `cacheable: true` decision; a `false` one is always re-decided against
//! Wardryx, so a request-specific rule can no longer be bypassed by a stale
//! hit within the TTL. A response that omits `cacheable` (an older Wardryx
//! that predates this field) defaults to `false`, the fail-safe reading:
//! never assume a decision is reusable unless the PDP says so. What remains
//! coarse is the *cacheable* case: a `deny_tool`/`deny_if_unattested`-only
//! decision is keyed on `(agent_id, tool-set hash, attestation_method)` --
//! attestation is in the key so a `deny_if_unattested` verdict never leaks
//! across attestation states -- so a policy
//! edit that changes one of those can take up to the TTL to be reflected,
//! same as the policy_version note above; lower
//! `TOKENFUSE_WARDRYX_CACHE_TTL_MS` (0 disables reuse entirely) if that
//! window matters more than the round-trip savings.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default per-call timeout when `TOKENFUSE_WARDRYX_TIMEOUT_MS` is unset: the
/// model path's deadline. A model call is latency-critical, so it stays short.
const DEFAULT_TIMEOUT_MS: u64 = 50;

/// The tool path's deadline when neither `TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS`
/// nor `TOKENFUSE_WARDRYX_TIMEOUT_MS` is set (invariant 74). Until 2026-10-12
/// the tool path took the model path's 50 ms here, and a deny that took longer
/// (the ordinary case behind a typed-signal proxy, which waits up to 150 ms
/// for its model) arrived after the broker had given up, so the default
/// failmode, open, let the denied call through. A tool call is not
/// latency-critical the way a model call is, and 1000 ms clears the proxy's
/// default and wardryx behind it with room to spare.
const DEFAULT_TOOL_TIMEOUT_MS: u64 = 1_000;

/// The tool path's timeout in milliseconds, by precedence:
/// `TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS` when it is a positive integer; else the
/// shared `TOKENFUSE_WARDRYX_TIMEOUT_MS` when the operator set one this
/// process reads (`shared_ms`, `None` when it is unset or does not parse, as
/// the model path reads it); else [`DEFAULT_TOOL_TIMEOUT_MS`]. An explicit
/// shared value still governs both paths, as it always has. Unset or blank is
/// silently the fallback, which is the point of a default; a value that is set
/// and unusable (not an integer, negative, or zero, a budget under which every
/// call would fall back) is the fallback too, with one warn line naming it,
/// rather than a guess in either direction.
fn tool_timeout_ms_from(raw: Option<&str>, shared_ms: Option<u64>) -> u64 {
    let fallback = shared_ms.unwrap_or(DEFAULT_TOOL_TIMEOUT_MS);
    let Some(text) = raw.map(str::trim).filter(|t| !t.is_empty()) else {
        return fallback;
    };
    match text.parse::<u64>() {
        Ok(ms) if ms > 0 => ms,
        _ => {
            let source = if shared_ms.is_some() {
                "the shared TOKENFUSE_WARDRYX_TIMEOUT_MS"
            } else {
                "its own default"
            };
            tracing::warn!(
                value = %quoted(text),
                fallback_ms = fallback,
                "TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS is not a positive integer number of \
                 milliseconds; the tool path uses {source}"
            );
            fallback
        }
    }
}

/// Wall clock in epoch millis, for stamping verdicts. The cache above uses
/// `Instant` because it only measures elapsed time; a verdict has to be
/// comparable against a window an operator asks about from outside.
fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Default decision-cache TTL when `TOKENFUSE_WARDRYX_CACHE_TTL_MS` is unset.
const DEFAULT_CACHE_TTL_MS: u64 = 3_000;

/// Operating mode, mirroring the off/shadow/enforce convention already used
/// by `TOKENFUSE_FIREWALL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WardryxMode {
    #[default]
    Off,
    Shadow,
    Enforce,
}

/// What to do when no verdict comes back before this call's deadline: the
/// PDP can't be reached (timeout or transport error), or it answers with a
/// status outside 2xx (`WardryxError::Refused`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FailMode {
    /// Treat an unreachable PDP as `allow`: the request proceeds.
    #[default]
    Open,
    /// Treat an unreachable PDP as `deny`: the request is blocked.
    Closed,
}

/// One decision from the PDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WardryxDecision {
    Allow,
    Deny,
    Hold,
}

impl WardryxDecision {
    fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "allow" => Some(WardryxDecision::Allow),
            "deny" => Some(WardryxDecision::Deny),
            "hold" => Some(WardryxDecision::Hold),
            _ => None,
        }
    }

    /// The `x-fuse-wardryx` response header value for this decision (used
    /// both bare, in enforce mode, and as the `would-<decision>` suffix in
    /// shadow mode).
    pub fn as_wire_str(&self) -> &'static str {
        match self {
            WardryxDecision::Allow => "allow",
            WardryxDecision::Deny => "deny",
            WardryxDecision::Hold => "hold",
        }
    }
}

/// What the PDP has actually ANSWERED, since this process started.
///
/// Configuration says a policy plane should be consulted. This says one was,
/// and what it said. The 2026-08-04 cloud range found the gap between those two
/// sentences to be the critical one: the deployment check for "the policy plane
/// is on the data path" read environment variables, so a deployment whose PDP
/// answered nothing at all passed it, and the same run showed that happening by
/// accident rather than by malice.
///
/// Three things about the shape are load-bearing.
///
/// **`unreachable` is not a verdict.** Under `failmode=open` an unreachable PDP
/// yields a synthesized `allow`, which is exactly the state this report exists
/// to distinguish from a governed one. Counting it as an allow would rebuild
/// the fault inside the check meant to catch it.
///
/// **A cache hit is not counted either.** It is a real verdict, but it was
/// counted when it came off the wire, and the cache TTL is measured in seconds.
/// Counting hits would let one wire call answer for a window of any length.
///
/// **Totals are since startup and the timestamps carry the window.** A count
/// with no clock cannot answer "in the last period", and a restarted gateway
/// honestly reports that it has seen nothing yet rather than inheriting a
/// predecessor's evidence.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Verdicts {
    pub allow: u64,
    pub deny: u64,
    pub hold: u64,
    /// Outcomes this gateway synthesized because no verdict came back: the
    /// PDP could not be reached, or it answered with a status outside 2xx
    /// (`WardryxError::Refused`, a wrong key or a question it refused). The
    /// name predates the second case and is on the wire of
    /// `/v1/policy-plane`, so it stays. Not verdicts, deliberately kept beside
    /// them: a plane that is failing open looks identical to a healthy one
    /// from every other angle.
    pub unreachable_fallbacks: u64,
    /// Epoch millis of the last of each, `0` for never.
    pub last_allow_millis: i64,
    pub last_deny_millis: i64,
    pub last_hold_millis: i64,
    pub last_unreachable_millis: i64,
}

/// How long a caller refused because the policy plane is away is told to wait
/// (invariant 196): about what a restart of it takes.
pub const AWAY_RETRY_AFTER_SECS: u64 = 5;

/// The full result of a `decide` call: what to do, plus everything a block
/// response needs in order to explain itself to the caller.
#[derive(Debug, Clone)]
pub struct WardryxOutcome {
    pub decision: WardryxDecision,
    pub policy_version: Option<String>,
    pub reason: Option<String>,
    /// Set only on `hold`: the id the caller references, via
    /// `x-fuse-approval-token` once approved, to resubmit the request.
    pub approval_id: Option<String>,
    /// This outcome was SYNTHESIZED because no verdict came back, and no
    /// policy engine produced it: the PDP could not be reached, its answer
    /// could not be read, or it answered with a status outside 2xx
    /// (`WardryxError::Refused`). The name predates the last case and is kept,
    /// because what `proxy` and `mcpbroker` key on is "no policy decided
    /// this", which is true of all three; `reason` says which.
    ///
    /// A field rather than a caller parsing `reason` for the word
    /// "unreachable": the reason is an operator-facing string that exists to
    /// be read, and a control-flow decision keyed on its wording breaks
    /// silently the first time somebody improves the sentence.
    ///
    /// It is here because the fallback is invisible from every other angle.
    /// `Verdicts` already counts it (`unreachable_fallbacks`), and that
    /// counter is what `/v1/policy-plane` reports, but a count is a number in
    /// a process that restarts; nothing on the shared bus said the plane had
    /// been down at all, so a call that nobody governed was recorded as a
    /// call that policy allowed.
    pub unreachable: bool,
    /// The reason there was no verdict is one that passes by itself, so the same
    /// call may be tried again (invariant 196): the plane could not be reached, did
    /// not answer in time, or answered that it cannot answer now (5xx, 408, 429).
    /// Never true of a verdict, nor of an answer that would be the same next time,
    /// a wrong key (401) or a decision this gateway cannot read.
    pub may_pass: bool,
    /// Whether resubmission requires `x-fuse-approval-token`. Defaults to
    /// `true` (the safer assumption) when the PDP response omits it.
    pub approval_token_required: bool,
    /// The policy plane said `approval_delivery: "retry"` on a hold of a tool
    /// call: once a person grants it, the same call repeated with no approval
    /// token is allowed, once. Every other answer, an older plane's included,
    /// reads false, which is "present the token" (invariant 179). Never set
    /// for a model call: that path can promise no repeat.
    pub retry_same_call: bool,
}

/// Everything `Wardryx::decide` needs: the caller (`proxy::messages`)
/// gathers this up front from request context already in scope at the
/// insertion point, so `decide` itself stays a single, easy-to-read call.
pub struct DecideContext {
    pub agent_id: String,
    pub run_id: String,
    pub on_behalf_of: Vec<String>,
    pub tool_names: Vec<String>,
    /// The run's accumulated step count *before* this action, i.e.
    /// `snapshot.steps` at the insertion point: how many prior actions on
    /// this run have already been reserved. Checked by Wardryx against a
    /// matched policy's `max_steps`; once this reaches or exceeds that cap,
    /// Wardryx denies. Zero for a run's first action.
    pub steps: u32,
    /// Best-effort domains this action's declared tools reference (see
    /// `proxy::referenced_domains`). Empty for a plain LLM call with no
    /// URL-bearing tools, which Wardryx treats as "nothing declared to
    /// restrict," never as a denial.
    pub domains: Vec<String>,
    pub model: String,
    pub est_cost_usd: f64,
    /// The agent-passport 4.3 attestation method, derived by the caller of
    /// `decide` from the door that authenticated the request
    /// ([`crate::attestation`], invariant 116), never from a request header.
    pub attestation_method: Option<String>,
    /// How the door knew the agent, in wardryx's words (`agent-token`,
    /// `client-key`, `none`), set by the caller of `decide` from the door that
    /// admitted the request ([`crate::agenttoken`]) and never from a header.
    /// `None` sends nothing, which wardryx reads as `none`.
    ///
    /// Part of the decision cache key, as `attestation_method` is: a verdict
    /// reached on an agent token must not answer a static-key call for the same
    /// agent and tools inside the TTL.
    pub identity_source: Option<String>,
    /// The agent's own token, exactly as presented, when an agent token admitted
    /// this call (invariant 140). Sent to the policy plane as `agent_token` and
    /// never for a call a static key admitted. Its DPoP proof travels in
    /// `agent_dpop_proof`, beside it.
    pub agent_token: Option<String>,
    /// The agent's DPoP proof for this call, exactly as presented (invariant 140).
    pub agent_dpop_proof: Option<String>,
    /// Whether THIS gateway verified a delegation token for this request, per
    /// agent-passport SPEC 5.2, and took `on_behalf_of` from it.
    ///
    /// False is the honest default and says "nobody proved this", which is a
    /// different statement from saying nothing. It is set by
    /// [`crate::chainproof::resolve`] and by nothing else: no header sets it,
    /// because a caller that could assert it would be asserting the very thing
    /// the field exists to establish.
    pub chain_proven: bool,
    pub approval_token: Option<String>,
    /// The concrete tool call this decision is about, when there is one: the
    /// MCP broker sets it on every `tools/call`, the LLM path never does (a
    /// model call has only OFFERED tools, no call has been chosen yet, so
    /// there is nothing to put here and the field stays `None`). It is also
    /// what picks the per-call timeout, see [`Wardryx::with_tool_timeout`].
    pub tool_call: Option<ToolCall>,
}

/// The most serialized bytes of a call's `arguments` the PDP is sent: 12 KiB.
/// Equal to Wardryx's own `MaxToolArgumentsBytes` (`internal/pdp/signal.go`,
/// `12 << 10`), which answers 400 to anything larger. The two must stay equal:
/// a larger value here sends arguments the policy plane refuses, and a call it
/// refuses gets no verdict at all, so the failmode decides it (invariant 100).
/// Above the cap the object is sent WITHOUT `arguments` and with
/// `arguments_truncated: true`, never with a cut-off copy of them.
pub const TOOL_CALL_ARGUMENTS_CAP_BYTES: usize = 12 * 1024;

/// A pending tool call as the policy plane is asked about it.
///
/// `arguments` is `params.arguments` of the JSON-RPC call exactly as the agent
/// sent it, which for the MCP broker means BEFORE any `{{secret:NAME}}` handle
/// is replaced: the PDP sees the handle text and the secret value never leaves
/// the broker toward it. The size cap exists so a hostile or merely huge
/// argument object cannot make every decide request a megabyte.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCall {
    /// The tool name (`params.name`).
    pub name: String,
    /// The arguments as sent, or `None` when the call carried none or when
    /// they are over [`TOOL_CALL_ARGUMENTS_CAP_BYTES`] (then
    /// `arguments_truncated` says which).
    pub arguments: Option<serde_json::Value>,
    /// True only when arguments existed and were left out for their size. The
    /// PDP can tell "no arguments" from "arguments it was not shown".
    pub arguments_truncated: bool,
    /// The upstream MCP server this call is routed to.
    pub target: String,
}

impl ToolCall {
    /// Builds the call as the PDP will be shown it: `arguments` kept when their
    /// compact JSON is at most [`TOOL_CALL_ARGUMENTS_CAP_BYTES`], otherwise
    /// dropped whole with `arguments_truncated` set. Whole or not at all: a
    /// prefix of a JSON document is not a document, and a policy reading half
    /// of an object would be deciding on something the agent never sent.
    ///
    /// Bounded work however hostile the value: the size is counted by a writer
    /// that stops accepting bytes at the cap, so nothing here allocates the
    /// serialized form of a huge object, and a value that cannot be serialized
    /// at all is treated as over the cap rather than as an error to unwrap.
    pub fn new(name: &str, arguments: Option<&serde_json::Value>, target: &str) -> Self {
        let (arguments, arguments_truncated) = match arguments {
            None => (None, false),
            Some(a) if fits_the_cap(a) => (Some(a.clone()), false),
            Some(_) => (None, true),
        };
        ToolCall {
            name: name.to_string(),
            arguments,
            arguments_truncated,
            target: target.to_string(),
        }
    }
}

/// Whether `value`'s compact JSON is within [`TOOL_CALL_ARGUMENTS_CAP_BYTES`].
fn fits_the_cap(value: &serde_json::Value) -> bool {
    struct Counting(usize);
    impl std::io::Write for Counting {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            if self.0 > TOOL_CALL_ARGUMENTS_CAP_BYTES {
                // Stops serde_json at the first byte past the cap.
                return Err(std::io::Error::other("over the cap"));
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Counting(0), value).is_ok()
}

#[derive(Debug, Serialize)]
struct ToolCallWire<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    arguments: Option<&'a serde_json::Value>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    arguments_truncated: bool,
    target: &'a str,
}

#[derive(Debug, Serialize)]
struct DecideWireRequest<'a> {
    agent_id: &'a str,
    run_id: &'a str,
    on_behalf_of: &'a [String],
    tool_names: &'a [String],
    domains: &'a [String],
    steps: u32,
    model: &'a str,
    est_cost_usd: f64,
    attestation_method: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity_source: Option<&'a str>,
    /// The agent's own token as presented, for a call an agent token admitted
    /// (invariant 140). Absent otherwise, so a static-key body is unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_token: Option<&'a str>,
    /// The agent's DPoP proof for the same call, exactly as presented, sent beside
    /// `agent_token` and absent with it (invariant 140).
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_dpop_proof: Option<&'a str>,
    approval_token: Option<&'a str>,
    chain_proven: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_call: Option<ToolCallWire<'a>>,
}

#[derive(Debug, Deserialize)]
struct DecideWireResponse {
    decision: String,
    #[serde(default)]
    policy_version: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default)]
    approval_token_required: Option<bool>,
    /// Whether this decision is safe to store and later serve again for
    /// another request against the same `(agent_id, tool_names)`, per
    /// Wardryx's `/v1/decide` contract. Defaults to `false` -- the
    /// fail-safe reading -- when the response omits it, so an older PDP
    /// that predates this field is never assumed cacheable by silence.
    #[serde(default)]
    cacheable: bool,
    /// How a grant of this hold reaches the call, `retry` or `token`
    /// (wardryx's `approval_delivery`). Read as a loose value on purpose: an
    /// answer whose member is some other type must stay the hold it is, not
    /// become a decode error the failmode decides.
    #[serde(default)]
    approval_delivery: Option<serde_json::Value>,
}

#[derive(Debug, thiserror::Error)]
enum WardryxError {
    #[error("wardryx request failed: {0}")]
    Transport(String),
    #[error("wardryx response was not valid JSON: {0}")]
    Decode(String),
    #[error("wardryx returned an unrecognized decision: {0}")]
    UnknownDecision(String),
    /// A 404 on `/v1/filter-tools`, its own error kind, distinct from every
    /// other failure: it means this wardryx predates the route rather than
    /// that the route is temporarily broken, and shadow tool pruning has no
    /// use for retrying it.
    #[error(
        "this wardryx has no /v1/filter-tools route (it predates it); shadow pruning measures nothing"
    )]
    FilterRouteNotFound,
    /// A 404 on the withdraw route that is not wardryx's own word about the
    /// approval: this wardryx predates the route (2.8.0).
    #[error("this wardryx has no withdraw route (it predates 2.8.0)")]
    WithdrawRouteNotFound,
    /// This wardryx verifies agent tokens, and there only an agent that was admitted by
    /// one withdraws. This call carried none.
    #[error(
        "this wardryx takes a withdrawal only with the agent's own token, and the call had none"
    )]
    WithdrawNeedsAgentToken,
    /// The PDP ANSWERED, with a status outside 2xx: wardryx refusing the call
    /// (400 for a question with no subject, 401 for a wrong key) or failing
    /// to decide it (5xx), or something in front of it answering instead.
    /// Checked before the body is decoded, because a refusal's body is an
    /// error message and reading it as a decision reports the refusal as bad
    /// JSON, which sends an operator to look at a parser when the PDP told
    /// them what was wrong. `detail` is wardryx's own `{"error": ...}` message
    /// when the body carries one, else the status's standard reason phrase;
    /// either way one line, cleaned by [`quoted`] and capped.
    #[error("wardryx answered {status} on {route}: {detail}")]
    Refused {
        route: &'static str,
        status: u16,
        detail: String,
    },
}

impl WardryxError {
    /// What a failmode fallback's reason says happened. A PDP that answered
    /// was not unreachable, so a refusal says what it answered; every other
    /// kind keeps the sentence it has always had.
    fn as_reason(&self) -> String {
        match self {
            WardryxError::Refused { .. } => self.to_string(),
            other => format!("wardryx unreachable ({other})"),
        }
    }

    /// Whether waiting is enough ([`WardryxOutcome::may_pass`]).
    fn may_pass(&self) -> bool {
        match self {
            WardryxError::Transport(_) => true,
            WardryxError::Refused { status, .. } => crate::peer::may_pass(*status),
            _ => false,
        }
    }
}

/// The most bytes of one answer that are held (invariant 189). A decision is under a
/// kilobyte; a filtered listing names each tool the caller sent, and a request is 16 MiB at
/// most by default. An answer over it is no answer, and the failmode decides.
const ANSWER_MAX_BYTES: usize = 16 * 1024 * 1024;

/// How much of a refusal's body is read to find wardryx's message. Its
/// `{"error": ...}` is one short sentence, and a body in any other shape is
/// not quoted at all, so nothing past this can change what is reported.
const REFUSAL_BODY_MAX_BYTES: usize = 4 * 1024;

/// The longest message a refusal quotes. Chosen so the whole fallback reason
/// for `/v1/decide` (61 characters around the message at the longest status
/// and failmode, plus the cut marker) stays inside the 200 characters
/// `dependency_failed` keeps of it, so the event never cuts the sentence
/// that names the status.
const REFUSAL_DETAIL_MAX_CHARS: usize = 120;

/// `text` as one line safe to log, record and hand back to a caller: control
/// and invisible characters made harmless by the same function the injection
/// detector's excerpts use, runs of whitespace collapsed, and at most
/// [`REFUSAL_DETAIL_MAX_CHARS`] characters, cut with `…`.
pub(crate) fn quoted(text: &str) -> String {
    let flat = tokenfuse_core::injection::sanitise(text);
    let one_line = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() <= REFUSAL_DETAIL_MAX_CHARS {
        return one_line;
    }
    let mut cut: String = one_line.chars().take(REFUSAL_DETAIL_MAX_CHARS).collect();
    cut.push('…');
    cut
}

/// Turn an answer outside 2xx into [`WardryxError::Refused`]. Reads at most
/// [`REFUSAL_BODY_MAX_BYTES`] of the body, and a body that breaks mid-read is
/// still a refusal: the status line arrived, and that is the fact reported.
async fn refusal(route: &'static str, resp: reqwest::Response) -> WardryxError {
    let status = resp.status();
    let said = said(resp).await;
    WardryxError::Refused {
        route,
        status: status.as_u16(),
        detail: said.unwrap_or_else(|| {
            status
                .canonical_reason()
                .unwrap_or("no reason given")
                .to_string()
        }),
    }
}

/// Wardryx's own `{"error": ...}` in a refusal, or `None` when the body has none.
async fn said(mut resp: reqwest::Response) -> Option<String> {
    let mut body = Vec::new();
    while body.len() < REFUSAL_BODY_MAX_BYTES {
        match resp.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) | Err(_) => break,
        }
    }
    body.truncate(REFUSAL_BODY_MAX_BYTES);
    serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("error")?.as_str().map(quoted))
        .filter(|s| !s.is_empty())
}

/// The withdraw route, as a log line names it.
const WITHDRAW_ROUTE: &str = "/v1/approvals/{id}/withdraw";

/// How long one withdrawal may take, and how many are under way at once. Nobody waits for
/// one, so the first is generous; the second bounds what a wardryx that hangs can hold here.
const WITHDRAW_LIMIT: Duration = Duration::from_secs(5);
const WITHDRAWALS_AT_ONCE: usize = 16;

/// A hold its own agent no longer wants (invariant 191). Wardryx closes it only when the
/// agent and the run are those it was made for.
pub struct Withdrawal {
    /// A plain word: it stands in the address.
    pub approval_id: String,
    pub agent_id: String,
    pub run_id: String,
    /// What the decision would have been asked with, for a wardryx that verifies tokens.
    pub agent_token: Option<String>,
    pub agent_dpop_proof: Option<String>,
    /// For the log.
    pub tool: String,
}

#[derive(Serialize)]
struct WithdrawWireRequest<'a> {
    agent_id: &'a str,
    run_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_dpop_proof: Option<&'a str>,
}

/// Talks to the Wardryx `POST {base_url}/v1/decide` endpoint. Kept separate
/// from [`Wardryx`] (the mode/failmode/cache bundle) so the HTTP concern and
/// the policy concern stay independently readable and testable.
struct WardryxClient {
    http: reqwest::Client,
    base_url: String,
    key: Option<String>,
    timeout: Duration,
}

impl WardryxClient {
    fn new(base_url: impl Into<String>, key: Option<String>, timeout: Duration) -> Self {
        WardryxClient {
            http: crate::tls::client(),
            base_url: base_url.into(),
            key,
            timeout,
        }
    }

    /// Returns the decision alongside whether Wardryx marked it safe to
    /// cache. `cacheable` is kept out of [`WardryxOutcome`] itself: it is a
    /// caching concern for [`Cache::put`] to gate on, not part of what a
    /// block response needs to explain itself to the caller (see
    /// `WardryxOutcome`'s doc comment).
    async fn decide(
        &self,
        req: &DecideWireRequest<'_>,
        timeout: Duration,
    ) -> Result<(WardryxOutcome, bool), WardryxError> {
        let endpoint = format!("{}/v1/decide", self.base_url.trim_end_matches('/'));
        let payload = serde_json::to_vec(req).map_err(|e| WardryxError::Decode(e.to_string()))?;
        let mut builder = self
            .http
            .post(&endpoint)
            .timeout(timeout)
            .header("content-type", "application/json")
            .body(payload);
        if let Some(key) = &self.key {
            if !key.is_empty() {
                builder = builder.bearer_auth(key);
            }
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| WardryxError::Transport(e.without_url().to_string()))?;
        if !resp.status().is_success() {
            return Err(refusal("/v1/decide", resp).await);
        }
        let bytes = crate::peer::read_capped(resp, ANSWER_MAX_BYTES, timeout)
            .await
            .map_err(WardryxError::Transport)?;
        let wire: DecideWireResponse =
            serde_json::from_slice(&bytes).map_err(|e| WardryxError::Decode(e.to_string()))?;
        let decision = WardryxDecision::parse(&wire.decision)
            .ok_or(WardryxError::UnknownDecision(wire.decision))?;
        let retry_same_call = req.tool_call.is_some()
            && decision == WardryxDecision::Hold
            && wire.approval_delivery.as_ref().and_then(|v| v.as_str()) == Some("retry");
        let outcome = WardryxOutcome {
            decision,
            policy_version: wire.policy_version,
            reason: wire.reason,
            approval_id: wire.approval_id,
            approval_token_required: wire.approval_token_required.unwrap_or(true),
            retry_same_call,
            // A plane that answered. This is the value that makes the flag
            // worth having: without a decode path that sets it false, an
            // "unreachable" flag is a constant.
            unreachable: false,
            may_pass: false,
        };
        Ok((outcome, wire.cacheable))
    }

    /// `POST {base_url}/v1/filter-tools`, same key as `decide`, within the
    /// caller's `timeout`: the shared one for the model path's measurement,
    /// the tool path's for the MCP broker's listing (invariant 146). Applies
    /// wardryx's `deny_tool` and `allow_tool` rules to each name in
    /// `tool_names` alone. A 404 is reported as its own error kind rather than
    /// a generic transport/decode failure, since it means this wardryx
    /// predates the route; any other status outside 2xx is
    /// [`WardryxError::Refused`], the same kind `decide` reports.
    async fn filter_tools(
        &self,
        req: &FilterToolsWireRequest<'_>,
        timeout: Duration,
    ) -> Result<FilterOutcome, WardryxError> {
        let endpoint = format!("{}/v1/filter-tools", self.base_url.trim_end_matches('/'));
        let payload = serde_json::to_vec(req).map_err(|e| WardryxError::Decode(e.to_string()))?;
        let mut builder = self
            .http
            .post(&endpoint)
            .timeout(timeout)
            .header("content-type", "application/json")
            .body(payload);
        if let Some(key) = &self.key {
            if !key.is_empty() {
                builder = builder.bearer_auth(key);
            }
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| WardryxError::Transport(e.without_url().to_string()))?;
        if resp.status().as_u16() == 404 {
            return Err(WardryxError::FilterRouteNotFound);
        }
        if !resp.status().is_success() {
            return Err(refusal("/v1/filter-tools", resp).await);
        }
        let bytes = crate::peer::read_capped(resp, ANSWER_MAX_BYTES, timeout)
            .await
            .map_err(WardryxError::Transport)?;
        let wire: FilterToolsWireResponse =
            serde_json::from_slice(&bytes).map_err(|e| WardryxError::Decode(e.to_string()))?;
        Ok(FilterOutcome {
            allowed: wire.allowed,
            denied: wire
                .denied
                .into_iter()
                .map(|d| DeniedTool {
                    name: d.name,
                    policy: d.policy,
                    rule: d.rule,
                })
                .collect(),
            policy_version: wire.policy_version,
        })
    }

    async fn withdraw(&self, w: &Withdrawal) -> Result<(), WardryxError> {
        let endpoint = format!(
            "{}/v1/approvals/{}/withdraw",
            self.base_url.trim_end_matches('/'),
            w.approval_id
        );
        let payload = serde_json::to_vec(&WithdrawWireRequest {
            agent_id: &w.agent_id,
            run_id: &w.run_id,
            agent_token: w.agent_token.as_deref(),
            agent_dpop_proof: w.agent_dpop_proof.as_deref(),
        })
        .map_err(|e| WardryxError::Decode(e.to_string()))?;
        let mut builder = self
            .http
            .post(&endpoint)
            .timeout(WITHDRAW_LIMIT)
            .header("content-type", "application/json")
            .body(payload);
        if let Some(key) = self.key.as_deref().filter(|k| !k.is_empty()) {
            builder = builder.bearer_auth(key);
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| WardryxError::Transport(e.without_url().to_string()))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        // Wardryx says "approval not found" in its own words; a router with no such route
        // says nothing of the kind.
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err(match said(resp).await {
                Some(detail) => WardryxError::Refused {
                    route: WITHDRAW_ROUTE,
                    status: status.as_u16(),
                    detail,
                },
                None => WardryxError::WithdrawRouteNotFound,
            });
        }
        Err(match refusal(WITHDRAW_ROUTE, resp).await {
            WardryxError::Refused { detail, .. } if detail == "agent_token_required" => {
                WardryxError::WithdrawNeedsAgentToken
            }
            other => other,
        })
    }
}

/// The rule `/v1/filter-tools` names for a tool wardryx's `deny_tool` refuses
/// (wardryx invariant 21).
pub const DENY_TOOL_RULE: &str = "deny_tool";

/// The rule `/v1/filter-tools` names for a tool an `allow_tool` list leaves out
/// (wardryx invariant 21, and its `allow_tool` rule: no approval lifts it).
pub const ALLOW_TOOL_RULE: &str = "allow_tool";

/// The rules under which the MCP broker leaves a tool out of a `tools/list`
/// (invariant 146): the two refusals no approval lifts. Any other rule, and an
/// entry naming none, leaves the tool listed.
pub const OUTRIGHT_RULES: [&str; 2] = [DENY_TOOL_RULE, ALLOW_TOOL_RULE];

/// Whether `/v1/filter-tools` refused this tool under a rule in
/// [`OUTRIGHT_RULES`]: a refusal no approval lifts (invariant 146).
fn refused_outright(denied: &DeniedTool) -> bool {
    denied
        .rule
        .as_deref()
        .is_some_and(|rule| OUTRIGHT_RULES.contains(&rule))
}

/// What wardryx said about the tools of one MCP `tools/list` (invariant 146).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListAnswer {
    /// Wardryx answered, and these are the names it refuses outright, under a
    /// rule in [`OUTRIGHT_RULES`]. Empty is a real answer: nothing to leave out.
    Hide(BTreeSet<String>),
    /// No answer came back, so nothing is known to be forbidden.
    NoAnswer,
}

/// One tool wardryx's policy would deny, from `/v1/filter-tools`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeniedTool {
    pub name: String,
    pub policy: Option<String>,
    pub rule: Option<String>,
}

/// The result of a `filter_tools` call: which of the requested tool names
/// wardryx's `deny_tool` and `allow_tool` rules would remove, and which they
/// would keep. On the model path it is a measurement and never changes the
/// forwarded request (invariant 61); the MCP broker leaves the `deny_tool` and
/// `allow_tool` entries out of a `tools/list` answer and nothing else
/// (invariant 146).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterOutcome {
    pub allowed: Vec<String>,
    pub denied: Vec<DeniedTool>,
    pub policy_version: Option<String>,
}

#[derive(Debug, Serialize)]
struct FilterToolsWireRequest<'a> {
    agent_id: &'a str,
    run_id: &'a str,
    tool_names: &'a [String],
}

#[derive(Debug, Deserialize)]
struct DeniedToolWire {
    name: String,
    #[serde(default)]
    policy: Option<String>,
    #[serde(default)]
    rule: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FilterToolsWireResponse {
    #[serde(default)]
    allowed: Vec<String>,
    #[serde(default)]
    denied: Vec<DeniedToolWire>,
    #[serde(default)]
    policy_version: Option<String>,
}

/// What shadow tool pruning measured for one request: how many tools were
/// declared, how many wardryx's policy would remove, and the estimated input
/// tokens their schemas cost. Every field is `None` together whenever nothing
/// was measured (the setting is off, the hook is off, no tool was declared,
/// or the filter-tools call failed) - never zero, because zero is a real
/// measured answer and `None` is the honest "we do not know" (invariant 61).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShadowPruneMeasurement {
    pub tools_offered: Option<u32>,
    pub tools_would_prune: Option<u32>,
    pub pruned_schema_tokens_est: Option<u64>,
}

/// One cached `filter_tools` answer, same TTL treatment as [`CacheEntry`]
/// above: this reuses wardryx's own decision that `deny_tool` alone, unlike
/// the request-shaped rules `Decide` also applies, is a pure function of
/// `(agent_id, tool_names)`, so every successful answer is cacheable.
#[derive(Debug, Clone)]
struct FilterCacheEntry {
    outcome: FilterOutcome,
    cached_at: Instant,
}

/// Short-TTL in-memory cache for `filter_tools`, keyed the same way
/// [`Cache::key`] keys `decide` (agent id plus a hash of the sorted tool
/// set), minus the attestation/chain fields `Filter` never consults.
struct FilterCache {
    ttl: Duration,
    entries: Mutex<HashMap<(String, u64), FilterCacheEntry>>,
}

impl FilterCache {
    fn new(ttl: Duration) -> Self {
        FilterCache {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn key(agent_id: &str, tool_names: &[String]) -> (String, u64) {
        let mut sorted: Vec<&str> = tool_names.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        sorted.hash(&mut hasher);
        (agent_id.to_string(), hasher.finish())
    }

    fn get(&self, agent_id: &str, tool_names: &[String]) -> Option<FilterOutcome> {
        let key = Self::key(agent_id, tool_names);
        let entries = self.entries.lock().unwrap();
        let entry = entries.get(&key)?;
        if entry.cached_at.elapsed() >= self.ttl {
            return None;
        }
        Some(entry.outcome.clone())
    }

    fn put(&self, agent_id: &str, tool_names: &[String], outcome: FilterOutcome) {
        let key = Self::key(agent_id, tool_names);
        self.entries.lock().unwrap().insert(
            key,
            FilterCacheEntry {
                outcome,
                cached_at: Instant::now(),
            },
        );
    }
}

/// One cached decision.
#[derive(Debug, Clone)]
struct CacheEntry {
    decision: WardryxDecision,
    policy_version: Option<String>,
    reason: Option<String>,
    cached_at: Instant,
}

/// Short-TTL in-memory decision cache keyed by `(agent_id, sorted tool-set
/// hash)`. See the module doc for why `hold` is never cached.
struct Cache {
    ttl: Duration,
    entries: Mutex<HashMap<(String, u64), CacheEntry>>,
}

impl Cache {
    fn new(ttl: Duration) -> Self {
        Cache {
            ttl,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn key(
        agent_id: &str,
        tool_names: &[String],
        attestation_method: Option<&str>,
        identity_source: Option<&str>,
        chain_proven: bool,
    ) -> (String, u64) {
        let mut sorted: Vec<&str> = tool_names.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        sorted.hash(&mut hasher);
        // Attestation is a per-request input that a `deny_if_unattested` policy
        // decides on, so it must be part of the key. Without it, an attested and
        // an unattested request for the same (agent, tool-set) collide, and
        // whichever is cached first wins for the other — letting an unattested
        // agent inherit an attested "allow" (or vice-versa) inside the TTL.
        attestation_method.hash(&mut hasher);
        // And `chain_proven` for exactly the reason above, one field over: a
        // `deny_if_chain_unproven` policy decides on it, so a proven and an
        // unproven request for the same (agent, tool-set) must not share an
        // entry. Whichever landed first would answer for the other, which on
        // this field means an unproven caller inheriting a proven "allow".
        chain_proven.hash(&mut hasher);
        // And `identity_source`, one field over again: how the door knew the
        // agent. A verdict reached on an agent token must not answer a
        // static-key or unauthenticated call for the same agent and tools, even
        // if wardryx marked it cacheable.
        identity_source.hash(&mut hasher);
        (agent_id.to_string(), hasher.finish())
    }

    fn get(
        &self,
        agent_id: &str,
        tool_names: &[String],
        attestation_method: Option<&str>,
        identity_source: Option<&str>,
        chain_proven: bool,
    ) -> Option<WardryxOutcome> {
        let key = Self::key(
            agent_id,
            tool_names,
            attestation_method,
            identity_source,
            chain_proven,
        );
        let entries = self.entries.lock().unwrap();
        let entry = entries.get(&key)?;
        if entry.cached_at.elapsed() >= self.ttl {
            return None;
        }
        Some(WardryxOutcome {
            decision: entry.decision,
            policy_version: entry.policy_version.clone(),
            reason: entry.reason.clone(),
            // Only `allow`/`deny` are ever stored (see `put`), and neither
            // carries an approval id, so this is always correct for a hit.
            approval_id: None,
            // A cache hit is a real verdict the PDP gave, replayed. `fallback`
            // is never cached (its own doc says why: a transient outage must
            // not outlive itself by a TTL), so nothing unreachable can arrive
            // here to be reported twice.
            unreachable: false,
            may_pass: false,
            approval_token_required: true,
            retry_same_call: false,
        })
    }

    /// Stores `outcome`, unless either guard below says not to. `cacheable`
    /// comes straight from the PDP's `/v1/decide` response (see
    /// `DecideWireResponse::cacheable`): Wardryx, not this cache, is the
    /// source of truth for whether a decision generalizes beyond the one
    /// request that produced it.
    #[allow(clippy::too_many_arguments)]
    fn put(
        &self,
        agent_id: &str,
        tool_names: &[String],
        attestation_method: Option<&str>,
        identity_source: Option<&str>,
        chain_proven: bool,
        outcome: &WardryxOutcome,
        cacheable: bool,
    ) {
        // Never cache `hold`: a replayed hit would hand out a stale
        // `approval_id` for what looks like a fresh hold.
        if outcome.decision == WardryxDecision::Hold {
            return;
        }
        // Only store a decision the PDP marked safe to reuse. `cacheable`
        // is false whenever a matched policy depends on per-request state
        // (max_steps, allow_domains, require_human_above_usd) that can
        // differ on the very next call even for this same agent/tool set;
        // storing it anyway would resurrect the exact stale-cache gap this
        // flag exists to close.
        if !cacheable {
            return;
        }
        let key = Self::key(
            agent_id,
            tool_names,
            attestation_method,
            identity_source,
            chain_proven,
        );
        let entry = CacheEntry {
            decision: outcome.decision,
            policy_version: outcome.policy_version.clone(),
            reason: outcome.reason.clone(),
            cached_at: Instant::now(),
        };
        self.entries.lock().unwrap().insert(key, entry);
    }
}

/// The Wardryx hook: mode, fail-open/closed behavior, the HTTP client
/// (absent when disabled), and the decision cache. Bundled the same way
/// [`crate::router::Router`] bundles the model router's mode/rules/index.
pub struct Wardryx {
    pub mode: WardryxMode,
    failmode: FailMode,
    client: Option<WardryxClient>,
    cache: Cache,
    /// What the PDP has answered (see [`Verdicts`]). One mutex acquisition per
    /// wire decision, next to the one `Cache` already takes on the same path.
    verdicts: Mutex<Verdicts>,
    /// Shadow tool pruning (W2a): the `filter_tools` decision cache.
    filter_cache: FilterCache,
    /// Whether this process has already warned that this wardryx has no
    /// `/v1/filter-tools` route. One line for the process lifetime
    /// (invariant 61), not one per call.
    warned_filter_not_found: AtomicBool,
    /// Whether this process has already warned about every OTHER
    /// `filter_tools` failure kind (transport, decode, a status outside 2xx
    /// other than 404). One line for the process lifetime, distinct from the
    /// 404 warning above.
    warned_filter_other: AtomicBool,
    /// Whether the MCP broker's listing path has already said that this
    /// wardryx has no `/v1/filter-tools` route (invariant 146). Its own flag,
    /// because the line says what the BROKER then does.
    warned_list_not_found: AtomicBool,
    /// Whether this process has already said that this wardryx has no withdraw
    /// route (invariant 191).
    warned_withdraw_not_found: AtomicBool,
    /// And whether it has said that this wardryx takes one only with an agent token.
    warned_withdraw_needs_token: AtomicBool,
    /// The places for [`WITHDRAWALS_AT_ONCE`].
    withdrawing: std::sync::Arc<tokio::sync::Semaphore>,
    /// The per-call timeout for a decide that carries a [`ToolCall`], the MCP
    /// broker's question. `TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS` when set, else
    /// the shared `TOKENFUSE_WARDRYX_TIMEOUT_MS` when the operator set it,
    /// else `DEFAULT_TOOL_TIMEOUT_MS` (see `tool_timeout_ms_from`), so a
    /// tool call can wait longer than a model call (a PDP behind a proxy, or
    /// an argument-aware policy, may need it) without slowing the LLM path.
    tool_timeout: Duration,
}

impl Wardryx {
    /// Off, no client configured. `AppState`'s starting point before
    /// `serve()` calls `from_env`.
    pub fn disabled() -> Self {
        Wardryx {
            mode: WardryxMode::Off,
            failmode: FailMode::Open,
            client: None,
            cache: Cache::new(Duration::from_millis(DEFAULT_CACHE_TTL_MS)),
            verdicts: Mutex::new(Verdicts::default()),
            filter_cache: FilterCache::new(Duration::from_millis(DEFAULT_CACHE_TTL_MS)),
            warned_filter_not_found: AtomicBool::new(false),
            warned_filter_other: AtomicBool::new(false),
            warned_list_not_found: AtomicBool::new(false),
            warned_withdraw_not_found: AtomicBool::new(false),
            warned_withdraw_needs_token: AtomicBool::new(false),
            withdrawing: std::sync::Arc::new(tokio::sync::Semaphore::new(WITHDRAWALS_AT_ONCE)),
            tool_timeout: Duration::from_millis(DEFAULT_TOOL_TIMEOUT_MS),
        }
    }

    /// Build directly from explicit settings (used by `from_env` and by
    /// tests that point the client at a stub server rather than going
    /// through environment variables).
    pub fn new(
        mode: WardryxMode,
        failmode: FailMode,
        base_url: impl Into<String>,
        key: Option<String>,
        timeout: Duration,
        cache_ttl: Duration,
    ) -> Self {
        Wardryx {
            mode,
            failmode,
            client: Some(WardryxClient::new(base_url, key, timeout)),
            cache: Cache::new(cache_ttl),
            verdicts: Mutex::new(Verdicts::default()),
            filter_cache: FilterCache::new(cache_ttl),
            warned_filter_not_found: AtomicBool::new(false),
            warned_filter_other: AtomicBool::new(false),
            warned_list_not_found: AtomicBool::new(false),
            warned_withdraw_not_found: AtomicBool::new(false),
            warned_withdraw_needs_token: AtomicBool::new(false),
            withdrawing: std::sync::Arc::new(tokio::sync::Semaphore::new(WITHDRAWALS_AT_ONCE)),
            tool_timeout: timeout,
        }
    }

    /// The same hook with its own timeout for a decide that carries a
    /// [`ToolCall`]. The shared timeout still governs every other decide.
    pub fn with_tool_timeout(mut self, tool_timeout: Duration) -> Self {
        self.tool_timeout = tool_timeout;
        self
    }

    /// The timeout a decide carrying a [`ToolCall`] gets.
    pub fn tool_timeout(&self) -> Duration {
        self.tool_timeout
    }

    /// What an unanswered decide falls back to, for the startup line.
    pub fn failmode(&self) -> FailMode {
        self.failmode
    }

    /// Build from `TOKENFUSE_WARDRYX_*` env (see the module doc for the
    /// full list). A missing/empty `TOKENFUSE_WARDRYX_URL` forces `Off`
    /// regardless of `TOKENFUSE_WARDRYX_MODE`: with nothing to call there is
    /// nothing to enforce or shadow.
    ///
    /// `profile` decides an unset `TOKENFUSE_WARDRYX_MODE`: enforce under
    /// governed, off under observe (CLAUDE.md invariant 136). The MCP broker
    /// passes observe, the defaults it has always had.
    pub fn from_env(profile: crate::defaults::Profile) -> Self {
        crate::defaults::exit_on_refusal(Self::from_vars(|name| std::env::var(name).ok(), profile))
    }

    /// The unit tests' constructor: the observe defaults, which are the ones
    /// every test written before the profile existed was written against.
    #[cfg(test)]
    fn from_vars_observe(var: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        Self::from_vars(var, crate::defaults::Profile::Observe)
    }

    /// [`Self::from_env`] over any source of variables, so a test can state
    /// the whole configuration without touching the process environment that
    /// every other test in this binary shares.
    fn from_vars(
        var: impl Fn(&str) -> Option<String>,
        profile: crate::defaults::Profile,
    ) -> Result<Self, String> {
        // Both switches are parsed before the URL check, so a mistyped word is
        // refused whether or not the hook has a URL (invariant 98).
        let requested_mode =
            crate::defaults::wardryx_mode_under(profile, var("TOKENFUSE_WARDRYX_MODE").as_deref())?;
        let failmode = crate::defaults::wardryx_failmode_from(
            requested_mode,
            var("TOKENFUSE_WARDRYX_FAILMODE").as_deref(),
        )?;
        let url = var("TOKENFUSE_WARDRYX_URL").filter(|s| !s.is_empty());
        let Some(url) = url else {
            let set = var("TOKENFUSE_WARDRYX_MODE").is_some_and(|v| !v.trim().is_empty());
            if set && requested_mode != WardryxMode::Off {
                tracing::warn!(
                    "TOKENFUSE_WARDRYX_MODE is set but TOKENFUSE_WARDRYX_URL is not; \
                     the wardryx hook stays off"
                );
            }
            return Ok(Wardryx::disabled());
        };

        if requested_mode == WardryxMode::Enforce && failmode == FailMode::Open {
            // Only an explicit `open` reaches here under enforce (invariant
            // 117). Said once, at startup, where an operator reads it: the
            // choice is legitimate and it is also the one that turns an outage
            // of the policy plane into permission.
            tracing::warn!(
                "TOKENFUSE_WARDRYX_FAILMODE=open with TOKENFUSE_WARDRYX_MODE=enforce: while the \
                 policy plane cannot answer, every call it would judge is let through. Unset it \
                 (or set closed) to refuse those calls instead."
            );
        }

        let key = var("TOKENFUSE_WARDRYX_KEY").filter(|s| !s.is_empty());
        // `Some` only when the operator set a value this process reads: an
        // explicit shared value is a choice for both paths, while an unset or
        // unparseable one leaves each path its own default (invariant 74).
        let shared_ms: Option<u64> =
            var("TOKENFUSE_WARDRYX_TIMEOUT_MS").and_then(|s| s.parse().ok());
        let timeout_ms = shared_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        let cache_ttl_ms: u64 = var("TOKENFUSE_WARDRYX_CACHE_TTL_MS")
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_CACHE_TTL_MS);
        // Read by both processes because both build their hook here, used by
        // the MCP broker alone: the LLM proxy never sends a tool call, so its
        // decide never reaches for this budget.
        let tool_timeout_ms = tool_timeout_ms_from(
            var("TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS").as_deref(),
            shared_ms,
        );

        Ok(Wardryx::new(
            requested_mode,
            failmode,
            url,
            key,
            Duration::from_millis(timeout_ms),
            Duration::from_millis(cache_ttl_ms),
        )
        .with_tool_timeout(Duration::from_millis(tool_timeout_ms)))
    }

    /// Ask the PDP (or the cache) what to do about this call. Always
    /// returns an outcome: transport/timeout/decode failures and an answer
    /// outside 2xx are absorbed here via `failmode`, never surfaced as a
    /// `Result` to the caller.
    /// Only meant to be called when `mode != Off` (see `proxy::messages`);
    /// `client` is guaranteed `Some` whenever that holds (see `from_env`),
    /// but a missing client still fails safe via `failmode` rather than
    /// panicking, in case a future caller changes that invariant.
    pub async fn decide(&self, ctx: DecideContext) -> WardryxOutcome {
        if let Some(cached) = self.cache.get(
            &ctx.agent_id,
            &ctx.tool_names,
            ctx.attestation_method.as_deref(),
            ctx.identity_source.as_deref(),
            ctx.chain_proven,
        ) {
            return cached;
        }
        let Some(client) = &self.client else {
            return self.fallback(
                "wardryx unreachable (wardryx hook has no client configured)",
                false,
            );
        };

        let wire = DecideWireRequest {
            agent_id: &ctx.agent_id,
            run_id: &ctx.run_id,
            on_behalf_of: &ctx.on_behalf_of,
            tool_names: &ctx.tool_names,
            domains: &ctx.domains,
            steps: ctx.steps,
            model: &ctx.model,
            est_cost_usd: ctx.est_cost_usd,
            attestation_method: ctx.attestation_method.as_deref(),
            identity_source: ctx.identity_source.as_deref(),
            agent_token: ctx.agent_token.as_deref(),
            agent_dpop_proof: ctx.agent_dpop_proof.as_deref(),
            approval_token: ctx.approval_token.as_deref(),
            chain_proven: ctx.chain_proven,
            tool_call: ctx.tool_call.as_ref().map(|t| ToolCallWire {
                name: &t.name,
                arguments: t.arguments.as_ref(),
                arguments_truncated: t.arguments_truncated,
                target: &t.target,
            }),
        };
        // A decide that names a pending tool call gets the tool path's budget;
        // every other decide keeps the shared one. Keyed on the call being
        // there rather than on who asks, so the two budgets cannot be crossed
        // by a caller that forgets which it is.
        let timeout = if ctx.tool_call.is_some() {
            self.tool_timeout
        } else {
            client.timeout
        };
        match client.decide(&wire, timeout).await {
            Ok((outcome, cacheable)) => {
                self.record_verdict_at(outcome.decision, now_millis());
                self.cache.put(
                    &ctx.agent_id,
                    &ctx.tool_names,
                    ctx.attestation_method.as_deref(),
                    ctx.identity_source.as_deref(),
                    ctx.chain_proven,
                    &outcome,
                    cacheable,
                );
                outcome
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    failmode = ?self.failmode,
                    "wardryx decide call failed; applying failmode"
                );
                // Every kind, a refusal included, is a fallback and never a
                // verdict (invariant 19): an answer with no decision in it
                // governed nothing, whatever its status says about the PDP.
                self.record_unreachable_at(now_millis());
                self.fallback(&e.as_reason(), e.may_pass())
            }
        }
    }

    /// Tell wardryx that the held agent takes its hold back. Best effort and in the
    /// background: the caller has its answer already, and a hold nobody withdraws still
    /// ends by a decision or by its age. What did not work is one line in the log.
    pub fn withdraw_in_background(self: &std::sync::Arc<Self>, w: Withdrawal) {
        if self.client.is_none() {
            return;
        }
        let Ok(place) = std::sync::Arc::clone(&self.withdrawing).try_acquire_owned() else {
            tracing::warn!(
                agent = %quoted(&w.agent_id),
                tool = %quoted(&w.tool),
                approval_id = %w.approval_id,
                "mcp broker: {WITHDRAWALS_AT_ONCE} withdrawals are under way, so this declined \
                 approval stays pending"
            );
            return;
        };
        let hook = std::sync::Arc::clone(self);
        tokio::spawn(async move {
            let _place = place;
            let Some(client) = &hook.client else { return };
            match client.withdraw(&w).await {
                Ok(()) => tracing::info!(
                    agent = %quoted(&w.agent_id),
                    tool = %quoted(&w.tool),
                    approval_id = %w.approval_id,
                    "mcp broker: a declined approval is withdrawn"
                ),
                Err(e) => {
                    // Two answers that every decline would get, so each is said once.
                    let said = match e {
                        WardryxError::WithdrawRouteNotFound => {
                            Some(&hook.warned_withdraw_not_found)
                        }
                        WardryxError::WithdrawNeedsAgentToken => {
                            Some(&hook.warned_withdraw_needs_token)
                        }
                        _ => None,
                    };
                    if said.is_some_and(|said| said.swap(true, Ordering::Relaxed)) {
                        return;
                    }
                    tracing::warn!(
                        agent = %quoted(&w.agent_id),
                        tool = %quoted(&w.tool),
                        approval_id = %w.approval_id,
                        error = %e,
                        "mcp broker: a declined approval was not withdrawn and stays as it is"
                    );
                }
            }
        });
    }

    /// Record a verdict the PDP itself returned, stamped by the caller.
    ///
    /// Public so `tests/it/policy_plane.rs` can place a verdict at a chosen
    /// instant without a stub PDP and a sleep; `decide` is the only caller in
    /// production and passes `now_millis()`. Deliberately NOT called for a
    /// cache hit or for a failmode fallback, for the reasons in [`Verdicts`].
    pub fn record_verdict_at(&self, decision: WardryxDecision, at_millis: i64) {
        let mut v = self.verdicts.lock().unwrap_or_else(|e| e.into_inner());
        match decision {
            WardryxDecision::Allow => {
                v.allow += 1;
                v.last_allow_millis = v.last_allow_millis.max(at_millis);
            }
            WardryxDecision::Deny => {
                v.deny += 1;
                v.last_deny_millis = v.last_deny_millis.max(at_millis);
            }
            WardryxDecision::Hold => {
                v.hold += 1;
                v.last_hold_millis = v.last_hold_millis.max(at_millis);
            }
        }
    }

    /// Record that this gateway had to synthesize an outcome because the PDP
    /// did not answer. See [`Verdicts::unreachable_fallbacks`].
    pub fn record_unreachable_at(&self, at_millis: i64) {
        let mut v = self.verdicts.lock().unwrap_or_else(|e| e.into_inner());
        v.unreachable_fallbacks += 1;
        v.last_unreachable_millis = v.last_unreachable_millis.max(at_millis);
    }

    /// What the PDP has answered since this process started.
    pub fn verdicts(&self) -> Verdicts {
        *self.verdicts.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Shadow tool pruning (W2a): ask wardryx which of `tool_defs` its
    /// `deny_tool` rule would remove, and price their schemas in estimated
    /// input tokens. Never changes anything about the call this request
    /// forwards; it only measures. The caller (`proxy::messages`) is
    /// responsible for gating this on `TOKENFUSE_TOOLS_PRUNE=shadow`, the
    /// hook being on, and the request declaring at least one tool - this
    /// method assumes all three already hold and does not re-check them.
    ///
    /// Every field of the result is `None` together on any error: a missing
    /// client, a transport failure, a body that will not decode, a 404
    /// (this wardryx predates `/v1/filter-tools`), or any other status
    /// outside 2xx. Never zero, because zero tools_would_prune is a real
    /// measured answer this method also returns on a clean success with
    /// nothing denied.
    pub async fn measure_shadow_prune(
        &self,
        agent_id: &str,
        run_id: &str,
        tool_defs: &[(String, usize)],
    ) -> ShadowPruneMeasurement {
        let none = ShadowPruneMeasurement::default();
        // No client, nothing to ask, and the cache only ever holds what a
        // client answered, so there is nothing in it either.
        let Some(client) = &self.client else {
            return none;
        };
        let tool_names: Vec<String> = tool_defs.iter().map(|(n, _)| n.clone()).collect();

        let asked = self
            .filter_through_cache(agent_id, run_id, &tool_names, client.timeout)
            .await;
        let outcome = match asked {
            Ok(outcome) => outcome,
            Err(WardryxError::FilterRouteNotFound) => {
                if !self.warned_filter_not_found.swap(true, Ordering::SeqCst) {
                    tracing::warn!(
                        "wardryx has no /v1/filter-tools route (this wardryx predates it); \
                         shadow tool pruning measures nothing"
                    );
                }
                return none;
            }
            Err(e) => {
                if !self.warned_filter_other.swap(true, Ordering::SeqCst) {
                    tracing::warn!(
                        error = %e,
                        "wardryx filter-tools call failed; shadow tool pruning measures \
                         nothing for this failure kind"
                    );
                }
                return none;
            }
        };

        let denied: std::collections::HashSet<&str> =
            outcome.denied.iter().map(|d| d.name.as_str()).collect();
        let mut would_prune: u32 = 0;
        let mut pruned_bytes: u64 = 0;
        for (name, len) in tool_defs {
            if denied.contains(name.as_str()) {
                would_prune += 1;
                pruned_bytes += *len as u64;
            }
        }
        ShadowPruneMeasurement {
            tools_offered: Some(tool_defs.len() as u32),
            tools_would_prune: Some(would_prune),
            // Bytes are the finest unit this measurement has: they are summed
            // and divided ONCE, the way `estimate_cost` divides a whole body,
            // so N denied tools do not each lose up to three bytes before the
            // sum (invariant 61, the money path's round-once rule).
            pruned_schema_tokens_est: Some(pruned_bytes / crate::estimate::CHARS_PER_TOKEN),
        }
    }

    /// The tools of one MCP `tools/list` that wardryx refuses `agent_id`
    /// outright (invariant 146), asked of `/v1/filter-tools` through the same
    /// cache as [`Self::measure_shadow_prune`], within the tool path's timeout
    /// because the MCP broker asks it.
    ///
    /// Only an entry whose rule is in [`OUTRIGHT_RULES`] is returned: a tool
    /// `deny_tool` names, or one an `allow_tool` list leaves out, both refused
    /// whatever a person approves. A rule a later wardryx may add, and an entry
    /// naming no rule, are not known to be such a refusal and are not returned.
    /// A tool the agent holds no grant for is never in the answer at all: its
    /// call is the one wardryx holds for a person, and a person can only be
    /// asked about a tool the agent can see.
    ///
    /// [`ListAnswer::NoAnswer`] on every failure, which is never cached. A 404
    /// (a wardryx that predates the route) is said once per process, as on the
    /// model path; any other failure is said each time, as a failed decide is,
    /// since it is usually transient and a listing is asked once per session.
    pub async fn tools_refused_outright(
        &self,
        agent_id: &str,
        run_id: &str,
        tool_names: &[String],
    ) -> ListAnswer {
        let asked = self
            .filter_through_cache(agent_id, run_id, tool_names, self.tool_timeout)
            .await;
        match asked {
            Ok(outcome) => ListAnswer::Hide(
                outcome
                    .denied
                    .into_iter()
                    .filter(refused_outright)
                    .map(|d| d.name)
                    .collect(),
            ),
            Err(WardryxError::FilterRouteNotFound) => {
                if !self.warned_list_not_found.swap(true, Ordering::SeqCst) {
                    tracing::warn!(
                        "wardryx has no /v1/filter-tools route (this wardryx predates it); \
                         the MCP broker lists every tool its upstream names"
                    );
                }
                ListAnswer::NoAnswer
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "wardryx filter-tools call failed; the MCP broker lists every tool its \
                     upstream names in this answer"
                );
                ListAnswer::NoAnswer
            }
        }
    }

    /// One `/v1/filter-tools` question through the filter cache: an answer
    /// cached inside the TTL is served again, a fresh answer is stored, and a
    /// failure is never stored. Shared by the model path's measurement and the
    /// MCP broker's listing, so the two cannot cache differently.
    async fn filter_through_cache(
        &self,
        agent_id: &str,
        run_id: &str,
        tool_names: &[String],
        timeout: Duration,
    ) -> Result<FilterOutcome, WardryxError> {
        if let Some(cached) = self.filter_cache.get(agent_id, tool_names) {
            return Ok(cached);
        }
        let Some(client) = &self.client else {
            return Err(WardryxError::Transport(
                "wardryx hook has no client configured".to_string(),
            ));
        };
        let wire = FilterToolsWireRequest {
            agent_id,
            run_id,
            tool_names,
        };
        let outcome = client.filter_tools(&wire, timeout).await?;
        let kept = outcome.clone();
        self.filter_cache.put(agent_id, tool_names, kept);
        Ok(outcome)
    }

    /// Synthesize an outcome for "no verdict came back", per `failmode`:
    /// the PDP could not be reached, or it answered with an error status.
    /// `what_happened` is the first half of the reason, from
    /// [`WardryxError::as_reason`]. Never cached: a transient outage should
    /// not stick around for the cache TTL once the PDP recovers, and a
    /// refusal (a wrong key fixed, an identity header added) no more than an
    /// outage.
    fn fallback(&self, what_happened: &str, may_pass: bool) -> WardryxOutcome {
        let decision = match self.failmode {
            FailMode::Open => WardryxDecision::Allow,
            FailMode::Closed => WardryxDecision::Deny,
        };
        WardryxOutcome {
            decision,
            policy_version: None,
            reason: Some(format!(
                "{what_happened}; failmode={:?} applied",
                self.failmode
            )),
            approval_id: None,
            approval_token_required: true,
            unreachable: true,
            may_pass,
            retry_same_call: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_parses_case_insensitively() {
        assert_eq!(
            WardryxDecision::parse("Allow"),
            Some(WardryxDecision::Allow)
        );
        assert_eq!(WardryxDecision::parse("DENY"), Some(WardryxDecision::Deny));
        assert_eq!(WardryxDecision::parse("hold"), Some(WardryxDecision::Hold));
        assert_eq!(WardryxDecision::parse("bogus"), None);
    }

    #[test]
    fn cache_key_is_order_independent() {
        let a = Cache::key(
            "agent-1",
            &["b".to_string(), "a".to_string()],
            None,
            None,
            false,
        );
        let b = Cache::key(
            "agent-1",
            &["a".to_string(), "b".to_string()],
            None,
            None,
            false,
        );
        assert_eq!(a, b, "tool order must not change the cache key");
    }

    #[test]
    fn cache_key_differs_by_agent() {
        let a = Cache::key("agent-1", &["a".to_string()], None, None, false);
        let b = Cache::key("agent-2", &["a".to_string()], None, None, false);
        assert_ne!(a, b);
    }

    #[test]
    fn cache_key_differs_by_attestation() {
        // Regression: a `deny_if_unattested` decision must not leak across
        // attestation states. An attested and an unattested request for the
        // same agent + tool-set must land on different cache keys, so one can
        // never inherit the other's cached decision inside the TTL.
        let unattested = Cache::key("agent-1", &["a".to_string()], None, None, false);
        let attested = Cache::key("agent-1", &["a".to_string()], Some("spiffe"), None, false);
        assert_ne!(
            unattested, attested,
            "attestation must be part of the decision-cache key"
        );
    }

    #[test]
    fn cache_round_trips_allow_and_deny() {
        let cache = Cache::new(Duration::from_secs(60));
        let outcome = WardryxOutcome {
            decision: WardryxDecision::Deny,
            policy_version: Some("v1".to_string()),
            reason: Some("no".to_string()),
            approval_id: None,
            approval_token_required: true,
            retry_same_call: false,
            unreachable: false,
            may_pass: false,
        };
        cache.put(
            "agent-1",
            &["grep".to_string()],
            None,
            None,
            false,
            &outcome,
            true,
        );
        let hit = cache
            .get("agent-1", &["grep".to_string()], None, None, false)
            .unwrap();
        assert_eq!(hit.decision, WardryxDecision::Deny);
        assert_eq!(hit.policy_version.as_deref(), Some("v1"));
    }

    #[test]
    fn cache_never_stores_hold() {
        let cache = Cache::new(Duration::from_secs(60));
        let outcome = WardryxOutcome {
            decision: WardryxDecision::Hold,
            policy_version: None,
            reason: None,
            approval_id: Some("appr-1".to_string()),
            approval_token_required: true,
            retry_same_call: false,
            unreachable: false,
            may_pass: false,
        };
        // cacheable: true here on purpose -- proves the hold guard fires on
        // its own, independent of the cacheable guard below it.
        cache.put(
            "agent-1",
            &["grep".to_string()],
            None,
            None,
            false,
            &outcome,
            true,
        );
        assert!(cache
            .get("agent-1", &["grep".to_string()], None, None, false)
            .is_none());
    }

    #[test]
    fn cache_never_stores_when_not_cacheable() {
        // An allow that would otherwise be stored (see
        // cache_round_trips_allow_and_deny), but arrives with cacheable:
        // false -- e.g. a matched policy sets max_steps/allow_domains/
        // require_human_above_usd -- must never be reused for a later call.
        let cache = Cache::new(Duration::from_secs(60));
        let outcome = WardryxOutcome {
            decision: WardryxDecision::Allow,
            policy_version: Some("v1".to_string()),
            reason: Some("allowed for now".to_string()),
            approval_id: None,
            approval_token_required: true,
            retry_same_call: false,
            unreachable: false,
            may_pass: false,
        };
        cache.put(
            "agent-1",
            &["grep".to_string()],
            None,
            None,
            false,
            &outcome,
            false,
        );
        assert!(cache
            .get("agent-1", &["grep".to_string()], None, None, false)
            .is_none());
    }

    #[test]
    fn cache_expires_after_ttl() {
        let cache = Cache::new(Duration::from_millis(1));
        let outcome = WardryxOutcome {
            decision: WardryxDecision::Allow,
            policy_version: None,
            reason: None,
            approval_id: None,
            approval_token_required: true,
            retry_same_call: false,
            unreachable: false,
            may_pass: false,
        };
        cache.put(
            "agent-1",
            &["grep".to_string()],
            None,
            None,
            false,
            &outcome,
            true,
        );
        std::thread::sleep(Duration::from_millis(20));
        assert!(cache
            .get("agent-1", &["grep".to_string()], None, None, false)
            .is_none());
    }

    #[tokio::test]
    async fn from_env_stays_off_without_a_url() {
        std::env::remove_var("TOKENFUSE_WARDRYX_URL");
        std::env::set_var("TOKENFUSE_WARDRYX_MODE", "enforce");
        let w = Wardryx::from_env(crate::defaults::Profile::Observe);
        assert_eq!(w.mode, WardryxMode::Off);
        std::env::remove_var("TOKENFUSE_WARDRYX_MODE");
    }

    #[tokio::test]
    async fn decide_fails_open_with_no_client_configured() {
        let w = Wardryx::disabled();
        let outcome = w
            .decide(DecideContext {
                chain_proven: false,
                agent_id: "a".into(),
                run_id: "r".into(),
                on_behalf_of: vec![],
                tool_names: vec![],
                domains: vec![],
                steps: 0,
                model: "m".into(),
                est_cost_usd: 0.0,
                attestation_method: None,
                identity_source: None,
                agent_token: None,
                agent_dpop_proof: None,
                approval_token: None,
                tool_call: None,
            })
            .await;
        assert_eq!(outcome.decision, WardryxDecision::Allow);
    }

    #[tokio::test]
    async fn decide_fails_closed_with_no_client_configured_when_requested() {
        let mut w = Wardryx::disabled();
        w.failmode = FailMode::Closed;
        let outcome = w
            .decide(DecideContext {
                chain_proven: false,
                agent_id: "a".into(),
                run_id: "r".into(),
                on_behalf_of: vec![],
                tool_names: vec![],
                domains: vec![],
                steps: 0,
                model: "m".into(),
                est_cost_usd: 0.0,
                attestation_method: None,
                identity_source: None,
                agent_token: None,
                agent_dpop_proof: None,
                approval_token: None,
                tool_call: None,
            })
            .await;
        assert_eq!(outcome.decision, WardryxDecision::Deny);
    }

    // -- a PDP that ANSWERS with a non-2xx status is a refusal, not bad JSON --
    //
    // Measured 2026-09-24 on a live gateway in shadow mode with no
    // x-fuse-agent-id: wardryx answered 400 ("agent_id and run_id are
    // required") and this hook logged "wardryx response was not valid JSON:
    // missing field `decision`", sending an operator to look at JSON when the
    // PDP had refused the call. A wrong key (401) and a 5xx read the same way.

    fn ctx_for(agent: &str) -> DecideContext {
        DecideContext {
            chain_proven: false,
            agent_id: agent.into(),
            run_id: "r".into(),
            on_behalf_of: vec![],
            tool_names: vec![],
            domains: vec![],
            steps: 0,
            model: "m".into(),
            est_cost_usd: 0.0,
            attestation_method: None,
            identity_source: None,
            agent_token: None,
            agent_dpop_proof: None,
            approval_token: None,
            tool_call: None,
        }
    }

    /// A stub PDP answering every `POST /v1/decide` with `status` and `body`,
    /// counting the calls it received.
    async fn answering_pdp(
        status: u16,
        body: String,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        answering("/v1/decide", status, body).await
    }

    /// The same stub on any route.
    async fn answering(
        route: &'static str,
        status: u16,
        body: String,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use axum::response::IntoResponse;
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = std::sync::Arc::clone(&calls);
        let app = axum::Router::new().route(
            route,
            axum::routing::post(move || {
                let seen = std::sync::Arc::clone(&seen);
                let body = body.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    (
                        axum::http::StatusCode::from_u16(status).unwrap(),
                        [("content-type", "application/json")],
                        body,
                    )
                        .into_response()
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });
        (format!("http://{addr}"), calls)
    }

    fn hook(url: String, failmode: FailMode, cache_ttl: Duration) -> Wardryx {
        Wardryx::new(
            WardryxMode::Shadow,
            failmode,
            url,
            None,
            Duration::from_secs(2),
            cache_ttl,
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    // The guard only serialises the tests that read the process-wide log
    // buffer, and nothing this test spawns ever takes it, so holding it
    // across the awaits below cannot deadlock, whatever thread they resume on.
    #[allow(clippy::await_holding_lock)]
    async fn a_refusal_is_logged_and_reasoned_by_its_status_not_as_bad_json() {
        let _serial = crate::testlog::log_lock();
        crate::testlog::captured_log().lock().unwrap().clear();
        let (url, _) = answering_pdp(
            400,
            r#"{"error":"agent_id and run_id are required"}"#.to_string(),
        )
        .await;
        let w = hook(url, FailMode::Open, Duration::from_secs(0));

        let outcome = w.decide(ctx_for("")).await;

        assert_eq!(
            outcome.decision,
            WardryxDecision::Allow,
            "failmode open, unchanged"
        );
        assert!(
            outcome.unreachable,
            "a refusal is still a fallback, not a verdict"
        );
        let reason = outcome.reason.expect("a fallback always carries a reason");
        assert!(
            reason.contains("400"),
            "the reason names the status: {reason}"
        );
        assert!(
            reason.contains("agent_id and run_id are required"),
            "the reason carries what the PDP said: {reason}"
        );
        assert!(!reason.contains("not valid JSON"), "{reason}");
        assert!(
            !reason.contains("unreachable"),
            "a PDP that answered was not unreachable: {reason}"
        );
        // Found by what this PDP said rather than by the message alone: the
        // buffer is process-wide and other tests here log the same message
        // concurrently without the lock.
        let log =
            String::from_utf8_lossy(&crate::testlog::captured_log().lock().unwrap()).to_string();
        let line = log
            .lines()
            .find(|l| {
                l.contains("wardryx decide call failed")
                    && l.contains("agent_id and run_id are required")
            })
            .unwrap_or_else(|| panic!("one warn line quoting the refusal, got:\n{log}"));
        assert!(
            line.contains("400"),
            "the logged error names the status: {line}"
        );
        assert!(!line.contains("not valid JSON"), "{line}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    // The guard only serialises the tests that read the process-wide log
    // buffer, and nothing this test spawns ever takes it, so holding it
    // across the awaits below cannot deadlock, whatever thread they resume on.
    #[allow(clippy::await_holding_lock)]
    async fn a_filter_tools_refusal_names_its_status_and_what_wardryx_said() {
        let _serial = crate::testlog::log_lock();
        crate::testlog::captured_log().lock().unwrap().clear();
        let (url, _) = answering(
            "/v1/filter-tools",
            401,
            r#"{"error":"missing or invalid bearer token"}"#.to_string(),
        )
        .await;
        let w = hook(url, FailMode::Open, Duration::from_secs(0));

        let m = w
            .measure_shadow_prune("agent://t/a", "r", &[("gh_api".to_string(), 40)])
            .await;

        assert_eq!(
            m,
            ShadowPruneMeasurement::default(),
            "a refusal measures nothing"
        );
        let log =
            String::from_utf8_lossy(&crate::testlog::captured_log().lock().unwrap()).to_string();
        let line = log
            .lines()
            .find(|l| {
                l.contains("wardryx filter-tools call failed")
                    && l.contains("missing or invalid bearer token")
            })
            .unwrap_or_else(|| panic!("one warn line quoting the refusal, got:\n{log}"));
        assert!(line.contains("401"), "{line}");
        assert!(
            !line.contains("request failed"),
            "the request did not fail, the PDP answered: {line}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_non_2xx_names_its_status_and_the_failmode_is_unchanged() {
        for (status, body, failmode, detail) in [
            (
                401,
                r#"{"error":"unauthorized"}"#,
                FailMode::Closed,
                "unauthorized",
            ),
            (403, r#"{"error":"forbidden"}"#, FailMode::Open, "forbidden"),
            (
                500,
                "internal oops, not json",
                FailMode::Closed,
                "Internal Server Error",
            ),
            (503, "", FailMode::Open, "Service Unavailable"),
            // wardryx's shape with nothing in it says nothing: the standard
            // phrase stands in, never an empty quote.
            (400, r#"{"error":"  "}"#, FailMode::Open, "Bad Request"),
            // A status with no standard phrase still names itself.
            (599, "", FailMode::Closed, "no reason given"),
        ] {
            let (url, _) = answering_pdp(status, body.to_string()).await;
            let w = hook(url, failmode, Duration::from_secs(0));
            let outcome = w.decide(ctx_for("agent://t/a")).await;
            let expected = match failmode {
                FailMode::Open => WardryxDecision::Allow,
                FailMode::Closed => WardryxDecision::Deny,
            };
            assert_eq!(outcome.decision, expected, "status {status}");
            assert!(outcome.unreachable, "status {status}");
            let reason = outcome.reason.unwrap();
            assert!(reason.contains(&status.to_string()), "{status}: {reason}");
            assert!(reason.contains(detail), "{status}: {reason}");
            assert!(!reason.contains("not valid JSON"), "{status}: {reason}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refusal_is_counted_as_a_fallback_and_never_cached() {
        let (url, calls) = answering_pdp(401, r#"{"error":"unauthorized"}"#.to_string()).await;
        // A cache that WOULD reuse an answer, so reuse is observable.
        let w = hook(url, FailMode::Open, Duration::from_secs(60));

        w.decide(ctx_for("agent://t/a")).await;
        w.decide(ctx_for("agent://t/a")).await;

        assert_eq!(calls.load(Ordering::SeqCst), 2, "a refusal is never cached");
        let v = w.verdicts();
        assert_eq!(
            v.unreachable_fallbacks, 2,
            "counted as a fallback each time"
        );
        assert_eq!(
            (v.allow, v.deny, v.hold),
            (0, 0, 0),
            "and never as a verdict"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_token_admitted_allow_is_not_served_to_a_client_key_call() {
        // How the door knew the agent is part of the decision, so a verdict
        // reached on an agent token must not answer a static-key call for the
        // same agent and tools inside the TTL. The control: a repeat with the
        // same identity source IS a cache hit.
        let (url, calls) =
            answering_pdp(200, r#"{"decision":"allow","cacheable":true}"#.to_string()).await;
        let w = hook(url, FailMode::Open, Duration::from_secs(60));
        let token_ctx = || {
            let mut c = ctx_for("agent://t/a");
            c.identity_source = Some("agent-token".into());
            c
        };
        let mut by_key = ctx_for("agent://t/a");
        by_key.identity_source = Some("client-key".into());

        w.decide(token_ctx()).await;
        w.decide(by_key).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a client-key call must ask the PDP, not inherit a token-admitted allow"
        );
        w.decide(token_ctx()).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a repeat with the same identity source is still a cache hit"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_2xx_that_does_not_decode_stays_a_decode_error() {
        let (url, _) = answering_pdp(200, r#"{"not":"a decision"}"#.to_string()).await;
        let w = hook(url, FailMode::Open, Duration::from_secs(0));
        let reason = w.decide(ctx_for("agent://t/a")).await.reason.unwrap();
        assert!(reason.contains("not valid JSON"), "{reason}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pdp_nobody_can_reach_is_still_called_unreachable() {
        let w = hook(
            "http://127.0.0.1:1".into(),
            FailMode::Open,
            Duration::from_secs(0),
        );
        let reason = w.decide(ctx_for("agent://t/a")).await.reason.unwrap();
        assert!(reason.contains("unreachable"), "{reason}");
    }

    /// A PDP whose refusal never ends: a status line, then a chunked body
    /// written until the reader goes away. Raw TCP, because a handler here
    /// cannot stream an endless body without a dependency this crate lacks.
    async fn endless_refusal() -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut request = vec![0u8; 64 * 1024];
                    let _ = sock.read(&mut request).await;
                    let head = "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\n\
                                transfer-encoding: chunked\r\n\r\n";
                    if sock.write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let piece = "x".repeat(16 * 1024);
                    let chunk = format!("{:x}\r\n{piece}\r\n", piece.len());
                    while sock.write_all(chunk.as_bytes()).await.is_ok() {}
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refusal_whose_body_never_ends_is_reported_without_waiting_for_it() {
        let url = endless_refusal().await;
        let w = Wardryx::new(
            WardryxMode::Shadow,
            FailMode::Closed,
            url,
            None,
            Duration::from_secs(10),
            Duration::from_secs(0),
        );

        let started = Instant::now();
        let outcome = w.decide(ctx_for("agent://t/a")).await;
        let took = started.elapsed();

        assert!(
            took < Duration::from_secs(3),
            "the body is read to its cap and dropped, not to the 10 s timeout: {took:?}"
        );
        assert_eq!(
            outcome.decision,
            WardryxDecision::Deny,
            "failmode closed, unchanged"
        );
        let reason = outcome.reason.unwrap();
        assert!(reason.contains("400"), "{reason}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hostile_refusal_body_becomes_one_short_line() {
        let mut seed: u64 = 0x5eed_0924;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let pieces = [
            "\n",
            "\r",
            "\u{0}",
            "\u{1b}[31m",
            "\t",
            "é",
            "{",
            "\"",
            "x",
            "\u{202e}",
            "\u{200b}",
            "\u{2028}",
            "\u{85}",
        ];
        for round in 0..40 {
            let mut msg = String::new();
            for _ in 0..(next() % 3000) {
                msg.push_str(pieces[(next() % pieces.len() as u64) as usize]);
            }
            let body = if round % 2 == 0 {
                serde_json::json!({ "error": msg }).to_string()
            } else {
                msg.clone()
            };
            let (url, _) = answering_pdp(400, body).await;
            let w = hook(url, FailMode::Open, Duration::from_secs(0));
            let reason = w.decide(ctx_for("agent://t/a")).await.reason.unwrap();
            assert!(
                !reason
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{202e}' | '\u{200b}' | '\u{2028}')),
                "round {round}: a control or invisible character reached the reason: {reason:?}"
            );
            assert!(
                reason.chars().count() <= 300,
                "round {round}: {} characters",
                reason.chars().count()
            );
            assert!(reason.contains("400"), "round {round}: {reason:?}");
        }
    }
    // -- the broker's decide request carries the concrete tool call --
    //
    // The MCP broker asks per `tools/call`, and until now it told the PDP only
    // the tool NAME. An argument-aware policy needs the call itself. These
    // tests hold the wire shape and its size cap; the broker's own wiring (the
    // secret handle, the target) is in `tests/it/mcp_broker.rs`.

    /// A stub PDP that keeps every request body it is sent, answers `allow`
    /// after `delay`, and so lets a test read what was ASKED.
    async fn capturing(delay: Duration) -> (String, std::sync::Arc<Mutex<Vec<serde_json::Value>>>) {
        let bodies = std::sync::Arc::new(Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&bodies);
        let app = axum::Router::new().route(
            "/v1/decide",
            axum::routing::post(move |axum::Json(b): axum::Json<serde_json::Value>| {
                let sink = std::sync::Arc::clone(&sink);
                async move {
                    sink.lock().unwrap().push(b);
                    tokio::time::sleep(delay).await;
                    axum::Json(serde_json::json!({ "decision": "allow" }))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });
        (format!("http://{addr}"), bodies)
    }

    fn ctx_with_call(call: ToolCall) -> DecideContext {
        DecideContext {
            tool_names: vec![call.name.clone()],
            tool_call: Some(call),
            ..ctx_for("agent://t/a")
        }
    }

    #[test]
    fn a_call_under_the_cap_keeps_its_arguments_exactly() {
        let args = serde_json::json!({"repo": "a/b", "n": 3, "nested": {"k": [1, 2, null]}});
        let c = ToolCall::new("gh_api", Some(&args), "github");
        assert_eq!(c.arguments.as_ref(), Some(&args));
        assert!(!c.arguments_truncated);
        assert_eq!((c.name.as_str(), c.target.as_str()), ("gh_api", "github"));
    }

    #[test]
    fn a_call_over_the_cap_loses_its_arguments_and_says_so() {
        let args = serde_json::json!({ "blob": "x".repeat(TOOL_CALL_ARGUMENTS_CAP_BYTES * 2) });
        let c = ToolCall::new("t", Some(&args), "s");
        assert_eq!(c.arguments, None, "an over-cap object must not be sent");
        assert!(
            c.arguments_truncated,
            "the PDP must be told it was left out"
        );
    }

    #[test]
    fn the_cap_is_on_serialized_bytes_and_inclusive() {
        // A JSON string serializes as its characters plus two quotes.
        let exactly = serde_json::Value::String("a".repeat(TOOL_CALL_ARGUMENTS_CAP_BYTES - 2));
        let c = ToolCall::new("t", Some(&exactly), "s");
        assert_eq!(c.arguments.as_ref(), Some(&exactly), "12288 bytes fits");
        assert!(!c.arguments_truncated);

        let one_over = serde_json::Value::String("a".repeat(TOOL_CALL_ARGUMENTS_CAP_BYTES - 1));
        let c = ToolCall::new("t", Some(&one_over), "s");
        assert_eq!(c.arguments, None, "12289 bytes does not");
        assert!(c.arguments_truncated);
    }

    #[test]
    fn a_thirteen_kib_call_is_sent_truncated_so_the_pdp_decides() {
        // The defect of 2026-10-13: at a 16 KiB cap a 13 KiB object was sent
        // whole, Wardryx refused it with 400, and the failmode decided.
        let args = serde_json::json!({ "blob": "x".repeat(13 * 1024) });
        let c = ToolCall::new("t", Some(&args), "s");
        assert_eq!(c.arguments, None, "13 KiB is over the 12 KiB policy bound");
        assert!(c.arguments_truncated);
    }

    #[test]
    fn a_call_with_no_arguments_is_not_called_truncated() {
        let c = ToolCall::new("t", None, "s");
        assert_eq!(c.arguments, None);
        assert!(!c.arguments_truncated, "absent is not the same as cut");
    }

    #[test]
    fn arguments_that_serialize_to_exactly_the_cap_in_many_shapes_never_panic() {
        // A seeded sweep across the boundary with several value shapes: the
        // answer must flip at one byte and nowhere else.
        let mut seed: u64 = 0x2026_1004;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..200 {
            let n = (next() % 40) as usize;
            let pad = (next() % 64) as usize;
            let mut items = Vec::new();
            for i in 0..n {
                items.push(serde_json::json!({ "k": i, "s": "é".repeat((next() % 900) as usize) }));
            }
            let value = serde_json::json!({ "items": items, "pad": "p".repeat(pad) });
            let len = serde_json::to_vec(&value).unwrap().len();
            let c = ToolCall::new("t", Some(&value), "s");
            if len <= TOOL_CALL_ARGUMENTS_CAP_BYTES {
                assert_eq!(
                    c.arguments.as_ref(),
                    Some(&value),
                    "round {round}, {len} bytes"
                );
                assert!(!c.arguments_truncated, "round {round}, {len} bytes");
            } else {
                assert_eq!(c.arguments, None, "round {round}, {len} bytes");
                assert!(c.arguments_truncated, "round {round}, {len} bytes");
            }
        }
    }

    /// Invariant 179: only a hold of a tool call reads `approval_delivery`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn approval_delivery_is_read_for_a_held_tool_call_and_never_for_a_model_call() {
        let held = serde_json::json!({
            "decision": "hold", "approval_id": "appr-1", "approval_delivery": "retry"
        });
        let (url, _) = answering_pdp(200, held.to_string()).await;
        let w = hook(url, FailMode::Closed, Duration::from_secs(0));

        let call = w.decide(ctx_with_call(ToolCall::new("t", None, "s"))).await;
        assert!(call.retry_same_call, "a held tool call: {call:?}");
        let model = w.decide(ctx_for("agent://t/a")).await;
        assert!(!model.retry_same_call, "a model call: {model:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_wire_body_for_a_call_names_the_call() {
        let (url, bodies) = capturing(Duration::ZERO).await;
        let w = hook(url, FailMode::Closed, Duration::from_secs(0));
        let args = serde_json::json!({ "repo": "a/b" });
        w.decide(ctx_with_call(ToolCall::new(
            "gh_api",
            Some(&args),
            "github",
        )))
        .await;
        let b = bodies.lock().unwrap().pop().expect("asked");
        assert_eq!(
            b["tool_call"],
            serde_json::json!({ "name": "gh_api", "arguments": { "repo": "a/b" }, "target": "github" }),
            "{b}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_oversized_call_goes_out_as_valid_json_without_arguments_and_flagged() {
        let (url, bodies) = capturing(Duration::ZERO).await;
        let w = hook(url, FailMode::Closed, Duration::from_secs(0));
        let args = serde_json::json!({ "blob": "x".repeat(100_000) });
        w.decide(ctx_with_call(ToolCall::new("t", Some(&args), "s")))
            .await;
        let b = bodies.lock().unwrap().pop().expect("asked");
        let call = b["tool_call"].as_object().expect("tool_call object");
        assert!(!call.contains_key("arguments"), "{b}");
        assert_eq!(call["arguments_truncated"], serde_json::json!(true));
        assert_eq!(call["name"], serde_json::json!("t"));
        assert!(
            b.to_string().len() < 2_000,
            "the oversized object must not ride along in any other member: {} bytes",
            b.to_string().len()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_decide_with_no_call_has_no_tool_call_member_at_all() {
        let (url, bodies) = capturing(Duration::ZERO).await;
        let w = hook(url, FailMode::Closed, Duration::from_secs(0));
        w.decide(ctx_for("agent://t/a")).await;
        let b = bodies.lock().unwrap().pop().expect("asked");
        assert!(
            !b.as_object().unwrap().contains_key("tool_call"),
            "the LLM path's body must be unchanged: {b}"
        );
    }

    /// The agent's token is sent exactly as the context carries it, and a
    /// context that carries none sends no member at all, so a static-key
    /// decide's body is what it was before the field existed (invariant 140).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_wire_body_carries_the_agent_token_only_when_the_call_had_one() {
        let (url, bodies) = capturing(Duration::ZERO).await;
        let w = hook(url, FailMode::Closed, Duration::from_secs(0));
        let mut with = ctx_for("agent://t/a");
        with.agent_token = Some("eyJ.tok.sig".to_string());
        with.agent_dpop_proof = Some("eyJ.prf.sig".to_string());
        w.decide(with).await;
        let b = bodies.lock().unwrap().pop().expect("asked");
        assert_eq!(b["agent_token"], serde_json::json!("eyJ.tok.sig"), "{b}");
        assert_eq!(
            b["agent_dpop_proof"],
            serde_json::json!("eyJ.prf.sig"),
            "{b}"
        );
        w.decide(ctx_for("agent://t/b")).await;
        let b = bodies.lock().unwrap().pop().expect("asked");
        assert!(
            !b.as_object().unwrap().contains_key("agent_token")
                && !b.as_object().unwrap().contains_key("agent_dpop_proof"),
            "a call with no token must send no member: {b}"
        );
    }

    // -- the tool path's own timeout --

    // Named `the_tool_timeout_defaults_to_the_shared_budget` until 2026-10-12,
    // when an unset shared value stopped being a budget the tool path takes
    // (invariant 74): the expectations are written out, never read from the
    // constant, so a changed default fails here.
    #[test]
    fn an_unset_tool_timeout_takes_the_shared_budget_the_operator_set_or_1000() {
        for raw in [None, Some(""), Some("   ")] {
            assert_eq!(tool_timeout_ms_from(raw, Some(50)), 50, "{raw:?}");
            assert_eq!(tool_timeout_ms_from(raw, Some(1234)), 1234, "{raw:?}");
            assert_eq!(tool_timeout_ms_from(raw, None), 1000, "{raw:?}");
        }
    }

    #[test]
    fn a_set_tool_timeout_is_read_and_a_set_unusable_one_is_the_shared_budget() {
        assert_eq!(tool_timeout_ms_from(Some("2000"), Some(50)), 2000);
        assert_eq!(tool_timeout_ms_from(Some(" 750 "), Some(50)), 750);
        assert_eq!(tool_timeout_ms_from(Some("2000"), None), 2000);
        for junk in [
            "abc",
            "-5",
            "0",
            "1.5",
            "1e3",
            "5s",
            "99999999999999999999999",
        ] {
            assert_eq!(tool_timeout_ms_from(Some(junk), Some(50)), 50, "{junk:?}");
        }
    }

    fn vars<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn the_environment_names_reach_the_tool_timeout() {
        let w = Wardryx::from_vars_observe(vars(&[
            ("TOKENFUSE_WARDRYX_URL", "http://pdp"),
            ("TOKENFUSE_WARDRYX_MODE", "enforce"),
            ("TOKENFUSE_WARDRYX_TIMEOUT_MS", "80"),
            ("TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS", "900"),
        ]))
        .unwrap();
        assert_eq!(w.tool_timeout(), Duration::from_millis(900));
        assert_eq!(
            w.client.as_ref().unwrap().timeout,
            Duration::from_millis(80)
        );
    }

    #[test]
    fn with_only_the_shared_timeout_set_the_tool_path_gets_it_too() {
        let w = Wardryx::from_vars_observe(vars(&[
            ("TOKENFUSE_WARDRYX_URL", "http://pdp"),
            ("TOKENFUSE_WARDRYX_MODE", "enforce"),
            ("TOKENFUSE_WARDRYX_TIMEOUT_MS", "80"),
        ]))
        .unwrap();
        assert_eq!(w.tool_timeout(), Duration::from_millis(80));
        // This test also asserted, until 2026-10-12, that with nothing set
        // the tool path took the model path's 50 ms. That was the defect
        // invariant 74 now records (a deny slower than 50 ms failed open), so
        // the half is gone; the unset case is
        // `with_nothing_set_the_tool_path_waits_1000_ms_and_the_model_path_50`.
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tool_call_gets_the_tool_budget_and_a_model_call_keeps_the_shared_one() {
        // The PDP takes 300 ms. The shared budget is 80 ms, the tool budget 3 s.
        let (url, _) = capturing(Duration::from_millis(300)).await;
        let w = Wardryx::new(
            WardryxMode::Enforce,
            FailMode::Closed,
            url,
            None,
            Duration::from_millis(80),
            Duration::ZERO,
        )
        .with_tool_timeout(Duration::from_secs(3));

        let call = w.decide(ctx_with_call(ToolCall::new("t", None, "s"))).await;
        assert_eq!(call.decision, WardryxDecision::Allow, "{:?}", call.reason);
        assert!(!call.unreachable, "the tool path waited and got a verdict");

        let model = w.decide(ctx_for("agent://t/a")).await;
        assert!(
            model.unreachable,
            "the LLM path must not inherit the longer budget"
        );
        assert_eq!(model.decision, WardryxDecision::Deny, "failmode closed");
    }

    // -- the tool path waits for the policy plane (invariant 74) --
    //
    // The precedence for a decide that carries a tool call: its own variable
    // when usable, else a shared value the operator set, else 1000 ms. The
    // model path keeps 50 ms. Each test goes through `from_vars`, the function
    // `from_env` is, so the environment names and the precedence are read
    // together.

    /// The hook a deployment gets from exactly these variables, plus a URL and
    /// `enforce` so a client exists to carry the model path's deadline.
    fn hook_from(pairs: &[(&str, &str)]) -> Wardryx {
        let mut all = vec![
            ("TOKENFUSE_WARDRYX_URL", "http://pdp"),
            ("TOKENFUSE_WARDRYX_MODE", "enforce"),
        ];
        all.extend_from_slice(pairs);
        Wardryx::from_vars_observe(vars(&all)).unwrap()
    }

    /// (model path, tool path), in milliseconds.
    fn deadlines(w: &Wardryx) -> (u128, u128) {
        (
            w.client.as_ref().expect("a client").timeout.as_millis(),
            w.tool_timeout().as_millis(),
        )
    }

    /// A writer for a subscriber scoped to one test's own thread, so the lines
    /// it counts are the ones that test caused and no other test's.
    #[derive(Clone, Default)]
    struct Lines(std::sync::Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Lines {
        type Writer = Lines;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Build the hook from `pairs` under a subscriber of its own and return it
    /// with every line it logged.
    fn hook_logging(pairs: &[(&str, &str)]) -> (Wardryx, String) {
        let lines = Lines::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(lines.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish();
        let w = tracing::subscriber::with_default(subscriber, || hook_from(pairs));
        let log = String::from_utf8_lossy(&lines.0.lock().unwrap()).to_string();
        (w, log)
    }

    #[test]
    fn with_nothing_set_the_tool_path_waits_1000_ms_and_the_model_path_50() {
        assert_eq!(
            deadlines(&hook_from(&[])),
            (50, 1000),
            "(model path, tool path) with no timeout variable set"
        );
    }

    #[test]
    fn an_explicit_shared_timeout_is_the_deadline_of_both_paths() {
        for (shared, ms) in [("50", 50), ("80", 80), ("2500", 2500)] {
            assert_eq!(
                deadlines(&hook_from(&[("TOKENFUSE_WARDRYX_TIMEOUT_MS", shared)])),
                (ms, ms),
                "TOKENFUSE_WARDRYX_TIMEOUT_MS={shared} is the operator's choice for both paths"
            );
        }
    }

    #[test]
    fn the_tool_paths_own_variable_wins_over_the_shared_one_and_the_default() {
        assert_eq!(
            deadlines(&hook_from(&[("TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS", "900")])),
            (50, 900)
        );
        assert_eq!(
            deadlines(&hook_from(&[
                ("TOKENFUSE_WARDRYX_TIMEOUT_MS", "80"),
                ("TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS", "900"),
            ])),
            (80, 900)
        );
        // Shorter than the shared value is the operator's to choose too.
        assert_eq!(
            deadlines(&hook_from(&[
                ("TOKENFUSE_WARDRYX_TIMEOUT_MS", "80"),
                ("TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS", "30"),
            ])),
            (80, 30)
        );
    }

    #[test]
    fn an_unusable_tool_timeout_falls_back_by_the_precedence_and_warns_once() {
        let warned = |log: &str| {
            log.lines()
                .filter(|l| l.contains("WARN") && l.contains("TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS"))
                .count()
        };

        // Nothing else set: the tool path's own default, one warning naming
        // the value.
        let (w, log) = hook_logging(&[("TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS", "abc")]);
        assert_eq!(deadlines(&w), (50, 1000), "{log}");
        assert_eq!(warned(&log), 1, "exactly one warning: {log}");
        assert!(log.contains("abc"), "the warning names the value: {log}");

        // A shared value set: that value, one warning.
        let (w, log) = hook_logging(&[
            ("TOKENFUSE_WARDRYX_TIMEOUT_MS", "80"),
            ("TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS", "0"),
        ]);
        assert_eq!(deadlines(&w), (80, 80), "{log}");
        assert_eq!(warned(&log), 1, "exactly one warning: {log}");

        // Blank is unset, which is not a mistake and says nothing.
        let (w, log) = hook_logging(&[("TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS", "  ")]);
        assert_eq!(deadlines(&w), (50, 1000), "{log}");
        assert_eq!(warned(&log), 0, "no warning for a blank value: {log}");
    }

    #[test]
    fn an_unreadable_shared_timeout_is_not_an_operators_choice() {
        // The model path reads an unparseable shared value as unset (its 50 ms,
        // unchanged); the tool path reads it the same way and so takes its own
        // default rather than the model path's.
        for junk in ["", "abc", "1.5"] {
            assert_eq!(
                deadlines(&hook_from(&[("TOKENFUSE_WARDRYX_TIMEOUT_MS", junk)])),
                (50, 1000),
                "TOKENFUSE_WARDRYX_TIMEOUT_MS={junk:?}"
            );
        }
    }

    // -- F-006 (agent-security review 2026-10-17): enforce fails closed unless
    // an operator chose open --
    //
    // Measured 2026-10-17 on the bare binary: a policy that denied a tool
    // denied it while wardryx was up and allowed it four seconds after wardryx
    // stopped, with `x-fuse-wardryx: allow` and no sign the PDP was not asked.

    #[test]
    fn enforce_with_no_failmode_fails_closed() {
        let w = hook_from(&[]);
        assert_eq!(
            w.failmode,
            FailMode::Closed,
            "an enforcing hook nobody configured a failmode for must not turn an outage into allow"
        );
    }

    #[test]
    fn enforce_with_a_blank_failmode_fails_closed_too() {
        // Blank is unset (invariant 98's rule), so it gets the same default.
        let w = hook_from(&[("TOKENFUSE_WARDRYX_FAILMODE", "  ")]);
        assert_eq!(w.failmode, FailMode::Closed);
    }

    #[test]
    fn an_explicit_open_still_opens_under_enforce() {
        let w = hook_from(&[("TOKENFUSE_WARDRYX_FAILMODE", "open")]);
        assert_eq!(w.failmode, FailMode::Open, "open is one variable away");
    }

    #[test]
    fn shadow_with_no_failmode_is_unchanged() {
        // Shadow blocks nothing whatever the failmode says, so its default is
        // left where it was.
        let w = Wardryx::from_vars_observe(vars(&[
            ("TOKENFUSE_WARDRYX_URL", "http://pdp"),
            ("TOKENFUSE_WARDRYX_MODE", "shadow"),
        ]))
        .unwrap();
        assert_eq!(w.failmode, FailMode::Open);
    }
}
