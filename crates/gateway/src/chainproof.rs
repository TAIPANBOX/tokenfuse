//! Turning a delegation token into a chain the PDP may believe.
//!
//! # What was wrong before this file
//!
//! Wardryx gained `deny_if_chain_unproven`, `max_chain_depth` and
//! `require_root_principal`, and this gateway sent it a chain taken from the
//! `x-fuse-on-behalf-of` header. So a depth cap of three capped a number the
//! CALLER chose, and `deny_if_chain_unproven` denied on the strength of a
//! claim. vouchryx issues a token that settles the question and two languages
//! can verify one; until this file, no request path called either.
//!
//! # One place, because there are two doors
//!
//! The MCP broker and the LLM proxy both build a `DecideContext`, and both took
//! the chain from the same header. A rule written twice is a rule that will be
//! two rules, which is most of what went wrong in this estate this week. The
//! composition rule lives here and both doors call it.
//!
//! # The rule
//!
//! - **No token: nothing changes.** The header chain is forwarded exactly as
//!   before and `chain_proven` is false. That is what makes this additive: a
//!   deployment that configures nothing is byte for byte what it was, and the
//!   PDP now hears "nobody proved this" instead of hearing nothing.
//! - **A token that verifies wins.** `on_behalf_of` comes from the token, not
//!   from the header, and `chain_proven` is true.
//! - **A token that does not verify is a refusal, never a fall-back.** This is
//!   `mcpdoor`'s rule one field over: a credential honoured with its binding
//!   skipped is a failure that looks exactly like it is working.
//! - **A token plus a header that says something else is a refusal.** Not a
//!   silent preference for the verified one. A caller sending both is either
//!   confused or probing which one this code believes, and answering that
//!   question quietly is how a downgrade hides. It is compared as a SET as
//!   well as in order, so neither a reordering nor an extra name passes.
//!
//! # What this does NOT do
//!
//! It does not check that the chain is ordered root-first: that is a property
//! of how the issuer BUILT the list and cannot be read off the finished one,
//! which `tokenfuse_delegation::VerifiedDelegation::chain` says in its own
//! words. It does not authorize anything; it hands the PDP a fact and the PDP
//! decides. And it says nothing about the upstream leg: nothing is signed on
//! the way out.

use std::sync::Arc;

use axum::http::HeaderMap;
use tokenfuse_delegation::{
    verify_delegation, DelegationConfig, KeySource, Refusal, VerifiedAgent, VerifiedDelegation,
};

/// The header a person's delegation token travels in BESIDE an agent token
/// (CLAUDE.md invariant 147).
///
/// `Authorization` already holds the agent's own token, which is the door
/// credential and acts for nobody (invariant 123), so a call that also acts
/// for a person needs a second slot for the token that says so. Read only when
/// an agent token admitted the call; anywhere else it is refused rather than
/// ignored, see [`resolve_at_door`].
pub const DELEGATION_HEADER: &str = "x-fuse-delegation";

/// The RFC 9449 proof made for the token in [`DELEGATION_HEADER`]: signed by
/// the key the agent token is bound to, for this request's method and URL, and
/// naming the delegation in `ath`. A header of its own because `DPoP` already
/// carries the agent token's proof, and one proof names one token.
pub const DELEGATION_PROOF_HEADER: &str = "x-fuse-delegation-dpop";

/// The most entries a declared chain may carry: agent-passport SPEC 5.1's
/// "Maximum chain depth is 32 entries", read from the delegation crate rather
/// than retyped, so the header cap and the token cap are one number.
///
/// SPEC 5.1 states the bound on the chain ITSELF; proving a chain (5.2) is
/// optional and additive. The v0.2 envelope pins `maxItems: 32` on
/// `on_behalf_of` and `agent-conform` runs the record's validator on every
/// line, so a chain longer than this is one no consumer will hold, whether or
/// not anybody verified it. Measured 2026-09-17 with no issuer configured
/// (tokenfuse#297): forty entries were forwarded, answered 200, and every
/// event of that request would have carried a chain the record refuses.
pub const MAX_CHAIN_ENTRIES: usize = tokenfuse_delegation::MAX_CHAIN_ENTRIES;

/// A declared chain longer than [`MAX_CHAIN_ENTRIES`]: refused on parse, at
/// both doors, before anything is resolved, reserved or forwarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainOverCap {
    /// How many entries the header carried.
    pub entries: usize,
}

/// Split the raw `x-fuse-on-behalf-of` value into the ordered, root-first
/// chain (agent-passport SPEC 5: comma-separated, entries trimmed, empty
/// entries dropped), and refuse one longer than the cap.
///
/// Entries are still opaque strings here: the acyclic rule and the
/// `agent://`/`user://` scheme rule are applied to a TOKEN's chain by the
/// delegation crate and are not applied to a declared chain by this
/// function. That is a stated limit, not an oversight: the cap is what the
/// 2026-09-17 run measured as missing, and widening the parse is a separate
/// decision. An absent header is an empty chain, SPEC 5's "acts
/// autonomously".
pub fn declared_chain(raw: Option<&str>) -> Result<Vec<String>, ChainOverCap> {
    let chain: Vec<String> = raw
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if chain.len() > MAX_CHAIN_ENTRIES {
        return Err(ChainOverCap {
            entries: chain.len(),
        });
    }
    Ok(chain)
}

/// The verifier plus what the operator configured, or nothing at all.
///
/// Absent is the default and the common case. `Option<Arc<..>>` rather than a
/// bool plus fields, so "off" cannot be represented as "on with empty config",
/// which is the shape that silently trusts every token.
pub struct Proving {
    pub cfg: DelegationConfig,
    /// The absolute origin this gateway is reached at, no path: what a proof's
    /// `htu` is compared against once the door has appended its own route.
    ///
    /// The ORIGIN is configured and the PATH is not, because the path is a
    /// fact the code knows and the origin is a fact only the deployment knows.
    /// A gateway behind a proxy cannot read its own external origin off the
    /// request, and letting it try is how `htu` ends up agreeing with anything.
    pub origins: Vec<String>,
}

impl Proving {
    /// The URL a proof on this request must name: one configured origin plus `path`, see
    /// [`tokenfuse_dpop::origin::expected_url`]. Never a `Host` header.
    pub fn expected_url(&self, proof: Option<&str>, path: &str) -> String {
        tokenfuse_dpop::origin::expected_url(&self.origins, proof, path)
    }
}

pub type ChainProof = Option<Arc<Proving>>;

/// What one request's credentials resolved to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chain {
    /// Nobody proved anything. The header chain stands, as a claim.
    Claimed(Vec<String>),
    /// A token verified, and this is what it said, plus what proved it.
    ///
    /// The proof travels with the chain rather than beside it, because a chain
    /// that arrives without its proof cannot be told apart from one nobody
    /// proved. SPEC 5.2 reads an absent proof as NOT proven, so the two must
    /// not be separable by a call site that forgets one of them.
    Proven {
        chain: Vec<String>,
        proof: tokenfuse_core::agent_event::DelegationProof,
    },
    /// Refused, and the wire must not distinguish these from each other.
    Refused(ChainRefusal),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainRefusal {
    /// A token was presented and did not verify. Carries the delegation
    /// crate's own [`Refusal`], so the OPERATOR's log can tell a revoked
    /// token from a forged one; the WIRE must still answer both the same way
    /// (see `proxy::delegation_refused_response`), which is why this is never
    /// matched on outside a `tracing::warn!` field.
    BadToken(Refusal),
    /// A token verified and the caller also declared a different chain.
    Contradicted,
    /// With agent tokens on, the proof's `jti` was used before inside its
    /// window: every proof this process verifies is then single-use.
    Replayed,
    /// A delegation in [`DELEGATION_HEADER`] on a call no agent token
    /// admitted: there is no agent for it to be checked against.
    Unanchored,
    /// A delegation beside an agent token, bound to a different key than the
    /// agent token is: the two were not issued to one holder.
    NotTheAgentsKey,
    /// A delegation beside an agent token whose last actor is not the agent
    /// the token proves: it authorises somebody else to act.
    NotTheAgentsChain,
}

/// What one request presented to the chain door, read from its headers once,
/// so the two doors cannot read them two ways.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Presented<'a> {
    /// A `DPoP`-scheme credential in `Authorization` ([`dpop_credential`]).
    pub authorization: Option<&'a str>,
    /// The RFC 9449 `DPoP` header.
    pub proof: Option<&'a str>,
    /// [`DELEGATION_HEADER`]. A header the caller sent is `Some` even when
    /// its value is blank or not text: a credential slot somebody filled is
    /// never read as one nobody filled.
    pub delegation: Option<&'a str>,
    /// [`DELEGATION_PROOF_HEADER`], read the same way.
    pub delegation_proof: Option<&'a str>,
    /// Either delegation header arrived more than once.
    pub repeated: bool,
}

/// Read [`Presented`] from a request's headers.
pub fn presented(headers: &HeaderMap) -> Presented<'_> {
    Presented {
        authorization: dpop_credential(text(headers, "authorization")),
        proof: text(headers, crate::mcpdoor::PROOF_HEADER),
        delegation: filled(headers, DELEGATION_HEADER),
        delegation_proof: filled(headers, DELEGATION_PROOF_HEADER),
        repeated: [DELEGATION_HEADER, DELEGATION_PROOF_HEADER]
            .iter()
            .any(|name| headers.get_all(*name).iter().count() > 1),
    }
}

/// A header's value as text, `None` when absent or not text.
fn text<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// A header the caller sent, trimmed, `""` when its value is not text.
fn filled<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers
        .get(name)
        .map(|v| v.to_str().map(str::trim).unwrap_or_default())
}

/// Read a `DPoP`-scheme credential out of an `Authorization` header.
///
/// RFC 9449's own scheme, so a token bound to a key is presented as one rather
/// than as a bearer credential that happens to have a `cnf` claim. A `Bearer`
/// value is deliberately NOT read here: this gateway's bearer credential is
/// `x-fuse-key`, and quietly accepting a delegation token in the bearer slot
/// would be the same door twice under two names.
pub fn dpop_credential(authorization: Option<&str>) -> Option<&str> {
    let v = authorization?.trim();
    let rest = v
        .strip_prefix("DPoP ")
        .or_else(|| v.strip_prefix("dpop "))?;
    let rest = rest.trim();
    (!rest.is_empty()).then_some(rest)
}

/// Resolve one request's chain. See the module docs for the rule.
#[allow(clippy::too_many_arguments)]
pub fn resolve(
    cfg: &ChainProof,
    token: Option<&str>,
    proof: Option<&str>,
    method: &str,
    url: &str,
    declared: &[String],
    now: i64,
    revoked: impl Fn(&str, &str, i64) -> bool,
    tokens: &crate::agenttoken::Tokens,
) -> Chain {
    let (Some(proving), Some(token)) = (cfg.as_ref(), token) else {
        // Either the operator configured no issuer, or the caller presented no
        // token. Both mean the same thing to the PDP and neither is an error:
        // a chain nobody proved is still a chain somebody wants acted on.
        return Chain::Claimed(declared.to_vec());
    };

    let verified = match verify(proving, token, proof, method, url, now, revoked) {
        Ok(v) => v,
        Err(why) => return Chain::Refused(why),
    };

    // With agent tokens on (invariant 123), every proof this process verifies
    // is held to the agent-token door's rules: one that names an access token
    // must name this one, and none is good twice. Off, nothing here changes.
    if let Some(tokens) = tokens.as_ref() {
        let names_another = verified
            .proof_ath
            .as_deref()
            .is_some_and(|ath| ath != tokenfuse_dpop::access_token_hash(token));
        if names_another {
            return Chain::Refused(ChainRefusal::BadToken(Refusal::WrongKey));
        }
        if !tokens.first_use(&verified.proof_jti, now) {
            return Chain::Refused(ChainRefusal::Replayed);
        }
    }

    if !declared.is_empty() && !same_chain(declared, &verified.chain) {
        return Chain::Refused(ChainRefusal::Contradicted);
    }
    proven(proving, verified)
}

/// Resolve one request's chain at a door, given the agent token that admitted
/// the call, if one did. Both doors call this and nothing else.
///
/// # The rule (CLAUDE.md invariant 147)
///
/// - **No issuer configured: nothing changes.** Every chain is a claim, as
///   [`resolve`] has always answered.
/// - **An agent token admitted the call and a delegation rides beside it**
///   in [`DELEGATION_HEADER`]: the delegation is verified with its own proof
///   ([`DELEGATION_PROOF_HEADER`]), and must be bound to the agent token's key,
///   name the agent as its last actor, name itself in the proof's `ath`, use
///   its proof once, and pass the revocation list for every party it names.
///   Then the chain is the delegation's and it is proven.
/// - **An agent token admitted the call and no delegation rides beside it**:
///   the declared chain stays a claim, as it always did. `Authorization` held
///   the door credential, which acts for nobody.
/// - **A delegation in [`DELEGATION_HEADER`] with no agent token** is refused.
///   There is no agent to check it against, and ignoring it would hand the
///   policy plane an unproven chain from a caller who sent a proof.
/// - **Otherwise** [`resolve`] reads `Authorization`, as before.
#[allow(clippy::too_many_arguments)]
pub fn resolve_at_door(
    cfg: &ChainProof,
    agent: Option<&VerifiedAgent>,
    presented: &Presented<'_>,
    method: &str,
    url: &str,
    declared: &[String],
    now: i64,
    revoked: impl Fn(&str, &str, i64) -> bool,
    tokens: &crate::agenttoken::Tokens,
) -> Chain {
    let Some(proving) = cfg.as_ref() else {
        return Chain::Claimed(declared.to_vec());
    };
    match (agent, presented.delegation) {
        // Two delegations, or two proofs, is a caller asking which one this
        // code believes; the answer is neither.
        (Some(_), Some(_)) if presented.repeated => {
            Chain::Refused(ChainRefusal::BadToken(Refusal::Malformed))
        }
        (Some(agent), Some(token)) => beside_agent(
            proving,
            agent,
            token,
            presented.delegation_proof,
            method,
            url,
            declared,
            now,
            revoked,
            tokens,
        ),
        (Some(_), None) => Chain::Claimed(declared.to_vec()),
        (None, Some(_)) => Chain::Refused(ChainRefusal::Unanchored),
        (None, None) => resolve(
            cfg,
            presented.authorization,
            presented.proof,
            method,
            url,
            declared,
            now,
            revoked,
            tokens,
        ),
    }
}

/// A delegation that rides beside the agent token which admitted the call.
#[allow(clippy::too_many_arguments)]
fn beside_agent(
    proving: &Proving,
    agent: &VerifiedAgent,
    token: &str,
    proof: Option<&str>,
    method: &str,
    url: &str,
    declared: &[String],
    now: i64,
    revoked: impl Fn(&str, &str, i64) -> bool,
    tokens: &crate::agenttoken::Tokens,
) -> Chain {
    // An agent token is admitted only with that door on, so this has a replay
    // cache; without one a proof could not be held to one use.
    let Some(tokens) = tokens.as_ref() else {
        return Chain::Refused(ChainRefusal::Unanchored);
    };
    let verified = match verify(proving, token, proof, method, url, now, revoked) {
        Ok(v) => v,
        Err(why) => return Chain::Refused(why),
    };
    // RFC 9449 4.2, required here and not only when present: this path is new,
    // so no client predates it, and without `ath` the proof could have been
    // made for any token bound to the same key.
    let ath = tokenfuse_dpop::access_token_hash(token);
    if verified.proof_ath.as_deref() != Some(ath.as_str()) {
        return Chain::Refused(ChainRefusal::BadToken(Refusal::WrongKey));
    }
    if verified.jkt != agent.jkt {
        return Chain::Refused(ChainRefusal::NotTheAgentsKey);
    }
    // `chain_of` puts the current actor LAST (see `proven_actor`). Compared
    // exactly: the agent token's subject is canonical (the door refused it
    // otherwise), and a near match is somebody else.
    if verified.chain.last() != Some(&agent.subject) {
        return Chain::Refused(ChainRefusal::NotTheAgentsChain);
    }
    if !tokens.first_use(&verified.proof_jti, now) {
        return Chain::Refused(ChainRefusal::Replayed);
    }
    if !declared.is_empty() && !same_chain(declared, &verified.chain) {
        return Chain::Refused(ChainRefusal::Contradicted);
    }
    proven(proving, verified)
}

/// Verify a delegation token and its proof for this request.
fn verify(
    proving: &Proving,
    token: &str,
    proof: Option<&str>,
    method: &str,
    url: &str,
    now: i64,
    revoked: impl Fn(&str, &str, i64) -> bool,
) -> Result<VerifiedDelegation, ChainRefusal> {
    let url = proving.expected_url(proof, url);
    match verify_delegation(&proving.cfg, token, proof, method, &url, now, revoked) {
        Ok(v) => Ok(v),
        // Every refusal is the same answer on the wire, for the reason
        // `mcpdoor::DoorRefusal` gives: which of them it was is an oracle a
        // caller must not be handed. Matched exhaustively rather than with a
        // wildcard, so a variant added to `Refusal` later fails to compile here
        // instead of silently joining this arm.
        Err(
            reason @ (Refusal::Malformed
            | Refusal::BadSignature
            | Refusal::Issuer
            | Refusal::Audience
            | Refusal::Expired
            | Refusal::NotBound
            | Refusal::NoProof
            | Refusal::WrongKey
            | Refusal::Revoked
            | Refusal::NotYetValid),
        ) => Err(ChainRefusal::BadToken(reason)),
    }
}

/// The proven chain a verified delegation stands for, with what proved it.
fn proven(proving: &Proving, verified: VerifiedDelegation) -> Chain {
    // `iss` comes from the CONFIG rather than from the token, because
    // `verify_delegation` matched the token's `iss` against it exactly. Reading
    // it back off the token would record what the token claimed; reading it off
    // the config records what this deployment verified against.
    let proof = tokenfuse_core::agent_event::DelegationProof {
        jti: verified.jti,
        jkt: verified.jkt,
        iss: proving.cfg.issuer.clone(),
        exp: verified.expires_at,
    };
    Chain::Proven {
        chain: verified.chain,
        proof,
    }
}

/// The agent a PROVEN chain names as its current actor, if it names one.
///
/// # Why a proven chain may stand in for a header, and a claimed one may not
///
/// The record's `agent_id` came from `x-fuse-agent-id`, a header the caller
/// writes. Measured 2026-08-26 on a running gateway: a request carrying a
/// DPoP-bound, issuer-signed chain raised two `taint_raised` events in enforce
/// mode and BOTH were dropped, because that header was absent. An attack was
/// detected on the request with the strongest identity this gateway ever sees,
/// and the security record was empty.
///
/// A claimed chain must never do this. It is the same free-form weakness with
/// extra steps: a caller who can write the header can write the chain.
///
/// # The last element, and only when it is an agent
///
/// `chain_of` builds `[sub] + reverse(act)`, and RFC 8693 nests `act`
/// current-first, so after the reverse the current actor is LAST. The first
/// element is the root, usually a human.
///
/// A token with no `act` at all is the trap: the chain is then `[sub]` alone,
/// and `sub` may be `user://...`, a person calling directly with no agent
/// anywhere. Taking the last element unconditionally would put a natural person
/// into `agent_id`, which this estate refuses by name.
///
/// The check is the SCHEME and deliberately not the full grammar. An
/// off-grammar leaf like `agent://Acme/Bot` is still the proven actor, and this
/// repository's rule is to write, count and report a nonconforming id rather
/// than empty the log. A `user://` or `claimed:` leaf is different in kind, and
/// is never a fallback.
pub fn proven_actor(chain: &Chain) -> Option<&str> {
    let Chain::Proven { chain, .. } = chain else {
        return None;
    };
    chain.last().map(|leaf| leaf.trim()).filter(|leaf| {
        // The scheme AND something after it. `starts_with("agent://")`
        // alone accepts the bare scheme, which is not an identity and would
        // put `agent://` in the subject of a security record.
        leaf.strip_prefix("agent://")
            .is_some_and(|rest| !rest.is_empty())
    })
}

/// One warn line for a refused delegation chain, shared by both doors so
/// neither logs a shape the other does not.
///
/// The wire answer both doors give (`proxy::delegation_refused_response`) is
/// deliberately cause-free: `resolve`'s own module doc gives the reason, and
/// folding nine `Refusal` variants into one `ChainRefusal::BadToken` used to
/// fold them again here, so an operator saw `reason=BadToken` for a forged
/// signature and for a revoked, otherwise-valid token alike. This carries the
/// precise cause instead, at `warn`, and never the token itself.
pub(crate) fn log_delegation_refusal(door: &'static str, why: ChainRefusal) {
    match why {
        ChainRefusal::BadToken(cause) => {
            tracing::warn!(door, ?cause, "refused a delegation token");
        }
        ChainRefusal::Contradicted => {
            tracing::warn!(
                door,
                "refused a delegation token: the declared chain contradicted \
                 the verified one"
            );
        }
        ChainRefusal::Replayed => {
            tracing::warn!(
                door,
                "refused a delegation token: its proof was used before"
            );
        }
        ChainRefusal::Unanchored => {
            tracing::warn!(
                door,
                "refused a delegation token: x-fuse-delegation came on a call no agent token \
                 admitted"
            );
        }
        ChainRefusal::NotTheAgentsKey => {
            tracing::warn!(
                door,
                "refused a delegation token: it is bound to another key than the agent token \
                 beside it"
            );
        }
        ChainRefusal::NotTheAgentsChain => {
            tracing::warn!(
                door,
                "refused a delegation token: its last actor is not the agent its agent token \
                 proves"
            );
        }
    }
}

/// Order AND membership. Compared both ways on purpose: an equal-length
/// reordering has the same set, and an extra name has the same prefix, so
/// either comparison alone lets one of the two through.
///
/// `pub(crate)` (not private): `mcpbroker`'s XAA door (W3-tokenfuse) reuses
/// this exact rule for the same reason invariant 31 already states it once
/// for the declared-vs-token chain, rather than keeping a second copy.
pub(crate) fn same_chain(a: &[String], b: &[String]) -> bool {
    if a.len() != b.len() || a != b {
        return false;
    }
    let mut x: Vec<&String> = a.iter().collect();
    let mut y: Vec<&String> = b.iter().collect();
    x.sort();
    y.sort();
    x == y
}

/// Build the verifier from the environment, or `None` when no issuer is named.
///
/// Three variables, all required together, because two of the three is not a
/// weaker configuration but an ambiguous one:
///
/// - `TOKENFUSE_DELEGATION_JWKS`: a FILE holding the issuer's JWKS.
/// - `TOKENFUSE_DELEGATION_ISSUER`: the exact `iss`. Not a prefix; a prefix is
///   how a service ends up trusting `vouchryx.acme.example.evil.test`.
/// - `TOKENFUSE_DELEGATION_AUDIENCE`: the `aud` this deployment answers to.
///   May be empty, which accepts any and is a real choice for a single-tenant
///   deployment. Empty is therefore distinct from unset.
///
/// A file rather than a URL, and read once at startup, for the reason
/// `TOKENFUSE_CLOUD_OIDC_JWKS` gives and `mcpdoor` repeats: a fetch on the
/// request path makes this gateway's availability somebody else's website, and
/// a fetch at startup buys one deploy step while costing a boot-time dependency
/// on a third party. The operator's own deploy fetches it.
///
/// # It aborts rather than starting without what it was told to use
///
/// A misspelt path or a JWKS that does not parse means the operator asked for
/// verification and would silently get none, which is the failure that looks
/// exactly like it is working. Same choice, and the same exit code, as
/// `firewall::from_env` on a bad policy file.
/// The pure decision, given the two values `from_env` would read and a way
/// to read the file `jwks_path` names. Injected rather than read directly so
/// every refusal message is a unit test rather than a startup-only path: a
/// process-exiting function can only be proven by running the real binary
/// (`tests/it/xaa_startup.rs` does that once, for the wiring), and every OTHER
/// case belongs here instead.
///
/// `Ok(None)`: neither `issuer` nor `jwks_path` is set. `Ok(Some(cfg))`: both
/// were usable; `cfg.audience` is left empty, the caller's to set. `Err`: set
/// but unusable, and the caller's job is to print the message and exit(2).
///
/// Shared by `base_config_from_env` below (used by `from_env`, which
/// additionally requires `TOKENFUSE_DELEGATION_URL`, needed only for a
/// proof's `htu`) and by `xaadoor::from_values` (the MCP broker's XAA bearer
/// door, W3-tokenfuse, which never checks a proof and so never needs an
/// origin): without this split, turning XAA on would force an operator to
/// also configure a variable XAA never reads.
pub(crate) fn base_config_from_values(
    issuer: &str,
    jwks_path: &str,
    read: impl FnOnce(&str) -> std::io::Result<String>,
) -> Result<Option<DelegationConfig>, String> {
    let issuer = issuer.trim();
    let jwks_path = jwks_path.trim();
    if issuer.is_empty() && jwks_path.is_empty() {
        return Ok(None);
    }
    if issuer.is_empty() || jwks_path.is_empty() {
        return Err(
            "TOKENFUSE_DELEGATION_ISSUER and TOKENFUSE_DELEGATION_JWKS must be set together. \
             One without the other cannot verify anything, and starting anyway would mean \
             every delegation token is refused while the log says the door is on."
                .to_string(),
        );
    }
    let raw =
        read(jwks_path).map_err(|e| format!("TOKENFUSE_DELEGATION_JWKS ({jwks_path}): {e}"))?;
    let jwks = tokenfuse_delegation::parse_jwks(&raw)
        .map_err(|e| format!("TOKENFUSE_DELEGATION_JWKS ({jwks_path}) is not a JWKS: {e}"))?;
    if jwks.keys.is_empty() {
        return Err(format!(
            "TOKENFUSE_DELEGATION_JWKS ({jwks_path}) holds no keys, so every token would be \
             refused by a door reporting itself as on."
        ));
    }
    Ok(Some(DelegationConfig {
        jwks: jwks.into(),
        issuer: issuer.to_string(),
        audience: String::new(),
    }))
}

/// The env+fs wrapper around [`base_config_from_values`]. Still non-exiting:
/// both `from_env` and `xaadoor::from_env` call this and decide for
/// themselves how to report an `Err` and under which variable's name.
pub(crate) fn base_config_from_env() -> Result<Option<DelegationConfig>, String> {
    let issuer = std::env::var("TOKENFUSE_DELEGATION_ISSUER").unwrap_or_default();
    let jwks_path = std::env::var("TOKENFUSE_DELEGATION_JWKS").unwrap_or_default();
    base_config_from_values(&issuer, &jwks_path, |p: &str| std::fs::read_to_string(p))
}

pub async fn from_env(client: &reqwest::Client) -> ChainProof {
    let base = match crate::keysfeed::wanted(|k| std::env::var(k).ok()) {
        crate::keysfeed::Wanted::Refused(msg) => {
            eprintln!("tokenfuse: {msg}");
            std::process::exit(2);
        }
        crate::keysfeed::Wanted::On { url, interval_ms } => {
            let issuer = std::env::var("TOKENFUSE_DELEGATION_ISSUER").unwrap_or_default();
            match crate::keysfeed::start(client, &url, interval_ms, crate::keysfeed::FETCH_LIMIT)
                .await
            {
                Ok(live) => DelegationConfig {
                    jwks: KeySource::Live(live),
                    issuer: issuer.trim().to_string(),
                    audience: String::new(),
                },
                Err(why) => {
                    eprintln!(
                        "tokenfuse: {why}. A door that has never fetched its key set cannot \
                         verify a token, and would refuse every delegation while reporting \
                         itself as on."
                    );
                    std::process::exit(2);
                }
            }
        }
        crate::keysfeed::Wanted::Off => match base_config_from_env() {
            Ok(None) => return None,
            Ok(Some(cfg)) => cfg,
            Err(msg) => {
                eprintln!("tokenfuse: {msg}");
                std::process::exit(2);
            }
        },
    };
    let origin = std::env::var("TOKENFUSE_DELEGATION_URL").unwrap_or_default();
    let origins = match origins_from_values(
        &origin,
        &std::env::var("TOKENFUSE_DELEGATION_ORIGINS").unwrap_or_default(),
    ) {
        Ok(origins) => origins,
        Err(msg) => {
            eprintln!("tokenfuse: {msg}");
            std::process::exit(2);
        }
    };
    Some(Arc::new(Proving {
        cfg: DelegationConfig {
            audience: std::env::var("TOKENFUSE_DELEGATION_AUDIENCE").unwrap_or_default(),
            ..base
        },
        origins,
    }))
}

/// The origins a `Proving` is configured with: the single origin and the list, each
/// normalised, the union kept in order with duplicates dropped. A value that is not an origin
/// names the variable it came from, and no origin at all is refused by name.
pub(crate) fn origins_from_values(single: &str, list: &str) -> Result<Vec<String>, String> {
    let mut origins: Vec<String> = Vec::new();
    if !single.trim().is_empty() {
        let one = tokenfuse_dpop::origin::normalize_origin(single)
            .map_err(|_| origin_refusal("TOKENFUSE_DELEGATION_URL", single))?;
        origins.push(one);
    }
    let from_list = tokenfuse_dpop::origin::parse_origin_list(list)
        .map_err(|entry| origin_refusal("TOKENFUSE_DELEGATION_ORIGINS", &entry))?;
    for origin in from_list {
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    if origins.is_empty() {
        return Err(
            "TOKENFUSE_DELEGATION_URL or TOKENFUSE_DELEGATION_ORIGINS must name the absolute \
             origin this gateway is reached at, so a proof's `htu` has something to be compared \
             against. Without one the binding to one request is decoration."
                .to_string(),
        );
    }
    Ok(origins)
}

fn origin_refusal(var: &str, raw: &str) -> String {
    format!(
        "{var}: {raw:?} is not an origin: write scheme://host[:port] with nothing after the port, \
         for example https://tokenfuse.acme.example"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The number is written out here independently of the constant it
    /// checks (invariant 14's lesson: an expectation taken from the thing
    /// under test cannot fail), and it is the delegation crate's number, so a
    /// token's chain and a declared chain are bounded by one rule.
    #[test]
    fn the_header_cap_is_the_delegation_crates_cap_and_not_a_second_number() {
        assert_eq!(MAX_CHAIN_ENTRIES, 32, "agent-passport SPEC 5.1's number");
        assert_eq!(MAX_CHAIN_ENTRIES, tokenfuse_delegation::MAX_CHAIN_ENTRIES);

        let entries = |n: usize| {
            (0..n)
                .map(|i| format!("agent://acme.example/hop{i}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        let at_cap =
            declared_chain(Some(&entries(32))).expect("32 entries is the cap, not over it");
        assert_eq!(at_cap.len(), 32);
        assert_eq!(
            at_cap[0], "agent://acme.example/hop0",
            "root first, unchanged"
        );
        assert_eq!(
            declared_chain(Some(&entries(33))),
            Err(ChainOverCap { entries: 33 }),
            "one past the cap is refused and says how many were sent"
        );
        assert_eq!(
            declared_chain(Some(&entries(40))),
            Err(ChainOverCap { entries: 40 }),
            "the measured case"
        );
    }

    /// The parse itself: trimmed, empties dropped, an absent header an empty
    /// chain. Pinned because both doors now read through this one function
    /// and each used to have its own splitter.
    #[test]
    fn a_declared_chain_is_split_trimmed_and_absent_is_empty() {
        assert_eq!(declared_chain(None), Ok(Vec::new()));
        assert_eq!(declared_chain(Some("")), Ok(Vec::new()));
        assert_eq!(declared_chain(Some(" , ,")), Ok(Vec::new()));
        assert_eq!(
            declared_chain(Some(" user://acme/alice , agent://acme/triage,, ")),
            Ok(vec![
                "user://acme/alice".to_string(),
                "agent://acme/triage".to_string()
            ])
        );
        // Empty entries do not count towards the cap: the cap is on entries
        // the chain carries, and a stray comma carries none.
        let padded = format!("{},", ",".repeat(40));
        assert_eq!(declared_chain(Some(&padded)), Ok(Vec::new()));
    }

    #[test]
    fn a_dpop_credential_is_read_and_a_bearer_one_is_not() {
        assert_eq!(
            dpop_credential(Some("DPoP abc.def.ghi")),
            Some("abc.def.ghi")
        );
        assert_eq!(dpop_credential(Some("dpop abc")), Some("abc"));
        assert_eq!(dpop_credential(Some("Bearer abc.def.ghi")), None);
        assert_eq!(dpop_credential(Some("DPoP   ")), None);
        assert_eq!(dpop_credential(None), None);
    }

    #[test]
    fn with_nothing_configured_the_declared_chain_stands_as_a_claim() {
        let declared = vec!["user://a".to_string(), "agent://b".to_string()];
        let got = resolve(
            &None,
            Some("t"),
            None,
            "POST",
            "/v1/messages",
            &declared,
            0,
            |_, _, _| false,
            &None,
        );
        assert_eq!(got, Chain::Claimed(declared));
    }

    #[test]
    fn chains_are_compared_by_order_and_by_membership() {
        let a = vec!["user://a".to_string(), "agent://b".to_string()];
        assert!(same_chain(&a, &a));
        // a reordering has the same set
        assert!(!same_chain(
            &a,
            &["agent://b".to_string(), "user://a".to_string()]
        ));
        // an extra name has the same prefix
        assert!(!same_chain(
            &a,
            &[
                "user://a".to_string(),
                "agent://b".to_string(),
                "agent://c".to_string()
            ]
        ));
    }

    /// SPEC 5.2 in one test: the proof travels with the chain, it names the
    /// token that proved it, and its `iss` is the one this deployment VERIFIED
    /// against rather than the one the token claimed.
    ///
    /// Red before `Chain::Proven` grew the proof: the variant carried a bare
    /// `Vec<String>` and the four values `verify_delegation` had just checked
    /// were dropped on the floor, so no record could ever say a chain had been
    /// proven at all.
    #[test]
    fn a_proven_chain_carries_what_proved_it() {
        use tokenfuse_delegation::testing::{cfg, proof_at, token, Key};
        let (issuer, holder) = (Key::new(), Key::new());
        let now = 1_800_000_000;
        let origin = "https://tokenfuse.acme.example";
        let cfg = cfg(&issuer);
        let issuer_configured = cfg.issuer.clone();
        let proving: ChainProof = Some(Arc::new(Proving {
            cfg,
            origins: vec![origin.to_string()],
        }));
        let tok = token(
            &issuer,
            &holder,
            now,
            serde_json::json!({
                "sub": "user://acme/alice",
                "act": {"sub": "agent://acme/triage"},
                "jti": "tok-live-1",
                "exp": now + 300
            }),
        );
        let dpop = proof_at(
            &holder,
            now,
            "POST",
            &format!("{origin}/v1/messages"),
            "p-1",
        );

        let resolved = resolve(
            &proving,
            Some(&tok),
            Some(&dpop),
            "POST",
            "/v1/messages",
            &[],
            now,
            |_, _, _| false,
            &None,
        );

        let Chain::Proven { chain, proof } = resolved else {
            panic!("a good token did not resolve as proven: {resolved:?}");
        };
        assert_eq!(chain, vec!["user://acme/alice", "agent://acme/triage"]);
        assert_eq!(proof.jti, "tok-live-1", "an auditor cannot find the token");
        assert_eq!(proof.exp, now + 300, "the proof carries no freshness");
        assert!(!proof.jkt.is_empty(), "who was holding it is unrecorded");
        assert_eq!(
            proof.iss, issuer_configured,
            "the issuer on the record must be the one this deployment verified \
             against, not the one the token claimed to be from"
        );
    }

    /// The other half, and the one that keeps the first honest: a chain nobody
    /// proved carries nothing to say it was proven. SPEC 5.2 reads an absent
    /// proof as NOT proven, so this is what stops a claim reading as a proof.
    #[test]
    fn a_claimed_chain_carries_no_proof() {
        let declared = vec![
            "user://acme/alice".to_string(),
            "agent://acme/triage".to_string(),
        ];
        let resolved = resolve(
            &None,
            Some("a.token.nobody.configured.an.issuer.for"),
            None,
            "POST",
            "/v1/messages",
            &declared,
            1_800_000_000,
            |_, _, _| false,
            &None,
        );
        assert_eq!(resolved, Chain::Claimed(declared));
    }

    /// With agent tokens on, the chain door holds every proof it verifies to
    /// the rules the agent-token door holds: one use, and a proof that names
    /// its access token must name this one.
    #[test]
    fn with_agent_tokens_on_a_delegation_proof_is_single_use_and_names_its_token() {
        use tokenfuse_delegation::testing::{cfg, proof_at, proof_for, token, Key};
        let (issuer, holder) = (Key::new(), Key::new());
        let now = 1_800_000_000;
        let origin = "https://tokenfuse.acme.example";
        let url = format!("{origin}/v1/messages");
        let proving: ChainProof = Some(Arc::new(Proving {
            cfg: cfg(&issuer),
            origins: vec![origin.to_string()],
        }));
        let on: crate::agenttoken::Tokens = Some(Arc::new(crate::agenttoken::AgentTokens::new(
            crate::agenttoken::Mode::Accept,
        )));
        let tok = token(&issuer, &holder, now, serde_json::json!({}));
        let other = token(&issuer, &holder, now, serde_json::json!({"jti": "tok-2"}));
        let go = |proof: &str, tokens: &crate::agenttoken::Tokens| {
            resolve(
                &proving,
                Some(&tok),
                Some(proof),
                "POST",
                "/v1/messages",
                &[],
                now,
                |_, _, _| false,
                tokens,
            )
        };
        let once = proof_at(&holder, now, "POST", &url, "p-once");
        assert!(matches!(go(&once, &on), Chain::Proven { .. }));
        assert_eq!(
            go(&once, &on),
            Chain::Refused(ChainRefusal::Replayed),
            "the same proof a second time"
        );
        let wrong = proof_for(&holder, now, "POST", &url, "p-wrong", &other);
        assert_eq!(
            go(&wrong, &on),
            Chain::Refused(ChainRefusal::BadToken(Refusal::WrongKey)),
            "a proof naming another token"
        );
        let named = proof_for(&holder, now, "POST", &url, "p-named", &tok);
        assert!(matches!(go(&named, &on), Chain::Proven { .. }));
        let off_twice = proof_at(&holder, now, "POST", &url, "p-off");
        assert!(matches!(go(&off_twice, &None), Chain::Proven { .. }));
        assert!(
            matches!(go(&off_twice, &None), Chain::Proven { .. }),
            "with agent tokens off nothing changes"
        );
    }

    /// The measured defect, as a unit: a proven chain names its actor, so a
    /// record has something to be filed under even with no header.
    #[test]
    fn a_proven_chain_names_the_agent_that_acted() {
        let proven = Chain::Proven {
            chain: vec![
                "user://acme/alice".to_string(),
                "agent://acme/triage".to_string(),
            ],
            proof: tokenfuse_core::agent_event::DelegationProof {
                jti: "t".into(),
                jkt: "k".into(),
                iss: "https://vouchryx.acme.example".into(),
                exp: 0,
            },
        };
        assert_eq!(proven_actor(&proven), Some("agent://acme/triage"));
    }

    /// The test that pins the whole design. If anybody ever widens the fallback
    /// to claimed chains, this goes red, and it should: a caller who can write
    /// the header can write the chain.
    #[test]
    fn a_claimed_chain_names_nobody() {
        let claimed = Chain::Claimed(vec![
            "user://acme/alice".to_string(),
            "agent://acme/triage".to_string(),
        ]);
        assert_eq!(proven_actor(&claimed), None);
        assert_eq!(
            proven_actor(&Chain::Refused(ChainRefusal::BadToken(Refusal::Expired))),
            None
        );
    }

    /// A token with no `act` is a person calling directly. The last element is
    /// then the human, and a human is not an agent id.
    #[test]
    fn a_chain_with_no_agent_in_it_names_nobody() {
        for leaf in ["user://acme/alice", "claimed:agent://acme/triage"] {
            let proven = Chain::Proven {
                chain: vec![leaf.to_string()],
                proof: tokenfuse_core::agent_event::DelegationProof {
                    jti: "t".into(),
                    jkt: "k".into(),
                    iss: "i".into(),
                    exp: 0,
                },
            };
            assert_eq!(proven_actor(&proven), None, "{leaf} was taken as an agent");
        }
    }

    /// An off-grammar leaf is still the actor the issuer named. Written and
    /// counted rather than dropped, which is this repository's rule for a
    /// nonconforming id and is why the check is the scheme and not the grammar.
    #[test]
    fn an_off_grammar_agent_is_still_the_actor() {
        let proven = Chain::Proven {
            chain: vec!["agent://Acme/Bot".to_string()],
            proof: tokenfuse_core::agent_event::DelegationProof {
                jti: "t".into(),
                jkt: "k".into(),
                iss: "i".into(),
                exp: 0,
            },
        };
        assert_eq!(proven_actor(&proven), Some("agent://Acme/Bot"));
    }

    /// The bare scheme is not an identity. `starts_with` alone accepted it and
    /// would have put `agent://` in the subject of a security record.
    #[test]
    fn the_bare_scheme_is_not_an_agent() {
        for leaf in ["agent://", "agent:// ", "  "] {
            let proven = Chain::Proven {
                chain: vec![leaf.to_string()],
                proof: tokenfuse_core::agent_event::DelegationProof {
                    jti: "t".into(),
                    jkt: "k".into(),
                    iss: "i".into(),
                    exp: 0,
                },
            };
            assert_eq!(
                proven_actor(&proven),
                None,
                "{leaf:?} was taken as an agent"
            );
        }
    }

    // -------------------------------------------------------------------
    // base_config_from_values (W3-tokenfuse's correction 2: a pure function
    // so every startup refusal is a unit test, not only a binary-level one)
    // -------------------------------------------------------------------

    #[test]
    fn no_variables_set_is_ok_none() {
        let result = base_config_from_values("", "", |_| unreachable!("must not read when unset"));
        assert!(
            matches!(result, Ok(None)),
            "DelegationConfig derives neither PartialEq nor Debug, so this is a pattern match \
             rather than assert_eq!"
        );
    }

    #[test]
    fn issuer_without_jwks_is_refused() {
        let err = base_config_from_values("https://vouchryx.acme.example", "", |_| {
            unreachable!("must not read a path that was never given")
        })
        .unwrap_err();
        assert!(
            err.contains("TOKENFUSE_DELEGATION_ISSUER")
                && err.contains("TOKENFUSE_DELEGATION_JWKS"),
            "message did not name both variables: {err}"
        );
    }

    #[test]
    fn jwks_without_issuer_is_refused() {
        let err = base_config_from_values("", "/tmp/keys.json", |_| {
            unreachable!("must not read when the issuer is missing")
        })
        .unwrap_err();
        assert!(
            err.contains("TOKENFUSE_DELEGATION_ISSUER")
                && err.contains("TOKENFUSE_DELEGATION_JWKS"),
            "message did not name both variables: {err}"
        );
    }

    #[test]
    fn an_unparsable_jwks_is_refused() {
        let err =
            base_config_from_values("https://vouchryx.acme.example", "/tmp/keys.json", |_| {
                Ok("not json".to_string())
            })
            .unwrap_err();
        assert!(err.contains("is not a JWKS"), "message was: {err}");
    }

    #[test]
    fn a_jwks_file_that_cannot_be_read_is_refused() {
        let err =
            base_config_from_values("https://vouchryx.acme.example", "/tmp/keys.json", |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no such file",
                ))
            })
            .unwrap_err();
        assert!(err.contains("/tmp/keys.json"), "message was: {err}");
    }

    #[test]
    fn a_jwks_with_no_keys_is_refused() {
        let err =
            base_config_from_values("https://vouchryx.acme.example", "/tmp/keys.json", |_| {
                Ok(r#"{"keys": []}"#.to_string())
            })
            .unwrap_err();
        assert!(err.contains("holds no keys"), "message was: {err}");
    }

    #[test]
    fn both_set_and_usable_builds_a_config_with_an_empty_audience() {
        let key = tokenfuse_delegation::testing::Key::new();
        let raw = serde_json::json!({"keys": [key.jwk_value(Some("v-1"))]}).to_string();
        let cfg =
            base_config_from_values("https://vouchryx.acme.example", "/tmp/keys.json", |_| {
                Ok(raw.clone())
            })
            .expect("both set and usable")
            .expect("Some, not None");
        assert_eq!(cfg.issuer, "https://vouchryx.acme.example");
        assert_eq!(
            cfg.audience, "",
            "the caller sets the audience, not this function"
        );
        assert_eq!(cfg.jwks.key_count(), 1);
    }
}

#[cfg(test)]
mod origin_list_tests {
    use super::*;

    /// The single origin and the list are read as one set, normalised, and a bad
    /// entry names the variable it came from (CLAUDE.md invariant 141).
    #[test]
    fn the_single_origin_and_the_list_are_one_set_and_a_bad_entry_names_its_variable() {
        assert_eq!(
            origins_from_values("https://tokenfuse.acme.example", "").unwrap(),
            vec!["https://tokenfuse.acme.example:443".to_string()]
        );
        assert_eq!(
            origins_from_values(
                "",
                "http://tokenfuse-gateway:4100,https://tokenfuse.acme.example"
            )
            .unwrap(),
            vec![
                "http://tokenfuse-gateway:4100".to_string(),
                "https://tokenfuse.acme.example:443".to_string()
            ]
        );
        assert_eq!(
            origins_from_values(
                "https://tokenfuse.acme.example",
                "https://tokenfuse.acme.example:443"
            )
            .unwrap()
            .len(),
            1,
            "the same origin named twice is one origin"
        );
        assert!(origins_from_values("", "")
            .unwrap_err()
            .contains("TOKENFUSE_DELEGATION_URL"));
        assert!(
            origins_from_values("https://tokenfuse.acme.example/prefix", "")
                .unwrap_err()
                .contains("TOKENFUSE_DELEGATION_URL")
        );
        assert!(origins_from_values("", "https://a.example,")
            .unwrap_err()
            .contains("TOKENFUSE_DELEGATION_ORIGINS"));
    }
}

/// A person's delegation beside the agent token that admitted the call
/// (CLAUDE.md invariant 147).
#[cfg(test)]
mod beside_agent_tests {
    use super::*;
    use crate::agenttoken::{AgentTokens, Mode, Tokens};
    use serde_json::json;
    use tokenfuse_delegation::testing::{agent_token, cfg, never, proof_at, proof_for, token, Key};

    const ORIGIN: &str = "https://tokenfuse.acme.example";
    const PATH: &str = "/v1/messages";
    const NOW: i64 = 1_800_000_000;

    struct Fixture {
        issuer: Key,
        holder: Key,
        proving: ChainProof,
        tokens: Tokens,
        agent: VerifiedAgent,
    }

    fn url() -> String {
        format!("{ORIGIN}{PATH}")
    }

    /// An agent token verified at the door, exactly as `agenttoken::admit`
    /// verifies one, so the agent the delegation is held to is a real one.
    fn fixture() -> Fixture {
        let (issuer, holder) = (Key::new(), Key::new());
        let config = cfg(&issuer);
        let agent_tok = agent_token(&issuer, &holder, NOW, json!({}));
        let agent_proof = proof_for(&holder, NOW, "POST", &url(), "p-agent", &agent_tok);
        let agent = tokenfuse_delegation::verify_agent_token(
            &config,
            &agent_tok,
            Some(&agent_proof),
            "POST",
            &url(),
            NOW,
            never,
        )
        .expect("the fixture's agent token verifies");
        Fixture {
            issuer,
            holder,
            proving: Some(Arc::new(Proving {
                cfg: config,
                origins: vec![ORIGIN.to_string()],
            })),
            tokens: Some(Arc::new(AgentTokens::new(Mode::Require))),
            agent,
        }
    }

    /// The person's delegation bound to `holder`: `user://acme/alice` delegated
    /// to `agent://acme/runbook`, which delegated on to the agent token's own
    /// `agent://acme/triage`. RFC 8693 nests `act` current-first, so the agent
    /// token's agent is the OUTER actor. `over` replaces claims, `act` included.
    fn delegation(f: &Fixture, holder: &Key, over: serde_json::Value) -> String {
        let mut claims = json!({
            "act": {"sub": "agent://acme/triage", "act": {"sub": "agent://acme/runbook"}}
        });
        if let serde_json::Value::Object(o) = over {
            for (k, v) in o {
                claims[k] = v;
            }
        }
        token(&f.issuer, holder, NOW, claims)
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, v.parse().unwrap());
        }
        h
    }

    fn at_door(
        f: &Fixture,
        agent: Option<&VerifiedAgent>,
        h: &HeaderMap,
        declared: &[String],
        revoked: impl Fn(&str, &str, i64) -> bool,
    ) -> Chain {
        resolve_at_door(
            &f.proving,
            agent,
            &presented(h),
            "POST",
            PATH,
            declared,
            NOW,
            revoked,
            &f.tokens,
        )
    }

    fn beside(f: &Fixture, tok: &str, proof: &str) -> Chain {
        let h = headers(&[(DELEGATION_HEADER, tok), (DELEGATION_PROOF_HEADER, proof)]);
        at_door(f, Some(&f.agent), &h, &[], never)
    }

    /// THE ONE THIS IS FOR. Under `require`, the agent's token admitted the
    /// call, and the person's delegation beside it is what the chain becomes:
    /// proven, the person at the root and the agent last, with the
    /// delegation's own proof on the record.
    #[test]
    fn a_delegation_beside_an_agent_token_is_proven_and_names_the_person() {
        let f = fixture();
        let tok = delegation(&f, &f.holder, json!({"jti": "deleg-1"}));
        let pf = proof_for(&f.holder, NOW, "POST", &url(), "p-deleg", &tok);
        let Chain::Proven { chain, proof } = beside(&f, &tok, &pf) else {
            panic!("a delegation beside its agent token did not resolve as proven");
        };
        assert_eq!(
            chain,
            vec![
                "user://acme/alice",
                "agent://acme/runbook",
                "agent://acme/triage"
            ]
        );
        assert_eq!(proof.jti, "deleg-1", "the record names the delegation");
        assert_eq!(proof.jkt, f.agent.jkt, "bound to the agent token's key");
    }

    /// Bound to another key: the two tokens were not issued to one holder, so
    /// the delegation is somebody else's, whoever signed its proof.
    #[test]
    fn a_delegation_bound_to_another_key_than_the_agent_token_is_refused() {
        let f = fixture();
        let other = Key::new();
        let tok = delegation(&f, &other, json!({}));
        let pf = proof_for(&other, NOW, "POST", &url(), "p-other", &tok);
        assert_eq!(
            beside(&f, &tok, &pf),
            Chain::Refused(ChainRefusal::NotTheAgentsKey)
        );
    }

    /// A delegation that authorises another agent cannot be borrowed by this
    /// one, even bound to its key.
    #[test]
    fn a_delegation_whose_last_actor_is_not_the_agent_is_refused() {
        let f = fixture();
        let tok = delegation(&f, &f.holder, json!({"act": {"sub": "agent://acme/other"}}));
        let pf = proof_for(&f.holder, NOW, "POST", &url(), "p-leaf", &tok);
        assert_eq!(
            beside(&f, &tok, &pf),
            Chain::Refused(ChainRefusal::NotTheAgentsChain)
        );
        // A person calling with no agent in the chain at all names nobody.
        let tok = delegation(&f, &f.holder, json!({"act": null}));
        let pf = proof_for(&f.holder, NOW, "POST", &url(), "p-noact", &tok);
        assert_eq!(
            beside(&f, &tok, &pf),
            Chain::Refused(ChainRefusal::NotTheAgentsChain)
        );
    }

    /// The person's authority withdrawn at vouchryx ends the agent's right to
    /// act for them here: the revocation list is asked about every party.
    #[test]
    fn a_revoked_delegation_beside_an_agent_token_is_refused() {
        let f = fixture();
        let tok = delegation(&f, &f.holder, json!({}));
        let pf = proof_for(&f.holder, NOW, "POST", &url(), "p-rev", &tok);
        let h = headers(&[
            (DELEGATION_HEADER, tok.as_str()),
            (DELEGATION_PROOF_HEADER, pf.as_str()),
        ]);
        let person_revoked = |_: &str, party: &str, _: i64| party == "user://acme/alice";
        assert_eq!(
            at_door(&f, Some(&f.agent), &h, &[], person_revoked),
            Chain::Refused(ChainRefusal::BadToken(Refusal::Revoked))
        );
    }

    /// The delegation's proof must name the delegation: a proof with no `ath`,
    /// or one naming the agent token, could have been made for any token bound
    /// to the same key. No proof at all is no proof.
    #[test]
    fn a_delegation_proof_must_name_the_delegation() {
        let f = fixture();
        let tok = delegation(&f, &f.holder, json!({}));
        let agent_tok = agent_token(&f.issuer, &f.holder, NOW, json!({}));
        let unnamed = proof_at(&f.holder, NOW, "POST", &url(), "p-unnamed");
        let names_agent = proof_for(&f.holder, NOW, "POST", &url(), "p-agent2", &agent_tok);
        for pf in [unnamed, names_agent] {
            assert_eq!(
                beside(&f, &tok, &pf),
                Chain::Refused(ChainRefusal::BadToken(Refusal::WrongKey))
            );
        }
        let h = headers(&[(DELEGATION_HEADER, tok.as_str())]);
        assert_eq!(
            at_door(&f, Some(&f.agent), &h, &[], never),
            Chain::Refused(ChainRefusal::BadToken(Refusal::NoProof))
        );
    }

    /// The delegation's proof is single-use, as every proof is with agent
    /// tokens on.
    #[test]
    fn a_delegation_proof_is_single_use_beside_an_agent_token() {
        let f = fixture();
        let tok = delegation(&f, &f.holder, json!({}));
        let pf = proof_for(&f.holder, NOW, "POST", &url(), "p-once", &tok);
        assert!(matches!(beside(&f, &tok, &pf), Chain::Proven { .. }));
        assert_eq!(
            beside(&f, &tok, &pf),
            Chain::Refused(ChainRefusal::Replayed),
            "the same proof a second time"
        );
    }

    /// A declared chain that disagrees with the delegation is refused, exactly
    /// as it is for a delegation in `Authorization` (invariant 31).
    #[test]
    fn a_declared_chain_that_contradicts_the_delegation_beside_an_agent_token_is_refused() {
        let f = fixture();
        let tok = delegation(&f, &f.holder, json!({}));
        let pf = proof_for(&f.holder, NOW, "POST", &url(), "p-decl", &tok);
        let h = headers(&[
            (DELEGATION_HEADER, tok.as_str()),
            (DELEGATION_PROOF_HEADER, pf.as_str()),
        ]);
        let declared = vec![
            "user://acme/mallory".to_string(),
            "agent://acme/triage".to_string(),
        ];
        assert_eq!(
            at_door(&f, Some(&f.agent), &h, &declared, never),
            Chain::Refused(ChainRefusal::Contradicted)
        );
    }

    /// With no agent token the second header has nothing to be held to, and a
    /// proof sent where nothing reads it is refused, not silently a claim.
    /// With no issuer configured nothing is read at all, as before.
    #[test]
    fn a_delegation_header_with_no_agent_token_is_refused() {
        let f = fixture();
        let tok = delegation(&f, &f.holder, json!({}));
        let pf = proof_for(&f.holder, NOW, "POST", &url(), "p-alone", &tok);
        let h = headers(&[
            (DELEGATION_HEADER, tok.as_str()),
            (DELEGATION_PROOF_HEADER, pf.as_str()),
        ]);
        assert_eq!(
            at_door(&f, None, &h, &[], never),
            Chain::Refused(ChainRefusal::Unanchored)
        );
        let declared = vec!["user://acme/alice".to_string()];
        let unconfigured = resolve_at_door(
            &None,
            None,
            &presented(&h),
            "POST",
            PATH,
            &declared,
            NOW,
            never,
            &None,
        );
        assert_eq!(unconfigured, Chain::Claimed(declared));
    }

    /// Two delegations, or two proofs, is a caller asking which one this code
    /// believes.
    #[test]
    fn a_repeated_delegation_header_is_refused() {
        let f = fixture();
        let tok = delegation(&f, &f.holder, json!({}));
        let pf = proof_for(&f.holder, NOW, "POST", &url(), "p-twice", &tok);
        for h in [
            headers(&[
                (DELEGATION_HEADER, tok.as_str()),
                (DELEGATION_HEADER, tok.as_str()),
                (DELEGATION_PROOF_HEADER, pf.as_str()),
            ]),
            headers(&[
                (DELEGATION_HEADER, tok.as_str()),
                (DELEGATION_PROOF_HEADER, pf.as_str()),
                (DELEGATION_PROOF_HEADER, pf.as_str()),
            ]),
        ] {
            assert_eq!(
                at_door(&f, Some(&f.agent), &h, &[], never),
                Chain::Refused(ChainRefusal::BadToken(Refusal::Malformed))
            );
        }
    }

    /// A header the caller filled is never read as one nobody filled: blank or
    /// not text, it is a delegation that does not verify.
    #[test]
    fn a_filled_delegation_slot_is_never_read_as_empty() {
        let mut h = headers(&[(DELEGATION_HEADER, "  ")]);
        assert_eq!(presented(&h).delegation, Some(""));
        h.insert(
            DELEGATION_HEADER,
            axum::http::HeaderValue::from_bytes(b"\xfftoken").unwrap(),
        );
        assert_eq!(presented(&h).delegation, Some(""));
        let f = fixture();
        assert_eq!(
            at_door(&f, Some(&f.agent), &h, &[], never),
            Chain::Refused(ChainRefusal::BadToken(Refusal::Malformed))
        );
        assert!(
            presented(&headers(&[
                (DELEGATION_PROOF_HEADER, "a"),
                (DELEGATION_PROOF_HEADER, "b"),
            ]))
            .repeated
        );
    }

    /// The must-not-fire case: an agent token's call with no delegation beside
    /// it keeps its declared chain as a claim, exactly as before.
    #[test]
    fn with_no_delegation_beside_it_an_agent_tokens_chain_stays_a_claim() {
        let f = fixture();
        let declared = vec![
            "user://acme/alice".to_string(),
            "agent://acme/triage".to_string(),
        ];
        assert_eq!(
            at_door(&f, Some(&f.agent), &HeaderMap::new(), &declared, never),
            Chain::Claimed(declared)
        );
    }
}
