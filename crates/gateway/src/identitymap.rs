//! The declarative identity map: which client key may speak as which agent
//! ids, which unit (business/team) those agents belong to, and what that
//! unit's monthly budget is. Parses and serves `TOKENFUSE_IDENTITY_MAP`
//! (`docs/20-identity-map.md`, sections 2-3 are the spec this module
//! implements).
//!
//! ## Why this exists
//!
//! After the client-keys slice (`crate::clientkeys`, PR #119) the gateway has
//! three disconnected identity layers: a real credential resolved
//! server-side to a `key_id`; a free-form, unauthenticated `x-fuse-agent-id`
//! header; and nothing at all for a business unit or team. Nothing can say
//! "this credential may only speak as these agents, those agents belong to
//! unit `treasury`, and `treasury` has a $2,000 monthly cap". This module
//! adds exactly that linking, declaratively, parsed from one JSON file, with
//! no registry service and no new dependency.
//!
//! This module only parses, validates, and resolves. It does not enforce
//! anything itself: no budget check, no `TOKENFUSE_IDENTITY_STRICT`
//! handling, no `402` or `403`. Those live in the proxy, wired against
//! [`IdentityMap::resolve`] and [`IdentityMap::unit_budget`] in a later
//! slice. [`StrictMode`] is a home for the strict-mode string, kept here
//! because it is part of the same operator surface, not because anything in
//! this module consults it.
//!
//! ## Off unless configured, then fail closed
//!
//! `TOKENFUSE_IDENTITY_MAP` unset means [`IdentityMap::from_path`] is never
//! called and [`IdentityMap::default`] (empty, [`IdentityMap::enabled`]
//! false) is used instead: every [`IdentityMap::resolve`] call returns an
//! unresolved [`Resolution`], exactly today's behavior.
//!
//! Set, and the map has to be genuinely usable: an unreadable path is
//! [`LoadError::Io`], invalid JSON is [`LoadError::Parse`], and a JSON
//! document that fails a validation rule (an unknown unit reference, a
//! duplicate id, a malformed pattern, a non-positive budget) is
//! [`LoadError::Invalid`]. All three refuse to load rather than degrade to
//! "disabled" or "partially applied": a typo in the map must never silently
//! leave spend unattributed when the operator believes it is being tracked,
//! mirroring [`crate::clientkeys::ClientKeys::from_spec`]'s posture for a set
//! but unusable `TOKENFUSE_CLIENT_KEYS`. The one deliberate exception is an
//! empty file (or `{}`): that reads as "not configured", the same reading an
//! unset variable gets, matching a blank `TOKENFUSE_CLIENT_KEYS` spec.
//!
//! ## The map shape
//!
//! Three top-level sections, all optional; unknown fields are tolerated
//! everywhere (the stack-wide additive convention, so no
//! `deny_unknown_fields`):
//!
//! - `units[]`: `{id, name?, owner?, budget_usd_month?}`. A unit without
//!   `budget_usd_month` is attribution-only.
//! - `keys[]`: `{key_id, unit, agents?: [pattern], created?}`. Binds a
//!   `TOKENFUSE_CLIENT_KEYS` `key_id` to a unit; an empty or missing
//!   `agents` list means "any agent id", attribution without constraint.
//!   `created` (`docs/22-key-lifecycle.md`) is a free-form, informational
//!   date string (convention `YYYY-MM-DD`) - not parsed, not validated
//!   beyond the empty-string check, read only by `GET /v1/keys`.
//!   `may_parent` (invariant 120) lists the client key ids whose runs may
//!   declare this key's runs as their parent; literal ids, one way, empty by
//!   default, read only by `IdentityMap::may_parent`.
//! - `prefixes[]`: `{match: pattern, unit}`. The fallback for calls with no
//!   (or no mapped) key: pure attribution, never a mismatch.
//!
//! A pattern is a literal string, or a string with exactly one `*` which
//! must be the final character (a prefix match). Anything else is rejected
//! at load: no glob engine, no regex, no new dependency.

use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tokenfuse_core::Microusd;

/// Governs ONLY the key<->agent binding check (`docs/20-identity-map.md`
/// section 2): whether a mismatch from [`IdentityMap::resolve`] is ignored,
/// surfaced as a warning header, or blocked with `403`. Unit budgets follow
/// `TOKENFUSE_MODE` instead, like every other budget: the money knob governs
/// money, this knob governs identity. Applying the mode is a later slice's
/// job (the proxy); this type only holds the parsed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StrictMode {
    #[default]
    Off,
    Warn,
    Enforce,
}

impl StrictMode {
    /// `TOKENFUSE_IDENTITY_STRICT`, parsed the same way in every process.
    ///
    /// A function rather than the block that used to sit inline in `serve`, and
    /// named `from_env` on purpose: `scripts/both-processes-configure-the-same-doors.sh`
    /// discovers `<name>::from_env(` calls, so a door configured in one process
    /// and forgotten in the other is a finding. Parsed inline, this dial was
    /// invisible to that gate and was read by the LLM door alone, which is how
    /// the MCP door went without it.
    ///
    /// **Unset is `Enforce`** since 2026-08-27, and `off` is one explicit
    /// variable away, which is the difference between a default and a
    /// prohibition.
    ///
    /// # Why it changed direction
    ///
    /// It was `off`, so the binding check this product advertises did nothing
    /// until somebody set a variable. That is the shape `crate::defaults`
    /// already argued about `TOKENFUSE_DLP` and `TOKENFUSE_REQUIRE_RUN_ID` on
    /// 2026-08-06: a deployment governed on paper, every check green because
    /// the checks read configuration rather than behaviour.
    ///
    /// # What it can and cannot refuse, measured rather than asserted
    ///
    /// A mismatch needs something to mismatch WITH, and both sources are
    /// opt-in:
    ///
    /// - the key-binding check needs `TOKENFUSE_CLIENT_KEYS` with per-key agent
    ///   scoping, since `IdentityMap::resolve` only reports one for a `key_id`
    ///   it recognises;
    /// - `agent_id_contradicts_proven_chain` needs a delegation issuer, since
    ///   there is no proven actor without one.
    ///
    /// So a deployment that configured neither sees no change at all, and one
    /// that configured either had already opted into the identity it is now
    /// held to. `a_deployment_that_opted_into_nothing_is_unaffected` measures
    /// that rather than trusting this paragraph.
    ///
    /// An unknown value EXITS rather than picking either reading: a mistyped
    /// mode must not silently disable a check the operator believes they turned
    /// on, and must not silently enable one they did not ask for.
    pub fn from_env() -> Self {
        match Self::from_value(std::env::var("TOKENFUSE_IDENTITY_STRICT").ok().as_deref()) {
            Ok(mode) => mode,
            Err(raw) => {
                eprintln!(
                    "tokenfuse: TOKENFUSE_IDENTITY_STRICT must be off|warn|enforce, got `{raw}`"
                );
                std::process::exit(2);
            }
        }
    }

    /// The decision, without the process exit and without the environment.
    ///
    /// Split out for the reason `crate::defaults` splits its own: a default is
    /// a claim about what happens when nobody configures anything, and a claim
    /// nothing can assert is a claim nobody checks. Before this, the setting
    /// whose default this change reverses had no test pinning that default at
    /// all. `Err` carries the value that could not be read, so the caller owns
    /// the exit.
    pub fn from_value(value: Option<&str>) -> Result<Self, String> {
        let trimmed = value.unwrap_or_default().trim();
        if trimmed.is_empty() {
            return Ok(StrictMode::Enforce);
        }
        trimmed
            .parse::<StrictMode>()
            .map_err(|_| trimmed.to_string())
    }
}

impl std::str::FromStr for StrictMode {
    type Err = String;

    /// Case-insensitive `off`/`warn`/`enforce`; anything else is an error
    /// (mirrors [`tokenfuse_core::mcpreport::Severity`]'s `FromStr`, the only
    /// other parser like this in the stack). Refusing a mistyped mode rather
    /// than guessing at one matches this module's fail-closed posture
    /// elsewhere: the caller decides what an unrecognized value means for
    /// startup, this just will not silently pick one.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_lowercase().as_str() {
            "off" => Ok(StrictMode::Off),
            "warn" => Ok(StrictMode::Warn),
            "enforce" => Ok(StrictMode::Enforce),
            other => Err(format!(
                "invalid strict mode '{other}' (expected off|warn|enforce)"
            )),
        }
    }
}

impl StrictMode {
    /// The lowercase wire string this mode reads as on `GET /v1/keys`
    /// (`docs/22-key-lifecycle.md`) - the reverse direction of `FromStr`,
    /// over the exact same three-value vocabulary.
    #[must_use]
    pub fn as_wire_str(&self) -> &'static str {
        match self {
            StrictMode::Off => "off",
            StrictMode::Warn => "warn",
            StrictMode::Enforce => "enforce",
        }
    }
}

/// The parsed, validated identity map. Build with [`IdentityMap::from_path`];
/// [`IdentityMap::default`] is the disabled/empty map every gateway starts
/// with when `TOKENFUSE_IDENTITY_MAP` is unset.
#[derive(Debug, Default)]
pub struct IdentityMap {
    units: HashMap<String, Option<Microusd>>,
    keys: HashMap<String, KeyBinding>,
    prefixes: Vec<PrefixBinding>,
    /// `units[].owner` per unit id, only for units that name one (#295).
    /// Read at push time by the cloud sink, never on the request path.
    unit_owners: HashMap<String, String>,
}

/// A `keys[]` entry, resolved: which unit a key_id is bound to, and which
/// agent id patterns (if any) constrain what it may present.
#[derive(Debug)]
struct KeyBinding {
    unit: String,
    agents: Vec<Pattern>,
    /// Verbatim `created` from the map (`docs/22-key-lifecycle.md`), except
    /// a blank/whitespace-only string normalizes to `None` - see
    /// `IdentityMap::build`. `None` on every map written before this field
    /// existed. Read-only: nothing in this module parses or enforces it.
    created: Option<String>,
    /// The client key ids whose runs may name this key's runs as their parent
    /// (invariant 120). Empty, the default, lets no other key's run roll up
    /// into this key's runs.
    may_parent: Vec<String>,
    /// Invariant 159: the map said `"shared": true`, so the entry may speak as
    /// more than one agent. Read by [`IdentityMap::shared_key_ids`] only.
    shared: bool,
    /// The per-key limits the entry names (#592), read by
    /// [`IdentityMap::key_limit_overrides`].
    limits: KeyLimitSpec,
}

/// The limits one `keys[]` entry names for itself (#592); `None` is "inherit".
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KeyLimitSpec {
    pub rps: Option<f64>,
    pub burst: Option<f64>,
    pub concurrency: Option<u32>,
}

/// A `prefixes[]` entry, resolved.
#[derive(Debug)]
struct PrefixBinding {
    pattern: Pattern,
    unit: String,
}

/// The pattern grammar (`docs/20-identity-map.md` section 2): a literal
/// string, or a string with exactly one trailing `*` (prefix match). No glob
/// engine, no regex: this is the whole grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pattern {
    Literal(String),
    Prefix(String),
}

impl Pattern {
    /// Parses the grammar above, rejecting anything else: a `*` anywhere but
    /// the final character, or more than one `*`.
    fn parse(raw: &str) -> Result<Pattern, String> {
        match raw.matches('*').count() {
            0 => Ok(Pattern::Literal(raw.to_string())),
            1 if raw.ends_with('*') => Ok(Pattern::Prefix(raw[..raw.len() - 1].to_string())),
            _ => Err(format!(
                "invalid pattern {raw:?}: a '*' is only allowed as the final \
                 character (prefix match)"
            )),
        }
    }

    fn matches(&self, agent_id: &str) -> bool {
        match self {
            Pattern::Literal(s) => s == agent_id,
            Pattern::Prefix(prefix) => agent_id.starts_with(prefix.as_str()),
        }
    }

    /// Reconstructs the original pattern string this was parsed from (a
    /// `Prefix` gets its trailing `*` restored). Used only by
    /// [`IdentityMap::key_binding`] so `GET /v1/keys`
    /// (`docs/22-key-lifecycle.md`) can echo the configured `agents`
    /// patterns back verbatim; matching itself never calls this.
    fn as_pattern_str(&self) -> String {
        match self {
            Pattern::Literal(s) => s.clone(),
            Pattern::Prefix(prefix) => format!("{prefix}*"),
        }
    }
}

/// Whether a key entry's `agents` list lets it speak as more than one agent:
/// no list at all (any agent), a prefix pattern, or more than one pattern.
/// Exactly one literal agent id is the one binding that names one agent.
fn speaks_for_many(agents: &[Pattern]) -> bool {
    !matches!(agents, [Pattern::Literal(_)])
}

/// What [`IdentityMap::resolve`] found for a call's `key_id`/`agent_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolution<'a> {
    /// The resolved unit, or `None` if nothing in the map matched. Spend
    /// under `None` stays visible in aggregation under the implicit
    /// "unassigned" bucket rather than being dropped
    /// (`docs/20-identity-map.md` section 3).
    pub unit: Option<&'a str>,
    /// Set when the presented credential and the claimed `agent_id` do not
    /// go together: a bound key whose `agents` list the id fails, or an
    /// AUTHENTICATED key the map does not bind at all (see
    /// [`IdentityMap::resolve`]).
    ///
    /// Never set for unkeyed traffic, which is the case the prefix fallback
    /// exists for: with an empty `key_id` nothing is authenticated, so there
    /// is nothing to check the id against. This field used to say that about
    /// the whole prefix path, which was true of unkeyed traffic and false of
    /// an authenticated caller who reached the prefixes because nobody had
    /// bound its key.
    pub mismatch: Option<Mismatch>,
}

/// A key<->agent binding violation. `reason` is a stable, wire-facing string
/// (used in the `403` body and the `identity_mismatch` agent-event), not a
/// human sentence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mismatch {
    pub reason: &'static str,
}

/// A `TOKENFUSE_IDENTITY_MAP` that was set but unusable. Startup refuses
/// rather than falling back to "disabled" or "partially applied", mirroring
/// [`crate::clientkeys::EmptySpec`]: a typo must never silently leave spend
/// unattributed when the operator believes it is being tracked.
#[derive(Debug)]
pub enum LoadError {
    /// The path could not be read at all (missing file, permissions, ...).
    Io(PathBuf, std::io::Error),
    /// The bytes were read but are not valid JSON.
    Parse(serde_json::Error),
    /// Valid JSON, but it fails a validation rule. The message names the
    /// offending value: an unknown unit reference, a duplicate id, a
    /// malformed pattern, or a non-positive budget.
    Invalid(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Io(path, e) => write!(
                f,
                "TOKENFUSE_IDENTITY_MAP names {} but it could not be read: {e}; refusing \
                 to start rather than run with the identity map silently off",
                path.display()
            ),
            LoadError::Parse(e) => write!(
                f,
                "TOKENFUSE_IDENTITY_MAP is set but is not valid JSON: {e}; refusing to \
                 start rather than run with the identity map silently off"
            ),
            LoadError::Invalid(msg) => write!(
                f,
                "TOKENFUSE_IDENTITY_MAP is set but invalid: {msg}; refusing to start \
                 rather than run with the identity map silently off"
            ),
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LoadError::Io(_, e) => Some(e),
            LoadError::Parse(e) => Some(e),
            LoadError::Invalid(_) => None,
        }
    }
}

/// The wire shape of the JSON file (`docs/20-identity-map.md` section 2).
/// Unknown fields are tolerated everywhere: plain serde default behavior, no
/// `deny_unknown_fields`, matching the stack-wide additive convention. The
/// one field this module has no use for (`units[].name`) is simply omitted
/// here rather than kept unread: that omission is itself "unknown field",
/// tolerated the same way a genuinely future field would be. `units[].owner`
/// was omitted the same way until #295, when the control plane's owner view
/// turned out to need it.
#[derive(Debug, Deserialize)]
struct WireMap {
    #[serde(default)]
    units: Vec<WireUnit>,
    #[serde(default)]
    keys: Vec<WireKey>,
    #[serde(default)]
    prefixes: Vec<WirePrefix>,
}

#[derive(Debug, Deserialize)]
struct WireUnit {
    id: String,
    #[serde(default)]
    budget_usd_month: Option<f64>,
    /// The human accountable for the unit (`docs/20-identity-map.md` section
    /// 2, a `user://` principal by convention; not validated). Read since
    /// #295 so it can ride the telemetry the gateway pushes and reach the
    /// control plane's `/v1/owners`. `#[serde(default)]` so a map written
    /// before this field was read still parses; a blank/whitespace-only value
    /// normalises to absent, a present value is kept verbatim, exactly the
    /// `created` rule below.
    #[serde(default)]
    owner: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WireKey {
    key_id: String,
    unit: String,
    #[serde(default)]
    agents: Vec<String>,
    /// Informational only (`docs/22-key-lifecycle.md`): a free-form date
    /// string, convention `YYYY-MM-DD`. `#[serde(default)]` so an old map
    /// (written before this field existed) still parses; absent here maps
    /// to `None` on [`KeyBinding`], identical to an old map's result.
    #[serde(default)]
    created: Option<String>,
    /// Invariant 120: the client key ids whose runs may declare this key's
    /// runs as their parent. Literal key ids only; absent on every map
    /// written before this field existed, which is "none".
    #[serde(default)]
    may_parent: Vec<String>,
    /// Invariant 159: the entry may speak as more than one agent (a prefix
    /// pattern, several ids, or no `agents` list at all). Absent or false, such
    /// an entry refuses to load, because whoever holds the key could speak as
    /// any agent it names.
    #[serde(default)]
    shared: bool,
    /// Per-key limits (#592): calls per second, bucket size and calls in
    /// flight for this key alone. Absent on every older map, which is "the
    /// gateway-wide value", so an old map reads exactly as before.
    #[serde(default)]
    rps: Option<f64>,
    #[serde(default)]
    burst: Option<f64>,
    #[serde(default)]
    concurrency: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct WirePrefix {
    #[serde(rename = "match")]
    pattern: String,
    unit: String,
}

/// A `keys[]` binding, read back out for `GET /v1/keys`
/// (`docs/22-key-lifecycle.md`). See [`IdentityMap::key_binding`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyBindingInfo {
    pub unit: String,
    /// The configured `agents` patterns, as the original strings (e.g.
    /// `"agent://bank.example/treasury/*"`); empty means "any agent id".
    pub agents: Vec<String>,
    /// Verbatim from the map, or `None` when absent or blank.
    pub created: Option<String>,
}

impl IdentityMap {
    /// Loads and validates the map at `path` (`TOKENFUSE_IDENTITY_MAP`).
    ///
    /// An empty file (or `{}`) is read as "not configured": the same reading
    /// an unset variable gets, so a blank map cannot accidentally turn
    /// [`enabled`](IdentityMap::enabled) off in one place and on in another.
    /// Anything else that fails to read, parse, or validate refuses via
    /// [`LoadError`] rather than degrading, mirroring
    /// [`crate::clientkeys::ClientKeys::from_spec`]'s posture for a set but
    /// unusable `TOKENFUSE_CLIENT_KEYS`.
    pub fn from_path(path: &Path) -> Result<Self, LoadError> {
        let raw =
            std::fs::read_to_string(path).map_err(|e| LoadError::Io(path.to_path_buf(), e))?;
        Self::parse(&raw)
    }

    /// Parses already-read JSON text. Split out from `from_path` so the
    /// validation-rule tests below exercise it directly, without each one
    /// needing a real file on disk.
    fn parse(raw: &str) -> Result<Self, LoadError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let wire: WireMap = serde_json::from_str(trimmed).map_err(LoadError::Parse)?;
        Self::build(wire)
    }

    /// Validates a parsed [`WireMap`] and builds the resolvable form.
    /// Load-time validation only: every violation refuses via
    /// [`LoadError::Invalid`], naming the offending value. Nothing here
    /// degrades a bad entry and continues loading.
    fn build(wire: WireMap) -> Result<Self, LoadError> {
        let mut units: HashMap<String, Option<Microusd>> = HashMap::new();
        let mut unit_owners: HashMap<String, String> = HashMap::new();
        for u in wire.units {
            if u.id.trim().is_empty() {
                return Err(LoadError::Invalid(format!(
                    "units[] entry has a blank id {:?} (must be non-empty after trimming \
                     whitespace)",
                    u.id
                )));
            }
            if units.contains_key(&u.id) {
                return Err(LoadError::Invalid(format!(
                    "duplicate units[].id {:?}",
                    u.id
                )));
            }
            let budget = match u.budget_usd_month {
                None => None,
                Some(v) if v.is_finite() && v > 0.0 => Some(Microusd::from_usd(v)),
                Some(v) => {
                    return Err(LoadError::Invalid(format!(
                        "units[].id {:?} has budget_usd_month {v} which must be a finite \
                         number greater than zero",
                        u.id
                    )))
                }
            };
            // Blank reads as absent, a present value stays verbatim: the same
            // normalisation `created` gets below (docs/22), applied here so a
            // unit whose owner is "   " does not reach the control plane as a
            // person called "   ".
            if let Some(owner) = u.owner.as_deref().filter(|s| !s.trim().is_empty()) {
                unit_owners.insert(u.id.clone(), owner.to_string());
            }
            units.insert(u.id, budget);
        }

        let mut keys: HashMap<String, KeyBinding> = HashMap::new();
        for k in wire.keys {
            if k.key_id.trim().is_empty() {
                return Err(LoadError::Invalid(format!(
                    "keys[] entry has a blank key_id {:?} (must be non-empty after \
                     trimming whitespace)",
                    k.key_id
                )));
            }
            if keys.contains_key(&k.key_id) {
                return Err(LoadError::Invalid(format!(
                    "duplicate keys[].key_id {:?}",
                    k.key_id
                )));
            }
            if !units.contains_key(&k.unit) {
                return Err(LoadError::Invalid(format!(
                    "keys[].key_id {:?} names unit {:?} which is not declared in units[]",
                    k.key_id, k.unit
                )));
            }
            let mut agents = Vec::with_capacity(k.agents.len());
            for pat in &k.agents {
                agents.push(Pattern::parse(pat).map_err(LoadError::Invalid)?);
            }
            // Blank/whitespace-only normalizes to "absent", the same
            // "blank reads as not-configured" convention this module already
            // uses elsewhere; a genuinely present value is kept verbatim
            // (docs/22-key-lifecycle.md), not trimmed.
            let created = match k.created {
                Some(s) if !s.trim().is_empty() => Some(s),
                _ => None,
            };
            // Invariant 120: literal client key ids, because a pattern here
            // would let a key nobody configured yet roll up into this key's
            // runs, and a blank entry is a typo, not a decision.
            for child in &k.may_parent {
                if child.trim().is_empty() || child.contains('*') {
                    return Err(LoadError::Invalid(format!(
                        "keys[].key_id {:?} has may_parent entry {child:?}, which must be a \
                         literal client key id (no blank entry, no '*')",
                        k.key_id
                    )));
                }
            }
            // #592: a limit a key names for itself is a number the limiter can use;
            // anything else refuses the map, naming the key and the field, as a bad
            // gateway-wide value refuses to start (invariant 148).
            if let Some(v) = k.rps {
                if !(v.is_finite() && v > 0.0 && v <= 1_000_000.0) {
                    return Err(LoadError::Invalid(format!(
                        "keys[].key_id {:?} has rps {v}, which must be a number of calls per \
                         second above 0 and at most 1000000",
                        k.key_id
                    )));
                }
            }
            if let Some(v) = k.burst {
                if !(v.is_finite() && (1.0..=1_000_000.0).contains(&v)) {
                    return Err(LoadError::Invalid(format!(
                        "keys[].key_id {:?} has burst {v}, which must be a number from 1 to \
                         1000000",
                        k.key_id
                    )));
                }
                if k.rps.is_none() {
                    return Err(LoadError::Invalid(format!(
                        "keys[].key_id {:?} has a burst and no rps; a burst bounds a rate",
                        k.key_id
                    )));
                }
            }
            if let Some(v) = k.concurrency {
                if !(1..=1_000_000).contains(&v) {
                    return Err(LoadError::Invalid(format!(
                        "keys[].key_id {:?} has concurrency {v}, which must be a whole number \
                         from 1 to 1000000",
                        k.key_id
                    )));
                }
            }
            keys.insert(
                k.key_id,
                KeyBinding {
                    unit: k.unit,
                    agents,
                    created,
                    may_parent: k.may_parent,
                    shared: k.shared,
                    limits: KeyLimitSpec {
                        rps: k.rps,
                        burst: k.burst,
                        concurrency: k.concurrency,
                    },
                },
            );
        }
        // Invariant 159, checked after every other rule so a map with another
        // fault is refused for that fault. In key order, so the message names
        // the same key on every load.
        let mut ids: Vec<&String> = keys.keys().collect();
        ids.sort();
        for id in ids {
            let b = &keys[id];
            if !b.shared && speaks_for_many(&b.agents) {
                let what = match b.agents.as_slice() {
                    [] => "names no agent, so it may speak as any agent".to_string(),
                    [Pattern::Prefix(p)] => format!("names every agent under {p:?}"),
                    many => format!("names {} agent patterns", many.len()),
                };
                return Err(LoadError::Invalid(format!(
                    "keys[].key_id {id:?} {what}, so whoever holds the key can speak as any \
                     of those agents and spend under its identity and budget; bind it to \
                     exactly one literal agent id (one key per agent), or add \
                     \"shared\": true to the entry if one key for many agents is intended \
                     (invariant 159)"
                )));
            }
        }

        let mut prefixes = Vec::with_capacity(wire.prefixes.len());
        for p in wire.prefixes {
            if !units.contains_key(&p.unit) {
                return Err(LoadError::Invalid(format!(
                    "prefixes[] entry matching {:?} names unit {:?} which is not declared \
                     in units[]",
                    p.pattern, p.unit
                )));
            }
            let pattern = Pattern::parse(&p.pattern).map_err(LoadError::Invalid)?;
            prefixes.push(PrefixBinding {
                pattern,
                unit: p.unit,
            });
        }

        Ok(IdentityMap {
            units,
            keys,
            prefixes,
            unit_owners,
        })
    }

    /// Whether the map carries anything at all: any unit, key binding, or
    /// prefix. `false` on [`IdentityMap::default`].
    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.units.is_empty() || !self.keys.is_empty() || !self.prefixes.is_empty()
    }

    /// `TOKENFUSE_IDENTITY_MAP`, read the same way in both processes (the LLM
    /// door and the MCP broker): unset or blank is no map, set but unusable
    /// exits 2 naming the variable, as a typo must never leave the binding
    /// silently off. Named `from_env` so the both-processes gate discovers it.
    pub fn from_env() -> Self {
        match std::env::var("TOKENFUSE_IDENTITY_MAP") {
            Ok(path) if !path.trim().is_empty() => {
                match IdentityMap::from_path(Path::new(path.trim())) {
                    Ok(map) => map,
                    Err(e) => {
                        eprintln!("tokenfuse: TOKENFUSE_IDENTITY_MAP: {e}");
                        std::process::exit(2);
                    }
                }
            }
            _ => IdentityMap::default(),
        }
    }

    /// The lines a process writes at startup about what its key bindings do
    /// NOT hold (invariant 159), one per fact: each key the map marks shared,
    /// and, when the map binds any key and `strict` is not `enforce`, that a key
    /// used with an agent id its entry does not name is not refused. Empty for a
    /// map that binds no key.
    #[must_use]
    pub fn startup_warnings(&self, strict: StrictMode) -> Vec<String> {
        let mut out = Vec::new();
        for id in self.shared_key_ids() {
            out.push(format!(
                "identity map key_id `{id}` is shared: whoever holds it may speak as any \
                 agent its entry names, and spend under that agent's identity and budget; \
                 give each agent its own key or an agent token to tell them apart"
            ));
        }
        if !self.keys.is_empty() && strict != StrictMode::Enforce {
            let what = if strict == StrictMode::Off {
                "ignored"
            } else {
                "reported and let through"
            };
            out.push(format!(
                "TOKENFUSE_IDENTITY_STRICT is {}: a client key used with an agent id its \
                 keys[] entry does not name is {what}, not refused, so one agent's key can \
                 speak as another; set it to enforce to hold the binding",
                strict.as_wire_str()
            ));
        }
        out
    }

    /// The per-key limits the map names, by key id, for the keys that name any
    /// (#592). A field a key omits is `None` here and inherits the gateway-wide
    /// value where the limiter is built.
    #[must_use]
    pub fn key_limit_overrides(&self) -> HashMap<String, KeyLimitSpec> {
        self.keys
            .iter()
            .filter(|(_, b)| {
                b.limits.rps.is_some() || b.limits.burst.is_some() || b.limits.concurrency.is_some()
            })
            .map(|(id, b)| (id.clone(), b.limits))
            .collect()
    }

    /// The key ids whose entry says `"shared": true` (invariant 159), sorted.
    /// Read once at startup, to name each key that may speak as many agents.
    #[must_use]
    pub fn shared_key_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = self
            .keys
            .iter()
            .filter(|(_, b)| b.shared)
            .map(|(id, _)| id.as_str())
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Resolves a call's unit and any key<->agent mismatch
    /// (`docs/20-identity-map.md` section 3):
    ///
    /// 1. A non-empty `key_id` bound in `keys[]`: that binding's unit. If
    ///    the binding lists `agents` patterns, an empty `agent_id` is
    ///    `"agent_id_missing"`, one that matches no pattern is
    ///    `"agent_id_not_allowed"`, and a match (or an empty/missing
    ///    `agents` list) is no mismatch. The prefixes are NOT consulted for
    ///    a bound key, so a caller cannot move its own spend onto another
    ///    unit by claiming an id that unit's prefix would match.
    /// 2. A non-empty `key_id` the map does NOT bind: the prefixes still give
    ///    the unit, unchanged, and it is a mismatch either way, because the
    ///    unit came from a header the caller wrote. `"key_has_no_unit_binding"`
    ///    when nothing matched (no unit, so no monthly cap applies to this
    ///    call at all) and `"unit_chosen_by_agent_id"` when something did (a
    ///    unit IS charged, and the caller picked which).
    /// 3. An empty `key_id`, which is unkeyed traffic: the first `prefixes[]`
    ///    entry in document order whose pattern matches `agent_id`. Never a
    ///    mismatch: nothing is authenticated to check against.
    /// 4. No match anywhere: `unit: None`.
    ///
    /// ## Why case 2 exists
    ///
    /// It used to be folded into case 3, so the binding check ran only for a
    /// `key_id` with an explicit `keys[]` entry and every OTHER authenticated
    /// caller fell through to prefix matching on `x-fuse-agent-id`. That gave
    /// such a caller two ways out of a cap: an id matching no prefix resolved
    /// to no unit, which makes `unit_reservation` `None` in the proxy and
    /// skips the monthly cap entirely; an id matching a different unit's
    /// prefix charged that unit. `TOKENFUSE_IDENTITY_STRICT` closed neither,
    /// because it governs the binding check and this path never reached one.
    ///
    /// `crate::clientkeys` already states the reason this matters, about the
    /// header rather than the credential: anything a caller can choose, a
    /// caller can change, so a cap keyed on something the caller writes is
    /// bypassed by writing something else, and somebody else's can be burned
    /// on purpose.
    ///
    /// This reports the fact; `TOKENFUSE_IDENTITY_STRICT` decides what to do
    /// about it, exactly as for the other two reasons. **`unit` is
    /// deliberately identical to what this returned before**, so `off` mode
    /// (the default, which ignores `mismatch`) attributes spend exactly as it
    /// always did and no deployment changes on upgrade.
    #[must_use]
    pub fn resolve(&self, key_id: &str, agent_id: &str) -> Resolution<'_> {
        if !key_id.is_empty() {
            if let Some(binding) = self.keys.get(key_id) {
                let unit = Some(binding.unit.as_str());
                if binding.agents.is_empty() {
                    return Resolution {
                        unit,
                        mismatch: None,
                    };
                }
                if agent_id.is_empty() {
                    return Resolution {
                        unit,
                        mismatch: Some(Mismatch {
                            reason: "agent_id_missing",
                        }),
                    };
                }
                let matched = binding.agents.iter().any(|p| p.matches(agent_id));
                return Resolution {
                    unit,
                    mismatch: if matched {
                        None
                    } else {
                        Some(Mismatch {
                            reason: "agent_id_not_allowed",
                        })
                    },
                };
            }
            // Authenticated, and the map says nothing about who this is.
            //
            // Guarded on `enabled()`, which is load-bearing rather than
            // defensive. `main.rs` reads `TOKENFUSE_IDENTITY_STRICT` and
            // `TOKENFUSE_IDENTITY_MAP` independently, so strict WITHOUT a map
            // is a configuration that exists today and is a no-op today. A
            // gateway with no map has no bindings for a caller to be missing
            // from, and without this guard every authenticated call in that
            // deployment would become a mismatch, which enforce would turn
            // into a 403 on upgrade. Nothing configured, nothing claimed.
            let unit = self.prefix_unit(agent_id);
            let mismatch = self.enabled().then(|| Mismatch {
                reason: if unit.is_some() {
                    "unit_chosen_by_agent_id"
                } else {
                    "key_has_no_unit_binding"
                },
            });
            return Resolution { unit, mismatch };
        }
        Resolution {
            unit: self.prefix_unit(agent_id),
            mismatch: None,
        }
    }

    /// The first `prefixes[]` entry in document order whose pattern matches
    /// `agent_id`. Shared by the two paths that use the fallback so they
    /// cannot drift into resolving different units for the same id.
    fn prefix_unit(&self, agent_id: &str) -> Option<&str> {
        self.prefixes
            .iter()
            .find(|p| p.pattern.matches(agent_id))
            .map(|p| p.unit.as_str())
    }

    /// The monthly budget for `unit`, converted to [`Microusd`], or `None` if
    /// the unit is unknown or was declared without `budget_usd_month`
    /// (attribution-only).
    #[must_use]
    pub fn unit_budget(&self, unit: &str) -> Option<Microusd> {
        self.units.get(unit).copied().flatten()
    }

    /// Every unit's monthly budget as a flat map, ready to seed
    /// `UnitLedger::new`. A unit declared without `budget_usd_month`
    /// (attribution-only) is simply absent from the map, matching how a
    /// unit missing from that map reads as "uncapped" downstream.
    #[must_use]
    pub fn unit_budgets(&self) -> HashMap<String, Microusd> {
        self.units
            .iter()
            .filter_map(|(id, budget)| budget.map(|b| (id.clone(), b)))
            .collect()
    }

    /// The owner `units[].owner` names for `unit`, verbatim, or `None` when
    /// the unit is unknown or names none (#295).
    #[must_use]
    pub fn unit_owner(&self, unit: &str) -> Option<&str> {
        self.unit_owners.get(unit).map(String::as_str)
    }

    /// Every unit that names an owner, as an owned map for the cloud sink,
    /// which reads it at push time for the life of the process. The map is
    /// loaded once at startup and never reloaded, so this equals the
    /// call-time answer for every record the sink will ever see.
    #[must_use]
    pub fn unit_owners(&self) -> HashMap<String, String> {
        self.unit_owners.clone()
    }

    /// Every configured `keys[].key_id`, for a startup cross-check against
    /// `TOKENFUSE_CLIENT_KEYS` (a map entry naming a `key_id` no client key
    /// resolves to is a likely typo, worth a warning even though it is not a
    /// load-time refusal). Order is unspecified.
    #[must_use]
    pub fn key_ids(&self) -> Vec<&str> {
        self.keys.keys().map(String::as_str).collect()
    }

    /// The full `keys[]` binding for `key_id`, if the map has one - the
    /// read-only surface `GET /v1/keys` (`docs/22-key-lifecycle.md`) uses to
    /// render `unit`/`agents`/`created`. `agents` patterns are reconstructed
    /// to their original strings; `[]` means "any agent id" (an empty or
    /// missing `agents` list). `None` when `key_id` has no binding at all -
    /// distinct from a binding whose own fields happen to be empty.
    #[must_use]
    pub fn key_binding(&self, key_id: &str) -> Option<KeyBindingInfo> {
        self.keys.get(key_id).map(|b| KeyBindingInfo {
            unit: b.unit.clone(),
            agents: b.agents.iter().map(Pattern::as_pattern_str).collect(),
            created: b.created.clone(),
        })
    }

    /// How many units are configured (startup log).
    #[must_use]
    pub fn unit_count(&self) -> usize {
        self.units.len()
    }

    /// How many key bindings are configured (startup log).
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Every unit this map binds `agent_id` to: the unit of each `keys[]`
    /// binding whose `agents` patterns match it, and of each `prefixes[]` entry
    /// that matches it (the bindings in key-id order, then the prefixes in
    /// document order), without repeats. Empty when the map
    /// names the agent nowhere. An agent token carries its own unit, and this
    /// is what the map is allowed to say against it (`agenttoken::contradiction`).
    #[must_use]
    pub fn units_naming(&self, agent_id: &str) -> Vec<&str> {
        let mut keys: Vec<(&String, &KeyBinding)> = self.keys.iter().collect();
        keys.sort_by_key(|(id, _)| *id);
        let mut units: Vec<&str> = Vec::new();
        let from_keys = keys
            .into_iter()
            .filter(|(_, b)| b.agents.iter().any(|p| p.matches(agent_id)))
            .map(|(_, b)| b.unit.as_str());
        let from_prefixes = self
            .prefixes
            .iter()
            .filter(|p| p.pattern.matches(agent_id))
            .map(|p| p.unit.as_str());
        for unit in from_keys.chain(from_prefixes) {
            if !units.contains(&unit) {
                units.push(unit);
            }
        }
        units
    }

    /// Whether a run owned by client key `parent_key` may be named as the
    /// parent of a run owned by client key `child_key` (invariant 120): the
    /// map binds `parent_key` and lists `child_key` under its `may_parent`.
    /// One way only, and never for an empty key.
    #[must_use]
    pub fn may_parent(&self, parent_key: &str, child_key: &str) -> bool {
        !child_key.is_empty()
            && self
                .keys
                .get(parent_key)
                .is_some_and(|b| b.may_parent.iter().any(|k| k == child_key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_temp(label: &str, contents: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "tf-identitymap-{label}-{}.json",
            std::process::id()
        ));
        std::fs::write(&path, contents).unwrap();
        path
    }

    // -----------------------------------------------------------------
    // StrictMode
    // -----------------------------------------------------------------

    #[test]
    fn strict_mode_from_str_is_case_insensitive() {
        for (s, want) in [
            ("off", StrictMode::Off),
            ("Off", StrictMode::Off),
            ("OFF", StrictMode::Off),
            ("warn", StrictMode::Warn),
            ("Warn", StrictMode::Warn),
            ("enforce", StrictMode::Enforce),
            ("ENFORCE", StrictMode::Enforce),
            (" enforce ", StrictMode::Enforce),
        ] {
            assert_eq!(s.parse::<StrictMode>(), Ok(want), "input {s:?}");
        }
    }

    #[test]
    fn strict_mode_from_str_rejects_anything_else() {
        for s in ["", "   ", "bogus", "enforced", "0", "warnn"] {
            assert!(
                s.parse::<StrictMode>().is_err(),
                "input {s:?} must be rejected, not silently mapped to a mode"
            );
        }
    }

    #[test]
    fn strict_mode_default_is_off() {
        assert_eq!(StrictMode::default(), StrictMode::Off);
    }

    // -----------------------------------------------------------------
    // Pattern grammar
    // -----------------------------------------------------------------

    #[test]
    fn a_literal_pattern_matches_only_the_exact_string() {
        let p = Pattern::parse("agent://bank.example/treasury/bot-1").unwrap();
        assert!(p.matches("agent://bank.example/treasury/bot-1"));
        assert!(!p.matches("agent://bank.example/treasury/bot-2"));
        assert!(!p.matches("agent://bank.example/treasury/bot-1x"));
        assert!(!p.matches(""));
    }

    #[test]
    fn a_trailing_star_pattern_matches_by_prefix() {
        let p = Pattern::parse("agent://bank.example/treasury/*").unwrap();
        assert!(p.matches("agent://bank.example/treasury/"));
        assert!(p.matches("agent://bank.example/treasury/bot-1"));
        assert!(!p.matches("agent://bank.example/treasury"));
        assert!(!p.matches("agent://bank.example/lending/bot-1"));
    }

    #[test]
    fn a_bare_star_matches_every_agent_id_including_empty() {
        let p = Pattern::parse("*").unwrap();
        assert!(p.matches(""));
        assert!(p.matches("anything"));
    }

    #[test]
    fn a_star_must_be_the_final_character() {
        for bad in ["a*b", "*ab", "ab*cd", "**", "a**", "*a*", "***"] {
            assert!(
                Pattern::parse(bad).is_err(),
                "pattern {bad:?} must be rejected"
            );
        }
    }

    // -----------------------------------------------------------------
    // Load-time behavior: empty / missing / malformed
    // -----------------------------------------------------------------

    #[test]
    fn an_empty_or_blank_document_yields_a_disabled_map() {
        for raw in ["", "   ", "\n", "{}", "  {}  \n"] {
            let map = IdentityMap::parse(raw).expect("blank/empty JSON is 'not configured'");
            assert!(!map.enabled(), "input {raw:?} must yield a disabled map");
            assert_eq!(map.unit_count(), 0);
            assert_eq!(map.key_count(), 0);
        }
    }

    #[test]
    fn from_path_on_a_missing_file_is_an_io_error() {
        let path = std::env::temp_dir().join(format!(
            "tf-identitymap-does-not-exist-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        match IdentityMap::from_path(&path) {
            Err(LoadError::Io(p, _)) => assert_eq!(p, path),
            other => panic!("expected LoadError::Io, got {other:?}"),
        }
    }

    #[test]
    fn malformed_json_is_a_parse_error() {
        match IdentityMap::parse("not json at all") {
            Err(LoadError::Parse(_)) => {}
            other => panic!("expected LoadError::Parse, got {other:?}"),
        }
    }

    #[test]
    fn from_path_reads_a_real_file_end_to_end() {
        let path = write_temp(
            "e2e",
            r#"{"units": [{"id": "treasury", "budget_usd_month": 2000.0}]}"#,
        );
        let map = IdentityMap::from_path(&path).expect("valid file loads");
        assert!(map.enabled());
        assert_eq!(map.unit_count(), 1);
        assert_eq!(
            map.unit_budget("treasury"),
            Some(Microusd::from_usd(2000.0))
        );
        let _ = std::fs::remove_file(&path);
    }

    // -----------------------------------------------------------------
    // Load-time validation refusals
    // -----------------------------------------------------------------

    #[test]
    fn a_blank_unit_id_is_refused() {
        for id in ["", "   "] {
            let raw = format!(r#"{{"units": [{{"id": {id:?}}}]}}"#);
            match IdentityMap::parse(&raw) {
                Err(LoadError::Invalid(msg)) => assert!(msg.contains("blank id")),
                other => panic!("id {id:?}: expected LoadError::Invalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_blank_key_id_is_refused() {
        let raw =
            r#"{"units": [{"id": "u"}], "keys": [{"key_id": "  ", "unit": "u", "shared": true}]}"#;
        match IdentityMap::parse(raw) {
            Err(LoadError::Invalid(msg)) => assert!(msg.contains("blank key_id")),
            other => panic!("expected LoadError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_unit_ids_are_refused() {
        let raw = r#"{"units": [{"id": "treasury"}, {"id": "treasury"}]}"#;
        match IdentityMap::parse(raw) {
            Err(LoadError::Invalid(msg)) => {
                assert!(msg.contains("duplicate"));
                assert!(msg.contains("treasury"));
            }
            other => panic!("expected LoadError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_key_ids_are_refused() {
        let raw = r#"{
            "units": [{"id": "a"}, {"id": "b"}],
            "keys": [
                {"key_id": "k1", "unit": "a", "shared": true},
                {"key_id": "k1", "unit": "b", "shared": true}
            ]
        }"#;
        match IdentityMap::parse(raw) {
            Err(LoadError::Invalid(msg)) => {
                assert!(msg.contains("duplicate"));
                assert!(msg.contains("k1"));
            }
            other => panic!("expected LoadError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn a_key_naming_an_unknown_unit_is_refused() {
        let raw = r#"{"keys": [{"key_id": "k1", "unit": "ghost", "shared": true}]}"#;
        match IdentityMap::parse(raw) {
            Err(LoadError::Invalid(msg)) => {
                assert!(msg.contains("k1"));
                assert!(msg.contains("ghost"));
            }
            other => panic!("expected LoadError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn a_prefix_naming_an_unknown_unit_is_refused() {
        let raw = r#"{"prefixes": [{"match": "agent://x/*", "unit": "ghost"}]}"#;
        match IdentityMap::parse(raw) {
            Err(LoadError::Invalid(msg)) => assert!(msg.contains("ghost")),
            other => panic!("expected LoadError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn a_zero_or_negative_budget_is_refused() {
        for budget in ["0", "0.0", "-1", "-100.5"] {
            let raw = format!(r#"{{"units": [{{"id": "u", "budget_usd_month": {budget}}}]}}"#);
            match IdentityMap::parse(&raw) {
                Err(LoadError::Invalid(msg)) => assert!(
                    msg.contains("greater than zero"),
                    "budget {budget}: message was {msg:?}"
                ),
                other => panic!("budget {budget}: expected LoadError::Invalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_non_finite_budget_is_refused() {
        // NaN/Infinity have no JSON literal syntax, so this validates the
        // rule directly against a hand-built WireMap rather than through
        // parse().
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let wire = WireMap {
                units: vec![WireUnit {
                    id: "u".to_string(),
                    budget_usd_month: Some(bad),
                    owner: None,
                }],
                keys: vec![],
                prefixes: vec![],
            };
            match IdentityMap::build(wire) {
                Err(LoadError::Invalid(msg)) => assert!(msg.contains("finite")),
                other => panic!("budget {bad}: expected LoadError::Invalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn an_invalid_pattern_inside_keys_agents_is_refused() {
        let raw = r#"{
            "units": [{"id": "u"}],
            "keys": [{"key_id": "k1", "unit": "u", "shared": true, "agents": ["a*b"]}]
        }"#;
        match IdentityMap::parse(raw) {
            Err(LoadError::Invalid(msg)) => assert!(msg.contains("a*b")),
            other => panic!("expected LoadError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn an_invalid_pattern_inside_prefixes_match_is_refused() {
        let raw = r#"{
            "units": [{"id": "u"}],
            "prefixes": [{"match": "*a*", "unit": "u"}]
        }"#;
        match IdentityMap::parse(raw) {
            Err(LoadError::Invalid(msg)) => assert!(msg.contains("*a*")),
            other => panic!("expected LoadError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn unknown_json_fields_are_tolerated_everywhere() {
        let raw = r#"{
            "unrelated_top_level": true,
            "units": [{"id": "treasury", "name": "Treasury", "owner": "user://x/olena",
                       "budget_usd_month": 2000.0, "extra": 1}],
            "keys": [{"key_id": "k1", "unit": "treasury", "shared": true, "agents": ["a*"], "extra": 1}],
            "prefixes": [{"match": "a*", "unit": "treasury", "extra": 1}]
        }"#;
        let map = IdentityMap::parse(raw).expect("unknown fields must not refuse the load");
        assert!(map.enabled());
        assert_eq!(map.unit_count(), 1);
    }

    // -----------------------------------------------------------------
    // Resolution matrix
    // -----------------------------------------------------------------

    /// The exact example from `docs/20-identity-map.md` section 2
    /// (`created` added by `docs/22-key-lifecycle.md`; kept in sync with the
    /// doc's own JSON block).
    const DESIGN_DOC_EXAMPLE: &str = r#"{
      "units": [
        { "id": "treasury", "name": "Treasury", "owner": "user://bank.example/olena",
          "budget_usd_month": 2000.0 }
      ],
      "keys": [
        { "key_id": "treasury-bots", "unit": "treasury", "shared": true,
          "agents": ["agent://bank.example/treasury/*"], "created": "2026-07-01" }
      ],
      "prefixes": [
        { "match": "agent://bank.example/treasury/*", "unit": "treasury" }
      ]
    }"#;

    #[test]
    fn parses_the_design_doc_example_end_to_end() {
        let map = IdentityMap::parse(DESIGN_DOC_EXAMPLE).expect("the doc's own example must load");
        assert!(map.enabled());
        assert_eq!(map.unit_count(), 1);
        assert_eq!(map.key_count(), 1);
        assert_eq!(map.key_ids(), vec!["treasury-bots"]);
        assert_eq!(
            map.unit_budget("treasury"),
            Some(Microusd::from_usd(2000.0))
        );
        assert_eq!(
            map.key_binding("treasury-bots"),
            Some(KeyBindingInfo {
                unit: "treasury".to_string(),
                agents: vec!["agent://bank.example/treasury/*".to_string()],
                created: Some("2026-07-01".to_string()),
            })
        );
    }

    #[test]
    fn a_bound_key_with_an_allowed_agent_resolves_with_no_mismatch() {
        let map = IdentityMap::parse(DESIGN_DOC_EXAMPLE).unwrap();
        let r = map.resolve("treasury-bots", "agent://bank.example/treasury/bot-1");
        assert_eq!(
            r,
            Resolution {
                unit: Some("treasury"),
                mismatch: None
            }
        );
    }

    #[test]
    fn a_bound_key_with_a_disallowed_agent_is_agent_id_not_allowed() {
        let map = IdentityMap::parse(DESIGN_DOC_EXAMPLE).unwrap();
        let r = map.resolve("treasury-bots", "agent://bank.example/lending/bot-1");
        assert_eq!(
            r,
            Resolution {
                unit: Some("treasury"),
                mismatch: Some(Mismatch {
                    reason: "agent_id_not_allowed"
                }),
            }
        );
    }

    #[test]
    fn a_bound_key_with_an_empty_agent_id_is_agent_id_missing() {
        let map = IdentityMap::parse(DESIGN_DOC_EXAMPLE).unwrap();
        let r = map.resolve("treasury-bots", "");
        assert_eq!(
            r,
            Resolution {
                unit: Some("treasury"),
                mismatch: Some(Mismatch {
                    reason: "agent_id_missing"
                }),
            }
        );
    }

    #[test]
    fn a_bound_key_with_a_missing_agents_list_never_mismatches() {
        let raw =
            r#"{"units": [{"id": "u"}], "keys": [{"key_id": "k1", "unit": "u", "shared": true}]}"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert_eq!(
            map.resolve("k1", ""),
            Resolution {
                unit: Some("u"),
                mismatch: None
            }
        );
        assert_eq!(
            map.resolve("k1", "literally-anything"),
            Resolution {
                unit: Some("u"),
                mismatch: None
            }
        );
    }

    #[test]
    fn a_bound_key_with_an_explicit_empty_agents_list_never_mismatches() {
        let raw = r#"{"units": [{"id": "u"}], "keys": [{"key_id": "k1", "unit": "u", "shared": true, "agents": []}]}"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert_eq!(
            map.resolve("k1", ""),
            Resolution {
                unit: Some("u"),
                mismatch: None
            }
        );
    }

    #[test]
    fn an_unbound_key_falls_through_to_prefixes_but_is_reported() {
        let raw = r#"{
            "units": [{"id": "a"}, {"id": "b"}],
            "keys": [{"key_id": "key-a", "unit": "a", "shared": true}],
            "prefixes": [{"match": "agent://b/*", "unit": "b"}]
        }"#;
        let map = IdentityMap::parse(raw).unwrap();
        // "key-b" has no keys[] binding, so it still falls through to the
        // prefix that matches the agent id and resolves the same unit it
        // always did. What changed is that this is now REPORTED: the caller
        // authenticated, and which unit its spend lands on was decided by a
        // header it wrote. This test asserted `mismatch: None` here until
        // 2026-08-06, which is the defect written down as an expectation.
        assert_eq!(
            map.resolve("key-b", "agent://b/bot-1"),
            Resolution {
                unit: Some("b"),
                mismatch: Some(Mismatch {
                    reason: "unit_chosen_by_agent_id"
                }),
            }
        );
        // The unkeyed half is untouched, and it is the half the fallback was
        // written for.
        let r_empty = map.resolve("", "agent://b/bot-1");
        assert_eq!(
            r_empty,
            Resolution {
                unit: Some("b"),
                mismatch: None
            }
        );
    }

    #[test]
    fn the_first_matching_prefix_wins_in_document_order() {
        let raw = r#"{
            "units": [{"id": "a"}, {"id": "b"}],
            "prefixes": [
                {"match": "agent://x/*", "unit": "a"},
                {"match": "agent://x/y*", "unit": "b"}
            ]
        }"#;
        let map = IdentityMap::parse(raw).unwrap();
        // Both patterns match; the FIRST one in document order wins, not the
        // more specific one.
        let r = map.resolve("", "agent://x/yz");
        assert_eq!(
            r,
            Resolution {
                unit: Some("a"),
                mismatch: None
            }
        );
    }

    #[test]
    fn nothing_matching_resolves_to_no_unit() {
        let map = IdentityMap::parse(DESIGN_DOC_EXAMPLE).unwrap();
        // Unkeyed and matching nothing: no unit, and nothing to report.
        assert_eq!(
            map.resolve("", "agent://somewhere/else"),
            Resolution {
                unit: None,
                mismatch: None
            }
        );
        // The same id from an AUTHENTICATED caller the map does not bind is
        // the case that skipped the monthly cap: no unit means no unit
        // reservation, so no cap applies to the call at all. This test
        // expected `mismatch: None` for it until 2026-08-06.
        assert_eq!(
            map.resolve("unknown-key", "agent://somewhere/else"),
            Resolution {
                unit: None,
                mismatch: Some(Mismatch {
                    reason: "key_has_no_unit_binding"
                }),
            }
        );
    }

    #[test]
    fn the_default_map_is_disabled_and_resolves_nothing() {
        let map = IdentityMap::default();
        assert!(!map.enabled());
        // Also pins the guard on the authenticated-but-unbound path: `main.rs`
        // parses TOKENFUSE_IDENTITY_STRICT whether or not a map is configured,
        // so strict with no map is a live deployment. There are no bindings to
        // be missing from, so there is no mismatch to report; without this,
        // enforce would answer 403 to every authenticated call on upgrade.
        assert_eq!(
            map.resolve("any-key", "any-agent"),
            Resolution {
                unit: None,
                mismatch: None
            }
        );
        assert_eq!(map.unit_budget("any-unit"), None);
        assert!(map.unit_budgets().is_empty());
        assert!(map.key_ids().is_empty());
    }

    // -----------------------------------------------------------------
    // An AUTHENTICATED caller the map does not bind
    //
    // The prefix fallback is documented as the path for traffic with no (or
    // no mapped) key, and "no mismatch is possible on this path (nothing is
    // authenticated to check against)" was true of the case the doc had in
    // mind and false of the one it did not: a caller who DID present a known
    // credential whose key_id has no keys[] entry. That caller reaches the
    // prefixes too, so the unit its spend lands in is chosen by
    // `x-fuse-agent-id`, a header it writes itself.
    // -----------------------------------------------------------------

    /// One unit reachable only through a key binding and one reachable only
    /// through a prefix, so an unbound credential's two escapes are both
    /// expressible: point at nothing (no cap applies), or point at somebody
    /// else's prefix (their cap is charged).
    const TWO_UNIT_MAP: &str = r#"{
      "units": [
        { "id": "treasury", "budget_usd_month": 2000.0 },
        { "id": "lending", "budget_usd_month": 50.0 }
      ],
      "keys": [
        { "key_id": "treasury-bots", "unit": "treasury", "shared": true,
          "agents": ["agent://bank.example/treasury/*"] }
      ],
      "prefixes": [
        { "match": "agent://bank.example/lending/*", "unit": "lending" }
      ]
    }"#;

    #[test]
    fn an_authenticated_key_the_map_does_not_bind_is_a_mismatch() {
        // The worst shape: nothing matches, so the unit is nobody's, so no
        // unit reservation is taken and the monthly cap is skipped entirely.
        // Before this, the only signal was silence.
        let map = IdentityMap::parse(TWO_UNIT_MAP).unwrap();
        let r = map.resolve("some-other-key", "agent://bank.example/fraud/bot-1");
        assert_eq!(
            r,
            Resolution {
                unit: None,
                mismatch: Some(Mismatch {
                    reason: "key_has_no_unit_binding"
                }),
            }
        );
    }

    #[test]
    fn an_unbound_key_that_matches_a_prefix_is_a_mismatch_and_still_names_the_unit() {
        // The other shape, and the one that costs somebody else money: the
        // credential is real, the map never bound it to `lending`, and the
        // agent id it wrote itself is what put its spend there.
        //
        // `unit` is deliberately unchanged: strict decides what to DO about
        // this, and off mode must keep attributing exactly as it did.
        let map = IdentityMap::parse(TWO_UNIT_MAP).unwrap();
        let r = map.resolve("some-other-key", "agent://bank.example/lending/scorer");
        assert_eq!(
            r,
            Resolution {
                unit: Some("lending"),
                mismatch: Some(Mismatch {
                    reason: "unit_chosen_by_agent_id"
                }),
            }
        );
    }

    #[test]
    fn unkeyed_traffic_keeps_the_prefix_fallback_with_no_mismatch() {
        // The case the fallback was written for, unchanged. With client keys
        // off every call arrives with an empty key_id, so this is also what
        // keeps "strict has nothing authenticated to check" true.
        let map = IdentityMap::parse(TWO_UNIT_MAP).unwrap();
        assert_eq!(
            map.resolve("", "agent://bank.example/lending/scorer"),
            Resolution {
                unit: Some("lending"),
                mismatch: None
            }
        );
        assert_eq!(
            map.resolve("", "agent://bank.example/fraud/bot-1"),
            Resolution {
                unit: None,
                mismatch: None
            }
        );
    }

    #[test]
    fn a_bound_key_is_never_diverted_by_a_prefix_for_another_unit() {
        // The cross-unit question in its other form: a credential that IS
        // bound, presenting an agent id that a different unit's prefix would
        // match. The binding wins and the prefixes are never consulted, so
        // the agent id cannot move the spend. That is the property the
        // unbound path was missing, and it is pinned here so a "simplifying"
        // rewrite that consults prefixes for everyone fails.
        let raw = r#"{
          "units": [{ "id": "treasury" }, { "id": "lending" }],
          "keys": [{ "key_id": "treasury-bots", "unit": "treasury", "shared": true }],
          "prefixes": [{ "match": "agent://bank.example/lending/*", "unit": "lending" }]
        }"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert_eq!(
            map.resolve("treasury-bots", "agent://bank.example/lending/scorer"),
            Resolution {
                unit: Some("treasury"),
                mismatch: None
            }
        );
    }

    // -----------------------------------------------------------------
    // Budgets
    // -----------------------------------------------------------------

    #[test]
    fn unit_budget_converts_usd_to_microusd() {
        let raw = r#"{"units": [{"id": "treasury", "budget_usd_month": 199.99}]}"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert_eq!(
            map.unit_budget("treasury"),
            Some(Microusd::from_usd(199.99))
        );
    }

    #[test]
    fn a_unit_without_a_budget_is_attribution_only() {
        let raw = r#"{"units": [{"id": "treasury"}]}"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert!(map.enabled());
        assert_eq!(map.unit_budget("treasury"), None);
        assert!(map.unit_budgets().is_empty());
    }

    #[test]
    fn an_unknown_unit_has_no_budget() {
        let map = IdentityMap::parse(DESIGN_DOC_EXAMPLE).unwrap();
        assert_eq!(map.unit_budget("does-not-exist"), None);
    }

    #[test]
    fn unit_budgets_returns_a_flat_map_of_only_capped_units() {
        let raw = r#"{"units": [
            {"id": "treasury", "budget_usd_month": 2000.0},
            {"id": "lending"},
            {"id": "ops", "budget_usd_month": 50.0}
        ]}"#;
        let map = IdentityMap::parse(raw).unwrap();
        let budgets = map.unit_budgets();
        assert_eq!(budgets.len(), 2);
        assert_eq!(budgets.get("treasury"), Some(&Microusd::from_usd(2000.0)));
        assert_eq!(budgets.get("ops"), Some(&Microusd::from_usd(50.0)));
        assert_eq!(budgets.get("lending"), None);
    }

    // -----------------------------------------------------------------
    // units[].owner (#295)
    // -----------------------------------------------------------------

    #[test]
    fn a_units_owner_is_kept_verbatim() {
        let raw = r#"{"units": [{"id": "treasury", "owner": " user://bank.example/olena "}]}"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert_eq!(
            map.unit_owner("treasury"),
            Some(" user://bank.example/olena ")
        );
        assert_eq!(
            map.unit_owners(),
            HashMap::from([(
                "treasury".to_string(),
                " user://bank.example/olena ".to_string()
            )])
        );

        // The design doc's own example (`owner` present, unpadded).
        let doc_map = IdentityMap::parse(DESIGN_DOC_EXAMPLE).unwrap();
        assert_eq!(
            doc_map.unit_owner("treasury"),
            Some("user://bank.example/olena")
        );
    }

    #[test]
    fn a_blank_owner_normalizes_to_absent() {
        for owner in ["", "   ", "\n", "\t "] {
            let raw = format!(r#"{{"units": [{{"id": "u", "owner": {owner:?}}}]}}"#);
            let map = IdentityMap::parse(&raw).unwrap();
            assert_eq!(
                map.unit_owner("u"),
                None,
                "owner {owner:?} must normalize to absent"
            );
            assert!(
                map.unit_owners().is_empty(),
                "owner {owner:?} must not appear in unit_owners()"
            );
            assert!(
                map.enabled(),
                "a unit with a blank owner is still a configured unit"
            );
        }
    }

    #[test]
    fn owner_absent_on_an_old_map_is_none_and_unit_owners_is_empty() {
        // A map written before this field existed.
        let raw = r#"{"units": [{"id": "u", "budget_usd_month": 1.0}]}"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert_eq!(map.unit_owner("u"), None);
        assert!(map.unit_owners().is_empty());
        assert_eq!(map.unit_budget("u"), Some(Microusd::from_usd(1.0)));

        assert!(IdentityMap::default().unit_owners().is_empty());
    }

    // -----------------------------------------------------------------
    // key_ids / counts
    // -----------------------------------------------------------------

    #[test]
    fn key_ids_lists_every_configured_key_id() {
        let raw = r#"{
            "units": [{"id": "a"}, {"id": "b"}],
            "keys": [
                {"key_id": "k1", "unit": "a", "shared": true},
                {"key_id": "k2", "unit": "b", "shared": true}
            ]
        }"#;
        let map = IdentityMap::parse(raw).unwrap();
        let mut ids = map.key_ids();
        ids.sort_unstable();
        assert_eq!(ids, vec!["k1", "k2"]);
    }

    #[test]
    fn units_only_with_no_keys_or_prefixes_is_still_enabled() {
        let raw = r#"{"units": [{"id": "treasury", "budget_usd_month": 100.0}]}"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert!(map.enabled());
        assert_eq!(map.unit_count(), 1);
        assert_eq!(map.key_count(), 0);
    }

    // -----------------------------------------------------------------
    // `created` and `key_binding` (docs/22-key-lifecycle.md)
    // -----------------------------------------------------------------

    #[test]
    fn created_is_carried_into_the_binding_verbatim() {
        let raw = r#"{
            "units": [{"id": "u"}],
            "keys": [{"key_id": "k1", "unit": "u", "shared": true, "created": "2026-07-01"}]
        }"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert_eq!(
            map.key_binding("k1").unwrap().created,
            Some("2026-07-01".to_string())
        );
    }

    #[test]
    fn created_absent_is_none() {
        // An old map, written before this field existed.
        let raw =
            r#"{"units": [{"id": "u"}], "keys": [{"key_id": "k1", "unit": "u", "shared": true}]}"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert_eq!(map.key_binding("k1").unwrap().created, None);
    }

    #[test]
    fn created_empty_or_whitespace_normalizes_to_none() {
        for created in ["", "   ", "\n", "\t "] {
            let raw = format!(
                r#"{{"units": [{{"id": "u"}}], "keys": [{{"key_id": "k1", "unit": "u", "shared": true, "created": {created:?}}}]}}"#
            );
            let map = IdentityMap::parse(&raw).unwrap();
            assert_eq!(
                map.key_binding("k1").unwrap().created,
                None,
                "created {created:?} must normalize to None"
            );
        }
    }

    #[test]
    fn created_is_kept_verbatim_even_with_incidental_surrounding_whitespace() {
        // Only a WHOLLY blank string normalizes to None; a value that is
        // merely padded is still non-blank and is kept exactly as given -
        // "verbatim from the map" in the GET /v1/keys contract.
        let raw = r#"{"units": [{"id": "u"}], "keys": [{"key_id": "k1", "unit": "u", "shared": true, "created": " 2026-07-01 "}]}"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert_eq!(
            map.key_binding("k1").unwrap().created,
            Some(" 2026-07-01 ".to_string())
        );
    }

    #[test]
    fn a_map_with_created_and_other_unknown_fields_still_parses() {
        // Unknown fields are tolerated everywhere (no `deny_unknown_fields`,
        // the stack-wide additive convention) - this must keep holding with
        // `created` present alongside a hypothetical future field, proving
        // the addition did not narrow that tolerance.
        let raw = r#"{
            "units": [{"id": "u"}],
            "keys": [{"key_id": "k1", "unit": "u", "shared": true, "created": "2026-07-01",
                       "some_future_field": {"nested": true}}]
        }"#;
        let map = IdentityMap::parse(raw).expect("unknown fields must not refuse the load");
        assert_eq!(
            map.key_binding("k1").unwrap().created,
            Some("2026-07-01".to_string())
        );
    }

    #[test]
    fn key_binding_reconstructs_agent_patterns_verbatim() {
        let raw = r#"{
            "units": [{"id": "u"}],
            "keys": [{"key_id": "k1", "unit": "u", "shared": true,
                       "agents": ["literal-agent", "prefix-*", "*"]}]
        }"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert_eq!(
            map.key_binding("k1").unwrap().agents,
            vec![
                "literal-agent".to_string(),
                "prefix-*".to_string(),
                "*".to_string(),
            ]
        );
    }

    #[test]
    fn key_binding_agents_is_empty_when_the_list_is_missing() {
        let raw =
            r#"{"units": [{"id": "u"}], "keys": [{"key_id": "k1", "unit": "u", "shared": true}]}"#;
        let map = IdentityMap::parse(raw).unwrap();
        assert!(map.key_binding("k1").unwrap().agents.is_empty());
    }

    #[test]
    fn key_binding_is_none_for_an_unbound_or_unknown_key() {
        let map = IdentityMap::default();
        assert_eq!(map.key_binding("anything"), None);
        let bound = IdentityMap::parse(
            r#"{"units": [{"id": "u"}], "keys": [{"key_id": "k1", "unit": "u", "shared": true}]}"#,
        )
        .unwrap();
        assert_eq!(bound.key_binding("not-k1"), None);
    }

    #[test]
    fn strict_mode_as_wire_str_round_trips_through_from_str() {
        for (mode, s) in [
            (StrictMode::Off, "off"),
            (StrictMode::Warn, "warn"),
            (StrictMode::Enforce, "enforce"),
        ] {
            assert_eq!(mode.as_wire_str(), s);
            assert_eq!(s.parse::<StrictMode>(), Ok(mode));
        }
    }

    /// The DEFAULT, which is the setting every deployment that names nothing
    /// gets, and which nothing asserted until 2026-08-27.
    #[test]
    fn the_mode_an_operator_falls_into_is_enforce() {
        assert_eq!(StrictMode::from_value(None), Ok(StrictMode::Enforce));
        assert_eq!(StrictMode::from_value(Some("   ")), Ok(StrictMode::Enforce));
    }

    /// And every value an operator can name is still honoured, `off` first:
    /// the old behaviour is one explicit variable away, which is the
    /// difference between a default and a prohibition.
    #[test]
    fn case_is_not_the_operators_job() {
        // The parser lowercases, so `Off` is `off`. Written down because the
        // first version of the test below assumed the opposite and went red,
        // which is a test asserting a stricter rule than the code has: a
        // deployment that wrote `Off` in a compose file means off, and
        // refusing it would be pedantry dressed as safety.
        assert_eq!(StrictMode::from_value(Some("Off ")), Ok(StrictMode::Off));
        assert_eq!(
            StrictMode::from_value(Some("ENFORCE")),
            Ok(StrictMode::Enforce)
        );
    }

    #[test]
    fn every_named_mode_is_honoured_and_off_still_means_off() {
        assert_eq!(StrictMode::from_value(Some("off")), Ok(StrictMode::Off));
        assert_eq!(StrictMode::from_value(Some(" warn ")), Ok(StrictMode::Warn));
        assert_eq!(
            StrictMode::from_value(Some("enforce")),
            Ok(StrictMode::Enforce)
        );
    }

    /// A value that cannot be read is refused rather than resolved either way.
    /// Falling back to `enforce` would refuse traffic the operator did not ask
    /// to refuse; falling back to `off` would disable a check they believe they
    /// turned on. Both are worse than stopping.
    #[test]
    fn a_misspelt_mode_is_refused_rather_than_guessed() {
        for bad in ["enforced", "on", "strict", "0", "false"] {
            assert!(
                StrictMode::from_value(Some(bad)).is_err(),
                "{bad} was quietly turned into a mode"
            );
        }
    }

    // -----------------------------------------------------------------
    // may_parent (invariant 120)
    // -----------------------------------------------------------------

    #[test]
    fn may_parent_lets_the_listed_key_parent_and_no_other() {
        let raw = r#"{
            "units": [{"id": "ops"}],
            "keys": [
                {"key_id": "coordinator", "unit": "ops", "shared": true, "may_parent": ["worker-1", "worker-2"]},
                {"key_id": "worker-1", "unit": "ops", "shared": true}
            ]
        }"#;
        let map = IdentityMap::parse(raw).expect("loads");
        assert!(map.may_parent("coordinator", "worker-1"));
        assert!(
            map.may_parent("coordinator", "worker-2"),
            "a listed key the map does not bind"
        );
        assert!(!map.may_parent("worker-1", "coordinator"), "one way only");
        assert!(
            !map.may_parent("coordinator", "worker-3"),
            "a key not listed"
        );
        assert!(
            !map.may_parent("ghost", "worker-1"),
            "a parent key the map does not bind"
        );
        assert!(!map.may_parent("coordinator", ""), "no key is never listed");
    }

    #[test]
    fn a_blank_or_wildcard_may_parent_entry_is_refused() {
        for bad in [r#"" ""#, r#""*""#, r#""worker-*""#] {
            let raw = format!(
                r#"{{"units": [{{"id": "u"}}],
                    "keys": [{{"key_id": "k", "unit": "u", "shared": true, "may_parent": [{bad}]}}]}}"#
            );
            match IdentityMap::parse(&raw) {
                Err(LoadError::Invalid(msg)) => assert!(
                    msg.contains("may_parent"),
                    "the refusal names the field: {msg}"
                ),
                other => panic!("{bad} must be refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_map_without_may_parent_lets_no_key_parent_another() {
        let raw = r#"{"units": [{"id": "u"}], "keys": [{"key_id": "a", "unit": "u", "shared": true}, {"key_id": "b", "unit": "u", "shared": true}]}"#;
        let map = IdentityMap::parse(raw).expect("loads");
        assert!(!map.may_parent("a", "b"));
        assert!(!map.may_parent("b", "a"));
        assert!(!IdentityMap::default().may_parent("a", "b"));
    }

    // -----------------------------------------------------------------
    // Invariant 159: a key speaks for one agent unless the map says shared
    // -----------------------------------------------------------------

    /// The binding both launchers minted for the operator's agents on
    /// 2026-12-10: one key, every agent under `agents/`.
    const SHARED_AGENTS_KEY: &str = r#"{"units": [{"id": "agents"}],
        "keys": [{"key_id": "agents", "unit": "agents", "agents": ["agent://acme.example/agents/*"]}]}"#;

    #[test]
    fn a_key_that_can_speak_as_more_than_one_agent_is_refused_unless_shared() {
        let entries = [
            r#"{"key_id": "agents", "unit": "u", "agents": ["agent://acme.example/agents/*"]}"#,
            r#"{"key_id": "agents", "unit": "u", "agents": []}"#,
            r#"{"key_id": "agents", "unit": "u"}"#,
            r#"{"key_id": "agents", "unit": "u", "agents": ["agent://acme.example/agents/r3-normal", "agent://acme.example/agents/r3-spender"]}"#,
            r#"{"key_id": "agents", "unit": "u", "agents": ["agent://acme.example/agents/r3-normal"], "shared": false, "x": [{"agents": ["*"]}]}"#,
        ];
        for (i, entry) in entries.iter().enumerate() {
            let raw = format!(r#"{{"units": [{{"id": "u"}}], "keys": [{entry}]}}"#);
            let refused = IdentityMap::parse(&raw);
            if i == 4 {
                // One literal agent is one agent, whatever else the entry says.
                assert!(refused.is_ok(), "{entry}: {refused:?}");
                continue;
            }
            match refused {
                Err(LoadError::Invalid(msg)) => {
                    assert!(
                        msg.contains("\"agents\""),
                        "{entry}: the message names the key: {msg}"
                    );
                    assert!(
                        msg.contains("\"shared\": true"),
                        "{entry}: the message names the opt-in: {msg}"
                    );
                }
                other => panic!("{entry}: expected LoadError::Invalid, got {other:?}"),
            }
            let shared = entry.replacen(r#""unit": "u""#, r#""unit": "u", "shared": true"#, 1);
            let raw = format!(r#"{{"units": [{{"id": "u"}}], "keys": [{shared}]}}"#);
            assert!(IdentityMap::parse(&raw).is_ok(), "{shared} must load");
        }
    }

    #[test]
    fn the_map_the_launchers_minted_on_2026_12_10_is_refused() {
        match IdentityMap::parse(SHARED_AGENTS_KEY) {
            Err(LoadError::Invalid(msg)) => assert!(msg.contains("agents"), "{msg}"),
            other => panic!("expected LoadError::Invalid, got {other:?}"),
        }
    }

    const LIMITED_KEYS: &str = r#"{"units": [{"id": "agents"}],
        "keys": [
          {"key_id": "operator", "unit": "agents", "agents": ["agent://acme.example/op"],
           "rps": 50, "burst": 100, "concurrency": 20},
          {"key_id": "leaky", "unit": "agents", "agents": ["agent://acme.example/leaky"],
           "rps": 0.5},
          {"key_id": "plain", "unit": "agents", "agents": ["agent://acme.example/plain"]}
        ]}"#;

    #[test]
    fn a_key_names_its_own_limits_and_one_that_names_none_inherits() {
        let map = IdentityMap::parse(LIMITED_KEYS).expect("the limits load");
        let got = map.key_limit_overrides();
        assert_eq!(
            got.get("operator"),
            Some(&KeyLimitSpec {
                rps: Some(50.0),
                burst: Some(100.0),
                concurrency: Some(20)
            })
        );
        assert_eq!(
            got.get("leaky"),
            Some(&KeyLimitSpec {
                rps: Some(0.5),
                burst: None,
                concurrency: None
            })
        );
        assert!(
            !got.contains_key("plain"),
            "a key naming no limit has no entry"
        );
    }

    #[test]
    fn a_map_written_before_per_key_limits_reads_as_before() {
        let map = IdentityMap::parse(
            SHARED_AGENTS_KEY
                .replacen(
                    r#""unit": "agents","#,
                    r#""unit": "agents", "shared": true,"#,
                    1,
                )
                .as_str(),
        )
        .expect("loads");
        assert!(map.key_limit_overrides().is_empty());
    }

    #[test]
    fn an_unusable_per_key_limit_refuses_the_map_naming_the_key() {
        for (field, value) in [
            ("rps", "0"),
            ("rps", "-1"),
            ("rps", "2000000"),
            ("burst", "0.5"),
            ("burst", "2000000"),
            ("concurrency", "0"),
            ("concurrency", "2000000"),
        ] {
            let raw = format!(
                r#"{{"units": [{{"id": "agents"}}],
                "keys": [{{"key_id": "k1", "unit": "agents",
                "agents": ["agent://acme.example/a"], "{field}": {value}}}]}}"#
            );
            match IdentityMap::parse(&raw) {
                Err(LoadError::Invalid(msg)) => {
                    assert!(
                        msg.contains("k1") && msg.contains(field),
                        "{field}={value}: {msg}"
                    )
                }
                other => panic!("{field}={value}: expected LoadError::Invalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_burst_with_no_rate_on_the_key_is_refused() {
        let raw = r#"{"units": [{"id": "agents"}],
            "keys": [{"key_id": "k1", "unit": "agents",
            "agents": ["agent://acme.example/a"], "burst": 5}]}"#;
        match IdentityMap::parse(raw) {
            Err(LoadError::Invalid(msg)) => {
                assert!(msg.contains("k1") && msg.contains("burst"), "{msg}")
            }
            other => panic!("expected LoadError::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn a_shared_key_still_resolves_every_agent_it_names() {
        let raw = SHARED_AGENTS_KEY.replacen(
            r#""unit": "agents","#,
            r#""unit": "agents", "shared": true,"#,
            1,
        );
        let map = IdentityMap::parse(&raw).expect("an explicit opt-in loads");
        for agent in [
            "agent://acme.example/agents/r3-normal",
            "agent://acme.example/agents/r3-spender",
        ] {
            assert_eq!(map.resolve("agents", agent).mismatch, None, "{agent}");
        }
        assert_eq!(
            map.resolve("agents", "agent://acme.example/genaryx/felyx")
                .mismatch
                .map(|m| m.reason),
            Some("agent_id_not_allowed")
        );
    }

    #[test]
    fn a_key_bound_to_one_agent_cannot_speak_as_another() {
        // The spend of one agent under another agent's identity, refused by
        // the binding the map now requires: the key names its agent exactly.
        let raw = r#"{"units": [{"id": "agents"}],
            "keys": [{"key_id": "r3-spender", "unit": "agents",
                      "agents": ["agent://acme.example/agents/r3-spender"]}]}"#;
        let map = IdentityMap::parse(raw).expect("one literal agent needs no opt-in");
        assert_eq!(
            map.resolve("r3-spender", "agent://acme.example/agents/r3-spender")
                .mismatch,
            None
        );
        for other in [
            "agent://acme.example/agents/r3-normal",
            "agent://acme.example/agents/r3-spender2",
            "agent://acme.example/agents/",
        ] {
            assert_eq!(
                map.resolve("r3-spender", other).mismatch.map(|m| m.reason),
                Some("agent_id_not_allowed"),
                "{other}"
            );
        }
    }

    #[test]
    fn startup_warnings_name_each_shared_key_and_a_strict_mode_that_does_not_refuse() {
        let shared = IdentityMap::parse(&SHARED_AGENTS_KEY.replacen(
            r#""unit": "agents","#,
            r#""unit": "agents", "shared": true,"#,
            1,
        ))
        .expect("loads");
        let w = shared.startup_warnings(StrictMode::Enforce);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("`agents`") && w[0].contains("is shared"),
            "{w:?}"
        );

        let one = IdentityMap::parse(
            r#"{"units": [{"id": "u"}],
                "keys": [{"key_id": "k1", "unit": "u", "agents": ["agent://a/one"]}]}"#,
        )
        .expect("loads");
        assert!(one.startup_warnings(StrictMode::Enforce).is_empty());
        for (mode, fate) in [
            (StrictMode::Off, "ignored"),
            (StrictMode::Warn, "reported and let through"),
        ] {
            let w = one.startup_warnings(mode);
            assert_eq!(w.len(), 1, "{mode:?}: {w:?}");
            assert!(
                w[0].contains(mode.as_wire_str()) && w[0].contains(fate),
                "{mode:?}: {w:?}"
            );
        }
        assert!(IdentityMap::default()
            .startup_warnings(StrictMode::Off)
            .is_empty());
    }
}
