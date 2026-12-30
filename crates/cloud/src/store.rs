//! In-memory aggregation store: the per-organization fleet view built from the
//! call telemetry many gateways push in. A faithful port of the original Go
//! control plane's `store.go` (in-memory parts). Durable JSON snapshotting
//! (`Load`/`Save`/autosave) was added in a follow-up, PR A3.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::RwLock;

use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokenfuse_core::agent_event::{EventType, Exporter as EventExporter};
use tokenfuse_core::audit::{self, AuditEntry};
use tokenfuse_core::outcomes::is_cost_only_decision;
use tokio::sync::broadcast;
use utoipa::ToSchema;

use crate::devices::{self, Device, Pairing};
use crate::keys::digest;

/// Anti-replay nonce ring size, per device (docs/14 §4.2).
const NONCE_CAP: usize = 4096;

/// How many recent samples to keep per org for the burn-rate series (in-memory,
/// not persisted — historical analytics live in the gateway's Parquet sink).
const SERIES_CAP: usize = 100_000;

/// Hard cap on the number of buckets [`Store::series`] will ever allocate,
/// regardless of the requested `window`/`step`. Without this, any
/// authenticated viewer (`/v1/series` only requires `FleetReads`, so a viewer
/// key on a Paid org qualifies) could request e.g. `window=2592000s&step=1ms`
/// and force a ~80GB `Vec` allocation, crashing the shared process for every
/// org. Enforced here — not just in the HTTP query parsing — so the store is
/// safe regardless of what calls it.
const MAX_SERIES_BUCKETS: usize = 10_000;

/// Whether a call record represents a blocked decision (as opposed to a
/// settled call: `allow`/`cache_hit`). Blocked records are still stored and
/// counted, but their `cost_microusd` — an avoided-spend estimate, or 0 for
/// security blocks — must never be summed into real spend (see `ingest`).
fn is_blocked(decision: &str) -> bool {
    !matches!(decision, "allow" | "cache_hit") && !is_cost_only_decision(decision)
}

/// True for wire `decision` values ingest evidence is trusted for: the two
/// non-blocking outcomes (`"allow"`, `"cache_hit"`) plus every
/// `tokenfuse_core::BreakerReason::as_wire_str()` value, all nine
/// (`budget_exceeded`, `policy_violation`, `loop_detected`, `killed`,
/// `wasm_policy`, `taint_blocked`, `dlp_blocked`, `unit_budget_exceeded`,
/// `identity_mismatch`; see `crates/core/src/breaker.rs`).
///
/// Invariant 83: it held only the first seven until 2026-10-08, long after
/// the identity-map pair joined `BreakerReason`, so `/v1/compliance` never
/// counted a refusal for identity or a unit's cap, and the stall detector read
/// such a refusal as a run still going. The test that keeps it honest now reads the
/// reasons from the published contract (`contracts/tokenfuse-constants.json`)
/// instead of a second hand-typed copy.
///
/// `/v1/ingest` requires an ADMIN org credential, because it is a write. The
/// plane still has no gateway-specific credential, so it cannot tell the real
/// gateway from any other holder of an admin key. That means the
/// `decision` string in a record is untrusted input from whichever principal
/// is calling, not necessarily the gateway's own guard firing. Without this
/// allow-list, that caller could POST a fabricated `decision` (e.g.
/// `"pwned"`) to inflate/pollute `/v1/compliance`'s `decision_counts` or, were
/// a detector ever loosened to match on an arbitrary string, forge an
/// incident. An unrecognized decision still updates the run's `calls` (and,
/// via the existing `is_blocked` gate, is treated as non-spend) so a gateway
/// shipping a not-yet-adopted decision kind doesn't silently lose accounting
/// — it just never becomes compliance/incident evidence until this list is
/// extended for it. This also bounds `decision_counts` to 11 keys per org.
///
/// Hardcoded rather than iterating the enum (Rust has no built-in enum
/// iteration); see `known_decisions_cover_every_breaker_reason` below for the
/// test that holds this list equal, both ways, to the Breaker reasons the
/// gateway publishes.
/// The one decision that means a call was refused because the money ran out.
///
/// Named separately from [`tokenfuse_core::savings::BUDGET_PROTECTION_REASONS`]
/// because the two answer different questions and were conflated once. That set
/// answers "did this block avoid spend", and all five members do. This constant
/// answers "was this run stopped by its BUDGET", and only one does. An incident
/// that says a budget is exhausted has to be triggered by the second question:
/// the first will happily raise it for a run that never had a budget.
const BUDGET_BLOCK_DECISION: &str = "budget_exceeded";

const KNOWN_DECISIONS: [&str; 14] = [
    "allow",
    "cache_hit",
    "budget_exceeded",
    "policy_violation",
    "loop_detected",
    "killed",
    "wasm_policy",
    "taint_blocked",
    "dlp_blocked",
    "unit_budget_exceeded",
    "identity_mismatch",
    "guardrail",
    "guardrail_intervened",
    "guardrail_estimated",
];

fn is_known_decision(decision: &str) -> bool {
    KNOWN_DECISIONS.contains(&decision)
}

/// The decision a call refused for identity carries: the credential presented
/// may not speak as the agent id the caller claimed
/// (`BreakerReason::IdentityMismatch`, docs/20).
const IDENTITY_REFUSAL: &str = "identity_mismatch";

/// The prefix a credential's bucket carries where an agent id would go, the
/// same `key:` the gateway's FOCUS export writes into `ResourceId` for the
/// same rows (`crates/gateway/src/focusexport.rs::KEY_RESOURCE_PREFIX`,
/// invariant 81). It keeps a key named like an agent out of that agent's
/// figures.
const KEY_BUCKET_PREFIX: &str = "key:";

/// Who a record is filed under where the Cloud folds by agent: `RunAgg`'s
/// `agent_id` (so `/v1/agents`, `/v1/runs`), and the per-day fold behind
/// `/v1/spend`.
///
/// Invariant 84, the Cloud side of invariant 81. `agent_id` is the
/// `x-fuse-agent-id` header, which the caller writes, and on every record but
/// one kind it is all there is. A record refused for identity is the
/// exception: the gateway refused it because the credential may not speak as
/// that agent, so the header names somebody who did not make the call. Such a
/// record is filed under the credential that did, `key:<key_id>`, and under
/// nobody (`""`) when client keys are off and the record carries no key.
/// The claimed id stays in the gateway's trace and its `identity_mismatch`
/// agent event.
fn filed_under(r: &CallRecord) -> String {
    if r.decision == IDENTITY_REFUSAL {
        if r.key_id.is_empty() {
            String::new()
        } else {
            format!("{KEY_BUCKET_PREFIX}{}", r.key_id)
        }
    } else {
        r.agent_id.clone()
    }
}

/// Whether an id in an agent column is a credential's bucket rather than an
/// agent (see [`filed_under`]). A credential is not an agent: it is never
/// counted as one of an owner's agents and never named as the subject of an
/// agent event.
fn is_credential_bucket(id: &str) -> bool {
    id.starts_with(KEY_BUCKET_PREFIX)
}

/// One settled call, pushed by a gateway's `CloudSink`. The wire shape matches
/// `crates/gateway/src/sink.rs::CallRecord` (kept in sync by hand, exactly as
/// the Go plane did); a later cleanup can hoist the shared type into
/// `tokenfuse-core` so producer and consumer derive it from one definition.
#[derive(Debug, Clone, Default, Deserialize, ToSchema)]
pub struct CallRecord {
    #[serde(default)]
    pub ts_millis: i64,
    pub run_id: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub decision: String,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cost_microusd: i64,
    #[serde(default)]
    pub step: u32,
    /// Attribution: which logical agent made the call (P2). Accepted for
    /// forward-compat; aggregation (/v1/agents) lands in a later PR.
    #[serde(default)]
    pub agent_id: String,
    /// Cache-hit savings in microdollars (P2). Accepted for forward-compat;
    /// aggregation (/v1/savings) lands in a later PR.
    #[serde(default)]
    pub saved_microusd: i64,
    /// The run's parent, from `X-Fuse-Parent-Run-Id` (P3, agent-passport).
    /// `""` when the run has no parent. Matches
    /// `crates/gateway/src/sink.rs::CallRecord::parent_run_id` on the wire.
    /// Accepted for forward-compat; no aggregation reads this field yet.
    #[serde(default)]
    pub parent_run_id: String,
    /// Raw, unparsed `X-Fuse-On-Behalf-Of` delegation chain (P3,
    /// agent-passport SPEC.md §5). `""` when unset. Matches
    /// `crates/gateway/src/sink.rs::CallRecord::on_behalf_of` on the wire (a
    /// comma-separated string, not an array). Accepted for forward-compat; no
    /// aggregation reads this field yet.
    #[serde(default)]
    pub on_behalf_of: String,
    /// Opaque outcome tag, from `X-Fuse-Outcome` (P4, unit economics). `""`
    /// when unset. Matches `crates/gateway/src/sink.rs::CallRecord::outcome`
    /// on the wire. Accepted for forward-compat; no aggregation reads this
    /// field yet.
    #[serde(default)]
    pub outcome: String,
    /// The business unit this call's key/agent maps to, resolved server-side
    /// by the gateway's identity map (docs/20-identity-map.md section 4).
    /// `""` when the identity map is off or nothing matched. Matches
    /// `crates/gateway/src/sink.rs::CallRecord::unit` on the wire. Additive:
    /// `#[serde(default)]` so a pre-identity-map gateway that omits the field
    /// still deserializes.
    #[serde(default)]
    pub unit: String,
    /// Tool calls the model emitted in this call's response (I1,
    /// docs/21-tool-runs.md). `None` when the response never parsed (a
    /// blocked call, or an upstream error). Matches
    /// `crates/gateway/src/sink.rs::CallRecord::tool_calls` on the wire.
    /// Additive: `#[serde(default)]` so a pre-I1 gateway that omits the
    /// field still deserializes (and, symmetrically, a NEW gateway's
    /// `tool_calls` key is silently ignored by an OLD control plane that
    /// predates this field - this struct has no `deny_unknown_fields`, and
    /// nothing else in this crate sets it either, so an extra JSON key is
    /// always a non-issue in either direction).
    #[serde(default)]
    pub tool_calls: Option<u32>,
    /// The human accountable for the unit this call was billed to, as the
    /// gateway's identity map names it (`units[].owner`, docs/20 section 2),
    /// resolved server-side at push time (#295). `""` when the identity map
    /// is off, the call resolved to no unit, or the unit names no owner.
    /// Matches the `owner` key `crates/gateway/src/cloudsink.rs::WireRecord`
    /// adds beside every `CallRecord` field on the wire; it is NOT a Parquet
    /// column (`sink.rs::CallRecord` keeps its sixteen, invariant 38's 116
    /// construction sites untouched). Additive: `#[serde(default)]` so a
    /// gateway older than this field still ingests, and an older control
    /// plane ignores the key (no `deny_unknown_fields`). Precedence over the
    /// delegation chain: see the owner fold in [`Store::ingest_at`].
    #[serde(default)]
    pub owner: String,
    /// The client credential the call was made with, resolved by the gateway
    /// from `x-fuse-key` (`crates/gateway/src/sink.rs::CallRecord::key_id`,
    /// a trace column the gateway's `CloudSink` has always flattened onto the
    /// wire, and this plane dropped until invariant 84). `""` when client
    /// keys are off. Read for one purpose: a record refused for identity is
    /// filed under it (see [`filed_under`]). Additive: `#[serde(default)]`
    /// so an older gateway still ingests.
    #[serde(default)]
    pub key_id: String,
    /// The basis the gateway charged this call at, `"known"` (a row in the
    /// price book) or `"fallback"` (the conservative fallback rate), the
    /// same word as the answer's `x-fuse-price` (invariant 79). A wire-only
    /// key the gateway's `CloudSink` puts beside `owner`, never a trace
    /// column; set only on an admitted (`allow`) call, the one kind whose
    /// cost is a charge. Invariant 86. `""`, absent, or any other word: not
    /// reported (a gateway older than this field), counted as such and never
    /// guessed. Additive: `#[serde(default)]`.
    #[serde(default)]
    pub price_basis: String,
    /// The gateway's identity finding on this call (invariant 87,
    /// `crates/gateway/src/sink.rs::CallRecord::identity_reason`): on an
    /// admitted call, the reason `TOKENFUSE_IDENTITY_STRICT=warn` would have
    /// refused it; on a refusal for identity, which check refused it. Absent
    /// on every other call and from an older gateway. Untrusted like every
    /// field here: counted when present, shown only when it is a word of the
    /// gateway's vocabulary ([`IDENTITY_REASONS`]).
    #[serde(default)]
    pub identity_reason: Option<String>,
    /// The PII the gateway's scanner found in the call's prompt and let
    /// through, shadow or mask (invariant 106,
    /// `crates/gateway/src/sink.rs::CallRecord::pii_findings`): `kind=count`
    /// pairs joined by `,`. Absent when nothing was found and from an older
    /// gateway. Untrusted: read only as [`parse_pii_findings`] reads it.
    #[serde(default)]
    pub pii_findings: Option<String>,
}

/// Invariant 106: a gateway's `pii_findings` read as `(kind, count)` pairs,
/// keeping only what has the scanner's shape: a kind `pii_` followed by 1 to
/// 24 lowercase letters or `_`, a count from 1 to 100 000. Anything else is
/// dropped, never shown; at most 16 pairs are read from one record.
pub fn parse_pii_findings(raw: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for pair in raw.split(',').take(16) {
        let Some((kind, count)) = pair.split_once('=') else {
            continue;
        };
        let suffix = kind.strip_prefix("pii_").unwrap_or("");
        let shaped = !suffix.is_empty()
            && suffix.len() <= 24
            && suffix.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        let Ok(n) = count.parse::<u64>() else {
            continue;
        };
        if shaped && (1..=100_000).contains(&n) && !out.iter().any(|(k, _)| k == kind) {
            out.push((kind.to_string(), n));
        }
    }
    out
}

/// The reasons the gateway's identity check gives (`identitymap.rs` and the
/// proven-chain check in `proxy.rs`), the only strings the Cloud shows as a
/// run's identity reason (invariant 87).
const IDENTITY_REASONS: [&str; 5] = [
    "agent_id_missing",
    "agent_id_not_allowed",
    "unit_chosen_by_agent_id",
    "key_has_no_unit_binding",
    "agent_id_contradicts_proven_chain",
];

/// One `/v1/run-spend` row (invariant 75): what a site's gateway needs to
/// seed a run's spend after a restart, and nothing else from [`RunAgg`].
/// The field names are the three `cloudsink::RunSpendRow` already reads off
/// `/v1/runs`, so one parser serves both routes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RunSpend {
    pub run_id: String,
    pub spent_microusd: i64,
    pub killed: bool,
}

/// Invariant 111: count one admitted call of `model` on the run, bounded at
/// [`MAX_RUN_MODELS`] ids plus the [`OTHER_FALLBACK_MODELS`] bucket, sorted
/// by id with the bucket last.
fn fold_run_model(agg: &mut RunAgg, model: &str, cost_microusd: i64, calls: u64) {
    let known = agg.models.iter().any(|m| m.model == model);
    let distinct = agg
        .models
        .iter()
        .filter(|m| m.model != OTHER_FALLBACK_MODELS)
        .count();
    let key = if known || distinct < MAX_RUN_MODELS {
        model
    } else {
        OTHER_FALLBACK_MODELS
    };
    match agg.models.iter_mut().find(|m| m.model == key) {
        Some(m) => {
            m.calls += calls;
            m.spent_microusd = m.spent_microusd.saturating_add(cost_microusd);
        }
        None => {
            agg.models.push(RunModel {
                model: key.to_string(),
                calls,
                spent_microusd: cost_microusd,
            });
            agg.models.sort_by(|a, b| {
                (a.model == OTHER_FALLBACK_MODELS, &a.model)
                    .cmp(&(b.model == OTHER_FALLBACK_MODELS, &b.model))
            });
        }
    }
}

/// The aggregated state of one run within an organization.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct RunAgg {
    pub run_id: String,
    pub model: String,
    /// Which logical agent this run is attributed to (P2). Empty when the
    /// gateway didn't tag the calls — folded into the "unattributed" bucket by
    /// [`Store::agents`]. `serde(default)` so pre-P2 snapshots still load.
    #[serde(default)]
    pub agent_id: String,
    /// Which business unit this run's key/agent maps to
    /// (docs/20-identity-map.md section 4). `""` when the identity map is off
    /// or nothing matched - folded into the literal `"unassigned"` bucket by
    /// [`Store::units`] (deliberately NOT kept as its own `""` bucket the way
    /// `agent_id`'s unattributed runs are: docs/20 section 3 requires
    /// unmapped spend to stay a VISIBLE bucket, never silently dropped, and a
    /// literal id reads better than a blank one). `serde(default)` so
    /// pre-identity-map snapshots still load.
    #[serde(default)]
    pub unit: String,
    /// The human this run is answerable to: the unit's configured owner when
    /// the gateway's identity map names one (`CallRecord::owner`, #295), else
    /// the root `user://` principal of the delegation chain the gateway
    /// forwarded (P3, agent-passport SPEC §5). `""` when the chain named no
    /// human, which is the ordinary case
    /// for a run nobody delegated - folded into the literal `"unassigned"`
    /// bucket by [`Store::owners`], never dropped, for the same reason
    /// `unit` is (docs/20 section 3: unattributed spend stays VISIBLE).
    ///
    /// Derived at ingest rather than stored raw, because the raw
    /// `on_behalf_of` is a whole chain and an aggregation keyed on it would
    /// bucket `alice -> planner` apart from `alice -> researcher`, which are
    /// the same person's spend.
    ///
    /// `serde(default)` so pre-owner-fold snapshots still load.
    #[serde(default)]
    pub owner: String,
    /// The site (gateway) this run's calls were pushed as: the pushing key's
    /// bound site (invariant 65, `keys.rs`'s 4th key-spec segment), never
    /// anything from the record itself. `""` when no call on this run was
    /// pushed by a site-bound key, which is every run from a deployment with
    /// no site-scoped keys - folds into the literal `"unassigned"` bucket
    /// nowhere; unlike `unit`/`owner` there is no per-run read that needs
    /// that bucket, only [`Store::gateways`]'s own per-site accumulator
    /// (`Inner::gateways`), which is keyed independently at ingest time.
    /// "Last non-empty wins" across this run's calls, the same rule `unit`
    /// and `owner` use. `serde(default)` so pre-invariant-65 snapshots still
    /// load.
    #[serde(default)]
    pub site: String,
    pub spent_microusd: i64,
    pub calls: u64,
    pub cache_hits: u64,
    pub steps: u32,
    #[serde(rename = "last_seen_millis")]
    pub last_seen: i64,
    pub killed: bool,
    /// Sum of `tool_calls` across this run's calls (I1, docs/21-tool-runs.md);
    /// a record with `tool_calls: None` contributes 0 - not itself trusted
    /// as an observation, but never blocking the sum. `#[serde(default)]` so
    /// pre-I1 snapshots still load.
    #[serde(default)]
    pub tool_calls: u64,
    /// Calls the gateway refused on this run, by a reason the Cloud trusts
    /// (invariant 83). Invariant 86: the dashboard showed a run whose every
    /// call was refused as "live", with nothing spent; this and
    /// `last_decision` are what let it say refused instead. `serde(default)`
    /// so an older snapshot loads with zero.
    #[serde(default)]
    pub blocked: u64,
    /// The decision of this run's latest call by its own timestamp, `allow`,
    /// `cache_hit` or a Breaker reason; a record pushed late never replaces
    /// a later call's decision, and a decision the Cloud does not trust is
    /// never shown here. `""` until a trusted decision is seen.
    #[serde(default)]
    pub last_decision: String,
    /// The timestamp `last_decision` was taken at.
    #[serde(default)]
    pub last_decision_millis: i64,
    /// Admitted calls the gateway charged at the fallback rate (no row for
    /// the model id), invariant 86.
    #[serde(default)]
    pub fallback_calls: u64,
    /// Admitted calls whose gateway named no price basis (one older than
    /// v1.8.0, which may well have charged them at the fallback: before
    /// v1.7.0 the book had no row for most current model ids).
    #[serde(default)]
    pub basis_unreported_calls: u64,
    /// Admitted calls the gateway forwarded although its identity check
    /// would have refused them (`TOKENFUSE_IDENTITY_STRICT=warn`), invariant
    /// 87. Such a call is spent and filed under the agent id it claimed, as
    /// the gateway's own trace and export file it; this count is what tells
    /// it from an honest call.
    #[serde(default)]
    pub identity_warned: u64,
    /// The identity reason of the most recent such record pushed, warned or
    /// refused, when it is a word of the gateway's vocabulary; `""` otherwise.
    #[serde(default)]
    pub last_identity_reason: String,
    /// Admitted calls whose prompt held PII the gateway let through, shadow
    /// or mask (invariant 106).
    #[serde(default)]
    pub pii_calls: u64,

    /// Every model this run's admitted calls named, with their calls and
    /// spend (invariant 111), sorted by model id; at most [`MAX_RUN_MODELS`]
    /// ids, the rest counted under [`OTHER_FALLBACK_MODELS`], never dropped.
    /// `model` above is only the latest call's.
    #[serde(default)]
    pub models: Vec<RunModel>,
    /// How many times an admitted call named a different model from the
    /// admitted call before it in time (invariant 111). A record older than
    /// the newest admitted call already folded joins `models` but cannot
    /// change this count, so a run pushed in order (one gateway) is exact and
    /// one pushed out of order by two is a floor.
    #[serde(default)]
    pub model_switches: u64,
    /// The timestamp `model` was taken at: the latest call by its own time
    /// names the run's model, never the latest to arrive.
    #[serde(default)]
    pub model_millis: i64,
    /// The model and time of the newest admitted call folded so far, which
    /// `model_switches` compares the next one against.
    #[serde(default)]
    pub last_admitted_model: String,
    #[serde(default)]
    pub last_admitted_millis: i64,
    /// A gateway refused a call on this run because the run is killed there
    /// (invariant 111): a kill made on one gateway's own admin route, which
    /// the Cloud otherwise never hears of. `killed` reads true when this is
    /// set or the Cloud's own kill list names the run; this never adds the run
    /// to that list, which only an admin's kill does.
    #[serde(default)]
    pub killed_by_gateway: bool,
}

/// One model a run used: its admitted calls and their spend (invariant 111).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct RunModel {
    pub model: String,
    pub calls: u64,
    pub spent_microusd: i64,
}

/// How many distinct model ids one run's `models` keeps (invariant 111).
pub const MAX_RUN_MODELS: usize = 16;

/// One model id and how many admitted calls were charged at the fallback
/// rate for it (invariant 86).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ModelCalls {
    /// The model id as the gateway recorded it, or [`OTHER_FALLBACK_MODELS`]
    /// for the ids past the per-org bound.
    pub model: String,
    pub calls: u64,
}

/// How many distinct model ids the per-org fallback fold keeps. Model ids
/// are caller-chosen, so the fold is bounded; past it, calls are counted
/// under [`OTHER_FALLBACK_MODELS`], never dropped.
const MAX_FALLBACK_MODEL_KEYS: usize = 256;

/// The bucket for fallback-priced calls past [`MAX_FALLBACK_MODEL_KEYS`].
pub const OTHER_FALLBACK_MODELS: &str = "(other models)";

/// Org-wide totals. `calls`/`spent_microusd` are exact across the org's
/// entire ingest history; `runs` is the currently-retained distinct run
/// count, bounded by `MAX_RUNS_PER_ORG` — see `Store::summary`.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct Summary {
    pub runs: u64,
    pub calls: u64,
    pub spent_microusd: i64,
    /// Org-wide sum of `tool_calls` across its full ingest history (I1,
    /// docs/21-tool-runs.md), mirroring `calls`/`spent_microusd` above -
    /// exact, unaffected by `MAX_RUNS_PER_ORG` eviction.
    pub tool_calls: u64,
    /// Admitted calls charged at the fallback rate across the org's whole
    /// ingest history (invariant 86), exact like `calls`.
    pub fallback_calls: u64,
    /// Admitted calls whose gateway named no price basis, exact.
    pub basis_unreported_calls: u64,
    /// `fallback_calls` per model id, most calls first, then by id; bounded
    /// at 256 ids plus the `(other models)` bucket.
    pub fallback_models: Vec<ModelCalls>,
    /// Admitted calls forwarded under identity warn mode (invariant 87),
    /// exact over the org's whole ingest history.
    pub identity_warned_calls: u64,
    /// Admitted calls whose prompt held PII the gateway let through
    /// (invariant 106), exact.
    pub pii_calls: u64,
    /// `pii_calls` per kind, most calls first, then by kind; bounded at 64
    /// kinds plus `(other kinds)`.
    pub pii_kinds: Vec<KindCalls>,
}

/// One PII kind and how many admitted calls carried it (invariant 106).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct KindCalls {
    pub kind: String,
    pub calls: u64,
}

/// How many distinct PII kinds the per-org fold keeps; past it, calls are
/// counted under [`OTHER_PII_KINDS`].
const MAX_PII_KINDS: usize = 64;

/// The bucket for PII kinds past [`MAX_PII_KINDS`].
pub const OTHER_PII_KINDS: &str = "(other kinds)";

/// Per-agent spend rollup (P2), folded from an org's [`RunAgg`]s by `agent_id`.
/// The empty-string `agent_id` is kept as an explicit "unattributed" bucket.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct AgentAgg {
    /// The agent this bucket rolls up; `""` for unattributed runs, and
    /// `key:<key_id>` for runs refused for identity, filed under the
    /// credential that made them rather than the agent id they claimed
    /// (invariant 84).
    pub agent_id: String,
    /// Real spend (blocked/avoided-spend rows already excluded upstream).
    pub spent_microusd: i64,
    pub calls: u64,
    /// Distinct runs attributed to this agent.
    pub runs: u64,
    #[serde(rename = "last_seen_millis")]
    pub last_seen: i64,
    /// Sum of `tool_calls` across this agent's runs (I1, docs/21-tool-runs.md),
    /// folded the same way as `spent_microusd` above.
    pub tool_calls: u64,
}

/// Per-unit spend rollup (docs/20-identity-map.md section 4), folded from an
/// org's [`RunAgg`]s by `unit` - the same fold-by-attribution shape as
/// [`AgentAgg`]/`agent_id`, with one deliberate difference: an empty `unit`
/// is folded into the literal bucket `"unassigned"` (see [`Store::units`]),
/// never kept as its own `""` key. docs/20 section 3 requires unmapped spend
/// to stay a VISIBLE bucket, never silently dropped.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct UnitAgg {
    /// The unit this bucket rolls up; the literal `"unassigned"` for runs
    /// with no resolved unit (see the struct doc - never `""`).
    pub unit: String,
    /// Real spend (blocked/avoided-spend rows already excluded upstream).
    pub spent_microusd: i64,
    pub calls: u64,
    /// Distinct runs attributed to this unit.
    pub runs: u64,
    #[serde(rename = "last_seen_millis")]
    pub last_seen: i64,
    /// Sum of `tool_calls` across this unit's runs (I1, docs/21-tool-runs.md),
    /// folded the same way as `spent_microusd` above.
    pub tool_calls: u64,
    /// The UTC `YYYY-MM` window (see [`month_key`]) the `month_*` fields
    /// cover - always the CURRENT month at read time. An accumulator last
    /// touched in an earlier month reads as zero here (lazy rollover, the
    /// same rule as the gateway's `unitledger`); the stored counters are
    /// only actually reset by the next ingest.
    pub month: String,
    /// Month-to-date real spend for this unit - the honest counterpart to
    /// the monthly caps in `/v1/unit-budgets`, which the gateway's
    /// `unitledger` enforces over the UTC calendar month (docs/20 section
    /// 3). Two deliberate differences from the all-time `spent_microusd`
    /// above: (1) it is an exact per-record fold like [`OrgTotals`], NOT
    /// subject to `MAX_RUNS_PER_ORG` eviction of the run map; (2)
    /// attribution is the record's unit AT INGEST TIME ("unassigned" when
    /// unresolved), matching how the gateway accounted the call - it is
    /// never re-attributed when a later record names the run's unit the way
    /// the [`RunAgg`] fold's last-non-empty-wins rule is. Zero right after
    /// a plane upgrade mid-month: there is no per-month history in old
    /// snapshots to backfill from, so the counter starts at the upgrade
    /// (an under-count for that first partial month, stated plainly rather
    /// than passing all-time spend off as a month).
    pub month_spent_microusd: i64,
    /// Month-to-date call count (every record, blocked included - a block
    /// is a guard firing; only its avoided SPEND is excluded above).
    pub month_calls: u64,
}

/// The human at the root of a delegation chain, or `None` when it names none.
///
/// The wire form is `X-Fuse-On-Behalf-Of`: a comma-separated chain, ROOT FIRST
/// (agent-passport SPEC §5), e.g. `user://acme/alice,agent://acme/planner`.
/// The person is the first `user://` element. Scanning for it rather than
/// taking element zero is deliberate: a chain that begins with an agent is
/// well-formed (an agent acting on its own), and index-zero logic would then
/// attribute that run to an agent id in a column of people.
///
/// Only the FIRST `user://` counts. A chain naming two humans is a delegation
/// from one person to another, and the spend answers to the one who started
/// it, which is the root.
fn owner_of_chain(on_behalf_of: &str) -> Option<String> {
    on_behalf_of
        .split(',')
        .map(str::trim)
        .find(|part| part.starts_with("user://"))
        .filter(|part| part.len() > "user://".len())
        .map(String::from)
}

/// Per-owner spend rollup: the same fold as [`AgentAgg`], keyed on the human
/// the run was answerable to.
///
/// Deliberately shaped on [`AgentAgg`] and not on [`UnitAgg`], and the missing
/// half is the point. `UnitAgg` carries month-to-date columns because unit
/// budgets are enforced over the UTC calendar month by the gateway's
/// `unitledger`, so a month figure there mirrors something that actually gates
/// traffic. Nothing anywhere budgets a PERSON. A `month_spent_microusd` here
/// would be a number with no enforcement behind it, and this repository's
/// invariant 4 is precisely about not shipping those.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct OwnerAgg {
    /// The human, as a `user://` principal; the literal `"unassigned"` for
    /// runs whose chain named none (see the struct doc - never `""`).
    pub owner: String,
    /// Real spend (blocked/avoided-spend rows already excluded upstream).
    pub spent_microusd: i64,
    pub calls: u64,
    /// Distinct runs attributed to this person.
    pub runs: u64,
    /// Distinct agents that ran on this person's behalf, which is the number
    /// an operator actually asks for first: "how much of the fleet is this
    /// one human running".
    pub agents: u64,
    #[serde(rename = "last_seen_millis")]
    pub last_seen: i64,
    /// Sum of `tool_calls` across this person's runs (I1,
    /// docs/21-tool-runs.md), folded the same way as `spent_microusd`.
    pub tool_calls: u64,
}

/// Per-site (gateway) ingest rollup (invariant 65): which site pushed, how
/// much, and when this plane last heard from it.
///
/// Unlike [`UnitAgg`]/[`OwnerAgg`], this is not folded from [`RunAgg`] at read
/// time - [`Inner::gateways`] already keeps the exact per-push accumulator
/// ([`GatewayAcc`]), so there is nothing to re-derive and no eviction caveat:
/// a site's totals here are exact for the store's whole retained history.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct GatewayAgg {
    /// The site name from the pushing key's spec (`keys.rs`), or the literal
    /// `"unnamed"` for a key bound to no site (never `""` - see the struct
    /// doc).
    pub site: String,
    pub spent_microusd: i64,
    pub calls: u64,
    pub tool_calls: u64,
    /// Ingest calls this site has made, one per `/v1/ingest` POST including
    /// an empty batch (a heartbeat).
    pub pushes: u64,
    pub first_push_millis: i64,
    /// When this plane last HEARD from the site - its own clock, set at
    /// ingest time. The figure "has this site gone silent" reads.
    pub last_push_millis: i64,
    /// The newest call timestamp the site has ever reported. Descriptive
    /// only, from the pushed records themselves - never used to judge
    /// liveness (a gateway's own clock is not trusted for that).
    pub last_record_millis: i64,
}

/// Milliseconds per UTC day (for [`month_key`]).
const DAY_MILLIS: i64 = 86_400_000;

/// The UTC `YYYY-MM` window key for an epoch-milliseconds timestamp.
///
/// A verbatim twin of `crates/gateway/src/unitledger.rs::month_key`
/// (civil-from-days conversion, Howard Hinnant's algorithm). `cloud` and
/// `gateway` are sibling crates, and the only shared home would be
/// `tokenfuse-core`, which this small window helper deliberately stays out
/// of (repo invariant: core stays scope- and dependency-minimal). The
/// `month_key_matches_unitledger_vectors` test pins the two to identical
/// outputs; docs/20 fixes the semantics both implement (Q2: the unit budget
/// window is the UTC calendar month).
pub(crate) fn month_key(ts_millis: i64) -> String {
    let days = ts_millis.div_euclid(DAY_MILLIS);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}")
}

/// One unit's month-to-date accumulator (the Cloud's durable mirror of the
/// gateway `unitledger` window - docs/20 section 3 points here for the
/// cross-fleet VIEW of unit spend). Folded per-record in [`Store::ingest`]
/// and persisted in the snapshot; rolls over lazily when an ingest observes
/// a new UTC month, exactly like the gateway ledger.
///
/// The window is keyed by the PLANE's clock (`ingest_at`'s `now_ms`), not
/// the record's own `ts_millis`: a record is untrusted input, so a forged
/// timestamp must not be able to reset (or ping-pong) a month window and
/// hide spend. The cost is that attribution around a month boundary can
/// drift from the gateway's call-time window by the telemetry batching
/// delay - seconds, and only for calls in flight exactly at the boundary.
/// One site's (gateway's) ingest accumulator, keyed by site name (or the
/// literal `"unnamed"`) in [`Inner::gateways`] (invariant 65). Exact, unlike
/// [`UnitAgg`]/[`OwnerAgg`]: nothing here is folded from [`RunAgg`], so
/// nothing here is subject to `MAX_RUNS_PER_ORG` eviction.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct GatewayAcc {
    /// Real spend (blocked/avoided-spend rows excluded, the same gate as
    /// every other spend fold - `is_blocked`).
    spent_microusd: i64,
    calls: u64,
    tool_calls: u64,
    /// Server time (`ingest_at_from`'s own `now_ms`) of this bucket's first
    /// push.
    first_push_millis: i64,
    /// Server time of this bucket's most recent push - what "is this site
    /// alive" reads (invariant 65: a gateway's own clock is not trusted for
    /// that, unlike `last_record_millis` below).
    last_push_millis: i64,
    /// The latest `ts_millis` among records this site has ever pushed.
    /// Descriptive only - it comes from the batch, not the plane's clock, so
    /// it is never used to decide whether a site has gone silent.
    last_record_millis: i64,
    /// Ingest calls this site has made, one per `/v1/ingest` POST including
    /// an empty batch (a heartbeat, invariant 65).
    pushes: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct UnitMonthAcc {
    /// UTC `YYYY-MM` this accumulator covers (see [`month_key`]).
    window: String,
    /// Real spend this month (blocked/avoided-spend rows excluded, the same
    /// gate as every other spend fold).
    spent_microusd: i64,
    /// Calls this month, blocked included (a block is a guard firing).
    calls: u64,
}

/// One UTC day of one agent's spend, the bucket a per-period question is
/// actually answerable from.
///
/// # WHY THIS EXISTS WHEN `RunAgg` ALREADY HOLDS SPEND
///
/// `RunAgg` folds per RUN over that run's whole life, so no filter on it can
/// answer "what did this cost last week". The console tried: it narrowed runs
/// by last activity and summed their lifetime totals, and the demo showed a day
/// at $8,151 next to a week at $15,024. That was spotted at once as impossible,
/// and it was: a day at $8,151 is $57,000 a week.
///
/// A per-period number needs a per-period fold. This is it.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
struct DaySpend {
    /// Real spend (blocked rows excluded, the same gate every other spend fold
    /// applies).
    spent_microusd: i64,
    /// Calls, blocked included: a block is a guard firing, and hiding it would
    /// make a well-defended day look idle.
    calls: u64,
    blocked: u64,
}

/// How many UTC days of per-agent spend to keep.
///
/// A year plus five weeks, so the console's widest window (1y) is answerable
/// with slack rather than exactly. Beyond it days are dropped on ingest.
const SPEND_DAYS_RETAINED: i64 = 400;

/// Hard cap on distinct agents recorded per day, per org.
///
/// Overflow folds into the empty-string bucket rather than evicting, the same
/// rule [`MAX_UNIT_MONTH_KEYS`] applies: an estate that suddenly emits ten
/// thousand agent ids loses the per-agent split for that day and never loses
/// the total.
const MAX_SPEND_AGENTS_PER_DAY: usize = 4_096;

/// One agent's spend over a requested period.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct AgentWindowSpend {
    /// The empty string is the overflow bucket and the calls that named no
    /// agent, never a real agent. `key:<key_id>` is a credential's calls
    /// refused for identity, never the agent id they claimed (invariant 84).
    pub agent_id: String,
    pub spent_microusd: i64,
    pub calls: u64,
    pub blocked: u64,
}

/// What `/v1/spend` answers, and what it can honestly claim to cover.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct WindowSpend {
    /// Days the caller asked for.
    pub days_requested: i64,
    /// Days this store actually holds inside that request.
    ///
    /// The load-bearing field. A box up for three days cannot answer thirty,
    /// and returning a smaller number without saying so is how "we spent very
    /// little last month" gets read off a box that was only switched on last
    /// week.
    pub days_covered: i64,
    /// UTC day index (epoch millis / 86_400_000) of the oldest day counted, or
    /// `None` when nothing was counted at all.
    pub from_day: Option<i64>,
    pub spent_microusd: i64,
    pub calls: u64,
    pub blocked: u64,
    /// Highest spend first.
    pub agents: Vec<AgentWindowSpend>,
}

/// Per-org FinOps savings summary (P2). `total_saved_microusd` is the marketing
/// headline: budget-protection blocked spend plus semantic-cache savings plus
/// model-router savings.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct SavingsSummary {
    /// Avoided spend from budget-protection blocks (runaway spend stopped).
    pub blocked_spend_microusd: i64,
    /// Dollars served for free by the semantic cache.
    pub cache_saved_microusd: i64,
    /// Dollars avoided by the model router routing a call to a cheaper model
    /// than the one requested. A distinct dimension from `cache_saved_microusd`
    /// even though both ride the same wire `saved_microusd` column: a cache
    /// hit and a router-routed call are mutually exclusive outcomes for one
    /// call (see the fold in `ingest_at`).
    pub router_saved_microusd: i64,
    /// Distinct runs stopped by at least one budget-protection block.
    pub budget_breaks: u64,
    /// `blocked_spend_microusd + cache_saved_microusd + router_saved_microusd`.
    pub total_saved_microusd: i64,
}

/// The live FinOps savings accumulator for one org, folded incrementally in
/// [`Store::ingest`] (the control plane is a live rollup, not a Parquet reader).
/// Persisted in the snapshot so totals survive a restart.
///
/// `breaks` is a BOUNDED dedup structure (capped at [`MAX_BREAK_KEYS`], LRU
/// evicted — see `ingest_at`), not an unbounded ledger of every run_id ever
/// blocked: a `run_id` is caller-chosen, so one ingest record per
/// unique `run_id` with a budget-protection decision would otherwise grow this
/// set forever. `budget_breaks` is the durable, MONOTONIC count of distinct
/// breaks observed — it survives `breaks` eviction (a run whose dedup key was
/// evicted and later re-breaks increments this again: a small, bounded
/// over-count, never unbounded memory or an undercount).
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct SavingsAcc {
    blocked_spend_microusd: i64,
    cache_saved_microusd: i64,
    /// Dollars avoided by the model router (see [`SavingsSummary::router_saved_microusd`]).
    /// `#[serde(default)]` so snapshots taken before this field existed load
    /// to `0` rather than failing to deserialize.
    #[serde(default)]
    router_saved_microusd: i64,
    /// Distinct run ids that hit ≥1 budget-protection block AND are still
    /// within [`MAX_BREAK_KEYS`] — bounded, LRU-evicted dedup memory for
    /// `budget_breaks`, not a durable historical record (that's the counter).
    #[serde(default)]
    breaks: HashSet<String>,
    /// Monotonic count of distinct budget-protection breaks ever observed
    /// (see the struct doc). `#[serde(default)]` so pre-fix snapshots (which
    /// only carried `breaks`) load to `0` and are backfilled from
    /// `breaks.len()` in `Store::load` — never silently losing history.
    #[serde(default)]
    budget_breaks: u64,
}

/// Per-org running totals, folded on EVERY ingested record — independent of
/// which [`RunAgg`]s remain in [`Inner::orgs`] after LRU eviction (see
/// [`MAX_RUNS_PER_ORG`]). [`Store::summary`] reads `calls`/`spent_microusd`
/// from here (rather than summing the possibly-evicted run map) so eviction
/// never undercounts an org's totals. Persisted so totals survive a restart;
/// see [`Store::load`]'s backfill for snapshots that predate this field.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct OrgTotals {
    /// Every ingested record increments this by one — mirrors `RunAgg::calls`
    /// summed across ALL runs ever seen for the org, evicted or not.
    calls: u64,
    /// Real spend only (blocked/avoided-spend rows excluded — the same gate
    /// `RunAgg::spent_microusd` uses; see `is_blocked`).
    spent_microusd: i64,
    /// Org-wide sum of `tool_calls` (I1, docs/21-tool-runs.md), unaffected by
    /// `MAX_RUNS_PER_ORG` eviction, mirroring `spent_microusd` above (same
    /// `is_blocked` gate). `#[serde(default)]` so snapshots taken before this
    /// field existed load to `0` rather than failing to deserialize - no
    /// backfill on load, unlike `spent_microusd`/`calls`: there is no prior
    /// per-run source to recompute this dimension from for old snapshots.
    #[serde(default)]
    tool_calls: u64,
    /// Invariant 86, exact like `calls`: admitted calls charged at the
    /// fallback rate, admitted calls with no basis reported, and the first
    /// per model (bounded, see [`MAX_FALLBACK_MODEL_KEYS`]). `serde(default)`
    /// so an older snapshot loads with zeros: there is no earlier record of
    /// the basis to backfill from.
    #[serde(default)]
    fallback_calls: u64,
    #[serde(default)]
    basis_unreported_calls: u64,
    #[serde(default)]
    fallback_models: HashMap<String, u64>,
    /// Invariant 87, exact like `calls`.
    #[serde(default)]
    identity_warned_calls: u64,
    /// Invariant 106, exact like `calls`; per kind bounded at
    /// [`MAX_PII_KINDS`].
    #[serde(default)]
    pii_calls: u64,
    #[serde(default)]
    pii_kinds: HashMap<String, u64>,
}

/// A run that has spent at or above a fraction of its central budget.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Alert {
    pub run_id: String,
    pub spent_microusd: i64,
    pub budget_micros: i64,
    pub fraction: f64,
    pub killed: bool,
}

/// One time bucket of the burn-rate series.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct SeriesBucket {
    /// Bucket start, epoch millis.
    pub t: i64,
    pub cost_microusd: i64,
    pub calls: u64,
    pub blocked: u64,
    /// Sum of `tool_calls` across this bucket's samples (I1,
    /// docs/21-tool-runs.md), summed the same unconditional way
    /// `cost_microusd` above is (see `Sample::tool_calls`'s doc for why the
    /// burn-rate series doesn't gate on `is_blocked` the way real spend does).
    pub tool_calls: u64,
}

/// An aggregated, first-class anomaly for an org (P2 incidents). Repeated or
/// severe detections are folded into one `Incident` keyed by a STABLE
/// [`incident_id`] (`"{kind}:{run_or_agent}"`) so later triggers bump
/// `occurrences`/`last_seen_millis` in place rather than piling up duplicates.
/// Persisted in the snapshot so open incidents — and the push-dedup clock
/// (`last_notified_millis`) — survive a restart.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Incident {
    /// Stable dedup id, `"{kind}:{run_or_agent}"`.
    pub id: String,
    pub org: String,
    /// The run this incident is scoped to, if run-scoped (`spend_spike` is
    /// org-scoped and leaves this `None`).
    pub run_id: Option<String>,
    /// The agent attributed at trip time, when the gateway tagged the run.
    pub agent_id: Option<String>,
    /// Detector kind: `budget_exhausted` | `sustained_loop` | `spend_spike` |
    /// `fanout_explosion` | `budget_threshold` | `run_stalled` (invariant 60,
    /// raised by the sweep rather than by ingest); an external finding
    /// carries its detector's own name (see `record_external_finding`).
    pub kind: String,
    /// Reused from `tokenfuse_core` — rendered as a lowercase string in JSON.
    #[schema(value_type = String, example = "high")]
    pub severity: tokenfuse_core::Severity,
    pub first_seen_millis: i64,
    pub last_seen_millis: i64,
    /// How many times this incident's threshold has tripped.
    pub occurrences: u64,
    pub acknowledged: bool,
    /// Epoch millis of the last push fired for this incident — the SINGLE
    /// source of truth for push dedup (see `push.rs`). `0` until first notified.
    pub last_notified_millis: i64,
    /// Who detected this, when it was not this plane's own detectors. `None`
    /// means TokenFuse itself tripped a threshold on evidence it received;
    /// `Some("idryx")` means another service in the stack asserted a finding
    /// and this plane is carrying it. The distinction is not cosmetic: an
    /// operator deciding to kill a run is entitled to know whether the money
    /// plane measured this or was told it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The detector's own sentence, when it has one. TokenFuse's four
    /// thresholds need no summary because their kind says everything; an
    /// external finding usually carries the only readable explanation there is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// Thresholds for the incident detectors, mirroring the `alert_pct` env
/// precedent. Read from the environment at the composition root (see
/// `main::main`); [`Default`] carries the documented fallbacks.
#[derive(Debug, Clone)]
pub struct IncidentConfig {
    /// `budget_exhausted` trips at ≥ this many budget-protection blocks per run
    /// (`TOKENFUSE_CLOUD_INCIDENT_BUDGET_BLOCKS`).
    pub budget_blocks: u64,
    /// `sustained_loop` trips at ≥ this many `loop_detected` decisions for a run
    /// within `loop_window_ms` (`TOKENFUSE_CLOUD_INCIDENT_LOOP_REPEATS`).
    pub loop_repeats: u64,
    /// Window for the `sustained_loop` repeat count.
    pub loop_window_ms: i64,
    /// The FLOOR under `spend_spike`
    /// (`TOKENFUSE_CLOUD_INCIDENT_SPEND_PER_MIN_USD`, stored as microdollars).
    ///
    /// Until 2026-08-03 this was the whole trigger, which made the name a lie:
    /// an org that steadily burns above the line, entirely normally for them,
    /// raised a "spike" for as long as it kept working. A spike is a CHANGE, so
    /// the detector now compares the last minute against the org's own recent
    /// normal and keeps this value as the floor beneath which no multiple
    /// counts. Without a floor, a rounding error over near-zero spend is an
    /// infinite multiple.
    pub spend_per_min_micros: i64,
    /// How many times its own baseline an org's last minute has to be before
    /// `spend_spike` calls it a spike
    /// (`TOKENFUSE_CLOUD_INCIDENT_SPIKE_MULTIPLE`).
    pub spike_multiple: i64,
    /// How far back `spend_spike` looks for "normal", ending where the
    /// measured minute begins.
    pub spike_baseline_ms: i64,
    /// The FLOOR under `fanout_explosion`: one `agent_id` driving fewer than
    /// this many DISTINCT runs within `fanout_window_ms` is never an explosion,
    /// however far above its own habit it is
    /// (`TOKENFUSE_CLOUD_INCIDENT_FANOUT_RUNS`).
    ///
    /// Until 2026-08-03 this was the whole trigger, and "explosion" was a claim
    /// no predicate supported: an agent whose ordinary job is twenty concurrent
    /// runs tripped it every window, and an agent that normally drives two and
    /// suddenly drove nineteen tripped nothing.
    pub fanout_runs: u64,
    /// How many times its own habit an agent's window has to be before
    /// `fanout_explosion` calls it an explosion
    /// (`TOKENFUSE_CLOUD_INCIDENT_FANOUT_MULTIPLE`).
    pub fanout_multiple: u64,
    /// Window for the `fanout_explosion` distinct-run count.
    pub fanout_window_ms: i64,
    /// `run_stalled` (invariant 60) trips when a run this plane has seen
    /// calling at least twice has made no call for this long AND for longer
    /// than its own longest gap between calls. Minutes on the wire
    /// (`TOKENFUSE_CLOUD_STALL_MINUTES`, default 5), milliseconds here. `0`
    /// turns the detector off: nothing is remembered at ingest and the sweep
    /// raises nothing. Read at the composition root by
    /// [`IncidentConfig::stall_after_ms_from_minutes`], not by `env_u64`,
    /// whose "zero is unset" rule is exactly wrong for a knob whose zero means
    /// off.
    pub stall_after_ms: i64,
    /// `dependency_failed` for a provider (invariant 144) opens once a
    /// provider has failed at least this many calls within
    /// `provider_window_ms` (`TOKENFUSE_CLOUD_INCIDENT_PROVIDER_FAILURES`). One
    /// failure is a bad minute, a handful in a row is a provider that is down
    /// or throttling, and the gateway's per-call events cannot tell the two
    /// apart because each is its own run.
    pub provider_failures: u64,
    /// Window for the `dependency_failed` count, ten minutes like the
    /// `sustained_loop` repeat window. Counted in ten-second buckets, and a
    /// bucket whose start is a whole window old is dropped, so a count never
    /// includes a failure older than the window.
    pub provider_window_ms: i64,
}

impl Default for IncidentConfig {
    fn default() -> Self {
        Self {
            budget_blocks: 3,
            loop_repeats: 3,
            loop_window_ms: 600_000,
            spend_per_min_micros: 5_000_000,
            spike_multiple: 4,
            spike_baseline_ms: 1_800_000,
            fanout_runs: 20,
            fanout_multiple: 4,
            fanout_window_ms: 600_000,
            stall_after_ms: 300_000,
            provider_failures: 3,
            provider_window_ms: 600_000,
        }
    }
}

impl IncidentConfig {
    /// `TOKENFUSE_CLOUD_STALL_MINUTES` as `stall_after_ms`. `None`, empty or
    /// blank is the default; `"0"` is OFF; anything that is not a whole
    /// number of minutes is `Err(raw)` so the caller can say so and fall
    /// back. Saturates rather than wraps: a value past `i64::MAX / 60_000`
    /// minutes becomes `i64::MAX` milliseconds, a threshold no run reaches.
    pub fn stall_after_ms_from_minutes(raw: Option<&str>) -> Result<i64, String> {
        let Some(raw) = raw else {
            return Ok(Self::default().stall_after_ms);
        };
        let s = raw.trim();
        if s.is_empty() {
            return Ok(Self::default().stall_after_ms);
        }
        let minutes: u64 = s.parse().map_err(|_| raw.to_string())?;
        Ok(i64::try_from(minutes)
            .unwrap_or(i64::MAX)
            .saturating_mul(60_000))
    }
}

/// Rolling window used to compute the `spend_spike` burn rate (matches the
/// per-minute framing of `TOKENFUSE_CLOUD_INCIDENT_SPEND_PER_MIN_USD`).
const SPIKE_WINDOW_MS: i64 = 60_000;

/// Cap on each per-(org,key) occurrence tracker deque, so a hot run can't grow
/// the tracker without bound (the incident itself is the durable record).
const INCIDENT_TRACKER_CAP: usize = 256;

/// How many `fanout_window_ms` buckets of an agent's own history to keep for
/// the `fanout_explosion` baseline: the current one plus seven completed, so
/// the default ten-minute window looks back a little over an hour.
///
/// Deliberately NOT held in the run-id deque above. That deque is capped at
/// [`INCIDENT_TRACKER_CAP`] distinct runs, so stretching it to cover a baseline
/// would let a busy agent evict its OWN history and then read as an explosion
/// forever, which is the exact fault this baseline exists to fix. A count per
/// bucket is two numbers, whatever the agent's volume.
const FANOUT_HISTORY_BUCKETS: usize = 8;

/// Per-run cadence memory for `run_stalled` (invariant 60), the one detector
/// that fires on ABSENCE and so needs something a sweep can read when no
/// record arrives. Ephemeral and NOT in the snapshot: a persisted copy would
/// make the first sweep after a restart compare every retained run's last
/// call against the clock, and every run that finished normally while the
/// plane was down would be reported stalled at once (up to `MAX_TRACKER_KEYS`
/// of them). Ephemeral means "a cadence is something THIS process saw",
/// which is the restart guard; the once-per-run guard lives in `incidents`,
/// which is persisted.
#[derive(Debug, Clone, Copy, Default)]
struct StallState {
    /// The newest call's effective stamp this process has seen for the run
    /// (the record's own stamp, or the plane's clock when it had none, and
    /// never later than the plane's clock at arrival).
    last_ts: i64,
    /// The longest gap between two consecutive calls, in stamp order, so an
    /// out-of-order arrival never produces a negative gap. 0 until a second
    /// call arrives.
    longest_gap_ms: i64,
    /// Calls this process has ingested for the run, out-of-order ones
    /// included: a cadence needs two points.
    calls_seen: u64,
    /// Whether the NEWEST call said the run is over: a known refusal
    /// (`is_known_decision` and `is_blocked`) or a non-empty `outcome` tag.
    /// Latest wins, so a later call re-opens the run.
    ended: bool,
}

/// Hard cap on the number of distinct run_ids retained per org in
/// [`Inner::orgs`]. `/v1/ingest` is admin-gated, but the plane cannot tell
/// the real gateway from any other holder of an admin key, so without this a
/// caller could grow this map without bound by posting records with unique
/// `run_id`s. On overflow the
/// least-recently-touched run is evicted (see [`RecencyIndex`]); eviction
/// only drops that run's OWN per-run aggregate from `/v1/runs` — the org's
/// running totals are unaffected (see [`OrgTotals`] / [`Store::summary`]).
const MAX_RUNS_PER_ORG: usize = 50_000;

/// Hard cap on the number of distinct keys retained in EACH of
/// `incident_tracker` and `fanout_tracker` (enforced independently per
/// tracker). Both are keyed by attacker-influenceable `run_id`/`agent_id`
/// values reachable through the same `/v1/ingest` path as
/// [`MAX_RUNS_PER_ORG`]. These trackers are ephemeral detector state (not
/// persisted); evicting a long-dormant key just means it won't
/// retroactively re-trip a detector — the durable [`Incident`] record, once
/// tripped, lives in a separate map and is never evicted by this.
const MAX_TRACKER_KEYS: usize = 20_000;

/// Hard cap on the number of distinct incidents retained per org in
/// [`Inner::incidents`]. Unlike `orgs`/`incident_tracker`/`fanout_tracker`,
/// this map was NOT bounded by the earlier LRU pass: a `run_id` is caller-chosen,
/// and each unique `run_id` that trips a detector (e.g. `budget_blocks`
/// budget-protection blocks — 3 by default) becomes one permanent, persisted
/// `Incident` keyed by that run_id, so an attacker could open unlimited
/// incidents, growing the autosaved snapshot and slowing `/v1/incidents`
/// (unpaginated) and `/v1/compliance` (folds every incident). On overflow the
/// incident with the OLDEST `last_seen_millis` is evicted — see `upsert_incident`.
pub const MAX_INCIDENTS_PER_ORG: usize = 10_000;

/// Hard cap on the number of distinct run_ids retained in each org's
/// [`SavingsAcc::breaks`] dedup set (see that field's doc). Reuses the same
/// `/v1/ingest` cardinality concern as [`MAX_RUNS_PER_ORG`].
const MAX_BREAK_KEYS: usize = 10_000;

/// Hard cap on distinct unit buckets in each org's [`Inner::unit_months`]
/// map - the same `/v1/ingest` cardinality concern as
/// [`MAX_RUNS_PER_ORG`] (`r.unit` is attacker-controlled). Overflow folds
/// into the "unassigned" bucket rather than LRU-evicting: evicting would
/// silently zero a real unit's month-to-date counter mid-month, which could
/// hide an over-cap unit from `/v1/units`, while the overflow bucket stays
/// VISIBLE (docs/20 section 3's rule for unmapped spend). The "unassigned"
/// bucket is always admissible, so the map can hold at most this many keys
/// plus that one. Far above any real org's unit count; only misconfig or
/// abuse reaches it.
const MAX_UNIT_MONTH_KEYS: usize = 4_096;

/// Hard cap on distinct site buckets in each org's [`Inner::gateways`] map -
/// the same `/v1/ingest` cardinality concern as [`MAX_UNIT_MONTH_KEYS`]
/// (invariant 65): a site name only ever comes from a key an operator minted,
/// but a compromised or misconfigured key is still attacker-adjacent input.
/// A NEW site past the cap folds into `"unnamed"` rather than evicting, for
/// the same reason `MAX_UNIT_MONTH_KEYS` doesn't evict: evicting could
/// silently zero a real site's counters mid-incident, while the overflow
/// bucket stays visible. Far above any real fleet's site count.
const MAX_GATEWAYS_PER_ORG: usize = 1_024;

/// Invariant 144. One reporting site's providers: label → `(bucket start,
/// failures)` in ten-second buckets, oldest first.
type ProviderWindows = HashMap<String, VecDeque<(i64, u64)>>;

/// Invariant 144. The longest provider label kept, in characters.
pub const PROVIDER_LABEL_MAX_CHARS: usize = 128;

/// Invariant 144. Distinct providers tracked per (org, site), counting only
/// those with a failure inside the window. A gateway names one upstream, so a
/// real site has a handful; a label is whatever the pushing key sent, so a
/// hostile or broken one could otherwise open an incident per string. A NEW
/// provider past the cap folds into [`PROVIDER_OVERFLOW_BUCKET`] rather than
/// evicting a real one: evicting would silently reset a real outage's count,
/// while the overflow bucket stays visible. A label whose window has emptied
/// has given its slot back, so the cap cannot be filled with labels that
/// stopped failing and push a real provider into the shared bucket.
pub const MAX_PROVIDERS_PER_ORG: usize = 64;

/// Invariant 144. Where a provider past [`MAX_PROVIDERS_PER_ORG`] is counted.
pub const PROVIDER_OVERFLOW_BUCKET: &str = "other";

/// Invariant 144. The most failures one report entry is allowed to add. A
/// count is a number the pushing key chose; clamped, a single hostile entry
/// cannot turn the incident's `occurrences` into a number nobody can read.
pub const MAX_PROVIDER_FAILURES_PER_REPORT: u64 = 1_000_000;

/// Invariant 144. Failures are counted in buckets this wide, so a provider
/// that fails a thousand calls a second keeps six dozen numbers in memory
/// across a ten-minute window, not a thousand a second.
const PROVIDER_BUCKET_MS: i64 = 10_000;

/// Invariant 144. The longest `detail` kept in an incident's summary.
const PROVIDER_DETAIL_MAX_CHARS: usize = 160;

/// Default alert-fraction threshold (mirrors `TOKENFUSE_CLOUD_ALERT_PCT`'s
/// documented default in `main.rs`), used by [`Store::with_incident_config`]
/// when no explicit value is given. `Store` needs its OWN copy of this
/// threshold (not just the HTTP layer's) so `MAX_RUNS_PER_ORG` eviction can
/// tell an "alerting" run apart from an idle one — see C5 in `ingest_at`.
const DEFAULT_ALERT_PCT: f64 = 0.8;

/// How often the control plane asks whether a run has gone quiet
/// (invariant 60). The tick bounds how late past `stall_after_ms` an
/// incident is raised: at most this long, and the silence the incident
/// reports is what was measured at the sweep, never the threshold.
pub const STALL_SWEEP_TICK: std::time::Duration = std::time::Duration::from_secs(10);

/// A live change broadcast to `/v1/stream` subscribers. `org` routes the event
/// to the right subscriber and is not sent in the payload.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum StreamEvent {
    RunUpdate {
        #[serde(skip)]
        org: String,
        run: RunAgg,
    },
    Kill {
        #[serde(skip)]
        org: String,
        run: String,
    },
    Budget {
        #[serde(skip)]
        org: String,
        run: String,
        budget_micros: i64,
    },
    /// A newly-tripped or re-tripped incident. Serialized flat (the internal
    /// `type` tag plus the incident's own fields, incl. its `org`).
    Incident(Incident),
}

impl StreamEvent {
    /// The org this event belongs to (used to filter per-subscriber).
    pub(crate) fn org(&self) -> &str {
        match self {
            Self::RunUpdate { org, .. } | Self::Kill { org, .. } | Self::Budget { org, .. } => org,
            Self::Incident(inc) => &inc.org,
        }
    }

    /// The SSE event name.
    pub(crate) fn event_name(&self) -> &'static str {
        match self {
            Self::RunUpdate { .. } => "run_update",
            Self::Kill { .. } => "kill",
            Self::Budget { .. } => "budget",
            Self::Incident(_) => "incident",
        }
    }
}

/// One recorded call, kept for the burn-rate series.
struct Sample {
    ts_millis: i64,
    run_id: String,
    cost_microusd: i64,
    blocked: bool,
    /// False for a row that is a second charge on a call another row counts.
    call: bool,
    /// Mirrors `cost_microusd` above: summed into the series UNCONDITIONALLY
    /// (not gated by `is_blocked` the way `RunAgg`/`OrgTotals` gate real
    /// spend) - the burn-rate series is an activity signal, not a trusted
    /// accounting total, and a well-behaved gateway only ever sends a real
    /// `Some(n)` on an `allow`/`cache_hit` row anyway (I1,
    /// docs/21-tool-runs.md).
    tool_calls: u64,
}

/// A least-recently-used index over a set of keys, used to bound the
/// cardinality of a map: [`RecencyIndex::touch`] records/refreshes a key's
/// recency in O(log n), and [`RecencyIndex::evict_oldest`] removes and
/// returns the least-recently-touched key in O(log n). Kept as a small side
/// index (rather than threading recency through the maps it bounds) so the
/// same structure works for `Inner::orgs`' per-org run map and the flat
/// `incident_tracker` / `fanout_tracker` maps alike. Not persisted — see call
/// sites for how each user rebuilds or tolerates a cold index after a
/// restart.
struct RecencyIndex<K: Ord + Clone + std::hash::Hash + Eq> {
    /// seq (monotonic touch order) → key, ascending — the front is the
    /// least-recently-touched.
    by_seq: BTreeMap<u64, K>,
    /// key → its current seq, so a re-touch can find and drop its stale
    /// `by_seq` entry before re-inserting at the back.
    seq_of: HashMap<K, u64>,
    next_seq: u64,
}

impl<K: Ord + Clone + std::hash::Hash + Eq> Default for RecencyIndex<K> {
    fn default() -> Self {
        Self {
            by_seq: BTreeMap::new(),
            seq_of: HashMap::new(),
            next_seq: 0,
        }
    }
}

impl<K: Ord + Clone + std::hash::Hash + Eq> RecencyIndex<K> {
    /// Record `key` as just-touched (most recent), moving it to the back of
    /// the eviction order if already present.
    fn touch(&mut self, key: K) {
        if let Some(old_seq) = self.seq_of.remove(&key) {
            self.by_seq.remove(&old_seq);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.by_seq.insert(seq, key.clone());
        self.seq_of.insert(key, seq);
    }

    /// Remove and return the least-recently-touched key, if any.
    fn evict_oldest(&mut self) -> Option<K> {
        let seq = *self.by_seq.keys().next()?;
        let key = self.by_seq.remove(&seq)?;
        self.seq_of.remove(&key);
        Some(key)
    }

    /// Like [`RecencyIndex::evict_oldest`], but skips over least-recently
    /// touched keys for which `protected` returns `true` (scanned in ascending
    /// recency order — oldest first) and evicts the first NON-protected one
    /// instead. Used by C5 (see `ingest_at`'s `MAX_RUNS_PER_ORG` eviction) so a
    /// flood of fresh run_ids can't evict a run that's currently over its
    /// alert threshold, silently dropping it from `/v1/alerts`.
    ///
    /// Falls back to the plain-oldest key if EVERY retained key is protected
    /// (pathological — e.g. every retained run is alerting) so the cap is
    /// still enforced and memory never grows unbounded. `O(k)` in the number
    /// of protected keys scanned before a non-protected one is found (or the
    /// full map, in the fallback case).
    fn evict_oldest_unprotected(&mut self, mut protected: impl FnMut(&K) -> bool) -> Option<K> {
        let mut fallback_seq: Option<u64> = None;
        for (&seq, key) in self.by_seq.iter() {
            if fallback_seq.is_none() {
                fallback_seq = Some(seq);
            }
            if !protected(key) {
                let key = key.clone();
                self.by_seq.remove(&seq);
                self.seq_of.remove(&key);
                return Some(key);
            }
        }
        let seq = fallback_seq?;
        let key = self.by_seq.remove(&seq)?;
        self.seq_of.remove(&key);
        Some(key)
    }
}

#[derive(Default)]
struct Inner {
    /// org → run → aggregate
    orgs: HashMap<String, HashMap<String, RunAgg>>,
    /// org → run → killed
    killed: HashMap<String, HashMap<String, bool>>,
    /// org → run → central budget (microdollars)
    budgets: HashMap<String, HashMap<String, i64>>,
    /// org → unit → central monthly budget override (microdollars),
    /// docs/20-identity-map.md section 4. Mirrors `budgets` (run-scoped);
    /// gateways poll `GET /v1/unit-budgets` and apply these over the
    /// identity map's own `budget_usd_month`.
    unit_budgets: HashMap<String, HashMap<String, i64>>,
    /// (org, agent) → recent per-window distinct-run counts, oldest first, for
    /// the `fanout_explosion` baseline. Bounded by [`FANOUT_HISTORY_BUCKETS`]
    /// per agent and by the same key cap and recency index as the tracker it
    /// sits beside.
    fanout_history: HashMap<(String, String), VecDeque<(i64, u64)>>,
    /// (org, agent) → whether it is fanning out right now, so the incident is
    /// reported on the TRANSITION. In memory like the trackers, for the same
    /// reason as `spike_active`.
    fanout_active: HashMap<(String, String), bool>,
    /// org → whether it is spiking right now, so `spend_spike` emits on the
    /// TRANSITION rather than on every ingest batch while the condition holds.
    /// In memory like the other trackers here and deliberately not persisted:
    /// a restart mid-spike costs one extra event, which is cheaper than any
    /// scheme that would have to delete the incident to re-arm.
    spike_active: HashMap<String, bool>,
    /// org → bounded log of recent samples for the burn-rate series
    series: HashMap<String, VecDeque<Sample>>,
    /// org → live FinOps savings accumulator (persisted)
    savings: HashMap<String, SavingsAcc>,
    /// org → UTC day → agent → that day's spend (persisted). The only fold in
    /// this store that can answer "what did the last N days cost"; everything
    /// else is per run and per lifetime. Bounded by [`SPEND_DAYS_RETAINED`]
    /// days and [`MAX_SPEND_AGENTS_PER_DAY`] agents within each.
    spend_days: HashMap<String, HashMap<i64, HashMap<String, DaySpend>>>,
    /// org → unit bucket → month-to-date accumulator (persisted). Keyed by
    /// the RESOLVED bucket - the literal "unassigned" for an empty unit,
    /// the same key [`Store::units`] folds unmapped runs under - so the
    /// read-side join is direct. Bounded by [`MAX_UNIT_MONTH_KEYS`].
    unit_months: HashMap<String, HashMap<String, UnitMonthAcc>>,
    /// org → site (gateway) → ingest accumulator (persisted, invariant 65).
    /// Keyed by the pushing key's bound site, or the literal `"unnamed"` for
    /// an unbound key - the same resolved-bucket-as-key shape `unit_months`
    /// uses, for the same reason (a direct read-side join, no re-derivation).
    /// Bounded by [`MAX_GATEWAYS_PER_ORG`].
    gateways: HashMap<String, HashMap<String, GatewayAcc>>,
    /// org → wire `decision` string → total occurrences (persisted). Folded in
    /// [`Store::ingest`] over EVERY record — including blocked ones, since a
    /// block is compliance *evidence* (the guard fired), not spend. Feeds the
    /// `/v1/compliance` evidence pack.
    decision_counts: HashMap<String, HashMap<String, u64>>,
    /// org → incident id → aggregated incident (persisted)
    incidents: HashMap<String, HashMap<String, Incident>>,
    /// org → append-only, hash-chained audit trail of control-plane mutations
    /// (persisted). Oldest entry first; the tip is the last element.
    audit: HashMap<String, Vec<AuditEntry>>,
    /// (org, "{kind}:{run_or_agent}") → recent trigger timestamps, bounded to
    /// [`INCIDENT_TRACKER_CAP`]; the small occurrence counter the detectors
    /// threshold against (ephemeral — the `Incident` is the durable record).
    incident_tracker: HashMap<(String, String), VecDeque<i64>>,
    /// org → reporting site → provider label → `(bucket start, failures)` in
    /// ten-second buckets, oldest first, for the `dependency_failed` count
    /// (invariant 144). The site is the one the pushing key is bound to, `""`
    /// for a key bound to none, so a key bound to one site never adds to
    /// another's count. Ephemeral like the other trackers: the `Incident` is
    /// the durable record, and a restart costs at most one window of counting.
    /// Bounded by [`MAX_PROVIDERS_PER_ORG`] labels per (org, site), by the
    /// window over the bucket width per label, and a label whose window has
    /// emptied is removed before the cap is looked at.
    provider_failures: HashMap<String, HashMap<String, ProviderWindows>>,
    /// org -> scope (`<provider>:<agent | key:<id> | (unattributed)>`, with
    /// `@<site>` for a site-bound key) -> ten-second buckets of a provider's
    /// 401 and 403 answers (tokenfuse#312). Ephemeral like `provider_failures`;
    /// bounded by [`MAX_AUTH_SCOPES_PER_ORG`], a scope whose window has emptied
    /// removed before the cap is looked at.
    provider_auth: HashMap<String, ProviderWindows>,
    /// (org, agent_id) → recent `(run_id, ts)` for the `fanout_explosion`
    /// detector, kept distinct-by-run and bounded to [`INCIDENT_TRACKER_CAP`];
    /// the windowed distinct-run count the detector thresholds against
    /// (ephemeral — the `Incident` is the durable record).
    fanout_tracker: HashMap<(String, String), VecDeque<(String, i64)>>,
    /// (org, run) → cadence memory for `run_stalled` (invariant 60), read by
    /// [`Store::sweep_stalled_at`]. Ephemeral (see [`StallState`]); bounded
    /// to [`MAX_TRACKER_KEYS`] by `stall_recency`. Entries are never removed
    /// by the sweep: a fired or ended run is skipped by the predicate and the
    /// key ages out by recency, so map and index stay in lock-step.
    stall: HashMap<(String, String), StallState>,
    /// org → running totals, unaffected by `orgs` eviction (persisted) — see
    /// [`OrgTotals`].
    org_totals: HashMap<String, OrgTotals>,
    /// org → LRU recency index over `orgs[org]`'s run_ids, bounding it to
    /// [`MAX_RUNS_PER_ORG`]. Ephemeral: best-effort rebuilt from each
    /// `RunAgg::last_seen` on load (see `Store::load`), so recency across a
    /// restart isn't exact, only a reasonable approximation.
    run_recency: HashMap<String, RecencyIndex<String>>,
    /// Recency index over `incident_tracker`'s keys, bounding it to
    /// [`MAX_TRACKER_KEYS`]. Ephemeral, like the tracker itself.
    tracker_recency: RecencyIndex<(String, String)>,
    /// Recency index over `fanout_tracker`'s keys, bounding it to
    /// [`MAX_TRACKER_KEYS`]. Ephemeral, like the tracker itself.
    fanout_recency: RecencyIndex<(String, String)>,
    /// Recency index over `stall`'s keys, bounding it to
    /// [`MAX_TRACKER_KEYS`]. Ephemeral, like the map itself.
    stall_recency: RecencyIndex<(String, String)>,
    /// org → LRU recency index over that org's `savings.breaks` set, bounding
    /// it to [`MAX_BREAK_KEYS`] (see [`SavingsAcc::breaks`]). Ephemeral and NOT
    /// seeded on load (the persisted `breaks` set carries no per-entry
    /// timestamp to seed from — unlike `run_recency`'s `RunAgg::last_seen`), so
    /// a store can briefly hold up to its pre-restart `breaks.len()` before the
    /// index is populated by fresh touches; the ingest-time eviction still
    /// falls back to an arbitrary member if the index has nothing to offer, so
    /// the cap is never structurally violated.
    break_recency: HashMap<String, RecencyIndex<String>>,
    /// `sha256:<hex>` of a device token → paired device (persisted). Keyed by
    /// digest, never by the token, so the state file holds no live credential
    /// (invariant 132).
    devices: HashMap<String, Device>,
    /// one-time pairing code → pending pairing (ephemeral)
    pairings: HashMap<String, Pairing>,
    /// device_id → recent `(nonce, ts)` pairs for replay defense. Persisted
    /// with each nonce's device timestamp, and pruned to the signature window on
    /// load (invariant 132), so a restart does not reopen a captured request.
    nonces: HashMap<String, VecDeque<(String, i64)>>,
    /// org → run → Live Activity push tokens (ephemeral)
    activities: HashMap<String, HashMap<String, Vec<String>>>,
    /// set on any mutation, cleared by autosave — avoids writing an unchanged file
    dirty: bool,
}

/// On-disk snapshot of the whole store. Two shapes: a borrowing one for writing
/// (no clone) and an owning one for reading.
#[derive(Serialize)]
struct SnapshotRef<'a> {
    orgs: &'a HashMap<String, HashMap<String, RunAgg>>,
    killed: &'a HashMap<String, HashMap<String, bool>>,
    budgets: &'a HashMap<String, HashMap<String, i64>>,
    unit_budgets: &'a HashMap<String, HashMap<String, i64>>,
    devices: &'a HashMap<String, Device>,
    nonces: &'a HashMap<String, VecDeque<(String, i64)>>,
    savings: &'a HashMap<String, SavingsAcc>,
    spend_days: &'a HashMap<String, HashMap<i64, HashMap<String, DaySpend>>>,
    unit_months: &'a HashMap<String, HashMap<String, UnitMonthAcc>>,
    gateways: &'a HashMap<String, HashMap<String, GatewayAcc>>,
    decision_counts: &'a HashMap<String, HashMap<String, u64>>,
    incidents: &'a HashMap<String, HashMap<String, Incident>>,
    audit: &'a HashMap<String, Vec<AuditEntry>>,
    org_totals: &'a HashMap<String, OrgTotals>,
}

#[derive(Default, Deserialize)]
struct SnapshotOwned {
    #[serde(default)]
    orgs: HashMap<String, HashMap<String, RunAgg>>,
    #[serde(default)]
    killed: HashMap<String, HashMap<String, bool>>,
    #[serde(default)]
    budgets: HashMap<String, HashMap<String, i64>>,
    /// Missing on pre-identity-map snapshots (docs/20-identity-map.md) -
    /// `default` loads empty, so `unit_budgets()` reports no overrides until
    /// an operator sets one.
    #[serde(default)]
    unit_budgets: HashMap<String, HashMap<String, i64>>,
    #[serde(default)]
    devices: HashMap<String, Device>,
    /// Missing on snapshots from before invariant 132, which kept no nonces
    /// across a restart: `default` loads empty, as they always did.
    #[serde(default)]
    nonces: HashMap<String, VecDeque<(String, i64)>>,
    /// Missing on pre-P2 snapshots — `default` yields an empty map, so
    /// `savings()` reports zeros until fresh telemetry accumulates.
    #[serde(default)]
    savings: HashMap<String, SavingsAcc>,
    /// Missing on snapshots that predate the month-to-date unit fold -
    /// `default` loads empty, so `units()` reports month zeros until fresh
    /// telemetry accumulates. Deliberately NOT backfilled from `orgs`: a
    /// [`RunAgg`] carries no per-month split, and passing lifetime spend
    /// off as a month is exactly the dishonesty this fold exists to fix.
    /// Missing on snapshots that predate the per-day spend fold - `default`
    /// loads empty, so `spend_window()` reports `days_covered: 0` until fresh
    /// telemetry accumulates. Deliberately NOT backfilled from `orgs`, for the
    /// same reason `unit_months` is not: a [`RunAgg`] carries no per-day split,
    /// and passing lifetime spend off as a period is exactly the dishonesty
    /// this fold exists to fix.
    #[serde(default)]
    spend_days: HashMap<String, HashMap<i64, HashMap<String, DaySpend>>>,
    #[serde(default)]
    unit_months: HashMap<String, HashMap<String, UnitMonthAcc>>,
    /// Missing on snapshots that predate invariant 65 - `default` loads
    /// empty, so `gateways()` reports no sites until fresh telemetry
    /// accumulates. Deliberately NOT backfilled from `orgs`: there is no
    /// per-site source in old data (a pre-invariant-65 `CallRecord` carries no
    /// site and an old `RunAgg` carries no `site` field to read one from), so
    /// there is nothing honest to backfill it with - the same reasoning
    /// `unit_months` and `spend_days` give for the same choice above.
    #[serde(default)]
    gateways: HashMap<String, HashMap<String, GatewayAcc>>,
    /// Missing on pre-compliance snapshots — `default` loads empty, so
    /// `decision_counts()` reports zeros until fresh telemetry accumulates.
    #[serde(default)]
    decision_counts: HashMap<String, HashMap<String, u64>>,
    /// Missing on pre-incident snapshots — `default` loads to no open
    /// incidents (incl. their `last_notified_millis` push-dedup clock).
    #[serde(default)]
    incidents: HashMap<String, HashMap<String, Incident>>,
    /// Missing on pre-audit snapshots — `default` loads to empty chains, which
    /// [`audit::verify_chain`] treats as intact.
    #[serde(default)]
    audit: HashMap<String, Vec<AuditEntry>>,
    /// Missing on snapshots that predate `MAX_RUNS_PER_ORG` eviction —
    /// `default` loads empty, and [`Store::load`] backfills each org's totals
    /// by summing its (never-evicted, on those old snapshots) `orgs` map, so
    /// pre-existing installs recover EXACT historical totals rather than
    /// zeros.
    #[serde(default)]
    org_totals: HashMap<String, OrgTotals>,
}

/// A concurrency-safe aggregation keyed by org → run. A SQL/columnar backend
/// (Postgres/ClickHouse) for scale + retention is a drop-in follow-up behind
/// the same methods.
pub struct Store {
    inner: RwLock<Inner>,
    /// Live change bus for `/v1/stream` subscribers.
    events: broadcast::Sender<StreamEvent>,
    /// Incident-detector thresholds (env-configured at the composition root).
    incident_cfg: IncidentConfig,
    /// The alert-fraction threshold (0..1) a run's `spent/budget` must reach to
    /// be considered "alerting". Should be kept in sync with whatever the HTTP
    /// layer passes as its own default `alert_pct` (see `main.rs`) — used here
    /// so `MAX_RUNS_PER_ORG` eviction never evicts a run that `/v1/alerts`
    /// would currently report (C5).
    alert_pct: f64,
    /// Agent-event NDJSON exporter (agent-passport SPEC.md §6). Disabled by
    /// default; see `crate::main`'s wiring of `TOKENFUSE_EVENTS_PATH` and
    /// [`Store::with_event_exporter`]. Emits the four P2 incident kinds
    /// (`budget_exhausted`/`sustained_loop`/`spend_spike`/`fanout_explosion`)
    /// and `budget_threshold` from the SAME `fired` loop that already
    /// broadcasts `StreamEvent::Incident` (see `ingest_at`), and `run_stalled`
    /// from the sweep's own copy of that loop (`sweep_stalled_at`).
    event_exporter: Arc<EventExporter>,
    /// Unix seconds at which this store was built, i.e. this process started
    /// (invariant 132). Read by [`Store::started_unix`].
    started_unix: i64,
}

/// Map an `Incident.kind` string to the corresponding agent-event
/// [`EventType`]: the four P2 incident kinds verbatim, plus the
/// `budget_threshold` early warning (agent-passport SPEC.md §6.2). `None` for
/// anything else (defensive: a future incident kind added here without
/// updating this map is silently NOT exported, rather than panicking or
/// guessing, see the `unknown_kind` test). `run_stalled` since 2026-09-18
/// (invariant 60), raised by the sweep, whose export loop says at warn when a
/// kind is missing here.
fn agent_event_type_for_incident_kind(kind: &str) -> Option<EventType> {
    match kind {
        "budget_exhausted" => Some(EventType::BudgetExhausted),
        "sustained_loop" => Some(EventType::SustainedLoop),
        "spend_spike" => Some(EventType::SpendSpike),
        "fanout_explosion" => Some(EventType::FanoutExplosion),
        "budget_threshold" => Some(EventType::BudgetThreshold),
        "run_stalled" => Some(EventType::RunStalled),
        _ => None,
    }
}

/// Log the outcome of an [`EventExporter::emit`] call (this crate has
/// `tracing`; `tokenfuse-core` deliberately does not — mirrors
/// `crate::events::log_outcome` in the gateway crate, which cannot be reused
/// here directly since `cloud` and `gateway` are sibling crates).
fn log_event_outcome(event_type: EventType, outcome: tokenfuse_core::agent_event::EmitOutcome) {
    use tokenfuse_core::agent_event::EmitOutcome;
    match outcome {
        EmitOutcome::Disabled | EmitOutcome::Written => {}
        EmitOutcome::SkippedNoAgentId { skipped_total } => {
            tracing::warn!(
                event = event_type.as_wire_str(),
                skipped_total,
                "agent-event skipped: incident has no attributed agent_id"
            );
        }
        // The control plane never files under the reserved subject; a skip is
        // still said, not swallowed.
        EmitOutcome::SkippedOverUnidentifiedCap { capped_total } => {
            tracing::warn!(
                event = event_type.as_wire_str(),
                capped_total,
                "agent-event skipped: the reserved subject is at its ceiling"
            );
        }
        EmitOutcome::WrittenNonconformingAgentId {
            nonconforming_total,
        } => {
            // Written, not dropped: the line is on the bus and a consumer
            // validating the envelope will reject it. Warned so the operator
            // learns that from us rather than from the consumer's silence.
            tracing::warn!(
                event = event_type.as_wire_str(),
                nonconforming_total,
                "agent-event written with an agent_id outside the Agent Passport \
                 grammar (agent://<trust-domain>/<name>); a consumer validating \
                 the envelope will reject it"
            );
        }
        EmitOutcome::WriteError {
            errors_total,
            message,
        } => {
            tracing::warn!(
                event = event_type.as_wire_str(),
                errors_total,
                "agent-event NDJSON write failed: {message}"
            );
        }
    }
}

impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

/// Invariant 144. Whether a finding with this detector and subject would be
/// filed under an incident id in the space the provider detector owns,
/// `dependency_failed:provider:`. That space has a reserve of its own that
/// the org's incident cap does not count, so only the detector that holds the
/// reserve may file in it: `POST /v1/findings` lets a caller choose the id, and
/// is refused there.
pub fn is_reserved_incident_id(detector: &str, subject: &str) -> bool {
    is_provider_incident_id(&incident_id(detector, subject))
}

/// A finding named an incident id in the space the provider detector reserves
/// (see [`is_reserved_incident_id`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservedIncidentId;

impl std::fmt::Display for ReservedIncidentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("that detector and identity name an incident this plane files itself")
    }
}

impl std::error::Error for ReservedIncidentId {}

/// One externally detected finding, as [`Store::record_external_finding`]
/// takes it. A struct rather than eight positional arguments: every field here
/// is a string or a small scalar, and a call site that transposes `detector`
/// and `subject` would compile and then quietly file every finding under the
/// wrong name.
pub struct FindingInput<'a> {
    /// The reporting service's readable label, e.g. `idryx`.
    pub source: &'a str,
    /// The detector that fired, e.g. `agent_shadow_tool`.
    pub detector: &'a str,
    pub severity: tokenfuse_core::Severity,
    /// What it fired about. An `agent://` subject is attributed as the agent.
    pub subject: &'a str,
    /// The detector's own sentence, or empty.
    pub summary: &'a str,
    pub ts_millis: i64,
}

impl Store {
    pub fn new() -> Self {
        Self::with_incident_config(IncidentConfig::default())
    }

    /// Build with explicit incident thresholds and the default alert-fraction
    /// threshold (used by `main` after reading the environment, and by unit
    /// tests that pin a threshold). Use [`Store::with_config`] to also pin the
    /// alert-fraction threshold explicitly.
    pub fn with_incident_config(incident_cfg: IncidentConfig) -> Self {
        Self::with_config(incident_cfg, DEFAULT_ALERT_PCT)
    }

    /// Build with explicit incident thresholds AND the alert-fraction
    /// threshold used both by `/v1/alerts` and, internally, by
    /// `MAX_RUNS_PER_ORG` eviction's "don't evict an alerting run" policy
    /// (C5). The composition root should pass the SAME value it passes to
    /// `AppState`/`PushPipeline` so eviction and `/v1/alerts` agree on what
    /// "alerting" means.
    pub fn with_config(incident_cfg: IncidentConfig, alert_pct: f64) -> Self {
        let (events, _) = broadcast::channel(1024);
        Self {
            inner: RwLock::new(Inner::default()),
            events,
            incident_cfg,
            alert_pct,
            event_exporter: Arc::new(EventExporter::disabled()),
            started_unix: now_millis() / 1000,
        }
    }

    /// Attach the agent-event NDJSON exporter. Chainable — call before
    /// wrapping the store in an `Arc` (see `main.rs`).
    pub fn with_event_exporter(mut self, event_exporter: Arc<EventExporter>) -> Self {
        self.event_exporter = event_exporter;
        self
    }

    /// The interval the composition root drives [`Store::sweep_stalled`] on,
    /// or `None` when the detector is off: nothing to sweep, no task spawned.
    /// The one place that decides, so the decision has a test.
    pub fn stall_sweep_tick(stall_after_ms: i64) -> Option<std::time::Duration> {
        (stall_after_ms > 0).then_some(STALL_SWEEP_TICK)
    }

    /// Subscribe to live change events (per-org filtering is the caller's job).
    pub fn subscribe(&self) -> broadcast::Receiver<StreamEvent> {
        self.events.subscribe()
    }

    /// Fold a batch of records into an org's aggregates, append them to the
    /// burn-rate series, run incident detection, and broadcast a `run_update`
    /// per affected run plus an `incident` per tripped detector. Uses the store's
    /// own wall clock; see [`Store::ingest_at`] for the testable inner form.
    ///
    /// Equivalent to [`Store::ingest_from`] with no site: every record folds
    /// into the `"unnamed"` gateway bucket. Kept as its own entry point so
    /// every existing caller (a deployment with no site-scoped keys) is
    /// unaffected.
    ///
    /// Honesty note: `/v1/ingest` authenticates the ORG CREDENTIAL presented on
    /// the request (an ADMIN or, since invariant 65, an INGEST credential,
    /// narrowed 2026-08-05 and again 2026-09-26), not
    /// the gateway process cryptographically. There is currently no
    /// gateway-specific credential, so this store cannot distinguish "the real
    /// gateway pushed this" from "some holder of an org key pushed this" — a
    /// gateway-specific credential is future work. `decision` is accordingly
    /// treated as untrusted per-record input and gated through
    /// [`is_known_decision`] before it can become compliance/incident evidence.
    /// What invariant 65 adds is narrower and orthogonal: WHICH site a record
    /// counts against is the pushing key's own bound site, from
    /// `AppState::Mutator::site`, never anything this untrusted body could
    /// name for itself.
    pub fn ingest(&self, org: &str, records: &[CallRecord]) {
        self.ingest_from(org, None, records);
    }

    /// [`Store::ingest`], additionally attributing every record in this push
    /// to `site` (invariant 65) - the CREDENTIAL's bound site, never anything
    /// read from `records` themselves. `None` (an unbound key) folds into the
    /// literal `"unnamed"` gateway bucket, same as `Store::ingest`.
    pub fn ingest_from(&self, org: &str, site: Option<&str>, records: &[CallRecord]) {
        self.ingest_at_from(org, site, records, now_millis());
    }

    /// [`Store::ingest`] with an explicit `now_ms` (the same "now" `series`
    /// takes), so incident windows are deterministic in tests.
    ///
    /// `#[cfg(test)]`: every call site left in the workspace is a test (this
    /// crate's own `mod tests`, `push.rs`'s), now that `ingest`/`ingest_from`
    /// go through [`Store::ingest_at_from`] directly - a plain `pub(crate)`
    /// here would be genuinely unreachable from a non-test build and trip
    /// `-D warnings`' dead-code lint honestly, not spuriously.
    #[cfg(test)]
    pub(crate) fn ingest_at(&self, org: &str, records: &[CallRecord], now_ms: i64) {
        self.ingest_at_from(org, None, records, now_ms);
    }

    /// [`Store::ingest_from`] with an explicit `now_ms`, the testable inner
    /// form every other `ingest*` entry point calls through.
    pub(crate) fn ingest_at_from(
        &self,
        org: &str,
        site: Option<&str>,
        records: &[CallRecord],
        now_ms: i64,
    ) {
        let mut updated: Vec<RunAgg> = Vec::new();
        let mut fired: HashMap<String, Incident> = HashMap::new();
        // Per-incident extra `data` fields, by incident id: today only
        // `budget_threshold`'s budget/spend pair, which the generic
        // `{org, occurrences}` payload has no place for.
        let mut threshold_extra: HashMap<String, serde_json::Value> = HashMap::new();
        let mut exhausted_extra: HashMap<String, serde_json::Value> = HashMap::new();
        let mut spike_extra: HashMap<String, serde_json::Value> = HashMap::new();
        let mut fanout_extra: HashMap<String, serde_json::Value> = HashMap::new();
        {
            let mut guard = self.inner.write().unwrap();
            guard.dirty = true;
            // Reborrow so `orgs` and `savings` can be borrowed as disjoint
            // fields inside the same loop (a live rollup accumulates both).
            let inner = &mut *guard;
            {
                let runs = inner.orgs.entry(org.to_string()).or_default();
                let sav = inner.savings.entry(org.to_string()).or_default();
                let dc = inner.decision_counts.entry(org.to_string()).or_default();
                let totals = inner.org_totals.entry(org.to_string()).or_default();
                let recency = inner.run_recency.entry(org.to_string()).or_default();
                let break_recency = inner.break_recency.entry(org.to_string()).or_default();
                let unit_months = inner.unit_months.entry(org.to_string()).or_default();
                let spend_days = inner.spend_days.entry(org.to_string()).or_default();
                // Drop days past retention here rather than on read: a read
                // must not mutate, and an org that stops ingesting should stop
                // growing rather than keep being trimmed.
                let oldest_kept = now_ms.div_euclid(DAY_MILLIS) - SPEND_DAYS_RETAINED;
                spend_days.retain(|day, _| *day >= oldest_kept);
                let budgets = inner.budgets.get(org);
                let alert_pct = self.alert_pct;
                // The month window every record in this batch folds into -
                // derived from the PLANE's `now_ms`, never `r.ts_millis`
                // (see [`UnitMonthAcc`]: a forged record timestamp must not
                // reset a month window).
                let month_now = month_key(now_ms);

                // Invariant 65: one push (this whole `ingest_at_from` call)
                // is one gateway "heartbeat", attributed to the CREDENTIAL's
                // site for the whole batch - `site` is fixed per push, never
                // per record. Resolve the bucket once here, bounded by
                // `MAX_GATEWAYS_PER_ORG` the same way `unit_months` is bounded
                // above: a NEW site past the cap folds into "unnamed" rather
                // than evicting.
                let gateways = inner.gateways.entry(org.to_string()).or_default();
                let gateway_key: String = match site {
                    Some(s) if !s.is_empty() => {
                        if gateways.contains_key(s) || gateways.len() < MAX_GATEWAYS_PER_ORG {
                            s.to_string()
                        } else {
                            "unnamed".to_string()
                        }
                    }
                    _ => "unnamed".to_string(),
                };
                let gacc = gateways.entry(gateway_key).or_default();
                gacc.pushes += 1;
                if gacc.first_push_millis == 0 {
                    gacc.first_push_millis = now_ms;
                }
                // Server time, deliberately: this is what "is the site alive"
                // has to read (invariant 65), not a gateway's own clock.
                gacc.last_push_millis = now_ms;

                // Invariant 111: fold in time order within one push, so a push sent
                // newest first still counts every model change it holds. Stable: equal
                // timestamps keep their arrival order.
                let mut ordered: Vec<&CallRecord> = records.iter().collect();
                ordered.sort_by_key(|r| r.ts_millis);
                for r in ordered {
                    // C4: `cost_microusd`/`saved_microusd` are attacker-
                    // controlled (a record is untrusted input). A negative value is
                    // nonsensical and an attack vector (it could be used to
                    // deflate a total) — clamp to >= 0 once, here, before any
                    // accumulator sees it.
                    let cost = r.cost_microusd.max(0);
                    let saved = r.saved_microusd.max(0);
                    // I1 (docs/21-tool-runs.md): an absent/unparseable
                    // observation contributes 0, never a guess.
                    let tool_calls = r.tool_calls.unwrap_or(0) as u64;

                    // Bound `runs`' cardinality (see `MAX_RUNS_PER_ORG`):
                    // evict a run before inserting a genuinely NEW run_id that
                    // would exceed the cap. This only drops that run's own
                    // `RunAgg` — `totals` below already captured its
                    // contribution and is never affected by eviction (see
                    // `Store::summary`).
                    //
                    // C5: the eviction VICTIM must not be a run that's
                    // currently alerting (a budget is set and spend has
                    // reached `alert_pct` of it) — otherwise a flood of fresh
                    // run_ids could evict a genuinely over-budget/idle run and
                    // silently drop it from `/v1/alerts`. Skip alerting runs
                    // in recency order and evict the oldest NON-alerting one
                    // instead; if literally every retained run is alerting,
                    // fall back to the oldest so memory still stays bounded.
                    if !runs.contains_key(&r.run_id) && runs.len() >= MAX_RUNS_PER_ORG {
                        let is_alerting = |run_id: &String| -> bool {
                            let Some(&budget) = budgets.and_then(|b| b.get(run_id)) else {
                                return false;
                            };
                            if budget <= 0 {
                                return false;
                            }
                            let spent = runs.get(run_id).map(|a| a.spent_microusd).unwrap_or(0);
                            (spent as f64 / budget as f64) >= alert_pct
                        };
                        if let Some(evict_id) = recency.evict_oldest_unprotected(is_alerting) {
                            runs.remove(&evict_id);
                        } else if let Some(any_id) = runs.keys().next().cloned() {
                            // Defensive fallback: `recency` and `runs` are
                            // kept in lock-step below, so this should be
                            // unreachable — but never let an out-of-sync
                            // index leave the cap unenforced.
                            runs.remove(&any_id);
                        }
                    }
                    let agg = runs.entry(r.run_id.clone()).or_insert_with(|| RunAgg {
                        run_id: r.run_id.clone(),
                        ..Default::default()
                    });
                    recency.touch(r.run_id.clone());
                    // Compliance evidence: count every KNOWN record decision
                    // (see `is_known_decision`), including blocked ones (a
                    // block is a guard firing, not spend). `/v1/compliance`
                    // reads this per-org tally; an unrecognized decision is
                    // untrusted input (the plane cannot tell the real gateway
                    // from any other admin-key holder) and must not land here.
                    if is_known_decision(&r.decision) && !is_cost_only_decision(&r.decision) {
                        *dc.entry(r.decision.clone()).or_insert(0) += 1;
                    }
                    // Blocked calls are stored and counted, but their
                    // cost_microusd (avoided spend, or 0 for security blocks)
                    // must not inflate the org's real spend total. `totals`
                    // mirrors the same gate so it stays exact regardless of
                    // `runs` eviction. C4: saturating, so an attacker-supplied
                    // extreme cost can't wrap a release-build i64 into
                    // garbage/negative.
                    //
                    // I1 (docs/21-tool-runs.md): `tool_calls` rides the SAME
                    // gate - a well-behaved gateway only ever reports a real
                    // observation on an allow/cache_hit row anyway (a blocked
                    // call never reached the provider), and gating here
                    // stops an untrusted ingest payload from inflating the
                    // metric via a fabricated blocked-row value.
                    if !is_blocked(&r.decision) {
                        agg.spent_microusd = agg.spent_microusd.saturating_add(cost);
                        totals.spent_microusd = totals.spent_microusd.saturating_add(cost);
                        agg.tool_calls = agg.tool_calls.saturating_add(tool_calls);
                        totals.tool_calls = totals.tool_calls.saturating_add(tool_calls);
                        // Invariant 65: same clamped `cost`, same saturating
                        // fold, same blocked-row gate as `totals` above - a
                        // block is a guard firing, not spend, whichever site
                        // it came from.
                        gacc.spent_microusd = gacc.spent_microusd.saturating_add(cost);
                        gacc.tool_calls = gacc.tool_calls.saturating_add(tool_calls);
                    }
                    // A guardrail row is a second charge for a call the
                    // `allow` row beside it already counts.
                    let counts = u64::from(!is_cost_only_decision(&r.decision));
                    agg.calls += counts;
                    totals.calls += counts;
                    gacc.calls += counts;
                    if r.ts_millis > gacc.last_record_millis {
                        gacc.last_record_millis = r.ts_millis;
                    }
                    if r.decision == "cache_hit" {
                        agg.cache_hits += 1;
                    }
                    // Invariant 86: what the dashboard needs to say a run
                    // was refused, and which admitted calls were charged at
                    // the fallback rate. Both read only what the Cloud trusts:
                    // a known decision (invariant 83), and a basis that is one
                    // of the gateway's two words on an admitted call.
                    if is_known_decision(&r.decision) {
                        if is_blocked(&r.decision) {
                            agg.blocked += 1;
                        }
                        if !is_cost_only_decision(&r.decision)
                            && r.ts_millis >= agg.last_decision_millis
                        {
                            agg.last_decision = r.decision.clone();
                            agg.last_decision_millis = r.ts_millis;
                        }
                    }
                    // Invariant 87: a call the identity check would have
                    // refused, forwarded by warn mode, is counted on its run
                    // and the fleet; its reason is shown only when it is the
                    // gateway's own word.
                    if let Some(reason) = r.identity_reason.as_deref().filter(|s| !s.is_empty()) {
                        if matches!(r.decision.as_str(), "allow" | "cache_hit") {
                            agg.identity_warned += 1;
                            totals.identity_warned_calls += 1;
                        }
                        agg.last_identity_reason = if IDENTITY_REASONS.contains(&reason) {
                            reason.to_string()
                        } else {
                            String::new()
                        };
                    }
                    // Invariant 106: PII the gateway found and let through, on
                    // an admitted call only, read through its own shape.
                    if matches!(r.decision.as_str(), "allow" | "cache_hit") {
                        let kinds = r
                            .pii_findings
                            .as_deref()
                            .map(parse_pii_findings)
                            .unwrap_or_default();
                        if !kinds.is_empty() {
                            agg.pii_calls += 1;
                            totals.pii_calls += 1;
                            for (kind, _) in kinds {
                                let key = if totals.pii_kinds.contains_key(&kind)
                                    || totals.pii_kinds.len() < MAX_PII_KINDS
                                {
                                    kind
                                } else {
                                    OTHER_PII_KINDS.to_string()
                                };
                                *totals.pii_kinds.entry(key).or_insert(0) += 1;
                            }
                        }
                    }
                    if r.decision == "allow" {
                        match r.price_basis.as_str() {
                            "known" => {}
                            "fallback" => {
                                agg.fallback_calls += 1;
                                totals.fallback_calls += 1;
                                let key = if totals.fallback_models.contains_key(&r.model)
                                    || totals.fallback_models.len() < MAX_FALLBACK_MODEL_KEYS
                                {
                                    r.model.clone()
                                } else {
                                    OTHER_FALLBACK_MODELS.to_string()
                                };
                                *totals.fallback_models.entry(key).or_insert(0) += 1;
                            }
                            _ => {
                                agg.basis_unreported_calls += 1;
                                totals.basis_unreported_calls += 1;
                            }
                        }
                    }
                    // Invariant 111: the run's model is its latest call's by
                    // that call's own time, so a record pushed late never
                    // renames the run.
                    if !r.model.is_empty() && r.ts_millis >= agg.model_millis {
                        agg.model = r.model.clone();
                        agg.model_millis = r.ts_millis;
                    }
                    if matches!(r.decision.as_str(), "allow" | "cache_hit") && !r.model.is_empty() {
                        fold_run_model(agg, &r.model, r.cost_microusd.max(0), 1);
                        if r.ts_millis >= agg.last_admitted_millis {
                            if !agg.last_admitted_model.is_empty()
                                && agg.last_admitted_model != r.model
                            {
                                agg.model_switches += 1;
                            }
                            agg.last_admitted_model = r.model.clone();
                            agg.last_admitted_millis = r.ts_millis;
                        }
                    }
                    // The guardrail's charge is spent on the call's model.
                    if is_cost_only_decision(&r.decision) && !r.model.is_empty() {
                        fold_run_model(agg, &r.model, r.cost_microusd.max(0), 0);
                    }
                    if r.decision == "killed" {
                        agg.killed_by_gateway = true;
                    }
                    // Invariant 84: by [`filed_under`], never the claimed id
                    // of a refusal for identity. A run id is the caller's
                    // choice, so such a refusal can land on a run an
                    // admitted call already named; it never takes that run
                    // over, and names the run only when nothing else has.
                    let filed = filed_under(r);
                    if r.decision == IDENTITY_REFUSAL {
                        if agg.agent_id.is_empty() {
                            agg.agent_id = filed.clone();
                        }
                    } else if !filed.is_empty() {
                        agg.agent_id = filed.clone();
                    }
                    // docs/20-identity-map.md section 4: thread the resolved
                    // unit onto the run aggregate exactly like `agent_id`
                    // above. An empty `r.unit` never clears an already-set
                    // one - same "last non-empty wins" rule `agent_id` uses.
                    if !r.unit.is_empty() {
                        agg.unit = r.unit.clone();
                    }
                    // Same treatment for the owner, and the same "last
                    // non-empty wins" rule: a later call on the same run that
                    // named nobody must not erase the person an earlier one
                    // named. Two sources since #295, in this order: the row's
                    // own `owner`, which is the unit's owner from the gateway's
                    // identity map, operator configuration resolved
                    // server-side; then the root human of the delegation chain,
                    // which the caller wrote (invariant 15's reason: a header a
                    // caller can choose must not pick whose spend this is).
                    // The chain fills the gap when the unit named nobody, which
                    // is every row from a gateway older than this field, so
                    // such a deployment aggregates exactly as before.
                    if !r.owner.is_empty() {
                        agg.owner = r.owner.clone();
                    } else if let Some(owner) = owner_of_chain(&r.on_behalf_of) {
                        agg.owner = owner;
                    }
                    // Invariant 65, same "last non-empty wins" rule: the
                    // site is this PUSH's credential-bound site, never
                    // anything `r` itself could carry - a record has no site
                    // field to read one from (see `Store::ingest_from`'s
                    // doc). An unbound key (`site: None`) never clears a
                    // site an earlier, bound push already named.
                    if let Some(s) = site {
                        if !s.is_empty() {
                            agg.site = s.to_string();
                        }
                    }
                    if r.step > agg.steps {
                        agg.steps = r.step;
                    }
                    if r.ts_millis > agg.last_seen {
                        agg.last_seen = r.ts_millis;
                    }
                    // Month-to-date unit rollup (docs/20 section 3: the
                    // durable cross-fleet view of unit spend, mirroring the
                    // gateway `unitledger`'s UTC-calendar-month window).
                    // Attribution is the record's unit AS RESOLVED AT CALL
                    // TIME - an unmapped call lands in "unassigned" even if
                    // a later record names the run's unit (see
                    // [`UnitAgg::month_spent_microusd`] for why that is the
                    // honest mirror of what the gateway enforced).
                    {
                        let ukey: &str = if r.unit.is_empty() {
                            "unassigned"
                        } else {
                            &r.unit
                        };
                        // Cardinality bound: overflow folds into
                        // "unassigned", never evicts (see
                        // [`MAX_UNIT_MONTH_KEYS`]).
                        let ukey: &str = if unit_months.contains_key(ukey)
                            || unit_months.len() < MAX_UNIT_MONTH_KEYS
                        {
                            ukey
                        } else {
                            "unassigned"
                        };
                        let acc = unit_months.entry(ukey.to_string()).or_default();
                        if acc.window != month_now {
                            // Lazy rollover - the same rule as the gateway's
                            // `UnitLedger::rolled`. Also covers a fresh
                            // (`or_default`, empty-window) accumulator.
                            acc.window = month_now.clone();
                            acc.spent_microusd = 0;
                            acc.calls = 0;
                        }
                        acc.calls += counts;
                        if !is_blocked(&r.decision) {
                            // C4: same clamped `cost` and saturating fold as
                            // the run/org totals above.
                            acc.spent_microusd = acc.spent_microusd.saturating_add(cost);
                        }
                    }

                    // The per-DAY fold, the only one that can answer a
                    // per-period question. Same clamped `cost` and the same
                    // blocked gate as every other spend fold here.
                    {
                        let day = r.ts_millis.div_euclid(DAY_MILLIS);
                        let days = spend_days.entry(day).or_default();
                        // Invariant 84: filed as `RunAgg::agent_id` is, so
                        // `/v1/spend` and `/v1/agents` agree on whose a
                        // refusal for identity is.
                        let akey: &str =
                            if days.contains_key(&filed) || days.len() < MAX_SPEND_AGENTS_PER_DAY {
                                &filed
                            } else {
                                // Overflow keeps the day's TOTAL correct and loses
                                // only the split, which is the right way round.
                                ""
                            };
                        let d = days.entry(akey.to_string()).or_default();
                        d.calls += counts;
                        if is_blocked(&r.decision) {
                            d.blocked += 1;
                        } else {
                            d.spent_microusd = d.spent_microusd.saturating_add(cost);
                        }
                    }
                    // FinOps savings, folded in the same pass. Only the
                    // budget-protection subset counts as blocked (avoided)
                    // spend — dlp/taint blocks are security value, not dollars
                    // (and carry cost 0 anyway).
                    if tokenfuse_core::savings::is_budget_protection(&r.decision) {
                        sav.blocked_spend_microusd =
                            sav.blocked_spend_microusd.saturating_add(cost);
                        // C2: `breaks` is bounded dedup memory, not a durable
                        // ledger — cap it at MAX_BREAK_KEYS (LRU-evicted) and
                        // let the MONOTONIC `budget_breaks` counter (which
                        // never shrinks) carry the durable "distinct breaks"
                        // history. Only a genuinely NEW (not-yet-deduped) run
                        // increments the counter and touches eviction.
                        if !sav.breaks.contains(&r.run_id) {
                            if sav.breaks.len() >= MAX_BREAK_KEYS {
                                if let Some(evict_id) = break_recency.evict_oldest() {
                                    sav.breaks.remove(&evict_id);
                                } else if let Some(any_id) = sav.breaks.iter().next().cloned() {
                                    // Defensive fallback (mirrors the `runs`
                                    // eviction fallback above): `break_recency`
                                    // isn't seeded from a persisted snapshot
                                    // (no per-entry timestamp to seed from), so
                                    // it can start cold while `breaks` is
                                    // already at cap right after a restart.
                                    sav.breaks.remove(&any_id);
                                }
                            }
                            sav.breaks.insert(r.run_id.clone());
                            sav.budget_breaks = sav.budget_breaks.saturating_add(1);
                        }
                        break_recency.touch(r.run_id.clone());
                    }
                    // C3: cache and router savings are a customer-facing
                    // headline (`/v1/savings.total_saved_microusd`), so only
                    // the REAL decision each dimension can legitimately carry
                    // may contribute (mirrors `agg.cache_hits`' own gate
                    // above). A semantic-cache hit returns early on its own
                    // `cache_hit` row, so an `allow` row's `saved_microusd`
                    // can only be the model router's avoided spend; any other
                    // decision (a block, or an unrecognized string) is
                    // untrusted here and must not credit either dimension.
                    // Without this, any principal could POST
                    // `{"decision":"anything","saved_microusd":huge}` and
                    // inflate the all-time "Saved" headline for free.
                    match r.decision.as_str() {
                        "cache_hit" => {
                            sav.cache_saved_microusd =
                                sav.cache_saved_microusd.saturating_add(saved);
                        }
                        "allow" => {
                            sav.router_saved_microusd =
                                sav.router_saved_microusd.saturating_add(saved);
                        }
                        _ => {}
                    }
                }
            }
            {
                let log = inner.series.entry(org.to_string()).or_default();
                for r in records {
                    log.push_back(Sample {
                        ts_millis: r.ts_millis,
                        run_id: r.run_id.clone(),
                        // C4: same clamp as above — negative sample cost could
                        // otherwise be used to deflate `spend_spike` burn-rate
                        // detection.
                        cost_microusd: r.cost_microusd.max(0),
                        blocked: is_blocked(&r.decision),
                        call: !is_cost_only_decision(&r.decision),
                        // I1: unconditional, same as `cost_microusd` above -
                        // see `Sample::tool_calls`'s doc.
                        tool_calls: r.tool_calls.unwrap_or(0) as u64,
                    });
                }
                while log.len() > SERIES_CAP {
                    log.pop_front();
                }
            }
            // Snapshot each affected run's new aggregate for the stream.
            if let Some(runs) = inner.orgs.get(org) {
                let mut seen = HashSet::new();
                for r in records {
                    if seen.insert(r.run_id.as_str()) {
                        if let Some(a) = runs.get(&r.run_id) {
                            updated.push(a.clone());
                        }
                    }
                }
            }

            // --- Incident detection (same pass, on the just-updated state) ---
            let cfg = &self.incident_cfg;
            for r in records {
                // Effective event time: the record's own stamp, or `now` when
                // the gateway didn't set one (keeps loop windows sane in tests).
                let ts = if r.ts_millis > 0 { r.ts_millis } else { now_ms };
                // Invariant 84: a refusal for identity names no agent to any
                // detector. The claimed id did not make the call, and the
                // credential that did is not an agent id an incident or its
                // agent event can carry (agent-passport SPEC 6.1). So an
                // impersonation's runs never count toward its victim's
                // `fanout_explosion`; the gateway's own `identity_mismatch`
                // event already names the key.
                let agent = (r.decision != IDENTITY_REFUSAL && !r.agent_id.is_empty())
                    .then(|| r.agent_id.clone());

                // run_stalled (invariant 60): remember the cadence a sweep
                // will read, since this is the one detector that fires on
                // absence. The stamp is capped at the plane's own clock so a
                // forged future stamp cannot hold the detector off. A known
                // refusal or an outcome tag on this call says the run ended;
                // an unrecognised decision says neither and the run stays
                // watched.
                if cfg.stall_after_ms > 0 {
                    let ended = (is_known_decision(&r.decision) && is_blocked(&r.decision))
                        || !r.outcome.is_empty();
                    note_call_for_stall(
                        &mut inner.stall,
                        &mut inner.stall_recency,
                        org,
                        &r.run_id,
                        ts.min(now_ms),
                        ended,
                    );
                }

                // budget_exhausted (High): ≥ N BUDGET blocks per run.
                //
                // `budget_exceeded` and nothing else. This used to fire on the
                // whole `is_budget_protection` set, which also holds
                // `loop_detected`, `policy_violation`, `wasm_policy` and
                // `killed`. That set is right where it comes from: all five
                // avoid spend, so all five belong in the savings report. As
                // the trigger for an incident named "budget exhausted" it
                // states something that is simply not true, about a run that
                // may have no budget at all.
                //
                // Measured on a live cluster 2026-08-02: a run blocked three
                // times by the loop detector, with no budget ever set on it,
                // raised a High incident saying its budget was gone, and the
                // notifier mailed an operator exactly that. Worse, the loop
                // and budget thresholds are both 3 by default, so a genuine
                // `sustained_loop` could not be raised WITHOUT a false
                // `budget_exhausted` beside it. Two incidents, one cause, one
                // of them a fiction, and the fiction outranks the truth on
                // severity.
                //
                // Narrowed by the user's decision 2026-08-02. The other blocks
                // keep their own kinds: a loop is `sustained_loop`, a kill is
                // `run_killed`, and a policy block belongs to the policy
                // plane. `is_known_decision` is gone from this branch because
                // an exact comparison cannot match an unrecognized string.
                if r.decision == BUDGET_BLOCK_DECISION {
                    let n = bump_tracker(
                        &mut inner.incident_tracker,
                        &mut inner.tracker_recency,
                        org,
                        "budget_exhausted",
                        &r.run_id,
                        ts,
                        None,
                    );
                    if n >= cfg.budget_blocks {
                        let inc = upsert_incident(
                            &mut inner.incidents,
                            org,
                            "budget_exhausted",
                            // A run refused three times and one refused forty
                            // times are not the same row in a triage list; see
                            // `severity_from_magnitude`.
                            severity_from_magnitude(
                                tokenfuse_core::Severity::High,
                                n,
                                cfg.budget_blocks,
                            ),
                            &r.run_id,
                            Some(r.run_id.clone()),
                            agent.clone(),
                            ts,
                        );
                        // The amounts, for the same reason `budget_threshold`
                        // carries them: a consumer's whole question is "over by
                        // how much", and until now this event answered it with
                        // `{org, occurrences}` and nothing else. Every reader
                        // either called back for the run or, more often, showed
                        // a blank. Genaryx's Statistics tab had to read the
                        // GATEWAY's `breaker_tripped` to fill that column,
                        // because the Cloud's own exhaustion event did not say.
                        //
                        // `budget` is 0 when no central budget was ever set on
                        // the run: the block came from a gateway-side ceiling
                        // this plane never saw. The keys are then omitted
                        // rather than sent as zeros, because "no budget
                        // recorded here" and "a budget of nothing" are
                        // different facts and a 0 reads as the second.
                        let budget = inner
                            .budgets
                            .get(org)
                            .and_then(|b| b.get(&r.run_id))
                            .copied()
                            .unwrap_or(0);
                        if budget > 0 {
                            let spent = inner
                                .orgs
                                .get(org)
                                .and_then(|runs| runs.get(&r.run_id))
                                .map(|a| a.spent_microusd)
                                .unwrap_or(0);
                            exhausted_extra.insert(
                                inc.id.clone(),
                                serde_json::json!({
                                    "budget_micros": budget,
                                    "spent_micros": spent,
                                }),
                            );
                        }
                        fired.insert(inc.id.clone(), inc);
                    }
                }

                // sustained_loop (Medium): ≥ N loop_detected for a run
                // in-window. `is_known_decision` guard for the same reason as
                // `budget_exhausted` above.
                if is_known_decision(&r.decision) && r.decision == "loop_detected" {
                    let n = bump_tracker(
                        &mut inner.incident_tracker,
                        &mut inner.tracker_recency,
                        org,
                        "sustained_loop",
                        &r.run_id,
                        ts,
                        Some((now_ms, cfg.loop_window_ms)),
                    );
                    if n >= cfg.loop_repeats {
                        let inc = upsert_incident(
                            &mut inner.incidents,
                            org,
                            "sustained_loop",
                            severity_from_magnitude(
                                tokenfuse_core::Severity::Medium,
                                n,
                                cfg.loop_repeats,
                            ),
                            &r.run_id,
                            Some(r.run_id.clone()),
                            agent.clone(),
                            ts,
                        );
                        fired.insert(inc.id.clone(), inc);
                    }
                }

                // fanout_explosion (High): one agent driving ≥ N distinct runs
                // in-window. Only attributed records count — a blank agent_id
                // isn't "one agent fanning out", so unattributed runs are skipped.
                if let Some(a) = &agent {
                    let n = bump_fanout_tracker(
                        &mut inner.fanout_tracker,
                        &mut inner.fanout_recency,
                        org,
                        a,
                        &r.run_id,
                        ts,
                        now_ms,
                        cfg.fanout_window_ms,
                    );

                    // Against the agent's OWN habit, since 2026-08-03, for the
                    // reason `spend_spike` was rewritten the same day: a count
                    // measures a size, and "explosion" promises a change. An
                    // agent whose ordinary job is twenty concurrent runs tripped
                    // this every window, and one that normally drives two and
                    // suddenly drove nineteen tripped nothing at all.
                    //
                    // Same three conditions, same reasoning as the spike. The
                    // floor keeps a jump from one run to four out of the mail;
                    // the multiple is what makes the word true; and an agent
                    // with no completed window of its own has not exploded, it
                    // has started, and nothing here knows its habit yet.
                    let (baseline, completed) = fanout_baseline(
                        &mut inner.fanout_history,
                        org,
                        a,
                        ts,
                        cfg.fanout_window_ms,
                        n,
                    );
                    // The point this agent had to pass to be here at all: the
                    // floor, or its own habit times the multiple, whichever is
                    // higher. Escalating against that rather than against the
                    // floor alone keeps the ladder measuring the same thing the
                    // trigger measures.
                    let trigger = cfg
                        .fanout_runs
                        .max(baseline.saturating_mul(cfg.fanout_multiple));
                    let exploding = completed >= 2
                        && n >= cfg.fanout_runs
                        && n >= baseline.saturating_mul(cfg.fanout_multiple);

                    let key = (org.to_string(), a.clone());
                    let was = inner.fanout_active.get(&key).copied().unwrap_or(false);
                    if exploding && !was {
                        let inc = upsert_incident(
                            &mut inner.incidents,
                            org,
                            "fanout_explosion",
                            severity_from_magnitude(tokenfuse_core::Severity::High, n, trigger),
                            a,
                            None,
                            Some(a.clone()),
                            ts,
                        );
                        fanout_extra.insert(
                            inc.id.clone(),
                            serde_json::json!({
                                "runs_in_window": n,
                                "baseline_runs_per_window": baseline,
                                "multiple": n.checked_div(baseline).unwrap_or(0),
                                "window_ms": cfg.fanout_window_ms,
                                "windows_of_history": completed,
                            }),
                        );
                        fired.insert(inc.id.clone(), inc);
                    }
                    if exploding != was {
                        inner.fanout_active.insert(key, exploding);
                    }
                }

                // budget_threshold (Medium): the run's spend crossed
                // `alert_pct` of its budget: the "approaching the line"
                // signal `/v1/alerts` has always computed as STATE, raised
                // here as an EVENT so a consumer outside this process can
                // subscribe to it instead of polling.
                //
                // Unlike the four detectors above, this condition is
                // LEVEL-triggered: once `spent/budget` is over the line it
                // stays over for the rest of the run, because spend never goes
                // down. Firing it the way they fire would write one line per
                // call into the shared event log for the rest of the run, and
                // that log is what saturates first in this stack (~0.4 KB per
                // decision). So the incident's own EXISTENCE is the edge: the
                // event fires on the transition into the alerting state and
                // never again, including across a restart, since incidents
                // ride in the snapshot. `set_budget` clears it, because a new
                // budget is a new line to cross.
                let budget = inner
                    .budgets
                    .get(org)
                    .and_then(|b| b.get(&r.run_id))
                    .copied()
                    .unwrap_or(0);
                if budget > 0 {
                    let spent = inner
                        .orgs
                        .get(org)
                        .and_then(|runs| runs.get(&r.run_id))
                        .map(|a| a.spent_microusd)
                        .unwrap_or(0);
                    let id = incident_id("budget_threshold", &r.run_id);
                    let already = inner
                        .incidents
                        .get(org)
                        .is_some_and(|m| m.contains_key(&id));
                    if !already && (spent as f64 / budget as f64) >= self.alert_pct {
                        let inc = upsert_incident(
                            &mut inner.incidents,
                            org,
                            "budget_threshold",
                            tokenfuse_core::Severity::Medium,
                            &r.run_id,
                            Some(r.run_id.clone()),
                            agent.clone(),
                            ts,
                        );
                        // The message a consumer writes is "80% of $2.00", so
                        // the event carries both numbers rather than making
                        // every reader call back for them.
                        threshold_extra.insert(
                            inc.id.clone(),
                            serde_json::json!({
                                "budget_micros": budget,
                                "spent_micros": spent,
                            }),
                        );
                        fired.insert(inc.id.clone(), inc);
                    }
                }
            }

            // spend_spike (High): the org's last minute against ITS OWN recent
            // normal, from the SAME sample log `series()` buckets, not a second
            // time-series.
            //
            // Until 2026-08-03 this compared the minute against a fixed rate,
            // which is a LEVEL. An org whose ordinary working day sits above
            // that line raised a "spike" continuously, and an org whose spend
            // genuinely jumped tenfold under the line raised nothing. The name
            // promised a change and the predicate measured a height.
            //
            // Three conditions, and each earns its place:
            //
            //   - a FLOOR (`spend_per_min_micros`), because without one a jump
            //     from a rounding error to twice a rounding error is an
            //     infinite multiple;
            //   - a MULTIPLE of the org's own baseline, which is what makes the
            //     word "spike" true;
            //   - some HISTORY, because an org whose first ever minute is
            //     expensive has not spiked, it has arrived, and this process
            //     has no idea what normal is for it yet.
            //
            // A baseline of zero is deliberately allowed to trip: an org that
            // was idle and is suddenly spending IS the runaway case this exists
            // for, and the floor is what keeps that honest.
            let (burn, baseline_per_min, has_history) = inner
                .series
                .get(org)
                .map(|log| {
                    let burn = burn_since(log, now_ms - SPIKE_WINDOW_MS, now_ms);
                    let base_start = now_ms - SPIKE_WINDOW_MS - cfg.spike_baseline_ms;
                    let base = burn_since(log, base_start, now_ms - SPIKE_WINDOW_MS);
                    let minutes = (cfg.spike_baseline_ms / SPIKE_WINDOW_MS).max(1);
                    // Samples are pushed in arrival order, so the front is the
                    // oldest this process still holds. Anything older than the
                    // measured minute is enough to say we have seen this org
                    // before now.
                    let seen_before = log
                        .front()
                        .is_some_and(|s| s.ts_millis < now_ms - SPIKE_WINDOW_MS);
                    (burn, base / minutes, seen_before)
                })
                .unwrap_or((0, 0, false));

            let spiking = has_history
                && burn >= cfg.spend_per_min_micros
                && burn >= baseline_per_min.saturating_mul(cfg.spike_multiple);

            // Edge-triggered, for the reason invariant 7 gives about
            // `budget_threshold`: a condition that stays true would otherwise
            // write a line into the shared event log on every ingest batch, and
            // that log is the resource this stack saturates first. The marker
            // is in memory, like the other trackers here, so a restart during a
            // spike can emit one more event. That is the honest trade: the
            // alternative is deleting the incident when the spike ends, which
            // would take it off the console before anyone had seen it.
            let was_spiking = inner.spike_active.get(org).copied().unwrap_or(false);
            if spiking && !was_spiking {
                // Same rule as the fan-out above: escalate against the line
                // this org actually had to cross, which is the floor or its own
                // normal times the multiple.
                let spike_trigger = cfg
                    .spend_per_min_micros
                    .max(baseline_per_min.saturating_mul(cfg.spike_multiple))
                    .max(0) as u64;
                let inc = upsert_incident(
                    &mut inner.incidents,
                    org,
                    "spend_spike",
                    severity_from_magnitude(
                        tokenfuse_core::Severity::High,
                        burn.max(0) as u64,
                        spike_trigger,
                    ),
                    "",
                    None,
                    None,
                    now_ms,
                );
                // The numbers a human needs to judge it, which the old event
                // did not carry: what it burned, what it usually burns, and
                // how many times over that is.
                spike_extra.insert(
                    inc.id.clone(),
                    serde_json::json!({
                        "burn_micros": burn,
                        "baseline_micros_per_min": baseline_per_min,
                        "multiple": burn.checked_div(baseline_per_min).unwrap_or(0),
                        "window_ms": SPIKE_WINDOW_MS,
                        "baseline_ms": cfg.spike_baseline_ms,
                    }),
                );
                fired.insert(inc.id.clone(), inc);
            }
            if spiking != was_spiking {
                inner.spike_active.insert(org.to_string(), spiking);
            }
        }
        for run in updated {
            let _ = self.events.send(StreamEvent::RunUpdate {
                org: org.to_string(),
                run,
            });
        }
        for (_, inc) in fired {
            // Agent-event NDJSON export (agent-passport SPEC.md §6): the four
            // P2 incident kinds map 1:1 onto the taxonomy's existing entries
            // (SPEC.md §6.2 — zero renaming). `inc.agent_id` is `None` for an
            // unattributed run (`budget_exhausted`/`sustained_loop`) or an
            // org-scoped incident (`spend_spike` is always unattributed) —
            // those events are skipped (not fabricated) and counted by
            // `Exporter::emit` itself; see `crate::events::log_outcome`-style
            // handling below (this crate has `tracing` too).
            if let Some(event_type) = agent_event_type_for_incident_kind(&inc.kind) {
                let mut data = serde_json::json!({
                    "org": inc.org,
                    "occurrences": inc.occurrences,
                });
                for extra in [
                    threshold_extra.get(&inc.id),
                    exhausted_extra.get(&inc.id),
                    spike_extra.get(&inc.id),
                    fanout_extra.get(&inc.id),
                ]
                .into_iter()
                .flatten()
                {
                    if let (Some(obj), Some(extra)) = (data.as_object_mut(), extra.as_object()) {
                        for (k, v) in extra {
                            obj.insert(k.clone(), v.clone());
                        }
                    }
                }
                let outcome = self.event_exporter.emit(
                    event_type,
                    inc.last_seen_millis,
                    inc.agent_id.as_deref(),
                    inc.run_id.as_deref(),
                    None, // on_behalf_of: not tracked by the incident aggregator
                    data,
                );
                log_event_outcome(event_type, outcome);
            }
            let _ = self.events.send(StreamEvent::Incident(inc));
        }
    }

    /// `dependency_failed` for a provider (invariant 144): fold a gateway's
    /// report of `count` failed provider calls into one incident per
    /// (site, provider). The site is the one the pushing key is bound to, read
    /// by the HTTP layer from the key and never from the body (`None` for a key
    /// bound to none). See [`Store::note_provider_failures_from_at`].
    pub fn note_provider_failures_from(
        &self,
        org: &str,
        site: Option<&str>,
        provider: &str,
        count: u64,
        detail: &str,
    ) -> Option<Incident> {
        self.note_provider_failures_from_at(org, site, provider, count, detail, now_millis())
    }

    /// [`Store::note_provider_failures_from_at`] for a key bound to no site.
    pub fn note_provider_failures_at(
        &self,
        org: &str,
        provider: &str,
        count: u64,
        detail: &str,
        now_ms: i64,
    ) -> Option<Incident> {
        self.note_provider_failures_from_at(org, None, provider, count, detail, now_ms)
    }

    /// [`Store::note_provider_failures_from`] with an explicit `now_ms`.
    /// Returns the incident when this report left the (site, provider) at or
    /// over `provider_failures` failed calls within `provider_window_ms`,
    /// `None` when it did not, the label names no provider, or `count` is zero.
    ///
    /// ONE incident per provider per reporting site, id
    /// `dependency_failed:provider:<label>` for a key bound to no site and
    /// `dependency_failed:provider:<label>@<site>` for one that is: the first
    /// report to reach the threshold opens it with the window's count as its
    /// `occurrences`, and later reports add their `count`, so a storm of a
    /// thousand failing calls is one row. A key bound to one site cannot add to
    /// another's count, or open an incident there, because the two are counted
    /// apart: the site comes from the key (invariant 65), as it does for
    /// `/v1/ingest`, and a report cannot name another. The gateway's per-call
    /// events stay as they are; each is its own run and a notifier that keys
    /// on the run mails each, which is why the console needed a row that is
    /// not.
    ///
    /// Arrival time, never the reporter's: the window is this plane's clock.
    /// Org-scoped, no run and no agent, so it is not exported to the agent
    /// event bus: the envelope requires a subject (SPEC.md 6.1) and a
    /// provider is not one, the same accepted boundary `spend_spike` has. It
    /// is broadcast on the stream, and so reaches the push pipeline, like any
    /// other incident.
    pub fn note_provider_failures_from_at(
        &self,
        org: &str,
        site: Option<&str>,
        provider: &str,
        count: u64,
        detail: &str,
        now_ms: i64,
    ) -> Option<Incident> {
        let label = provider_label(provider)?;
        let site = site.and_then(provider_label);
        let count = count.min(MAX_PROVIDER_FAILURES_PER_REPORT);
        if count == 0 {
            return None;
        }
        let threshold = self.incident_cfg.provider_failures.max(1);
        let window_ms = self.incident_cfg.provider_window_ms.max(1);
        let fired = {
            let mut guard = self.inner.write().unwrap();
            let inner = &mut *guard;
            let per_site = inner
                .provider_failures
                .entry(org.to_string())
                .or_default()
                .entry(site.clone().unwrap_or_default())
                .or_default();
            // Give back the slot of every label whose window has emptied BEFORE
            // the cap is looked at, or labels that stopped failing would fill
            // it and push a real provider into the shared bucket.
            per_site.retain(|_, buckets| {
                while buckets
                    .front()
                    .is_some_and(|(start, _)| now_ms.saturating_sub(*start) >= window_ms)
                {
                    buckets.pop_front();
                }
                !buckets.is_empty()
            });
            let reported = label.clone();
            let key = if per_site.contains_key(&label) || per_site.len() < MAX_PROVIDERS_PER_ORG {
                label
            } else {
                PROVIDER_OVERFLOW_BUCKET.to_string()
            };
            let buckets = per_site.entry(key.clone()).or_default();
            let bucket = now_ms - now_ms.rem_euclid(PROVIDER_BUCKET_MS);
            let same_bucket = buckets.back().is_some_and(|(start, _)| *start == bucket);
            if same_bucket {
                if let Some((_, failures)) = buckets.back_mut() {
                    *failures = failures.saturating_add(count);
                }
            } else {
                buckets.push_back((bucket, count));
            }
            let in_window = buckets
                .iter()
                .fold(0u64, |sum, (_, failures)| sum.saturating_add(*failures));
            if in_window < threshold {
                return None;
            }
            // One simple structure (invariant 144). Provider incidents have a
            // reserve of their own, `MAX_PROVIDER_INCIDENTS_PER_ORG` for the
            // org, which competes with no other kind in either direction
            // (`upsert_incident` leaves them out of its cap and its eviction).
            // Within it a site may have `MAX_PROVIDERS_PER_ORG` ACTIVE ones, and
            // an old, acknowledged one is not active: it gives its place back.
            // A NEW provider past either limit is filed in the shared `other`
            // bucket, which nothing counts and nothing evicts, so a failure over
            // a limit is never lost. The window trackers above forget a label
            // when its window empties and the incident does not, which is why
            // the limit is held on the incidents.
            let incidents = inner.incidents.entry(org.to_string()).or_default();
            let mut key = key;
            let mut scope = provider_scope(&key, site.as_deref());
            if key != PROVIDER_OVERFLOW_BUCKET
                && !incidents.contains_key(&incident_id("dependency_failed", &scope))
            {
                let (here, all) =
                    provider_incident_counts(incidents, site.as_deref(), now_ms, window_ms);
                let over_site = here >= MAX_PROVIDERS_PER_ORG;
                let over_reserve = !over_site
                    && all >= MAX_PROVIDER_INCIDENTS_PER_ORG
                    && !evict_oldest_finished_provider_incident(incidents, now_ms, window_ms);
                if over_site || over_reserve {
                    key = PROVIDER_OVERFLOW_BUCKET.to_string();
                    scope = provider_scope(&key, site.as_deref());
                }
            }
            let into_other = key == PROVIDER_OVERFLOW_BUCKET;
            let prior = incidents
                .get(&incident_id("dependency_failed", &scope))
                .map(|i| i.occurrences);
            let mut inc = upsert_provider_incident(&mut inner.incidents, org, &scope, now_ms);
            if let Some(stored) = inner
                .incidents
                .get_mut(org)
                .and_then(|m| m.get_mut(&inc.id))
            {
                stored.occurrences = match prior {
                    Some(before) => before.saturating_add(count),
                    None => in_window,
                };
                if into_other {
                    // A new failure must not hide behind an old acknowledgement
                    // of whatever else was filed here.
                    stored.acknowledged = false;
                }
                stored.summary = Some(provider_summary(
                    &reported,
                    site.as_deref(),
                    into_other,
                    in_window,
                    window_ms,
                    detail,
                ));
                inc = stored.clone();
            }
            inner.dirty = true;
            inc
        };
        let _ = self.events.send(StreamEvent::Incident(fired.clone()));
        Some(fired)
    }

    /// tokenfuse#312: fold a gateway's count of a provider's 401 and 403
    /// answers, for one caller, into ONE incident per (provider, caller, site),
    /// id `provider_auth_refused:<provider>:<caller>[@<site>]`, `medium`, once
    /// `provider_failures` such answers arrived within `provider_window_ms`
    /// (the same threshold and window as invariant 144's). The caller is the
    /// agent when the gateway named one (`agent://...`), else `key:<key_id>`,
    /// else `(unattributed)`. A provider refusing a credential is not ill, so
    /// this is counted apart from the provider's health incident.
    ///
    /// The incident is on the console and the API like any other. When it is
    /// opened, and only then, ONE `dependency_failed` goes on the agent-event
    /// bus under the agent (dependency `provider`, stage `response`, effect
    /// `call_failed`), so a notifier hears that a fleet's provider key was
    /// revoked or rotated without one event per call. With no agent it is not
    /// exported: the envelope needs a subject (SPEC.md 6.1).
    /// `@decided 2026-11-23`: a credential the provider refuses becomes one
    /// incident per caller and one existing-type event on the bus, not one per
    /// call. Arrival time, the site from the key, as invariant 144.
    #[allow(clippy::too_many_arguments)]
    pub fn note_provider_auth_failures_from_at(
        &self,
        org: &str,
        site: Option<&str>,
        provider: &str,
        agent_id: &str,
        key_id: &str,
        count: u64,
        now_ms: i64,
    ) -> Option<Incident> {
        let label = provider_label(provider)?;
        let site = site.and_then(provider_label);
        let count = count.min(MAX_PROVIDER_FAILURES_PER_REPORT);
        if count == 0 {
            return None;
        }
        let clean = |s: &str| -> String {
            s.chars()
                .filter(|c| !c.is_control())
                .take(AUTH_SUBJECT_MAX_CHARS)
                .collect()
        };
        let agent = Some(clean(agent_id)).filter(|a| a.starts_with("agent://") && a.len() > 8);
        let key = clean(key_id);
        // `%` and `@` are escaped, so a caller can never read as another
        // caller at another site in the incident id: `@` alone separates the site.
        let escape = |s: &str| s.replace('%', "%25").replace('@', "%40");
        let caller = match (&agent, key.is_empty()) {
            (Some(a), _) => escape(a),
            (None, false) => format!("key:{}", escape(&key)),
            (None, true) => "(unattributed)".to_string(),
        };
        let threshold = self.incident_cfg.provider_failures.max(1);
        let window_ms = self.incident_cfg.provider_window_ms.max(1);
        let opened: Option<(Incident, bool)> = {
            let mut guard = self.inner.write().unwrap();
            let inner = &mut *guard;
            let scopes = inner.provider_auth.entry(org.to_string()).or_default();
            scopes.retain(|_, buckets| {
                while buckets
                    .front()
                    .is_some_and(|(start, _)| now_ms.saturating_sub(*start) >= window_ms)
                {
                    buckets.pop_front();
                }
                !buckets.is_empty()
            });
            let mut scope = format!("{label}:{caller}");
            if let Some(site) = site.as_deref() {
                scope.push('@');
                scope.push_str(site);
            }
            let mut agent = agent;
            if !scopes.contains_key(&scope) && scopes.len() >= MAX_AUTH_SCOPES_PER_ORG {
                scope = format!("{label}:(other)");
                agent = None;
            }
            let buckets = scopes.entry(scope.clone()).or_default();
            let bucket = now_ms - now_ms.rem_euclid(PROVIDER_BUCKET_MS);
            if buckets.back().is_some_and(|(start, _)| *start == bucket) {
                if let Some((_, n)) = buckets.back_mut() {
                    *n = n.saturating_add(count);
                }
            } else {
                buckets.push_back((bucket, count));
            }
            let in_window = buckets
                .iter()
                .fold(0u64, |sum, (_, n)| sum.saturating_add(*n));
            if in_window < threshold {
                None
            } else {
                let id = incident_id(PROVIDER_AUTH_KIND, &scope);
                let prior = inner
                    .incidents
                    .get(org)
                    .and_then(|m| m.get(&id))
                    .map(|i| i.occurrences);
                let mut inc = upsert_incident(
                    &mut inner.incidents,
                    org,
                    PROVIDER_AUTH_KIND,
                    tokenfuse_core::Severity::Medium,
                    &scope,
                    None,
                    agent.clone(),
                    now_ms,
                );
                if let Some(stored) = inner
                    .incidents
                    .get_mut(org)
                    .and_then(|m| m.get_mut(&inc.id))
                {
                    stored.occurrences = match prior {
                        Some(before) => before.saturating_add(count),
                        None => in_window,
                    };
                    let minutes = (window_ms / 60_000).max(1);
                    let mut summary = format!(
                        "{label} refused the credential of {caller} on {in_window} calls in the last {minutes} min (HTTP 401 or 403)"
                    );
                    if let Some(site) = site.as_deref() {
                        summary.push_str(&format!(", reported by site {site}"));
                    }
                    stored.summary = Some(summary);
                    inc = stored.clone();
                }
                inner.dirty = true;
                Some((inc, prior.is_none()))
            }
        };
        let (inc, new) = opened?;
        if new {
            let detail = format!(
                "provider {label} refused the credential on {} calls in {} min (HTTP 401 or 403)",
                inc.occurrences,
                (window_ms / 60_000).max(1)
            );
            let mut data = tokenfuse_core::agent_event::dependency_failed_data(
                tokenfuse_core::agent_event::Dependency::Provider,
                tokenfuse_core::agent_event::DependencyStage::Response,
                tokenfuse_core::agent_event::DependencyEffect::CallFailed,
                &detail,
            );
            // Which org and site the incident belongs to, as the other incident
            // exports carry the org.
            if let Some(obj) = data.as_object_mut() {
                obj.insert("org".into(), serde_json::Value::from(inc.org.clone()));
                if let Some(site) = site.as_deref() {
                    obj.insert("site".into(), serde_json::Value::from(site));
                }
            }
            let outcome = self.event_exporter.emit(
                EventType::DependencyFailed,
                inc.last_seen_millis,
                inc.agent_id.as_deref(),
                None,
                None,
                data,
            );
            log_event_outcome(EventType::DependencyFailed, outcome);
        }
        let _ = self.events.send(StreamEvent::Incident(inc.clone()));
        Some(inc)
    }

    /// [`Store::note_provider_auth_failures_from_at`] at the current time.
    pub fn note_provider_auth_failures_from(
        &self,
        org: &str,
        site: Option<&str>,
        provider: &str,
        agent_id: &str,
        key_id: &str,
        count: u64,
    ) -> Option<Incident> {
        self.note_provider_auth_failures_from_at(
            org,
            site,
            provider,
            agent_id,
            key_id,
            count,
            now_millis(),
        )
    }

    /// `run_stalled` (invariant 60): the one detector that fires on ABSENCE,
    /// so no ingest can raise it. Driven on the wall clock by the interval
    /// task `main` spawns (see [`Store::stall_sweep_tick`]); see
    /// [`Store::sweep_stalled_at`] for the testable inner form.
    pub fn sweep_stalled(&self) -> Vec<Incident> {
        self.sweep_stalled_at(now_millis())
    }

    /// [`Store::sweep_stalled`] with an explicit `now_ms`. Returns the
    /// incidents THIS sweep raised, after they were broadcast and, once the
    /// type is on the wire, exported, so a caller can count them. Two passes
    /// under one write lock: decide over the stall map immutably, then raise;
    /// export and broadcast happen outside the lock, the `fired` shape
    /// `ingest_at` uses, because the exporter is file I/O and fail-open.
    pub fn sweep_stalled_at(&self, now_ms: i64) -> Vec<Incident> {
        let cfg = &self.incident_cfg;
        if cfg.stall_after_ms <= 0 {
            return Vec::new();
        }
        let mut fired: Vec<(Incident, serde_json::Value)> = Vec::new();
        {
            let mut guard = self.inner.write().unwrap();
            let inner = &mut *guard;
            let mut hits: Vec<(String, String, StallState)> = Vec::new();
            for ((org, run), st) in inner.stall.iter() {
                let silence_ms = now_ms.saturating_sub(st.last_ts);
                let killed = inner
                    .killed
                    .get(org)
                    .and_then(|m| m.get(run))
                    .copied()
                    .unwrap_or(false);
                let retained = inner
                    .orgs
                    .get(org)
                    .is_some_and(|runs| runs.contains_key(run));
                let already = inner
                    .incidents
                    .get(org)
                    .is_some_and(|m| m.contains_key(&incident_id("run_stalled", run)));
                let stalled = st.calls_seen >= 2
                    && !st.ended
                    && !killed
                    && retained
                    && !already
                    && silence_ms >= cfg.stall_after_ms
                    && silence_ms > st.longest_gap_ms;
                if stalled {
                    hits.push((org.clone(), run.clone(), *st));
                }
            }
            for (org, run, st) in hits {
                // `retained` held above, so the aggregate is there; the
                // default is only the type checker's demand.
                let (steps, calls) = inner
                    .orgs
                    .get(&org)
                    .and_then(|runs| runs.get(&run))
                    .map(|a| (a.steps, a.calls))
                    .unwrap_or((0, 0));
                let agent = agent_for_run(inner, &org, &run);
                let silence_ms = now_ms.saturating_sub(st.last_ts);
                let summary =
                    stall_summary(&run, agent.as_deref(), st.last_ts, silence_ms, steps, calls);
                let mut inc = upsert_incident(
                    &mut inner.incidents,
                    &org,
                    "run_stalled",
                    // Fixed, not `severity_from_magnitude`: at the transition
                    // the silence is always within one tick of the line the
                    // run had to cross, so a ladder would measure the tick,
                    // and invariant 7 means there is never a later trip to
                    // measure. The same reason `budget_threshold` is fixed.
                    tokenfuse_core::Severity::Medium,
                    &run,
                    Some(run.clone()),
                    agent,
                    now_ms,
                );
                if let Some(stored) = inner
                    .incidents
                    .get_mut(&org)
                    .and_then(|m| m.get_mut(&inc.id))
                {
                    stored.summary = Some(summary);
                    inc = stored.clone();
                }
                let data = serde_json::json!({
                    "org": inc.org,
                    "occurrences": inc.occurrences,
                    "last_call_millis": st.last_ts,
                    "silence_ms": silence_ms,
                    "stall_after_ms": cfg.stall_after_ms,
                    "longest_gap_ms": st.longest_gap_ms,
                    "calls": calls,
                    "steps": steps,
                });
                fired.push((inc, data));
            }
            if !fired.is_empty() {
                // The incident IS the once-per-run guard, and it only guards
                // across a restart if the autosave writes it.
                inner.dirty = true;
            }
        }
        let mut out = Vec::with_capacity(fired.len());
        for (inc, data) in fired {
            match agent_event_type_for_incident_kind(&inc.kind) {
                Some(event_type) => {
                    let outcome = self.event_exporter.emit(
                        event_type,
                        inc.last_seen_millis,
                        inc.agent_id.as_deref(),
                        inc.run_id.as_deref(),
                        None, // on_behalf_of: not tracked by the incident aggregator
                        data,
                    );
                    log_event_outcome(event_type, outcome);
                }
                None => {
                    // Said rather than silent, once per incident (a stall is
                    // raised once per run): a consumer of the bus will not
                    // hear about this run, and the operator should learn
                    // that from us.
                    tracing::warn!(
                        incident = %inc.id,
                        kind = %inc.kind,
                        "incident raised on the console and not exported: its kind has no agent-event type on the wire yet"
                    );
                }
            }
            let _ = self.events.send(StreamEvent::Incident(inc.clone()));
            out.push(inc);
        }
        out
    }

    /// Burn-rate buckets for a scope (whole org, or one `run`) over `window_ms`,
    /// `step_ms` wide, ending at `now_ms`.
    pub fn series(
        &self,
        org: &str,
        run: Option<&str>,
        window_ms: i64,
        step_ms: i64,
        now_ms: i64,
    ) -> Vec<SeriesBucket> {
        let step = step_ms.max(1);
        let window = window_ms.max(step);
        let start = now_ms - window;
        // Capped so a caller can never force an unbounded allocation (see
        // `MAX_SERIES_BUCKETS`); an absurd window/step combo just yields a
        // truncated series rather than crashing the process.
        let n = ((window / step).max(1) as usize).min(MAX_SERIES_BUCKETS);
        let mut buckets: Vec<SeriesBucket> = (0..n)
            .map(|i| SeriesBucket {
                t: start + i as i64 * step,
                cost_microusd: 0,
                calls: 0,
                blocked: 0,
                tool_calls: 0,
            })
            .collect();
        let inner = self.inner.read().unwrap();
        if let Some(log) = inner.series.get(org) {
            for s in log {
                if s.ts_millis < start || s.ts_millis > now_ms {
                    continue;
                }
                if run.is_some_and(|rid| s.run_id != rid) {
                    continue;
                }
                let idx = (((s.ts_millis - start) / step) as usize).min(n - 1);
                let b = &mut buckets[idx];
                // C4: samples already carry a clamped-non-negative cost (see
                // `ingest_at`), but a bucket summing many extreme values could
                // still overflow a plain `+=` in a release build.
                b.cost_microusd = b.cost_microusd.saturating_add(s.cost_microusd);
                b.calls += u64::from(s.call);
                if s.blocked {
                    b.blocked += 1;
                }
                b.tool_calls = b.tool_calls.saturating_add(s.tool_calls);
            }
        }
        buckets
    }

    /// An org's run aggregates (order unspecified; the client sorts). The
    /// `killed` flag is resolved at read time from the kill set.
    /// Per-agent spend over the last `days` UTC days, ending today.
    ///
    /// # THE FOLD THAT ACTUALLY ANSWERS "WHAT DID LAST WEEK COST"
    ///
    /// Every other spend read here is per RUN and per lifetime, so no filter on
    /// it can answer a period. `/v1/runs?since_millis=` came closest and was
    /// still wrong: it selects runs by last activity and each brings its whole
    /// life's spend, which put a day at $8,151 beside a week at $15,024 on a
    /// console screen. This sums day buckets instead, so a week is a week.
    ///
    /// # DAYS, NOT ROLLING HOURS, AND THE CALLER MUST SAY SO
    ///
    /// The buckets are whole UTC days. `days = 1` is TODAY so far, not the last
    /// twenty-four hours, and a caller that labels it "24h" is overstating by
    /// up to a day. Hour buckets over a year would be 8,760 per agent, which is
    /// the memory this store is not going to spend on a rollup.
    ///
    /// `days_covered` is what stops the other half of the misreading: a box up
    /// for three days cannot answer thirty, and a smaller number returned
    /// silently reads as a quiet month.
    pub fn spend_window(&self, org: &str, days: i64, now_millis: i64) -> WindowSpend {
        let days = days.max(1);
        let today = now_millis.div_euclid(DAY_MILLIS);
        let first = today - days + 1;
        let inner = self.inner.read().unwrap();
        let mut out = WindowSpend {
            days_requested: days,
            ..Default::default()
        };
        let mut per_agent: HashMap<&str, AgentWindowSpend> = HashMap::new();
        let mut counted_days = 0i64;
        if let Some(by_day) = inner.spend_days.get(org) {
            for (day, agents) in by_day {
                if *day < first || *day > today {
                    continue;
                }
                counted_days += 1;
                out.from_day = Some(match out.from_day {
                    Some(f) => f.min(*day),
                    None => *day,
                });
                for (agent, d) in agents {
                    out.spent_microusd = out.spent_microusd.saturating_add(d.spent_microusd);
                    out.calls += d.calls;
                    out.blocked += d.blocked;
                    let e = per_agent.entry(agent.as_str()).or_default();
                    e.agent_id.clone_from(agent);
                    e.spent_microusd = e.spent_microusd.saturating_add(d.spent_microusd);
                    e.calls += d.calls;
                    e.blocked += d.blocked;
                }
            }
        }
        out.days_covered = counted_days;
        let mut agents: Vec<AgentWindowSpend> = per_agent.into_values().collect();
        agents.sort_by(|a, b| {
            b.spent_microusd
                .cmp(&a.spent_microusd)
                .then_with(|| a.agent_id.cmp(&b.agent_id))
        });
        out.agents = agents;
        out
    }

    pub fn runs(&self, org: &str) -> Vec<RunAgg> {
        self.runs_since(org, None)
    }

    /// The caller org's runs, optionally narrowed to those still ACTIVE at or
    /// after `since_millis`.
    ///
    /// # WHAT THE WINDOW SELECTS, AND WHAT IT DOES NOT
    ///
    /// It selects runs by `last_seen_millis`, so "the last 7 days" means "runs
    /// this org touched in the last 7 days". Each run's totals are still its
    /// LIFETIME totals, because that is what this store holds: the fold is per
    /// run, not per time bucket.
    ///
    /// So a run that started three weeks ago and is still going contributes all
    /// three weeks of its spend to a 7-day window. That is a real limit and it
    /// is stated here rather than papered over, because the alternative reading
    /// ("spend incurred during the window") is the one a caller will assume if
    /// nobody says otherwise, and it would be wrong.
    ///
    /// Per-bucket spend needs a time-series fold this store does not keep. When
    /// something needs that number, it is a new shape, not a stricter filter on
    /// this one.
    pub fn runs_since(&self, org: &str, since_millis: Option<i64>) -> Vec<RunAgg> {
        let inner = self.inner.read().unwrap();
        let killed = inner.killed.get(org);
        let mut out = Vec::new();
        if let Some(runs) = inner.orgs.get(org) {
            for agg in runs.values() {
                if since_millis.is_some_and(|cutoff| agg.last_seen < cutoff) {
                    continue;
                }
                let mut a = agg.clone();
                a.killed = a.killed_by_gateway
                    || killed
                        .and_then(|k| k.get(&a.run_id))
                        .copied()
                        .unwrap_or(false);
                out.push(a);
            }
        }
        out
    }

    /// Invariant 75: the runs of `org` whose site is `site`, three fields
    /// each, for a remote site's gateway to seed its run ledger with at
    /// startup (invariant 70) through the hub's public entry. Same window
    /// as [`Store::runs_since`] (runs last seen at or after the cutoff, each
    /// with its lifetime spend) and the same killed overlay. A run belongs
    /// to the site `RunAgg::site` names, "last non-empty wins" (invariant
    /// 65), so a run another site pushed later is that site's, not this one's.
    pub fn run_spend_for_site(
        &self,
        org: &str,
        site: &str,
        since_millis: Option<i64>,
    ) -> Vec<RunSpend> {
        let inner = self.inner.read().unwrap();
        let killed = inner.killed.get(org);
        let mut out = Vec::new();
        if let Some(runs) = inner.orgs.get(org) {
            for agg in runs.values() {
                if agg.site != site {
                    continue;
                }
                if since_millis.is_some_and(|cutoff| agg.last_seen < cutoff) {
                    continue;
                }
                out.push(RunSpend {
                    run_id: agg.run_id.clone(),
                    spent_microusd: agg.spent_microusd,
                    killed: killed
                        .and_then(|k| k.get(&agg.run_id))
                        .copied()
                        .unwrap_or(false),
                });
            }
        }
        out
    }

    /// Whether `run` is a run this org has ingested telemetry for (present in
    /// the org's live run map). Used to scope a cross-org-guessable path param
    /// (like `/v1/replay/{run}`) to the caller's own org BEFORE returning
    /// anything about it, so an unknown-to-this-org run 404s rather than
    /// leaking whether the id exists for a different org.
    ///
    /// Like `runs()`, this only sees runs still retained after
    /// `MAX_RUNS_PER_ORG` LRU eviction; a long-idle run that was evicted reads
    /// as not-belonging, the same way it would already be absent from
    /// `/v1/runs`.
    pub fn run_belongs_to_org(&self, org: &str, run: &str) -> bool {
        let inner = self.inner.read().unwrap();
        inner
            .orgs
            .get(org)
            .map(|runs| runs.contains_key(run))
            .unwrap_or(false)
    }

    /// Org-wide totals. `calls`/`spent_microusd` are read from the running
    /// [`OrgTotals`] accumulator (exact over the org's full ingest history,
    /// unaffected by [`MAX_RUNS_PER_ORG`] eviction); `runs` reflects the
    /// currently-RETAINED run count (bounded by the same cap — see
    /// `Store::runs` for the live set).
    pub fn summary(&self, org: &str) -> Summary {
        let inner = self.inner.read().unwrap();
        let mut sum = Summary::default();
        if let Some(runs) = inner.orgs.get(org) {
            sum.runs = runs.len() as u64;
        }
        if let Some(totals) = inner.org_totals.get(org) {
            sum.calls = totals.calls;
            sum.spent_microusd = totals.spent_microusd;
            sum.tool_calls = totals.tool_calls;
            sum.fallback_calls = totals.fallback_calls;
            sum.basis_unreported_calls = totals.basis_unreported_calls;
            let mut models: Vec<ModelCalls> = totals
                .fallback_models
                .iter()
                .map(|(model, calls)| ModelCalls {
                    model: model.clone(),
                    calls: *calls,
                })
                .collect();
            models.sort_by(|a, b| b.calls.cmp(&a.calls).then_with(|| a.model.cmp(&b.model)));
            sum.fallback_models = models;
            sum.identity_warned_calls = totals.identity_warned_calls;
            sum.pii_calls = totals.pii_calls;
            let mut kinds: Vec<KindCalls> = totals
                .pii_kinds
                .iter()
                .map(|(kind, calls)| KindCalls {
                    kind: kind.clone(),
                    calls: *calls,
                })
                .collect();
            kinds.sort_by(|a, b| b.calls.cmp(&a.calls).then_with(|| a.kind.cmp(&b.kind)));
            sum.pii_kinds = kinds;
        }
        sum
    }

    /// An org's per-agent spend rollup, highest spend first. Folds the org's
    /// [`RunAgg`]s by `agent_id`; the empty-string agent is kept as its own
    /// (unattributed) bucket. Spend (and `tool_calls`, I1) already exclude
    /// blocked rows (that gate is applied when folding calls into
    /// `RunAgg::spent_microusd`/`RunAgg::tool_calls`).
    pub fn agents(&self, org: &str) -> Vec<AgentAgg> {
        let inner = self.inner.read().unwrap();
        let mut by_agent: HashMap<String, AgentAgg> = HashMap::new();
        if let Some(runs) = inner.orgs.get(org) {
            for agg in runs.values() {
                let a = by_agent
                    .entry(agg.agent_id.clone())
                    .or_insert_with(|| AgentAgg {
                        agent_id: agg.agent_id.clone(),
                        ..Default::default()
                    });
                // C4 defense-in-depth: `agg.spent_microusd` is already
                // saturated per-run, but folding several near-`i64::MAX` runs
                // together could still overflow a plain `+=` in a release
                // build.
                a.spent_microusd = a.spent_microusd.saturating_add(agg.spent_microusd);
                a.calls += agg.calls;
                a.runs += 1;
                if agg.last_seen > a.last_seen {
                    a.last_seen = agg.last_seen;
                }
                a.tool_calls = a.tool_calls.saturating_add(agg.tool_calls);
            }
        }
        let mut out: Vec<AgentAgg> = by_agent.into_values().collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.spent_microusd));
        out
    }

    /// An org's per-unit spend rollup, highest month-to-date spend first
    /// (all-time spend as the tie-break; docs/20-identity-map.md section 4).
    /// All-time columns fold the org's retained [`RunAgg`]s by `unit`,
    /// mirroring [`Store::agents`]'s fold-by-`agent_id` shape - with one
    /// deliberate difference at the bucketing key. Spend (and `tool_calls`,
    /// I1) already exclude blocked rows (that gate is applied when folding
    /// calls into `RunAgg::spent_microusd`/`RunAgg::tool_calls`). The
    /// `month_*` columns join in from the ingest-time [`UnitMonthAcc`] fold;
    /// see [`UnitAgg`] for how the two deliberately differ (eviction
    /// exactness, call-time attribution).
    pub fn units(&self, org: &str) -> Vec<UnitAgg> {
        self.units_at(org, now_millis())
    }

    /// [`Store::units`] with an explicit `now_ms`, so month-window reads are
    /// deterministic in tests (the same pattern [`Store::ingest_at`] sets).
    pub(crate) fn units_at(&self, org: &str, now_ms: i64) -> Vec<UnitAgg> {
        let month_now = month_key(now_ms);
        let inner = self.inner.read().unwrap();
        let mut by_unit: HashMap<String, UnitAgg> = HashMap::new();
        if let Some(runs) = inner.orgs.get(org) {
            for agg in runs.values() {
                // docs/20-identity-map.md section 3: a run with no resolved
                // unit rolls up under the literal "unassigned" bucket, not a
                // blank one - unmapped spend must stay VISIBLE, never
                // silently dropped from this aggregation.
                let key: &str = if agg.unit.is_empty() {
                    "unassigned"
                } else {
                    &agg.unit
                };
                let u = by_unit.entry(key.to_string()).or_insert_with(|| UnitAgg {
                    unit: key.to_string(),
                    ..Default::default()
                });
                // C4 defense-in-depth: same overflow guard `agents()` uses.
                u.spent_microusd = u.spent_microusd.saturating_add(agg.spent_microusd);
                u.calls += agg.calls;
                u.runs += 1;
                if agg.last_seen > u.last_seen {
                    u.last_seen = agg.last_seen;
                }
                u.tool_calls = u.tool_calls.saturating_add(agg.tool_calls);
            }
        }
        // Join the month-to-date accumulators. A unit can appear here with
        // no retained runs (all evicted under `MAX_RUNS_PER_ORG`): it still
        // gets a row, with zeroed all-time/run columns - the month figure is
        // exact and must not vanish with the run map. The converse (a run
        // bucket with no accumulator, e.g. a snapshot from before this fold
        // existed) reads as month zero.
        if let Some(months) = inner.unit_months.get(org) {
            for (unit, acc) in months {
                let u = by_unit.entry(unit.clone()).or_insert_with(|| UnitAgg {
                    unit: unit.clone(),
                    ..Default::default()
                });
                // A stale window means no traffic yet this month: report
                // zeros without mutating stored state (reads take the read
                // lock; the next ingest does the actual rollover).
                if acc.window == month_now {
                    u.month_spent_microusd = acc.spent_microusd;
                    u.month_calls = acc.calls;
                }
            }
        }
        for u in by_unit.values_mut() {
            u.month = month_now.clone();
        }
        let mut out: Vec<UnitAgg> = by_unit.into_values().collect();
        out.sort_by_key(|u| std::cmp::Reverse((u.month_spent_microusd, u.spent_microusd)));
        out
    }

    /// An org's per-owner spend rollup, highest spend first.
    ///
    /// Folds the org's retained [`RunAgg`]s by `owner`, exactly as
    /// [`Store::agents`] folds by `agent_id`. Same eviction caveat as that
    /// one: it reads the run map, which `MAX_RUNS_PER_ORG` bounds, so on an
    /// org past the cap this is "across the retained runs" rather than
    /// all-time. `OrgTotals` is the exact figure and is org-wide only; there
    /// is no per-owner exact counter and this fold does not pretend otherwise.
    ///
    /// `agents` counts DISTINCT agent ids rather than runs, because "this
    /// person is running nine agents" and "this person has had nine runs" are
    /// different facts and the first is the one asked for.
    pub fn owners(&self, org: &str) -> Vec<OwnerAgg> {
        let inner = self.inner.read().unwrap();
        let mut by_owner: HashMap<String, (OwnerAgg, HashSet<String>)> = HashMap::new();
        if let Some(runs) = inner.orgs.get(org) {
            for agg in runs.values() {
                // Unattributed spend keeps a visible bucket under a literal
                // id, never a blank key: docs/20 section 3's rule for units,
                // and it applies here for the same reason. A blank row in a
                // list of people reads as a rendering fault; "unassigned"
                // reads as the answer it is.
                let key: &str = if agg.owner.is_empty() {
                    "unassigned"
                } else {
                    &agg.owner
                };
                let (o, seen) = by_owner.entry(key.to_string()).or_insert_with(|| {
                    (
                        OwnerAgg {
                            owner: key.to_string(),
                            ..Default::default()
                        },
                        HashSet::new(),
                    )
                });
                // C4 defense-in-depth: the same overflow guard `agents()` and
                // `units()` use.
                o.spent_microusd = o.spent_microusd.saturating_add(agg.spent_microusd);
                o.calls += agg.calls;
                o.runs += 1;
                if agg.last_seen > o.last_seen {
                    o.last_seen = agg.last_seen;
                }
                o.tool_calls = o.tool_calls.saturating_add(agg.tool_calls);
                // An untagged run contributes no agent, rather than an empty
                // string that would count as one; nor does a run filed under
                // a credential (invariant 84): a key is not an agent.
                if !agg.agent_id.is_empty() && !is_credential_bucket(&agg.agent_id) {
                    seen.insert(agg.agent_id.clone());
                }
            }
        }
        let mut out: Vec<OwnerAgg> = by_owner
            .into_values()
            .map(|(mut o, seen)| {
                o.agents = seen.len() as u64;
                o
            })
            .collect();
        out.sort_by_key(|o| std::cmp::Reverse(o.spent_microusd));
        out
    }

    /// An org's per-site (gateway) ingest rollup, most-recently-heard-from
    /// first (invariant 65).
    ///
    /// Unlike [`Store::units`]/[`Store::owners`], nothing is folded from
    /// [`RunAgg`] here: [`Inner::gateways`] already keeps the exact per-push
    /// accumulator, keyed by site, so this is a direct read with no
    /// eviction caveat.
    pub fn gateways(&self, org: &str) -> Vec<GatewayAgg> {
        let inner = self.inner.read().unwrap();
        let mut out: Vec<GatewayAgg> = inner
            .gateways
            .get(org)
            .map(|sites| {
                sites
                    .iter()
                    .map(|(site, acc)| GatewayAgg {
                        site: site.clone(),
                        spent_microusd: acc.spent_microusd,
                        calls: acc.calls,
                        tool_calls: acc.tool_calls,
                        pushes: acc.pushes,
                        first_push_millis: acc.first_push_millis,
                        last_push_millis: acc.last_push_millis,
                        last_record_millis: acc.last_record_millis,
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Most-recently-heard-from first (the "which sites need attention"
        // question), site name as the tiebreak so the order is stable.
        out.sort_by(|a, b| {
            b.last_push_millis
                .cmp(&a.last_push_millis)
                .then_with(|| a.site.cmp(&b.site))
        });
        out
    }

    /// An org's live FinOps savings totals (blocked/avoided spend + cache
    /// savings + router savings). Accumulated incrementally in
    /// [`Store::ingest`] and persisted.
    pub fn savings(&self, org: &str) -> SavingsSummary {
        let inner = self.inner.read().unwrap();
        let acc = inner.savings.get(org);
        let blocked = acc.map(|a| a.blocked_spend_microusd).unwrap_or(0);
        let cache = acc.map(|a| a.cache_saved_microusd).unwrap_or(0);
        let router = acc.map(|a| a.router_saved_microusd).unwrap_or(0);
        // C2: read the MONOTONIC counter, not `breaks.len()` — `breaks` is now
        // bounded/LRU-evicted dedup memory (see `SavingsAcc::breaks`), so its
        // length would undercount once eviction has happened.
        let breaks = acc.map(|a| a.budget_breaks).unwrap_or(0);
        SavingsSummary {
            blocked_spend_microusd: blocked,
            cache_saved_microusd: cache,
            router_saved_microusd: router,
            budget_breaks: breaks,
            total_saved_microusd: blocked.saturating_add(cache).saturating_add(router),
        }
    }

    /// An org's per-`decision` occurrence tally (every ingested record's wire
    /// `decision`, blocked or not). The compliance evidence pack projects the
    /// control catalog against this. Empty for an org with no telemetry.
    pub fn decision_counts(&self, org: &str) -> BTreeMap<String, u64> {
        let inner = self.inner.read().unwrap();
        inner
            .decision_counts
            .get(org)
            .map(|m| m.iter().map(|(k, v)| (k.clone(), *v)).collect())
            .unwrap_or_default()
    }

    /// An org's open incidents folded by `kind` (one count per distinct
    /// incident, matching how `incidents()` aggregates them). Feeds the
    /// incident evidence column of the compliance report.
    pub fn incident_kind_counts(&self, org: &str) -> BTreeMap<String, u64> {
        let inner = self.inner.read().unwrap();
        let mut out: BTreeMap<String, u64> = BTreeMap::new();
        if let Some(m) = inner.incidents.get(org) {
            for inc in m.values() {
                *out.entry(inc.kind.clone()).or_insert(0) += 1;
            }
        }
        out
    }

    /// An org's open incidents, most-recently-seen first.
    pub fn incidents(&self, org: &str) -> Vec<Incident> {
        let inner = self.inner.read().unwrap();
        let mut out: Vec<Incident> = inner
            .incidents
            .get(org)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        out.sort_by_key(|i| std::cmp::Reverse(i.last_seen_millis));
        out
    }

    /// Acknowledge an incident (admin action). Returns whether it existed.
    pub fn ack_incident(&self, org: &str, id: &str) -> bool {
        let mut inner = self.inner.write().unwrap();
        let mut found = false;
        if let Some(inc) = inner.incidents.get_mut(org).and_then(|m| m.get_mut(id)) {
            inc.acknowledged = true;
            found = true;
        }
        if found {
            inner.dirty = true;
        }
        found
    }

    /// [`Store::ack_incident`] plus its `control.incident_ack` audit entry,
    /// folded into ONE write-lock acquisition (see [`append_audit_locked`]'s
    /// doc) — the HTTP `ack_incident` handler uses this instead of two separate
    /// locked calls. Preserves the not-found → `false` behavior: no audit entry
    /// is written for an unknown incident id.
    pub fn ack_incident_audited(&self, org: &str, id: &str, actor: &str) -> bool {
        let mut inner = self.inner.write().unwrap();
        let mut found = false;
        if let Some(inc) = inner.incidents.get_mut(org).and_then(|m| m.get_mut(id)) {
            inc.acknowledged = true;
            found = true;
        }
        if found {
            inner.dirty = true;
            append_audit_locked(&mut inner, org, actor, "control.incident_ack", id, "");
        }
        found
    }

    /// Record a finding that ANOTHER service in the stack detected, as an
    /// incident this plane carries but did not measure.
    ///
    /// This exists because the phone's behaviour axis was capped at the four
    /// thresholds TokenFuse trips itself, while the twenty detectors that
    /// actually watch agent conduct live in Idryx and could reach a SIEM but
    /// not the operator's pocket. Rather than teach this plane to detect
    /// shadow tools or exfiltration, it accepts the finding and says who found
    /// it: `source` is stamped on every incident created here and is never set
    /// on one of our own, so nothing can quietly present a borrowed detection
    /// as a measured one.
    ///
    /// Deduped exactly like a detector trip, on `(kind, subject)`, so a
    /// detector that keeps reporting the same finding raises `occurrences`
    /// instead of a new row. An `agent://` subject is attributed as the agent,
    /// which is what makes these findings join the per-agent view the money
    /// screen already draws.
    pub fn record_external_finding(
        &self,
        org: &str,
        reported_by: &str,
        f: FindingInput<'_>,
    ) -> Result<Incident, ReservedIncidentId> {
        let FindingInput {
            source,
            detector,
            severity,
            subject,
            summary,
            ts_millis,
        } = f;
        // Refused before anything is taken or written: see
        // [`is_reserved_incident_id`].
        if is_reserved_incident_id(detector, subject) {
            return Err(ReservedIncidentId);
        }
        let agent_id = subject.starts_with("agent://").then(|| subject.to_string());
        let mut inner = self.inner.write().unwrap();
        let inc = upsert_incident(
            &mut inner.incidents,
            org,
            detector,
            severity,
            subject,
            None,
            agent_id,
            ts_millis,
        );
        if let Some(stored) = inner
            .incidents
            .get_mut(org)
            .and_then(|m| m.get_mut(&inc.id))
        {
            stored.source = Some(source.to_string());
            if !summary.is_empty() {
                stored.summary = Some(summary.to_string());
            }
            let out = stored.clone();
            append_audit_locked(
                &mut inner,
                org,
                reported_by,
                "control.finding_recorded",
                &out.id,
                source,
            );
            inner.dirty = true;
            return Ok(out);
        }
        inner.dirty = true;
        Ok(inc)
    }

    /// Atomically decide whether to push for an incident and, if so, stamp its
    /// `last_notified_millis`. This makes that field the SINGLE source of truth
    /// for push dedup (see `push.rs`): returns `true` only when more than
    /// `window_ms` has passed since the last push (and then records `now_ms`).
    pub fn mark_incident_notified(&self, org: &str, id: &str, now_ms: i64, window_ms: i64) -> bool {
        let mut inner = self.inner.write().unwrap();
        let mut notify = false;
        if let Some(inc) = inner.incidents.get_mut(org).and_then(|m| m.get_mut(id)) {
            if now_ms - inc.last_notified_millis > window_ms {
                inc.last_notified_millis = now_ms;
                notify = true;
            }
        }
        if notify {
            inner.dirty = true;
        }
        notify
    }

    /// Append a control-plane mutation to `org`'s tamper-evident audit chain,
    /// linking it to the current tip and stamping it with the store's wall
    /// clock. In-memory and infallible: callers log the action *after* the
    /// mutation succeeds, and an append never fails the mutation.
    ///
    /// Calling this as a SEPARATE step after a mutation (two lock
    /// acquisitions) leaves a window where a crash, or the periodic autosave,
    /// can persist the mutation with no matching audit entry — undercutting
    /// the "tamper-evident audit of every mutation" contract. The HTTP
    /// mutation handlers (`kill`, `set_budget`, `ack_incident`, `pair`) use the
    /// `*_audited` store methods below instead, which do the mutation and this
    /// append under ONE write-lock acquisition. This method remains for
    /// standalone audit writes (and tests) that have no paired mutation.
    pub fn audit_append(&self, org: &str, actor: &str, action: &str, subject: &str, detail: &str) {
        let mut inner = self.inner.write().unwrap();
        inner.dirty = true;
        append_audit_locked(&mut inner, org, actor, action, subject, detail);
    }

    /// `org`'s audit chain, oldest first (append order). Empty when the org has
    /// logged no mutations.
    pub fn audit(&self, org: &str) -> Vec<AuditEntry> {
        self.inner
            .read()
            .unwrap()
            .audit
            .get(org)
            .cloned()
            .unwrap_or_default()
    }

    /// Verify `org`'s audit chain end-to-end. `Ok(())` if intact (or empty);
    /// `Err(index)` at the first broken link.
    pub fn audit_verify(&self, org: &str) -> Result<(), usize> {
        let inner = self.inner.read().unwrap();
        match inner.audit.get(org) {
            Some(chain) => audit::verify_chain(chain),
            None => Ok(()),
        }
    }

    /// `org`'s chain tip, for a manifest signed outside the store's lock (the
    /// keyryx signer, invariant 130). The zero tip for an org with no chain.
    pub fn audit_tip(&self, org: &str) -> crate::audit_sign::ChainTip {
        let inner = self.inner.read().unwrap();
        crate::audit_sign::ChainTip::of(inner.audit.get(org).map(Vec::as_slice).unwrap_or(&[]))
    }

    /// A cryptographically-signed manifest over `org`'s audit chain tip, signed
    /// with `key` and stamped `now_ms`. Derived on demand from the persisted
    /// chain (nothing new is stored); an empty chain still yields a valid signed
    /// zero-tip manifest. See [`crate::audit_sign::build_signed_manifest`].
    pub fn audit_manifest(
        &self,
        org: &str,
        key: &SigningKey,
        now_ms: i64,
    ) -> crate::audit_sign::AuditManifest {
        let inner = self.inner.read().unwrap();
        let empty = Vec::new();
        let chain = inner.audit.get(org).unwrap_or(&empty);
        crate::audit_sign::build_signed_manifest(org, chain, key, now_ms)
    }

    /// Mark a run killed for an org; gateways poll this and hard-stop it.
    pub fn kill(&self, org: &str, run: &str) {
        let agent = {
            let mut inner = self.inner.write().unwrap();
            inner.dirty = true;
            inner
                .killed
                .entry(org.to_string())
                .or_default()
                .insert(run.to_string(), true);
            agent_for_run(&inner, org, run)
        };
        self.emit_run_killed(org, run, agent.as_deref(), None);
        let _ = self.events.send(StreamEvent::Kill {
            org: org.to_string(),
            run: run.to_string(),
        });
    }

    /// Export the `run_killed` agent-event (agent-passport SPEC.md §6.2).
    ///
    /// Always calls the exporter, even with no attributed agent, so the skip
    /// is COUNTED by `Exporter::emit` rather than silently dropped at the call
    /// site, the same rule the incident export path follows for
    /// `spend_spike`. Emitted outside the write lock: this is file I/O, and
    /// the exporter is fail-open, so a kill is never delayed or lost because
    /// the event log is unwritable.
    fn emit_run_killed(&self, org: &str, run: &str, agent: Option<&str>, actor: Option<&str>) {
        let data = match actor {
            Some(actor) => serde_json::json!({ "org": org, "actor": actor }),
            None => serde_json::json!({ "org": org }),
        };
        let outcome = self.event_exporter.emit(
            EventType::RunKilled,
            now_millis(),
            agent,
            Some(run),
            None, // on_behalf_of: not tracked per run
            data,
        );
        log_event_outcome(EventType::RunKilled, outcome);
    }

    /// [`Store::kill`] plus its `control.kill` audit entry, folded into ONE
    /// write-lock acquisition (see [`append_audit_locked`]'s doc) — the HTTP
    /// `kill` handler uses this instead of calling `kill` then `audit_append` as
    /// two separate locked sections.
    pub fn kill_audited(&self, org: &str, run: &str, actor: &str) {
        let agent = {
            let mut inner = self.inner.write().unwrap();
            inner.dirty = true;
            inner
                .killed
                .entry(org.to_string())
                .or_default()
                .insert(run.to_string(), true);
            append_audit_locked(&mut inner, org, actor, "control.kill", run, "mode=hard");
            agent_for_run(&inner, org, run)
        };
        self.emit_run_killed(org, run, agent.as_deref(), Some(actor));
        let _ = self.events.send(StreamEvent::Kill {
            org: org.to_string(),
            run: run.to_string(),
        });
    }

    /// The run ids an org has killed.
    pub fn kills(&self, org: &str) -> Vec<String> {
        let inner = self.inner.read().unwrap();
        inner
            .killed
            .get(org)
            .map(|m| {
                m.iter()
                    .filter(|(_, &k)| k)
                    .map(|(run, _)| run.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Set a centrally-managed budget (microdollars) for a run; gateways poll
    /// this and apply it over the client-supplied budget.
    pub fn set_budget(&self, org: &str, run: &str, micros: i64) {
        {
            let mut inner = self.inner.write().unwrap();
            inner.dirty = true;
            inner
                .budgets
                .entry(org.to_string())
                .or_default()
                .insert(run.to_string(), micros);
            clear_budget_threshold_locked(&mut inner, org, run);
        }
        let _ = self.events.send(StreamEvent::Budget {
            org: org.to_string(),
            run: run.to_string(),
            budget_micros: micros,
        });
    }

    /// [`Store::set_budget`] plus its `control.set_budget` audit entry, folded
    /// into ONE write-lock acquisition (see [`append_audit_locked`]'s doc) — the
    /// HTTP `set_budget` handler uses this instead of two separate locked calls.
    pub fn set_budget_audited(&self, org: &str, run: &str, micros: i64, actor: &str) {
        {
            let mut inner = self.inner.write().unwrap();
            inner.dirty = true;
            inner
                .budgets
                .entry(org.to_string())
                .or_default()
                .insert(run.to_string(), micros);
            append_audit_locked(
                &mut inner,
                org,
                actor,
                "control.set_budget",
                run,
                &format!("budget_micros={micros}"),
            );
            clear_budget_threshold_locked(&mut inner, org, run);
        }
        let _ = self.events.send(StreamEvent::Budget {
            org: org.to_string(),
            run: run.to_string(),
            budget_micros: micros,
        });
    }

    /// An org's run → budget-micros overrides.
    pub fn budgets(&self, org: &str) -> HashMap<String, i64> {
        let inner = self.inner.read().unwrap();
        inner.budgets.get(org).cloned().unwrap_or_default()
    }

    /// Set a centrally-managed monthly budget (microdollars) override for a
    /// unit (docs/20-identity-map.md section 4); gateways poll
    /// `/v1/unit-budgets` and apply it over the identity map's own
    /// `budget_usd_month`. Mirrors [`Store::set_budget`] (run-scoped).
    pub fn set_unit_budget(&self, org: &str, unit: &str, micros: i64) {
        let mut inner = self.inner.write().unwrap();
        inner.dirty = true;
        inner
            .unit_budgets
            .entry(org.to_string())
            .or_default()
            .insert(unit.to_string(), micros);
    }

    /// [`Store::set_unit_budget`] plus its `control.unit_budget_set` audit
    /// entry, folded into ONE write-lock acquisition (see
    /// [`append_audit_locked`]'s doc) - mirrors [`Store::set_budget_audited`].
    /// A distinguishable action name (`control.unit_budget_set`, vs.
    /// `control.set_budget` for a run) keeps the two mutation kinds tell-apart-
    /// able on the audit trail.
    pub fn set_unit_budget_audited(&self, org: &str, unit: &str, micros: i64, actor: &str) {
        let mut inner = self.inner.write().unwrap();
        inner.dirty = true;
        inner
            .unit_budgets
            .entry(org.to_string())
            .or_default()
            .insert(unit.to_string(), micros);
        append_audit_locked(
            &mut inner,
            org,
            actor,
            "control.unit_budget_set",
            unit,
            &format!("budget_micros={micros}"),
        );
    }

    /// An org's unit → budget-micros overrides (gateways poll
    /// `/v1/unit-budgets`; see
    /// `crates/gateway/src/cloudsink.rs::spawn_unit_budget_poller`).
    pub fn unit_budgets(&self, org: &str) -> HashMap<String, i64> {
        let inner = self.inner.read().unwrap();
        inner.unit_budgets.get(org).cloned().unwrap_or_default()
    }

    /// Runs whose spend has reached `pct` (0..1) of a set budget. Only runs with
    /// a central budget override (> 0) are considered.
    pub fn alerts(&self, org: &str, pct: f64) -> Vec<Alert> {
        let inner = self.inner.read().unwrap();
        let mut out = Vec::new();
        let Some(budgets) = inner.budgets.get(org) else {
            return out;
        };
        let runs = inner.orgs.get(org);
        let killed = inner.killed.get(org);
        for (run, &budget) in budgets {
            if budget <= 0 {
                continue;
            }
            let spent = runs
                .and_then(|m| m.get(run))
                .map(|a| a.spent_microusd)
                .unwrap_or(0);
            let fraction = spent as f64 / budget as f64;
            if fraction >= pct {
                out.push(Alert {
                    run_id: run.clone(),
                    spent_microusd: spent,
                    budget_micros: budget,
                    fraction,
                    killed: killed.and_then(|k| k.get(run)).copied().unwrap_or(false),
                });
            }
        }
        out
    }

    /// Durably write a JSON snapshot to `path` (invariant 172): see
    /// [`crate::state`].
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let data = {
            let inner = self.inner.read().unwrap();
            let snap = SnapshotRef {
                orgs: &inner.orgs,
                killed: &inner.killed,
                budgets: &inner.budgets,
                unit_budgets: &inner.unit_budgets,
                devices: &inner.devices,
                nonces: &inner.nonces,
                savings: &inner.savings,
                spend_days: &inner.spend_days,
                unit_months: &inner.unit_months,
                gateways: &inner.gateways,
                decision_counts: &inner.decision_counts,
                incidents: &inner.incidents,
                audit: &inner.audit,
                org_totals: &inner.org_totals,
            };
            serde_json::to_vec(&snap)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        };
        crate::state::persist(&mut crate::state::RealDisk, path, &data)
    }

    /// Load a snapshot from `path` into the store. A missing file is a clean
    /// start, not an error.
    pub fn load(&self, path: &Path) -> std::io::Result<()> {
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        self.install(&data)
    }

    /// Replace the store's state with the snapshot in `data`. Changes nothing
    /// when it does not parse (`InvalidData`).
    pub(crate) fn install(&self, data: &[u8]) -> std::io::Result<()> {
        let snap: SnapshotOwned = serde_json::from_slice(data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut inner = self.inner.write().unwrap();
        inner.orgs = snap.orgs;
        inner.killed = snap.killed;
        inner.budgets = snap.budgets;
        inner.unit_budgets = snap.unit_budgets;
        // Invariant 132: a snapshot from before the digest keying holds each
        // device under its raw token. Hash those now and mark the state dirty,
        // so the next save writes the digest form and the token leaves the file.
        let mut migrated = false;
        inner.devices = snap
            .devices
            .into_iter()
            .map(|(key, device)| {
                if key.starts_with("sha256:") {
                    (key, device)
                } else {
                    migrated = true;
                    (digest(&key), device)
                }
            })
            .collect();
        if migrated {
            inner.dirty = true;
        }
        // Nonces outside the signature window can no longer be replayed inside
        // it, so they are dropped here rather than kept forever.
        let now = now_millis() / 1000;
        inner.nonces = snap
            .nonces
            .into_iter()
            .filter_map(|(device, ring)| {
                let kept: VecDeque<(String, i64)> = ring
                    .into_iter()
                    .filter(|(_, ts)| (now - ts).abs() <= devices::SIGNATURE_WINDOW_SECS)
                    .collect();
                (!kept.is_empty()).then_some((device, kept))
            })
            .collect();
        inner.savings = snap.savings;
        inner.spend_days = snap.spend_days;
        inner.unit_months = snap.unit_months;
        inner.gateways = snap.gateways;
        inner.decision_counts = snap.decision_counts;
        inner.incidents = snap.incidents;
        inner.audit = snap.audit;

        // C2: `budget_breaks` is the durable, monotonic counter (see
        // `SavingsAcc`'s doc); older snapshots only carried the `breaks`
        // dedup set and deserialize `budget_breaks` to its `#[serde(default)]`
        // of `0`. Backfill from `breaks.len()` when it's the larger of the
        // two — a pre-fix snapshot's `breaks` was never evicted, so this
        // recovers the exact historical count; a post-fix snapshot's counter
        // is already >= its (possibly-evicted-down) `breaks.len()`, so this
        // is a no-op for those.
        for acc in inner.savings.values_mut() {
            let observed = acc.breaks.len() as u64;
            if observed > acc.budget_breaks {
                acc.budget_breaks = observed;
            }
        }

        // Pre-existing snapshots (from before MAX_RUNS_PER_ORG eviction
        // landed) have no `org_totals` entry for an org; since their `orgs`
        // map was never evicted, summing it recovers EXACT historical totals
        // — a strictly better default than zero. Post-fix snapshots already
        // carry an accurate `org_totals` per org (accumulated independently
        // of eviction, see `ingest_at`) and are used as-is.
        let mut org_totals = snap.org_totals;
        for (org, runs) in &inner.orgs {
            org_totals.entry(org.clone()).or_insert_with(|| {
                let mut t = OrgTotals::default();
                for agg in runs.values() {
                    t.calls += agg.calls;
                    // C4 defense-in-depth: see the `agents()` note above.
                    t.spent_microusd = t.spent_microusd.saturating_add(agg.spent_microusd);
                }
                t
            });
        }
        inner.org_totals = org_totals;

        // C7: don't blindly trust a possibly-corrupt/tampered snapshot — after
        // installing it, verify every org's audit chain end-to-end and warn
        // (with the org and the first broken index) if one fails. The
        // snapshot file is local-only and 0600 (see `crate::state::RealDisk`), so
        // this only SURFACES a problem; it never refuses to load.
        for (org, chain) in &inner.audit {
            if let Err(break_index) = audit::verify_chain(chain) {
                tracing::warn!(
                    org = %org,
                    break_index,
                    "audit chain failed verification on load (possibly corrupt or tampered snapshot)"
                );
            }
        }

        // Seed the run-recency index (ephemeral, not persisted) from the
        // loaded runs, ordered by each RunAgg's own `last_seen`, so an
        // eviction shortly after a restart still prefers the actually-oldest
        // run rather than an arbitrary HashMap iteration order. Best effort:
        // `last_seen` is the record's own (client-supplied) timestamp, not a
        // perfect proxy for server-side touch order, but far better than no
        // ordering at all.
        let seed: Vec<(String, Vec<String>)> = inner
            .orgs
            .iter()
            .map(|(org, runs)| {
                let mut ids: Vec<(String, i64)> = runs
                    .values()
                    .map(|a| (a.run_id.clone(), a.last_seen))
                    .collect();
                ids.sort_by_key(|(_, last_seen)| *last_seen);
                (org.clone(), ids.into_iter().map(|(id, _)| id).collect())
            })
            .collect();
        inner.run_recency.clear();
        for (org, ids) in seed {
            let idx = inner.run_recency.entry(org).or_default();
            for id in ids {
                idx.touch(id);
            }
        }
        Ok(())
    }

    /// Register a pending one-time pairing code (fixing the device's org/role).
    pub fn create_pairing(&self, code: &str, org: &str, role: &str, expires_unix: i64) {
        let mut inner = self.inner.write().unwrap();
        inner.pairings.insert(
            code.to_string(),
            Pairing {
                org: org.to_string(),
                role: role.to_string(),
                expires_unix,
            },
        );
    }

    /// Redeem a pairing code (one-time): if it exists and is unexpired, register
    /// a device keyed by `token` and return it. `None` for an unknown/expired
    /// code — the code is consumed either way if present.
    #[allow(clippy::too_many_arguments)]
    pub fn redeem_pairing(
        &self,
        code: &str,
        now_unix: i64,
        device_id: String,
        token: String,
        pubkey_b64: String,
        name: String,
        platform: String,
    ) -> Option<Device> {
        let mut inner = self.inner.write().unwrap();
        let pairing = inner.pairings.remove(code)?;
        if pairing.expires_unix < now_unix {
            return None;
        }
        let device = Device {
            device_id,
            org: pairing.org,
            role: pairing.role,
            name,
            platform,
            pubkey_b64,
            apns_token: None,
        };
        inner.dirty = true;
        inner.devices.insert(digest(&token), device.clone());
        Some(device)
    }

    /// [`Store::redeem_pairing`] plus its `control.pair` audit entry, folded
    /// into ONE write-lock acquisition (see [`append_audit_locked`]'s doc) — the
    /// HTTP `pair` handler uses this instead of a separate `audit_append` call.
    /// The device self-redeemed (no bearer auth — the code was the credential,
    /// checked at `pair/new`), so the audit actor is the device itself.
    #[allow(clippy::too_many_arguments)]
    pub fn redeem_pairing_audited(
        &self,
        code: &str,
        now_unix: i64,
        device_id: String,
        token: String,
        pubkey_b64: String,
        name: String,
        platform: String,
    ) -> Option<Device> {
        let mut inner = self.inner.write().unwrap();
        let pairing = inner.pairings.remove(code)?;
        if pairing.expires_unix < now_unix {
            return None;
        }
        let device = Device {
            device_id,
            org: pairing.org,
            role: pairing.role,
            name,
            platform,
            pubkey_b64,
            apns_token: None,
        };
        inner.dirty = true;
        inner.devices.insert(digest(&token), device.clone());
        let actor = format!("device:{}", device.device_id);
        let detail = format!("role={};platform={}", device.role, device.platform);
        append_audit_locked(
            &mut inner,
            &device.org,
            &actor,
            "control.pair",
            &device.device_id,
            &detail,
        );
        Some(device)
    }

    /// Unix seconds at which this process started. A device-signed request
    /// older than this was signed before a restart (invariant 132).
    pub fn started_unix(&self) -> i64 {
        self.started_unix
    }

    /// The device a bearer `token` maps to, if any.
    pub fn device_by_token(&self, token: &str) -> Option<Device> {
        let inner = self.inner.read().unwrap();
        inner.devices.get(&digest(token)).cloned()
    }

    /// Record a nonce for a device; returns `false` if it was already seen
    /// (replay). Keeps the most recent [`NONCE_CAP`] per device.
    pub fn check_and_record_nonce(&self, device_id: &str, nonce: &str, ts: i64) -> bool {
        let mut inner = self.inner.write().unwrap();
        let seen = inner.nonces.entry(device_id.to_string()).or_default();
        if seen.iter().any(|(n, _)| n == nonce) {
            return false;
        }
        seen.push_back((nonce.to_string(), ts));
        while seen.len() > NONCE_CAP {
            seen.pop_front();
        }
        // Persisted with the ring, so a restart keeps refusing it (invariant 132).
        inner.dirty = true;
        true
    }

    /// All devices belonging to an org (for fan-out push).
    pub fn devices_for_org(&self, org: &str) -> Vec<Device> {
        self.inner
            .read()
            .unwrap()
            .devices
            .values()
            .filter(|d| d.org == org)
            .cloned()
            .collect()
    }

    /// Set a device's APNs token (looked up by `device_id`). Returns whether the
    /// device was found.
    pub fn set_apns_token(&self, device_id: &str, token: &str) -> bool {
        let mut inner = self.inner.write().unwrap();
        let mut found = false;
        for d in inner.devices.values_mut() {
            if d.device_id == device_id {
                d.apns_token = Some(token.to_string());
                found = true;
                break;
            }
        }
        if found {
            inner.dirty = true;
        }
        found
    }

    /// Register a Live Activity push token for a run.
    pub fn register_activity(&self, org: &str, run: &str, activity_token: &str) {
        let mut inner = self.inner.write().unwrap();
        inner
            .activities
            .entry(org.to_string())
            .or_default()
            .entry(run.to_string())
            .or_default()
            .push(activity_token.to_string());
    }

    /// The Live Activity push tokens registered for a run.
    pub fn activities_for_run(&self, org: &str, run: &str) -> Vec<String> {
        self.inner
            .read()
            .unwrap()
            .activities
            .get(org)
            .and_then(|m| m.get(run))
            .cloned()
            .unwrap_or_default()
    }

    /// Directly insert a device keyed by token — test helper.
    #[cfg(test)]
    pub(crate) fn insert_device_for_test(&self, token: &str, device: Device) {
        self.inner
            .write()
            .unwrap()
            .devices
            .insert(token.to_string(), device);
    }

    /// Read and clear the dirty flag; an autosave loop saves only when `true`.
    pub fn take_dirty(&self) -> bool {
        let mut inner = self.inner.write().unwrap();
        let d = inner.dirty;
        inner.dirty = false;
        d
    }

    /// Ask the next autosave to write again: a write failed (invariant 172).
    pub fn mark_dirty(&self) {
        self.inner.write().unwrap().dirty = true;
    }
}

/// Append an audit entry to `org`'s chain given an already-held write guard —
/// the shared building block for [`Store::audit_append`] and the `*_audited`
/// mutation methods, which fold a mutation and its audit record into ONE lock
/// acquisition so the two can never be observed/persisted independently.
fn append_audit_locked(
    inner: &mut Inner,
    org: &str,
    actor: &str,
    action: &str,
    subject: &str,
    detail: &str,
) {
    let chain = inner.audit.entry(org.to_string()).or_default();
    let entry = audit::append(chain.last(), now_millis(), actor, action, subject, detail);
    chain.push(entry);
}

/// The store's wall clock in epoch millis — the "now" `ingest` feeds detection
/// (mirrors the `now_ms` `series` is called with by the HTTP layer).
fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// A provider label safe to put in an incident id and in front of an operator
/// (invariant 144): trimmed, cut to [`PROVIDER_LABEL_MAX_CHARS`] characters,
/// and every character outside `A-Z a-z 0-9 . _ : -` replaced by `_`. `None`
/// for a blank label, which names no provider and so opens nothing. The label
/// comes from the pushing key and is never trusted: it ends up in a stored id,
/// a summary and a dashboard.
pub fn provider_label(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    Some(
        t.chars()
            .take(PROVIDER_LABEL_MAX_CHARS)
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect(),
    )
}

/// Invariant 144. The incident-id prefix of every provider incident.
const PROVIDER_ID_PREFIX: &str = "dependency_failed:provider:";

/// Invariant 144. How many provider incidents one org may hold, the shared
/// `other` buckets not counted. A reserve of its own: provider incidents do not
/// count against [`MAX_INCIDENTS_PER_ORG`], and incidents of other kinds do not
/// count against this.
pub const MAX_PROVIDER_INCIDENTS_PER_ORG: usize = 1_024;

/// The incident kind for a provider refusing a caller's credential
/// (tokenfuse#312).
pub const PROVIDER_AUTH_KIND: &str = "provider_auth_refused";

/// The most (provider, caller, site) scopes one org's refused credentials are
/// counted under; past it a new caller is counted under `<provider>:(other)`,
/// so none is lost.
pub const MAX_AUTH_SCOPES_PER_ORG: usize = 1_024;

/// The longest agent id or key id an auth scope carries, in characters.
const AUTH_SUBJECT_MAX_CHARS: usize = 256;

/// Invariant 144. The scope of a provider incident, `provider:<key>` with
/// `@<site>` appended for a key bound to a site. A label cannot contain `@`
/// (see [`provider_label`]), so the two halves never run together.
fn provider_scope(key: &str, site: Option<&str>) -> String {
    match site {
        Some(site) => format!("provider:{key}@{site}"),
        None => format!("provider:{key}"),
    }
}

/// Invariant 144. Whether `id` is a provider incident's.
fn is_provider_incident_id(id: &str) -> bool {
    id.starts_with(PROVIDER_ID_PREFIX)
}

/// Invariant 144. Whether `id` is the shared `other` bucket's, which no cap
/// counts and nothing evicts, so a failure over a cap always has somewhere to go.
fn is_overflow_provider_id(id: &str) -> bool {
    id.strip_prefix(PROVIDER_ID_PREFIX)
        .and_then(|rest| rest.split('@').next())
        .is_some_and(|label| label == PROVIDER_OVERFLOW_BUCKET)
}

/// Invariant 144. A provider incident counts toward a limit while it is
/// unacknowledged, or was seen within the window. An old, acknowledged one is
/// finished with and gives its place back.
fn provider_incident_is_active(inc: &Incident, now_ms: i64, window_ms: i64) -> bool {
    !inc.acknowledged || now_ms.saturating_sub(inc.last_seen_millis) < window_ms
}

/// Invariant 144. `(active provider incidents of this site, provider incidents
/// of the org)`, the shared `other` buckets in neither.
fn provider_incident_counts(
    incidents: &HashMap<String, Incident>,
    site: Option<&str>,
    now_ms: i64,
    window_ms: i64,
) -> (usize, usize) {
    let (mut here, mut all) = (0, 0);
    for (id, inc) in incidents {
        if !is_provider_incident_id(id) || is_overflow_provider_id(id) {
            continue;
        }
        all += 1;
        let id_site = id.rsplit_once('@').map(|(_, site)| site);
        if id_site == site && provider_incident_is_active(inc, now_ms, window_ms) {
            here += 1;
        }
    }
    (here, all)
}

/// Invariant 144. Make room in the provider reserve by removing the finished
/// provider incident (old and acknowledged) seen longest ago; `false` when
/// there is none. Never an active incident and never one of another kind.
fn evict_oldest_finished_provider_incident(
    incidents: &mut HashMap<String, Incident>,
    now_ms: i64,
    window_ms: i64,
) -> bool {
    let oldest = incidents
        .iter()
        .filter(|(id, inc)| {
            is_provider_incident_id(id)
                && !is_overflow_provider_id(id)
                && !provider_incident_is_active(inc, now_ms, window_ms)
        })
        .min_by_key(|(_, inc)| inc.last_seen_millis)
        .map(|(id, _)| id.clone());
    match oldest {
        Some(id) => incidents.remove(&id).is_some(),
        None => false,
    }
}

/// The sentence a provider `dependency_failed` incident carries (invariant
/// 144): which provider, how many failed calls the window holds, and the most
/// recent detail the gateway sent, control characters removed and cut to
/// [`PROVIDER_DETAIL_MAX_CHARS`] characters.
fn provider_summary(
    provider: &str,
    site: Option<&str>,
    filed_under_other: bool,
    failures: u64,
    window_ms: i64,
    detail: &str,
) -> String {
    let minutes = (window_ms / 60_000).max(1);
    let detail: String = detail
        .chars()
        .filter(|c| !c.is_control())
        .take(PROVIDER_DETAIL_MAX_CHARS)
        .collect();
    let mut out = format!("{provider} failed {failures} calls in the last {minutes} min");
    if let Some(site) = site {
        out.push_str(&format!(", reported by site {site}"));
    }
    if filed_under_other {
        out.push_str(", filed under other");
    }
    if !detail.is_empty() {
        out.push_str(&format!("; last: {detail}"));
    }
    out
}

/// The stable incident id / dedup key, `"{kind}:{run_or_agent}"`. Org-scoped
/// detectors (e.g. `spend_spike`) pass an empty scope.
fn incident_id(kind: &str, scope: &str) -> String {
    format!("{kind}:{scope}")
}

/// The agent a run is attributed to, or `None` when the gateway never tagged
/// its calls. Never invents one: the agent-event envelope requires a real
/// `agent_id` (SPEC.md §6.1), so an unattributed run yields a counted skip,
/// not a placeholder identity.
fn agent_for_run(inner: &Inner, org: &str, run: &str) -> Option<String> {
    inner
        .orgs
        .get(org)
        .and_then(|runs| runs.get(run))
        .map(|agg| agg.agent_id.clone())
        .filter(|agent| !agent.is_empty() && !is_credential_bucket(agent))
}

/// The sentence a `run_stalled` incident carries (invariant 60): who went
/// quiet, when it last called (RFC 3339, second precision, the operator's
/// precision), and for how long. The agent is named when the run has one;
/// nothing is invented when it has not.
fn stall_summary(
    run: &str,
    agent: Option<&str>,
    last_ts: i64,
    silence_ms: i64,
    steps: u32,
    calls: u64,
) -> String {
    let subject = match agent {
        Some(agent) => format!("agent {agent} on run {run}"),
        None => format!("run {run}"),
    };
    format!(
        "{subject} went quiet: no call for {} s, last call at {} (step {steps}, {calls} calls)",
        silence_ms / 1000,
        tokenfuse_core::timefmt::ts_millis_to_rfc3339(last_ts),
    )
}

/// Drop a run's `budget_threshold` incident so the next crossing fires again.
///
/// Called when a budget is (re)set. The incident's existence is the edge
/// marker for a level-triggered detector (see `ingest_at`), and a new budget
/// is a new line: without this, raising a budget after an alert would mean the
/// run silently never alerts again. The crossing that already happened is not
/// lost: it is in the append-only event log, which is the record that counts.
fn clear_budget_threshold_locked(inner: &mut Inner, org: &str, run: &str) {
    if let Some(incidents) = inner.incidents.get_mut(org) {
        incidents.remove(&incident_id("budget_threshold", run));
    }
}

/// Push `ts` onto the per-(org,key) occurrence tracker, bound it, and — when a
/// `(now, window_ms)` is given — drop timestamps older than the window. Returns
/// the current count the detector thresholds against.
///
/// Also bounds the number of DISTINCT `(org,key)` entries in `tracker` to
/// [`MAX_TRACKER_KEYS`], evicting the least-recently-touched entry (per
/// `recency`) when a genuinely NEW key would exceed the cap — an existing
/// key's repeat trigger is never dropped by this.
fn bump_tracker(
    tracker: &mut HashMap<(String, String), VecDeque<i64>>,
    recency: &mut RecencyIndex<(String, String)>,
    org: &str,
    kind: &str,
    scope: &str,
    ts: i64,
    window: Option<(i64, i64)>,
) -> u64 {
    let key = (org.to_string(), incident_id(kind, scope));
    if !tracker.contains_key(&key) && tracker.len() >= MAX_TRACKER_KEYS {
        if let Some(evict_key) = recency.evict_oldest() {
            tracker.remove(&evict_key);
        }
    }
    recency.touch(key.clone());
    let dq = tracker.entry(key).or_default();
    dq.push_back(ts);
    while dq.len() > INCIDENT_TRACKER_CAP {
        dq.pop_front();
    }
    if let Some((now, window_ms)) = window {
        let cutoff = now - window_ms;
        while dq.front().is_some_and(|&t| t < cutoff) {
            dq.pop_front();
        }
    }
    dq.len() as u64
}

/// Fold one ingested call into the run's cadence memory for `run_stalled`
/// (invariant 60). `ts` is the effective stamp already capped at the plane's
/// clock. Bounds the number of DISTINCT `(org, run)` entries to
/// [`MAX_TRACKER_KEYS`] exactly as [`bump_tracker`] does, evicting the
/// least-recently-touched entry when a genuinely NEW key would exceed the
/// cap.
///
/// A record older than the newest already seen counts the call and moves
/// nothing else: the gap it belongs to is unknowable, and a late final record
/// must not end a run whose newer call was ordinary.
fn note_call_for_stall(
    stall: &mut HashMap<(String, String), StallState>,
    recency: &mut RecencyIndex<(String, String)>,
    org: &str,
    run: &str,
    ts: i64,
    ended: bool,
) {
    let key = (org.to_string(), run.to_string());
    if !stall.contains_key(&key) && stall.len() >= MAX_TRACKER_KEYS {
        if let Some(evict_key) = recency.evict_oldest() {
            stall.remove(&evict_key);
        }
    }
    recency.touch(key.clone());
    let st = stall.entry(key).or_default();
    st.calls_seen = st.calls_seen.saturating_add(1);
    if st.calls_seen == 1 {
        st.last_ts = ts;
        st.ended = ended;
        return;
    }
    if ts >= st.last_ts {
        let gap = ts.saturating_sub(st.last_ts);
        if gap > st.longest_gap_ms {
            st.longest_gap_ms = gap;
        }
        st.last_ts = ts;
        st.ended = ended;
    }
}

/// Record `(run_id, ts)` on the per-(org,agent) fanout tracker and return the
/// number of DISTINCT runs seen in-window. Refreshes an existing run's stamp
/// rather than logging a duplicate (so the deque holds distinct runs and a hot
/// run can't evict its peers), bounds it to [`INCIDENT_TRACKER_CAP`], and drops
/// entries older than `window_ms` before `now`.
///
/// Also bounds the number of DISTINCT `(org,agent)` entries in `tracker` to
/// [`MAX_TRACKER_KEYS`], evicting the least-recently-touched entry (per
/// `recency`) when a genuinely NEW key would exceed the cap.
#[allow(clippy::too_many_arguments)]
fn bump_fanout_tracker(
    tracker: &mut HashMap<(String, String), VecDeque<(String, i64)>>,
    recency: &mut RecencyIndex<(String, String)>,
    org: &str,
    agent: &str,
    run_id: &str,
    ts: i64,
    now: i64,
    window_ms: i64,
) -> u64 {
    let key = (org.to_string(), agent.to_string());
    if !tracker.contains_key(&key) && tracker.len() >= MAX_TRACKER_KEYS {
        if let Some(evict_key) = recency.evict_oldest() {
            tracker.remove(&evict_key);
        }
    }
    recency.touch(key.clone());
    let dq = tracker.entry(key).or_default();
    dq.retain(|(r, _)| r != run_id);
    dq.push_back((run_id.to_string(), ts));
    while dq.len() > INCIDENT_TRACKER_CAP {
        dq.pop_front();
    }
    let cutoff = now - window_ms;
    dq.retain(|(_, t)| *t >= cutoff);
    dq.len() as u64
}

/// Fold this window's distinct-run count into an agent's own history and
/// return the average of its COMPLETED buckets, with how many there are.
///
/// Buckets are fixed (`ts / window_ms`), not sliding: the live count stays
/// sliding, and history only has to answer "what is normal for this agent",
/// which a fixed bucket answers with two numbers instead of a list of run ids.
/// Within a bucket the MAX observed count is kept, because an agent's habit is
/// what it reaches, not where it happened to be when a record arrived.
fn fanout_baseline(
    history: &mut HashMap<(String, String), VecDeque<(i64, u64)>>,
    org: &str,
    agent: &str,
    ts: i64,
    window_ms: i64,
    live: u64,
) -> (u64, usize) {
    let bucket = ts / window_ms.max(1);
    let dq = history
        .entry((org.to_string(), agent.to_string()))
        .or_default();
    match dq.back_mut() {
        Some((b, c)) if *b == bucket => *c = (*c).max(live),
        _ => dq.push_back((bucket, live)),
    }
    while dq.len() > FANOUT_HISTORY_BUCKETS {
        dq.pop_front();
    }
    let completed: Vec<u64> = dq
        .iter()
        .filter(|(b, _)| *b < bucket)
        .map(|(_, c)| *c)
        .collect();
    if completed.is_empty() {
        return (0, 0);
    }
    let sum: u64 = completed.iter().copied().fold(0u64, u64::saturating_add);
    (sum / completed.len() as u64, completed.len())
}

/// How many times over its own threshold a detector's magnitude has to be
/// before the incident moves up one step on the severity scale, and again for
/// the step after that.
///
/// Four, and the number matters less than the fact that it is a MULTIPLE. A
/// fixed second threshold ("critical at 20 blocks") measures a size again, one
/// level up, and inherits the fault this exists to fix: an agent whose ordinary
/// work is twenty concurrent runs would sit at critical permanently. A multiple
/// of the line the operator already configured moves with that line.
const SEVERITY_ESCALATE_AT: u64 = 4;

/// The most steps a magnitude can add. Two is the whole usable range of the
/// scale from `Medium`, and it keeps the ladder from turning a large number
/// into `Critical` on the strength of arithmetic alone.
const SEVERITY_MAX_STEPS: usize = 2;

/// Severity from the magnitude a detector measured, rather than from the name
/// of the detector.
///
/// WHY THIS EXISTS
///
/// Measured on a live fleet 2026-08-04: 999 agents raised 3000 alerts, and
/// inside the largest detector the trip counts ran from 1 to 73, median 2. The
/// planted runaway was at 45. Every one of those thousand alerts carried the
/// same severity, so the column an operator sorts by said nothing, and the
/// worst agent in the fleet sat next to one that went over budget once. The
/// magnitude was already computed and already printed in the summary line;
/// only the severity ignored it.
///
/// The general form is worth keeping: a detector that scales as COMPUTATION
/// does not automatically scale as an ALERT. Ten times the fleet does not break
/// detection, it breaks the ability to act on the output, and the two failures
/// look nothing alike from inside the code.
///
/// `base` stays the floor: crossing a threshold is what the threshold is for,
/// and an incident at the line reads exactly as it did before this change.
fn severity_from_magnitude(
    base: tokenfuse_core::Severity,
    magnitude: u64,
    threshold: u64,
) -> tokenfuse_core::Severity {
    use tokenfuse_core::Severity::*;
    const LADDER: [tokenfuse_core::Severity; 5] = [Info, Low, Medium, High, Critical];

    let threshold = threshold.max(1);
    let mut steps = 0usize;
    let mut bar = threshold.saturating_mul(SEVERITY_ESCALATE_AT);
    while steps < SEVERITY_MAX_STEPS && magnitude >= bar {
        steps += 1;
        bar = bar.saturating_mul(SEVERITY_ESCALATE_AT);
    }

    let at = LADDER.iter().position(|s| *s == base).unwrap_or(0);
    LADDER[(at + steps).min(LADDER.len() - 1)]
}

/// Upsert the incident for `(org, kind, scope)`: create it on first trip, else
/// bump `occurrences`/`last_seen_millis` in place. Returns the current state.
///
/// Severity RISES with a later trip and never falls. Two of these detectors
/// count inside a window, so their magnitude drops as old evidence ages out,
/// and an open incident that quietly downgraded itself would move down a triage
/// list while the run that earned the row is still running. The incident
/// records the worst it was ever raised at; the window governs whether it fires
/// again, not what it says about what happened.
#[allow(clippy::too_many_arguments)]
fn upsert_incident(
    incidents: &mut HashMap<String, HashMap<String, Incident>>,
    org: &str,
    kind: &str,
    severity: tokenfuse_core::Severity,
    scope: &str,
    run_id: Option<String>,
    agent_id: Option<String>,
    ts: i64,
) -> Incident {
    upsert_incident_with(
        incidents, org, kind, severity, scope, run_id, agent_id, ts, true,
    )
}

/// The provider detector's own path (invariant 144), reachable only from
/// `note_provider_failures_from_at`. It files in the space reserved for
/// provider incidents and evicts nothing: the caller has already made room
/// within the reserve, which the org's incident cap neither counts nor
/// evicts from. Everything else files through [`upsert_incident`], which
/// leaves that space out of its count and its eviction and which no caller
/// outside this detector can reach with an id in it (`record_external_finding`
/// refuses one).
fn upsert_provider_incident(
    incidents: &mut HashMap<String, HashMap<String, Incident>>,
    org: &str,
    scope: &str,
    ts: i64,
) -> Incident {
    upsert_incident_with(
        incidents,
        org,
        "dependency_failed",
        // Fixed: the event type of this name is `high` on the wire
        // (contracts/tokenfuse-constants.json), and a count past the threshold
        // does not make a provider more down.
        tokenfuse_core::Severity::High,
        scope,
        None,
        None,
        ts,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn upsert_incident_with(
    incidents: &mut HashMap<String, HashMap<String, Incident>>,
    org: &str,
    kind: &str,
    severity: tokenfuse_core::Severity,
    scope: &str,
    run_id: Option<String>,
    agent_id: Option<String>,
    ts: i64,
    evicts: bool,
) -> Incident {
    let id = incident_id(kind, scope);
    let per_org = incidents.entry(org.to_string()).or_default();
    // C1: bound `per_org`'s cardinality: a `run_id` is caller-chosen, so nothing
    // but this cap stops an attacker from opening unlimited distinct
    // `(kind, run_or_agent)` incidents (3 budget-protection blocks on 3
    // unique run_ids = 3 permanent, persisted incidents), which also grows
    // the autosaved snapshot and slows the unpaginated `/v1/incidents` and
    // the fold-every-incident `/v1/compliance`. Evict the OLDEST incident (by
    // `last_seen_millis`) before inserting a genuinely NEW one that would
    // exceed the cap — an existing incident's repeat trip below never goes
    // through this branch, so it's never itself evicted by its own trigger. A
    // simple linear scan (bounded by `MAX_INCIDENTS_PER_ORG`, not the
    // `RecencyIndex` machinery the run/tracker caps use) is enough here: this
    // only runs when the map is already AT the cap and a genuinely new id
    // arrives, not on every call.
    //
    // Provider incidents (invariant 144) are outside this cap and outside its
    // eviction: they have a reserve of their own, so a stream of them cannot
    // push out an incident of another kind, and a stream of those cannot push
    // out a provider incident. The caller holds the provider reserve.
    if evicts && !per_org.contains_key(&id) && per_org.len() >= MAX_INCIDENTS_PER_ORG {
        let others = per_org
            .keys()
            .filter(|k| !is_provider_incident_id(k))
            .count();
        if others >= MAX_INCIDENTS_PER_ORG {
            if let Some(evict_id) = per_org
                .iter()
                .filter(|(k, _)| !is_provider_incident_id(k))
                .min_by_key(|(_, inc)| inc.last_seen_millis)
                .map(|(k, _)| k.clone())
            {
                per_org.remove(&evict_id);
            }
        }
    }
    let inc = per_org.entry(id.clone()).or_insert_with(|| Incident {
        id: id.clone(),
        org: org.to_string(),
        run_id: run_id.clone(),
        agent_id: agent_id.clone(),
        kind: kind.to_string(),
        severity,
        first_seen_millis: ts,
        last_seen_millis: ts,
        occurrences: 0,
        acknowledged: false,
        last_notified_millis: 0,
        source: None,
        summary: None,
    });
    inc.occurrences += 1;
    if severity > inc.severity {
        inc.severity = severity;
    }
    if ts > inc.last_seen_millis {
        inc.last_seen_millis = ts;
    }
    // Keep the attributed agent fresh if a later trigger carries one.
    if inc.agent_id.is_none() {
        if let Some(a) = agent_id {
            inc.agent_id = Some(a);
        }
    }
    inc.clone()
}

/// Sum sample cost over `[start, now]` for the org's burn series (the same
/// accumulation `series()` does within one bucket) — the `spend_spike` rate.
fn burn_since(log: &VecDeque<Sample>, start: i64, now: i64) -> i64 {
    // C4: saturating fold, not `.sum()` — a plain sum can overflow a release
    // build's `i64` given enough extreme (already-clamped-non-negative, but
    // individually huge) sample costs in the window.
    log.iter()
        .filter(|s| s.ts_millis >= start && s.ts_millis <= now)
        .fold(0i64, |acc, s| acc.saturating_add(s.cost_microusd))
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- invariant 132: nonces survive a restart, and an old one is forgotten --

    #[test]
    fn a_nonce_outside_the_window_is_forgotten_and_one_inside_it_survives_a_load() {
        // A snapshot written with the nonce ring persisted: one entry older than
        // the 120 s window, one recent. The window is what the verifier checks,
        // so the old entry has no replay value left and the recent one must
        // still refuse a replay after the load.
        let now = now_millis() / 1000;
        let snap = format!(
            r#"{{"orgs":{{}},"killed":{{}},"budgets":{{}},"nonces":{{"d1":[["old",{}],["fresh",{}]]}}}}"#,
            now - 600,
            now
        );
        let path = std::env::temp_dir().join(format!(
            "tf-store-nonces-{}-window.json",
            std::process::id()
        ));
        std::fs::write(&path, snap).unwrap();
        let store = Store::new();
        store.load(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert!(
            store.check_and_record_nonce("d1", "old", now - 600),
            "an entry outside the window is pruned on load, so it no longer refuses"
        );
        assert!(
            !store.check_and_record_nonce("d1", "fresh", now),
            "an entry inside the window is still refused after the load"
        );
    }

    /// Invariant 106: only the scanner's shape is read from a gateway's
    /// `pii_findings`; anything else is dropped, and the read is bounded.
    #[test]
    fn pii_findings_are_read_only_in_the_scanners_shape() {
        assert_eq!(
            parse_pii_findings("pii_card=1,pii_email=2"),
            vec![("pii_card".to_string(), 1), ("pii_email".to_string(), 2)]
        );
        for hostile in [
            "",
            "pii_email",
            "pii_=1",
            "PII_EMAIL=1",
            "pii_email=0",
            "pii_email=100001",
            "pii_email=-1",
            "pii_e-mail=1",
            "<script>=1",
            "pii_aaaaaaaaaaaaaaaaaaaaaaaaa=1",
        ] {
            assert!(parse_pii_findings(hostile).is_empty(), "{hostile:?}");
        }
        assert_eq!(
            parse_pii_findings("pii_email=1,pii_email=5").len(),
            1,
            "a kind is read once"
        );
        let many: Vec<String> = (0..40)
            .map(|i| format!("pii_k{}=1", "x".repeat(i % 20 + 1)))
            .collect();
        assert!(parse_pii_findings(&many.join(",")).len() <= 16);
    }

    /// The gateway names fifteen kinds and counts the rest as `pii_more`; a
    /// record at that bound is read whole.
    #[test]
    fn the_cloud_reads_pii_more_as_a_kind() {
        let mut pairs: Vec<String> = ('a'..='o').map(|c| format!("pii_{c}=1")).collect();
        pairs.push("pii_more=7".to_string());
        pairs.sort();
        let read = parse_pii_findings(&pairs.join(","));
        assert_eq!(read.len(), 16);
        assert!(read.contains(&("pii_more".to_string(), 7)), "{read:?}");
    }

    fn rec(run: &str, cost: i64) -> CallRecord {
        CallRecord {
            run_id: run.into(),
            decision: "allow".into(),
            cost_microusd: cost,
            ..Default::default()
        }
    }

    /// Wire-shape parity with `crates/gateway/src/sink.rs::CallRecord`:
    /// `parent_run_id`/`on_behalf_of`/`outcome` must survive ingest
    /// deserialization instead of being silently dropped by serde.
    #[test]
    fn deserializes_agent_passport_and_outcome_fields() {
        let json = r#"{
            "run_id": "r1",
            "parent_run_id": "r0",
            "on_behalf_of": "user://alice,agent://planner",
            "outcome": "case_resolved"
        }"#;
        let rec: CallRecord = serde_json::from_str(json).unwrap();
        assert_eq!(rec.parent_run_id, "r0");
        assert_eq!(rec.on_behalf_of, "user://alice,agent://planner");
        assert_eq!(rec.outcome, "case_resolved");
    }

    /// Older gateways that predate these three fields must still deserialize
    /// (`#[serde(default)]`), defaulting to empty strings.
    #[test]
    fn deserializes_without_agent_passport_fields_for_backward_compat() {
        let json = r#"{"run_id": "r1"}"#;
        let rec: CallRecord = serde_json::from_str(json).unwrap();
        assert_eq!(rec.parent_run_id, "");
        assert_eq!(rec.on_behalf_of, "");
        assert_eq!(rec.outcome, "");
    }

    /// I1 (docs/21-tool-runs.md): wire-shape parity with
    /// `crates/gateway/src/sink.rs::CallRecord::tool_calls` - a NEW
    /// gateway's `tool_calls` must survive ingest deserialization.
    #[test]
    fn deserializes_tool_calls_field() {
        let json = r#"{"run_id": "r1", "tool_calls": 3}"#;
        let rec: CallRecord = serde_json::from_str(json).unwrap();
        assert_eq!(rec.tool_calls, Some(3));
    }

    /// An OLD gateway that predates I1 simply omits `tool_calls` - additive
    /// means the batch still ingests, defaulting to `None` (not a fabricated
    /// `Some(0)`; see `Store::ingest_at`'s `unwrap_or(0)` fold, which is the
    /// point where "unknown" and "observed zero" both become 0 for the
    /// aggregates - the DTO itself keeps the distinction).
    #[test]
    fn deserializes_without_tool_calls_for_backward_compat() {
        let json = r#"{"run_id": "r1"}"#;
        let rec: CallRecord = serde_json::from_str(json).unwrap();
        assert_eq!(rec.tool_calls, None);
    }

    #[test]
    fn ingest_aggregates() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                CallRecord {
                    run_id: "r1".into(),
                    model: "claude".into(),
                    decision: "allow".into(),
                    cost_microusd: 1000,
                    step: 1,
                    ts_millis: 100,
                    ..Default::default()
                },
                CallRecord {
                    run_id: "r1".into(),
                    model: "claude".into(),
                    decision: "cache_hit".into(),
                    cost_microusd: 0,
                    step: 2,
                    ts_millis: 200,
                    ..Default::default()
                },
                CallRecord {
                    run_id: "r2".into(),
                    model: "gpt".into(),
                    decision: "allow".into(),
                    cost_microusd: 500,
                    step: 1,
                    ts_millis: 150,
                    ..Default::default()
                },
            ],
        );

        let runs = s.runs("acme");
        assert_eq!(runs.len(), 2);
        let r1 = runs.iter().find(|r| r.run_id == "r1").expect("r1 missing");
        assert_eq!(r1.spent_microusd, 1000);
        assert_eq!(r1.calls, 2);
        assert_eq!(r1.cache_hits, 1);
        assert_eq!(r1.steps, 2);
        assert_eq!(r1.last_seen, 200);

        let sum = s.summary("acme");
        assert_eq!(sum.runs, 2);
        assert_eq!(sum.calls, 3);
        assert_eq!(sum.spent_microusd, 1500);
    }

    /// A blocked record's `cost_microusd` (avoided-spend estimate, or 0 for
    /// security blocks) must be counted/stored but never summed into real
    /// spend — see `Store::ingest`'s `is_blocked` gate.
    #[test]
    fn ingest_excludes_blocked_spend_from_totals() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                CallRecord {
                    run_id: "r1".into(),
                    model: "claude".into(),
                    decision: "allow".into(),
                    cost_microusd: 1000,
                    step: 1,
                    ts_millis: 100,
                    ..Default::default()
                },
                CallRecord {
                    run_id: "r1".into(),
                    model: "claude".into(),
                    decision: "budget_exceeded".into(),
                    cost_microusd: 750_000, // avoided estimate — not real spend
                    step: 2,
                    ts_millis: 200,
                    ..Default::default()
                },
                CallRecord {
                    run_id: "r1".into(),
                    model: "claude".into(),
                    decision: "taint_blocked".into(),
                    cost_microusd: 0,
                    step: 3,
                    ts_millis: 300,
                    ..Default::default()
                },
            ],
        );

        let runs = s.runs("acme");
        assert_eq!(runs.len(), 1);
        let r1 = &runs[0];
        // Only the "allow" record's cost counts toward spend.
        assert_eq!(r1.spent_microusd, 1000);
        // But every record — blocked or not — is counted and moves `steps`.
        assert_eq!(r1.calls, 3);
        assert_eq!(r1.steps, 3);
        assert_eq!(r1.last_seen, 300);

        let sum = s.summary("acme");
        assert_eq!(sum.runs, 1);
        assert_eq!(sum.calls, 3);
        assert_eq!(sum.spent_microusd, 1000);
    }

    #[test]
    fn orgs_are_isolated() {
        let s = Store::new();
        s.ingest("acme", &[rec("r1", 100)]);
        s.ingest("globex", &[rec("r1", 999)]);
        assert_eq!(s.summary("acme").spent_microusd, 100);
        assert_eq!(s.summary("globex").spent_microusd, 999);
        assert!(s.runs("unknown").is_empty());
    }

    #[test]
    fn killed_flag_surfaces_in_runs() {
        let s = Store::new();
        s.ingest("acme", &[rec("r1", 100)]);
        assert!(!s.runs("acme")[0].killed);
        s.kill("acme", "r1");
        assert!(s.runs("acme")[0].killed);
        assert_eq!(s.kills("acme"), vec!["r1".to_string()]);
    }

    #[test]
    fn alerts_fire_only_over_threshold_with_a_budget() {
        let s = Store::new();
        s.ingest("acme", &[rec("r1", 900), rec("r2", 100)]);
        s.set_budget("acme", "r1", 1000); // 90% spent
        s.set_budget("acme", "r2", 1000); // 10% spent
        let alerts = s.alerts("acme", 0.8);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].run_id, "r1");
        assert!((alerts[0].fraction - 0.9).abs() < 1e-9);
    }

    #[test]
    fn agents_roll_up_by_agent_id() {
        let s = Store::new();
        let r = |run: &str, agent: &str, decision: &str, cost: i64, ts: i64| CallRecord {
            run_id: run.into(),
            agent_id: agent.into(),
            decision: decision.into(),
            cost_microusd: cost,
            ts_millis: ts,
            ..Default::default()
        };
        s.ingest(
            "acme",
            &[
                r("r1", "planner", "allow", 1000, 10),
                r("r2", "planner", "allow", 2000, 20),
                // A budget-protection block for coder — its avoided cost must
                // NOT count toward the agent's real spend.
                r("r3", "coder", "allow", 500, 30),
                r("r3", "coder", "budget_exceeded", 999_999, 40),
                // Unattributed run (empty agent_id) is kept as its own bucket.
                r("r4", "", "allow", 250, 50),
            ],
        );

        let agents = s.agents("acme");
        assert_eq!(agents.len(), 3);
        // Sorted by spend desc: planner (3000) > coder (500) > "" (250).
        assert_eq!(agents[0].agent_id, "planner");
        assert_eq!(agents[0].spent_microusd, 3000);
        assert_eq!(agents[0].calls, 2);
        assert_eq!(agents[0].runs, 2);
        assert_eq!(agents[0].last_seen, 20);

        assert_eq!(agents[1].agent_id, "coder");
        // Blocked/avoided spend excluded — only the $0.0005 allow counts.
        assert_eq!(agents[1].spent_microusd, 500);
        assert_eq!(agents[1].calls, 2);
        assert_eq!(agents[1].runs, 1);

        assert_eq!(agents[2].agent_id, "");
        assert_eq!(agents[2].spent_microusd, 250);
        assert_eq!(agents[2].runs, 1);
    }

    /// Mirrors `agents_roll_up_by_agent_id`, but for `unit`
    /// (docs/20-identity-map.md section 4) - with the one deliberate
    /// difference the doc calls out: an empty unit rolls up under the
    /// literal `"unassigned"` bucket, not its own blank one.
    #[test]
    fn owner_of_chain_takes_the_root_human_and_nothing_else() {
        // Root-first, the ordinary shape.
        assert_eq!(
            owner_of_chain("user://acme/alice,agent://acme/planner").as_deref(),
            Some("user://acme/alice")
        );
        // An agent acting on its own is well-formed and names no person. Index
        // -zero logic would have put an agent id in a column of humans.
        assert_eq!(owner_of_chain("agent://acme/planner"), None);
        // A chain that reaches a human through an agent still answers to the
        // human.
        assert_eq!(
            owner_of_chain("agent://acme/planner,user://acme/alice").as_deref(),
            Some("user://acme/alice")
        );
        // Two humans: the spend answers to the one who started it.
        assert_eq!(
            owner_of_chain("user://acme/alice,user://acme/bob").as_deref(),
            Some("user://acme/alice")
        );
        // Whitespace around the separator is the sender's, not a new principal.
        assert_eq!(
            owner_of_chain("agent://acme/p, user://acme/alice").as_deref(),
            Some("user://acme/alice")
        );
        // Nothing to attribute.
        assert_eq!(owner_of_chain(""), None);
        // A scheme with no principal after it names nobody, and must not
        // become an owner called "user://".
        assert_eq!(owner_of_chain("user://"), None);
    }

    #[test]
    fn owners_roll_up_by_the_root_human_and_keep_an_unassigned_bucket() {
        let s = Store::new();
        let r =
            |run: &str, agent: &str, chain: &str, decision: &str, cost: i64, ts: i64| CallRecord {
                run_id: run.into(),
                agent_id: agent.into(),
                on_behalf_of: chain.into(),
                decision: decision.into(),
                cost_microusd: cost,
                ts_millis: ts,
                ..Default::default()
            };
        s.ingest(
            "acme",
            &[
                // One person, two agents: the fold is by human, not by agent.
                r(
                    "r1",
                    "planner",
                    "user://acme/alice,agent://acme/planner",
                    "allow",
                    1000,
                    10,
                ),
                r(
                    "r2",
                    "coder",
                    "user://acme/alice,agent://acme/coder",
                    "allow",
                    2000,
                    20,
                ),
                // A budget-protection block: its avoided cost is not real
                // spend and must not reach the person's total.
                r(
                    "r3",
                    "coder",
                    "user://acme/bob,agent://acme/coder",
                    "allow",
                    500,
                    30,
                ),
                r(
                    "r3",
                    "coder",
                    "user://acme/bob,agent://acme/coder",
                    "budget_exceeded",
                    999_999,
                    40,
                ),
                // A run nobody delegated: visible bucket, never dropped.
                r("r4", "cron", "", "allow", 250, 50),
            ],
        );

        let owners = s.owners("acme");
        assert_eq!(owners.len(), 3, "alice, bob, and unassigned");

        assert_eq!(owners[0].owner, "user://acme/alice");
        assert_eq!(owners[0].spent_microusd, 3000);
        assert_eq!(owners[0].runs, 2);
        assert_eq!(
            owners[0].agents, 2,
            "distinct agents she is running, not her run count"
        );

        assert_eq!(owners[1].owner, "user://acme/bob");
        assert_eq!(
            owners[1].spent_microusd, 500,
            "the blocked call's avoided cost is not his spend"
        );
        assert_eq!(owners[1].runs, 1);

        let unassigned = owners
            .iter()
            .find(|o| o.owner == "unassigned")
            .expect("a run with no chain keeps a visible bucket");
        assert_eq!(unassigned.spent_microusd, 250);

        // And the totals reconcile with the by-agent fold, which is the
        // property that stops two screens of the same estate disagreeing.
        let by_agent: i64 = s.agents("acme").iter().map(|a| a.spent_microusd).sum();
        let by_owner: i64 = owners.iter().map(|o| o.spent_microusd).sum();
        assert_eq!(by_agent, by_owner);
    }

    /// A later call on the same run that forwards no chain must not erase the
    /// person an earlier one named. Same "last non-empty wins" rule `agent_id`
    /// and `unit` follow, and getting it wrong would silently move spend into
    /// "unassigned" whenever one call in a run lost its header.
    #[test]
    fn an_empty_chain_never_clears_an_owner_already_named() {
        let s = Store::new();
        let r = |chain: &str, cost: i64, ts: i64| CallRecord {
            run_id: "r1".into(),
            agent_id: "planner".into(),
            on_behalf_of: chain.into(),
            decision: "allow".into(),
            cost_microusd: cost,
            ts_millis: ts,
            ..Default::default()
        };
        s.ingest(
            "acme",
            &[
                r("user://acme/alice,agent://acme/planner", 1000, 10),
                r("", 500, 20),
            ],
        );

        let owners = s.owners("acme");
        assert_eq!(owners.len(), 1);
        assert_eq!(owners[0].owner, "user://acme/alice");
        assert_eq!(owners[0].spent_microusd, 1500);
    }

    // -- #295: the owner rides the wire ------------------------------------
    //
    // Records are built from JSON with `serde_json::from_str` rather than a
    // struct literal, so these compile at the base whether or not the DTO
    // carries `owner` yet, and go red on their assertion instead of on a
    // missing field.

    /// tokenfuse#295's own shape: a unit whose owner the gateway's identity
    /// map names must land the run's spend under that owner, not
    /// "unassigned".
    #[test]
    fn a_row_carrying_a_unit_owner_lands_under_it_in_owners() {
        let s = Store::new();
        let r1: CallRecord = serde_json::from_str(
            r#"{"run_id":"r1","unit":"aws","owner":"user://customer.example/platform-lead","decision":"allow","cost_microusd":1000}"#,
        )
        .unwrap();
        let r2: CallRecord = serde_json::from_str(
            r#"{"run_id":"r2","unit":"aws","owner":"user://customer.example/platform-lead","decision":"allow","cost_microusd":2000}"#,
        )
        .unwrap();
        s.ingest("acme", &[r1, r2]);

        let owners = s.owners("acme");
        assert_eq!(
            owners.len(),
            1,
            "one owner, and no unassigned bucket: {owners:?}"
        );
        assert_eq!(owners[0].owner, "user://customer.example/platform-lead");
        assert_eq!(owners[0].spent_microusd, 3000);
        assert_eq!(owners[0].runs, 2);
    }

    /// The control: a row with no unit owner still falls back to the chain's
    /// root human exactly as before, and one with neither stays unassigned.
    /// Green on both sides of this change - it is what holds the gap rule.
    #[test]
    fn a_row_without_a_unit_owner_falls_back_to_the_chains_root_human() {
        let s = Store::new();
        let with_chain: CallRecord = serde_json::from_str(
            r#"{"run_id":"r1","on_behalf_of":"user://acme/alice,agent://acme/planner","decision":"allow","cost_microusd":1000}"#,
        )
        .unwrap();
        let with_neither: CallRecord =
            serde_json::from_str(r#"{"run_id":"r2","decision":"allow","cost_microusd":500}"#)
                .unwrap();
        s.ingest("acme", &[with_chain, with_neither]);

        let owners = s.owners("acme");
        let alice = owners
            .iter()
            .find(|o| o.owner == "user://acme/alice")
            .expect("the chain's root human is still the owner with no unit owner");
        assert_eq!(alice.spent_microusd, 1000);
        let unassigned = owners
            .iter()
            .find(|o| o.owner == "unassigned")
            .expect("a row naming neither stays unassigned");
        assert_eq!(unassigned.spent_microusd, 500);
    }

    /// #295's precedence decision, pinned: the row's own `owner` (server-
    /// resolved from the identity map) outranks a caller-declared chain,
    /// because the chain is a header the caller writes and the Cloud cannot
    /// tell a proven chain from a claimed one on the wire.
    #[test]
    fn the_units_owner_outranks_the_callers_chain() {
        let s = Store::new();
        let r: CallRecord = serde_json::from_str(
            r#"{"run_id":"r1","owner":"user://customer.example/finops-lead","on_behalf_of":"user://acme/alice,agent://acme/planner","decision":"allow","cost_microusd":1000}"#,
        )
        .unwrap();
        s.ingest("acme", &[r]);

        let owners = s.owners("acme");
        assert_eq!(owners.len(), 1, "{owners:?}");
        assert_eq!(owners[0].owner, "user://customer.example/finops-lead");
        assert!(
            !owners.iter().any(|o| o.owner == "user://acme/alice"),
            "the chain's human must not appear once the row names an owner: {owners:?}"
        );
    }

    /// An older gateway's batch omits `owner` entirely; additive means it
    /// still ingests and defaults to `""`, and a gateway that DOES send it
    /// must have it survive deserialization intact.
    #[test]
    fn deserializes_owner_and_defaults_it_for_an_older_gateway() {
        let rec: CallRecord = serde_json::from_str(
            r#"{"run_id":"r1","owner":"user://customer.example/platform-lead"}"#,
        )
        .unwrap();
        assert_eq!(rec.owner, "user://customer.example/platform-lead");

        let old: CallRecord = serde_json::from_str(r#"{"run_id":"r1"}"#).unwrap();
        assert_eq!(old.owner, "");
    }

    // -- invariant 65: the site is named by the key, not the record --------

    #[test]
    fn a_key_bound_to_a_site_attributes_every_record_it_pushes_to_that_site() {
        let s = Store::new();
        s.ingest_from("acme", Some("site-a"), &[rec("r1", 1000), rec("r2", 2000)]);
        let gws = s.gateways("acme");
        assert_eq!(gws.len(), 1, "{gws:?}");
        assert_eq!(gws[0].site, "site-a");
        assert_eq!(gws[0].spent_microusd, 3000);
        assert_eq!(gws[0].calls, 2);
        assert_eq!(gws[0].pushes, 1);
    }

    #[test]
    fn an_unbound_key_pushes_into_the_unnamed_bucket() {
        let s = Store::new();
        s.ingest_from("acme", None, &[rec("r1", 500)]);
        let gws = s.gateways("acme");
        assert_eq!(gws.len(), 1, "{gws:?}");
        assert_eq!(gws[0].site, "unnamed");
        assert_eq!(gws[0].spent_microusd, 500);
    }

    #[test]
    fn last_push_is_server_time_not_the_records_timestamp() {
        let s = Store::new();
        let server_now = 5_000_000;
        // Records carry timestamps far in the past and far in the future -
        // neither must move `last_push_millis`, which is the plane's own
        // clock at the moment of the push.
        s.ingest_at_from(
            "acme",
            Some("site-a"),
            &[
                CallRecord {
                    run_id: "r1".into(),
                    decision: "allow".into(),
                    ts_millis: 1, // far in the past
                    ..Default::default()
                },
                CallRecord {
                    run_id: "r2".into(),
                    decision: "allow".into(),
                    ts_millis: 9_999_999_999, // far in the future
                    ..Default::default()
                },
            ],
            server_now,
        );
        let gws = s.gateways("acme");
        assert_eq!(gws[0].last_push_millis, server_now);
        assert_eq!(gws[0].first_push_millis, server_now);
        // Descriptive only: the newest RECORD timestamp, unrelated to the
        // plane's own clock above.
        assert_eq!(gws[0].last_record_millis, 9_999_999_999);
    }

    #[test]
    fn an_empty_batch_is_a_heartbeat() {
        let s = Store::new();
        s.ingest_at_from("acme", Some("site-a"), &[], 1_000);
        let gws = s.gateways("acme");
        assert_eq!(
            gws.len(),
            1,
            "an empty push still opens the bucket: {gws:?}"
        );
        assert_eq!(gws[0].pushes, 1);
        assert_eq!(gws[0].calls, 0);
        assert_eq!(gws[0].last_push_millis, 1_000);

        // A second, later empty push is a second heartbeat.
        s.ingest_at_from("acme", Some("site-a"), &[], 2_000);
        let gws = s.gateways("acme");
        assert_eq!(gws[0].pushes, 2);
        assert_eq!(gws[0].last_push_millis, 2_000);
    }

    #[test]
    fn blocked_rows_count_as_calls_but_not_as_spend_at_the_gateway_level() {
        // Mirrors the same `is_blocked` gate `OrgTotals`/`RunAgg` are folded
        // through: a block is a guard firing, not spend, whichever site it
        // came from.
        let s = Store::new();
        s.ingest_from(
            "acme",
            Some("site-a"),
            &[
                rec("r1", 1000),
                CallRecord {
                    run_id: "r2".into(),
                    decision: "budget_exceeded".into(),
                    cost_microusd: 999_999,
                    ..Default::default()
                },
            ],
        );
        let gws = s.gateways("acme");
        assert_eq!(gws[0].calls, 2, "both calls counted");
        assert_eq!(
            gws[0].spent_microusd, 1000,
            "the blocked row's avoided-spend estimate must not inflate real spend"
        );
    }

    #[test]
    fn a_site_past_the_cap_folds_into_unnamed() {
        let s = Store::new();
        for i in 0..MAX_GATEWAYS_PER_ORG {
            s.ingest_from("acme", Some(&format!("site-{i}")), &[rec("r", 1)]);
        }
        // The cap is already reached; a brand new site name now folds into
        // "unnamed" rather than being admitted as (cap + 1)th bucket.
        s.ingest_from("acme", Some("one-too-many"), &[rec("r", 7)]);
        let gws = s.gateways("acme");
        assert_eq!(gws.len(), MAX_GATEWAYS_PER_ORG + 1, "the +1 is \"unnamed\"");
        let unnamed = gws
            .iter()
            .find(|g| g.site == "unnamed")
            .expect("unnamed bucket");
        assert_eq!(unnamed.spent_microusd, 7);
        assert!(
            !gws.iter().any(|g| g.site == "one-too-many"),
            "the over-cap site must never get its own bucket: {gws:?}"
        );
    }

    #[test]
    fn gateways_survive_a_snapshot_round_trip() {
        let s = Store::new();
        s.ingest_from("acme", Some("site-a"), &[rec("r1", 1500)]);
        let dir = std::env::temp_dir().join(format!("tf-gw-roundtrip-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("snap.json");
        s.save(&path).unwrap();

        let s2 = Store::new();
        s2.load(&path).unwrap();
        let gws = s2.gateways("acme");
        assert_eq!(gws.len(), 1, "{gws:?}");
        assert_eq!(gws[0].site, "site-a");
        assert_eq!(gws[0].spent_microusd, 1500);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_old_snapshot_without_gateways_loads_empty() {
        // A pre-invariant-65 snapshot has no `gateways` member at all - the
        // shape `unit_months`'s own pre-existing test pins for that field.
        let dir = std::env::temp_dir().join(format!("tf-gw-old-snap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.json");
        std::fs::write(&path, r#"{"orgs":{"acme":{}}}"#).unwrap();

        let s = Store::new();
        s.load(&path).unwrap();
        assert!(
            s.gateways("acme").is_empty(),
            "no per-site source in old data; never backfilled"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_run_keeps_the_last_named_site() {
        let s = Store::new();
        // First call from a site-bound key names the run's site...
        s.ingest_from("acme", Some("site-a"), &[rec("r1", 100)]);
        // ...a later call on the SAME run from an unbound key must not erase
        // it - "last non-empty wins", same rule `unit`/`owner` use.
        s.ingest_from("acme", None, &[rec("r1", 50)]);
        let run = s
            .runs("acme")
            .into_iter()
            .find(|r| r.run_id == "r1")
            .expect("run r1");
        assert_eq!(run.site, "site-a");
    }

    #[test]
    fn units_roll_up_by_unit_and_unassigned_bucket() {
        let s = Store::new();
        let r = |run: &str, unit: &str, decision: &str, cost: i64, ts: i64| CallRecord {
            run_id: run.into(),
            unit: unit.into(),
            decision: decision.into(),
            cost_microusd: cost,
            ts_millis: ts,
            ..Default::default()
        };
        s.ingest(
            "acme",
            &[
                r("r1", "treasury", "allow", 1000, 10),
                r("r2", "treasury", "allow", 2000, 20),
                // A budget-protection block for ops - its avoided cost must
                // NOT count toward the unit's real spend.
                r("r3", "ops", "allow", 500, 30),
                r("r3", "ops", "budget_exceeded", 999_999, 40),
                // Unmapped run (empty unit) rolls up under "unassigned" -
                // docs/20 section 3: never a silently-dropped/blank bucket.
                r("r4", "", "allow", 250, 50),
            ],
        );

        let units = s.units("acme");
        assert_eq!(units.len(), 3);
        // Sorted by spend desc: treasury (3000) > ops (500) > unassigned (250).
        assert_eq!(units[0].unit, "treasury");
        assert_eq!(units[0].spent_microusd, 3000);
        assert_eq!(units[0].calls, 2);
        assert_eq!(units[0].runs, 2);
        assert_eq!(units[0].last_seen, 20);

        assert_eq!(units[1].unit, "ops");
        // Blocked/avoided spend excluded - only the $0.0005 allow counts.
        assert_eq!(units[1].spent_microusd, 500);
        assert_eq!(units[1].calls, 2);
        assert_eq!(units[1].runs, 1);

        assert_eq!(units[2].unit, "unassigned");
        assert_eq!(units[2].spent_microusd, 250);
        assert_eq!(units[2].runs, 1);
    }

    /// I1 (docs/21-tool-runs.md): `tool_calls` rolls up through every
    /// aggregation the same way `spent_microusd` does - `RunAgg`, `AgentAgg`,
    /// `UnitAgg`, `Summary`, and the burn-rate series - including the
    /// blocked-row exclusion gate (except in the series, which is
    /// unconditional; see `Sample::tool_calls`'s doc).
    #[test]
    fn tool_calls_roll_up_across_runs_agents_units_summary_and_series() {
        let s = Store::new();
        let r = |run: &str,
                 agent: &str,
                 unit: &str,
                 decision: &str,
                 tool_calls: Option<u32>,
                 ts: i64| {
            CallRecord {
                run_id: run.into(),
                agent_id: agent.into(),
                unit: unit.into(),
                decision: decision.into(),
                ts_millis: ts,
                tool_calls,
                ..Default::default()
            }
        };
        s.ingest_at(
            "acme",
            &[
                r("r1", "planner", "treasury", "allow", Some(2), 10),
                r("r1", "planner", "treasury", "allow", Some(1), 20),
                // A budget-protection block: its (fabricated, in this test)
                // tool_calls must NOT count toward the real total - it never
                // reached the provider.
                r("r1", "planner", "treasury", "budget_exceeded", Some(99), 30),
                // A real zero (cache_hit, or a text-only call) contributes 0,
                // same as an absent observation.
                r("r2", "coder", "", "cache_hit", Some(0), 40),
                // No observation at all (pre-I1 gateway, or unparseable) also
                // contributes 0 - indistinguishable from a real zero at the
                // aggregate level, which is expected (see `CallRecord::tool_calls`'s doc).
                r("r2", "coder", "", "allow", None, 50),
            ],
            1_000,
        );

        let runs = s.runs("acme");
        let r1 = runs.iter().find(|r| r.run_id == "r1").unwrap();
        assert_eq!(
            r1.tool_calls, 3,
            "2 + 1 from the two allow rows, block excluded"
        );
        let r2 = runs.iter().find(|r| r.run_id == "r2").unwrap();
        assert_eq!(r2.tool_calls, 0);

        let agents = s.agents("acme");
        let planner = agents.iter().find(|a| a.agent_id == "planner").unwrap();
        assert_eq!(planner.tool_calls, 3);
        let coder = agents.iter().find(|a| a.agent_id == "coder").unwrap();
        assert_eq!(coder.tool_calls, 0);

        let units = s.units("acme");
        let treasury = units.iter().find(|u| u.unit == "treasury").unwrap();
        assert_eq!(treasury.tool_calls, 3);
        let unassigned = units.iter().find(|u| u.unit == "unassigned").unwrap();
        assert_eq!(unassigned.tool_calls, 0);

        let sum = s.summary("acme");
        assert_eq!(sum.tool_calls, 3, "org-wide total across every run");

        // Series: unconditional, so the blocked row's 99 DOES land in the
        // burn-rate bucket - it's an activity signal, not a trusted total.
        // (The cache_hit and no-observation rows contribute 0 each, same as
        // everywhere else - omitted from the sum below, not overlooked.)
        let buckets = s.series("acme", None, 1_000, 1_000, 1_000);
        let total_in_series: u64 = buckets.iter().map(|b| b.tool_calls).sum();
        assert_eq!(total_in_series, 2 + 1 + 99);
    }

    /// 2026-07-15T00:00:00Z, the same fixed mid-month instant the gateway's
    /// `unitledger` tests use.
    const JULY: i64 = 1_784_073_600_000;
    /// One day into the following month (2026-08-01T00:00:00Z).
    const AUGUST: i64 = JULY + 17 * DAY_MILLIS;

    /// A minimal record for the month-fold tests below.
    fn urec(run: &str, unit: &str, decision: &str, cost: i64, ts: i64) -> CallRecord {
        CallRecord {
            run_id: run.into(),
            unit: unit.into(),
            decision: decision.into(),
            cost_microusd: cost,
            ts_millis: ts,
            ..Default::default()
        }
    }

    /// [`month_key`] is a verbatim twin of
    /// `crates/gateway/src/unitledger.rs::month_key`; these are that module's
    /// `month_key_matches_known_dates` vectors, verbatim. If this test and
    /// that one ever disagree, enforcement and reporting have split-brained
    /// on what "this month" means - fix the drift, not the test.
    #[test]
    fn month_key_matches_unitledger_vectors() {
        assert_eq!(month_key(0), "1970-01");
        assert_eq!(month_key(-1), "1969-12");
        assert_eq!(month_key(JULY), "2026-07");
        assert_eq!(month_key(AUGUST), "2026-08");
        // 2024-02-29T12:00:00Z (leap day).
        assert_eq!(month_key(1_709_208_000_000), "2024-02");
    }

    /// The month-to-date fold windows by the PLANE's clock (`ingest_at`'s
    /// `now_ms`), rolls over lazily at the UTC month boundary like the
    /// gateway's `unitledger`, reads as zero for a stale window without
    /// mutating stored state, and ignores record timestamps entirely
    /// (a forged `ts_millis` must not be able to
    /// reset a month window).
    #[test]
    fn units_month_to_date_windows_by_plane_clock_and_rolls_over() {
        let s = Store::new();
        // Record timestamps are deliberate nonsense (epoch and far future):
        // only `now_ms` may pick the window.
        s.ingest_at(
            "acme",
            &[
                urec("r1", "treasury", "allow", 1000, 0),
                // Blocked: call counted, avoided spend excluded.
                urec(
                    "r1",
                    "treasury",
                    "budget_exceeded",
                    999_999,
                    999_999_999_999_999,
                ),
                urec("r2", "treasury", "allow", 2000, 10),
                urec("r3", "", "allow", 250, 20),
            ],
            JULY,
        );
        let units = s.units_at("acme", JULY + DAY_MILLIS);
        assert_eq!(units.len(), 2);
        assert_eq!(units[0].unit, "treasury");
        assert_eq!(units[0].month, "2026-07");
        assert_eq!(units[0].month_spent_microusd, 3000);
        assert_eq!(units[0].month_calls, 3);
        assert_eq!(units[0].spent_microusd, 3000);
        assert_eq!(units[1].unit, "unassigned");
        assert_eq!(units[1].month_spent_microusd, 250);

        // August, before any new traffic: month columns read as zero, the
        // row names the CURRENT window, all-time keeps the July history,
        // and the sort falls back to the all-time tie-break.
        let units = s.units_at("acme", AUGUST);
        assert_eq!(units[0].unit, "treasury");
        assert_eq!(units[0].month, "2026-08");
        assert_eq!(units[0].month_spent_microusd, 0);
        assert_eq!(units[0].month_calls, 0);
        assert_eq!(units[0].spent_microusd, 3000);

        // The first August ingest performs the actual (lazy) rollover and
        // starts fresh counters.
        s.ingest_at("acme", &[urec("r4", "treasury", "allow", 40, 30)], AUGUST);
        let units = s.units_at("acme", AUGUST);
        assert_eq!(units[0].unit, "treasury");
        assert_eq!(units[0].month_spent_microusd, 40);
        assert_eq!(units[0].month_calls, 1);
        assert_eq!(units[0].spent_microusd, 3040);
    }

    /// Month attribution is the unit resolved AT CALL TIME, mirroring what
    /// the gateway's `unitledger` actually enforced - deliberately NOT the
    /// [`RunAgg`] fold's last-non-empty-wins rule, which re-attributes a
    /// run's whole lifetime once a later record names its unit. Also covers
    /// the read-side union: a month-only bucket still gets a row with
    /// zeroed all-time/run columns.
    #[test]
    fn units_month_attribution_is_call_time_not_run_lifetime() {
        let s = Store::new();
        s.ingest_at("acme", &[urec("r1", "", "allow", 100, 10)], JULY);
        s.ingest_at("acme", &[urec("r1", "ops", "allow", 1, 20)], JULY);
        let units = s.units_at("acme", JULY);
        assert_eq!(units.len(), 2);
        // The all-time fold reads the whole run (101) as ops...
        let ops = units.iter().find(|u| u.unit == "ops").expect("ops row");
        assert_eq!(ops.spent_microusd, 101);
        assert_eq!(ops.runs, 1);
        assert_eq!(ops.month_spent_microusd, 1);
        // ...while the month fold keeps the pre-resolution 100 where the
        // gateway accounted it, visibly, in "unassigned".
        let un = units
            .iter()
            .find(|u| u.unit == "unassigned")
            .expect("unassigned row");
        assert_eq!(un.month_spent_microusd, 100);
        assert_eq!(un.spent_microusd, 0);
        assert_eq!(un.runs, 0);
    }

    /// The month accumulators are persisted (and load as empty month-zero
    /// state from a snapshot that predates them - covered by every OTHER
    /// test loading legacy fixtures, since `unit_months` is
    /// `#[serde(default)]`).
    #[test]
    fn unit_month_counters_persist_round_trip() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("tf-cloud-{}-unitmonths.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let s = Store::new();
        s.ingest_at("acme", &[urec("r1", "treasury", "allow", 1000, 10)], JULY);
        s.save(&path).expect("save");

        let s2 = Store::new();
        s2.load(&path).expect("load");
        let units = s2.units_at("acme", JULY);
        assert_eq!(units[0].unit, "treasury");
        assert_eq!(units[0].month_spent_microusd, 1000);
        assert_eq!(units[0].month_calls, 1);
        // A restart across a month boundary still reads the stale window
        // as zero.
        assert_eq!(s2.units_at("acme", AUGUST)[0].month_spent_microusd, 0);

        let _ = std::fs::remove_file(&path);
    }

    /// At [`MAX_UNIT_MONTH_KEYS`] distinct units, a NEW unit folds into
    /// "unassigned" (visible, docs/20 section 3) instead of growing the map
    /// or evicting - and existing units keep accumulating normally.
    #[test]
    fn unit_month_overflow_folds_into_unassigned() {
        let s = Store::new();
        let recs: Vec<CallRecord> = (0..MAX_UNIT_MONTH_KEYS)
            .map(|i| urec(&format!("r{i}"), &format!("u{i}"), "allow", 1, 0))
            .collect();
        s.ingest_at("acme", &recs, JULY);
        s.ingest_at("acme", &[urec("rx", "one-too-many", "allow", 7, 0)], JULY);
        s.ingest_at("acme", &[urec("ry", "u0", "allow", 5, 0)], JULY);

        let units = s.units_at("acme", JULY);
        // The overflowed unit still gets an all-time row - the RunAgg fold
        // is bounded by MAX_RUNS_PER_ORG, not this cap - but its MONTH
        // counter lives in "unassigned".
        assert_eq!(units.len(), MAX_UNIT_MONTH_KEYS + 2);
        let otm = units
            .iter()
            .find(|u| u.unit == "one-too-many")
            .expect("all-time row for the overflowed unit");
        assert_eq!(otm.spent_microusd, 7);
        assert_eq!(otm.month_spent_microusd, 0);
        let un = units
            .iter()
            .find(|u| u.unit == "unassigned")
            .expect("unassigned row");
        assert_eq!(un.month_spent_microusd, 7);
        let u0 = units.iter().find(|u| u.unit == "u0").expect("u0 row");
        assert_eq!(u0.month_spent_microusd, 6);
    }

    /// Central unit-budget overrides round-trip through the store, mirroring
    /// the run-budget precedent (see `alerts_fire_only_over_threshold_with_a_budget`'s
    /// sibling coverage of `set_budget`/`budgets`).
    #[test]
    fn unit_budget_roundtrips_through_store() {
        let s = Store::new();
        assert!(s.unit_budgets("acme").is_empty());
        s.set_unit_budget("acme", "treasury", 2_000_000_000);
        let budgets = s.unit_budgets("acme");
        assert_eq!(budgets.get("treasury"), Some(&2_000_000_000));
        // Orgs stay isolated, exactly like run budgets.
        assert!(s.unit_budgets("globex").is_empty());
    }

    /// `set_unit_budget_audited` appends a `control.unit_budget_set` entry -
    /// distinguishable from `control.set_budget` (run-scoped) - under the
    /// same one-write-lock discipline `set_budget_audited` uses.
    #[test]
    fn unit_budget_set_is_audited_with_a_distinguishable_action() {
        let s = Store::new();
        s.set_unit_budget_audited("acme", "treasury", 2_000_000_000, "key:abc123");
        let chain = s.audit("acme");
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].action, "control.unit_budget_set");
        assert_eq!(chain[0].subject, "treasury");
        assert_eq!(chain[0].detail, "budget_micros=2000000000");
        assert_eq!(chain[0].actor, "key:abc123");
        assert!(audit::verify_chain(&chain).is_ok());
    }

    #[test]
    fn savings_accumulate_across_reasons() {
        let s = Store::new();
        let r = |run: &str, decision: &str, cost: i64, saved: i64| CallRecord {
            run_id: run.into(),
            decision: decision.into(),
            cost_microusd: cost,
            saved_microusd: saved,
            ..Default::default()
        };
        s.ingest(
            "acme",
            &[
                r("r1", "allow", 1000, 0),
                r("r1", "budget_exceeded", 500_000, 0), // avoided spend
                r("r2", "loop_detected", 200_000, 0),   // avoided spend, 2nd run
                r("r1", "cache_hit", 0, 30_000),        // cache savings
                r("r3", "dlp_blocked", 9_000_000, 0),   // security — excluded
                r("r4", "allow", 800_000, 100_000),     // router savings
            ],
        );

        let sav = s.savings("acme");
        // Only budget-protection cost counts; dlp is excluded.
        assert_eq!(sav.blocked_spend_microusd, 700_000);
        assert_eq!(sav.cache_saved_microusd, 30_000);
        // The router-routed allow's saved_microusd lands under its own
        // dimension, not folded into cache_saved_microusd.
        assert_eq!(sav.router_saved_microusd, 100_000);
        // Distinct blocked runs: r1 and r2 (r3's dlp doesn't count).
        assert_eq!(sav.budget_breaks, 2);
        assert_eq!(sav.total_saved_microusd, 830_000);
    }

    #[test]
    fn savings_breaks_are_distinct_by_run() {
        let s = Store::new();
        let r = |run: &str| CallRecord {
            run_id: run.into(),
            decision: "budget_exceeded".into(),
            cost_microusd: 1_000_000,
            ..Default::default()
        };
        // Same run blocked twice → one break; blocked_spend still sums both.
        s.ingest("acme", &[r("r1"), r("r1")]);
        let sav = s.savings("acme");
        assert_eq!(sav.budget_breaks, 1);
        assert_eq!(sav.blocked_spend_microusd, 2_000_000);
    }

    /// The attribution-split regression test: a cache hit, a router-routed
    /// allow, and a budget-protection block, each ingested once. Every
    /// dimension must get exactly its own share, none of the others', and
    /// total_saved_microusd must be their sum.
    #[test]
    fn savings_splits_cache_router_and_blocked_into_exact_shares() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                CallRecord {
                    run_id: "r1".into(),
                    decision: "cache_hit".into(),
                    saved_microusd: 50_000,
                    ..Default::default()
                },
                CallRecord {
                    run_id: "r2".into(),
                    decision: "allow".into(),
                    cost_microusd: 300_000,
                    saved_microusd: 75_000,
                    ..Default::default()
                },
                CallRecord {
                    run_id: "r3".into(),
                    decision: "budget_exceeded".into(),
                    cost_microusd: 1_000_000,
                    ..Default::default()
                },
            ],
        );
        let sav = s.savings("acme");
        assert_eq!(sav.cache_saved_microusd, 50_000);
        assert_eq!(sav.router_saved_microusd, 75_000);
        assert_eq!(sav.blocked_spend_microusd, 1_000_000);
        assert_eq!(
            sav.total_saved_microusd,
            sav.cache_saved_microusd + sav.router_saved_microusd + sav.blocked_spend_microusd
        );
        assert_eq!(sav.total_saved_microusd, 1_125_000);
    }

    #[test]
    fn savings_persist_round_trip() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("tf-cloud-{}-savings.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let s = Store::new();
        s.ingest(
            "acme",
            &[
                CallRecord {
                    run_id: "r1".into(),
                    decision: "budget_exceeded".into(),
                    cost_microusd: 400_000,
                    ..Default::default()
                },
                CallRecord {
                    run_id: "r2".into(),
                    decision: "cache_hit".into(),
                    saved_microusd: 60_000,
                    ..Default::default()
                },
                CallRecord {
                    run_id: "r3".into(),
                    decision: "allow".into(),
                    cost_microusd: 900_000,
                    saved_microusd: 20_000,
                    ..Default::default()
                },
            ],
        );
        s.save(&path).expect("save");

        // Totals — including distinct budget_breaks — survive a reload.
        let s2 = Store::new();
        s2.load(&path).expect("load");
        let sav = s2.savings("acme");
        assert_eq!(sav.blocked_spend_microusd, 400_000);
        assert_eq!(sav.cache_saved_microusd, 60_000);
        assert_eq!(sav.router_saved_microusd, 20_000);
        assert_eq!(sav.budget_breaks, 1);
        assert_eq!(sav.total_saved_microusd, 480_000);

        // An old snapshot with no `savings` field loads to zeros, not an error.
        let old = dir.join(format!("tf-cloud-{}-oldsnap.json", std::process::id()));
        std::fs::write(
            &old,
            br#"{"orgs":{},"killed":{},"budgets":{},"devices":{}}"#,
        )
        .expect("write old snapshot");
        let s3 = Store::new();
        s3.load(&old).expect("load old snapshot");
        assert_eq!(s3.savings("acme").total_saved_microusd, 0);

        // A snapshot whose SavingsAcc predates router_saved_microusd (it only
        // carries the two original fields) loads router_saved_microusd to 0
        // via #[serde(default)], not a deserialize error.
        let pre_router = dir.join(format!(
            "tf-cloud-{}-preroutersnap.json",
            std::process::id()
        ));
        std::fs::write(
            &pre_router,
            br#"{"orgs":{},"killed":{},"budgets":{},"devices":{},
                "savings":{"acme":{"blocked_spend_microusd":400000,
                "cache_saved_microusd":60000,"breaks":["r1"],"budget_breaks":1}}}"#,
        )
        .expect("write pre-router snapshot");
        let s4 = Store::new();
        s4.load(&pre_router).expect("load pre-router snapshot");
        let sav4 = s4.savings("acme");
        assert_eq!(sav4.blocked_spend_microusd, 400_000);
        assert_eq!(sav4.cache_saved_microusd, 60_000);
        assert_eq!(sav4.router_saved_microusd, 0);
        assert_eq!(sav4.total_saved_microusd, 460_000);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::remove_file(&pre_router);
    }

    /// C3: `cache_saved_microusd` and `router_saved_microusd` (the source of
    /// `/v1/savings`'s customer-facing all-time "Saved" headline) must each
    /// only be credited by the one real decision that can legitimately carry
    /// it: `cache_hit` for cache, `allow` for router. A record is untrusted
    /// input whatever credential posted it, so without this gate a caller
    /// could POST
    /// `{"decision":"anything","saved_microusd":N}` and inflate either figure
    /// for free.
    #[test]
    fn savings_dimensions_only_count_on_their_real_decision() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                // A fabricated/unrecognized decision carrying a huge claimed
                // saving must contribute ZERO to every dimension.
                CallRecord {
                    run_id: "r1".into(),
                    decision: "pwned".into(),
                    saved_microusd: 999_999_999_999,
                    ..Default::default()
                },
                // A real `allow` row's saved_microusd is the model router's
                // avoided spend: credited to router, never to cache.
                CallRecord {
                    run_id: "r2".into(),
                    decision: "allow".into(),
                    saved_microusd: 999_999_999_999,
                    ..Default::default()
                },
                // A budget-protection block is not a recognized savings
                // carrier; its saved_microusd must not count either.
                CallRecord {
                    run_id: "r3".into(),
                    decision: "budget_exceeded".into(),
                    saved_microusd: 999_999_999_999,
                    ..Default::default()
                },
                // A real cache hit still counts, for the exact amount.
                CallRecord {
                    run_id: "r4".into(),
                    decision: "cache_hit".into(),
                    saved_microusd: 30_000,
                    ..Default::default()
                },
            ],
        );
        let sav = s.savings("acme");
        assert_eq!(
            sav.cache_saved_microusd, 30_000,
            "only the real cache_hit's saved_microusd may count as cache"
        );
        assert_eq!(
            sav.router_saved_microusd, 999_999_999_999,
            "the real allow's saved_microusd counts as router, never as cache"
        );
        assert_eq!(sav.total_saved_microusd, 1_000_000_029_999);
    }

    /// C4: attacker-controlled `cost_microusd`/`saved_microusd` accumulators
    /// must saturate rather than silently wrap in a release build (no global
    /// `overflow-checks` is enabled — see `Cargo.toml`), and a negative cost
    /// (nonsensical, and a way to deflate a total) must be clamped to zero at
    /// the ingest boundary rather than subtracted.
    #[test]
    fn ingest_saturates_on_overflow_and_clamps_negative_cost() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                CallRecord {
                    run_id: "r1".into(),
                    decision: "allow".into(),
                    cost_microusd: i64::MAX,
                    ..Default::default()
                },
                CallRecord {
                    run_id: "r1".into(),
                    decision: "allow".into(),
                    cost_microusd: i64::MAX,
                    ..Default::default()
                },
            ],
        );
        // Org totals AND the per-run aggregate saturate at i64::MAX — never
        // wrap into a negative or garbage value.
        let sum = s.summary("acme");
        assert_eq!(sum.spent_microusd, i64::MAX);
        let runs = s.runs("acme");
        let r1 = runs.iter().find(|r| r.run_id == "r1").expect("r1");
        assert_eq!(r1.spent_microusd, i64::MAX);

        // A negative cost contributes exactly 0, not a negative adjustment.
        let s2 = Store::new();
        s2.ingest(
            "acme",
            &[CallRecord {
                run_id: "r2".into(),
                decision: "allow".into(),
                cost_microusd: -999_999,
                ..Default::default()
            }],
        );
        assert_eq!(s2.summary("acme").spent_microusd, 0);
        let runs2 = s2.runs("acme");
        assert_eq!(runs2[0].spent_microusd, 0);
    }

    #[test]
    fn decision_counts_accumulate_and_persist() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("tf-cloud-{}-decisions.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let s = Store::new();
        s.ingest(
            "acme",
            &[
                block_at("r1", "allow", 1000, 10),
                block_at("r1", "budget_exceeded", 0, 20),
                block_at("r2", "budget_exceeded", 0, 30),
                block_at("r2", "loop_detected", 0, 40),
                block_at("r3", "allow", 500, 50),
            ],
        );
        // Every decision — blocked or not — is tallied.
        let dc = s.decision_counts("acme");
        assert_eq!(dc.get("allow").copied(), Some(2));
        assert_eq!(dc.get("budget_exceeded").copied(), Some(2));
        assert_eq!(dc.get("loop_detected").copied(), Some(1));
        // Orgs are isolated.
        assert!(s.decision_counts("other").is_empty());

        s.save(&path).expect("save");
        let s2 = Store::new();
        s2.load(&path).expect("load");
        let dc2 = s2.decision_counts("acme");
        assert_eq!(dc2.get("budget_exceeded").copied(), Some(2));
        assert_eq!(dc2.get("loop_detected").copied(), Some(1));

        // An old snapshot with no `decision_counts` field loads to empty.
        let old = dir.join(format!("tf-cloud-{}-olddc.json", std::process::id()));
        std::fs::write(
            &old,
            br#"{"orgs":{},"killed":{},"budgets":{},"devices":{}}"#,
        )
        .expect("write old snapshot");
        let s3 = Store::new();
        s3.load(&old).expect("load old snapshot");
        assert!(s3.decision_counts("acme").is_empty());

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&old);
    }

    /// The constants contract the gateway generates (`scripts/constants.sh`),
    /// read as committed. Its `breaker_reasons` are written from the gateway's
    /// `ALL_BREAKER_REASONS`, which `constants::exhaustiveness_guard` holds to
    /// `BreakerReason` at compile time, and `constants.sh` holds the committed
    /// file to the generator. Reading it here rather than retyping the reasons
    /// is the point: the list below this test used to be typed out by hand
    /// and said seven of nine for as long as the identity-map pair existed.
    const CONSTANTS_CONTRACT: &str = include_str!("../../../contracts/tokenfuse-constants.json");

    /// Every Breaker reason's wire string, from the contract.
    fn published_breaker_reasons() -> Vec<String> {
        let doc: serde_json::Value =
            serde_json::from_str(CONSTANTS_CONTRACT).expect("the contract is JSON");
        doc["breaker_reasons"]
            .as_array()
            .expect("the contract publishes breaker_reasons")
            .iter()
            .map(|r| {
                r["wire"]
                    .as_str()
                    .expect("each reason carries its wire string")
                    .to_string()
            })
            .collect()
    }

    /// `is_known_decision` must accept every real `BreakerReason` wire string
    /// plus `allow`/`cache_hit`, and reject the rest: the exact list a
    /// fabricated `decision` (see `ingest_ignores_fabricated_decisions` below)
    /// must fail to join. Invariant 83: the reasons are read from the
    /// published contract, so a reason the gateway adds reaches this check
    /// without anybody remembering to retype it.
    #[test]
    fn known_decisions_cover_every_breaker_reason() {
        let published = published_breaker_reasons();
        assert!(
            !published.is_empty(),
            "the contract published no Breaker reasons, so this measured nothing"
        );
        let missing: Vec<&str> = published
            .iter()
            .map(String::as_str)
            .filter(|r| !is_known_decision(r))
            .collect();
        assert!(
            missing.is_empty(),
            "Breaker reasons the gateway publishes and the Cloud does not trust as \
             evidence: {missing:?}"
        );
        // And the other way: nothing on the list but the two non-blocking
        // outcomes and what the gateway publishes, so a fabricated decision
        // added here by hand is caught as surely as a real one left out.
        let extra: Vec<&str> = KNOWN_DECISIONS
            .iter()
            .copied()
            .filter(|d| !matches!(*d, "allow" | "cache_hit") && !is_cost_only_decision(d))
            .filter(|d| !published.iter().any(|p| p == d))
            .collect();
        assert!(
            extra.is_empty(),
            "decisions the Cloud trusts that the gateway does not publish: {extra:?}"
        );
        assert!(is_known_decision("allow"));
        assert!(is_known_decision("cache_hit"));
        assert!(!is_known_decision("pwned"));
        assert!(!is_known_decision(""));
    }

    /// Both reasons the hand-typed list left out, identity and a unit's cap,
    /// are compliance evidence like the other seven: counted in
    /// `/v1/compliance`'s `decision_counts`.
    #[test]
    fn refusals_for_identity_and_a_units_cap_are_compliance_evidence() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                refused_for_identity("r1", VICTIM, IMPOSTER_KEY, 1),
                refused_for_identity("r1", VICTIM, IMPOSTER_KEY, 2),
                block_at("r2", "unit_budget_exceeded", 0, 3),
            ],
        );
        let dc = s.decision_counts("acme");
        assert_eq!(
            dc.get("identity_mismatch"),
            Some(&2),
            "refusals for identity are evidence: {dc:?}"
        );
        assert_eq!(
            dc.get("unit_budget_exceeded"),
            Some(&1),
            "a unit's cap firing is evidence: {dc:?}"
        );
    }

    // --- invariant 87: a warn-mode identity mismatch is marked ------------

    /// A call the gateway forwarded although its identity check would have
    /// refused it (`TOKENFUSE_IDENTITY_STRICT=warn`), as the gateway pushes
    /// it: `allow`, the claimed agent id, the credential, and the reason.
    fn warned(run: &str, reason: &str, ts: i64) -> CallRecord {
        serde_json::from_value(serde_json::json!({
            "ts_millis": ts,
            "run_id": run,
            "model": "claude-sonnet-5",
            "decision": "allow",
            "cost_microusd": 7_000,
            "step": 1,
            "agent_id": VICTIM,
            "key_id": IMPOSTER_KEY,
            "identity_reason": reason,
        }))
        .expect("the gateway's wire record deserializes")
    }

    /// The run says how many of its calls the identity check would have
    /// refused, and the latest reason, so a warn-mode mismatch no longer
    /// reads as an honest call; the fleet total counts them too.
    #[test]
    fn a_warn_mode_identity_mismatch_is_counted_on_the_run_and_the_fleet() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                pushed("r1", "claude-sonnet-5", "allow", 7_000, 1, Some("known")),
                warned("r1", "agent_id_not_allowed", 2),
                warned("r1", "agent_id_contradicts_proven_chain", 3),
            ],
        );
        let v = run_json(&s, "r1");
        assert_eq!(v["identity_warned"], 2, "{v}");
        assert_eq!(
            v["last_identity_reason"], "agent_id_contradicts_proven_chain",
            "{v}"
        );
        assert_eq!(v["blocked"], 0, "warn forwarded them: {v}");
        assert_eq!(v["spent_microusd"], 21_000, "and they were spent: {v}");
        let sum = serde_json::to_value(s.summary("acme")).unwrap();
        assert_eq!(sum["identity_warned_calls"], 2, "{sum}");
    }

    /// The reason is a word from the gateway's own fixed vocabulary; any other
    /// string an ingest credential sends is counted as a mismatch and never
    /// shown as its reason.
    #[test]
    fn an_identity_reason_outside_the_vocabulary_is_never_shown() {
        let s = Store::new();
        s.ingest("acme", &[warned("r1", "<img src=x onerror=alert(1)>", 1)]);
        let v = run_json(&s, "r1");
        assert_eq!(v["identity_warned"], 1, "{v}");
        assert_eq!(v["last_identity_reason"], "", "{v}");
    }

    // --- invariant 86: a refused run and a fallback price are visible -----
    //
    // Read through `serde_json::to_value`, the shape `/v1/runs` and
    // `/v1/summary` serve, so these tests read exactly what the dashboard does.

    /// One record as the gateway pushes it, with an optional `price_basis`
    /// (the wire-only key beside `owner`), built from JSON like `/v1/ingest`.
    fn pushed(
        run: &str,
        model: &str,
        decision: &str,
        cost: i64,
        ts: i64,
        basis: Option<&str>,
    ) -> CallRecord {
        let mut v = serde_json::json!({
            "ts_millis": ts,
            "run_id": run,
            "model": model,
            "decision": decision,
            "cost_microusd": cost,
            "step": 1,
            "agent_id": PLANNER,
        });
        if let Some(b) = basis {
            v["price_basis"] = serde_json::json!(b);
        }
        serde_json::from_value(v).expect("the gateway's wire record deserializes")
    }

    fn run_json(s: &Store, run: &str) -> serde_json::Value {
        let r = s
            .runs("acme")
            .into_iter()
            .find(|r| r.run_id == run)
            .expect("the run is retained");
        serde_json::to_value(&r).unwrap()
    }

    /// The Runs table showed a run whose every call was refused 403 as
    /// "live", $0, N calls. The run says how many of its calls were refused,
    /// and what its latest call's decision was.
    #[test]
    fn a_run_reports_its_refused_calls_and_its_latest_decision() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                pushed("r1", "claude-sonnet-5", "allow", 10, 1, Some("known")),
                refused_for_identity("r1", VICTIM, IMPOSTER_KEY, 2),
                refused_for_identity("r1", VICTIM, IMPOSTER_KEY, 3),
            ],
        );
        let v = run_json(&s, "r1");
        assert_eq!(v["blocked"], 2, "{v}");
        assert_eq!(v["last_decision"], "identity_mismatch", "{v}");
        s.ingest(
            "acme",
            &[pushed(
                "r1",
                "claude-sonnet-5",
                "allow",
                10,
                4,
                Some("known"),
            )],
        );
        let v = run_json(&s, "r1");
        assert_eq!(v["blocked"], 2, "{v}");
        assert_eq!(
            v["last_decision"], "allow",
            "an admitted retry is the latest: {v}"
        );
    }

    /// A batch can arrive late (the gateway's retry queue): the latest
    /// decision is the latest CALL's, not the last record pushed.
    #[test]
    fn the_latest_decision_is_the_latest_call_not_the_last_pushed() {
        let s = Store::new();
        s.ingest("acme", &[pushed("r1", "m", "budget_exceeded", 0, 10, None)]);
        s.ingest("acme", &[pushed("r1", "m", "allow", 5, 5, Some("known"))]);
        let v = run_json(&s, "r1");
        assert_eq!(v["last_decision"], "budget_exceeded", "{v}");
        assert_eq!(v["blocked"], 1, "{v}");
    }

    /// A decision the Cloud does not trust (invariant 83) is never shown as
    /// the run's decision and never counted as a refusal.
    #[test]
    fn an_unrecognised_decision_is_never_the_runs_decision_or_a_refusal() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                pushed("r1", "m", "allow", 5, 1, Some("known")),
                pushed("r1", "m", "<b>pwned</b>", 0, 2, None),
            ],
        );
        let v = run_json(&s, "r1");
        assert_eq!(v["last_decision"], "allow", "{v}");
        assert_eq!(v["blocked"], 0, "{v}");
        assert_eq!(v["calls"], 2, "still counted as a call, as before: {v}");
    }

    /// The gateway names the basis each admitted call was charged at. The
    /// Cloud counts the fallback-priced ones per run and per model, and the
    /// admitted calls whose gateway named no basis (older than this field),
    /// whose charge may be at the fallback with no way to tell here.
    #[test]
    fn fallback_priced_calls_are_counted_per_run_and_per_model() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                pushed(
                    "r1",
                    "claude-sonnet-6",
                    "allow",
                    52_500,
                    1,
                    Some("fallback"),
                ),
                pushed(
                    "r1",
                    "claude-sonnet-6",
                    "allow",
                    52_500,
                    2,
                    Some("fallback"),
                ),
                pushed("r1", "claude-sonnet-5", "allow", 7_000, 3, Some("known")),
                pushed("r2", "claude-sonnet-5", "allow", 7_000, 4, None),
            ],
        );
        let r1 = run_json(&s, "r1");
        assert_eq!(r1["fallback_calls"], 2, "{r1}");
        assert_eq!(r1["basis_unreported_calls"], 0, "{r1}");
        let r2 = run_json(&s, "r2");
        assert_eq!(r2["fallback_calls"], 0, "{r2}");
        assert_eq!(r2["basis_unreported_calls"], 1, "{r2}");
        let sum = serde_json::to_value(s.summary("acme")).unwrap();
        assert_eq!(sum["fallback_calls"], 2, "{sum}");
        assert_eq!(sum["basis_unreported_calls"], 1, "{sum}");
        assert_eq!(
            sum["fallback_models"],
            serde_json::json!([{"model": "claude-sonnet-6", "calls": 2}]),
            "{sum}"
        );
    }

    /// Only an admitted call is charged at a basis: a refused one's figure is
    /// an avoided estimate. A basis that is neither word is not believed.
    #[test]
    fn a_refused_call_or_an_unknown_basis_is_never_a_fallback_charge() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                pushed(
                    "r1",
                    "claude-sonnet-6",
                    "budget_exceeded",
                    52_500,
                    1,
                    Some("fallback"),
                ),
                pushed(
                    "r1",
                    "claude-sonnet-6",
                    "allow",
                    52_500,
                    2,
                    Some("<script>"),
                ),
            ],
        );
        let v = run_json(&s, "r1");
        assert_eq!(v["fallback_calls"], 0, "{v}");
        assert_eq!(
            v["basis_unreported_calls"], 1,
            "a basis that is neither known nor fallback is unreported: {v}"
        );
        let sum = serde_json::to_value(s.summary("acme")).unwrap();
        assert_eq!(sum["fallback_models"], serde_json::json!([]), "{sum}");
    }

    /// Model ids are caller-chosen: the per-model fold is bounded, and the
    /// calls past the bound are still counted.
    #[test]
    fn the_fallback_model_fold_is_bounded_and_loses_no_call() {
        let s = Store::new();
        let records: Vec<CallRecord> = (0..300)
            .map(|i| {
                pushed(
                    "r1",
                    &format!("model-{i:03}"),
                    "allow",
                    1,
                    i,
                    Some("fallback"),
                )
            })
            .collect();
        s.ingest("acme", &records);
        let sum = serde_json::to_value(s.summary("acme")).unwrap();
        let models = sum["fallback_models"].as_array().expect("a list");
        assert!(models.len() <= 257, "{} model rows", models.len());
        let total: u64 = models.iter().map(|m| m["calls"].as_u64().unwrap()).sum();
        assert_eq!(total, 300, "every call is counted somewhere");
        assert_eq!(sum["fallback_calls"], 300);
    }

    /// The fleet counts persist like every other org total.
    #[test]
    fn fallback_counts_survive_a_snapshot_round_trip() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                pushed(
                    "r1",
                    "claude-sonnet-6",
                    "allow",
                    52_500,
                    1,
                    Some("fallback"),
                ),
                pushed("r1", "claude-sonnet-5", "allow", 7_000, 2, None),
            ],
        );
        let dir = std::env::temp_dir().join(format!("tf-basis-roundtrip-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("snap.json");
        s.save(&path).unwrap();
        let s2 = Store::new();
        s2.load(&path).unwrap();
        let sum = serde_json::to_value(s2.summary("acme")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(sum["fallback_calls"], 1, "{sum}");
        assert_eq!(sum["basis_unreported_calls"], 1, "{sum}");
        assert_eq!(
            sum["fallback_models"],
            serde_json::json!([{"model": "claude-sonnet-6", "calls": 1}]),
            "{sum}"
        );
        let r = serde_json::to_value(&s2.runs("acme")[0]).unwrap();
        assert_eq!(r["fallback_calls"], 1, "{r}");
    }

    // --- invariant 84: a refusal for identity is the credential's ---------
    //
    // The Cloud side of invariant 81. A call refused `identity_mismatch` was
    // refused because the credential may not speak as the agent id it claimed,
    // so that id names somebody who did not make the call.

    /// The agent an impersonation claims.
    const VICTIM: &str = "agent://acme.example/payments";
    /// The credential that made the impersonation.
    const IMPOSTER_KEY: &str = "forge-imposter";
    /// Where the Cloud files the impersonation's refusals.
    const IMPOSTER_BUCKET: &str = "key:forge-imposter";

    /// A call refused for identity, as the gateway's `CloudSink` pushes it:
    /// the header's claimed `agent_id`, the credential's `key_id`, nothing
    /// spent. Built from JSON, the way `/v1/ingest` reads a record, so it
    /// carries `key_id` exactly as the wire does.
    fn refused_for_identity(run: &str, claimed: &str, key: &str, ts: i64) -> CallRecord {
        serde_json::from_value(serde_json::json!({
            "ts_millis": ts,
            "run_id": run,
            "model": "claude-sonnet-5",
            "decision": "identity_mismatch",
            "cost_microusd": 0,
            "step": 1,
            "agent_id": claimed,
            "key_id": key,
        }))
        .expect("the gateway's wire record deserializes")
    }

    fn admitted(run: &str, agent: &str, cost: i64, ts: i64) -> CallRecord {
        CallRecord {
            ts_millis: ts,
            run_id: run.into(),
            decision: "allow".into(),
            cost_microusd: cost,
            step: 1,
            agent_id: agent.into(),
            ..Default::default()
        }
    }

    /// `/v1/agents` and `/v1/runs`: the impersonation's run is the
    /// credential's, and the victim keeps exactly the run it made.
    #[test]
    fn an_identity_refusal_is_not_filed_under_the_agent_it_claimed() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                admitted("victim-run", VICTIM, 700, 10),
                refused_for_identity("imposter-run", VICTIM, IMPOSTER_KEY, 20),
                refused_for_identity("imposter-run", VICTIM, IMPOSTER_KEY, 21),
            ],
        );
        let agents = s.agents("acme");
        let victim = agents
            .iter()
            .find(|a| a.agent_id == VICTIM)
            .expect("the victim's own run is still its own");
        assert_eq!(
            (victim.runs, victim.calls, victim.spent_microusd),
            (1, 1, 700),
            "the victim made one run of one call; the refusals are not its: {agents:?}"
        );
        let key = agents
            .iter()
            .find(|a| a.agent_id == IMPOSTER_BUCKET)
            .unwrap_or_else(|| panic!("the refusals are filed under the credential: {agents:?}"));
        assert_eq!((key.runs, key.calls, key.spent_microusd), (1, 2, 0));
        let run = s
            .runs("acme")
            .into_iter()
            .find(|r| r.run_id == "imposter-run")
            .expect("the refused run is still a run");
        assert_eq!(run.agent_id, IMPOSTER_BUCKET);
    }

    /// `/v1/spend`: the refusal is the credential's blocked call, never the
    /// victim's, as in the FOCUS export.
    #[test]
    fn an_identity_refusal_is_the_credentials_blocked_call_in_spend() {
        let s = Store::new();
        let now = 20_000 * DAY_MILLIS + 3_600_000;
        s.ingest_at(
            "acme",
            &[
                admitted("victim-run", VICTIM, 700, now),
                refused_for_identity("imposter-run", VICTIM, IMPOSTER_KEY, now),
                refused_for_identity("imposter-run", VICTIM, IMPOSTER_KEY, now),
            ],
            now,
        );
        let w = s.spend_window("acme", 1, now);
        let victim = w
            .agents
            .iter()
            .find(|a| a.agent_id == VICTIM)
            .expect("the victim spent");
        assert_eq!(
            (victim.calls, victim.blocked, victim.spent_microusd),
            (1, 0, 700),
            "nothing of the victim's was blocked: {:?}",
            w.agents
        );
        let key = w
            .agents
            .iter()
            .find(|a| a.agent_id == IMPOSTER_BUCKET)
            .unwrap_or_else(|| panic!("filed under the credential: {:?}", w.agents));
        assert_eq!((key.calls, key.blocked, key.spent_microusd), (2, 2, 0));
        assert_eq!((w.calls, w.blocked, w.spent_microusd), (3, 2, 700));
    }

    /// With client keys off the record names no credential: the refusal is
    /// filed under nobody, which a reader can see, rather than under the
    /// claimed id, which it cannot tell from the truth.
    #[test]
    fn an_identity_refusal_with_no_credential_is_filed_under_nobody() {
        let s = Store::new();
        let now = 20_000 * DAY_MILLIS + 3_600_000;
        s.ingest_at("acme", &[refused_for_identity("r1", VICTIM, "", now)], now);
        let w = s.spend_window("acme", 1, now);
        assert!(
            w.agents.iter().all(|a| a.agent_id != VICTIM),
            "never under the claim: {:?}",
            w.agents
        );
        assert_eq!(w.agents.len(), 1);
        assert_eq!(
            (w.agents[0].agent_id.as_str(), w.agents[0].blocked),
            ("", 1)
        );
        assert_eq!(s.runs("acme")[0].agent_id, "");
        assert!(s.agents("acme").iter().all(|a| a.agent_id != VICTIM));
    }

    /// A run id is the caller's choice, so an impersonation can name a run
    /// the victim really made. Its refusal must not take the run over.
    #[test]
    fn a_refusal_for_identity_never_overwrites_the_agent_an_admitted_call_named() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[
                admitted("r1", PLANNER, 10, 10),
                refused_for_identity("r1", VICTIM, IMPOSTER_KEY, 20),
            ],
        );
        assert_eq!(s.runs("acme")[0].agent_id, PLANNER);
    }

    /// The dashboard's Owners card reads `/v1/owners`: the key's owner runs
    /// her own agent, and her key's impersonation does not add its victim to
    /// the agents she is running. A credential is not an agent either.
    #[test]
    fn a_key_owners_agents_never_include_the_agent_her_key_impersonated() {
        let s = Store::new();
        let alice = "user://acme/alice";
        let mut own = admitted("a1", "agent://acme.example/alice-bot", 100, 10);
        own.owner = alice.into();
        let mut refused = refused_for_identity("i1", VICTIM, IMPOSTER_KEY, 20);
        refused.owner = alice.into();
        s.ingest("acme", &[own, refused]);
        let owners = s.owners("acme");
        let o = owners
            .iter()
            .find(|o| o.owner == alice)
            .expect("alice owns both runs");
        assert_eq!(o.runs, 2, "both runs are hers");
        assert_eq!(
            o.agents, 1,
            "she runs one agent; the victim her key claimed is not one of hers: {owners:?}"
        );
    }

    /// `fanout_explosion` names an agent driving many runs. Runs an
    /// impersonation opened under the victim's id are not the victim's.
    #[test]
    fn an_impersonation_never_raises_a_fanout_explosion_naming_its_victim() {
        let cfg = IncidentConfig {
            fanout_runs: 4,
            ..Default::default()
        };
        let w = cfg.fanout_window_ms;
        let s = Store::with_incident_config(cfg);
        let now = 100_000_000;
        fan_history(&s, VICTIM, 2, 5, now, w); // the victim's own habit: two runs
        for i in 0..12 {
            s.ingest_at(
                "acme",
                &[refused_for_identity(
                    &format!("imp-r{i}"),
                    VICTIM,
                    IMPOSTER_KEY,
                    now + i,
                )],
                now + i,
            );
        }
        let named: Vec<Incident> = s
            .incidents("acme")
            .into_iter()
            .filter(|i| i.agent_id.as_deref() == Some(VICTIM))
            .collect();
        assert!(
            named.is_empty(),
            "an incident names the victim for runs it never made: {named:?}"
        );
    }

    /// The agent-event a run's incident or kill carries is the run's agent,
    /// and a run filed under a credential has none: a key is not an agent id
    /// (agent-passport SPEC 6.1) and the claimed id is not the caller's.
    #[test]
    fn a_run_filed_under_a_credential_names_no_agent_for_its_events() {
        let s = Store::new();
        s.ingest(
            "acme",
            &[refused_for_identity("r1", VICTIM, IMPOSTER_KEY, 10)],
        );
        let inner = s.inner.read().unwrap();
        assert_eq!(agent_for_run(&inner, "acme", "r1"), None);
    }

    /// A caller refused for identity was stopped by the gateway, on every
    /// call; it did not go quiet. `run_stalled` must not report it, and
    /// before invariant 83 it did, naming the claimed agent.
    #[test]
    fn a_run_refused_for_identity_is_stopped_not_stalled() {
        let s = Store::new();
        s.ingest_at(
            "acme",
            &[refused_for_identity("r1", VICTIM, IMPOSTER_KEY, T0)],
            T0,
        );
        s.ingest_at(
            "acme",
            &[refused_for_identity("r1", VICTIM, IMPOSTER_KEY, T0 + 1_000)],
            T0 + 1_000,
        );
        assert_eq!(
            s.sweep_stalled_at(T0 + 1_000 + 3_600_000).len(),
            0,
            "a run refused on every call was stopped, not stalled"
        );
    }

    /// A holder of an ingest credential POSTing a fabricated `decision`
    /// string must not be able to pollute `/v1/compliance` evidence or forge
    /// an incident. A real
    /// `budget_exceeded`, by contrast, must still do both.
    #[test]
    fn ingest_ignores_fabricated_decisions_for_compliance_and_incidents() {
        let s = Store::new();
        let now = 1_000_000;

        // A fabricated decision: counted toward calls, but must not appear in
        // decision_counts or drive any detector.
        s.ingest_at("acme", &[block_at("r1", "pwned", 0, now)], now);
        assert!(
            !s.decision_counts("acme").contains_key("pwned"),
            "fabricated decision must not appear in decision_counts"
        );
        assert!(
            s.incidents("acme").is_empty(),
            "fabricated decision must not create an incident"
        );
        assert_eq!(s.runs("acme")[0].calls, 1, "calls still accounted for");

        // The real budget_exceeded reason, three times, still trips
        // budget_exhausted AND lands in decision_counts — proving the
        // allow-list doesn't just silently swallow everything.
        s.ingest_at(
            "acme",
            &[
                block_at("r2", "budget_exceeded", 1000, now),
                block_at("r2", "budget_exceeded", 1000, now),
                block_at("r2", "budget_exceeded", 1000, now),
            ],
            now,
        );
        assert_eq!(
            s.decision_counts("acme").get("budget_exceeded").copied(),
            Some(3)
        );
        assert!(
            s.incidents("acme")
                .iter()
                .any(|i| i.id == "budget_exhausted:r2"),
            "real budget_exceeded must still trip an incident"
        );
    }

    #[test]
    fn incident_kind_counts_fold_by_kind() {
        let s = Store::new();
        let now = 1_000_000;
        // Three budget-protection blocks on one run trip a budget_exhausted.
        s.ingest_at(
            "acme",
            &[
                block_at("r1", "budget_exceeded", 1000, now - 2),
                block_at("r1", "budget_exceeded", 1000, now - 1),
                block_at("r1", "budget_exceeded", 1000, now),
            ],
            now,
        );
        let counts = s.incident_kind_counts("acme");
        assert_eq!(counts.get("budget_exhausted").copied(), Some(1));
        assert!(s.incident_kind_counts("other").is_empty());
    }

    #[test]
    fn persistence_round_trip() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("tf-cloud-{}-persist.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let s = Store::new();
        s.ingest(
            "acme",
            &[CallRecord {
                run_id: "r1".into(),
                model: "claude".into(),
                decision: "allow".into(),
                cost_microusd: 1500,
                step: 2,
                ts_millis: 100,
                ..Default::default()
            }],
        );
        s.kill("acme", "r1");
        s.set_budget("acme", "r1", 500_000);
        s.save(&path).expect("save");

        // A fresh store loads the snapshot and sees everything.
        let s2 = Store::new();
        s2.load(&path).expect("load");
        let runs = s2.runs("acme");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].spent_microusd, 1500);
        assert!(runs[0].killed);
        assert_eq!(s2.budgets("acme")["r1"], 500_000);

        // A missing file is a clean start, not an error.
        let missing = dir.join(format!("tf-cloud-{}-nope.json", std::process::id()));
        Store::new()
            .load(&missing)
            .expect("missing file should be ok");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_chain_persists_and_verifies() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("tf-cloud-{}-audit.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let s = Store::new();
        s.audit_append("acme", "key:abc123", "control.kill", "r1", "mode=hard");
        s.audit_append(
            "acme",
            "key:abc123",
            "control.set_budget",
            "r1",
            "budget_micros=2500000",
        );
        assert_eq!(s.audit("acme").len(), 2);
        assert_eq!(s.audit_verify("acme"), Ok(()));
        s.save(&path).expect("save");

        // Reload: the chain (and its integrity) survives a restart.
        let s2 = Store::new();
        s2.load(&path).expect("load");
        let chain = s2.audit("acme");
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].seq, 0);
        assert_eq!(chain[0].action, "control.kill");
        assert_eq!(chain[1].seq, 1);
        assert_eq!(chain[1].action, "control.set_budget");
        // The second entry links to the first's hash.
        assert_eq!(chain[1].prev_hash, chain[0].entry_hash);
        assert_eq!(s2.audit_verify("acme"), Ok(()));

        // An old snapshot with no `audit` field loads to an empty (valid) chain.
        let old = dir.join(format!("tf-cloud-{}-audit-old.json", std::process::id()));
        std::fs::write(
            &old,
            br#"{"orgs":{},"killed":{},"budgets":{},"devices":{}}"#,
        )
        .expect("write old snapshot");
        let s3 = Store::new();
        s3.load(&old).expect("load old snapshot");
        assert!(s3.audit("acme").is_empty());
        assert_eq!(s3.audit_verify("acme"), Ok(()));

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&old);
    }

    /// The `*_audited` methods fold a mutation and its audit entry into ONE
    /// write-lock acquisition, so the two are never observable independently —
    /// unlike the plain `kill`/`set_budget`/`ack_incident` + a separate
    /// `audit_append`, which leaves a window where a crash or the periodic
    /// autosave could persist the mutation with no matching audit entry. This
    /// proves the mutation effect and its audit entry are always observed (and
    /// persisted) TOGETHER: after a kill and a set_budget, exactly the expected
    /// two audit entries exist, the chain verifies, and a single saved snapshot
    /// carries both the mutation state and the matching audit entries.
    #[test]
    fn audited_mutations_are_atomic_with_their_audit_entry() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("tf-cloud-{}-atomic.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let s = Store::new();
        s.kill_audited("acme", "r1", "key:abc123");
        s.set_budget_audited("acme", "r1", 2_500_000, "key:abc123");

        // The mutation effects are live...
        assert!(s.runs("acme").is_empty(), "no telemetry ingested yet");
        assert_eq!(s.kills("acme"), vec!["r1".to_string()]);
        assert_eq!(s.budgets("acme")["r1"], 2_500_000);

        // ...and exactly the expected audit entries exist, chained and
        // verifiable — nothing extra, nothing missing.
        let chain = s.audit("acme");
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].action, "control.kill");
        assert_eq!(chain[0].subject, "r1");
        assert_eq!(chain[0].actor, "key:abc123");
        assert_eq!(chain[1].action, "control.set_budget");
        assert_eq!(chain[1].detail, "budget_micros=2500000");
        assert_eq!(chain[1].prev_hash, chain[0].entry_hash);
        assert_eq!(s.audit_verify("acme"), Ok(()));

        // The point: a single snapshot (one save, one load — no window for the
        // mutation and its audit record to diverge) carries BOTH the mutation
        // state and its audit entries together.
        s.save(&path).expect("save");
        let s2 = Store::new();
        s2.load(&path).expect("load");
        assert_eq!(s2.kills("acme"), vec!["r1".to_string()]);
        assert_eq!(s2.budgets("acme")["r1"], 2_500_000);
        assert_eq!(s2.audit("acme").len(), 2);
        assert_eq!(s2.audit_verify("acme"), Ok(()));

        let _ = std::fs::remove_file(&path);
    }

    /// [`Store::ack_incident_audited`] preserves the not-found → `false`
    /// behavior of the plain `ack_incident`, and — unlike a separate
    /// mutate-then-`audit_append` pair — never writes an audit entry for an
    /// unknown incident id (there is no mutation to pair it with).
    #[test]
    fn ack_incident_audited_writes_no_audit_entry_when_not_found() {
        let s = Store::new();
        assert!(!s.ack_incident_audited("acme", "nope", "key:abc123"));
        assert!(s.audit("acme").is_empty(), "no mutation, no audit entry");
    }

    /// [`Store::redeem_pairing_audited`] registers the device AND appends the
    /// `control.pair` audit entry atomically — both observable together.
    #[test]
    fn redeem_pairing_audited_registers_device_and_audits_together() {
        let s = Store::new();
        s.create_pairing("code-1", "acme", "admin", 9_999_999_999);
        let dev = s
            .redeem_pairing_audited(
                "code-1",
                0,
                "dev-1".into(),
                "tok-1".into(),
                "pubkey".into(),
                "test device".into(),
                "linux".into(),
            )
            .expect("pairing redeemed");
        assert_eq!(dev.org, "acme");

        let chain = s.audit("acme");
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].action, "control.pair");
        assert_eq!(chain[0].subject, "dev-1");
        assert_eq!(chain[0].actor, "device:dev-1");
        assert_eq!(chain[0].detail, "role=admin;platform=linux");
    }

    #[test]
    fn dirty_flag_tracks_mutations() {
        let s = Store::new();
        assert!(!s.take_dirty(), "fresh store is clean");
        s.ingest("acme", &[rec("r1", 1)]);
        assert!(s.take_dirty(), "ingest marks dirty");
        assert!(!s.take_dirty(), "take clears the flag");
    }

    #[test]
    fn a_guardrail_row_counts_no_call_in_any_rollup() {
        let s = Store::new();
        let now = now_millis();
        let mut allow = rec_at("r-g", 100, now);
        allow.unit = "treasury".into();
        allow.model = "m-1".into();
        let mut guard = allow.clone();
        guard.decision = "guardrail".into();
        guard.cost_microusd = 30;
        let mut acted = guard.clone();
        acted.decision = "guardrail_intervened".into();
        s.ingest("o", &[allow, guard, acted]);
        let run = s.runs("o").remove(0);
        assert_eq!((run.calls, run.spent_microusd, run.blocked), (1, 160, 0));
        assert_eq!(run.last_decision, "allow");
        assert_eq!(
            (run.models[0].calls, run.models[0].spent_microusd),
            (1, 160)
        );
        assert_eq!(s.units_at("o", now)[0].month_calls, 1);
        assert_eq!(s.units_at("o", now)[0].month_spent_microusd, 160);
        let buckets = s.series("o", None, 60_000, 60_000, now + 1);
        assert_eq!(buckets.iter().map(|b| b.calls).sum::<u64>(), 1);
        assert_eq!(buckets.iter().map(|b| b.cost_microusd).sum::<i64>(), 160);
        assert_eq!(s.spend_window("o", 1, now).calls, 1);
        let gateway = s.gateways("o").remove(0);
        assert_eq!((gateway.calls, gateway.spent_microusd), (1, 160));
    }

    fn rec_at(run: &str, cost: i64, ts: i64) -> CallRecord {
        CallRecord {
            run_id: run.into(),
            decision: "allow".into(),
            cost_microusd: cost,
            ts_millis: ts,
            ..Default::default()
        }
    }

    #[test]
    fn series_buckets_sum_to_totals() {
        let s = Store::new();
        let now = 10_000;
        s.ingest(
            "acme",
            &[
                rec_at("r1", 100, now - 500),
                rec_at("r1", 200, now - 100),
                rec_at("r2", 50, now - 50),
            ],
        );
        let buckets = s.series("acme", None, 1000, 100, now);
        let cost: i64 = buckets.iter().map(|b| b.cost_microusd).sum();
        let calls: u64 = buckets.iter().map(|b| b.calls).sum();
        // Sum over the window equals the org total.
        assert_eq!(cost, 350);
        assert_eq!(calls, 3);
        assert_eq!(cost, s.summary("acme").spent_microusd);

        // Scoped to one run.
        let r1: i64 = s
            .series("acme", Some("r1"), 1000, 100, now)
            .iter()
            .map(|b| b.cost_microusd)
            .sum();
        assert_eq!(r1, 300);

        // Samples outside the window are excluded.
        let none: i64 = s
            .series("acme", None, 100, 50, now + 100_000)
            .iter()
            .map(|b| b.cost_microusd)
            .sum();
        assert_eq!(none, 0);
    }

    /// A huge window paired with a tiny step must never allocate more than
    /// [`MAX_SERIES_BUCKETS`] — the DoS this guards against (`?window=2592000s
    /// &step=1ms` would otherwise ask for ~2.6 billion buckets).
    #[test]
    fn series_bucket_count_is_capped() {
        let s = Store::new();
        let now = 10_000;
        let buckets = s.series("acme", None, 2_592_000_000, 1, now);
        assert_eq!(buckets.len(), MAX_SERIES_BUCKETS);
        assert!(buckets.len() <= MAX_SERIES_BUCKETS);
    }

    #[test]
    fn stream_emits_run_update_on_ingest() {
        let s = Store::new();
        let mut rx = s.subscribe();
        s.ingest("acme", &[rec("r1", 5)]);
        match rx.try_recv() {
            Ok(StreamEvent::RunUpdate { org, run }) => {
                assert_eq!(org, "acme");
                assert_eq!(run.run_id, "r1");
                assert_eq!(run.spent_microusd, 5);
            }
            other => panic!("expected run_update, got {other:?}"),
        }
    }

    #[test]
    fn stream_emits_kill() {
        let s = Store::new();
        let mut rx = s.subscribe();
        s.kill("acme", "r1");
        assert!(matches!(
            rx.try_recv(),
            Ok(StreamEvent::Kill { org, run }) if org == "acme" && run == "r1"
        ));
    }

    // ---- incidents ----------------------------------------------------------

    fn block_at(run: &str, decision: &str, cost: i64, ts: i64) -> CallRecord {
        CallRecord {
            run_id: run.into(),
            decision: decision.into(),
            cost_microusd: cost,
            ts_millis: ts,
            ..Default::default()
        }
    }

    #[test]
    fn budget_exhausted_fires_at_threshold_not_under() {
        let s = Store::new(); // default budget_blocks = 3
        let now = 1_000_000;
        // Two budget-protection blocks: under threshold → nothing yet.
        s.ingest_at(
            "acme",
            &[
                block_at("r1", "budget_exceeded", 1000, now - 2),
                block_at("r1", "budget_exceeded", 1000, now - 1),
            ],
            now,
        );
        assert!(s.incidents("acme").is_empty(), "under threshold");

        // The third block trips it.
        s.ingest_at("acme", &[block_at("r1", "budget_exceeded", 1000, now)], now);
        let incs = s.incidents("acme");
        assert_eq!(incs.len(), 1);
        assert_eq!(incs[0].id, "budget_exhausted:r1");
        assert_eq!(incs[0].kind, "budget_exhausted");
        assert_eq!(incs[0].severity, tokenfuse_core::Severity::High);
        assert_eq!(incs[0].run_id.as_deref(), Some("r1"));
        assert_eq!(incs[0].occurrences, 1);
        assert_eq!(incs[0].first_seen_millis, now);

        // A further block upserts in place (bumps occurrences, no duplicate).
        s.ingest_at(
            "acme",
            &[block_at("r1", "budget_exceeded", 1000, now + 5)],
            now + 5,
        );
        let incs = s.incidents("acme");
        assert_eq!(incs.len(), 1, "same incident, not a duplicate");
        assert_eq!(incs[0].occurrences, 2);
        assert_eq!(incs[0].last_seen_millis, now + 5);
    }

    // ---- severity comes from the magnitude, not from the detector's name ----
    //
    // Measured on 2026-08-04 against a live fleet: 999 agents produced 3000
    // alerts, every agent tripping all three detectors that had anything to say
    // about it. Inside the largest, breaker trips ran from 1 to 73, median 2,
    // and the planted runaway sat at 45. The signal was there and printed in
    // the summary line. The field an operator SORTS by was identical on all
    // thousand rows.
    //
    // A detector scales as computation and does not scale as an alert. Those
    // are different things, and on six identities in a demo the difference is
    // invisible.

    #[test]
    fn the_ladder_is_a_multiple_of_the_threshold_not_a_second_threshold() {
        use tokenfuse_core::Severity::*;
        // At the line, and anywhere under four times it, the incident reads
        // exactly as it did before this change.
        assert_eq!(severity_from_magnitude(Medium, 3, 3), Medium);
        assert_eq!(severity_from_magnitude(Medium, 11, 3), Medium);
        assert_eq!(severity_from_magnitude(Medium, 12, 3), High);
        assert_eq!(severity_from_magnitude(Medium, 48, 3), Critical);
        assert_eq!(
            severity_from_magnitude(Medium, 100_000, 3),
            Critical,
            "the scale ends at critical; a bigger number is not a bigger word"
        );
        // The multiple is what makes this move with an operator's own
        // configuration: forty blocks against a threshold of twenty is the
        // same alert as three against three.
        assert_eq!(severity_from_magnitude(High, 40, 20), High);
        // A threshold of zero is a misconfiguration, not a division by zero.
        assert_eq!(severity_from_magnitude(High, 4, 0), Critical);
    }

    #[test]
    fn a_run_blocked_far_past_the_threshold_outranks_one_that_just_crossed() {
        let s = Store::new(); // default budget_blocks = 3
        let now = 1_000_000;

        // r1: exactly at the line, which is what the threshold is for.
        let just: Vec<CallRecord> = (0..3)
            .map(|i| block_at("r1", "budget_exceeded", 1000, now + i))
            .collect();
        s.ingest_at("acme", &just, now);

        // r2: the shape a007 had. Same detector, same kind, an order of
        // magnitude more of it.
        let far: Vec<CallRecord> = (0..40)
            .map(|i| block_at("r2", "budget_exceeded", 1000, now + i))
            .collect();
        s.ingest_at("acme", &far, now);

        let incs = s.incidents("acme");
        let at_line = incs.iter().find(|i| i.run_id.as_deref() == Some("r1"));
        let far_past = incs.iter().find(|i| i.run_id.as_deref() == Some("r2"));
        let at_line = at_line.expect("the run at the line raised an incident");
        let far_past = far_past.expect("the run far past it raised one too");

        assert_eq!(at_line.severity, tokenfuse_core::Severity::High);
        assert!(
            far_past.severity > at_line.severity,
            "forty blocks and three blocks cannot be the same row in a triage list: \
             got {:?} and {:?}",
            far_past.severity,
            at_line.severity
        );
    }

    #[test]
    fn a_loop_that_only_just_crossed_keeps_its_base_severity() {
        // The other direction, and the reason this is a ladder rather than a
        // flag: a detector that escalated on its own threshold would make every
        // incident critical, which is the same list with a louder word on it.
        let s = Store::new(); // default loop_repeats = 3
        let now = 2_000_000;
        let loops: Vec<CallRecord> = (0..3)
            .map(|i| block_at("r-loop", "loop_detected", 0, now + i))
            .collect();
        s.ingest_at("acme", &loops, now);

        let incs = s.incidents("acme");
        let inc = incs
            .iter()
            .find(|i| i.kind == "sustained_loop")
            .expect("the loop incident");
        assert_eq!(inc.severity, tokenfuse_core::Severity::Medium);
    }

    #[test]
    fn a_loop_that_keeps_going_climbs_the_scale() {
        // Medium at the line, and the full distance to Critical available above
        // it. `sustained_loop` is the detector with the most room, which is why
        // it is the one that shows the ladder working end to end.
        let s = Store::new();
        let now = 2_000_000;
        let loops: Vec<CallRecord> = (0..60)
            .map(|i| block_at("r-loop", "loop_detected", 0, now + i))
            .collect();
        s.ingest_at("acme", &loops, now);

        let incs = s.incidents("acme");
        let inc = incs
            .iter()
            .find(|i| i.kind == "sustained_loop")
            .expect("the loop incident");
        assert_eq!(inc.severity, tokenfuse_core::Severity::Critical);
    }

    #[test]
    fn severity_records_the_worst_it_reached_and_never_walks_back() {
        // `sustained_loop` counts inside a window, so its magnitude FALLS as
        // old repeats age out. An incident that quietly downgraded itself under
        // a triager's cursor would be worse than one that never escalated: the
        // row would move down the list while the run that earned it is still
        // open.
        let s = Store::new();
        let now = 3_000_000;
        let burst: Vec<CallRecord> = (0..60)
            .map(|i| block_at("r-burst", "loop_detected", 0, now + i))
            .collect();
        s.ingest_at("acme", &burst, now);
        assert_eq!(
            s.incidents("acme")[0].severity,
            tokenfuse_core::Severity::Critical
        );

        // Long enough later that the burst has aged out of the ten-minute
        // window entirely, then three fresh repeats: the detector trips again,
        // at a magnitude of three, which on its own would read Medium.
        let later = now + 700_000;
        let fresh: Vec<CallRecord> = (0..3)
            .map(|i| block_at("r-burst", "loop_detected", 0, later + i))
            .collect();
        s.ingest_at("acme", &fresh, later + 2);
        assert_eq!(
            s.incidents("acme")[0].severity,
            tokenfuse_core::Severity::Critical,
            "an open incident keeps the worst magnitude it was raised at"
        );
    }

    // The narrowing, and the whole reason for it: an incident that says a
    // budget is exhausted must be raised by a BUDGET block. Every decision
    // below avoids spend and belongs in the savings report, and not one of
    // them says anything about a budget. Two of these runs never had one.
    #[test]
    fn budget_exhausted_needs_a_budget_block_not_any_saving_block() {
        for decision in ["loop_detected", "policy_violation", "wasm_policy", "killed"] {
            let s = Store::new(); // default budget_blocks = 3
            let now = 1_000_000;
            s.ingest_at(
                "acme",
                &[
                    block_at("r1", decision, 1000, now - 2),
                    block_at("r1", decision, 1000, now - 1),
                    block_at("r1", decision, 1000, now),
                ],
                now,
            );
            assert!(
                s.incidents("acme")
                    .iter()
                    .all(|i| i.kind != "budget_exhausted"),
                "{decision} raised budget_exhausted for a run with no budget"
            );
            // What the block DOES mean is unaffected: it still counts as spend
            // this stack avoided, which is the question the savings set answers.
            assert_eq!(
                s.savings("acme").blocked_spend_microusd,
                3000,
                "{decision} must still count as avoided spend"
            );
        }
    }

    // The pair that made the old behaviour worst. Both thresholds default to 3,
    // so a real loop could not be reported WITHOUT a false budget incident
    // beside it, and the fiction outranked the truth on severity: High against
    // Medium. An operator paged by that goes looking for a budget that does not
    // exist.
    #[test]
    fn a_looping_run_raises_the_loop_and_nothing_about_money() {
        let s = Store::new();
        let now = 1_000_000;
        s.ingest_at(
            "acme",
            &[
                block_at("r1", "loop_detected", 0, now - 2),
                block_at("r1", "loop_detected", 0, now - 1),
                block_at("r1", "loop_detected", 0, now),
            ],
            now,
        );
        let kinds: Vec<String> = s.incidents("acme").into_iter().map(|i| i.kind).collect();
        assert_eq!(kinds, vec!["sustained_loop".to_string()]);
    }

    #[test]
    fn sustained_loop_fires_within_window() {
        let s = Store::new(); // default loop_repeats = 3, window 10 min
        let now = 1_000_000;
        s.ingest_at(
            "acme",
            &[
                block_at("r1", "loop_detected", 0, now - 2),
                block_at("r1", "loop_detected", 0, now - 1),
            ],
            now,
        );
        assert!(
            s.incidents("acme")
                .iter()
                .all(|i| i.kind != "sustained_loop"),
            "under threshold"
        );

        s.ingest_at("acme", &[block_at("r1", "loop_detected", 0, now)], now);
        let inc = s
            .incidents("acme")
            .into_iter()
            .find(|i| i.kind == "sustained_loop")
            .expect("sustained_loop incident");
        assert_eq!(inc.id, "sustained_loop:r1");
        assert_eq!(inc.severity, tokenfuse_core::Severity::Medium);
        assert_eq!(inc.run_id.as_deref(), Some("r1"));
    }

    #[test]
    fn sustained_loop_window_prunes_stale_repeats() {
        let s = Store::new();
        let now = 10_000_000;
        // Two loops far outside the 10-minute window, one now → count prunes to 1.
        s.ingest_at(
            "acme",
            &[
                block_at("r1", "loop_detected", 0, now - 5_000_000),
                block_at("r1", "loop_detected", 0, now - 4_000_000),
                block_at("r1", "loop_detected", 0, now),
            ],
            now,
        );
        assert!(
            s.incidents("acme")
                .iter()
                .all(|i| i.kind != "sustained_loop"),
            "stale repeats pruned, under threshold"
        );
    }

    /// Feed one org a steady per-minute burn for `minutes`, ending at `now`.
    fn steady(s: &Store, per_min: i64, minutes: i64, now: i64) {
        for m in (1..=minutes).rev() {
            let ts = now - m * 60_000;
            s.ingest_at("acme", &[block_at("r-base", "allow", per_min, ts)], ts);
        }
    }

    // The rewrite, and the reason for it. An org whose ordinary working day
    // sits above the configured rate used to raise a "spike" on every ingest
    // batch, for as long as it kept working: a claim about a CHANGE made by a
    // predicate that only measured a HEIGHT.
    //
    // Observed through the incident rather than the event log, because a
    // `spend_spike` event never reaches the log at all: it is org-scoped with
    // no `agent_id`, and the exporter skips those rather than inventing one.
    #[test]
    fn a_steady_burn_above_the_line_stops_being_a_spike() {
        let s = Store::new(); // floor 5 USD/min, multiple 4
        let now = 100_000_000;
        // Forty minutes at 8 USD/min: well over the floor, and utterly normal
        // for this org. Its ramp-up from nothing is a real transition and may
        // raise one incident; what must NOT happen is that it keeps raising.
        steady(&s, 8_000_000, 40, now);

        let before = s
            .incidents("acme")
            .into_iter()
            .find(|i| i.kind == "spend_spike")
            .map(|i| (i.occurrences, i.last_seen_millis));

        // Ten more minutes of exactly the same, ending now.
        steady(&s, 8_000_000, 10, now + 600_000);

        let after = s
            .incidents("acme")
            .into_iter()
            .find(|i| i.kind == "spend_spike")
            .map(|i| (i.occurrences, i.last_seen_millis));

        assert_eq!(
            before, after,
            "ten more identical minutes moved the spike incident: a steady burn is being re-reported as a change"
        );
    }

    // And the case it exists for: the same org, same floor, jumping over its
    // own normal.
    #[test]
    fn a_jump_over_its_own_normal_is_a_spike() {
        let s = Store::new();
        let now = 100_000_000;
        steady(&s, 2_000_000, 40, now); // 2 USD/min is this org's normal
        s.ingest_at("acme", &[block_at("r1", "allow", 20_000_000, now)], now);

        let inc = s
            .incidents("acme")
            .into_iter()
            .find(|i| i.kind == "spend_spike")
            .expect("ten times its own baseline, over the floor");
        assert_eq!(inc.id, "spend_spike:", "org-scoped, empty run scope");
        assert_eq!(inc.severity, tokenfuse_core::Severity::High);
        assert!(inc.run_id.is_none());
    }

    // A tenfold jump that is still pocket change is not worth waking anybody.
    // Without this floor, a rounding error doubling is an infinite multiple.
    #[test]
    fn a_jump_below_the_floor_is_not_a_spike() {
        let s = Store::new();
        let now = 100_000_000;
        steady(&s, 1_000, 40, now); // a tenth of a cent a minute
        s.ingest_at("acme", &[block_at("r1", "allow", 100_000, now)], now);

        assert!(
            s.incidents("acme").iter().all(|i| i.kind != "spend_spike"),
            "100x a rounding error is still a rounding error"
        );
    }

    // An org whose first ever minute is expensive has not spiked. It has
    // arrived, and this process has no idea what normal is for it.
    #[test]
    fn an_org_with_no_history_has_not_spiked() {
        let s = Store::new();
        let now = 100_000_000;
        s.ingest_at("acme", &[block_at("r1", "allow", 50_000_000, now)], now);

        assert!(
            s.incidents("acme").iter().all(|i| i.kind != "spend_spike"),
            "no history means no baseline to have departed from"
        );
    }

    // Idle to hot IS the runaway case, and a zero baseline must trip it. The
    // floor is what keeps that honest.
    #[test]
    fn a_quiet_org_that_suddenly_spends_is_a_spike() {
        let s = Store::new();
        let now = 100_000_000;
        // One tiny sample an hour ago: history exists, the last half hour is
        // empty, so the baseline is zero.
        let old = now - 3_600_000;
        s.ingest_at("acme", &[block_at("r-old", "allow", 1_000, old)], old);
        s.ingest_at("acme", &[block_at("r1", "allow", 30_000_000, now)], now);

        assert!(
            s.incidents("acme").iter().any(|i| i.kind == "spend_spike"),
            "idle to 30 USD in a minute is exactly what this detector is for"
        );
    }

    // Invariant 7's shape, now owed by this detector too: a condition that
    // stays true must be reported on the TRANSITION, or every ingest batch
    // re-reports it. Counted on the incident, since the event for this kind is
    // skipped for want of an `agent_id` and never reaches the log.
    #[test]
    fn a_spike_is_reported_once_per_crossing() {
        let s = Store::new();
        let now = 100_000_000;
        steady(&s, 2_000_000, 40, now);

        for i in 0..3 {
            s.ingest_at(
                "acme",
                &[block_at("r1", "allow", 20_000_000, now + i)],
                now + i,
            );
        }

        let inc = s
            .incidents("acme")
            .into_iter()
            .find(|i| i.kind == "spend_spike")
            .expect("the crossing itself");
        assert_eq!(
            inc.occurrences, 1,
            "three batches inside one spike reported it {} times",
            inc.occurrences
        );
    }

    #[test]
    fn stream_emits_incident_on_trip() {
        let s = Store::new();
        let mut rx = s.subscribe();
        let now = 1_000_000;
        s.ingest_at(
            "acme",
            &[
                block_at("r1", "budget_exceeded", 1000, now - 2),
                block_at("r1", "budget_exceeded", 1000, now - 1),
                block_at("r1", "budget_exceeded", 1000, now),
            ],
            now,
        );
        let mut saw = false;
        while let Ok(ev) = rx.try_recv() {
            if let StreamEvent::Incident(inc) = ev {
                assert_eq!(inc.id, "budget_exhausted:r1");
                saw = true;
            }
        }
        assert!(saw, "expected an incident event on the bus");
    }

    #[test]
    fn incidents_persist_round_trip() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("tf-cloud-{}-incidents.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let s = Store::new();
        let now = 1_000_000;
        s.ingest_at(
            "acme",
            &[
                block_at("r1", "budget_exceeded", 1000, now - 2),
                block_at("r1", "budget_exceeded", 1000, now - 1),
                block_at("r1", "budget_exceeded", 1000, now),
            ],
            now,
        );
        // Stamp a notify time so we can prove it survives the round-trip.
        assert!(s.mark_incident_notified("acme", "budget_exhausted:r1", now, 600_000));
        s.save(&path).expect("save");

        let s2 = Store::new();
        s2.load(&path).expect("load");
        let incs = s2.incidents("acme");
        assert_eq!(incs.len(), 1);
        assert_eq!(incs[0].id, "budget_exhausted:r1");
        assert_eq!(incs[0].occurrences, 1);
        assert_eq!(incs[0].last_notified_millis, now, "dedup clock persists");
        // The persisted clock still dedups after a restart.
        assert!(!s2.mark_incident_notified("acme", "budget_exhausted:r1", now + 1000, 600_000));

        // An old snapshot with no `incidents` field loads to empty, not an error.
        let old = dir.join(format!("tf-cloud-{}-oldinc.json", std::process::id()));
        std::fs::write(
            &old,
            br#"{"orgs":{},"killed":{},"budgets":{},"devices":{}}"#,
        )
        .expect("write old snapshot");
        let s3 = Store::new();
        s3.load(&old).expect("load old snapshot");
        assert!(s3.incidents("acme").is_empty());

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&old);
    }

    #[test]
    fn ack_marks_incident_acknowledged() {
        let s = Store::new();
        let now = 1_000_000;
        s.ingest_at(
            "acme",
            &[
                block_at("r1", "budget_exceeded", 1000, now - 2),
                block_at("r1", "budget_exceeded", 1000, now - 1),
                block_at("r1", "budget_exceeded", 1000, now),
            ],
            now,
        );
        assert!(!s.incidents("acme")[0].acknowledged);
        assert!(s.ack_incident("acme", "budget_exhausted:r1"));
        assert!(s.incidents("acme")[0].acknowledged);
        // Unknown id → false.
        assert!(!s.ack_incident("acme", "nope"));
    }

    fn fan(agent: &str, run: &str, ts: i64) -> CallRecord {
        CallRecord {
            run_id: run.into(),
            agent_id: agent.into(),
            decision: "allow".into(),
            ts_millis: ts,
            ..Default::default()
        }
    }

    /// Give an agent `windows` completed windows of `per_window` distinct runs
    /// each, so it has a habit of its own to be judged against.
    fn fan_history(s: &Store, agent: &str, per_window: u64, windows: i64, now: i64, w: i64) {
        for k in (1..=windows).rev() {
            let base = now - k * w;
            for i in 0..per_window {
                let ts = base + i as i64;
                s.ingest_at("acme", &[fan(agent, &format!("w{k}-r{i}"), ts)], ts);
            }
        }
    }

    /// An agent whose ordinary job IS a wide fan-out is not exploding. This is
    /// the fault the baseline was added for: a count measures a size, and the
    /// word promises a change.
    #[test]
    fn a_steady_fan_out_is_not_an_explosion() {
        let cfg = IncidentConfig {
            fanout_runs: 4,
            ..Default::default()
        };
        let w = cfg.fanout_window_ms;
        let s = Store::with_incident_config(cfg);
        let now = 100_000_000;

        // Five windows at six runs each: well over the floor of four, and
        // entirely normal for this agent.
        fan_history(&s, "orchestrator", 6, 5, now, w);
        for i in 0..6 {
            s.ingest_at(
                "acme",
                &[fan("orchestrator", &format!("now-r{i}"), now + i)],
                now + i,
            );
        }

        assert!(
            s.incidents("acme")
                .iter()
                .all(|i| i.kind != "fanout_explosion"),
            "a habit is not an explosion, however wide"
        );
    }

    /// And the case it exists for: the same agent, far past its own habit.
    #[test]
    fn a_jump_over_its_own_habit_is_an_explosion() {
        let cfg = IncidentConfig {
            fanout_runs: 4,
            ..Default::default()
        };
        let w = cfg.fanout_window_ms;
        let s = Store::with_incident_config(cfg);
        let now = 100_000_000;

        fan_history(&s, "orchestrator", 2, 5, now, w); // normally two runs
        for i in 0..12 {
            s.ingest_at(
                "acme",
                &[fan("orchestrator", &format!("now-r{i}"), now + i)],
                now + i,
            );
        }

        let inc = s
            .incidents("acme")
            .into_iter()
            .find(|i| i.kind == "fanout_explosion")
            .expect("six times its own habit, over the floor");
        assert_eq!(inc.id, "fanout_explosion:orchestrator");
        assert_eq!(inc.severity, tokenfuse_core::Severity::High);
        assert!(inc.run_id.is_none(), "agent-scoped, no run");
        assert_eq!(inc.agent_id.as_deref(), Some("orchestrator"));
    }

    /// Four times almost nothing is still almost nothing.
    #[test]
    fn a_jump_below_the_floor_is_not_an_explosion() {
        let cfg = IncidentConfig {
            fanout_runs: 20,
            ..Default::default()
        };
        let w = cfg.fanout_window_ms;
        let s = Store::with_incident_config(cfg);
        let now = 100_000_000;

        fan_history(&s, "orchestrator", 1, 5, now, w);
        for i in 0..8 {
            s.ingest_at(
                "acme",
                &[fan("orchestrator", &format!("now-r{i}"), now + i)],
                now + i,
            );
        }

        assert!(
            s.incidents("acme")
                .iter()
                .all(|i| i.kind != "fanout_explosion"),
            "eight runs is not an explosion when the floor is twenty"
        );
    }

    /// An agent with no completed window of its own has not exploded. It has
    /// started, and nothing here knows its habit yet.
    #[test]
    fn an_agent_with_no_habit_yet_has_not_exploded() {
        let cfg = IncidentConfig {
            fanout_runs: 4,
            ..Default::default()
        };
        let s = Store::with_incident_config(cfg);
        let now = 100_000_000;

        for i in 0..20 {
            s.ingest_at(
                "acme",
                &[fan("newcomer", &format!("r{i}"), now + i)],
                now + i,
            );
        }

        assert!(
            s.incidents("acme")
                .iter()
                .all(|i| i.kind != "fanout_explosion"),
            "no history means no habit to have departed from"
        );
    }

    /// Invariant 7's shape here too: reported on the crossing, not on every
    /// batch while the fan-out holds.
    #[test]
    fn an_explosion_is_reported_once_per_crossing() {
        let cfg = IncidentConfig {
            fanout_runs: 4,
            ..Default::default()
        };
        let w = cfg.fanout_window_ms;
        let s = Store::with_incident_config(cfg);
        let now = 100_000_000;

        fan_history(&s, "orchestrator", 2, 5, now, w);
        for i in 0..12 {
            s.ingest_at(
                "acme",
                &[fan("orchestrator", &format!("now-r{i}"), now + i)],
                now + i,
            );
        }
        // More of the same fan-out, still inside the same window.
        for i in 12..20 {
            s.ingest_at(
                "acme",
                &[fan("orchestrator", &format!("now-r{i}"), now + i)],
                now + i,
            );
        }

        let inc = s
            .incidents("acme")
            .into_iter()
            .find(|i| i.kind == "fanout_explosion")
            .expect("the crossing itself");
        assert_eq!(
            inc.occurrences, 1,
            "one crossing reported {} times",
            inc.occurrences
        );
    }

    /// A tripped `fanout_explosion` incident (which always carries an
    /// `agent_id` — see the detector above) is exported as an agent-event
    /// NDJSON line when an exporter is attached (agent-passport SPEC.md §6).
    #[test]
    fn budget_exhausted_carries_the_amounts_when_a_budget_is_known() {
        let dir =
            std::env::temp_dir().join(format!("tf-cloud-exhausted-amounts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.ndjson");
        let exporter = Arc::new(EventExporter::open(path.to_str().unwrap()).unwrap());
        let s = Store::new().with_event_exporter(exporter);
        let now = 1_000_000;

        // A central budget this plane knows about, then three refusals: the
        // third raises the incident and exports the event.
        // WITH an agent: the exporter refuses to fabricate an `agent_id`
        // (SPEC 6.1) and counts the skip, so a record without one raises the
        // incident and exports nothing. `block_at` omits it, which is right
        // for the incident tests above and wrong for an export test.
        let blk = |ts: i64| CallRecord {
            run_id: "r1".into(),
            agent_id: "agent://acme.example/support/bot".into(),
            decision: "budget_exceeded".into(),
            cost_microusd: 900_000,
            ts_millis: ts,
            ..Default::default()
        };

        s.set_budget("acme", "r1", 2_000_000);
        for i in 0..3 {
            s.ingest_at("acme", &[blk(now + i)], now + i);
        }

        let contents = std::fs::read_to_string(&path).unwrap();
        let line = contents
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .find(|v| v["type"] == "budget_exhausted")
            .expect("the exhaustion event must be exported");

        assert_eq!(
            line["data"]["budget_micros"], 2_000_000,
            "the ceiling it broke, which this event never used to carry"
        );
        assert!(
            line["data"]["spent_micros"].is_i64(),
            "and what it had spent against it, so a reader can say by how much"
        );
        assert_eq!(line["data"]["org"], "acme", "the old fields stay");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A run blocked by a ceiling this plane never saw carries NO amounts, not
    /// zeros. "No budget recorded here" and "a budget of nothing" are different
    /// facts, and a `0` reads as the second: a reader would compute an
    /// overspend of the entire spend against a limit that was never set.
    #[test]
    fn budget_exhausted_omits_the_amounts_when_no_budget_is_known() {
        let dir = std::env::temp_dir().join(format!(
            "tf-cloud-exhausted-nobudget-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.ndjson");
        let exporter = Arc::new(EventExporter::open(path.to_str().unwrap()).unwrap());
        let s = Store::new().with_event_exporter(exporter);
        let now = 1_000_000;

        let blk = |ts: i64| CallRecord {
            run_id: "r1".into(),
            agent_id: "agent://acme.example/support/bot".into(),
            decision: "budget_exceeded".into(),
            cost_microusd: 900_000,
            ts_millis: ts,
            ..Default::default()
        };
        for i in 0..3 {
            s.ingest_at("acme", &[blk(now + i)], now + i);
        }

        let contents = std::fs::read_to_string(&path).unwrap();
        let line = contents
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .find(|v| v["type"] == "budget_exhausted")
            .expect("the event still fires");
        assert!(line["data"]["budget_micros"].is_null());
        assert!(line["data"]["spent_micros"].is_null());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn fanout_explosion_is_exported_as_an_agent_event() {
        let dir = std::env::temp_dir().join(format!("tf-cloud-events-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.ndjson");
        let exporter = Arc::new(EventExporter::open(path.to_str().unwrap()).unwrap());

        let cfg = IncidentConfig {
            fanout_runs: 2,
            // The smallest multiple the detector accepts, so this test stays
            // about the EXPORT rather than about how far past its habit an
            // agent has to go.
            fanout_multiple: 2,
            ..Default::default()
        };
        let w = cfg.fanout_window_ms;
        let s = Store::with_incident_config(cfg).with_event_exporter(exporter);
        let now = 100_000_000;
        let agent = "agent://acme.example/orchestrator";
        // A habit of one run per window, then two at once: over the floor and
        // over its own normal, which is what the detector asks for since
        // 2026-08-03.
        fan_history(&s, agent, 1, 5, now, w);
        s.ingest_at("acme", &[fan(agent, "r1", now)], now);
        s.ingest_at("acme", &[fan(agent, "r2", now + 1)], now + 1);

        let contents = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 1, "exactly one fanout_explosion event");
        let v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(v["schema"], "taipanbox.dev/agent-event/v0.2");
        assert_eq!(v["source"], "tokenfuse");
        assert_eq!(v["type"], "fanout_explosion");
        assert_eq!(v["severity"], "high");
        assert_eq!(v["agent_id"], "agent://acme.example/orchestrator");
        assert_eq!(v["data"]["org"], "acme");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A `spend_spike` incident is always org-scoped with no attributed
    /// agent (see the detector above) — it must be SKIPPED, not fabricated,
    /// when exported (agent-passport SPEC.md §6.1 requires `agent_id`).
    #[test]
    fn spend_spike_has_no_agent_and_is_skipped_not_fabricated() {
        let dir =
            std::env::temp_dir().join(format!("tf-cloud-events-spike-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.ndjson");
        let exporter = Arc::new(EventExporter::open(path.to_str().unwrap()).unwrap());

        let cfg = IncidentConfig {
            spend_per_min_micros: 1_000_000, // $1/min
            ..Default::default()
        };
        let s = Store::with_incident_config(cfg).with_event_exporter(exporter.clone());
        // A spike needs a history to have departed from, since 2026-08-03. One
        // quiet sample an hour ago is enough to say this org existed and was
        // not spending, which is what makes the next minute a change.
        let now = 100_000_000;
        let old = now - 3_600_000;
        s.ingest_at("acme", &[block_at("r-old", "allow", 1_000, old)], old);
        s.ingest_at("acme", &[block_at("r1", "allow", 2_000_000, now)], now);
        assert!(s.incidents("acme").iter().any(|i| i.kind == "spend_spike"));

        // Nothing written — the incident has no agent_id to export.
        let contents = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(contents, "", "spend_spike has no agent_id; must be skipped");
        assert_eq!(exporter.skipped_count(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A run that crosses `alert_pct` of its budget raises `budget_threshold`
    /// the "approaching the line" signal. `/v1/alerts` has always computed
    /// this as STATE; nothing ever put it on the shared bus as an EVENT, so a
    /// consumer outside this process could only ever learn about a budget the
    /// moment it was already exhausted.
    #[test]
    fn budget_threshold_fires_on_crossing_not_under() {
        let s = Store::with_config(IncidentConfig::default(), 0.8);
        let now = 1_000_000;
        s.set_budget("acme", "r1", 1_000);

        // 70% of the budget: under the line, nothing raised.
        s.ingest_at("acme", &[block_at("r1", "allow", 700, now)], now);
        assert!(
            !s.incidents("acme")
                .iter()
                .any(|i| i.kind == "budget_threshold"),
            "70% of budget must not raise the threshold incident"
        );

        // One more call takes it to 80%: the line is crossed.
        s.ingest_at("acme", &[block_at("r1", "allow", 100, now + 1)], now + 1);
        let inc = s
            .incidents("acme")
            .into_iter()
            .find(|i| i.kind == "budget_threshold")
            .expect("crossing alert_pct raises budget_threshold");
        assert_eq!(inc.run_id.as_deref(), Some("r1"));
        assert_eq!(inc.severity, tokenfuse_core::Severity::Medium);
    }

    /// Raising a budget after an alert must let that run alert again. The
    /// incident is the edge marker for a level-triggered detector, so
    /// `set_budget` clears it: otherwise the one action an operator takes in
    /// response to the alert would permanently silence the next one.
    #[test]
    fn raising_a_budget_lets_the_threshold_fire_again() {
        let s = Store::with_config(IncidentConfig::default(), 0.8);
        let now = 1_000_000;
        s.set_budget("acme", "r1", 1_000);
        s.ingest_at("acme", &[block_at("r1", "allow", 800, now)], now);
        assert!(
            s.incidents("acme")
                .iter()
                .any(|i| i.kind == "budget_threshold"),
            "80% of the first budget alerts"
        );

        // Ten times the budget: the run is far under the new line.
        s.set_budget("acme", "r1", 10_000);
        assert!(
            !s.incidents("acme")
                .iter()
                .any(|i| i.kind == "budget_threshold"),
            "a new budget is a new line to cross"
        );

        // 8_300 of 10_000 crosses it again.
        s.ingest_at("acme", &[block_at("r1", "allow", 7_500, now + 1)], now + 1);
        assert!(
            s.incidents("acme")
                .iter()
                .any(|i| i.kind == "budget_threshold"),
            "crossing the new line alerts again"
        );
    }

    /// A run with no budget set can never cross a fraction of one.
    #[test]
    fn budget_threshold_needs_a_budget() {
        let s = Store::with_config(IncidentConfig::default(), 0.8);
        let now = 1_000_000;
        s.ingest_at("acme", &[block_at("r1", "allow", 9_999_999, now)], now);
        assert!(
            !s.incidents("acme")
                .iter()
                .any(|i| i.kind == "budget_threshold"),
            "no budget means no threshold to cross"
        );
    }

    /// The threshold condition is LEVEL-triggered: once `spent/budget` is over
    /// the line it STAYS over for the rest of the run, unlike the four
    /// block/loop/spike detectors whose conditions are discrete trips. So it is
    /// converted to an EDGE here, at the source: one event on the crossing, not
    /// one per later call. Without this a busy run writes an NDJSON line per
    /// call into the shared event log, and that log is the thing that saturates
    /// first in this stack.
    #[test]
    fn budget_threshold_is_exported_once_per_crossing() {
        let dir = std::env::temp_dir().join(format!("tf-cloud-events-thr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.ndjson");
        let exporter = Arc::new(EventExporter::open(path.to_str().unwrap()).unwrap());

        let s = Store::with_config(IncidentConfig::default(), 0.8)
            .with_event_exporter(exporter.clone());
        let now = 1_000_000;
        let call = |run: &str, cost: i64, ts: i64| CallRecord {
            run_id: run.into(),
            agent_id: "agent://acme.example/biller".into(),
            decision: "allow".into(),
            cost_microusd: cost,
            ts_millis: ts,
            ..Default::default()
        };
        s.set_budget("acme", "r1", 1_000);

        s.ingest_at("acme", &[call("r1", 800, now)], now); // crosses
        for i in 1..=3 {
            s.ingest_at("acme", &[call("r1", 50, now + i)], now + i); // stays over
        }

        let contents = std::fs::read_to_string(&path).unwrap_or_default();
        let crossings = contents
            .lines()
            .filter(|l| l.contains(r#""type":"budget_threshold""#))
            .count();
        assert_eq!(crossings, 1, "one event per crossing, not per later call");

        let line = contents
            .lines()
            .find(|l| l.contains(r#""type":"budget_threshold""#))
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["source"], "tokenfuse");
        assert_eq!(v["severity"], "medium");
        assert_eq!(v["agent_id"], "agent://acme.example/biller");
        assert_eq!(v["run_id"], "r1");
        assert_eq!(v["data"]["org"], "acme");
        assert_eq!(v["data"]["budget_micros"], 1_000);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Killing a run is the loudest thing this plane does to an agent, and it
    /// was visible only on the in-process stream: a consumer reading the shared
    /// event log could not tell a killed run from one that simply stopped.
    #[test]
    fn a_kill_is_exported_as_an_agent_event() {
        let dir = std::env::temp_dir().join(format!("tf-cloud-events-kill-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.ndjson");
        let exporter = Arc::new(EventExporter::open(path.to_str().unwrap()).unwrap());

        let s = Store::new().with_event_exporter(exporter);
        let now = 1_000_000;
        s.ingest_at(
            "acme",
            &[CallRecord {
                run_id: "r1".into(),
                agent_id: "agent://acme.example/biller".into(),
                decision: "allow".into(),
                ts_millis: now,
                ..Default::default()
            }],
            now,
        );
        s.kill_audited("acme", "r1", "operator@acme");

        let contents = std::fs::read_to_string(&path).unwrap_or_default();
        let line = contents
            .lines()
            .find(|l| l.contains(r#""type":"run_killed""#))
            .expect("a kill is exported as an agent-event");
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["source"], "tokenfuse");
        assert_eq!(v["severity"], "high");
        assert_eq!(v["agent_id"], "agent://acme.example/biller");
        assert_eq!(v["run_id"], "r1");
        assert_eq!(v["data"]["org"], "acme");
        // The actor rides along so a consumer can tell an operator's own kill
        // from an automatic one and not page them about their own click.
        assert_eq!(v["data"]["actor"], "operator@acme");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Same rule as every other emission site: an unattributed run has no
    /// `agent_id`, and the envelope requires one, so the event is SKIPPED and
    /// counted rather than invented (agent-passport SPEC.md §6.1).
    #[test]
    fn a_kill_without_an_attributed_agent_is_skipped_never_invented() {
        let dir =
            std::env::temp_dir().join(format!("tf-cloud-events-kill-anon-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.ndjson");
        let exporter = Arc::new(EventExporter::open(path.to_str().unwrap()).unwrap());

        let s = Store::new().with_event_exporter(exporter.clone());
        let now = 1_000_000;
        s.ingest_at("acme", &[block_at("r1", "allow", 1, now)], now); // no agent_id
        s.kill("acme", "r1");

        let contents = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(contents, "", "an unattributed kill must not be exported");
        assert_eq!(exporter.skipped_count(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Distinct runs older than `fanout_window_ms` are pruned and don't count
    /// toward the threshold (mirrors `sustained_loop_window_prunes_stale_repeats`).
    #[test]
    fn fanout_window_prunes_stale_runs() {
        let cfg = IncidentConfig {
            fanout_runs: 3,
            ..Default::default()
        };
        let s = Store::with_incident_config(cfg);
        let now = 10_000_000;
        let fan = |run: &str, ts: i64| CallRecord {
            run_id: run.into(),
            agent_id: "orchestrator".into(),
            decision: "allow".into(),
            ts_millis: ts,
            ..Default::default()
        };
        // Two distinct runs far outside the 10-minute window, one now → the
        // in-window distinct count prunes to 1, well under the threshold of 3.
        s.ingest_at(
            "acme",
            &[
                fan("r1", now - 5_000_000),
                fan("r2", now - 4_000_000),
                fan("r3", now),
            ],
            now,
        );
        assert!(
            s.incidents("acme")
                .iter()
                .all(|i| i.kind != "fanout_explosion"),
            "stale runs pruned, under threshold"
        );
    }

    /// Records with an empty `agent_id` never open a fanout incident — a blank
    /// agent isn't a single agent fanning out.
    #[test]
    fn fanout_ignores_unattributed_runs() {
        let cfg = IncidentConfig {
            fanout_runs: 3,
            ..Default::default()
        };
        let s = Store::with_incident_config(cfg);
        let now = 1_000_000;
        let unattributed = |run: &str, ts: i64| CallRecord {
            run_id: run.into(),
            agent_id: "".into(),
            decision: "allow".into(),
            ts_millis: ts,
            ..Default::default()
        };
        // Five distinct unattributed runs — far over the threshold, but blank
        // agent_id must never fan out.
        s.ingest_at(
            "acme",
            &[
                unattributed("r1", now - 4),
                unattributed("r2", now - 3),
                unattributed("r3", now - 2),
                unattributed("r4", now - 1),
                unattributed("r5", now),
            ],
            now,
        );
        assert!(
            s.incidents("acme")
                .iter()
                .all(|i| i.kind != "fanout_explosion"),
            "unattributed runs never fan out"
        );
    }

    /// A test P-256 signing key (fixed scalar, no RNG).
    fn test_signing_key() -> SigningKey {
        SigningKey::from_slice(&[0x22u8; 32]).expect("valid scalar")
    }

    #[test]
    fn audit_manifest_pins_the_current_tip() {
        let s = Store::new();
        let key = test_signing_key();
        s.audit_append("acme", "key:a", "control.kill", "r1", "mode=hard");
        s.audit_append(
            "acme",
            "key:a",
            "control.set_budget",
            "r1",
            "budget_micros=1",
        );

        let chain = s.audit("acme");
        let m = s.audit_manifest("acme", &key, 1_700_000_000_000);
        assert_eq!(m.org, "acme");
        assert_eq!(m.algorithm, "ES256");
        assert_eq!(m.entry_count, 2);
        assert_eq!(m.tip_seq, 1);
        // The manifest pins the actual current chain tip.
        assert_eq!(m.tip_hash, chain[1].entry_hash);
        assert_eq!(m.signed_at_millis, 1_700_000_000_000);
        assert!(!m.signature_b64.is_empty());
        assert!(!m.public_key_b64.is_empty());
    }

    #[test]
    fn audit_manifest_over_empty_chain_is_the_zero_tip() {
        let s = Store::new();
        let key = test_signing_key();
        let m = s.audit_manifest("noorg", &key, 42);
        assert_eq!(m.tip_seq, 0);
        assert_eq!(m.entry_count, 0);
        assert_eq!(m.tip_hash, "");
        assert_eq!(m.algorithm, "ES256");
        assert!(!m.signature_b64.is_empty());
    }

    #[test]
    fn a_signed_manifest_catches_a_re_hashed_forge() {
        let s = Store::new();
        let key = test_signing_key();
        s.audit_append("acme", "key:a", "control.kill", "r1", "mode=hard");
        s.audit_append(
            "acme",
            "key:a",
            "control.set_budget",
            "r1",
            "budget_micros=1",
        );
        // An auditor holds this manifest, pinning the intact tip.
        let signed = s.audit_manifest("acme", &key, 1);
        assert_eq!(s.audit_verify("acme"), Ok(()));

        // A forger edits entry 0 and RE-HASHES the whole chain so the plain
        // hash-chain check passes again — this is exactly the attack the signed
        // tip defends against (the store alone cannot detect it).
        {
            let mut inner = s.inner.write().unwrap();
            let chain = inner.audit.get_mut("acme").unwrap();
            let mut forged: Vec<AuditEntry> = Vec::new();
            for (i, e) in chain.iter().enumerate() {
                let detail = if i == 0 {
                    "mode=soft"
                } else {
                    e.detail.as_str()
                };
                forged.push(audit::append(
                    forged.last(),
                    e.ts_millis,
                    e.actor.clone(),
                    e.action.clone(),
                    e.subject.clone(),
                    detail,
                ));
            }
            *chain = forged;
        }
        // The re-hashed forge passes the hash-chain check...
        assert_eq!(s.audit_verify("acme"), Ok(()));
        // ...but re-hashing moved the tip, which the forger cannot re-sign: the
        // recomputed tip_hash no longer matches the signed manifest's.
        let after = s.audit_manifest("acme", &key, 2);
        assert_ne!(after.tip_hash, signed.tip_hash);
    }

    // ---- LRU bounds (MAX_RUNS_PER_ORG / MAX_TRACKER_KEYS) -------------------

    /// A caller POSTing records with unique `run_id`s must not be able to grow
    /// `orgs[org]` without bound. Ingesting far more than `MAX_RUNS_PER_ORG`
    /// distinct runs keeps the retained map capped AND retains the
    /// most-recently-touched runs — but MUST NOT lose any spend: `summary()`
    /// still reflects the full ingested total via the `OrgTotals`
    /// accumulator, which eviction never touches.
    #[test]
    fn run_map_is_capped_but_totals_stay_exact() {
        let s = Store::new();
        let extra = 25;
        let total_records = MAX_RUNS_PER_ORG + extra;
        let mut expected_spend: i64 = 0;
        let mut records: Vec<CallRecord> = Vec::with_capacity(total_records);
        for i in 0..total_records {
            let cost = (i % 7) as i64 + 1; // varied, small, nonzero cost
            expected_spend += cost;
            records.push(CallRecord {
                run_id: format!("run-{i}"),
                decision: "allow".into(),
                cost_microusd: cost,
                ts_millis: i as i64,
                ..Default::default()
            });
        }
        // One big batch, ingested in order — mirrors a burst from a gateway
        // (or an attacker) pushing many distinct run_ids.
        s.ingest_at("acme", &records, total_records as i64);

        let runs = s.runs("acme");
        assert!(
            runs.len() <= MAX_RUNS_PER_ORG,
            "run map must stay capped, got {}",
            runs.len()
        );

        // Eviction did NOT lose any spend or calls: the summary total still
        // reflects EVERY ingested record, even though most individual
        // RunAggs were evicted.
        let sum = s.summary("acme");
        assert_eq!(sum.spent_microusd, expected_spend);
        assert_eq!(sum.calls, total_records as u64);

        // LRU: the most-recently-touched runs (the tail of the batch) are the
        // ones retained; the oldest (the head) were evicted. Check via a
        // HashSet rather than re-scanning `runs` per id — this loop covers
        // `total_records` ids and a linear `.iter().any(..)` per id would be
        // O(n^2) (n ~ 50,000, so ~2.5 billion comparisons).
        let retained: HashSet<&str> = runs.iter().map(|r| r.run_id.as_str()).collect();
        for i in extra..total_records {
            let id = format!("run-{i}");
            assert!(
                retained.contains(id.as_str()),
                "{id} should still be retained"
            );
        }
        for i in 0..extra {
            let id = format!("run-{i}");
            assert!(
                !retained.contains(id.as_str()),
                "{id} should have been evicted"
            );
        }
    }

    /// `incident_tracker` and `fanout_tracker` are ephemeral detector state
    /// keyed by attacker-influenceable `run_id`/`agent_id` values (same
    /// ingest path as `MAX_RUNS_PER_ORG`). Pushing far more than
    /// `MAX_TRACKER_KEYS` distinct keys through each must keep both maps
    /// bounded.
    #[test]
    fn trackers_are_bounded() {
        let s = Store::new();
        let now = 1_000_000;
        let extra = 25;
        let total = MAX_TRACKER_KEYS + extra;

        // incident_tracker: one distinct (org, "budget_exhausted:run_id") key
        // per record (a single budget-protection block each — not enough on
        // its own to trip an incident, so this only exercises the tracker's
        // key cardinality bound, not the detector).
        let budget_records: Vec<CallRecord> = (0..total)
            .map(|i| CallRecord {
                run_id: format!("run-{i}"),
                decision: "budget_exceeded".into(),
                cost_microusd: 1,
                ts_millis: now,
                ..Default::default()
            })
            .collect();
        s.ingest_at("acme", &budget_records, now);

        // fanout_tracker: one distinct (org, agent_id) key per record.
        let fanout_records: Vec<CallRecord> = (0..total)
            .map(|i| CallRecord {
                run_id: format!("fr-{i}"),
                agent_id: format!("agent-{i}"),
                decision: "allow".into(),
                ts_millis: now,
                ..Default::default()
            })
            .collect();
        s.ingest_at("acme", &fanout_records, now);

        let inner = s.inner.read().unwrap();
        assert!(
            inner.incident_tracker.len() <= MAX_TRACKER_KEYS,
            "incident_tracker must stay bounded, got {}",
            inner.incident_tracker.len()
        );
        assert!(
            inner.fanout_tracker.len() <= MAX_TRACKER_KEYS,
            "fanout_tracker must stay bounded, got {}",
            inner.fanout_tracker.len()
        );
    }

    /// C1: unlike `orgs`/`incident_tracker`/`fanout_tracker`, `Inner::incidents`
    /// had no cap, and 3 budget-protection blocks
    /// (the default `budget_blocks` threshold) on each of many unique
    /// `run_id`s opens one permanent, persisted `Incident` per run,
    /// unboundedly. Opening far more than `MAX_INCIDENTS_PER_ORG` distinct
    /// incidents must keep the map capped AND retain the most-recently-seen
    /// ones (oldest-by-`last_seen_millis` evicted first).
    #[test]
    fn incidents_are_capped_and_retain_the_most_recent() {
        let s = Store::new(); // default budget_blocks = 3
        let extra = 25;
        let total = MAX_INCIDENTS_PER_ORG + extra;

        // Trip a distinct `budget_exhausted:run-{i}` incident for each of
        // `total` unique runs (3 budget-protection blocks each), each at an
        // increasing timestamp so `last_seen_millis` orders them the same as
        // `i` — the oldest incidents (small `i`) should be evicted first.
        for i in 0..total {
            let ts = i as i64 + 1;
            let records: Vec<CallRecord> = (0..3)
                .map(|_| CallRecord {
                    run_id: format!("run-{i}"),
                    decision: "budget_exceeded".into(),
                    cost_microusd: 1,
                    ts_millis: ts,
                    ..Default::default()
                })
                .collect();
            s.ingest_at("acme", &records, ts);
        }

        let incidents = s.incidents("acme");
        assert!(
            incidents.len() <= MAX_INCIDENTS_PER_ORG,
            "incidents map must stay capped, got {}",
            incidents.len()
        );

        let ids: HashSet<String> = incidents.iter().map(|i| i.id.clone()).collect();
        // The most-recently-tripped incidents (large i, the tail) survive.
        for i in extra..total {
            let id = format!("budget_exhausted:run-{i}");
            assert!(ids.contains(&id), "{id} should still be retained");
        }
        // The earliest-tripped incidents (small i, the head) were evicted.
        for i in 0..extra {
            let id = format!("budget_exhausted:run-{i}");
            assert!(!ids.contains(&id), "{id} should have been evicted");
        }
    }

    /// C2: `SavingsAcc::breaks` is a bounded dedup structure, not an unbounded
    /// ledger — one ingest record per unique `run_id` with a budget-protection
    /// decision must not grow it forever. The durable `budget_breaks` MONOTONIC
    /// counter, however, keeps counting every distinct break exactly (no
    /// eviction here, since each run_id below is unique and blocked only once,
    /// so nothing gets re-counted).
    #[test]
    fn savings_breaks_dedup_set_is_capped_but_counter_keeps_counting() {
        let s = Store::new();
        let extra = 25;
        let total = MAX_BREAK_KEYS + extra;
        let records: Vec<CallRecord> = (0..total)
            .map(|i| CallRecord {
                run_id: format!("run-{i}"),
                decision: "budget_exceeded".into(),
                cost_microusd: 1,
                ..Default::default()
            })
            .collect();
        s.ingest("acme", &records);

        {
            let inner = s.inner.read().unwrap();
            let breaks_len = inner
                .savings
                .get("acme")
                .map(|a| a.breaks.len())
                .unwrap_or(0);
            assert!(
                breaks_len <= MAX_BREAK_KEYS,
                "breaks dedup set must stay capped, got {breaks_len}"
            );
        }

        // Every one of the `total` records was a genuinely new, distinct
        // run_id blocked exactly once — the monotonic counter must reflect
        // ALL of them regardless of dedup-set eviction.
        let sav = s.savings("acme");
        assert_eq!(sav.budget_breaks, total as u64);
    }

    /// C5: `MAX_RUNS_PER_ORG` eviction must never pick a run that's currently
    /// "alerting" (a central budget is set and spend has reached the store's
    /// alert-fraction threshold) as its victim — otherwise flooding an org
    /// with cheap fresh run_ids could evict a genuinely over-budget run and
    /// silently drop it from `/v1/alerts`.
    #[test]
    fn eviction_never_drops_an_alerting_run() {
        let s = Store::new(); // default alert_pct = 0.8

        // "hot" is touched exactly once, right at the start — the
        // least-recently-touched run for the entire flood that follows — and
        // is over its alert threshold (900/1000 = 0.9 >= 0.8).
        s.ingest_at(
            "acme",
            &[CallRecord {
                run_id: "hot".into(),
                decision: "allow".into(),
                cost_microusd: 900,
                ts_millis: 0,
                ..Default::default()
            }],
            0,
        );
        s.set_budget("acme", "hot", 1000);

        // Flood with exactly MAX_RUNS_PER_ORG fresh, cheap, UNBUDGETED runs —
        // enough to force eviction down to the cap, so something must go.
        let records: Vec<CallRecord> = (0..MAX_RUNS_PER_ORG)
            .map(|i| CallRecord {
                run_id: format!("flood-{i}"),
                decision: "allow".into(),
                cost_microusd: 1,
                ts_millis: i as i64 + 1,
                ..Default::default()
            })
            .collect();
        s.ingest_at("acme", &records, MAX_RUNS_PER_ORG as i64);

        let runs = s.runs("acme");
        assert!(
            runs.len() <= MAX_RUNS_PER_ORG,
            "run map must stay capped, got {}",
            runs.len()
        );
        assert!(
            runs.iter().any(|r| r.run_id == "hot"),
            "the alerting run must survive eviction even though it's the LRU victim"
        );

        // ...and it must still show up in `/v1/alerts` — the whole point.
        let alerts = s.alerts("acme", 0.8);
        assert!(
            alerts.iter().any(|a| a.run_id == "hot"),
            "the alerting run must still be reported by alerts()"
        );
    }

    /// The `OrgTotals` accumulator round-trips through save/load exactly, and
    /// a snapshot from before this field existed (whose `orgs` map was, by
    /// definition, never evicted) backfills sane — exact, not zero — totals
    /// by summing that map.
    #[test]
    fn org_totals_persist_and_old_snapshots_backfill_from_runs() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("tf-cloud-{}-orgtotals.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let s = Store::new();
        s.ingest(
            "acme",
            &[
                CallRecord {
                    run_id: "r1".into(),
                    decision: "allow".into(),
                    cost_microusd: 1000,
                    ..Default::default()
                },
                CallRecord {
                    run_id: "r2".into(),
                    decision: "allow".into(),
                    cost_microusd: 2500,
                    ..Default::default()
                },
            ],
        );
        s.save(&path).expect("save");

        let s2 = Store::new();
        s2.load(&path).expect("load");
        let sum = s2.summary("acme");
        assert_eq!(sum.spent_microusd, 3500);
        assert_eq!(sum.calls, 2);

        // A pre-existing snapshot with no `org_totals` field, but a
        // populated (never-evicted, as every pre-fix snapshot's is) `orgs`
        // map, backfills its totals by summing that map.
        let old = dir.join(format!("tf-cloud-{}-oldorgtotals.json", std::process::id()));
        std::fs::write(
            &old,
            br#"{"orgs":{"acme":{"r1":{"run_id":"r1","model":"","agent_id":"","spent_microusd":700,"calls":4,"cache_hits":0,"steps":0,"last_seen_millis":10,"killed":false}}},"killed":{},"budgets":{},"devices":{}}"#,
        )
        .expect("write old snapshot");
        let s3 = Store::new();
        s3.load(&old).expect("load old snapshot");
        let sum3 = s3.summary("acme");
        assert_eq!(sum3.spent_microusd, 700, "backfilled from the orgs map");
        assert_eq!(sum3.calls, 4);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&old);
    }

    /// C7: `Store::load()` must not blindly trust a possibly-corrupt/tampered
    /// snapshot. It still LOADS (the file is local-only, 0600 — refusing to
    /// start over this would be worse), but a chain broken by the tamper must
    /// be detectable afterward via `audit_verify` (the same check `load` now
    /// runs internally and logs a `tracing::warn!` for, per org and break
    /// index — verified here indirectly since asserting on a `tracing::warn!`
    /// needs a subscriber this crate doesn't wire up for tests).
    #[test]
    fn load_detects_a_tampered_audit_chain() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("tf-cloud-{}-tamperaudit.json", std::process::id()));
        let _ = std::fs::remove_file(&path);

        let s = Store::new();
        s.audit_append("acme", "key:abc", "control.kill", "run-1", "mode=hard");
        s.audit_append("acme", "key:abc", "control.kill", "run-2", "mode=hard");
        // A clean save's chain verifies fine before any tampering.
        assert_eq!(s.audit_verify("acme"), Ok(()));
        s.save(&path).expect("save");

        // Tamper the PERSISTED snapshot on disk: flip the first entry's
        // `detail` without recomputing its `entry_hash` — exactly what an
        // out-of-band edit of the (locally-writable) snapshot file would do.
        let raw = std::fs::read_to_string(&path).expect("read snapshot");
        let tampered = raw.replacen("mode=hard", "mode=SOFT", 1);
        assert_ne!(raw, tampered, "sanity: the replacement must have applied");
        std::fs::write(&path, tampered).expect("write tampered snapshot");

        let s2 = Store::new();
        s2.load(&path)
            .expect("load must still succeed — warn, don't refuse");
        assert!(
            s2.audit_verify("acme").is_err(),
            "a tampered chain must be detectable after load, not silently trusted"
        );

        let _ = std::fs::remove_file(&path);
    }

    // --- run_stalled (invariant 60) ---------------------------------------

    /// The floor every stall test uses: five minutes, the default.
    const STALL_MS: i64 = 300_000;
    /// 2024-01-01T00:00:00Z, so the RFC 3339 assertion is exact.
    const T0: i64 = 1_704_067_200_000;
    const PLANNER: &str = "agent://acme.example/planner";

    /// One call of `run` by `agent` at `ts`, allowed, at `step`.
    fn call_at(run: &str, agent: &str, step: u32, ts: i64) -> CallRecord {
        CallRecord {
            run_id: run.into(),
            agent_id: agent.into(),
            decision: "allow".into(),
            cost_microusd: 1,
            step,
            ts_millis: ts,
            ..Default::default()
        }
    }

    /// A store with the default five-minute floor and `r1` called twice by
    /// the planner, at `T0` (step 6) and `T0 + 1_000` (step 7): a cadence of
    /// one second. Returns the store and the stamp of the last call.
    fn a_run_that_called_twice() -> (Store, i64) {
        let s = Store::new();
        s.ingest_at("acme", &[call_at("r1", PLANNER, 6, T0)], T0);
        s.ingest_at("acme", &[call_at("r1", PLANNER, 7, T0 + 1_000)], T0 + 1_000);
        (s, T0 + 1_000)
    }

    fn stalled(s: &Store) -> Vec<Incident> {
        s.incidents("acme")
            .into_iter()
            .filter(|i| i.kind == "run_stalled")
            .collect()
    }

    /// A node killed mid-run becomes an incident once the floor passes, and
    /// never a second time while the silence holds.
    #[test]
    fn a_run_silent_past_the_threshold_is_stalled_once_and_not_again() {
        let (s, last) = a_run_that_called_twice();
        s.take_dirty(); // clear ingest's own dirty flag first
        assert_eq!(
            s.sweep_stalled_at(last + STALL_MS - 1).len(),
            0,
            "before the floor nothing"
        );
        let fired = s.sweep_stalled_at(last + STALL_MS);
        assert_eq!(fired.len(), 1, "one incident at the floor");
        assert_eq!(fired[0].kind, "run_stalled");
        assert_eq!(fired[0].severity, tokenfuse_core::Severity::Medium);
        assert_eq!(fired[0].run_id, Some("r1".to_string()));
        assert_eq!(fired[0].agent_id, Some(PLANNER.to_string()));
        assert_eq!(fired[0].occurrences, 1);
        assert_eq!(fired[0].id, "run_stalled:r1");
        assert!(
            s.take_dirty(),
            "the guard is saved by the autosave only if the sweep marks the store dirty"
        );
        assert_eq!(
            s.sweep_stalled_at(last + STALL_MS + 60_000).len(),
            0,
            "not again while the silence holds"
        );
        assert_eq!(stalled(&s).len(), 1);
        assert_eq!(stalled(&s)[0].occurrences, 1);
    }

    /// A run that called ten seconds ago is not quiet, whatever the floor.
    #[test]
    fn a_run_that_moved_again_is_not_stalled() {
        let (s, last) = a_run_that_called_twice();
        let ts = last + STALL_MS - 10_000;
        s.ingest_at("acme", &[call_at("r1", PLANNER, 8, ts)], ts);
        assert_eq!(
            s.sweep_stalled_at(last + STALL_MS).len(),
            0,
            "a run that called ten seconds ago is not quiet"
        );
    }

    /// The incident on the console is the record: a run that goes quiet,
    /// moves, and goes quiet again is not reported twice.
    #[test]
    fn a_stall_is_not_re_raised_when_the_run_moves_and_goes_quiet_again() {
        let (s, last) = a_run_that_called_twice();
        assert_eq!(s.sweep_stalled_at(last + STALL_MS).len(), 1);
        // This call makes the run's longest gap 305_000 ms, the stall
        // itself, so the later silence below must exceed that to matter.
        s.ingest_at(
            "acme",
            &[call_at("r1", PLANNER, 8, last + STALL_MS + 5_000)],
            last + STALL_MS + 5_000,
        );
        s.ingest_at(
            "acme",
            &[call_at("r1", PLANNER, 9, last + STALL_MS + 6_000)],
            last + STALL_MS + 6_000,
        );
        let fired = s.sweep_stalled_at(last + STALL_MS + 6_000 + 2 * STALL_MS);
        assert_eq!(fired.len(), 0, "the incident on the console is the record");
        assert_eq!(stalled(&s)[0].occurrences, 1, "never re-armed on movement");
    }

    /// `TOKENFUSE_CLOUD_STALL_MINUTES=0` turns the whole detector off: no
    /// cadence remembered, no sweep task, nothing raised.
    #[test]
    fn a_stall_threshold_of_zero_turns_the_detector_off() {
        let s = Store::with_incident_config(IncidentConfig {
            stall_after_ms: 0,
            ..Default::default()
        });
        s.ingest_at("acme", &[call_at("r1", PLANNER, 6, T0)], T0);
        s.ingest_at("acme", &[call_at("r1", PLANNER, 7, T0 + 1_000)], T0 + 1_000);
        assert_eq!(s.sweep_stalled_at(T0 + 3_600_000).len(), 0);
        assert!(
            s.inner.read().unwrap().stall.is_empty(),
            "off means nothing is remembered either"
        );
        assert_eq!(Store::stall_sweep_tick(0), None);
    }

    /// A cadence needs two points; a run called once has none.
    #[test]
    fn a_run_with_one_call_has_no_cadence_and_is_not_stalled() {
        let s = Store::new();
        s.ingest_at("acme", &[call_at("r1", PLANNER, 1, T0)], T0);
        assert_eq!(s.sweep_stalled_at(T0 + 3_600_000).len(), 0);
    }

    /// A refused run was stopped by the gateway, not stalled; an allowed
    /// retry re-opens it.
    #[test]
    fn a_run_whose_last_call_was_refused_is_stopped_not_stalled() {
        let (s, last) = a_run_that_called_twice();
        s.ingest_at(
            "acme",
            &[block_at("r1", "budget_exceeded", 0, last + 500)],
            last + 500,
        );
        assert_eq!(
            s.sweep_stalled_at(last + 500 + 3_600_000).len(),
            0,
            "a refused run was stopped by the gateway"
        );
        s.ingest_at(
            "acme",
            &[call_at("r1", PLANNER, 8, last + 1_500)],
            last + 1_500,
        );
        assert_eq!(
            s.sweep_stalled_at(last + 1_500 + STALL_MS).len(),
            1,
            "a retry that was allowed re-opens the run"
        );
    }

    /// A run that tagged its final call with an outcome declared its own
    /// end; an unrecognised decision declares neither and stays watched.
    #[test]
    fn a_run_that_tagged_its_outcome_ended_and_is_not_stalled() {
        let s = Store::new();
        s.ingest_at("acme", &[call_at("r1", PLANNER, 1, T0)], T0);
        s.ingest_at(
            "acme",
            &[CallRecord {
                run_id: "r1".into(),
                agent_id: PLANNER.into(),
                decision: "allow".into(),
                cost_microusd: 1,
                step: 2,
                ts_millis: T0 + 1_000,
                outcome: "case_resolved".into(),
                ..Default::default()
            }],
            T0 + 1_000,
        );
        assert_eq!(s.sweep_stalled_at(T0 + 3_600_000).len(), 0);

        s.ingest_at("acme", &[call_at("r2", PLANNER, 1, T0)], T0);
        s.ingest_at(
            "acme",
            &[CallRecord {
                run_id: "r2".into(),
                agent_id: PLANNER.into(),
                decision: "pwned".into(),
                cost_microusd: 1,
                step: 2,
                ts_millis: T0 + 2_000,
                ..Default::default()
            }],
            T0 + 2_000,
        );
        assert_eq!(s.sweep_stalled_at(T0 + 2_000 + STALL_MS).len(), 1);
    }

    /// Floor plus own baseline (invariant 10's shape): a run whose calls are
    /// ten minutes apart is not called stalled at five.
    #[test]
    fn a_run_that_pauses_by_habit_is_not_stalled_at_the_floor() {
        let s = Store::new();
        s.ingest_at("acme", &[call_at("r1", PLANNER, 1, T0)], T0);
        s.ingest_at(
            "acme",
            &[call_at("r1", PLANNER, 2, T0 + 600_000)],
            T0 + 600_000,
        );
        s.ingest_at(
            "acme",
            &[call_at("r1", PLANNER, 3, T0 + 1_200_000)],
            T0 + 1_200_000,
        );
        assert_eq!(
            s.sweep_stalled_at(T0 + 1_200_000 + 360_000).len(),
            0,
            "six minutes is inside a ten-minute habit"
        );
        assert_eq!(
            s.sweep_stalled_at(T0 + 1_200_000 + 600_000).len(),
            0,
            "a silence equal to its longest gap is one it has produced before"
        );
        assert_eq!(
            s.sweep_stalled_at(T0 + 1_200_000 + 600_001).len(),
            1,
            "longer than its own longest gap"
        );
    }

    /// An operator stopped it on purpose; that is not a stall.
    #[test]
    fn a_killed_run_is_not_stalled() {
        let (s, last) = a_run_that_called_twice();
        s.kill("acme", "r1");
        assert_eq!(s.sweep_stalled_at(last + 3_600_000).len(), 0);
    }

    /// The incident names the run, the agent, the last call time (RFC 3339)
    /// and the silence, in the operator's own words.
    #[test]
    fn the_stall_incident_names_the_run_the_agent_the_last_call_and_the_silence() {
        let (s, last) = a_run_that_called_twice();
        let inc = s
            .sweep_stalled_at(last + STALL_MS)
            .pop()
            .expect("the stall itself");
        assert_eq!(
            inc.summary.as_deref(),
            Some(
                "agent agent://acme.example/planner on run r1 went quiet: no call for 300 s, last call at 2024-01-01T00:00:01Z (step 7, 2 calls)"
            )
        );
        assert_eq!(inc.id, "run_stalled:r1");
        assert_eq!(inc.source, None);
        assert_eq!(inc.first_seen_millis, last + STALL_MS);
    }

    /// An unattributed run is on the console with no agent invented.
    #[test]
    fn an_unattributed_stalled_run_is_on_the_console_with_no_agent_invented() {
        let s = Store::new();
        s.ingest_at("acme", &[call_at("r1", "", 6, T0)], T0);
        s.ingest_at("acme", &[call_at("r1", "", 7, T0 + 1_000)], T0 + 1_000);
        let fired = s.sweep_stalled_at(T0 + 1_000 + STALL_MS);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].agent_id, None);
        assert!(fired[0]
            .summary
            .as_deref()
            .unwrap()
            .starts_with("run r1 went quiet: no call for 300 s"));
    }

    /// Commit 2: the type is on the wire, so a stalled run is exported like
    /// any other agent-event, and a repeat sweep writes no second line (the
    /// once-per-run guard holds on the wire too).
    #[test]
    fn a_stalled_run_is_exported_as_an_agent_event() {
        let dir =
            std::env::temp_dir().join(format!("tf-cloud-stall-events-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.ndjson");
        let exporter = Arc::new(EventExporter::open(path.to_str().unwrap()).unwrap());
        let s = Store::new().with_event_exporter(exporter.clone());
        s.ingest_at("acme", &[call_at("r1", PLANNER, 6, T0)], T0);
        s.ingest_at("acme", &[call_at("r1", PLANNER, 7, T0 + 1_000)], T0 + 1_000);

        let fired = s.sweep_stalled_at(T0 + 1_000 + STALL_MS);
        assert_eq!(fired.len(), 1);

        let contents = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 1, "exactly one run_stalled event");
        let v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(v["schema"], "taipanbox.dev/agent-event/v0.2");
        assert_eq!(v["source"], "tokenfuse");
        assert_eq!(v["type"], "run_stalled");
        assert_eq!(v["severity"], "medium");
        assert_eq!(v["agent_id"], PLANNER);
        assert_eq!(v["run_id"], "r1");
        assert_eq!(v["data"]["org"], "acme");
        assert_eq!(v["data"]["occurrences"], 1);
        assert_eq!(v["data"]["last_call_millis"], T0 + 1_000);
        assert_eq!(v["data"]["silence_ms"], 300_000);
        assert_eq!(v["data"]["stall_after_ms"], 300_000);
        assert_eq!(v["data"]["longest_gap_ms"], 1_000);
        assert_eq!(v["data"]["calls"], 2);
        assert_eq!(v["data"]["steps"], 7);

        // A second sweep a minute later writes no second line: the incident
        // is the once-per-run guard.
        s.sweep_stalled_at(T0 + 1_000 + STALL_MS + 60_000);
        let contents_after = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            contents_after.lines().count(),
            1,
            "no second line on a repeat sweep"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// An unattributed stalled run is a counted skip at export, never an
    /// invented `agent_id` (invariant 6, SPEC 6.1).
    #[test]
    fn a_stalled_run_without_an_attributed_agent_is_skipped_never_invented() {
        let dir = std::env::temp_dir().join(format!(
            "tf-cloud-stall-events-unattributed-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.ndjson");
        let exporter = Arc::new(EventExporter::open(path.to_str().unwrap()).unwrap());
        let s = Store::new().with_event_exporter(exporter.clone());
        s.ingest_at("acme", &[call_at("r1", "", 6, T0)], T0);
        s.ingest_at("acme", &[call_at("r1", "", 7, T0 + 1_000)], T0 + 1_000);

        let fired = s.sweep_stalled_at(T0 + 1_000 + STALL_MS);
        assert_eq!(fired.len(), 1, "raised on the console");

        assert_eq!(
            std::fs::read_to_string(&path).unwrap_or_default(),
            "",
            "no agent_id, so nothing is written"
        );
        assert_eq!(exporter.skipped_count(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A cadence is something THIS process saw: a snapshot loaded at startup
    /// carries no memory of the calls that built it.
    #[test]
    fn a_restart_does_not_raise_a_stall_for_a_run_it_never_watched() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "tf-cloud-{}-stall-restart.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);

        let (a, last) = a_run_that_called_twice();
        a.save(&path).expect("save");

        let b = Store::new();
        b.load(&path).expect("load");
        assert_eq!(
            b.sweep_stalled_at(last + 3_600_000).len(),
            0,
            "a cadence is something this process saw"
        );

        b.ingest_at(
            "acme",
            &[call_at("r1", PLANNER, 8, last + 3_600_000 + 1_000)],
            last + 3_600_000 + 1_000,
        );
        b.ingest_at(
            "acme",
            &[call_at("r1", PLANNER, 9, last + 3_600_000 + 2_000)],
            last + 3_600_000 + 2_000,
        );
        assert_eq!(
            b.sweep_stalled_at(last + 3_600_000 + 2_000 + STALL_MS)
                .len(),
            1
        );

        let _ = std::fs::remove_file(&path);
    }

    /// A record older than the newest already seen counts the call and
    /// moves nothing else; the in-order twin shows the contrast.
    #[test]
    fn an_out_of_order_record_counts_the_call_and_moves_nothing_else() {
        let s = Store::new();
        s.ingest_at("acme", &[call_at("r1", PLANNER, 1, T0 + 5_000)], T0 + 5_000);
        s.ingest_at("acme", &[call_at("r1", PLANNER, 2, T0)], T0);
        let key1 = ("acme".to_string(), "r1".to_string());
        {
            let inner = s.inner.read().unwrap();
            let st = inner.stall.get(&key1).copied().unwrap_or_default();
            assert_eq!(st.last_ts, T0 + 5_000);
            assert_eq!(st.longest_gap_ms, 0);
            assert_eq!(st.calls_seen, 2);
        }
        // A late record, older than the newest already seen, carrying an
        // outcome tag: it counts the call and must not end a run whose
        // newer call was ordinary.
        s.ingest_at(
            "acme",
            &[CallRecord {
                run_id: "r1".into(),
                agent_id: PLANNER.into(),
                decision: "allow".into(),
                cost_microusd: 1,
                step: 3,
                ts_millis: T0,
                outcome: "done".into(),
                ..Default::default()
            }],
            T0,
        );
        {
            let inner = s.inner.read().unwrap();
            let st = inner.stall.get(&key1).copied().unwrap_or_default();
            assert!(
                !st.ended,
                "a late record must not end a run whose newer call was ordinary"
            );
        }

        // The in-order twin: the outcome tag arrives on the NEWEST call and
        // does end the run.
        s.ingest_at("acme", &[call_at("r2", PLANNER, 1, T0)], T0);
        s.ingest_at(
            "acme",
            &[CallRecord {
                run_id: "r2".into(),
                agent_id: PLANNER.into(),
                decision: "allow".into(),
                cost_microusd: 1,
                step: 2,
                ts_millis: T0 + 5_000,
                outcome: "done".into(),
                ..Default::default()
            }],
            T0 + 5_000,
        );
        let key2 = ("acme".to_string(), "r2".to_string());
        {
            let inner = s.inner.read().unwrap();
            let st = inner.stall.get(&key2).copied().unwrap_or_default();
            assert!(st.ended);
        }

        let fired = s.sweep_stalled_at(T0 + 5_000 + STALL_MS);
        assert_eq!(fired.len(), 1, "only r1: r2 ended and is not stalled");
        assert_eq!(fired[0].run_id, Some("r1".to_string()));
    }

    /// The stall map is bounded by recency, not by panic: it must never
    /// grow past `MAX_TRACKER_KEYS`, and the newest run stays watched.
    #[test]
    fn the_stall_map_is_bounded_by_recency_not_by_panic() {
        let s = Store::new();
        let n = MAX_TRACKER_KEYS + 25;
        for i in 0..n {
            let run = format!("run-{i}");
            let ts = T0 + i as i64;
            s.ingest_at(
                "acme",
                &[
                    call_at(&run, PLANNER, 1, ts),
                    call_at(&run, PLANNER, 2, ts + 1),
                ],
                ts + 1,
            );
        }
        let inner = s.inner.read().unwrap();
        assert!(
            inner.stall.len() <= MAX_TRACKER_KEYS,
            "stall map must stay bounded, got {}",
            inner.stall.len()
        );
        for i in 0..25 {
            let key = ("acme".to_string(), format!("run-{i}"));
            assert!(
                !inner.stall.contains_key(&key),
                "run-{i} should have been evicted"
            );
        }
        let newest_key = ("acme".to_string(), format!("run-{}", n - 1));
        assert!(
            inner.stall.contains_key(&newest_key),
            "the newest run is still watched"
        );
    }

    /// A stamp cannot be later than the plane's own clock at arrival, so a
    /// forged future stamp cannot hold the detector off.
    #[test]
    fn a_forged_future_stamp_does_not_hold_the_detector_off() {
        let s = Store::new();
        let now_ms = T0 - 3_600_000;
        s.ingest_at("acme", &[call_at("r1", PLANNER, 1, T0)], now_ms);
        s.ingest_at("acme", &[call_at("r1", PLANNER, 2, T0 + 1_000)], now_ms);
        assert_eq!(
            s.sweep_stalled_at(now_ms + STALL_MS).len(),
            1,
            "a stamp cannot be later than the plane's clock"
        );
    }

    /// Seeded hostile sweep (xorshift64, dependency-free) over 200 rounds of
    /// adversarial records, plus a deterministic tail so the once-per-run
    /// guard is caught regardless of the seed. Must never panic and must
    /// never report a stall more than once.
    #[test]
    fn a_hostile_record_stream_never_panics_and_never_double_reports() {
        let s = Store::new();
        let mut seed: u64 = 20260918;
        let mut next = move || {
            // xorshift64: deterministic, dependency-free.
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let decisions = [
            "allow",
            "cache_hit",
            "budget_exceeded",
            "killed",
            "pwned",
            "",
        ];
        let outcomes = ["", "done"];
        let agents = ["", PLANNER];
        let now_choices = [T0, T0 + 4_000_000_000];

        for i in 0..200u64 {
            let run = format!("r{}", next() % 8);
            let ts_millis: i64 = match next() % 7 {
                0 => i64::MIN,
                1 => -1,
                2 => 0,
                3 => 1,
                4 => i64::MAX,
                5 => T0 + (next() % 600_000) as i64,
                _ => T0 - (next() % 600_000) as i64,
            };
            let decision = decisions[(next() % decisions.len() as u64) as usize];
            let outcome = outcomes[(next() % outcomes.len() as u64) as usize];
            let agent_id = agents[(next() % agents.len() as u64) as usize];
            let now_ms = now_choices[(next() % now_choices.len() as u64) as usize];

            let rec = CallRecord {
                run_id: run,
                agent_id: agent_id.to_string(),
                decision: decision.to_string(),
                cost_microusd: 1,
                step: (i % 50) as u32,
                ts_millis,
                outcome: outcome.to_string(),
                ..Default::default()
            };
            s.ingest_at("acme", &[rec], now_ms);
            let _ = s.sweep_stalled_at(now_ms);

            {
                let inner = s.inner.read().unwrap();
                for st in inner.stall.values() {
                    assert!(st.longest_gap_ms >= 0);
                    assert!(st.calls_seen >= 1);
                }
            }
            for inc in s.incidents("acme") {
                if inc.kind == "run_stalled" {
                    assert_eq!(
                        inc.occurrences, 1,
                        "{}: reported {} times",
                        inc.id, inc.occurrences
                    );
                }
            }
        }

        // The 200 rounds above can leave a fuzzed run (r0..r7) silent and
        // eligible but never yet swept out (its own round's sweep shared
        // that round's `now_ms`, which is rarely far enough past its own
        // gap). Flush any such leftover before the deterministic tail below,
        // so `r9`'s own counts are not shared with one of them: every
        // non-extreme timestamp this fuzz can produce is capped within
        // `T0` plus or minus a few hundred thousand milliseconds, so a
        // sweep an hour past the latest `now_choices` value resolves
        // whatever is resolvable (a run whose own longest gap is even
        // bigger never fires here, or anywhere, on purpose: that is the
        // same "own habit" floor invariant 10 already gives ordinary runs).
        s.sweep_stalled_at(T0 + 4_000_000_000 + 3_600_000);

        // A deterministic tail so the once-per-run guard is caught
        // regardless of the seed.
        s.ingest_at(
            "acme",
            &[call_at("r9", PLANNER, 1, T0 + 5_000_000_000)],
            T0 + 5_000_000_000,
        );
        s.ingest_at(
            "acme",
            &[call_at("r9", PLANNER, 2, T0 + 5_000_000_000 + 1_000)],
            T0 + 5_000_000_000 + 1_000,
        );
        let fired = s.sweep_stalled_at(T0 + 5_000_000_000 + 1_000 + STALL_MS);
        assert_eq!(fired.len(), 1);
        let again = s.sweep_stalled_at(T0 + 5_000_000_000 + 1_000 + 2 * STALL_MS);
        assert_eq!(again.len(), 0);
        let inc = s
            .incidents("acme")
            .into_iter()
            .find(|i| i.id == "run_stalled:r9")
            .expect("r9 stalled");
        assert_eq!(inc.occurrences, 1);
    }

    /// `TOKENFUSE_CLOUD_STALL_MINUTES`'s parser: zero is off, blank is the
    /// default, and anything not a whole number of minutes is refused.
    #[test]
    fn stall_minutes_env_zero_is_off_blank_is_default_and_junk_is_refused() {
        let cases: Vec<(Option<&str>, Result<i64, String>)> = vec![
            (None, Ok(300_000)),
            (Some(""), Ok(300_000)),
            (Some("   "), Ok(300_000)),
            (Some("0"), Ok(0)),
            (Some(" 0 "), Ok(0)),
            (Some("5"), Ok(300_000)),
            (Some("1"), Ok(60_000)),
            (Some("+7"), Ok(420_000)),
            (Some("18446744073709551615"), Ok(i64::MAX)),
            (
                Some("99999999999999999999"),
                Err("99999999999999999999".to_string()),
            ),
            (Some("abc"), Err("abc".to_string())),
            (Some("-1"), Err("-1".to_string())),
            (Some("5.5"), Err("5.5".to_string())),
            (Some("1e3"), Err("1e3".to_string())),
        ];
        for (input, expected) in cases {
            assert_eq!(
                IncidentConfig::stall_after_ms_from_minutes(input),
                expected,
                "{input:?}"
            );
        }
    }

    /// The sweep task's spawn in `main.rs` reads this one function; this is
    /// the testable seam for "spawned only when the detector is on".
    #[test]
    fn the_sweep_task_is_spawned_only_when_the_detector_is_on() {
        assert_eq!(Store::stall_sweep_tick(0), None);
        assert_eq!(Store::stall_sweep_tick(-5), None);
        assert_eq!(
            Store::stall_sweep_tick(1),
            Some(std::time::Duration::from_secs(10))
        );
        assert_eq!(Store::stall_sweep_tick(300_000), Some(STALL_SWEEP_TICK));
    }

    // --- tokenfuse#312: a provider refusing a caller's credential ------------

    fn auth_store(tag: &str) -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("tf-cloud-auth-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.ndjson");
        let _ = std::fs::remove_file(&path);
        let exporter = Arc::new(EventExporter::open(path.to_str().unwrap()).unwrap());
        (Store::new().with_event_exporter(exporter), path)
    }

    fn bus(path: &std::path::Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    #[test]
    fn three_refused_credentials_open_one_incident_and_one_event_under_the_agent() {
        let (s, path) = auth_store("open");
        let agent = "agent://acme/rotated";
        assert!(s
            .note_provider_auth_failures_from_at(
                "acme",
                None,
                "api.anthropic.com",
                agent,
                "",
                2,
                T0
            )
            .is_none());
        let inc = s
            .note_provider_auth_failures_from_at(
                "acme",
                None,
                "api.anthropic.com",
                agent,
                "",
                1,
                T0 + 5_000,
            )
            .expect("the third refusal in the window opens it");
        assert_eq!(
            inc.id,
            "provider_auth_refused:api.anthropic.com:agent://acme/rotated"
        );
        assert_eq!(inc.kind, PROVIDER_AUTH_KIND);
        assert_eq!(inc.severity, tokenfuse_core::Severity::Medium);
        assert_eq!(inc.occurrences, 3);
        assert_eq!(inc.agent_id.as_deref(), Some(agent));
        assert!(inc
            .summary
            .as_deref()
            .unwrap()
            .contains("refused the credential"));
        // More refusals add to the same row and write no second event.
        let again = s
            .note_provider_auth_failures_from_at(
                "acme",
                None,
                "api.anthropic.com",
                agent,
                "",
                4,
                T0 + 9_000,
            )
            .unwrap();
        assert_eq!(again.id, inc.id);
        assert_eq!(again.occurrences, 7);
        let events = bus(&path);
        assert_eq!(
            events.len(),
            1,
            "one event per incident, not per call: {events:?}"
        );
        assert_eq!(events[0]["type"], "dependency_failed");
        assert_eq!(events[0]["agent_id"], agent);
        assert_eq!(events[0]["data"]["dependency"], "provider");
        assert_eq!(events[0]["data"]["stage"], "response");
        assert_eq!(events[0]["data"]["effect"], "call_failed");
        // The provider's health incident is not touched.
        assert!(s
            .incidents("acme")
            .iter()
            .all(|i| !i.id.starts_with("dependency_failed:provider:")));
    }

    #[test]
    fn refusals_outside_the_window_do_not_add_up() {
        let (s, _) = auth_store("window");
        let w = s.incident_cfg.provider_window_ms;
        for k in 0..5 {
            assert!(s
                .note_provider_auth_failures_from_at(
                    "acme",
                    None,
                    "p",
                    "agent://a/b",
                    "",
                    1,
                    T0 + k * w
                )
                .is_none());
        }
    }

    #[test]
    fn a_caller_with_no_agent_is_filed_under_its_key_and_not_exported() {
        let (s, path) = auth_store("key");
        let inc = s
            .note_provider_auth_failures_from_at("acme", Some("lab"), "p", "", "key-7", 3, T0)
            .unwrap();
        assert_eq!(inc.id, "provider_auth_refused:p:key:key-7@lab");
        assert_eq!(inc.agent_id, None);
        assert!(bus(&path).is_empty(), "no subject, no event (SPEC 6.1)");
        let inc = s
            .note_provider_auth_failures_from_at("acme", None, "p", "not-an-agent", "", 3, T0)
            .unwrap();
        assert_eq!(inc.id, "provider_auth_refused:p:(unattributed)");
    }

    #[test]
    fn auth_scopes_are_bounded_and_lose_no_refusal() {
        let (s, _) = auth_store("bound");
        for i in 0..MAX_AUTH_SCOPES_PER_ORG {
            s.note_provider_auth_failures_from_at(
                "acme",
                None,
                "p",
                &format!("agent://a/{i}"),
                "",
                1,
                T0,
            );
        }
        let inc = s
            .note_provider_auth_failures_from_at("acme", None, "p", "agent://a/late", "", 3, T0)
            .unwrap();
        assert_eq!(inc.id, "provider_auth_refused:p:(other)");
    }

    #[test]
    fn a_caller_cannot_read_as_another_caller_at_another_site() {
        let (s, path) = auth_store("escape");
        let inc = s
            .note_provider_auth_failures_from_at("acme", None, "p", "agent://a/b@gw-1", "", 3, T0)
            .unwrap();
        assert_eq!(inc.id, "provider_auth_refused:p:agent://a/b%40gw-1");
        let events = bus(&path);
        assert_eq!(events[0]["data"]["org"], "acme");
    }
}
