//! Shared application state handed to every request handler.

use crate::adminkeys::AdminGate;
use crate::clientkeys::ClientKeys;
use crate::firewall::FirewallConfig;
use crate::identitymap::{IdentityMap, StrictMode};
use crate::keystats::KeyStats;
use crate::ledger_backend::{LedgerBackend, LocalLedger};
use crate::provider::Provider;
use crate::router::Router;
use crate::sink::{EventSink, NullSink};
use crate::unitledger::UnitLedger;
use crate::wardryx::Wardryx;
use crate::wasmpolicy::WasmEval;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokenfuse_core::agent_event::Exporter as EventExporter;
use tokenfuse_core::cache::{CacheConfig, HashEmbedder};
use tokenfuse_core::taint::{Labels, ToolUse};

use tokenfuse_core::{DlpMode, Ledger, Microusd, Policy, PriceBook, SemanticCache};

/// The one place a run's taint grows and `taint_raised` is written (invariant
/// 152). A child of this module so it can reach the private adder, and
/// re-exported as `crate::taintraise`.
#[path = "taintraise.rs"]
pub mod taintraise;

/// Per-run history of input sizes (tokens), used by the context-growth loop
/// detector. Bounded so a long-lived run cannot grow it without limit.
type History = Arc<Mutex<HashMap<String, Vec<u64>>>>;

/// Set of run ids an operator has killed (hard stop, any mode).
type Killed = Arc<Mutex<HashSet<String>>>;

/// What the Converse door needs to know about its deployment (docs/29).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConverseSettings {
    /// The `inferenceConfig.maxTokens` written into a request that names none
    /// (`TOKENFUSE_CONVERSE_DEFAULT_MAX_TOKENS`, 4096 unset).
    pub default_max_tokens: u64,
    /// The region the upstream origin names, when it names one: an ARN naming
    /// another region is refused.
    pub upstream_region: Option<String>,
    /// The operator's Amazon Bedrock guardrail, if one is set.
    pub guardrail: Option<Arc<crate::guardrail::Guardrail>>,
    /// The gateway writes `requestMetadata` itself, and a caller's is dropped.
    pub request_metadata: bool,
}

impl Default for ConverseSettings {
    fn default() -> Self {
        ConverseSettings {
            default_max_tokens: 4096,
            upstream_region: None,
            guardrail: None,
            request_metadata: false,
        }
    }
}

/// Cloneable handle to the gateway's shared state (all fields are `Arc`).
#[derive(Clone)]
pub struct AppState {
    /// The budget ledger authority — in-process by default, or a raft-replicated
    /// backend under the `cluster` feature (see [`crate::ledger_backend`]).
    pub ledger: Arc<dyn LedgerBackend>,
    pub prices: Arc<PriceBook>,
    pub policy: Arc<Policy>,
    pub provider: Arc<dyn Provider>,
    /// Identifier of the active policy, echoed in the 402 contract.
    pub policy_id: Arc<str>,
    /// Where settled calls are recorded (Parquet, or a no-op by default).
    pub sink: Arc<dyn EventSink>,
    /// Semantic response cache (Off by default).
    pub cache: Arc<SemanticCache>,
    /// Agent-firewall config (Off by default).
    pub firewall: Arc<FirewallConfig>,
    /// Secret-scanning (DLP) mode (`Block` by default since 2026-08-06; see
    /// `crate::defaults`).
    pub dlp: DlpMode,
    /// Refuse a call that carries no `x-fuse-run-id` instead of passing it
    /// through unmetered (`true` by default since 2026-08-06, invariant 17;
    /// `TOKENFUSE_REQUIRE_RUN_ID=0` turns it off).
    ///
    /// Off, the pass-through is drop-in safe for an evaluation, and the meter
    /// is switched on by the caller: omit the header and a real call reaches
    /// the provider with nothing recorded in the ledger, the trace or the
    /// event stream. That is the wrong trade for a deployment whose whole
    /// claim is that every call is accounted for, which is why it is on by
    /// default: "unmetered" is a 400 rather than a silence.
    pub require_run_id: bool,
    /// The governance profile in effect (CLAUDE.md invariant 136). The
    /// constructor's default is `Observe`: the defaults every test written
    /// before the profile existed was written against. `serve()` sets the
    /// binary's default, `Governed`, with [`AppState::with_profile`].
    pub profile: crate::defaults::Profile,
    /// PII-masking mode: a separate, opt-in extension of the DLP scanner
    /// (email/card/phone, regex-only, see `tokenfuse_core::dlp`'s module
    /// doc). Off by default, and switched independently of `dlp` so an
    /// existing secret-scanning deployment sees no behavior change until an
    /// operator turns this on too.
    pub dlp_pii: DlpMode,
    /// Which documents that no scanner reads go on (`TOKENFUSE_DLP_UNREAD`).
    pub dlp_unread: crate::defaults::DlpUnread,
    /// Whether the text of a file is read (`TOKENFUSE_DLP_FILES`).
    pub dlp_files: bool,
    /// What looks for personal data when the operator has given a file
    /// (`TOKENFUSE_PII_CONFIG`, `crate::piiconfig`). `None` scans as before packs
    /// existed.
    pub pii: Option<Arc<tokenfuse_core::dlp::engine::Scanner>>,
    /// Model router: picks the cheapest model that still meets a task's
    /// required quality tier (Off by default). See `crate::router`.
    pub router: Arc<Router>,
    /// Optional custom WASM policy.
    pub wasm: Option<Arc<dyn WasmEval>>,
    /// Wardryx enforcement hook (a PEP): enforces decisions made by the
    /// Wardryx policy service (a PDP). Off by default. See `crate::wardryx`.
    pub wardryx: Arc<Wardryx>,
    /// Shadow tool-pruning measurement (W2a, invariant 61). Off by default:
    /// no `filter_tools` call, no behaviour change. See `crate::defaults`.
    pub tools_prune: crate::defaults::ToolsPruneMode,
    /// Invariant 176; off unless the operator asked.
    pub tool_result_tokens: crate::defaults::ToolResultTokensMode,
    /// The delegation issuer's keys, or `None` when no issuer is configured.
    ///
    /// `None` is the default and it is not a degraded mode: it means every
    /// chain reaching the PDP is a claim, which is what this gateway sent for
    /// its whole life before 2026-08-26. What changed is that it now SAYS so.
    pub chain_proof: crate::chainproof::ChainProof,
    /// The revocation list this gateway polls, or `None` when it polls none.
    /// See `crate::revocations`.
    pub revocations: crate::revocations::Feed,
    /// The agent-token door (`TOKENFUSE_AGENT_TOKENS`), or `None` when it is
    /// off, which is the default and changes nothing. See `crate::agenttoken`.
    pub agent_tokens: crate::agenttoken::Tokens,
    history: History,
    killed: Killed,
    /// Run taint. Private to this module and its child `taintraise`, so the
    /// only code that can add a label is the code that records it (invariant
    /// 152); every other reader goes through [`AppState::taint`], which hands
    /// out a store whose adder is private too.
    taint: Arc<TaintStore>,
    /// Per-run budgets pushed from the Cloud control plane (override the
    /// client-supplied budget). Empty unless cloud mode is on.
    cloud_budgets: Arc<Mutex<HashMap<String, Microusd>>>,
    /// Per-run committed spend fetched from the Cloud control plane at
    /// startup (invariant 70), consumed exactly once per run: the first time
    /// a run is opened fresh in this process, `take_run_seed` removes its
    /// entry and the caller credits it via `LedgerBackend::seed_spend`.
    /// Empty unless cloud mode is on; never repopulated after startup.
    run_seed: Arc<Mutex<HashMap<String, Microusd>>>,
    /// Runs the retained-reservation replay recreated at startup (W03), whose
    /// budget it left at zero because nothing in the journal carries one. A
    /// declared parent among them is given its Cloud budget on a child's call
    /// exactly as an unopened one is (D1's exception, invariant 49); the entry
    /// is removed the first time anything opens the run with a budget.
    restored_unbudgeted: Arc<Mutex<HashSet<String>>>,
    /// The operator's ceiling on any run budget the CALLER or a default
    /// chose (`TOKENFUSE_MAX_RUN_BUDGET_USD`, invariant 73). `None` (unset)
    /// is the historical behaviour: a run's budget is whatever the caller's
    /// `x-fuse-budget-usd` header, the policy default or the built-in $5
    /// says. A Cloud-managed budget is the operator's own word and is never
    /// clamped by it.
    pub max_run_budget: Option<Microusd>,
    /// Runs whose clamp has already been logged, so the line is once per run
    /// and not once per call. Bounded: past `CLAMP_LOG_CAP` entries the set
    /// is cleared and a run may log once more, which costs a repeated line
    /// and never memory.
    budget_clamp_logged: Arc<Mutex<HashSet<String>>>,
    /// Per-key rate and concurrency limits (`crate::ratelimit`). `None`, the
    /// default, limits nothing.
    pub key_limits: Option<Arc<crate::ratelimit::KeyLimiter>>,
    /// The (run, parent) pairs a delegation chain let roll up, logged once
    /// each (invariant 120). Bounded like `budget_clamp_logged`.
    delegated_parent_logged: Arc<Mutex<HashSet<String>>>,
    /// `rate_limited` on the bus (agent-passport SPEC 6.2): per source, when
    /// it was last written and how many refusals have not been since.
    /// Bounded like `budget_clamp_logged`.
    rate_limited_reported: Arc<Mutex<HashMap<String, (std::time::Instant, u64)>>>,
    /// `price_fallback` on the bus: the models it was written for, once per
    /// model per process. Bounded like `fallback_price_logged`.
    price_fallback_reported: Arc<Mutex<HashSet<String>>>,
    /// The minute the gateway-wide `price_fallback` cap counts in, and how many
    /// were written in it.
    price_fallback_window: Arc<Mutex<(std::time::Instant, u32)>>,
    /// `price_fallback` events not written because the call named no agent
    /// (SPEC 6.1), shown on `GET /v1/price-book`.
    price_fallback_unreported: Arc<std::sync::atomic::AtomicU64>,
    /// Runs whose refused budget raise has been said once (invariant 135). Bounded like
    /// `budget_clamp_logged`.
    budget_raise_logged: Arc<Mutex<HashSet<String>>>,
    /// Model ids the fallback rate has priced and that have been logged, so
    /// the warning is once per model id and not once per call (tokenfuse#305).
    /// Bounded the same way as `budget_clamp_logged`: model ids are
    /// caller-chosen too.
    fallback_price_logged: Arc<Mutex<HashSet<String>>>,
    /// Tool names the firewall has already named as unclassified in the log,
    /// once per process (invariant 96). Bounded inside [`crate::firewall`].
    unclassified_named: Arc<Mutex<crate::firewall::UnclassifiedNames>>,
    /// Where `prices` came from, fixed at startup (invariant 85): the
    /// built-in book's size and what `TOKENFUSE_PRICE_BOOK` replaced or
    /// added. `GET /v1/price-book` reads it. `new` sets the book it is
    /// handed as the whole built-in book; `serve` names the operator's rows
    /// with [`AppState::with_price_book_source`].
    pub price_book_source: Arc<crate::pricebookreport::PriceBookSource>,
    /// Tool descriptions an operator reviewed, by fingerprint
    /// (`TOKENFUSE_DECLARED_TOOL_PINS`, invariant 154). Empty unless `serve`
    /// sets them with [`AppState::with_declared_tool_pins`].
    pub declared_pins: Arc<crate::declaredpins::DeclaredPins>,
    /// The (what, tool, fingerprint) lines invariant 154 has logged (an
    /// acknowledgement, a changed pinned tool, a pin on offer), once per
    /// process. Bounded at [`CLAMP_LOG_CAP`], emptied when full.
    pin_logged: Arc<Mutex<HashSet<PinLogged>>>,
    /// Agent-event NDJSON exporter (agent-passport SPEC.md §6). Disabled
    /// (zero per-request cost) unless `TOKENFUSE_EVENTS_PATH` is set at
    /// startup — see `crate::events`.
    pub events: Arc<EventExporter>,
    /// What to do about an `agent_id` the envelope would reject. `Off` by
    /// default, which is the historical behaviour; see `crate::agentids`.
    pub agent_id_mode: crate::agentids::AgentIdMode,
    /// Who may send calls through this gateway, and the stable `key_id` their
    /// spend is attributed to. Empty (authentication off, `key_id` empty)
    /// unless `TOKENFUSE_CLIENT_KEYS` is set at startup — see
    /// `crate::clientkeys`.
    pub client_keys: Arc<ClientKeys>,
    /// The declarative key<->agent<->unit identity map (docs/20). Disabled
    /// (every call resolves to no unit, no checks) unless
    /// `TOKENFUSE_IDENTITY_MAP` is set at startup - see `crate::identitymap`.
    pub identity: Arc<IdentityMap>,
    /// How a key<->agent mismatch is handled (`TOKENFUSE_IDENTITY_STRICT`):
    /// off = resolution only, warn = response header, enforce = 403. Governs
    /// ONLY the binding check; unit budgets follow `policy.mode` like every
    /// other budget.
    pub identity_strict: StrictMode,
    /// Per-unit monthly budget counters (docs/20). Uncapped units are not
    /// accounted; disabled entirely when the identity map is off.
    pub units: Arc<UnitLedger>,
    /// Run id -> the principal whose metered call first named it (invariant
    /// 120), journaled under `TOKENFUSE_DATA_DIR` when `serve` gives it a
    /// journal. Empty while client keys are not configured. See
    /// `crate::runowners`.
    pub run_owners: Arc<crate::runowners::RunOwners>,
    /// Reservations kept outstanding on purpose because the provider held
    /// the request when the caller left (invariant 50). Process-local;
    /// `GET /v1/runs` shows them per run.
    pub retained: Arc<crate::settle::Retained>,
    /// Since-startup, in-process counters for client-key activity
    /// (docs/22-key-lifecycle.md): per-key calls/mismatches and an
    /// aggregate unauthorized-attempt count. Always present - it is a plain
    /// in-memory tally with no persistence and no env toggle, harmless
    /// whether or not client keys/identity are configured. See
    /// `crate::keystats`/`crate::keysreport`.
    pub keystats: Arc<KeyStats>,
    /// Which refusals for a missing or unknown client key go on the bus, so a
    /// scan is seen without flooding it (invariant 105, `crate::refusedkeys`).
    pub refused_keys: Arc<crate::refusedkeys::RefusedKeys>,
    /// What `/v1/runs`, `/v1/runs/{id}/kill`, `/v1/keys`, `/v1/policy-plane`
    /// and `/v1/agent-ids` require of a caller (`crate::adminkeys`). Defaults
    /// to [`AdminGate::Open`], the behaviour every existing deployment and
    /// test already gets; `main.rs` sets it from `TOKENFUSE_ADMIN_KEYS`, the
    /// bind address and `TOKENFUSE_ALLOW_OPEN_OBS`.
    pub admin_gate: AdminGate,
    /// The address the listener is bound to. With client keys off and this not
    /// loopback, anyone who can reach the port spends through the gateway, and
    /// `/healthz?detail=1` says so (invariant 119). The default bind until
    /// `main.rs` sets it from `TOKENFUSE_ADDR`.
    pub bind_addr: String,
    /// D8: the closure route's secret and books, `None` (route off) unless
    /// `TOKENFUSE_CLOSURE_SECRET` is set (`crate::closure`).
    pub closure: Option<Arc<crate::closure::ClosureDoor>>,
    /// Which front door this process serves, from `TOKENFUSE_WIRE` or inferred
    /// from the upstream URL. The other door refuses rather than forwarding a
    /// body the upstream cannot read.
    pub wire: crate::wire::Wire,
    /// What the Converse door needs to know about its deployment (docs/29): the
    /// `maxTokens` it writes into a request that names none, and the region of
    /// the upstream an ARN's region must match. Unused on the other wires.
    pub converse: ConverseSettings,
    /// Whether this process has read the control plane's money state (run
    /// spend, unit month, Cloud budgets and kills; invariant 103). Open unless
    /// `serve` configured a control plane that has not answered the seed yet.
    pub seed: Arc<crate::seedgate::SeedGate>,
    /// Runs the retained-reservation replay recreated while the seed was still
    /// missing, with the generation each came back at, so the seed can be
    /// credited to them when it lands (`cloudsink::spawn_seed_retry`).
    replayed_unseeded: Arc<Mutex<Vec<(String, u64)>>>,
}

/// The most `price_fallback` events one gateway writes in a minute.
pub const PRICE_FALLBACK_EVENTS_PER_MINUTE: u32 = 60;

/// What [`AppState::note_price_fallback_event`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackEvent {
    /// Write the event; the model is now marked.
    Write,
    /// This process already wrote one for the model.
    AlreadyWritten,
    /// The gateway-wide cap for this minute is spent: count, do not write.
    OverCap,
}

/// How many runs the once-per-run clamp log remembers before it starts over.
/// Run ids are caller-chosen, so the set cannot be allowed to grow with them.
pub const CLAMP_LOG_CAP: usize = 8192;

/// One invariant 154 log line remembered: what was logged, the tool, the
/// fingerprint.
type PinLogged = (&'static str, String, String);

/// The one label no review can take off a run.
///
/// docs/07 B.9 locks anti-exfiltration on in enforce mode. Clearing `secrets`
/// would make that rule unreachable for the run, which is disabling it by
/// another door, and a door is what somebody eventually finds.
pub const UNCLEARABLE: &str = "secrets";

/// The run-taint store, held apart from [`AppState`] so more than one door can
/// judge against one state.
///
/// It exists because the MCP broker is a second enforcement point (docs/07 B.7
/// level 3) with its own state and no `AppState`, and two doors keeping two
/// taint maps would be two answers about one run: an operator reading a refusal
/// at one and a permission at the other has no way to tell which was right.
#[derive(Debug, Default)]
pub struct TaintStore {
    labels: Mutex<HashMap<String, Labels>>,
    /// Labels a human has let go of, per run, and not yet re-acquired
    /// (docs/07 B.4 gate 1). See [`TaintStore::clear`].
    cleared: Mutex<HashMap<String, Labels>>,
    /// Child run -> the parent it declared, for docs/07 B.3 P3. Separate from
    /// the ledger's budget hierarchy: that one is about money and is opened
    /// once per run, this is consulted on every request and must survive a
    /// caller declaring a parent it never opened.
    parents: Mutex<HashMap<String, String>>,
    /// Per run: the tool blocks this gateway has carried, and which of them a
    /// human has signed for. See [`BlockLedger`] and [`TaintStore::split_history`].
    blocks: Mutex<HashMap<String, BlockLedger>>,
}

/// How many tool blocks are tracked per run.
///
/// The set has to survive across requests, because a clearance and the turn it
/// releases are different HTTP calls, and it must not grow without limit: a
/// conversation can carry hundreds of blocks and a run can live for hours.
///
/// The arithmetic, so the number is a decision rather than a round figure. An
/// id is about 30 bytes (`toolu_01A09q9rDvhhBmiSMDCLwuTs`), held twice at the
/// worst (once in arrival order, once in the reviewed set), so a run sitting at
/// this cap with everything reviewed costs on the order of 28 KB. A run with
/// three tool calls costs three ids. 256 covers a long agent conversation
/// without covering a full 200k-token context window, which at roughly 500
/// tokens per call-and-result pair would be nearer 400.
///
/// **Overflow is fail-closed and it is not silent.** The oldest ids are
/// dropped, so the blocks they named read as unreviewed again and their labels
/// return on the next turn. That is the noisy direction rather than the unsafe
/// one, and [`crate::declassify`] reports how many blocks a clearance actually
/// covered so a half-covered conversation says so instead of looking like a
/// broken feature.
pub const MAX_TRACKED_BLOCKS: usize = 256;

/// One run's tool blocks: everything seen, and the subset a human signed for.
///
/// `order` doubles as the membership test. A separate `HashSet` would make
/// `note` O(1) instead of O(cap), and it would also hold a third copy of every
/// id; `note` runs once per request over the blocks that request carried, and
/// a few thousand short string comparisons is not what costs anything on this
/// path.
#[derive(Debug, Default)]
struct BlockLedger {
    /// Every block id this gateway has seen on the run, oldest first.
    order: std::collections::VecDeque<String>,
    /// The subset a human signed for. Always a subset of `order`: an id that
    /// falls out of the window takes its review with it.
    reviewed: HashSet<String>,
}

impl BlockLedger {
    fn note(&mut self, id: &str) {
        if self.order.iter().any(|k| k == id) {
            return;
        }
        self.order.push_back(id.to_string());
        while self.order.len() > MAX_TRACKED_BLOCKS {
            if let Some(old) = self.order.pop_front() {
                self.reviewed.remove(&old);
            }
        }
    }
}

/// A request's tool history, split by whether a human has signed for the block
/// that carried each name.
///
/// Names rather than blocks on both sides, because a label belongs to a tool
/// and [`tokenfuse_core::taint::labels_for_tools`] is what turns one into the
/// other. A name carried by BOTH a reviewed and an unreviewed block lands in
/// `unreviewed` and is absent from `reviewed_only`: a fresh page is a fresh
/// page, whichever earlier page was signed for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HistorySplit {
    /// Tools whose blocks nobody has signed for. These still supply labels.
    pub unreviewed: Vec<String>,
    /// Tools every one of whose blocks a human signed for. These supply
    /// nothing: re-supplying them is what spent the clearance.
    pub reviewed_only: Vec<String>,
}

impl TaintStore {
    /// Record which run a child declared as its parent.
    ///
    /// Last write wins, deliberately: the value comes off a request header, so
    /// a caller that changes its mind mid-run has told us something different,
    /// and refusing the second value would mean holding a claim against a
    /// caller that can already say anything. It cannot LOSE taint either way,
    /// because [`inherited`](Self::inherited) only ever adds and a run's own
    /// set is monotonic.
    pub fn note_parent(&self, run_id: &str, parent: &str) {
        if run_id.is_empty() || parent.is_empty() || run_id == parent {
            return;
        }
        self.parents
            .lock()
            .unwrap()
            .insert(run_id.to_string(), parent.to_string());
    }

    /// The runs above `run_id`, nearest first, as the parent map holds them,
    /// cycle-safe, and whether the walk stopped at the depth cap with a run
    /// still unwalked. The cap is the ledger's own (64), so the check and the
    /// roll-up cover the same runs; a caller must treat a cut-off walk as a
    /// refusal, never as "nothing foreign above".
    pub fn ancestors(&self, run_id: &str) -> (Vec<String>, bool) {
        const MAX_DEPTH: usize = 64;
        let parents = self.parents.lock().unwrap();
        let mut out = Vec::new();
        let mut seen: std::collections::HashSet<String> =
            std::collections::HashSet::from([run_id.to_string()]);
        let mut cursor = parents.get(run_id).cloned();
        while let Some(id) = cursor {
            if out.len() >= MAX_DEPTH {
                return (out, true);
            }
            if !seen.insert(id.clone()) {
                break;
            }
            cursor = parents.get(&id).cloned();
            out.push(id);
        }
        (out, false)
    }

    /// Every label this run's ancestors carry (docs/07 B.3 P3).
    ///
    /// Walked on each request rather than seeded once when the child opens, so
    /// a parent that becomes untrusted AFTER its child started is picked up on
    /// the child's next call. Seeding once would have made "spawn the child
    /// first" the same bypass in a different order.
    ///
    /// The chain comes off a request header, so its shape is the caller's to
    /// choose and a cycle is one line of curl. The visited set and the depth
    /// cap are not defensive programming: without them this spins inside a
    /// lock held on the request path, which takes down the gateway rather than
    /// the run.
    pub fn inherited(&self, run_id: &str) -> Labels {
        const MAX_DEPTH: usize = 32;
        let parents = self.parents.lock().unwrap();
        let labels = self.labels.lock().unwrap();
        let mut out = Labels::new();
        let mut seen: std::collections::HashSet<String> =
            std::collections::HashSet::from([run_id.to_string()]);
        let mut cursor = parents.get(run_id).cloned();
        let mut depth = 0;
        while let Some(id) = cursor {
            if depth >= MAX_DEPTH || !seen.insert(id.clone()) {
                break;
            }
            depth += 1;
            if let Some(l) = labels.get(&id) {
                out.extend(l.iter().cloned());
            }
            cursor = parents.get(&id).cloned();
        }
        out
    }

    /// Record the tool blocks this request carried, so a clearance arriving
    /// afterwards can say which ones were on the screen somebody read.
    ///
    /// Append-only across requests, within [`MAX_TRACKED_BLOCKS`]. A client
    /// that trims its context therefore does not lose the clearance it was
    /// given for the blocks it dropped, which it would if this were replaced
    /// per request.
    pub fn note_blocks(&self, run_id: &str, blocks: &[ToolUse]) {
        if run_id.is_empty() || blocks.is_empty() {
            return;
        }
        let mut map = self.blocks.lock().unwrap();
        let entry = map.entry(run_id.to_string()).or_default();
        for b in blocks {
            if let Some(id) = &b.id {
                entry.note(id);
            }
        }
    }

    /// Split a request's tool history by whether a human signed for the block.
    ///
    /// This is docs/07 B.4 gate 1 doing the thing it claimed to do. Taint is
    /// re-derived from the whole `messages[]` array on every request, and an
    /// agent loop resends the whole conversation, so before this a clearance
    /// was spent by the next turn of the SAME conversation and the valve
    /// released nothing.
    ///
    /// **A block with no id is unreviewed.** Falling back the other way would
    /// mean a caller could put a block past a clearance by omitting one field,
    /// which is a bypass; falling back this way costs an operator whose
    /// producer sends no ids a valve that still spends on every turn, which is
    /// exactly where they were before.
    pub fn split_history(&self, run_id: &str, blocks: &[ToolUse]) -> HistorySplit {
        let mut split = HistorySplit::default();
        if blocks.is_empty() {
            return split;
        }
        let map = self.blocks.lock().unwrap();
        let reviewed = map.get(run_id).map(|l| &l.reviewed);
        for b in blocks {
            let signed = match (&b.id, reviewed) {
                (Some(id), Some(set)) => set.contains(id),
                _ => false,
            };
            if signed {
                split.reviewed_only.push(b.name.clone());
            } else {
                split.unreviewed.push(b.name.clone());
            }
        }
        split
            .reviewed_only
            .retain(|n| !split.unreviewed.contains(n));
        split.reviewed_only.dedup();
        split
    }

    /// Sign for tool blocks on a run, on behalf of the human who read them.
    ///
    /// An empty `ids` is the INFERENCE: everything this gateway has seen on the
    /// run. That is the friendly form and the accurate one. What an operator is
    /// looking at when they clear a run is the refusal, which carries the rule,
    /// the labels and the tool but not the conversation, and this gateway does
    /// not store conversations for a console to fetch. Requiring ids would push
    /// the decision about what a human read onto the agent framework, which is
    /// the party this endpoint exists to overrule.
    ///
    /// A non-empty `ids` is honoured, and any id this run never carried refuses
    /// the WHOLE list: it is either a mistake or an attempt to sign for a block
    /// that has not arrived yet, and a forward-dated review is the permanent
    /// exemption this valve must not hand out. Returns `Err` with those ids.
    pub fn mark_reviewed(&self, run_id: &str, ids: &[String]) -> Result<usize, Vec<String>> {
        let mut map = self.blocks.lock().unwrap();
        let Some(entry) = map.get_mut(run_id) else {
            // Nothing seen: no ids to sign for, and any named id is unknown.
            return if ids.is_empty() {
                Ok(0)
            } else {
                Err(ids.to_vec())
            };
        };
        if ids.is_empty() {
            entry.reviewed = entry.order.iter().cloned().collect();
            return Ok(entry.reviewed.len());
        }
        // Checked in full before anything is written: a partly-applied review
        // is a state nobody asked for and nobody can read back.
        let unknown: Vec<String> = ids
            .iter()
            .filter(|id| !entry.order.iter().any(|k| k == *id))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            return Err(unknown);
        }
        for id in ids {
            entry.reviewed.insert(id.clone());
        }
        Ok(ids.len())
    }

    /// Let a human's review take a label off a run (docs/07 B.4 gate 1).
    ///
    /// Returns what was actually let go. `secrets` is never among it: docs/07
    /// B.9 locks anti-exfiltration on in enforce mode, and clearing that label
    /// would make the rule unreachable for a run, which is disabling it by
    /// another door.
    ///
    /// **A clearance is spent by the next arrival of that label from a block
    /// nobody signed for.** The human reviewed what was THERE, not what comes
    /// next, and a clearance that survived the next arrival would mean one
    /// review buys an agent a permanent exemption, which is worse than having
    /// no valve at all. See [`accumulate`](Self::accumulate), which is where it
    /// is spent, and [`split_history`](Self::split_history), which decides
    /// which arrivals count.
    ///
    /// "Arrival" used to mean the label appearing anywhere in the request, and
    /// that made the valve useless: an agent loop resends the whole
    /// conversation on every turn, so the very block a human had just reviewed
    /// re-supplied its label and spent the clearance before the run's next
    /// action was judged. A review is now about blocks, so the same block
    /// arriving again is not an arrival.
    pub fn clear(&self, run_id: &str, labels: &[String]) -> (Vec<String>, Vec<String>) {
        let mut refused = Vec::new();
        let mut cleared = Vec::new();
        let mut own = self.labels.lock().unwrap();
        let mut gone = self.cleared.lock().unwrap();
        let entry = gone.entry(run_id.to_string()).or_default();
        for l in labels {
            if l == UNCLEARABLE {
                refused.push(l.clone());
                continue;
            }
            entry.insert(l.clone());
            if let Some(set) = own.get_mut(run_id) {
                set.remove(l);
            }
            cleared.push(l.clone());
        }
        cleared.sort();
        refused.sort();
        (cleared, refused)
    }

    /// Labels this run is judged against that a clearance is NOT hiding,
    /// because they are still arriving from an ancestor.
    ///
    /// Reported back to whoever cleared, so a half-done job says so instead of
    /// looking like a broken feature: clear a child while its parent is dirty
    /// and the label returns on the child's very next call, correctly, because
    /// the parent is still dirty and the child is still downstream of it.
    pub fn still_inherited(&self, run_id: &str, labels: &[String]) -> Vec<String> {
        let inherited = self.inherited(run_id);
        let mut out: Vec<String> = labels
            .iter()
            .filter(|l| inherited.contains(*l))
            .cloned()
            .collect();
        out.sort();
        out
    }

    /// Merge `new_labels` into a run's set and report what changed.
    ///
    /// Returns the delta as well as the total because a caller has to be able
    /// to tell a run that just became untrusted from one that has been
    /// untrusted for thirty turns. Before 2026-08-26 this returned only the
    /// total, which is why the acquisition could not be recorded: by the time
    /// the set was in hand there was no way left to know which of it was new.
    ///
    /// Private: only this module and [`taintraise`], its child, may add a label,
    /// so an addition cannot skip its `taint_raised` (invariant 152).
    fn accumulate(&self, run_id: &str, new_labels: Labels) -> TaintDelta {
        // Spending a clearance, and it happens HERE rather than in `clear`
        // because "the next arrival" is an arrival, and this is the only place
        // one happens. A label supplied again by a tool, a header or an
        // ancestor takes its clearance with it.
        if !new_labels.is_empty() {
            let mut gone = self.cleared.lock().unwrap();
            if let Some(set) = gone.get_mut(run_id) {
                for l in &new_labels {
                    set.remove(l);
                }
            }
        }
        let mut map = self.labels.lock().unwrap();
        let entry = map.entry(run_id.to_string()).or_default();
        let added: Labels = new_labels.difference(entry).cloned().collect();
        entry.extend(new_labels);
        TaintDelta {
            added,
            carrying: entry.clone(),
        }
    }

    /// The labels a run itself carries, ancestors and clearances aside. A read:
    /// nothing is added and no clearance is spent.
    pub fn carried(&self, run_id: &str) -> Labels {
        self.labels
            .lock()
            .unwrap()
            .get(run_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Everything a run is judged against: its own labels plus its ancestors',
    /// minus anything a human has let go of and that has not arrived again.
    pub fn effective(&self, run_id: &str) -> Labels {
        let mut out = self.carried(run_id);
        out.extend(self.inherited(run_id));
        if let Some(gone) = self.cleared.lock().unwrap().get(run_id) {
            out.retain(|l| !gone.contains(l));
        }
        out
    }

    /// What a run is judged against right now, for a caller that is not also
    /// accumulating. Same answer as [`effective`](Self::effective).
    pub fn judged_against(&self, run_id: &str) -> Labels {
        self.effective(run_id)
    }
}

/// What one [`TaintStore::accumulate`] call did: the labels this run did
/// not already carry, and everything it carries now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintDelta {
    /// New to this run. Empty on every call after the first that supplied a
    /// given label, because taint is monotonic.
    pub added: Labels,
    /// The full set after the merge.
    pub carrying: Labels,
}

impl AppState {
    pub fn new(
        ledger: Arc<Ledger>,
        prices: Arc<PriceBook>,
        policy: Arc<Policy>,
        provider: Arc<dyn Provider>,
        policy_id: impl Into<Arc<str>>,
    ) -> Self {
        let built_in_rows = prices.entries().len();
        AppState {
            // No delegation issuer until `main` configures one, so every chain
            // is a claim and every existing deployment is unchanged.
            chain_proof: None,
            // No poller until `serve` configures one, so nothing is refused.
            revocations: None,
            // The agent-token door is off until `serve` turns it on.
            agent_tokens: None,
            // Wrap the in-process ledger as the default backend. `with_ledger`
            // swaps in a raft-replicated backend for HA (cluster feature).
            ledger: Arc::new(LocalLedger(ledger)),
            prices,
            policy,
            provider,
            policy_id: policy_id.into(),
            sink: Arc::new(NullSink),
            cache: Arc::new(SemanticCache::new(
                Box::new(HashEmbedder::default()),
                CacheConfig::default(), // Off
            )),
            firewall: Arc::new(FirewallConfig::disabled()),
            // On, since 2026-08-06. See `crate::defaults` for the finding that
            // moved both of these: a guarantee that is off until somebody sets
            // a variable protects the deployments that already knew, which are
            // the ones that needed it least.
            dlp: DlpMode::Block,
            require_run_id: true,
            profile: crate::defaults::Profile::Observe,
            dlp_pii: DlpMode::Off,
            dlp_unread: Default::default(),
            dlp_files: true,
            pii: None,
            router: Arc::new(Router::disabled()),
            wasm: None,
            wardryx: Arc::new(Wardryx::disabled()),
            tools_prune: crate::defaults::ToolsPruneMode::Off,
            tool_result_tokens: Default::default(),
            history: Arc::new(Mutex::new(HashMap::new())),
            killed: Arc::new(Mutex::new(HashSet::new())),
            taint: Arc::new(TaintStore::default()),
            cloud_budgets: Arc::new(Mutex::new(HashMap::new())),
            run_seed: Arc::new(Mutex::new(HashMap::new())),
            restored_unbudgeted: Arc::new(Mutex::new(HashSet::new())),
            max_run_budget: None,
            budget_clamp_logged: Arc::new(Mutex::new(HashSet::new())),
            key_limits: None,
            delegated_parent_logged: Arc::new(Mutex::new(HashSet::new())),
            rate_limited_reported: Arc::new(Mutex::new(HashMap::new())),
            price_fallback_reported: Arc::new(Mutex::new(HashSet::new())),
            price_fallback_window: Arc::new(Mutex::new((std::time::Instant::now(), 0))),
            price_fallback_unreported: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            budget_raise_logged: Arc::new(Mutex::new(HashSet::new())),
            fallback_price_logged: Arc::new(Mutex::new(HashSet::new())),
            unclassified_named: Arc::new(Mutex::new(Default::default())),
            price_book_source: Arc::new(crate::pricebookreport::PriceBookSource {
                built_in_rows,
                operator: None,
            }),
            declared_pins: Arc::new(crate::declaredpins::DeclaredPins::none()),
            pin_logged: Arc::new(Mutex::new(HashSet::new())),
            events: Arc::new(EventExporter::disabled()),
            agent_id_mode: crate::agentids::AgentIdMode::default(),
            client_keys: Arc::new(ClientKeys::default()),
            identity: Arc::new(IdentityMap::default()),
            identity_strict: StrictMode::Off,
            units: Arc::new(UnitLedger::default()),
            run_owners: Arc::new(crate::runowners::RunOwners::default()),
            retained: Arc::new(crate::settle::Retained::default()),
            keystats: Arc::new(KeyStats::default()),
            refused_keys: Arc::new(crate::refusedkeys::RefusedKeys::default()),
            admin_gate: AdminGate::default(),
            bind_addr: "127.0.0.1:4100".to_string(),
            closure: None,
            // Every deployment that predates this field is Anthropic-only, so
            // that is the default until `main.rs` (or a test) sets otherwise.
            wire: crate::wire::Wire::Anthropic,
            converse: ConverseSettings::default(),
            // No control plane until `serve` configures one, so nothing waits.
            seed: Arc::new(crate::seedgate::SeedGate::open()),
            replayed_unseeded: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Say whether the control plane's money state has been read (invariant
    /// 102). Chainable; `serve` passes a closed gate when its startup seed did
    /// not complete.
    pub fn with_seed_gate(mut self, gate: Arc<crate::seedgate::SeedGate>) -> Self {
        self.seed = gate;
        self
    }

    /// Remember runs the startup replay recreated before the seed landed, so a
    /// late seed is credited to them (`credit_late_seed`).
    pub fn note_replayed_unseeded(&self, runs: impl IntoIterator<Item = (String, u64)>) {
        self.replayed_unseeded.lock().unwrap().extend(runs);
    }

    /// Credit a seed that landed after the startup replay to every run that
    /// replay recreated, at the generation it came back at. The runs a request
    /// opens later take theirs on first open, as at an ordinary startup.
    /// Returns how many were credited.
    pub async fn credit_late_seed(&self) -> usize {
        let runs = std::mem::take(&mut *self.replayed_unseeded.lock().unwrap());
        let mut credited = 0;
        for (run, generation) in runs {
            if let Some(seed) = self.take_run_seed(&run) {
                if self.ledger.seed_spend(&run, seed, generation).await {
                    credited += 1;
                }
            }
        }
        credited
    }

    /// Require a client credential on metered calls, resolving it to a stable
    /// `key_id`. Chainable. Not set means authentication stays off, which is
    /// what every existing deployment gets on upgrade.
    pub fn with_client_keys(mut self, keys: Arc<ClientKeys>) -> Self {
        self.client_keys = keys;
        self
    }

    /// Wire the identity map, its strict mode, and the per-unit monthly
    /// ledger (docs/20). Chainable. Not set means identity stays off, which
    /// is what every existing deployment gets on upgrade.
    pub fn with_identity(
        mut self,
        map: Arc<IdentityMap>,
        strict: StrictMode,
        units: Arc<UnitLedger>,
    ) -> Self {
        self.identity = map;
        self.identity_strict = strict;
        self.units = units;
        self
    }

    /// Replace the Cloud-managed budget overrides (run id → µUSD). Called by the
    /// budget poller when cloud mode is on.
    pub fn set_cloud_budgets(&self, budgets: HashMap<String, Microusd>) {
        *self.cloud_budgets.lock().unwrap() = budgets;
    }

    /// The Cloud-managed budget for a run, if one has been set.
    pub fn cloud_budget(&self, run_id: &str) -> Option<Microusd> {
        self.cloud_budgets.lock().unwrap().get(run_id).copied()
    }

    /// Set the operator's ceiling on a caller-chosen run budget (invariant
    /// 73). Chainable. `None` leaves every budget as the caller declared it.
    pub fn with_max_run_budget(mut self, ceiling: Option<Microusd>) -> Self {
        self.max_run_budget = ceiling;
        self
    }

    /// Name where the price book came from (invariant 85). Chainable.
    pub fn with_price_book_source(
        mut self,
        source: crate::pricebookreport::PriceBookSource,
    ) -> Self {
        self.price_book_source = Arc::new(source);
        self
    }

    /// The operator's reviewed tool pins (invariant 154).
    pub fn with_declared_tool_pins(mut self, pins: crate::declaredpins::DeclaredPins) -> Self {
        self.declared_pins = Arc::new(pins);
        self
    }

    /// Whether this (what, tool, fingerprint) line is new to the log,
    /// remembering it. `what` is `acknowledged`, `changed` or `offered`.
    /// Bounded: the set starts over past `CLAMP_LOG_CAP`.
    pub fn note_pin_logged(&self, what: &'static str, tool: &str, fingerprint: &str) -> bool {
        let Ok(mut seen) = self.pin_logged.lock() else {
            return false;
        };
        if seen.len() >= CLAMP_LOG_CAP {
            seen.clear();
        }
        seen.insert((what, tool.to_string(), fingerprint.to_string()))
    }

    /// The model ids the fallback rate has priced since this process started
    /// (or since the set was last emptied at `CLAMP_LOG_CAP`), unsorted.
    pub fn fallback_models_seen(&self) -> Vec<String> {
        self.fallback_price_logged
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .collect()
    }

    /// Record that the fallback rate priced `model` and say whether this is
    /// the first time this process has noted it, so the caller warns once per
    /// model id rather than once per call.
    pub fn note_fallback_price(&self, model: &str) -> bool {
        let mut seen = self.fallback_price_logged.lock().unwrap();
        if seen.len() >= CLAMP_LOG_CAP && !seen.contains(model) {
            seen.clear();
        }
        seen.insert(model.to_string())
    }

    /// Note one `rate_limited` refusal from `source` at `now`. `Some(n)` when an
    /// event is due (the first for this source, or the first a minute after
    /// the last one written), `n` being the refusals not written since; `None`
    /// when this one is only counted.
    pub fn note_rate_limited(&self, source: &str, now: std::time::Instant) -> Option<u64> {
        let mut seen = self.rate_limited_reported.lock().unwrap();
        if seen.len() >= CLAMP_LOG_CAP && !seen.contains_key(source) {
            seen.clear();
        }
        match seen.get_mut(source) {
            Some((at, unreported))
                if now.duration_since(*at) < std::time::Duration::from_secs(60) =>
            {
                *unreported = unreported.saturating_add(1);
                None
            }
            Some((at, unreported)) => {
                let n = *unreported;
                *at = now;
                *unreported = 0;
                Some(n)
            }
            None => {
                seen.insert(source.to_string(), (now, 0));
                Some(0)
            }
        }
    }

    /// Whether `price_fallback` is to be written for `model` at `now`: once
    /// per model per process, and at most [`PRICE_FALLBACK_EVENTS_PER_MINUTE`]
    /// for the whole gateway, because model ids are the caller's to choose. A
    /// model over the cap is not marked, so a later call can still report it.
    pub fn note_price_fallback_event(&self, model: &str, now: std::time::Instant) -> FallbackEvent {
        let mut seen = self.price_fallback_reported.lock().unwrap();
        if seen.contains(model) {
            return FallbackEvent::AlreadyWritten;
        }
        let mut window = self.price_fallback_window.lock().unwrap();
        if now.duration_since(window.0) >= std::time::Duration::from_secs(60) {
            *window = (now, 0);
        }
        if window.1 >= PRICE_FALLBACK_EVENTS_PER_MINUTE {
            return FallbackEvent::OverCap;
        }
        window.1 += 1;
        if seen.len() >= CLAMP_LOG_CAP {
            seen.clear();
        }
        seen.insert(model.to_string());
        FallbackEvent::Write
    }

    /// Count one `price_fallback` not written because the call named no agent.
    pub fn note_price_fallback_unreported(&self) {
        self.price_fallback_unreported
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// How many `price_fallback` events were not written for want of an agent.
    pub fn price_fallback_unreported(&self) -> u64 {
        self.price_fallback_unreported
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Record that `run_id` rolled up into `parent` through a delegation chain
    /// (invariant 120) and say whether this is the first time this process has
    /// noted the pair, so the caller logs once per run and parent.
    pub fn note_delegated_parent(&self, run_id: &str, parent: &str) -> bool {
        let mut seen = self.delegated_parent_logged.lock().unwrap();
        let key = format!("{run_id}\n{parent}");
        if seen.len() >= CLAMP_LOG_CAP && !seen.contains(&key) {
            seen.clear();
        }
        seen.insert(key)
    }

    /// Record that `run_id`'s budget was clamped to the ceiling and say
    /// whether this is the first time this process has noted it, so the
    /// caller logs once per run rather than once per call.
    pub fn note_budget_clamp(&self, run_id: &str) -> bool {
        let mut seen = self.budget_clamp_logged.lock().unwrap();
        if seen.len() >= CLAMP_LOG_CAP && !seen.contains(run_id) {
            seen.clear();
        }
        seen.insert(run_id.to_string())
    }

    /// Record that `run_id` refused a caller's raise of its open budget and say
    /// whether this is the first time this process has noted it (invariant 135).
    /// The caller logs once per run, as for the ceiling clamp.
    pub fn note_budget_raise_refused(&self, run_id: &str) -> bool {
        let mut seen = self.budget_raise_logged.lock().unwrap();
        if seen.len() >= CLAMP_LOG_CAP && !seen.contains(run_id) {
            seen.clear();
        }
        seen.insert(run_id.to_string())
    }

    /// Name, once per process, each of `names` the firewall leaves unclassified
    /// (invariant 96). Called wherever the taint labels of a tool list are
    /// derived, so a tool is named at the first place the gateway judges it.
    pub fn name_unclassified(&self, names: &[String]) {
        crate::firewall::name_unclassified(&self.firewall, &self.unclassified_named, names);
    }

    /// Replace the full pending run-seed map (the startup seed, invariant
    /// 70). Called before the listener binds, or, when the control plane was
    /// not up yet, by the retry that opens the seed gate (invariant 103); in
    /// enforce no run has been opened in between, since the closed gate
    /// refuses every call a budget governs before `open_run`.
    pub fn set_run_seed(&self, seed: HashMap<String, Microusd>) {
        *self.run_seed.lock().unwrap() = seed;
    }

    /// Take (and remove) the pending seed for a run, if one exists. Removing
    /// on read is what makes the seed apply at most once: a second caller
    /// for the same run_id, whether racing the first or arriving later,
    /// finds nothing left to apply.
    pub fn take_run_seed(&self, run_id: &str) -> Option<Microusd> {
        self.run_seed.lock().unwrap().remove(run_id)
    }

    /// Note runs the startup replay recreated with no budget (W03).
    pub fn note_restored_unbudgeted(&self, runs: impl IntoIterator<Item = String>) {
        self.restored_unbudgeted.lock().unwrap().extend(runs);
    }

    /// Whether `run_id` was recreated by the replay and has not been opened
    /// with a budget since.
    pub fn is_restored_unbudgeted(&self, run_id: &str) -> bool {
        self.restored_unbudgeted.lock().unwrap().contains(run_id)
    }

    /// The run has been opened with a budget; it is no longer awaiting one.
    pub fn clear_restored_unbudgeted(&self, run_id: &str) {
        self.restored_unbudgeted.lock().unwrap().remove(run_id);
    }

    /// Replace the ledger backend (e.g. a raft-replicated one). Chainable.
    pub fn with_ledger(mut self, ledger: Arc<dyn LedgerBackend>) -> Self {
        self.ledger = ledger;
        self
    }

    /// Replace the run-owner map, to give it a journal and the owners replayed
    /// from it (invariant 120). Chainable; before serving.
    pub fn with_run_owners(mut self, owners: Arc<crate::runowners::RunOwners>) -> Self {
        self.run_owners = owners;
        self
    }

    /// Replace the retained-reservation registry, to give it a journal (W03). Chainable;
    /// before serving, since every guard clones the registry it finds here.
    pub fn with_retained(mut self, retained: Arc<crate::settle::Retained>) -> Self {
        self.retained = retained;
        self
    }

    /// Set the DLP (secret-scanning) mode. Chainable.
    pub fn with_dlp(mut self, dlp: DlpMode) -> Self {
        self.dlp = dlp;
        self
    }

    /// Refuse calls that would not be metered. Chainable.
    ///
    /// On by default since 2026-08-06. `with_require_run_id(false)` restores
    /// the historical drop-in pass-through, where a missing `x-fuse-run-id`
    /// means the call reaches the provider and leaves no trace in any ledger,
    /// trace or event stream. That is a real thing to want in front of an
    /// existing client, and it is now a thing an operator says rather than a
    /// thing that happens.
    pub fn with_require_run_id(mut self, require: bool) -> Self {
        self.require_run_id = require;
        self
    }

    /// Set the governance profile (CLAUDE.md invariant 136). Chainable. The
    /// budget, firewall, policy-hook and admin defaults are decided where they
    /// are built, from the same profile; this carries it to the handlers that
    /// read it at request time (declassification, the health detail).
    pub fn with_profile(mut self, profile: crate::defaults::Profile) -> Self {
        self.profile = profile;
        self
    }

    /// Set the PII-masking mode. Chainable. Independent of `with_dlp`: not
    /// set means PII scanning stays off, which is what every existing
    /// deployment gets on upgrade.
    pub fn with_dlp_pii(mut self, dlp_pii: DlpMode) -> Self {
        self.dlp_pii = dlp_pii;
        self
    }

    /// Set which documents that no scanner reads go on. Chainable.
    pub fn with_dlp_unread(mut self, dlp_unread: crate::defaults::DlpUnread) -> Self {
        self.dlp_unread = dlp_unread;
        self
    }

    /// Set whether the text of a file is read. Chainable.
    pub fn with_dlp_files(mut self, reads: bool) -> Self {
        self.dlp_files = reads;
        self
    }

    /// Who looks for personal data in a prompt.
    pub fn people(&self) -> tokenfuse_core::dlp::People<'_> {
        crate::piiconfig::people(self.dlp_pii, &self.pii)
    }

    /// [`Self::people`] for a judge that only refuses: nobody unless PII is a reason to.
    pub fn people_that_stop(&self) -> tokenfuse_core::dlp::People<'_> {
        match self.dlp_pii {
            DlpMode::Block => self.people(),
            _ => tokenfuse_core::dlp::People::Nobody,
        }
    }

    /// Set what looks for personal data ([`crate::piiconfig::from_env`]).
    /// Chainable. It runs only where the PII mode is on.
    pub fn with_pii(mut self, pii: Option<Arc<tokenfuse_core::dlp::engine::Scanner>>) -> Self {
        self.pii = pii;
        self
    }

    /// Attach a custom WASM policy. Chainable.
    pub fn with_wasm(mut self, wasm: Arc<dyn WasmEval>) -> Self {
        self.wasm = Some(wasm);
        self
    }

    /// Attach an agent-firewall config. Chainable.
    pub fn with_firewall(mut self, firewall: Arc<FirewallConfig>) -> Self {
        self.firewall = firewall;
        self
    }

    /// Attach a model router. Chainable.
    pub fn with_router(mut self, router: Arc<Router>) -> Self {
        self.router = router;
        self
    }

    /// Attach the Wardryx enforcement hook. Chainable.
    pub fn with_wardryx(mut self, wardryx: Arc<Wardryx>) -> Self {
        self.wardryx = wardryx;
        self
    }

    /// Set whether a call's tool results are estimated (invariant 176).
    pub fn with_tool_result_tokens(mut self, mode: crate::defaults::ToolResultTokensMode) -> Self {
        self.tool_result_tokens = mode;
        self
    }

    /// Set the shadow tool-pruning mode (W2a). Chainable.
    pub fn with_tools_prune(mut self, mode: crate::defaults::ToolsPruneMode) -> Self {
        self.tools_prune = mode;
        self
    }

    /// The delegation issuer's keys, and the revocation list they are checked
    /// against. Taken together in one call on purpose: a door with an issuer
    /// and no feed still verifies, but a feed with no issuer verifies nothing
    /// and is the configuration `revocations::wanted` refuses at startup.
    pub fn with_chain_proof(
        mut self,
        chain_proof: crate::chainproof::ChainProof,
        revocations: crate::revocations::Feed,
    ) -> Self {
        self.chain_proof = chain_proof;
        self.revocations = revocations;
        self
    }

    /// Turn the agent-token door on (`crate::agenttoken`). Chainable. It
    /// verifies against the delegation door's own issuer, key set, audience
    /// and origin, so `with_chain_proof` is what gives it something to verify
    /// with.
    pub fn with_agent_tokens(mut self, tokens: crate::agenttoken::Tokens) -> Self {
        self.agent_tokens = tokens;
        self
    }

    /// Merge `new_labels` into a run's taint set and report what changed.
    ///
    /// Returns the delta as well as the total because the caller has to be
    /// able to tell a run that just became untrusted from one that has been
    /// untrusted for thirty turns. Before 2026-08-26 this returned only the
    /// total, which is why the acquisition could not be recorded: by the time
    /// the set was in hand there was no way left to know which of it was new.
    ///
    /// Private: [`taintraise::Raiser`] is the one caller, and it writes the
    /// `taint_raised` this addition owes (invariant 152).
    fn accumulate_taint(&self, run_id: &str, new_labels: Labels) -> TaintDelta {
        self.taint.accumulate(run_id, new_labels)
    }

    /// The run-taint store, to read and to declassify. Its adder is private to
    /// this module, so a caller holding it cannot add a label.
    pub fn taint(&self) -> &TaintStore {
        &self.taint
    }

    /// The labels a run itself carries. See [`TaintStore::carried`].
    pub fn carried_taint(&self, run_id: &str) -> Labels {
        self.taint.carried(run_id)
    }

    /// A test's way to give a run labels without a request. Compiled into unit
    /// tests only, so the product has no adder that skips the event.
    #[cfg(test)]
    pub(crate) fn seed_taint(&self, run_id: &str, labels: Labels) -> TaintDelta {
        self.taint.accumulate(run_id, labels)
    }

    /// See [`TaintStore::note_parent`].
    pub fn note_taint_parent(&self, run_id: &str, parent: &str) {
        self.taint.note_parent(run_id, parent);
    }

    /// See [`TaintStore::ancestors`].
    pub fn run_ancestors(&self, run_id: &str) -> (Vec<String>, bool) {
        self.taint.ancestors(run_id)
    }

    /// See [`TaintStore::inherited`].
    pub fn inherited_taint(&self, run_id: &str) -> Labels {
        self.taint.inherited(run_id)
    }

    /// The principal that owns `run_id` (`key:<key_id>` or `tok:<subject>`),
    /// if a keyed metered call named it. See [`crate::runowners::RunOwners`].
    pub fn run_owner(&self, run_id: &str) -> Option<String> {
        self.run_owners.owner(run_id)
    }

    /// Attach an event sink (e.g. the Parquet trace). Chainable.
    pub fn with_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.sink = sink;
        self
    }

    /// Attach the agent-event NDJSON exporter. Chainable.
    pub fn with_events(mut self, events: Arc<EventExporter>) -> Self {
        self.events = events;
        self
    }

    /// Chainable. See `crate::agentids` for why the default is permissive.
    pub fn with_agent_id_mode(mut self, mode: crate::agentids::AgentIdMode) -> Self {
        self.agent_id_mode = mode;
        self
    }

    /// Attach a semantic cache. Chainable.
    pub fn with_cache(mut self, cache: Arc<SemanticCache>) -> Self {
        self.cache = cache;
        self
    }

    /// Set what `/v1/runs`, `/v1/runs/{id}/kill`, `/v1/keys`,
    /// `/v1/policy-plane` and `/v1/agent-ids` require of a caller
    /// (`crate::adminkeys`). Chainable. Not set means `AdminGate::Open`,
    /// which is what every existing deployment and test gets on upgrade.
    /// Wire per-key rate and concurrency limits; limits that are all off leave
    /// the gateway unlimited, as before.
    pub fn with_key_limits(mut self, limits: crate::ratelimit::Limits) -> Self {
        self.key_limits = limits
            .is_on()
            .then(|| crate::ratelimit::KeyLimiter::new(limits));
        self
    }

    /// Lay the limits a key's identity-map entry names for itself over the
    /// gateway-wide ones (#592), keyed by key id. With no gateway-wide limit set,
    /// a key that names one is limited alone and every other key stays unlimited.
    /// Call after [`Self::with_key_limits`]. Chainable.
    pub fn with_key_overrides(
        mut self,
        specs: std::collections::HashMap<String, crate::identitymap::KeyLimitSpec>,
    ) -> Self {
        if specs.is_empty() {
            return self;
        }
        let base =
            self.key_limits
                .as_ref()
                .map(|l| l.limits())
                .unwrap_or(crate::ratelimit::Limits {
                    rps: None,
                    burst: 1.0,
                    concurrency: None,
                });
        let overrides = specs
            .into_iter()
            .map(|(id, s)| {
                (
                    format!("key:{id}"),
                    crate::ratelimit::compose(base, s.rps, s.burst, s.concurrency),
                )
            })
            .collect();
        self.key_limits = Some(crate::ratelimit::KeyLimiter::with_overrides(
            base, overrides,
        ));
        self
    }

    pub fn with_admin_gate(mut self, gate: AdminGate) -> Self {
        self.admin_gate = gate;
        self
    }

    /// Record the address the listener is bound to (invariant 119).
    pub fn with_bind_addr(mut self, addr: &str) -> Self {
        self.bind_addr = addr.to_string();
        self
    }

    pub fn with_closure(mut self, door: Arc<crate::closure::ClosureDoor>) -> Self {
        self.closure = Some(door);
        self
    }

    /// Set which front door this process serves. Chainable. Not set means
    /// `Wire::Anthropic`, which is what every deployment that predates this
    /// field already is.
    pub fn with_wire(mut self, wire: crate::wire::Wire) -> Self {
        self.wire = wire;
        self
    }

    /// Set what the Converse door needs to know about its deployment. Chainable.
    pub fn with_converse(mut self, settings: ConverseSettings) -> Self {
        self.converse = settings;
        self
    }

    /// Mark a run as killed — subsequent calls are hard-blocked in any mode.
    pub fn kill(&self, run_id: &str) {
        self.killed.lock().unwrap().insert(run_id.to_string());
    }

    pub fn is_killed(&self, run_id: &str) -> bool {
        self.killed.lock().unwrap().contains(run_id)
    }

    /// Record this step's input size for a run and return the recent history
    /// (oldest→newest), capped to the most recent `MAX` steps.
    pub fn record_input(&self, run_id: &str, input_tokens: u64) -> Vec<u64> {
        const MAX: usize = 128;
        let mut map = self.history.lock().unwrap();
        let entry = map.entry(run_id.to_string()).or_default();
        entry.push(input_tokens);
        if entry.len() > MAX {
            let excess = entry.len() - MAX;
            entry.drain(0..excess);
        }
        entry.clone()
    }
}

#[cfg(test)]
mod block_ledger_tests {
    use super::*;

    fn use_of(id: Option<&str>, name: &str) -> ToolUse {
        ToolUse {
            id: id.map(str::to_string),
            name: name.to_string(),
        }
    }

    #[test]
    fn the_same_block_arriving_again_is_not_an_arrival() {
        // The defect this exists to close, at the level below the HTTP path: an
        // agent loop resends the whole conversation, so the block a human
        // reviewed came back on every turn and re-supplied its label.
        let st = TaintStore::default();
        let history = vec![use_of(Some("t1"), "web_search")];
        st.note_blocks("r", &history);
        assert_eq!(st.mark_reviewed("r", &[]), Ok(1));
        let split = st.split_history("r", &history);
        assert!(split.unreviewed.is_empty(), "{split:?}");
        assert_eq!(split.reviewed_only, vec!["web_search"]);
    }

    #[test]
    fn one_name_on_two_blocks_is_unreviewed_while_either_is() {
        // A tool is not a block. Signing for one page does not sign for the
        // next, and the label has to come back for the unsigned one, so the
        // name lands in `unreviewed` and is absent from `reviewed_only`.
        let st = TaintStore::default();
        st.note_blocks("r", &[use_of(Some("t1"), "web_search")]);
        assert_eq!(st.mark_reviewed("r", &[]), Ok(1));
        let grown = vec![
            use_of(Some("t1"), "web_search"),
            use_of(Some("t2"), "web_search"),
        ];
        st.note_blocks("r", &grown);
        let split = st.split_history("r", &grown);
        assert_eq!(split.unreviewed, vec!["web_search"]);
        assert!(
            split.reviewed_only.is_empty(),
            "a name carried by an unsigned block is not a signed name: {split:?}"
        );
    }

    #[test]
    fn a_block_with_no_id_is_unreviewed_however_the_run_was_cleared() {
        // The unsafe fallback would be a one-field bypass: omit the id and the
        // block goes past any clearance.
        let st = TaintStore::default();
        let anon = vec![use_of(None, "web_search")];
        st.note_blocks("r", &anon);
        assert_eq!(
            st.mark_reviewed("r", &[]),
            Ok(0),
            "there was nothing identifiable to sign for"
        );
        assert_eq!(st.split_history("r", &anon).unreviewed, vec!["web_search"]);
    }

    #[test]
    fn signing_for_a_block_that_never_arrived_refuses_the_whole_list() {
        // A forward-dated review is a permanent exemption bought before the
        // thing it exempts exists. Refused whole rather than partly applied,
        // because a partly-applied review is a state nobody asked for and
        // nobody can read back.
        let st = TaintStore::default();
        st.note_blocks("r", &[use_of(Some("t1"), "web_search")]);
        assert_eq!(
            st.mark_reviewed("r", &["t1".into(), "t9".into()]),
            Err(vec!["t9".to_string()])
        );
        assert_eq!(
            st.split_history("r", &[use_of(Some("t1"), "web_search")])
                .unreviewed,
            vec!["web_search"],
            "and nothing was written on the way to refusing"
        );
    }

    #[test]
    fn the_tracked_set_is_bounded_and_overflowing_it_is_fail_closed() {
        // An unbounded set is a leak: a conversation can carry hundreds of
        // blocks and a run can live for hours. Overflow drops the OLDEST, so
        // the blocks it drops read as unreviewed again and their labels return,
        // which is the noisy direction rather than the unsafe one.
        let st = TaintStore::default();
        let all: Vec<ToolUse> = (0..MAX_TRACKED_BLOCKS + 1)
            .map(|i| use_of(Some(&format!("t{i}")), "web_search"))
            .collect();
        st.note_blocks("r", &all);
        assert_eq!(st.mark_reviewed("r", &[]), Ok(MAX_TRACKED_BLOCKS));

        let oldest = vec![use_of(Some("t0"), "web_search")];
        assert_eq!(
            st.split_history("r", &oldest).unreviewed,
            vec!["web_search"],
            "the id that fell out of the window took its review with it"
        );
        let newest = vec![use_of(
            Some(&format!("t{MAX_TRACKED_BLOCKS}")),
            "web_search",
        )];
        assert!(st.split_history("r", &newest).unreviewed.is_empty());
    }

    #[test]
    fn a_review_that_scrolls_out_of_the_window_stops_counting() {
        // The other half of the cap, and the half a mutant caught: without it
        // the reviewed set outlives the block list it is about and grows
        // without limit, which is the leak the cap exists to stop, and a
        // reviewed id that no longer names anything is a review nobody can
        // read back.
        //
        // Written after `the_tracked_set_is_bounded_and_overflowing_it_is_fail_closed`
        // failed to catch `reviewed.remove(&old)` being deleted: that test
        // signs for the blocks AFTER the overflow, so the evicted id was never
        // in the reviewed set at all and the cull was never exercised.
        let st = TaintStore::default();
        st.note_blocks("r", &[use_of(Some("t0"), "web_search")]);
        assert_eq!(st.mark_reviewed("r", &[]), Ok(1));

        let later: Vec<ToolUse> = (1..=MAX_TRACKED_BLOCKS)
            .map(|i| use_of(Some(&format!("t{i}")), "read_upload"))
            .collect();
        st.note_blocks("r", &later);

        assert_eq!(
            st.split_history("r", &[use_of(Some("t0"), "web_search")])
                .unreviewed,
            vec!["web_search"],
            "an id that fell out of the window takes its review with it"
        );
    }

    #[test]
    fn a_client_that_trims_its_context_keeps_the_clearance_it_was_given() {
        // The set is append-only across requests rather than replaced per
        // request. Replacing it would mean a client dropping old turns from its
        // context silently un-reviewed them, and the label would come back for
        // a block nobody re-sent.
        let st = TaintStore::default();
        let full = vec![
            use_of(Some("t1"), "web_search"),
            use_of(Some("t2"), "read_upload"),
        ];
        st.note_blocks("r", &full);
        assert_eq!(st.mark_reviewed("r", &[]), Ok(2));
        // Next turn the client sends only the tail.
        let trimmed = vec![use_of(Some("t2"), "read_upload")];
        st.note_blocks("r", &trimmed);
        // The turn after, the head is back.
        assert!(st.split_history("r", &full).unreviewed.is_empty());
    }

    /// The once-per-run clamp log must not grow with caller-chosen run ids:
    /// a run is noted once, a second note is not news, and the set starts
    /// over at the cap instead of growing past it.
    #[test]
    fn the_clamp_log_notes_a_run_once_and_stays_bounded() {
        use tokenfuse_core::{Ledger, Policy, PriceBook};
        let st = AppState::new(
            Arc::new(Ledger::new()),
            Arc::new(PriceBook::new()),
            Arc::new(Policy::default()),
            Arc::new(crate::provider::StubProvider::default()),
            "t",
        );
        assert!(st.note_budget_clamp("a"));
        assert!(!st.note_budget_clamp("a"));
        for i in 0..(CLAMP_LOG_CAP * 2) {
            st.note_budget_clamp(&format!("run-{i}"));
        }
        assert!(st.budget_clamp_logged.lock().unwrap().len() <= CLAMP_LOG_CAP);
    }

    #[test]
    fn a_lineage_deeper_than_the_cap_says_it_was_cut_off() {
        let t = TaintStore::default();
        for i in 0..70 {
            t.note_parent(&format!("r{i}"), &format!("r{}", i + 1));
        }
        let (above, cut) = t.ancestors("r0");
        assert_eq!(above.len(), 64);
        assert!(
            cut,
            "a walk that stopped at the cap with a run unwalked says so"
        );
        let (above, cut) = t.ancestors("r10");
        assert_eq!(above.len(), 60);
        assert!(!cut);
    }
}
