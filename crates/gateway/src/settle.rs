//! The owner of a managed call's reservations, from the first one taken to the terminal
//! transition, and the one place that decides what each outcome is charged.
//!
//! A managed call takes up to two reservations before it is forwarded: one on the run's budget
//! chain (`Reservation`) and one on the unit's monthly cap (`UnitReservation`). This guard is
//! created in `proxy::handle` the moment the unit half exists (or would have: it is created
//! even when the unit has no cap), holds both halves across every await that follows (the run
//! reserve, `Provider::send`, the buffered body read, the stream), and on `Drop` decides from
//! [`CallOutcome`] rather than from whether anybody remembered to call settle. Until
//! 2026-09-18 it existed only on the streaming path and only after the provider had answered,
//! so a client that gave up while the provider still held the request leaked both halves
//! (F03/3.4 of the 2026-09-18 money-path review) and a 2xx whose body broke was settled at
//! zero on both (F04/3.5). Invariant 50.
//!
//! The states are what happened on the wire. How much is charged for an answered call is
//! [`settle_amount`]'s basis: parsed usage as parsed, usage that stopped short of its final event
//! at the reported input and the output cap, else the estimate on a 2xx and zero on a refusal
//! (invariants 43 and 47). A call the provider held when the caller left is
//! neither settled nor released: it is RETAINED, listed in [`Retained`], and stays outstanding
//! until somebody reconciles it (D7, `@decided 2026-09-18`).

use crate::events::EventExporter;
use crate::guardrail::Meter;
use crate::keystats::KeyStats;
use crate::ledger_backend::LedgerBackend;
use crate::pricemode::PriceMode;
use crate::provider::{ParsedUsage, UsageSlot};
use crate::sink::{now_millis, CallRecord, EventSink};
use crate::unitledger::{UnitLedger, UnitReservation};
use axum::http::StatusCode;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokenfuse_core::agent_event::{call_retained_data, ChainOnRecord, DelegationProof, EventType};
use tokenfuse_core::outcomes::{GUARDRAIL, GUARDRAIL_ESTIMATED, GUARDRAIL_INTERVENED};
use tokenfuse_core::{Microusd, PriceBook, Reservation, Usage};

/// The basis a settlement's charged amount rests on. Not a Parquet column
/// (see the PR body for why adding one was not a small change) - this exists
/// so the three cases below are a named, testable value rather than
/// reconstructed after the fact from which `Microusd` happened to come out,
/// which two different bases can produce by coincidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CostBasis {
    /// Real usage, parsed from a body the cap never touched.
    Parsed,
    /// Not truncated, but the body carried nothing to price - settled on the
    /// estimate because there was nothing else to settle on.
    EstimateNoUsage,
    /// [`UsageParser::CAP`](crate::provider::UsageParser::CAP) dropped bytes
    /// before the usage block arrived - settled on the estimate because
    /// whatever partial usage survived the cut cannot be trusted (a
    /// cumulative field, like Anthropic's `output_tokens`, can look real and
    /// still be short). The `Usage` returned alongside this is always
    /// [`Usage::default`], never the partial numbers that were parsed - see
    /// `settle_amount`'s doc for why.
    EstimateTruncated,
    /// The body stopped short of the provider's last word on usage: the input
    /// side as reported, the output side at the request's cap. Like
    /// `EstimateTruncated`, the `Usage` returned alongside carries no token
    /// counts, so the row reads as estimated, which half of it is.
    PartialUsage,
}

/// Decides what a settlement charges and why, from the parsed usage (if any)
/// and the pre-flight estimate to fall back to. "Parsed" means at least one
/// priced token count came out of the body (`Usage::carries_priced_tokens`);
/// a body that parsed as JSON and carried no usage block is
/// `EstimateNoUsage`. That question used to be asked as
/// `usage != Usage::default()`, which `tool_calls: Some(0)` satisfies with
/// every count zero, so a 2xx stream with no usage block settled as `Parsed`
/// at zero: tokenfuse#283, measured 2026-09-13 on Ollama and Bedrock's OpenAI
/// door on the released v0.5.0 image (OpenAI itself omits the chunk by its own
/// reference when the caller sets `include_usage: false`; not measured here).
/// Vertex Gemini and OpenRouter, one model each, send usage regardless and
/// were never affected. Cache reads alone count as a measured response. Pure and unit-tested on its
/// own below; `SettleGuard::charge` is the one caller, so the three-way
/// decision is made in exactly one place (invariant 50, 2026-09-18: until
/// then `SettleGuard::settle_now` and `proxy::buffered_managed` were two
/// separate callers of the same function).
///
/// Returns the amount to charge, the usage to record on the `CallRecord`
/// (defaulted when nothing was parsed, same as before this function existed),
/// and the basis the amount rests on.
///
/// **Truncated always records `Usage::default()`, never the partial usage
/// that was parsed.** `focusexport::to_row` infers a row's FOCUS
/// `x_cost_basis` from its shape alone - zero tokens beside a nonzero cost
/// reads as `"estimated"`, everything else as `"settled"` (see that module's
/// doc). A truncated body that kept its partial, untrusted token counts would
/// carry real-looking nonzero tokens beside the estimated cost, which is
/// exactly the `"settled"` shape: the FOCUS export, and CostCrew reading it,
/// would call an estimated call settled. Reporting the same all-zero shape a
/// body with no usage at all gets is what keeps that export honest, at the
/// cost of also losing whatever partial counts a truncated body happened to
/// carry - a real loss, but the alternative is a wrong label on a downstream
/// billing export, which is worse.
///
/// **A body that stopped short of the provider's last word is charged the input
/// side as reported and the output side at `unmeasured_output`**, the request's
/// cap on a 2xx (`ParsedUsage::complete`, tokenfuse#308, `@decided 2026-11-05`).
/// The opening counters alone would price the output the provider generated at
/// nothing; the estimate would throw away a prompt the provider has already
/// measured, and can sit below it, because the estimate cannot know a cache
/// write's rate. The cap is the most the provider can bill for the output, so
/// this is the upper bound of the bill, and it carries no margin: the margin is
/// for the tokenizer the gateway does not have, and a cap is exact.
///
/// `unmeasured_output` is zero on a refusal, as `unmeasured` is: a refused call
/// generated nothing to assume, so what it reported is what it is charged, and
/// that is `Parsed` as it always was (invariant 47's money rule). The record is
/// the truncated case's: no token counts beside a cost that is half assumed,
/// for the same reason and with the same loss. `tool_calls` rides along, being
/// an observation rather than a count.
pub fn settle_amount(
    prices: &PriceBook,
    model: &str,
    parsed: Option<ParsedUsage>,
    unmeasured: Microusd,
    unmeasured_output: u64,
) -> (Microusd, Usage, CostBasis) {
    settle_with(
        |u: &Usage| prices.cost(model, u),
        parsed,
        unmeasured,
        unmeasured_output,
    )
}

/// The instants a settlement prices at (invariant 156), and whether the
/// provider answered 2xx.
#[derive(Debug, Clone, Copy)]
pub struct Instants {
    /// When the call was admitted: the instant its estimate was priced.
    pub admitted: i64,
    /// When the call is settled.
    pub settled: i64,
    pub answered_2xx: bool,
}

/// [`settle_amount`] for a call priced on its dates (invariant 156). The
/// price is the dearer of the book's at admission and at settlement, so a
/// call that spans a dated step pays the dearer side. A model name the
/// provider says answered can only raise the charge: when it names a model
/// other than the one asked for (and other than a dated snapshot of it, or
/// the replacement the book already prices it as), and the book prices that
/// model, the call is charged the dearer of the two; an answering name the
/// book does not price is charged at the book's fallback rate
/// (ADR-8), when that is dearer, unless it is the id asked for, a dated
/// snapshot of it or the same id under a provider prefix
/// ([`crate::modelwatch::raising_models`] decides which); a book with no
/// fallback leaves the charge where it was. A 2xx answer to an id
/// the vendor said it refuses after a date is charged the dearest of the id,
/// the answering model and the named replacement. A settlement that falls
/// back to the estimate reprices the estimate's usage by the same rules, so
/// a stream with no usage block cannot step around them. Each of these is said once
/// per process in the log by [`crate::modelwatch`].
///
/// Every one of those prices carries the call's mode (invariant 171): what
/// the answer states it was billed at, else what the request asked for.
#[allow(clippy::too_many_arguments)]
pub fn settle_amount_at(
    prices: &PriceBook,
    model: &str,
    mode: PriceMode,
    at: Instants,
    estimate_usage: Option<&Usage>,
    parsed: Option<ParsedUsage>,
    unmeasured: Microusd,
    unmeasured_output: u64,
) -> (Microusd, Usage, CostBasis) {
    let answered: Vec<String> = parsed
        .as_ref()
        .map(|p| p.answered_models.clone())
        .unwrap_or_default();
    let raising = crate::modelwatch::raising_models(prices, model, &answered, at);
    let stated = parsed.as_ref().map(|p| p.stated).unwrap_or_default();
    let prices = &mode.settled(stated).over(prices);
    let price = |u: &Usage| -> Option<Microusd> {
        let mut book = prices
            .cost_at(model, u, at.admitted)?
            .max(prices.cost_at(model, u, at.settled)?);
        if raising.own_row {
            book = book.max(prices.own_cost_at(model, u, at.settled)?);
        }
        Some(raising.models.iter().fold(book, |acc, other| {
            acc.max(prices.cost_at(other, u, at.settled).unwrap_or(acc))
        }))
    };
    // A settlement that falls back to the estimate (no usage, a cut body)
    // gets the same rules: the estimate's usage priced at these instants and
    // raised as above, never below the estimate reserved. A refusal's
    // `unmeasured` is zero and stays zero.
    let unmeasured = match estimate_usage {
        Some(eu) if unmeasured > Microusd::ZERO => price(eu)
            .map(crate::estimate::with_margin)
            .map_or(unmeasured, |repriced| unmeasured.max(repriced)),
        _ => unmeasured,
    };
    settle_with(price, parsed, unmeasured, unmeasured_output)
}

fn settle_with(
    price: impl Fn(&Usage) -> Option<Microusd>,
    parsed: Option<ParsedUsage>,
    unmeasured: Microusd,
    unmeasured_output: u64,
) -> (Microusd, Usage, CostBasis) {
    let truncated = parsed.as_ref().is_some_and(|p| p.truncated);
    let complete = parsed.as_ref().is_some_and(|p| p.complete);
    let usage = parsed.map(|p| p.usage).unwrap_or_default();
    if truncated {
        // Never priced, no matter what partial numbers survived the cut, and
        // never RECORDED either - see this function's doc and
        // `CostBasis::EstimateTruncated`'s.
        return (unmeasured, Usage::default(), CostBasis::EstimateTruncated);
    }
    if !complete && unmeasured_output > 0 && usage.carries_priced_tokens() {
        let capped = Usage {
            output_tokens: usage.output_tokens.max(unmeasured_output),
            ..usage
        };
        if let Some(cost) = price(&capped) {
            let record = Usage {
                tool_calls: usage.tool_calls,
                ..Usage::default()
            };
            return (cost, record, CostBasis::PartialUsage);
        }
    }
    match price(&usage) {
        Some(cost) if usage.carries_priced_tokens() => (cost, usage, CostBasis::Parsed),
        // Either the model has no price at all, or no token count was parsed
        // (the body carried no usage block, or the guard was dropped before
        // any was ever written to the slot). `usage` is recorded as it came,
        // so an observation that rides alongside the counts (`tool_calls`)
        // survives on the record even when the amount is the estimate.
        _ => (unmeasured, usage, CostBasis::EstimateNoUsage),
    }
}

/// Where a managed call stands between its first reservation and its terminal transition.
/// Set only by `proxy::handle` at the sites section 1.3 names; read only by `disposition`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallOutcome {
    /// Reserved (the unit half, the run half, or both) and `Provider::send` not yet called.
    /// A guard that ends here releases both at zero.
    NotDispatched,
    /// `Provider::send` has been called and has not returned. The request may be on the wire
    /// or executing at the provider; nothing this process holds says which. A guard that ends
    /// here RETAINS both halves (D7).
    Unknown,
    /// `Provider::send` returned `Err`. Read as "the request did not reach the provider";
    /// invariant 50 records the honest limit of that reading. Releases both at zero.
    NotSent,
    /// A non-2xx status line arrived. Charges what the provider reported, else zero
    /// (invariant 47).
    Refused,
    /// A 2xx status line arrived. Charges what the body reported, with the output at the
    /// request's cap when it stopped short of its final event, else the estimate (invariant 43),
    /// whether the body completed, broke, or was abandoned by the caller.
    Started,
}

/// What a terminal transition does with the two reservations: a pure function of the state,
/// so the table can be read in one place and a planted fault is one token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disposition {
    /// Settle both at zero: nothing was generated.
    Release,
    /// Settle neither; hand both to [`Retained`] and warn (D7).
    Retain,
    /// Price the usage slot through `settle_amount`; `unmeasured` is the estimate on a 2xx and
    /// zero on a refusal.
    Charge { unmeasured_is_estimate: bool },
}

fn disposition(state: CallOutcome) -> Disposition {
    match state {
        CallOutcome::NotDispatched => Disposition::Release,
        CallOutcome::NotSent => Disposition::Release,
        CallOutcome::Unknown => Disposition::Retain,
        CallOutcome::Refused => Disposition::Charge {
            unmeasured_is_estimate: false,
        },
        CallOutcome::Started => Disposition::Charge {
            unmeasured_is_estimate: true,
        },
    }
}

/// What [`SettleGuard::settle_now`] did. `None` from the method means it had already happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Terminal {
    Released,
    Retained {
        amount: Microusd,
        listed: bool,
    },
    Settled {
        actual: Microusd,
        usage: Usage,
        basis: CostBasis,
    },
}

/// A request's tool results, estimated (`crate::estimate::tool_result_tokens`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ToolResultTokens {
    pub total: u64,
    /// Of `total`, the results after the last assistant turn.
    pub new: u64,
    pub count: u32,
}

/// The request-scoped fields the `allow` row carries, cloned once into the guard so the row is
/// written from one place whichever path the call took.
#[derive(Debug, Clone, Default)]
pub struct CallAttribution {
    pub model: String,
    pub agent_id: String,
    pub parent_run_id: String,
    pub on_behalf_of: String,
    pub outcome: String,
    pub key_id: String,
    pub unit: String,
    /// `Some((original, chosen))` when the FinOps router rewrote the model: the row's
    /// `saved_microusd` is what the original would have cost minus what the chosen one did,
    /// for the settled usage. `None` when nothing was routed, and `None` on the streaming
    /// path by `handle`'s choice: a routed stream keeps the zero its row carried before the
    /// row moved in here, and counting its avoided spend is a separate decision.
    pub router_route: Option<(String, String)>,
    /// Shadow tool-pruning measurement (W2a, invariant 61), taken at the
    /// wardryx hook in `proxy::messages` and carried through to the `allow`
    /// row unchanged: how many tools this request declared, how many
    /// wardryx's policy would deny, and their estimated input-token cost.
    /// `None` together whenever nothing was measured.
    pub tools_offered: Option<u32>,
    pub tools_would_prune: Option<u32>,
    pub pruned_schema_tokens_est: Option<u64>,
    /// The reason the identity check would have refused this call, when
    /// `TOKENFUSE_IDENTITY_STRICT=warn` forwarded it anyway (invariant 87).
    /// `None` for every call the check passed or did not run on.
    pub identity_reason: Option<String>,
    /// The PII found in the prompt and let through (invariant 106), copied
    /// onto the `allow` row unchanged. See `sink::CallRecord::pii_findings`.
    pub pii_findings: Option<String>,
    /// The price basis the call is charged at (invariant 109), copied onto
    /// the `allow` row. See `sink::CallRecord::price_basis`.
    pub price_basis: Option<String>,
    /// Invariant 176: `None` when the switch is off.
    pub tool_results: Option<ToolResultTokens>,
}

/// A reservation kept outstanding on purpose (D7): the request was handed to the provider and
/// the call ended before any status line came back. Neither settled nor released; listed so an
/// operator can see it and a closure (D8, `crate::closure`) can settle or release it with the
/// handle it needs.
#[derive(Debug, Clone)]
pub struct RetainedReservation {
    pub run: Reservation,
    pub unit: Option<UnitReservation>,
    pub model: String,
    pub retained_at_millis: i64,
    /// The journal record's revision (`retainedjournal::Record::revision`), which a closure
    /// token binds. Computed whether or not a journal is configured.
    pub revision: String,
    /// The call's attribution, journaled with the record, so an observed closure's `allow`
    /// row (D8.1) names the same agent, key and unit a settled call would. `None` for a
    /// record read from a journal line written before the field existed.
    pub attribution: Option<crate::retainedjournal::RowAttribution>,
}

/// How many retained reservations are listed. Past this the ledger still holds the
/// reservation outstanding (nothing money-wise changes) and only the handle is not kept; the
/// retain warn line says `listed=false` and [`Retained::unlisted`] counts it. Bounded because
/// a caller who can cancel calls can grow this set.
pub const MAX_RETAINED: usize = 8192;

#[derive(Debug, Default)]
struct RetainedInner {
    by_run: HashMap<String, Vec<RetainedReservation>>,
    total: usize,
}

/// The registry of retained reservations, one per `AppState`. Process-local by itself; with a
/// journal (`TOKENFUSE_DATA_DIR` set) every retained reservation is also appended to
/// `crate::retainedjournal` and put back at the next startup (W03).
#[derive(Debug, Default)]
pub struct Retained {
    inner: Mutex<RetainedInner>,
    unlisted: AtomicU64,
    journal: Option<crate::retainedjournal::Journal>,
    journal_failures: AtomicU64,
}

impl Retained {
    /// A registry that also appends every retained reservation to `journal`.
    pub fn with_journal(journal: crate::retainedjournal::Journal) -> Self {
        Retained {
            journal: Some(journal),
            ..Default::default()
        }
    }

    /// The journal, when there is one.
    pub fn journal(&self) -> Option<&crate::retainedjournal::Journal> {
        self.journal.as_ref()
    }

    /// Append one retained reservation's record to the journal, synced before this returns.
    /// `None` when there is no journal (no data dir: the reservation lives only in this
    /// process, as it always did); `Some(false)` when the write failed, which is logged at
    /// error with the path, because that reservation will not survive a restart.
    pub fn journal_retained(
        &self,
        entry: &RetainedReservation,
        record: &crate::retainedjournal::Record,
    ) -> Option<bool> {
        let journal = self.journal.as_ref()?;
        match journal.append(record) {
            Ok(()) => Some(true),
            Err(e) => {
                self.journal_failures.fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    path = %journal.path().display(),
                    run = %entry.run.run_id,
                    reservation = entry.run.id,
                    amount_microusd = entry.run.amount.0,
                    error = %e,
                    "retained reservation could not be written to the journal; it is held in this process and will NOT survive a restart"
                );
                Some(false)
            }
        }
    }

    /// Journal writes that failed since startup.
    pub fn journal_failures(&self) -> u64 {
        self.journal_failures.load(Ordering::Relaxed)
    }

    /// The journal's path, when there is one.
    pub fn journal_path(&self) -> Option<&std::path::Path> {
        self.journal.as_ref().map(|j| j.path())
    }

    /// `false` when the cap refused the entry (counted).
    pub fn push(&self, entry: RetainedReservation) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if inner.total >= MAX_RETAINED {
            self.unlisted.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        inner.total += 1;
        inner
            .by_run
            .entry(entry.run.run_id.clone())
            .or_default()
            .push(entry);
        true
    }
    /// The listed entry with this reservation id, if any.
    pub fn find(&self, id: u64) -> Option<RetainedReservation> {
        let inner = self.inner.lock().unwrap();
        inner
            .by_run
            .values()
            .flatten()
            .find(|e| e.run.id == id)
            .cloned()
    }

    /// Remove and return the listed entry with this id and revision. `None` when there is none,
    /// so two closures of one entry cannot both take it.
    pub fn take(&self, id: u64, revision: &str) -> Option<RetainedReservation> {
        let mut inner = self.inner.lock().unwrap();
        let (run, pos) = inner.by_run.iter().find_map(|(run, entries)| {
            entries
                .iter()
                .position(|e| e.run.id == id && e.revision == revision)
                .map(|pos| (run.clone(), pos))
        })?;
        let entries = inner.by_run.get_mut(&run).expect("found above");
        let entry = entries.remove(pos);
        if entries.is_empty() {
            inner.by_run.remove(&run);
        }
        inner.total -= 1;
        Some(entry)
    }

    pub fn for_run(&self, run_id: &str) -> Vec<RetainedReservation> {
        self.inner
            .lock()
            .unwrap()
            .by_run
            .get(run_id)
            .cloned()
            .unwrap_or_default()
    }
    pub fn all(&self) -> Vec<RetainedReservation> {
        self.inner
            .lock()
            .unwrap()
            .by_run
            .values()
            .flatten()
            .cloned()
            .collect()
    }
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().total
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn unlisted(&self) -> u64 {
        self.unlisted.load(Ordering::Relaxed)
    }
}

/// Where a guard reports a retained call (D10, invariant 90): the process's agent-event
/// exporter, and the delegation chain the request's other events carry (the chain the door
/// resolved, with its proof when a token proved it). Held only while the exporter is on, so a
/// gateway with no `TOKENFUSE_EVENTS_PATH` clones nothing for it per request.
struct RetainedReport {
    events: Arc<EventExporter>,
    on_behalf_of: Vec<String>,
    delegation_proof: Option<DelegationProof>,
}

pub struct SettleGuard {
    ledger: Arc<dyn LedgerBackend>,
    units: Arc<UnitLedger>,
    prices: Arc<PriceBook>,
    sink: Arc<dyn EventSink>,
    keystats: Arc<KeyStats>,
    retained: Arc<Retained>,
    run_id: String,
    /// The pre-flight estimate both reservations were taken at; equal to `run.amount` once the
    /// run half is held (asserted in debug builds).
    estimate: Microusd,
    /// The most output the request can be billed (`estimate::output_cap_tokens`): what a 2xx
    /// whose usage stopped short of its final event is charged for its output (invariant 43).
    output_cap_tokens: u64,
    attribution: CallAttribution,
    /// When the call was admitted (invariant 156), the instant the estimate
    /// priced, set by [`SettleGuard::admitted`]; the guard's construction
    /// time until then.
    admitted_at: i64,
    /// The usage the estimate priced, so a settlement that falls back to the
    /// estimate prices it again at its own instants (invariant 156).
    estimate_usage: Option<Usage>,
    /// The dearer mode the request asked for (invariant 171), the one the
    /// estimate was priced in.
    mode: PriceMode,
    state: CallOutcome,
    /// The leaf's step from the run reservation; 0 until `hold_run`.
    step: u32,
    run: Option<Reservation>,
    unit_reservation: Option<UnitReservation>,
    /// The provider's usage slot, attached by `answered`. `None` until then.
    usage: Option<UsageSlot>,
    /// Where a retention is reported (D10). `None` reports nothing.
    report: Option<RetainedReport>,
    /// The operator's guardrail on this call: its reservation is part of
    /// `estimate`, and it settles beside the tokens as its own row.
    guardrail: Option<Arc<Meter>>,
}

impl SettleGuard {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ledger: Arc<dyn LedgerBackend>,
        units: Arc<UnitLedger>,
        prices: Arc<PriceBook>,
        sink: Arc<dyn EventSink>,
        keystats: Arc<KeyStats>,
        retained: Arc<Retained>,
        run_id: String,
        estimate: Microusd,
        output_cap_tokens: u64,
        attribution: CallAttribution,
        unit_reservation: Option<UnitReservation>,
    ) -> Self {
        SettleGuard {
            ledger,
            units,
            prices,
            sink,
            keystats,
            retained,
            run_id,
            estimate,
            output_cap_tokens,
            attribution,
            admitted_at: crate::sink::now_millis(),
            estimate_usage: None,
            mode: PriceMode::default(),
            state: CallOutcome::NotDispatched,
            step: 0,
            run: None,
            unit_reservation,
            usage: None,
            report: None,
            guardrail: None,
        }
    }

    /// `proxy::handle` calls it once, beside `new`, with the guardrail's
    /// meter; the estimate already holds its reservation.
    pub fn metered(mut self, meter: Option<Arc<Meter>>) -> Self {
        self.guardrail = meter;
        self
    }

    pub fn meter(&self) -> Option<Arc<Meter>> {
        self.guardrail.clone()
    }

    /// Report this call on the agent-event bus as one `call_retained` if it is retained (D10,
    /// invariant 90): filed under the call's own `agent_id` and carrying the chain the
    /// request's other events carry. `proxy::handle` calls it once, beside `new`. A guard never
    /// told, or told with the exporter off, reports nothing.
    /// The instant the call was admitted and the usage its estimate priced
    /// (invariant 156), and the mode it priced them in (invariant 171).
    /// `proxy::handle` calls it once, beside `new`, with the
    /// same instant the estimate used.
    pub fn admitted(mut self, at_millis: i64, estimate_usage: Usage, mode: PriceMode) -> Self {
        self.mode = mode;
        self.admitted_at = at_millis;
        self.estimate_usage = Some(estimate_usage);
        self
    }

    /// The mode the request asked for, as a row of `model` names it
    /// (invariant 177): what a refusal was priced in.
    pub fn requested_mode_label(&self, model: &str) -> &'static str {
        self.mode.label(&self.prices, model)
    }

    pub fn reporting_retained_to(
        mut self,
        events: &Arc<EventExporter>,
        on_behalf_of: &[String],
        delegation_proof: Option<&DelegationProof>,
    ) -> Self {
        if events.is_enabled() {
            self.report = Some(RetainedReport {
                events: Arc::clone(events),
                on_behalf_of: on_behalf_of.to_vec(),
                delegation_proof: delegation_proof.cloned(),
            });
        }
        self
    }

    /// The run half, from `reserve` or `reserve_unchecked`. Once per guard, before dispatch.
    pub fn hold_run(&mut self, reservation: Reservation) {
        debug_assert!(self.run.is_none() && self.state == CallOutcome::NotDispatched);
        debug_assert_eq!(reservation.amount, self.estimate);
        self.step = reservation.step;
        self.run = Some(reservation);
    }

    /// Called on the line before `Provider::send(..).await`, never after: from here the
    /// outcome is unknown until `not_sent` or `answered` says otherwise.
    pub fn dispatching(&mut self) {
        debug_assert!(self.state == CallOutcome::NotDispatched && self.run.is_some());
        self.state = CallOutcome::Unknown;
    }

    /// `Provider::send` returned `Err`.
    pub fn not_sent(&mut self) {
        debug_assert_eq!(self.state, CallOutcome::Unknown);
        self.state = CallOutcome::NotSent;
    }

    /// A status line arrived, with the slot the provider will fill at the end of the body.
    /// A status `StatusCode` cannot parse (outside 100..=999) is not a success here, so the
    /// ledger treats it as a refusal and charges nothing unpriced, while `stream_managed` and
    /// `buffered_managed` answer the client with `200` for the same value
    /// (`from_u16(..).unwrap_or(StatusCode::OK)`). The two
    /// readings cannot meet through `HttpProvider`: its statuses come from reqwest and are
    /// always valid, so only a test double can produce one.
    pub fn answered(&mut self, status: u16, usage: UsageSlot) {
        debug_assert_eq!(self.state, CallOutcome::Unknown);
        let ok = StatusCode::from_u16(status)
            .map(|s| s.is_success())
            .unwrap_or(false);
        self.state = if ok {
            CallOutcome::Started
        } else {
            CallOutcome::Refused
        };
        self.usage = Some(usage);
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }
    pub fn step(&self) -> u32 {
        self.step
    }
    /// The call's warn-mode identity finding (invariant 87), for a row the
    /// handler writes beside the guard's own `allow` row.
    pub fn identity_reason(&self) -> Option<String> {
        self.attribution.identity_reason.clone()
    }
    /// The client key id the call was made with, empty when nothing
    /// authenticated (`tok:<agent>` for an agent token).
    pub fn key_id(&self) -> &str {
        &self.attribution.key_id
    }
    pub fn state(&self) -> CallOutcome {
        self.state
    }

    /// The terminal transition, exactly once: the second call answers `None` and touches
    /// nothing. Both halves are taken here, which is what makes `Drop` after `complete` a
    /// no-op and a double settle impossible from this type (the ledger's own exactly-once,
    /// invariant 49, is the second line of defence for the run half; the unit ledger has none,
    /// which is why E17 reads the unit).
    pub fn settle_now(&mut self) -> Option<Terminal> {
        let run = self.run.take();
        let unit = self.unit_reservation.take();
        if run.is_none() && unit.is_none() {
            return None;
        }
        let now = now_millis();
        Some(match disposition(self.state) {
            Disposition::Release => self.release(run.as_ref(), unit.as_ref(), now),
            Disposition::Retain => self.retain(run, unit, now),
            Disposition::Charge {
                unmeasured_is_estimate,
            } => self.charge(run.as_ref(), unit.as_ref(), unmeasured_is_estimate, now),
        })
    }

    /// Normal end of stream. Consumes the guard so its `Drop` is a no-op.
    pub fn complete(mut self) {
        self.settle_now();
    }

    fn release(
        &self,
        run: Option<&Reservation>,
        unit: Option<&UnitReservation>,
        now: i64,
    ) -> Terminal {
        if let Some(r) = run {
            self.ledger.settle(r, Microusd::ZERO);
        }
        if let Some(u) = unit {
            self.units.settle(u, Microusd::ZERO, now);
        }
        Terminal::Released
    }

    fn retain(
        &self,
        run: Option<Reservation>,
        unit: Option<UnitReservation>,
        now: i64,
    ) -> Terminal {
        let Some(run) = run else {
            // Unreachable by construction (`dispatching` asserts a held run half); written as
            // a value rather than a panic. Nothing was dispatched against the unit alone.
            tracing::error!(run = %self.run_id, "settle guard reached the unknown state with no run reservation; releasing the unit half");
            return self.release(None, unit.as_ref(), now);
        };
        let (id, step, amount) = (run.id, run.step, run.amount);
        let unit_name = unit.as_ref().map(|u| u.unit.clone()).unwrap_or_default();
        let tail_parent = self.ledger.tail_parent(&run);
        let mut entry = RetainedReservation {
            run,
            unit,
            model: self.attribution.model.clone(),
            retained_at_millis: now,
            revision: String::new(),
            attribution: Some(crate::retainedjournal::RowAttribution::of(
                &self.attribution,
            )),
        };
        let record = crate::retainedjournal::Record::retained(&entry, tail_parent);
        entry.revision = record.revision();
        // Journaled before it is listed, and whether or not the registry has room: the
        // liability is real either way, and a restart must find it (W03).
        let journaled = self.retained.journal_retained(&entry, &record);
        let listed = self.retained.push(entry);
        tracing::warn!(
            run = %self.run_id,
            reservation = id,
            step,
            amount_microusd = amount.0,
            unit = %unit_name,
            model = %self.attribution.model,
            listed,
            journaled = ?journaled,
            "retained: the request was handed to the provider and the call ended before any answer came back, so its outcome is unknown; the reservation stays outstanding on the run and on the unit until it is reconciled (invariant 50), never settled at zero"
        );
        self.report_retained(id, amount, &unit_name, journaled == Some(true), listed, now);
        Terminal::Retained { amount, listed }
    }

    /// One `call_retained` for the reservation `retain` just kept (D10, invariant 90). Only
    /// `retain` calls this and a guard retains at most once (`settle_now` takes both halves),
    /// so one retained call is one event; the journal's startup replay restores reservations
    /// without a guard, so a restart reports none. `journaled` is true only when the record
    /// reached the journal: no journal, or a failed write, means it does not survive a restart.
    fn report_retained(
        &self,
        reservation_id: u64,
        amount: Microusd,
        unit: &str,
        journaled: bool,
        listed: bool,
        now: i64,
    ) {
        let Some(report) = &self.report else {
            return;
        };
        let chain =
            (!report.on_behalf_of.is_empty()).then(|| match report.delegation_proof.as_ref() {
                Some(proof) => ChainOnRecord::proven(&report.on_behalf_of, proof),
                None => ChainOnRecord::claimed(&report.on_behalf_of),
            });
        // `agent_id` is the call's own; an empty one is skipped and counted by the exporter
        // (SPEC 6.1), never replaced.
        let outcome = report.events.emit(
            EventType::CallRetained,
            now,
            Some(self.attribution.agent_id.as_str()),
            Some(self.run_id.as_str()),
            chain,
            call_retained_data(
                reservation_id,
                amount.0,
                Some(unit),
                &self.attribution.model,
                journaled,
                listed,
            ),
        );
        crate::events::log_outcome(EventType::CallRetained, outcome);
    }

    fn charge(
        &self,
        run: Option<&Reservation>,
        unit: Option<&UnitReservation>,
        unmeasured_is_estimate: bool,
        now: i64,
    ) -> Terminal {
        let parsed = self
            .usage
            .as_ref()
            .and_then(|slot| slot.lock().unwrap().take());
        let guard_reserve = self
            .guardrail
            .as_ref()
            .map_or(Microusd::ZERO, |m| m.reserve());
        let (unmeasured, unmeasured_output) = if unmeasured_is_estimate {
            (
                self.estimate.saturating_sub(guard_reserve),
                self.output_cap_tokens,
            )
        } else {
            (Microusd::ZERO, 0)
        };
        // The mode the price below is taken in: what the answer states, else
        // what the request asked for (invariant 171), and so what the row says.
        let billed_mode = self
            .mode
            .settled(parsed.as_ref().map(|p| p.stated).unwrap_or_default());
        let (mut actual, mut usage, mut basis) = settle_amount_at(
            &self.prices,
            &self.attribution.model,
            self.mode,
            Instants {
                admitted: self.admitted_at,
                settled: now,
                answered_2xx: unmeasured_is_estimate,
            },
            self.estimate_usage.as_ref(),
            parsed,
            unmeasured,
            unmeasured_output,
        );
        // A status that is not a success charged nothing above, and charges
        // no guardrail either.
        let guard = self
            .guardrail
            .as_ref()
            .filter(|_| unmeasured_is_estimate)
            .map(|m| m.settle());
        // Bedrock bills no tokens when its guardrail stops the input, and says
        // so with two zero counts: not the silence a zero usage otherwise is.
        if guard.is_some_and(|g| g.input_blocked) {
            actual = Microusd::ZERO;
            usage = Usage::default();
            basis = CostBasis::Parsed;
        }
        if basis == CostBasis::EstimateTruncated {
            // Verbatim the existing warn (settle.rs:228-235 at e25835c) and counter.
            tracing::warn!(
                model = %self.attribution.model,
                buffered_bytes = crate::provider::UsageParser::CAP,
                settled_microusd = actual.0,
                "usage-parser cap hit before the response's usage block arrived; \
                 the parsed usage cannot be trusted, so this settled on the \
                 fallback amount above instead"
            );
            self.keystats.record_truncated_settlement();
        }
        if basis == CostBasis::PartialUsage {
            tracing::warn!(
                model = %self.attribution.model,
                output_cap_tokens = self.output_cap_tokens,
                settled_microusd = actual.0,
                "the response stopped short of its final usage event; the input side \
                 settled as reported and the output side at the request's cap"
            );
        }
        let total = actual.saturating_add(guard.map_or(Microusd::ZERO, |g| g.cost));
        if let Some(r) = run {
            self.ledger.settle(r, total);
        }
        if let Some(u) = unit {
            self.units.settle(u, total, now);
        }
        if let Some(r) = run {
            self.record_row(r, actual, &usage, billed_mode);
            if let Some(g) = guard {
                self.record_guardrail_row(r, g);
            }
        }
        Terminal::Settled {
            actual: total,
            usage,
            basis,
        }
    }

    /// The guardrail's own cost row, beside the call's: zero tokens, the same
    /// run, step and attribution, and `guardrail_estimated` when the trace did
    /// not give the figure.
    fn record_guardrail_row(&self, run: &Reservation, g: crate::guardrail::Settled) {
        let mut row = allow_record(
            run,
            &self.attribution,
            g.cost,
            &Usage::default(),
            Microusd::ZERO,
            now_millis(),
        );
        row.decision = if g.estimated {
            GUARDRAIL_ESTIMATED.into()
        } else if g.intervened {
            GUARDRAIL_INTERVENED.into()
        } else {
            GUARDRAIL.into()
        };
        row.tools_offered = None;
        row.tools_would_prune = None;
        row.pruned_schema_tokens_est = None;
        row.pii_findings = None;
        row.price_basis = None;
        row.tool_result_tokens_est = None;
        row.tool_result_new_tokens_est = None;
        row.tool_result_count = None;
        self.sink.record(row);
    }

    /// The `allow` row, ONE site for both paths (S5). `saved_microusd` is the router's
    /// avoided spend, verbatim the arithmetic that sat in `buffered_managed` at e25835c
    /// (`proxy.rs:2202-2213`), zero on the streaming path where `handle` passes `router_route`
    /// as `None` whatever the router did (the zero that path hard-coded before).
    fn record_row(&self, run: &Reservation, actual: Microusd, usage: &Usage, mode: PriceMode) {
        let a = &self.attribution;
        let saved = match &a.router_route {
            Some((original, chosen)) => match (
                self.prices.cost_at(original, usage, self.admitted_at),
                self.prices.cost_at(chosen, usage, self.admitted_at),
            ) {
                (Some(would_have_cost), Some(did_cost)) => would_have_cost.saturating_sub(did_cost),
                _ => Microusd::ZERO,
            },
            None => Microusd::ZERO,
        };
        let mut row = allow_record(run, a, actual, usage, saved, now_millis());
        row.price_mode = Some(mode.label(&self.prices, &a.model).to_string());
        self.sink.record(row);
    }
}

/// The `allow` row for a settled call: the one shape both `SettleGuard::record_row` and an
/// observed closure (D8.1, `crate::closure`) hand to the sink, so a closed retained call
/// reaches the Parquet trace and the Cloud by exactly the path a settled call takes.
pub fn allow_record(
    run: &Reservation,
    a: &CallAttribution,
    actual: Microusd,
    usage: &Usage,
    saved: Microusd,
    ts_millis: i64,
) -> CallRecord {
    let priced = usage.carries_priced_tokens();
    CallRecord {
        ts_millis,
        run_id: run.run_id.clone(),
        model: a.model.clone(),
        decision: "allow".into(),
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        cost_microusd: actual.0,
        step: run.step,
        agent_id: a.agent_id.clone(),
        saved_microusd: saved.0,
        parent_run_id: a.parent_run_id.clone(),
        on_behalf_of: a.on_behalf_of.clone(),
        outcome: a.outcome.clone(),
        key_id: a.key_id.clone(),
        unit: a.unit.clone(),
        tool_calls: usage.tool_calls,
        tools_offered: a.tools_offered,
        tools_would_prune: a.tools_would_prune,
        pruned_schema_tokens_est: a.pruned_schema_tokens_est,
        identity_reason: a.identity_reason.clone(),
        pii_findings: a.pii_findings.clone(),
        price_basis: a.price_basis.clone(),
        // Invariant 148: the counts the price book priced, on a row priced
        // from parsed counts; NULL on a row settled on the estimate (whose
        // usage carries no count) and on a closure (whose evidence is a cost).
        cache_read_tokens: priced.then_some(usage.cache_read_tokens),
        cache_write_tokens: priced.then_some(usage.cache_write_tokens),
        cache_write_1h_tokens: priced.then_some(usage.cache_write_1h_tokens),
        reasoning_tokens: usage.reasoning_tokens.filter(|_| priced),
        // Invariant 158: set exactly when the count is.
        reasoning_basis: usage.reasoning_tokens.filter(|_| priced).map(|_| {
            if usage.reasoning_estimated {
                "estimated".to_string()
            } else {
                "reported".to_string()
            }
        }),
        // Stamped by `ProviderNameSink` on its way to storage.
        provider_name: None,
        invoice_issuer_name: None,
        // Invariant 176: on the row of the call that was sent, and no other.
        tool_result_tokens_est: a.tool_results.map(|t| t.total),
        tool_result_new_tokens_est: a.tool_results.map(|t| t.new),
        tool_result_count: a.tool_results.map(|t| t.count),
        // Stamped by `SettleGuard`; a closure's journal carries no mode.
        price_mode: None,
    }
}

impl Drop for SettleGuard {
    fn drop(&mut self) {
        // Every path that did not settle explicitly ends here: a cancelled future, an error
        // propagated by `?`, an early return. The state decides; nothing else does.
        self.settle_now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystats::KeyStats;
    use crate::provider::{ParsedUsage, UsageSlot};
    use std::sync::Mutex;
    use tokenfuse_core::{Ledger, ModelPrice, PriceBook, Usage};

    /// Builds a guard with both halves held and dispatched. `slot` starts empty; call
    /// `*slot.lock().unwrap() = Some(..)` before `answered`/`settle_now` to simulate a
    /// provider that published usage.
    struct Rig {
        ledger: Arc<Ledger>,
        units: Arc<UnitLedger>,
        retained: Arc<Retained>,
        sink: Arc<CapturingSink>,
        slot: UsageSlot,
    }

    fn setup() -> (Arc<Ledger>, Arc<PriceBook>, UsageSlot, Reservation) {
        let ledger = Arc::new(Ledger::new());
        ledger
            .open_run("r", Microusd::from_usd(5.0), None)
            .expect("opens");
        let reservation = ledger.reserve("r", Microusd::from_usd(1.0)).unwrap();
        let prices =
            Arc::new(PriceBook::new().with("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.0, 0.0)));
        let usage: UsageSlot = Arc::new(Mutex::new(None));
        (ledger, prices, usage, reservation)
    }

    /// A minimal `EventSink` test double that captures every settled `CallRecord`
    /// (`all`), plus `last` for the tests that only care about the most recent one.
    #[derive(Default)]
    struct CapturingSink {
        last: Mutex<Option<CallRecord>>,
        all: Mutex<Vec<CallRecord>>,
    }

    impl crate::sink::EventSink for CapturingSink {
        fn record(&self, rec: CallRecord) {
            self.all.lock().unwrap().push(rec.clone());
            *self.last.lock().unwrap() = Some(rec);
        }
        fn flush(&self) {}
    }

    #[allow(clippy::too_many_arguments)]
    fn guard(
        ledger: &Arc<Ledger>,
        prices: Arc<PriceBook>,
        sink: Arc<dyn EventSink>,
        model: &str,
        estimate: Microusd,
        unit: &str,
        units: Arc<UnitLedger>,
        unit_reservation: Option<UnitReservation>,
        retained: Arc<Retained>,
        keystats: Arc<KeyStats>,
    ) -> SettleGuard {
        SettleGuard::new(
            Arc::new(crate::ledger_backend::LocalLedger(ledger.clone())),
            units,
            prices,
            sink,
            keystats,
            retained,
            "r".into(),
            estimate,
            1_000,
            CallAttribution {
                model: model.into(),
                unit: unit.into(),
                ..Default::default()
            },
            unit_reservation,
        )
    }

    /// Invariant 148: the `allow` row carries the cache and reasoning counts
    /// the price book priced, `Some(0)` included, and NULL on a row whose
    /// usage holds no priced count (an estimate-settled call, a closure).
    /// Invariant 158: an estimated reasoning count says it was estimated on the row, and a
    /// row settled on the estimate carries neither the count nor its basis.
    #[test]
    fn the_allow_row_says_whether_its_reasoning_count_was_reported_or_estimated() {
        let (_ledger, _prices, _usage, reservation) = setup();
        let a = CallAttribution {
            model: "openai.gpt-oss-20b-1:0".into(),
            ..Default::default()
        };
        let bedrock = Usage {
            input_tokens: 74,
            output_tokens: 97,
            reasoning_tokens: Some(96),
            reasoning_estimated: true,
            ..Usage::default()
        };
        let row = allow_record(&reservation, &a, Microusd(46), &bedrock, Microusd::ZERO, 1);
        assert_eq!(row.output_tokens, 97);
        assert_eq!(row.reasoning_tokens, Some(96));
        assert_eq!(row.reasoning_basis.as_deref(), Some("estimated"));
        let unpriced = Usage {
            reasoning_tokens: Some(96),
            reasoning_estimated: true,
            ..Usage::default()
        };
        let row = allow_record(&reservation, &a, Microusd(46), &unpriced, Microusd::ZERO, 1);
        assert_eq!(row.reasoning_tokens, None);
        assert_eq!(row.reasoning_basis, None);
    }

    #[test]
    fn the_allow_row_carries_the_counts_that_were_priced_and_null_otherwise() {
        let (_ledger, _prices, _usage, reservation) = setup();
        let a = CallAttribution {
            model: "m".into(),
            ..Default::default()
        };
        let priced = Usage {
            input_tokens: 10,
            output_tokens: 20,
            cache_read_tokens: 300,
            cache_write_tokens: 1000,
            cache_write_1h_tokens: 600,
            tool_calls: Some(0),
            reasoning_tokens: Some(7),
            reasoning_estimated: false,
        };
        let row = allow_record(&reservation, &a, Microusd(1840), &priced, Microusd::ZERO, 1);
        assert_eq!(row.cache_read_tokens, Some(300));
        assert_eq!(row.cache_write_tokens, Some(1000));
        assert_eq!(row.cache_write_1h_tokens, Some(600));
        assert_eq!(row.reasoning_tokens, Some(7));
        assert_eq!(row.reasoning_basis.as_deref(), Some("reported"));
        assert_eq!(row.provider_name, None, "stamped by the sink, not here");

        let no_cache = Usage {
            input_tokens: 10,
            ..Usage::default()
        };
        let row = allow_record(&reservation, &a, Microusd(10), &no_cache, Microusd::ZERO, 1);
        assert_eq!(row.cache_read_tokens, Some(0), "priced, and none was read");
        assert_eq!(row.cache_write_tokens, Some(0));
        assert_eq!(row.cache_write_1h_tokens, Some(0));
        assert_eq!(
            row.reasoning_tokens, None,
            "no reasoning count was reported"
        );
        assert_eq!(row.reasoning_basis, None, "no count, no basis");

        let estimate = Usage {
            tool_calls: Some(0),
            reasoning_tokens: Some(5),
            ..Usage::default()
        };
        let row = allow_record(
            &reservation,
            &a,
            Microusd(999),
            &estimate,
            Microusd::ZERO,
            1,
        );
        assert_eq!(
            row.cache_read_tokens, None,
            "nothing was priced from counts"
        );
        assert_eq!(row.cache_write_tokens, None);
        assert_eq!(row.cache_write_1h_tokens, None);
        assert_eq!(row.reasoning_tokens, None);
    }

    #[test]
    fn complete_settles_with_parsed_usage() {
        let (ledger, prices, usage, reservation) = setup();
        *usage.lock().unwrap() = Some(ParsedUsage {
            usage: Usage {
                input_tokens: 1_000_000,
                output_tokens: 0,
                ..Default::default()
            },
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let mut g = guard(
            &ledger,
            prices,
            Arc::new(crate::sink::NullSink),
            "m",
            Microusd::from_usd(1.0),
            "",
            Arc::new(UnitLedger::default()),
            None,
            Arc::new(Retained::default()),
            Arc::new(KeyStats::default()),
        );
        g.hold_run(reservation);
        g.dispatching();
        g.answered(200, usage);
        g.complete();

        let snap = ledger.snapshot("r").unwrap();
        assert_eq!(snap.reserved, Microusd::ZERO); // released
        assert_eq!(snap.spent, Microusd::from_usd(3.0)); // 1M input @ $3/Mtok
    }

    #[test]
    fn drop_without_complete_settles_with_fallback() {
        let (ledger, prices, usage, reservation) = setup();
        let fallback = Microusd::from_usd(1.0);
        {
            let mut g = guard(
                &ledger,
                prices,
                Arc::new(crate::sink::NullSink),
                "m",
                fallback,
                "",
                Arc::new(UnitLedger::default()),
                None,
                Arc::new(Retained::default()),
                Arc::new(KeyStats::default()),
            );
            g.hold_run(reservation);
            g.dispatching();
            g.answered(200, usage);
            // dropped here without complete()
        }
        let snap = ledger.snapshot("r").unwrap();
        assert_eq!(snap.reserved, Microusd::ZERO); // reservation released, not leaked
        assert_eq!(snap.spent, fallback); // conservative fallback charge
    }

    /// The same cancel path, on a stream the provider had already refused.
    #[test]
    fn a_refused_stream_dropped_without_complete_settles_zero_not_the_estimate() {
        let (ledger, prices, usage, reservation) = setup();
        {
            let mut g = guard(
                &ledger,
                prices,
                Arc::new(crate::sink::NullSink),
                "m",
                Microusd::from_usd(1.0),
                "",
                Arc::new(UnitLedger::default()),
                None,
                Arc::new(Retained::default()),
                Arc::new(KeyStats::default()),
            );
            g.hold_run(reservation);
            g.dispatching();
            g.answered(429, usage); // the provider refused: nothing was generated
                                    // dropped here without complete()
        }
        let snap = ledger.snapshot("r").unwrap();
        assert_eq!(
            snap.reserved,
            Microusd::ZERO,
            "the reservation is still released, refusal or not: leaking one would \
             wrongly block later calls in the same run"
        );
        assert_eq!(
            snap.spent,
            Microusd::ZERO,
            "but nothing is charged for a call the provider never answered"
        );
    }

    /// A refusal that DOES report usage is still settled as that usage.
    #[test]
    fn a_refused_stream_that_reported_usage_still_settles_it() {
        let (ledger, prices, usage, reservation) = setup();
        *usage.lock().unwrap() = Some(ParsedUsage {
            usage: Usage {
                input_tokens: 1_000_000,
                output_tokens: 0,
                ..Default::default()
            },
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let mut g = guard(
            &ledger,
            prices,
            Arc::new(crate::sink::NullSink),
            "m",
            Microusd::from_usd(1.0),
            "",
            Arc::new(UnitLedger::default()),
            None,
            Arc::new(Retained::default()),
            Arc::new(KeyStats::default()),
        );
        g.hold_run(reservation);
        g.dispatching();
        g.answered(429, usage); // refused, but it billed for what it generated
        g.complete();

        let snap = ledger.snapshot("r").unwrap();
        assert_eq!(snap.reserved, Microusd::ZERO);
        assert_eq!(
            snap.spent,
            Microusd::from_usd(3.0),
            "1M input @ $3/Mtok: real money the provider reported, not zeroed"
        );
    }

    #[test]
    fn a_unit_reservation_settles_alongside_the_run_reservation() {
        let (ledger, prices, usage, reservation) = setup();
        *usage.lock().unwrap() = Some(ParsedUsage {
            usage: Usage {
                input_tokens: 1_000_000,
                output_tokens: 0,
                ..Default::default()
            },
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let units = Arc::new(UnitLedger::new(std::collections::HashMap::from([(
            "treasury".to_string(),
            Microusd::from_usd(10.0),
        )])));
        let now = now_millis();
        let ur = units
            .try_reserve("treasury", Microusd::from_usd(1.0), now)
            .unwrap()
            .expect("capped unit reserves");
        let mut g = guard(
            &ledger,
            prices,
            Arc::new(crate::sink::NullSink),
            "m",
            Microusd::from_usd(1.0),
            "treasury",
            units.clone(),
            Some(ur),
            Arc::new(Retained::default()),
            Arc::new(KeyStats::default()),
        );
        g.hold_run(reservation);
        g.dispatching();
        g.answered(200, usage);
        g.complete();
        // The unit ledger absorbed the same actual cost as the run ledger.
        assert_eq!(units.spent("treasury", now), Microusd::from_usd(3.0));
    }

    /// I1 (docs/21-tool-runs.md): the guard carries `Usage::tool_calls`
    /// through into the settled `CallRecord`, exactly like
    /// `input_tokens`/`output_tokens`.
    #[test]
    fn complete_settles_with_parsed_tool_calls() {
        let (ledger, prices, usage, reservation) = setup();
        *usage.lock().unwrap() = Some(ParsedUsage {
            usage: Usage {
                input_tokens: 1_000_000,
                output_tokens: 0,
                tool_calls: Some(2),
                ..Default::default()
            },
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let sink = Arc::new(CapturingSink::default());
        let mut g = guard(
            &ledger,
            prices,
            sink.clone(),
            "m",
            Microusd::from_usd(1.0),
            "",
            Arc::new(UnitLedger::default()),
            None,
            Arc::new(Retained::default()),
            Arc::new(KeyStats::default()),
        );
        g.hold_run(reservation);
        g.dispatching();
        g.answered(200, usage);
        g.complete();

        let rec = sink
            .last
            .lock()
            .unwrap()
            .clone()
            .expect("a record was settled");
        assert_eq!(rec.tool_calls, Some(2));
    }

    /// The drop-without-complete (cancel/error) path never parsed any usage,
    /// so `tool_calls` must be `None`, not a fabricated `Some(0)`.
    #[test]
    fn drop_without_complete_leaves_tool_calls_none() {
        let (ledger, prices, usage, reservation) = setup();
        let sink = Arc::new(CapturingSink::default());
        {
            let mut g = guard(
                &ledger,
                prices,
                sink.clone(),
                "m",
                Microusd::from_usd(1.0),
                "",
                Arc::new(UnitLedger::default()),
                None,
                Arc::new(Retained::default()),
                Arc::new(KeyStats::default()),
            );
            g.hold_run(reservation);
            g.dispatching();
            g.answered(200, usage);
            // dropped here without complete()
        }
        let rec = sink
            .last
            .lock()
            .unwrap()
            .clone()
            .expect("a record was settled");
        assert_eq!(rec.tool_calls, None);
    }

    // -- settle_amount: the three-way basis, isolated from the guard -------

    #[test]
    fn settle_amount_prices_real_usage_as_parsed() {
        let prices = PriceBook::new().with("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.0, 0.0));
        let parsed = Some(ParsedUsage {
            usage: Usage {
                input_tokens: 1_000_000,
                ..Default::default()
            },
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let (actual, usage, basis) =
            settle_amount(&prices, "m", parsed, Microusd::from_usd(1.0), 1_000);
        assert_eq!(actual, Microusd::from_usd(3.0));
        assert_eq!(usage.input_tokens, 1_000_000);
        assert_eq!(basis, CostBasis::Parsed);
    }

    #[test]
    fn settle_amount_falls_back_to_the_estimate_when_the_body_carried_no_usage() {
        let prices = PriceBook::new().with("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.0, 0.0));
        let parsed = Some(ParsedUsage {
            usage: Usage::default(),
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let (actual, usage, basis) =
            settle_amount(&prices, "m", parsed, Microusd::from_usd(1.0), 1_000);
        assert_eq!(
            actual,
            Microusd::from_usd(1.0),
            "nothing to price, but the cap was never hit"
        );
        assert_eq!(usage, Usage::default());
        assert_eq!(basis, CostBasis::EstimateNoUsage);
    }

    /// The case this whole fix is about: partial usage DID survive the cut,
    /// and trusting it is exactly the defect. 500k input tokens would price
    /// at $1.50 - that must not be what comes out.
    #[test]
    fn settle_amount_falls_back_to_the_estimate_when_truncated_even_with_partial_usage() {
        let prices = PriceBook::new().with("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.0, 0.0));
        let parsed = Some(ParsedUsage {
            usage: Usage {
                input_tokens: 500_000,
                ..Default::default()
            },
            truncated: true,
            complete: false,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let estimate = Microusd::from_usd(1.0);
        let (actual, usage, basis) = settle_amount(&prices, "m", parsed, estimate, 1_000);
        assert_eq!(
            actual, estimate,
            "a truncated body's partial usage must never be priced, even though it parsed"
        );
        assert_eq!(
            usage,
            Usage::default(),
            "not recorded either, even though it parsed: focusexport::to_row reads \
             zero tokens beside a nonzero cost as \"estimated\" and anything else as \
             \"settled\", so a real-looking partial token count here would mislabel \
             this row as settled in the FOCUS export"
        );
        assert_eq!(basis, CostBasis::EstimateTruncated);
    }

    /// tokenfuse#283, RED-FIRST. A 2xx stream whose caller set
    /// `stream_options.include_usage: false` carries JSON chunks and no usage
    /// block. The parser still sees JSON, so `ToolCallCounter::finish()`
    /// answers `Some(0)` and the parsed `Usage` is zero tokens beside
    /// `tool_calls: Some(0)`. Before this fix `settle_amount` read "did we
    /// parse usage" as `usage != Usage::default()`, which that side field
    /// satisfies, and the call settled as `Parsed` at zero.
    #[test]
    fn settle_amount_treats_zero_tokens_beside_a_tool_call_count_as_no_usage() {
        let prices = PriceBook::new().with("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.0, 0.0));
        let parsed = Some(ParsedUsage {
            usage: Usage {
                tool_calls: Some(0),
                ..Default::default()
            },
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let estimate = Microusd::from_usd(1.0);
        let (actual, usage, basis) = settle_amount(&prices, "m", parsed, estimate, 1_000);
        assert_eq!(
            actual, estimate,
            "no priced token was parsed, so the estimate is what this settles on, not zero"
        );
        assert_eq!(basis, CostBasis::EstimateNoUsage);
        assert_eq!(
            usage.tool_calls,
            Some(0),
            "the observation itself stays on the record: I1 counts tool calls, it does not price them"
        );
    }

    /// The same shape on the fallback price book: a model the book does not
    /// know is priced at the fallback rate, and zero tokens at any rate is
    /// zero, so the guard has to be about tokens, not about cost.
    #[test]
    fn settle_amount_on_an_unknown_model_with_no_tokens_is_still_the_estimate() {
        let prices = crate::pricebook::default_price_book();
        let parsed = Some(ParsedUsage {
            usage: Usage {
                tool_calls: Some(0),
                ..Default::default()
            },
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let estimate = Microusd::from_usd(0.004);
        // An id no row will ever carry: the test is about an unknown model,
        // so it says so rather than trusting that a real id stays unpriced.
        let unknown = "no-vendor-sells-this-model-x9";
        assert!(!prices.is_known(unknown));
        let (actual, _, basis) = settle_amount(&prices, unknown, parsed, estimate, 1_000);
        assert_eq!(actual, estimate);
        assert_eq!(basis, CostBasis::EstimateNoUsage);
    }

    /// A response whose only nonzero count is cache reads is still a measured
    /// response: it is priced as parsed, not thrown back on the estimate.
    #[test]
    fn settle_amount_prices_a_cache_read_only_response_as_parsed() {
        let prices = PriceBook::new().with("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.3, 3.75));
        let parsed = Some(ParsedUsage {
            usage: Usage {
                cache_read_tokens: 1_000_000,
                tool_calls: Some(0),
                ..Default::default()
            },
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let (actual, _, basis) =
            settle_amount(&prices, "m", parsed, Microusd::from_usd(1.0), 1_000);
        assert_eq!(basis, CostBasis::Parsed);
        assert_eq!(actual, Microusd::from_usd(0.3));
    }

    #[test]
    fn settle_amount_on_no_slot_write_at_all_is_estimate_no_usage() {
        // The cancel/drop path: nothing was ever written to the slot.
        let prices = PriceBook::new().with("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.0, 0.0));
        let (actual, usage, basis) =
            settle_amount(&prices, "m", None, Microusd::from_usd(1.0), 1_000);
        assert_eq!(actual, Microusd::from_usd(1.0));
        assert_eq!(usage, Usage::default());
        assert_eq!(basis, CostBasis::EstimateNoUsage);
    }

    // -- SettleGuard end-to-end: the truncation fallback and its counter ---

    #[test]
    fn a_truncated_result_settles_on_the_estimate_and_counts_it() {
        let (ledger, prices, usage, reservation) = setup();
        *usage.lock().unwrap() = Some(ParsedUsage {
            usage: Usage {
                input_tokens: 500_000,
                ..Default::default()
            },
            truncated: true,
            complete: false,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let keystats = Arc::new(KeyStats::default());
        let sink = Arc::new(CapturingSink::default());
        let mut g = guard(
            &ledger,
            prices,
            sink.clone(),
            "m",
            Microusd::from_usd(1.0),
            "",
            Arc::new(UnitLedger::default()),
            None,
            Arc::new(Retained::default()),
            keystats.clone(),
        );
        g.hold_run(reservation);
        g.dispatching();
        g.answered(200, usage);
        g.complete();

        let snap = ledger.snapshot("r").unwrap();
        assert_eq!(
            snap.spent,
            Microusd::from_usd(1.0),
            "the estimate, not the $1.50 the untrusted partial usage would have priced"
        );
        assert_eq!(keystats.snapshot().truncated_settlements.settlements, 1);

        let rec = sink
            .last
            .lock()
            .unwrap()
            .clone()
            .expect("a record was settled");
        assert_eq!(
            (rec.input_tokens, rec.output_tokens),
            (0, 0),
            "the parsed partial usage must not reach the trace, or the FOCUS \
             export would read this row's shape as settled instead of estimated"
        );
    }

    // -- usage that stopped short of its final event (tokenfuse#308, invariant 43) -------------

    /// `m` at 3 and 15 USD per Mtok: 1000 input is 3000 microusd, 1000 output 15000.
    /// Invariant 156's book: `old` is served by `new` from 2026-12-01 (each
    /// test sets the rates), `cheap` and `dear` are other models.
    fn rerouted_book(old_usd: f64, new_usd: f64) -> PriceBook {
        use tokenfuse_core::{AfterRetirement, Day, Lifecycle, Retirement};
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd, 0.0, 0.0);
        let mut b = PriceBook::new()
            .with("old", p(old_usd))
            .with("new", p(new_usd))
            .with("cheap", p(0.1))
            .with("dear", p(9.0));
        b.insert_lifecycle(
            "old",
            Lifecycle::Retires(Retirement {
                on: Some(Day::new(2026, 12, 1)),
                then: AfterRetirement::ServedBy("new".into()),
                replacement: None,
            }),
        );
        b
    }

    fn million_in(answered: &[&str]) -> Option<ParsedUsage> {
        Some(ParsedUsage {
            usage: Usage {
                input_tokens: 1_000_000,
                ..Usage::default()
            },
            truncated: false,
            complete: true,
            answered_models: answered.iter().map(|s| s.to_string()).collect(),
            stated: Default::default(),
        })
    }

    const BEFORE_STEP: i64 = 1_795_000_000_000; // 2026-11-18
    const AFTER_STEP: i64 = 1_800_000_000_000; // 2027-01-15

    fn instants(admitted: i64, settled: i64) -> Instants {
        Instants {
            admitted,
            settled,
            answered_2xx: true,
        }
    }

    /// A call admitted before a reroute and settled after it pays the dearer
    /// side, whichever side that is: the replacement when it is dearer, the
    /// old id when the replacement is cheaper.
    #[test]
    fn a_call_that_spans_a_step_pays_the_dearer_side() {
        for (old, new, want) in [(1.0, 3.0, 3_000_000), (3.0, 1.0, 3_000_000)] {
            let (actual, _, basis) = settle_amount_at(
                &rerouted_book(old, new),
                "old",
                PriceMode::default(),
                instants(BEFORE_STEP, AFTER_STEP),
                None,
                million_in(&[]),
                Microusd::ZERO,
                0,
            );
            assert_eq!((actual, basis), (Microusd(want), CostBasis::Parsed));
        }
        // Wholly after the step: the replacement's price, cheaper or not.
        let (after, _, _) = settle_amount_at(
            &rerouted_book(3.0, 1.0),
            "old",
            PriceMode::default(),
            instants(AFTER_STEP, AFTER_STEP),
            None,
            million_in(&[]),
            Microusd::ZERO,
            0,
        );
        assert_eq!(after, Microusd(1_000_000));
    }

    /// The Gemini API's reroute is priced as the replacement when the answer
    /// names the replacement or names nothing. An answer that keeps the id
    /// asked for says the reroute did not happen, so the id's own row is
    /// taken too: here the own row (3.0) is the dearer.
    #[test]
    fn a_reroute_is_priced_as_the_replacement_unless_the_answer_keeps_the_id() {
        let (kept, _, _) = settle_amount_at(
            &rerouted_book(3.0, 1.0),
            "old",
            PriceMode::default(),
            instants(AFTER_STEP, AFTER_STEP),
            None,
            million_in(&["old"]),
            Microusd::ZERO,
            0,
        );
        assert_eq!(kept, Microusd(3_000_000));
        for answered in [&["new"][..], &[][..]] {
            let (actual, _, _) = settle_amount_at(
                &rerouted_book(3.0, 1.0),
                "old",
                PriceMode::default(),
                instants(AFTER_STEP, AFTER_STEP),
                None,
                million_in(answered),
                Microusd::ZERO,
                0,
            );
            assert_eq!(actual, Microusd(1_000_000), "{answered:?}");
        }
    }

    /// An answer naming a cheaper model leaves the charge where the book put
    /// it; one naming a dearer model the book prices raises it to that
    /// model's price. A name the book does not price is charged at its
    /// fallback: this book has none, so the charge stays; the shipped book has
    /// one, and the charge rises to it.
    #[test]
    fn an_answering_model_only_raises_the_settlement() {
        let book = rerouted_book(1.0, 1.0);
        let settle = |answered: &[&str]| {
            settle_amount_at(
                &book,
                "new",
                PriceMode::default(),
                instants(AFTER_STEP, AFTER_STEP),
                None,
                million_in(answered),
                Microusd::ZERO,
                0,
            )
            .0
        };
        assert_eq!(settle(&[]), Microusd(1_000_000));
        assert_eq!(settle(&["cheap"]), Microusd(1_000_000));
        assert_eq!(settle(&["dear"]), Microusd(9_000_000));
        assert_eq!(settle(&["nobody-priced-this"]), Microusd(1_000_000));
        assert_eq!(settle(&["new-2026-12-01"]), Microusd(1_000_000));
        let shipped = crate::pricebook::default_price_book();
        let usage = Usage {
            input_tokens: 1_000_000,
            ..Usage::default()
        };
        let (raised, _, _) = settle_amount_at(
            &shipped,
            "gpt-6-luna",
            PriceMode::default(),
            instants(AFTER_STEP, AFTER_STEP),
            None,
            million_in(&["nobody-priced-this"]),
            Microusd::ZERO,
            0,
        );
        assert_eq!(Some(raised), shipped.cost("nobody-priced-this", &usage));
        assert!(Some(raised) > shipped.cost("gpt-6-luna", &usage));
    }

    /// A settlement that falls back to the estimate (a stream with no usage
    /// block) is held to the same rules: a 2xx for an id refused after its
    /// date reprices the estimate's usage at the replacement, and a call that
    /// spans a raise reprices it at the dearer side. Never below the estimate.
    #[test]
    fn a_settlement_on_the_estimate_is_repriced_by_the_same_rules() {
        use tokenfuse_core::{AfterRetirement, Day, Lifecycle, Retirement};
        let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd, 0.0, 0.0);
        let mut book = PriceBook::new()
            .with("gone", p(1.0))
            .with("instead", p(6.0));
        book.insert_lifecycle(
            "gone",
            Lifecycle::Retires(Retirement {
                on: Some(Day::new(2026, 10, 20)),
                then: AfterRetirement::Refused,
                replacement: Some("instead".into()),
            }),
        );
        let eu = Usage {
            input_tokens: 1_000_000,
            ..Usage::default()
        };
        let estimate = crate::estimate::with_margin(p(1.0).cost(&eu));
        let (actual, _, basis) = settle_amount_at(
            &book,
            "gone",
            PriceMode::default(),
            instants(AFTER_STEP, AFTER_STEP),
            Some(&eu),
            None,
            estimate,
            0,
        );
        assert_eq!(basis, CostBasis::EstimateNoUsage);
        assert_eq!(actual, crate::estimate::with_margin(p(6.0).cost(&eu)));
        // A refusal's zero stays zero, and with no estimate usage nothing moves.
        let refused = Instants {
            answered_2xx: false,
            ..instants(AFTER_STEP, AFTER_STEP)
        };
        let (zero, _, _) = settle_amount_at(
            &book,
            "gone",
            PriceMode::default(),
            refused,
            Some(&eu),
            None,
            Microusd::ZERO,
            0,
        );
        assert_eq!(zero, Microusd::ZERO);
        let (kept, _, _) = settle_amount_at(
            &rerouted_book(1.0, 1.0),
            "new",
            PriceMode::default(),
            instants(AFTER_STEP, AFTER_STEP),
            Some(&eu),
            None,
            Microusd(5_000_000),
            0,
        );
        assert_eq!(
            kept,
            Microusd(5_000_000),
            "never below the estimate reserved"
        );
    }

    fn book_of_m() -> PriceBook {
        PriceBook::new().with("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.0, 0.0))
    }

    fn stopped_short(input_tokens: u64, output_tokens: u64) -> Option<ParsedUsage> {
        Some(ParsedUsage {
            usage: Usage {
                input_tokens,
                output_tokens,
                tool_calls: Some(2),
                ..Default::default()
            },
            truncated: false,
            complete: false,
            answered_models: Vec::new(),
            stated: Default::default(),
        })
    }

    #[test]
    fn usage_that_stopped_short_is_the_reported_input_and_the_output_cap() {
        let (actual, _, basis) = settle_amount(
            &book_of_m(),
            "m",
            stopped_short(1_000, 1),
            Microusd::from_usd(1.0),
            1_000,
        );
        assert_eq!(
            actual,
            Microusd(18_000),
            "3000 input, 15000 output at the cap"
        );
        assert_eq!(basis, CostBasis::PartialUsage);
    }

    /// The cap is what is assumed, not a ceiling on what was reported: a figure above it came
    /// from the provider, and settling under it would be the under-charge this exists to end.
    #[test]
    fn a_reported_output_above_the_cap_is_kept() {
        let (actual, _, basis) = settle_amount(
            &book_of_m(),
            "m",
            stopped_short(1_000, 5_000),
            Microusd::from_usd(1.0),
            1_000,
        );
        assert_eq!(actual, Microusd(78_000));
        assert_eq!(basis, CostBasis::PartialUsage);
    }

    /// `focusexport::to_row` reads a row's basis from its shape: token counts beside a cost read
    /// as settled, which half of this amount is not.
    #[test]
    fn usage_that_stopped_short_records_no_token_counts_and_keeps_the_observation() {
        let (_, usage, _) = settle_amount(
            &book_of_m(),
            "m",
            stopped_short(1_000, 1),
            Microusd::from_usd(1.0),
            1_000,
        );
        assert_eq!(
            usage,
            Usage {
                tool_calls: Some(2),
                ..Default::default()
            }
        );
    }

    #[test]
    fn a_refusal_has_no_cap_to_assume_so_what_it_reported_stays_parsed() {
        let parsed = stopped_short(1_000, 1);
        let (actual, usage, basis) =
            settle_amount(&book_of_m(), "m", parsed.clone(), Microusd::ZERO, 0);
        assert_eq!(actual, Microusd(3_015));
        assert_eq!(usage, parsed.unwrap().usage);
        assert_eq!(basis, CostBasis::Parsed);
    }

    #[test]
    fn complete_usage_is_never_capped() {
        let parsed = stopped_short(1_000, 1).map(|p| ParsedUsage {
            complete: true,
            ..p
        });
        let (actual, _, basis) =
            settle_amount(&book_of_m(), "m", parsed, Microusd::from_usd(1.0), 1_000);
        assert_eq!(actual, Microusd(3_015));
        assert_eq!(basis, CostBasis::Parsed);
    }

    #[test]
    fn a_truncated_body_stays_on_the_estimate_however_far_its_usage_got() {
        let parsed = stopped_short(1_000, 1).map(|p| ParsedUsage {
            truncated: true,
            ..p
        });
        let estimate = Microusd::from_usd(1.0);
        let (actual, usage, basis) = settle_amount(&book_of_m(), "m", parsed, estimate, 1_000);
        assert_eq!(actual, estimate);
        assert_eq!(usage, Usage::default());
        assert_eq!(basis, CostBasis::EstimateTruncated);
    }

    #[test]
    fn a_body_that_reported_nothing_priced_stays_on_the_estimate() {
        let estimate = Microusd::from_usd(1.0);
        let (actual, usage, basis) =
            settle_amount(&book_of_m(), "m", stopped_short(0, 0), estimate, 1_000);
        assert_eq!(actual, estimate);
        assert_eq!(usage.tool_calls, Some(2));
        assert_eq!(basis, CostBasis::EstimateNoUsage);
    }

    #[test]
    fn usage_that_stopped_short_on_a_model_with_no_price_is_the_estimate() {
        let estimate = Microusd::from_usd(1.0);
        let (actual, _, basis) = settle_amount(
            &PriceBook::new(),
            "unpriced",
            stopped_short(1_000, 1),
            estimate,
            1_000,
        );
        assert_eq!(actual, estimate);
        assert_eq!(basis, CostBasis::EstimateNoUsage);
    }

    /// The guard's half: both ledgers, the row, and the line an operator reads. It is a charge
    /// resting on an assumption, so it says so; it is not a truncation, so that counter stays.
    #[test]
    fn a_stopped_short_settlement_says_so_at_warn_and_is_not_counted_as_truncated() {
        let _serial = crate::testlog::log_lock();
        let buf = crate::testlog::captured_log();
        let start = buf.lock().unwrap().len();

        let (ledger, prices, usage, reservation) = setup();
        *usage.lock().unwrap() = stopped_short(1_000, 1);
        let keystats = Arc::new(KeyStats::default());
        let sink = Arc::new(CapturingSink::default());
        let mut g = guard(
            &ledger,
            prices,
            sink.clone(),
            "m",
            Microusd::from_usd(1.0),
            "",
            Arc::new(UnitLedger::default()),
            None,
            Arc::new(Retained::default()),
            keystats.clone(),
        );
        g.hold_run(reservation);
        g.dispatching();
        g.answered(200, usage);
        g.complete();

        assert_eq!(ledger.snapshot("r").unwrap().spent, Microusd(18_000));
        assert_eq!(keystats.snapshot().truncated_settlements.settlements, 0);
        let rec = sink
            .last
            .lock()
            .unwrap()
            .clone()
            .expect("a row was written");
        assert_eq!((rec.input_tokens, rec.output_tokens), (0, 0));
        assert_eq!(rec.cost_microusd, 18_000);
        let text = String::from_utf8_lossy(&buf.lock().unwrap()[start..]).into_owned();
        assert!(text.contains("WARN"), "{text}");
        assert!(
            text.contains("stopped short of its final usage event"),
            "{text}"
        );
        assert!(text.contains("output_cap_tokens=1000"), "{text}");
    }

    #[test]
    fn a_refused_call_that_stopped_short_is_not_given_the_cap_by_the_guard() {
        let (ledger, prices, usage, reservation) = setup();
        *usage.lock().unwrap() = stopped_short(1_000, 1);
        let mut g = guard(
            &ledger,
            prices,
            Arc::new(CapturingSink::default()),
            "m",
            Microusd::from_usd(1.0),
            "",
            Arc::new(UnitLedger::default()),
            None,
            Arc::new(Retained::default()),
            Arc::new(KeyStats::default()),
        );
        g.hold_run(reservation);
        g.dispatching();
        g.answered(429, usage);
        g.complete();
        assert_eq!(ledger.snapshot("r").unwrap().spent, Microusd(3_015));
    }

    #[test]
    fn a_parsed_result_under_the_cap_does_not_touch_the_truncation_counter() {
        let (ledger, prices, usage, reservation) = setup();
        *usage.lock().unwrap() = Some(ParsedUsage {
            usage: Usage {
                input_tokens: 1_000_000,
                ..Default::default()
            },
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let keystats = Arc::new(KeyStats::default());
        let mut g = guard(
            &ledger,
            prices,
            Arc::new(crate::sink::NullSink),
            "m",
            Microusd::from_usd(1.0),
            "",
            Arc::new(UnitLedger::default()),
            None,
            Arc::new(Retained::default()),
            keystats.clone(),
        );
        g.hold_run(reservation);
        g.dispatching();
        g.answered(200, usage);
        g.complete();

        let snap = ledger.snapshot("r").unwrap();
        assert_eq!(
            snap.spent,
            Microusd::from_usd(3.0),
            "priced from the real usage, not the estimate"
        );
        assert_eq!(keystats.snapshot().truncated_settlements.settlements, 0);
    }

    #[test]
    fn a_body_under_the_cap_with_no_usage_settles_the_estimate_without_counting_as_truncated() {
        let (ledger, prices, usage, reservation) = setup();
        *usage.lock().unwrap() = Some(ParsedUsage {
            usage: Usage::default(),
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        let keystats = Arc::new(KeyStats::default());
        let mut g = guard(
            &ledger,
            prices,
            Arc::new(crate::sink::NullSink),
            "m",
            Microusd::from_usd(1.0),
            "",
            Arc::new(UnitLedger::default()),
            None,
            Arc::new(Retained::default()),
            keystats.clone(),
        );
        g.hold_run(reservation);
        g.dispatching();
        g.answered(200, usage);
        g.complete();

        let snap = ledger.snapshot("r").unwrap();
        assert_eq!(
            snap.spent,
            Microusd::from_usd(1.0),
            "the estimate: the body genuinely carried nothing to price"
        );
        assert_eq!(
            keystats.snapshot().truncated_settlements.settlements,
            0,
            "not the cap's doing, so it must not count as a truncated settlement"
        );
    }

    // -- invariant 50: one owner, five states, an unknown outcome is retained

    fn rig() -> Rig {
        let ledger = Arc::new(Ledger::new());
        ledger
            .open_run("r", Microusd::from_usd(5.0), None)
            .expect("opens");
        let units = Arc::new(UnitLedger::new(std::collections::HashMap::from([(
            "treasury".to_string(),
            Microusd::from_usd(10.0),
        )])));
        Rig {
            ledger,
            units,
            retained: Arc::new(Retained::default()),
            sink: Arc::new(CapturingSink::default()),
            slot: Arc::new(Mutex::new(None)),
        }
    }

    fn rig_guard(rig: &Rig) -> SettleGuard {
        let prices =
            Arc::new(PriceBook::new().with("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.0, 0.0)));
        let now = now_millis();
        let ur = rig
            .units
            .try_reserve("treasury", Microusd::from_usd(1.0), now)
            .unwrap()
            .expect("capped unit reserves");
        let reservation = rig.ledger.reserve("r", Microusd::from_usd(1.0)).unwrap();
        let mut g = SettleGuard::new(
            Arc::new(crate::ledger_backend::LocalLedger(rig.ledger.clone())),
            rig.units.clone(),
            prices,
            rig.sink.clone(),
            Arc::new(KeyStats::default()),
            rig.retained.clone(),
            "r".into(),
            Microusd::from_usd(1.0),
            1_000,
            CallAttribution {
                model: "m".into(),
                unit: "treasury".into(),
                ..Default::default()
            },
            Some(ur),
        );
        g.hold_run(reservation);
        g
    }

    /// E13. A guard dropped while the provider holds the request (never
    /// answered) neither settles nor releases: both ledgers stay reserved at
    /// the estimate, the registry gets exactly one entry, and one `warn`
    /// names the run, the reservation, the amount and the unit (D7).
    ///
    /// Compile-red at e25835c: `Retained`, `RetainedReservation` and
    /// `AppState.retained` do not exist there.
    #[test]
    fn a_guard_dropped_while_the_provider_holds_the_request_retains_and_warns() {
        let _serial = crate::testlog::log_lock();
        let buf = crate::testlog::captured_log();
        let start = buf.lock().unwrap().len();

        let r = rig();
        {
            let mut g = rig_guard(&r);
            g.dispatching();
            // dropped here, still `Unknown`
        }

        let snap = r.ledger.snapshot("r").unwrap();
        assert_eq!(snap.reserved, Microusd::from_usd(1.0));
        assert_eq!(snap.spent, Microusd::ZERO);
        assert_eq!(
            r.units.reserved("treasury", now_millis()),
            Microusd::from_usd(1.0)
        );
        assert_eq!(r.units.spent("treasury", now_millis()), Microusd::ZERO);
        assert_eq!(r.retained.len(), 1);
        let entry = &r.retained.for_run("r")[0];
        assert_eq!(entry.run.amount, Microusd::from_usd(1.0));
        assert_eq!(entry.unit.as_ref().unwrap().unit, "treasury");
        assert!(r.sink.all.lock().unwrap().is_empty(), "no row: D6");

        let text = String::from_utf8_lossy(&buf.lock().unwrap()[start..]).into_owned();
        assert!(text.contains("WARN"), "{text}");
        assert!(
            text.contains("retained: the request was handed to the provider"),
            "{text}"
        );
        assert!(text.contains("run=r reservation="), "{text}");
        assert!(text.contains("amount_microusd=1000000"), "{text}");
        assert!(text.contains("unit=treasury"), "{text}");
        assert!(text.contains("listed=true"), "{text}");
    }

    fn journal_dir(name: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("tf-settle-journal-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// D8.1. The retained record carries the call's attribution, on disk and in the registry,
    /// so an observed closure's `allow` row names the agent, key and unit the call had.
    #[test]
    fn a_retained_reservation_journals_the_calls_attribution() {
        let dir = journal_dir("attribution");
        let mut r = rig();
        r.retained = Arc::new(Retained::with_journal(
            crate::retainedjournal::Journal::open(&dir).unwrap(),
        ));
        {
            let mut g = rig_guard(&r);
            g.attribution.agent_id = "agent://acme/bot".into();
            g.attribution.key_id = "k-ops".into();
            g.dispatching();
        }
        let expected = crate::retainedjournal::RowAttribution {
            agent_id: "agent://acme/bot".into(),
            key_id: "k-ops".into(),
            unit: "treasury".into(),
            ..Default::default()
        };
        let held = r.retained.for_run("r")[0].clone();
        assert_eq!(held.attribution.as_ref(), Some(&expected));
        let read = crate::retainedjournal::read(&dir).unwrap();
        assert_eq!(read.records[0].attribution.as_ref(), Some(&expected));
        assert_eq!(read.records[0].revision(), held.revision);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// W03. A retained reservation is appended to the journal before the guard returns, with
    /// the handle a restart needs, and a fresh process reading that journal holds the same
    /// liability on the run and on the unit.
    #[test]
    fn a_retained_reservation_is_journaled_and_a_fresh_process_holds_it_again() {
        let _serial = crate::testlog::log_lock();
        let buf = crate::testlog::captured_log();
        let start = buf.lock().unwrap().len();
        let dir = journal_dir("retain");
        let mut r = rig();
        r.retained = Arc::new(Retained::with_journal(
            crate::retainedjournal::Journal::open(&dir).unwrap(),
        ));
        {
            let mut g = rig_guard(&r);
            g.dispatching();
        }
        let held = r.retained.for_run("r")[0].clone();
        let read = crate::retainedjournal::read(&dir).unwrap();
        assert_eq!(read.records.len(), 1);
        assert_eq!(read.records[0].run, held.run);
        assert_eq!(read.records[0].unit, held.unit);
        assert_eq!(read.records[0].retained_at_millis, held.retained_at_millis);
        let text = String::from_utf8_lossy(&buf.lock().unwrap()[start..]).into_owned();
        assert!(text.contains("journaled=Some(true)"), "{text}");

        let ledger = Arc::new(Ledger::new());
        let units = Arc::new(UnitLedger::new(std::collections::HashMap::from([(
            "treasury".to_string(),
            Microusd::from_usd(10.0),
        )])));
        let fresh = Retained::default();
        crate::retainedjournal::replay(
            read,
            &crate::ledger_backend::LocalLedger(ledger.clone()),
            &units,
            &fresh,
            now_millis(),
        );
        assert_eq!(
            ledger.snapshot("r").unwrap().reserved,
            Microusd::from_usd(1.0)
        );
        assert_eq!(
            units.reserved("treasury", now_millis()),
            Microusd::from_usd(1.0)
        );
        assert_eq!(fresh.for_run("r")[0].run, held.run);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// W03. The registry's cap bounds what is LISTED, never what is held or journaled: a
    /// reservation retained past the cap is still written, so a restart still counts it.
    #[test]
    fn a_reservation_retained_past_the_registry_cap_is_still_journaled() {
        let _serial = crate::testlog::log_lock();
        let dir = journal_dir("cap");
        let mut r = rig();
        r.retained = Arc::new(Retained::with_journal(
            crate::retainedjournal::Journal::open(&dir).unwrap(),
        ));
        let filler = RetainedReservation {
            run: r.ledger.reserve("r", Microusd(1)).unwrap(),
            unit: None,
            model: "m".into(),
            retained_at_millis: 0,
            revision: String::new(),
            attribution: None,
        };
        for _ in 0..MAX_RETAINED {
            assert!(r.retained.push(filler.clone()));
        }
        let terminal = {
            let mut g = rig_guard(&r);
            g.dispatching();
            g.settle_now()
        };
        assert!(matches!(
            terminal,
            Some(Terminal::Retained { listed: false, .. })
        ));
        let read = crate::retainedjournal::read(&dir).unwrap();
        assert_eq!(read.records.len(), 1);
        assert_eq!(read.records[0].run.amount, Microusd::from_usd(1.0));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// W03. A journal write that fails keeps the reservation outstanding in this process and
    /// says, at error, naming the path, that it will not survive a restart.
    #[test]
    fn a_journal_write_that_fails_is_an_error_and_the_liability_is_still_held() {
        let _serial = crate::testlog::log_lock();
        let buf = crate::testlog::captured_log();
        let start = buf.lock().unwrap().len();
        let dir = journal_dir("fails");
        let mut r = rig();
        r.retained = Arc::new(Retained::with_journal(
            crate::retainedjournal::Journal::open(&dir).unwrap(),
        ));
        {
            let mut g = rig_guard(&r);
            // A record over the line bound is the one write failure a test can force as root.
            g.attribution.model = "m".repeat(crate::retainedjournal::MAX_LINE_BYTES);
            g.dispatching();
        }
        assert_eq!(r.retained.journal_failures(), 1);
        assert_eq!(r.retained.len(), 1);
        assert_eq!(
            r.ledger.snapshot("r").unwrap().reserved,
            Microusd::from_usd(1.0)
        );
        assert!(crate::retainedjournal::read(&dir)
            .unwrap()
            .records
            .is_empty());
        let text = String::from_utf8_lossy(&buf.lock().unwrap()[start..]).into_owned();
        assert!(text.contains("ERROR"), "{}", &text[..text.len().min(2000)]);
        assert!(text.contains("will NOT survive a restart"));
        assert!(text.contains(crate::retainedjournal::FILE_NAME));
        assert!(text.contains("journaled=Some(false)"));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A real exporter on a private file, and the `call_retained` lines it holds.
    fn bus(name: &str) -> (Arc<EventExporter>, std::path::PathBuf) {
        let dir = journal_dir(&format!("bus-{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.ndjson");
        let exporter = EventExporter::open(path.to_str().unwrap()).unwrap();
        (Arc::new(exporter), path)
    }

    fn call_retained_on(path: &std::path::Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|e| e["type"] == "call_retained")
            .collect()
    }

    /// D10. Of the five states a guard can end in, only `Unknown` retains, and only a retained
    /// call is on the bus as `call_retained`: a release, a refusal and a settled answer write
    /// none, through one exporter, so the one line there is the unknown one.
    #[test]
    fn only_an_unknown_outcome_writes_a_call_retained() {
        let _serial = crate::testlog::log_lock();
        let (events, path) = bus("five-states");
        for state in ["NotDispatched", "NotSent", "Refused", "Started", "Unknown"] {
            let r = rig();
            let mut g = rig_guard(&r);
            g.attribution.agent_id = "agent://acme/bot".into();
            let mut g = g.reporting_retained_to(&events, &[], None);
            match state {
                "NotDispatched" => {}
                "NotSent" => {
                    g.dispatching();
                    g.not_sent();
                }
                "Refused" | "Started" => {
                    g.dispatching();
                    let status = if state == "Refused" { 429 } else { 200 };
                    g.answered(status, r.slot.clone());
                }
                _ => g.dispatching(),
            }
            g.settle_now();
            drop(g);
        }
        let on_bus = call_retained_on(&path);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
        assert_eq!(on_bus.len(), 1, "{on_bus:?}");
        assert_eq!(on_bus[0]["run_id"], "r");
        assert_eq!(on_bus[0]["agent_id"], "agent://acme/bot");
        assert_eq!(on_bus[0]["data"]["amount_microusd"], 1_000_000);
        assert_eq!(on_bus[0]["data"]["unit"], "treasury");
    }

    /// D10. `journaled` is whether the record reached the journal: a configured journal whose
    /// write failed is `false`, the same answer as no journal at all, because either way the
    /// reservation does not survive a restart.
    #[test]
    fn a_retained_call_whose_journal_write_failed_says_it_was_not_journaled() {
        let _serial = crate::testlog::log_lock();
        let dir = journal_dir("write-fails-journal");
        let (events, path) = bus("write-fails");
        let mut r = rig();
        r.retained = Arc::new(Retained::with_journal(
            crate::retainedjournal::Journal::open(&dir).unwrap(),
        ));
        {
            let mut g = rig_guard(&r);
            g.attribution.agent_id = "agent://acme/bot".into();
            // Over the journal's line bound: the one write failure a test can force as root.
            g.attribution.model = "m".repeat(crate::retainedjournal::MAX_LINE_BYTES);
            let mut g = g.reporting_retained_to(&events, &[], None);
            g.dispatching();
        }
        let on_bus = call_retained_on(&path);
        std::fs::remove_dir_all(path.parent().unwrap()).ok();
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(r.retained.journal_failures(), 1);
        assert_eq!(on_bus.len(), 1);
        assert_eq!(on_bus[0]["data"]["journaled"], false);
        assert_eq!(on_bus[0]["data"]["listed"], true);
    }

    /// E14. A guard dropped before dispatch releases both halves at zero and
    /// writes no row. Compile-red at e25835c: the new `SettleGuard::new`
    /// signature does not exist there.
    #[test]
    fn a_guard_dropped_before_dispatch_releases_both_ledgers_and_writes_no_row() {
        let _serial = crate::testlog::log_lock();
        let buf = crate::testlog::captured_log();
        let start = buf.lock().unwrap().len();

        let r = rig();
        {
            let _g = rig_guard(&r);
            // dropped here without `dispatching()`: still NotDispatched
        }

        let snap = r.ledger.snapshot("r").unwrap();
        assert_eq!(snap.reserved, Microusd::ZERO);
        assert_eq!(snap.spent, Microusd::ZERO);
        assert_eq!(r.units.reserved("treasury", now_millis()), Microusd::ZERO);
        assert_eq!(r.units.spent("treasury", now_millis()), Microusd::ZERO);
        assert!(r.retained.is_empty());
        assert!(r.sink.all.lock().unwrap().is_empty());
        let text = String::from_utf8_lossy(&buf.lock().unwrap()[start..]).into_owned();
        assert!(!text.contains("retained:"), "{text}");
    }

    /// E15. A guard holding only the unit half (no run reservation ever
    /// taken) releases the unit half on drop and leaves the run ledger
    /// untouched.
    #[test]
    fn a_guard_holding_only_the_unit_half_releases_it_on_drop() {
        let r = rig();
        let prices =
            Arc::new(PriceBook::new().with("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.0, 0.0)));
        let now = now_millis();
        let ur = r
            .units
            .try_reserve("treasury", Microusd::from_usd(1.0), now)
            .unwrap()
            .expect("capped unit reserves");
        {
            let _g = SettleGuard::new(
                Arc::new(crate::ledger_backend::LocalLedger(r.ledger.clone())),
                r.units.clone(),
                prices,
                r.sink.clone(),
                Arc::new(KeyStats::default()),
                r.retained.clone(),
                "r".into(),
                Microusd::from_usd(1.0),
                1_000,
                CallAttribution {
                    model: "m".into(),
                    unit: "treasury".into(),
                    ..Default::default()
                },
                Some(ur),
            );
            // no hold_run: the run half was never taken. Dropped here.
        }
        assert_eq!(r.units.reserved("treasury", now_millis()), Microusd::ZERO);
        assert_eq!(r.units.spent("treasury", now_millis()), Microusd::ZERO);
        let snap = r.ledger.snapshot("r").unwrap();
        assert_eq!(snap.reserved, Microusd::ZERO);
        assert_eq!(snap.steps, 0);
        assert!(r.retained.is_empty());
        assert!(r.sink.all.lock().unwrap().is_empty());
    }

    /// E16. `not_sent` releases both halves at zero and writes no row, and
    /// `settle_now` answers `Some(Terminal::Released)` at the point of the
    /// explicit call, not only on drop.
    #[test]
    fn a_guard_told_the_send_failed_releases_both_and_writes_no_row() {
        let r = rig();
        let mut g = rig_guard(&r);
        g.dispatching();
        g.not_sent();
        assert_eq!(g.settle_now(), Some(Terminal::Released));
        drop(g);

        let snap = r.ledger.snapshot("r").unwrap();
        assert_eq!(snap.reserved, Microusd::ZERO);
        assert_eq!(snap.spent, Microusd::ZERO);
        assert_eq!(r.units.reserved("treasury", now_millis()), Microusd::ZERO);
        assert_eq!(r.units.spent("treasury", now_millis()), Microusd::ZERO);
        assert!(r.retained.is_empty());
        assert!(r.sink.all.lock().unwrap().is_empty());
    }

    /// E17. A second `settle_now` after the first, and a `Drop` after that,
    /// change nothing: the guard settles exactly once. The RUN ledger is
    /// shielded a second time by invariant 49's own exactly-once; the UNIT
    /// ledger has no such guard of its own, which is why this reads the unit
    /// (not 6_000_000) as the assertion that can actually go red.
    #[test]
    fn a_second_settle_of_one_guard_changes_nothing() {
        let r = rig();
        let mut g = rig_guard(&r);
        *r.slot.lock().unwrap() = Some(ParsedUsage {
            usage: Usage {
                input_tokens: 1_000_000,
                ..Default::default()
            },
            truncated: false,
            complete: true,
            answered_models: Vec::new(),
            stated: Default::default(),
        });
        g.dispatching();
        g.answered(200, r.slot.clone());

        let first = g.settle_now();
        let second = g.settle_now();
        drop(g);

        assert_eq!(
            first,
            Some(Terminal::Settled {
                actual: Microusd(3_000_000),
                usage: Usage {
                    input_tokens: 1_000_000,
                    ..Default::default()
                },
                basis: CostBasis::Parsed,
            })
        );
        assert_eq!(second, None);
        let snap = r.ledger.snapshot("r").unwrap();
        assert_eq!(snap.spent, Microusd(3_000_000));
        assert_eq!(snap.reserved, Microusd::ZERO);
        assert_eq!(
            r.units.spent("treasury", now_millis()),
            Microusd(3_000_000),
            "not 6_000_000: a second settle must not charge the unit twice"
        );
        assert_eq!(r.sink.all.lock().unwrap().len(), 1);
    }

    /// E18. The run and the unit ledgers agree in every terminal state:
    /// `reserved == 0` on one side exactly when it is on the other, and the
    /// two `spent` figures always match. Only `Unknown` leaves both
    /// outstanding.
    #[test]
    fn the_run_and_unit_ledgers_agree_in_every_terminal_state() {
        // The `Unknown` row writes a `retained:` warn into the process-wide
        // captured log; serialised so E13/E14's reads of that buffer never
        // count this test's line.
        let _serial = crate::testlog::log_lock();
        struct Row {
            name: &'static str,
            status: Option<u16>,
            slot: Option<ParsedUsage>,
            not_sent: bool,
        }
        let rows = [
            Row {
                name: "NotDispatched",
                status: None,
                slot: None,
                not_sent: false,
            },
            Row {
                name: "NotSent",
                status: None,
                slot: None,
                not_sent: true,
            },
            Row {
                name: "Refused, no usage",
                status: Some(429),
                slot: None,
                not_sent: false,
            },
            Row {
                name: "Refused, priced usage",
                status: Some(429),
                slot: Some(ParsedUsage {
                    usage: Usage {
                        input_tokens: 1_000_000,
                        ..Default::default()
                    },
                    truncated: false,
                    complete: true,
                    answered_models: Vec::new(),
                    stated: Default::default(),
                }),
                not_sent: false,
            },
            Row {
                name: "Started, no usage",
                status: Some(200),
                slot: None,
                not_sent: false,
            },
            Row {
                name: "Started, priced usage",
                status: Some(200),
                slot: Some(ParsedUsage {
                    usage: Usage {
                        input_tokens: 1_000_000,
                        ..Default::default()
                    },
                    truncated: false,
                    complete: true,
                    answered_models: Vec::new(),
                    stated: Default::default(),
                }),
                not_sent: false,
            },
            Row {
                name: "Started, truncated",
                status: Some(200),
                slot: Some(ParsedUsage {
                    usage: Usage {
                        input_tokens: 500_000,
                        ..Default::default()
                    },
                    truncated: true,
                    complete: false,
                    answered_models: Vec::new(),
                    stated: Default::default(),
                }),
                not_sent: false,
            },
            Row {
                name: "Unknown",
                status: None,
                slot: None,
                not_sent: false,
            },
        ];
        let expected_spent = [
            Microusd::ZERO,
            Microusd::ZERO,
            Microusd::ZERO,
            Microusd(3_000_000),
            Microusd::from_usd(1.0),
            Microusd(3_000_000),
            Microusd::from_usd(1.0),
            Microusd::ZERO,
        ];
        for (row, &expect) in rows.iter().zip(expected_spent.iter()) {
            let r = rig();
            let mut g = rig_guard(&r);
            match row.status {
                None if !row.not_sent => {
                    // NotDispatched or Unknown: leave the state as constructed.
                    if row.name == "Unknown" {
                        g.dispatching();
                    }
                }
                None => {
                    g.dispatching();
                    g.not_sent();
                }
                Some(status) => {
                    let slot: UsageSlot = Arc::new(Mutex::new(row.slot.clone()));
                    g.dispatching();
                    g.answered(status, slot);
                }
            }
            g.settle_now();
            let run_snap = r.ledger.snapshot("r").unwrap();
            let unit_reserved_zero = r.units.reserved("treasury", now_millis()) == Microusd::ZERO;
            assert_eq!(
                run_snap.reserved == Microusd::ZERO,
                unit_reserved_zero,
                "{}: run.reserved={:?} unit.reserved_zero={}",
                row.name,
                run_snap.reserved,
                unit_reserved_zero
            );
            assert_eq!(
                run_snap.spent,
                r.units.spent("treasury", now_millis()),
                "{}",
                row.name
            );
            assert_eq!(run_snap.spent, expect, "{}", row.name);
            if row.name == "Unknown" {
                assert_eq!(run_snap.reserved, Microusd::from_usd(1.0), "{}", row.name);
                assert_eq!(r.retained.len(), 1, "{}", row.name);
            } else {
                assert_eq!(run_snap.reserved, Microusd::ZERO, "{}", row.name);
            }
        }
    }

    /// E19. `disposition` names exactly the rule the spec's table gives: the
    /// pure function is one match, so a planted fault there is one token.
    #[test]
    fn every_state_has_the_disposition_the_rule_names() {
        assert_eq!(
            disposition(CallOutcome::NotDispatched),
            Disposition::Release
        );
        assert_eq!(disposition(CallOutcome::NotSent), Disposition::Release);
        assert_eq!(disposition(CallOutcome::Unknown), Disposition::Retain);
        assert_eq!(
            disposition(CallOutcome::Refused),
            Disposition::Charge {
                unmeasured_is_estimate: false
            }
        );
        assert_eq!(
            disposition(CallOutcome::Started),
            Disposition::Charge {
                unmeasured_is_estimate: true
            }
        );
    }
}
