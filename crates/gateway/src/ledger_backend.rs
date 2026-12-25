//! The ledger authority behind the gateway, abstracted so it can be either the
//! in-process [`tokenfuse_core::Ledger`] (default) or a raft-replicated ledger
//! shared across gateways (the `cluster` feature).
//!
//! Reserve/open/snapshot are `async` because a replicated backend must reach
//! consensus before answering. `settle` stays synchronous and fire-and-forget:
//! it needs no result and must be callable from `SettleGuard::drop` (which can't
//! await) — the local backend settles inline, the raft backend spawns the write.
//!
//! # Before you add a dimension here
//!
//! A new field on the replicated ledger's state is a raft and schema-identity
//! decision, not a routine edit (CLAUDE.md invariant 5), and the reason is not
//! visible from this file.
//!
//! Adding one compiles, and every test in the workspace passes, because every
//! test builds a fresh state machine. A deployed node does not: `LedgerState`
//! is written to redb as `serde_json` and nothing in
//! `crates/cluster/src/types.rs` carries `#[serde(default)]`, so a node with a
//! durable store cannot read back what it wrote under the old shape. It comes
//! up having lost every budget and every reservation, with no error, and the
//! first symptom anybody sees is a breaker that stopped breaking.
//!
//! `scripts/replicated-shape.sh` pins that shape and fails when it moves. It is
//! not there to refuse the change: it is there so the migration, the defaults
//! and the snapshot compatibility get chosen deliberately, and so the commit
//! that changes the schema is the commit that says what happens to a node
//! holding the old one on disk.
//!
//! Adding a METHOD to the trait below needs none of this: it fails to compile
//! until both backends implement it, which is loud enough on its own.

use async_trait::async_trait;
use tokenfuse_core::{
    BudgetBasis, BudgetError, Ledger, Microusd, OpenError, Opened, Reservation, RunSnapshot,
};

/// A budget ledger the gateway can reserve/settle against.
#[async_trait]
pub trait LedgerBackend: Send + Sync {
    /// Register a run with its budget (and optional parent for hierarchy).
    /// `Err` is D2: the declaration would move the run or is impossible; the
    /// backend changed nothing.
    async fn open_run(
        &self,
        run_id: &str,
        budget: Microusd,
        parent: Option<&str>,
    ) -> Result<Opened, OpenError>;

    /// [`LedgerBackend::open_run`] with whose word the budget is (invariant 135).
    ///
    /// A `Caller` declaration on an open run may lower the run's budget and
    /// never raise it; the refused raise comes back in `Opened::raise_refused`.
    /// This default reads the held budget and then opens at the lower figure,
    /// which is not atomic with the write: a backend that can do the check
    /// under its own lock overrides it (the in-process one does).
    async fn open_run_as(
        &self,
        run_id: &str,
        budget: Microusd,
        parent: Option<&str>,
        basis: BudgetBasis,
    ) -> Result<Opened, OpenError> {
        let (effective, raise_refused) = match (basis, self.snapshot(run_id).await) {
            (BudgetBasis::Caller, Some(held)) if budget > held.budget => {
                (held.budget, Some(budget))
            }
            _ => (budget, None),
        };
        let mut opened = self.open_run(run_id, effective, parent).await?;
        opened.budget = effective;
        opened.raise_refused = raise_refused;
        Ok(opened)
    }

    /// Reserve `estimate` if it fits the budget; otherwise return the error.
    async fn reserve(&self, run_id: &str, estimate: Microusd) -> Result<Reservation, BudgetError>;

    /// Reserve without a budget check (shadow/warn modes record but never block).
    async fn reserve_unchecked(&self, run_id: &str, estimate: Microusd) -> Reservation;

    /// The refusal `reserve` would make, without reserving. Shadow and warn
    /// ask this before `reserve_unchecked` so the header and the
    /// `breaker_shadow` event describe the same refusal enforce would have
    /// made. `None` when the call fits or the run is unknown.
    async fn would_exceed(&self, run_id: &str, estimate: Microusd) -> Option<BudgetError>;

    /// Current accounting for a run, if known.
    async fn snapshot(&self, run_id: &str) -> Option<RunSnapshot>;

    /// All known runs and their accounting (backs the observability API).
    async fn list_runs(&self) -> Vec<(String, RunSnapshot)>;

    /// Settle a reservation with its actual cost. Fire-and-forget: no result,
    /// callable from a non-async `Drop`.
    fn settle(&self, reservation: &Reservation, actual: Microusd);

    /// Seed a run's committed spend from the Cloud control plane before its
    /// first admission in this process (invariant 70), the run-level twin of
    /// `UnitLedger::seed_month`. `true` only if it actually applied: the run
    /// must be open and must have neither spend nor a reservation here yet.
    ///
    /// The `cluster` (raft) backend does not implement this: seeding a
    /// replicated run's `spent` from a value the state machine never
    /// computed is a schema-identity decision of its own (see this file's
    /// top-of-file note on invariant 5), not one this change makes. A
    /// gateway running the HA backend keeps today's behaviour: every run
    /// starts its spend at zero after a restart. Named rather than silent,
    /// the same posture invariant 49's own text already takes for that
    /// backend (the default images, `stack-k8s` and `stack-single` do
    /// not build the `cluster` feature; `release.yml` publishes it only as the
    /// separate `-cluster` image).
    async fn seed_spend(&self, run_id: &str, amount: Microusd, generation: u64) -> bool;

    /// Put reservations a previous process retained (invariant 50) back on this ledger with
    /// their original ids, chains and generations, from the retained-reservation journal
    /// (`crate::retainedjournal`). Synchronous: called once at startup, before the listener
    /// binds. `None` when the backend does not support it (raft: see its impl).
    fn restore_outstanding(
        &self,
        entries: &[tokenfuse_core::Outstanding],
    ) -> Option<tokenfuse_core::Restored>;

    /// The parent the ledger holds for the last link of a reservation's chain, which the
    /// journal records beside the reservation (`tokenfuse_core::Outstanding::tail_parent`).
    /// Synchronous and local: called from `SettleGuard::drop`.
    fn tail_parent(&self, reservation: &Reservation) -> Option<String>;
}

/// The default in-process backend: a thin async wrapper over the sync `Ledger`.
pub struct LocalLedger(pub std::sync::Arc<Ledger>);

#[async_trait]
impl LedgerBackend for LocalLedger {
    async fn open_run(
        &self,
        run_id: &str,
        budget: Microusd,
        parent: Option<&str>,
    ) -> Result<Opened, OpenError> {
        self.0.open_run(run_id, budget, parent)
    }

    async fn open_run_as(
        &self,
        run_id: &str,
        budget: Microusd,
        parent: Option<&str>,
        basis: BudgetBasis,
    ) -> Result<Opened, OpenError> {
        self.0.open_run_as(run_id, budget, parent, basis)
    }

    async fn reserve(&self, run_id: &str, estimate: Microusd) -> Result<Reservation, BudgetError> {
        self.0.reserve(run_id, estimate)
    }

    async fn reserve_unchecked(&self, run_id: &str, estimate: Microusd) -> Reservation {
        self.0.reserve_unchecked(run_id, estimate)
    }

    async fn would_exceed(&self, run_id: &str, estimate: Microusd) -> Option<BudgetError> {
        self.0.would_exceed(run_id, estimate)
    }

    async fn snapshot(&self, run_id: &str) -> Option<RunSnapshot> {
        self.0.snapshot(run_id)
    }

    async fn list_runs(&self) -> Vec<(String, RunSnapshot)> {
        self.0.list_runs()
    }

    fn settle(&self, reservation: &Reservation, actual: Microusd) {
        if let tokenfuse_core::Settlement::NotOutstanding = self.0.settle(reservation, actual) {
            tracing::debug!(
                id = reservation.id,
                run = %reservation.run_id,
                "settle ignored: not outstanding"
            );
        }
    }

    async fn seed_spend(&self, run_id: &str, amount: Microusd, generation: u64) -> bool {
        self.0.seed_spend(run_id, amount, generation)
    }

    fn restore_outstanding(
        &self,
        entries: &[tokenfuse_core::Outstanding],
    ) -> Option<tokenfuse_core::Restored> {
        Some(self.0.restore_outstanding(entries))
    }

    fn tail_parent(&self, reservation: &Reservation) -> Option<String> {
        self.0.tail_parent(reservation)
    }
}
