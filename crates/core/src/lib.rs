//! TokenFuse core domain: money, pricing, the reserve/settle ledger, and policy
//! evaluation. Pure logic with no I/O — the gateway and future packs build on
//! this. The one exception is [`skill`], which reads the folder it takes the
//! digest of and writes its lock (invariant 184). See `docs/02-architecture.md` for the design and ADRs.

pub mod agent_event;
pub mod audit;
pub mod backtest;
pub mod breaker;
pub mod cache;
pub mod checkpoint;
pub mod compliance;
pub mod dlp;
pub mod firewallstats;
pub mod injection;
pub mod jcs;
pub mod ledger;
pub mod loops;
pub mod mcp;
pub mod mcpexposure;
pub mod mcpreport;
pub mod money;
pub mod onereading;
pub mod outcomes;
pub mod policy;
pub mod pricing;
pub mod runcost;
pub mod savings;
pub mod secretbroker;
pub mod skill;
pub mod skillscan;
pub mod taint;
pub mod timefmt;

pub use audit::AuditEntry;
pub use backtest::{backtest, BacktestPolicy, BacktestReport};
pub use breaker::{BreakerReason, BreakerVerdict};
pub use cache::{CacheConfig, CacheMode, HashEmbedder, SemanticCache};
pub use compliance::{
    compute_compliance, compute_compliance_from_counts, ComplianceReport, ControlEvidence,
    ControlMapping, Enforcement, RelevantFramework, CATALOG, DISCLAIMER, FRAMEWORK_VERSIONS,
    RELEVANT_FRAMEWORKS,
};
pub use dlp::DlpMode;
pub use ledger::{
    BudgetBasis, BudgetError, ChainLink, Ledger, OpenError, Opened, Outstanding, ParentDisposition,
    Reservation, Restored, RunInfo, RunSnapshot, Settlement,
};
pub use loops::{AnomalyConfig, Growth, ToolCall, Window};
pub use mcpreport::{to_sarif, Finding, ScanReport, Severity};
pub use money::Microusd;
pub use outcomes::{compute_outcomes, OutcomeRow};
pub use policy::{evaluate, Decision, Evaluation, Mode, Policy};
pub use pricing::{
    AfterRetirement, CacheFloor, Day, Lifecycle, LongContext, ModelPrice, Phase, PriceBook,
    PriceStep, Retirement, Schedule, Usage, MAX_SERVED_BY_DEPTH,
};
pub use savings::{compute_savings, SavingsReport};
pub use secretbroker::{
    inject_secrets, parse_scope_spec, Injection, InvalidScopeSpec, Resolved, ScopeRule, SecretVault,
};
pub use taint::{FirewallMode, Labels, TaintRule};
