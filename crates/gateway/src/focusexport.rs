//! `tokenfuse focus-export --traces <dir-or-glob> --out <file.csv> [--from RFC3339] [--to RFC3339]`
//!
//! Exports the Parquet call trace as a FOCUS 1.2-style CSV (FinOps Open Cost &
//! Usage Specification) — one row per LLM call — so a bank/FinOps team can load
//! LLM agent spend into the same tooling they already use for cloud spend.
//!
//! Read-only: this reads the already-written trace via the same DataFusion path
//! as `tokenfuse sql` ([`crate::sqlq`]). It never touches the enforcement hot
//! path (`proxy.rs` / `tokenfuse_core::breaker`).
//!
//! ## Column sourcing
//!
//! Every column is derived from the ACTUAL `calls` Parquet schema
//! ([`crate::sink::ParquetSink`]) — nothing is invented. A few FOCUS-shaped
//! columns have no matching source field today and are always emitted empty,
//! rather than synthesized:
//!   - `x_parent_run_id`: sourced from `CallRecord.parent_run_id` (P3,
//!     agent-passport SPEC.md §3.2) — the run's `X-Fuse-Parent-Run-Id`
//!     header, now written to the trace (see `crate::sink::CallRecord`).
//!     `COALESCE(parent_run_id, '')` in [`load_records`] keeps this `""` for
//!     rows from a pre-P3 trace file that lacks the column (schema
//!     evolution, same pattern as `agent_id` below) as well as for rows that
//!     genuinely had no parent.
//!   - `x_outcome`: sourced from `CallRecord.outcome` (P4, unit economics) —
//!     the raw, per-call `X-Fuse-Outcome` value. `""` for rows from a pre-P4
//!     trace file (schema evolution, same `COALESCE` pattern) as well as for
//!     calls that never set the header. This is the raw per-call capture, not
//!     the "last non-empty per run" aggregation `tokenfuse outcomes` computes
//!     — see `tokenfuse_core::outcomes`.
//!   - `x_unit`: sourced from `CallRecord.unit` (docs/20-identity-map.md
//!     section 4) - the business unit resolved server-side from the identity
//!     map. `""` for rows from a pre-unit trace file (schema evolution, same
//!     `COALESCE` pattern) as well as for calls the map did not match.
//!   - `x_tool_calls`: sourced from `CallRecord.tool_calls` (I1,
//!     docs/21-tool-runs.md) - the count of tool calls the model emitted in
//!     that call's response. Blank (not `"0"`) for rows from a pre-I1 trace
//!     file (schema evolution) as well as for a call whose response body
//!     never parsed; a real, observed zero renders as `"0"`, distinguishable
//!     from the blank "we don't know" case.
//!   - `x_key_id`: sourced from `CallRecord.key_id` (invariant 81) - the
//!     client credential the call was made with, resolved server-side from
//!     `x-fuse-key`, never written by the caller. `""` when client keys are
//!     off, and for a row from a trace file written before the column
//!     existed (schema evolution, same `COALESCE` pattern).
//!   - `x_block_reason`: the Breaker reason's wire string on a blocked row
//!     (invariant 81), so non-empty exactly when `x_blocked` is `true`;
//!     `""` on every other row, including a policy plane's own refusal
//!     (`wardryx_deny`/`wardryx_hold`), which is not a Breaker block.
//!   - `x_identity_reason`: the identity check's finding (invariant 87),
//!     `CallRecord.identity_reason`: on a row refused for identity, which
//!     check refused it (`x_block_reason` says only `identity_mismatch`); on
//!     a row `TOKENFUSE_IDENTITY_STRICT=warn` forwarded anyway, the reason it
//!     would have been refused. Such a forwarded row is still an admitted,
//!     spent call filed under the agent id it claimed, as warn mode records
//!     what it would do without doing it; this column is how a reader tells
//!     it from an honest one. `""` on every other row, and for a row from a
//!     trace file written before the column existed.
//!   - `x_price_basis`: `CallRecord.price_basis` (invariant 109), the word
//!     the call was charged at, `known` or `fallback` (the same word
//!     `x-fuse-price` and the Cloud wire use), on an admitted row; `""` on any
//!     other row and on a row written before the column existed. A FinOps tool
//!     reading only this export can tell a guess priced at the fallback from a
//!     list price with it.
//!   - `x_pii_findings`: `CallRecord.pii_findings` (invariant 106), the PII
//!     the scanner found and let through in shadow or mask, `kind=count` pairs
//!     joined by `,` (so the field is quoted); `""` when nothing was found or
//!     the row predates the column. Never a matched span.
//!   - `x_cache_read_tokens`, `x_cache_write_tokens`, `x_cache_write_1h_tokens`,
//!     `x_reasoning_tokens`: the trace's four columns of invariant 150, the
//!     cache and reasoning counts an admitted call was priced with. Blank on a
//!     row not priced from parsed counts and on a row written before the
//!     columns existed; a real zero renders as `0`. `x_tokens_in` stays the
//!     uncached input and `x_tokens_out` the whole billed output, reasoning
//!     included, exactly as before.
//!   - `ChargePeriodStart` / `ChargePeriodEnd`: the trace records exactly one
//!     timestamp per call (`ts_millis`, the settle time) — there is no
//!     separate call-start timestamp — so both columns get the SAME instant.
//!
//! `ProviderName` / `PublisherName` / `InvoiceIssuerName` are three parties
//! (invariant 158), as FOCUS defines them: who made the service available for
//! purchase, who produced it, who invoices for it. `ProviderName` and
//! `InvoiceIssuerName` are `CallRecord.provider_name`, the seller the gateway
//! decided from its upstream's configuration at startup
//! ([`crate::billingparty::from_config`]): `AWS` for a Bedrock upstream, so a
//! gpt-oss row on Bedrock names the party that sends the invoice. A row with no
//! such value (an upstream the gateway does not recognize, a trace written
//! before the column existed) names the model's vendor there, as the export
//! always did. `PublisherName` is the model's vendor, from the model id
//! ([`crate::billingparty::publisher_from_model`]): `OpenAI` for
//! `openai.gpt-oss-20b-1:0`, `Amazon` for `amazon.nova-2-lite-v1:0`, `"Unknown"`
//! for a name it does not recognize rather than a guess.
//!
//! `--spec 1.5` names the parties as FOCUS 1.5 does (invariant 164):
//! `ServiceProviderName` is the seller above, `HostProviderName` is the same
//! name (the call is not a marketplace purchase and the gateway does not see
//! which infrastructure a seller runs on, so FOCUS's rule that the host matches
//! the service provider applies), `InvoiceIssuerName` as above. `ProviderName`
//! and `PublisherName` are deprecated in FOCUS 1.3 and are not columns there;
//! the model's vendor stays on the row as `x_model_publisher`.
//!
//! The rest of the `--spec 1.5` shape is the ratified text's (invariant 178):
//! every column, the rule it answers and what this export writes there are in
//! `docs/focus-export.md`. There the recorded cost is the `EffectiveCost` and
//! `BilledCost` is 0, because the gateway does not invoice.
//!
//! `x_reasoning_basis` (invariant 158) says where `x_reasoning_tokens` came
//! from: `reported` by the provider, or `estimated` by the gateway from the
//! share of the answer's text that was reasoning, which is the only source
//! Amazon Bedrock's gpt-oss gives. Blank exactly when the count is.
//!
//! ## Who a row is filed under
//!
//! `ResourceId`, `ResourceName` and `x_agent_id` carry the call's
//! `x-fuse-agent-id`, except on a row refused for identity
//! (`identity_mismatch`), where that id is the one the gateway refused as
//! unauthenticated: such a row is filed under `key:<key_id>` with an empty
//! `x_agent_id` (invariant 81, see [`filed_under`]).
//!
//! ## Cost basis and `x_blocked`
//!
//! A call's `decision` column already tells us whether the Breaker tripped
//! (the nine reasons in [`tokenfuse_core::BreakerReason`]) — see
//! [`is_blocked_decision`]. For a blocked row `cost_microusd` holds the
//! *reserved estimate* that was never actually charged (see `proxy.rs`), so
//! `BilledCost`/`EffectiveCost` are forced to `0` and `x_cost_basis` is
//! `"blocked"` — that zero-cost row, kept rather than dropped, IS the savings
//! story a bank's FinOps team wants to see.
//!
//! For an allowed call, `cost_microusd` is normally the real settled cost
//! (parsed usage × price). One edge case: a settlement with no priced token
//! count parsed settles on the *reserved fallback* — `SettleGuard`'s `Drop`
//! path (client cancel / upstream error mid-stream, see `settle.rs`), or any
//! 2xx whose body carried no usage block, which every `include_usage: false`
//! stream is (invariant 43) — recorded with `decision = "allow"` but
//! `input_tokens = output_tokens = 0`. We detect that shape
//! (zero tokens, non-zero cost) and mark it `x_cost_basis = "estimated"`;
//! everything else lands on `"settled"`. A settlement whose usage stopped short
//! of its final event is written in the same shape on purpose, because its
//! output side is the request's cap and not a figure (invariant 43).

use crate::sqlq::{query, query_stream, str_at};
use datafusion::arrow::array::{Array, Int64Array};
use datafusion::arrow::record_batch::RecordBatch;
use futures::StreamExt;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;
use tokenfuse_core::outcomes::{
    is_cost_only_decision, GUARDRAIL, GUARDRAIL_ESTIMATED, GUARDRAIL_INTERVENED,
};
use tokenfuse_core::runcost::{self, Component};
use tokenfuse_core::timefmt::{civil_from_days, days_from_civil, ts_millis_to_rfc3339};
use tokenfuse_core::{BreakerReason, Microusd};

/// Parsed `tokenfuse focus-export` flags.
#[derive(Debug, Clone, Default)]
pub struct Args {
    pub traces: Option<String>,
    pub out: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    /// `--spec <version>`: `None` (or `1.2`) is the default export, one row
    /// per call, unchanged; `1.5` is the shape under FOCUS 1.5 names
    /// (ratified 2026-12-03), one row per token kind (see [`HEADER_1_5`]). Anything else is refused.
    pub spec: Option<String>,
    /// `--billing-account-id [<invoice issuer>=]<id>`, repeatable, required by
    /// `--spec 1.5`: the account the provider bills, which no trace holds and
    /// FOCUS does not allow to be empty. With no such flag,
    /// [`BILLING_ACCOUNT_ID_ENV`] is read.
    pub billing_account_ids: Vec<String>,
    /// `--billing-account-name [<invoice issuer>=]<name>`, repeatable. With no
    /// such flag, [`BILLING_ACCOUNT_NAME_ENV`] is read.
    pub billing_account_names: Vec<String>,
    /// `--columns <A,B,C>`: only these columns of the 1.5 shape (FOCUS's
    /// dataset configuration), in the export's own order.
    pub columns: Option<String>,
    /// `--dataset cost-and-usage` (the default) or `sku-price`, FOCUS 1.5's
    /// price list ([`crate::skuprice`]).
    pub dataset: Option<String>,
}

/// Parse `--traces <dir-or-glob>`, `--out <file.csv>`, `--from <rfc3339>`,
/// `--to <rfc3339>`, `--spec <version>`, `--billing-account-id <id>`,
/// `--billing-account-name <name>`, `--columns <A,B,C>`, `--dataset <name>`.
/// The billing account flags, `--columns` and `--dataset` with no value are kept
/// as empty ones, which [`run`] refuses by name.
pub fn parse_args(args: &[String]) -> Args {
    let mut out = Args::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--traces" => out.traces = it.next().cloned(),
            "--out" => out.out = it.next().cloned(),
            "--from" => out.from = it.next().cloned(),
            "--to" => out.to = it.next().cloned(),
            "--spec" => out.spec = it.next().cloned(),
            "--billing-account-id" => out
                .billing_account_ids
                .push(it.next().cloned().unwrap_or_default()),
            "--billing-account-name" => out
                .billing_account_names
                .push(it.next().cloned().unwrap_or_default()),
            "--columns" => out.columns = Some(it.next().cloned().unwrap_or_default()),
            "--dataset" => out.dataset = Some(it.next().cloned().unwrap_or_default()),
            _ => {}
        }
    }
    out
}

/// Which shape `--spec` asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spec {
    /// The default export: one row per call, [`HEADER`].
    Default,
    /// FOCUS 1.5 (ratified 2026-12-03) names: one row per token kind,
    /// [`HEADER_1_5`].
    Focus15,
}

fn spec_of(arg: Option<&str>) -> Result<Spec, String> {
    match arg.map(str::trim) {
        None | Some("1.2") => Ok(Spec::Default),
        Some("1.5") => Ok(Spec::Focus15),
        Some(other) => Err(format!(
            "unknown --spec '{other}': this export writes the default shape (no --spec, or 1.2) \
             or FOCUS 1.5 names (--spec 1.5)"
        )),
    }
}

/// Whether `--dataset` asked for the price list. Any other word is refused.
fn price_list(arg: Option<&str>) -> Result<bool, String> {
    match arg.map(str::trim) {
        None | Some("cost-and-usage") => Ok(false),
        Some("sku-price") => Ok(true),
        Some(other) => Err(format!(
            "unknown --dataset '{other}': this export writes cost-and-usage or sku-price"
        )),
    }
}

/// `--dataset sku-price`: the trace is read only for the ids the price book
/// cannot name, so it may be left out, and there is no billing account in a
/// price list.
async fn run_price_list(args: &Args, out_path: &str) -> Result<(), String> {
    for (flag, given) in [
        ("--billing-account-id", !args.billing_account_ids.is_empty()),
        (
            "--billing-account-name",
            !args.billing_account_names.is_empty(),
        ),
        ("--columns", args.columns.is_some()),
    ] {
        if given {
            return Err(format!("{flag} is not used with --dataset sku-price"));
        }
    }
    if args.traces.is_none() && (args.from.is_some() || args.to.is_some()) {
        return Err("--from and --to choose calls of a trace: they need --traces".to_string());
    }
    let window = window_of(args, Spec::Focus15)?;
    crate::skuprice::write(args.traces.as_deref(), &window, out_path).await
}

/// The `--from`/`--to` window as this shape reads it.
fn window_of(args: &Args, spec: Spec) -> Result<Window, String> {
    // The default export reads whole seconds and takes the call that settled on
    // `--to`; the 1.5 window ends before it (invariant 178).
    let instant: fn(&str) -> Result<i64, String> = match spec {
        Spec::Default => parse_rfc3339_millis,
        Spec::Focus15 => parse_rfc3339_millis_up,
    };
    let bound = |flag: &str, given: &Option<String>| match given {
        Some(s) => instant(s).map(Some).map_err(|e| format!("bad {flag}: {e}")),
        None => Ok(None),
    };
    Ok(Window {
        from: bound("--from", &args.from)?,
        to: bound("--to", &args.to)?,
        takes_its_end: spec == Spec::Default,
    })
}

/// The ids only a trace can name: each model, seller, price mode and fallback
/// that a call of the window carries.
pub(crate) async fn trace_subjects(
    dir: &str,
    window: &Window,
) -> Result<BTreeSet<crate::skuprice::Subject>, Box<dyn std::error::Error>> {
    let sql = format!(
        "select distinct model, coalesce(provider_name, '') as provider_name, \
         coalesce(price_basis, '') as price_basis, \
         coalesce(price_mode, '') as price_mode from calls{}",
        window.condition()
    );
    let mut stream = query_stream(&sql, dir).await?;
    let mut out = BTreeSet::new();
    while let Some(batch) = stream.next().await {
        let b = batch?;
        let at = |c: usize, i: usize| str_at(b.column(c).as_ref(), i);
        out.extend((0..b.num_rows()).map(|i| {
            let model = at(0, i);
            crate::skuprice::Subject {
                seller: parties_of(&model, &at(1, i), "").0,
                model,
                fallback: at(2, i) == "fallback",
                mode: at(3, i),
            }
        }));
    }
    Ok(out)
}

/// One `calls` row as loaded from the trace, before FOCUS projection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FocusRecord {
    ts_millis: i64,
    run_id: String,
    model: String,
    decision: String,
    input_tokens: u64,
    output_tokens: u64,
    cost_microusd: i64,
    agent_id: String,
    parent_run_id: String,
    outcome: String,
    unit: String,
    /// I1 (docs/21-tool-runs.md): tool calls the model emitted in this
    /// call's response. `None` for a pre-I1 trace row or an unparseable
    /// response body - see `x_tool_calls`'s sourcing note above.
    tool_calls: Option<u32>,
    /// The client credential the call was made with (`CallRecord::key_id`,
    /// resolved server-side, never a header). `""` when client keys are off
    /// and for a row written before the trace carried the column.
    key_id: String,
    /// The identity check's finding (`CallRecord::identity_reason`,
    /// invariant 87); `""` when it found nothing or the row predates it.
    identity_reason: String,
    /// The price basis of an admitted call (`CallRecord::price_basis`,
    /// invariant 109): `known` or `fallback`; `""` on any other row and on a
    /// row that predates the column.
    price_basis: String,
    /// The PII the scanner let through (`CallRecord::pii_findings`,
    /// invariant 106): `kind=count` pairs; `""` when nothing was found.
    pii_findings: String,
    /// Invariant 148: the cache and reasoning counts the call was priced
    /// with, `None` on a row not priced from parsed counts and on a row
    /// written before the columns existed.
    cache_read_tokens: Option<u64>,
    cache_write_tokens: Option<u64>,
    cache_write_1h_tokens: Option<u64>,
    reasoning_tokens: Option<u64>,
    /// Invariant 158: `reported` or `estimated`, `""` when there is no count.
    reasoning_basis: String,
    /// Invariant 158: the seller of the upstream, `""` when the trace names
    /// none.
    provider_name: String,
    /// Invariant 158: the invoice issuer when the operator named it apart
    /// from the seller, `""` otherwise.
    invoice_issuer_name: String,
    /// The run's step, `x_step`: 0 on a call refused before one was taken.
    step: u32,
    /// Invariant 177: `""` when the row names no mode.
    price_mode: String,
    /// Invariant 176: `None` when not measured, `Some(0)` when there were none.
    tool_result_tokens_est: Option<u64>,
    tool_result_new_tokens_est: Option<u64>,
    tool_result_count: Option<u64>,
}

/// The FOCUS 1.2-style column header, in the order the architect specified.
const HEADER: [&str; 42] = [
    "BilledCost",
    "EffectiveCost",
    "BillingCurrency",
    "ChargePeriodStart",
    "ChargePeriodEnd",
    "ChargeDescription",
    "ProviderName",
    "PublisherName",
    "InvoiceIssuerName",
    "ServiceName",
    "ServiceCategory",
    "ResourceId",
    "ResourceName",
    "SubAccountId",
    "SubAccountName",
    "x_run_id",
    "x_parent_run_id",
    "x_agent_id",
    "x_model",
    "x_tokens_in",
    "x_tokens_out",
    "x_blocked",
    "x_cost_basis",
    "x_outcome",
    "x_unit",
    "x_tool_calls",
    // Invariant 81: appended LAST, so a reader that addresses the 26
    // columns above by position keeps reading them.
    "x_key_id",
    "x_block_reason",
    // Invariant 87: appended after them, same rule.
    "x_identity_reason",
    // Invariant 109: appended after it, same rule, for a reader that sees
    // only this export (costcrew): the basis a call was charged at and the PII
    // the scanner let through.
    "x_price_basis",
    "x_pii_findings",
    // Invariant 148: appended after them, same rule: the cache and reasoning
    // counts the call was priced with, blank where the trace holds none.
    "x_cache_read_tokens",
    "x_cache_write_tokens",
    "x_cache_write_1h_tokens",
    "x_reasoning_tokens",
    // Invariant 158: appended after them, same rule: where the reasoning
    // count came from.
    "x_reasoning_basis",
    // Invariants 176 and 177, and the two the trace could always answer:
    // appended last, so the 36 before them keep their positions.
    "x_step",
    "x_cost_only",
    "x_price_mode",
    "x_tool_result_tokens_est",
    "x_tool_result_new_tokens_est",
    "x_tool_result_count",
];

/// The `--spec 1.5` header: FOCUS 1.5 names, one row per token kind of a call.
/// FOCUS columns first in alphabetical order, then this gateway's own, as the
/// specification's FOCUS column handling asks (invariant 178, read at the `v1.5`
/// tag, commit 381876a). The parties of a call are the columns FOCUS 1.3
/// introduced and 1.5 keeps: `ServiceProviderName`, `HostProviderName` and
/// `InvoiceIssuerName`; `ProviderName` and `PublisherName` are not columns of
/// 1.5 (invariant 164), and the model's maker stays in `x_model_publisher`. The
/// `x_` columns the two shapes share keep the default export's names.
const HEADER_1_5: [&str; 62] = [
    "BilledCost",
    "BillingAccountId",
    "BillingAccountName",
    "BillingCurrency",
    "BillingPeriodEnd",
    "BillingPeriodStart",
    "ChargeCategory",
    "ChargeClass",
    "ChargeDescription",
    "ChargeFrequency",
    "ChargePeriodEnd",
    "ChargePeriodStart",
    "ConsumedQuantity",
    "ConsumedUnit",
    "ContractedCost",
    "ContractedUnitPrice",
    "CredentialId",
    "EffectiveCost",
    "HostProviderName",
    "InvoiceIssuerName",
    "ListCost",
    "ListUnitPrice",
    "PricingCategory",
    "PricingQuantity",
    "PricingUnit",
    "PrincipalId",
    "RequesterDetails",
    "ResourceId",
    "ResourceName",
    "ResourceType",
    "ServiceCategory",
    "ServiceName",
    "ServiceProviderName",
    "ServiceSubcategory",
    "SkuId",
    "SkuMeter",
    "SkuPriceDetails",
    "SkuPriceId",
    "x_block_reason",
    "x_blocked",
    "x_call_part",
    "x_call_parts",
    "x_cost_basis",
    "x_cost_only",
    "x_cost_source",
    "x_identity_reason",
    "x_model",
    "x_model_publisher",
    "x_outcome",
    "x_parent_run_id",
    "x_pii_findings",
    "x_price_basis",
    "x_price_mode",
    "x_reasoning_basis",
    "x_reasoning_tokens",
    "x_run_id",
    "x_step",
    "x_tool_calls",
    "x_tool_result_count",
    "x_tool_result_new_tokens_est",
    "x_tool_result_tokens_est",
    "x_unit",
];

/// `x_cost_source`, on every 1.5 row: the figure is what this gateway charged its
/// ledger for the call, priced from its price book, and not an invoiced one.
pub(crate) const COST_SOURCE: &str = "gateway-ledger";

/// The billing account where no `--billing-account-id` is given, in the flag's
/// own form; and its name. A blank value is an unset one (invariant 98).
pub(crate) const BILLING_ACCOUNT_ID_ENV: &str = "TOKENFUSE_BILLING_ACCOUNT_ID";
pub(crate) const BILLING_ACCOUNT_NAME_ENV: &str = "TOKENFUSE_BILLING_ACCOUNT_NAME";

/// The flag's values, or the variable's where the flag was not given.
fn given_or_env(flag: &[String], variable: &str) -> Vec<String> {
    if !flag.is_empty() {
        return flag.to_vec();
    }
    std::env::var(variable)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .into_iter()
        .collect()
}

/// The prefix a row refused for identity is filed under, ahead of the key id
/// (invariant 81). It cannot be mistaken for an agent id, so a key named like
/// an agent never lands in that agent's figures.
pub(crate) const KEY_RESOURCE_PREFIX: &str = "key:";

/// The header, for the constants contract (`crate::constants`), which
/// publishes it so a consumer reads the columns instead of retyping them.
pub(crate) fn columns() -> &'static [&'static str] {
    &HEADER
}

/// The `--spec 1.5` header, published beside the default one.
pub(crate) fn columns_1_5() -> &'static [&'static str] {
    &HEADER_1_5
}

/// Load, project, and write the FOCUS CSV. Returns `Err` with a clear message
/// on bad flags, a missing/unreadable trace, or an empty result set — the
/// caller (`main.rs`) turns that into a non-zero exit.
pub async fn run(args: &Args) -> Result<(), String> {
    let price_list = price_list(args.dataset.as_deref())?;
    let traces = match args.traces.clone() {
        Some(traces) => traces,
        None if price_list => String::new(),
        None => return Err("missing --traces <dir-or-glob>".to_string()),
    };
    let out_path = args
        .out
        .clone()
        .ok_or_else(|| "missing --out <file.csv>".to_string())?;
    let spec = spec_of(args.spec.as_deref())?;
    // Refused before the trace is read: a flag that could not be used is said
    // at once, and never dropped in silence.
    if price_list && spec == Spec::Focus15 {
        return run_price_list(args, &out_path).await;
    }
    let shape = match spec {
        Spec::Default => {
            if let Some(flag) = only_1_5_flag(args) {
                return Err(format!("{flag} needs --spec 1.5"));
            }
            None
        }
        Spec::Focus15 => Some((
            AccountFlags::parse(
                &given_or_env(&args.billing_account_ids, BILLING_ACCOUNT_ID_ENV),
                &given_or_env(&args.billing_account_names, BILLING_ACCOUNT_NAME_ENV),
            )?,
            chosen_columns(args.columns.as_deref())?,
        )),
    };

    let window = window_of(args, spec)?;
    let unread = |e| format!("could not read traces at '{traces}': {e}");
    let nothing = || {
        let window = if window.from.is_some() || window.to.is_some() {
            " in the given --from/--to window"
        } else {
            ""
        };
        format!("no calls found in the trace at '{traces}'{window} — nothing to export")
    };

    if let Some((flags, columns)) = shape {
        // Two passes: who invoices is known, and every account checked, before
        // the first row is written.
        let issuers = invoice_issuers(&traces, &window).await.map_err(unread)?;
        if issuers.is_empty() {
            return Err(nothing());
        }
        for line in flags.unused(&issuers) {
            eprintln!("tokenfuse focus-export: {line}");
        }
        let accounts = flags.for_issuers(&issuers)?;
        return write_1_5(&traces, &window, &accounts, &columns, &out_path).await;
    }

    let records = load_records(&traces, &window).await.map_err(unread)?;
    if records.is_empty() {
        return Err(nothing());
    }
    std::fs::write(&out_path, render_csv(&records))
        .map_err(|e| format!("could not write '{out_path}': {e}"))?;
    println!(
        "tokenfuse focus-export: wrote {} row(s) to {out_path}",
        records.len()
    );
    Ok(())
}

/// Write the 1.5 rows of the trace, one trace row in hand at a time.
async fn write_1_5(
    traces: &str,
    window: &Window,
    accounts: &Accounts,
    columns: &[usize],
    out_path: &str,
) -> Result<(), String> {
    let unread = |e: String| format!("could not read traces at '{traces}': {e}");
    let unwritten = |e: std::io::Error| format!("could not write '{out_path}': {e}");
    let prices = ExportPrices::load()?;
    let mut stream = query_stream(&window.records_sql(), traces)
        .await
        .map_err(|e| unread(e.to_string()))?;
    let mut out = OutFile::create(out_path).map_err(unwritten)?;
    let header: Vec<&str> = columns.iter().map(|c| HEADER_1_5[*c]).collect();
    writeln!(out.file, "{}", csv_row(&header)).map_err(unwritten)?;
    let (mut read, mut wrote, mut unlisted) = (0u64, 0u64, 0u64);
    let mut marked = Marked::new();
    while let Some(batch) = stream.next().await {
        let batch = batch.map_err(|e| unread(e.to_string()))?;
        for rec in records_in(&batch).map_err(|e| unread(e.to_string()))? {
            read += 1;
            unlisted += u64::from(prices.lost_the_row_of(&rec));
            for row in to_rows_1_5(&rec, &prices, accounts)? {
                writeln!(out.file, "{}", line_1_5(&row, columns, &mut marked))
                    .map_err(unwritten)?;
                wrote += 1;
            }
        }
    }
    let direct = out.finish().map_err(unwritten)?;

    if !marked.is_empty() {
        let cells: u64 = marked.values().sum();
        let list: Vec<String> = marked.iter().map(|(c, n)| format!("{c} {n}")).collect();
        eprintln!(
            "tokenfuse focus-export: {cells} text cell(s) carry an added apostrophe, so that no \
             spreadsheet runs them as a formula ({}); undo it before joining on them: \
             docs/focus-export.md, \"Text cells\"",
            list.join(", ")
        );
    }
    if unlisted > 0 {
        eprintln!(
            "tokenfuse focus-export: {unlisted} call(s) were priced from a price-book row this \
             book does not have; their unit prices are the fallback's. Run the export with the \
             gateway's TOKENFUSE_PRICE_BOOK"
        );
    }
    let said = format!(
        "tokenfuse focus-export: wrote {wrote} row(s) for {read} trace row(s) to {out_path}"
    );
    // A file written to standard output is a file, and nothing follows it there.
    if direct {
        eprintln!("{said}");
    } else {
        println!("{said}");
    }
    Ok(())
}

/// The file an export is written to. A regular file is written under a temporary
/// name beside its own and takes that name when it is whole, so an export that
/// fails leaves what was there; a device or a pipe (`/dev/stdout`) is written
/// directly.
pub(crate) struct OutFile {
    pub(crate) file: std::io::BufWriter<std::fs::File>,
    /// `(temporary, final)`, until the file is whole.
    unfinished: Option<(PathBuf, PathBuf)>,
}

impl OutFile {
    pub(crate) fn create(path: &str) -> std::io::Result<OutFile> {
        let already = std::fs::metadata(path).ok();
        let device = path.starts_with("/dev/")
            || path.starts_with("/proc/")
            || already.as_ref().is_some_and(|m| !m.is_file());
        if device {
            return Ok(OutFile {
                file: std::io::BufWriter::new(std::fs::File::create(path)?),
                unfinished: None,
            });
        }
        // Through a link, to the file it names.
        let target = std::fs::canonicalize(path).unwrap_or_else(|_| PathBuf::from(path));
        if already.is_some() {
            // A file that may not be written is not replaced either.
            std::fs::OpenOptions::new().write(true).open(&target)?;
        }
        let name = target.file_name().unwrap_or_default().to_string_lossy();
        // A killed export leaves its temporary file, and in a container the next
        // one has the same process id: take the first free name.
        let mut n = 0;
        let (temporary, file) = loop {
            let at = target.with_file_name(format!(".{name}.{}-{n}.tmp", std::process::id()));
            match std::fs::File::create_new(&at) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
                made => break (at, made?),
            }
        };
        let out = OutFile {
            file: std::io::BufWriter::new(file),
            unfinished: Some((temporary, target)),
        };
        if let Some(m) = already {
            out.file.get_ref().set_permissions(m.permissions())?;
        }
        Ok(out)
    }

    /// Everything written: give the file its name. Whether it was written to a
    /// device.
    pub(crate) fn finish(mut self) -> std::io::Result<bool> {
        self.file.flush()?;
        let Some((temporary, target)) = &self.unfinished else {
            return Ok(true);
        };
        self.file.get_ref().sync_all()?;
        std::fs::rename(temporary, target)?;
        self.unfinished = None;
        Ok(false)
    }
}

impl Drop for OutFile {
    fn drop(&mut self) {
        if let Some((temporary, _)) = &self.unfinished {
            let _ = std::fs::remove_file(temporary);
        }
    }
}

/// The first flag given that only the 1.5 shape reads.
fn only_1_5_flag(args: &Args) -> Option<&'static str> {
    if !args.billing_account_ids.is_empty() {
        Some("--billing-account-id")
    } else if !args.billing_account_names.is_empty() {
        Some("--billing-account-name")
    } else if args.dataset.is_some() {
        Some("--dataset")
    } else {
        args.columns.as_ref().map(|_| "--columns")
    }
}

/// The positions in [`HEADER_1_5`] `--columns` asked for, every one without it.
/// A name that is not a column, or none at all, is refused.
fn chosen_columns(arg: Option<&str>) -> Result<Vec<usize>, String> {
    let Some(arg) = arg else {
        return Ok((0..HEADER_1_5.len()).collect());
    };
    let mut at = Vec::new();
    for name in arg.split(',').map(str::trim) {
        let Some(i) = HEADER_1_5.iter().position(|h| *h == name) else {
            return Err(format!(
                "--columns names '{name}', which is not a column of --spec 1.5"
            ));
        };
        at.push(i);
    }
    at.sort_unstable();
    at.dedup();
    Ok(at)
}

/// `--billing-account-id` and `--billing-account-name` as given: the invoice
/// issuer each is for, `""` for the bare form.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AccountFlags {
    ids: Vec<(String, String)>,
    names: Vec<(String, String)>,
}

/// The billing account of each invoice issuer in an export, `(id, name)`.
type Accounts = BTreeMap<String, (String, String)>;

impl AccountFlags {
    fn parse(ids: &[String], names: &[String]) -> Result<AccountFlags, String> {
        if ids.is_empty() {
            return Err(
                "--spec 1.5 needs --billing-account-id <id> (or TOKENFUSE_BILLING_ACCOUNT_ID): FOCUS 1.5 does not allow an empty \
                 BillingAccountId, and the trace does not hold the account the provider bills"
                    .to_string(),
            );
        }
        let read = |flag: &str, given: &[String]| -> Result<Vec<(String, String)>, String> {
            let mut out: Vec<(String, String)> = Vec::new();
            for g in given {
                let (issuer, value) = match g.split_once('=') {
                    Some((issuer, value)) => (issuer.trim(), value.trim()),
                    None => ("", g.trim()),
                };
                if value.is_empty() || (issuer.is_empty() && g.contains('=')) {
                    return Err(format!(
                        "{flag} '{g}': expected <value> or <invoice issuer>=<value>"
                    ));
                }
                if out.iter().any(|(i, _)| i == issuer) {
                    return Err(format!("{flag} '{g}': given twice for one invoice issuer"));
                }
                out.push((issuer.to_string(), value.to_string()));
            }
            Ok(out)
        };
        let ids = read("--billing-account-id", ids)?;
        // An account id has to equal the provider's, so it is never written
        // changed; one that a spreadsheet would run is refused instead.
        if let Some((_, id)) = ids.iter().find(|(_, id)| text_cell(id) != *id) {
            return Err(format!(
                "--billing-account-id '{id}': an id a spreadsheet would read as a formula, or \
                 that begins with an apostrophe, is not written"
            ));
        }
        Ok(AccountFlags {
            ids,
            names: read("--billing-account-name", names)?,
        })
    }

    /// What was given for an invoice issuer that no row in the export has.
    fn unused(&self, issuers: &BTreeSet<String>) -> Vec<String> {
        [
            ("--billing-account-id", &self.ids),
            ("--billing-account-name", &self.names),
        ]
        .into_iter()
        .flat_map(|(flag, given)| given.iter().map(move |(issuer, _)| (flag, issuer)))
        .filter(|(_, issuer)| !issuer.is_empty() && !issuers.contains(*issuer))
        .map(|(flag, issuer)| {
            format!("{flag} for '{issuer}' is not used: no row has that invoice issuer")
        })
        .collect()
    }

    /// One account for each of `issuers`. A bare value stands for the
    /// one issuer there is: an account id is unique within its issuer only, so
    /// with two of them it would file one provider's bill under the other's.
    fn for_issuers(&self, issuers: &BTreeSet<String>) -> Result<Accounts, String> {
        let list = issuers.iter().cloned().collect::<Vec<_>>().join(", ");
        let find = |flag: &str, given: &[(String, String)], issuer: &str| {
            if let Some((_, v)) = given.iter().find(|(i, _)| i == issuer) {
                return Ok(Some(v.clone()));
            }
            match given.iter().find(|(i, _)| i.is_empty()) {
                Some(_) if issuers.len() > 1 => Err(format!(
                    "{flag}: this export has {} invoice issuers ({list}); give one \
                     {flag} <invoice issuer>=<value> for each",
                    issuers.len()
                )),
                bare => Ok(bare.map(|(_, v)| v.clone())),
            }
        };
        let mut out = Accounts::new();
        for issuer in issuers {
            let id = find("--billing-account-id", &self.ids, issuer)?.ok_or_else(|| {
                format!(
                    "--billing-account-id: none given for the invoice issuer '{issuer}' \
                     (this export has: {list})"
                )
            })?;
            let name = find("--billing-account-name", &self.names, issuer)?.unwrap_or_default();
            out.insert(issuer.clone(), (id, name));
        }
        Ok(out)
    }
}

/// The calls an export is of: those that settled from `from` on, and up to `to`.
pub(crate) struct Window {
    from: Option<i64>,
    to: Option<i64>,
    /// Whether a call that settled exactly at `to` is in it. The default export
    /// always took it. The 1.5 window ends before it, as a charge period does, so
    /// that two adjacent windows hold every call once.
    takes_its_end: bool,
}

/// Every invoice issuer of the calls in `window`; none when there are no calls.
async fn invoice_issuers(
    dir: &str,
    window: &Window,
) -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    let sql = format!(
        "select distinct model, coalesce(provider_name, '') as provider_name, \
         coalesce(invoice_issuer_name, '') as invoice_issuer_name from calls{}",
        window.condition()
    );
    let mut stream = query_stream(&sql, dir).await?;
    let mut out = BTreeSet::new();
    while let Some(batch) = stream.next().await {
        let b = batch?;
        let at = |c: usize, i: usize| str_at(b.column(c).as_ref(), i);
        out.extend((0..b.num_rows()).map(|i| parties_of(&at(0, i), &at(1, i), &at(2, i)).2));
    }
    Ok(out)
}

impl Window {
    /// ` where ...`, or nothing.
    fn condition(&self) -> String {
        let mut conds: Vec<String> = Vec::new();
        if let Some(f) = self.from {
            conds.push(format!("ts_millis >= {f}"));
        }
        if let Some(t) = self.to {
            let until = if self.takes_its_end { "<=" } else { "<" };
            conds.push(format!("ts_millis {until} {t}"));
        }
        if conds.is_empty() {
            String::new()
        } else {
            format!(" where {}", conds.join(" and "))
        }
    }

    /// The columns [`records_in`] reads, oldest first (ties broken by `run_id`,
    /// as the trace has no per-row sequence number to break ties further).
    fn records_sql(&self) -> String {
        format!(
            "{SELECT_RECORDS}{} order by ts_millis, run_id",
            self.condition()
        )
    }
}

/// What [`records_in`] reads of a call, in the order it reads it.
pub(crate) const SELECT_RECORDS: &str = "select ts_millis, run_id, model, decision, \
         cast(input_tokens as bigint) as input_tokens, \
         cast(output_tokens as bigint) as output_tokens, \
         cast(cost_microusd as bigint) as cost_microusd, \
         coalesce(agent_id, '') as agent_id, \
         coalesce(parent_run_id, '') as parent_run_id, \
         coalesce(outcome, '') as outcome, \
         coalesce(unit, '') as unit, \
         cast(tool_calls as bigint) as tool_calls, \
         coalesce(key_id, '') as key_id, \
         coalesce(identity_reason, '') as identity_reason, \
         coalesce(price_basis, '') as price_basis, \
         coalesce(pii_findings, '') as pii_findings, \
         cast(cache_read_tokens as bigint) as cache_read_tokens, \
         cast(cache_write_tokens as bigint) as cache_write_tokens, \
         cast(cache_write_1h_tokens as bigint) as cache_write_1h_tokens, \
         cast(reasoning_tokens as bigint) as reasoning_tokens, \
         coalesce(reasoning_basis, '') as reasoning_basis, \
         coalesce(provider_name, '') as provider_name, \
         coalesce(invoice_issuer_name, '') as invoice_issuer_name, \
         cast(step as bigint) as step, \
         coalesce(price_mode, '') as price_mode, \
         cast(tool_result_tokens_est as bigint) as tool_result_tokens_est, \
         cast(tool_result_new_tokens_est as bigint) as tool_result_new_tokens_est, \
         cast(tool_result_count as bigint) as tool_result_count \
         from calls";

/// Load the trace rows FOCUS needs, oldest first.
async fn load_records(
    dir: &str,
    window: &Window,
) -> Result<Vec<FocusRecord>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    for b in &query(&window.records_sql(), dir).await? {
        out.append(&mut records_in(b)?);
    }
    Ok(out)
}

/// The trace rows of one batch of [`SELECT_RECORDS`].
pub(crate) fn records_in(b: &RecordBatch) -> Result<Vec<FocusRecord>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    let ts = b
        .column(0)
        .as_any()
        .downcast_ref::<Int64Array>()
        .ok_or("ts_millis column type")?;
    let input_tokens = b
        .column(4)
        .as_any()
        .downcast_ref::<Int64Array>()
        .ok_or("input_tokens column type")?;
    let output_tokens = b
        .column(5)
        .as_any()
        .downcast_ref::<Int64Array>()
        .ok_or("output_tokens column type")?;
    let cost = b
        .column(6)
        .as_any()
        .downcast_ref::<Int64Array>()
        .ok_or("cost_microusd column type")?;
    let tool_calls = b
        .column(11)
        .as_any()
        .downcast_ref::<Int64Array>()
        .ok_or("tool_calls column type")?;
    // Invariant 148: genuinely nullable, like `tool_calls`.
    let counts: Vec<&Int64Array> = (16..20)
        .map(|c| {
            b.column(c)
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or("cache/reasoning column type")
        })
        .collect::<Result<_, _>>()?;
    let count_at = |c: usize, i: usize| -> Option<u64> {
        (!counts[c].is_null(i)).then(|| counts[c].value(i).max(0) as u64)
    };
    let step = b
        .column(23)
        .as_any()
        .downcast_ref::<Int64Array>()
        .ok_or("step column type")?;
    // Invariant 176: genuinely nullable, like the counts above.
    let estimates: Vec<&Int64Array> = (25..28)
        .map(|c| {
            b.column(c)
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or("tool-result column type")
        })
        .collect::<Result<_, _>>()?;
    let estimate_at = |c: usize, i: usize| -> Option<u64> {
        (!estimates[c].is_null(i)).then(|| estimates[c].value(i).max(0) as u64)
    };
    for i in 0..b.num_rows() {
        out.push(FocusRecord {
            ts_millis: ts.value(i),
            run_id: str_at(b.column(1).as_ref(), i),
            model: str_at(b.column(2).as_ref(), i),
            decision: str_at(b.column(3).as_ref(), i),
            input_tokens: input_tokens.value(i).max(0) as u64,
            output_tokens: output_tokens.value(i).max(0) as u64,
            cost_microusd: cost.value(i),
            agent_id: str_at(b.column(7).as_ref(), i),
            parent_run_id: str_at(b.column(8).as_ref(), i),
            outcome: str_at(b.column(9).as_ref(), i),
            unit: str_at(b.column(10).as_ref(), i),
            // Genuinely nullable (unlike the coalesced string columns
            // above): NULL means "pre-I1 file or unparseable response",
            // a real 0 means "observed, no tool calls" - see
            // `FocusRecord::tool_calls`'s doc.
            tool_calls: if tool_calls.is_null(i) {
                None
            } else {
                Some(tool_calls.value(i).max(0) as u32)
            },
            key_id: str_at(b.column(12).as_ref(), i),
            identity_reason: str_at(b.column(13).as_ref(), i),
            price_basis: str_at(b.column(14).as_ref(), i),
            pii_findings: str_at(b.column(15).as_ref(), i),
            cache_read_tokens: count_at(0, i),
            cache_write_tokens: count_at(1, i),
            cache_write_1h_tokens: count_at(2, i),
            reasoning_tokens: count_at(3, i),
            reasoning_basis: str_at(b.column(20).as_ref(), i),
            provider_name: str_at(b.column(21).as_ref(), i),
            invoice_issuer_name: str_at(b.column(22).as_ref(), i),
            step: step.value(i).max(0) as u32,
            price_mode: str_at(b.column(24).as_ref(), i),
            tool_result_tokens_est: estimate_at(0, i),
            tool_result_new_tokens_est: estimate_at(1, i),
            tool_result_count: estimate_at(2, i),
        });
    }
    Ok(out)
}

/// The Breaker block reasons, read off [`tokenfuse_core::BreakerReason`]
/// so this stays in sync with core's canonical list rather than duplicating
/// the wire strings by hand. Includes the identity-map pair (docs/20):
/// `unit_budget_exceeded` rows carry the avoided estimate and
/// `identity_mismatch` rows carry zero cost; both stay $0 `x_blocked` rows.
pub(crate) fn is_blocked_decision(decision: &str) -> bool {
    [
        BreakerReason::BudgetExceeded,
        BreakerReason::PolicyViolation,
        BreakerReason::LoopDetected,
        BreakerReason::Killed,
        BreakerReason::WasmPolicy,
        BreakerReason::TaintBlocked,
        BreakerReason::DlpBlocked,
        BreakerReason::UnitBudgetExceeded,
        BreakerReason::IdentityMismatch,
    ]
    .iter()
    .any(|r| r.as_wire_str() == decision)
}

/// The three FOCUS parties of a row (invariant 158), `(ProviderName,
/// PublisherName, InvoiceIssuerName)`: the seller the gateway's configuration
/// named for its upstream sells and invoices, the model's vendor publishes. A
/// row with no seller on it names the vendor in all three, as it always did.
/// An invoice issuer the operator named apart (`invoice_issuer_name`) is the
/// `InvoiceIssuerName` instead of the seller.
fn parties(rec: &FocusRecord) -> (String, String, String) {
    parties_of(&rec.model, &rec.provider_name, &rec.invoice_issuer_name)
}

/// [`parties`], of what a row says of its model, seller and invoice issuer.
fn parties_of(model: &str, provider: &str, invoice_issuer: &str) -> (String, String, String) {
    let publisher = crate::billingparty::publisher_from_model(model).to_string();
    let seller = if provider.is_empty() {
        publisher.clone()
    } else {
        provider.to_string()
    };
    let issuer = if invoice_issuer.is_empty() {
        seller.clone()
    } else {
        invoice_issuer.to_string()
    };
    (seller, publisher, issuer)
}

/// Render `microusd` as a plain (no `$`) fixed-point USD string, matching the
/// microdollar precision the ledger stores.
fn usd_string(microusd: i64) -> String {
    format!("{:.6}", Microusd(microusd).as_usd())
}

/// Who a row is filed under: `(ResourceId and ResourceName, x_agent_id)`.
///
/// Invariant 81. `agent_id` is the `x-fuse-agent-id` header, which the caller
/// writes. On every row but one kind that is all the trace knows, and the
/// export reports it as it always has. The exception is a row refused for
/// identity (`identity_mismatch`): the gateway refused that call precisely
/// because the credential presented may not speak as that agent, so the
/// header names somebody who did NOT make the call. Filing it there put an
/// impersonation's refusals on its victim's figures (the R6 run, 2026-10-07).
///
/// Such a row is filed under the credential that did make it,
/// [`KEY_RESOURCE_PREFIX`] plus the key id, and reports no agent id, because
/// a consumer reads `x_agent_id` first and `ResourceId` second (CostCrew's
/// `tokenfuse-focus` reader does exactly that). With client keys off there is
/// no credential on the row and both are empty: filed under nobody, which a
/// reader can see, rather than under somebody, which it cannot tell from the
/// truth. The claimed id is still in the Parquet trace and in the
/// `identity_mismatch` agent event.
fn filed_under(rec: &FocusRecord) -> (String, String) {
    if rec.decision == BreakerReason::IdentityMismatch.as_wire_str() {
        let resource = if rec.key_id.is_empty() {
            String::new()
        } else {
            format!("{KEY_RESOURCE_PREFIX}{}", rec.key_id)
        };
        (resource, String::new())
    } else {
        (rec.agent_id.clone(), rec.agent_id.clone())
    }
}

/// A count as the export writes it: blank for `None`, the number otherwise.
fn count_field(n: Option<u64>) -> String {
    n.map(|n| n.to_string()).unwrap_or_default()
}

/// The billed figure of a row and the word for how it was reached. A guardrail
/// row has no tokens: its decision says whether the trace gave the figure.
fn cost_and_basis(rec: &FocusRecord, blocked: bool) -> (i64, &'static str) {
    if blocked {
        return (0, "blocked");
    }
    let unmeasured = match rec.decision.as_str() {
        GUARDRAIL | GUARDRAIL_INTERVENED => false,
        GUARDRAIL_ESTIMATED => true,
        _ => rec.input_tokens == 0 && rec.output_tokens == 0 && rec.cost_microusd != 0,
    };
    let basis = if unmeasured { "estimated" } else { "settled" };
    (rec.cost_microusd, basis)
}

fn description_of(rec: &FocusRecord) -> String {
    if is_cost_only_decision(&rec.decision) {
        format!("Bedrock guardrail on model={}", rec.model)
    } else {
        format!("LLM call model={}", rec.model)
    }
}

fn service_of(rec: &FocusRecord) -> &'static str {
    if is_cost_only_decision(&rec.decision) {
        "Amazon Bedrock Guardrails"
    } else {
        "LLM inference"
    }
}

/// Project one trace row into the 42 FOCUS column values, in [`HEADER`] order.
fn to_row(rec: &FocusRecord) -> [String; 42] {
    let blocked = is_blocked_decision(&rec.decision);
    // Non-empty exactly when `x_blocked` is true: the Breaker reason's own
    // wire string, which is what `decision` holds on a blocked row.
    let block_reason = if blocked {
        rec.decision.clone()
    } else {
        String::new()
    };
    let (resource, agent) = filed_under(rec);
    let (cost_microusd, cost_basis) = cost_and_basis(rec, blocked);
    let billed = usd_string(cost_microusd);
    let ts = ts_millis_to_rfc3339(rec.ts_millis);
    let (provider, publisher, issuer) = parties(rec);

    [
        billed.clone(),                                            // BilledCost
        billed,                                                    // EffectiveCost
        "USD".to_string(),                                         // BillingCurrency
        ts.clone(),                                                // ChargePeriodStart
        ts,                                                        // ChargePeriodEnd
        description_of(rec),                                       // ChargeDescription
        provider,                                                  // ProviderName
        publisher,                                                 // PublisherName
        issuer,                                                    // InvoiceIssuerName
        service_of(rec).to_string(),                               // ServiceName
        "AI and Machine Learning".to_string(),                     // ServiceCategory
        resource.clone(),                                          // ResourceId
        resource,                                                  // ResourceName
        rec.run_id.clone(),                                        // SubAccountId
        rec.run_id.clone(),                                        // SubAccountName
        rec.run_id.clone(),                                        // x_run_id
        rec.parent_run_id.clone(),                                 // x_parent_run_id
        agent,                                                     // x_agent_id
        rec.model.clone(),                                         // x_model
        rec.input_tokens.to_string(),                              // x_tokens_in
        rec.output_tokens.to_string(),                             // x_tokens_out
        blocked.to_string(),                                       // x_blocked
        cost_basis.to_string(),                                    // x_cost_basis
        rec.outcome.clone(),                                       // x_outcome
        rec.unit.clone(),                                          // x_unit
        rec.tool_calls.map(|n| n.to_string()).unwrap_or_default(), // x_tool_calls
        rec.key_id.clone(),                                        // x_key_id
        block_reason,                                              // x_block_reason
        rec.identity_reason.clone(),                               // x_identity_reason
        rec.price_basis.clone(),                                   // x_price_basis
        rec.pii_findings.clone(),                                  // x_pii_findings
        count_field(rec.cache_read_tokens),                        // x_cache_read_tokens
        count_field(rec.cache_write_tokens),                       // x_cache_write_tokens
        count_field(rec.cache_write_1h_tokens),                    // x_cache_write_1h_tokens
        count_field(rec.reasoning_tokens),                         // x_reasoning_tokens
        rec.reasoning_basis.clone(),                               // x_reasoning_basis
        rec.step.to_string(),                                      // x_step
        is_cost_only_decision(&rec.decision).to_string(),          // x_cost_only
        rec.price_mode.clone(),                                    // x_price_mode
        count_field(rec.tool_result_tokens_est),                   // x_tool_result_tokens_est
        count_field(rec.tool_result_new_tokens_est),               // x_tool_result_new_tokens_est
        count_field(rec.tool_result_count),                        // x_tool_result_count
    ]
}

/// RFC 4180 field quoting: quote (doubling embedded quotes) whenever the field
/// contains a comma, a double quote, or a line break; leave everything else
/// bare.
fn csv_quote(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

pub(crate) fn csv_row<S: AsRef<str>>(fields: &[S]) -> String {
    fields
        .iter()
        .map(|f| csv_quote(f.as_ref()))
        .collect::<Vec<_>>()
        .join(",")
}

fn render_csv(records: &[FocusRecord]) -> String {
    let mut out = String::new();
    out.push_str(&csv_row(&HEADER));
    out.push('\n');
    for rec in records {
        out.push_str(&csv_row(&to_row(rec)));
        out.push('\n');
    }
    out
}

// -- FOCUS 1.5 (ratified 2026-12-03): one row per token kind -------------------

/// The two books a 1.5 row's prices come from.
pub(crate) struct ExportPrices {
    /// The vendors' own rates, for `ListUnitPrice`.
    pub(crate) built_in: tokenfuse_core::PriceBook,
    /// What calls are charged at: the built-in book with `TOKENFUSE_PRICE_BOOK`
    /// applied, as `tokenfuse serve` builds it.
    pub(crate) charged: tokenfuse_core::PriceBook,
}

impl ExportPrices {
    /// A set but unusable price-book file is an error here, as it is at the
    /// gateway's start.
    pub(crate) fn load() -> Result<ExportPrices, String> {
        let mut charged = crate::pricebook::default_price_book();
        if let Some(file) = crate::pricefile::from_env()? {
            let _ = file.apply(&mut charged);
        }
        Ok(ExportPrices {
            built_in: crate::pricebook::default_price_book(),
            charged,
        })
    }

    /// The book that lists `model`: the built-in one, or the operator's file for
    /// an id only that file prices.
    pub(crate) fn listing(&self, model: &str) -> &tokenfuse_core::PriceBook {
        if !self.built_in.is_known(model) && self.charged.is_known(model) {
            &self.charged
        } else {
            &self.built_in
        }
    }

    /// A call sent and priced from a row of the gateway's book that neither book
    /// here has: an operator's file that this export was not given.
    fn lost_the_row_of(&self, rec: &FocusRecord) -> bool {
        rec.price_basis == "known" && !self.listing(&rec.model).is_known(&rec.model)
    }
}

/// The id a row is looked up in a book by. A call charged at the fallback rate
/// was, whatever a later book lists: its shares, its unit prices and its
/// `SkuPriceId` stay what they were when that model gets a row. The empty id is
/// one no book lists.
fn priced_as(rec: &FocusRecord) -> &str {
    if rec.price_basis == "fallback" {
        ""
    } else {
        &rec.model
    }
}

/// One token kind of a call: one SKU, as the price lists sell them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TokenKind {
    /// Input the provider read fresh.
    InputUncached,
    InputRead,
    /// A prompt-cache write that lives five minutes, and one that lives an hour:
    /// two prices, so two SKUs.
    InputWrite5m,
    InputWrite1h,
    /// The input of a row written before invariant 150: the trace cannot say
    /// whether any of it was cached, so the row names no cache action.
    InputUnknown,
    Output,
}

impl TokenKind {
    pub(crate) const ALL: [TokenKind; 6] = [
        TokenKind::InputUncached,
        TokenKind::InputRead,
        TokenKind::InputWrite5m,
        TokenKind::InputWrite1h,
        TokenKind::InputUnknown,
        TokenKind::Output,
    ];

    fn direction(self) -> &'static str {
        match self {
            TokenKind::Output => "Output",
            _ => "Input",
        }
    }

    /// `TokenCacheAction`, or `None` where none applies: an output token is
    /// never read from or written to a prompt cache, and an input count from a
    /// row that predates the cache columns is of unknown cache state.
    fn cache_action(self) -> Option<&'static str> {
        match self {
            TokenKind::InputUncached => Some("Uncached"),
            TokenKind::InputRead => Some("Read"),
            TokenKind::InputWrite5m | TokenKind::InputWrite1h => Some("Write"),
            TokenKind::InputUnknown | TokenKind::Output => None,
        }
    }

    fn cache_ttl(self) -> Option<&'static str> {
        match self {
            TokenKind::InputWrite5m => Some("5m"),
            TokenKind::InputWrite1h => Some("1h"),
            _ => None,
        }
    }

    /// The kind's part of `SkuId`.
    fn sku(self) -> &'static str {
        match self {
            TokenKind::InputUncached => "input",
            TokenKind::InputRead => "cache-read",
            TokenKind::InputWrite5m => "cache-write-5m",
            TokenKind::InputWrite1h => "cache-write-1h",
            TokenKind::InputUnknown => "input-cache-unknown",
            TokenKind::Output => "output",
        }
    }

    /// `SkuMeter`: what is metered, whatever its price.
    fn meter(self) -> &'static str {
        match self {
            TokenKind::InputUncached | TokenKind::InputUnknown => "Input Tokens",
            TokenKind::InputRead => "Cache Read Input Tokens",
            TokenKind::InputWrite5m | TokenKind::InputWrite1h => "Cache Write Input Tokens",
            TokenKind::Output => "Output Tokens",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            TokenKind::InputUncached | TokenKind::InputUnknown => "input",
            TokenKind::InputRead => "input cache read",
            TokenKind::InputWrite5m => "input cache write 5m",
            TokenKind::InputWrite1h => "input cache write 1h",
            TokenKind::Output => "output",
        }
    }

    /// The kind's component in `tokenfuse run-cost`.
    fn component(self) -> Component {
        match self {
            TokenKind::InputUncached => Component::Input,
            TokenKind::InputRead => Component::CacheRead,
            TokenKind::InputWrite5m => Component::CacheWrite5m,
            TokenKind::InputWrite1h => Component::CacheWrite1h,
            TokenKind::InputUnknown => Component::InputCacheUnknown,
            TokenKind::Output => Component::Output,
        }
    }

    /// This kind's column of a price-book row.
    fn rate(self, p: &tokenfuse_core::ModelPrice) -> Microusd {
        match self {
            TokenKind::InputUncached | TokenKind::InputUnknown => p.input_per_mtok,
            TokenKind::InputRead => p.cache_read_per_mtok,
            TokenKind::InputWrite5m => p.cache_write_per_mtok,
            TokenKind::InputWrite1h => p.cache_write_1h_per_mtok,
            TokenKind::Output => p.output_per_mtok,
        }
    }
}

/// The token kinds of one call with their counts, zero counts left out, in a
/// fixed order. The one-hour writes are a subset of the writes, and the two
/// rows part them exactly as the charge does. A row written before invariant
/// 150 (cache columns NULL) gives an input row of unknown cache state and an
/// output row.
fn token_kinds(rec: &FocusRecord) -> Vec<(TokenKind, u64)> {
    let cached_known = rec.cache_read_tokens.is_some() || rec.cache_write_tokens.is_some();
    let input = if cached_known {
        TokenKind::InputUncached
    } else {
        TokenKind::InputUnknown
    };
    let written = rec.cache_write_tokens.unwrap_or(0);
    let one_hour = rec.cache_write_1h_tokens.unwrap_or(0);
    [
        (input, rec.input_tokens),
        (TokenKind::InputRead, rec.cache_read_tokens.unwrap_or(0)),
        (TokenKind::InputWrite5m, written.saturating_sub(one_hour)),
        (TokenKind::InputWrite1h, one_hour),
        (TokenKind::Output, rec.output_tokens),
    ]
    .into_iter()
    .filter(|(_, n)| *n > 0)
    .collect()
}

/// The counts a row was priced with, as the price book reads them.
fn usage_of(rec: &FocusRecord) -> tokenfuse_core::Usage {
    tokenfuse_core::Usage {
        input_tokens: rec.input_tokens,
        output_tokens: rec.output_tokens,
        cache_read_tokens: rec.cache_read_tokens.unwrap_or(0),
        cache_write_tokens: rec.cache_write_tokens.unwrap_or(0),
        cache_write_1h_tokens: rec.cache_write_1h_tokens.unwrap_or(0),
        ..Default::default()
    }
}

/// What each kind costs at the rate the call was charged at (its own date's,
/// its prompt length's), in microdollar-tokens per Mtok: only the ratios
/// matter, so the price mode, which raises every kind alike, is not asked.
fn kind_weights(
    rec: &FocusRecord,
    kinds: &[(TokenKind, u64)],
    book: &tokenfuse_core::PriceBook,
) -> Vec<u128> {
    let by_count = || kinds.iter().map(|(_, n)| *n as u128).collect();
    let Some(p) = book.rate_at(priced_as(rec), &usage_of(rec), rec.ts_millis) else {
        return by_count();
    };
    let weights: Vec<u128> = kinds
        .iter()
        .map(|(kind, n)| *n as u128 * kind.rate(&p).0.max(0) as u128)
        .collect();
    if weights.iter().all(|w| *w == 0) {
        by_count()
    } else {
        weights
    }
}

/// Split `cost` across `weights` in whole microdollars so the parts sum to
/// `cost` exactly: each part is its floored share, and what flooring left over
/// goes to the heaviest part (the first, on a tie). The recorded cost of a call
/// is what the ledger charged; the split only says where it went, and must
/// never add or lose a microdollar. All weights zero puts the whole cost on
/// the first part.
fn allocate(cost: i64, weights: &[u128]) -> Vec<i64> {
    if weights.is_empty() {
        return Vec::new();
    }
    // Only ratios matter: weights past 63 bits are scaled down together, so
    // that a cost times a weight always fits.
    let widest = weights.iter().max().map_or(0, |w| 128 - w.leading_zeros());
    let scaled: Vec<u128> = weights
        .iter()
        .map(|w| w >> widest.saturating_sub(63))
        .collect();
    let total: u128 = scaled.iter().sum();
    let mut parts: Vec<i64> = if total == 0 {
        vec![0; weights.len()]
    } else {
        scaled
            .iter()
            .map(|w| ((cost as i128) * (*w as i128) / (total as i128)) as i64)
            .collect()
    };
    let heaviest = weights
        .iter()
        .enumerate()
        .fold(0, |best, (i, w)| if *w > weights[best] { i } else { best });
    let rest = cost - parts.iter().sum::<i64>();
    parts[heaviest] += rest;
    parts
}

/// Developer, family and version of a model, when its id says them plainly;
/// each `None` otherwise, and the export then leaves the key out rather than
/// guess. A vendor prefix (`openai/gpt-4.1`, `google/gemini-2.5-flash`) is
/// read past. Recognised shapes: `claude-<tier>-<major>[-<minor>]` and the
/// older `claude-<major>[-<minor>]-<tier>` (a trailing date is ignored),
/// `gpt-<version>[-<variant>]`, `gemini-<version>-<tier>`.
fn model_meta(model: &str) -> (Option<&'static str>, Option<String>, Option<String>) {
    let id = model
        .rsplit('/')
        .next()
        .unwrap_or(model)
        .to_ascii_lowercase();
    let developer = match crate::billingparty::publisher_from_model(&id) {
        "Unknown" => None,
        d => Some(d),
    };
    let parts: Vec<&str> = id.split('-').filter(|p| !p.is_empty()).collect();
    let is_short_number = |p: &&str| p.len() <= 2 && p.chars().all(|c| c.is_ascii_digit());
    let is_date = |p: &&str| p.len() == 8 && p.chars().all(|c| c.is_ascii_digit());
    let cap = |w: &str| {
        let mut c = w.chars();
        c.next()
            .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
            .unwrap_or_default()
    };
    let (family, version) = match parts.as_slice() {
        ["claude", rest @ ..] => {
            let tiers = ["haiku", "sonnet", "opus"];
            let rest: Vec<&str> = rest.iter().copied().filter(|p| !is_date(p)).collect();
            match rest.as_slice() {
                [tier, nums @ ..]
                    if tiers.contains(tier)
                        && !nums.is_empty()
                        && nums.iter().all(is_short_number) =>
                {
                    (Some(format!("Claude {}", cap(tier))), Some(nums.join(".")))
                }
                [nums @ .., tier]
                    if tiers.contains(tier)
                        && !nums.is_empty()
                        && nums.iter().all(is_short_number) =>
                {
                    (Some(format!("Claude {}", cap(tier))), Some(nums.join(".")))
                }
                _ => (None, None),
            }
        }
        ["gpt", version, variant @ ..]
            if version.starts_with(|c: char| c.is_ascii_digit())
                && variant
                    .iter()
                    .all(|v| v.chars().all(|c| c.is_ascii_lowercase())) =>
        {
            let mut v = (*version).to_string();
            for w in variant {
                v.push('-');
                v.push_str(w);
            }
            (Some("GPT".to_string()), Some(v))
        }
        ["gemini", version, tier @ ..]
            if version.starts_with(|c: char| c.is_ascii_digit())
                && !tier.is_empty()
                && tier
                    .iter()
                    .all(|t| ["flash", "pro", "lite", "ultra", "nano"].contains(t)) =>
        {
            let tier: Vec<String> = tier.iter().map(|t| cap(t)).collect();
            (
                Some(format!("Gemini {}", tier.join("-"))),
                Some((*version).to_string()),
            )
        }
        _ => (None, None),
    };
    (developer, family, version)
}

/// One SKU of a call and its prices (invariant 178).
struct SkuPrice {
    sku_id: String,
    price_id: String,
    details: String,
    /// USD per million tokens, in units of 10^-[`PRICE_SCALE`].
    list: i128,
    contracted: i128,
    /// Whether the prices are those of a prompt longer than the base one.
    long: bool,
}

/// Decimal places a unit price is held at: a book rate has six, and a mode
/// multiplies it by at most a few more.
const PRICE_SCALE: u32 = 12;

/// The tokens one `PricingUnit` counts, as a power of ten.
const PRICING_UNIT_SCALE: u32 = 6;

/// `rate` times a mode's multiple, in units of 10^-[`PRICE_SCALE`] USD per
/// million tokens, exact unless the multiple has no finite decimal.
fn unit_price(rate: Microusd, (num, den): (i128, i128)) -> i128 {
    let scaled = i128::from(rate.0.max(0)) * 1_000_000 * num;
    (scaled + den / 2) / den
}

/// `value` times 10^-`scale` as a plain decimal with no trailing zeros, the
/// form FOCUS's numeric format takes. No float, so nothing is rounded.
fn decimal(value: i128, scale: u32) -> String {
    let sign = if value < 0 { "-" } else { "" };
    let value = value.unsigned_abs();
    let one = 10u128.pow(scale);
    let whole = value / one;
    let rest = format!("{:0width$}", value % one, width = scale as usize);
    let rest = rest.trim_end_matches('0');
    if rest.is_empty() {
        format!("{sign}{whole}")
    } else {
        format!("{sign}{whole}.{rest}")
    }
}

/// The SKU a token kind of this call was bought as, and its two unit prices.
///
/// `SkuId` is `<model>/<kind>`. `SkuPriceId` adds what else moves the price: the
/// fallback rate, where the row says it was charged at it (`/fallback`, never
/// asked of today's book, see [`priced_as`]), the long-prompt tier
/// (`/long`) and the price mode, `/mode-unrecorded` where the row names none:
/// such a row is priced at the Standard row, because a unit price may not be
/// empty, and says that its mode is unknown rather than that it was standard.
/// So one `SkuPriceId` has one list price at any instant, as FOCUS requires.
fn sku_price(rec: &FocusRecord, kind: TokenKind, prices: &ExportPrices) -> SkuPrice {
    let (model, at) = (rec.model.as_str(), rec.ts_millis);
    let usage = usage_of(rec);
    let listed_as = priced_as(rec);
    let book = prices.listing(listed_as);
    let rate = |book: &tokenfuse_core::PriceBook, usage: &tokenfuse_core::Usage| {
        book.list_rate_at(listed_as, usage, at)
            .map_or(Microusd::ZERO, |p| kind.rate(&p))
    };
    let fallback = rec.price_basis == "fallback";
    // A tier in either book is an id of its own: the charged one has another
    // for a call rerouted to a model the operator prices.
    let tiered = |book: &tokenfuse_core::PriceBook| {
        book.list_rate_at(listed_as, &usage, at)
            != book.list_rate_at(listed_as, &tokenfuse_core::Usage::default(), at)
    };
    let long = tiered(book) || tiered(&prices.charged);
    let multiple = crate::pricemode::list_multiple(&rec.price_mode, model, at);

    let sku_id = format!(
        "{}/{}",
        if model.is_empty() { "unknown" } else { model },
        kind.sku()
    );
    let mut price_id = sku_id.clone();
    if fallback {
        price_id.push_str("/fallback");
    }
    if long {
        price_id.push_str("/long");
    }
    price_id.push('/');
    price_id.push_str(if rec.price_mode.is_empty() {
        "mode-unrecorded"
    } else {
        &rec.price_mode
    });

    let mut m = serde_json::Map::new();
    let mut put = |key: &str, value: &str| {
        m.insert(key.to_string(), serde_json::Value::from(value));
    };
    if !model.is_empty() {
        put("ModelId", model);
    }
    let (developer, family, version) = model_meta(model);
    if let Some(d) = developer {
        put("ModelDeveloper", d);
    }
    if let Some(f) = family {
        put("ModelFamily", &f);
    }
    if let Some(v) = version {
        put("ModelVersion", &v);
    }
    put("TokenDirection", kind.direction());
    if let Some(a) = kind.cache_action() {
        put("TokenCacheAction", a);
    }
    if let Some(ttl) = kind.cache_ttl() {
        put("x_CacheTtl", ttl);
    }
    if long {
        put("x_ContextTier", "Long");
    }
    if !rec.price_mode.is_empty() {
        put("x_PriceMode", &rec.price_mode);
    }
    if fallback {
        put("x_RateBasis", "Fallback");
    }

    SkuPrice {
        list: unit_price(rate(book, &usage), multiple),
        contracted: unit_price(rate(&prices.charged, &usage), multiple),
        details: serde_json::Value::Object(m).to_string(),
        sku_id,
        price_id,
        long,
    }
}

/// A price a `--spec 1.5` row can name: its ids and unit prices, and whether
/// they are those of a long prompt.
pub(crate) struct Offer {
    pub(crate) sku_id: String,
    pub(crate) price_id: String,
    pub(crate) list: i128,
    pub(crate) contracted: i128,
    pub(crate) long: bool,
}

/// [`sku_price`] for a call that never happened: what a row of this model,
/// basis, mode, kind and prompt length at this instant would be priced at. The
/// price list ([`crate::skuprice`]) is built from it, so the two files cannot
/// come to build an id or a price apart.
pub(crate) fn offer(
    model: &str,
    fallback: bool,
    mode: &str,
    kind: TokenKind,
    prompt_tokens: u64,
    at_millis: i64,
    prices: &ExportPrices,
) -> Offer {
    let rec = FocusRecord {
        ts_millis: at_millis,
        model: model.to_string(),
        price_basis: if fallback { "fallback" } else { "" }.to_string(),
        price_mode: mode.to_string(),
        input_tokens: prompt_tokens,
        ..FocusRecord::default()
    };
    let p = sku_price(&rec, kind, prices);
    Offer {
        long: p.long,
        sku_id: p.sku_id,
        price_id: p.price_id,
        list: p.list,
        contracted: p.contracted,
    }
}

/// `PricingUnit` of every priced row.
pub(crate) fn pricing_unit() -> String {
    format!("{} Tokens", 10u64.pow(PRICING_UNIT_SCALE))
}

/// A unit price as the files write it.
pub(crate) fn unit_price_text(value: i128) -> String {
    decimal(value, PRICE_SCALE)
}

/// `RequesterDetails`: the entries FOCUS 1.5 defines for the principal and the
/// credential, `{"key", "value"}` with the kind of entity in `Type`; empty when
/// the row names neither. An entry stands only beside its id column. `Name` is a
/// display name and the gateway holds none, so it is left out. The credential
/// is named by its key id, never by anything that authenticates.
fn requester_details(principal: &str, credential: &str, unit: &str) -> String {
    let mut out = Vec::new();
    if !principal.is_empty() {
        let mut value = serde_json::json!({"Type": "Agent"});
        if !unit.is_empty() {
            value["x_Unit"] = serde_json::Value::from(unit);
        }
        out.push(serde_json::json!({"key": "Principal", "value": value}));
    }
    if !credential.is_empty() {
        out.push(serde_json::json!({"key": "Credential", "value": {"Type": "API Key"}}));
    }
    if out.is_empty() {
        return String::new();
    }
    serde_json::Value::Array(out).to_string()
}

/// The first instant of the UTC calendar month of `ts_millis`, `months` later.
fn month_start(ts_millis: i64, months: i64) -> String {
    let (y, m, _) = civil_from_days(ts_millis.div_euclid(86_400_000));
    let at = y * 12 + i64::from(m) - 1 + months;
    format!(
        "{:04}-{:02}-01T00:00:00Z",
        at.div_euclid(12),
        at.rem_euclid(12) + 1
    )
}

/// One row to be of a call: its token kind and count, and its share of the
/// call's cost. No kind is a charge the trace gives no quantity for.
struct Part {
    sold: Option<(TokenKind, u64)>,
    cost: i64,
}

/// What a trace row is split into.
///
/// An admitted call with token counts is one part per kind, the shares summing
/// to its recorded cost exactly ([`allocate`]). A call that was never sent
/// (refused, held, or answered from the cache) consumed nothing, which is a
/// known zero: one part of zero input tokens. A guardrail's charge and a call
/// settled on the estimate have a cost and no count, so their quantity is
/// unknown: one part with no SKU, never a zero.
fn parts_of(rec: &FocusRecord, cost: i64, prices: &ExportPrices) -> Vec<Part> {
    let unmetered = is_cost_only_decision(&rec.decision);
    let sent = rec.decision == "allow";
    if !unmetered && !sent && cost == 0 {
        return vec![Part {
            sold: Some((TokenKind::InputUncached, 0)),
            cost,
        }];
    }
    let kinds = if unmetered {
        Vec::new()
    } else {
        token_kinds(rec)
    };
    if kinds.is_empty() {
        return vec![Part { sold: None, cost }];
    }
    let shares = allocate(cost, &kind_weights(rec, &kinds, &prices.charged));
    kinds
        .into_iter()
        .zip(shares)
        .map(|(sold, cost)| Part {
            sold: Some(sold),
            cost,
        })
        .collect()
}

/// One trace row as `tokenfuse run-cost` adds it up, its cost split by the same
/// [`parts_of`] the 1.5 rows are (invariant 182). A blocked row has no parts: its
/// recorded cost was never charged.
pub(crate) fn run_cost_row(rec: &FocusRecord, prices: &ExportPrices) -> runcost::Row {
    let parts = if is_blocked_decision(&rec.decision) {
        Vec::new()
    } else {
        parts_of(rec, rec.cost_microusd, prices)
    };
    let unsold = if is_cost_only_decision(&rec.decision) {
        Component::Guardrail
    } else {
        Component::Unmetered
    };
    runcost::Row {
        step: rec.step,
        decision: rec.decision.clone(),
        model: rec.model.clone(),
        cost_microusd: rec.cost_microusd,
        parts: parts
            .into_iter()
            .map(|part| runcost::Part {
                component: part.sold.map_or(unsold, |(kind, _)| kind.component()),
                tokens: part.sold.map_or(0, |(_, n)| n),
                cost_microusd: part.cost,
            })
            .collect(),
        fallback_priced: rec.price_basis == "fallback",
        price_row_missing: prices.lost_the_row_of(rec),
        tool_results: rec
            .tool_result_tokens_est
            .map(|tokens_est| runcost::ToolResults {
                tokens_est,
                new_tokens_est: rec.tool_result_new_tokens_est.unwrap_or(0),
                count: rec.tool_result_count.unwrap_or(0),
            }),
    }
}

/// A `--spec 1.5` row, each value beside the name of its column, in
/// [`HEADER_1_5`] order.
type Row15 = [(&'static str, String); 62];

/// Project one trace row into its `--spec 1.5` rows. The parts of a call are
/// consecutive, numbered by `x_call_part` out of `x_call_parts`. What belongs to
/// the call and not to a kind would double if summed, so it stands on one row:
/// `x_tool_calls` and the reasoning on the output's (reasoning tokens are
/// output, and inside its count), the tool-result estimates on the first.
///
/// The recorded cost is the `EffectiveCost`. `BilledCost` is 0: FOCUS has it only
/// from the party that invoices, which the gateway is not, so a file joined to
/// the provider's own does not double what was billed.
fn to_rows_1_5(
    rec: &FocusRecord,
    prices: &ExportPrices,
    accounts: &Accounts,
) -> Result<Vec<Row15>, String> {
    let blocked = is_blocked_decision(&rec.decision);
    let block_reason = if blocked {
        rec.decision.clone()
    } else {
        String::new()
    };
    let (resource, agent) = filed_under(rec);
    let resource_type = match (resource.is_empty(), agent.is_empty()) {
        (true, _) => "",
        (false, true) => "Client Key",
        (false, false) => "AI Agent",
    };
    let (cost_microusd, cost_basis) = cost_and_basis(rec, blocked);
    // FOCUS bounds are inclusive at the start and exclusive at the end, and the
    // trace holds one instant: the call is charged in the second it settled.
    let start = ts_millis_to_rfc3339(rec.ts_millis);
    let end = ts_millis_to_rfc3339(rec.ts_millis + 1_000);
    let (provider, publisher, issuer) = parties(rec);
    // The trace of a running gateway grows: a call that settled since the issuers
    // were read may name another.
    let (account_id, account_name) = accounts.get(&issuer).cloned().ok_or_else(|| {
        format!("a call of the invoice issuer '{issuer}' was added while this ran; run it again")
    })?;
    let requester = requester_details(&agent, &rec.key_id, &rec.unit);
    let parts = parts_of(rec, cost_microusd, prices);
    let count = parts.len();
    let output_at = parts
        .iter()
        .position(|p| matches!(p.sold, Some((TokenKind::Output, _))))
        .unwrap_or(count - 1);

    let rows = parts
        .into_iter()
        .enumerate()
        .map(|(i, part)| {
            let on_output = i == output_at;
            let once = |n: Option<u64>| count_field(n.filter(|_| i == 0));
            let priced = part.sold.map(|(k, n)| (sku_price(rec, k, prices), k, n));
            // Each empty exactly when the row has no SKU, as FOCUS ties them.
            let sold = |f: &dyn Fn(&SkuPrice, TokenKind, u64) -> String| {
                priced
                    .as_ref()
                    .map(|(p, k, n)| f(p, *k, *n))
                    .unwrap_or_default()
            };
            let cost_at = |unit: fn(&SkuPrice) -> i128| match &priced {
                Some((p, _, n)) => {
                    decimal(unit(p) * i128::from(*n), PRICE_SCALE + PRICING_UNIT_SCALE)
                }
                None => decimal(i128::from(part.cost), 6),
            };
            let description = match part.sold {
                Some((k, n)) if n > 0 => format!("LLM call model={} {}", rec.model, k.label()),
                _ => description_of(rec),
            };
            [
                ("BilledCost", "0".to_string()),
                ("BillingAccountId", account_id.clone()),
                ("BillingAccountName", account_name.clone()),
                ("BillingCurrency", "USD".to_string()),
                ("BillingPeriodEnd", month_start(rec.ts_millis, 1)),
                ("BillingPeriodStart", month_start(rec.ts_millis, 0)),
                ("ChargeCategory", "Usage".to_string()),
                ("ChargeClass", String::new()),
                ("ChargeDescription", description),
                ("ChargeFrequency", "Usage-Based".to_string()),
                ("ChargePeriodEnd", end.clone()),
                ("ChargePeriodStart", start.clone()),
                ("ConsumedQuantity", sold(&|_, _, n| n.to_string())),
                ("ConsumedUnit", sold(&|_, _, _| "Tokens".to_string())),
                ("ContractedCost", cost_at(|p| p.contracted)),
                (
                    "ContractedUnitPrice",
                    sold(&|p, _, _| decimal(p.contracted, PRICE_SCALE)),
                ),
                ("CredentialId", rec.key_id.clone()),
                ("EffectiveCost", usd_string(part.cost)),
                ("HostProviderName", provider.clone()),
                ("InvoiceIssuerName", issuer.clone()),
                ("ListCost", cost_at(|p| p.list)),
                (
                    "ListUnitPrice",
                    sold(&|p, _, _| decimal(p.list, PRICE_SCALE)),
                ),
                ("PricingCategory", sold(&|_, _, _| "Standard".to_string())),
                (
                    "PricingQuantity",
                    sold(&|_, _, n| decimal(i128::from(n), PRICING_UNIT_SCALE)),
                ),
                ("PricingUnit", sold(&|_, _, _| pricing_unit())),
                ("PrincipalId", agent.clone()),
                ("RequesterDetails", requester.clone()),
                ("ResourceId", resource.clone()),
                // A display name, which must not repeat the id; the trace has none.
                ("ResourceName", String::new()),
                ("ResourceType", resource_type.to_string()),
                ("ServiceCategory", "AI and Machine Learning".to_string()),
                ("ServiceName", service_of(rec).to_string()),
                ("ServiceProviderName", provider.clone()),
                ("ServiceSubcategory", "Generative AI".to_string()),
                ("SkuId", sold(&|p, _, _| p.sku_id.clone())),
                ("SkuMeter", sold(&|_, k, _| k.meter().to_string())),
                ("SkuPriceDetails", sold(&|p, _, _| p.details.clone())),
                ("SkuPriceId", sold(&|p, _, _| p.price_id.clone())),
                ("x_block_reason", block_reason.clone()),
                ("x_blocked", blocked.to_string()),
                ("x_call_part", (i + 1).to_string()),
                ("x_call_parts", count.to_string()),
                ("x_cost_basis", cost_basis.to_string()),
                (
                    "x_cost_only",
                    is_cost_only_decision(&rec.decision).to_string(),
                ),
                ("x_cost_source", COST_SOURCE.to_string()),
                ("x_identity_reason", rec.identity_reason.clone()),
                ("x_model", rec.model.clone()),
                ("x_model_publisher", publisher.clone()),
                ("x_outcome", rec.outcome.clone()),
                ("x_parent_run_id", rec.parent_run_id.clone()),
                ("x_pii_findings", rec.pii_findings.clone()),
                ("x_price_basis", rec.price_basis.clone()),
                ("x_price_mode", rec.price_mode.clone()),
                (
                    "x_reasoning_basis",
                    if on_output {
                        rec.reasoning_basis.clone()
                    } else {
                        String::new()
                    },
                ),
                (
                    "x_reasoning_tokens",
                    count_field(rec.reasoning_tokens.filter(|_| on_output)),
                ),
                ("x_run_id", rec.run_id.clone()),
                ("x_step", rec.step.to_string()),
                (
                    "x_tool_calls",
                    count_field(rec.tool_calls.filter(|_| on_output).map(u64::from)),
                ),
                ("x_tool_result_count", once(rec.tool_result_count)),
                (
                    "x_tool_result_new_tokens_est",
                    once(rec.tool_result_new_tokens_est),
                ),
                ("x_tool_result_tokens_est", once(rec.tool_result_tokens_est)),
                ("x_unit", rec.unit.clone()),
            ]
        })
        .collect();
    Ok(rows)
}

/// The 1.5 columns that hold a number. Every other column is text, a column
/// added tomorrow included, so forgetting to name one here keeps it safe.
const NUMBERS_1_5: [&str; 16] = [
    "BilledCost",
    "ConsumedQuantity",
    "ContractedCost",
    "ContractedUnitPrice",
    "EffectiveCost",
    "ListCost",
    "ListUnitPrice",
    "PricingQuantity",
    "x_call_part",
    "x_call_parts",
    "x_reasoning_tokens",
    "x_step",
    "x_tool_calls",
    "x_tool_result_count",
    "x_tool_result_new_tokens_est",
    "x_tool_result_tokens_est",
];

/// Whether a spreadsheet could read `text` as a formula: its first character
/// that is seen is `=`, `+`, `-` or `@`, full-width forms included, or it opens
/// with a tab or a line break. Blanks and invisible characters before the first
/// seen one are looked past, because what a program strips on import differs. So
/// is a double quote: read at a separator, it opens a field and is not shown.
fn opens_as_formula(text: &str) -> bool {
    let unseen = |c: char| {
        c.is_whitespace()
            || c.is_control()
            || c == '"'
            || matches!(
                c,
                '\u{ad}'
                    | '\u{61c}'
                    | '\u{180e}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}'
                    | '\u{feff}'
            )
    };
    text.starts_with(['\t', '\r', '\n'])
        || text.trim_start_matches(unseen).starts_with([
            '=', '+', '-', '@', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}',
        ])
}

/// What a spreadsheet may split a text at when it does not split at commas: its
/// list separator (`;` in much of Europe), `|`, a tab, a line break. A comma is
/// not one: a program that splits at commas honours the quotes of a cell with one.
const SEPARATORS: [char; 5] = [';', '|', '\t', '\r', '\n'];

/// The mark that makes a cell text.
const MARK: char = '\'';

/// A text cell of the 1.5 file. Run ids, agent ids, outcomes and model names are
/// written by whoever calls the gateway, and a spreadsheet runs a cell that
/// begins as a formula. So at the start of the text and after every separator in
/// it, a [`MARK`] goes in where a formula or a mark of its own would stand.
///
/// A mark in one of those places is then always an added one or stands behind an
/// added one: a reader drops one mark in each such place that has it, and two
/// values never become one cell.
pub(crate) fn text_cell(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 1);
    let mut starts = true;
    for (i, c) in text.char_indices() {
        let rest = &text[i..];
        if starts && (rest.starts_with(MARK) || opens_as_formula(rest)) {
            out.push(MARK);
        }
        out.push(c);
        starts = SEPARATORS.contains(&c);
    }
    out
}

/// The 1.5 columns that hold JSON.
const JSON_1_5: [&str; 2] = ["RequesterDetails", "SkuPriceDetails"];

/// A cell as the file holds it, by the type of its column and never by a look at
/// the value: a negative amount stays a number. In JSON a mark would change a
/// string, so a separator is written as its JSON escape and there is nothing to
/// split at; a tab and a line break are escaped in JSON already.
fn cell_1_5(name: &str, value: &str) -> String {
    if NUMBERS_1_5.contains(&name) {
        value.to_string()
    } else if JSON_1_5.contains(&name) {
        value.replace(';', "\\u003b").replace('|', "\\u007c")
    } else {
        text_cell(value)
    }
}

/// [`csv_quote`], and a cell with any other separator in it is quoted too.
pub(crate) fn quoted_1_5(cell: &str) -> String {
    let quoted = csv_quote(cell);
    if quoted.len() == cell.len() && cell.contains(SEPARATORS) {
        format!("\"{cell}\"")
    } else {
        quoted
    }
}

/// How many cells of each column were written with a [`MARK`] they did not have.
type Marked = BTreeMap<&'static str, u64>;

/// The chosen `columns` of a row as a line of the file.
fn line_1_5(row: &Row15, columns: &[usize], marked: &mut Marked) -> String {
    let cells: Vec<String> = columns
        .iter()
        .map(|c| {
            let (name, value) = &row[*c];
            let cell = cell_1_5(name, value);
            if !JSON_1_5.contains(name) && cell != *value {
                *marked.entry(*name).or_default() += 1;
            }
            quoted_1_5(&cell)
        })
        .collect();
    cells.join(",")
}

/// Parse a minimal RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff]Z`) into
/// epoch milliseconds, for `--from`/`--to`. Deliberately narrow — no
/// non-`Z` timezone offsets — good enough for CLI filter flags without a
/// date-parsing dependency.
///
/// `pub(crate)` so `tokenfuse outcomes` ([`crate::outcomescli`]) can reuse the
/// exact same `--from`/`--to` parsing instead of duplicating it.
pub(crate) fn parse_rfc3339_millis(s: &str) -> Result<i64, String> {
    let s = s.trim();
    let bad = || format!("expected RFC3339 like 2026-01-02T15:04:05Z, got '{s}'");
    let body = s.strip_suffix('Z').ok_or_else(bad)?;
    let (date, time) = body.split_once('T').ok_or_else(bad)?;

    let mut dp = date.split('-');
    let y: i64 = dp.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let m: u32 = dp.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let d: u32 = dp.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    if dp.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(bad());
    }

    // Fractional seconds (if any) aren't needed at second precision.
    let time = time.split('.').next().unwrap_or(time);
    let mut tp = time.split(':');
    let hh: i64 = tp.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let mm: i64 = tp.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    let ss: i64 = tp.next().ok_or_else(bad)?.parse().map_err(|_| bad())?;
    if tp.next().is_some()
        || !(0..24).contains(&hh)
        || !(0..60).contains(&mm)
        || !(0..60).contains(&ss)
    {
        return Err(bad());
    }

    let days = days_from_civil(y, m, d);
    Ok(days * 86_400_000 + hh * 3_600_000 + mm * 60_000 + ss * 1000)
}

/// [`parse_rfc3339_millis`] with the fraction of a second kept, up to the
/// millisecond it ends in: a call's instant is in whole milliseconds, so it is
/// before the bound exactly when it is before that millisecond.
fn parse_rfc3339_millis_up(s: &str) -> Result<i64, String> {
    let whole = parse_rfc3339_millis(s)?;
    let Some((_, fraction)) = s.trim().trim_end_matches('Z').split_once('.') else {
        return Ok(whole);
    };
    if fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "expected RFC3339 like 2026-01-02T15:04:05.678Z, got '{s}'"
        ));
    }
    let digit = |i: usize| i64::from(fraction.as_bytes().get(i).map_or(0, |b| b - b'0'));
    let millis = digit(0) * 100 + digit(1) * 10 + digit(2);
    let more = fraction.bytes().skip(3).any(|b| b != b'0');
    Ok(whole + millis + i64::from(more))
}

/// One exported row, keyed by header name. Test-only: a consumer reads the
/// CSV by name, so the tests do too, and a column that does not exist is a
/// test failure naming it rather than an index out of range.
#[cfg(test)]
pub(crate) type ExportRow = std::collections::BTreeMap<String, String>;

/// The value of column `name` in `row`, failing the test by name when the
/// export has no such column.
#[cfg(test)]
pub(crate) fn col<'a>(row: &'a ExportRow, name: &str) -> &'a str {
    row.get(name)
        .map(String::as_str)
        .unwrap_or_else(|| panic!("the export has no {name} column"))
}

/// Read an export back: RFC 4180, the exact dialect [`csv_quote`] writes
/// (a field is quoted when it holds a comma, a quote, CR or LF; a quote
/// inside is doubled; each record ends in LF). Written out rather than taken
/// from a crate so that the reader is independent of the writer it checks.
#[cfg(test)]
pub(crate) fn parse_export_csv(text: &str) -> Vec<ExportRow> {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut record: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => quoted = true,
            ',' => record.push(std::mem::take(&mut field)),
            '\n' => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
            }
            _ => field.push(c),
        }
    }
    assert!(!quoted, "the export ends inside a quoted field");
    assert!(
        field.is_empty() && record.is_empty(),
        "the export's last record is not terminated by a newline"
    );
    let mut it = records.into_iter();
    let header = it.next().expect("the export has a header line");
    it.map(|values| {
        assert_eq!(
            values.len(),
            header.len(),
            "a record has {} fields and the header {}: {values:?}",
            values.len(),
            header.len()
        );
        header.iter().cloned().zip(values).collect()
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink::{CallRecord, EventSink, ParquetSink};

    // -- CSV quoting -----------------------------------------------------

    #[test]
    fn csv_quote_leaves_plain_fields_bare() {
        assert_eq!(csv_quote("claude-sonnet"), "claude-sonnet");
        assert_eq!(csv_quote(""), "");
    }

    #[test]
    fn csv_quote_wraps_and_escapes_commas_and_quotes() {
        assert_eq!(csv_quote("a,b"), "\"a,b\"");
        assert_eq!(csv_quote("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_quote("a, \"b\""), "\"a, \"\"b\"\"\"");
    }

    #[test]
    fn csv_quote_wraps_newlines() {
        assert_eq!(csv_quote("a\nb"), "\"a\nb\"");
        assert_eq!(csv_quote("a\rb"), "\"a\rb\"");
    }

    // -- provider inference ------------------------------------------------

    #[test]
    fn provider_from_model_recognizes_known_families() {
        use crate::billingparty::publisher_from_model as provider_from_model;
        assert_eq!(provider_from_model("claude-sonnet"), "Anthropic");
        assert_eq!(provider_from_model("claude-3-5-haiku"), "Anthropic");
        assert_eq!(provider_from_model("gpt-4o"), "OpenAI");
        assert_eq!(provider_from_model("o3-mini"), "OpenAI");
        assert_eq!(provider_from_model("gemini-1.5-pro"), "Google");
        assert_eq!(provider_from_model("llama-3-70b"), "Meta");
        assert_eq!(provider_from_model("mistral-large"), "Mistral AI");
        assert_eq!(provider_from_model("some-custom-model"), "Unknown");
    }

    // -- blocked-decision set ------------------------------------------------

    #[test]
    fn is_blocked_decision_matches_the_seven_breaker_reasons() {
        for d in [
            "budget_exceeded",
            "policy_violation",
            "loop_detected",
            "killed",
            "wasm_policy",
            "taint_blocked",
            "dlp_blocked",
        ] {
            assert!(is_blocked_decision(d), "{d} should be blocked");
        }
        assert!(!is_blocked_decision("allow"));
        assert!(!is_blocked_decision("cache_hit"));
    }

    // -- RFC 3339 timestamp round-trip ------------------------------------

    #[test]
    fn ts_millis_to_rfc3339_known_values() {
        assert_eq!(ts_millis_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(ts_millis_to_rfc3339(1_000), "1970-01-01T00:00:01Z");
        assert_eq!(ts_millis_to_rfc3339(86_400_000), "1970-01-02T00:00:00Z");
        assert_eq!(
            ts_millis_to_rfc3339(1_704_067_200_000),
            "2024-01-01T00:00:00Z"
        );
        // Leap day.
        assert_eq!(
            ts_millis_to_rfc3339(1_709_208_000_000),
            "2024-02-29T12:00:00Z"
        );
    }

    #[test]
    fn parse_rfc3339_millis_known_values() {
        assert_eq!(parse_rfc3339_millis("1970-01-01T00:00:00Z"), Ok(0));
        assert_eq!(
            parse_rfc3339_millis("2024-01-01T00:00:00Z"),
            Ok(1_704_067_200_000)
        );
        assert_eq!(
            parse_rfc3339_millis("2024-02-29T12:00:00Z"),
            Ok(1_709_208_000_000)
        );
        // Fractional seconds are accepted and truncated.
        assert_eq!(
            parse_rfc3339_millis("2024-01-01T00:00:00.999Z"),
            Ok(1_704_067_200_000)
        );
    }

    #[test]
    fn parse_rfc3339_millis_rejects_malformed_input() {
        assert!(parse_rfc3339_millis("not-a-date").is_err());
        assert!(parse_rfc3339_millis("2024-01-01 00:00:00").is_err()); // no 'T'/'Z'
        assert!(parse_rfc3339_millis("2024-13-01T00:00:00Z").is_err()); // bad month
        assert!(parse_rfc3339_millis("2024-01-01T25:00:00Z").is_err()); // bad hour
    }

    #[test]
    fn rfc3339_round_trips_over_a_range_of_days() {
        use tokenfuse_core::timefmt::civil_from_days;
        // civil_from_days / days_from_civil must be exact inverses across a
        // span that includes multiple leap years and century boundaries.
        for days in -1000..1000 {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days, "{y:04}-{m:02}-{d:02}");
        }
    }

    // -- golden end-to-end export -----------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn rec(
        ts_millis: i64,
        run_id: &str,
        model: &str,
        decision: &str,
        input_tokens: u64,
        output_tokens: u64,
        cost_microusd: i64,
        agent_id: &str,
    ) -> CallRecord {
        rec_with_parent_and_outcome(
            ts_millis,
            run_id,
            model,
            decision,
            input_tokens,
            output_tokens,
            cost_microusd,
            agent_id,
            "",
            "",
            "",
            None,
        )
    }

    /// Like [`rec`], but also sets `parent_run_id` (P3), `outcome` (P4),
    /// `unit` (docs/20-identity-map.md), and `tool_calls` (I1,
    /// docs/21-tool-runs.md) - exercises `x_parent_run_id`, `x_outcome`,
    /// `x_unit`, and `x_tool_calls` sourcing together (see
    /// `exports_a_fixture_trace_to_the_exact_expected_csv`).
    #[allow(clippy::too_many_arguments)]
    fn rec_with_parent_and_outcome(
        ts_millis: i64,
        run_id: &str,
        model: &str,
        decision: &str,
        input_tokens: u64,
        output_tokens: u64,
        cost_microusd: i64,
        agent_id: &str,
        parent_run_id: &str,
        outcome: &str,
        unit: &str,
        tool_calls: Option<u32>,
    ) -> CallRecord {
        CallRecord {
            ts_millis,
            run_id: run_id.into(),
            model: model.into(),
            decision: decision.into(),
            input_tokens,
            output_tokens,
            cost_microusd,
            step: 1,
            agent_id: agent_id.into(),
            saved_microusd: 0,
            parent_run_id: parent_run_id.into(),
            on_behalf_of: String::new(),
            outcome: outcome.into(),
            key_id: String::new(),
            unit: unit.into(),
            tool_calls,
            tools_offered: None,
            tools_would_prune: None,
            pruned_schema_tokens_est: None,
            identity_reason: None,
            pii_findings: None,
            price_basis: None,
            cache_read_tokens: None,
            cache_write_tokens: None,
            cache_write_1h_tokens: None,
            reasoning_tokens: None,
            reasoning_basis: None,
            provider_name: None,
            invoice_issuer_name: None,
            tool_result_tokens_est: None,
            tool_result_new_tokens_est: None,
            tool_result_count: None,
            price_mode: None,
        }
    }

    #[tokio::test]
    async fn exports_a_fixture_trace_to_the_exact_expected_csv() {
        let dir = std::env::temp_dir().join(format!("tf-focus-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let out = dir.join("focus.csv");

        {
            let sink = ParquetSink::new(&dir, 1).unwrap();
            // A: a normal settled allow (real parsed usage), WITH a parent run,
            // an outcome tag, a resolved unit, AND two observed tool calls -
            // exercises P3's x_parent_run_id sourcing, P4's x_outcome
            // sourcing, unit identity's x_unit sourcing, and I1's
            // x_tool_calls sourcing together.
            sink.record(rec_with_parent_and_outcome(
                0,
                "run-a",
                "claude-sonnet",
                "allow",
                100,
                50,
                345_000,
                "agent-1",
                "run-parent-a",
                "case_resolved",
                "treasury",
                Some(2),
            ));
            // B: SettleGuard-drop-without-complete edge case — allow, zero
            // tokens, non-zero cost (the reserved fallback) -> "estimated".
            sink.record(rec(1_000, "run-a", "gpt-4o", "allow", 0, 0, 1_000_000, ""));
            // C: a genuine $0 cache hit -> "settled", not "estimated".
            sink.record(rec(
                2_000,
                "run-b",
                "claude-haiku",
                "cache_hit",
                0,
                0,
                0,
                "agent-2",
            ));
            // D: a Breaker block, with a comma AND a quote in the model name
            // and a comma in the agent id, to exercise RFC 4180 quoting.
            sink.record(rec(
                3_000,
                "run-b",
                "claude-sonnet, pro\"tier",
                "budget_exceeded",
                0,
                0,
                250_000,
                "agent://team,ops",
            ));
        }

        let args = Args {
            traces: Some(dir.to_str().unwrap().to_string()),
            out: Some(out.to_str().unwrap().to_string()),
            ..Default::default()
        };
        run(&args).await.expect("export should succeed");

        let got = std::fs::read_to_string(&out).unwrap();
        let want = concat!(
            "BilledCost,EffectiveCost,BillingCurrency,ChargePeriodStart,ChargePeriodEnd,",
            "ChargeDescription,ProviderName,PublisherName,InvoiceIssuerName,ServiceName,",
            "ServiceCategory,ResourceId,ResourceName,SubAccountId,SubAccountName,x_run_id,",
            "x_parent_run_id,x_agent_id,x_model,x_tokens_in,x_tokens_out,x_blocked,x_cost_basis,",
            "x_outcome,x_unit,x_tool_calls,x_key_id,x_block_reason,x_identity_reason,x_price_basis,",
            "x_pii_findings,x_cache_read_tokens,x_cache_write_tokens,x_cache_write_1h_tokens,",
            "x_reasoning_tokens,x_reasoning_basis,x_step,x_cost_only,x_price_mode,",
            "x_tool_result_tokens_est,x_tool_result_new_tokens_est,x_tool_result_count\n",
            "0.345000,0.345000,USD,1970-01-01T00:00:00Z,1970-01-01T00:00:00Z,",
            "LLM call model=claude-sonnet,Anthropic,Anthropic,Anthropic,LLM inference,",
            "AI and Machine Learning,agent-1,agent-1,run-a,run-a,run-a,run-parent-a,agent-1,",
            "claude-sonnet,100,50,false,settled,case_resolved,treasury,2,,,,,,,,,,,1,false,,,,\n",
            "1.000000,1.000000,USD,1970-01-01T00:00:01Z,1970-01-01T00:00:01Z,",
            "LLM call model=gpt-4o,OpenAI,OpenAI,OpenAI,LLM inference,AI and Machine Learning,",
            ",,run-a,run-a,run-a,,,gpt-4o,0,0,false,estimated,,,,,,,,,,,,,,1,false,,,,\n",
            "0.000000,0.000000,USD,1970-01-01T00:00:02Z,1970-01-01T00:00:02Z,",
            "LLM call model=claude-haiku,Anthropic,Anthropic,Anthropic,LLM inference,",
            "AI and Machine Learning,agent-2,agent-2,run-b,run-b,run-b,,agent-2,claude-haiku,",
            "0,0,false,settled,,,,,,,,,,,,,,1,false,,,,\n",
            "0.000000,0.000000,USD,1970-01-01T00:00:03Z,1970-01-01T00:00:03Z,",
            "\"LLM call model=claude-sonnet, pro\"\"tier\",Anthropic,Anthropic,Anthropic,",
            "LLM inference,AI and Machine Learning,\"agent://team,ops\",\"agent://team,ops\",",
            "run-b,run-b,run-b,,\"agent://team,ops\",\"claude-sonnet, pro\"\"tier\",0,0,true,",
            "blocked,,,,,budget_exceeded,,,,,,,,,1,false,,,,\n",
        );
        assert_eq!(got, want);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn from_to_window_filters_rows() {
        let dir =
            std::env::temp_dir().join(format!("tf-focus-export-window-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let out = dir.join("focus.csv");

        {
            let sink = ParquetSink::new(&dir, 1).unwrap();
            sink.record(rec(0, "run-a", "m", "allow", 1, 1, 1_000, ""));
            sink.record(rec(10_000, "run-b", "m", "allow", 1, 1, 1_000, ""));
        }

        let args = Args {
            traces: Some(dir.to_str().unwrap().to_string()),
            out: Some(out.to_str().unwrap().to_string()),
            from: Some("1970-01-01T00:00:05Z".to_string()),
            to: None,
            ..Default::default()
        };
        run(&args).await.expect("export should succeed");
        let got = std::fs::read_to_string(&out).unwrap();
        assert_eq!(got.lines().count(), 2); // header + run-b only
        assert!(got.contains("run-b"));
        assert!(!got.contains("run-a"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn missing_traces_dir_is_a_clear_error_not_a_panic() {
        let args = Args {
            traces: Some("/nonexistent/tf-focus-export-dir-xyz".to_string()),
            out: Some("/tmp/should-not-be-written.csv".to_string()),
            ..Default::default()
        };
        let err = run(&args).await.unwrap_err();
        assert!(err.contains("nonexistent"), "{err}");
    }

    // -- who a row is filed under (invariant 81) ------------------------------

    /// A trace row as the gateway writes it, with the credential it was made
    /// with. `step`, `saved_microusd` and the shadow-pruning columns do not
    /// reach the export and are left at their defaults.
    fn keyed(
        ts_millis: i64,
        run_id: &str,
        decision: &str,
        agent_id: &str,
        key_id: &str,
        unit: &str,
    ) -> CallRecord {
        let mut r = rec_with_parent_and_outcome(
            ts_millis,
            run_id,
            "gpt-4o-mini",
            decision,
            0,
            0,
            0,
            agent_id,
            "",
            "",
            unit,
            None,
        );
        r.key_id = key_id.into();
        r
    }

    /// Write `records` to a fresh trace directory, export it, and read the
    /// CSV back as rows keyed by header name, in export order.
    async fn export_rows(tag: &str, records: Vec<CallRecord>) -> Vec<ExportRow> {
        let dir =
            std::env::temp_dir().join(format!("tf-focus-export-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let out = dir.join("focus.csv");
        {
            let sink = ParquetSink::new(&dir, 1).unwrap();
            for r in records {
                sink.record(r);
            }
        }
        let args = Args {
            traces: Some(dir.to_str().unwrap().to_string()),
            out: Some(out.to_str().unwrap().to_string()),
            ..Default::default()
        };
        run(&args).await.expect("export should succeed");
        let text = std::fs::read_to_string(&out).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        parse_export_csv(&text)
    }

    /// The R6 run of 2026-10-07, reduced to its two rows: a key bound to its
    /// own agent presents another agent's id, strict identity refuses it,
    /// and the trace row carries the CLAIMED id in `agent_id` (the header)
    /// beside the credential that really called in `key_id`. The export
    /// used to file the refusal under the claimed agent, so a downstream
    /// console showed the victim with blocked calls it never made.
    #[tokio::test]
    async fn an_identity_refused_row_is_filed_under_the_credential_not_the_claim() {
        let rows = export_rows(
            "identity-refused",
            vec![
                keyed(
                    0,
                    "run-flint",
                    "allow",
                    "agent://taipanbox.dev/routers/flint",
                    "flint-key",
                    "routers",
                ),
                keyed(
                    1_000,
                    "run-imposter",
                    "identity_mismatch",
                    "agent://taipanbox.dev/routers/flint",
                    "forge-imposter",
                    "forge",
                ),
            ],
        )
        .await;
        assert_eq!(rows.len(), 2);

        let refused = &rows[1];
        assert_eq!(col(refused, "x_run_id"), "run-imposter");
        assert_eq!(col(refused, "ResourceId"), "key:forge-imposter");
        assert_eq!(col(refused, "ResourceName"), "key:forge-imposter");
        assert_eq!(
            col(refused, "x_agent_id"),
            "",
            "an agent id the gateway refused as unauthenticated is not reported as the caller"
        );
        assert_eq!(col(refused, "x_key_id"), "forge-imposter");
        assert_eq!(col(refused, "x_block_reason"), "identity_mismatch");
        assert_eq!(col(refused, "x_blocked"), "true");
        assert_eq!(col(refused, "BilledCost"), "0.000000");
        for (name, value) in refused {
            assert!(
                !value.contains("routers/flint"),
                "the refused row still names the agent it claimed to be, in {name}: {value}"
            );
        }

        // The honest call by the real agent is untouched.
        let honest = &rows[0];
        assert_eq!(
            col(honest, "ResourceId"),
            "agent://taipanbox.dev/routers/flint"
        );
        assert_eq!(
            col(honest, "x_agent_id"),
            "agent://taipanbox.dev/routers/flint"
        );
        assert_eq!(col(honest, "x_key_id"), "flint-key");
        assert_eq!(col(honest, "x_block_reason"), "");
    }

    /// A gateway with no client keys has no credential to name: `key_id` is
    /// empty on every row. A refusal for identity there (a header that
    /// contradicts a proven delegation chain) is still not filed under the
    /// claimed agent; it is filed under nobody, which a consumer can see,
    /// rather than under somebody, which it cannot tell from the truth.
    #[tokio::test]
    async fn an_identity_refused_row_with_no_credential_names_no_resource() {
        let rows = export_rows(
            "identity-refused-keyless",
            vec![keyed(
                0,
                "run-x",
                "identity_mismatch",
                "agent://acme/victim",
                "",
                "",
            )],
        )
        .await;
        assert_eq!(rows.len(), 1);
        assert_eq!(col(&rows[0], "ResourceId"), "");
        assert_eq!(col(&rows[0], "ResourceName"), "");
        assert_eq!(col(&rows[0], "x_agent_id"), "");
        assert_eq!(col(&rows[0], "x_key_id"), "");
        assert_eq!(col(&rows[0], "x_block_reason"), "identity_mismatch");
    }

    #[tokio::test]
    async fn every_row_carries_the_key_it_was_made_with() {
        let rows = export_rows(
            "key-id",
            vec![
                keyed(0, "run-1", "allow", "agent://acme/a", "key-a", "u"),
                keyed(1_000, "run-2", "cache_hit", "agent://acme/b", "key-b", "u"),
                keyed(
                    2_000,
                    "run-3",
                    "budget_exceeded",
                    "agent://acme/c",
                    "key-c",
                    "u",
                ),
                keyed(3_000, "run-4", "allow", "agent://acme/d", "", ""),
            ],
        )
        .await;
        let keys: Vec<&str> = rows.iter().map(|r| col(r, "x_key_id")).collect();
        assert_eq!(keys, ["key-a", "key-b", "key-c", ""]);
        // Only an identity refusal moves the resource; a budget block by an
        // authenticated caller stays filed under its agent.
        assert_eq!(col(&rows[2], "ResourceId"), "agent://acme/c");
        assert_eq!(col(&rows[2], "x_agent_id"), "agent://acme/c");
    }

    /// Every one of the nine Breaker reasons is named on its row; an allowed
    /// call, a cache hit and a policy plane's own refusal (which is not a
    /// Breaker block, `x_blocked` false) name none, so the column is
    /// non-empty exactly when `x_blocked` is true.
    #[tokio::test]
    async fn a_blocked_row_names_its_reason_and_any_other_row_names_none() {
        let reasons = [
            "budget_exceeded",
            "policy_violation",
            "loop_detected",
            "killed",
            "wasm_policy",
            "taint_blocked",
            "dlp_blocked",
            "unit_budget_exceeded",
            "identity_mismatch",
        ];
        let others = ["allow", "cache_hit", "wardryx_deny", "wardryx_hold"];
        let mut records = Vec::new();
        for (i, d) in reasons.iter().chain(others.iter()).enumerate() {
            records.push(keyed(
                i as i64 * 1_000,
                &format!("run-{i:02}"),
                d,
                "agent://acme/a",
                "key-a",
                "u",
            ));
        }
        let rows = export_rows("block-reason", records).await;
        assert_eq!(rows.len(), reasons.len() + others.len());
        for (i, d) in reasons.iter().enumerate() {
            assert_eq!(col(&rows[i], "x_block_reason"), *d, "row for {d}");
            assert_eq!(col(&rows[i], "x_blocked"), "true", "row for {d}");
        }
        for (j, d) in others.iter().enumerate() {
            let row = &rows[reasons.len() + j];
            assert_eq!(col(row, "x_block_reason"), "", "row for {d}");
            assert_eq!(col(row, "x_blocked"), "false", "row for {d}");
        }
    }

    /// A control, not a red-first test: a trace segment written before the
    /// gateway recorded `key_id` (12 columns) still exports beside a current
    /// one, with the key empty and every row present. The column is read
    /// through `COALESCE`, the rule every appended column already follows
    /// (invariant 6).
    #[tokio::test]
    async fn a_trace_written_before_key_id_existed_still_exports() {
        use datafusion::arrow::array::{Int64Array, StringArray, UInt32Array, UInt64Array};
        use datafusion::arrow::datatypes::{DataType, Field, Schema};
        use datafusion::arrow::record_batch::RecordBatch;
        use datafusion::parquet::arrow::ArrowWriter;
        use std::sync::Arc;

        let dir =
            std::env::temp_dir().join(format!("tf-focus-export-pre-key-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("focus.csv");

        let old = Arc::new(Schema::new(vec![
            Field::new("ts_millis", DataType::Int64, false),
            Field::new("run_id", DataType::Utf8, false),
            Field::new("model", DataType::Utf8, false),
            Field::new("decision", DataType::Utf8, false),
            Field::new("input_tokens", DataType::UInt64, false),
            Field::new("output_tokens", DataType::UInt64, false),
            Field::new("cost_microusd", DataType::Int64, false),
            Field::new("step", DataType::UInt32, false),
            Field::new("agent_id", DataType::Utf8, false),
            Field::new("saved_microusd", DataType::Int64, false),
            Field::new("parent_run_id", DataType::Utf8, false),
            Field::new("on_behalf_of", DataType::Utf8, false),
        ]));
        let batch = RecordBatch::try_new(
            old.clone(),
            vec![
                Arc::new(Int64Array::from(vec![0i64])),
                Arc::new(StringArray::from(vec!["run-old"])),
                Arc::new(StringArray::from(vec!["claude-sonnet"])),
                Arc::new(StringArray::from(vec!["allow"])),
                Arc::new(UInt64Array::from(vec![10u64])),
                Arc::new(UInt64Array::from(vec![5u64])),
                Arc::new(Int64Array::from(vec![105i64])),
                Arc::new(UInt32Array::from(vec![1u32])),
                Arc::new(StringArray::from(vec!["agent://acme/old"])),
                Arc::new(Int64Array::from(vec![0i64])),
                Arc::new(StringArray::from(vec![""])),
                Arc::new(StringArray::from(vec![""])),
            ],
        )
        .unwrap();
        {
            let file = std::fs::File::create(dir.join("calls-pre-key-id.parquet")).unwrap();
            let mut w = ArrowWriter::try_new(file, old, None).unwrap();
            w.write(&batch).unwrap();
            w.close().unwrap();
        }
        {
            let sink = ParquetSink::new(&dir, 1).unwrap();
            sink.record(keyed(
                1_000,
                "run-new",
                "allow",
                "agent://acme/new",
                "key-n",
                "u",
            ));
        }

        let args = Args {
            traces: Some(dir.to_str().unwrap().to_string()),
            out: Some(out.to_str().unwrap().to_string()),
            ..Default::default()
        };
        run(&args)
            .await
            .expect("a directory mixing pre-key_id and current segments must export");
        let rows = parse_export_csv(&std::fs::read_to_string(&out).unwrap());
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(rows.len(), 2);
        assert_eq!(col(&rows[0], "x_run_id"), "run-old");
        assert_eq!(col(&rows[0], "ResourceId"), "agent://acme/old");
        assert_eq!(
            rows[0].get("x_key_id").map(String::as_str).unwrap_or(""),
            ""
        );
        assert_eq!(col(&rows[1], "x_run_id"), "run-new");
    }

    /// 200 seeded rows refused for identity, each with a claimed agent id
    /// and a key id drawn from an alphabet of CSV-hostile characters (comma,
    /// quote, CR, LF, a non-ASCII letter). Every row must round-trip through
    /// the CSV, carry its own key in `x_key_id`, and never put the claim in
    /// `ResourceId`, `ResourceName` or `x_agent_id`.
    #[tokio::test]
    async fn hostile_claims_and_keys_never_reach_the_resource_columns() {
        const ALPHABET: &[&str] = &[
            "a", "Z", "0", ",", "\"", "\n", "\r", " ", "\u{e9}", "/", ":", "-",
        ];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state >> 33
        };
        let mut want = Vec::new();
        let mut records = Vec::new();
        for seed in 0..200usize {
            let claim_len = 1 + next() % 12;
            let claim_tail: String = (0..claim_len)
                .map(|_| ALPHABET[(next() as usize) % ALPHABET.len()])
                .collect();
            let claim = format!("agent://victim/{claim_tail}");
            // Every fourth row has no credential at all.
            let key = if seed % 4 == 0 {
                String::new()
            } else {
                let key_len = next() % 10;
                let tail: String = (0..key_len)
                    .map(|_| ALPHABET[(next() as usize) % ALPHABET.len()])
                    .collect();
                format!("k{tail}")
            };
            let run_id = format!("run-{seed:03}");
            records.push(keyed(
                seed as i64,
                &run_id,
                "identity_mismatch",
                &claim,
                &key,
                "",
            ));
            want.push((run_id, claim, key));
        }
        let rows = export_rows("hostile", records).await;
        assert_eq!(rows.len(), want.len());
        for (row, (run_id, claim, key)) in rows.iter().zip(&want) {
            assert_eq!(col(row, "x_run_id"), run_id.as_str());
            assert_eq!(col(row, "x_key_id"), key.as_str(), "{run_id}");
            let resource = if key.is_empty() {
                String::new()
            } else {
                format!("key:{key}")
            };
            assert_eq!(col(row, "ResourceId"), resource, "{run_id}");
            assert_eq!(col(row, "ResourceName"), resource, "{run_id}");
            assert_eq!(col(row, "x_agent_id"), "", "{run_id}");
            for name in ["ResourceId", "ResourceName", "x_agent_id"] {
                assert_ne!(col(row, name), claim.as_str(), "{run_id}: {name}");
            }
        }
    }

    // -- FOCUS 1.5 (invariant 150) ---------------------------------------------

    fn focus_record(model: &str, decision: &str) -> FocusRecord {
        FocusRecord {
            ts_millis: 0,
            run_id: "run-1".into(),
            model: model.into(),
            decision: decision.into(),
            input_tokens: 0,
            output_tokens: 0,
            cost_microusd: 0,
            agent_id: String::new(),
            parent_run_id: String::new(),
            outcome: String::new(),
            unit: String::new(),
            tool_calls: None,
            key_id: String::new(),
            identity_reason: String::new(),
            price_basis: String::new(),
            pii_findings: String::new(),
            cache_read_tokens: None,
            cache_write_tokens: None,
            cache_write_1h_tokens: None,
            reasoning_tokens: None,
            reasoning_basis: String::new(),
            provider_name: String::new(),
            invoice_issuer_name: String::new(),
            step: 1,
            price_mode: String::new(),
            tool_result_tokens_est: None,
            tool_result_new_tokens_est: None,
            tool_result_count: None,
        }
    }

    /// A stopped call's guardrail row has no tokens and a settled figure.
    #[test]
    fn a_guardrail_row_is_settled_unless_its_figure_is_the_reservation() {
        for (decision, basis) in [
            ("guardrail", "settled"),
            ("guardrail_intervened", "settled"),
            ("guardrail_estimated", "estimated"),
        ] {
            let mut row = focus_record("amazon.nova-micro-v1:0", decision);
            row.cost_microusd = 300;
            assert_eq!(cost_and_basis(&row, false), (300, basis), "{decision}");
        }
    }

    /// Invariant 158: a Bedrock row is sold and invoiced by the seller the gateway's
    /// configuration named, and published by the model's vendor; in both shapes of export.
    /// Before, all three named the vendor, so AWS's invoice was filed under OpenAI (R3 of the
    /// Bedrock runs, 2026-12-10).
    #[test]
    fn a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai() {
        let parties_of = |row: &[String], header: &[&str]| {
            let at = |n: &str| row[header.iter().position(|h| *h == n).unwrap()].clone();
            (
                at("ProviderName"),
                at("PublisherName"),
                at("InvoiceIssuerName"),
            )
        };
        let mut bedrock = focus_record("openai.gpt-oss-20b-1:0", "allow");
        bedrock.input_tokens = 74;
        bedrock.output_tokens = 97;
        bedrock.cost_microusd = 46;
        bedrock.provider_name = "AWS".into();
        bedrock.reasoning_tokens = Some(96);
        bedrock.reasoning_basis = "estimated".into();
        let row = to_row(&bedrock);
        let want = ("AWS".to_string(), "OpenAI".to_string(), "AWS".to_string());
        assert_eq!(parties_of(&row, &HEADER), want);
        assert_eq!(row[34], "96", "x_reasoning_tokens");
        assert_eq!(row[35], "estimated", "x_reasoning_basis");
        for r in rows_of(&bedrock) {
            // 1.5 names the seller as ServiceProviderName and has no PublisherName.
            assert_eq!(cell(&r, "ServiceProviderName"), want.0);
            assert_eq!(cell(&r, "InvoiceIssuerName"), want.2);
        }
        // In the 1.5 shape the count and its basis ride the output row alone.
        let bases: Vec<String> = rows_of(&bedrock)
            .iter()
            .map(|r| cell(r, "x_reasoning_basis").to_string())
            .collect();
        assert_eq!(
            bases.iter().filter(|b| *b == "estimated").count(),
            1,
            "the basis rides the output row: {bases:?}"
        );
        assert!(bases.iter().all(|b| b.is_empty() || b == "estimated"));

        // An invoice issuer the operator named apart is the InvoiceIssuerName.
        bedrock.invoice_issuer_name = "Amazon Web Services EMEA SARL".into();
        assert_eq!(
            parties_of(&to_row(&bedrock), &HEADER),
            (
                "AWS".to_string(),
                "OpenAI".to_string(),
                "Amazon Web Services EMEA SARL".to_string()
            )
        );

        let mut nova = focus_record("eu.amazon.nova-2-lite-v1:0", "allow");
        nova.provider_name = "AWS".into();
        assert_eq!(
            parties_of(&to_row(&nova), &HEADER),
            ("AWS".to_string(), "Amazon".to_string(), "AWS".to_string())
        );

        // A row that names no seller (an upstream the gateway does not recognize, a trace
        // written before the column) names the vendor in all three, as it always did.
        let old = focus_record("gpt-4o", "allow");
        let vendor = (
            "OpenAI".to_string(),
            "OpenAI".to_string(),
            "OpenAI".to_string(),
        );
        assert_eq!(parties_of(&to_row(&old), &HEADER), vendor);
        assert_eq!(to_row(&old)[35], "", "no count, no basis");
    }

    /// Invariant 164: `--spec 1.5` writes the columns FOCUS 1.5 defines for the
    /// parties of a call. 1.3 introduced `ServiceProviderName` (the entity that
    /// provides the service, replacing `ProviderName`) and `HostProviderName`
    /// (the entity whose infrastructure it runs on) and deprecated `ProviderName`
    /// and `PublisherName`; 1.5 has neither of the old two. The default (1.2
    /// style) export keeps them.
    #[test]
    fn the_1_5_export_names_the_provider_columns_1_5_defines_and_the_default_keeps_the_1_2_ones() {
        for name in [
            "ServiceProviderName",
            "HostProviderName",
            "InvoiceIssuerName",
        ] {
            assert!(HEADER_1_5.contains(&name), "{name} is a FOCUS 1.5 column");
            assert!(!HEADER.contains(&name) || name == "InvoiceIssuerName");
        }
        for gone in ["ProviderName", "PublisherName"] {
            assert!(
                !HEADER_1_5.contains(&gone),
                "{gone} is deprecated in FOCUS 1.3 and not a FOCUS 1.5 column"
            );
            assert!(HEADER.contains(&gone), "the default export keeps {gone}");
        }
        assert!(
            HEADER_1_5.contains(&"x_model_publisher"),
            "the model's maker stays on the row, in this gateway's own column"
        );
    }

    /// Where FOCUS 1.5's appendix has a cloud serve a third party's model
    /// (`csp_served_third_party_model`), the cloud is the service provider, the
    /// host provider and the invoice issuer; the model's maker is not one of the
    /// three. A Bedrock gpt-oss row therefore names AWS three times and keeps
    /// OpenAI in `x_model_publisher`. A row with no seller names the vendor.
    #[test]
    fn a_1_5_bedrock_row_names_aws_as_service_host_and_invoice_issuer_and_keeps_the_maker() {
        let at = |r: &Row15, n: &str| cell(r, n).to_string();
        let mut bedrock = focus_record("openai.gpt-oss-20b-1:0", "allow");
        bedrock.input_tokens = 74;
        bedrock.output_tokens = 97;
        bedrock.cost_microusd = 46;
        bedrock.provider_name = "AWS".into();
        for r in rows_of(&bedrock) {
            assert_eq!(at(&r, "ServiceProviderName"), "AWS");
            assert_eq!(at(&r, "HostProviderName"), "AWS");
            assert_eq!(at(&r, "InvoiceIssuerName"), "AWS");
            assert_eq!(at(&r, "x_model_publisher"), "OpenAI");
        }
        bedrock.invoice_issuer_name = "Amazon Web Services EMEA SARL".into();
        for r in rows_of(&bedrock) {
            assert_eq!(at(&r, "ServiceProviderName"), "AWS");
            assert_eq!(at(&r, "InvoiceIssuerName"), "Amazon Web Services EMEA SARL");
        }
        let old = focus_record("gpt-4o", "allow");
        for r in rows_of(&old) {
            assert_eq!(at(&r, "ServiceProviderName"), "OpenAI");
            assert_eq!(at(&r, "HostProviderName"), "OpenAI");
            assert_eq!(at(&r, "x_model_publisher"), "OpenAI");
        }
        // A blocked row has no token rows but is still one row with the parties.
        let blocked = focus_record("openai.gpt-oss-20b-1:0", "budget_exceeded");
        for r in rows_of(&blocked) {
            assert!(!at(&r, "ServiceProviderName").is_empty());
            assert!(!at(&r, "HostProviderName").is_empty());
        }
    }

    /// The 1.5 rows of `rec` at the built-in book, billed to `acct-1`.
    fn rows_of(rec: &FocusRecord) -> Vec<Row15> {
        let prices = ExportPrices {
            built_in: crate::pricebook::default_price_book(),
            charged: crate::pricebook::default_price_book(),
        };
        let accounts = AccountFlags::parse(&["acct-1".to_string()], &[])
            .unwrap()
            .for_issuers(&BTreeSet::from([parties(rec).2]))
            .unwrap();
        to_rows_1_5(rec, &prices, &accounts).unwrap()
    }

    fn cell<'a>(row: &'a Row15, name: &str) -> &'a str {
        row.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
            .unwrap_or_else(|| panic!("no {name} in a 1.5 row"))
    }

    /// The header is published and the rows are built apart: a value under
    /// another column's name would be a wrong figure nobody sees.
    #[test]
    fn every_1_5_value_stands_under_its_own_name() {
        for r in rows_of(&focus_record("gpt-4o", "allow")) {
            assert_eq!(r.map(|(name, _)| name), HEADER_1_5);
        }
    }

    /// No float and no rounding: what a unit price times a quantity is.
    #[test]
    fn a_decimal_is_exact_and_plain() {
        for (value, scale, want) in [
            (0, 12, "0"),
            (5, 6, "0.000005"),
            (1_500_000, 6, "1.5"),
            (3_000_000, 6, "3"),
            (12_345_678_901_234_567_890, 18, "12.34567890123456789"),
            (-5, 6, "-0.000005"),
            (-1_500_000, 6, "-1.5"),
            (-3_000_000, 6, "-3"),
        ] {
            assert_eq!(decimal(value, scale), want);
        }
        // 0.15 USD at five thirds is 0.25, which 1.667 is not.
        let mini = unit_price(Microusd(150_000), (5, 3));
        assert_eq!(decimal(mini, PRICE_SCALE), "0.25");
    }

    /// A billing period is a calendar month, its end the start of the next.
    #[test]
    fn a_billing_period_is_the_month_the_call_settled_in() {
        let at = |s: &str| parse_rfc3339_millis(s).unwrap();
        for (t, start, end) in [
            (
                "2026-12-31T23:59:59Z",
                "2026-12-01T00:00:00Z",
                "2027-01-01T00:00:00Z",
            ),
            (
                "2027-01-01T00:00:00Z",
                "2027-01-01T00:00:00Z",
                "2027-02-01T00:00:00Z",
            ),
            (
                "2028-02-29T12:00:00Z",
                "2028-02-01T00:00:00Z",
                "2028-03-01T00:00:00Z",
            ),
        ] {
            assert_eq!(month_start(at(t), 0), start, "{t}");
            assert_eq!(month_start(at(t), 1), end, "{t}");
        }
    }

    /// FOCUS: one ListUnitPrice for a SkuPriceId at a charge period's start.
    /// Every id the book ships, every kind, both prompt lengths and two
    /// opposite mixes of tokens, at the edges of every dated change.
    #[test]
    fn a_sku_price_id_has_one_list_price_at_any_instant() {
        let prices = ExportPrices {
            built_in: crate::pricebook::default_price_book(),
            charged: crate::pricebook::default_price_book(),
        };
        let kinds = [
            TokenKind::InputUncached,
            TokenKind::InputRead,
            TokenKind::InputWrite5m,
            TokenKind::InputWrite1h,
            TokenKind::Output,
        ];
        let mut days = vec![tokenfuse_core::Day::new(2027, 3, 1)];
        for (_, schedule) in prices.built_in.schedule_entries() {
            if let tokenfuse_core::Schedule::Steps(steps) = schedule {
                days.extend(steps.iter().map(|s| s.from));
            }
        }
        for (_, lifecycle) in prices.built_in.lifecycle_entries() {
            if let tokenfuse_core::Lifecycle::Retires(r) = lifecycle {
                days.extend(r.on);
            }
        }
        days.sort_by_key(|d| d.days_since_epoch());
        days.dedup();
        let mut instants = vec![0];
        for d in &days {
            instants.extend([d.earliest_millis(), d.latest_millis()]);
        }
        let mut models: Vec<String> = prices
            .built_in
            .entries()
            .iter()
            .map(|(m, _)| m.to_string())
            .collect();
        models.push("a-model-nobody-lists".into());
        let mut checked = 0;
        for at in instants {
            for model in &models {
                let mut seen = std::collections::BTreeMap::new();
                for (mode, basis) in [("", "known"), ("fast", "known"), ("fast", "fallback")] {
                    for (input, output) in [(1_000, 0), (1_000, 90_000), (900_000, 90_000)] {
                        let mut rec = focus_record(model, "allow");
                        rec.ts_millis = at;
                        rec.input_tokens = input;
                        rec.output_tokens = output;
                        rec.price_mode = mode.into();
                        rec.price_basis = basis.into();
                        for kind in kinds {
                            let p = sku_price(&rec, kind, &prices);
                            assert_eq!(p.contracted, p.list, "{}", p.price_id);
                            let first = seen
                                .entry(p.price_id.clone())
                                .or_insert_with(|| (p.list, p.details.clone(), p.sku_id.clone()));
                            assert_eq!(
                                *first,
                                (p.list, p.details, p.sku_id),
                                "{} at {at}",
                                p.price_id
                            );
                            checked += 1;
                        }
                    }
                }
            }
        }
        assert!(checked > 10_000, "the sweep reached {checked}");
    }

    /// A bound keeps its fraction, up to the millisecond that ends it.
    #[test]
    fn a_window_bound_keeps_its_fraction_of_a_second() {
        let whole = parse_rfc3339_millis("2027-01-01T00:00:00Z").unwrap();
        for (s, millis) in [
            ("2027-01-01T00:00:00Z", 0),
            ("2027-01-01T00:00:00.5Z", 500),
            ("2027-01-01T00:00:00.007Z", 7),
            ("2027-01-01T00:00:00.0070001Z", 8),
            ("2027-01-01T00:00:00.999000Z", 999),
        ] {
            assert_eq!(parse_rfc3339_millis_up(s), Ok(whole + millis), "{s}");
        }
        for s in ["2027-01-01T00:00:00.Z", "2027-01-01T00:00:00.5xZ", "noon"] {
            assert!(parse_rfc3339_millis_up(s).is_err(), "{s}");
        }
    }

    /// The file has its name only when it is whole, and an export that ends
    /// before that leaves what was there and nothing beside it.
    #[test]
    fn an_unfinished_file_never_takes_the_name() {
        let dir = std::env::temp_dir().join(format!("tf-focus-outfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("focus.csv");
        let name = path.to_str().unwrap();
        let there = || std::fs::read_dir(&dir).unwrap().count();
        let now = || std::fs::read_to_string(&path).unwrap_or_default();

        let mut out = OutFile::create(name).unwrap();
        out.file.write_all(b"half").unwrap();
        out.file.flush().unwrap();
        assert!(!path.exists(), "no half file under the name");
        drop(out);
        assert_eq!(there(), 0, "nothing is left behind");

        std::fs::write(&path, "before").unwrap();
        // What a killed export left does not stop the next one.
        let stale = dir.join(format!(".focus.csv.{}-0.tmp", std::process::id()));
        std::fs::write(&stale, "stale").unwrap();
        let mut out = OutFile::create(name).unwrap();
        out.file.write_all(b"after").unwrap();
        out.file.flush().unwrap();
        assert_eq!(now(), "before", "still the file that was there");
        assert!(!out.finish().unwrap(), "not a device");
        assert_eq!((now().as_str(), there()), ("after", 2));
        assert_eq!(std::fs::read_to_string(&stale).unwrap(), "stale");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What a reader of the file does to a text cell to have the value back.
    fn read_back(cell: &str) -> String {
        let mut out = String::new();
        let mut starts = true;
        for c in cell.chars() {
            if !(starts && c == MARK) {
                out.push(c);
            }
            starts = SEPARATORS.contains(&c);
        }
        out
    }

    /// Every field of `doc` as a program that splits at `separators` shows it: a
    /// quote opens a field only at its start, a doubled one inside is one, and
    /// what follows the closing one is kept as it stands.
    fn fields_split_at(doc: &str, separators: &[char]) -> Vec<String> {
        let mut out = Vec::new();
        let mut field = String::new();
        let (mut starts, mut quoted) = (true, false);
        let mut chars = doc.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '"' if quoted && chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' if quoted => quoted = false,
                '"' if starts => quoted = true,
                _ if !quoted && (separators.contains(&c) || c == '\n' || c == '\r') => {
                    out.push(std::mem::take(&mut field));
                    starts = true;
                    continue;
                }
                _ => field.push(c),
            }
            starts = false;
        }
        out.push(field);
        out
    }

    /// Invariant 178: a text cell never opens as a formula, wherever a program
    /// splits the file, the change is undone by dropping one apostrophe in each
    /// place it can stand, and two values are never one cell. Every text of up to
    /// five of the characters that matter, and the triggers behind each blank.
    #[test]
    fn a_text_cell_never_opens_as_a_formula_and_gives_its_value_back() {
        let triggers = [
            "=", "+", "-", "@", "\t", "\r", "\n", "\u{ff1d}", "\u{ff0b}", "\u{ff0d}", "\u{ff20}",
        ];
        let mut values = vec![String::new()];
        let mut from = 0;
        for _ in 0..5 {
            let to = values.len();
            for i in from..to {
                for c in ['=', ';', '\t', '\n', '\'', '"', ' ', ',', 'a'] {
                    values.push(format!("{}{c}", values[i]));
                }
            }
            from = to;
        }
        for t in triggers {
            for before in [
                "\u{a0}",
                "\u{feff}",
                "\u{200b}",
                "\u{0}",
                "''",
                "a;",
                "a|",
                "a\t",
                "a\r",
                "a\n",
                "a;\"",
                "a;\"\"",
                "a|' ",
                "a;\u{a0}\"",
            ] {
                values.push(format!("{before}{t}1+1&\"\";b"));
            }
        }
        let shown = |field: &str| {
            let seen = field.trim_start_matches(|c: char| {
                c.is_whitespace() || c.is_control() || matches!(c, '\u{200b}' | '\u{feff}')
            });
            !seen.starts_with([
                '=', '+', '-', '@', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}',
            ])
        };
        let mut cells = std::collections::HashSet::new();
        for v in &values {
            let cell = text_cell(v);
            assert_eq!(&read_back(&cell), v, "{cell:?} read back");
            let q = quoted_1_5(&cell);
            let doc = format!("{q},1,{q}\n1,{q}\n");
            assert_eq!(
                fields_split_at(&doc, &[',']),
                [cell.as_str(), "1", &cell, "1", &cell, ""],
                "{v:?}: a program that splits at commas reads the cell whole"
            );
            for at in [&[';'][..], &['|'], &['\t'], &[',', ';', '|', '\t']] {
                for field in fields_split_at(&doc, at) {
                    assert!(shown(&field), "{v:?} split at {at:?} shows {field:?}");
                }
            }
            assert!(cells.insert(cell), "{v:?} shares a cell");
        }
        for t in triggers {
            assert_eq!(text_cell(&format!("{t}x")), format!("'{t}x"));
        }
        assert_eq!(text_cell("a;=1+1;b"), "a;'=1+1;b");
        assert_eq!(text_cell("a|=1+1"), "a|'=1+1");
        assert_eq!(text_cell("a;\"=1+1\";b"), "a;'\"=1+1\";b");
        assert_eq!(quoted_1_5("a;b"), "\"a;b\"");
        for plain in [
            "",
            "run-1",
            "a=b",
            "a;b",
            "a, -1",
            "{\"a\":1}",
            "agent://acme/a",
        ] {
            assert_eq!(text_cell(plain), plain);
        }
    }

    /// A JSON cell has nothing to split at and still parses to the same value.
    #[test]
    fn a_json_cell_has_no_separator_and_the_same_value() {
        for name in JSON_1_5 {
            assert!(HEADER_1_5.contains(&name), "{name} is no 1.5 column");
            for v in [
                "a;=1+1;b",
                "a|=1",
                "a\\;=1",
                "a\t=1\r\n=1",
                "'=1",
                "a;\"=1\"",
                ";|",
            ] {
                let value = serde_json::json!({ "ModelId": v, "x": [v] });
                let cell = cell_1_5(name, &value.to_string());
                assert!(!cell.contains(SEPARATORS), "{cell}");
                let back: serde_json::Value = serde_json::from_str(&cell).expect("JSON");
                assert_eq!(back, value, "{cell}");
            }
        }
    }

    /// The column decides, not the value: a negative amount stays a number, and
    /// every column that is not named a number is text.
    #[test]
    fn a_number_is_never_quoted_as_text_and_every_other_column_is_text() {
        for name in NUMBERS_1_5 {
            assert!(HEADER_1_5.contains(&name), "{name} is no 1.5 column");
            assert_eq!(cell_1_5(name, "-1.5"), "-1.5", "{name}");
        }
        let text = |n: &&&str| !NUMBERS_1_5.contains(n) && !JSON_1_5.contains(n);
        for name in HEADER_1_5.iter().filter(text) {
            assert_eq!(cell_1_5(name, "-1.5"), "'-1.5", "{name}");
        }
    }

    /// The account flags: one per invoice issuer, never one filed under another.
    #[test]
    fn an_account_belongs_to_one_invoice_issuer() {
        let mut aws = focus_record("amazon.nova-micro-v1:0", "allow");
        aws.provider_name = "AWS".into();
        let aws = parties(&aws).2;
        let both = BTreeSet::from([aws.clone(), "OpenAI".to_string()]);
        let only_aws = BTreeSet::from([aws]);
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(AccountFlags::parse(&[], &[])
            .unwrap_err()
            .contains("--billing-account-id"));
        for bad in [
            &[""][..],
            &["AWS="],
            &["=1"],
            &["AWS=1", "AWS=2"],
            &["1", "2"],
            &["=1+1=2"],
            &["AWS=-1"],
            &["'1"],
            &["AWS=1;=2"],
        ] {
            assert!(AccountFlags::parse(&v(bad), &[]).is_err(), "{bad:?}");
        }
        let one = AccountFlags::parse(&v(&["1"]), &v(&["Team"])).unwrap();
        assert_eq!(
            one.for_issuers(&only_aws).unwrap()["AWS"],
            ("1".to_string(), "Team".to_string())
        );
        let refused = one.for_issuers(&both).unwrap_err();
        assert!(refused.contains("AWS, OpenAI"), "{refused}");
        let missing = AccountFlags::parse(&v(&["AWS=1"]), &[]).unwrap();
        assert!(missing.for_issuers(&both).unwrap_err().contains("'OpenAI'"));
        let each = AccountFlags::parse(&v(&["AWS=1", "OpenAI=org-2"]), &[]).unwrap();
        let accounts = each.for_issuers(&both).unwrap();
        assert_eq!(accounts["AWS"].0, "1");
        assert_eq!(accounts["OpenAI"].0, "org-2");
        // An account of an issuer the export does not have is said, not dropped.
        assert_eq!(each.unused(&both), Vec::<String>::new());
        let unused = each.unused(&only_aws);
        assert_eq!(unused.len(), 1);
        assert!(unused[0].contains("'OpenAI'"), "{unused:?}");
    }

    /// The parts always sum to the whole, whatever the weights, over 200
    /// seeded draws: the split says where the cost went and never adds or
    /// loses a microdollar. The remainder goes to the heaviest part.
    #[test]
    fn the_split_always_sums_to_the_recorded_cost() {
        assert_eq!(allocate(1552, &[4_200_000, 1_547_500_000]), vec![4, 1548]);
        assert_eq!(allocate(10, &[1, 1, 1]), vec![4, 3, 3]);
        assert_eq!(allocate(7, &[0, 0]), vec![7, 0]);
        assert_eq!(allocate(0, &[5, 9]), vec![0, 0]);
        assert!(allocate(5, &[]).is_empty());
        // Counts no provider sends still split without a wrap.
        let huge = u128::from(u64::MAX) * 1_000_000_000;
        assert_eq!(
            allocate(i64::MAX, &[huge, huge]).iter().sum::<i64>(),
            i64::MAX
        );
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200 {
            let n = 1 + (next() % 4) as usize;
            let weights: Vec<u128> = (0..n).map(|_| (next() % 1_000_000_000) as u128).collect();
            let cost = (next() % 100_000_000) as i64;
            let parts = allocate(cost, &weights);
            assert_eq!(parts.iter().sum::<i64>(), cost, "{weights:?} {cost}");
            assert!(parts.iter().all(|p| *p >= 0), "{parts:?}");
        }
    }

    #[test]
    fn the_model_id_gives_developer_family_and_version_only_when_it_says_them() {
        let m = |id: &str| {
            let (d, f, v) = model_meta(id);
            (d, f.as_deref().map(str::to_string), v)
        };
        let some = |s: &str| Some(s.to_string());
        assert_eq!(
            m("claude-haiku-4-5"),
            (Some("Anthropic"), some("Claude Haiku"), some("4.5"))
        );
        assert_eq!(
            m("claude-haiku-4-5-20251001"),
            (Some("Anthropic"), some("Claude Haiku"), some("4.5"))
        );
        assert_eq!(
            m("claude-sonnet-5"),
            (Some("Anthropic"), some("Claude Sonnet"), some("5"))
        );
        assert_eq!(
            m("claude-3-5-sonnet-20241022"),
            (Some("Anthropic"), some("Claude Sonnet"), some("3.5"))
        );
        assert_eq!(m("gpt-4o"), (Some("OpenAI"), some("GPT"), some("4o")));
        assert_eq!(
            m("openai/gpt-4.1-mini"),
            (Some("OpenAI"), some("GPT"), some("4.1-mini"))
        );
        assert_eq!(
            m("google/gemini-2.5-flash-lite"),
            (Some("Google"), some("Gemini Flash-Lite"), some("2.5"))
        );
        // Recognised developer, unrecognised shape: the developer alone.
        assert_eq!(m("gemini-3.1-pro-preview"), (Some("Google"), None, None));
        assert_eq!(
            m("global.anthropic.claude-haiku-4-5-20251001-v1:0").0,
            Some("Anthropic")
        );
        // Nothing recognised: nothing guessed.
        assert_eq!(m("mystery-model-1"), (None, None, None));
    }

    /// A row refused for identity names its credential and no principal, and
    /// the credential is the key id the trace holds, never anything that
    /// authenticates. A blocked row is one row of zero tokens.
    #[test]
    fn principal_and_credential_come_from_the_agent_and_the_key_id() {
        let mut honest = focus_record("claude-haiku-4-5", "allow");
        honest.agent_id = "agent://acme/a".into();
        honest.key_id = "key-a".into();
        honest.unit = "treasury".into();
        honest.input_tokens = 10;
        honest.output_tokens = 20;
        honest.cost_microusd = 110;
        honest.cache_read_tokens = Some(0);
        honest.cache_write_tokens = Some(0);
        honest.cache_write_1h_tokens = Some(0);
        let rows = rows_of(&honest);
        assert_eq!(
            rows.len(),
            2,
            "input and output; zero cache counts make no rows"
        );
        for r in &rows {
            assert_eq!(cell(r, "PrincipalId"), "agent://acme/a");
            assert_eq!(cell(r, "CredentialId"), "key-a");
            let details: serde_json::Value =
                serde_json::from_str(cell(r, "RequesterDetails")).unwrap();
            assert_eq!(
                details,
                serde_json::json!([
                    {"key": "Principal", "value": {"Type": "Agent", "x_Unit": "treasury"}},
                    {"key": "Credential", "value": {"Type": "API Key"}},
                ])
            );
        }

        let mut refused = focus_record("claude-haiku-4-5", "identity_mismatch");
        refused.agent_id = "agent://acme/victim".into();
        refused.key_id = "key-imposter".into();
        let rows = rows_of(&refused);
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(cell(r, "PrincipalId"), "");
        assert_eq!(cell(r, "CredentialId"), "key-imposter");
        assert_eq!(cell(r, "ResourceType"), "Client Key");
        assert_eq!(
            cell(r, "RequesterDetails"),
            r#"[{"key":"Credential","value":{"Type":"API Key"}}]"#,
            "no Principal entry beside an empty PrincipalId"
        );
        assert_eq!(cell(r, "ConsumedQuantity"), "0", "never sent: a known zero");
        assert_eq!(cell(r, "EffectiveCost"), "0.000000");
        assert!(
            !r.iter().any(|(_, v)| v.contains("victim")),
            "the claimed agent appears nowhere: {r:?}"
        );

        let nobody = focus_record("claude-haiku-4-5", "allow");
        assert_eq!(cell(&rows_of(&nobody)[0], "RequesterDetails"), "");
    }

    #[test]
    fn spec_names_the_two_shapes_and_refuses_anything_else() {
        assert_eq!(spec_of(None), Ok(Spec::Default));
        assert_eq!(spec_of(Some("1.2")), Ok(Spec::Default));
        assert_eq!(spec_of(Some("1.5")), Ok(Spec::Focus15));
        assert!(spec_of(Some("1.4")).unwrap_err().contains("--spec"));
        assert!(spec_of(Some("")).is_err());
        let a = parse_args(&["--spec".to_string(), "1.5".to_string()]);
        assert_eq!(a.spec.as_deref(), Some("1.5"));
    }

    #[test]
    fn parse_args_reads_all_flags() {
        let args = vec![
            "--traces".to_string(),
            "./data".to_string(),
            "--out".to_string(),
            "focus.csv".to_string(),
            "--from".to_string(),
            "2026-01-01T00:00:00Z".to_string(),
            "--to".to_string(),
            "2026-02-01T00:00:00Z".to_string(),
        ];
        let a = parse_args(&args);
        assert_eq!(a.traces.as_deref(), Some("./data"));
        assert_eq!(a.out.as_deref(), Some("focus.csv"));
        assert_eq!(a.from.as_deref(), Some("2026-01-01T00:00:00Z"));
        assert_eq!(a.to.as_deref(), Some("2026-02-01T00:00:00Z"));
    }
}
