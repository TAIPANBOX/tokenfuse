//! Event sink: durable, queryable trace of every settled call.
//!
//! Telemetry is written as Parquet segments (W8) rather than into a database:
//! unlimited retention at object-storage prices, data in an open format the user
//! owns, and the same files back `tokenfuse sql`, the dashboard, and (later)
//! backtesting. `NullSink` is the default so the gateway has zero storage
//! dependency until you opt in with `TOKENFUSE_DATA_DIR`.

use std::fs::{create_dir_all, File};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use datafusion::arrow::array::{Int64Array, StringArray, UInt32Array, UInt64Array};
use datafusion::arrow::datatypes::{DataType, Field, Schema};
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::parquet::arrow::ArrowWriter;

/// One settled call, the unit of the trace.
///
/// Schema evolution note (P2 → P3/agent-passport → P4/outcome-tags → key
/// identity → unit identity → I1/tool-runs): `agent_id` and `saved_microusd`
/// were appended after the first files were written (P2); `parent_run_id` and
/// `on_behalf_of` follow the exact same pattern (P3); `outcome` follows it
/// again (P4); `key_id` follows it once more; `unit`
/// (docs/20-identity-map.md section 4) follows it again; `tool_calls`
/// (docs/21-tool-runs.md) follows it once more. New fields go at the
/// END and the Parquet schema keeps a stable order (see
/// [`ParquetSink::schema`]); old files simply lack the trailing columns and
/// read back as defaults (see `sqlq`). Never reorder or remove a field - that
/// breaks backward-compatible reads.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CallRecord {
    pub ts_millis: i64,
    pub run_id: String,
    pub model: String,
    pub decision: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_microusd: i64,
    pub step: u32,
    /// Attribution: which logical agent/sub-agent made the call (from the
    /// `X-Fuse-Agent-Id` request header). `""` when unset. Request-scoped
    /// metadata only — not part of ledger/budget accounting.
    pub agent_id: String,
    /// Dollars a semantic-cache hit avoided (microdollars). Non-zero only on
    /// `cache_hit` rows; `0` on every other record.
    pub saved_microusd: i64,
    /// The run's parent, from `X-Fuse-Parent-Run-Id` (agent-passport SPEC.md
    /// §3.2 — TokenFuse's existing hierarchical-budget header, now also
    /// recorded on the trace). `""` when the run has no parent. Before this
    /// field, the value lived only in the ledger's in-memory hierarchy (see
    /// `crate::proxy::messages`) and was never written to the trace.
    pub parent_run_id: String,
    /// Raw, unparsed value of `X-Fuse-On-Behalf-Of` (agent-passport SPEC.md
    /// §5): a comma-separated, root-first delegation chain of `agent://`/
    /// `user://` URIs. `""` when unset. Captured verbatim — this phase does
    /// not validate, parse, or truncate entries; see `crate::proxy` for the
    /// header's cap/ignore behavior.
    pub on_behalf_of: String,
    /// Opaque outcome tag from `X-Fuse-Outcome` (P4, unit economics), e.g.
    /// `case_resolved`, `escalated`, `abandoned`. `""` when unset. Captured
    /// verbatim, capture-only — no run-level state is built in the proxy (see
    /// `crate::proxy` for the header's cap/ignore behavior, same shape as
    /// `on_behalf_of`).
    ///
    /// Semantics for consumers: an agent typically tags only its FINAL call of
    /// a run, but any call in the run may carry the header. A run's outcome is
    /// the LAST non-empty `outcome` value recorded for its `run_id`, in call
    /// order — later tags override earlier ones. This trace column is a raw,
    /// per-call capture; computing "the" outcome of a run is a read-side
    /// aggregation (see `tokenfuse_core::outcomes`), not something recorded
    /// here.
    pub outcome: String,
    /// The stable identity of the CLIENT CREDENTIAL this call was made with,
    /// resolved server-side by `crate::clientkeys` from the `x-fuse-key`
    /// header. `""` when client keys are not configured, which is every
    /// deployment that has not opted in.
    ///
    /// Unlike `agent_id`, this is NOT client-supplied, and that difference is
    /// the whole reason it exists: `agent_id` is a header the caller writes, so
    /// it is sound for attribution a cooperating fleet reports about itself and
    /// unsound as the key of a budget, which a caller could then move off simply
    /// by sending a different one. A budget above the run keys on this instead.
    ///
    /// Still attribution-only HERE: this field records identity, it does not
    /// enforce anything. Enforcement is a later slice.
    pub key_id: String,
    /// The business unit this call's key/agent maps to, resolved server-side
    /// from the identity map (docs/20-identity-map.md). `""` when the
    /// identity map is off or nothing matched.
    ///
    /// Attribution/aggregation only, exactly like `key_id` above - not part
    /// of run-ledger accounting.
    pub unit: String,
    /// Number of tool calls the model emitted in this response (I1, an
    /// observed metric only - see docs/21-tool-runs.md and
    /// `tokenfuse_core::pricing::Usage::tool_calls`, which this is copied
    /// from at settle time). `None` when the response body never parsed
    /// (e.g. a blocked call that never reached the provider, or an upstream
    /// error) - never a guess. Not part of budget/ledger accounting: v1 is
    /// observed-only, no enforcement on tool calls.
    pub tool_calls: Option<u32>,
    /// Shadow tool-pruning measurement (W2a, invariant 61): how many tools
    /// this request declared. `None` when nothing was measured: the setting
    /// is off, the wardryx hook is off, no tool was declared, no agent was
    /// named, or the `filter_tools` call failed. A measured row always
    /// declared at least one tool, so this column is never `Some(0)`;
    /// "measured, and nothing to remove" is `tools_would_prune: Some(0)`.
    ///
    /// Deliberately kept off the Cloud telemetry wire (see `cloudsink.rs`'s
    /// `WireRecord`): `#[serde(skip_serializing)]` below.
    #[serde(skip_serializing)]
    pub tools_offered: Option<u32>,
    /// How many of `tools_offered` wardryx's policy would deny, per the same
    /// measurement. `None` together with `tools_offered` and
    /// `pruned_schema_tokens_est` whenever nothing was measured.
    #[serde(skip_serializing)]
    pub tools_would_prune: Option<u32>,
    /// Estimated input tokens spent on the schemas of the tools
    /// `tools_would_prune` counts, by the gateway's own estimator
    /// (`estimate::CHARS_PER_TOKEN`). `None` together with the two fields
    /// above whenever nothing was measured.
    #[serde(skip_serializing)]
    pub pruned_schema_tokens_est: Option<u64>,
    /// The identity check's finding on this call (invariant 87): the reason
    /// the presented credential may not speak as the agent id it named
    /// (`agent_id_not_allowed`, `agent_id_missing`, `unit_chosen_by_agent_id`,
    /// `key_has_no_unit_binding`, `agent_id_contradicts_proven_chain`). Set on
    /// a refusal for identity (`decision: identity_mismatch`) and on every row
    /// of a call `TOKENFUSE_IDENTITY_STRICT=warn` forwarded anyway, which is
    /// otherwise an ordinary `allow` row filed under the id it claimed.
    /// `None` on every other row. Appended last as a nullable column, and on
    /// the Cloud wire only when set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_reason: Option<String>,
    /// The PII the scanner found in this call's prompt and let through
    /// (invariant 106): `TOKENFUSE_DLP_PII=shadow` (forwarded as written) or
    /// `mask` (forwarded redacted), as `kind=count` pairs sorted by kind,
    /// `pii_card=1,pii_email=2` (`tokenfuse_core::dlp::kind_counts`). Kinds
    /// and counts only, never a matched span. `None` when the scan was off or
    /// found nothing, and on every row but the call's `allow` row. Appended
    /// last as a nullable column, and on the Cloud wire only when set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pii_findings: Option<String>,
    /// The price basis an admitted call was charged at (invariant 109),
    /// `known` or `fallback`, `pricebook::basis`, the word `x-fuse-price` and
    /// the Cloud wire use. Set on the `allow` row only, `None` everywhere else
    /// and on a row written before the column existed. Kept off the Cloud wire
    /// here (`#[serde(skip_serializing)]`): `cloudsink` puts its own
    /// `price_basis` beside the record (invariant 86), and the same key twice
    /// would be one record saying two things.
    #[serde(skip_serializing)]
    pub price_basis: Option<String>,
    /// The cache-read input tokens the call was priced with (invariant 150):
    /// Anthropic's `cache_read_input_tokens`, OpenAI's
    /// `prompt_tokens_details.cached_tokens` (netted out of `input_tokens`,
    /// invariant 45). `Usage::cache_read_tokens` as settlement handed it to
    /// the price book, so a reader can recompute the row's cost from the row.
    /// Set on an `allow` row whose cost was priced from parsed token counts,
    /// `Some(0)` included; `None` on every other row (a refusal, a cache hit,
    /// an estimate-settled call, a closure) and on a row written before the
    /// column existed. Appended last, nullable, and kept off the Cloud wire
    /// (`#[serde(skip_serializing)]`): the wire record's shape is the Cloud's
    /// contract, and this change does not move it.
    #[serde(skip_serializing)]
    pub cache_read_tokens: Option<u64>,
    /// Every cache-creation token priced on this call, on either TTL
    /// (`Usage::cache_write_tokens`: Anthropic's
    /// `cache_creation_input_tokens`, OpenAI's
    /// `prompt_tokens_details.cache_write_tokens`). Same rule as
    /// `cache_read_tokens`.
    #[serde(skip_serializing)]
    pub cache_write_tokens: Option<u64>,
    /// The subset of `cache_write_tokens` written with the 1-hour TTL and
    /// priced at the 1-hour rate (`Usage::cache_write_1h_tokens`,
    /// `usage.cache_creation.ephemeral_1h_input_tokens`, invariant 46). Same
    /// rule as `cache_read_tokens`; `Some(0)` when the provider gave no
    /// breakdown.
    #[serde(skip_serializing)]
    pub cache_write_1h_tokens: Option<u64>,
    /// The reasoning tokens the provider reported as a detail of the output
    /// (`Usage::reasoning_tokens`). Informational: `output_tokens` keeps its
    /// meaning and already counts every reasoning token billed (invariant
    /// 80), so this is never added to it. `None` when the provider named no
    /// reasoning count (every Anthropic usage), on every row but a priced
    /// `allow` row, and on a row written before the column existed.
    #[serde(skip_serializing)]
    pub reasoning_tokens: Option<u64>,
    /// Where `reasoning_tokens` came from (invariant 158): `reported` when the
    /// provider named the count, `estimated` when the gateway split the billed
    /// output by the share of the answer's text that was reasoning (Amazon
    /// Bedrock's gpt-oss names no count and returns its reasoning as text).
    /// Set exactly when `reasoning_tokens` is; `None` everywhere else and on a
    /// row written before the column existed. Appended last, nullable, kept off
    /// the Cloud wire like the counts beside it.
    #[serde(skip_serializing)]
    pub reasoning_basis: Option<String>,
    /// The entity that makes the upstream available and invoices for it
    /// (invariant 158): `AWS` for Amazon Bedrock, `Google Cloud` for Vertex
    /// AI, `Microsoft` for Azure, the vendor itself for its own API. Decided
    /// once at startup from the upstream's configuration
    /// (`TOKENFUSE_UPSTREAM_PROVIDER`, else `TOKENFUSE_UPSTREAM`'s host,
    /// [`crate::billingparty`]) and written on every row by
    /// [`ProviderNameSink`]; never read from the request or the model name.
    /// `None` when the configuration names no party this gateway recognizes,
    /// and on a row written before the column existed: the FOCUS export then
    /// names the model's vendor, as it always did. Appended last, nullable,
    /// kept off the Cloud wire.
    #[serde(skip_serializing)]
    pub provider_name: Option<String>,
    /// The party that issues the invoice, when the operator named it apart
    /// from the seller (`TOKENFUSE_UPSTREAM_INVOICE_ISSUER`, invariant 158),
    /// written on every row by [`ProviderNameSink`]. `None` means the seller
    /// issues it, and the export writes `provider_name` there. Appended last,
    /// nullable, kept off the Cloud wire.
    #[serde(skip_serializing)]
    pub invoice_issuer_name: Option<String>,
    /// Invariant 176: what the tool results in the request's input come to, by
    /// an estimate from their characters. Never part of `input_tokens` and
    /// never priced. `None` = not measured (the switch is off, or the row is
    /// not a call that was sent); `Some(0)` = measured, there were none.
    /// Appended with the three below, nullable, kept off the Cloud wire.
    #[serde(skip_serializing)]
    pub tool_result_tokens_est: Option<u64>,
    /// Of those, the results after the last assistant turn: the ones this step
    /// sends for the first time.
    #[serde(skip_serializing)]
    pub tool_result_new_tokens_est: Option<u64>,
    /// How many tool results the request carried.
    #[serde(skip_serializing)]
    pub tool_result_count: Option<u32>,
    /// Invariant 177: the price mode the row was priced in, one of
    /// `crate::pricemode::MODE_NAMES`. `None` on a row that is no call of a
    /// request (a guardrail's cost, a run's closure) and on an older row.
    #[serde(skip_serializing)]
    pub price_mode: Option<String>,
}

/// Current wall-clock time in epoch millis (0 if the clock is before the epoch).
pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub trait EventSink: Send + Sync {
    fn record(&self, rec: CallRecord);
    /// Flush any buffered records to storage.
    fn flush(&self);
}

/// Default no-op sink — no storage dependency.
pub struct NullSink;

impl EventSink for NullSink {
    fn record(&self, _rec: CallRecord) {}
    fn flush(&self) {}
}

/// Stamps every record with the party that invoices this gateway's upstream
/// (invariant 158), then hands it on. One wrapper around the whole composed
/// sink, so the Parquet trace and the Cloud see the same value, and no call
/// site can forget it. A record that already names a party keeps it.
pub struct ProviderNameSink {
    inner: Arc<dyn EventSink>,
    name: Option<String>,
    issuer: Option<String>,
}

impl ProviderNameSink {
    /// The seller alone, which then also issues the invoice.
    pub fn new(inner: Arc<dyn EventSink>, name: impl Into<String>) -> Self {
        Self::from_parts(inner, Some(name.into()), None)
    }

    /// The seller and, when the operator named it apart, the invoice issuer;
    /// either may be absent.
    pub fn from_parts(
        inner: Arc<dyn EventSink>,
        name: Option<String>,
        issuer: Option<String>,
    ) -> Self {
        ProviderNameSink {
            inner,
            name,
            issuer,
        }
    }
}

impl EventSink for ProviderNameSink {
    fn record(&self, mut rec: CallRecord) {
        if rec.provider_name.is_none() {
            rec.provider_name = self.name.clone();
        }
        if rec.invoice_issuer_name.is_none() {
            rec.invoice_issuer_name = self.issuer.clone();
        }
        self.inner.record(rec);
    }
    fn flush(&self) {
        self.inner.flush();
    }
}

/// Fan a record out to two sinks (e.g. Parquet + OTel).
pub struct TeeSink {
    pub first: Arc<dyn EventSink>,
    pub second: Arc<dyn EventSink>,
}

impl EventSink for TeeSink {
    fn record(&self, rec: CallRecord) {
        self.first.record(rec.clone());
        self.second.record(rec);
    }
    fn flush(&self) {
        self.first.flush();
        self.second.flush();
    }
}

/// Buffers records and writes them as rotating Parquet files in `dir`.
pub struct ParquetSink {
    dir: PathBuf,
    buffer: Mutex<Vec<CallRecord>>,
    threshold: usize,
    seq: AtomicU64,
    /// Per-instance token woven into every segment filename. `seq` is
    /// per-process and restarts at 0, and `File::create` truncates, so two
    /// gateways sharing one `TOKENFUSE_DATA_DIR` (an HA cluster's nodes, or a
    /// restarted process meeting the previous run's files) would otherwise
    /// both write `calls-00000000.parquet` and clobber each other's trace. A
    /// pid + start-nanos token makes each writer's segment names unique, so
    /// concurrent processes and restarts never collide. Readers enumerate by
    /// `.parquet` extension, not by exact name, so the wider name is
    /// transparent to `focus-export` / `outcomes` / `sqlq`.
    instance: String,
}

impl ParquetSink {
    pub fn new(dir: impl Into<PathBuf>, threshold: usize) -> std::io::Result<Self> {
        let dir = dir.into();
        create_dir_all(&dir)?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        Ok(ParquetSink {
            dir,
            buffer: Mutex::new(Vec::new()),
            threshold: threshold.max(1),
            seq: AtomicU64::new(0),
            instance: format!("{:x}-{:x}", std::process::id(), nanos),
        })
    }

    /// The schema every segment this process writes is written with.
    ///
    /// Public for the same reason [`read_schema`](Self::read_schema) is: the
    /// column names and types are a contract other repositories read the trace
    /// through, and `crate::constants` publishes both halves of it rather than
    /// leaving each consumer to retype them.
    pub fn schema() -> Arc<Schema> {
        Arc::new(Schema::new(vec![
            Field::new("ts_millis", DataType::Int64, false),
            Field::new("run_id", DataType::Utf8, false),
            Field::new("model", DataType::Utf8, false),
            Field::new("decision", DataType::Utf8, false),
            Field::new("input_tokens", DataType::UInt64, false),
            Field::new("output_tokens", DataType::UInt64, false),
            Field::new("cost_microusd", DataType::Int64, false),
            Field::new("step", DataType::UInt32, false),
            // Appended P2 columns. Keep these LAST and in this order so files
            // written before/after the change stay mutually readable.
            Field::new("agent_id", DataType::Utf8, false),
            Field::new("saved_microusd", DataType::Int64, false),
            // Appended P3 (agent-passport) columns — same rule: LAST, in this
            // order. See [`CallRecord`]'s doc for what each carries.
            Field::new("parent_run_id", DataType::Utf8, false),
            Field::new("on_behalf_of", DataType::Utf8, false),
            // Appended P4 (outcome-tags) column — same rule: LAST. See
            // [`CallRecord::outcome`] for what it carries.
            Field::new("outcome", DataType::Utf8, false),
            // Appended key-identity column — same rule: LAST. See
            // [`CallRecord::key_id`]; this is the first column on the trace
            // that the caller cannot choose.
            Field::new("key_id", DataType::Utf8, false),
            // Appended unit-identity column - same rule: LAST. See
            // [`CallRecord::unit`] (docs/20-identity-map.md section 4).
            Field::new("unit", DataType::Utf8, false),
            // Appended I1 (tool-runs) column - same rule: LAST. See
            // [`CallRecord::tool_calls`] (docs/21-tool-runs.md). Unlike every
            // column above, this one is genuinely nullable in the WRITE
            // schema too: `None` (an unparseable/never-called response) and
            // `Some(0)` (a real zero-tool-call response) are different facts,
            // so we write an actual Parquet NULL for the former rather than a
            // sentinel default.
            Field::new("tool_calls", DataType::UInt32, true),
            // Appended W2a (shadow tool pruning) columns - same rule: LAST,
            // in this order, and genuinely nullable in the WRITE schema like
            // `tool_calls` above: `None` (nothing measured) and `Some(0)`
            // (measured and found nothing to prune) are different facts.
            // See `CallRecord::tools_offered` and invariant 61.
            Field::new("tools_offered", DataType::UInt32, true),
            Field::new("tools_would_prune", DataType::UInt32, true),
            Field::new("pruned_schema_tokens_est", DataType::UInt64, true),
            // Invariant 87: the identity check's finding, appended LAST and
            // genuinely nullable in the write schema: NULL is "the check
            // found nothing", which no string default may stand in for.
            Field::new("identity_reason", DataType::Utf8, true),
            // Invariant 106: the PII found and let through, appended LAST,
            // nullable for the same reason: NULL is "nothing found".
            Field::new("pii_findings", DataType::Utf8, true),
            // Invariant 109: the price basis of an admitted call, appended
            // LAST, nullable: NULL is "not an admitted row" or "older row".
            Field::new("price_basis", DataType::Utf8, true),
            // Invariant 148: the cache and reasoning counts the call was
            // priced with, appended LAST, in this order, nullable: NULL is
            // "not priced from parsed counts" or "older row", which no zero
            // may stand in for.
            Field::new("cache_read_tokens", DataType::UInt64, true),
            Field::new("cache_write_tokens", DataType::UInt64, true),
            Field::new("cache_write_1h_tokens", DataType::UInt64, true),
            Field::new("reasoning_tokens", DataType::UInt64, true),
            // Invariant 158: where the reasoning count came from and the party
            // that invoices the upstream, appended LAST, in this order,
            // nullable: NULL is "no count" / "no recognized party" or "older
            // row".
            Field::new("reasoning_basis", DataType::Utf8, true),
            Field::new("provider_name", DataType::Utf8, true),
            Field::new("invoice_issuer_name", DataType::Utf8, true),
            // Invariants 176 and 177: the same treatment once more. NULL reads
            // back as "not measured" and "not recorded".
            Field::new("tool_result_tokens_est", DataType::UInt64, true),
            Field::new("tool_result_new_tokens_est", DataType::UInt64, true),
            Field::new("tool_result_count", DataType::UInt32, true),
            Field::new("price_mode", DataType::Utf8, true),
        ]))
    }

    /// The unified schema used to *read* the whole trace directory.
    ///
    /// Why this differs from [`schema`](Self::schema) (the write schema): the
    /// trace is append-only across a schema change, so one directory holds both
    /// OLD files (8 columns, written before P2) and NEW files (10 columns).
    /// DataFusion unions the per-file schemas, but when it null-fills the
    /// appended columns for an old file it enforces the merged column's declared
    /// nullability — a `non-nullable` column that must hold NULLs is an Arrow
    /// validation error ("declared as non-nullable but contains null values").
    /// So the appended columns are declared NULLABLE here and this schema is
    /// handed to the reader explicitly, which (a) makes null-fill of old files
    /// legal and (b) guarantees the columns exist in the table schema even when
    /// the directory contains ONLY old files. Queries then `COALESCE` the NULLs
    /// to the documented defaults (`''` / `0`). Writers never emit NULLs, so the
    /// stricter write schema stays correct for what we produce.
    pub fn read_schema() -> Arc<Schema> {
        Arc::new(Schema::new(vec![
            Field::new("ts_millis", DataType::Int64, false),
            Field::new("run_id", DataType::Utf8, false),
            Field::new("model", DataType::Utf8, false),
            Field::new("decision", DataType::Utf8, false),
            Field::new("input_tokens", DataType::UInt64, false),
            Field::new("output_tokens", DataType::UInt64, false),
            Field::new("cost_microusd", DataType::Int64, false),
            Field::new("step", DataType::UInt32, false),
            Field::new("agent_id", DataType::Utf8, true),
            Field::new("saved_microusd", DataType::Int64, true),
            // P3 (agent-passport): same schema-evolution treatment as the P2
            // columns above — nullable here so an old (pre-P3) file's missing
            // columns null-fill legally; queries `COALESCE` to `''`.
            Field::new("parent_run_id", DataType::Utf8, true),
            Field::new("on_behalf_of", DataType::Utf8, true),
            // P4 (outcome-tags): same schema-evolution treatment again —
            // nullable here so a pre-P4 file's missing column null-fills
            // legally; queries `COALESCE` to `''`.
            Field::new("outcome", DataType::Utf8, true),
            // Key identity: same treatment once more, so every trace written
            // before client keys existed still reads back.
            Field::new("key_id", DataType::Utf8, true),
            // Unit identity: same treatment once more, so every trace
            // written before the identity map existed still reads back.
            Field::new("unit", DataType::Utf8, true),
            // I1 (tool-runs): same treatment once more, so every trace
            // written before this column existed still reads back. Already
            // nullable in the write schema above, so this is not a change in
            // nullability across read/write the way the string columns are -
            // just the same "declare it nullable so old files' missing
            // column null-fills legally" rule.
            Field::new("tool_calls", DataType::UInt32, true),
            // W2a (shadow tool pruning): same treatment once more, so a
            // trace written before this existed still reads back.
            Field::new("tools_offered", DataType::UInt32, true),
            Field::new("tools_would_prune", DataType::UInt32, true),
            Field::new("pruned_schema_tokens_est", DataType::UInt64, true),
            // Invariant 87: same treatment, so a trace written before the
            // column existed reads back with it NULL.
            Field::new("identity_reason", DataType::Utf8, true),
            // Invariant 106: same treatment once more.
            Field::new("pii_findings", DataType::Utf8, true),
            // Invariant 109: same treatment once more.
            Field::new("price_basis", DataType::Utf8, true),
            // Invariant 148: same treatment once more, so a trace written
            // before the four columns existed reads back with them NULL.
            Field::new("cache_read_tokens", DataType::UInt64, true),
            Field::new("cache_write_tokens", DataType::UInt64, true),
            Field::new("cache_write_1h_tokens", DataType::UInt64, true),
            Field::new("reasoning_tokens", DataType::UInt64, true),
            // Invariant 158: same treatment once more.
            Field::new("reasoning_basis", DataType::Utf8, true),
            Field::new("provider_name", DataType::Utf8, true),
            Field::new("invoice_issuer_name", DataType::Utf8, true),
            // Invariants 176 and 177: the same treatment once more. NULL reads
            // back as "not measured" and "not recorded".
            Field::new("tool_result_tokens_est", DataType::UInt64, true),
            Field::new("tool_result_new_tokens_est", DataType::UInt64, true),
            Field::new("tool_result_count", DataType::UInt32, true),
            Field::new("price_mode", DataType::Utf8, true),
        ]))
    }

    fn write_batch(&self, records: &[CallRecord]) -> Result<(), Box<dyn std::error::Error>> {
        if records.is_empty() {
            return Ok(());
        }
        let schema = Self::schema();
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(Int64Array::from(
                    records.iter().map(|r| r.ts_millis).collect::<Vec<_>>(),
                )),
                Arc::new(StringArray::from(
                    records.iter().map(|r| r.run_id.clone()).collect::<Vec<_>>(),
                )),
                Arc::new(StringArray::from(
                    records.iter().map(|r| r.model.clone()).collect::<Vec<_>>(),
                )),
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.decision.clone())
                        .collect::<Vec<_>>(),
                )),
                Arc::new(UInt64Array::from(
                    records.iter().map(|r| r.input_tokens).collect::<Vec<_>>(),
                )),
                Arc::new(UInt64Array::from(
                    records.iter().map(|r| r.output_tokens).collect::<Vec<_>>(),
                )),
                Arc::new(Int64Array::from(
                    records.iter().map(|r| r.cost_microusd).collect::<Vec<_>>(),
                )),
                Arc::new(UInt32Array::from(
                    records.iter().map(|r| r.step).collect::<Vec<_>>(),
                )),
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.agent_id.clone())
                        .collect::<Vec<_>>(),
                )),
                Arc::new(Int64Array::from(
                    records.iter().map(|r| r.saved_microusd).collect::<Vec<_>>(),
                )),
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.parent_run_id.clone())
                        .collect::<Vec<_>>(),
                )),
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.on_behalf_of.clone())
                        .collect::<Vec<_>>(),
                )),
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.outcome.clone())
                        .collect::<Vec<_>>(),
                )),
                Arc::new(StringArray::from(
                    records.iter().map(|r| r.key_id.clone()).collect::<Vec<_>>(),
                )),
                Arc::new(StringArray::from(
                    records.iter().map(|r| r.unit.clone()).collect::<Vec<_>>(),
                )),
                // `UInt32Array`'s `FromIterator<Option<u32>>` impl writes a
                // real null for `None` - exactly what the nullable
                // `tool_calls` column above needs.
                Arc::new(UInt32Array::from(
                    records.iter().map(|r| r.tool_calls).collect::<Vec<_>>(),
                )),
                // W2a (shadow tool pruning): same real-null treatment as
                // `tool_calls` above.
                Arc::new(UInt32Array::from(
                    records.iter().map(|r| r.tools_offered).collect::<Vec<_>>(),
                )),
                Arc::new(UInt32Array::from(
                    records
                        .iter()
                        .map(|r| r.tools_would_prune)
                        .collect::<Vec<_>>(),
                )),
                Arc::new(UInt64Array::from(
                    records
                        .iter()
                        .map(|r| r.pruned_schema_tokens_est)
                        .collect::<Vec<_>>(),
                )),
                // Invariant 87: a real NULL for `None`.
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.identity_reason.clone())
                        .collect::<Vec<Option<String>>>(),
                )),
                // Invariant 106: a real NULL for `None`.
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.pii_findings.clone())
                        .collect::<Vec<Option<String>>>(),
                )),
                // Invariant 109: a real NULL for `None`.
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.price_basis.clone())
                        .collect::<Vec<Option<String>>>(),
                )),
                // Invariant 148: a real NULL for `None`, in schema order.
                Arc::new(UInt64Array::from(
                    records
                        .iter()
                        .map(|r| r.cache_read_tokens)
                        .collect::<Vec<_>>(),
                )),
                Arc::new(UInt64Array::from(
                    records
                        .iter()
                        .map(|r| r.cache_write_tokens)
                        .collect::<Vec<_>>(),
                )),
                Arc::new(UInt64Array::from(
                    records
                        .iter()
                        .map(|r| r.cache_write_1h_tokens)
                        .collect::<Vec<_>>(),
                )),
                Arc::new(UInt64Array::from(
                    records
                        .iter()
                        .map(|r| r.reasoning_tokens)
                        .collect::<Vec<_>>(),
                )),
                // Invariant 158: a real NULL for `None`, in schema order.
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.reasoning_basis.clone())
                        .collect::<Vec<Option<String>>>(),
                )),
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.provider_name.clone())
                        .collect::<Vec<Option<String>>>(),
                )),
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.invoice_issuer_name.clone())
                        .collect::<Vec<Option<String>>>(),
                )),
                Arc::new(UInt64Array::from(
                    records
                        .iter()
                        .map(|r| r.tool_result_tokens_est)
                        .collect::<Vec<_>>(),
                )),
                Arc::new(UInt64Array::from(
                    records
                        .iter()
                        .map(|r| r.tool_result_new_tokens_est)
                        .collect::<Vec<_>>(),
                )),
                Arc::new(UInt32Array::from(
                    records
                        .iter()
                        .map(|r| r.tool_result_count)
                        .collect::<Vec<_>>(),
                )),
                Arc::new(StringArray::from(
                    records
                        .iter()
                        .map(|r| r.price_mode.clone())
                        .collect::<Vec<Option<String>>>(),
                )),
            ],
        )?;

        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let path = self
            .dir
            .join(format!("calls-{}-{seq:08}.parquet", self.instance));
        let file = File::create(path)?;
        let mut writer = ArrowWriter::try_new(file, schema, None)?;
        writer.write(&batch)?;
        writer.close()?;
        Ok(())
    }
}

impl EventSink for ParquetSink {
    fn record(&self, rec: CallRecord) {
        let to_flush = {
            let mut buf = self.buffer.lock().unwrap();
            buf.push(rec);
            if buf.len() >= self.threshold {
                std::mem::take(&mut *buf)
            } else {
                Vec::new()
            }
        };
        if let Err(e) = self.write_batch(&to_flush) {
            eprintln!("parquet sink write error: {e}");
        }
    }

    fn flush(&self) {
        let rest = {
            let mut buf = self.buffer.lock().unwrap();
            std::mem::take(&mut *buf)
        };
        if let Err(e) = self.write_batch(&rest) {
            eprintln!("parquet sink flush error: {e}");
        }
    }
}

impl Drop for ParquetSink {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Spawns a background task that calls [`ParquetSink::flush`] on `interval`,
/// for the life of the process (or until the runtime shuts down).
///
/// Without this, a local trace only reaches disk at the buffering threshold
/// (`ParquetSink::new`'s `threshold`, 256 in `main.rs`) or when the sink is
/// dropped at process exit - so an operator who sets `TOKENFUSE_DATA_DIR`,
/// makes a handful of calls, and looks in the directory before either of
/// those finds it empty. Mirrors the periodic flush `main.rs` already spawns
/// for `crate::cloudsink::CloudSink`, on the same two-second tick, so the two
/// sinks a deployment might run side by side settle to disk on comparable
/// cadences.
///
/// A tick that finds nothing buffered writes no file: `flush()` calls
/// [`ParquetSink::write_batch`], which returns immediately on an empty slice,
/// before the segment path is built or the sequence counter advances - so an
/// idle interval never multiplies empty segment files on disk.
pub fn spawn_periodic_flush(sink: Arc<ParquetSink>, interval: std::time::Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        loop {
            tick.tick().await;
            sink.flush();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(run: &str, cost: i64) -> CallRecord {
        CallRecord {
            ts_millis: 1,
            run_id: run.into(),
            model: "m".into(),
            decision: "allow".into(),
            input_tokens: 100,
            output_tokens: 50,
            cost_microusd: cost,
            step: 1,
            agent_id: String::new(),
            saved_microusd: 0,
            parent_run_id: String::new(),
            on_behalf_of: String::new(),
            outcome: String::new(),
            key_id: String::new(),
            unit: String::new(),
            tool_calls: None,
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

    #[test]
    fn flushes_a_parquet_file_at_threshold() {
        let dir = std::env::temp_dir().join(format!("tf-sink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sink = ParquetSink::new(&dir, 2).unwrap();
        sink.record(rec("a", 10));
        // Below threshold: nothing written yet.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        sink.record(rec("b", 20));
        // Threshold hit: one file written.
        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.path()
                    .extension()
                    .map(|x| x == "parquet")
                    .unwrap_or(false)
            })
            .collect();
        assert_eq!(files.len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn flush_writes_remaining_buffer() {
        let dir = std::env::temp_dir().join(format!("tf-sink-flush-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sink = ParquetSink::new(&dir, 1000).unwrap();
        sink.record(rec("a", 10));
        sink.flush();
        let count = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.path()
                    .extension()
                    .map(|x| x == "parquet")
                    .unwrap_or(false)
            })
            .count();
        assert_eq!(count, 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    // Regression: two sinks sharing one dir (HA cluster nodes, or a restart
    // meeting the previous run's files) must NOT clobber each other's segments.
    // Before per-instance filenames both wrote calls-00000000.parquet and one
    // truncated the other; this asserts both segments survive and are readable.
    #[test]
    fn two_sinks_sharing_a_dir_do_not_clobber() {
        let dir = std::env::temp_dir().join(format!("tf-sink-share-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let a = ParquetSink::new(&dir, 1).unwrap();
        let b = ParquetSink::new(&dir, 1).unwrap();
        assert_ne!(a.instance, b.instance, "each sink gets a unique instance");
        a.record(rec("run-a", 10));
        b.record(rec("run-b", 20));

        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.path()
                    .extension()
                    .map(|x| x == "parquet")
                    .unwrap_or(false)
            })
            .collect();
        assert_eq!(files.len(), 2, "both sinks' segments survive");
        // Every segment is an intact, self-contained Parquet file: the format
        // brackets each file with the 4-byte `PAR1` magic. A clobbered /
        // interleaved write would fail this. (A shared-name collision would
        // also have left only one file, already caught by the count above.)
        for f in &files {
            let bytes = std::fs::read(f.path()).unwrap();
            assert!(bytes.len() > 8, "segment is non-empty");
            assert_eq!(&bytes[..4], b"PAR1", "starts with the parquet magic");
            assert_eq!(
                &bytes[bytes.len() - 4..],
                b"PAR1",
                "ends with the parquet magic"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// I1 (docs/21-tool-runs.md): `tool_calls` round-trips through a single
    /// Parquet file preserving the THREE-way distinction the type carries -
    /// `Some(0)` (observed, no tool calls), `Some(n)` (n tool calls), and
    /// `None` (never parsed) - as a real Parquet NULL, not a sentinel.
    #[tokio::test]
    async fn tool_calls_round_trips_including_a_real_null() {
        use datafusion::arrow::array::Array;

        let dir = std::env::temp_dir().join(format!("tf-sink-toolcalls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let sink = ParquetSink::new(&dir, 1).unwrap();
            let mut zero = rec("r-zero", 0);
            zero.tool_calls = Some(0);
            sink.record(zero);
            let mut some = rec("r-some", 0);
            some.tool_calls = Some(3);
            sink.record(some);
            let mut none = rec("r-none", 0);
            none.tool_calls = None;
            sink.record(none);
        }

        let batches = crate::sqlq::query(
            "select run_id, tool_calls from calls order by run_id",
            dir.to_str().unwrap(),
        )
        .await
        .expect("read back must succeed");

        let mut rows: Vec<(String, Option<u32>)> = Vec::new();
        for b in &batches {
            let col = b
                .column(1)
                .as_any()
                .downcast_ref::<UInt32Array>()
                .expect("tool_calls column type");
            for i in 0..b.num_rows() {
                let v = if col.is_null(i) {
                    None
                } else {
                    Some(col.value(i))
                };
                rows.push((crate::sqlq::str_at(b.column(0).as_ref(), i), v));
            }
        }

        assert_eq!(
            rows,
            vec![
                ("r-none".to_string(), None),
                ("r-some".to_string(), Some(3)),
                ("r-zero".to_string(), Some(0)),
            ]
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Invariant 148: the four counts round-trip through a segment as real
    /// values and real NULLs, and the Cloud wire record does not carry them.
    #[tokio::test]
    async fn the_cache_and_reasoning_counts_round_trip_and_stay_off_the_wire() {
        use datafusion::arrow::array::Array;

        let dir = std::env::temp_dir().join(format!("tf-sink-counts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let sink = ParquetSink::new(&dir, 1).unwrap();
            let mut priced = rec("r-priced", 1840);
            priced.cache_read_tokens = Some(300);
            priced.cache_write_tokens = Some(1000);
            priced.cache_write_1h_tokens = Some(600);
            priced.reasoning_tokens = Some(0);
            let wire = serde_json::to_value(&priced).unwrap();
            for key in [
                "cache_read_tokens",
                "cache_write_tokens",
                "cache_write_1h_tokens",
                "reasoning_tokens",
            ] {
                assert!(wire.get(key).is_none(), "{key} is kept off the Cloud wire");
            }
            sink.record(priced);
            sink.record(rec("r-unpriced", 0));
        }
        let batches = crate::sqlq::query(
            "select run_id, cache_read_tokens, cache_write_tokens, cache_write_1h_tokens, \
             reasoning_tokens from calls order by run_id",
            dir.to_str().unwrap(),
        )
        .await
        .expect("read back must succeed");
        let mut rows: Vec<(String, Vec<Option<u64>>)> = Vec::new();
        for b in &batches {
            for i in 0..b.num_rows() {
                let counts = (1..5)
                    .map(|c| {
                        let col = b
                            .column(c)
                            .as_any()
                            .downcast_ref::<UInt64Array>()
                            .expect("a UInt64 column");
                        (!col.is_null(i)).then(|| col.value(i))
                    })
                    .collect();
                rows.push((crate::sqlq::str_at(b.column(0).as_ref(), i), counts));
            }
        }
        assert_eq!(
            rows,
            vec![
                (
                    "r-priced".to_string(),
                    vec![Some(300), Some(1000), Some(600), Some(0)]
                ),
                ("r-unpriced".to_string(), vec![None, None, None, None]),
            ]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Invariant 158: the sink names the upstream's seller on every record that names none,
    /// keeps one a record already names, and the two new columns round-trip as values and
    /// real NULLs while staying off the Cloud wire.
    #[tokio::test]
    async fn the_seller_is_stamped_on_every_row_and_round_trips() {
        let dir = std::env::temp_dir().join(format!("tf-sink-seller-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let parquet: Arc<dyn EventSink> = Arc::new(ParquetSink::new(&dir, 1).unwrap());
            let sink = ProviderNameSink::from_parts(
                parquet,
                Some("AWS".into()),
                Some("Amazon Web Services EMEA SARL".into()),
            );
            let mut priced = rec("r-bedrock", 46);
            priced.reasoning_tokens = Some(96);
            priced.reasoning_basis = Some("estimated".into());
            let wire = serde_json::to_value(&priced).unwrap();
            for key in ["reasoning_basis", "provider_name", "invoice_issuer_name"] {
                assert!(wire.get(key).is_none(), "{key} is kept off the Cloud wire");
            }
            sink.record(priced);
            let mut refused = rec("r-refused", 0);
            refused.decision = "budget_exceeded".into();
            sink.record(refused);
            let mut named = rec("r-named", 1);
            named.provider_name = Some("Acme".into());
            sink.record(named);
            sink.flush();
        }
        let issuer = || Some("Amazon Web Services EMEA SARL".to_string());
        let batches = crate::sqlq::query(
            "select run_id, provider_name, reasoning_basis, invoice_issuer_name from calls \
             order by run_id",
            dir.to_str().unwrap(),
        )
        .await
        .expect("read back must succeed");
        let mut rows = Vec::new();
        for b in &batches {
            for i in 0..b.num_rows() {
                let opt = |c: usize| {
                    use datafusion::arrow::array::Array;
                    let col = b.column(c);
                    (!col.is_null(i)).then(|| crate::sqlq::str_at(col.as_ref(), i))
                };
                rows.push((
                    crate::sqlq::str_at(b.column(0).as_ref(), i),
                    opt(1),
                    opt(2),
                    opt(3),
                ));
            }
        }
        assert_eq!(
            rows,
            vec![
                (
                    "r-bedrock".to_string(),
                    Some("AWS".to_string()),
                    Some("estimated".to_string()),
                    issuer()
                ),
                (
                    "r-named".to_string(),
                    Some("Acme".to_string()),
                    None,
                    issuer()
                ),
                (
                    "r-refused".to_string(),
                    Some("AWS".to_string()),
                    None,
                    issuer()
                ),
            ]
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    fn parquet_segment_count(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok())
                    .filter(|e| e.path().extension().is_some_and(|ext| ext == "parquet"))
                    .count()
            })
            .unwrap_or(0)
    }

    /// RED-FIRST (plan item A9): before `spawn_periodic_flush` existed, a
    /// local `ParquetSink` only reached disk at its 256-record threshold or
    /// when dropped - a handful of calls followed by SIGTERM or an operator
    /// just looking sat in memory forever. This drives the SAME two-second
    /// tick `main.rs` wires in production and asserts a segment lands with
    /// neither a full buffer nor a shutdown.
    #[tokio::test]
    async fn a_periodic_flush_reaches_disk_without_shutdown_or_a_full_buffer() {
        let dir = std::env::temp_dir().join(format!("tf-periodic-flush-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sink = Arc::new(ParquetSink::new(&dir, 256).unwrap());
        spawn_periodic_flush(sink.clone(), std::time::Duration::from_secs(2));

        sink.record(rec("r", 100));
        assert_eq!(
            parquet_segment_count(&dir),
            0,
            "one record under the 256 threshold must not have flushed yet"
        );

        // One tick of the real 2-second production interval, plus margin.
        tokio::time::sleep(std::time::Duration::from_millis(2_600)).await;

        assert_eq!(
            parquet_segment_count(&dir),
            1,
            "the periodic flush should have put exactly one segment on disk, \
             with no shutdown and no full buffer"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The other half of the same fix, named explicitly rather than only
    /// read off `write_batch`'s early return: a tick that finds the buffer
    /// empty must write no file, or an idle sink would grow one empty
    /// segment per interval for as long as the process runs.
    #[tokio::test]
    async fn a_periodic_flush_of_an_empty_buffer_writes_no_segment() {
        let dir =
            std::env::temp_dir().join(format!("tf-periodic-flush-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sink = Arc::new(ParquetSink::new(&dir, 256).unwrap());
        spawn_periodic_flush(sink, std::time::Duration::from_millis(30));

        // Several ticks over an empty buffer.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        assert_eq!(
            parquet_segment_count(&dir),
            0,
            "an idle sink must not accumulate empty segment files"
        );

        std::fs::remove_dir_all(&dir).ok();
    }
}
