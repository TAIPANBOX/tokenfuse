//! `CloudSink`: ships settled-call telemetry to the TokenFuse Cloud control
//! plane, so many gateways roll up into one cross-fleet view.
//!
//! It batches records and POSTs them in the background so the request path is
//! never blocked on the network. A push the control plane cannot be REACHED
//! for is queued in memory, `QUEUE_CAP` records, oldest dropped first, and
//! replayed in order when it answers again (invariant 53); a push the control
//! plane REFUSES is dropped and reported once per status (invariant 13). A
//! stopping gateway delivers what it holds, bounded, before it exits
//! (`flush_before_exit`, invariant 112); a SIGKILL loses the buffer and the
//! queue, and the local Parquet trace remains the source of truth. Every record carries its unit's owner beside the trace's fields
//! (invariant 54). At startup the unit ledger's month is seeded from the same
//! control plane (`seed_unit_ledger`, invariant 52). An idle gateway still
//! pushes an empty batch every `TOKENFUSE_CLOUD_HEARTBEAT_SECONDS` so
//! `GET /v1/gateways`' `last_push_millis` (invariant 65) does not read a
//! healthy, quiet site as a dead one (`spawn_heartbeat`, invariant 66); a
//! heartbeat is never queued and never replayed. Enable with
//! `TOKENFUSE_CLOUD_URL` + `TOKENFUSE_CLOUD_KEY`; composes with other sinks via
//! `TeeSink`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::sink::{CallRecord, EventSink};
use crate::state::AppState;
use crate::unitledger::{month_key, SeedOutcome, UnitLedger};
use tokenfuse_core::{Microusd, PriceBook};

/// How many records to buffer before an automatic flush.
const BATCH: usize = 20;

/// #294: how many records the retry queue holds while the control plane
/// cannot be reached, oldest dropped first past it. Read off `CallRecord`
/// (272 bytes of struct plus a run id, a model, a decision, an agent id, a
/// key id and a unit, about 0.5 KiB a record, 4.5 KiB with a 4 KiB chain):
/// about 5 MB at the cap, 45 MB if every row carried a full chain. In time:
/// 26 s at BENCHMARKS.md's 384 req/s ceiling on a 2 vCPU box against a 41 ms
/// mock, 100 s at 100 calls/s, 17 minutes at 10 calls/s, days at the
/// appliance run's rate (272 calls in a day). The 40 s outage of
/// tokenfuse#294 fits at up to 250 calls/s. A constant, not a variable: making
/// it one is a `components.json`, `tests/it/manifest.rs` and `compat/1.0.json`
/// decision that is not taken here.
const QUEUE_CAP: usize = 10_000;

/// #294: a push that gets no answer in this long is a transport failure and
/// is queued like a connection refused. Bounds how long the single drainer
/// can be held by a control plane that accepts a connection and says nothing;
/// without it that wait is the operating system's connect timeout, minutes.
const PUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// Invariant 112: how long a stopping gateway spends delivering what it has
/// not yet pushed (`CloudSink::flush_before_exit`). Inside the 30 s an
/// orchestrator gives a container between SIGTERM and SIGKILL by default,
/// with room for a preStop hook before it and the server's own drain.
pub const EXIT_FLUSH_WITHIN: Duration = Duration::from_secs(5);

/// The literal the control plane files unattributed spend under
/// (`crates/cloud/src/store.rs`, `units_at`/`owners`); never a unit here.
const UNASSIGNED: &str = "unassigned";

/// Invariant 66: `TOKENFUSE_CLOUD_HEARTBEAT_SECONDS` unset or empty.
const HEARTBEAT_DEFAULT_SECS: u64 = 30;

/// Invariant 66: the smallest interval a configured value is allowed to run
/// at. A smaller positive value is clamped up to this, so a typo (`3` meant
/// to be `30`) cannot turn the heartbeat into a way to hammer the control
/// plane.
const HEARTBEAT_MIN_SECS: u64 = 5;

/// The heartbeat interval (`TOKENFUSE_CLOUD_HEARTBEAT_SECONDS`, invariant 66):
/// how often an otherwise-idle gateway pushes an empty batch so a quiet but
/// healthy site is not indistinguishable from a dead one on
/// `GET /v1/gateways` (`last_push_millis`, invariant 65 already counts an
/// empty push as a heartbeat). Read once at startup, same posture
/// `defaults::cache_mode_from` sets for `TOKENFUSE_CACHE`: unset or empty is
/// the default; a value that does not parse as a non-negative integer at all
/// is also the default, with one warn line naming it, because a typo must
/// never silently change behaviour; `0` turns heartbeats off outright, for an
/// operator whose deployment already has its own liveness signal; anything
/// from 1 to `HEARTBEAT_MIN_SECS - 1` is clamped up to the minimum, with the
/// same one warn line.
pub fn cloud_heartbeat_seconds_from(value: Option<&str>) -> u64 {
    let raw = match value.map(str::trim) {
        None | Some("") => return HEARTBEAT_DEFAULT_SECS,
        Some(raw) => raw,
    };
    match raw.parse::<u64>() {
        Ok(0) => 0,
        Ok(n) if n < HEARTBEAT_MIN_SECS => {
            tracing::warn!(
                value = %raw,
                clamped_to = HEARTBEAT_MIN_SECS,
                "TOKENFUSE_CLOUD_HEARTBEAT_SECONDS is below the minimum effective interval; \
                 clamping to {HEARTBEAT_MIN_SECS}s so a typo cannot hammer the control plane"
            );
            HEARTBEAT_MIN_SECS
        }
        Ok(n) => n,
        Err(_) => {
            tracing::warn!(
                value = %raw,
                default = HEARTBEAT_DEFAULT_SECS,
                "TOKENFUSE_CLOUD_HEARTBEAT_SECONDS is not a non-negative integer; \
                 using the default of {HEARTBEAT_DEFAULT_SECS}s"
            );
            HEARTBEAT_DEFAULT_SECS
        }
    }
}

/// [`cloud_heartbeat_seconds_from`] against the process environment.
pub fn cloud_heartbeat_seconds_from_env() -> u64 {
    cloud_heartbeat_seconds_from(
        std::env::var("TOKENFUSE_CLOUD_HEARTBEAT_SECONDS")
            .ok()
            .as_deref(),
    )
}

/// #293: how long the startup seed may take in all, connect to last byte.
/// Bounded because it runs before the listener binds: a control plane that
/// is down must cost a gateway five seconds of startup, not a hang.
const SEED_TIMEOUT: Duration = Duration::from_secs(5);

/// #293: the most `GET /v1/units` may answer with. `UnitAgg` is nine fields,
/// under 200 bytes a row with an ordinary unit id, and the control plane caps
/// distinct units at 4 096 plus `unassigned` (`MAX_UNIT_MONTH_KEYS`), so a
/// full answer is under 1 MiB; four is room for long ids, not a tight fit.
/// Past it the body is refused before it is parsed: the answer is untrusted
/// input arriving at startup, and it must not decide how much this process
/// allocates.
const SEED_MAX_BODY_BYTES: usize = 4 << 20;

/// One `/v1/units` row, the three fields the seed reads. Every field
/// defaulted: a control plane older than the month columns answers rows
/// without `month`, and they must parse and then be skipped, not refuse the
/// whole answer.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct UnitMonthRow {
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub month: String,
    #[serde(default)]
    pub month_spent_microusd: i64,
}

/// What the seed did, for the one log line and for tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeedReport {
    /// The gateway's current UTC month, the only window seeded.
    pub month: String,
    /// `(unit, month_spent_microusd)` applied, sorted by unit.
    pub seeded: Vec<(String, i64)>,
    /// Rows whose `month` is not `month` (another month, or empty from an old plane).
    pub skipped_other_month: usize,
    /// Rows for the literal `unassigned` bucket, which is not a unit.
    pub skipped_unassigned: usize,
    /// Rows with a blank unit or a negative figure.
    pub skipped_invalid: usize,
    /// Rows the ledger refused because the unit was already counting (zero at startup).
    pub skipped_counting: usize,
}

/// Why the seed did not happen. One warning names it; the gateway starts anyway.
#[derive(Debug)]
pub enum SeedError {
    /// `send()` or a body chunk returned `Err`: refused, reset, DNS, cut short.
    Transport(String),
    /// Nothing complete within `SEED_TIMEOUT`.
    TimedOut(Duration),
    /// The control plane answered with a non-2xx status.
    Status(u16),
    /// The body passed `SEED_MAX_BODY_BYTES`.
    BodyTooLarge(usize),
    /// The body is not a JSON array of `/v1/units` rows.
    Malformed(String),
}

impl std::fmt::Display for SeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeedError::Transport(e) => {
                write!(f, "could not be reached or the answer was cut short: {e}")
            }
            SeedError::TimedOut(d) => write!(f, "no answer within {d:?}"),
            SeedError::Status(s) => write!(f, "status {s}"),
            SeedError::BodyTooLarge(cap) => write!(f, "body over {cap} bytes"),
            SeedError::Malformed(e) => write!(f, "malformed body: {e}"),
        }
    }
}

pub struct CloudSink {
    push: Arc<Pusher>,
    buf: Mutex<Vec<CallRecord>>,
    queue: Arc<Queue>,
    unit_owners: Arc<HashMap<String, String>>,
    /// The book this gateway prices calls with, to name each admitted call's
    /// price basis on the wire (invariant 86). `None` names none, which the
    /// Cloud reads as "not reported", the same as an older gateway.
    prices: Option<Arc<PriceBook>>,
}

/// What one push needs, shared by the fast path, the drainer and the heartbeat.
struct Pusher {
    url: String,
    key: String,
    client: reqwest::Client,
    /// Non-success statuses this sink has already warned about (invariant 13).
    reported: Mutex<HashSet<u16>>,
    /// Base instant for `last_reached_millis`, so the clock is monotonic and
    /// needs no wall-clock read on the request path (invariant 66).
    epoch: std::time::Instant,
    /// Millis since `epoch` of the last push that got an HTTP answer, success
    /// or refusal alike - "reached the Cloud" for the heartbeat's purpose.
    /// Zero at construction, which is "just now": a gateway that has pushed
    /// nothing yet does not fire a heartbeat at the instant it starts.
    /// Shared with the heartbeat task; real traffic resets it, so under
    /// traffic no heartbeat is ever sent (invariant 66).
    last_reached_millis: AtomicI64,
}

enum PushOutcome {
    Accepted,
    Refused(reqwest::StatusCode),
    /// `send()` returned `Err`: connection refused, reset, closed before the
    /// answer, DNS, or `PUSH_TIMEOUT` elapsed. The one kind that queues.
    Unreachable(reqwest::Error),
    Unencodable(serde_json::Error),
}

/// Invariant 112: what `CloudSink::flush_before_exit` delivered.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExitFlush {
    /// Records the control plane accepted.
    pub sent: usize,
    /// Records the control plane answered with a refusal (invariant 13).
    pub refused: usize,
    /// Records the control plane never received: still queued or on the wire
    /// when the time ran out, or unencodable.
    pub unsent: usize,
}

/// #294: records whose push never reached the control plane, oldest first.
struct Queue {
    records: Mutex<VecDeque<CallRecord>>,
    /// One drainer at a time.
    draining: AtomicBool,
    /// An outage is in progress: set by the first `Unreachable`, cleared when a
    /// drain empties the queue. Gates the once-per-outage lines.
    outage: AtomicBool,
    /// The first-drop warning of this outage was written.
    drop_warned: AtomicBool,
    /// Records the control plane accepted during this outage's drains.
    replayed: AtomicUsize,
    /// Records dropped at the cap during this outage.
    dropped: AtomicUsize,
    /// Invariant 112: records a POST holds right now, the fast path's and the
    /// drainer's current chunk. A record is always in the buffer, here, or in
    /// `records` until the control plane answers for it, so a stopping
    /// gateway can count what it owes.
    in_flight: AtomicUsize,
    /// Invariant 112: the gateway is stopping. `ship` queues instead of
    /// spawning a push and `drain` does nothing, so `flush_before_exit` is
    /// the only sender and the exit can count what is left.
    closing: AtomicBool,
}

impl Default for Queue {
    fn default() -> Self {
        Queue {
            records: Mutex::new(VecDeque::new()),
            draining: AtomicBool::new(false),
            outage: AtomicBool::new(false),
            drop_warned: AtomicBool::new(false),
            replayed: AtomicUsize::new(0),
            dropped: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            closing: AtomicBool::new(false),
        }
    }
}

/// One record on the wire: every `CallRecord` field as it is (the trace's
/// shape, invariant 6, frozen in `compat/1.0.json`) plus the unit's owner
/// beside them (#295). `flatten` is what keeps the sixteen where they are and
/// keeps `owner` off the Parquet row: the trace never sees this struct.
#[derive(Serialize)]
struct WireRecord<'a> {
    #[serde(flatten)]
    rec: &'a CallRecord,
    /// `units[].owner` for `rec.unit` from the identity map, `""` when the
    /// map is off, the call resolved to no unit, or the unit names nobody.
    owner: &'a str,
    /// Invariant 86: `known` or `fallback` for an admitted (`allow`) call,
    /// the basis it was charged at, decided by the same book and the same
    /// function as the answer's `x-fuse-price` (`pricebook::basis`); omitted
    /// for every other decision (a refusal's figure is an avoided estimate,
    /// not a charge) and when the sink holds no book. Wire-only, like `owner`:
    /// the trace's sixteen columns do not change.
    #[serde(skip_serializing_if = "str::is_empty")]
    price_basis: &'static str,
}

#[derive(Serialize)]
struct Batch<'a> {
    records: Vec<WireRecord<'a>>,
}

/// Every unit that names an owner, `unit -> owner`, taken from the identity
/// map once at startup (`IdentityMap::unit_owners`).
fn wire<'a>(
    records: &'a [CallRecord],
    owners: &'a HashMap<String, String>,
    prices: Option<&PriceBook>,
) -> Vec<WireRecord<'a>> {
    records
        .iter()
        .map(|rec| WireRecord {
            rec,
            owner: owners.get(&rec.unit).map(String::as_str).unwrap_or(""),
            price_basis: match prices {
                Some(book) if rec.decision == "allow" => crate::pricebook::basis(book, &rec.model),
                _ => "",
            },
        })
        .collect()
}

impl CloudSink {
    /// `base` is the control plane's base URL (e.g. `http://control-plane:8080`);
    /// telemetry is POSTed to `{base}/v1/ingest`. `key` is the org API key.
    pub fn new(base: impl Into<String>, key: impl Into<String>) -> Self {
        Self::with_options(base, key, PUSH_TIMEOUT)
    }

    /// The one constructor; `new` is it with the production timeout. Tests
    /// shorten the timeout to prove the stall path without waiting 10 s.
    fn with_options(
        base: impl Into<String>,
        key: impl Into<String>,
        push_timeout: Duration,
    ) -> Self {
        let base = base.into();
        let url = format!("{}/v1/ingest", base.trim_end_matches('/'));
        let client = crate::tls::client_builder(&crate::tls::Roots::Public)
            .timeout(push_timeout)
            .build()
            .unwrap_or_else(|_| crate::tls::client());
        CloudSink {
            push: Arc::new(Pusher {
                url,
                key: key.into(),
                client,
                reported: Mutex::new(HashSet::new()),
                epoch: std::time::Instant::now(),
                last_reached_millis: AtomicI64::new(0),
            }),
            buf: Mutex::new(Vec::new()),
            queue: Arc::new(Queue::default()),
            unit_owners: Arc::new(HashMap::new()),
            prices: None,
        }
    }

    /// Hand the sink the identity map's `unit -> owner` pairs (#295). Chainable,
    /// called once in `main.rs` before the sink is shared; a sink built without
    /// it pushes `owner: ""` on every record, which is what a gateway older
    /// than this field's reader is taken to mean.
    pub fn with_unit_owners(mut self, owners: HashMap<String, String>) -> Self {
        self.unit_owners = Arc::new(owners);
        self
    }

    /// Hand the sink the price book calls are charged with, so each admitted
    /// call's record names the basis it was charged at (invariant 86).
    /// Chainable, called once in `main.rs` with the same book `AppState`
    /// prices with; the book is fixed at startup, so the basis named at push
    /// time is the basis the call was charged at.
    pub fn with_price_book(mut self, prices: Arc<PriceBook>) -> Self {
        self.prices = Some(prices);
        self
    }

    /// Push a batch. While the queue holds anything, new batches go behind it so
    /// replay stays in order; otherwise one background task POSTs at once and a
    /// transport failure puts the batch at the FRONT of the queue (it was taken
    /// while the queue was empty, so before anything appended since). Nothing
    /// here awaits, nothing here touches the network.
    ///
    /// The decision also checks `draining`, not `is_holding()` alone, and that
    /// is load-bearing (tokenfuse#344's CI flake): `drain()`'s own loop calls
    /// `pop_front_chunk` BEFORE it knows whether that chunk's `post` will
    /// succeed, which makes `records` transiently empty for the whole
    /// `.await` of that one POST, even though a chunk is still, in every
    /// sense that matters, "in flight" and will be pushed back to the FRONT
    /// on failure. A `ship()` that read `is_holding()` alone in that window
    /// took the fast path too, spawning an independent, unordered POST that
    /// raced the drain's own retry: whichever one called `push_front_capped`
    /// LAST won the true front of the queue, which is how a batch queued
    /// later could be delivered before one already in flight. `draining`
    /// stays `true` for the drain task's entire loop, every pop/post/push-
    /// back cycle included, so checking it closes exactly that window: while
    /// a drain is responsible for the queue, every new batch queues behind
    /// it rather than racing it.
    fn ship(&self, records: Vec<CallRecord>) {
        if records.is_empty() {
            return;
        }
        if self.queue.closing.load(Ordering::SeqCst) {
            self.queue.push_back_capped(records);
            return;
        }
        if self.queue.is_holding() || self.queue.draining.load(Ordering::Acquire) {
            self.queue.push_back_capped(records);
            self.drain();
            return;
        }
        let (push, queue, owners, prices) = (
            Arc::clone(&self.push),
            Arc::clone(&self.queue),
            Arc::clone(&self.unit_owners),
            self.prices.clone(),
        );
        let held = records.len();
        queue.in_flight.fetch_add(held, Ordering::SeqCst);
        tokio::spawn(async move {
            match push.post(&records, &owners, prices.as_deref()).await {
                PushOutcome::Accepted => {}
                PushOutcome::Unencodable(e) => {
                    tracing::debug!("cloud telemetry encode failed: {e}")
                }
                PushOutcome::Refused(status) => report_refusal(&push.reported, status, &push.url),
                PushOutcome::Unreachable(e) => {
                    tracing::debug!("cloud telemetry push failed: {e}");
                    queue.outage_began(&push.url, &e);
                    queue.push_front_capped(records);
                }
            }
            // After a failed chunk is back in the queue, so a stopping
            // gateway never finds it in neither place.
            queue.in_flight.fetch_sub(held, Ordering::SeqCst);
        });
    }

    /// Replay the queue from the front, `BATCH` records a POST, one drainer at a
    /// time; stop at the first transport failure and put that chunk back at the
    /// front. Attempted on every `ship` and every `flush`, so the 2 s flush tick
    /// in `main.rs` is the retry cadence. A no-op when nothing is queued.
    fn drain(&self) {
        if !self.queue.is_holding() || self.queue.closing.load(Ordering::SeqCst) {
            return;
        }
        if self
            .queue
            .draining
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let (push, queue, owners, prices) = (
            Arc::clone(&self.push),
            Arc::clone(&self.queue),
            Arc::clone(&self.unit_owners),
            self.prices.clone(),
        );
        tokio::spawn(async move {
            loop {
                let chunk = queue.pop_front_chunk(BATCH);
                if chunk.is_empty() {
                    break;
                }
                let held = chunk.len();
                queue.in_flight.fetch_add(held, Ordering::SeqCst);
                let outcome = push.post(&chunk, &owners, prices.as_deref()).await;
                let stop = matches!(outcome, PushOutcome::Unreachable(_));
                match outcome {
                    PushOutcome::Accepted => {
                        queue.replayed.fetch_add(chunk.len(), Ordering::SeqCst);
                    }
                    PushOutcome::Unencodable(e) => {
                        tracing::debug!("cloud telemetry encode failed: {e}")
                    }
                    // Reached and refused: dropped and reported as today (invariant 13), the
                    // drain goes on because the control plane is answering.
                    PushOutcome::Refused(status) => {
                        report_refusal(&push.reported, status, &push.url)
                    }
                    PushOutcome::Unreachable(e) => {
                        tracing::debug!("cloud telemetry push failed: {e}");
                        queue.outage_began(&push.url, &e);
                        queue.push_front_capped(chunk);
                    }
                }
                queue.in_flight.fetch_sub(held, Ordering::SeqCst);
                if stop || queue.closing.load(Ordering::SeqCst) {
                    break;
                }
            }
            if !queue.is_holding() {
                queue.outage_ended();
            }
            queue.draining.store(false, Ordering::Release);
            // A record appended between the last pop and this store waits for
            // the next ship or flush, at most one tick.
        });
    }

    /// Invariant 112: deliver what this gateway has not yet pushed before the
    /// process exits, within `within`, and say what could not be delivered.
    ///
    /// Called once by `main` after the server has stopped on SIGTERM or
    /// SIGINT. Without it the last 2 s of answered calls (the buffer between
    /// flush ticks), a push on the wire and anything queued during an outage
    /// went down with the runtime, and the Cloud, and every gateway seeded
    /// from it afterwards, read the run as cheaper than it was (GCP,
    /// 2026-10-14: 41 of 43 calls).
    ///
    /// The sink is closed first, so nothing else starts a push; pushes
    /// already on the wire are waited for, so a chunk one of them fails to
    /// deliver is back at the front of the queue before this reads it; then
    /// the queue and the buffer, in that order, go out `BATCH` records a POST
    /// until done, refused, unreachable or out of time. A SIGKILL never runs
    /// this: the records it held are in the local trace only.
    pub async fn flush_before_exit(&self, within: Duration) -> ExitFlush {
        let deadline = tokio::time::Instant::now() + within;
        self.queue.closing.store(true, Ordering::SeqCst);
        let buffered = std::mem::take(&mut *self.buf.lock().unwrap());
        while (self.queue.in_flight.load(Ordering::SeqCst) > 0
            || self.queue.draining.load(Ordering::Acquire))
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.queue.push_back_capped(buffered);
        let mut out = ExitFlush::default();
        loop {
            let chunk = self.queue.pop_front_chunk(BATCH);
            if chunk.is_empty() {
                break;
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                self.queue.push_front_capped(chunk);
                break;
            }
            let post = self
                .push
                .post(&chunk, &self.unit_owners, self.prices.as_deref());
            let outcome = tokio::time::timeout(left, post).await;
            match outcome {
                Ok(PushOutcome::Accepted) => out.sent += chunk.len(),
                Ok(PushOutcome::Refused(status)) => {
                    report_refusal(&self.push.reported, status, &self.push.url);
                    out.refused += chunk.len();
                }
                Ok(PushOutcome::Unencodable(e)) => {
                    tracing::debug!("cloud telemetry encode failed: {e}");
                    out.unsent += chunk.len();
                }
                Ok(PushOutcome::Unreachable(_)) | Err(_) => {
                    self.queue.push_front_capped(chunk);
                    break;
                }
            }
        }
        out.unsent +=
            self.queue.records.lock().unwrap().len() + self.queue.in_flight.load(Ordering::SeqCst);
        if out.unsent > 0 {
            tracing::warn!(
                unsent = out.unsent,
                sent = out.sent,
                refused = out.refused,
                within_secs = within.as_secs_f64(),
                "cloud telemetry could not deliver every record before exit: these calls are in \
                 the local trace but not in the control plane, so the Cloud's spend for their \
                 runs, and the seed a restarted gateway takes from it, is short by them"
            );
        } else if out.sent + out.refused > 0 {
            tracing::info!(
                sent = out.sent,
                refused = out.refused,
                "cloud telemetry flushed before exit: every record this gateway held was \
                 delivered to the control plane"
            );
        }
        out
    }

    fn take_if_full(&self) -> Option<Vec<CallRecord>> {
        let mut buf = self.buf.lock().unwrap();
        if buf.len() >= BATCH {
            Some(std::mem::take(&mut *buf))
        } else {
            None
        }
    }

    /// Spawn the background heartbeat task (invariant 66): whenever a whole
    /// `interval` has passed since the Cloud last answered anything, POSTs an
    /// empty batch so `GET /v1/gateways` can tell an idle site from a dead
    /// one; an idle gateway therefore pushes once per `interval`. A no-op when
    /// `interval` is zero (`TOKENFUSE_CLOUD_HEARTBEAT_SECONDS=0`, heartbeats
    /// off): zero is this setting's own "off", not a very fast heartbeat.
    ///
    /// Only reached when a Cloud is configured, the same condition that builds
    /// a `CloudSink` at all (`main.rs`).
    pub fn spawn_heartbeat(self: &Arc<Self>, interval: Duration) {
        if interval.is_zero() {
            return;
        }
        let sink = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                // Sleep until exactly one interval after the Cloud last
                // answered, not to the next tick of a fixed ticker: the
                // heartbeat's own answer lands a little after it was due, so
                // a ticker finds "not quite an interval yet" and skips,
                // doubling the real period (measured live 2026-09-27: a 30 s
                // setting pushed every ~63 s).
                tokio::time::sleep(sink.heartbeat_wait(interval)).await;
                if !sink.maybe_heartbeat(interval).await {
                    // Nothing answered (the queue is draining, or the Cloud is
                    // unreachable), so the clock did not move: wait a whole
                    // interval before asking again rather than spin.
                    tokio::time::sleep(interval).await;
                }
            }
        });
    }

    /// How long until a heartbeat is due: one `interval` after the Cloud last
    /// answered anything, zero if that moment has passed.
    fn heartbeat_wait(&self, interval: Duration) -> Duration {
        let elapsed =
            self.push.millis_since_epoch() - self.push.last_reached_millis.load(Ordering::SeqCst);
        let due = interval.as_millis() as i64 - elapsed;
        if due <= 0 {
            Duration::ZERO
        } else {
            Duration::from_millis(due as u64)
        }
    }

    /// One heartbeat tick's worth of work. Never touches `queue`: a heartbeat
    /// is never queued and never replayed, because queueing it would let a
    /// replay after an outage make a silent site look alive in the past
    /// (invariant 66).
    ///
    /// Returns whether the clock is now fresh without a wait: `true` when the
    /// heartbeat was not due yet (traffic answered in the meantime) or the
    /// Cloud answered it, accepted or refused; `false` when nothing answered.
    async fn maybe_heartbeat(&self, interval: Duration) -> bool {
        // The drain itself proves liveness, and racing a heartbeat against it
        // would be a second, redundant answer to the same question.
        if self.queue.is_holding() {
            return false;
        }
        if !self.heartbeat_wait(interval).is_zero() {
            return true;
        }
        match self.push.post(&[], &self.unit_owners, None).await {
            PushOutcome::Accepted => true,
            PushOutcome::Refused(status) => {
                report_refusal(&self.push.reported, status, &self.push.url);
                true
            }
            // A transport error here is at most a debug line: the queue's own
            // "cannot reach the control plane" warning already tells the
            // operator, and this attempt is simply lost, never queued.
            PushOutcome::Unreachable(e) => {
                tracing::debug!("cloud telemetry heartbeat failed: {e}");
                false
            }
            PushOutcome::Unencodable(e) => {
                tracing::debug!("cloud telemetry heartbeat encode failed: {e}");
                false
            }
        }
    }

    #[cfg(test)]
    fn queued(&self) -> usize {
        self.queue.records.lock().unwrap().len()
    }
}

impl Pusher {
    /// POST one batch, real or a heartbeat's empty one. Whenever an HTTP
    /// answer comes back at all - accepted or refused, invariant 66 treats
    /// both as "reached the Cloud" - `last_reached_millis` is updated here,
    /// once, so `ship`, `drain` and the heartbeat all share one definition of
    /// "reached" without each remembering to mark it.
    async fn post(
        &self,
        records: &[CallRecord],
        owners: &HashMap<String, String>,
        prices: Option<&PriceBook>,
    ) -> PushOutcome {
        let payload = match serde_json::to_vec(&Batch {
            records: wire(records, owners, prices),
        }) {
            Ok(p) => p,
            Err(e) => return PushOutcome::Unencodable(e),
        };
        let req = self
            .client
            .post(&self.url)
            .bearer_auth(&self.key)
            .header("content-type", "application/json")
            .body(payload);
        match req.send().await {
            Err(e) => PushOutcome::Unreachable(e.without_url()),
            Ok(resp) if resp.status().is_success() => {
                self.mark_reached();
                PushOutcome::Accepted
            }
            Ok(resp) => {
                self.mark_reached();
                PushOutcome::Refused(resp.status())
            }
        }
    }

    fn millis_since_epoch(&self) -> i64 {
        self.epoch.elapsed().as_millis() as i64
    }

    /// Record that a push (real or heartbeat) just got an HTTP answer.
    fn mark_reached(&self) {
        self.last_reached_millis
            .store(self.millis_since_epoch(), Ordering::SeqCst);
    }
}

impl Queue {
    fn is_holding(&self) -> bool {
        !self.records.lock().unwrap().is_empty()
    }

    fn pop_front_chunk(&self, n: usize) -> Vec<CallRecord> {
        let mut q = self.records.lock().unwrap();
        let n = n.min(q.len());
        q.drain(..n).collect()
    }

    /// Append behind everything queued, then drop from the FRONT until the
    /// cap holds: the oldest records go first.
    fn push_back_capped(&self, records: Vec<CallRecord>) {
        let dropped = {
            let mut q = self.records.lock().unwrap();
            q.extend(records);
            Self::truncate_front(&mut q)
        };
        self.note_dropped(dropped);
    }

    /// Put a failed chunk back where it came from, its order kept, then the
    /// same truncation: past the cap the returning chunk's own head is the
    /// oldest and goes first.
    fn push_front_capped(&self, records: Vec<CallRecord>) {
        let dropped = {
            let mut q = self.records.lock().unwrap();
            for r in records.into_iter().rev() {
                q.push_front(r);
            }
            Self::truncate_front(&mut q)
        };
        self.note_dropped(dropped);
    }

    fn truncate_front(q: &mut VecDeque<CallRecord>) -> usize {
        let mut dropped = 0;
        while q.len() > QUEUE_CAP {
            q.pop_front();
            dropped += 1;
        }
        dropped
    }

    /// The transition into an outage: one WARN, then every failed attempt of
    /// the same outage stays at debug (the per-attempt line `ship` and `drain`
    /// already write), the once-per-kind shape invariant 13 set.
    fn outage_began(&self, url: &str, error: &reqwest::Error) {
        if self.outage.swap(true, Ordering::SeqCst) {
            return;
        }
        self.drop_warned.store(false, Ordering::SeqCst);
        self.replayed.store(0, Ordering::SeqCst);
        self.dropped.store(0, Ordering::SeqCst);
        tracing::warn!(
            url = %crate::peer::shown_url(url),
            cap = QUEUE_CAP,
            error = ?error,
            "cloud telemetry cannot reach the control plane: records are queued in memory, \
             oldest dropped first past the cap, and replayed in order when it answers again; \
             said once per outage, each failed attempt logs at debug"
        );
    }

    /// The queue is empty again after an outage: one INFO with the two counts.
    fn outage_ended(&self) {
        if !self.outage.swap(false, Ordering::SeqCst) {
            return;
        }
        tracing::info!(
            replayed = self.replayed.swap(0, Ordering::SeqCst),
            dropped = self.dropped.swap(0, Ordering::SeqCst),
            "cloud telemetry queue drained: the control plane is reachable again; the records \
             queued while it was not have been replayed in order, less those the cap dropped"
        );
    }

    fn note_dropped(&self, n: usize) {
        if n == 0 {
            return;
        }
        let total = self.dropped.fetch_add(n, Ordering::SeqCst) + n;
        if !self.drop_warned.swap(true, Ordering::SeqCst) {
            tracing::warn!(
                cap = QUEUE_CAP,
                dropped = total,
                "cloud telemetry queue is full: the oldest records are being dropped while the \
                 control plane is unreachable; said once per outage, further drops log at debug"
            );
        } else {
            tracing::debug!(
                dropped = total,
                "cloud telemetry queue is full, dropped {n} more"
            );
        }
    }
}

impl EventSink for CloudSink {
    fn record(&self, rec: CallRecord) {
        self.buf.lock().unwrap().push(rec);
        if let Some(batch) = self.take_if_full() {
            self.ship(batch);
        }
    }

    fn flush(&self) {
        let batch = std::mem::take(&mut *self.buf.lock().unwrap());
        self.ship(batch);
        self.drain();
    }
}

/// Say as much about a refused push as it is worth, and no more.
///
/// A push the control plane REFUSES is a different fault from one that never
/// arrived. It is almost always configuration, it does not clear itself, and
/// nothing else in the estate reports it: the gateway goes on metering locally
/// and answering every call exactly as before, so a gateway whose cloud key is
/// wrong, rotated, or short of the role `/v1/ingest` requires looks identical
/// to a healthy one from both ends while the org's spend simply never appears
/// in the control plane. That is worth a warning, not a debug line.
///
/// It is worth exactly one, though. The same wrong key refuses every batch for
/// as long as the process runs, so warning per push would write a single
/// configuration fault into the log several times a second on a busy gateway
/// and bury the enforcement decisions that share it. The first of each distinct
/// status warns; the repeats drop to debug, which keeps the count available to
/// anyone already looking and costs nothing to anyone who is not. The set is
/// bounded by the number of HTTP status codes, so it cannot grow.
///
/// Per sink rather than per process: a gateway builds one `CloudSink`, so the
/// two are the same thing in production, and keeping the state here is what
/// lets each test below start from a clean slate.
fn report_refusal(reported: &Mutex<HashSet<u16>>, status: reqwest::StatusCode, url: &str) {
    let code = status.as_u16();
    let first_of_its_kind = reported.lock().unwrap().insert(code);
    if first_of_its_kind {
        tracing::warn!(
            status = code,
            url = %crate::peer::shown_url(url),
            "cloud telemetry rejected by the control plane: this gateway's spend \
             is not reaching the org, and nothing else reports that. A 401 or 403 \
             means TOKENFUSE_CLOUD_KEY is wrong, rotated, or lacks the role \
             /v1/ingest requires. Further refusals with this status log at debug."
        );
    } else {
        tracing::debug!(
            status = code,
            "cloud telemetry rejected by the control plane"
        );
    }
}

/// One `GET {base}/v1/units` with the org key, the body read chunk by chunk
/// under `SEED_MAX_BODY_BYTES`. The key the gateway needs for `/v1/ingest`
/// (an admin org key, or, since invariant 65, a site-scoped `ingest` key)
/// passes `/v1/units`, which accepts any org key.
async fn fetch_unit_months(
    client: &reqwest::Client,
    base: &str,
    key: &str,
) -> Result<Vec<u8>, SeedError> {
    let url = format!("{}/v1/units", base.trim_end_matches('/'));
    let mut resp = client
        .get(&url)
        .bearer_auth(key)
        .send()
        .await
        .map_err(|e| SeedError::Transport(e.without_url().to_string()))?;
    if !resp.status().is_success() {
        return Err(SeedError::Status(resp.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SeedError::Transport(e.without_url().to_string()))?
    {
        if body.len() + chunk.len() > SEED_MAX_BODY_BYTES {
            return Err(SeedError::BodyTooLarge(SEED_MAX_BODY_BYTES));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Pure: bytes to rows, or why not.
pub fn parse_unit_months(body: &[u8]) -> Result<Vec<UnitMonthRow>, SeedError> {
    serde_json::from_slice::<Vec<UnitMonthRow>>(body)
        .map_err(|e| SeedError::Malformed(e.to_string()))
}

/// Pure: apply this month's rows to the ledger and say what happened.
pub fn apply_unit_months(
    rows: Vec<UnitMonthRow>,
    units: &UnitLedger,
    now_millis: i64,
) -> SeedReport {
    let month = month_key(now_millis);
    let mut report = SeedReport {
        month: month.clone(),
        ..Default::default()
    };
    for row in rows {
        if row.unit.trim().is_empty() || row.month_spent_microusd < 0 {
            report.skipped_invalid += 1;
            continue;
        }
        if row.unit == UNASSIGNED {
            report.skipped_unassigned += 1;
            continue;
        }
        if row.month != month {
            tracing::debug!(unit = %row.unit, month = %row.month, "unit month row skipped: not this month");
            report.skipped_other_month += 1;
            continue;
        }
        match units.seed_month(
            &row.unit,
            Microusd(row.month_spent_microusd),
            &row.month,
            now_millis,
        ) {
            SeedOutcome::Applied => report.seeded.push((row.unit, row.month_spent_microusd)),
            SeedOutcome::OtherMonth => report.skipped_other_month += 1,
            SeedOutcome::AlreadyCounting => report.skipped_counting += 1,
            SeedOutcome::Negative => report.skipped_invalid += 1,
        }
    }
    report.seeded.sort();
    report
}

/// The startup seed (#293, invariant 52): fetch, parse, apply, one line.
/// Never refuses to start: every `Err` is one WARN and a month that starts at
/// zero, which is what every gateway did before this existed.
pub async fn seed_unit_ledger(
    base: &str,
    key: &str,
    units: &UnitLedger,
    now_millis: i64,
) -> Result<SeedReport, SeedError> {
    seed_unit_ledger_within(base, key, units, now_millis, SEED_TIMEOUT).await
}

async fn seed_unit_ledger_within(
    base: &str,
    key: &str,
    units: &UnitLedger,
    now_millis: i64,
    within: Duration,
) -> Result<SeedReport, SeedError> {
    seed_unit_ledger_at(base, key, units, now_millis, within, FailureLine::Warn).await
}

/// How a seed that did not complete is reported: the startup attempt warns,
/// every retry after it (`spawn_seed_retry`) is a debug line, so a control
/// plane that stays down costs one warning and not one every few seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureLine {
    Warn,
    Debug,
}

async fn seed_unit_ledger_at(
    base: &str,
    key: &str,
    units: &UnitLedger,
    now_millis: i64,
    within: Duration,
    failure: FailureLine,
) -> Result<SeedReport, SeedError> {
    let url = format!("{}/v1/units", base.trim_end_matches('/'));
    let client = crate::tls::client();
    let fetched = match tokio::time::timeout(within, fetch_unit_months(&client, base, key)).await {
        Ok(r) => r,
        Err(_) => Err(SeedError::TimedOut(within)),
    };
    let result = fetched
        .and_then(|body| parse_unit_months(&body))
        .map(|rows| apply_unit_months(rows, units, now_millis));
    match &result {
        Ok(report) => {
            let mut listed: Vec<String> = report
                .seeded
                .iter()
                .take(32)
                .map(|(u, s)| format!("{u}={s}"))
                .collect();
            if report.seeded.len() > 32 {
                listed.push("...".to_string());
            }
            tracing::info!(
                url = %crate::peer::shown_url(&url),
                month = %report.month,
                units = report.seeded.len(),
                seeded = %listed.join(" "),
                skipped_other_month = report.skipped_other_month,
                skipped_unassigned = report.skipped_unassigned,
                skipped_invalid = report.skipped_invalid,
                "seeded the unit month from the control plane: a central cap is enforced against \
                 the org's month-to-date plus this gateway's own spend from here on"
            );
        }
        Err(e) if failure == FailureLine::Warn => tracing::warn!(
            url = %crate::peer::shown_url(&url),
            reason = %e,
            "the unit month could not be seeded from the control plane: no unit's month is known \
             here, so a call a budget governs waits for the seed (invariant 103), asked again in \
             the background until the control plane answers"
        ),
        Err(e) => {
            tracing::debug!(url = %crate::peer::shown_url(&url), reason = %e, "the unit month seed is still missing")
        }
    }
    result
}

/// Invariant 70: how far back `GET /v1/runs` is asked to look for the
/// startup run-spend seed. Thirty-one days, not one: a run id can be
/// long-lived and quiet (the console's copilot writes every question to the
/// same `genaryx-copilot` run, and an operator may not ask for a day), and a
/// run skipped here restarts from zero, which is the defect this seed closes.
/// The month is what the Cloud keeps money by, and a recency bound still
/// keeps the answer small without trusting `RUN_SEED_MAX_BODY_BYTES` alone:
/// `/v1/runs` already supports `since_millis` (its own `RunsQuery`).
const RUN_SEED_WINDOW_MILLIS: i64 = 31 * 24 * 60 * 60 * 1000;

/// Invariant 70: the most `GET /v1/runs` may answer with for the seed, the
/// same defence `SEED_MAX_BODY_BYTES` gives the unit seed and for the same
/// reason: the answer is untrusted input arriving at startup, and it must
/// not decide how much this process allocates. `/v1/runs` has no per-org cap
/// as tight as `MAX_UNIT_MONTH_KEYS`, which is the other reason the window
/// above exists: bound the ROWS first, then bound the BYTES as a backstop.
const RUN_SEED_MAX_BODY_BYTES: usize = 4 << 20;

/// The run seed's URL as the log shows it: without a credential (invariant 189), and with
/// the window this gateway asked for, which is its own and says how far back the seed goes.
fn shown_run_seed(url: &str) -> String {
    match url.rsplit_once("?since_millis=") {
        Some((at, since)) if since.bytes().all(|b| b.is_ascii_digit()) => {
            format!("{}?since_millis={since}", crate::peer::shown_url(at))
        }
        _ => crate::peer::shown_url(url),
    }
}

/// One `/v1/runs` row, the three fields the run seed reads. `run_id` and
/// `spent_microusd` defaulted for the same reason `UnitMonthRow`'s fields
/// are: a hostile or merely-old control plane answers rows missing either,
/// and they must parse and then be skipped, not refuse the whole answer.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct RunSpendRow {
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub spent_microusd: i64,
    /// A killed run has no next call to seed for; skipped rather than
    /// spending a pending-map slot nothing will ever consume.
    #[serde(default)]
    pub killed: bool,
}

/// What the run seed did, for the one log line and for tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunSeedReport {
    /// `(run_id, spent_microusd)` staged to be applied on that run's first
    /// admission in this process, sorted by run_id.
    pub seeded: Vec<(String, i64)>,
    /// Rows with a blank run_id or a negative figure.
    pub skipped_invalid: usize,
    /// Rows for a run the control plane has already marked killed.
    pub skipped_killed: usize,
}

/// Invariant 75: the site-scoped run-spend read, tried first. A Cloud
/// answers it only to a key bound to a site and only about that site's own
/// runs, three fields each (`RunSpendRow` reads both shapes unchanged), so
/// the hub's public entry can carry it while it keeps `/v1/runs`, which
/// lists the whole org, closed (stack-k8s invariant 23).
const RUN_SEED_SITE_ROUTE: &str = "/v1/run-spend";

/// Invariant 70's original read, the fallback: the org-wide run list.
const RUN_SEED_ORG_ROUTE: &str = "/v1/runs";

fn run_seed_url(base: &str, route: &str, since_millis: i64) -> String {
    format!(
        "{}{}?since_millis={}",
        base.trim_end_matches('/'),
        route,
        since_millis
    )
}

/// One `GET {url}` with the org key, the body read chunk by chunk under
/// `RUN_SEED_MAX_BODY_BYTES`. The same key that passes `/v1/units` passes
/// `/v1/runs` (any org key; invariant 52's comment applies here unchanged);
/// `/v1/run-spend` needs that key to be bound to a site.
async fn fetch_run_spend_at(
    client: &reqwest::Client,
    url: &str,
    key: &str,
) -> Result<Vec<u8>, SeedError> {
    let mut resp = client
        .get(url)
        .bearer_auth(key)
        .send()
        .await
        .map_err(|e| SeedError::Transport(e.without_url().to_string()))?;
    if !resp.status().is_success() {
        return Err(SeedError::Status(resp.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SeedError::Transport(e.without_url().to_string()))?
    {
        if body.len() + chunk.len() > RUN_SEED_MAX_BODY_BYTES {
            return Err(SeedError::BodyTooLarge(RUN_SEED_MAX_BODY_BYTES));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Invariant 75: the site route first, then `/v1/runs` ONLY when the site
/// route said 403 (this key is bound to no site: the in-cluster gateway) or
/// 404 (a Cloud older than the route, or an entry that does not carry it).
/// Every other answer is final: a 200, even an empty one, is this site's
/// whole truth, and falling back on it would hand a site-bound key every
/// other site's runs wherever `/v1/runs` is reachable; a 401 or a 5xx says
/// nothing another route with the same key would fix. Returns the body and
/// the URL that produced it, for the one log line.
async fn fetch_run_spend(
    client: &reqwest::Client,
    base: &str,
    key: &str,
    since_millis: i64,
) -> (String, Result<Vec<u8>, SeedError>) {
    let site_url = run_seed_url(base, RUN_SEED_SITE_ROUTE, since_millis);
    match fetch_run_spend_at(client, &site_url, key).await {
        Err(SeedError::Status(403 | 404)) => {}
        other => return (site_url, other),
    }
    let org_url = run_seed_url(base, RUN_SEED_ORG_ROUTE, since_millis);
    let result = fetch_run_spend_at(client, &org_url, key).await;
    (org_url, result)
}

/// Pure: bytes to rows, or why not.
pub fn parse_run_spend(body: &[u8]) -> Result<Vec<RunSpendRow>, SeedError> {
    serde_json::from_slice::<Vec<RunSpendRow>>(body)
        .map_err(|e| SeedError::Malformed(e.to_string()))
}

/// Pure: turn `/v1/runs` rows into the pending seed map `AppState` will
/// consult when each run is first opened in this process, and say what
/// happened. A run named twice keeps its LAST row (the control plane does
/// not send duplicates; a hostile body might, and last-writer-wins is the
/// same rule `unit`/`owner` folding already uses elsewhere in this crate).
pub fn apply_run_spend(rows: Vec<RunSpendRow>) -> (HashMap<String, Microusd>, RunSeedReport) {
    let mut pending = HashMap::new();
    let mut report = RunSeedReport::default();
    for row in rows {
        if row.run_id.trim().is_empty() || row.spent_microusd < 0 {
            report.skipped_invalid += 1;
            continue;
        }
        if row.killed {
            report.skipped_killed += 1;
            continue;
        }
        pending.insert(row.run_id.clone(), Microusd(row.spent_microusd));
    }
    report.seeded = pending
        .iter()
        .map(|(run, amount)| (run.clone(), amount.0))
        .collect();
    report.seeded.sort();
    (pending, report)
}

/// The startup run-spend seed (invariant 70): fetch, parse, stage into
/// `state`'s pending map, one line. Never refuses to start: every `Err` is
/// one WARN and a gateway that seeds nothing, which is what every gateway
/// did before this existed and is invariant 52's own posture applied to
/// runs. Unlike the unit seed this is not gated on the identity map: every
/// gateway tracks per-run budgets, with or without one.
pub async fn seed_run_ledger(
    base: &str,
    key: &str,
    state: &AppState,
    now_millis: i64,
) -> Result<RunSeedReport, SeedError> {
    seed_run_ledger_within(base, key, state, now_millis, SEED_TIMEOUT).await
}

async fn seed_run_ledger_within(
    base: &str,
    key: &str,
    state: &AppState,
    now_millis: i64,
    within: Duration,
) -> Result<RunSeedReport, SeedError> {
    seed_run_ledger_at(base, key, state, now_millis, within, FailureLine::Warn).await
}

async fn seed_run_ledger_at(
    base: &str,
    key: &str,
    state: &AppState,
    now_millis: i64,
    within: Duration,
    failure: FailureLine,
) -> Result<RunSeedReport, SeedError> {
    let since_millis = now_millis - RUN_SEED_WINDOW_MILLIS;
    let client = crate::tls::client();
    // One timeout over both routes together: the fallback spends what the
    // first try left, never a second full `within`.
    let (url, fetched) =
        match tokio::time::timeout(within, fetch_run_spend(&client, base, key, since_millis)).await
        {
            Ok(r) => r,
            Err(_) => (
                run_seed_url(base, RUN_SEED_SITE_ROUTE, since_millis),
                Err(SeedError::TimedOut(within)),
            ),
        };
    let result = fetched.and_then(|body| parse_run_spend(&body)).map(|rows| {
        let (pending, report) = apply_run_spend(rows);
        state.set_run_seed(pending);
        report
    });
    match &result {
        Ok(report) => {
            let mut listed: Vec<String> = report
                .seeded
                .iter()
                .take(32)
                .map(|(r, s)| format!("{r}={s}"))
                .collect();
            if report.seeded.len() > 32 {
                listed.push("...".to_string());
            }
            tracing::info!(
                url = %shown_run_seed(&url),
                runs = report.seeded.len(),
                seeded = %listed.join(" "),
                skipped_invalid = report.skipped_invalid,
                skipped_killed = report.skipped_killed,
                "seeded pending run spend from the control plane: the next call on each of these \
                 runs is checked against its Cloud-known spend plus whatever this gateway settles \
                 from here on"
            );
        }
        Err(e) if failure == FailureLine::Warn => tracing::warn!(
            url = %shown_run_seed(&url),
            reason = %e,
            "pending run spend could not be seeded from the control plane: no run's spend is \
             known here, so a call a budget governs waits for the seed (invariant 103), asked \
             again in the background until the control plane answers"
        ),
        Err(e) => {
            tracing::debug!(url = %shown_run_seed(&url), reason = %e, "the run spend seed is still missing")
        }
    }
    result
}

/// Invariant 103: the parts of the control plane's money state a gateway reads
/// before it admits a call a budget governs. Each is set when its read
/// completed and was applied; a retry asks only for what is still missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedParts {
    /// Each run's spend so far (invariant 70), staged for its first open here.
    pub run_spend: bool,
    /// The run budgets an operator set in the Cloud (`GET /v1/budgets`).
    pub budgets: bool,
    /// The runs an operator killed in the Cloud (`GET /v1/kills`).
    pub kills: bool,
    /// Each unit's month (invariant 52); `true` from the start with no identity map.
    pub unit_month: bool,
    /// The unit caps an operator set in the Cloud (`GET /v1/unit-budgets`);
    /// `true` from the start with no identity map.
    pub unit_budgets: bool,
}

impl SeedParts {
    /// Nothing read yet. With no identity map loaded no call resolves a unit,
    /// so there is no unit state to read.
    pub fn new(with_units: bool) -> Self {
        SeedParts {
            run_spend: false,
            budgets: false,
            kills: false,
            unit_month: !with_units,
            unit_budgets: !with_units,
        }
    }

    pub fn complete(&self) -> bool {
        self.run_spend && self.budgets && self.kills && self.unit_month && self.unit_budgets
    }

    /// The parts still missing, by the route that answers each.
    pub fn missing(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if !self.run_spend {
            out.push("run spend");
        }
        if !self.budgets {
            out.push("/v1/budgets");
        }
        if !self.kills {
            out.push("/v1/kills");
        }
        if !self.unit_month {
            out.push("/v1/units");
        }
        if !self.unit_budgets {
            out.push("/v1/unit-budgets");
        }
        out
    }
}

/// One `GET {base}{route}` for a list the seed reads beside the two figures,
/// bounded by `SEED_TIMEOUT` and `SEED_MAX_BODY_BYTES`. `Ok(None)` is a 404:
/// a control plane that does not serve the list holds none (one older than
/// `/v1/unit-budgets`, or a stub), which is an answer, unlike a refusal.
async fn fetch_seed_list(
    client: &reqwest::Client,
    base: &str,
    route: &str,
    key: &str,
) -> Result<Option<Vec<u8>>, SeedError> {
    let url = format!("{}{}", base.trim_end_matches('/'), route);
    let read = async {
        let mut resp = client
            .get(&url)
            .bearer_auth(key)
            .send()
            .await
            .map_err(|e| SeedError::Transport(e.without_url().to_string()))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(SeedError::Status(resp.status().as_u16()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| SeedError::Transport(e.without_url().to_string()))?
        {
            if body.len() + chunk.len() > SEED_MAX_BODY_BYTES {
                return Err(SeedError::BodyTooLarge(SEED_MAX_BODY_BYTES));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Some(body))
    };
    match tokio::time::timeout(SEED_TIMEOUT, read).await {
        Ok(r) => r,
        Err(_) => Err(SeedError::TimedOut(SEED_TIMEOUT)),
    }
}

/// `GET /v1/budgets` or `/v1/unit-budgets`: a map of id to micro-USD, empty on a 404.
async fn fetch_budget_map(
    client: &reqwest::Client,
    base: &str,
    route: &str,
    key: &str,
) -> Result<HashMap<String, Microusd>, SeedError> {
    let Some(body) = fetch_seed_list(client, base, route, key).await? else {
        return Ok(HashMap::new());
    };
    let map = serde_json::from_slice::<HashMap<String, i64>>(&body)
        .map_err(|e| SeedError::Malformed(format!("{route}: {e}")))?;
    Ok(map
        .into_iter()
        .map(|(id, micros)| (id, Microusd(micros)))
        .collect())
}

/// `GET /v1/kills`: the killed run ids, empty on a 404.
async fn fetch_kill_list(
    client: &reqwest::Client,
    base: &str,
    key: &str,
) -> Result<Vec<String>, SeedError> {
    let Some(body) = fetch_seed_list(client, base, "/v1/kills", key).await? else {
        return Ok(Vec::new());
    };
    serde_json::from_slice::<Vec<String>>(&body)
        .map_err(|e| SeedError::Malformed(format!("/v1/kills: {e}")))
}

/// Invariant 103: read whatever is still missing of the control plane's money
/// state into `state`, applying each part the moment it is read, and say
/// whether the whole of it has now been read. Stops at the first part that
/// fails, so a control plane that cannot be reached costs one bounded wait per
/// attempt rather than one per part; the parts already read stay read.
///
/// `startup` is the first attempt, before the listener binds: its failures are
/// one WARN per seed, as before; the retries after it log at debug.
pub async fn seed_control_plane(
    base: &str,
    key: &str,
    state: &AppState,
    parts: &mut SeedParts,
    now_millis: i64,
    startup: bool,
) -> Result<(), SeedError> {
    let failure = if startup {
        FailureLine::Warn
    } else {
        FailureLine::Debug
    };
    let client = crate::tls::client();
    if !parts.run_spend {
        seed_run_ledger_at(base, key, state, now_millis, SEED_TIMEOUT, failure).await?;
        parts.run_spend = true;
    }
    if !parts.budgets {
        let budgets = fetch_budget_map(&client, base, "/v1/budgets", key).await?;
        state.set_cloud_budgets(budgets);
        parts.budgets = true;
    }
    if !parts.kills {
        for run in fetch_kill_list(&client, base, key).await? {
            state.kill(&run);
        }
        parts.kills = true;
    }
    if !parts.unit_month {
        seed_unit_ledger_at(base, key, &state.units, now_millis, SEED_TIMEOUT, failure).await?;
        parts.unit_month = true;
    }
    if !parts.unit_budgets {
        let caps = fetch_budget_map(&client, base, "/v1/unit-budgets", key).await?;
        state.units.set_overrides(caps);
        parts.unit_budgets = true;
    }
    Ok(())
}

/// Invariant 103: keep asking until the control plane answers the seed, then
/// credit it to the runs the startup replay recreated and open the gate. One
/// task, started once by `serve` after the replay and before the listener
/// binds, only when the startup attempt did not complete. Waits
/// [`crate::seedgate::backoff`] between attempts (a quarter second, doubling,
/// at most five).
pub fn spawn_seed_retry(base: String, key: String, state: AppState, parts: SeedParts) {
    tokio::spawn(async move {
        retry_seed_until_read(&base, &key, &state, parts).await;
    });
}

/// The body of [`spawn_seed_retry`], awaitable so a test can drive it.
pub async fn retry_seed_until_read(base: &str, key: &str, state: &AppState, mut parts: SeedParts) {
    let mut attempt: u32 = 0;
    loop {
        tokio::time::sleep(crate::seedgate::backoff(attempt)).await;
        attempt = attempt.saturating_add(1);
        let now = crate::sink::now_millis();
        match seed_control_plane(base, key, state, &mut parts, now, false).await {
            Ok(()) => break,
            Err(e) => {
                state.seed.set_reason(e.to_string());
                tracing::debug!(
                    attempt,
                    missing = %parts.missing().join(","),
                    reason = %e,
                    "the control plane has not answered the seed yet"
                );
            }
        }
    }
    let credited = state.credit_late_seed().await;
    if let Some(touched) = state.seed.open_now() {
        tracing::info!(
            attempts = attempt,
            calls_while_missing = touched,
            replayed_runs_credited = credited,
            "the control plane answered the seed: run spend, unit month, Cloud budgets and kills \
             are read, and calls a budget governs are admitted again (invariant 103)"
        );
    }
}

/// The longest one poll of the control plane may take, the body included
/// (invariant 187): what a telemetry push gets. A poll with no limit was ended for
/// good by one answer that never came, and a kill or a budget set in the Cloud then
/// never reached this gateway.
const POLL_LIMIT: Duration = PUSH_TIMEOUT;

/// One question of the three pollers below.
async fn poll_once(
    client: &reqwest::Client,
    url: &str,
    key: &str,
    limit: Duration,
) -> reqwest::Result<reqwest::Response> {
    client
        .get(url)
        .bearer_auth(key)
        .timeout(limit)
        .send()
        .await
        .map_err(reqwest::Error::without_url)
}

/// One of the three lists the pollers below ask for.
struct List {
    name: &'static str,
    /// The most bytes of one answer that are held (invariant 189).
    cap: usize,
    /// What a list that is not applied leaves undone.
    undone: &'static str,
}

const BUDGETS: List = List {
    name: "cloud budget",
    cap: SEED_MAX_BODY_BYTES,
    undone: "run budgets set in the Cloud since the last list that was applied are NOT in \
             force here",
};

const UNIT_BUDGETS: List = List {
    name: "cloud unit-budget",
    cap: SEED_MAX_BODY_BYTES,
    undone: "unit budgets set in the Cloud since the last list that was applied are NOT in \
             force here",
};

/// Every run ever killed is in this list, so it only grows, and a kill that is not read is a
/// run that goes on: 64 MiB is over a million of them.
const KILLS: List = List {
    name: "cloud kill",
    cap: 64 << 20,
    undone: "runs killed in the Cloud since the last list that was applied are NOT stopped here",
};

/// The body of an answer to [`poll_once`], or `None` for this poll. Said at warn, because a
/// kill or a budget in an answer that is never read never reaches this gateway.
async fn polled_body(list: &List, resp: reqwest::Response) -> Option<Vec<u8>> {
    match crate::peer::read_capped(resp, list.cap, POLL_LIMIT).await {
        Ok(body) => Some(body),
        Err(e) => {
            let (name, undone) = (list.name, list.undone);
            tracing::warn!("{name} poll: nothing of this answer was applied: {e}; {undone}");
            None
        }
    }
}

/// Poll the control plane's per-run budget overrides and hand them to `apply`
/// (run id → µUSD), so an operator can set/tighten budgets centrally and every
/// gateway of the org enforces them. Best-effort; runs until the process exits.
///
/// Defensive against a `402` from any Cloud that still answers with one: the
/// entitlement gate this handled was removed from Cloud in v0.4.0, so on a
/// current deployment this branch never fires. It is kept because a gateway
/// may point at an older Cloud, and a crash there would be worse than a skip.
/// A non-2xx is treated as "no data this tick" (no crash, no apply); a `402` is
/// logged **once** at info and then skipped silently, so it never
/// spams the log every 3 s. The `200` path is unchanged.
pub fn spawn_budget_poller<F>(base: String, key: String, apply: F)
where
    F: Fn(std::collections::HashMap<String, i64>) + Send + Sync + 'static,
{
    let url = format!("{}/v1/budgets", base.trim_end_matches('/'));
    let client = crate::tls::client();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3));
        // Polls missed while one hung are skipped, never made up for in a burst.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut plan_warned = false;
        loop {
            tick.tick().await;
            let resp = match poll_once(&client, &url, &key, POLL_LIMIT).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::debug!("cloud budget poll failed: {e}");
                    continue;
                }
            };
            if resp.status() == reqwest::StatusCode::PAYMENT_REQUIRED {
                if !plan_warned {
                    tracing::info!("cloud central-budget sync answered 402; skipping this tick");
                    plan_warned = true;
                }
                continue;
            }
            if !resp.status().is_success() {
                tracing::debug!("cloud budget poll: unexpected status {}", resp.status());
                continue;
            }
            let Some(bytes) = polled_body(&BUDGETS, resp).await else {
                continue;
            };
            if let Ok(map) =
                serde_json::from_slice::<std::collections::HashMap<String, i64>>(&bytes)
            {
                apply(map);
            }
        }
    });
}

/// Poll the control plane's per-UNIT monthly budget overrides and hand them to
/// `apply` (unit id → µUSD) as a full replacement map, so an operator can
/// centrally cap a business unit and every gateway of the org enforces it
/// (docs/20). A separate endpoint from `/v1/budgets` on purpose: that payload
/// is a flat `run_id -> i64` map old gateways parse verbatim, so it cannot
/// grow a nested key without breaking them. Best-effort; runs until the
/// process exits.
pub fn spawn_unit_budget_poller<F>(base: String, key: String, apply: F)
where
    F: Fn(std::collections::HashMap<String, i64>) + Send + Sync + 'static,
{
    let url = format!("{}/v1/unit-budgets", base.trim_end_matches('/'));
    let client = crate::tls::client();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3));
        // Polls missed while one hung are skipped, never made up for in a burst.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let resp = match poll_once(&client, &url, &key, POLL_LIMIT).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::debug!("cloud unit-budget poll failed: {e}");
                    continue;
                }
            };
            if !resp.status().is_success() {
                // Includes an older control plane without the endpoint (404):
                // no data this tick, never a crash.
                tracing::debug!(
                    "cloud unit-budget poll: unexpected status {}",
                    resp.status()
                );
                continue;
            }
            let Some(bytes) = polled_body(&UNIT_BUDGETS, resp).await else {
                continue;
            };
            if let Ok(map) =
                serde_json::from_slice::<std::collections::HashMap<String, i64>>(&bytes)
            {
                apply(map);
            }
        }
    });
}

/// Poll the control plane's kill list and apply each killed run id locally, so an
/// operator's "Kill" in the Cloud dashboard propagates to every gateway of the
/// org (which then hard-stops that run — `402 killed`). Best-effort; runs until
/// the process exits.
///
/// Defensive against a `402` from any Cloud that still answers with one: the
/// entitlement gate this handled was removed from Cloud in v0.4.0, so on a
/// current deployment this branch never fires. It is kept because a gateway
/// may point at an older Cloud, and a crash there would be worse than a skip.
/// A non-2xx is treated as "no data this tick" (no crash, no apply); a `402` is
/// logged **once** at info and then skipped silently, so it never
/// spams the log every 3 s. The `200` path is unchanged.
pub fn spawn_kill_poller<F>(base: String, key: String, apply: F)
where
    F: Fn(&str) + Send + Sync + 'static,
{
    let url = format!("{}/v1/kills", base.trim_end_matches('/'));
    let client = crate::tls::client();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(3));
        // Polls missed while one hung are skipped, never made up for in a burst.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut plan_warned = false;
        loop {
            tick.tick().await;
            let resp = match poll_once(&client, &url, &key, POLL_LIMIT).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::debug!("cloud kill poll failed: {e}");
                    continue;
                }
            };
            if resp.status() == reqwest::StatusCode::PAYMENT_REQUIRED {
                if !plan_warned {
                    tracing::info!("cloud kill-switch sync answered 402; skipping this tick");
                    plan_warned = true;
                }
                continue;
            }
            if !resp.status().is_success() {
                tracing::debug!("cloud kill poll: unexpected status {}", resp.status());
                continue;
            }
            let Some(bytes) = polled_body(&KILLS, resp).await else {
                continue;
            };
            if let Ok(runs) = serde_json::from_slice::<Vec<String>>(&bytes) {
                for run in runs {
                    apply(&run);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    // Every test here holds `log_lock()` across awaits, which is exactly what
    // it is for: one shared log buffer, read by tests cargo runs in parallel.
    // The deadlock the lint guards against needs a second task on the SAME
    // runtime waiting for the same guard, and there is none. Each
    // `#[tokio::test]` gets its own runtime, so a test waiting here is a
    // blocked thread, not a stalled runtime that could starve the holder.
    #![allow(clippy::await_holding_lock)]

    use super::*;
    use crate::sink::now_millis;
    use crate::testlog::{captured_log, log_lock};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// The substring both halves of a refusal report carry: the first-of-its-
    /// kind warning and the quiet repeats after it. These tests match on it, so
    /// it is the one part of the message wording that is a contract.
    const REFUSAL: &str = "cloud telemetry rejected";
    /// #294: the once-per-outage transition lines.
    const QUEUED: &str = "cloud telemetry cannot reach the control plane";
    const DROPPING: &str = "cloud telemetry queue is full";
    const DRAINED: &str = "cloud telemetry queue drained";
    /// #293: the startup seed's own two lines.
    const SEEDED: &str = "seeded the unit month from the control plane";
    const NOT_SEEDED: &str = "the unit month could not be seeded from the control plane";

    // --- reading what an operator would actually see ----------------------
    //
    // The fault being fixed here is that a refused push produced NO observable
    // effect at all, which leaves the log as the only place a test can look.
    // These tests therefore capture the log rather than assert on a counter
    // added for their benefit: what is under test is exactly what an operator
    // reads, including the level it is written at.

    fn clear_log() {
        captured_log().lock().unwrap().clear();
    }

    fn log_text() -> String {
        String::from_utf8_lossy(&captured_log().lock().unwrap()).into_owned()
    }

    /// The refusal lines the log carries at `level` (`"WARN"` or `"DEBUG"`).
    fn refusals_at<'a>(log: &'a str, level: &str) -> Vec<&'a str> {
        lines_at(log, level, REFUSAL)
    }

    /// The lines the log carries at `level` containing `needle`. `refusals_at`
    /// is this, pinned to `REFUSAL`; the #294 tests need the same shape for
    /// `QUEUED` and `DROPPING`.
    fn lines_at<'a>(log: &'a str, level: &str, needle: &str) -> Vec<&'a str> {
        log.lines()
            .filter(|l| l.contains(level) && l.contains(needle))
            .collect()
    }

    /// The lines of THIS sink: tests that hold no log lock share the capture, so a
    /// count of transition lines is taken only over the lines naming this test's
    /// own control plane address.
    fn lines_of<'a>(log: &'a str, level: &str, needle: &str, base: &str) -> Vec<&'a str> {
        let own = format!("{base}/");
        lines_at(log, level, needle)
            .into_iter()
            .filter(|l| l.contains(&own))
            .collect()
    }

    // --- the stub control plane -------------------------------------------

    /// Answers `/v1/ingest` with `statuses` in order, repeating the last one
    /// once the list runs out, and counts what it received so a test can wait
    /// for the push to actually land rather than sleep a guess.
    async fn stub_control_plane(statuses: Vec<u16>) -> (String, Arc<AtomicUsize>) {
        use axum::{routing::post, Router};

        let received = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&received);
        let app = Router::new().route(
            "/v1/ingest",
            post(move |_body: axum::body::Bytes| {
                let statuses = statuses.clone();
                let counter = Arc::clone(&counter);
                async move {
                    let n = counter.fetch_add(1, Ordering::SeqCst);
                    let code = statuses.get(n).copied().unwrap_or_else(|| {
                        *statuses.last().expect("a stub needs at least one status")
                    });
                    axum::http::StatusCode::from_u16(code).unwrap()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), received)
    }

    /// Poll until `done`, or give up loudly. Nothing here depends on a fixed
    /// sleep being long enough on a loaded machine.
    async fn wait_for(label: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..300 {
            if done() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {label}");
    }

    fn one_record() -> CallRecord {
        CallRecord {
            ts_millis: 1_785_000_000_000,
            run_id: "run-1".into(),
            model: "gpt-4o".into(),
            decision: "allow".into(),
            input_tokens: 10,
            output_tokens: 20,
            cost_microusd: 300,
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

    /// Push one batch and wait until the stub has received `n` of them.
    async fn push_one(sink: &CloudSink, received: &Arc<AtomicUsize>, n: usize) {
        sink.record(one_record());
        sink.flush();
        wait_for(&format!("the control plane to receive batch {n}"), || {
            received.load(Ordering::SeqCst) >= n
        })
        .await;
    }

    // --- the owner rides the wire (#295) ------------------------------------

    #[test]
    fn the_wire_record_carries_the_units_owner_beside_every_existing_field() {
        let mut r = one_record();
        r.unit = "treasury".into();
        let owners = HashMap::from([(
            "treasury".to_string(),
            "user://bank.example/olena".to_string(),
        )]);
        let v = serde_json::to_value(Batch {
            records: wire(&[r.clone()], &owners, None),
        })
        .unwrap();
        let rec = v["records"][0].as_object().unwrap();
        assert_eq!(rec.len(), 17, "sixteen record fields plus owner: {rec:?}");
        assert_eq!(rec["owner"], "user://bank.example/olena");

        // Every field the plain record serialises to must survive the
        // flatten unchanged, `tool_calls: null` included.
        let plain = serde_json::to_value(&r).unwrap();
        let plain = plain.as_object().unwrap();
        assert_eq!(plain.len(), 16);
        for (k, val) in plain {
            assert_eq!(&rec[k], val, "field {k} must survive the flatten unchanged");
        }
    }

    /// Invariant 87: a record carrying the identity check's finding puts it
    /// on the wire as `identity_reason`; a record without one sends nothing,
    /// so the wire of every other call is byte for byte what it was.
    #[test]
    fn the_wire_carries_an_identity_finding_only_when_there_is_one() {
        let owners = HashMap::new();
        let mut warned = one_record();
        warned.identity_reason = Some("agent_id_not_allowed".into());
        let plain = one_record();
        let v = serde_json::to_value(Batch {
            records: wire(&[warned, plain], &owners, None),
        })
        .unwrap();
        assert_eq!(v["records"][0]["identity_reason"], "agent_id_not_allowed");
        assert_eq!(v["records"][0].as_object().unwrap().len(), 18);
        assert!(v["records"][1].get("identity_reason").is_none());
        assert_eq!(v["records"][1].as_object().unwrap().len(), 17);
    }

    /// Invariant 86: an admitted call's record names the basis it was charged
    /// at, by the same rule as `x-fuse-price`; a refused call's names none,
    /// since its figure is an avoided estimate, not a charge.
    #[test]
    fn the_wire_record_names_the_basis_an_admitted_call_was_charged_at() {
        let book = PriceBook::new().with(
            "listed",
            tokenfuse_core::ModelPrice::per_mtok_usd(3.0, 15.0, 0.30, 3.75),
        );
        let owners = HashMap::new();
        let mut known = one_record();
        known.model = "listed".into();
        let mut fallback = one_record();
        fallback.model = "unlisted".into();
        let mut refused = one_record();
        refused.model = "unlisted".into();
        refused.decision = "budget_exceeded".into();
        let v = serde_json::to_value(Batch {
            records: wire(&[known, fallback, refused], &owners, Some(&book)),
        })
        .unwrap();
        assert_eq!(v["records"][0]["price_basis"], "known");
        assert_eq!(v["records"][1]["price_basis"], "fallback");
        assert!(
            v["records"][2].get("price_basis").is_none(),
            "a refusal is not a charge: {}",
            v["records"][2]
        );
        let rec = v["records"][0].as_object().unwrap();
        assert_eq!(
            rec.len(),
            18,
            "sixteen record fields, owner, price_basis: {rec:?}"
        );
    }

    #[test]
    fn a_unit_without_an_owner_and_a_record_without_a_unit_carry_an_empty_owner() {
        let owners = HashMap::from([(
            "treasury".to_string(),
            "user://bank.example/olena".to_string(),
        )]);

        // A unit the owners map names nobody for.
        let mut lending = one_record();
        lending.unit = "lending".into();
        let v = serde_json::to_value(Batch {
            records: wire(&[lending], &owners, None),
        })
        .unwrap();
        let rec = v["records"][0].as_object().unwrap();
        assert_eq!(rec.len(), 17);
        assert_eq!(rec["owner"], "");

        // A record that resolved to no unit at all.
        let mut no_unit = one_record();
        no_unit.unit = String::new();
        let v = serde_json::to_value(Batch {
            records: wire(&[no_unit], &owners, None),
        })
        .unwrap();
        let rec = v["records"][0].as_object().unwrap();
        assert_eq!(rec.len(), 17);
        assert_eq!(rec["owner"], "");
    }

    // --- the retry queue (#294): a controllable control plane ---------------
    //
    // A raw TCP accept loop, not axum, because a transport failure (the
    // connection closed before any answer) cannot be produced by a handler,
    // and adding hyper/hyper-util as dev-dependencies for one stub is the
    // escalation this repository avoids.

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Plane {
        /// Accept the connection and close it at once: `send()` returns `Err`.
        Down,
        /// Accept and hold the socket open, never answering, until the test ends.
        Stall,
        /// Read one HTTP/1.1 request, keep its body, answer `200` with
        /// `connection: close` so the client pools nothing.
        Up,
    }

    #[derive(serde::Deserialize)]
    struct ReceivedRecord {
        run_id: String,
    }

    #[derive(serde::Deserialize)]
    struct ReceivedBatch {
        records: Vec<ReceivedRecord>,
    }

    #[derive(Clone)]
    struct Toggle {
        mode: Arc<Mutex<Plane>>,
        /// Every accepted request body, in arrival order.
        bodies: Arc<Mutex<Vec<Vec<u8>>>>,
        /// `Up` answers this many requests, then flips itself to `Down`;
        /// `usize::MAX` means forever.
        up_for: Arc<AtomicUsize>,
    }

    impl Toggle {
        /// Set the mode directly; always means "answer forever" for `Up`,
        /// resetting whatever `up_for` count a previous transition left.
        fn set(&self, mode: Plane) {
            self.up_for.store(usize::MAX, Ordering::SeqCst);
            *self.mode.lock().unwrap() = mode;
        }

        /// `Up` for exactly `n` accepted connections, then `Down`.
        fn up_for(&self, n: usize) {
            self.up_for.store(n, Ordering::SeqCst);
            *self.mode.lock().unwrap() = Plane::Up;
        }

        /// `run_id` of every record received, in arrival order, batch after batch.
        fn received_run_ids(&self) -> Vec<String> {
            self.bodies
                .lock()
                .unwrap()
                .iter()
                .flat_map(|body| {
                    let batch: ReceivedBatch =
                        serde_json::from_slice(body).unwrap_or(ReceivedBatch { records: vec![] });
                    batch.records.into_iter().map(|r| r.run_id)
                })
                .collect()
        }
    }

    async fn toggle_control_plane(initial: Plane) -> (String, Toggle) {
        let toggle = Toggle {
            mode: Arc::new(Mutex::new(initial)),
            bodies: Arc::new(Mutex::new(Vec::new())),
            up_for: Arc::new(AtomicUsize::new(usize::MAX)),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let t = toggle.clone();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                // `up_for` is counted here, when the connection is accepted, and
                // never after the answer is written: the client reads the 200 and
                // opens its next connection at once, and a flip to `Down` made
                // after the write raced that accept, so a second connection was
                // sometimes served `Up` too. That is the CI flake of
                // `a_drain_that_fails_midway_keeps_the_rest_in_order` (2026-10-19:
                // batch B arrived beside A, so 20 received ids were never seen).
                let mode = {
                    let mut mode = t.mode.lock().unwrap();
                    let now = *mode;
                    if now == Plane::Up && t.up_for.load(Ordering::SeqCst) != usize::MAX {
                        let prev = t.up_for.fetch_sub(1, Ordering::SeqCst);
                        if prev <= 1 {
                            t.up_for.store(usize::MAX, Ordering::SeqCst);
                            *mode = Plane::Down;
                        }
                    }
                    now
                };
                match mode {
                    Plane::Down => drop(sock),
                    Plane::Stall => {
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(60)).await;
                            drop(sock);
                        });
                    }
                    Plane::Up => {
                        let t2 = t.clone();
                        tokio::spawn(async move {
                            use tokio::io::{AsyncReadExt, AsyncWriteExt};
                            let mut buf = Vec::new();
                            let mut byte = [0u8; 1];
                            loop {
                                if sock.read_exact(&mut byte).await.is_err() {
                                    return;
                                }
                                buf.push(byte[0]);
                                if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
                                    break;
                                }
                            }
                            let header = String::from_utf8_lossy(&buf);
                            let len: usize = header
                                .lines()
                                .find_map(|l| {
                                    let (name, value) = l.split_once(':')?;
                                    if name.trim().eq_ignore_ascii_case("content-length") {
                                        value.trim().parse().ok()
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or(0);
                            let mut body = vec![0u8; len];
                            if sock.read_exact(&mut body).await.is_err() {
                                return;
                            }
                            t2.bodies.lock().unwrap().push(body);
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                                )
                                .await;
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
        });
        (format!("http://{addr}"), toggle)
    }

    /// `one_record()` with `run_id` replaced.
    fn record_named(run_id: &str) -> CallRecord {
        let mut r = one_record();
        r.run_id = run_id.to_string();
        r
    }

    /// Flush once no drain is in flight, so this flush's own drain is the one
    /// that runs.
    ///
    /// `drain` lets one drainer run at a time and a flush that finds the flag
    /// held does nothing, on purpose: in the gateway the 2 s flush tick in
    /// `main.rs` retries. A test has no tick. A drainer started during the
    /// outage can still hold the flag when a test brings the plane back and
    /// flushes; that flush is then a no-op, the old drainer's POST already
    /// failed against the plane that was down, it puts its chunk back and
    /// exits, and nothing drains again. The test then waits out its whole
    /// bound for records that were never sent: the one-off CI timeout of
    /// `the_cap_drops_the_oldest_and_says_so_once` on 2026-09-25. Waiting for
    /// the flag first removes the race rather than widening the wait: once it
    /// is clear, nothing in these tests starts another drain until this flush.
    /// The flag is cleared after `outage_ended` logs, so the drained line alone
    /// does not mean the drainer is gone.
    async fn flush_when_idle(sink: &CloudSink) {
        wait_long("no drain in flight", || {
            !sink.queue.draining.load(Ordering::Acquire)
        })
        .await;
        sink.flush();
    }

    /// `wait_for` with 3 000 polls (30 s), for the cap test's 500 POSTs.
    async fn wait_long(label: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..3_000 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {label}");
    }

    // --- tokenfuse#344: a ship() racing a drain's own pop/post/push-back ----

    /// The root cause of the flake on tokenfuse#344's CI
    /// (`the_cap_drops_the_oldest_and_says_so_once` delivered `r05646`
    /// before `r00026`): `drain()`'s loop calls `pop_front_chunk` before it
    /// knows whether the popped chunk's own `post` will succeed, so
    /// `records` reads empty for the whole `.await` of that POST even though
    /// a chunk is still logically in flight and will be pushed back to the
    /// FRONT on failure. `ship()` reading `is_holding()` alone in that exact
    /// window took the fast path too: an independent, unordered POST that
    /// then raced the drain's own retry to call `push_front_capped` last (a
    /// batch queued LATER, landing at the front, if its own attempt happened
    /// to resolve after the drain's).
    ///
    /// Deterministic, no networking: `draining` is set directly to model the
    /// exact window `drain()`'s own loop holds it for (from the moment it
    /// claims the queue to the moment it releases it, regardless of whether
    /// `records` is momentarily empty inside that span), and this asserts
    /// only what `ship()` decided SYNCHRONOUSLY, before yielding to any
    /// spawned task, so nothing here waits on the network at all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_ship_call_while_a_drain_is_in_progress_appends_rather_than_racing_it() {
        // Holds the log lock: its sink can write the outage line into the
        // process-wide capture another test is counting (a CI flake of
        // `one_transition_line_per_outage`, 2026-09-27).
        let _g = log_lock();
        let sink = CloudSink::new("http://127.0.0.1:1", "k");
        // Nothing queued right now (mirrors the instant right after
        // `pop_front_chunk` empties `records` inside `drain()`'s loop), but a
        // drain IS in progress and will remain responsible for this queue
        // until its own loop finishes.
        assert_eq!(sink.queued(), 0);
        sink.queue.draining.store(true, Ordering::Release);

        sink.ship(vec![record_named("r-queued-behind-the-drain")]);

        assert_eq!(
            sink.queued(),
            1,
            "a ship() call while a drain is in progress must append behind it \
             synchronously, not spawn an independent send that could resolve \
             out of order with the drain's own retry"
        );
    }

    /// The guard's other half: once the drain that was holding the queue
    /// responsible finishes (`draining` back to `false`) and nothing is
    /// queued, a fresh `ship()` still takes the ordinary fast path, exactly
    /// as before this fix. Without this, the fix above could have been
    /// "always queue, never take the fast path", which changes throughput
    /// in the healthy case and would fail
    /// `record_and_flush_return_without_waiting_for_the_control_plane`'s own
    /// assertion that a still-in-flight, not-yet-failed send is not queued.
    ///
    /// One thread, on purpose. On two workers the send `ship()` spawned ran at
    /// once on the other one, port 1 refused it within microseconds, and the
    /// failed batch went back to the front of the queue before the assertion
    /// read `queued()`: the test then read 1 and failed while the code was
    /// right (CI, 2026-12-10). On one thread the spawned send cannot run until
    /// this test yields, and it never yields before both reads, so they see
    /// what `ship()` decided and nothing the network did afterwards.
    #[tokio::test(flavor = "current_thread")]
    async fn a_ship_call_with_no_drain_in_progress_still_takes_the_fast_path() {
        // Holds the log lock: its sink can write the outage line into the
        // process-wide capture another test is counting (a CI flake of
        // `one_transition_line_per_outage`, 2026-09-27).
        let _g = log_lock();
        let sink = CloudSink::new("http://127.0.0.1:1", "k");
        assert!(!sink.queue.draining.load(Ordering::Acquire));
        sink.ship(vec![record_named("r-fast-path")]);
        assert_eq!(
            sink.queued(),
            0,
            "with no drain in progress, ship() must still send directly rather \
             than queuing first"
        );
        assert_eq!(
            sink.queue.in_flight.load(Ordering::SeqCst),
            1,
            "the record is on the fast path, in flight, not lost"
        );
    }

    // --- the retry queue (#294): the tests -----------------------------------
    //
    // Determinism rule for order: cause the outage with ONE batch and wait
    // for `queued() == BATCH` before pushing the batches whose order is
    // asserted; those append in order.

    /// tokenfuse#294's own shape: nothing pushed during an outage may be lost,
    /// and it must arrive in the order it was recorded once the plane answers
    /// again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn records_pushed_during_an_outage_arrive_in_order_after_recovery() {
        let _g = log_lock();
        clear_log();

        let (base, toggle) = toggle_control_plane(Plane::Down).await;
        let sink = CloudSink::new(base.clone(), "k");

        let mut expected = Vec::new();
        for i in 1..=20 {
            let id = format!("b1-{i:02}");
            sink.record(record_named(&id));
            expected.push(id);
        }
        sink.flush();
        wait_for("the first batch to queue", || sink.queued() == 20).await;

        for prefix in ["b2", "b3"] {
            for i in 1..=20 {
                let id = format!("{prefix}-{i:02}");
                sink.record(record_named(&id));
                expected.push(id);
            }
            sink.flush();
        }
        wait_for("all three batches to queue", || sink.queued() == 60).await;
        assert!(
            toggle.bodies.lock().unwrap().is_empty(),
            "nothing must have reached the plane while it is down"
        );
        wait_for("the queued warning to reach the log", || {
            log_text().contains(QUEUED)
        })
        .await;
        assert_eq!(
            lines_of(&log_text(), "WARN", QUEUED, &base).len(),
            1,
            "{}",
            log_text()
        );

        toggle.set(Plane::Up);
        flush_when_idle(&sink).await;
        wait_for("every record to arrive", || {
            toggle.received_run_ids().len() == 60
        })
        .await;
        assert_eq!(toggle.received_run_ids(), expected);

        wait_for("the drained line", || log_text().contains(DRAINED)).await;
        let log = log_text();
        let drained = log.lines().find(|l| l.contains(DRAINED)).unwrap();
        assert!(drained.contains("replayed=60"), "{drained}");
        assert!(drained.contains("dropped=0"), "{drained}");
        assert_eq!(sink.queued(), 0);
        assert!(
            refusals_at(&log, "WARN").is_empty(),
            "nothing was ever refused: {log}"
        );
    }

    /// The transition is said once per outage, not once per failed attempt,
    /// and a later, separate outage is said again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_transition_line_per_outage() {
        let _g = log_lock();
        clear_log();

        let (base, toggle) = toggle_control_plane(Plane::Down).await;
        let sink = CloudSink::new(base.clone(), "k");

        for i in 1..=20 {
            sink.record(record_named(&format!("t1-{i:02}")));
        }
        sink.flush();
        wait_for("the first batch to queue", || sink.queued() == 20).await;
        assert_eq!(lines_of(&log_text(), "WARN", QUEUED, &base).len(), 1);

        // Wait for each attempt to actually finish (the debug line count to
        // grow) before pushing the next: two flushes fired back to back with
        // no yield in between would both see `draining` already held by the
        // first and collapse into a single drain attempt, which is not what
        // "two more flush() each with one fresh record" is testing.
        for (i, want) in [(0, 2usize), (1, 3)] {
            sink.record(record_named(&format!("extra-{i}")));
            sink.flush();
            wait_for(&format!("{want} debug push-failed lines"), || {
                log_text()
                    .lines()
                    .filter(|l| l.contains("DEBUG") && l.contains("cloud telemetry push failed"))
                    .count()
                    == want
            })
            .await;
        }
        assert_eq!(lines_of(&log_text(), "WARN", QUEUED, &base).len(), 1);

        toggle.set(Plane::Up);
        flush_when_idle(&sink).await;
        wait_for("the queue to drain", || log_text().contains(DRAINED)).await;

        toggle.set(Plane::Down);
        sink.record(record_named("after-recovery"));
        flush_when_idle(&sink).await;
        wait_for("a fourth debug push-failed line", || {
            log_text()
                .lines()
                .filter(|l| l.contains("DEBUG") && l.contains("cloud telemetry push failed"))
                .count()
                == 4
        })
        .await;
        assert_eq!(lines_of(&log_text(), "WARN", QUEUED, &base).len(), 2);
    }

    /// A full queue drops the oldest records, and says so once, at the real
    /// cap (10 000), not a scaled-down stand-in.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_cap_drops_the_oldest_and_says_so_once() {
        let _g = log_lock();
        clear_log();

        let (base, toggle) = toggle_control_plane(Plane::Down).await;
        let sink = CloudSink::new(base, "k");

        for i in 1..=20 {
            sink.record(record_named(&format!("r{i:05}")));
        }
        sink.flush();
        wait_for("the first batch to queue", || sink.queued() == 20).await;

        let mut i = 21;
        while i <= 10_025 {
            let end = (i + 19).min(10_025);
            for n in i..=end {
                sink.record(record_named(&format!("r{n:05}")));
            }
            sink.flush();
            i = end + 1;
        }
        wait_long("the queue to settle at the cap", || {
            sink.queued() == QUEUE_CAP
        })
        .await;
        // The 500-odd concurrent drain attempts this loop provoked (each one
        // popping the front chunk, failing, and pushing it back) are still
        // settling in the background; give the last of them time to log
        // before reading what they wrote.
        wait_long("a debug-level drop past the first warning", || {
            !lines_at(&log_text(), "DEBUG", DROPPING).is_empty()
        })
        .await;

        {
            let log = log_text();
            let dropping_warns = lines_at(&log, "WARN", DROPPING);
            assert_eq!(dropping_warns.len(), 1, "one warning for the outage: {log}");
            assert!(dropping_warns[0].contains("cap=10000"), "{log}");
        }

        toggle.up_for(usize::MAX);
        flush_when_idle(&sink).await;
        wait_long("all 10 000 surviving records to arrive", || {
            toggle.received_run_ids().len() == 10_000
        })
        .await;

        let received = toggle.received_run_ids();
        assert_eq!(received.first().unwrap(), "r00026");
        assert_eq!(received.last().unwrap(), "r10025");
        assert!(
            received.windows(2).all(|w| w[0] < w[1]),
            "must arrive strictly in order"
        );

        wait_for("the drained line", || log_text().contains(DRAINED)).await;
        let log = log_text();
        let drained = log.lines().find(|l| l.contains(DRAINED)).unwrap();
        assert!(drained.contains("replayed=10000"), "{drained}");
        assert!(drained.contains("dropped=25"), "{drained}");
    }

    /// The invariant-13 boundary, restated against the restructured sink: a
    /// status answer is a refusal and is never queued.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refusal_is_never_queued() {
        let _g = log_lock();
        clear_log();

        let (base, received) = stub_control_plane(vec![403]).await;
        let sink = CloudSink::new(base, "a-key-without-the-role");
        push_one(&sink, &received, 1).await;
        push_one(&sink, &received, 2).await;

        // The stub's own counter (what `push_one` waits on) advances as soon
        // as the SERVER has the request, which can be a hair before the
        // CLIENT's `send().await` resolves and the `Refused` arm runs; wait
        // for that arm's own observable effect (the log line) before reading
        // what it did to the queue, or this is racy against its own mutant.
        wait_for("the refusal to reach the log", || {
            !refusals_at(&log_text(), "WARN").is_empty()
        })
        .await;
        assert_eq!(sink.queued(), 0);
        let log = log_text();
        assert_eq!(refusals_at(&log, "WARN").len(), 1, "{log}");
        assert!(
            !log.contains(QUEUED),
            "a refusal must never be reported as an outage: {log}"
        );
    }

    /// A push that gets no answer at all is bounded by `PUSH_TIMEOUT` rather
    /// than hanging on the operating system's connect timeout, and once it
    /// times out it is queued exactly like a connection refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_push_that_never_gets_an_answer_is_bounded_and_queued() {
        let _g = log_lock();
        clear_log();

        let (base, toggle) = toggle_control_plane(Plane::Stall).await;
        let sink = CloudSink::with_options(base, "k", Duration::from_millis(200));

        sink.record(record_named("stalled-1"));
        sink.flush();
        wait_for("the timed-out push to queue", || sink.queued() == 1).await;

        wait_for("the queued warning to reach the log", || {
            log_text().contains(QUEUED)
        })
        .await;
        let log = log_text();
        let warn = log
            .lines()
            .find(|l| l.contains("WARN") && l.contains(QUEUED))
            .unwrap_or_else(|| panic!("no QUEUED warning: {log}"));
        assert!(warn.contains("error="), "{warn}");
        assert!(
            warn.to_lowercase().contains("time"),
            "the warning must name a timeout: {warn}"
        );

        toggle.set(Plane::Up);
        flush_when_idle(&sink).await;
        wait_for("the body to arrive", || {
            !toggle.bodies.lock().unwrap().is_empty()
        })
        .await;
        wait_for("the drained line", || log_text().contains(DRAINED)).await;
        let log = log_text();
        let drained = log.lines().find(|l| l.contains(DRAINED)).unwrap();
        assert!(drained.contains("replayed=1"), "{drained}");
    }

    /// A relapse mid-replay keeps what is left, in order, for the next attempt.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_drain_that_fails_midway_keeps_the_rest_in_order() {
        let _g = log_lock();
        clear_log();

        let (base, toggle) = toggle_control_plane(Plane::Down).await;
        let sink = CloudSink::new(base, "k");

        let mut expected = Vec::new();
        for i in 1..=20 {
            let id = format!("a-{i:02}");
            sink.record(record_named(&id));
            expected.push(id);
        }
        sink.flush();
        wait_for("batch A to queue", || sink.queued() == 20).await;

        for prefix in ["b", "c"] {
            for i in 1..=20 {
                let id = format!("{prefix}-{i:02}");
                sink.record(record_named(&id));
                expected.push(id);
            }
            sink.flush();
        }
        wait_for("batches B and C to queue", || sink.queued() == 60).await;

        toggle.up_for(1);
        flush_when_idle(&sink).await;
        wait_for("batch A's ids to arrive", || {
            toggle.received_run_ids().len() == 20
        })
        .await;
        assert_eq!(toggle.received_run_ids(), expected[..20].to_vec());
        wait_for("B and C to be back in the queue", || sink.queued() == 40).await;
        assert!(
            !log_text().contains(DRAINED),
            "the plane went back down before the queue emptied: {}",
            log_text()
        );

        toggle.set(Plane::Up);
        flush_when_idle(&sink).await;
        wait_for("all 60 to arrive in order", || {
            toggle.received_run_ids().len() == 60
        })
        .await;
        assert_eq!(toggle.received_run_ids(), expected);

        wait_for("the drained line", || log_text().contains(DRAINED)).await;
        let log = log_text();
        let drained = log.lines().find(|l| l.contains(DRAINED)).unwrap();
        assert!(drained.contains("replayed=60"), "{drained}");
    }

    /// The guard that the restructure did not put an await on the request
    /// path: `record`/`flush` must return long before a 10 s stall resolves.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn record_and_flush_return_without_waiting_for_the_control_plane() {
        // Holds the log lock: its sink can write the outage line into the
        // process-wide capture another test is counting (a CI flake of
        // `one_transition_line_per_outage`, 2026-09-27).
        let _g = log_lock();
        let (base, _toggle) = toggle_control_plane(Plane::Stall).await;
        let sink = Arc::new(CloudSink::new(base, "k"));

        let s = Arc::clone(&sink);
        let handle = tokio::task::spawn_blocking(move || {
            for i in 0..45 {
                s.record(record_named(&format!("blocking-{i}")));
            }
            s.flush();
            s.flush();
        });

        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("the request path waited for the control plane")
            .unwrap();

        assert_eq!(
            sink.queued(),
            0,
            "the stalled pushes are in flight in the background, not failed yet"
        );
    }

    // --- the startup seed (#293): a stub /v1/units --------------------------

    /// Answers `GET /v1/units` with `status` and `body` verbatim.
    async fn stub_units(status: u16, body: String) -> String {
        use axum::{routing::get, Router};
        let app = Router::new().route(
            "/v1/units",
            get(move || {
                let body = body.clone();
                async move {
                    (
                        axum::http::StatusCode::from_u16(status).unwrap(),
                        [("content-type", "application/json")],
                        body,
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    /// A `/v1/units` that never answers, for the seed's own timeout.
    async fn stall_units() -> String {
        use axum::{routing::get, Router};
        let app = Router::new().route(
            "/v1/units",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                axum::http::StatusCode::OK
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn row(unit: &str, month: &str, month_spent_microusd: i64) -> UnitMonthRow {
        UnitMonthRow {
            unit: unit.to_string(),
            month: month.to_string(),
            month_spent_microusd,
        }
    }

    // --- the startup seed (#293): the tests ----------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_unit_month_is_seeded_from_the_control_plane() {
        let _g = log_lock();
        clear_log();
        let now = now_millis();
        let m = month_key(now);
        let body = format!(
            r#"[{{"unit":"aws","spent_microusd":999999,"calls":7,"month":"{m}","month_spent_microusd":2145,"month_calls":3}},{{"unit":"gcp","month":"{m}","month_spent_microusd":980}},{{"unit":"unassigned","month":"{m}","month_spent_microusd":5}},{{"unit":"old","month":"2001-01","month_spent_microusd":77}}]"#
        );
        let base = stub_units(200, body).await;
        let ledger = UnitLedger::new(HashMap::new());
        let report = seed_unit_ledger(&base, "k", &ledger, now).await.unwrap();
        assert_eq!(
            report.seeded,
            vec![("aws".to_string(), 2145), ("gcp".to_string(), 980)]
        );
        assert_eq!(report.skipped_other_month, 1);
        assert_eq!(report.skipped_unassigned, 1);
        assert_eq!(report.skipped_invalid, 0);
        assert_eq!(ledger.spent("aws", now), Microusd(2_145));
        assert_eq!(ledger.spent("gcp", now), Microusd(980));
        assert_eq!(ledger.spent("old", now), Microusd::ZERO);
        assert_eq!(ledger.spent("unassigned", now), Microusd::ZERO);

        let log = log_text();
        let seeded_lines: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("INFO") && l.contains(SEEDED))
            .collect();
        assert_eq!(seeded_lines.len(), 1, "{log}");
        let line = seeded_lines[0];
        assert!(line.contains(&format!("month={m}")), "{line}");
        assert!(line.contains("units=2"), "{line}");
        assert!(line.contains("aws=2145"), "{line}");
        assert!(line.contains("gcp=980"), "{line}");
        assert!(line.contains("skipped_other_month=1"), "{line}");
        assert!(line.contains("skipped_unassigned=1"), "{line}");
        assert!(!log.contains(NOT_SEEDED), "{log}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_control_plane_that_cannot_be_reached_at_startup_leaves_the_month_at_zero_and_warns_once(
    ) {
        let _g = log_lock();
        clear_log();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let now = now_millis();
        let ledger = UnitLedger::new(HashMap::new());
        let result = seed_unit_ledger(&format!("http://{addr}"), "k", &ledger, now).await;
        assert!(matches!(result, Err(SeedError::Transport(_))), "{result:?}");
        assert_eq!(ledger.spent("aws", now), Microusd::ZERO);
        let log = log_text();
        let warns: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("WARN") && l.contains(NOT_SEEDED))
            .collect();
        assert_eq!(warns.len(), 1, "{log}");
        assert!(warns[0].contains("could not be reached"), "{}", warns[0]);
        assert!(!log.contains(SEEDED), "{log}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_control_plane_that_does_not_answer_in_time_leaves_the_month_at_zero() {
        let _g = log_lock();
        clear_log();
        let base = stall_units().await;
        let now = now_millis();
        let ledger = UnitLedger::new(HashMap::new());
        let result =
            seed_unit_ledger_within(&base, "k", &ledger, now, Duration::from_millis(200)).await;
        assert!(matches!(result, Err(SeedError::TimedOut(_))), "{result:?}");
        let log = log_text();
        assert!(log.contains("no answer within"), "{log}");
        assert_eq!(ledger.spent("aws", now), Microusd::ZERO);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_control_plane_that_refuses_the_seed_is_one_warning_naming_the_status() {
        let now = now_millis();
        for status in [403u16, 404] {
            let _g = log_lock();
            clear_log();
            let base = stub_units(status, "{}".to_string()).await;
            let ledger = UnitLedger::new(HashMap::new());
            let result = seed_unit_ledger(&base, "k", &ledger, now).await;
            assert!(
                matches!(result, Err(SeedError::Status(s)) if s == status),
                "{result:?}"
            );
            let log = log_text();
            assert!(log.contains(&format!("status {status}")), "{log}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_units_body_that_is_not_json_seeds_nothing() {
        let now = now_millis();
        for body in ["not json", r#"{"units":[]}"#] {
            let _g = log_lock();
            clear_log();
            let base = stub_units(200, body.to_string()).await;
            let ledger = UnitLedger::new(HashMap::new());
            let result = seed_unit_ledger(&base, "k", &ledger, now).await;
            assert!(
                matches!(result, Err(SeedError::Malformed(_))),
                "{body}: {result:?}"
            );
            let log = log_text();
            assert!(log.contains("malformed body"), "{log}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_row_without_a_month_is_skipped_and_counted() {
        let _g = log_lock();
        clear_log();
        let now = now_millis();
        let body = r#"[{"unit":"aws","spent_microusd":2145,"calls":7},{"unit":"gcp","spent_microusd":980,"calls":2}]"#;
        let base = stub_units(200, body.to_string()).await;
        let ledger = UnitLedger::new(HashMap::new());
        let report = seed_unit_ledger(&base, "k", &ledger, now).await.unwrap();
        assert!(report.seeded.is_empty(), "{report:?}");
        assert_eq!(report.skipped_other_month, 2);
        assert_eq!(ledger.spent("aws", now), Microusd::ZERO);
        let log = log_text();
        assert!(log.contains("units=0"), "{log}");
        assert!(log.contains("skipped_other_month=2"), "{log}");
    }

    #[test]
    fn the_unassigned_bucket_is_never_seeded() {
        let now = now_millis();
        let m = month_key(now);
        let ledger = UnitLedger::new(HashMap::new());
        let report = apply_unit_months(vec![row("unassigned", &m, 5_000_000)], &ledger, now);
        assert_eq!(report.skipped_unassigned, 1);
        assert!(report.seeded.is_empty());
        assert_eq!(ledger.spent("unassigned", now), Microusd::ZERO);
    }

    #[test]
    fn a_negative_month_figure_is_refused_as_hostile() {
        let now = now_millis();
        let m = month_key(now);
        let ledger = UnitLedger::new(HashMap::new());
        let report = apply_unit_months(
            vec![row("aws", &m, -5), row("", &m, 1), row("  ", &m, 1)],
            &ledger,
            now,
        );
        assert_eq!(report.skipped_invalid, 3);
        assert!(report.seeded.is_empty());
        assert_eq!(ledger.spent("aws", now), Microusd::ZERO);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_oversized_units_body_is_refused_before_it_is_parsed() {
        let _g = log_lock();
        clear_log();
        let now = now_millis();
        let body = " ".repeat(SEED_MAX_BODY_BYTES + 1);
        let base = stub_units(200, body).await;
        let ledger = UnitLedger::new(HashMap::new());
        let result = seed_unit_ledger(&base, "k", &ledger, now).await;
        assert!(
            matches!(result, Err(SeedError::BodyTooLarge(n)) if n == SEED_MAX_BODY_BYTES),
            "{result:?}"
        );
        let log = log_text();
        assert!(
            log.contains(&format!("body over {SEED_MAX_BODY_BYTES} bytes")),
            "{log}"
        );
    }

    /// A body the control plane never wrote: raw garbage, and a JSON array
    /// whose fields take a random shape (absent, string, integer, float,
    /// negative integer, object, array). The seed must never panic and must
    /// never seed a blank unit, the literal `unassigned`, or a negative
    /// figure, whatever it accepts.
    #[test]
    fn hostile_units_bodies_never_panic_and_never_seed() {
        let now = now_millis();
        let month = month_key(now);
        for i in 0..200u64 {
            let mut x = i;
            let mut next = || {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                x
            };

            // (a) random bytes of random length 0..512.
            let len_a = (next() % 512) as usize;
            let bytes_a: Vec<u8> = (0..len_a).map(|_| (next() % 256) as u8).collect();
            let ledger_a = UnitLedger::new(HashMap::new());
            if let Ok(rows) = parse_unit_months(&bytes_a) {
                let report = apply_unit_months(rows, &ledger_a, now);
                for (u, s) in &report.seeded {
                    assert!(!u.trim().is_empty(), "seed {i}a: blank unit seeded");
                    assert_ne!(u, "unassigned", "seed {i}a: unassigned seeded");
                    assert!(*s >= 0, "seed {i}a: negative seeded");
                    assert_eq!(ledger_a.spent(u, now), Microusd(*s), "seed {i}a");
                }
            }

            // (b) a JSON array of 1..8 objects with hostile field shapes.
            let n_objs = 1 + (next() % 7);
            let mut objs = Vec::new();
            for _ in 0..n_objs {
                let shape = |v: u64, current_month: &str| -> (bool, String) {
                    match v % 7 {
                        0 => (false, String::new()),
                        1 => (true, format!("{current_month:?}")),
                        2 => (true, "5".to_string()),
                        3 => (true, "5.5".to_string()),
                        4 => (true, "-5".to_string()),
                        5 => (true, "{}".to_string()),
                        _ => (true, "[]".to_string()),
                    }
                };
                let (has_unit, unit_json) = shape(next(), "aws");
                let (has_month, month_json) = shape(next(), &month);
                let (has_spend, spend_json) = shape(next(), "5");
                let mut fields = Vec::new();
                if has_unit {
                    fields.push(format!("\"unit\":{unit_json}"));
                }
                if has_month {
                    fields.push(format!("\"month\":{month_json}"));
                }
                if has_spend {
                    fields.push(format!("\"month_spent_microusd\":{spend_json}"));
                }
                objs.push(format!("{{{}}}", fields.join(",")));
            }
            let body_b = format!("[{}]", objs.join(","));
            let ledger_b = UnitLedger::new(HashMap::new());
            if let Ok(rows) = parse_unit_months(body_b.as_bytes()) {
                let report = apply_unit_months(rows, &ledger_b, now);
                for (u, s) in &report.seeded {
                    assert!(
                        !u.trim().is_empty(),
                        "seed {i}b: blank unit seeded: {body_b}"
                    );
                    assert_ne!(u, "unassigned", "seed {i}b: unassigned seeded: {body_b}");
                    assert!(*s >= 0, "seed {i}b: negative seeded: {body_b}");
                    assert_eq!(ledger_b.spent(u, now), Microusd(*s), "seed {i}b: {body_b}");
                }
            }
        }
    }

    // --- invariant 70: the run-spend seed, a stub /v1/runs -------------------

    /// Answers `GET /v1/runs` (any query string) with `status` and `body`
    /// verbatim, the run-seed twin of `stub_units`.
    async fn stub_runs(status: u16, body: String) -> String {
        use axum::{routing::get, Router};
        let app = Router::new().route(
            "/v1/runs",
            get(move || {
                let body = body.clone();
                async move {
                    (
                        axum::http::StatusCode::from_u16(status).unwrap(),
                        [("content-type", "application/json")],
                        body,
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    /// Invariant 75: a control plane serving BOTH run-seed routes, each with
    /// its own status and body, counting how often `/v1/runs` was asked, so a
    /// test can prove the org-wide list was never consulted.
    async fn stub_both(
        site: (u16, &'static str),
        org: (u16, &'static str),
    ) -> (String, Arc<AtomicUsize>) {
        use axum::{routing::get, Router};
        let runs_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&runs_hits);
        let reply = |(status, body): (u16, &'static str)| {
            (
                axum::http::StatusCode::from_u16(status).unwrap(),
                [("content-type", "application/json")],
                body,
            )
        };
        let app = Router::new()
            .route("/v1/run-spend", get(move || async move { reply(site) }))
            .route(
                "/v1/runs",
                get(move || {
                    hits.fetch_add(1, Ordering::SeqCst);
                    async move { reply(org) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), runs_hits)
    }

    /// The 2026-10-05 defect: behind the hub entry `/v1/runs` is 404, and
    /// the site's own route carries the run's Cloud-known spend.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_site_gateway_seeds_from_its_sites_route_when_the_org_list_is_closed() {
        let _g = log_lock();
        clear_log();
        let (base, runs_hits) = stub_both(
            (
                200,
                r#"[{"run_id":"mig-flint","spent_microusd":2566,"killed":false}]"#,
            ),
            (404, "{}"),
        )
        .await;
        let state = test_state();
        let report = seed_run_ledger(&base, "k", &state, now_millis())
            .await
            .unwrap();
        assert_eq!(report.seeded, vec![("mig-flint".to_string(), 2566)]);
        assert_eq!(state.take_run_seed("mig-flint"), Some(Microusd(2566)));
        assert_eq!(runs_hits.load(Ordering::SeqCst), 0);
        let log = log_text();
        let line = log
            .lines()
            .find(|l| l.contains("seeded pending run spend"))
            .unwrap_or_else(|| panic!("{log}"));
        assert!(line.contains("/v1/run-spend?since_millis="), "{line}");
    }

    /// An in-cluster gateway's key is bound to no site (403), and a Cloud
    /// older than invariant 75 has no such route (404): both fall back to
    /// `/v1/runs`, which that key already reads today.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_or_absent_site_route_falls_back_to_the_org_list() {
        for status in [403u16, 404] {
            let _g = log_lock();
            clear_log();
            let (base, runs_hits) = stub_both(
                (status, "{}"),
                (200, r#"[{"run_id":"r-in","spent_microusd":700}]"#),
            )
            .await;
            let state = test_state();
            let report = seed_run_ledger(&base, "k", &state, now_millis())
                .await
                .unwrap();
            assert_eq!(report.seeded, vec![("r-in".to_string(), 700)], "{status}");
            assert_eq!(runs_hits.load(Ordering::SeqCst), 1);
            let log = log_text();
            let line = log
                .lines()
                .find(|l| l.contains("seeded pending run spend"))
                .unwrap_or_else(|| panic!("{log}"));
            assert!(line.contains("/v1/runs?since_millis="), "{line}");
        }
    }

    /// A site with no runs yet is an answer, not a refusal: it must never
    /// send the gateway to the org-wide list, which would hand a site-bound
    /// key in-cluster every other site's runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_empty_site_answer_never_falls_back_to_the_org_list() {
        let _g = log_lock();
        clear_log();
        let (base, runs_hits) = stub_both(
            (200, "[]"),
            (200, r#"[{"run_id":"someone-elses","spent_microusd":9}]"#),
        )
        .await;
        let state = test_state();
        let report = seed_run_ledger(&base, "k", &state, now_millis())
            .await
            .unwrap();
        assert!(report.seeded.is_empty(), "{report:?}");
        assert_eq!(state.take_run_seed("someone-elses"), None);
        assert_eq!(runs_hits.load(Ordering::SeqCst), 0);
    }

    /// A key the Cloud does not know (401) or a Cloud failing (5xx) on the
    /// site route is not a reason to try another route with the same key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_403_or_404_on_the_site_route_falls_back() {
        for status in [401u16, 500, 502] {
            let _g = log_lock();
            clear_log();
            let (base, runs_hits) = stub_both(
                (status, "{}"),
                (200, r#"[{"run_id":"r-in","spent_microusd":700}]"#),
            )
            .await;
            let state = test_state();
            let result = seed_run_ledger(&base, "k", &state, now_millis()).await;
            assert!(
                matches!(result, Err(SeedError::Status(s)) if s == status),
                "{status}: {result:?}"
            );
            assert_eq!(state.take_run_seed("r-in"), None);
            assert_eq!(runs_hits.load(Ordering::SeqCst), 0);
        }
    }

    /// A `/v1/runs` that never answers, for the seed's own timeout.
    async fn stall_runs() -> String {
        use axum::{routing::get, Router};
        let app = Router::new().route(
            "/v1/runs",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                axum::http::StatusCode::OK
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    fn run_row(run_id: &str, spent_microusd: i64, killed: bool) -> RunSpendRow {
        RunSpendRow {
            run_id: run_id.to_string(),
            spent_microusd,
            killed,
        }
    }

    /// A no-op provider: none of the run-seed tests below dispatch a call, so
    /// this stub only needs to exist to satisfy `AppState::new`'s type.
    struct NeverCalledProvider;
    #[async_trait::async_trait]
    impl crate::provider::Provider for NeverCalledProvider {
        async fn send(
            &self,
            _headers: axum::http::HeaderMap,
            _body: bytes::Bytes,
        ) -> Result<crate::provider::ProviderResponse, crate::provider::ProviderError> {
            panic!("run-seed tests never dispatch a call")
        }
    }

    fn test_state() -> AppState {
        AppState::new(
            Arc::new(tokenfuse_core::Ledger::new()),
            Arc::new(tokenfuse_core::PriceBook::new()),
            Arc::new(tokenfuse_core::Policy::default()),
            Arc::new(NeverCalledProvider),
            "test-policy",
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pending_run_spend_is_seeded_from_the_control_plane() {
        let _g = log_lock();
        clear_log();
        let now = now_millis();
        let body = r#"[{"run_id":"r-aws","spent_microusd":54700,"killed":false},{"run_id":"r-gcp","spent_microusd":980},{"run_id":"r-dead","spent_microusd":5,"killed":true}]"#;
        let base = stub_runs(200, body.to_string()).await;
        let state = test_state();
        let report = seed_run_ledger(&base, "k", &state, now).await.unwrap();

        assert_eq!(
            report.seeded,
            vec![("r-aws".to_string(), 54700), ("r-gcp".to_string(), 980)]
        );
        assert_eq!(report.skipped_killed, 1);
        assert_eq!(report.skipped_invalid, 0);

        assert_eq!(state.take_run_seed("r-aws"), Some(Microusd(54700)));
        assert_eq!(state.take_run_seed("r-gcp"), Some(Microusd(980)));
        assert_eq!(state.take_run_seed("r-dead"), None);
        // Taken once already: gone now, exactly the "applies at most once"
        // contract `take_run_seed` exists for.
        assert_eq!(state.take_run_seed("r-aws"), None);

        let log = log_text();
        let seeded_lines: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("INFO") && l.contains("seeded pending run spend"))
            .collect();
        assert_eq!(seeded_lines.len(), 1, "{log}");
        assert!(seeded_lines[0].contains("runs=2"), "{}", seeded_lines[0]);
        assert!(
            seeded_lines[0].contains("r-aws=54700"),
            "{}",
            seeded_lines[0]
        );
        assert!(
            seeded_lines[0].contains("skipped_killed=1"),
            "{}",
            seeded_lines[0]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_control_plane_that_cannot_be_reached_seeds_no_runs_and_warns_once() {
        let _g = log_lock();
        clear_log();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let now = now_millis();
        let state = test_state();
        let result = seed_run_ledger(&format!("http://{addr}"), "k", &state, now).await;
        assert!(matches!(result, Err(SeedError::Transport(_))), "{result:?}");
        assert_eq!(state.take_run_seed("anything"), None);
        let log = log_text();
        let warns: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("pending run spend could not be seeded"))
            .collect();
        assert_eq!(warns.len(), 1, "{log}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_run_seed_that_does_not_answer_in_time_seeds_nothing() {
        let _g = log_lock();
        clear_log();
        let base = stall_runs().await;
        let now = now_millis();
        let state = test_state();
        let result =
            seed_run_ledger_within(&base, "k", &state, now, Duration::from_millis(200)).await;
        assert!(matches!(result, Err(SeedError::TimedOut(_))), "{result:?}");
        assert_eq!(state.take_run_seed("anything"), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_run_seed_that_the_control_plane_refuses_seeds_nothing() {
        let now = now_millis();
        for status in [403u16, 404] {
            let _g = log_lock();
            clear_log();
            let base = stub_runs(status, "{}".to_string()).await;
            let state = test_state();
            let result = seed_run_ledger(&base, "k", &state, now).await;
            assert!(
                matches!(result, Err(SeedError::Status(s)) if s == status),
                "{result:?}"
            );
            assert_eq!(state.take_run_seed("anything"), None);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_runs_body_that_is_not_json_seeds_nothing() {
        let now = now_millis();
        for body in ["not json", r#"{"runs":[]}"#] {
            let _g = log_lock();
            clear_log();
            let base = stub_runs(200, body.to_string()).await;
            let state = test_state();
            let result = seed_run_ledger(&base, "k", &state, now).await;
            assert!(
                matches!(result, Err(SeedError::Malformed(_))),
                "{body}: {result:?}"
            );
            assert_eq!(state.take_run_seed("anything"), None);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_run_with_no_cloud_row_is_never_seeded() {
        let now = now_millis();
        let base = stub_runs(
            200,
            r#"[{"run_id":"r-aws","spent_microusd":1}]"#.to_string(),
        )
        .await;
        let state = test_state();
        seed_run_ledger(&base, "k", &state, now).await.unwrap();
        assert_eq!(state.take_run_seed("r-never-called"), None);
    }

    #[test]
    fn a_negative_or_blank_run_id_is_refused_as_hostile() {
        let (pending, report) = apply_run_spend(vec![
            run_row("r-aws", -5, false),
            run_row("", 1, false),
            run_row("  ", 1, false),
        ]);
        assert_eq!(report.skipped_invalid, 3);
        assert!(pending.is_empty());
    }

    #[test]
    fn a_killed_run_is_never_seeded() {
        let (pending, report) = apply_run_spend(vec![run_row("r-dead", 500, true)]);
        assert_eq!(report.skipped_killed, 1);
        assert!(pending.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_oversized_runs_body_is_refused_before_it_is_parsed() {
        let _g = log_lock();
        clear_log();
        let now = now_millis();
        let body = " ".repeat(RUN_SEED_MAX_BODY_BYTES + 1);
        let base = stub_runs(200, body).await;
        let state = test_state();
        let result = seed_run_ledger(&base, "k", &state, now).await;
        assert!(
            matches!(result, Err(SeedError::BodyTooLarge(n)) if n == RUN_SEED_MAX_BODY_BYTES),
            "{result:?}"
        );
    }

    /// A body the control plane never wrote. Same discipline as
    /// `hostile_units_bodies_never_panic_and_never_seed`: the seed must
    /// never panic and must never stage a blank run_id or a negative figure.
    #[test]
    fn hostile_runs_bodies_never_panic_and_never_seed() {
        for i in 0..200u64 {
            let mut x = i;
            let mut next = || {
                x = x
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                x
            };
            let len = (next() % 512) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| (next() % 256) as u8).collect();
            if let Ok(rows) = parse_run_spend(&bytes) {
                let (pending, _report) = apply_run_spend(rows);
                for (run, amount) in &pending {
                    assert!(!run.trim().is_empty(), "seed {i}: blank run_id staged");
                    assert!(amount.0 >= 0, "seed {i}: negative amount staged");
                }
            }
        }
    }

    // --- the tests ---------------------------------------------------------

    /// The fault this fix is about. `reqwest` returns `Ok(Response)` for a 403
    /// exactly as it does for a 200, so the old `if let Err(e) = send().await`
    /// arm never ran on a refusal: a control plane rejecting every batch looked,
    /// from inside the gateway and from the operator's log, identical to one
    /// accepting them, while the org's spend silently never arrived.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_push_is_visible_to_the_operator() {
        let _g = log_lock();
        clear_log();

        let (base, received) = stub_control_plane(vec![403]).await;
        let sink = CloudSink::new(base, "a-key-without-the-role");
        push_one(&sink, &received, 1).await;

        wait_for("the refusal to reach the log", || {
            !refusals_at(&log_text(), "WARN").is_empty()
        })
        .await;

        let log = log_text();
        let warnings = refusals_at(&log, "WARN");
        assert_eq!(warnings.len(), 1, "one refusal, one warning:\n{log}");
        // The recorded field, not a bare "403": the message text names 401 and
        // 403 as the auth cases, so a substring match on the number alone would
        // hold even if the status were reported wrong.
        assert!(
            warnings[0].contains("status=403"),
            "the warning has to name the status the control plane gave, or it \
             cannot be acted on:\n{log}"
        );
    }

    /// The other half of the same decision, and the reason the level could be
    /// raised at all. A wrong key does not refuse one batch, it refuses every
    /// batch for as long as the gateway runs, so a warning per push would turn
    /// one configuration fault into per-batch log spam on the busiest
    /// deployments. Telemetry here is best-effort by design; it must not be
    /// able to shout down the log it shares with enforcement decisions.
    ///
    /// The repeats stay reported at debug rather than dropped: the count still
    /// matters to whoever is already looking.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_control_plane_that_refuses_every_batch_is_reported_once() {
        let _g = log_lock();
        clear_log();

        let (base, received) = stub_control_plane(vec![403]).await;
        let sink = CloudSink::new(base, "a-key-without-the-role");
        for n in 1..=3 {
            push_one(&sink, &received, n).await;
        }

        wait_for("all three refusals to be classified", || {
            refusals_at(&log_text(), "WARN").len() + refusals_at(&log_text(), "DEBUG").len() == 3
        })
        .await;

        let log = log_text();
        assert_eq!(
            refusals_at(&log, "WARN").len(),
            1,
            "three refused batches, one warning:\n{log}"
        );
        assert_eq!(
            refusals_at(&log, "DEBUG").len(),
            2,
            "the repeats stay visible at debug, they are not dropped:\n{log}"
        );
    }

    /// What keeps the suppression honest: it is per status, not per process.
    /// A key that starts failing differently, say a 403 that becomes a 500 when
    /// the control plane itself breaks, is new information and says so. This
    /// one passes before the gate exists as well as after; it is here so that
    /// tightening the gate to "warn once, ever" cannot pass unnoticed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_second_distinct_status_is_reported_again() {
        let _g = log_lock();
        clear_log();

        let (base, received) = stub_control_plane(vec![403, 500]).await;
        let sink = CloudSink::new(base, "a-key-without-the-role");
        push_one(&sink, &received, 1).await;
        wait_for("the first refusal to reach the log", || {
            !refusals_at(&log_text(), "WARN").is_empty()
        })
        .await;
        push_one(&sink, &received, 2).await;
        wait_for("the second refusal to reach the log", || {
            refusals_at(&log_text(), "WARN").len() == 2
        })
        .await;

        let log = log_text();
        let warnings = refusals_at(&log, "WARN");
        assert_eq!(
            warnings.len(),
            2,
            "two distinct statuses, two warnings:\n{log}"
        );
        assert!(warnings[0].contains("status=403"), "{log}");
        assert!(warnings[1].contains("status=500"), "{log}");
    }

    /// The success path stays silent, at every level. It runs several times a
    /// second on a busy gateway, and a line per accepted batch would cost more
    /// than the fault this whole change exists to surface.
    ///
    /// The refusal that follows is what stops this passing vacuously: it proves
    /// the reporting path is alive in this test, so the silence about the 200 is
    /// the code's decision and not a broken capture.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_accepted_batch_is_never_reported() {
        let _g = log_lock();
        clear_log();

        let (base, received) = stub_control_plane(vec![200, 403]).await;
        let sink = CloudSink::new(base, "a-key-that-works");
        push_one(&sink, &received, 1).await;
        push_one(&sink, &received, 2).await;

        wait_for("the refusal to reach the log", || {
            !refusals_at(&log_text(), "WARN").is_empty()
        })
        .await;

        let log = log_text();
        let warnings = refusals_at(&log, "WARN");
        assert_eq!(
            warnings.len(),
            1,
            "only the refused batch is reported:\n{log}"
        );
        assert!(
            warnings[0].contains("status=403"),
            "and it is the refused batch, not the accepted one:\n{log}"
        );
        assert!(
            refusals_at(&log, "DEBUG").is_empty(),
            "an accepted batch is not reported at debug either:\n{log}"
        );
    }

    /// The boundary this fix deliberately did not cross, and this test is what
    /// holds it. A control plane that cannot be REACHED is a different fault
    /// from one that refuses: it is usually transient, it was already logged
    /// per attempt before this change, and it recovers without anybody editing
    /// configuration. It stays at debug.
    ///
    /// This one passes before the fix as well as after. It is here so that a
    /// later "make every failed push a warning" cannot pass unnoticed, which is
    /// the shape of change that turns best-effort telemetry into log spam.
    ///
    /// Since invariant 53 the first unreachable push of an outage writes the
    /// queue's own warning, which is not a refusal and is not counted here;
    /// the attempts themselves still log at debug, which is what this waits on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_control_plane_that_cannot_be_reached_is_not_a_refusal() {
        let _g = log_lock();
        clear_log();

        // A port with nothing behind it: bind one, learn its number, drop it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let sink = CloudSink::new(format!("http://{addr}"), "a-key-that-works");
        sink.record(one_record());
        sink.flush();

        wait_for("the unreachable push to be logged", || {
            log_text().contains("cloud telemetry push failed")
        })
        .await;

        let log = log_text();
        assert!(
            refusals_at(&log, "WARN").is_empty(),
            "nothing refused this push, so nothing may be reported as refused:\n{log}"
        );
    }

    // --- the heartbeat interval parser (invariant 66) -----------------------

    #[test]
    fn cloud_heartbeat_default_when_unset_or_empty() {
        assert_eq!(cloud_heartbeat_seconds_from(None), 30);
        assert_eq!(cloud_heartbeat_seconds_from(Some("")), 30);
        assert_eq!(cloud_heartbeat_seconds_from(Some("  ")), 30);
    }

    #[test]
    fn cloud_heartbeat_zero_is_off() {
        assert_eq!(cloud_heartbeat_seconds_from(Some("0")), 0);
    }

    #[test]
    fn cloud_heartbeat_junk_is_the_default() {
        for junk in ["off", "thirty", "-1", "3.5", "1e3", "  nope  "] {
            assert_eq!(cloud_heartbeat_seconds_from(Some(junk)), 30, "{junk}");
        }
    }

    #[test]
    fn cloud_heartbeat_small_positive_values_clamp_to_the_minimum() {
        for small in ["1", "2", "3", "4"] {
            assert_eq!(cloud_heartbeat_seconds_from(Some(small)), 5, "{small}");
        }
    }

    #[test]
    fn cloud_heartbeat_thirty_is_thirty() {
        assert_eq!(cloud_heartbeat_seconds_from(Some("30")), 30);
        assert_eq!(cloud_heartbeat_seconds_from(Some("60")), 60);
        assert_eq!(cloud_heartbeat_seconds_from(Some("5")), 5);
    }

    // --- the heartbeat itself (invariant 66): the tests ---------------------
    //
    // A heartbeat's own push must never be mistaken for a real record, so
    // every test here reads the STUB's own received bodies rather than a
    // counter this code adds for its own benefit - the same discipline the
    // refusal tests above hold for the log.

    /// A gateway with nothing to push still says it is alive: with a short
    /// heartbeat interval and no traffic at all, the stub sees a push whose
    /// `records` array is empty.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_idle_gateway_sends_a_heartbeat() {
        let _g = log_lock();
        clear_log();

        let (base, toggle) = toggle_control_plane(Plane::Up).await;
        let sink = Arc::new(CloudSink::with_options(
            base,
            "k",
            Duration::from_millis(200),
        ));
        sink.spawn_heartbeat(Duration::from_millis(30));

        wait_for("an idle heartbeat to reach the stub", || {
            !toggle.bodies.lock().unwrap().is_empty()
        })
        .await;

        assert!(
            toggle.received_run_ids().is_empty(),
            "an idle gateway pushed nothing but heartbeats, which carry no records"
        );
        let bodies = toggle.bodies.lock().unwrap();
        let batch: ReceivedBatch =
            serde_json::from_slice(&bodies[0]).expect("a heartbeat body is valid JSON");
        assert!(
            batch.records.is_empty(),
            "a heartbeat POSTs {{\"records\": []}}, not a record of its own"
        );
    }

    /// Real records flowing more often than the heartbeat interval reset the
    /// clock every time, so under traffic no heartbeat is ever sent: none of
    /// the pushes the stub receives is an empty one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_gateway_with_traffic_sends_no_heartbeat() {
        let _g = log_lock();
        clear_log();

        let (base, toggle) = toggle_control_plane(Plane::Up).await;
        let sink = Arc::new(CloudSink::with_options(
            base,
            "k",
            Duration::from_millis(200),
        ));
        sink.spawn_heartbeat(Duration::from_millis(200));

        for i in 0..12 {
            sink.record(record_named(&format!("traffic-{i:02}")));
            sink.flush();
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        wait_for("every record to arrive", || {
            toggle.received_run_ids().len() == 12
        })
        .await;

        let bodies = toggle.bodies.lock().unwrap();
        for body in bodies.iter() {
            let batch: ReceivedBatch = serde_json::from_slice(body).expect("valid JSON");
            assert!(
                !batch.records.is_empty(),
                "traffic arriving faster than the heartbeat interval must never let an \
                 empty push through"
            );
        }
    }

    /// A heartbeat that fails never enters the retry queue: it is simply
    /// lost, because queueing it would let a replay after an outage make a
    /// silent site look alive in the past. Several heartbeat intervals pass
    /// while the plane is unreachable, and the queue stays empty throughout;
    /// once the plane comes back, every push it then receives is a fresh
    /// heartbeat, never one "recovered" from a queue that was never used.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_heartbeat_is_never_queued() {
        let _g = log_lock();
        clear_log();

        let (base, toggle) = toggle_control_plane(Plane::Down).await;
        let sink = Arc::new(CloudSink::with_options(
            base,
            "k",
            Duration::from_millis(200),
        ));
        sink.spawn_heartbeat(Duration::from_millis(30));

        // A few failed heartbeat ticks, well past the interval.
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert_eq!(
            sink.queued(),
            0,
            "a heartbeat must never enter the retry queue, failed or not"
        );

        toggle.set(Plane::Up);
        wait_for("the plane to answer a heartbeat after recovery", || {
            !toggle.bodies.lock().unwrap().is_empty()
        })
        .await;

        assert_eq!(
            sink.queued(),
            0,
            "nothing was ever queued, so recovery must not create anything to replay"
        );
        assert!(
            toggle.received_run_ids().is_empty(),
            "a lost heartbeat must never come back as a replayed record"
        );
    }

    /// The drain itself proves liveness: while the retry queue is holding
    /// anything, a heartbeat tick must not race it by pushing a second,
    /// redundant answer to "is this site alive". Exercised directly against
    /// `maybe_heartbeat` (bypassing the tick loop) so the assertion needs no
    /// timing race: the clock is forced stale enough that a heartbeat would
    /// otherwise fire, and something is queued as an outage would leave it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_heartbeat_while_the_queue_drains() {
        let _g = log_lock();
        clear_log();

        let (base, toggle) = toggle_control_plane(Plane::Up).await;
        let sink = CloudSink::with_options(base, "k", Duration::from_millis(200));
        // Force the shared clock stale enough that a heartbeat would
        // otherwise fire on the next check.
        sink.push
            .last_reached_millis
            .store(-1_000_000, Ordering::SeqCst);
        // Simulate an outage: something is queued and waiting to be drained.
        sink.queue.push_back_capped(vec![record_named("queued-1")]);

        sink.maybe_heartbeat(Duration::from_millis(10)).await;

        assert!(
            toggle.bodies.lock().unwrap().is_empty(),
            "the drain itself proves liveness; a heartbeat must not race it"
        );
    }

    /// An idle gateway heartbeats once per interval, not once per two. The
    /// heartbeat's own answer resets the shared clock a few milliseconds
    /// AFTER the moment it was due, so a fixed ticker that asks "has a whole
    /// interval passed?" finds it has not, skips, and only fires on the tick
    /// after: the real period doubles. Measured live on 2026-09-27 before this
    /// test existed: a 30 s default pushed every ~63 s. Over 5.5 intervals of
    /// idling, at least 4 heartbeats must arrive (5 is the ideal; the doubled
    /// period gives 2 or 3).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_idle_gateway_heartbeats_once_per_interval() {
        let _g = log_lock();
        clear_log();

        let (base, toggle) = toggle_control_plane(Plane::Up).await;
        let sink = Arc::new(CloudSink::with_options(
            base,
            "k",
            Duration::from_millis(200),
        ));
        sink.spawn_heartbeat(Duration::from_millis(200));

        tokio::time::sleep(Duration::from_millis(1100)).await;

        let beats = toggle.bodies.lock().unwrap().len();
        assert!(
            beats >= 4,
            "an idle gateway must heartbeat every interval: {beats} heartbeats in 5.5 intervals"
        );
    }

    /// `TOKENFUSE_CLOUD_HEARTBEAT_SECONDS=0` (or the parser's `0`) turns
    /// heartbeats off outright: `spawn_heartbeat` with a zero interval spawns
    /// no task at all, so nothing is ever pushed even after several would-be
    /// intervals pass.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn heartbeats_off_when_zero() {
        let _g = log_lock();
        clear_log();

        let (base, toggle) = toggle_control_plane(Plane::Up).await;
        let sink = Arc::new(CloudSink::with_options(
            base,
            "k",
            Duration::from_millis(200),
        ));
        sink.spawn_heartbeat(Duration::from_secs(0));

        tokio::time::sleep(Duration::from_millis(150)).await;

        assert!(
            toggle.bodies.lock().unwrap().is_empty(),
            "an interval of zero must mean off, not a very fast heartbeat"
        );
    }

    // --- invariant 103: the seed a gateway reads before it admits money ------

    /// A control plane answering every part of the seed: run `r-over` spent
    /// 456, run `r-capped` has a Cloud budget of 1000, run `r-killed` is
    /// killed (answered with `kills_status`), unit `ops` spent 2145 this
    /// month, and `/v1/unit-budgets` is a 404 (a plane that holds none).
    async fn serve_seed_plane(listener: tokio::net::TcpListener, kills_status: u16) {
        use axum::{http::StatusCode, routing::get, Json, Router};
        let month = month_key(now_millis());
        let app = Router::new()
            .route(
                "/v1/run-spend",
                get(|| async { Json(serde_json::json!([{"run_id": "r-over", "spent_microusd": 456}])) }),
            )
            .route(
                "/v1/budgets",
                get(|| async { Json(serde_json::json!({"r-capped": 1000})) }),
            )
            .route(
                "/v1/kills",
                get(move || async move {
                    (
                        StatusCode::from_u16(kills_status).unwrap(),
                        Json(serde_json::json!(["r-killed"])),
                    )
                }),
            )
            .route(
                "/v1/units",
                get(move || {
                    let month = month.clone();
                    async move {
                        Json(serde_json::json!([{"unit": "ops", "month": month, "month_spent_microusd": 2145}]))
                    }
                }),
            )
            .route("/v1/unit-budgets", get(|| async { StatusCode::NOT_FOUND }));
        let _ = axum::serve(listener, app).await;
    }

    async fn seed_plane(kills_status: u16) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve_seed_plane(listener, kills_status));
        format!("http://{addr}")
    }

    #[test]
    fn seed_parts_name_what_is_missing() {
        let all = SeedParts::new(true);
        assert!(!all.complete());
        assert_eq!(
            all.missing(),
            vec![
                "run spend",
                "/v1/budgets",
                "/v1/kills",
                "/v1/units",
                "/v1/unit-budgets"
            ]
        );
        let no_units = SeedParts::new(false);
        assert_eq!(
            no_units.missing(),
            vec!["run spend", "/v1/budgets", "/v1/kills"]
        );
        let done = SeedParts {
            run_spend: true,
            budgets: true,
            kills: true,
            unit_month: true,
            unit_budgets: true,
        };
        assert!(done.complete());
        assert!(done.missing().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_seed_reads_every_part_and_applies_each() {
        let _g = log_lock();
        clear_log();
        let base = seed_plane(200).await;
        let state = test_state();
        let mut parts = SeedParts::new(true);
        let now = now_millis();
        seed_control_plane(&base, "k", &state, &mut parts, now, true)
            .await
            .unwrap();
        assert!(parts.complete(), "{parts:?}");
        assert_eq!(state.take_run_seed("r-over"), Some(Microusd(456)));
        assert_eq!(state.cloud_budget("r-capped"), Some(Microusd(1000)));
        assert!(state.is_killed("r-killed"));
        assert!(!state.is_killed("r-over"));
        assert_eq!(state.units.spent("ops", now), Microusd(2145));
        assert_eq!(
            state.units.effective_cap("ops"),
            None,
            "a 404 on the unit caps is no cap, not a failure"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_part_that_fails_stops_the_attempt_and_keeps_what_was_read() {
        let _g = log_lock();
        clear_log();
        let base = seed_plane(503).await;
        let state = test_state();
        let mut parts = SeedParts::new(true);
        let err = seed_control_plane(&base, "k", &state, &mut parts, now_millis(), false)
            .await
            .unwrap_err();
        assert!(matches!(err, SeedError::Status(503)), "{err:?}");
        assert!(parts.run_spend && parts.budgets, "{parts:?}");
        assert_eq!(
            parts.missing(),
            vec!["/v1/kills", "/v1/units", "/v1/unit-budgets"]
        );
        assert_eq!(state.cloud_budget("r-capped"), Some(Microusd(1000)));
        assert!(!state.is_killed("r-killed"));
        let log = log_text();
        // Only this module's own lines: other tests share the captured log.
        let warned = log
            .lines()
            .any(|l| l.contains("WARN") && l.contains("tokenfuse_gateway::cloudsink"));
        assert!(!warned, "a retry's failure is not a warning: {log}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_retry_reads_a_late_control_plane_and_opens_the_gate() {
        let _g = log_lock();
        clear_log();
        let addr = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let a = l.local_addr().unwrap();
            drop(l);
            a
        };
        let base = format!("http://{addr}");
        let state = test_state()
            .with_seed_gate(Arc::new(crate::seedgate::SeedGate::closed("not asked yet")));
        let retrying = state.clone();
        let retry = tokio::spawn(async move {
            retry_seed_until_read(&base, "k", &retrying, SeedParts::new(false)).await;
        });
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!state.seed.is_open());
        let reason = state.seed.pending_reason().unwrap_or_default();
        assert!(reason.contains("could not be reached"), "{reason}");
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        tokio::spawn(serve_seed_plane(listener, 200));
        tokio::time::timeout(Duration::from_secs(20), retry)
            .await
            .expect("the retry lands once the control plane answers")
            .unwrap();
        assert!(state.seed.is_open());
        assert!(state.is_killed("r-killed"));
        assert_eq!(state.take_run_seed("r-over"), Some(Microusd(456)));
        let log = log_text();
        assert!(log.contains("the control plane answered the seed"), "{log}");
        let warned = log
            .lines()
            .any(|l| l.contains("WARN") && l.contains("tokenfuse_gateway::cloudsink"));
        assert!(!warned, "retries are quiet: {log}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_late_seed_is_credited_to_the_runs_the_replay_recreated() {
        let ledger = Arc::new(tokenfuse_core::Ledger::new());
        let state = AppState::new(
            Arc::clone(&ledger),
            Arc::new(tokenfuse_core::PriceBook::new()),
            Arc::new(tokenfuse_core::Policy::default()),
            Arc::new(NeverCalledProvider),
            "test-policy",
        );
        let generation = ledger
            .open_run("r-restored", Microusd(1_000_000), None)
            .expect("opens")
            .generation;
        state.note_replayed_unseeded(vec![
            ("r-restored".to_string(), generation),
            ("r-no-seed".to_string(), 1),
        ]);
        state.set_run_seed(HashMap::from([("r-restored".to_string(), Microusd(456))]));
        assert_eq!(state.credit_late_seed().await, 1);
        assert_eq!(ledger.snapshot("r-restored").unwrap().spent, Microusd(456));
        assert_eq!(state.credit_late_seed().await, 0, "credited once");
    }

    // --- invariant 112: delivering what is held before the process exits ---

    /// The buffer and what an outage queued go out in recorded order, the
    /// queue first, and the exit reports them sent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_exit_flush_delivers_the_queue_then_the_buffer_in_order() {
        let _g = log_lock();
        clear_log();
        let (base, toggle) = toggle_control_plane(Plane::Down).await;
        let sink = CloudSink::new(base, "k");
        sink.record(record_named("q-1"));
        sink.record(record_named("q-2"));
        sink.flush();
        wait_for("the outage to queue both", || sink.queued() == 2).await;
        wait_for("the drainer to let go", || {
            !sink.queue.draining.load(Ordering::Acquire)
                && sink.queue.in_flight.load(Ordering::SeqCst) == 0
        })
        .await;
        sink.record(record_named("b-3"));
        toggle.set(Plane::Up);

        let out = sink.flush_before_exit(Duration::from_secs(5)).await;

        assert_eq!(
            out,
            ExitFlush {
                sent: 3,
                refused: 0,
                unsent: 0
            }
        );
        assert_eq!(toggle.received_run_ids(), vec!["q-1", "q-2", "b-3"]);
        let log = log_text();
        assert_eq!(
            lines_at(&log, "INFO", "flushed before exit").len(),
            1,
            "{log}"
        );
        assert!(lines_at(&log, "WARN", "before exit").is_empty(), "{log}");
    }

    /// A control plane that takes the connection and never answers cannot
    /// hold the exit past its bound, even though the client's own timeout is
    /// the production 10 s; what it did not get is counted and said.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_exit_flush_is_bounded_and_says_what_it_could_not_deliver() {
        let _g = log_lock();
        clear_log();
        let (base, _toggle) = toggle_control_plane(Plane::Stall).await;
        let sink = CloudSink::new(base, "k");
        for i in 0..3 {
            sink.record(record_named(&format!("s-{i}")));
        }
        let started = std::time::Instant::now();
        let out = sink.flush_before_exit(Duration::from_millis(300)).await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the bound holds: {:?}",
            started.elapsed()
        );
        assert_eq!(
            out,
            ExitFlush {
                sent: 0,
                refused: 0,
                unsent: 3
            }
        );
        let log = log_text();
        let warned = lines_at(&log, "WARN", "before exit");
        assert_eq!(warned.len(), 1, "{log}");
        assert!(warned[0].contains("unsent=3"), "{log}");
    }

    /// A push already on the wire when the exit begins is waited for, and
    /// counted as undelivered when the time runs out before it is answered:
    /// its records are in neither the buffer nor the queue.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_push_on_the_wire_at_exit_is_counted_when_it_never_lands() {
        let _g = log_lock();
        clear_log();
        let (base, _toggle) = toggle_control_plane(Plane::Stall).await;
        let sink = CloudSink::new(base, "k");
        sink.record(record_named("w-1"));
        sink.record(record_named("w-2"));
        sink.flush();
        wait_for("the push to be on the wire", || {
            sink.queue.in_flight.load(Ordering::SeqCst) == 2
        })
        .await;
        let out = sink.flush_before_exit(Duration::from_millis(300)).await;
        assert_eq!(out.unsent, 2, "{out:?}");
        assert_eq!(out.sent, 0, "{out:?}");
    }

    /// Once closing, a flush tick or a full batch queues instead of pushing,
    /// so the exit is the only sender and nothing races its count.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_closing_sink_starts_no_push_of_its_own() {
        let _g = log_lock();
        let (base, toggle) = toggle_control_plane(Plane::Up).await;
        let sink = CloudSink::new(base, "k");
        let out = sink.flush_before_exit(Duration::from_millis(300)).await;
        assert_eq!(out, ExitFlush::default());
        sink.record(record_named("late"));
        sink.flush();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(toggle.received_run_ids().is_empty());
        assert_eq!(sink.queued(), 1);
    }

    /// Invariant 187: the budget, unit-budget and kill pollers ask through this. One
    /// control plane that takes the connection and stays silent used to end them.
    #[tokio::test]
    async fn a_poll_of_a_silent_control_plane_ends_at_its_limit() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/kills", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        let client = crate::tls::client();
        let polled = tokio::time::timeout(
            Duration::from_secs(5),
            poll_once(&client, &url, "k", Duration::from_millis(300)),
        )
        .await;
        assert!(
            matches!(&polled, Ok(Err(e)) if e.is_timeout()),
            "the poll must end so the next one can ask: {polled:?}"
        );
    }

    /// Invariant 189. A list over its cap is not read to its end, the log says what is then
    /// not in force, and a failure is said without the URL.
    #[tokio::test]
    async fn an_endless_answer_to_a_poll_is_read_no_further_than_its_cap() {
        let app = axum::Router::new().route(
            "/v1/kills",
            axum::routing::get(|uri: axum::http::Uri| async move {
                " ".repeat(uri.query().unwrap_or("2").parse().unwrap())
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/kills", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = crate::tls::client();
        let _g = log_lock();
        for (list, cap, undone) in [
            (&BUDGETS, 4_194_304, "run budgets set in the Cloud"),
            (&UNIT_BUDGETS, 4_194_304, "unit budgets set in the Cloud"),
            (&KILLS, 67_108_864, "runs killed in the Cloud"),
        ] {
            clear_log();
            let get = |bytes: usize| {
                let (client, url) = (client.clone(), format!("{url}?{bytes}"));
                async move { poll_once(&client, &url, "k", POLL_LIMIT).await.unwrap() }
            };
            let whole = get(cap).await;
            assert_eq!(polled_body(list, whole).await.unwrap().len(), cap);
            assert!(!log_text().contains("nothing of this answer"));
            let long = get(cap + 1).await;
            assert!(polled_body(list, long).await.is_none());
            let said = log_text();
            let line = said
                .lines()
                .find(|l| l.contains(undone))
                .unwrap_or_default();
            assert!(
                line.contains("WARN") && line.contains(&format!("over the {cap}-byte cap; ")),
                "{said}"
            );
            assert!(line.contains(" NOT "), "{line}");
        }

        // The poller itself reads a list of kills that is over the cap of the other two.
        let list = serde_json::json!(vec!["x".repeat(60); 100_000]).to_string();
        assert!(list.len() > BUDGETS.cap);
        let app =
            axum::Router::new().route("/v1/kills", axum::routing::get(move || async move { list }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let (killed, mut heard) = tokio::sync::mpsc::unbounded_channel();
        spawn_kill_poller(base, "k".into(), move |run| {
            let _ = killed.send(run.len());
        });
        let first = tokio::time::timeout(Duration::from_secs(20), heard.recv()).await;
        assert_eq!(first.expect("the list was applied"), Some(60));

        let gone = "http://u:MARK@127.0.0.1:1/v1/kills?key=MARK";
        let e = poll_once(&client, gone, "k", POLL_LIMIT).await.unwrap_err();
        assert!(!format!("{e} {e:?}").contains("MARK"), "{e:?}");
        assert_eq!(
            shown_run_seed("https://u:MARK@c.example/v1/runs?since_millis=17"),
            "https://c.example/v1/runs?since_millis=17"
        );
        assert_eq!(
            shown_run_seed("https://c.example/v1/runs?since_millis=MARK"),
            "https://c.example/v1/runs"
        );
    }
}
