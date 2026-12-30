//! Control-plane binary. Serves the read + ingest surface (A2/A3) with optional
//! durable persistence; mutations, pairing, the alert pipeline and the OpenAPI
//! contract landed in A4 to A9.

use std::sync::Arc;
use std::time::Duration;

use tokenfuse_cloud::{
    app, openapi_spec, parse_keys, state, AppState, AuditSigner, IncidentConfig, NullSender,
    OidcConfig, PushPipeline, PushSender, Store,
};

#[tokio::main]
async fn main() {
    // `tokenfuse-cloud --openapi` prints the API contract and exits — used by CI
    // to validate the spec and by client codegen (Swift, dashboard TS).
    if std::env::args().nth(1).as_deref() == Some("--openapi") {
        println!(
            "{}",
            serde_json::to_string_pretty(&openapi_spec()).expect("serialize openapi")
        );
        return;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let port = std::env::var("PORT").unwrap_or_else(|_| "8080".to_string());

    // TOKENFUSE_CLOUD_ALLOW_DEVKEY stays a frozen name (compat/1.0.json), but
    // the devkey fallback it used to enable is gone. Setting it now refuses to
    // start, so an operator who relied on it is told why instead of getting a
    // control plane that answers every request with 401.
    if env_flag("TOKENFUSE_CLOUD_ALLOW_DEVKEY") {
        tracing::error!(
            "TOKENFUSE_CLOUD_ALLOW_DEVKEY is set, but the devkey fallback credential was \
             removed: refusing to start. Unset it and set TOKENFUSE_CLOUD_KEYS to a real \
             key spec"
        );
        std::process::exit(2);
    }

    // Auth keys. Fails CLOSED: an unset, empty or all-malformed
    // TOKENFUSE_CLOUD_KEYS yields an EMPTY key map, so every request gets
    // `401` and nobody authenticates. There is no fallback credential.
    let keys_spec = std::env::var("TOKENFUSE_CLOUD_KEYS").unwrap_or_default();
    let keys = parse_keys(&keys_spec);
    let key_count = keys.len();
    if key_count == 0 {
        tracing::error!(
            "no valid TOKENFUSE_CLOUD_KEYS configured: the control plane will \
             authenticate no one (every request gets 401). Set TOKENFUSE_CLOUD_KEYS \
             to a real key spec"
        );
    }

    let alert_pct = std::env::var("TOKENFUSE_CLOUD_ALERT_PCT")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|p| *p > 0.0 && *p <= 1.0)
        .unwrap_or(0.8);

    // Incident-detector thresholds, mirroring the `TOKENFUSE_CLOUD_ALERT_PCT`
    // precedent: each env var overrides a documented default.
    let defaults = IncidentConfig::default();
    // One threshold on a different clock: `run_stalled` fires on ABSENCE, its
    // knob is minutes, and `0` is a real value (off), which `env_u64` would
    // read as unset. Parsed by the store's own rule; a value that is not a
    // whole number of minutes is said and the default used.
    let stall_after_ms = match IncidentConfig::stall_after_ms_from_minutes(
        std::env::var("TOKENFUSE_CLOUD_STALL_MINUTES")
            .ok()
            .as_deref(),
    ) {
        Ok(ms) => ms,
        Err(raw) => {
            tracing::warn!(
                "TOKENFUSE_CLOUD_STALL_MINUTES={raw:?} is not a whole number of minutes; using the default {} min",
                defaults.stall_after_ms / 60_000
            );
            defaults.stall_after_ms
        }
    };
    let incident_cfg = IncidentConfig {
        budget_blocks: env_u64(
            "TOKENFUSE_CLOUD_INCIDENT_BUDGET_BLOCKS",
            defaults.budget_blocks,
        ),
        loop_repeats: env_u64(
            "TOKENFUSE_CLOUD_INCIDENT_LOOP_REPEATS",
            defaults.loop_repeats,
        ),
        loop_window_ms: defaults.loop_window_ms,
        spend_per_min_micros: std::env::var("TOKENFUSE_CLOUD_INCIDENT_SPEND_PER_MIN_USD")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|p| *p > 0.0)
            .map(|usd| (usd * 1e6) as i64)
            .unwrap_or(defaults.spend_per_min_micros),
        // How many times its own baseline a minute has to be. Below 2 the word
        // "spike" stops meaning anything, so a smaller value is refused rather
        // than honoured: a detector that fires on ordinary variation is the
        // problem this predicate was rewritten to fix.
        spike_multiple: env_u64(
            "TOKENFUSE_CLOUD_INCIDENT_SPIKE_MULTIPLE",
            defaults.spike_multiple as u64,
        )
        .max(2) as i64,
        spike_baseline_ms: defaults.spike_baseline_ms,
        fanout_runs: env_u64("TOKENFUSE_CLOUD_INCIDENT_FANOUT_RUNS", defaults.fanout_runs),
        // Same floor as the spike multiple and for the same reason: below 2 the
        // word stops meaning anything.
        fanout_multiple: env_u64(
            "TOKENFUSE_CLOUD_INCIDENT_FANOUT_MULTIPLE",
            defaults.fanout_multiple,
        )
        .max(2),
        fanout_window_ms: defaults.fanout_window_ms,
        stall_after_ms,
        // Invariant 144: failed provider calls within the window before a
        // provider's `dependency_failed` incident opens. Same rule as the
        // other counts here: unset, zero or junk is the default.
        provider_failures: env_u64(
            "TOKENFUSE_CLOUD_INCIDENT_PROVIDER_FAILURES",
            defaults.provider_failures,
        ),
        provider_window_ms: defaults.provider_window_ms,
    };

    // Agent-event NDJSON export (agent-passport SPEC.md §6): TOKENFUSE_EVENTS_PATH,
    // read once here at startup (the control plane is its own process,
    // separate from any gateway that might also have it set) — absent/empty
    // keeps the exporter disabled (zero cost on the ingest hot path).
    //
    // What the read found is logged in the words `tokenfuse_core` chose, at
    // the level it chose, the same three lines the gateway's `events::from_env`
    // has. Until tokenfuse#292 this process logged only the enabled case: a
    // path it could not open (the launchers' `root:10001 2775` directory,
    // reached as gid 999) produced the disabled exporter and no line, so
    // four `budget_exhausted` incidents never reached the bus and nothing
    // said why.
    let (event_exporter, startup) = tokenfuse_core::agent_event::Exporter::from_env();
    match startup.line() {
        None => {}
        Some(tokenfuse_core::agent_event::StartupLine::Info(line)) => tracing::info!("{line}"),
        Some(tokenfuse_core::agent_event::StartupLine::Warn(line)) => tracing::warn!("{line}"),
    }
    let event_exporter = Arc::new(event_exporter);

    // `alert_pct` is passed to the store too (not just `AppState`/
    // `PushPipeline`): C5's `MAX_RUNS_PER_ORG` eviction policy needs the SAME
    // threshold `/v1/alerts` uses to decide which runs it must not evict.
    let store =
        Arc::new(Store::with_config(incident_cfg, alert_pct).with_event_exporter(event_exporter));

    // Durable persistence: load a snapshot on startup and autosave every 2s.
    // A state file that is there and cannot be used stops the start (invariant
    // 172): a plane that forgot its kills and budgets is worse than one that is
    // down.
    // The autosave task is the file's only writer; a stop asks it for one last
    // pass and waits for it.
    let (stop_saving, stop_asked) = tokio::sync::watch::channel(false);
    let mut saver = None;
    if let Ok(path) = std::env::var("TOKENFUSE_CLOUD_DATA") {
        if !path.is_empty() {
            let p = std::path::PathBuf::from(&path);
            let start_empty = env_flag(state::START_EMPTY_ENV);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            match state::open(&store, &p, start_empty, now) {
                Ok(state::Start::Empty { kept }) => tracing::warn!(
                    "STARTING WITH EMPTY STATE because {} is set: no budgets, kills, paired \
                     devices or audit history. Kept: {kept:?}. Unset it now",
                    state::START_EMPTY_ENV
                ),
                Ok(started) => {
                    if start_empty {
                        tracing::warn!(
                            "{} is set and was not needed ({started:?}): unset it, or the next \
                             unusable state file is set aside and the plane starts empty",
                            state::START_EMPTY_ENV
                        );
                    }
                }
                Err(refusal) => {
                    tracing::error!("{refusal}");
                    std::process::exit(2);
                }
            }
            let s = Arc::clone(&store);
            let mut stop_asked = stop_asked.clone();
            saver = Some(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(2));
                loop {
                    let last = tokio::select! {
                        _ = ticker.tick() => false,
                        _ = stop_asked.changed() => true,
                    };
                    let (s, p) = (Arc::clone(&s), p.clone());
                    // The write syncs the disk, so it stays off the workers
                    // that answer requests.
                    match tokio::task::spawn_blocking(move || state::autosave_once(&s, &p)).await {
                        Ok(Some(Err(e))) => {
                            tracing::error!("could not save the state file: {e}")
                        }
                        Ok(_) => {}
                        Err(e) => tracing::error!("the state autosave task failed: {e}"),
                    }
                    if last {
                        break;
                    }
                }
            }));
            tracing::info!("persisting state to {path}");
        }
    }

    // `run_stalled` (invariant 60) fires on absence, so no ingest can raise
    // it: a sweep on the wall clock asks the question every tick. Spawned only
    // when the detector is on, and `Store::stall_sweep_tick` is the one place
    // that decides that.
    match Store::stall_sweep_tick(stall_after_ms) {
        Some(tick) => {
            let s = Arc::clone(&store);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(tick);
                loop {
                    ticker.tick().await;
                    s.sweep_stalled();
                }
            });
            tracing::info!(
                "run_stalled detector on: a run silent for {} min, and longer than its own longest gap between calls, is an incident; swept every {} s",
                stall_after_ms / 60_000,
                tick.as_secs()
            );
        }
        None => tracing::info!("run_stalled detector off (TOKENFUSE_CLOUD_STALL_MINUTES=0)"),
    }

    // Push pipeline: turn store change events into APNs pushes + Live Activity
    // updates. Without APNs configured it uses a no-op sender (fail-open).
    let sender: Arc<dyn PushSender> = build_push_sender();
    Arc::new(PushPipeline::new(Arc::clone(&store), sender, alert_pct)).spawn();

    // Optional offline OIDC/JWT bearer auth (WS4). Unconfigured ⇒ `None`, and
    // the auth chokepoints behave exactly as a keys-only deployment.
    let oidc = OidcConfig::from_env();
    if oidc.is_some() {
        tracing::info!("OIDC bearer auth enabled (offline JWKS)");
    }

    // Optional server P-256 key for signing audit manifests (P3 WS2).
    // Unconfigured ⇒ `None`, and `/v1/audit/manifest` reports not-configured;
    // the rest of the audit trail is unaffected.
    // Or keyryx custody signs (invariant 130): TOKENFUSE_CLOUD_AUDIT_SIGNER=keyryx.
    // A signer configuration that cannot be used refuses to start; unset, the
    // in-process key above behaves exactly as it always has.
    let (audit_signing_key, audit_keyryx) =
        match tokenfuse_cloud::audit_signer_from(|k| std::env::var(k).ok()) {
            Ok(None) => (None, None),
            Ok(Some(AuditSigner::Env(key))) => {
                tracing::info!("audit manifest signing enabled (ES256)");
                (Some(key), None)
            }
            Ok(Some(AuditSigner::Keyryx(signer))) => {
                tracing::info!(
                    keyryx = signer.base_url(),
                    key = signer.key_name(),
                    "audit manifest signing enabled (ES256), signed by keyryx custody"
                );
                (None, Some(signer))
            }
            Err(refusal) => {
                tracing::error!("{refusal}");
                std::process::exit(2);
            }
        };

    // Agent-event NDJSON replay source for `GET /v1/replay/{run}` (read-only,
    // additive: incident replay). Independent of `TOKENFUSE_EVENTS_PATH` above
    // (that's a gateway's own export path; this is what the control plane
    // reads from) so an operator can point it at the same file, a copy, or
    // leave it unset entirely (the endpoint still returns the store-derived
    // incidents/audit for a run, just zero events).
    let replay_events_path = std::env::var("TOKENFUSE_CLOUD_REPLAY_EVENTS").ok();
    if replay_events_path.as_deref().is_some_and(|p| !p.is_empty()) {
        tracing::info!("replay events configured for /v1/replay");
    }

    // The browser origins this plane answers (invariant 131). Unset is the
    // loopback default; a list that is not all exact origins refuses to start,
    // naming the entry, before the listener binds.
    let cors = match tokenfuse_cloud::cors::CorsPolicy::from_spec(
        std::env::var("TOKENFUSE_CLOUD_CORS_ORIGINS")
            .ok()
            .as_deref(),
    ) {
        Ok(policy) => policy,
        Err(refusal) => {
            tracing::error!("{refusal}: refusing to start");
            std::process::exit(2);
        }
    };

    tracing::info!("browser origins answered: {}", cors.describe());
    let app_state = AppState::new(Arc::clone(&store), Arc::new(keys), alert_pct)
        .with_cors(cors)
        .with_oidc(oidc)
        .with_audit_signing_key(audit_signing_key)
        .with_audit_keyryx(audit_keyryx)
        .with_replay_events_path(replay_events_path);

    // Bind to loopback by DEFAULT so a naive run never exposes the money-plane
    // API to the network. A deploy that fronts it with a firewall + tunnel
    // (e.g. taipan/Genaryx) opts into a broader bind via `TOKENFUSE_CLOUD_HOST`;
    // remote access is meant to go through that secured path, never a raw open
    // port a scanner can reach.
    let host = std::env::var("TOKENFUSE_CLOUD_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") {
        tracing::warn!(
            host = %host,
            "binding the control plane to a non-loopback address: it is now reachable from \
             the network. Ensure a firewall closes this port and remote access goes through a \
             tunnel, not a raw open port."
        );
    }
    // How long this server waits for a slow client (gateway CLAUDE.md invariant 189).
    let inbound = match tokenfuse_inbound::Limits::from_env() {
        Ok(limits) => limits,
        Err(e) => {
            eprintln!("tokenfuse-cloud: {e}");
            std::process::exit(2);
        }
    };
    let addr = format!("{host}:{port}");
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind control-plane address");
    let addr = listener
        .local_addr()
        .map_or(addr, |bound| bound.to_string());
    // Registered before the line that says the plane is up, so a stop sent
    // from then on is never the default one, which kills without a save.
    let stop = stop_signal();
    tracing::info!("tokenfuse cloud control plane listening on {addr} ({key_count} org key(s))");

    let (draining, drain_started) = tokio::sync::oneshot::channel();
    let server = tokenfuse_inbound::serve(listener, app(app_state), inbound, async move {
        stop.await;
        let _ = draining.send(());
    });
    tokio::select! {
        () = server => {}
        // An event stream never ends on its own: give requests a moment and
        // then stop anyway, inside a supervisor's ten seconds.
        _ = async {
            match drain_started.await {
                Ok(()) => tokio::time::sleep(DRAIN).await,
                Err(_) => std::future::pending().await,
            }
        } => tracing::warn!("closing the connections still open after {} s", DRAIN.as_secs()),
    }
    let _ = stop_saving.send(true);
    if let Some(saver) = saver {
        if let Err(e) = saver.await {
            tracing::error!("the last state save did not run: {e}");
        }
    }
}

/// How long a stop waits for requests in flight before the last save.
const DRAIN: Duration = Duration::from_secs(5);

/// SIGTERM or an interrupt. The handlers are installed when this is called,
/// not when the future is first polled.
fn stop_signal() -> impl std::future::Future<Output = ()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("install the SIGTERM handler");
        let mut interrupt = signal(SignalKind::interrupt()).expect("install the SIGINT handler");
        async move {
            tokio::select! {
                _ = term.recv() => {}
                _ = interrupt.recv() => {}
            }
        }
    }
    #[cfg(not(unix))]
    {
        async {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// Parse a positive `u64` env var, falling back to `default` when unset or
/// malformed.
fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(default)
}

/// Truthy env-var check: only `"1"` or `"true"` (case-insensitive) count.
fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v.eq_ignore_ascii_case("1") || v.eq_ignore_ascii_case("true"))
}

/// The APNs sender, if the `apns` feature is built and the environment is
/// configured; otherwise a no-op sender (push disabled, everything else works).
fn build_push_sender() -> Arc<dyn PushSender> {
    #[cfg(feature = "apns")]
    {
        match tokenfuse_cloud::apns::ApnsSender::from_env() {
            Some(sender) => {
                tracing::info!("APNs push enabled");
                return Arc::new(sender);
            }
            None => tracing::info!("APNs env not set — push disabled"),
        }
    }
    Arc::new(NullSender)
}
