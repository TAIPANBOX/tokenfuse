//! TokenFuse gateway library: the budget-enforcing proxy assembled as an axum
//! `Router`. The binary (`main.rs`) wires real config around `app()`; tests
//! drive `app()` directly.

pub mod adminkeys;
pub mod agentids;
pub mod agenttoken;
pub mod attestation;
pub mod awsauth;
pub mod backtestcli;
pub mod billingparty;
pub mod brokeredcall;
pub mod cachefloor;
pub mod chainproof;
pub mod checkpoints;
pub mod clientkeys;
pub mod closure;
pub mod cloudsink;
pub mod compliancecli;
pub mod constants;
pub mod converse;
pub mod declaredpins;
pub mod declaredscan;
pub mod declassify;
pub mod defaults;
pub mod doorbody;
pub mod embedder;
pub mod estimate;
pub mod events;
pub mod eventstream;
mod files;
pub mod firewall;
pub mod firewallcli;
pub mod focusexport;
pub mod guardrail;
pub mod heldinput;
pub mod identitymap;
pub mod keysfeed;
pub mod keysreport;
pub mod keystats;
pub mod ledger_backend;
pub mod mcpbroker;
pub mod mcpcli;
pub mod mcpclient;
pub mod mcpdoor;
pub mod mcpexposure_probe;
pub mod mcpsession;
pub mod modelwatch;
pub mod obs;
pub mod observedact;
pub mod otel;
pub mod outcomescli;
pub mod peer;
pub mod piiconfig;
pub mod policyplane;
pub mod pricebook;
pub mod pricebookreport;
pub mod pricefile;
pub mod pricemode;
pub mod provider;
pub mod providerreport;
pub mod proxy;
#[cfg(feature = "cluster")]
pub mod raft_ledger;
pub mod ratelimit;
pub mod refusedkeys;
pub mod resourcemeta;
pub mod retainedjournal;
pub mod revocations;
pub mod router;
pub mod runcostcli;
pub mod runowners;
pub mod savingscli;
pub mod seedgate;
pub mod settle;
pub mod sink;
pub mod skillcli;
pub mod skuprice;
pub mod sqlq;
pub mod state;
pub mod streamgate;
pub use state::taintraise;
#[cfg(test)]
pub(crate) mod testlog;
pub mod tls;
pub mod toolcheck;
pub mod tui;
pub mod unitledger;
pub mod wardryx;
pub mod wasmpolicy;
pub mod wire;
pub mod xaadoor;

use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::routing::{any, get, post};
use axum::Router;
use state::AppState;

/// Default maximum request-body size (bytes). Bounds memory a single client can
/// force the gateway to buffer. Generous enough for large prompts; override with
/// `TOKENFUSE_MAX_BODY_BYTES`.
const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Build the gateway router from shared state.
pub fn app(state: AppState) -> Router {
    let max_body = std::env::var("TOKENFUSE_MAX_BODY_BYTES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_MAX_BODY_BYTES);
    // The observability/kill routes (CLAUDE.md invariant, see
    // `adminkeys`): everything an operator needs to list every run's budget
    // and spend, list key ids, enumerate agent identities, or kill a run.
    // Gated by `state.admin_gate`, never by anything the caller can choose.
    // `route_layer` (not `layer`) so the gate applies to exactly these five
    // routes and never to `/healthz`, `/v1/messages`, or `/v1/fuse/*`.
    let admin = Router::new()
        .route("/v1/runs", get(obs::list_runs))
        .route("/v1/runs/{id}/kill", post(obs::kill_run))
        .route("/v1/keys", get(keysreport::list_keys))
        .route("/v1/policy-plane", get(policyplane::policy_plane))
        .route("/v1/agent-ids", get(agentids::agent_ids))
        // Invariant 85: which book calls are priced with, and which model
        // ids the fallback has priced (caller-chosen, so behind this gate).
        .route("/v1/price-book", get(pricebookreport::price_book))
        // D8: closing a retained reservation with evidence and a console token. Merged before
        // the gate so both routes sit behind it; empty (both 404) unless
        // `TOKENFUSE_CLOSURE_SECRET` is set.
        .merge(closure_routes(&state))
        .route_layer(from_fn_with_state(state.clone(), adminkeys::admin_gate));
    Router::new()
        .route("/healthz", get(proxy::healthz))
        .route("/v1/messages", post(proxy::messages))
        .route("/v1/chat/completions", post(proxy::chat_completions))
        .merge(converse_routes())
        .merge(admin)
        // docs/07 B.7 level 2: an executor asks BEFORE it runs a tool.
        .route("/v1/fuse/check-tool-call", post(toolcheck::check_tool_call))
        // Invariant 143: an enforcement point saw the act, so the label is not
        // the caller's to report.
        .route(
            observedact::OBSERVED_ACT_PATH,
            post(observedact::observed_act),
        )
        // docs/07 B.4 gate 1: a human reviewed it, so the label comes off.
        .route("/v1/fuse/declassify", post(declassify::declassify))
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

/// Invariant 166: the Bedrock Converse door and the refusals of every other
/// `bedrock-runtime` operation, with and without the `/run/{run_id}` prefix a
/// boto3 endpoint URL can carry. Each path is parsed by hand
/// (`converse::parse_route`) because a model id may carry `%2F`. On a gateway
/// whose wire is not `converse` every one of them answers the wire mismatch.
fn converse_routes() -> Router<AppState> {
    Router::new()
        .route("/model/{*rest}", post(proxy::converse_door))
        .route("/run/{run_id}/model/{*rest}", post(proxy::converse_door))
        .route("/guardrail/{*rest}", any(proxy::converse_door))
        .route("/guardrail-checks/{*rest}", any(proxy::converse_door))
        .route("/async-invoke", any(proxy::converse_door))
        .route("/async-invoke/{*rest}", any(proxy::converse_door))
        .route("/run/{run_id}/guardrail/{*rest}", any(proxy::converse_door))
        .route(
            "/run/{run_id}/guardrail-checks/{*rest}",
            any(proxy::converse_door),
        )
        .route("/run/{run_id}/async-invoke", any(proxy::converse_door))
        .route(
            "/run/{run_id}/async-invoke/{*rest}",
            any(proxy::converse_door),
        )
        // The 405 and 413 axum makes before the door runs get an error type.
        .layer(axum::middleware::map_response(proxy::converse_rejections))
}

/// The D8 closure routes (`crate::closure`), present only when the closure door is configured.
fn closure_routes(state: &AppState) -> Router<AppState> {
    if state.closure.is_none() {
        return Router::new();
    }
    Router::new()
        .route("/v1/retained", get(closure::list))
        .route("/v1/retained/close", post(closure::close))
}
