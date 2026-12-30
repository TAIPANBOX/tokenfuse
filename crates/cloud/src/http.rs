//! HTTP surface for the control plane: `/healthz` + `/v1/ingest` (A2), the read
//! endpoints `/v1/runs`, `/v1/summary`, `/v1/alerts` + browser CORS (A3), the
//! admin-only mutations `kill` / `budget` with their poll endpoints
//! `/v1/kills`, `/v1/budgets` (A4), and an OpenAPI contract at `/openapi.json`
//! (A6), which is the single source of truth any generated client is built
//! from.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        Html, IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokenfuse_core::audit::AuditEntry;
use tokenfuse_core::compliance::{
    compute_compliance_from_counts, ComplianceReport, ControlEvidence, Enforcement, CATALOG,
    DISCLAIMER,
};
use tokio_stream::{wrappers::BroadcastStream, StreamExt};
use utoipa::{IntoParams, OpenApi, ToSchema};

use crate::audit_sign::AuditManifest;
use crate::devices::{self, Device};
use crate::keys::{digest, Principal};
use crate::oidc::{self, OidcConfig};
use crate::replay::{read_run_events, ReplayEvent};
use crate::store::{
    AgentAgg, AgentWindowSpend, Alert, CallRecord, GatewayAgg, Incident, KindCalls, ModelCalls,
    OwnerAgg, RunAgg, RunModel, RunSpend, SavingsSummary, SeriesBucket, Store, Summary, UnitAgg,
    WindowSpend,
};

/// The OpenAPI document for the control-plane API. Rendered at `/openapi.json`
/// and dumped by `tokenfuse-cloud --openapi`; downstream clients (Swift, the
/// Next.js dashboard) are generated from it.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "TokenFuse Cloud",
        description = "Fleet-wide control plane: per-org spend, kill-switch and central budgets."
    ),
    paths(
        ingest, provider_failures, runs, run_spend, spend, agents, units, owners, gateways, savings, summary, alerts, series, kill, kills, set_budget,
        budgets, set_unit_budget, unit_budgets, incidents, ack_incident, compliance,
        compliance_evidence, audit, audit_verify, audit_manifest, replay, pair_new, pair,
        register_apns, register_activity,
    ),
    components(schemas(
        CallRecord,
        RunAgg,
        RunSpend,
        WindowSpend,
        AgentWindowSpend,
        AgentAgg,
        UnitAgg,
        OwnerAgg,
        GatewayAgg,
        SavingsSummary,
        Summary,
        ModelCalls,
        KindCalls,
        RunModel,
        Alert,
        SeriesBucket,
        Incident,
        ComplianceReportSchema,
        ControlEvidenceSchema,
        EvidencePackResponse,
        EvidenceControl,
        EvidenceStatus,
        AuditEntrySchema,
        AuditVerifyResponse,
        AuditManifest,
        ReplayResponse,
        ReplayEvent,
        IngestBody,
        IngestResponse,
        ProviderFailuresBody,
        ProviderFailure,
        ProviderAuthFailure,
        ProviderFailuresResponse,
        BudgetBody,
        BudgetResponse,
        UnitBudgetResponse,
        KillResponse,
        AckResponse,
        ErrorResponse,
        PairNewBody,
        PairNewResponse,
        PairRequest,
        PairResponse,
        ApnsBody,
        ActivityBody,
        OkResponse,
    )),
    tags(
        (name = "telemetry", description = "Ingest of gateway call records"),
        (name = "reads", description = "Aggregated per-org views"),
        (name = "mutations", description = "Operator actions (admin only)"),
        (name = "pairing", description = "Device pairing + Enclave-signed auth"),
        (name = "devices", description = "Per-device push registration (signed)"),
    )
)]
struct ApiDoc;

/// The generated OpenAPI document.
pub fn openapi_spec() -> utoipa::openapi::OpenApi {
    ApiDoc::openapi()
}

/// Shared application state. `Clone` is cheap — everything is behind an `Arc`.
#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub keys: Arc<HashMap<String, Principal>>,
    /// Budget fraction at which a run is flagged by `/v1/alerts` (default 0.8).
    pub alert_pct: f64,
    /// Optional, offline OIDC/JWT bearer config (WS4). `None` when unconfigured —
    /// in which case the auth chokepoints never consult it and behavior is
    /// byte-for-byte identical to a keys-only deployment. Parsed once at
    /// construction so no env/file I/O happens per request.
    pub oidc: Option<Arc<OidcConfig>>,
    /// Optional server P-256 key for signing audit manifests (P3 WS2). `None`
    /// when unconfigured — `/v1/audit/manifest` then reports not-configured
    /// (`404`); the rest of the audit trail is unaffected. Loaded once at
    /// construction from `TOKENFUSE_CLOUD_AUDIT_SIGNING_KEY`.
    pub audit_signing_key: Option<Arc<SigningKey>>,
    /// The keyryx signer for audit manifests (`TOKENFUSE_CLOUD_AUDIT_SIGNER=keyryx`,
    /// invariant 130), or `None`. Never set beside [`Self::audit_signing_key`]
    /// by `main`, which refuses that configuration; were both set, keyryx signs.
    pub audit_keyryx: Option<Arc<crate::audit_keyryx::KeyryxSigner>>,
    /// Optional path to the agent-event NDJSON export `GET /v1/replay/{run}`
    /// reads (wave 2). `None` when unconfigured: the endpoint still returns
    /// the store-derived incidents/audit for the run, just zero events. Read
    /// once at construction from `TOKENFUSE_CLOUD_REPLAY_EVENTS`.
    pub replay_events_path: Option<Arc<String>>,
    /// The browser origins this plane answers (invariant 131), read by the
    /// `cors` middleware. Unset, it is loopback only.
    pub cors: Arc<crate::cors::CorsPolicy>,
}

impl AppState {
    pub fn new(store: Arc<Store>, keys: Arc<HashMap<String, Principal>>, alert_pct: f64) -> Self {
        Self {
            store,
            keys,
            alert_pct,
            oidc: None,
            audit_signing_key: None,
            audit_keyryx: None,
            replay_events_path: None,
            cors: Arc::new(crate::cors::CorsPolicy::default()),
        }
    }

    /// Attach the browser-origin policy (from `TOKENFUSE_CLOUD_CORS_ORIGINS`,
    /// invariant 131). Kept off `new` like the other optional attachments.
    pub fn with_cors(mut self, policy: crate::cors::CorsPolicy) -> Self {
        self.cors = Arc::new(policy);
        self
    }

    /// Attach an optional OIDC config (from [`OidcConfig::from_env`]). Kept off
    /// the `new` signature so every existing call site — and every existing test
    /// — is unchanged; a keys-only deployment simply never calls this.
    pub fn with_oidc(mut self, oidc: Option<OidcConfig>) -> Self {
        self.oidc = oidc.map(Arc::new);
        self
    }

    /// Attach an optional audit-manifest signing key (from
    /// [`crate::audit_sign::signing_key_from_env`]). Kept off `new` like
    /// [`Self::with_oidc`], so existing call sites and tests are unchanged; a
    /// deployment without a key simply never calls this and `/v1/audit/manifest`
    /// reports not-configured.
    pub fn with_audit_signing_key(mut self, key: Option<SigningKey>) -> Self {
        self.audit_signing_key = key.map(Arc::new);
        self
    }

    /// Attach the keyryx signer for audit manifests (from
    /// [`crate::audit_keyryx::signer_from`]). Kept off `new` like
    /// [`Self::with_audit_signing_key`].
    pub fn with_audit_keyryx(mut self, signer: Option<crate::audit_keyryx::KeyryxSigner>) -> Self {
        self.audit_keyryx = signer.map(Arc::new);
        self
    }

    /// Attach an optional replay-events path (from `TOKENFUSE_CLOUD_REPLAY_EVENTS`).
    /// Kept off `new` like [`Self::with_oidc`], so existing call sites and
    /// tests are unchanged; a deployment without the env var simply never
    /// calls this and `/v1/replay/{run}` reports zero events.
    pub fn with_replay_events_path(mut self, path: Option<String>) -> Self {
        self.replay_events_path = path.filter(|p| !p.is_empty()).map(Arc::new);
        self
    }

    /// Try to resolve the bearer as an OIDC token — `None` if OIDC is
    /// unconfigured, there is no bearer, or the token fails validation.
    fn oidc_principal(&self, headers: &HeaderMap) -> Option<Principal> {
        let cfg = self.oidc.as_ref()?;
        oidc::verify_id_token(cfg, bearer(headers)?)
    }

    /// Resolve the bearer token to an org-key principal (org keys only).
    fn principal_for(&self, headers: &HeaderMap) -> Option<&Principal> {
        self.keys.get(&digest(bearer(headers)?))
    }

    /// Resolve the bearer token to an org — an org key, a paired device token,
    /// or (when configured) a valid OIDC token. Used by the read endpoints;
    /// `None` if unauthorized. Keys and devices take precedence; OIDC is only
    /// tried when neither matched, so keys-only behavior is unchanged.
    fn org_for(&self, headers: &HeaderMap) -> Option<String> {
        let token = bearer(headers)?;
        if let Some(p) = self.keys.get(&digest(token)) {
            return Some(p.org.clone());
        }
        if let Some(d) = self.store.device_by_token(token) {
            return Some(d.org);
        }
        self.oidc_principal(headers).map(|p| p.org)
    }

    /// Authorize an admin action by **org key only** (used for pairing, which is
    /// a dashboard/CLI action). `401` unknown key, `403` non-admin. Returns the
    /// org.
    fn admin_org_key(&self, headers: &HeaderMap) -> Result<String, AuthError> {
        match self.principal_for(headers) {
            None => Err(AuthError::Unauthorized),
            Some(p) if p.role != "admin" => Err(AuthError::Forbidden),
            Some(p) => Ok(p.org.clone()),
        }
    }

    /// Verify a paired device's ES256 signature over the canonical string
    /// (docs/14 §4.2): device known, `X-Fuse-Device` matches, `|now-ts| <= 120s`,
    /// signed no earlier than this process started (invariant 132), signature
    /// valid, and nonce unseen (checked last, so only valid requests spend a
    /// nonce). Returns the device on success.
    fn verify_device_signature(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &HeaderMap,
    ) -> Result<Device, AuthError> {
        let token = bearer(headers).ok_or(AuthError::Unauthorized)?;
        let device = self
            .store
            .device_by_token(token)
            .ok_or(AuthError::Unauthorized)?;

        let dev_hdr = header_str(headers, "x-fuse-device").ok_or(AuthError::SignatureInvalid)?;
        if dev_hdr != device.device_id {
            return Err(AuthError::SignatureInvalid);
        }
        let ts = header_str(headers, "x-fuse-ts").ok_or(AuthError::SignatureInvalid)?;
        let nonce = header_str(headers, "x-fuse-nonce").ok_or(AuthError::SignatureInvalid)?;
        let sig = header_str(headers, "x-fuse-sig").ok_or(AuthError::SignatureInvalid)?;

        let ts_num: i64 = ts.parse().map_err(|_| AuthError::SignatureInvalid)?;
        if (now_unix() - ts_num).abs() > devices::SIGNATURE_WINDOW_SECS {
            return Err(AuthError::SignatureInvalid);
        }
        // A request signed no later than the second this process started was
        // signed before, or in the same second as, the restart. The nonce ring
        // is persisted too (invariant 132), but a request at or before the start
        // is refused outright, so a ring lost in a crash between autosaves
        // cannot reopen the window. The device retries with a fresh timestamp.
        if ts_num <= self.store.started_unix() {
            return Err(AuthError::SignatureInvalid);
        }

        let canonical = devices::canonical_string(method, path, body, ts, nonce);
        if !devices::verify_signature(&device.pubkey_b64, &canonical, sig) {
            return Err(AuthError::SignatureInvalid);
        }
        if !self
            .store
            .check_and_record_nonce(&device.device_id, nonce, ts_num)
        {
            return Err(AuthError::SignatureInvalid);
        }
        Ok(device)
    }

    /// Authorize a mutation. Two accepted paths:
    /// 1. an **admin org key** (dashboard/CLI) — no signature; or
    /// 2. a **paired admin device** with a valid Enclave signature.
    ///
    /// Returns the org and a stable, non-secret [`Mutator::actor`] id for the
    /// audit trail — captured here, where the principal is known exactly, so
    /// the wired mutation sites never re-parse the credential.
    fn authorize_mutation(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &HeaderMap,
    ) -> Result<Mutator, AuthError> {
        let token = bearer(headers).ok_or(AuthError::Unauthorized)?;
        if let Some(p) = self.keys.get(&digest(token)) {
            if p.role != "admin" {
                return Err(AuthError::Forbidden);
            }
            return Ok(Mutator {
                org: p.org.clone(),
                actor: key_actor(token),
                site: p.site.clone(),
            });
        }
        // OIDC bearer (when configured). Only a *valid* token that maps to a
        // principal short-circuits here; an invalid/absent JWT falls through to
        // the device-signature path exactly as before. A verified but non-admin
        // token is `403` (matching a viewer org key), not a fall-through.
        if let Some(cfg) = self.oidc.as_ref() {
            if let Some(v) = oidc::verify(cfg, token) {
                if v.principal.role != "admin" {
                    return Err(AuthError::Forbidden);
                }
                return Ok(Mutator {
                    org: v.principal.org,
                    actor: v.actor,
                    site: None,
                });
            }
        }
        let device = self.verify_device_signature(method, path, body, headers)?;
        if device.role != "admin" {
            return Err(AuthError::Forbidden);
        }
        Ok(Mutator {
            actor: format!("device:{}", device.device_id),
            org: device.org,
            site: None,
        })
    }

    /// Authorize a push to `/v1/ingest`. Like [`AppState::authorize_mutation`],
    /// but on the **org-key path only** a role of `ingest` is accepted beside
    /// `admin` (invariant 65): the least privilege a remote gateway needs,
    /// since `admin` can also kill runs, set budgets and pair devices for the
    /// whole org, which every site pushing telemetry would otherwise have to
    /// hold. OIDC and paired-device credentials are unchanged - falling
    /// through to [`AppState::authorize_mutation`] itself, which still
    /// requires `admin` on both - so pushing through either of those still
    /// needs the same credential it always did.
    fn authorize_ingest(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &HeaderMap,
    ) -> Result<Mutator, AuthError> {
        let token = bearer(headers).ok_or(AuthError::Unauthorized)?;
        if let Some(p) = self.keys.get(&digest(token)) {
            if p.role != "admin" && p.role != "ingest" {
                return Err(AuthError::Forbidden);
            }
            return Ok(Mutator {
                org: p.org.clone(),
                actor: key_actor(token),
                site: p.site.clone(),
            });
        }
        self.authorize_mutation(method, path, body, headers)
    }

    /// The part of an authorization that needs no body: a credential this plane
    /// knows, whose role is enough where the credential alone names one. A paired
    /// device also signs the body, so for it this says only that the device is
    /// known, and [`AppState::verify_device_signature`] decides once the body is
    /// here. Everything refused here is refused with the answer the whole
    /// authorization gives.
    fn known_caller(&self, asks: Asks, headers: &HeaderMap) -> Result<(), AuthError> {
        let token = bearer(headers).ok_or(AuthError::Unauthorized)?;
        if !matches!(asks, Asks::Device) {
            let by_key = self.keys.get(&digest(token)).map(|p| p.role.clone());
            let pushes = matches!(asks, Asks::Ingest) && by_key.as_deref() == Some("ingest");
            let role = by_key.or_else(|| self.oidc_principal(headers).map(|p| p.role));
            if let Some(role) = role {
                return if role == "admin" || pushes {
                    Ok(())
                } else {
                    Err(AuthError::Forbidden)
                };
            }
        }
        match self.store.device_by_token(token) {
            Some(_) => Ok(()),
            None => Err(AuthError::Unauthorized),
        }
    }

    /// The body of a request whose caller is known (CLAUDE.md invariant 195): a
    /// stranger is refused with its body unread. The caller still authorizes the
    /// request in full afterwards, body and signature included.
    #[allow(clippy::result_large_err)]
    async fn body_of_a_known_caller(
        &self,
        asks: Asks,
        headers: &HeaderMap,
        req: Request,
    ) -> Result<Bytes, Response> {
        self.known_caller(asks, headers)
            .map_err(IntoResponse::into_response)?;
        Bytes::from_request(req, &())
            .await
            .map_err(IntoResponse::into_response)
    }

    /// Authorize a device managing **its own** state (APNs token, activities):
    /// a valid Enclave signature from any paired device (no admin requirement).
    fn authorize_device(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &HeaderMap,
    ) -> Result<Device, AuthError> {
        self.verify_device_signature(method, path, body, headers)
    }
}

/// Which of the three authorizations a route's body waits for.
#[derive(Clone, Copy)]
enum Asks {
    /// [`AppState::authorize_ingest`].
    Ingest,
    /// [`AppState::authorize_mutation`].
    Mutation,
    /// [`AppState::authorize_device`].
    Device,
}

/// The authenticated principal behind an authorized mutation: the org it acts
/// on, and a stable, non-secret `actor` id for the audit trail.
struct Mutator {
    org: String,
    /// `key:<fingerprint>` for an admin org key, or `device:<id>` for a paired
    /// admin device. Never the raw bearer secret.
    actor: String,
    /// The site (gateway) this credential is bound to (invariant 65), from
    /// the org key's [`Principal::site`]. `None` for an OIDC or paired-device
    /// mutator: only the org-key path can name a site, since that is the
    /// credential shape a remote gateway actually holds.
    site: Option<String>,
}

/// A mutation authorization failure, small so it doesn't bloat handler `Result`s.
enum AuthError {
    Unauthorized,
    Forbidden,
    SignatureInvalid,
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        match self {
            AuthError::Unauthorized => unauthorized(),
            AuthError::Forbidden => forbidden(),
            AuthError::SignatureInvalid => error(StatusCode::FORBIDDEN, "signature_invalid"),
        }
    }
}

/// Build the control-plane router.
pub fn app(state: AppState) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/healthz", get(healthz))
        .route("/openapi.json", get(openapi_doc))
        .route("/v1/ingest", post(ingest))
        .route(
            "/v1/provider-failures",
            post(provider_failures).layer(DefaultBodyLimit::max(PROVIDER_FAILURES_MAX_BODY)),
        )
        .route("/v1/runs", get(runs))
        .route("/v1/run-spend", get(run_spend))
        .route("/v1/spend", get(spend))
        .route("/v1/agents", get(agents))
        .route("/v1/units", get(units))
        .route("/v1/owners", get(owners))
        .route("/v1/gateways", get(gateways))
        .route("/v1/savings", get(savings))
        .route("/v1/summary", get(summary))
        .route("/v1/alerts", get(alerts))
        .route("/v1/series", get(series))
        .route("/v1/stream", get(stream))
        .route("/v1/runs/{run}/kill", post(kill))
        .route("/v1/kills", get(kills))
        .route("/v1/runs/{run}/budget", post(set_budget))
        .route("/v1/budgets", get(budgets))
        .route("/v1/units/{id}/budget", post(set_unit_budget))
        .route("/v1/unit-budgets", get(unit_budgets))
        .route("/v1/incidents", get(incidents))
        .route("/v1/incidents/{id}/ack", post(ack_incident))
        .route("/v1/findings", post(external_findings))
        .route("/v1/compliance", get(compliance))
        .route("/v1/compliance/evidence", get(compliance_evidence))
        .route("/v1/audit", get(audit))
        .route("/v1/audit/verify", get(audit_verify))
        .route("/v1/audit/manifest", get(audit_manifest))
        .route("/v1/replay/{run}", get(replay))
        .route("/v1/pair/new", post(pair_new))
        .route("/v1/pair", post(pair))
        .route("/v1/devices/{id}/apns", post(register_apns))
        .route("/v1/devices/{id}/activity", post(register_activity))
        .layer(middleware::from_fn_with_state(state.clone(), cors))
        .with_state(state)
}

async fn healthz() -> &'static str {
    "ok"
}

/// `GET /` — the embedded zero-deploy dashboard (a self-contained vanilla
/// HTML/JS page that calls the API with relative paths).
async fn dashboard() -> Html<&'static str> {
    Html(include_str!("../index.html"))
}

/// `GET /openapi.json` — the API contract. Not itself documented in the spec.
async fn openapi_doc() -> Json<utoipa::openapi::OpenApi> {
    Json(openapi_spec())
}

// ---- request / response bodies -------------------------------------------

#[derive(Deserialize, ToSchema)]
struct IngestBody {
    #[serde(default)]
    records: Vec<CallRecord>,
}

#[derive(Serialize, ToSchema)]
struct IngestResponse {
    accepted: usize,
}

/// The most bytes `POST /v1/provider-failures` reads (invariant 144). A report
/// is a handful of short entries; the route-level limit is checked before the
/// body is collected, so a caller that has not authenticated yet can still
/// make this plane hold no more than this.
pub const PROVIDER_FAILURES_MAX_BODY: usize = 16 * 1024;

/// The most entries one report may carry. A gateway names one upstream and
/// sends one; this leaves room for a fleet-wide collector and no more.
pub const PROVIDER_FAILURES_MAX_ENTRIES: usize = 64;

#[derive(Deserialize, ToSchema)]
struct ProviderFailuresBody {
    #[serde(default)]
    failures: Vec<ProviderFailure>,
    /// A provider's 401 and 403 answers, by the caller that made them
    /// (tokenfuse#312). Counted apart from `failures`: a refused credential is
    /// not the provider's ill health.
    #[serde(default)]
    auth_failures: Vec<ProviderAuthFailure>,
}

/// One caller's refused credentials at one provider since the last report.
#[derive(Deserialize, ToSchema)]
struct ProviderAuthFailure {
    /// As in `failures`.
    provider: String,
    /// The agent that made the calls, `agent://...`, or empty.
    #[serde(default)]
    agent_id: String,
    /// The client key id the calls were made with, or empty.
    #[serde(default)]
    key_id: String,
    /// How many calls the provider answered 401 or 403.
    count: u64,
}

/// One provider's failed calls since the last report.
#[derive(Deserialize, ToSchema)]
struct ProviderFailure {
    /// Who failed, usually the host of the gateway's upstream. Sanitised to
    /// `A-Z a-z 0-9 . _ : -` and cut to 128 characters before it is used.
    provider: String,
    /// How many provider calls failed. Zero is nothing; a value past one
    /// million counts as one million.
    count: u64,
    /// The most recent failure in words, for the incident's summary. Control
    /// characters are removed and it is cut to 160 characters.
    #[serde(default)]
    detail: String,
}

#[derive(Serialize, ToSchema)]
struct ProviderFailuresResponse {
    /// Entries that named a provider and a non-zero count.
    accepted: usize,
}

#[derive(Deserialize, ToSchema)]
struct BudgetBody {
    budget_usd: f64,
}

#[derive(Serialize, ToSchema)]
struct BudgetResponse {
    run: String,
    budget_micros: i64,
}

/// Response for `POST /v1/units/{id}/budget` - same shape as [`BudgetResponse`]
/// with `unit` in place of `run` (docs/20-identity-map.md section 4).
#[derive(Serialize, ToSchema)]
struct UnitBudgetResponse {
    unit: String,
    budget_micros: i64,
}

#[derive(Serialize, ToSchema)]
struct KillResponse {
    killed: String,
}

#[derive(Serialize, ToSchema)]
struct AckResponse {
    acknowledged: String,
}

#[derive(Serialize, ToSchema)]
struct ErrorResponse {
    error: String,
}

#[derive(Deserialize, ToSchema)]
struct PairNewBody {
    /// Role the paired device will have (`admin` | `viewer`); default `admin`.
    role: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct PairNewResponse {
    code: String,
    expires_unix: i64,
}

#[derive(Deserialize, ToSchema)]
struct PairRequest {
    code: String,
    /// Device public key, base64 SEC1/X9.63.
    pubkey_b64: String,
    #[serde(default)]
    platform: String,
    #[serde(default)]
    name: String,
}

#[derive(Serialize, ToSchema)]
struct PairResponse {
    device_id: String,
    org: String,
    role: String,
    device_token: String,
}

#[derive(Deserialize, ToSchema)]
struct ApnsBody {
    /// APNs device token (hex) for push delivery.
    token: String,
}

#[derive(Deserialize, ToSchema)]
struct ActivityBody {
    /// ActivityKit push-to-update token.
    activity_token: String,
    /// The run this Live Activity tracks.
    run_id: String,
}

#[derive(Serialize, ToSchema)]
struct OkResponse {
    ok: bool,
}

/// Result of an audit-chain integrity check. `ok` is `true` for an intact (or
/// empty) chain; otherwise `break_index` is the 0-based position of the first
/// broken link.
#[derive(Serialize, ToSchema)]
struct AuditVerifyResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    break_index: Option<usize>,
}

/// The audit chain as this API publishes it, built from
/// `tokenfuse_core::audit::AuditEntry` at the boundary.
///
/// It used to be a documentation-only mirror: the handlers returned the core
/// type and this struct existed to give `utoipa` something to describe, so the
/// published schema and the actual body agreed only while somebody kept them
/// agreeing by hand. A field added to the core struct appeared in the response
/// and in no schema. Proven rather than feared: adding one to core made
/// `/v1/audit` answer a ninth key that `AuditEntrySchema` never declared.
///
/// Now it is the thing serialised, so the two cannot disagree. Core may grow a
/// field without touching this API, which is what the DTO boundary is for; and
/// a field added HERE fails to compile until `From` fills it.
#[derive(Serialize, ToSchema)]
struct AuditEntrySchema {
    seq: u64,
    ts_millis: i64,
    actor: String,
    action: String,
    subject: String,
    detail: String,
    prev_hash: String,
    entry_hash: String,
}

impl From<&AuditEntry> for AuditEntrySchema {
    fn from(e: &AuditEntry) -> Self {
        Self {
            seq: e.seq,
            ts_millis: e.ts_millis,
            actor: e.actor.clone(),
            action: e.action.clone(),
            subject: e.subject.clone(),
            detail: e.detail.clone(),
            prev_hash: e.prev_hash.clone(),
            entry_hash: e.entry_hash.clone(),
        }
    }
}

/// OpenAPI mirror of `tokenfuse_core::compliance::ControlEvidence` — one
/// control's realized evidence. The `/v1/compliance` handler returns the core
/// type, which serializes identically; the schema lives here (not deriving
/// `ToSchema` in core) to keep `tokenfuse-core` free of the `utoipa` dependency.
#[derive(Serialize, ToSchema)]
struct ControlEvidenceSchema {
    control_id: String,
    title: String,
    /// Honesty classification, serialized lowercase (`enforced`/`partial`/
    /// `documented`).
    #[schema(example = "enforced")]
    enforcement: String,
    /// Watched wire `decision` -> times it fired. `BTreeMap`, not `HashMap`:
    /// core produces one, so this keeps the key order the body has always had.
    decision_counts: BTreeMap<String, u64>,
    /// Watched finding `kind` -> times it appeared. `BTreeMap` for the same
    /// reason.
    finding_counts: BTreeMap<String, u64>,
    /// Cloud incidents aggregating into this control.
    incident_count: u64,
    covered: bool,
    evidence_seen: bool,
}

/// OpenAPI mirror of `tokenfuse_core::compliance::ComplianceReport` — the full
/// evidence pack returned by `/v1/compliance`. Mirrors the core shape exactly
/// (the handler returns the core type). `framework_versions` is a list of
/// `[framework_id, human_name, version_or_retrieval_date]` triples.
#[derive(Serialize, ToSchema)]
struct ComplianceReportSchema {
    /// Standing disclaimer — this is evidence, not a certification.
    generated_note: String,
    /// `[framework_id, human_name, version]` triples the mappings were cited
    /// against.
    framework_versions: Vec<Vec<String>>,
    /// Per-control realized evidence, in catalog order.
    controls: Vec<ControlEvidenceSchema>,
    decisions_total: u64,
    findings_total: u64,
}

impl From<&ControlEvidence> for ControlEvidenceSchema {
    fn from(c: &ControlEvidence) -> Self {
        Self {
            control_id: c.control_id.to_string(),
            title: c.title.to_string(),
            // Matched rather than formatted, so a variant added to core's
            // `Enforcement` fails to compile here and somebody decides what
            // this API should call it. The strings are core's own wire form
            // (`#[serde(rename_all = "lowercase")]`), unchanged.
            enforcement: match c.enforcement {
                Enforcement::Enforced => "enforced",
                Enforcement::Partial => "partial",
                Enforcement::Documented => "documented",
            }
            .to_string(),
            decision_counts: c.decision_counts.clone(),
            finding_counts: c.finding_counts.clone(),
            incident_count: c.incident_count,
            covered: c.covered,
            evidence_seen: c.evidence_seen,
        }
    }
}

impl From<&ComplianceReport> for ComplianceReportSchema {
    fn from(r: &ComplianceReport) -> Self {
        Self {
            generated_note: r.generated_note.to_string(),
            // A 3-tuple and a 3-element Vec serialize to the same JSON array.
            framework_versions: r
                .framework_versions
                .iter()
                .map(|(id, name, version)| {
                    vec![id.to_string(), name.to_string(), version.to_string()]
                })
                .collect(),
            controls: r.controls.iter().map(Into::into).collect(),
            decisions_total: r.decisions_total,
            findings_total: r.findings_total,
        }
    }
}

#[derive(Deserialize, IntoParams)]
struct AlertQuery {
    /// Budget fraction (0..1) to flag at; defaults to the server's `alert_pct`.
    pct: Option<f64>,
}

// ---- handlers -------------------------------------------------------------

/// A gateway pushes a batch of settled calls for its org.
///
/// Authorized by [`AppState::authorize_ingest`]: an org key with role `admin`
/// or `ingest` (invariant 65), or, falling through to
/// [`AppState::authorize_mutation`], a paired admin device or an admin OIDC
/// token - those two are unchanged and still require `admin`. Before the
/// `ingest` role existed this endpoint was admin-only outright, and before
/// that it was authorized with `org_for`, the READ resolver, which accepted
/// any principal that maps to an org: a viewer org key, a paired device token
/// of any role, a viewer-scoped OIDC token. Ingest is a write, and the reason
/// that matters is what the written records then do.
///
/// A record is not inert evidence. Three of them carrying `budget_exceeded`
/// and a `run_id` the caller chose raise a High `budget_exhausted` incident
/// (`Store::ingest_at`), which is exported as a Critical agent-event into the
/// shared NDJSON log and mailed to a human. The same records feed
/// `decision_counts`, which is what `/v1/compliance` and
/// `/v1/compliance/evidence` grade an org's controls from. So the read-only
/// role could page an operator about a budget nothing touched, and produce
/// regulator-facing evidence that a control fired.
///
/// The value-level hardening around this (costs clamped at zero, saturating
/// adds, `is_known_decision`, every map cardinality-bounded) is unchanged and
/// still load-bearing: it defends against the credential that IS allowed
/// here. There is still no gateway-specific credential: an `ingest` key still
/// cannot be told apart from another holder of the same secret, so a record
/// remains untrusted input even from an admin or ingest key (see
/// `Store::ingest`'s honesty note). What invariant 65 DOES add: a key bound to
/// a site (the key spec's 4th segment, `keys.rs`) has every record it pushes
/// attributed to that site by the plane itself, from `Mutator::site`, never
/// from anything in this request's body or headers; an unbound key's records
/// land in the `"unnamed"` bucket (`Store::ingest_from`). This closes the role
/// gap and names the site, not the credential gap.
#[utoipa::path(
    post, path = "/v1/ingest",
    request_body = IngestBody,
    responses(
        (status = 200, description = "records accepted", body = IngestResponse),
        (status = 400, description = "malformed json", body = ErrorResponse),
        (status = 401, description = "unauthorized", body = ErrorResponse),
        (status = 403, description = "admin or ingest role required", body = ErrorResponse),
    ),
    tag = "telemetry"
)]
async fn ingest(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    req: Request,
) -> Response {
    let body = match st.body_of_a_known_caller(Asks::Ingest, &headers, req).await {
        Ok(b) => b,
        Err(refused) => return refused,
    };
    let Mutator { org, site, .. } = match st.authorize_ingest("POST", uri.path(), &body, &headers) {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    let parsed: IngestBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(_) => return bad_json(),
    };
    let accepted = parsed.records.len();
    st.store.ingest_from(&org, site.as_deref(), &parsed.records);
    (StatusCode::OK, Json(IngestResponse { accepted })).into_response()
}

/// A gateway's report of provider calls that failed (invariant 144), folded
/// into ONE `dependency_failed` incident per provider once a provider has
/// failed `TOKENFUSE_CLOUD_INCIDENT_PROVIDER_FAILURES` calls within ten
/// minutes. Same credential as `/v1/ingest` (`admin` or `ingest`), a body of at
/// most 16 KiB and 64 entries. The incident is on the console and the API
/// (`GET /v1/incidents`) and nowhere on the agent-event bus: it names a
/// provider and no agent.
#[utoipa::path(
    post, path = "/v1/provider-failures",
    request_body = ProviderFailuresBody,
    responses(
        (status = 200, description = "failures counted", body = ProviderFailuresResponse),
        (status = 400, description = "malformed json, or more entries than allowed", body = ErrorResponse),
        (status = 401, description = "unauthorized", body = ErrorResponse),
        (status = 403, description = "admin or ingest role required", body = ErrorResponse),
        (status = 413, description = "body larger than 16 KiB"),
    ),
    tag = "telemetry"
)]
async fn provider_failures(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    req: Request,
) -> Response {
    let body = match st.body_of_a_known_caller(Asks::Ingest, &headers, req).await {
        Ok(b) => b,
        Err(refused) => return refused,
    };
    // The site is the one the key is bound to (invariant 65), read from the
    // credential and never from the body, so a key bound to one site cannot
    // report for another.
    let Mutator { org, site, .. } = match st.authorize_ingest("POST", uri.path(), &body, &headers) {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    let parsed: ProviderFailuresBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(_) => return bad_json(),
    };
    if parsed.failures.len() > PROVIDER_FAILURES_MAX_ENTRIES
        || parsed.auth_failures.len() > PROVIDER_FAILURES_MAX_ENTRIES
    {
        return error(StatusCode::BAD_REQUEST, "too many failures in one report");
    }
    let mut accepted = 0usize;
    for f in &parsed.failures {
        if crate::store::provider_label(&f.provider).is_some() && f.count > 0 {
            accepted += 1;
        }
        st.store.note_provider_failures_from(
            &org,
            site.as_deref(),
            &f.provider,
            f.count,
            &f.detail,
        );
    }
    for f in &parsed.auth_failures {
        if crate::store::provider_label(&f.provider).is_some() && f.count > 0 {
            accepted += 1;
        }
        st.store.note_provider_auth_failures_from(
            &org,
            site.as_deref(),
            &f.provider,
            &f.agent_id,
            &f.key_id,
            f.count,
        );
    }
    (StatusCode::OK, Json(ProviderFailuresResponse { accepted })).into_response()
}

/// The caller org's aggregated runs.
#[utoipa::path(
    get, path = "/v1/runs",
    params(RunsQuery),
    responses(
        (status = 200, description = "aggregated runs", body = Vec<RunAgg>),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn runs(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RunsQuery>,
) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    // Say which window was actually applied, and say it in a way an OLDER
    // Cloud cannot fake.
    //
    // `since_millis` arrived in #197. A Cloud without it ignores the query
    // string entirely and returns every run, silently, so a caller asking for
    // seven days gets all of history and has no way to know. It would then
    // label that answer "7 days", which is the exact shape of wrong this estate
    // keeps paying for: a number honest about itself and false about the
    // question.
    //
    // A response header fixes it without breaking the body's shape, and the
    // signal is its ABSENCE: no header means the Cloud does not window, so the
    // caller must not claim one. `none` means the caller asked for everything
    // and got everything, which is different again.
    let applied = match q.since_millis {
        Some(ms) => ms.to_string(),
        None => "none".to_string(),
    };
    (
        StatusCode::OK,
        [(RUNS_WINDOW_HEADER, applied)],
        Json(st.store.runs_since(&org, q.since_millis)),
    )
        .into_response()
}

/// Invariant 75: the spend of the caller SITE's own runs, three fields per
/// run, for a remote gateway's startup run seed (invariant 70).
///
/// `/v1/runs` lists the whole org, so the hub's public entry (stack-k8s
/// invariant 23) answers it 404 at the edge, and a site's gateway seeded
/// nothing: measured 2026-10-05, a run with 2566 uUSD at the hub and a 4500
/// budget admitted a ~2550 call after the site gateway restarted. This route
/// is the narrow read the entry can carry instead.
///
/// Answered only to an ORG KEY BOUND TO A SITE (`keys.rs`'s 4th segment), of
/// any role, and only about runs whose site is that site; the org and the
/// site both come from the key, nothing from the request. Any other
/// credential that this plane knows (an unbound org key of any role, a
/// paired device, an OIDC token) is `403`, never the whole org: the entry
/// cannot tell an admin key from a site key, so the route itself must not
/// answer more than one site's runs whoever calls it. The in-cluster gateway
/// with an unbound key keeps reading `/v1/runs`, which it already may.
#[utoipa::path(
    get, path = "/v1/run-spend",
    params(RunsQuery),
    responses(
        (status = 200, description = "the caller site's runs: run_id, lifetime spend, killed", body = Vec<RunSpend>),
        (status = 401, description = "unauthorized", body = ErrorResponse),
        (status = 403, description = "the credential is not an org key bound to a site", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn run_spend(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<RunsQuery>,
) -> Response {
    let (org, site) = match st.principal_for(&headers) {
        Some(Principal {
            org,
            site: Some(site),
            ..
        }) => (org.clone(), site.clone()),
        Some(_) => return site_key_required(),
        None if st.org_for(&headers).is_some() => return site_key_required(),
        None => return unauthorized(),
    };
    let applied = match q.since_millis {
        Some(ms) => ms.to_string(),
        None => "none".to_string(),
    };
    (
        StatusCode::OK,
        [(RUNS_WINDOW_HEADER, applied)],
        Json(st.store.run_spend_for_site(&org, &site, q.since_millis)),
    )
        .into_response()
}

fn site_key_required() -> Response {
    error(StatusCode::FORBIDDEN, "a key bound to a site is required")
}

/// Names the window `/v1/runs` applied: the epoch-millisecond cutoff, or
/// `none` when the caller asked for every run.
///
/// Absent from a Cloud older than this, which is the point: a caller reads the
/// absence as "this Cloud cannot window" rather than as "no window was needed".
pub const RUNS_WINDOW_HEADER: &str = "x-fuse-runs-window";

/// Optional window for `/v1/runs`.
///
/// Absent means every run this org has, which is what the endpoint did before
/// and what an older caller still gets. Present narrows to runs last seen at or
/// after the timestamp.
///
/// **It selects runs, not spend.** Each run's totals stay its lifetime totals,
/// so a long-running run that predates the window brings all of its spend with
/// it. `Store::runs_since` explains why, and any caller that renders this must
/// label it "runs active in the window" rather than "spend in the window".
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
struct RunsQuery {
    since_millis: Option<i64>,
}

/// The caller org's spend over the last N UTC days, per agent.
///
/// The only read here that answers a PERIOD. `/v1/runs` and `/v1/agents` fold
/// per run over each run's whole life, so no filter on them can say what a week
/// cost; this sums day buckets.
///
/// `days_covered` is not decoration: a store up for three days cannot answer
/// thirty, and a smaller total returned silently reads as a quiet month.
#[utoipa::path(
    get, path = "/v1/spend",
    params(SpendQuery),
    responses(
        (status = 200, description = "spend over the requested period", body = WindowSpend),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn spend(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SpendQuery>,
) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    let days = q
        .days
        .unwrap_or(DEFAULT_SPEND_DAYS)
        .clamp(1, MAX_SPEND_DAYS);
    (
        StatusCode::OK,
        Json(st.store.spend_window(&org, days, now_millis())),
    )
        .into_response()
}

/// How many UTC days `/v1/spend` sums. Whole days ending today, so `days=1` is
/// TODAY so far rather than the last twenty-four hours; a caller that renders
/// it as "24h" is overstating by up to a day.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
struct SpendQuery {
    days: Option<i64>,
}

/// A month, matching the period an operator most often asks for first.
const DEFAULT_SPEND_DAYS: i64 = 30;

/// Clamped rather than refused, and clamped to the store's own retention so the
/// endpoint cannot promise a period the fold does not keep.
const MAX_SPEND_DAYS: i64 = 400;

/// The caller org's per-agent spend rollup, highest spend first. The
/// empty-string agent is the unattributed bucket.
#[utoipa::path(
    get, path = "/v1/agents",
    responses(
        (status = 200, description = "aggregated agents, highest spend first", body = Vec<AgentAgg>),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn agents(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    (StatusCode::OK, Json(st.store.agents(&org))).into_response()
}

/// The caller org's per-unit spend rollup, highest month-to-date spend first
/// (all-time spend as the tie-break; docs/20-identity-map.md section 4). A
/// run with no resolved unit rolls up under the literal `"unassigned"`
/// bucket, never a blank one. Each row carries both all-time totals and the
/// `month`/`month_spent_microusd`/`month_calls` month-to-date columns - the
/// UTC-calendar-month window the `/v1/unit-budgets` caps are enforced
/// against (see `UnitAgg`).
#[utoipa::path(
    get, path = "/v1/units",
    responses(
        (status = 200, description = "aggregated units, highest month-to-date spend first; unmapped spend rolls up under \"unassigned\"; month_* columns cover the current UTC calendar month", body = Vec<UnitAgg>),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn units(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    (StatusCode::OK, Json(st.store.units(&org))).into_response()
}

/// The caller org's spend rolled up by the human each run answers to, highest
/// spend first.
///
/// The owner is the unit's configured owner when the gateway's identity map
/// names one (the record's `owner`, #295), else the root `user://` principal
/// of the delegation chain the gateway forwards; a run with neither rolls up
/// under the literal `"unassigned"` rather than being dropped. Unlike
/// `/v1/units` there are no `month_*` columns, and that absence is
/// deliberate: nothing budgets a person, so a monthly figure here would
/// mirror no enforcement (see `OwnerAgg`).
#[utoipa::path(
    get, path = "/v1/owners",
    responses(
        (status = 200, description = "aggregated owners, highest spend first; runs with no unit owner and no human in their delegation chain roll up under \"unassigned\"", body = Vec<OwnerAgg>),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    security(("bearer" = [])),
    tag = "reads",
)]
async fn owners(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    (StatusCode::OK, Json(st.store.owners(&org))).into_response()
}

/// The caller org's per-site (gateway) ingest rollup, most-recently-heard-from
/// first (invariant 65).
///
/// The site names the CREDENTIAL that pushed, never anything in a record: a
/// key bound to a site by its spec's 4th segment (`keys.rs`) has every push
/// it makes attributed there; an unbound key's pushes land under the literal
/// `"unnamed"`. Reads like the other reads here - any org-key role, a paired
/// device, or (when configured) OIDC, via `org_for` - so a viewer or an
/// `ingest` key may both watch this.
///
/// `last_push_millis` is when this plane last HEARD from the site (its own
/// clock, set at ingest time), the figure to read a silent site from - see
/// the dashboard's five-minute "silent" label. `last_record_millis` is the
/// newest call TIMESTAMP the site has ever reported, which is descriptive
/// only and not trusted for liveness (a gateway's own clock is not trusted for
/// that, invariant 65).
#[utoipa::path(
    get, path = "/v1/gateways",
    responses(
        (status = 200, description = "aggregated sites (gateways), most-recently-heard-from first; an unbound key's pushes roll up under \"unnamed\"", body = Vec<GatewayAgg>),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn gateways(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    (StatusCode::OK, Json(st.store.gateways(&org))).into_response()
}

/// The caller org's FinOps savings: budget-protection blocked (avoided) spend,
/// semantic-cache savings, and model-router savings, plus their total.
#[utoipa::path(
    get, path = "/v1/savings",
    responses(
        (status = 200, description = "org FinOps savings totals", body = SavingsSummary),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn savings(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    (StatusCode::OK, Json(st.store.savings(&org))).into_response()
}

/// Org-wide totals.
#[utoipa::path(
    get, path = "/v1/summary",
    responses(
        (status = 200, description = "org totals", body = Summary),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn summary(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    (StatusCode::OK, Json(st.store.summary(&org))).into_response()
}

/// Runs at or above the alert threshold of their central budget.
#[utoipa::path(
    get, path = "/v1/alerts",
    params(AlertQuery),
    responses(
        (status = 200, description = "runs near or over budget", body = Vec<Alert>),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn alerts(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AlertQuery>,
) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    let pct = q
        .pct
        .filter(|p| *p > 0.0 && *p <= 1.0)
        .unwrap_or(st.alert_pct);
    (StatusCode::OK, Json(st.store.alerts(&org, pct))).into_response()
}

#[derive(Deserialize, IntoParams)]
struct SeriesQuery {
    /// Scope to a single run; omit for the whole org.
    run: Option<String>,
    /// Time span back from now, e.g. `1h`, `24h`, `30m` (default `1h`).
    window: Option<String>,
    /// Bucket width, e.g. `60s`, `5m` (default `60s`).
    step: Option<String>,
}

/// Burn-rate buckets over a time window, for whatever renders the burn chart.
#[utoipa::path(
    get, path = "/v1/series",
    params(SeriesQuery),
    responses(
        (status = 200, description = "time buckets, oldest first", body = Vec<SeriesBucket>),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn series(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SeriesQuery>,
) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    // Clamp to sane bounds before the store ever sees them — belt-and-braces
    // alongside `Store::series`'s own `MAX_SERIES_BUCKETS` cap, so a request
    // like `?window=2592000s&step=1ms` can't even ask for an absurd bucket
    // count in the first place.
    let window = parse_duration_ms(q.window.as_deref())
        .unwrap_or(3_600_000)
        .min(MAX_SERIES_WINDOW_MS);
    let step = parse_duration_ms(q.step.as_deref())
        .unwrap_or(60_000)
        .max(MIN_SERIES_STEP_MS);
    let buckets = st
        .store
        .series(&org, q.run.as_deref(), window, step, now_millis());
    (StatusCode::OK, Json(buckets)).into_response()
}

/// Floor on `/v1/series`'s `step` — a step below one second buys no
/// meaningful resolution for a burn-rate chart and is exactly the lever the
/// bucket-explosion DoS pulls (`step=1ms`).
const MIN_SERIES_STEP_MS: i64 = 1_000;

/// Ceiling on `/v1/series`'s `window` — 30 days comfortably covers any sane
/// burn-rate lookback; pairing this with the step floor keeps the requested
/// bucket count in the low thousands, well under `Store::MAX_SERIES_BUCKETS`.
const MAX_SERIES_WINDOW_MS: i64 = 30 * 24 * 3_600_000;

/// `GET /v1/stream` — Server-Sent Events of live changes for the caller's org
/// (`run_update`, `kill`, `budget`), with a 25 s keep-alive. Not in the OpenAPI
/// document (SSE). Replaces client polling.
async fn stream(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    let events = BroadcastStream::new(st.store.subscribe()).filter_map(move |ev| match ev {
        Ok(e) if e.org() == org => Some(Ok::<Event, Infallible>(
            Event::default()
                .event(e.event_name())
                .json_data(&e)
                .unwrap_or_default(),
        )),
        _ => None,
    });
    Sse::new(events)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(25))
                .text("ping"),
        )
        .into_response()
}

/// Mark a run killed (admin only). Gateways poll `/v1/kills` and hard-stop it.
#[utoipa::path(
    post, path = "/v1/runs/{run}/kill",
    params(("run" = String, Path, description = "run id")),
    responses(
        (status = 200, description = "run killed", body = KillResponse),
        (status = 401, description = "unauthorized", body = ErrorResponse),
        (status = 403, description = "admin role required", body = ErrorResponse),
    ),
    tag = "mutations"
)]
async fn kill(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Path(run): Path<String>,
) -> Response {
    let Mutator { org, actor, .. } = match st.authorize_mutation("POST", uri.path(), b"", &headers)
    {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    // Mutation + audit entry under ONE store write-lock acquisition — see
    // `Store::kill_audited`'s doc for why the two-call form (mutate, then
    // `audit_append`) leaves a window where a crash/autosave can persist the
    // kill with no matching audit entry.
    st.store.kill_audited(&org, &run, &actor);
    (StatusCode::OK, Json(KillResponse { killed: run })).into_response()
}

/// Run ids this org has killed (gateways poll this).
#[utoipa::path(
    get, path = "/v1/kills",
    responses(
        (status = 200, description = "killed run ids", body = Vec<String>),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "mutations"
)]
async fn kills(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    (StatusCode::OK, Json(st.store.kills(&org))).into_response()
}

/// Set a central budget for a run (admin only). Gateways poll `/v1/budgets`.
#[utoipa::path(
    post, path = "/v1/runs/{run}/budget",
    params(("run" = String, Path, description = "run id")),
    request_body = BudgetBody,
    responses(
        (status = 200, description = "budget set", body = BudgetResponse),
        (status = 400, description = "malformed json", body = ErrorResponse),
        (status = 401, description = "unauthorized", body = ErrorResponse),
        (status = 403, description = "admin role required", body = ErrorResponse),
    ),
    tag = "mutations"
)]
async fn set_budget(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Path(run): Path<String>,
    req: Request,
) -> Response {
    let body = match st
        .body_of_a_known_caller(Asks::Mutation, &headers, req)
        .await
    {
        Ok(b) => b,
        Err(refused) => return refused,
    };
    let Mutator { org, actor, .. } =
        match st.authorize_mutation("POST", uri.path(), &body, &headers) {
            Ok(m) => m,
            Err(e) => return e.into_response(),
        };
    let parsed: BudgetBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(_) => return bad_json(),
    };
    let micros = (parsed.budget_usd * 1e6) as i64;
    // Mutation + audit entry under ONE store write-lock acquisition — see
    // `Store::set_budget_audited`'s doc.
    st.store.set_budget_audited(&org, &run, micros, &actor);
    (
        StatusCode::OK,
        Json(BudgetResponse {
            run,
            budget_micros: micros,
        }),
    )
        .into_response()
}

/// This org's run → budget-micros overrides (gateways poll this).
#[utoipa::path(
    get, path = "/v1/budgets",
    responses(
        (status = 200, description = "run → budget micros"),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "mutations"
)]
async fn budgets(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    (StatusCode::OK, Json(st.store.budgets(&org))).into_response()
}

/// Set a central monthly budget for a unit (admin only;
/// docs/20-identity-map.md section 4). Gateways poll `/v1/unit-budgets`.
#[utoipa::path(
    post, path = "/v1/units/{id}/budget",
    params(("id" = String, Path, description = "unit id")),
    request_body = BudgetBody,
    responses(
        (status = 200, description = "unit budget set", body = UnitBudgetResponse),
        (status = 400, description = "malformed json", body = ErrorResponse),
        (status = 401, description = "unauthorized", body = ErrorResponse),
        (status = 403, description = "admin role required", body = ErrorResponse),
    ),
    tag = "mutations"
)]
async fn set_unit_budget(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Path(unit): Path<String>,
    req: Request,
) -> Response {
    let body = match st
        .body_of_a_known_caller(Asks::Mutation, &headers, req)
        .await
    {
        Ok(b) => b,
        Err(refused) => return refused,
    };
    let Mutator { org, actor, .. } =
        match st.authorize_mutation("POST", uri.path(), &body, &headers) {
            Ok(m) => m,
            Err(e) => return e.into_response(),
        };
    let parsed: BudgetBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(_) => return bad_json(),
    };
    let micros = (parsed.budget_usd * 1e6) as i64;
    // Mutation + audit entry under ONE store write-lock acquisition - see
    // `Store::set_unit_budget_audited`'s doc.
    st.store
        .set_unit_budget_audited(&org, &unit, micros, &actor);
    (
        StatusCode::OK,
        Json(UnitBudgetResponse {
            unit,
            budget_micros: micros,
        }),
    )
        .into_response()
}

/// This org's unit → budget-micros overrides (gateways poll this every 3s;
/// see `crates/gateway/src/cloudsink.rs::spawn_unit_budget_poller`). A
/// separate endpoint from `/v1/budgets` on purpose (docs/20-identity-map.md
/// section 4): that payload is a flat `run_id -> i64` map old gateways parse
/// verbatim, so it cannot grow a nested key without breaking them.
#[utoipa::path(
    get, path = "/v1/unit-budgets",
    responses(
        (status = 200, description = "unit → budget micros"),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "mutations"
)]
async fn unit_budgets(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    (StatusCode::OK, Json(st.store.unit_budgets(&org))).into_response()
}

/// The caller org's open incidents, most-recently-seen first. Readable by any
/// role (viewer or admin), like the other read endpoints.
#[utoipa::path(
    get, path = "/v1/incidents",
    responses(
        (status = 200, description = "open incidents, newest first", body = Vec<Incident>),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn incidents(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    (StatusCode::OK, Json(st.store.incidents(&org))).into_response()
}

/// One finding as another service in the stack reports it. The field names
/// are Idryx's generic webhook payload verbatim (`internal/sink/webhook.go`),
/// so that service needs no adapter and no change at all: it is pointed at
/// this path and keeps posting exactly what it already posts to a SIEM.
#[derive(Deserialize, ToSchema)]
struct ExternalFinding {
    /// The detector that fired, e.g. `agent_shadow_tool`, `data_exfiltration`.
    detector: String,
    /// What it fired about. An `agent://` identity is attributed as the agent,
    /// which is what puts the finding on that agent's row in the pocket app.
    identity: String,
    /// `info` | `low` | `medium` | `high` | `critical`. Anything else is
    /// rejected rather than guessed at: severity decides whether the phone
    /// treats this as something still running or a soft heads-up, so a typo
    /// must not silently become the safest-looking answer.
    severity: String,
    #[serde(default)]
    time: Option<String>,
    #[serde(default)]
    summary: String,
}

#[derive(Serialize, ToSchema)]
struct ExternalFindingsResponse {
    accepted: usize,
}

/// `POST /v1/findings`: accept detections this plane did not make.
///
/// Admin-gated through the same `authorize_mutation` every other write uses.
/// This asserts an incident outright, rather than submitting evidence that
/// thresholds still have to agree with, so it is the higher authority of the
/// two writes. `/v1/ingest` was the ungated counter-example here until
/// 2026-08-05; the distinction turned out not to hold, because three ingested
/// records are enough to make the thresholds agree, so both are admin-gated
/// now and this route is simply the more direct way to say the same thing.
#[utoipa::path(
    post, path = "/v1/findings",
    request_body = Vec<ExternalFinding>,
    responses((status = 200, description = "Findings recorded", body = ExternalFindingsResponse)),
    tag = "incidents"
)]
async fn external_findings(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Query(params): Query<ExternalFindingParams>,
    req: Request,
) -> Response {
    let body = match st
        .body_of_a_known_caller(Asks::Mutation, &headers, req)
        .await
    {
        Ok(b) => b,
        Err(refused) => return refused,
    };
    let Mutator { org, actor, .. } =
        match st.authorize_mutation("POST", uri.path(), &body, &headers) {
            Ok(m) => m,
            Err(e) => return e.into_response(),
        };
    let findings: Vec<ExternalFinding> = match serde_json::from_slice(&body) {
        Ok(f) => f,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("bad findings payload: {e}") })),
            )
                .into_response()
        }
    };
    // A finding may not name an incident id in the space the provider detector
    // reserves (invariant 144). Checked for the whole report before any of it
    // is recorded, so a refused report records nothing.
    if findings
        .iter()
        .any(|f| crate::store::is_reserved_incident_id(&f.detector, &f.identity))
    {
        return error(
            StatusCode::BAD_REQUEST,
            "that detector and identity name an incident this plane files itself",
        );
    }
    let source = sanitize_source(params.source.as_deref());
    let now = now_millis();
    let mut accepted = 0usize;
    for f in findings {
        let Some(severity) = parse_severity(&f.severity) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": format!("unknown severity {:?}", f.severity)
                })),
            )
                .into_response();
        };
        // The detector's own stamp is accepted but deliberately not used. A
        // finding's clock belongs to whichever service reported it, and
        // trusting it would let a skewed or hostile reporter place an incident
        // in the past, ahead of the queue's ordering or outside a dedup
        // window. Arrival time is a fact this plane knows; `time` stays in the
        // payload only so a reporter needs no adapter to talk to this route.
        let _ = &f.time;
        let ts = now;
        if st
            .store
            .record_external_finding(&org, &actor, finding_input(&source, &f, severity, ts))
            .is_ok()
        {
            accepted += 1;
        }
    }
    (StatusCode::OK, Json(ExternalFindingsResponse { accepted })).into_response()
}

/// Assemble the store's input from the wire shape, in one place, so the two
/// never drift apart silently.
fn finding_input<'a>(
    source: &'a str,
    f: &'a ExternalFinding,
    severity: tokenfuse_core::Severity,
    ts_millis: i64,
) -> crate::store::FindingInput<'a> {
    crate::store::FindingInput {
        source,
        detector: &f.detector,
        severity,
        subject: &f.identity,
        summary: &f.summary,
        ts_millis,
    }
}

#[derive(Deserialize)]
struct ExternalFindingParams {
    /// Who is reporting, e.g. `?source=idryx`.
    ///
    /// It lives in the URL rather than the body precisely so the reporting
    /// service needs no code change: an operator points Idryx's existing
    /// webhook sink at `/v1/findings?source=idryx` and that service keeps
    /// posting exactly what it already posts to a SIEM. It is a LABEL, not a
    /// credential: the credential is the bearer, and which credential actually
    /// filed each finding is written to the audit trail, where identity
    /// belongs. The label only has to be readable, because an operator reading
    /// "idryx" learns something an opaque key id would never tell them.
    source: Option<String>,
}

/// Keep the label short, lowercase and boring: it is rendered on a phone next
/// to a kill button, and it is attacker-influenced in the sense that anyone
/// with an admin credential picks it.
fn sanitize_source(raw: Option<&str>) -> String {
    let cleaned: String = raw
        .unwrap_or("external")
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "external".to_string()
    } else {
        cleaned
    }
}

fn parse_severity(s: &str) -> Option<tokenfuse_core::Severity> {
    match s.trim().to_ascii_lowercase().as_str() {
        "info" => Some(tokenfuse_core::Severity::Info),
        "low" => Some(tokenfuse_core::Severity::Low),
        "medium" => Some(tokenfuse_core::Severity::Medium),
        "high" => Some(tokenfuse_core::Severity::High),
        "critical" => Some(tokenfuse_core::Severity::Critical),
        _ => None,
    }
}

/// Acknowledge an incident (admin only). Sets `acknowledged = true`.
#[utoipa::path(
    post, path = "/v1/incidents/{id}/ack",
    params(("id" = String, Path, description = "incident id")),
    responses(
        (status = 200, description = "incident acknowledged", body = AckResponse),
        (status = 401, description = "unauthorized", body = ErrorResponse),
        (status = 403, description = "admin role required", body = ErrorResponse),
        (status = 404, description = "unknown incident", body = ErrorResponse),
    ),
    tag = "mutations"
)]
async fn ack_incident(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Path(id): Path<String>,
) -> Response {
    let Mutator { org, actor, .. } = match st.authorize_mutation("POST", uri.path(), b"", &headers)
    {
        Ok(m) => m,
        Err(e) => return e.into_response(),
    };
    // Mutation + audit entry under ONE store write-lock acquisition — see
    // `Store::ack_incident_audited`'s doc. Preserves not-found → 404: no audit
    // entry is written when the incident id doesn't exist.
    if st.store.ack_incident_audited(&org, &id, &actor) {
        (StatusCode::OK, Json(AckResponse { acknowledged: id })).into_response()
    } else {
        error(StatusCode::NOT_FOUND, "unknown incident")
    }
}

/// The caller org's compliance evidence pack: the control catalog projected
/// against the org's live decision + incident evidence. Readable by any role
/// (like the other reads).
///
/// The cloud path has **incident** evidence but no **finding** evidence: MCP
/// scans aren't ingested to the control plane, so the findings map is empty
/// here. This is the exact mirror of the CLI path (`compute_compliance`), which
/// has scan findings but no incidents — both are honest partial views, and both
/// go through the same `compute_compliance_from_counts` kernel.
#[utoipa::path(
    get, path = "/v1/compliance",
    responses(
        (status = 200, description = "compliance evidence pack", body = ComplianceReportSchema),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn compliance(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    // Findings map is intentionally empty: scans aren't ingested to the plane
    // (see the fn doc). Incident evidence comes from the folded incident kinds.
    let report = tokenfuse_core::compliance::compute_compliance_from_counts(
        tokenfuse_core::compliance::CATALOG,
        &st.store.decision_counts(&org),
        &std::collections::BTreeMap::new(),
        &st.store.incident_kind_counts(&org),
    );
    (StatusCode::OK, Json(ComplianceReportSchema::from(&report))).into_response()
}

/// Honesty classification for one control in the regulator evidence pack
/// (`/v1/compliance/evidence`), decided from THIS org's live data, not a
/// static catalog claim: `Enforced` only when the org has produced concrete
/// evidence the control fired; `Partial` when the mechanism is caveated (see
/// `evidence_status`) or an integrity check itself failed; `Documented`
/// otherwise (implemented and described, but no evidence yet for this org).
/// Serialized as the bare variant name (`"Enforced"` / `"Partial"` /
/// `"Documented"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
enum EvidenceStatus {
    Enforced,
    Partial,
    Documented,
}

/// One control's entry in a regulator evidence-pack framework section: the
/// TokenFuse control plus the external clause it is cited against, honestly
/// graded, and the concrete signal the grade was decided from.
#[derive(Debug, Clone, Serialize, ToSchema)]
struct EvidenceControl {
    control: String,
    status: EvidenceStatus,
    evidence: String,
}

/// A regulator evidence pack: the same live decision/incident/audit data
/// behind `/v1/compliance`, additionally mapped to three external framework
/// sections and honestly graded per control (see `EvidenceStatus`). Read-only
/// and additive: this changes no stored state and does not affect
/// enforcement; it exists so an operator can hand a regulator a mapped,
/// evidence-backed view without the `/v1/compliance` contract itself moving.
#[derive(Debug, Clone, Serialize, ToSchema)]
struct EvidencePackResponse {
    /// Standing disclaimer, shared with `/v1/compliance`: evidence, not a
    /// certification.
    generated_note: &'static str,
    org: String,
    eu_ai_act: Vec<EvidenceControl>,
    /// US Federal Reserve SR 11-7 model-risk-management guidance.
    sr_11_7: Vec<EvidenceControl>,
    soc2: Vec<EvidenceControl>,
    /// Whether this org's audit chain verifies end-to-end right now (see
    /// `Store::audit_verify`).
    audit_chain_verified: bool,
    /// 0-based index of the first broken link, when `audit_chain_verified` is
    /// `false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_break_index: Option<usize>,
    audit_entries: u64,
    decisions_total: u64,
    incidents_total: u64,
}

/// A regulator evidence pack: the org's live decision/incident/audit evidence
/// mapped to three external framework sections (EU AI Act, US SR 11-7
/// model-risk guidance, SOC 2) and honestly graded per control. A second view
/// over data `/v1/compliance` already exposes, never a new signal and never a
/// mutation; see `EvidenceStatus`'s doc for exactly how a grade is decided.
/// Readable by any role, like the other reads.
#[utoipa::path(
    get, path = "/v1/compliance/evidence",
    responses(
        (status = 200, description = "regulator evidence pack", body = EvidencePackResponse),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn compliance_evidence(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };

    let decision_counts = st.store.decision_counts(&org);
    let incident_kind_counts = st.store.incident_kind_counts(&org);
    // Same kernel `/v1/compliance` uses, so the two endpoints never drift on
    // what "this control observed evidence" means.
    let report = compute_compliance_from_counts(
        CATALOG,
        &decision_counts,
        &std::collections::BTreeMap::new(),
        &incident_kind_counts,
    );
    let evidence_by_id: HashMap<&str, &ControlEvidence> =
        report.controls.iter().map(|c| (c.control_id, c)).collect();

    let audit_entries = st.store.audit(&org);
    let audit_result = st.store.audit_verify(&org);
    let (audit_status, audit_evidence) = audit_chain_status(audit_entries.len(), audit_result);

    let mut eu_ai_act = catalog_section("EU-AI-ACT", &evidence_by_id);
    eu_ai_act.push(audit_control(
        "Art. 12 (Record-keeping)",
        audit_status,
        &audit_evidence,
    ));

    let mut soc2 = catalog_section("SOC2", &evidence_by_id);
    soc2.push(audit_control(
        "CC7.2 (System Monitoring)",
        audit_status,
        &audit_evidence,
    ));

    let sr_11_7 = vec![
        model_use_controls(&decision_counts),
        ongoing_monitoring(&incident_kind_counts),
        audit_control(
            "Governance, Policies, and Controls",
            audit_status,
            &audit_evidence,
        ),
    ];

    let (audit_chain_verified, audit_break_index) = match audit_result {
        Ok(()) => (true, None),
        Err(i) => (false, Some(i)),
    };

    let body = EvidencePackResponse {
        generated_note: DISCLAIMER,
        org,
        eu_ai_act,
        sr_11_7,
        soc2,
        audit_chain_verified,
        audit_break_index,
        audit_entries: audit_entries.len() as u64,
        decisions_total: decision_counts.values().sum(),
        incidents_total: incident_kind_counts.values().sum(),
    };
    (StatusCode::OK, Json(body)).into_response()
}

/// Project `CATALOG`'s controls that cite `framework_id` into evidence-pack
/// entries. A nominally `Enforced` catalog control is honestly downgraded to
/// `Documented` when this org has produced no concrete evidence for it yet
/// (see `evidence_status`): the evidence pack cites what actually happened
/// for THIS org, not what the catalog nominally wires up.
///
/// `TF.AUDIT` is skipped here: its catalog entry predates this org's shipped
/// tamper-evident chain (the catalog text still says the hash chain "is not
/// yet implemented", which is stale now that `crates/core/src/audit.rs` and
/// `crates/cloud/src/audit_sign.rs` implement it). Rather than repeat that
/// stale claim, every section's audit-chain entry is computed straight from
/// the live chain instead (`audit_control`), which is a strictly stronger,
/// fresher signal than the static catalog text.
fn catalog_section(
    framework_id: &str,
    evidence_by_id: &HashMap<&str, &ControlEvidence>,
) -> Vec<EvidenceControl> {
    let mut out = Vec::new();
    for c in CATALOG {
        if c.control_id == "TF.AUDIT" {
            continue;
        }
        for fw in c.frameworks {
            if fw.0 != framework_id {
                continue;
            }
            let Some(ce) = evidence_by_id.get(c.control_id).copied() else {
                continue;
            };
            out.push(EvidenceControl {
                control: format!("{} ({}) - {}", c.control_id, c.title, fw.1),
                status: evidence_status(ce),
                evidence: control_evidence_text(ce),
            });
        }
    }
    out
}

/// Honest per-org status for one catalog control's realized evidence. A
/// `Partial`/`Documented` catalog classification is never upgraded (this pack
/// makes no claim the codebase itself doesn't make); an `Enforced`
/// classification is held down to `Documented` unless this org's live data
/// actually shows the control firing (`evidence_seen`): wired but silent does
/// not earn `Enforced` in a pack whose whole point is proving it ran.
fn evidence_status(ce: &ControlEvidence) -> EvidenceStatus {
    match ce.enforcement {
        Enforcement::Documented => EvidenceStatus::Documented,
        Enforcement::Partial => EvidenceStatus::Partial,
        Enforcement::Enforced if ce.evidence_seen => EvidenceStatus::Enforced,
        Enforcement::Enforced => EvidenceStatus::Documented,
    }
}

/// Render a control's watched decision/finding/incident counts as a short,
/// human-readable evidence string, e.g. `"budget_exceeded=3, incidents=1"`.
fn control_evidence_text(ce: &ControlEvidence) -> String {
    let mut bits: Vec<String> = ce
        .decision_counts
        .iter()
        .chain(ce.finding_counts.iter())
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    if ce.incident_count > 0 {
        bits.push(format!("incidents={}", ce.incident_count));
    }
    if bits.is_empty() {
        "no watched signal for this org yet".to_string()
    } else {
        bits.join(", ")
    }
}

/// Live status + evidence text for the tamper-evident audit chain, shared by
/// all three framework sections' audit-chain entry (only the external
/// citation differs per section, via `audit_control`'s `citation` argument).
/// `entries == 0` reads `Documented` (nothing recorded yet, so "verifies"
/// would be vacuous); a verified, non-empty chain reads `Enforced`; a BROKEN
/// chain reads `Partial`, never `Enforced` (the assurance failed) and never
/// silently `Documented` either (the detector did run, and did catch
/// something, which is itself evidence the control is live).
fn audit_chain_status(entries: usize, verify: Result<(), usize>) -> (EvidenceStatus, String) {
    match verify {
        Ok(()) if entries > 0 => (
            EvidenceStatus::Enforced,
            format!("audit chain verifies intact over {entries} entries"),
        ),
        Ok(()) => (
            EvidenceStatus::Documented,
            "audit chain configured; no mutations recorded yet".to_string(),
        ),
        Err(i) => (
            EvidenceStatus::Partial,
            format!(
                "audit chain verification FAILED at entry {i} of {entries}; integrity compromised"
            ),
        ),
    }
}

/// Build one framework section's audit-chain entry from a precomputed
/// `audit_chain_status` result, varying only the cited external clause.
fn audit_control(citation: &str, status: EvidenceStatus, evidence: &str) -> EvidenceControl {
    EvidenceControl {
        control: format!("TF.AUDIT (Tamper-evident audit trail) - {citation}"),
        status,
        evidence: evidence.to_string(),
    }
}

/// SR 11-7 "Model Development, Implementation, and Use": the runtime limits
/// that bound what a model/agent is allowed to spend or do (budget breaker,
/// loop breaker, operator kill-switch).
fn model_use_controls(
    decision_counts: &std::collections::BTreeMap<String, u64>,
) -> EvidenceControl {
    let watched = ["budget_exceeded", "loop_detected", "killed"];
    let bits: Vec<String> = watched
        .iter()
        .map(|k| format!("{k}={}", decision_counts.get(*k).copied().unwrap_or(0)))
        .collect();
    let seen = watched
        .iter()
        .any(|k| decision_counts.get(*k).copied().unwrap_or(0) > 0);
    EvidenceControl {
        control: "SR 11-7 Model Development, Implementation, and Use - runtime spend/behavior \
                  limits (budget breaker, loop breaker, kill-switch)"
            .to_string(),
        status: if seen {
            EvidenceStatus::Enforced
        } else {
            EvidenceStatus::Documented
        },
        evidence: bits.join(", "),
    }
}

/// SR 11-7 "Model Validation": ongoing performance/anomaly monitoring, from
/// the cloud's own incident detectors (budget exhaustion, sustained loops,
/// spend spikes, fanout explosions).
fn ongoing_monitoring(
    incident_kind_counts: &std::collections::BTreeMap<String, u64>,
) -> EvidenceControl {
    let seen: u64 = incident_kind_counts.values().sum();
    let bits: Vec<String> = incident_kind_counts
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    EvidenceControl {
        control: "SR 11-7 Model Validation - ongoing performance/anomaly monitoring (cloud \
                  incident detectors)"
            .to_string(),
        status: if seen > 0 {
            EvidenceStatus::Enforced
        } else {
            EvidenceStatus::Documented
        },
        evidence: if bits.is_empty() {
            "no incidents recorded for this org yet".to_string()
        } else {
            bits.join(", ")
        },
    }
}

/// The caller org's tamper-evident audit trail of control-plane mutations,
/// oldest first. Readable by any role (like the other reads).
#[utoipa::path(
    get, path = "/v1/audit",
    responses(
        (status = 200, description = "audit chain, oldest first", body = Vec<AuditEntrySchema>),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn audit(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    let chain: Vec<AuditEntrySchema> = st.store.audit(&org).iter().map(Into::into).collect();
    (StatusCode::OK, Json(chain)).into_response()
}

/// Verify the caller org's audit chain end-to-end: `{ok:true}` when intact, else
/// `{ok:false, break_index:N}` at the first broken link.
#[utoipa::path(
    get, path = "/v1/audit/verify",
    responses(
        (status = 200, description = "chain integrity", body = AuditVerifyResponse),
        (status = 401, description = "unauthorized", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn audit_verify(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    let body = match st.store.audit_verify(&org) {
        Ok(()) => AuditVerifyResponse {
            ok: true,
            break_index: None,
        },
        Err(i) => AuditVerifyResponse {
            ok: false,
            break_index: Some(i),
        },
    };
    (StatusCode::OK, Json(body)).into_response()
}

/// A cryptographically-signed manifest over the caller org's audit chain tip:
/// an ES256 signature (server P-256 key) an auditor can verify offline to prove
/// the log ended at this entry, unaltered. Readable by any role (like the other
/// audit reads). When no signing key is configured the server returns
/// `404 {"error":"audit manifest signing not configured"}` (never a `500`);
/// the rest of the audit trail is unaffected.
///
/// With `TOKENFUSE_CLOUD_AUDIT_SIGNER=keyryx` keyryx custody signs, the
/// manifest names its `kid`, and a manifest keyryx did not sign is never
/// served: an unreachable or refusing keyryx, or an answer that does not
/// verify, is `503` saying why (invariant 130).
#[utoipa::path(
    get, path = "/v1/audit/manifest",
    responses(
        (status = 200, description = "signed manifest over the chain tip", body = AuditManifest),
        (status = 401, description = "unauthorized", body = ErrorResponse),
        (status = 404, description = "manifest signing not configured", body = ErrorResponse),
        (status = 503, description = "keyryx did not sign this manifest (unreachable, refusing, or answering with a signature that does not verify); nothing unsigned is served", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn audit_manifest(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    if let Some(signer) = st.audit_keyryx.as_ref() {
        let tip = st.store.audit_tip(&org);
        return match signer.manifest(&org, tip, now_millis()).await {
            Ok(manifest) => (StatusCode::OK, Json(manifest)).into_response(),
            Err(not_signed) => {
                tracing::warn!(
                    org = %org,
                    keyryx = signer.base_url(),
                    key = signer.key_name(),
                    "audit manifest not signed: {}",
                    not_signed.detail
                );
                error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &format!("audit manifest not signed: {}", not_signed.reason),
                )
            }
        };
    }
    let Some(key) = st.audit_signing_key.as_ref() else {
        return error(
            StatusCode::NOT_FOUND,
            "audit manifest signing not configured",
        );
    };
    let manifest = st.store.audit_manifest(&org, key, now_millis());
    (StatusCode::OK, Json(manifest)).into_response()
}

/// Replay of one run: its ordered agent-event timeline (if
/// `TOKENFUSE_CLOUD_REPLAY_EVENTS` is configured), joined with the run's
/// incidents and any audit-chain entries that reference it. `RunAgg` is an
/// aggregate only, with no ordered per-call list, so the timeline itself
/// comes from the append-only agent-event NDJSON export (see
/// `crate::replay`), not the in-memory store. Read-only: no enforcement or
/// stored state changes. The run must belong to the caller's org or this
/// 404s (never leaks whether a run id exists for a different org).
#[utoipa::path(
    get, path = "/v1/replay/{run}",
    params(("run" = String, Path, description = "run id")),
    responses(
        (status = 200, description = "ordered replay of one run", body = ReplayResponse),
        (status = 401, description = "unauthorized", body = ErrorResponse),
        (status = 404, description = "unknown run for this org", body = ErrorResponse),
    ),
    tag = "reads"
)]
async fn replay(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(run): Path<String>,
) -> Response {
    let Some(org) = st.org_for(&headers) else {
        return unauthorized();
    };
    // Scope to the caller's own org BEFORE returning anything about `run`, so
    // a run id belonging to a different org 404s exactly like an unknown one.
    if !st.store.run_belongs_to_org(&org, &run) {
        return error(StatusCode::NOT_FOUND, "unknown run");
    }

    let (events, malformed_skipped) = match st.replay_events_path.as_deref() {
        Some(path) => read_run_events(path, &run),
        None => (Vec::new(), 0),
    };
    let event_count = events.len();

    let incidents: Vec<Incident> = st
        .store
        .incidents(&org)
        .into_iter()
        .filter(|i| i.run_id.as_deref() == Some(run.as_str()))
        .collect();

    // Every audited mutation records what it acted on as `subject` (a kill or
    // budget change's subject is the run id itself; see `Store::kill_audited`
    // / `Store::set_budget_audited`).
    let audit: Vec<AuditEntrySchema> = st
        .store
        .audit(&org)
        .iter()
        .filter(|e| e.subject == run)
        .map(Into::into)
        .collect();

    (
        StatusCode::OK,
        Json(ReplayResponse {
            run_id: run,
            configured: st.replay_events_path.is_some(),
            events,
            event_count,
            malformed_skipped,
            incidents,
            audit,
        }),
    )
        .into_response()
}

/// Response body for `GET /v1/replay/{run}`.
#[derive(Serialize, ToSchema)]
struct ReplayResponse {
    run_id: String,
    /// Whether `TOKENFUSE_CLOUD_REPLAY_EVENTS` is configured on this server
    /// (independent of whether any events matched this run).
    configured: bool,
    /// This run's agent-events, ts-ascending.
    events: Vec<ReplayEvent>,
    event_count: usize,
    /// NDJSON lines in the configured file that failed to parse (skipped, not
    /// counted as this run's events).
    malformed_skipped: usize,
    /// This run's open incidents (see `Store::incidents`).
    incidents: Vec<Incident>,
    /// Audit-chain entries whose subject is this run (e.g. kills, budget
    /// changes), oldest first.
    audit: Vec<AuditEntrySchema>,
}

/// Issue a one-time pairing code (admin org key). The dashboard renders it as a
/// QR the app scans.
#[utoipa::path(
    post, path = "/v1/pair/new",
    request_body = PairNewBody,
    responses(
        (status = 200, description = "pairing code (valid 10 min)", body = PairNewResponse),
        (status = 401, description = "unauthorized", body = ErrorResponse),
        (status = 403, description = "admin role required", body = ErrorResponse),
    ),
    tag = "pairing"
)]
async fn pair_new(State(st): State<AppState>, headers: HeaderMap, req: Request) -> Response {
    let org = match st.admin_org_key(&headers) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let body = match Bytes::from_request(req, &()).await {
        Ok(b) => b,
        Err(refused) => return refused.into_response(),
    };
    // Role is optional; default admin, only admin/viewer allowed.
    let role = match serde_json::from_slice::<PairNewBody>(&body) {
        Ok(b) => b.role.unwrap_or_else(|| "admin".to_string()),
        Err(_) if body.is_empty() => "admin".to_string(),
        Err(_) => return bad_json(),
    };
    if role != "admin" && role != "viewer" {
        return error(StatusCode::BAD_REQUEST, "role must be admin or viewer");
    }
    let code = devices::pairing_code();
    let expires_unix = now_unix() + 600;
    st.store.create_pairing(&code, &org, &role, expires_unix);
    (StatusCode::OK, Json(PairNewResponse { code, expires_unix })).into_response()
}

/// Redeem a pairing code with a device public key. No bearer auth — the code is
/// the credential. Returns the device's identity and its read token.
#[utoipa::path(
    post, path = "/v1/pair",
    request_body = PairRequest,
    responses(
        (status = 200, description = "device registered", body = PairResponse),
        (status = 400, description = "invalid or expired code / bad json", body = ErrorResponse),
    ),
    tag = "pairing"
)]
async fn pair(State(st): State<AppState>, body: Bytes) -> Response {
    let req: PairRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => return bad_json(),
    };
    let device_id = devices::random_hex(16);
    let device_token = devices::random_hex(32);
    // A new device joining the org is a control-plane change. The device
    // self-redeemed (no bearer auth — the code was the credential), so the
    // actor is the device itself; the admin authorization happened earlier at
    // `pair/new`. Device registration + its `control.pair` audit entry are
    // folded into ONE store write-lock acquisition — see
    // `Store::redeem_pairing_audited`'s doc.
    match st.store.redeem_pairing_audited(
        &req.code,
        now_unix(),
        device_id,
        device_token.clone(),
        req.pubkey_b64,
        req.name,
        req.platform,
    ) {
        Some(dev) => (
            StatusCode::OK,
            Json(PairResponse {
                device_id: dev.device_id,
                org: dev.org,
                role: dev.role,
                device_token,
            }),
        )
            .into_response(),
        None => error(StatusCode::BAD_REQUEST, "invalid or expired pairing code"),
    }
}

/// Register/refresh a device's APNs token (device-signed; `{id}` must be the
/// signing device).
#[utoipa::path(
    post, path = "/v1/devices/{id}/apns",
    params(("id" = String, Path, description = "device id")),
    request_body = ApnsBody,
    responses(
        (status = 200, description = "token registered", body = OkResponse),
        (status = 403, description = "signature invalid / not this device", body = ErrorResponse),
        (status = 404, description = "unknown device", body = ErrorResponse),
    ),
    tag = "devices"
)]
async fn register_apns(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let body = match st.body_of_a_known_caller(Asks::Device, &headers, req).await {
        Ok(b) => b,
        Err(refused) => return refused,
    };
    let device = match st.authorize_device("POST", uri.path(), &body, &headers) {
        Ok(d) => d,
        Err(e) => return e.into_response(),
    };
    if device.device_id != id {
        return error(StatusCode::FORBIDDEN, "signature_invalid");
    }
    let req: ApnsBody = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => return bad_json(),
    };
    if st.store.set_apns_token(&id, &req.token) {
        (StatusCode::OK, Json(OkResponse { ok: true })).into_response()
    } else {
        error(StatusCode::NOT_FOUND, "unknown device")
    }
}

/// Register a Live Activity push token for a run (device-signed).
#[utoipa::path(
    post, path = "/v1/devices/{id}/activity",
    params(("id" = String, Path, description = "device id")),
    request_body = ActivityBody,
    responses(
        (status = 200, description = "activity registered", body = OkResponse),
        (status = 403, description = "signature invalid / not this device", body = ErrorResponse),
    ),
    tag = "devices"
)]
async fn register_activity(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let body = match st.body_of_a_known_caller(Asks::Device, &headers, req).await {
        Ok(b) => b,
        Err(refused) => return refused,
    };
    let device = match st.authorize_device("POST", uri.path(), &body, &headers) {
        Ok(d) => d,
        Err(e) => return e.into_response(),
    };
    if device.device_id != id {
        return error(StatusCode::FORBIDDEN, "signature_invalid");
    }
    let req: ActivityBody = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => return bad_json(),
    };
    st.store
        .register_activity(&device.org, &req.run_id, &req.activity_token);
    (StatusCode::OK, Json(OkResponse { ok: true })).into_response()
}

// ---- helpers --------------------------------------------------------------

/// The bearer token from the `Authorization` header (with or without `Bearer `).
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get("authorization")?.to_str().ok()?;
    let token = raw.strip_prefix("Bearer ").unwrap_or(raw).trim();
    (!token.is_empty()).then_some(token)
}

/// A stable, non-secret actor id for an API key: `key:` + the first 12 hex
/// chars of `sha256(token)`. The raw key is a bearer *secret*, so it must never
/// land in the audit trail; the fingerprint identifies *which* key acted
/// without leaking it (and is stable across restarts).
fn key_actor(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    let mut out = String::from("key:");
    for b in digest.iter().take(6) {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// A request header value as a `&str`, if present and valid UTF-8.
fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parse a duration like `1h`, `30m`, `60s`, `500ms`; a bare number is seconds.
fn parse_duration_ms(s: Option<&str>) -> Option<i64> {
    let s = s?.trim();
    if s.is_empty() {
        return None;
    }
    let (num, mult) = if let Some(v) = s.strip_suffix("ms") {
        (v, 1)
    } else if let Some(v) = s.strip_suffix('s') {
        (v, 1000)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60_000)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3_600_000)
    } else {
        (s, 1000)
    };
    num.trim()
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0)
        .map(|n| n * mult)
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// ---- shared responses -----------------------------------------------------

/// A JSON error envelope `{ "error": … }` with the given status.
fn error(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(ErrorResponse {
            error: message.to_string(),
        }),
    )
        .into_response()
}

fn unauthorized() -> Response {
    error(StatusCode::UNAUTHORIZED, "invalid api key")
}

fn forbidden() -> Response {
    error(StatusCode::FORBIDDEN, "admin role required")
}

fn bad_json() -> Response {
    error(StatusCode::BAD_REQUEST, "bad json")
}

/// Let the standalone (Next.js) dashboard, served from another origin, call the
/// API from the browser. Auth is a Bearer token rather than a cookie, but an
/// open origin would still let any page an operator visits read the fleet with
/// the key the operator stored, so an origin is answered only when the
/// operator's list (or, unset, loopback) names it (invariant 131). The answer
/// varies with `Origin` in every case, so a cache never serves one origin's
/// answer to another.
async fn cors(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let allowed = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .filter(|origin| state.cors.allows(origin))
        .map(str::to_string);
    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        set_cors_headers(resp.headers_mut(), allowed.as_deref());
        return resp;
    }
    let mut resp = next.run(req).await;
    set_cors_headers(resp.headers_mut(), allowed.as_deref());
    resp
}

/// Vary on Origin always; grant the origin only when it was allowed.
fn set_cors_headers(headers: &mut HeaderMap, allowed: Option<&str>) {
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    let Some(origin) = allowed else {
        return;
    };
    if let Ok(value) = HeaderValue::from_str(origin) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
    }
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("authorization, content-type"),
    );
}
