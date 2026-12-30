//! Per-node HTTP server: exposes the raft RPC endpoints that [`crate::net_http`]
//! calls between peers, plus a small management + application API.
//!
//! Endpoints:
//! * `POST /raft/append`   · `POST /raft/vote` · `POST /raft/snapshot` — raft RPCs
//! * `POST /mgmt/init`     — initialize the cluster with the configured members
//! * `GET  /mgmt/metrics`  — `{ id, leader, state }` summary
//! * `POST /api/write`     — submit a `Request` (routed by raft to the leader)
//! * `GET  /api/read/{run}`— local (eventually-consistent) read of a run
//! * `GET  /healthz`

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Request as HttpRequest, State};
use axum::http::{header::AUTHORIZATION, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response as AxumResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use openraft::error::{InstallSnapshotError, RaftError};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::{BasicNode, Raft};
use serde::{Deserialize, Serialize};

use crate::net_http::{ask, HttpNetwork, NoAnswer, Peers};
use crate::redbstore::{open_node_db, RedbLogStore, RedbStateMachineStore};
use crate::store::{LedgerReader, LogStore, StateMachineStore};
use crate::types::{NodeId, Request, Response, RunState, TypeConfig};

/// A raft node reachable over HTTP: its `Raft` handle, a read handle for local
/// (eventually-consistent) reads, and the peer map it was built with.
pub struct HttpNode {
    pub id: NodeId,
    pub raft: Raft<TypeConfig>,
    pub sm: Arc<dyn LedgerReader>,
    pub peers: Peers,
    /// Shared cluster token. When set, every endpoint except `/healthz` requires
    /// `Authorization: Bearer <token>`, and this node presents it to peers.
    pub token: Option<Arc<str>>,
}

impl HttpNode {
    /// Build a node with **in-memory** storage (fast; state lost on restart).
    /// `peers` maps every member id (including this one) to its base URL.
    /// `token`, if set, secures every endpoint except `/healthz`.
    pub async fn build(
        id: NodeId,
        peers: Peers,
        token: Option<String>,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        let config = Arc::new(crate::node_config().validate()?);
        let sm = StateMachineStore::default();
        let network = HttpNetwork::with_token(peers.clone(), token.clone());
        let raft = Raft::new(id, config, network, LogStore::default(), sm.clone()).await?;
        Ok(Arc::new(Self {
            id,
            raft,
            sm: Arc::new(sm),
            peers,
            token: token.map(Arc::from),
        }))
    }

    /// Build a node with **durable** redb storage under `dir` — budgets survive a
    /// process restart. One redb file per node (`<dir>/node-<id>.redb`).
    pub async fn build_durable(
        id: NodeId,
        peers: Peers,
        dir: impl AsRef<std::path::Path>,
        token: Option<String>,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        let config = Arc::new(crate::node_config().validate()?);
        let db = open_node_db(dir, id)?;
        let log = RedbLogStore::new(db.clone())?;
        let sm = RedbStateMachineStore::new(db)?;
        let network = HttpNetwork::with_token(peers.clone(), token.clone());
        let raft = Raft::new(id, config, network, log, sm.clone()).await?;
        Ok(Arc::new(Self {
            id,
            raft,
            sm: Arc::new(sm),
            peers,
            token: token.map(Arc::from),
        }))
    }

    /// Initialize the cluster with the configured members (call on exactly one
    /// node). Each member's address travels in its `BasicNode`, so nodes can be
    /// reached from the replicated membership. Returns `Ok` on success or if it
    /// was already initialized.
    pub async fn init(&self) -> Result<(), String> {
        let members: BTreeMap<NodeId, BasicNode> = self
            .peers
            .iter()
            .map(|(&i, url)| (i, BasicNode::new(url)))
            .collect();
        self.raft
            .initialize(members)
            .await
            .map_err(|e| e.to_string())
    }

    /// Initialize a single-voter cluster (just this node). Grow it afterwards
    /// with [`add_learner`](Self::add_learner) + [`change_membership`].
    pub async fn init_single(&self) -> Result<(), String> {
        let url = self.peers.get(&self.id).cloned().unwrap_or_default();
        let members = BTreeMap::from([(self.id, BasicNode::new(url))]);
        self.raft
            .initialize(members)
            .await
            .map_err(|e| e.to_string())
    }

    /// Add a learner (a node that replicates but does not vote) at `addr`,
    /// blocking until it catches up. Promote it to a voter with
    /// [`change_membership`](Self::change_membership).
    pub async fn add_learner(&self, id: NodeId, addr: &str) -> Result<(), String> {
        self.raft
            .add_learner(id, BasicNode::new(addr), true)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Set the voter set (join/leave). Learners not in the set are demoted;
    /// call `add_learner` first for any new voter.
    pub async fn change_membership(&self, voters: BTreeSet<NodeId>) -> Result<(), String> {
        self.raft
            .change_membership(voters, false)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// **Linearizable** read of a run: confirms leadership + a committed read
    /// index before reading, and forwards to the leader if this node is a
    /// follower. Stronger than [`sm.read_run`](crate::store::LedgerReader), which
    /// is an eventually-consistent local read.
    pub async fn read_run_linearizable(&self, run: &str) -> Result<Option<RunState>, String> {
        self.read_run_linearizable_within(run, ANSWER_LIMIT).await
    }

    /// The same with a limit of the caller's on this node's own wait for a quorum.
    pub async fn read_run_linearizable_within(
        &self,
        run: &str,
        limit: Duration,
    ) -> Result<Option<RunState>, String> {
        use openraft::error::{CheckIsLeaderError, ForwardToLeader, RaftError};
        match quorum_within(limit, self.raft.ensure_linearizable()).await? {
            Ok(_) => Ok(self.sm.read_run(run).await),
            Err(RaftError::APIError(CheckIsLeaderError::ForwardToLeader(ForwardToLeader {
                leader_id: Some(leader),
                ..
            }))) if leader != self.id => match self.peers.get(&leader) {
                Some(base) => {
                    let tok = self.token.as_ref().map(|t| t.to_string());
                    match Client::with_token(base.clone(), tok).read_linear(run).await {
                        Ok(inner) => inner,
                        Err(e) => Err(e.to_string()),
                    }
                }
                None => Err(format!("no address for leader {leader}")),
            },
            Err(e) => Err(e.to_string()),
        }
    }

    /// Submit a write, transparently forwarding to the current leader over HTTP
    /// if this node is a follower. Returns the applied [`Response`] or a
    /// human-readable error. This keeps all openraft error handling inside the
    /// cluster crate so embedders (the gateway) need only its public API.
    pub async fn submit(&self, req: Request) -> Result<Response, String> {
        self.submit_within(req, WriteLimits::default()).await
    }

    /// The same with limits of the caller's: on this node's own wait for a quorum, and on
    /// the answer of the leader it forwards to.
    pub async fn submit_within(
        &self,
        req: Request,
        limits: WriteLimits,
    ) -> Result<Response, String> {
        use openraft::error::{ClientWriteError, RaftError};
        let limit = limits.of(&req);
        match quorum_within(limit, self.raft.client_write(req.clone())).await? {
            Ok(r) => Ok(r.data),
            Err(RaftError::APIError(ClientWriteError::ForwardToLeader(f))) => match f.leader_id {
                Some(leader) if leader != self.id => match self.peers.get(&leader) {
                    Some(base) => {
                        let tok = self.token.as_ref().map(|t| t.to_string());
                        let leader = Client::with_token(base.clone(), tok);
                        match leader.write_within(&req, limit).await {
                            Ok(inner) => inner,
                            Err(e) => Err(e.to_string()),
                        }
                    }
                    None => Err(format!("no address for leader {leader}")),
                },
                _ => Err("no leader elected".into()),
            },
            Err(e) => Err(e.to_string()),
        }
    }
}

/// A compact, serde-friendly view of a node's raft metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsSummary {
    pub id: NodeId,
    pub leader: Option<NodeId>,
    pub state: String,
}

/// Reject requests without a valid `Authorization: Bearer <token>` when the node
/// has a cluster token configured. `/healthz` is exempt (mounted separately).
async fn require_auth(
    State(n): State<Arc<HttpNode>>,
    req: HttpRequest,
    next: Next,
) -> AxumResponse {
    match &n.token {
        None => next.run(req).await,
        Some(tok) => {
            let ok = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|h| h.to_str().ok())
                .map(|h| h == format!("Bearer {tok}"))
                .unwrap_or(false);
            if ok {
                next.run(req).await
            } else {
                (StatusCode::UNAUTHORIZED, "unauthorized").into_response()
            }
        }
    }
}

/// Build the axum router for a node. All endpoints except `/healthz` require the
/// cluster token (when one is configured).
pub fn router(node: Arc<HttpNode>) -> Router {
    let protected = Router::new()
        .route("/raft/append", post(r_append))
        .route("/raft/vote", post(r_vote))
        .route("/raft/snapshot", post(r_snapshot))
        .route("/mgmt/init", post(m_init))
        .route("/mgmt/init-single", post(m_init_single))
        .route("/mgmt/add-learner", post(m_add_learner))
        .route("/mgmt/change-membership", post(m_change_membership))
        .route("/mgmt/metrics", get(m_metrics))
        .route("/api/write", post(a_write))
        .route("/api/read/{run}", get(a_read))
        .route("/api/read-linear/{run}", get(a_read_linear))
        .route_layer(middleware::from_fn_with_state(node.clone(), require_auth))
        .with_state(node.clone());
    let public = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .with_state(node);
    protected.merge(public)
}

/// Bind `addr` and serve this node until the process exits.
pub async fn serve(node: Arc<HttpNode>, addr: SocketAddr) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    serve_on(node, listener).await
}

/// Serve this node on an already-bound listener (useful for tests that bind to
/// an OS-assigned `:0` port before wiring up the peer map).
pub async fn serve_on(
    node: Arc<HttpNode>,
    listener: tokio::net::TcpListener,
) -> std::io::Result<()> {
    let limits = inbound_limits()?;
    tokenfuse_inbound::serve(listener, router(node), limits, std::future::pending()).await;
    Ok(())
}

/// How long this server waits for a slow client (gateway CLAUDE.md invariant 189).
fn inbound_limits() -> std::io::Result<tokenfuse_inbound::Limits> {
    tokenfuse_inbound::Limits::from_env()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
}

/// Serve this node over TLS, within the same limits. The handshake has axum-server's own,
/// ten seconds.
async fn serve_over_tls(
    node: Arc<HttpNode>,
    addr: SocketAddr,
    config: rustls::ServerConfig,
) -> std::io::Result<()> {
    let limits = inbound_limits()?;
    let config = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(config));
    let mut server =
        axum_server::bind_rustls(addr, config).map(|inner| WatchedAcceptor { inner, limits });
    tokenfuse_inbound::configure(server.http_builder(), limits);
    server
        .serve(tokenfuse_inbound::bounded(router(node), limits).into_make_service())
        .await
}

/// An acceptor whose connections are [`tokenfuse_inbound::Watched`].
#[derive(Clone)]
struct WatchedAcceptor<A> {
    inner: A,
    limits: tokenfuse_inbound::Limits,
}

impl<I, S, A> axum_server::accept::Accept<I, S> for WatchedAcceptor<A>
where
    A: axum_server::accept::Accept<I, S>,
    A::Future: Send + 'static,
{
    type Stream = tokenfuse_inbound::Watched<A::Stream>;
    type Service = A::Service;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send,
        >,
    >;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let accepted = self.inner.accept(stream, service);
        let limits = self.limits;
        Box::pin(async move {
            let (stream, service) = accepted.await?;
            Ok((tokenfuse_inbound::Watched::new(stream, limits), service))
        })
    }
}

/// Serve this node over **HTTPS** with the given PEM cert + key. Peer/admin URLs
/// must then use `https://`; clients trust the cert via a public CA or
/// `TOKENFUSE_CLUSTER_CA`.
pub async fn serve_tls(
    node: Arc<HttpNode>,
    addr: SocketAddr,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
) -> std::io::Result<()> {
    crate::tls::install_crypto_provider();
    let server_config = crate::tls::server_config(&cert_pem, &key_pem, None)?;
    serve_over_tls(node, addr, server_config).await
}

/// Serve over **mutual TLS**: in addition to presenting `cert_pem`/`key_pem`, the
/// server *requires* every peer to present a client certificate signed by
/// `client_ca_pem`. Combined with the bearer token this gives cryptographic peer
/// authentication for the raft mesh — an unauthenticated TCP client can't even
/// complete the handshake. Peers must set `TOKENFUSE_CLUSTER_CLIENT_CERT/_KEY`.
pub async fn serve_mtls(
    node: Arc<HttpNode>,
    addr: SocketAddr,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    client_ca_pem: Vec<u8>,
) -> std::io::Result<()> {
    crate::tls::install_crypto_provider();
    let server_config = crate::tls::server_config(&cert_pem, &key_pem, Some(&client_ca_pem))?;
    serve_over_tls(node, addr, server_config).await
}

// ---- raft RPC endpoints ---------------------------------------------------

async fn r_append(
    State(n): State<Arc<HttpNode>>,
    Json(rpc): Json<AppendEntriesRequest<TypeConfig>>,
) -> Json<Result<AppendEntriesResponse<NodeId>, RaftError<NodeId>>> {
    Json(n.raft.append_entries(rpc).await)
}

async fn r_vote(
    State(n): State<Arc<HttpNode>>,
    Json(rpc): Json<VoteRequest<NodeId>>,
) -> Json<Result<VoteResponse<NodeId>, RaftError<NodeId>>> {
    Json(n.raft.vote(rpc).await)
}

async fn r_snapshot(
    State(n): State<Arc<HttpNode>>,
    Json(rpc): Json<InstallSnapshotRequest<TypeConfig>>,
) -> Json<Result<InstallSnapshotResponse<NodeId>, RaftError<NodeId, InstallSnapshotError>>> {
    Json(n.raft.install_snapshot(rpc).await)
}

// ---- management endpoints -------------------------------------------------

async fn m_init(State(n): State<Arc<HttpNode>>) -> Json<Result<(), String>> {
    Json(n.init().await)
}

async fn m_init_single(State(n): State<Arc<HttpNode>>) -> Json<Result<(), String>> {
    Json(n.init_single().await)
}

#[derive(Deserialize)]
struct AddLearner {
    id: NodeId,
    addr: String,
}

async fn m_add_learner(
    State(n): State<Arc<HttpNode>>,
    Json(body): Json<AddLearner>,
) -> Json<Result<(), String>> {
    Json(n.add_learner(body.id, &body.addr).await)
}

async fn m_change_membership(
    State(n): State<Arc<HttpNode>>,
    Json(voters): Json<BTreeSet<NodeId>>,
) -> Json<Result<(), String>> {
    Json(n.change_membership(voters).await)
}

async fn m_metrics(State(n): State<Arc<HttpNode>>) -> Json<MetricsSummary> {
    let m = n.raft.metrics().borrow().clone();
    Json(MetricsSummary {
        id: n.id,
        leader: m.current_leader,
        state: format!("{:?}", m.state),
    })
}

// ---- application endpoints ------------------------------------------------

async fn a_write(
    State(n): State<Arc<HttpNode>>,
    Json(req): Json<Request>,
) -> Json<Result<Response, String>> {
    let limit = WriteLimits::default().of(&req);
    Json(match quorum_within(limit, n.raft.client_write(req)).await {
        Ok(written) => written.map(|r| r.data).map_err(|e| e.to_string()),
        Err(why) => Err(why),
    })
}

async fn a_read(State(n): State<Arc<HttpNode>>, Path(run): Path<String>) -> Json<Option<RunState>> {
    Json(n.sm.read_run(&run).await)
}

async fn a_read_linear(
    State(n): State<Arc<HttpNode>>,
    Path(run): Path<String>,
) -> Json<Result<Option<RunState>, String>> {
    Json(n.read_run_linearizable(&run).await)
}

// ---- thin client (for the demo binary and tests) --------------------------

/// How long a node may take to answer a read or a write. A write that a follower passes to
/// a silent leader ends by it, and the gateway then does what it does for any cluster that
/// cannot be asked (`raft_ledger`): a leader is replaced within a second, so ten is an
/// outage and not a slow election.
pub const ANSWER_LIMIT: Duration = Duration::from_secs(10);

/// The same for a management call. Adding a node waits until it has caught up.
pub const MANAGEMENT_LIMIT: Duration = Duration::from_secs(600);

/// The same for a settle. No call waits for one, and one that is lost leaves its reservation
/// open and its spend uncounted for the life of the run, so it is given time to outlast an
/// outage.
pub const SETTLE_LIMIT: Duration = Duration::from_secs(600);

/// How long a write may take, by what it is.
#[derive(Debug, Clone, Copy)]
pub struct WriteLimits {
    /// An open or a reserve: a call waits for it.
    pub answer: Duration,
    pub settle: Duration,
}

impl Default for WriteLimits {
    fn default() -> Self {
        WriteLimits {
            answer: ANSWER_LIMIT,
            settle: SETTLE_LIMIT,
        }
    }
}

impl WriteLimits {
    fn of(&self, req: &Request) -> Duration {
        match req {
            Request::Settle { .. } => self.settle,
            Request::Open { .. } | Request::Reserve { .. } => self.answer,
        }
    }
}

/// `asked`, which waits for a quorum, or an error after `limit`. A leader that lost its
/// quorum goes on believing that it leads, and waits without end.
async fn quorum_within<T>(
    limit: Duration,
    asked: impl std::future::Future<Output = T>,
) -> Result<T, String> {
    tokio::time::timeout(limit, asked)
        .await
        .map_err(|_| format!("no quorum within {limit:?}"))
}

/// A minimal HTTP client for a node's management + application API. Every call ends within
/// [`ANSWER_LIMIT`], [`SETTLE_LIMIT`] or [`MANAGEMENT_LIMIT`].
pub struct Client {
    base: String,
    http: reqwest::Client,
    token: Option<String>,
}

impl Client {
    pub fn new(base: impl Into<String>) -> Self {
        Self::with_token(base, None)
    }

    /// `token`, if set, is sent as `Authorization: Bearer <token>` on every call.
    pub fn with_token(base: impl Into<String>, token: Option<String>) -> Self {
        Self {
            base: base.into(),
            http: crate::net_http::build_client(),
            token,
        }
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        let b = self.http.post(format!("{}{}", self.base, path));
        match &self.token {
            Some(t) => b.bearer_auth(t),
            None => b,
        }
    }

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        let b = self.http.get(format!("{}{}", self.base, path));
        match &self.token {
            Some(t) => b.bearer_auth(t),
            None => b,
        }
    }

    pub async fn init(&self) -> Result<Result<(), String>, NoAnswer> {
        ask(self.post("/mgmt/init"), MANAGEMENT_LIMIT).await
    }

    pub async fn init_single(&self) -> Result<Result<(), String>, NoAnswer> {
        ask(self.post("/mgmt/init-single"), MANAGEMENT_LIMIT).await
    }

    pub async fn add_learner(
        &self,
        id: NodeId,
        addr: &str,
    ) -> Result<Result<(), String>, NoAnswer> {
        let body = serde_json::json!({ "id": id, "addr": addr });
        ask(self.post("/mgmt/add-learner").json(&body), MANAGEMENT_LIMIT).await
    }

    pub async fn change_membership(
        &self,
        voters: &BTreeSet<NodeId>,
    ) -> Result<Result<(), String>, NoAnswer> {
        ask(
            self.post("/mgmt/change-membership").json(voters),
            MANAGEMENT_LIMIT,
        )
        .await
    }

    pub async fn metrics(&self) -> Result<MetricsSummary, NoAnswer> {
        ask(self.get("/mgmt/metrics"), ANSWER_LIMIT).await
    }

    pub async fn write(&self, req: &Request) -> Result<Result<Response, String>, NoAnswer> {
        self.write_within(req, WriteLimits::default().of(req)).await
    }

    /// The same with a limit of the caller's.
    pub async fn write_within(
        &self,
        req: &Request,
        limit: Duration,
    ) -> Result<Result<Response, String>, NoAnswer> {
        ask(self.post("/api/write").json(req), limit).await
    }

    pub async fn read(&self, run: &str) -> Result<Option<RunState>, NoAnswer> {
        ask(self.get(&format!("/api/read/{run}")), ANSWER_LIMIT).await
    }

    pub async fn read_linear(
        &self,
        run: &str,
    ) -> Result<Result<Option<RunState>, String>, NoAnswer> {
        ask(self.get(&format!("/api/read-linear/{run}")), ANSWER_LIMIT).await
    }
}
