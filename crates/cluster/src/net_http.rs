//! Cross-process raft transport over HTTP.
//!
//! `HttpNetwork` is a [`RaftNetworkFactory`] that resolves a target node id to a
//! peer base URL and POSTs the three raft RPCs as JSON to that peer's
//! [`crate::server`] endpoints. This is what lets a cluster form across separate
//! processes / machines instead of only in one process (see [`crate::network`]
//! for the in-process router used by tests and the single-binary demo).
//!
//! Wire contract (must match `crate::server`):
//! * `POST {peer}/raft/append`   → `Result<AppendEntriesResponse, RaftError>`
//! * `POST {peer}/raft/vote`     → `Result<VoteResponse, RaftError>`
//! * `POST {peer}/raft/snapshot` → `Result<InstallSnapshotResponse, RaftError<_, InstallSnapshotError>>`

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use openraft::error::{InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::BasicNode;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::types::{NodeId, TypeConfig};

/// Maps node id → peer base URL (e.g. `http://127.0.0.1:5001`).
pub type Peers = Arc<BTreeMap<NodeId, String>>;

/// HTTP raft network factory shared by all replication tasks on a node.
#[derive(Clone)]
pub struct HttpNetwork {
    peers: Peers,
    client: reqwest::Client,
    token: Option<Arc<str>>,
}

impl HttpNetwork {
    pub fn new(peers: Peers) -> Self {
        Self::with_token(peers, None)
    }

    /// `token`, if set, is sent as `Authorization: Bearer <token>` on every peer
    /// RPC (must match the peers' `TOKENFUSE_CLUSTER_TOKEN`).
    pub fn with_token(peers: Peers, token: Option<String>) -> Self {
        Self {
            peers,
            client: build_client(),
            token: token.map(Arc::from),
        }
    }
}

/// How long a connection to a peer may take, TLS included (gateway CLAUDE.md invariant 189).
pub const CONNECT_LIMIT: Duration = Duration::from_secs(5);

/// The most bytes of one answer of a peer that are held. The largest is one run's state.
pub const MAX_ANSWER_BYTES: usize = 4 * 1024 * 1024;

/// Why a peer gave no answer. The words never carry the peer's URL, which may hold a
/// credential in its user info.
#[derive(Debug)]
pub struct NoAnswer(String);

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NoAnswer {}

/// Send `request` and read its answer, within `limit` and [`MAX_ANSWER_BYTES`].
pub(crate) async fn ask<T: DeserializeOwned>(
    request: reqwest::RequestBuilder,
    limit: Duration,
) -> Result<T, NoAnswer> {
    let lost = |e: reqwest::Error| {
        NoAnswer(if e.is_timeout() && !e.is_connect() {
            format!("the peer did not answer within {limit:?}")
        } else {
            format!("the peer could not be asked: {}", e.without_url())
        })
    };
    let mut answer = request.timeout(limit).send().await.map_err(lost)?;
    let mut body = Vec::new();
    while let Some(piece) = answer.chunk().await.map_err(lost)? {
        if body.len() + piece.len() > MAX_ANSWER_BYTES {
            return Err(NoAnswer(format!(
                "the peer's answer is over the {MAX_ANSWER_BYTES}-byte cap"
            )));
        }
        body.extend_from_slice(&piece);
    }
    serde_json::from_slice(&body).map_err(|e| {
        // The error quotes what it did not expect, so it is not for the caller's text.
        tracing::debug!("a peer's answer could not be read: {e}");
        NoAnswer("the peer's answer is not JSON of the expected shape".into())
    })
}

/// Build a reqwest client (rustls). If `TOKENFUSE_CLUSTER_CA` points at a PEM
/// file, trust it too — so nodes can use a self-signed cluster CA for `https://`.
/// Public deployments with CA-signed certs need no extra config.
///
/// For **mutual TLS**, `TOKENFUSE_CLUSTER_CLIENT_CERT` + `_CLIENT_KEY` (PEM) make
/// this node present a client certificate on every peer RPC, so an mTLS peer
/// (`serve_mtls`) accepts it. Missing/unreadable files degrade to no client cert.
pub fn build_client() -> reqwest::Client {
    let ca = std::env::var("TOKENFUSE_CLUSTER_CA")
        .ok()
        .and_then(|path| std::fs::read(path).ok());
    let identity = match (
        std::env::var("TOKENFUSE_CLUSTER_CLIENT_CERT"),
        std::env::var("TOKENFUSE_CLUSTER_CLIENT_KEY"),
    ) {
        (Ok(cert_path), Ok(key_path)) if !cert_path.is_empty() && !key_path.is_empty() => {
            match (std::fs::read(&cert_path), std::fs::read(&key_path)) {
                (Ok(mut cert), Ok(mut key)) => {
                    // Cert + key concatenated in one PEM buffer.
                    cert.push(b'\n');
                    cert.append(&mut key);
                    Some(cert)
                }
                _ => {
                    tracing::error!("cluster client cert/key unreadable");
                    None
                }
            }
        }
        _ => None,
    };
    build_client_from(ca.as_deref(), identity.as_deref())
}

/// [`build_client`] with its inputs given rather than read from the environment:
/// `ca_pem` is an extra trust anchor, `identity_pem` a client certificate chain
/// followed by its key.
///
/// The TLS configuration is [`crate::tls::client_config`]: aws-lc-rs with the
/// key exchange groups pinned, handed to reqwest so it never builds its own.
pub fn build_client_from(ca_pem: Option<&[u8]>, identity_pem: Option<&[u8]>) -> reqwest::Client {
    reqwest::Client::builder()
        .use_preconfigured_tls(crate::tls::client_config(ca_pem, identity_pem))
        .connect_timeout(CONNECT_LIMIT)
        .build()
        .expect("a client with only its TLS and connect limit configured builds")
}

impl RaftNetworkFactory<TypeConfig> for HttpNetwork {
    type Network = HttpConn;

    async fn new_client(&mut self, target: NodeId, node: &BasicNode) -> Self::Network {
        // Prefer the address carried in the replicated membership (so nodes added
        // at runtime via add_learner are reachable); fall back to the static
        // bootstrap peer map for the initial members.
        let base = if !node.addr.is_empty() {
            node.addr.clone()
        } else {
            self.peers.get(&target).cloned().unwrap_or_default()
        };
        HttpConn {
            target,
            base,
            client: self.client.clone(),
            token: self.token.clone(),
        }
    }
}

/// A one-peer HTTP connection.
pub struct HttpConn {
    target: NodeId,
    base: String,
    client: reqwest::Client,
    token: Option<Arc<str>>,
}

impl HttpConn {
    /// POST `req` as JSON to `{base}{path}` and decode the JSON body as `Resp`.
    /// Transport-level failures map to `NetworkError`. `limit` is openraft's own for this
    /// RPC, put on the request too so that a peer's silence ends the request with the wait.
    ///
    /// The large `Err` variant is openraft's `RPCError` and it is not ours to
    /// shrink. Boxing it here would only move the unboxing one line out: every
    /// caller is a method of `impl RaftNetwork` (`append_entries`, `vote`,
    /// `install_snapshot`), and those signatures are fixed by the trait, which
    /// returns the error unboxed. So the allow sits where the size is, with the
    /// reason, rather than raising `large-error-threshold` for the whole crate
    /// and hiding a future oversized error of our own along with it.
    #[allow(clippy::result_large_err)]
    async fn post<Req, Resp, E>(
        &self,
        path: &str,
        req: &Req,
        limit: Duration,
    ) -> Result<Resp, RPCError<NodeId, BasicNode, E>>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
        E: std::error::Error,
    {
        if self.base.is_empty() {
            let e = std::io::Error::new(std::io::ErrorKind::NotConnected, "no url for peer");
            return Err(RPCError::Network(NetworkError::new(&e)));
        }
        let url = format!("{}{}", self.base, path);
        let mut builder = self.client.post(&url).json(req);
        if let Some(tok) = &self.token {
            builder = builder.bearer_auth(tok);
        }
        ask(builder, limit)
            .await
            .map_err(|e| RPCError::Network(NetworkError::new(&e)))
    }
}

impl RaftNetwork<TypeConfig> for HttpConn {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        let res: Result<AppendEntriesResponse<NodeId>, RaftError<NodeId>> =
            self.post("/raft/append", &rpc, option.hard_ttl()).await?;
        res.map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        let res: Result<VoteResponse<NodeId>, RaftError<NodeId>> =
            self.post("/raft/vote", &rpc, option.hard_ttl()).await?;
        res.map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        let res: Result<InstallSnapshotResponse<NodeId>, RaftError<NodeId, InstallSnapshotError>> =
            self.post("/raft/snapshot", &rpc, option.hard_ttl()).await?;
        res.map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A peer that takes a request, sends `said` and keeps the connection open.
    async fn peer(said: Vec<u8>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let said = said.clone();
                tokio::spawn(async move {
                    let _ = sock.read(&mut [0u8; 4096]).await;
                    let _ = sock.write_all(&said).await;
                    std::future::pending::<()>().await;
                });
            }
        });
        format!("http://user:MARK@{addr}/api/read/r?key=MARK")
    }

    async fn asked(url: &str) -> String {
        let limit = Duration::from_secs(1);
        let request = build_client_from(None, None).get(url);
        let asked = tokio::time::timeout(limit * 10, ask::<u64>(request, limit)).await;
        asked
            .expect("a limit ended the wait")
            .expect_err("no answer")
            .to_string()
    }

    #[tokio::test]
    async fn a_peer_that_says_nothing_is_given_up_on() {
        let url = peer(Vec::new()).await;
        assert_eq!(asked(&url).await, "the peer did not answer within 1s");
        let url = peer(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n1".to_vec()).await;
        assert_eq!(asked(&url).await, "the peer did not answer within 1s");
    }

    #[tokio::test]
    async fn an_endless_answer_of_a_peer_is_read_no_further_than_its_cap() {
        let mut said = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        said.resize(said.len() + MAX_ANSWER_BYTES + 1, b' ');
        assert_eq!(
            asked(&peer(said).await).await,
            "the peer's answer is over the 4194304-byte cap"
        );
    }

    #[tokio::test]
    async fn an_answer_of_another_shape_is_not_quoted() {
        let said = b"HTTP/1.1 200 OK\r\ncontent-length: 6\r\n\r\n\"MARK\"".to_vec();
        assert_eq!(
            asked(&peer(said).await).await,
            "the peer's answer is not JSON of the expected shape"
        );
    }

    #[tokio::test]
    async fn a_peer_that_cannot_be_asked_is_named_without_its_url() {
        // Bound and dropped, so nothing listens there.
        let gone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://user:MARK@{}/?key=MARK", gone.local_addr().unwrap());
        drop(gone);
        let why = asked(&url).await;
        assert!(why.starts_with("the peer could not be asked: "), "{why}");
        assert!(!why.contains("MARK"), "{why}");
    }
}
