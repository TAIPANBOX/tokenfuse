//! The cluster's HTTPS legs, peer client and node server, agree a hybrid
//! post-quantum key exchange and offer exactly the pinned groups (gateway
//! CLAUDE.md invariant 151): X25519MLKEM768, then X25519, then secp256r1.
//!
//! Each test reads the group on the side that did NOT choose it from this
//! crate's configuration, so the assertion is about what was agreed.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokenfuse_cluster::net_http::{build_client_from, Peers};
use tokenfuse_cluster::server::{self, HttpNode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Cert {
    pem: String,
    key_pem: String,
    der: CertificateDer<'static>,
    key_der: Vec<u8>,
}

fn cert() -> Cert {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("a self-signed certificate for localhost");
    Cert {
        pem: ck.cert.pem(),
        key_pem: ck.key_pair.serialize_pem(),
        der: ck.cert.der().clone(),
        key_der: ck.key_pair.serialize_der(),
    }
}

fn provider_with(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    })
}

/// A TLS server offering only `groups`, answering one HTTP request, and
/// reporting the group the handshake agreed.
async fn server_offering(
    groups: Vec<&'static dyn SupportedKxGroup>,
    c: &Cert,
) -> (u16, tokio::task::JoinHandle<Result<String, String>>) {
    let config = rustls::ServerConfig::builder_with_provider(provider_with(groups))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![c.der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(c.key_der.clone())),
        )
        .expect("the server certificate loads");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let mut tls = acceptor.accept(tcp).await.map_err(|e| e.to_string())?;
        let group = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .unwrap_or_else(|| "none".into());
        let mut buf = [0u8; 4096];
        let mut seen = Vec::new();
        while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tls.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            seen.extend_from_slice(&buf[..n]);
        }
        tls.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .await
            .map_err(|e| e.to_string())?;
        let _ = tls.shutdown().await;
        Ok(group)
    });
    (port, task)
}

async fn client_group_against(
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Result<String, String> {
    let c = cert();
    let (port, server) = server_offering(groups, &c).await;
    let client = build_client_from(Some(c.pem.as_bytes()), None);
    let answered = client
        .get(format!("https://localhost:{port}/"))
        .send()
        .await
        .map(|r| r.status().as_u16());
    assert_eq!(
        answered.ok(),
        Some(200),
        "the cluster client reached the server"
    );
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .map_err(|_| "no handshake within 10 s".to_string())?
        .map_err(|e| e.to_string())?
}

#[tokio::test]
async fn the_cluster_client_negotiates_x25519mlkem768() {
    let group = client_group_against(vec![kx_group::X25519MLKEM768, kx_group::X25519]).await;
    assert_eq!(group.as_deref(), Ok("X25519MLKEM768"));
}

#[tokio::test]
async fn the_cluster_client_still_reaches_a_secp256r1_only_server() {
    let group = client_group_against(vec![kx_group::SECP256R1]).await;
    assert_eq!(group.as_deref(), Ok("secp256r1"));
}

/// Starts `serve_tls` on a free port and connects to it with a client that
/// offers only `groups`; returns the group the client saw agreed, or the
/// handshake error.
async fn serve_tls_group_for(groups: Vec<&'static dyn SupportedKxGroup>) -> Result<String, String> {
    let c = cert();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let peers: Peers = Arc::new(BTreeMap::from([(1, format!("https://{addr}"))]));
    let node = HttpNode::build(1, peers, None).await.unwrap();
    let (cert_pem, key_pem) = (c.pem.clone().into_bytes(), c.key_pem.clone().into_bytes());
    tokio::spawn(async move {
        let _ = server::serve_tls(node, addr, cert_pem, key_pem).await;
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(c.der.clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(provider_with(groups))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    // The server task binds asynchronously: retry the TCP connect briefly.
    let mut tcp = None;
    for _ in 0..100 {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let tcp = tcp.ok_or("serve_tls never listened")?;
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .map_err(|e| e.to_string())?;
    Ok(tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "none".into()))
}

#[tokio::test]
async fn the_cluster_server_agrees_x25519mlkem768() {
    let group = serve_tls_group_for(vec![kx_group::X25519MLKEM768, kx_group::X25519]).await;
    assert_eq!(group.as_deref(), Ok("X25519MLKEM768"));
}

#[tokio::test]
async fn the_cluster_server_offers_no_group_outside_the_pin() {
    let group = serve_tls_group_for(vec![kx_group::SECP384R1]).await;
    assert!(
        group.is_err(),
        "secp384r1 is not in the pinned list, so a client offering only it must not complete a handshake; it agreed {group:?}"
    );
}

/// A CA, a server certificate for localhost and a client certificate, all
/// signed by the CA, as PEM.
struct Mesh {
    ca_pem: String,
    server_pem: String,
    server_key_pem: String,
    client_identity_pem: String,
}

fn mesh() -> Mesh {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let server_key = rcgen::KeyPair::generate().unwrap();
    let server = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&server_key, &ca, &ca_key)
        .unwrap();
    let client_key = rcgen::KeyPair::generate().unwrap();
    let client = rcgen::CertificateParams::new(vec!["node-2".to_string()])
        .unwrap()
        .signed_by(&client_key, &ca, &ca_key)
        .unwrap();
    Mesh {
        ca_pem: ca.pem(),
        server_pem: server.pem(),
        server_key_pem: server_key.serialize_pem(),
        client_identity_pem: format!("{}\n{}", client.pem(), client_key.serialize_pem()),
    }
}

/// `serve_mtls` on a free port; returns its address once it listens.
async fn start_mtls(m: &Mesh) -> std::net::SocketAddr {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);
    let peers: Peers = Arc::new(BTreeMap::from([(1, format!("https://{addr}"))]));
    let node = HttpNode::build(1, peers, None).await.unwrap();
    let (cert, key, ca) = (
        m.server_pem.clone().into_bytes(),
        m.server_key_pem.clone().into_bytes(),
        m.ca_pem.clone().into_bytes(),
    );
    tokio::spawn(async move {
        let _ = server::serve_mtls(node, addr, cert, key, ca).await;
    });
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return addr;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("serve_mtls never listened");
}

#[tokio::test]
async fn an_mtls_peer_with_its_certificate_is_answered_and_one_without_is_refused() {
    let m = mesh();
    let addr = start_mtls(&m).await;
    let url = format!("https://localhost:{}/metrics", addr.port());

    let with = build_client_from(
        Some(m.ca_pem.as_bytes()),
        Some(m.client_identity_pem.as_bytes()),
    );
    let answered = with.get(&url).send().await;
    assert!(
        answered.is_ok(),
        "a peer presenting a certificate the CA signed completes the handshake: {answered:?}"
    );

    let without = build_client_from(Some(m.ca_pem.as_bytes()), None);
    assert!(
        without.get(&url).send().await.is_err(),
        "a peer with no client certificate must not be answered"
    );
}
