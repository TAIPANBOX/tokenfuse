//! The gateway's leg to a model provider carries prompts, completions and the
//! provider key, so it is the largest harvest-now-decrypt-later surface this
//! repository has. These tests stand up a local TLS provider that offers only
//! the key exchange groups each test names, point the gateway's real provider
//! client at it (`HttpProvider::with_tls_roots`, the constructor `new` calls),
//! and read on the SERVER side which group the handshake settled on.
//!
//! The server's view is the one that counts: a client can claim anything about
//! what it offered, the server reports what was agreed.

use std::sync::Arc;

use axum::http::HeaderMap;
use bytes::Bytes;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokenfuse_gateway::provider::{HttpProvider, Provider};
use tokenfuse_gateway::tls::Roots;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A certificate for `localhost` and its key, minted per test.
struct Cert {
    der: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

fn cert_with(alg: &'static rcgen::SignatureAlgorithm) -> Cert {
    let key = rcgen::KeyPair::generate_for(alg).expect("a key for the test certificate");
    let params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .expect("certificate params for localhost");
    let cert = params.self_signed(&key).expect("a self-signed certificate");
    Cert {
        der: cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
    }
}

fn ecdsa_cert() -> Cert {
    cert_with(&rcgen::PKCS_ECDSA_P256_SHA256)
}

/// A provider that answers one request with a small JSON body and reports the
/// key exchange group the handshake settled on.
async fn provider_offering(
    groups: Vec<&'static dyn SupportedKxGroup>,
    cert: &Cert,
) -> (u16, tokio::task::JoinHandle<Result<String, String>>) {
    let crypto = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(crypto))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 with the aws-lc-rs provider")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der.clone()],
            PrivateKeyDer::Pkcs8(cert.key.clone_key()),
        )
        .expect("the server certificate loads");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let port = listener.local_addr().expect("its address").port();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.map_err(|e| e.to_string())?;
        let mut tls = acceptor.accept(tcp).await.map_err(|e| e.to_string())?;
        let (_, conn) = tls.get_ref();
        let group = conn
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
            .unwrap_or_else(|| "none".to_string());
        // Read the request head and its body, then answer.
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = tls.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            seen.extend_from_slice(&buf[..n]);
            if let Some(end) = find(&seen, b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&seen[..end]).to_ascii_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if seen.len() >= end + 4 + len {
                    break;
                }
            }
        }
        let body = br#"{"id":"m","type":"message","usage":{"input_tokens":1,"output_tokens":1}}"#;
        let head = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(head.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        tls.write_all(body).await.map_err(|e| e.to_string())?;
        tls.shutdown().await.map_err(|e| e.to_string())?;
        Ok(group)
    });
    (port, task)
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Sends one call through the gateway's provider client and returns what the
/// provider's side saw.
async fn call_through_the_gateway(
    groups: Vec<&'static dyn SupportedKxGroup>,
    cert: &Cert,
) -> (Result<u16, String>, Result<String, String>) {
    let (port, server) = provider_offering(groups, cert).await;
    let provider = HttpProvider::with_tls_roots(
        format!("https://localhost:{port}/v1/messages"),
        &Roots::Only(vec![cert.der.to_vec()]),
    );
    let mut headers = HeaderMap::new();
    headers.insert("content-type", "application/json".parse().unwrap());
    let sent = provider
        .send(
            headers,
            Bytes::from_static(br#"{"model":"m","messages":[]}"#),
        )
        .await
        .map(|r| r.status)
        .map_err(|e| format!("{e:?}"));
    let seen = match tokio::time::timeout(std::time::Duration::from_secs(10), server).await {
        Ok(joined) => joined.unwrap_or_else(|e| Err(e.to_string())),
        Err(_) => Err("the provider saw no handshake within 10 s".to_string()),
    };
    (sent, seen)
}

#[tokio::test]
async fn the_gateways_provider_client_negotiates_x25519mlkem768() {
    let cert = ecdsa_cert();
    let (sent, seen) =
        call_through_the_gateway(vec![kx_group::X25519MLKEM768, kx_group::X25519], &cert).await;
    assert_eq!(
        sent,
        Ok(200),
        "the call reached the provider and was answered"
    );
    let group = seen.expect("the provider completed a handshake");
    assert_eq!(
        group, "X25519MLKEM768",
        "a provider offering the hybrid group and X25519 must agree the hybrid group with the gateway"
    );
}

#[tokio::test]
async fn a_provider_that_offers_only_x25519_is_still_reached() {
    let cert = ecdsa_cert();
    let (sent, seen) = call_through_the_gateway(vec![kx_group::X25519], &cert).await;
    assert_eq!(sent, Ok(200));
    assert_eq!(seen.expect("a handshake"), "X25519");
}

#[tokio::test]
async fn a_provider_that_offers_only_secp256r1_is_still_reached() {
    let cert = ecdsa_cert();
    let (sent, seen) = call_through_the_gateway(vec![kx_group::SECP256R1], &cert).await;
    assert_eq!(sent, Ok(200));
    assert_eq!(seen.expect("a handshake"), "secp256r1");
}

/// The pin is exact: secp384r1 is not in it, so a provider that speaks only
/// secp384r1 is not reached. This is the measured cost of naming the groups
/// rather than taking a provider's default list.
#[tokio::test]
async fn a_provider_that_offers_only_secp384r1_is_not_reached() {
    let cert = ecdsa_cert();
    let (sent, seen) = call_through_the_gateway(vec![kx_group::SECP384R1], &cert).await;
    assert!(
        sent.is_err() && seen.is_err(),
        "secp384r1 is outside the pinned groups; the call answered {sent:?} and the provider saw {seen:?}"
    );
}

// ---- CNSA 2.0 measurements (wave 3 decides its profile on these) ----------
//
// These measure the rustls and aws-lc-rs this lockfile pins, through the
// gateway's own client, rather than reading either crate's changelog.

/// TLS codepoint of SecP384r1MLKEM1024 (draft-ietf-tls-ecdhe-mlkem).
const SECP384R1_MLKEM1024: u16 = 0x11ed;

#[test]
fn rustls_on_aws_lc_rs_has_no_secp384r1mlkem1024_group() {
    let named = rustls::NamedGroup::from(SECP384R1_MLKEM1024);
    assert_eq!(
        named,
        rustls::NamedGroup::Unknown(SECP384R1_MLKEM1024),
        "rustls names codepoint 0x11ed; the CNSA 2.0 hybrid may now be offered"
    );
    let all: Vec<u16> = aws_lc_rs::ALL_KX_GROUPS
        .iter()
        .map(|g| u16::from(g.name()))
        .collect();
    assert!(
        !all.contains(&SECP384R1_MLKEM1024),
        "aws-lc-rs now implements SecP384r1MLKEM1024: {all:x?}"
    );
    // What it does offer at the CNSA 2.0 strength: pure ML-KEM-1024.
    assert!(
        all.contains(&u16::from(rustls::NamedGroup::MLKEM1024)),
        "pure ML-KEM-1024 is in aws-lc-rs's group list: {all:x?}"
    );
}

/// The provider offers only pure ML-KEM-1024: the gateway's pinned client does
/// not offer it, so the two share no group.
#[tokio::test]
async fn the_gateways_client_does_not_offer_pure_mlkem1024() {
    let cert = ecdsa_cert();
    let (sent, seen) = call_through_the_gateway(vec![kx_group::MLKEM1024], &cert).await;
    assert!(sent.is_err() && seen.is_err(), "{sent:?} / {seen:?}");
}

/// A provider whose certificate and handshake signature are ML-DSA is verified
/// by the gateway's client: CNSA 2.0 names ML-DSA-87, and ML-DSA-65 is the
/// level most public PKI drafts start from.
#[tokio::test]
async fn an_ml_dsa_87_provider_certificate_is_verified() {
    let cert = cert_with(&rcgen::PKCS_ML_DSA_87);
    let (sent, seen) =
        call_through_the_gateway(vec![kx_group::X25519MLKEM768, kx_group::X25519], &cert).await;
    assert_eq!(
        sent,
        Ok(200),
        "an ML-DSA-87 certificate verified; the provider saw {seen:?}"
    );
}

#[tokio::test]
async fn an_ml_dsa_65_provider_certificate_is_verified() {
    let cert = cert_with(&rcgen::PKCS_ML_DSA_65);
    let (sent, seen) =
        call_through_the_gateway(vec![kx_group::X25519MLKEM768, kx_group::X25519], &cert).await;
    assert_eq!(
        sent,
        Ok(200),
        "an ML-DSA-65 certificate verified; the provider saw {seen:?}"
    );
}
