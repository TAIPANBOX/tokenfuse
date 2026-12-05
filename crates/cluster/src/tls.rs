//! TLS for the cluster's HTTPS legs: the node server (`serve_tls`, `serve_mtls`)
//! and the peer and admin client (`net_http::build_client`).
//!
//! Both sides use aws-lc-rs with the key exchange groups written out here, in
//! order: X25519MLKEM768 (hybrid ML-KEM-768 with X25519), X25519, secp256r1.
//! They are named one by one rather than taken from the provider's default
//! list, so a dependency bump cannot reorder or trim them; the gateway pins the
//! same three for its own clients (gateway CLAUDE.md invariant 151). This crate
//! is its own workspace and cannot depend on the gateway, so the list is held
//! here too, and a test in each crate holds it.
//!
//! Before this module the server took rustls's default groups (which offer
//! secp384r1 as well) and the client was built by reqwest on `ring`, which has
//! no ML-KEM, unless a `serve_tls` in the same process had installed aws-lc-rs
//! as the process default first.

use std::io;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::NamedGroup;

/// The key exchange groups every cluster TLS connection offers, in order.
pub const KX_GROUP_NAMES: [NamedGroup; 3] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
];

/// The groups themselves, written out rather than taken from a default list.
pub static KX_GROUPS: [&dyn SupportedKxGroup; 3] = [
    kx_group::X25519MLKEM768,
    kx_group::X25519,
    kx_group::SECP256R1,
];

/// The aws-lc-rs provider with the key exchange groups pinned to [`KX_GROUPS`].
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: KX_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    }
}

/// Install [`provider`] as the process default exactly once, for any library
/// that builds a rustls configuration from the default. Every configuration in
/// this crate is built from [`provider`] explicitly.
pub fn install_crypto_provider() {
    static PROVIDER: std::sync::Once = std::sync::Once::new();
    PROVIDER.call_once(|| {
        let _ = provider().install_default();
    });
}

fn ioerr(e: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e)
}

/// A node's server configuration from its PEM chain and key; with
/// `client_ca_pem`, every client must present a certificate that CA signed.
pub fn server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: Option<&[u8]>,
) -> io::Result<rustls::ServerConfig> {
    let provider = Arc::new(provider());
    let certs = rustls_pemfile::certs(&mut &cert_pem[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ioerr(format!("server cert parse: {e}")))?;
    let key = rustls_pemfile::private_key(&mut &key_pem[..])
        .map_err(|e| ioerr(format!("server key parse: {e}")))?
        .ok_or_else(|| ioerr("no private key in TLS key PEM".into()))?;
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| ioerr(format!("server protocol versions: {e}")))?;
    let builder = match client_ca_pem {
        None => builder.with_no_client_auth(),
        Some(pem) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in rustls_pemfile::certs(&mut &pem[..]) {
                let cert = cert.map_err(|e| ioerr(format!("client CA parse: {e}")))?;
                roots
                    .add(cert)
                    .map_err(|e| ioerr(format!("client CA add: {e}")))?;
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .map_err(|e| ioerr(format!("client verifier: {e}")))?;
            builder.with_client_cert_verifier(verifier)
        }
    };
    let mut config = builder
        .with_single_cert(certs, key)
        .map_err(|e| ioerr(format!("server config: {e}")))?;
    // What axum-server's `from_pem` set, which this replaces.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// The peer client's configuration: Mozilla's roots plus `ca_pem` if given, and
/// the client certificate chain and key in `identity_pem` if given and
/// readable (an unreadable one is logged and the client goes without, as
/// before).
pub fn client_config(ca_pem: Option<&[u8]>, identity_pem: Option<&[u8]>) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(pem) = ca_pem {
        for cert in rustls_pemfile::certs(&mut &pem[..]).flatten() {
            if let Err(e) = roots.add(cert) {
                tracing::error!("cluster CA: {e}");
            }
        }
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the safe default protocol versions")
        .with_root_certificates(roots);
    let identity = identity_pem.and_then(|pem| {
        let certs = rustls_pemfile::certs(&mut &pem[..])
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        let key = rustls_pemfile::private_key(&mut &pem[..]).ok()??;
        (!certs.is_empty()).then_some((certs, key))
    });
    let mut config = match identity {
        Some((certs, key)) => match builder.clone().with_client_auth_cert(certs, key) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("cluster client identity: {e}");
                builder.with_no_client_auth()
            }
        },
        None => {
            if identity_pem.is_some() {
                tracing::error!("cluster client identity: no certificate and key in the PEM");
            }
            builder.with_no_client_auth()
        }
    };
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_groups_are_pinned_in_order() {
        let names: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, KX_GROUP_NAMES);
        let client: Vec<NamedGroup> = client_config(None, None)
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(client, KX_GROUP_NAMES);
    }
}
