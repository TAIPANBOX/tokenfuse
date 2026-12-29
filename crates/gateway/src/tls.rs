//! TLS for every outbound HTTP client of this gateway (CLAUDE.md invariant 151).
//!
//! The leg to a model provider carries the prompts, the completions and the
//! provider key, so a recording of it today is the largest
//! harvest-now-decrypt-later surface this repository has. reqwest 0.12 builds
//! its rustls configuration on `ring` unless it is handed one, and `ring` has no
//! ML-KEM, so before this module that leg was classical X25519.
//!
//! Every client this gateway builds starts from [`client_builder`], which hands
//! reqwest a rustls configuration on aws-lc-rs whose key exchange groups are
//! written out here, in order: X25519MLKEM768 (hybrid ML-KEM-768 with X25519),
//! X25519, secp256r1. They are named one by one rather than taken from the
//! provider's `DEFAULT_KX_GROUPS`, so a dependency bump that reorders or trims
//! that list cannot move what this gateway offers. A server that speaks none of
//! the three is not reached, which includes one that offers only secp384r1.
//!
//! What this does not cover: the certificate the provider presents is still
//! verified with whatever signature it carries (ECDSA or RSA today), and a
//! signature is an authentication made now, not a secret a recording can later
//! open; and TLS 1.2, kept for compatibility, has no hybrid group, so a server
//! that negotiates 1.2 gets X25519 or secp256r1.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::CertificateDer;
use rustls::NamedGroup;

/// The key exchange groups every outbound TLS connection offers, in order of
/// preference. Held equal to [`KX_GROUPS`] by a test.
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

/// Installs [`provider`] as the process default, once, so a library that builds
/// its own rustls configuration from the default gets the pinned groups too.
/// Every client here is configured explicitly; this is the second line, not the
/// first. Returns false when another provider was already installed.
pub fn install_process_default() -> bool {
    match provider().install_default() {
        Ok(()) => true,
        Err(_) => rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>() == KX_GROUP_NAMES)
            .unwrap_or(false),
    }
}

/// The trust anchors a client verifies the server's certificate against.
pub enum Roots {
    /// The public web PKI (Mozilla's roots, the set reqwest's `rustls-tls`
    /// feature carried), what every production client uses.
    Public,
    /// Only these DER certificates (tests).
    Only(Vec<Vec<u8>>),
}

/// The rustls client configuration every outbound connection uses.
pub fn client_config(roots: &Roots) -> rustls::ClientConfig {
    let store = match roots {
        Roots::Public => rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        },
        Roots::Only(ders) => {
            let mut store = rustls::RootCertStore::empty();
            for der in ders {
                store
                    .add(CertificateDer::from(der.clone()))
                    .expect("a trust anchor this process was handed is a certificate");
            }
            store
        }
    };
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("aws-lc-rs supports TLS 1.3 and 1.2 with the pinned groups")
        .with_root_certificates(store)
        .with_no_client_auth();
    // reqwest sets ALPN itself only on a configuration it builds; on a
    // preconfigured one it is ours to set, and these are what it set before.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// How long any client of this gateway waits for a connection: the name lookup, the
/// TCP handshake and the TLS handshake together (invariant 187). The value is the one
/// the provider leg and the STS client already used. A client that wants another says
/// so with its own `connect_timeout`.
pub const CONNECT_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The builder every outbound client of this gateway starts from.
pub fn client_builder(roots: &Roots) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .use_preconfigured_tls(client_config(roots))
        .connect_timeout(CONNECT_LIMIT)
}

/// A client with nothing configured but its TLS and [`CONNECT_LIMIT`], for the places that used
/// `reqwest::Client::new()`.
pub fn client() -> reqwest::Client {
    client_builder(&Roots::Public)
        .build()
        .expect("a client with only its TLS and connect limit configured builds")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_groups_are_pinned_in_order() {
        let names: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, KX_GROUP_NAMES);
        let names: Vec<NamedGroup> = client_config(&Roots::Public)
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            names, KX_GROUP_NAMES,
            "the client configuration carries the pinned provider"
        );
    }

    #[test]
    fn the_client_offers_h2_and_http1() {
        assert_eq!(
            client_config(&Roots::Public).alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn the_process_default_is_the_pinned_provider() {
        assert!(install_process_default());
        assert!(
            install_process_default(),
            "a second install reports the pin again"
        );
        let names: Vec<NamedGroup> = rustls::crypto::CryptoProvider::get_default()
            .expect("installed")
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(names, KX_GROUP_NAMES);
    }

    #[test]
    fn a_client_on_the_public_roots_builds() {
        let _ = client();
        assert!(webpki_roots::TLS_SERVER_ROOTS.len() > 100);
    }
}
