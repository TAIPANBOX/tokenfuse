//! TLS for the gateway's outbound HTTP clients.
//!
//! STUB (red-first commit): this reproduces exactly what `HttpProvider::new`
//! built before this module existed, a bare `reqwest::Client::builder()`, so
//! the handshake test can run against today's behaviour.

/// The trust anchors a client verifies the server's certificate against.
pub enum Roots {
    /// The public web PKI, what every production client uses.
    Public,
    /// Only these DER certificates (tests).
    Only(Vec<Vec<u8>>),
}

/// The builder every outbound client of this gateway starts from.
pub fn client_builder(roots: &Roots) -> reqwest::ClientBuilder {
    let mut b = reqwest::Client::builder();
    if let Roots::Only(certs) = roots {
        b = b.tls_built_in_root_certs(false);
        for der in certs {
            b = b.add_root_certificate(
                reqwest::Certificate::from_der(der).expect("a DER certificate"),
            );
        }
    }
    b
}
