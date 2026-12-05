# 28 · Post-quantum TLS on the gateway's outbound legs

Invariant 151 in `CLAUDE.md` holds the rule; this note records why, what was
measured, and what is still open.

## What changed

The gateway's leg to a model provider carries the prompts, the completions and
the provider key. A recording of that traffic made today can be opened by
anybody who later breaks its key exchange, so it is the largest
harvest-now-decrypt-later surface this repository has.

Until 2026-12-05 every outbound client was built by reqwest 0.12 with its
`rustls-tls` feature, which builds the rustls configuration on `ring`
(`reqwest-0.12.28/src/async_impl/client.rs`, the fallback when no process
default provider is installed). `ring` has no ML-KEM, so the handshake was
classical X25519. Measured, not inferred: the handshake test below, run against
the unchanged client, saw the provider agree `X25519` while it offered
`X25519MLKEM768` first.

Now:

- `crates/gateway/src/tls.rs` builds one rustls `ClientConfig` on aws-lc-rs
  with the key exchange groups written out, in order: `X25519MLKEM768`,
  `X25519`, `secp256r1`. Every outbound client (the provider client, the MCP
  broker's upstreams, the Cloud sink, the policy plane, keyryx, OTel, the
  revocation and key-set feeds, the MCP scanner, `tokenfuse top`) is handed it
  through `use_preconfigured_tls`.
- The gateway's reqwest is built with `rustls-tls-no-provider`, so a
  `cargo build -p tokenfuse-gateway` (the container image) has no `ring` in it
  at all. The release workflow builds the Cloud binary in the same invocation,
  and the Cloud's reqwest still enables `ring`, so cargo's feature unification
  compiles `ring` into those release builds; no gateway client uses it. `main`
  installs the pinned provider as the process default, for any library that
  builds from the default. aws-lc-sys was already in every build for
  `jsonwebtoken`, so no C dependency is added.
- The cluster (`crates/cluster/src/tls.rs`) pins the same three groups for its
  node server (`serve_tls`, `serve_mtls`) and its peer client. Its client was
  PQ before only when a `serve_tls` in the same process had installed aws-lc-rs
  as the process default first; alone it agreed `X25519`.
- The groups are named one by one rather than taken from
  `aws_lc_rs::DEFAULT_KX_GROUPS`, whose order depends on the
  `prefer-post-quantum` feature, so a dependency bump cannot move them.

The cost of an exact pin, measured: a provider that offers only `secp384r1`
is no longer reached (`a_provider_that_offers_only_secp384r1_is_not_reached`).
No major provider is known to need that; the test is there so the trade is
visible.

## The CNSA 2.0 measurements (decides the wave 3 profile)

Measured on 2026-12-05 against the lockfile on this branch: rustls 0.23.46,
aws-lc-rs 1.18.1, rustls-webpki 0.103.16. Each line is a test in
`crates/gateway/tests/it/upstream_tls_is_hybrid_pq.rs`, run through the
gateway's own client against a local rustls server.

| Question | Answer | Test |
|---|---|---|
| Is `SecP384r1MLKEM1024` (codepoint `0x11ed`) offered? | **No.** rustls does not name the codepoint (`NamedGroup::Unknown(0x11ed)`) and aws-lc-rs's `ALL_KX_GROUPS` does not contain it | `rustls_on_aws_lc_rs_has_no_secp384r1mlkem1024_group` |
| What is there at the ML-KEM-1024 strength? | Pure `MLKEM1024` (`0x0202`), no hybrid | same test |
| Does the gateway offer pure ML-KEM-1024? | No, it is outside the pin | `the_gateways_client_does_not_offer_pure_mlkem1024` |
| Is an ML-DSA-87 server certificate verified? | **Yes**, chain and TLS 1.3 handshake signature, through the gateway's client | `an_ml_dsa_87_provider_certificate_is_verified` |
| Is an ML-DSA-65 server certificate verified? | **Yes** | `an_ml_dsa_65_provider_certificate_is_verified` |

On the unchanged `ring` client both ML-DSA tests failed with
`peer is incompatible: NoSignatureSchemesInCommon`.

So for a CNSA 2.0 profile on this stack: ML-DSA certificates work today; the
key exchange has pure ML-KEM-1024 and no hybrid with P-384. A CNSA 2.0 profile
here means either pure ML-KEM-1024 or waiting for a rustls release that
implements `SecP384r1MLKEM1024`. The first test above starts failing the day a
dependency bump brings that group in, which is the signal to revisit.

## What this does not cover

- TLS 1.2 stays enabled on the provider client for compatibility and has no
  hybrid group: a server that negotiates 1.2 gets X25519 or secp256r1.
- The certificates providers present today are ECDSA or RSA. That is an
  authentication made at connection time, not a secret a recording can later
  open, so it is not a harvest-now-decrypt-later exposure.
- The control plane (`crates/cloud`) still builds its reqwest clients (keyryx
  signer, APNs) on reqwest's own TLS. It does not carry prompts or provider
  keys; it is left for a follow-up.
- Inbound TLS to the gateway is terminated by whatever sits in front of it, not
  by this process.
- Nothing here was measured against a live provider endpoint: whether a given
  provider agrees `X25519MLKEM768` is that provider's configuration.
