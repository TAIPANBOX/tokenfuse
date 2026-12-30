//! The one integration-test binary of this crate (CLAUDE.md invariant 78).
//!
//! Every file under `tests/` used to be its own binary, each linking the whole
//! dependency graph with its own copy of the debug info, so one `cargo test`
//! after a change relinked all of them. They are modules of this binary now
//! and share one link. Run one of them with `cargo test --test it <module>::`.
//!
//! Sharing one process is the price, and it was audited when the files were
//! merged: no module changes the environment or the working directory, no two
//! modules bind the same fixed port or write the same scratch path, and none
//! installs a process-wide `tracing` subscriber. A module that needs any of
//! those has to serialise on something in this binary or stay a binary of its
//! own, named in `scripts/one-test-binary-per-crate.sh`'s allow-list.

mod audit;
mod audit_manifest;
mod audit_manifest_keyryx;
mod compliance_evidence;
mod cors;
mod cors_startup;
mod dashboard_page;
mod device_tokens;
mod devkey_refused;
mod doors_before_the_body;
mod events_export_startup;
mod findings;
mod ingest;
mod mutations;
mod oidc;
mod openapi;
mod pairing;
mod pii_found;
mod provider_failures;
mod reads;
mod replay;
mod run_models;
mod run_spend;
mod run_stalled;
mod state_startup;
mod streaming;
