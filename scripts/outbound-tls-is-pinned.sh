#!/usr/bin/env bash
# Every outbound HTTP client is handed the pinned TLS configuration
# (CLAUDE.md invariant 151).
#
# WHY THIS EXISTS
#
# reqwest 0.12 builds a client's rustls configuration on `ring` unless it is
# handed one, and `ring` has no ML-KEM, so until 2026-12-05 the gateway's leg to
# its model providers was classical X25519. crate::tls (and crate::tls in
# crates/cluster) now builds a configuration on aws-lc-rs with the key exchange
# groups pinned, and every client is given it through `use_preconfigured_tls`.
# The regression this gate exists for is a new client built the old way: it
# compiles, its requests succeed, and its handshakes are classical. The
# handshake tests cannot see it, because they test the clients that exist.
#
# WHAT IT CHECKS
#
# In every Rust file under crates/gateway/src and crates/cluster/src, outside
# comments and outside a trailing `#[cfg(test)] mod`:
#   - no `reqwest::Client::new(` (it builds its own TLS);
#   - every `reqwest::Client::builder(` or `reqwest::ClientBuilder::new(` is followed, on its line or within the next
#     three, by `.use_preconfigured_tls(`.
#
# WHAT IT REFUSES TO PASS ON
#
# Either tls.rs missing, or no `use_preconfigured_tls(` found at all: the
# subject is gone, so a clean scan measured nothing.
#
# WHAT IT DOES NOT CHECK
#
# That the configuration handed over is the pinned one: the unit tests
# `the_groups_are_pinned_in_order` (both crates) and the handshake tests in
# crates/gateway/tests/it/upstream_tls_is_hybrid_pq.rs and
# crates/cluster/tests/it/tls_groups.rs hold that. A client built through a
# name this scan does not read (`use reqwest::Client` and a bare `Client::new()`)
# is not seen.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

for owner in crates/gateway/src/tls.rs crates/cluster/src/tls.rs; do
	if [ ! -f "$owner" ]; then
		printf 'FAIL: %s is not there, so this gate measured nothing.\n' "$owner"
		exit 1
	fi
done

git ls-files 'crates/gateway/src/*.rs' 'crates/cluster/src/*.rs' | python3 -c '
import re, sys
files = [l.strip() for l in sys.stdin if l.strip()]
new = re.compile(r"reqwest::Client::new\(")
builder = re.compile(r"reqwest::Client::builder\(|reqwest::ClientBuilder::new\(")
pre = re.compile(r"\.use_preconfigured_tls\(")
bad, handed, scanned = [], 0, 0
for f in files:
    lines = open(f).read().split("\n")
    live = []
    for i, line in enumerate(lines):
        if line.startswith("#[cfg(test)]") and i + 1 < len(lines) and lines[i + 1].startswith("mod "):
            break
        live.append((i + 1, "" if line.lstrip().startswith("//") else line))
    scanned += 1
    for k, (n, line) in enumerate(live):
        if pre.search(line):
            handed += 1
        if new.search(line):
            bad.append(f"BUILDS ITS OWN TLS  {f}:{n}: {line.strip()}")
        if builder.search(line):
            window = " ".join(l for _, l in live[k:k + 4])
            if not pre.search(window):
                bad.append(f"NOT HANDED THE PINNED TLS  {f}:{n}: {line.strip()}")
if scanned == 0 or handed == 0:
    print("FAIL: no use_preconfigured_tls( in crates/gateway/src or crates/cluster/src, so this gate measured nothing.")
    sys.exit(1)
if bad:
    print("\n".join(bad))
    print(f"\n{len(bad)} outbound client(s) not built from crate::tls (invariant 151).")
    print("Start every client from crate::tls::client_builder / tls::client (gateway)")
    print("or hand it crate::tls::client_config through use_preconfigured_tls (cluster).")
    sys.exit(1)
print(f"OK: {scanned} file(s) scanned; {handed} client(s) handed the pinned TLS, none built otherwise.")
'
