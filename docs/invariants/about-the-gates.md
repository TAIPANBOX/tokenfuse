# About the gates

Moved from the "Gates" section of `CLAUDE.md` on 2026-12-28, word for word. The command list in force is in `CLAUDE.md`;
the one below is the list as it stood that day.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets          # CI additionally runs --all-features
cargo test --all
cargo test -p tokenfuse-gateway --features cluster --test cluster_backend
./scripts/core-deps.sh
./scripts/stated-numbers.sh
./scripts/dto-boundary.sh
./scripts/replicated-shape.sh
./scripts/honest-claims.sh
./scripts/features-are-bound.sh
./scripts/runnable-quickstart.sh
./scripts/pinned-installs.sh
./scripts/compat-surface.sh     # invariant 44; --write renders COMPATIBILITY.md
./scripts/audit.sh              # invariant 11; needs cargo-audit
./scripts/constants.sh          # builds, unlike the text gates; see invariant 14
./scripts/d9-send-retention.sh  # invariant 50 (D9); its suite also runs in cargo test --all
./scripts/one-test-binary-per-crate.sh  # invariant 78
./scripts/no-owner-quotes.sh     # invariant 101
./scripts/no-html-from-data.sh   # invariant 102
./scripts/teeth-shards-cover-every-case.sh  # invariant 113
./scripts/attestation-is-derived.sh  # invariant 116
./scripts/run-owner-is-checked-first.sh  # invariant 120
./scripts/taint-comes-from-the-act.sh  # invariant 143
./scripts/upstream-key-is-never-forwarded.sh  # invariant 122
./scripts/cloud-credentials-are-digested.sh  # invariants 132 and 133
./scripts/dashboard-key-stays-out-of-the-query.sh  # invariant 133
./scripts/no-reader-leaves-a-pipe-early.sh  # invariant 145
./scripts/outbound-tls-is-pinned.sh  # invariant 151
./scripts/taint-raised-has-one-writer.sh  # invariant 152
./scripts/sdk-publish-matches-ci.sh  # invariant 174
./scripts/gates-have-teeth.sh   # needs a clean tree; see below
```

`audit.sh` was missing from this list until 2026-08-09 while CI ran it, which
is this repository's own recurring fault: a list that covers part of something
inherits trust for the whole. Somebody following these instructions ran seven
gates and believed they had run all of them.

`gates-have-teeth.sh` is the odd one out and is listed last on purpose. The
text gates above it all parse with regular expressions, and that kind of parser
does not break loudly: it stops matching and reports success. Three of them
broke exactly that way while being written, each time caught only because a
mutant was supposed to fail and did not. So the mutants stopped being prose in
commit messages and became a harness: it breaks each gate on purpose, requires
the failure, and for the diagnosis cases requires the failure to SAY the right
thing, since "it failed" and "it failed for this reason" are different claims.
Eight of its cases assert a gate must NOT fire, because an overeager check gets
deleted as fast as a toothless one.

**It asserts a third property, on ten of its 43 cases: a gate whose subject
has been taken away must say it measured nothing rather than report OK.** A
check that cannot tell "did not fail" from "did not run" is the most expensive
mistake this estate makes in its tooling, and it is made in tooling rather than
in product code because tooling is where a silent pass looks like a result.

Both numbers in that sentence were stale before they were corrected on
2026-08-25: it said seven of 22 while the harness ran 30, because the count was
written once and the cases kept arriving. It moved again the next day with the
hook-environment case, and again on 2026-08-26 with the four cases holding the
relevant-not-enforced framework list (invariant 33), one of which takes that
list away. It had drifted again by 2026-08-27, reading 39 and "two gates must
NOT fire" while the harness ran 43 with eight of those. That is the point rather
than an annoyance: the number moves whenever somebody looks, and looking is the
only thing that moves it. @measured 2026-08-27, all three figures from one run:
`./scripts/gates-have-teeth.sh | grep -c '^ok '` for the total,
`| grep -c '(pass)'` for the must-not-fire cases, and reading each case's label
for the ten that take a subject away. That is invariant 12's own failure
inside the file that records invariant 12, and it is left written down rather
than quietly fixed, because the fix that would actually hold is a gate and
there is not one. Nothing checks this sentence. Counting cases is easy
(`./scripts/gates-have-teeth.sh | grep -c '^ok '`); deciding which of them
assert the taken-away property is a reading of each case's intent, and a
regular expression over the labels would be a fourth thing to keep true.
`@claude` 2026-08-25.

It mutates tracked files and restores them with `git checkout`, so it refuses to
start on a dirty tree and cannot tell your edits from its own. That makes it the
gate you run after committing rather than before, and CI is its real home.

The `--features cluster` line is the raft-backed ledger test; copy that exact
invocation, it is what `.github/workflows/ci.yml` runs. It is named here rather
than pointed at as "the last one", which is what this sentence used to say: the
list has grown twice since, and a positional reference into a list that grows is
wrong the moment it does.

CI also runs separate jobs for the Python SDK (`sdk/python`), the JS SDK
(`sdk/js`), the OpenAPI spec, the Next.js dashboard, the `crates/cluster`
workspace (own fmt/clippy/test), `cargo audit` (workspace + cluster), the
`crates/radar` eBPF build (Linux-only), and a `--features apns` clippy build
for `tokenfuse-cloud`. Job names, if you need to reference one:
`fmt · clippy · test`, `python sdk`, `js sdk`, `openapi spec`, `dashboard
(Next.js)`, `cluster (raft HA)`, `security (cargo audit)`, `radar (eBPF
build)`, `cloud apns (feature build)`.
