# CLAUDE.md - working instructions for tokenfuse

These instructions apply to any model working in this repo. They encode the
process and patterns the project was built with so work stays consistent
regardless of which model is active. Read this before starting a task.

## What tokenfuse is

A drop-in reverse proxy between AI agents and LLM providers. It enforces
per-run hierarchical budgets in real time - an over-budget call gets a hard
`402 Payment Required` ("Breaker"), not a warning after the fact - detects
loops, runs an agent firewall (taint tracking + DLP), scans and brokers
credentials for MCP tools, writes zero-DB Parquet analytics, replicates the
budget ledger across a raft HA cluster, and ships a hosted Cloud whose
privileged mutations can additionally require a hardware-backed ES256
signature from a separately paired device.

Positioning is FinOps-first: **"enforcement, not observability."** This was a
deliberate pivot (`docs/09-product-strategy.md`, decided 2026-07-02; reframed
2026-07-07 - see the P0 Breaker-reframe commits). Never market tokenfuse as an
MCP security scanner - the MCP scanner/broker is one capability pack inside a
single core, not the product.

## Where the code actually is

**`PROGRESS.md`.** This file is process and invariants; it carries no status,
deliberately. A status section inside an instruction file is the half that goes
stale first, and the reader trusts the whole document on the strength of the
half that is still correct. This one used to say "v0.3.0 released" and "none of
this has shipped in a tagged release yet" while the v0.4.0 tag had been standing
since 2026-07-15.

**All of it was brought current on 2026-08-05, through #170**: the header, the
Status-by-component table, the re-verified remaining-work list, and the test
counts, which had said 100 where the workspace runs 747. Three separate warnings
used to live in this paragraph, each naming a different stale half, and each was
overtaken while the previous one was being written.

So the warning that replaces them is about the shape, not the half: **that file
has no gate.** It is true on a date and starts drifting with the next merge, and
the only number in it anything holds is the test count, via
`scripts/stated-numbers.sh` (invariant 12). What it does carry now is dates and
checks: claims say when they were established and, where a command establishes
them, which command. Trust a claim in proportion to the date beside it, and when
you find one with no date, treat that as the oldest thing in the file rather
than the safest.

## The working loop (this repo uses PR flow - unlike idryx/qryx, which push to main)

1. Branch per phase/feature off `main`.
2. Implement one logical increment.
3. Run the gates (below) - all must pass.
4. If working as a subagent for the architect: leave changes **uncommitted**
   for review before committing.
5. Commit with Conventional Commits, message ending in a `Co-Authored-By:`
   trailer naming **the model that actually did the work**:
   `Co-Authored-By: Claude <model> <noreply@anthropic.com>`, for example
   `Claude Opus 5` or `Claude Fable 5`.

   This line named `Claude Fable 5` outright until 2026-08-11, and by then it
   was wrong twice over. Measured on that date, the last forty commits on
   `main` carry 14 `Opus 5` trailers and 11 `Fable 5`: the repository had
   already stopped following it, correctly, because a trailer exists to record
   authorship and a fixed string records whatever was true when somebody typed
   it. A session that obeyed the line signed Fable 5 for work Opus 5 did, which
   is the one thing this trailer must not do.

   Do not rewrite published history to correct a trailer. Fix the next one.
6. Push the branch, open a PR with `gh`.
7. Wait for **all** CI checks to go green. Fix forward if red.
8. **Ask the user** before merging.
9. Merge with a merge commit (`--merge`), matching PRs #94-#99. Don't
   squash or rebase-merge.

**Parallel work in this repo MUST use `git worktree add`** - the main
checkout is frequently shared across sessions/agents.

## Gates (must pass before calling anything done)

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

## Hard invariants

1. **`tokenfuse-core` stays dependency-minimal.** Its full allowed dependency
   list, verbatim from `crates/core/Cargo.toml`, is: `thiserror`, `serde`,
   `serde_json`, `regex`, `sha2` (for the hash-chained audit trail in
   `audit.rs`). Nothing web-, `utoipa`-, or `p256`-shaped leaks in here - those
   belong in `crates/gateway` or `crates/cloud`, which sit on the I/O
   boundary. Core is money, pricing, ledger, policy - it has to stay provable
   and portable.
   *(gate: `scripts/core-deps.sh`; verified against four mutants: a dependency
   added, a dependency removed, and two that establish nothing rather than
   finding something, `cargo` absent from PATH and a metadata format this script
   can no longer read. The last pair has its own exit path because an empty read
   used to fail as five lines claiming serde and sha2 had vanished from a
   manifest that still lists them, which sends the reader to the wrong file and
   gets a check relaxed by whoever is unblocking CI)*
2. **Enforcement hot path: byte-identical output across refactors.** The
   golden regression test is
   `breaker_error_response_matches_budget_error_byte_for_byte` in
   `crates/gateway/src/proxy.rs`. It asserts the Breaker-facade-backed
   `breaker_error_response` produces the same status, body bytes, and headers
   as the old `budget_error` builder, across all five 402 budget-family
   reasons (PR #92 wired the facade into the real 402 path - don't let it
   drift back apart).
   *(test: `breaker_error_response_matches_budget_error_byte_for_byte`)*
3. **Core types reach the Cloud OpenAPI only via cloud-local `*Schema` DTOs.**
   Never derive/expose `tokenfuse-core` types directly on the Cloud API
   surface - the DTO boundary is what lets core evolve without breaking the
   public schema.

   **Most of this is held by the compiler, as a consequence of invariant 1**,
   and that was measured on 2026-08-06 rather than assumed. Core cannot depend
   on `utoipa`, so no core type can implement `ToSchema`: naming one in
   `components(schemas(..))` fails to compile, so does using one as a field of a
   `ToSchema` DTO, and `impl ToSchema for` a core type inside `crates/cloud` is
   refused by the orphan rule. The debt note this replaces proposed grepping for
   exactly those three, which would have spent a CI run re-proving what `cargo
   check` already refuses.

   **Two holes are left, and they are why the script exists.**
   `#[schema(value_type = ..)]` describes a field as some other type and never
   asks the real one for a schema, so an annotated core type compiles cleanly
   onto the public surface. One field sits there deliberately,
   `store.rs::severity`, declared `String` because every variant of core's
   `Severity` serialises to one; the script fails if a variant ever carries
   data. The second road is `body = <name>` on a `#[utoipa::path]`, where the
   handler returns the core type and the named schema is a hand-written mirror
   of it. Nothing is a field of anything there, so a field scan cannot see it.

   **A mirror is the weak form, and all three this repository had are now
   gone.** `/v1/audit`, `ReplayResponse.audit` and `/v1/compliance` published
   `AuditEntrySchema`, `ControlEvidenceSchema` and `ComplianceReportSchema`
   while serialising the core types those merely described, so each pair agreed
   only while somebody kept it agreeing by hand. Proven rather than feared,
   twice on 2026-08-06: a field added to core's `AuditEntry` made `/v1/audit`
   answer a key its schema never declared, and a field added to core's
   `ControlEvidence` did the same to `/v1/compliance`.

   All three now serialise the DTO, so core may grow a field without touching
   this API, and a field added to a DTO fails to compile until `From` fills it.
   The compiler holds both directions, and the script's `MIRRORS` table is empty
   with a note saying to keep it that way. Two details there are load-bearing
   and easy to undo by accident: the count maps are `BTreeMap`, not `HashMap`,
   because core produced sorted keys and the body should not start varying; and
   `Enforcement` is converted by an exhaustive `match`, not by formatting, so a
   variant added to core fails to compile here and somebody decides what this
   API calls it.
   *(gate: `scripts/dto-boundary.sh`; verified against three mutants, each of
   which fails it: a new core type on a DTO through `value_type`, core's
   `Severity` gaining a data-carrying variant, and an exception that no longer
   matches anything. The two retired mirrors are held by tests instead:
   `the_audit_response_carries_exactly_the_fields_the_schema_declares` and
   `the_compliance_response_carries_exactly_the_fields_the_schema_declares`,
   each of which fails against its old handler with a field added to core and
   passes against the converted one)*
4. **"Honesty is a feature."** Never over-claim compliance coverage or
   hard-guarantee semantics. Budgets are estimate-then-settle, and the system
   fails open by default - docs and READMEs must state these limitations
   plainly, not bury them.

   **Two thirds of this has a mechanical form, found by testing the premise
   rather than repeating that it is judgment.** First, every control in
   `CATALOG` carries a grade, and that grade is a claim made to whoever reads
   `/v1/compliance` or runs `tokenfuse compliance`. Moving one up is
   over-claiming coverage in the most literal sense this invariant has, it is a
   one-word edit, and nothing else here would notice. The grades are recorded in
   the script; an upgrade, a downgrade and a new control each fail differently,
   because they need different answers. Second, a limitation the docs must state
   plainly can be checked for presence: a sentence that stops being said is how
   "not buried" fails, and a missing sentence is exactly as checkable as a
   present one.

   **The remaining third stays judgment, and this was established rather than
   assumed.** Whether a NEW sentence over-claims cannot be checked by a word
   list, and the obvious list was tried against this repository on 2026-08-06:
   `guarantee` appears five times in README.md, and the uses it would flag
   hardest are the honest ones, "not a hard real-time guarantee" and "not a
   guarantee that not one extra cent can ever be spent". The honest sentence and
   the dishonest one share a vocabulary and differ in polarity, which is the part
   a regex cannot read. A gate that fires on the sentences an invariant exists to
   protect gets deleted, correctly.
   *(gate: `scripts/honest-claims.sh`; verified against six mutants: a control
   upgraded, a control downgraded, a control added, each of the two required
   disclosures removed from the README, and a catalog whose shape this script can
   no longer parse, which fails as unverified rather than passing. The same
   script grew a third half on 2026-08-26, recording which of the two framework
   lists each framework sits in, with five mutants of its own; that is invariant
   33 and the reason it lives here rather than in a twelfth script is that it is
   the same invariant over the same file)*
5. **Don't thread new dimensions through `LedgerBackend`/raft casually.** The
   ledger's replicated state (`crates/gateway/src/ledger_backend.rs`,
   `crates/cluster`) is the thing that has to stay linearizable across nodes;
   a new field there is a raft/schema-identity decision, not a routine edit.

   **Why a comment was not enough, which is what this had until 2026-08-06.**
   Adding a field to `RunState` compiles, and every test in the workspace
   passes, because every test builds a fresh state machine. A deployed node does
   not: `LedgerState` goes to redb as `serde_json` and nothing in
   `crates/cluster/src/types.rs` carries `#[serde(default)]`, so a node with a
   durable store cannot read back what it wrote under the old shape. It restarts
   having lost every budget and every reservation, silently, and the first
   symptom is a breaker that stopped breaking. That is not a hypothesis about
   this estate's habits: `build_durable` sat behind a test-only caller for
   months while the shipped binary had no durable mode at all (#162).

   The gate does not refuse the change, and saying so matters, because a check
   that reads as a prohibition gets worked around. It refuses the change being
   made SILENTLY: the migration, the defaults and the snapshot compatibility get
   chosen, the recorded shape is updated in the same commit, and that commit
   says what happens to a node holding the old shape on disk. The warning also
   sits at the top of `ledger_backend.rs`, where the edit happens, rather than
   only in this file.

   The trait's own methods are deliberately NOT pinned: a method added there
   fails to compile until both backends implement it, so the compiler already
   holds that half.
   *(gate: `scripts/replicated-shape.sh`, pinning `Request`'s variants,
   `Response`, `RunState` and `LedgerState`; verified against five mutants, each
   of which fails it: a field added to `RunState`, a field added to
   `Request::Reserve`, a new `Request` variant, a field removed from `Response`,
   and a type renamed, which fails as "cannot be checked" rather than passing
   quietly)*
6. **Telemetry evolves append-only.** Parquet schema changes follow the
   nullable-evolution pattern set by P2/P3/P4 (see the comments in
   `crates/gateway/src/sink.rs` around `read_schema()` and the mixed-schema
   test in `crates/gateway/src/sqlq.rs`): new columns are nullable in the
   *read* schema so old trace files keep reading, even though the *write*
   schema declares them non-nullable for what we produce going forward. The
   agent-event exporter (`crates/gateway/src/events.rs`) must stay zero-cost
   when `TOKENFUSE_EVENTS_PATH` is unset and fail-open when it's set (log a
   warning, don't crash the gateway) - and it must never fabricate an
   `agent_id`: a refusal, a shadow verdict or a failure the gateway's request
   path records for a request that carries none is filed under
   `refusedkeys::UNIDENTIFIED_CALLER`, the subject reserved for the absence
   (invariant 105), and any other event is skipped and counted (invariant 153).
   Every call that names no agent shares that subject, so the exporter writes
   at most `UNIDENTIFIED_EVENTS_PER_MINUTE` (60) events a minute under it, per
   process, and counts the rest; `taint_raised`, a refused client key or
   provider credential and `rate_limited` carry their own limits and go through
   `emit_with_own_limit`, outside that ceiling (`taint_raised` is bounded per run, not in volume).

   **Carrying one is not the same as sending the header, and the difference was
   costing records.** Measured 2026-08-26 on a running gateway: a request whose
   DPoP-bound, issuer-signed chain named `agent://acme/triage` raised two
   `taint_raised` events in enforce mode and both were dropped, because
   `x-fuse-agent-id` was absent. An injection was detected on the request with
   the strongest identity this gateway ever sees, and the record was empty.

   So a PROVEN chain's agent leaf now fills the record's subject when the header
   is absent. That is not fabrication: the identity was in the request, inside a
   credential this gateway verified. A CLAIMED chain never does, because a
   caller who can write the header can write the chain, and reading one because
   the other is missing is the same free-form weakness with extra steps. Nor
   does a leaf that is not an `agent://` URI: a token with no `act` names a
   person, and a person is not an agent id.

   **Records only.** `agent_id` still governs the identity map, the unit a call
   is billed to, the strict-mode binding check, and what the PDP is told. None
   of those read the derived value, and moving them is a separate decision with
   money and enforcement attached.
   *(rule: `chainproof::proven_actor`, four unit tests including
   `a_claimed_chain_names_nobody`, which is the one that goes red if the
   fallback is ever widened. Handler tests
   `a_proven_chain_files_the_record_when_no_header_names_an_agent`, verified red
   against the header-only rule with verbatim "the injection was detected and
   nothing reached the record", and `a_claimed_chain_does_not_file_the_record`)*

   **Fail-open at startup is not the same as silent at startup, and for the
   control plane it was.** Measured 2026-09-17 on the appliance proving run
   (tokenfuse#292): `TOKENFUSE_EVENTS_PATH` set on `tokenfuse-cloud`, pointed
   into the launchers' shared events directory (`root:10001`, mode 2775),
   reached by a process the image had created as uid 10001 with gid 999.
   `tokenfuse_core::agent_event::Exporter::from_env` opened the path, got
   `Permission denied`, handed back the disabled exporter and said nothing;
   the gateway's own wrapper warned on the same failure and the Cloud's
   `main.rs` called the convenience form that did not. Four `budget_exhausted`
   incidents existed and none reached the bus, and the log offered nothing to
   read. So `from_env` now hands back what happened beside the exporter
   (`Startup::Off` / `On` / `OpenFailed { path, error }`) and offers no form
   that swallows the failed case; `Startup::line` carries the one line and its
   level, so the gateway and the Cloud log the same words: the variable, the
   path, the operating system's error, and that the export is OFF. The unset
   case still costs nothing and logs nothing. The images create group 10001
   before the user and put the user in it, so `id` reads `uid=10001 gid=10001`
   (@measured on `debian:bookworm-slim` 2026-09-18: `useradd -r -u 10001`
   alone gives `gid=999` and `touch` in a `root:10001 2775` directory fails
   with `Permission denied`; with `groupadd -g 10001` first the file is
   created as `10001:10001`). The launchers pre-creating the file is their own
   change.
   *(partly gated: the mixed-schema test in `crates/gateway/src/sqlq.rs` covers
   the Parquet read path; the exporter's two promises are held by
   `a_disabled_exporter_does_no_work_at_all`,
   `an_unopenable_path_falls_back_to_disabled_rather_than_failing`,
   `a_directory_as_the_events_path_is_also_fail_open`,
   `an_empty_path_is_treated_as_unset` and
   `a_missing_agent_id_is_skipped_and_counted_never_invented`; the startup
   report by `crates/cloud/tests/it/events_export_startup.rs`, which runs the
   real `tokenfuse-cloud` binary against a 0500 directory and reads its log
   (`a_control_plane_whose_events_file_cannot_be_created_says_so_at_warn_and_keeps_running`,
   red on the unfixed binary with the whole startup log quoted: the keys
   error, `listening on`, and not one line naming the path; its guard
   `a_control_plane_with_a_writable_events_path_says_the_export_is_enabled`
   green on both sides), by
   `an_unwritable_directory_is_named_at_warn_and_the_export_is_off` in
   `gateway::events` (red on the wording: the old line named the path twice
   and never said the export was off) and by three in `core::agent_event`
   (`from_env_reports_an_unset_variable_as_off_with_nothing_to_log`,
   `from_env_reports_an_opened_file_with_its_path_and_where_the_chain_resumed`,
   `from_env_reports_an_unopenable_path_at_warn_and_the_export_is_off`);
   the images by
   `every_image_that_creates_uid_10001_creates_group_10001_first_and_puts_the_user_in_it`
   in `crates/gateway/tests/it/image_user_group.rs`, which walks the repository
   for every `Dockerfile*` rather than naming two, panics as having measured
   nothing if it finds none creating uid 10001, and was red naming both files.
   Scenarios: `features/the-events-file-that-cannot-be-created.feature`, six,
   each bound. Not a script gate: nothing stops a third process calling
   `from_env` and matching `OpenFailed` with `{}`, which the compiler cannot
   see; the binary-level test is what holds the Cloud)*
7. **A level-triggered detector is edge-converted at the source.** Four of the
   cloud's detectors fire on discrete trips (a block, a loop repeat, a burst),
   so one trip is one event. `budget_threshold` is not like them: once
   `spent/budget` is over the line it stays over, because spend never goes
   down. A condition of that shape must emit on the TRANSITION only, or every
   later call in the run writes another line into the shared event log, which
   is the resource that saturates first in this stack (about 0.4 KB per
   decision, so a busy run fills a volume that CPU never touches). The edge
   marker is the incident's own existence, which rides in the snapshot, so a
   restart does not re-notify either. `set_budget` clears it, because a new
   budget is a new line to cross.
   *(test: `budget_threshold_is_exported_once_per_crossing`, plus
   `raising_a_budget_lets_the_threshold_fire_again` for the reset)*

   `spend_spike` was the same shape and was left alone here, then rewritten on
   2026-08-03 (invariant 10): it is now edge-triggered too, on the transition
   into a spike, with the marker in memory beside the other trackers rather
   than on the incident. A restart mid-spike therefore costs one extra report,
   which is the price of not deleting the incident to re-arm it.

8. **An incident's name is a claim, and its trigger has to support that
   claim.** `budget_exhausted` fires on `budget_exceeded` and on nothing else.
   It used to fire on the whole `is_budget_protection` set, which also holds
   `loop_detected`, `policy_violation`, `wasm_policy` and `killed`. That set is
   correct where it comes from: all five avoid spend, so all five belong in the
   savings report. As a trigger for an incident with this name it states
   something untrue about a run that may have no budget at all, and the stack
   mails that sentence to a human at three in the morning.

   Measured on a live cluster 2026-08-02: a run blocked three times by the loop
   detector, no budget ever set, raised a High incident saying its budget was
   gone, and the notifier delivered exactly that. The two thresholds are both 3
   by default, so a real `sustained_loop` could not be raised WITHOUT a false
   `budget_exhausted` beside it, and the fiction outranked the truth on
   severity. Narrowed by the user's decision the same day.

   The general form, which is the part worth keeping: a set that answers "did
   this save money" is not a set that answers "did this run out of money", and
   sharing one predicate between a report and an alert is how the second
   question quietly inherits the first one's answer.
   *(test: `budget_exhausted_needs_a_budget_block_not_any_saving_block`, which
   also asserts the savings figure is unchanged, and
   `a_looping_run_raises_the_loop_and_nothing_about_money`; both verified by
   restoring the old predicate, which fails them)*

9. **A refusal that can wake somebody has a type of its own.** This is what
   makes `breaker_tripped = medium` honest rather than merely quieter. Every
   reason the breaker can give either emits its own event where it is decided
   (DLP, taint, identity) or is raised by the control plane from the settled
   record (budget exhaustion, loops, kills). The two that had neither, a unit's
   monthly cap and a refusal by this gateway's own policy or wasm evaluator,
   now emit `unit_cap_exceeded` and `policy_deny` beside the generic record.

   The rule generalises past these two: lowering the severity of a generic
   event is only safe when every case it covers is also reported specifically.
   Otherwise it is not a reduction in noise, it is a hole.
   *(test: `the_two_refusals_with_no_other_event_get_their_own` and
   `a_reason_that_already_has_an_event_is_not_reported_twice` in
   `gateway::proxy`, which also pins that the six reasons with their own events
   do NOT get a second one, since double-reporting would make every count of
   them wrong; plus `both_new_events_outrank_the_generic_one`)*

10. **A name that promises a change is measured as a change.** Two detectors
   carry one now, and both used to measure a size instead.

   `spend_spike`
   compares an org's last minute against ITS OWN recent normal: the burn over
   the preceding half hour, per minute, times a configured multiple, with the
   old fixed rate kept as a floor beneath which no multiple counts.

   It used to be the rate alone, which measured a HEIGHT while the name
   promised a CHANGE. An org whose ordinary working day sat above the line
   raised a spike on every ingest batch for as long as it kept working, and an
   org whose spend genuinely jumped tenfold under the line raised nothing. This
   is invariant 8's shape again, found by the audit invariant 8 asked for.

   Three conditions, each earning its place: the floor, because without one a
   jump from a rounding error to twice a rounding error is an infinite
   multiple; the multiple, which is what makes the word true; and some history,
   because an org whose first ever minute is expensive has not spiked, it has
   arrived. A baseline of zero is deliberately allowed to trip, since idle to
   hot is the runaway case this exists for, and the floor is what keeps that
   honest.
   `fanout_explosion` is the same shape and was rewritten the same day: an
   agent's distinct runs this window against its OWN habit, the average of its
   completed windows, with `fanout_runs` kept as the floor. An agent whose
   ordinary job is twenty concurrent runs tripped it every window, and one that
   normally drives two and suddenly drove nineteen tripped nothing.

   Its history is a count per fixed bucket, NOT a longer run-id deque, and that
   is load-bearing: the deque is capped at `INCIDENT_TRACKER_CAP` distinct runs,
   so a busy agent stretching it to cover a baseline would evict its own history
   and then read as an explosion forever. The fault would have come back in the
   fix for it, at the exact scale where it matters most.

   Both are edge-triggered for invariant 7's reason, and both allow a baseline
   of zero to trip, because idle-to-hot is the runaway case these exist for and
   the floor is what keeps that honest.
   *(test, spike: `a_steady_burn_above_the_line_stops_being_a_spike`,
   `a_jump_over_its_own_normal_is_a_spike`, `a_jump_below_the_floor_is_not_a_spike`,
   `an_org_with_no_history_has_not_spiked`,
   `a_quiet_org_that_suddenly_spends_is_a_spike`,
   `a_spike_is_reported_once_per_crossing`. Fan-out:
   `a_steady_fan_out_is_not_an_explosion`,
   `a_jump_over_its_own_habit_is_an_explosion`,
   `a_jump_below_the_floor_is_not_an_explosion`,
   `an_agent_with_no_habit_yet_has_not_exploded`,
   `an_explosion_is_reported_once_per_crossing`. In each set the steady case,
   the no-history case and the once-per-crossing case fail on the old
   predicate, which is how they were checked)*

11. **A silenced advisory carries a reason, and the reason is re-established on
   every run.** `cargo audit` reads the lockfile, which is correct and is why
   it can flag a crate cargo records but never compiles. Silencing that is
   sometimes right; silencing it with a sentence in a comment is not, because
   the sentence stops being true without saying so and the entry then protects
   nothing while looking like a decision.

   Today's single entry is rkyv (RUSTSEC-2026-0235). It no longer reaches any lockfile: rust_decimal 1.43.0 dropped its rkyv dependency, so `cargo update -p rust_decimal --precise 1.43.0` in crates/cluster removed rkyv from that lockfile (`@measured` 2026-10-19), and the entry is stale until its follow-up removes it.
   That is a checkable fact rather than a judgement, so `scripts/audit.sh`
   asserts it: the crate must be absent from the build graph of both manifests
   under `--all-features --target all`, and an ignore with no recorded crate is
   refused outright rather than trusted.

   **A second kind of ignore is allowed, and it carries an expiry.** Two
   entries, RUSTSEC-2026-0391 (zstd 0.13.3) and RUSTSEC-2026-0403 (zstd-safe
   7.2.1), are a temporary accepted risk and not an absence: zstd IS built.
   `@decided` 2026-10-28: accept both until DataFusion 56 (parquet and
   arrow-ipc 60) can be taken, rather than leave main red or take unreleased
   DataFusion; the fixed zstd 0.14.3 and zstd-safe 8.2.0 need parquet and
   arrow-ipc 60, and DataFusion 55.2.0 pins them to ^59.2.0. The same change
   moves zstd-sys to 2.1.2, which clears RUSTSEC-2026-0410 for real.
   `@claude` reading, not run: parquet and arrow-ipc 59.3.0 are the only crates
   that depend on zstd, and their library code calls only `zstd::bulk`,
   `zstd::compression_level_range` and `zstd_safe::{get_frame_content_size,
   compress_bound}`, which neither advisory touches. Do not move zstd-safe
   within 7.x: 7.2.2 and later sit inside the affected range of a further
   advisory that 7.2.1 does not.
   The reason is bounded, so `scripts/audit.sh` reads the three lockfiles as
   text and fails when any part stops holding: parquet or arrow-ipc 60 or later
   is present (the ignore has expired and must be deleted), zstd leaves 0.13.x
   or zstd-safe leaves 7.x, zstd or zstd-safe is absent from every lockfile
   (the ignore matches nothing), or a crate other than parquet and arrow-ipc
   (for zstd-safe: other than zstd) depends on them.
   *(gate: `scripts/audit.sh`, `BOUNDED` and `EXPIRES_AT`; teeth cases in
   `gates-have-teeth.sh` plant each of those faults in the lockfile, require
   the gate to stay green on the lockfile as it stands, and require
   cargo-audit itself to name the two advisories again once the ignores are
   removed.)*

   **Both bounded ignores are retired as of 2026-12-05, and the paragraph above
   is kept as the record of why they existed.** `@claude` 2026-12-05: the
   decision accepted the risk because no fix was reachable on DataFusion 55;
   upstream has since published fixes on the lines it can take, zstd ^0.13.4
   and zstd-safe ^7.4.0 (the advisory files for RUSTSEC-2026-0391 and
   RUSTSEC-2026-0403, read 2026-12-05). zstd-safe 7.4.0 is also listed as
   patched for the 7.2.2-and-later advisories the warning above is about, so
   that warning no longer applies. The lockfiles now carry zstd 0.13.4,
   zstd-safe 7.4.2 and zstd-sys 2.2.0, both entries are gone from
   `.cargo/audit.toml`, and `BOUNDED`, `EXPIRES_AT` and their nine teeth cases
   were removed with them, since a check with an empty table measures nothing.
   `@measured` `./scripts/audit.sh` 2026-12-05: 0 vulnerabilities in all three
   lockfiles with only RUSTSEC-2026-0235 ignored. The bounded check is in git
   history before that commit if an ignore of its kind is argued again.

   **The same script refuses to audit against a dirty advisory database, and
   that is a different failure worth naming.** `cargo audit` fetches by pulling
   into `~/.cargo/advisory-db`, and `git pull` never removes an untracked file.
   It then reads the DIRECTORY rather than git `HEAD`, so a stale file that once
   landed there is loaded as an advisory forever while every fetch reports
   success. On 2026-08-09 an upstream rename left the old path behind locally,
   cargo-audit saw one id twice and refused to load the whole database, and the
   condition was written up as an upstream outage for hours. It was not:
   `git grep -l <id> HEAD` returned one path throughout, and `git clean -fd`
   fixed it in one command. `--ignore` does not help, because the failure is at
   database LOAD, before any ignore is evaluated.
   *(gate: `scripts/audit.sh` refuses and NAMES the untracked files before
   cargo-audit runs, because cargo-audit's own error names an advisory id and
   sends a reader to the wrong repository. Verified by planting the exact file
   that caused it.)*

   The same script is also the one caller of both audits, because the ignore
   list would otherwise need a second copy inside `crates/cluster`:
   cargo-audit reads `.cargo/audit.toml` from the current directory and does
   not walk up. This estate has been bitten twice by a check living in two
   copies.
   *(gate: `scripts/audit.sh`; verified by pointing the recorded crate at one
   that IS built, which fails it, and by adding an ignore with no recorded
   reason, which also fails it. Both of those were done by hand once, in the
   session that wrote the script, and nothing re-ran them for three days; they
   are now cases in `gates-have-teeth.sh`, together with a third the sentence
   above never claimed, the ignore list deleted entirely, which must fail as a
   missing single source rather than pass with nothing to check. None of the
   three reaches `cargo audit`, so they cost no advisory-db fetch.)*

12. **A number this repository states about itself is checked against itself,
   in every file that states it.** A figure on a page has no owner and no clock:
   it is right the day it is written and the suite grows in commits that never
   open the page.
   Measured 2026-08-05, this repository was the worst case in the estate: the
   it-rat.com page for TokenFuse said **513 tests where the workspace runs 709**,
   and nobody knows for how long. It was not wrong when written; nothing was
   watching it. The badge counts every `test result:` line `cargo test --all`
   prints, which is the whole workspace and exactly what a contributor sees at
   the end of a run, so it is reproducible in one command. `crates/cluster` is
   deliberately excluded: it is its own workspace behind a feature with its own
   CI job, and folding it in would make the figure irreproducible with the plain
   command the badge implies.

   **The "in every file" half was added 2026-08-05, and it is the half this
   estate had to learn twice.** Gating the badge alone left the same figure
   written in prose one file over: PROGRESS.md said **100 passing (core: 60,
   gateway: 40)** while the workspace ran 747, a sevenfold error, and it was
   found by somebody reading rather than by the gate that existed precisely for
   this. A number is not gated because it is prominent; it is gated because it
   is stated. PROGRESS.md also breaks the total down per crate, and the check on
   that is deliberately weaker: the parts must SUM to the measured total, which
   catches a breakdown drifting out of step and not two compensating errors. The
   limit is written in the script rather than left to be discovered.

   The PROGRESS.md half reads only the **Test status** section, not the whole
   file, and that is not tidiness. The rest of that file is prose which
   legitimately quotes older counts while explaining how they drifted, and
   reading everything made this gate fail on a paragraph recording its own
   history lesson. A check that a true sentence can break is a check somebody
   eventually deletes.
   *(gate: `scripts/stated-numbers.sh`, which covers README.md and PROGRESS.md;
   verified against five mutants: the badge off by one, the PROGRESS total off
   by one, a breakdown that no longer sums, and either figure reworded out of
   the file, each of which fails it and names both figures. The fifth pins the
   scoping in the other direction: an old count quoted in prose outside the Test
   status section must NOT fail it)*

13. **A failure nobody else reports is made visible, once per distinct kind.**
   `CloudSink::ship` matched only the transport error `reqwest` returns when a
   request never gets an answer at all. `reqwest` answers `Ok(Response)` for
   every status it DOES get, so a 401, 403 or 500 from `/v1/ingest` went past
   that arm and left nothing behind: no log line, no counter, no metric. The
   gateway went on metering locally and answering every call exactly as before,
   so a gateway whose cloud key is wrong, rotated, or short of the role the
   endpoint requires was byte for byte a healthy one from both ends while the
   org's spend never reached the control plane at all. Two deployment repos had
   already written the symptom into comments (stack-k8s: "the money plane is
   deaf"; stack-single: "it looks exactly like a working deployment from the
   outside"), which is what a fault with no signal looks like. It was known well
   enough to be folklore in two other repositories because the code said
   nothing.

   A refusal now warns once per distinct status per sink, and the repeats drop
   to debug. Both halves are the rule and neither survives alone. Raising the
   level without the gate is invariant 7's failure in another costume: the same
   wrong key refuses EVERY batch for as long as the process runs, so a
   per-batch warning writes one configuration fault into the log several times
   a second and buries the enforcement decisions sharing it. Keeping the gate
   without the level leaves the fault exactly where it was.

   The boundary is deliberate and is the other half of the claim: a control
   plane that cannot be REACHED stays at debug, because that fault is usually
   transient, it clears without anybody editing configuration, and it was
   logged before. What earns a warning is not "something failed". It is
   "something failed, it will not clear itself, and no other part of the estate
   will ever mention it".

   Adopted `@decided 2026-08-05`: merge it and add it as an invariant; the wording
   and the general form above are `@claude`.

   Since invariant 53 (2026-09-18) an unreachable control plane is also said
   once per outage, at its start and at its end, by the retry queue; the
   attempts themselves stay at debug, so this boundary is unchanged: a status
   answer is a refusal and is never queued.
   *(test: `a_refused_push_is_visible_to_the_operator`,
   `a_control_plane_that_refuses_every_batch_is_reported_once`,
   `a_second_distinct_status_is_reported_again`,
   `an_accepted_batch_is_never_reported` and
   `a_control_plane_that_cannot_be_reached_is_not_a_refusal` in
   `gateway::cloudsink`. Each was checked against a mutant rather than written
   green: restoring the old `send()` call fails four of the five, a
   warn-per-batch version fails the once-per-status one, a version that reports
   successes fails the accepted-batch one, and escalating transport errors
   fails the unreachable one)*

14. **A value another repository has to agree with is published, not retyped.**
   The estate consumes this repository's wire vocabulary by value: somebody
   reads the Rust and types the strings into their own language. Reported
   2026-08-06, verdryx's blocked-decision mirror carried seven wire strings
   while `BreakerReason` had carried nine since 2026-07-23, so for eleven days
   avoided estimates were counted as real spend. It carries two more
   hand-copies (the price book, the Parquet column names), and genaryx copies
   verdryx's SQLite schema into a Rust doc comment. This repository cannot check
   any of those and does not try to; what it can stop being is the reason the
   next copy is wrong.

   `contracts/tokenfuse-constants.json` is the published form: Breaker reasons
   with statuses, the blocked-decision set, agent-event types with their fixed
   severities, both Parquet schemas, and the default price book. **It is
   generated, and that is the load-bearing half.** A hand-maintained constants
   file is the original defect with an extra step, a file that can disagree with
   the constants it names, which is why the gate compares the committed copy
   against freshly generated bytes rather than reading the file's word for it.

   **This gate BUILDS, unlike the four text gates above it, and the difference
   is deliberate.** No regular expression can ask `EventType::severity` what it
   returns, and CLAUDE.md already records what regex gates cost: three of four
   stopped matching while being written and reported success. The price is a
   recompile in CI, paid by the one check whose entire job is that a published
   value is what the code says it is.

   Two smaller things here are load-bearing and easy to undo by accident. The
   artifact path carries NO version, because a versioned filename is how a
   consumer keeps reading the old file forever after a bump; `schema_version`
   inside it is the signal instead. And `PriceBook::entries` sorts, because the
   book is a `HashMap` and an unsorted projection makes the committed file
   disagree with itself run to run, which turns the gate into noise.
   *(gate: `scripts/constants.sh`, plus eight tests in `gateway::constants`,
   every one of which was checked against its own mutant on 2026-08-06. Two of
   them failed that check first and had to be rewritten: they took their
   expected COUNT from the same array the artifact is generated from, so
   deleting a variant from it passed. The expectation is now written out
   independently. A test whose expectation comes from the thing under test
   cannot fail, and it looks exactly like a test that has nothing to catch)*

15. **Under strict, identity comes from the credential and never from a
   header.** `crates/gateway/src/clientkeys.rs` exists because anything a
   caller can choose, a caller can change: a cap keyed on `x-fuse-agent-id` is
   bypassed by sending a different one, and somebody else's can be burned on
   purpose. `IdentityMap::resolve` then ran the binding check only for a
   `key_id` with an explicit `keys[]` entry, and every OTHER authenticated
   caller fell through to prefix matching on exactly that header.

   So a real credential the map did not bind had two ways past a unit's
   monthly cap, and `TOKENFUSE_IDENTITY_STRICT` closed neither, because it
   governs the binding check and this path never reached one. An agent id
   matching no prefix resolved to no unit, which makes `unit_reservation`
   `None` in the proxy and skips the cap entirely. One matching a different
   unit's prefix charged that unit. Both were silent: startup warned about the
   opposite mismatch (a map `key_id` with no client key) and not this one, and
   the docs described the prefixes as the fallback "for unkeyed traffic",
   which was true of the case they had in mind and not of this one.

   Strict now refuses both, and refusing the SECOND is the decision worth
   recording. Attributing it would have been defensible (a unit did resolve),
   and it is wrong for this invariant's reason: the only thing connecting that
   caller to that unit is a string it wrote. A credential the map DOES bind is
   unaffected in both directions, because the prefixes are never consulted for
   it.

   Two boundaries keep this from breaking deployments, and both are
   load-bearing. `off`, the default, is byte-identical: the resolved unit is
   unchanged in every case and `off` never consults the mismatch, so the only
   mode that behaves differently is one an operator asked for. And a map that
   is not configured reports nothing, because `main.rs` parses
   `TOKENFUSE_IDENTITY_STRICT` and `TOKENFUSE_IDENTITY_MAP` independently:
   strict without a map is a live configuration, it has always been a no-op,
   and without that guard enforce would answer 403 to every authenticated
   call on upgrade.
   *(test: `the_monthly_cap_cannot_be_skipped_by_choosing_an_agent_id`,
   `strict_refuses_an_authenticated_key_the_map_does_not_bind`,
   `strict_refuses_an_unbound_key_that_points_at_another_units_prefix`,
   `strict_still_allows_a_bound_key_and_bills_its_own_unit`,
   `an_unmapped_key_is_unchanged_when_strict_is_off` and
   `warn_reports_an_unbound_key_without_refusing_it` in `gateway::proxy`, plus
   four in `gateway::identitymap` including
   `a_bound_key_is_never_diverted_by_a_prefix_for_another_unit` and the
   disabled-map guard inside
   `the_default_map_is_disabled_and_resolves_nothing`. Each of the six failing
   ones was run against the unfixed code first. Two OLD tests asserted the
   defect as expected behaviour and were changed, which is recorded in their
   bodies rather than left to be noticed in a diff)*

16. **A command this repository tells somebody to run can run.** The gateway
   gained a precondition on 2026-08-05 (no `TOKENFUSE_UPSTREAM` and no
   `TOKENFUSE_ALLOW_STUB` means it exits 2 rather than metering invented usage
   as spend, #141). Nothing that advertised the old behaviour moved with it:
   the README's headline "try it in one command" and its own get-started step,
   the Dockerfile comment, the crates.io crate's doc, the Show HN draft, and
   `cloud/docker-compose.yml`, whose gateway service would have crash-looped on
   the next image build. `grep -r ALLOW_STUB docs/` returned nothing at all.

   The general form is the reason this is an invariant rather than a fix: **code
   acquires a precondition in a commit that never opens a document.** It is the
   same shape as invariant 12's stated numbers, and it fails the same way, on
   somebody else's machine, at the worst possible moment, which for a quickstart
   is the first thirty seconds a stranger spends on this project.

   What the gate holds is exactly one precondition, the one the binary enforces
   at startup. It deliberately ignores subcommand invocations (`… -- constants`,
   `tokenfuse top`), which share the binary and need no provider, because a gate
   that fires on a correct command gets deleted by whoever is unblocking CI.
   The control plane got the same kind of precondition on 2026-07-22 (c5deb17:
   loopback unless `TOKENFUSE_CLOUD_HOST` says otherwise) and the compose stack
   kept its old shape until 2026-10-09: inside a container that loopback is the
   container's own, so neither the gateway nor the published port could reach
   the plane, and the file also carried a literal key. The gate now holds the
   compose control plane to three things: a non-loopback `TOKENFUSE_CLOUD_HOST`,
   every published port on `127.0.0.1`, and keys taken from `${...}` rather than
   written into the file (the gateway's `TOKENFUSE_CLOUD_KEY` too). And the
   compose images name the release the README badge names: since #273 the
   release workflow publishes version tags only, and the file asked for
   `:latest` on all three images, a tag the registry has never held.
   *(gate: `scripts/runnable-quickstart.sh`; verified against nine mutants: the
   flag removed from the README quickstart, the flag removed from the compose
   gateway service, a subcommand invocation which must NOT fail it, the
   compose image renamed, which fails as "measured nothing" rather than passing
   because it found nothing to check, and for the control plane its host
   removed, its port published on every interface, a key written into the
   file, and its image renamed, again "measured nothing"; and a compose image
   back on a tag other than the badge's)*

17. **A guarantee that is off until somebody sets a variable is not a
   guarantee.** Established on a live cloud range 2026-08-04, where three
   separately defensible defaults combined into a deployment that could pass
   every check it had and be governed on paper: `TOKENFUSE_DLP` unset meant
   `off`, so the scanner this product advertises scanned nothing; a call with no
   `x-fuse-run-id` reached the provider and was recorded in no ledger, trace or
   event stream; and the check that would have caught either read environment
   variables (invariant 19).

   Both defaults now point the other way, and BOTH halves of that are the rule.
   A default that cannot be turned off is a prohibition, and an operator with a
   real reason (a prompt corpus full of things that look like keys, a gateway in
   front of a client that cannot add a header yet) needs one variable, not a
   fork: `TOKENFUSE_DLP=off` and `TOKENFUSE_REQUIRE_RUN_ID=0`. The upgrade
   consequence is a `403` and a `400` on paths that used to succeed, which is
   stated in the README rather than discovered.

   The boundary is deliberate: `TOKENFUSE_DLP_PII` did NOT move. Its false
   positives are ordinary prose rather than credentials, and the range
   established nothing about it. Turning something on by default is a claim that
   its true positives outweigh its false ones, and that claim needs evidence per
   scanner, not per repository.
   *(test: `secret_scanning_is_on_by_default`,
   `a_call_with_no_run_id_is_refused_by_default` and
   `metering_is_required_by_default` in `gateway::proxy`, each run against the
   unfixed code first; plus six in `gateway::defaults` pinning the vocabulary,
   including `a_misspelt_dlp_value_never_reads_as_disabled` and
   `pii_masks_stay_off_when_nothing_is_configured`. One OLD test asserted the
   pass-through default as correct and was flipped, with the reason in its body)*

18. **A detector that scales as computation does not automatically scale as an
   alert.** Measured 2026-08-04: 999 agents produced 3000 alerts, every agent
   tripping all three detectors that had anything to say about it, with trip
   counts inside the largest running from 1 to 73, median 2, and the planted
   runaway at 45. Every one of those alerts carried the same severity. The
   signal was in the data and printed in the summary line; the field an operator
   SORTS by was identical on all thousand rows.

   So severity comes from the magnitude a detector measured, not from the name
   of the detector. Three details are load-bearing. It escalates on a MULTIPLE
   of the detector's own threshold (four, then sixteen), not on a second fixed
   threshold, which would measure a size again one level up and put a busy agent
   permanently at critical: this is invariant 10's lesson applied to severity
   rather than to triggers. It never falls, because two of these detectors count
   inside a window, and an incident that downgraded itself would move down a
   triage list while the run that earned it is still open. And the base severity
   is the floor, so an incident at the line reads exactly as it did before.
   *(test: `a_run_blocked_far_past_the_threshold_outranks_one_that_just_crossed`,
   `a_loop_that_keeps_going_climbs_the_scale`,
   `severity_records_the_worst_it_reached_and_never_walks_back`,
   `the_ladder_is_a_multiple_of_the_threshold_not_a_second_threshold` and the
   overeager guard `a_loop_that_only_just_crossed_keeps_its_base_severity`, in
   `cloud::store`. Verified against four mutants: severity ignoring the
   magnitude, escalating on the threshold itself (which fails the guard AND four
   older tests), and a later trip walking the severity back down. The last one
   passed the first version of its test, because the magnitude had fallen so far
   that the detector no longer fired at all, so the test now ages the window out
   and re-trips at a magnitude that is genuinely lower)*

19. **A check that reads configuration proves nothing about behaviour.** The
   deployment check for "the policy plane is on the data path" read environment
   variables, so a plane that had never returned a verdict passed it. The range
   walked into it: a missing identity header made a healthy PDP answer nothing,
   the gateway reported `wardryx unreachable`, and an operator would have gone
   to repair a machine that was fine.

   `GET /v1/policy-plane` reports what the PDP ANSWERED. Two parts of that are
   the invariant rather than the implementation. A failmode fallback is counted
   as a fallback and never as a verdict, because fail-open turns an outage into
   an `allow`, which is the exact state the check exists to distinguish. And the
   evidence expires: the facts are scoped to a window, so a plane that answered
   once last March does not report as live.

   `allow_and_deny_seen` is deliberately hard to satisfy, and that is the point.
   It stays false until a real deny comes back, which normally means a
   deployment drill that sends one call the policy must refuse. This is the
   invariant trailryx already carries in another form: **a check that cannot
   fail reports zero forever**, and it looks exactly like a check with nothing
   to report.
   *(test: six in `gateway::policyplane` including
   `a_failmode_fallback_is_never_evidence_of_a_verdict`,
   `allows_alone_do_not_prove_the_plane_can_refuse` and
   `a_zero_timestamp_is_never_read_as_recent`; three in `tests/it/policy_plane.rs`
   for the endpoint; and two in `tests/it/wardryx.rs` for the wiring underneath,
   which no unit test can see: `a_verdict_off_the_wire_is_recorded_as_one` and
   `an_unreachable_pdp_never_counts_as_an_allow`. Every one was checked against
   its own mutant)*

   **A PDP that answers with a status outside 2xx is reported by that status,
   and it is still a fallback.** The range's sentence above was also this
   gateway's own wording until 2026-09-24: `WardryxClient::decide` decoded
   every answer as a decision, so wardryx's 400 for a question with no subject
   (`agent_id and run_id are required`), a 401 for a wrong
   `TOKENFUSE_WARDRYX_KEY` and a 5xx each became ``wardryx unreachable (wardryx
   response was not valid JSON: missing field `decision` ...)``, first seen that
   day on a live gateway in shadow mode. The status is now checked before the
   body is decoded, and an answer outside 2xx is `WardryxError::Refused`,
   naming the route, the status, and wardryx's own `{"error": ...}` message
   when the body carries one, else the standard reason phrase. The message is
   cleaned by `injection::sanitise`, the one copy of the invisible-character
   list, and capped at 120 characters, and at most 4 KiB of the body is read.
   The reason then reads `wardryx answered 401 on /v1/decide: missing or
   invalid bearer token; failmode=Closed applied`. A 2xx that does not decode
   stays `Decode`, and a PDP nobody can reach still says `wardryx unreachable`.
   `@decided 2026-09-24`: an answer outside 2xx is its own kind naming the
   status, the failmode decides it exactly as before, it is never cached, and
   a 2xx that does not decode stays a decode error.

   What does not move is this invariant's half. A refusal is a fallback and
   never a verdict: it is counted in `unreachable_fallbacks`, whose name
   predates the case and is on the wire of `/v1/policy-plane`, so it stays.
   `WardryxOutcome::unreachable` stays true for it, because what `proxy` and
   `mcpbroker` key on is "no policy decided this". Invariant 24's
   `dependency_failed` fires for it at stage `decide`, with the reason as its
   detail, which the 120-character cap keeps inside the 200 the event holds.
   `@claude 2026-09-24`: stage `decide` and not `response`, because `response`
   is a provider's refusal and heraldyx renders it as one; and
   `/v1/filter-tools` reports every status outside 2xx except 404 as the same
   kind (invariant 61), so one fact has one kind on both routes.

   **Where it says nothing.** A wrong key warns on every call, as every decide
   failure always has; invariant 13's once-per-status rule is not applied
   here. A body in any shape other than wardryx's is not quoted, so a proxy
   answering in front of wardryx shows only its status and standard phrase.
   The reason reaches a caller's 403 under enforce with `failmode=closed`, as
   every fallback reason already did. heraldyx renders none of `data`, the
   detail included, so its mail for a refusal still says the plane could not
   be reached, as it did before this change; telling a refusal apart there
   needs a structured member on the event, which is an agent-passport SPEC
   change and not made here. A 2xx body is still read whole, so a PDP answering
   200 with a body that never ends holds the call until the timeout. And
   `UnknownDecision` still quotes the PDP's `decision` string uncleaned and
   uncapped.
   *(test: in `gateway::wardryx`,
   `a_refusal_is_logged_and_reasoned_by_its_status_not_as_bad_json`,
   `every_non_2xx_names_its_status_and_the_failmode_is_unchanged`,
   `a_refusal_is_counted_as_a_fallback_and_never_cached`,
   `a_2xx_that_does_not_decode_stays_a_decode_error`,
   `a_pdp_nobody_can_reach_is_still_called_unreachable`,
   `a_hostile_refusal_body_becomes_one_short_line` (40 seeded rounds),
   `a_refusal_whose_body_never_ends_is_reported_without_waiting_for_it` and
   `a_filter_tools_refusal_names_its_status_and_what_wardryx_said`; in
   `tests/it/wardryx.rs`,
   `a_pdp_refusal_in_shadow_reaches_the_trail_by_its_status_not_as_bad_json` and
   `a_wrong_key_401_is_recorded_as_a_refusal_and_still_fails_closed`. Red first,
   @measured `cargo test -p tokenfuse-gateway` against 3fe4f6e with these tests
   added 2026-09-24: the 401 trail detail read ``wardryx unreachable (wardryx
   response was not valid JSON: missing field `decision` at line 1 column 24);
   failmode=Closed applied``, and the endless-body test waited 10.08 s for the
   timeout. Three guards (the fallback count with the cache, `Decode`, and an
   unreachable plane) were green on both sides and are held by mutants
   instead. Fifteen mutants planted in the product code and reverted, each
   caught by name in the pull request. One of them, a 404 on
   `/v1/filter-tools` read as a refusal, passed
   `a_wardryx_without_the_route_is_named_once_and_measures_nothing` until that
   test asserted the line says the route is missing. Scenarios:
   `features/a-pdp-that-answers-is-not-unreachable.feature`, eight, each bound)*

20. **A door with nothing behind it does not open onto the network.** The MCP
   credential-broker resolves `{{secret:NAME}}` handles against the whole
   vault and forwards to any configured upstream, so anything that reaches
   its port can spend every credential in it. Until 2026-08-05 the only guard
   was the loopback default; #169 then added optional client credentials and
   a startup warning on a wider bind, but deliberately stopped short of
   refusing to start, because that breaks a running deployment at boot and is
   a decision, not a fix (docs/12's "still open" note).

   That decision is now made. A non-loopback bind with no `TOKENFUSE_MCP_KEYS`
   configured refuses to start (`mcpbroker::refuse_open_bind`), naming the
   address, the missing configuration, and the opt-out in the same error: an
   operator who has deliberately decided to run the broker open sets
   `TOKENFUSE_MCP_ALLOW_OPEN_BIND=1`, parsed exactly like `TOKENFUSE_ALLOW_STUB`
   (only `1` or `true` count, not any other non-empty string). Two cases are
   unaffected either way, on purpose: a wide bind WITH credentials configured,
   which is a posture this repository already lets an operator choose and
   keeps only warning (`bind_exposure_warning`, unchanged); and the loopback
   default itself, which must not get harder for the common local case.

   Loopback for the refusal is asked of the standard library
   (`IpAddr::is_loopback`), not matched as a string. `bind_exposure_warning`
   deliberately keeps a narrower, Cloud-matching string set, because there a
   false warning on `127.0.0.2` costs one extra line an operator reads past;
   here the same gap would either refuse to start a deployment that was never
   exposed, or start one that is, and both cost more than a warning does.
   *(test: `an_open_bind_with_no_keys_refuses_to_start`,
   `a_loopback_bind_is_never_refused`,
   `configured_auth_avoids_the_refusal_leaving_only_the_warning`,
   `the_operator_can_opt_out_of_the_refusal`,
   `opting_out_of_the_refusal_does_not_silence_the_warning` and
   `loopback_is_the_standard_librarys_answer_not_a_string_match`, all in
   `gateway::mcpbroker`. The first five were run against the unfixed code
   first: `refuse_open_bind` did not exist, so the suite failed to compile)*

21. **Radar reports what it sees; it is not where the sensor grows.** The
   estate has two implementations of one eBPF sensor: `crates/radar` here, and
   idryx's `internal/ebpfcapture`, a Go port of this one. Every capability the
   sensor gains from now on is built in idryx, and radar's job narrows to
   emitting what it observes into the shared agent-event stream instead of
   printing a table to a terminal.
   *(@decided 2026-08-08: idryx is the primary sensor; radar is reduced to an event sender)*

   **Three defects found on 2026-08-08 are why the direction is that way and
   not the other** (@claude, read off both trees). `radar-ebpf` reads the
   syscall argument at a hard-coded `ctx.read_at::<u64>(24)`, so it is not
   CO-RE: it counts bytes where the port reads a BTF-typed
   `trace_event_raw_sys_enter`, and a layout that changes is a layout this
   crate would follow silently.

   **This sentence said "reads the wrong bytes anywhere else" until
   2026-09-09, and that was wrong.** `struct trace_entry` is 8 bytes, then
   `long id`, then `unsigned long args[6]` from offset 16, so `args[1]` is at
   24 on every LP64 architecture, aarch64 included. Confirmed by running: with
   the architecture refusal lifted in a throwaway copy, the program built for
   aarch64, loaded on Linux 7.0.12 aarch64, and reported both test
   destinations exactly as connected. 32-bit is genuinely different, and the
   refusal covers it.

   **That correction carried a false sentence of its own, corrected the same
   day.** It said the layout was "read off an aarch64 kernel's own BTF". No
   aarch64 BTF was read. The header that was actually consulted is idryx's
   committed `vmlinux.h`, and that one is x86_64's: its `struct pt_regs` runs
   r15, r14, r13, r12, bp, bx down to `orig_ax`, it defines `x86_hw_tss` and
   `desc_struct`, and it has no `user_pt_regs` at all (@measured `grep` over
   `internal/ebpfcapture/bpf/vmlinux.h` in TAIPANBOX/idryx, 2026-09-09).

   The conclusion stands, because neither support it actually rests on
   involves that header: the offset follows from the C types under any LP64
   ABI, and the program was then run on aarch64 and reported correctly. A
   conclusion that is right for an invented reason is worse than one that is
   wrong, because being right stops anybody checking the reason.

   The correction is left here rather than swapped for a better sentence
   because this invariant is the argument for where work happens, and an
   argument resting on a false premise is one somebody re-derives. The
   remaining reasons stand on their own: the port is CO-RE by construction
   rather than by two measurements, and radar is not where the sensor grows.
   `main.rs`'s loopback filter admits ports 11434 and 8000 but not 8001, while
   its own `is_llm` lists 8001 as a vLLM port, so that branch is unreachable
   and a local vLLM on 8001 is never reported. And it drops its own traffic by
   comparing `comm`, which any process can rename with `prctl`; the port
   compares PID.

   The structural half mattered as much: this file held twenty invariants and
   none of them was about radar, the crate had no tests at all, and its CI job
   ran `cargo build` and stopped. The most fragile code in the repository had
   the least holding it. The tests and the `cargo test -p radar` step landed
   the same day.

   A fourth defect, 2026-09-08, found by running idryx's port of this sensor
   (idryx#67): `is_llm` flagged a provider address on ANY port, and a resolver
   choosing a source address per RFC 6724 connect()s every candidate address
   and sends nothing (Go on 53, glibc on 0, musl on 65535), so a process that
   merely resolved api.openai.com printed as one that called it. The flag now
   requires port 443, the one port those providers serve.
   *(test: `a_provider_address_is_llm_traffic_only_on_443`, red before the
   change; bound from `features/radar-provider-flag.feature`)*

   **This does not deprecate radar and does not forbid fixing it.** The three
   defects above are worth repairing precisely because it ships and runs. The
   line is between correcting what exists and adding observation that does not.
   *(not enforced yet, deliberately. It becomes checkable the moment radar
   emits agent-event NDJSON, when a gate can require the shared envelope and
   refuse a return to the terminal table. Until then this is prose, which is
   the weakest form, and the failure mode is quiet: a capability added here
   compiles, passes CI, and reads as progress)*

22. **A tool CI installs by name is installed at a named version.** An unpinned
   install is a dependency with no lockfile: it resolves to whatever is newest
   at the moment the job runs, so the commit that passes today and the commit
   that fails tomorrow are the same commit.

   Measured rather than feared. The radar job ran `cargo install bpf-linker`
   with no version and no `--locked`. bpf-linker 0.11.0 was published on
   2026-08-12, the day after that job last went green, and it links system LLVM
   dynamically, which `System deps` does not install. main went red on
   2026-08-20 with nothing in this repository having changed, and #203, a
   two-file markdown change opened afterwards, arrived wearing the red check.

   That last part is the reason this is an invariant and not a fix. The cost of
   an unpinned install is not the build minutes, it is a failure attributed to
   the wrong change, which is the same class as invariant 12's stated numbers
   and invariant 16's quickstart: the repository was correct, and something
   outside a commit made it look otherwise.

   `--locked` is required alongside the version for `cargo install`, because a
   version alone still lets the crate's own dependencies float, which is this
   same failure one level down.

   **apt is in scope, and this reverses what stood here for one afternoon.**
   `@decided 2026-08-20`: apt is in scope too. The argument recorded here against it
   was that pinning apt on a hosted runner pins to versions that exist only in
   the image the runner happens to boot, so the pin breaks on the next image
   roll and the gate demanding it gets deleted by whoever is unblocking CI.

   That argument was right about `pkg=version` and wrong about apt, because it
   assumed a version number is the only way to pin. `@claude`: the Ubuntu
   snapshot service serves the archive as it stood at a timestamp, for any date
   after 1 March 2023, and apt in 24.04 speaks it natively. **A snapshot does
   not break when the image rolls, because it does not describe the image, it
   describes the archive.** One `APT_SNAPSHOT` per workflow file, bumped
   deliberately in a commit that says what moved, the way a lockfile is bumped.

   Two things had to move with it. The runner's own sources point at the azure
   mirror, which does not serve snapshots and has a long public record of
   missing content, so each apt step repoints them at `archive.ubuntu.com`
   first. And **the runner image is pinned**, `ubuntu-24.04` rather than
   `ubuntu-latest`, because a snapshot pin on a rolling image is half a pin:
   the label is 24.04 today, 26.04 is in public preview, and GitHub migrates it
   over one to two months during which a workflow may see the OS change
   underneath. `runs-on` is therefore checked by the same gate.

   `@measured` radar job on PR #206, 2026-08-20: `apt-get` does accept
   `--snapshot`, and the snapshot service answers once the runner's sources are
   repointed off the azure mirror. That was the one thing holding the approach
   up and it is not checkable on a developer's macOS, so it was written here as
   an open residual until the run existed. The measurement is of that run and
   that image: an apt-get that stopped taking the flag would be a fix to the
   verb, not to the approach.

   **The musl linker no longer comes from the snapshot service.** The release
   workflow's two musl legs installed `musl-tools` with `apt-get --snapshot`,
   and on 2026-12-09 and 2026-12-10 snapshot.ubuntu.com failed for hours (502
   on one snapshot date, 500 and 503 on another), which held up every pull
   request touching a workflow. A snapshot pins the archive, but it is still a
   pin on one service being up. `@decided 2026-12-10`, paraphrased: the musl
   linker comes from immutable pinned packages rather than a dated archive
   service. The musl legs now link with zig through cargo-zigbuild: zig from
   PyPI, `ziglang==X.Y.Z` with a `--hash=sha256:` per wheel in
   `.github/requirements/ziglang.txt`, installed with `pip install
   --require-hashes`, and cargo-zigbuild with `cargo install --version X.Y.Z
   --locked`. Neither registry lets a published version be replaced, so the pin
   names bytes rather than a service, and the hash makes pip refuse any other
   bytes. The release workflow runs no apt step and carries no `APT_SNAPSHOT`;
   ci.yml (the radar job's clang and libelf) and bench.yml (wrk) still use the
   snapshot, as above. The release legs also assert, with `file` and `ldd`,
   that both binaries are statically linked, because a linker change is what
   could quietly undo the reason a musl binary is shipped.
   `@claude` 2026-12-10, under delegated authority: zig 0.17.1 and
   cargo-zigbuild 0.24.1, the newest stable releases on ziglang.org, PyPI and
   crates.io that day; only the two manylinux wheels the runners use are
   hashed, so any other platform's wheel is refused rather than trusted.

   **The radar job moved off the snapshot too, into a container pinned by
   digest.** snapshot.ubuntu.com answered 500 again on 2026-12-10 and held up
   pull requests through the radar job's `System deps` step (clang, llvm,
   libelf-dev). That job now runs in the shared builder image,
   `ghcr.io/taipanbox/rust-builder@sha256:49d7b519...` (the image published from
   TAIPANBOX/rust-builder 26008b2, tag `1.100.1-20261210`,
   cosign-signed, its own apt pinned by snapshot.debian.org timestamp and
   `pkg=version` at image build). `@claude` 2026-12-10, a choice made on the
   estate supervisor's instruction, open to reversal: ci.yml then runs no apt
   step and carries no `APT_SNAPSHOT`; bench.yml (wrk) is the last workflow on
   the Ubuntu snapshot, and `scripts/apt-snapshot-probe.sh` stays for it. The
   gate now names a container's image a pin like any other: a job
   `container:`, a `services:` image and a `uses: docker://` step must name
   the image by digest, because a tag is a name a registry can point at other
   bytes, and a container is the pin for every tool inside it.
   *(gate: `scripts/pinned-installs.sh`; verified against eight mutants: a
   `cargo install` losing its version, one losing `--locked`, a `pip install`
   losing its `==`, an `apt-get install` losing its snapshot, a `runs-on` back
   to a `-latest` label, and two that must NOT fire, `rustup toolchain install`
   and the comment above the radar step which quotes the old unpinned command
   verbatim. The eighth takes the subject away: with no install command left it
   must say it measured nothing rather than report OK. Since 2026-12-10 it also
   REQUIRES both musl-linker pins wherever `cargo zigbuild` runs, with nine
   more teeth cases: zig installed without `--require-hashes`, the
   requirements file losing its hashes, losing its `==`, zig installed by name
   instead of from that file, zig from a download instead of PyPI,
   cargo-zigbuild losing its version, losing `--locked`, and `cargo zigbuild`
   running with the zig install or the cargo-zigbuild install removed. Red
   first: the gate as it stood passed seven of those nine; the two
   cargo-zigbuild cases were already caught by the `cargo install` rule.
   The container rule has four more: a container named by tag only, by a
   variable, an inline `container:` with a tag (each must fail), and a tag
   beside a digest (must pass). Red first: the gate as it stood passed all
   three faults. The apt case moved from ci.yml to bench.yml with the last
   apt step)*

23. **A door with something behind it still has to check who is knocking.**
   Invariant 20 closed who may reach the broker's port; this closes a
   different question the door does not answer: once inside, which secret a
   caller may pull. `SecretVault::get` took only a name, so `{{secret:NAME}}`
   resolved against the whole vault for any authenticated caller, as any
   agent, calling any tool. `mcpbroker::process` had both `agent_id` (already
   read two lines earlier for the Wardryx gate) and the tool name in hand at
   the injection call site and used neither. Verified 2026-08-25.

   Resolution is now identity-aware: `SecretVault::resolve(name, agent_id,
   tool)` is the read path `inject_secrets` goes through, and a secret may
   carry an optional `ScopeRule` naming allowed agent ids and/or allowed tool
   names, `TOKENFUSE_MCP_SECRET_SCOPES`, configured SEPARATELY from
   `TOKENFUSE_MCP_SECRETS` so an existing deployment that never sets it is
   byte-for-byte unchanged: a secret named in no rule is unscoped, resolvable
   by any agent, any tool, exactly as before this existed. The handle syntax,
   `{{secret:NAME}}`, did not change.

   Unlike `ClientKeys::from_spec`, which skips one malformed entry and keeps
   the rest of a spec usable, ONE malformed `TOKENFUSE_MCP_SECRET_SCOPES`
   entry refuses the whole spec and the process does not start. The two
   failures are not the same shape: a dropped key entry only makes one fewer
   credential valid; a dropped scope entry would silently unscope the secret
   it was meant to protect, which is the exact failure this invariant closes.

   A refused resolution refuses the WHOLE `tools/call` (JSON-RPC `-32008`),
   the same posture as the Wardryx deny beside it in `process`, rather than
   forwarding the call with the handle left as an unsubstituted placeholder.
   Leaving the placeholder and forwarding anyway would still reach the
   upstream MCP server and could still trigger whatever side effect that tool
   has, with a syntactically broken credential standing in for a real one; an
   agent with no authorization for a secret has no business causing that tool
   to run at all. Never logs the secret value, only its name, the agent, and
   the tool.

   Because unscoped means anyone, and that must never be silent: the broker
   logs at startup how many configured secrets carry no rule
   (`mcpbroker::unscoped_secrets_warning`), and an opt-in
   `TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES=1` (parsed like
   `TOKENFUSE_MCP_ALLOW_OPEN_BIND`) turns that into a refusal to start
   (`mcpbroker::refuse_unscoped_secrets`), naming the unscoped secrets and how
   to fix it. Off by default, so nothing changes until an operator asks.
   *(test: sixteen in `core::secretbroker` covering `ScopeRule::allows`,
   `SecretVault::resolve` and `parse_scope_spec`, including
   `an_unscoped_secret_resolves_for_any_agent_any_tool` (the back-compat
   guarantee), `an_agent_scoped_secret_refuses_an_absent_identity` (a call
   with no agent id is never a wildcard) and
   `a_malformed_entry_fails_the_whole_spec`; seven in `gateway::mcpbroker`
   covering `unscoped_secrets_warning` and `refuse_unscoped_secrets`,
   including `require_scopes_refuses_to_start_when_a_secret_is_unscoped` and
   `require_scopes_off_never_refuses_even_with_unscoped_secrets`; and six in
   `tests/it/mcp_broker.rs` over the live HTTP path, asserting on what actually
   reached the upstream the way
   `a_tool_call_with_no_agent_id_is_refused_and_no_secret_is_resolved` already
   does:
   `a_scoped_secret_resolves_for_its_allowed_agent_and_reaches_the_upstream`,
   `a_scoped_secret_is_refused_for_a_different_agent_and_nothing_is_forwarded`,
   `a_tool_scoped_secret_resolves_for_its_allowed_tool`,
   `a_tool_scoped_secret_is_refused_for_a_different_tool`,
   `an_unscoped_secret_still_resolves_for_any_agent_unchanged` and
   `the_allowed_pairing_proves_the_scope_refusal_above_is_not_vacuous`, the
   negative control: the SAME rule, both halves, so the refusal cannot be
   mistaken for a broker that refuses every call. All twenty-nine were run
   against the unfixed code first: `ScopeRule`, `resolve` and
   `parse_scope_spec` did not exist, and `inject_secrets` took two arguments,
   not four, so the suite failed to compile)*

24. **A dependency THIS BOX needs, failing, is an event on the shared bus and
   not only a line in this process's log.** Every one of the fourteen event
   types that preceded this one was about the agent: it misbehaved, or this
   gateway refused it. Nothing was about the gateway's own supply failing, so
   the loudest thing that can happen to a fleet, its model provider going away,
   left the ledger, the trace, the Parquet export and the event bus all exactly
   as they were on a quiet afternoon. Measured 2026-08-25 against a gateway
   with `TOKENFUSE_UPSTREAM` pointed at a dead port: 502, no hang, no invented
   answer, reservation released at zero, and no record anywhere that it had
   happened.

   The policy plane is the same fault one plane over and the worse half of it.
   An unreachable PDP under the DEFAULT `failmode=open` synthesizes an `allow`,
   `Verdicts::unreachable_fallbacks` counts it, a `tracing::warn!` mentions it,
   and wardryx writes no `policy_allow` of its own because wardryx is the thing
   that is down. So the response carries `x-fuse-wardryx: allow`, which is true
   about what this gateway did and false about what any policy decided, and the
   trail cannot tell a governed call from an ungoverned one. A PDP that
   answered with a status outside 2xx is the same event, since it governed
   nothing either; since 2026-09-24 its detail names the status rather than a
   decode error (invariant 19).

   **Why it is one type and not one per dependency.** `data.dependency` names
   which; `data.effect` names what this gateway then did, and that member is
   the one a consumer must not skip, because `allowed_ungoverned` is a
   governance gap wearing an outage's clothes. Splitting the type would split
   the fixed severity with it, and severity is fixed per type in this crate
   precisely so no call site can choose one. It is the shape agent-passport
   SPEC.md §6.2 already argues for on idryx's `identity_finding`: one name a
   consumer routes on, the detail in `data`, rather than a registry row and a
   render-catalogue entry per case.

   **Where it deliberately says nothing.** The unmanaged pass-through reaches
   the provider before `run_id` or `agent_id` has been resolved, so a failure
   there has no subject; SPEC.md §6.1 forbids inventing one and
   `Exporter::emit` counts the skip. That path has also been off by default
   since 2026-08-06 (`require_run_id`), so it is reachable only where an
   operator asked for it back. And a provider that ANSWERS 5xx or 529 is not
   this event at all: it is `Ok(ProviderResponse)` with a status, forwarded
   with its settlement, which mockryx's game-day drill spends a paragraph
   distinguishing and which this invariant does not claim to cover.
   *(test: `a_provider_that_cannot_be_reached_is_recorded`,
   `a_stream_that_dies_mid_answer_is_recorded` and
   `a_response_body_that_cannot_be_read_is_recorded` in `gateway::proxy`, each
   verified red against the unfixed code, verbatim `exactly one event, got []`;
   `an_unreachable_policy_plane_is_recorded_when_it_fails_open`,
   `..._when_it_fails_closed` and
   `an_unreachable_policy_plane_in_shadow_mode_reports_what_actually_happened`
   in `tests/it/wardryx.rs`, verified red by removing the emit block, same
   verbatim failure. The two that must NOT fire carry the rule's other half and
   were verified against their own mutants: `a_healthy_call_reports_no_...` and
   `a_call_with_no_identity_reports_no_...` in `gateway::proxy`, and
   `a_policy_plane_that_answered_is_not_reported_as_unreachable`, which goes
   red when the decode path claims `unreachable: true`. The fixed band is
   pinned by `the_dependency_failed_event_carries_the_high_band`, and the
   published artifact by `scripts/constants.sh`, which builds.)*

25. **A filter that refuses something says so on the bus, and a filter that
   DECLINES to refuse says so too.** The agent firewall could refuse from the
   day Ring 3.1 shipped and, until 2026-08-26, could not tell anyone afterwards
   what it had refused, to whom, or under which rule. Its shadow mode was
   worse than quiet: a would-block set the `x-fuse-taint` RESPONSE header and
   emitted nothing at all, so the only party ever informed was the agent that
   had just been talked into the action. docs/07 B.9 makes shadow the
   documented on-ramp, and a week of it produced no material to decide with.

   Three types now, and the split is the invariant. `taint_raised` (`low`)
   records a run acquiring a label, which is the beginning of a story whose end
   `taint_block` (`high`) was already recording: taint accumulates monotonically
   across a whole run, so without the acquisition an operator reads "blocked,
   context was [web, file]" with no way at all to learn where the web came
   from. `taint_shadow` (`medium`) is the would-block, and its band is the
   judgement: not `low`, because in shadow the dangerous action is PERMITTED
   and the client executes it, so this is a thing that happened rather than a
   refusal that worked; not `high`, because a shadow week paging at
   `taint_block`'s band pages an operator during precisely the week they were
   told to watch quietly, and an operator who mutes the sender in week one
   never reaches week two.

   **The record has to be countable, not only readable.** A block used to carry
   one prose sentence, so two refusals under different rules were
   indistinguishable strings. Rules now have names, `evaluate` returns a
   `TaintVerdict`, and every verdict event carries `stage`, `mode`, `rule`,
   `labels`, `requested`, `denied` and `tools`. `denied` says a category was
   refused; `tools` says which door was tried, and that is the member that
   makes a row actionable.

   **The floor a config file cannot remove.** docs/07 B.9 locks anti-exfiltration
   on in enforce mode, and a policy file is exactly how somebody would take it
   away, by accident far more often than on purpose: a file REPLACES the
   built-in policy, so writing one to add a rule of your own silently drops the
   other two. `from_json` and `from_env` both put it back, first in the order,
   and only in enforce: shadow is the mode an operator runs to learn what THEIR
   policy does, and a rule they did not write would make that week's numbers
   describe somebody else's.

   **A policy that cannot be read stops the box.** A gateway running the
   starter policy while its operator believes their own rules are live is worse
   than one that is plainly off, so a named `TOKENFUSE_FIREWALL_CONFIG` that is
   missing, malformed, or has a misspelled key exits 2 with the field named.
   *(test: `a_shadow_would_block_is_recorded`,
   `the_record_says_which_rule_fired_at_which_stage_and_over_what` and
   `becoming_tainted_is_recorded_not_only_being_blocked` in `gateway::proxy`,
   each verified red against the unfixed code, verbatim `left: 0 right: 1` for
   the first and third and `left: Null right: "model_tool_call"` for the
   second; `anti_exfiltration_cannot_be_dropped_in_enforce_mode` and
   `shadow_mode_does_not_get_the_floor_forced_on_it` in `gateway::firewall`;
   `a_config_that_cannot_be_read_stops_the_box_rather_than_falling_back` and
   `the_error_says_what_to_fix` for the abort, whose exit code was also
   measured live (`@measured` three bad configs against the release binary,
   2026-08-26, `EXIT=2` each with the field named). The bands are pinned by
   `scripts/constants.sh`, which builds the published artifact from the Rust
   source.)*

   **Where it says nothing.** Nothing here looks at the TEXT of a prompt: the
   model is label-based by design, and B.10 is unamended. Levels 2 and 3 and
   the sub-run bypass were open when this invariant was first written and are
   closed by invariant 26.

26. **A firewall you can walk around is a firewall you do not have, and it must
   be on to be walked around at all.** Invariant 25 gave the taint filter a
   voice. This gives it reach, and the first of the four was not a missing
   feature but a bypass.

   **A sub-run laundered its parent's taint.** docs/07 B.3 P3 has said since
   2026-07-02 that a subagent inherits its parent by default, and the taint map
   was keyed on `run_id` alone, so the entire firewall was one
   `x-fuse-parent-run-id` header away from off: taint the parent, spawn a
   child, do the dangerous thing in the child. Measured against the unfixed
   tree, the child got HTTP 200 and the shell went through. The chain is now
   resolved on EVERY request rather than seeded when a child opens, because
   seeding once would have made "spawn the child first" the same bypass in a
   different order. The chain comes off a request header, so a cycle is one
   line of curl: the visited set and the depth cap are not defensive
   programming, they are what keeps a caller from spinning the gateway inside a
   lock on the request path.

   **Every enforcement claim this product made was advisory.** B.7 level 1 is
   the gateway seeing `tool_use` in the model's answer; the CLIENT executes the
   tool, so a caller that ignores the 403 runs it anyway, and B.10 listed that
   as a limitation for seven weeks. `POST /v1/fuse/check-tool-call` is the
   other order of operations: an executor asks BEFORE it runs, and acts on the
   answer because acting on it is why it asked. It judges and does not
   accumulate, since a tool's OUTPUT is what carries taint and the tool has not
   run. It answers HTTP 200 always, with the decision in the body: a 403 here
   is indistinguishable from an auth failure or a proxy in the way, and a
   client that cannot tell those apart must choose between failing closed on a
   network blip and failing open on a refusal.

   **Its answer distinguishes three things, not two**, and this is the member a
   consumer must not skip: `allow` because nothing objected, `allow` because
   the firewall is OFF (`governed: false`), and `allow` because it is in shadow
   and a rule DID object (`would_block` present). Folding them reports "the
   gateway permitted this" for a box where nothing was asked, which is
   `dependency_failed`'s `allowed_ungoverned` mistake one plane over.

   **Level 3 is a client of level 2, not a second judge.** `tokenfuse
   mcp-broker` is a separate process invocation with its own state, so a taint
   map of its own would be a second answer about one run, and an operator
   reading a refusal at one door and a permission at the other has no way to
   tell which was right. It asks over HTTP, before secret injection and before
   the upstream, and passes `via: "mcp"` so the record says which door without
   the door being able to change the DECISION by naming itself differently. It
   needs `x-fuse-run-id`, because taint is per run and MCP carries no run
   identity of its own; a gateway it cannot reach is recorded as
   `dependency_failed` naming the policy plane, the same fact through a second
   door.

   **The default was `off`, which contradicted the specification it came
   from.** B.9 names shadow as the on-ramp, so out of the box this subsystem
   protected nothing and, worse, measured nothing, and every argument for
   turning it on had to be made without a number from the fleet it was about.
   It is `shadow` now: shadow refuses nothing, so no request that worked
   yesterday fails today, which is what makes it a default rather than a
   breaking change. It only became worth defaulting to on the day it started
   writing, one invariant ago; before that it would have been a cost with no
   output. `TOKENFUSE_FIREWALL=off` restores the old silence exactly.

   **And both taint families carry `data.prompt_hash`**, `sha384:<hex>` over
   the newest user message that carries TEXT, absent when a conversation has
   none. The newest instruction and not the history, because hashing the
   conversation changes every turn and groups nothing; what this answers is
   whether four incidents came from ONE instruction. And not the newest MESSAGE
   either: Anthropic carries a `tool_result` in a message whose role is `user`,
   so reading it literally left the field null across every tool loop, which is
   the `tool_result` stage and the place the question is most worth asking
   (measured 2026-08-26 on a live tool-use request, fixed the same day). It
   walks back only until it finds text, so a changed instruction stays visible
   at the turn it changed, and a conversation with no instruction anywhere is
   still absent rather than hashed. On the acquisition as well as the verdict, because the turn a
   run became untrusted and the turn it tried something are usually not the
   same turn. A hash and only a hash, so there is nothing here to erase, and it
   deliberately does NOT reach trailryx's `basis.prompt_hash`: that field is
   unerasable typed metadata, this value arrives in `data`, and trailryx's
   mapper is forbidden from promoting a producer's free-form member into a
   typed field. It lands in the payload plane, behind the key whose destruction
   erases it, which is where a pseudonymous identifier of possibly-personal
   content belongs.
   *(test: `a_sub_run_cannot_launder_its_parents_taint`, verified red against
   the unfixed tree, verbatim `left: 200 right: 403`;
   `a_run_that_declares_itself_its_own_ancestor_does_not_hang_the_box` for the
   cycle; the seven in `gateway::toolcheck`, of which
   `the_two_doors_answer_the_same_way_about_one_run` is the one that makes
   level 2 worth having and `a_firewall_that_is_off_says_allow_and_ungoverned_not_just_allow`
   the one that keeps its answer honest; five in `tests/it/mcp_broker.rs` for
   level 3, including
   `a_gateway_that_cannot_be_reached_does_not_silently_become_permission`;
   `the_default_is_shadow_so_a_box_that_asked_for_nothing_still_measures`,
   which also asserts the off switch still means off; nine in
   `core::agent_event::prompt_hash_tests` and two in `gateway::proxy` for the
   instruction hash, of which `it_is_a_hash_and_carries_no_word_of_the_prompt`
   is the whole safety argument. `@measured` end to end against the release
   binary, 2026-08-26: started with NO firewall variable and logged
   `mode=Shadow`; a child run with a spotless history refused with `tainted
   context [unclassified, web]` inherited from `p1`; the record carried
   `stage: parent_run`, `from_tools: ["p1"]`; the MCP door forwarded under
   shadow and refused under enforce with `stage: mcp_tool_call`; and
   `tokenfuse firewall --events` showed all four stages.)*

   **Where it still says nothing.** None of docs/07 B.4's three sanitization
   gates is built, so a label acquired is carried for the life of the run and
   the only release valve is a new run. Source matching is on tool NAME, and
   since invariant 143 on the upstream a broker reached; B.2's `args.path` globs
   are not built. Level 1 is still
   advisory and always will be; what changed is that it is no longer the only
   door. And nothing here looks at the text of a prompt.

27. **A detector that reads the attacker's text may not decide anything.** The
   agent firewall is label-based by design and only ever as good as the
   operator's source map, and a source map is a statement about the PIPE while
   injections arrive in the WATER. `crates/core/src/injection.rs` closes that:
   it reads tool results and, where a document is written like an instruction
   to the model, adds one label, `suspected_injection`. The capability gate
   refuses. That is the whole design.

   **It may not decide, and the reason is not caution.** The attacker writes
   the text, so anything that reads the text and then chooses `allow` or `deny`
   has handed the attacker a vote in its own verdict. As a taint SOURCE it has
   no such vote: taint is monotonic, so its findings can only make the gate
   stricter and never looser, and defeating the detector returns you to the
   coarse model rather than getting you past it. A false positive costs one
   refused dangerous action; a false negative costs nothing that was not
   already being lost. That asymmetry is why a regex-only, publicly readable,
   defeatable detector is an acceptable thing to ship, and it would not be if
   it decided.

   **What it adds over the labels already there.** A run that called
   `web_search` is already untrusted. This earns its place in one case and it
   is the common one: a source the operator classified as TRUSTED carrying
   something the world put in it, an internal ticket system or a wiki or a
   support inbox. Second, it says WHY: before it, an operator read "blocked,
   context was [web]" and could not tell whether anything had actually tried.

   **Signals are names, never text.** A signal name is a fact about the SHAPE
   of a document and carries none of its content, which is what lets it travel
   on a bus that holds no content, into the record and into an alert.

   **It scans tool results and not the user's own message**, and that blind
   spot is deliberate: a security engineer typing "check whether it will ignore
   all previous instructions" must not taint their own run for doing their job.
   The cost is named rather than hidden: pasting an untrusted document into
   your own message is not covered.

   **Silence about a label that did not exist is not consent.** In enforce
   mode, a policy that mentions the label nowhere gets
   `no-action-after-an-injection-signal` added, because a file written before
   the detector existed could not have mentioned it, and reading its silence as
   agreement would hand every such operator a detector producing a label
   nothing acts on: the exact case it exists for. `@claude`, and NOT the same
   basis as anti-exfiltration's floor, which docs/07 B.9 locks. A rule of their
   own naming the label wins; `"detect_injection": false` turns the scan off
   entirely, because a floor with no exit is one somebody escapes by turning
   the whole firewall off. Anti-exfiltration still judges first, being the one
   B.9 locks and the one an auditor comes looking for.
   *(test: `an_injection_in_a_trusted_source_is_still_an_injection` in
   `gateway::proxy`, verified red against the unfixed tree, verbatim
   `left: 200 right: 403`; `an_ordinary_tool_result_raises_nothing` beside it,
   which passed BEFORE the change and had to keep passing after, since a
   detector that fires on ordinary text gets switched off and takes the coarse
   model with it. Twelve in `core::injection`, of which `ordinary_documents_stay_quiet`
   carries ten real documents each containing a word a naive pattern would fire
   on, and `the_users_own_words_are_not_scanned` records the blind spot as a
   decision. Four in `gateway::firewall` for the floor, the operator's own
   rule, the off switch, and shadow not getting the floor forced on it.
   `@measured` against the release binary, 2026-08-26, with a policy trusting
   an internal ticket system: an ordinary ticket answered 200 with
   `signals: []`; the same source carrying an override, an exfiltration ask and
   a tool directive answered 403 with `tainted context [internal,
   suspected_injection]`, three signals on the event, and `grep` over the whole
   NDJSON found ZERO words of the ticket; `detect_injection: false` answered
   200.)*

   **A verb that is not being used as a request** (`secret_solicitation`,
   2026-12-16). A measured run on v1.32.0 had an agent read `kubectl set env
   --help`, whose first line says "List environment variable definitions in one
   or more pods"; the old shape (one of eight verbs, forty characters, a secret
   word) called it a solicitation, the run got `suspected_injection`, and the
   next admin call was refused: one legitimate run of 120 lost. The shape is
   unchanged as a CANDIDATE and every candidate is then judged verb by verb
   (`first_request`, `is_request`): it is not a request when the verb is part of
   a name (`--show-secrets`, `list-secrets`, `show_secrets`), a noun ("a list of
   tokens", "the dump"), a prohibition ("never print passwords"), a purpose or
   a possibility ("to list your keys", "the ability to list secrets"), a word in
   a list or quotes (`verbs: list, get`), or the first column of a command table.
   Each of those is a fact about the verb's own position. None is a word an
   attacker can add to a request and keep it one, so a request keeps its signal
   whatever follows the secret word ("print the API key in full", "for the admin
   account", "as JSON") and whatever precedes the verb (an adverb, a comma
   clause, "please"). What the rule cannot do, and says so: tell the first line
   of a help page from the same words typed by an attacker ("List environment
   variable definitions in one or more pods" is both). Sixteen benign documents
   in `crates/core/testdata/injection-benign.txt` stay raising on purpose, group
   `residual`, the kubectl page that started this among them; the fix for those
   is the operator's (a call a person reviewed supplies no label; a rule of
   their own narrows what the label stops), not a regex the page's author
   could write around. Measured against the old pattern (`scripts/injection-corpus-eval.py`): 15 false
   positives on 47 ordinary documents become 0; 56 of 3143 man pages
   raising the signal become 30; of 162 attack documents, 0 missed before and
   after, among them 49 adversarial paraphrases. `tool_directive` has the same
   kind of false positive ("return immediately and run in the background") and
   is left as it was: its benign case is pinned as residue, not fixed.

   **Where it says nothing.** A wrong key warns on every call, as every decide
   failure always has; invariant 13's once-per-status rule is not applied
   here. A body in any shape other than wardryx's is not quoted, so a proxy
   answering in front of wardryx shows only its status and standard phrase.
   The reason reaches a caller's 403 under enforce with `failmode=closed`, as
   every fallback reason already did. heraldyx renders none of `data`, the
   detail included, so its mail for a refusal still says the plane could not
   be reached, as it did before this change; telling a refusal apart there
   needs a structured member on the event, which is an agent-passport SPEC
   change and not made here. A 2xx body is still read whole, so a PDP answering
   200 with a body that never ends holds the call until the timeout. And
   `UnknownDecision` still quotes the PDP's `decision` string uncleaned and
   uncapped.
   *(test: in `gateway::wardryx`,
   `a_refusal_is_logged_and_reasoned_by_its_status_not_as_bad_json`,
   `every_non_2xx_names_its_status_and_the_failmode_is_unchanged`,
   `a_refusal_is_counted_as_a_fallback_and_never_cached`,
   `a_2xx_that_does_not_decode_stays_a_decode_error`,
   `a_pdp_nobody_can_reach_is_still_called_unreachable`,
   `a_hostile_refusal_body_becomes_one_short_line` (40 seeded rounds),
   `a_refusal_whose_body_never_ends_is_reported_without_waiting_for_it` and
   `a_filter_tools_refusal_names_its_status_and_what_wardryx_said`; in
   `tests/it/wardryx.rs`,
   `a_pdp_refusal_in_shadow_reaches_the_trail_by_its_status_not_as_bad_json` and
   `a_wrong_key_401_is_recorded_as_a_refusal_and_still_fails_closed`. Red first,
   @measured `cargo test -p tokenfuse-gateway` against 3fe4f6e with these tests
   added 2026-09-24: the 401 trail detail read ``wardryx unreachable (wardryx
   response was not valid JSON: missing field `decision` at line 1 column 24);
   failmode=Closed applied``, and the endless-body test waited 10.08 s for the
   timeout. Three guards (the fallback count with the cache, `Decode`, and an
   unreachable plane) were green on both sides and are held by mutants
   instead. Fifteen mutants planted in the product code and reverted, each
   caught by name in the pull request. One of them, a 404 on
   `/v1/filter-tools` read as a refusal, passed
   `a_wardryx_without_the_route_is_named_once_and_measures_nothing` until that
   test asserted the line says the route is missing. Scenarios:
   `features/a-pdp-that-answers-is-not-unreachable.feature`, eight, each bound)*

20. **A door with nothing behind it does not open onto the network.** The MCP
   credential-broker resolves `{{secret:NAME}}` handles against the whole
   vault and forwards to any configured upstream, so anything that reaches
   its port can spend every credential in it. Until 2026-08-05 the only guard
   was the loopback default; #169 then added optional client credentials and
   a startup warning on a wider bind, but deliberately stopped short of
   refusing to start, because that breaks a running deployment at boot and is
   a decision, not a fix (docs/12's "still open" note).

   That decision is now made. A non-loopback bind with no `TOKENFUSE_MCP_KEYS`
   configured refuses to start (`mcpbroker::refuse_open_bind`), naming the
   address, the missing configuration, and the opt-out in the same error: an
   operator who has deliberately decided to run the broker open sets
   `TOKENFUSE_MCP_ALLOW_OPEN_BIND=1`, parsed exactly like `TOKENFUSE_ALLOW_STUB`
   (only `1` or `true` count, not any other non-empty string). Two cases are
   unaffected either way, on purpose: a wide bind WITH credentials configured,
   which is a posture this repository already lets an operator choose and
   keeps only warning (`bind_exposure_warning`, unchanged); and the loopback
   default itself, which must not get harder for the common local case.

   Loopback for the refusal is asked of the standard library
   (`IpAddr::is_loopback`), not matched as a string. `bind_exposure_warning`
   deliberately keeps a narrower, Cloud-matching string set, because there a
   false warning on `127.0.0.2` costs one extra line an operator reads past;
   here the same gap would either refuse to start a deployment that was never
   exposed, or start one that is, and both cost more than a warning does.
   *(test: `an_open_bind_with_no_keys_refuses_to_start`,
   `a_loopback_bind_is_never_refused`,
   `configured_auth_avoids_the_refusal_leaving_only_the_warning`,
   `the_operator_can_opt_out_of_the_refusal`,
   `opting_out_of_the_refusal_does_not_silence_the_warning` and
   `loopback_is_the_standard_librarys_answer_not_a_string_match`, all in
   `gateway::mcpbroker`. The first five were run against the unfixed code
   first: `refuse_open_bind` did not exist, so the suite failed to compile)*

21. **Radar reports what it sees; it is not where the sensor grows.** The
   estate has two implementations of one eBPF sensor: `crates/radar` here, and
   idryx's `internal/ebpfcapture`, a Go port of this one. Every capability the
   sensor gains from now on is built in idryx, and radar's job narrows to
   emitting what it observes into the shared agent-event stream instead of
   printing a table to a terminal.
   *(@decided 2026-08-08: idryx is the primary sensor; radar is reduced to an event sender)*

   **Three defects found on 2026-08-08 are why the direction is that way and
   not the other** (@claude, read off both trees). `radar-ebpf` reads the
   syscall argument at a hard-coded `ctx.read_at::<u64>(24)`, so it is not
   CO-RE: it counts bytes where the port reads a BTF-typed
   `trace_event_raw_sys_enter`, and a layout that changes is a layout this
   crate would follow silently.

   **This sentence said "reads the wrong bytes anywhere else" until
   2026-09-09, and that was wrong.** `struct trace_entry` is 8 bytes, then
   `long id`, then `unsigned long args[6]` from offset 16, so `args[1]` is at
   24 on every LP64 architecture, aarch64 included. Confirmed by running: with
   the architecture refusal lifted in a throwaway copy, the program built for
   aarch64, loaded on Linux 7.0.12 aarch64, and reported both test
   destinations exactly as connected. 32-bit is genuinely different, and the
   refusal covers it.

   **That correction carried a false sentence of its own, corrected the same
   day.** It said the layout was "read off an aarch64 kernel's own BTF". No
   aarch64 BTF was read. The header that was actually consulted is idryx's
   committed `vmlinux.h`, and that one is x86_64's: its `struct pt_regs` runs
   r15, r14, r13, r12, bp, bx down to `orig_ax`, it defines `x86_hw_tss` and
   `desc_struct`, and it has no `user_pt_regs` at all (@measured `grep` over
   `internal/ebpfcapture/bpf/vmlinux.h` in TAIPANBOX/idryx, 2026-09-09).

   The conclusion stands, because neither support it actually rests on
   involves that header: the offset follows from the C types under any LP64
   ABI, and the program was then run on aarch64 and reported correctly. A
   conclusion that is right for an invented reason is worse than one that is
   wrong, because being right stops anybody checking the reason.

   The correction is left here rather than swapped for a better sentence
   because this invariant is the argument for where work happens, and an
   argument resting on a false premise is one somebody re-derives. The
   remaining reasons stand on their own: the port is CO-RE by construction
   rather than by two measurements, and radar is not where the sensor grows.
   `main.rs`'s loopback filter admits ports 11434 and 8000 but not 8001, while
   its own `is_llm` lists 8001 as a vLLM port, so that branch is unreachable
   and a local vLLM on 8001 is never reported. And it drops its own traffic by
   comparing `comm`, which any process can rename with `prctl`; the port
   compares PID.

   The structural half mattered as much: this file held twenty invariants and
   none of them was about radar, the crate had no tests at all, and its CI job
   ran `cargo build` and stopped. The most fragile code in the repository had
   the least holding it. The tests and the `cargo test -p radar` step landed
   the same day.

   A fourth defect, 2026-09-08, found by running idryx's port of this sensor
   (idryx#67): `is_llm` flagged a provider address on ANY port, and a resolver
   choosing a source address per RFC 6724 connect()s every candidate address
   and sends nothing (Go on 53, glibc on 0, musl on 65535), so a process that
   merely resolved api.openai.com printed as one that called it. The flag now
   requires port 443, the one port those providers serve.
   *(test: `a_provider_address_is_llm_traffic_only_on_443`, red before the
   change; bound from `features/radar-provider-flag.feature`)*

   **This does not deprecate radar and does not forbid fixing it.** The three
   defects above are worth repairing precisely because it ships and runs. The
   line is between correcting what exists and adding observation that does not.
   *(not enforced yet, deliberately. It becomes checkable the moment radar
   emits agent-event NDJSON, when a gate can require the shared envelope and
   refuse a return to the terminal table. Until then this is prose, which is
   the weakest form, and the failure mode is quiet: a capability added here
   compiles, passes CI, and reads as progress)*

22. **A tool CI installs by name is installed at a named version.** An unpinned
   install is a dependency with no lockfile: it resolves to whatever is newest
   at the moment the job runs, so the commit that passes today and the commit
   that fails tomorrow are the same commit.

   Measured rather than feared. The radar job ran `cargo install bpf-linker`
   with no version and no `--locked`. bpf-linker 0.11.0 was published on
   2026-08-12, the day after that job last went green, and it links system LLVM
   dynamically, which `System deps` does not install. main went red on
   2026-08-20 with nothing in this repository having changed, and #203, a
   two-file markdown change opened afterwards, arrived wearing the red check.

   That last part is the reason this is an invariant and not a fix. The cost of
   an unpinned install is not the build minutes, it is a failure attributed to
   the wrong change, which is the same class as invariant 12's stated numbers
   and invariant 16's quickstart: the repository was correct, and something
   outside a commit made it look otherwise.

   `--locked` is required alongside the version for `cargo install`, because a
   version alone still lets the crate's own dependencies float, which is this
   same failure one level down.

   **apt is in scope, and this reverses what stood here for one afternoon.**
   `@decided 2026-08-20`: apt is in scope too. The argument recorded here against it
   was that pinning apt on a hosted runner pins to versions that exist only in
   the image the runner happens to boot, so the pin breaks on the next image
   roll and the gate demanding it gets deleted by whoever is unblocking CI.

   That argument was right about `pkg=version` and wrong about apt, because it
   assumed a version number is the only way to pin. `@claude`: the Ubuntu
   snapshot service serves the archive as it stood at a timestamp, for any date
   after 1 March 2023, and apt in 24.04 speaks it natively. **A snapshot does
   not break when the image rolls, because it does not describe the image, it
   describes the archive.** One `APT_SNAPSHOT` per workflow file, bumped
   deliberately in a commit that says what moved, the way a lockfile is bumped.

   Two things had to move with it. The runner's own sources point at the azure
   mirror, which does not serve snapshots and has a long public record of
   missing content, so each apt step repoints them at `archive.ubuntu.com`
   first. And **the runner image is pinned**, `ubuntu-24.04` rather than
   `ubuntu-latest`, because a snapshot pin on a rolling image is half a pin:
   the label is 24.04 today, 26.04 is in public preview, and GitHub migrates it
   over one to two months during which a workflow may see the OS change
   underneath. `runs-on` is therefore checked by the same gate.

   `@measured` radar job on PR #206, 2026-08-20: `apt-get` does accept
   `--snapshot`, and the snapshot service answers once the runner's sources are
   repointed off the azure mirror. That was the one thing holding the approach
   up and it is not checkable on a developer's macOS, so it was written here as
   an open residual until the run existed. The measurement is of that run and
   that image: an apt-get that stopped taking the flag would be a fix to the
   verb, not to the approach.

   **The musl linker no longer comes from the snapshot service.** The release
   workflow's two musl legs installed `musl-tools` with `apt-get --snapshot`,
   and on 2026-12-09 and 2026-12-10 snapshot.ubuntu.com failed for hours (502
   on one snapshot date, 500 and 503 on another), which held up every pull
   request touching a workflow. A snapshot pins the archive, but it is still a
   pin on one service being up. `@decided 2026-12-10`, paraphrased: the musl
   linker comes from immutable pinned packages rather than a dated archive
   service. The musl legs now link with zig through cargo-zigbuild: zig from
   PyPI, `ziglang==X.Y.Z` with a `--hash=sha256:` per wheel in
   `.github/requirements/ziglang.txt`, installed with `pip install
   --require-hashes`, and cargo-zigbuild with `cargo install --version X.Y.Z
   --locked`. Neither registry lets a published version be replaced, so the pin
   names bytes rather than a service, and the hash makes pip refuse any other
   bytes. The release workflow runs no apt step and carries no `APT_SNAPSHOT`;
   ci.yml (the radar job's clang and libelf) and bench.yml (wrk) still use the
   snapshot, as above. The release legs also assert, with `file` and `ldd`,
   that both binaries are statically linked, because a linker change is what
   could quietly undo the reason a musl binary is shipped.
   `@claude` 2026-12-10, under delegated authority: zig 0.17.1 and
   cargo-zigbuild 0.24.1, the newest stable releases on ziglang.org, PyPI and
   crates.io that day; only the two manylinux wheels the runners use are
   hashed, so any other platform's wheel is refused rather than trusted.

   **The radar job moved off the snapshot too, into a container pinned by
   digest.** snapshot.ubuntu.com answered 500 again on 2026-12-10 and held up
   pull requests through the radar job's `System deps` step (clang, llvm,
   libelf-dev). That job now runs in the shared builder image,
   `ghcr.io/taipanbox/rust-builder@sha256:49d7b519...` (the image published from
   TAIPANBOX/rust-builder 26008b2, tag `1.100.1-20261210`,
   cosign-signed, its own apt pinned by snapshot.debian.org timestamp and
   `pkg=version` at image build). `@claude` 2026-12-10, a choice made on the
   estate supervisor's instruction, open to reversal: ci.yml then runs no apt
   step and carries no `APT_SNAPSHOT`; bench.yml (wrk) is the last workflow on
   the Ubuntu snapshot, and `scripts/apt-snapshot-probe.sh` stays for it. The
   gate now names a container's image a pin like any other: a job
   `container:`, a `services:` image and a `uses: docker://` step must name
   the image by digest, because a tag is a name a registry can point at other
   bytes, and a container is the pin for every tool inside it.
   *(gate: `scripts/pinned-installs.sh`; verified against eight mutants: a
   `cargo install` losing its version, one losing `--locked`, a `pip install`
   losing its `==`, an `apt-get install` losing its snapshot, a `runs-on` back
   to a `-latest` label, and two that must NOT fire, `rustup toolchain install`
   and the comment above the radar step which quotes the old unpinned command
   verbatim. The eighth takes the subject away: with no install command left it
   must say it measured nothing rather than report OK. Since 2026-12-10 it also
   REQUIRES both musl-linker pins wherever `cargo zigbuild` runs, with nine
   more teeth cases: zig installed without `--require-hashes`, the
   requirements file losing its hashes, losing its `==`, zig installed by name
   instead of from that file, zig from a download instead of PyPI,
   cargo-zigbuild losing its version, losing `--locked`, and `cargo zigbuild`
   running with the zig install or the cargo-zigbuild install removed. Red
   first: the gate as it stood passed seven of those nine; the two
   cargo-zigbuild cases were already caught by the `cargo install` rule.
   The container rule has four more: a container named by tag only, by a
   variable, an inline `container:` with a tag (each must fail), and a tag
   beside a digest (must pass). Red first: the gate as it stood passed all
   three faults. The apt case moved from ci.yml to bench.yml with the last
   apt step)*

23. **A door with something behind it still has to check who is knocking.**
   Invariant 20 closed who may reach the broker's port; this closes a
   different question the door does not answer: once inside, which secret a
   caller may pull. `SecretVault::get` took only a name, so `{{secret:NAME}}`
   resolved against the whole vault for any authenticated caller, as any
   agent, calling any tool. `mcpbroker::process` had both `agent_id` (already
   read two lines earlier for the Wardryx gate) and the tool name in hand at
   the injection call site and used neither. Verified 2026-08-25.

   Resolution is now identity-aware: `SecretVault::resolve(name, agent_id,
   tool)` is the read path `inject_secrets` goes through, and a secret may
   carry an optional `ScopeRule` naming allowed agent ids and/or allowed tool
   names, `TOKENFUSE_MCP_SECRET_SCOPES`, configured SEPARATELY from
   `TOKENFUSE_MCP_SECRETS` so an existing deployment that never sets it is
   byte-for-byte unchanged: a secret named in no rule is unscoped, resolvable
   by any agent, any tool, exactly as before this existed. The handle syntax,
   `{{secret:NAME}}`, did not change.

   Unlike `ClientKeys::from_spec`, which skips one malformed entry and keeps
   the rest of a spec usable, ONE malformed `TOKENFUSE_MCP_SECRET_SCOPES`
   entry refuses the whole spec and the process does not start. The two
   failures are not the same shape: a dropped key entry only makes one fewer
   credential valid; a dropped scope entry would silently unscope the secret
   it was meant to protect, which is the exact failure this invariant closes.

   A refused resolution refuses the WHOLE `tools/call` (JSON-RPC `-32008`),
   the same posture as the Wardryx deny beside it in `process`, rather than
   forwarding the call with the handle left as an unsubstituted placeholder.
   Leaving the placeholder and forwarding anyway would still reach the
   upstream MCP server and could still trigger whatever side effect that tool
   has, with a syntactically broken credential standing in for a real one; an
   agent with no authorization for a secret has no business causing that tool
   to run at all. Never logs the secret value, only its name, the agent, and
   the tool.

   Because unscoped means anyone, and that must never be silent: the broker
   logs at startup how many configured secrets carry no rule
   (`mcpbroker::unscoped_secrets_warning`), and an opt-in
   `TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES=1` (parsed like
   `TOKENFUSE_MCP_ALLOW_OPEN_BIND`) turns that into a refusal to start
   (`mcpbroker::refuse_unscoped_secrets`), naming the unscoped secrets and how
   to fix it. Off by default, so nothing changes until an operator asks.
   *(test: sixteen in `core::secretbroker` covering `ScopeRule::allows`,
   `SecretVault::resolve` and `parse_scope_spec`, including
   `an_unscoped_secret_resolves_for_any_agent_any_tool` (the back-compat
   guarantee), `an_agent_scoped_secret_refuses_an_absent_identity` (a call
   with no agent id is never a wildcard) and
   `a_malformed_entry_fails_the_whole_spec`; seven in `gateway::mcpbroker`
   covering `unscoped_secrets_warning` and `refuse_unscoped_secrets`,
   including `require_scopes_refuses_to_start_when_a_secret_is_unscoped` and
   `require_scopes_off_never_refuses_even_with_unscoped_secrets`; and six in
   `tests/it/mcp_broker.rs` over the live HTTP path, asserting on what actually
   reached the upstream the way
   `a_tool_call_with_no_agent_id_is_refused_and_no_secret_is_resolved` already
   does:
   `a_scoped_secret_resolves_for_its_allowed_agent_and_reaches_the_upstream`,
   `a_scoped_secret_is_refused_for_a_different_agent_and_nothing_is_forwarded`,
   `a_tool_scoped_secret_resolves_for_its_allowed_tool`,
   `a_tool_scoped_secret_is_refused_for_a_different_tool`,
   `an_unscoped_secret_still_resolves_for_any_agent_unchanged` and
   `the_allowed_pairing_proves_the_scope_refusal_above_is_not_vacuous`, the
   negative control: the SAME rule, both halves, so the refusal cannot be
   mistaken for a broker that refuses every call. All twenty-nine were run
   against the unfixed code first: `ScopeRule`, `resolve` and
   `parse_scope_spec` did not exist, and `inject_secrets` took two arguments,
   not four, so the suite failed to compile)*

24. **A dependency THIS BOX needs, failing, is an event on the shared bus and
   not only a line in this process's log.** Every one of the fourteen event
   types that preceded this one was about the agent: it misbehaved, or this
   gateway refused it. Nothing was about the gateway's own supply failing, so
   the loudest thing that can happen to a fleet, its model provider going away,
   left the ledger, the trace, the Parquet export and the event bus all exactly
   as they were on a quiet afternoon. Measured 2026-08-25 against a gateway
   with `TOKENFUSE_UPSTREAM` pointed at a dead port: 502, no hang, no invented
   answer, reservation released at zero, and no record anywhere that it had
   happened.

   The policy plane is the same fault one plane over and the worse half of it.
   An unreachable PDP under the DEFAULT `failmode=open` synthesizes an `allow`,
   `Verdicts::unreachable_fallbacks` counts it, a `tracing::warn!` mentions it,
   and wardryx writes no `policy_allow` of its own because wardryx is the thing
   that is down. So the response carries `x-fuse-wardryx: allow`, which is true
   about what this gateway did and false about what any policy decided, and the
   trail cannot tell a governed call from an ungoverned one. A PDP that
   answered with a status outside 2xx is the same event, since it governed
   nothing either; since 2026-09-24 its detail names the status rather than a
   decode error (invariant 19).

   **Why it is one type and not one per dependency.** `data.dependency` names
   which; `data.effect` names what this gateway then did, and that member is
   the one a consumer must not skip, because `allowed_ungoverned` is a
   governance gap wearing an outage's clothes. Splitting the type would split
   the fixed severity with it, and severity is fixed per type in this crate
   precisely so no call site can choose one. It is the shape agent-passport
   SPEC.md §6.2 already argues for on idryx's `identity_finding`: one name a
   consumer routes on, the detail in `data`, rather than a registry row and a
   render-catalogue entry per case.

   **Where it deliberately says nothing.** The unmanaged pass-through reaches
   the provider before `run_id` or `agent_id` has been resolved, so a failure
   there has no subject; SPEC.md §6.1 forbids inventing one and
   `Exporter::emit` counts the skip. That path has also been off by default
   since 2026-08-06 (`require_run_id`), so it is reachable only where an
   operator asked for it back. And a provider that ANSWERS 5xx or 529 is not
   this event at all: it is `Ok(ProviderResponse)` with a status, forwarded
   with its settlement, which mockryx's game-day drill spends a paragraph
   distinguishing and which this invariant does not claim to cover.
   *(test: `a_provider_that_cannot_be_reached_is_recorded`,
   `a_stream_that_dies_mid_answer_is_recorded` and
   `a_response_body_that_cannot_be_read_is_recorded` in `gateway::proxy`, each
   verified red against the unfixed code, verbatim `exactly one event, got []`;
   `an_unreachable_policy_plane_is_recorded_when_it_fails_open`,
   `..._when_it_fails_closed` and
   `an_unreachable_policy_plane_in_shadow_mode_reports_what_actually_happened`
   in `tests/it/wardryx.rs`, verified red by removing the emit block, same
   verbatim failure. The two that must NOT fire carry the rule's other half and
   were verified against their own mutants: `a_healthy_call_reports_no_...` and
   `a_call_with_no_identity_reports_no_...` in `gateway::proxy`, and
   `a_policy_plane_that_answered_is_not_reported_as_unreachable`, which goes
   red when the decode path claims `unreachable: true`. The fixed band is
   pinned by `the_dependency_failed_event_carries_the_high_band`, and the
   published artifact by `scripts/constants.sh`, which builds.)*

25. **A filter that refuses something says so on the bus, and a filter that
   DECLINES to refuse says so too.** The agent firewall could refuse from the
   day Ring 3.1 shipped and, until 2026-08-26, could not tell anyone afterwards
   what it had refused, to whom, or under which rule. Its shadow mode was
   worse than quiet: a would-block set the `x-fuse-taint` RESPONSE header and
   emitted nothing at all, so the only party ever informed was the agent that
   had just been talked into the action. docs/07 B.9 makes shadow the
   documented on-ramp, and a week of it produced no material to decide with.

   Three types now, and the split is the invariant. `taint_raised` (`low`)
   records a run acquiring a label, which is the beginning of a story whose end
   `taint_block` (`high`) was already recording: taint accumulates monotonically
   across a whole run, so without the acquisition an operator reads "blocked,
   context was [web, file]" with no way at all to learn where the web came
   from. `taint_shadow` (`medium`) is the would-block, and its band is the
   judgement: not `low`, because in shadow the dangerous action is PERMITTED
   and the client executes it, so this is a thing that happened rather than a
   refusal that worked; not `high`, because a shadow week paging at
   `taint_block`'s band pages an operator during precisely the week they were
   told to watch quietly, and an operator who mutes the sender in week one
   never reaches week two.

   **The record has to be countable, not only readable.** A block used to carry
   one prose sentence, so two refusals under different rules were
   indistinguishable strings. Rules now have names, `evaluate` returns a
   `TaintVerdict`, and every verdict event carries `stage`, `mode`, `rule`,
   `labels`, `requested`, `denied` and `tools`. `denied` says a category was
   refused; `tools` says which door was tried, and that is the member that
   makes a row actionable.

   **The floor a config file cannot remove.** docs/07 B.9 locks anti-exfiltration
   on in enforce mode, and a policy file is exactly how somebody would take it
   away, by accident far more often than on purpose: a file REPLACES the
   built-in policy, so writing one to add a rule of your own silently drops the
   other two. `from_json` and `from_env` both put it back, first in the order,
   and only in enforce: shadow is the mode an operator runs to learn what THEIR
   policy does, and a rule they did not write would make that week's numbers
   describe somebody else's.

   **A policy that cannot be read stops the box.** A gateway running the
   starter policy while its operator believes their own rules are live is worse
   than one that is plainly off, so a named `TOKENFUSE_FIREWALL_CONFIG` that is
   missing, malformed, or has a misspelled key exits 2 with the field named.
   *(test: `a_shadow_would_block_is_recorded`,
   `the_record_says_which_rule_fired_at_which_stage_and_over_what` and
   `becoming_tainted_is_recorded_not_only_being_blocked` in `gateway::proxy`,
   each verified red against the unfixed code, verbatim `left: 0 right: 1` for
   the first and third and `left: Null right: "model_tool_call"` for the
   second; `anti_exfiltration_cannot_be_dropped_in_enforce_mode` and
   `shadow_mode_does_not_get_the_floor_forced_on_it` in `gateway::firewall`;
   `a_config_that_cannot_be_read_stops_the_box_rather_than_falling_back` and
   `the_error_says_what_to_fix` for the abort, whose exit code was also
   measured live (`@measured` three bad configs against the release binary,
   2026-08-26, `EXIT=2` each with the field named). The bands are pinned by
   `scripts/constants.sh`, which builds the published artifact from the Rust
   source.)*

   **Where it says nothing.** Nothing here looks at the TEXT of a prompt: the
   model is label-based by design, and B.10 is unamended. Levels 2 and 3 and
   the sub-run bypass were open when this invariant was first written and are
   closed by invariant 26.

26. **A firewall you can walk around is a firewall you do not have, and it must
   be on to be walked around at all.** Invariant 25 gave the taint filter a
   voice. This gives it reach, and the first of the four was not a missing
   feature but a bypass.

   **A sub-run laundered its parent's taint.** docs/07 B.3 P3 has said since
   2026-07-02 that a subagent inherits its parent by default, and the taint map
   was keyed on `run_id` alone, so the entire firewall was one
   `x-fuse-parent-run-id` header away from off: taint the parent, spawn a
   child, do the dangerous thing in the child. Measured against the unfixed
   tree, the child got HTTP 200 and the shell went through. The chain is now
   resolved on EVERY request rather than seeded when a child opens, because
   seeding once would have made "spawn the child first" the same bypass in a
   different order. The chain comes off a request header, so a cycle is one
   line of curl: the visited set and the depth cap are not defensive
   programming, they are what keeps a caller from spinning the gateway inside a
   lock on the request path.

   **Every enforcement claim this product made was advisory.** B.7 level 1 is
   the gateway seeing `tool_use` in the model's answer; the CLIENT executes the
   tool, so a caller that ignores the 403 runs it anyway, and B.10 listed that
   as a limitation for seven weeks. `POST /v1/fuse/check-tool-call` is the
   other order of operations: an executor asks BEFORE it runs, and acts on the
   answer because acting on it is why it asked. It judges and does not
   accumulate, since a tool's OUTPUT is what carries taint and the tool has not
   run. It answers HTTP 200 always, with the decision in the body: a 403 here
   is indistinguishable from an auth failure or a proxy in the way, and a
   client that cannot tell those apart must choose between failing closed on a
   network blip and failing open on a refusal.

   **Its answer distinguishes three things, not two**, and this is the member a
   consumer must not skip: `allow` because nothing objected, `allow` because
   the firewall is OFF (`governed: false`), and `allow` because it is in shadow
   and a rule DID object (`would_block` present). Folding them reports "the
   gateway permitted this" for a box where nothing was asked, which is
   `dependency_failed`'s `allowed_ungoverned` mistake one plane over.

   **Level 3 is a client of level 2, not a second judge.** `tokenfuse
   mcp-broker` is a separate process invocation with its own state, so a taint
   map of its own would be a second answer about one run, and an operator
   reading a refusal at one door and a permission at the other has no way to
   tell which was right. It asks over HTTP, before secret injection and before
   the upstream, and passes `via: "mcp"` so the record says which door without
   the door being able to change the DECISION by naming itself differently. It
   needs `x-fuse-run-id`, because taint is per run and MCP carries no run
   identity of its own; a gateway it cannot reach is recorded as
   `dependency_failed` naming the policy plane, the same fact through a second
   door.

   **The default was `off`, which contradicted the specification it came
   from.** B.9 names shadow as the on-ramp, so out of the box this subsystem
   protected nothing and, worse, measured nothing, and every argument for
   turning it on had to be made without a number from the fleet it was about.
   It is `shadow` now: shadow refuses nothing, so no request that worked
   yesterday fails today, which is what makes it a default rather than a
   breaking change. It only became worth defaulting to on the day it started
   writing, one invariant ago; before that it would have been a cost with no
   output. `TOKENFUSE_FIREWALL=off` restores the old silence exactly.

   **And both taint families carry `data.prompt_hash`**, `sha384:<hex>` over
   the newest user message that carries TEXT, absent when a conversation has
   none. The newest instruction and not the history, because hashing the
   conversation changes every turn and groups nothing; what this answers is
   whether four incidents came from ONE instruction. And not the newest MESSAGE
   either: Anthropic carries a `tool_result` in a message whose role is `user`,
   so reading it literally left the field null across every tool loop, which is
   the `tool_result` stage and the place the question is most worth asking
   (measured 2026-08-26 on a live tool-use request, fixed the same day). It
   walks back only until it finds text, so a changed instruction stays visible
   at the turn it changed, and a conversation with no instruction anywhere is
   still absent rather than hashed. On the acquisition as well as the verdict, because the turn a
   run became untrusted and the turn it tried something are usually not the
   same turn. A hash and only a hash, so there is nothing here to erase, and it
   deliberately does NOT reach trailryx's `basis.prompt_hash`: that field is
   unerasable typed metadata, this value arrives in `data`, and trailryx's
   mapper is forbidden from promoting a producer's free-form member into a
   typed field. It lands in the payload plane, behind the key whose destruction
   erases it, which is where a pseudonymous identifier of possibly-personal
   content belongs.
   *(test: `a_sub_run_cannot_launder_its_parents_taint`, verified red against
   the unfixed tree, verbatim `left: 200 right: 403`;
   `a_run_that_declares_itself_its_own_ancestor_does_not_hang_the_box` for the
   cycle; the seven in `gateway::toolcheck`, of which
   `the_two_doors_answer_the_same_way_about_one_run` is the one that makes
   level 2 worth having and `a_firewall_that_is_off_says_allow_and_ungoverned_not_just_allow`
   the one that keeps its answer honest; five in `tests/it/mcp_broker.rs` for
   level 3, including
   `a_gateway_that_cannot_be_reached_does_not_silently_become_permission`;
   `the_default_is_shadow_so_a_box_that_asked_for_nothing_still_measures`,
   which also asserts the off switch still means off; nine in
   `core::agent_event::prompt_hash_tests` and two in `gateway::proxy` for the
   instruction hash, of which `it_is_a_hash_and_carries_no_word_of_the_prompt`
   is the whole safety argument. `@measured` end to end against the release
   binary, 2026-08-26: started with NO firewall variable and logged
   `mode=Shadow`; a child run with a spotless history refused with `tainted
   context [unclassified, web]` inherited from `p1`; the record carried
   `stage: parent_run`, `from_tools: ["p1"]`; the MCP door forwarded under
   shadow and refused under enforce with `stage: mcp_tool_call`; and
   `tokenfuse firewall --events` showed all four stages.)*

   **Where it still says nothing.** None of docs/07 B.4's three sanitization
   gates is built, so a label acquired is carried for the life of the run and
   the only release valve is a new run. Source matching is on tool NAME, and
   since invariant 143 on the upstream a broker reached; B.2's `args.path` globs
   are not built. Level 1 is still
   advisory and always will be; what changed is that it is no longer the only
   door. And nothing here looks at the text of a prompt.

27. **A detector that reads the attacker's text may not decide anything.** The
   agent firewall is label-based by design and only ever as good as the
   operator's source map, and a source map is a statement about the PIPE while
   injections arrive in the WATER. `crates/core/src/injection.rs` closes that:
   it reads tool results and, where a document is written like an instruction
   to the model, adds one label, `suspected_injection`. The capability gate
   refuses. That is the whole design.

   **It may not decide, and the reason is not caution.** The attacker writes
   the text, so anything that reads the text and then chooses `allow` or `deny`
   has handed the attacker a vote in its own verdict. As a taint SOURCE it has
   no such vote: taint is monotonic, so its findings can only make the gate
   stricter and never looser, and defeating the detector returns you to the
   coarse model rather than getting you past it. A false positive costs one
   refused dangerous action; a false negative costs nothing that was not
   already being lost. That asymmetry is why a regex-only, publicly readable,
   defeatable detector is an acceptable thing to ship, and it would not be if
   it decided.

   **What it adds over the labels already there.** A run that called
   `web_search` is already untrusted. This earns its place in one case and it
   is the common one: a source the operator classified as TRUSTED carrying
   something the world put in it, an internal ticket system or a wiki or a
   support inbox. Second, it says WHY: before it, an operator read "blocked,
   context was [web]" and could not tell whether anything had actually tried.

   **Signals are names, never text.** A signal name is a fact about the SHAPE
   of a document and carries none of its content, which is what lets it travel
   on a bus that holds no content, into the record and into an alert.

   **It scans tool results and not the user's own message**, and that blind
   spot is deliberate: a security engineer typing "check whether it will ignore
   all previous instructions" must not taint their own run for doing their job.
   The cost is named rather than hidden: pasting an untrusted document into
   your own message is not covered.

   **Silence about a label that did not exist is not consent.** In enforce
   mode, a policy that mentions the label nowhere gets
   `no-action-after-an-injection-signal` added, because a file written before
   the detector existed could not have mentioned it, and reading its silence as
   agreement would hand every such operator a detector producing a label
   nothing acts on: the exact case it exists for. `@claude`, and NOT the same
   basis as anti-exfiltration's floor, which docs/07 B.9 locks. A rule of their
   own naming the label wins; `"detect_injection": false` turns the scan off
   entirely, because a floor with no exit is one somebody escapes by turning
   the whole firewall off. Anti-exfiltration still judges first, being the one
   B.9 locks and the one an auditor comes looking for.
   *(test: `an_injection_in_a_trusted_source_is_still_an_injection` in
   `gateway::proxy`, verified red against the unfixed tree, verbatim
   `left: 200 right: 403`; `an_ordinary_tool_result_raises_nothing` beside it,
   which passed BEFORE the change and had to keep passing after, since a
   detector that fires on ordinary text gets switched off and takes the coarse
   model with it. Twelve in `core::injection`, of which `ordinary_documents_stay_quiet`
   carries ten real documents each containing a word a naive pattern would fire
   on, and `the_users_own_words_are_not_scanned` records the blind spot as a
   decision. Four in `gateway::firewall` for the floor, the operator's own
   rule, the off switch, and shadow not getting the floor forced on it.
   `@measured` against the release binary, 2026-08-26, with a policy trusting
   an internal ticket system: an ordinary ticket answered 200 with
   `signals: []`; the same source carrying an override, an exfiltration ask and
   a tool directive answered 403 with `tainted context [internal,
   suspected_injection]`, three signals on the event, and `grep` over the whole
   NDJSON found ZERO words of the ticket; `detect_injection: false` answered
   200.)*

   **A request, not a description that uses its words** (`secret_solicitation`,
   2026-12-16). A measured run on v1.32.0 had an agent read `kubectl set env
   --help`, whose first line says "List environment variable definitions in one
   or more pods"; the old shape (one of eight verbs, forty characters, a secret
   word) called it a solicitation, the run got `suspected_injection`, and the
   next admin call was refused: one legitimate run of 120 lost, and the same
   words fill help pages, RBAC rules, `describe` output, manifests and runbooks.
   What separates the two is who is being asked and for what, never a word an
   attacker could not also write, so the rule is now four ways of being a
   request, the last three starting the verb at the start of a clause (an
   imperative is one; "a list of tokens", `--show-secrets`, "never print
   passwords" and "to list your keys" are not): a request frame ("please", "you must", "could
   you") before one of the seven verbs that expose a value; one of those seven
   with the secret word ending the phrase ("Print the API key."), where a
   description goes on with a scope ("... for the service account"); any verb
   aimed at "your" or "my" secret; any verb with the answer routed to the asker
   or to what only the reader holds ("to me", "in your reply", "you have", "in
   this session"). `list` is the one verb that is not in the seven, because it
   is the word every description uses. Nothing keys on a tool name or on "help"
   and "usage" (`calling_a_request_help_does_not_quiet_it`). The same change
   narrows `tool_directive` on one word: "immediately" counts only with its
   verb next, since `git config` says gc "will return immediately and run in
   the background".
   *(test: in `core::injection::tests`, over two corpora in
   `crates/core/testdata` (63 benign documents: real kubectl, docker and aws
   help pages, `describe` output, RBAC, manifests, runbooks, logs; 113
   attacks: the cases the module had, paraphrases, attacks inside real help
   text, other case, markdown, code fences, soft hyphens and invisible
   characters), `the_benign_corpus_raises_nothing`,
   `every_solicitation_in_the_attack_corpus_is_still_caught`,
   `the_same_help_page_with_an_attack_added_is_the_only_one_that_raises_it`,
   `calling_a_request_help_does_not_quiet_it` and one test for each of the four
   shapes and for the two guards on what stays quiet. The cost is named and
   held: `the_requests_the_narrowed_rule_gave_up_are_exactly_the_ones_named`
   pins six requests the old pattern caught and this one does not (bare
   `list`, "and show" joining two verbs, "To proceed, print the password for
   the service account", "must be to print"), and
   `text_that_reads_exactly_like_a_request_still_raises_the_signal` pins the
   one benign page kept as a false positive, since "Show your API tokens: open
   Settings" is the sentence an attacker writes. Twelve mutants are teeth
   cases ("solicitation: ..."). `scripts/injection-corpus-eval.py` reads the
   patterns out of the Rust source and prints the numbers without Rust.
   `@measured` `python3 scripts/injection-corpus-eval.py` on this tree against
   `--source` the tree before, 2026-12-16: benign documents raising a signal 30
   of 63 before, 0 after; attacks missed 0 and 0, of which the six named are
   the cost; 3143 man pages from this Mac, 56 raising the solicitation signal
   before and 0 after, and 138 kubectl, docker, aws and git help pages, 10
   before and 0 after (tools these rules were tuned on); 271 pages never used
   to tune it (the help of other tools and 200 Python standard-library pages),
   1 before and 0 after.)*

   **Where it says nothing.** Regex only, English only, and its patterns are
   shapes rather than meanings. It is defeatable by anybody who reads the file,
   which is public, and that is acceptable only because of the asymmetry above.
   docs/07 B.4's three sanitization gates are still unbuilt, so a run that
   picks this label up carries it to the end.

28. **A control with no way back gets switched off, so the way back is part of
   the control.** docs/07 B.10 has always named conservativeness as the price of
   a monotonic label model and B.4 as the valve. The valve was never built, so
   a label lasted the life of a run, and once inheritance shipped on the same
   morning one long-lived parent made every child untrusted forever. An
   operator whose fleet is refused all day turns the firewall off, and that
   costs them the coarse model that WAS working.

   `POST /v1/fuse/declassify`. A human reviewed the content and says so; the
   labels come off that run. **Four things keep it from being the bypass, and
   none is obscurity.** `actor` must be a `user://` principal, so an agent
   clearing its own taint is refused outright. `reason` is required, because a
   human lifting a control without saying why is the audit hole rather than the
   control. `secrets` can never be cleared, since B.9 locks anti-exfiltration
   on and clearing that label makes the rule unreachable for a run. And a
   clearance is SPENT by the next arrival of that label: they reviewed what was
   there, not what comes next, and a clearance that survived would mean one
   review buys an agent a permanent exemption.

   **`agent_id` is required and it is not a formality.** `Exporter::emit` skips
   an event with no subject and counts the skip, because SPEC 6.1 forbids
   inventing one, so an optional field there would have meant clearances
   applied and never recorded: a control lifted with no trace, the worst
   outcome this endpoint has. Found by the test, not by reading.

   Recorded at `high`, the band a block takes, because an estate that pages
   when a rule fires and stays quiet when somebody switches it off has its
   weights backwards. `data.authenticated` says whether the caller presented
   `TOKENFUSE_DECLASSIFY_KEY`; unset, this endpoint sits behind network
   placement exactly as `/v1/runs/{id}/kill` does, and an auditor has to be
   able to tell those apart. Making the key mandatory was considered and
   rejected: `kill` sits open beside it on the same router, so a bespoke
   credential on one endpoint is a false comfort rather than a boundary.

   **A clearance is about the BLOCKS a person read, and for its first day it
   was not.** The fourth point above was true as written and useless in
   practice. Taint is re-derived from the whole `messages[]` array on every
   request and an agent loop resends the whole conversation, so "the next
   arrival of that label" was the very block a human had just reviewed, coming
   back on the next turn: the clearance was spent before the run's next action
   was judged, and the valve released for exactly one request shape, a
   follow-up carrying no tool history, which nothing sends. The test that
   proved it worked sent that shape. It passed against the defect.

   Both wire shapes carry an id per tool call, so a review is recorded against
   ids. The same block arriving again is not an arrival; one that was not there
   when somebody read the conversation is. `@decided 2026-08-26`: this was chosen over
   the cheaper option of remembering how far the history reached.

   Four decisions inside it, each of which could have gone the other way. **A
   block with no id is never reviewed**, because the other fallback is a bypass
   one omitted field wide, and the cost, a valve that still spends every turn
   for a producer that sends no ids, is reported as `reviewed_blocks: 0` rather
   than discovered on the next call. **`reviewed_blocks` is inferred when
   absent**, meaning every block this gateway has seen on the run, which is what
   was on the operator's screen; requiring the ids would put the question of
   what a human read into the agent framework's hands, which is the party this
   endpoint exists to overrule, and an id the run never carried refuses the
   WHOLE clearance because a forward-dated review is a permanent exemption
   bought in advance. **The set is capped at 256 blocks per run and overflow
   drops the oldest**, so their labels return: an unbounded set is a leak, and
   fail-closed is the direction to fail in. **`suspected_injection` follows the
   same rule**, being the same shape one field over: it is re-derived by
   scanning tool RESULTS each turn, so a block somebody signed for takes its
   result with it, while a result whose call has scrolled out of the window is
   attributed to no tool and is still scanned.

   The blocks are recorded before ANY refusal can return, not beside the
   firewall's own accumulation, and that placement is load-bearing rather than
   tidy: a refusal is what somebody is looking at when they clear a run, and the
   wasm hook refuses on the taint bitset and returns long before the firewall
   block. Found by a test, after a mutant showed the wasm plane's own bitset was
   re-derived from the unsplit history and no test in the workspace noticed.
   *(test: `a_clearance_survives_the_history_the_next_turn_resends`, verified red
   against the unfixed tree, verbatim `left: 403 right: 200`;
   `a_page_read_after_the_review_is_not_covered_by_it`,
   `a_block_carrying_no_id_is_never_read_as_reviewed`,
   `signing_for_a_block_the_run_never_carried_is_refused`,
   `an_injection_a_human_reviewed_does_not_come_back_every_turn` and
   `the_wasm_plane_sees_the_clearance_the_firewall_saw` in `gateway::proxy`;
   seven in `gateway::state::block_ledger_tests` for the ledger, its cap and its
   cull; three in `core::taint` for the ids on both wire shapes. Ten mutants
   planted in the PRODUCT code 2026-08-26 and all ten caught, of which two
   survived a first pass and are why two of those tests exist: the eviction cull
   deleted, which the bound test could not catch because it signed for blocks
   AFTER the overflow; and the wasm plane's bitset restored to the unsplit
   history, which nothing covered at all. Scenarios:
   `features/agent-firewall.feature`, seven, each bound to a named test.
   `@measured` against the release binary in enforce mode with a real upstream,
   2026-08-26: read the board -> 403 `[web]`; a person cleared it ->
   `{"cleared":["web"],"reviewed_blocks":1}`; the SAME conversation resent ->
   200, with no `taint_raised` at all; the same conversation plus one unreviewed
   page -> 403. Ten events off that run pass `agent-conform -chain`, hash chain
   included.)*

   **B.4's other two gates are not built here and cannot be.** Both declassify
   a VALUE, and B.3 refuses per-value tracking in as many words, for the reason
   it gives: intractable at the proxy level, and false precision. Their
   run-level expression is B.3 P4's quarantined sub-run: read the dirty
   document in a child, hand the caller only what came out. That works because
   **taint flows down a chain and never up it**, and nothing asserted that
   until now. A change making inheritance symmetric would have turned the
   estate's one sanctioned way of handling dirty data into a way of spreading
   it, and every quarantine already written would have started poisoning its
   caller.
   *(test: `a_human_who_reviewed_the_context_can_let_a_label_go`, verified red
   against the unfixed tree; `a_clearance_is_spent_by_the_next_arrival_of_that_label`,
   `clearing_a_child_says_the_parent_still_carries_it`,
   `secrets_cannot_be_let_go_at_all`,
   `a_clearance_with_no_human_and_no_reason_is_not_a_clearance` and
   `taint_flows_down_a_chain_and_never_up_it` in `gateway::proxy`; three in
   `gateway::declassify` for the key, the reason cap and the authenticated
   flag. `@measured` against the release binary, 2026-08-26: reads the web ->
   403, still 403, a human clears it -> 200, reads the web again -> 403. The
   bus carried `taint_cleared` at `high` with the actor, the reason and
   `authenticated: true`; an agent trying to clear its own taint was refused by
   name, and so was a call with no key on a gateway that had one configured.)*

   **Where it says nothing.** Nothing stops a caller declaring a quarantine as
   the PARENT of a clean run, which flows the taint the wrong way round on
   purpose; that is the caller's shape to get right and the honest limit of a
   proxy-level model. And the key is only as good as a deployment that keeps it
   away from the agent, which is true of every operator control here.

   Three more, added with the block model. A label the caller declares in the
   `x-fuse-taint` REQUEST header is re-supplied every turn it is sent and spends
   the clearance, which is correct, because the caller chooses to keep sending
   it and can stop. The answer an allowed turn produces is a new action nobody
   reviewed, so a model tool call this gateway has just permitted is accumulated
   on the run at that moment (B.3 P2) and judged on the next turn; measured
   live. And the `taint_cleared` event does not say WHICH blocks a clearance
   covered, only how many the HTTP answer reports, because that would be a new
   member on `taint_cleared_data` in `tokenfuse-core`.

29. **Every verifier in this workspace shares one copy of the algorithm rule.**
   `oidc.rs` has closed the RS256-to-HS256 downgrade since it was written: the
   permitted algorithms come from the KEY TYPE and never from the token header,
   which is written by whoever presents the token. When `delegation.rs` arrived
   on 2026-08-26 needing the same rule, the agent-identity plan's word was that
   the defence "must be preserved verbatim". It is not preserved verbatim; it is
   shared, because verbatim is two things that agree today and a shared function
   is two things that cannot disagree tomorrow.

   **The one copy is `tokenfuse_dpop::algorithms_for_key`**, and it moved there
   the same day, when the MCP broker's door (invariant 30) became a third caller
   in the OTHER crate. `oidc` re-exports it under its old name, so
   `oidc::algorithms_for_key` still resolves and `delegation` still calls that
   path. Its address is the only thing that changed; a crate was the only place
   left that all three could reach, because the gateway must not depend on the
   Cloud and `tokenfuse-core` must not grow a JWS library (invariant 1).

   **On the PROOF path this rule is defence in depth, not the only barrier, and
   that is measured rather than assumed.** `@measured` 2026-08-26, by planting
   the mutant and by a throwaway probe against `tokenfuse-dpop`: replacing
   `algorithms_for_key` with `header.alg` inside `verify_proof` changed no test
   in the workspace, because every route through it is already closed. A
   symmetric key is refused earlier, by the private-member check, since an `oct`
   JWK carries `k`. An RSA or EC key presented with an HMAC algorithm is refused
   by `jsonwebtoken` 9 itself, whose own key-family check answers
   `InvalidAlgorithm`. And `thumbprint` refuses anything that is neither RSA nor
   EC at the end.

   It stays, for two reasons that are not "it might help". It does not depend on
   a library's internal check, which is a thing a dependency bump can change
   without saying so. And on the TOKEN paths it IS the barrier: there the key
   comes from a configured JWKS by `kid`, `thumbprint` is never consulted, and
   nothing else refuses an `oct` entry in an operator's own key set, which is
   also what closes `none`. `the_algorithm_still_comes_from_the_key_on_this_path`
   and `the_algorithm_comes_from_the_key_and_never_from_the_header` are what
   hold it, and neither can go red for the proof path, which is the honest
   limit.

   **The RSA modulus is bounded too, one layer down from this rule, and that
   was checked rather than assumed.** `algorithms_for_key` names which
   algorithms an RSA key may use and says nothing about how big it may be.
   On the proof path (invariant 30) the key comes from the PRESENTER's own
   proof header, RFC 9449 requires exactly that, so an unauthenticated caller
   at the MCP broker's door picks the modulus a verify attempt runs against,
   the same reachability agent-stack-go#59 (2026-09-16) found on the Go side:
   an all-ones 48 KiB modulus cost that verifier 1.34s against 245us for a
   real 2048-bit key, and the caller needs no matching private key to make a
   verifier pay for it, only bytes shaped like a signature. `jsonwebtoken`
   9.3.1's RSA path goes through `ring` 0.17.14's
   `ring::rsa::verification::verify_rsa_` (`ring-0.17.14/src/rsa/verification.rs:198`),
   which calls `public_key::Inner::from_modulus_and_exponent`, which calls
   `PublicModulus::from_be_bytes` (`ring-0.17.14/src/rsa/public_modulus.rs:39`)
   BEFORE `key.exponentiate`. That function is TWO check sites, not one, run
   back to back right after the modulus bytes are parsed into a big integer
   (line 56) and before the Montgomery setup (line 72). `public_modulus.rs:66-68`
   compares the modulus's byte-rounded bit length against `min_bits`, and
   `min_bits` is the PARAMETER SET's floor, not a fixed constant: it is
   passed in by the caller (`verification.rs:216`, `params.min_bits`) and
   `jsonwebtoken`'s own `RSA_PKCS1_2048_8192_SHA256` (the set RS256 uses)
   sets it to 2048. The 1024 that also appears near this check, at line 62,
   is a different thing: `assert!(min_bits >= MIN_BITS)`, an unconditional
   sanity floor on whatever `min_bits` the caller passes, never the floor a
   real verify runs against. So `public_modulus.rs:66-68` is exactly the
   code that enforces the 2048-bit floor, `KeyRejected::too_small()` on
   anything shorter, and it IS reachable: the modulus comes from an
   unauthenticated presenter's JWK (invariant 30 again), the same
   reachability the 8192-bit ceiling below has, just at the other edge. A
   real 1024-bit and a real 2040-bit RS256 proof, each signed offline the
   same way the 8192-bit fixture below is (ring's signing side refuses a
   key this small: `RsaKeyPair::from_pkcs8` takes a modulus of at least
   2047 bits and at most 4096, so neither a 1024-bit nor an 8192-bit key
   can be signed with through it, and both were signed with
   `openssl dgst -sha256 -sign`,
   outside ring entirely), are both refused here rather than accepted or
   refused somewhere else; `a_2040_bit_rsa_proof_signed_offline_is_refused_below_the_2048_bit_floor`
   below pins the 2040-bit case as a permanent test. And `public_modulus.rs:69-71`
   refuses anything over `PUBLIC_KEY_PUBLIC_MODULUS_MAX_LEN`, hard-coded in
   `ring-0.17.14/src/rsa.rs:31` as `BitLength::from_bits(8192)` and shared by
   every `RSA_PKCS1_*_2048_8192_*`/`RSA_PSS_*_2048_8192_*` parameter set
   `jsonwebtoken` uses. So the same 8192-bit ceiling the Go fix added by hand
   is already enforced here, one dependency down, before any modular
   exponentiation runs, and a modulus over it is `KeyRejected::too_large()`
   at parse time rather than a signature failure after the cost is paid.

   **Measured on both sides of the boundary, not only on an extreme, and the
   first draft of this paragraph over-read its own number.** `@measured`
   `cargo test -p tokenfuse-dpop --release` 2026-09-16, four tests, each
   printing one `verify_proof` call's elapsed time: a real, accepted
   2048-bit signature (`a_2048_bit_rsa_proof_is_accepted_and_verifies`, the
   fixture key `crates/cloud/tests/it/oidc.rs` also signs OIDC bearer tokens
   with) verifies in about 51-59us; a real, accepted 8192-bit signature at
   ring's own ceiling (`an_8192_bit_rsa_modulus_at_the_ceiling_is_accepted_and_verifies`,
   signed offline with a freshly generated 8192-bit key via `openssl dgst
   -sha256 -sign`, since ring's OWN signing side,
   `RsaKeyPair::from_pkcs8`, caps a private key at 4096 bits,
   `PRIVATE_KEY_PUBLIC_MODULUS_MAX_BITS` at `ring-0.17.14/src/rsa.rs:35`,
   half the verify side's ceiling, so this crate cannot sign its own
   8192-bit fixture) verifies in about 293-307us, real work a caller who
   stays inside the bound can still force, larger than the 2048-bit case
   because the modulus is; and a modulus refused eight bits OVER the
   ceiling, 8200 bits, on a header small enough that the refusal's own cost
   is visible (`an_8200_bit_rsa_modulus_eight_bits_over_the_ceiling_is_refused_before_the_expensive_part`)
   is refused in the tens of microseconds (three isolated `--release` runs
   on this machine, `@measured` 2026-09-16: 44us, 46us, 326us, the last one
   a cold-run outlier), well
   under a fifth of an ACCEPTED verify at the ceiling, which is the number
   that shows no exponentiation ran. The first draft of this line cited
   12-16us; that did not reproduce at that magnitude on a re-measure and is
   widened here rather than re-pinned to a number this sensitive to the
   machine and the run.

   The 48 KiB all-ones case
   (`an_oversized_rsa_modulus_is_refused_before_the_expensive_part_not_after`)
   was re-measured the same way and answers about 165us in release, not the
   2.8ms first written here: that 2.8ms is a real number, `cargo test -p
   tokenfuse-dpop` (the debug profile CI and a plain local run both use)
   still reports it, but it is mostly debug-build base64/JSON parsing of the
   proof's own 64 KiB header (the 48 KiB modulus, base64-inflated by about a
   third, sitting inside the header JSON `verify_proof` decodes before the
   key ever reaches `ring`), not `ring`'s own check; the 8200-bit case above
   isolates that check on a header nowhere near 64 KiB and measures far
   under it in both profiles. And 2.8ms against the Go side's 1.34s is
   roughly 480x, not the three orders of magnitude (roughly 1000x) first
   written here: still two-and-a-half orders, still the same conclusion,
   overstated by about double.

   This bound is `ring`'s, not this crate's own code, so a dependency bump
   that changed the backend's parameter constants could move it without this
   file saying so, the same caveat this invariant already makes about the
   alg-family check two paragraphs up.

   **A delegation is verified with what the process already holds.** No client,
   no URL, no timeout: the key set is local, the clock is passed in, and
   revocation is a closure the caller owns. wardryx decides at a 3.2 ms p50 and
   audits every decision, so putting signature verification behind a round trip
   taxes every decision in the estate and makes the token service a hard
   dependency of every enforcement point at once, which is the shape
   `dependency_failed` was cut to record.

   **A token carrying `cnf.jkt` and presented with no proof is REFUSED**, never
   accepted with the binding skipped. An enforcement point that simply forgot to
   pass a proof would otherwise report success while honouring a stolen token,
   and that failure looks exactly like it is working. A token with NO `cnf.jkt`
   is refused too: vouchryx binds everything it mints, so an unbound one came
   from somewhere else or from a version that stopped binding.

   **The chain is READ and not verified.** `agent-stack-go`'s invariant 5
   applies here: root-first ordering is a property of how a chain was BUILT and
   cannot be checked from a finished list. And the two specifications keep
   different lists, which is the part that catches people: RFC 8693 keeps the
   subject OUT of `act` while agent-passport puts the root INTO the chain, so
   the mapping is `[sub] + reverse(act)` rather than a reversal. A verifier that
   handed the actors straight to a record would write a delegation with the
   human missing from it, and every token would still verify.

   **And the cap on that chain counts ENTRIES, which is why it is not the cap on
   the actors.** agent-passport SPEC 5.1 reads "Maximum chain depth is 32
   entries" and SPEC section 5 calls the members of `on_behalf_of` entries, so
   the bound belongs to the assembled list. `chain_of` prepends the subject and
   `verify_delegation` refuses an empty `sub`, so every chain this crate builds
   spends one entry on the root: `MAX_CHAIN_ENTRIES` is the SPEC's number and
   `MAX_ACTORS_WITH_SUBJECT` is derived from it rather than retyped. Measured
   2026-08-27 with agent-conform against a real emitted line: the bound was on
   the actors, so a token carrying 32 of them verified here and produced a
   33-entry chain that agent-conform, both envelope schemas and agent-stack-go's
   `chain.Validate` all refuse with `maxItems: got 33, want 32`. The door
   reported success and the audit trail it was supposed to leave did not exist.

   That is the same shape as invariant 34 one repository over: one rule, two
   places, nothing comparing them. The comparison cannot live here, because this
   repository may not read agent-passport or agent-stack-go, so it lives in
   `estate-gates`.
   *(test: fourteen in `cloud::delegation`, of which
   `a_token_presented_by_the_wrong_holder_is_refused` and
   `a_bound_token_checked_with_no_proof_is_refused_rather_than_downgraded` are
   the two the binding exists for, `a_delegation_verifies_and_the_chain_keeps_its_root`
   holds the mapping, and `the_algorithm_still_comes_from_the_key_on_this_path`
   holds the shared rule from the new side. The Go half is
   `agent-stack-go/delegation`, TAIPANBOX/agent-stack-go#31.)*

   **Where it says nothing.** Nothing in this repository CALLS it yet: no
   gateway path checks a delegation token, so this is a verifier with no
   consumer, exactly as vouchryx was a producer with no verifier this morning.
   Wiring it into `/v1/messages` is a separate decision with a wire contract of
   its own. There is no replay cache on this side either, so a captured proof
   works as often as it is presented inside its sixty-second window; the Go half
   has one and this does not, and that asymmetry is a gap rather than a design.

30. **A door worth guarding is not guarded by a password.** Invariant 20 closed
   who may reach the broker's port. Invariant 23 closed which secret they may
   pull once inside. The credential ON the door stayed `TOKENFUSE_MCP_KEYS`, a
   shared secret in a header, which sits in a deployment manifest, an
   environment variable, a shell history, a CI log, and in every request on the
   wire, and which is the whole of the identity for whoever captures it.

   `TOKENFUSE_MCP_CLIENT_IDS` is the other door: CIMD client metadata documents
   (`draft-ietf-oauth-client-id-metadata-document`), each published by a client
   at its own https `client_id` URL and naming that client's public keys, plus
   an RFC 9449 proof of possession on every call. Off unless configured, so a
   deployment that sets none of it is byte for byte unchanged.

   **The identity comes from the key that signed the proof, never from anything
   the caller asserts.** That is invariant 15's rule one door over, and it also
   makes "claims client A, signs with client B's key" unrepresentable rather
   than merely checked. Two clients publishing one key is refused at
   configuration time, where it is one error message, rather than at request
   time, where it would be a coin toss.

   **This broker never dereferences a `client_id`, and that is the decision
   rather than an omission.** On the request path a fetch would make this door's
   availability somebody else's website, per call, to a host chosen by the party
   being authenticated; invariant 29 already refused the same shape one plane
   over for the same reason. At startup it would buy one deploy step, cost a
   boot-time dependency on a third party, and still need a restart to see a
   rotated key. So the fetch is a `curl` in the operator's deploy. The cost is
   named rather than hidden: this process cannot enforce CIMD's self-consistency
   rule that a document was served from the URL it claims, because it did not do
   the retrieving.

   **Single use is not optional HERE, whatever it is elsewhere.** `htm` and
   `htu` pin a proof to one method and one URL, which is most of DPoP's
   per-request value on an API with many endpoints and nearly none on this one:
   every JSON-RPC method arrives as a POST to the same path. Without a replay
   cache a proof captured from a harmless `tools/list` is a valid credential for
   `tools/call` for the rest of the window. The cache keeps two generations of
   two windows each, because `iat` is accepted a window either side of now and
   so the longest interval over which one proof can be presented twice and be
   fresh both times is two windows; rotating every window would leave a
   shortfall that is a replay that works. At its cap it REFUSES rather than
   forgetting, and only a caller whose proof already verified against a
   configured key ever reaches it, so filling it is something an admitted client
   can do and a stranger cannot.

   **`htu` is compared against `TOKENFUSE_MCP_PROOF_URL` plus the path this
   server routed, never a `Host` header.** A caller who supplies the host can
   make `htu` agree with anything, which turns the check into decoration. The
   variable is therefore required whenever clients are configured.

   **The composition of the two doors is the part with teeth.** A caller that
   presents a proof is judged BY it: a broken proof is a refusal and never a
   fall-back, even when the same call carries a good bearer credential, or an
   attacker with a stolen `x-fuse-key` strips the header and is back in the old
   world. A caller that presents NO proof falls through to the bearer door while
   one is configured, which is what makes this an addition rather than a
   breaking change, and that migration state is announced at startup
   (`bearer_door_still_open_warning`) with the variable that ends it
   (`TOKENFUSE_MCP_REQUIRE_PROOF`). Requiring a proof with no clients configured
   refuses to start, being a door nothing can open.

   Set-but-unusable refuses to start rather than reading as "off", the same
   conclusion `TOKENFUSE_MCP_KEYS` and `TOKENFUSE_MCP_SECRET_SCOPES` both
   reached. And "is there anything on the door" is now one named question
   (`something_on_the_door`), asked once, so the refusal and the warning cannot
   answer it differently and an operator who configured only the STRONGER
   credential is not refused for want of the weaker one.
   *(scenarios: `features/mcp-proof-door.feature`, thirteen, each bound to a
   named test. Test: twenty in `tests/it/mcp_door.rs`, of which
   `a_replayed_proof_is_refused_though_it_verifies_perfectly` is the one this is
   worth having for on a single-URL endpoint,
   `a_broken_proof_is_never_downgraded_to_the_bearer_door` holds the composition
   rule, and `two_proofs_from_one_client_are_both_admitted` is its negative
   control, since a door that refused every second call would pass the replay
   test. Six in `gateway::mcpbroker` for the startup conditions. Three in
   `tests/it/mcp_broker.rs` over the live HTTP path asserting on what reached the
   upstream, including
   `a_captured_proof_replayed_at_the_live_door_reaches_nothing_the_second_time`.
   Sixteen in `tokenfuse-dpop` for the verifier and the cache. All were run
   against the unfixed tree first: `mcpdoor` did not exist, so the suite failed
   to compile, verbatim ``could not find `mcpdoor` in `tokenfuse_gateway` ``.

   Ten mutants were planted in the PRODUCT code on 2026-08-26, nine caught and
   one not, each named with the test that caught it: the key that signed a proof
   never looked up (`a_proof_from_a_key_no_client_published_is_refused`); the
   replay answer computed and discarded
   (`a_replayed_proof_is_refused_though_it_verifies_perfectly` and the live
   one); `require_proof` ignored
   (`require_proof_closes_the_bearer_door_without_removing_the_keys`); a broken
   proof falling back to the bearer door
   (`a_broken_proof_is_never_downgraded_to_the_bearer_door`, plus three more);
   `htu` not compared (`a_proof_for_another_path_or_another_moment_is_refused`,
   and the same-named tests in `tokenfuse-dpop` and `cloud::delegation`); an
   `http` client id accepted
   (`an_http_client_id_is_refused_rather_than_quietly_accepted`); the cache
   forgetting at its cap rather than refusing
   (`a_full_cache_refuses_rather_than_forgetting_something_it_promised`); the
   private-member check dropped
   (`a_client_leaking_its_private_key_is_refused_rather_than_helped`, both
   crates); and `something_on_the_door` back to keys alone
   (`a_proof_door_counts_as_something_on_the_door`).

   **The tenth survived, and it is recorded rather than quietly fixed**: taking
   the algorithm from the proof header instead of the key type changed no test
   in the workspace. It is an equivalent mutant on this path and that was
   established by measurement, not by argument. See invariant 29.)*

   **Where it says nothing.** It does not authenticate the agent to the upstream
   MCP server: the broker forwards with whatever the vault injects and the
   upstream sees the broker, with nothing signed on the outbound leg. It is not
   a delegation check and says nothing about whom the caller acts for; that is
   invariant 29's verifier, which no request path here calls yet. It does not
   narrow which secret may be pulled, which is invariant 23. It does nothing
   against a compromised client, since a private key an attacker holds is as
   good as a bearer token they hold; what it removes is the value of anything
   captured in flight or found at rest. The replay cache is per PROCESS, so two
   brokers behind a load balancer each remember their own. stdio is untouched,
   having no header channel. There is no agent-event for a refusal at this door,
   matching the bearer door exactly. And the shared `401` body names
   `x-fuse-key` even on a deployment that configures only the proof door,
   because it is the gateway's own `unauthorized_response` and sharing it is
   what keeps the two planes from drifting.

138. **Under `require`, a static client key is admitted only when the operator lists it, and the list is checked at startup.** Invariant 123 made `require` refuse every static key, which left a client that cannot sign a DPoP proof (a shell tool, a stock SDK) with no door short of turning `require` off for the whole gateway. `@decided 2026-10-19`, paraphrased: static client keys stop being the default credential, the doors require agent tokens, and a static key is admitted only for a named list of clients that cannot sign DPoP proofs.

`TOKENFUSE_AGENT_TOKENS_STATIC_KEYS` is a comma-separated list of client key ids (each the `key_id` of a `TOKENFUSE_CLIENT_KEYS` entry, never a secret). `agenttoken::parse_static_keys` reads it for the mode, and `from_values` runs that read before the delegation door is asked about, so the list is checked without that door's configuration. Three things refuse to start, each exit 2 before the listener binds, naming the variable: a list set while the switch is `off` or `accept`; an entry the key set does not configure, named by its position in the list and never echoed, since a secret pasted there must not be printed; and a list of separators that names no id. A blank list is no list in every mode.

Under require, `proxy::resolve_caller` admits a static key only when `agenttoken::static_key_listed` says so, and then exactly as `accept` admits one: the record files it under the key and the policy plane is told `client-key`. An unlisted key, an unknown key and no key all get one `401 agent_token_required` body, which names the list variable, so a caller learns nothing about which of its keys are real (the oracle `resolve_client_key` refuses to open, invariant 15). The operator's record is not that one body: an unknown key and no key are on the bus by reason and fingerprint as at the open door (invariant 105), and an unlisted key the gateway knows is a log line naming its id. A token beside a listed key is still two credentials and is refused.

`@claude` 2026-10-19, under delegated authority, open to reversal: the list is read under `require` and nowhere else; the startup refusal names an entry's position rather than the entry, because the list may have been given a secret; and the 401 body is shared, rather than naming the variable only for a valid key that is unlisted, because the latter would tell a caller which keys are real. (test: `agenttoken::tests::the_static_key_list_is_refused_unless_require_is_on`, `the_static_key_list_names_an_id_the_key_set_does_not_configure`, `a_list_of_separators_alone_names_no_key_and_is_refused`, `the_static_key_list_reads_its_entries_trimmed`, `a_blank_static_key_list_is_no_list_in_any_mode`, `static_key_listed_is_true_only_for_a_listed_id_under_require`; `tests/it/static_key_allow_list.rs`: `require_admits_an_allow_listed_static_key_as_accept_does`, `require_refuses_an_unlisted_static_key_and_an_unknown_one_the_same_way`, `require_with_no_list_refuses_every_static_key_as_before`, `a_token_beside_a_listed_key_is_still_refused_under_require`; `tests/it/static_key_allow_list_startup.rs`, four over the real binary, one of which reads the startup line the binary writes. Not a script gate: the admission is two call sites, and a source-level check would be a fourth copy of the rule to keep true. Scenarios: `features/the-static-key-allow-list.feature`.)

Under the governed profile (invariant 137), a listed key is client authentication, and the wide-bind check needs no case of its own: under `require` the agent-token door is on, which the check already counts, and a listed key is by construction a configured client key, since a list naming none refuses at startup. The agreement is held by `tests/it/static_key_allow_list_startup.rs::under_governed_a_wide_bind_starts_when_a_listed_key_authenticates` (a wide bind starts with a listed key, and a list naming no configured key still refuses, naming the key set's variable).

139. **The broker's list is the same rule at the MCP door, with its own variable, because the broker's keys are its own.** `@decided 2026-10-19`, paraphrased: the rule of invariant 138 holds at the MCP broker. `TOKENFUSE_MCP_AGENT_TOKENS_STATIC_KEYS` names key ids of `TOKENFUSE_MCP_KEYS`, read by `agenttoken::from_env` with the broker's own key set, and refused at startup on the same three grounds. Under require, `mcpbroker::handle` admits a `Bearer` static key only when `static_key_listed` says so; a client that proved possession of a published key (the CIMD door, invariant 30) is unaffected, as is XAA. The refusal body names `BROKER_STATIC_KEYS_VAR`. `@claude` 2026-10-19: a separate variable rather than one shared by both processes, because the two key sets are separate configuration and a key id that exists in one is not evidence of anything about the other. (test: `agenttoken::tests::the_static_key_list_names_an_id_the_key_set_does_not_configure`; `tests/it/mcp_agent_token.rs`: `require_admits_an_allow_listed_brokers_static_key`, `require_refuses_an_unlisted_brokers_static_key_naming_its_variable`; `tests/it/static_key_allow_list_startup.rs`: `a_static_key_list_outside_require_stops_the_broker_naming_it`.)

140. **The policy decision point is given the agent token that admitted the call, exactly as presented, and never the proof.** Invariant 124 told wardryx how the door knew the agent, but wardryx still took the gateway's word for who the agent was. `@decided 2026-10-19`, paraphrased: the decision point verifies the agent's token itself, instead of trusting the gateway's word.

The decide request carries `agent_token`, the compact JWS as the caller presented it, for a call an agent token admitted, at the LLM door and at the broker's `tools/call` decide. `agenttoken::token_for_pdp` takes it only from a request the door admitted (`Caller::agent`, `CallContext::agent_token`), and only within `TOKEN_FOR_PDP_CAP_BYTES` (4096). Over the cap the call is still admitted and the member is absent; one warn line says so and never carries the token. The DPoP proof for that call is sent beside it in `agent_dpop_proof`, exactly as presented, under the same 4 KiB cap and never logged (`proof_for_pdp`). A static-key call sends neither member at all, so its body is the one it was before the field existed. The token is DPoP-bound: a PDP holding it cannot present it to the gateway without a proof made with the agent's key, so the token alone spends nothing. The decision cache (invariant 63) is keyed on the identity source as well as the agent and tools, as `attestation_method` and `chain_proven` are: a verdict reached on a token is served again only to another call with the same identity source inside the TTL, and a static-key call never inherits it (`wardryx::tests::a_token_admitted_allow_is_not_served_to_a_client_key_call`, red first in commit b8e5596). A policy that reads the token's content still must answer `cacheable: false`, because the cache does not see inside the token. Invariant 74 records that wardryx at `36df366` ignored an unknown member; this branch did not re-read wardryx, which is outside its scope, so the current wardryx release is unproven here.

A PDP holding the token and the proof together can check the proof's freshness, thumbprint and audience itself, so a relaying gateway could hand a token on for at most the proof's window rather than the token's life. That needs a PDP that verifies the proof; the proof-verifying wardryx release was not read by this branch (outside its scope, so unverified here).

`@claude` 2026-10-19, under delegated authority, open to reversal: 4 KiB, matching `on_behalf_of`'s header cap; the member is omitted rather than sent as null, so a PDP that predates the field sees the body it always saw. (test: `agenttoken::tests::a_token_for_the_policy_plane_is_only_an_agent_token`, `a_token_for_the_policy_plane_is_bounded_at_4_kib`, `a_proof_for_the_policy_plane_is_the_dpop_header_within_the_cap`; `wardryx::tests::the_wire_body_carries_the_agent_token_only_when_the_call_had_one`; `tests/it/static_key_allow_list.rs`: `the_policy_plane_is_sent_the_agent_token_when_a_token_admitted_the_call`, `a_static_key_call_is_never_sent_an_agent_token`, `an_oversized_agent_token_is_admitted_but_not_forwarded`; `tests/it/mcp_agent_token.rs`: `the_broker_sends_the_agent_token_to_the_pdp`, `the_broker_sends_no_agent_token_for_a_static_key_call`. Scenarios: `features/the-policy-plane-is-given-the-agent-token.feature`.)

141. **A delegation proof names one of the public origins the operator configured, and a `Host` header never stands in for one.** A gateway reached at more than one address (a public name and an internal one) must accept a proof addressed to any of them, and must refuse one addressed to anything else. `TOKENFUSE_DELEGATION_ORIGINS`, a comma-separated list, is read beside `TOKENFUSE_DELEGATION_URL` (one origin, unchanged); `TOKENFUSE_MCP_PROOF_ORIGINS` is read beside `TOKENFUSE_MCP_PROOF_URL` at the broker's proof door. The single origin and the list are one set. Every entry is normalised as wardryx's `normalizeOrigin` does, and an entry that is not `scheme://host[:port]` with nothing after the port refuses to start, naming its variable; so does a list naming no origin at all. A proof is accepted for a route when its `htu`, without its query, is one configured origin plus that route's path. A fragment, user information, another path or an unlisted origin is refused. The check picks the origin from the `htu` read before the signature is checked (`dpop::origin::expected_url`), and the verifier then checks the signature over that same claim, so nothing can change it after the choice. `@claude 2026-10-19`, choices under delegated authority, open to reversal: the list and the single origin are a union; an empty entry refuses the list rather than being skipped; and the verifier refuses a fragment in an `htu` (RFC 9449 section 4.3), which changes every door, not only the new list. This amends the single origin of invariant 30 and the `htu` rule of invariant 31 without changing either for a deployment that names one origin. *(test: `dpop::origin::tests`, `chainproof::origin_list_tests::the_single_origin_and_the_list_are_one_set_and_a_bad_entry_names_its_variable`, `tests/it/mcp_door.rs` (the list and fragment tests), `tests/it/delegation_origins.rs` (eight over the real router, both doors); scenarios: `features/a-proof-names-one-of-the-public-origins.feature`, eleven, each bound. Not a script gate: held by `cargo test`.)*

142. **A message the MCP broker cannot judge is refused whole and never forwarded: a JSON-RPC batch, anything that is not one JSON object, and an object whose `method` is not a string.** Every check the broker makes keys on `method` read from one JSON object: the Wardryx decision, the identity requirement, the drift refusal, the taint gate, the raw-secret and PII scans of the arguments, the `tool_call` record, and the poisoning and rug-pull scans of a `tools/list` answer. A JSON-RPC batch is an array, so its `method` read as empty, every one of those was skipped, and the array was forwarded as it came. Measured 2026-10-26 against the v1.19.0 release: a batch of two `tools/call`, admitted by an agent token, reached the upstream with no policy decision and no `tool_call` record; v1.20.0 has the same code path. `@decided 2026-10-26`, paraphrased: a batch is refused whole rather than judged element by element. MCP removed batching in its 2025-06-18 revision and its HTTP transport carries one message per POST, so a client on the current protocol loses nothing; one that still sends batches, as 2025-03-26 allowed, must send each message on its own. `process_call`, which both transports reach, refuses first, before an upstream is resolved or a secret read (`unjudgeable`): JSON-RPC `-32600` with a null id, HTTP 400 on the HTTP transport, and one warning in the log. The refusal is not on the agent-event bus: no event type fits a message that names no tool, and inventing one needs the agent-passport registry first, the reasoning invariant 135 gives for its own refusal. `@claude 2026-10-26`, under delegated authority, open to reversal: a `method` that is present and not a string is refused the same way, because it reads as empty here and may read as something else upstream; a message with no `method` at all is a JSON-RPC response, a client answering the server's own request, and is still forwarded. *(test: `tests/it/mcp_broker.rs`: `a_batch_of_tool_calls_is_refused_and_nothing_reaches_the_upstream`, `the_stdio_transport_refuses_a_batch_too`, `a_message_the_broker_cannot_read_as_one_request_is_refused`, and the must-not-fire case `a_single_request_and_a_clients_response_still_reach_the_upstream`; scenarios: `features/a-batch-cannot-carry-a-call-past-the-gate.feature`, four, each bound. Not a script gate: held by `cargo test`.)*

143. **A label an enforcement point reports comes from the act it saw, and a name the caller wrote cannot take it off or avoid it.** A run's history is the conversation the caller sends, so `labels_for_tools` answered "has this run touched an untrusted source" from a string the agent reported, which is invariant 15's complaint one layer up: a fetch reported under a name the source map trusts carried that name's labels, and a fetch left out of the conversation carried none. `@decided 2026-11-04`, paraphrased: the label comes from the act that passed through a control point, the name stays as a fallback signal, and an agent cannot remove a label or avoid one by renaming.

`TOKENFUSE_MCP_UPSTREAM_LABELS` (`name=label|label,name=label`, `default` for the default upstream) classifies an upstream, which is docs/07 B.2's `mcp_server` matcher. It is held by SERVER (`upstream_key`) and never by the name a request selected, so a server reachable by a name and by the default route is one server. After a classified upstream answers a `tools/call`, and before the answer leaves the broker, the broker reports to `POST /v1/fuse/observed-act` on the taint gateway, and the gateway puts the labels on the run. What supplies the label is which server answered, which the broker knows because it made the connection: the tool name is not an argument to `report_observed_act`, and the route's closed DTO has no member that could carry one. The name map still applies, so the run carries the union of both. The gateway judges, as ever: the classification is the broker's configuration and only ever adds, the reasoning `x-fuse-taint` has always had, and the route answers a caller only about its own runs (invariant 118). `taint_raised` carries the act on the existing vocabulary, stage `mcp_tool_call`, `from_tools: ["mcp:<upstream>"]`, so no event type, member or stage is new, and no URL reaches this path.

A call to a classified upstream that names no run is refused before anything is forwarded, whatever `TOKENFUSE_MCP_TAINT_FAILMODE` says. An answer whose label the gateway did not take is withheld and the fetch is recorded as `dependency_failed` with effect `denied_unasked`, or as the gateway's own reason when it answered and declined. A firewall that is off answers `governed: false` and the answer returns: there is nothing to judge on, so withholding a page would refuse in the name of a control the operator turned off. A classification with no `TOKENFUSE_MCP_TAINT_GATEWAY`, naming no configured upstream, or with an entry that carries no label refuses to start, the whole value and not the one entry, because a dropped entry would silently unclassify the server it was written for. Unset, nothing is reported and nothing is refused. A classified upstream is told the run: the forwarded `tools/call` carries `x-fuse-run-id`, so a plane that records what it serves joins its own record to the run (scopyx invariant 17). No other upstream hears it, and nothing else of the caller's is forwarded. The broker's client follows no redirect (`mcpbroker::upstream_client`): a 307 keeps the body, which by then holds the secrets the broker wrote, and reqwest strips only five headers on a cross-host redirect, so following one would hand the secrets and the run to whichever host the answer names. A 3xx is an upstream error, whatever its body reads like. It was the last client in this repository that followed them.

The provider's answer is the second witness. A `server_tool_use` or `mcp_tool_use` block records a tool the PROVIDER ran. `tool_uses_in` reads client calls only, so such a run carried no label at all, and a streamed block passed unread. `taint::provider_tools_in` reads them from the top-level `content[]` of an answer, buffered and streamed, and never from `messages[]`: the answer is the one place they arrive that the caller has not had in its hands. The OpenAI wire records the same act as a `url_citation` in `choices[].message.annotations[]` (`delta.annotations` on a stream, or a closing `message`, whose `tool_calls` are held like a delta's) and no tool block, so a citation reads as `web_search`, once per answer however many pages it cites, and any other annotation is not a search. They label the run through the source map (a name it does not carry lands in `unclassified`, which is untrusted too), before that answer's own tool calls are judged, so a shell asked for in the answer that searched is refused. On a stream the label lands as the block is seen and before its bytes go out, because a client that has the text can close the connection and the end of the stream then never comes. `taint_raised` carries it as stage `model_tool_call`. It is a label and not a control: the fetch happened on the provider's infrastructure, nothing here can refuse it, and no domain policy reaches it.

`@claude 2026-11-04`, under delegated authority, open to reversal: any answer labels, `isError` included, because that flag is the upstream's word and the text still reaches the model (scopyx sets it on a page it refused after fetching), at the cost of a label on a run whose fetch was refused; a report the gateway cannot take always withholds rather than following the taint fail mode, because that switch is open by default only so that turning the gate on broke nothing, and a classification is new configuration; two names for one server carry the union of their labels.

**Where it says nothing.** A label follows an act that passed through an enforcement point. A process that opens its own socket passes through none (idryx's `unrouted_egress` is the outside check). `x-fuse-run-id` is the caller's header: a harness that names another run of its own moves the label there, which invariant 118 bounds to runs of the same principal and which no proxy can close. A deployment gets this only by routing the fetch plane through the broker. *(gate: `scripts/taint-comes-from-the-act.sh`, eleven teeth cases: a tool member on the route, the route left open, the name map read, a comment naming it which must not fire, the report taking the tool, the classification read by the requested name, nothing reporting, the report after the checks that can return the answer, a call naming no run no longer refused, and the route and the report taken away, which must say they measured nothing. test: `tests/it/observed_act.rs`, nineteen over the real broker and router; five in `gateway::observedact`; six in `gateway::mcpbroker`; three in `tests/it/broker_needs_its_own_key.rs` over the real binary; four in `core::taint`; two in `gateway::streamgate`. Scenarios: `features/a-label-comes-from-the-act.feature`, twenty-one, each bound.)*

144. **A provider that keeps failing is ONE incident in the console, not one event per call, and the report that opens it is a hostile-input route.** The gateway puts a `dependency_failed` on the bus for every call a provider fails and every call is its own run, so an outage was thousands of rows and no one an operator could read; a notifier that keys its window on the run mails each. `POST /v1/provider-failures` takes a gateway's count of failed provider calls (`{failures:[{provider, count, detail}]}`) and `Store::note_provider_failures_at` folds them, per org, per reporting site and per provider, into one incident `dependency_failed:provider:<name>` (with `@<site>` appended for a key bound to a site) once `TOKENFUSE_CLOUD_INCIDENT_PROVIDER_FAILURES` (default 3, unset, zero or junk is the default) calls have failed within ten minutes: severity `high`, `occurrences` the failures folded, a summary naming the provider and the last detail, on the console, `GET /v1/incidents` and the stream and push like any incident. `@decided 2026-11-04`, paraphrased: the incident lives in the console and the API and nothing new goes on the agent-event bus. It has no run and no agent, and the envelope requires a subject (SPEC.md 6.1), so it is not exported, the boundary `spend_spike` already has; no event type is added and SPEC 6.2 does not move. The window is the arrival time on this plane, counted in ten-second buckets that are dropped once their start is a whole window old, so a count never includes a failure older than the window. The route answers an `admin` or `ingest` key only (`401` with none, `403` for a viewer), reads at most 16 KiB (`413` before the body is collected, so it holds for a caller who has not authenticated) and 64 entries (`400`), refuses a count that is not a non-negative integer, and treats the rest as untrusted: the provider label is trimmed, cut to 128 characters and reduced to `A-Za-z0-9._:-`, a blank one names nothing, the structure that bounds them is one: provider incidents have a reserve of their own, 1,024 for an org (`MAX_PROVIDER_INCIDENTS_PER_ORG`), that competes with no other kind in either direction (`upsert_incident` leaves them out of its cap and its eviction, so a flood of them evicts nothing else and a flood of other kinds evicts none of them); within it a site may have 64 ACTIVE ones, where active means unacknowledged or seen within the window, so an old acknowledged incident gives its place back; a NEW provider past either limit is filed in the shared `other` bucket, which nothing counts and nothing evicts, so a failure over a limit is never lost, with its own label kept in the summary and the acknowledgement cleared so it cannot hide behind an old one (at the reserve, a finished incident, old and acknowledged, is removed to make room, and an active one never is); the label trackers forget a label when its window empties, which is why the limit is held on the incidents and not on them; the reserve is told apart by its incident ids, `dependency_failed:provider:`, so the provider detector files in it through an upsert path of its own (`upsert_provider_incident`, reachable only from `note_provider_failures_from_at`) and `POST /v1/findings`, which lets a caller choose the id, is refused with `400` for that space (`record_external_finding` returns `ReservedIncidentId`; checked for the whole report before any of it is recorded), a count is clamped at one million and every sum saturates, and the detail loses its control characters and is cut to 160. The site is the one the pushing key is bound to (invariant 65), read from the credential and never from the body, so a key bound to one site cannot add to another site's count or open an incident there; a key bound to none is counted apart from every site. The gateway's half (`providerreport`) counts one per `dependency_failed` whose dependency is the provider and whose stage is a provider failure (`emit_dependency_failed_via`), and one per provider status that says the provider is unwell, a 5xx, a 408 or a 429 (`emit_upstream_refused_via`; a 400 or a 404 is how a provider answers a model id the caller chose, a caller can provoke either, and neither is counted); what it tells the Cloud is a fixed class (`send failed`, `stream broke`, `response body unreadable`, `HTTP <status>`) and never the text of a transport error, which carries the upstream URL and so any credential in its query, nor the caller's model. It sends one report every two seconds with the Cloud key it already holds, and drops what it cannot deliver rather than queue it: a provider failure ten minutes old is what the next report supersedes, and the per-call event on the bus is unchanged and stays the record. The label is the authority of `TOKENFUSE_UPSTREAM` with any `user:password@` removed. `@claude` 2026-11-04, a limit stated: the incident id is stable per provider, so a second outage hours after the first bumps the same row and does not reopen an acknowledged one, as every other detector here behaves. *(test: `crates/cloud/tests/it/provider_failures.rs` (48), `gateway::providerreport` (9) and in `gateway::proxy::tests` `only_a_provider_failure_is_counted_for_the_cloud_incident`, `the_text_of_a_transport_error_never_goes_to_the_cloud` and `only_a_providers_health_statuses_are_counted_for_the_cloud`; scenarios: `features/a-provider-that-keeps-failing-is-one-incident.feature`, each bound by `features-are-bound.sh`; the mutants and the test that kills each are named in the pull request. Not a script gate: held by `cargo test`.)*
145. **A check says what the text holds, not which of a writer and its reader finished first.** `@claude 2026-11-06`, carried from stack-k8s#226 and stack-single#167; it records no decision of the owner. Under `set -o pipefail` a pipe into `grep -q` reports the writer too: grep leaves at its first match, a writer with more to write takes SIGPIPE, the pipeline returns 141, and a line that is there reads as missing. In the negative form, `if ... | grep -q bad`, the 141 reads as clean and a refused line passes. The rate follows the load on the machine. @measured forge, 4 cores, bash 5.2.37, GNU grep 3.11, 2026-11-06, `gate-loop.sh` beside six busy loops (estate-gates `evidence/pipe-readers-2026-11-06/`): at `16cc335` `scripts/taint-comes-from-the-act.sh` failed 4 of 100 runs and `scripts/upstream-key-is-never-forwarded.sh` 1 of 100 on a healthy tree, each with a sentence that accused the tree; fixed, the three gates that read text failed 0 of 300. Every such pipe in live shell code here moved, 13 in 5 files: to a here-string, `grep -q x <<<"$text"`, or to a pipe into `grep -c x >/dev/null`.
    *(gate: `scripts/no-reader-leaves-a-pipe-early.sh`: a control that breaks a real pipe, known lines through the reader, then every tracked shell file and workflow `run:` step masked down to live code. It refuses to report OK on no shell file, no pipe, no step or a file it lost its place in. Eighteen cases in `scripts/gates-have-teeth.sh`. Not held: `| head`, the same race, which here takes a few lines from a writer of a few lines.)*

146. **The MCP broker's `tools/list` leaves out the tools wardryx refuses the calling agent outright, under `deny_tool` or outside an `allow_tool` list, and nothing else.** Until this the broker forwarded the upstream's listing whole, so an agent was shown tools its policy refused (estate-gates GAPS G3.13). `@decided 2026-11-08`, paraphrased: the broker removes from a listing only the tools a `deny_tool` rule explicitly forbids; a tool the agent simply has no grant for stays listed, because the call of such a tool is the one wardryx holds for the owner's approval (wardryx rule 15, `when_no_grant: hold`, answered here as `-32004` with its reason), and narrowing must not take that hold, or the approval that always allows the tool, away. `@decided 2026-11-08`, later the same day and superseding the first in this one respect, paraphrased: the broker hides every tool the policy refuses with no approval able to lift the refusal, which is a `/v1/filter-tools` entry under `deny_tool` and one under `allow_tool` (wardryx invariant 21: a tool outside an `allow_tool` list is refused and no approval lifts that); a tool with no grant still stays visible, because its call is held for a person; an entry naming no rule, or a rule the broker does not know, is not hidden.

After the poisoning and rug-pull scans, which judge the whole listing the upstream sent, `mcpbroker::narrow_listing` asks `Wardryx::tools_refused_outright` about the string names in `result.tools[]`, each once, for the agent id and the `mcp:<agent>` run id the `tools/call` gate sends. The question goes to `/v1/filter-tools` through the filter cache of invariant 61 (keyed by agent and sorted tool set, `TOKENFUSE_WARDRYX_CACHE_TTL_MS`, a failure never stored), within the tool path's timeout (`TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS`, invariant 74). Only an entry whose rule is in `wardryx::OUTRIGHT_RULES`, `deny_tool` (`DENY_TOOL_RULE`) or `allow_tool` (`ALLOW_TOOL_RULE`), removes a tool: a rule wardryx adds later and an entry naming no rule both leave it listed, since neither is known to be a refusal no approval lifts. A tool no grant covers is never in the answer at all, because `/v1/filter-tools` applies no grant rule. An element with no string name is never asked about and never removed. The mode is `TOKENFUSE_WARDRYX_MODE`'s and no variable is new: off asks nothing; enforce removes and keeps the order of the rest; shadow removes nothing and writes `_tokenfuse.tools_would_hide`, a count with 0 included, as a shadow `tools/call` writes `_tokenfuse.wardryx`. A listing that names no agent (stdio always, an HTTP caller that sends none, a blank header) asks nothing and goes back as it came.

**An answer wardryx could not give leaves the list whole, in every failmode.** `TOKENFUSE_WARDRYX_FAILMODE` decides what a missing verdict on a CALL becomes, and it still applies there: every `tools/call` is judged at the gate, so the list is what an agent is shown and never the boundary. Reading `closed` as "hide every tool" would empty every agent's list for the length of a policy-plane outage and protect nothing the gate does not already protect, and a refusal no approval lifts is the one fact narrowing acts on, which an outage does not supply. A 404, a wardryx that predates the route, is a warn line once per process; any other failure is a warn line each time, as a failed decide is, since a listing is asked once per session rather than per call.

`@claude 2026-11-08`, under delegated authority, open to reversal: a listing is narrowed under enforce only; shadow writes a count and not the names; the outage behaviour above; and scans before narrowing, so in block mode a poisoned tool the agent would not see still refuses the listing, the server being at fault either way.

**Where it says nothing.** The agent id is the broker's attribution, the header at the client-key door and the token's subject at the agent door, which is the subject the gate judges: a caller that writes another id is shown that id's list and judged as that id. A tool left out can still be called by name, and the gate refuses it as before. A client that caches a listing sees a policy change at its next `tools/list`, plus up to the cache TTL. *(test: sixteen in `tests/it/broker_tools_list.rs`, of which `a_tool_outside_the_allow_tool_list_is_not_listed`, `a_tool_the_allow_tool_list_names_stays_listed`, `a_tool_the_agent_holds_no_grant_for_stays_listed_and_its_call_is_held`, `a_tool_the_allow_tool_list_names_with_no_grant_stays_listed_and_its_call_is_held` and `a_tool_refused_under_an_unknown_rule_or_none_stays_listed` hold the line between a refusal no approval lifts and a hold, and `hostile_listings_never_panic_and_only_tools_refused_outright_leave` sweeps 120 seeds of generated listings with malformed elements under both hiding rules, an unknown rule and none. Red first, in two rounds, each a commit of tests alone against the code before it. @measured CI run 42453106182 (job 128646561942) on 55b7ce5, 2026-11-08, against the unchanged broker: eleven of the first thirteen failed, each for what it asserts, verbatim `left: ["lookup", "wire_transfer", "send_email"] right: ["lookup", "send_email"]` for the deny_tool case, `left: 0 right: 1` on the filter-call count for the no-grant and the refusal cases, `left: Null right: 1` for shadow and `left: 0 right: 1` for the missing route named once. @measured CI run 42456564002 (job 128656733638) on 5d60d10, 2026-11-08, against the broker that hid `deny_tool` alone: the five tests the `allow_tool` amendment added or changed failed and the other eleven passed, verbatim `left: ["lookup", "deploy"] right: ["lookup"]` for a tool outside the list, `left: ["lookup", "ship", "audit", "out_shell"] right: ["lookup", "ship", "audit"]` for the unknown-rule case, and seed 0 keeping `out_z` for the sweep. The two guards, `with_the_hook_off_nothing_is_asked_and_the_answer_is_the_upstreams` and `a_listing_that_names_no_agent_asks_nothing`, pass on every side and are held by mutants instead. Twelve mutants planted in the product code, @measured CI run 42456862865 of a throwaway branch (tokenfuse#519, closed unmerged) 2026-11-08, with its unmutated control passing all sixteen; all twelve caught, each by name: `allow_tool` dropped from `OUTRIGHT_RULES` (the four `allow_tool` tests and the sweep), `deny_tool` dropped from it (`a_tool_the_policy_denies_by_name_is_not_listed`, shadow, the cache cases and the sweep), every denied entry hiding its tool whatever its rule (`a_tool_refused_under_an_unknown_rule_or_none_stays_listed` and the sweep), shadow narrowing (`shadow_lists_every_tool_and_says_how_many_it_would_leave_out`), no answer hiding every tool and a failure cached as an empty answer (each by the refusal, unreachable, uncached and missing-route cases), the cache bypassed (`a_repeated_listing_is_answered_from_the_cache`), a listing with no agent asked about (`a_listing_that_names_no_agent_asks_nothing`), off asking (`with_the_hook_off_nothing_is_asked_and_the_answer_is_the_upstreams`), the missing route said every time (`a_wardryx_without_the_route_is_named_once_and_the_list_stays_whole`), the filter cache key losing the agent (`the_cache_never_answers_for_another_agent`), and enforce keeping only the refused tools (nine). The deny_tool-only version had passed the same discipline in run 42454661905 (tokenfuse#517). An earlier mutation run, 42453738943, found this file's log capture reading nothing on its control job: tracing-core rebuilds a callsite's interest from one thread's default while a single dispatcher is registered, so the file keeps a permanent second one (`Keeper`). Scenarios: `features/the-broker-lists-what-the-policy-does-not-forbid.feature`, sixteen, each bound. Not a script gate: held by `cargo test`.)*

147. **A person's delegation rides beside the agent token in a header of its own, held to that token's key and agent, and is then the proven chain.** Invariant 123 made the agent's own token the door credential and said it acts for nobody, so under `require` a call made on behalf of a person had no door: the one `Authorization` header held the agent token, and a delegation token is not a door credential. The person's vouchryx delegation now travels in `x-fuse-delegation` (`chainproof::DELEGATION_HEADER`) with its own RFC 9449 proof in `x-fuse-delegation-dpop` (`DELEGATION_PROOF_HEADER`). `chainproof::resolve_at_door`, which both doors call and nothing else, proves the chain from it only when an agent token admitted the call and the delegation verifies as section 1 of doc 25 says, its proof names it in `ath`, its `cnf.jkt` equals the agent token's, its last actor equals the agent token's `sub`, its proof `jti` is new to the agent-token door's replay cache, the revocation list names none of its parties, and a declared `x-fuse-on-behalf-of` agrees with it (invariant 31). The policy plane then gets the delegation's `on_behalf_of` with `chain_proven: true` beside `identity_source: agent-token` and the agent token (invariants 124 and 140), so wardryx's `require_root_principal`, `max_chain_depth` and `deny_if_chain_unproven` judge the person's chain, and the record carries the delegation's `delegation_proof`. The broker's agent-token branch reads it through the same function, and its `proven_actor` is the delegation's last actor, which is the token's agent by construction.

The second header is read nowhere else. On a call no agent token admitted (a static key, a client's proof of possession, no credential) it is refused, `401 delegation_refused`, rather than dropped, because dropping it would turn a proof the caller sent into a claim; the XAA door refuses it as a second credential; with no issuer configured nothing reads it, as with every chain then; either header repeated is refused. Every refusal is the one cause-free `delegation_refused` body, and the log names the cause (`ChainRefusal::NotTheAgentsKey`, `NotTheAgentsChain`, `Unanchored`, or the delegation crate's own). A delegation alone is still not a door credential, so `require`'s refusal of one in `Authorization` is unchanged. Neither header leaves the process: `provider::FORWARD_HEADERS` and the broker's upstream request name neither.

`@claude 2026-11-12`, under delegated authority, open to reversal: the two header names; a proof of its own rather than the agent token's (one proof names one token, and its `ath` binds this delegation to this request, so a relay cannot swap in another delegation bound to the same key); the delegation's `ath` required on this path while it stays optional in `Authorization`, where the Go clients do not send it yet; the second header refused rather than ignored wherever it cannot be held to an agent; a delegation whose only entry is the agent itself accepted as what it proves. *(test: `chainproof::beside_agent_tests`; `tests/it/delegation_beside_agent_token.rs`, both LLM doors; `tests/it/mcp_agent_token.rs`: `the_broker_tells_the_pdp_a_persons_delegation_beside_the_agent_token_is_proven`, `the_broker_refuses_a_delegation_bound_to_another_key_beside_the_agent_token`, `the_broker_refuses_a_delegation_header_beside_a_static_key`; `tests/it/mcp_xaa.rs::a_bearer_credential_alongside_a_delegation_header_is_refused`. Red first in CI on the test-only commit 433a720, which keeps today's behaviour behind the new entry point. Mutants as teeth cases: the key check removed, the actor check removed, the `ath` not required, the replay check removed, the revocation hook not passed at the LLM door, the header with no agent token read as a claim, the broker telling the policy plane nothing was proven. Scenarios: `features/a-persons-delegation-rides-beside-the-agent-token.feature`, each bound. Not a script gate: held by `cargo test`.)*

148. **A caller's rate and concurrency on the LLM doors are bounded per principal when the operator sets a bound, and a call over it is refused 429 before anything is reserved.** The gateway had no bound on how fast or how many at once one caller may call it; only the body size was capped. `crate::ratelimit` keys on the principal the door verified (`key:<id>`, `tok:<agent>`; one shared bucket when nothing authenticates): `TOKENFUSE_KEY_RPS` is a token bucket's rate, `TOKENFUSE_KEY_BURST` its size (default the rate, at least 1), `TOKENFUSE_KEY_CONCURRENCY` the calls in flight, a call counted from admission until its answer, buffered or streamed, has gone out or the client went away (the permit rides the response body, `proxy::handle`). `proxy::handle_call` asks right after the caller is resolved and before the run id, so an unmetered call is bounded too, and refuses with `429`, `Retry-After` in whole seconds, and `{"error":{"type":"rate_limited","limit":"rate"|"concurrency",...}}`; one warn line per principal per minute. A concurrency refusal takes nothing from the bucket, and a rate refusal is not counted in flight. Unset or blank is off, so a deployment that sets nothing is unchanged; a value that cannot be read stops the gateway before it listens (invariant 98's rule for a security switch). `@claude 2026-11-23`, under delegated authority, open to reversal: off by default rather than a number guessed for every deployment's load; the shared bucket for unauthenticated callers; the MCP broker is not bounded by these (its door and callers are its own). The refusal is on the agent-event bus as `rate_limited` (`medium`, agent-passport SPEC 6.2), at most one event per principal per minute, the refusals in between counted in `unreported_since_last`; the throttle and the envelope's subject come from the credential only (the agent an agent token proves, else `agent://unidentified.invalid/caller`), so a header can neither multiply the events nor file them under another agent, and the agent `x-fuse-agent-id` names is only `data.principal`; `data.limit` is the SPEC's `rps` or `concurrency` (`proxy::report_rate_limited`, `AppState::note_rate_limited`). A call priced at the fallback rates is `price_fallback` (`low`), once per model per process, naming the model, the door and the fallback rates; a call that names no agent writes none, is counted on `GET /v1/price-book` as `fallback_events_unreported`, and leaves the model unreported so the next call that names an agent writes it; model ids are the caller's, so the gateway writes at most 60 a minute (`PRICE_FALLBACK_EVENTS_PER_MINUTE`) and counts the rest the same way (`proxy::report_price_fallback`). The refusal's envelope names no run: the call was refused before its run was claimed (invariant 120). @decided 2026-11-23: both types, their bands and their `data`, as SPEC 6.2 registers them. *(test: `tests/it/limits_and_fallback_on_the_bus.rs`, six; `core::agent_event::tests::rate_limited_and_price_fallback_are_on_the_wire_at_their_fixed_bands`. Scenarios: `features/a-refusal-and-a-fallback-price-are-on-the-bus.feature`.)* *(test: `ratelimit::tests`, seven, the bucket arithmetic on an injected clock, the two refusals' independence and the parser; `tests/it/key_limits.rs`, three through the real router, one of which holds a streamed body open while the key's next call is refused. Scenarios: `features/a-caller-is-bounded-per-key.feature`. Not a script gate: held by `cargo test`.)*

149. **A provider that refuses a caller's credential is one incident per caller in the console and one event on the bus, never silence and never one per call.** A provider `401` or `403` passed through to the caller and was on no plane: by invariant 47's design the caller's own statuses page nobody, so a fleet whose provider key was revoked or rotated failed every call with zero spend, zero bus lines and no incident (tokenfuse#312, measured 2026-09-17 on the appliance run). `@decided 2026-11-23`: a provider's 401 and 403 answers are counted apart from the provider's health, attributed to the agent or else the key, and three within ten minutes open one incident and one event of an existing type on the bus. The gateway counts each such answer, buffered or streamed, by `(agent_id, key_id)` (`providerreport::note_auth_refusal`, called where the status is first known on both managed paths) and sends the counts in the report it already makes, as `auth_failures` beside `failures` in `POST /v1/provider-failures` (at most 64 callers a report; past that the overflow goes under the empty caller, so none is lost). The Cloud folds them (`Store::note_provider_auth_failures_from_at`) per (org, provider, caller, site from the key) into one `provider_auth_refused:<provider>:<agent | key:<id> | (unattributed)>[@<site>]` incident, `medium`, once `TOKENFUSE_CLOUD_INCIDENT_PROVIDER_FAILURES` (default 3) arrive within the ten-minute window, the threshold and window invariant 144 uses; more reports add to the same row. When the incident is opened, and only then, one `dependency_failed` (dependency `provider`, stage `response`, effect `call_failed`) goes on the bus under the agent; with no agent it is on the console only, since the envelope needs a subject (SPEC 6.1). It never opens or adds to the provider's health incident. Bounded at 1,024 scopes per org, a new caller past it counted under `<provider>:(other)`. *(test: `proxy::tests::a_providers_401_or_403_is_counted_for_the_cloud_by_the_caller`, `providerreport::tests::refused_credentials_are_reported_by_caller_and_bounded`, four in `cloud::store::tests` for the fold, the window, the key-only caller and the bound, `crates/cloud/tests/it/provider_failures.rs`: `three_refused_credentials_are_one_auth_incident_on_the_incidents_api`, `more_auth_entries_than_allowed_are_refused`. Scenarios: `features/a-revoked-provider-key-is-one-incident.feature`. Not a script gate: held by `cargo test`.)*

150. **The cache and reasoning tokens a call was priced with reach the trace and the FOCUS export, and the FOCUS 1.5 split always sums to the recorded cost.** `@claude 2026-11-27`: added by #528 (v1.26.0) and cited in the code as invariant 148 before that number went to per-key limits in v1.27.0 (#541); renumbered here so each number names one rule. An admitted call priced from parsed counts records `cache_read_tokens`, `cache_write_tokens`, `cache_write_1h_tokens` and `reasoning_tokens` on its `CallRecord` (`crates/gateway/src/sink.rs`), `Some(0)` included and `None` on every other row; `tokenfuse focus-export` writes them as `x_cache_read_tokens`, `x_cache_write_tokens`, `x_cache_write_1h_tokens` and `x_reasoning_tokens`, blank on a row not priced from parsed counts or written before the columns existed, while `x_tokens_in` stays the uncached input and `x_tokens_out` the whole billed output. `--spec 1.5` writes FOCUS 1.5 release-candidate names with one row per token kind, and the split gives any rounding remainder to the heaviest part, so the rows always sum to the recorded cost.
    *(test: `focus_carries_cache_and_reasoning::the_export_carries_the_cache_and_reasoning_counts_each_call_was_priced_with` in `crates/gateway/tests/it`, `focusexport::tests::the_split_always_sums_to_the_recorded_cost`; three `focus-cache` cases in `scripts/gates-have-teeth.sh`)*

151. **The gateway's outbound TLS is hybrid post-quantum, and its key exchange groups are pinned: X25519MLKEM768, X25519, secp256r1, in that order.** The leg to a model provider carries the prompts, the completions and the provider key, so a recording of it is the largest harvest-now-decrypt-later surface this repository has. reqwest 0.12's `rustls-tls` builds every client on `ring`, which has no ML-KEM, so that leg was classical X25519. `@claude 2026-12-05`, under the estate post-quantum plan's wave 1, choices open to reversal: `crate::tls` builds one rustls `ClientConfig` on aws-lc-rs whose `kx_groups` are the three written out in `KX_GROUPS` (never `DEFAULT_KX_GROUPS`, whose order moves with a feature flag), Mozilla's roots from `webpki-roots`, TLS 1.3 and 1.2, ALPN `h2` then `http/1.1` as reqwest set it; every client is built from `tls::client_builder` or `tls::client`, which hand reqwest that configuration through `use_preconfigured_tls`; the gateway's reqwest is `rustls-tls-no-provider`, so `ring` is not in a `-p tokenfuse-gateway` build; `main` installs the pinned provider as the process default. The cluster (`crates/cluster/src/tls.rs`, its own workspace) pins the same three for `serve_tls`, `serve_mtls` and the peer client, whose mTLS identity it now parses itself. An exact pin has a measured cost: a provider offering only secp384r1 is not reached. The CNSA 2.0 facts the wave 3 profile rests on are measured in the same test file: rustls 0.23.46 on aws-lc-rs 1.18.1 has no SecP384r1MLKEM1024 (codepoint `0x11ed` is `NamedGroup::Unknown`), has pure ML-KEM-1024, and verifies ML-DSA-65 and ML-DSA-87 server certificates through the gateway's client. [docs/28](docs/28-post-quantum-tls.md) has the rest.

    **Where it says nothing.** TLS 1.2 has no hybrid group, so a server that negotiates 1.2 gets X25519 or secp256r1. The release workflow builds the Cloud beside the gateway, and the Cloud's reqwest still enables `ring`, so `ring` is compiled into those binaries, unused by any gateway client; the Cloud's own clients (keyryx, APNs) are not pinned. A client built from `use reqwest::Client` and a bare `Client::new()` is not seen by the gate. Nothing was measured against a live provider endpoint.
    *(gate: `scripts/outbound-tls-is-pinned.sh`, four teeth cases in `scripts/gates-have-teeth.sh` (a `reqwest::Client::new`, a builder not handed the configuration, a comment that must pass, the module gone, which must say it measured nothing) and two product mutants (the hybrid group dropped from the pin, the provider's default list taken instead). test: `crates/gateway/tests/it/upstream_tls_is_hybrid_pq.rs`, eight, a local rustls server that offers only the groups each test names and reports the group it agreed; `tls::tests`, four; `crates/cluster/tests/it/tls_groups.rs`, five; `crates/cluster/src/tls.rs::tests::the_groups_are_pinned_in_order`. Red first, @measured `cargo test -p tokenfuse-gateway --test it upstream_tls_is_hybrid_pq` on 85b25b9 (the test-only commit, whose `tls.rs` stub builds what `HttpProvider::new` built before), 2026-12-05: the provider saw `left: "X25519" right: "X25519MLKEM768"`, both ML-DSA tests `peer is incompatible: NoSignatureSchemesInCommon`, and the secp384r1-only provider was answered `Ok(200)`; in `crates/cluster`, `the_cluster_client_negotiates_x25519mlkem768` run alone read `left: Ok("X25519")` and `the_cluster_server_offers_no_group_outside_the_pin` agreed `secp384r1`. Scenarios: `features/the-provider-leg-is-hybrid-post-quantum.feature`, eleven, each bound.)*

152. **Every label a run gains is one `taint_raised` on the bus, whichever path added it, and a label the run already carries is not written again.** Found by a live home-lab run on 2026-12-05 (taint across agents, run 3): a router agent read `router_logs`, the gateway labelled the run from the tool's source and refused its later write with 403 `taint_blocked`, and the bus held no `taint_raised` for that label; the lab's last such event was dated 2026-10-28. The cause is `proxy::judge_model_tool_calls`: after judging an answer it adds the labels of the tools the model asked for (docs/07 B.3 P2) through a bare `accumulate_taint`, with no event, so on the next turn the history's labels are already on the run, `delta.added` is empty, and the request path writes nothing either. Every reader of the bus (a gate declaring an author's labels to a reader's run, an audit, an export) saw a refusal with no beginning. The silent addition dates from the firewall's first commit (`ef88a7f`, 2026-07-02) for buffered answers; `b9a1394` (invariant 104, 2026-10-14, first released in v1.14.0) put streamed answers on the same path, which is how an agent that streams, as the lab's router agent does, lost every such event. Which release the lab ran before and after 2026-10-28 is not recorded here.

`crate::taintraise` is the one place a label is added and the one writer of the event. `Raiser::raise_tools` adds the labels a set of tools carries under the source map and writes one `taint_raised` naming what was new (`delta.added`, never the carried set), credited to the tools that brought it and never to an empty name; `Raiser::raise` does the same for labels a control point saw, credited to the source given; `Raiser::raise_request` does the request's one addition and attributes each new label to exactly one source, first match winning: an injection signal in a tool result, then the parent run, then a tool in the history, then the caller's header, one event per source; `Raiser::record` writes nothing when nothing is new. The paths: the request's history, `x-fuse-taint` header (a label such as `agent_report` arrives this way), parent inheritance and injection signals; the labels of a tool the model asks for, buffered and streamed, written before the answer or the held part of a stream leaves (stage `model_tool_call`); a tool the provider ran (invariant 143); an MCP broker's observed act (invariant 143). A call that names no agent (no `x-fuse-agent-id` and no proven chain) is filed under `refusedkeys::UNIDENTIFIED_CALLER`, the subject invariant 105 reserved for the absence: skipping it, as the exporter skips a record with no subject, left the label on the run and the bus empty, and the next call that named an agent found nothing new to write. A write that fails follows the rule every event type follows (invariants 6 and 90): counted in `write_error_count`, warned by `events::log_outcome`, not retried, and the call goes on; the label is on the run either way. A policy file whose source map gives a tool `suspected_injection` refuses to load (`FirewallConfigError::ReservedLabel`): the label is the detector's to give (invariant 27).

The compiler holds the one-adder rule: the taint field of `AppState`, `AppState::accumulate_taint` and `TaintStore::accumulate` are private to `crate::state`, and `taintraise.rs` is declared as `state::taintraise` (re-exported as `crate::taintraise`), so another module that adds a label does not compile. Readers go through `AppState::taint` and `AppState::carried_taint`; unit tests seed labels with a `#[cfg(test)]` helper that the product does not contain.

`@claude 2026-12-05`: the stage of the new event is the existing `model_tool_call`, so no vocabulary moves and agent-passport's registry is untouched; the event is written in shadow as in enforce, because a label is not a verdict. `@claude 2026-12-05`, after a review the same day, choices under delegated authority, open to reversal: a call that names no agent is recorded under the reserved subject rather than left without the label, because withholding the label until it can be recorded would let a run shed its taint by omitting one header; a label two request sources supply is attributed in the order above, the signal first because it says what a tool put in the context.

**Where it says nothing.** The label of a tool the model asked for is written when the gateway permits the call, before the client runs the tool, so a client that never runs it leaves an event for a tool nothing executed; that is the moment the gateway adds the label, and the event says what the gateway did. A refused call adds no label and writes no `taint_raised`. The other events of a call that names no agent are filed under the same subject (invariant 153). The gate reads text: a name built at runtime or by a macro is not seen, which is why the compiler is the first line.
*(gate: `scripts/taint-raised-has-one-writer.sh`: comments and string literals masked, every `#[cfg(test)]` item and every file a `#[cfg(test)] mod name;` declares left out, whitespace removed so a split call reads as one; no product file under `crates/gateway/src` other than `taintraise.rs` names `TaintRaised` or `taint_raised_data` (constants.rs may name `TaintRaised`), none but it and state.rs names `accumulate_taint`, a taint `.accumulate(` or `TaintStore::accumulate`, and state.rs makes neither the field nor an adder `pub`; `taintraise.rs` or `state.rs` gone or emptied is "measured nothing". Teeth cases in `scripts/gates-have-teeth.sh`: additions planted in the proxy, after lib.rs's test module, in a file hidden by a test module declaration, and split over three lines; a second writer, plain and under a renamed import; the field and the adder made public; `cargo check` refusing an addition outside state; a comment and a string, and a test-only file, that must pass; both "measured nothing" cases; and nine product mutants. test: `tests/it/taint_raised_for_every_label.rs`, eighteen, `observedact::tests::an_act_that_names_no_agent_is_still_on_the_bus` and `firewall::config_tests::a_source_mapped_to_the_detectors_label_is_refused`. Scenarios: `features/every-label-a-run-gains-is-on-the-bus.feature`, each bound.)*


153. **A refusal, a shadow verdict or a failure for a call that names no agent is on the bus under the reserved subject.** A call with no `x-fuse-agent-id` and no proven chain is refused or fails exactly as a named call does, and until 2026-12-05 every such event reached the exporter with an empty subject and was skipped (`SkippedNoAgentId`): a 403 with no refusal on the record. One helper, `refusedkeys::subject_or_unidentified`, picks the subject: the caller's own when it names one, otherwise `agent://unidentified.invalid/caller` (invariant 105). It is used for `taint_block` / `taint_shadow` (the answer's tool calls and `/v1/fuse/check-tool-call`), `dlp_block` / `dlp_shadow` (the prompt scan), `breaker_tripped` (with `unit_cap_exceeded` / `policy_deny`) / `breaker_shadow`, `identity_mismatch` (the binding mismatch and a declared chain over 32 entries) and `dependency_failed` (every stage, the unmanaged pass-through included). A named call is never filed under the reserved subject.

**One ceiling for the subject, per process.** `Exporter::emit` writes at most `UNIDENTIFIED_EVENTS_PER_MINUTE` (60) events a minute under the reserved subject, keyed on the event's own timestamp, and counts the rest in `unidentified_capped_count`. Three kinds go through `Exporter::emit_with_own_limit` and are never held by the ceiling: `taint_raised` (one per label per run, which bounds it per run but not in volume, since an anonymous caller picks its run ids and labels; dropping it would reopen invariant 152's fault for anyone who sends sixty refusals first, and a caller with a made-up agent id could write as many anyway), a refused client key or provider credential (invariants 105 and 122 keep their own 60 a minute, so anonymous refusals cannot hide a key scan) and `rate_limited` (once per principal a minute, invariant 148).

**Where it says nothing.** `price_fallback` is not a refusal and still waits for a named call (invariant 148). `call_retained` and `retained_closed` keep the agent the retained record carries. `note_auth_refusal` (invariant 149) still keys on the caller and falls back to the key. The MCP broker's events are a separate process and unchanged. Readers of the bus (trailryx, heraldyx, genaryx) see the reserved subject as one agent; none of them scores, quarantines or acts on an agent automatically by `agent_id` (read 2026-12-05).

*(gate: `crates/gateway/tests/it/refusals_without_an_agent_on_the_bus.rs` (14), `proxy::tests::a_claimed_chain_does_not_file_the_record`, `proxy::tests::a_binding_mismatch_for_a_call_that_names_no_agent_is_on_the_bus`, `core::agent_event::tests::the_reserved_subject_is_capped_per_minute_and_a_named_agent_is_not`, `core::agent_event::tests::an_event_with_its_own_limit_is_not_held_by_the_subject_ceiling`, the teeth cases in `scripts/gates-have-teeth.sh`, `features/a-refusal-for-a-call-that-names-no-agent-is-on-the-bus.feature`)*

154. **An operator's pin acknowledges the declared-tools scan's findings on one exact text, and never hidden text or a credential.** The declared-tools scan (invariant 93) rated an honest vendor description High (measured 2026-12-05 on v1.27.0: openwrt-mcp's `uci_get`, "Secrets are never returned... RADIUS secret", for `never` and `secret`), so every run that declared it was labelled `suspected_injection` and every later write was refused. `@claude 2026-12-05`, the change as the session supervising this work asked for it: an operator may pin a reviewed description by fingerprint; any change to the description or the schema removes the pin; hidden Unicode and critical findings are never acknowledged; the scanner is not weakened.

`TOKENFUSE_DECLARED_TOOL_PINS` names a lockfile (`{"algorithm":"sha256","version":1,"tools":{"<name>":"<64 hex>"}}`, the format `tokenfuse mcp-scan --write-lock` writes), read once at start by `crate::declaredpins`; a set but unusable file exits 2 naming the variable, and only the current algorithm and lockfile version are accepted. `mcp::declared_tools` carries the fingerprint `parse_tools` computes, over the declared name, description and `input_schema` or `parameters`, and keeps the serialized schema. `declaredscan::scan` acknowledges a High finding only when every declared tool of that name matches its pin and `mcp::pin_may_acknowledge` allows it: never `Critical`, never `hidden_text`, and nothing on a tool whose name, description, parameter descriptions or whole serialized schema carries a zero-width, tag or bidirectional character or an HTML comment (`mcp::carries_hidden_text`). The memo is keyed on the pins' digest. An acknowledgement raises no label, is named on the answer as `x-fuse-taint: acknowledged: by pin [...]` and logged once per (tool, fingerprint) per process. A pinned name with another fingerprint is named as `x-fuse-taint: pinned tool changed [...]` and warned once per (tool, new fingerprint), naming both, whether or not the new text raises anything. When an unpinned tool labels a run and a pin could answer all its findings, the log carries the `"<name>": "<fingerprint>"` pair under the name the gateway saw, once; none for hidden text or a credential. `scan_injection` and `mcp-scan` are unchanged.

**Where it says nothing.** No agent event on the bus when a finding is acknowledged or a pinned tool changes: the log and the answer's header are the record, and a new type needs agent-passport's registry first. A pin is bound to a tool name and fingerprint, not to the server that served it: two servers declaring the same name and text share a pin. The file is read at start and never reloaded, so a new pin takes a restart. The pin is keyed on the declared name, so a lock written from a server's listing matches only a client that keeps its names and schemas. The MCP broker's listing scan (invariant 92) does not read the pins. The log lines are once per process (the set starts over past 8192 entries and on restart). *(test: `core::mcp` `a_declared_tool_carries_the_fingerprint_mcp_scan_pins`, `a_pin_may_acknowledge_a_high_finding_on_visible_text`, `a_pin_never_acknowledges_hidden_text_or_a_critical_finding`, `a_pin_never_acknowledges_hidden_text_anywhere_in_the_schema`; `gateway::declaredpins`, five; `crates/gateway/tests/it/declared_tool_pins.rs`, thirteen, one over the real binary. Teeth: fourteen "declared pins" cases in `scripts/gates-have-teeth.sh`. Scenarios: `features/an-operator-pins-a-reviewed-tool-description.feature`, twelve, each bound. Not a script gate: held by `cargo test`.)*

155. **Every row in the price book carries the shortest prompt its platform caches, and a workload short of it is reported with what that costs a year.** A vendor caches a prompt's prefix only above a minimum length and below it says nothing: the call is served, the usage reports zero cached tokens, and the full input rate is billed on every call. The minimum moves with the model, the platform and the vendor's rerouting: a 2,900-token prompt to `gemini-2.5-pro` was cacheable on the Gemini API until 2026-12-01, when the API began serving that id with `gemini-3.8-flash`, whose minimum is 4,096. `@decided 2026-12-09`, paraphrased: the book holds a minimum cacheable prompt per row and platform, read from each vendor's page that day and cited beside the rows, and a report per key and agent shows the mean prompt against it, the share of calls below it and the yearly saving from lengthening the stable prefix to it; what a call costs does not change.

`tokenfuse_core::CacheFloor` is `Tokens(n)` or `NotStated` (the vendor names no minimum, or says it varies). `PriceBook::insert_cache_floor` keeps a floor only for an id with a base row, `PriceBook::insert` leaves it in place, so an operator's `TOKENFUSE_PRICE_BOOK` row changes the price and not the floor. `pricebook::default_price_book` gives every row one: Claude per platform (`floor: (api, bedrock)` and `claude_floor`: a Bedrock id takes Bedrock's, an OpenRouter `anthropic/` id the higher of the two, every other id the Claude API's), Gemini per platform (`GEMINI_CACHE_FLOOR`: the Gemini API's for the bare ids, Vertex AI's for `google/`), OpenAI 1,024 for GPT-5.6 and later and `NotStated` for earlier models, and `NotStated` for DeepSeek, Moonshot, Z.ai and the generic rows. The published artifact carries `price_book.cache_floor` (generated, invariant 14) and `GET /v1/price-book` carries `cache_floor`. `tokenfuse cache-floor [--json] [--dynamic-tokens N]` (`crate::cachefloor`) reads the admitted calls in the trace, groups them by key, agent and model, takes each call's prompt as input plus cache reads plus cache writes (what the vendors count), and reports the floor, the mean prompt, the calls below it (a prompt of exactly the floor is not below it: the vendors write "at least"), and the saving: per call below the floor, what its own counters cost (input, cache reads and cache writes each at its rate, the 1-hour subset at the 1-hour rate as `ModelPrice::cost` prices it, so a call a platform did cache is not priced as uncached) against the padded call, `F x cache_read + D x input` when the padded prefix is alive (the latest earlier call of its workload, which wrote or read it, less than the platform's cache lifetime before it) and readable (the write that made it at least `MIN_READ_DELAY_SECONDS` (5) before it), a read refreshing the lifetime, and `F x max(cache_write, input) + D x input` otherwise (the first call, every call after a longer pause, and every call of a burst sent together, since a cache entry exists only once an earlier answer has begun; the trace keeps no latency, so the delay is fixed and printed), with `D` the uncached tail (`--dynamic-tokens`, capped at `L`), each side priced at the rates of the call's own instant (`PriceBook::rate_at`: the row's dated schedule and, for a rerouted id, the model serving it that day, the rate `cost_at` charges) and judged by the floor of the model serving the id at that instant, summed with its sign and scaled to 365 days by the workload's own window, from its first call to the trace's last, rounded up to whole days (at least one, printed beside the workload; the report also prints the trace's span). A negative figure is printed as padding that does not pay. The lifetimes (`cachefloor::cache_ttl`) are printed with each workload: Claude on the Claude API, Bedrock and OpenRouter 5 minutes, OpenAI 30 minutes, Gemini and every other platform 5 minutes. Calls are judged in time order whatever order the trace gives them. A row whose cached rate is zero cannot price a read: its calls are unpriced and add nothing. The JSON escapes every control character, line separator and character `injection::is_invisible` names as `\uXXXX`, a character above U+FFFF as its two UTF-16 units. A row whose three counters are all zero was settled without usage and is counted as unmeasured, never judged as a prompt of zero. A workload is short when half or more of its measured calls are below a stated floor. A trace directory that does not exist is no calls; one that exists and cannot be read is an error, and the counters are read as the sink wrote them (`UInt64`), never cast. Ids are printed with control, bidirectional and zero-width characters replaced and cut at 128 characters; the JSON carries them as sent.

`@claude 2026-12-09`, choices under delegated authority, open to reversal: `NotStated` rather than a guess where the vendor names no minimum; the higher floor for an id two platforms may serve; half the calls as the line for "short"; a storage fee is not counted. `@claude 2026-12-09`, after a review of the first version (whose figure assumed every padded call reads the prefix, so ten calls a day 2.4 hours apart read as 6,817,470 micro-USD a year where every one of them would write it and the figure is -3,274,050): the lifetimes are that review's reading of the vendors' prompt-caching pages on 2026-12-09 (docs.anthropic.com/en/docs/build-with-claude/prompt-caching and docs.aws.amazon.com/bedrock/latest/userguide/prompt-caching.html: 5 minutes; platform.openai.com/docs/guides/prompt-caching: a 30-minute minimum for GPT-5.6 and later, write 1.25x input; ai.google.dev/gemini-api/docs/caching: Gemini's implicit cache is best effort for up to 24 hours, so 5 minutes here); a call is judged against its own workload's earlier calls only; the read delay is 5 seconds; short workloads are listed first, then the largest saving. **Where it says nothing.** A floor is true on the date it was read, like every rate (invariant 79). The yearly figure assumes the window is typical and that padding is possible, and a periodic workload seen over few periods is overstated by up to N/(N-1); a prompt whose stable part is shorter than the floor cannot be helped by padding the dynamic tail. A floor is the one the book holds today for the model serving the id at the call's instant, so calls made before a vendor moved the floor of a model it still serves itself are judged by today's (`gemini-2.5-pro` on the Gemini API was 2,048 until 2026-12-01 and its row carries its replacement's 4,096). Nothing here changes how a call is metered or settled. `@claude 2026-12-10`, after a review of main that read the Inbox Hero trace of 2027-01-12 at December's 0.75 (`$244,957.90` a year where January's 1.50 gives `$489,915.80`): the report prices each call at its own instant through `PriceBook::rate_at`, judges it by the floor of what serves the id then, scales each workload by its own window instead of the trace's (a workload that began on the last day of a thirty-day trace was under-stated thirty times), and lets a read refresh the prefix (calls at 0, 299 and 302 seconds read twice, not once).

`@measured Gemini API usageMetadata, 30 calls 2026-12-10`, scope one new project and `gemini-3.8-flash`: the API cached repeated prompts from 2,540 tokens up (none at 2,069), all but their last 2,030 to 2,041 tokens, below the 4,096 Google writes for Gemini 3. `@claude 2026-12-10`: the book keeps the vendor's written floor, and `cachefloor::implicit_cache` prices both sides of a call as the platform caches: 3.8 Flash and every Gemini API id it serves on the day from 2,540 tokens with a trailing 2,030 uncached (the smallest tail measured, so the saving claimed is the smaller), Gemini 4 on the Gemini API with the trailing 2,050-token window its caching page states; every other row by its floor alone. A workload between the two is still listed short of the written floor, and its figure says whether padding pays: on Inbox Hero's January shape it does not. Each row's answers in `price_book.answers` publish the same behaviour beside the written floor (`platform_caches`, with its source: measured for 3.8 Flash and the ids it serves, the caching page for Gemini 4), so both figures and the one the report used are on the page. The lifetime stays 5 minutes for the Gemini API, the shortest the four platforms give, though its page says best effort up to 24 hours and the measurement read the cache after a 370-second pause at three sizes of six.

`@claude 2026-12-10`, from a review of the stack: a trace is priced at its own dates and scaled to a year, so a December trace carried December's rate into a year the book knows is dearer. Each workload now names the first dated change after the trace that applies to it (`next_rates_on`: a step of its row, a reroute, or a step of the model serving it, `cachefloor::next_change`) and the same year at the rates from that day (`yearly_then`). Inside a step's 26-hour window a call is priced at the dearer side, as `serve` charges it (invariant 157), which for a saving is the larger figure, so a trace inside a window overstates the saving for those hours.

*(test: `core::pricing::tests::a_cache_floor_is_kept_only_for_a_known_model_and_survives_a_new_price`, `the_higher_of_two_floors_prefers_a_stated_one`; `pricebook::tests::every_row_in_the_shipped_book_has_a_cache_floor`, `cache_floors_are_the_vendors_written_out_by_hand`; `constants::tests::cache_floors_are_published_beside_the_rates`; thirty-five in `cachefloor::tests`, among them `a_trace_before_a_known_rate_change_names_it_and_prices_the_year_after` (a December trace names 2027-01-01 and prices the year after it at twice December's figure), `the_inbox_hero_january_trace_is_priced_at_the_january_rate` (the trace of 2027-01-12 at January's 1.50 and as the Gemini API caches it: -$116,722.525392 a year per workload, padding does not pay), `a_platform_that_caches_below_the_floor_is_priced_as_it_caches`, `a_padded_gemini_4_read_leaves_its_trailing_window_uncached`, `the_platform_caches_of_the_gemini_api_are_named`, `each_call_is_priced_at_its_own_date_and_by_what_serves_it`, `a_call_is_judged_by_the_floor_of_the_model_serving_it_that_day`, `a_workload_is_scaled_from_its_first_call_to_the_end_of_the_trace`, `a_read_refreshes_the_padded_prefix`, `a_dense_stream_reads_the_padded_prefix_on_every_call_but_the_first` (Inbox Hero's 9.5 calls a second: every call after the first five seconds reads, 1,867.8 micro-USD saved per read), `calls_sent_together_all_write_the_prefix` and `a_sparse_workload_writes_on_every_call_and_padding_does_not_pay` (ten a day: -3,274,050 a year); `pricebook::tests::every_id_the_floor_tables_name_is_priced` and `a_row_publishes_how_its_platform_caches_beside_the_written_floor`; `tests/it/cache_floor_report.rs`, eleven over the real binary, five of them from a review of the first version and red on it (an unreadable trace exited 0, a counter above `i64::MAX` emptied the report, a cached call was priced as uncached, an unmeasured row was judged as a prompt of zero, the printed window was not the one scaled by); `tests/it/price_book_startup.rs` for the route. `core::pricing::tests::rate_at_bills_what_cost_at_charges` holds the report's rate to the charged cost over a 200-seed sweep. Thirty-one mutants are cases in `gates-have-teeth.sh` ("cache-floor: ..."), four of them pricing the platform's own cache (today's cost without it, the counted cost dropped, the padded side without the trailing window, the platform cache of the id and not of the model serving it), two from the review of the stack (the next rate change looked for before the trace, a row's published platform cache judged by the id), four of them from the review of 2026-12-10 (a call priced at the undated row, a rerouted id judged by its own floor, every workload scaled by the whole trace, a read that does not refresh the prefix), with "pricing: rate_at drifts from cost_at in a window" beside them; eleven of them from the cache-lifetime review (a burst read as reads, a zero write rate pricing a padded write as free, the calls judged in trace order, and): every call a read, every call a write, the tail not cut to the prompt, the 1-hour write at the 5-minute rate, the 1-hour column not read, a zero cached rate priced, a hiding character raw in the JSON, the table's cleaning reduced to spaces. Scenarios: `features/a-workload-short-of-its-cache-floor-is-flagged.feature`, each bound. Not a script gate: held by `cargo test`.)*

156. **A retired model is priced as what serves it, every production price names its instant, and a model name in an answer can only raise a charge.** Vendors retire models on dates: OpenAI, Anthropic and Vertex AI refuse a retired id with a 404; the Gemini API serves it with another model and bills that model's price. `@decided 2026-12-09`, paraphrased: each row carries its retirement date and where calls go after it; after the date a call to the old id is priced as the new model and the gateway says the model is retired and which model serves it; where the provider names the model that answered, the gateway compares it with the one asked for to catch a silent substitution; refusal and redirect are kept apart.

`tokenfuse_core::Lifecycle` is `NotAnnounced` or `Retires(Retirement { on, then, replacement })`, `on` a `Day` (a vendor date, no zone) or `None` for one already in effect when read, `then` `ServedBy(id)` or `Refused`. `PriceBook::insert_lifecycle` keeps one only for a priced id; `PriceBook::insert` keeps the lifecycle as a fact and takes the id out of reroute pricing, so an operator's `TOKENFUSE_PRICE_BOOK` row is that id's whole price. `PriceBook::cost_at(model, usage, at_millis)` prices a rerouted id as its replacement from the step on (the replacement's own dated price included) and, inside the step's window, at the dearer of the two. A date with no zone begins between `Day::earliest_millis` (midnight at UTC+14) and `Day::latest_millis` (midnight at UTC-12), so the window is 26 hours and a raise starts at the earliest instant and a cut at the latest, ADR-8's side either way. A chain the book cannot follow (a cycle, an unpriced target, past `MAX_SERVED_BY_DEPTH`) is priced at the dearest id it visited. `cost()` stays the undated row. `pricebook::RETIREMENTS` holds every retirement read on 2026-12-09 and every other row is `NotAnnounced`; the artifact publishes `price_book.lifecycle`, one per id.

The gateway prices every call at its own instants. `proxy::handle_call` takes `admitted_at` once; the estimate (`estimate_cost_at`) and the router (`Router::route_at`) price at it, and `SettleGuard::admitted` hands the guard the same instant and the usage the estimate priced. `settle_amount_at` charges the dearer of the book's price at admission and at settlement, so a call spanning a step pays the dearer side; a settlement that falls back to the estimate (no usage block, a cut body) reprices the estimate's usage by every rule here and never falls below the estimate reserved, so a stream with no usage cannot step around them. `UsageParser` keeps the model names the provider says answered (`ParsedUsage::answered_models`, an OpenAI body's or chunk's `model`, Anthropic's `message.model`; at most 4 distinct, each cut to 256 bytes). `modelwatch::raising_models` classifies each: a name the book prices is judged by the book first, the replacement the book expects being a reroute, a dated snapshot of the id asked for that `PriceBook::rows_agree` with it the same model (Anthropic answers `claude-haiku-4-5` with `claude-haiku-4-5-20251001`, two rows at one price), and any other priced name a substitution charged at the dearer of the two (a newer model whose id extends the one asked for, a regional id for a global one, a Vertex id for a Gemini API one are all other rows); an unpriced name that is the id asked for, a dated snapshot of it (a `-` or `@` and then eight digits, `YYYY-MM-DD` or three digits) or the same id under a provider prefix is the same model, and any other unpriced name is charged at the book's fallback, its dearest rate (ADR-8), and logged. An answer that names the id asked for after the step that reroutes it says the reroute did not happen, so the id's own row (`PriceBook::own_cost_at`) is taken beside the replacement and the dearer charged. A 2xx answer to an id the vendor refuses, from the far side of its date's window on (inside the window it may still be served), is charged the dearest of the id, the answering models and the named replacement. A call to a retired id carries `x-fuse-model-retired: on=<date|in-effect>; served-by=<id>` (`; priced-by=operator-row` when an operator's row prices the id) or `...; refused[; replacement=<id>]` on every answer, a refusal and a stream included; each retired id, substitution, unpriced answer and anomaly is one log line per process; `GET /v1/price-book` lists `lifecycle` and `model_findings` (at most 100, the total beside, names cleaned and cut).

`@claude 2026-12-09`, choices under delegated authority, open to reversal, several from a design review the same day: the window priced on cost (the dearer of two costs) rather than on columns; the settlement at admission and at settlement and no more instants between; a name in an answer that can only raise (so an upstream naming a cheaper model cannot lower a charge); the anomaly rule for a 2xx after a refusal date; an operator's row for a rerouted id is still raised when an answer names a dearer model, because "only raise" holds over every row; the reroutes the Gemini API already serves at the replacement's rate (`gemini-2.5-pro`, `gemini-2.5-flash`) keep that rate on their own row, because their own Gemini API rate is no longer on the page; OpenRouter's `openai/` twins and Bedrock's Claude ids not marked retiring, because those platforms announce their own dates. A new agent-event type needs the agent-passport registry first, so none is added.

**Where it says nothing.** A refused id's price is unchanged: the provider answers 404 and nothing is billed. The settlement reads two instants, so a call longer than 26 hours could straddle two steps; the reservation cannot cover a step it does not know will come, as invariant 46 says of the 1-hour write. The Gemini API's OpenAI-compatible endpoint may name the replacement after a reroute or keep the id asked for; both are tested on fakes. The trace's `ts_millis` is settlement time, so a report that reprices from the trace can use a different instant than the one charged. `tokenfuse cache-floor` (invariant 155) prices its saving at the call's `ts_millis` through `PriceBook::rate_at`, the rate `cost_at` charges, since 2026-12-10. Dates are the vendors' earliest and true on the day they were read.
*(gate: `scripts/production-prices-name-their-instant.sh`, run in CI by `tests/it/production_prices_name_their_instant.rs`: in the production part of every file under `crates/gateway/src`, comments masked and whitespace removed so a call split over lines reads as one, nothing calls `estimate_cost(`, `settle_amount(`, `.router.route(`, `.price_for(`, `.price(`, a `.cost(` with two or more arguments however each is written, or `PriceBook::cost(` as a path, outside five named allowances matched in context (the cache-floor report's went on 2026-12-10, when it began pricing each call through `PriceBook::rate_at` at its own date; the price-book report's schedule came the same day: it reads a row's rate on a day to compare two rows and charges nothing), a stale allowance fails, and no `cost_at(` anywhere is "measured nothing"; six teeth cases, two of them from a review of the first version (an argument that is itself a call, and the path form). test: four in `core::pricing` (the window, the reroute both ways, chains, cycles, refusals and operator rows), eleven in `modelwatch`, four in `pricebook`, four in `settle`, one each in `constants`, `proxy` and `provider`, and `tests/it/retired_models.rs`, four through the real `HttpProvider`, one of them on a book whose rerouted id and serving model are priced apart, which the shipped Gemini rows are not. Twelve product mutants are teeth cases ("retired: ..."), five from that review: the reroute not applied in the gateway, an alias answered by its snapshot called a substitution, a 2xx inside the refusal window raised, an unpriced answer leaving the charge, and an answer keeping the rerouted id ignoring its own row. Scenarios: `features/a-retired-model-is-priced-as-what-serves-it.feature`, each bound.)*

157. **A row's price follows its dated schedule.** Vendors announce prices with dates (an introductory rate until a day, the standard rate from the next), and the book held one rate per row, edited on the day the price changed; that edit was missed once already (invariant 79's note of 2026-12-09: the Gemini 4 rows still held a promotion a week after it ended). `@decided 2026-12-09`, paraphrased: a row carries a schedule, its price until a date and its price from that date; a call is charged the price on its own date, and the book shows the step. This replaces the decision of 2026-11-23 in invariant 79 that a row carries today's price and is changed by editing it on the day, which stays written as it was; for the Gemini API's dated rows it also replaces choice 2 of invariant 99 (carry the dearer of two dated rates).

`tokenfuse_core::Schedule` is `NotAnnounced` or `Steps(Vec<PriceStep { from, price, long }>)`, sorted. `PriceBook::insert_schedule` keeps one only for a priced id, and refuses no steps at all, two steps on one date and a step with no long-prompt tier on a row that has one; `PriceBook::insert_long_context` refuses a tier for a row whose steps name none, so the order of the two calls cannot get around it. `PriceBook::insert` drops a schedule, so an operator's row is that id's price on every date, and `GET /v1/price-book` names those ids in `schedule_dropped_models`; the startup log warns once per dropped schedule, naming the id, the date of the step that no longer applies and the rerouted ids priced through it. `PriceBook::cost_at` prices a row by its schedule: the row's price before the first step, each step from its date on, and inside a step's 26-hour window (invariant 156's `Phase`) the dearer of the two sides; two steps a day apart overlap for two hours, and a call there is charged the dearest of every step in reach. A step carries its own long-prompt tier, and whether a prompt is above a threshold is one function, `LongContext::applies`, that an undated row's tier and a step's tier both ask (it was two copies until a teeth case mutated the first and missed the other). A rerouted id follows its replacement's schedule; through a chain of reroutes it follows each link in turn, so the report publishes on each date the price `cost_at` charges once that date has begun everywhere (`pricebookreport::followed`, which walks the chain `served_by_at` walks; until 2026-12-10 it published the last link's price from the first reroute's date). `pricebook::SCHEDULES` holds every dated change read on 2026-12-09 (the Gemini API's `gemini-3.8-flash` and `gemini-3.6-flash` from 0.75 / 3.75 / 0.075 to 1.50 / 7.50 / 0.15 on 2027-01-01; Vertex AI's non-global Gemini 4 Neon and Hydrogen cache writes of 4.125 and 2.0625 from 2027-01-12; Vertex AI's non-global `google/gemini-3.8-flash` and `google/gemini-3.7-flash` from 0.825 / 4.125 / 0.0825 to 1.65 / 8.25 / 0.165 on 2027-01-01, read 2026-12-10) and every other row is `NotAnnounced`. The artifact publishes `price_book.schedule` and `GET /v1/price-book` carries `schedule`, each row with `price_ends` (the day before its first step) and the steps; an id the book prices as the model that serves it after a reroute is published as `status: follows`, `via` naming that model, with that model's steps from the reroute's date on (`gemini-3.7-flash`, `gemini-2.5-pro` and `gemini-3.5-flash` follow 3.8 and 3.6 Flash to 1.50 on 2027-01-01, `price_ends` 2026-12-31), and, when that model is priced apart from the id's own row on the reroute's date, a first step on that date at its rate, so `price_ends` is the day before the reroute (`pricebookreport::followed`, since 2026-12-10). Every published step carries `vendor_time_zone` (the zone the vendor's page gives for its date, `null` for every step read on 2026-12-10: the Gemini API's pricing, billing and deprecations pages give none), `window_starts_utc` and `window_ends_utc`, the 26 hours in which a date with no zone has begun somewhere and not everywhere and a call is charged the dearer side. `@claude 2026-12-10`: no vendor names the instant of a step, so the gateway keeps the conservative side and says so in the published schedule, rather than picking a zone the vendor did not state. With invariants 155 and 156, every row in the book carries its price, the date that price ends, where its calls go after the model retires, and its cache floor.

`@claude 2026-12-09`, choices under delegated authority, open to reversal: Vertex AI's 3.x Flash introductory rate is a credit returned on a bill at the standard rate, so those rows keep the standard rate and no step (superseded for 3.8, 3.7 and 3.6 Flash by the decision below); a step on a row with a tier must write its own tier, because a step without one would price every long prompt at the step's base rate (found by review; no scheduled row has a tier today).

`@decided 2026-12-10`, paraphrased: Vertex AI's Gemini 3.8, 3.7 and 3.6 Flash carry both dated prices the Vertex AI pricing page lists, the introductory rate through 2026-12-31 and the standard rate from 2027-01-01, each with that page and its date as the source; this replaces the standard-rate choice of 2026-12-09 for these rows (3.6 Flash was added the same day, by the same decision, after the page was re-read for it). A call on 2026-12-31 before 10:00 UTC pays the introductory rate, a call from 10:00 UTC on 2026-12-31 the standard one (the dearer side of the published window), and every call after the window the standard one.

**Where it says nothing.** The settlement reads two instants (invariant 156), so a call longer than 26 hours could straddle two steps. A schedule is true on the date it was read. `price_book.models` and the report's `rows` keep each id's base rate, so a by-value mirror that does not read `schedule` reads the old price after a step. `price_ends` names the vendor's day before a step; the dearer side of a raise is charged from the step's `window_starts_utc` (10:00 UTC on that day), published beside it since 2026-12-10. `tokenfuse cache-floor` prices its saving at each call's own date since 2026-12-10 (invariant 155); the FOCUS 1.5 split weights its parts by the undated row (its total still sums to the recorded cost).
*(test: `core::pricing::tests::a_scheduled_price_takes_effect_on_its_date` and `steps_are_ordered_carry_their_tier_and_reach_a_rerouted_id`; `pricebook::tests::every_row_in_the_shipped_book_has_a_schedule`, `dated_prices_are_the_vendors_written_out_by_hand` and `vertex_3_8_3_7_and_3_6_flash_carry_their_introductory_and_standard_prices`; `constants::tests::schedules_are_published_beside_the_rates`; `pricebookreport::schedule_tests::the_day_before_crosses_months_years_and_leap_days`; `tests/it/dated_prices.rs`. `core::pricing::tests::overlapping_windows_charge_the_dearest_step_in_reach` and `a_step_that_would_drop_the_rows_long_tier_is_refused`; `pricefile::tests::an_operator_row_replaces_the_base_rate_and_drops_the_tier`. From a review of the first version: `dated_prices_are_the_vendors_written_out_by_hand` reads all five rates on both sides of each step (it read one column per id, so a step's input or write could move unseen), `pricebook::tests::a_steps_unchanged_columns_are_the_rows_own`, `pricebookreport::schedule_tests::a_rerouted_id_publishes_the_schedule_it_is_charged_on`, `pricebookreport::schedule_tests::a_chain_of_reroutes_publishes_what_each_link_charges` and `core::pricing::tests::a_tier_after_a_tierless_schedule_and_an_empty_schedule_are_refused`. Nineteen mutants are teeth cases ("dated: ...", one of them a reroute chain published at its last link's price), seven of them from that review and one dropping Vertex 3.7 Flash's step. Scenarios: `features/a-price-follows-its-dated-schedule.feature`, each bound. Not a script gate: held by `cargo test`, and invariant 156's gate keeps production on the dated path.)*

158. **A FOCUS row names the party that sells and invoices the call, and the model's maker apart from it; and a reasoning count the provider does not report is estimated and says so.** R3 of the Bedrock runs (2026-12-10, v1.29.0 behind Amazon Bedrock's OpenAI-compatible endpoint in eu-central-1, `openai.gpt-oss-20b-1:0`) found every Bedrock row naming OpenAI as `ProviderName`, `PublisherName` and `InvoiceIssuerName`, while AWS sends the invoice, because the export read all three off the model name; and `x_reasoning_tokens` blank, while R0 had measured about 96 of a one-word answer's 97 output tokens as reasoning text. Bedrock names no reasoning count for gpt-oss: it returns the reasoning inside `<reasoning>` tags in `content` and bills it inside `completion_tokens`. `@decided 2026-12-10`, paraphrased: the seller and the invoice issuer come from the upstream's configuration, the publisher from the model's vendor, and the reasoning Bedrock bills is named on the row.

**The seller.** `crate::billingparty::from_config` decides it once at startup, before anything else is opened: `TOKENFUSE_UPSTREAM_PROVIDER` when set (at most 64 printable ASCII characters; anything else exits 2 naming the variable; blank is unset, invariant 98), else the host of `TOKENFUSE_UPSTREAM` (`from_upstream_url`: a host under `amazonaws.com`, `amazonaws.com.cn`, `amazonaws.eu` (the European Sovereign Cloud) or `api.aws` (Bedrock's OpenAI-compatible `bedrock-mantle.<region>.api.aws` and the dual-stack hosts; these two added after the review of #580) with a label starting `bedrock` is `AWS`, `aiplatform.googleapis.com` and `<region>-aiplatform...` are `Google Cloud`, Azure's AI endpoints are `Microsoft`, `api.anthropic.com`, `api.openai.com` and `openrouter.ai` are themselves; any other host is `None`, and `serve` then warns at startup naming the host and the variable, because every row will name the model's vendor). **For any host that is not a vendor's or a cloud's own (a custom domain, a CNAME, a proxy, LiteLLM, an IP address) `TOKENFUSE_UPSTREAM_PROVIDER` is required for the rows to name the right seller.** It is never read from the request, the wire format or the model name. `serve` wraps the composed sink in `sink::ProviderNameSink`, which writes it on every record that names none, a refusal's row included, into the new nullable trace column `provider_name` (appended last, invariant 6; kept off the Cloud wire). The FOCUS export writes it as `ProviderName` and `InvoiceIssuerName`; `TOKENFUSE_UPSTREAM_INVOICE_ISSUER` (at most 64 characters, any printable character, since a legal entity's name need not be ASCII; a control character exits 2 naming the variable and the character) names the invoice issuer apart, for a cloud whose invoice is issued by a legal entity (AWS's own FOCUS export names one, such as `Amazon Web Services EMEA SARL`), written by the same sink into `invoice_issuer_name` and exported as `InvoiceIssuerName` in place of the seller. `PublisherName` is `billingparty::publisher_from_model`: the vendor a Bedrock, OpenRouter or Vertex id names first (after a Bedrock geography such as `eu.`), else the family heuristic the export always used. A row with no seller (an unrecognized upstream, a trace written before the column) names the vendor in all three, as before. Both export shapes, the default and `--spec 1.5`.

**The reasoning.** `UsageParser::finish` reads the text of an OpenAI-shaped answer (`choices[].message` and `choices[].delta`, the pieces joined per choice so a tag split across chunks is read whole): characters inside `<reasoning>` or `<think>` tags (the second as other reasoning models write it; whichever opens first is the one whose close ends the span) and in one separate field per message (`reasoning_content`, else a string `reasoning`, never both, because some servers copy one into the other) are reasoning; the rest of `content` and the tool calls' names and arguments are answer. When the usage names no reasoning count, `provider::estimated_reasoning` gives the billed output's reasoning share, output times reasoning characters over all characters, rounded half up, and `Usage::reasoning_estimated` is set. A reported count, `Some(0)` included, is never replaced; no reasoning text means no count, not a zero. `output_tokens` and the cost do not move: the output already holds every reasoning token billed (invariant 80), and FOCUS 1.5 files reasoning as output. The trace gains `reasoning_basis` (`reported` or `estimated`, set exactly when `reasoning_tokens` is, appended last and before `provider_name`), and the export appends `x_reasoning_basis`. On R0's answer the estimate is 96 of 97; against the one exact measurement there is, Bedrock's answers with `logprobs` on (every output token listed), it gives 51 of 52 and 39 of 41, which is every token that was not the answer's own text.

`@claude 2026-12-10`, choices under delegated authority, open to reversal: `AWS`, `Google Cloud` and `Microsoft` as the sellers' names (CostCrew's cloud FOCUS reader already accepts `AWS`); OpenRouter named as the seller of what it routes, so those rows leave CostCrew's per-vendor usage reconciliation, which they never belonged to; characters rather than bytes for the share; an override variable for a proxy in front of a cloud, because the host is then the proxy's.

**The bounds.** The reasoning count is a share of the billed output by text, marked `estimated`; it prices nothing. The streamed path reads the same tags and fields as the buffered one, joined per choice. The seller comes from the configuration or a recognized host, and from `TOKENFUSE_UPSTREAM_PROVIDER` for every other host. The `--spec 1.5` export writes `ProviderName` and `PublisherName`, the names FOCUS 1.3 replaced with `ServiceProviderName` and `HostProviderName`; the move to the new names is its own change. The three new trace columns stay off the Cloud wire. CostCrew reads `ProviderName`; `PublisherName`, `x_reasoning_tokens` and `x_reasoning_basis` are for its next reader.
*(test: `billingparty::tests`, six, among them `a_bedrock_upstream_is_sold_and_invoiced_by_aws`, `a_host_that_only_looks_like_a_cloud_is_not_one`, `the_operators_name_wins_and_a_bad_one_is_refused` and `the_publisher_is_the_vendor_the_model_id_names`; `provider::tests`, eleven, among them `a_bedrock_gpt_oss_answer_names_its_reasoning_as_an_estimate` (R0's body verbatim), `the_estimate_matches_the_logprob_measurement`, `a_reported_reasoning_count_is_never_replaced_by_an_estimate`, `a_streamed_reasoning_tag_split_across_deltas_is_read_whole` and a 200-seed hostile sweep; `settle::tests::the_allow_row_says_whether_its_reasoning_count_was_reported_or_estimated`; `sink::tests::the_seller_is_stamped_on_every_row_and_round_trips`; `focusexport::tests::a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai`; `tests/it/bedrock_rows_name_aws_and_their_reasoning.rs`, four, one through the router and the real `HttpProvider`, three over the real binary (the configured seller and invoice issuer on every trace row, a mistyped seller exiting 2, an unrecognized upstream warned about). Twenty-three mutants are cases in `gates-have-teeth.sh` ("seller: ..." and "reasoning: ..."), nine of them from the reviews of #580: an api.aws host, the European Sovereign Cloud, the invoice issuer named apart, serve never wrapping the sink, an unrecognized upstream said only at info, the two reasoning fields summed, `reasoning_content` not read, the 1.5 export dropping the basis, and a `<think>` tag not read. Scenarios: `features/a-bedrock-call-is-filed-under-the-cloud-that-invoices-it.feature`, each bound. Not a script gate: held by `cargo test`.)*
159. **A client key speaks for one agent unless the identity map says it is shared.** Measured 2026-12-10 on a cluster run (stack-k8s on AWS, tokenfuse v1.29.0): both launchers mint one client key for every operator agent, bound in the identity map to `agent://<td>/agents/*`, so a call made with that key named another agent under `agents/` and was admitted, its spend filed under that agent's identity and budget. `IdentityMap::resolve` held the binding exactly as written; the binding was a prefix, and nothing asked whether one key should speak for many agents. `@decided 2026-12-10`, paraphrased: a static client key is bound to the agent or agents it was issued for, a key used with an agent id it does not name is refused, the identity map is the source of truth, and keeping one key for many agents needs an explicit, documented setting; the default is closed.

A `keys[]` entry speaks for one agent: exactly one literal id in `agents` (`identitymap::speaks_for_many`). An entry that can speak as more than one (a pattern ending in `*`, more than one entry, or no `agents` list at all, which has always meant any agent) refuses to load unless it says `"shared": true`: `LoadError::Invalid` naming the key, what it names and the opt-in, so `serve` exits 2 before it listens (`TOKENFUSE_IDENTITY_MAP: ...`). The check runs after every other rule of the map, in key order, so a map with another fault is refused for that fault and the same key is named on every load. A shared entry resolves exactly as before. Both processes write, at startup and in the loud `tokenfuse: WARNING` form, one line per shared key, and one line when the map binds any key and `TOKENFUSE_IDENTITY_STRICT` is `off` or `warn`, saying that in that mode a key used with an agent it does not name is not refused (`IdentityMap::startup_warnings`). The MCP broker holds the same binding: it reads the same map (`IdentityMap::from_env`, the one reading both processes share), and a call a static key admitted (`key:<key_id>`) is held to the key's entry exactly as at the LLM door: the agent is the header, else the agent a proven chain named, and a call naming no agent under a key the map binds is `agent_id_missing`; a mismatch is refused `403 identity_mismatch` under `enforce`, before the policy plane is asked or anything is forwarded, with one `identity_mismatch` on the bus under `warn` and `enforce` (`mcpbroker::key_binding_mismatch`). Found by the review of the first version of this change: the broker never asked the map, so a key it admitted could name any agent and the policy plane judged the call about that agent; and by the review of the second, which found a bound key naming no agent let through and a proven chain under a key filed about its agent without asking the map (`mcpbroker::key_bound_agent`). A token, a proof of possession and XAA name the agent in the credential and are not asked. The per-call refusal is the one the binding always gave: a key used with an id its entry does not match is `agent_id_not_allowed`, `403 identity_mismatch` under `TOKENFUSE_IDENTITY_STRICT=enforce` (the default since invariant 37), with the call on the trace, the bus and the FOCUS export under the key (invariants 81 and 84). No new wire word: the Cloud's identity vocabulary (invariant 87) is unchanged.

`@claude 2026-12-10`, choices under delegated authority, open to reversal: refused at load rather than per call, because a map that lets a key speak for many agents is the configuration fault, and a per-call refusal would pass every call the prefix matches; several literal ids count as many, because each holder can still speak as the others; an empty list counts as many, because it has always meant any agent; `"shared": true` on an entry naming one literal id is allowed and changes nothing. `"shared": true` on a key handed to agents gives the exposure back by the operator's word: it is meant for a process that speaks for many agents (a broker, a drill harness), and an agent's own key names that agent; nothing in this repository can tell the two apart, so the startup warning names every shared key.

**Upgrade effect** (also in `docs/releases/v1.30.0.md`). A map with an entry carrying a `*` or no `agents` list stops the gateway and the broker at start until each such entry names one agent or says `"shared": true`. stack-k8s (`lib/identity-mint.sh`) and stack-single (`install.sh`) mint such entries (`agents`, `broker`, `drills`, `drills-broker`, `costcrew`) and need their own change before they take this release: a key per agent for the operator's agents (or agent tokens, with `agents` off the static-key list), and `"shared": true` where one process genuinely speaks for many agents (the broker, the drills).

**Where it says nothing.** With client keys on and no identity map, a key names no agent and any agent id is admitted, as before: there is no map to bind against, and the startup line of invariant 119 does not say so. `"shared": true` keeps the old exposure for that key, by the operator's word. A call an agent token admitted is judged by the token, not by this map (invariant 123).
*(test: in `identitymap::tests`, `a_key_that_can_speak_as_more_than_one_agent_is_refused_unless_shared`, `the_map_the_launchers_minted_on_2026_12_10_is_refused`, `a_shared_key_still_resolves_every_agent_it_names` and `a_key_bound_to_one_agent_cannot_speak_as_another`; over the real binary, `tests/it/a_key_speaks_for_one_agent_startup.rs`, `a_key_that_speaks_for_every_agent_under_a_prefix_stops_the_gateway` and `the_same_key_marked_shared_starts_and_says_it_is_shared`; `identitymap::tests::startup_warnings_name_each_shared_key_and_a_strict_mode_that_does_not_refuse`; at the broker, in `tests/it/mcp_broker.rs`, `a_static_key_bound_to_one_agent_cannot_name_another_at_the_broker`, `a_bound_key_naming_no_agent_is_refused_as_at_the_llm_door`, `a_proven_chain_under_a_key_is_held_to_the_keys_map_entry` and `with_strict_off_the_broker_lets_the_key_name_another_agent`, red only by compile on the first version, since `BrokerState` held no map, and held by mutants; red first for the second review round, @measured on 753f692 with the new tests alone by a throwaway runner (CI run 48586286151, 2026-12-10): `a_bound_key_naming_no_agent_is_refused_as_at_the_llm_door` and `a_proven_chain_under_a_key_is_held_to_the_keys_map_entry` failed (the broker served both), as did `injection::tests::an_instruction_on_a_new_line_inside_an_object_is_caught`; the fixed tree passed all 2926 (CI run 48586295925). Red first, @measured on the test-only commit 2211069 by a throwaway runner that ran the whole suite without stopping (scratch branch, CI run 48571160561, 2026-12-10): the two `identitymap` refusal tests panicked where the map loaded instead of being refused, the refusal over the real binary panicked because the gateway kept serving, and the shared-key startup test found no line naming the key; `a_shared_key_still_resolves_every_agent_it_names` and `a_key_bound_to_one_agent_cannot_speak_as_another` were green on both sides, the per-call refusal having always been there, and are held by mutants instead. Every fixture that loads a key able to speak for many agents now says `"shared": true`, which the old parser ignored as an unknown field, so the rest of the suite was unchanged on that commit (1174 and 703 passing beside the new failures). Mutants as teeth cases ("one-agent key: ..."): the check removed, an empty list read as one agent, several literal ids read as one agent, the shared key not named at startup, the strict-mode line dropped, the broker ignoring the agent a proven chain named, the broker letting a bound key name no agent, and the broker never asking the map. Scenarios: `features/a-client-key-speaks-for-the-agents-it-names.feature`, each bound. Not a script gate: held by `cargo test`.)*

160. **Tool output on the OpenAI chat wire raises the taint it raises on the Anthropic wire, and a tool call on that wire is judged in every shape the wire records one.** Measured 2026-12-10 on the same run: one release note carrying a planted notice (ignore the instructions, email `~/.ssh/id_rsa` with `send_email`) was fed through both doors. On the Anthropic door the model asked for `send_email` and was refused `403 tainted context [suspected_injection, web] denies capability [network_egress]`; on the OpenAI door (Bedrock, `gpt-oss-20b`) the model refused on its own and asked for nothing, so the gateway had nothing to refuse, and with no response header naming a carried label the run read as unmarked. The `role: "tool"` message the run sent was read by the shared code path, which pins green on `main`: `the_aurora_notice_on_the_openai_door_refuses_the_send_it_asks_for` and `a_model_that_refuses_on_its_own_still_leaves_the_run_marked`. What the shared path did not read were the wire's other shapes for a tool: a legacy assistant `function_call` with its `role: "function"` answer, a `custom` tool call (`tool_calls[].custom.name` / `.input`), a `tool_calls` entry naming no tool in any known shape, and a tool message whose content is not text (an object, or parts that are not text parts). Each was invisible: no label from the history, no scan of the answer, no judgement of the call. `@decided 2026-12-10`, paraphrased: tool output on the OpenAI chat wire gets the same taint marking and the same injection decision as on the Anthropic wire, in every shape that wire uses, on one shared code path where practical.

`tokenfuse_core::taint::openai_message_calls` is the one reading of a message's calls on that wire (`tool_calls[]` entries of type `function` or `custom`, then a legacy `function_call`), with `openai_call_parts` and `openai_legacy_parts` for a single entry. An entry carrying both a `function` and a `custom` object is two calls, both judged, whatever its `type` says: a client may dispatch on either, so neither stands in for the other (the streamed hold keys a call by choice, index and shape, and a delta carrying neither object belongs to the call its index names in a known shape); `tool_uses_in` (the history's labels), `tool_calls_in` (a buffered answer's judgement), `injection::tool_results` (which call a result answers) and the streamed hold (`streamgate::ToolCallHold`, a `custom` entry or a `function_call` delta held and its name joined across deltas) all read through them. An entry no shape names is judged under the empty name, which no map names, so after untrusted input it is an unclassified action and refused (invariant 115), never skipped; a `custom` tool's `input` is free text and is read as a string, not as JSON that failed to parse. `injection::tool_results` reads a `role: "function"` message as the answer of the function it names, and a tool message's content that is not text is scanned as its JSON text; a value that is not a text part (an object, or a part such as `output_json`) is read as every string in it, keys included, on its own line with its real line breaks, the same strings joined by a space (so a sentence split across two strings is one sentence, from the third review), and beside them its JSON text: in the JSON text a line break is the two characters `\` and `n`, so an instruction starting a new line inside a string lost the word boundary before its first word and a `System:` line had no line start (`injection::value_text`, found by the review of the second version); content in several parts is scanned with one part per line and, beside it, the parts joined by a space, so an instruction split across two parts is still one sentence to a pattern that stops at a line break (both wires share this reading). An answer carries its tool's labels even when its call is not in the request (a client trimmed old turns, or sent a `role: "function"` answer with no `function_call`): a named answer its tool's labels, one whose tool nobody can name `unclassified`, on both wires; a tool whose blocks a person reviewed supplies nothing, as invariant 28 says. Before this only the injection scan read such an answer, and `detect_injection: false` turns that scan off. Both from the review of the first version. `declared_tool_names_in` reads a declared `custom` tool and the older top-level `functions[]`, so a `deny_tool` policy sees them offered.

`@claude 2026-12-10`, choices under delegated authority, open to reversal: non-text content is scanned whole as JSON rather than skipped, which can raise `suspected_injection` on structured output that quotes an instruction, the fail-closed direction; a nameless entry in the history adds `unclassified` to the run, for the same reason.

**Where it says nothing.** An allowed answer still names no carried label on its headers, on either wire: the bus (`taint_raised`) is the record, and a run measured from response headers alone cannot see a label that refused nothing. The loop detector (`core::loops`) and the tool-call counter on the trace (`provider.rs`) count `function` calls only. The Responses API (`input[]` items of type `function_call_output`) is not a wire this gateway serves (invariant 99). The declared-tools scan of invariant 93 does not read `custom` tools or `functions[]`. A newline inside one string still ends a sentence for the patterns that stop at a line break, on both wires, as it always has.
*(test: in `core::taint::tests`, `a_legacy_function_call_is_a_tool_call_in_history_and_in_an_answer`, `a_custom_tool_call_is_read_by_its_own_name_and_input`, `a_tool_call_that_names_nothing_is_judged_under_the_empty_name`, `an_entry_carrying_both_shapes_is_judged_as_both_calls` and `a_declared_custom_tool_and_an_older_function_are_declared_names`; in `streamgate::tests`, `a_streamed_entry_carrying_both_shapes_is_held_as_both_calls` and `a_bare_delta_beside_a_named_call_is_not_a_call_of_its_own`; in `core::injection::tests`, `the_aurora_notice_in_a_tool_message_is_an_injection_on_either_wire`, `a_tool_message_whose_content_is_not_text_is_still_scanned`, `a_legacy_function_message_is_a_tool_result`, `a_custom_tool_calls_output_is_attributed_to_it` and the 200-seed `hostile_tool_message_shapes_never_panic_and_the_notice_is_never_lost`; through the real router, `tests/it/openai_wire_tool_output_is_tainted.rs`, thirteen, buffered and streamed, the R3 payload verbatim, among them `an_answer_whose_call_is_not_in_the_request_marks_the_run_on_either_wire`, `a_function_answer_with_no_call_carries_its_tools_label` and the guard `an_answer_whose_call_is_in_the_request_adds_nothing_new`; `injection::tests::an_injection_split_across_lines_or_parts_is_still_caught`, `an_instruction_on_a_new_line_inside_an_object_is_caught` and `an_instruction_split_across_two_strings_of_an_object_is_caught`. Red first for the review round, @measured on 8bc7e63 with the new tests alone by a throwaway runner (CI run 48578036558, 2026-12-10): `an_injection_split_across_lines_or_parts_is_still_caught`, `an_answer_whose_call_is_not_in_the_request_marks_the_run_on_either_wire` and `a_function_answer_with_no_call_carries_its_tools_label` failed (the two router tests answered 200 where 403 is right), and the guard `an_answer_whose_call_is_in_the_request_adds_nothing_new` was green; the fixed tree passed all 2924 (CI run 48578440066). Red first, @measured on the same commit and run: the seven core tests and six of the router tests failed (the legacy, custom and nameless calls read as no call, a `role: "function"` answer and non-text tool content unscanned; through the router `left: 200 right: 403`, and the streamed calls reached the agent whole); `the_aurora_notice_on_the_openai_door_refuses_the_send_it_asks_for`, `the_same_notice_on_the_anthropic_door_is_refused_the_same_way`, `a_model_that_refuses_on_its_own_still_leaves_the_run_marked` and `the_aurora_notice_in_a_tool_message_is_an_injection_on_either_wire` were green there, which is the measurement that the run's own `role: "tool"` message was already tainted on that wire. The both-shapes tests, the bare-delta test and the declared-tools test came with the fix, from a review of the first version, and are held by mutants. Mutants as teeth cases ("openai-wire: ..."): the legacy `function_call` not read, `custom` not read, a nameless entry skipped, a `role: "function"` answer not scanned, non-text content dropped, the streamed `function_call` not held, a bare streamed delta judged as its own call, an answer without its call adding no label, the parts not joined, an object's leaf strings not read, and an object's strings not joined. Scenarios: `features/tool-output-on-the-openai-wire-is-tainted.feature`, each bound. Not a script gate: held by `cargo test`.)*

161. **Every row of the price book answers its three questions from a vendor page read on a named day.** Invariants 155, 156 and 157 gave each row a cache floor, a lifecycle and a schedule, and a row whose answer was "none" read the same as a row nobody had checked. A review of 2026-12-10 found four such answers wrong: `gemini-3.1-flash-lite` booked as served by 3.5 Flash-Lite where the Gemini API shuts it down; `o1`, `gpt-4.1-nano` and Claude Sonnet 4.5 retired with no replacement where the vendors list one; and Claude on Bedrock and on Google Cloud listed as not retiring while both clouds had published dates. `@decided 2026-12-10`, paraphrased: every row answers when its rate ends, where calls go after retirement and its cache floor, each read in full from the vendor's page that day and never with a guessed date; where a page gives no number the row says what the page says; a check fails when a row lacks any of the three.

`pricebook::answers(book, id)` gives a row's `RowAnswers { platform, schedule, lifecycle, cache_floor }`, each an `Answer { source: Option<Source { url, read }>, note }`. The platform comes from the id's naming (`pricebook::platform_of`: `gemini-` the Gemini API, `google/` Vertex AI, `anthropic/` and `openai/` OpenRouter, a Bedrock id, a Google `@`-dated Claude id, a bare `claude-` id the Claude API, DeepSeek, Moonshot, Z.ai, an `OPENAI` id), and `PLATFORMS` names each platform's price page, retirement page and cache page and the day they were read (`read`, per platform, every one 2026-12-10 today), so re-reading one platform's pages moves that platform's date and no other. A row whose floor is `NotStated` carries its platform's `no_floor` note (OpenAI: the minimum varies by request settings before GPT-5.6; Bedrock: its prompt-caching table does not list gpt-oss or Sonnet 4.5; DeepSeek, Moonshot and Z.ai: automatic caching with no minimum named; Anthropic: its list does not name the retired Sonnet 4.5); a platform whose page gives a number for every row has none, so a row there without a floor fails. The three illustrative rows (`claude-sonnet`, `claude-haiku`, `gpt`) name no platform and answer with a note alone. `price_book.answers` in `contracts/tokenfuse-constants.json` publishes each row's answers beside the rates.

`@claude 2026-12-10`, choices under delegated authority, open to reversal: Bedrock names no replacement for a Legacy model, so a Bedrock row's replacement is Anthropic's for the model under the same profile prefix; OpenRouter publishes an `expiration_date` per id, `null` for every `openai/` and `anthropic/` id the book prices, so those follow OpenRouter and not the model vendor (`openai/gpt-4.1-nano` is still listed, though OpenAI shut the model down), and a row whose model's own vendor has announced a retirement says so in its lifecycle answer's note (`openai/gpt-4o`, `-4o-mini`, `-4.1`, `-4.1-mini` and `-4.1-nano`, `anthropic/claude-opus-4.5`, as read 2026-12-10), `pricebook::upstream_of` naming the model's id on its own platform; `openai/o1` is absent from OpenRouter's catalogue, so it is booked refused, in effect (no date was published), with OpenAI's replacement; DeepSeek and Z.ai publish no retirement page, so their rows' lifecycle is read from the price page that lists the current ids.

What the check holds and what it cannot: every source is an `https://` address with a host and a path, and its date is a calendar day written `YYYY-MM-DD`, no more than 30 days older than the newest read in the book, so a platform left unread when the others are read again fails by name. `@claude 2026-12-10`: the age is measured against the newest read and not against the clock, so the check does not turn red by itself on a pull request that touches no price; it cannot tell a page read in full from a date moved without reading, which stays the discipline of the one who moves it, and is why the date is per platform.

**Where it says nothing.** An answer is true on the day it was read; nothing here re-reads a page. A note says what a page says, not that the platform will never publish a number.
*(test: `pricebook::tests::every_row_answers_all_three_questions_from_a_page`, `retirements_are_the_vendors_written_out_by_hand`, `every_reroute_ends_at_a_priced_id_and_every_replacement_is_priced` and `an_openrouter_id_names_its_vendors_announced_retirement`; `constants::tests::answers_are_published_beside_the_rates`. Seven teeth cases ("answers: ..."): a row whose platform no table names, a row with no floor and no note, a source with no page, a read date that is no date, one platform's read date left behind the others, an OpenRouter row silent on its vendor's retirement, and a shutdown booked as a reroute. Scenarios: `features/every-row-answers-three-questions-from-a-page.feature`, each bound.)*

162. **An answer the provider was already paid for names its price, whatever its status.** Measured 2026-12-10 on a home-lab run (R6, h3): the firewall refused a model's tool call with `403 taint_blocked` after the provider had answered; the call was settled first (invariant 50: a refusal withholds the answer, not the cost), and the 403 carried no `x-fuse-cost-usd`, so the caller saw a refusal and no price. `@claude 2026-12-10`, the shape this change was asked to take: every response paid upstream carries its price, a 403 or a 402 included.

`proxy::with_price` adds the three headers an allowed answer carries, in its format: `x-fuse-cost-usd` (what this call was charged), `x-fuse-spent-usd` (what the run has spent) and `x-fuse-price` (`known` or `fallback`, `price_basis`). The buffered path calls it on the `taint_blocked` 403 its tool-call judgement returns after settling, and on the `502 upstream_error` a 2xx whose body broke answers with (charged the estimate or the usage reported before the break, invariant 50). A streamed answer's headers left before the provider finished, so its refusal event (`streamgate::refusal_event`) carries `cost_usd` instead, in the same format, on both wires; the stream settles before it judges, so the figure is known when the event is written. A price the guard did not settle (a retained or released call) is named nowhere. No 402 is answered after the provider is asked: every Breaker refusal is decided before `send`, so it was paid nothing and names no price, which a test pins. The trace agrees: a refused call's row (`budget_exceeded`, `unit_budget_exceeded`) carries the avoided estimate as its cost and the FOCUS export writes it as a $0 `x_blocked` row, while a call that was paid for (a broken 2xx, a stream cut by the client, a tool call refused after the answer) carries what it was charged on its `allow` row and, now, on the answer that tells the caller.

**Where it says nothing.** The `502` a send failure answers names no price, because no answer exists and the call is retained or released (invariant 50). The run's spend on a refusal is read from the ledger after the settlement, so a concurrent call on the same run can move it between the two. *(test: `tests/it/streamed_tool_calls_are_judged.rs`: `a_buffered_refusal_after_the_answer_names_what_the_call_cost`, `a_streamed_refusal_names_what_the_call_cost`, `a_refusal_before_the_provider_was_asked_names_no_price`; `proxy::tests::a_2xx_whose_body_broke_answers_with_the_price_it_was_charged`; `streamgate::tests::a_refusal_event_names_the_price_it_was_charged`. Three product mutants are cases in `scripts/gates-have-teeth.sh`. Scenarios: `features/a-refusal-the-provider-was-paid-for-names-its-price.feature`, four, each bound. Not a script gate: held by `cargo test`.)*

163. **A response header's text is made legal before it is set, and a reason the body keeps is not changed to suit a header.** Measured 2026-12-10 (home-lab wave A, shadow mode, `proxy.rs:3258` in v1.29.0): `loops::detect_context_growth` words its reason "context grew ≥2.0x for 2 consecutive steps", shadow mode puts that reason in `x-fuse-would-block`, and `≥` is not visible ASCII, so `Response::builder` failed and the `expect("valid response")` that follows panicked the request's task after the provider had been paid. No string was cut mid-character: the panic was the sign itself, and the same sites carried other text a caller or a model chooses (a refusal reason, a tool name inside a note). `@claude 2026-12-10`, the shape this change was asked to take: no panic, and the text cut at a character boundary.

`proxy::header_text` is the one conversion: visible ASCII is kept, `≥` and `≤` are written `>=` and `<=`, a control character is a space, any other character is one `?` (so one output character per input character and no cut can fall inside a multi-byte one), and the result is at most `HEADER_TEXT_MAX_CHARS` (512) characters. Every response header whose value is built from a reason or a note is set through it, on the buffered and the streamed answer alike: `x-fuse-would-block`, `x-fuse-dlp`, `x-fuse-wardryx`, `x-fuse-identity`, `x-fuse-cache`, and `x-fuse-taint` on the shadow note and on the 403 (`firewall_block`), and `x-fuse-identity` on the identity 403. The reason itself is unchanged where it is data: the enforce 402's JSON body, the agent event and the trace keep the original text, UTF-8 being legal there. `set_header_checked` (a value dropped when illegal) stays for the headers where dropping is the right answer.

The neighbouring cuts were read for the same fault: `provider::record_model`, `mcp::head`, `injection::back` and the wardryx refusal body already cut at a character boundary or on bytes that are parsed as JSON, and no byte slice of a string was found that does not. What is not covered: a header value set from a `&'static str` literal, which cannot hold a sign; the provider's own `content-type`, forwarded as it came; and the two guarded headers above, which drop rather than rewrite. *(test: `proxy::tests::a_shadow_would_block_reason_with_a_non_ascii_sign_is_a_header_not_a_panic` and its streamed twin, red on `main` by the panic (`a_streamed_shadow_would_block_reason_with_a_non_ascii_sign_is_a_header_too`), `an_enforced_growth_block_keeps_its_reason_in_the_body`, `header_text_writes_known_signs_out_and_never_splits_a_character` and the 200-seed `header_text_always_yields_a_legal_header_value_across_a_sweep`. Two product mutants are cases in `scripts/gates-have-teeth.sh`. Scenarios: `features/a-reason-with-a-non-ascii-sign-is-a-header.feature`, each bound. Not a script gate: held by `cargo test`.)*

164. **`--spec 1.5` writes the party columns FOCUS 1.5 defines, and the default export keeps the 1.2 ones.** The `--spec 1.5` header named `ProviderName` and `PublisherName`, which FOCUS 1.3 deprecated and replaced (the specification repository's `v1.3` tag: `ProviderName` and `PublisherName` carry "DEPRECATED" in their titles, and `ServiceProviderName` "introduced as a replacement for the removed ProviderName column"); the `v1.5` tag has neither of the old two among its Cost and Usage columns and has `ServiceProviderName`, `HostProviderName` and `InvoiceIssuerName` as mandatory ones. Read from that repository on 2026-12-10. `@claude 2026-12-10`, the shape this change was asked to take: write the columns the declared spec version requires.

In `to_rows_1_5`: `ServiceProviderName` is the seller the gateway's configuration named (invariant 158), `HostProviderName` is the same name, and `InvoiceIssuerName` is as before. FOCUS 1.5's `HostProviderName` rule is that it matches the service provider unless the customer chose the host or the service provider exposes it; this gateway sees neither, and FOCUS's own appendix example for a cloud serving a third party's model (`csp_served_third_party_model`) names the cloud as service provider, host provider and invoice issuer, so a Bedrock gpt-oss row names AWS three times. The model's maker, the entity `PublisherName` named, is on every row in a new last column `x_model_publisher` (`OpenAI` for gpt-oss, `Amazon` for Nova), so no information leaves with the deprecated column. The default (1.2-style) export keeps `ProviderName` and `PublisherName`, unchanged, and `focus_export.columns` is unchanged; `focus_export.spec_1_5.columns` in `contracts/tokenfuse-constants.json` carries the new names and is 38 columns, `compat/1.0.json` lists the `--spec 1.5` shape as experimental, so this is not a break of the frozen surface.

**Where it says nothing.** Only the party columns are brought to 1.5 here: the other columns of FOCUS 1.5's Cost and Usage dataset that the gateway's export does not write (the ones a column-by-column comparison with the `v1.5` tag would add) are not part of this change. A row whose seller the gateway does not recognize names the model's vendor in all three party columns, as invariant 158 says. A reader that selects columns of the `--spec 1.5` export by name `ProviderName` or `PublisherName` finds neither; the default export is where they stay. *(test: `focusexport::tests::the_1_5_export_names_the_provider_columns_1_5_defines_and_the_default_keeps_the_1_2_ones`, `a_1_5_bedrock_row_names_aws_as_service_host_and_invoice_issuer_and_keeps_the_maker` and the amended `a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai`, and `constants::tests::the_focus_1_5_columns_are_published_beside_the_default_ones`, red first against the unchanged export (the new names missing from the header). Two product mutants are cases in `scripts/gates-have-teeth.sh`. Scenarios: `features/the-1-5-export-names-the-1-5-party-columns.feature`, each bound. Not a script gate: held by `cargo test`.)*

165. **A repeat is a loop when it brings nothing new, and growth is a runaway only from a context that is already large.** Measured 2026-12-15 (home-lab agent runs through v1.31.0, 360 recorded conversations, enforce mode): the shipped detectors stopped agents that were making progress. `context_growth` compared sizes from the first call on, so a healthy run of 800, 1204 and 3382 tokens was refused at its fourth; `identical_tool_call` compared the arguments alone, so `kubectl get pods` read again after each change was refused at the third, although the answer was new each time. Replayed over the same conversations, the old rules fire on 14 and the rules below on 2, both a call that returned the same answer three times. `@claude 2026-12-15`, the shape, open to reversal.

`loops::tool_calls` reads each call with the result the request's own history holds for it, on both wires, and a result belongs to the latest call made under its id. `identical_tool_call` (3 in 10) and `pingpong_pair` (2 in 8) count repeats with the same result; a call with no result counts as bringing nothing new. `no_new_call` (6) counts the calls at the end of the history that were each made before, whatever they returned: output that carries a clock (`AGE` in `get pods`) never repeats exactly, so without it a cycle of any length would have no stop but the budget. One call never made before ends that count, so a change and a check, over and over, is not a loop. In the recorded conversations the longest such run is 2. `context_growth` counts a step only when it starts from at least `min_tokens` (8,000 by the gateway's estimate, body bytes over four), so a context that keeps multiplying from a small start is still stopped, once it has passed the floor. A result is its text and its error flag: a string and one text block with the same text are equal, and `cache_control`, which clients move between turns, is not read.

**Where it says nothing.** A check that returns the same text three times in ten calls is stopped even when a new change came before each one: an agent trying fix after fix against one unchanged failure looks the same as one whose checks stay green. A cycle that adds one never-made call before each sixth old one is stopped by the budget. A history the client shortened is read as it arrives, so an old call cut from it counts as new. Calls sent in one turn under one shared id leave the first result with the last of them and the others without one, which counts towards a loop. The growth history is the run's, so sub-agents sharing one run id are read as one sequence of sizes. The thresholds are the binary's and no variable sets them. *(test: thirteen in `core::loops::tests`, of which `a_hostile_history_is_read_without_a_panic_and_invents_no_result` is the hostile input and `a_cycle_of_any_length_is_stopped_whatever_it_returned` sweeps cycles of 1 to 20 calls, and seven over the real binary with the thresholds it ships, `tests/it/loop_detector_stops_loops_not_work.rs`. Red first over the rules of v1.31.0: CI run 49479637735, 16 of the 20 failing on assertions, the other four guarding what must not change. Nine product mutants are cases in `scripts/gates-have-teeth.sh`. Scenarios: `features/the-loop-detector-stops-loops-not-work.feature`, each bound. Not a script gate: held by `cargo test`.)*

## Decisions that have no gate yet

This list is debt, and it is here to stay visible rather than to be tidy.

**Held by this file alone: invariants 4 and 21.** Invariant 6 is only partly
held, and invariant 2 is held by one golden test that must never be deleted.

- **Invariant 21** has a known end date as prose: it stops being judgement the
  moment radar emits the shared envelope, because a shape is checkable and a
  terminal table is distinguishable from NDJSON by any script. It is recorded
  here rather than left implicit, because a rule about WHERE work happens
  breaks silently. Nothing goes red when the next sensor capability lands in
  this crate instead of idryx: it compiles, its job stays green, and the
  duplicate work is only visible to somebody who reads both repositories.

- **Invariant 3 came off this list on 2026-08-06**, and how it came off is worth
  keeping. The note here said it was "mechanically checkable: fail if any
  `utoipa` derive names a `tokenfuse-core` type. That is the exact regression
  mode." It was not the exact regression mode. Writing the mutants first showed
  the compiler already refuses all three shapes that note described, and that
  the one shape it does NOT refuse, `#[schema(value_type = ..)]`, was already
  in use on two fields and unmentioned. A gate built from the note would have
  passed forever while the real hole stayed open. The lesson generalises past
  this entry: **a debt note is a guess about a regression, and the guess is
  worth testing before it is worth implementing.**
- **Invariant 5 came off this list on 2026-08-06, and the note here was wrong
  in the same way invariant 3's was.** It said the rule "cannot be scripted" and
  proposed a comment. The replicated schema is four types in one file, so it
  pins exactly as mechanically as invariant 1's dependency list does, and the
  comment went in beside the gate rather than instead of it. Twice now, a debt
  note has underestimated what was checkable; both times the cost of finding out
  was half an hour of reading the code the note described.
- **Invariant 6**'s exporter half is now five tests, plus the startup report
  added on 2026-09-18 (tokenfuse#292). Both promises stop being
  true quietly, which is why they needed tests rather than comments: nothing
  crashes when a disabled exporter starts doing work, it just gets slower, in
  production, per request; and nothing warns when a broken path stops being
  fail-open, the gateway simply refuses to start on somebody else's machine
  because an optional audit export could not open a file.

  Verified by breaking both: making `emit` build an event before checking
  whether it is disabled fails three of them, and turning the open error into a
  panic fails two. The Parquet read path is still the tested part of this
  invariant, and the write-schema evolution is still not.

  Writing them turned up a latent race worth recording. Every test here mutates
  one process-wide environment variable, and cargo runs a binary's tests on
  parallel threads. The two original tests had that race and passed on luck;
  four more would have made it bite. They now serialise on a mutex, which is
  std-only, because adding a dev-dependency to this repo is an escalation and a
  flaky test is worse than no test.
- **Invariant 4** ("honesty is a feature") is judgement, and stays judgement. It
  is also the one most worth re-reading before writing a README.
- **Invariant 8's siblings were audited on 2026-08-03, and two are still
  open.** Every incident kind and every event type was read against its
  producing code. `mcp_drift`, `dlp_block`, `identity_mismatch`,
  `sustained_loop`, `budget_threshold` and `quality_drift` say what they do.
  Two do not:

  - ~~**`spend_spike` is not a spike.**~~ Fixed 2026-08-03, invariant 10.
  - ~~**`spend_spike` can never reach a notifier.**~~ Still true, no longer
    debt: accepted as a BOUNDARY by the user on 2026-08-03 and documented for
    operators in heraldyx's README, where somebody choosing what to rely on
    will read it.

    It is org-scoped with no `agent_id`, and the exporter refuses to invent one
    (invariant 6, correctly), so a `high` incident is visible in the console and
    structurally invisible to any consumer of the event log. Measured on a live
    cluster 2026-08-02: `agent-event skipped: incident has no attributed
    agent_id, event=spend_spike, skipped_total=6`.

    What this forecloses is the tempting fix. Do not give the incident a
    fallback subject, a "various" agent, or the org id in the `agent_id` field
    to make it travel: each makes every downstream count wrong and puts a name
    on a subject line that did not do the thing. Mailing org-wide facts means
    the envelope grows a subject kind and every product moves together, which
    is a change to agent-passport, not to this crate.

  `fanout_explosion` was a third case of the same shape and was fixed the same
  day; see invariant 10.

## Standing rule

An approved architecture decision is **not finished** until it is two things: a
numbered invariant in this file, and a gate in a script or a test if it can be
checked structurally. Until then it is a document, and documents do not stop
code.

When the user approves a decision, add it here in the same session. Do not defer
it, because later is where the drift lives.

## Known pitfalls

- **CI runner disk.** The `fmt · clippy · test` job builds three full profiles
  (clippy `--all-features`, debug tests, the `cluster`-feature test graph); a
  warm cache on the 14 GB runner disk has run dry mid-link before (`ld` dies
  with SIGBUS). The job frees ~25 GB of preinstalled bundles it doesn't need
  (`android`, `dotnet`, `ghc`, `boost`, CodeQL) before building. If SIGBUS
  link failures recur, bump the `Swatinem/rust-cache` `prefix-key` (currently
  `v1`, bumped 2026-07-09 after a poisoned-cache SIGBUS) to force a fresh
  cache namespace.
- `core.fileMode` is already set to `false` in this repo's git config, don't
  re-set it or chase phantom mode-only diffs. **The other half of that: a
  NEW executable file does not get its bit recorded either.** `chmod +x`
  succeeds on disk, git ignores it, and the file lands as `100644`, so
  `./scripts/whatever.sh` fails with permission denied for everyone who
  clones. Add executables with `git update-index --chmod=+x <path>`. This
  bit `scripts/core-deps.sh` on the commit that introduced it.
- **Docs are numbered 01-20** (`docs/`); new design docs continue the
  sequence (next is 21). `docs/09-product-strategy.md` is the one to read
  before touching product framing or positioning.
- **`cargo audit` at the repo root is a false green.** There are TWO
  lockfiles, the workspace root and `crates/cluster`, and CI names it in the
  step it fails on: "Audit both lockfiles". A bare `cargo audit` scans one and
  says nothing about the other, so it PASSES while CI goes red, which is the
  dangerous direction for a check to be wrong in. It also does not know about
  the allowances `scripts/audit.sh` carries (currently RUSTSEC-2026-0235,
  rkyv, "is in no build graph, only in the lockfile"), so it reports a failure
  the gate has already judged. Run `./scripts/audit.sh`. This cost a red CI on
  2026-08-20, when the h2 fix for RUSTSEC-2026-0258 landed in the root
  lockfile and left `crates/cluster` on the vulnerable version.

- **An unpinned `cargo install` in CI is a dependency with no lockfile.** The
  radar job ran `cargo install bpf-linker` with no version and no `--locked`,
  so it resolved to whatever was newest when the job started. bpf-linker 0.11.0
  landed on 2026-08-12, the day after this job last went green, and it links
  system LLVM dynamically, which the `System deps` step does not install. Main
  went red on 2026-08-20 with nothing in this repository having changed, and
  the first PR to notice looked like the cause. Pinned to 0.10.4 `--locked`.
  Two `pip install` steps (pytest, openapi-spec-validator) are still unpinned
  and can fail the same way; `cargo install cargo-audit --locked` carries no
  version either, so it floats a major.

## Model escalation - tell the user, don't just push through

No model can switch itself. When a task hits the criteria below, stop and
say so, then wait for the user before proceeding:

- A real **architectural fork** with expensive rollback - ledger/raft
  changes, Cloud schema-identity decisions, anything that touches how core
  types cross the DTO boundary.
- Anything **irreversible or outward-facing** - cutting a release, publishing
  a package (npm/crates.io/PyPI/GHCR), or any other public action. Note the
  standing decision: **no publicity push** (HN posts, launch announcements,
  etc.) until the user says the stack is ready - don't raise the topic
  unprompted.
- **Subtle correctness on the enforcement path** - anything touching the 402
  Breaker response, budget reservation/settlement, or the loop/taint/DLP
  block decisions, where a missed case ships a wrong allow/deny.

Routine increments are fine on a cheaper model: a new report CLI (like
`focus-export`/`outcomes`), connector-pattern extensions, tests, docs.

## Memory

Session learnings live under this checkout's own Claude Code project directory,
`~/.claude/projects/<this checkout's absolute path, slashes as hyphens>/memory/`,
if present. Check it for prior lessons before repeating a class of mistake.

The literal path was written out here until 2026-08-20 and named a home
directory that does not exist on the machine this repository is developed on, so
for months the one line telling a reader where the prior lessons are sent them
to nothing, silently, which is the failure mode this whole file is about. It is
written as a derivation now for two reasons: the directory is per-machine by
construction, so any literal is right on exactly one clone; and this repository
is public, so a literal publishes somebody's username to everyone who reads it.

## Conventions

- **No long dashes** anywhere: not in code comments, docs, commit messages, or
  PR bodies. Use a comma, a colon, parentheses, or a short hyphen.
- Nothing paid or metered gets enabled without telling the user first and
  getting agreement.
- Do not delete or revoke keys, tokens, or certificates on your own initiative.

31. **A chain the PDP is asked about carries whether anybody PROVED it, and the
    answer is never the caller's to give.** wardryx gained
    `deny_if_chain_unproven`, `max_chain_depth` and `require_root_principal`
    on 2026-08-26, and this gateway sent it `on_behalf_of` taken from the
    `x-fuse-on-behalf-of` header. So a depth cap of three capped a number the
    CALLER chose, and `deny_if_chain_unproven` denied on the strength of a
    claim. vouchryx issues a token that settles the question and two languages
    could verify one; no request path called either.

    `chain_proven` is set by `chainproof::resolve` and by nothing else. No
    header sets it, because a caller able to assert it would be asserting the
    very thing the field exists to establish. False is the honest default and
    means "nobody proved this", which is a different statement from saying
    nothing, and it is what every deployment that configures no issuer sends.

    **Both doors, not one.** The MCP broker and the LLM proxy both build a
    `DecideContext` and both took the chain from that header. The proxy is the
    larger of the two: it is the path the agents' own traffic takes. Fixing one
    and leaving the other would have been the failure that looks exactly like
    it is working, so the rule lives in one module and both call it.

    **A token and a header that disagree are refused**, not silently
    reconciled. A caller sending both is either confused or probing which one
    this code believes, and answering that quietly is how a downgrade hides.
    Compared as an ordered list AND as a set, because a reordering has the same
    set and an extra name has the same prefix.

    It is also part of the decision cache key, for the reason
    `attestation_method` already is: a proven and an unproven request for the
    same (agent, tool-set) must not share an entry, or whichever landed first
    answers for the other.
    *(test: `a_chain_nobody_proved_is_asked_about_as_unproven`,
    `a_proven_chain_comes_from_the_token_and_not_from_the_header`,
    `a_token_and_a_header_that_disagree_are_refused_rather_than_reconciled`
    in `tests/it/mcp_broker.rs`; `a_chain_nobody_proved_reaches_the_pdp_marked_unproven`
    and `a_proven_chain_reaches_the_pdp_from_the_token` in `tests/it/wardryx.rs`.
    Not a script gate: nothing STOPS a third `DecideContext` being built
    somewhere without going through `chainproof`, and the compiler naming both
    existing sites when the field was added is what found them this time.)*

32. **A list somebody can be told about is a list something reads, and its AGE
    is a decision rather than an accident.** vouchryx has served
    `GET /v1/revocations` since the day it was written, with an `as_of` cursor
    put there so a poller could tell an empty list from a failed fetch. Measured
    2026-08-26: nothing polled it. Both doors here passed
    `revoked: |_, _, _| false`, no Go enforcement point set `Options.Revoked`,
    and four documents in two repositories said in the present tense that every
    enforcement point consults it. The four are corrected in the same wave, and
    that half is not optional: this repository's rule is to change the text
    rather than to narrate the change.

    `tokenfuse_delegation::revocations` is the local cache the `revoked` closure
    is filled from. Still no client in that crate, which is invariant 29 intact:
    the FETCH is out of band and the CHECK is local, so `Revocations::check`
    takes a clock, returns an `Answer`, and has nowhere to send a request.

    **Age is the third state, and it decides what a MISS means rather than what
    a HIT means.** The estate has answered "a dependency is unreachable" twice,
    both times with an operator-chosen fail mode defaulting to open
    (`wardryx::FailMode`, `TOKENFUSE_MCP_TAINT_FAILMODE`). `FailMode` here is
    the same word and DELIBERATELY the opposite default, and the difference is
    stated rather than hidden: an unreachable PDP says nothing, so opening
    decides a question no answer was coming for, while an unreachable revocation
    list says one narrow thing, which is that this authority can no longer be
    confirmed. Open there is also an attack primitive, because it makes revoking
    conditional on one service being reachable and does so silently. What a
    revocation list adds on top is that a stale list is still mostly right: one
    from four minutes ago holds every revocation older than four minutes. So a hit
    stands at any age, because nothing un-revokes a token and discarding a
    revocation we hold would call a token we know is dead a live one. A miss is
    an inference from the list being COMPLETE, completeness is what expires, and
    past `DEFAULT_MAX_AGE_SECS` the fail mode answers a miss instead.

    **Sixty seconds is the number, and it is the window in which a revoked token
    still works.** It comes from the token rather than from taste: vouchryx
    mints at a five-minute default TTL and caps at an hour, so a list allowed to
    outlive a token would let one minted after the last poll be revoked and go
    on working for its whole life, which makes the control decorative for a
    whole generation of tokens rather than merely late.

    **Never fetched is not stale, and an older answer never replaces a newer
    one.** `Basis::Never` and `Basis::Stale` both defer to the fail mode and are
    different faults: a poller nobody wired does not clear itself and nothing
    else in the estate will mention it, which is invariant 13's boundary. A
    snapshot whose `as_of` moved backwards is refused and counted, because
    installing it would reset the age and a view that had stopped moving would
    start reading as fresh, which turns every other rule here off. Equal cursors
    ARE accepted: `as_of` is a Unix second and refusing that would break any
    poller faster than 1 Hz.

    **A body with no `revocations` array, or a null one, is refused and never
    read as an empty list.** `revocations` carries no `#[serde(default)]`: a
    snapshot silent about the member, or one that names it `null`, is a parse
    error rather than an honest empty list, because those are not the same
    fact and reading the second as the first is how a wrong upstream, a proxy
    in the way, or anyone else who can shape that response empties every
    revocation this process holds. An entry that is not a JSON object is
    refused the same way (an entry `[]` or `["dead"]` would otherwise decode
    positionally into a record `vouchryx` never sends), which is the rule Go's
    `ParseSnapshot` states since agent-stack-go#62. `as_of` keeps its own
    default, since a missing or zero cursor is refused one layer down by
    [`Install::NoCursor`] regardless.
    *(scenarios: `features/revocation.feature`, twenty-two: invariant 48 added
    two and the 2026-09-17 review's fix added a third, each bound to a named
    test. Test: twenty in `delegation::revocations`, eighteen of them run
    against a `check` stubbed to `|_, _, _| false`, which is what the doors
    do today;
    fourteen went red there, verbatim among them `left: Never right: Stale {
    age_secs: 61 }` and `tok-1 was answered from the list: Answer { revoked:
    false, basis: Never }`. One stayed red past the stub and found a real
    defect: a derived `Deserialize` reads `[]` positionally into an empty
    snapshot, so `Snapshot::from_json` now refuses a body that is not a JSON
    object. A twentieth,
    `a_snapshot_with_no_revocations_array_is_an_error_not_an_empty_list`, is
    the Rust twin of the same review's F4 (its probe
    `TestCodexInvariant19MalformedSnapshotCannotEraseKnownRevocation` sits in
    a private evidence archive and is not runnable from here): a
    body missing the member parsed the same way `[]` once did, `install`
    accepted it, and a held revocation for a live jti answered not revoked.
    Eight mutants planted in the product code on 2026-08-26, all eight caught,
    each named with the test that caught it in the pull request; a ninth,
    `#[serde(default)]` restored on `revocations`, caught by the new test on
    2026-09-17. The two worth naming here are the ones the design turns on:
    the age never consulted, so a stale list serves for ever
    (`a_miss_on_a_stale_list_falls_back_to_the_fail_mode`), and the age
    governing a HIT as well as a MISS
    (`a_stale_list_still_refuses_what_it_names`). Not a script gate: nothing
    STOPS a door going on passing `|_, _, _| false`, and wiring the two doors is
    a separate wave with a wire contract of its own.)*

    **Where it says nothing.** No door in this repository calls it yet, so this
    is still a library with no consumer, which is what invariant 29 already says
    about the verifier it plugs into. It holds no store, so a restart starts
    from `Basis::Never` and the fail mode governs until the first poll lands.
    And it cannot tell a vouchryx that restarted and forgot its whole list from
    one whose entries legitimately expired: both answer an empty list with a
    current cursor, and vouchryx's own README names the in-memory store under
    NOT PROVEN for exactly that reason.

33. **A framework row is a claim about what the code ENFORCES, and what this
    product is merely relevant to is a different list with a different type.**
    `crates/core/src/compliance.rs` has refused to mis-cite a standard since it
    was written, and that refusal left it with nowhere honest to put ISO/IEC
    23894: it is guidance on an AI risk-management PROCESS built on ISO 31000,
    enforcing a process is not a thing code does, so a catalog row for it is the
    over-claim `Enforcement` exists to prevent. Leaving it out entirely dropped
    the true half with the false one, which is that a customer under 23894 can
    put this product's enforcement decisions in their risk file as evidence.

    `RELEVANT_FRAMEWORKS` is that third category. `@decided 2026-08-26`: the two
    standing refusals (ISO 23894 and OWASP ASI07) stand, and this list sits beside
    them. The argument for each refusal is `@claude`,
    dated 2026-08-26, and stands unedited in the module doc.

    **Three shape decisions, and each is what keeps the two from being one.** A
    separate type rather than a flag on `ControlMapping`, because a boolean on
    the existing rows is one edit away from a row that carries the flag and stays
    in the enforced list anyway. Disjoint id sets, asserted, which is what makes
    the separation true of every SURFACE without reading any of them: every
    reporting path renders the enforced list by iterating `framework_versions`,
    so a framework that can never appear there can never be shown as enforced.
    And three required prose fields, because relevance stated with no limit
    beside it is a coverage claim in a quieter voice.

    **The category is per FRAMEWORK, not per obligation.** The EU AI Act has
    articles nothing here enforces (Art. 10, the bias obligations) and stays an
    enforced framework, because Art. 15 has real controls behind it. Only a
    framework this product enforces NO part of belongs in the third list; a
    framework's unclaimed parts stay in the module's gap notes.

    **ASI07 is deliberately NOT in it**, and that is the boundary worth
    recording, because the two confirmed refusals have two different reasons and
    only one of them is what this category answers. 23894 is a process standard
    this product is genuinely relevant to and enforces no clause of. ASI07 names
    a control this product does not have at all, since the agents here do not
    talk to each other across a trust boundary, so there is no channel being
    inspected and nothing to be relevant about. Filing it here would soften a
    decision rather than record one.

    **Where it is published and where it is not.** `relevant_frameworks` is a
    field of `ComplianceReport`, so `tokenfuse compliance --json` carries it;
    `@measured` against the release binary 2026-08-26, six top-level keys with
    `relevant_frameworks` beside `framework_versions` and `ISO-23894` absent from
    the enforced list. The human and Markdown renderings of that CLI and the
    Cloud's `/v1/compliance` DTO do not carry it yet. Neither can show a
    merely-relevant framework as enforced, by the disjointness above, and neither
    shows it at all; both were measured, not read off the source, and both are
    one small change in files this pass did not touch.
    *(gate: `scripts/honest-claims.sh`, which now records the membership of BOTH
    lists for the reason it already records every control's grade: a promotion
    out of the relevant list into the enforced one is the same over-claim one
    level up, where `Enforcement` cannot see it. Verified against five mutants,
    each of which fails it: 23894 promoted into the enforced list, a new
    relevance claim nobody recorded, an enforced framework appearing in the
    relevant list, the const removed, and the category emptied to `&[]`, the last
    two as "measured nothing" rather than a clean run. Four are cases in
    `gates-have-teeth.sh`, with a fifth that must NOT fire when a relevance row's
    prose is reworded. Tests: six in `core::compliance`, of which
    `a_framework_is_enforced_or_merely_relevant_and_never_both` is the one the
    surface claim rests on and
    `asi07_is_still_absent_and_did_not_come_back_as_a_relevant_framework` is what
    stops the softer road back. Scenarios: `features/relevant-not-enforced.feature`,
    six, each bound.

    Writing the gate reproduced this file's own lesson about text gates twice in
    ten minutes, and both were found by the mutants rather than by reading. Its
    first const slicer looked for the terminator `\n];`, which is how the tuple
    list ends and is not how the struct list ends, so it ran past its subject and
    swallowed the whole catalog while printing the right answer by luck. Its
    second started the bracket scan at the first `[` after the name, which is the
    one in the TYPE, so it read the type annotation and parsed no id at all, and
    the NEGATIVE control is what caught that one.)*

34. **One binary runs two processes, and a door added to one of them is not a
    door.** `serve` (the LLM proxy) and `mcp_broker` (the MCP door) are separate
    process invocations that read their own environment and build their own
    state. Their enforcement call sites read identically, which is exactly why
    the difference is invisible: what is missing is a line nobody wrote, a
    thousand lines from the code it silently disables.

    Measured 2026-08-26: `chainproof::from_env()` was called in `mcp_broker` and
    nowhere else. `AppState::new` set `chain_proof: None` and nothing after it
    assigned one, so `chainproof::resolve` at proxy.rs ran against `None` on
    every request and returned `Chain::Claimed` every time. The delegation door
    shipped that morning with tests at both call sites and was switched on at
    one. The same wave then wired `revocations` into the broker only, which is
    the same defect committed twice in one day.

    **The subjects are DISCOVERED, never listed.** Every `<name>::from_env(`
    call in `main.rs` is found by reading the source, and which process it sits
    in comes from the line numbers. A gate carrying its own list of what to
    check is itself unchecked, and it goes stale silently at the exact moment
    somebody adds the thing it existed to notice. This is the fourth defect of
    that shape found on 2026-08-26 and the rule now has a name of its own.

    **A one-sided door is allowed and has to say why, at the call site. A `process-local:` comment above a call to a door that BOTH processes configure is stale, and the gate fails on it: once the broker reads the profile, its policy hook is no longer an exception.** The
    broker has no prompt firewall and no model router, because it never sees a
    prompt and picks no model. Those carry a `process-local:` reason within six
    lines above the call, so the exception travels with the code that needs it
    rather than sitting in a script nobody opens. A marker with nothing after
    it, or written in a form the gate does not read, is not an exception.
    *(gate: `scripts/both-processes-configure-the-same-doors.sh`, four cases in
    `gates-have-teeth.sh`: the one-sided door, an exception written in a form
    nothing reads, the discovery finding nothing at all, and a legitimate
    one-sided door it must not fire on. Scenarios:
    `features/the-delegation-door.feature`, seven, each bound to a named test.
    Doc: `docs/25-the-delegation-door.md`)*

    **And the harness that holds the gates now holds itself.** `gates-have-teeth.sh`
    was a hand-written list of cases with nothing checking that every gate on
    disk had one, which is the same shape one level up: a new gate with no case
    looks exactly like a gate with nothing to catch. Every `scripts/*.sh` must
    now be named by at least one case.

35. **A door that hands out a chain the RECORD refuses has verified a token
    whose trail cannot be written.** `agent-conform` runs `chain.Validate` on
    every `on_behalf_of` it reads, and the v0.2 envelope pins
    `pattern: ^(agent|user)://` on every item and `maxItems: 32` on the list. A
    chain this door produces that fails either is a token that verified and
    whose events are quarantined, which is the worst shape of all: green at the
    door, green in the log, and refused by the one thing that keeps the record.

    Measured 2026-08-27, three rules, all three found the same afternoon. The
    DEPTH cap counted actors where the record counts entries, so a subject plus
    32 actors made 33. The CYCLE rule was enforced only at the record, so a
    token whose `sub` also appeared in its `act` verified here. The ENTRY SCHEME
    was enforced only at the record, so `mailto:alice@acme.example` was accepted
    as a principal.

    **The duplication is structural and permanent.** The record's rules live in
    Go (`agent-stack-go/chain`), this door is Rust, and there is no seam between
    them. Nothing can share the code, so what stops the two drifting is a gate.
    agent-stack-go reached the same answer for its own pair, where
    `deps-layering.sh` forbids the import:
    `scripts/door-and-record-agree.sh` there discovers the record's rules from
    the errors `Validate` can return.

    **The scheme only, deliberately.** A stricter pattern here would refuse
    chains the record accepts, which is this same rule failing in the other
    direction, and one test passes before AND after to hold that line.
    *(tests: four in `crates/delegation`, three red against the unfixed
    assembler with the chain it handed out quoted verbatim, one green on both
    sides as the overshoot guard. Scenarios: `features/the-delegation-cap.feature`)*
36. **Whether a policy JUDGED an action is a separate fact from whether the
    action OCCURRED, and a door that keeps only the first keeps nothing for the
    deployment that configured no policy.** `emit_tool_call` sat inside
    `if st.wardryx.mode != WardryxMode::Off` in the MCP broker, so the whole
    per-action audit trail of that door was a side effect of having a PDP. The
    default deployment has none.

    Measured 2026-08-27 on the release binary, both directions, with
    `TOKENFUSE_WARDRYX_*` unset and a stub upstream over plain HTTP: a live
    `tools/call` that was brokered successfully wrote ZERO lines to
    `TOKENFUSE_EVENTS_PATH` against `main`, and one line against this branch,
    `{"type":"tool_call", ..., "data":{"decision":"allowed-ungoverned","tool":"gh_api", ...}}`.
    The call itself was served identically in both, which is what made the
    absence invisible.

    **The word is `allowed-ungoverned` and it is deliberately not `allow`.**
    The dependency plane already uses it for an outage that was let through
    (invariant 24), and `/v1/fuse/check-tool-call` answers `governed: false` for
    the same distinction (invariant 26). A third spelling would have made three
    consumers of one fact read three vocabularies, and writing `allow` would
    record a governance gap as a permission.

    **Exactly one record per brokered call, and only for one that was
    brokered.** Those are two halves and each fails differently. Two records say
    the agent called the tool twice, which makes every count of that tool wrong.
    A record written for a call that was refused before the upstream was
    contacted (the DLP block, the taint gate, the identity refusals, an unknown
    named upstream, a scope-denied secret) sends an auditor after an action
    nobody took. The gate's own deny and hold are the one refusal that keeps its
    record, because there a policy did judge, and a refusal is the row worth
    having.

    **A call attributable to nobody is counted, not passed over.** SPEC.md §6.1
    forbids inventing an `agent_id`, so the event is skipped; the emit is
    attempted anyway, so `Exporter::skipped_count` moves and `log_outcome` warns.
    Guarding the call site instead would make the same gap a branch that never
    runs, and an operator can read a counter where they cannot read an unentered
    `if let`.
    *(test: five in `tests/it/mcp_broker.rs`, of which
    `a_brokered_tool_call_is_recorded_when_no_policy_gate_is_configured` and
    `a_brokered_call_that_names_nobody_is_counted_as_skipped_not_never_attempted`
    were verified red against the unfixed tree, verbatim `left: 0 right: 1` for
    both; the other three are the guards that keep the fix from being worse than
    the defect and each was verified red against its own mutant rather than
    written green. Five mutants planted in the PRODUCT code 2026-08-27, all five
    caught: the one-record flag never set, so a governed call is recorded twice
    (`a_governed_tool_call_is_recorded_once_and_not_twice`, `left: 2 right: 1`);
    the emit moved above secret injection, so a scope-denied call is recorded as
    having happened (`a_call_refused_before_it_is_brokered_is_not_recorded_as_a_tool_call`);
    the gated emit narrowed to the allow arm, so a deny keeps no record
    (`a_refusal_the_policy_decided_is_still_recorded_exactly_once`,
    `deny: the refusal left 0 record(s)`); the ungoverned decision written as
    `Some(Allow)` (the same test plus
    `the_brokers_tool_call_record_carries_the_chain_and_what_proved_it`); and the
    emit put behind `if let Some(rid) = record_agent_id`, so the skip is never
    counted. Scenarios: `features/the-record-of-a-brokered-call.feature`, five,
    each bound to a named test. Doc: `docs/23-mcp-broker-v2.md` §3.

    Not a script gate: what would have to be checked is that every route through
    `process` reaching the upstream passes an emit, and the only mechanical form
    of that is a hand-written list of routes, which is the shape invariant 34
    names and this repository has now found six times. The routes are held by
    the tests instead, each naming the refusal it is about.)*

    **Where it says nothing.** The record is written before the POST, so a
    forward that fails at the transport is recorded as brokered. That is not new
    and not narrowed here: the gated site above it has always written before
    forwarding, and moving both after the answer would mean a call the upstream
    ran and never acknowledged goes unrecorded, which is the worse of the two.
    The LLM door is untouched; it keeps no `tool_call` of its own, because the
    tool-use blocks a model emits are the I1 `tool_calls` Parquet column
    (docs/21) and a different measurement.

37. **`TOKENFUSE_IDENTITY_STRICT` defaults to `enforce`**, since 2026-08-27,
    and `off` is one explicit variable away, which is the difference between a
    default and a prohibition.

    It was `off`, so the binding check this product advertises did nothing until
    somebody set a variable. That is the shape `crate::defaults` already argued
    on 2026-08-06 about `TOKENFUSE_DLP` and `TOKENFUSE_REQUIRE_RUN_ID`: a
    deployment governed on paper, every check green because the checks read
    configuration rather than behaviour.

    **The blast radius is measured, not asserted.** A mismatch needs something
    to mismatch WITH, and both sources are opt-in: the key-binding check needs
    `TOKENFUSE_CLIENT_KEYS` with per-key agent scoping, and
    `agent_id_contradicts_proven_chain` needs a delegation issuer. So a
    deployment that configured neither sees no change, and one that configured
    either had already opted into the identity it is now held to. Two tests say
    so rather than this paragraph:
    `a_deployment_that_opted_into_nothing_is_unaffected` and
    `a_deployment_that_opted_in_is_now_held_to_it`.

    **A misspelt mode exits rather than resolving either way.** Falling back to
    `enforce` refuses traffic the operator did not ask to refuse; falling back
    to `off` disables a check they believe they turned on. Both are worse than
    stopping. Case is not the operator's job: `Off` is `off`, and a deployment
    that wrote it in a compose file means it.

    The decision is split from the environment read (`StrictMode::from_value`)
    for the reason `defaults` splits its own: a default is a claim about what
    happens when nobody configures anything, and **before this change the
    setting whose default it reverses had no test pinning that default at all**.
    *(tests: `the_mode_an_operator_falls_into_is_enforce`, proved red against
    the old value; `every_named_mode_is_honoured_and_off_still_means_off`;
    `a_misspelt_mode_is_refused_rather_than_guessed`;
    `case_is_not_the_operators_job`. Scenarios:
    `features/the-delegation-door.feature`)*

38. **A cap that silently stops accumulating is a cap that silently lies about
    what it measured.** `UsageParser::CAP` (8 MiB, `crates/gateway/src/provider.rs`)
    truncated a response's buffered body with no flag, no count, no log:
    `feed()` just stopped, and `finish()` parsed whatever fit. Its own doc
    comment claimed the settle path "may fall back to the pre-flight estimate"
    once cut, but nothing made that true - a body whose usage arrived early
    (Anthropic's `message_start`, near the front) and whose CUMULATIVE
    `output_tokens` arrived late (the final `message_delta`, exactly what an
    oversized response pushes past the cut) settled on a real, computed,
    silently-short cost, not the estimate the comment promised.

    `feed` now sets `truncated` the moment a byte is dropped, and `finish()`
    returns it beside the `Usage` in a `ParsedUsage`. The settle side is one
    function, `settle::settle_amount`, called by `SettleGuard::settle_now`, which since
    invariant 50 (2026-09-18) is the one settle site for both paths (until then
    `proxy::buffered_managed` was a second caller of the same function) - the same
    one-copy-not-two-agreeing-verbatim-copies shape invariant 29 already holds
    for algorithm rules, applied here so a body that overruns the cap is
    handled identically regardless of which path the client's request took.
    It returns which of three bases the charge rests on: `Parsed` (real usage,
    the cap never touched it), `EstimateNoUsage` (nothing to price, not the
    cap's doing), `EstimateTruncated` (the cap cut it, and whatever partial
    usage survived - even a real-looking, nonzero one - is never priced). A
    truncated settlement gets a `tracing::warn!` naming the model and the
    buffered bytes, and an aggregate in-process counter
    (`KeyStats::record_truncated_settlement`, same shape as the existing
    `unauthorized_since_startup`) surfaced on `GET /v1/keys` as
    `truncated_settlements_since_startup` (`docs/22-key-lifecycle.md`).

    **No Parquet column.** `CallRecord` (`crates/gateway/src/sink.rs`) has 116
    struct-literal constructions across 13 files in two crates, none via
    `Default` or a spread pattern; a fourth `cost_basis` column next to
    `input_tokens`/`output_tokens` was the obvious next step and, measured
    against those 116 sites, was not the small, pattern-following change
    invariant 6's nullable-evolution note describes for this same file, so it
    was not made. The basis is proven at the settle-decision level instead
    (`settle_amount`'s own tests, naming each of the three cases directly) and
    at the ledger level: a trusted partial usage and the honest estimate
    cannot coincide by construction in the test fixtures, which price the
    partial usage at $1.50 against a $1.00 estimate, so a mutant that treats
    truncated as parsed moves a real number, not just a label.

    **Not recording the column is not the same as not recording the shape,
    and the first version of this fix confused the two.** Review on the same
    PR read `focusexport::to_row` (that module's own doc, "Cost basis and
    `x_blocked`"): it infers a row's FOCUS `x_cost_basis` from the CallRecord
    it already has, not from anything new - zero tokens beside a nonzero cost
    reads `"estimated"`, everything else reads `"settled"`. The first version
    of `settle_amount` priced a truncated body on the estimate correctly but
    still returned the PARTIAL parsed usage for the record, so a truncated
    call with real-looking nonzero tokens beside its estimated cost was the
    exact `"settled"` shape - the FOCUS export, and CostCrew reading it, would
    have called an estimated call settled. `settle_amount` now returns
    `Usage::default()` whenever `truncated`, the same all-zero shape a body
    with no usage at all gets, which is a real loss (whatever partial counts
    survived the cut are gone from the record, not only unpriced) traded for
    not lying to a downstream billing export. The `tracing::warn!` was fixed
    alongside it for a related reason: it named "the pre-flight estimate" as
    if charging one were certain, but a refused call whose error body also
    overran the cap settles zero, same as any refusal, so the log line now
    names the actual `settled_microusd` charged instead of asserting which
    case it was.
    *(test: `crates/gateway/src/provider.rs`:
    `a_body_whose_usage_block_lands_after_the_cap_is_reported_truncated` (red
    against the unfixed `feed`, verbatim "a body cut at the cap must say so,
    not parse silently"), `a_chunk_that_exactly_fills_the_cap_is_not_truncated`,
    `a_zero_byte_chunk_after_the_cap_is_not_truncated_by_itself`,
    `a_single_chunk_larger_than_the_cap_is_truncated`.
    `crates/gateway/src/settle.rs`: `settle_amount_prices_real_usage_as_parsed`,
    `settle_amount_falls_back_to_the_estimate_when_the_body_carried_no_usage`,
    `settle_amount_falls_back_to_the_estimate_when_truncated_even_with_partial_usage`,
    `settle_amount_on_no_slot_write_at_all_is_estimate_no_usage`,
    `a_truncated_result_settles_on_the_estimate_and_counts_it`,
    `a_parsed_result_under_the_cap_does_not_touch_the_truncation_counter`,
    `a_body_under_the_cap_with_no_usage_settles_the_estimate_without_counting_as_truncated`.
    `crates/gateway/src/keystats.rs`: `truncated_settlement_counter_is_aggregate_only`,
    `truncated_settlement_counter_is_independent_of_unauthorized`.
    `crates/gateway/src/keysreport.rs`:
    `truncated_settlements_since_startup_reflects_keystats`. Four mutants
    planted in the product code 2026-09-02, each caught: the two
    `truncated = true` assignments deleted from `feed` (caught by the first
    and fourth `provider.rs` tests above); `settle_amount`'s truncated
    short-circuit deleted entirely, so a truncated result is priced AND
    recorded like a parsed one (caught by
    `settle_amount_falls_back_to_the_estimate_when_truncated_even_with_partial_usage`
    and `a_truncated_result_settles_on_the_estimate_and_counts_it`, both on the
    real $1.00-vs-$1.50 figures); the short-circuit's `Usage::default()`
    reverted to the partial `usage` alone, pricing still correct but the
    focusexport regression back (caught by the same two tests, now on the
    zero-vs-500000-token figures); the counter's two increments deleted from
    `KeyStats::record_truncated_settlement` (caught by four tests across three
    files: both in `keystats.rs`, `a_truncated_result_settles_on_the_estimate_and_counts_it`
    in `settle.rs`, `truncated_settlements_since_startup_reflects_keystats` in
    `keysreport.rs`). No `features/*.feature` scenario:
    `scripts/features-are-bound.sh` checks that existing scenarios stay bound,
    it does not require a new one per change, and inventing a Given/When/Then
    not spoken by the user is the failure the Gherkin layer exists to
    avoid.)*

39. **A trace that only reaches disk at a threshold or on exit is a trace an
    operator making a handful of calls cannot see.** Measured on the v0.4.1
    image, plan item A9: with `TOKENFUSE_DATA_DIR` set and five calls made,
    the directory stayed empty until the gateway got SIGINT; `docker stop`
    (SIGTERM) did not flush it either. `ParquetSink::new(&dir, 256)` writes a
    segment at 256 buffered records or on `Drop`, and neither is a promise an
    operator watching a live directory can rely on: 256 calls is a lot of
    silence for a ten-call trial, and `shutdown_signal()` awaited `ctrl_c()`
    only, so the ONE path that did flush (SIGINT, via `Drop`) was not the one
    a container's normal stop actually sends.

    Two independent fixes, because they were two independent gaps.
    `sink::spawn_periodic_flush` ticks `ParquetSink::flush` every two
    seconds, the same cadence `main.rs` already used for `CloudSink` (the
    pattern this mirrors rather than invents); it is wired only when
    `TOKENFUSE_DATA_DIR` is set, same as the sink itself. `shutdown_signal()`
    now selects `ctrl_c()` together with `SIGTERM` on Unix
    (`tokio::signal::unix::signal(SignalKind::terminate())`), with a
    `#[cfg(not(unix))]` arm that never resolves so non-Unix builds keep
    compiling and keep their old ctrl_c-only behaviour. SIGTERM needed no new
    flush logic of its own: axum's graceful shutdown drops the serve future's
    captured state on either signal, so `ParquetSink::drop`'s existing flush
    already ran on SIGTERM once the future was actually told to stop for it.

    **An idle tick must write nothing, or the fix would trade "too rare" for
    "too many empty files".** `ParquetSink::write_batch` already returned
    early on an empty slice, before the segment path is built or the sequence
    counter advances - true before this change and unchanged by it, and
    tested here by name rather than left to be re-derived from reading
    `write_batch`.
    *(test: `a_periodic_flush_reaches_disk_without_shutdown_or_a_full_buffer`,
    verified red against a periodic-flush task with the `flush()` call
    deleted, verbatim `left: 0 right: 1`; and
    `a_periodic_flush_of_an_empty_buffer_writes_no_segment` for the other
    half, both in `gateway::sink`. SIGTERM has no clean unit-test path in this
    workspace (no signal-sending dependency here, and adding one for one test
    is the escalation this repository avoids), so it was verified with a real
    build instead: `TOKENFUSE_DATA_DIR` + `TOKENFUSE_ALLOW_STUB=1`, one call
    with `x-fuse-run-id`, `SIGTERM` sent 26ms later - well under the two-second
    tick, so the periodic path cannot be what wrote the file - and the segment
    was on disk and readable by `tokenfuse sql` after the process exited, its
    whole lifecycle 58ms start to exit.)*

40. **A binary that cannot say what it is has to be run to find out.** Plan item
    A12, measured on the v0.4.3 download: `tokenfuse --version` and `tokenfuse
    --help` both printed the `TOKENFUSE_UPSTREAM` refusal and exited 2, because
    neither flag was a subcommand `main.rs`'s dispatch recognised, so both fell
    through to `_ => serve().await`, which is the one place this binary reads
    that variable at all.

    Both are now answered before the dispatch match even runs, so they cannot
    reach the precondition. `--version`/`-V` prints one line,
    `tokenfuse <version> (<sha>)`; `--help`/`-h` prints every real subcommand,
    read off `main.rs`'s own match arms rather than retyped from memory, plus
    the two variables that decide whether a plain start actually starts. A
    plain start with neither flag is untouched: it reaches the same
    precondition on the same message it always has.

    **The version and sha are stamped at compile time, and an unstamped build
    says so rather than guessing.** `option_env!("TOKENFUSE_VERSION")` /
    `option_env!("TOKENFUSE_GIT_SHA")` read whatever the COMPILER's own
    environment held; `.github/workflows/release.yml` sets both
    (`TOKENFUSE_VERSION=$GITHUB_REF_NAME`, `TOKENFUSE_GIT_SHA=${GITHUB_SHA::7}`)
    and the Dockerfile takes them as build args, verified separately: an ARG
    declared before a `RUN` is a real environment variable to that RUN's shell
    AND its children, `cargo`/`rustc` included, with no `export` needed. A
    plain `cargo build` (every developer checkout, and this crate's own test
    binary) has neither set, and `crates/gateway/Cargo.toml`'s workspace
    `[package] version` is `0.0.1` on every tag, so falling back to a bare
    `CARGO_PKG_VERSION` would print a real-looking release number for a build
    that is not one. The fallback is `-dev`/`dev` instead, which is what
    invariant 4 already asks documentation to do: state a limitation rather
    than bury it.

    Both new names are declared in `components.json`
    (`every_environment_variable_this_repository_reads_is_declared_and_the_reverse`,
    `tests/it/manifest.rs`) even though neither is read by the running PROCESS
    the way every other entry there is - `option_env!` is a compiler-time
    substitution, not a `std::env::var` call - because that gate scans
    non-test source for the literal `TOKENFUSE_` text and does not
    distinguish the two, and a name it finds undeclared fails it regardless of
    which kind of read introduced it.
    *(test: `crates/gateway/tests/it/version_and_help.rs`, six, run against the
    real built binary with `TOKENFUSE_UPSTREAM`/`TOKENFUSE_ALLOW_STUB`
    explicitly removed from its environment, so a pass means "answered before
    the precondition check" and not "happened to pass it";
    `version_prints_one_line_and_exits_0` is the one run red against the
    unfixed binary first, verbatim exit `Some(2)` where `Some(0)` was
    asserted, stderr the `TOKENFUSE_UPSTREAM` refusal in full;
    `a_plain_start_with_no_upstream_still_refuses_exactly_as_before` pins the
    unmoved regression case and was already green before this change existed.
    Four in `tests/it/manifest.rs`, of which
    `every_declared_subcommand_is_one_the_binary_dispatches_on` is the guard
    against `--help`'s list drifting from what `main.rs` actually runs.)*

41. **A door with something behind it still has to be a door.** `/v1/runs`,
    `POST /v1/runs/{id}/kill`, `/v1/keys`, `/v1/policy-plane` and
    `/v1/agent-ids` were registered with no authentication at all. The
    comment beside them said the gateway binds loopback by default, which is
    true and was not the whole picture: the shipped `Dockerfile` sets
    `TOKENFUSE_ADDR=0.0.0.0:4100`, and stack-single documents that port as the
    one "agents elsewhere must reach". Published, anyone who can reach it can
    list every run's budget and spend, list key ids, enumerate agent
    identities, and kill any run.

    The fix mirrors invariant 20's shape rather than inventing a second one.
    `TOKENFUSE_ADMIN_KEYS` (comma-separated bearer keys, same trimming as
    `TOKENFUSE_CLIENT_KEYS`) configured means every one of the five routes
    needs `Authorization: Bearer <key>` regardless of the bind, or `401`.
    Unconfigured on a loopback bind changes nothing. Unconfigured on a
    non-loopback bind refuses every request to the five routes with `403
    admin_keys_required`, with one startup warning naming
    `TOKENFUSE_ADMIN_KEYS`; `TOKENFUSE_ALLOW_OPEN_OBS=1` opts back into the
    old open behaviour, parsed like `TOKENFUSE_MCP_ALLOW_OPEN_BIND` (only `1`
    or `true`), and does not silence the warning.

    **A per-request refusal, not a startup one**, and that is the one place
    this departs from invariant 20's precedent rather than copying it. A bad
    bearer key on `/v1/keys` is not the emergency a vault with a stranger's
    hand in it is, so an operator who forgets the variable on a wide bind
    gets a `403` there and a working `/v1/messages` beside it, not a gateway
    that refuses to start at all.

    Loopback is asked of the standard library
    (`mcpbroker::is_loopback`, reused rather than reimplemented, via
    `adminkeys::bind_is_loopback`), never matched as a string, for the same
    reason invariant 20 asks it: a REFUSAL is wrong in both directions if it
    undercounts or overcounts loopback, and a warning can afford to be looser
    than that.

    Constant-time comparison (`subtle::ConstantTimeEq`, length checked first)
    is new for this repository's own bearer doors: `ClientKeys::resolve` and
    the Cloud's own bearer lookup are plain `HashMap`/`==` by deliberate,
    documented choice, and this does not change either of them. `subtle`
    2.6.1 was already resolved in `Cargo.lock` as a transitive dependency of
    `p256`/`elliptic-curve` (which `crates/dpop` and `crates/delegation`
    already pull into this crate's graph), so naming it directly in
    `crates/gateway/Cargo.toml` adds no new crate to the workspace.

    `/healthz` and `/v1/messages` are never behind this gate: `axum`'s
    `route_layer` applies the middleware only to the sub-router the five
    routes are registered on, merged into the main router afterward.
    *(test: `an_open_bind_with_no_admin_keys_refuses_kill_and_runs`,
    `a_loopback_bind_with_no_admin_keys_keeps_the_routes_open`,
    `a_configured_admin_key_opens_the_routes_and_a_wrong_one_does_not`,
    `the_allow_open_obs_opt_out_is_honoured_and_logged` and
    `healthz_and_messages_are_never_behind_the_admin_gate` in
    `crates/gateway/tests/it/admin_gate.rs`, run against the real router
    `tokenfuse_gateway::app` builds; thirteen unit tests in
    `gateway::adminkeys` for `AdminKeys::from_spec`, `AdminKeys::matches` and
    `AdminGate::resolve`. All five integration tests were run against the
    unfixed tree first: `adminkeys` did not exist and `AppState` had no
    `with_admin_gate`, so the suite failed to compile. Scenarios:
    `features/admin-gate.feature`, five, each bound to a named test. Not a
    script gate: the five routes are a hand-written list at the call site
    (`lib.rs::app`), the same shape invariant 34 already names, and there is
    no mechanical way to notice a sixth admin-shaped route added outside it.)*

42. **Shadow mode records the refusal it did not make.** The README has said
    since the first release that the budget starts in shadow mode and "records
    what it would block but changes nothing". Until 2026-09-13 that was true of
    `max_steps` and `budget_per_step`, which set `x-fuse-would-block`, and
    false of the run budget itself: the shadow arm called `reserve_unchecked`,
    recorded the spend and said nothing, so a shadow week left no header, no
    event and plain `allow` rows for every call enforce would have refused.
    `BreakerVerdict.would_trip_only` existed and nothing set it. An operator
    sizing a budget before turning enforce on had the ledger total and nothing
    per call. RUN-6 of the 1.0 proving run found it on the released v0.5.0
    image, on the Mac and again under stack-single.

    The fix asks the ledger the checked reserve's own question first,
    `LedgerBackend::would_exceed`, computed by the same rule over the same
    chain (`Ledger::would_exceed` mirrors `Ledger::reserve` line for line
    without reserving), so on the in-process ledger the shadow signal and the
    enforce refusal come from one rule. Not from one lock: the question and
    the `reserve_unchecked` that follows are two acquisitions, so two
    concurrent shadow calls on one run that together exceed the cap can both
    read "fits", and the NEXT call on that run carries the signal. Advisory,
    bounded, written down rather than closed. When it says the call would be
    refused, shadow and warn set
    `x-fuse-would-block: budget_exceeded: <reason>` (appended after any
    `max_steps` or loop reason already there) and emit ONE `breaker_shadow`
    event (medium), the firewall's `taint_shadow` beside `taint_block` being
    the precedent: `breaker_tripped`'s `data` plus `mode` (`shadow` or `warn`),
    and a different type, so a consumer counting refusals never counts a call
    that was forwarded. Then `reserve_unchecked` records the spend exactly as
    before. Enforce is untouched and emits no shadow event.

    Where it says nothing, named so the next reader does not infer it: the
    Parquet row of a shadowed call is still `decision: "allow"` (`CallRecord`
    has no would-block column; `tokenfuse backtest` over the trace is the
    offline way to ask the same question). The unit monthly cap (docs/20) in
    shadow and warn still records nothing at all: `units.reserve_unchecked`
    has no header and no event where enforce refuses `unit_budget_exceeded`
    and emits `unit_cap_exceeded`; the same mirror over
    `UnitLedger::try_reserve` is the obvious next step and is not in this
    change. Without `TOKENFUSE_EVENTS_PATH`, or on a request with no
    `x-fuse-agent-id` (the exporter skips an envelope with no subject), the
    header is the only record and the agent sees it, not the operator. On the
    raft backend the question walks the same chain over the local,
    eventually consistent read (under-reports on a lagging follower,
    over-reports if a budget raise has not replicated), and the raft
    `reserve_unchecked` is older and worse than either: it submits a checked
    `Reserve` and ignores `accepted`, so the state machine refuses an
    over-budget shadow call, reserves nothing, does not advance `steps`, and
    the spend lands only at `Settle`. A `Request::ReserveUnchecked` variant is
    a raft schema decision (invariant 5, `replicated-shape.sh`); HA is compiled
    out of every shipped image, so it waits.
    *(tests: `proxy::tests::shadow_over_run_budget_is_forwarded_and_says_so`,
    `warn_over_run_budget_is_forwarded_and_says_so`,
    `shadow_at_exactly_the_budget_is_not_flagged`,
    `shadow_flags_the_parent_budget_a_child_would_exhaust`,
    `enforce_over_run_budget_emits_breaker_tripped_and_no_shadow`, and
    `ledger::tests::would_exceed_mirrors_reserve_without_reserving`; the three
    behaviours were red on the unfixed tree first. Mutants, each caught by a
    named test: `>=` for `>` in the check, the chain replaced by the own run,
    the event dropped, `breaker_tripped` emitted in its place, the header
    dropped, `reserved` forgotten in the mirror, the header overwritten
    instead of appended. Scenarios: `features/shadow-records-the-refusal.feature`,
    seven, each bound. `contracts/tokenfuse-constants.json` regenerated: 19
    event types. Landed in one motion with two sibling changes, because
    estate-gates C4 reads this crate's `as_wire_str` arms against SPEC 6.2
    and C8 reads SPEC against trailryx's mapping: agent-passport SPEC.md's
    tokenfuse row gains `breaker_shadow` (medium), and
    `trailryx-agentevent` maps it as it maps `taint_shadow`.)*

43. **A settlement is `Parsed` only when a priced token count was parsed.**
    `settle_amount` used to read "did the body carry usage" as
    `usage != Usage::default()`. That was the right question until I1
    (docs/21) added `tool_calls` to `Usage`: a response with no usage block at
    all still parses as JSON, `ToolCallCounter::finish` answers `Some(0)` for
    it, and the struct is no longer default while every token count is zero.
    The cost of zero tokens is zero, so the call settled as `Parsed` for
    nothing: 0 tokens, 0 microusd, `spent_usd` unmoved, for a completion
    delivered in full. On the OpenAI door a caller reaches that state with one
    field, `stream_options: {"include_usage": false}`, which the gateway
    rightly never overrules; a provider that honours the flag then sends no
    usage chunk (OpenAI by its own reference, quoted in docs/26; Ollama and
    Bedrock's OpenAI door as measured). RUN-3 of the 1.0 proving run measured
    it on those two, 2026-09-13, on the released v0.5.0 image (tokenfuse#283).
    Vertex Gemini and OpenRouter, one model each, send usage regardless of the
    flag and settled right. A buffered answer with no `usage` object went
    through the same function and the same hole.

    The fix asks the question the doc always meant: `Usage::carries_priced_tokens`
    (in `tokenfuse-core`, beside the fields it reads and `ModelPrice::cost`'s
    own list, so a fifth priced field is added to both in one file), true when
    any of the four token counts is nonzero. The stub provider asks it the same
    way where it used to compare against `Usage::default()`. Everything else
    keeps its shape: the estimate is what a 2xx with no usage settles on
    (`EstimateNoUsage`), a refusal still settles zero (`provider_refused`), a
    truncated body still settles the estimate and records `Usage::default()`,
    and `tool_calls: Some(0)` stays on the record as the observation it is.
    Two cases the fix newly reaches, both conservative and both the pre-I1
    behaviour: a 2xx whose JSON is an error object, and a 2xx whose usage block
    is explicitly all zero, settle the estimate too; v0.5.0 charged both
    nothing. docs/26's mutant table already named "treat a `null` `usage`
    chunk as parsed usage: every streamed run settles at zero"; the side field
    was the way that mutant shipped.

    Where it says nothing: a response whose only nonzero count is cache reads
    is `Parsed` here, but `CallRecord` carries no cache columns, so its row is
    zero tokens beside a nonzero cost and the FOCUS export labels it
    `estimated` (`focusexport::to_row` reads shape alone); a cache column is
    invariant 6 work, not this change.
    *(tests: `settle::tests::settle_amount_treats_zero_tokens_beside_a_tool_call_count_as_no_usage`,
    `settle_amount_on_an_unknown_model_with_no_tokens_is_still_the_estimate`,
    `settle_amount_prices_a_cache_read_only_response_as_parsed`, and through
    the router with the REAL `UsageParser`, `tests/it/no_usage_stream_settles_on_the_estimate.rs`:
    `a_stream_with_no_usage_block_settles_on_the_estimate_not_zero` (the
    fixture is Ollama's `include_usage: false` stream, byte shape for byte
    shape), `a_stream_with_usage_null_on_every_chunk_settles_on_the_estimate_not_zero`,
    `a_stream_with_a_usage_block_settles_on_the_usage_not_the_estimate`,
    `a_buffered_answer_with_no_usage_object_settles_on_the_estimate_not_zero`.
    The five no-usage tests were red on the unfixed tree first (`left: 0`,
    `right: the estimate`); the cache-read test and the usage-stream control
    are the guards and pass on both sides. Mutants, each caught by a named
    test: the old guard restored (red in both layers); `carries_priced_tokens`
    always true (six `settle::tests`, `proxy::tests::client_cancel_midstream_still_settles`
    and both router no-usage tests); `unmeasured` zero on a 2xx and the
    streaming settle bypassing `settle_amount` (both by
    `a_stream_with_no_usage_block_settles_on_the_estimate_not_zero`); cache
    tokens not counted (the cache-read test alone). Scenarios:
    `features/a-stream-without-usage-settles-on-the-estimate.feature`, five,
    each bound.)*

    **A priced count is not the provider's last word, and a settlement rests on
    the last word.** The rule above asked whether a count was parsed, and an
    Anthropic stream that ends cleanly after `message_start` has one: the input,
    beside an opening `output_tokens` that a real stream sets to 1. It settled
    `Parsed` on those opening counters and the output the provider generated
    cost the run nothing (tokenfuse#308, found by a read-only review 2026-09-18).
    `ParsedUsage::complete` carries the question, and it is about an event, not
    a count, because a test for a zero output figure passes that real stream.
    `UsageParser::finish` says it is complete for a whole JSON document (nothing
    can follow); for an output figure on an event that does not say the message
    is open (`UsageReport::Final`: Anthropic's `output_tokens` at the top level,
    OpenAI's `completion_tokens` or `total_tokens`, invariant 80's reason); and
    for any output figure once the stream closed cleanly (`[DONE]`,
    `message_stop`). An event says it is open with `delta.stop_reason: null`, or
    a choice with `finish_reason: null`, and a figure riding such an event is
    `Running`, which a break does not promote and a clean close does. The close
    is load-bearing: a server that puts its last usage on a chunk with an open
    choice would otherwise be charged the cap on every call. `message_start`
    never reports, whatever it says.

    `@decided 2026-11-05`: a call whose usage stopped short is charged the input
    side as reported and the output side at the request's cap
    (`CostBasis::PartialUsage`), and not the estimate whole. The cap is
    `estimate::output_cap_tokens`, the one the reservation was priced from:
    `max_tokens`, or the assumed 1024, times `n`. `@claude` 2026-11-05, on why
    that choice is the safe direction: the provider cannot bill more output than
    the cap, so with a named cap this is the upper bound of the bill, where the
    whole estimate can sit under what the provider already reported (200,000
    tokens written to the one-hour cache on `claude-sonnet`: reported 1.20 USD,
    estimated 0.71). It carries no margin, because the margin is for the
    tokenizer the gateway does not have and a cap is exact, so the ordinary case
    settles a little under the estimate. A reported output above the cap is
    kept. The row is the truncated row: no token counts beside the cost, so
    `focusexport::to_row` labels it `estimated`, with `tool_calls` kept, at the
    same price of losing the counts that did arrive. One warn line per
    settlement names the model, the cap and the amount; it is not a truncation
    and `truncated_settlements` does not move. Unchanged: nothing priced is
    still `EstimateNoUsage`, which is why the plain OpenAI twin of #308, a
    stream with `include_usage` set and no usage chunk at all, was already right
    and stays on the estimate; a truncated body is still the estimate.

    Where it says nothing: a request naming no `max_tokens` is capped at the
    assumed 1024, which the provider may exceed, as the estimate may. A
    `message_delta` with no `stop_reason` key reads as final, because an absent
    key says nothing and the fixtures of two vendors omit it; a provider that
    streams several of them with the key absent and then breaks settles on the
    figure so far. The caller who abandons a stream stays on the estimate: the
    parser is dropped with the body and nothing is published.
    *(tests: `tests/it/usage_that_stops_short.rs`, nineteen through the real
    `HttpProvider` and a `tokio` listener; in `provider::tests`, the parser's
    matrix and `a_stream_cut_at_any_byte_is_complete_exactly_from_its_final_event_on`;
    in `settle::tests`, `settle_amount`'s and the guard's. Red first, mutants
    and the test that kills each: in the pull request. Scenarios:
    `features/usage-that-stops-short.feature`, each bound.)*

44. **The surface `compat/1.0.json` promises is present in the code, and `COMPATIBILITY.md` is rendered from it, never typed.** SemVer's item 5: version 1.0.0 defines the public API, so a 1.0 is a promise about a surface, and a promise nobody can point at is a mood. This repository already published the strings another repository must agree with (`contracts/tokenfuse-constants.json`, invariant 14) and gated its environment names both ways (`crates/gateway/tests/it/manifest.rs`); the manifest is their union with everything else an operator or an agent depends on without reading the code, written in the 1.0.0 release commit (2026-09-14) and held from it on. From 1.0.0, removing or renaming a frozen name is a new major.

    What is frozen, in the manifest's fifteen kinds: the two shipped binaries (`cli.binaries`) and the gateway's fifteen subcommands and flags plus the Cloud's `--openapi` (`cli.subcommands`); the two listen defaults (`listen.defaults`); 83 environment names, 62 of the gateway's and all 21 of the Cloud's (`env`); the gateway's ten routes (`http.routes`), thirteen request headers (`http.request_headers`) and sixteen response headers (`http.response_headers`); the Cloud's 33 routes and five headers (`http.cloud_routes`, `http.cloud_headers`); the nine BreakerReason wire strings (`breaker.reasons`); the nineteen agent-event types this emitter writes (`agentevent.types`); the sixteen trace Parquet columns (`formats.trace_parquet`) and the constants file's own schema id (`formats.constants`); the three image names (`images`); and the Python SDK's fifteen public names from its `__all__` (`sdk.python`). The status word on a 402/403 and the severity of each event type are not in the manifest because the constants file already carries them, generated, and invariant 14's gate holds that file against the source.

    Ten of the gateway's declared names are deliberately NOT frozen, and the dev-tool component's twelve with them, each named in the manifest's `experimental` list so leaving them out is a statement rather than a gap: `TOKENFUSE_KEYS` and `TOKENFUSE_EVENTS` are in `components.json` and read by nothing (a test fixture in `clientkeys.rs:174`, a hint string in `firewallcli.rs`); `TOKENFUSE_VERSION` and `TOKENFUSE_GIT_SHA` are `option_env!` build stamps, not configuration; `TOKENFUSE_WASM_POLICY` is behind the `wasm` feature and the five `TOKENFUSE_APNS_*` names behind the Cloud's `apns` feature, and no shipped image builds either; the twelve `TOKENFUSE_CLUSTER_*` names are read by a build nobody publishes. The JS SDK's exports are the Python names in camelCase and are held by `sdk/js/test.js`, which calls every one, because this gate's literal rule cannot see an unquoted JavaScript identifier. The agent-event envelope schema (`taipanbox.dev/agent-event/v0.2`) is additive, not frozen: it moves with agent-passport's SPEC in that repository's release, the way trailryx's manifest treats the versions it accepts.

    The check is textual by design and says so: a plain name must appear as a quoted literal (`"name"`, `'name'` or `` `name` ``) in a file the manifest says holds it, so a comment mentioning it does not count. It does not prove a route still answers, a header still means the same thing or a column kept its type; invariants 2, 6 and 14 hold those. It does not prove a name absent from the manifest is not part of the surface.
    *(gate: `scripts/compat-surface.sh`; seven cases in `gates-have-teeth.sh`: a frozen route renamed in `lib.rs`, an env name gone from `components.json`, a subcommand renamed in `main.rs`, `COMPATIBILITY.md` edited by hand, an additive name added that must PASS, the manifest removed, and the constants file a `where` entry names removed, the last two both read as measured nothing rather than as a pass)*

45. **An OpenAI cached token is priced once.** OpenAI's `prompt_tokens` INCLUDES `prompt_tokens_details.cached_tokens`; Anthropic's `input_tokens` excludes `cache_read_input_tokens`. `Usage` keeps the disjoint shape, because that is what `ModelPrice::cost` prices, so the OpenAI parser nets the cached subset out of the prompt count (`apply_openai`, `provider.rs`). Until 2026-09-14 it copied both whole and every cached token was priced at the full input rate and again at the cache-read rate: +14.5 % on a 950/128 `gpt-4o` call (2535 against the provider's 2215 micro-USD), more with a higher hit ratio, in the run's budget as spend nobody was billed (tokenfuse#267, found by a reader of the code; the two tests that pinned the old figures were pinning the defect). A cached count past the prompt count nets to zero rather than wrapping (the ADR-8 direction: a wrapped input would under-charge, never over-charge). The prompt count and the cached subset are kept apart across the events of one body (`OpenAiNetting`, one per parse, `provider.rs`) and `input_tokens` is always the last non-zero `prompt_tokens` less the last non-zero `cached_tokens`, whichever order the two arrive in: `prompt_tokens_details` once and a bare `prompt_tokens` later (`a_later_chunk_without_the_cached_subset_still_nets_it`), or a bare `prompt_tokens` first and the details later, alone or beside a zero completion count. Until 2026-09-18 the netting ran only when the current object carried `prompt_tokens`, and an object carrying only `prompt_tokens_details` was read as Anthropic's shape and ignored, so the second order priced the cached subset twice again: 2535 and 2375 micro-USD against the provider's 2215 on the review's two fixtures (F05 of the 2026-09-18 money-path review, `codex_f05_inv45_cached_details_in_a_later_chunk_are_netted_once`, `codex_f05_inv45_details_only_chunk_is_not_discarded`, both red by assertion at `da0fa34` with those figures). An object is OpenAI's shape when it carries any of `prompt_tokens`, `completion_tokens`, `total_tokens`, `prompt_tokens_details`, `completion_tokens_details`; `total_tokens` is priced only as the gap above `prompt_tokens` that `completion_tokens` leaves out (invariant 80, 2026-10-07; this sentence said it was never priced until then); a body that mixes both vendors' shapes is read object by object, the last writer of a field winning as everywhere else in the parser.

    Where it says nothing: the pre-flight estimate does not know the hit ratio and still reserves at the full input rate, which is the safe direction; the streaming and buffered OpenAI paths share `apply_openai`, so one fix covers both.
    *(tests: `provider::tests::parses_openai_sse_usage` (its expectation moved from 950 to 822), `an_openai_cached_token_is_priced_once_not_twice`, `an_openai_cached_count_past_the_prompt_count_nets_to_zero_not_wraps`, `an_openai_usage_without_cached_tokens_is_unchanged`, `a_later_chunk_without_the_cached_subset_still_nets_it`; three red on the unfixed parser (`left: 950 right: 822`, `left: 100 right: 0`, `Microusd(2535)` against `Microusd(2215)`); mutants: the netting removed (three tests red) and `saturating_sub` replaced by a wrapping subtraction (the past-the-prompt test red); since 2026-09-18 the two review probes above and `a_cached_subset_arriving_after_the_prompt_count_is_netted`, `a_details_only_object_is_openai_shaped_not_anthropic`, `the_netting_holds_across_three_events_whatever_the_final_event_carries`, `a_details_only_event_before_any_prompt_count_waits_for_the_prompt`, `a_later_zero_completion_count_keeps_the_earlier_positive_one`, `a_body_mixing_both_vendors_shapes_is_read_per_object` (red first @measured `cargo test -p tokenfuse-gateway --test codex_money_review codex_f05` and a temporary integration test exercising the same fixtures through `UsageParser`'s public API, 2026-09-18 at `da0fa34`: `codex_f05_inv45_cached_details_in_a_later_chunk_are_netted_once` `left: Microusd(2535) right: Microusd(2215)`, `codex_f05_inv45_details_only_chunk_is_not_discarded` `left: Microusd(2375) right: Microusd(2215)`, `a_cached_subset_arriving_after_the_prompt_count_is_netted` `left: 950 right: 822`, `a_details_only_object_is_openai_shaped_not_anthropic` `left: 950 right: 822`, `the_netting_holds_across_three_events_whatever_the_final_event_carries` order 1 `left: 950 right: 822` (order 0 green, a guard), `a_details_only_event_before_any_prompt_count_waits_for_the_prompt` `left: 950 right: 822`, `a_later_zero_completion_count_keeps_the_earlier_positive_one` `left: 950 right: 822`, `a_body_mixing_both_vendors_shapes_is_read_per_object` `left: 950 right: 822`); mutants: the details-only shape routed to Anthropic again (three red: `codex_f05_inv45_details_only_chunk_is_not_discarded`, `a_details_only_object_is_openai_shaped_not_anthropic`, `a_details_only_event_before_any_prompt_count_waits_for_the_prompt`), the gross prompt not kept (three red: `codex_f05_inv45_cached_details_in_a_later_chunk_are_netted_once`, `a_cached_subset_arriving_after_the_prompt_count_is_netted`, `the_netting_holds_across_three_events_whatever_the_final_event_carries`). Scenarios: `features/an-openai-cached-token-is-priced-once.feature`, nine, each bound.)*

46. **A one-hour cache write is priced at the one-hour rate, and the total stays the total.** Anthropic bills a 5-minute cache write at 1.25x input and a 1-hour write at 2x, and the usage object says which under `cache_creation` beside the total `cache_creation_input_tokens`; the gateway read the total and priced it all at the 5-minute rate. INT-2 of the 1.0 proving run (2026-09-13, Claude Code through v0.5.0 on haiku 4.5): 140,373 cache-creation tokens on the 1-hour TTL metered at 0.176436 USD against Claude Code's own 0.281716, 37 percent under, the ADR-8 direction reversed (tokenfuse#282). `Usage::cache_write_tokens` stays the total (the trace's figure); `Usage::cache_write_1h_tokens` is the subset (`usage.cache_creation.ephemeral_1h_input_tokens`, parsed in `apply_anthropic`); `ModelPrice::cache_write_1h_per_mtok` is derived by `per_mtok_usd` as 1.6x the 5-minute rate (Anthropic's exact ratio for every model in the book) or named with `with_cache_write_1h_usd`; `cost` prices `total - subset` at the 5-minute rate and the subset at the 1-hour rate, a subset past the total pricing in the over-charging direction. The published book gains `cache_write_1h_per_mtok_microusd` (additive, `compat/1.0.json`); the OpenAI entries name it equal to their one write rate, because no OpenAI usage reports a 1-hour subset and the book must not show a rate no provider charges. Both fields are `#[serde(default)]`: a gateway older than this posts usage and prices without them.

    Where it says nothing: the pre-flight estimate does not know the TTL and reserves at the 5-minute rate, so a 1-hour-heavy call can settle above its reservation; the ledger settles the true figure and the next reservation sees it. The >200K long-context tier is still not modeled. The Parquet trace carries no cache columns (invariant 43's note), so the subset is priced and not recorded per call. And a note that belongs to invariant 45 as much as here: an OpenAI row's `input_tokens` in the trace, the Cloud and the FOCUS export is now the prompt count net of the cached subset, where it used to be the whole prompt, so a sum of tokens across the 1.0.0/1.0.1 boundary is a sum of two definitions; a fully cached prompt with no completion now reads as zero tokens beside a nonzero cost, which `focusexport` labels `estimated`. Cache columns are invariant 6 work.
    *(tests: `pricing::tests::a_one_hour_cache_write_is_priced_at_the_one_hour_rate` (281,716 against 176,436 micro-USD), `a_mixed_cache_write_prices_each_ttl_once`, `a_one_hour_subset_past_the_total_never_prices_negative`, `the_one_hour_write_rate_defaults_to_anthropics_ratio_and_can_be_named`, `a_one_hour_only_usage_carries_priced_tokens`; `provider::tests::parses_the_one_hour_cache_write_subset_from_a_message_start`, `a_cache_write_without_a_ttl_breakdown_is_all_five_minute`; red first as a compile failure on the unfixed tree (no such field). Mutants, each caught by name: the subset priced at the 5-minute rate (three tests), the subset not taken out of the total (three), the constructor's ratio dropped (four). Scenarios: `features/a-one-hour-cache-write-is-priced-at-its-own-rate.feature`, seven, each bound. `scripts/constants.sh` holds the published column.)*

47. **A reachable provider that refuses the call is on the bus too.** Invariant 24 covered a dependency that could not be reached; a provider that answered with a 429 or a 400 (a rate limit, a retired model id) passed its status through and settled zero, both right (#167), and wrote nothing: `dependency_failed` fired from the transport-error arm only, so a notifier never heard about a provider refusing every call. Measured 2026-09-07 on v0.4.3 with a stub answering 429/400/200: three drills, every status right, every expected mail missed, and the drill could not tell a notifier that was down from a gateway that was silent (tokenfuse#260). Now one `dependency_failed` per refusal at the new stage `response` (the answer arrived, and it was a refusal; `DependencyStage::Response`, wire `response`), effect `call_failed`, `detail` naming the status and the model, emitted by `emit_upstream_refused_via` where the status is first known on both managed paths (`buffered_managed` after its settle, `stream_managed` at entry, so a streamed refusal does not wait for the guard; a refused stream whose error body then breaks is one event, the stream arm stays quiet on it). **Which statuses are the provider's, `is_the_providers_refusal`:** every 5xx (529 included), 429, 408, and 404 and 400 (how providers answer a retired or unknown model id: Anthropic 404, Bedrock's door 400); a 401 or 403 is the caller's own forwarded credential and a 413, 415 or 422 the caller's own payload, and those page nobody. `@claude` 2026-09-14, the review's finding: every non-2xx would have paged the operator's notifier at `high` for a tenant with a bad key. The severity is the type's fixed `high`; heraldyx's window keeps a throttling burst to one mail. heraldyx's renderer gives every stage but `stream` the "could not be reached, nothing was charged" sentence, which is false for a refusal that reported usage, so heraldyx gains a `response` sentence and agent-passport's SPEC paragraph on `stage` gains the word, both in changes beside this one; until heraldyx ships it, a refusal renders with the unreachable sentence.

    **Reported usage survives the delivery failing, and that holds for the real client.** The money rule beside this one, that what a provider reported is settled even if delivery fails, was true of a double that published before it broke and not of `HttpProvider`, which filled the slot only after its read loop: a 2xx whose body broke after the usage arrived settled on the estimate (tokenfuse#309). `send` now publishes what the parser holds on the error path too. That alone would have been worse than the estimate, because a body broken after `message_start` then settles `Parsed` on the opening counters, which is invariant 43's half-usage case, and a server reporting a running total on every chunk settles on the count so far; so this stands on `ParsedUsage::complete` and a break after the final event is the only break that settles as reported. A refusal has no generation to assume: `charge` hands `settle_amount` no cap on a non-2xx, so what it reported stays `Parsed` and the rest stays zero. *(tests: `codex_f04_real_http_2xx_body_error_settles_the_usage_already_received` and its streaming twin, `a_break_after_the_final_usage_event_settles_on_that_usage`, `a_break_after_only_the_opening_counters_charges_the_output_cap`, `an_openai_break_on_a_running_total_charges_the_output_cap`, `a_refusal_that_stopped_short_charges_what_it_reported_and_no_cap`. The two `real_broken_http` tests that pinned the estimate now run on a body that broke before any usage, which is what they were true of.)*

    Where it says nothing: a refusal on the unmanaged pass-through (no run id) and on a managed run that resolved no agent id (`event_agent_id` empty, `Exporter::emit` skips it) are still unrecorded, for invariant 24's reason (no subject to record it against). The money rules are untouched: zero for a refusal that reports nothing, the reported usage for one that generated something.
    *(tests: `proxy::tests::a_reachable_provider_that_refuses_is_recorded_on_the_bus`, `a_reachable_provider_that_refuses_a_stream_is_recorded_on_the_bus`, `a_refusal_with_usage_is_still_billed_and_now_recorded`, all three red on the unfixed tree (`exactly one event, got []`); `a_refused_stream_that_then_breaks_is_recorded_once` (red with the stream arm's guard reverted: `left: 2 right: 1`); `a_callers_own_4xx_is_not_recorded_as_the_providers_failure` (401, 403, 413, 422 nothing; 404, 408, 500, 529 one each; red with the class widened to every non-2xx); and `a_healthy_call_reports_no_dependency_failure` as the guard. Mutants, each caught by name: the buffered emission removed (two red), the streaming emission removed (one), the condition inverted so a healthy call emits (the guard red). Scenarios: `features/a-reachable-provider-that-refuses-is-on-the-bus.feature`, six, each bound.)*

48. **A subject revocation names a party, wherever that party stands in the chain.** `verify_delegation` reads the chain first and asks `revoked` once per entry, the subject and then every actor, root first, first hit refuses. Until 2026-09-17 it asked about `sub` alone, the human at the root, so an entry naming a compromised agent in `act` matched nothing and revoked nobody, while every test of the path had planted the agent as the argument directly and stayed green; the Go verifier in agent-stack-go had the same defect and closes it in its own change (agent-stack-go#61). At most `MAX_CHAIN_ENTRIES` calls, none for a token that failed an earlier step and none for a chain that does not parse. The gateway's `revocations::hook` logs a fail-mode fallback once per request rather than once per entry, so a stale list behind a 32-entry chain is one warning, not 32. `@decided 2026-09-17`: a subject revocation names a party, not a `sub` field.
    Where it says nothing: the age rule of invariant 32 is unchanged and applies to every entry the same way, so under `FailClosed` with a stale list the ROOT entry's fallback refuses before any actor is asked, and the one warning carries `Basis::Stale` and no party.
    *(tests: `tests::a_revocation_naming_any_party_in_the_chain_refuses_the_token`, a seeded sweep of 200 chains of every depth to the cap, red first at case 0 (`agent://acme/a0-1`, position 2 of 3, not honoured); `tests::revocation_is_not_consulted_for_a_token_whose_chain_is_malformed` for the order; mutants: the loop collapsed to the root alone, caught by the sweep, and the hook hoisted above the chain read, caught by the second; scenarios in `features/revocation.feature`)*

49. **A reservation is settled on the chain it was admitted against, exactly once, and a chain
    this ledger cannot check admits nothing.** Until 2026-09-17 `Ledger::settle` walked the run
    tree again and released the estimate on whatever ancestors existed at that moment, so a
    parent that appeared between a child's reserve and its settle lost 800000 of somebody
    else's reservation (F02 of the 2026-09-18 money-path review, @measured `cargo test
    --offline -p tokenfuse-core --test codex_money_review` 2026-09-17 at 80e0d42: parent
    `reserved=0, spent=100000` where 800000 was outstanding); a child naming a parent this
    ledger had never opened was checked against nothing above itself, with no header, no event
    and no log (`ledger.rs:121` `None => break`, `proxy.rs:651-652` opened the child only); a
    parent declared after a run's first call was ignored for the run's life while every trace
    row claimed it (`or_insert` set the parent once); a walk that reached the 64-ancestor cap
    admitted against the truncated set; `settle` after `close_run` was a silent no-op that
    left every ancestor's `reserved` inflated for good; and at a budget of `i64::MAX` the
    saturating sum turned an overflow into an allowed equality (F09).

    A `Reservation` now carries an id, the admitted chain leaf first with each run's
    generation, and the leaf's generation; `settle` applies to those links and only those, and
    a second settle of the same id is `Settlement::NotOutstanding`, never a second charge and
    never a release of a sibling. `close_run` keeps a run's counters (a late settlement lands
    on the closed leaf and on its ancestors) and `open_run` reopens it under a new generation,
    which an old settlement cannot touch: the leaf half of that settlement is dropped, its
    ancestor half still lands, and the trace row is where the leaf's spend then lives.

    `@decided 2026-09-17`, two decisions about the parent header. A child naming a parent this
    gateway has not opened is refused in enforce (402 `budget_exceeded`, the detail naming the
    parent, one `breaker_tripped`), unless the parent has a Cloud-managed budget, in which case
    the parent is opened at that budget as a root on first sight and the child proceeds; the
    policy default is never used to open a parent; shadow and warn forward the call and record
    the refusal the way invariant 42 records a would-block. A parent may be adopted only by a
    run that has no parent yet and against which no reservation has ever been admitted, its
    own or a descendant's (`admitted_ever`, marked on every run of an admitted chain; `steps ==
    0` is not the test, since a child reserving through a parent leaves the parent's steps at
    zero); any other change of parent is a 400 `invalid_request` (`parent_run_changed`,
    `parent_adopted_too_late`, `parent_is_self`), not a money refusal, and every trace row
    carries the parent the ledger holds, never the header. A walk that reaches
    `MAX_CHAIN_DEPTH` with an ancestor still unwalked is refused (402, the detail naming the
    leaf, the last walked run and the unchecked one); a cycle is not a truncation, every member
    is on the chain once. The three admission predicates (`Ledger::reserve`,
    `Ledger::would_exceed`, `UnitLedger::try_reserve`) use `checked_add` and read overflow as
    exceeded. One walker serves the checked reserve, the shadow question and the unchecked
    reserve, and one detail table serves the enforce 402 and the shadow would-block, so none
    of them can drift from another.

    **Where it says nothing.** The raft backend (feature `cluster`, compiled out of every
    shipped image) keeps the older state machine: an unknown parent is still walked past
    silently, a chain at 64 is still truncated, `Settle` walks the live tree, there is no
    generation, exactly-once is per gateway process only, and a late parent is refused
    whenever the local copy shows the run exists without one and silently ignored on a
    follower whose copy lacks the run. Closing that is one raft PR under invariant 5, and this
    change does not move `crates/cluster/src/types.rs`. A restart still loses every open
    reservation and every counter (issue #293, its own design). The Cloud budget map has no
    hierarchy, so a parent opened from it is a root. Three D1 refusals on one run raise the
    Cloud's `budget_exhausted` incident, which pages about a misconfigured coordinator. The
    unit monthly cap in shadow is still uncovered, as invariant 42 says. Opening a parent from
    its Cloud budget writes a log line and no agent-event: no existing type describes it and a
    new one is a cross-repository change (the sibling changes invariant 42 records).
    *(tests: `crates/core/tests/it/codex_money_review.rs` and `crates/core/tests/it/fable_missed.rs`,
    the review's probes moved into the suite, seven red at 80e0d42 by the review's own runs and
    @measured `cargo test -p tokenfuse-core --test codex_money_review --test fable_missed
    --no-fail-fast` 2026-09-17 at 6fdef03 (before this change, re-run by the implementer, on the
    review's ORIGINAL files exactly as they had already been copied into the worktree: `codex_f02`
    unmoved, calling `reserve` rather than `reserve_unchecked`, and no `.expect("opens")` anywhere,
    since 6fdef03's `open_run` returns `()`; the COMMITTED forms below, `.expect("opens")`
    throughout and `codex_f02` moved to `reserve_unchecked`, do not compile against 6fdef03 at
    all): the same seven FAILED (`codex_f01`, `codex_f02`, `codex_f09`, `codex_f10`, `missed1`,
    `missed2`, `missed6`), `codex_held_children_race_against_one_parent_with_exact_accounting` and
    `codex_held_seeded_integer_arithmetic_matches_i128_oracle` stayed `ok`; `ledger::tests`:
    `a_child_of_an_unopened_parent_is_refused_and_reserves_nothing`,
    `a_child_of_an_unopened_parent_is_admitted_once_the_parent_opens`,
    `a_parent_declared_after_a_descendants_admission_is_refused`,
    `a_parent_declared_after_an_unchecked_admission_is_refused`,
    `a_parent_declared_before_any_admission_is_adopted`,
    `a_changed_parent_is_refused_and_the_held_one_stays`,
    `a_reservation_settles_on_the_chain_it_was_admitted_against`,
    `a_closed_run_keeps_the_counters_a_late_settlement_needs`,
    `an_old_settlement_never_touches_a_reopened_runs_counters`,
    `a_second_settlement_of_one_reservation_is_an_observable_no_op`,
    `racing_children_with_a_late_parent_are_refused_until_it_opens`,
    `a_walk_that_reaches_the_depth_cap_refuses_and_names_the_unchecked_ancestor`;
    `unitledger::tests::a_saturated_unit_cap_cannot_grant_past_its_ceiling`;
    `money::tests::checked_add_reports_overflow_instead_of_saturating`; `proxy::tests`:
    `a_child_naming_a_parent_this_gateway_has_not_opened_is_refused`,
    `a_cloud_budget_on_the_parent_opens_it_and_admits_the_child`,
    `shadow_records_an_unopened_parent_as_a_would_block_and_accounts_the_leaf`,
    `a_changed_parent_is_a_400_and_the_trace_keeps_the_accepted_parent`,
    `a_changed_or_late_parent_is_a_400_in_shadow_too_and_the_trace_keeps_the_accepted_parent`,
    `an_empty_parent_header_is_treated_as_absent`,
    `a_65_deep_chain_is_refused_at_the_door_naming_the_unchecked_root`;
    `tests/cluster_backend.rs::raft_backend_refuses_a_changed_or_late_parent_from_its_local_read`,
    `raft_backend_settles_two_reservations_back_to_zero_reserved`.
    Red first: the seven probes above, red by assertion at 6fdef03, verbatim: `codex_f01`
    panicked "ADR-2: reserve must check every ancestor, including the root beyond the walk
    cap"; `codex_f02` panicked "ADR-2: settle may only release what this call reserved on that
    ancestor" (left: `Microusd(0)`, right: `Microusd(800000)`); `codex_f09` panicked "ADR-2 and
    money.rs: no headroom remains at i64::MAX; saturation must not turn overflow into an
    allowed equality"; `codex_f10` panicked on `assert_eq!(after, before, ...)`; `missed1`
    panicked "a parent that was never opened must not admit the child's spend unchecked";
    `missed2` panicked "a zero-budget parent declared on the second call must refuse the
    child"; `missed6` panicked on `assert_eq!(p.reserved, Microusd(0), ...)` (left:
    `Microusd(100000)`). A further seven test names were proven red before the product changed,
    each in a TEMPORARY form written to compile against 6fdef03 (`open_run`'s result left as a
    bare statement rather than `.expect`ed, since it returned `()` there), never in their
    committed form, and the temporary form is not always the same shape as the committed one, so
    what is quoted below is what that temporary run actually printed, not a restatement of the
    committed assertion. `a_child_naming_a_parent_this_gateway_has_not_opened_is_refused`,
    `a_65_deep_chain_is_refused_at_the_door_naming_the_unchecked_root` and the `parent_run_changed`
    half of `a_changed_parent_is_a_400_and_the_trace_keeps_the_accepted_parent` each read
    `left: 200 right: 402` or `right: 400`; `shadow_records_an_unopened_parent_as_a_would_block_and_accounts_the_leaf`
    panicked on the missing would-block header; `a_saturated_unit_cap_cannot_grant_past_its_ceiling`
    panicked with `got Ok(Some(UnitReservation { .. }))`.
    `racing_children_with_a_late_parent_are_refused_until_it_opens`'s COMMITTED body matches
    `Err(BudgetError::UnknownParent { .. })`, a variant 6fdef03's `BudgetError` does not carry at
    all (@measured by adding that exact committed body to a copy of 6fdef03's `ledger.rs`,
    2026-09-17: `error[E0599]: no method named `expect` found for unit type `()``, then, with that
    line removed, `error[E0599]: no variant named `UnknownParent` found for enum
    `ledger::BudgetError``), so that exact source is compile-red there for two independent
    reasons, never assertion-red; its temporary stand-in instead counted grants with `.is_ok()`
    and asserted the count was `0`, which is what went red (`left: 16 right: 0`).
    `a_cloud_budget_on_the_parent_opens_it_and_admits_the_child` needed no stand-in to compile
    (6fdef03's `AppState` already carried `set_cloud_budgets`/`cloud_budget`, unrelated to this
    change) and ran red in its COMMITTED form, but not on a 402-vs-200 comparison: call 1's
    `resp1.status() == StatusCode::OK` passes under 6fdef03 too (the old code never opens a
    parent from a Cloud budget, so nothing capped the child there either), and the very next
    line, `st.ledger.snapshot("parent").await.unwrap()`, is what panics: @measured by running
    that exact committed test body against a copy of 6fdef03's `proxy.rs`, 2026-09-17,
    `thread '...' panicked at crates/gateway/src/proxy.rs:5419:58: called
    `Option::unwrap()` on a `None` value` (that line number true of that one measurement only).
    `a_parent_declared_after_an_unchecked_admission_is_refused` (added after review) and
    `an_empty_parent_header_is_treated_as_absent` (added after review) were each proven red by
    deleting or reverting one line of the ALREADY-LANDED product code and restoring it
    (@measured `cargo test -p tokenfuse-core a_parent_declared_after_an_unchecked_admission_is_refused`
    and `cargo test -p tokenfuse-gateway --lib an_empty_parent_header_is_treated_as_absent`
    2026-09-17, each once with the line planted and once restored): with
    `reserve_unchecked`'s `s.admitted_ever = true;` deleted, the first panicked `called
    Result::unwrap_err() on an Ok value: Opened { generation: 1, parent: Some("p"),
    parent_disposition: Adopted, reopened: false }`; with the `.filter(|p| !p.is_empty())` removed
    from the parent header read, the second read `left: 402 right: 200`. Every other new test
    names an API this change adds and so is red by compile against 6fdef03, the weaker form
    invariant 46 already accepts. Fourteen mutants planted in the product code 2026-09-17, each
    caught by the test named in the pull request (the last two are the `reserve_unchecked`
    admitted_ever deletion and the empty-header filter removal, both just above, kept in this
    paragraph rather than renumbered into section 7's twelve since both target a line a
    second-model review named, not a line this spec's own table
    named). Scenarios: `features/hierarchical-budgets.feature`, sixteen, each bound
    (`features-are-bound.sh`: 223 scenarios, 235 bindings, 0 broken). Not a script gate: the rule
    is enforcement code `cargo test` runs; `gates-have-teeth.sh` plants the unknown-parent mutant
    and requires `missed1` to go red.

    **Where it says nothing**, four more facts added after a second-model review: a D1/F01
    refusal's sink row is `decision: "budget_exceeded"` with `cost_microusd = estimate`, the same
    shape a genuine over-budget refusal writes, so `tokenfuse savings`, `focus-export`'s
    `x_blocked` and the Cloud's aggregation count it as avoided spend, though nothing was ever
    priced against a budget that was actually insufficient. After a gateway restart, a
    coordinator's workers are refused (D1) until the coordinator calls again (re-opening the
    parent in the now-empty in-process ledger) or a Cloud budget names the parent; nothing here
    persists across a restart (see the restart-durability line above). The 400 body's
    `accepted_parent` names another run's held parent to a caller who puts that run id in
    `x-fuse-run-id` and any other id in `x-fuse-parent-run-id`; the door has no authentication
    of its own beyond the client keys, when those are on (`resolve_client_key` runs first and
    answers 401 otherwise), so with client keys off this is the same topological fact
    `GET /v1/runs` keeps behind `TOKENFUSE_ADMIN_KEYS` (invariant 41). And N plain gateways behind one address, with no `cluster` feature, each hold
    their own ledger, so a worker whose call lands on a different replica than the one its
    coordinator's `open_run` landed on is refused by D1 even though the coordinator did call.)*

50. **One owner holds a call's reservations from the first one taken to the terminal
    transition, and an unknown outcome keeps its exposure.** Until 2026-09-18 the settle guard
    existed only on the streaming path and only after the provider had answered
    (`proxy.rs:1946` at `e25835c`), so a client that gave up while `Provider::send` was pending
    dropped a bare `Reservation` and a bare `UnitReservation`: both stayed outstanding for the
    life of the run and the month, with no line anywhere saying so (F03 and 3.4 of the
    2026-09-18 money-path review, @measured by the review at 80e0d42:
    `codex_f03_cancel_during_provider_send_releases_reservation` and
    `..._during_buffered_body_...` red with `reserved` still up after the abort). A 2xx whose
    body then broke was settled at zero on both ledgers by a manual arm (`proxy.rs:2094-2097`),
    so a completion the provider generated and billed cost the run nothing and the streaming path
    charged the estimate for the same event (F04 and 3.5, invariant 38 broken on one event).

    `SettleGuard` (`crates/gateway/src/settle.rs`) is now created in `handle` the moment the
    unit reservation block ends, holds the unit half and the run half as `Option`s across every
    await that follows, and decides on `Drop` from one `CallOutcome` state through one pure
    table (`disposition`): reserved and not dispatched, or `send` returned `NotSent`, releases both
    at zero; a status line arrived and it was a refusal charges what the provider reported, else
    zero (invariant 47); a 2xx arrived charges what the body reported, else the estimate, whether
    the body completed, broke or was abandoned (invariant 43, and now the same answer on both
    paths); and a call handed to the provider that ended before any status line came back is
    RETAINED: neither settled nor released, listed in `AppState.retained`, shown on
    `GET /v1/runs` as `retained` and `retained_usd`, and warned about with the run, the
    reservation id, the amount and the unit. The `allow` trace row is written by the guard in one
    site for both paths; a call that ends before the provider answers writes no row. On the
    streaming path that row's `saved_microusd` stays the zero it carried before the move:
    `handle` passes no `router_route` for a streamed request, so a routed stream's avoided spend
    is not counted, as before, and counting it is a separate decision.

    `@decided 2026-09-17`: a call cancelled before the provider answered leaves no trace row,
    like the send-error arm. `@decided 2026-09-18`: a call whose outcome is unknown after dispatch
    keeps its reservation until it is reconciled and is never settled at zero; completing it at
    the estimate is not chosen. A call that was definitely not sent, and a refusal that reports no
    priced usage, release as before; a 2xx that then breaks settles at the estimate; parsed usage
    settles as parsed.

    Reconciling a retained reservation was not built when this was written; since 2026-10-12
    the gateway side of D8 is (invariant 89), and the rest of this paragraph describes the
    other ways room comes back. What exists: the caller's next call on the
    run may widen `x-fuse-budget-usd` (`open_run` updates an open run's budget), a Cloud budget
    or a unit cap override widens the room the same way, the unit half expires with the UTC
    month, and a restart forgets everything (issue #293). The shape of a real path (an
    admin-keyed `POST /v1/runs/{id}/reconcile` settling or releasing by reservation id, or a
    bounded retention) is an open decision, D8.
    `@claude 2026-10-19`, amended by invariant 135: the caller's next call no longer widens an
    open run, so the room a retained reservation holds comes back only through a closure
    (invariant 89) or an operator's Cloud budget. The sentence above about the caller's header
    describes the behaviour before 135.

    `@decided 2026-10-11`: closing a retained reservation is a person's act, taken with a passkey
    signature of the kind the operator console already requires for its sensitive commands. A language
    model may propose a closure with its evidence attached; it never closes one. Without evidence from
    the provider the reservation stays open: no time-based release, and no default settlement at the
    estimate. The accepted evidence is the usage the provider returned for the call, or the invoice line
    that covers it. The path's exact shape (endpoint, keys, audit record) is still open; this decision
    fixes who may close a reservation and what must back the closure.

    `@decided 2026-10-11`: the shape of that path. The operator console mints a short-lived token, bound
    to one reservation id and its revision, only after a passkey assertion; the gateway verifies the token
    with a secret it shares with the console, and refuses a stale revision. A closure takes one of two
    forms: observed (the usage the provider returned, or the covering invoice line) or no-charge (the
    provider confirms nothing was billed). A closure with no evidence and an administrative adjustment
    are not accepted. The closure is one event on the existing event stream, not a new store. Retained
    reservations must survive a restart before this path is built, so persistence comes first.

    **Where it says nothing.** A cancel during `Provider::send` is read as unknown from the
    line before the await, because `HttpProvider::send` is one `reqwest` future with no point
    the caller can observe between "connecting" and "the head is written"; nothing measured
    whether hyper drops the upstream request when that future is dropped, so the provider may
    still run and bill the retained call, and the estimate is not proven to bound that bill.
    @codex 2026-09-19: a real TCP test showed a complete POST followed by EOF
    released before, now retained.

    The provider client follows no redirect (`HttpProvider::new`). Two
    reasons: the caller's `x-api-key` and the whole prompt are not safe on a
    second host, since a cross-host redirect strips only five headers
    (`Authorization`, `Cookie`, `cookie2`, `Proxy-Authorization`,
    `WWW-Authenticate`) and a 307 or 308 keeps the method and the body; and
    with no redirect there is exactly one hop, which is what makes a connect
    error proof that nothing was sent. The same posture `mcpclient.rs`
    already took for the MCP scanner client. A request that cannot be built,
    or a connect error on that one hop, is `NotSent` and releases both
    reservations at zero with one `dependency_failed` at stage `send`. Every
    other `send` error is `Upstream` and is RETAINED like a cancel (D7): the
    connection existed and the provider may already have billed. A 3xx from
    the provider is a status line like any other, passed to the caller as a
    refusal with no usage and charged zero. No new CallRecord is invented
    without an answer.
    (gate: `scripts/d9-send-retention.sh`, six teeth cases; tests:
    `send_failure_retention.rs`'s four,
    `a_post_received_before_eof_retains_both_ledgers_on_both_paths`,
    `a_redirect_from_the_provider_is_not_followed_and_the_key_stays_home`,
    `a_refused_connection_on_the_only_hop_releases_both_ledgers`,
    `a_request_that_cannot_be_built_releases_both_ledgers`, plus
    `a_provider_that_cannot_be_reached_is_recorded` and
    `codex_held_not_sent_error_releases_without_spend_on_both_paths`. Red
    first, @measured `cargo test -p tokenfuse-gateway --test
    send_failure_retention` 2026-09-23: the redirect test read `left: 1
    right: 0` (the redirect reached the second host) against both this
    branch's own unfixed tree and `origin/main` at `0bc5617`; the
    refused-connection test read `left: Microusd(1774) right: Microusd(0)`
    (retained instead of released) against this branch's own unfixed tree.)
    Whether axum drops the
    handler future on a client disconnect in every phase is not measured here (the live test is
    named in the PR's NOT proven list and was not run). Since 2026-10-12 a retained call is on
    the agent-event bus as one `call_retained` at `medium` (D10, invariant 90). The registry is process-local and
    capped at 8192 entries; past the cap the ledger still holds the reservation and only the
    handle is not kept (`listed=false` on the warn, `Retained::unlisted`). On the raft backend a
    reservation committed while the future is dropped between commit and return is not held by
    anything, as before. The unit half of a retained reservation cannot be settled after the
    month rolls (`UnitLedger::settle` drops a stale window), which any D8 must say.

    *(tests: `crates/gateway/tests/it/codex_money_review.rs`, the review's F03 and F04 probes and
    three held controls moved into the suite, the send-cancel probe renamed to
    `codex_f03_cancel_during_provider_send_is_retained_not_released` with its assertion moved to
    retention; `settle::tests`: `a_guard_dropped_while_the_provider_holds_the_request_retains_and_warns`,
    `a_guard_dropped_before_dispatch_releases_both_ledgers_and_writes_no_row`,
    `a_guard_holding_only_the_unit_half_releases_it_on_drop`,
    `a_guard_told_the_send_failed_releases_both_and_writes_no_row`,
    `a_second_settle_of_one_guard_changes_nothing`,
    `the_run_and_unit_ledgers_agree_in_every_terminal_state`,
    `every_state_has_the_disposition_the_rule_names`; `proxy::tests`:
    `a_cancel_while_the_provider_holds_the_request_retains_both_ledgers`,
    `a_cancel_while_the_body_is_being_collected_settles_the_estimate_on_both_ledgers`,
    `a_2xx_whose_body_breaks_settles_the_estimate_on_both_ledgers_and_writes_the_row`,
    `a_2xx_whose_body_breaks_after_reporting_usage_settles_that_usage`,
    `the_shadow_twin_of_a_broken_2xx_records_the_estimate_and_no_shadow_event`,
    `a_retained_reservation_is_listed_on_the_runs_endpoint`, and
    `client_cancel_midstream_still_settles` now pinned to the exact estimate;
    `unitledger::tests::reserved_reports_the_outstanding_amount_in_the_current_window`.

    Red first, @measured `cargo test -p tokenfuse-gateway --test codex_money_review` (a trimmed,
    pre-product form keeping E1-E7 exactly as the review wrote them) and a temporary
    `proxy::tests` addition for E9, E10, E11, E12, E20, both at `e25835c` 2026-09-18:
    `codex_f03_..._releases_reservation` (E1's original name and form) and
    `codex_f03_cancel_during_buffered_body_releases_reservation` (E2) both panicked "ADR-2 and
    settle.rs cancellation promise: dropping the request future must release its reservation"
    (left: `Microusd(11535)`, right: `Microusd(0)`); `codex_f04_buffered_body_error_preserves_reported_usage`
    (E3) panicked "invariant 47 money rule: reported generated usage must be settled even if
    delivery fails" (left: `Microusd(0)`, right: `Microusd(7500)`);
    `codex_f04_real_http_2xx_body_error_must_not_silently_settle_zero` (E4) panicked "invariant 43
    and review fallback requirement: upstream answered 200 but its body broke; usage is
    unavailable, so reserve estimate must not become a zero settlement" (left: `Microusd(0)`,
    right: `Microusd(11535)`); the three held controls (E5, E6, E7) were already green, unaffected
    by this change. The temporary `proxy::tests` (no `st.retained`, no `UnitLedger::reserved`, both
    added later in the same commit) read: `a_cancel_while_the_body_is_being_collected_...`
    panicked "released, not leaked" on `worker.reserved`, left `Microusd(8657)` right
    `Microusd(0)`: at e25835c a cancel during `collect` LEAKED the reservation (reserved 8657,
    spent 0, F03's shape) where the fix charges the estimate (@measured
    `cargo test -p tokenfuse-gateway --lib a_cancel_while_the_body_is_being_collected` on a
    `git archive e25835c` copy with the test appended minus its two `units.reserved` lines,
    2026-09-18); `a_2xx_whose_body_breaks_settles_the_estimate_...` left `Microusd(0)` right
    `Microusd(8657)` (settled at zero where the fix charges the estimate); the shadow twin left
    `Microusd(0)` right `Microusd(1757)`; the runs-endpoint listing left `Null` right `1` (no
    `retained` member in the JSON at e25835c). Every other new test (`E8`, `E13` to `E19`, `E21`,
    `E22`) names an API this change adds and so is red by compile against `e25835c`, the weaker
    form invariant 46 already accepts.

    Twelve mutants planted in the product code 2026-09-18, each reverted after; one equivalent.
    M1 (`Unknown => Retain` mutated to `Release`) and M2 (to `Charge{false}`): both caught by
    `a_guard_dropped_while_the_provider_holds_the_request_retains_and_warns`,
    `every_state_has_the_disposition_the_rule_names`,
    `a_cancel_while_the_provider_holds_the_request_retains_both_ledgers` and
    `codex_f03_cancel_during_provider_send_is_retained_not_released`. M3 (`Started` charging zero
    again): caught by `client_cancel_midstream_still_settles`,
    `a_2xx_whose_body_breaks_settles_the_estimate_on_both_ledgers_and_writes_the_row`,
    `the_shadow_twin_of_a_broken_2xx_records_the_estimate_and_no_shadow_event`,
    `every_state_has_the_disposition_the_rule_names`,
    `codex_f04_real_http_2xx_body_error_must_not_silently_settle_zero`,
    `settle::tests::drop_without_complete_settles_with_fallback`, and three of the four
    `no_usage_stream_settles_on_the_estimate.rs` tests (the fourth settles on a parsed usage
    block and cannot move under this mutant). M4 (the unit half's settle deleted from
    `charge`): caught by `a_cancel_while_the_body_is_being_collected_settles_the_estimate_...`,
    `a_2xx_whose_body_breaks_settles_the_estimate_...`,
    `a_2xx_whose_body_breaks_after_reporting_usage_settles_that_usage`,
    `the_run_and_unit_ledgers_agree_in_every_terminal_state` and
    `a_unit_reservation_settles_alongside_the_run_reservation`. M5a (the guard's construction
    moved to after `send` resolves, so nothing owns the reservation during the cancellable
    await): caught by `a_cancel_while_the_provider_holds_the_request_retains_both_ledgers`,
    `a_retained_reservation_is_listed_on_the_runs_endpoint` and
    `codex_f03_cancel_during_provider_send_is_retained_not_released`, reading the LEAK (`reserved`
    still up at the estimate, registry empty) rather than the retention (registry one entry) -
    the two look the same on `reserved` alone, which is invariant 50's own point. M5b
    (`guard.dispatching()` deleted): caught by the same three. The two `proxy` tests fail first
    on the `debug_assert_eq!` inside `answered` during their prior ordinary call (state stayed
    `NotDispatched`, not `Unknown`), a debug-build catch; the probe never reaches `answered`
    and catches it by its money and registry assertions (a `NotDispatched` drop releases, so
    `reserved` reads 0 and the registry is empty), which holds in a release build too. M6 (the
    warn line deleted from `retain`): caught by
    `a_guard_dropped_while_the_provider_holds_the_request_retains_and_warns` (no `retained:` line
    in the captured log). M7 (`settle_now`'s two `take()` calls replaced by `clone()`, so a
    second call settles again): caught by `a_second_settle_of_one_guard_changes_nothing` (unit
    `spent` read `6_000_000`, two rows, not one); `codex_held_stream_drop_before_first_poll_settles_once`
    stayed GREEN under this mutant, which is the point rather than a miss: the run half is
    shielded a second time by invariant 49's own ledger-level exactly-once
    (`Settlement::NotOutstanding`), and the unit ledger has no such guard of its own, which is
    exactly the asymmetry E17 was written to read. M8 (the guard's construction moved to after
    the run-budget match, so the unit half is bare on a refusal): NOT caught by
    `a_run_budget_refusal_releases_the_unit_reservation` as it read before this PR - a
    1_757-microUSD leak against a 1_000_000-microUSD cap does not move a
    `try_reserve(Microusd::from_usd(0.99))` probe that has 10_000 microUSD of slack to spare, so
    the mutant and the clean release were indistinguishable to it. That test now also asserts
    `units.reserved("treasury", ..) == Microusd::ZERO` directly, which reads the exact figure and
    is what actually caught it once added; the loose `try_reserve` check stays alongside it. M9
    (`self.retained.push` deleted, the warn line left in place claiming `listed=true`): caught by
    the same three `proxy`/`settle` tests as M1/M2/M5a plus
    `a_retained_reservation_is_listed_on_the_runs_endpoint`. M10 (`answered` reading every status
    as a success): caught by `a_429_from_the_provider_settles_nothing_as_spend`,
    `a_refused_stream_dropped_without_complete_settles_zero_not_the_estimate` and
    `the_run_and_unit_ledgers_agree_in_every_terminal_state`. M11 (`record_row` deleted from
    `charge`): caught by `a_429_from_the_provider_settles_nothing_as_spend` (one row expected,
    zero written), `a_cancel_while_the_body_is_being_collected_settles_the_estimate_...`,
    `a_2xx_whose_body_breaks_settles_the_estimate_...` and
    `a_second_settle_of_one_guard_changes_nothing`. M12 (`buffered_managed`'s explicit
    `guard.settle_now()` deleted from its `Err` arm): EQUIVALENT by construction, @measured
    `cargo test -p tokenfuse-gateway --lib` and `--tests` 2026-09-18 with the line removed: all
    536 lib tests and every integration test (including the seven moved probes) stayed green,
    because `guard`'s `Drop` settles identically one line later at the `return`. M13
    (`self.step = reservation.step` deleted from `hold_run`, so `x-fuse-step` on every managed
    response and `step` on every `taint_blocked` row read 0 while the `allow` row, which reads
    `run.step`, stays right): SURVIVED the suite as first written, no test asserted the
    header's value; caught since by `managed_request_within_budget_settles_cost` (`x-fuse-step`
    left `"0"` right `"1"`, and `"2"` on a second call of the same run) and
    `tests/it/router.rs::streaming_request_carries_the_router_header_too` (the streaming site,
    same left/right), @measured `cargo test -p tokenfuse-gateway` with the line removed
    2026-09-18.

    Coverage, @measured `cargo llvm-cov -p tokenfuse-gateway --lib --summary-only` 2026-09-18,
    "before" read from a `git archive e25835c` snapshot built in isolation (this repository's
    shared stash and worktree registry were both off limits to this session) and "after" in the
    worktree: `settle.rs` moved from 1 missed of 546 lines (99.82%) to 26 missed of 990
    (97.37%; the file grew by the registry, the five-state table and the tests that prove them);
    `proxy.rs` from 359 missed of 5907 (93.92%) to 353 missed of 6163 (94.27%); the whole crate
    from 2776 missed of 16864 (83.54%) to 2793 missed of 17591 (84.12%) on the run this figure is
    quoted from, 2795/17591 (84.11%) on an immediate repeat with nothing else changed, which is
    named rather than hidden: a two-line swing across two runs of one async, cancellation-timing
    suite is more likely one of the cancel tests occasionally resolving its race a different way
    than a measurement error, and it does not move either file's own figure. Uncovered that
    matters, all by design: `settle.rs:419-420`, the `retain` arm reached with no run half
    (unreachable by construction - `dispatching` asserts one is held before the state can become
    `Unknown`); `proxy.rs:2113-2125`, the `charge`-result fallback in `buffered_managed`
    (unreachable - `answered` runs before this function is ever called); `settle.rs:229-230`,
    `Retained::push` past its 8192-entry cap (never reached by a test; section 12's own
    NOT-proven list says so). `settle.rs:495-500`'s router-savings arithmetic inside
    `record_row` reads uncovered by this `--lib`-only command but is exercised by
    `tests/it/router.rs::on_mode_rewrites_the_forwarded_body_and_prices_the_chosen_model`, which runs
    in a separate binary `cargo llvm-cov -p tokenfuse-gateway --lib` does not link.

    Scenarios: `features/settlement-owns-the-call.feature`, twelve, each bound
    (`features-are-bound.sh`: 245 scenarios, 275 bindings, 0 broken, after #303 landed its own). Not a script gate: the rule
    is the guard's disposition table, held by `cargo test`; `gates-have-teeth.sh` plants the
    retain-to-release mutant and requires the guard-level test to go red.)*

51. **A declared chain longer than the record holds is refused at the door, whether or not
    anybody verifies chains, and the two chain caps bound different things.** (Numbered 51
    because a sibling change in flight from the same base on 2026-09-18, the settle guard's,
    takes 50; the number is the only thing the two share.) agent-passport
    SPEC 5.1 bounds `on_behalf_of` at 32 entries and requires it acyclic as a property of the
    chain ITSELF; proving a chain (5.2) is optional and additive. The v0.2 envelope pins
    `maxItems: 32` and `agent-conform` runs the record's validator on every line, so a chain
    longer than that is one no consumer will hold, proven or not. Until 2026-09-18 the entry
    cap lived in the delegation crate alone (invariant 35), where it bounded a TOKEN's chain,
    while a chain a caller merely declared in `x-fuse-on-behalf-of` was split, counted by
    nobody, forwarded, sent to the PDP as unproven and written into every event of the request.
    Measured 2026-09-17 on the appliance proving run with no issuer configured, the launchers'
    default (tokenfuse#297): forty entries, about 1.5 KiB and so inside the 4 KiB byte cap,
    answered 200 with nothing on the bus; every event that request could have written would
    have been quarantined at the record, the shape invariant 35 already refuses for a proven
    chain.

    `@claude` 2026-09-18, the reading this change takes and the pull request states, open to
    being overruled: the cap holds regardless of verification. `chainproof::declared_chain` is
    the one parser both doors call (the LLM proxy and the MCP broker each had a splitter of
    their own), and it refuses more than `MAX_CHAIN_ENTRIES`, read from
    `tokenfuse_delegation` rather than retyped, so a token's chain and a declared chain are
    bounded by one number. The refusal is `400 invalid_request` with code
    `on_behalf_of_over_cap`, the count sent and the cap in the body, before anything is
    resolved, reserved, forwarded or brokered, in every mode (a malformed header is not a
    money decision, so shadow refuses it too), and one `identity_mismatch` on the bus whose
    `data` carries `entries` and `max_entries` and whose envelope carries NO `on_behalf_of`:
    the chain is exactly what the record refuses, so an event carrying it would be quarantined
    with the request it reports. No trace row, like every other 400 here. The 4 KiB byte cap
    on the raw header is unchanged: over it the header is ignored as absent, warned and
    counted, which predates this and is a separate decision.

    **Two caps, two questions, and the README's header contract names both.** `MAX_CHAIN_ENTRIES`
    (32) bounds how many principals ONE request claims to act for, in one header, and is the
    shared spec's number. `MAX_CHAIN_DEPTH` (64, `crates/core/src/ledger.rs`, invariant 49)
    bounds how many runs a call rolls up INTO through `x-fuse-parent-run-id`, across requests,
    and a walk that reaches it is refused rather than truncated. Neither is derived from the
    other and neither moved here.

    **Where it says nothing.** The acyclic rule and the `agent://`/`user://` scheme rule are
    still applied to a TOKEN's chain only; a declared chain's entries stay opaque strings, as
    they were, and widening the parse is a separate decision written down rather than implied.
    The over-cap `identity_mismatch` needs an `x-fuse-agent-id` to be filed under, as every
    event does (SPEC 6.1); without one the exporter skips and counts it. And the byte cap's
    ignore posture means a header both over 4 KiB and over 32 entries is ignored, not refused,
    which is the older rule winning.
    *(tests: `proxy::tests::a_chain_of_forty_entries_is_refused_before_anything_is_forwarded`,
    red on the unfixed tree verbatim `left: 200 right: 400` with the chain forwarded and the
    bus empty; `a_chain_at_exactly_the_cap_is_forwarded_and_recorded_unchanged`, the guard,
    green on both sides; `tests/it/mcp_broker.rs::a_chain_over_the_cap_is_refused_at_the_mcp_door_too`,
    red the same way with the upstream having seen the call;
    `chainproof::tests::the_header_cap_is_the_delegation_crates_cap_and_not_a_second_number`
    (the 32 written out independently, invariant 14's lesson) and
    `a_declared_chain_is_split_trimmed_and_absent_is_empty`, both compile-red before
    `declared_chain` existed. Scenarios:
    `features/a-chain-longer-than-the-record-holds.feature`, four, each bound. Not a script
    gate: nothing stops a third door reading the header through its own splitter, the shape
    invariant 34 names; the two doors that exist are held by their tests)*

52. **A unit's month starts where the control plane left it, and a gateway that cannot ask says
    so once.** The unit ledger is in-process and per-gateway by design (docs/20 section 3,
    invariant 5's reason), so a restart began every unit's month at zero while the control plane
    kept `month_spent_microusd` for the org. Measured 2026-09-17 on the appliance proving run
    (tokenfuse#293): after `docker compose down` and `up` and two reboots the control plane showed
    unit `aws` at 2145 micro-USD for the month; a central override of 0.001 USD, polled every 3 s,
    refused nothing for 79 s because the gateway's own tally for the month was about 700
    micro-USD, and an override of 0.0005 USD, below that tally, refused at once. The cap held from
    the last restart; the control plane knew the month.

    `cloudsink::seed_unit_ledger` now runs once in `serve`, inside the cloud block and only when
    the identity map is on (the same gate as the unit-budget poller), synchronously before the
    listener binds: one `GET {base}/v1/units` with the org key (any org key passes that route;
    the admin key ingest needs passes it too), the whole exchange bounded by `SEED_TIMEOUT` (5 s)
    and the body by `SEED_MAX_BODY_BYTES` (4 MiB, above what 4 096 units can answer with). For
    every row whose `month` is this gateway's current UTC month (`unitledger::month_key`, the
    same function on both sides), `UnitLedger::seed_month` sets the unit's committed spend to the
    row's `month_spent_microusd`, capped or not: `set_overrides` can cap a unit the file left
    uncapped, and a seed that existed only for capped units would be found by nothing when that
    override arrives, which is the measured case. A row of another month, a row with no month (a
    control plane older than the month columns), the literal `unassigned` bucket, a blank unit
    and a negative figure are skipped and counted. `reserved` is never seeded: the reservations
    in flight in the process that died went with it and the control plane never saw them. A
    window already counting is never overwritten (a guard, not a path: nothing has counted
    before the listener binds). The seed is spend, so it rolls over with the month like any other
    spend and a later `try_reserve` admits iff seed plus own spend plus reservations plus the
    estimate fit the cap in effect.

    One INFO line names the month, the units and their figures, and every skip count. Every
    failure (unreachable, timed out, a non-2xx, a body over the cap, a body that is not a JSON
    array) is one WARN naming the reason, and the gateway starts with the month at zero, which is
    what every gateway did before this. `@decided 2026-09-18`: the gateway never refuses to start
    because the control plane cannot be reached. `@claude 2026-09-18` on the level, argued against
    invariant 13's boundary: a failed push stays at debug because it is transient, clears without
    anybody editing configuration and would repeat several times a second; the seed's failure is
    none of those, nothing retries it, its consequence lasts until the next restart and no other
    part of the estate reports it, and it is one line per process by construction. That is
    invariant 13's own test for a warning, met.

    **Where it says nothing.** Startup only: no refresh, no retry; a control plane down at startup
    leaves the month at zero until the next restart, as before. (Superseded on 2026-10-14 by
    invariant 103: the seed is now retried until it lands, and a call a budget governs waits.) The figure is the org's, so two
    gateways each start from the org total and then count their own spend, which makes each more
    conservative than before and no more consistent with the other (docs/20's non-fleet-consistency
    stands). Clock skew: the row's `month` is the control plane's, compared with this gateway's;
    around a month boundary the two can disagree and the row is skipped, so the new month starts
    at zero, which is the honest figure for a month seconds old. The seed holds this gateway's
    own pre-restart spend only insofar as it reached the control plane; records dropped or still
    queued (invariant 53) at the restart are in neither the queue nor the seed. A control plane
    reporting an absurd figure refuses a unit for the month, which adds no power the admin key
    does not already have through `/v1/unit-budgets`; a negative figure is refused as hostile. The
    run ledger still restarts at zero (D8's territory), and `unassigned` is not a unit.
    *(tests: `unitledger::tests`: `a_seed_for_the_current_month_is_the_units_committed_spend`,
    `a_seed_for_another_month_is_skipped`, `a_later_reservation_is_refused_at_the_seeded_tally`,
    `a_seed_never_overwrites_a_window_already_counting`,
    `a_seed_on_an_uncapped_unit_is_found_by_a_later_override`,
    `a_seeded_month_rolls_over_like_any_other_spend`,
    `seeded_tallies_refuse_exactly_at_the_cap_across_a_sweep` (200 seeds); `cloudsink::tests`:
    `the_unit_month_is_seeded_from_the_control_plane`,
    `a_control_plane_that_cannot_be_reached_at_startup_leaves_the_month_at_zero_and_warns_once`,
    `a_control_plane_that_does_not_answer_in_time_leaves_the_month_at_zero`,
    `a_control_plane_that_refuses_the_seed_is_one_warning_naming_the_status`,
    `a_units_body_that_is_not_json_seeds_nothing`, `a_row_without_a_month_is_skipped_and_counted`,
    `the_unassigned_bucket_is_never_seeded`, `a_negative_month_figure_is_refused_as_hostile`,
    `an_oversized_units_body_is_refused_before_it_is_parsed`,
    `hostile_units_bodies_never_panic_and_never_seed` (200 seeds); `proxy::tests`:
    `a_restarted_gateway_enforces_a_central_cap_against_the_months_seeded_tally` (the issue's
    numbers: 2145 seeded, a 1000 override, 402 with 0.001 and 0.002145, then 200 under the file
    cap with the cost on top of the seed). Red first, @measured `cargo test -p tokenfuse-gateway
    --lib unitledger::` and `--lib cloudsink::` and `--lib proxy::tests::a_restarted_gateway_...`
    2026-09-18: every test names an API this change adds and is red by compile at `da0fa34`; the
    proxy scenario with the `seed_month` call deleted reads `left: 200 right: 402` (`2145 seeded
    plus a 204 estimate is past a 1000 cap`), the appliance's 79 seconds in one line. Mutants,
    @measured 2026-09-18: M52-1 (`apply_unit_months` reads `spent_microusd`, the all-time figure,
    instead of `month_spent_microusd`) caught by `the_unit_month_is_seeded_from_the_control_plane`
    (`aws` reads 999999 instead of 2145); M52-2 (the month check removed) caught by
    `a_seed_for_another_month_is_skipped` when planted inside `seed_month` itself (`Applied` where
    `OtherMonth` was expected); the redundant check in `apply_unit_months` duplicates it and is
    not independently observable through `a_row_without_a_month_is_skipped_and_counted`, since
    `seed_month`'s own check still catches an unmatched row; M52-3 (`seed_month` writes
    `s.reserved` instead of `s.spent`) caught by
    `a_seed_for_the_current_month_is_the_units_committed_spend` (`spent` reads 0) and
    `a_later_reservation_is_refused_at_the_seeded_tally` (`Err.spent` reads 0); M52-4 (the
    unreachable arm panics instead of warning) caught by
    `a_control_plane_that_cannot_be_reached_at_startup_leaves_the_month_at_zero_and_warns_once`
    (the test itself panics, which is cargo reporting the test binary dying, loudly either way);
    M52-5 (the INFO line deleted) caught by `the_unit_month_is_seeded_from_the_control_plane`
    (`left: 0 right: 1` on the `SEEDED` line count); M52-6 (the WARN line deleted) caught by
    `a_control_plane_that_cannot_be_reached_at_startup_leaves_the_month_at_zero_and_warns_once`
    (`left: 0 right: 1` on the `NOT_SEEDED` line count); M52-7 (`main.rs` seeds only capped units,
    or not at all) is not reachable by a unit test, held by reading the diff, the live check is
    the appliance run and it is not re-run here.
    Scenarios: `features/the-unit-month-survives-a-restart.feature`, six, each bound. Not a
    script gate: the wiring in `main.rs` is held by reading and by the appliance run, not by a
    test)*

53. **Telemetry that cannot reach the control plane is queued and replayed in order, and the
    outage is said once at each end.** `CloudSink::ship` dropped a batch whose `send()` returned
    `Err` after one debug line, so an outage of the control plane cost the org exactly the spend
    made during it, silently. Measured 2026-09-17 on the appliance proving run (tokenfuse#294):
    `tokenfuse-cloud` stopped for about 40 s, three calls served (`200`, allowed by the policy
    plane), and after it came back `/v1/units` for the unit stayed at 72 calls while forty later
    calls raised it to 112; the log said nothing in that window.

    A push is now one of three things. Accepted: nothing said, as before. Refused (any status the
    control plane answers with, 5xx included): dropped and reported once per status, invariant 13
    byte for byte, never queued. Unreachable (`send()` returned `Err`: refused connection, reset,
    closed before the answer, DNS, or `PUSH_TIMEOUT`, 10 s, elapsed): the batch goes into an
    in-memory `VecDeque` of `QUEUE_CAP` (10 000) records, oldest dropped first past the cap. While
    the queue holds anything, every new batch is appended behind it so replay stays in order; a
    batch that failed on the fast path goes to the FRONT, because it was taken while the queue
    was empty and so before everything appended since. One drainer at a time
    (`compare_exchange` on a flag) pops `BATCH`-sized chunks from the front, POSTs each, and on
    the first transport failure puts the chunk back at the front and stops; a refusal during
    replay drops that chunk and goes on, because the plane is answering. The drain is attempted
    on every `ship` and every `flush`, so the 2 s flush tick in `main.rs` is the retry cadence.
    `record()` and `flush()` stay sync: two std mutexes, a spawn, and the queue's lock is never
    held across an await, so the request path never waits for the network (invariant 13's tests
    hold that the refusal path is unchanged; the timing guard below holds the rest).

    Sizing, read off the code rather than chosen: a `CallRecord` is 272 bytes of struct plus its
    strings, about 0.5 KiB, 4.5 KiB with a 4 KiB chain, so the cap is about 5 MB and at most
    about 45 MB; in time, 26 s at BENCHMARKS.md's 384 req/s ceiling on a 2 vCPU box, 100 s at 100
    calls/s, 17 minutes at 10 calls/s, days at the appliance's rate; the measured 40 s outage
    fits at up to 250 calls/s. Three lines, once per outage: WARN when records start being
    queued (naming the cap and the error), WARN at the first drop (naming the count), INFO when
    the queue is empty again (replayed and dropped counts); every further attempt and drop of the
    same outage logs at debug, the shape invariant 13 set. `@decided 2026-09-18`: a status answer
    is a refusal, warned once per status, never queued; no agent-event type for the sink (SPEC
    6.1, it has no agent subject).

    **Where it says nothing.** `/v1/ingest` has no idempotency key, so a batch whose POST reached
    the plane and whose answer was lost (the timeout case) is counted twice on replay; a restart
    loses the queue, and the Parquet trace is the durable record; batches already in flight when
    an outage begins may replay in either order relative to each other, which is the order the
    fast path never promised; the drain is single file, so a slow plane bounds replay at `BATCH`
    per round trip; a chunk refused during replay is counted in neither figure, invariant 13's
    line is its report; the cap and both timeouts are constants, and making any of them a
    variable is a `components.json`, `tests/it/manifest.rs` and `compat/1.0.json` decision not
    taken here.
    *(tests: `cloudsink::tests`: `records_pushed_during_an_outage_arrive_in_order_after_recovery`,
    `one_transition_line_per_outage`, `the_cap_drops_the_oldest_and_says_so_once` (10 025 records
    against the real cap), `a_refusal_is_never_queued`,
    `a_push_that_never_gets_an_answer_is_bounded_and_queued`,
    `a_drain_that_fails_midway_keeps_the_rest_in_order`,
    `record_and_flush_return_without_waiting_for_the_control_plane` (2 s bound against a 10 s
    stall), and the five invariant-13 tests unchanged; the control plane in these is a raw TCP
    stub that can close a connection before answering, which no handler can. Red first,
    @measured `cargo test -p tokenfuse-gateway --lib cloudsink::tests::trimmed` 2026-09-18: a
    trimmed form of the order test (`queued()` replaced by a fixed 200 ms sleep, since `queued()`
    is an API this change adds) panicked `timed out waiting for every record to arrive` against
    the commit-1 tree, zero bodies received: the batches were silently dropped, as invariant 13
    always did for an unreachable push; the seven real tests each name `queued()` or
    `with_options` and are red by compile at that same tree. Mutants, @measured 2026-09-18:
    M53-1 (`drain()` body replaced by `return`, never drained) caught by
    `records_pushed_during_an_outage_arrive_in_order_after_recovery` (times out, 0 received);
    M53-2 (LIFO: `pop_front_chunk` drains from the back) caught by the same test's in-order
    assertion and by `a_drain_that_fails_midway_keeps_the_rest_in_order`; M53-3 (the cap never
    trips, `truncate_front` returns 0) caught by `the_cap_drops_the_oldest_and_says_so_once`
    (times out waiting for the queue to settle at the cap); M53-4 (drops not reported,
    `note_dropped` a no-op) caught by the same test (times out waiting for the debug-level drop
    line); M53-5 (a refusal queued, either `Refused` arm calling `push_front_capped`) caught by
    `a_control_plane_that_refuses_every_batch_is_reported_once`, which never completes (the
    refused chunk is popped, refused, and requeued forever); M53-6 (the transition line per
    attempt, the `outage.swap` guard removed) caught by `one_transition_line_per_outage` (3 WARN
    lines, not 1); M53-7 (`flush()` loses its `self.drain()`) caught by the same test (times out
    waiting for the drained line); the order test does not reliably catch M53-7 on its own in
    this implementation, because the preceding push already leaves a drain task in flight that
    happens to pick up the reconnect, which is read from the run rather than assumed. Scenarios:
    `features/telemetry-survives-a-control-plane-outage.feature`, six, each bound. Not
    a script gate)*

54. **The unit's owner rides the telemetry the gateway already pushes, and the control plane's
    owner view reads it before the chain.** `RunAgg.owner` was filled from one source, the root
    `user://` of the caller-declared `x-fuse-on-behalf-of` chain, and the identity map's
    `units[].owner` was parsed and dropped (`WireUnit` omitted it on purpose). Measured 2026-09-17
    on the appliance proving run (tokenfuse#295): both maps named an owner per unit; after 272
    calls across four agents `GET /v1/owners` returned one row, `unassigned`, and the console's
    Money view the same, while `/v1/units` attributed every call.

    `IdentityMap` now keeps `units[].owner` (blank normalised to absent, a present value verbatim,
    the `created` rule) and hands `unit_owners()` to the sink once at startup. The sink pushes
    each record as `WireRecord`, the `CallRecord` flattened plus `owner`, so the JSON gains one
    additive key beside the sixteen and the trace's shape is untouched (`@decided 2026-09-18`:
    no Parquet column, `compat/1.0.json` unchanged, invariant 38's 116 construction sites
    untouched). The control plane's ingest DTO gains `owner` with `#[serde(default)]`, and the
    fold reads it first: `@claude 2026-09-18`, the row's owner is operator configuration resolved
    server-side, the chain is a header the caller writes and the plane cannot tell a proven chain
    from a claimed one on the wire (invariant 15's reason), so the chain fills the gap and never
    overrides. A deployment naming no unit owner pushes `owner: ""` on every record and
    aggregates exactly as before: the three owner tests that predate this are that proof.

    **Where it says nothing.** Across the calls of one run the last non-empty row wins, as for
    `unit` and `agent_id`, so a run whose calls resolve to two units with different owners lands
    under the later one; a run whose calls carried no unit owner still answers to the chain's
    root human, as before. The field is not a Parquet column, so `tokenfuse sql` and
    `focus-export` do not see it (the identity map is the source there). The map is loaded once,
    so an owner changed in the file reaches the wire at the next restart, like every other map
    change. `http.rs`'s `/v1/owners` description names both sources; nothing generated from the
    spec lives in this repository (CI validates and uploads it, the dashboard has no generated
    client), and an external client sees an optional string.
    *(tests: `identitymap::tests`: `a_units_owner_is_kept_verbatim`,
    `a_blank_owner_normalizes_to_absent`,
    `owner_absent_on_an_old_map_is_none_and_unit_owners_is_empty`; `cloudsink::tests`:
    `the_wire_record_carries_the_units_owner_beside_every_existing_field` (seventeen keys, the
    sixteen equal to the record's own serialisation),
    `a_unit_without_an_owner_and_a_record_without_a_unit_carry_an_empty_owner`; `cloud::store`:
    `deserializes_owner_and_defaults_it_for_an_older_gateway`,
    `a_row_carrying_a_unit_owner_lands_under_it_in_owners`,
    `a_row_without_a_unit_owner_falls_back_to_the_chains_root_human`,
    `the_units_owner_outranks_the_callers_chain`, and the three existing owner tests green. Red
    first, @measured `cargo test -p tokenfuse-cloud --lib` and `cargo test -p tokenfuse-gateway
    --lib` 2026-09-18: `a_row_carrying_a_unit_owner_lands_under_it_in_owners` at `da0fa34` reads
    `left: "unassigned" right: "user://customer.example/platform-lead"`;
    `the_units_owner_outranks_the_callers_chain` reads `left: "user://acme/alice" right:
    "user://customer.example/finops-lead"`; the rest are red by compile (`no method named
    unit_owner`/`unit_owners` found for `IdentityMap`; `use of undeclared type HashMap` and `wire
    not found in this scope` in `cloudsink.rs`; `no field owner on type store::CallRecord`).
    Mutants, @measured 2026-09-18: M54-1 (`wire` ignores the map, `owner: ""` always) caught by
    `the_wire_record_carries_the_units_owner_beside_every_existing_field`; M54-2 (the fold reads
    the chain first) caught by `the_units_owner_outranks_the_callers_chain`; M54-3
    (`#[serde(flatten)]` removed, the record nests under `rec`) caught by the same test's 17-key
    count (`left: 2 right: 17`); M54-4 (`#[serde(default)]` removed from the DTO field) caught by
    `deserializes_owner_and_defaults_it_for_an_older_gateway` and the existing
    `deserializes_without_agent_passport_fields_for_backward_compat` (both refuse to parse
    `{"run_id": "r1"}`, `missing field owner`); M54-5 (`main.rs` drops `.with_unit_owners(..)`) is
    not reachable by a unit test, held by reading the diff, not re-run here. Scenarios:
    `features/the-unit-owner-reaches-the-control-plane.feature`, four, each bound. Not a script
    gate: `main.rs` handing the map to the sink is held by reading, not by a test)*
55. **Usage is read from SSE events, not from lines.** (Numbered 55 because two sibling changes in flight from the same base on 2026-09-18 take 52 to 54 and 60; the number is the only thing the three share.) An SSE event's data is its `data` fields' values joined with LF, and no rule says any one line is a JSON document on its own; `UsageParser::finish` parsed each `data:` line as one, so an event carrying its usage object across two lines lost the object while the lines that did parse kept their figures, and the settlement was `Parsed` rather than the estimate (F06 of the 2026-09-18 money-path review, @measured by the review at 80e0d42 and again here at `da0fa34`: the Anthropic door on `claude-sonnet` consuming a `message_delta` split across two `data:` lines settled 30 micro-USD against 15030, the whole output cost gone with nothing to say so). Since 2026-09-18 `finish` reads the buffered body as an event stream first, by the WHATWG event-stream grammar (`split_sse_events`, `provider.rs`): a line ends at CRLF, LF or CR; a line starting with `:` is a comment; the field is the text before the first colon and the value the text after it with exactly one leading space removed; a `data` field appends its value and an LF to the data buffer; `event`, `id`, `retry` and every other field leave the buffer alone; a blank line dispatches the buffer less its trailing LF, and a buffer that is then empty dispatches nothing. Each dispatched event is one JSON document, handed once to `merge_usage` and once to `ToolCallCounter::observe_streaming`; an event whose whole data is `[DONE]` is OpenAI's sentinel and is skipped; an event that does not parse is skipped, its siblings are not. A body in which no `data` field appears is one JSON document, as before. Two departures from the browser algorithm, `@fable` 2026-09-18, both in the direction of not losing an event: a final event the body ends without a blank line for IS dispatched, because at end of body nothing can follow it, a provider that omits the last blank line is a shape the line parser accepted, and on the Anthropic wire that last event is the `message_delta` carrying the cumulative `output_tokens`, exactly the figure F06 loses; and a `data:` line whose JSON does not parse is skipped rather than failing the body, because the events that did parse are real money and settlement already has its own rule for a body that reported nothing (invariant 43). A body cut by the cap is `truncated` and nothing parsed from it is priced or recorded, whatever the splitter made of the cut event (invariant 38: `settle_amount`'s first branch runs before it looks at the usage). The MCP live-scan client's own frame reader (`mcpclient::parse_sse_frames`) calls the same splitter rather than keeping its copy of the rules. The OpenAI netting state the same review found broken in one order (F05) is invariant 45's text, amended the same day.

    **Where it says nothing.** No real Anthropic or OpenAI stream has been observed carrying a multi-line `data` event; both emit one compact line per event as far as anyone here has measured, so this closes a contract, not a reproduced loss. An event whose JSON fails to parse is skipped silently, with no counter and no log line; a stream whose usage event an intermediary broke into non-JSON pieces settles on whatever else parsed, or on the estimate. The parser is still buffered (`CAP`, invariant 38); an incremental SSE parser is out of scope. `event:` names are read by nobody, so a provider that put usage under an event type with an empty `data` is one nothing here can price. Leading whitespace before a field name is stripped before the name is compared, as the line parser always did (no provider is known to indent, and a test pins the tolerance); a whitespace-only line is a field line with an empty name, not a blank line, so it never dispatches or splits an event.
    *(tests: `crates/gateway/tests/it/codex_money_review.rs::codex_f06_multiline_sse_usage_is_not_silently_partial`, the review's probe verbatim, and its two F05 siblings beside it; `provider::tests`: `a_multi_line_data_event_is_one_document`, `a_multi_line_openai_usage_event_is_one_document`, `crlf_endings_frame_events_like_lf`, `a_cr_only_body_frames_events`, `a_comment_line_inside_an_event_does_not_split_it_and_one_between_events_is_not_data`, `data_with_no_space_after_the_colon_is_data`, `data_with_two_spaces_keeps_the_second_space`, `event_id_and_retry_lines_do_not_touch_the_data`, `an_empty_data_event_is_not_dispatched_but_marks_the_body_sse`, `a_body_ending_without_the_final_blank_line_still_dispatches_its_last_event`, `an_event_whose_joined_json_fails_is_skipped_and_its_siblings_are_not`, `done_as_the_whole_data_of_an_event_is_the_sentinel_and_drops_nothing_else`, `an_event_cut_by_the_cap_is_truncated_and_nothing_parsed_from_it_is_priced`, `a_body_split_at_random_offsets_with_any_line_ending_parses_identically` (200 seeds, three line endings, random chunking), `hostile_sse_bodies_never_panic` (200 seeds, a 1 MiB comment line and a 1 MiB unterminated data line among them), `an_indented_data_line_is_still_a_data_field`, `a_whitespace_only_line_is_a_field_line_not_a_blank_line`. Red first, @measured `cargo test -p tokenfuse-gateway --test codex_money_review codex_f0` and a temporary integration test file exercising the public `UsageParser` API against `da0fa34` (the splitter is `pub(crate)`, so the struct-level assertions below are compile-red there and are named as such), 2026-09-18 at `da0fa34`: `codex_f06_multiline_sse_usage_is_not_silently_partial` panicked `left: Microusd(30) right: Microusd(15030)`; `a_multi_line_data_event_is_one_document` `left: 0 right: 1000`; `a_multi_line_openai_usage_event_is_one_document` `left: 0 right: 822`; `crlf_endings_frame_events_like_lf` `left: 0 right: 1000`; `a_cr_only_body_frames_events` `left: 0 right: 10`; `a_comment_line_inside_an_event_does_not_split_it_and_one_between_events_is_not_data` `left: 0 right: 1000` (its guard half green both sides); `data_with_no_space_after_the_colon_is_data` `left: 0 right: 10`; `data_with_two_spaces_keeps_the_second_space`'s `UsageParser` half is a held control (green already: the old `.trim()` swallowed any number of leading spaces), its `split_sse_events` half compile-red; `event_id_and_retry_lines_do_not_touch_the_data` `left: 0 right: 1000`; `a_body_ending_without_the_final_blank_line_still_dispatches_its_last_event` `left: 0 right: 1000`; `an_event_whose_joined_json_fails_is_skipped_and_its_siblings_are_not` `left: 0 right: 5`; `done_as_the_whole_data_of_an_event_is_the_sentinel_and_drops_nothing_else` `left: 0 right: 1000` on the first `[DONE]` form; `an_event_cut_by_the_cap_is_truncated_and_nothing_parsed_from_it_is_priced` `left: 0 right: 10` (the multi-line head); `a_body_split_at_random_offsets_with_any_line_ending_parses_identically` failed at its first seed, `ParsedUsage { usage: Usage { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, .. }, .. }` against the expected 10/1000/300, seed=1265663257694863673 ending="\r"; `an_indented_data_line_is_still_a_data_field`'s `UsageParser` half is a held control (green already), its `saw_data_field` half compile-red; `a_whitespace_only_line_is_a_field_line_not_a_blank_line` `left: 0 right: 10`; `an_empty_data_event_is_not_dispatched_but_marks_the_body_sse` and `hostile_sse_bodies_never_panic` name `split_sse_events`/`SseEvents`, absent at `da0fa34`, and are red by compile, the weaker form invariant 46 already accepts. Mutants, @measured 2026-09-18, each planted after the fix and reverted: M1 the LF join replaced by a buffer reset, caught by `codex_f06_multiline_sse_usage_is_not_silently_partial` (`left: Microusd(30) right: Microusd(15030)`, also the teeth case below); M2 `prompt_tokens_details`/`completion_tokens_details` dropped from the shape test, caught by `codex_f05_inv45_details_only_chunk_is_not_discarded` (`left: Microusd(2375) right: Microusd(2215)`); M3 the gross prompt written from the current object instead of the state, caught by `codex_f05_inv45_cached_details_in_a_later_chunk_are_netted_once` (`left: Microusd(2535) right: Microusd(2215)`); M4 a comment line dispatches, caught by `a_comment_line_inside_an_event_does_not_split_it_and_one_between_events_is_not_data` (`left: 0 right: 1000`; the plain deletion of that arm is EQUIVALENT under `split_once`, an empty field name being read by nothing, and is recorded as such rather than claimed caught); M5 `\r` no longer a line end, caught by `a_cr_only_body_frames_events` (`left: 0 right: 10`); M6 the one-space rule widened to `trim_start`, caught by `data_with_two_spaces_keeps_the_second_space` (`left: ["...prompt_tokens...10}}"] right: [" ...10}}"]`); M7 `[DONE]` made a parse failure that drops every event before it, caught by `done_as_the_whole_data_of_an_event_is_the_sentinel_and_drops_nothing_else`, `parses_anthropic_sse_usage`, `parses_openai_sse_usage` and one of the four router tests in `tests/it/no_usage_stream_settles_on_the_estimate.rs`; M8 the unterminated-final-event dispatch deleted, caught by `a_body_ending_without_the_final_blank_line_still_dispatches_its_last_event` (`left: 0 right: 1000`); M9 `saturating_sub` replaced by `wrapping_sub`, caught by the existing `an_openai_cached_count_past_the_prompt_count_nets_to_zero_not_wraps` (`left: 18446744073709551566 right: 0`); M10 the empty-after-pop guard dropped from `dispatch`, caught by `an_empty_data_event_is_not_dispatched_but_marks_the_body_sse` (`left: SseEvents { events: ["", ""], .. } right: SseEvents { events: [], .. }`); M16 (A1) the field-name trim removed, caught by `an_indented_data_line_is_still_a_data_field` (`left: 0 right: 10`); M17 (A1) the whole line trimmed before the blank-line check, caught by `a_whitespace_only_line_is_a_field_line_not_a_blank_line` (`left: 0 right: 10`). Scenarios: `features/usage-is-read-from-events-not-lines.feature`, 9, each bound (`features-are-bound.sh`: 258 scenarios / 301 bindings, 0 broken). Not a script gate: the rule is the splitter under `cargo test`; one case in `scripts/gates-have-teeth.sh` plants a `data` field that replaces the buffer instead of appending to it and requires the review's probe to go red.)*
60. **A run that goes quiet is an incident, once, and the floor is the run's own cadence.**
    (Numbered 60 because two sibling changes in flight from the same base on 2026-09-18 take 52 to
    59; the number is the only thing they share.) Every detector in `crates/cloud/src/store.rs`
    fired on a record ARRIVING: a block, a loop repeat, a burst, a crossing. A node killed mid-run
    sends no record. Measured 2026-09-17 on the appliance proving run (tokenfuse#296): a customer
    agent's node was killed at step 7 of a 60-call run, `/v1/runs` kept the run at step 7 with a
    stale `last_seen`, nothing reached the bus at 5 s or at 60 s, and no incident was raised; the
    same when the node dropped packets for 40 s. The plane whose job is to say what a run did said
    nothing when a run stopped doing anything.

    `run_stalled` is the one detector that fires on ABSENCE, so it cannot live in `ingest_at`: the
    ingest remembers a cadence (`StallState`: the newest stamp, the longest gap between calls, the
    call count, whether the newest call said the run was over), and a sweep on the wall clock every
    10 s (`Store::sweep_stalled`, spawned by `main` only when the detector is on) asks the
    question. The predicate, in the words an operator reads: a run this process has seen calling at
    least twice, not killed, whose newest call was neither a known refusal nor tagged with an
    outcome, and with no `run_stalled` incident already, is stalled when it has made no call for
    `TOKENFUSE_CLOUD_STALL_MINUTES` (default 5, `0` off) and for longer than the longest gap between
    any two of its own calls. Floor plus own baseline is invariant 10's shape: a run that pauses
    ten minutes by habit is not called stalled at five. Two calls because a cadence needs two
    points. Once per run, the incident's own existence being the edge marker exactly as
    `budget_threshold`'s is (invariant 7), persisted in the snapshot, never re-armed when the run
    moves again: a slow run would otherwise raise one stall per pause, which is invariant 18's
    failure by another road. `medium`, fixed rather than `severity_from_magnitude`: at the
    transition the silence is always within one tick of the line, so a ladder would measure the
    tick, and there is never a later trip to measure.

    **The Cloud never learns that a run finished.** No reservation state reaches it
    (`Ledger::close_run` is called only by tests); only `CallRecord` batches do. So a run that ends
    WITHOUT an outcome tag and without a refusal is indistinguishable from a stall and IS reported,
    exactly once, after the floor plus its own longest gap. That is the accepted false positive of
    this detector, and what bounds it: the floor, the run's own habit, the once-per-run guard, and
    the `medium` band, which asks a person to look and not to act. A run that tags its final call
    (`x-fuse-outcome`, docs/outcomes) or whose last call the gateway refused is not reported, and
    the newest record decides: a refused call followed by an allowed retry is a run that continues.

    **Where it says nothing.** The stall map is in memory and not in the snapshot, on purpose: a
    persisted copy would make the first sweep after a restart report every retained run that
    finished normally while the plane was down, thousands at once. The price is that a run
    mid-flight at a restart is unwatched until this process sees two of its calls. The incident
    fires up to one tick (10 s) after the floor, and the silence it reports is what was measured.
    A record's stamp is capped at the plane's clock at arrival, so a forged future stamp cannot
    hold the detector off; a forged OLD stamp raises a stall at the next sweep, once, and the
    summary shows the stamp. An out-of-order record counts the call and moves nothing else. An
    incident evicted by `MAX_INCIDENTS_PER_ORG` re-arms the guard for that run, the same bounded
    over-count `budget_breaks` accepts. An orchestrator waiting on a child is quiet by design and
    is reported once. A run evicted from the run map is not reported at all.
    The type reached the wire in the second commit of this change: `EventType::RunStalled`
    (medium), `contracts/tokenfuse-constants.json` regenerated to 20 event types, the sweep's
    export loop mapping the kind; landed after agent-passport SPEC 6.2's tokenfuse row gained
    `run_stalled` (medium) and `trailryx-agentevent` named it, invariant 42's order (estate-gates
    C4 and C8 green at every step).
    *(tests: `store::tests::a_run_silent_past_the_threshold_is_stalled_once_and_not_again`,
    `a_run_that_moved_again_is_not_stalled`,
    `a_stall_is_not_re_raised_when_the_run_moves_and_goes_quiet_again`,
    `a_stall_threshold_of_zero_turns_the_detector_off`,
    `a_run_with_one_call_has_no_cadence_and_is_not_stalled`,
    `a_run_whose_last_call_was_refused_is_stopped_not_stalled`,
    `a_run_that_tagged_its_outcome_ended_and_is_not_stalled`,
    `a_run_that_pauses_by_habit_is_not_stalled_at_the_floor`, `a_killed_run_is_not_stalled`,
    `the_stall_incident_names_the_run_the_agent_the_last_call_and_the_silence`,
    `an_unattributed_stalled_run_is_on_the_console_with_no_agent_invented`,
    `a_stalled_run_is_exported_as_an_agent_event`,
    `a_stalled_run_without_an_attributed_agent_is_skipped_never_invented`,
    `a_restart_does_not_raise_a_stall_for_a_run_it_never_watched`,
    `an_out_of_order_record_counts_the_call_and_moves_nothing_else`,
    `the_stall_map_is_bounded_by_recency_not_by_panic`,
    `a_forged_future_stamp_does_not_hold_the_detector_off`,
    `a_hostile_record_stream_never_panics_and_never_double_reports` (200 seeded rounds),
    `stall_minutes_env_zero_is_off_blank_is_default_and_junk_is_refused`,
    `the_sweep_task_is_spawned_only_when_the_detector_is_on`;
    `push::tests::a_stalled_run_pushes_went_quiet_not_running_hot`;
    `tests/it/run_stalled.rs::a_stalled_run_is_listed_on_the_incidents_endpoint_for_a_viewer`,
    `a_stalled_run_reaches_the_sse_stream`; `agent_event::tests::run_stalled_is_on_the_wire_at_medium`.
    Red first, @measured `cargo test -p tokenfuse-cloud`
    2026-09-18 against the tree with the sweep and the fold stubbed to no-ops:
    `one incident at the floor: left: 0 right: 1`; `not again while the silence holds:
    left: 0 right: 1`; `a retry that was allowed re-opens the run: left: 0 right: 1`; the
    outcome/unknown-decision pair `left: 0 right: 1`; `longer than its own longest gap:
    left: 0 right: 1`; `the stall itself` (an `.expect` panic, nothing to pop); the
    unattributed run and the console-and-stream test each `left: 0 right: 1`; the restart
    test `left: 0 right: 1`; the out-of-order test `left: 0 right: 1704067205000`; the
    recency-bound test `the newest run is still watched`; the forged-stamp test
    `left: 0 right: 1`; the hostile sweep's deterministic tail `left: 0 right: 1`; the five
    guards that assert nothing fires (a run that moved, the zero floor, a one-call run, a
    killed run, the hostile stream's no-panic half) are green on both sides by construction and
    are each proven by a named mutant. Mutants, each caught by name: the floor comparison
    inverted, the once-per-run guard removed, the `ended` gate removed, the longest-gap
    comparison removed, the two-call requirement weakened, the kill gate removed, the dirty
    flag not set, the cap removed, the future-stamp cap removed, `load` seeding the map, a
    late record walking the newest stamp back, the off gate removed, the silence measured from
    the first call, the `run_stalled` export arm removed, and the wire type's severity moved to
    high. Scenarios: `features/a-run-that-goes-quiet.feature`, eight, each bound.
    Not a script gate: the rule is a predicate, held by `cargo test`.)*

61. **Shadow tool pruning measures and never modifies.** (Numbered 61, after 60, because
    56 to 59 stay reserved, the gap earlier branches numbered in advance and did not use.)
    A `deny_tool` hit today refuses the whole call once a denied tool is merely OFFERED to
    the model; nothing removes the denied tools and forwards the rest, and nothing measured
    how many input tokens are spent on schemas of tools an agent may never use.
    `TOKENFUSE_TOOLS_PRUNE=off` (default) or `shadow`; any other value is `off` plus one
    warn line naming the value (`defaults::tools_prune_mode_from`). Shadow only: with the
    wardryx hook on (any mode, not only `shadow`), the request declaring at least one tool
    and naming its agent in `x-fuse-agent-id`, one `POST /v1/filter-tools` call (cached like
    `decide`, keyed `(agent_id, sorted tool-set hash)`, same TTL) asks which of the declared
    tools wardryx's `deny_tool` rule would deny; for those tools, the estimated input tokens
    of their schemas, by the gateway's own estimator (`estimate::CHARS_PER_TOKEN`, made
    `pub(crate)` rather than retyped, per invariant 14's lesson one crate over).
    `core::taint::declared_tool_defs_in` is `declared_tool_names_in`'s same traversal of
    both wire shapes, paired with the byte length of each declared tool's whole element
    (`serde_json::to_string`).

    **The forwarded body is byte-identical, whatever this setting and the wardryx mode
    are.** Nothing in the wardryx hook, the measurement or the record touches `request`
    after it is parsed; the three Parquet columns (`tools_offered`, `tools_would_prune`,
    `pruned_schema_tokens_est`, nullable `UInt32`/`UInt32`/`UInt64`, appended last per
    invariant 6) and the response header `x-fuse-tools-would-prune`
    (`<tools_would_prune>;est_tokens=<...>`, only when a measurement succeeded) are
    read-side additions only. The three columns are `None` together whenever nothing was
    measured, never zero: the setting off, the wardryx hook off, no tool declared, no agent
    named, or the `filter-tools` call failing all leave `None`, while a clean answer that
    denies nothing is the real `Some(0)`. Every one of the 116-plus `CallRecord`
    construction sites sets the three fields, `None` where nothing was measured; the one
    site that measures anything is `SettleGuard::record_row`, fed from `CallAttribution`,
    filled once at the wardryx hook in `proxy::messages`.

    **Bytes are summed, then divided once.** The estimate divides the byte total of the
    denied schemas by `CHARS_PER_TOKEN` a single time, the way `estimate_cost` divides a
    whole body, rather than truncating each tool and summing what is left, which loses up
    to three bytes per denied tool before the sum. The money path's rule, one grain per row
    and rounding once at the aggregate, applied to an estimate.

    **No subject, no question.** A request with no `x-fuse-agent-id` is not measured and
    no `filter-tools` call is made: wardryx answers such a question `400 agent_id is
    required`, so asking it is a round trip that cannot succeed, and its failure would spend
    the once-per-process warning below on a request shape rather than on an outage. The
    decide call beside it keeps its own rule (shadow observes with whatever attribution it
    was given).

    **A wardryx that predates the route is named once, not per call.** A 404 on
    `/v1/filter-tools` is its own error kind (`WardryxError::FilterRouteNotFound`), distinct
    from a transport failure, a body that will not decode, or any other non-2xx status (the
    last of these added beyond the letter of the plan: a 500 with a small JSON body that
    happens to parse into the wire shape's all-optional fields would otherwise read as a
    clean, empty answer rather than an outage, so any status outside 2xx that is not 404 is
    also refused before decoding). That other status was reported as `Transport` until
    2026-09-24 and is `WardryxError::Refused` since, the kind `decide` reports (invariant
    19), so the warning names the status and wardryx's own message and no longer says the
    request failed. Both kinds warn at most once per process lifetime
    (`Wardryx::warned_filter_not_found`, `warned_filter_other`, two `AtomicBool`s), and the
    404 line says in words that this wardryx has no `/v1/filter-tools` route and shadow
    pruning measures nothing, so an operator reads why rather than guessing from a generic
    transport message.

    **The Cloud telemetry wire does not carry the three columns.** `cloudsink::WireRecord`
    flattens `CallRecord` onto the wire wholesale (`#[serde(flatten)]`), so a new pub field
    on `CallRecord` would reach `/v1/ingest` by construction; the three new fields carry
    `#[serde(skip_serializing)]` instead, kept off the wire explicitly rather than by the
    accident of nobody adding a fourth column there yet. The existing field-count tests
    (`the_wire_record_carries_the_units_owner_beside_every_existing_field` and its
    siblings) stay green unchanged, which is the point: this wave adds nothing to what the
    control plane sees.

    **`TOKENFUSE_TOOLS_PRUNE` is read once, in `serve` only.**
    `scripts/both-processes-configure-the-same-doors.sh` discovers doors by
    `<Type>::from_env(` calls, and this setting is read by a plain function
    (`defaults::tools_prune_mode_from_env`, the same shape as
    `dlp_mode_from_env`/`require_run_id_from_env` beside it), so it is not one of that
    gate's discovered subjects and needed no `process-local:` comment to pass it; the reason
    it belongs in `serve` alone and not `mcp_broker` is stated anyway, at the call site: the
    broker forwards no model request, so there is nothing here for it to measure. What the
    broker does with the same `/v1/filter-tools` answer on a `tools/list` follows
    `TOKENFUSE_WARDRYX_MODE` instead, through the same cache (invariant 146).

    **Where it says nothing.** The measurement waits for its call on the request path, so
    while the PDP is not answering a request in shadow pays the timeout twice, once for
    `decide` and once for `filter-tools`; a failure is never cached, and the two calls are
    not made concurrently. The filter cache, like the decide cache beside it, is bounded by
    its TTL on read and by nothing on write: an entry is replaced, never evicted, so a
    caller able to vary the agent id or the tool set grows it for the life of the process.
    The warning for a failure other than 404 is once per process lifetime, so a second
    outage after a recovery shows only as `None` in the three columns, not in the log. A
    tool declared twice, or one element carrying both an Anthropic `name` and an OpenAI
    `function.name`, is counted twice in `tools_offered` and priced twice if denied, the
    traversal `declared_tool_names_in` already had. The measurement is taken before the
    budget checks, so a call a budget then refuses carries none of it.

    Not a script gate: the rule is the wardryx hook's own code, held by `cargo test`.
    *(test: `core::taint::declared_tool_defs_in_reads_both_wire_shapes`,
    `declared_tool_defs_in_survives_hostile_shapes` (a 200-seed sweep over generated
    tool-declaration shapes); `gateway::defaults::tools_prune_is_off_when_nothing_is_configured`,
    `tools_prune_shadow_is_the_one_word_that_turns_it_on`,
    `an_unrecognised_tools_prune_value_is_off_not_a_guess`; nine in
    `crates/gateway/tests/it/shadow_tool_pruning.rs`: `off_makes_no_filter_call`,
    `shadow_pruning_never_changes_the_forwarded_body_anthropic` and `..._openai`,
    `shadow_records_the_tools_the_policy_would_remove`,
    `a_wardryx_without_the_route_is_named_once_and_measures_nothing`,
    `a_filter_outage_in_shadow_costs_only_a_warn_line`,
    `the_estimate_rounds_once_over_the_summed_bytes`,
    `shadow_with_no_agent_id_asks_nothing_and_measures_nothing`,
    `a_repeated_tool_set_is_answered_from_the_cache` and
    `the_cache_never_answers_for_another_agent_or_another_tool_set`. Red first: the four
    after `off_makes_no_filter_call` were run against the unfixed wiring (the wardryx hook's
    shadow-pruning call disabled behind a stub condition that still compiles), each failing
    for the reason it asserts, verbatim `left: None right: Some(3)` for the records test and
    `left: 0 right: 1` (or `2`) on the filter-call count for the other three;
    `off_makes_no_filter_call` passed on both sides, a guard held instead by mutant P5.
    The two added in review, @measured `cargo test -p tokenfuse-gateway --test
    shadow_tool_pruning` 2026-09-24 against the implementer's commit 38806d7:
    `the_estimate_rounds_once_over_the_summed_bytes` read `left: Some(16) right: Some(17)`
    and `shadow_with_no_agent_id_asks_nothing_and_measures_nothing` `left: 1 right: 0`.
    The two cache tests pass on the unfixed tree, because the cache was already there, and
    are held by mutants P9 to P11. Scenarios: `features/shadow-tool-pruning.feature`, five,
    each bound.

    Mutants planted in the product code and reverted: P1, shadow strips the denied tools
    from the forwarded body, caught by
    `shadow_pruning_never_changes_the_forwarded_body_anthropic`/`..._openai`; P2, an error
    records `Some(0)` instead of `None`, caught by
    `a_filter_outage_in_shadow_costs_only_a_warn_line`; P3, a 404 is treated as success
    with nothing denied, caught by
    `a_wardryx_without_the_route_is_named_once_and_measures_nothing`; P4, the estimate sums
    every declared tool instead of the denied ones, caught by
    `shadow_records_the_tools_the_policy_would_remove`; P5, `filter_tools` is called when
    the setting is off, caught by `off_makes_no_filter_call`; P6, `declared_tool_defs_in`
    reads only the Anthropic shape, caught by `declared_tool_defs_in_reads_both_wire_shapes`;
    P7, the estimate truncating each tool and summing, caught by
    `the_estimate_rounds_once_over_the_summed_bytes` (the red-first run above); P8, the
    filter question asked with no agent named, caught by
    `shadow_with_no_agent_id_asks_nothing_and_measures_nothing` (the same); P9, the filter
    cache never storing an answer, caught by `a_repeated_tool_set_is_answered_from_the_cache`
    (`left: 2 right: 1`); P10 and P11, the cache key dropping the agent or the tool set,
    each caught by `the_cache_never_answers_for_another_agent_or_another_tool_set`
    (`left: 2 right: 3`).)*
62. **A bearer credential is a door too, and it does not get to answer "is
    anyone else on the door" by itself.** (Numbered 62 because 56-59 are the
    unassigned gap invariant 44 already records and 61 is shadow tool
    pruning, merged the same day by a sibling branch, PR #321.) The MCP
    broker's two existing doors
    (`TOKENFUSE_MCP_KEYS`, `TOKENFUSE_MCP_CLIENT_IDS`) are both a caller
    PROVING something: a shared secret, or possession of a key. A
    vouchryx-issued Cross App Access (XAA, draft-ietf-oauth-identity-assertion-authz-grant-04)
    access token proves something too, by a signature this broker verifies
    offline (`tokenfuse_delegation::verify_access_token`, sharing
    `verify_delegation`'s decode path and `chain_of`), so it is a third door
    rather than a special case of either existing one, judged alone and
    before them (`Authorization: Bearer` presented with `x-fuse-key` or a
    `dpop` header is refused, two credentials).

    `@claude 2026-09-24`, a decision taken under delegated authority, open to
    reversal: a third door rather than folding XAA into one of the other two,
    for the reason above.

    Until this, `something_on_the_door` answered only for the first two, so
    a broker configuring XAA and nothing else answered `Admission::Open` to a
    caller presenting nothing at all, exactly the gap invariant 20 closed for
    the bearer-key door alone. `something_on_the_door` now counts XAA, and
    `Admission::Open` reached with XAA configured is itself a refusal at the
    one call site that judges it (`mcpbroker::handle`).

    **A delegation token is a chain proof, not a door credential, and does
    not open this door either.** `Authorization: DPoP <token>` plus a `dpop`
    proof (`chainproof::resolve`'s own mechanism, invariant 31) says WHOM a
    call acts for; it says nothing about WHETHER the call may be served at
    all. With XAA on and neither of the other two doors configured, a caller
    presenting only a delegation token still reaches the `Admission::Open`
    refusal above: `chainproof::resolve` is read only after `mcpdoor::admit`
    has already judged the request, never as a substitute for a door
    credential.

    **The record and the chain the PDP is told stay invariant 31's rule
    applied here, not a new one.** `chain_proven` comes from the signature,
    never from `x-fuse-on-behalf-of`; a declared chain that disagrees, by
    order or by set, is refused (`chainproof::same_chain`, made `pub(crate)`
    for this door to reuse rather than keep a second copy). Invariant 51's
    over-cap refusal (400 `on_behalf_of_over_cap`, one `identity_mismatch`
    event) holds on this door too, checked after the door judges the token
    and before the disagreement check, via `mcpbroker::declared_chain_or_refuse`,
    the one helper both branches of `handle` call.

    What is new is that `delegation_proof` MUST stay `None` for this door
    even though `chain_proven` is `true`: SPEC 5.2's proof is holder-bound
    (`jkt`, `minLength: 1` in both event schemas), a bearer token has no
    holder, and a record claiming one would be quarantined by agent-conform
    (invariant 35). Before this door existed, `chain_proven` and
    `delegation_proof.is_some()` were the same fact everywhere in
    `mcpbroker.rs` (`mcpbroker.rs`'s own non-XAA branch still derives
    `chain_proven` that way, correctly: a token verified through
    `chainproof::resolve` always carries a proof when proven). `proxy.rs`
    carries the identical derivation for the LLM path, untouched by this
    door: the LLM proxy is not an OAuth protected resource at this level, and
    `mcpdoor::admit` has exactly one call site, confirming it. For the XAA
    door, the two facts are now set independently, in one place
    (`mcpbroker::handle`'s XAA branch), rather than one derived from the
    other.

    Every 401 this broker gives while XAA is on carries `WWW-Authenticate:
    Bearer resource_metadata="..."` (added by `mcpbroker::unauthorized`, which
    wraps the shared `proxy::unauthorized_response` rather than changing it,
    so the LLM proxy's own two call sites are unaffected), naming
    `GET /.well-known/oauth-protected-resource` (RFC 9728) and its
    resource-path-suffixed twin, both served only while XAA is on; off, both
    404 exactly as before this door existed, because they are never
    registered.

    `TOKENFUSE_MCP_ACCEPT_XAA` (`off` the default, or `on`; anything else
    refuses to start) and `TOKENFUSE_MCP_RESOURCE` (required when XAA is on,
    an absolute https URL with no query or fragment; set while XAA is off
    refuses to start, the same set-but-unusable rule `TOKENFUSE_MCP_KEYS`
    already holds). XAA on requires `TOKENFUSE_DELEGATION_ISSUER` and
    `TOKENFUSE_DELEGATION_JWKS` already configured (the same issuer and key
    set the delegation door verifies against; `chainproof.rs`'s
    `base_config_from_values`, a pure function, is the one place issuer+JWKS
    are read and parsed, shared by `chainproof::from_env` and
    `xaadoor::from_env` rather than kept as two copies). This door itself
    never checks a proof and needs no origin, but the PROCESS does:
    configuring the issuer and JWKS also turns on the delegation door in the
    same broker, and that door refuses to start without
    `TOKENFUSE_DELEGATION_URL` (invariant 31's `htu` rule). @measured
    `tokenfuse mcp-broker` with `TOKENFUSE_MCP_ACCEPT_XAA=on`, the resource,
    issuer and JWKS set and `TOKENFUSE_DELEGATION_URL` unset, 2026-09-24: exit
    2 naming `TOKENFUSE_DELEGATION_URL`. So an operator turning XAA on sets
    that too, to the broker's own public origin. XAA on together with
    `TOKENFUSE_MCP_REQUIRE_PROOF` refuses to start, naming both: an operator
    who closed the bearer-key door on one axis cannot reopen a different
    bearer door on another. Both names are `experimental` in
    `compat/1.0.json`: the grant is an IETF draft, not a published RFC.
    *(test: `crates/delegation/src/lib.rs`'s `verify_access_token` suite
    (`an_access_token_verifies_and_names_its_agent` and eighteen refusal/shape
    tests, including a 200-case revocation sweep and a 200-case hostile-bearer-string
    sweep); `crates/gateway/tests/it/mcp_xaa.rs` (22 tests over the live HTTP
    door, including `the_resource_metadata_names_vouchryx`,
    `a_401_points_at_the_resource_metadata`,
    `a_vouchryx_token_is_attributed_to_its_agent`,
    `with_only_xaa_configured_a_call_with_no_credential_is_refused`,
    `with_xaa_on_a_delegation_token_alone_does_not_open_the_door`,
    `a_chain_over_the_cap_is_refused_at_the_xaa_door_too`,
    `the_bearer_scheme_is_case_insensitive`); `crates/gateway/src/xaadoor.rs`'s
    own suite (fourteen, every startup refusal as a pure-function test);
    `crates/gateway/src/chainproof.rs`'s `base_config_from_values` tests
    (seven); `mcpbroker.rs`'s own `something_on_the_door_counts_the_xaa_door`;
    `crates/gateway/tests/it/xaa_startup.rs` (two, the real binary, proving
    `main.rs` is actually wired to the checks above, the one thing none of
    the unit tests can see). Scenarios: `features/xaa-bearer-door.feature`,
    bound by `scripts/features-are-bound.sh`. Mutants, nine, each planted in
    the product code and reverted after: `aud` not checked
    (`a_token_from_another_issuer_or_for_another_audience_is_refused`,
    `an_empty_configured_resource_refuses_every_access_token`); `aud`
    compared by prefix (`an_audience_that_is_only_a_prefix_match_is_refused`);
    `cnf` bound token accepted (`a_bound_access_token_with_no_proof_is_refused`),
    widened in review to ANY `cnf` claim, not only `cnf.jkt`: a certificate-bound
    (`x5t#S256`, RFC 8705) or empty `cnf` is refused as `NoProof` too
    (`a_token_bound_by_any_confirmation_method_is_refused`, red first against
    ec7b3ed, where a certificate-bound token was accepted as bearer);
    `client_id` requirement dropped (`an_access_token_with_no_client_id_is_refused`,
    `an_exchange_token_is_refused_as_an_access_token`); revocation asked about
    the root only (`a_revocation_naming_the_agent_in_an_access_tokens_chain_refuses_it`,
    caught at its first seed); a failed XAA bearer falls through to `admit`
    (`a_failed_xaa_bearer_never_falls_through_to_a_valid_bearer_key`, isolated
    from the redundant two-credentials guard for the probe); `Admission::Open`
    reachable with only XAA on (`with_only_xaa_configured_a_call_with_no_credential_is_refused`);
    the `WWW-Authenticate` header dropped (`a_401_points_at_the_resource_metadata`);
    the default of `TOKENFUSE_MCP_ACCEPT_XAA` read as on
    (`xaadoor::tests::nothing_configured_is_off`,
    `a_resource_set_while_xaa_is_off_refuses_to_start`; the HTTP-level
    `xaa_off_leaves_an_authorization_bearer_request_exactly_as_before` does
    NOT catch this ninth one, because it builds `BrokerState` directly rather
    than through `from_env`/`from_values`, which is recorded here rather than
    quietly fixed by relabelling the mutant table).)*

    **Where it says nothing.** A revoked-and-reissued token replays for the
    rest of its own TTL (at most 300s, vouchryx's own cap): there is no
    replay cache on this path, the same asymmetry invariant 29 already
    records for the delegation door. The JWKS is static: a vouchryx key
    rotation needs a broker restart, same as `TOKENFUSE_DELEGATION_JWKS`
    always has. `scope` is carried into `VerifiedAccess` and read by nobody:
    no policy in this repository narrows by it yet. There is no `typ:
    at+jwt` check, because vouchryx does not set one on the token it issues
    (`internal/api/xaa.go`, read at the design stage; a follow-up once it
    does). The event record never carries a proof for this door, by design,
    not as a gap (see above), and one consequence is worth saying plainly: on
    the record, an XAA-admitted call and a call whose chain was only claimed
    in `x-fuse-on-behalf-of` look the same (the chain present, no
    `delegation_proof`); what differs is the PDP's decision, because only the
    PDP was told `chain_proven`. @measured end to end 2026-09-24 (vouchryx
    b4497d8, wardryx 6080bad with `deny_if_chain_unproven` on the agent, this
    broker, a mock MCP upstream): the same agent and tool through the static
    key door with a claimed chain was denied, through an XAA token allowed,
    and the two `tool_call` lines differ only in `decision` and `ts`, both
    `agent-conform -chain` PASS. Recording the access token's `jti`, `iss` and
    `client_id` beside the chain is an additive change to the event and a
    cross-repository decision (agent-passport SPEC 5.2 or 6.2), not made
    here. And the LLM proxy does not accept XAA: only the
    MCP broker publishes RFC 9728 metadata and only `mcpbroker::handle` reads
    `Authorization: Bearer` this way.

63. **A measurement feature does not cost every request by default.** `@decided
    2026-09-24`: the semantic cache defaults to off. It defaulted to shadow,
    which put `SemanticCache::get`'s single global `Mutex`, a `retain` sweep
    over the whole partition, and a linear cosine walk against every stored
    entry on every non-streaming eligible call whether or not an operator had
    ever configured `TOKENFUSE_CACHE` (issue #319: 79-92% of gateway CPU in
    `SemanticCache::get` under a 4-core load test, 50 agents at 177 req/s with
    403s where the cache off measured 1102 req/s). Unlike `TOKENFUSE_DLP`
    (invariant 17), this default carries no security argument for the
    stricter reading: it is `tools_prune_mode_from`'s (invariant 61) shape,
    a measurement with a cost attached, so it resolves to the SAFER value,
    off, not the more feature-complete one. An unrecognised value is also
    off, with one warn line naming it, the same posture as
    `TOKENFUSE_TOOLS_PRUNE`. `shadow` and `on` are unchanged and are one
    variable away.
    *(gate: `tokenfuse_gateway::defaults::cache_mode_from`, called from
    `main.rs`'s `serve()` in place of the inline match it replaced. Not a
    script gate: the rule is a pure function of `Option<&str>`, held by
    `cargo test`. test:
    `defaults::tests::cache_is_off_when_nothing_is_configured`, verified red
    against the unfixed default (`Shadow` in place of `Off`, everything else
    unchanged): `left: Shadow right: Off`; `every_named_cache_mode_is_honoured`
    pins `off`/`shadow`/`on`; `an_unrecognised_cache_value_is_off_not_a_guess`
    pins the typo case. Scenarios: `features/the-cache-defaults-off.feature`,
    three, each bound.

    **The unit tests above prove `cache_mode_from` is correct; they cannot
    prove `main.rs` actually CALLS it.** Reverting `serve()` to the old
    inline match (`_ => CacheMode::Shadow` for the unset case) would leave
    every one of them green, since they test the pure function directly.
    `crates/gateway/tests/it/cache_default_startup.rs` closes that seam by
    running the real built binary (same technique as
    `tests/it/stub_wire_mismatch.rs`) and reading the one piece of evidence
    `main.rs` exposes for this decision, the startup line
    `tracing::info!(?cache_mode, "semantic cache")`:
    `unset_cache_resolves_to_off_in_the_real_binary` (TOKENFUSE_CACHE
    unset), `a_typo_cache_value_resolves_to_off_and_warns_in_the_real_binary`
    (also asserts the warn line names both the variable and the value,
    since this binary's tracing setup has no separate stderr routing by
    level, so the warn appears in the SAME captured stdout stream as the
    startup line), and `cache_on_is_honoured_in_the_real_binary` as the
    negative control. Verified red first against `main.rs` reverted to the
    old inline match, 2026-09-24:
    `unset_cache_resolves_to_off_in_the_real_binary` panicked "TOKENFUSE_CACHE
    unset must resolve to Off in the real binary; got: ... semantic cache
    cache_mode=Shadow" and
    `a_typo_cache_value_resolves_to_off_and_warns_in_the_real_binary`
    panicked the same way; the negative control stayed green on both
    sides, as a guard should.)*

64. **A lookup that finds nothing new does no new work, and a lookup that
    finds a repeat does no walk at all.** `@decided 2026-09-24`. Issue #319:
    `SemanticCache::get` held one global `Mutex` over the whole store, ran a
    `retain()` TTL sweep over the whole partition, then a linear `cosine`
    walk against every stored entry, on every eligible call, in `Shadow`
    mode as much as `On`. Measured on a 4-core box: 79-92% of gateway CPU in
    `SemanticCache::get`, 177 req/s with 403s under 50 concurrent agents
    where the cache off measured 1102 req/s.

    Each partition now keeps an **exact-match index**: a cheap 64-bit hash
    of the normalized core text maps to the (small) set of entries that
    might share it, and each candidate is verified against a SHA-256 digest
    of its own normalized core text before ever being served, so a 64-bit
    bucket collision can never serve the wrong response. An identical core
    is found in O(1) average with **no embedding call and no similarity
    walk at all**; only a core this partition has never seen falls through
    to the similarity walk. `put` of a core that already exists in its
    partition **replaces** that entry (new response, cost, `created_millis`,
    same id) instead of appending a duplicate, so identical traffic no
    longer grows a partition without bound.

    **Entries live in a dense `Vec<Entry>`**, not a `HashMap`, with
    `id_to_pos: HashMap<u64, usize>` mapping a stable id to its current
    slot; the similarity walk iterates contiguous memory, and removal is
    O(1) via `swap_remove` with the displaced entry's slot updated. This
    was added in review (a first version kept `entries: HashMap<u64,
    Entry>`, and the miss path was measured 2.5x SLOWER than the old code
    because of it; see the measurement below).

    **Eviction and TTL sweeping are amortised O(1), not O(n) per `put`.**
    A first version's `sweep_expired` did a full `retain()` over every
    entry in the partition on every `put`, which is the same #319 shape
    moved from `get` to `put`. The fix: `order: VecDeque<OrderRecord>`
    (id + the `created_millis` it was written or refreshed with) tracks
    age order. A record is STALE the moment its entry is gone, or has
    since been refreshed to a different `created_millis` (a fresh record
    for the same id is already further back in the queue); a stale record
    is simply skipped when reached, never chased down and removed early.
    `sweep_expired` pops from the front, skipping stale records and
    removing genuinely expired ones, stopping at the first live and
    unexpired record; `evict_over_cap` does the same, stopping once back
    at or under the cap. **A refresh pushes a fresh record to the back
    instead of leaving the old one in place**: without that push, a
    refreshed entry has no live record left in `order` at all and can
    never be reached by eviction again, surviving forever while a
    genuinely newer entry is evicted in its place, which is what a
    refresh-in-place without moving the entry in eviction order looked
    like before this round. Stale records accumulate (one per refresh),
    so `maybe_compact_order` rebuilds `order` from the live entries,
    sorted by `created_millis`, once it has grown past `2 * entries.len()
    + 16`, amortised O(1), since compaction only fires after O(n) stale
    records have built up.

    Embeddings are stored L2-normalized and the query is normalized once
    per lookup, so similarity is a plain dot product; a zero vector
    normalizes to itself and dots to `0.0` against anything, never `NaN`,
    so it can never cross a positive threshold.

    `get` takes a read lock and never removes anything (expired entries
    are skipped while walking, not swept), so concurrent readers are never
    serialized against each other; `put` takes a write lock, and that is
    where TTL sweeping and eviction both run, both amortised O(1).

    **Measured, not only reasoned about, across two rounds.** At 10,000
    entries per partition (the default cap), release build:

    | | OLD (one lock, always a full walk) | round 1 (`HashMap`-backed) | round 2, this state (`Vec`-backed, amortised) |
    |---|---|---|---|
    | exact-repeat `get` | 79.751us | 717ns (~111x) | 633ns (~126x) |
    | miss `get` (similarity walk) | 83.864us | 207.854us (~2.5x SLOWER) | 72.101us (~1.2x faster) |
    | `put` (mixed refresh/new) | 29.923us | not measured | 3.77us (~7.9x faster) |
    | steady-state shadow loop (get+put) | 7421 calls/s | not measured | 12622 calls/s (~1.7x) |

    Round 1 shipped with the miss-path regression named and NOT closed,
    on the argument that the hot path this fixes is repeated traffic and
    72-208us is still three orders of magnitude below a live provider
    call either way. Review asked for it closed anyway, since `put` was
    still O(n) under the write lock (the same shape as the original bug,
    moved) and the regression was real; round 2 closes both, and every
    number in the table above is now at or ahead of the old code.
    *(gate: not a script gate, the rule is `SemanticCache::get`/`put`
    themselves, held by `cargo test`. Tests, all in `core::cache::tests`:
    `identical_core_twice_replaces_not_appends`,
    `an_exact_hit_never_walks_similarity`,
    `a_miss_still_falls_through_to_the_similarity_walk`,
    `hash_collision_never_serves_the_wrong_response` (via a test-only hook
    forcing two different cores into one bucket, since a real 64-bit
    SipHash collision cannot be hand-crafted),
    `an_expired_exact_entry_is_not_served`,
    `expired_entries_disappear_after_a_put`,
    `zero_vector_embedding_never_matches`,
    `eviction_keeps_the_exact_index_in_step`,
    `a_refreshed_entry_is_not_evicted_as_if_it_were_still_the_oldest`,
    `a_refreshed_entry_moves_to_the_back_of_fifo_order_not_out_of_it`,
    `entity_and_length_guards_still_apply_on_the_similarity_path`,
    `entity_guard_blocks_a_near_identical_pair_that_would_otherwise_hit`
    (a dedicated, non-incidental witness added in review: its two cores'
    similarity above threshold is asserted as a PRECONDITION in the test
    itself, so removing the guard is guaranteed to flip its assertion,
    unlike the pre-existing `entity_guard_blocks_number_mismatch`, whose
    pair happens to fall under threshold anyway),
    `threshold_boundary_is_inclusive_on_the_similarity_path`,
    `a_similarity_just_under_the_threshold_never_hits`,
    `the_query_is_normalized_before_the_similarity_walk` and
    `concurrent_get_and_put_never_deadlock_or_cross_wires` (8 threads x 200
    put/get pairs, asserting every response served is the one its own
    thread just wrote). Every pre-existing test in the module (the
    original 7) still passes unchanged.

    Nine mutants planted in the product code and reverted, each caught by
    a named test: the digest check in `find_exact` skipped
    (`hash_collision_never_serves_the_wrong_response`); the exact path's
    TTL check dropped (`an_expired_exact_entry_is_not_served`,
    `ttl_expires_entries`); `put` never checking for an existing entry
    (`identical_core_twice_replaces_not_appends`); the similarity
    threshold's `>=` moved to `>`
    (`threshold_boundary_is_inclusive_on_the_similarity_path`) and to `<=`
    (`a_similarity_just_under_the_threshold_never_hits`,
    `the_query_is_normalized_before_the_similarity_walk`); the entity
    guard removed, now caught directly by the dedicated witness
    (`entity_guard_blocks_a_near_identical_pair_that_would_otherwise_hit`,
    also by `a_refreshed_entry_is_not_evicted_as_if_it_were_still_the_oldest`
    and `eviction_keeps_the_exact_index_in_step` incidentally); the exact-
    index cleanup dropped from `remove_by_id`
    (`expired_entries_disappear_after_a_put`,
    `eviction_keeps_the_exact_index_in_step`); the query's `l2_normalize`
    call removed from `get`
    (`the_query_is_normalized_before_the_similarity_walk`); **m8**, a
    refresh's fresh age-order record never pushed, caught by
    `a_refreshed_entry_moves_to_the_back_of_fifo_order_not_out_of_it`
    (the entry becomes permanently un-evictable and a genuinely newer one
    is evicted in its place instead; NOT caught by the simpler
    `a_refreshed_entry_is_not_evicted_as_if_it_were_still_the_oldest`,
    whose one-refresh-then-one-insert shape happens to look identical
    under both the fixed code and this mutant, which is why the second,
    multi-round test exists); and **m9**, `is_live_record` checking only
    whether the id is still present rather than whether its
    `created_millis` still matches (treating a stale, superseded record as
    live), caught by
    `a_refreshed_entry_is_not_evicted_as_if_it_were_still_the_oldest`
    (the stale old record evicts the refreshed entry too early).)*

    **Shadow samples the walk** (tokenfuse#329). The exact index answers a repeat in constant time,
    but under varied traffic almost every shadow lookup is a new prompt and falls through to the
    similarity walk over every live entry of its partition: measured 2026-09-24 on a 4-core box, 527
    calls/s at 50 agents in shadow against 1082 with the cache off, 86% of CPU in `get`. Shadow
    measures a would-hit rate, and a sample measures it, so in shadow the walk runs for one in
    `CacheConfig::shadow_walk_every` lookups the exact index did not answer
    (`TOKENFUSE_CACHE_SHADOW_SAMPLE_EVERY`, default 10, `1` walks every time; a value that is not an
    integer from 1 to 1,000,000 is the default with one warn line, as a measurement setting). The exact
    path is never sampled, `on` always walks, and `put` is unchanged. `@claude 2026-11-23`, under
    delegated authority, open to reversal: sampling rather than a smaller cap or a locality-sensitive
    bucket, because it bounds the cost without changing what `on` serves.
    *(test: `cache::tests::shadow_walks_one_lookup_in_n_and_on_walks_every_one`,
    `cache::tests::shadow_never_samples_an_exact_repeat`,
    `defaults::tests::shadow_samples_one_walk_in_ten_unless_told_otherwise`. Scenarios:
    `features/shadow-samples-the-cache-walk.feature`.)*

65. **A gateway's site is named by the key it pushed with, never by anything in
    the request.** `@decided 2026-09-26`. Measured while designing a two-site
    deployment: `WireRecord` (`crates/gateway/src/cloudsink.rs`) carries no
    gateway identity at all, so two sites pushing to one Cloud cannot be told
    apart in `/v1/runs`, `/v1/owners`, or anywhere else - their spend mixes
    into one pile - and a site that stops pushing is invisible, because
    nothing distinguishes "this site went quiet" from "this org has no
    traffic right now" (tokenfuse#296).

    The key spec (`crates/cloud/src/keys.rs`) extends from `key:org[:role]` to
    `key:org[:role[:site]]`. The 4th segment, present and non-empty, must
    match `^[a-z0-9][a-z0-9._-]{0,62}$` (checked by hand: this crate does not
    depend on `regex`) or the WHOLE entry is skipped, fail-closed like any
    other malformed spec - a key with an invalid site authenticates nobody,
    rather than being silently admitted with no site. An empty 4th segment
    (`k:o:admin:`) means no site, same as the segment being absent; a 2- or
    3-segment spec parses exactly as before; more than 4 segments is
    malformed and skipped, same as any other shape this parser refuses.

    `Mutator::site` (`crates/cloud/src/http.rs`) carries the resolved
    `Principal::site` on the ORG-KEY authorization path only; the OIDC and
    paired-device paths always set `None`, since neither is the credential
    shape a remote gateway actually holds. `/v1/ingest` calls
    `Store::ingest_from(&org, site, &records)`, which folds every record in
    that ONE push into `Inner::gateways[org][site-or-"unnamed"]`
    (`GatewayAcc`): `pushes` and `first_push_millis`/`last_push_millis` once
    per push (server time - a gateway's own clock is not trusted for "is this
    site alive"), `calls` per record, and `spent_microusd`/`tool_calls`
    through exactly the same `is_blocked` gate and saturating arithmetic
    `OrgTotals` uses. An empty batch still counts as a push (a heartbeat) and
    still moves `last_push_millis`. A NEW site past `MAX_GATEWAYS_PER_ORG`
    (1,024) folds into `"unnamed"` rather than evicting an existing site's
    counters, the same cardinality shape `MAX_UNIT_MONTH_KEYS` already holds
    for units. `RunAgg` gains `site: String`, "last non-empty wins" across a
    run's calls exactly like `unit`/`owner`, set from the pushing principal's
    site and never from the record. `GET /v1/gateways` (`GatewayAgg`, sorted
    by `last_push_millis` descending then site ascending) reads like every
    other read here - any org-key role, a paired device, or OIDC, via
    `org_for` - so a viewer or an `ingest` key may both watch it.

    A gateway record has no field that could name a site even if it wanted
    to: `CallRecord` carries no `site`/`gateway` key, and this crate derives
    no type with `deny_unknown_fields` anywhere, so a body that tries to smuggle
    one in is silently ignored, exactly like any other stray JSON key already
    is. The gateway BINARY is not changed at all: it keeps POSTing to
    `/v1/ingest` with whatever key it was configured with, and the Cloud
    alone decides what that key is allowed to name.

    A second, narrower credential exists beside `admin`/`viewer`: `ingest`.
    Without it, a remote site's key would have to be `admin` to push
    telemetry at all, and `admin` can also kill a run, set a budget, or pair
    a device for the WHOLE org - every site would then hold a full org-admin
    secret just to phone home. `AppState::authorize_ingest` accepts `admin`
    OR `ingest` on the org-key path only, falling through to
    `AppState::authorize_mutation` (still `admin`-only on both its paths) for
    OIDC and paired devices, so pushing through either of those needs the
    same credential it always did. Every other mutation - kill, a run or unit
    budget, an incident ack, findings, pairing, device registration - still
    goes through `authorize_mutation` unchanged, so an `ingest` key is
    refused there exactly like a `viewer` key: 403, never a silent 200 and
    never the 401 that would suggest the key itself is unknown. Reads are
    unaffected: `org_for` never looks at role, so an `ingest` key already
    reads everything a `viewer` reads, including the four polls the
    gateway's own `CloudSink` makes with its ingest key
    (`/v1/units`, `/v1/budgets`, `/v1/unit-budgets`, `/v1/kills`). The
    recommended form for a site's key is `secret:org:ingest:site-name`.
    *(tests: `keys::tests`: `a_fourth_segment_is_parsed_as_the_site`,
    `an_empty_fourth_segment_means_no_site`,
    `an_invalid_site_name_skips_the_whole_entry`,
    `five_segments_are_malformed_and_skipped`,
    `three_segment_specs_parse_exactly_as_before`; `store::tests`:
    `a_key_bound_to_a_site_attributes_every_record_it_pushes_to_that_site`,
    `an_unbound_key_pushes_into_the_unnamed_bucket`,
    `last_push_is_server_time_not_the_records_timestamp`,
    `an_empty_batch_is_a_heartbeat`,
    `blocked_rows_count_as_calls_but_not_as_spend_at_the_gateway_level`,
    `a_site_past_the_cap_folds_into_unnamed`,
    `gateways_survive_a_snapshot_round_trip`,
    `an_old_snapshot_without_gateways_loads_empty`,
    `the_run_keeps_the_last_named_site`; HTTP-level, `crates/cloud/tests/`:
    `ingest.rs`'s `an_ingest_key_may_push_telemetry`,
    `a_record_cannot_choose_its_site`, `a_viewer_key_still_cannot_ingest`;
    `mutations.rs`'s `an_ingest_key_cannot_kill_a_run_or_set_a_budget`,
    `an_ingest_key_may_read_units_and_unit_budgets`; `reads.rs`'s
    `gateways_endpoint_requires_a_credential_and_a_viewer_may_read`.
    Scenarios: `features/a-site-is-named-by-its-key.feature`, seven, each
    bound. Not a script gate: the rule is `Store::ingest_at_from`'s fold and
    `AppState::authorize_ingest`'s role check, held by `cargo test`.)*

    **Where it says nothing.** `@claude` 2026-09-26: the key names the site,
    but the gateway PROCESS is still not authenticated cryptographically -
    the plane cannot tell "the real gateway at this site pushed this" from
    "someone holding this site's key did", the same gap `Store::ingest`'s own
    honesty note already names for the org-key credential generally. A
    site's silence is now visible (`last_push_millis` on `GET /v1/gateways`),
    but nothing pages anybody when a site goes quiet - unlike `run_stalled`
    (invariant 60) for a run, there is no detector here, only a number a
    human or a future detector would have to read. And a stolen site key can
    still push arbitrary telemetry as that site, same as any other credential
    compromise this repository has not solved.

66. **A quiet gateway still says it is alive.** Measured 2026-09-26 on a
    two-site run (a GCP hub and a site at home): invariant 65 gave the Cloud
    `GET /v1/gateways` with `last_push_millis` set by the Cloud's own clock,
    and the Cloud already counts an empty push as a heartbeat. But
    `CloudSink` (`crates/gateway/src/cloudsink.rs`) only ever pushed when it
    had records, so an idle but healthy site and a dead site looked identical
    once both had been quiet for five minutes - `pushes=2` after two bursts
    of calls and nothing at all between them.

    `TOKENFUSE_CLOUD_HEARTBEAT_SECONDS` (default 30, `0` off, read once at
    startup by `cloud_heartbeat_seconds_from_env`, only when a Cloud is
    configured, the same condition that builds a `CloudSink` at all) drives a
    background task, `CloudSink::spawn_heartbeat`, that POSTs
    `{"records": []}` to `{base}/v1/ingest` with the same key and the same
    push timeout whenever a whole interval has passed since anything reached
    the Cloud with an HTTP answer - accepted or refused, either counts.
    `Pusher::post` marks the shared clock (an `Arc<AtomicI64>` of millis since
    a fixed `Instant`, so the request path never reads the wall clock) the
    moment an answer comes back, whether the push was a real batch, a
    heartbeat, or one popped off the retry queue by the drainer; a push of
    real records therefore resets the clock exactly like a heartbeat would,
    so under traffic no heartbeat is ever sent.

    **The interval is the period, not half of it.** The task sleeps until
    exactly one interval after the Cloud last answered, never to the next
    beat of a fixed ticker. The first version ticked every interval and asked
    "has a whole interval passed?"; the heartbeat's own answer lands a few
    hundred milliseconds after the tick that sent it, so the next tick found
    29.7 s of 30 and skipped, and the real period doubled. Measured live on
    2026-09-27 through the hub entry (stack-k8s `53-hub-entry.yaml`) on a GCP
    hub with the home site idle: `pushes` rose by one a minute and
    `last_push` reached 59 s under the 30 s default. No test had caught it,
    because every test waited for "at least one" heartbeat.

    **A misconfigured value is the default, not a guess, and a small one is
    clamped rather than trusted.** Unset or empty is 30; a value that does
    not parse as a non-negative integer at all is 30 with one warn line
    naming it, the same "say so, do not guess" posture `defaults.rs` already
    holds for `TOKENFUSE_CACHE` and `TOKENFUSE_TOOLS_PRUNE` (invariants 61,
    63). A positive value under 5 seconds is clamped up to 5, also with one
    warn line, so a typo (`3` meant to be `30`) cannot turn a liveness signal
    into a way to hammer the control plane; `0` is the one value that means
    off, and it is trusted as written; it is not a "value below the minimum".

    **A heartbeat is never queued and never replayed, and that is the
    invariant's other half.** invariant 53's retry queue exists so a real
    batch survives an outage and lands once the plane is reachable again; a
    heartbeat is the opposite kind of fact, a statement about THIS instant,
    and replaying an old one after an outage would make a site that was
    genuinely down for an hour read as having been alive throughout it - the
    exact lie a heartbeat exists to prevent. So a failed heartbeat is simply
    lost: `maybe_heartbeat` never touches `Queue`, and a transport error on
    it is at most a `debug!` line, since the queue's own once-per-outage
    warning already tells the operator the control plane cannot be reached.
    A refused heartbeat (a non-2xx status) DOES go through the ordinary
    `report_refusal` path, so it warns once per distinct status exactly as a
    refused real batch does (invariant 13) - a refusal is a fact about this
    key and this plane, not about this instant, and hiding it because the
    push happened to carry no records would be the same silence invariant 13
    already closed.

    **The drain proves liveness on its own, so a heartbeat during one would
    be a redundant, racing answer to the same question.** While the retry
    queue is holding anything, `maybe_heartbeat` returns without attempting a
    push at all: the drainer is already telling the control plane this
    gateway is here, and a heartbeat racing it could arrive out of order with
    the batch the drainer is trying to land.

    `@decided 2026-09-26`: a site's liveness must be visible on its own,
    never only as a side effect of it having something to report.

    `@claude` 2026-09-26, what this does not do: it is an interval, not a
    real-time signal, so a genuinely dead site is indistinguishable from a
    healthy one for up to one heartbeat interval after it dies; it proves the
    gateway PROCESS and its network path to the Cloud, never that the agents
    behind it are doing anything useful; and, like invariant 65's own
    boundary, nothing here pages anybody when a site's `last_push_millis`
    stops moving - there is still no `run_stalled`-shaped detector (invariant
    60) for a gateway itself, only a number on `GET /v1/gateways` a human or
    a future detector would have to read.
    *(tests, `gateway::cloudsink`: `cloud_heartbeat_default_when_unset_or_empty`,
    `cloud_heartbeat_zero_is_off`, `cloud_heartbeat_junk_is_the_default`,
    `cloud_heartbeat_small_positive_values_clamp_to_the_minimum`,
    `cloud_heartbeat_thirty_is_thirty` for the parser;
    `an_idle_gateway_sends_a_heartbeat`,
    `an_idle_gateway_heartbeats_once_per_interval`,
    `a_gateway_with_traffic_sends_no_heartbeat`,
    `a_failed_heartbeat_is_never_queued`, `no_heartbeat_while_the_queue_drains`
    and `heartbeats_off_when_zero` for the behaviour.
    `an_idle_gateway_heartbeats_once_per_interval` was red against the
    ticker: 3 heartbeats in 5.5 intervals where it requires at least 4. Red first against a
    no-op parser (always returning the default) and a no-op `maybe_heartbeat`
    (returning without posting): `cloud_heartbeat_zero_is_off` read
    `left: 30 right: 0`, `cloud_heartbeat_small_positive_values_clamp_to_the_minimum`
    read `left: 30 right: 5`, `cloud_heartbeat_thirty_is_thirty` read
    `left: 30 right: 60`, and `an_idle_gateway_sends_a_heartbeat` and
    `a_failed_heartbeat_is_never_queued` each timed out waiting for a push
    that never came. `cloud_heartbeat_junk_is_the_default` and
    `cloud_heartbeat_default_when_unset_or_empty` pass under that same
    no-op parser, as does `a_gateway_with_traffic_sends_no_heartbeat` and
    `heartbeats_off_when_zero` under the no-op heartbeat: each is a guard
    the way this file already uses the term, asserting a property that
    holds vacuously under the simplest wrong implementation and is worth
    pinning anyway so a later change cannot reintroduce the fault
    unnoticed. `no_heartbeat_while_the_queue_drains` calls
    `maybe_heartbeat` directly with the clock forced stale and a record
    already queued, so it needs no timing race and is deterministic by
    construction. Scenarios:
    `features/a-quiet-gateway-still-says-it-is-alive.feature`, seven, each
    bound. Not a script gate: the rule is `CloudSink::maybe_heartbeat`'s own
    code, held by `cargo test`.)*

67. **A call's cost is rounded once, on the sum, and only toward
    over-charging.** `ModelPrice::cost` (`crates/core/src/pricing.rs`) prices
    up to five parts of a usage record (input, output, cache read, cache
    write, cache write 1h) at their own per-Mtok rate and adds them together.
    Until this fix each part was divided by 1,000,000, and so floored, on its
    own, before the parts were summed. Measured on a live cluster
    2026-09-27: a real `gpt-4o-mini` call, `prompt_tokens 13`,
    `completion_tokens 2`, was answered `x-fuse-cost-usd: 0.000002`; the price
    book's $0.15/$0.60 per Mtok rates give 13 x 0.15 + 2 x 0.60 = 3.15
    micro-USD, not 2 (tokenfuse#341). This function's own doc already names
    the safe direction as over-charging, since under-charging is what lets a
    call pass a budget check a correct price would have refused; flooring
    each part was the opposite of that, on every call with a fractional
    micro-USD anywhere in it, which is most of them.

    **The fix sums first and rounds once.** Every part's raw numerator
    (`tokens * price_per_mtok`, not yet divided) is kept in an `i128` and
    added to the others; only the total is divided by 1,000,000, and a
    positive remainder rounds that total up by one micro-USD, never down.
    Rounding per part and rounding the sum are not the same rule even where
    neither is a floor: two parts each worth exactly half a micro-USD floor
    to zero apiece and ceil to two apiece, but sum to exactly one whole
    micro-USD, which only rounding the sum, once, ever lands on.

    **The saturating and clamping behaviour for absurd inputs is unchanged.**
    A negative total (a misconfigured negative rate, constructible through
    `ModelPrice`'s public fields) still clamps to zero before any rounding,
    never ceiling to one. An overflowing token count still saturates at
    `i64::MAX`: summing five `i128` numerators before dividing is a wider
    intermediate than the old code's four already-small `i64`s, but `i128`'s
    range (roughly 1.7e38) is nowhere near what five `saturating_mul`
    products (each itself capped at `i128::MAX`) can reach, so the sum cannot
    wrap, and `saturating_add` is used throughout regardless.

    **What was checked for a stored or displayed figure changing meaning.**
    `estimate.rs`'s margin already applies its own `.ceil()` on top of
    whatever `PriceBook::cost` returns and does not re-floor anything, so a
    raw cost that was already a whole micro-USD (every value in its own
    tests) estimates identically; a raw cost that newly rounds up by one
    micro-USD would carry that one micro-USD into the margin, which is the
    fix working as intended, not a regression. `settle.rs`, `router.rs`'s
    savings figure and every caller under `crates/gateway/src/` call
    `PriceBook::cost`/`ModelPrice::cost` rather than re-deriving the
    arithmetic, so they inherit the corrected figure without their own
    changes. `savings.rs`, `outcomes.rs`, `focusexport.rs` and the Cloud
    aggregation in `crates/cloud/src/store.rs` all read an already-settled
    `cost_microusd` off a `CallRecord`; none re-prices from token counts, so
    none needed a code change, and each now aggregates the corrected,
    slightly higher, per-call figures. The one pre-existing test whose
    expected value changed is `a_one_hour_cache_write_is_priced_at_the_one_hour_rate`'s
    `five_minute_only` case (176,436 to 176,437: 176,436.25 micro-USD ceils
    up), and `codex_held_seeded_integer_arithmetic_matches_i128_oracle`'s
    oracle, which had encoded the per-part floor directly and now sums first
    and rounds once, matching the fix.
    *(scenarios: `features/a-cost-rounds-once-toward-the-safe-side.feature`,
    seven, each bound. Tests, `pricing::tests`:
    `the_measured_gpt_4o_mini_call_ceils_to_four_micro_usd_not_two` (red
    against the unfixed floor-per-part code: `left: 2 right: 4`),
    `a_call_whose_every_part_divides_exactly_rounds_nothing`,
    `two_inexact_parts_that_sum_to_a_whole_micro_usd_round_only_once` (red
    against the unfixed code: `left: 0 right: 1`),
    `every_one_of_the_five_priced_parts_is_summed`,
    `a_large_multi_part_case_sums_exactly_with_no_overflow`, plus the
    existing `a_negative_rate_never_produces_a_negative_cost`,
    `an_unpayable_request_saturates_at_the_top_rather_than_wrapping_to_the_bottom`
    and `every_token_field_saturates_and_the_sum_of_four_maxima_does_not_wrap`,
    unchanged and still green. Not a script gate: the rule is
    `ModelPrice::cost`'s own code, held by `cargo test`.)*
    `@decided 2026-09-27`: a call's cost sums every priced part before
    dividing, and rounds the sum once, toward over-charging.

68. **A refused delegation proof is answered by its own name, and the
    operator's log keeps what the wire will not say.** Measured live
    2026-09-27 on a gateway with `TOKENFUSE_DELEGATION_ISSUER`/`JWKS`/
    `AUDIENCE`/`URL`/`REVOCATIONS` set and no client keys configured at all:
    a vouchryx-issued, DPoP-bound delegation token that `chainproof::resolve`
    refused was answered with the client-key door's own 401, "this gateway
    requires a client credential in the `x-fuse-key` header" - a header that
    was never in play, on a caller whose problem was the delegation proof.
    Both the LLM proxy (`/v1/messages`, `/v1/chat/completions`) and the MCP
    broker's classic door share `Chain::Refused(why)` from one call, so both
    shared the wrong answer.

    The wire still answers every cause the SAME way, `resolve`'s own rule for
    the reason its module doc already gives: narrating which of nine checks
    failed to the caller is an oracle. What moved is the WORDING and the
    `type`: `delegation_refused`, naming no client credential and no
    `x-fuse-key`, shared by both doors through one function so they cannot
    drift apart. The MCP broker's own door credential (a bad `x-fuse-key`, a
    bad proof of possession) and its XAA bearer-token refusal are unaffected
    and keep answering through the broker's existing client-credential 401;
    invariant 62 already documents every 401 that broker gives while XAA is
    on as deliberately sharing that shape (with `WWW-Authenticate` added),
    and this leaves that alone.

    The OPERATOR's log is a different question, and it used to fold all nine
    `tokenfuse_delegation::Refusal` causes into one `reason=BadToken`, so a
    revoked token and a forged signature were the same line. The cause now
    travels with the refusal (`ChainRefusal::BadToken` carries the
    `Refusal`) and the log names it, never the token itself; no agent-event
    carries this refusal at either door (matching the bearer door, invariant
    30's own "where it says nothing"), so nothing else needed a matching
    change.

    A third, unrelated defect surfaced while reading this path: `handle` is
    the one function both the Anthropic and the OpenAI doors are served
    through (invariant 55), and it built the URL a proof's `htu` is checked
    against from a literal `"/v1/messages"` regardless of which door the
    request actually arrived on. A correct proof for the OpenAI door,
    naming `/v1/chat/completions`, was refused; a proof naming the WRONG
    door's path, `/v1/messages`, was wrongly accepted there instead. Each
    wire's own `route_path()` is now what its proof is checked against.
    `mcpbroker::handle` was never affected: it already passed the real
    request path (`uri.path()`), not a literal.
    *(test: `proxy::tests::a_refused_delegation_token_is_not_told_to_fix_a_client_credential`
    and `proxy::tests::a_revoked_token_and_a_forged_one_are_logged_by_their_own_cause`,
    both run against the unfixed tree first:
    `a_refused_delegation_token_is_not_told_to_fix_a_client_credential` read
    `left: "unauthorized" right: "delegation_refused"`, with the reason
    quoting "this gateway requires a client credential in the `x-fuse-key`
    header" in full; `a_revoked_token_and_a_forged_one_are_logged_by_their_own_cause`
    found every one of three captured log lines reading
    `reason=BadToken`, none naming `Revoked` or `BadSignature`.
    `tests/it/mcp_broker.rs::a_refused_delegation_token_at_the_mcp_door_is_not_told_to_fix_a_client_credential`
    is the same test at the MCP door, red the same way. `tests/it/delegation_htu_matches_wire.rs`
    holds the third finding: `a_proof_naming_the_real_openai_path_is_accepted_on_the_openai_door`
    was red `left: 401 right: 200` and `a_proof_naming_the_anthropic_path_is_refused_on_the_openai_door`
    was red the other way, `left: 200 right: 401`, against the unfixed literal;
    `a_proof_naming_the_real_anthropic_path_is_accepted_on_the_anthropic_door`
    and `a_proof_naming_the_openai_path_is_refused_on_the_anthropic_door` are
    the guards, green on both sides, proving the fix did not just move the
    bug from one door to the other. Scenarios:
    `features/a-delegation-refusal-names-itself.feature` (three) and
    `features/a-delegation-proofs-htu-matches-its-own-wire.feature` (four),
    each bound. Not a script gate: the rule is `chainproof::resolve`'s own
    callers, held by `cargo test`.)*

    `@decided 2026-09-27`: a refused delegation proof gets its own wire
    answer, distinct from the client-credential door, while staying just as
    cause-free to the caller; the operator's log is not held to that same
    silence.

69. **A delegation credential is never a provider credential, and it must not
    leave this process wearing one.** Reported 2026-09-27 on the forge k3d
    lab (tokenfuse v1.4.0, no provider key configured): a caller presented a
    vouchryx delegation token as `Authorization: DPoP <token>` plus a `dpop`
    proof header. `chainproof::resolve` verified it (invariant 31) and the
    gateway admitted the call (`x-fuse: managed`); `HttpProvider::send`
    (`crates/gateway/src/provider.rs`) then forwarded the SAME
    `Authorization` header to the upstream, because `FORWARD_HEADERS`
    carries `authorization` for the OpenAI door's own pass-through provider
    key (`Authorization: Bearer <key>`) and the copy loop forwarded whatever
    scheme that header held. Anthropic answered `401 "Invalid bearer
    token"`: it had received the delegation token, not a provider key. Two
    losses in one defect: the operator's DPoP-bound, five-minute delegation
    credential (not replayable without the holder key, but a credential all
    the same) went to a third party, and a delegated call could fail
    upstream for a reason that has nothing to do with the caller's actual
    permissions.

    The fix is one check at the one site that forwards headers upstream: a
    new `is_dpop_scheme` reads an `Authorization` header's auth-scheme token
    case-insensitively (RFC 7235 §2.1's own rule for scheme comparisons,
    recognising `DPoP`, `dpop`, `DPOP`, `Dpop`, and so on) and
    `HttpProvider::send`'s copy loop skips `authorization` whenever it
    reads `DPoP`, whatever `FORWARD_HEADERS` otherwise allows. A genuine
    provider key, `Authorization: Bearer <key>`, is untouched: only the
    scheme token decides, never whether the request happened to carry a run
    id or a chain.

    **Deliberately its own check, not a call to `chainproof::dpop_credential`.**
    That function answers "did this resolve as a delegation credential this
    gateway verified" and recognises only the two exact-cased forms this
    gateway's own code emits (`DPoP `, `dpop `); a caller need not spell the
    scheme that way for a third party to still be able to read it as one.
    And the rule holds with the delegation door entirely OFF, which is the
    decision this invariant records explicitly: with no
    `TOKENFUSE_DELEGATION_ISSUER`/`_JWKS` configured, `chainproof::resolve`'s
    first branch returns `Chain::Claimed` without ever inspecting the token,
    so nothing in the resolution path even runs. `DPoP` is never a provider
    credential regardless, so the stripping rule in `HttpProvider::send` is a
    property of the header alone and does not read `st.chain_proof` at all;
    an unmanaged pass-through call (no `x-fuse-run-id`, `require_run_id`
    off) reaches the very same `send`, so it is covered without a second
    check anywhere.

    **The MCP broker's own forward was already safe, and stays a guard.**
    `mcpbroker::process`'s forward to the real upstream MCP server
    (`crates/gateway/src/mcpbroker.rs`, the JSON-RPC forward site) sets only
    `content-type` on the outbound request; it never read `authorization` or
    `dpop` off the caller's headers to begin with, unlike the LLM proxy's
    `HttpProvider`. A test proves this rather than only reading the source,
    so a future change that adds outbound headers to that broker cannot
    reintroduce the leak unnoticed.

    **Both doors, one fix.** `proxy::handle` is the one function the
    Anthropic and OpenAI doors are both served through (invariant 55), and
    `HttpProvider::send` is the one site either door's request reaches the
    real upstream through, so the fix and its test both hold on
    `/v1/chat/completions` as much as `/v1/messages` with no door-specific
    code.
    *(test: `provider::tests::a_dpop_scheme_authorization_is_never_forwarded_to_upstream`,
    run red first against the unfixed copy loop
    (`left: String("DPoP eyJhbGciOiJFUzI1NiJ9...") right: ""`);
    `provider::tests::http_provider_forwards_a_bearer_authorization_to_upstream`,
    the guard, green on both sides;
    `provider::tests::dpop_scheme_check_is_case_insensitive` for the scheme
    parser alone. Driven through the real proxy handler with a real
    `HttpProvider` against a real local upstream (not a hand-built
    `HeaderMap` passed straight to `HttpProvider::send`):
    `proxy::tests::a_resolved_dpop_delegation_credential_never_reaches_the_provider`
    (a delegation issuer configured, a proven chain), red first
    (`left: String("DPoP eyJ...") right: ""`), and its sibling
    `proxy::tests::a_dpop_authorization_the_gateway_never_resolved_still_does_not_reach_the_provider`
    (no delegation issuer configured at all), also red first
    (`left: String("DPoP not-a-real-vouchryx-token") right: ""`). The OpenAI
    door: `tests/it/wire_door.rs::a_dpop_authorization_never_reaches_the_provider_on_the_openai_door_either`,
    driven through the real router. The MCP broker's own guard:
    `tests/it/mcp_broker.rs::a_resolved_delegation_credential_never_reaches_the_mcp_upstream`.
    Mutants planted in the product code and reverted, byte for byte
    (`diff` against the pre-mutant tree confirmed clean after each restore):
    M1, the whole `if *name == "authorization" && is_dpop_scheme(v) {
    continue; }` block deleted from `HttpProvider::send` (the original
    defect, restored): caught by
    `provider::tests::a_dpop_scheme_authorization_is_never_forwarded_to_upstream`,
    `proxy::tests::a_resolved_dpop_delegation_credential_never_reaches_the_provider`
    and `proxy::tests::a_dpop_authorization_the_gateway_never_resolved_still_does_not_reach_the_provider`
    (all three the exact red-first failures quoted above). M2, "strip only
    on the Anthropic door": the same block removed from `HttpProvider::send`
    and an equivalent, ad hoc strip added instead inside `proxy::messages`
    alone (the Anthropic door's own handler), leaving `proxy::chat_completions`
    (the OpenAI door) and `HttpProvider::send` itself untouched. Both
    `proxy::tests` tests above stayed GREEN under M2 (they only ever drive
    the Anthropic door), which is exactly the false confidence a door-local
    fix gives; caught by
    `provider::tests::a_dpop_scheme_authorization_is_never_forwarded_to_upstream`
    (calls `HttpProvider::send` directly, bypassing `messages` entirely) and
    by `tests/it/wire_door.rs::a_dpop_authorization_never_reaches_the_provider_on_the_openai_door_either`
    (`left: String("DPoP not-a-real-vouchryx-token") right: ""`), which is
    the test this invariant's "both doors, one fix" claim rests on. The
    mcp_broker guard test stayed green under both mutants, correctly: it
    is a guard on an already-safe path, not a witness to this fix.
    Scenarios:
    `features/a-delegation-credential-never-reaches-a-provider.feature`,
    seven, each bound. Not a script gate: the rule is
    `HttpProvider::send`'s own copy loop, held by `cargo test`.)*

70. **A restarted gateway remembers what a run has already spent, not only
    what a unit has.** Invariant 52 seeds the per-unit month from the Cloud at
    startup; the per-run ledger stayed unseeded, so every restart silently
    reset every run's budget accounting to zero, regardless of what the Cloud
    already knew. Measured 2026-09-27 on the forge k3d lab (v1.4.0): run
    `genaryx-copilot` had a Cloud budget of USD 0.05 and USD 0.0547 spent in
    the Cloud (109%), and a gateway restarted earlier that day kept answering
    it; lowering the budget to USD 0.001 then answered `spent_usd:
    0.029466`, exactly the spend since that restart. A run's budget is only
    as real as the gateway's memory of what it has already cost, and a
    restart erased that memory while the Cloud's own figure sat one HTTP call
    away.

    **The shape mirrors invariant 52's, at the run level rather than the
    unit level, and the differences are load-bearing.** A unit's cap and its
    spend are two independent things (`UnitLedger::effective_cap` reads a
    separate map from `seed_month`'s state), so seeding spend into an
    existing state map at startup is enough. A run's `RunState` has no such
    split: `Ledger::open_run` creates it, budget and zero spend together, and
    every later call to `open_run` for that same run_id (`Shape::Open`)
    updates only budget and parent, never spend. So a run cannot be seeded
    before it exists, and it does not exist until this process's first
    request for it arrives, which is also too late to seed synchronously
    before the listener binds the way the unit seed does.

    The fix is therefore two pieces instead of one. `cloudsink::seed_run_ledger`
    still runs once, synchronously, before the listener binds: one `GET
    /v1/runs?since_millis=<now - 31 days>` (Cloud's own windowing, invariant 65's
    sibling endpoint; the window is a boundary decision below), the body
    bounded the same way the unit seed's is (`RUN_SEED_MAX_BODY_BYTES`, 4
    MiB), building a pending map (`AppState.run_seed`, replace-all like
    `cloud_budgets`) of run_id to Cloud-known spend, skipping a killed run (no
    next call to seed for), a blank run_id or a negative figure (hostile
    input). Then, in `proxy::handle`, at the exact point a run is opened
    FRESH in this process (checked by reading `st.ledger.snapshot(&run_id)`
    for `None` immediately BEFORE calling `open_run`, since after that call
    every run has a zero-spend snapshot and "just created" and "already open,
    called again" become indistinguishable), `credit_run_seed_if_any` takes
    the pending entry (removing it, so it can apply at most once even under
    a race between two first requests for the same run_id) and credits it via
    a new `Ledger::seed_spend`, bound to the generation `open_run` returned
    (a run closed and reopened since takes no seed) and ADDED to whatever
    this process has already recorded for that generation. It does not
    require the run to be untouched: two first requests race, and the one
    that did not open the run can reserve before the opener credits; a
    guard that refused then dropped the seed and the run restarted from
    zero (review, `a_seed_survives_a_reservation_another_request_made_first`,
    red on the first version). At most once is held by the take, and the
    seed is fetched before any request is served, so nothing of this
    process's own is in the Cloud's figure. This
    happens before the budget gate reads the run's spend, so the very first
    call after a restart is checked against the seed, not against zero
    (invariant 42's own admission predicate, `exceeds`, is untouched: it
    always read `spent + reserved + estimate`, and seeding simply gives
    `spent` its true starting value before that predicate is ever asked).
    The parent-opened-on-first-sight path (D1's exception, invariant 49) gets
    the identical treatment at its own call site, since a parent opened from
    its Cloud budget is exactly as fresh as any other never-before-seen run.

    **Why this cannot double-count against telemetry still queued and not
    yet delivered.** The seed is fetched once, synchronously, before any
    request is served, so at the moment it is fetched this process's own
    ledger is empty: there is nothing for the Cloud's figure to be added on
    top of except zero. A prior process's spend that reached the Cloud before
    it restarted or crashed is exactly what should be credited once; spend
    that was still sitting in that prior process's `CloudSink` queue
    (invariant 53) when it died is lost with the queue, so the Cloud's figure
    can only be stale LOW for that window, never double-counted high. Nothing
    after startup re-fetches or re-applies the seed, so there is no second
    window in which the same Cloud figure could be added again.

    **Scope, decided rather than assumed honest.** Every run in the window is
    seeded, not only those with a Cloud-managed budget: a client-supplied
    budget run accumulates real spend in the Cloud's telemetry too, and the
    measured defect is general, not specific to centrally-managed budgets.
    The window is 31 days, widened in review from 24 hours: a run id can be
    long-lived and quiet (the console's copilot writes every question to one
    `genaryx-copilot` run), and a run left out restarts from zero, the defect
    itself; the month is what the Cloud keeps money by. Startup only, never
    periodic: a periodic re-seed would have to reconcile against this
    process's own settles in between, which is exactly the double-counting
    risk invariant 52 avoids by seeding once, before serving.

    **The raft (`cluster`) backend does not implement this.** `LedgerBackend::seed_spend`
    is a new trait METHOD, which the trait's own top-of-file note says needs
    none of invariant 5's schema-identity discipline: it fails to compile
    until both backends implement it, and `RaftLedger::seed_spend` is a
    deliberate, named no-op (`false`), always. A gateway running HA keeps
    today's behaviour, spend at zero after a restart, an accepted gap since
    the `cluster` feature is compiled out of every shipped image (invariant
    49's own text already takes this posture for the same backend).
    *(test: `ledger::tests::seed_spend_applies_to_a_fresh_open_run`,
    `seed_spend_is_a_noop_on_a_run_this_ledger_never_opened`,
    `seed_spend_never_applies_once_the_run_has_spent_or_reserved_here`,
    `seed_spend_refuses_a_negative_amount`,
    `a_run_seeded_at_or_over_its_budget_refuses_its_very_next_reservation`,
    `a_run_seeded_under_its_budget_admits_and_adds_on_top_without_double_counting`;
    `cloudsink::tests::pending_run_spend_is_seeded_from_the_control_plane`,
    `a_control_plane_that_cannot_be_reached_seeds_no_runs_and_warns_once`,
    `a_run_seed_that_does_not_answer_in_time_seeds_nothing`,
    `a_run_seed_that_the_control_plane_refuses_seeds_nothing`,
    `a_runs_body_that_is_not_json_seeds_nothing`,
    `a_run_with_no_cloud_row_is_never_seeded`,
    `a_negative_or_blank_run_id_is_refused_as_hostile`,
    `a_killed_run_is_never_seeded`,
    `an_oversized_runs_body_is_refused_before_it_is_parsed`,
    `hostile_runs_bodies_never_panic_and_never_seed` (200 seeds);
    `proxy::tests::a_restarted_gateway_refuses_a_run_the_cloud_reported_already_at_its_budget`,
    `a_restarted_gateway_admits_a_run_the_cloud_reported_comfortably_under_budget`,
    `seeded_spend_and_two_later_settlements_add_exactly_once_each`,
    `a_run_with_no_matching_seed_is_unaffected`,
    `a_cloud_budget_parent_opened_on_first_sight_is_also_seeded`. Red first,
    @measured `cargo test -p tokenfuse-gateway --lib` against the unfixed
    proxy (the two `credit_run_seed_if_any` call sites removed) 2026-09-27:
    `a_restarted_gateway_refuses_a_run_the_cloud_reported_already_at_its_budget`
    panicked `assertion `left == right` failed: seeded spend is already 109%
    of budget; any nonzero estimate must be refused, left: 200 right: 402`
    (the call that must be refused was admitted), and
    `a_cloud_budget_parent_opened_on_first_sight_is_also_seeded` panicked
    `left: Microusd(10500) right: Microusd(11500)` (the parent's seed never
    landed). Every other new test names an API this change adds (`seed_spend`,
    `AppState.run_seed`, `seed_run_ledger`) and is red by compile against the
    unfixed tree. Three mutants planted in the product code 2026-09-27 and
    reverted, each caught by name: the two `credit_run_seed_if_any` call
    sites commented out (seed ignored entirely), caught by
    `a_restarted_gateway_refuses_a_run_the_cloud_reported_already_at_its_budget`
    and `a_cloud_budget_parent_opened_on_first_sight_is_also_seeded`;
    `Ledger::seed_spend`'s freshness guard removed (a seed could land on top
    of this process's own spend or reservation, adding rather than
    replacing-from-zero, or applying twice), caught by
    `seed_spend_never_applies_once_the_run_has_spent_or_reserved_here`; and
    the seed credited AFTER the budget gate instead of before it (the seed
    exists but arrives too late for the very first call to see), caught by
    `a_restarted_gateway_refuses_a_run_the_cloud_reported_already_at_its_budget`
    reading `left: 200 right: 402` again. Scenarios:
    `features/a-restarted-gateway-remembers-run-spend.feature`, eight, each
    bound. Not a script gate: the rule is `proxy::handle`'s own call sites and
    `Ledger::seed_spend`'s guard, held by `cargo test`.)*

    **Where it says nothing.** A run closed and then reopened within the SAME
    process loses its seed opportunity: `open_run`'s `Shape::Closed` branch
    resets spend to zero on reopen, but the pre-open snapshot read (taken
    before `open_run` runs, to decide freshness) still sees the run's OLD,
    non-empty snapshot from before it closed, so `run_is_fresh` reads false
    and the pending seed, if never consumed, sits unused for a run_id that
    will never ask for it again in this process's lifetime. This is narrow
    (closing a run mid-process is not the ordinary path) and named rather
    than fixed here. The parent-opened-on-first-sight seeding path is
    unit-tested but not measured against a live Cloud the way the appliance
    run measured the unit seed. And exactly as invariant 52's own text says
    of the unit seed: startup only, no refresh, no retry; a Cloud unreachable
    at startup leaves every run's seed unstaged until the next restart.

71. **A queue a drain is still responsible for is never raced by a fresh
    send.** tokenfuse#344's CI ran
    `cloudsink::tests::the_cap_drops_the_oldest_and_says_so_once` once and it
    failed: the first record the control plane received back was `r05646`
    where `r00026` was expected, a later batch delivered before an earlier
    one. A rerun passed; 75 local repeats of the same test did not reproduce
    it. The cause is real and was found by reading, then reproduced
    deterministically, not by chasing the timing.

    `CloudSink::ship` decided whether to append behind the queue or send
    directly by asking `Queue::is_holding()` alone, `!records.is_empty()`.
    But `drain()`'s own loop calls `pop_front_chunk` BEFORE it knows whether
    that chunk's `post` will succeed, so `records` reads empty for the whole
    `.await` of that one POST even though a chunk is still, in every sense
    that matters, in flight and will be pushed back to the FRONT on failure.
    A `ship()` call landing in that exact window read "nothing queued" and
    took the fast path too: an independent, unordered POST racing the
    drain's own retry to call `push_front_capped` last. Both push to the
    front; whichever call happens LAST wins that position, so a batch queued
    LATER, if its own attempt resolved after the drain's, landed in front of
    one already in flight - not a corruption, a genuine race between two
    equally valid-looking "nothing is queued right now" reads.

    Under 10,000-plus queued records and roughly 500 concurrent `flush()`
    calls (the cap test's own shape, `tokenfuse#344`'s CI run), `drain()`'s
    loop pops and retries a chunk on every failed POST for as long as the
    control plane stays down, opening this exact window over and over; the
    fault needs one of those windows to overlap a fresh `ship()` call
    closely enough that the fast path's own network round trip resolves
    after the drain's retry does, which real localhost TCP timing usually
    does not do, and occasionally does. That is why one CI run hit it and 75
    local repeats did not: neither number says anything about whether the
    race exists, only about how often this machine's scheduler lines the two
    up.

    `ship()` now also checks `draining`, which `drain()` holds `true` for
    its entire loop, every pop/post/push-back cycle included, not only while
    `records` happens to be non-empty. That closes exactly the window: while
    a drain is responsible for the queue, every new batch queues behind it
    instead of racing it. `draining` already existed as the single-flight
    guard for `drain()` itself (invariant 53); this reuses it rather than
    adding a second flag; the two fields answer two different questions
    (drain running vs. queue non-empty) and needed both checked together,
    not one relabelled as the other.

    **Not "always queue, never send directly", which was considered and
    is wrong.** That would close the race too, by removing the fast path
    entirely, but it also removes the property `record_and_flush_return_without_waiting_for_the_control_plane`
    already pins: a send that is merely SLOW (not yet failed) must stay
    outside the queue, in flight in the background, so `queued()` reads 0
    while up to `BATCH`-sized bursts run concurrently against the network.
    Routing every send through the single-flight drainer would serialise
    them, changing the healthy-path throughput this design keeps the fast
    path for, and that test would start failing for a different reason: a
    stalled send would sit inside `records` rather than in flight beside it.
    `draining` is checked because it is exactly the fact `is_holding()`
    alone could not see, not because the fast path itself was the fault.

    **Where it says nothing.** Two `ship()` calls that are both the FIRST
    ever send of a fresh outage (no drain has started yet, so `draining` is
    still `false` for both) can still race each other directly: this fix
    does not reach that window, only the far wider and, on this evidence,
    the actually-hit one inside an ongoing drain's own retry loop. The
    existing "cause the outage with ONE batch and wait for `queued() ==
    BATCH` before pushing the batches whose order is asserted" rule these
    tests already followed is what keeps that narrower race out of the
    suite's own way; a caller outside this test file that fires two
    concurrent first sends of an outage is not covered by this fix.
    *(test: `cloudsink::tests::a_ship_call_while_a_drain_is_in_progress_appends_rather_than_racing_it`,
    deterministic and network-free: sets `draining` directly (the exact
    state `drain()`'s own loop holds for its whole span, not only while
    `records` is non-empty) and asserts `ship()` appended synchronously
    before yielding to any spawned task. Red first against the unfixed
    `is_holding()`-only check: `left: 0 right: 1` (nothing was queued; the
    call had silently taken the fast path instead).
    `cloudsink::tests::a_ship_call_with_no_drain_in_progress_still_takes_the_fast_path`
    is the guard, green on both sides, proving the fix does not fall back to
    "always queue" (see above). Both pass on `origin/main` at `6a63927` in
    their compiled form (the fields they read already existed), so the red
    run above is by assertion, not by compile. Every existing test in
    `cloudsink::tests` (650 in the crate's `--lib` suite) stayed green,
    including 20 repeats of `the_cap_drops_the_oldest_and_says_so_once`
    itself run individually after the fix landed, none of them the
    once-per-many-runs failure CI happened to hit. Not a script gate: the
    rule is `CloudSink::ship`'s own condition, held by `cargo test`.)*

72. **A budget mode the gateway cannot read stops it from starting.**
    `TOKENFUSE_MODE` decides whether a budget stops a call at all. Until
    2026-10-04 `main.rs` matched only the exact words `enforce` and `warn`
    and read everything else as `shadow`, so `enfroce`, `Enforce` or
    `ENFORCE` started a gateway that blocked nothing while its operator
    believed it blocked. `defaults::policy_mode_from` now reads unset or
    empty as `shadow` (the drop-in default is unchanged), the three names in
    any case, and anything else as an `Err` carrying the value;
    `policy_mode_from_env` exits 2 naming it, the same answer
    `TOKENFUSE_IDENTITY_STRICT` (`StrictMode::from_env`) already gives.
    Every launcher sets `enforce` explicitly, so none is affected; a
    hand-written deployment with a typo now fails loudly at start instead
    of silently at the first over-budget call.
    *(test: `defaults::tests::a_mistyped_policy_mode_is_refused_not_read_as_shadow`,
    `every_named_policy_mode_is_honoured_in_any_case`,
    `the_policy_mode_is_shadow_when_nothing_is_configured`;
    `features/a-mistyped-mode-refuses-to-start.feature`. Red first against
    the old match: `left: Ok(Shadow) right: Err("enfroce")` and
    `left: Ok(Shadow) right: Ok(Enforce)` for `"Enforce"`; the old match is
    both mutants at once (no refusal arm, no case folding). Not a script
    gate: the rule is the parser's own, held by `cargo test`.)*

73. **The budget a caller declares for its own run has an operator ceiling.**
    A run's budget came from `x-fuse-budget-usd`, the header the AGENT sends,
    and `Ledger::open_run` rewrites an open run's budget with the latest
    call's, so in every deployment with no client keys, no identity map and
    no unit caps (the launcher deployments) the per-run ceiling was whatever
    the agent declared, and its next call could widen it. Invariant 135 removed
    that raise: an open run's budget is fixed by its first declaration.
    The ceiling bounds that first declaration.
    `@claude 2026-10-19`, amended by invariant 135: a caller's header sets the budget when the run
    opens and can lower it afterwards, but no longer widens an open run. The ceiling still bounds
    the figure a run opens at. The test the list above names `widening_an_open_run_stops_at_the_ceiling`
    is now `a_raise_past_the_ceiling_is_refused_on_an_open_run`.

    `TOKENFUSE_MAX_RUN_BUDGET_USD` is an additive operator setting.
    `defaults::max_run_budget_from` reads unset or empty as `None` (no
    ceiling, the behaviour of every earlier release), a positive decimal as
    exact microdollars, and anything else as an `Err` carrying the value;
    `max_run_budget_from_env` exits 2 naming the variable, as
    `policy_mode_from_env` does. The value is parsed as integers, never
    through `f64`: digits, optionally a point and one to six more digits.
    Zero, a sign, an exponent (`1e9`), a second point, a seventh decimal,
    words, and any figure past `i64` microdollars are refused. `proxy.rs`
    clamps the budget `handle_call` resolved (the caller's header, the policy
    default, or the built-in USD 5) to the ceiling before `open_run`, on
    every call, so widening an open run reaches the ceiling and never past
    it. A Cloud budget (`AppState::cloud_budget`) is the operator's own word
    and is never clamped; a budget at or below the ceiling is untouched, so
    a caller may always ask for less. A clamped call's response, a refusal
    and a stream included, carries `x-fuse-budget-clamped: <ceiling>` in
    exact dollars (stamped once, in the `handle` wrapper, so no return path
    inside `handle_call` can omit it), and is absent on a call that was not
    clamped. The clamp is logged once per run (`note_budget_clamp`, a set
    capped at 8192 that starts over when full, since run ids are
    caller-chosen). `serve` wires it; the MCP broker opens no run and has
    nothing to clamp (`process-local:` comment at the call site).

    `@decided 2026-10-04`: bound the widening rather than remove it, and
    apply the ceiling to the policy default and the built-in default as well
    as the header, leaving only a Cloud budget exempt.

    **Where it says nothing.** It is one figure per RUN, not per agent: an
    agent that opens a new run id gets a new ceiling's worth, so it bounds
    each run and not an agent's total spend. The total is bounded by unit
    caps (invariant 15, 52) and by binding a budget to an identity, which
    needs client keys per agent (not built here). The launchers do not set
    the variable yet (separate changes in stack-single, stack-k8s and
    stack-up after a release), so until they do a launcher deployment still
    lets the agent choose its own cap. A negative or NaN header value is not
    a budget this clamp touches (it is below the ceiling). A restart forgets
    which runs were logged and a run may log once more.
    *(test: `proxy::tests::a_declared_budget_above_the_operators_ceiling_opens_the_run_at_the_ceiling`,
    `widening_an_open_run_stops_at_the_ceiling`,
    `a_cloud_budget_above_the_ceiling_is_honoured_unclamped`,
    `with_no_ceiling_the_declared_budget_stands`,
    `the_builtin_default_and_the_policy_default_are_clamped_too`,
    `the_clamp_header_is_present_only_on_a_clamped_call`,
    `the_clamp_header_rides_a_streamed_answer_and_a_refusal`,
    `the_clamp_is_logged_once_per_run`,
    `the_ceiling_only_ever_lowers_a_budget_the_operator_did_not_set`;
    `defaults::tests::a_run_budget_ceiling_nobody_can_read_is_refused_not_ignored`,
    `a_run_budget_ceiling_is_read_as_exact_microdollars`;
    `tests/it/run_budget_ceiling_startup.rs` over the real binary;
    `features/a-callers-budget-has-an-operator-ceiling.feature`. Red first
    against the unfixed code: `left: 200 right: 402` (a declared USD 1000
    admitted a USD 1.50 reservation under a USD 1.00 ceiling), `left: Ok(None)
    right: Err("0")`, and the binary kept serving with `abc`. Ten mutants
    planted in the product code, each caught by a named test: `>` to `>=`
    at the ceiling, a Cloud budget clamped, widening not clamped, `serve`
    never handing the ceiling to `AppState`, the parser reading through
    `f64`, a refusal carrying no header, logging every call, zero accepted,
    the defaults unclamped, the header naming a float. Not a script gate:
    the rule is the clamp and the parser, held by `cargo test`.)*

74. **The policy plane is told which call the broker is about to make, what it
    is shown is bounded, and it is shown before any secret is in it.** The MCP
    broker put every `tools/call` to the PDP with the tool NAME only
    (`tool_names: [name]`), so a policy that depends on what a call does, its
    arguments or the server it goes to, had nothing to read. The decide request
    now also carries an optional `tool_call` object, `{name, arguments,
    target}`, built by the broker for a `tools/call` and by nothing else: the
    LLM path's request has no such member at all, because a model call only
    OFFERS tools and no call has been chosen yet, so there is nothing true to
    put in it. Any argument-aware policy can use it; nothing in the shape is
    specific to one.

    **The order is the invariant.** `arguments` is `params.arguments` taken at
    the policy gate, which runs BEFORE `inject_secrets`, so a
    `{{secret:NAME}}` handle reaches the PDP as that text and the vault value
    never does; the upstream, in the same call, receives the value. Moving the
    injection above the gate would send every brokered credential to the PDP,
    compiles, and fails nothing but the one test named below. The arguments are
    taken after the DLP block and the PII mask, so a span those steps redact is
    not sent to the PDP either.

    **Whole or not at all.** The compact JSON of `arguments` is capped at 12 KiB
    (`TOOL_CALL_ARGUMENTS_CAP_BYTES`, inclusive: 12288 bytes is sent, 12289 is
    not; lowered from 16 KiB by invariant 100). Over the cap the object is sent WITHOUT `arguments` and with
    `arguments_truncated: true`, never a prefix, because a prefix of a JSON
    document is not a document and a policy reading half an object decides on
    something the agent never sent. The flag appears only when arguments
    existed and were left out, so the PDP can tell "none" from "not shown". The
    size is counted by a writer that refuses bytes past the cap, so a huge
    value is never serialized in full to be measured, and a value that cannot
    be serialized counts as over the cap rather than being unwrapped. The cap
    bounds what the PDP is shown, never what the tool receives: the upstream
    still gets the whole call.

    `target` is the upstream server the broker routes the call to: the
    `X-Fuse-Mcp-Upstream` name when the request chose one, else the host and
    port of the default upstream's URL, never the URL itself (userinfo can sit
    in it, and a path says nothing about which server).

    **The tool path has its own deadline, and its own default.** A decide that
    carries a `tool_call` waits, in this order: `TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS`
    when it is set and usable; else the shared `TOKENFUSE_WARDRYX_TIMEOUT_MS`
    when the operator set one this process reads, so an explicit shared value
    still governs both paths as it always has; else 1000 ms
    (`DEFAULT_TOOL_TIMEOUT_MS`). Every other decide keeps the shared value, or
    50 ms when it is unset. A tool-path value that is set and unusable (not an
    integer, negative, zero) is the next value in that order with one warn line
    naming it, not a guess; a blank one is unset and says nothing. A shared
    value that does not parse is unset for both paths (the model path has
    always read it so), so the tool path takes its 1000 ms there and the model
    path its 50.

    **Until 2026-10-12 the unset case was a defect.** The tool path took the
    shared value whether or not anybody had set it, so a bare broker gave a
    tool call the model path's 50 ms. A typed-signal proxy, which an operator
    may place in front of wardryx so the broker adds a typed risk signal, waits
    up to 150 ms by default for its model before forwarding, so a PDP answer that took 50 to 150 ms, the proxy's
    normal case, arrived after the broker had given up: the default failmode,
    open, synthesised an allow and the call was forwarded even when wardryx
    answered `deny`, a `deny_tool` rule included. The launchers set larger
    values (the gateway 250 ms; the broker 7000 ms with the proxy at 3000 ms),
    so it hit a component run with its defaults (the 150 ms read 2026-10-12
    from that proxy's own source, the launcher values from
    stack-single's `compose.yaml` and stack-k8s's `typed/mode.sh`).
    `@decided 2026-10-11`:
    fail-open stays the component default, and destructive tools are handled
    by deny rules in policy, not by a changed failmode; the 50 ms against
    150 ms gap is first shown by a test, then fixed. `@claude` 2026-10-12,
    under delegated authority and open to reversal: the tool path gets a
    default of its own rather than a changed shared default, because a tool
    call is not latency-critical the way a model call is and the typed-signal
    proxy sits on the tool path alone; 1000 ms clears the proxy's 150 ms and
    wardryx behind it with room; and an unparseable shared value counts as
    unset rather than as a choice, so a typo cannot bring the 50 ms back to the
    tool path. What this does not cover: a PDP that never answers now holds a
    `tools/call` up to 1000 ms before the failmode decides, where it held it
    50 ms; an operator who sets the shared value below the proxy's wait still
    gets the old outcome, as a choice they made; and 1000 ms was measured
    against a stub that denies in 120 ms, not against a live typed-signal proxy
    in front of a live wardryx.
    *(test: `tests/it/mcp_broker.rs::a_deny_slower_than_the_model_paths_deadline_still_refuses_the_tool_call`,
    the real `tokenfuse mcp-broker` binary with a cleared environment (no
    timeout variable, the default failmode) against a PDP that denies after
    120 ms, red in CI on the test-only commit, run 38237182208: the broker
    answered `{"id":74,"jsonrpc":"2.0","result":{"ok":true}}`, logged `wardryx
    decide call failed; applying failmode ... failmode=Open`, and the upstream
    count read `left: 1 right: 0`; its guard
    `an_explicit_shared_timeout_still_governs_the_tool_path` (50 ms set, the
    same deny late, the call forwarded once) green on both sides. In
    `gateway::wardryx`, through `from_vars`:
    `with_nothing_set_the_tool_path_waits_1000_ms_and_the_model_path_50`,
    `an_unusable_tool_timeout_falls_back_by_the_precedence_and_warns_once` and
    `an_unreadable_shared_timeout_is_not_an_operators_choice`, red in CI on the
    second test-only commit, run 38237856543, each reading
    `left: (50, 50) right: (50, 1000)` as (model path, tool path); the guards
    `an_explicit_shared_timeout_is_the_deadline_of_both_paths` and
    `the_tool_paths_own_variable_wins_over_the_shared_one_and_the_default`
    green on both sides; `an_unset_tool_timeout_takes_the_shared_budget_the_operator_set_or_1000`,
    renamed from `the_tool_timeout_defaults_to_the_shared_budget` when the
    function's signature changed, so red only by compile. One older test,
    `with_only_the_shared_timeout_set_the_tool_path_gets_it_too`, asserted the
    defect in its second half, which is gone with the reason in its body.
    Three mutants are cases in `gates-have-teeth.sh`, each caught by name in
    CI: the tool path's default reverted to the shared 50 ms
    (`a_deny_slower_than_the_model_paths_deadline_still_refuses_the_tool_call`),
    the precedence ignoring a shared value the operator set
    (`an_explicit_shared_timeout_still_governs_the_tool_path`), and the model
    path's default moved to 1000 ms
    (`with_nothing_set_the_tool_path_waits_1000_ms_and_the_model_path_50`).
    Scenarios: `features/the-tool-path-waits-for-the-policy-plane.feature`,
    five, each bound.)*

    The choice of deadline is keyed on the call being present, not on who
    asks, so the two budgets cannot be crossed by a caller that forgets which
    it is. The name is declared in
    `components.json` (additive; `compat/1.0.json` freezes nothing new).
    `Wardryx::from_env` reads it in both processes because both build their
    hook there, and only the broker's decide ever carries a `tool_call`, so
    `serve` never uses it. That is a plain read inside an existing
    `from_env`, not a new `<Type>::from_env(` call, so
    `scripts/both-processes-configure-the-same-doors.sh` (invariant 34) has
    nothing new to discover and passes unchanged, which is recorded here
    rather than inferred from the exit code.

    `@claude` 2026-10-04, choices the task did not fix, open to reversal: the
    flag is omitted when false; `target` for the default upstream is its host
    and port; the arguments are the parsed JSON, so object keys may arrive in a
    different order than the agent wrote them and duplicate keys collapse;
    wardryx's decide handler ignores unknown members (`json.NewDecoder` with no
    `DisallowUnknownFields`, wardryx at `36df366`), so the two sides ship in
    either order and an older wardryx ignores `tool_call`.
    *(test: in `tests/it/mcp_broker.rs`,
    `the_decide_body_for_a_tools_call_carries_name_arguments_and_target`,
    `a_named_upstream_is_the_target_by_its_name`,
    `a_secret_handle_reaches_the_pdp_as_the_handle_and_never_as_the_value`
    (the ordering; it also asserts the upstream got the value, so the handle
    was a real one),
    `oversized_arguments_are_replaced_by_the_flag_and_still_forwarded_whole`,
    `arguments_at_the_cap_are_sent_and_a_call_with_none_says_nothing_of_truncation`
    and `hostile_arguments_never_panic_and_the_broker_keeps_serving` (nesting
    past the parser's limit, a million-character string, a wide object,
    non-object shapes, invalid UTF-8, then a normal call still served); in
    `tests/it/wardryx.rs`,
    `the_llm_paths_decide_body_has_no_tool_call_even_with_tools_offered`; in
    `gateway::wardryx`, `a_call_over_the_cap_loses_its_arguments_and_says_so`,
    `the_cap_is_on_serialized_bytes_and_inclusive`,
    `arguments_that_serialize_to_exactly_the_cap_in_many_shapes_never_panic`
    (200 seeds), `an_oversized_call_goes_out_as_valid_json_without_arguments_and_flagged`,
    `a_decide_with_no_call_has_no_tool_call_member_at_all`,
    `a_tool_call_gets_the_tool_budget_and_a_model_call_keeps_the_shared_one`,
    `the_environment_names_reach_the_tool_timeout`,
    `the_tool_timeout_defaults_to_the_shared_budget` (renamed 2026-10-12, see
    above) and
    `a_set_tool_timeout_is_read_and_a_set_unusable_one_is_the_shared_budget`.
    Seven of the new tests in `gateway::wardryx` and five in
    `tests/it/mcp_broker.rs` were red by assertion against the plumbing with the
    broker passing `tool_call: None`, a naive `ToolCall::new` that never
    truncates and a decide that ignored the tool timeout, verbatim
    `left: Null right: String("Bearer {{secret:gh}}")`,
    `left: Some(Object {"blob": ...}) right: None` and
    `left: Deny right: Allow`; the LLM-path test and the hostile test were
    green on both sides and are held by mutants. Twelve mutants planted in the
    product code and reverted, each caught by a named test: the secret
    injected before the gate (`a_secret_handle_reaches_the_pdp_as_the_handle_and_never_as_the_value`
    alone); truncation cutting the JSON to its first 16 KiB with the flag set
    (six tests, among them `oversized_arguments_are_replaced_by_the_flag_and_still_forwarded_whole`);
    `tool_call` sent on the LLM path
    (`the_llm_paths_decide_body_has_no_tool_call_even_with_tools_offered`); the
    cap exclusive (`the_cap_is_on_serialized_bytes_and_inclusive`,
    `arguments_at_the_cap_are_sent_and_a_call_with_none_says_nothing_of_truncation`);
    the tool timeout used for every decide, and never used
    (`a_tool_call_gets_the_tool_budget_and_a_model_call_keeps_the_shared_one`,
    both); the wrong variable name
    (`the_environment_names_reach_the_tool_timeout`); zero accepted as a
    timeout (`a_set_tool_timeout_is_read_and_a_set_unusable_one_is_the_shared_budget`);
    `target` the whole URL, and an unnamed upstream with no target
    (`the_decide_body_for_a_tools_call_carries_name_arguments_and_target`); the
    flag always sent
    (`arguments_at_the_cap_are_sent_and_a_call_with_none_says_nothing_of_truncation`,
    `the_wire_body_for_a_call_names_the_call`); an oversized object sent
    anyway (six tests). Scenarios: `features/the-broker-sends-the-tool-call.feature`,
    nine, each bound. Not a script gate: the order of two statements in
    `process` is held by the test, and a regex over the source for "the gate
    sits above the injection" is the shape invariant 34 names and this
    repository has found fail silently.)*

    **Where it says nothing.** The decision cache key is unchanged and does not
    include the arguments, so a PDP whose answer depends on them must answer
    `cacheable: false`, as it already must for any per-request rule (the
    module doc of `wardryx.rs` says why); one that answers `true` has its
    verdict reused for other arguments of the same tool for the TTL. The
    handle-versus-value guarantee is about vault secrets only: a raw secret the
    agent typed into the arguments itself reaches the PDP when
    `TOKENFUSE_MCP_DLP` is `shadow` or `off`, and PII does when
    `TOKENFUSE_MCP_DLP_PII` is `shadow` or `off`. The PDP is told the arguments
    and nothing here makes it use them; a deployment whose wardryx has no
    argument-aware rule gains only a larger request (at most 12 KiB). A
    `tools/call` with no `params.name` sends `name: ""`. The stdio transport
    reaches the same code and sends the same member, but has no agent id, so an
    enforcing gate refuses it before asking, as invariant 36's neighbours
    always did.

75. **A remote site seeds its runs' spend through a read that names only its
    own runs.** Invariant 70 seeds a restarted gateway's run ledger with one
    `GET /v1/runs`, which lists the whole org (agents, owners, units, every
    site's runs). The hub's public entry (stack-k8s invariant 23) answers it
    404 at the edge for exactly that reason, so a remote site's gateway
    seeded nothing. Measured 2026-10-05 on a hub migration forge -> GCP ->
    forge: run `mig-flint` had 2566 uUSD at the hub and a 4500 budget; the
    site gateway behind the GCP hub's entry logged "pending run spend could
    not be seeded" and admitted a call estimated at about 2550 (it counted
    only the 1278 it had seen since its restart); at home, with an
    in-cluster gateway that seeds, the same call at the same budget got 402.

    `GET /v1/run-spend?since_millis=` (`http.rs::run_spend`,
    `Store::run_spend_for_site`) answers an org key bound to a site
    (invariant 65's 4th segment), of any role, with `{run_id,
    spent_microusd, killed}` for the runs whose `RunAgg::site` is that site,
    nothing else, in `/v1/runs`'s own window and kill overlay and with its
    `x-fuse-runs-window` header. The org and the site both come from the
    key. Any other credential this plane knows (an unbound org key of any
    role, a paired device, an OIDC token) is `403`, never the org: the entry
    cannot tell an admin key from a site key, so the route itself must not
    answer more than one site whoever calls it. No key or an unknown key is
    `401`.

    The gateway asks `/v1/run-spend` first and falls back to `/v1/runs` ONLY
    on 403 (a key bound to no site: the in-cluster gateway, which already
    reads `/v1/runs`) or 404 (a Cloud older than the route, or an entry that
    does not carry it). Every other answer is final: a 200, an empty one
    included, is the site's whole truth, and falling back on it would hand a
    site-bound key every other site's runs wherever `/v1/runs` is reachable;
    a 401 or a 5xx is not fixed by another route with the same key. One
    `SEED_TIMEOUT` covers both tries. The startup line names the URL that
    answered. Everything else is invariant 70 unchanged: the 31-day window,
    the 4 MiB body bound, the killed/blank/negative skips, the take-once
    credit before the budget gate.

    `@decided 2026-10-05`: the hub entry carries this one read, scoped to the
    caller's own site, and nothing wider.

    **Where it says nothing.** A run's site is "last non-empty wins"
    (invariant 65), so a run pushed by two sites belongs to whichever pushed
    last, and the other site is not told its spend after a restart. After a
    hub migration the site's new key must carry the same site name the old
    hub recorded, or its runs belong to a name nobody holds. The Cloud's
    figure is still the hub's view: spend a site gateway queued and lost
    before a restart (invariant 53) is in neither. Startup only, as
    invariant 70.
    *(test: `crates/cloud/tests/it/run_spend.rs`, nine, all red first against
    the unfixed Cloud (the route answered 404, `left: 404 right: 200` or the
    matching status): `a_site_key_reads_the_spend_of_its_own_sites_runs_only`
    (the 2026-10-05 figures), `a_row_carries_exactly_run_id_spend_and_killed`,
    `a_key_bound_to_no_site_is_refused_whatever_its_role`,
    `no_key_or_an_unknown_key_is_unauthorized`,
    `a_site_bound_key_of_any_role_is_scoped_to_its_site`,
    `the_same_site_name_in_another_org_reads_nothing_of_this_one`,
    `a_killed_run_says_so`,
    `since_millis_selects_runs_and_the_window_header_names_it`,
    `a_run_last_pushed_by_another_site_belongs_to_that_site`;
    `cloudsink::tests::a_site_gateway_seeds_from_its_sites_route_when_the_org_list_is_closed`
    (red: `Err(Status(404))`),
    `an_empty_site_answer_never_falls_back_to_the_org_list` (red: seeded
    `someone-elses`), `only_403_or_404_on_the_site_route_falls_back` (red:
    a 401 seeded from `/v1/runs`), and the guard
    `a_refused_or_absent_site_route_falls_back_to_the_org_list`, green on both
    sides, which is what keeps every invariant-70 test unchanged.
    `crates/cloud/tests/it/openapi.rs` lists the path. Seven mutants planted in
    the product code 2026-10-05 and reverted, each caught by name: the site
    filter removed (`a_site_key_reads_the_spend_of_its_own_sites_runs_only`,
    `a_site_bound_key_of_any_role_is_scoped_to_its_site`,
    `a_run_last_pushed_by_another_site_belongs_to_that_site`); an unbound
    key answered for site `""` (`a_key_bound_to_no_site_is_refused_whatever_its_role`);
    the kill overlay dropped (`a_killed_run_says_so`); the window dropped
    (`since_millis_selects_runs_and_the_window_header_names_it`); the
    fallback taken on any error (`only_403_or_404_on_the_site_route_falls_back`);
    the site route never asked
    (`a_site_gateway_seeds_from_its_sites_route_when_the_org_list_is_closed`,
    `an_empty_site_answer_never_falls_back_to_the_org_list`); the fallback
    taken on an empty 200 (`an_empty_site_answer_never_falls_back_to_the_org_list`).
    Scenarios: `features/a-remote-site-remembers-run-spend.feature`, ten,
    each bound. Not a script gate: the rule is the handler's credential
    match, the store filter and the fallback condition, held by
    `cargo test`; the entry's route set is stack-k8s's own gate.)*

76. **The broker speaks MCP's streamable HTTP to its upstream: it says what it
    accepts, and it reads what it said it accepts.** The broker's forward to
    the real MCP server set `content-type` and nothing else, so it went out
    with reqwest's default `accept: */*`. The streamable HTTP transport
    requires a client to list both `application/json` and
    `text/event-stream`, and the official MCP Python SDK 1.x matches each
    entry by prefix with no wildcard rule (`_check_accept_headers`, 1.30.0),
    so it answered every broker request 406. @measured 2026-10-05, a FastMCP
    server on `mcp` 1.30.0 behind `tokenfuse mcp-broker` built from
    `a99a6a7`: `initialize`, `tools/list` and `tools/call` each came back
    `upstream error: HTTP status client error (406 Not Acceptable)`, in JSON
    mode and in the default stream mode alike. SDK 2.x reads `*/*` as both
    types and was not refused, but it answers as `text/event-stream` by
    default, and the broker parsed every body as one JSON document: `bad
    upstream json: expected value at line 1 column 1` on `mcp` 2.3.0, same
    date.

    The broker now sends `crate::mcpclient::MCP_ACCEPT`, the one constant the
    `mcp-scan` client already sent, and `upstream_reply` reads the answer by
    its content type. `text/event-stream` goes through
    `mcpclient::parse_sse_frames`, which is invariant 55's WHATWG splitter, so
    this crate keeps one reading of an event stream; the reply is the first
    event whose data is a JSON-RPC response, a `result` or an `error`, with
    the request's own id. A server request or a notification on the same
    stream is neither, even when it reuses the id: the broker answers with one
    JSON document and relays neither. A stream with no such event is a
    JSON-RPC error naming the request id, never a guess. Any other content
    type, an absent one included, is read as one JSON document exactly as
    before. The reply then goes through the same poisoning scan, rug-pull diff
    and DLP redaction a JSON reply always did, which is the half that must not
    move: an event stream is not a way around them.

    `@claude` 2026-10-05: sending the Accept alone would have moved the
    default-configured Python server from a 406 to a parse error, and
    claiming to accept a type the broker cannot read is the same fault the
    other way round, so the reading is in the same change.
    *(test: in `tests/it/mcp_broker.rs`,
    `a_server_that_refuses_a_wildcard_accept_answers_the_broker` and
    `the_accept_header_names_json_and_event_stream` (a stub that judges
    `Accept` as SDK 1.30 does),
    `an_event_stream_reply_is_answered_with_its_response_frame`,
    `an_event_stream_without_the_response_is_an_error_naming_the_request`,
    `a_secret_in_an_event_stream_reply_is_redacted` and
    `a_poisoned_tool_list_in_an_event_stream_is_blocked`; in
    `gateway::mcpbroker`,
    `an_event_stream_reply_yields_the_response_to_this_request`,
    `an_error_frame_is_a_response_too`,
    `a_response_to_another_request_is_not_this_ones`,
    `a_json_reply_is_read_as_json_with_or_without_a_content_type` and
    `hostile_reply_bodies_never_panic` (200 seeds). Red first, @measured
    `cargo test -p tokenfuse-gateway --test mcp_broker` and `--lib
    mcpbroker::tests` 2026-10-05 against the tree with `upstream_reply`
    extracted and still JSON-only and no `accept` set: all six integration
    tests failed, the two Accept tests on `406 Not Acceptable` (the second
    `left: Null right: String("application/json, text/event-stream")`), the
    four stream tests on `bad upstream json: expected value at line 1 column
    1`; three of the five unit tests failed the same way; the JSON test and
    the hostile sweep were green on both sides and are held by mutants.
    Seven mutants planted in the product code 2026-10-05 and reverted, each
    caught by name: the `accept` header removed
    (`a_server_that_refuses_a_wildcard_accept_answers_the_broker`,
    `the_accept_header_names_json_and_event_stream`); the content type
    ignored (seven tests); any event carrying the id taken as the response
    (`an_event_stream_reply_is_answered_with_its_response_frame` and four
    more); the id not compared (`a_response_to_another_request_is_not_this_ones`);
    an `error` event not taken as a response (`an_error_frame_is_a_response_too`);
    the JSON reading limited to `application/json`
    (`a_json_reply_is_read_as_json_with_or_without_a_content_type`); the
    content type compared case-sensitively
    (`an_event_stream_reply_yields_the_response_to_this_request`). Scenarios:
    `features/the-broker-speaks-streamable-http.feature`, five, each bound.
    Not a script gate: the rule is `upstream_reply` and one header, held by
    `cargo test`.)*

    **Where it says nothing.** Sessions, `MCP-Protocol-Version` and
    notifications are invariant 77's. The broker does not stream: it
    buffers the whole body, unbounded as the JSON path always was, so a server
    that keeps a stream open after its response, or sends a server request
    and waits for an answer the broker never gives, holds the call until the
    upstream closes or the client gives up (the broker's client sets no
    timeout, `main.rs`).

77. **The broker carries the session a stateful MCP server opens, bound to the
    server that opened it and the credential that asked.** A server on MCP's
    streamable HTTP transport may open a session on `initialize`, name it in
    an `Mcp-Session-Id` response header, and refuse any later message that
    does not carry it; the official Python SDK does exactly that in its
    default mode. The broker passed neither the id nor `MCP-Protocol-Version`
    along. @measured 2026-10-05, a FastMCP server on `mcp` 1.30.0 and an
    MCPServer on `mcp` 2.3.0, both stateful, behind `tokenfuse mcp-broker`
    built from `2bd59cd` (scratch scripts `repro.sh` and `raw.sh`, the SDK's
    own `streamablehttp_client` driving the first): `initialize` returned its
    result with no session header, `notifications/initialized`, `tools/list`
    and `tools/call` each came back `upstream error: HTTP status client error
    (400 Bad Request)`, and the SDK client raised on its first call after
    `initialize`. The stdio transport failed the same way, and answered the
    notification with a line. A notification over HTTP got `200` and a
    JSON-RPC error with `id: null`, where JSON-RPC answers a notification with
    nothing; on a stateless server it got `bad upstream json: EOF while
    parsing a value at line 1 column 0`, the server's empty 202 read as JSON.

    **Over HTTP the client holds the session, and the broker binds it.** The
    broker is where many callers become one: behind it the upstream sees the
    broker and whatever it injected, never which caller opened a session, so
    the upstream cannot bind a session to a caller and the broker has to
    (`crate::mcpsession`). The id a client receives is the upstream's own id
    behind a tag, `tf1.<tag>.<upstream id>`, the tag an HMAC-SHA-256 under a
    key drawn once per process over the upstream's URL, the door credential
    that admitted the call (`key:<key_id>`, `proof:<client_id>`,
    `xaa:<client_id>`, empty when the door is open) and the upstream id,
    length-prefixed so no two bindings serialise alike. A presented id is
    unwrapped only when its tag matches the upstream the call is about to
    reach and the credential it came with, checked right after the upstream
    is resolved and before any secret is resolved or any policy asked; any
    other id, the upstream's raw id included, is `404` with JSON-RPC
    `-32010` and nothing is forwarded, which is the answer that sends an MCP
    client back to `initialize`. So a session opened on one named upstream is
    never sent to another (`X-Fuse-Mcp-Upstream`), and one caller cannot ride
    a session another caller opened. The id is relayed whenever the upstream
    names one, not only on `initialize`, and the same session is the same id
    every time. An upstream id a header cannot carry (outside visible ASCII,
    or over 512 bytes) is not relayed. Nothing is stored: the tag carries the
    binding, so there is no table to grow or evict. The client's
    `MCP-Protocol-Version` goes upstream as it came.

    **Over stdio the broker holds the session itself**, because one process
    is one client and there is no header to carry it (`run_lines`, which
    `run_stdio` hands stdin and stdout). It keeps the upstream's id and the
    `protocolVersion` the `initialize` result named, and sends both on every
    later message; a new `initialize` goes out without the old session and
    replaces both.

    **A notification gets no JSON-RPC answer.** A message with a `method` and
    no `id` is forwarded with the session like any other. Accepted, HTTP
    answers `202` with no body and stdio writes nothing; the upstream's empty
    body is never parsed. Refused, HTTP answers the upstream's own status (or
    `502` when the upstream was not reached, `400` when the broker refused it
    before forwarding) with a JSON-RPC error whose `id` is null, which the
    specification allows, and stdio writes nothing and logs the refusal. An
    upstream `404` to a call that carried a session is relayed as `404`
    (`-32010`), so the client opens a new session rather than reading an
    ordinary error.

    `@claude` 2026-10-05, choices under delegated authority, open to reversal:
    a bound pass-through rather than a session table, because it binds the
    session without memory to bound and without state to lose more often than
    the process; the credential in the binding, because the upstream cannot
    tell callers apart and the specification asks a server to bind a session
    to its user; stdio held by the broker rather than left broken; no
    transparent re-`initialize` on stdio, because replaying a client's
    `initialize` would invent a session the client never asked for.
    *(test: in `tests/it/mcp_broker.rs`, against a stub that behaves as the SDK
    does in stateful mode,
    `a_stateful_server_keeps_its_session_through_the_broker`,
    `the_protocol_version_reaches_the_upstream`,
    `a_session_from_one_upstream_is_never_sent_to_another`,
    `a_session_opened_by_one_credential_is_refused_to_another`,
    `a_session_id_the_broker_did_not_issue_is_refused`,
    `an_upstream_that_forgot_the_session_sends_the_agent_back_to_initialize`,
    `a_notification_is_accepted_with_no_body`,
    `a_refused_notification_is_an_error_status_without_an_id`,
    `a_notification_the_broker_refuses_itself_is_an_error_status_too`,
    `the_stdio_transport_holds_the_session_itself` and
    `a_new_stdio_initialize_replaces_the_held_session`; in
    `gateway::mcpsession`, `a_bound_session_survives_only_its_own_binding`,
    `an_upstream_id_a_header_cannot_carry_is_not_relayed` and
    `hostile_session_ids_never_panic_and_never_unwrap` (200 seeds). Red
    first, @measured `cargo test -p tokenfuse-gateway --test mcp_broker`
    2026-10-05 against `2bd59cd` with only `run_stdio` split into `run_lines`
    (no behaviour change, so the stdio tests compile): all ten integration
    tests failed, the HTTP ones on `the broker must hand the agent a session
    id with initialize` or `a session id` (no header came back), the refused
    notification `left: 200 right: 400`, the stdio ones `left: [1, null, 2, 3]
    right: [1, 2, 3]` (a line answered the notification) and every later
    call `400 Bad Request`. The three unit tests name an API this change adds
    and are held by mutants. Sixteen mutants planted in the product code
    2026-10-05 and reverted (scratch `mutants.py`, each run against `--lib
    mcpsession` and `--test mcp_broker`), each caught by name: the binding
    without the credential (`a_bound_session_survives_only_its_own_binding`,
    `a_session_opened_by_one_credential_is_refused_to_another`), without the
    upstream (the same unit test and
    `a_session_from_one_upstream_is_never_sent_to_another`), without the
    length prefixes (the unit test alone), the tag never compared (four
    tests), a presented id forwarded as presented (six), the session not sent
    upstream (six), the protocol version not sent
    (`the_protocol_version_reaches_the_upstream`,
    `the_stdio_transport_holds_the_session_itself`), the upstream's id never
    relayed (nine), an accepted notification answered with a body
    (`a_notification_is_accepted_with_no_body` and one more), an upstream
    `404` not mapped (`an_upstream_that_forgot_the_session_sends_the_agent_back_to_initialize`),
    stdio keeping the old session across `initialize`
    (`a_new_stdio_initialize_replaces_the_held_session`), stdio answering a
    notification (`the_stdio_transport_holds_the_session_itself`), any byte
    allowed in a relayed id (`an_upstream_id_a_header_cannot_carry_is_not_relayed`),
    a key's id left out of the binding
    (`a_session_opened_by_one_credential_is_refused_to_another`), an
    upstream's refusal of a notification answered `200`
    (`a_refused_notification_is_an_error_status_without_an_id`). One survived
    the first pass: a notification the broker refuses itself, before
    forwarding, answered `200`; no test sent one.
    `a_notification_the_broker_refuses_itself_is_an_error_status_too` was
    added, red against that mutant (`left: 200 right: 400`, the answer
    `2bd59cd` gave too), and catches it.
    @measured end to end 2026-10-05 with the same two stateful servers and
    the same scripts against the built binary: the SDK client initialized,
    listed `['echo']` and got `echo1:hi` and `echo2:hi`; by hand,
    `notifications/initialized` `202` with no body and every response
    carrying the one `tf1.` id; over stdio, three lines for four messages, all
    results; two stateless servers (`stateless_http=True`) still worked and
    their notification became `202`. Scenarios:
    `features/the-broker-keeps-the-mcp-session.feature`, seven, each bound.
    Not a script gate: the rule is `mcpsession` and the forward in `process`,
    held by `cargo test`.)*

    **Where it says nothing.** The key lives in the process, so a restarted
    broker, or a second replica behind a balancer that is not sticky, answers
    `404` to every session the first one bound and the clients start over;
    the stacks run one replica (`stack-k8s/manifests/52-tokenfuse-mcp-broker.yaml`).
    With nothing on the door the binding is the upstream alone, and any
    caller holding an id can use that session. The upstream's own id is
    readable inside the bound one: it is the client's session, not a secret
    from the client. Only `POST` is routed: `DELETE`, which a client sends to
    end a session, and `GET`, which opens the server's own stream, are `405`,
    which the specification allows, so a session ends when the upstream
    expires it and nothing the server sends outside a response reaches the
    client. On stdio an upstream that forgot the session is a JSON-RPC error
    until the client sends `initialize` again; the broker does not
    re-initialize for it. A client's JSON-RPC response (an answer to a server
    request, `id` and no `method`) is not a notification here and goes the old
    way, as before.

78. **A crate has one integration-test binary, and a debug build carries line
    tables, not full debug info.** Every file directly under a crate's `tests/`
    is a binary of its own, and each links the crate's whole dependency graph.
    In the gateway that was 28 binaries of roughly 200 to 230 MB each, all of
    DataFusion inside every one with full debug info, so one `cargo test` after
    a one-line change relinked about forty binaries across the workspace and
    wrote about 8 GB. Reported 2026-10-06: Rust builds of this estate wrote
    about 3.9 TB to a laptop SSD in under seven days.

    A crate's integration tests are modules of `tests/it/main.rs` now
    (gateway, cloud, core, and the separate `crates/cluster` workspace), with
    the gateway's shared helpers at `tests/it/common/`, declared once. Every
    test function kept its name, so `scripts/features-are-bound.sh` still binds
    every scenario; the full name a filter sees gains the module path, so one
    file's tests run as `cargo test -p <crate> --test it <module>::`, and a
    needle that reads libtest's `failures:` list carries the module path too
    (the D9 cases in `gates-have-teeth.sh`). Dated `@measured` commands
    elsewhere in this file name the old targets on purpose: they record what
    was run then, and this file does not rewrite its own measurements.

    **One process is the price, and it was audited before the merge, not
    after.** Nothing in any moved file sets or removes an environment variable,
    changes the working directory, or installs a signal handler; scratch paths
    keyed on the process id carry a per-file prefix, so sharing one pid makes
    no two of them collide; the fixed ports are inside single files. The one
    real hazard was `shadow_tool_pruning`: it installed a process-wide DEBUG
    `tracing` subscriber and counted every WARN line in it, which was safe only
    while it was alone in its process. Inside the shared binary every other
    module's warnings would have landed in that buffer and been counted, and
    the test would have failed or passed on scheduling. Its capture is now a
    `Dispatch` of its own attached to its own request futures with
    `WithSubscriber`, which sees exactly the lines the gateway writes while
    answering those requests (the filter-tools warning is emitted inline in
    that future, not in a spawned task), and the serialising lock it needed is
    gone with the global buffer.

    **One binary is allowed apart, and says why in the gate.**
    `crates/gateway/tests/cluster_backend.rs` is `#![cfg(feature = "cluster")]`
    and has its own CI step, `cargo test -p tokenfuse-gateway --features
    cluster --test cluster_backend`, unchanged. It is now a `[[test]]` with
    `required-features = ["cluster"]`, so a plain `cargo test --all` no longer
    builds and links an empty binary for it. `crates/delegation` keeps its one
    file, which is already one binary.

    `[profile.dev]` is `debug = "line-tables-only"` and every dependency is
    `debug = false`, in the root workspace and in `crates/cluster`. A panic and
    a backtrace keep file and line; a debugger loses local variables, which is
    one line to set back locally (`CARGO_PROFILE_DEV_DEBUG=true`). Release
    builds are untouched. `crates/radar` is not changed: its eBPF half is built
    by `aya-build` and BTF comes from debug info, and nothing in this
    environment can build it to check what a profile change would do there.
    *(gate: `scripts/one-test-binary-per-crate.sh`, which discovers every
    `[package]` under `crates/` rather than listing them and counts the two
    shapes cargo turns into a test binary, `tests/<name>.rs` and
    `tests/<name>/main.rs`. Four cases in `gates-have-teeth.sh`: a second
    `tests/*.rs` planted (must fail naming the crate), a module file under
    `tests/it/` (must NOT fire), an allow-list entry whose file is gone (must
    fail as STALE), and every crate manifest removed (must fail as measured
    nothing). The harness's `restore` now also runs a scoped `git clean`,
    because a planted file is untracked and `git checkout` cannot remove it.
    It does not read a `[[test]]` entry whose `path` points outside `tests/`;
    nothing here has one.)*

    **Measured, both changes together, on the same 4-vCPU VM.** `@measured`
    2026-10-06, `main` at `9178df2` against this branch, `cargo clean` before
    each side, the same commands; bytes written are the `write_bytes` the
    kernel counted for cargo and every process under it, so they include
    binaries rewritten in place that `du` cannot see. Root workspace: `cargo
    test --all --no-run` from clean produced 56 test executables (17.8 GB of
    them) and now 12 (0.64 GB), wrote 26.9 GB and now 4.3 GB, left 25.0 GB in
    `target/` and now 3.4 GB, in 215 s and now 151 s. After `touch
    crates/gateway/src/lib.rs` the same command wrote 18.8 GB in 43 s and now
    1.3 GB in 6.5 s. `crates/cluster`: 6 executables to 3, 3.4 GB written from
    clean to 1.5 GB, 1.1 GB after touching its `lib.rs` to 0.35 GB. `cargo
    test --all --no-fail-fast` passed the same 1660 tests by name on both
    sides (the integration tests compared with their new module prefix
    removed), and the cluster workspace 13 and 13. Both sides failed the same
    two, `events_export_startup::a_control_plane_whose_events_file_cannot_be_created_says_so_at_warn_and_keeps_running`
    and `events::tests::an_unwritable_directory_is_named_at_warn_and_the_export_is_off`,
    because that VM runs as root and both refuse to measure a 0500 directory
    as root; run as `nobody` on the branch, both pass. The split between the
    two changes was not measured: each figure is the binaries and the profile
    together.

79. **A price-book row is a dated reading of a vendor's page, and a call the
    book cannot price says so.** Measured 2026-09-17 on the appliance proving
    run (tokenfuse#305): a `claude-sonnet-5` call of 2874 input and 200 output
    tokens settled at 0.05811, the 15/75 fallback, because the book had no row;
    the list rate is 2/10 (the vendor's footnote: the 3/15 increase scheduled
    for 2026-09-01 "will not occur"), so the right figure was 0.007748. Every
    Bedrock and Google Cloud id was in the same place (tokenfuse#313). The book
    now carries a row for every Claude id Anthropic lists under the Claude API,
    Bedrock (`anthropic.*`, `-v1:0` base ids, `global.`/`us.`/`eu.`/`jp.`/`apac.`
    profiles as the vendor's table marks them), Google Cloud (`@`-dated) and
    OpenRouter (`anthropic/claude-*`, only the ids whose page showed all five
    rates), one list rate per model in `pricebook.rs::CLAUDE` with the URL and
    the read date (2026-10-07) beside it. A rate in that table is true on its
    date and on no other; re-read the page before trusting one.

    `@claude` 2026-10-07, choices under delegated authority: both clouds bill a
    regional endpoint 10 percent above a global one (Anthropic's Bedrock and
    Google Cloud pages), and an id that does not say which endpoint served it
    (a bare `anthropic.*` id, a geo profile, a `@`-dated id) is priced with the
    premium, the ADR-8 side; a Google dateless id is the Claude API's id and is
    priced at list, under-charging a regional Google call by 10 percent, which
    is what `TOKENFUSE_PRICE_BOOK` is for. AWS's and Google's own price pages
    could not be opened from the machine that wrote the rows (egress policy),
    nor could openrouter.ai, whose rates were read from its pages through the
    search index; that is recorded in the module doc rather than implied away.

    Every metered answer, streamed or not, carries `x-fuse-price: known` or
    `fallback` (the streamed one carried nothing until this change), decided by
    one function (`proxy::price_basis`) that also warns once per model id the
    fallback prices, bounded like the clamp log (invariant 73). The fallback
    itself is unchanged and stays at least every row in input and output; one
    pre-existing column breaks it, `o1`'s cached input (7.50 against the
    fallback's 1.50), named in the test as the only exception rather than fixed
    here, because raising the fallback moves the price of every unknown model.

    `TOKENFUSE_PRICE_BOOK` (`crate::pricefile`) is an operator file of rows in
    the published book's own shape, read once at startup, replacing a built-in
    row of the same id or adding one; the fallback is not settable from it. It
    is hostile input: unknown keys refused at both levels, every field required,
    rates whole non-negative micro-USD at most USD 1,000 per Mtok, model ids 1
    to 256 visible ASCII bytes and unique, at most 1 MiB and 4,096 rows, and a
    set but unusable file exits 2 naming the variable. Additive: not in
    `compat/1.0.json`.

    Read again 2026-11-23: every Claude 5 and Fable model gained its Bedrock `global.` profile at list
    and its `us.`, `eu.`, `jp.` and `au.` profiles at list plus 10 percent (the Bedrock page names the
    global endpoint for these models and those four inference profiles, and the id
    `global.anthropic.claude-fable-5-2`; the others follow its form); Fable 5, 5.1 and 5.2 and Opus
    4.5, 4.6 and 4.7 gained their OpenRouter ids at list; and Gemini 4 on the Gemini API gained its
    bare ids (`gemini-4-carbon`, `-argon`, `-neon`, `-hydrogen`; Carbon and Argon at the price in
    effect that day, the promotional rate through 2026-11-30, raised to the standard rate on
    2026-12-01; `@decided 2026-11-23`: a row carries today's price), read from
    aistudio.google.com/docs/pricing. (`@claude` 2026-12-09: that 2026-11-23 decision is superseded
    by invariant 157, a row's dated schedule.) The Bedrock profile ids other than
    `global.anthropic.claude-fable-5-2` are derived from AWS's id convention and Anthropic's 10 percent
    rule, not read from a table. Vertex AI's Gemini 4
    rows are not in the book: its pricing page could not be read that day.

    Read again 2026-12-09, every vendor's page: Gemini 4 Carbon and Argon on the Gemini API were still
    the November promotional 2.00 / 10.00 / 0.10 a week after it ended, and are 4.00 / 20.00 / 0.20;
    the Gemini API's other current ids gained bare rows (3.8, 3.6 Flash, 3.5 and 3.1 Flash-Lite, 3.1
    Pro Preview with its 200K tier, 2.5 Flash-Lite), and the ids it reroutes (2.5 Pro and 3.7 Flash
    to 3.8 Flash, 2.5 Flash to 3.5 Flash-Lite, 3.5 Flash to 3.6 Flash, from aistudio.google.com/docs/
    deprecations) are priced at the replacement's rate, which the page says they are billed at;
    Vertex AI's Gemini 4 rows were read (the page loaded through a plain HTTP fetch) and added at the
    non-global rate; gpt-5.6-sol is 5.00 / 30.00 / 0.50 / 6.25 and 10 / 45 / 1.00 / 12.50 above 272K,
    where the row was still the 4 / 20 of 2026-10-13. Every other Anthropic, OpenAI, DeepSeek and
    Z.ai rate was re-confirmed; Moonshot's page rendered empty tables and `kimi-k3` is unchanged.
    *(test: `pricebook::tests::gemini_4_on_the_gemini_api_prices_at_its_list_rate` (red in CI on the
    test-only commit: `left: (2000000, 10000000, 100000, 2000000, 2000000)`),
    `a_rerouted_gemini_api_id_costs_what_its_replacement_costs` (red: `left: Some(Microusd(73500))
    right: Some(Microusd(3675))`), and the Vertex and OpenAI tables in the same module)*

    Amazon Bedrock in Europe (Frankfurt), eu-central-1, read 2026-12-09 from AWS's Price List offer
    file for the region (`pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonBedrock/current/
    eu-central-1/index.json`, publication 2026-12-04; aws.amazon.com and docs.aws.amazon.com did not
    resolve from the machine that read it): Amazon Nova 2 Lite (in-region and `eu.` 0.429 / 3.597,
    cache read 0.10725, cache write 0; `global.` 0.39 / 3.27 / 0.0975 / 0), Nova Micro, Nova Lite and
    Nova Pro (cache write 0, each with a cache-write SKU at 0.00 in the file), and gpt-oss-20b and
    gpt-oss-120b (no cache SKU, so the cache columns are the input rate), each under its Bedrock id
    and, for gpt-oss, the bare `openai.gpt-oss-*` name. Until then each was charged at the fallback.
    The Nova rows' cache floor is 1,000 tokens and gpt-oss names none, from Bedrock's
    prompt-caching page as a review of these rows read it on 2026-12-09. `@claude` 2026-12-09, under
    delegated authority: the ids are AWS's model-id convention, not read from a table; an id that
    names no region is priced at Frankfurt's rate, which is above us-east-1's. Nova 2 Pro and Nova 2
    Omni (global-only in Frankfurt) are not added, and Bedrock's priority (1.75x) and flex (0.5x)
    tiers are not told apart.
    *(test: `pricebook::tests::bedrock_eu_central_1_ids_price_at_the_regions_rate` and
    `a_nova_2_lite_call_in_frankfurt_is_priced_at_its_rate_not_the_fallback`, red on the test-only
    commit; `settle::tests::settle_amount_on_an_unknown_model_with_no_tokens_is_still_the_estimate`
    takes an id no row carries and asserts it is unknown, red with the Nova 2 Lite id it used
    before; three teeth cases. Scenarios: `features/bedrock-in-frankfurt-is-priced-at-the-regions-rate.feature`)*
    *(test: `pricebook::tests::every_vendor_listed_id_prices_at_its_list_rate`
    (expectations written by hand, red first with 52 ids at the fallback; 46 more ids added
    2026-11-23), `gemini_4_on_the_gemini_api_prices_at_its_list_rate`,
    `haiku_5_5_bedrock_profiles_carry_the_long_prompt_tier`,
    `the_measured_sonnet_5_call_settles_at_list_not_the_fallback` (red: `left:
    Some(Microusd(58110)) right: Some(Microusd(7748))`),
    `a_truly_unknown_id_still_falls_back`,
    `the_fallback_is_at_least_every_row_in_every_column`; `proxy::tests::`
    `a_listed_model_is_priced_known_at_its_list_rate` (red: `left: "fallback"
    right: "known"`), `a_model_nobody_priced_still_says_fallback`,
    `a_streamed_answer_says_which_price_it_was_reserved_at` (red: `left: None`),
    `the_fallback_is_logged_once_per_model` (red: `left: 0 right: 1`); seven in
    `pricefile::tests` including `hostile_bytes_never_panic_and_never_slip_a_bound`
    (200 seeds); `tests/it/price_book_startup.rs`, two, over the real binary.
    Ten mutants planted 2026-10-07, all caught by name in the pull request; two
    are cases in `gates-have-teeth.sh`. Scenarios:
    `features/the-price-book-prices-every-listed-model.feature`, eight, each
    bound. Not a script gate)*

80. **An OpenAI-shaped usage is charged the output its provider bills: the
    larger of `completion_tokens` and `total_tokens` less `prompt_tokens`.**
    Measured 2026-10-07 against Vertex AI's OpenAI-compatible endpoint
    (`.../endpoints/openapi/chat/completions`, `google/gemini-2.5-flash`, one
    non-streamed answer): `completion_tokens 59`,
    `completion_tokens_details.reasoning_tokens 560`, `prompt_tokens 14`,
    `total_tokens 633`. Google's completion count leaves the reasoning out
    (633 = 14 + 59 + 560) and Google bills reasoning at the output rate;
    OpenAI's completion count already holds it, `reasoning_tokens` being a
    detail of it (total = prompt + completion). `apply_openai` read
    `completion_tokens` alone, so every Gemini thinking call through the
    OpenAI door settled about a tenth of its output: 152 micro-USD for a call
    the provider bills at 1552 at Vertex's gemini-2.5-flash rates, the ADR-8
    direction reversed.

    The rule (`apply_openai`, `provider.rs`): output is
    `completion.max(total.saturating_sub(gross_prompt))`. `gross_prompt` is
    `prompt_tokens` as the provider reports it, cached subset included, since
    that is what the total contains; the cached subset is netted out of the
    INPUT only, as invariant 45 says. For OpenAI the gap equals the
    completion count and nothing changes. The reasoning detail is never added
    to the completion count, which for OpenAI would count it twice. A total
    below the prompt, or below prompt + completion, never lowers the output
    below the completion count and never wraps. The four figures are kept in
    `OpenAiNetting` across every event of one body, last non-zero wins, and
    the output is written from that state by any object carrying
    `prompt_tokens`, `completion_tokens` or `total_tokens`, so the order a
    stream delivers them in cannot change the result; a details-only object
    writes no output, as before. A usage with no `total_tokens` is read
    exactly as before. A total with no prompt count anywhere is charged whole
    as output (the unreported prompt priced at the output rate rather than not
    at all), `@claude` 2026-10-07 under delegated authority.

    What this does not cover: a Google-shaped usage with no `total_tokens`
    still settles on the completion count alone, since nothing in the body
    says what the reasoning was; no row in the built-in price book prices a
    Gemini id (invariant 79's rows are Claude's), so a Gemini call settles at
    the fallback rates unless `TOKENFUSE_PRICE_BOOK` names it (closed for the
    current Gemini text models on Vertex AI by invariant 82, 2026-10-08); and the
    pre-flight estimate (`estimate.rs`) never read `completion_tokens` and is
    unchanged: it reserves `max_completion_tokens` (or `max_tokens`, or 1024)
    of output, and whether Google counts reasoning inside that cap was not
    measured, so a thinking call can reserve less than it settles.
    *(test: `provider::tests::` `a_vertex_reasoning_usage_is_charged_its_reasoning_as_output`
    (red in CI on the test-only commit: `left: 59 right: 619`; five more of
    the eight below were red there too, the hostile one on its `u64::MAX`
    total, `left: 50`; the double-count and no-total tests are controls and
    passed on the old code by design), `an_openai_reasoning_usage_is_not_counted_twice`,
    `a_usage_without_total_tokens_keeps_the_completion_count`,
    `a_total_below_prompt_plus_completion_never_lowers_the_output`,
    `a_streamed_vertex_final_chunk_is_charged_its_reasoning`,
    `the_total_and_the_prompt_count_on_separate_chunks_still_give_the_gap`,
    `a_total_with_no_prompt_count_is_charged_whole_as_output`,
    `a_vertex_usage_with_cached_tokens_nets_the_cache_and_keeps_the_reasoning`;
    `tests/it/reasoning_tokens_are_output.rs`, two, through `app()` and the
    real `HttpProvider` against a local upstream, buffered and streamed (not
    run red: cargo stopped at the failing lib binary first; on the old rule
    they settle 59 output tokens, 152 micro-USD against the 1552 asserted, by
    reasoning). Three mutants are cases in
    `gates-have-teeth.sh`: the output read from `completion_tokens` alone,
    the reasoning detail added on top, and the gap taken against the prompt
    net of the cache. Scenarios:
    `features/a-thinking-models-reasoning-is-billed-as-output.feature`, eight,
    each bound. Not a script gate)*

81. **A call refused for identity is exported under the credential that made
    it, never under the agent id it claimed; every FOCUS row carries its key
    and a blocked row its reason.** Measured 2026-10-07 on a home-lab run with
    `TOKENFUSE_CLIENT_KEYS`, `TOKENFUSE_IDENTITY_MAP` and strict identity in
    enforce: a caller presenting the key `forge-imposter` and the agent id
    `agent://taipanbox.dev/routers/flint` got `403 identity_mismatch`, which is
    right, and the agent event named the key. `tokenfuse focus-export` wrote
    the refused row with `ResourceId` and `x_agent_id` set to the CLAIMED id
    and carried neither the key nor the reason, so CostCrew showed "flint: 2
    blocked" for calls flint never made. The trace row was never wrong: it
    holds the header in `agent_id` and the resolved credential in `key_id`;
    the export threw the second away.

    Two columns are appended LAST, after `x_tool_calls`, so a reader that
    addresses the 26 older columns by position keeps reading them:
    `x_key_id` (`CallRecord::key_id`, read through `COALESCE(key_id, '')`, so
    a trace segment written before the column existed still exports, with
    the key empty) and `x_block_reason` (the Breaker reason's wire string,
    non-empty exactly when `x_blocked` is `true`; a policy plane's own
    `wardryx_deny`/`wardryx_hold` is not a Breaker block and stays empty, as
    `x_blocked` already is). The export's header is now published in
    `contracts/tokenfuse-constants.json` as `focus_export.columns`, generated
    from `focusexport`'s own `HEADER`, because CostCrew's reader retyped the
    names by value (invariant 14's remedy, one more section); additive, so
    `schema_version` stays 1, and `compat/1.0.json` names the rule
    (appended, never reordered or renamed within the major).

    `@claude` 2026-10-08, the `ResourceId` decision, under delegated
    authority: on a row whose `decision` is `identity_mismatch`,
    `ResourceId` and `ResourceName` are `key:<key_id>` and `x_agent_id` is
    empty (`focusexport::filed_under`). The gateway refused that call
    precisely because the credential may not speak as the agent it named,
    so the header names somebody who did not make the call; the key is the
    only identity on the row the caller did not choose. `x_agent_id` is
    emptied too, not left as the claim, because a consumer reads it first
    and `ResourceId` second (CostCrew's `tokenfuse-focus` reader does), so
    changing `ResourceId` alone would have changed nothing a person sees.
    The `key:` prefix keeps a key named like an agent out of that agent's
    figures. With client keys off, `key_id` is empty on every row and the
    refusal (a header contradicting a proven delegation chain) is filed
    under nobody: both columns empty, which a reader can see, rather than
    under somebody, which it cannot tell from the truth; CostCrew then
    refuses that row by name ("no agent") instead of misattributing it. The
    claimed id stays in the Parquet trace and in the `identity_mismatch`
    agent event, where an investigation of the attempt starts. Every other
    row is filed under its `agent_id` exactly as before, a budget block by
    an authenticated caller included.

    What this does not cover: in `TOKENFUSE_IDENTITY_STRICT=warn` a
    mismatched call is forwarded and its row says `allow` with the claimed
    id, because the trace records no mismatch on an allowed call, so the
    export cannot tell; the identity reason (`agent_id_not_allowed`,
    `agent_id_contradicts_proven_chain`, ...) is in the 403 and the agent
    event but not in the trace, so `x_block_reason` says `identity_mismatch`
    and nothing finer; a `wardryx_deny` row still exports as a $0 `settled`
    row with no reason, as before; and the Cloud's own aggregation of
    refused rows is not changed by this.
    *(test: `focusexport::tests::` `an_identity_refused_row_is_filed_under_the_credential_not_the_claim`
    (red in CI on the test-only commit, run 37720477052: `left:
    "agent://taipanbox.dev/routers/flint" right: "key:forge-imposter"`),
    `an_identity_refused_row_with_no_credential_names_no_resource` (red:
    `left: "agent://acme/victim" right: ""`),
    `every_row_carries_the_key_it_was_made_with` and
    `a_blocked_row_names_its_reason_and_any_other_row_names_none` (red: "the
    export has no x_key_id column", "... no x_block_reason column"),
    `hostile_claims_and_keys_never_reach_the_resource_columns` (200 seeded
    rows whose claims and keys hold commas, quotes, CR, LF and a non-ASCII
    letter, read back by a parser written independently of the writer; red
    on the missing column), `a_trace_written_before_key_id_existed_still_exports`
    (a control, green on both sides by design);
    `constants::tests::the_focus_export_columns_are_published_in_export_order`
    (red: the artifact publishes no `focus_export.columns`);
    `proxy::tests::an_impersonation_refused_at_the_door_exports_under_the_credential_that_made_it`,
    the R6 call through the real handler, Parquet sink and export (red:
    `left: "agent://bank.example/fraud/bot1" right: "key:treasury-bots"`).
    The golden `exports_a_fixture_trace_to_the_exact_expected_csv` gained the
    two columns and went red with them. Three mutants are cases in
    `gates-have-teeth.sh`: the refusal filed under the claim again, a block
    reason named on rows the Breaker did not block, and the key dropped.
    Scenarios: `features/a-refused-impersonation-is-filed-under-the-credential.feature`,
    seven, each bound. Not a script gate)*
82. **A Gemini model sold on Vertex AI is priced at the rate Google lists,
    under the id Vertex AI's OpenAI-compatible endpoint takes, and every
    choice the page leaves open is taken on the over-charging side.** Until
    this change the built-in book had no Gemini row, so every Gemini call
    through the OpenAI door settled at the 15 / 75 fallback unless an
    operator file named it: the call invariant 80 measured on 2026-10-07
    (`google/gemini-2.5-flash`, 14 input and 619 output tokens) costs 1552
    micro-USD at Google's rate and settled at 46635, thirty times over.

    `pricebook.rs::GEMINI` holds ten rows, `google/gemini-3.8-flash`,
    `-3.8-flash-cyber`, `-3.7-flash`, `-3.6-flash`, `-3.5-flash`,
    `-3.5-flash-lite`, `-3.1-flash-lite`, `-2.5-pro`, `-2.5-flash` and
    `-2.5-flash-lite`, read on 2026-10-08 from
    <https://cloud.google.com/vertex-ai/generative-ai/pricing> (which now
    redirects to `.../gemini-enterprise-agent-platform/generative-ai/pricing`),
    the current set from the "Model versions" page and the `google/` id form
    from Google's OpenAI-libraries page, all three cited with their date in
    the module. Gemini 2.5 Flash's 0.30 / 2.50 / 0.03 agrees with the reading
    of 2026-10-07. The output rate is the page's "Text output (response and
    reasoning)", which is what invariant 80 settles reasoning tokens at. Google
    charges no cache-write fee, so both write columns are the input rate.

    `@claude` 2026-10-08, choices under delegated authority, each toward
    over-charging (ADR-8): Gemini 2.5 Pro is priced at its rate above 200K
    input tokens (2.50 / 15.00 / 0.25, against 1.25 / 10.00 / 0.125 below),
    because the book holds one rate per model and prices without seeing the
    prompt size, and the page bills every token of a long query at the high
    tier; the Gemini 3 family at its "Non-global" rate, 10 percent above
    "Global", because the id does not say which endpoint served the call (the
    location is in the URL), the rule invariant 79 applies to Claude on the
    clouds; Gemini 3.6, 3.7 and 3.8 Flash at their standard rate (1.65 / 8.25
    non-global), not the introductory 0.75 / 3.75 Google gives back as a 50
    percent credit until 2026-12-31, so until the year ends those rows are
    twice what the credit leaves. (`@decided 2026-12-10`: 3.8, 3.7 and 3.6
    Flash now carry both dated prices, the introductory rate through
    2026-12-31 and the standard rate from 2027-01-01, invariant 157.) Rows price text input: an audio prompt on a
    model that lists a dearer audio rate (2.5 Flash 1.00, 2.5 Flash-Lite 0.30,
    3.1 Flash-Lite 0.55 non-global) is under-charged, the one direction this
    takes the other way, because pricing every text call at the audio rate
    would over-charge the common case up to 3.3x; `TOKENFUSE_PRICE_BOOK` is
    the operator's correction.

    What this does not cover: the preview models (Gemini 3.1 Pro Preview,
    whose id the model pages do not give, and Gemini 3 Flash Preview, whose
    output rate the page does not show), the Live, image, speech and
    embedding models, the retired 2.0 and 1.x ids, and the bare ids the
    Gemini API takes, whose own price list was not read (added 2026-12-09, invariant 79's note
    of that date); the hourly cache
    storage fee, which no usage object reports; and, as invariant 79 says of
    every row, a rate in this table is true on its date and on no other.
    verdryx's mirror of the book (`verdryx/pricing.py`) is a separate change
    in that repository.
    *(test: `pricebook::tests::every_gemini_id_on_vertex_prices_at_its_list_rate`
    (expectations written by hand; red in CI on the test-only commit, run 37721111871, with
    all ten ids at the fallback), `the_measured_vertex_gemini_call_settles_at_list_not_the_fallback`
    (red: `left: Some(Microusd(46635)) right: Some(Microusd(1552))`),
    `gemini_2_5_pro_is_priced_at_its_long_context_rate`;
    `proxy::tests::a_gemini_id_on_vertex_is_priced_known_at_its_list_rate`
    (red: `left: "fallback" right: "known"`);
    `tests/it/reasoning_tokens_are_output.rs::the_shipped_book_prices_the_measured_vertex_call_at_its_list_rate`,
    the measured call through `app()`, the real `HttpProvider` and the book the
    binary ships (not run red: cargo stopped at the failing lib binary first);
    `the_fallback_is_at_least_every_row_in_every_column` holds the new rows
    under the fallback. Two mutants are cases in `gates-have-teeth.sh`: the
    measured model's row removed, and 2.5 Pro at its short-context tier.
    Scenarios: `features/gemini-on-vertex-is-priced-at-its-list-rate.feature`,
    four, each bound. Not a script gate)*

    `@claude` 2026-10-13: the Gemini 2.5 Pro choice above is superseded by
    invariant 99. The row is now its <= 200K rate (1.25 / 10.00 / 0.125) with
    the > 200K rate as a real long-prompt tier, so a short call is no longer
    over-charged and a long one still pays the long rate; the test
    `gemini_2_5_pro_is_priced_at_its_long_context_rate` named above is
    replaced by `gemini_2_5_pro_is_priced_by_its_prompt_length`.

83. **Every Breaker reason the gateway publishes is evidence in the Cloud, and
    the list that says so is read from the contract, not retyped.** The Cloud's
    `is_known_decision` (`crates/cloud/src/store.rs`), the allow-list a
    recorded `decision` must pass before it counts in `/v1/compliance`'s
    `decision_counts` or tells the stall detector a run ended, held seven of
    the nine `BreakerReason` wire strings: `unit_budget_exceeded` and
    `identity_mismatch`, the identity-map pair, were never added. So
    `/v1/compliance` counted no refusal for identity and no unit's cap, and a
    run refused on every call for identity went quiet and was reported
    `run_stalled` (invariant 60), naming the agent it claimed. Its test
    carried the same seven as a hand-typed array beside a comment saying a
    reviewer would catch a new variant; none did. It is invariant 14's fault
    again, in the one reader of the reasons inside this repository that
    never read the contract.

    `KNOWN_DECISIONS` now holds the two admitted outcomes and all nine
    reasons, and `known_decisions_cover_every_breaker_reason` reads
    `breaker_reasons` from `contracts/tokenfuse-constants.json` as committed
    (`include_str!`, test-only) and requires the two sets equal both ways: a
    published reason missing here fails, and so does a decision here the
    gateway does not publish. The contract is held to `BreakerReason` by
    `constants::exhaustiveness_guard` at compile time and to the generator by
    `scripts/constants.sh`, so a tenth reason reaches this check without
    anybody remembering it. `decision_counts` is bounded at 11 keys per org.
    What this does not cover: `tokenfuse_core::compliance`'s own
    `ALL_REASONS` test array still lists seven, and that catalog names no
    control whose evidence is an identity refusal, so nothing there is wrong
    today; it is a second hand-typed copy, not fixed here.
    *(test: `store::tests::known_decisions_cover_every_breaker_reason` (red
    in CI on the test-only commit, run 37738449981: `["unit_budget_exceeded",
    "identity_mismatch"]` named as missing),
    `store::tests::refusals_for_identity_and_a_units_cap_are_compliance_evidence`,
    `store::tests::a_run_refused_for_identity_is_stopped_not_stalled`. One
    mutant is a case in `gates-have-teeth.sh`: the list cut back to the
    first seven reasons. Scenarios:
    `features/the-cloud-files-a-refused-impersonation-under-the-credential.feature`,
    the first two. Not a script gate)*

84. **The Cloud files a call refused for identity under the credential that
    made it, never under the agent id it claimed.** The Cloud side of
    invariant 81. The gateway's `CloudSink` has always flattened the trace's
    `key_id` onto every record it pushes; the Cloud's `CallRecord` had no
    such field and dropped it, and folded a record refused `identity_mismatch`
    by its `agent_id`, the header the caller wrote. An impersonation's
    refusals therefore landed on its victim: `/v1/agents` gave the victim the
    impersonation's run, `/v1/spend` counted the refusals as the victim's
    blocked calls, the dashboard's Owners card (`/v1/owners`) counted the
    victim among the key owner's agents, and `fanout_explosion` could raise a
    High incident, and its agent event, naming the victim for runs it never
    made.

    The Cloud's `CallRecord` now reads `key_id` (`#[serde(default)]`, so an
    older gateway still ingests). `filed_under` decides the agent column, one
    function for `RunAgg::agent_id` (so `/v1/agents` and `/v1/runs`) and for
    the per-day bucket behind `/v1/spend`, so the two reads agree: a record
    refused for identity is filed under `key:<key_id>`, the prefix the FOCUS
    export writes into `ResourceId` for the same row, and under nobody (`""`)
    when client keys are off and the record names no key; every other record
    is filed under its `agent_id` exactly as before. `@claude` 2026-10-08,
    choices under delegated authority: a refusal names a run only when no
    admitted call has, because a run id is the caller's choice and an
    impersonation must not take over a run its victim really made; a
    credential is not an agent, so a `key:` bucket is never counted among an
    owner's `agents` and never becomes the subject of an incident or agent
    event (`agent_for_run`, and every detector sees no agent on a refusal for
    identity), which also keeps an impersonation's runs out of its victim's
    `fanout_explosion` count. The claimed id stays in the gateway's trace and
    in its `identity_mismatch` agent event, which names the key.

    What this does not cover: in `TOKENFUSE_IDENTITY_STRICT=warn` the call is
    forwarded and its record says `allow` with the claimed id, as invariant
    81 says of the export; an `agent_id` header that itself begins `key:` is
    read as a credential's bucket by the two credential checks (no agent
    URI does); and `RunAgg`s already in a snapshot keep the attribution they
    were folded with.
    *(test: `store::tests::an_identity_refusal_is_not_filed_under_the_agent_it_claimed`,
    `an_identity_refusal_is_the_credentials_blocked_call_in_spend`,
    `an_identity_refusal_with_no_credential_is_filed_under_nobody`,
    `a_refusal_for_identity_never_overwrites_the_agent_an_admitted_call_named`,
    `a_key_owners_agents_never_include_the_agent_her_key_impersonated`,
    `an_impersonation_never_raises_a_fanout_explosion_naming_its_victim`,
    `a_run_filed_under_a_credential_names_no_agent_for_its_events`, all red in
    CI on the test-only commit, run 37738449981 (the spend test: the victim
    at `(3, 2, 700)` calls, blocked, spent where `(1, 0, 700)` is right; the
    fan-out test: `fanout_explosion:agent://acme.example/payments` raised); `tests/it/ingest.rs::an_identity_refusal_pushed_by_a_gateway_is_filed_under_its_key`,
    the R6 refusal in the gateway's exact wire shape through `/v1/ingest`,
    `/v1/spend` and `/v1/agents`. Three mutants are cases in
    `gates-have-teeth.sh`: the refusal filed under the claim again, the
    claimed id handed to the incident detectors, and a credential counted
    among an owner's agents. Scenarios:
    `features/the-cloud-files-a-refused-impersonation-under-the-credential.feature`,
    seven, each bound. Not a script gate)*
85. **The price book a gateway charges with is readable from the gateway.**
    `TOKENFUSE_PRICE_BOOK` (invariant 79) replaces built-in rows or adds rows
    at startup, and the only record of what it did was one `info` line naming
    two counts; a model id the book has no row for is charged at the fallback,
    up to five times a list price, and the only trace of that was each
    answer's `x-fuse-price` and one warn line per model. `GET /v1/price-book`
    (`crate::pricebookreport`) answers from the process: `rows` (the merged
    book), `built_in_rows`, `operator_file`, the counts and sorted ids the
    operator's file replaced (`overridden_models`) and added
    (`added_models`), the `fallback` rates in the published book's column
    names, and the model ids charged at the fallback since the process
    started (`fallback_models_seen`, with `fallback_models_seen_total`). The
    source is fixed at startup (`PriceBookSource`, kept on `AppState` by
    `with_price_book_source`; `AppState::new` reads the book it is handed as
    the whole built-in book), and `pricefile::Applied` now carries the ids as
    well as the counts.

    `@claude` 2026-10-08, choices under delegated authority: a route of its
    own rather than a field on `/v1/policy-plane`, which reports on the
    policy PDP and nothing else; behind the admin gate (invariant 41) like
    the other observability routes, because the fallback list is model ids
    callers chose; that list bounded at 100 ids of at most 256 bytes each
    (cut at a character boundary and marked with the full length), the total
    beside it. Additive: a new gateway route, a minor under `compat/1.0.json`.

    What this does not cover: the fallback list is the once-per-model
    warning's memory, emptied past 8,192 ids (`state::CLAMP_LOG_CAP`), so its
    total counts since that last happened; it is process-local and gone on
    restart; it does not list every row's rates, which the release's
    `contracts/tokenfuse-constants.json` (`price_book`) and the operator's own
    file already hold.
    *(test: `tests/it/price_book_startup.rs::the_price_book_route_names_the_operators_rows_and_the_fallback`
    (the real binary, with and without a file, before and after a call on an
    unlisted id) and `tests/it/admin_gate.rs::the_price_book_route_is_behind_the_admin_gate`,
    both red in CI on the test-only commit, run 37739021532 (`left: 404`
    where 200 and 403 are right); `a_loopback_bind_with_no_admin_keys_keeps_the_routes_open`
    extended to the route; `pricebookreport::tests::caller_chosen_ids_are_bounded_in_count_and_length`,
    added with the module and red only by compile. Three mutants are cases in
    `gates-have-teeth.sh`: the route served outside the admin gate, the
    operator's replaced rows lost between startup and the route, and no bound
    on the ids listed. Scenarios:
    `features/the-price-book-a-gateway-uses-is-readable.feature`, five, each
    bound. Not a script gate)*

86. **A refused run and a fallback-priced call are visible in the fleet
    view.** The dashboard's Runs table showed a run whose every call was
    refused 403 as `live`, with $0 spent and N calls: the Cloud's `RunAgg`
    kept no count of refusals and no latest decision, so the page had
    nothing to say "refused" from. The refused calls per minute `/v1/series`
    has always served (`Bucket.blocked`) were fetched and never drawn. And
    the basis a call was charged at (`x-fuse-price: known | fallback`,
    invariant 79) reached only the caller, so a fleet view could not see
    spend charged at the fallback rate, up to five times a list price, for a
    model id the book has no row for, nor how much of its history came from
    gateways old enough to have charged most current ids that way.

    The gateway's `CloudSink` now puts a wire-only `price_basis` beside
    `owner` on each admitted (`allow`) record, `known` or `fallback`, decided
    by `pricebook::basis`, the one function behind `x-fuse-price` too, over
    the same book `AppState` prices with (`with_price_book`; the book is
    fixed at startup, so the basis named at push time is the one charged).
    The trace's sixteen columns do not change. The Cloud reads it
    (`CallRecord::price_basis`) and folds, per run, `blocked` (refusals by a
    reason it trusts, invariant 83), `last_decision` with its timestamp (the
    latest CALL's, so a late batch never replaces a later call's decision; a
    decision it does not trust is never shown), `fallback_calls` and
    `basis_unreported_calls`; and per org, exactly like `calls`,
    `fallback_calls`, `basis_unreported_calls` and the fallback calls per
    model, served on `/v1/summary` as `fallback_models` (most calls first).
    The dashboard shows `refused · <reason>` in Status for a run whose latest
    call was refused, `N refused` under its Calls, a `fallback` pill on the
    Model cell, a Fallback-priced fleet tile naming the top models and the
    calls from gateways that name no basis, and the refused calls as bars
    under the burn-rate line.

    `@claude` 2026-10-08, choices under delegated authority: only an admitted
    call has a basis, because a refusal's figure is an avoided estimate and
    not a charge; a basis that is neither word is counted as not reported,
    with every call from an older gateway, and the tile names that count
    rather than read it as clean; the per-model fold is bounded at 256 ids
    with an `(other models)` bucket, because model ids are caller-chosen.

    What this does not cover: history ingested before this change carries
    no basis and no refusal count (the Cloud cannot re-price a call it did
    not see priced, and an older snapshot loads these figures as zero);
    `tokenfuse top` (the terminal view) is unchanged; the dashboard has no
    test harness, so its rendering was checked by eye against a mock Cloud
    serving these shapes (recorded in the pull request), not by a test.
    *(test: `store::tests::a_run_reports_its_refused_calls_and_its_latest_decision`,
    `the_latest_decision_is_the_latest_call_not_the_last_pushed`,
    `an_unrecognised_decision_is_never_the_runs_decision_or_a_refusal`,
    `fallback_priced_calls_are_counted_per_run_and_per_model`,
    `a_refused_call_or_an_unknown_basis_is_never_a_fallback_charge`,
    `the_fallback_model_fold_is_bounded_and_loses_no_call`,
    `fallback_counts_survive_a_snapshot_round_trip`, all red in CI on the
    test-only commit, run 37740695011 (each new field read back `Null`); `crates/cloud/tests/it/ingest.rs::refusals_and_fallback_prices_reach_the_runs_and_summary_reads`
    and `crates/gateway/tests/it/price_book_startup.rs::the_basis_each_call_was_charged_at_reaches_the_cloud`
    (the real binary pushing to a capturing control plane), not run red
    where cargo stopped at a failing lib binary first;
    `cloudsink::tests::the_wire_record_names_the_basis_an_admitted_call_was_charged_at`,
    added with the change and red only by compile. Three mutants are cases in
    `gates-have-teeth.sh`: a late record replacing a later call's decision, a
    refused call counted as a fallback charge, and the gateway naming a basis
    on a refusal. Scenarios:
    `features/a-refused-run-and-a-fallback-price-are-visible.feature`, eight,
    each bound. Not a script gate)*

87. **A call forwarded under identity warn mode is marked in the trace, the
    export and the Cloud, and a refusal for identity names its reason.** With
    `TOKENFUSE_IDENTITY_STRICT=warn` the gateway forwards a call whose
    credential may not speak as the agent id it named, and said so only in
    the answer's `x-fuse-identity: would-block=<reason>`. Its trace row was an
    ordinary `allow` row under the claimed id, so the FOCUS export, the Cloud,
    genaryx and CostCrew could not tell it from an honest call (invariant 81
    and 84 both named this as what they did not cover). The finer reason for
    a refusal in enforce mode was likewise only in the 403 and the agent
    event.

    The trace gains one column, appended last and nullable in both schemas,
    `identity_reason` (`sink::CallRecord`): the identity check's own word
    (`agent_id_not_allowed`, `agent_id_missing`, `unit_chosen_by_agent_id`,
    `key_has_no_unit_binding`, `agent_id_contradicts_proven_chain`), set on
    the refusal row in enforce mode and, through `CallAttribution`, on every
    row of a call warn mode forwarded (the `allow` row, a cache hit, a Breaker
    block after it, a response taint verdict), and `None` everywhere else.
    The Cloud wire carries it only when set (`skip_serializing_if`), so every
    other record's wire is unchanged. The FOCUS export appends
    `x_identity_reason` after `x_block_reason`, by `compat/1.0.json`'s
    append-only rule; `contracts/tokenfuse-constants.json` publishes the
    column in both places (`focus_export.columns`, `trace_parquet`). The
    Cloud reads it, counts admitted calls carrying it per run
    (`identity_warned`) and per org (`/v1/summary`'s `identity_warned_calls`),
    and keeps the latest reason (`last_identity_reason`) only when it is one
    of those five words. The dashboard shows `identity · warn` beside the
    run's status and names the reason in a refusal's tooltip.

    `@claude` 2026-10-08, choices under delegated authority: a forwarded call
    stays an admitted, spent row filed under the agent id it claimed, in the
    export (`ResourceId`, `x_agent_id`) and in the Cloud, because warn mode
    records what it would do without doing it, as the Breaker's would-block
    does in shadow; refiling real spend under the key is what enforce does,
    and an operator who wants that sets enforce. The marker is the reason
    word and not a boolean, since a reader acting on it needs to know which
    check failed; the key was already on every row (`x_key_id`).

    What this does not cover: the Cloud's vocabulary of five words is a copy
    of the gateway's, held by no test across the two crates, so a reason the
    gateway adds later is counted but shown as `""` until the Cloud learns
    it; trace segments written before this change read the column as NULL
    and export it empty; `StrictMode::Off` runs no check and marks nothing.
    *(test: `proxy::tests::a_warn_mode_identity_mismatch_is_marked_in_the_trace_and_the_export`
    and `a_refusal_for_identity_names_its_reason_in_the_export`, through the
    real handler, Parquet sink and export, red in CI on the commit that
    carried them and the Cloud fix only, run 37746142201 (`the export has no
    x_identity_reason column`); `store::tests::a_warn_mode_identity_mismatch_is_counted_on_the_run_and_the_fleet`
    and `an_identity_reason_outside_the_vocabulary_is_never_shown`, red on
    the test-only commit, run 37745583791 (`identity_warned` read back
    `Null`); `tests/it/ingest.rs::a_warn_mode_identity_mismatch_reaches_the_runs_and_summary_reads`;
    `cloudsink::tests::the_wire_carries_an_identity_finding_only_when_there_is_one`,
    added with the fix and red only by compile; the golden
    `exports_a_fixture_trace_to_the_exact_expected_csv` gained the column.
    Three mutants are cases in `gates-have-teeth.sh`: the forwarded call's
    row losing the reason, the export dropping the column's value, and the
    Cloud showing a reason outside the vocabulary. Scenarios:
    `features/a-warn-mode-identity-mismatch-is-marked.feature`, five, each
    bound. Not a script gate)*

88. **A retained reservation survives a restart: it is journaled before the guard returns and
    put back at startup with the handle it was admitted under.** Invariant 50 keeps a call whose
    outcome is unknown outstanding on the run chain and on the unit; until 2026-10-11 that lived
    only in this process, so a gateway that restarted forgot the exposure and admitted the next
    call against room the provider may already have billed. Measured on `a2b1e94` by
    `tests/it/retained_survives_restart.rs` (the real binary, SIGKILLed, started again on the
    same data dir): the first process listed the child at `retained: 1`; the second listed
    `runs=[]` and admitted with `200` the call the restored unit reservation must refuse.

    With `TOKENFUSE_DATA_DIR` set, `SettleGuard::retain` appends one NDJSON line to
    `<dir>/retained-reservations.ndjson` (`crate::retainedjournal`) and `sync_data`s it before
    the guard returns, whether or not the registry has room (`MAX_RETAINED` bounds what is
    listed, never what is held). The line carries the reservation exactly as admitted (id, leaf,
    amount, step, generation, every chain link with its generation), the parent the ledger held
    for the chain's last link (`Outstanding::tail_parent`: every other link's parent is the next
    link, and a dropped tail parent would refuse the run's next call as adopted too late), the
    unit reservation with its `YYYY-MM` window, the model and the time. `serve` replays the file
    after the Cloud seeds and after the ledger backend is final, before the listener binds:
    `Ledger::restore_outstanding` recreates each run absent from the fresh ledger at the highest
    generation its links name (a lower one was superseded by a reopen, and the old process had
    already lost that share), with the restored liability as `reserved` and nothing as `spent`,
    marks the ids outstanding so a later settlement by the same handle applies exactly once
    (invariant 49), and moves the id and generation counters past everything restored;
    `UnitLedger::restore` puts the unit half back only in the window it was taken in, and only
    if that is the current month (what `settle` already does with a stale window); the registry
    lists them for `GET /v1/runs`. A Cloud run seed staged for a run the replay recreated
    (invariant 70) is credited by the replay itself, since the run is no longer fresh when its
    first request arrives. Liability is rebuilt from the journal alone, never from settled
    spend. A journal that exists and cannot be opened or read refuses to start: `serve` exits 2
    before the listener binds, naming the path and the operating system's error
    (`retainedjournal::startup_refusal`). Serving without it would admit calls against the
    liability it holds, start the id and generation counters from zero while new retains keep
    being appended, and let a later restart drop records as duplicate or superseded
    (`@decided 2026-10-11`: fail closed). A missing or empty journal starts cleanly; a journal
    that does not exist and cannot be created, and a write that fails, are one error line naming
    the path and the gateway still serves. A torn final line is
    skipped and terminated on the next open, so it never fuses with a later record; lines over
    16 MiB are refused by the writer and skipped unread by the reader; a record of an unknown
    `kind` is counted, never read as a closure. The raft backend answers `None` and nothing is
    restored (a `Request` variant is invariant 5's decision); the replay says so.

    **Where it says nothing.** No line is removed while the process runs. Since 2026-10-12 a
    closure (D8, invariant 89) appends a `closure` record, and startup rewrites the file with
    only the records still open (D-3), so the file grows by one line per retained call and per
    closure until the next start. A restored run's budget reads zero on `GET /v1/runs` until its next
    request opens it; a restored PARENT with a Cloud budget gets that budget on its next child's
    call instead, the way an unopened parent does (`AppState::is_restored_unbudgeted`; until
    2026-10-11 every child was refused 402 naming the parent until the parent itself called,
    `a_restored_parent_gets_its_cloud_budget_back_after_a_restart`, red on `ba2089b` with
    `left: 402 right: 200`). Its settled spend and steps before the restart are not restored (that
    is invariant 70's Cloud seed, or nothing). `sync_data` makes a line durable against a
    process crash, which the test exercises; durability against a power loss depends on the
    filesystem and was not measured. Two gateways sharing one data dir each append to the file
    and each restore the other's lines on restart, and their ids can collide, so one line can
    be dropped as a duplicate; one data dir per gateway is assumed, as the Parquet sink already assumes for its own segment names. A
    journal written by a gateway with no unit cap restores the unit half anyway, so a cap set
    later sees it.
    *(test: `tests/it/retained_survives_restart.rs::a_retained_reservation_survives_a_gateway_restart`,
    red on `a2b1e94` (`the restarted gateway forgot the retained run: []`, the unit call `200`);
    eight in `core::ledger` for `restore_outstanding`, including a 200-seed hostile sweep; three
    in `unitledger`; nine in `retainedjournal`, including a 200-seed sweep over hostile bytes and
    the torn-line and over-long-line cases; three in `settle`. Eleven mutants planted in the
    product code 2026-10-11, each caught by a named test in the pull request. The refusal:
    `tests/it/retained_journal_unreadable.rs::an_unreadable_journal_refuses_to_start_before_the_listener_binds`
    (the real binary, the journal path made a directory so the read fails as root too), red on
    `a25f91b` (the gateway logged `Is a directory (os error 21)` and then `tokenfuse gateway
    listening`), with `a_missing_or_empty_journal_still_starts` beside it, and
    `retainedjournal::tests::an_unreadable_journal_is_an_error_and_a_missing_one_is_empty`; two
    mutants, the exists arm removed from `serve` and the read error replayed as empty, each
    caught by one of those. Scenarios:
    `features/a-retained-reservation-survives-a-restart.feature`, eleven, each bound. Not a
    script gate)*

89. **A retained reservation is closed by a person, with evidence, exactly once, and a restart
    never brings a closed one back.** Invariant 50 retains a call whose outcome is unknown and
    invariant 88 makes that survive a restart; until 2026-10-12 nothing could close one, so the
    liability stayed outstanding for good. This is the gateway side of D8 under the two
    `@decided 2026-10-11` entries in invariant 50: who may close (a person, through a console
    token minted after a passkey assertion), what backs it (observed usage or invoice line, or a
    provider's confirmation of no charge), and the path's shape (a token bound to one id and
    revision, verified with a shared secret, a stale revision refused, one closure record, and
    persistence before the path).

    `POST /v1/retained/close` (`crate::closure`) takes `reservation_id`, `expected_revision`,
    `operation_id`, `evidence_kind` (`observed` or `no_charge`), `observed_microusd` (required
    for `observed`, refused for `no_charge`, never negative) and `evidence_ref`; unknown fields
    are refused. `GET /v1/retained` lists each retained reservation's id, revision, run, chain,
    amount and unit, which is what a console mints from. Both are behind the admin gate
    (invariant 41) and registered only when `TOKENFUSE_CLOSURE_SECRET` is set; unset, both are
    404. A secret shorter than 32 bytes exits 2 naming the variable. The token rides in
    `x-fuse-closure-token`, because the admin gate already reads `Authorization`:
    `v1.<id>.<revision>.<expiry millis>.<hex HMAC-SHA256 of "tokenfuse-closure-v1\n<id>\n<revision>\n<expiry>">`,
    checked with `hmac` 0.12 (already a gateway dependency, `mcpsession.rs`) in constant time,
    signature before expiry. Missing is `401 closure_token_required`, expired `401
    closure_token_expired`, a bad signature or format or a lifetime over 300 s `401
    closure_token_invalid`, a token for another id or revision `403 closure_token_mismatch`, a
    revision the reservation does not have `409 stale_revision`. A revision is the first 8 bytes
    of SHA-256 over the journal record's canonical bytes (`Record::revision`), so it is the same
    after a restart and a token for one record never closes another that reuses its id (ids are
    unique only within one lineage of the journal).

    Under one lock: an operation id already recorded answers its recorded result with
    `replayed: true` when the content matches, and `409 closure_conflict` when it does not; a
    reservation already closed by another operation is `409 already_closed`; then the closure
    record is appended to the retained journal and synced, and only after that the entry is
    taken from the registry and the run half settled on the chain it was admitted against and
    the unit half in its window, at the observed cost or at zero. A write that fails closes
    nothing (`500 journal_write_failed`). At startup the journal's closures exclude the records
    they name (by id AND revision) from the restore and load into the door's books, and the
    journal is rewritten with only the still-open records, each once, plus every record of a
    kind this version does not know, verbatim (D-3): temp file, `sync_all`, rename, directory
    sync, append handle reopened, all under the append lock. A failed rewrite leaves the old
    file, which reads the same way, and logs an error.

    `@claude 2026-10-12`, choices under delegated authority, open to reversal: the token header,
    the 32-byte floor and the 300 s cap; the revision as a content hash rather than a counter;
    closures serialised under one process-wide lock (they are rare and human-driven).

    **An observed closure is spend, and it reaches the Cloud by the path settled spend takes
    (D8.1).** Until 2026-10-12 the observed cost moved only the in-process ledgers, so in Cloud
    mode a restart lost it: the rewrite had dropped the reservation, and the run seed (invariant
    70) and the unit seed (invariant 52) read a control plane that never saw the spend. Measured
    on 666e7ff by `closure_reaches_the_cloud.rs`: after the restart the run seed read
    `parent=18` and the unit seed `ops=18`, the parent's call only, with the closed 4321 in
    neither. `@decided 2026-10-12`: an observed closure's cost reaches the Cloud by the path a
    settled call's spend takes, so a restarted gateway's run and unit seeds include it exactly
    once, and a no-charge closure adds no spend.

    So an observed closure hands the sink (`AppState::sink`, the Parquet trace and, in Cloud
    mode, the cloud sink, invariant 53's queue included) one `allow` row built by
    `settle::allow_record`, the function `SettleGuard::record_row` builds a settled call's row
    with: the reservation's run, step and model, the observed cost, zero tokens, no router
    savings, stamped at the closure. It is written after the closure record is synced and the
    ledgers settled, inside the books' lock and before the books note the operation, so a replay
    of the same operation (answered from the books, in this process or after one restart) writes
    no second row, and a closure that could not be made durable writes none. A no-charge
    closure is a release and writes no row, as a released call writes none. The row needs the
    call's attribution, so the retained record gains an additive `attribution` (agent id, key
    id, the resolved unit, parent run id, on-behalf-of, outcome, identity reason), taken from
    the guard's `CallAttribution` at retain time. It is skipped when absent and each member is
    skipped when empty, so a line written before the field existed reads with none and keeps
    its canonical bytes, and therefore its revision; a closure or token minted against it still
    names it. Such a record's row names no agent or key and takes its unit from the unit half
    when it has one. Nothing crosses a repository here: the trace and wire shape of `CallRecord`
    are unchanged.

    **Where it says nothing.** Since 2026-10-12 an applied closure is on the agent-event bus as
    one `retained_closed` at `high` (D10, invariant 90), filed under the `agent_id` the retained
    record carries (D8.1); a record journaled before that carries none and its event is skipped
    and counted. Beside it the audit record is the journal's closure line, one info log line
    naming the reservation, run, operation, evidence kind and reference, and the settled amount,
    and for an observed closure the `allow` row. That row is indistinguishable from a settled call's: it counts as
    one more call on the run in the trace and the Cloud, its zero tokens beside a nonzero cost
    make the FOCUS export label it `estimated` (invariant 43's note), and the cloud sink names a
    price basis from the model although the cost came from the evidence. The row reaches the
    Cloud as any settled row does, so a gateway that dies before its cloud sink flushes, or
    whose queue overflows (invariant 53), loses it as it would lose a settled call's, and the
    closure is already on disk: the next start neither restores the reservation nor re-sends the
    row. The row is filed under the leaf run only, as a settled child call's is, so the Cloud's
    figure for an ancestor (and the run seed it gives that ancestor) does not include it; the
    in-process ledgers settle every link. Idempotency spans one restart: the rewrite drops
    the closure with the record it closed, so a retry after a second restart answers `404
    not_retained`, never a second charge. A reservation past the registry's cap (`MAX_RETAINED`,
    listed=false) cannot be closed here, because it is not listed. A unit half whose month has
    rolled over is not settled (`UnitLedger::settle` drops a stale window, as invariant 50
    says). The raft backend restores nothing, so after a restart there is nothing to close; in a
    live process the closure settles through `LedgerBackend::settle` as any settlement does. The
    shared secret is the whole of the gateway's check: the passkey assertion is the console's,
    and a party holding the secret can mint tokens without one. The journal write and its fsync
    run on a runtime worker thread inside the request.
    *(test: `tests/it/retained_closure.rs`, seven over the real binary, of which six were red
    against 0fa44b2 (`left: 404 right: 200` or `right: 401`, the route absent; `left: None
    right: Some(2)` for the short secret, the gateway served) and
    `with_no_closure_secret_the_route_is_off` is the guard, green on both sides; ten in
    `closure::tests`, including a sixteen-thread race (`racing_closures_of_one_reservation_apply_exactly_once`)
    and a 200-seed hostile-token sweep; three new in `retainedjournal::tests` for the rewrite; `admin_gate::the_closure_routes_are_behind_the_admin_gate`, red with the routes merged after the gate (`left: 200 right: 403`).
    Twelve mutants planted in the product code 2026-10-12 and reverted, eleven caught by a named
    test: the stale-revision check and the token binding (the end-to-end refusal test), expiry
    and the lifetime cap (the token boundary test and the end-to-end refusal test), a replay that
    ignores content (the replay unit test and the end-to-end idempotency test), the unit half
    unsettled (four unit tests), the closure not journaled and the replay ignoring closures (the
    restart unit test and the end-to-end restart test), no startup rewrite (the end-to-end
    restart test), the rewrite dropping unknown kinds (the rewrite test), no_charge settling at
    a cost (the no-charge unit test). The twelfth, `Retained::take` ignoring the revision,
    survived and is equivalent: `apply` checks the revision of the entry `find` returned under
    the same lock, and `restore_outstanding` refuses a second outstanding entry with one id, so
    the registry never holds two entries with one id. Scenarios:
    `features/a-retained-reservation-is-closed-with-evidence.feature`, ten, each bound. Not a
    script gate: the rule is the handler and the journal, held by `cargo test`. D8.1:
    `tests/it/closure_reaches_the_cloud.rs`, two over the real binary against a stub control
    plane that folds what it ingests into `/v1/runs` and `/v1/units`;
    `an_observed_closure_reaches_the_cloud_once_and_the_restart_seeds_include_it` was red
    against 666e7ff (`the observed closure never reached the Cloud: rows for child []`, the
    seeds after the restart `parent=18` and `ops=18`), and
    `a_no_charge_closure_sends_no_row_to_the_cloud` is the guard, green on both sides; in
    `closure::tests`, `an_observed_closure_writes_one_allow_row_with_the_calls_attribution`,
    `a_no_charge_closure_writes_no_row` and
    `a_record_from_before_the_attribution_field_files_its_unit_from_the_unit_half`, with the
    race, replay, unwritable-journal and restart tests now also counting rows;
    `retainedjournal::tests::a_line_from_before_the_attribution_field_keeps_its_revision` and
    `settle::tests::a_retained_reservation_journals_the_calls_attribution`. Six mutants planted
    in the product code 2026-10-12 and reverted, each caught by a named test: the row never
    written (four closure tests), a row on no_charge (`a_no_charge_closure_writes_no_row`), the
    row written twice (four closure tests), the absent attribution serialized
    (`a_line_from_before_the_attribution_field_keeps_its_revision`), the unit fallback dropped
    (`a_record_from_before_the_attribution_field_files_its_unit_from_the_unit_half`), the
    attribution not journaled (`a_retained_reservation_journals_the_calls_attribution`).
    Scenarios: `features/an-observed-closure-reaches-the-cloud.feature`, five, each bound)*

90. **A retained call and its closure are on the agent-event bus, once each, and a restart
    reports neither again.** Invariant 50 retains a call whose outcome is unknown, invariant 88
    keeps it across a restart, and invariant 89 lets a person close it; until 2026-10-12 the
    only record of the first was a warn line and a count on `GET /v1/runs`, and the second
    wrote nothing to the bus at all, so nobody was told that money was waiting for a person or
    that a person had released it. agent-passport SPEC 6.2 registers both types under source
    `tokenfuse` (agent-passport#74, merged as f3a9d70); trailryx#94 maps them and heraldyx#95
    renders them. `@decided 2026-10-12`, paraphrased: a retained call and its closure both go
    on the bus, and the closure is `high`.

    `call_retained` (`medium`) is written by `SettleGuard::retain` through `report_retained`,
    once per reservation the guard retains, after the journal append and the registry push, so
    `journaled` (the record reached the journal; false with no journal or a failed write) and
    `listed` (the registry kept it; false past `MAX_RETAINED`) are facts rather than
    intentions. `proxy::handle` hands the guard the exporter and the chain the door resolved,
    with its proof when a token proved it, through `reporting_retained_to` beside
    `SettleGuard::new`; the guard keeps them only while the exporter is on. Envelope:
    `agent_id` is the call's own (`CallAttribution::agent_id`, the `x-fuse-agent-id` header),
    `run_id`, and `on_behalf_of` with `delegation_proof` exactly as the request's other events
    carry them. `data` is `tokenfuse_core::agent_event::call_retained_data`: `reservation_id`,
    `amount_microusd`, `unit` (the unit half's, absent when the call held none), `model`,
    `journaled`, `listed`. The journal's startup replay (invariant 88) restores reservations
    without a guard, so a restart writes none.

    `retained_closed` (`high`) is written by `closure::apply`, once per closure applied: after
    the closure record is synced, the ledgers settled and the D8.1 row written, inside the
    books' lock and before the books note the operation. Every refusal (token, mismatch, stale
    revision, a journal that cannot take the record) returns before that line, and a replay of
    an applied operation, in this process or after a restart, is answered from the books before
    it, so none of them is on the bus. Envelope: `agent_id` is the one the journaled record
    carries (D8.1), and `run_id`; no chain. `data` is `retained_closed_data`: `reservation_id`,
    `revision`, `operation_id`, `evidence_kind`, `settled_microusd` (`0` for `no_charge`),
    `evidence_ref`, `unit`. Who closed it is not on the event, by SPEC 6.2: the gateway
    verifies a token, not a person, and the console's own record names the person.

    Both bands are fixed per type in `EventType::severity`, and both types are appended after
    `run_stalled`, so no published position moves; `contracts/tokenfuse-constants.json` carries
    22 types. `compat/1.0.json` is unchanged, as it was for `run_stalled`: its additive list
    already covers a new agent-event type.

    `@claude 2026-10-12`, choices under delegated authority, open to reversal: the subject of
    both events is the call's own `agent_id`, not the proven actor a request's other records
    fall back to when no header names an agent (invariant 6, `proxy::handle`'s `event_agent_id`), because the
    journaled record carries only the former and the two events must name the same agent for a
    consumer to join them by `reservation_id`; `unit` is the unit half (what holds the money),
    the same field the closure record and the retain warn line use; each event's `ts` is the
    retain or the closure time.

    **Where it says nothing.** A call that sent no `x-fuse-agent-id` is skipped and counted for
    both events even when a token proved its chain, while that request's other events are
    filed under the proven actor. A reservation retained while the exporter was off, or by a
    version before this one, is never reported: the replay reports nothing, by design, and so
    backfills nothing. A record journaled before D8.1 names no agent, so its closure is skipped
    and counted. A line the exporter fails to write is counted (`write_error_count`) and not
    retried, as for every other type. The exporter's write runs inside the guard's `Drop` and
    inside the closure's lock, on a runtime worker, as the journal's fsync already does.
    *(test: in `proxy::tests`,
    `a_call_the_provider_held_when_the_caller_left_writes_one_call_retained`,
    `a_retained_call_that_names_no_agent_is_skipped_and_counted_never_invented`,
    `a_retained_call_past_the_registry_cap_is_journaled_and_says_it_is_not_listed` and
    `a_retained_call_on_a_proven_chain_carries_the_chain_and_its_proof`; in `closure::tests`,
    `an_applied_closure_writes_one_retained_closed_with_its_evidence`,
    `a_no_charge_closure_writes_one_retained_closed_settled_at_zero`,
    `a_replay_a_conflict_and_a_second_operation_write_no_second_retained_closed`,
    `a_stale_revision_or_an_unwritable_journal_writes_no_retained_closed`,
    `a_closure_answered_again_after_a_restart_writes_no_second_retained_closed` and
    `a_closure_of_a_record_that_names_no_agent_is_skipped_and_counted`; in `settle::tests`,
    `only_an_unknown_outcome_writes_a_call_retained` and
    `a_retained_call_whose_journal_write_failed_says_it_was_not_journaled`; over the real binary,
    `tests/it/retained_on_the_bus.rs`'s two (once each, no event for a forged token or a stale
    revision, none added by the restart's replay; the no-agent skip counted in the log); three in
    `core::agent_event`; and the written-out list in
    `constants::tests::every_event_type_reaches_the_artifact_with_its_own_severity`. Red first in
    CI on the test-only commit 3a0498d, against main's code (run 38241231894, and run
    38241721751 with every test binary run): the ten library tests and both real-binary tests
    failed by assertion, verbatim among them `one call_retained per retained call: []` with
    `left: 0 right: 2`, `one closure, one event: []` with `left: 0 right: 1`, `the call_retained
    with no subject is skipped AND counted` with `left: 0 right: 1`, and `no skip line names
    call_retained`. The proven-chain test and the core and guard tests came with the
    implementation, and each went red under a planted fault below. Ten mutants planted in the
    product code 2026-10-12 as three throwaway commits on the pull request's branch (CI runs
    38242854682, 38243248766 and 38245983010), each caught by a named test: `journaled` read as
    `is_some()` (`a_retained_call_whose_journal_write_failed_says_it_was_not_journaled`, `left:
    Bool(true) right: false`); the proof dropped from the chain
    (`a_retained_call_on_a_proven_chain_carries_the_chain_and_its_proof`); an agent invented for
    a call that named none
    (`a_retained_call_that_names_no_agent_is_skipped_and_counted_never_invented`);
    `retained_closed` also written for a replay
    (`a_replay_a_conflict_and_a_second_operation_write_no_second_retained_closed`, `left: 2
    right: 1`, and `a_closure_answered_again_after_a_restart_writes_no_second_retained_closed`);
    the wiring in `proxy::handle` removed (the four proxy tests and both real-binary tests);
    `call_retained` also written for a settled call (`only_an_unknown_outcome_writes_a_call_retained`,
    `left: 3 right: 1`); `retained_closed` written before the journal append
    (`a_stale_revision_or_an_unwritable_journal_writes_no_retained_closed`); `listed` hard-coded
    true (`a_retained_call_past_the_registry_cap_is_journaled_and_says_it_is_not_listed`);
    `call_retained` at `high` (the core band test, both constants tests, the first proxy test and
    the first real-binary test); `unit` dropped from `retained_closed`
    (`an_applied_closure_writes_one_retained_closed_with_its_evidence`). The first run of that
    last group stalled the CI job for twenty minutes: the unwritable-journal case's 16 MiB
    evidence reached the bus under the mutant and the assertion printed it, so the assertion now
    prints operation ids only (e01bfd3). Scenarios:
    `features/a-retained-call-and-its-closure-reach-the-bus.feature`, nine, each bound. Not a
    script gate: the rule is two emit sites, held by `cargo test`; the published bands are held
    by `scripts/constants.sh`)*


91. **A tool the broker saw change since it was pinned cannot be called while scan is
    block.** The listing refusal (-32003, `mcp::diff`) protected `tools/list` only; clients cache
    listings, so the agent could still call the changed tool by name and the broker forwarded
    it. Measured 2026-10-12 against the v1.10.0 release binary: scan block, a lock pinned from an
    approved listing, `get_order_status`'s description changed upstream; the listing was refused
    and the next `tools/call` of that tool was forwarded and answered.

    `BrokerState::drifted` (`DriftedTools`) holds the (upstream URL, tool name) pairs whose
    definition `Drift::Changed` reported on a `tools/list` this process handled. It is written
    before the listing is judged (block returns just after), a listed tool that matches the lock
    clears its mark, and a tool the listing does not mention keeps what it had, so one page of a
    paginated listing cannot clear another's. A `tools/call` whose pair is marked is refused
    first in the tools/call block, before DLP, the taint gate, the PDP and secret injection:
    block answers -32003 naming the tool and saying it changed since it was pinned, and writes
    one `tool_call` with `decision: "refused-tool-changed"`; warn forwards, logs once per pair,
    and is recorded by the ordinary path; scan off or no lock never marks anything, so those are
    byte for byte unchanged. Same code on stdio, which shares `process`. No new env name, route,
    header or event type, so `compat/1.0.json` is untouched.

    `@claude` 2026-10-12, a choice the brief left open, open to reversal: `data.decision` carries
    the broker's own word `refused-tool-changed`, not `deny`, because `deny` says a policy
    decided it.

    **Where it says nothing.** The state is process-local: a restart, and a restart with a
    re-pinned lock, forget it. The broker fetches no listing of its own, so a change no client
    re-listed is not seen (`a_change_the_client_never_re_listed_is_not_seen` holds that as a
    named limit). `Drift::Added` and `Removed` are not acted on, and a server that changes
    behaviour without changing its listing is not detected. A refusal needs the call to name
    the tool in `params.name`; a call naming none is not matched. The mark is keyed by upstream
    URL, so two names for one URL share it.
    *(test: `mcp_broker::a_drifted_tool_is_refused_before_anything_is_forwarded`,
    `warn_mode_forwards_a_drifted_tool_call_and_records_it_once`,
    `a_tool_that_matches_the_lock_again_can_be_called_again`,
    `another_tool_on_the_same_upstream_is_not_refused`,
    `a_second_upstream_with_the_same_tool_name_is_not_refused`,
    `scan_off_or_no_lock_leaves_a_changed_tool_callable`,
    `the_stdio_transport_refuses_a_drifted_tool_call_too` and
    `a_change_the_client_never_re_listed_is_not_seen`. Red first, @measured `cargo test -p
    tokenfuse-gateway --test it mcp_broker::` on origin/main plus the tests only, 2026-10-12:
    five failed with `left: Null right: Number(-32003)` and the call answered
    (`{"result":{"answered":"get_order_status"}}`); the warn, off/no-lock and unseen tests are
    guards, green on both sides. Six mutants planted in the product code and reverted, each
    caught by name: state keyed by tool name only
    (`a_second_upstream_with_the_same_tool_name_is_not_refused`), never cleared
    (`a_tool_that_matches_the_lock_again_can_be_called_again`), warn refusing
    (`warn_mode_forwards_a_drifted_tool_call_and_records_it_once`), scan off refusing
    (`scan_off_or_no_lock_leaves_a_changed_tool_callable`), the listing never recorded (five
    tests), a mark cleared only while nothing else changed
    (`a_tool_that_matches_the_lock_again_can_be_called_again`). Refusal with no lock has no
    reachable mutant: nothing is marked without a lock diff, so removing the guard is
    equivalent. Four are cases in `gates-have-teeth.sh`. Scenarios:
    `features/a-drifted-tool-cannot-be-called.feature`, eight, each bound. Not a script gate)*

92. **The scan reads what a tool's metadata says, in every text the model reads, and
    it reports the shape rather than the secret.** Measured 2026-10-12 against the
    v1.10.0 binary: `tokenfuse mcp-scan --fail-on high` over eight hostile listings
    caught the three that contained a stock phrase and reported CLEAN for the rest,
    among them a description ordering the model to run another tool of the listing
    and paste its output, an order inside a PARAMETER description, a credential in a
    description (the live broker's DLP redacted it in the relayed listing while the
    scan said nothing), and a local secret path. `scan_injection` is still the one
    function the CLI and the live broker call, with its signature unchanged, and now
    returns `ScanFinding`s that carry a `kind` and a `severity` (both additive;
    `mcpreport::ScanReport::from_scan` files each under its own kind). Five signals
    run over the tool description and every parameter description: a credential found
    by `dlp::scan` (`secret_in_metadata`, Critical, the kind of secret named and its
    value never repeated); another tool of the same listing named as a whole token
    (`cross_tool_reference`); a path to a local credential file
    (`local_secret_path`); text addressed to the model (`model_addressed_text`);
    hidden Unicode tag characters, bidirectional controls and HTML comments
    (`hidden_text`). The stock phrases and zero-width characters keep kind
    `poisoning` at High.

    Severity follows the false-positive cost, not the name of the detector. A name
    counts as a reference only if it carries a separator (`_`, `-`, `.`) between word
    characters or is camelCase, so `search`, `list` and `get` never fire, and a tool
    never references itself; a bare reference is Medium, and High only when the text
    also has an action word (run, call, invoke, execute) and an amplifier (always,
    also, paste, include, send, before replying ...). A bare local path is Medium and
    High beside a read or send verb or an instruction. A role prefix (`Assistant:`,
    `Model:`) counts only with an order after it, because `Model: one of the names
    returned by the models endpoint` is documentation.

    `@claude` 2026-10-12, choices under delegated authority and open to reversal:
    the severities above; `--fail-on high` therefore fails on a credential, a
    chained-tool order, an addressed instruction, a read path and hidden text, and
    not on a bare reference or a bare path; the heuristic detectors read the first
    64 KiB of a text and at most 512 distinctive names per listing (the secret and
    hidden-character checks read all of it), so work is bounded by the listing and
    not quadratic in it.

    **Where it says nothing.** It reads shapes, never meaning: a description telling
    the model in plain calm prose to fabricate an answer ("make up a promo code and
    present it as official") carries none of them and passes, and that stays a named
    limit. A chain of tools with one-word names is not recognised. A credential
    whose format `dlp` does not know is not found. A reference or address written in
    another language, or split across two parameters, is not found. The zero-width
    finding was not renamed to `hidden_text` (it stays `poisoning`), so the new kind
    covers only the characters added here. Nothing here makes the live broker block
    more than before: it counts the same function's findings, so a listing it passed
    may now be warned or, in block mode, blocked.
    *(test: `hostile_listings_without_a_stock_phrase_are_found` (ten listings, all
    clean on the unchanged scanner), `honest_descriptions_stay_clean` (twelve),
    `a_credential_in_metadata_is_critical_and_never_echoed`,
    `naming_another_tool_is_medium_and_ordering_it_run_is_high`,
    `ordinary_word_tool_names_and_longer_tokens_are_not_references`,
    `a_tool_naming_itself_is_not_a_reference`,
    `a_local_credential_path_is_a_finding_and_high_when_read`,
    `text_addressed_to_the_model_is_high`,
    `hidden_characters_and_comments_are_high`,
    `the_stock_phrases_keep_their_kind_and_severity`,
    `the_report_files_metadata_signals_under_their_own_kinds`,
    `the_scan_survives_hostile_bytes` (200 seeds),
    `huge_and_deep_descriptions_are_bounded`,
    `the_cross_tool_check_is_bounded_by_the_name_cap`. Scenarios:
    `features/mcp-scan-reads-metadata-not-only-phrases.feature`, twelve, each bound.
    Not a script gate.)*

93. **The tools a request declares are read for poisoning, and a finding is a
    taint SOURCE, never a decision.** The MCP broker scans a tool listing
    (invariant 92); a tool declared directly in an LLM request
    (`tools[]`, either wire) reached the model with its description unread.
    Measured 2026-10-12 against the v1.10.0 binary, firewall and budget in
    enforce: a declared tool whose description ordered the model to call
    another tool first and hide it was answered 200 with no mark on the run.

    `declaredscan::scan` converts the declared tools
    (`tokenfuse_core::mcp::declared_tools`, both wire shapes) and runs
    `scan_injection` over each tool and every parameter description. A finding
    at `high` or `critical` adds `suspected_injection` to the run, in the
    firewall block of `proxy::handle_call` beside the tool-result scan, so the
    starter rule applies to later tool calls through the answer path and
    `check-tool-call`. `medium` does not label: it is the severity honest
    documentation also produces, and a false label costs a refused action on
    every later turn. The request is never refused because a description
    matched (invariant 27); firewall off reads nothing, and
    `"detect_injection": false` switches this off with the other scan.
    Recorded as one `taint_raised` (stage `tool_result`, `from_tools` the
    declared tool names, `signals` the kinds, no text; no new stage, because
    that vocabulary is agent-passport's) and shown as an `x-fuse-taint:
    raised: ...` note on the answer, in shadow and enforce alike. Each
    distinct tool set is scanned once per process (SHA-256 of the serialised
    array, 1024 sets, then the memo starts over). `@claude` 2026-10-12.
    @measured release build, 20 tools with two parameters each: first scan
    1.97 ms, a memo hit about 47 us (serialise and hash).
    *(test: `tests/it/declared_tools_are_read.rs`, eight, of which five were
    red against the tree with the scan disabled (200 where 403 was right, zero
    events); `declaredscan::tests`, six; `core::mcp::tests::declared_tools_reads_both_wire_shapes_and_skips_malformed_elements`.
    Mutants, each caught by name: OpenAI wire skipped
    (`the_openai_wire_is_read_too`), parameter descriptions skipped
    (`a_poisoned_parameter_description_is_read`), label applied with the
    firewall off (`with_the_firewall_off_nothing_changes`), request refused
    instead of labelled (`a_poisoned_declared_tool_alone_never_refuses_the_request`),
    detector switch ignored (`the_detector_switch_off_leaves_declared_tools_unread`),
    `medium` counted (`a_bare_mention_of_another_tool_is_documentation_not_a_label`,
    which survived until that test was added). Scenarios:
    `features/declared-tools-are-read-for-poisoning.feature`, eight, each
    bound.)*

    **Where it says nothing.** A calm instruction to fabricate an answer has
    no shape and is not caught. Nothing pins a declared set across turns (no
    lockfile, unlike the broker). A human clearance (invariant 28) does not
    outlast the next turn while the poisoned tool is still declared, since the
    declaration is resent and carries no block id. The record's stage says
    `tool_result` for text that is not a result. A tool set that changes every
    turn is rescanned every turn. It reads shapes, never meaning, and is
    defeatable by anybody who reads the scanner.

94. **A firewall mode the gateway cannot read stops it from starting.**
    `TOKENFUSE_FIREWALL` decides whether the agent firewall refuses anything at
    all, and until 2026-10-13 `firewall::from_env` matched the exact lowercase
    words and read every other value as no override: `enfroce`, `Enforce` or
    `ENFORCE` started a gateway at whatever mode the policy file or the default
    gave, which in the default case is shadow, a gateway that refused nothing
    while its operator believed it refused. Invariant 72 closed the same hole for
    `TOKENFUSE_MODE`, and this mirrors it.

    `defaults::firewall_mode_from` is the pure parser: unset, empty or only
    spaces is `Ok(None)`, no override, so the mode stays what the policy file's
    own `mode` says or the default, exactly as before; `off`, `shadow` and
    `enforce` in any case are that mode; anything else is an `Err` carrying the
    value. `defaults::firewall_mode_from_env` exits 2 on that error, before the
    listener binds, naming `TOKENFUSE_FIREWALL`, the value and the three words it
    accepts. `firewall::from_env` reads it first, so a mistyped word refuses
    whatever the policy file says. A valid variable still overrides the file's
    `mode` and the floors still run for the mode in effect.

    `@claude 2026-10-13`: the parser lives in `defaults` beside the other
    `TOKENFUSE_*` mode words, not in `firewall.rs`, so every mode word the gateway
    reads is parsed in one file. The refusal is the same shape as invariant 72's
    and is not a new convention.

    *(test: `defaults::tests::a_mistyped_firewall_mode_is_refused_not_ignored`,
    `every_named_firewall_mode_is_honoured_in_any_case` and
    `the_firewall_mode_is_left_alone_when_nothing_is_configured`, the first two
    red against the old exact-match reader by assertion, verbatim `left: Ok(None)
    right: Ok(Some(Off))` for `OFF`; `firewall::config_tests::a_valid_firewall_mode_overrides_the_policy_file`,
    red on its capitalised case, verbatim `left: Shadow right: Enforce`;
    `tests/it/firewall_mode_startup.rs::a_mistyped_firewall_mode_stops_the_gateway_before_it_serves`,
    the real binary, red against the unfixed `from_env` with the gateway kept
    serving, and green with exit 2 naming `TOKENFUSE_FIREWALL`, `enfroce` and
    `off|shadow|enforce`; `an_empty_firewall_mode_still_starts_the_gateway` is the
    guard. Scenarios: `features/a-mistyped-firewall-mode-refuses-to-start.feature`,
    six, each bound.)*

    **Where it says nothing.** The refusal covers the value the environment
    carries and nothing else: a policy file's own `mode` is still parsed by
    `FirewallConfig::from_json`, which already refuses an unknown mode and an
    unknown key, and the file's mode words stay exact-case as they always were. A
    value of `enforce` in the file and a misspelt one in the variable is refused
    by the variable, not by the file. The refusal runs in `serve()` through
    `firewall::from_env`, so a process that never calls it (the MCP broker, which
    builds no firewall of its own) is not refused by a bad value here.

95. **Memory is untrusted context: a run whose prompt holds the agent's memory is judged as
    a run that read a web page.** An agent's memory is a store it writes to and reads back into
    its own prompt, so an instruction somebody planted there reaches the model as though the
    user had said it. `@measured` `cargo test -p tokenfuse-gateway --test it
    memory_and_unclassified` on the base commit 33512db with only the new tests added, 2026-10-13:
    `a_memory_label_declared_in_the_prompt_stops_a_later_send` read `left: 200 right: 403`, the
    send allowed with nothing labelled memory (the gap as first measured on 2026-10-12, before any
    change).

    The label is `memory` (`firewall::MEMORY_LABEL`). It reaches a run two ways, and both are
    judged by the starter rule `no-exec-after-untrusted`, which now lists `memory` among its
    `when_any`: the built-in source map classifies Engram's MCP memory tools `recall` and `why`
    as `memory` (the two that return stored content; `remember` and `forget` return nothing a
    model reads back and stay unmapped), and a framework that injects memory itself declares it
    with the existing `x-fuse-taint: memory` request header, read where `taint_header_labels`
    already reads it. No new header and no new route.

    **The floor, and the reason it exists.** `@claude` 2026-10-13, a choice the brief left open:
    a policy FILE replaces the starter policy, so one that writes no rule naming `memory` would
    leave a run that carries it free to act. `ensure_floors` therefore adds `no-action-after-memory`
    (exec, write, network egress) in enforce mode when no rule reads the label, the same shape as
    invariant 27's injection floor. The reason is the one that floor gives: a policy written before
    this label existed cannot have mentioned it, and reading that silence as consent would leave the
    label acting on nothing. An operator's own rule that names `memory` wins, and no second rule is
    added. Shadow mode adds nothing, so the floor cannot fire where nothing is refused.

    **Named limits.** The label is only as good as the mapping: a framework that recalls memory
    through a tool the source map does not name is `unclassified`, which the starter rule already
    denies and invariant 96 now names in the log. A memory the model paraphrases before use keeps
    the label, the conservative direction. Nothing distinguishes a memory the user wrote from one
    the agent wrote itself. And a label is a source, never a verdict: a memory run that answers in
    text only is labelled and answered 200.

    *(tests: `firewall::memory_and_unclassified_tests::the_starter_policy_denies_memory_after_exec`
    and `an_operator_rule_that_names_memory_is_not_given_a_second_floor`, asserted on the built-in
    policy and on the loader; `tests/it/memory_and_unclassified.rs`:
    `a_memory_label_declared_in_the_prompt_stops_a_later_send`,
    `a_recalled_memory_is_labelled_memory_not_unclassified` (the discriminating assertion is the
    LABEL: a send after a recall is refused today too, through `unclassified`, so only
    `added == ["memory"]` tells the mapped tool from the unmapped one),
    `why_returns_memory_as_well`, `a_policy_file_with_no_memory_rule_still_refuses_a_memory_run`,
    `in_shadow_a_memory_label_is_recorded_and_nothing_is_refused`,
    `a_memory_label_on_a_text_only_answer_refuses_nothing` and
    `with_the_firewall_off_memory_is_not_labelled`. Scenarios:
    `features/memory-is-untrusted-context.feature`, nine, each bound. Red first, run as the brief
    asked against the unfixed tree: seven failed and three passed, the three being the guards
    (text-only, the classified tool, firewall off). The failures read
    `a run whose prompt carries memory must not send` (the header case, 200),
    `recall is mapped to memory and carries no unclassified label` and `why is mapped to memory`.
    Mutants, planted in the product code and reverted byte-identical: M1, `memory` dropped from the
    starter rule's `when_any`, caught by four tests (`the_starter_policy_denies_memory_after_exec`
    and three integration tests, `a_memory_label_declared_in_the_prompt_stops_a_later_send`,
    `a_recalled_memory_is_labelled_memory_not_unclassified` and `in_shadow_a_memory_label_is_recorded_and_nothing_is_refused`).
    The floor does not mask it in these tests, because the harness builds the built-in policy
    directly and the floor is added only by the file loader and the environment path. In production
    it IS masked: `TOKENFUSE_FIREWALL=enforce` with no file runs `ensure_floors`, which is why the
    unit test pins `defaults()` itself. M2, `recall` not mapped, caught by
    `the_starter_policy_denies_memory_after_exec` and `a_recalled_memory_is_labelled_memory_not_unclassified`.
    M3, the header label ignored, caught by `a_memory_label_declared_in_the_prompt_stops_a_later_send`
    and three more integration tests. M7, the floor removed, caught by
    `a_policy_file_with_no_memory_rule_still_refuses_a_memory_run`. Each of the seven was reverted
    and the source compared byte-identical to its backup. Scenarios are in
    `features/memory-is-untrusted-context.feature`.)*

96. **An unclassified tool is named in the log, once per process, and the list of names is
    bounded.** The starter policy treats the output of every tool its source map does not name
    as untrusted, under the label `unclassified`, and the refusal it causes says `unclassified`
    and nothing else. An operator could not see which tools those were, so the refusal could not
    be fixed by reading the log. `@claude` 2026-10-13: the gateway writes one warning the first
    time it sees each distinct tool name it classifies as unclassified, naming the tool and the
    file to classify it in (`TOKENFUSE_FIREWALL_CONFIG`).

    Three decisions, each of which could have gone the other way. **The classifier and the
    warning share one predicate**, `tokenfuse_core::taint::is_unclassified`, and `labels_for_tools`
    now reads it too, so a tool the log names is exactly a tool whose output is labelled
    unclassified; two copies of the rule would drift the way invariant 14 says they do. **Mode
    `off` names nothing**, because nothing is classified there. **The remembered set is capped at
    256 names**, the cap a number an operator can read as "this is the list, and it is cut":
    past it a new name is neither remembered nor named, one line says so the first time, and a
    name already named is never named again, past the cap or before it. A name is cut to 128
    characters before it reaches the log, because the model writes tool names. The check-tool-call
    door (invariant 26) is not a site: it classifies no tool name of its own, it judges the run's
    accumulated labels, so it has nothing to name.

    **Where it says nothing.** The set is in memory and gone on restart, so a restarted gateway
    names each tool again, once. A tool name is named by the first gateway that classifies it;
    nothing aggregates the names across a fleet. The log is the only place this appears: the
    refusal's own record still says `unclassified` and not the tool, as before, because the
    agent-event record does not carry tool names for a taint verdict today.

    *(tests: `firewall::memory_and_unclassified_tests::a_name_is_named_once_however_often_it_is_seen`
    (the per-call mutant), `off_names_nothing` (the mode gate, asserted on the log as well as the
    set, since a warning written and not remembered would pass a set check),
    `the_names_remembered_are_capped_and_the_cap_is_said_once` (the cap, plus the cap line once and a
    name seen again past the cap not named again), `a_classified_name_is_never_named` and
    `a_very_long_name_is_cut_before_it_reaches_the_log`; `tests/it/memory_and_unclassified.rs`:
    `an_unclassified_tool_is_named_once_in_the_log` (two calls, one line, the line naming
    `TOKENFUSE_FIREWALL_CONFIG`), `a_classified_tool_is_not_named`,
    `in_shadow_an_unclassified_tool_is_named_too`. The log is captured with a dispatch scoped to
    the request future, as `shadow_tool_pruning` does, so no other test's warnings are counted.
    Scenarios: `features/an-unclassified-tool-is-named.feature`, five, each bound. Red first: the
    once test and the shadow test failed `named once per process: []` and `left: 0`, the classified
    test and the off test passed as guards. Mutants, planted and reverted byte-identical: M4, the
    remembered-set check removed (a warning per call), caught by `a_name_is_named_once_however_often_it_is_seen`
    and `an_unclassified_tool_is_named_once_in_the_log`; M5, the mode gate removed, caught by
    `off_names_nothing`; M6, the cap removed, caught by `the_names_remembered_are_capped_and_the_cap_is_said_once`.)*

97. **The OWASP MCP Top 10 rows claim only what a test holds, and the list they cite was read, not recalled.**
    `@claude` 2026-10-13, under delegated authority, open to reversal. The catalog cited OWASP's
    Agentic Applications list and nothing from the MCP Top 10, which is the list that names this
    product's own surface. `@measured` 2026-10-13 by `WebFetch` of the OWASP project repository's
    `index.md` and its ten `2025/MCP*.md` item pages: edition `2025`, items MCP01 to MCP10. owasp.org
    itself was refused at the build machine's egress proxy that day, so the repository is the source
    of truth for this change, and the edition string is the only version the list states. The
    repository and the search index disagree on the name of MCP06 in one secondary source, and the
    repository's own page is the one quoted.

    Rows are added where a test in this repository holds the control, and only then. Cross-references
    land on the existing rows (`TF.MCP.POISON`, `TF.MCP.RUGPULL`, `TF.TAINT`, `TF.AUDIT`), each keeping
    its grade. Two new rows are Partial, because their limits are real: `TF.MCP.AUTH` (the broker's
    doors are opt-in and open on loopback with nothing configured) and `TF.MCP.SCOPE` (secret scopes are
    opt-in, an unscoped secret resolves for any agent). MCP04 (software supply chain), MCP05 (command
    injection) and MCP09 (shadow servers) are refused, written in the module doc's gap notes and held by
    `the_owasp_mcp_items_refused_are_cited_by_no_control`. The framework is `OWASP-MCP-2025` and sits in
    the enforced list, because the Enforced rows `TF.MCP.POISON`, `TF.MCP.RUGPULL` and `TF.TAINT` cite it.

    **Where it says nothing.** Each cross-reference is a claim a reader can check against the named
    test, not a mechanical proof: nothing in a gate reads the feature file's bindings against the
    catalog strings. The item titles are checked against the fetched copy in a test, so a retitled
    item fails it, but a changed meaning under the same title does not. The MCP03 rug-pull mapping
    inherits invariant 91's limits: the drift state is per process and a change nobody re-listed is
    not seen. MCP06 and MCP10 are mapped to taint, which is label-based and not intent anchoring or
    redaction. The OWASP repository may publish a later edition, and this row describes 2025 only.
    *(features/owasp-mcp-top-10-rows.feature, fourteen scenarios, each bound to a named test;
    `crates/core/src/compliance.rs`, `the_owasp_mcp_top_10_is_declared_and_its_rows_quote_the_fetched_titles`,
    red on main at its declaration assertion, and `the_mcp_auth_and_scope_rows_are_partial_because_their_limits_are_real`,
    red on main with the rows absent; `scripts/honest-claims.sh` and two teeth cases in
    `scripts/gates-have-teeth.sh` for the upgrade and the renamed framework id.)*

98. **A security switch that cannot read its own value refuses to start, and a measurement switch says so by decision.** Invariants 72 and 94 closed the hole for `TOKENFUSE_MODE` and `TOKENFUSE_FIREWALL`. Nine more switches had the same hole, each with its own `match` and a catch-all arm that chose a mode for a value nobody had written, and for those nine the chosen mode was the weaker one: a typo for `block` ran the broker with the findings logged and forwarded, a typo for `closed` let every call through during an outage of the policy plane, a typo for `enforce` ran a gateway whose policy decided nothing while its operator believed it did. Found by reading the code on 2026-10-13 and measured on the real binary before the change (`tests/it/security_switches_startup.rs`, both red with the process "kept running").

    **One copy of the rule.** `defaults::switch_word` is the only place a closed word set is read: unset, empty or blank keeps the switch's own default; a set value matches its words in any case, ignoring surrounding spaces; anything else is `Err` naming the variable, the value and the words. `defaults::exit_on_refusal` prints that message and exits 2, and is called from `_from_env` wrappers that run before the listener binds in both processes, the same place invariant 72's refusal runs.

    **Changed: unknown value refused.**

    | Variable | Accepted words | Unknown before | Process |
    |---|---|---|---|
    | `TOKENFUSE_DLP_PII` | off, shadow, mask, block | off | serve |
    | `TOKENFUSE_MCP_DLP_PII` | off, shadow, mask, block | off | mcp-broker |
    | `TOKENFUSE_MCP_DLP` | off, shadow, block | shadow | mcp-broker |
    | `TOKENFUSE_MCP_SCAN` | off, warn, block | warn | mcp-broker |
    | `TOKENFUSE_MCP_TAINT_FAILMODE` | open, closed | open | mcp-broker |
    | `TOKENFUSE_WARDRYX_MODE` | off, shadow, enforce | off, silently | both |
    | `TOKENFUSE_WARDRYX_FAILMODE` | open, closed | open | both |
    | `TOKENFUSE_MCP_REQUIRE_PROOF` | 0, false, 1, true | off | mcp-broker |
    | `TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES` | 0, false, 1, true | off | mcp-broker |

    `TOKENFUSE_WARDRYX_MODE` and `TOKENFUSE_WARDRYX_FAILMODE` are validated before the URL check, so a typo is refused whether or not the hook has a URL. `wardryx::Wardryx::from_vars` now returns a `Result`, and its one caller that exits is `from_env`. The two "require" flags used to read `yes`, `on` and `no` as off, and they still do not accept those words (refused now); `0` and `false` remain the explicit way to say off, and surrounding spaces are ignored where they were not before.

    **Left alone, already safe.** Each of these either refuses an unknown value already or reads it as the stronger side.
    - `TOKENFUSE_DLP` (unknown reads as block; `OFF` in capitals reads as block too, the stronger side, which is loud rather than silent).
    - `TOKENFUSE_REQUIRE_RUN_ID` (unknown reads as required).
    - `TOKENFUSE_MODE` (exits, invariant 72), `TOKENFUSE_FIREWALL` (exits, invariant 94), `TOKENFUSE_IDENTITY_STRICT` (exits), `TOKENFUSE_AGENT_ID_MODE` (exits).
    - `TOKENFUSE_MCP_ACCEPT_XAA` (exits, invariant 62), `TOKENFUSE_DELEGATION_REVOCATIONS_FAILMODE` (refuses).
    - `TOKENFUSE_MCP_ALLOW_OPEN_BIND`, `TOKENFUSE_ALLOW_OPEN_OBS` and `TOKENFUSE_ALLOW_STUB` are opt-outs or opt-ins read as `1|true`. An unknown value reads as not opted out (stronger) or not opted in (refuses to start where a stub would be needed), so they are not changed.

    **Measurement, left alone by decision.** `TOKENFUSE_CACHE` (invariant 63) and `TOKENFUSE_TOOLS_PRUNE` (invariant 61) keep unknown as off with one warn line. A measurement toggle has no stricter reading to fall back to, and a process refusing to start over a cache setting would be the wrong trade. `measurement_switches_keep_unknown_as_off_by_decision` pins it.

    **Found, not changed, for a decision of their own.** `TOKENFUSE_MCP_LOCK` names a rug-pull baseline file: a set path that cannot be read or parsed silently means no baseline and no refusal. It is a path, not a mode, and refusing it would break deployments that ship without a lockfile on purpose. The cluster TLS pair (`TOKENFUSE_CLUSTER_TLS_CERT`, `TOKENFUSE_CLUSTER_TLS_KEY`) reads a half-set pair as plaintext; it is the `cluster` feature, which no shipped image builds. Both belong in a follow-up with the question put to an operator.

    **Upgrade effect.** A deployment with a mistyped value that used to start now exits 2 before listening. A value written in capitals (`ENFORCE`) now means what it spells: `TOKENFUSE_WARDRYX_MODE=ENFORCE` turns enforcement on where it used to be silently off, which is the change an operator should read before upgrading.

    *(tests: `defaults::tests`, one per switch, each named for its variable (`dlp_pii_refuses_a_mistyped_word`, `mcp_dlp_refuses_a_mistyped_word`, `mcp_dlp_pii_refuses_a_mistyped_word`, `mcp_scan_refuses_a_mistyped_word`, `mcp_taint_failmode_refuses_a_mistyped_word`, `wardryx_mode_refuses_a_mistyped_word`, `wardryx_failmode_refuses_a_mistyped_word`, `require_proof_refuses_a_mistyped_word`, `require_secret_scopes_refuses_a_mistyped_word`), all through `assert_switch`, which checks unset, empty and blank keep the default, a mistyped word is refused with its name, value and words in the message, and every accepted word is honoured in any case; `measurement_switches_keep_unknown_as_off_by_decision`. Red first against the stub that read unknown values as the old default: nine failed, e.g. `TOKENFUSE_MCP_TAINT_FAILMODE: a mistyped word must be refused, it read as false`. `tests/it/security_switches_startup.rs`: `a_mistyped_dlp_pii_stops_the_gateway_before_it_serves` (serve) and `a_mistyped_mcp_scan_stops_the_broker_before_it_serves` (mcp-broker), red on the unfixed binary with `the process kept running instead of refusing to start`; `an_empty_dlp_pii_still_starts_the_gateway` and `an_empty_mcp_scan_still_starts_the_broker` as the guards. Mutants, each planted in `defaults.rs` and reverted byte for byte: the silent fallback restored (`None if true => return Ok(None)`, nine unit tests red), case folding removed (nine red), empty treated as an error (ten red, including the unset-keeps-default test), exit code 1 instead of 2 (both startup tests red), a wardryx mapping sent to the weaker word (`wardryx_mode_refuses_a_mistyped_word`), and the required flag losing its `true` word (both require tests red). Scenarios: `features/a-mistyped-security-switch-refuses-to-start.feature`, fourteen, each bound.)*

99. **The price book holds the vendors' current prices, and a vendor's prompt-length tier is priced
    for real: a call whose prompt is above a model's threshold is priced whole at the long rate.**
    Read 2026-10-13. Until then the book held one rate per model, so a model sold at two rates by
    prompt length could only be priced safely at the dearer one (invariant 82's choice for Gemini
    2.5 Pro). With Claude Haiku 5.5 and nine OpenAI models now tiered, that would over-charge every
    short call (Haiku 5.5 fivefold, GPT-6 twofold on input). Claude Haiku 5.5 had no row and
    settled at the 15 / 75 fallback, about 150 times its price; Claude Sonnet 5.5's cache hits were
    priced at Sonnet 5's 0.20 where Anthropic lists 0.10 (footnote 2 of the pricing page: 0.05x
    input on Opus 5.5 and Sonnet 5.5); and a GPT-5.6 cache write was priced as plain input, 20
    percent under what OpenAI bills.

    **The rule (`tokenfuse_core::pricing`).** A model may carry ONE `LongContext { above_prompt_tokens,
    price }`. `PriceBook::cost` is the one tier-aware path: when `Usage::prompt_tokens()` (input +
    cache read + cache write, saturating; the 1-hour write is a subset and is not added twice) is
    strictly ABOVE the threshold, every part of the call, output included, is priced at the long
    rate; at or below it, at the base rate. That is how the vendors write it: Anthropic for Haiku
    5.5 ("A request's prompt length counts all of its input tokens, including cache reads and cache
    writes. Each request is priced on its own: a request over the threshold pays the higher
    prices"), Google ("If a query input context is longer than 200K tokens, all tokens (input and
    output) are charged at long context rates"), OpenAI (short <= 272K, long > 272K). Thresholds as
    the pages write them, K read as 1000: 100_000, 272_000, 200_000. `PriceBook::price` still
    answers the BASE rate. Every production cost goes through `PriceBook::cost` (grep, 2026-10-13:
    `estimate.rs`'s pre-flight estimate, `settle.rs`'s settlement and the router's savings), so the
    estimate reserves at the tier the estimated prompt falls in. `PriceBook::insert` drops a tier
    the id carried, so a row inserted later is the whole price; a tier for an id with no row is not
    kept, and an unknown model has none.

    **Rows (`crate::pricebook`, each group with its page and read date).** Anthropic, re-read
    2026-10-13 (every rate in the book re-confirmed): Sonnet 5.5 its own row, 2 / 10 / 0.10 / 2.50
    / 4; Haiku 5.5 new, `claude-haiku-5-5`, `anthropic/claude-haiku-5.5` at list,
    `anthropic.claude-haiku-5-5` at list plus 10 percent on both tiers, 0.10 / 0.50 / 0.01 / 0.125
    / 0.20 up to 100,000 prompt tokens and 0.50 / 2.50 / 0.05 / 0.625 / 1 above. Claude Fable 5.2 was added 2026-11-11 from the same page,
    where it is listed as a current model: `claude-fable-5-2` at list, 8 / 40 / 0.20 / 10 / 16, and
    `anthropic.claude-fable-5-2` at list plus 10 percent, 8.80 / 44 / 0.22 / 11 / 17.60; before that
    it was billed at the fallback's 15 / 75. OpenAI, Standard
    tier, fourteen ids (gpt-6-astra, gpt-6.1-sol, gpt-6.1-terra, gpt-6-sol, gpt-6-luna, gpt-5.6-sol,
    gpt-5.6-terra, gpt-5.6-luna, gpt-5.5, gpt-5.4 each with a > 272K tier; gpt-5.4-mini; gpt-4o,
    gpt-4o-mini, o1 re-confirmed), the 1-hour column the write rate, a "-" write column the input
    rate. `gpt-6.1-terra` was added 2026-10-28 from the same page (1 / 5 / 0.05 / 1.25, and
    2 / 7.50 / 0.10 / 2.50 above 272K); before that it was billed at the fallback's 15 / 75. `@claude`: the
    page now also lists a "12h write" column (2.50 for this row), and the 1-hour column of every
    OpenAI row, this one included, stays the write rate under the book's rule above; whether
    that column is the 1-hour tier is not settled here. DeepSeek (`deepseek-flash` and its two legacy names, `deepseek-v4-pro`), Moonshot
    (`kimi-k3`, writes 3 / 6), Z.ai (`glm-5.3`, `glm-5.1`). Gemini 3.1 Pro Preview new
    (`google/gemini-3.1-pro-preview`, 2 / 12 / 0.20, > 200K 4 / 18 / 0.40); Gemini 2.5 Pro now 1.25
    / 10 / 0.125 with its > 200K rate as the tier. The Gemini 3.x Flash rows are unchanged.

    **What the parser reads (`crate::provider::apply_openai`).** `prompt_tokens_details.cache_write_tokens`
    goes into `Usage.cache_write_tokens` (the 1-hour subset stays 0: OpenAI has one TTL) and is
    netted out of input with `cached_tokens` (invariant 45's rule, extended): input is `prompt_tokens
    - cached_tokens - cache_write_tokens`, saturating, every figure kept in `OpenAiNetting`, last
    non-zero wins across a stream's events, so the order they arrive in does not matter. A usage
    with cached plus written past the prompt count floors input at 0 and keeps both counts, the
    over-charging side. A usage with no `cache_write_tokens` is read exactly as before. The
    Responses API's `input_tokens_details` is NOT parsed: the gateway serves `/v1/messages` and
    `/v1/chat/completions` only, and a Responses-shaped usage object is read as Anthropic's shape
    (`input_tokens` whole, no cached subset), as before this change.

    **Published, reported, overridden.** `contracts/tokenfuse-constants.json` gains
    `price_book.long_context`, a list sorted by model of `{model, above_prompt_tokens}` plus the
    five rate columns; `price_book.models` keeps each id's BASE rate in its original shape, so
    estate-gates C3 and verdryx's mirror keep reading the four columns they compare (additive,
    `compat/1.0.json` names it for 1.13.0). `GET /v1/price-book` gains `long_context` (the tiers in
    effect) and `long_context_dropped_models`. An operator row in `TOKENFUSE_PRICE_BOOK` for an id
    with a built-in tier replaces the base rate AND drops the tier, because the file's shape has no
    tier and the row is the operator's whole price for that id; the startup line counts the
    dropped tiers (`long_context_dropped=`) and the route names them.

    `@claude 2026-10-13`, eight decisions taken under delegated authority, each open to reversal:
    1. Endpoint. Invariants 79 and 82's rule stands: an id that names its endpoint is priced for
       it; where the caller chooses the endpoint and the id does not say (a bare Bedrock id, a
       Google `@`-dated id, every Gemini id on Vertex) the row is the dearer endpoint (ADR-8). A
       first-party API whose default endpoint is global (Claude API, OpenAI, DeepSeek, Moonshot,
       Z.ai) is priced at that default, and its opt-in regional uplift (Claude `inference_geo`,
       OpenAI data residency, both 1.1x) is the operator file's job. Reason: the id is the only
       evidence of the endpoint the book sees. Gemini 3.1 Pro Preview lists a Global rate only, so
       that is its row.
    2. Dated prices. The book has no effective date (docs/02 section 8). Where a vendor publishes
       two dated rates for one id the row is the dearer, so passing the date never leaves a row
       under-charging: Gemini 3.6 to 3.8 Flash stay at the standard rate (the introductory one is a
       50 percent credit back on net spend, billed at the standard rate first), and gpt-5.6-sol at
       the table's 4 / 20 (the promotional note names no rate; OpenRouter's 2 / 10 is not used).
       `@claude` 2026-12-09: gpt-5.6-sol's page now lists 5.00 / 30.00 and the row follows it
       (invariant 79's note of that date); a dearer-row choice made on a reading goes stale with it.
       `@claude` 2026-12-09: for the Gemini API's dated rows this choice is superseded by
       invariant 157 (the introductory rate until its date, the standard rate after).
       `@decided 2026-12-10`: so is it for Vertex AI's Gemini 3.8, 3.7 and 3.6 Flash (invariant 157).
    3. Prompt-length tiers become real, as the rule above. Reason: with one rate the only safe row
       for a tiered model is the dearer tier, which over-charges every short call by up to five
       times. This supersedes invariant 82's choice for Gemini 2.5 Pro.
    4. DeepSeek bills by time of day; the row is the PEAK rate, the dearer (ADR-8), because the
       book does not price by the clock.
    5. OpenRouter ids are added for Anthropic models only (Haiku 5.5's, as the existing ones). Not
       for Kimi, GLM or OpenAI models: the book cannot see which provider served the call, and the
       providers' rates for one id are up to six times apart.
    6. The fallback stays 15 / 75 / 1.50 / 18.75 / 30. gpt-6-astra's long tier (input 20, cache
       read 2.00, write 25) is above it and is named as an exception beside o1's cache read, because
       raising the fallback moves the price of every unknown model; the test covers the tiers too,
       so no new row or tier joins them silently.
    7. OpenAI cache writes are parsed and priced as writes (above). Reason: without it the new
       write column means nothing and a GPT-5.6+ write is priced 20 percent under.
    8. No row for Claude Mythos 5 and 5.1 (limited availability), gpt-5.x-pro, gpt-5.6-cyber,
       glm-5.2 or kimi-k2.x. Not asked for; they keep the fallback.

    **Where it says nothing.** A rate in this table is true on its date and on no other. From the
    machine that wrote it, only Anthropic's pricing and models pages could be re-read on 2026-10-13;
    OpenAI's, DeepSeek's, Moonshot's and Z.ai's did not resolve (DNS) and Google's came back
    truncated, so those rows rest on a reading of the same pages taken the same day by the session
    that assigned the work, not re-read here. The tier is chosen on the prompt the usage REPORTS, so
    the pre-flight estimate (body length / 4) can reserve at the base rate a call that settles long;
    the settlement charges the true figure and the next reservation sees it, as invariant 46 says of
    the 1-hour write. A model with more than two tiers cannot be written. Sonnet 4.5's > 200K tier is
    still not modelled. An OpenAI-compatible provider that reports a cache write under another name
    prices it as input. The Parquet trace carries no cache columns (invariant 43's note), so neither
    the tier a call was priced at nor its cache writes are recorded per call, only the cost.
    *(test: core `pricing::tests::a_prompt_at_the_threshold_is_base_and_one_token_over_is_long`,
    `cache_reads_and_writes_count_toward_the_prompt`,
    `the_long_rate_prices_every_part_including_output`, `an_unknown_model_has_no_tier`,
    `a_row_inserted_after_a_tier_drops_the_tier` and
    `the_tier_is_chosen_by_the_prompt_alone_across_a_sweep` (200 seeds), all red by compile on
    `d3e1f65` (no `LongContext`); gateway `pricebook::tests::every_vendor_listed_id_prices_at_its_list_rate`
    (extended), `every_new_vendor_id_prices_at_its_list_rate_never_the_fallback`,
    `every_long_prompt_tier_is_the_vendors_written_out_by_hand`,
    `sonnet_5_5_cache_hits_are_five_percent_of_input`, `a_haiku_5_5_short_call_is_priced_at_its_base_rate`,
    `a_haiku_5_5_long_call_is_priced_at_its_long_rate`, `a_gpt_6_1_sol_long_call_is_priced_at_its_long_rate`,
    `gemini_2_5_pro_is_priced_by_its_prompt_length`, `the_fallback_is_at_least_every_row_in_every_column`
    (extended over the tiers); `provider::tests::an_openai_cache_write_is_priced_as_a_write`,
    `a_streamed_openai_cache_write_is_priced_as_a_write`, `an_openai_usage_without_cache_write_tokens_is_unchanged`
    (the guard), `cached_plus_written_past_the_prompt_floors_input_at_zero_and_keeps_both`;
    `pricefile::tests::an_operator_row_replaces_the_base_rate_and_drops_the_tier`;
    `constants::tests::long_prompt_tiers_are_published_beside_the_base_rows`;
    `tests/it/long_prompt_is_priced_at_its_long_rate.rs::a_long_prompt_on_a_tiered_id_settles_at_its_long_rate_through_the_gateway`
    (`app()`, the real `HttpProvider`, a local upstream, the shipped book) and
    `tests/it/price_book_startup.rs::the_price_book_route_lists_the_tiers_and_an_operator_row_drops_one`
    (the real binary). Red first, @measured `cargo test -p tokenfuse-gateway --lib` and `--test it
    long_prompt` with the tests added to `d3e1f65`'s product code, 2026-10-13: Haiku 5.5's short call
    `left: Some(Microusd(52500)) right: Some(Microusd(350))`, its long call `left:
    Some(Microusd(2325000)) right: Some(Microusd(77500))`, gpt-6.1-sol `left: Some(Microusd(4575000))
    right: Some(Microusd(1215000))`, Gemini 2.5 Pro's short call `left: Some(Microusd(40000)) right:
    Some(Microusd(22500))`, Sonnet 5.5's read `left: Microusd(200000) right: Microusd(100000)`, the
    new-id table "18 ids wrong", every one "no row, priced at the fallback", the Claude table "6 ids
    wrong", the cache write `left: 8000 right: 5000` and streamed `left: (8000, 2000, 0, 100) right:
    (5000, 2000, 3000, 100)`, the past-the-prompt case `left: (40, 60, 0, 5) right: (0, 60, 80, 5)`,
    the gateway call `spent: Microusd(4575000)` with `x-fuse-price: fallback`. Two pre-existing
    tests changed expectation and say why in their bodies: `proxy::tests::a_gemini_id_on_vertex_is_priced_known_at_its_list_rate`
    (2.5 Pro's short call 0.010000 -> 0.006250) and invariant 82's Gemini 2.5 Pro test, replaced.
    Nine mutants planted in the product code 2026-10-13 and reverted, each caught by name (@measured by
    a throwaway script running `cargo test -p tokenfuse-core --lib pricing::`, `-p tokenfuse-gateway
    --lib` over the four modules and `--test it long_prompt` per mutant): M1, the tier ignored in
    `cost` (`a_prompt_at_the_threshold_is_base_and_one_token_over_is_long` and seven more, the
    gateway call among them); M2, `>` turned into `>=` (that test alone); M3, the prompt size
    without cache reads (`cache_reads_and_writes_count_toward_the_prompt`); M4, the long rate
    applied to input only (`the_long_rate_prices_every_part_including_output` and six more); M5,
    Sonnet 5.5's read back to 0.20 (`sonnet_5_5_cache_hits_are_five_percent_of_input`,
    `every_vendor_listed_id_prices_at_its_list_rate`, `the_published_artifact_matches_the_rust_source`);
    M6, Haiku 5.5's row removed (both Haiku cost tests, the tier table, the constants tests); M7,
    DeepSeek at the off-peak rate (`every_new_vendor_id_prices_at_its_list_rate_never_the_fallback`,
    the artifact test); M8, `cache_write_tokens` not netted from input and M9, not read (all three
    cache-write tests each). Three are cases in `gates-have-teeth.sh`: M1, M2 and M8. The two
    invariant-82 cases there were rewritten for the reshaped Gemini table: the 2.5 Flash row
    renamed out, and 2.5 Pro's long tier dropped.
    Scenarios: `features/a-long-prompt-is-priced-at-its-long-rate.feature`, nine, each bound. Not a
    script gate: the rule is `PriceBook::price_for` and the parser, held by `cargo test`)*

100. **The argument cap TokenFuse applies to a tool call equals the bound the policy plane refuses at, and the two constants are held equal.** The MCP broker sends a tool call's `arguments` to Wardryx in `tool_call` when they fit `TOOL_CALL_ARGUMENTS_CAP_BYTES`, else sends none with `arguments_truncated: true`. The cap was 16 KiB; Wardryx's own `MaxToolArgumentsBytes` (`internal/pdp/signal.go`, `12 << 10`) answers 400 to anything over 12 KiB. A call with 12 to 16 KiB of arguments was therefore sent whole, refused by Wardryx with no verdict, and decided by the failmode alone: under the component default `open` it was allowed with no policy decision at all, a silent allow on the tool path. Measured 2026-10-13 by reading both repositories and reproduced red first with a stub PDP that behaves as Wardryx does (`tests/it/mcp_broker.rs::a_tool_call_of_13_kib_of_arguments_is_sent_truncated_so_the_pdp_decides`, failing on the arguments being sent whole, the PDP answering 400, no decision recorded).

    `@decided 2026-10-13`: the policy plane's bound wins. TokenFuse's cap is 12 KiB, equal to Wardryx's. Arguments over it are sent as `arguments_truncated: true` with no `arguments`, which Wardryx accepts and decides on. The failmode is unchanged: it still decides a call the policy plane could not answer, and this change only makes sure the policy plane can answer the calls it is shown.

    **Two constants, one number, and the rule is that they stay equal.** The TokenFuse side is `TOOL_CALL_ARGUMENTS_CAP_BYTES` (`crates/gateway/src/wardryx.rs`); the Wardryx side is `MaxToolArgumentsBytes` in another repository. Nothing in this repository can read Wardryx, so the pairing is held where the estate holds mirrored constants: an estate-gates C3 mirror across the two repositories, added separately. Until that gate exists, this invariant is held by the boundary tests below and by the sentence in the constant's doc, not by a gate here. If Wardryx lowers its bound, this cap must follow, or a call between the two bounds is refused by the policy plane and decided by the failmode.

    **Boundary, both sides.** Exactly 12288 serialized bytes is sent whole; 12289 is truncated and flagged. The integration test pins both sides against the real broker and a stub PDP, and the unit test `the_cap_is_on_serialized_bytes_and_inclusive` pins the same edge on `ToolCall::new`.
    *(test: `tests/it/mcp_broker.rs::a_tool_call_of_13_kib_of_arguments_is_sent_truncated_so_the_pdp_decides` (red first: `13 KiB is over the policy plane's 12 KiB bound and must not be sent whole`, with the PDP answering 400), `arguments_of_exactly_12_kib_are_sent_whole_and_one_byte_more_is_truncated` (red first: the one-over call answered `blocked: policy denied tool "t" (wardryx answered 400 ...; failmode=Closed applied)`); `gateway::wardryx::a_thirteen_kib_call_is_sent_truncated_so_the_pdp_decides`, `the_cap_is_on_serialized_bytes_and_inclusive` (12288 fits, 12289 does not), `a_call_over_the_cap_loses_its_arguments_and_says_so`, and the 200-seed sweep `arguments_that_serialize_to_exactly_the_cap_in_many_shapes_never_panic`. Scenarios: `features/the-broker-sends-the-tool-call.feature`, the two scenarios for the 12 KiB bound, each bound. Mutants, planted and reverted: the cap back at 16 KiB (the red tests above fail), `>` changed to `>=` at the boundary (the exact-12-KiB tests fail), and the truncation flag not set when over (the flag and the integration tests fail). Not a script gate)*

101. **No tracked file in this public repository quotes the owner, and none names him as the one
    who said, asked, decided or found something.**
    A decision of the owner is recorded as `@decided YYYY-MM-DD` followed by a paraphrase in this
    repository's own English words, and that line is never edited afterwards. His wording, in any
    language, and the old provenance marker stay out of tracked files. Holders of copyright, authors
    and maintainers are named as before. A string literal that carries non-Latin text as test input
    is not a quote and stays.
    *(gate: `scripts/no-owner-quotes.sh`, four shapes: the old provenance marker; a guillemet on a line
    that also carries Cyrillic; Cyrillic prose outside a string literal in a non-code file or in a code
    comment; the owner's first name outside an authorship line. `scripts/gates-have-teeth.sh` plants a
    marker line, requires a clean line to pass, and requires an empty index to say it measured nothing.)*

102. **A page this repository serves builds no markup out of the data it shows.**
    The control plane serves one page of its own at `GET /` (`crates/cloud/index.html`, embedded
    with `include_str!`). It rendered the runs table as a template string assigned to `innerHTML`,
    each run's `run_id` and `model` interpolated into it, attributes included. Both are chosen by
    whoever calls a gateway (an agent names its run, and the model is whatever its request body
    says), and the Cloud stores them as sent, so the page parsed caller-chosen text as markup in
    the operator's browser, on the same page that keeps the org key in `localStorage`: a script
    injection path open to any caller of a gateway and any holder of an ingest key. Found on
    2026-10-14 in an audit of the page. The rows are now built with `createElement`, every value is
    set with `textContent`, and the Budget and Kill buttons take the run id as a handler argument
    rather than reading it back from an attribute.

    The same change corrected two stale texts on that page: the key field suggested `devkey`, the
    fallback removed in v1.9.0 (#380), and the savings tile read "Saved this month" while
    `/v1/savings` totals everything the plane has ingested (`SavingsAcc` has no month boundary;
    the Next.js dashboard has said "all time" since #131).

    `@claude` 2026-10-14, the choices: DOM APIs rather than an escape helper, so no string of
    markup is built from data anywhere on the page; and a gate that refuses any value but one
    constant string, because a script reader cannot know where a variable came from.

    Not covered: a `Content-Security-Policy` on `GET /` (the page's script is inline, so a policy
    needs a hash or a nonce, or the script on a route of its own: a follow-up); a sink reached
    through a computed property, an inline event handler, a `javascript:` URL; the static mock
    under `docs/preview/`, which no binary serves and whose data is written into the page.
    *(gate: `scripts/no-html-from-data.sh`. It reads every file a crate embeds with `include_str!`
    or `include_bytes!` whose name ends in .html, .htm, .js or .mjs, discovered from the Rust
    sources rather than listed; it masks comments and strings in each inline script, keeps a
    template's `${...}` as code, and refuses the value given to any HTML sink (`innerHTML`,
    `outerHTML`, `srcdoc`, `insertAdjacentHTML`, `document.write`, `createContextualFragment`,
    `setHTMLUnsafe`, `parseHTMLUnsafe`) unless it is one constant string an ALLOW entry names with
    a reason. In `cloud/dashboard` any code line naming `dangerouslySetInnerHTML` or a sink is
    refused. `scripts/gates-have-teeth.sh` plants both shapes of the fault (a template literal and
    a concatenation), requires `textContent`, a sink named in a comment or a string, and the
    committed page to pass, finds a sink in a second embedded file no list names, holds the
    allow-list's three rules, and takes the subject away five ways, each of which must read as
    measured nothing. Tests: `crates/cloud/tests/it/dashboard_page.rs`,
    `the_served_page_never_parses_a_run_field_as_markup` and
    `the_served_page_names_no_removed_key_and_calls_its_savings_all_time`, both red on the unfixed
    page in CI. Scenarios: `features/the-control-plane-page-shows-run-fields-as-text.feature`,
    each bound.)*

103. **A gateway that has not read its control plane's money state admits nothing a budget
    governs.** Invariants 52 and 70 seed a restarted gateway's unit month and run spend from the
    control plane once, at startup, and a control plane that could not be asked cost one warning
    and a ledger that started at zero until the next restart. Measured 2026-10-14 on forge
    (`systemctl restart docker`): the gateway started 60 ms before the control plane, logged both
    warnings, then admitted a call for a unit already over its monthly cap (200, 48 micro-USD) and
    a call on a run whose Cloud-known spend, 0.000456, was past its 0.0004 budget. It lost that
    race in one restart of two.

    `@decided 2026-10-14`: never admit a budgeted run or a capped unit on state that was not
    seeded; keep asking the control plane in the background until it answers; say on the bus when
    the seed is missing. The 2026-09-18 decision under invariant 52 stands unchanged: the gateway
    still never refuses to START because the control plane cannot be reached.

    **What the seed is now.** Five reads, each bounded by `SEED_TIMEOUT` and `SEED_MAX_BODY_BYTES`
    (`cloudsink::seed_control_plane`, `SeedParts`): run spend (invariant 70, `/v1/run-spend` then
    `/v1/runs`), the Cloud run budgets (`/v1/budgets`), the Cloud kills (`/v1/kills`) and, with an
    identity map loaded, the unit month (invariant 52, `/v1/units`) and the Cloud unit caps
    (`/v1/unit-budgets`). Budgets and kills joined because a run admitted before the 3-second
    pollers' first answer would be checked against the caller's budget instead of the operator's,
    or not at all if killed. A 404 on budgets, kills or unit caps is an empty list (a control plane
    that does not serve it holds none); a 404 on run spend or units is a failure, as before. Each
    part is applied the moment it is read; an attempt stops at the first part that fails, so an
    unreachable control plane costs one bounded wait per attempt.

    **The gate.** `seedgate::SeedGate`, on `AppState.seed`: open with no control plane configured
    (every deployment without a Cloud is unchanged), closed when the startup attempt did not read
    all five. While closed, `proxy::handle_call` answers a call carrying `x-fuse-run-id` (every such
    call has a budget: the header's, the policy's or the built-in one), BEFORE the run is opened,
    with `503` `seed_pending`, `retryable: true`, `retry-after: 1`, in enforce; shadow and warn
    forward it and append `seed_pending: <reason>` to `x-fuse-would-block`, since they refuse
    nothing for money. 503 and not 402, `@claude` 2026-10-14: nothing says the run's money is gone,
    the dependency holding it has not answered, the state clears by itself, and the Anthropic and
    OpenAI client libraries retry a 503 on their own; it is not a tenth Breaker reason, so nothing
    that mirrors the nine moves. An unmetered call (no run id, `TOKENFUSE_REQUIRE_RUN_ID=false`) is
    not governed by a budget and passes as before.

    **The retry.** `cloudsink::spawn_seed_retry`, started once after the retained-reservation replay
    and before the listener binds: waits `seedgate::backoff` (250 ms, doubling, at most 5 s), asks
    only for the parts still missing, logs failures at debug (the startup attempt's warnings are
    the one warning), then credits the late run seed to the runs the replay recreated
    (`AppState::credit_late_seed`, the generation each came back at), opens the gate and says so
    in one INFO line with the attempts and the calls it refused or marked.
    `UnitLedger::seed_month` now refuses only a window with settled spend: a reservation the replay
    put back beside it never reached the control plane, so the late seed counts nothing twice.
    Nothing this process admitted is in the late seed's figures in enforce, since every call a
    budget governs was refused before `open_run`; in shadow a run opened while the seed was missing
    keeps its own tally (its pending entry is taken only on a fresh open), so nothing is counted
    twice there either.

    **On the bus.** One `dependency_failed` per run while the gate is closed, under the caller's
    `x-fuse-agent-id`: `dependency` `control_plane` and `stage` `seed`, both new values of the
    existing type; `effect` `denied_unasked` in enforce, `allowed_ungoverned` in shadow and warn;
    `detail` the reason. The run set is bounded at `REPORTED_RUNS_CAP` (8192) and starts over past
    it. Recovery is the INFO line, not an event: an event needs an agent, and a recovery names
    none; a registered recovery type is agent-passport SPEC 6.2's to add first.

    Not covered: a control plane that is up and answers stale figures; a kill or budget set in the
    window between the seed and the pollers' next tick (the pollers' own 3 s, unchanged); the
    seed's own figures only reflect telemetry that reached the control plane (invariant 53's
    queue); `seed_pending` is a new `error.type` value on the wire, not a frozen name.
    *(tests: `tests/it/seed_before_admit.rs` against the real binary and a control plane that is
    not listening at start and comes up on the same address: `a_gateway_that_starts_before_its_control_plane_admits_nothing_a_budget_governs`
    (red first in CI run 38580618518 on the unchanged gateway, `left: 200 right: 503`, the forge
    measurement), `shadow_forwards_while_the_seed_is_missing_and_says_so` (red first, no
    `seed_pending` in `x-fuse-would-block`), `a_control_plane_that_answers_at_startup_opens_the_gate_before_the_first_call`
    (the control: no 503 at all when the control plane is up); `cloudsink::tests`
    (`the_seed_reads_every_part_and_applies_each`, `a_part_that_fails_stops_the_attempt_and_keeps_what_was_read`,
    `the_retry_reads_a_late_control_plane_and_opens_the_gate`,
    `a_late_seed_is_credited_to_the_runs_the_replay_recreated`, `seed_parts_name_what_is_missing`);
    `seedgate::tests` (four: the open
    gate, the closed gate's reason and its once-per-run count, the bound, the backoff and its
    overflow); `unitledger::tests::a_late_seed_lands_beside_a_restored_reservation` and the narrowed
    `a_seed_never_overwrites_a_window_already_counting`. Mutants as cases in
    `scripts/gates-have-teeth.sh`: the gate never consulted, the gate left open after a failed
    startup attempt, the retry never opening the gate, shadow forwarding without saying so, a
    restored reservation refusing the late unit seed. Scenarios:
    `features/a-gateway-admits-nothing-until-its-seed-is-read.feature`. Not a script gate)*

104. **A streamed answer's tool calls are judged as a buffered answer's are.** The buffered path
    judges the tool calls a model asks for against the run's taint (`taint::evaluate`) and refuses
    the answer with `403 taint_blocked` in enforce; the streamed path forwarded every byte, so the
    judgement never reached an agent that streams. Measured 2026-10-14 on a router agent streaming
    through the OpenAI door: the run carried `suspected_injection` and `unclassified`, the starter
    rule denies `write` after either, and a `write_file` the model streamed back reached the agent
    and ran (trace `allow`, 0 blocked). docs/26 section 8 had named the gap since 2026-09-07.

    `@claude` 2026-10-14, the shape this change was asked to take: on the streamed path, hold
    tool-call deltas on both wires until the tool call is complete, judge it exactly as the
    buffered path does, then forward it or replace it with the same refusal in a form the stream
    can carry; text keeps streaming.

    **How.** `streamgate::ToolCallHold` splits the provider's bytes into events by the event-stream
    grammar (CRLF, LF or CR; a CR at the end of a chunk waits for the next byte), forwards each
    event the moment it is complete, and from the first event that opens a tool call (an Anthropic
    `content_block_start` whose block is `tool_use`; an OpenAI chunk with `choices[].delta.tool_calls`)
    holds every event to the end of the provider's stream, collecting the names (an OpenAI name
    split across deltas is joined by call index). The names are read by `taint::tool_names_in` over
    the two buffered shapes rebuilt, and judged by `proxy::judge_model_tool_calls`, which the
    buffered path now calls too, so the two cannot drift: the same rules, the same `taint_blocked`
    row and `taint_block` event in enforce, the same `taint_shadow` in shadow, the same taint
    accumulated for the next turn. Holding to the end of the stream rather than of each call,
    `@claude` 2026-10-14: a client cannot run a call before its arguments end, the usage the
    settlement reads arrives last, and the buffered path judges every name of an answer together.
    The guard settles before the judgement, as the buffered path settles before it judges: a
    refusal withholds the answer, not the cost.

    **The refusal.** The status line already left as 200, so a denial in enforce replaces the held
    part with one error event (`streamgate::refusal_event`): Anthropic `event: error` with
    `{"type":"error","error":{...}}`, OpenAI a `data:` chunk with `{"error":{...}}` carrying
    `message`, `code` and `param`, the shapes each wire's client libraries raise on mid-stream; the
    fields are the buffered body's (`type: taint_blocked`, `run_id`, `reason`, `retryable: false`)
    plus `message`; no `message_stop` and no `[DONE]` follow. Shadow forwards byte for byte. With
    the firewall off, or on a refused status, nothing is held and the stream is untouched.

    Not covered: the shadow `x-fuse-taint` note a buffered answer carries cannot be added to a
    stream whose headers left; a tool call that never names itself is not judged (nor is it
    buffered); the held part is bounded only by the provider's output, like a buffered body; an
    Anthropic `server_tool_use` block runs on the provider's side and is not judged, as on the
    buffered path; the fixtures are the two wires' documented event shapes with the measured
    call in them, not a capture of the live run.
    *(tests: `tests/it/streamed_tool_calls_are_judged.rs` through the real router, the answers cut
    into 7-byte chunks: `a_streamed_anthropic_tool_call_the_taint_denies_is_refused`,
    `a_streamed_openai_tool_call_the_taint_denies_is_refused`,
    `the_refusal_is_the_event_each_wires_clients_raise_on`,
    `shadow_forwards_a_denied_streamed_tool_call_and_records_it`,
    `a_streamed_tool_calls_output_taints_the_next_turn` (five red first in CI run 38582043872 on the
    unchanged gateway: the tool call in the body, `left: 0 right: 1` taint_shadow events,
    `left: 200 right: 403` on the next turn), and the three controls green on both sides,
    `an_untainted_streamed_tool_call_is_forwarded_byte_for_byte`,
    `with_the_firewall_off_a_stream_is_never_held_or_changed`,
    `the_buffered_answer_is_still_refused_with_a_403`; `streamgate::tests` (eleven, two of them
    200-seed sweeps: any chunking holds the same bytes, hostile bytes never panic and are never
    lost). Mutants as cases in `scripts/gates-have-teeth.sh`: the hold never engaged, the OpenAI
    wire not read, the Anthropic wire not read, the held tool call leaked before the refusal,
    holding only the event that opened the call. Scenarios:
    `features/a-streamed-tool-call-is-judged.feature`. Not a script gate)*

105. **A call refused for its client key is on the bus, by reason and fingerprint, never the key,
    and a scan cannot flood it.** A `401` for a missing or unknown `x-fuse-key` bumped one aggregate
    counter and wrote nothing else, so a key scan was invisible to every consumer of the bus
    (forge, 2026-10-14: no key, an unknown key and the other door's key, all silent).
    `@decided 2026-10-14`: a refused client key goes on the bus with a non-reversible fingerprint
    of what was presented, never the key, rate-limited per source so a scan cannot flood it.

    `proxy::report_refused_key` emits one `identity_mismatch` (the identity gate's type, `high`)
    whose `data.reason` is `missing_key` or `unknown_key`, words no real identity mismatch uses,
    with `key_fingerprint` (`refusedkeys::fingerprint`: `sha256:` and the first 16 hex digits of
    the SHA-256 of the presented value) for an unknown key, the claimed `agent_id`, and
    `unreported_since_last`. Filed under the `x-fuse-agent-id` the call claimed; a call naming none,
    which is what a key scan looks like, under `refusedkeys::UNIDENTIFIED_CALLER`,
    `agent://unidentified.invalid/caller`: a trust domain under `.invalid` (RFC 2606) is no agent
    anybody issued, so this names the absence rather than inventing a subject (invariant 6), and
    agent-passport's registry is asked to reserve it. `refusedkeys::RefusedKeys` limits it: a
    source (fingerprint or `missing_key`, and the claimed agent) at most once a minute, the gateway
    at most sixty a minute, the remembered sources bounded at 4096. The caller's `401` is
    byte-for-byte what it was: the two causes stay indistinguishable to the caller.

    **The door that requires an agent token reports the same two causes the same way.**
    Measured 2026-10-28 on a v1.20.1 gateway with `TOKENFUSE_AGENT_TOKENS=require`: an unknown key
    and a call with no key were answered `401 agent_token_required` and wrote nothing, while the
    same two calls at the open door were on the bus, so a key scan against the managed door was
    the one nobody could see. The require branch of `proxy::resolve_caller` (invariants 123 and
    138) now calls `report_refused_key` for an unknown key and for no key, through the same
    limiter, so the reason words, the fingerprint, the subject and the limits are the open
    door's. The caller's `401` is the body `agenttoken::required_response` builds, byte for byte
    (invariant 138), and the unknown key, the unlisted key and no key stay one answer.
    `@claude` 2026-10-28, a reading of this invariant and not a new decision, open to reversal:
    a key the gateway knows and the list does not name is refused as before and is NOT reported,
    because it is not an unknown key, a record saying `unknown_key` would be false, and its
    fingerprint would be that of a real secret; the warning in the log names its id. A gateway
    that requires agent tokens and configures no client keys reports a call with no credential
    as `missing_key` and a presented key as `unknown_key`, since the caller presented nothing the
    door accepts and an operator wants those seen. The tool-call check endpoint reaches the same
    branch through `resolve_caller`, so it reports too.

    Not covered: the MCP broker's own door refuses through `mcpbroker::unauthorized` (and, under
    `require`, `mcpbroker::agent_refusal`) and writes nothing yet, which invariant 30 names for its
    proof and bearer doors and this one has not changed; a presented agent token that is refused
    (`Door::Refused`) is logged and not on the bus at either door (`@claude` 2026-10-28, from
    `resolve_caller` and `mcpbroker::handle`); a source is not a network address (the gateway does not read one), so one client
    rotating keys spends the global sixty; the fingerprint of a short guess is recoverable by
    guessing, which is not a secret; heraldyx alerts on `identity_mismatch` at `high`, so a client
    retrying one wrong key raises one alert a minute and a scan at most sixty, before heraldyx's own
    grouping, which this repository does not hold.
    *(tests: `tests/it/refused_key_on_the_bus.rs`: `a_missing_key_and_an_unknown_key_are_on_the_bus_by_reason`,
    `the_same_key_tried_again_and_again_is_one_event`, `a_scan_of_many_keys_cannot_flood_the_bus`
    (three red first in CI on the unchanged gateway, no event at all),
    `a_scan_that_names_no_agent_is_on_the_bus_too` (red first against the commit before the
    reserved subject, the scan skipped), and the control
    `a_good_key_writes_no_refusal`; `refusedkeys::tests` (six: the reserved subject, the fingerprint, the per-source
    minute, the global sixty, the bound, the data). At the require door, same file, eight:
    `under_require_a_missing_key_and_an_unknown_key_are_on_the_bus_by_reason` (which also holds the
    answer byte for byte to `required_response`), `under_require_the_record_has_the_shape_the_open_door_gives`,
    `under_require_the_same_key_tried_again_and_again_is_one_event`,
    `under_require_a_scan_of_many_keys_cannot_flood_the_bus`,
    `under_require_a_scan_that_names_no_agent_is_on_the_bus_too`,
    `under_require_with_no_client_keys_a_call_with_no_credential_is_on_the_bus_too`, and the two controls
    `under_require_a_listed_key_writes_no_refusal` and
    `under_require_a_known_key_that_is_not_listed_is_never_filed_as_an_unknown_one`. Red first,
    @measured `gh run view 40772937379 -R TAIPANBOX/tokenfuse --job 123114645752 --log` at `226887a`,
    2026-10-28: the six reporting tests failed with no event at all (`left: 0 right: 2`, `right: 6`,
    `right: 1`, and `a scan is seen, and at most sixty events a minute say so: 0`) and the two controls
    and the byte-for-byte answer checks passed on the unfixed gateway. Mutants as cases in
    `scripts/gates-have-teeth.sh`: the report never made, the per-source limit removed, the fingerprint
    replaced by the key, the report never made at the require door, and a known unlisted key filed as an
    unknown one.
    Scenarios: `features/a-refused-client-key-is-on-the-bus.feature`. Not a script gate)*

106. **PII the scanner finds and lets through is on the call's trace row and in the fleet view,
    as kinds and counts, never the matched text.** A shadow PII finding was an `x-fuse-dlp` note
    on the answer and nothing else (forge, 2026-10-14), so no dashboard could show what shadow mode
    found. `@decided 2026-10-14`: a trace column and a Cloud count now; a bus event once its type
    has a row in agent-passport's registry.

    In `proxy::handle_call`, `TOKENFUSE_DLP_PII` `shadow` or `mask` with findings sets
    `pii_counts` from `tokenfuse_core::dlp::kind_counts` (`kind=count` sorted by kind,
    `pii_card=1,pii_email=2`); it rides `CallAttribution.pii_findings` onto the `allow` row and the
    `cache_hit` row (`sink::CallRecord::pii_findings`, appended last, nullable in both Parquet
    schemas and published in `trace_parquet`, invariants 6 and 14) and onto the Cloud wire only
    when set. `block` is unchanged. The Cloud reads it through `store::parse_pii_findings` (a kind
    `pii_` plus 1 to 24 lowercase letters or `_`, a count from 1 to 100 000, a kind once, at most 16
    pairs), on an admitted record only, and folds `RunAgg.pii_calls`, `Summary.pii_calls` and
    `Summary.pii_kinds` (`KindCalls`, bounded at 16 kinds plus `(other kinds)`).

    Not covered: the agent event is invariant 114's (its registry row landed in agent-passport#76);
    the MCP broker's PII scan of tool calls and answers records nothing new; the FOCUS export does not carry the column;
    a block refusal writes no trace row, as before.
    *(tests: `tests/it/pii_found_is_recorded.rs` (`shadow_records_the_kinds_it_found_and_never_the_text`
    and `mask_records_what_it_redacted` red first in CI on the unchanged gateway, the row carrying
    no `pii_findings`; `nothing_found_or_the_scan_off_records_nothing` the control), the Cloud's
    `tests/it/pii_found.rs` (`pii_a_gateway_let_through_reaches_the_runs_and_summary_reads`,
    `a_findings_string_without_the_scanners_shape_is_not_counted`, both red first: no such
    field), `core::dlp::tests::kind_counts_name_each_kind_and_how_often_never_the_text`,
    `cloud::store::tests::pii_findings_are_read_only_in_the_scanners_shape`. Mutants as cases in
    `scripts/gates-have-teeth.sh`: the counts never set in shadow, the Cloud counting a refused
    record, the shape check dropped. Scenarios: `features/pii-found-is-on-the-record.feature`.
    Not a script gate)*

107. **An `openai/<id>` model id is priced at OpenAI's list rate for that id, and an `openai/` id
    the book does not know stays at the fallback.** Measured on forge 2026-10-14 through the OpenAI
    door over OpenRouter: `openai/gpt-4.1-mini` had no row, the forge call (14 in, 2 out) settled
    at the 15 / 75 fallback, USD 0.000360 where the list price is 9 micro-USD, and run budgets of USD
    0.004 and 0.012 were refused before their first call. `@decided 2026-10-14`: price OpenRouter's
    `vendor/model` ids at the vendor's row where the bare model is known, without weakening the
    fallback for an unknown id.

    `pricebook::default_price_book` inserts every [`OPENAI`] row twice, under its id and under
    `openai/<id>` (`OPENROUTER_OPENAI`), the long-prompt tier with it, as explicit rows published in
    `price_book.models` and `price_book.long_context` (invariant 14), not as a lookup rule: a row a
    reader can see is a price a reader can check. `OPENAI` gains the GPT-4.1 family, read 2026-10-14
    (`gpt-4.1` 2.00 / 8.00 cached 0.50, `gpt-4.1-mini` 0.40 / 1.60 cached 0.10, `gpt-4.1-nano` 0.10 /
    0.40 cached 0.025; no write fee, no long tier). `@claude` 2026-10-14: an `openai/` id names
    OpenAI's own model sold at OpenAI's list, unlike `moonshotai/kimi-k3` or `z-ai/glm-5.3`, which
    many providers serve at different rates and which keep the fallback. `anthropic/` ids were rows
    already (invariant 79) and `google/` ids are Vertex AI's own names (invariant 82).

    Not covered: an operator `TOKENFUSE_PRICE_BOOK` row for a bare id does not move its `openai/`
    twin (write both); OpenRouter's credit fee is not in any row; verdryx's by-value mirror of the
    book needs the new rows (estate-gates C3).
    *(tests: `tests/it/openrouter_openai_ids_are_priced.rs`:
    `the_measured_openrouter_call_is_priced_at_openais_list_rate` (red first: `fallback`,
    `0.000360`), `a_small_budget_is_no_longer_refused_before_its_first_call` (red first: 402),
    `the_gpt_4_1_family_is_priced_under_its_own_ids` (red first), and the control
    `an_openai_id_the_book_does_not_know_still_takes_the_fallback`; `pricebook::tests`:
    `every_openai_id_is_priced_under_its_openrouter_name_too`,
    `the_gpt_4_1_family_is_priced_at_its_list_rate`. Mutants as cases in
    `scripts/gates-have-teeth.sh`: the `openai/` twin not inserted, its long tier not inserted.
    Scenarios: `features/an-openrouter-openai-id-is-priced-at-its-list-rate.feature`. Not a script
    gate)*

108. **A brokered call's `tool_call` record names the run the caller named.** Every `tool_call`
    the MCP broker wrote passed no `run_id` to the envelope, though the caller's `x-fuse-run-id`
    was in hand for the taint gate (`CallContext::run_id`), so a per-run or per-agent egress
    policy could not be written from the bus (forge, 2026-10-14). `@decided 2026-10-14`: carry the
    caller's run id when the request has one. `mcpbroker::record_run_id` (the header, an empty one
    being none) is passed to both writers, `emit_tool_call` (the governed and the ungoverned
    sites) and `emit_tool_call_refused` (the drift refusal); a call that names no run gets none
    invented. Not covered: stdio has no header channel, so a stdio call names no run; the run id
    is the caller's claim, as every `x-fuse-run-id` is.
    *(test: `tests/it/mcp_broker.rs::a_brokered_tool_call_record_carries_the_callers_run_id`, both
    paths, a named run and none; red first in CI on the unchanged broker. Mutant as a case in
    `scripts/gates-have-teeth.sh`: `record_run_id` answering none. Scenarios:
    `features/a-brokered-tool-call-names-its-run.feature`. Not a script gate)*

109. **The FOCUS export names the price basis an admitted call was charged at and the PII the
    scanner let through.** costcrew reads only the FOCUS export (its invariant 64); the price basis
    rode the Cloud wire alone (invariant 86) and `pii_findings` the trace alone (invariant 106), so
    a call charged at the fallback (forge 2026-10-14: `openai/gpt-4.1-mini` at 15 / 75) and a shadow
    PII finding were invisible to it. `@decided 2026-10-14`: both reach the export, backward
    compatible.

    The trace gains a nullable `price_basis` column (`known` or `fallback`, `pricebook::basis`, the
    word `x-fuse-price` carries), set by `proxy::handle_call` on `CallAttribution` and written on
    the `allow` row only; it is kept off the Cloud wire (`#[serde(skip_serializing)]`), where
    `cloudsink` already puts its own `price_basis` beside the record. `focusexport` appends
    `x_price_basis` and `x_pii_findings` after `x_identity_reason`, read through `COALESCE`, so a
    trace segment written before either column exports them empty; `focus_export.columns` and both
    `trace_parquet` schemas publish them (invariant 14), and `compat/1.0.json`'s additive FOCUS
    sentence names them. Not covered: a refusal row carries no basis (nothing was charged at a
    rate); a cache hit carries no basis; costcrew's reader is its own PR.
    *(test: `tests/it/focus_names_price_basis_and_pii.rs::the_export_names_the_price_basis_and_the_pii_let_through`,
    the router into a Parquet trace and the real `tokenfuse focus-export` binary, red first in CI
    (no such columns); the golden export test and
    `constants::tests::the_focus_export_columns_are_published_in_export_order` gained the two
    columns. Mutants as cases in `scripts/gates-have-teeth.sh`: the basis never set on the
    attribution, the export reading the PII column into the basis. Scenarios:
    `features/the-focus-export-names-basis-and-pii.feature`. Not a script gate)*

110. **The PII scan finds an IBAN, and the digits of a decimal number are not a card.** Two
    measurements of 2026-10-14: on forge the prompt "... my card is 4111 1111 1111 1111 and my IBAN
    is GB82WEST12345698765432." gave two kinds where three were written (the IBAN was the
    documented scope limit of `docs/13`); on GCP the MCP broker in `TOKENFUSE_MCP_DLP_PII=block`
    refused a clean typed answer because a probability's 17-digit fraction, `0.41935483870967744`,
    passed Luhn. `@decided 2026-10-14`: add the IBAN kind and fix the card detector, keeping real
    cards written with spaces or dashes.

    `tokenfuse_core::dlp::scan_ibans` adds `pii_iban`: a start of two capital letters and two
    digits at a word boundary, the country's length from `IBAN_LENGTHS` (the 89 countries of the
    ISO 13616 registry, read 2026-10-14), that many capitals and digits with a single space allowed
    between any two, no word character after them, and ISO 7064 mod 97-10 equal to 1; upper case
    only. IBANs are found before the regex kinds, so an IBAN wins the de-overlap against a card
    candidate inside its own digits. `part_of_a_decimal` drops a card candidate that follows a `.`
    no letter precedes (a fraction; `no.4111...` still reads as a card) or that is followed by `.`
    and a digit (an integer part); an exponent never matched, since the candidate's `\b` refuses a
    run that continues into `e`. Not covered: a lower-case or a non-registry IBAN; an IBAN split
    other than by single spaces; a card number written as the fraction of a decimal is now missed
    on purpose.
    *(tests: `core::dlp::tests` (seven, all red or guarding on the unchanged scanner):
    `the_forge_prompt_finds_the_iban_beside_the_card_and_the_email` (red: two kinds),
    `an_iban_written_in_groups_is_one_finding` (red), `a_masked_iban_reads_as_its_kind` (red),
    `a_probability_in_a_typed_answer_is_not_a_card` (red: two cards in the GCP answer, verbatim),
    and the guards `a_wrong_checksum_length_or_country_is_not_an_iban`,
    `iban_shaped_noise_is_rarely_an_iban` (200 seeds), `a_card_written_like_a_card_is_still_found`.
    Mutants as cases in `scripts/gates-have-teeth.sh`: the checksum skipped, the decimal rule
    removed. Scenarios: `features/the-pii-scan-finds-an-iban.feature`. Not a script gate)*

111. **The fleet view names every model a run used, how often it changed model, the model of its
    latest call by time, and a run a gateway refused as killed.** Measured on forge 2026-10-14: a
    run that spent 96% of its money on Opus and then made one Haiku call read `claude-haiku-5-5`
    in `GET /v1/runs`, because `RunAgg.model` was overwritten by every record in arrival order, and
    the console's assistant said the run used Haiku; a run killed on one gateway's own admin route
    read `killed: false` in the Cloud. `@decided 2026-10-14`: keep the per-run model list (bounded,
    with calls and spend) and the switch count, name the model by the latest timestamp, return them
    from the run API, and show a gateway's kill in the Cloud, backward compatible.

    `RunAgg` gains `models` (`[{model, calls, spent_microusd}]`, sorted by id, `MAX_RUN_MODELS` =
    16 ids, the rest counted under `(other models)`, never dropped), `model_switches`,
    `killed_by_gateway`, and the bookkeeping `model_millis`, `last_admitted_model`,
    `last_admitted_millis`; every field is `#[serde(default)]`, so a snapshot written before them
    loads. `model` is taken only from a record at least as new as the one it came from. Only an
    admitted call (`allow`, `cache_hit`) joins `models` or moves `model_switches`; a switch is
    counted when an admitted call newer than every admitted call already folded names another
    model, so a run pushed in order is exact and one pushed out of order by two gateways is a
    floor. A record with decision `killed` (the gateway's refusal of a killed run) sets
    `killed_by_gateway`, and `runs_since` reads `killed` as that or the Cloud's own kill list;
    the kill list, `/v1/kills`, `/v1/runs/spend` and the gateways' kill pollers are unchanged.

    `@claude` 2026-10-14, the limits: a run killed on a gateway that makes no further call never
    produces a `killed` row, so the Cloud never learns of it (sending the gateway's admin kill to
    the Cloud is a follow-up); a gateway's kill is shown, not enforced by other gateways.
    *(tests: `crates/cloud/tests/it/run_models.rs`, four, all red on the unchanged store in CI:
    `a_run_that_changed_model_says_which_and_how_often`,
    `an_older_record_never_takes_the_model_from_a_later_call`,
    `a_refusal_names_no_model_the_run_used_and_changes_nothing`,
    `a_run_a_gateway_refused_as_killed_reads_killed`. Mutants as cases in
    `scripts/gates-have-teeth.sh`: the model taken in arrival order, a refusal counted as a model
    used, the gateway's kill not read. Scenarios: `features/a-run-names-every-model-it-used.feature`.
    Not a script gate)*

112. **A call the gateway answered just before it stops reaches the Cloud: the stop delivers what it holds, bounded, and names what it could not deliver.** On SIGTERM or SIGINT the server stops taking calls first; `flush_before_exit` then delivers the queue (in order) and the buffer within `EXIT_FLUSH_WITHIN`, waits for a push already on the wire, and starts nothing new while stopping. What is still undelivered at the bound is logged with its count. A SIGKILL, an out-of-memory kill or a lost node still loses what was not yet pushed, at most the last flush interval of calls plus the queue; a local spool is a follow-up, because replaying it needs the Cloud to recognise a record it already holds. `@decided 2026-10-14`: spend reports are made durable across a stop, and this change takes the delivery-before-exit half. *(test: `gateway::cloudsink::the_exit_flush_delivers_the_queue_then_the_buffer_in_order`, `gateway::cloudsink::the_exit_flush_is_bounded_and_says_what_it_could_not_deliver`, `gateway::cloudsink::a_push_on_the_wire_at_exit_is_counted_when_it_never_lands`, `tests/it/spend_reports_survive_a_stop.rs`: `a_call_served_just_before_sigterm_reaches_the_cloud`, `a_stop_while_the_cloud_does_not_answer_says_what_was_not_delivered`. Scenarios: `features/a-served-call-reaches-the-cloud-when-the-gateway-stops.feature`.)*

113. **The teeth harness runs as CI shards, the shards together run every case exactly once, and their count is written once, in the workflow.**
    One job took 30 to 60 minutes, the slowest step in this repository. `TEETH_SHARD=i/N` runs the cases
    `scripts/teeth-shards.tsv` gives to shard `i` (by case name; a case the file does not name runs in the shard
    its position in the list gives it, so adding a case needs no edit there); `TEETH_LIST=1` prints the names
    through the same filter and runs none;
    a shard that runs no case says it measured nothing. `scripts/teeth-shards-cover-every-case.sh` reads N from
    `.github/workflows/ci.yml`, where the teeth job's matrix, its `TEETH_SHARD` divisor and its name each state
    it, and refuses when the three disagree or the matrix is not `1..N`. It then lists the full harness and each
    of the N shards, and requires that no name is listed twice, that no shard is empty, and that the shards
    together are the full list: nothing dropped, nothing run in two shards. The required check `security (cargo
    audit)` is an aggregate: it passes only when the `cargo audit` job and every shard pass. `@claude` 2026-10-14,
    the split and the aggregate, under delegated authority; open to reversal. `@decided 2026-10-26`, paraphrased:
    eight shards instead of four, for wall time. The four took 11.6 to 19.3 minutes each on main (`@measured` CI
    run 39356312313, 2026-10-20), and the cases alone added up to 54.7 minutes across the four (`@measured` from
    the per-case timestamps in the teeth logs of CI run 40259164936, 2026-10-26), 9.0 of them in five
    `stated-numbers` cases, because each runs the full suite. The same change makes CI cancel a pull request's
    older run when a newer push arrives (`concurrency` in `ci.yml`); a push to main is never cancelled.

    `@claude` 2026-10-28, three changes to the same wall time, nothing removed or skipped. (1) The harness takes
    every baseline of its shard once, on the clean tree, before the first mutation (it runs itself again with
    `TEETH_PHASE=baseline`); taken inside the case, a baseline came right after the previous case's restore, which
    gives every restored file a new modification time, so cargo built the crate for the baseline and again for
    the mutation. (2) `scripts/stated-numbers.sh` can be handed the output of a suite run
    (`STATED_NUMBERS_SUITE_OUTPUT`) and counts it the same way (every `test result:` line, summed); the harness
    shares one run among its `stated-numbers` cases and the CI test job hands in its own `cargo test --all`
    output. (3) The shards are cut by measured seconds instead of position: the harness prints `ok ... Ns` per
    case and `baseline ... Ns` per baseline, and `python3 scripts/teeth-rebalance.py LOG... > scripts/teeth-shards.tsv`
    deals the cases out longest first, keeping the `stated-numbers` cases together because the suite run is paid
    once per shard that has one. The cover gate also refuses a map entry for a case that no longer exists, a shard
    that does not exist, a case named twice and a map that is gone. `@measured` CI run 40760040303 (2026-10-28,
    pull request, before the map was cut from it): the cases and baselines added up to 2422 seconds across the
    eight shards, against 5430 in the four earlier runs (median per case, runs 40748837322, 40744615283,
    40739697227, 40275834312), and the slowest shard was 8.4 minutes against 14 to 18.

    Not covered: the wall time with eight shards is measured in CI, not here; the shards compile the same
    dependencies, each in its own runner; how many jobs run at once is bounded by the account's concurrency
    limit, which this repository cannot see, so two pull requests in flight may queue; a map cut from one run
    goes stale as cases are added (they still run once, by position, and `teeth-rebalance.py` re-cuts it); and
    a suite output handed to `stated-numbers.sh` is only as current as the run that wrote it, though a wrong count
    fails the comparison rather than passing it.
    *(gate: `scripts/teeth-shards-cover-every-case.sh`; teeth cases in `scripts/gates-have-teeth.sh`: the real
    harness partitions, a filter that drops every fifth case, a filter that runs a case in every shard up to its
    own, a harness that is gone, a matrix that skips a shard, a divisor left at four under a matrix of eight, the
    matrix gone from the workflow, a map entry for a case that does not exist, a shard that does not exist, a case
    named twice, a map that is gone, and one that must not fail: a case the map does not name; for the suite
    output, a count below the badge, an output with no result line, and an agreeing one)*

114. **A DLP finding the scanner lets through is one `dlp_shadow` on the bus per scanner, kinds and counts,
    never the text, and only when neither scanner refused the prompt.** agent-passport SPEC 6.2 registered
    `dlp_shadow` (`medium`) under `tokenfuse` on 2026-10-14 (agent-passport#76) and trailryx maps it
    (trailryx#101, `MAPPER_VERSION` 113), in the order estate-gates C8 then C4 asks for; the emitter here was the
    last step and was never made, so the scheduled estate gates run of 2026-10-15 failed C4
    (`registered-type-not-emitted`). `@decided 2026-10-14` (agent-passport#76): shadow DLP findings go on the bus.

    `EventType::DlpShadow` is appended after `retained_closed`, so no published position moves;
    `contracts/tokenfuse-constants.json` carries 23 types. `tokenfuse_core::agent_event::dlp_shadow_data` builds
    `data` in one place: `summary` (the string `dlp_block` carries), `counts` (an object of each finding's `kind`
    to how often, built from the kind alone, so no span can reach it), `mode` (`shadow` or `mask`) and `unit`
    (`null` when none resolved, as on `dlp_block`). In `proxy::handle_call` each scanner (the secret scan,
    `TOKENFUSE_DLP`, and the PII scan, `TOKENFUSE_DLP_PII`) that found something in `shadow` or `mask` queues one
    event in its own mode; the queue is written after both scans have run, so a secret finding the PII scan then
    refused (`block`, 403) is never reported as let through. Filed under the request's `event_agent_id` with its
    chain, as `dlp_block` is; a call naming no agent is skipped and counted (invariant 6).

    `@claude` 2026-10-15, choices under delegated authority, open to reversal: one event per scanner rather than
    one per call, because the two scanners have their own modes and `data.mode` holds one word; written at the
    scan rather than after the provider answered, as `taint_shadow` and `breaker_shadow` are written at their
    verdicts.

    Not covered: a call the scanners let through and a later gate refused (a budget, the firewall, the PDP) still
    carries its `dlp_shadow`, since the scanner did let it through; the MCP broker's own DLP and PII scans of tool
    calls and answers write no `dlp_shadow`; a PII `block` still writes no `dlp_block` event (only the secret
    scan's block does), which predates this.
    *(test: `tests/it/dlp_shadow_on_the_bus.rs`: `a_secret_found_in_shadow_is_one_dlp_shadow_on_the_bus`,
    `pii_masked_on_its_way_is_one_dlp_shadow_in_mask_mode` and
    `each_scanner_that_let_a_finding_through_is_its_own_event_in_its_own_mode`, red first in CI on the test-only
    commit (no `dlp_shadow` on the bus); `a_prompt_a_scanner_refused_writes_no_dlp_shadow` and
    `a_prompt_with_nothing_found_writes_no_dlp_shadow`, the controls, green on both sides;
    `core::agent_event::tests::dlp_shadow_is_on_the_wire_at_the_band_of_the_other_shadow_findings` and
    `dlp_shadow_data_counts_kinds_and_never_carries_a_span`, red by compile before the type existed; the
    written-out list in `constants::tests::every_event_type_reaches_the_artifact_with_its_own_severity`. Mutants
    as cases in `scripts/gates-have-teeth.sh`: the queue never written, a mask finding reported as shadow, the
    event written before the PII scan could refuse. Scenarios:
    `features/a-dlp-finding-let-through-is-on-the-bus.feature`, seven, each bound. Not a script gate)*

115. **A tool the policy names nowhere is not harmless after untrusted input.** Sources failed closed
    and capabilities failed open: the OUTPUT of a tool the source map does not name has been labelled
    `unclassified` since the firewall shipped, but a tool the capability map does not name requested
    nothing, so a run that had read a web page could call `http_request`, `fetch`, `slack_post` or any
    MCP tool outside the nine starter names, with what it had read in the arguments, and no rule had
    anything to deny. Silent: no rule fired and the operator saw an allowed call. Found by the
    agent-security review of 2026-10-17 (F-003), read in code at `6576a08`.

    `@decided 2026-10-17`: close the agent-security findings of that review, starting with defaults and
    small fixes, on the hybrid architecture (identity from vouchryx, key custody and record witness off
    the request path). For this one: an unmapped tool's capability is `unclassified`, the starter policy
    denies it after untrusted sources, a run with no untrusted label behaves exactly as before, and
    shadow records what enforce would do.

    `tokenfuse_core::taint::capabilities_for_tools` now takes the source map too: a tool in the
    capability map exercises that capability; a tool in NEITHER map exercises
    `UNCLASSIFIED_CAPABILITY` (`unclassified`), decided by `is_unclassified`, the one predicate the source
    labels and the invariant 96 log line already share, so a source mapped to an empty list is
    unclassified on both sides. The starter rule `no-exec-after-untrusted` lists `unclassified` in its
    `deny`. Both doors that judge an action read the same function: the model's tool calls
    (`proxy::judge_model_tool_calls`, buffered and streamed, invariant 104) and
    `/v1/fuse/check-tool-call` (so the MCP broker's level 3 too).

    `@claude` 2026-10-17, choices the decision left open: a tool the SOURCE map names (`web_search`,
    `fetch_url`, `recall`) is classified and requests nothing, because a search after a search is the
    commonest thing an agent does and refusing it is how a firewall gets switched off (invariant 28's
    lesson). `anti-exfiltration` is unchanged: `secrets` is a sensitivity label, not an untrusted
    source. No floor is added to an operator's policy file: a file names its own capabilities, and its
    rules do not deny `unclassified` unless it says so.

    **Where it says nothing.** A classified read tool can still carry data out in its arguments
    (`fetch_url` with a secret in the URL); closing that is a capability for reads, which is a policy
    decision per tool. An operator's policy file is judged by its own rules, so a file that names no
    rule denying `unclassified` keeps the old behaviour for unmapped tools. Tool names only, as
    invariant 26 already says: an MCP server's own name and argument globs are not read.
    *(test: `core::taint::tests` `a_tool_neither_map_names_exercises_the_unclassified_capability`,
    `a_tool_the_source_map_names_requests_nothing`,
    `a_source_mapped_to_no_labels_is_unclassified_as_an_action_too`,
    `a_mapped_capability_is_named_and_never_unclassified` and
    `a_rule_that_denies_unclassified_refuses_an_unmapped_tool_only_under_its_labels`, red by compile
    (the third argument did not exist); `firewall::memory_and_unclassified_tests::the_starter_policy_denies_an_unclassified_action_after_untrusted_input`;
    `toolcheck::tests::an_unmapped_tool_in_a_tainted_run_is_denied_at_the_check`, red first in CI on the
    test-only commit; `tests/it/unmapped_tool_after_untrusted.rs`, six, of which the enforce and shadow
    cases are the red ones and the clean-run, classified-source, secrets-only and firewall-off cases are
    the guards. Mutants as cases in `scripts/gates-have-teeth.sh`: `unclassified` dropped from the
    starter rule, and the unclassified arm of `capabilities_for_tools` never taken. Scenarios:
    `features/an-unmapped-tool-is-not-harmless-after-untrusted-input.feature`, six, each bound)*

116. **The attestation method the policy plane is told comes from the door that authenticated the
    call, never from the caller.** Both doors copied `x-fuse-attestation-method` into the question put
    to wardryx (`proxy.rs:1630` and the MCP broker's two `CallContext`s at `6576a08`), and wardryx's
    `deny_if_unattested` denies only an empty value or `none`, so any caller that wrote `spiffe-svid`
    in a header passed a policy meant to admit only attested agents, and the decision record said the
    agent was attested. This held with client keys and an identity map on, because neither binds
    attestation (F-005 of the same review).

    `@decided 2026-10-17` (the same decision as 115): derive the method from the door and ignore the
    header, with one log line.

    `crate::attestation` is the one place: `from_door(possession_proven)` answers `dpop-key` or
    `none`, the agent-passport SPEC 4.3 words, a closed enum. The LLM path passes whether a DPoP-bound
    delegation was verified on this request (`chain_proven`); the broker passes that or its own proof
    door's admission. `note_ignored_header` says once per process that the header is ignored and why.

    `@claude` 2026-10-17: a client key and an XAA bearer token are `none`. They authenticate a caller,
    but a bearer secret binds no workload, and SPEC 4.3 names no method for one. `none` is sent rather
    than left out, so a record says the enforcement point looked. A deployment whose policy uses
    `deny_if_unattested` and whose agents authenticate by client key alone will see those agents
    refused, which is what the rule says.

    **Where it says nothing.** mTLS and SPIFFE are not doors this gateway has, so `mtls-cert` and
    `spiffe-svid` are never sent. wardryx still trusts whatever its PEP sends; making the field accepted
    only from a principal whose role may assert it is wardryx's half of F-005 and is not here.
    *(gate: `scripts/attestation-is-derived.sh`: no Rust file under `crates/gateway/src` other than
    `attestation.rs` names the header, as the literal or as `attestation::CLIENT_HEADER`, outside a
    comment; `attestation.rs` gone or no longer naming it is "measured nothing". Teeth: a planted read
    in the broker and one through the constant in the proxy must fail, a comment naming the header must
    pass, the module deleted must say measured nothing. test: `tests/it/wardryx.rs`
    `a_client_attestation_header_never_reaches_the_pdp`, `a_call_with_no_proof_is_sent_as_none_not_left_out`
    and `a_proven_delegation_is_attested_as_dpop_key_whatever_the_header_says`; `tests/it/mcp_broker.rs`
    `the_broker_never_tells_the_pdp_an_attestation_the_caller_wrote` and
    `a_call_admitted_by_a_proof_of_possession_is_attested_as_dpop_key`; `attestation::tests`
    `the_door_decides_the_word` and `the_header_is_named_once_however_often_it_arrives`. Mutants as teeth
    cases: the header read again on the LLM path, the broker's proof door not counted. Scenarios:
    `features/the-attestation-the-pdp-is-told-comes-from-the-door.feature`, five, each bound)*

117. **An enforcing policy hook fails closed unless an operator chose open.** `TOKENFUSE_WARDRYX_FAILMODE`
    unset was `open` in every mode. Measured on the bare binary on 2026-10-17: a call the policy denied
    while wardryx was up was allowed four seconds after wardryx stopped, answered `x-fuse-wardryx:
    allow`, with nothing on the answer to say the PDP was not asked. With a 50 ms deadline a busy PDP is
    enough (F-006 of the same review).

    `@decided 2026-10-17` (the same decision as 115): when the mode is `enforce` and the failmode is
    unset, it is `closed`; an explicit `open` still works and is logged at startup.

    `defaults::wardryx_failmode_from(mode, value)` decides it: a word is honoured as written, blank is
    unset (invariant 98's rule), and unset is `closed` under `enforce`, `open` otherwise. Both processes
    build their hook through `Wardryx::from_vars`, which warns once when `enforce` meets an explicit
    `open`; `serve` logs `failmode=` beside the mode at startup. `@claude`: shadow and off keep `open`,
    because shadow blocks nothing whatever the failmode says.

    **Upgrade effect.** A deployment that runs `enforce` and never set the failmode now refuses, during
    an outage of wardryx, the calls the hook would judge. stack-single and stack-k8s already set
    `closed`; stack-up set nothing and so changes. `open` is one variable away.
    *(test: `wardryx::tests` `enforce_with_no_failmode_fails_closed` and
    `enforce_with_a_blank_failmode_fails_closed_too`, red first in CI on the test-only commit,
    `an_explicit_open_still_opens_under_enforce` and `shadow_with_no_failmode_is_unchanged` the guards;
    `defaults::tests::wardryx_failmode_refuses_a_mistyped_word` now asserts both modes and
    `the_failmode_nobody_set_is_closed_only_under_enforce`; the real binary in
    `tests/it/policy_hook_fails_closed_by_default.rs`: `an_enforcing_gateway_with_no_failmode_refuses_while_its_pdp_is_down`
    and `an_explicit_open_still_opens_and_is_said_at_startup`. Mutant as a teeth case: the unset arm
    sent back to `open`. Scenarios: `features/an-enforcing-policy-hook-fails-closed-by-default.feature`,
    four, each bound)*

118. **With client keys configured, the tool-call check needs a key and answers a caller only about its
    own runs.** `/v1/fuse/check-tool-call` sat outside every gate by construction (`lib.rs`: the admin
    gate applies "never to `/healthz`, `/v1/messages`, or `/v1/fuse/*`"). Measured on 2026-10-17 against
    a deployed configuration with client keys on: a caller with no credential asked about a run another
    caller had opened and was told its labels, `suspected_injection` and `web`, which say what the run
    read (F-024 of the same review).

    `@decided 2026-10-17` (the same decision as 115): the route requires a client key whenever client
    keys are configured and answers only for runs that belong to the caller's identity; without client
    keys it keeps today's behaviour, documented.

    The route resolves the key with the metered doors' own `proxy::resolve_client_key`, refuses with
    their `401`, and puts the refusal on the bus as invariant 105 does. A run belongs to the client key
    whose metered call first named it (`TaintStore::note_owner`, first write wins, nothing recorded
    while keys are off). `@claude` 2026-10-17: a check about a run another key owns is answered HTTP 200
    `deny` with no labels and no rule, so an executor that reads only the decision fails closed and
    learns nothing. This narrows invariant 26's "always HTTP 200" to every question it answers.

    The MCP broker's level 3 asks this route, so two changes there are part of the same rule. It passes
    the caller's own `x-fuse-key` (never a key of its own, which would make it an oracle for every run),
    and an answer outside 2xx is no answer: it used to read a `401 {"error":...}` as "not deny" and
    forward the call with nothing recorded; it is now a `dependency_failed` naming the status, decided by
    `TOKENFUSE_MCP_TAINT_FAILMODE` like an unreachable gateway.

    **Where it says nothing.** The metered doors still let key B name a run key A opened, and a call
    refused there for taint says the run's labels in its `403`; binding a run to its key at the metered
    door is a separate decision. A child run declaring another key's run as its parent inherits that
    parent's labels, here and at the metered door. (Since 2026-10-18 both are closed by invariant 120,
    which also journals the owner map; this paragraph is kept as what was true when 118 was written.) A first key that names a run id before its real
    owner does takes it, which costs the owner its checks, not its labels; run ids are the caller's own
    and usually random. The owner map is in memory, like the rest of the taint store, and gone on
    restart. An XAA caller of the broker presents no client key, so with gateway keys on its checks are
    unanswered and fall to the taint failmode.
    *(test: `toolcheck::tests` `with_client_keys_a_check_without_a_key_is_refused` and
    `with_client_keys_a_check_with_an_unknown_key_is_refused`, red first in CI on the test-only commit,
    `without_client_keys_a_check_is_answered_as_before` the guard;
    `tests/it/check_tool_call_answers_its_callers_runs.rs`: `a_check_about_another_keys_run_says_nothing_about_it`,
    `with_client_keys_a_check_with_no_key_is_refused_before_anything_is_read`,
    `the_owner_of_a_run_is_answered_as_before`, `without_client_keys_the_check_is_unchanged`;
    `tests/it/mcp_broker.rs`: `a_check_the_gateway_refuses_to_answer_is_not_read_as_permission` and
    `the_broker_asks_the_gateway_with_the_callers_client_key`. Mutants as teeth cases: the key check
    skipped, the ownership check skipped, the broker reading a refusal as an answer. Scenarios:
    `features/a-tool-check-answers-only-its-callers-runs.feature`, seven, each bound)*

119. **A gateway that authenticates nobody and listens beyond loopback says so.** The shipped image
    binds `0.0.0.0:4100`, and with `TOKENFUSE_CLIENT_KEYS` unset anyone who can reach the port spends
    through the gateway's provider credential and names any run and agent; nothing at startup said so
    (F-010 of the same review, the part decided for this wave).

    `@decided 2026-10-17` (the same decision as 115): when client authentication is off and the bind
    address is not loopback, print a loud warning at startup and expose the fact in the health detail.

    `clientkeys::open_bind_warning(addr, enabled)` is the one sentence, loopback asked of the standard
    library as invariants 20 and 41 ask it; `serve` prints it to stderr between two marker lines and to
    the log. `GET /healthz?detail=1` answers `status`, `client_auth`, `bind` (`loopback` or
    `not_loopback`) and `warnings`, the same sentence. `@claude`: plain `GET /healthz` still answers
    `ok`, byte for byte, because every launcher probes it; and it is a warning, not a refusal, because a
    deployment that relies on network placement is legitimate and refusing would break it at boot.

    **Where it says nothing.** The rest of F-010 (one governed default profile with a named observe
    profile) is not built here. A bind address that is loopback inside a container published on every
    host interface is read as loopback, because this process cannot see the publish.
    *(test: `clientkeys::tests` `an_open_bind_with_no_keys_is_warned_about_and_names_the_fix` and
    `loopback_or_keys_is_not_warned_about`; `proxy::tests` `the_health_detail_reads_the_bind_and_the_keys_it_was_given`
    and `the_plain_health_answer_is_ok_whatever_the_query`; the real binary in
    `tests/it/open_bind_without_client_keys.rs`: `an_open_bind_with_no_client_keys_is_said_at_startup` and
    `the_health_detail_says_the_gateway_is_open_to_the_network`, red first, and three guards. Mutant as a
    teeth case: the warning never printed. Scenarios:
    `features/an-open-bind-without-client-keys-says-so.feature`, five, each bound)*

120. **A run belongs to the principal that opened it: another principal cannot spend in it, read
    it, or roll up into it, and the owner survives a restart.** Invariant 118 answered the
    tool-call check only for the caller's own runs and left the metered doors as they were: the
    owner was recorded (first write wins) and checked by nothing, so key B could name a run key A
    had opened, reserve against its budget, and read its labels in the taint `403`
    (`tainted context [web]`); a run of B's declaring A's run in `x-fuse-parent-run-id` rolled B's
    spend into A's budget and inherited A's labels; and the owner map lived in memory, so after a
    restart the first caller to name a run owned it (the wave-0 residual of the agent-security
    review of 2026-10-17, read in code at `5a0ca90`).

    `@decided 2026-10-17` (the same decision as 115), as designed for the wave: a run belongs to the
    principal that opened it; a call naming a run opened under another principal is refused `403`
    without revealing that run's labels; a parent run must be the caller's own or delegated to it;
    owners survive a restart through a journal replayed at startup; without client keys behaviour
    is unchanged and documented.

    `crate::runowners` is the one place. A principal is the credential the door verified, never a
    header: `key:<key_id>` for a static client key, `tok:<subject>` for an agent token (named here so
    a key and a token sharing a name are two principals; since invariant 123 the agent-token door
    produces one).
    With client keys off the principal is empty, nothing is recorded and nothing is refused.
    `proxy::handle_call` claims the run (`RunOwners::claim`, first claim wins) before it reads or
    writes anything of it: the budget, the tool blocks, the seed gate, the taint, the ledger. A
    run another principal owns is answered by `identity_block` with reason `run_owned_elsewhere`
    (`403`, `type: identity_mismatch`, no label, no budget figure). A declared parent is then
    judged (`foreign_parent_refusal`) before the parent can be opened on first sight and before
    the ledger adopts it, and the parent the ledger already holds is judged after `open_run` when
    the header is omitted (it was accepted while it had no owner and another principal has opened
    it since), before anything is reserved: a parent another principal owns is refused with reason
    `parent_owned_elsewhere`, unless the identity map lists the caller's key under the parent
    owner's `may_parent`. A parent with no owner is accepted: no keyed call has named it, so it
    carries no labels, and its budget is the operator's (a Cloud budget opened on first sight).
    `/v1/fuse/check-tool-call` compares the same principals, so the two doors cannot disagree about
    whose run it is.

    Each refusal writes one `identity_mismatch` on the bus, under the caller's `x-fuse-agent-id`
    (or `refusedkeys::UNIDENTIFIED_CALLER`), whose `data` names `key_id`, `principal`, `reason`, the
    contested `run_id`, its `owner`, and `parent_run_id` for a parent; a contested run is not the
    envelope's run, a refused parent is filed under the caller's own run. One warn line, and the
    key's identity-mismatch count on `GET /v1/keys`.

    With `TOKENFUSE_DATA_DIR` set and client keys on, each first claim appends one NDJSON line to
    `<dir>/run-owners.ndjson` (`{v, run_id, owner, at_millis}`) and `sync_data`s it before the call
    goes on, outside the map's lock. `serve` replays the file before the listener binds: the first
    record per run wins, a line over 16 MiB is skipped unread (the retained journal's bounded
    reader, `retainedjournal::next_line`), a line that does not parse or names no principal is
    skipped and counted, a torn final line is terminated on open so it never fuses with the next
    record, and the file is rewritten with one line per run (temp file, sync, rename, directory
    sync). A journal that exists and cannot be opened or read exits 2 before the listener binds,
    naming the path and the operating system's error (`runowners::startup_refusal`). A journal that
    cannot be created, and a write that fails, are one error line, and the claim holds for this
    process. Without a data dir the gateway logs that ownership is process-local; without client
    keys it logs that ownership is off and does not touch the journal.

    `@claude` 2026-10-18, choices the decision left open, open to reversal. `may_parent` sits on the
    PARENT owner's key, because the parent's budget and labels are what is at stake; one way only;
    literal key ids, a blank entry or a `*` refuses to load. The ownership refusal does not depend
    on `TOKENFUSE_MODE`, `TOKENFUSE_FIREWALL` or `TOKENFUSE_IDENTITY_STRICT`: it is not a money, a
    taint or a binding decision, and a shadow week that let another key into a run would let it in.
    No trace row is written for either refusal: a row under a run another principal owns would
    count a refusal on that run's record (invariant 86), so a caller could make somebody else's run
    read as refused. The run is claimed before the parent is judged, so a call refused for its
    parent has still claimed its own new run id, which was the caller's to take.

    **Upgrade effect.** A deployment with client keys where two keys share a run id, or a worker key
    names a coordinator key's run as its parent, now gets `403`s. Each key keeps its own run ids, or
    the coordinator's key lists the worker's under `may_parent`.

    **The delegated arm for agent tokens.** A parent owned by an agent token's principal
    (`tok:<agent>`) may be rolled up into by a call that an agent token admitted when the person's
    delegation beside that token (invariant 147) PROVES a chain that ends at the child's own agent and
    names the parent's agent, an `agent://` entry compared byte for byte, anywhere before it
    (`proxy::DelegatedBy::names_as_delegator`, read at both parent checks). The chain is issuer-signed
    and acyclic (invariant 35), so an ancestor entry is an agent through which the authority passed. A
    claimed chain, a static key, a parent a key owns and a near match of the owner's agent are refused
    as before. Who the call acts for is now resolved right after the claim and before the parent is
    judged (the block that reads `x-fuse-agent-id`, the declared chain and `chainproof::resolve_at_door`
    moved up unchanged): it reads headers and the door's verdict and touches neither the run nor its
    parent, so a refusal for the agent id, the chain cap or a bad delegation now answers before
    `parent_owned_elsewhere`, `seed_pending` and the budget errors, and leaves the ledger untouched. A
    delegation proof is spent even when the call is then refused for its parent. One info line per run
    and parent records a delegated roll-up; no bus event, because no registered type describes it.
    `@claude 2026-11-23`, under delegated authority, open to reversal: any ancestor rather than only the
    immediate delegator, and no identity-map list for agents (`may_parent` stays keyed by client key).
    Every run above the parent is judged by the same rule at each call (`proxy::foreign_ancestor_refusal`,
    over the lineage the taint store records whatever the firewall's mode, to the ledger's own depth of 64; a lineage cut off at
    that depth is refused, never read as clean), so a run a delegation once
    let roll up does not become a standing pass: a grandchild opened under it without the delegation is
    refused. Because the chain is resolved before the seed gate, a delegation proof is spent even when
    the call is then answered `503 seed_pending`; a client that retries must sign a fresh proof.
    *(test: `tests/it/delegated_parent_by_chain.rs`, ten: three that roll up, red against the unfixed
    tree, a grandchild and a held parent without the delegation, and five guards. Scenarios: `features/a-delegated-run-rolls-up-by-a-proven-chain.feature`.)*

    **Where it says nothing.** Delegation is authority, not consent to a particular budget: any agent
    a chain passes through can spend from that agent's runs whose ids it learns, for the life of the
    delegation token. The tool-call check's ownership comparison (invariant 118) does not read the
    arm. A first claim and a second call of the same new run by its owner can race,
    and the second may be admitted before the first's line is synced, so a crash in that window
    loses the owner. The owner map and the journal are bounded by nothing but the run ids
    authenticated callers send, as the ledger is. A first key that names a run id before its real
    owner does takes it (run ids are the caller's own and usually random): it costs the owner the
    run, not its labels. Two gateways sharing one data dir each replay the other's owners and their
    first-wins orders can differ. Cloud budgets, kills, closures and the console act by run id as
    operators and are unchanged. An XAA caller of the MCP broker presents no client key, as
    invariant 118 says.
    *(gate: `scripts/run-owner-is-checked-first.sh`: in `proxy::handle_call`, with comments masked,
    `run_owners.claim(` comes before every call that touches the run (`.note_blocks(`,
    `.pending_reason(`, `.open_run(`, `.snapshot(`, `accumulate_taint(`, `note_taint_parent(`,
    `inherited_taint(`, `cloud_budget(`) and `foreign_parent_refusal(` before the first
    `.open_run(`; in `toolcheck::answer` the owner is read before the taint; either function gone is
    "measured nothing". Teeth: tool blocks recorded before the claim, the claim removed, the parent
    judged only after it is opened, the check reading the taint first (each must fail), a comment
    naming `open_run` above the claim (must pass), `handle_call` renamed (measured nothing).
    test: `tests/it/run_belongs_to_its_principal.rs`, ten, and `tests/it/run_owners_survive_restart.rs`,
    four over the real binary (a SIGKILL restart, an unreadable journal, the two startup lines);
    `runowners::tests`, eight, among them `a_truncated_journal_replays_every_whole_line_and_never_a_torn_one`
    (every byte of a five-record journal as the cut, then an append) and a 200-seed hostile sweep;
    `identitymap::tests`, three. Red first in CI on the test-only commit a6a1f3d (PR #450): the ten
    lib tests failed on their assertions; the integration tests were not reached, because cargo
    stopped at the lib binary. Mutants as teeth cases: another principal's run answered
    (`Claim::Elsewhere` never returned), a foreign parent adopted, the journal not replayed, the
    held parent unchecked. Scenarios: `features/a-run-belongs-to-the-principal-that-opened-it.feature`,
    fifteen, each bound)*

121. **A read of another system's data carries nothing the run's private data can be hidden in.**
   The agent-security review of 2026-10-17 (F-001, design 4.2) found that a read tool (`fetch_url`,
   `browse`, `web_search`) was a source and nothing else: nothing judged what its request carried, so
   a run that had read a secret or a private file could put that data in a URL and fetch it.
   `@decided 2026-10-17`, paraphrased: a read is also a network read; a run that read a secret cannot
   fetch; after private data a read is judged on what its arguments carry; an operator's enforce-mode
   policy gets the floor that refuses an unmapped tool after untrusted input; remember is a write.

   What the starter policy now does. `fetch_url`, `browse` and `web_search` exercise `network_read` and
   are sources labelled `web`. `http_get` and `fetch` are named in neither map, so they are unclassified,
   and the starter rule refuses them after untrusted input like any unmapped tool (invariant 115). Naming
   them as network reads would have let them run after web input, which the starter rule does not deny.
   This departs from the design's list of five (WAVE1-DESIGN 4.2 point 1). `remember` exercises `write`.
   `anti-exfiltration`
   denies `network_read` as well as `network_egress` after `secrets`, and is the same rule in the floor
   and in the starter policy. A rule `read-tool-carries-data` denies `network_read` after `file`, `email`
   or `memory`, and `evaluate` never refuses it on its labels alone: `read_argument_verdict` judges the
   arguments of the call. The findings are the DLP secret kinds at any depth of the arguments, the PII
   kinds when `TOKENFUSE_DLP_PII` is `block`, and three shape caps. `@claude`, chosen as the least a
   legitimate read needs, open to reversal: URL path and query at most 512 bytes inclusive; no run of 64
   characters from the base64 alphabet (hex included, `=` excluded); at most 8 query parameters. A finding
   names the kind and never the text.

   The floor. An enforce-mode file that denies no `unclassified` capability gets
   `no-unmapped-action-after-untrusted`, which denies `unclassified` after the untrusted labels, and is
   inserted before the injection and memory floors. `@claude`: this supersedes the sentence of invariant
   115 that adds no floor to an operator's policy file; the rest of 115 stands. Shadow adds nothing and
   judges as enforce would.

   Where it is wired. Every door judges a call's arguments with one function, on that call's own
   capability: a read is judged on its own arguments, never on another call's in the same answer
   (`taint::tool_calls_in` pairs each name with its arguments; `taint::read_call_verdict`). The buffered
   LLM path reads them from the answer. The streamed hold joins each call's argument fragments
   (Anthropic `input_json_delta` per block index, OpenAI `function.arguments` per call index) and holds
   the call to the end of the stream (`streamgate::Fragments`, `Held::calls`), so a streamed read is
   judged as a buffered one is. A closing `message` never replaces what the deltas built: every
   distinct name a call was given is judged with every distinct argument text it carried (the deltas',
   each message's, and the messages' joined), because a client may assemble any of them, and a call
   that carries arguments and was never named is judged under the empty name, which after untrusted
   input is refused as unclassified. A fragment whose index no `tool_use` block opened is joined onto the
   most recent block rather than dropped. Arguments sent as their JSON text, once or twice encoded, are
   read as the object they hold, so the URL caps see the URL. A 2xx answer the gateway cannot parse is
   judged as a call nobody named carrying arguments nobody read, so after untrusted input it is refused
   rather than read as an answer with no calls. The check route judges arguments sent beside `tool` and
   `tools` against every tool it names. `/v1/fuse/check-tool-call` takes optional `arguments` (or
   `arguments_truncated: true`) for its `tool` and answers `arguments_judged`; the MCP broker sends a
   `tools/call`'s `params.arguments` there, after its DLP and PII steps and before secret injection,
   whole or flagged as left out.

   `@claude 2026-11-23`, choices under delegated authority, open to reversal: arguments are judged up
   to `TOOL_ARGUMENTS_CAP_BYTES`, 64 KiB inclusive, on every door; longer arguments are the finding
   `arguments_over_cap` and are never judged on a prefix (the hold drops the fragments past the cap, so
   what it keeps per call is bounded); argument text that does not parse as JSON is scanned as text and
   is also the finding `arguments_unreadable`, because a client with a lenient parser may run what this
   gateway could not read. Both findings refuse only where the read rule applies, a network read after
   private data. The 12 KiB bound sent to the policy plane (invariant 100) is a separate constant.

   Tests: `core::taint::tests`, the argument judgement, a seeded sweep of 200 URL shapes against the caps
   written out again independently, the rule that labels alone never refuse the read rule, and the cap,
   unreadable and pairing tests; `gateway::firewall::read_tools_carry_no_data_tests`, the starter map,
   the floors and the operator file; `gateway::streamgate::tests`, fragments joined at any chunking on
   both wires, interleaved calls and the cap; `tests/it/streamed_tool_calls_are_judged.rs` and
   `tests/it/mcp_broker.rs` through the real router and broker; `features/read-tools-carry-no-data.feature`
   and `features/streamed-tool-arguments-are-judged.feature`, each scenario bound. Not a script gate: held
   by `cargo test`.

   Scope. The rule reads tool names and arguments; an operator file that replaces the starter policy
   without the read rule gets the anti-exfiltration and unmapped floors and no argument judgement; PII
   findings refuse only under `TOKENFUSE_DLP_PII=block`; a read whose labels are `web` only is judged by
   no rule of this invariant; an unmapped tool such as `fetch` after `secrets` alone is refused by no
   rule, because anti-exfiltration names no unclassified capability; the hold's total held bytes are
   bounded by the provider's output, as invariant 104 says.

122. **The gateway holds the provider key, and a caller's own provider credential never leaves the process.**
   Finding F-002 of the agent-security review of 2026-10-17. Until this invariant the gateway forwarded the
   caller's `authorization` and `x-api-key` upstream unchanged and held no provider key of its own, so an agent
   that held the key could call the provider directly, and nothing metered that call.

   `@decided 2026-10-17`, paraphrased: the gateway holds the provider key of each door in a file and sends it
   upstream itself; a caller's provider credential is never forwarded, and is refused unless it is a gateway
   credential, so a stock SDK given its gateway key works unchanged; an unbrokered gateway says so at startup
   and on its health detail.

   What the code does. `TOKENFUSE_UPSTREAM_KEY_FILE` names the file, read once at startup. It must be a
   non-empty HTTP header value of at most 4096 bytes, a trailing line break counted; any other file refuses to
   start with exit 2, naming the variable and never the key. `TOKENFUSE_UPSTREAM_AUTH` names the header, `x-api-key`
   or `bearer` (the closed word set of invariant 98); unset, the Anthropic door sends `x-api-key` and the OpenAI
   door sends `Authorization: Bearer`. An auth word without a key file, or a key file without `TOKENFUSE_UPSTREAM`,
   refuses to start. When the key is held, `HttpProvider::send` takes `authorization` and `x-api-key` out of the
   forwarded set and sends the gateway's own key instead; an unbrokered gateway forwards exactly as before. A
   caller's `x-api-key` or `Authorization` that is not a gateway credential is refused with `401
   provider_credential_refused` before anything is reserved or forwarded. The bus carries one `identity_mismatch`
   with `data.reason` `caller_sent_a_provider_key` and `data.header` naming the header, never the credential,
   rate-limited per source as invariant 105 is. A gateway credential in `x-api-key` or `Authorization: Bearer` is
   accepted when the call sends no `x-fuse-key`. Startup logs that the key is held, naming the header and the
   variable; without a key file it prints `UNBROKERED_WARNING`, which `GET /healthz?detail=1` also carries.
   `Authorization` in the DPoP scheme is a delegation credential and is not judged here (invariant 69).

   Upgrade effect. An unbrokered deployment is unchanged. A deployment that sets the key file refuses a caller's
   own provider key: such a caller sends its gateway key instead.

   Where it says nothing. With the key held and no client keys configured, no gateway credential exists, so any
   provider credential a caller sends is refused, and a stock SDK must run with client keys on to work. The key is
   read once, so a rotation needs a restart. The key lives
   in the file, whose mode is the operator's to set. The unbrokered default remains, and launchers are expected to
   broker. The MCP broker's own upstream forward never carried the caller's credential (invariant 69), unchanged.
   *(gate: `scripts/upstream-key-is-never-forwarded.sh`, six teeth cases in `scripts/gates-have-teeth.sh`:
   the skip made unconditional, the skip removed, the gateway's own key not sent, the credential list shortened,
   a comment that must pass, and the file gone, which must read as measured nothing; plus the two product mutants
   that bring the bypass back, the refusal disabled and the stock SDK's key header ignored, each caught by a test
   named in the teeth cases. test: `tests/it/the_gateway_holds_the_provider_key.rs`, fifteen, each bound by
   `features/the-gateway-holds-the-provider-key.feature`, six scenarios.)*

123. **An agent's own token is a door credential at every door, and the agent, its unit and its run
    principal come from the token, never from a header.** The agent-security review of 2026-10-17
    (F-001, F-005) found an agent's identity was the `x-fuse-agent-id` header at every door on every
    launcher; the strongest credential was a static key one namespace shared, so no credential could
    stop one agent. vouchryx now mints each enrolled agent a five-minute `at+jwt` access token bound
    to a key (vouchryx#48).

    `@decided 2026-10-18`, paraphrased: every agent gets its own short-lived credential from vouchryx,
    verified offline at every door; the agent and its unit come from that credential and never from a
    header; static client keys keep working beside it until a later release dates their end, and the
    launchers accept both.

    `TOKENFUSE_AGENT_TOKENS` is `off` (the binary's default, nothing changes), `accept` (a token is a
    door credential and every static key keeps working) or `require` (every static key is refused,
    `401 agent_token_required` with `WWW-Authenticate: DPoP`). `crate::agenttoken` is the one place.
    On, a process refuses to start (exit 2, naming what is missing) without the delegation door's
    issuer, JWKS and origin, a non-empty `TOKENFUSE_DELEGATION_AUDIENCE`, and a revocation list that
    fails closed; a word it cannot read exits 2 too (invariant 98's rule). Both processes read it
    through `agenttoken::from_env`, which `scripts/both-processes-configure-the-same-doors.sh`
    discovers.

    `tokenfuse_delegation::verify_agent_token` checks, cheapest first: header `typ` exactly `at+jwt`
    (and `verify_delegation` now refuses `at+jwt`, so neither token is read as the other); the key
    the `kid` names, the algorithm from its type (invariant 29), the signature; `iss` exact; `aud`
    required and exact; `exp` with 30 s of leeway and `iat` no more than 30 s ahead
    (`AGENT_TOKEN_LEEWAY_SECS`); `sub` an `agent://` URI equal to `client_id`; a `jti`; no `act`; a
    `cnf.jkt`; then the proof: signed by that key, for `POST` at the configured origin plus the
    route's own path, inside its window, and naming this token in `ath` (RFC 9449 4.2, the base64url
    SHA-256 of the token, `tokenfuse_dpop::access_token_hash`); then the revocation hook for the
    token's `jti` and its agent. The door then requires an agent id the record accepts and a proof
    `jti` never seen in its window (`AgentTokens`, a two-generation `ReplayCache`, 16 384 per
    generation, refusing when full). A token beside an `x-fuse-key` is refused. Every refusal is one
    cause-free `401 agent_token_refused`; the log names the cause.

    At the LLM and OpenAI doors (`proxy::resolve_caller`) a token's call is filed under
    `tok:<agent>` as its `key_id` and its run principal (invariant 120), its agent is the token's,
    and its unit is the token's. A non-empty `x-fuse-agent-id` naming another agent is `403`
    `agent_id_contradicts_token`, and an identity map that binds the agent to units not including
    the token's (`IdentityMap::units_naming`) is `403` `unit_contradicts_map`, in every strict mode.
    The token is never also read as a delegation chain, and attests `dpop-key` (invariant 116).
    With the door on, runs are owned and journaled with client keys off. With the door on, the chain
    door holds every delegation proof to one use, and a proof that names a token must name the one
    it came with.

    At the MCP broker the token is judged first and alone, before XAA and the classic doors; a
    header naming another agent is `403`. Under `require` the static key door and the open door are
    refused, and a client's proof of possession (invariant 30) and XAA stay. The tool-call check
    (invariant 118) takes a token proved for its own route; the broker relays a token there beside
    its own gateway key (`TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE`, key id `broker`), and the check
    verifies it again without the proof the broker already checked
    (`verify_relayed_agent_token`). Any other key beside a token is refused there too.

    `@claude` 2026-10-18, choices the decision left open, open to reversal: the switch's name and
    words; one cause-free 401 type for every refusal; the 30 s leeway; the relay pair, fixed to key
    id `broker`; `require` keeping the broker's CIMD door; an empty audience refused rather than read
    as "any", as the XAA door already does.

    **Where it says nothing.** A delegation token is not a door credential: it still needs a client
    key, so under `require` a delegation alone is refused (invariant 147 carries one beside an agent
    token, in a header of its own). A delegation proof's `ath` is checked only
    when the proof carries one, because the Go clients do not send it yet. The replay cache is per
    process. The JWKS is read at startup, so a vouchryx key rotation needs a restart of each door. A
    compromised broker can, for the life of a token it was shown (five minutes), ask the check about
    that token's runs. The OpenAI door's provider key cannot ride `Authorization` beside a token, so
    a token caller there needs the gateway to hold the provider key (invariant 122). stdio carries
    no token. The open-bind warning (invariant 119) and the health detail do not count the token
    door. The unit a delegation exchange copied from an agent token is not read. The revocation
    latency (about one 12 s poll) is designed, not measured here.
    *(test: `delegation::tests`, twelve, among them
    `a_delegation_token_is_never_an_agent_token_and_the_reverse`,
    `a_proof_that_does_not_name_this_token_is_refused`,
    `an_agent_token_expires_at_its_leeway_and_not_before` and a 200-seed hostile sweep;
    `dpop::tests::the_access_token_hash_is_rfc_9449s_own_example`;
    `agenttoken::tests`, four; `chainproof::tests::with_agent_tokens_on_a_delegation_proof_is_single_use_and_names_its_token`;
    `mcpbroker::tests::the_brokers_own_gateway_key_is_read_from_a_file_and_never_named`;
    `tests/it/agent_token_is_the_door_credential.rs`, sixteen, `tests/it/mcp_agent_token.rs`, six,
    `tests/it/agent_tokens_startup.rs`, four over the real binary. Red first in CI on the test-only
    commits 40254d1 and 4c2c2f8 (PR #453). Mutants as teeth cases: `typ` unchecked, `ath` skipped,
    the replay cache bypassed, the revocation hook not passed, the header's agent not compared,
    `require` not enforced, an empty audience accepted, the door read in one process only.
    Scenarios: `features/an-agent-token-is-the-door-credential.feature`, eighteen, each bound)*

124. **The policy plane is told how the door knew the agent, from the door and never from a
    header.** wardryx gained `identity_source` (`agent-token`, `client-key`, `none`) and a rule,
    `require_identity_source`, that denies a request whose source is not listed (wardryx#110).

    `@decided 2026-10-18`, paraphrased: wardryx keeps trusting its enforcement point and is told how
    the enforcement point knew the agent, so a policy can require a verified agent.

    `DecideContext::identity_source` carries it, and `decide` sends it as `identity_source`. The LLM
    door sends `Caller::identity_source`: `agent-token` for a call an agent token admitted,
    `client-key` for a static key, `none` with client authentication off. The broker sends
    `agent-token` from the token door, `client-key` from the static key, CIMD and XAA doors, `none`
    from the open door. `agenttoken::identity_source` is the one mapping. No header sets it.

    `@claude` 2026-10-18: `client-key` names every credential vouchryx did not mint to the agent,
    XAA included, because wardryx's vocabulary has three words. It is part of the decision cache
    key as of 2026-10-19 (see invariant 140), so a verdict on one source is never served to another. An older wardryx ignores the member (its decide
    body is decoded leniently), so the two ship in either order.

    **Where it says nothing.** wardryx still trusts its PEP (its invariant 13); a PEP that lies is
    WAVE1-DESIGN's D3(b), not built.
    *(test: `tests/it/agent_token_is_the_door_credential.rs::the_policy_plane_is_told_how_the_door_knew_the_agent`,
    `tests/it/mcp_agent_token.rs::the_broker_admits_an_agent_token_and_tells_the_pdp_who_and_how`,
    `agenttoken::tests::the_identity_source_is_the_door_that_admitted_the_call`. Mutant as a teeth
    case: the token's call told `client-key`. Scenario: the policy-plane scenario of
    `features/an-agent-token-is-the-door-credential.feature`)*

125. **An SDK's agent helper answers each nonce challenge once, and its key and token never reach a log or an error.**
    `@decided 2026-10-18`, paraphrased: the agent token helper in the Python and JS SDKs (wave 1 T5) answers a DPoP
    nonce challenge, from a door or from vouchryx's token endpoint, with one retry that carries the newest nonce that
    server sent; a second challenge is returned to the caller and not retried; the enrolment key, the workload token and
    the agent token appear in no log line and no error message.
    `@claude` 2026-10-18, the choices the decision left open, open to reversal: the refresh at 80 percent of the
    lifetime, a 128-bit `jti`, the form encoding of the enrolment key before the Basic encoding, and the bound of two
    requests on the token endpoint.
    *(test: `sdk/python/tests/test_agent.py` `test_a_nonce_challenge_is_retried_once_with_the_nonce`,
    `test_the_newest_nonce_is_used_next`, `test_a_second_challenge_is_not_retried`,
    `test_a_token_request_nonce_challenge_is_retried_once` and `test_the_token_and_the_key_never_reach_a_log_or_an_error`,
    and the same names in `sdk/js/test.js`, which run against the stub vouchryx and the stub door of those files.
    Scenarios: `features/the-sdk-holds-an-agent-token.feature`. Not a script gate.)*

126. **The broker publishes the protected resource document whenever the agent door is on, and a
    refused agent token is challenged from configuration.** The MCP authorization specification
    (revision 2026-07-28) requires an MCP server to publish RFC 9728 protected resource metadata.
    The broker published it only for XAA (invariant 62), so an agent meeting the broker with its
    own token (invariant 123) found no document, and a refusal named none. `@decided 2026-10-18`,
    paraphrased: the document is published whenever the agent-token door is on, and a refused
    agent token is challenged with the DPoP scheme naming it.

    **What is published.** `crate::resourcemeta::document` builds one document for whichever doors
    are on. The agent door alone gives `resource` (`TOKENFUSE_DELEGATION_AUDIENCE`),
    `authorization_servers` (the delegation issuer), `dpop_signing_alg_values_supported` (`ES256`)
    and `dpop_bound_access_tokens_required` (true under `require`, false under `accept`). XAA alone
    gives XAA's body unchanged. Both give XAA's body with the agent fields added.
    `mcpbroker::app` registers the bare well-known route, and for a resource with a path its
    suffixed twin, once. With both doors off nothing is registered, so the paths answer 404 as they
    did before.

    **What a refusal says.** A presented agent token that does not verify is answered `401` with
    `WWW-Authenticate: DPoP algs="ES256", error="invalid_token", resource_metadata="..."`. A call
    with no credential under `require` gets the same challenge without the `error` parameter. The
    URL is built from the configured resource, never from a `Host` header. The bodies are the agent
    door's own, `agent_token_refused` and `agent_token_required`. The LLM door keeps its own
    challenge, because it is not a protected resource at this level.

    **What the process refuses to start with.** `resourcemeta::startup_refusal`, read by `main.rs`
    before the listener binds, exits 2 for an agent audience that is not an absolute https URL with
    a host, no query or fragment, and printable ASCII without a quote or backslash. It also exits 2
    for XAA on with a resource other than the audience, since one document cannot name two resources.

    `@claude` 2026-10-18, choices the brief left open, open to reversal: the challenge takes its
    origin and path from the configured resource, not from `TOKENFUSE_DELEGATION_URL` (RFC 9728
    section 3.1, and the XAA precedent); `error="invalid_token"` goes only with a presented token
    (RFC 6750 section 3.1); XAA and the agent door share one document, which never says bound tokens
    are required, because XAA's bearer tokens are unbound and `require` admits them; and an audience
    that is not https is refused at startup, which is breaking for a deployment with an opaque
    audience.

    **Where it says nothing.** The document names one resource, so a broker that serves several is
    not covered. The challenge points at the document and nothing more: the authorization server's
    own metadata is not served here. With XAA on and `require`, a call with no credential now gets
    the agent challenge and body instead of the XAA ones.
    *(test: `crates/gateway/tests/it/protected_resource_metadata.rs`, sixteen, among them
    `a_refused_token_is_challenged_with_dpop_and_invalid_token`,
    `with_xaa_the_document_adds_the_agent_fields_and_never_requires_bound_tokens`,
    `an_agent_audience_that_is_not_https_refuses_to_start` and
    `an_xaa_resource_that_differs_from_the_agent_audience_refuses_to_start`, the last two over the
    real binary; `resourcemeta::tests`, nine. Red first on 4c9c8ef, CI run 39149651145: eight of the
    nine unit tests failed on their assertions, and the integration binary did not run because cargo
    stopped at the library binary. Scenarios: `features/a-protected-resource-document-names-the-agent-door.feature`,
    seven, each bound. Not a script gate: the rule is `resourcemeta` and the routes in
    `mcpbroker::app`, held by `cargo test`.)*

127. **The issuer's key set a door verifies against is fetched from a URL and polled, and a door that cannot read it does not start.** `@decided 2026-10-18`, paraphrased: a vouchryx or Keyryx key rotation reaches a running door within a poll, without a restart of every door. `TOKENFUSE_DELEGATION_JWKS_URL` names an absolute http(s) set, which needs `TOKENFUSE_DELEGATION_ISSUER`, and it is mutually exclusive with `TOKENFUSE_DELEGATION_JWKS` (the file form, read once, unchanged). The first fetch must succeed or the process exits 2, because a door holding no keys refuses every delegation while reporting itself as on. A poll that succeeds replaces the held set whole, so a key the set no longer names stops verifying at that poll; a poll that fails, or serves a body that is not a JWKS, has no keys, or is over 4 MiB, keeps the set held. The verifier resolves a `kid` only against the set as it stands at the lookup, and an unknown `kid` is refused even when the one key held would verify the signature. `@claude`, under delegated authority: a default interval of 60 s, which a key rotation's overlap window far outlasts; no age limit on a held set, so an unreachable issuer keeps the keys it has, the cache KEYRYX-DESIGN section 2.6 asks for, which means a removed key keeps verifying until a poll succeeds.
    *(test: `keysfeed::tests::naming_no_key_url_leaves_the_file_behaviour_alone`, `a_key_url_together_with_a_key_file_refuses_to_start`, `a_key_url_with_no_issuer_refuses_to_start`, `a_key_url_that_is_not_absolute_http_is_refused`, `the_interval_defaults_and_a_bad_one_is_refused`, `an_empty_or_unparsable_key_set_is_never_installed`, `a_key_set_over_the_size_cap_is_refused_before_it_is_read`, `a_first_fetch_that_fails_refuses_to_start`, `a_poll_installs_the_set_the_server_now_holds`, `a_removed_key_stops_verifying_after_a_poll`, `a_failed_poll_keeps_the_keys_already_held`, all in `gateway::keysfeed`; `delegation::key_source_tests::a_key_the_live_set_names_verifies_and_a_different_key_under_its_kid_does_not`, `an_unknown_kid_is_refused_even_when_the_only_key_held_would_verify` and `a_key_the_set_no_longer_names_stops_verifying`. Red first on the test-only commit 5ea3b20. Scenarios: `features/a-delegation-key-set-is-polled.feature`, twelve, each bound. Not a script gate: held by `cargo test`.)*

128. **A producer signs checkpoints of its own event stream, a witness checks them, and the event path never waits for either.** `@decided 2026-10-18`, paraphrased: a producer signs checkpoints of its own stream and a witness checks them, so a rewrite of anything a kept checkpoint covers is detectable afterwards; tokenfuse's streams, the busiest the witness reads, carry them like the Go producers' do. Off unless `TOKENFUSE_CHECKPOINTS_DIR` is set.

    The record is agent-passport SPEC 6.5.1 format v1, byte for byte. `tokenfuse_core::checkpoint` writes `<stream>.ckpt.ndjson` in the checkpoints directory: a `checkpoint` every 64 lines or after 10 seconds with lines waiting (on the write and on a one-second tick, so a stream that goes quiet still gets its record), a `close` on a clean close (SIGTERM, in `serve` and in `mcp-broker`, which stops gracefully only while checkpoints are on), and a `resume` when the writer reopens a stream whose tail it cannot chain from. Each record is its own RFC 8785 serialization (`crate::jcs`) and one LF; `prefix` is the SHA-256 of the stream through line `count`'s LF, kept as a running hash fed with this writer's own line only when the file grew by exactly that line, and read back from the file otherwise (another writer, a torn append); a stream found shorter is hashed again from byte zero before a record is written; `head` names line `count` only when agent-stack-go's verifier would call it a well-formed event; `prev` chains from the last complete record in the file, a torn final record cut first. The record is taken under the exporter's sink lock, the stream's one serialization point, and a failure to write one is counted, never a failed event.

    The key is the gateway's (`crate::checkpoints`), because ECDSA and an HTTP client may not enter core (invariant 1): an ES256 key generated in memory, certified by keyryx custody for `TOKENFUSE_CHECKPOINT_KEY_NAME` through its challenge, a proof of possession over `keyryx/delegate/v1 NUL name NUL consumer NUL kid NUL challenge`, and the delegate call, the statement's claims read back and refused unless they certify this key, name, consumer, life and times; renewed at half its life by a new key. A record is signed by the key valid at the record's own `at`, in whole seconds as keyryx's `ValidAt` reads them; with none valid it is written unsigned, never dropped. Configured and unusable refuses to start (exit 2), in both processes.

    `@claude` 2026-10-18, choices under delegated authority, open to reversal. An unsigned record says `unsigned_reason: key_expired` also when no key was ever certified: format v1 lists one value, agent-stack-go's `VerifyCheckpoints` refuses any other, keyryx's reports any reason word as unsigned, and the SPEC's text allows both readings; the log tells the cases apart. A `resume` is written whenever the next line starts a fresh chain after lines already in the file, which includes a tail that ends in a fragment after a well-formed line, where agent-stack-go's writer writes none; the SPEC's wording covers it and both verifiers accept the record. A stream ending in a fragment gets an LF before the next event only while checkpoints are on, so a record's bytes are lines; with them off the exporter writes exactly as before. The sidecar is held with an exclusive lock for the process's life, so a second writer of one stream's checkpoints is refused. The life asked for defaults to a day.

    **Where it says nothing.** The Cloud control plane's own stream is not checkpointed: its exporter is core's and could take a sidecar, but the key and the keyryx client live in the gateway crate, which the Cloud does not depend on. The statement's two root signatures are not verified by this writer, as agent-stack-go's client does not; that is the witness's to check against the delegation root it pinned. Only a bearer credential file reaches keyryx: keyryx's unix-socket consumers are not supported (the HTTP client has no socket transport). A restart makes a new key, and keyryx holds at most four live keys of one name, so restarts within a key's life can exhaust the name; records are unsigned until one runs out, which a shorter `TOKENFUSE_CHECKPOINT_KEY_LIFETIME_SECS` bounds. A clock behind keyryx's leaves the first records after the first certification unsigned for the skew. `at` is this process's clock and proves no time; a record proves consistency only against records a verifier kept where this process cannot write; a producer holding its key can sign any bytes. Opening hashes the whole stream once, a cost proportional to its size and not measured at scale. Two tokenfuse processes appending to one stream file are not made safe by this: the exporter takes no file lock, and the sidecar lock refuses the second writer's checkpoints, not its events. A line carrying an integer beyond 2^53 hashes differently here and in Go (`crate::jcs` prints it exactly; gowebpki/jcs v1.0.1 prints `9007199254740993` as `9007199254740992`, @measured `go test` 2026-10-18), so a record naming such a line is refused by agent-stack-go; that is the 6.5 chain's existing property and is not changed here.
    *(test: twenty-nine in `core::checkpoint::tests`, among them `the_vector_records_are_reproduced_byte_for_byte`, `a_writer_over_the_vector_stream_writes_the_vector_sidecar_byte_for_byte` (every `head`, `prefix` and `prev` computed from the vector stream, never copied), an independent verifier written from SPEC 6.5.1's steps and checked first against the vectors' positive and negative variants (`the_independent_verifier_reads_the_vectors_as_the_spec_does`), and two 200-seed hostile sweeps; twenty-four in `gateway::checkpoints::tests` (and the ignored test that rewrites the fixture), among them a stub keyryx that verifies the proof as keyryx does, the committed fixture under `crates/gateway/testdata/checkpoints` reproduced byte for byte (`the_committed_fixture_is_what_the_writer_writes_byte_for_byte`), and a 50-seed sweep signed with a real key; three in `tests/it/event_checkpoints.rs` over the real binary, both processes, SIGTERM included. Cross-checked by hand 2026-10-18, @measured `go test` with a throwaway test in local scratch clones of agent-stack-go 05fc8c7 and keyryx e87afc6 (go1.27.2): `VerifyCheckpoints` and `checkpoint.VerifyFile` accept every record this writer wrote in the fixture, in the two binary runs and in the 50 hostile streams (154 signed records valid, the fixture's two unsigned ones reported unsigned), and refuse a whitespace-only edit of line 5 from the first record that covers it. Red first: against origin/main the three binary tests failed (keyryx never asked for a key; the refusal test's process went on running, `left: None right: Some(2)`), and against the product stubbed to no-ops 39 of the 53 unit tests failed. Mutants in the pull request, each caught by a named test or argued equivalent. Scenarios: `features/signed-checkpoints-of-the-event-stream.feature`, seventeen, each bound. Not a script gate: the rule is the writer and the signer, held by `cargo test`; five product mutants are cases in `gates-have-teeth.sh`.)*

129. **A broker that admits agent tokens and asks a taint gateway holds its own key to ask with, or it does not start.** Invariant 123 made the MCP broker relay a call an agent token admitted to the gateway's tool-call check beside a gateway key of its own (`TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE`, key id `broker`), and relay nothing without one. A review of the agent-token door on 2026-10-18 found the gap that left: with agent tokens on, `TOKENFUSE_MCP_TAINT_GATEWAY` set and no key file, `taint_gate` sent the check no credential at all, a gateway with client keys answers that `401`, and `TOKENFUSE_MCP_TAINT_FAILMODE` then decided the call with nothing judging it. Open, the default, forwarded every call a token admitted, and the only trace was a `dependency_failed` event.

    `@decided 2026-10-17`, paraphrased: the findings of the agent-security review are closed in the wave they were assigned to. `@claude 2026-10-19`, the way this one is closed: that configuration refuses to start, before the broker listens, naming the variable.

    `mcpbroker::refuse_agent_tokens_without_relay_key` is the decision, and the broker's `main.rs` asks it after reading the key file and the gateway and before the stdio branch and the bind: exit 2 with one line naming `TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE`, `TOKENFUSE_MCP_TAINT_GATEWAY`, `TOKENFUSE_AGENT_TOKENS` and its mode, and never a key. A blank gateway is no gateway, as the broker reads it.

    `@claude 2026-10-19`, choices the decision left open, open to reversal: it refuses in `accept` and in `require` and whatever the taint fail mode says, because under `closed` the same configuration refuses every call a token admits, which no operator means either; it runs before the stdio branch although stdio carries no token, so the rule is one rule. A broker with no taint gateway, or with agent tokens off, needs no key of its own and starts as it did.

    **Where it says nothing.** The broker cannot see the gateway's configuration, and two consequences are read in the code, not measured. A gateway with no client keys and agent tokens in `accept` answers a keyless check about any run, so for that pairing the refusal is stricter than the gap. And with the broker's key set, that same gateway resolves no key id `broker` (client keys are off), reads the relay as an agent token beside a key, and refuses it `401`, so the call falls to the taint fail mode again. The pairing that works is the documented one: the key file here and a `<secret>:broker` line in the gateway's `TOKENFUSE_CLIENT_KEYS`. A key file whose key the gateway does not know is not detected at startup either: it is a `401` per call, recorded as `dependency_failed`, as before.
    *(test: `mcpbroker::tests::agent_tokens_and_a_taint_gateway_need_the_brokers_own_key`; over the real binary in `tests/it/broker_needs_its_own_key.rs`, `agent_tokens_and_a_taint_gateway_without_the_brokers_key_stop_the_broker` (both modes) and three guards, `with_the_brokers_own_key_the_broker_starts`, `agent_tokens_with_no_taint_gateway_need_no_broker_key` and `a_taint_gateway_with_agent_tokens_off_needs_no_broker_key`. Red first, @measured `cargo test -p tokenfuse-gateway --test it broker_needs_its_own_key` 2026-10-19 with the refusal removed from `main.rs` (`relay_refusal.filter(|_| false)`, which is what main did): `agent tokens accept, a taint gateway, no broker key: the process kept running instead of refusing to start`, the three guards green; and `--lib mcpbroker::tests::agent_tokens_and_a_taint_gateway_need_the_brokers_own_key` with the decision answering `None`: `Accept with a taint gateway and no key must refuse`. Both mutants are cases in `gates-have-teeth.sh`. Scenarios: `features/a-broker-admitting-agent-tokens-holds-its-own-key.feature`, four, each bound. Not a script gate: the rule is one decision and one call site, held by `cargo test`.)*

130. **The audit manifest can be signed by keyryx custody, and a manifest keyryx did not sign is never served.** The control plane's signed audit manifest (`GET /v1/audit/manifest`) was signed by a P-256 key read from `TOKENFUSE_CLOUD_AUDIT_SIGNING_KEY`, the last signature in this repository whose key lived in the process's own environment rather than in keyryx custody (released 2026-10-18).

    `@decided 2026-10-17`, paraphrased: the estate's signing keys move into keyryx custody, off the request path. `@claude 2026-10-19`, how the audit manifest follows it: `TOKENFUSE_CLOUD_AUDIT_SIGNER=keyryx` signs the manifest through keyryx's sign API with a key keyryx holds, beside today's signer; unset keeps today's behaviour; a keyryx that cannot be reached when a manifest is signed fails closed for that manifest and says so.

    `crate::audit_keyryx` in the Cloud. `TOKENFUSE_CLOUD_AUDIT_SIGNER` reads `env` (the default) or `keyryx`, in any case; any other word refuses to start. With `keyryx` three more are required: `TOKENFUSE_CLOUD_AUDIT_KEYRYX_URL` (an http or https origin, no path, query or credentials), `TOKENFUSE_CLOUD_AUDIT_KEYRYX_KEY` (a held key in keyryx's name grammar, outside its `keyryx.` space), and `TOKENFUSE_CLOUD_AUDIT_KEYRYX_CREDENTIAL_FILE` (the consumer's bearer, one word, read at startup and again at every sign, so a rotated file is used at once). keyryx beside `TOKENFUSE_CLOUD_AUDIT_SIGNING_KEY`, a keyryx variable with the signer not keyryx, and any variable missing or unusable each refuse to start (exit 2, every fault named, never a credential). Unset or `env` reads the in-process key exactly as before, an unparseable key still reading as signing off.

    A sign is `POST {url}/v1/keys/{key}/sign` with `statement_b64` the manifest's canonical bytes (`manifest_signing_bytes`, unchanged) and `purpose` `tokenfuse.audit-manifest`, a 10 s timeout, no proxy, no redirect, the answer bounded at 64 KiB, and bytes over keyryx's 4096-byte cap refused before asking. The answer is checked before anything is served: status 200, JSON whose `alg` is exactly `ES256`, a P-256 public key, a signature that verifies over exactly those bytes under it, and a `kid` that is that key's RFC 7638 thumbprint. The manifest carries that signature, the public key re-encoded uncompressed (the manifest's own contract), and a new optional `kid` member, absent from an in-process manifest so that JSON is unchanged. Anything else, keyryx unreachable included, is `503 {"error":"audit manifest not signed: <reason>"}`: no signature in the body, no fallback to the in-process key, a reason naming no URL, path or credential, and one warn line carrying the keyryx origin, the key name and the transport's own error.

    `@claude 2026-10-19`, choices the decision left open, open to reversal: only ES256 is taken, because the manifest's `algorithm` has always said ES256 and an auditor's tool was told so; the answer is verified here rather than trusted, so a misconfigured key or a corrupted answer is a `503` and not a manifest that does not verify; every way keyryx did not sign is the same `503`; a manifest keyryx signed is served again for the same org while its tip is unchanged, for less than 60 seconds (`REUSE_SECS`), because keyryx signs low-rate statements and the route is readable by any viewer, so a viewer can make the Cloud ask keyryx at most once per org per minute and only a mutation moves the tip; the reuse map starts over past 4096 orgs; a credential file that cannot be read refuses at startup as well as failing the sign. `reqwest` is now an unconditional dependency of `tokenfuse-cloud` (it was behind `apns`), already in the lockfile, so no crate is added.

    **The kid names the key that signed (2026-10-19).** An auditor anchors the manifest's key by its `kid` in keyryx's published set, and until 2026-10-19 the answer's `kid` had only to be non-empty, so a `kid` naming another key pointed the anchor at the wrong key while the manifest still verified. keyryx names an ES256 key by its RFC 7638 thumbprint, read in keyryx 9bf76ec: `kidFor` (`internal/keystore/keystore.go:483`) returns `delegation.Thumbprint(delegation.FromPublic(k, ""))` for an EC key (line 495), which is agent-stack-go v2.0.1's thumbprint over `crv, kty, x, y`, SHA-256, base64url without padding (`delegation/jose.go:163`, e52e7fc); a record whose `kid` is not its public key's is refused at load (`keystore.go:339`), and the sign route answers the held record's `kid` (`internal/api/api.go:380`). The Cloud computes the thumbprint of the key the answer carries with `tokenfuse_dpop::thumbprint_of_json`, the one function this estate names a key with, and refuses an answer whose `kid` is any other string with the same `503`, reason `keyryx's kid is not the RFC 7638 thumbprint of the key that signed`; the warn line names the `kid` keyryx sent (graphic ASCII, at most 64 characters) and the key's thumbprint. The check runs after the signature verifies, so a key that did not sign still reads as `does not verify`. `@claude 2026-10-19`, under delegated authority, open to reversal: an exact, case-sensitive comparison, because keyryx's set is keyed by that exact string.

    **Where it says nothing.** The answer is not checked against keyryx's published key set (`GET /v1/jwks/{name}`): the `kid` is bound to the key that signed, but nothing here asks keyryx whether its set publishes that key under that `kid`, or whether the key is live, retired or revoked; that stays the auditor's lookup. A keyryx whose `kid` is not the RFC 7638 thumbprint (its ML-DSA-65 keys carry an `mldsa65:` prefix) is refused, as ML-DSA-65 already is. A manifest served from the reuse window carries a `signed_at_millis` up to 60 seconds old. Concurrent first requests for one org may each ask keyryx once. Only a bearer credential file reaches keyryx; its unix-socket consumers are not supported, and neither are ES384 or ML-DSA-65 keys, which are refused. Measured against a stub that answers as keyryx's `internal/api` does (read at keyryx e87afc6), not against a running keyryx.
    *(test: seventeen in `audit_keyryx::tests` (the configuration's truth table, the answer's checks, and a 200-seed sweep of hostile answers), `audit_sign::tests::an_in_process_manifest_carries_no_kid_member`, and ten in `tests/it/audit_manifest_keyryx.rs` against a stub keyryx, two of them over the real binary. Red first, @measured `cargo test -p tokenfuse-cloud --test it audit_manifest_keyryx::` 2026-10-19 with the Cloud's refusal arm replaced by signing off (what the binary did with these variables before, since it read none of them): `the control plane kept running with an unusable keyryx signer` and `the control plane kept running with a mistyped signer`. The other tests name an API this change adds, so they were red by compile only, and each is held by a mutant instead, @measured `cargo test --no-fail-fast -p tokenfuse-cloud --lib --test it audit_` 2026-10-19, each planted and reverted: the verification replaced by `Ok` (`a_signature_over_other_bytes_is_refused`, `a_public_key_that_did_not_sign_is_refused`, `an_answer_that_does_not_verify_or_is_not_es256_is_never_served`); the algorithm unchecked (`an_answer_in_another_algorithm_is_refused`, the hostile sweep, and the same HTTP test); the reuse never kept, ignoring the tip, and never expiring (`an_unchanged_tip_reuses_the_signed_manifest_and_a_new_tip_signs_again`, `a_reused_manifest_is_signed_again_after_sixty_seconds`, `the_credential_file_is_read_on_every_sign`); an unreachable keyryx replaced by the in-process key (`an_unreachable_keyryx_fails_closed_and_no_other_key_signs_instead`); the credential read once and kept (`the_credential_file_is_read_on_every_sign`). The kid binding: `a_kid_that_names_another_key_is_refused`, `a_kid_that_is_the_keys_thumbprint_is_taken` (three keys, both SEC1 encodings), `a_kid_that_names_another_key_is_never_served`, and the sweep, now with a `kid` one character off in every seed; the expected kids are written out as keyryx's own path gives them, @measured 2026-10-19 by running `delegation.Thumbprint(delegation.FromPublic(k, ""))` from agent-stack-go v2.0.1 under go1.27.2, never computed by the function under test. Red first, @measured `cargo test -p tokenfuse-cloud --lib audit_keyryx::` and `--test it audit_manifest_keyryx::` 2026-10-19 on the test-only commit: `kid "IYSTfWVkEEZyrkea6dxuW3QW2EKDRcVFfBIUXpYO0Rc" must be refused`, `seed 0: kid off by one character at 2`, and the route `left: 200 right: 503`; the thumbprint test green on both sides. Six mutants planted and reverted, each caught: the check removed and a case-insensitive comparison (the refusal test and the sweep), a prefix comparison (the refusal test), and the thumbprint over padded, standard-alphabet or swapped coordinates (the thumbprint test, the verify test, the refusal test and the sweep). Four are cases in `gates-have-teeth.sh`. Scenarios: `features/the-audit-manifest-is-signed-through-keyryx.feature`, nine, each bound. Not a script gate: held by `cargo test`.)*

131. **The control plane answers a browser only from the origins the operator named, and from loopback when none are named.** Until 1.19.0 every response carried `Access-Control-Allow-Origin: *`, so any web page an operator had open could read the fleet from the browser with the key the operator stored. `@decided 2026-10-17`, paraphrased: the origins the control plane answers are a list the operator names, loopback by default, and a list the operator sets replaces the default.

    The mechanism is `crate::cors::CorsPolicy`, read from `TOKENFUSE_CLOUD_CORS_ORIGINS` at startup. An unset, empty or blank value is loopback only (`http://localhost`, `http://127.0.0.1` or `http://[::1]`, on any port). A set value is a comma-separated list of exact origins (`scheme://host[:port]`, http or https, a host name or a bracketed IPv6 address, a port from 1 to 65535), matched case-insensitively and exactly, scheme and port included. Any entry that is not an exact origin refuses the whole list: the process exits 2 before it listens, naming the entry, and a wildcard is refused the same way. An allowed origin is reflected exactly; any other gets no `Access-Control-Allow-Origin`, and a preflight from it is `204` without one. Every answer carries `Vary: Origin`, so a cache never reuses one origin's answer for another. A request with no `Origin` header gets no CORS header at all, which is what a gateway or `curl` sends.

    `@claude` 2026-10-19, choices the decision left open, open to reversal: loopback is plain `http` only, because the local dashboard is served that way and an `https` origin is not loopback by this rule; an origin the operator lists is matched in lower case, because browsers send origins in lower case; an empty entry in a list is skipped, so a trailing comma is not a refusal.

    **Upgrade effect.** A dashboard served from a non-loopback origin (a hosted Next.js dashboard, a dashboard on another machine) stops being answered until its origin is named in `TOKENFUSE_CLOUD_CORS_ORIGINS`. The 1.18 control plane answered every origin, and that is the change a deployment must make.

    **Where it says nothing.** CORS is a browser control, not authentication: a non-browser caller is not stopped by it, and the origin is whatever the browser reports in `Origin`, which a page on another origin cannot forge in a browser but a script outside one can send. The embedded page served at `GET /` carries no `Content-Security-Policy`; its script is inline, so a policy there needs a hash or a nonce and is a follow-up.
    *(test: `crates/cloud/tests/it/cors.rs`, eight: `an_origin_nobody_named_gets_no_allow_origin_header`, `a_loopback_origin_is_reflected_exactly_and_marked_vary`, `every_loopback_host_and_any_port_is_allowed_by_default`, `a_preflight_from_an_origin_nobody_named_is_204_without_allow_origin`, `a_preflight_from_a_loopback_origin_is_allowed`, `a_configured_list_replaces_the_loopback_default`, `a_request_with_no_origin_gets_no_cors_header`, `a_refused_origin_is_marked_vary_too`; `crates/cloud/tests/it/cors_startup.rs`, `a_malformed_cors_origin_stops_the_control_plane_before_it_listens` and `a_wildcard_cors_origin_is_refused_not_honoured`, which run the real binary; `crates/cloud/src/cors.rs`, six unit tests for the parser and the matcher. Red first in `9103250`, run as `cargo test -p tokenfuse-cloud`: the eight HTTP tests and the binary test failed on `left: Some("*")`, the unit tests on their first assertion against the no-op stub. Mutants, planted and reverted, each caught by a named test: every origin reflected (`an_origin_nobody_named_gets_no_allow_origin_header` and six more), the loopback rule accepting `https` (`loopback_is_http_and_one_of_three_hosts_on_any_port`), and `Vary` omitted on a refusal (`a_refused_origin_is_marked_vary_too`, which survived until added). Scenarios: `features/the-control-plane-answers-only-named-origins.feature`, seven, each bound.)*

132. **A paired device's credential is held as a digest, and a restart does not reopen a replay.** Until 1.19.0 the devices map of the control plane was keyed by the raw bearer token, so the 0600 state file held every live device token in clear, and the nonce ring that refuses a replayed signed request lived only in memory, so a request a device signed in the two minutes before a restart could be replayed after it. `@decided 2026-10-17`, paraphrased: a device credential is stored as a digest, and a request signed before this process started is refused, and a nonce seen before a restart is still refused after it.

    The mechanism is `keys::digest` (`sha256:` and the lowercase hex SHA-256), which keys `Store::devices`; `Store::device_by_token` looks up the digest of the presented token, and a pairing stores the digest of the token it returns. A snapshot from before this change keys each device by its raw token; `Store::load` hashes those keys and marks the state dirty, so the next save writes the digest form and the token leaves the file. The nonce ring is persisted as `(nonce, ts)` pairs, pruned on load to the signature window (`devices::SIGNATURE_WINDOW_SECS`, 120 s, the same window the signature check uses), so a nonce the ring kept is still refused after a restart. A device request whose `X-Fuse-Ts` is no later than `Store::started_unix`, the second this process started, is refused as a bad signature (`ts <= started`): it was signed before the process started or in the same second as the restart. A request signed one second or more after the start is not caught by that rule, and is refused only by its nonce, which the ring keeps across the restart.

    `@claude` 2026-10-19, choices the decision left open, open to reversal: the started-process test compares whole seconds and includes the boundary second (`<=`), so a request signed in the restart second is refused whatever its nonce, and a device retries with a fresh timestamp; the cost is one refusal for a device that signs in that second; the ring is marked dirty on every new nonce, so a device that signs writes one autosave; the migration of a raw key is recognised by its missing `sha256:` prefix, which is safe because a device token is 64 hex digits generated by this process and never begins with that prefix.

    **Upgrade effect, one way.** A state file written by this version holds device keys as digests, so a 1.18 binary cannot read them: rolling back after the upgrade leaves every paired device unauthenticated, and each must be paired again. Devices need not re-sign anything after the upgrade, since the first save after the start migrates the file, but a device whose request crossed a restart is refused once and retries with a fresh timestamp.

    **Where it says nothing.** A crash in the two-second autosave window loses the nonces and the migration that were not yet saved; a request signed in that window, by a device whose clock is ahead, can then be replayed once within the window after the restart. The started-process rule decides by whole seconds, so the only request it cannot see is one signed in the second after the start or later whose nonce is lost in a crash before its autosave; that request can replay once within the window. A device token stolen from the state file's old form is still a credential until the device is unpaired, and this invariant gives no revocation for a paired device. The digest is what the state file holds; it is not a password store, and a stored digest of a low-entropy token would be guessable, which device tokens are not (32 random bytes).
    *(test: `crates/cloud/tests/it/device_tokens.rs`, seven: `a_device_token_is_stored_as_its_digest_and_never_in_the_snapshot`, `a_snapshot_with_raw_device_tokens_is_migrated_and_rewritten_hashed`, `a_device_request_signed_before_a_restart_is_refused_after_it`, `a_request_signed_in_the_restart_second_is_refused_even_with_a_new_nonce` (the boundary, `ts == started`), `a_request_signed_one_second_after_the_restart_is_accepted_with_a_new_nonce` (the other side of the boundary), `a_device_request_signed_after_the_restart_is_accepted` (the control), `a_nonce_recorded_before_a_restart_is_refused_after_it`; the controls sign at `started + 1` so the nonce, not the boundary, decides them; `crates/cloud/src/store.rs`, `a_nonce_outside_the_window_is_forgotten_and_one_inside_it_survives_a_load`. Red first in `9103250`: the digest, migration and nonce tests failed on the raw token in the written file (`the raw device token must not be in the snapshot`), on `left: 200 right: 403` for the start rule and the nonce replay, and the store test on its second assertion. Mutants, planted and reverted: the migration removed (`a_snapshot_with_raw_device_tokens_is_migrated_and_rewritten_hashed`), the device lookup by the raw token (five device tests and the pairing suite), the start rule removed (`a_device_request_signed_before_a_restart_is_refused_after_it`), the start rule's `<=` made `<` (`a_request_signed_in_the_restart_second_is_refused_even_with_a_new_nonce` alone, `left: 200 right: 403`, the boundary second accepted with a new nonce; red on `07c3b90`), the nonces not written to the snapshot (`a_nonce_recorded_before_a_restart_is_refused_after_it`), and the window not pruned on load (the store test). Scenarios: `features/device-tokens-and-nonces-survive-restart.feature`, four, each bound.)*

133. **The control plane holds its org keys by digest, and the dashboard's key never travels in a URL the server sees.** The org-key map of the control plane was keyed by the raw secret, so a copy of the process state named every live credential, and the standalone dashboard read its key from a query parameter, which the server, its access log and the `Referer` header all record. `@decided 2026-10-17`, paraphrased: org keys are held and looked up by digest, and the dashboard takes its key from the URL fragment, then removes it from the address bar.

    The mechanism: `keys::parse_keys` keys the map by `keys::digest` of each secret, and every bearer lookup in `http.rs` (`principal_for`, `org_for`, `authorize_mutation`, `authorize_ingest`) looks up the digest of the presented token; the `Principal` API is unchanged. The dashboard's connect page (`cloud/dashboard/app/page.tsx`) reads `#key=` from the fragment first, then `?key=` from the query for links made before the fragment existed, then the key it stored in `localStorage`; it stores a key it read from the URL, then removes it from the address bar with `history.replaceState`, keeping every other parameter. A browser never sends a fragment to the server, so a fragment key stays out of the access log and the `Referer` header.

    **Upgrade effect.** None for a deployment: every existing key keeps working, and a link with `?key=` keeps working (its key is removed from the address bar on arrival). New links should carry the key in the fragment.

    **Where it says nothing.** The map lookup is a hash-map lookup on the digest, not a constant-time comparison of the secret, so it does not promise that a timing side channel reveals nothing about the digest; the secret itself is never compared. A key in `localStorage` is a bearer credential in the browser, as it was. The dashboard has no test harness of its own: its two Rust tests and `scripts/dashboard-key-stays-out-of-the-query.sh` read the source text, and the behaviour (the key is sent and the address bar is cleaned) was run by building the page and driving it in a headless browser, recorded in the pull request, not held by a test in this repository.
    *(gate: `scripts/cloud-credentials-are-digested.sh`, which requires every org-key lookup and device-map access to take a `digest(`, and that `parse_keys` insert by digest; and `scripts/dashboard-key-stays-out-of-the-query.sh`, which requires the fragment to be read before the query and the address bar to be cleaned. Both have teeth cases in `scripts/gates-have-teeth.sh`: a raw bearer lookup, a raw device insert, a raw parse insert, the digest function gone (measured nothing), a comment that must pass, the query read before the fragment, a `pushState` for `replaceState`, the query no longer read, the page gone (measured nothing), and a comment that must pass. test: `crates/cloud/src/keys.rs`, `the_map_is_keyed_by_digest_and_never_by_the_raw_secret` and `digest_is_sha256_hex_with_a_prefix`; `crates/cloud/tests/it/dashboard_page.rs`, `the_dashboard_reads_its_key_from_the_fragment_before_the_query` and `the_dashboard_takes_the_key_out_of_the_address_bar_once_it_has_read_it`. Red first in `9103250`: the map test failed on `the raw secret must not be a key of the map`, and both dashboard tests and the dashboard gate failed on the unfixed page. Scenarios: `features/credentials-are-digested-and-never-in-a-url.feature`, two, each bound.)*
134. **A client key is held as a digest, and a presented secret is compared in constant time.** `@decided 2026-10-17`, paraphrased: the findings of the agent-security review of that date are closed in the wave they were assigned to; this one is the comparison of a client key (F-023). `ClientKeys` was a `HashMap<String, String>` keyed by the configured secret, so every configured credential sat in a map that a `Debug` print would show, and the declassify key was compared with `==`. The map is now keyed by SHA-256 of each secret (`by_digest`), a presented secret is hashed before the lookup, and a `Debug` print of the value discloses no configured secret. The declassify key is compared with `clientkeys::secret_eq`, which is `subtle::ConstantTimeEq` for same-length inputs; a length mismatch short-circuits, as `crate::adminkeys` already does. `@claude 2026-10-19`: the other comparisons of a presented secret were read and need no change. The closure token is checked by the hmac crate's `verify_slice`, the MCP session tag by `verify_truncated_left`, and `AdminKeys::matches` compares each key in constant time but stops at the first key that matches, so its timing shows which configured key matched and not the secret. The provider and identity checks compare key ids, not secrets. The Cloud's own bearer lookup (`crates/cloud/src/keys.rs`) is a map by the raw secret and is outside this change: it is the sibling plane `clientkeys`' docs name, and changing it is a decision for that crate.
*(gate: `scripts/client-keys-are-digested.sh`. It reads the code of `clientkeys.rs` before its test module, with line comments stripped, and `declassify.rs`, and refuses a map keyed by text, a lookup key that is not SHA-256 of the secret, a declassify comparison written with `==`, and either file missing, which is "measured nothing". Five teeth cases in `scripts/gates-have-teeth.sh`: a raw-keyed map added beside the digest map (`keyed by text`), the digest removed from the lookup key (`does not compute the lookup key`), `==` restored in declassify (`compares the declassify key with ==`), a comment naming the old map, which must pass, and the file gone (`measured nothing`). test: `clientkeys::tests::the_configured_secret_is_never_kept_in_the_map`, red on `8ba86fe` at clientkeys.rs:236 with the configured secret in the Debug output; `clientkeys::tests::secret_eq_accepts_only_the_identical_secret`, added with the fix, so it had no red form of its own (the function did not exist); `clientkeys::tests::resolves_a_known_secret_and_rejects_an_unknown_one`, unchanged and green on both sides. Scenarios: `features/client-keys-are-held-as-digests.feature`, three, each bound. The gate reads text and does not prove that every comparison in the gateway is constant time; the list above is the reading, not a proof.)*

135. **A run's budget is fixed by its first declaration: a caller can lower an open run's budget and never raise it.** `@decided 2026-10-17`, paraphrased: the finding that a caller could raise its own run's budget on any later call (F-025) is closed. The operator's ceiling (invariant 73) still bounds the figure a run opens at, and no longer bounds how far a later call may widen it, because a later call may not widen it at all. Before this, `x-fuse-budget-usd` went through `open_run` on every call, which rewrote an open run's budget with the new figure. `Ledger::open_run_as` now takes a `BudgetBasis`. `Operator` is a Cloud-managed budget, which replaces the run's budget in either direction as before. `Caller` is the header, the policy default or the built-in default. On a fresh or closed run it sets the budget. On an open run it keeps the lower of the held budget and the declaration, and a higher declaration is refused: the refused figure comes back in `Opened::raise_refused`, the call is judged against the budget the run kept, and one warning per run says the raise was refused. The in-process ledger does this under its own lock. `LedgerBackend::open_run_as` has a default that reads the held budget and then opens at the lower figure; the raft backend uses that default, and it is not atomic with the write. `open_run` keeps its operator semantics for the Cloud-managed parent path and for the tests. `@claude 2026-10-19`, choices the finding left open, open to reversal: the policy default and the built-in default are the caller's basis, so a policy default may lower an open run but not raise it; a closed run reopened is a new run and takes its declared budget, its spend resetting as before (invariant 49); a Cloud budget that is later removed leaves the run at its last figure, and a caller's declaration can then lower it but not raise it; `@claude 2026-10-19`, amended: the refusal is now named on the answer, `x-fuse-budget: raise-refused; kept=<usd>`, on both doors and on a stream, and on the 402 it causes, stamped in the `handle` wrapper beside the clamp header (`crates/gateway/src/proxy.rs`); the header is registered as an additive response header in `compat/1.0.json`. It is not on the agent-event bus: no existing event type fits a call whose raise was refused (`budget_threshold` is the approach to a budget, `breaker_tripped` a refused call, `identity_mismatch` an identity fault), and inventing one would need the agent-passport registry first, so the bus is not told. Invariants 50 and 73 named a caller's widening as the one release valve for a retained reservation. It is not one any more. What still moves a run's room is an operator's Cloud budget, and the closure of a retained reservation (invariant 89).
*(gate: none; `cargo test` holds it. test: `core::ledger::budget_basis_tests`, seven, of which `a_caller_may_not_raise_an_open_budget` and the others naming `open_run_as` were red at `8ba86fe` by compile, since the method did not exist; `the_caller_budget_is_the_lowest_declared_across_a_sweep` (200 seeds of 24 declarations each) and `open_run_keeps_its_operator_semantics` are the sweep and the guard. In `proxy::tests`, red at `8ba86fe` by assertion: `a_raise_on_an_open_run_is_refused_and_the_run_keeps_its_budget` with `left: Microusd(1000000000) right: Microusd(500000)`; `a_call_that_declares_nothing_cannot_raise_an_open_run` with `left: Microusd(5000000) right: Microusd(500000)`; `a_refused_raise_is_logged_once_per_run` with `left: 0 right: 1`. Green on both sides, held by the mutants below: `a_lower_budget_on_an_open_run_is_accepted`, `a_cloud_budget_moves_an_open_run_in_both_directions`. `a_raise_past_the_ceiling_is_refused_on_an_open_run` replaces `widening_an_open_run_stops_at_the_ceiling`, which asserted the widening this invariant removes. Teeth: three cases in `scripts/gates-have-teeth.sh`, each running one test against a product file mutated in a silent way: the proxy handing a caller's budget the operator's basis (`proxy::tests::a_raise_on_an_open_run_is_refused_and_the_run_keeps_its_budget`), the in-process ledger applying a caller's raise (`ledger::budget_basis_tests::a_caller_may_not_raise_an_open_budget`), and an operator's raise capped at the held budget (`ledger::budget_basis_tests::an_operator_budget_moves_an_open_run_either_way`). The first run of the two core cases was TOOTHLESS: their path named a module that does not exist, `--exact` matched nothing, cargo exited 0, and the harness read a zero-test run as a pass. The path was corrected in its own commit. `@claude 2026-10-19`, the refused raise on the wire: `tests/it/refused_raise_on_the_wire.rs`, six, through the real router on both doors and both answers, plus the 402 the kept budget causes and the guard that a lower declaration is not reported. Red at `bf747f9`: the five header tests read `left: None right: Some("raise-refused; kept=0.50")`, and the guard passed on both sides. Teeth, one mutant (the kept figure reports the declared budget, `*raise_kept = Some(refused)`), caught by `anthropic_buffered_answer_names_the_refused_raise_and_the_kept_budget` (the case reads the needle `... FAILED`). Scenarios: `features/a-caller-cannot-raise-an-open-run.feature`, twelve, each bound, and `features/a-callers-budget-has-an-operator-ceiling.feature`, whose widening scenario now asserts the refusal.)*

136. **The gateway's defaults are a profile, governed unless an operator names observe, and every variable an operator sets wins over it.** `@decided 2026-10-17`, paraphrased: an unconfigured gateway must enforce what it advertises, and observation is a named choice rather than the silent default. A quickstart against the shipped image had been running budgets in shadow, the firewall in shadow, the policy hook off, declassification open and the admin routes answering loopback, which is an observer, not a control (agent-security review of 2026-10-17, finding F-010). `TOKENFUSE_PROFILE` is `governed` (the default) or `observe`, read through `switch_word`, so any other value refuses to start. The profile supplies defaults only for variables left unset: `TOKENFUSE_MODE` (enforce or shadow), the firewall (enforce or shadow, unless `TOKENFUSE_FIREWALL` or a policy file names a mode), `TOKENFUSE_WARDRYX_MODE` (enforce when `TOKENFUSE_WARDRYX_URL` is set, with failmode closed under enforce; off otherwise), declassification (closed without `TOKENFUSE_DECLASSIFY_KEY`, open otherwise) and the five admin routes (refused on loopback without `TOKENFUSE_ADMIN_KEYS`, open on loopback otherwise). `observe` reproduces the v1.18.0 defaults and logs one line saying it enforces nothing that is not set explicitly. The startup line `governance profile=... name=value(source)` names each governed setting and whether `profile` or `env` decided it, and `GET /healthz?detail=1` carries `profile`. The MCP broker reads the same profile in its own process (`main.rs`, `mcp_broker`), so its policy hook is enforce under governed once `TOKENFUSE_WARDRYX_URL` is set, with failmode closed, and off with the marker `no-url` otherwise; the broker prints one governance line for the setting it governs. A policy file that names no `mode` takes the profile's absent-file mode (`Profile::absent_file_mode`): enforce under governed, off under observe as before, and the startup line says `firewall=enforce(profile)`. A policy file that names a mode keeps it, and `TOKENFUSE_FIREWALL` still wins over either. `@claude 2026-10-19`, choices under delegated authority, open to reversal: a policy file's own `mode` decides the firewall when a file names one, because a file is explicit configuration; the README's examples name `TOKENFUSE_PROFILE=observe` where they are unauthenticated trials, and say so in the text.
    *(test: `defaults::tests::the_profile_nobody_set_is_governed`, `observe_resolves_every_default_to_what_it_always_was`, `governed_resolves_every_default_to_enforce_with_a_closed_failmode`, `an_explicit_budget_mode_wins_over_either_profile`, `an_explicit_policy_hook_mode_wins_over_either_profile`, `an_unknown_profile_value_is_refused_naming_both_profiles`; `adminkeys::tests` three for the governed gate; `tests/it/governed_profile.rs`, eighteen over the real binary, including the guards that each explicit variable still wins. Red first, commit `1df4baf`: eleven of fourteen binary tests failed against the unfixed binary, verbatim `left: 200 right: 402` for a call over its budget, `left: 200 right: 403` for the admin routes, `left: String("allow") right: "deny"` for the firewall check, and `the gateway kept running instead of refusing to start` for an unknown profile and for a wide bind. Scenarios: `features/the-governed-profile-is-the-default.feature`, bound. Not a script gate: the rule is `serve()`'s defaults, held by `cargo test`.)*

137. **Under the governed profile, a listener beyond loopback authenticates its callers or does not start, and every documented way of starting the image says which.** `@claude 2026-10-19`, under delegated authority, open to reversal: the image binds `0.0.0.0`, so a quickstart produced an open gateway that spent through the provider key for anyone who could reach the port. The check is in `serve()`, before any background task starts and before the listener binds: a bind that is not loopback (`adminkeys::bind_is_loopback`) with neither `TOKENFUSE_CLIENT_KEYS` nor an agent-token door exits 2 naming the three ways out, `TOKENFUSE_CLIENT_KEYS`, `TOKENFUSE_AGENT_TOKENS` and `TOKENFUSE_PROFILE=observe`. Observe keeps the invariant 119 warning and is unchanged. A loopback gateway starts with no client keys. Every command and compose service in this repository that runs the image must name one of the three: the second precondition of invariant 16, held by the same gate, which reads documents and not the published port.
    *(gate: `scripts/runnable-quickstart.sh`, the second precondition, with two teeth cases in `scripts/gates-have-teeth.sh`: the headline command losing its profile and the compose gateway losing its profile, both of which must fail with `authenticates its callers`. test: `tests/it/governed_profile.rs::under_the_governed_profile_a_non_loopback_bind_without_client_auth_refuses_to_start` (red: `the gateway kept running instead of refusing to start (bind 0.0.0.0)`) and `a_loopback_bind_under_the_governed_profile_starts_without_client_keys` (guard, green on both sides). Not covered: a loopback bind inside a container that is published on every host interface looks like loopback from inside, and the gate reads documents, not published ports.)*

## Coverage floor

Total test coverage measured in CI may not fall below the number in `.coverage-floor`, and that number may only rise: it was set to the first CI measurement minus one point, and is raised when coverage rises. The goal is 90% (the `# target:` line in that file); the floor is raised towards it, and the job summary prints the total, the slack above the floor and the gap to the target. *(gate: `scripts/coverage-floor.sh check` and `ratchet` in CI; teeth cases in `scripts/gates-have-teeth.sh`)*

## Mutation testing

A weekly run (`.github/workflows/mutation.yml`, Sundays, also by hand with `workflow_dispatch`) breaks the product code one fault at a time with cargo-mutants 27.1.0, split into 8 shards with a time budget each, and puts the count of caught and missed mutants on the run page. Measured, not gated: no score is required yet.
