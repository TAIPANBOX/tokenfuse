# TokenFuse — build progress

A living log of *where the code is*, so anyone (or a future session) can pick up
mid-stream. Planning docs live in [`docs/`](docs/); this file tracks implementation.

**Last updated:** 2026-08-06, covering the 2026-08-04 cloud range's first four
items. One theme: a guarantee nobody switched on, a command nobody could run,
and a severity nobody could sort by are all the same failure, which is that the
thing we say is true was never the thing anybody checked.

**The documented command could not start a gateway** (this branch). Since the
gateway learned to refuse to start rather than meter invented usage as spend,
`docker run ... ghcr.io/taipanbox/tokenfuse` exits 2, and every place that
advertised the old behaviour still advertised it: the README headline and its
get-started step, the Dockerfile comment, the crates.io crate's doc, the Show HN
draft, and `cloud/docker-compose.yml`, whose gateway service would crash-loop
the moment its image was rebuilt. `grep -r ALLOW_STUB docs/` returned nothing.
All fixed, and held by `scripts/runnable-quickstart.sh` (invariant 16), because
a document does not compile and this is the one thing about it that can be
checked mechanically.

**The safe defaults are the defaults** (same branch, invariant 17). `TOKENFUSE_DLP`
unset meant `off` and a call with no `x-fuse-run-id` reached the provider
recorded nowhere, so a deployment could pass every check it had and be governed
on paper. Both now point the other way, both are one explicit variable from the
old behaviour, and the consequence on upgrade is stated in the README rather
than discovered.

**A detector's severity comes from its magnitude** (same branch, invariant 18).
Measured on 999 agents: 3000 alerts, trip counts from 1 to 73, median 2, and one
severity on all of them. The detector scaled as computation and not as an alert.

**A check that cannot fail** (same branch, invariant 19). `GET /v1/policy-plane`
reports what the PDP has ANSWERED, counting a fail-open fallback as what it is
rather than as an allow, so "the policy plane is on the data path" stops being a
statement about environment variables;
earlier 2026-08-06, covering #178-#180. Three commits about the
checks themselves, and the shape they share is that a check can fail without
having established anything.

**Two gates were wrong in ways that read as findings** (#178, #179).
`stated-numbers.sh` matched its pattern across the whole of this file and took
the first hit, so a new paragraph recording that PROGRESS.md once said "100
passing" was read as the current claim, and the gate failed on its own history
lesson. Scoped to the Test status section, where the claim lives, because a
check a true sentence can break is a check somebody eventually deletes.
`core-deps.sh` could not pass an empty read, which sounded safe and was not: it
failed with five lines saying serde, sha2 and the rest had been removed from a
manifest that still lists all five, plus advice about putting new dependencies
in the gateway. Every word pointed at `Cargo.toml`, where nothing was wrong. An
unreadable manifest now has its own exit path, distinct from a finding, and the
distinction it draws is where it sends the reader.

**The mutants stopped being prose** (#180). Four gates hold four invariants and
every one parses text with regular expressions, which does not break loudly: it
stops matching and reports success. Three of the four broke exactly that way
while being written, each caught only because a mutant was supposed to fail and
did not. Those mutants lived in commit messages and in CLAUDE.md's
`*(gate: ...)*` markers, a record of what was true once, and nothing ran them
again. `scripts/gates-have-teeth.sh` now runs nine of them in CI: eight require
a gate to fail on the fault it exists to catch, one requires a gate NOT to fail
on what it must not catch, and three require the failure to say the right thing,
since "it failed" and "it failed for this reason" are different claims. It was
checked against itself, because a checker of checkers can also be toothless;
earlier 2026-08-06, covering #171-#177. One theme, and it is the same
one #134-#170 ended on: statements that were true when written and had quietly
stopped being, plus the mechanisms that now hold them instead of attention.

**This file, made current and then gated** (#171-#173). The header and the
Status-by-component table were brought up to #170; the remaining-work list was
re-verified against #111-#170, with the one-command check for each item recorded
beside it, because the old line said "re-checked against #91-#110" and had no
clock. The test count then moved from a badge-only gate to one covering every
file that states it (`scripts/stated-numbers.sh`), after this file was found
saying **100 passing** where the workspace ran 747, a sevenfold error sitting
next to an already-gated badge. A number is not gated because it is prominent,
it is gated because it is stated.

**The Cloud DTO boundary, gated and then made largely unnecessary** (#174-#176).
Invariant 3 got `scripts/dto-boundary.sh`, and writing the mutants first showed
the debt note's plan was wrong twice over: the compiler already refuses every
shape that note described (invariant 1 keeps `utoipa` out of core, so no core
type can implement `ToSchema`), while the one shape it does not refuse,
`#[schema(value_type = ..)]`, was already in use and unmentioned. Three
documentation mirrors were then retired: `/v1/audit`, `ReplayResponse.audit` and
`/v1/compliance` had published hand-written `*Schema` types while serialising
the core types those merely described, so each pair agreed only while somebody
kept it agreeing by hand. Proven twice with a field added to core, which made
each endpoint answer a key its published schema never declared. All three now
serialise the DTO, so the compiler holds both directions and the script's
mirror table is empty.

**The replicated ledger's shape, pinned** (#177). Invariant 5's note said the
rule could not be scripted and asked for a comment. The replicated schema is
four types in one file, so it pins as mechanically as invariant 1's dependency
list. What the comment could not have carried is the consequence: adding a field
to `RunState` compiles and every test passes, because every test builds a fresh
state machine, while a node with a durable store cannot read back what it wrote
under the old shape and restarts having lost every budget, silently.
`scripts/replicated-shape.sh` makes that a decision rather than an accident; the
comment went in beside it, at the top of `ledger_backend.rs`.

Worth recording once rather than twice: **two debt notes in a row underestimated
what was checkable**, and both times the cost of finding out was half an hour
reading the code the note described. That lesson is in CLAUDE.md, next to the
entries it came from;
earlier 2026-08-05, covering #134-#170. Four tracks, and none of them
a new capability: this stretch was spent making the capabilities already listed
below actually true.

**Correctness on the money path** (#141, #162, #163, #167-#170). The gateway now
refuses to start rather than answer from `StubProvider` and meter its canned
1000/500 tokens as real spend; `TOKENFUSE_ALLOW_STUB=1` keeps the offline loop
and says in the log that every figure after it is fictional. Found on a live
five-node Kubernetes cluster whose manifest had simply not set
`TOKENFUSE_UPSTREAM`: every call returned 200, each was billed $0.0035, and
nothing warned (#141). The cluster binary gained a durable mode it never had:
`build_durable` had existed since the redb store landed with a test as its only
caller, so `serve` always built an in-memory node and a restart of a real server
lost every budget and every reservation, silently. `--dir <path>` wires it, and
`VALIDATION.md`'s durability rows now say which of them were quorum results
rather than single-node ones (#162, #163). A call the provider REFUSED settled
the pre-flight estimate as spend, first on the buffered path (#167) and then on
the streaming one (#168, which also stopped `POST /v1/ingest` accepting a
read-only key). Four defects on the MCP surface: a policy gate switched off by
omitting one header, an open broker bind, a fingerprint std does not promise,
and a scan that read half the tool (#169). A telemetry push the control plane
refused was reported nowhere, so a gateway with a wrong cloud key looked healthy
from both ends (#170, invariant 13).

**The incident layer says what it means** (#152-#158, CLAUDE.md invariants
7-10). `budget_threshold` and `run_killed` reach the shared bus (#152);
`budget_exhausted` fires on a budget block rather than on any spend-avoiding
block, which had it telling a human at 3am that a run with no budget had run out
of it (#153); a working breaker stopped being a critical event (#154); the two
refusals with no event of their own got one (#155); `spend_spike` and
`fanout_explosion` now measure a CHANGE against the subject's own history
instead of a fixed level, so a busy org stopped tripping on every batch and a
genuine tenfold jump under the old line stopped being invisible (#156, #158);
and an org-scoped incident that structurally cannot reach a notifier is recorded
as a boundary rather than given a fabricated `agent_id` to make it travel
(#157).

**Gates that actually run** (#146-#151, #164). CI runs the gates it claimed to
(#149); the `core-deps` gate had been committed non-executable, so it could not
run for anyone who cloned (#148); the agent-event exporter's two promises got
tests, and the latent env-var race between them got a mutex (#150); first-party
actions moved off the Node 20 runtime (#151); the README's test count is now
computed and gated (#164, invariant 12); CLAUDE.md dropped its status section in
favour of enforcement markers (#146); and wasmtime 43 -> 47.0.3 closed
RUSTSEC-2026-0222 in the off-by-default wasm sandbox (#147).

**The written record stops describing what does not exist** (#142-#145,
#159-#161, #165, #166): a paid-plan upgrade prompt this free product cannot
honour, an OpenAI endpoint the gateway does not serve, a phone app, a Slack
kill-switch, a Cloud dashboard screenshot, and several stack-diagram edges that
were missing, one-way, or naming seven services and no console.

Also landed in this range and not previously recorded here: the key lifecycle
report at `GET /v1/keys` (#134), mcp-broker v2 with named upstreams, a Wardryx
policy gate and a `tool_call` audit (#135), and the complete GenAI semconv
attribute set on the OTel LLM-call span (#137);
earlier 2026-07-24 (**opt-in PII masks in DLP**, #138: `TOKENFUSE_DLP_PII` / `TOKENFUSE_MCP_DLP_PII`, `off\|shadow\|mask\|block` switched independently of the secret scanners, default `off` so behavior is byte-identical until opted in; `pii_email`, Luhn-gated `pii_card`, intl-only `pii_phone`, secrets win on overlap, one merged redact pass. Same day, **the SPEC 6.5 `prev_hash` event chain**, #139: every agent-event NDJSON line is hash-chained over RFC 8785 canonical JSON (hand-rolled JCS in `core/src/jcs.rs`, core's dep list stays closed), one file = one chain resumed across restarts by the Exporter inside its existing lock, fail-open; verify with `agent-conform -chain`. Earlier 2026-07-23: **month-to-date unit spend**, #132 - the units-card member of the time-window honesty class: `/v1/units` rows gain `month`/`month_spent_microusd`/`month_calls` - a persisted, ingest-time UTC-month fold mirroring the gateway `unitledger` window - and the dashboard's Business units card now compares the MONTHLY caps against month-to-date spend instead of all-time, falling back to an explicitly-labeled all-time figure on older planes. Same day, Tool runs metric, #130: model-emitted tool calls counted per call through the whole accounting pipeline (gateway -> traces/Cloud -> dashboard tile + per-run column), docs/21; plus a follow-up sync of the Tool runs tile comment after the #130 x #131 cross-merge. Same day, dashboard time-window honesty, #131: "Spent today" / "Saved this month" / "Spend by run · today" relabeled to the all-time / run-lifetime figures they actually render (Store::summary / SavingsAcc have no day- or month-boundary reset); an honest daily number needs a plane-side day-windowed rollup first, see the comment at the tiles. Same day, identity map: key<->agent<->unit binding, strict mode, monthly unit budgets, Cloud unit aggregation + central unit-cap overrides, docs/20);
earlier 2026-07-12 (P3 enterprise/compliance track: machine-readable control catalog, `tokenfuse compliance` CLI + SARIF export, Cloud `/v1/compliance`, minimal OIDC bearer auth, #91; tamper-evident audit trail + ES256-signed manifest + dashboard savings tile, #92; FinOps reporting: `tokenfuse focus-export` #97, the agent-event NDJSON exporter + `x-fuse-on-behalf-of` + `parent_run_id` #98, outcome tags + `tokenfuse outcomes` #99; post-launch fixes for the Anthropic auth header, a raft-follower snapshot panic, and 2026 model pricing, #100-#102; the **Wave-2 governance plane** (model router, the Wardryx PEP/PDP policy hook, Cloud incident replay + regulator evidence pack, per-instance Parquet trace segments), landed and hardened across #103, #104, #106, #110, see [docs/19](docs/19-wave2-governance.md). "None of this is in a tagged release yet" was true the day it was written and stopped being true on 2026-07-15: all of it is inside v0.4.0, verified by `git merge-base --is-ancestor` on those merges)

**Earlier:** 2026-07-03 (the web dashboard restyled to the fuse identity; the bolt emblem unified across README, dashboard and showcase as an amber→ember tile with a black-keyline bolt; README visuals refreshed)

## Current stage

**Phases 1–4 implemented; v0.4.0 released** (tagged 2026-07-15; this line said
v0.1.0 until 2026-08-05, three releases after the fact). The full request path (budget
enforcement with `TOKENFUSE_MODE=shadow|warn|enforce`, real SSE forwarding at
~0.4 µs p99 in-process / ~1–2 ms on the wire, loop detection, hierarchical
sub-agent budgets), the intelligence/ops layer (semantic cache, WASM policies,
backtesting, Parquet + `tokenfuse sql`, OTel, `tokenfuse top`, Python SDK), the
security packs (agent firewall/taint, DLP, MCP scanner), eBPF Radar, the
**HA raft cluster** (in-process + HTTP transport, hierarchical + durable redb
storage, runtime membership changes), and the **hosted Cloud** (a **Rust**
control plane, `crates/cloud`, plus the Next.js dashboard, gateway telemetry and
the fleet-wide kill-switch). This line said "Go control plane" until 2026-08-06,
which had been wrong since the ADR-7 cutover: the Go plane was deleted, its CI
job with it, and nothing in this repository has been Go since.

Shipped as container images on GHCR: `tokenfuse`, `tokenfuse:cluster`,
`tokenfuse-control-plane`, `tokenfuse-dashboard` — runs anywhere, no dedicated
server. The optional-hardening backlog is now also cleared: **cloud RBAC +
budget alerts**, **cluster mutual TLS**, and a **security-hardening pass**
(request-body limits, upstream connect timeout, a `cargo audit` CI gate, and a
documented threat model in [docs/13](docs/13-security-hardening.md)). What's left
is genuinely optional scale/ops work (a SQL/columnar Cloud store; automated cert
rotation) and a formal third-party audit — none of it a blocker.

**Budgets above the run: slice 2, the identity map, landed in #128**
(docs/20). Slice 1 (#119) established the server-resolved
`key_id`; this slice binds it: a declarative JSON map
(`TOKENFUSE_IDENTITY_MAP`) links `key_id -> business unit -> allowed
`agent://` ids, `TOKENFUSE_IDENTITY_STRICT=off|warn|enforce` gates the
key<->agent binding (403 `identity_mismatch` in enforce, a
`x-fuse-identity: would-block` header in warn), and a unit with
`budget_usd_month` gets the first budget above the run: a UTC-calendar-month
cap, reserve-then-settle like run budgets, tripping `402
unit_budget_exceeded` under `TOKENFUSE_MODE=enforce`. The trace gains a
server-resolved `unit` column (nullable-evolution), `focus-export` gains
`x_unit`, breaker events gain `data.unit`, and the Cloud gains `GET
/v1/units` (per-unit aggregation, unmapped spend visible as `unassigned`),
`POST /v1/units/{id}/budget` (audited central override) and `GET
/v1/unit-budgets` (polled by every gateway, replace-all). Honest limits,
stated in docs/20 and the README: unit counters are per-gateway-process
(restart resets them; the raft ledger deliberately does not grow this
dimension), and with client keys off the strict check has nothing
authenticated to gate. Still next, re-checked 2026-08-05: per-key budgets
(nothing in `crates/` keys a budget on `key_id`; #134's `GET /v1/keys` is a
lifecycle report, not a cap), threshold alerts per unit (#152 put a threshold on
the bus for RUNS only), and fleet-consistent unit caps. Dashboard grouping by
unit is done: the Business units card landed in #129 and gained month-to-date
comparison in #132.

## Status by component

| Component | State | Notes |
|---|---|---|
| Workspace + tooling | ✅ done | Cargo workspace, `rust-toolchain.toml`, rustfmt, GitHub Actions CI. Nine jobs, not the three this row used to name: `fmt · clippy · test`, `python sdk`, `js sdk`, `openapi spec`, `dashboard (Next.js)`, `cluster (raft HA)`, `security (cargo audit)`, `radar (eBPF build)`, `cloud apns (feature build)`. The first of those also runs the five script gates listed in the row below. |
| `crates/core` — money | ✅ done | Integer microdollar type, tested |
| `crates/core` — pricing | ✅ done | Per-Mtok prices, cache priced separately, overflow-safe, fallback for unknown models |
| `crates/core` — ledger | ✅ done | Reserve → settle, atomic under concurrency (test proves no oversubscription) |
| `crates/core` — policy | ✅ done | shadow/warn/enforce modes; per-step + max-steps rules; records "would block" in shadow |
| `crates/gateway` — HTTP skeleton | ✅ done | axum server, `/healthz` + `/v1/messages`, estimate → enforce → forward → settle, 402 budget contract, shadow/warn/enforce, `x-fuse-*` response headers. The unmanaged pass-through (no `x-fuse-run-id`) is opt-in since 2026-08-06: unset, a call the gateway cannot account for is refused with `400 metering_required`, and `TOKENFUSE_REQUIRE_RUN_ID=0` restores it |
| Gateway — real forwarding + SSE passthrough | ✅ done | `HttpProvider` (reqwest/rustls) streams chunks through; `UsageParser` extracts usage from Anthropic + OpenAI SSE and non-stream JSON; settle at end-of-stream. `TOKENFUSE_UPSTREAM` selects the real provider; the stub needs `TOKENFUSE_ALLOW_STUB=1` and the process refuses to start with neither (#141). Verified live. |
| Latency benchmark (p99 < 3 ms) | ✅ done | `examples/bench.rs`; decision path **p99 0.38 µs**, full in-process request **p99 4.67 µs** — ~3 orders under target. See BENCHMARKS.md |
| Client-cancel settle guard | ✅ done | `SettleGuard` owns a call's run and unit reservations from the moment the first is taken and decides on Drop by the call's outcome state (invariant 50, 2026-09-18): a cancel or upstream error after a 2xx settles the estimate (or the usage reported before the break), a refusal settles what the provider reported or zero, a call never handed to the provider is released, and a call the provider held when the client left keeps its reservation outstanding as retained exposure, listed on `GET /v1/runs`, never written off at zero. Until 2026-09-18 the guard existed only on the streaming path after the provider had answered: a cancel during `send` or during the buffered body read leaked both reservations (F03 of the 2026-09-18 money-path review), and a 2xx whose body broke settled zero on both (F04). |
| Loop detection | ✅ done | `crates/core/loops.rs`: identical-tool-call + no-new-call + ping-pong (from the request's own message history, each call compared with what it returned) + context-growth (per-run tracker, from 8,000 tokens). Invariant 165. Wired in: enforce → `402 loop_detected`, shadow/warn → `x-fuse-would-block` header. Verified live. |
| Observability API | ✅ done | `GET /v1/runs` (list runs, spend, %, killed) + `POST /v1/runs/{id}/kill` (hard stop, any mode). Backs the TUI and any caller of the kill endpoint |
| `tokenfuse top` TUI | ✅ done | ratatui / crossterm live view: runs table, spend/budget bars, %, steps, select + kill (`k`), refresh, quit. `tokenfuse top` subcommand; polls `/v1/runs` |
| Python SDK | ✅ done | `sdk/python` — dependency-free helpers: `run_headers`, `gateway_url`, and typed exceptions (`BudgetExceeded`/`LoopDetected`/`PolicyViolation`/`Killed`) via `raise_for_fuse`/`check_response`. Own CI job (pytest, 9 tests) |
| Parquet trace sink (`tokenfuse sql`) | ✅ done | `sink.rs`: settled calls → rotating Parquet segments (opt-in via `TOKENFUSE_DATA_DIR`; `NullSink` default). `sqlq.rs` + `tokenfuse sql "…"` query the trace with DataFusion. Verified live end-to-end. **Per-instance segment names** (Wave-2 hardening, #104): segments are `calls-<instance>-<seq:08>.parquet`, where `<instance>` is a per-process pid+start-nanos token: before this, `seq` started at 0 in every process, so two gateways sharing one `TOKENFUSE_DATA_DIR` (an HA cluster's nodes, or a restarted process) both wrote `calls-00000000.parquet` and clobbered each other's trace. Readers enumerate by the `.parquet` extension, not by parsing `seq`, so the wider filename is transparent to `focus-export`/`outcomes`/`sql`. |
| Semantic cache (Ring 1.1) | ✅ done | `crates/core/cache.rs`: hard-partition + cosine similarity, entity-guard, length-ratio guard, TTL, FIFO eviction; pluggable `Embedder`. Wired for non-streaming tool-free calls; `TOKENFUSE_CACHE=off\|shadow\|on`. On-hit serves `$0` with `x-fuse-saved-usd`. Verified live. |
| Cache ONNX embedder | ✅ done | Optional `onnx` cargo feature: real multilingual-e5-small embeddings via `fastembed`/ort (`TOKENFUSE_CACHE_EMBEDDER=onnx`). Default stays `HashEmbedder` (dep-free); CI builds default only. Compiles + clippy-clean with the feature. |
| Agent firewall / taint (Ring 3.1) | ✅ done | `crates/core/taint.rs`: tools → labels/capabilities, monotonic per-run taint, rule eval. Gateway accumulates taint from `X-Fuse-Taint` + tool history; a model tool call needing a capability denied under the run's taint → `403 taint_blocked` (enforce) or `x-fuse-taint` note (shadow). `TOKENFUSE_FIREWALL=off\|shadow\|enforce`. SDK gains `TaintBlocked`. |
| DLP secret scanning (Ring 3.2) | ✅ done | `crates/core/dlp.rs`: pattern detectors (AWS/OpenAI/Anthropic/Google/GitHub/Slack keys, JWT, private key, Bearer) with overlap-dedup + redaction. Gateway scans the outgoing prompt; `TOKENFUSE_DLP=off\|shadow\|mask\|block` → `403 dlp_blocked`, masks to `[REDACTED:kind]`, or flags via `x-fuse-dlp`. **`block` when unset since 2026-08-06** (`off` restores the old default). Pattern-based, so it catches carelessness and not intent: a secret with no distinctive prefix, or one split across the text, passes, which is measured in VALIDATION.md and said in the README. SDK gains `DlpBlocked`. Opt-in PII masks (`TOKENFUSE_DLP_PII=off\|shadow\|mask\|block`, default `off`, switched independently of `TOKENFUSE_DLP`): `pii_email`, Luhn-gated `pii_card`, intl-only `pii_phone`. Verified live. |
| OTel export (W9) | ✅ done | `gateway/otel.rs`: one OTLP/JSON span per call over HTTP (`gen_ai.*` + `tokenfuse.*` attrs; one trace per run) to `TOKENFUSE_OTLP_ENDPOINT`. `TeeSink` composes it with the Parquet trace. No heavy OTel deps; default off. Verified live against a mock collector. |
| WASM policies (W5) | ✅ done | Optional `wasm` cargo feature: custom policy modules run in a `wasmtime` sandbox with a fuel limit. Scalar ABI `evaluate(est,spent,budget,step,taint_bits)->0/1/2`; block → `402 wasm_policy`. `TOKENFUSE_WASM_POLICY=<path>` (.wasm/.wat). Fail-open. Default build excludes it; compiled/tested/clippy-clean + verified live with a `.wat` policy. |
| MCP credential-broker | ✅ done | `tokenfuse mcp-broker` — a JSON-RPC proxy the agent's MCP client points at. On `tools/call` it fills `{{secret:NAME}}` handles in the arguments and `_meta` from a vault with real secrets **at the boundary** (secret never in the LLM prompt/trace/agent memory); on `tools/list` it runs the poisoning scanner (`off\|warn\|block`). Pure core in `tokenfuse-core::secretbroker` (`SecretVault` + `inject_secrets`, unit-tested); gateway `mcpbroker.rs` + `tests/it/mcp_broker.rs` (handle→real secret reaches a stub upstream; poisoned list blocked). Config: `TOKENFUSE_MCP_{UPSTREAM,SECRETS,SCAN,ADDR}`. |
| MCP broker — DLP + redaction + stdio | ✅ done | DLP on outgoing args + **redaction of secrets in responses** (`TOKENFUSE_MCP_DLP`), rug-pull lockfile (`TOKENFUSE_MCP_LOCK`), and a **stdio** transport (`mcp-broker --stdio`, newline-delimited JSON-RPC, logs to stderr) sharing `process()` with HTTP. Opt-in PII masks (`TOKENFUSE_MCP_DLP_PII=off\|shadow\|mask\|block`, default `off`): `pii_email`, Luhn-gated `pii_card`, intl-only `pii_phone`. Tests: dlp-block, rug-pull-block, response-redaction. |
| MCP scanner + lockfile (Ring 3.3 / S6) | ✅ done | `crates/core/mcp.rs`: parse `tools/list`, fingerprint tools, scan descriptions for poisoning (injection phrases, zero-width chars), and diff vs a lockfile → **rug-pull** detection. `tokenfuse mcp-scan <tools.json> [--lock f] [--write-lock]`. Verified live. (Live credential-broker proxy = follow-up, needs MCP transport.) |
| eBPF Radar (W1) | ✅ done | `crates/radar` (+ nested `radar-ebpf`, aya): eBPF on `sys_enter_connect` reports every outbound TCP connection (pid/comm/ip:port) and flags LLM providers + local Ollama/vLLM — **zero app config**. Linux-only; excluded from default workspace, own CI job. **Built & run live on a Hetzner Ubuntu 24.04 VPS (kernel 7.0)** — flagged real Anthropic/OpenAI + Ollama traffic, ignored non-LLM. |
| Backtesting (W6) | ✅ done | `crates/core/backtest.rs`: replay a candidate policy (per-run/per-step budget, max-steps) over the Parquet trace → runs/calls blocked + `$ saved`. `tokenfuse backtest --budget … --max-steps …`. Verified live (saved 50% on a demo trace). |
| Hierarchical sub-agent budgets | ✅ done | `X-Fuse-Parent-Run-Id` links a run to its parent; `reserve`/`settle` roll a sub-agent's spend up the ancestor chain and check every level (all-or-nothing). A child that fits its own budget is still blocked by a tighter parent → `402 budget_exceeded` naming the parent. Since 2026-09-17 (invariant 49): a reservation carries the chain it was admitted against and settles exactly once; a child naming a parent the gateway has not opened is refused with 402 in enforce (a would-block in shadow and warn) unless a Cloud budget names the parent; a parent is never changed and is adopted only before any admission (400 otherwise); a walk that reaches the 64-ancestor cap refuses rather than truncates; the raft ledger keeps the older walk (compiled out of every shipped image). |
| HA cluster / raft (W7) | ✅ done | `crates/cluster` (openraft, storage-v2): the budget ledger replicated across N nodes. `Reserve`/`Settle` are raft log entries, so the affordability check is **linearized** — no cross-node double-spend — and budgets survive a node crash (quorum commit). Reference in-memory storage. `cargo run -p tokenfuse-cluster` demos a 3-node cluster: over-budget reserve denied by consensus, spend read back from a **follower**. Excluded from default workspace; own CI job. |
| Cluster — HTTP transport | ✅ done | `net_http.rs` (HTTP `RaftNetwork`, JSON-over-HTTP via openraft `serde`) + `server.rs` (axum per-node server: `/raft/*` peer RPCs, `/mgmt/init`, `/mgmt/metrics`, `/api/write`, `/api/read/{run}`) → clusters form **across processes/machines**. `tokenfuse-cluster serve --id N --http … --peers …` runs one node; `demo-http` spins 3 over real sockets. 2 HTTP integration tests (form over `:0`, deny over-budget by consensus, follower read; leader-forward). |
| Gateway↔cluster integration | ✅ done | Async `LedgerBackend` trait (`ledger_backend.rs`): `LocalLedger` (default, wraps in-process `Ledger` — no behavior change) or `RaftLedger` (`raft_ledger.rs`, feature `cluster`) which co-locates a raft node so budgets are enforced by consensus across gateways. Hot path refactored sync→async (`open`/`reserve`/`snapshot` await; `settle` stays sync fire-and-forget so `SettleGuard::drop` is unchanged). Configured via `TOKENFUSE_CLUSTER_*`; fails open on consensus outage. Gated tests (`tests/cluster_backend.rs`): enforce/deny/settle + parent-budget. Default gateway 35 tests still green. |
| Cluster — auth + TLS | ✅ done | **Auth:** `TOKENFUSE_CLUSTER_TOKEN` shared secret — all endpoints except `/healthz` require `Authorization: Bearer <token>` (axum middleware), threaded through peer RPCs, admin/app `Client`, leader-forwarded writes, and the gateway. **TLS:** native HTTPS via rustls/axum-server (`TOKENFUSE_CLUSTER_TLS_CERT`/`_KEY` or `serve --tls-cert/--tls-key`); rustls client with optional self-signed CA trust (`TOKENFUSE_CLUSTER_CA`). Both off by default (dev). Tests `cluster_token_secures_endpoints` + `serves_over_https_with_token`. |
| Cluster — membership changes | ✅ done | Nodes join/leave a running cluster: `/mgmt/init-single`, `/mgmt/add-learner {id,addr}`, `/mgmt/change-membership [ids]` (+ `HttpNode` + `Client` methods). A runtime-added node's address travels in the replicated membership (`BasicNode.addr`), so the HTTP network reaches it (falls back to the bootstrap peer map). Test `membership_grow_add_learner_then_promote` (single voter → add learner over HTTP → promote → write replicates to the new node). |
| Cluster — durable storage (redb) | ✅ done | `crates/cluster/src/redbstore.rs`: `RedbLogStore` + `RedbStateMachineStore` implement the openraft storage-v2 traits over [redb](https://docs.rs/redb) (embedded, pure-Rust, ACID; one file per node, no C deps). Writes commit before returning, so budgets survive a **process restart**, not just a node crash. `HttpNode::build_durable(id, peers, dir)`; gateway env `TOKENFUSE_CLUSTER_DATA_DIR`. Read side shared via a `LedgerReader` trait (in-memory or redb). Test `budgets_survive_a_restart` (write → drop → reopen same dir → still there). In-memory backend remains the default. |
| Cluster — hierarchical budgets + steps | ✅ done | The replicated SM models `parent` chains and per-run `steps`, mirroring `tokenfuse-core::Ledger`: `Reserve` fits the run **and every ancestor** (all-or-nothing), rolls up the chain, and names the `blocked_run` on denial; `Settle` rolls up too. So sub-agent budgets (`X-Fuse-Parent-Run-Id`) are enforced in cluster mode, not just locally. In-process test `subagent_reserve_rolls_up_and_parent_budget_blocks` + gateway `raft_backend_enforces_parent_budget`. |
| Container image + GHCR | ✅ done | Multi-stage `Dockerfile` (rust build → debian-slim runtime, non-root, CA roots) + `.github/workflows/release.yml` publishes to `ghcr.io/taipanbox/tokenfuse` on tags / manual dispatch via the built-in `GITHUB_TOKEN`. `docker run -p 4100:4100 -e TOKENFUSE_UPSTREAM=<provider> ghcr.io/taipanbox/tokenfuse` runs anywhere, **no dedicated server** (`TOKENFUSE_ALLOW_STUB=1` instead of the provider for an offline try; with neither, the process refuses to start rather than meter invented usage). Dockerfile takes `--build-arg FEATURES=…`; the release matrix also publishes **`tokenfuse:cluster`** (built with `--features cluster` — raft HA + durable redb baked in) and `tokenfuse-control-plane`. |
| Portable benchmark harness | ✅ done | `bench/` (mock upstream, wrk scripts, `run.sh`, README) reproduces the networked latency benchmark on any Linux box; `.github/workflows/bench.yml` runs it in GitHub Actions (manual). Rescued the ad-hoc VPS files into the repo. Radar's live output preserved at `crates/radar/sample-output.txt`. |
| `TOKENFUSE_MODE` enforcement toggle | ✅ done | Binary reads `TOKENFUSE_MODE=shadow\|warn\|enforce` at startup (default shadow). The Docker image can now actually block (402), not just observe. Verified live on a VPS: enforce → 402 over budget. |
| Hosted Cloud v1 (control plane + dashboard) | ✅ done | `crates/cloud` (Rust/axum, single static binary — **ported from Go**, ADR-7, PR A1–A5): ingests gateway telemetry (`POST /v1/ingest`, Bearer org-key), serves per-org aggregates (`/v1/runs`, `/v1/summary`), mutations (`kill`/`budget` admin-only) + poll endpoints (`/v1/kills`, `/v1/budgets`), `/v1/alerts`, and an embedded live dashboard (`/`). RBAC (`key:org[:role[:site]]` since invariant 65, 2026-09-26 - admin/viewer/ingest, an unrecognised role→403), durable JSON snapshot + autosave (`TOKENFUSE_CLOUD_DATA`), CORS. Covered by `cargo test --all` (21 tests when this row was written; the current figure is in Test status and is the only one gated); image `tokenfuse-control-plane` from `crates/cloud/Dockerfile`. The Go plane was deleted in the cutover. |
| Cloud Next.js dashboard | ✅ done | `cloud/dashboard` (Next.js App Router, TS, static export): connect form (base URL + org key), summary cards, spend-by-run chart, runs table with **Kill** + **Budget** actions, 3 s auto-refresh. Talks to the control plane from the browser; control plane sends CORS headers. Built to static files, served by nginx → `ghcr.io/taipanbox/tokenfuse-dashboard`, in `docker compose` on `:3000`. Own CI job `dashboard` (npm ci + next build). The embedded vanilla-JS dashboard remains for a zero-deploy quick look. |
| Cloud durable store | ✅ done | Control-plane state (org→run aggregates, kills, budgets) persists across restarts: `TOKENFUSE_CLOUD_DATA=<path>` loads a JSON snapshot on startup and autosaves every 2 s (atomic tmp+rename), zero external deps. Distroless image ships a non-root-owned `/data`; compose mounts a `cloud-data` volume. Test `persistence_round_trip` (it was `TestPersistenceRoundTrip` here until 2026-08-06, a Go name for a test that has been Rust since the cutover). SQL/columnar (Postgres/ClickHouse) for scale is a drop-in behind the same `Store`. |
| Gateway naming: `GET /v1/gateways` (2026-09-26, invariant 65) | ✅ done | A key spec's optional 4th segment (`key:org:role:site`) binds it to one site; `/v1/ingest` attributes every record in a push to the CREDENTIAL's site, never anything the body names, folding into the literal `"unnamed"` bucket for an unbound key. `GET /v1/gateways` (`GatewayAgg`) reports each site's spend, calls, and `last_push_millis` (the plane's own clock - the figure a silent site is read from). A new `ingest` role may push telemetry and read like a viewer, but is refused like one on every mutation, so a remote site's key no longer needs to be `admin`. The dashboard gained a Gateways rail card (silent past 5 minutes) and a Site column on Runs. tokenfuse#296. |
| A quiet gateway still says it is alive (2026-09-26, invariant 66) | ✅ done | Measured on a two-site run: `GET /v1/gateways`' `last_push_millis` (invariant 65) is set by the Cloud's own clock and already counts an empty push as a heartbeat, but `CloudSink` only pushed when it had records, so an idle-but-healthy site and a dead one looked identical after five quiet minutes. `TOKENFUSE_CLOUD_HEARTBEAT_SECONDS` (default 30, `0` off, values under 5 clamped up with a warning) drives `CloudSink::spawn_heartbeat`, a background task that POSTs `{"records": []}` when nothing else has reached the Cloud in that long; real traffic shares the same clock (`Pusher::post` marks it on every accepted or refused answer), so under traffic no heartbeat is ever sent. A heartbeat is never queued and never replayed - a failed one is simply lost, and it is skipped outright while the retry queue (invariant 53) is draining, since the drain itself already proves liveness. tokenfuse#296's other half. |
| Cloud central budgets | ✅ done | Control plane: `POST /v1/runs/{run}/budget {budget_usd}` + `GET /v1/budgets`; dashboard **Budget** button per run. Gateway: `cloudsink::spawn_budget_poller` fetches `/v1/budgets` every 3 s → `AppState.cloud_budgets`; `proxy` `open_run` uses the cloud budget over the `x-fuse-budget-usd` header. Verified e2e: header `$999999` + cloud `$0.0001` → 402. Lets an operator tighten a runaway cap centrally. |
| Cloud kill-switch (kill from cloud) | ✅ done | Control plane: `POST /v1/runs/{run}/kill` + `GET /v1/kills` (per-org), `RunAgg.killed`; dashboard gains a per-run **Kill** button. Gateway: `cloudsink::spawn_kill_poller` fetches `/v1/kills` every 3 s and applies each id to the local kill set → the run is hard-stopped (`402 killed`) across the whole org fleet. `TOKENFUSE_CLOUD_URL` is now a base URL. Verified e2e: kill in cloud → gateway returns 402 `killed`. |
| Gateway → Cloud telemetry (`CloudSink`) | ✅ done | `crates/gateway/src/cloudsink.rs`: batches settled `CallRecord`s and POSTs them async (periodic flush; since #294 a push that cannot reach the control plane is queued, 10,000 records, oldest dropped first, and replayed in order, invariant 53; since #295 every record carries the unit's `owner`, invariant 54; since #293 the unit ledger seeds its month from `/v1/units` at startup, invariant 52) to the control plane; `TOKENFUSE_CLOUD_URL` + `TOKENFUSE_CLOUD_KEY`, composed via `TeeSink`. `CallRecord` gained `Serialize`. Verified end-to-end: 3 calls → Cloud shows 3 runs / $0.0315. `cloud/docker-compose.yml` runs the whole stack (`docker compose up`). |
| Cloud RBAC + budget alerts | ✅ done | Control plane keys are now `key:org[:role]` with roles `admin` (default) / `viewer`; reads + ingest work for any valid key, **mutations** (kill, set-budget) require `admin` → `403` for a viewer, `401` for an unknown key. `GET /v1/alerts` flags runs that spent ≥ a fraction of their central budget (`TOKENFUSE_CLOUD_ALERT_PCT`, default 0.8, or `?pct=`); the embedded dashboard shows an alert count + ⚠ on near-budget rows. Tests, in Rust since the ADR-7 cutover and named here so the row can be checked: `viewer_can_read_but_not_mutate`, `parses_org_and_role`, `alerts_only_fire_over_threshold`. (#51) |
| Cluster mutual TLS | ✅ done | On top of server TLS + bearer token: `TOKENFUSE_CLUSTER_MTLS_CA` makes a node **require** a CA-signed client cert from every peer (rustls `WebPkiClientVerifier`, `server::serve_mtls`); each node presents its own cert via `TOKENFUSE_CLUSTER_CLIENT_CERT/_KEY` (reqwest `Identity`). Cryptographic peer auth — an unauthenticated TCP client can't complete the handshake. Also `serve --mtls-ca …`. Test `serves_over_mutual_tls`. (#52) |
| Security-hardening pass | ✅ done | Request-body size limit on the gateway + MCP-broker routers (`DefaultBodyLimit`, `TOKENFUSE_MAX_BODY_BYTES`, default 16 MiB); upstream **connect** timeout (`TOKENFUSE_UPSTREAM_CONNECT_TIMEOUT_SECS`, no whole-request timeout so SSE streams aren't cut); a `cargo audit` CI job (workspace + cluster); optional **wasmtime 27→43** clearing 15 advisories (2 critical, `wasm` feature is off by default). Threat model + trust boundaries + the deliberate fail-open rationale documented in [docs/13](docs/13-security-hardening.md). (#53) |
| Published to package registries | ✅ done | The `tokenfuse` name is claimed and **published** on all three registries (v0.3.0): **npm** `npm install tokenfuse` (`sdk/js`), **crates.io** `cargo add tokenfuse` (umbrella crate `crates/tokenfuse`), **PyPI** `pip install tokenfuse-sdk` (`sdk/python`; the plain `tokenfuse` name is blocked on PyPI by the unrelated existing `token-fuse`, so the distribution is `tokenfuse-sdk` while the import stays `import tokenfuse`). Publish tokens were revoked after use. Domain `tokenfuse.dev` is the only remaining name to claim (owner action). |
| Cloud: OpenAPI, live stream, signed device mutations | ✅ done | The control-plane work that finished `crates/cloud` after the Go→Rust port (A1–A5, recorded above). **A6**: OpenAPI 3.1 via `utoipa`: `GET /openapi.json` + an `--openapi` dump, with a CI `openapi` job that regenerates and validates the spec. **A7**: live data, SSE `/v1/stream` and the burn-rate series at `/v1/series`. **A8**: a hardware-backed mutation path. A paired device registers a public key and signs `kill` / `budget` over a canonical string (ES256), verified server-side, and its device id is what lands in the audit trail as the actor. This is a *second* accepted path: an admin org key with no signature is the one the dashboard and the CLI use. **A9**: the alert pipeline. Store change events become alerts through a swappable `PushSender`, deduplicated per `(org, run, reason)` on a 10-minute window; the default sender is a no-op, so the pipeline costs nothing until one is configured. 42 tests. |
| Enterprise / compliance track (P3) | ✅ done | `crates/core/src/compliance.rs`: a machine-readable, honesty-first control catalog (`CATALOG`, 11 controls: `TF.BUDGET`, `TF.LOOP`, `TF.KILL`, `TF.DLP`, `TF.TAINT`, `TF.MCP.POISON`, `TF.MCP.RUGPULL`, `TF.MCP.EXPOSURE`, `TF.WASM`, `TF.AUDIT`, `TF.ACCESS`) mapped to external frameworks, each control graded `Enforced`/`Partial`/`Documented` rather than just claimed in prose (CLAUDE.md invariant #4: never over-claim). `compute_compliance` projects the catalog against the Parquet trace (+ optional `mcp-scan --json-out` findings) into a `ComplianceReport`; `tokenfuse compliance [--since/--until] [--json\|--markdown] [--scan-report f]` (`compliancecli.rs`) prints it, reusing the `tokenfuse sql`/savings trace loader. `mcp-scan` itself gains `--sarif` (`mcpreport::to_sarif` → minimal valid SARIF 2.1.0, severity→level) so findings ride the existing GitHub Action / code-scanning. Cloud: `GET /v1/compliance` projects the same catalog against the org's live decision + incident counts (`compute_compliance_from_counts`), readable by any role. **Was** `Feature::Compliance`-gated when this row was written; #125 removed plan entitlements from the product, so there is no gate on it now. Minimal OIDC bearer auth for the Cloud plane (`crates/cloud/src/oidc.rs`, `TOKENFUSE_CLOUD_OIDC_{ISSUER,AUDIENCE,JWKS,ORG_CLAIM,ROLES_CLAIM,ADMIN_ROLE}`): validates signature + `iss` + `aud` against a JWKS, `from_env()` returns `None` (feature off) unless issuer, audience, and JWKS are all configured. 19 tests in `compliance.rs`, 15 in `cloud/tests/it/oidc.rs`. (#91) |
| Compliance polish: signed audit manifest, dashboard tile, Breaker facade | ✅ done | `crates/core/src/audit.rs`: a hash-chained `AuditEntry` log (`append`/`verify_chain`, SHA-256 over `seq/ts/actor/action/subject/detail/prev_hash`) recording every control-plane mutation (kill, set-budget, incident-ack): tamper-evident, detects a broken link or a removed entry. `crates/cloud/src/audit_sign.rs` adds **external custody**: `GET /v1/audit/manifest` returns an ES256-signed (`p256`, server key from the `AUDIT_SIGNING_KEY_ENV`-configured signing key) manifest over the chain tip (`org`, `tip_seq`, `tip_hash`, `entry_count`, timestamp) a regulator can verify independently without trusting the store; absent a signing key the endpoint 404s (not 500). The Next.js dashboard (`cloud/dashboard/app/page.tsx`) gains a **"Saved this month"** tile fed by `GET /v1/savings` (blocked $ · cache $ · N budget breaks), mirroring the embedded dashboard; an absent response is swallowed so the rest of the page still refreshes. That was written as "402/gated on a free plan" and stopped being true when plan entitlements were removed (#123, #125): there are no plans, so the only case left is a plane older than the endpoint. `proxy.rs`'s real 402 path is rewired onto the `breaker_error_response` facade (invariant #2, the byte-for-byte golden regression test). 10 tests in `audit.rs`, 6 in `cloud/tests/it/audit_manifest.rs`. (#92) |
| `tokenfuse focus-export` (FinOps FOCUS export) | ✅ done | `crates/gateway/src/focusexport.rs`: `tokenfuse focus-export --traces <dir-or-glob> --out <file.csv> [--from/--to RFC3339]` reads the Parquet trace via the same DataFusion path as `tokenfuse sql` and emits a FOCUS 1.2-style CSV (FinOps Open Cost & Usage Specification, one row per call) so a FinOps team can load agent spend into the tooling they already use for cloud spend. Every column is sourced from the actual `calls` schema: nothing synthesized; columns with no matching field yet (`x_parent_run_id`, `x_outcome`) are emitted empty via the same `COALESCE`-for-schema-evolution pattern the rest of the trace reader uses, so a pre-P3/P4 trace file without those columns still reads. Blocked calls are included as `$0` rows. Read-only: never touches the enforcement hot path. (#97) |
| Agent-event exporter + delegation chain + `parent_run_id` | ✅ done | `crates/core/src/agent_event.rs`: the NDJSON envelope, severity mapping, and fail-open file writer for the shared **agent-passport** `taipanbox.dev/agent-event/v0.2` schema, used by both the gateway (per-request: `breaker_tripped`/`dlp_block`/`taint_block`) and the Cloud plane (the P2 fleet-aggregate incidents). Gateway side in `crates/gateway/src/events.rs`, opt-in via `TOKENFUSE_EVENTS_PATH`, zero-cost when unset, fail-open (logs a warning, never crashes the gateway) when set, and never fabricates an `agent_id` (skips the event instead, per CLAUDE.md invariant #6). `x-fuse-on-behalf-of` captures a delegation chain per call, and `X-Fuse-Parent-Run-Id` is now threaded all the way into the Parquet trace as `parent_run_id` (nullable-read schema evolution), both later consumed by `focus-export`'s `x_parent_run_id` column. Each NDJSON line now also carries the SPEC 6.5 `prev_hash` chain: one file is one chain, resumed across restarts; verify with `agent-conform -chain`. (#98) |
| Outcome tags + `tokenfuse outcomes` | ✅ done | `crates/core/src/outcomes.rs`: a per-call `X-Fuse-Outcome` header captured verbatim into the trace (`sink::CallRecord.outcome`) with **no run-level state built on the hot path**: `compute_outcomes` is a pure post-processing pass over loaded trace rows that resolves a run's outcome as the **last non-empty tag in step order** (`step`, not `ts_millis`: a fast local run can share a millisecond but never a step), so a later re-tag (`escalated` → `case_resolved`) wins over an earlier one. `tokenfuse outcomes --traces <dir> [--from/--to] [--json]` (`outcomescli.rs`) reports per outcome tag: runs, total settled cost, mean cost/run, calls, blocked calls, plus an `(untagged)` row for runs that never sent the header. Answers "what does one resolved case cost" for FinOps. Read-only, reuses the `tokenfuse sql`/`focus-export` DataFusion loader. (#99) |
| `tokenfuse run-cost` (a run by its components) | ✅ done | `crates/core/src/runcost.rs` adds, `focusexport::parts_of` splits: the recorded cost of one run and of each step as input, cache reads, cache writes by lifetime, output, unmetered calls and guardrail charges, exact to the microdollar, with the estimate of tool results beside it and its coverage. JSON schema `taipanbox.dev/tokenfuse-run-cost/v1`, described in `docs/run-cost.md`; the published trace and answers are `contracts/fixtures/run-cost/` (invariant 182). Read-only. |
| Post-v0.3.0 fixes: auth header, cluster panic, price book | ✅ done | Three independent one-file fixes. **(1)** `crates/gateway/src/provider.rs` now forwards `x-api-key` (Anthropic's native auth header) in `FORWARD_HEADERS` alongside `authorization`; without it every real Anthropic call 401'd (#100). **(2)** `crates/gateway/src/proxy.rs`: the pre-reserve budget `snapshot()` no longer `.expect()`s a just-opened run: `RaftLedger::snapshot` is a local, eventually-consistent read (`sm.read_run`) that can legitimately race the just-committed `open_run` write on a follower node under burst load, so a `None` now falls back to the true zero/fresh `RunSnapshot` instead of panicking the request task; enforcement itself is unaffected since the real check (`ledger.reserve`) still goes through raft consensus. Reproduced live with a concurrent fresh-run burst fired at a follower in `tests/cluster_backend.rs` (#101). **(3)** `crates/gateway/src/pricebook.rs`: exact price-book entries (input/output/cache read/cache write per Mtok) for `claude-haiku-4-5`, `claude-sonnet-4-5`, `claude-opus-4-5`, `gpt-4o`, `gpt-4o-mini`, `o1`: these were falling through to the conservative generic fallback (`x-fuse-price: fallback`), mis-sizing the pre-call reserve estimate; pulled out of `main.rs` into its own unit-tested module so a units mistake (the classic 1e6 error) is caught by a sane-range assertion rather than shipped (#102). |
| Model router (Wave-2 governance) | ✅ done | `crates/gateway/src/router.rs`: picks the cheapest model that still meets a task's declared quality tier before the request is priced/reserved/forwarded (`proxy::messages`, wired between `parse_request` and `estimate_cost`), an optimization, not a guardrail, so the savings must be attributable on their own. `TOKENFUSE_ROUTER=off\|shadow\|on` (default off); rules from `TOKENFUSE_ROUTER_RULES` (a JSON task-class table) or the built-in defaults, with an unreadable/malformed table failing open to the defaults plus a warning (never a hard error). "Never routes up" is an oversimplification: the precise rule is the cheapest candidate that clears the class's required tier, so a caller explicitly requesting *below* the required tier is still routed to a pricier-but-sufficient model (tested end-to-end). Response header `x-fuse-router`: `<model>=kept`, `<from>-><to>` on an applied rewrite, or `would-<from>-><to>` in shadow mode. Router savings are booked as their own dimension in `compute_savings`, split from cache savings so a FinOps report doesn't conflate the two. Hardened to never panic building the header on a malformed model string (#106). Design + invariants in [docs/19](docs/19-wave2-governance.md). |
| Wardryx policy hook (PEP/PDP, Wave-2 governance) | ✅ done | `crates/gateway/src/wardryx.rs` + `proxy.rs`: TokenFuse is the PEP (Policy Enforcement Point): on the request path, after the WASM policy check and before `reserve()`, it calls an external [Wardryx](https://github.com/TAIPANBOX/wardryx) PDP's `/v1/decide` with a decision context (agent id, on-behalf-of chain, tool set, declared domains, step count, estimated cost, approval token) and acts on the verdict: `allow` proceeds, `deny` → `403` + `x-fuse-wardryx: deny`, `hold` → `403` + `x-fuse-wardryx: hold` + `x-fuse-approval-id` (stateless: the caller resubmits with `x-fuse-approval-token` once approved out of band; TokenFuse never parks the connection). `TOKENFUSE_WARDRYX_MODE=off\|shadow\|enforce` (default off, forced off without `TOKENFUSE_WARDRYX_URL`); `TOKENFUSE_WARDRYX_FAILMODE=open\|closed` covers PDP timeouts/outages (default closed under `enforce` since 2026-10-17, invariant 117; open otherwise). Gates on tools the request **declares** (`tools[]`, via `taint::declared_tool_names_in`), not only invoked ones, so a `deny_tool` fires before the model can emit the forbidding call (#103). A short-TTL decision cache (`TOKENFUSE_WARDRYX_CACHE_TTL_MS`, default 3000) only ever stores a verdict the PDP itself marked `cacheable`; request-specific policies (`max_steps`/`allow_domains`/`require_human_above_usd`) come back `cacheable:false` and a `hold` is never cached, keyed on `(agent_id, sorted tool-set hash, attestation_method)`; attestation is part of the key so a cacheable `deny_if_unattested` verdict can never leak across attestation states within the TTL (#110). 14 tests in `tests/it/wardryx.rs`. Design + invariants in [docs/19](docs/19-wave2-governance.md). |
| Cloud incident replay + regulator evidence pack (Wave-2 governance) | ✅ done | `crates/cloud/src/replay.rs` + `http.rs`: `GET /v1/replay/{run}` reconstructs one run's ordered timeline by reading (never writing) the agent-event NDJSON file at `TOKENFUSE_CLOUD_REPLAY_EVENTS`, joined with the run's incidents and any audit-chain entries naming it as `subject`; unset, missing, or a corrupt line is tolerated (`configured:false` or a malformed-line count, never a panic), and a run belonging to a different org 404s exactly like an unknown one (never leaks existence across orgs). `GET /v1/compliance/evidence` grades every catalog control against **this org's live decision + incident + audit evidence** (`EvidenceStatus::Enforced\|Partial\|Documented`, decided per-org, not a static catalog claim) across three regulator-facing sections (EU AI Act, US Federal Reserve SR 11-7 model-risk management, and SOC 2), plus whether the org's own audit chain currently verifies end-to-end. Both endpoints are read-only and additive (no enforcement or stored-state change), and never expose `tokenfuse-core` types directly (invariant #3, cloud-local `*Schema` DTOs only). 4 tests in `cloud/tests/it/replay.rs`, 3 in `cloud/tests/it/compliance_evidence.rs`. Hardened + documented in [docs/19](docs/19-wave2-governance.md) (#104). |
| Post-v0.4.0 correctness: devkey admin, cache partition, dead budget bypass | ✅ done | Three unrelated fixes with one shape: each was silent in production. **#114**: `crates/cloud/src/keys.rs::parse_keys()` inserted a hardcoded `devkey -> org=default, role=admin` credential whenever the key config parsed to nothing, so a plane started with an empty or malformed `TOKENFUSE_CLOUD_KEYS` accepted `Bearer devkey` as an **admin** and said nothing. **#115**: the semantic cache's hard-partition key dropped the system-prompt dimension for Anthropic's array-shaped `system` field (`system_text()` in `proxy.rs` handled only the string form), so two requests with different system prompts could share a partition. **#116**: `Mode::Enforce`'s budget gate carried an `Err(BudgetError::UnknownRun) => reserve_unchecked(..)` arm, an unconditional bypass. Traced dead on both backends rather than assumed dead, and changed to fail **closed** through the same `breaker_error_response` path as the sibling `Exceeded` arm, since `BudgetError`'s two variants must stay exhaustively matched. |
| Client credential identity (`key_id`) | ✅ done | `crates/gateway/src/clientkeys.rs`: the gateway resolves the `x-fuse-key` header to a stable, **server-side** `key_id` recorded on every `CallRecord`. Identity and nothing else: no budget is enforced against it in this slice. The distinction is the point and is load-bearing for everything above the run: `agent_id` is a header the caller writes, so it is sound for attribution a cooperating fleet reports about itself and unsound as a budget key, which a caller could move off simply by sending a different one. `""` when client keys are not configured, which is every deployment that has not opted in (#119). |
| Findings from other planes (`POST /v1/findings`) | ✅ done | `crates/cloud`: the control plane accepts a detection **another service** made and files it as an incident, carrying two optional fields that record who detected it and how, so a fleet view can hold evidence this plane did not produce without pretending it did (#120). |
| Free and open source: plan gating removed | ✅ done | The product shape settled, and the record has to show the reversal rather than only the destination. #122 built an observe-only free tier (`Plan::Free` served fleet reads, everything acting or advanced stayed paid, plus `/v1/me`, inert dashboard buttons and an upgrade banner). **#123 reverted it**: TokenFuse is free and open source, and the paid, secured control room over the whole stack is a separate product. #125 then removed the P2 plan-entitlements machinery outright, #127 and #142 cleared the remaining paid-Cloud wording and the upgrade prompt the gateway still printed. Nothing named `entitlements`, `Plan::` or `Feature::` survives in `crates/cloud/src/` (checked 2026-08-05). Same PR hardened the money plane: the control plane binds `127.0.0.1` by **default** (`TOKENFUSE_CLOUD_HOST`), and a non-loopback bind logs that it is now reachable from the network rather than doing it quietly (#123). A static sample-data dashboard preview landed alongside (#124). |
| Identity map: key ↔ agent ↔ unit, monthly unit budgets | ✅ done | `crates/gateway/src/identitymap.rs` + Cloud: a declarative JSON map (`TOKENFUSE_IDENTITY_MAP`) binds `key_id -> business unit -> allowed agent:// ids`; `TOKENFUSE_IDENTITY_STRICT=off\|warn\|enforce` gates the key↔agent binding (403 `identity_mismatch` in enforce, an `x-fuse-identity: would-block` header in warn); a unit with `budget_usd_month` gets the first budget **above the run**, a UTC-calendar-month cap that reserves and settles like a run budget and trips `402 unit_budget_exceeded` under `TOKENFUSE_MODE=enforce`. The trace gains a server-resolved `unit` column, `focus-export` an `x_unit`, breaker events a `data.unit`. Cloud gains `GET /v1/units` (unmapped spend visible as `unassigned`), `POST /v1/units/{id}/budget` (audited central override) and `GET /v1/unit-budgets` (polled by every gateway, replace-all). Honest limits, stated here and in docs/20: unit counters are **per-gateway-process** so a restart resets them, the raft ledger deliberately does not grow this dimension, and with client keys off the strict check has nothing authenticated to gate (#128, docs/20). |
| Dashboard: Business units card | ✅ done | `cloud/dashboard/app/page.tsx`: per-unit rows with their monthly caps, `unassigned` shown as itself rather than hidden (#129). The card compares the **monthly** caps against month-to-date spend, not all-time: `/v1/units` rows carry `month`/`month_spent_microusd`/`month_calls` from a persisted ingest-time UTC-month fold mirroring the gateway's `unitledger` window, falling back to an explicitly labelled all-time figure against an older plane (#132). |
| Tool runs metric | ✅ done | Model-emitted tool calls counted per call through the whole accounting pipeline: `tokenfuse_core::pricing::Usage::tool_calls` at settle time, `CallRecord.tool_calls` (nullable-evolution, `None` when the response body never parsed, never a guess), Cloud aggregation, and a dashboard tile plus a per-run column. Observed-only by design: v1 enforces nothing on tool calls (#130, docs/21; tile comment resynced after the #130 × #131 cross-merge in #133). |
| Dashboard time-window honesty | ✅ done | "Spent today", "Saved this month" and "Spend by run · today" were relabelled to the all-time and run-lifetime figures they actually render, because `Store::summary` and `SavingsAcc` have no day or month boundary reset. An honest daily number needs a plane-side day-windowed rollup first, and the comment at the tiles says so rather than the label implying it already exists (#131). |
| Key lifecycle report (`GET /v1/keys`) | ✅ done | `crates/gateway/src/keysreport.rs`: a read-only report correlating the three places a `key_id`'s identity lives, so an operator or the console can tell a live key from a stale, unbound, dangling or long-removed one without grepping the trace by hand. Read-only: it reports, it revokes nothing (#134, I15). |
| MCP broker v2 + surface hardening | ✅ done | Three additive changes, each **off by default** so a broker with no new config behaves exactly as before: named upstreams (`TOKENFUSE_MCP_UPSTREAMS="name=url,.."`, selected per request by `X-Fuse-Mcp-Upstream`, no header meaning the default), a Wardryx policy gate on `tools/call`, and a `tool_call` audit record (#135, docs/23). Four defects on that surface were then fixed (#169): the policy gate could be switched **off by omitting one header**; the broker had no authentication of its own and widened its bind silently; rug-pull detection rested on `DefaultHasher`, whose values std does not promise to keep stable across releases, so a lockfile written by one build could stop comparing against another (legacy locks now report `Drift::LockNotComparable` rather than a false clean); and the poisoning scan read a tool's summary and none of its parameters. |
| OTel GenAI semantic conventions | ✅ done | `crates/gateway/src/otel.rs`: the LLM-call span now carries the current GenAI semconv set (`gen_ai.operation.name`, `gen_ai.system`, `gen_ai.request.model`, `gen_ai.response.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`), so a semconv-aware backend recognises it as an LLM call instead of an anonymous HTTP span (#137). |
| The gateway refuses to invent usage | ✅ done | With no `TOKENFUSE_UPSTREAM` the gateway answered every request from `StubProvider` (canned body, fixed 1000 input / 500 output tokens) and the ledger metered that as real spend: fabricated answers and fabricated money, both plausible, both riding the same audit trail as the real thing. Found on a live five-node Kubernetes cluster whose manifest had simply not set the variable, where every call returned `200`, each was billed `$0.0035`, and nothing warned. The stub is now opt-**in**: `TOKENFUSE_ALLOW_STUB=1` keeps the offline dev loop and logs that every figure from then on is fictional; without it and without an upstream the process exits 2 and prints both ways forward (#141). |
| Incidents that mean what they say | ✅ done | `budget_threshold` and `run_killed` reach the shared agent-event bus (#152). Then the detectors were audited against their own names, which is where CLAUDE.md invariants 7 to 10 come from: `budget_exhausted` fires on a budget block rather than on any spend-avoiding block, after a live cluster raised a High incident saying a run with no budget had exhausted it (#153); a working breaker stopped being a critical event (#154); the two refusals with no event of their own (a unit's monthly cap, a local policy or wasm deny) got `unit_cap_exceeded` and `policy_deny`, which is what made lowering the generic event honest rather than merely quieter (#155); and `spend_spike` and `fanout_explosion` now measure a **change** against the subject's own recent history instead of a fixed level, so an org whose ordinary day sat above the line stopped spiking on every batch and a genuine tenfold jump below it stopped being invisible (#156, #158). An org-scoped incident that structurally cannot reach a notifier is recorded as a boundary in heraldyx's README rather than given a fabricated `agent_id` to make it travel (#157). |
| Cluster: a single node that survives on its own | ✅ done | `build_durable` had existed since the redb store landed with a **test as its only caller**: `serve` always built an in-memory node, so restarting a real server lost every budget and every reservation, with no error and no warning. "Budgets survive a node crash" had been true only in the sense that a quorum of others still held them. `--dir <path>` wires the binary to the durable store, and the in-memory case now says so at startup in words rather than by the absence of a flag (#162). `VALIDATION.md` was corrected in the same breath: every durability row there had been a **quorum** result and had not said so (#163). |
| A refused call settles as zero | ✅ done | When a response reports no usage it can price, settlement charges `reservation.amount`, the pre-flight estimate. On a 2xx that is the conservative fallback it was written to be. On a 4xx or 5xx there is no completion at all, so the estimate was a number this gateway invented and then wrote into the run's budget, the unit's monthly cap, the Parquet trace, the FOCUS export and the Cloud aggregates as money somebody was billed; a provider that 429s a run repeatedly would exhaust that run's budget on calls that cost nothing. Fixed on the buffered path (#167) and then on the streaming one (#168). Not a blanket zero: usage a provider **does** report on a refusal is still settled as itself, because a provider that generated part of a response and then failed over it bills for what it generated. |
| Ingest requires an admin credential | ✅ done | `POST /v1/ingest` accepted any valid org principal, including a read-only key, so a viewer credential could write the evidence that pages a human. Narrowed to an admin credential (#168). All three deployment repos already hand the gateway an admin key (stack-k8s `cloud_admin`, stack-single `CLOUD_ADMIN`, stack-up dev-mode `devkey`), so nothing known broke; a deployment outside those three that used a viewer key now gets a 403, which is why #170 exists. |
| `CloudSink` reports a refused push | ✅ done | `ship` matched only the transport error `reqwest` returns when a request never gets an answer, and `reqwest` returns `Ok(Response)` for every status it does get, so a 401, 403 or 500 from `/v1/ingest` left no log line, no counter and no metric. A gateway whose cloud key was wrong, rotated or short of the role the endpoint requires was byte for byte a healthy one from both ends while the org's spend never reached the control plane. A refusal now warns **once per distinct status per sink**, repeats drop to debug, and an unreachable control plane deliberately stays at debug because that fault clears itself. Five tests, each checked against a mutant (#170, CLAUDE.md invariant 13). |
| The repo's own gates | ✅ done | Five scripts, each run by CI's `fmt · clippy · test` job and each verified against mutants rather than written green. **`core-deps.sh`** (invariant 1) holds core's dependency list; it had been committed **non-executable**, so it failed with permission denied for everyone who cloned (#148), and an unreadable manifest used to fail as five lines claiming serde and sha2 had vanished from a file that still lists them, so an empty read now has its own exit path (#179). **`stated-numbers.sh`** (invariant 12) checks every number this repo states about itself, in every file that states it: it began as a badge-only check (#164), widened after the same figure in prose one file over said 100 where the workspace ran 747 (#173), and was scoped to the Test status section after it failed on a paragraph recording that very drift (#178). **`dto-boundary.sh`** (invariant 3) keeps `tokenfuse-core` types off the Cloud OpenAPI surface, covering the one road the compiler leaves open, `#[schema(value_type = ..)]`, since invariant 1 closes the rest by construction (#174). **`replicated-shape.sh`** (invariant 5) pins the replicated ledger's schema, because a field added there compiles and passes every test while a node with a durable store silently loses its ledger (#177). **`gates-have-teeth.sh`** breaks the other four on purpose and requires the failure, since a regex parser stops matching and reports success rather than breaking loudly, and three of the four did exactly that while being written (#180). It mutates tracked files, so it refuses a dirty tree, restores from a trap, and asserts the tree is clean before reporting success. CI also runs the gates it had only claimed to (#149), first-party actions moved off the Node 20 runtime (#151), and `cargo audit` runs through `audit.sh` so its one ignore re-establishes its own reason every run (invariant 11). |
| Safe defaults, after the 2026-08-04 cloud range | ✅ done | Two settings whose default was a security decision made by omission, parsed together in `crates/gateway/src/defaults.rs`. `TOKENFUSE_DLP` unset meant `off`, so the scanner this product advertises scanned nothing until an operator set a variable, and the range had to enable it by hand before it could test it at all. A call with no `x-fuse-run-id` reached the provider and was recorded in no ledger, trace or event stream. Separately each is defensible; together a deployment could pass every check it had and be governed **on paper**. Both defaults now point the other way, and the old behaviour is one explicit variable away in each case (`TOKENFUSE_DLP=off`, `TOKENFUSE_REQUIRE_RUN_ID=0`), which is the difference between a default and a prohibition. The upgrade consequence is real and is stated in the README's "Safe by default" section rather than left to be discovered. PII masks (`TOKENFUSE_DLP_PII`) deliberately did NOT move: their false positives are prose rather than credentials and the range established nothing about them. |
| `GET /v1/policy-plane`: a check that CAN fail | ✅ done | `crates/gateway/src/policyplane.rs` + `wardryx::Verdicts`. Every check for "the policy plane is on the data path" read environment variables and never asked whether a verdict had come back, so a plane that answered nothing passed, and the range hit that by accident: a missing identity header made a healthy PDP answer nothing and the gateway reported `wardryx unreachable`. The endpoint reports what the PDP ANSWERED: real allow/deny/hold counts with timestamps, plus the failmode fallbacks kept separate, because fail-open turns an outage into an allow and counting it would rebuild the fault inside the check. `on_data_path` is any real verdict in the window; `allow_and_deny_seen` needs both, so it stays false until a deployment drill proves the refusal works. This is trailryx's invariant in another form: a check that cannot fail reports zero forever. |
| A detector's severity is its magnitude | ✅ done | `store::severity_from_magnitude`. Measured 2026-08-04 on 999 agents: 3000 alerts, every agent tripping all three detectors that had anything to say, trip counts from 1 to 73 with a median of 2, and **one severity on all of them**. The number was already computed and already printed in the summary line; only the field an operator sorts by ignored it. Severity now steps up at four times a detector's own threshold and again at sixteen, so the ladder moves with whatever the operator configured instead of being a second fixed threshold, and it rises with a later trip but never falls, because two of these detectors count inside a window and an open incident must not walk down a triage list while the run is still going. The general form: a detector that scales as computation does not automatically scale as an alert, and the two failures look nothing alike from inside the code. |
| The documented command runs | ✅ done | `scripts/runnable-quickstart.sh` (invariant 16). The gateway gained a precondition (#141) and every command that advertised the old behaviour kept advertising it, including a `docker compose` stack that would crash-loop on the next image build. The gate joins continuation lines, finds every `docker run … ghcr.io/taipanbox/tokenfuse` and `cargo run -p tokenfuse-gateway` in a tracked file plus the compose gateway service, and requires each to carry `TOKENFUSE_UPSTREAM` or `TOKENFUSE_ALLOW_STUB`. It deliberately ignores subcommand invocations (`… -- constants`, `tokenfuse top`), which share the binary and need no provider, since a gate that cries wolf is a gate somebody deletes. |

## Test status

**Counts re-measured 2026-10-05**, each by the command named, because the set
here once said 100 where the workspace ran 747 and nothing had been watching:
`cargo test --all` runs **3991 passing** (core 876, dpop 29, delegation 75, inbound 12, filetext 27, gateway 2544, cloud 427, umbrella 1, by `cargo test -p <crate>`). The text of a Word file (invariant 203, 2027-01-02) adds 41 to the 3950 that stood before: 27 in `filetext` and 14 in `gateway` (4 in `files`, 1 in `defaults`, 9 in `tests/it`). A PDF written in letters only (invariant 200, 2027-01-02) adds 1 to `gateway`, in `tests/it/beside_the_body.rs`. A key that stands apart (invariant 202, 2027-01-01) adds 20 to `core`, in `dlp::keys`, and 1 to `gateway`, in `tests/it/masking_works_on_values.rs`. What no scanner reads, the addresses of data and the names near a number (invariants 198, 200 and 201, 2027-01-01) add 17 to the 3911 that stood here: 1 in `core` and 16 in `gateway`. The numbers of thirteen countries (invariant 201, 2026-12-30) add 144 to the 3767 that stood before. What is sent is what was judged (invariants 199 and 200, 2026-12-30) adds 50 to the 3717 that stood before: 16 in `core` (`dlp`, `injection`, `onereading`, `taint`) and 34 in `gateway` (26 in `tests/it`, 6 in `streamgate`, 2 in `wire`). Masking on values, the policy plane that is away, the door before the body, the exit codes and the body nobody can read (invariants 194 to 198, 2026-12-30) add 84 to the 3633 that stood before: 45 in `core` (`dlp`, `injection`, `taint`), 37 in `gateway` (36 in `tests/it`, 1 in `peer`) and 2 in `cloud` (`tests/it/doors_before_the_body.rs`). How a brokered call ended, the door before the body and the withdrawn approval (invariants 191 to 193, 2026-12-30) add 29 to the 3604 that stood before: 1 in `core`, 1 in `inbound` and 27 in `gateway` (20 in `tests/it/brokered_calls.rs`, 4 in `tests/it/mcp_broker.rs`, 2 in `heldinput`, 1 in `brokeredcall`). The scan of agent skills and its report (invariants 185 and 186, 2026-12-30) add 60 to the 3544 that stood before: 35 in `core` (`skillscan::tests`) and 25 in `gateway` (`tests/it/skill_scan.rs`). The review of invariants 189 to 191 (2026-12-30) adds 7 to the 3537 that stood before: 3 in `inbound` and 4 in `gateway` (1 in `heldinput`, 1 in `tests/it/mcp_broker.rs`, 2 in `tests/it/silent_peers.rs`); 3 more are in the cluster workspace, outside this figure. The bounded waits and the held call an MCP client asks its user about (invariants 189 to 191, 2026-12-30) add 28 to the 3509 that stood before: 8 in `inbound`, 19 in `gateway` and 1 in `cloud`. The digest and the lock of a skill folder (invariant 184, 2026-12-30) add 48 to the 3461 that stood before, all in `core::skill`. The FOCUS 1.5 price list and the validator's trace (invariants 180 and 183, 2026-12-29) add 6 to the 3451 that stood before, all in `gateway` (`tests/it/the_price_file_answers_the_cost_file.rs`); CI's `stated-numbers.sh` is the measurement, and the review of the price list added 4 more in `skuprice::tests`. The GenAI names of today on the OTLP span (invariant 181, 2026-12-29) add 12 to the 3439 that stood before, all in `gateway`: 9 in `otel`, 1 in `defaults` and 2 in `tests/it/otlp_span_names.rs`; CI's `stated-numbers.sh` is the measurement. A call that names no MCP server (invariant 188, 2026-12-29) adds 8 to the 3431 that stood before, all in `gateway` (`tests/it/unnamed_call_names_a_server.rs`). The cost of a run by its components (invariant 182, 2026-12-29) adds 27 to the 3404 that stood before: 11 in `core::runcost` and 16 in `gateway` (14 in `tests/it/run_cost.rs`, whose fifteenth writes the published files and is ignored, and 2 in `runcostcli`). A silent peer that does not hold a call (invariant 187, 2026-12-29) adds 40 to the 3364 that stood before, all in `gateway`: 25 in `tests/it/silent_peers.rs`, 3 in `tests/it/security_switches_startup.rs`, 4 in `keysfeed`, 3 in `peer`, 2 in `revocations`, 1 each in `mcpbroker`, `defaults` and `cloudsink`. The published outcome fixture (`contracts/fixtures/outcomes/`, 2026-12-29) adds 7 to the 3357 that stood before, all in `gateway` (`tests/it/outcome_fixture.rs`; its eighth test writes the files and is ignored). The FOCUS 1.5 export (invariant 178, 2026-12-29) adds 30 to the 3327 that stood before: 1 in `core::pricing` and 29 in `gateway` (18 in `tests/it/focus_1_5_is_the_ratified_shape.rs`, the rest in `focusexport`, `constants` and `pricemode`), measured by a throwaway CI runner on this branch. A held tool call saying to repeat it (invariant 179, 2026-12-29) adds 6 to the 3321 that stood before, all in `gateway`: 1 in `wardryx`, 4 in `tests/it/mcp_broker.rs` and 1 in `tests/it/wardryx.rs`. The tool-result estimate and the price mode of a row (invariants 176 and 177, 2026-12-29) add 14 to the 3307 that stood before: 6 in `core::injection` and 8 in `gateway` (1 in `defaults`, 1 in `pricemode`, 1 in `tests/it/the_bedrock_converse_door.rs` and 5 in `tests/it/tool_result_tokens_are_an_estimate.rs`), measured by a throwaway CI runner on this branch. The review findings on the state file and the router (2026-12-25) add 8 to the 3299 below: 7 in `cloud` and 1 in `gateway`; CI's `stated-numbers.sh` is the measurement. The control plane's state file (invariant 172) and the router's Haiku 5.5 default (invariant 173, 2026-12-25) add 17 to the 3282 that stood before: 14 in `cloud` and 3 in `gateway`; CI's `stated-numbers.sh` is the measurement. Where a brokered secret may stand (invariant 23, tokenfuse#631, 2026-12-25) added 19: 8 in `core::secretbroker` and 11 in `gateway`. The guardrail charge of a tool-only answer (invariant 169, 2026-12-24) added 2, both in `gateway`. A call priced in its mode, the rows above the fallback and the router's default models (invariant 171, 2026-12-24) added 14, all in `gateway`. Guardrails, session identity and gateway-written requestMetadata on the Converse door (invariants 169 and 170, 2026-12-23) added 37. The ledger's reference model, the two restore tests (invariant 168, 2026-12-21) and the test for a record refused for its number add 4 to the 3206 that stood before: 3 in `core` (2 in `ledger::tests`, 1 in `tests/it/ledger_model.rs`) and 1 in `gateway::retainedjournal`. A role session per agent on the Converse door (invariant 167, tokenfuse#593, 2026-12-19) adds 20 to the 3186 that stood before, all in `gateway`: 14 in `awsauth` and 6 in `tests/it/bedrock_per_agent_principal.rs`, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. Per-key limits in the identity map (tokenfuse#592, 2026-12-19) add 9 to the 3177 that stood before, all in `gateway`: 5 in `ratelimit` and 4 in `identitymap`, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. The `gen_ai.system` of an OTel span naming the platform that served the call (tokenfuse#585, 2026-12-18) adds 1 to the 3176 that stood before, in `gateway::otel`; tokenfuse#584 extends two existing `gateway::billingparty` tests and adds none, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. The 3 s default poll of the revocation list (2026-12-18) adds 1 to the 3175 that stood before, in `gateway::revocations`, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. The Bedrock Converse door (invariant 166, 2026-12-16) adds 159 to the 3016 that stood before, all in `gateway`: 86 in `converse`, 12 in `eventstream`, 3 in `streamgate`, 1 in `defaults`, 3 in `proxy`, 1 in `provider`, 2 in `pricebook` and 1 in `wire` (library), and 50 in `tests/it/the_bedrock_converse_door.rs`, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. The help-line table (2026-12-16) adds 14 in `core::injection` and 1 in `gateway` to the 3001 that stood before, all in `core::injection`, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. The loop detector that stops loops and not work (invariant 165, 2026-12-15) adds 20 to the 2981 that stood before: 13 in `core::loops` and 7 in `gateway`'s `tests/it/loop_detector_stops_loops_not_work.rs`, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. The 1.5 export's party columns (invariant 164, 2026-12-10) add 2 to the 2979 that stood before, both in `gateway::focusexport` (`the_1_5_export_names_the_provider_columns_1_5_defines_and_the_default_keeps_the_1_2_ones`, `a_1_5_bedrock_row_names_aws_as_service_host_and_invoice_issuer_and_keeps_the_maker`), counted from the diff against main; CI's `stated-numbers.sh` is the measurement. A paid refusal naming its price (invariant 162, 2026-12-10) and a reason with a sign outside ASCII becoming a header instead of a panic (invariant 163, 2026-12-10) add 10 to the 2969 that stood before, all in `gateway`: 7 in its library (6 in `proxy`, 1 in `streamgate`) and 3 in `tests/it/streamed_tool_calls_are_judged.rs`, counted from the diff against main; the red-first run is CI run 48632814822, where the 5 library tests that test behaviour failed on assertions and panics, and CI's `stated-numbers.sh` is the measurement. A December trace naming the next rate change, and each row publishing how its platform caches (2026-12-10), add 2 to the 2967 that stood before: 1 in `gateway::cachefloor` (`a_trace_before_a_known_rate_change_names_it_and_prices_the_year_after`) and 1 in `gateway::pricebook` (`a_row_publishes_how_its_platform_caches_beside_the_written_floor`), counted from the diff against the branch this one is built on; CI's `stated-numbers.sh` is the measurement. Pricing the Gemini API as it caches below its written floor (2026-12-10) adds 3 to the 2964 that stood before, all in `gateway::cachefloor`. Vertex AI's Gemini 3.8, 3.7 and 3.6 Flash carrying both dated prices, and an OpenRouter row naming its vendor's announced retirement (2026-12-10), add 2 to the 2962 that stood before, both in `gateway::pricebook` (`vertex_3_8_and_3_7_flash_carry_their_introductory_and_standard_prices`, `an_openrouter_id_names_its_vendors_announced_retirement`), counted from the diff against the branch this one is built on; CI's `stated-numbers.sh` is the measurement. Every row answering its three questions from a vendor page (invariant 161, 2026-12-10) adds 2 to the 2960 that stood before, both in `gateway` (`pricebook::tests::every_row_answers_all_three_questions_from_a_page`, `constants::tests::answers_are_published_beside_the_rates`), counted from the diff against the branch this one is built on; CI's `stated-numbers.sh` is the measurement. A chain of reroutes published link by link (invariant 157, 2026-12-10) adds 1 to the 2959 that stood before, in `gateway::pricebookreport`. A reroute priced apart ending the price, and each step's published window (invariant 157, 2026-12-10), add 2 to the 2957 that stood before, both in `gateway::pricebookreport`, counted from the diff against the branch this one is built on; CI's `stated-numbers.sh` is the measurement. The cache-floor report priced at each call's own date (invariant 155, 2026-12-10) adds 6 to the 2951 that stood before: 1 in `core::pricing` (`rate_at_bills_what_cost_at_charges`) and 5 in `gateway::cachefloor`, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. The seller and the reasoning basis on Bedrock rows (invariant 158, 2026-12-10) add 24 to the 2927 that stood before, all in `gateway`: 20 in its library (6 in `billingparty`, 11 in `provider`, 1 each in `settle`, `sink` and `focusexport`) and 4 in `tests/it/bedrock_rows_name_aws_and_their_reasoning.rs`, counted from the diff against main; the red-first run is CI run 48575670661, where the 11 library tests that test behaviour failed and the other 6 passed. The third review round of invariant 160 (2026-12-10) adds 1 to the 2926 below, in `core::injection`; CI's `stated-numbers.sh` is the measurement. The second review round of invariants 159 and 160 (2026-12-10) adds 2 to the 2924 below: 1 in `core::injection` and 1 in `gateway` `tests/it/mcp_broker.rs`, (one broker test renamed, not added), @measured by a throwaway CI runner on this branch (run 48586295925, 2026-12-10), 2926 passed, 0 failed. The review round of invariants 159 and 160 (2026-12-10) adds 8 to the 2916 below: 1 in `core::injection` and 7 in `gateway` (1 in `identitymap`, 3 in `tests/it/mcp_broker.rs`, 3 in `tests/it/openai_wire_tool_output_is_tainted.rs`), @measured by a throwaway CI runner on this branch (run 48578440066, 2026-12-10), 2924 passed, 0 failed. A client key that speaks for one agent and tool output on the OpenAI wire (invariants 159 and 160, 2026-12-10) add 27 to the 2889 that stood before: 10 in `core` (5 in `taint`, 5 in `injection`) and 17 in `gateway` (4 in `identitymap`, 2 in `streamgate`, 2 in `tests/it/a_key_speaks_for_one_agent_startup.rs`, 9 in `tests/it/openai_wire_tool_output_is_tainted.rs`); @measured by a throwaway CI runner on this branch (run 48573063969, 2026-12-10): 2915 passed and the one failure was an older test whose expectation this branch changes and has since updated. Dated prices (invariant 157, 2026-12-09), with the review of it, add 13 to the 2876 that stood before: 6 in `core::pricing` and 7 in `gateway`, counted from the diff against the branch this one is built on. Retired models and the model that answered (invariant 156, 2026-12-09), with the review of it, add 32 to the 2844 that stood before: 4 in `core::pricing` and 28 in `gateway`, counted from the diff against the branch this one is built on. Bedrock rows for eu-central-1 (2026-12-09) add 2 to the 2842 that stood before, both in `gateway::pricebook` (`bedrock_eu_central_1_ids_price_at_the_regions_rate`, `a_nova_2_lite_call_in_frankfurt_is_priced_at_its_rate_not_the_fallback`), counted from the diff against main. The cache-lifetime review of the `cache-floor` report (invariant 155, 2026-12-09) adds 15 to the 2827 that stood before, all in `gateway`: 12 in `cachefloor` and 3 in `tests/it/cache_floor_report.rs`, counted from the diff against main. The cache floor of every row and the `cache-floor` report (invariant 155, 2026-12-09) add 28 to the 2799 that stood before: 2 in `core::pricing` and 26 in `gateway` (14 in `cachefloor`, 3 in `pricebook`, 1 in `constants`, 8 in `tests/it/cache_floor_report.rs`), counted from the diff against the branch it is built on; CI's `stated-numbers.sh` is the measurement. The price-book rows read on 2026-12-09 add 1 to the 2798 that stood before, in `gateway::pricebook` (`a_rerouted_gemini_api_id_costs_what_its_replacement_costs`), counted from the diff against main; CI's `stated-numbers.sh` is the measurement. An operator's pin of a reviewed tool description (invariant 154, 2026-12-05) adds 22 to the 2776 that stood before: 4 in `core::mcp` and 18 in `gateway` (5 in `declaredpins`, 13 in `tests/it/declared_tool_pins.rs`). @measured `cargo test --all --no-fail-fast` on this branch 2026-12-05 as root: 2796 passed and the two root-only tests invariant 78 names failed, so the figure is 2798. Refusals for a call that names no agent on the bus (2026-12-05) add 17 to the 2759 that stood before: 14 in `gateway` `tests/it/refusals_without_an_agent_on_the_bus.rs`, 1 in `gateway::proxy` and 2 in `core::agent_event`. The review of invariant 152 the same day adds 7 to the 2752 that stood before, all in `gateway`: 5 in `tests/it/taint_raised_for_every_label.rs`, 1 in `observedact` and 1 in `firewall`. @measured `cargo test --all --no-fail-fast` on this branch 2026-12-05 as root: 2757 passed and the two root-only tests invariant 78 names failed, and both pass with `dac_override` and `dac_read_search` dropped (`setpriv`), so the figure is 2759. Every label a run gains on the bus (invariant 152, 2026-12-05) adds 13 to the 2739 that stood before, all in `gateway` `tests/it/taint_raised_for_every_label.rs`. @measured `cargo test --all --no-fail-fast` on this branch 2026-12-05 as root: 2750 passed and the two root-only tests invariant 78 names failed, and both pass with `dac_override` and `dac_read_search` dropped (`setpriv`), so the figure is 2752. Hybrid post-quantum TLS on the outbound legs (invariant 151, 2026-12-05) adds 12 to the 2727 that stood before, all in `gateway`: 4 in `tls` and 8 in `tests/it/upstream_tls_is_hybrid_pq.rs`. @measured `cargo test --all --no-fail-fast` on this branch 2026-12-05 as root: 2737 passed and the two root-only tests invariant 78 names failed, and both pass with `dac_override` and `dac_read_search` dropped (`setpriv`), so the figure is 2739. The cluster workspace's 5 new tests are outside this figure. `rate_limited` and `price_fallback` on the bus (2026-11-25) add 7 to the 2719 that stood before: 1 in `core::agent_event` and 6 in `gateway` `tests/it/limits_and_fallback_on_the_bus.rs`, counted from the diff against main. Per-key rate and concurrency limits (invariant 148, 2026-11-25) add 10 to the 2709 that stood before, all in `gateway`: 7 in `ratelimit` and 3 in `tests/it/key_limits.rs`, counted from the diff against main. A refused provider credential as one incident per caller (invariant 149, 2026-11-25) adds 9 to the 2700 that stood before: 2 in `gateway` (`proxy`, `providerreport`) and 7 in `cloud` (5 in `store`, 2 in `tests/it/provider_failures.rs`), counted from the diff against main. Shadow sampling of the cache walk (tokenfuse#329, 2026-11-25) adds 3 to the 2697 that stood before: 2 in `core::cache` and 1 in `gateway::defaults`, counted from the diff against main. A credential per MCP upstream (tokenfuse#364, 2026-11-25) adds 5 to the 2692 that stood before, all in `gateway`: 4 in `mcpbroker` and 1 in `tests/it/mcp_broker.rs`, counted from the diff against main. Invariant 120's delegated arm (2026-11-25) adds 11 to the 2681 that stood before, all in `gateway`: 10 in `tests/it/delegated_parent_by_chain.rs` and 1 in `state`, counted from the diff against main. Every door judging a tool call's own arguments (invariant 121, 2026-11-23) adds 27 to the 2654 that stood before: 6 in `core::taint` and 21 in `gateway` (10 in `streamgate`, 1 in `toolcheck`, 9 in `tests/it/streamed_tool_calls_are_judged.rs`, 1 in `tests/it/mcp_broker.rs`), counted from the diff against main. The price-book rows read on 2026-11-23 add 2 to the 2652 that stood before, both in `gateway::pricebook` (`gemini_4_on_the_gemini_api_prices_at_its_list_rate`, `haiku_5_5_bedrock_profiles_carry_the_long_prompt_tier`). Cache and reasoning tokens on the trace and the FOCUS export (invariant 148, 2026-11-19) add 13 to the 2638 that stood before, all in `gateway`: 9 in its library (2 in `provider`, 1 in `settle`, 1 in `sink`, 4 in `focusexport`, 1 in `constants`) and 4 in `tests/it/focus_carries_cache_and_reasoning.rs`; the 2638 is the passing total of CI run 44522578894 on the red commit, whose 4 failures are the new integration tests; CI's `stated-numbers.sh` is the measurement. A person's delegation beside the agent token (invariant 147, 2026-11-12) adds 22 to the 2616 that stood before, all in `gateway`: 11 in `chainproof::beside_agent_tests` and 11 in `tests/it` (7 in `delegation_beside_agent_token.rs`, 3 in `mcp_agent_token.rs`, 1 in `mcp_xaa.rs`), counted from the diff against main; CI's `stated-numbers.sh` is the measurement. The broker's `tools/list` narrowed to what the policy does not refuse outright (invariant 146, 2026-11-08) adds 16 to the 2599 that stood before, all in `gateway` `tests/it/broker_tools_list.rs`, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. The hold and deny refusal text (2026-11-07) adds 3 to the 2590 that stood before, all in `gateway` `tests/it/mcp_broker.rs`, and the hidden-character lists and the soft-hyphen phrase tests add 6 in `core` `injection.rs`, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. Usage that stops short of its final event (invariants 43 and 47, 2026-11-05) adds 46 to the 2544 of main at 6b1ef8d, all in `gateway`: 25 in its library (`provider`, `settle`, `estimate`) and 21 in `tests/it` (19 in `usage_that_stops_short.rs`, 2 in `codex_money_review.rs`), counted from CI's run of this branch before main moved, 2530 to 2576. A provider's failures as one incident (invariant 144, 2026-11-04) add 60 to the 2470 below: 9 in `gateway::providerreport`, 3 in `gateway::proxy` and 48 in `tests/it/provider_failures.rs` (cloud), counted from the diff against main; this branch was not run locally, and CI's `stated-numbers.sh` is the measurement. A label from the act (invariant 143, 2026-11-04) adds 39 to the 2431 below: 4 in `core::taint`, 2 in `gateway::streamgate`, 5 in `gateway::observedact`, 6 in `gateway::mcpbroker`, 19 in `tests/it/observed_act.rs` and 3 in `tests/it/broker_needs_its_own_key.rs`, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. The report of a refusal at the require door (invariant 105, 2026-10-28) adds 8 to the 2423 below, all in `tests/it/refused_key_on_the_bus.rs`, counted from the diff against main; this branch was not run locally, and CI's `stated-numbers.sh` is the measurement. The refusal of a keyryx statement with no signatures (2026-10-26) adds 1 to the 2421 below, in `gateway::checkpoints`, counted from the diff against main; CI's `stated-numbers.sh` is the measurement. The refusal of a message the MCP broker cannot judge (invariant 142, 2026-10-26) adds 4 to the 2417 below, all in `tests/it/mcp_broker.rs`, counted from the diff against main; this branch was not run locally, and CI's `stated-numbers.sh` is the measurement. The p256 0.14 upgrade (2026-10-26) adds 3 RFC 6979 vector tests to the 2414 below: 1 in `gateway::checkpoints` and 2 in `cloud` (`devices`, `audit_sign`). @measured `cargo test --all --no-fail-fast` on that branch, 2026-10-26 as root: 2415 passed and the two tests that need a 0500 directory failed, as invariant 78 records; both passed when their binaries were run again under `setpriv` with `dac_override` and `dac_read_search` dropped. Per binary: core 460 lib and 9 integration, cloud 205 lib and 140 integration, gateway 995 lib and 503 integration, dpop 29, delegation 75, umbrella 1. The door origin lists (invariant 141, 2026-10-19) add 23 to the 2391 below, counted from the diff against main and not measured again here: 6 in `dpop::origin`, 1 in `gateway::chainproof`, and 16 in `tests/it` (8 in `delegation_origins`, 8 in `mcp_door`). @measured `cargo test --all --no-fail-fast` on this branch after merging origin/main (8ed7744, PR #468 merged), 2026-10-19 as root: 2389 passed and 2 failed. The two failures are the tests that need a 0500 directory (`events_export_startup`, `events::tests::an_unwritable_directory_is_named_at_warn_and_the_export_is_off`), which invariant 78 records as root-only; as any other user they pass, so the CI figure is 2391. The breakdown counts the same binaries per crate: core 460 lib and 9 integration, cloud 203 lib and 140 integration, gateway 993 lib and 487 integration (the root-only test counted in the lib figure), dpop 23, delegation 75, umbrella 1. Against main's 2364 the branch adds 27: the static-key allow-list and the agent token to the policy plane (invariants 138 to 140) add 26 to `gateway`, 11 in `gateway::agenttoken` and `wardryx` and 15 in `tests/it` (`static_key_allow_list`, `static_key_allow_list_startup`, `mcp_agent_token`); the identity-source cache key adds 1 in `gateway::wardryx`, and the governed wide-bind agreement of invariant 137 adds 1 in `tests/it/static_key_allow_list_startup`. The governed profile of invariants 136 and 137 is already in main's figure and is not counted here. The governed profile (invariant 136, 2026-10-19) adds 29 to `gateway`: 8 in `defaults`, 3 in `adminkeys` and 18 in `tests/it/governed_profile.rs`. Its broker and no-mode firewall follow-up adds 11 more: 7 in `tests/it/governed_profile_scope.rs`, 3 in `firewall::absent_mode_tests` and 1 in `defaults`. Earlier totals quoted in this section are dated history of how each count grew, not the current figure. The CORS allow-list, the digested device credentials and org keys, and the dashboard's fragment key (invariants 131 to 133) add 28 to `cloud`, all new tests, counted from the diff against main. The CORS allow-list, the digested device credentials and org keys, and the dashboard's
fragment key (invariants 131 to 133) add 28 to `cloud`, all of them new tests: 9 in its library
and 19 in `tests/it` (8 CORS, 2 startup refusal, 7 device credentials, nonces and the restart second, 2 dashboard),
counted from the diff against main (2276, so 2304). @measured `cargo test --all --no-fail-fast`
on the branch before merging origin/main, 2026-10-19 as root: 2302 passed, and the two tests that need a 0500 directory
failed as root (`events_export_startup`, `events::tests::an_unwritable_directory_is_named_at_warn_and_the_export_is_off`),
as invariant 78 records, which is how the 2304 is reached on CI, where they pass. The refused-raise header (invariant 135, 2026-10-19) adds 6 to `gateway`, in `tests/it/refused_raise_on_the_wire.rs`. Invariants 134 and 135 (2026-10-19) add 14: 7 in `core` (`ledger::budget_basis_tests`) and 7 in `gateway` (the caller budget cases in `proxy::tests`, and the digest and secret-comparison tests in `clientkeys`). Binding keyryx's `kid` to the key that signed (invariant 130, 2026-10-19) adds 3 to `cloud`: 2 in `cloud::audit_keyryx` and 1 in `tests/it/audit_manifest_keyryx.rs`. The broker's own key for the taint check (invariant 129) adds 5 to `gateway`: 1 in `gateway::mcpbroker` and 4 in `tests/it/broker_needs_its_own_key.rs`. The audit manifest signed by keyryx (invariant 130) adds 25 to `cloud`: 15 in `cloud::audit_keyryx`, 1 in `cloud::audit_sign` and 9 in `tests/it/audit_manifest_keyryx.rs`. @measured `cargo test --all --no-fail-fast` on this branch 2026-10-19: 2273 ran, 2270 passed; the two tests that need a 0500 directory failed as root, as invariant 78 records, and `cloudsink::tests::a_drain_that_fails_midway_keeps_the_rest_in_order` timed out under the parallel run and passed in five runs alone. Signed checkpoints of the event stream (invariant 128) add 56: 29 in `core::checkpoint`, 24 in `gateway::checkpoints` and 3 in `tests/it/event_checkpoints.rs`, @measured `cargo test --workspace` on this branch 2026-10-18 (2243 ran; the two tests that need a 0500 directory fail when run as root, as invariant 78 records, and pass as any other user). The key set fetched from a URL and polled (invariant 127) adds 14: 11 in `gateway::keysfeed` and 3 in `delegation::key_source_tests`, counted from the diff against main (2173, not measured again on this branch). The RFC 9728 document for the agent-token door (invariant 126) adds 25 to `gateway`: 9 in `gateway::resourcemeta` and 16 in `tests/it/protected_resource_metadata.rs`. The base of 2148 is the `cargo test --all` total of CI run 39147674340 on b553c44, and the 25 are the counts CI run 39153658106 gave for the red commit (gateway lib 924, `tests/it` 433). The agent's own token at every
door (invariants 123 and 124) adds 46: 2 in `dpop`, 12 in `delegation`, and in `gateway` 6 unit tests
(`agenttoken`, `chainproof`, `mcpbroker`) and 26 in `tests/it`; counted from the diff against
main, 2102. Gateway grew by 15 with the gateway-held provider key (invariant 122: 15 in `tests/it/the_gateway_holds_the_provider_key.rs`, counted from the suite at 18fbe9d). Gateway grew by 25 with run
ownership across credentials (invariant 120: 8 in `gateway::runowners`, 3 in
`gateway::identitymap`, 14 in `tests/it`; counted from the diff against main, 2041). The read-tool judgement of invariant 121 adds 21 more: 11 in `core::taint` and 10 in `gateway::firewall`, counted from the diff against main, 2066. Before that,
core grew by 5 and gateway by 41
with the agent-security wave of 2026-10-17 (invariants 115 to 119: 5 in `core::taint`; 17 unit
tests in `gateway::toolcheck`, `gateway::wardryx`, `gateway::defaults`, `gateway::firewall`,
`gateway::attestation`, `gateway::clientkeys` and `gateway::proxy`; 24 in `tests/it`; counted from
the diff against main, 1995). Before that, core grew by 2 and gateway by 5
with `dlp_shadow` on the bus (invariant 114: 2 in `core::agent_event`, 5 in
`tests/it/dlp_shadow_on_the_bus.rs`; counted from the diff against main, 1988). Before that, the train carrying the
PII trace column and the Cloud count (#433), the OpenRouter `openai/` ids (#434), the broker's run id
(#435), the FOCUS price basis (#436), the IBAN and decimal-digit rules (#437), the per-run model list
(#438) and the exit flush (#439). Counted from the diff against main (1956), split per crate by the
`#[test]` attributes each crate gained, and judged by CI's `scripts/stated-numbers.sh`, which
measures the merged tree. Cloud grew by 2
with the control-plane page rendering run fields as text (invariant 102: 2 in
`tests/it/dashboard_page.rs`, 2026-10-14). Gateway grew by 3
with the 12 KiB argument cap (invariant 100: one unit and two integration tests,
2026-10-13). Core grew by 6 and gateway by 14 with the price book's long-prompt tier (invariant 99: 6 in
`core::pricing`, 6 in `gateway::pricebook`, 4 in `gateway::provider`, 1 each in
`gateway::pricefile` and `gateway::constants`, 2 in `tests/it`; 2026-10-13, measured by
`cargo test --all --no-fail-fast`: 1906 passed and the 2 root-only failures invariant 78
records). Core grew by 3 with
the OWASP MCP Top 10 rows (invariant 97: `the_owasp_mcp_top_10_is_declared_and_its_rows_quote_the_fetched_titles`,
`the_owasp_mcp_items_refused_are_cited_by_no_control`,
`the_mcp_auth_and_scope_rows_are_partial_because_their_limits_are_real`). Gateway grew by 17
with the memory label and the unclassified-tool log (invariants 95 and 96: 7 in
`gateway::firewall`, 10 in `tests/it/memory_and_unclassified.rs`; 2026-10-13, measured by
`cargo test --all --no-fail-fast`: 1869 passed and the 2 root-only failures invariant 78
records). Gateway grew by 6
with the firewall mode refusal (invariant 94: 4 in `gateway::defaults` and
`gateway::firewall`, 2 in `tests/it/firewall_mode_startup.rs`; 2026-10-13). Gateway grew by
14 with invariant 98 (2026-10-13): 10 in `gateway::defaults`, 4 in
`tests/it/security_switches_startup.rs`. That
figure is what a non-root run passes: a root run passes 1886, because two tests that
need an unwritable 0500 directory fail for root (invariant 78), and the gate counts
passing tests only. The 1888 is derived from that root run plus those two tests, not
measured as a non-root user., which is the figure the README badge
states and `scripts/stated-numbers.sh` gates (invariant 12). Core grew by 3 and
gateway by 14 with D10, a retained call and its closure on the agent-event bus
(invariant 90: 3 in `core::agent_event`, 4 in `gateway::proxy`, 6 in
`gateway::closure`, 2 in `gateway::settle`, 2 in `tests/it/retained_on_the_bus.rs`;
2026-10-12, counted by hand and checked by CI's `stated-numbers.sh`). Gateway grew by 7
with the tool path's own deadline for the policy plane (invariant 74: 5 in
`gateway::wardryx`, 2 in `tests/it/mcp_broker.rs`; 2026-10-12, counted by hand and
checked by CI's `stated-numbers.sh`). Gateway grew by 7
with D8.1, an observed closure reaching the Cloud (invariant 89: 3 in `gateway::closure`,
1 in `gateway::retainedjournal`, 1 in `gateway::settle`, 2 in
`tests/it/closure_reaches_the_cloud.rs`; 2026-10-12, counted from `cargo test --all
--no-fail-fast`, 1785 passed and the 2 root-only failures invariant 78 records). Gateway grew by 21
with D8, closing a retained reservation (invariant 89: 10 in `gateway::closure`, 3 in
`gateway::retainedjournal`, 7 in `tests/it/retained_closure.rs`, 1 in
`tests/it/admin_gate.rs`; 2026-10-12, counted from `cargo test --all --no-fail-fast`, 1778
passed and the 2 root-only failures invariant 78 records). Gateway grew by 3
with the D-2 fix (an unreadable retained journal refuses to start: 1 in
`gateway::retainedjournal`, 2 in `tests/it/retained_journal_unreadable.rs`;
2026-10-11, counted by hand). Gateway grew by 1
with the W03 restored-parent fix (`tests/it/retained_survives_restart.rs`, a
restored parent gets its Cloud budget back; 2026-10-11, counted by hand). Core grew by 8 and
gateway by 16 with invariant 88 (a retained reservation survives a restart: 8 in
`core::ledger`, 3 in `gateway::unitledger`, 9 in `gateway::retainedjournal`, 3 in
`gateway::settle`, 1 in `tests/it/retained_survives_restart.rs`; 2026-10-11,
counted by hand and checked by CI's `stated-numbers.sh`). Gateway grew by 3
and cloud by 3 with invariant 87 (a call forwarded under identity warn mode is
marked in the trace, the export and the Cloud: 2 in `gateway::proxy`, 1 in
`gateway::cloudsink`, 2 in `cloud::store`, 1 in
`crates/cloud/tests/it/ingest.rs`; 2026-10-08, counted by hand and checked by
CI's `stated-numbers.sh`). Cloud grew by 8
and gateway by 2 with invariant 86 (a refused run and a fallback-priced call
are visible in the fleet view: 7 in `cloud::store`, 1 in
`crates/cloud/tests/it/ingest.rs`, 1 in `gateway::cloudsink`, 1 in
`tests/it/price_book_startup.rs`; 2026-10-08, counted by hand and checked by
CI's `stated-numbers.sh`). Gateway grew by 3
with invariant 85 (`GET /v1/price-book` shows the book a gateway charges with:
1 in `gateway::pricebookreport`, 1 in `tests/it/admin_gate.rs`, 1 in
`tests/it/price_book_startup.rs`; 2026-10-08, counted by hand and checked by
CI's `stated-numbers.sh`). Cloud grew by 10
with invariants 83 and 84 (every published Breaker reason is Cloud evidence,
read from the contract; a call refused for identity is filed under the
credential in `/v1/agents`, `/v1/spend` and `/v1/owners` and names no agent
on an incident: 9 in `cloud::store`, 1 in `tests/it/ingest.rs`; 2026-10-08,
counted by hand and checked by CI's `stated-numbers.sh`). Gateway grew by 5
with invariant 82 (Gemini on Vertex AI priced at Google's listed rate: 3 in
`gateway::pricebook`, 1 in `gateway::proxy`, 1 in
`tests/it/reasoning_tokens_are_output.rs`; 2026-10-08, counted by hand and
checked by CI's `stated-numbers.sh`). Gateway grew by 8
with invariant 81 (a FOCUS export row refused for identity is filed under the
credential that made it, and every row carries `x_key_id` and
`x_block_reason`: 6 in `gateway::focusexport`, 1 in `gateway::constants`, 1 in
`gateway::proxy`; 2026-10-08, counted by hand and checked by CI's
`stated-numbers.sh`). Gateway grew by 10
with invariant 80 (an OpenAI-shaped usage is charged the gap between
`total_tokens` and `prompt_tokens` when it exceeds `completion_tokens`, so a
Gemini thinking call's reasoning tokens are billed output: 8 in
`gateway::provider`, 2 in `tests/it/reasoning_tokens_are_output.rs`;
2026-10-07, counted by hand and checked by CI's `stated-numbers.sh`). Gateway grew by 17
with invariant 79 (the price book: 4 in `gateway::pricebook`, 4 in
`gateway::proxy`, 7 in `gateway::pricefile`, 2 in
`tests/it/price_book_startup.rs`; 2026-10-07). Gateway grew by 14
with invariant 77 (the MCP broker carries the session a stateful server opens:
3 in `gateway::mcpsession`, 11 in `tests/it/mcp_broker.rs`). Gateway grew by 11
with invariant 76 (the MCP broker sends the Accept streamable HTTP requires and
reads an event-stream reply: 5 in `gateway::mcpbroker`, 6 in
`tests/it/mcp_broker.rs`). Gateway grew by 4
and cloud by 9 with invariant 75 (a remote site seeds its runs' spend through
`GET /v1/run-spend`, scoped to the site its key names: 4 in
`cloudsink::tests`, 9 in `crates/cloud/tests/it/run_spend.rs`). Gateway grew by 20
with invariant 74 (the MCP broker's decide request carries `tool_call`, the
call it is about to make, before secret injection and capped at 16 KiB, with
its own `TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS`: 13 in `gateway::wardryx`, 6 in
`tests/it/mcp_broker.rs`, 1 in `tests/it/wardryx.rs`). Gateway grew by 17
with invariant 73 (`TOKENFUSE_MAX_RUN_BUDGET_USD`, the operator's ceiling on a run
budget the caller declares: 3 in `defaults`, 10 in `proxy`, 1 in `state`, 3 in
`tests/it/run_budget_ceiling_startup.rs`). Gateway grew by three
with invariant 72 (a mistyped `TOKENFUSE_MODE` refuses to start). Core and gateway
grew with invariant 70 (a restarted gateway seeds each run's spend from the
Cloud before its first admission, tokenfuse#346). Gateway grew by
seven (invariant 69, tokenfuse#342's credential-leak fix): a DPoP-scheme
delegation credential presented as `Authorization: DPoP <token>` reached the
upstream provider unchanged, because `HttpProvider::send`'s
`FORWARD_HEADERS` allowlist carries `authorization` for the OpenAI door's
own pass-through provider key and forwarded whatever scheme that header
held. Fixed by one scheme check at that one site; see CLAUDE.md invariant
69 for the full account and the mutation tests. Core grew by five
more (invariant 67, tokenfuse#341's rounding fix): `crates/core/src/pricing.rs`'s
`ModelPrice::cost` summed each of five priced parts to `i64` and floored it
before adding the parts together, so a call with a fractional micro-USD
anywhere in it was under-charged by up to just under one micro-USD per part -
measured on a live cluster as a real `gpt-4o-mini` call (13 input, 2 completion
tokens) priced at 2 micro-USD where the exact figure is 3.15. The fix sums the
five raw numerators in `i128` and rounds the total once, toward
over-charging. New tests:
`the_measured_gpt_4o_mini_call_ceils_to_four_micro_usd_not_two` (red against
the unfixed code, `left: 2 right: 4`),
`a_call_whose_every_part_divides_exactly_rounds_nothing`,
`two_inexact_parts_that_sum_to_a_whole_micro_usd_round_only_once` (red
against the unfixed code, `left: 0 right: 1`),
`every_one_of_the_five_priced_parts_is_summed`, and
`a_large_multi_part_case_sums_exactly_with_no_overflow`. Gateway grew by
seven more (invariant 68): `proxy::tests::a_refused_delegation_token_is_not_told_to_fix_a_client_credential`
and `proxy::tests::a_revoked_token_and_a_forged_one_are_logged_by_their_own_cause`
in the lib suite, `tests/it/mcp_broker.rs::a_refused_delegation_token_at_the_mcp_door_is_not_told_to_fix_a_client_credential`,
and the four in `tests/it/delegation_htu_matches_wire.rs` - see invariant 68 for
the red-first evidence. Core grew by six and gateway by fifteen more
(invariant 70, tokenfuse#341's sibling: the gateway now seeds pending
per-run spend from the Cloud at startup, the run-level twin of invariant
52's unit seed): six in `ledger::tests`
(`seed_spend_applies_to_a_fresh_open_run`,
`seed_spend_is_a_noop_on_a_run_this_ledger_never_opened`,
`seed_spend_never_applies_once_the_run_has_spent_or_reserved_here`,
`seed_spend_refuses_a_negative_amount`,
`a_run_seeded_at_or_over_its_budget_refuses_its_very_next_reservation`,
`a_run_seeded_under_its_budget_admits_and_adds_on_top_without_double_counting`);
ten in `cloudsink::tests` for the `/v1/runs` fetch/parse/apply/stage pipeline;
and five in `proxy::tests`
(`a_restarted_gateway_refuses_a_run_the_cloud_reported_already_at_its_budget`,
red first, `left: 200 right: 402` against the unfixed proxy;
`a_restarted_gateway_admits_a_run_the_cloud_reported_comfortably_under_budget`,
`seeded_spend_and_two_later_settlements_add_exactly_once_each`,
`a_run_with_no_matching_seed_is_unaffected`,
`a_cloud_budget_parent_opened_on_first_sight_is_also_seeded`) - see
invariant 70 for the red-first evidence and the three mutants. Gateway also
grew by
eleven more (invariant 66, tokenfuse#296's heartbeat half): five in
`cloudsink::tests` pinning `cloud_heartbeat_seconds_from`'s parsing
(`cloud_heartbeat_default_when_unset_or_empty`, `cloud_heartbeat_zero_is_off`,
`cloud_heartbeat_junk_is_the_default`,
`cloud_heartbeat_small_positive_values_clamp_to_the_minimum`,
`cloud_heartbeat_thirty_is_thirty`), and six for `spawn_heartbeat`'s
behaviour (`an_idle_gateway_sends_a_heartbeat`,
`an_idle_gateway_heartbeats_once_per_interval`,
`a_gateway_with_traffic_sends_no_heartbeat`,
`a_failed_heartbeat_is_never_queued`, `no_heartbeat_while_the_queue_drains`,
`heartbeats_off_when_zero`) - see invariant 66 for the red-first evidence.
Cloud grew by
twenty more (invariant 65): five in `keys::tests` for the key spec's new
site segment, nine in `store::tests` for the per-site ingest fold and its
snapshot persistence, and six HTTP-level tests across
`crates/cloud/tests/it/ingest.rs`, `mutations.rs` and `reads.rs` for the new
`ingest` role and `GET /v1/gateways` - see invariant 65 for every name.
Gateway also grew by
six more (invariant 63): three unit tests,
`defaults::tests::cache_is_off_when_nothing_is_configured`,
`every_named_cache_mode_is_honoured` and `an_unrecognised_cache_value_is_off_not_a_guess`,
pinning `TOKENFUSE_CACHE`'s new default; and, added in review, three in
`tests/it/cache_default_startup.rs` proving `main.rs` actually calls
`cache_mode_from` rather than keeping its own inline match (the unit tests
above cannot see that seam): `unset_cache_resolves_to_off_in_the_real_binary`,
`a_typo_cache_value_resolves_to_off_and_warns_in_the_real_binary` and the
negative control `cache_on_is_honoured_in_the_real_binary`. Core grew by
seventeen more (invariant 64): `crates/core/src/cache.rs`'s
`SemanticCache::get`/`put` were rewritten around an exact-match index, an
`RwLock`, a dense `Vec`-backed partition and amortised O(1) eviction/TTL
sweeping (two review rounds), and the seventeen new tests are
`identical_core_twice_replaces_not_appends`,
`an_exact_hit_never_walks_similarity`,
`a_miss_still_falls_through_to_the_similarity_walk`,
`hash_collision_never_serves_the_wrong_response`,
`an_expired_exact_entry_is_not_served`,
`expired_entries_disappear_after_a_put`, `zero_vector_embedding_never_matches`,
`eviction_keeps_the_exact_index_in_step`,
`a_refreshed_entry_is_not_evicted_as_if_it_were_still_the_oldest`,
`a_refreshed_entry_moves_to_the_back_of_fifo_order_not_out_of_it`,
`entity_and_length_guards_still_apply_on_the_similarity_path`,
`entity_guard_blocks_a_near_identical_pair_that_would_otherwise_hit`,
`threshold_boundary_is_inclusive_on_the_similarity_path`,
`a_similarity_just_under_the_threshold_never_hits`,
`the_query_is_normalized_before_the_similarity_walk`,
`concurrent_get_and_put_never_deadlock_or_cross_wires`, and
`shadow_mode_still_records_and_reports_would_hits` (which replaces the old
`shadow_mode_still_never_serves`, corrected to match `get`'s actual
mode contract). Three further ignored, timing-only tests
(`get_cost_at_10k_entries`, `put_cost_at_10k_entries`,
`steady_state_shadow_loop_throughput`) are not counted here. Two sibling branches off the same base landed the same day and are both counted here. Delegation grew from 44 to 60 (the sixtieth added in review: any `cnf` claim refuses an access token) and gateway grew by 46 (invariant 62, W3-tokenfuse): the MCP broker's XAA bearer door, `tokenfuse_delegation::verify_access_token`'s own fifteen tests in the delegation crate, and forty-six in the gateway crate (`xaadoor.rs`'s fourteen startup-refusal tests, `chainproof.rs`'s seven `base_config_from_values` tests, one in `mcpbroker.rs` for `something_on_the_door`, `tests/it/mcp_xaa.rs`'s twenty-two over the live HTTP door, `tests/it/xaa_startup.rs`'s two against the real binary). Core grew from 340 to
342 and gateway grew by 13 more (invariant 61, W2a): two in
`core::taint` for `declared_tool_defs_in` (both wire shapes, a 200-seed hostile
sweep); three in `gateway::defaults` for `TOKENFUSE_TOOLS_PRUNE`'s parsing; ten
in `crates/gateway/tests/it/shadow_tool_pruning.rs` for the shadow measurement
wired into `proxy::messages` (one guard, `off_makes_no_filter_call`; five run
red against the unfixed wiring first; two added in review, the round-once
estimate and the unnamed agent, run red against the first commit; two for the
filter cache, held by mutants). Gateway's two deltas both count from the same
765 baseline (46 + 13 = 59, landing at 824), not from one another.

Gateway grew from 743 to 761 on 2026-09-18 (invariant 52, tokenfuse#293): seven in `unitledger::tests` and ten in `cloudsink::tests` for the seeded month and one in `proxy::tests` with the appliance's numbers. Before that, gateway grew from 736 to 743 on 2026-09-18 (invariant 53, tokenfuse#294): seven in `cloudsink::tests` for the retry queue that now holds a push the control plane cannot be reached for and replays it in order. Before that, gateway grew from 731 to 736 and cloud from 224 to 228 on 2026-09-18 (invariant 54, tokenfuse#295): three in `identitymap::tests` and two in `cloudsink::tests` for the owner on the wire, four in `cloud::store` for the owner fold. Cloud grew from 201 to 223 on
2026-09-18 (invariant 60, tokenfuse#296): the run_stalled detector, nineteen in `cloud::store`,
one in `cloud::push`, two in `crates/cloud/tests/it/run_stalled.rs`. Then core grew from 339 to
340 and cloud from 223 to 224 when `run_stalled` reached the wire. Gateway grew from 705 to 731 on 2026-09-18 (invariant 55 and the amended 45, PR 3 of the
money-path repair): the usage parser reads SSE events, not lines, and its OpenAI netting holds
in both orders; twenty-three new in `provider::tests`, the review's two F05 probes and its F06
probe copied into `crates/gateway/tests/it/codex_money_review.rs`.

Before that, gateway grew from 684 to 705 on 2026-09-18 (invariant 50, after #292 and
#297 landed the same day): the settle guard now owns a call's reservations
from the first one taken, fourteen new in `tokenfuse-gateway` (six in
`proxy::tests`, seven in `settle::tests`, one in `unitledger::tests`) plus
the money-path review's own seven F03/F04 probes moved into
`crates/gateway/tests/it/codex_money_review.rs` as an integration file;
`cluster_backend.rs` is unaffected and stays at six. Before that, core
grew from 336 to 339, gateway from 677 to 684 and cloud from 199 to 201 on 2026-09-18
(tokenfuse#292 and #297): three in `core::agent_event` for what `from_env`
now hands back beside the exporter, one in `gateway::events` reading the warn
line, two in `gateway::chainproof` for the shared chain parser and its cap,
two in `proxy::tests` for a forty-entry chain refused and a 32-entry one
forwarded, one in `tests/it/mcp_broker.rs` for the same cap at the MCP door, one
in `tests/it/image_user_group.rs` walking every Dockerfile for gid 10001, and
two in `crates/cloud/tests/it/events_export_startup.rs` running the real
control-plane binary against a directory it may not write to. Before that,
core grew from 314
to 336 and gateway from 669 to 677 on 2026-09-17 (invariant 49): the ledger
contract's evidence, twenty-two new in `tokenfuse-core` (twelve in
`ledger::tests`, one in `money::tests`, and the money-path review's own nine
probes moved into `crates/core/tests/it/codex_money_review.rs` and
`fable_missed.rs`), eight new in `tokenfuse-gateway` (seven in `proxy::tests`,
one in `unitledger::tests`); `crates/gateway/tests/cluster_backend.rs` gained
two (`--features cluster`, not part of the default-feature count above). The
twelfth `ledger::tests` addition, one of the seven `proxy::tests` additions and
one of the two `cluster_backend.rs` additions landed after a second-model
review of the first commit found one untested line and eight smaller gaps.
dpop grew from
16 to 21 the same day: one characterization test recording that `ring`
already bounds an RSA modulus at 8192 bits (invariant 29), three more
pinning both sides of that exact boundary (a real 2048-bit proof, a real
8192-bit proof at the ceiling, and an 8200-bit refusal), added while
correcting that paragraph's own numbers against a release-mode measurement,
and a fifth pinning the OTHER edge: a real 2040-bit proof, signed offline the
same way, refused by the same too_small check site, added after a re-review
found the paragraph describing that site had the floor wrong (it read as a
fixed 1024 bits, unreachable; it is actually the parameter set's own 2048,
and reachable from any presenter's JWK).
The gateway
figure grew from 597 across this plan's own nine tasks (the OpenAI door);
re-measured once, here, at the end of it rather than per task. Python SDK: 11
passing (from the `python sdk` CI job). JS SDK: a smoke check, no count.
**`tokenfuse-cluster`: 13 integration tests** on live raft clusters (in-process
+ over HTTP sockets, incl. token-auth, HTTPS, **mTLS**, membership, linearizable
reads, redb durability; excluded crate, own CI job). `cargo clippy
--all-targets --all-features` clean with `-D warnings` across the workspace,
radar, and cluster. **`cargo audit` via `scripts/audit.sh`: 0 vulnerabilities**
across both manifests, unmaintained-crate warnings only (`number_prefix`,
`paste`, `rustls-pemfile`), plus one recorded ignore (rkyv, RUSTSEC-2026-0235) whose justification the
script re-establishes on every run (invariant 11). The two temporary zstd and
zstd-safe ignores were retired on 2026-12-05, when the lockfiles took the fixed
zstd 0.13.4 and zstd-safe 7.4.2.

The live-verification claims below were NOT re-checked in that pass and are
kept as written, with their original scope: **eBPF Radar built + run live on a
Linux VPS** (flags real LLM traffic). **Networked benchmark (release, 2-vCPU VPS):** the gateway adds **+0.82 ms p50 / +2.0 ms p99** over a direct socket to the upstream (see BENCHMARKS.md). Verified live: mcp-scan poisoning/rug-pull; OTLP export; DLP block; WASM policy block; enforce 402; durable-HA restart persistence; full Cloud stack.

## How to run

```bash
cargo test --all        # run the suite
TOKENFUSE_ALLOW_STUB=1 cargo run -p tokenfuse-gateway   # gateway, offline, invented numbers
```

## How to run against a real provider

```bash
TOKENFUSE_UPSTREAM=https://api.anthropic.com/v1/messages cargo run -p tokenfuse-gateway
# then point your agent at http://127.0.0.1:4100 and pass your provider key through
```

## Next steps

The roadmap (phases 1–4) is implemented and shipped in **v0.4.0** (tagged
2026-07-15; this line said v0.2.0 until 2026-08-06, two releases behind), and the
optional-hardening backlog that followed it is now cleared too:

- ✅ **mTLS / client-cert** auth between nodes (#52)
- ✅ **Durable Cloud store** — JSON snapshot + autosave (#49); a SQL/columnar
  backend for scale is a drop-in behind the same `Store` (see below)
- ✅ **Dashboard RBAC + alerting** (#51)
- ✅ **MCP broker** response redaction + stdio transport (#50)
- ✅ **Security-hardening pass** — body limits, connect timeout, `cargo audit`
  gate, threat model (#53)
- ✅ **Published to npm / crates.io / PyPI** — the `tokenfuse` name is claimed on
  all three (PyPI as `tokenfuse-sdk`); publish tokens revoked afterwards.

Since v0.3.0, two more tracks landed on `main` (and shipped: both are inside the
v0.4.0 tag of 2026-07-15, verified by `git merge-base --is-ancestor` on the #91,
#104 and #110 merges, though this list claimed otherwise until 2026-08-05;
see the Status-by-component rows above for the source-file detail):

- ✅ **P3: enterprise / compliance track**: the machine-readable control
  catalog, `tokenfuse compliance` CLI + SARIF export, Cloud `/v1/compliance`,
  minimal OIDC bearer auth (#91), the tamper-evident audit trail + ES256-signed
  manifest + dashboard savings tile (#92)
- ✅ **FinOps reporting**: `tokenfuse focus-export` (#97), the agent-event
  NDJSON exporter + `x-fuse-on-behalf-of` delegation chain + `parent_run_id`
  + the SPEC 6.5 `prev_hash` integrity chain (#98), outcome tags +
  `tokenfuse outcomes` (#99)
- ✅ **Post-launch fixes**: Anthropic auth-header forwarding, a raft-follower
  ledger-snapshot panic, 2026 model price-book entries (#100-#102)
- ✅ **Wave-2 governance plane**: the model router, the Wardryx PEP/PDP policy
  hook, Cloud incident replay + the regulator evidence pack, and per-instance
  Parquet trace segment naming, all off-by-default and fail-safe; landed and
  hardened across #103, #104, #106, #110; design + invariants in
  [docs/19](docs/19-wave2-governance.md)

What genuinely remains is deferred scale/ops work, not a blocker for a young
project.

**Re-checked `@claude 2026-08-05` against #111-#170** (the previous check
covered #91-#110 and was 60 PRs behind). All four items below still stand:
nothing merged in that range closed any of them. Checked by reading the code
rather than the PR titles, and each check is one command, so the next re-check
can repeat it instead of trusting this paragraph:

- **1**: no `postgres`/`clickhouse`/`sqlx` dependency in
  `crates/cloud/Cargo.toml`, and `crates/cloud/src/store.rs` still persists by
  JSON snapshot plus autosave.
- **2**: no `spiffe`, `svid`, rotation, reload or file watcher anywhere in
  `crates/cluster/src/`; every certificate still arrives as a static PEM path
  in an env var (`TOKENFUSE_CLUSTER_TLS_CERT/_KEY`, `_MTLS_CA`,
  `_CLIENT_CERT/_KEY`).
- **3**: `docs/13-security-hardening.md` still opens by stating it is an
  engineering hardening pass and not an independent third-party audit.
- **4**: the Wardryx decision cache still evicts on
  `cached_at.elapsed() >= self.ttl` and on nothing else
  (`crates/gateway/src/wardryx.rs`). Worth recording as a change since the last
  check even though the item is unmoved: `policy_version` is now carried on
  each cache entry and returned on a hit, so the raw material a version-aware
  invalidation would need is already in place. Nothing acts on it yet.

1. **SQL/columnar Cloud store** (Postgres/ClickHouse) for scale + long retention,
   behind the existing `Store` interface.
2. **Automated cert rotation / SPIFFE-style identity** for the cluster mesh
   (today: static PEM files; mTLS itself is done).
3. An **independent third-party security audit** before any "GA" claim: the
   in-house hardening pass ([docs/13](docs/13-security-hardening.md)) is explicit
   that it is *not* a substitute for one, and neither is the P3 compliance
   catalog or the internal adversarial-review rounds that preceded it.
4. **Policy-version-aware Wardryx cache invalidation**: today's decision cache
   is purely time-based (`TOKENFUSE_WARDRYX_CACHE_TTL_MS`); a poller that
   proactively drops cache entries the moment Wardryx's `policy_version`
   changes is a documented future enhancement (`wardryx.rs`), not required for
   Wave 2, and would tighten the window between a policy edit and it taking
   effect below the TTL.
