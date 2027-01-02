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
deliberate pivot (decided 2026-07-02; reframed
2026-07-07 - see the P0 Breaker-reframe commits). Never market tokenfuse as an
MCP security scanner - the MCP scanner/broker is one capability pack inside a
single core, not the product.

## Where the code actually is

**`PROGRESS.md`.** This file is process and an index of invariants; it carries no status, because status in an
instruction file goes stale first and the reader trusts it with the rest. In `PROGRESS.md` only the test count is held by
a gate (`scripts/stated-numbers.sh`, invariant 12): trust any other claim there in proportion to the date beside it.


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
./scripts/sdk-publish-matches-ci.sh  # invariant 174
./scripts/both-processes-configure-the-same-doors.sh  # invariant 34
./scripts/client-keys-are-digested.sh  # invariant 134
./scripts/production-prices-name-their-instant.sh  # invariant 156
./scripts/invariants-are-indexed.sh  # invariant 175
./scripts/gates-have-teeth.sh   # needs a clean tree; see below
```

- `gates-have-teeth.sh` breaks each gate on purpose and requires the failure. It mutates tracked files and refuses to
  start on a dirty tree: run it after committing, and CI is its real home. A new gate gets its cases there: one that
  must fail, one that must pass, and one where the gate has nothing to measure and must say so.
- The `--features cluster` line is the raft-backed ledger test; copy it exactly, it is what CI runs.
- Why the gates look like this, with the measurements: `docs/invariants/about-the-gates.md`.

CI also runs separate jobs for the Python SDK (`sdk/python`), the JS SDK
(`sdk/js`), the OpenAPI spec, the Next.js dashboard, the `crates/cluster`
workspace (own fmt/clippy/test), `cargo audit` (workspace + cluster), the
`crates/radar` eBPF build (Linux-only), and a `--features apns` clippy build
for `tokenfuse-cloud`. Job names, if you need to reference one:
`fmt · clippy · test`, `python sdk`, `js sdk`, `openapi spec`, `dashboard
(Next.js)`, `cluster (raft HA)`, `security (cargo audit)`, `radar (eBPF
build)`, `cloud apns (feature build)`.

## Invariants

**The text of invariant N is `docs/invariants/N.md`.** Below are only the titles. A title is not the rule: before
changing code, open every invariant the change can touch. Find them by the function, variable or file you are about to
change, then by area below:

```sh
grep -lwF 'taintraise' docs/invariants/*.md
```

An approved architecture decision is **not finished** until it is a numbered invariant there, listed here, and a gate in a
script or a test wherever it can be checked. Write it in the same session (how: `docs/invariants/README.md`). Long text
does not come back into this file: `scripts/invariants-are-indexed.sh` holds its size.

No script or test holds invariants 4 and 21; 6 is held only in part, and 2 by one golden test that must never be deleted.
The open list is `docs/invariants/without-a-gate.md`.

### Core, contracts and compatibility

- 1 `tokenfuse-core` stays dependency-minimal.
- 3 Core types reach the Cloud OpenAPI only via cloud-local `*Schema` DTOs.
- 5 Don't thread new dimensions through `LedgerBackend`/raft casually.
- 6 Telemetry evolves append-only.
- 14 A value another repository has to agree with is published, not retyped.
- 44 The surface `compat/1.0.json` promises is present in the code, and `COMPATIBILITY.md` is rendered from it, never typed.
- 184 A skill is pinned by one digest over every entry of its folder, in one form that does not change, and a folder that cannot be read whole has no digest.
- 185 The scan of a skill reads form and not meaning, on exactly the bytes that were digested, and no pin answers for what a reviewer cannot have seen.
- 186 The report of a skill scan names the state of every skill against its pin and everything it did not read, and a run that has no answer exits 2.

### Budgets, reservations and the ledger

- 2 Enforcement hot path: byte-identical output across refactors.
- 38 A cap that silently stops accumulating is a cap that silently lies about what it measured.
- 49 A reservation is settled on the chain it was admitted against, exactly once, and a chain this ledger cannot check admits nothing.
- 50 One owner holds a call's reservations from the first one taken to the terminal transition, and an unknown outcome keeps its exposure.
- 52 A unit's month starts where the control plane left it, and a gateway that cannot ask says so once.
- 70 A restarted gateway remembers what a run has already spent, not only what a unit has.
- 72 A budget mode the gateway cannot read stops it from starting.
- 73 The budget a caller declares for its own run has an operator ceiling.
- 75 A remote site seeds its runs' spend through a read that names only its own runs.
- 88 A retained reservation survives a restart: it is journaled before the guard returns and put back at startup with the handle it was admitted under.
- 89 A retained reservation is closed by a person, with evidence, exactly once, and a restart never brings a closed one back.
- 90 A retained call and its closure are on the agent-event bus, once each, and a restart reports neither again.
- 103 A gateway that has not read its control plane's money state admits nothing a budget governs.
- 120 A run belongs to the principal that opened it: another principal cannot spend in it, read it, or roll up into it, and the owner survives a restart.
- 135 A run's budget is fixed by its first declaration: a caller can lower an open run's budget and never raise it.
- 168 The ledger agrees with a reference model on every sequence, its arithmetic is proved for every value, and a restore takes back no number a counter cannot continue from.

### Prices and usage

- 43 A settlement is `Parsed` only when a priced token count was parsed.
- 45 An OpenAI cached token is priced once.
- 46 A one-hour cache write is priced at the one-hour rate, and the total stays the total.
- 55 Usage is read from SSE events, not from lines.
- 67 A call's cost is rounded once, on the sum, and only toward over-charging.
- 79 A price-book row is a dated reading of a vendor's page, and a call the book cannot price says so.
- 80 An OpenAI-shaped usage is charged the output its provider bills: the larger of `completion_tokens` and `total_tokens` less `prompt_tokens`.
- 82 A Gemini model sold on Vertex AI is priced at the rate Google lists, under the id Vertex AI's OpenAI-compatible endpoint takes, and every choice the page leaves open is taken on the over-charging side.
- 85 The price book a gateway charges with is readable from the gateway.
- 99 The price book holds the vendors' current prices, and a vendor's prompt-length tier is priced for real: a call whose prompt is above a model's threshold is priced whole at the long rate.
- 107 An `openai/<id>` model id is priced at OpenAI's list rate for that id, and an `openai/` id the book does not know stays at the fallback.
- 155 Every row in the price book carries the shortest prompt its platform caches, and a workload short of it is reported with what that costs a year.
- 156 A retired model is priced as what serves it, every production price names its instant, and a model name in an answer can only raise a charge.
- 157 A row's price follows its dated schedule.
- 161 Every row of the price book answers its three questions from a vendor page read on a named day.
- 162 An answer the provider was already paid for names its price, whatever its status.
- 171 A call is reserved and settled in the mode it asks for and is served in: a price its model id does not show.
- 173 The built-in router's cheap model is Claude Haiku 5.5, and no request is moved to a model that answers 400 to what it carries.

### Traces and the FOCUS export

- 39 A trace that only reaches disk at a threshold or on exit is a trace an operator making a handful of calls cannot see.
- 63 A measurement feature does not cost every request by default.
- 81 A call refused for identity is exported under the credential that made it, never under the agent id it claimed; every FOCUS row carries its key and a blocked row its reason.
- 87 A call forwarded under identity warn mode is marked in the trace, the export and the Cloud, and a refusal for identity names its reason.
- 109 The FOCUS export names the price basis an admitted call was charged at and the PII the scanner let through.
- 150 The cache and reasoning tokens a call was priced with reach the trace and the FOCUS export, and the FOCUS 1.5 split always sums to the recorded cost.
- 158 A FOCUS row names the party that sells and invoices the call, and the model's maker apart from it; and a reasoning count the provider does not report is estimated and says so.
- 164 `--spec 1.5` writes the party columns FOCUS 1.5 defines, and the default export keeps the 1.2 ones.
- 176 A call's row says what part of its input was tool results, as an estimate named an estimate, off until asked and never part of the billed tokens.
- 177 A call's row says the price mode it was priced in.
- 178 `--spec 1.5` writes the FOCUS 1.5 columns, and every rule of the text it does not keep is listed.
- 181 The gateway's span reads by the old and by the current GenAI names, and a name whose meaning changed changes only when the operator switches.
- 180 Every `SkuPriceId` of a cost file is in the price file once, at the price of that row's time.
- 182 The components of a run add up to its cost, and what tool results cost stands beside them as an estimate and in no sum.
- 183 The `--spec 1.5` file is checked by the official FOCUS validator, and a waiver that no longer fires fails.

### Control plane, telemetry and the fleet view

- 53 Telemetry that cannot reach the control plane is queued and replayed in order, and the outage is said once at each end.
- 54 The unit's owner rides the telemetry the gateway already pushes, and the control plane's owner view reads it before the chain.
- 65 A gateway's site is named by the key it pushed with, never by anything in the request.
- 66 A quiet gateway still says it is alive.
- 71 A queue a drain is still responsible for is never raced by a fresh send.
- 83 Every Breaker reason the gateway publishes is evidence in the Cloud, and the list that says so is read from the contract, not retyped.
- 84 The Cloud files a call refused for identity under the credential that made it, never under the agent id it claimed.
- 86 A refused run and a fallback-priced call are visible in the fleet view.
- 111 The fleet view names every model a run used, how often it changed model, the model of its latest call by time, and a run a gateway refused as killed.
- 112 A call the gateway answered just before it stops reaches the Cloud: the stop delivers what it holds, bounded, and names what it could not deliver.
- 131 The control plane answers a browser only from the origins the operator named, and from loopback when none are named.
- 132 A paired device's credential is held as a digest, and a restart does not reopen a replay.
- 133 The control plane holds its org keys by digest, and the dashboard's key never travels in a URL the server sees.
- 172 A state file the control plane cannot use stops it, and a save is durable.

### Detectors and incidents

- 7 A level-triggered detector is edge-converted at the source.
- 8 An incident's name is a claim, and its trigger has to support that claim.
- 10 A name that promises a change is measured as a change.
- 18 A detector that scales as computation does not automatically scale as an alert.
- 42 Shadow mode records the refusal it did not make.
- 60 A run that goes quiet is an incident, once, and the floor is the run's own cadence.
- 61 Shadow tool pruning measures and never modifies.
- 64 A lookup that finds nothing new does no new work, and a lookup that finds a repeat does no walk at all.
- 144 A provider that keeps failing is ONE incident in the console, not one event per call, and the report that opens it is a hostile-input route.
- 149 A provider that refuses a caller's credential is one incident per caller in the console and one event on the bus, never silence and never one per call.
- 165 A repeat is a loop when it brings nothing new, and growth is a runaway only from a context that is already large.

### Events on the bus

- 9 A refusal that can wake somebody has a type of its own.
- 13 A failure nobody else reports is made visible, once per distinct kind.
- 24 A dependency THIS BOX needs, failing, is an event on the shared bus and not only a line in this process's log.
- 25 A filter that refuses something says so on the bus, and a filter that DECLINES to refuse says so too.
- 47 A reachable provider that refuses the call is on the bus too.
- 105 A call refused for its client key is on the bus, by reason and fingerprint, never the key, and a scan cannot flood it.
- 114 A DLP finding the scanner lets through is one `dlp_shadow` on the bus per scanner, kinds and counts, never the text, and only when neither scanner refused the prompt.
- 128 A producer signs checkpoints of its own event stream, a witness checks them, and the event path never waits for either.
- 130 The audit manifest can be signed by keyryx custody, and a manifest keyryx did not sign is never served.
- 152 Every label a run gains is one `taint_raised` on the bus, whichever path added it, and a label the run already carries is not written again.
- 153 A refusal, a shadow verdict or a failure for a call that names no agent is on the bus under the reserved subject.

### Doors, keys and agent tokens

- 15 Under strict, identity comes from the credential and never from a header.
- 20 A door with nothing behind it does not open onto the network.
- 23 A door with something behind it still has to check who is knocking.
- 26 A firewall you can walk around is a firewall you do not have, and it must be on to be walked around at all.
- 29 Every verifier in this workspace shares one copy of the algorithm rule.
- 30 A door worth guarding is not guarded by a password.
- 37 `TOKENFUSE_IDENTITY_STRICT` defaults to `enforce`
- 41 A door with something behind it still has to be a door.
- 62 A bearer credential is a door too, and it does not get to answer "is anyone else on the door" by itself.
- 68 A refused delegation proof is answered by its own name, and the operator's log keeps what the wire will not say.
- 69 A delegation credential is never a provider credential, and it must not leave this process wearing one.
- 116 The attestation method the policy plane is told comes from the door that authenticated the call, never from the caller.
- 118 With client keys configured, the tool-call check needs a key and answers a caller only about its own runs.
- 119 A gateway that authenticates nobody and listens beyond loopback says so.
- 121 A read of another system's data carries nothing the run's private data can be hidden in.
- 122 The gateway holds the provider key, and a caller's own provider credential never leaves the process.
- 123 An agent's own token is a door credential at every door, and the agent, its unit and its run principal come from the token, never from a header.
- 124 The policy plane is told how the door knew the agent, from the door and never from a header.
- 125 An SDK's agent helper answers each nonce challenge once, and its key and token never reach a log or an error.
- 126 The broker publishes the protected resource document whenever the agent door is on, and a refused agent token is challenged from configuration.
- 127 The issuer's key set a door verifies against is fetched from a URL and polled, and a door that cannot read it does not start.
- 129 A broker that admits agent tokens and asks a taint gateway holds its own key to ask with, or it does not start.
- 134 A client key is held as a digest, and a presented secret is compared in constant time.
- 138 Under `require`, a static client key is admitted only when the operator lists it, and the list is checked at startup.
- 139 The broker's list is the same rule at the MCP door, with its own variable, because the broker's keys are its own.
- 141 A delegation proof names one of the public origins the operator configured, and a `Host` header never stands in for one.
- 147 A person's delegation rides beside the agent token in a header of its own, held to that token's key and agent, and is then the proven chain.
- 148 A caller's rate and concurrency on the LLM doors are bounded per principal when the operator sets a bound, and a call over it is refused 429 before anything is reserved.
- 159 A client key speaks for one agent unless the identity map says it is shared.

### Delegation chains and the policy plane

- 31 A chain the PDP is asked about carries whether anybody PROVED it, and the answer is never the caller's to give.
- 32 A list somebody can be told about is a list something reads, and its AGE is a decision rather than an accident.
- 35 A door that hands out a chain the RECORD refuses has verified a token whose trail cannot be written.
- 36 Whether a policy JUDGED an action is a separate fact from whether the action OCCURRED, and a door that keeps only the first keeps nothing for the deployment that configured no policy.
- 48 A subject revocation names a party, wherever that party stands in the chain.
- 51 A declared chain longer than the record holds is refused at the door, whether or not anybody verifies chains, and the two chain caps bound different things.
- 117 An enforcing policy hook fails closed unless an operator chose open.
- 140 The policy decision point is given the agent token that admitted the call, exactly as presented, and never the proof.

### Firewall, taint and DLP

- 27 A detector that reads the attacker's text may not decide anything.
- 28 A control with no way back gets switched off, so the way back is part of the control.
- 93 The tools a request declares are read for poisoning, and a finding is a taint SOURCE, never a decision.
- 94 A firewall mode the gateway cannot read stops it from starting.
- 95 Memory is untrusted context: a run whose prompt holds the agent's memory is judged as a run that read a web page.
- 96 An unclassified tool is named in the log, once per process, and the list of names is bounded.
- 104 A streamed answer's tool calls are judged as a buffered answer's are.
- 106 PII the scanner finds and lets through is on the call's trace row and in the fleet view, as kinds and counts, never the matched text.
- 110 The PII scan finds an IBAN, and the digits of a decimal number are not a card.
- 115 A tool the policy names nowhere is not harmless after untrusted input.
- 143 A label an enforcement point reports comes from the act it saw, and a name the caller wrote cannot take it off or avoid it.
- 160 Tool output on the OpenAI chat wire raises the taint it raises on the Anthropic wire, and a tool call on that wire is judged in every shape the wire records one.
- 202 A key with a short prefix is a key where it stands apart from what is before it, or where its own structure says so.

### MCP broker and tool scan

- 74 The policy plane is told which call the broker is about to make, what it is shown is bounded, and it is shown before any secret is in it.
- 76 The broker speaks MCP's streamable HTTP to its upstream: it says what it accepts, and it reads what it said it accepts.
- 77 The broker carries the session a stateful MCP server opens, bound to the server that opened it and the credential that asked.
- 91 A tool the broker saw change since it was pinned cannot be called while scan is block.
- 92 The scan reads what a tool's metadata says, in every text the model reads, and it reports the shape rather than the secret.
- 100 The argument cap TokenFuse applies to a tool call equals the bound the policy plane refuses at, and the two constants are held equal.
- 108 A brokered call's `tool_call` record names the run the caller named.
- 142 A message the MCP broker cannot judge is refused whole and never forwarded: a JSON-RPC batch, anything that is not one JSON object, and an object whose `method` is not a string.
- 146 The MCP broker's `tools/list` leaves out the tools wardryx refuses the calling agent outright, under `deny_tool` or outside an `allow_tool` list, and nothing else.
- 154 An operator's pin acknowledges the declared-tools scan's findings on one exact text, and never hidden text or a credential.
- 179 A held tool call says to repeat it only when the policy plane said a repeat opens it, and the model path never does.
- 187 A peer that says nothing does not hold the broker: every connection, poll and wait for an upstream has a limit in time and in bytes, a tool call that got no answer is said to have an unknown outcome, and no log line, record or error shows a credential of a peer's URL.
- 188 A call that names no MCP server goes to the default or to the only named one, and is refused with the names otherwise.
- 189 Nothing outside the broker waits for a silent or slow peer without end either: every outward call has a limit in time and in bytes, every server gives up on a client that does not finish its request (over HTTP/2, its body), and a model's stream is never cut by a limit on its length.
- 190 The broker works on no more calls at once than its operator allows, and a call over that is refused before the policy plane or the upstream hears of it.
- 191 A held call is a question to the user of a client that can ask one, and nothing that client sends back opens the call.
- 192 What became of a brokered tool call is on the bus: a caller that took it back, once, and an end with no answer, once, joined to its `tool_call` record by an id.
- 193 The broker reads no byte of a call's body before it knows the caller and has a place for the call.
- 194 What DLP finds is masked in the values of a JSON body, never in its text, and a body that cannot be masked does not go on.
- 195 Every door that knows its caller from the headers asks who it is before it reads the body.
- 196 A call refused because nobody could judge it says whether that passes by itself.
- 197 A `tokenfuse` report that failed says so in its exit code.
- 198 A body the gateway cannot read stops at an LLM door wherever something that judges what a call says can stop it.
- 199 Every message the MCP broker sends to a tool server was judged whole, whatever its method.
- 200 What an LLM door sends beside the text of a body is scanned as the text it holds.
- 201 A number is personal data for a stated reason, and a door acts on it only when the scanner is sure.
- 203 A file is read whole or it is not read.

### Provider doors, TLS and defaults

- 17 A guarantee that is off until somebody sets a variable is not a guarantee.
- 98 A security switch that cannot read its own value refuses to start, and a measurement switch says so by decision.
- 136 The gateway's defaults are a profile, governed unless an operator names observe, and every variable an operator sets wins over it.
- 137 Under the governed profile, a listener beyond loopback authenticates its callers or does not start, and every documented way of starting the image says which.
- 151 The gateway's outbound TLS is hybrid post-quantum, and its key exchange groups are pinned: X25519MLKEM768, X25519, secp256r1, in that order.
- 163 A response header's text is made legal before it is set, and a reason the body keeps is not changed to suit a header.
- 166 The Converse door forwards the request it judged to the model it priced, and relays only frames it verified.
- 167 On the Converse door in `assume-role-per-agent`, each agent's calls are signed under that agent's own role session, so AWS bills each agent as its own principal.
- 169 With an operator's Amazon Bedrock guardrail set, every Converse call carries it, and its charge is reserved before the call and settled as its own row, never as zero.
- 170 A Converse call carries the AWS identity the operator chose, and never another one in its place.

### Claims, pages, build and CI

- 4 "Honesty is a feature."
- 11 A silenced advisory carries a reason, and the reason is re-established on every run.
- 12 A number this repository states about itself is checked against itself, in every file that states it.
- 16 A command this repository tells somebody to run can run.
- 19 A check that reads configuration proves nothing about behaviour.
- 21 Radar reports what it sees; it is not where the sensor grows.
- 22 A tool CI installs by name is installed at a named version.
- 33 A framework row is a claim about what the code ENFORCES, and what this product is merely relevant to is a different list with a different type.
- 34 One binary runs two processes, and a door added to one of them is not a door.
- 40 A binary that cannot say what it is has to be run to find out.
- 78 A crate has one integration-test binary, and a debug build carries line tables, not full debug info.
- 97 The OWASP MCP Top 10 rows claim only what a test holds, and the list they cite was read, not recalled.
- 101 No tracked file in this public repository quotes the owner, and none names him as the one who said, asked, decided or found something.
- 102 A page this repository serves builds no markup out of the data it shows.
- 113 The teeth harness runs as CI shards, the shards together run every case exactly once, and their count is written once, in the workflow.
- 145 A check says what the text holds, not which of a writer and its reader finished first.
- 174 The Python SDK is published from its release tag, tested and built with what CI tests and builds it with, and the job that holds the PyPI token runs none of its code.
- 175 This file carries every invariant by number and title, and the text lives in one file per invariant.


## Conventions

- **No long dashes** anywhere: not in code comments, docs, commit messages, or
  PR bodies. Use a comma, a colon, parentheses, or a short hyphen.
- Nothing paid or metered gets enabled without telling the user first and
  getting agreement.
- Do not delete or revoke keys, tokens, or certificates on your own initiative.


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
- **Design docs are numbered** (`docs/NN-name.md`); a new one takes the next
  number. The product
  strategy lives outside this repository; ask before touching product framing.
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

## Coverage floor

Total test coverage measured in CI may not fall below the number in `.coverage-floor`, and that number may only rise: it was set to the first CI measurement minus one point, and is raised when coverage rises. The goal is 90% (the `# target:` line in that file); the floor is raised towards it, and the job summary prints the total, the slack above the floor and the gap to the target. *(gate: `scripts/coverage-floor.sh check` and `ratchet` in CI; teeth cases in `scripts/gates-have-teeth.sh`)*

## Mutation testing

A weekly run (`.github/workflows/mutation.yml`, Sundays, also by hand with `workflow_dispatch`) breaks the product code one fault at a time with cargo-mutants 27.1.0, split into 8 shards with a time budget each, and puts the count of caught and missed mutants on the run page. Measured, not gated: no score is required yet.
