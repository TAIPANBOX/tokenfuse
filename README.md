<div align="center">

<img src="docs/assets/logo.png" width="76" alt="TokenFuse">

# TokenFuse

### The runtime kill-switch for AI agents: cap their spend, stop runaway loops before they bill you.

**A proxy you drop in front of every LLM call - it also blocks poisoned MCP tools and keeps secrets out of the model.**

> The kill-switch isn't a dashboard button you press after the fact - it's an HTTP 402 the gateway returns mid-run, before the provider bills you.

<<<<<<< HEAD
![release](https://img.shields.io/badge/release-v1.43.1-brightgreen)
=======
![tests](https://img.shields.io/badge/tests-3990-brightgreen)
>>>>>>> 5c3c0772 (wip10)
![image](https://img.shields.io/badge/ghcr.io-tokenfuse-blue?logo=docker)
![license](https://img.shields.io/badge/license-Apache--2.0-blue)
![core](https://img.shields.io/badge/core-Rust-orange)
![control%20plane](https://img.shields.io/badge/control%20plane-Rust-DEA584)
![dashboard](https://img.shields.io/badge/dashboard-Next.js-black)

</div>

---

TokenFuse is a **drop-in proxy** between your AI agents and their LLM providers. It watches every call, adds up the real cost as it happens, and, the instant an agent goes rogue (burns through its budget, spins in a loop, or pastes a secret into a prompt), it **cuts the circuit in real time**, before the damage lands. You point your agent at it with a one-line base-URL change; no SDK, no rewrite. It also ships a free scanner that catches a poisoned or "rug-pulled" MCP tool before your agent ever calls it, and a broker that keeps the secrets that tool needs out of the model's context entirely.

> **⚡ Try it in one command**, no signup, no account:
> ```bash
> docker run -p 4100:4100 -e TOKENFUSE_ALLOW_STUB=1 -e TOKENFUSE_PROFILE=observe ghcr.io/taipanbox/tokenfuse:v1.43.0
> ```
> `TOKENFUSE_ALLOW_STUB=1` is what makes this offline: with no provider behind
> it, the gateway answers from a built-in stub and meters a fixed 1000/500
> tokens, so **every figure it shows you is invented**. That flag is how you say
> you know. `TOKENFUSE_PROFILE=observe` is how you say the other thing: this
> gateway listens on every interface of the container and authenticates nobody,
> which the governed default refuses (see [Safe by default](#-safe-by-default)). Point it at a real provider and the numbers are real: see
> [**🚀 Get started**](#-get-started). Nothing to install at all: the
> [**live preview**](https://taipanbox.github.io/tokenfuse/preview/) runs the
> fleet dashboard on sample data in your browser.

<div align="center">

<img src="assets/diagram.svg" alt="TokenFuse architecture: an agent SDK points at the tokenfuse-gateway, which prices and gates every call in-line, asks Wardryx for a policy decision, replicates budgets through a raft ledger, and streams records to the Cloud dashboard" width="960">

<sub>The same service as its room on <a href="https://it-rat.com/services/tokenfuse.html">it-rat.com</a> draws it, where the diagram sits next to a simulation you can scrub back and forth.</sub>

</div>

---

## Where this fits in the stack

TokenFuse is the **spend plane and the hot-path spine** of the TAIPANBOX agent-governance stack: every agent LLM call passes through it, where it meters cost, routes to the cheapest model that meets the task tier, asks Wardryx for a per-request policy decision, and enforces the budget Breaker. The other services read the events it emits.

The diagram of what it consumes, produces and talks to: [docs/stack.md](docs/stack.md).

The full stack is TokenFuse (spend), Wardryx (policy), Vouchryx (delegation), Engram (memory), Idryx (access), Qryx (crypto), Verdryx (quality), Mockryx (pre-prod), scopyx (governed web egress), CostCrew (the bill), Trailryx (the record) and heraldyx (the mail out), on the shared Agent Passport + agent-event contract (agent-stack-go / agent-passport), configured via terraform-provider-taipan and driven from Genaryx, the console over all of it.

Run the whole open stack locally with one command via [**stack-up**](https://github.com/TAIPANBOX/stack-up); the stack's home on the web is [**it-rat.com**](https://it-rat.com).

## Live infrastructure validation

Before any public launch, TokenFuse was run on real Linux infrastructure with a real Anthropic key: a
4-node raft cluster across two datacenters (no double-spend, no split-brain), real enforcement under a
34-agent concurrent burst, and a matched-protocol cost-accounting run on Hetzner, AWS, and GCP.

The breaker fired **12 of 12 deliberate budget overruns on every one of the three clouds**, which is the
portability claim: what changes between them is the price of the machine, not the behaviour of the
control.

The charts and the Kubernetes runs: [docs/live-validation.md](docs/live-validation.md). Full write-up: [`VALIDATION.md`](VALIDATION.md).

---


## 📑 Table of contents

- [The problem TokenFuse solves](#-the-problem-tokenfuse-solves)
- [**Why TokenFuse is different**](#-why-tokenfuse-is-different) ← the differentiators
- [How it works](#-how-it-works)
- [What's inside](#-whats-inside)
- [**🚀 Get started**](#-get-started) ← install & first run
- [**Safe by default**](#-safe-by-default) ← what is on without configuration, and what it costs on upgrade
- [Scan your MCP servers & gate CI](#-scan-your-mcp-servers--gate-ci) ← free scanner + GitHub Action
- [Verify what you downloaded](#verify-what-you-downloaded)
- [Architecture](#-architecture)
- [Project status](#-project-status)
- [The bigger picture](#-the-bigger-picture-a-runtime-firewall)
- [Who is this for?](#-who-is-this-for)
- [Glossary](docs/glossary.md) · [FAQ](#-faq) · [Configuration](#%EF%B8%8F-configuration) · [Docs](#-documentation)

---

## 🔥 The problem TokenFuse solves

A chatbot makes **one** call to an LLM. An **agent** makes *hundreds*: it thinks, calls a tool, reads the result, thinks again, retries, and loops. That loop is what makes agents powerful, and it's also what makes them dangerous in three specific ways:

### 1. Cost runs away silently

Agents burn tokens dramatically faster than a single chatbot turn: one study of agentic **coding** tasks found they can consume up to **1,000× more tokens** than a single code-chat query - driven mostly by growing input context, not output - and that runs on the *same* task can vary by up to **30×** in total tokens depending on how the loop unfolds ([Bai et al., 2026](https://arxiv.org/abs/2604.22750)). The failure mode that hurts most is that **nothing looks wrong**: a looping agent still returns `200 OK`, so your APM stays green while the meter spins. The bill is the first and only symptom, and by then the money is spent.

### 2. "Per-key" limits don't understand agents

The unit that matters for an agent is the **run**: one whole task, start to finish, spanning many calls and often several sub-agents. Traditional controls cap a *user* or an *API key*. Neither can say "this one task has a $2 ceiling," neither notices that call #34 is identical to call #31 (a loop), and neither can stop a task mid-flight.

### 3. Agents are a new, live attack surface

Autonomous agents read untrusted web pages, call external **MCP** tools, and hold credentials. **65%** of organizations reported an AI-agent security incident in the last year, and **82%** discovered a *shadow* agent they didn't know was running ([Cloud Security Alliance / Token Security, "Autonomous but Not Controlled," Apr. 2026](https://cloudsecurityalliance.org/artifacts/autonomous-but-not-controlled-ai-agent-incidents-now-common-in-enterprises)). Prompt injection, secret exfiltration, and tool "rug-pulls" (a tool that changes behavior silently after a human already approved it) are runtime problems, and they can't be fixed by a code review before deploy.

**TokenFuse addresses all three, in the request path, in real time**, by enforcing per-run budgets, detecting loops, and acting as a security boundary for what agents can spend and leak.

<div align="center">

```mermaid
flowchart LR
    A["🤖 Your AI agent"] -->|"just change base_url"| T["TokenFuse"]
    T -->|"forwards if OK"| P["☁️ LLM provider<br/>(Anthropic, OpenAI…)"]
    T -.->|"blocks if runaway"| X["🛑 402 stop"]
    T -.-> D["📊 Dashboard · alerts · reports"]
    classDef brand fill:#F6B740,stroke:#0A0E13,color:#0A0E13,font-weight:bold;
    class T brand;
```

*A drop-in proxy. No SDK required, no rewrite of your agent.*

</div>

---

## 🎯 Why TokenFuse is different

Most of the tooling around AI agents watches, logs, or filters. TokenFuse sits **in the request path** and can actually stop something, in real time, at the layer where the money and the secrets move. Four things about that we haven't found built together anywhere else:

### 1. Enforcement, not observability

That's the dashboard's own tagline, and it's literal, not marketing. TokenFuse doesn't just chart what an agent spent after the fact: it estimates cost *before* the call, checks it against the run's budget and a loop detector, and returns **HTTP 402** the instant a run would go over - cutting the circuit before the provider bills you, not after. `shadow → warn → enforce` lets you prove this against real traffic before you ever let it block anything. A dashboard tells you the fire happened; TokenFuse is the breaker.

### 2. Budgets that survive a crash

A budget only means something if two gateways racing each other can't both spend it, and if it doesn't vanish the moment a process dies mid-run. TokenFuse's per-run budgets are **hierarchical** - a sub-agent's spend rolls up and is checked against every ancestor, all-or-nothing, and a sub-agent naming a parent the gateway has not opened is refused rather than checked against nothing in enforce (a would-block in shadow and warn) (the in-process ledger; the raft ledger's older walk is listed in CLAUDE.md invariant 49) - and, in cluster mode, are replicated across nodes through a **raft** state machine that can persist durably to disk (redb). The affordability check is linearized across the whole gateway fleet, so there's no cross-node double-spend, and - with durable storage enabled - a budget outlives not just a node crash but a full process restart.

### 3. Drop-in, fail-open, and fast

Point `TOKENFUSE_UPSTREAM` at Anthropic, or at an OpenAI-compatible endpoint - the gateway serves both `/v1/messages` and `/v1/chat/completions` from the same binary, and `TOKENFUSE_WIRE` (`anthropic` or `openai`; a third value, `converse`, serves Amazon Bedrock's Converse API and is never inferred, see [below](docs/get-started.md#amazon-bedrock-through-the-aws-sdk-the-converse-door)) names which one a given process forwards to, inferred from the upstream URL when it isn't set, see [docs/02](docs/02-architecture.md) - and TokenFuse prices and enforces against all of it, with a fallback price for models it doesn't recognize rather than silently letting spend go untracked. It's a one-line base-URL swap, **shadow mode first** for the budget so it's risk-free to drop in, **fail-open** so it's never a single point of failure, runs offline against a built-in fake provider (`TOKENFUSE_ALLOW_STUB=1`, which exists so that nobody mistakes invented numbers for measured ones), and it's Rust: the enforcement decision itself adds well under a microsecond in-process (~0.4 µs p99 - see [BENCHMARKS.md](BENCHMARKS.md)).

### 4. Catch a poisoned MCP tool for free, and gate CI on it

`tokenfuse mcp-scan` is a standalone, free CLI: point it at a live MCP server over Streamable HTTP or SSE, and it checks every tool and parameter description for injection phrases, credentials, instructions to chain another tool, paths to local secret files, text addressed to the model and hidden characters, then pins a fingerprint of every tool you approve and flags a **rug pull** the moment a tool's description or schema silently changes on a later fetch - exactly the supply-chain gap MCP's re-fetch-on-connect model opens up. It ships as a GitHub Action, so a rug pull fails the PR, not a future incident review; [docs/17](docs/17-rugpull-demo.md) has a runnable, self-contained demo of the whole catch. At runtime, the companion **MCP credential-broker** goes further and keeps secrets out of the model entirely: the agent only ever holds a handle like `{{secret:github_token}}`, and the real value is injected at the last hop, never in the prompt, the trace, or the model's memory.

Also worth knowing, in more detail under [What's inside](#-whats-inside): a semantic cache that serves repeated questions for $0, budget/step policies you can **backtest** against real traffic before turning them on, eBPF-based shadow-agent discovery with zero application changes, and a hosted Cloud fleet view for when one gateway isn't enough.

**Self-funding.** The token blowouts above - a single task's usage swinging by up to 30× depending on how the loop unfolds - are exactly what a per-run budget is built to catch on call one, not on the invoice three days later. Most teams don't need an ROI deck for this: the first runaway TokenFuse blocks tends to cover the bill.

---

## ⚙️ How it works

<div align="center">
<img src="docs/assets/enforcement.png" alt="TokenFuse enforcement path: budget check, loop detector, and agent firewall gate every call in-line, with a Wardryx PDP call and CallRecords to Cloud" width="900">

<sub>The money diagram: every call is priced and gated in-line, before it reaches the provider. Enforcement, not observability.</sub>
</div>

Every request flows through TokenFuse. It estimates the cost *before* the call, reserves it against the run's budget, forwards it only if it's safe, then reconciles the real cost from the streamed response.

```mermaid
sequenceDiagram
    participant A as 🤖 Agent
    participant T as TokenFuse
    participant L as ☁️ LLM provider
    A->>T: request (tagged with run id)
    T->>T: estimate cost + check budget & loops
    alt ✅ within budget, no loop
        T->>L: forward the call
        L-->>T: streamed answer
        T->>T: settle the real cost
        T-->>A: answer (passes straight through)
    else 🛑 over budget / loop detected
        T-->>A: 402 "budget_exceeded" → agent stops cleanly
        T->>T: raise an incident, export the event
    end
```

Three properties make this safe in production:

1. **Shadow → Warn → Enforce.** Start a budget in shadow mode (`TOKENFUSE_MODE=shadow`, observe only); flip to enforce when you trust it. Enforcement is the default now, so the first step is the one you take on purpose.
2. **Fail-open by default.** If TokenFuse itself has trouble, your traffic keeps flowing, so it never becomes a single point of failure. (It can also run as a raft-replicated [HA cluster](docs/10-ha-cluster.md), so budgets survive a node or a restart. The cluster fails open too: a reserve it cannot agree on is granted.)
3. **Metadata-only.** It measures cost and behavior; it does **not** store prompt contents by default.

Because cost is *estimated* before the call and *settled* after it, TokenFuse's numbers are a fast pre-flight approximation reconciled against real usage, not a hard real-time guarantee - see the [FAQ](#-faq) for what that means in practice.

One case is neither settled nor released: a call the gateway has already handed to the provider when the client disconnects, before any answer has come back. The provider may or may not have run it, so its reservation stays outstanding on the run and on the unit's monthly cap rather than being written off as free; `GET /v1/runs` lists it as `retained` / `retained_usd`, and the log carries a warning naming the run and the amount. The room it holds stays held: a caller's next call cannot widen its run to absorb it (invariant 135), so only a closure or an operator's Cloud budget moves it. Nothing releases it on a timer: a person closes it with evidence through the operator console (`POST /v1/retained/close`, CLAUDE.md invariant 89; both routes are served only when `TOKENFUSE_CLOSURE_SECRET` is set). With `TOKENFUSE_EVENTS_PATH` set, the retained call is one `call_retained` event on the bus (medium) and its closure one `retained_closed` (high), so a person is told the money is held and told when it is released (invariant 90).

**Latency:** the enforcement decision adds **~0.4 µs p99** in-process; on the wire the gateway adds **~0.8 ms p50 / ~2 ms p99** over a direct provider call, negligible next to an LLM response measured in hundreds of ms to seconds. Method + numbers: [BENCHMARKS.md](BENCHMARKS.md).

---

## 🧩 What's inside

One shared core, enabled as config-gated capability packs. Every item in full: [docs/features.md](docs/features.md).

<div align="center">

<img src="docs/assets/tokenfuse-top.gif" alt="tokenfuse top: a live terminal view of every run's spend vs. budget, killing a runaway" width="720">

<sub><code>tokenfuse top</code>: a live <code>htop</code>-style view of every run's spend against its budget; press <kbd>k</kbd> to kill a runaway.</sub>

</div>

| Capability | What it does |
|---|---|
| Per-run budgets | A hard cap for a whole task, with hierarchical roll-up so a sub-agent's spend counts against its parent |
| Loop / runaway detection | Identical-call, no-new-call, ping-pong, and context-growth detectors |
| Breaker | Hard-stop a run from the API, the `tokenfuse top` TUI, or the Cloud dashboard |
| Policies and backtesting | WASM rules in any language, sandboxed; replay a candidate policy over past traffic before enforcing it |
| Semantic cache | Repeated questions served for **$0** |
| FOCUS export and analytics | Parquet traces, `tokenfuse sql`, and a FOCUS 1.2-style CSV with agent and run columns |
| Agent firewall (taint) | Block risky actions after an agent touches untrusted data |
| DLP | Refuses a call carrying a recognisable secret before it leaves; it catches carelessness, not intent |
| Personal data *(opt-in)* | Masks or refuses e-mail addresses, cards, IBANs, phone numbers and [listed national numbers of 13 countries](docs/13-security-hardening.md#countries-and-your-own-rules), each turned on in a file |
| MCP broker and scanner | Secrets swapped in at the last hop, plus a free tool-poisoning / rug-pull scanner |
| HA raft cluster | Replicated budgets, durable storage, runtime membership, token auth + TLS |
| Hosted Cloud | Control plane and dashboard: fleet-wide spend, kill-switch, central budgets |
| Evidence and audit | Compliance evidence pack, hash-chained audit trail, agent-event NDJSON export |

---

## 🚀 Get started

TokenFuse is a **proxy**: start it, then point your agent at it instead of the provider. Three steps, ~2 minutes.

### Step 1. Start TokenFuse

Published to GitHub Container Registry, so it runs anywhere with Docker, nothing to compile:

```bash
docker run -p 4100:4100 -e TOKENFUSE_ALLOW_STUB=1 -e TOKENFUSE_PROFILE=observe ghcr.io/taipanbox/tokenfuse:v1.43.0
```

A working gateway on **http://localhost:4100**, answering from a built-in fake
provider so you can try it offline. `TOKENFUSE_PROFILE=observe` keeps the
defaults this release inherited from v1.18.0 (budgets, the firewall and the
policy hook observe rather than enforce, and nothing authenticates callers),
which a trial on your own machine wants. Leave it out and the gateway enforces
by default, and refuses to start on this interface until something authenticates
its callers (see [Safe by default](#-safe-by-default)).

**Why that flag is not optional.** Without a provider the gateway would answer
every call itself and meter a fixed 1000 input / 500 output tokens as real
spend, so both the model's answers and the money would be invented, and both
would look plausible from either end. That happened on a live cluster whose
manifest simply had not set `TOKENFUSE_UPSTREAM`: every call returned `200`,
each was billed `$0.0035`, and nothing warned. So the stub is opt-in, and a
gateway with neither a provider nor this flag refuses to start and prints both
ways forward.

<details><summary>Prefer to build from source? (needs Rust)</summary>

```bash
git clone https://github.com/TAIPANBOX/tokenfuse.git
cd tokenfuse
TOKENFUSE_ALLOW_STUB=1 cargo run -p tokenfuse-gateway   # gateway on http://localhost:4100
```

Or skip the build: grab a prebuilt binary from the [Releases page](https://github.com/TAIPANBOX/tokenfuse/releases) and run `tokenfuse --version` to confirm which one you downloaded, with no provider configured and nothing else set up.
</details>

### Step 2. Point it at your real LLM provider

Tell TokenFuse where the provider is with `TOKENFUSE_UPSTREAM`, then change **one line** in your app, the base URL:

```bash
docker run -p 4100:4100 \
  -e TOKENFUSE_PROFILE=observe \
  -e TOKENFUSE_UPSTREAM=https://api.anthropic.com/v1/messages \
  ghcr.io/taipanbox/tokenfuse:v1.43.0

export ANTHROPIC_BASE_URL=http://localhost:4100   # Anthropic SDK
```

`TOKENFUSE_PROFILE=observe` in that command is the choice to run **without client
authentication** on this interface. Anyone who can reach port 4100 can spend
through your provider key.

### Step 3. Give a run a budget

Add two headers: a **run id** (a name for the whole task) and a **budget**. TokenFuse tallies the real cost live and returns **HTTP 402** the moment the task would blow past its cap. A call that carries no `x-fuse-run-id` is refused (`400 metering_required`).

```bash
curl http://localhost:4100/v1/messages \
  -H "content-type: application/json" \
  -H "x-fuse-run-id: my-agent-task-1" \
  -H "x-fuse-budget-usd: 0.50" \
  -d '{"model":"claude-sonnet","max_tokens":100,"messages":[{"role":"user","content":"hi"}]}'
```

The provider key file, client keys, the OpenAI door, Amazon Bedrock Converse, shadow mode and prices: [docs/get-started.md](docs/get-started.md).

### Verify what you downloaded

Every release from v0.5.0 on is signed keyless with Sigstore and carries a build-provenance attestation and an SBOM. The image tag is pinned on purpose: there is no `:latest`, so what you run is what a release page describes. The commands and the image digest: [docs/verify.md](docs/verify.md).

---

## 🔒 Safe by default

- `TOKENFUSE_PROFILE` is **`governed`**: budgets and the firewall enforce, and a listener beyond loopback refuses to start until `TOKENFUSE_CLIENT_KEYS` or `TOKENFUSE_AGENT_TOKENS` authenticates its callers. `TOKENFUSE_PROFILE=observe` is the old behaviour.
- `TOKENFUSE_DLP` is **`block`**: a call carrying a recognised secret is refused with `403 dlp_blocked`. A pattern scanner cannot stop somebody who intends to leak a secret, only somebody who did not mean to. The text of a Word file is read too, and a file that no scanner here reads (a PDF, another office document, a sound, a film, an archive) is refused; `TOKENFUSE_DLP_UNREAD=note` lets it go on with a note.
- `TOKENFUSE_REQUIRE_RUN_ID` is **on**: a call with no `x-fuse-run-id` is refused with `400 metering_required`.
- `GET /v1/policy-plane` reports what the policy PDP has actually answered.

The full table, what an upgrade changes, agent tokens and post-quantum TLS: [docs/safe-defaults.md](docs/safe-defaults.md).

---

## 🔍 Scan your MCP servers & gate CI

`tokenfuse mcp-scan` is a **free**, standalone CLI. Treat a clean scan as "none of these shapes", not as "safe".

```bash
# First run: pin the approved tool set (writes a fingerprint lockfile)
tokenfuse mcp-scan --url https://mcp.example.com/rpc \
  --lock .mcp-scan.lock.json --write-lock

# Every later run: diff against the pin and set an exit code CI can act on
tokenfuse mcp-scan --url https://mcp.example.com/rpc \
  --lock .mcp-scan.lock.json --fail-on high
```

What it reads, the GitHub Action, the rug-pull demo and the runtime MCP credential-broker: [docs/mcp-scan.md](docs/mcp-scan.md).

---

## 🏗️ Architecture

<div align="center">
<img src="docs/assets/architecture.png" alt="TokenFuse architecture: the tokenfuse-gateway hot path, the dependency-minimal tokenfuse-core, the optional tokenfuse-cluster HA raft, and tokenfuse-cloud plus the Next.js dashboard" width="900">

<sub>One Rust workspace: a hot-path gateway, a dependency-minimal core, an optional HA cluster, and the hosted Cloud.</sub>
</div>

One fast **Rust** binary in the request path, a **Rust** control plane for the Cloud, a **Next.js** dashboard. Telemetry lives in open **Parquet** files instead of a heavy database.

```mermaid
flowchart TB
    subgraph packs["🧩 Capability packs (enabled by config)"]
        direction LR
        F["💰 FinOps<br/>budgets, kill, forecast"]
        C["⚡ Cache<br/>semantic cache"]
        S["🔒 Security<br/>taint · MCP · DLP"]
        DA["🗄️ Data / RAG<br/>ingest scan · ledger"]
    end
    subgraph core["🦀 Shared core · Rust (single binary)"]
        direction LR
        I["Interception<br/>(the proxy)"]
        LE["Ledger + traces"]
        PE["Policy engine"]
        TD["Taint domain"]
    end
    packs --> core
    core --> ST["📦 Parquet + DataFusion · OTel export"]
    core -.-> HA["🧬 raft HA cluster"]
    core -.-> CL["☁️ Cloud control plane + dashboard"]
```

Design decisions and the data model: [docs/02-architecture.md](docs/02-architecture.md).

---

## 📋 Project status

**v1.43.0: the current release, functional and shipped.**

The full request path (budget enforcement, SSE passthrough, loop detection, hierarchical budgets), the intelligence/ops layer (semantic cache, WASM policies, backtesting, Parquet + `tokenfuse sql`, OTel, `tokenfuse top`, Python SDK), the security packs (agent firewall/taint, DLP, MCP scanner + credential-broker, CI Action), eBPF Radar, the raft **HA cluster** (durable storage, membership, auth, TLS), and the **hosted Cloud** (control plane + dashboard, telemetry, fleet-wide kill-switch, central budgets) are all implemented, tested in CI, and published as container images.

The newest tag, [v1.43.0](docs/releases/v1.43.0.md), is a minor release about files that no scanner reads: with a scanner in `mask` or `block`, the Anthropic and OpenAI doors refuse a PDF, an office document, a sound, a film or an archive unless you let it go on (`TOKENFUSE_DLP_UNREAD`), a picture goes on with a note, and the country packs find more of the national numbers people write. Read "Read this before you upgrade" in its notes first. Earlier releases, newest first: [docs/releases](docs/releases/README.md). Every release has its notes in `docs/releases/`.

It has **not** yet had a production hardening pass or a security audit; treat it as an early, capable release you can evaluate today, not a turnkey enterprise product. Run it in **shadow mode** first.

```bash
docker run -p 4100:4100 -e TOKENFUSE_ALLOW_STUB=1 -e TOKENFUSE_PROFILE=observe ghcr.io/taipanbox/tokenfuse:v1.43.0   # gateway, offline
cd cloud && docker compose up                                                    # + Cloud dashboard (:3000)
```

Images on GHCR: `tokenfuse` · `tokenfuse:<tag>-cluster` · `tokenfuse-control-plane` · `tokenfuse-dashboard`, every one pinned by tag (no `:latest`).

---

## 🧭 The bigger picture: a runtime firewall

TokenFuse starts as a cost tool and grows into an **agent runtime firewall**: one brand, one install. The parts reinforce each other (that's the moat): a single taint domain follows data from the web → RAG → memory → tool calls, so the thing that catches a prompt injection is the same thing that enforces a budget.

```mermaid
flowchart LR
    M["💰 Stop burning money"] --> D["🗄️ Stop leaking data"] --> FW["🔒 Control everything agents do"]
```

---

## 👥 Who is this for?

- **AI / ML engineers** shipping agents to production who've been surprised by a bill.
- **Platform / DevOps teams** who need guardrails and cost visibility across many agents.
- **Security teams** worried about what autonomous agents can *do*: prompt injection, data exfiltration, shadow agents, poisoned MCP tools.
- **Solo builders** who want a safety net that installs in one command.

---

## ❓ FAQ

**Will it slow my agent down?** Negligibly. ~0.8 ms p50 added on the wire, and responses stream straight through (no buffering). See [BENCHMARKS.md](BENCHMARKS.md).

**Do I have to change my code?** No. Change one base-URL env var so calls go through TokenFuse. An optional Python SDK adds nicer error handling.

**Does it read or store my prompts?** No. Metadata-only by default. It measures cost and behavior, not content.

**Is the budget enforcement a hard real-time guarantee?** No - be precise about this. TokenFuse estimates cost *before* forwarding a call and settles the real cost from the response afterward; it's a fast pre-flight approximation reconciled against actual usage, not a guarantee that not one extra cent can ever be spent. It's also **fail-open** by default: if TokenFuse itself has trouble, traffic keeps flowing rather than stalling your agents. That's a deliberate trade-off for availability. The raft **HA cluster** replicates budgets so they survive a lost node or a restart, but it does not change this: while it cannot reach consensus, a reserve fails open and the call goes through unchecked, with a warning in the log.

**Is it free?** Yes, all of it. TokenFuse is open source (Apache-2.0) and free to self-host, with no seat limits and no time limit: the CLI, the local proxy, `tokenfuse mcp-scan` and its GitHub Action, and the **Cloud** control plane and dashboard (fleet spend, alerts, central budgets, the kill-switch). There is no paid TokenFuse tier. A separate commercial product provides the **secured, managed enterprise control room** over the whole stack (authenticated remote access over a tunnel, unified fleet control, hardware-signed actions); TokenFuse itself stays free and open.

**Is it production-ready?** It is past 1.0: the surface is written and held (`COMPATIBILITY.md`), it is CI-tested and it was run on real boxes, clusters and providers before the 1.0.0 tag (`docs/releases/v1.0.0.md`), but it is not audited or battle-hardened. Start in shadow mode and evaluate.

---

## ⚙️ Configuration

The model router, the Wardryx policy hook, reviewed tool descriptions, the Cloud incident thresholds, the gateway
settings, client and admin keys and the identity map are configured through environment variables. Every variable,
its default and its meaning: [docs/configuration.md](docs/configuration.md).

---

## 🔗 Constants other repositories read

Anything downstream that has to agree with this gateway on a literal value reads
[`contracts/tokenfuse-constants.json`](contracts/tokenfuse-constants.json), generated from the Rust. What the file
carries and how to consume it: [docs/contracts.md](docs/contracts.md).

---

## 📚 Documentation

| Document | What's inside |
|---|---|
| [contracts/tokenfuse-constants.json](contracts/tokenfuse-constants.json) | The generated, versioned constants ([docs/contracts.md](docs/contracts.md)): wire strings, event severities, trace columns, prices. Read this instead of retyping them |
| [docs/releases](docs/releases/README.md) | Current status and history: the release index, newest first, with every release's notes |
| [PROGRESS.md](PROGRESS.md) | Component-by-component build status & tests, dated |
| [OpenTelemetry spans](docs/otel.md) | What each OTLP span holds, and the GenAI names `TOKENFUSE_OTLP_SEMCONV` chooses |
| [Configuration](docs/configuration.md) | Every environment variable: router, policy hook, incidents, gateway settings, client and admin keys, identity map |
| [Contracts](docs/contracts.md) | The constants other repositories read, and how to consume them |
| [What's inside](docs/features.md) | Every capability in full, and the Agent Passport headers |
| [Get started](docs/get-started.md) | A real provider, the OpenAI and Bedrock Converse doors, budgets, prices |
| [Safe by default](docs/safe-defaults.md) | What is on without configuration and what it costs on upgrade |
| [MCP scan](docs/mcp-scan.md) | The scanner, the CI Action and the credential-broker's door |
| [Skill scan](docs/skill-scan.md) | Agent skill folders: the scan, the pins, the CI Action and a hook for the agent's host |
| [Verify downloads](docs/verify.md) | Signature, checksum and attestation commands, and the image digest |
| [Live validation](docs/live-validation.md) | The real-infrastructure and Kubernetes runs |
| [Stack](docs/stack.md) | Where TokenFuse sits among the other services |
| [Glossary](docs/glossary.md) | Plain-English meanings of the terms used here |
| [BENCHMARKS.md](BENCHMARKS.md) | Latency methodology + numbers |
| [01 · Research](docs/01-research.md) | The pain points and hard numbers behind the idea |
| [02 · Architecture](docs/02-architecture.md) | Rust core, ADRs, data model, policy language |
| [03 · Roadmap](docs/03-roadmap.md) | Phases, demo script, metrics, risks |
| [06 · Semantic cache](docs/06-semantic-cache.md) · [07 · Taint model](docs/07-taint-model.md) | Detailed subsystem designs |
| [08 · Security extensions](docs/08-security-extensions.md) | MCP broker, RAG scanning, agent identity |
| [10 · HA cluster](docs/10-ha-cluster.md) · [11 · Hosted Cloud](docs/11-hosted-cloud.md) · [12 · MCP credential-broker](docs/12-mcp-credential-broker.md) | The distributed + cloud + security layers |
| [13 · Security model & hardening](docs/13-security-hardening.md) | Trust boundaries, implemented controls, `cargo audit` gate |
| [16 · Design system](docs/16-design-system.md) | The "fuse" visual identity: tokens, components, and how the dashboard is put together |
| [17 · Rug-pull demo](docs/17-rugpull-demo.md) | `cargo run --example rugpull_demo` - a self-contained, lab-only demo of the live rug-pull scanner catching a tool that mutates post-approval |
| [19 · Wave-2 governance](docs/19-wave2-governance.md) | Model router, the Wardryx policy hook (PEP/PDP split), Cloud replay + the regulator evidence pack, and per-instance Parquet trace segments: the design notes behind [docs/configuration.md](docs/configuration.md) |
| [20 · Identity map](docs/20-identity-map.md) | Key ↔ agent ↔ business-unit binding, strict mode, and monthly unit budgets: the design + build plan behind the "Identity map" section of [docs/configuration.md](docs/configuration.md) |
| [21 · Tool runs](docs/21-tool-runs.md) | What counts as a tool run (Anthropic/OpenAI, streaming/non-streaming), the nullable `tool_calls` trace column, and why v1 is observed-only with no budgets |
| [22 · Key lifecycle](docs/22-key-lifecycle.md) | `GET /v1/keys`: a read-only report on the shape a gateway's client keys are in |
| [23 · MCP broker v2](docs/23-mcp-broker-v2.md) | Named upstreams, a policy gate and tool-call audit for the credential-broker |
| [24 · MCP proof door](docs/24-mcp-proof-door.md) | CIMD client ids and DPoP proofs as the broker's door credential, instead of a shared secret |
| [25 · Delegation door](docs/25-the-delegation-door.md) | Who a call is acting for, whether anybody checked, and what happens when the authority is withdrawn |
| [26 · OpenAI door](docs/26-the-openai-door.md) | The OpenAI-compatible `/v1/chat/completions` door: the same enforcement, a second wire shape |
| [27 · Governed profile](docs/27-the-governed-profile.md) | `TOKENFUSE_PROFILE`: what an unconfigured gateway does, `governed` or `observe` |
| [28 · Post-quantum TLS](docs/28-post-quantum-tls.md) | The hybrid X25519MLKEM768 key exchange on every outbound leg, the pinned groups, and the CNSA 2.0 measurements |
| [29 · Bedrock Converse door](docs/29-the-bedrock-converse-door.md) | `Converse` and `ConverseStream` for the AWS SDKs: the same enforcement, a third wire shape, the model id and the event stream read once and verified |

---

## 📜 License

[Apache License 2.0](LICENSE).

<div align="center">
<sub>Built in the open. Diagrams render natively on GitHub (Mermaid).</sub>
</div>
</content>
