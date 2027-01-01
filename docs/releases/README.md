# Releases

The current release and what came before it, newest first.

The newest tag, [v1.43.0](v1.43.0.md), is a minor release about files that no scanner reads: with a scanner in `mask` or `block`, the Anthropic and OpenAI doors refuse a PDF, an office document, a sound, a film or an archive unless you let it go on (`TOKENFUSE_DLP_UNREAD`), a picture goes on with a note, and the country packs find more of the national numbers people write. Read "Read this before you upgrade" in its notes first.

Before it, [v1.42.0](v1.42.0.md), is a minor release about personal data: the scanner knows listed national numbers of thirteen countries, passwords and one-time codes beside a word for them and your own rules, each turned on in a file. Nothing changes until you turn it on.

Before that, [v1.41.2](v1.41.2.md), is a patch release: the scans and the gates cover everything a call or a message carries, documents and headers included, and what they judged is what is sent. Read "Before you upgrade" in its notes first.

Before that, [v1.41.1](v1.41.1.md), is a patch release: masking works on the values of a call, a door that knows its caller from the headers no longer reads a stranger's body, a refusal says whether waiting is enough, and a failed report has a failing exit code. Read "Before you upgrade" in its notes first.

Before that, [v1.41.0](v1.41.0.md), is a minor release about the MCP secret broker: the event bus says how a tool call ended when there was no answer, the broker knows its caller before it reads the body of a call, and a user's "no" to a held call withdraws the approval in Wardryx. Read "Before you upgrade" in its notes first.

Before that, [v1.40.0](v1.40.0.md), is a minor release about agent skills: `tokenfuse skill-scan` compares each skill with the digest somebody reviewed and shows known signs of trouble in it, `tokenfuse skill-verify` checks one before an agent loads it, and the GitHub Action does the same for a repository. Nothing changes for a running gateway.

Before that, [v1.39.0](v1.39.0.md), is a minor release about naming what is asked and not waiting for ever: the MCP secret broker no longer guesses which server a call is for (breaking for a broker with two or more upstreams and no default), every server gives up on a client that does not finish its request, the FOCUS 1.5 export has a price list, and a held tool call can be put to the client's user. Read "Before you upgrade" in its notes first.

Before that, [v1.38.0](v1.38.0.md), is a minor release about reading cost and not waiting for ever: `focus-export --spec 1.5` writes the ratified FOCUS 1.5 columns, `tokenfuse run-cost` splits the cost of one run into its components, and the MCP secret broker has a limit on every wait. Read "Before you upgrade" in its notes first.

Before that, [v1.37.0](v1.37.0.md), is a minor release that closes two ways of losing something quietly: the MCP secret broker hands a secret out only where it may stand, and the control plane never starts empty over a state file it cannot use. The router's cheap model is Claude Haiku 5.5. Read "Before you upgrade" in its notes first.

Before that, [v1.36.1](v1.36.1.md), is a patch release for a gateway that runs an operator's Bedrock Guardrail on the Converse door: an answer that only calls a tool is charged the guardrail units Bedrock names, not the whole reservation.

Before that, [v1.36.0](v1.36.0.md), is a minor release about what a call costs: current prices for Claude Opus 5.6 and Sonnet 5.6, fast, priority and US-only calls charged at the vendor's multiple, long prompts at the long-prompt rate, and a router whose default models are still served.

Before it, [v1.35.0](v1.35.0.md), is a minor release, mostly for the Amazon Bedrock Converse door: an operator's Bedrock Guardrail runs on every call with its charge in the budget, AWS can bill each agent or each run as its own identity, and the gateway writes `requestMetadata` itself; a key in the identity map may also name its own rate limits.

Before it, [v1.34.0](v1.34.0.md), is a minor release about how fast a revocation reaches the gateway: the delegation door asks vouchryx for its revocation list every 3 seconds instead of every 12, and the optional WebAssembly engine moves to wasmtime 50.0.5 for three advisories.

Before it, [v1.33.0](v1.33.0.md), is a minor release with one new opt-in door and one detector fix: an agent on Amazon Nova keeps the AWS SDK's own Converse format and gets the same budget stop, secret scan, tool-call judgement and loop stop as on the other doors (`TOKENFUSE_WIRE=converse`, invariant 166), and published `kubectl`, `docker` and `aws` help lines no longer read as a request for secrets.

Before it, [v1.32.0](v1.32.0.md) is a minor release about the loop detector: a repeated call is a loop when it returns nothing new, six calls in a row that were all made before are stopped whatever they returned, and context growth counts from 8,000 tokens, so an agent that checks its work after each change is left alone (invariant 165).

Before it, [v1.31.0](v1.31.0.md) is a minor release about what a cost row says: rows of calls served through Amazon Bedrock name AWS as the seller and the invoice issuer and carry the reasoning tokens (invariant 158), `--spec 1.5` writes the provider columns FOCUS 1.5 defines (invariant 164), a refusal that was already paid for names its price (invariant 162), and the price book answers when each rate ends, where its calls go after retirement and what its cache floor is (invariant 161).

Before it, [v1.30.0](v1.30.0.md) is a minor release about who a credential speaks for, with one breaking change: a static client key speaks for the one agent its identity-map entry names, at the LLM doors and at the MCP broker alike, and a key that can speak as many agents must say `"shared": true` or the gateway and the broker exit with status 2 before they listen (invariant 159); tool output on the OpenAI chat wire is read in every shape that wire uses, so a run is marked and judged there as it is on the Anthropic wire.

Before it, [v1.29.0](v1.29.0.md) is a minor release about what a call is charged: the price book carries the vendors' rates read on 2026-12-09, a dated schedule for every row so a price change takes effect on its own day (invariant 157), a lifecycle for retired and rerouted models (invariant 156), the shortest prompt each platform caches (invariant 155), and rows for Amazon Nova and gpt-oss on Bedrock in Frankfurt; `tokenfuse cache-floor` prices a workload that sits short of its platform's cache floor.

Before it, [v1.28.0](v1.28.0.md) is a minor release: every outbound connection, the provider leg first, agrees a hybrid post-quantum key exchange (X25519MLKEM768); every label a run gains is on the event bus as `taint_raised` (invariant 152); refusals of a call that names no agent are filed under a reserved subject with a per-minute ceiling (invariant 153); an operator can pin a reviewed tool description with `TOKENFUSE_DECLARED_TOOL_PINS` so its honest wording stops labelling runs (invariant 154); and wasmtime moves to 50.0.4 for fourteen advisories.

Before it, [v1.27.1](v1.27.1.md) is a patch release: the Cloud's published contract caps the replay event's delegation chain at 32 entries (agent-passport SPEC 5.1), and CI measures coverage against a floor and runs a weekly mutation sweep; nothing in the gateway's or the Cloud's behaviour changes.

Before it, [v1.27.0](v1.27.0.md) is a minor release: per-key rate and concurrency limits answer `429` with `Retry-After` (off by default, invariant 148); `rate_limited` and `price_fallback` go on the event bus; a provider that refuses the gateway's credential is one incident per caller (invariant 149); each MCP upstream gets its own credential; a child run may roll up into a parent another agent owns only through a proven delegation that names that agent (invariant 120); and shadow mode samples the cache walk.

Before it, [v1.26.0](v1.26.0.md) has every door judge a tool call's own arguments (invariant 121), hardens the streamed-call judge, adds current price rows, puts cache and reasoning tokens on the trace and the FOCUS export, and closes three dependency advisories.

Before it, in [v1.25.0](v1.25.0.md), under `TOKENFUSE_AGENT_TOKENS=require` a person's delegation rides beside the agent's own token (`x-fuse-delegation` and `x-fuse-delegation-dpop`), held to that token's key and agent, so the policy plane is told the person's chain as proven (invariant 147); `claude-fable-5-2` has its own price row.

Before it, [v1.24.0](v1.24.0.md) has the MCP broker's `tools/list` leave out the tools wardryx refuses the calling agent outright (a `deny_tool` rule, or outside an `allow_tool` list), while a tool with no grant stays listed so its call can still be held for the owner (invariant 146).

Before it, [v1.23.0](v1.23.0.md) has a held MCP tool call say why it was held, the injection detector see Unicode tag characters and bidi isolates, and every refusal text cleaned before a model reads it.

Before it, [v1.22.0](v1.22.0.md) carries a run's label to the OpenAI wire and the fetch plane, so a search the provider ran labels the run and a classified upstream is told the run in `x-fuse-run-id`, the MCP broker follows no redirect, and a call whose usage stops short is charged what it cost rather than what its opening counters said.

Before it, [v1.21.0](v1.21.0.md) has the agent firewall take a run's taint label from the act an enforcement point saw, not from the tool name the agent reported, so a read through an upstream the MCP broker classifies labels the run whatever the tool was called (invariant 143), and a provider that keeps failing is one incident in the Cloud console and API instead of one `dependency_failed` event per call (invariant 144); wasmtime moves to 49.0.5 for three advisories.

Before it, [v1.20.3](v1.20.3.md) puts a refusal at the `require` agent-token door on the event bus as the open door already did, [v1.20.2](v1.20.2.md) prices `gpt-6.1-terra` at its own row, and

[v1.20.1](v1.20.1.md) makes the MCP broker refuse a JSON-RPC batch whole instead of forwarding it unjudged.

[v1.20.0](v1.20.0.md) lets a delegation or MCP proof name any of several public origins the operator lists.

[v1.19.0](v1.19.0.md) is the security-default release: an unconfigured gateway and broker enforce what they advertise (the governed profile, see [Safe by default](../safe-defaults.md)).

[v1.18.0](v1.18.0.md) signs the event stream with checkpoints that keyryx custody certifies and lets the Cloud sign its audit manifest through keyryx.

[v1.17.0](v1.17.0.md) makes the MCP broker publish the protected resource metadata the MCP authorization specification requires, whenever the agent-token door is on.

[v1.16.0](v1.16.0.md) makes a run belong to the principal that opened it and lets the gateway hold its own provider key.

[v1.15.0](v1.15.0.md) closes five defects in agent-security defaults.

[v1.14.0](v1.14.0.md) holds budgets until the gateway has read its control plane, judges streamed tool calls as it judges buffered ones, and has the Cloud name every model a run used.

Since v0.4.0, in the releases after it (see `docs/releases/`): TokenFuse is now **free end to end** (the last plan-entitlement gating was removed from Cloud; there is no paid TokenFuse tier); the Cloud control plane **binds to loopback by default**, with `TOKENFUSE_CLOUD_HOST` as the explicit opt-in for a wider bind; the gateway **refuses to start** rather than answer from a stub and meter invented usage as spend (`TOKENFUSE_ALLOW_STUB=1` keeps the offline loop); the **MCP credential-broker** now refuses to start too, on a non-loopback bind with no `TOKENFUSE_MCP_KEYS` configured (`TOKENFUSE_MCP_ALLOW_OPEN_BIND=1` is the opt-out for a deliberately open bind); the gateway now serves an OpenAI-compatible `/v1/chat/completions` door beside `/v1/messages`, through the same enforcement pipeline, selected by `TOKENFUSE_WIRE` ([docs/26](../26-the-openai-door.md)); and the dashboard gained a no-install **[live preview](https://taipanbox.github.io/tokenfuse/preview/)** with sample data. Landed after a live cloud range on 2026-08-04: **[safe defaults](../safe-defaults.md)** (secret scanning on, unmetered pass-through off), `GET /v1/policy-plane`, and incident severity that comes from the magnitude a detector measured instead of from its name.

**v0.4.0** ("live-validation fixes, fail-closed hardening", 2026-07-15) shipped everything built since v0.3.0: the web dashboard restyled around the "fuse" identity, the MCP scanner's live `--url` mode, JSON reports, `--fail-on` exit codes and composite GitHub Action, `tokenfuse focus-export` (Parquet traces → a FinOps FOCUS-format CSV, blocked calls included as $0 rows), the opt-in agent-event NDJSON exporter (`TOKENFUSE_EVENTS_PATH`) and the `x-fuse-on-behalf-of` delegation-chain header (the shared [Agent Passport](https://github.com/TAIPANBOX/agent-passport) spec), plus the fail-closed fixes a real-infrastructure validation campaign shook out ([VALIDATION.md](../../VALIDATION.md)).

## All release notes

- [v1.35.0](v1.35.0.md)
- [v1.34.0](v1.34.0.md)
- [v1.33.0](v1.33.0.md)
- [v1.32.0](v1.32.0.md)
- [v1.31.0](v1.31.0.md)
- [v1.30.0](v1.30.0.md)
- [v1.29.0](v1.29.0.md)
- [v1.28.0](v1.28.0.md)
- [v1.27.1](v1.27.1.md)
- [v1.27.0](v1.27.0.md)
- [v1.26.0](v1.26.0.md)
- [v1.25.0](v1.25.0.md)
- [v1.24.0](v1.24.0.md)
- [v1.23.0](v1.23.0.md)
- [v1.22.0](v1.22.0.md)
- [v1.21.0](v1.21.0.md)
- [v1.20.3](v1.20.3.md)
- [v1.20.2](v1.20.2.md)
- [v1.20.1](v1.20.1.md)
- [v1.20.0](v1.20.0.md)
- [v1.19.0](v1.19.0.md)
- [v1.18.0](v1.18.0.md)
- [v1.17.0](v1.17.0.md)
- [v1.16.0](v1.16.0.md)
- [v1.15.0](v1.15.0.md)
- [v1.14.0](v1.14.0.md)
- [v1.13.2](v1.13.2.md)
- [v1.13.1](v1.13.1.md)
- [v1.13.0](v1.13.0.md)
- [v1.12.0](v1.12.0.md)
- [v1.11.1](v1.11.1.md)
- [v1.11.0](v1.11.0.md)
- [v1.10.0](v1.10.0.md)
- [v1.9.0](v1.9.0.md)
- [v1.8.0](v1.8.0.md)
- [v1.7.0](v1.7.0.md)
- [v1.6.1](v1.6.1.md)
- [v1.6.0](v1.6.0.md)
- [v1.5.0](v1.5.0.md)
- [v1.4.1](v1.4.1.md)
- [v1.4.0](v1.4.0.md)
- [v1.3.0](v1.3.0.md)
- [v1.2.0](v1.2.0.md)
- [v1.1.1](v1.1.1.md)
- [v1.1.0](v1.1.0.md)
- [v1.0.4](v1.0.4.md)
- [v1.0.3](v1.0.3.md)
- [v1.0.2](v1.0.2.md)
- [v1.0.1](v1.0.1.md)
- [v1.0.0](v1.0.0.md)
