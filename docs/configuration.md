# Configuration

Wave 2 added three opt-in integrations, each **off by default** and each a true no-op until you set its env var. Full design notes: [docs/19-wave2-governance.md](19-wave2-governance.md).

**Model router** (route each call to the cheapest model that still clears the task's quality tier):

| Env var | Values / default | Meaning |
|---|---|---|
| `TOKENFUSE_ROUTER` | `off` (default) · `shadow` · `on` | `shadow` reports the route it would take without rewriting the request; `on` rewrites the model. |
| `TOKENFUSE_ROUTER_RULES` | path to a JSON rules file (optional) | Task-class → required tier + candidate models. Used only when the router is on; it is off by default. The built-in table uses Claude Haiku 5.5, Sonnet 5.6 and Opus 5.6, so with the router on a cheap or default class request naming Haiku 4.5 goes to Haiku 5.5. A 5.5 answer can start with a `thinking` block (its text empty): select content blocks by `type`, not by position. 5.5 also counts about 30% more tokens, so a small `max_tokens` can end before any text, it can answer with `stop_reason: "refusal"`, and a Priority Tier commitment on 4.5 does not apply to it. To keep 4.5, leave the router off or name it in a rules file. A request is never moved, up or down, to a built-in model that answers 400 to what it carries (invariant 173): for all three, `temperature`, `top_p`, `top_k`, `thinking.type` `enabled` or `between_tools`, a trailing assistant message, a `computer_2024*`/`computer_2025*` tool; for Sonnet 5.6 and Opus 5.6 also `thinking.type: "disabled"` and a forced `tool_choice`; for all three `disabled` at effort `xhigh` or `max`. The same is read from the OpenAI wire (`temperature`, `top_p`, a trailing assistant message, a forced `tool_choice`) and from Converse (`inferenceConfig.temperature`/`topP`, `additionalModelRequestFields`, `toolConfig.toolChoice`). Unset, unreadable, or malformed falls open to the built-in defaults (logged). |

Request header `x-fuse-task-type` names the task class (e.g. `cheap`, `hard`). Response header `x-fuse-router` reports the decision: `<model>=kept`, `<from>-><to>` when a route was applied, or `would-<from>-><to>` in shadow mode. Router savings are booked as their own dimension, separate from cache savings.

**Wardryx policy hook** (a PEP calling an external [Wardryx](https://github.com/TAIPANBOX/wardryx) PDP for allow / deny / hold decisions):

| Env var | Values / default | Meaning |
|---|---|---|
| `TOKENFUSE_WARDRYX_URL` | URL (unset ⇒ hook off) | The PDP's `/v1/decide` base URL. Unset forces `off` regardless of mode. |
| `TOKENFUSE_WARDRYX_MODE` | `off` (default under `observe`; `enforce` under the governed profile once `TOKENFUSE_WARDRYX_URL` is set) · `shadow` · `enforce` | `shadow` reports `would-allow`/`would-deny`/`would-hold` and never blocks; `enforce` blocks. On the MCP broker, `enforce` also leaves out of a `tools/list` answer the tools wardryx refuses the named agent outright, under `deny_tool` or outside an `allow_tool` list, and only those (a tool with no grant stays listed, so its call can be held for approval); `shadow` lists everything and writes `_tokenfuse.tools_would_hide`; a wardryx that does not answer leaves the list whole. |
| `TOKENFUSE_WARDRYX_FAILMODE` | `closed` (default under `enforce`) · `open` (default otherwise) | Behaviour when the PDP is unreachable: fail-open allows, fail-closed denies. Unset under `enforce` it is `closed`, so an outage of the policy plane refuses what the policy would judge; an explicit `open` still works and is said once at startup. |
| `TOKENFUSE_WARDRYX_KEY` | bearer token (optional) | Sent to the PDP. |
| `TOKENFUSE_WARDRYX_TIMEOUT_MS` | default `50` | Per-decision timeout on the model path. When set, it is also the MCP broker's timeout on a `tools/call` unless the next variable is set. |
| `TOKENFUSE_MCP_UPSTREAM` | unset | The MCP broker's default upstream: where a call with no `X-Fuse-Mcp-Upstream` header goes. |
| `TOKENFUSE_MCP_UPSTREAMS` | unset | `name=url,...`: named upstreams, selected per call by `X-Fuse-Mcp-Upstream`. With no default, one entry is the default; with several, a call that names none is refused and told the names ([docs/23](23-mcp-broker-v2.md)). |
| `TOKENFUSE_MCP_UPSTREAM_CREDENTIALS` | unset | `name=/path,...`: a mounted file per MCP upstream (`default` for `TOKENFUSE_MCP_UPSTREAM`) whose first line is a bearer token the broker sends to that upstream as `Authorization: Bearer`, never the caller's own. One bad entry stops the broker at start, naming the file and never the token ([docs/23](23-mcp-broker-v2.md)). |
| `TOKENFUSE_MCP_UPSTREAM_TIMEOUT_SECS` | default `600` | How long the MCP broker waits while an upstream sends nothing: until its answer begins, then between two pieces of it. An upstream that keeps sending is not cut by it. Past it the agent gets an error, and for a `tools/call` the error says the call may have run and is not to be repeated blindly ([docs/23](23-mcp-broker-v2.md)). Zero or a value that is not a whole number stops the broker at start. |
| `TOKENFUSE_MCP_UPSTREAM_TOTAL_TIMEOUT_SECS` | default `14400` (4 hours) | The most time one request to an upstream may take, its whole answer included, however steadily that comes. Past it the agent gets the same kind of error. Zero, a value that is not a whole number, or one below `TOKENFUSE_MCP_UPSTREAM_TIMEOUT_SECS` stops the broker at start. |
| `TOKENFUSE_MCP_UPSTREAM_MAX_BODY_BYTES` | default `67108864` (64 MiB) | The most bytes of one upstream answer the MCP broker holds; of an event stream, the most one event may have. A larger one is an error to the agent, which for a `tools/call` says the call may have run. Zero or a value that is not a whole number stops the broker at start. |
| `TOKENFUSE_MCP_MAX_CONCURRENT_CALLS` | default `128` | The most calls the MCP broker works on at once over HTTP, each counted until its answer has gone out. One more is refused at once with code `-32011` and "this call was not sent", before the policy plane or an upstream is asked. With the byte limit above it bounds what is read from upstreams: 128 of 64 MiB, 8 GiB, by default. Held parsed, an answer can take several times its size (up to about 16 times for one made of the shortest values), so size the machine for that or lower either number. With `TOKENFUSE_MCP_DLP` or `TOKENFUSE_MCP_DLP_PII` on in any mode, one scan holds, beyond the text it reads, up to 3.25 times the size of that text and 13 MiB while it runs (221 MiB for an answer of 64 MiB), one text at a time per call. Zero or a value that is not a whole number stops the broker at start. |
| `TOKENFUSE_APPROVAL_URL_BASE` | unset | The start of the address where a person approves a held `tools/call`; the page is `<base>/approvals/<approval id>`, so the address is that of a console which opens the approval there: Genaryx does from 0.4.0. With it, an MCP client of revision 2026-07-28 that can show its user a URL is asked to, instead of getting the `-32004` refusal, when wardryx says a repeat opens the hold ([docs/23](23-mcp-broker-v2.md)). An http or https address without user info, query or fragment; anything else stops the broker at start. |
| `TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS` | default: `TOKENFUSE_WARDRYX_TIMEOUT_MS` if set, else `1000` | Timeout for the MCP broker's decision on a `tools/call` only. A tool call is not latency-critical the way a model call is, and a PDP behind a proxy (such as the typed-signal proxy, which waits up to 150 ms) needs more than 50 ms; a deny that arrives after the timeout is lost to the failmode, which is closed under `enforce` unless set to open. A value that is not a positive integer is ignored with one warning. |
| `TOKENFUSE_WARDRYX_CACHE_TTL_MS` | default `3000` (`0` disables) | Short-TTL decision cache; only decisions the PDP marks `cacheable` are ever cached (a `hold` never is). |

The `attestation_method` the PDP is told comes from the door that authenticated the call, in agent-passport's words: `dpop-key` when the request proved possession of a key (a DPoP-bound delegation, or the MCP broker's proof door), `none` otherwise, a client key and an XAA bearer token included. A caller's `x-fuse-attestation-method` header is ignored, and the gateway says so once per process, so a `deny_if_unattested` policy cannot be satisfied by a string the caller wrote.

**Reviewed tool descriptions** (a pin that acknowledges the declared-tools scan's findings on one exact text, invariant 154):

| Env var | Values / default | Meaning |
|---|---|---|
| `TOKENFUSE_DECLARED_TOOL_PINS` | unset (default) · path to a lockfile | A lockfile of tools an operator reviewed: `{"algorithm": "sha256", "version": 1, "tools": {"<name>": "<fingerprint>"}}`. A tool a request declares whose name, description and schema match its pin exactly does not raise `suspected_injection` for the scanner's `high` findings; the answer carries `x-fuse-taint: acknowledged: by pin [...]` and the log names the tool once. A credential in metadata and hidden text anywhere in the tool (zero-width, tag or bidirectional characters, an HTML comment, in the name, the description or any part of the schema) are never acknowledged. Any change to the text or the schema is unpinned again, and the answer carries `x-fuse-taint: pinned tool changed [...]` with one warning in the log naming both fingerprints. A set but unusable file stops the gateway at start. |

Getting a pin. The name and fingerprint must be the ones the gateway sees, and a client may rename a server's tools (one declares `mcp__openwrt__uci_get` for a server's `uci_get`), so a lock written from the server's own listing may not match. When a declared tool labels a run, and a pin could answer its findings, the gateway logs the pair once, ready to paste:

```
INFO ... pin="mcp__openwrt__uci_get": "60ed166e..." declared tool raised suspected_injection; after reading its text, it can be pinned by adding this pair under "tools" in the file TOKENFUSE_DECLARED_TOOL_PINS names
```

Read the tool's text first: the pair pins whatever the client declared, and the log line does not carry that text. Before pasting, save the tool as the client declares it (name, description, schema) and run `tokenfuse mcp-scan <that.json> --lock check.json --write-lock`: the fingerprint it writes must equal the logged one, or the text you read is not the text being pinned. Where a client passes a server's tools through unchanged, `tokenfuse mcp-scan <tools.json> --lock pins.json --write-lock` over the server's listing writes the same file. The file is read at start, so a new pin takes a restart.

**Shadow tool-pruning measurement** (how many input tokens go to schemas of tools the wardryx policy would deny, measured, never enforced):

| Env var | Values / default | Meaning |
|---|---|---|
| `TOKENFUSE_TOOLS_PRUNE` | `off` (default) · `shadow` | `shadow` calls wardryx's `/v1/filter-tools` (with the wardryx hook on, at least one tool declared and the agent named in `x-fuse-agent-id`), records how many of the declared tools its policy would deny and their estimated input-token cost, and sets `x-fuse-tools-would-prune`. Never changes the forwarded request in any mode. An unrecognised value is treated as `off`, logged once. |
| `TOKENFUSE_TOOL_RESULT_TOKENS` | `off` (default) · `estimate` | `estimate` records on each sent call's trace row what its tool results come to, four characters to a token: all of them, those after the last assistant turn, and their number (`x_tool_result_tokens_est`, `x_tool_result_new_tokens_est`, `x_tool_result_count` in the FOCUS export). An estimate beside the provider's `input_tokens`, never part of it and never priced. Server-side results sent back in assistant turns are counted and never new; their `encrypted_*` members and binary add nothing, so the total is then a lower bound. An unrecognised value is treated as `off`, logged once. |

The MCP broker's decision request also carries the call it is about to make, `tool_call: {name, arguments, target}`: `arguments` is `params.arguments` exactly as the agent sent it, taken before any `{{secret:NAME}}` handle is replaced (the PDP sees the handle text, never the secret), `target` is the upstream server the call routes to (the `x-fuse-mcp-upstream` name, else the default upstream's host and port). Arguments over 12 KiB serialized (the policy plane's own bound, which it refuses above that size) are not sent at all: the object arrives without `arguments` and with `arguments_truncated: true`, never a cut-off copy. The model path sends no `tool_call`, because a model call only offers tools.

A `deny` returns `403` with `x-fuse-wardryx: deny`. A `hold` returns `403` with `x-fuse-wardryx: hold` plus `x-fuse-approval-id`; obtain an approval out of band, then resubmit the identical request carrying `x-fuse-approval-token`.

**Cloud incident thresholds** (`tokenfuse-cloud`; the gateway itself needs none of these):

| Env var | Default | Trips when |
|---|---|---|
| `TOKENFUSE_CLOUD_REPLAY_EVENTS` | unset | Path to an agent-event NDJSON file the control plane reads (never writes) to reconstruct a run for `/v1/replay/{run}`. Unset ⇒ replay reports `configured:false`. |
| `TOKENFUSE_CLOUD_INCIDENT_BUDGET_BLOCKS` | `3` | A run hits ≥ this many budget-protection blocks (`budget_exhausted`). |
| `TOKENFUSE_CLOUD_INCIDENT_LOOP_REPEATS` | `3` | ≥ this many `loop_detected` decisions for one run (`sustained_loop`). |
| `TOKENFUSE_CLOUD_INCIDENT_PROVIDER_FAILURES` | `3` | A provider has failed ≥ this many calls within ten minutes, as the gateways report them to `POST /v1/provider-failures`: one `dependency_failed` incident per provider and reporting site (`dependency_failed:provider:<name>`, with `@<site>` for a site-bound key), on the console and `GET /v1/incidents` and not on the agent-event bus. |
| `TOKENFUSE_CLOUD_INCIDENT_SPEND_PER_MIN_USD` | `5.0` | The floor for `spend_spike`: an org's last-minute burn below this rate is never a spike, whatever its own baseline. |
| `TOKENFUSE_CLOUD_INCIDENT_SPIKE_MULTIPLE` | `4` (floor `2`) | How many times its own recent baseline an org's last minute has to be before `spend_spike` calls it a spike. |
| `TOKENFUSE_CLOUD_INCIDENT_FANOUT_RUNS` | `20` | The floor for `fanout_explosion`: one `agent_id` driving fewer distinct runs than this in the window is never an explosion. |
| `TOKENFUSE_CLOUD_INCIDENT_FANOUT_MULTIPLE` | `4` (floor `2`) | How many times its own habit an agent's window has to be before `fanout_explosion` calls it an explosion. |
| `TOKENFUSE_CLOUD_STALL_MINUTES` | `5` (`0` off) | A run this control plane has seen calling at least twice has made no call for this many minutes, and for longer than its own longest gap between calls (`run_stalled`, raised once per run by a sweep every 10 s; a kill, a refused last call or an outcome tag on the last call count as the run ending). |

**Cloud push to a paired iPhone** (`tokenfuse-cloud` built with the `apns` feature, which no shipped image enables; unset or unreadable ⇒ push stays disabled):

| Env var | Default | Meaning |
|---|---|---|
| `TOKENFUSE_APNS_KEY_PATH` | unset | Path to the Apple `.p8` token-signing key (a P-256 private key, PKCS#8 PEM). |
| `TOKENFUSE_APNS_KEY_ID` | unset | The key's id in the Apple Developer account. |
| `TOKENFUSE_APNS_TEAM_ID` | unset | The Apple Developer team id that issues the provider JWT. |
| `TOKENFUSE_APNS_TOPIC` | unset | The app's bundle id the push is addressed to. |
| `TOKENFUSE_APNS_ENV` | sandbox | `production` sends to `api.push.apple.com`; any other value to the sandbox host. |

**The gateway's side of the Cloud** (read by the gateway, not by the control plane above; it connects only when both are set and not empty):

| Env var | Default | Meaning |
|---|---|---|
| `TOKENFUSE_CLOUD_URL` | unset ⇒ no Cloud sink | The base URL of the control plane. |
| `TOKENFUSE_CLOUD_KEY` | unset ⇒ no Cloud sink | The site's ingest key, `secret:org:ingest:site-name` (see the Hosted Cloud bullet under [What's inside](features.md)). |

Shipped in the same change as replay: the Cloud **regulator evidence pack** (`/v1/compliance/evidence`: EU AI Act / SR 11-7 / SOC 2 sections, each control graded from this org's live decision + incident data, not the replay file itself). Full picture, including the hash-chained audit trail and the free CLI: [What's inside](features.md).

**The FOCUS 1.5 export** (`tokenfuse focus-export --spec 1.5`, [its page](focus-export.md)):

| Env var | Default | Meaning |
|---|---|---|
| `TOKENFUSE_BILLING_ACCOUNT_ID` | unset ⇒ `--billing-account-id` is required | The account the provider bills, as `<id>` or `<invoice issuer>=<id>`. Read when no `--billing-account-id` is given. |
| `TOKENFUSE_BILLING_ACCOUNT_NAME` | unset ⇒ an empty name | Its name, in the same form. Read when no `--billing-account-name` is given. |

**Trace + unit-economics** (already present, documented here for completeness): set `TOKENFUSE_DATA_DIR` to write Parquet trace segments (read back by `focus-export` / `outcomes` / `run-cost` / `sql`). A segment reaches disk at 256 buffered calls, on a two-second flush tick, or on shutdown (SIGINT or SIGTERM), whichever comes first, so it is safe to look in the directory a few seconds after any call. Request header `x-fuse-outcome` tags a call's result with an **opaque** string, captured verbatim and never validated against a fixed vocabulary; the illustrative values TokenFuse and [Verdryx](https://github.com/TAIPANBOX/verdryx) both use are `case_resolved`, `escalated`, `abandoned`.

**Other gateway settings:**

| Env var | Default | Meaning |
|---|---|---|
| `TOKENFUSE_OTLP_ENDPOINT` | unset or empty ⇒ no OTel export | The OTLP endpoint the gateway sends its telemetry to, alongside the Parquet traces. |
| `TOKENFUSE_OTLP_SEMCONV` | `transition` (default) · `latest` | Which OpenTelemetry GenAI names each span is written in ([otel.md](otel.md)). `transition` keeps every attribute an earlier release wrote and adds the current ones; `latest` writes the current names and meanings only, so `gen_ai.usage.input_tokens` then counts the cache inside it. An unrecognised value is treated as `transition`, with a warning. |
| `TOKENFUSE_KEY_RPS` | unset (off) | Calls per second each caller (client key, agent token, or all unauthenticated callers together) may make on the LLM doors; over it the call is refused `429` with `Retry-After`, before anything is reserved. A value that is not a positive number stops the gateway at start. |
| `TOKENFUSE_KEY_BURST` | the rate, at least 1 | The most calls a caller's bucket holds at once; needs `TOKENFUSE_KEY_RPS`. |
| `TOKENFUSE_KEY_CONCURRENCY` | unset (off) | Calls in flight per caller, counted until the answer, streamed or not, has gone out; over it the call is refused `429`. |
| `TOKENFUSE_MAX_BODY_BYTES` | `16777216` (16 MiB) | The most request-body bytes the gateway accepts; a larger body is refused. A value that is not a number is ignored. With `TOKENFUSE_DLP` (`block` unless set) or `TOKENFUSE_DLP_PII` on in any mode, one scan of a prompt holds, beyond the body, up to 3.25 times its size and 13 MiB while it runs (65 MiB for a body of 16 MiB), one text at a time per call. A document in base64 is held decoded beside the body: one that is not UTF-8 in each encoding it may be in, about ten times the size of the body while it is read. |
| `TOKENFUSE_PII_CONFIG` | unset | A JSON file for the gateway: the countries whose personal numbers it looks for, how far it may go for each, your own rules and the values you allow. Needs `TOKENFUSE_DLP_PII` on. Unset, only e-mail addresses, cards, IBANs and phone numbers are looked for. A file that cannot be used stops the start. [What it may hold](13-security-hardening.md#countries-and-your-own-rules). |
| `TOKENFUSE_MCP_PII_CONFIG` | unset | The same for the MCP broker, with `TOKENFUSE_MCP_DLP_PII`. |
| `TOKENFUSE_REQUEST_HEAD_TIMEOUT_SECS` | default `75` | How long the gateway, the MCP broker, the Cloud and a cluster node each wait for the head of a request, counted from an open connection or from the last answer on it; so also how long an idle connection stays open. Keep it above the idle time of a load balancer in front (60 s for the common ones). A client that talks to the gateway directly and keeps idle connections longer than this should keep them shorter, or this value be raised. Over HTTP/2 the limits are these: the request body (the same 300 s), a peer that gives no sign of life (asked every 75 s), and a broker answer nobody takes (the same 300 s, invariant 190). An HTTP/2 connection that stays alive and idle, and a request head left unfinished on it, are kept as long as the peer answers; they hold a connection and no call. Zero or a value that is not a whole number stops the process at start. |
| `TOKENFUSE_REQUEST_BODY_TIMEOUT_SECS` | default `300` | How long the same servers wait for the whole body of a request, then `408`; and how long a client may take nothing of an answer that is ready before its connection is ended. An answer still being written, such as a model's stream, is not under it. Zero or a value that is not a whole number stops the process at start. |
| `TOKENFUSE_WIRE` | inferred from `TOKENFUSE_UPSTREAM`'s path, else `anthropic` | Which front door this process serves: `anthropic`, `openai` or `converse`. `converse` (Amazon Bedrock's Converse API) is never inferred and needs `TOKENFUSE_UPSTREAM` (the `bedrock-runtime` origin over HTTPS) and `TOKENFUSE_UPSTREAM_KEY_FILE` or `TOKENFUSE_CONVERSE_AUTH=assume-role-per-agent`; without them the process exits 2. |
| `TOKENFUSE_CONVERSE_SESSION_IDENTITY` | what `TOKENFUSE_CONVERSE_AUTH` does | `shared` (one credential for every agent), `agent` (a role session per agent) or `run` (per agent and run, with `SourceIdentity`). `agent` and `run` need `TOKENFUSE_CONVERSE_AUTH=assume-role-per-agent`, `shared` needs it unset; any other value or combination exits 2. |
| `TOKENFUSE_CONVERSE_REQUEST_METADATA` | off | `on`: the gateway writes `requestMetadata` itself (`agent`, `run`, `step`, `team`) and drops the caller's. |
| `TOKENFUSE_CONVERSE_GUARDRAIL` | unset | `<guardrail id or ARN>:<version>` of an Amazon Bedrock guardrail the Converse door writes into every `Converse` and `ConverseStream` call, trace on. The version is a published number; `DRAFT`, anything malformed, or the variable on another wire refuses to start. Its charge is reserved before the call and settled from the trace, as its own cost row in the same run budget and unit cap. |
| `TOKENFUSE_CONVERSE_GUARD_CONTENT` | unset | With a guardrail on, a request holding `guardContent` is refused, because it narrows what the guardrail reads; `allow` accepts it. |
| `TOKENFUSE_CONVERSE_GUARDRAIL_STREAM_MODE` | `sync` | `streamProcessingMode` on `converse-stream`: `sync` or `async`. |
| `TOKENFUSE_CONVERSE_GUARDRAIL_TRACE` | off | The guardrail trace carries the model output and the matched values from before masking, so it is removed from every answer and stream. `allow` gives it to a caller whose `guardrailConfig` asks for it. |
| `TOKENFUSE_CONVERSE_GUARDRAIL_POLICIES` | all five | The policies the guardrail runs, to size the reservation: `content`, `topic`, `sensitive_information`, `contextual_grounding`, `automated_reasoning`. The settlement reads what the trace reports, whatever this says. |
| `TOKENFUSE_CONVERSE_AUTH` | `key` | Which AWS principal the Converse door bills as: `key` sends `TOKENFUSE_UPSTREAM_KEY_FILE` for every agent; `assume-role-per-agent` signs each call with SigV4 under the calling agent's own session of `TOKENFUSE_CONVERSE_ROLE_ARN` (invariant 167), and refuses to start beside a key file. Any other word exits 2. |
| `TOKENFUSE_CONVERSE_ROLE_ARN` | unset | The IAM role every agent's session assumes; required in `assume-role-per-agent`, refused in `key`. |
| `TOKENFUSE_CONVERSE_AWS_CREDENTIALS_FILE` | unset | The gateway's base AWS credentials for STS, in the JSON shape `aws configure export-credentials` prints (`AccessKeyId`, `SecretAccessKey`, optional `SessionToken`); read again at every STS call, so a rotated file is used at once. Required in `assume-role-per-agent`. |
| `TOKENFUSE_CONVERSE_STS_ENDPOINT` | `https://sts.<region>.amazonaws.com` | The STS origin to ask; https, or plain http only to a loopback host. |
| `TOKENFUSE_CONVERSE_SIGNING_REGION` | the region of `TOKENFUSE_UPSTREAM` | The region SigV4 signs for; needed when the upstream is not a `bedrock-runtime.<region>.amazonaws.com` origin. |
| `TOKENFUSE_CONVERSE_SESSION_SECONDS` | `900` | The life of each role session asked of STS, 900 to 3600; a session is used until a minute before it ends. |
| `TOKENFUSE_CONVERSE_DEFAULT_MAX_TOKENS` | `4096` | The `maxTokens` the Converse door writes into a request that names none, and reserves for; a caller's own is never changed. A value that is not a whole number from 1 to 1,000,000 refuses to start. |
| `TOKENFUSE_AGENT_ID_MODE` | `off` | What to do with an `agent_id` the agent-event envelope would reject: `off` records and counts it, `warn` also logs a warning naming it, `enforce` refuses the request with `400` before it reaches a provider. Any other value exits at startup. |
| `TOKENFUSE_WASM_POLICY` | unset ⇒ no WASM policy | Path to a WASM policy file. Only a binary built with `--features wasm` reads it, and the default release build is not one. |
| `TOKENFUSE_CLOSURE_SECRET` | unset ⇒ `/v1/retained` and `/v1/retained/close` are not served | The secret the operator console shares with the gateway, which a retained-reservation closure is checked against. At least 32 bytes; a shorter value stops startup. |
| `TOKENFUSE_CHECKPOINTS_DIR` | unset ⇒ no checkpoints | The directory for the stream's signed checkpoint sidecar (SPEC 6.5.1 v1, invariant 128), separate from the events directory. Set, every variable below except the life is required, `TOKENFUSE_EVENTS_PATH` must be set and its file name must end in `.ndjson`, and anything missing or unusable refuses to start with exit 2. |
| `TOKENFUSE_CHECKPOINT_KEYRYX_URL` | none | keyryx custody's origin (`http(s)://host[:port]`, no path). Called with no proxy, and a redirect is not followed. |
| `TOKENFUSE_CHECKPOINT_KEYRYX_CONSUMER` | none | The consumer name keyryx's policy grants `delegate` on the key name to; it is part of every proof of possession. |
| `TOKENFUSE_CHECKPOINT_KEYRYX_CREDENTIAL_FILE` | none | A file holding the consumer's bearer credential for keyryx (its key, or a Kubernetes projected token), read on every request so a rotated file is used at once. |
| `TOKENFUSE_CHECKPOINT_KEY_NAME` | none | The delegated key name the checkpoint keys are certified under; the name a witness binds this stream to. |
| `TOKENFUSE_CHECKPOINT_KEY_LIFETIME_SECS` | `86400` | The life asked for each key, `600` to `604800`, keyryx's range; a key is renewed at half of it. |

**Client credentials** (opt-in, off by default):

| Env var | Default | Meaning |
|---|---|---|
| `TOKENFUSE_CLIENT_KEYS` | unset ⇒ **off** | `secret:key_id,…`. Set it and every call to `/v1/messages` or `/v1/chat/completions` must present a known secret in the `x-fuse-key` header or get `401`; each call's trace then records the resolved `key_id`. |

Until now the gateway authenticated nobody, and every identity on a call was a header the caller wrote (`x-fuse-run-id`, `x-fuse-agent-id`). That is honest for attribution a cooperating fleet reports about itself, and it is why `agent_id` is documented as attribution-only. It is not enough to key a budget on: anything a caller can choose, a caller can change, so a per-agent cap keyed on `x-fuse-agent-id` is bypassed by sending a different one, and someone else's agent id can be burned on purpose. `key_id` is the first identity on the trace the caller cannot choose.

Notes, because the details matter more than the flag:

- **Unset changes nothing.** No credential is required and `key_id` is empty. A drop-in proxy has to stay drop-in on upgrade.
- **Set-but-unusable refuses to start.** A typo, a stray quote or an empty interpolated variable would otherwise be read as "off", leaving the gateway open at exactly the moment you believed you had closed it. It exits with a message instead.
- **`x-fuse-key`, not `Authorization`.** `Authorization` on an inbound call is *your provider's* credential and is deliberately forwarded upstream; `x-fuse-*` headers never are.
- **A missing and an unknown credential are refused identically**, and the presented secret is never echoed into the error body. The operator's record does tell them apart: with `TOKENFUSE_EVENTS_PATH` set, each refusal is an `identity_mismatch` event whose `data.reason` is `missing_key` or `unknown_key`, with `data.key_fingerprint` (`sha256:` and 16 hex digits of the presented value, never the value) for an unknown one, filed under the `x-fuse-agent-id` the call claimed (or the reserved `agent://unidentified.invalid/caller` when it names none, which is what a scan looks like); one event per key and claimed agent a minute and at most sixty a minute per gateway, so a key scan is seen without flooding the bus (invariant 105). The same holds at a door that requires agent tokens (`TOKENFUSE_AGENT_TOKENS=require`), where the caller's answer is still the one `agent_token_required` body.
- **An open bind with no keys says so.** Unset on a bind that is not loopback (the shipped image binds `0.0.0.0:4100`), anyone who can reach the port spends through the gateway. The gateway prints a warning at startup naming `TOKENFUSE_CLIENT_KEYS`, and `GET /healthz?detail=1` answers `client_auth`, `bind` and the same warning as JSON. Plain `GET /healthz` still answers `ok`.
- **The tool-call check needs a key too.** With keys set, `POST /v1/fuse/check-tool-call` refuses a missing or unknown key with the same `401`, and answers a caller only about runs its own key opened: a question about a run another key opened is answered `deny` with nothing of that run in it. `POST /v1/fuse/observed-act`, where the MCP broker reports what a classified upstream answered, takes the same key and refuses a run another key opened. Without keys both answer anyone, as every door of a gateway with no keys does.
- **A run belongs to the key that opened it.** With keys set, a run is owned by the key whose metered call first named it in `x-fuse-run-id`. Another key naming that run is answered `403` with `"type": "identity_mismatch"` and `"reason": "run_owned_elsewhere"`, and nothing of the run (no label, no budget figure) is in the answer. A run that names another key's run in `x-fuse-parent-run-id` is answered `403` with `"reason": "parent_owned_elsewhere"` before anything is opened, so it neither spends that run's budget nor inherits its labels; the parent the ledger already holds is checked the same way when the header is omitted. One key's runs may roll up into another key's runs only when the identity map lists the child key under the parent key's `may_parent`. Each refusal is one `identity_mismatch` event filed under the caller, never under the contested run. With `TOKENFUSE_DATA_DIR` set the owners are journaled in `run-owners.ndjson` and survive a restart (a journal that exists and cannot be read stops the gateway at startup); without it the gateway says at startup that ownership is process-local. Without keys there are no owners and nothing changes (invariant 120). **Upgrade effect:** a deployment where two keys share a run id, or where a worker key names a coordinator key's run as its parent, now gets these 403s; give each key its own run ids, or list the worker key under the coordinator key's `may_parent`.
- **Scope, stated plainly:** both model doors, `/v1/messages` and `/v1/chat/completions`, and the tool-call check share this check. This adds identity; the budget enforced against it is the identity map, next.

**Admin keys: `/v1/runs`, `/v1/runs/{id}/kill`, `/v1/keys`, `/v1/policy-plane`, `/v1/agent-ids`, `/v1/price-book`** (loopback-safe by default; a wide bind needs a key):

| Env var | Default | Meaning |
|---|---|---|
| `TOKENFUSE_ADMIN_KEYS` | unset ⇒ **off on loopback** | Comma-separated bearer keys, same trimming rules as `TOKENFUSE_CLIENT_KEYS`. Set it and every one of the six routes above needs `Authorization: Bearer <key>` matching one, or `401`. |
| `TOKENFUSE_ALLOW_OPEN_OBS` | unset ⇒ **off** | Set to `1` to keep the six routes open on a non-loopback bind with no `TOKENFUSE_ADMIN_KEYS` configured (see below). Logged as a warning either way. |

These routes list every run's budget and spend, list key ids, enumerate agent identities, name the model ids callers sent, and kill any run, and until now they carried no authentication at all: the comment beside them said the gateway binds loopback by default, which is true and was not the whole picture, because `TOKENFUSE_ADDR=0.0.0.0:...` (the shipped Docker image's default) makes them reachable from the network. The posture now mirrors the MCP broker's door: nothing configured on a loopback bind changes nothing; nothing configured on a wide bind refuses every request to these six with `403 admin_keys_required` until `TOKENFUSE_ADMIN_KEYS` is set or `TOKENFUSE_ALLOW_OPEN_OBS=1` opts back into the old behaviour; a configured key is required regardless of the bind. `/healthz` and `/v1/messages` are never behind this gate.

**Identity map: key ↔ agent ↔ business unit, plus monthly unit budgets** (opt-in, off by default; design notes in [docs/20](20-identity-map.md)):

| Env var | Default | Meaning |
|---|---|---|
| `TOKENFUSE_IDENTITY_MAP` | unset ⇒ **off** | Path to a JSON map with three sections: `units` (each optionally carrying `budget_usd_month`), `keys` (which `key_id` belongs to which unit, and which `agent://` ids it may present), `prefixes` (attribution fallback for unkeyed traffic; a caller that DID present a known key with no `keys` entry also lands here, and under strict that is refused rather than letting it pick its own unit by header). Set-but-unusable refuses to start, same posture as `TOKENFUSE_CLIENT_KEYS`. |
| `TOKENFUSE_IDENTITY_STRICT` | `enforce` | `off \| warn \| enforce`, governing the key↔agent binding check AND whether a header may contradict a chain a delegation token proved: `warn` lets the call through with `x-fuse-identity: would-block=<reason>` and the same reason on its trace row (`identity_reason`), its FOCUS row (`x_identity_reason`) and in the Cloud; `enforce` returns `403` with `"type": "identity_mismatch"`. Unit budgets follow `TOKENFUSE_MODE` like every other budget. |

```json
{
  "units":    [{ "id": "treasury", "budget_usd_month": 2000.0 }],
  "keys":     [{ "key_id": "treasury-recon", "unit": "treasury",
                 "agents": ["agent://bank.example/treasury/recon"] },
               { "key_id": "treasury-bots", "unit": "treasury", "shared": true,
                 "agents": ["agent://bank.example/treasury/*"] }],
  "prefixes": [{ "match": "agent://bank.example/treasury/*", "unit": "treasury" }]
}
```

A key entry speaks for one agent: exactly one literal `agent://` id. An entry that can speak as more than one (a trailing `*`, several ids, or no `agents` list at all) refuses to load unless it says `"shared": true`, because whoever holds that key can name any of those agents and spend under its identity and budget; the gateway names every shared key at startup. One key per agent, or an agent token per agent (`TOKENFUSE_AGENT_TOKENS`), is what tells agents apart (invariant 159). Upgrading from 1.29 or earlier, a map whose entries carry a `*` or no `agents` list stops the gateway at start until each such entry is split into one key per agent or marked shared.

This closes the loop the client-credential slice opened: a credential (`key_id`) listed in `keys` is bound to the agent ids it may present, and under `TOKENFUSE_IDENTITY_STRICT` one that is **not** listed there cannot make up the difference by choosing an agent id (it used to reach the prefix fallback, where an id matching nothing skipped the monthly cap and an id matching another unit's prefix charged that unit). **`enforce` is the default since 2026-08-27**, and `off` restores the old behaviour in one variable. A deployment that configured neither client keys nor a delegation issuer is unaffected either way: a mismatch needs something to mismatch with, and both sources are opt-in. Agents roll up into a business unit, and the unit gets the first budget **above** the run - a UTC-calendar-month cap enforced with the same reserve-then-settle discipline as run budgets (`402`, `"type": "unit_budget_exceeded"`, with the unit's numbers). Every trace row now carries a server-resolved `unit` column (nullable-evolution, old files keep reading), `focus-export` grows an `x_unit` column so per-unit chargeback is a spreadsheet filter, and the Cloud aggregates per-unit spend (`GET /v1/units`, all-time plus a month-to-date rollup over the same UTC-month window the caps enforce - the figure the dashboard's Business units card compares against the monthly caps) with central per-unit cap overrides (`POST /v1/units/{id}/budget`, polled by every gateway of the org). Unmapped spend stays visible as the `unassigned` bucket, never silently dropped.

Limits, stated plainly: unit counters are in-process and per-gateway - they reset on restart, and a gateway with a control plane configured seeds the current month's tally from `GET /v1/units` before it listens (one log line says what was seeded, or that it could not be), then counts its own spend on top; a control plane that is not up yet does not open a gap: until the gateway has read run spend, the unit month, the Cloud budgets and kills, a call carrying `x-fuse-run-id` is answered `503 seed_pending` (retryable, `retry-after: 1`) in enforce and marked in `x-fuse-would-block` in shadow, while the gateway keeps asking in the background (invariant 103); they are not fleet-consistent across gateways (the replicated raft ledger deliberately does not grow this dimension in this change; the durable cross-fleet view of unit spend is the Cloud aggregation). Budgets remain estimate-then-settle. With client keys off, `strict` has nothing authenticated to check: binding checks stay idle and only prefix attribution applies.
