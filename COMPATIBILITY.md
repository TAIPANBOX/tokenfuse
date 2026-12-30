# Compatibility

`TAIPANBOX/tokenfuse` promises the surface below from its 1.0 (`compat/1.0.json`, held by `scripts/compat-surface.sh` on every push). A frozen name is not removed or renamed within a major; an additive thing may appear as a minor; an experimental thing may change in any release.

Status: frozen at 1.0.0 (2026-09-14): the surface below is the promise of this major, written in the release commit and held by the gate from that commit on; every entry was measured by the 1.0 proving run (R0 to R3) on the v0.5.0 and v0.5.1 images it froze

## Frozen

### agentevent.types (19)

- `budget_exhausted`
- `sustained_loop`
- `spend_spike`
- `fanout_explosion`
- `budget_threshold`
- `run_killed`
- `breaker_tripped`
- `dlp_block`
- `taint_block`
- `mcp_drift`
- `identity_mismatch`
- `unit_cap_exceeded`
- `policy_deny`
- `tool_call`
- `dependency_failed`
- `taint_shadow`
- `taint_raised`
- `taint_cleared`
- `breaker_shadow`
- held in: `contracts/tokenfuse-constants.json`, `crates/core/src/agent_event.rs`

### breaker.reasons (9)

- `budget_exceeded`
- `policy_violation`
- `loop_detected`
- `killed`
- `wasm_policy`
- `taint_blocked`
- `dlp_blocked`
- `unit_budget_exceeded`
- `identity_mismatch`
- held in: `contracts/tokenfuse-constants.json`, `crates/core/src/breaker.rs`

### cli.binaries (2)

- `tokenfuse`
- `tokenfuse-cloud`
- held in: `components.json`

### cli.subcommands (16)

- `--version`
- `-V`
- `--help`
- `-h`
- `top`
- `sql`
- `backtest`
- `savings`
- `compliance`
- `mcp-scan`
- `focus-export`
- `firewall`
- `outcomes`
- `constants`
- `mcp-broker`
- `--openapi`
- held in: `crates/gateway/src/main.rs`, `crates/cloud/src/main.rs`

### env (84)

- `TOKENFUSE_ADDR`
- `TOKENFUSE_ADMIN_KEYS`
- `TOKENFUSE_AGENT_ID_MODE`
- `TOKENFUSE_ALLOW_OPEN_OBS`
- `TOKENFUSE_ALLOW_STUB`
- `TOKENFUSE_CACHE`
- `TOKENFUSE_CACHE_EMBEDDER`
- `TOKENFUSE_CLIENT_KEYS`
- `TOKENFUSE_DATA_DIR`
- `TOKENFUSE_DECLASSIFY_KEY`
- `TOKENFUSE_DELEGATION_AUDIENCE`
- `TOKENFUSE_DELEGATION_ISSUER`
- `TOKENFUSE_DELEGATION_JWKS`
- `TOKENFUSE_DELEGATION_REVOCATIONS`
- `TOKENFUSE_DELEGATION_REVOCATIONS_FAILMODE`
- `TOKENFUSE_DELEGATION_REVOCATIONS_INTERVAL_MS`
- `TOKENFUSE_DELEGATION_REVOCATIONS_MAX_AGE_SECS`
- `TOKENFUSE_DELEGATION_URL`
- `TOKENFUSE_DLP`
- `TOKENFUSE_DLP_PII`
- `TOKENFUSE_EVENTS_PATH`
- `TOKENFUSE_FIREWALL`
- `TOKENFUSE_FIREWALL_CONFIG`
- `TOKENFUSE_IDENTITY_MAP`
- `TOKENFUSE_IDENTITY_STRICT`
- `TOKENFUSE_MAX_BODY_BYTES`
- `TOKENFUSE_MCP_ADDR`
- `TOKENFUSE_MCP_ALLOW_OPEN_BIND`
- `TOKENFUSE_MCP_CLIENT_IDS`
- `TOKENFUSE_MCP_DLP`
- `TOKENFUSE_MCP_DLP_PII`
- `TOKENFUSE_MCP_KEYS`
- `TOKENFUSE_MCP_LOCK`
- `TOKENFUSE_MCP_PROOF_URL`
- `TOKENFUSE_MCP_REQUIRE_PROOF`
- `TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES`
- `TOKENFUSE_MCP_SCAN`
- `TOKENFUSE_MCP_SCAN_CONNECT_TIMEOUT_SECS`
- `TOKENFUSE_MCP_SCAN_MAX_BODY_BYTES`
- `TOKENFUSE_MCP_SCAN_TIMEOUT_SECS`
- `TOKENFUSE_MCP_SECRETS`
- `TOKENFUSE_MCP_SECRET_SCOPES`
- `TOKENFUSE_MCP_STDIO`
- `TOKENFUSE_MCP_TAINT_FAILMODE`
- `TOKENFUSE_MCP_TAINT_GATEWAY`
- `TOKENFUSE_MCP_UPSTREAM`
- `TOKENFUSE_MCP_UPSTREAMS`
- `TOKENFUSE_MODE`
- `TOKENFUSE_OTLP_ENDPOINT`
- `TOKENFUSE_OTLP_SEMCONV`
- `TOKENFUSE_REQUIRE_RUN_ID`
- `TOKENFUSE_ROUTER`
- `TOKENFUSE_ROUTER_RULES`
- `TOKENFUSE_UPSTREAM`
- `TOKENFUSE_UPSTREAM_CONNECT_TIMEOUT_SECS`
- `TOKENFUSE_URL`
- `TOKENFUSE_WARDRYX_CACHE_TTL_MS`
- `TOKENFUSE_WARDRYX_FAILMODE`
- `TOKENFUSE_WARDRYX_KEY`
- `TOKENFUSE_WARDRYX_MODE`
- `TOKENFUSE_WARDRYX_TIMEOUT_MS`
- `TOKENFUSE_WARDRYX_URL`
- `TOKENFUSE_WIRE`
- `TOKENFUSE_CLOUD_ALERT_PCT`
- `TOKENFUSE_CLOUD_ALLOW_DEVKEY`
- `TOKENFUSE_CLOUD_AUDIT_SIGNING_KEY`
- `TOKENFUSE_CLOUD_DATA`
- `TOKENFUSE_CLOUD_HOST`
- `TOKENFUSE_CLOUD_INCIDENT_BUDGET_BLOCKS`
- `TOKENFUSE_CLOUD_INCIDENT_FANOUT_MULTIPLE`
- `TOKENFUSE_CLOUD_INCIDENT_FANOUT_RUNS`
- `TOKENFUSE_CLOUD_INCIDENT_LOOP_REPEATS`
- `TOKENFUSE_CLOUD_INCIDENT_SPEND_PER_MIN_USD`
- `TOKENFUSE_CLOUD_INCIDENT_SPIKE_MULTIPLE`
- `TOKENFUSE_CLOUD_KEY`
- `TOKENFUSE_CLOUD_KEYS`
- `TOKENFUSE_CLOUD_OIDC_ADMIN_ROLE`
- `TOKENFUSE_CLOUD_OIDC_AUDIENCE`
- `TOKENFUSE_CLOUD_OIDC_ISSUER`
- `TOKENFUSE_CLOUD_OIDC_JWKS`
- `TOKENFUSE_CLOUD_OIDC_ORG_CLAIM`
- `TOKENFUSE_CLOUD_OIDC_ROLES_CLAIM`
- `TOKENFUSE_CLOUD_REPLAY_EVENTS`
- `TOKENFUSE_CLOUD_URL`
- held in: `components.json`

### formats.constants (1)

- `taipanbox.dev/tokenfuse-constants/v1`
- held in: `contracts/tokenfuse-constants.json`, `crates/gateway/src/constants.rs`

### formats.trace_parquet (16)

- `ts_millis`
- `run_id`
- `model`
- `decision`
- `input_tokens`
- `output_tokens`
- `cost_microusd`
- `step`
- `agent_id`
- `saved_microusd`
- `parent_run_id`
- `on_behalf_of`
- `outcome`
- `key_id`
- `unit`
- `tool_calls`
- held in: `contracts/tokenfuse-constants.json`, `crates/gateway/src/sink.rs`

### http.cloud_headers (5)

- `x-fuse-runs-window`
- `x-fuse-device`
- `x-fuse-nonce`
- `x-fuse-ts`
- `x-fuse-sig`
- held in: `crates/cloud/src/http.rs`

### http.cloud_routes (33)

- `/`
- `/healthz`
- `/openapi.json`
- `/v1/ingest`
- `/v1/runs`
- `/v1/spend`
- `/v1/agents`
- `/v1/units`
- `/v1/owners`
- `/v1/savings`
- `/v1/summary`
- `/v1/alerts`
- `/v1/series`
- `/v1/stream`
- `/v1/runs/{run}/kill`
- `/v1/kills`
- `/v1/runs/{run}/budget`
- `/v1/budgets`
- `/v1/units/{id}/budget`
- `/v1/unit-budgets`
- `/v1/incidents`
- `/v1/incidents/{id}/ack`
- `/v1/findings`
- `/v1/compliance`
- `/v1/compliance/evidence`
- `/v1/audit`
- `/v1/audit/verify`
- `/v1/audit/manifest`
- `/v1/replay/{run}`
- `/v1/pair/new`
- `/v1/pair`
- `/v1/devices/{id}/apns`
- `/v1/devices/{id}/activity`
- held in: `crates/cloud/src/http.rs`

### http.request_headers (13)

- `x-fuse-run-id`
- `x-fuse-parent-run-id`
- `x-fuse-agent-id`
- `x-fuse-budget-usd`
- `x-fuse-on-behalf-of`
- `x-fuse-key`
- `x-fuse-taint`
- `x-fuse-task-type`
- `x-fuse-outcome`
- `x-fuse-approval-token`
- `x-fuse-attestation-method`
- `x-fuse-declassify-key`
- `x-fuse-mcp-upstream`
- held in: `crates/gateway/src/proxy.rs`, `crates/gateway/src/clientkeys.rs`, `crates/gateway/src/declassify.rs`, `crates/gateway/src/mcpbroker.rs`, `crates/gateway/src/attestation.rs`

### http.response_headers (17)

- `x-fuse-mode`
- `x-fuse-step`
- `x-fuse-stream`
- `x-fuse-cost-usd`
- `x-fuse-spent-usd`
- `x-fuse-would-block`
- `x-fuse-wardryx`
- `x-fuse-identity`
- `x-fuse-router`
- `x-fuse-dlp`
- `x-fuse-taint`
- `x-fuse-cache`
- `x-fuse-similarity`
- `x-fuse-saved-usd`
- `x-fuse-price`
- `x-fuse-approval-id`
- `x-fuse-budget`
- held in: `crates/gateway/src/proxy.rs`

### http.routes (10)

- `/healthz`
- `/v1/messages`
- `/v1/chat/completions`
- `/v1/runs`
- `/v1/runs/{id}/kill`
- `/v1/keys`
- `/v1/policy-plane`
- `/v1/agent-ids`
- `/v1/fuse/check-tool-call`
- `/v1/fuse/declassify`
- held in: `crates/gateway/src/lib.rs`

### images (3)

- `tokenfuse`
- `tokenfuse-control-plane`
- `tokenfuse-dashboard`
- held in: `README.md`

### listen.defaults (2)

- `127.0.0.1:4100`
- `127.0.0.1:4200`
- held in: `components.json`, `crates/gateway/src/main.rs`

### sdk.python (15)

- `DEFAULT_GATEWAY`
- `gateway_url`
- `messages_url`
- `chat_completions_url`
- `openai_base_url`
- `run_headers`
- `raise_for_fuse`
- `check_response`
- `FuseError`
- `BudgetExceeded`
- `LoopDetected`
- `PolicyViolation`
- `Killed`
- `TaintBlocked`
- `DlpBlocked`
- held in: `sdk/python/tokenfuse/__init__.py`

## Additive within a major

- a new TOKENFUSE_CLOUD_* environment name, such as TOKENFUSE_CLOUD_CORS_ORIGINS (1.19.0, invariant 131): a name is added, never renamed or removed within this major. Its default is stated where it is declared: unset, TOKENFUSE_CLOUD_CORS_ORIGINS answers loopback origins only, where the 1.18 control plane answered every origin, which is a deliberate security change recorded in invariant 131
- a new BreakerReason wire string, a new agent-event type or a new x-fuse header: appended, published in contracts/tokenfuse-constants.json by scripts/constants.sh (invariant 14), never renamed
- the agent-event envelope schema this emitter writes (taipanbox.dev/agent-event/v0.2 today): it moves with agent-passport's SPEC in its own release (SPEC 6.2/6.4), not with this repository's
- a Parquet trace column: appended, nullable on read (invariant 6); a column is never removed or retyped within this major
- a FOCUS export column (tokenfuse focus-export, published in contracts/tokenfuse-constants.json#focus_export): appended after the existing ones, never reordered or renamed within this major; x_key_id and x_block_reason were appended in 1.7.0 (invariant 81), which also files a row refused for identity under key:<key_id> rather than the agent id it claimed; x_identity_reason was appended in 1.8.0 (invariant 87), the identity check's reason on a refusal for identity and on a call TOKENFUSE_IDENTITY_STRICT=warn forwarded; x_price_basis (known or fallback, the basis an admitted call was charged at) and x_pii_findings (the PII the scanner let through, kind=count pairs) were appended after it (invariant 109); x_cache_read_tokens, x_cache_write_tokens, x_cache_write_1h_tokens and x_reasoning_tokens (the cache and reasoning counts an admitted call was priced with, blank where the trace holds none) were appended after them (invariant 148)
- a model in the price book (contracts/tokenfuse-constants.json#price_book): a model may be added or repriced in a minor; the fallback rate and the microusd_per_mtok unit stay
- a new per-model rate column in the price book (contracts/tokenfuse-constants.json#price_book), such as cache_write_1h_per_mtok_microusd added in 1.0.1: a reader that knows the four original columns keeps reading them; a column is never removed or renamed within this major
- a long-prompt rate in the price book (contracts/tokenfuse-constants.json#price_book.long_context, added in 1.13.0, invariant 99): a model may carry one rate for a prompt above a threshold; price_book.models keeps each id's base rate in its original shape, so a reader that knows only models reads the short-prompt price and under-reads a long call on a tiered id
- tokenfuse run-cost (invariant 182): its flags, and the keys of its JSON under the schema taipanbox.dev/tokenfuse-run-cost/v1 (contracts/tokenfuse-constants.json#run_cost, described in docs/run-cost.md): a key is added, never renamed or removed under one schema version
- a new subcommand, a new TOKENFUSE_ environment name behind a new feature, a new Cloud route or gateway route (GET /v1/price-book, behind the admin keys, in 1.8.0; POST /v1/retained/close and GET /v1/retained, behind the admin keys and registered only when TOKENFUSE_CLOSURE_SECRET is set, in 1.9.0): a minor
- the JS SDK (npm tokenfuse) exports the Python names in camelCase (gatewayUrl, messagesUrl, chatCompletionsUrl, openaiBaseUrl, runHeaders, DEFAULT_GATEWAY, VERSION); sdk/js/test.js calls every one, so they are held by that test rather than by this gate, whose literal rule cannot see an unquoted JS identifier
- a new Cloud route, such as POST /v1/provider-failures (invariant 144): the report a gateway sends of failed provider calls, answered to an admin or ingest key only; a route is added, never renamed or removed within this major. The incident it opens is kind dependency_failed with the id dependency_failed:provider:<name>, or dependency_failed:provider:<name>@<site> for a key bound to a site, on GET /v1/incidents, an existing route and an existing event name, so neither the agent-event types nor SPEC 6.2 move

## Experimental

- tokenfuse skill-scan and tokenfuse skill-verify (invariants 184 to 186): the scan of agent skill folders, their lock (.skills.lock.json, tokenfuse.skill-lock/v1), the report tokenfuse.skill-scan/v1 (docs/schemas/skill-scan-report.v1.json) and the skills-path, skills-lock-path, require-pinned, skills-json-out, skills-agent and skills-artifact-name inputs of action.yml; within v1 of the report members and values are only added, and a reader ignores what it does not know; the digest is versioned on its own (docs/skill-digest.md); new in this release, so the options, the kinds of finding and the shape of the report may still move
- tokenfuse focus-export --spec 1.5 (invariants 150, 164 and 178): the ratified FOCUS 1.5 shape, one row per token kind (contracts/tokenfuse-constants.json#focus_export.spec_1_5, described in docs/focus-export.md), with --billing-account-id (or TOKENFUSE_BILLING_ACCOUNT_ID) required, and the recorded cost in EffectiveCost beside a BilledCost of 0; the party columns are ServiceProviderName, HostProviderName and InvoiceIssuerName, with the model's vendor in x_model_publisher (invariant 164), and the shape may move with the specification, so it is not promised by this major; the default export, without --spec, is the promised one; --dataset sku-price beside it (invariant 180) writes FOCUS 1.5's SKU Price dataset, a preview in that version, and its columns may move with it
- raft HA (crates/cluster, the cluster feature, TOKENFUSE_CLUSTER_*): compiled out of every shipped image; the twelve names are read only by a build nobody publishes (components.json's the_ha_capability_is_compiled_out_of_every_shipped_binary)
- WASM policies (feature wasm, TOKENFUSE_WASM_POLICY): in no shipped image
- APNs push from the Cloud (feature apns, the five TOKENFUSE_APNS_* names): in no shipped image; the device-pairing routes it serves are frozen because the shipped Cloud answers them
- radar (crates/radar, the eBPF sensor): its own workspace and CI job, Linux-only, emits no shared envelope yet (invariant 21)
- the FinOps model router (TOKENFUSE_ROUTER, TOKENFUSE_ROUTER_RULES) and the semantic cache (TOKENFUSE_CACHE, TOKENFUSE_CACHE_EMBEDDER): the variable names are frozen, their rule syntax and the x-fuse-router / x-fuse-cache header values are not
- TOKENFUSE_KEYS and TOKENFUSE_EVENTS appear in components.json and are read by nothing (a test fixture in clientkeys.rs and a hint string in firewallcli.rs); TOKENFUSE_VERSION and TOKENFUSE_GIT_SHA are build-time stamps, not configuration: none of the four is promised
- the max_tokens clamp against the remaining budget that docs/02 ADR-4 describes does not exist (docs/26 section 8); the pre-flight estimate reads the field and never rewrites it
- Cross App Access (TOKENFUSE_MCP_ACCEPT_XAA, TOKENFUSE_MCP_RESOURCE): the MCP broker's bearer door for a vouchryx-issued XAA access token and the RFC 9728 metadata it publishes while on; the grant is draft-ietf-oauth-identity-assertion-authz-grant-04, not a published RFC, and the shape may still move
- the agent-token door (TOKENFUSE_AGENT_TOKENS, TOKENFUSE_AGENT_TOKENS_STATIC_KEYS, TOKENFUSE_MCP_AGENT_TOKENS_STATIC_KEYS, TOKENFUSE_MCP_TAINT_GATEWAY_KEY_FILE, the decide request's agent_token and agent_dpop_proof members): an agent's own vouchryx access token (typ at+jwt, DPoP-bound) as a door credential at both doors and the tool-call check, the agent_token_refused and agent_token_required error types, the identity_source member told to the policy plane, and the x-fuse-delegation and x-fuse-delegation-dpop request headers that carry a person's delegation and its own proof beside the token (invariant 147); new in the first wave of the agent-security work, so the shape may still move
- signed checkpoints of the agent-event stream (TOKENFUSE_CHECKPOINTS_DIR, TOKENFUSE_CHECKPOINT_KEYRYX_URL, TOKENFUSE_CHECKPOINT_KEYRYX_CONSUMER, TOKENFUSE_CHECKPOINT_KEYRYX_CREDENTIAL_FILE, TOKENFUSE_CHECKPOINT_KEY_NAME, TOKENFUSE_CHECKPOINT_KEY_LIFETIME_SECS): the <stream>.ckpt.ndjson sidecar of agent-passport SPEC 6.5.1 format v1, signed by a key keyryx certifies (invariant 128); the record bytes are SPEC 6.5.1's, and the variable names and the keyryx exchange are new in this release, so the shape may still move
- reviewed tool pins (TOKENFUSE_DECLARED_TOOL_PINS): a lockfile of tool fingerprints whose declared-tools scan findings are acknowledged instead of labelled, and the x-fuse-taint value acknowledged: by pin [...] (invariant 154); new in this release, so the shape may still move
- dated prices in the price book (contracts/tokenfuse-constants.json#price_book.schedule and schedule on GET /v1/price-book): each row's price until a day and the dated prices after it (invariant 157); new in this release, so the shape may still move
- retired models in the price book (contracts/tokenfuse-constants.json#price_book.lifecycle, the x-fuse-model-retired answer header, and lifecycle and model_findings on GET /v1/price-book): each row's announced retirement, what serves or refuses the id after it, and what the gateway saw of the model a provider said answered (invariant 156); new in this release, so the shape may still move
- labels from the act (TOKENFUSE_MCP_UPSTREAM_LABELS, POST /v1/fuse/observed-act): an upstream's classification and the route the MCP broker reports it on (invariant 143); new in this release, so the shape may still move
- the upstream's seller and the reasoning basis (TOKENFUSE_UPSTREAM_PROVIDER, TOKENFUSE_UPSTREAM_INVOICE_ISSUER, the provider_name, reasoning_basis and invoice_issuer_name trace columns, the x_reasoning_basis FOCUS column): ProviderName and InvoiceIssuerName name the party that sells and invoices the upstream (AWS for Amazon Bedrock, or an invoice issuer the operator names apart), PublisherName the model's vendor, and a reasoning count the provider did not report is the gateway's estimate, marked estimated (invariant 158); new in this release, so the shape may still move
- the audit manifest signed by keyryx custody (TOKENFUSE_CLOUD_AUDIT_SIGNER=keyryx, TOKENFUSE_CLOUD_AUDIT_KEYRYX_URL, TOKENFUSE_CLOUD_AUDIT_KEYRYX_KEY, TOKENFUSE_CLOUD_AUDIT_KEYRYX_CREDENTIAL_FILE): keyryx's sign route signs each manifest with a key it holds, the manifest gains an optional kid, and a manifest keyryx did not sign is a 503 (invariant 130); the variable names, the reuse window and the 503 are new in this release, so the shape may still move
- the Bedrock Converse door (TOKENFUSE_WIRE=converse, TOKENFUSE_CONVERSE_DEFAULT_MAX_TOKENS, POST /model/{modelId}/converse and /converse-stream, each with or without a /run/{run_id} prefix, the x-fuse-max-tokens-added response header): Amazon Bedrock's Converse API for the AWS SDKs, declared and never inferred, behind an HTTPS front; the name TOKENFUSE_CONVERSE_DEFAULT_MAX_TOKENS is added, never renamed or removed within this major, and the rest is new in this release, so the shape may still move (invariant 166)
- a role session per agent on the Converse door (TOKENFUSE_CONVERSE_AUTH=assume-role-per-agent, TOKENFUSE_CONVERSE_ROLE_ARN, TOKENFUSE_CONVERSE_AWS_CREDENTIALS_FILE, TOKENFUSE_CONVERSE_STS_ENDPOINT, TOKENFUSE_CONVERSE_SIGNING_REGION, TOKENFUSE_CONVERSE_SESSION_SECONDS, the requestMetadata agent and team keys): each call is signed with SigV4 under the calling agent's own STS session of one role, its RoleSessionName derived from the agent id, so AWS bills each agent as its own principal (invariant 167); new in this release, so the shape may still move
- Amazon Bedrock Guardrails on the Converse door (TOKENFUSE_CONVERSE_GUARDRAIL, TOKENFUSE_CONVERSE_GUARD_CONTENT, TOKENFUSE_CONVERSE_GUARDRAIL_STREAM_MODE, TOKENFUSE_CONVERSE_GUARDRAIL_POLICIES, TOKENFUSE_CONVERSE_GUARDRAIL_TRACE, the trace decisions guardrail and guardrail_estimated, contracts/tokenfuse-constants.json#price_book.guardrail): the operator's guardrail on every call, its charge reserved and settled as its own cost row (invariant 169); new in this release, so the shape may still move
- whose identity a Converse call carries to AWS (TOKENFUSE_CONVERSE_SESSION_IDENTITY=shared|agent|run, TOKENFUSE_CONVERSE_REQUEST_METADATA=on, the requestMetadata agent, run, step and team keys, the STS RoleSessionName and SourceIdentity of a run session): the operator's choice of a session per agent or per run, and requestMetadata written by the gateway alone (invariant 170); new in this release, so the shape may still move
- the tool-result estimate and the price mode of a row (TOKENFUSE_TOOL_RESULT_TOKENS, the tool_result_tokens_est, tool_result_new_tokens_est, tool_result_count and price_mode trace columns, the x_step, x_cost_only, x_price_mode, x_tool_result_tokens_est, x_tool_result_new_tokens_est and x_tool_result_count FOCUS columns, appended after x_reasoning_basis): an estimate from characters, recorded only when asked (invariant 176), and the price mode a row was priced in (invariant 177); new in this release, so the shape may still move
- the GenAI names of an OTLP span (TOKENFUSE_OTLP_SEMCONV=transition|latest): under transition, the default for this major, every attribute an earlier release wrote is unchanged and the current names are added beside them, and under latest the span is written in the current names and meanings (invariant 181); the OpenTelemetry GenAI conventions are in Development, so the attribute names added here may still move
- a held call as a question (TOKENFUSE_APPROVAL_URL_BASE, invariant 191): the MCP 2026-07-28 input_required answer to a held tools/call, with the entry io.taipanbox/approval and the state prefix tbx1. reserved for the broker; the page <base>/approvals/<approval id> is served by the Genaryx console from 0.4.0, so the variable is set together with that version; off by default and new in 1.39.0, so the shape may still move

## Support

The newest minor gets every fix; the previous minor gets security-relevant fixes for 90 days after the newer one is tagged. Before this repository's 1.0, only `main` is supported.
