# Get started: a real provider and a budget

Step 1, starting TokenFuse, is in the [README](../README.md#-get-started).

## Step 2. Point it at your real LLM provider

Tell TokenFuse where the provider is with `TOKENFUSE_UPSTREAM`, then send your agent's traffic to `localhost:4100`. Put the provider key in a file and point `TOKENFUSE_UPSTREAM_KEY_FILE` at it: TokenFuse then sends the key upstream itself, and your agents need only a TokenFuse key, never the provider's. Without that file the caller's own key is passed straight through, as before, and the gateway says so at startup (CLAUDE.md invariant 122).

```bash
docker run -p 4100:4100 \
  -e TOKENFUSE_PROFILE=observe \
  -e TOKENFUSE_UPSTREAM=https://api.anthropic.com/v1/messages \
  ghcr.io/taipanbox/tokenfuse:v1.35.0
```

`TOKENFUSE_PROFILE=observe` in that command is the choice to run **without client
authentication** on this interface. Anyone who can reach port 4100 can spend
through your provider key. For anything beyond your own machine, drop it and set
`TOKENFUSE_CLIENT_KEYS` instead (see [Safe by default](safe-defaults.md)).

Then change **one line** in your app, the base URL:

```bash
export ANTHROPIC_BASE_URL=http://localhost:4100   # Anthropic SDK
```

The same one line in nine frameworks, each with the place its per-run headers
go and a script that runs until the 402: [`examples/recipes/`](../examples/recipes/README.md)
(LangChain, OpenAI Agents SDK, PydanticAI, CrewAI, AutoGen, Semantic Kernel,
LiteLLM, Haystack, Claude Code).

Your agent runs exactly as before, with one thing to know before you point
production traffic at it: **a call that carries no `x-fuse-run-id` is refused**
(`400 metering_required`), because a call this gateway cannot account for is one
it does not make. Add the header (step 3), or set
`TOKENFUSE_REQUIRE_RUN_ID=0` to restore the unmetered pass-through while you
wire the header up. See [Safe by default](safe-defaults.md) for both.

> The gateway serves two front doors from the same binary, through the same enforcement pipeline: the **Anthropic Messages API** (`/v1/messages`) and an OpenAI-compatible `/v1/chat/completions` ([docs/02](02-architecture.md)), so OpenAI-style SDKs (and Ollama / vLLM clients) can point at it too. One gateway process forwards to one upstream, and `TOKENFUSE_WIRE` says which shape it speaks; unset, it's inferred from `TOKENFUSE_UPSTREAM`'s path, and a caller at the door this process doesn't serve is refused before anything is reserved. On a streamed `/v1/chat/completions` call, the gateway adds `stream_options: {"include_usage": true}` when the request didn't set it itself, so the caller's stream ends with one extra chunk after the model's own content: `choices` is empty on it and `usage` carries the token totals for the whole request. Setting `stream_options.include_usage` yourself, including to `false`, is left exactly as you wrote it, and this chunk is not added; a stream that then reports no usage is charged the pre-flight estimate, not measured and not free (invariant 43).

### Amazon Bedrock through the AWS SDK (the Converse door)

A third door serves `Converse` and `ConverseStream` as the AWS SDKs send them, so an agent on a Nova model keeps its own request and answer format and gets the same budget stop, secret scan, tool-call judgement and loop stop as on the other two doors ([docs/29](29-the-bedrock-converse-door.md)). It is on only when the operator declares it, `TOKENFUSE_WIRE=converse` (never inferred from the upstream), and it refuses to start unless `TOKENFUSE_UPSTREAM` is the origin of the `bedrock-runtime` endpoint (scheme and host, no path) over HTTPS (plain HTTP only to loopback) and the gateway holds the Bedrock API key in `TOKENFUSE_UPSTREAM_KEY_FILE`:

```bash
docker run -p 4100:4100 \
  -e TOKENFUSE_WIRE=converse \
  -e TOKENFUSE_UPSTREAM=https://bedrock-runtime.eu-central-1.amazonaws.com \
  -e TOKENFUSE_UPSTREAM_KEY_FILE=/run/secrets/bedrock-key \
  -v "$PWD/bedrock-key:/run/secrets/bedrock-key:ro" \
  -e TOKENFUSE_CLIENT_KEYS=sk-gateway-example:billing \
  ghcr.io/taipanbox/tokenfuse:v1.35.0
```

Point the SDK at it with three variables: the endpoint, the gateway's key as the bearer, and a region:

```bash
export AWS_ENDPOINT_URL_BEDROCK_RUNTIME=https://gateway.example.com/run/r-123
export AWS_BEARER_TOKEN_BEDROCK=sk-gateway-example
export AWS_REGION=eu-central-1
```

- **No AWS credentials on the machine.** boto3 then looks for them at the instance metadata address on every new client, even though it uses the bearer key, which added about 2 s per client in our run. `AWS_EC2_METADATA_DISABLED=true` removes it.
- **An HTTPS front is needed.** The AWS SDKs send a bearer token only over HTTPS, so the gateway sits behind a TLS terminator (a reverse proxy or an ingress); an SDK pointed at plain `http://` does not send the key.
- **The run id rides in the endpoint prefix.** The endpoint setting is the one thing every SDK call shares, so `/run/<run-id>` before the model path names the run; an `x-fuse-run-id` header beside it must agree, and a call with no run id is refused `400`. The budget header is `x-fuse-budget-usd`, as on the other doors.
- **SigV4 is refused.** A caller that signs with AWS credentials is told to use `AWS_BEARER_TOKEN_BEDROCK` instead; the gateway never forwards a signature. `InvokeModel`, `CountTokens`, `ApplyGuardrail` and async invocations are refused by name.
- **Guardrails.** Bedrock reads `system` only inside `guardContent`, and no tool results or tool definitions, so this is not a check on every byte (docs/29, section 17). A guardrail the operator sets (`TOKENFUSE_CONVERSE_GUARDRAIL=<id>:<version>`) goes on every call. Its text units are reserved before the call and settled from the trace as a cost row of their own, in the same run budget and unit cap, also when the input is stopped and no token is billed. A caller cannot change it, and the trace, which Bedrock fills with the values from before masking, is taken out of every answer unless the operator sets `TOKENFUSE_CONVERSE_GUARDRAIL_TRACE=allow`. Without the variable a `guardrailConfig` is refused as before.
- **`maxTokens`.** A request that names none is given `TOKENFUSE_CONVERSE_DEFAULT_MAX_TOKENS` (default `4096`), and the reservation covers it; the response says so in `x-fuse-max-tokens-added`. A caller's own `maxTokens` is never changed. Nova 2 at `maxReasoningEffort: high` is the exception: the service wants `maxTokens` unset there and may write up to 128,000 tokens, so none is added and 128,000 is reserved.
- **Prices.** The `eu.` and `us.` profiles of Nova 2 Lite, Micro, Lite and Pro have their own rows; an id nobody priced (`apac.`, `jp.`) is charged the fallback and says `x-fuse-price: fallback`. `serviceTier: flex` is priced at the standard rate, which is above AWS's flex price.
- **Release.** Added in v1.33.0.
- **Refusals are typed errors.** Every refusal carries `x-amzn-errortype` and a top-level `message`, so the SDK raises the exception that names it; a denied tool call inside a stream ends it with one `validationException` frame.
- **No semantic cache on this wire.** A cached answer is never served here.
- **Who AWS bills: one key, or a role session per agent.** By default the door sends one Bedrock API key (`TOKENFUSE_UPSTREAM_KEY_FILE`), so every agent behind it bills as the one principal behind that key. With `TOKENFUSE_CONVERSE_AUTH=assume-role-per-agent` the gateway holds base AWS credentials instead, asks STS for a session of one role per agent, and signs each call with SigV4 under it. The session name comes from the agent id the door resolved (`agent://acme.example/routers/flint` becomes `acme.example+routers+flint`), so CUR 2.0's `line_item_iam_principal` reads `assumed-role/<role>/<session>` per agent, and the call's `requestMetadata` carries `agent` and `team` (the unit) for the invocation log. The agent must be bound to the credential (an agent token, or a client key the identity map binds to its agents under `TOKENFUSE_IDENTITY_STRICT=enforce`); a call that names no agent, or names one only by a header, is refused `403`. New in v1.35.0 (tokenfuse#593). With `TOKENFUSE_CONVERSE_SESSION_IDENTITY=run` the session is one per agent AND run: `RoleSessionName` is the run id and `SourceIdentity` is the last part of the agent id, so CloudTrail names the task and the agent. Two agents whose ids end in the same part carry the same `SourceIdentity`. Both must be names STS takes (2 to 64 of `A-Z a-z 0-9 + = , . @ _ -`); one that does not fit is refused `403`, never cut. The role's trust policy must then also allow `sts:SetSourceIdentity`.
- **Gateway-written `requestMetadata`.** With `TOKENFUSE_CONVERSE_REQUEST_METADATA=on` the gateway writes `agent`, `run`, `step` and `team` into every Converse call, for the Bedrock invocation log, and drops whatever the caller put there. A value Bedrock would not take is left out and counted in a warning.

## Step 3. Give a run a budget

Add two headers: a **run id** (a name for the whole task) and a **budget**. TokenFuse tallies the real cost live and returns **HTTP 402** the moment the task would blow past its cap.

```bash
curl http://localhost:4100/v1/messages \
  -H "content-type: application/json" \
  -H "x-fuse-run-id: my-agent-task-1" \
  -H "x-fuse-budget-usd: 0.50" \
  -d '{"model":"claude-sonnet","max_tokens":100,"messages":[{"role":"user","content":"hi"}]}'
```

- **No `x-fuse-run-id`?** The call is refused with `400 metering_required`, and `TOKENFUSE_REQUIRE_RUN_ID=0` brings back the old unmetered pass-through.
- **Live view:** `docker exec <container> tokenfuse top` shows every run and its $/min.

**The budget is enforced by default.** Under the governed profile (the default since v1.19.0) a call that would take its run past its cap is refused with `402`. To watch first, set `TOKENFUSE_MODE=shadow`: the gateway then records what it *would* block (an `x-fuse-would-block` response header on the call, and, with `TOKENFUSE_EVENTS_PATH` set and an agent id on the request, a `breaker_shadow` event on the bus) and changes nothing, so a cap you are still tuning cannot stop a run. Flip back to `enforce` when you trust it:

```bash
docker run -p 4100:4100 -e TOKENFUSE_MODE=shadow \
  -e TOKENFUSE_PROFILE=observe \
  -e TOKENFUSE_UPSTREAM=https://api.anthropic.com/v1/messages \
  ghcr.io/taipanbox/tokenfuse:v1.35.0
```

`TOKENFUSE_MODE` = `enforce` (default under the governed profile) · `shadow` (default under `observe`) · `warn`.

**Cap what an agent may declare.** The budget in `x-fuse-budget-usd` is whatever the calling agent sends. It sets the run's budget when the run opens, and a later call on that run can lower it but never raise it (invariant 135). With no client keys configured, that header is the only per-run ceiling there is. Set `TOKENFUSE_MAX_RUN_BUDGET_USD` to a positive decimal number of dollars (at most six decimals, for example `25` or `2.50`) and the gateway clamps every budget the caller declared, and the built-in USD 5 default used when it declared none, to that figure before the run is opened:

```bash
docker run -p 4100:4100 -e TOKENFUSE_MODE=enforce -e TOKENFUSE_MAX_RUN_BUDGET_USD=25 \
  -e TOKENFUSE_PROFILE=observe \
  -e TOKENFUSE_UPSTREAM=https://api.anthropic.com/v1/messages \
  ghcr.io/taipanbox/tokenfuse:v1.35.0
```

A clamped call's response carries `x-fuse-budget-clamped: <ceiling>` (absent when nothing was clamped) and the first clamp of each run is logged once. A caller may still ask for less than the ceiling. An open run never moves up on a caller's declaration, so a later call cannot widen it, to the ceiling or otherwise (invariant 135); the answer to a call whose raise was refused carries `x-fuse-budget: raise-refused; kept=<usd>`, naming the budget the run kept, on both doors and on a stream too. A budget an operator set in the Cloud is the operator's own word and is not clamped, and it moves the run either way. Unset (the default) changes nothing. A value the gateway cannot read (`0`, `-1`, `1e9`, `abc`) exits 2 at startup rather than starting with no ceiling. It is one figure per run, not a per-agent limit: tying a budget to an agent identity needs client keys.

**Which price a call is charged at.** Every metered answer, streamed or not, carries `x-fuse-price`: `known` when the price book (built-in rows plus any `TOKENFUSE_PRICE_BOOK` rows) has a row for the model id, `fallback` when it did not and the call was priced at the conservative fallback of USD 15 / 75 per million tokens. That is the safe direction for a cap: it is at or above the base rate of almost every row in the book (the models sold above it, OpenAI's pro and cyber models and Foundry's fast Claude Fable, have rows of their own, which is why they are not charged at it), and about 150 times the list price of Claude Haiku 5.5 (0.10 / 0.50). The first fallback-priced call of each model id is also logged at warn. `x-fuse-cost-usd` is this call's settled cost and `x-fuse-spent-usd` the run's running total, so a reader recording per-call charges wants the first.

The book has a row for every Claude model id Anthropic lists, under the Claude API, Amazon Bedrock, Google Cloud and OpenRouter, each rate read from the vendor's page on a date named beside it in [`pricebook.rs`](../crates/gateway/src/pricebook.rs), plus OpenAI's current models, DeepSeek's (at its peak-hours rate, the dearer of its two), Moonshot's Kimi K3 and Z.ai's GLM-5.3 and GLM-5.1, read on 2026-10-13. Bedrock and Google Cloud bill a regional endpoint 10 percent above a global one, and the model id does not always say which endpoint served the call: an id that may be regional (a bare Bedrock `anthropic.*` id, a `us.`/`eu.`/`jp.`/`apac.` profile, a Google `@`-dated id) is priced with the premium, which over-charges a global call by 10 percent, and a Google Cloud dateless id is the Claude API's id and is priced at list, which under-charges a regional Google call by 10 percent. Rates move; a row is right on the date it was read.

Gemini on Vertex AI's OpenAI-compatible endpoint has a row for each current text model under the id that endpoint takes (`google/gemini-2.5-flash`, `google/gemini-3.5-flash`, ...), read from Google's Vertex AI pricing page on 2026-10-08, and the Gemini 3.1 Pro Preview and Gemini 2.5 Pro rows on 2026-10-13. The output rate is the one Google bills for the response and the reasoning together. Each row errs toward over-charging where the page leaves a choice: the Gemini 3 family at the non-global rate (the id does not say which endpoint served the call), and Gemini 3.6, 3.7 and 3.8 Flash at the standard rate rather than the introductory one Google pays back as a credit until the end of 2026. Rows price text input; an audio prompt on a model that lists a higher audio rate is under-charged, which `TOKENFUSE_PRICE_BOOK` corrects.

**A long prompt is priced at its long rate.** Some models are sold at two rates by prompt length: Claude Haiku 5.5 above 100,000 prompt tokens, OpenAI's tiered models above 272,000, Gemini 2.5 Pro and 3.1 Pro Preview above 200,000. The book holds both. A call whose prompt (input, cache reads and cache writes together) is above the threshold is priced at the long rate for every token, output included, as the vendors bill it; a shorter call pays the base rate. The published book lists the long rates under `price_book.long_context`, and `GET /v1/price-book` lists the ones in effect. An OpenAI cache write (GPT-5.6 and later bill it at 1.25 times input) is read from the usage and priced as a write, not as plain input.

**A faster or US-only call is priced at what it costs.** A Claude call with `speed: "fast"` costs twice its row, and one with `inference_geo: "us"` 1.1 times. An OpenAI call with `service_tier: "fast"` (or `"priority"`) costs 1.7 to 2.5 times its row by model, and `"ultrafast"` three or six times. The gateway reserves what the request asks for and settles what the answer says was billed, so a budget that covers a call at the row can refuse the same call at the fast rate, and a call the provider downgraded is charged the row. These multiples apply to a `TOKENFUSE_PRICE_BOOK` row too: if you wrote a fast rate into that file, put the standard rate back when you upgrade, or fast calls are charged twice over.

For anything the book does not know, or a rate that differs for you (a regional endpoint, a negotiated discount, a local model that costs nothing), set `TOKENFUSE_PRICE_BOOK` to a JSON file of rows in the published book's own shape ([`contracts/tokenfuse-constants.json`](../contracts/tokenfuse-constants.json), `price_book.models`), read once at startup. A row replaces the built-in row of the same id, long-prompt rate included (the file's row is the whole price for that id at every prompt length), or adds a new one; the fallback cannot be changed:

```json
{"models": [{"model": "claude-sonnet-5",
             "input_per_mtok_microusd": 2200000, "output_per_mtok_microusd": 11000000,
             "cache_read_per_mtok_microusd": 220000, "cache_write_per_mtok_microusd": 2750000,
             "cache_write_1h_per_mtok_microusd": 4400000}]}
```

Rates are whole micro-USD per million tokens, every field is required and no other key is accepted. A file that is missing, not JSON, misspells a key, carries a negative, fractional or absurd rate (over USD 1,000 per million tokens), repeats a model id, has no rows, or is over 1 MiB or 4,096 rows makes the gateway exit 2 naming the variable, rather than start on the built-in book while you believe your rates are live.

`GET /v1/price-book` (behind the [admin keys](configuration.md)) says which book the running gateway prices with: the rows in all and in the built-in book, whether a `TOKENFUSE_PRICE_BOOK` file is in effect and which model ids it replaced and added, the fallback rates, and the model ids callers have sent that the book has no row for and that were therefore charged at the fallback since the process started (at most 100 listed, each cut at 256 bytes, with the total beside them):

```bash
curl -s localhost:4100/v1/price-book
# {"rows":..,"built_in_rows":..,"operator_file":true,"overridden":1,"added":1,
#  "overridden_models":["claude-sonnet-5"],"added_models":["my-local-model"],
#  "fallback":{"input_per_mtok_microusd":15000000,"output_per_mtok_microusd":75000000,...},
#  "fallback_models_seen":["claude-sonnet-6"],"fallback_models_seen_total":1,"detail":"..."}
```
