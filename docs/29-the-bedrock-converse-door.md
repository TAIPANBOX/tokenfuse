# 29 - the Bedrock Converse door: a third wire, the same enforcement

> **Status:** built and proven. The event-stream decoder (`eventstream.rs`), the module `converse.rs` and the connection to `proxy.rs`, `provider.rs`, `streamgate.rs`, `wire.rs`, `lib.rs` and `main.rs` are in; the scenarios are `features/the-bedrock-converse-door.feature`, the mutants are cases in `scripts/gates-have-teeth.sh`, and section 14 lists where the build differs from the design below. Everything here is `@claude` 2026-12-16
> unless it carries a source. Tier **T3**: the door is in the money path and in
> the content-rule path, and a wrong answer in either is silent.

An agent that uses boto3's `bedrock-runtime` client points it at TokenFuse and
changes nothing else:

```
AWS_ENDPOINT_URL_BEDROCK_RUNTIME=https://gateway.example/run/<run-id>
AWS_BEARER_TOKEN_BEDROCK=<its gateway key>
```

`Converse` and `ConverseStream` then pass through the pipeline the two existing
doors share (`proxy::handle`): client auth, run and agent identity, reserve and
settle, the price book with cache read and write, loop detection, the policy
hook, the firewall, taint and DLP, unit budgets, kill, trace, events, FOCUS,
metrics and per-key limits. A refusal reaches boto3 as a typed error.

## 1. Sources

All read 2026-12-16.

| what | where |
|---|---|
| service model (routes, shapes, errors) | `boto/botocore`, branch `develop` at `d8c99a3dc211` (2026-12-15, botocore 1.45.1), `botocore/data/bedrock-runtime/2023-09-30/service-2.json` |
| URI label encoding | same commit, `botocore/serialize.py`, `_render_uri_template` |
| endpoint path joining | same commit, `botocore/awsrequest.py`, `_urljoin` |
| bearer auth, the HTTPS rule | same commit, `botocore/auth.py`, `BearerAuth.add_auth`; `botocore/utils.py`, `get_token_from_environment` |
| frame decoding, limits, errors in a stream | same commit, `botocore/eventstream.py`; `botocore/parsers.py`, `BaseEventStreamParser._do_error_parse` and `RestJSONParser._inject_error_code` |
| retries | same commit, `botocore/retries/standard.py`, `botocore/data/_retry.json` |
| frame format | <https://smithy.io/2.0/aws/amazon-eventstream.html> |
| API reference | <https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html>, `..._ConverseStream.html`, `..._TokenUsage.html` |
| API keys | <https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys-use.html> |
| cache token accounting | <https://docs.aws.amazon.com/bedrock/latest/userguide/prompt-caching.html> |

What they establish:

- **Routes.** `POST /model/{modelId}/converse` and
  `POST /model/{modelId}/converse-stream`, protocol `rest-json`, no query
  parameters. `modelId` is a plain (non-greedy) label, so botocore
  percent-encodes it with only `-._~` safe: a `/` in an ARN arrives as `%2F`
  and a `:` as `%3A`. Its pattern admits a bare model id, an inference profile
  id, and ARNs of a foundation model, an inference profile, an application
  inference profile, a provisioned, custom or imported model, a prompt, a
  prompt router and a SageMaker endpoint.
- **Endpoint path.** botocore appends the operation path to whatever path the
  endpoint URL carries, so a prefix in the endpoint URL survives.
- **Auth.** The service lists `aws.auth#sigv4` and `smithy.api#httpBearerAuth`.
  With `AWS_BEARER_TOKEN_BEDROCK` set, boto3 sends `Authorization: Bearer
  <token>` and **refuses an endpoint that is not HTTPS**. A SigV4 client sends
  `Authorization: AWS4-HMAC-SHA256 Credential=..., SignedHeaders=...,
  Signature=...` with `X-Amz-Date`, and `X-Amz-Security-Token` for temporary
  credentials.
- **Usage.** `usage` holds `inputTokens`, `outputTokens`, `totalTokens`,
  optional `cacheReadInputTokens`, `cacheWriteInputTokens` and `cacheDetails`
  (cache writes by `ttl`, `5m` or `1h`). With caching on, `inputTokens` counts
  only tokens neither read from nor written to the cache: the three are
  disjoint, as on the Anthropic wire.
- **`inferenceConfig.maxTokens`** is optional and its default is "the maximum
  allowed value for the model".
- **Stop reasons.** `end_turn`, `tool_use`, `max_tokens`, `stop_sequence`,
  `guardrail_intervened`, `content_filtered`, `malformed_model_output`,
  `malformed_tool_use`, `model_context_window_exceeded`.
- **Stream.** The body is `application/vnd.amazon.eventstream`. Events:
  `messageStart`, `contentBlockStart`, `contentBlockDelta`, `contentBlockStop`,
  `messageStop`, `metadata`, and the exceptions `internalServerException`,
  `modelStreamErrorException`, `validationException`, `throttlingException`,
  `serviceUnavailableException`. **`usage` is in `metadata`, which arrives
  after `messageStop`.** A text block has no `contentBlockStart`; a tool call
  has one carrying `toolUseId` and `name`, and its input follows as string
  fragments in `contentBlockDelta.delta.toolUse.input`.
- **Frame.** Big-endian. `total_length` (4), `headers_length` (4),
  `prelude_crc` (4, CRC32 of the first 8 bytes), headers, payload,
  `message_crc` (4, CRC32 of everything before it). A header is a one-byte
  name length, the name, a one-byte value type (0 to 9; 7 is a string with a
  two-byte length) and the value. Payload at most 24 MiB, headers at most
  128 KiB. The specification: "If either checksum is invalid, the stream MUST
  be terminated." An event carries `:message-type: event`, `:event-type` and
  `:content-type: application/json`; a modelled error carries `:message-type:
  exception` and `:exception-type`; an unmodelled one `:message-type: error`
  with `:error-code` and `:error-message`. botocore ignores an incomplete
  final frame and raises on a duplicate header.
- **Errors.** botocore takes the error code from the `x-amzn-errortype`
  response header, else from `code` in the body, and the message from
  `message`. It retries status 429, 500, 502, 503 and 504, throttling codes
  and connection errors: 5 attempts in the default legacy mode, 3 in standard.

## 2. Decisions

**A third `Wire`, not a translation.** `Wire::Converse` is added beside
`Anthropic` and `OpenAi`. What is forwarded is the caller's own Converse
request and what is returned is Bedrock's own answer, frame for frame.
Translating to the Anthropic or OpenAI wire would drop what those wires cannot
say (`guardContent`, `cachePoint` with a `ttl`, `additionalModelRequestFields`,
`requestMetadata`, document blocks, `serviceTier`, the event-stream itself)
and would put a two-vendor drift chase in the enforcement path, the reason
doc 26 gave for refusing translation.

**The readers see a view, the provider sees the request.** Twelve readers in
`proxy.rs` and `tokenfuse-core` take the request as a `serde_json::Value` in
the Anthropic or OpenAI shape (`taint::tool_uses_in`, `loops::tool_calls`,
`injection::tool_results`, `declaredscan::scan`, `semantic_core` and the
rest). Rather than a third arm in each, `converse.rs` holds the one reading of
the Converse shapes and projects a request, an answer and a stream event into
the Anthropic shape those readers already judge. The view is never serialised
toward the provider or the caller. `tokenfuse-core` is not touched.

A view can drop a field, and a dropped field is one the rules never see. So
the door is **closed-world**: every member of the request is classified in one
table (section 4) as read, text, media, inert or refused, and a member the
table does not name is refused with 400. A Bedrock release that adds a member
is refused until someone classifies it.

**What is judged is what is sent.** After the strict check the body is
re-serialised from the parsed value and that canonical form is what DLP scans,
what the estimate measures and what goes upstream. Duplicate keys, escaped
spellings (`"sk-..."`), a byte-order mark and trailing bytes therefore
cannot make the scanner and Bedrock read two different requests.

**One process, one upstream, one wire.** `TOKENFUSE_WIRE=converse` with
`TOKENFUSE_UPSTREAM=https://bedrock-runtime.<region>.amazonaws.com` (origin
only; a path or query refuses to start). The path is built per call from the
canonical model id. The OpenAI-wire Bedrock door (`.../openai/v1/chat/completions`)
stays a separate process: same host, another shape, and `st.wire` stays one
value, so the wire-mismatch refusal keeps its meaning. A deployment that wants
both wires runs two processes with one Bedrock key file.

**Brokered only.** The door needs `TOKENFUSE_UPSTREAM_KEY_FILE` (a Bedrock API
key, sent as `Authorization: Bearer`, the default auth for this wire) and
refuses to start without it. The caller's bearer is its gateway key, resolved
by invariant 122's existing rule for a stock SDK. A **SigV4 caller is refused**
with 403 `AccessDeniedException` before anything is resolved or reserved, with
a message naming `AWS_BEARER_TOKEN_BEDROCK`; nothing it sent is forwarded, and
one `identity_mismatch` with `data.reason: caller_signed_with_sigv4` goes on
the bus, never the header. No `x-amz*` request header is forwarded.

**Run id.** `x-fuse-run-id` as on every door, or a path prefix
`/run/{run_id}` in the endpoint URL, because boto3 has no default headers.
Both present and different is a 400. Agent and unit come from the key
(invariants 123, 159).

**Model id.** The id is percent-decoded once and reduced to one canonical
string that is priced, judged and called:

| caller sent | canonical |
|---|---|
| `amazon.nova-lite-v1:0`, `eu.amazon.nova-lite-v1:0` | itself |
| `arn:aws:bedrock:<r>::foundation-model/<id>` | `<id>` |
| `arn:aws:bedrock:<r>:<acct>:inference-profile/<id>` | `<id>` |
| application inference profile, provisioned, custom, imported model, prompt, prompt router, SageMaker endpoint, any id outside the grammar | refused 400 |

Grammar: lowercase `[a-z0-9-]` labels joined by `.`, optional `:` suffixes.
An ARN whose region is not the upstream's is refused. The upstream path is
built from the canonical id, so an ARN, a profile ARN and the bare spelling of
one model cannot be priced or ruled differently, and an id whose model the
gateway cannot name is not called at all.

**No `maxTokens`.** The default is the model's maximum, which the estimate
does not know. The gateway adds `inferenceConfig.maxTokens` when the caller
named none: `TOKENFUSE_CONVERSE_DEFAULT_MAX_TOKENS`, default 4096, a value it
cannot read refuses to start. The reservation is then a bound the provider
honours. A caller's own value is never changed. Same mechanism and precedent
as `stream_options.include_usage` on the OpenAI door.

**Price-changing members.** `serviceTier.type` `priority` or `reserved` and
`performanceConfig.latency: optimized` are refused: the book has one rate per
id. `flex` and `default` pass and are priced at the standard rate.

**Stream.** The provider tap decodes frames incrementally and forwards each
frame whole, byte for byte, once both CRCs hold. Memory is one frame, capped
at `UsageParser::CAP` (8 MiB). Usage is folded frame by frame, so a long
stream is never truncated out of its `metadata`.

- A bad CRC, an impossible length, a duplicate or unreadable header, or a
  frame over the cap ends the stream as a broken provider stream
  (`ProviderError::Upstream`): the bad frame and everything after it are not
  forwarded, `dependency_failed` is emitted, and the guard settles.
- An incomplete final frame is dropped, as botocore drops it.
- An unknown `:event-type` with good CRCs is forwarded untouched.
- An unknown member inside `contentBlockStart.start` or
  `contentBlockDelta.delta`, the two places a tool call lives, starts the
  hold and is judged as a call with no name (invariants 115 and 160).
- `messageStop` does not close the usage: only `metadata` is the provider's
  last word. Each count is the largest any `metadata` named.
- `ToolCallHold` gains frame boundaries beside SSE ones and keeps its rule: hold
  from the first tool call to the end of the provider's stream, judge once. A
  denial replaces the held frames with one `validationException` exception
  frame built here, which boto3 raises as `EventStreamError`.

**Disconnect.** Unchanged machinery (invariant 50). A caller that leaves
mid-stream, the gap between `messageStop` and `metadata` included, is settled
by the guard's `Drop` at the estimate: input from the body length, output at
the cap, plus margin. A caller that leaves while Bedrock still holds the
request leaves a retained reservation.

**Retries.** Converse has no idempotency token, so each attempt botocore makes
is a call Bedrock may bill and is reserved and settled as one. Refusals are
chosen so that botocore does not retry them (section 5); only the per-key rate
limit answers a retryable code. A retry resends the same history, and the loop
detector counts tool calls in the history, so a retry is not a repeat; it does
count as a step. A read timeout on a long buffered call leaves the first
attempt retained and reserves the second.

## 2a. Decisions on the open points

@decided 2026-12-16, each paraphrased and not to be edited afterwards.

- **Run id.** The endpoint prefix `/run/{run_id}` is accepted beside the
  `x-fuse-run-id` header. Both present and different is a 400. The path segment
  is validated by the rule the header gets on this door: 1 to 256 bytes of
  visible ASCII, no `/`, no `%`.
- **TLS stays in the launchers.** The gateway has no TLS listener. boto3 refuses
  a bearer token over plain HTTP, so an HTTPS front is required wherever a boto3
  user meets this door (section 13, and the README door table).
- **No `maxTokens`.** The gateway writes `TOKENFUSE_CONVERSE_DEFAULT_MAX_TOKENS`
  (default 4096) into the request. It is never silent: the answer carries
  `x-fuse-max-tokens-added: <n>`, the trace row's `identity_reason` is not
  reused, and the one-per-run log line says so. A caller that hits the added
  limit sees `stopReason: max_tokens` with output of exactly that length, and
  its own code did not ask for the limit.
- **One Bedrock door with a mode.** `TOKENFUSE_WIRE=converse` or `openai` on the
  same process kind; there is no third process.
- **Fixtures.** Recorded Bedrock answers (14 cases, `testdata/converse/`) are
  used beside this repository's own encoder and botocore's published vectors
  (Apache License 2.0, attributed in `eventstream.rs` and the fixtures README).

## 2b. What the recorded service does that the model does not say

Recorded 2026-12-16 against `eu.amazon.nova-2-lite-v1:0` in eu-central-1.

1. `usage` carries each cache count twice (`cacheReadInputTokens` and
   `cacheReadInputTokenCount`, `cacheWriteInputTokens` and
   `cacheWriteInputTokenCount`) and `serverToolUsage`. Each figure is read once,
   under either name, never summed across the two. `inputTokens` excludes cached
   tokens (7 input + 2803 cache write = 2820 total).
2. An unknown request member is ignored by Bedrock (a 200). The closed-world
   refusal here is stricter on purpose, and its message names the member.
3. `x-amzn-errortype` arrives as `ValidationException:http://internal.amazon.com/...`.
   The error name is the part before the colon, for relay and for boto3.
4. A 403 body names its text `Message`, a 400 body `message`. Both are read.
5. Stream payloads carry a padding member `p`; a tool call's `start.toolUse`
   has no `type`. The reading of events does not depend on either.

## 3. Routes

| route | answer |
|---|---|
| `POST /model/{modelId}/converse` | the door, buffered |
| `POST /model/{modelId}/converse-stream` | the door, streamed |
| `POST /run/{run_id}/model/{modelId}/converse[-stream]` | the same, run id from the path |
| `/model/{modelId}/invoke`, `invoke-with-response-stream`, `invoke-with-bidirectional-stream`, `count-tokens` | 403 `AccessDeniedException`, names the operation, never forwarded |
| `/guardrail/...`, `/guardrail-checks/...`, `/async-invoke...` | the same |
| any of the above on a gateway whose wire is not `converse` | the existing 400 wire mismatch, naming `TOKENFUSE_WIRE` |

The handler takes the raw path (one catch-all route, parsed by hand): the last
segment is the operation, everything between `/model/` and it is the id. A
query string, an empty id, a `%` left after one decoding and any byte outside
the id grammar are 400.

## 4. Request members

Classes: **R** read by the rules through the view. **T** text: scanned by DLP
in the canonical body, and by the injection scan when inside a tool result.
**M** a picture: read as a text when it is one, otherwise noted (invariant 200). **I** inert. **X**
refused always. **C** read as a text when it is one; otherwise no scanner
reads it, and it is refused or noted as invariant 200 says.

| member | class | note |
|---|---|---|
| `modelId` (path) | R | canonical id, section 2 |
| `messages[].role`, `.content[]` | R | |
| `content[].text` | R T | |
| `content[].toolUse` (`toolUseId`, `name`, `input`) | R T | `type` is not accepted in a request: a caller cannot mark its own call as one the provider ran (invariant 143); in an answer, `type: server_tool_use` is read as one the provider ran |
| `content[].toolResult` (`toolUseId`, `status`, `content[]`) | R T | `text` as is, `json` as its compact text, `status: error` as `is_error` |
| `toolResult.content[].document`, `content[].document` | T / C | `name`, `context`, `source.text`, `source.content[].text` are text; `source.bytes` of `txt`, `md`, `html`, `csv` is decoded and scanned; `source.bytes` of `pdf`, `doc`, `docx`, `xls`, `xlsx` is C |
| `image` (`source.bytes`), `guardContent.image` | M | |
| `video`, `audio` | C | |
| any `s3Location` | X | the gateway's Bedrock identity would read an object the caller chose |
| `guardContent.text` | R T | |
| `reasoningContent.reasoningText` (`text`, `signature`) | T | |
| `reasoningContent.redactedContent` | I | opaque by the provider's design |
| `citationsContent` | T | |
| `cachePoint` (`type`, `ttl`) | I | priced from `usage` and `cacheDetails` |
| `searchResult`, `toolAddition`, `toolRemoval` | X | |
| `system[]` (`text`, `guardContent`, `cachePoint`) | R T | |
| `toolConfig.tools[].toolSpec` (`name`, `description`, `inputSchema.json`, `strict`) | R T | declared tools, pins, pruning, domains; `name` must match `[a-zA-Z0-9_-]{1,64}` |
| `toolConfig.tools[].systemTool` | X | a tool the provider runs and bills apart |
| `toolConfig.tools[].cachePoint`, `toolConfig.toolChoice` | I | |
| `inferenceConfig.maxTokens` | R | a positive integer or 400; added when absent |
| `inferenceConfig.temperature`, `topP`, `stopSequences` | I | |
| `additionalModelRequestFields` | T, allowlist | only `top_k`, `topK`, `inferenceConfig.topK`, `reasoningConfig`, `thinking`; any other key is 400, so an output limit, tools or a system prompt cannot ride in it |
| `additionalModelResponseFieldPaths`, `outputConfig.effort` | I | |
| `outputConfig.textFormat` | T | |
| `requestMetadata` | T | |
| `serviceTier`, `performanceConfig` | R | section 2 |
| `guardrailConfig`, `projectIdentifier`, `promptVariables` | X | guardrails bill outside `usage`; the others belong to ids that are refused |
| any other member, at any depth the table covers | X | closed world |

A body that is not one JSON object, is not UTF-8, or nests past serde's limit
is 400 and is not forwarded. This door has no "unreadable body, safe defaults"
path.

## 5. Refusals boto3 can read

Every refusal builder in `proxy.rs` stays as it is. `handle` dresses the
answer once for this wire: a gateway-made answer with status 400 or above
gains `x-amzn-errortype` and a top-level `message`, and keeps its `error`
object, status and `x-fuse-*` headers. An answer relayed from Bedrock keeps
Bedrock's own `x-amzn-errortype` and `x-amzn-requestid`, which the provider
now passes through.

| gateway status | `x-amzn-errortype` | boto3 retries |
|---|---|---|
| 400 (strict check, metering required, wire mismatch) | `ValidationException` | no |
| 401, 403 (key, SigV4, DLP, firewall, identity, policy, out-of-scope route) | `AccessDeniedException` | no |
| 402 (budget, loop, kill, max steps) | `ServiceQuotaExceededException` | no |
| 429 (per-key limit) | `ThrottlingException` | yes, by design |
| 502 (provider unreachable) | `ServiceUnavailableException` | yes |

All four names are modelled in the service, so `client.exceptions.<Name>`
catches them. The Anthropic golden test of invariant 2 is not touched.

## 6. Usage and price

| Converse | `Usage` |
|---|---|
| `inputTokens` | `input_tokens` (already net of cache) |
| `outputTokens`, or `totalTokens - inputTokens - cacheRead - cacheWrite` when that is larger | `output_tokens` |
| `cacheReadInputTokens` | `cache_read_tokens` |
| `cacheWriteInputTokens` | `cache_write_tokens` |
| `cacheDetails[ttl = 1h].inputTokens` | `cache_write_1h_tokens` |
| `toolUse` blocks, by `contentBlockIndex` in a stream | `tool_calls` |

The second row is invariant 80's rule for output a provider bills and does not
count; it can only raise the figure. The Nova rows of `BEDROCK_EU_CENTRAL_1`
and `BEDROCK_US` already price these ids. The `us.` rows are the standard
on-demand rates of the AWS price list for 2026-12-11 (us-east-1, us-east-2 and
us-west-2 quote the same figure, read 2026-12-16); `apac.` and `jp.` profiles have
no row because their source regions differ in price, and the `eu.` rows keep
their own. A well-formed id nobody priced is not refused: it is charged the
fallback (15 and 75 per million tokens, `x-fuse-price: fallback`), never zero.
The seller is AWS by the upstream host (`billingparty`), the maker by the id.
`serviceTier: flex` is priced at the standard rate, which is above AWS's own
flex price, so the figure can only be too high.

## 7. The invariant

To add to `CLAUDE.md` as invariant 166:

> **166. The Converse door forwards the request it judged to the model it
> priced, and relays only frames it verified.** `TOKENFUSE_WIRE=converse`
> serves `POST /model/{modelId}/converse` and `/converse-stream` through
> `proxy::handle`. The model id is decoded once and reduced to one canonical
> id that is priced, judged and called; an id that names no model is refused, and a
> well-formed id with no price row is charged the fallback and says so.
> Every request member is classified in `converse.rs`; an unclassified member,
> and an `s3Location` are refused before anything is reserved, and so is content
> that no scanner reads, as invariant 200 says. The body is re-serialised before it
> is scanned, and that form is what is forwarded. A call with no `maxTokens`
> is given the gateway's. A stream is relayed frame by frame after both CRCs
> hold, usage is read from `metadata`, and a frame that fails ends the stream.
> A SigV4 caller and every other `bedrock-runtime` operation are refused and
> never forwarded. A refusal carries `x-amzn-errortype` and `message`.
> *(tests: `crates/gateway/src/converse.rs`, `eventstream.rs`,
> `tests/it/the_bedrock_converse_door.rs`, each named in
> `features/the-bedrock-converse-door.feature`; mutants as cases in
> `scripts/gates-have-teeth.sh`.)*

## 8. Scenarios for `features/the-bedrock-converse-door.feature`

```gherkin
Feature: The Bedrock Converse door, a third wire on one gateway

  # @test:a_boto3_shaped_converse_call_is_reserved_forwarded_and_settled_on_its_usage
  Scenario: A Converse call is metered like any other call
    Given a gateway declared for the Converse wire and a run with a budget
    When a client sends a Converse request for a Nova model with its gateway key as the bearer
    Then the call is reserved, forwarded to that model's Converse path with the gateway's Bedrock key, and settled on the usage Bedrock reported

  # @test:an_arn_a_profile_arn_and_the_bare_id_are_one_model_to_price_and_policy
  Scenario: The spelling of a model id changes nothing
    Given a model the policy refuses
    When it is asked for by its id, by its foundation-model ARN and by an inference-profile ARN, each percent-encoded as boto3 encodes it
    Then all three are refused by the same rule, and for an allowed model all three are priced by the same row and called by the same path

  # @test:an_id_that_names_no_model_is_refused_and_never_called
  Scenario: An id the gateway cannot name is not called
    Given an application inference profile ARN, a prompt ARN and a provisioned model ARN
    When each is used as the model id
    Then each is refused with a validation error and nothing is reserved or forwarded

  # @test:a_call_with_no_max_tokens_is_forwarded_with_the_gateways_and_reserved_for_it
  Scenario: A call that names no output limit is given one
    Given a Converse request with no maxTokens
    When the gateway forwards it
    Then the forwarded body carries the gateway's default maxTokens, the reservation covers that many output tokens, and a caller's own maxTokens is never changed

  # @test:a_secret_in_any_text_member_is_found_whatever_its_json_spelling
  Scenario: Every text-bearing member is scanned
    Given DLP in block mode
    When a secret sits in a message, a tool input, a tool result, a document name, a system block, a tool description, requestMetadata or additionalModelRequestFields, written plainly or with escapes
    Then the call is refused in every case

  # @test:a_member_the_rules_cannot_read_is_refused_while_a_rule_is_on
  Scenario: Content that cannot be inspected is not forwarded
    Given DLP in block mode
    When a request carries a PDF document, a video or an audio block
    Then it is refused, and with DLP off or in shadow it goes on, where an s3Location is still refused

  # @test:a_member_the_table_does_not_name_is_refused
  Scenario: An unknown member is refused, not passed
    When a request carries a top-level member or a content block the door does not know
    Then it is refused with a validation error and never forwarded

  # @test:a_streamed_answer_is_relayed_frame_for_frame_and_settled_on_its_metadata
  Scenario: A stream is relayed untouched and settled on its last event
    Given a ConverseStream answer whose usage arrives in metadata after messageStop
    When it is relayed at any chunking
    Then the caller receives the provider's bytes unchanged and the run settles on the metadata usage

  # @test:a_frame_that_fails_its_crc_ends_the_stream_and_is_never_forwarded
  Scenario: A corrupt frame ends the stream
    Given a stream with one frame whose checksum is wrong
    When it is relayed
    Then every frame before it is delivered, that frame and all after it are not, and the call is settled and recorded as a failed provider stream

  # @test:a_streamed_tool_call_denied_by_taint_becomes_an_exception_frame
  Scenario: A denied tool call in a stream never reaches the agent
    Given a tainted run and a rule that denies write after untrusted input
    When the model streams text and then a toolUse for a write tool
    Then the text is delivered, the tool call is replaced by one validationException frame with valid checksums, and the call is still charged

  # @test:a_caller_that_leaves_after_message_stop_is_charged_the_estimate
  Scenario: Leaving before the usage arrives is not free
    Given a stream the caller abandons after messageStop and before metadata
    Then the reservation is settled at the estimate and never at zero

  # @test:a_sigv4_signed_call_is_refused_and_nothing_it_sent_is_forwarded
  Scenario: A SigV4 caller is told what to do
    When a call arrives signed with AWS4-HMAC-SHA256
    Then it is refused with an access-denied error naming AWS_BEARER_TOKEN_BEDROCK, nothing is forwarded, and the bus records the reason and never the header

  # @test:every_refusal_on_the_converse_door_names_an_error_type_boto3_models
  Scenario: A refusal is a typed error to boto3
    Given each refusal the pipeline can produce on this door
    Then each carries x-amzn-errortype with a modelled name, a top-level message, and its usual status and x-fuse headers

  # @test:invoke_model_and_every_other_runtime_operation_are_refused_by_name
  Scenario: Operations outside the door are refused loudly
    When a client calls InvokeModel, InvokeModelWithResponseStream, CountTokens, ApplyGuardrail or StartAsyncInvoke
    Then each is refused with an error naming the operation and nothing is forwarded

  # @test:a_price_changing_tier_is_refused
  Scenario: A dearer service tier is not served at the list price
    When a request asks for the priority tier or latency-optimised inference
    Then it is refused before anything is reserved

  # @test:the_run_id_may_ride_in_the_endpoint_path
  Scenario: The run id can come from the endpoint URL
    Given an endpoint URL ending in /run/r-123
    Then the call belongs to run r-123, and a different x-fuse-run-id header beside it is refused
```

## 9. Change list, one PR

No change in `crates/core`. One new direct dependency, `crc32fast` (already in
`Cargo.lock`).

| file | change |
|---|---|
| `crates/gateway/src/eventstream.rs` (new) | `FrameDecoder` (incremental, verified, capped), header reader, `encode_exception` |
| `crates/gateway/src/converse.rs` (new, built) | `parse_route` (returns `Parsed::{Door, OutOfScope, NotBedrock}`), `merge_run_ids`, `canonical_model_id(raw, upstream_region)`, `region_of_origin`, `upstream_path`, `check_request` (strict parse, the member table, canonical body, adds `maxTokens`; returns `Checked`), `reading_view`, `answer_view`, `event_view` (a list: an unknown member opens an unnamed call as a start plus a delta), `tool_call_index`, `read_usage`, `answer_usage`, `event_usage`, `error_type_for_status`, `dress_refusal`, `out_of_scope_refusal`, `sigv4_refusal`, `is_sigv4`. Notes: DLP scans `Checked.body` and also `Checked.beside` (the decoded bytes of documents and media, which the base64 in the body hides); a usage with no readable count is `None`, never zero; `maxTokens` above 1,000,000 is refused; `inferenceConfig` is checked before the default is written |
| `wire.rs` | `Wire::Converse`; every `match` gains its arm (`parse_request` reads the view, `from_declaration` takes `converse` only when declared, never inferred) |
| `provider.rs` | `Provider::send_at(path, ..)` with a default that calls `send`; `HttpProvider` joins origin and path; `ProviderResponse.relay_headers` (`x-amzn-errortype`, `x-amzn-requestid`); `UsageParser` frame mode feeding `event_view` into the existing `merge_usage` and counter; `UpstreamAuth::default_for(Converse) = Bearer` |
| `streamgate.rs` | frame boundaries beside SSE; `observe` unchanged (it reads views); `refusal_event` takes the wire |
| `proxy.rs` | one handler for the catch-all route; `handle` takes an optional `converse::Route`; in `handle_call` the SigV4 refusal, the strict check and view after rate limiting, the canonical body before DLP; the router's rewrite changes the route's model, not the body, on this wire; `send_at`; `answer_view` where the buffered answer is parsed; `dress_refusal` in `handle` |
| `lib.rs` | the routes of section 3 |
| `main.rs`, `defaults.rs` | accept `converse`; refuse to start on a path in the upstream, no key file, the stub, an unreadable default; `TOKENFUSE_CONVERSE_DEFAULT_MAX_TOKENS` |
| `tests/it/the_bedrock_converse_door.rs` (new), `tests/it/main.rs` | the scenarios, against a local stand-in for Bedrock |
| `features/the-bedrock-converse-door.feature`, `CLAUDE.md`, `README.md`, `COMPATIBILITY.md`, `scripts/gates-have-teeth.sh`, `scripts/teeth-shards.tsv` | scenarios, invariant 166, door table, teeth cases, rebalanced shards |

Commits, in order:

1. **Scaffold.** `Wire::Converse`, routes, `eventstream.rs` and `converse.rs`
   as signatures whose bodies do nothing useful (decoder yields no frame, view
   is empty, strict check passes, canonical id is the input), `send_at`,
   `relay_headers`. Compiles, existing tests green.
2. **Tests and the feature file.** Every test of sections 8 and 10. CI shows
   them red on assertions, not on compile errors.
3. **Frames.** `FrameDecoder`, `encode_exception`. One literal vector comes
   from botocore's own `tests/unit/test_eventstream.py`, so the decoder is not
   only checked against this repository's encoder.
4. **Route and model id.**
5. **Strict check, canonical body, views.**
6. **Provider:** path, relay headers, frame-mode usage.
7. **Stream hold and the exception frame.**
8. **Refusal dressing, SigV4 and out-of-scope refusals, startup checks.**
9. **Invariant, teeth cases, README and COMPATIBILITY.**

## 10. Hostile input and bypass attempts to test

Path and id: `%2F` and a literal `/`; `%252F`; `%2f`; `..%2F` toward
`/openai/v1/chat/completions` or `/invoke`; an id ending in `/converse`; `?`,
`#`, `;`, a space, a NUL and an uppercase letter in the id; an empty id;
`/Converse`; a trailing slash; a query string; an ARN for another region; an
ARN with an empty account; a 2,049-byte id.

Body: duplicate keys at the top and inside a block (`toolConfig` twice,
`maxTokens` twice); a key spelled with escapes; `MaxTokens`,
`inferenceconfig`; `maxTokens` as a string, a float, zero, negative,
`u64::MAX`; an output limit, `tools`, `system` or `messages` inside
`additionalModelRequestFields`, at depth and in other spellings; a secret
split by JSON escapes; a secret in a base64 `txt` document; a PDF named
`.txt`; `format: txt` with binary bytes; a `toolUse` in a `user` message; a
`toolResult` for an unknown id; a tool name outside its pattern; a gzip body;
a body of `[]`, `null`, a string; nesting past the limit; a body at the size
limit.

Headers: `x-amz-*` and `x-amzn-bedrock-*` request headers never reach the
upstream; a bearer that is a real Bedrock key and not a gateway key is refused
(invariant 122); a SigV4 header beside a valid `x-fuse-key` is still refused;
`x-fuse-run-id` against the path's run id.

Frames, each at every chunking from one byte up, with seeds: a wrong prelude
CRC; a wrong message CRC; `total_length` below 16; `headers_length` past the
frame; a frame over the cap; a duplicate `:event-type`; an unknown header
value type; a header name of length zero; a payload that is not JSON; an
incomplete last frame; a tool call after `messageStop`; two `metadata` events,
the second smaller; no `metadata`; an exception frame from the provider; an
unknown event type; an unknown member in `start` and in `delta`; a tool name
only in a later frame; input fragments past `taint::TOOL_ARGUMENTS_CAP_BYTES`.

## 11. Mutants that must be killed

| mutant | what it would cost |
|---|---|
| price or judge the id as sent, not the canonical id | an ARN dodges a model rule or a price row |
| build the upstream path from the caller's raw path | traversal to another Bedrock operation |
| decode the id twice | `%252F` passes the grammar as one thing and is called as another |
| forward the caller's bytes, not the canonical body | the scanner and Bedrock read different requests |
| skip the `maxTokens` addition | a reservation of 1,024 tokens for an answer of the model's maximum |
| overwrite a caller's `maxTokens` | the caller's own limit silently changed |
| treat an unclassified member as inert | new content reaches the model unscanned |
| allow `s3Location` | the gateway's identity reads an object the caller chose |
| drop the `additionalModelRequestFields` allowlist | an output limit or tools ride past the rules |
| leave `toolResult.content[].json` out of the view | tool output in JSON is never scanned for injection |
| read `messageStop` as the end of usage | every streamed run settles on an estimate or at zero |
| take the last `metadata`, not the largest | a second event lowers a charge |
| add cache tokens into `input_tokens` | every cached token priced twice |
| forward a chunk before its frame's CRCs hold | a corrupt frame reaches the agent |
| keep relaying after a bad CRC | tool calls the hold could not frame reach the agent |
| count an unknown `start` or `delta` member as text | a tool call in a new shape is never judged |
| build the exception frame with a wrong CRC | boto3 raises a checksum error and the refusal reads as a transport fault |
| accept a SigV4 `Authorization` as a credential | a silent pass around client keys |
| serve `/model/{id}/invoke` through the door | an unpriced, unscanned operation |
| drop `x-amzn-errortype` from a gateway refusal | boto3 sees an untyped error and may retry |
| answer a budget refusal as `ThrottlingException` | botocore retries a refusal five times |
| allow `serviceTier: priority` | a premium call settled at the list price |
| infer `converse` from the upstream URL | an existing deployment changes wire on upgrade |

## 12. Out of scope, and how each is refused

| not served | answer |
|---|---|
| `InvokeModel`, `InvokeModelWithResponseStream`, the bidirectional stream, `CountTokens`, guardrail and async operations | 403 `AccessDeniedException` naming the operation |
| SigV4 callers and SigV4 pass-through | 403 `AccessDeniedException` naming the bearer variable |
| an unbrokered Converse door | the process does not start |
| application inference profiles, provisioned, custom and imported models, prompts, prompt routers | 400 `ValidationException` naming the id kind |
| `s3Location`, `guardrailConfig`, `systemTool`, `searchResult`, `toolAddition`, `toolRemoval`, `projectIdentifier`, `promptVariables`, priority and reserved tiers, latency-optimised inference | 400 `ValidationException` naming the member |
| both Bedrock wires in one process | the other door answers the wire-mismatch 400 |
| translation between Converse and the other wires | not offered on any route |

Later, each its own change: an operator map from an opaque ARN to a model id;
an operator list of extra `additionalModelRequestFields` keys; rows for the
priority tier; the attempt number from `amz-sdk-request` on the trace.

## 13. Launcher follow-ups

**stack-single.** `BEDROCK_DOOR` gains the value `converse` as a mode of the
same opt-in door process (invariant 90): `TOKENFUSE_WIRE=converse`,
`TOKENFUSE_UPSTREAM=https://bedrock-runtime.<region>.amazonaws.com`, the same
`./upstream/bedrock` key file, the same `gateway-bedrock` trace and FOCUS
folders. `bedrock_resolve` refuses the mode on a gateway image older than the
release that carries the door. **The door needs an HTTPS front**, because
boto3 refuses to send a bearer over HTTP: a route in the existing Caddy, and
its CA handed to agents as `AWS_CA_BUNDLE` when it is private. Invariant 90's
text and its gate follow. Serving both Bedrock wires at once is a second door
process and a separate decision there.

**stack-k8s.** The same mode on its Bedrock door: the three variables, the key
from the existing secret, a Service behind TLS (ingress or mesh), egress to
`bedrock-runtime.<region>.amazonaws.com` only, and agents given
`AWS_ENDPOINT_URL_BEDROCK_RUNTIME`, `AWS_BEARER_TOKEN_BEDROCK`, a region and
the CA bundle. Its gate that counts doors per gateway learns the third wire.

**Both.** Until an operator map exists, agents must call Nova by id or by
system inference profile, not by an application profile ARN.

## 14. Deviations from the design above, as built

The design text above is kept as written. Each line here is where the build
differs, and the build is what is true.

**The module (`converse.rs`).**

- `event_view` returns a list. An unknown member of `delta` yields an unnamed
  `content_block_start` plus an `input_json_delta` carrying the member's text, so
  the hold starts even where no start event was seen.
- `canonical_model_id` takes the upstream region (from `region_of_origin`) as a
  parameter, so an ARN of another region is refused.
- `maxTokens` above 1,000,000 is refused (the design said "positive integer");
  the reservation arithmetic stays bounded.
- In `additionalModelRequestFields`, `reasoningConfig` and `thinking` must be flat
  objects of scalars whose keys are not output limits, tools or prompts, and
  `inferenceConfig` there takes `topK` only.
- A content block is a union and must name exactly one member; two are refused.
- `video` and `audio` with every content rule off are accepted as media;
  `toolResult` has no `audio`.
- A `usage` with no readable count is `None`, as is `{}`; a usage of explicit
  zeros is `Some`. `None` settles on the estimate.
- A path that is not a Bedrock path, including `/run/..` followed by one, gives
  `Parsed::NotBedrock`, which the converse routes answer with 404.

**The connection.**

- The semantic cache is skipped on this wire (`wire != Wire::Converse` in the
  cache condition): a cached Converse answer would have to be rebuilt as an event
  stream or a Bedrock body. `a_cached_answer_is_never_served_on_this_wire` holds it.
- The refusal of a denied streamed tool call is `streamgate::refusal_frame`, one
  `validationException` frame whose text is `taint_blocked: <reason> (run <id>,
  cost_usd <x>)`; `refusal_event` is unchanged and serves the other two wires.
- A call with no run id, in the path or in `x-fuse-run-id`, is a 400 on this door
  whatever `TOKENFUSE_REQUIRE_RUN_ID` says. Two `x-fuse-run-id` headers with
  different values are a 400; the same value twice is one run.
- A Bedrock answer with a status of 400 or above and no `x-amzn-errortype` is
  relayed with one chosen from its status (`error_type_for_status`); Bedrock's own
  body is relayed as it came.
- A converse route on a gateway serving another wire answers the existing
  wire-mismatch 400; a non-Bedrock path on a converse gateway is a 404.
- The model router's rewrite on this wire applies only to an id that is already
  canonical and never edits the body.
- The agent-token (DPoP) credential is read by the same `resolve_caller` as on the
  other doors, with the raw request path as the proof's `htu`
  (`a_dpop_bound_agent_token_works_on_this_door_and_a_missing_or_wrong_proof_is_refused`).
- `main.rs` refuses to start (exit 2) without `TOKENFUSE_UPSTREAM`, without
  `TOKENFUSE_UPSTREAM_KEY_FILE`, with an upstream that is not an origin or is plain
  http to a host that is not loopback, and with an unreadable
  `TOKENFUSE_CONVERSE_DEFAULT_MAX_TOKENS` (a whole number from 1 to 1,000,000,
  default 4096).
- `Provider::send_at` is a trait method with a default that calls `send`;
  `HttpProvider::send_at` refuses to send the gateway's key over plain http to a
  host that is not loopback. `HttpProvider::send` and `send_at` share one
  `dispatch`, so `scripts/upstream-key-is-never-forwarded.sh` reads `dispatch`.

**The proof.**

- The scenarios in `features/the-bedrock-converse-door.feature` are grouped by what
  a user gets rather than one per section 8 entry; each is bound to a named test and
  `scripts/features-are-bound.sh` checks the binding both ways.
- Section 11 lists the faults; each is a case of `scripts/gates-have-teeth.sh`
  (invariant 166) naming the test that must go red, except the ones listed here,
  which have no case of their own: reading `messageStop` as the end of usage and
  forwarding a chunk before its frame's checksums hold (both are held by the
  frame-by-frame tests of `eventstream.rs` and `streamgate.rs`, which a planted edit
  would only duplicate), and the two that no single planted edit can express: a response with no `content-type` and
  a body that is not a frame stream (the case is a property of the stand-in, held
  by `a_stream_answered_with_another_content_type_is_not_relayed_as_raw_bytes`), and
  a proxy environment variable honoured by the provider client (a process-global
  variable would race the other tests; the client is built with `no_proxy()` for a
  loopback endpoint and the plain-http guard covers the rest). A mutant that survived would
  have its own test, and a test the mutants showed too weak was strengthened:
  `the_provider_key_never_travels_over_plain_http_to_a_host_that_is_not_loopback`
  asserts the reason for the refusal, because an unresolvable host fails either way.
- The red runs: tests over a scaffold that compiled, CI run 49902142243 (35 door
  tests on assertions), and over stub bodies of the module, CI run 49892874454 (75
  of 82 `converse::tests` on assertions).


## 15. Notes from the review of the first pull request

- The 8 MiB cap on one event stream frame is a deliberate ceiling: a frame over it
  ends the stream as a broken provider stream; Bedrock's own frames are far smaller.
- The two routes exist on every gateway, whatever wire it serves. On a gateway
  that is not declared `converse` a Converse call is a `400` that names the wire,
  and on an installation that predates this door the same path is a `404`.
- A DPoP proof's `htu` is compared with the path as it was sent, so a model id with
  `%3A` is proved as `%3A`, not as `:`.
- A request on a Converse route with a body over the limit, or with a method other
  than `POST`, is a typed `413` or `405`: the refusal carries `x-amzn-errortype`
  like every other.
- A refusal's `message` carries the pipeline's reason, prefixed with its type when
  the body names one, so boto3's `ClientError` shows why the call was stopped.
- For Nova 2 at `maxReasoningEffort: high` the service requires `temperature`,
  `topP` and `maxTokens` unset, and may write well over 65,000 tokens (up to
  128,000). The door then adds no `maxTokens` and reserves 128,000.
- The provider client of a loopback (plain http) endpoint ignores the system proxy.

## 16. A role session per agent (tokenfuse#593, invariant 167)

The first version of this door sent one Bedrock API key for every agent, so
AWS cost data could not tell the agents behind one gateway apart. The second
option of tokenfuse#593 is built: `TOKENFUSE_CONVERSE_AUTH=assume-role-per-agent`.

| step | what happens |
|---|---|
| startup | the role ARN, the base credential file, the region and the STS origin are checked; anything missing or unusable exits 2 |
| a call | the door resolves the agent as on every door; it must be bound to the credential (an agent token, or a key the identity map binds to its agents under strict enforce), and none, or one named only by a header, is a 403 before anything is reserved |
| the session | `session_name(agent_id)` is asked of STS `AssumeRole` once and held until a minute before it ends |
| the request | `requestMetadata.agent` and `.team` are set by the gateway, then the call is signed with SigV4 under the session |
| AWS | CloudTrail records the `AssumeRole` and the call under `assumed-role/<role>/<session>`; CUR 2.0 carries the same principal per line |

The option-1 static key stays the default and is unchanged. The IAM objects an
operator creates: one role whose trust policy lets the gateway's base principal
call `sts:AssumeRole`, and whose policy allows `bedrock:InvokeModel` and
`bedrock:InvokeModelWithResponseStream` on the models the door serves (the
Converse operations are authorised by those two actions).


## 17. Amazon Bedrock Guardrails (invariant 169)

Sources, read 2026-12-23: the API reference for `Converse`, `ConverseStream`,
`GuardrailConfiguration`, `GuardrailAssessment` and `GuardrailUsage`, and
aws.amazon.com/bedrock/pricing.

The operator sets one guardrail, `TOKENFUSE_CONVERSE_GUARDRAIL=<id or ARN>:<version>`.
The door writes `guardrailConfig` with that pair and `trace` on into every call.
This changes section 4 only when the variable is set: a caller's own
`guardrailConfig` is then accepted when it names the same pair and, on a stream,
the same processing mode; unset, the member is refused as before. `DRAFT` is not
a version here. `guardContent` is refused unless
`TOKENFUSE_CONVERSE_GUARD_CONTENT=allow`. The `ApplyGuardrail` paths stay
refused.

**Price**, per 1,000 text units of up to 1,000 characters: content filters
0.15 USD, denied topics 0.15, sensitive information 0.10, contextual grounding
0.10, Automated Reasoning 0.17 per policy; content filters on an image 0.00075
per image; word filters and regular expressions free. Published in
`contracts/tokenfuse-constants.json` as `price_book.guardrail`.

**Reservation**: the characters of `system` and of the messages, plus
`maxTokens` times four characters for the answer, in whole units, at every
listed policy (Automated Reasoning at two policies), held with the tokens. It is
an estimate: a token can stand for more than four characters, and an answer
whose trace is whole is charged what the trace reports. `system` is counted
although Bedrock reads it only inside `guardContent`, so the hold errs upward.

**Settlement**: the units in `invocationMetrics.usage` of every input and output
assessment of the trace, Automated Reasoning units times the number of policies
the trace names (an upper figure). A missing trace, a missing input assessment, billed
output with no output assessment, a count that is not a number, a unit kind with
no price here, or a stream that ends before its metadata: the larger of the
reservation and what was read, on a row whose decision is
`guardrail_estimated`. Otherwise the decision is `guardrail_intervened` when the
answer stopped on the guardrail (a block or a mask), so that interventions can
be counted from the trace, and `guardrail` when it did not. An answer that
stopped for a tool and holds tool use alone has no output assessment, because
Bedrock does not evaluate the arguments the model writes: it settles at the
units of the input assessment. AWS names `toolUse.input` among the parts a
guardrail does not evaluate
([AWS](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-use-converse-api.html)).
Measured 2026-12-24 in Bedrock's own invocation log, Nova 2 Lite on
`ConverseStream`: all 164 such answers named their input units and no output side, and all
114 answers with text and billed output named both. Up to 1.36.0 they settled at
the reservation, several times the charge. Text, reasoning or anything unknown
beside the tool use, with no output assessment, still settles at the
reservation, and so does a request for which Bedrock names no input assessment.
For a model that reasons before each tool call the row is therefore an estimate. A refusal by
Bedrock charges nothing. When the guardrail stops the input and the usage says
zero tokens, the tokens cost zero and the guardrail row is the whole charge.

The row is spend and not a call: outcomes, backtest, the key report and the
Cloud's run, unit, day and series rollups count the call once. The Cloud adds
its charge to the run's model. A reader of the trace's `decision` column of its
own must treat the three words the same way.

**Upgrade order.** A control plane older than 1.35.0 reads these words as a
refusal and leaves their cost out. Upgrade the control plane first, then set the
guardrail on the gateway.

The prices are compiled in, as read from the vendor's page on the day
`price_book.guardrail.as_of` names; a price change is a new release.
 The FOCUS export names its service
`Amazon Bedrock Guardrails`.

The trace holds unmasked values. It is removed from the answer unless the caller
asked for it and the operator set `TOKENFUSE_CONVERSE_GUARDRAIL_TRACE=allow`,
nothing of it is logged, and an answer it cannot be removed from is not
relayed.

Out of scope here: a guardrail per team or per policy (there is one per
gateway), account and organisation enforced guardrails (their usage appears in
the same trace and is priced, but is not reserved for), and an operator price
file override for these rows.

## 18. Session identity and requestMetadata (invariant 170)

`TOKENFUSE_CONVERSE_SESSION_IDENTITY` says whose identity a call carries to AWS:

| value | needs | what AWS sees |
|---|---|---|
| unset | - | what `TOKENFUSE_CONVERSE_AUTH` already does |
| `shared` | `AUTH` unset or `key` | the one principal behind the gateway's key |
| `agent` | `AUTH=assume-role-per-agent` | a session of the role per agent (section 16) |
| `run` | `AUTH=assume-role-per-agent` | a session per agent and run: `RoleSessionName` is the run id, `SourceIdentity` the last part of the agent id |

An unknown value, or one the auth setting cannot honour, exits 2. The start
log carries `TOKENFUSE_CONVERSE_SESSION_IDENTITY=<mode>`.

In `run` mode the run id and the last part of the agent id are both 2 to 64 of
`A-Z a-z 0-9 + = , . @ _ -`, or the call is a 403 before anything is reserved,
on the run or on the unit:
a name is never cut, because two runs would then share it. The agent is bound
to the credential as in `agent` mode, and the run to the principal that opened
it (invariant 120). Sessions are held under the run and the agent together, in
the same bounded cache. When STS refuses, the call is refused; no other
credential is tried. The role's trust policy must allow `sts:AssumeRole` and
`sts:SetSourceIdentity`. STS is asked once per run and again as a session nears
its end, so many short runs mean many `AssumeRole` calls. Calls of one session
made together ask STS once, and a refusal by STS is answered from memory for
five seconds.

`SourceIdentity` is the last part of the agent id alone, so two agents whose ids
end in the same part (`agent://acme/routers/flint` and
`agent://lab/routers/flint`) carry the same one. Give agents that share a role
distinct last parts, or tell them apart by the run.

`TOKENFUSE_CONVERSE_REQUEST_METADATA=on` makes `requestMetadata` the gateway's
alone: `agent`, `run`, `step` and `team`. Whatever the caller sent is dropped,
not merged, so that nothing of a caller's own, content or a person's name among
it, reaches the invocation log. Bedrock takes up to 256 characters of letters,
digits, white space and `:_@$#=/+,-.` in a value; one that does not fit is left
out, counted and warned about, never rewritten. The gateway records no task,
arm or state of a run, so it writes none. `agent` is the agent id every trace row carries; only the
per-agent and per-run modes require it to be bound to the credential. Off, the door behaves as before:
in a per-agent mode it sets `agent` and `team` over a caller's own.

### The trace, and what a guardrail does not read

Bedrock's trace carries the model output and every matched value from before
masking. It is removed from every answer and event stream, whatever the caller
asked for, after the units are read from it, and Bedrock is asked for `enabled`
only. `TOKENFUSE_CONVERSE_GUARDRAIL_TRACE=allow` gives it to a caller who asks;
the start log says which. Nothing of it is written to a log, an event or the
Parquet. A trace member this build does not know, a unit kind it cannot price,
or reasoning units with no policy count settles at the reservation as
`guardrail_estimated`. `additionalModelResponseFieldPaths` is refused with a
guardrail on.

**What the guardrail does not read.** Bedrock does not read `system` unless its
text is inside a `guardContent` block, and it reads neither tool results, tool
definitions nor the arguments a model writes for a tool
([AWS](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-use-converse-api.html)).
A guardrail on every call is not a guardrail on every byte.

The gateway wraps nothing itself. With
`TOKENFUSE_CONVERSE_GUARD_CONTENT=allow` a caller may wrap its `system` text in
`guardContent`, and Bedrock then reads it. A `guardContent` block in a
**message** does the opposite for messages: Bedrock then reads only the wrapped
parts, and the setting cannot tell one use from the other, so it is off unless
the operator trusts every caller.
