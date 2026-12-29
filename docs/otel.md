# OpenTelemetry spans

With `TOKENFUSE_OTLP_ENDPOINT` set, the gateway sends one span per trace row over OTLP/HTTP JSON
(`<endpoint>/v1/traces`), and the calls of a run share one trace. A span holds counts, ids and the
gateway's own words. It holds no prompt, no answer and no key.

## Which names a span is written in

The OpenTelemetry GenAI conventions are in Development, and `gen_ai.usage.input_tokens` now counts
cached input, which the gateway's own figure does not. One key cannot carry two meanings, so
`TOKENFUSE_OTLP_SEMCONV` chooses the reading, and every span says which in `tokenfuse.semconv`.

| | `transition` (default) | `latest` |
|---|---|---|
| Span name | `llm.call` | `chat <model>` |
| `gen_ai.system` | written, with the values it always had | not written |
| `gen_ai.usage.input_tokens` | the input without the cache | the input with cache reads and writes |
| `tokenfuse.usage.input_tokens_uncached` | not written | the input without the cache |

`transition` keeps every attribute an earlier release wrote, so a dashboard built on them reads on
unchanged. `latest` is meant to become the default in the next major version. An unrecognised value
is read as `transition`, with a warning at startup.

## Attributes added in both readings

| Attribute | When |
|---|---|
| `gen_ai.provider.name` | the platform or vendor is known (`mistral`, `azure.ai.inference`, `aws.bedrock`, ...) |
| `gen_ai.agent.id` | the call's agent id is an `agent://` id, and the call was not refused for its identity |
| `tokenfuse.key_id` | a call refused for its identity, with client keys on: the credential that made it |
| `tokenfuse.identity_reason` | the identity check did not agree, refused or forwarded under warn mode |
| `gen_ai.usage.cache_read.input_tokens`, `gen_ai.usage.cache_write.input_tokens` | the call was priced from parsed counts, zero included |
| `gen_ai.usage.reasoning.output_tokens` | a reasoning count above zero |
| `tokenfuse.usage.reasoning_basis` | beside it: `reported` by the provider, or `estimated` by the gateway |
| `tokenfuse.price_mode` | the price mode of the row (`standard`, `fast`, `ultrafast`, each with `+resident`) |
| `gen_ai.request.service_tier` | `fast` or `ultrafast`, the speed of that mode |
| `error.type` | a row the Breaker blocked: the reason, as `x_block_reason` has it in the export |
| `tokenfuse.usage.input_tokens_total` | every row: the input with the cache |

## What the names were read from

Read 2026-12-29:

- [open-telemetry/semantic-conventions-genai](https://github.com/open-telemetry/semantic-conventions-genai)
  at commit `56cac97c800e7b669d0328098cf036583083690d` (2026-12-24, ahead of release v0.1.0 and
  unreleased as 0.2.0): `model/gen-ai/registry.yaml` and `model/gen-ai/spans.yaml`.
  `gen_ai.request.service_tier` is in that commit and not yet in v0.1.0.
- [open-telemetry/semantic-conventions](https://github.com/open-telemetry/semantic-conventions)
  v1.46.0: `gen_ai.system` is deprecated, and `error.type`.
