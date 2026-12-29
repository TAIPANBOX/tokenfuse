# What one run cost

`tokenfuse run-cost` reads the Parquet call trace and splits the recorded cost of one run into its components, for the
run and for each step:

```sh
tokenfuse run-cost --traces <dir-or-glob> --run <id> [--json]
```

Without `--json` it prints a table for a person. The rest of this page is the JSON, schema
`taipanbox.dev/tokenfuse-run-cost/v1`. A key may be added under one `schema_version`; none is renamed, removed or given
another meaning. A trace and its answers to compare a reader with are in
[`contracts/fixtures/run-cost/`](../contracts/fixtures/run-cost/README.md).

## Rules for a reader

- **The components are the cost.** On the run and on every step, the eight `cost_microusd` under `components` add up to
  `cost_microusd` to the microdollar, and the steps add up to the run. Add microdollars, as integers. Every `cost_usd` is
  the same figure as a decimal string with six places.
- **An estimate is not a component.** Everything under `tool_results_estimate` ending in `_est` is an estimate. Its money
  is a share of the input components, so adding it to the cost counts it twice.
- **`null` is unknown, 0 is measured.**
- A run the trace does not hold, a trace that cannot be read, a flag that is unknown or given twice: exit 1, the
  reason on standard error, and nothing on standard output.

## Keys

At the top: `schema`, `schema_version`, `run_id`, the figures of the whole run, and `steps`, in step order. Each step has
its `step` number and the same figures. A step number may hold more than one call.

| Key | Meaning |
| --- | --- |
| `cost_microusd`, `cost_usd` | what was charged. A blocked call costs nothing: the estimate in its trace row was never charged |
| `calls` | every row that is a call, counted as `tokenfuse outcomes` does |
| `sent_calls`, `cache_hits`, `blocked_calls`, `other_calls` | the parts of `calls`: sent to the provider, answered from the cache, refused by the Breaker, and refused or held by a policy plane. An answer that was paid for and then withheld is two rows of the trace, one sent and one blocked |
| `guardrail_charges` | charges that are not calls; their cost is the component `guardrail` |
| `fallback_priced_calls` | sent calls charged at the rate for models the price book does not list |
| `price_row_missing_calls` | sent calls charged from a price-book row that the book in use here does not have. Their cost is right and their split is weighed at the fallback's rates: run the command with the gateway's own `TOKENFUSE_PRICE_BOOK` |
| `models` | the models of the sent calls |
| `components` | the table below; every component is always there |
| `tool_results_estimate` | the last table |

| Component | `SkuId` ending in `focus-export --spec 1.5` | What it is |
| --- | --- | --- |
| `input` | `/input` | input read fresh |
| `cache_read` | `/cache-read` | input read from the prompt cache |
| `cache_write_5m`, `cache_write_1h` | `/cache-write-5m`, `/cache-write-1h` | input written to the prompt cache, by lifetime |
| `input_cache_unknown` | `/input-cache-unknown` | the input of a row written before the trace had cache counts |
| `output` | `/output` | output, reasoning included |
| `unmetered` | none | calls that settled on their estimate: a cost and no counts, so `tokens` is `null` |
| `guardrail` | none | guardrail charges; `tokens` is `null` |

A call is split by the code that writes the 1.5 export, at the rates of the call's own date, prompt length and basis, and
what rounding leaves over goes to the heaviest part. So a component of a run is the sum of the `EffectiveCost` of its rows
in that export.

| Key of `tool_results_estimate` | Meaning |
| --- | --- |
| `cost_microusd_est`, `cost_usd_est` | for each call, its input cost times the share of its input tokens that was tool results, never more than the whole input, rounded down |
| `tokens_est` | tool-result tokens in the calls' input, each time they were sent |
| `new_tokens_est`, `resent_tokens_est` | of them, sent for the first time, and sent again |
| `results` | how many tool results the calls carried, each time they were sent |
| `sent_calls`, `measured_calls`, `priced_calls` | the coverage: calls sent, those that carry an estimate, and those whose estimate has an input cost to be a share of |

The gateway records the estimate when `TOKENFUSE_TOOL_RESULT_TOKENS=estimate` is set
([configuration](configuration.md)). It is characters over four, not the provider's count.

## What it reads

The trace on disk. A running gateway holds its last calls in memory until it writes the next file, so a run that is
still going can be short of them. Calls made with no run id are in no run.
