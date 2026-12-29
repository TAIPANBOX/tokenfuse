# One trace, and what each of its runs cost

A published data set for whoever reads `tokenfuse run-cost --json`, or works out
a run's components from the trace or from the FOCUS 1.5 export. If a reader
drifts, its test over these files fails. What the keys mean is in
[docs/run-cost.md](../../../docs/run-cost.md).

Every id, agent and provider name here is made up. Three model ids are real,
because their split is weighed by the price book.

## Files

| File | What it is |
|---|---|
| `calls.parquet` | The trace, written by the gateway's own Parquet writer. |
| `calls.ndjson` | The same rows, one JSON object a line, for a person to read. |
| `expected.json` | `tokenfuse run-cost --traces calls.parquet --run run-components --json` |
| `expected-no-estimate.json` | the same, `--run run-no-estimate` |
| `expected-gaps.json` | the same, `--run run-gaps` |
| `SHA256SUMS` | The hashes of the five files. |

## The runs

| Run | What it shows |
|---|---|
| `run-components` | cache writes of both lifetimes, cache reads, two models beside a third, a guardrail charge on step 2, a blocked call (step 3, its 9 dollars were never charged), a cache hit (step 5), an estimate of tool results on three of four sent calls, one of them a measured zero |
| `run-no-estimate` | no call was measured: the estimate is `null`, coverage 0 of 3 |
| `run-gaps` | a row from before the cache counts, a call that settled on its estimate with no counts, a call at the fallback rate, a guardrail charge whose report could not be read, a call priced from a row the built-in book does not have |

A reader has it right when, on the run and on each step, the components add up to
`cost_microusd` in integers, and when the money under `tool_results_estimate` is
shown as an estimate and is in no sum.

`../outcomes/calls.parquet` is a second trace for the same command. Its runs,
added up by outcome, give `../outcomes/expected.json`.

## Writing the files again

The rows are `records()` in `crates/gateway/tests/it/run_cost.rs`. The tests only
read these files. To write all of them again, on purpose:

```sh
cargo test -p tokenfuse-gateway --test it -- --ignored --exact \
  run_cost::regenerate_the_published_run_cost_fixture
```

`calls.parquet` may differ byte for byte between library versions with the same
rows, so it is not written again without a reason. A new price for one of these
models at the trace's date moves the split and never a total.

## Holding a copy

A copy in another repository is byte for byte, with `SHA256SUMS`, and names
beside it the TokenFuse commit it was taken from. To check one:

```sh
sha256sum --check SHA256SUMS
```
