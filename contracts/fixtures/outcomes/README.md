# One trace, one cost per outcome

A published data set that TokenFuse, verdryx and costcrew all reduce to the same
cost per outcome. If one of them drifts, its test over these files fails.

Every id, agent, unit, account and provider name here is made up. The model ids
are real ones, because the export prices them.

## Files

| File | What it is |
|---|---|
| `calls.parquet` | The trace, written by the gateway's own Parquet writer. **This is the set every reader compares on.** |
| `calls.ndjson` | The same rows, one JSON object a line, for a person to read. Nobody compares on it: verdryx takes NDJSON for records that are already reduced, not for raw calls. A test here holds it equal to the parquet rows. |
| `export-default.csv` | `focus-export` of the trace, default shape. |
| `export-1.5.csv` | `focus-export --spec 1.5` of the trace, billing account id `acct-outcomes-fixture`, name `Outcomes Fixture Account`. |
| `expected.json` | `tokenfuse outcomes --json` over `calls.parquet`: the answer to match. |

## The rules a reader has to keep

- A run's outcome is the non-empty `outcome` of its **highest `step`**. The order
  of rows in the file and `ts_millis` are not the step order.
- A blocked row's label counts. Its cost does not: it is the estimate that was
  never charged. In both exports such a row already costs 0.
- A guardrail row (`decision` `guardrail`, `x_cost_only` in the exports) is
  spend and not a call.
- A run with no label is its own row, `"outcome": null`.
- Add in microdollars, as integers. Rounding a call first gives another figure.
- In `export-default.csv` the recorded cost is `BilledCost`. In `export-1.5.csv`
  it is `EffectiveCost` (`BilledCost` is 0 there), on one row per token kind.

## The runs

| Run | What it shows | Counts under |
|---|---|---|
| `run-two-labels` | two labels, the later step wins | `case_resolved` |
| `run-early-label` | the label stands on step 1, later steps are empty | `case_resolved` |
| `run-no-label` | no label | `null` |
| `run-ends-blocked` | the last call is blocked, and its label wins | `abandoned` |
| `run-guardrail` | a guardrail charge beside its call | `escalated` |
| `run-out-of-order` | rows out of step order, in the file and in time | `case_resolved` |
| `run-three-models` | three models in one run | `case_resolved` |
| `run-cached-reasoning` | cached input and reasoning tokens | `case_resolved` |

There is no call without a `run_id`.

## Writing the files again

The rows are `records()` in `crates/gateway/tests/it/outcome_fixture.rs`. The
tests only read these files. To write all of them again, on purpose:

```sh
cargo test -p tokenfuse-gateway --test it -- --ignored --exact \
  outcome_fixture::regenerate_the_published_outcome_fixture
```

Then read the diff of the CSV, JSON and NDJSON files. `calls.parquet` may differ
byte for byte between library versions with the same rows, so it is compared by
its rows and is not written again without a reason. A change to the price of one
of these models changes `export-1.5.csv`, which states unit prices.

## Holding a copy

A copy in another repository is byte for byte, and names beside it the TokenFuse
commit it was taken from and the `sha256` of each file:

```sh
cd contracts/fixtures/outcomes && sha256sum calls.parquet export-*.csv expected.json
```
