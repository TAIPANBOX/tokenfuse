# The FOCUS 1.5 export

`tokenfuse focus-export` writes the Parquet call trace as a FOCUS file. Without `--spec` it writes the
default shape, one row per call under FOCUS 1.2 names, and that file does not change within a major. With
`--spec 1.5` it writes the shape this page describes.

```
tokenfuse focus-export --spec 1.5 --traces <dir-or-glob> --out <file.csv> \
  --billing-account-id [<invoice issuer>=]<id> [--billing-account-name [<invoice issuer>=]<name>] \
  [--from <rfc3339>] [--to <rfc3339>] [--columns <A,B,C>] [--dataset cost-and-usage]
```

`--dataset sku-price` writes the price list instead: [The price list](#the-price-list---dataset-sku-price).

The rules are read from the ratified text: `FinOps-Open-Cost-and-Usage-Spec/FOCUS_Spec`, tag `v1.5`, commit
`381876ab3ede90dcf23b74ea92af70c9c044a189`, Cost and Usage dataset, read 2027-01-01 (invariant 178).
Its authors moved that tag on 2026-12-30, from commit `09d09ab`, which this page was first read at, and wrote what
they corrected in the repository's `ERRATA.md`. None of it changes a column, a value or an exception on this page: the
corrected rules are about commitment discounts, contract commitments, split cost allocation, a payment model of
purchases and a service with no subcategory of its own, and this file writes none of those.

The columns are published in `contracts/tokenfuse-constants.json` as `focus_export.spec_1_5.columns`. The rules this
file does not keep are listed under [Where the text is not kept](#where-the-text-is-not-kept).

## Which column is the cost

**`EffectiveCost` is what the gateway charged its ledger for the call. `BilledCost` is 0 on every row.** The text
allows a billed figure only as invoiced, and wants 0 from a party that does not invoice, so that a file merged with
the provider's own does not count a bill twice. The gateway does not invoice. Every row also says where its figure
comes from: `x_cost_source` is `gateway-ledger`.

**Do not add this file's `EffectiveCost` to the provider's.** Only `BilledCost` is safe to sum over both files.
`EffectiveCost`, `ListCost` and `ContractedCost` describe the same calls the provider's file describes, so in a
merged set they count twice. Leave out the rows with an `x_cost_source`, or read the two files apart.

## Text cells: how to read a value back

Run ids, agent ids, outcomes, units and model names are written by whoever calls the gateway, and a spreadsheet
runs a cell that begins with `=`, `+`, `-` or `@` as a formula. Where the list separator is a semicolon, it also splits this
file at the semicolons inside a value. So a text value gets an apostrophe **at its start and after every separator inside
it** (`;`, `|`, tab, carriage return, line feed), in each of those places where what follows:

- shows one of those four characters first, full-width forms included, whatever blanks, invisible characters or double
  quotes stand before it;
- begins with a tab or a line break;
- begins with an apostrophe of its own.

**To read the value back, drop one apostrophe at the start, if there is one, and one after each separator, if there is
one.** Nothing else is changed, so two different values are never one cell.

| Value | Cell |
| --- | --- |
| `run-1`, `a;b` | the same |
| `=1` | `'=1` |
| `'=1` | `''=1` |
| `a;=1;b` | `a;'=1;b` |
| `a;'b` | `a;''b` |

The export says on standard error how many cells it marked and in which columns.

One value can be marked in one column and not in another. A model id such as `@cf/meta/llama` gives the `SkuId`
`'@cf/meta/llama/input` and the `x_model` `'@cf/meta/llama`, beside `"ModelId":"@cf/meta/llama"` in `SkuPriceDetails`,
because JSON cells are never marked. Take the mark off before comparing them.

The rule covers every column but the numbers (`BilledCost`, `ConsumedQuantity`, `ContractedCost`,
`ContractedUnitPrice`, `EffectiveCost`, `ListCost`, `ListUnitPrice`, `PricingQuantity`, `x_call_part`, `x_call_parts`,
`x_reasoning_tokens`, `x_step`, `x_tool_calls` and the three `x_tool_result_` columns) and the two JSON columns. It goes
by the column, never by a look at the value. In `RequesterDetails` and `SkuPriceDetails` nothing is added: `;` and `|`
are written as `\u003b` and `\u007c`, and a JSON parser gives the value as it is. A cell with a separator in it is
quoted. A comma needs no mark: a program that splits at commas honours the quotes.

FOCUS asks a string column to keep the value as its source writes it, and says nothing of a formula. The value is
kept whole behind marks that come off. The one id that has to equal the provider's own, `BillingAccountId`, is never
marked: an id that would need it is refused at the flag.

The default export writes these values as they are. A join between the two files reads this side back first.

## Rows

- **One row per token kind of a call**: uncached input, cache read, five-minute cache write, one-hour cache
  write, output. Each is a SKU with its own price. A kind with no tokens has no row.
- **The `EffectiveCost` of a call's rows adds up to its recorded cost to the microdollar.** The cost is split in proportion to
  tokens times rate, at the rates of the call's own date and prompt length. What whole microdollars leave over
  goes to the row with the largest share. Price mode and residency raise every kind alike, so they are in the
  cost and do not move the split.
- **A call that was never sent** (refused, held for approval, answered from the cache) is one row of zero input
  tokens at zero cost: it consumed nothing, and that is known.
- **A charge the trace holds no count for** is one row with its cost and no SKU, unit price or quantity: a Bedrock
  guardrail's own charge (`x_cost_only` is `true`), and a call whose answer carried no usage (`x_cost_basis` is
  `estimated`). The quantity is unknown, so it is empty and not zero.

The rows of one call are consecutive: `x_call_part` counts from 1 to `x_call_parts`. To count calls, count rows
with `x_call_part` = 1 and `x_cost_only` = `false`.

## FOCUS columns

FOCUS columns come first and this gateway's own after them, each group in alphabetical order. Read the file by
name.

| Column | What the text requires | What is written |
| --- | --- | --- |
| `BilledCost` | decimal, never null; as invoiced, and 0 from a party that does not invoice | `0` |
| `BillingAccountId` | never null, unique within the invoice issuer | `--billing-account-id`, or `TOKENFUSE_BILLING_ACCOUNT_ID` when no such flag is given; with several issuers in one file, one `<issuer>=<id>` flag for each |
| `BillingAccountName` | nullable | `--billing-account-name`, or `TOKENFUSE_BILLING_ACCOUNT_NAME`; empty when neither is given |
| `BillingCurrency` | ISO 4217 | `USD` |
| `BillingPeriodStart`, `BillingPeriodEnd` | start inclusive, end exclusive | the UTC calendar month the call settled in |
| `ChargeCategory` | allowed value | `Usage` |
| `ChargeClass` | null unless the row corrects a closed period | empty |
| `ChargeDescription` | not null | `LLM call model=<id> <kind>` |
| `ChargeFrequency` | allowed value | `Usage-Based` |
| `ChargePeriodStart`, `ChargePeriodEnd` | start inclusive, end exclusive | the second the call settled in, and the next one |
| `ConsumedQuantity`, `ConsumedUnit` | quantity not null for usage with a SKU price | the tokens of the kind, `Tokens` |
| `PricingQuantity`, `PricingUnit` | not null for usage | tokens divided by a million, exact; `1000000 Tokens` |
| `EffectiveCost` | decimal, never null | the row's share of the call's recorded cost, six decimals |
| `ListUnitPrice` | not null with a `SkuPriceId`, one per `SkuPriceId` at a `ChargePeriodStart`, no negotiated terms | the vendor's rate in the built-in price book for the call's date, prompt length and price mode; the operator's own row for a model only that file lists; the fallback rate for a call charged at it |
| `ContractedUnitPrice` | equals the list price when nothing is negotiated | the operator's own row (`TOKENFUSE_PRICE_BOOK`) where there is one, else the list price |
| `ListCost`, `ContractedCost` | unit price times `PricingQuantity` | exactly that, unrounded; the recorded cost where there is no unit price |
| `PricingCategory` | allowed value, not null for usage | `Standard` |
| `SkuId` | not null for usage | `<model>/<kind>`: `input`, `cache-read`, `cache-write-5m`, `cache-write-1h`, `output`, or `input-cache-unknown` for a trace row older than the cache columns |
| `SkuPriceId` | one parent SKU, one list price at any instant | `SkuId`, then `/fallback` for a call whose `x_price_basis` is `fallback`, `/long` above the vendor's prompt-length threshold, and the price mode (`/standard`, `/fast`, `/fast+resident`), or `/mode-unrecorded` |
| `SkuMeter` | what is metered | `Input Tokens`, `Cache Read Input Tokens`, `Cache Write Input Tokens`, `Output Tokens` |
| `SkuPriceDetails` | null without a `SkuPriceId`; the same for every row of one `SkuPriceId` | `ModelId`, `ModelDeveloper`, `ModelFamily`, `ModelVersion`, `TokenDirection`, `TokenCacheAction`, and `x_CacheTtl`, `x_ContextTier`, `x_PriceMode`, `x_RateBasis` where they apply |
| `PrincipalId` | who made the call | the agent id |
| `CredentialId` | the credential it was made with | the client key's id, never the key |
| `RequesterDetails` | array of `{"key", "value"}`, an entry only beside its id | `Principal` with `Type` `Agent` and `x_Unit`; `Credential` with `Type` `API Key` |
| `ResourceId`, `ResourceType` | type not null with an id | the agent id, `AI Agent`; for a call refused for identity `key:<key id>`, `Client Key` |
| `ResourceName` | must not repeat the id | empty: the gateway holds no display name |
| `ServiceProviderName`, `HostProviderName`, `InvoiceIssuerName` | not null | the seller of the upstream, the same name, and the issuer (invariants 158 and 164) |
| `ServiceName`, `ServiceCategory`, `ServiceSubcategory` | not null; allowed values | `LLM inference` or `Amazon Bedrock Guardrails`; `AI and Machine Learning`; `Generative AI` |

`PrincipalId` is not empty when the caller named its agent and the gateway did not refuse that name.
`CredentialId` is not empty when client keys are on. `RequesterDetails` is not empty when either is not.

### Where the text is not kept

Each of these is a rule of the text, or a reading of one, that a validator or a reader may stop at.

1. **A charge with no count.** The text wants a SKU price and a quantity on every usage row. A guardrail's charge
   and a call without usage in its answer have neither in the trace. They are all the rows with an empty
   `SkuPriceId`, and their `ListCost` and `ContractedCost` are the recorded cost.
2. **"SkuPriceId MUST reference a SKU Price in a price list".** The text resolves a contract price through
   `ContractApplied`, which the cost file does not write. The list is a file of its own, written by
   `--dataset sku-price` (below). The cost file does not name it, so keep the two from the same gateway version,
   price book and seller. The id's parts are also in `SkuPriceDetails` and its price is on the row.
3. **`EffectiveCost` equal to `BilledCost`.** The text asks it of usage that no other charge covers. Here the charge
   that covers the call is the provider's invoice, which is in the provider's file and not in this one. For a set that
   holds one side of such a pair the text lets the two sums differ.
4. **"EffectiveCost MUST be 0 for charges generated by entities that do not originate the cost and usage data".** The
   gateway does originate its data: it counts the tokens of each answer that passes through it and prices them from
   its own book, and copies no figure from the provider's bill. The rule's purpose, no double counting, is not met by
   that alone, hence the warning at the top of this page.
5. **The billing period is an assumption.** It is the UTC calendar month the call settled in. A provider whose
   billing month starts on another day or in another time zone files some calls under another month.
6. **String values as their source writes them.** A text cell that would open as a formula carries an apostrophe
   the text does not name.
7. **FOCUS metadata.** The text says a dataset should come with metadata (its schema, its generator, when it was
   refreshed). None is written. The columns, the version of the text and the source of the cost are in
   `contracts/tokenfuse-constants.json`.

### FOCUS columns that are not written

Their conditions do not hold for this gateway: commitment discounts, capacity reservations, invoices
(`InvoiceId`, `InvoiceDetailId`), regions and availability zones, tags, a pricing currency apart from the billing
one, billing account types, sub accounts (a run is not an account a provider bills under; it is `x_run_id`) and
split cost allocation. Run a validator with those operating-model conditions off.

## The price list: `--dataset sku-price`

```
tokenfuse focus-export --spec 1.5 --dataset sku-price --out prices.csv [--traces <dir-or-glob> [--from ..] [--to ..]]
```

This writes FOCUS 1.5's SKU Price dataset, which that version of the text calls a preview: one row per
`SkuPriceId`, price type and period, with the 17 columns the text makes mandatory, in alphabetical order.
`--dataset cost-and-usage`, the default, is the cost file. The billing account flags and `--columns` do not apply to the
price list and are refused.

- **Rows.** A `List` row for every id; its `UnitPrice` is what the cost file writes as `ListUnitPrice`. A `Contracted`
  row, with `ContractId` `tokenfuse-price-book-file`, where the operator has a price-book row of their own or the
  contracted price stands apart from the list one. A `Contracted` row's eligibility is `IsComplexScope`: the file
  does not know which billing accounts the operator's row covers. A mode row of a model whose vendor sells no such
  mode (`fast` on a Gemini id) is the gateway's own multiple, listed because a call may be charged at it.
- **Periods.** `SkuPriceEffectiveStart` is inside a period and `SkuPriceEffectiveEnd` is not; an empty cell is no bound.
  A dated change of price is two periods that touch. Equal neighbours are one period. A dated price has no time zone:
  a raise starts at the first instant the date begins anywhere (10:00 UTC the day before) and a cut at the instant it
  has begun everywhere (12:00 UTC that day), as the charge does (invariant 156); between the two, the listed price is
  the dearer side.
- **Finding the price of a cost row.** Match `ServiceProviderName`, `SkuPriceId` and `UnitPriceType`, then take the
  period that holds the row's `ChargePeriodStart`. There is exactly one `List` row, and one `Contracted` row or none;
  none means the contracted price is the list price.
- **The seller** is the configured upstream (`TOKENFUSE_UPSTREAM_PROVIDER`, else `TOKENFUSE_UPSTREAM`), else the
  model's maker. With `--traces`, the sellers the trace names are listed too.
- **With `--traces`** the list also covers what only a trace can say: a model the book does not list, a call charged
  at the fallback rate, a price mode this version does not know, a seller other than the configured one. Without it,
  the list is the book's. Export it with the `--from` and `--to` of the cost file, or with neither.
- `SkuPriceCreated` and `SkuPriceLastUpdated` are the time of the export: the book keeps no publication date per row.

## This gateway's own columns

| Column | Meaning |
| --- | --- |
| `x_run_id`, `x_parent_run_id`, `x_step` | the run, its parent, and the call's step in it |
| `x_call_part`, `x_call_parts` | the row's place among the rows of its call |
| `x_cost_only` | `true` for a guardrail's charge, which is not a call |
| `x_cost_source` | `gateway-ledger` on every row: the gateway's own figure, not an invoiced one |
| `x_cost_basis` | `settled`, `estimated` or `blocked` |
| `x_blocked`, `x_block_reason`, `x_identity_reason` | a refusal by the gateway and why |
| `x_model`, `x_model_publisher` | the model id and who made the model |
| `x_price_basis` | `known`, or `fallback` for a call charged at the rate for models the book does not list |
| `x_price_mode` | the mode the call was priced in; empty when the row names none |
| `x_reasoning_tokens`, `x_reasoning_basis` | on the output row; the tokens are already inside its quantity |
| `x_tool_calls` | on the output row, or the last one of a call with no output |
| `x_tool_result_tokens_est`, `x_tool_result_new_tokens_est`, `x_tool_result_count` | on the first row of a call; an estimate, in no quantity and in no cost |
| `x_outcome`, `x_unit`, `x_pii_findings` | as in the default export, repeated on every row of the call |

A column both files have keeps its name, and that does not make them one shape. The default export's `x_agent_id`,
`x_key_id` and token counts (`x_tokens_in`, `x_tokens_out`, `x_cache_...`) are not here: read `PrincipalId`,
`CredentialId` and `ConsumedQuantity`. FOCUS recommends PascalCase after `x_`.
Trace columns that are not exported: `saved_microusd` (spend that did not happen), `on_behalf_of` (a claimed chain
of identities), and `tools_offered`, `tools_would_prune` and `pruned_schema_tokens_est` (a shadow measurement).

## Unknown values

An empty cell is unknown or does not apply; a zero was measured. A row that names no price mode has an empty
`x_price_mode` and a `SkuPriceId` ending in `/mode-unrecorded`. Its unit price is the Standard rate, because the
text does not allow an empty one, so its `ListCost` can be below its `EffectiveCost`.

## Delivery

- Every run writes a complete snapshot of its window: replace the earlier file for the same window, do not append.
- **The window takes a call that settled at `--from` or later and before `--to`**, to the millisecond, so two
  windows that share a bound hold every call once. The default export differs: it takes the call that settled exactly on
  `--to`, and drops the fraction of a second of both bounds.
- The file has its name only when it is whole. It is written row by row under a temporary name beside the target and
  renamed at the end, so an export that fails leaves the earlier file as it was. `--out /dev/stdout` is written
  directly, and the closing line goes to standard error.
- A later export replaces figures; no correction rows are written.
- `--columns` writes only the named columns, in the same order, and refuses a name that is not one.
- An account named for an invoice issuer that no row has is reported on standard error and not used.

## Prices of older calls

- A unit price is the one in force on the date of the call. A dated change of price moves the calls after it and none
  before it.
- Whether a call was charged at the fallback rate is read from its row (`x_price_basis`), never asked of today's book.
  A model that gets a price later does not change the `SkuPriceId`, the unit price or the shares of a call made before.
  A row that was never sent names no basis and has no `/fallback`; neither has one written before the trace
  recorded it.
- The rest comes from the price book of the binary that runs the export and the file in `TOKENFUSE_PRICE_BOOK`. Run it
  with the gateway's own file. A call priced from a row this book does not have is counted on standard error, and its unit
  prices are the fallback's. A row charged from an older book keeps its recorded cost, and its unit prices are the
  current book's for that date.
- Trace rows older than the cache columns carry the uncached count only, so a long prompt read mostly from the
  cache is priced there as a short one.

## Checked by the official validator

The `focus-validator` CI job exports a trace with every kind of row and reads the file with FinOps Foundation's
focus-validator against the FOCUS 1.5 rule set (`scripts/focus-validator.sh`, invariant 183). The validator and the
rule set are pinned by hash; what it may report is `scripts/focus-validator-waivers.txt`, each line in one of two
checked classes: a rule that fails only because a conditional column is absent, and a rule about a `PricingCurrency`
column, which the validator runs although the model has no consumption currency. The validator is run with
provisioned resources and multiple pricing categories off, so it does not run its rules for `ResourceId`,
`ResourceName` and `PricingCategory`; this repository's tests hold those columns.

`BillingAccountName` must not be empty where the invoice issuer lets an account be named: pass
`--billing-account-name`, as the CI job does, or the validator reports it.
