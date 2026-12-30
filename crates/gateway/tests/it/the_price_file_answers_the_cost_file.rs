//! Invariant 180: `focus-export --spec 1.5 --dataset sku-price` lists every
//! `SkuPriceId` a cost file names, once, at the price of that row's time.
//!
//! Both files are written by the real binary from one Parquet trace, and the
//! join below is the one FOCUS 1.5 describes: seller, `SkuPriceId`, price type,
//! and the period holding the charge's `ChargePeriodStart`. The prices asserted
//! as figures are read from the vendors' pages in the price book.

use crate::focus_1_5_is_the_ratified_shape::{every_kind_of_row, rows_in, sent, traced, LATER};
use crate::focus_carries_cache_and_reasoning::{col, fields, Row};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tokenfuse_gateway::sink::CallRecord;

/// 2027-04-01T00:00:00Z, after the introductory Ultrafast rate.
const AFTER_INTRO: i64 = 1_806_537_600_000;

const COLUMNS: [&str; 17] = [
    "ChargeCategory",
    "ContractId",
    "PricingCurrency",
    "PricingCurrencyCategory",
    "PricingServiceName",
    "PricingUnit",
    "ServiceProviderName",
    "SkuId",
    "SkuPriceCreated",
    "SkuPriceDescription",
    "SkuPriceEffectiveEnd",
    "SkuPriceEffectiveStart",
    "SkuPriceEligibility",
    "SkuPriceId",
    "SkuPriceLastUpdated",
    "UnitPrice",
    "UnitPriceType",
];

fn export(args: &[&str], book: Option<&Path>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_tokenfuse"));
    c.arg("focus-export")
        .args(args)
        .env_remove("TOKENFUSE_PRICE_BOOK")
        .env_remove("TOKENFUSE_UPSTREAM")
        .env_remove("TOKENFUSE_UPSTREAM_PROVIDER")
        .env_remove("TOKENFUSE_BILLING_ACCOUNT_ID")
        .env_remove("TOKENFUSE_BILLING_ACCOUNT_NAME");
    if let Some(book) = book {
        c.env("TOKENFUSE_PRICE_BOOK", book);
    }
    c.output().expect("the export runs")
}

/// The price file of `dir`'s trace, or of the book alone.
fn price_file(dir: &Path, with_traces: bool, book: Option<&Path>) -> Vec<Row> {
    let out = dir.join("prices.csv");
    let traces = dir.join("traces");
    let mut args = vec![
        "--spec",
        "1.5",
        "--dataset",
        "sku-price",
        "--out",
        out.to_str().unwrap(),
    ];
    if with_traces {
        args.extend(["--traces", traces.to_str().unwrap()]);
    }
    let done = export(&args, book);
    assert!(done.status.success(), "{done:?}");
    let csv = std::fs::read_to_string(&out).unwrap();
    assert_eq!(
        fields(csv.lines().next().unwrap()),
        COLUMNS,
        "the header of the price file"
    );
    rows_in(&csv)
}

fn cost_file(dir: &Path, book: Option<&Path>) -> Vec<Row> {
    let out = dir.join("cost.csv");
    let traces = dir.join("traces");
    let done = export(
        &[
            "--spec",
            "1.5",
            "--billing-account-id",
            "Seller=acct-seller",
            "--billing-account-id",
            "AWS=acct-aws",
            "--billing-account-id",
            "Anthropic=acct-anthropic",
            "--traces",
            traces.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ],
        book,
    );
    assert!(done.status.success(), "{done:?}");
    rows_in(&std::fs::read_to_string(&out).unwrap())
}

/// The price rows that answer a cost row, of one price type.
fn answering<'a>(prices: &'a [Row], cost: &Row, kind: &str) -> Vec<&'a Row> {
    let at = col(cost, "ChargePeriodStart");
    prices
        .iter()
        .filter(|p| {
            col(p, "ServiceProviderName") == col(cost, "ServiceProviderName")
                && col(p, "SkuPriceId") == col(cost, "SkuPriceId")
                && col(p, "UnitPriceType") == kind
                && (col(p, "SkuPriceEffectiveStart").is_empty()
                    || col(p, "SkuPriceEffectiveStart") <= at)
                && (col(p, "SkuPriceEffectiveEnd").is_empty()
                    || at < col(p, "SkuPriceEffectiveEnd"))
        })
        .collect()
}

/// FOCUS's rules for the dataset: the key is unique, and the periods of one key
/// do not overlap.
fn assert_dataset_rules(prices: &[Row]) {
    let mut periods: BTreeMap<[&str; 4], Vec<(&str, &str)>> = BTreeMap::new();
    for p in prices {
        let key = [
            col(p, "ServiceProviderName"),
            col(p, "SkuPriceId"),
            col(p, "ContractId"),
            col(p, "UnitPriceType"),
        ];
        periods.entry(key).or_default().push((
            col(p, "SkuPriceEffectiveStart"),
            col(p, "SkuPriceEffectiveEnd"),
        ));
        assert!(!col(p, "UnitPrice").is_empty(), "{p:?}");
        assert_eq!(col(p, "PricingUnit"), "1000000 Tokens", "{p:?}");
        assert_eq!(col(p, "PricingCurrency"), "USD");
        assert_eq!(col(p, "PricingCurrencyCategory"), "Payable");
        assert_eq!(col(p, "ChargeCategory"), "Usage");
        let eligibility = if col(p, "UnitPriceType") == "List" {
            r#"{"IsGlobalScope":true}"#
        } else {
            r#"{"IsComplexScope":true}"#
        };
        assert_eq!(col(p, "SkuPriceEligibility"), eligibility, "{p:?}");
        assert!(!col(p, "SkuPriceDescription").is_empty());
        assert_eq!(col(p, "SkuPriceCreated"), col(p, "SkuPriceLastUpdated"));
        assert_eq!(col(p, "SkuPriceCreated").len(), 20, "{p:?}");
        assert_eq!(
            col(p, "ContractId").is_empty(),
            col(p, "UnitPriceType") == "List",
            "a contract id goes with a contracted price and only with it: {p:?}"
        );
    }
    let mut parents: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for p in prices {
        parents
            .entry(col(p, "SkuPriceId"))
            .or_default()
            .insert(col(p, "SkuId"));
    }
    assert!(
        parents.values().all(|s| s.len() == 1),
        "a SkuPriceId has two SkuIds"
    );
    for (key, mut list) in periods {
        list.sort_unstable();
        for pair in list.windows(2) {
            let (_, end) = pair[0];
            let (start, _) = pair[1];
            assert!(
                !end.is_empty() && !start.is_empty() && end <= start,
                "{key:?} has overlapping or duplicate periods: {pair:?}"
            );
        }
    }
}

/// Every priced cost row is answered once, by a list price, and by a contracted
/// price where one stands apart.
fn assert_join(cost: &[Row], prices: &[Row]) -> usize {
    let mut joined = 0;
    for c in cost.iter().filter(|c| !col(c, "SkuPriceId").is_empty()) {
        let list = answering(prices, c, "List");
        assert_eq!(list.len(), 1, "one list price for {c:?}: {list:?}");
        assert_eq!(col(list[0], "UnitPrice"), col(c, "ListUnitPrice"), "{c:?}");
        assert_eq!(col(list[0], "SkuId"), col(c, "SkuId"), "{c:?}");
        assert_eq!(col(list[0], "PricingUnit"), col(c, "PricingUnit"));
        let contracted = answering(prices, c, "Contracted");
        if contracted.is_empty() {
            assert_eq!(
                col(c, "ContractedUnitPrice"),
                col(c, "ListUnitPrice"),
                "a contracted price apart from the list needs its row: {c:?}"
            );
        } else {
            assert_eq!(contracted.len(), 1, "{c:?}: {contracted:?}");
            assert_eq!(
                col(contracted[0], "UnitPrice"),
                col(c, "ContractedUnitPrice"),
                "{c:?}"
            );
        }
        joined += 1;
    }
    joined
}

/// Calls on both sides of a dated change of price, of every kind the trace
/// holds, two sellers, no seller, a fallback call, a caller's model that opens
/// as a formula, the modes and both sides of the Ultrafast introductory rate.
fn calls_across_a_price_change() -> Vec<CallRecord> {
    let mut records = every_kind_of_row();
    let counts = [1_000, 200, 300, 100, 400];
    records.extend([
        sent(
            "run-before",
            "google/gemini-4-neon",
            "standard",
            counts,
            9_000,
        ),
        CallRecord {
            ts_millis: LATER,
            ..sent(
                "run-after",
                "google/gemini-4-neon",
                "standard",
                counts,
                9_000,
            )
        },
        sent("run-intro", "gpt-6.2-sol", "ultrafast", counts, 9_000),
        CallRecord {
            ts_millis: AFTER_INTRO,
            ..sent("run-after-intro", "gpt-6.2-sol", "ultrafast", counts, 9_000)
        },
        sent(
            "run-long-sol",
            "gpt-6.2-sol",
            "standard",
            [300_000, 0, 0, 0, 10],
            9_000,
        ),
        CallRecord {
            provider_name: Some("AWS".into()),
            ..sent("run-aws", "claude-haiku-4-5", "standard", counts, 900)
        },
        CallRecord {
            provider_name: None,
            ..sent("run-own", "claude-haiku-4-5", "standard", counts, 900)
        },
        CallRecord {
            price_basis: Some("fallback".into()),
            ..sent("run-formula", "=cmd|x", "standard", counts, 900)
        },
        // Written before the cache columns: the input's cache state is unknown.
        CallRecord {
            cache_read_tokens: None,
            cache_write_tokens: None,
            cache_write_1h_tokens: None,
            ..sent(
                "run-old",
                "claude-haiku-4-5",
                "standard",
                [500, 0, 0, 0, 5],
                600,
            )
        },
    ]);
    records
}

#[test]
fn every_sku_price_id_in_a_cost_file_is_in_the_price_file() {
    let dir = traced("price-join", calls_across_a_price_change());
    let cost = cost_file(&dir, None);
    let prices = price_file(&dir, true, None);
    let joined = assert_join(&cost, &prices);
    assert!(joined > 40, "only {joined} rows were priced");
    assert_dataset_rules(&prices);
    // No operator row: no contracted price stands apart.
    assert!(prices.iter().all(|p| col(p, "UnitPriceType") == "List"));
    // The fixture is not trivial: each kind of id it claims is there.
    let ids: BTreeSet<&str> = cost.iter().map(|c| col(c, "SkuPriceId")).collect();
    for part in [
        "/cache-write-1h/",
        "/input-cache-unknown/",
        "/long/",
        "/fallback/",
        "/fast+resident",
        "/mode-unrecorded",
        "/ultrafast",
    ] {
        assert!(ids.iter().any(|i| i.contains(part)), "no id with {part}");
    }
    assert!(
        ids.contains("'=cmd|x/input/fallback/standard"),
        "a caller's formula is marked alike in both files: {ids:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_price_change_inside_the_period_is_two_periods_that_touch() {
    let dir = traced(
        "price-steps",
        vec![sent(
            "run-n",
            "google/gemini-4-neon",
            "standard",
            [10, 0, 0, 0, 10],
            100,
        )],
    );
    let prices = price_file(&dir, false, None);
    let _ = std::fs::remove_dir_all(&dir);
    let of = |id: &str| -> Vec<(String, String, String)> {
        let mut out: Vec<_> = prices
            .iter()
            .filter(|p| col(p, "SkuPriceId") == id && col(p, "ServiceProviderName") == "Google")
            .map(|p| {
                (
                    col(p, "SkuPriceEffectiveStart").to_string(),
                    col(p, "SkuPriceEffectiveEnd").to_string(),
                    col(p, "UnitPrice").to_string(),
                )
            })
            .collect();
        out.sort();
        out
    };
    let steps = of("google/gemini-4-neon/cache-write-5m/standard");
    assert!(
        steps.len() > 1,
        "a dated change is more than one period: {steps:?}"
    );
    assert_eq!(steps[0].0, "", "the first period has no start");
    assert_eq!(steps[steps.len() - 1].1, "", "the last one has no end");
    for pair in steps.windows(2) {
        assert_eq!(pair[0].1, pair[1].0, "periods touch: {steps:?}");
        assert_ne!(pair[0].2, pair[1].2, "equal periods are one: {steps:?}");
    }
    assert_eq!(steps[0].2, "3.3", "the price before the step: {steps:?}");
    assert_eq!(steps[1].2, "4.125", "the price after it: {steps:?}");
    assert_eq!(steps.len(), 2, "{steps:?}");
    // An id whose price never moves is one open period.
    let still = of("google/gemini-4-neon/output/standard");
    assert_eq!(still.len(), 1, "{still:?}");
    assert_eq!(still[0], (String::new(), String::new(), "16.5".to_string()));
    let haiku = prices
        .iter()
        .filter(|p| col(p, "SkuPriceId") == "claude-haiku-4-5/input/standard")
        .collect::<Vec<_>>();
    assert_eq!(haiku.len(), 1, "{haiku:?}");
    assert_eq!(col(haiku[0], "UnitPrice"), "1");
    assert_eq!(col(haiku[0], "SkuPriceEffectiveStart"), "");
    assert_eq!(col(haiku[0], "SkuPriceEffectiveEnd"), "");
    assert_eq!(col(haiku[0], "ServiceProviderName"), "Anthropic");
    assert_eq!(col(haiku[0], "SkuId"), "claude-haiku-4-5/input");
    assert_dataset_rules(&prices);
}

#[test]
fn an_operators_row_is_listed_as_a_contracted_price() {
    let records = vec![
        sent(
            "run-deal",
            "claude-haiku-4-5",
            "standard",
            [1_000, 0, 0, 0, 100],
            1_200,
        ),
        sent(
            "run-house",
            "house-model",
            "fast",
            [1_000, 0, 0, 0, 100],
            1_200,
        ),
    ];
    let dir = traced("price-operator", records);
    let row = |model: &str| {
        serde_json::json!({
            "model": model,
            "input_per_mtok_microusd": 800_000,
            "output_per_mtok_microusd": 4_000_000,
            "cache_read_per_mtok_microusd": 80_000,
            "cache_write_per_mtok_microusd": 1_000_000,
            "cache_write_1h_per_mtok_microusd": 1_600_000,
        })
    };
    let book: PathBuf = dir.join("book.json");
    let models = serde_json::json!({"models": [row("claude-haiku-4-5"), row("house-model")]});
    std::fs::write(&book, models.to_string()).unwrap();
    let cost = cost_file(&dir, Some(&book));
    let prices = price_file(&dir, true, Some(&book));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(assert_join(&cost, &prices), 4);
    assert_dataset_rules(&prices);
    let of = |id: &str| -> Vec<(String, String, String)> {
        prices
            .iter()
            .filter(|p| col(p, "SkuPriceId") == id && col(p, "ServiceProviderName") == "Seller")
            .map(|p| {
                (
                    col(p, "UnitPriceType").to_string(),
                    col(p, "ContractId").to_string(),
                    col(p, "UnitPrice").to_string(),
                )
            })
            .collect()
    };
    let row = |t: &str, c: &str, u: &str| (t.to_string(), c.to_string(), u.to_string());
    assert_eq!(
        of("claude-haiku-4-5/input/standard"),
        [
            row("List", "", "1"),
            row("Contracted", "tokenfuse-price-book-file", "0.8")
        ]
    );
    assert_eq!(
        of("house-model/input/fast"),
        [
            row("List", "", "1.6"),
            row("Contracted", "tokenfuse-price-book-file", "1.6")
        ]
    );
}

#[test]
fn the_price_file_needs_no_trace_and_names_the_configured_seller() {
    let dir = traced("price-seller", Vec::new());
    let out = dir.join("prices.csv");
    let done = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .args([
            "focus-export",
            "--spec",
            "1.5",
            "--dataset",
            "sku-price",
            "--out",
        ])
        .arg(&out)
        .env_remove("TOKENFUSE_PRICE_BOOK")
        .env("TOKENFUSE_UPSTREAM", "https://openrouter.ai/api/v1")
        .env_remove("TOKENFUSE_UPSTREAM_PROVIDER")
        .output()
        .unwrap();
    assert!(done.status.success(), "{done:?}");
    let rows = rows_in(&std::fs::read_to_string(&out).unwrap());
    let _ = std::fs::remove_dir_all(&dir);
    assert!(rows.len() > 1_000);
    assert!(rows
        .iter()
        .all(|p| col(p, "ServiceProviderName") == "OpenRouter"));
}

#[test]
fn a_flag_the_price_file_cannot_use_is_refused() {
    let dir = traced(
        "price-flags",
        vec![sent(
            "run",
            "claude-haiku-4-5",
            "standard",
            [1, 0, 0, 0, 1],
            1,
        )],
    );
    let out = dir.join("prices.csv");
    let traces = dir.join("traces");
    let refused = |args: &[&str], word: &str| {
        let mut full = vec!["--out", out.to_str().unwrap()];
        full.extend_from_slice(args);
        let done = export(&full, None);
        let said = String::from_utf8_lossy(&done.stderr).to_string();
        assert!(!done.status.success(), "{args:?} was taken: {said}");
        assert!(said.contains(word), "{args:?}: {said}");
        assert!(!out.exists(), "{args:?} wrote a file");
    };
    refused(&["--dataset", "sku-price"], "--dataset needs --spec 1.5");
    refused(
        &["--spec", "1.5", "--dataset", "prices"],
        "unknown --dataset",
    );
    refused(
        &[
            "--spec",
            "1.5",
            "--dataset",
            "sku-price",
            "--billing-account-id",
            "a",
        ],
        "--billing-account-id is not used",
    );
    refused(
        &[
            "--spec",
            "1.5",
            "--dataset",
            "sku-price",
            "--columns",
            "SkuId",
        ],
        "--columns is not used",
    );
    refused(
        &[
            "--spec",
            "1.5",
            "--dataset",
            "sku-price",
            "--from",
            "2026-12-01T00:00:00Z",
        ],
        "need --traces",
    );
    // The default word is the cost file, as before.
    let done = export(
        &[
            "--spec",
            "1.5",
            "--dataset",
            "cost-and-usage",
            "--billing-account-id",
            "a",
            "--traces",
            traces.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ],
        None,
    );
    assert!(done.status.success(), "{done:?}");
    assert!(std::fs::read_to_string(&out)
        .unwrap()
        .contains("BilledCost"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The trace `scripts/focus-validator.sh` exports and hands to the official
/// validator (invariant 183): every kind of row there is. Written where
/// `TOKENFUSE_FOCUS_FIXTURE` names, else to a scratch directory.
#[test]
fn writes_the_trace_the_validator_reads() {
    let dir = traced("validator-fixture", calls_across_a_price_change());
    if let Some(wanted) = std::env::var_os("TOKENFUSE_FOCUS_FIXTURE") {
        let traces = PathBuf::from(wanted).join("traces");
        std::fs::create_dir_all(&traces).unwrap();
        let mut copied = 0;
        for entry in std::fs::read_dir(dir.join("traces")).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), traces.join(entry.file_name())).unwrap();
            copied += 1;
        }
        assert!(copied > 0, "the sink wrote no segment");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
