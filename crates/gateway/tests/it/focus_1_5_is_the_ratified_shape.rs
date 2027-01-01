//! Invariant 178: `tokenfuse focus-export --spec 1.5` writes what the ratified
//! FOCUS 1.5 text requires, and the default export does not move.
//!
//! Every test writes a Parquet trace with the gateway's own sink and reads back
//! the CSV the real `tokenfuse` binary made of it, so nothing here knows how
//! the export is built. The rules are those of the specification repository's
//! `v1.5` tag (commit 381876a), written out in `docs/focus-export.md`.

use crate::focus_carries_cache_and_reasoning::{col, export, fields, micro, scratch, sku, Row};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Output};
use tokenfuse_gateway::sink::{CallRecord, EventSink, ParquetSink};

/// 2026-12-24T12:00:00.250Z.
pub(crate) const TS: i64 = 1_798_113_600_250;
/// 2027-01-20T12:00:00Z, after every dated step of `google/gemini-4-neon`.
pub(crate) const LATER: i64 = 1_800_446_400_000;

/// A call sent and settled on known counts, `[input, read, write, 1h, output]`.
pub(crate) fn sent(run: &str, model: &str, mode: &str, counts: [u64; 5], cost: i64) -> CallRecord {
    CallRecord {
        input_tokens: counts[0],
        cache_read_tokens: Some(counts[1]),
        cache_write_tokens: Some(counts[2]),
        cache_write_1h_tokens: Some(counts[3]),
        output_tokens: counts[4],
        cost_microusd: cost,
        price_mode: (!mode.is_empty()).then(|| mode.to_string()),
        price_basis: Some("known".into()),
        tool_calls: Some(2),
        ..unsent(run, model, "allow")
    }
}

/// A row with nothing on it but who, when and what became of the call.
pub(crate) fn unsent(run: &str, model: &str, decision: &str) -> CallRecord {
    CallRecord {
        ts_millis: TS,
        run_id: run.into(),
        model: model.into(),
        decision: decision.into(),
        input_tokens: 0,
        output_tokens: 0,
        cost_microusd: 0,
        step: 3,
        agent_id: "agent://acme/finops".into(),
        saved_microusd: 0,
        parent_run_id: String::new(),
        on_behalf_of: String::new(),
        outcome: String::new(),
        key_id: "key-1".into(),
        unit: "treasury".into(),
        tool_calls: None,
        tools_offered: None,
        tools_would_prune: None,
        pruned_schema_tokens_est: None,
        identity_reason: None,
        pii_findings: None,
        price_basis: None,
        cache_read_tokens: None,
        cache_write_tokens: None,
        cache_write_1h_tokens: None,
        reasoning_tokens: None,
        reasoning_basis: None,
        provider_name: Some("Seller".into()),
        invoice_issuer_name: None,
        tool_result_tokens_est: None,
        tool_result_new_tokens_est: None,
        tool_result_count: None,
        price_mode: None,
    }
}

pub(crate) fn traced(tag: &str, records: Vec<CallRecord>) -> PathBuf {
    let dir = scratch(tag);
    let sink = ParquetSink::new(dir.join("traces").to_str().unwrap(), 1_000).unwrap();
    for r in records {
        sink.record(r);
    }
    sink.flush();
    dir
}

/// The 1.5 export of `records`.
fn ratified(tag: &str, records: Vec<CallRecord>) -> (Vec<String>, Vec<Row>) {
    let dir = traced(tag, records);
    let got = export(&dir.join("traces"), &dir.join("focus.csv"), Some("1.5"));
    let _ = std::fs::remove_dir_all(&dir);
    got
}

/// The binary with these flags after `--traces` and `--out`.
fn run_with(dir: &std::path::Path, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .args(["focus-export", "--traces"])
        .arg(dir.join("traces"))
        .arg("--out")
        .arg(dir.join("focus.csv"))
        .args(flags)
        .env_remove("TOKENFUSE_PRICE_BOOK")
        .env_remove("TOKENFUSE_BILLING_ACCOUNT_ID")
        .env_remove("TOKENFUSE_BILLING_ACCOUNT_NAME")
        .output()
        .expect("the export runs")
}

/// The rows of a file, by column name.
pub(crate) fn rows_in(csv: &str) -> Vec<Row> {
    let mut lines = csv.lines();
    let header = fields(lines.next().expect("a header"));
    lines
        .map(|l| header.iter().cloned().zip(fields(l)).collect())
        .collect()
}

/// One call of every kind the trace holds.
pub(crate) fn every_kind_of_row() -> Vec<CallRecord> {
    let haiku = "claude-haiku-4-5";
    let mut never_sent: Vec<CallRecord> = [
        "cache_hit",
        "wardryx_deny",
        "wardryx_hold",
        "budget_exceeded",
        "killed",
        "identity_mismatch",
    ]
    .iter()
    .map(|d| unsent(&format!("run-{d}"), haiku, d))
    .collect();
    // A blocked row carries the reservation that was never charged.
    never_sent[3].cost_microusd = 5_000;
    let mut out = vec![
        sent(
            "run-std",
            haiku,
            "standard",
            [10, 300, 1_000, 600, 20],
            1_840,
        ),
        sent(
            "run-fast",
            "claude-opus-5-6",
            "fast",
            [100, 0, 0, 0, 10],
            1_200,
        ),
        sent(
            "run-geo",
            "claude-opus-5-6",
            "fast+resident",
            [100, 0, 0, 0, 10],
            1_320,
        ),
        sent(
            "run-mini",
            "gpt-4o-mini",
            "fast",
            [1_000, 0, 0, 0, 100],
            351,
        ),
        sent(
            "run-long",
            "claude-haiku-5-5",
            "standard",
            [100_001, 0, 0, 0, 10],
            50_026,
        ),
        CallRecord {
            price_basis: Some("fallback".into()),
            ..sent(
                "run-odd",
                "a-model-nobody-lists",
                "standard",
                [100, 0, 0, 0, 10],
                2_250,
            )
        },
        sent("run-nomode", haiku, "", [10, 0, 0, 0, 20], 110),
        CallRecord {
            ts_millis: LATER,
            ..sent(
                "run-dated",
                "google/gemini-4-neon",
                "standard",
                [1_000, 0, 1_000, 0, 0],
                7_425,
            )
        },
        // Settled on the estimate: a cost, and no count.
        CallRecord {
            cost_microusd: 700,
            ..unsent("run-estimated", haiku, "allow")
        },
        CallRecord {
            cost_microusd: 300,
            ..unsent("run-guard", haiku, "guardrail")
        },
    ];
    out.append(&mut never_sent);
    out
}

fn of<'a>(rows: &'a [Row], run: &str) -> Vec<&'a Row> {
    rows.iter().filter(|r| col(r, "x_run_id") == run).collect()
}

/// A plain decimal as an integer of 10^-18.
fn atto(value: &str) -> i128 {
    let (whole, frac) = value.split_once('.').unwrap_or((value, ""));
    assert!(frac.len() <= 18, "{value}");
    format!("{whole}{frac:0<18}")
        .parse()
        .unwrap_or_else(|e| panic!("'{value}' is not a plain decimal: {e}"))
}

/// The names, their case and their order. The list is the text's: every
/// mandatory column, every conditional one whose condition holds for this
/// gateway, and the recommended ones it can fill.
#[test]
fn the_columns_are_the_ratified_ones_in_the_order_the_text_asks() {
    let (header, _) = ratified("columns", every_kind_of_row());
    let ours = header.iter().position(|h| h.starts_with("x_")).unwrap();
    let (focus, custom) = header.split_at(ours);
    for part in [focus, custom] {
        assert!(part.is_sorted(), "alphabetical: {part:?}");
    }
    assert!(custom.iter().all(|c| c.starts_with("x_")), "{custom:?}");
    for name in [
        "BilledCost",
        "BillingAccountId",
        "BillingAccountName",
        "BillingCurrency",
        "BillingPeriodEnd",
        "BillingPeriodStart",
        "ChargeCategory",
        "ChargeClass",
        "ChargeDescription",
        "ChargeFrequency",
        "ChargePeriodEnd",
        "ChargePeriodStart",
        "ConsumedQuantity",
        "ConsumedUnit",
        "ContractedCost",
        "ContractedUnitPrice",
        "CredentialId",
        "EffectiveCost",
        "HostProviderName",
        "InvoiceIssuerName",
        "ListCost",
        "ListUnitPrice",
        "PricingCategory",
        "PricingQuantity",
        "PricingUnit",
        "PrincipalId",
        "RequesterDetails",
        "ResourceId",
        "ResourceName",
        "ResourceType",
        "ServiceCategory",
        "ServiceName",
        "ServiceProviderName",
        "ServiceSubcategory",
        "SkuId",
        "SkuMeter",
        "SkuPriceDetails",
        "SkuPriceId",
    ] {
        assert!(focus.iter().any(|h| h == name), "no {name}");
    }
    // A run is not an account a provider bills under.
    for gone in [
        "ProviderName",
        "PublisherName",
        "SubAccountId",
        "SubAccountName",
    ] {
        assert!(!focus.iter().any(|h| h == gone), "{gone} is written");
    }
}

/// The text's rules that hold on each row by itself, over every kind of row.
#[test]
fn every_row_keeps_the_rules_the_text_sets() {
    let (_, rows) = ratified("rules", every_kind_of_row());
    let mut details_of: BTreeMap<String, String> = BTreeMap::new();
    for r in &rows {
        let at = |n: &str| col(r, n);
        for name in [
            "BilledCost",
            "BillingAccountId",
            "BillingCurrency",
            "BillingPeriodEnd",
            "BillingPeriodStart",
            "ChargeDescription",
            "ChargePeriodEnd",
            "ChargePeriodStart",
            "ContractedCost",
            "EffectiveCost",
            "HostProviderName",
            "InvoiceIssuerName",
            "ListCost",
            "ServiceName",
            "ServiceProviderName",
        ] {
            assert_ne!(at(name), "", "{name} may not be empty: {r:?}");
        }
        // Not the party that invoices: nothing here is a billed figure.
        assert_eq!(atto(at("BilledCost")), 0, "{r:?}");
        assert_eq!(at("ChargeCategory"), "Usage");
        assert_eq!(at("ChargeClass"), "", "no row corrects a closed period");
        assert_eq!(at("ChargeFrequency"), "Usage-Based");
        assert_eq!(at("ServiceCategory"), "AI and Machine Learning");
        assert_eq!(at("ServiceSubcategory"), "Generative AI");
        // Inclusive start, exclusive end: an instant is not a period.
        assert!(at("ChargePeriodStart") < at("ChargePeriodEnd"), "{r:?}");
        assert!(at("BillingPeriodStart") <= at("ChargePeriodStart"));
        assert!(at("ChargePeriodEnd") <= at("BillingPeriodEnd"));

        let sku_columns = [
            "SkuId",
            "SkuMeter",
            "SkuPriceDetails",
            "ListUnitPrice",
            "ContractedUnitPrice",
            "PricingCategory",
            "PricingQuantity",
            "PricingUnit",
            "ConsumedQuantity",
            "ConsumedUnit",
        ];
        let run = at("x_run_id");
        if at("SkuPriceId").is_empty() {
            // A charge the trace gives no quantity for: unknown, never zero.
            assert!(["run-estimated", "run-guard"].contains(&run), "{r:?}");
            for name in sku_columns {
                assert_eq!(at(name), "", "{name} without a SkuPriceId: {r:?}");
            }
            for name in ["ListCost", "ContractedCost"] {
                assert_eq!(atto(at(name)), atto(at("EffectiveCost")), "{name}: {r:?}");
            }
            continue;
        }
        for name in sku_columns {
            assert_ne!(at(name), "", "{name} beside a SkuPriceId: {r:?}");
        }
        assert_eq!(at("ConsumedUnit"), "Tokens");
        assert_eq!(at("PricingUnit"), "1000000 Tokens");
        assert_eq!(at("PricingCategory"), "Standard");
        assert_eq!(
            atto(at("PricingQuantity")) * 1_000_000,
            atto(at("ConsumedQuantity"))
        );
        for (cost, unit) in [
            ("ListCost", "ListUnitPrice"),
            ("ContractedCost", "ContractedUnitPrice"),
        ] {
            let exact = atto(at(unit)) / 1_000_000 * (atto(at("PricingQuantity")) / 1_000_000);
            assert_eq!(atto(at(cost)) * 1_000_000, exact, "{cost}: {r:?}");
        }
        let details = at("SkuPriceDetails").to_string();
        let first = details_of
            .entry(at("SkuPriceId").to_string())
            .or_insert_with(|| details.clone());
        assert_eq!(*first, details, "one SkuPriceId, one set of details");
        assert!(at("SkuPriceId").starts_with(at("SkuId")), "one parent SKU");
    }
}

/// The file says on every row where its figure comes from, a row at zero too.
#[test]
fn every_row_says_its_figure_is_the_gateways() {
    let (_, rows) = ratified("source", every_kind_of_row());
    for r in &rows {
        assert_eq!(col(r, "x_cost_source"), "gateway-ledger", "{r:?}");
    }
}

/// The resource and the requester, whose columns lean on each other.
#[test]
fn a_resource_has_a_type_and_the_requester_its_two_entries() {
    let mut nobody = sent("run-nobody", "gpt-4o", "standard", [10, 0, 0, 0, 0], 25);
    nobody.agent_id = String::new();
    nobody.key_id = String::new();
    let mut keyless = sent("run-keyless", "gpt-4o", "standard", [10, 0, 0, 0, 0], 25);
    keyless.key_id = String::new();
    let mut records = every_kind_of_row();
    records.extend([nobody, keyless]);
    let (_, rows) = ratified("requester", records);
    for r in &rows {
        assert_eq!(
            col(r, "ResourceId").is_empty(),
            col(r, "ResourceType").is_empty(),
            "{r:?}"
        );
        assert_eq!(col(r, "ResourceName"), "", "no display name is known");
    }
    let details = |run: &str| -> serde_json::Value {
        serde_json::from_str(col(of(&rows, run)[0], "RequesterDetails")).expect("JSON")
    };
    let principal = serde_json::json!({
        "key": "Principal", "value": {"Type": "Agent", "x_Unit": "treasury"}
    });
    let credential = serde_json::json!({"key": "Credential", "value": {"Type": "API Key"}});
    assert_eq!(
        details("run-std"),
        serde_json::json!([principal, credential])
    );
    assert_eq!(details("run-keyless"), serde_json::json!([principal]));
    // The agent a refused call claimed did not make it.
    assert_eq!(
        details("run-identity_mismatch"),
        serde_json::json!([credential])
    );
    let refused = of(&rows, "run-identity_mismatch")[0];
    assert_eq!(col(refused, "PrincipalId"), "");
    assert_eq!(col(refused, "ResourceId"), "key:key-1");
    assert_eq!(col(refused, "ResourceType"), "Client Key");
    assert_eq!(col(of(&rows, "run-std")[0], "ResourceType"), "AI Agent");
    assert_eq!(col(of(&rows, "run-nobody")[0], "RequesterDetails"), "");
}

/// One call by hand on Haiku 4.5 (1 / 5, read 0.10, writes 1.25 for five
/// minutes and 2 for an hour): five kinds, five rows, each its own SKU.
#[test]
fn a_one_hour_write_is_its_own_row_and_every_figure_is_the_list() {
    let (_, rows) = ratified("figures", every_kind_of_row());
    let got: Vec<[&str; 6]> = of(&rows, "run-std")
        .into_iter()
        .map(|r| {
            [
                col(r, "SkuPriceId"),
                col(r, "ConsumedQuantity"),
                col(r, "EffectiveCost"),
                col(r, "PricingQuantity"),
                col(r, "ListUnitPrice"),
                col(r, "ListCost"),
            ]
        })
        .collect();
    assert_eq!(
        got,
        [
            [
                "claude-haiku-4-5/input/standard",
                "10",
                "0.000010",
                "0.00001",
                "1",
                "0.00001"
            ],
            [
                "claude-haiku-4-5/cache-read/standard",
                "300",
                "0.000030",
                "0.0003",
                "0.1",
                "0.00003"
            ],
            [
                "claude-haiku-4-5/cache-write-5m/standard",
                "400",
                "0.000500",
                "0.0004",
                "1.25",
                "0.0005"
            ],
            [
                "claude-haiku-4-5/cache-write-1h/standard",
                "600",
                "0.001200",
                "0.0006",
                "2",
                "0.0012"
            ],
            [
                "claude-haiku-4-5/output/standard",
                "20",
                "0.000100",
                "0.00002",
                "5",
                "0.0001"
            ],
        ]
    );
    let a = of(&rows, "run-std");
    let ttl = |r: &Row| {
        sku(r)
            .get("x_CacheTtl")
            .map(|v| v.as_str().unwrap().to_string())
    };
    assert_eq!(ttl(a[0]), None);
    assert_eq!(ttl(a[2]).as_deref(), Some("5m"));
    assert_eq!(ttl(a[3]).as_deref(), Some("1h"));
    assert_eq!(col(a[2], "SkuMeter"), col(a[3], "SkuMeter"));
    for (i, r) in a.iter().enumerate() {
        assert_eq!(col(r, "x_call_part"), (i + 1).to_string());
        assert_eq!(col(r, "x_call_parts"), "5");
        assert_eq!(col(r, "x_step"), "3");
        let on_output = i == 4;
        assert_eq!(col(r, "x_tool_calls"), if on_output { "2" } else { "" });
    }
    assert_eq!(col(a[0], "ChargePeriodStart"), "2026-12-24T12:00:00Z");
    assert_eq!(col(a[0], "ChargePeriodEnd"), "2026-12-24T12:00:01Z");
    assert_eq!(col(a[0], "BillingPeriodStart"), "2026-12-01T00:00:00Z");
    assert_eq!(col(a[0], "BillingPeriodEnd"), "2027-01-01T00:00:00Z");
}

/// Opus 5.6 is 4 / 20 and twice that fast, 1.1 times more in one geography;
/// gpt-4o-mini's fast tier is listed at 0.25 / 1.00; Haiku 5.5 above 100,000
/// tokens is 0.50 / 2.50; an id nobody lists is at the fallback.
#[test]
fn a_unit_price_carries_the_mode_the_tier_and_the_date() {
    let (_, rows) = ratified("prices", every_kind_of_row());
    for (run, want) in [
        (
            "run-fast",
            [
                ("claude-opus-5-6/input/fast", "8"),
                ("claude-opus-5-6/output/fast", "40"),
            ],
        ),
        (
            "run-geo",
            [
                ("claude-opus-5-6/input/fast+resident", "8.8"),
                ("claude-opus-5-6/output/fast+resident", "44"),
            ],
        ),
        (
            "run-mini",
            [
                ("gpt-4o-mini/input/fast", "0.25"),
                ("gpt-4o-mini/output/fast", "1"),
            ],
        ),
        (
            "run-long",
            [
                ("claude-haiku-5-5/input/long/standard", "0.5"),
                ("claude-haiku-5-5/output/long/standard", "2.5"),
            ],
        ),
        (
            "run-odd",
            [
                ("a-model-nobody-lists/input/fallback/standard", "15"),
                ("a-model-nobody-lists/output/fallback/standard", "75"),
            ],
        ),
        (
            "run-dated",
            [
                ("google/gemini-4-neon/input/standard", "3.3"),
                ("google/gemini-4-neon/cache-write-5m/standard", "4.125"),
            ],
        ),
    ] {
        let got: Vec<(&str, &str)> = of(&rows, run)
            .into_iter()
            .map(|r| {
                assert_eq!(col(r, "ContractedUnitPrice"), col(r, "ListUnitPrice"));
                (col(r, "SkuPriceId"), col(r, "ListUnitPrice"))
            })
            .collect();
        assert_eq!(got, want, "{run}");
    }
    // Neon's writes went from 3.30 to 4.125 on 2027-01-12, so the shares of a
    // call after it are 3300 and 4125 and no longer two equal halves.
    let shares: Vec<i64> = of(&rows, "run-dated")
        .iter()
        .map(|r| micro(col(r, "EffectiveCost")))
        .collect();
    assert_eq!(shares, [3_300, 4_125]);
    // What is left of a share after whole microdollars goes to the heaviest.
    let shares: Vec<i64> = of(&rows, "run-mini")
        .iter()
        .map(|r| micro(col(r, "EffectiveCost")))
        .collect();
    assert_eq!(shares, [251, 100]);
}

/// A price id says what a call was charged at, and a book that changes later does
/// not change it: gpt-4o is listed today at 2.50 / 10.00, and a call made before it
/// was listed is still one at the fallback's 15 / 75, its shares too. The other way
/// round, a call from before a dated step keeps the list price of its own day.
#[test]
fn a_later_price_book_does_not_rewrite_an_old_row() {
    let early = CallRecord {
        price_basis: Some("fallback".into()),
        ..sent("run-early", "gpt-4o", "fast", [1_000, 0, 0, 0, 100], 22_500)
    };
    let neon = "google/gemini-4-neon";
    let counts = [1_000, 0, 1_000, 0, 0];
    let (_, rows) = ratified(
        "rewritten",
        vec![
            early,
            sent(
                "run-now",
                "gpt-4o",
                "standard",
                [1_000, 0, 0, 0, 100],
                3_500,
            ),
            sent("run-before", neon, "standard", counts, 6_600),
            CallRecord {
                ts_millis: LATER,
                ..sent("run-after", neon, "standard", counts, 7_425)
            },
            // Never sent, so charged at nothing: its row names no basis.
            unsent("run-stopped", "a-model-nobody-lists", "killed"),
        ],
    );
    let got = |run: &str| -> Vec<(&str, &str)> {
        of(&rows, run)
            .into_iter()
            .map(|r| (col(r, "SkuPriceId"), col(r, "EffectiveCost")))
            .collect()
    };
    assert_eq!(
        got("run-early"),
        [
            ("gpt-4o/input/fallback/fast", "0.015000"),
            ("gpt-4o/output/fallback/fast", "0.007500")
        ]
    );
    assert_eq!(
        got("run-now"),
        [
            ("gpt-4o/input/standard", "0.002500"),
            ("gpt-4o/output/standard", "0.001000")
        ]
    );
    // The fast tier of gpt-4o is 1.7 times the row the call was priced from.
    let unit = |run: &str| -> Vec<&str> {
        of(&rows, run)
            .into_iter()
            .map(|r| col(r, "ListUnitPrice"))
            .collect()
    };
    assert_eq!(unit("run-early"), ["25.5", "127.5"]);
    assert_eq!(sku(of(&rows, "run-early")[0])["x_RateBasis"], "Fallback");
    assert_eq!(unit("run-before"), ["3.3", "3.3"]);
    assert_eq!(unit("run-after"), ["3.3", "4.125"]);
    assert_eq!(
        got("run-stopped"),
        [("a-model-nobody-lists/input/mode-unrecorded", "0.000000")]
    );
}

/// The rows of a call are the cost and the tokens this test put in the trace: 400
/// seeded calls over models, modes and counts, and a cost of nothing and one below
/// it beside them. Compared with what was recorded, not with another export.
#[test]
fn the_rows_of_a_call_add_up_to_its_cost_in_every_mode() {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    let models = [
        "claude-haiku-4-5",
        "claude-opus-5-6",
        "gpt-5.5",
        "google/gemini-4-neon",
        "a-model-nobody-lists",
    ];
    let modes = [
        "",
        "standard",
        "fast",
        "ultrafast",
        "standard+resident",
        "fast+resident",
    ];
    let mut records = every_kind_of_row();
    for i in 0..400 {
        let write = next(5_000);
        let mut r = sent(
            &format!("seeded-{i}"),
            models[next(5) as usize],
            modes[next(6) as usize],
            [
                next(200_000),
                next(3) * next(9_000),
                write,
                next(write + 1),
                next(9_000),
            ],
            // Any cost at all, so nothing here can lean on the price book.
            1 + next(3_000_000) as i64,
        );
        r.reasoning_tokens = Some(next(r.output_tokens + 1));
        r.reasoning_basis = Some("reported".into());
        r.tool_result_tokens_est = Some(1 + next(1_000_000));
        r.ts_millis = TS + i;
        records.push(r);
    }
    let haiku = "claude-haiku-4-5";
    let counts = [1_000, 300, 1_000, 600, 200];
    records.push(sent("run-free", haiku, "standard", counts, 0));
    records.push(sent("run-credit", haiku, "standard", counts, -1_234_567));
    records.push(sent("run-one-less", "gpt-4o", "", [7, 0, 0, 0, 3], -1));
    // A refused call holds a reservation that was never charged.
    let refused = ["budget_exceeded", "killed", "identity_mismatch"];
    let recorded: Vec<(String, i64, u64)> = records
        .iter()
        .map(|r| {
            (
                r.run_id.clone(),
                if refused.contains(&r.decision.as_str()) {
                    0
                } else {
                    r.cost_microusd
                },
                r.input_tokens
                    + r.output_tokens
                    + r.cache_read_tokens.unwrap_or(0)
                    + r.cache_write_tokens.unwrap_or(0),
            )
        })
        .collect();
    let (_, rows) = ratified("sums", records);
    let mut calls: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for r in &rows {
        calls.entry(col(r, "x_run_id")).or_default().push(r);
    }
    assert_eq!(calls.len(), recorded.len());
    for (run, cost, billed_tokens) in &recorded {
        let parts = &calls[run.as_str()];
        let sum: i64 = parts.iter().map(|r| micro(col(r, "EffectiveCost"))).sum();
        assert_eq!(sum, *cost, "{run}");
        // And the tokens are the call's: every billed one, and no estimate.
        let tokens: u64 = parts
            .iter()
            .map(|r| col(r, "ConsumedQuantity").parse::<u64>().unwrap_or(0))
            .sum();
        assert_eq!(tokens, *billed_tokens, "{run}");
    }
}

/// Unknown is empty and never zero, and a zero is only where it is known: a
/// call that was never sent consumed nothing.
#[test]
fn unknown_is_empty_and_a_call_never_sent_consumed_a_known_zero() {
    let (_, rows) = ratified("unknown", every_kind_of_row());
    for run in ["run-estimated", "run-guard"] {
        let r = of(&rows, run);
        assert_eq!(r.len(), 1, "{run}");
        assert_eq!(col(r[0], "ConsumedQuantity"), "", "{run}");
        assert_eq!(col(r[0], "PricingQuantity"), "", "{run}");
    }
    assert_eq!(
        col(of(&rows, "run-estimated")[0], "EffectiveCost"),
        "0.000700"
    );
    assert_eq!(
        col(of(&rows, "run-estimated")[0], "x_cost_basis"),
        "estimated"
    );
    assert_eq!(col(of(&rows, "run-guard")[0], "EffectiveCost"), "0.000300");
    assert_eq!(col(of(&rows, "run-guard")[0], "x_cost_only"), "true");
    for run in [
        "run-cache_hit",
        "run-wardryx_deny",
        "run-wardryx_hold",
        "run-budget_exceeded",
        "run-killed",
        "run-identity_mismatch",
    ] {
        let r = of(&rows, run);
        assert_eq!(r.len(), 1, "{run}");
        for name in [
            "ConsumedQuantity",
            "PricingQuantity",
            "ListCost",
            "ContractedCost",
        ] {
            assert_eq!(col(r[0], name), "0", "{run} {name}");
        }
        assert_eq!(col(r[0], "EffectiveCost"), "0.000000", "{run}");
    }
    // A row that names no price mode does not say it was standard, anywhere.
    for r in of(&rows, "run-nomode") {
        assert_eq!(col(r, "x_price_mode"), "");
        assert!(col(r, "SkuPriceId").ends_with("/mode-unrecorded"), "{r:?}");
        assert!(sku(r).get("x_PriceMode").is_none(), "{r:?}");
        for (name, value) in r {
            assert!(
                name == "PricingCategory" || !value.to_lowercase().contains("standard"),
                "{name} says standard: {value}"
            );
        }
    }
    assert_eq!(sku(of(&rows, "run-fast")[0])["x_PriceMode"], "fast");
}

/// The estimate of tool-result tokens is on the first row of its call and in no
/// quantity.
#[test]
fn a_tool_result_estimate_reaches_no_quantity() {
    let mut call = sent(
        "run-est",
        "claude-haiku-4-5",
        "standard",
        [10, 300, 0, 0, 20],
        140,
    );
    call.tool_result_tokens_est = Some(777);
    call.tool_result_new_tokens_est = Some(555);
    call.tool_result_count = Some(4);
    let (_, rows) = ratified("estimate", vec![call]);
    assert_eq!(rows.len(), 3);
    for (i, r) in rows.iter().enumerate() {
        for (name, value) in [
            ("x_tool_result_tokens_est", "777"),
            ("x_tool_result_new_tokens_est", "555"),
            ("x_tool_result_count", "4"),
        ] {
            assert_eq!(
                col(r, name),
                if i == 0 { value } else { "" },
                "row {i} {name}"
            );
        }
    }
    let quantities: Vec<&str> = rows.iter().map(|r| col(r, "ConsumedQuantity")).collect();
    assert_eq!(quantities, ["10", "300", "20"]);
}

/// An operator's own rate is the contracted price; the list stays the vendor's.
#[test]
fn an_operators_row_is_the_contracted_price_and_not_the_list() {
    let dir = traced(
        "contracted",
        vec![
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
                "standard",
                [1_000, 0, 0, 0, 100],
                1_200,
            ),
        ],
    );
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
    let book = dir.join("book.json");
    let models = serde_json::json!({"models": [row("claude-haiku-4-5"), row("house-model")]});
    std::fs::write(&book, models.to_string()).unwrap();
    let out = dir.join("focus.csv");
    let done = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .args([
            "focus-export",
            "--spec",
            "1.5",
            "--billing-account-id",
            "acct-1",
        ])
        .arg("--traces")
        .arg(dir.join("traces"))
        .arg("--out")
        .arg(&out)
        .env("TOKENFUSE_PRICE_BOOK", &book)
        .output()
        .unwrap();
    assert!(done.status.success(), "{done:?}");
    let csv = std::fs::read_to_string(&out).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let mut lines = csv.lines();
    let header = fields(lines.next().unwrap());
    let rows: Vec<Row> = lines
        .map(|l| header.iter().cloned().zip(fields(l)).collect())
        .collect();
    let prices = |run: &str| -> Vec<(String, String)> {
        of(&rows, run)
            .iter()
            .map(|r| {
                (
                    r.get("ListCost").cloned().unwrap_or_default(),
                    r.get("ContractedCost").cloned().unwrap_or_default(),
                )
            })
            .collect()
    };
    let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
    assert_eq!(
        prices("run-deal"),
        [pair("0.001", "0.0008"), pair("0.0005", "0.0004")]
    );
    assert_eq!(
        prices("run-house"),
        [pair("0.0008", "0.0008"), pair("0.0004", "0.0004")]
    );
}

/// The billed account is asked for, not guessed: without it nothing is written.
#[test]
fn the_billing_account_is_asked_for_and_filed_under_its_issuer() {
    let mut aws = sent(
        "run-aws",
        "amazon.nova-micro-v1:0",
        "standard",
        [10, 0, 0, 0, 0],
        1,
    );
    aws.provider_name = Some("AWS".into());
    let dir = traced(
        "account",
        vec![
            aws,
            sent("run-other", "gpt-4o", "standard", [10, 0, 0, 0, 0], 25),
        ],
    );
    let out = dir.join("focus.csv");
    for (flags, says) in [
        (&["--spec", "1.5"][..], "--billing-account-id"),
        (
            &["--spec", "1.5", "--billing-account-id"],
            "--billing-account-id",
        ),
        // One bare id for two issuers would file one bill under the other.
        (
            &["--spec", "1.5", "--billing-account-id", "1"],
            "AWS, Seller",
        ),
        (
            &["--spec", "1.5", "--billing-account-id", "AWS=1"],
            "'Seller'",
        ),
        // The default shape has no such column, and says so.
        (&["--billing-account-id", "1"], "--spec 1.5"),
        (&["--columns", "BilledCost"], "--spec 1.5"),
    ] {
        let done = run_with(&dir, flags);
        let error = String::from_utf8_lossy(&done.stderr).to_string();
        assert!(!done.status.success(), "{flags:?} is accepted");
        assert!(error.contains(says), "{flags:?}: {error}");
        assert!(!out.exists(), "{flags:?} wrote a file");
    }
    let done = run_with(
        &dir,
        &[
            "--spec",
            "1.5",
            "--billing-account-id",
            "AWS=1",
            "--billing-account-id",
            "Seller=org-2",
            "--billing-account-name",
            "AWS=Production",
        ],
    );
    assert!(done.status.success(), "{done:?}");
    let csv = std::fs::read_to_string(&out).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let mut lines = csv.lines();
    let header = fields(lines.next().unwrap());
    for l in lines {
        let r: Row = header.iter().cloned().zip(fields(l)).collect();
        let want = match col(&r, "InvoiceIssuerName") {
            "AWS" => ("1", "Production"),
            _ => ("org-2", ""),
        };
        let got = (
            r.get("BillingAccountId").map_or("", String::as_str),
            r.get("BillingAccountName").map_or("", String::as_str),
        );
        assert_eq!(got, want);
    }
}

/// The account from the environment, for a job that runs the same export every
/// night: the flag wins, and a blank value is one that is not set.
#[test]
fn the_account_comes_from_the_environment_when_no_flag_names_it() {
    let dir = traced(
        "account-env",
        vec![sent("run-1", "gpt-4o", "standard", [10, 0, 0, 0, 0], 25)],
    );
    let out = dir.join("focus.csv");
    let with = |id: &str, name: &str, flags: &[&str]| -> Option<(String, String)> {
        let _ = std::fs::remove_file(&out);
        let done = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
            .args(["focus-export", "--spec", "1.5", "--traces"])
            .arg(dir.join("traces"))
            .arg("--out")
            .arg(&out)
            .args(flags)
            .env_remove("TOKENFUSE_PRICE_BOOK")
            .env("TOKENFUSE_BILLING_ACCOUNT_ID", id)
            .env("TOKENFUSE_BILLING_ACCOUNT_NAME", name)
            .output()
            .unwrap();
        done.status.success().then(|| {
            let rows = rows_in(&std::fs::read_to_string(&out).unwrap());
            let at = |n: &str| col(&rows[0], n).to_string();
            (at("BillingAccountId"), at("BillingAccountName"))
        })
    };
    let is = |id: &str, name: &str| Some((id.to_string(), name.to_string()));
    assert_eq!(with("acct-env", "Nightly", &[]), is("acct-env", "Nightly"));
    assert_eq!(
        with("Seller=acct-env", " ", &[]),
        is("acct-env", ""),
        "the flag's own form"
    );
    assert_eq!(
        with("acct-env", "", &["--billing-account-id", "acct-flag"]),
        is("acct-flag", "")
    );
    assert_eq!(with(" ", "", &[]), None, "blank is not set");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two adjacent windows hold every call exactly once, the one that settled on the
/// bound too, whether the bound is a whole second or not. The default export still
/// takes the call on its `--to`.
#[test]
fn two_adjacent_windows_hold_every_call_once() {
    // 2026-12-24T12:00:00Z, and a call every millisecond around it: more than a
    // batch of the reader on each side.
    let noon = TS - 250;
    let calls: Vec<CallRecord> = (0..20_000)
        .map(|i| CallRecord {
            ts_millis: noon - 9_000 + i,
            ..sent(
                &format!("call-{i:05}"),
                "gpt-4o",
                "standard",
                [1, 0, 0, 0, 0],
                3,
            )
        })
        .collect();
    let all: Vec<String> = calls.iter().map(|r| r.run_id.clone()).collect();
    let dir = traced("windows", calls);
    let out = dir.join("focus.csv");
    let runs = |flags: &[&str]| -> Vec<String> {
        let done = run_with(&dir, flags);
        assert!(done.status.success(), "{flags:?}: {done:?}");
        rows_in(&std::fs::read_to_string(&out).unwrap())
            .iter()
            .map(|r| col(r, "x_run_id").to_string())
            .collect()
    };
    let account = ["--spec", "1.5", "--billing-account-id", "a"];
    for (bound, before) in [
        ("2026-12-24T12:00:00Z", 9_000),
        ("2026-12-24T12:00:00.250Z", 9_250),
        ("2026-12-24T12:00:00.2505Z", 9_251),
    ] {
        let mut both = runs(&[&account[..], &["--to", bound]].concat());
        assert_eq!(both.len(), before, "the calls before {bound}");
        both.extend(runs(&[&account[..], &["--from", bound]].concat()));
        assert!(both == all, "{bound}: {} of {}", both.len(), all.len());
    }
    let whole = runs(&["--to", "2026-12-24T12:00:00Z"]);
    assert_eq!(whole.last().map(String::as_str), Some("call-09000"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a person has to know about the file is said beside it: the cells that were
/// marked, an account that was not used, a price row that is missing. On standard
/// output there is the file and nothing else.
#[test]
fn the_export_says_what_the_file_does_not() {
    let mut marked = sent("=1", "gpt-4o", "standard", [10, 0, 0, 0, 5], 75);
    marked.unit = "+2".into();
    let gone = sent("run-gone", "a-house-model", "standard", [10, 0, 0, 0, 0], 9);
    let dir = traced("said", vec![marked, gone]);
    let flags = [
        "--spec",
        "1.5",
        "--billing-account-id",
        "Seller=1",
        "--billing-account-id",
        "Sellar=2",
    ];
    let done = run_with(&dir, &flags);
    assert!(done.status.success(), "{done:?}");
    let said = String::from_utf8_lossy(&done.stderr).to_string();
    for part in [
        "4 text cell(s)",
        "x_run_id 2, x_unit 2",
        "docs/focus-export.md",
        "'Sellar' is not used",
        "1 call(s) were priced from a price-book row this book does not have",
    ] {
        assert!(said.contains(part), "no {part:?} in {said}");
    }
    let written = std::fs::read_to_string(dir.join("focus.csv")).unwrap();
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n != "traces" && n != "focus.csv")
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");

    // A column that is not written has no cell to speak of.
    let some = run_with(&dir, &[&flags[..], &["--columns", "SkuId,x_unit"]].concat());
    let said = String::from_utf8_lossy(&some.stderr).to_string();
    assert!(said.contains("2 text cell(s)"), "{said}");

    let piped = Command::new(env!("CARGO_BIN_EXE_tokenfuse"))
        .args(["focus-export", "--out", "/dev/stdout", "--traces"])
        .arg(dir.join("traces"))
        .args(flags)
        .env_remove("TOKENFUSE_PRICE_BOOK")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(piped.status.success(), "{piped:?}");
    assert_eq!(String::from_utf8_lossy(&piped.stdout), written);
}

/// The text's dataset configuration: a file of the columns that were asked for,
/// their order kept, and a name that is no column refused.
#[test]
fn a_column_selection_writes_those_columns_and_refuses_a_wrong_name() {
    let dir = traced(
        "columns-flag",
        vec![sent("run-1", "gpt-4o", "standard", [10, 0, 0, 0, 0], 25)],
    );
    let out = dir.join("focus.csv");
    let account = ["--spec", "1.5", "--billing-account-id", "a", "--columns"];
    for wrong in ["BilledCosts", "", "BilledCost,,SkuId"] {
        let done = run_with(&dir, &[&account[..], &[wrong]].concat());
        assert!(!done.status.success(), "'{wrong}' is accepted");
        assert!(String::from_utf8_lossy(&done.stderr).contains("--columns"));
        assert!(!out.exists());
    }
    let done = run_with(
        &dir,
        &[&account[..], &["x_run_id,SkuId, EffectiveCost"]].concat(),
    );
    assert!(done.status.success(), "{done:?}");
    let csv = std::fs::read_to_string(&out).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        csv,
        "EffectiveCost,SkuId,x_run_id\n0.000025,gpt-4o/input,run-1\n"
    );
}

/// Whatever a caller puts in a header or a model name, no text cell of the file
/// opens as a formula, at its start or after a separator a spreadsheet may split
/// it at, and the reader gets the value back by dropping one apostrophe there.
#[test]
fn no_cell_a_caller_writes_opens_as_a_formula() {
    let hostile = [
        "=HYPERLINK(\"http://x\",\"y\")",
        "+1+1",
        "-1+1",
        "@SUM(A1)",
        "\t=1+1",
        "\r=1+1",
        " =1+1",
        "'=1+1",
        "a;=1+1;b",
        "a|=1+1",
        "a;\"=1+1&\"",
        "a;'=1+1",
    ];
    let separators = [';', '|', '\t', '\r', '\n'];
    let read_back = |cell: &str| -> String {
        let mut starts = true;
        cell.chars()
            .filter(|c| {
                let kept = !(starts && *c == '\'');
                starts = separators.contains(c);
                kept
            })
            .collect()
    };
    let mut records = Vec::new();
    for h in hostile {
        let mut call = sent(h, h, "standard", [10, 0, 0, 0, 5], 525);
        call.agent_id = h.into();
        call.parent_run_id = h.into();
        call.outcome = h.into();
        call.unit = h.into();
        call.key_id = h.into();
        call.provider_name = Some("=Seller".into());
        records.push(call);
    }
    let (header, rows) = ratified("formula", records);
    let sent_ones = std::collections::BTreeSet::from(hostile.map(String::from));
    assert_eq!(rows.len(), hostile.len() * 2);
    for r in &rows {
        for name in &header {
            for part in col(r, name).split(separators) {
                let seen = part.trim_start_matches([' ', '"']);
                assert!(!seen.starts_with(['=', '+', '-', '@']), "{name}: {part:?}");
            }
        }
    }
    for name in [
        "x_run_id",
        "x_parent_run_id",
        "x_outcome",
        "x_unit",
        "x_model",
        "PrincipalId",
        "CredentialId",
        "ResourceId",
    ] {
        let back: std::collections::BTreeSet<String> =
            rows.iter().map(|r| read_back(col(r, name))).collect();
        assert_eq!(back, sent_ones, "{name}");
    }
    let models: std::collections::BTreeSet<String> = rows
        .iter()
        .map(|r| {
            let details: serde_json::Value =
                serde_json::from_str(col(r, "SkuPriceDetails")).expect("JSON");
            details["ModelId"].as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(models, sent_ones, "in JSON as it is");
}

/// The default export, byte for byte: this text was written from the 42 columns
/// before `--spec 1.5` was brought to the ratified shape, and CostCrew reads it.
#[test]
fn the_default_export_is_byte_for_byte_what_it_was() {
    let full = CallRecord {
        parent_run_id: "run-0".into(),
        outcome: "case_resolved".into(),
        identity_reason: Some("agent_id_not_allowed".into()),
        pii_findings: Some("pii_card=1,pii_email=2".into()),
        reasoning_tokens: Some(7),
        reasoning_basis: Some("reported".into()),
        invoice_issuer_name: Some("Seller, Inc.".into()),
        tool_result_tokens_est: Some(777),
        tool_result_new_tokens_est: Some(555),
        tool_result_count: Some(4),
        ..sent(
            "run-1",
            "claude-haiku-4-5",
            "fast+resident",
            [10, 300, 1_000, 600, 20],
            1_840,
        )
    };
    let mut records = vec![
        full,
        CallRecord {
            cost_microusd: 5_000,
            ..unsent("run-2", "gpt-4o", "budget_exceeded")
        },
        unsent("run-3", "gpt-4o", "identity_mismatch"),
        CallRecord {
            cost_microusd: 300,
            provider_name: None,
            ..unsent("run-4", "amazon.nova-micro-v1:0", "guardrail_estimated")
        },
        CallRecord {
            cost_microusd: 700,
            ..unsent("run-5", "gpt-4o", "allow")
        },
    ];
    for (i, r) in records.iter_mut().enumerate() {
        r.ts_millis += i as i64;
    }
    let dir = traced("golden", records);
    let done = run_with(&dir, &[]);
    assert!(done.status.success(), "{done:?}");
    let csv = std::fs::read_to_string(dir.join("focus.csv")).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(csv, include_str!("../fixtures/focus-default-export.csv"));
}
