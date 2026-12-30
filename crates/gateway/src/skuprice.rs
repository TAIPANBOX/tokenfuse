//! `tokenfuse focus-export --spec 1.5 --dataset sku-price` writes FOCUS 1.5's
//! SKU Price dataset (a preview in that version) from the price book the cost
//! file is priced with (invariant 180).
//!
//! Every price comes out of [`crate::focusexport::offer`], the function behind
//! the rows of the cost file, so a `SkuPriceId` and its price are built in one
//! place. What this module decides is which ids to list and over which periods.
//!
//! **What is listed.** Every model of the book, in every price mode and in the
//! mode a row does not name, for every token kind, at every prompt length that
//! has its own price, over every period between the dated steps. A call priced
//! at the fallback rate, a model the book does not list and a seller other than
//! the configured one are only known from the trace, so `--traces` adds the ids
//! its calls name.

use crate::focusexport::{self, ExportPrices, TokenKind, Window};
use crate::pricemode::MODE_NAMES;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use tokenfuse_core::timefmt::ts_millis_to_rfc3339;
use tokenfuse_core::{AfterRetirement, Lifecycle, PriceBook, Retirement, Schedule};

/// The `--dataset sku-price` header: the columns the ratified SKU Price dataset
/// makes mandatory, in alphabetical order. The conditional ones (commitment
/// discounts, regions, purchases, quantity tiers) do not hold for this gateway.
const HEADER: [&str; 17] = [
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

/// `ContractId` of a `Contracted` row: the operator's own price-book file, which
/// is what makes the price one of an agreement. FOCUS wants an id there.
pub(crate) const OPERATOR_CONTRACT_ID: &str = "tokenfuse-price-book-file";

/// The header, for the constants contract (`crate::constants`).
pub(crate) fn columns() -> &'static [&'static str] {
    &HEADER
}

/// What a price is listed for: a seller, a model as the rows name it, whether
/// the fallback rate priced it, and the price mode (`""`: the row names none).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Subject {
    pub seller: String,
    pub model: String,
    pub fallback: bool,
    pub mode: String,
}

/// The two prices of an id over one period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rates {
    list: i128,
    contracted: i128,
}

/// One `(seller, SkuPriceId)`: its SKU and its price by period.
struct Entry {
    sku_id: String,
    description: String,
    operator: bool,
    /// Start of the period (`i64::MIN` for none) to its end (`i64::MAX` for
    /// none) and prices.
    periods: BTreeMap<i64, (i64, Rates)>,
}

type Listing = BTreeMap<(String, String), Entry>;

/// The seller the gateway's own configuration names, as `serve` reads it.
fn configured_seller() -> Result<Option<String>, String> {
    let var = |name: &str| std::env::var(name).ok();
    crate::billingparty::from_config(
        var(crate::billingparty::OVERRIDE_VAR).as_deref(),
        var("TOKENFUSE_UPSTREAM").as_deref(),
    )
}

/// Every model of both books, in every mode: what can be listed with no trace.
fn book_subjects(prices: &ExportPrices, seller: Option<&str>) -> BTreeSet<Subject> {
    let mut out = BTreeSet::new();
    let models: BTreeSet<&str> = prices
        .built_in
        .entries()
        .into_iter()
        .chain(prices.charged.entries())
        .map(|(model, _)| model)
        .collect();
    for model in models {
        let seller = seller.map_or_else(
            || crate::billingparty::publisher_from_model(model).to_string(),
            str::to_string,
        );
        for mode in MODE_NAMES.into_iter().chain([""]) {
            out.insert(Subject {
                seller: seller.clone(),
                model: model.to_string(),
                fallback: false,
                mode: mode.to_string(),
            });
        }
    }
    out
}

/// The dates at which a price of `model` can move, and the prompt lengths at
/// which it has another price, over the chain of models that serve it.
fn steps_of(book: &PriceBook, model: &str, at: &mut BTreeSet<i64>, lengths: &mut BTreeSet<u64>) {
    let mut current = model.to_string();
    for _ in 0..=tokenfuse_core::pricing::MAX_SERVED_BY_DEPTH {
        let mut days = Vec::new();
        if let Some(tier) = book.long_context(&current) {
            lengths.insert(tier.above_prompt_tokens.saturating_add(1));
        }
        if let Some(Schedule::Steps(steps)) = book.schedule(&current) {
            for step in steps {
                days.push(step.from);
                if let Some(tier) = step.long {
                    lengths.insert(tier.above_prompt_tokens.saturating_add(1));
                }
            }
        }
        let served = match book.lifecycle(&current) {
            Some(Lifecycle::Retires(Retirement { on, then, .. })) => {
                days.extend(*on);
                match then {
                    AfterRetirement::ServedBy(target) => Some(target.clone()),
                    _ => None,
                }
            }
            _ => None,
        };
        for day in days {
            at.extend([day.earliest_millis(), day.latest_millis()]);
        }
        match served {
            Some(target) => current = target,
            None => return,
        }
    }
}

/// Every price of `subject`, added to `listing`.
fn add(subject: &Subject, prices: &ExportPrices, listing: &mut Listing) -> Result<(), String> {
    let listed_as = if subject.fallback {
        ""
    } else {
        subject.model.as_str()
    };
    let mut bounds = BTreeSet::from([crate::pricemode::ULTRAFAST_STANDARD_FROM.earliest_millis()]);
    let mut lengths = BTreeSet::from([0, u64::MAX / 4]);
    for book in [&prices.built_in, &prices.charged] {
        steps_of(book, listed_as, &mut bounds, &mut lengths);
    }
    let starts: Vec<i64> = std::iter::once(i64::MIN).chain(bounds).collect();
    let operator = prices.charged.is_operator_row(listed_as);
    for (i, start) in starts.iter().copied().enumerate() {
        let end = starts.get(i + 1).copied().unwrap_or(i64::MAX);
        // The instant the period is asked at: its first, or the one before its
        // end for the period with no start.
        let at = if start == i64::MIN { end - 1 } else { start };
        for kind in TokenKind::ALL {
            for length in &lengths {
                let offer = focusexport::offer(
                    &subject.model,
                    subject.fallback,
                    &subject.mode,
                    kind,
                    *length,
                    at,
                    prices,
                );
                let rates = Rates {
                    list: offer.list,
                    contracted: offer.contracted,
                };
                let key = (subject.seller.clone(), offer.price_id);
                let entry = listing.entry(key.clone()).or_insert_with(|| Entry {
                    sku_id: offer.sku_id,
                    description: describe(subject, kind, offer.long),
                    operator,
                    periods: BTreeMap::new(),
                });
                let held = entry.periods.entry(start).or_insert((end, rates));
                if *held != (end, rates) {
                    return Err(format!(
                        "the price book gives SkuPriceId '{}' two prices at one instant",
                        key.1
                    ));
                }
            }
        }
    }
    Ok(())
}

fn describe(subject: &Subject, kind: TokenKind, long: bool) -> String {
    let mut out = format!(
        "{} {} tokens, {}",
        if subject.model.is_empty() {
            "unknown"
        } else {
            &subject.model
        },
        kind.label(),
        if subject.mode.is_empty() {
            "price mode not recorded".to_string()
        } else {
            format!("{} price mode", subject.mode)
        }
    );
    if long {
        out.push_str(", long prompt");
    }
    if subject.fallback {
        out.push_str(", fallback rate");
    }
    out
}

/// Periods that touch and carry one price are one period.
fn merged(periods: &BTreeMap<i64, (i64, Rates)>, price: PriceOf) -> Vec<(i64, i64, i128)> {
    let mut out: Vec<(i64, i64, i128)> = Vec::new();
    for (start, (end, rates)) in periods {
        match out.last_mut() {
            Some(last) if last.1 == *start && last.2 == price(rates) => last.1 = *end,
            _ => out.push((*start, *end, price(rates))),
        }
    }
    out
}

/// One of an id's two prices, read out of [`Rates`].
type PriceOf = fn(&Rates) -> i128;

/// The rows of one entry, `List` first, then `Contracted` where the operator's
/// own price-book file prices it apart from the list.
fn rows_of(seller: &str, price_id: &str, entry: &Entry, now: &str) -> Vec<[String; 17]> {
    let contracted = entry.operator || entry.periods.values().any(|(_, r)| r.contracted != r.list);
    let mut types: Vec<(&str, &str, PriceOf)> = vec![("List", "", |r| r.list)];
    if contracted {
        types.push(("Contracted", OPERATOR_CONTRACT_ID, |r| r.contracted));
    }
    let instant = |ms: i64| {
        if ms == i64::MIN || ms == i64::MAX {
            String::new()
        } else {
            ts_millis_to_rfc3339(ms)
        }
    };
    let mut out = Vec::new();
    for (unit_price_type, contract, price) in types {
        for (start, end, unit_price) in merged(&entry.periods, price) {
            out.push([
                "Usage".to_string(),
                contract.to_string(),
                "USD".to_string(),
                "Payable".to_string(),
                "LLM inference".to_string(),
                focusexport::pricing_unit(),
                seller.to_string(),
                entry.sku_id.clone(),
                now.to_string(),
                entry.description.clone(),
                instant(end),
                instant(start),
                r#"{"IsGlobalScope":true}"#.to_string(),
                price_id.to_string(),
                now.to_string(),
                focusexport::unit_price_text(unit_price),
                unit_price_type.to_string(),
            ]);
        }
    }
    out
}

/// A cell of the file: the text rule of the cost file, so the two join, and no
/// mark on the number and the JSON.
fn cell(name: &str, value: &str) -> String {
    match name {
        "UnitPrice" | "SkuPriceEligibility" => value.to_string(),
        _ => focusexport::text_cell(value),
    }
}

/// Write the price file. `traces` and `window` add what only a trace can name.
pub(crate) async fn write(
    traces: Option<&str>,
    window: &Window,
    out_path: &str,
) -> Result<(), String> {
    let prices = ExportPrices::load()?;
    let configured = configured_seller()?;
    let mut subjects = book_subjects(&prices, configured.as_deref());
    if let Some(traces) = traces {
        subjects.extend(
            focusexport::trace_subjects(traces, window)
                .await
                .map_err(|e| format!("could not read traces at '{traces}': {e}"))?,
        );
    }
    let mut listing = Listing::new();
    for subject in &subjects {
        add(subject, &prices, &mut listing)?;
    }

    let unwritten = |e: std::io::Error| format!("could not write '{out_path}': {e}");
    let mut out = focusexport::OutFile::create(out_path).map_err(unwritten)?;
    writeln!(out.file, "{}", focusexport::csv_row(&HEADER)).map_err(unwritten)?;
    let now = ts_millis_to_rfc3339(crate::sink::now_millis());
    let mut wrote = 0u64;
    for ((seller, price_id), entry) in &listing {
        for row in rows_of(seller, price_id, entry, &now) {
            let cells: Vec<String> = HEADER
                .iter()
                .zip(row.iter())
                .map(|(name, value)| focusexport::quoted_1_5(&cell(name, value)))
                .collect();
            writeln!(out.file, "{}", cells.join(",")).map_err(unwritten)?;
            wrote += 1;
        }
    }
    let direct = out.finish().map_err(unwritten)?;
    let said = format!("tokenfuse focus-export: wrote {wrote} price row(s) to {out_path}");
    if direct {
        eprintln!("{said}");
    } else {
        println!("{said}");
    }
    Ok(())
}
