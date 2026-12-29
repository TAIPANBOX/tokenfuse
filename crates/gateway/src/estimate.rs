//! Pre-flight cost estimation (ADR-6).
//!
//! Before forwarding, we need a cost estimate to reserve against the budget. We
//! don't have the provider's tokenizer, so we approximate — cheaply and
//! *conservatively* (a built-in margin), because under-estimating is what lets a
//! runaway slip through. The real cost is reconciled on settle, so the estimate
//! only needs to be a safe upper-ish bound, not exact.

use crate::pricemode::PriceMode;
use crate::settle::ToolResultTokens;
use tokenfuse_core::{Microusd, PriceBook, Usage};

/// Conservative margin applied to the raw estimate (ADR-6: +15%).
const MARGIN: f64 = 1.15;

/// Rough characters-per-token ratio for English-ish text.
///
/// `pub(crate)` since W2a: shadow tool pruning (`wardryx::measure_shadow_prune`)
/// estimates the tokens a denied tool's schema would have cost by the same
/// ratio, and a second constant here would drift from this one the moment
/// either changed (invariant 61).
pub(crate) const CHARS_PER_TOKEN: u64 = 4;

/// Default assumed output tokens when the request does not cap `max_tokens`.
const DEFAULT_MAX_TOKENS: u64 = 1_024;

/// The most output a request can be billed: its cap, or the one assumed when it
/// names none, for every completion it asked for. One figure with two readers:
/// the estimate below, and what a call whose usage stopped short of its final
/// event is charged for its output (`settle::settle_amount`, invariant 43).
///
/// `completions` is 1 on the Anthropic wire, which has no such parameter. On
/// OpenAI it is `n`, and every one of those completions is generated and
/// billed, so the output half multiplies. A count of zero is read as one: no
/// wire asks for nothing, and treating it as free is how a run that should have
/// been refused gets served.
pub fn output_cap_tokens(max_tokens: Option<u64>, completions: u64) -> u64 {
    max_tokens
        .unwrap_or(DEFAULT_MAX_TOKENS)
        .saturating_mul(completions.max(1))
}

/// Estimate the cost of a call from the request body length, the caller's
/// output cap, and how many completions are being asked for.
pub fn estimate_cost(
    prices: &PriceBook,
    model: &str,
    body_len: usize,
    max_tokens: Option<u64>,
    completions: u64,
) -> Option<Microusd> {
    estimate_with(
        |u: &Usage| prices.cost(model, u),
        body_len,
        max_tokens,
        completions,
    )
}

/// [`estimate_cost`] for a call admitted at `at_millis` (invariant 156): the
/// book's price on that date, a retired id priced as the model that serves
/// it, raised by the mode the request asks for (invariant 171). Every
/// production estimate goes through here.
pub fn estimate_cost_at(
    prices: &PriceBook,
    model: &str,
    mode: PriceMode,
    body_len: usize,
    max_tokens: Option<u64>,
    completions: u64,
    at_millis: i64,
) -> Option<Microusd> {
    estimate_with(
        |u: &Usage| mode.over(prices).cost_at(model, u, at_millis),
        body_len,
        max_tokens,
        completions,
    )
}

fn estimate_with(
    price: impl Fn(&Usage) -> Option<Microusd>,
    body_len: usize,
    max_tokens: Option<u64>,
    completions: u64,
) -> Option<Microusd> {
    price(&estimate_usage(body_len, max_tokens, completions)).map(with_margin)
}

/// The usage an estimate prices: the body length over [`CHARS_PER_TOKEN`] as
/// input and the output cap as output. A settlement that falls back to the
/// estimate prices this again at its own instants (invariant 156).
pub fn estimate_usage(body_len: usize, max_tokens: Option<u64>, completions: u64) -> Usage {
    Usage {
        input_tokens: (body_len as u64) / CHARS_PER_TOKEN,
        output_tokens: output_cap_tokens(max_tokens, completions),
        ..Default::default()
    }
}

/// Invariant 176: what the tool results of `request` come to, each result's
/// characters over [`CHARS_PER_TOKEN`], rounded up per result, so that the
/// new ones and the resent ones add up to the total exactly. An estimate that
/// is recorded and never priced.
pub fn tool_result_tokens(request: &serde_json::Value) -> ToolResultTokens {
    let mut out = ToolResultTokens::default();
    for result in tokenfuse_core::injection::tool_result_sizes(request) {
        let tokens = result.chars.div_ceil(CHARS_PER_TOKEN);
        out.total = out.total.saturating_add(tokens);
        if result.after_last_assistant {
            out.new = out.new.saturating_add(tokens);
        }
        out.count = out.count.saturating_add(1);
    }
    out
}

/// A raw estimate with the conservative margin applied.
pub fn with_margin(raw: Microusd) -> Microusd {
    Microusd((raw.0 as f64 * MARGIN).ceil() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokenfuse_core::ModelPrice;

    fn book() -> PriceBook {
        PriceBook::new().with("m", ModelPrice::per_mtok_usd(3.0, 15.0, 0.0, 0.0))
    }

    #[test]
    fn estimate_includes_the_conservative_margin() {
        // 4000 bytes -> 1000 input tokens; max_tokens 1000 output.
        // raw = 1000/1e6*3 + 1000/1e6*15 = 0.003 + 0.015 = 0.018 USD
        // with +15% margin -> 0.0207 USD
        let est = estimate_cost(&book(), "m", 4000, Some(1000), 1).unwrap();
        assert_eq!(est, Microusd::from_usd(0.0207));
    }

    #[test]
    fn unknown_model_yields_no_estimate() {
        assert!(estimate_cost(&book(), "unknown", 4000, Some(100), 1).is_none());
    }

    /// `raw.0` can now reach `i64::MAX` (the pricing fix saturates there
    /// rather than wrapping negative), and this margin step multiplies that by
    /// 1.15 in `f64` before casting back to `i64`. Rust's float-to-int `as`
    /// saturates rather than wraps, but that is not taken on faith here: the
    /// number it actually produces is asserted, not merely "is positive".
    #[test]
    fn a_maximal_output_cap_estimates_a_large_positive_number_not_a_wrapped_negative() {
        let est = estimate_cost(&book(), "m", 0, Some(u64::MAX), 1).unwrap();
        assert!(
            est.0 > 0,
            "the estimate for the most expensive request must not be negative, got {}",
            est.0
        );
        assert_eq!(
            est.0,
            i64::MAX,
            "raw.0 saturates at i64::MAX in ModelPrice::cost, and i64::MAX as f64 * 1.15, \
             ceil()'d, cast back to i64, saturates at i64::MAX again: the margin step must not \
             be where the saturation quietly breaks"
        );
    }

    #[test]
    fn missing_max_tokens_falls_back_to_default() {
        let est = estimate_cost(&book(), "m", 0, None, 1).unwrap();
        assert!(est > Microusd::ZERO);
    }

    #[test]
    fn the_output_cap_is_the_request_cap_for_every_completion() {
        assert_eq!(output_cap_tokens(Some(1_000), 1), 1_000);
        assert_eq!(output_cap_tokens(Some(1_000), 4), 4_000);
        assert_eq!(output_cap_tokens(None, 1), DEFAULT_MAX_TOKENS);
        assert_eq!(
            output_cap_tokens(Some(1_000), 0),
            1_000,
            "zero reads as one"
        );
        assert_eq!(output_cap_tokens(Some(u64::MAX), 2), u64::MAX, "saturates");
    }

    #[test]
    fn four_completions_cost_four_times_the_output_of_one() {
        let prices = crate::pricebook::default_price_book();
        let one = estimate_cost(&prices, "gpt-4o", 400, Some(1000), 1).unwrap();
        let four = estimate_cost(&prices, "gpt-4o", 400, Some(1000), 4).unwrap();
        // Input is charged once; only the output side multiplies, so four
        // completions cost strictly more than one and strictly less than four
        // whole calls.
        assert!(four.0 > one.0, "four completions must cost more than one");
        assert!(
            four.0 < one.0 * 4,
            "the input half is billed once, not four times"
        );
    }

    #[test]
    fn a_completion_count_of_zero_is_treated_as_one_rather_than_as_free() {
        let prices = crate::pricebook::default_price_book();
        let zero = estimate_cost(&prices, "gpt-4o", 400, Some(1000), 0).unwrap();
        let one = estimate_cost(&prices, "gpt-4o", 400, Some(1000), 1).unwrap();
        assert_eq!(zero, one);
    }

    #[test]
    fn an_absurd_completion_count_saturates_instead_of_wrapping_to_something_cheap() {
        let prices = crate::pricebook::default_price_book();
        let huge = estimate_cost(&prices, "gpt-4o", 400, Some(u64::MAX), u64::MAX).unwrap();
        let one = estimate_cost(&prices, "gpt-4o", 400, Some(1000), 1).unwrap();
        assert!(
            huge.0 > one.0,
            "a wrapped multiplication would make the most expensive request the cheapest"
        );
    }

    /// `u64::MAX * u64::MAX` wraps to exactly `1` (both operands are
    /// congruent to `-1` mod 2^64), which is why the test above catches a
    /// wrapping regression only by coincidence: a wrapped product is not
    /// generally cheap (`1000 * u64::MAX` wraps to `2^64 - 1000`, still a
    /// ceiling-priced call). The shape that actually prices a call as free
    /// is a pair of powers of two whose product is exactly `2^64`, which
    /// wraps to zero. `4096 == 2^12` and `4_503_599_627_370_496 == 2^52`
    /// multiply to exactly `2^64`.
    #[test]
    fn a_pair_of_powers_of_two_that_would_wrap_to_zero_still_prices_at_the_ceiling() {
        let prices = crate::pricebook::default_price_book();
        let would_wrap_to_zero =
            estimate_cost(&prices, "gpt-4o", 400, Some(4096), 4_503_599_627_370_496).unwrap();
        let one = estimate_cost(&prices, "gpt-4o", 400, Some(1000), 1).unwrap();
        assert!(
            would_wrap_to_zero.0 > one.0,
            "a product that wraps to exactly zero must not price the call as free"
        );
    }
}
