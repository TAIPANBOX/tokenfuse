//! What one run cost, by component: the pure half of `tokenfuse run-cost`
//! (invariant 182).
//!
//! The caller hands over the trace rows of one run, each already split into
//! [`Part`]s by the gateway's own split (the one `focus-export --spec 1.5`
//! writes), and [`RunCost`] adds them up, for the run and for each step. There
//! is no second split here, and a row whose parts do not add up to its cost is
//! an error, never a figure.
//!
//! Every sum is a checked integer in microdollars. What tool results cost is an
//! estimate and stands beside the components, in fields named `_est`: it is a
//! share of the input components, so adding it would count money twice.

use std::collections::{BTreeMap, BTreeSet};

use serde::ser::{SerializeMap, SerializeStruct, Serializer};
use serde::Serialize;

use crate::outcomes::{is_blocked_decision, is_cost_only_decision};

/// The id of the JSON shape [`RunCost`] serialises to.
pub const SCHEMA: &str = "taipanbox.dev/tokenfuse-run-cost/v1";
/// Moves with [`SCHEMA`]. A key may be added under one version; none is renamed,
/// removed or given another meaning.
pub const SCHEMA_VERSION: u32 = 1;

/// What a part of a run's cost was paid for. Together the components are the
/// whole cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    /// Input the provider read fresh.
    Input,
    CacheRead,
    /// A prompt-cache write that lives five minutes, and one that lives an hour.
    CacheWrite5m,
    CacheWrite1h,
    /// The input of a row written before the trace carried cache counts: any
    /// part of it may have been cached.
    InputCacheUnknown,
    Output,
    /// A call that settled on its estimate: it has a cost and no token counts.
    Unmetered,
    /// A guardrail's charge, which is not a call.
    Guardrail,
}

impl Component {
    /// Every component, in the order they are written.
    pub const ALL: [Component; 8] = [
        Component::Input,
        Component::CacheRead,
        Component::CacheWrite5m,
        Component::CacheWrite1h,
        Component::InputCacheUnknown,
        Component::Output,
        Component::Unmetered,
        Component::Guardrail,
    ];

    /// The component's key in the JSON.
    pub fn name(self) -> &'static str {
        match self {
            Component::Input => "input",
            Component::CacheRead => "cache_read",
            Component::CacheWrite5m => "cache_write_5m",
            Component::CacheWrite1h => "cache_write_1h",
            Component::InputCacheUnknown => "input_cache_unknown",
            Component::Output => "output",
            Component::Unmetered => "unmetered",
            Component::Guardrail => "guardrail",
        }
    }

    /// Whether the component is input tokens, which is where tool results are.
    fn is_input(self) -> bool {
        matches!(
            self,
            Component::Input
                | Component::CacheRead
                | Component::CacheWrite5m
                | Component::CacheWrite1h
                | Component::InputCacheUnknown
        )
    }

    /// Whether the trace holds a token count for it.
    fn is_counted(self) -> bool {
        self.is_input() || self == Component::Output
    }
}

/// One component of one row: its token count, where there is one, and its share
/// of the row's cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Part {
    pub component: Component,
    pub tokens: u64,
    pub cost_microusd: i64,
}

/// The gateway's estimate of the tool results in one call's input
/// (invariant 176).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolResults {
    pub tokens_est: u64,
    /// Of them, those the call was the first to send.
    pub new_tokens_est: u64,
    pub count: u64,
}

/// One trace row of the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub step: u32,
    /// The decision the trace holds: `allow`, `cache_hit`, a Breaker reason, ...
    pub decision: String,
    pub model: String,
    pub cost_microusd: i64,
    /// The split of `cost_microusd`. Not read on a blocked row, whose cost is
    /// the estimate that was never charged.
    pub parts: Vec<Part>,
    /// Charged at the rate for models the price book does not list.
    pub fallback_priced: bool,
    /// Charged from a price-book row that the book in use here does not have,
    /// so its split was weighed at the fallback's rates.
    pub price_row_missing: bool,
    /// `None` where the trace has no estimate, which is not zero.
    pub tool_results: Option<ToolResults>,
}

/// Why a run has no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RunCostError {
    #[error("a row of step {step} costs {cost} microdollars and its parts add up to {parts}")]
    Unbalanced { step: u32, cost: i64, parts: i64 },
    #[error("a sum at step {step} does not fit the counter")]
    Overflow { step: u32 },
}

/// An amount, written as `cost_microusd` and, for a reader, `cost_usd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Cost(pub i64);

impl Serialize for Cost {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_struct("Cost", 2)?;
        out.serialize_field("cost_microusd", &self.0)?;
        out.serialize_field("cost_usd", &usd(self.0))?;
        out.end()
    }
}

/// An estimated amount, written under names no reader of `cost_microusd` adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EstimatedCost(pub Option<i64>);

impl Serialize for EstimatedCost {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_struct("EstimatedCost", 2)?;
        out.serialize_field("cost_microusd_est", &self.0)?;
        out.serialize_field("cost_usd_est", &self.0.map(usd))?;
        out.end()
    }
}

/// Microdollars as dollars with six decimals, by integer arithmetic.
pub fn usd(microusd: i64) -> String {
    let sign = if microusd < 0 { "-" } else { "" };
    let m = microusd.unsigned_abs();
    format!("{sign}{}.{:06}", m / 1_000_000, m % 1_000_000)
}

/// One component's cost and tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct ComponentCost {
    #[serde(flatten)]
    pub cost: Cost,
    /// `None` for a component the trace holds no count for.
    pub tokens: Option<u64>,
}

/// Every component of a cost, each present, zero or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Components([ComponentCost; Component::ALL.len()]);

impl Default for Components {
    fn default() -> Self {
        Components(Component::ALL.map(|c| ComponentCost {
            cost: Cost(0),
            tokens: c.is_counted().then_some(0),
        }))
    }
}

impl Components {
    pub fn get(&self, component: Component) -> ComponentCost {
        self.0[component as usize]
    }
}

impl Serialize for Components {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut out = s.serialize_map(Some(self.0.len()))?;
        for c in Component::ALL {
            out.serialize_entry(c.name(), &self.get(c))?;
        }
        out.end()
    }
}

/// The estimate of what tool results were in the input, and how much of the run
/// it covers. `None` means no call was measured; 0 means measured and none.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ToolResultsEstimate {
    /// The calls' input cost times the share of their input that was tool
    /// results, rounded down for each call. Already inside the input components.
    #[serde(flatten)]
    pub cost: EstimatedCost,
    pub tokens_est: Option<u64>,
    /// Sent for the first time.
    pub new_tokens_est: Option<u64>,
    /// Sent before and sent again.
    pub resent_tokens_est: Option<u64>,
    pub results: Option<u64>,
    /// The coverage: calls the provider was sent, those of them that carry an
    /// estimate, and those whose estimate could be priced (a call with no token
    /// counts has no input cost to take a share of).
    pub sent_calls: u64,
    pub measured_calls: u64,
    pub priced_calls: u64,
}

/// The figures of a run, or of one of its steps.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct Figures {
    /// What was charged: every row but the blocked ones.
    #[serde(flatten)]
    pub cost: Cost,
    /// Every row that is a call, as `tokenfuse outcomes` counts them.
    pub calls: u64,
    pub sent_calls: u64,
    pub cache_hits: u64,
    /// Refused by the Breaker. They cost nothing.
    pub blocked_calls: u64,
    /// Neither of the three: a policy plane's refusal or hold.
    pub other_calls: u64,
    pub guardrail_charges: u64,
    pub fallback_priced_calls: u64,
    pub price_row_missing_calls: u64,
    /// The models of the calls that were sent.
    pub models: BTreeSet<String>,
    pub components: Components,
    pub tool_results_estimate: ToolResultsEstimate,
}

/// What one run cost. Rows are added in any order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunCost {
    run_id: String,
    rows: u64,
    total: Figures,
    steps: BTreeMap<u32, Figures>,
}

impl RunCost {
    pub fn new(run_id: &str) -> RunCost {
        RunCost {
            run_id: run_id.to_string(),
            rows: 0,
            total: Figures::default(),
            steps: BTreeMap::new(),
        }
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Whether no row was added: the trace does not know the run.
    pub fn is_empty(&self) -> bool {
        self.rows == 0
    }

    pub fn total(&self) -> &Figures {
        &self.total
    }

    /// The steps the trace has rows for, in order.
    pub fn steps(&self) -> impl Iterator<Item = (u32, &Figures)> {
        self.steps.iter().map(|(n, f)| (*n, f))
    }

    /// Add one row of the run. After an error the figures are not to be used.
    pub fn add(&mut self, row: &Row) -> Result<(), RunCostError> {
        let step = row.step;
        let overflow = RunCostError::Overflow { step };
        if !is_blocked_decision(&row.decision) {
            let parts = row
                .parts
                .iter()
                .try_fold(0i64, |sum, p| sum.checked_add(p.cost_microusd))
                .ok_or(overflow)?;
            if parts != row.cost_microusd {
                return Err(RunCostError::Unbalanced {
                    step,
                    cost: row.cost_microusd,
                    parts,
                });
            }
        }
        self.rows += 1;
        let of_step = self.steps.entry(step).or_default();
        for figures in [of_step, &mut self.total] {
            figures.add(row).ok_or(overflow)?;
        }
        Ok(())
    }
}

impl Serialize for RunCost {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Written<'a> {
            schema: &'static str,
            schema_version: u32,
            run_id: &'a str,
            #[serde(flatten)]
            total: &'a Figures,
            steps: Vec<WrittenStep<'a>>,
        }
        #[derive(Serialize)]
        struct WrittenStep<'a> {
            step: u32,
            #[serde(flatten)]
            figures: &'a Figures,
        }
        Written {
            schema: SCHEMA,
            schema_version: SCHEMA_VERSION,
            run_id: &self.run_id,
            total: &self.total,
            steps: self
                .steps()
                .map(|(step, figures)| WrittenStep { step, figures })
                .collect(),
        }
        .serialize(s)
    }
}

impl Figures {
    /// `None` when a sum does not fit.
    fn add(&mut self, row: &Row) -> Option<()> {
        if is_blocked_decision(&row.decision) {
            self.calls += 1;
            self.blocked_calls += 1;
            return Some(());
        }
        self.cost.0 = self.cost.0.checked_add(row.cost_microusd)?;
        for part in &row.parts {
            let sum = &mut self.components.0[part.component as usize];
            sum.cost.0 = sum.cost.0.checked_add(part.cost_microusd)?;
            if let Some(tokens) = &mut sum.tokens {
                *tokens = tokens.checked_add(part.tokens)?;
            }
        }
        if is_cost_only_decision(&row.decision) {
            self.guardrail_charges += 1;
            return Some(());
        }
        self.calls += 1;
        match row.decision.as_str() {
            "allow" => {
                self.sent_calls += 1;
                self.fallback_priced_calls += u64::from(row.fallback_priced);
                self.price_row_missing_calls += u64::from(row.price_row_missing);
                if !self.models.contains(&row.model) {
                    self.models.insert(row.model.clone());
                }
                self.tool_results_estimate.add(row)?;
            }
            "cache_hit" => self.cache_hits += 1,
            _ => self.other_calls += 1,
        }
        Some(())
    }
}

impl ToolResultsEstimate {
    /// Add a call that was sent.
    fn add(&mut self, row: &Row) -> Option<()> {
        self.sent_calls += 1;
        let Some(t) = row.tool_results else {
            return Some(());
        };
        self.measured_calls += 1;
        let resent = t.tokens_est.saturating_sub(t.new_tokens_est);
        for (sum, n) in [
            (&mut self.tokens_est, t.tokens_est),
            (&mut self.new_tokens_est, t.new_tokens_est),
            (&mut self.resent_tokens_est, resent),
            (&mut self.results, t.count),
        ] {
            *sum = Some(sum.unwrap_or(0).checked_add(n)?);
        }
        if let Some(cost) = share_of_input(&row.parts, t.tokens_est) {
            self.priced_calls += 1;
            self.cost.0 = Some(self.cost.0.unwrap_or(0).checked_add(cost)?);
        }
        Some(())
    }
}

/// The part of a call's input cost that `tokens` of its input stand for, never
/// more than the whole input. `None` when the call has no input count.
fn share_of_input(parts: &[Part], tokens: u64) -> Option<i64> {
    let input = parts.iter().filter(|p| p.component.is_input());
    let (count, cost) = input.fold((0i128, 0i128), |(n, c), p| {
        (n + i128::from(p.tokens), c + i128::from(p.cost_microusd))
    });
    if count == 0 {
        return None;
    }
    let share = cost * i128::from(tokens).min(count) / count;
    i64::try_from(share).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(component: Component, tokens: u64, cost_microusd: i64) -> Part {
        Part {
            component,
            tokens,
            cost_microusd,
        }
    }

    fn row(step: u32, decision: &str, parts: Vec<Part>) -> Row {
        Row {
            step,
            decision: decision.into(),
            model: "claude-haiku-4-5".into(),
            cost_microusd: parts.iter().map(|p| p.cost_microusd).sum(),
            parts,
            fallback_priced: false,
            price_row_missing: false,
            tool_results: None,
        }
    }

    fn measured(mut row: Row, tokens_est: u64, new_tokens_est: u64, count: u64) -> Row {
        row.tool_results = Some(ToolResults {
            tokens_est,
            new_tokens_est,
            count,
        });
        row
    }

    fn cost_of(rows: &[Row]) -> RunCost {
        let mut run = RunCost::new("r");
        for r in rows {
            run.add(r).unwrap();
        }
        run
    }

    fn sum(f: &Figures) -> i64 {
        Component::ALL
            .iter()
            .map(|c| f.components.get(*c).cost.0)
            .sum()
    }

    /// Three steps: a cache write, a read of it, a guardrail beside the second
    /// call, and a third that was blocked.
    fn three_steps() -> Vec<Row> {
        vec![
            row(
                1,
                "allow",
                vec![
                    part(Component::Input, 100, 100),
                    part(Component::CacheWrite5m, 400, 500),
                    part(Component::CacheWrite1h, 600, 1_201),
                    part(Component::Output, 20, 100),
                ],
            ),
            measured(
                row(
                    2,
                    "allow",
                    vec![
                        part(Component::Input, 200, 200),
                        part(Component::CacheRead, 800, 81),
                        part(Component::Output, 30, 150),
                    ],
                ),
                500,
                300,
                2,
            ),
            row(2, "guardrail", vec![part(Component::Guardrail, 0, 750)]),
            Row {
                cost_microusd: 9_000_000,
                ..row(3, "budget_exceeded", vec![])
            },
        ]
    }

    #[test]
    fn the_components_of_a_run_sum_to_its_cost() {
        let run = cost_of(&three_steps());
        let total = run.total();
        assert_eq!(total.cost.0, 1_901 + 431 + 750, "the blocked row costs 0");
        assert_eq!(sum(total), total.cost.0);
        let step_costs: Vec<(u32, i64)> = run.steps().map(|(n, f)| (n, f.cost.0)).collect();
        assert_eq!(step_costs, [(1, 1_901), (2, 1_181), (3, 0)]);
        assert!(run.steps().all(|(_, f)| sum(f) == f.cost.0));
        assert_eq!(total.components.get(Component::Guardrail).cost.0, 750);
        assert_eq!(
            (total.calls, total.sent_calls, total.blocked_calls),
            (3, 2, 1)
        );
        assert_eq!(total.guardrail_charges, 1);
        // Half of step 2's 1,000 input tokens, of its 281 microdollars, rounded
        // down; and in none of the sums above.
        let est = &total.tool_results_estimate;
        assert_eq!(est.cost.0, Some(140));
        assert_eq!(
            (est.tokens_est, est.new_tokens_est, est.resent_tokens_est),
            (Some(500), Some(300), Some(200))
        );
        assert_eq!((est.sent_calls, est.measured_calls), (2, 1));
    }

    #[test]
    fn a_run_with_no_estimate_covers_none_of_its_calls_and_states_no_figure() {
        let call = |step| row(step, "allow", vec![part(Component::Input, 10, 10)]);
        let run = cost_of(&[call(1), call(2), call(3)]);
        let est = &run.total().tool_results_estimate;
        assert_eq!((est.measured_calls, est.sent_calls), (0, 3));
        let written = serde_json::to_value(est).unwrap();
        for key in [
            "cost_microusd_est",
            "cost_usd_est",
            "tokens_est",
            "new_tokens_est",
            "resent_tokens_est",
            "results",
        ] {
            assert!(written[key].is_null(), "{key}: {written}");
        }
    }

    #[test]
    fn a_measured_zero_is_a_zero() {
        let run = cost_of(&[measured(
            row(1, "allow", vec![part(Component::Input, 10, 10)]),
            0,
            0,
            0,
        )]);
        let est = &run.total().tool_results_estimate;
        assert_eq!((est.cost.0, est.tokens_est), (Some(0), Some(0)));
        assert_eq!((est.measured_calls, est.priced_calls), (1, 1));
    }

    #[test]
    fn an_estimate_is_never_more_than_the_whole_input() {
        let parts = vec![
            part(Component::Input, 100, 77),
            part(Component::Output, 100, 900),
        ];
        let run = cost_of(&[measured(row(1, "allow", parts), 5_000, 5_000, 1)]);
        let est = &run.total().tool_results_estimate;
        assert_eq!(est.cost.0, Some(77));
        assert_eq!(est.tokens_est, Some(5_000), "the count is as recorded");
    }

    #[test]
    fn an_estimate_on_a_call_with_no_token_counts_is_measured_and_not_priced() {
        let run = cost_of(&[measured(
            row(1, "allow", vec![part(Component::Unmetered, 0, 640)]),
            50,
            50,
            1,
        )]);
        let est = &run.total().tool_results_estimate;
        assert_eq!(est.cost.0, None);
        assert_eq!((est.measured_calls, est.priced_calls), (1, 0));
        let unmetered = run.total().components.get(Component::Unmetered);
        assert_eq!((unmetered.cost.0, unmetered.tokens), (640, None));
    }

    #[test]
    fn a_row_whose_parts_do_not_add_up_to_its_cost_is_refused() {
        let mut off = row(4, "allow", vec![part(Component::Input, 10, 10)]);
        off.cost_microusd = 11;
        assert_eq!(
            RunCost::new("r").add(&off),
            Err(RunCostError::Unbalanced {
                step: 4,
                cost: 11,
                parts: 10
            })
        );
    }

    #[test]
    fn a_sum_that_does_not_fit_is_refused_and_never_wrapped() {
        let most = |tokens, cost| row(1, "allow", vec![part(Component::Input, tokens, cost)]);
        for second in [most(0, i64::MAX), most(u64::MAX, 0)] {
            let mut run = cost_of(&[most(1, 1)]);
            assert_eq!(run.add(&second), Err(RunCostError::Overflow { step: 1 }));
        }
        let mut wide = most(0, i64::MAX);
        wide.parts.push(part(Component::Output, 0, 1));
        let refused = RunCost::new("r").add(&wide);
        assert_eq!(refused, Err(RunCostError::Overflow { step: 1 }));
    }

    #[test]
    fn the_order_of_the_rows_does_not_matter() {
        let mut rows = three_steps();
        let forward = cost_of(&rows);
        rows.reverse();
        assert_eq!(cost_of(&rows), forward);
        assert_eq!(forward.steps().count(), 3);
    }

    #[test]
    fn a_call_is_counted_by_how_it_ended() {
        let mut fallback = row(1, "allow", vec![]);
        fallback.fallback_priced = true;
        fallback.price_row_missing = true;
        let run = cost_of(&[
            fallback,
            row(1, "allow", vec![]),
            row(2, "cache_hit", vec![]),
            row(3, "wardryx_deny", vec![]),
            row(4, "loop_detected", vec![]),
        ]);
        let t = run.total();
        assert_eq!(
            (t.calls, t.sent_calls, t.cache_hits),
            (5, 2, 1),
            "two calls may share a step"
        );
        assert_eq!((t.other_calls, t.blocked_calls), (1, 1));
        assert_eq!((t.fallback_priced_calls, t.price_row_missing_calls), (1, 1));
    }

    #[test]
    fn dollars_are_exact_at_any_size() {
        for (m, want) in [
            (0, "0.000000"),
            (1, "0.000001"),
            (-1_500_000, "-1.500000"),
            // A float of 53 bits writes ...775.808000 here.
            (i64::MAX, "9223372036854.775807"),
            (i64::MIN, "-9223372036854.775808"),
        ] {
            assert_eq!(usd(m), want);
        }
    }

    #[test]
    fn each_component_stands_under_its_own_name() {
        for (i, c) in Component::ALL.iter().enumerate() {
            assert_eq!(*c as usize, i, "{}", c.name());
            let run = cost_of(&[row(1, "allow", vec![part(*c, 3, 7)])]);
            let written = serde_json::to_value(&run).unwrap();
            assert_eq!(written["components"][c.name()]["cost_microusd"], 7);
            assert_eq!(
                written["steps"][0]["components"][c.name()]["cost_usd"],
                "0.000007"
            );
        }
    }
}
