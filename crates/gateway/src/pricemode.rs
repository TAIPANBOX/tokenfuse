//! The part of a call's price that is not in its model id (invariant 171).
//!
//! Two fields a caller may put in a request make the same id cost more, and a
//! provider says in its answer which of them it billed:
//!
//! - **Speed.** Anthropic's `speed: "fast"` is twice the row
//!   (<https://platform.claude.com/docs/en/build-with-claude/fast-mode>).
//!   OpenAI's `service_tier` `fast` (also spelled `priority`) and `ultrafast`
//!   cost a multiple of the Standard row that depends on the model
//!   (<https://developers.openai.com/api/docs/pricing>).
//! - **Residency.** Anthropic's `inference_geo: "us"` is 1.1 times the row on
//!   every token category
//!   (<https://platform.claude.com/docs/en/manage-claude/data-residency>).
//!
//! All pages read 2026-12-24. Until that day the gateway read none of these
//! fields, so a fast call was reserved and settled at half its bill.
//!
//! The reservation prices what the request asks for. The settlement prices
//! what the answer states, and what the request asked for where the answer
//! says nothing. A discounted tier (`flex`) stays at the row: the gateway
//! never lowers a price on a field the caller writes.

use crate::wire::Wire;
use serde_json::Value;
use std::ops::Deref;
use tokenfuse_core::{Day, Microusd, Phase, PriceBook, Usage};

/// The speed a call is billed at, cheapest first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Speed {
    /// The price book's row.
    #[default]
    List,
    Fast,
    Ultrafast,
}

/// Every word [`PriceMode::label`] answers, published in the constants.
pub const MODE_NAMES: [&str; 6] = [
    "standard",
    "fast",
    "ultrafast",
    "standard+resident",
    "fast+resident",
    "ultrafast+resident",
];

/// What a request asks for beyond its model id.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PriceMode {
    pub speed: Speed,
    /// Inference is pinned to one geography, at Anthropic's uplift.
    pub resident: bool,
    /// The request itself asked for that, rather than a workspace default only
    /// the answer shows.
    pub resident_asked: bool,
    /// The request names a field that only some models accept, so the router
    /// leaves its model alone: a cheaper model could refuse the call.
    pub pins_model: bool,
    /// The request carries something Claude Haiku 5.5, Sonnet 5.6 and Opus
    /// 5.6 all refuse (a sampling setting, a thinking budget, an assistant
    /// prefill, an older computer tool), so the router does not move it to any
    /// of them (invariant 173).
    pub older_fields: bool,
    /// Thinking turned off or a forced tool call: Sonnet 5.6 and Opus 5.6
    /// refuse both.
    pub forces_tool_or_no_thinking: bool,
    /// Thinking turned off at effort `xhigh` or `max`, which Haiku 5.5 refuses.
    pub no_thinking_at_high_effort: bool,
}

/// Whether `model` answers 400 to what the request asks for, by the fields
/// `mode` read from it. The ids are matched in any platform's spelling.
pub fn refuses(model: &str, mode: PriceMode) -> bool {
    let named = |dashed: &str, dotted: &str| {
        model.contains(&format!("claude-{dashed}")) || model.contains(&format!("claude-{dotted}"))
    };
    if named("haiku-5-5", "haiku-5.5") {
        return mode.older_fields || mode.no_thinking_at_high_effort;
    }
    if named("sonnet-5-6", "sonnet-5.6") || named("opus-5-6", "opus-5.6") {
        return mode.older_fields
            || mode.forces_tool_or_no_thinking
            || mode.no_thinking_at_high_effort;
    }
    false
}

/// `thinking.type`, and the effort beside it, under `at`.
fn thinking<'a>(request: &'a Value, at: &str) -> (Option<&'a str>, Option<&'a str>) {
    let word = |p: &str| request.pointer(&format!("{at}{p}")).and_then(Value::as_str);
    (word("/thinking/type"), word("/output_config/effort"))
}

/// A thinking type the newest models refuse whatever the effort.
fn old_thinking(kind: Option<&str>) -> bool {
    matches!(kind, Some("enabled" | "between_tools"))
}

fn no_thinking_at_high_effort((kind, effort): (Option<&str>, Option<&str>)) -> bool {
    kind == Some("disabled") && matches!(effort, Some("xhigh" | "max"))
}

fn forced_tool(request: &Value) -> bool {
    matches!(
        request.pointer("/tool_choice/type").and_then(Value::as_str),
        Some("any" | "tool")
    )
}

fn given(v: Option<&Value>) -> bool {
    v.is_some_and(|v| !v.is_null())
}

/// The last message is the assistant's own, to be continued.
fn prefills(request: &Value) -> bool {
    request
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|m| m.last())
        .is_some_and(|m| m.get("role").and_then(Value::as_str) == Some("assistant"))
}

fn older_anthropic_fields(request: &Value) -> bool {
    ["temperature", "top_p", "top_k"]
        .iter()
        .any(|f| given(request.get(*f)))
        || old_thinking(thinking(request, "").0)
        || request
            .get("tools")
            .and_then(Value::as_array)
            .is_some_and(|tools| {
                tools.iter().any(|t| {
                    t.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|ty| ty.starts_with("computer_202") && ty < "computer_2026")
                })
            })
        || prefills(request)
}

fn older_openai_fields(request: &Value) -> bool {
    given(request.get("temperature")) || given(request.get("top_p")) || prefills(request)
}

fn older_converse_fields(request: &Value) -> bool {
    [
        "/inferenceConfig/temperature",
        "/inferenceConfig/topP",
        "/additionalModelRequestFields/temperature",
        "/additionalModelRequestFields/top_p",
        "/additionalModelRequestFields/top_k",
    ]
    .iter()
    .any(|p| given(request.pointer(p)))
        || old_thinking(thinking(request, "/additionalModelRequestFields").0)
        || prefills(request)
}

/// What an answer says it was billed at; `None` where it says nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatedMode {
    pub speed: Option<Speed>,
    pub resident: Option<bool>,
}

/// A non-empty string field, in the form the vendors spell their values.
fn word(v: Option<&Value>) -> Option<String> {
    let w = v?.as_str()?.trim().to_ascii_lowercase();
    (!w.is_empty()).then_some(w)
}

/// Anthropic's `speed`, `None` for a word it does not document.
fn anthropic_speed(w: &str) -> Option<Speed> {
    match w {
        "standard" => Some(Speed::List),
        "fast" => Some(Speed::Fast),
        _ => None,
    }
}

/// OpenAI's `service_tier`, with the names other sellers of that wire give
/// their list-price tier. `None` for `auto`, which names no price, and for a
/// word nobody here documents.
fn openai_tier(w: &str) -> Option<Speed> {
    match w {
        "default" | "standard" | "standard_only" | "on_demand" | "flex" | "batch" | "scale" => {
            Some(Speed::List)
        }
        "fast" | "priority" => Some(Speed::Fast),
        "ultrafast" => Some(Speed::Ultrafast),
        _ => None,
    }
}

/// Whether a geography carries the uplift: every one but `global`, and but
/// `not_available`, the word the Messages API answers for a model without it.
fn resident(w: &str) -> bool {
    !matches!(w, "global" | "not_available")
}

impl PriceMode {
    /// What `request` asks for. A speed or tier word nobody here documents is
    /// read as the fast one, so a tier added tomorrow is reserved dear rather
    /// than at the row; the answer then says what it was. The Converse door
    /// refuses every dearer tier before this is asked, so it is always at the
    /// row.
    pub fn of_request(wire: Wire, request: &Value) -> PriceMode {
        match wire {
            Wire::Anthropic => {
                let speed = word(request.get("speed"));
                let geo = word(request.get("inference_geo"));
                let pinned = geo.as_deref().is_some_and(resident);
                PriceMode {
                    pins_model: speed.is_some() || geo.is_some(),
                    speed: speed
                        .map_or(Speed::List, |w| anthropic_speed(&w).unwrap_or(Speed::Fast)),
                    resident: pinned,
                    resident_asked: pinned,
                    older_fields: older_anthropic_fields(request),
                    forces_tool_or_no_thinking: forced_tool(request)
                        || thinking(request, "").0 == Some("disabled"),
                    no_thinking_at_high_effort: no_thinking_at_high_effort(thinking(request, "")),
                }
            }
            Wire::OpenAi => {
                let speed = word(request.get("service_tier"))
                    .filter(|w| w != "auto")
                    .map_or(Speed::List, |w| openai_tier(&w).unwrap_or(Speed::Fast));
                PriceMode {
                    pins_model: speed > Speed::List,
                    speed,
                    resident: false,
                    resident_asked: false,
                    older_fields: older_openai_fields(request),
                    forces_tool_or_no_thinking: request.get("tool_choice").is_some_and(|c| {
                        c.as_str() == Some("required") || c.get("function").is_some()
                    }),
                    no_thinking_at_high_effort: false,
                }
            }
            Wire::Converse => PriceMode {
                older_fields: older_converse_fields(request),
                forces_tool_or_no_thinking: [
                    "/toolConfig/toolChoice/any",
                    "/toolConfig/toolChoice/tool",
                ]
                .iter()
                .any(|p| given(request.pointer(p)))
                    || thinking(request, "/additionalModelRequestFields").0 == Some("disabled"),
                no_thinking_at_high_effort: no_thinking_at_high_effort(thinking(
                    request,
                    "/additionalModelRequestFields",
                )),
                ..PriceMode::default()
            },
        }
    }

    /// The mode a call settles at: the answer's word where it gave one. That
    /// can lower the charge (a provider that downgrades a fast call bills the
    /// standard rate and says so) and raise it (a project or workspace whose
    /// default is the dearer mode, which the request does not show).
    pub fn settled(self, stated: StatedMode) -> PriceMode {
        PriceMode {
            speed: stated.speed.unwrap_or(self.speed),
            resident: stated.resident.unwrap_or(self.resident),
            ..self
        }
    }

    /// `book` with every price raised by this mode.
    pub fn over(self, book: &PriceBook) -> ModePrices<'_> {
        ModePrices { book, mode: self }
    }

    /// The mode a row says it was priced in (invariant 177).
    pub fn label(self, book: &PriceBook, model: &str) -> &'static str {
        let resident = self.raised_for_residency(book, model);
        let at = match self.speed {
            Speed::List => 0,
            Speed::Fast => 1,
            Speed::Ultrafast => 2,
        };
        MODE_NAMES[at + if resident { 3 } else { 0 }]
    }

    /// Whether this mode's price carries the residency uplift on `model`'s row.
    fn raised_for_residency(self, book: &PriceBook, model: &str) -> bool {
        self.resident && (self.resident_asked || !book.is_operator_row(model))
    }

    /// Thousandths of the row's price `model` costs in this mode.
    ///
    /// An operator's row (`TOKENFUSE_PRICE_BOOK`) is raised by whatever the
    /// request asks for, or a caller could lower their own charge by asking. It
    /// is not raised by a residency only the answer shows: that is a workspace
    /// default, which the operator knew when writing the row (invariant 99).
    fn permille(self, book: &PriceBook, model: &str, at_millis: i64) -> i128 {
        let speed = speed_permille(self.speed, model, at_millis);
        if self.raised_for_residency(book, model) {
            (speed * 11 + 9) / 10
        } else {
            speed
        }
    }
}

/// OpenAI's own name for a model sold under another seller's:
/// `openai/gpt-5.5` and `us.openai.gpt-5.5` are `gpt-5.5`.
fn vendor_id(model: &str) -> &str {
    let id = model.strip_prefix("openai/").unwrap_or(model);
    id.split_once("openai.").map_or(id, |(_, rest)| rest)
}

/// Thousandths of the Standard row, from OpenAI's Fast and Ultrafast tables
/// and Anthropic's fast-mode page, all columns and both prompt lengths alike.
///
/// Fast is twice the row except where named: gpt-5.5 12.50 / 75 on 5 / 30,
/// GPT-4.1 and 4.1 mini 1.75 times (3.50 / 14 on 2 / 8), gpt-4o 4.25 / 17 on 2.50 / 10, gpt-4o-mini
/// 0.25 / 1.00 on 0.15 / 0.60, and Bedrock's priority tier for gpt-oss 0.2625 /
/// 1.05 on 0.15 / 0.60. Ultrafast is six times it, and three times for
/// gpt-6.2-astra and gpt-6.2-sol through 2027-02-28.
fn speed_permille(speed: Speed, model: &str, at_millis: i64) -> i128 {
    let id = vendor_id(model);
    match speed {
        Speed::List => 1_000,
        // Microsoft Foundry sells fast mode as a model id of its own, whose row
        // is the fast price already.
        Speed::Fast if id.starts_with("claude-") && id.ends_with("-fast") => 1_000,
        Speed::Fast => match id {
            "gpt-5.5" => 2_500,
            "gpt-4.1" | "gpt-4.1-mini" => 1_750,
            "gpt-4o" => 1_700,
            "gpt-4o-mini" => 1_667,
            _ if id.starts_with("gpt-oss-") => 1_750,
            _ => 2_000,
        },
        Speed::Ultrafast => {
            let introductory = matches!(id, "gpt-6.2-astra" | "gpt-6.2-sol")
                && Phase::of(Some(ULTRAFAST_STANDARD_FROM), at_millis) == Phase::Before;
            if introductory {
                3_000
            } else {
                6_000
            }
        }
    }
}

/// What a vendor's list multiplies the Standard row by in the mode a trace row
/// names ([`MODE_NAMES`]), as `(numerator, denominator)` (invariant 178). It
/// is [`PriceMode::permille`] without its rounding: gpt-4o-mini's fast tier is
/// charged at 1.667 times the row and listed at 0.25 on 0.15, which is 5/3. A
/// row that names no mode, or a word a later gateway wrote, is at the row.
pub(crate) fn list_multiple(label: &str, model: &str, at_millis: i64) -> (i128, i128) {
    let (speed, resident) = match label.split_once('+') {
        Some((speed, _)) => (speed, true),
        None => (label, false),
    };
    let speed = match speed {
        "fast" => Speed::Fast,
        "ultrafast" => Speed::Ultrafast,
        _ => Speed::List,
    };
    let (num, den) = match speed_permille(speed, model, at_millis) {
        1_667 => (5, 3),
        permille => (permille, 1_000),
    };
    if resident {
        (num * 11, den * 10)
    } else {
        (num, den)
    }
}

/// The first day the introductory Ultrafast rate no longer applies.
pub(crate) const ULTRAFAST_STANDARD_FROM: Day = Day::new(2027, 3, 1);

/// A price book read through a [`PriceMode`]. The dated prices, the only ones
/// production charges (invariant 156), carry the mode; everything else about
/// the book is the book's own.
pub struct ModePrices<'a> {
    book: &'a PriceBook,
    mode: PriceMode,
}

impl ModePrices<'_> {
    pub fn cost_at(&self, model: &str, usage: &Usage, at_millis: i64) -> Option<Microusd> {
        let cost = self.book.cost_at(model, usage, at_millis)?;
        Some(self.raised(model, cost, at_millis))
    }

    pub fn own_cost_at(&self, model: &str, usage: &Usage, at_millis: i64) -> Option<Microusd> {
        let cost = self.book.own_cost_at(model, usage, at_millis)?;
        Some(self.raised(model, cost, at_millis))
    }

    /// Rounded up, as every charge is (a cost rounds once toward the safe
    /// side); the row's own price is returned untouched.
    fn raised(&self, model: &str, cost: Microusd, at_millis: i64) -> Microusd {
        let permille = self.mode.permille(self.book, model, at_millis);
        if permille == 1_000 {
            return cost;
        }
        let raised = (i128::from(cost.0) * permille + 999) / 1_000;
        Microusd(i64::try_from(raised).unwrap_or(i64::MAX))
    }
}

impl Deref for ModePrices<'_> {
    type Target = PriceBook;
    fn deref(&self) -> &PriceBook {
        self.book
    }
}

impl StatedMode {
    /// Note what one event or whole body states: OpenAI's top-level
    /// `service_tier`, Anthropic's `usage.speed` and `usage.inference_geo`
    /// (inside `message` on `message_start`). Over a stream the dearest word
    /// wins. A word nobody here documents says nothing, and the request's own
    /// is used.
    pub fn note(&mut self, event: &Value) {
        let tier = word(event.get("service_tier")).and_then(|w| openai_tier(&w));
        let nested = event.get("message").and_then(|m| m.get("usage"));
        let (mut speed, mut geo) = (tier, None);
        for usage in [event.get("usage"), nested].into_iter().flatten() {
            speed = speed.max(word(usage.get("speed")).and_then(|w| anthropic_speed(&w)));
            geo = geo.max(word(usage.get("inference_geo")).map(|w| resident(&w)));
        }
        self.speed = self.speed.max(speed);
        self.resident = self.resident.max(geo);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokenfuse_core::ModelPrice;

    const NOW: i64 = 1_798_100_000_000; // 2026-12-24

    fn asks(wire: Wire, body: Value) -> PriceMode {
        PriceMode::of_request(wire, &body)
    }

    /// 100,000 tokens in, 10,000 out: below every vendor's long-prompt line.
    fn call() -> Usage {
        Usage {
            input_tokens: 100_000,
            output_tokens: 10_000,
            ..Default::default()
        }
    }

    fn cost(mode: PriceMode, model: &str, at: i64) -> i64 {
        let book = crate::pricebook::default_price_book();
        mode.over(&book).cost_at(model, &call(), at).unwrap().0
    }

    /// Anthropic's fast table, by hand: Opus 5.6, 5.5 at 8 / 40, Opus 5 at
    /// 10 / 50, Fable 5.2 at 16 / 80. With US residency, 1.1 times that.
    #[test]
    fn a_mode_is_named_by_what_it_is_priced_at() {
        let book = crate::pricebook::default_price_book();
        let mut own = PriceBook::new();
        own.insert_operator_row("m", ModelPrice::per_mtok_usd(1.0, 2.0, 0.0, 0.0));
        let asked = |body: Value| asks(Wire::Anthropic, body);
        for (body, name) in [
            (json!({}), "standard"),
            (json!({"speed": "fast"}), "fast"),
            (json!({"inference_geo": "us"}), "standard+resident"),
            (
                json!({"speed": "fast", "inference_geo": "us"}),
                "fast+resident",
            ),
        ] {
            assert_eq!(asked(body).label(&book, "claude-opus-5-6"), name);
        }
        let ultra = asks(Wire::OpenAi, json!({"service_tier": "ultrafast"}));
        assert_eq!(ultra.label(&book, "gpt-5.5"), "ultrafast");
        // A residency only the answer showed raises no operator row, so the row
        // does not say it did.
        let stated = asked(json!({})).settled(StatedMode {
            speed: None,
            resident: Some(true),
        });
        assert_eq!(stated.label(&book, "claude-opus-5-6"), "standard+resident");
        assert_eq!(stated.label(&own, "m"), "standard");
        let asked_for = asked(json!({"inference_geo": "us"}));
        assert_eq!(asked_for.label(&own, "m"), "standard+resident");
    }

    /// The published multiple of every mode is the charged one, but for the
    /// charge's rounding, which is up and under a thousandth.
    #[test]
    fn the_listed_multiple_of_a_mode_is_the_charged_one_unrounded() {
        let book = crate::pricebook::default_price_book();
        for model in ["claude-opus-5-6", "gpt-5.5", "gpt-4o-mini", "gpt-6.2-sol"] {
            for (label, speed, resident) in [
                ("standard", Speed::List, false),
                ("fast", Speed::Fast, false),
                ("ultrafast", Speed::Ultrafast, false),
                ("standard+resident", Speed::List, true),
                ("fast+resident", Speed::Fast, true),
                ("ultrafast+resident", Speed::Ultrafast, true),
            ] {
                assert!(MODE_NAMES.contains(&label));
                let mode = PriceMode {
                    speed,
                    resident,
                    resident_asked: resident,
                    ..PriceMode::default()
                };
                let charged = mode.permille(&book, model, NOW);
                let (num, den) = list_multiple(label, model, NOW);
                let over = charged * den - num * 1_000;
                assert!(
                    (0..den).contains(&over),
                    "{model} {label}: charged {charged} permille, listed {num}/{den}"
                );
            }
        }
        assert_eq!(list_multiple("fast", "gpt-4o-mini", NOW), (5, 3));
        assert_eq!(list_multiple("", "claude-opus-5-6", NOW), (1_000, 1_000));
        assert_eq!(list_multiple("someday", "gpt-5.5", NOW), (1_000, 1_000));
    }

    #[test]
    fn a_fast_claude_call_costs_the_vendors_fast_rate() {
        let fast = asks(Wire::Anthropic, json!({"speed": "fast"}));
        for (model, want) in [
            ("claude-opus-5-6", 1_200_000),
            ("claude-opus-5-5", 1_200_000),
            ("claude-opus-5", 1_500_000),
            ("claude-fable-5-2", 2_400_000),
            // Foundry's own id for the same thing: the row is the fast price.
            ("claude-fable-5-2-fast", 2_400_000),
        ] {
            assert_eq!(cost(fast, model, NOW), want, "{model}");
        }
        let both = asks(
            Wire::Anthropic,
            json!({"speed": "fast", "inference_geo": "us"}),
        );
        assert_eq!(cost(both, "claude-opus-5-6", NOW), 1_320_000);
        let us = asks(Wire::Anthropic, json!({"inference_geo": "us"}));
        assert_eq!(cost(us, "claude-opus-5-6", NOW), 660_000);
    }

    /// OpenAI's Fast table by hand, 100,000 in and 10,000 out; the same
    /// multiple is charged under OpenRouter's id and Bedrock's.
    #[test]
    fn a_fast_openai_call_costs_the_vendors_fast_rate() {
        for word in ["fast", "priority"] {
            let fast = asks(Wire::OpenAi, json!({"service_tier": word}));
            for (model, want) in [
                ("gpt-6.2-astra", 2_400_000), // 16 / 80
                ("gpt-6-astra", 3_000_000),   // 20 / 100
                ("gpt-5.6-sol", 1_600_000),   // 10 / 60
                ("gpt-5.5", 2_000_000),       // 12.50 / 75
                ("openai/gpt-5.5", 2_000_000),
                ("gpt-5.4", 800_000),            // 5 / 30
                ("gpt-4.1", 490_000),            // 3.50 / 14
                ("gpt-4.1-mini", 98_000),        // 0.70 / 2.80
                ("gpt-4o", 595_000),             // 4.25 / 17
                ("openai.gpt-oss-120b", 48_825), // 0.35 / 1.3825, Frankfurt
            ] {
                assert_eq!(cost(fast, model, NOW), want, "{word} {model}");
            }
            // 0.25 / 1.00 is 35,000; five thirds is held as 1.667, rounded up.
            assert_eq!(cost(fast, "gpt-4o-mini", NOW), 35_007);
        }
    }

    /// Ultrafast: 60 / 300 for gpt-6-astra; gpt-6.2-astra 24 / 120 through
    /// 2027-02-28 and 48 / 240 from 2027-03-01.
    #[test]
    fn an_ultrafast_call_costs_the_vendors_rate_on_its_date() {
        let ultra = asks(Wire::OpenAi, json!({"service_tier": "ultrafast"}));
        let march = Day::new(2027, 3, 1);
        assert_eq!(cost(ultra, "gpt-6-astra", NOW), 9_000_000);
        assert_eq!(cost(ultra, "gpt-6.1-sol", NOW), 1_800_000);
        for (model, before, after) in [
            ("gpt-6.2-astra", 3_600_000, 7_200_000),
            ("gpt-6.2-sol", 900_000, 1_800_000),
        ] {
            assert_eq!(cost(ultra, model, NOW), before, "{model}");
            assert_eq!(cost(ultra, model, march.earliest_millis() - 1), before);
            assert_eq!(cost(ultra, model, march.earliest_millis()), after);
            assert_eq!(cost(ultra, model, march.latest_millis()), after);
        }
    }

    /// Every value a request can carry, and what it is read as. An unknown
    /// word is dear; a discount and an absent, null or non-string field are
    /// the row.
    #[test]
    fn what_a_request_asks_for() {
        use Speed::*;
        for (body, speed, resident, pins) in [
            (json!({}), List, false, false),
            (json!({"speed": null}), List, false, false),
            (json!({"speed": 2}), List, false, false),
            (json!({"speed": "  "}), List, false, false),
            (json!({"speed": "standard"}), List, false, true),
            (json!({"speed": "fast"}), Fast, false, true),
            (json!({"speed": " FAST "}), Fast, false, true),
            (json!({"speed": "warp"}), Fast, false, true),
            (json!({"inference_geo": "global"}), List, false, true),
            (json!({"inference_geo": "us"}), List, true, true),
            (json!({"inference_geo": "eu"}), List, true, true),
            // Anthropic's own service_tier is about committed capacity.
            (json!({"service_tier": "auto"}), List, false, false),
        ] {
            let got = asks(Wire::Anthropic, body.clone());
            assert_eq!(
                (got.speed, got.resident, got.pins_model),
                (speed, resident, pins),
                "{body}"
            );
        }
        for (tier, speed) in [
            ("auto", List),
            ("default", List),
            ("flex", List),
            ("scale", List),
            ("on_demand", List),
            ("fast", Fast),
            ("priority", Fast),
            ("ultrafast", Ultrafast),
            ("hyperfast", Fast),
        ] {
            let got = asks(Wire::OpenAi, json!({"service_tier": tier, "speed": "fast"}));
            assert_eq!(got.speed, speed, "{tier}");
            assert_eq!(got.pins_model, speed > List, "{tier}");
        }
        let all = json!({"speed": "fast", "service_tier": "fast", "inference_geo": "us"});
        assert_eq!(asks(Wire::Converse, all), PriceMode::default());
    }

    /// The answer's word beats the request's in both directions, the dearest
    /// word of a stream wins, and silence or an unknown word changes nothing.
    #[test]
    fn what_an_answer_states_is_what_is_billed() {
        let fast = asks(Wire::Anthropic, json!({"speed": "fast"}));
        let read = |events: &[Value]| {
            let mut s = StatedMode::default();
            events.iter().for_each(|e| s.note(e));
            s
        };
        let downgraded = read(&[json!({"usage": {"speed": "standard"}})]);
        assert_eq!(fast.settled(downgraded).speed, Speed::List);
        let default_fast = read(&[json!({"service_tier": "priority"})]);
        assert_eq!(
            PriceMode::default().settled(default_fast).speed,
            Speed::Fast
        );
        let streamed = read(&[
            json!({"message": {"usage": {"speed": "fast", "inference_geo": "us"}}}),
            json!({"usage": {"output_tokens": 3}}),
            json!({"usage": {"speed": "standard", "inference_geo": "global"}}),
        ]);
        let settled = PriceMode::default().settled(streamed);
        assert_eq!((settled.speed, settled.resident), (Speed::Fast, true));
        for silent in [
            json!({}),
            json!({"service_tier": null, "usage": null}),
            json!({"service_tier": "auto", "usage": {"speed": "warp"}}),
        ] {
            assert_eq!(fast.settled(read(&[silent])), fast);
        }
        let none = read(&[json!({"usage": {"inference_geo": "not_available"}})]);
        assert_eq!(none.resident, Some(false));
    }

    /// What the request asks for raises an operator's row, so a caller cannot
    /// lower the charge by asking; a residency only the answer shows does not,
    /// being the workspace default the operator priced.
    #[test]
    fn an_operators_row_is_not_charged_for_residency_twice() {
        let price = ModelPrice::per_mtok_usd(10.0, 10.0, 1.0, 1.0);
        let mut book = PriceBook::new();
        let mode = asks(
            Wire::Anthropic,
            json!({"speed": "fast", "inference_geo": "us"}),
        );
        let u = Usage {
            input_tokens: 1_000_000,
            ..Default::default()
        };
        book.insert_operator_row("m", price);
        assert_eq!(
            mode.over(&book).cost_at("m", &u, NOW),
            Some(Microusd(22_000_000))
        );
        let us = StatedMode {
            speed: Some(Speed::Fast),
            resident: Some(true),
        };
        let default = PriceMode::default().settled(us);
        assert_eq!(
            default.over(&book).cost_at("m", &u, NOW),
            Some(Microusd(20_000_000))
        );
        book.insert("m", price);
        assert_eq!(
            default.over(&book).cost_at("m", &u, NOW),
            Some(Microusd(22_000_000))
        );
        assert_eq!(
            mode.over(&book).cost_at("m", &u, NOW),
            Some(Microusd(22_000_000))
        );
    }

    #[test]
    fn a_raised_price_rounds_up_and_saturates() {
        let book = PriceBook::new().with("m", ModelPrice::per_mtok_usd(1.0, 0.0, 0.0, 0.0));
        let us = asks(Wire::Anthropic, json!({"inference_geo": "us"}));
        let one = Usage {
            input_tokens: 1,
            ..Default::default()
        };
        assert_eq!(us.over(&book).cost_at("m", &one, NOW), Some(Microusd(2)));
        let vast = Usage {
            input_tokens: u64::MAX,
            output_tokens: u64::MAX,
            ..Default::default()
        };
        let fallback = crate::pricebook::default_price_book();
        let fast = asks(Wire::Anthropic, json!({"speed": "fast"}));
        assert_eq!(
            fast.over(&fallback).cost_at("x", &vast, NOW),
            Some(Microusd(i64::MAX))
        );
        assert_eq!(fast.over(&book).cost_at("unpriced", &one, NOW), None);
    }
}
