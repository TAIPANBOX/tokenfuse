//! Default price book shipped with the gateway binary.
//!
//! Pulled out of `main.rs` so it's unit-testable: the goal is to catch a
//! units mistake (a 1e6 error turns a milli-dollar estimate into a
//! multi-thousand-dollar one) before it ships, and to pin which models
//! resolve via an exact price-book entry vs. the conservative fallback
//! (`x-fuse-price: known` vs `fallback`, see `proxy.rs`).
//!
//! Every row below names the page its rate was read from and the date it was
//! read. A rate in this file is a claim about somebody else's
//! price list, true on that date: when a vendor moves a price, the row is
//! wrong until somebody reads the page again. An operator who cannot wait
//! for a release overrides any row with `TOKENFUSE_PRICE_BOOK`
//! (`crate::pricefile`).
//!
//! **A model may carry one long-prompt rate (invariant 99).** Where a vendor
//! sells a model at two rates by prompt length (Claude Haiku 5.5 above
//! 100,000 prompt tokens, OpenAI's tiered models above 272K, Gemini 2.5 Pro
//! and 3.1 Pro Preview above 200K), the row is the short rate and the tier is
//! the long one; a call whose prompt (input, cache reads and cache writes) is
//! above the threshold is priced whole, output included, at the long rate
//! (`PriceBook::cost`). Until 2026-10-13 the book held one rate per model and
//! the only safe row for a tiered model was the dearer tier, which over-charged
//! every short call.
//!
//! **Dated prices.** The book has no effective date. `@decided 2026-11-23`: a
//! row carries the price in effect on the day it was read, and a dated change
//! is a later edit on its date (the Gemini API rows follow it). Rows written
//! before that decision, where a vendor published an introductory price beside
//! the standard one, carry the standard (dearer) one. DeepSeek bills by time of
//! day; the row is the peak rate.
//! (`@claude` 2026-12-09: the 2026-11-23 decision above is superseded by
//! invariant 157, a row's dated schedule; see [`SCHEDULES`].)

use serde::Serialize;
use tokenfuse_core::{
    AfterRetirement, CacheFloor, Day, Lifecycle, LongContext, Microusd, ModelPrice, PriceBook,
    PriceStep, Retirement, Schedule,
};

/// A Claude model's list rate (USD per Mtok: input, output, cache read,
/// 5-minute cache write; the 1-hour write is the derived 1.6x, which is
/// Anthropic's ratio for every model below) and every id it is sold under.
struct Claude {
    rate: (f64, f64, f64, f64),
    /// Ids priced at the list rate: the Claude API, Google Cloud's dateless
    /// ids (identical to the Claude API's), a Bedrock `global.` profile,
    /// and OpenRouter.
    list: &'static [&'static str],
    /// Ids whose endpoint may be regional: list plus 10 percent.
    regional: &'static [&'static str],
    /// The long-prompt rate and the prompt length it starts ABOVE, same
    /// columns as `rate`; a regional id's tier is list plus 10 percent too.
    long: Option<(u64, (f64, f64, f64, f64))>,
    /// The shortest prompt the model caches (invariant 155), `(Claude API and
    /// Claude on Google Cloud, Amazon Bedrock)`; `None` where the vendor's page
    /// names no minimum for the model. See [`claude_floor`].
    floor: (Option<u32>, Option<u32>),
}

/// Anthropic's model lineup on 2026-10-13 and the ids each model answers to.
///
/// Rates: <https://platform.claude.com/docs/en/about-claude/pricing>, "Model
/// pricing" and "Long context pricing", read 2026-10-07 and again 2026-10-13
/// (Sonnet 5.5's cache hits, Haiku 5.5 and its prompt-length tier; every
/// other rate re-confirmed). Haiku 5.5's ids:
/// <https://platform.claude.com/docs/en/about-claude/models/overview>, read
/// 2026-10-13; its OpenRouter id `anthropic/claude-haiku-5.5` at the list
/// rate as every global endpoint on its OpenRouter endpoints page listed it. Claude API ids:
/// <https://platform.claude.com/docs/en/about-claude/models/overview>, read
/// 2026-10-07. Bedrock ids: <https://platform.claude.com/docs/en/build-with-claude/claude-in-amazon-bedrock>
/// ("Supported models") and, for the InvokeModel base ids and which
/// inference-profile prefixes each model has,
/// <https://platform.claude.com/docs/en/build-with-claude/claude-on-amazon-bedrock-legacy>
/// ("API model IDs"), both read 2026-10-07. Google Cloud ids:
/// <https://platform.claude.com/docs/en/build-with-claude/claude-on-vertex-ai>
/// ("API model IDs"), read 2026-10-07.
///
/// **Bedrock and Google Cloud.** Both clouds invoice Claude themselves.
/// Anthropic's pages above state the rule for Sonnet 4.5 and every later
/// model on both: a global endpoint is priced at the Claude API's list, a
/// regional or (Google) multi-region endpoint at a 10 percent premium. The
/// clouds' own price pages (<https://aws.amazon.com/bedrock/pricing/>,
/// <https://cloud.google.com/vertex-ai/generative-ai/pricing>) could not be
/// opened from the machine that wrote this on 2026-10-07; Google's page, as
/// its search listing showed it that day, prices Sonnet 5 at 2.20 / 11.00,
/// which is list plus 10 percent. So an id that names its endpoint is priced
/// for it: a Bedrock `global.` profile at list, a `us.`/`eu.`/`jp.`/`apac.`
/// profile at the premium. An id that does not (a bare Bedrock
/// `anthropic.*` id, whose endpoint is chosen by the URL; a Google `@`-dated
/// id) is priced at the premium, the over-charging side (ADR-8). A Google
/// dateless id is the Claude API's id character for character, so it is
/// priced at list and a regional Google call is under-priced by 10 percent:
/// that operator sets the rate in `TOKENFUSE_PRICE_BOOK`.
///
/// **Read again 2026-11-23** (the pricing page and the Bedrock page above, and
/// each model's OpenRouter page): every Claude 5 and Fable model gained its
/// Bedrock `global.` profile at list and its `us.`, `eu.`, `jp.` and `au.`
/// profiles at list plus 10 percent. The Bedrock page names the global
/// endpoint for these models and the US, EU, JP and AU inference profiles,
/// and names one profile id outright, `global.anthropic.claude-fable-5-2`.
/// The other profile ids are derived, not read from a table: their form
/// follows AWS's `<prefix>.anthropic.<model id>` convention, and their price
/// follows Anthropic's stated rule (global at list, regional and geo profiles
/// at list plus 10 percent).
/// Fable 5, 5.1 and 5.2 and Opus 4.5, 4.6 and 4.7 gained their OpenRouter ids
/// at list: each OpenRouter page showed Anthropic's input and output rates as
/// its first provider's, and no cache rates, so the cache columns are
/// Anthropic's list.
///
/// **Read again 2026-12-24**: Opus 5.6 and Sonnet 5.6, the pricing page's
/// current Opus and Sonnet, under the ids Anthropic's deprecations and Google
/// Cloud pages write. Every other Claude rate was compared with the page again and none had moved.
/// Bedrock's ids are read, not derived: AWS's model cards
/// (<https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-anthropic-claude-opus-5-6.html>
/// and `...-claude-sonnet-5-6.html`) list a `global.` and a `us.` profile for
/// both and an `in.` (India) profile for Sonnet 5.6, and no `eu.`, `jp.` or
/// `au.` one, so none of those has a row. The cards mark geographic inference in
/// the GovCloud regions without naming an id, and the book prices no `us-gov.`
/// id. AWS's price files (publication
/// 2026-12-22, us-east-1, us-west-2 and ap-south-1) state list for the global
/// profile and list plus 10 percent for the others, in all five columns.
/// OpenRouter's catalogue lists both ids at list.
///
/// **OpenRouter.** Rates from each model's page on openrouter.ai
/// (`https://openrouter.ai/<id>`), read 2026-10-07 through the search index
/// because the site could not be fetched directly from this machine. Only
/// the ids whose page showed all five rates are here; each matched the list.
const CLAUDE: &[Claude] = &[
    // Claude Fable 5.2: 8 / 40, cache hits 0.20, writes 10 / 16. Read from
    // the pricing page's model table on 2026-11-11, where it is listed above
    // "Additional models" as a current model; the regional rate is list plus
    // 10 percent as the page states.
    Claude {
        rate: (8.00, 40.00, 0.20, 10.00),
        list: &[
            "claude-fable-5-2",
            "anthropic/claude-fable-5.2",
            "global.anthropic.claude-fable-5-2",
        ],
        regional: &[
            "anthropic.claude-fable-5-2",
            "us.anthropic.claude-fable-5-2",
            "eu.anthropic.claude-fable-5-2",
            "jp.anthropic.claude-fable-5-2",
            "au.anthropic.claude-fable-5-2",
        ],
        long: None,
        floor: (Some(512), Some(512)),
    },
    // Microsoft Foundry's fast-mode ids, whose deployment is the fast mode, so
    // the request names no speed. The fast-mode page (read 2026-12-24): 16 / 80,
    // the caching multipliers on top. Above the fallback, so they have rows;
    // `claude-opus-5-5-fast` (8 / 40) is below it.
    Claude {
        rate: (16.00, 80.00, 0.40, 20.00),
        list: &["claude-fable-5-2-fast", "claude-mythos-5-2-fast"],
        regional: &[],
        long: None,
        floor: (Some(512), None),
    },
    // Claude Fable 5.1: 10 / 50, cache hits 0.25 (0.025x), writes 12.50 / 20.
    Claude {
        rate: (10.00, 50.00, 0.25, 12.50),
        list: &[
            "claude-fable-5-1",
            "anthropic/claude-fable-5.1",
            "global.anthropic.claude-fable-5-1",
        ],
        regional: &[
            "anthropic.claude-fable-5-1",
            "us.anthropic.claude-fable-5-1",
            "eu.anthropic.claude-fable-5-1",
            "jp.anthropic.claude-fable-5-1",
            "au.anthropic.claude-fable-5-1",
        ],
        long: None,
        floor: (Some(512), Some(512)),
    },
    // Claude Fable 5: 10 / 50, cache hits 1, writes 12.50 / 20.
    Claude {
        rate: (10.00, 50.00, 1.00, 12.50),
        list: &[
            "claude-fable-5",
            "anthropic/claude-fable-5",
            "global.anthropic.claude-fable-5",
        ],
        regional: &[
            "anthropic.claude-fable-5",
            "us.anthropic.claude-fable-5",
            "eu.anthropic.claude-fable-5",
            "jp.anthropic.claude-fable-5",
            "au.anthropic.claude-fable-5",
        ],
        long: None,
        floor: (Some(512), Some(512)),
    },
    // Claude Opus 5.6: 4 / 20, cache hits 0.20 (0.05x), writes 5 / 8. Read
    // 2026-12-24. Bedrock's model card names a global and a us profile.
    Claude {
        rate: (4.00, 20.00, 0.20, 5.00),
        list: &[
            "claude-opus-5-6",
            "anthropic/claude-opus-5.6",
            "global.anthropic.claude-opus-5-6",
        ],
        regional: &["anthropic.claude-opus-5-6", "us.anthropic.claude-opus-5-6"],
        long: None,
        floor: (Some(512), Some(512)),
    },
    // Claude Opus 5.5: 4 / 20, cache hits 0.20 (0.05x), writes 5 / 8.
    Claude {
        rate: (4.00, 20.00, 0.20, 5.00),
        list: &[
            "claude-opus-5-5",
            "anthropic/claude-opus-5.5",
            "global.anthropic.claude-opus-5-5",
        ],
        regional: &[
            "anthropic.claude-opus-5-5",
            "us.anthropic.claude-opus-5-5",
            "eu.anthropic.claude-opus-5-5",
            "jp.anthropic.claude-opus-5-5",
            "au.anthropic.claude-opus-5-5",
        ],
        long: None,
        floor: (Some(512), Some(512)),
    },
    // Claude Opus 5: 5 / 25, cache hits 0.50, writes 6.25 / 10.
    Claude {
        rate: (5.00, 25.00, 0.50, 6.25),
        list: &[
            "claude-opus-5",
            "anthropic/claude-opus-5",
            "global.anthropic.claude-opus-5",
        ],
        regional: &[
            "anthropic.claude-opus-5",
            "us.anthropic.claude-opus-5",
            "eu.anthropic.claude-opus-5",
            "jp.anthropic.claude-opus-5",
            "au.anthropic.claude-opus-5",
        ],
        long: None,
        floor: (Some(512), Some(512)),
    },
    // Claude Opus 4.8: as Opus 5.
    Claude {
        rate: (5.00, 25.00, 0.50, 6.25),
        list: &["claude-opus-4-8", "anthropic/claude-opus-4.8"],
        regional: &["anthropic.claude-opus-4-8"],
        long: None,
        floor: (Some(1024), Some(1024)),
    },
    // Claude Opus 4.7: as Opus 5.
    Claude {
        rate: (5.00, 25.00, 0.50, 6.25),
        list: &["claude-opus-4-7", "anthropic/claude-opus-4.7"],
        regional: &["anthropic.claude-opus-4-7"],
        long: None,
        floor: (Some(2048), Some(4096)),
    },
    // Claude Opus 4.6: as Opus 5. Bedrock profiles: global, us, eu, jp, apac.
    Claude {
        rate: (5.00, 25.00, 0.50, 6.25),
        list: &[
            "claude-opus-4-6",
            "anthropic/claude-opus-4.6",
            "global.anthropic.claude-opus-4-6-v1",
        ],
        regional: &[
            "anthropic.claude-opus-4-6-v1",
            "us.anthropic.claude-opus-4-6-v1",
            "eu.anthropic.claude-opus-4-6-v1",
            "jp.anthropic.claude-opus-4-6-v1",
            "apac.anthropic.claude-opus-4-6-v1",
        ],
        long: None,
        floor: (Some(4096), Some(4096)),
    },
    // Claude Opus 4.5: as Opus 5 (a 67 percent cut from Opus 4.1's 15 / 75).
    // `claude-opus-4-5` is the Claude API alias of the dated snapshot; the
    // book has no alias mechanism, so both are rows. Bedrock: global, us, eu.
    Claude {
        rate: (5.00, 25.00, 0.50, 6.25),
        list: &[
            "claude-opus-4-5",
            "claude-opus-4-5-20251101",
            "anthropic/claude-opus-4.5",
            "global.anthropic.claude-opus-4-5-20251101-v1:0",
        ],
        regional: &[
            "claude-opus-4-5@20251101",
            "anthropic.claude-opus-4-5-20251101-v1:0",
            "us.anthropic.claude-opus-4-5-20251101-v1:0",
            "eu.anthropic.claude-opus-4-5-20251101-v1:0",
        ],
        long: None,
        floor: (Some(4096), Some(4096)),
    },
    // Claude Sonnet 5.6: 2 / 10, cache hits 0.10 (0.05x), writes 2.50 / 4.
    // Read 2026-12-24. Bedrock's model card names a global, a us and an in
    // (India) profile.
    Claude {
        rate: (2.00, 10.00, 0.10, 2.50),
        list: &[
            "claude-sonnet-5-6",
            "anthropic/claude-sonnet-5.6",
            "global.anthropic.claude-sonnet-5-6",
        ],
        regional: &[
            "anthropic.claude-sonnet-5-6",
            "us.anthropic.claude-sonnet-5-6",
            "in.anthropic.claude-sonnet-5-6",
        ],
        long: None,
        floor: (Some(512), Some(512)),
    },
    // Claude Sonnet 5.5: 2 / 10, cache hits 0.10 (footnote 2: "Cache hits and
    // refreshes on Claude Opus 5.5 and Claude Sonnet 5.5 are priced at 0.05x
    // the base input price"), writes 2.50 / 4. Read 2026-10-13; until then this
    // row shared Sonnet 5's 0.20.
    Claude {
        rate: (2.00, 10.00, 0.10, 2.50),
        list: &[
            "claude-sonnet-5-5",
            "anthropic/claude-sonnet-5.5",
            "global.anthropic.claude-sonnet-5-5",
        ],
        regional: &[
            "anthropic.claude-sonnet-5-5",
            "us.anthropic.claude-sonnet-5-5",
            "eu.anthropic.claude-sonnet-5-5",
            "jp.anthropic.claude-sonnet-5-5",
            "au.anthropic.claude-sonnet-5-5",
        ],
        long: None,
        floor: (Some(512), Some(512)),
    },
    // Claude Sonnet 5: 2 / 10, cache hits 0.20, writes 2.50 / 4. The page's footnote: the 2 / 10
    // launch price "is now the standard price" and the increase to 3 / 15
    // scheduled for 2026-09-01 "will not occur". tokenfuse#305 assumed 3 / 15.
    Claude {
        rate: (2.00, 10.00, 0.20, 2.50),
        list: &[
            "claude-sonnet-5",
            "anthropic/claude-sonnet-5",
            "global.anthropic.claude-sonnet-5",
        ],
        regional: &[
            "anthropic.claude-sonnet-5",
            "us.anthropic.claude-sonnet-5",
            "eu.anthropic.claude-sonnet-5",
            "jp.anthropic.claude-sonnet-5",
            "au.anthropic.claude-sonnet-5",
        ],
        long: None,
        floor: (Some(1024), Some(1024)),
    },
    // Claude Sonnet 4.6: 3 / 15, cache hits 0.30, writes 3.75 / 6. Bedrock:
    // global, us, eu, jp.
    Claude {
        rate: (3.00, 15.00, 0.30, 3.75),
        list: &[
            "claude-sonnet-4-6",
            "global.anthropic.claude-sonnet-4-6",
            "anthropic/claude-sonnet-4.6",
        ],
        regional: &[
            "anthropic.claude-sonnet-4-6",
            "us.anthropic.claude-sonnet-4-6",
            "eu.anthropic.claude-sonnet-4-6",
            "jp.anthropic.claude-sonnet-4-6",
        ],
        long: None,
        floor: (Some(1024), Some(1024)),
    },
    // Claude Sonnet 4.5 (deprecated): as Sonnet 4.6. Bedrock: global, us, eu, jp.
    Claude {
        rate: (3.00, 15.00, 0.30, 3.75),
        list: &[
            "claude-sonnet-4-5",
            "claude-sonnet-4-5-20250929",
            "global.anthropic.claude-sonnet-4-5-20250929-v1:0",
        ],
        regional: &[
            "claude-sonnet-4-5@20250929",
            "anthropic.claude-sonnet-4-5-20250929-v1:0",
            "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
            "eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
            "jp.anthropic.claude-sonnet-4-5-20250929-v1:0",
        ],
        long: None,
        floor: (None, None),
    },
    // Claude Haiku 5.5, priced by prompt length: up to 100,000 tokens 0.10 /
    // 0.50, cache hits 0.01, writes 0.125 / 0.20; over 100,000, 0.50 / 2.50,
    // 0.05, 0.625 / 1. "A request's prompt length counts all of its input
    // tokens, including cache reads and cache writes. Each request is priced
    // on its own: a request over the threshold pays the higher prices". The
    // same id on the Claude API, Google Cloud and Foundry; Bedrock
    // `anthropic.claude-haiku-5-5` (endpoint not in the id: list plus 10
    // percent on both tiers).
    Claude {
        rate: (0.10, 0.50, 0.01, 0.125),
        list: &[
            "claude-haiku-5-5",
            "anthropic/claude-haiku-5.5",
            "global.anthropic.claude-haiku-5-5",
        ],
        regional: &[
            "anthropic.claude-haiku-5-5",
            "us.anthropic.claude-haiku-5-5",
            "eu.anthropic.claude-haiku-5-5",
            "jp.anthropic.claude-haiku-5-5",
            "au.anthropic.claude-haiku-5-5",
        ],
        long: Some((100_000, (0.50, 2.50, 0.05, 0.625))),
        floor: (Some(512), Some(512)),
    },
    // Claude Haiku 4.5: 1 / 5, cache hits 0.10, writes 1.25 / 2. Bedrock
    // Messages-API id `anthropic.claude-haiku-4-5`; InvokeModel profiles:
    // global, us, eu.
    Claude {
        rate: (1.00, 5.00, 0.10, 1.25),
        list: &[
            "claude-haiku-4-5",
            "claude-haiku-4-5-20251001",
            "global.anthropic.claude-haiku-4-5-20251001-v1:0",
        ],
        regional: &[
            "claude-haiku-4-5@20251001",
            "anthropic.claude-haiku-4-5",
            "anthropic.claude-haiku-4-5-20251001-v1:0",
            "us.anthropic.claude-haiku-4-5-20251001-v1:0",
            "eu.anthropic.claude-haiku-4-5-20251001-v1:0",
        ],
        long: None,
        floor: (Some(4096), Some(4096)),
    },
];

/// The Gemini API, by the bare id it takes (its OpenAI-compatible endpoint
/// takes `model: "gemini-4-carbon"`): micro-USD per Mtok, `(id, base,
/// long-prompt tier)`, each `(input, output, cached input)`, the Standard tier.
///
/// Rates: <https://ai.google.dev/gemini-api/docs/pricing>, which redirects to
/// <https://aistudio.google.com/docs/pricing>, read 2026-11-23 and again
/// 2026-12-09. Which ids the API still serves and where it sends the rest:
/// <https://aistudio.google.com/docs/deprecations> (the redirect target of
/// `ai.google.dev/gemini-api/docs/deprecations`), read in full 2026-12-09.
/// No cache-write charge: caching is implicit, so both write columns are the
/// input rate.
///
/// - **Gemini 4.** Carbon and Argon are 4.00 / 20.00 / 0.20 since 2026-12-01
///   (2.00 / 10.00 / 0.10 through 2026-11-30, the rate these rows held until
///   2026-12-09, a week after it ended: those calls were priced at half the
///   bill). From 2026-12-15 the API serves `gemini-4-argon` with Carbon, at
///   Carbon's rate, which is the same rate.
/// - **Rerouted ids are priced at the replacement's rate**, which is what the
///   page says they are billed at: `gemini-2.5-pro` is served by
///   `gemini-3.8-flash` "at Gemini 3.8 Flash rates" and `gemini-2.5-flash` by
///   `gemini-3.5-flash-lite`, both since 2026-12-01; `gemini-3.7-flash` by
///   `gemini-3.8-flash` and `gemini-3.5-flash` by `gemini-3.6-flash`, with no
///   shutdown date. Until 2026-12-09 none of these ids had a row and each was
///   priced at the 15 / 75 fallback.
/// - **Gemini 3.6 and 3.8 Flash** list 0.75 / 3.75 / 0.075 "through December
///   31, 2026" and 1.50 / 7.50 / 0.15 "starting January 1, 2027". `@decided
///   2026-11-23`: a row carries the price in effect today, and a dated change
///   is a later edit on its date; so these rows are the 0.75 rate.
/// - **Gemini 3.1 Pro Preview** has the 200K tier Vertex AI lists.
/// - **Modality.** Rows price text input; an audio prompt on 3.1 Flash-Lite
///   (0.50) or 2.5 Flash-Lite (0.30) is under-charged, the operator file's job.
const GEMINI_API: &[(&str, GeminiRate, Option<GeminiRate>)] = &[
    ("gemini-4-carbon", (4_000_000, 20_000_000, 200_000), None),
    ("gemini-4-argon", (4_000_000, 20_000_000, 200_000), None),
    ("gemini-4-neon", (3_000_000, 15_000_000, 150_000), None),
    ("gemini-4-hydrogen", (1_500_000, 7_500_000, 75_000), None),
    ("gemini-3.8-flash", (750_000, 3_750_000, 75_000), None),
    // Served by gemini-3.8-flash at its rate.
    ("gemini-3.7-flash", (750_000, 3_750_000, 75_000), None),
    ("gemini-3.6-flash", (750_000, 3_750_000, 75_000), None),
    // Served by gemini-3.6-flash at its rate.
    ("gemini-3.5-flash", (750_000, 3_750_000, 75_000), None),
    ("gemini-3.5-flash-lite", (300_000, 2_500_000, 30_000), None),
    ("gemini-3.1-flash-lite", (250_000, 1_500_000, 25_000), None),
    (
        "gemini-3.1-pro-preview",
        (2_000_000, 12_000_000, 200_000),
        Some((4_000_000, 18_000_000, 400_000)),
    ),
    // Served by gemini-3.8-flash at its rate since 2026-12-01.
    ("gemini-2.5-pro", (750_000, 3_750_000, 75_000), None),
    // Served by gemini-3.5-flash-lite at its rate since 2026-12-01.
    ("gemini-2.5-flash", (300_000, 2_500_000, 30_000), None),
    ("gemini-2.5-flash-lite", (100_000, 400_000, 10_000), None),
];

/// A Gemini rate: input, output, cached input, micro-USD per Mtok.
type GeminiRate = (i64, i64, i64);

/// Gemini on Vertex AI, by the id Vertex AI's OpenAI-compatible endpoint
/// takes (`model: "google/<model id>"` on `.../endpoints/openapi/chat/completions`):
/// micro-USD per Mtok, `(id, base, long-prompt tier)`, each `(input, output,
/// cached input)`.
///
/// Rates: <https://cloud.google.com/vertex-ai/generative-ai/pricing>, which
/// redirects to
/// <https://cloud.google.com/gemini-enterprise-agent-platform/generative-ai/pricing>,
/// tables "Gemini 3" and "Gemini 2.5", the Standard tab, read 2026-10-08.
/// Which models are current: the "Model versions" page
/// (<https://cloud.google.com/vertex-ai/generative-ai/docs/learn/model-versions>,
/// read 2026-10-08), its stable and shorter-term tables; the `google/` id
/// form: "Access Gemini models using OpenAI libraries"
/// (<https://cloud.google.com/vertex-ai/generative-ai/docs/start/openai>),
/// read the same day. Gemini 2.5 Flash at 0.30 / 2.50 / 0.03 agrees with the
/// reading of 2026-10-07 that invariant 80 measured against.
///
/// How each row was chosen, all on the over-charging side (ADR-8):
/// - **Output** is the page's "Text output (response and reasoning)": Google
///   bills a thinking model's reasoning at the output rate (invariant 80).
/// - **Context-length tier.** Gemini 2.5 Pro and 3.1 Pro Preview have one
///   (2.5 Pro: 1.25 / 10.00 / 0.125 up to 200K input tokens, 2.50 / 15.00 /
///   0.25 above; the page says a query over 200K bills every token, output
///   included, at the higher rate). Since 2026-10-13 the row is the short rate
///   and the long one is the model's tier (invariant 99); until then the book
///   held one rate per model and the row was the higher tier.
/// - **Global and non-global.** The Gemini 3 rows list a "Global" rate and a
///   "Non-global" one 10 percent above it, in effect since 2026-07-01. The id
///   does not say which served the call (the location is in the URL), so the
///   row is the non-global rate, the rule invariant 79 applies to Claude on
///   the clouds. The Gemini 2.5 tables list one rate.
/// - **Introductory pricing.** Gemini 3.6, 3.7 and 3.8 Flash are "offered with
///   introductory pricing" of 0.75 / 3.75 through 2026-12-31 (0.825 / 4.125
///   non-global), "provided through 50% credits back on net spend"; the
///   standard 1.50 / 7.50 (1.65 / 8.25 non-global) applies from 2027-01-01.
///   The 3.8, 3.7 and 3.6 Flash rows carry both: the introductory rate here,
///   the standard one as a dated step in [`SCHEDULES`].
/// - **Modality.** Rows price text input. Where a model lists audio input
///   above text (2.5 Flash 1.00, 2.5 Flash-Lite 0.30, 3.1 Flash-Lite 0.55
///   non-global) an audio prompt is under-charged; that operator sets the rate
///   in `TOKENFUSE_PRICE_BOOK`.
/// - **Cache.** Google charges no cache-write fee (a cache is created at the
///   input rate, then stored by the hour, which the book cannot price), so
///   both write columns are the input rate, as the OpenAI rows do.
///
/// **Read again 2026-12-09.** Every Gemini 3 and 2.5 rate below is
/// unchanged on the page that day. Gemini 2.5 Pro, Flash and Flash-Lite were
/// retired on Vertex AI on 2026-10-20 (the "Model versions" page, read the
/// same day); their rows stay for calls made before that date.
///
/// Not here: Gemini 3 Flash Preview, whose output rate the page does not
/// show, the Live, image, text-to-speech and embedding models, the
/// retired Gemini 2.0 and 1.x models. The bare ids the Gemini API takes are
/// in [`GEMINI_API`].
const GEMINI: &[(&str, GeminiRate, Option<GeminiRate>)] = &[
    // Gemini 4, read 2026-12-09 (the page loaded through a plain HTTP fetch
    // that day; the tools that read it on 2026-11-23 got an empty body), the
    // "Non-global" rate for the reason above: Carbon and Argon 4.00 / 20.00 /
    // 0.20 global, 4.40 / 22.00 / 0.22 non-global since 2026-12-01; Neon 3.00
    // / 15.00 / 0.15, 3.30 / 16.50 / 0.165; Hydrogen 1.50 / 7.50 / 0.075, 1.65
    // / 8.25 / 0.0825. Their cache-write fee is "effective January 12, 2027",
    // so until then the write columns are the input rate.
    (
        "google/gemini-4-carbon",
        (4_400_000, 22_000_000, 220_000),
        None,
    ),
    (
        "google/gemini-4-argon",
        (4_400_000, 22_000_000, 220_000),
        None,
    ),
    (
        "google/gemini-4-neon",
        (3_300_000, 16_500_000, 165_000),
        None,
    ),
    (
        "google/gemini-4-hydrogen",
        (1_650_000, 8_250_000, 82_500),
        None,
    ),
    // Gemini 3.8 Flash: introductory 0.75 / 3.75, cached 0.075 global,
    // 0.825 / 4.125 / 0.0825 non-global, through 2026-12-31; the standard
    // rate from 2027-01-01 is its step in SCHEDULES.
    (
        "google/gemini-3.8-flash",
        (825_000, 4_125_000, 82_500),
        None,
    ),
    // Gemini 3.8 Flash Cyber: as 3.8 Flash's standard rate.
    (
        "google/gemini-3.8-flash-cyber",
        (1_650_000, 8_250_000, 165_000),
        None,
    ),
    // Gemini 3.7 Flash and 3.6 Flash: as 3.8 Flash, with the same step.
    (
        "google/gemini-3.7-flash",
        (825_000, 4_125_000, 82_500),
        None,
    ),
    (
        "google/gemini-3.6-flash",
        (825_000, 4_125_000, 82_500),
        None,
    ),
    // Gemini 3.5 Flash: 1.50 / 9.00, cached 0.15 global; 1.65 / 9.90 / 0.165.
    (
        "google/gemini-3.5-flash",
        (1_650_000, 9_900_000, 165_000),
        None,
    ),
    // Gemini 3.5 Flash-Lite: 0.30 / 2.50 / 0.03 global; 0.33 / 2.75 / 0.033.
    (
        "google/gemini-3.5-flash-lite",
        (330_000, 2_750_000, 33_000),
        None,
    ),
    // Gemini 3.1 Flash-Lite, text input: 0.25 / 1.50 / 0.025 global;
    // 0.275 / 1.65 / 0.0275 non-global.
    (
        "google/gemini-3.1-flash-lite",
        (275_000, 1_650_000, 27_500),
        None,
    ),
    // Gemini 3.1 Pro Preview (model id `gemini-3.1-pro-preview`, its page
    // <https://cloud.google.com/vertex-ai/generative-ai/docs/models/gemini/3-1-pro>),
    // read 2026-10-13. The page lists a Global row only, so that is the row:
    // <= 200K 2.00 / 12.00, cached 0.20; > 200K 4.00 / 18.00, cached 0.40.
    (
        "google/gemini-3.1-pro-preview",
        (2_000_000, 12_000_000, 200_000),
        Some((4_000_000, 18_000_000, 400_000)),
    ),
    // Gemini 2.5 Pro: <= 200K 1.25 / 10.00, cached 0.125; > 200K 2.50 /
    // 15.00, cached 0.25 (until 2026-10-13 the row was the > 200K rate alone).
    (
        "google/gemini-2.5-pro",
        (1_250_000, 10_000_000, 125_000),
        Some((2_500_000, 15_000_000, 250_000)),
    ),
    // Gemini 2.5 Flash, text input: 0.30 / 2.50, cached 0.03 (one tier).
    (
        "google/gemini-2.5-flash",
        (300_000, 2_500_000, 30_000),
        None,
    ),
    // Gemini 2.5 Flash-Lite, text input: 0.10 / 0.40, cached 0.01.
    (
        "google/gemini-2.5-flash-lite",
        (100_000, 400_000, 10_000),
        None,
    ),
];

/// Google's prompt-length threshold: "If a query input context is longer than
/// 200K tokens, all tokens (input and output) are charged at long context
/// rates." K read as 1000.
const GEMINI_LONG_ABOVE: u64 = 200_000;

/// Five columns in micro-USD per Mtok: input, output, cache read, 5-minute
/// cache write, 1-hour cache write.
type Rates = (i64, i64, i64, i64, i64);

/// OpenAI, Standard tier: `(id, short context, long context)`, the long rate
/// for a prompt above [`OPENAI_LONG_ABOVE`] input tokens.
///
/// Rates: <https://developers.openai.com/api/docs/pricing> (its markdown twin
/// at `.md`), read 2026-10-13; cache writes:
/// <https://developers.openai.com/api/docs/guides/prompt-caching> ("cache
/// writes on GPT-5.6 and later cost 1.25x input"). OpenAI has no 1-hour cache
/// tier, so the 1-hour column is the write rate; where the page shows "-" for
/// cache writes there is no write fee and the write rate is the input rate.
/// The page's regional-processing (data residency) uplift, +10 percent for
/// models released on or after 2026-03-05, is opt-in and not in the id, so it
/// is the operator file's job. Until 2026-12-09 gpt-5.6-sol was the table's
/// 4 / 20 of 2026-10-13 beside a promotional note naming no rate; the page read
/// that day lists 5.00 / 30.00, cached 0.50, 30m write 6.25, and 10 / 45 / 1.00
/// / 12.50 above 272K, so the row is that (it had been under-charging by a
/// fifth on input and a third on output). Every OpenAI rate below was
/// re-confirmed on 2026-12-24.
const OPENAI: &[(&str, Rates, Option<Rates>)] = &[
    (
        "gpt-6-astra",
        (10_000_000, 50_000_000, 1_000_000, 12_500_000, 12_500_000),
        Some((20_000_000, 75_000_000, 2_000_000, 25_000_000, 25_000_000)),
    ),
    (
        "gpt-6.1-sol",
        (2_000_000, 10_000_000, 100_000, 2_500_000, 2_500_000),
        Some((4_000_000, 15_000_000, 200_000, 5_000_000, 5_000_000)),
    ),
    // Read 2026-10-28: 1.00 / 5.00, cached 0.05, 30m write 1.25; over 272K
    // 2.00 / 7.50, cached 0.10, 30m write 2.50. The page's "12h write" column
    // (2.50, and 5.00 over 272K) is not the 1-hour column here, as for every
    // row above: see the note on this table.
    (
        "gpt-6.1-terra",
        (1_000_000, 5_000_000, 50_000, 1_250_000, 1_250_000),
        Some((2_000_000, 7_500_000, 100_000, 2_500_000, 2_500_000)),
    ),
    // Standard tier, read 2026-12-24: gpt-6.3-astra and gpt-6.2-astra 8 / 40,
    // cached 0.40, 30m write 10; gpt-6.2-sol 2 / 10, cached 0.10, 30m write
    // 2.50. Over 272K twice the input side and 1.5 times the output: 16 / 60 /
    // 0.80 / 20 and 4 / 15 / 0.20 / 5. When the rows were added (2026-11-22,
    // 2026-12-13) the page stated no prompt-length tier for them, so until
    // 2026-12-24 a longer prompt was charged at half its input rate.
    (
        "gpt-6.3-astra",
        (8_000_000, 40_000_000, 400_000, 10_000_000, 10_000_000),
        Some((16_000_000, 60_000_000, 800_000, 20_000_000, 20_000_000)),
    ),
    (
        "gpt-6.2-astra",
        (8_000_000, 40_000_000, 400_000, 10_000_000, 10_000_000),
        Some((16_000_000, 60_000_000, 800_000, 20_000_000, 20_000_000)),
    ),
    (
        "gpt-6.2-sol",
        (2_000_000, 10_000_000, 100_000, 2_500_000, 2_500_000),
        Some((4_000_000, 15_000_000, 200_000, 5_000_000, 5_000_000)),
    ),
    (
        "gpt-6-sol",
        (2_000_000, 10_000_000, 200_000, 2_500_000, 2_500_000),
        Some((4_000_000, 15_000_000, 400_000, 5_000_000, 5_000_000)),
    ),
    (
        "gpt-6-luna",
        (100_000, 500_000, 10_000, 125_000, 125_000),
        Some((200_000, 750_000, 20_000, 250_000, 250_000)),
    ),
    (
        "gpt-5.6-sol",
        (5_000_000, 30_000_000, 500_000, 6_250_000, 6_250_000),
        Some((10_000_000, 45_000_000, 1_000_000, 12_500_000, 12_500_000)),
    ),
    (
        "gpt-5.6-terra",
        (2_000_000, 12_000_000, 200_000, 2_500_000, 2_500_000),
        Some((4_000_000, 18_000_000, 400_000, 5_000_000, 5_000_000)),
    ),
    (
        "gpt-5.6-luna",
        (200_000, 1_200_000, 20_000, 250_000, 250_000),
        Some((400_000, 1_800_000, 40_000, 500_000, 500_000)),
    ),
    (
        "gpt-5.5",
        (5_000_000, 30_000_000, 500_000, 5_000_000, 5_000_000),
        Some((10_000_000, 45_000_000, 1_000_000, 10_000_000, 10_000_000)),
    ),
    (
        "gpt-5.4",
        (2_500_000, 15_000_000, 250_000, 2_500_000, 2_500_000),
        Some((5_000_000, 22_500_000, 500_000, 5_000_000, 5_000_000)),
    ),
    // No long tier listed.
    (
        "gpt-5.4-mini",
        (750_000, 4_500_000, 75_000, 750_000, 750_000),
        None,
    ),
    // Re-confirmed unchanged on 2026-10-13: 2.50 / 10.00, cached 1.25.
    (
        "gpt-4o",
        (2_500_000, 10_000_000, 1_250_000, 2_500_000, 2_500_000),
        None,
    ),
    // 0.15 / 0.60, cached 0.075.
    (
        "gpt-4o-mini",
        (150_000, 600_000, 75_000, 150_000, 150_000),
        None,
    ),
    // The GPT-4.1 family, read 2026-10-14 from the same page: 2.00 / 8.00,
    // cached 0.50; mini 0.40 / 1.60, cached 0.10; nano 0.10 / 0.40, cached
    // 0.025. Cache writes "-", so the write columns are the input rate. No
    // long tier listed. Invariant 107.
    (
        "gpt-4.1",
        (2_000_000, 8_000_000, 500_000, 2_000_000, 2_000_000),
        None,
    ),
    (
        "gpt-4.1-mini",
        (400_000, 1_600_000, 100_000, 400_000, 400_000),
        None,
    ),
    (
        "gpt-4.1-nano",
        (100_000, 400_000, 25_000, 100_000, 100_000),
        None,
    ),
    // 15.00 / 60.00, cached 7.50.
    (
        "o1",
        (15_000_000, 60_000_000, 7_500_000, 15_000_000, 15_000_000),
        None,
    ),
    // The models dearer than the book's fallback, read 2026-12-24: with no row
    // each was charged less than its bill. The pro models show no cached rate,
    // so a cache read is charged as input.
    (
        "gpt-5.5-pro",
        (30_000_000, 180_000_000, 30_000_000, 30_000_000, 30_000_000),
        Some((60_000_000, 270_000_000, 60_000_000, 60_000_000, 60_000_000)),
    ),
    (
        "gpt-5.4-pro",
        (30_000_000, 180_000_000, 30_000_000, 30_000_000, 30_000_000),
        Some((60_000_000, 270_000_000, 60_000_000, 60_000_000, 60_000_000)),
    ),
    (
        "gpt-5.2-pro",
        (21_000_000, 168_000_000, 21_000_000, 21_000_000, 21_000_000),
        None,
    ),
    (
        "gpt-6.2-cyber",
        (40_000_000, 200_000_000, 2_000_000, 50_000_000, 50_000_000),
        Some((80_000_000, 300_000_000, 4_000_000, 100_000_000, 100_000_000)),
    ),
    (
        "gpt-6-cyber",
        (20_000_000, 100_000_000, 2_000_000, 25_000_000, 25_000_000),
        Some((40_000_000, 150_000_000, 4_000_000, 50_000_000, 50_000_000)),
    ),
    // OpenAI shows no long rate for it; OpenRouter does, 25 / 112.50, and the
    // row holds that for both names.
    (
        "gpt-5.6-cyber",
        (12_500_000, 75_000_000, 1_250_000, 15_625_000, 15_625_000),
        Some((25_000_000, 112_500_000, 2_500_000, 31_250_000, 31_250_000)),
    ),
];

/// Ids OpenAI, OpenRouter or Bedrock sells at another [`OPENAI`] row's rates,
/// both prompt lengths, read 2026-12-24: `(id, the row, percent of its rates)`.
/// Here because a rate of theirs is above the fallback. OpenRouter's `:batch`
/// ids are half the pro models' rates.
///
/// The Rosalind, Law and Healthcare rates are promotional, by OpenAI's page
/// "at least through December 31, 2026" (GPT-6.3 Astra for Law through March 31,
/// 2027), and the page states no rate after that: read it again then.
const OPENAI_ALIASES: &[(&str, &str, i64)] = &[
    ("gpt-6-rosalind", "gpt-6-astra", 100),
    ("gpt-6-astra-law", "gpt-6-astra", 100),
    ("gpt-6-astra-healthcare", "gpt-6-astra", 100),
    ("gpt-6.2-astra-law", "gpt-6.2-astra", 100),
    ("gpt-6.2-astra-healthcare", "gpt-6.2-astra", 100),
    ("gpt-6.3-astra-law", "gpt-6.3-astra", 100),
    ("gpt-6.3-astra-healthcare", "gpt-6.3-astra", 100),
    ("openai/gpt-6-astra-pro", "gpt-6-astra", 100),
    ("openai/gpt-6.2-astra-pro", "gpt-6.2-astra", 100),
    ("openai/gpt-5.5-pro:batch", "gpt-5.5-pro", 50),
    ("openai/gpt-5.4-pro:batch", "gpt-5.4-pro", 50),
    ("openai/gpt-5.2-pro:batch", "gpt-5.2-pro", 50),
];

/// OpenAI's models on Bedrock: `(the name after "openai.", the [`OPENAI`] row
/// it is sold at, the geographies beside `us.` and `global.`)`.
///
/// Ids: each model's card in the Bedrock user guide. Rates: the
/// `AmazonBedrockFoundationModels` price files, read 2026-12-24. The `global.`
/// profile is OpenAI's own list; every other commercial id is list plus 10
/// percent, and GovCloud (`us-gov.`) list plus 35. A bare id is one region's
/// endpoint, so it is priced as the regional one. GPT-5.4 and GPT-5.5 have a
/// `global.` profile and no global price in the files, so theirs is the
/// regional one, the dearer.
const BEDROCK_OPENAI: &[(&str, &str, &[&str])] = &[
    ("gpt-6.3-astra", "gpt-6.3-astra", &[]),
    ("gpt-6.2-astra", "gpt-6.2-astra", &[]),
    ("gpt-6.2-sol", "gpt-6.2-sol", &[]),
    ("gpt-6.2-cyber", "gpt-6.2-cyber", &[]),
    ("gpt-6.1-sol", "gpt-6.1-sol", &[]),
    ("gpt-6.1-terra", "gpt-6.1-terra", &[]),
    ("gpt-6-astra", "gpt-6-astra", &[]),
    ("gpt-6-sol", "gpt-6-sol", &[]),
    ("gpt-6-luna", "gpt-6-luna", &[]),
    ("gpt-6-cyber", "gpt-6-cyber", &[]),
    ("gpt-daybreak-blue-6-sol", "gpt-6-sol", &[]),
    ("gpt-daybreak-blue-6-luna", "gpt-6-luna", &[]),
    ("gpt-daybreak-blue-5.6-sol", "gpt-5.6-sol", &[]),
    ("gpt-5.6-sol", "gpt-5.6-sol", &[]),
    ("gpt-5.6-terra", "gpt-5.6-terra", &["in.", "us-gov."]),
    ("gpt-5.6-luna", "gpt-5.6-luna", &["in.", "us-gov."]),
    ("gpt-5.6-cyber", "gpt-5.6-cyber", &["us-gov."]),
    ("gpt-5.5", "gpt-5.5", &[]),
    ("gpt-5.4", "gpt-5.4", &["us-gov."]),
];

/// The names in [`BEDROCK_OPENAI`] with no global price in Bedrock's files.
const BEDROCK_OPENAI_NO_GLOBAL: &[&str] = &["gpt-5.5", "gpt-5.4"];

/// The names in [`BEDROCK_OPENAI`] whose minimum cacheable prompt Bedrock's
/// prompt-caching page gives, 1,024 tokens for each (read 2026-12-24).
const BEDROCK_OPENAI_FLOOR_1024: &[&str] = &[
    "gpt-6.1-sol",
    "gpt-6-astra",
    "gpt-6-sol",
    "gpt-6-luna",
    "gpt-5.6-sol",
    "gpt-5.6-terra",
    "gpt-5.6-luna",
];

/// Every id [`BEDROCK_OPENAI`] prices, as `(id, its name, the row, percent of
/// the row's rates)`.
fn bedrock_openai_ids() -> Vec<(String, &'static str, &'static str, i64)> {
    let mut ids = Vec::new();
    for (name, row, more) in BEDROCK_OPENAI {
        let global = if BEDROCK_OPENAI_NO_GLOBAL.contains(name) {
            110
        } else {
            100
        };
        ids.push((format!("openai.{name}"), *name, *row, 110));
        ids.push((format!("us.openai.{name}"), *name, *row, 110));
        ids.push((format!("global.openai.{name}"), *name, *row, global));
        for geo in *more {
            let percent = if *geo == "us-gov." { 135 } else { 110 };
            ids.push((format!("{geo}openai.{name}"), *name, *row, percent));
        }
    }
    ids
}

/// `r` at `percent` of itself, rounded up.
fn scaled(r: Rates, percent: i64) -> Rates {
    let s = |v: i64| (v * percent + 99) / 100;
    (s(r.0), s(r.1), s(r.2), s(r.3), s(r.4))
}

/// OpenAI's prompt-length threshold, "long context (>272K input tokens)", K
/// read as 1000.
const OPENAI_LONG_ABOVE: u64 = 272_000;

/// The prefix OpenRouter names OpenAI's models with (`openai/gpt-4.1-mini`).
/// Every [`OPENAI`] id is also priced under it (invariant 107).
const OPENROUTER_OPENAI: &str = "openai/";

/// First-party APIs priced at their default (global) endpoint, one rate per
/// id, no write fee unless a column says so.
///
/// DeepSeek: <https://api-docs.deepseek.com/quick_start/pricing>, read
/// 2026-10-13. Off-peak is half of peak ("Peak hours are 01:00 - 04:00 and
/// 06:00 - 10:00 UTC, Monday through Friday, excluding Chinese public
/// holidays"); the book does not price by the clock, so the row is the PEAK
/// rate, the dearer. A cache miss is input, a hit is the cache read, and there
/// is no write fee. The legacy names `deepseek-v4-flash` and
/// `deepseek-v4-flash-vision-exp` "are still accepted ... billed at the Flash
/// price".
///
/// Moonshot: <https://platform.kimi.ai/docs/pricing/chat> (platform.moonshot.ai
/// redirects there), read 2026-10-13: cache write 3.00 for the 5-minute TTL and
/// 6.00 for the 1-hour.
///
/// Z.ai: <https://docs.z.ai/guides/overview/pricing>, ids from
/// <https://docs.z.ai/guides/llm/glm-5.3> and `.../glm-5.1`, read 2026-10-13.
/// No write fee is shown, and cached-input storage is "Limited-time Free".
///
/// Not here: OpenRouter's `moonshotai/kimi-k3` and `z-ai/glm-5.3`, which
/// dozens of providers serve at rates up to six times apart; the book cannot
/// see which one answered, so those ids keep the fallback.
const FIRST_PARTY: &[(&str, Rates)] = &[
    // DeepSeek-V4.1-Flash, peak: miss 0.30, hit 0.006, output 1.20.
    (
        "deepseek-flash",
        (300_000, 1_200_000, 6_000, 300_000, 300_000),
    ),
    (
        "deepseek-v4-flash",
        (300_000, 1_200_000, 6_000, 300_000, 300_000),
    ),
    (
        "deepseek-v4-flash-vision-exp",
        (300_000, 1_200_000, 6_000, 300_000, 300_000),
    ),
    // DeepSeek-V4-Pro, peak: miss 1.32, hit 0.044, output 3.96.
    (
        "deepseek-v4-pro",
        (1_320_000, 3_960_000, 44_000, 1_320_000, 1_320_000),
    ),
    // Kimi K3: 3.00 / 15.00, cached 0.30, writes 3.00 / 6.00.
    (
        "kimi-k3",
        (3_000_000, 15_000_000, 300_000, 3_000_000, 6_000_000),
    ),
    // GLM-5.3 and GLM-5.1: 1.40 / 4.40, cached 0.26.
    (
        "glm-5.3",
        (1_400_000, 4_400_000, 260_000, 1_400_000, 1_400_000),
    ),
    (
        "glm-5.1",
        (1_400_000, 4_400_000, 260_000, 1_400_000, 1_400_000),
    ),
];

/// Amazon Bedrock in Europe (Frankfurt), eu-central-1, one rate per id.
///
/// From AWS's Price List offer file for the region,
/// <https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonBedrock/current/eu-central-1/index.json>,
/// publication 2026-12-04, read 2026-12-09 (the file quotes USD per 1K tokens;
/// the columns here are per Mtok). aws.amazon.com and docs.aws.amazon.com did
/// not resolve from the machine that read it, so the ids follow AWS's model-id
/// convention rather than a table.
///
/// - Nova 2 Lite: in-region (the bare id and the `eu.` profile) 0.429 /
///   3.597, cache read 0.10725, cache write 0.00; the `global.` profile
///   (`...-cross-region-global` SKUs) 0.39 / 3.27 / 0.0975 / 0.00.
/// - Nova Micro 0.046 / 0.184 / 0.0115, Nova Lite 0.078 / 0.312 / 0.0195,
///   Nova Pro 1.05 / 4.20 / 0.2625, each with a cache-write SKU at 0.00 in
///   the file, so a write costs nothing, as on Nova 2 Lite.
/// - gpt-oss-20b 0.09 / 0.40 and gpt-oss-120b 0.20 / 0.79, the same on the
///   Bedrock endpoint and the OpenAI-compatible one (`...-mantle-...-standard`
///   SKUs); no cache SKU, so both cache columns are the input rate.
///
/// An id that names no region is priced at Frankfurt's rate, which is above
/// us-east-1's; that it is above every region's is not proven. Nova 2 Pro and
/// Nova 2 Omni are sold in Frankfurt only through the global endpoint and are
/// not here. The Nova rows' cache floor is 1,000 tokens (a cache checkpoint
/// needs at least 1K tokens, at most 20K, on a 5-minute lifetime), from
/// Bedrock's prompt-caching page as a review of these rows read it on
/// 2026-12-09; gpt-oss names no minimum.
const BEDROCK_EU_CENTRAL_1: &[(&str, Rates)] = &[
    (
        "amazon.nova-2-lite-v1:0",
        (429_000, 3_597_000, 107_250, 0, 0),
    ),
    (
        "eu.amazon.nova-2-lite-v1:0",
        (429_000, 3_597_000, 107_250, 0, 0),
    ),
    (
        "global.amazon.nova-2-lite-v1:0",
        (390_000, 3_270_000, 97_500, 0, 0),
    ),
    ("amazon.nova-micro-v1:0", (46_000, 184_000, 11_500, 0, 0)),
    ("eu.amazon.nova-micro-v1:0", (46_000, 184_000, 11_500, 0, 0)),
    ("amazon.nova-lite-v1:0", (78_000, 312_000, 19_500, 0, 0)),
    ("eu.amazon.nova-lite-v1:0", (78_000, 312_000, 19_500, 0, 0)),
    (
        "amazon.nova-pro-v1:0",
        (1_050_000, 4_200_000, 262_500, 0, 0),
    ),
    (
        "eu.amazon.nova-pro-v1:0",
        (1_050_000, 4_200_000, 262_500, 0, 0),
    ),
    (
        "openai.gpt-oss-20b-1:0",
        (90_000, 400_000, 90_000, 90_000, 90_000),
    ),
    (
        "openai.gpt-oss-20b",
        (90_000, 400_000, 90_000, 90_000, 90_000),
    ),
    (
        "openai.gpt-oss-120b-1:0",
        (200_000, 790_000, 200_000, 200_000, 200_000),
    ),
    (
        "openai.gpt-oss-120b",
        (200_000, 790_000, 200_000, 200_000, 200_000),
    ),
];

/// Amazon Bedrock in the United States, the `us.` cross-Region profile of each
/// Nova model that has a bare row above.
///
/// From AWS's Price List offer files for us-east-1, us-east-2 and us-west-2,
/// `https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonBedrock/current/<region>/index.json`,
/// publication 2026-12-11, read 2026-12-16 (USD per 1K tokens in the file,
/// per Mtok here). A profile is charged at the price of the Region the call
/// is made from, and the three US Regions quote the same rate for every row
/// below, so one rate is the rate whichever of them the upstream is. Cache
/// write is 0.00 in the file, as in Frankfurt.
///
/// `eu.` is Frankfurt's above. `apac.` and `jp.` are NOT here: the offer files
/// of Tokyo, Seoul, Mumbai, Singapore and Sydney quote different rates for the
/// same model (Nova Lite input 0.063 to 0.081 per Mtok), so no one row is true
/// for the profile, and a call to it is charged the fallback rate and says so
/// (`x-fuse-price: fallback`).
const BEDROCK_US: &[(&str, Rates)] = &[
    (
        "us.amazon.nova-2-lite-v1:0",
        (330_000, 2_750_000, 82_500, 0, 0),
    ),
    ("us.amazon.nova-micro-v1:0", (35_000, 140_000, 8_750, 0, 0)),
    ("us.amazon.nova-lite-v1:0", (60_000, 240_000, 15_000, 0, 0)),
    (
        "us.amazon.nova-pro-v1:0",
        (800_000, 3_200_000, 200_000, 0, 0),
    ),
];

/// The minimum cacheable prompt of every Amazon Nova id on Bedrock (see
/// [`BEDROCK_EU_CENTRAL_1`]).
const BEDROCK_NOVA_CACHE_FLOOR: CacheFloor = CacheFloor::Tokens(1_000);

/// The minimum cacheable prompt (invariant 155) of every Gemini id in
/// [`GEMINI_API`] and [`GEMINI`], in tokens, as Google writes it. The Gemini
/// API caches 3.8 Flash below it: on 2026-12-10 every repeated prompt from
/// 2,540 tokens up, all but its last 2,030 to 2,041 tokens. The book keeps
/// the written figure; `tokenfuse cache-floor` prices the measured behaviour
/// (`cachefloor::implicit_cache`).
///
/// - **Gemini API**: <https://ai.google.dev/gemini-api/docs/caching>, which
///   redirects to <https://aistudio.google.com/docs/caching>, read 2026-12-09:
///   4,096 for Gemini 4 and Gemini 3 models, 2,048 for Gemini 2.5 ("Requests
///   need at least 4,096 input tokens on Gemini 4 and Gemini 3 models, or
///   2,048 tokens on Gemini 2.5 models"). An id the API reroutes is served by
///   a Gemini 3 model, so `gemini-2.5-pro` and `gemini-2.5-flash` carry 4,096:
///   a 2,900-token prompt to `gemini-2.5-pro` was cacheable until 2026-12-01
///   and has not been since.
/// - **Vertex AI**: <https://cloud.google.com/vertex-ai/generative-ai/docs/context-cache/context-cache-overview>
///   (redirects to `docs.cloud.google.com`), read 2026-12-09: 4,096 for Gemini
///   3 and 4, 6,144 for "Gemini 3.0 Flash Preview, 3.1 Pro Preview, 3.7 Flash,
///   and 3.8 Flash", 2,048 for the Gemini 2 family. 3.8 Flash Cyber is not
///   named; it is priced as 3.8 Flash and takes its higher floor.
const GEMINI_CACHE_FLOOR: &[(&str, u32)] = &[
    ("gemini-4-carbon", 4_096),
    ("gemini-4-argon", 4_096),
    ("gemini-4-neon", 4_096),
    ("gemini-4-hydrogen", 4_096),
    ("gemini-3.8-flash", 4_096),
    ("gemini-3.7-flash", 4_096),
    ("gemini-3.6-flash", 4_096),
    ("gemini-3.5-flash", 4_096),
    ("gemini-3.5-flash-lite", 4_096),
    ("gemini-3.1-flash-lite", 4_096),
    ("gemini-3.1-pro-preview", 4_096),
    ("gemini-2.5-pro", 4_096),
    ("gemini-2.5-flash", 4_096),
    ("gemini-2.5-flash-lite", 2_048),
    ("google/gemini-4-carbon", 4_096),
    ("google/gemini-4-argon", 4_096),
    ("google/gemini-4-neon", 4_096),
    ("google/gemini-4-hydrogen", 4_096),
    ("google/gemini-3.8-flash", 6_144),
    ("google/gemini-3.8-flash-cyber", 6_144),
    ("google/gemini-3.7-flash", 6_144),
    ("google/gemini-3.6-flash", 4_096),
    ("google/gemini-3.5-flash", 4_096),
    ("google/gemini-3.5-flash-lite", 4_096),
    ("google/gemini-3.1-flash-lite", 4_096),
    ("google/gemini-3.1-pro-preview", 6_144),
    ("google/gemini-2.5-pro", 2_048),
    ("google/gemini-2.5-flash", 2_048),
    ("google/gemini-2.5-flash-lite", 2_048),
];

/// The OpenAI ids with a stated minimum cacheable prompt of 1,024 tokens
/// (invariant 155): <https://developers.openai.com/api/docs/guides/prompt-caching>,
/// read 2026-12-09, "The minimum cacheable token length is 1,024 tokens for
/// GPT-5.6 and later and varies by request settings for earlier models." Every
/// other id in [`OPENAI`] is [`CacheFloor::NotStated`]; each carries the same
/// floor under its `openai/` name.
const OPENAI_CACHE_FLOOR_1024: &[&str] = &[
    "gpt-6-astra",
    "gpt-6.1-sol",
    "gpt-6.1-terra",
    "gpt-6.3-astra",
    "gpt-6.2-astra",
    "gpt-6.2-sol",
    "gpt-6-sol",
    "gpt-6-luna",
    "gpt-5.6-sol",
    "gpt-5.6-terra",
    "gpt-5.6-luna",
    "gpt-6.2-cyber",
    "gpt-6-cyber",
    "gpt-5.6-cyber",
];

/// A Claude id's cache floor on the platform the id reaches. Anthropic's
/// <https://platform.claude.com/docs/en/build-with-claude/prompt-caching>
/// (read 2026-12-09) states the minimum for the Claude API and Claude Models on
/// Google Cloud (Google managed), and sends Bedrock readers to
/// <https://docs.aws.amazon.com/bedrock/latest/userguide/prompt-caching.html>
/// (read the same day), whose table agrees except Opus 4.7 (2,048 against
/// 4,096 on Bedrock). A bare or prefixed Bedrock id (`anthropic.`,
/// `global.anthropic.`, `us.anthropic.` ...) takes Bedrock's; an OpenRouter id
/// (`anthropic/`), which may be served by either, takes the higher, so a
/// workload is never told it reaches a cache it may not; every other id
/// (the Claude API's and Google Cloud's) takes the Claude API's.
fn claude_floor(id: &str, (api, bedrock): (Option<u32>, Option<u32>)) -> CacheFloor {
    let floor = |n: Option<u32>| n.map_or(CacheFloor::NotStated, CacheFloor::Tokens);
    if id.starts_with("anthropic/") {
        floor(api).higher(floor(bedrock))
    } else if id.starts_with("anthropic.") || id.contains(".anthropic.") {
        floor(bedrock)
    } else {
        floor(api)
    }
}

/// A row from five integer columns.
fn rates(r: Rates) -> ModelPrice {
    ModelPrice {
        input_per_mtok: Microusd(r.0),
        output_per_mtok: Microusd(r.1),
        cache_read_per_mtok: Microusd(r.2),
        cache_write_per_mtok: Microusd(r.3),
        cache_write_1h_per_mtok: Microusd(r.4),
    }
}

/// A Gemini row: the two cache-write columns are the input rate (no write fee).
fn gemini(input: i64, output: i64, cached: i64) -> ModelPrice {
    ModelPrice {
        input_per_mtok: Microusd(input),
        output_per_mtok: Microusd(output),
        cache_read_per_mtok: Microusd(cached),
        cache_write_per_mtok: Microusd(input),
        cache_write_1h_per_mtok: Microusd(input),
    }
}

/// A regional or multi-region endpoint's rate: list plus 10 percent, in
/// integer micro-USD. Every list rate above, long-prompt tiers included
/// (Haiku 5.5's 0.01 and 0.125 are 10,000 and 125,000), is a whole multiple of
/// 10 micro-USD, so `* 11 / 10` is exact; the tests that write each figure out
/// by hand are what hold that.
fn regional(p: ModelPrice) -> ModelPrice {
    let up = |m: Microusd| Microusd(m.0 * 11 / 10);
    ModelPrice {
        input_per_mtok: up(p.input_per_mtok),
        output_per_mtok: up(p.output_per_mtok),
        cache_read_per_mtok: up(p.cache_read_per_mtok),
        cache_write_per_mtok: up(p.cache_write_per_mtok),
        cache_write_1h_per_mtok: up(p.cache_write_1h_per_mtok),
    }
}

/// The price book used by `tokenfuse serve`, before any `TOKENFUSE_PRICE_BOOK`
/// override. Illustrative generic entries, every Claude id in [`CLAUDE`],
/// every Gemini id in [`GEMINI_API`] and [`GEMINI`], every OpenAI id in [`OPENAI`] and every id
/// in [`FIRST_PARTY`], each with its long-prompt tier where the vendor lists
/// one, so common calls price exactly instead of falling back to the
/// conservative generic rate.
pub fn default_price_book() -> PriceBook {
    let mut book = PriceBook::new()
        // --- Illustrative generic entries (pre-existing; kept for callers that
        // pass a bare family name rather than a real provider model string). ---
        .with(
            "claude-sonnet",
            ModelPrice::per_mtok_usd(3.0, 15.0, 0.30, 3.75),
        )
        .with(
            "claude-haiku",
            ModelPrice::per_mtok_usd(0.80, 4.0, 0.08, 1.0),
        )
        .with(
            "gpt",
            ModelPrice::per_mtok_usd(2.5, 10.0, 0.25, 3.125).with_cache_write_1h_usd(3.125),
        )
        //
        // --- Conservative fallback for anything not listed (ADR-8): priced at
        // (a margin above) the most expensive known model, so an unrecognized
        // model never under-reserves. Opus 4.1's 15 / 75 is still sold on the
        // clouds; no base row is dearer in input or output. Two columns of two
        // rows exceed it (o1's cache read, gpt-6-astra's long tier), named in
        // `the_fallback_is_at_least_every_row_in_every_column`. ---
        .with_fallback(ModelPrice::per_mtok_usd(15.0, 75.0, 1.5, 18.75));
    // Anthropic. The 1M-token context window of the 4.6 generation and later
    // is priced at the standard rate except Haiku 5.5 (the pricing page, "Long
    // context pricing"); Sonnet 4.5's >200K tier is still not modeled here.
    for m in CLAUDE {
        let (i, o, r, w) = m.rate;
        let list = ModelPrice::per_mtok_usd(i, o, r, w);
        let long = m.long.map(|(above, (i, o, r, w))| LongContext {
            above_prompt_tokens: above,
            price: ModelPrice::per_mtok_usd(i, o, r, w),
        });
        for id in m.list {
            book.insert(*id, list);
            if let Some(t) = long {
                book.insert_long_context(id, t);
            }
        }
        for id in m.regional {
            book.insert(*id, regional(list));
            if let Some(t) = long {
                book.insert_long_context(
                    id,
                    LongContext {
                        above_prompt_tokens: t.above_prompt_tokens,
                        price: regional(t.price),
                    },
                );
            }
        }
        // After the rows: a floor is kept only for an id the book prices.
        for id in m.list.iter().chain(m.regional) {
            book.insert_cache_floor(id, claude_floor(id, m.floor));
        }
    }
    // Google, on the Gemini API (see `GEMINI_API`) and on Vertex AI's
    // OpenAI-compatible endpoint (see `GEMINI`).
    for (id, (i, o, r), long) in GEMINI_API.iter().chain(GEMINI) {
        book.insert(*id, gemini(*i, *o, *r));
        if let Some((i, o, r)) = long {
            book.insert_long_context(
                id,
                LongContext {
                    above_prompt_tokens: GEMINI_LONG_ABOVE,
                    price: gemini(*i, *o, *r),
                },
            );
        }
    }
    // OpenAI (see `OPENAI`), each id also under its OpenRouter name,
    // `openai/<id>` (invariant 107). Unlike `moonshotai/kimi-k3` and
    // `z-ai/glm-5.3`, which dozens of providers serve at rates up to six
    // times apart, an `openai/` id names OpenAI's own model sold at OpenAI's
    // list, so the vendor's row is the honest price. `@claude` 2026-10-14. An
    // `openai/` id with no bare row stays at the fallback: nothing here maps a
    // name the book does not know.
    for (id, base, long) in OPENAI {
        for name in [id.to_string(), format!("{OPENROUTER_OPENAI}{id}")] {
            book.insert(name.as_str(), rates(*base));
            if let Some(l) = long {
                book.insert_long_context(
                    name.as_str(),
                    LongContext {
                        above_prompt_tokens: OPENAI_LONG_ABOVE,
                        price: rates(*l),
                    },
                );
            }
        }
    }
    // The ids sold at another OpenAI row's rates (see `OPENAI_ALIASES`), and
    // OpenAI's models on Bedrock (see `BEDROCK_OPENAI`).
    let aliases = OPENAI_ALIASES
        .iter()
        .map(|(id, row, percent)| (id.to_string(), *row, *percent));
    let bedrock = bedrock_openai_ids()
        .into_iter()
        .map(|(id, _, row, percent)| (id, row, percent));
    for (id, row, percent) in aliases.chain(bedrock) {
        let (_, base, long) = OPENAI
            .iter()
            .find(|(o, _, _)| *o == row)
            .expect("an alias names an OPENAI row");
        book.insert(id.as_str(), rates(scaled(*base, percent)));
        if let Some(l) = long {
            book.insert_long_context(
                id.as_str(),
                LongContext {
                    above_prompt_tokens: OPENAI_LONG_ABOVE,
                    price: rates(scaled(*l, percent)),
                },
            );
        }
    }
    // DeepSeek, Moonshot, Z.ai (see `FIRST_PARTY`).
    for (id, r) in FIRST_PARTY {
        book.insert(*id, rates(*r));
    }
    // Amazon Bedrock in eu-central-1 (see `BEDROCK_EU_CENTRAL_1`).
    for (id, r) in BEDROCK_EU_CENTRAL_1.iter().chain(BEDROCK_US) {
        book.insert(*id, rates(*r));
    }
    insert_cache_floors(&mut book);
    insert_lifecycles(&mut book);
    insert_schedules(&mut book);
    book
}

/// What a vendor does with a retired id, as [`RETIREMENTS`] writes it.
enum Then {
    /// The vendor serves the id with this model and bills its price.
    ServedBy(&'static str),
    /// The vendor refuses the id (404); the recommended replacement, if any.
    Refused(Option<&'static str>),
}

/// Every retirement a vendor has announced for an id the book prices
/// (invariant 156), read 2026-12-09 and again, in full, on 2026-12-10 (the
/// pages of [`PLATFORMS`]). `None` for the date is a retirement already in
/// effect when it was read; a date is the vendor's earliest ("no earlier
/// than"). Every other row is [`Lifecycle::NotAnnounced`].
///
/// - **Gemini API** (<https://aistudio.google.com/docs/deprecations>): it
///   reroutes a retired id to its replacement and bills the replacement's
///   price. `gemini-2.5-pro` and `gemini-2.5-flash` were shut down on
///   2026-12-01; their rows already carry the replacement's rate, so the step
///   changes the figure only through the replacement's own dated price.
///   A project created after the shutdown is not rerouted: on 2026-12-10 a
///   new project's call to `gemini-2.5-pro` got HTTP 404, "no longer
///   available to new users", naming `gemini-3.8-flash`
///   (`@measured Gemini API, one new project, 2026-12-10`). The book prices
///   the reroute an older project gets, the dearer of the two outcomes; a
///   refused call bills nothing.
///   `gemini-3.1-flash-lite` is a shutdown, not a reroute: once shut down,
///   "it is completely turned off" (from 2027-05-07), with `gemini-3.5-flash-lite` the
///   recommended replacement (until 2026-12-10 the book had it served by
///   3.5 Flash-Lite).
/// - **Vertex AI** (`google/` ids, Google Cloud's model-versions page): a
///   retired model is refused. Gemini 2.5 Pro, Flash and Flash-Lite since
///   2026-10-20; 3.6 and 3.7 Flash from 2027-01-28, replacement Gemini 4
///   Hydrogen.
/// - **OpenAI** (<https://developers.openai.com/api/docs/deprecations>): a
///   shut-down model is refused. `o1` and `gpt-4.1-nano` were shut down on
///   2026-10-23 with `gpt-5.6-sol` and `gpt-5.6-luna` the listed
///   replacements.
/// - **OpenRouter** (<https://openrouter.ai/api/v1/models>) publishes an
///   `expiration_date` per id: `null` for every `openai/` and `anthropic/` id
///   the book prices, so those are not announced, even where OpenAI or
///   Anthropic has retired the model (`openai/gpt-4.1-nano` is still listed).
///   `openai/o1` is not in the catalogue, so OpenRouter no longer serves it;
///   it published no date, so the retirement is in effect, and the
///   replacement is OpenAI's.
/// - **Anthropic** (<https://platform.claude.com/docs/en/about-claude/model-deprecations>):
///   a retired model answers 404 on the Claude API. Sonnet 4.5 retired on
///   2026-11-30 with `claude-sonnet-5-6` the replacement; Opus 4.5 retires on
///   2027-01-22 with `claude-opus-5-6` (or 5.5, for an account that cannot meet
///   5.6's data-retention requirement). Read again 2026-12-24. These dates
///   hold on the platforms Anthropic operates; Bedrock and Google Cloud set their own.
/// - **Google Cloud** (Google-managed Claude, the `@`-dated ids,
///   <https://docs.cloud.google.com/gemini/platform/models/deprecations/partner-models>):
///   Opus 4.5 shuts down on 2027-01-22 (Google names no replacement); Sonnet
///   4.5 shut down on 2026-12-08, recommended replacement Claude Sonnet 4.6.
/// - **Bedrock** (<https://docs.aws.amazon.com/bedrock/latest/userguide/model-lifecycle-legacy.html>):
///   after the EOL date requests fail. Sonnet 4.5 reaches EOL on 2027-04-08
///   and Opus 4.5 on 2027-05-23 in the commercial regions, eu-central-1
///   among them, whose rate the rows carry (us-gov dates are later). Bedrock
///   names no replacement; each row's is the 5.5 model under the same profile
///   prefix, because the 5.6 models have no `eu.` or `jp.` profile. The page
///   also says that from public extended access (2027-01-08 for Sonnet 4.5, 2027-02-23 for Opus 4.5) "pricing may
///   increase as set by the model provider"; no figure is published, so the
///   schedule stays not announced.
const RETIREMENTS: &[(&str, Option<Day>, Then)] = &[
    (
        "gemini-2.5-pro",
        Some(Day::new(2026, 12, 1)),
        Then::ServedBy("gemini-3.8-flash"),
    ),
    (
        "gemini-2.5-flash",
        Some(Day::new(2026, 12, 1)),
        Then::ServedBy("gemini-3.5-flash-lite"),
    ),
    ("gemini-3.7-flash", None, Then::ServedBy("gemini-3.8-flash")),
    ("gemini-3.5-flash", None, Then::ServedBy("gemini-3.6-flash")),
    (
        "gemini-3.1-flash-lite",
        Some(Day::new(2027, 5, 7)),
        Then::Refused(Some("gemini-3.5-flash-lite")),
    ),
    (
        "gemini-4-argon",
        Some(Day::new(2026, 12, 15)),
        Then::ServedBy("gemini-4-carbon"),
    ),
    (
        "google/gemini-2.5-pro",
        Some(Day::new(2026, 10, 20)),
        Then::Refused(Some("google/gemini-3.8-flash")),
    ),
    (
        "google/gemini-2.5-flash",
        Some(Day::new(2026, 10, 20)),
        Then::Refused(Some("google/gemini-3.5-flash")),
    ),
    (
        "google/gemini-2.5-flash-lite",
        Some(Day::new(2026, 10, 20)),
        Then::Refused(Some("google/gemini-3.5-flash-lite")),
    ),
    (
        "google/gemini-3.6-flash",
        Some(Day::new(2027, 1, 28)),
        Then::Refused(Some("google/gemini-4-hydrogen")),
    ),
    (
        "google/gemini-3.7-flash",
        Some(Day::new(2027, 1, 28)),
        Then::Refused(Some("google/gemini-4-hydrogen")),
    ),
    (
        "gpt-4o",
        Some(Day::new(2027, 1, 14)),
        Then::Refused(Some("gpt-6-luna")),
    ),
    (
        "gpt-4o-mini",
        Some(Day::new(2027, 1, 14)),
        Then::Refused(Some("gpt-6-luna")),
    ),
    (
        "gpt-4.1",
        Some(Day::new(2027, 1, 14)),
        Then::Refused(Some("gpt-6-luna")),
    ),
    (
        "gpt-4.1-mini",
        Some(Day::new(2027, 1, 14)),
        Then::Refused(Some("gpt-6-luna")),
    ),
    (
        "o1",
        Some(Day::new(2026, 10, 23)),
        Then::Refused(Some("gpt-5.6-sol")),
    ),
    (
        "gpt-4.1-nano",
        Some(Day::new(2026, 10, 23)),
        Then::Refused(Some("gpt-5.6-luna")),
    ),
    ("openai/o1", None, Then::Refused(Some("openai/gpt-5.6-sol"))),
    (
        "claude-opus-4-5",
        Some(Day::new(2027, 1, 22)),
        Then::Refused(Some("claude-opus-5-6")),
    ),
    (
        "claude-opus-4-5-20251101",
        Some(Day::new(2027, 1, 22)),
        Then::Refused(Some("claude-opus-5-6")),
    ),
    (
        "claude-sonnet-4-5",
        Some(Day::new(2026, 11, 30)),
        Then::Refused(Some("claude-sonnet-5-6")),
    ),
    (
        "claude-sonnet-4-5-20250929",
        Some(Day::new(2026, 11, 30)),
        Then::Refused(Some("claude-sonnet-5-6")),
    ),
    (
        "claude-opus-4-5@20251101",
        Some(Day::new(2027, 1, 22)),
        Then::Refused(None),
    ),
    (
        "claude-sonnet-4-5@20250929",
        Some(Day::new(2026, 12, 8)),
        Then::Refused(Some("claude-sonnet-4-6")),
    ),
    (
        "anthropic.claude-sonnet-4-5-20250929-v1:0",
        Some(Day::new(2027, 4, 8)),
        Then::Refused(Some("anthropic.claude-sonnet-5-5")),
    ),
    (
        "eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
        Some(Day::new(2027, 4, 8)),
        Then::Refused(Some("eu.anthropic.claude-sonnet-5-5")),
    ),
    (
        "global.anthropic.claude-sonnet-4-5-20250929-v1:0",
        Some(Day::new(2027, 4, 8)),
        Then::Refused(Some("global.anthropic.claude-sonnet-5-5")),
    ),
    (
        "jp.anthropic.claude-sonnet-4-5-20250929-v1:0",
        Some(Day::new(2027, 4, 8)),
        Then::Refused(Some("jp.anthropic.claude-sonnet-5-5")),
    ),
    (
        "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
        Some(Day::new(2027, 4, 8)),
        Then::Refused(Some("us.anthropic.claude-sonnet-5-5")),
    ),
    (
        "anthropic.claude-opus-4-5-20251101-v1:0",
        Some(Day::new(2027, 5, 23)),
        Then::Refused(Some("anthropic.claude-opus-5-5")),
    ),
    (
        "eu.anthropic.claude-opus-4-5-20251101-v1:0",
        Some(Day::new(2027, 5, 23)),
        Then::Refused(Some("eu.anthropic.claude-opus-5-5")),
    ),
    (
        "global.anthropic.claude-opus-4-5-20251101-v1:0",
        Some(Day::new(2027, 5, 23)),
        Then::Refused(Some("global.anthropic.claude-opus-5-5")),
    ),
    (
        "us.anthropic.claude-opus-4-5-20251101-v1:0",
        Some(Day::new(2027, 5, 23)),
        Then::Refused(Some("us.anthropic.claude-opus-5-5")),
    ),
];

/// Every dated price change a vendor has announced for an id the book prices
/// (invariant 157), read 2026-12-09: `(id, from, input, output, cache read,
/// cache write, 1-hour write)` per Mtok in micro-USD. Every other row's
/// schedule is [`Schedule::NotAnnounced`].
///
/// `@decided 2026-12-09`: a row carries its price on each date, not only the
/// price of today. This replaces the rule of 2026-11-23 that a row holds
/// today's price and is edited on the day it changes; the edit on the day was
/// missed once already (the Gemini 4 rows of PR 0 still held a promotion a
/// week after it ended). For the Gemini API rows it also replaces the choice
/// of invariant 99's decision 2 to carry the dearer of two dated rates: the
/// introductory rate is the price until its date, and the standard rate the
/// price after it.
///
/// `@decided 2026-12-10`: Vertex AI's Gemini 3.8, 3.7 and 3.6 Flash carry
/// both dated prices its page lists, the introductory one through 2026-12-31
/// and the standard one from 2027-01-01, each read from that page. This
/// replaces the choice of 2026-12-09 to hold Vertex AI's 3.x Flash at the
/// standard rate because the introductory one is paid as a credit; 3.6 Flash
/// follows 3.8 and 3.7 by the same decision.
///
/// - **Gemini API** (<https://aistudio.google.com/docs/pricing>):
///   `gemini-3.8-flash` and `gemini-3.6-flash` 0.75 / 3.75 / 0.075 to
///   2026-12-31, 1.50 / 7.50 / 0.15 from 2027-01-01. The ids rerouted to them
///   (2.5 Pro, 3.7 Flash to 3.8; 3.5 Flash to 3.6) follow through their
///   lifecycle.
/// - **Vertex AI** (`google/`, non-global,
///   <https://cloud.google.com/vertex-ai/generative-ai/pricing>, read
///   2026-12-10): `google/gemini-3.8-flash`, `google/gemini-3.7-flash` and
///   `google/gemini-3.6-flash` 0.825 / 4.125 / 0.0825 through 2026-12-31, 1.65 / 8.25 / 0.165 from
///   2027-01-01 (0.75 and 1.50 a Mtok in global). Gemini 4 Neon's cache write
///   4.125 and Hydrogen's 2.0625 from 2027-01-12 (3.75 and 1.875 global);
///   until then no write fee is listed and a write is priced at the input
///   rate.
const SCHEDULES: &[(&str, Day, Rates)] = &[
    (
        "gemini-3.8-flash",
        Day::new(2027, 1, 1),
        (1_500_000, 7_500_000, 150_000, 1_500_000, 1_500_000),
    ),
    (
        "gemini-3.6-flash",
        Day::new(2027, 1, 1),
        (1_500_000, 7_500_000, 150_000, 1_500_000, 1_500_000),
    ),
    (
        "google/gemini-3.8-flash",
        Day::new(2027, 1, 1),
        (1_650_000, 8_250_000, 165_000, 1_650_000, 1_650_000),
    ),
    (
        "google/gemini-3.7-flash",
        Day::new(2027, 1, 1),
        (1_650_000, 8_250_000, 165_000, 1_650_000, 1_650_000),
    ),
    (
        "google/gemini-3.6-flash",
        Day::new(2027, 1, 1),
        (1_650_000, 8_250_000, 165_000, 1_650_000, 1_650_000),
    ),
    (
        "google/gemini-4-neon",
        Day::new(2027, 1, 12),
        (3_300_000, 16_500_000, 165_000, 4_125_000, 4_125_000),
    ),
    (
        "google/gemini-4-hydrogen",
        Day::new(2027, 1, 12),
        (1_650_000, 8_250_000, 82_500, 2_062_500, 2_062_500),
    ),
];

/// Every row's schedule (invariant 157): [`SCHEDULES`] where a vendor has
/// announced a change, [`Schedule::NotAnnounced`] for the rest.
/// `every_row_in_the_shipped_book_has_a_schedule` holds that none is left
/// without one.
fn insert_schedules(book: &mut PriceBook) {
    let ids: Vec<String> = book
        .entries()
        .into_iter()
        .map(|(id, _)| id.to_string())
        .collect();
    for id in &ids {
        book.insert_schedule(id, Schedule::NotAnnounced);
    }
    for id in &ids {
        let steps: Vec<PriceStep> = SCHEDULES
            .iter()
            .filter(|(s, _, _)| s == id)
            .map(|(_, from, r)| PriceStep {
                from: *from,
                price: rates(*r),
                long: None,
            })
            .collect();
        // A scheduled id whose row has a long-prompt tier needs a step that
        // names one; the core refuses it otherwise, and the shipped book must
        // not start with a schedule silently missing.
        if !steps.is_empty() {
            assert!(
                book.insert_schedule(id, Schedule::Steps(steps)),
                "SCHEDULES row for {id} was refused: a date named twice, or a step with no long-prompt tier on a row that has one"
            );
        }
    }
}

/// Every row's lifecycle (invariant 156): [`RETIREMENTS`] where a vendor has
/// announced one, [`Lifecycle::NotAnnounced`] for the rest.
/// `every_row_in_the_shipped_book_has_a_lifecycle` holds that none is left
/// without one.
fn insert_lifecycles(book: &mut PriceBook) {
    let ids: Vec<String> = book
        .entries()
        .into_iter()
        .map(|(id, _)| id.to_string())
        .collect();
    for id in &ids {
        book.insert_lifecycle(id, Lifecycle::NotAnnounced);
    }
    for (id, on, then) in RETIREMENTS {
        let (then, replacement) = match then {
            Then::ServedBy(t) => (AfterRetirement::ServedBy(t.to_string()), None),
            Then::Refused(r) => (AfterRetirement::Refused, r.map(str::to_string)),
        };
        book.insert_lifecycle(
            id,
            Lifecycle::Retires(Retirement {
                on: *on,
                then,
                replacement,
            }),
        );
    }
}

/// Every row's cache floor (invariant 155). Claude's are set in the loop that
/// writes its rows; this sets the rest. DeepSeek
/// (<https://api-docs.deepseek.com/guides/kv_cache>), Moonshot
/// (<https://platform.kimi.ai/docs/guide/use-context-caching-feature-of-kimi-api>)
/// and Z.ai (<https://docs.z.ai/guides/capabilities/cache>), read 2026-12-09,
/// cache automatically and name no minimum length, and the illustrative
/// generic rows name no platform, so all of those are
/// [`CacheFloor::NotStated`]. `every_row_in_the_shipped_book_has_a_cache_floor`
/// holds that no row is left without one.
fn insert_cache_floors(book: &mut PriceBook) {
    for (id, n) in GEMINI_CACHE_FLOOR {
        book.insert_cache_floor(id, CacheFloor::Tokens(*n));
    }
    for (id, _, _) in OPENAI {
        let floor = if OPENAI_CACHE_FLOOR_1024.contains(id) {
            CacheFloor::Tokens(1_024)
        } else {
            CacheFloor::NotStated
        };
        book.insert_cache_floor(id, floor);
        book.insert_cache_floor(&format!("{OPENROUTER_OPENAI}{id}"), floor);
    }
    for (id, row, _) in OPENAI_ALIASES {
        let floor = if OPENAI_CACHE_FLOOR_1024.contains(row) {
            CacheFloor::Tokens(1_024)
        } else {
            CacheFloor::NotStated
        };
        book.insert_cache_floor(id, floor);
    }
    for (id, name, _, _) in bedrock_openai_ids() {
        let floor = if BEDROCK_OPENAI_FLOOR_1024.contains(&name) {
            CacheFloor::Tokens(1_024)
        } else {
            CacheFloor::NotStated
        };
        book.insert_cache_floor(&id, floor);
    }
    for (id, _) in FIRST_PARTY {
        book.insert_cache_floor(id, CacheFloor::NotStated);
    }
    for (id, _) in BEDROCK_EU_CENTRAL_1.iter().chain(BEDROCK_US) {
        let floor = if id.contains("amazon.nova") {
            BEDROCK_NOVA_CACHE_FLOOR
        } else {
            CacheFloor::NotStated
        };
        book.insert_cache_floor(id, floor);
    }
    for id in ["claude-sonnet", "claude-haiku", "gpt"] {
        book.insert_cache_floor(id, CacheFloor::NotStated);
    }
}

/// Where a row's answer was read: the vendor's page and the day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Source {
    pub url: &'static str,
    pub read: &'static str,
}

/// How a row answers one of the three questions (invariant 161): the page
/// the answer was read on, and, where the answer is not a number or a date,
/// what the page says instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Answer {
    pub source: Option<Source>,
    pub note: Option<&'static str>,
}

/// A row's three answers (invariant 161): when its price ends (the
/// schedule), where calls go after it retires (the lifecycle) and the
/// shortest prompt its platform caches (the cache floor), each with the page
/// it was read on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RowAnswers {
    pub platform: &'static str,
    pub schedule: Answer,
    pub lifecycle: Answer,
    pub cache_floor: Answer,
    /// How the platform caches where it does more than the floor its page
    /// writes (invariant 155: the Gemini API caches below it), with where
    /// that comes from; absent for every other row. `cache_floor` stays the
    /// vendor's written answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform_caches: Option<crate::cachefloor::ImplicitCache>,
}

/// What a row with no cache-floor number answers on the Claude API's and
/// Google Cloud's pages, on Bedrock's, and on OpenAI's (see [`PLATFORMS`]).
const NO_FLOOR_ANTHROPIC: &str =
    "Anthropic's list of minimum cacheable prompt lengths does not name this model";
const NO_FLOOR_BEDROCK: &str =
    "Bedrock's prompt-caching table does not list this model: Bedrock caches no prompt for it";
const NO_FLOOR_BEDROCK_OPENAI: &str =
    "Bedrock's prompt-caching table names no minimum for this OpenAI model";
const NO_FLOOR_OPENAI: &str =
    "OpenAI states no number for models before GPT-5.6: the minimum varies by request settings";

/// The pages a platform's rows are answered from.
struct Platform {
    name: &'static str,
    /// The day this platform's three pages were last read in full,
    /// `YYYY-MM-DD`. Each platform carries its own, so re-reading one
    /// platform's pages moves one date.
    read: &'static str,
    /// The price page: a dated price change would be announced here.
    prices: &'static str,
    /// The retirement page.
    lifecycle: &'static str,
    /// The page that states the minimum cacheable prompt.
    cache: &'static str,
    /// What `cache` says for a row with no number; `None` where it gives a
    /// number for every row of the platform, so a row without one fails
    /// `every_row_answers_all_three_questions_from_a_page`.
    no_floor: Option<&'static str>,
}

/// Every platform the shipped book prices, with the pages its rows'
/// answers come from and the day they were read in full.
///
/// - **OpenRouter** publishes, per id, today's rate and an
///   `expiration_date` (`null` for every `openai/` and `anthropic/` id the
///   book prices), and no future rate. `openai/o1` is no longer in its
///   catalogue; see [`RETIREMENTS`].
/// - **Bedrock**'s prompt-caching table lists neither gpt-oss model nor
///   Sonnet 4.5, so those rows have no floor because Bedrock caches no
///   prompt for them.
/// - **DeepSeek, Moonshot and Z.ai** cache automatically and name no
///   minimum length.
/// - **OpenAI** gives 1,024 tokens for GPT-5.6 and later and, for earlier
///   models, "Varies by request settings" (tools, images, output schemas,
///   reasoning effort, verbosity), which is not a number.
const PLATFORMS: &[Platform] = &[
    Platform {
        name: "gemini-api",
        read: "2026-12-10",
        prices: "https://aistudio.google.com/docs/pricing",
        lifecycle: "https://aistudio.google.com/docs/deprecations",
        cache: "https://aistudio.google.com/docs/caching",
        no_floor: None,
    },
    Platform {
        name: "vertex-ai",
        read: "2026-12-10",
        prices: "https://cloud.google.com/vertex-ai/generative-ai/pricing",
        lifecycle: "https://docs.cloud.google.com/vertex-ai/generative-ai/docs/learn/model-versions",
        cache: "https://docs.cloud.google.com/vertex-ai/generative-ai/docs/context-cache/context-cache-overview",
        no_floor: None,
    },
    Platform {
        name: "anthropic",
        read: "2026-12-24",
        prices: "https://platform.claude.com/docs/en/about-claude/pricing",
        lifecycle: "https://platform.claude.com/docs/en/about-claude/model-deprecations",
        cache: "https://platform.claude.com/docs/en/build-with-claude/prompt-caching",
        no_floor: Some(NO_FLOOR_ANTHROPIC),
    },
    Platform {
        name: "google-cloud-claude",
        read: "2026-12-10",
        prices: "https://cloud.google.com/vertex-ai/generative-ai/pricing",
        lifecycle: "https://docs.cloud.google.com/gemini/platform/models/deprecations/partner-models",
        cache: "https://platform.claude.com/docs/en/build-with-claude/prompt-caching",
        no_floor: Some(NO_FLOOR_ANTHROPIC),
    },
    Platform {
        name: "bedrock",
        read: "2026-12-24",
        prices: "https://aws.amazon.com/bedrock/pricing/",
        lifecycle: "https://docs.aws.amazon.com/bedrock/latest/userguide/model-lifecycle-legacy.html",
        cache: "https://docs.aws.amazon.com/bedrock/latest/userguide/prompt-caching.html",
        no_floor: Some(NO_FLOOR_BEDROCK),
    },
    Platform {
        name: "bedrock-openai",
        read: "2026-12-24",
        prices: "https://aws.amazon.com/bedrock/pricing/",
        lifecycle: "https://docs.aws.amazon.com/bedrock/latest/userguide/model-lifecycle-legacy.html",
        cache: "https://docs.aws.amazon.com/bedrock/latest/userguide/prompt-caching.html",
        no_floor: Some(NO_FLOOR_BEDROCK_OPENAI),
    },
    Platform {
        name: "openrouter-anthropic",
        read: "2026-12-24",
        prices: "https://openrouter.ai/api/v1/models",
        lifecycle: "https://openrouter.ai/api/v1/models",
        cache: "https://platform.claude.com/docs/en/build-with-claude/prompt-caching",
        no_floor: None,
    },
    Platform {
        name: "openrouter-openai",
        read: "2026-12-24",
        prices: "https://openrouter.ai/api/v1/models",
        lifecycle: "https://openrouter.ai/api/v1/models",
        cache: "https://developers.openai.com/api/docs/guides/prompt-caching",
        no_floor: Some(NO_FLOOR_OPENAI),
    },
    Platform {
        name: "openai",
        read: "2026-12-24",
        prices: "https://developers.openai.com/api/docs/pricing",
        lifecycle: "https://developers.openai.com/api/docs/deprecations",
        cache: "https://developers.openai.com/api/docs/guides/prompt-caching",
        no_floor: Some(NO_FLOOR_OPENAI),
    },
    Platform {
        name: "deepseek",
        read: "2026-12-10",
        prices: "https://api-docs.deepseek.com/quick_start/pricing",
        lifecycle: "https://api-docs.deepseek.com/quick_start/pricing",
        cache: "https://api-docs.deepseek.com/guides/kv_cache",
        no_floor: Some("DeepSeek caches automatically and names no minimum prompt length"),
    },
    Platform {
        name: "moonshot",
        read: "2026-12-10",
        prices: "https://platform.kimi.ai/docs/pricing/chat",
        lifecycle: "https://platform.kimi.ai/docs/models",
        cache: "https://platform.kimi.ai/docs/guide/use-context-caching-feature-of-kimi-api",
        no_floor: Some("Moonshot caches automatically and names no minimum prompt length"),
    },
    Platform {
        name: "zai",
        read: "2026-12-10",
        prices: "https://docs.z.ai/guides/overview/pricing",
        lifecycle: "https://docs.z.ai/guides/overview/pricing",
        cache: "https://docs.z.ai/guides/capabilities/cache",
        no_floor: Some("Z.ai caches automatically and names no minimum prompt length"),
    },
];

/// What the three illustrative rows answer: they name no platform, so no
/// vendor page answers for them.
const ILLUSTRATIVE: &str =
    "an illustrative row that names no platform: no vendor page answers for it";

/// The platform an id is priced for, by the same naming the tables above
/// use; `None` for an id no table names.
fn platform_of(id: &str) -> Option<&'static str> {
    let platform = if id.starts_with("gemini-") {
        "gemini-api"
    } else if id.starts_with("google/") {
        "vertex-ai"
    } else if id.starts_with("anthropic/") {
        "openrouter-anthropic"
    } else if id.starts_with(OPENROUTER_OPENAI) {
        "openrouter-openai"
    } else if id.starts_with("anthropic.")
        || id.contains(".anthropic.")
        || id.contains("amazon.nova")
        || id.starts_with("openai.gpt-oss")
    {
        "bedrock"
    } else if id.starts_with("openai.gpt-") || id.contains(".openai.gpt-") {
        "bedrock-openai"
    } else if id.starts_with("claude-") && id.contains('@') {
        "google-cloud-claude"
    } else if id.starts_with("claude-") {
        "anthropic"
    } else if id.starts_with("deepseek-") {
        "deepseek"
    } else if id.starts_with("kimi-") {
        "moonshot"
    } else if id.starts_with("glm-") {
        "zai"
    } else if OPENAI.iter().any(|(o, _, _)| *o == id)
        || OPENAI_ALIASES.iter().any(|(a, _, _)| *a == id)
    {
        "openai"
    } else {
        return None;
    };
    Some(platform)
}

/// A row's three answers (invariant 161), `None` for an id the book does not
/// price or whose platform no table names.
/// `every_row_answers_all_three_questions_from_a_page` holds that every row
/// of the shipped book has them.
pub fn answers(book: &PriceBook, id: &str) -> Option<RowAnswers> {
    let floor = book.cache_floor(id)?;
    if matches!(id, "claude-sonnet" | "claude-haiku" | "gpt") {
        let none = Answer {
            source: None,
            note: Some(ILLUSTRATIVE),
        };
        return Some(RowAnswers {
            platform: "illustrative",
            schedule: none,
            lifecycle: none,
            cache_floor: none,
            platform_caches: None,
        });
    }
    let name = platform_of(id)?;
    let p = PLATFORMS.iter().find(|p| p.name == name)?;
    let read = |url| Answer {
        source: Some(Source { url, read: p.read }),
        note: None,
    };
    let cache_floor = match floor {
        CacheFloor::Tokens(_) => read(p.cache),
        CacheFloor::NotStated => Answer {
            note: Some(p.no_floor?),
            ..read(p.cache)
        },
    };
    let retires = |up: String| matches!(book.lifecycle(&up), Some(Lifecycle::Retires(_)));
    let unannounced = matches!(book.lifecycle(id), Some(Lifecycle::NotAnnounced));
    // What the platform caches, judged by the model that ends up serving
    // the id (invariant 155).
    let served = book.served_by_at(id, i64::MAX);
    let lifecycle = if unannounced && upstream_of(id).is_some_and(retires) {
        Answer {
            note: Some(UPSTREAM_RETIRES),
            ..read(p.lifecycle)
        }
    } else {
        read(p.lifecycle)
    };
    Some(RowAnswers {
        platform: p.name,
        schedule: read(p.prices),
        lifecycle,
        cache_floor,
        platform_caches: crate::cachefloor::implicit_cache(served.as_deref().unwrap_or(id)),
    })
}

/// What an OpenRouter row answers on its lifecycle when OpenRouter lists no
/// expiration date for it (its lifecycle is not announced) but the model's
/// own vendor has announced a retirement.
const UPSTREAM_RETIRES: &str =
    "OpenRouter lists no expiration date, but the model's own vendor has announced its retirement: see the same model's row on its own platform";

/// The id an OpenRouter row's model has on its own vendor's platform
/// (`openai/gpt-4o` is `gpt-4o`, `anthropic/claude-opus-4.5` is
/// `claude-opus-4-5`), `None` for any other id.
fn upstream_of(id: &str) -> Option<String> {
    if let Some(m) = id.strip_prefix("openai/") {
        Some(m.to_string())
    } else {
        id.strip_prefix("anthropic/").map(|m| m.replace('.', "-"))
    }
}

/// The word a call's price basis is named by, `known` when `book` has a row
/// for `model` and `fallback` when it was charged at the fallback rate.
/// The one definition behind the answer's `x-fuse-price` (invariant 79) and
/// the `price_basis` the Cloud is told (invariant 86), so the two cannot
/// disagree about the same call.
pub fn basis(book: &PriceBook, model: &str) -> &'static str {
    if book.is_known(model) {
        "known"
    } else {
        "fallback"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokenfuse_core::{Microusd, Usage};

    /// A 1000-input/500-output claude-haiku-4-5 call should land in the
    /// single-digit-to-low-tens-of-milli-dollars range. This is the guard
    /// against a units error: get the Microusd/per-Mtok conversion wrong by
    /// 1e6 and this would report either sub-micro-dollar or multi-dollar
    /// costs instead.
    #[test]
    fn haiku_4_5_sample_estimate_is_in_sane_milli_dollar_range() {
        let book = default_price_book();
        let usage = Usage {
            input_tokens: 1000,
            output_tokens: 500,
            ..Default::default()
        };
        let cost = book.cost("claude-haiku-4-5", &usage).unwrap();
        // input: 1000 * $1.00/1e6 = $0.001; output: 500 * $5.00/1e6 = $0.0025
        // total = $0.0035 = 3.5 milli-dollars.
        assert_eq!(cost, Microusd::from_usd(0.0035));
        // Sane-range guard, independent of the exact arithmetic above: not
        // sub-micro-dollar, not dollars.
        assert!(
            cost > Microusd::from_usd(0.0001) && cost < Microusd::from_usd(1.0),
            "cost {cost} is outside the sane milli-dollar range for a small haiku call"
        );
    }

    #[test]
    fn new_2026_models_resolve_by_exact_match_not_fallback() {
        let book = default_price_book();
        for model in [
            "claude-haiku-4-5",
            "claude-haiku-4-5-20251001",
            "claude-sonnet-4-5",
            "claude-sonnet-4-5-20250929",
            "claude-opus-4-5",
            "claude-opus-4-5-20251101",
            "gpt-4o",
            "gpt-4o-mini",
            "o1",
        ] {
            assert!(book.is_known(model), "{model} should be an exact entry");
        }
        // Still no exact entry for a genuinely unknown model — it must fall
        // back rather than silently gaining a made-up price.
        assert!(!book.is_known("some-future-model-nobody-has-priced-yet"));
        assert!(
            book.price("some-future-model-nobody-has-priced-yet")
                .is_some(),
            "unknown models must still resolve via the conservative fallback"
        );
    }

    /// (input, output, cache read, 5-minute cache write, 1-hour cache write),
    /// micro-USD per million tokens, written out by hand from the vendor
    /// pages cited in `default_price_book` (read 2026-10-07). Deliberately
    /// NOT computed from the table under test: an expectation taken from the
    /// thing it checks cannot fail (invariant 14).
    const FABLE_5_2: Rates = (8_000_000, 40_000_000, 200_000, 10_000_000, 16_000_000);
    const FABLE_5_1: Rates = (10_000_000, 50_000_000, 250_000, 12_500_000, 20_000_000);
    const FABLE_5: Rates = (10_000_000, 50_000_000, 1_000_000, 12_500_000, 20_000_000);
    // Opus 5.6 and Sonnet 5.6, read 2026-12-24 (cache hits 0.05x input).
    const OPUS_5_6: Rates = (4_000_000, 20_000_000, 200_000, 5_000_000, 8_000_000);
    const SONNET_5_6: Rates = (2_000_000, 10_000_000, 100_000, 2_500_000, 4_000_000);
    const OPUS_5_5: Rates = (4_000_000, 20_000_000, 200_000, 5_000_000, 8_000_000);
    const OPUS_5: Rates = (5_000_000, 25_000_000, 500_000, 6_250_000, 10_000_000);
    const SONNET_5_5: Rates = (2_000_000, 10_000_000, 100_000, 2_500_000, 4_000_000);
    const SONNET_5: Rates = (2_000_000, 10_000_000, 200_000, 2_500_000, 4_000_000);
    const SONNET_4_6: Rates = (3_000_000, 15_000_000, 300_000, 3_750_000, 6_000_000);
    const HAIKU_4_5: Rates = (1_000_000, 5_000_000, 100_000, 1_250_000, 2_000_000);
    // Haiku 5.5's base rate, prompts up to 100,000 tokens (read 2026-10-13).
    const HAIKU_5_5: Rates = (100_000, 500_000, 10_000, 125_000, 200_000);
    // Regional / multi-region endpoint: list plus 10 percent, by hand.
    const FABLE_5_2_R: Rates = (8_800_000, 44_000_000, 220_000, 11_000_000, 17_600_000);
    const FABLE_5_1_R: Rates = (11_000_000, 55_000_000, 275_000, 13_750_000, 22_000_000);
    const FABLE_5_R: Rates = (11_000_000, 55_000_000, 1_100_000, 13_750_000, 22_000_000);
    const OPUS_5_6_R: Rates = (4_400_000, 22_000_000, 220_000, 5_500_000, 8_800_000);
    const SONNET_5_6_R: Rates = (2_200_000, 11_000_000, 110_000, 2_750_000, 4_400_000);
    const OPUS_5_5_R: Rates = (4_400_000, 22_000_000, 220_000, 5_500_000, 8_800_000);
    const OPUS_5_R: Rates = (5_500_000, 27_500_000, 550_000, 6_875_000, 11_000_000);
    const SONNET_5_5_R: Rates = (2_200_000, 11_000_000, 110_000, 2_750_000, 4_400_000);
    const SONNET_5_R: Rates = (2_200_000, 11_000_000, 220_000, 2_750_000, 4_400_000);
    const SONNET_4_6_R: Rates = (3_300_000, 16_500_000, 330_000, 4_125_000, 6_600_000);
    const HAIKU_4_5_R: Rates = (1_100_000, 5_500_000, 110_000, 1_375_000, 2_200_000);
    const HAIKU_5_5_R: Rates = (110_000, 550_000, 11_000, 137_500, 220_000);

    fn expected_rows() -> Vec<(&'static str, Rates)> {
        vec![
            // Claude API ids (also the Google Cloud and Foundry id for the
            // dateless models).
            ("claude-fable-5-2", FABLE_5_2),
            // Foundry's fast-mode ids.
            (
                "claude-fable-5-2-fast",
                (16_000_000, 80_000_000, 400_000, 20_000_000, 32_000_000),
            ),
            (
                "claude-mythos-5-2-fast",
                (16_000_000, 80_000_000, 400_000, 20_000_000, 32_000_000),
            ),
            ("claude-fable-5-1", FABLE_5_1),
            ("claude-fable-5", FABLE_5),
            ("claude-opus-5-5", OPUS_5_5),
            ("claude-opus-5", OPUS_5),
            ("claude-opus-4-8", OPUS_5),
            ("claude-opus-4-7", OPUS_5),
            ("claude-opus-4-6", OPUS_5),
            ("claude-opus-4-5", OPUS_5),
            ("claude-opus-4-5-20251101", OPUS_5),
            ("claude-sonnet-5-5", SONNET_5_5),
            ("claude-sonnet-5", SONNET_5),
            ("claude-sonnet-4-6", SONNET_4_6),
            ("claude-sonnet-4-5", SONNET_4_6),
            ("claude-sonnet-4-5-20250929", SONNET_4_6),
            ("claude-haiku-4-5", HAIKU_4_5),
            ("claude-haiku-4-5-20251001", HAIKU_4_5),
            ("claude-haiku-5-5", HAIKU_5_5),
            // Google Cloud dated ids: endpoint not visible in the id, so the
            // regional / multi-region rate.
            ("claude-opus-4-5@20251101", OPUS_5_R),
            ("claude-sonnet-4-5@20250929", SONNET_4_6_R),
            ("claude-haiku-4-5@20251001", HAIKU_4_5_R),
            // Amazon Bedrock Messages-API ids: endpoint not visible in the id.
            ("anthropic.claude-fable-5-2", FABLE_5_2_R),
            ("anthropic.claude-fable-5-1", FABLE_5_1_R),
            ("anthropic.claude-fable-5", FABLE_5_R),
            ("anthropic.claude-opus-5-5", OPUS_5_5_R),
            ("anthropic.claude-opus-5", OPUS_5_R),
            ("anthropic.claude-opus-4-8", OPUS_5_R),
            ("anthropic.claude-opus-4-7", OPUS_5_R),
            ("anthropic.claude-sonnet-5-5", SONNET_5_5_R),
            ("anthropic.claude-sonnet-5", SONNET_5_R),
            ("anthropic.claude-haiku-4-5", HAIKU_4_5_R),
            ("anthropic.claude-haiku-5-5", HAIKU_5_5_R),
            // Amazon Bedrock InvokeModel base ids and inference profiles.
            ("anthropic.claude-opus-4-6-v1", OPUS_5_R),
            ("global.anthropic.claude-opus-4-6-v1", OPUS_5),
            ("us.anthropic.claude-opus-4-6-v1", OPUS_5_R),
            ("eu.anthropic.claude-opus-4-6-v1", OPUS_5_R),
            ("jp.anthropic.claude-opus-4-6-v1", OPUS_5_R),
            ("apac.anthropic.claude-opus-4-6-v1", OPUS_5_R),
            ("anthropic.claude-opus-4-5-20251101-v1:0", OPUS_5_R),
            ("global.anthropic.claude-opus-4-5-20251101-v1:0", OPUS_5),
            ("us.anthropic.claude-opus-4-5-20251101-v1:0", OPUS_5_R),
            ("eu.anthropic.claude-opus-4-5-20251101-v1:0", OPUS_5_R),
            ("anthropic.claude-sonnet-4-6", SONNET_4_6_R),
            ("global.anthropic.claude-sonnet-4-6", SONNET_4_6),
            ("us.anthropic.claude-sonnet-4-6", SONNET_4_6_R),
            ("eu.anthropic.claude-sonnet-4-6", SONNET_4_6_R),
            ("jp.anthropic.claude-sonnet-4-6", SONNET_4_6_R),
            ("anthropic.claude-sonnet-4-5-20250929-v1:0", SONNET_4_6_R),
            (
                "global.anthropic.claude-sonnet-4-5-20250929-v1:0",
                SONNET_4_6,
            ),
            ("us.anthropic.claude-sonnet-4-5-20250929-v1:0", SONNET_4_6_R),
            ("eu.anthropic.claude-sonnet-4-5-20250929-v1:0", SONNET_4_6_R),
            ("jp.anthropic.claude-sonnet-4-5-20250929-v1:0", SONNET_4_6_R),
            ("anthropic.claude-haiku-4-5-20251001-v1:0", HAIKU_4_5_R),
            ("global.anthropic.claude-haiku-4-5-20251001-v1:0", HAIKU_4_5),
            ("us.anthropic.claude-haiku-4-5-20251001-v1:0", HAIKU_4_5_R),
            ("eu.anthropic.claude-haiku-4-5-20251001-v1:0", HAIKU_4_5_R),
            // OpenRouter ids.
            ("anthropic/claude-sonnet-5", SONNET_5),
            ("anthropic/claude-sonnet-5.5", SONNET_5_5),
            ("anthropic/claude-haiku-5.5", HAIKU_5_5),
            ("anthropic/claude-opus-5.5", OPUS_5_5),
            ("anthropic/claude-opus-5", OPUS_5),
            ("anthropic/claude-opus-4.8", OPUS_5),
            ("anthropic/claude-sonnet-4.6", SONNET_4_6),
            // Read 2026-11-23: Bedrock profiles of the Claude 5 and Fable models.
            ("global.anthropic.claude-fable-5-2", FABLE_5_2),
            ("us.anthropic.claude-fable-5-2", FABLE_5_2_R),
            ("eu.anthropic.claude-fable-5-2", FABLE_5_2_R),
            ("jp.anthropic.claude-fable-5-2", FABLE_5_2_R),
            ("au.anthropic.claude-fable-5-2", FABLE_5_2_R),
            ("global.anthropic.claude-fable-5-1", FABLE_5_1),
            ("us.anthropic.claude-fable-5-1", FABLE_5_1_R),
            ("eu.anthropic.claude-fable-5-1", FABLE_5_1_R),
            ("jp.anthropic.claude-fable-5-1", FABLE_5_1_R),
            ("au.anthropic.claude-fable-5-1", FABLE_5_1_R),
            ("global.anthropic.claude-fable-5", FABLE_5),
            ("us.anthropic.claude-fable-5", FABLE_5_R),
            ("eu.anthropic.claude-fable-5", FABLE_5_R),
            ("jp.anthropic.claude-fable-5", FABLE_5_R),
            ("au.anthropic.claude-fable-5", FABLE_5_R),
            ("global.anthropic.claude-opus-5-5", OPUS_5_5),
            ("us.anthropic.claude-opus-5-5", OPUS_5_5_R),
            ("eu.anthropic.claude-opus-5-5", OPUS_5_5_R),
            ("jp.anthropic.claude-opus-5-5", OPUS_5_5_R),
            ("au.anthropic.claude-opus-5-5", OPUS_5_5_R),
            ("global.anthropic.claude-opus-5", OPUS_5),
            ("us.anthropic.claude-opus-5", OPUS_5_R),
            ("eu.anthropic.claude-opus-5", OPUS_5_R),
            ("jp.anthropic.claude-opus-5", OPUS_5_R),
            ("au.anthropic.claude-opus-5", OPUS_5_R),
            ("global.anthropic.claude-sonnet-5-5", SONNET_5_5),
            ("us.anthropic.claude-sonnet-5-5", SONNET_5_5_R),
            ("eu.anthropic.claude-sonnet-5-5", SONNET_5_5_R),
            ("jp.anthropic.claude-sonnet-5-5", SONNET_5_5_R),
            ("au.anthropic.claude-sonnet-5-5", SONNET_5_5_R),
            ("global.anthropic.claude-sonnet-5", SONNET_5),
            ("us.anthropic.claude-sonnet-5", SONNET_5_R),
            ("eu.anthropic.claude-sonnet-5", SONNET_5_R),
            ("jp.anthropic.claude-sonnet-5", SONNET_5_R),
            ("au.anthropic.claude-sonnet-5", SONNET_5_R),
            ("global.anthropic.claude-haiku-5-5", HAIKU_5_5),
            ("us.anthropic.claude-haiku-5-5", HAIKU_5_5_R),
            ("eu.anthropic.claude-haiku-5-5", HAIKU_5_5_R),
            ("jp.anthropic.claude-haiku-5-5", HAIKU_5_5_R),
            ("au.anthropic.claude-haiku-5-5", HAIKU_5_5_R),
            // Read 2026-11-23: OpenRouter ids of Fable and Opus 4.5 to 4.7.
            ("anthropic/claude-fable-5.2", FABLE_5_2),
            ("anthropic/claude-fable-5.1", FABLE_5_1),
            ("anthropic/claude-fable-5", FABLE_5),
            ("anthropic/claude-opus-4.7", OPUS_5),
            ("anthropic/claude-opus-4.6", OPUS_5),
            ("anthropic/claude-opus-4.5", OPUS_5),
            // Read 2026-12-24: Opus 5.6 and Sonnet 5.6. Bedrock's model cards
            // list a global and a us profile for both, and an in (India)
            // profile for Sonnet 5.6; its price file for ap-south-1 states the
            // same 2.20 / 11.00 as us-east-1.
            ("claude-opus-5-6", OPUS_5_6),
            ("anthropic/claude-opus-5.6", OPUS_5_6),
            ("global.anthropic.claude-opus-5-6", OPUS_5_6),
            ("us.anthropic.claude-opus-5-6", OPUS_5_6_R),
            ("anthropic.claude-opus-5-6", OPUS_5_6_R),
            ("claude-sonnet-5-6", SONNET_5_6),
            ("anthropic/claude-sonnet-5.6", SONNET_5_6),
            ("global.anthropic.claude-sonnet-5-6", SONNET_5_6),
            ("us.anthropic.claude-sonnet-5-6", SONNET_5_6_R),
            ("in.anthropic.claude-sonnet-5-6", SONNET_5_6_R),
            ("anthropic.claude-sonnet-5-6", SONNET_5_6_R),
        ]
    }

    /// The Gemini API by the bare ids it takes, read 2026-12-09 from
    /// <https://aistudio.google.com/docs/pricing> and
    /// <https://aistudio.google.com/docs/deprecations>, written out by hand.
    /// No cache-write charge, so both write columns are the input rate.
    /// Carbon and Argon at 4.00 / 20.00 / 0.20, their price since 2026-12-01
    /// (until this test the rows were still the promotional 2.00 / 10.00 of
    /// November, half the bill). An id the API reroutes is priced at the
    /// replacement's rate, which is what the page says it is billed at:
    /// gemini-2.5-pro and gemini-3.7-flash at 3.8 Flash, gemini-2.5-flash at
    /// 3.5 Flash-Lite, gemini-3.5-flash at 3.6 Flash. 3.6 and 3.8 Flash at the
    /// rate in effect on the day read, the introductory one.
    fn expected_gemini_api_rows() -> Vec<(&'static str, Rates)> {
        let flash_3_8: Rates = (750_000, 3_750_000, 75_000, 750_000, 750_000);
        let flash_lite_3_5: Rates = (300_000, 2_500_000, 30_000, 300_000, 300_000);
        vec![
            (
                "gemini-4-carbon",
                (4_000_000, 20_000_000, 200_000, 4_000_000, 4_000_000),
            ),
            (
                "gemini-4-argon",
                (4_000_000, 20_000_000, 200_000, 4_000_000, 4_000_000),
            ),
            (
                "gemini-4-neon",
                (3_000_000, 15_000_000, 150_000, 3_000_000, 3_000_000),
            ),
            (
                "gemini-4-hydrogen",
                (1_500_000, 7_500_000, 75_000, 1_500_000, 1_500_000),
            ),
            ("gemini-3.8-flash", flash_3_8),
            ("gemini-3.7-flash", flash_3_8),
            ("gemini-3.6-flash", flash_3_8),
            ("gemini-3.5-flash", flash_3_8),
            ("gemini-3.5-flash-lite", flash_lite_3_5),
            (
                "gemini-3.1-flash-lite",
                (250_000, 1_500_000, 25_000, 250_000, 250_000),
            ),
            (
                "gemini-3.1-pro-preview",
                (2_000_000, 12_000_000, 200_000, 2_000_000, 2_000_000),
            ),
            ("gemini-2.5-pro", flash_3_8),
            ("gemini-2.5-flash", flash_lite_3_5),
            (
                "gemini-2.5-flash-lite",
                (100_000, 400_000, 10_000, 100_000, 100_000),
            ),
        ]
    }

    #[test]
    fn gemini_4_on_the_gemini_api_prices_at_its_list_rate() {
        let book = default_price_book();
        for (id, want) in expected_gemini_api_rows() {
            assert!(book.is_known(id), "{id} has a row");
            let p = book.price(id).unwrap();
            assert_eq!(
                (
                    p.input_per_mtok.0,
                    p.output_per_mtok.0,
                    p.cache_read_per_mtok.0,
                    p.cache_write_per_mtok.0,
                    p.cache_write_1h_per_mtok.0
                ),
                want,
                "{id}"
            );
        }
    }

    /// The deprecations page, read 2026-12-09: since 2026-12-01 a call to
    /// gemini-2.5-pro is served by gemini-3.8-flash "at Gemini 3.8 Flash
    /// rates", and gemini-2.5-flash by gemini-3.5-flash-lite at its rates. A
    /// 2,900-token prompt with 400 output tokens on gemini-2.5-pro costs what
    /// the same call on 3.8 Flash costs: 2,900 x 0.75 + 400 x 3.75 = 3675
    /// micro-USD, not 2.5 Pro's old 1.25 / 10.00 (7625).
    #[test]
    fn a_rerouted_gemini_api_id_costs_what_its_replacement_costs() {
        let book = default_price_book();
        let usage = Usage {
            input_tokens: 2_900,
            output_tokens: 400,
            ..Default::default()
        };
        assert_eq!(book.cost("gemini-2.5-pro", &usage), Some(Microusd(3_675)));
        for (old, new) in [
            ("gemini-2.5-pro", "gemini-3.8-flash"),
            ("gemini-3.7-flash", "gemini-3.8-flash"),
            ("gemini-2.5-flash", "gemini-3.5-flash-lite"),
            ("gemini-3.5-flash", "gemini-3.6-flash"),
        ] {
            assert!(book.is_known(old) && book.is_known(new), "{old}, {new}");
            assert_eq!(book.cost(old, &usage), book.cost(new, &usage), "{old}");
        }
    }

    /// Haiku 5.5's Bedrock profiles carry its long-prompt tier, regional ones at
    /// list plus 10 percent, written out by hand.
    #[test]
    fn haiku_5_5_bedrock_profiles_carry_the_long_prompt_tier() {
        let book = default_price_book();
        let tiers: std::collections::HashMap<&str, (u64, i64, i64)> = book
            .long_context_entries()
            .into_iter()
            .map(|(m, t)| {
                (
                    m,
                    (
                        t.above_prompt_tokens,
                        t.price.input_per_mtok.0,
                        t.price.output_per_mtok.0,
                    ),
                )
            })
            .collect();
        assert_eq!(
            tiers["global.anthropic.claude-haiku-5-5"],
            (100_000, 500_000, 2_500_000)
        );
        for pre in ["us", "eu", "jp", "au"] {
            assert_eq!(
                tiers[format!("{pre}.anthropic.claude-haiku-5-5").as_str()],
                (100_000, 550_000, 2_750_000),
                "{pre}"
            );
        }
    }

    /// Every id the vendors list resolves by an exact row, at the vendor's
    /// rate, never at the fallback (tokenfuse#305, #313).
    #[test]
    fn every_vendor_listed_id_prices_at_its_list_rate() {
        let book = default_price_book();
        let mut wrong = Vec::new();
        for (id, (i, o, r, w, w1h)) in expected_rows() {
            if !book.is_known(id) {
                wrong.push(format!("{id}: no row, priced at the fallback"));
                continue;
            }
            let p = book.price(id).unwrap();
            let got = (
                p.input_per_mtok.0,
                p.output_per_mtok.0,
                p.cache_read_per_mtok.0,
                p.cache_write_per_mtok.0,
                p.cache_write_1h_per_mtok.0,
            );
            if got != (i, o, r, w, w1h) {
                wrong.push(format!(
                    "{id}: got {got:?}, list is {:?}",
                    (i, o, r, w, w1h)
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "{} ids wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    /// Gemini on Vertex AI's OpenAI-compatible endpoint, by the ids that
    /// endpoint takes (`google/<model id>`), micro-USD per Mtok, written out
    /// by hand from <https://cloud.google.com/vertex-ai/generative-ai/pricing>
    /// (which redirected to `.../gemini-enterprise-agent-platform/generative-ai/pricing`),
    /// read 2026-10-08. Google has no cache-write fee (a cache is created at
    /// the input rate and stored by the hour), so both write columns are the
    /// input rate. The Gemini 3 family is priced at its "Non-global" rate,
    /// because the id does not say which endpoint served it (the location is
    /// in the URL); Gemini 2.5 Pro's base rate is its "<= 200K" one, the
    /// "> 200K" one being its long-prompt tier (invariant 99); Gemini 3.8 and
    /// 3.7 and 3.6 Flash at the introductory rate the page lists through
    /// 2026-12-31 (their standard rate is a dated step, see [`SCHEDULES`]),
    /// 3.8 Flash Cyber at the standard rate. Gemini 4 read 2026-12-09
    /// from the same page: Carbon and Argon 4.40 / 22.00 / 0.22 non-global
    /// since 2026-12-01, Neon 3.30 / 16.50 / 0.165, Hydrogen 1.65 / 8.25 /
    /// 0.0825; their cache-write fee starts 2027-01-12, so the write columns
    /// are the input rate until then.
    fn expected_gemini_rows() -> Vec<(&'static str, Rates)> {
        // (input, output, cached input, cache write, 1-hour cache write)
        let flash_3_8: Rates = (1_650_000, 8_250_000, 165_000, 1_650_000, 1_650_000);
        let flash_intro: Rates = (825_000, 4_125_000, 82_500, 825_000, 825_000);
        let carbon: Rates = (4_400_000, 22_000_000, 220_000, 4_400_000, 4_400_000);
        vec![
            ("google/gemini-4-carbon", carbon),
            ("google/gemini-4-argon", carbon),
            (
                "google/gemini-4-neon",
                (3_300_000, 16_500_000, 165_000, 3_300_000, 3_300_000),
            ),
            (
                "google/gemini-4-hydrogen",
                (1_650_000, 8_250_000, 82_500, 1_650_000, 1_650_000),
            ),
            ("google/gemini-3.8-flash", flash_intro),
            ("google/gemini-3.8-flash-cyber", flash_3_8),
            ("google/gemini-3.7-flash", flash_intro),
            ("google/gemini-3.6-flash", flash_intro),
            (
                "google/gemini-3.5-flash",
                (1_650_000, 9_900_000, 165_000, 1_650_000, 1_650_000),
            ),
            (
                "google/gemini-3.5-flash-lite",
                (330_000, 2_750_000, 33_000, 330_000, 330_000),
            ),
            (
                "google/gemini-3.1-flash-lite",
                (275_000, 1_650_000, 27_500, 275_000, 275_000),
            ),
            (
                "google/gemini-2.5-pro",
                (1_250_000, 10_000_000, 125_000, 1_250_000, 1_250_000),
            ),
            (
                "google/gemini-2.5-flash",
                (300_000, 2_500_000, 30_000, 300_000, 300_000),
            ),
            (
                "google/gemini-2.5-flash-lite",
                (100_000, 400_000, 10_000, 100_000, 100_000),
            ),
        ]
    }

    /// Every current Gemini text model sold on Vertex AI resolves by an exact
    /// row at its rate. Before this, each one settled at the 15 / 75
    /// fallback unless an operator file named it (invariant 80's note).
    #[test]
    fn every_gemini_id_on_vertex_prices_at_its_list_rate() {
        let book = default_price_book();
        let mut wrong = Vec::new();
        for (id, want) in expected_gemini_rows() {
            if !book.is_known(id) {
                wrong.push(format!("{id}: no row, priced at the fallback"));
                continue;
            }
            let p = book.price(id).unwrap();
            let got = (
                p.input_per_mtok.0,
                p.output_per_mtok.0,
                p.cache_read_per_mtok.0,
                p.cache_write_per_mtok.0,
                p.cache_write_1h_per_mtok.0,
            );
            if got != want {
                wrong.push(format!("{id}: got {got:?}, list is {want:?}"));
            }
        }
        assert!(
            wrong.is_empty(),
            "{} ids wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    /// The call invariant 80 measured on 2026-10-07 through Vertex AI's
    /// OpenAI-compatible endpoint: google/gemini-2.5-flash, 14 input tokens
    /// and 619 output (59 visible, 560 reasoning). At 0.30 / 2.50 per Mtok
    /// that is 4.2 + 1547.5 = 1551.7 micro-USD, rounded up once to 1552
    /// (invariant 67). At the 15 / 75 fallback it was 210 + 46425 = 46635.
    #[test]
    fn the_measured_vertex_gemini_call_settles_at_list_not_the_fallback() {
        let usage = Usage {
            input_tokens: 14,
            output_tokens: 619,
            ..Default::default()
        };
        let book = default_price_book();
        assert_eq!(
            book.cost("google/gemini-2.5-flash", &usage),
            Some(Microusd(1552))
        );
    }

    /// Gemini 2.5 Pro is listed at 1.25 / 10.00, cached 0.125, up to 200K
    /// input tokens and 2.50 / 15.00, cached 0.25, above, where every token of
    /// the query is billed at the higher rate. Until invariant 99 the book held
    /// the higher tier alone; now a short call pays the short rate. 10000 input
    /// and 1000 output: 12500 + 10000 = 22500 micro-USD (40000 at the long
    /// rate). 250000 input and 1000 output: 625000 + 15000 = 640000.
    #[test]
    fn gemini_2_5_pro_is_priced_by_its_prompt_length() {
        let book = default_price_book();
        let short = Usage {
            input_tokens: 10_000,
            output_tokens: 1_000,
            ..Default::default()
        };
        let long = Usage {
            input_tokens: 250_000,
            output_tokens: 1_000,
            ..Default::default()
        };
        assert_eq!(
            book.cost("google/gemini-2.5-pro", &short),
            Some(Microusd(22_500))
        );
        assert_eq!(
            book.cost("google/gemini-2.5-pro", &long),
            Some(Microusd(640_000))
        );
    }

    /// The call #305 measured: 2874 input and 200 output tokens on
    /// claude-sonnet-5 settled at 0.05811 (the 15/75 fallback). At the list
    /// rate (2/10) it is 5748 + 2000 = 7748 micro-USD.
    #[test]
    fn the_measured_sonnet_5_call_settles_at_list_not_the_fallback() {
        let usage = Usage {
            input_tokens: 2874,
            output_tokens: 200,
            ..Default::default()
        };
        let book = default_price_book();
        assert_eq!(book.cost("claude-sonnet-5", &usage), Some(Microusd(7748)));
        assert_eq!(
            book.cost("anthropic/claude-sonnet-5", &usage),
            Some(Microusd(7748))
        );
    }

    /// Every id invariant 99 added, at its BASE rate, written out by hand from
    /// the vendors' pages read 2026-10-13 (see the tables above for each URL).
    /// (input, output, cache read, cache write, 1-hour cache write).
    fn expected_new_rows() -> Vec<(&'static str, Rates)> {
        vec![
            // OpenAI, Standard tier, short context (<= 272K input tokens). No
            // 1-hour tier: the 1-hour column is the write rate. "-" for cache
            // writes means no write fee, so the write rate is the input rate.
            (
                "gpt-6-astra",
                (10_000_000, 50_000_000, 1_000_000, 12_500_000, 12_500_000),
            ),
            (
                "gpt-6.1-sol",
                (2_000_000, 10_000_000, 100_000, 2_500_000, 2_500_000),
            ),
            // Read 2026-10-28: 1.00 / 5.00, cached 0.05, 30m write 1.25.
            (
                "gpt-6.1-terra",
                (1_000_000, 5_000_000, 50_000, 1_250_000, 1_250_000),
            ),
            // Read 2026-12-13: gpt-6.3-astra 8 / 40, cached 0.40, 30m write 10;
            // the page states no prompt-length tier for it.
            (
                "gpt-6.3-astra",
                (8_000_000, 40_000_000, 400_000, 10_000_000, 10_000_000),
            ),
            // Read 2026-11-22: gpt-6.2-astra 8 / 40, cached 0.40, 30m write 10;
            // gpt-6.2-sol 2 / 10, cached 0.10, 30m write 2.50. The page states
            // no prompt-length tier for either.
            (
                "gpt-6.2-astra",
                (8_000_000, 40_000_000, 400_000, 10_000_000, 10_000_000),
            ),
            (
                "gpt-6.2-sol",
                (2_000_000, 10_000_000, 100_000, 2_500_000, 2_500_000),
            ),
            (
                "gpt-6-sol",
                (2_000_000, 10_000_000, 200_000, 2_500_000, 2_500_000),
            ),
            ("gpt-6-luna", (100_000, 500_000, 10_000, 125_000, 125_000)),
            // Read again 2026-12-09: 5.00 / 30.00, cached 0.50, 30m write
            // 6.25 (the table's 4 / 20 of 2026-10-13 is gone).
            (
                "gpt-5.6-sol",
                (5_000_000, 30_000_000, 500_000, 6_250_000, 6_250_000),
            ),
            (
                "gpt-5.6-terra",
                (2_000_000, 12_000_000, 200_000, 2_500_000, 2_500_000),
            ),
            (
                "gpt-5.6-luna",
                (200_000, 1_200_000, 20_000, 250_000, 250_000),
            ),
            (
                "gpt-5.5",
                (5_000_000, 30_000_000, 500_000, 5_000_000, 5_000_000),
            ),
            (
                "gpt-5.4",
                (2_500_000, 15_000_000, 250_000, 2_500_000, 2_500_000),
            ),
            (
                "gpt-5.4-mini",
                (750_000, 4_500_000, 75_000, 750_000, 750_000),
            ),
            // Re-confirmed, unchanged.
            (
                "gpt-4o",
                (2_500_000, 10_000_000, 1_250_000, 2_500_000, 2_500_000),
            ),
            ("gpt-4o-mini", (150_000, 600_000, 75_000, 150_000, 150_000)),
            (
                "o1",
                (15_000_000, 60_000_000, 7_500_000, 15_000_000, 15_000_000),
            ),
            // DeepSeek, the PEAK rate (cache miss = input, hit = cache read,
            // no write fee).
            (
                "deepseek-flash",
                (300_000, 1_200_000, 6_000, 300_000, 300_000),
            ),
            (
                "deepseek-v4-flash",
                (300_000, 1_200_000, 6_000, 300_000, 300_000),
            ),
            (
                "deepseek-v4-flash-vision-exp",
                (300_000, 1_200_000, 6_000, 300_000, 300_000),
            ),
            (
                "deepseek-v4-pro",
                (1_320_000, 3_960_000, 44_000, 1_320_000, 1_320_000),
            ),
            // Moonshot: cache write 5-minute 3.00, 1-hour 6.00.
            (
                "kimi-k3",
                (3_000_000, 15_000_000, 300_000, 3_000_000, 6_000_000),
            ),
            // Z.ai: no write fee shown.
            (
                "glm-5.3",
                (1_400_000, 4_400_000, 260_000, 1_400_000, 1_400_000),
            ),
            (
                "glm-5.1",
                (1_400_000, 4_400_000, 260_000, 1_400_000, 1_400_000),
            ),
            // Gemini 3.1 Pro Preview, <= 200K, the Global row (the only one listed).
            (
                "google/gemini-3.1-pro-preview",
                (2_000_000, 12_000_000, 200_000, 2_000_000, 2_000_000),
            ),
        ]
    }

    /// Every id added on 2026-10-13 has a row at the vendor's base rate. On
    /// the book before it each one settled at the 15 / 75 fallback.
    /// Invariant 107: every OpenAI row is also the price of its OpenRouter
    /// name, the long tier included, and the prefix maps nothing the book does
    /// not know.
    #[test]
    fn every_openai_id_is_priced_under_its_openrouter_name_too() {
        let book = default_price_book();
        let long = Usage {
            input_tokens: 300_000,
            output_tokens: 1_000,
            ..Default::default()
        };
        let short = Usage {
            input_tokens: 14,
            output_tokens: 2,
            ..Default::default()
        };
        for (id, _, _) in OPENAI {
            let alias = format!("openai/{id}");
            assert!(book.is_known(&alias), "{alias}");
            assert_eq!(book.price(&alias), book.price(id), "{alias}");
            assert_eq!(book.cost(&alias, &long), book.cost(id, &long), "{alias}");
            assert_eq!(book.cost(&alias, &short), book.cost(id, &short), "{alias}");
        }
        assert!(!book.is_known("openai/gpt-9-turbo"));
        assert!(!book.is_known("openai/"));
        assert!(
            !book.is_known("moonshotai/kimi-k3"),
            "a many-seller id keeps the fallback"
        );
    }

    /// Invariant 107: the GPT-4.1 family at OpenAI's list, read 2026-10-14,
    /// and the forge call (14 in, 2 out on `openai/gpt-4.1-mini`) at 9
    /// micro-USD where the fallback charged 360.
    #[test]
    fn the_gpt_4_1_family_is_priced_at_its_list_rate() {
        let book = default_price_book();
        let rate = |id: &str| {
            let p = book.price(id).unwrap();
            (
                p.input_per_mtok.0,
                p.output_per_mtok.0,
                p.cache_read_per_mtok.0,
                p.cache_write_per_mtok.0,
            )
        };
        assert_eq!(rate("gpt-4.1"), (2_000_000, 8_000_000, 500_000, 2_000_000));
        assert_eq!(rate("gpt-4.1-mini"), (400_000, 1_600_000, 100_000, 400_000));
        assert_eq!(rate("gpt-4.1-nano"), (100_000, 400_000, 25_000, 100_000));
        let forge = Usage {
            input_tokens: 14,
            output_tokens: 2,
            ..Default::default()
        };
        assert_eq!(book.cost("openai/gpt-4.1-mini", &forge), Some(Microusd(9)));
    }

    #[test]
    fn every_new_vendor_id_prices_at_its_list_rate_never_the_fallback() {
        let book = default_price_book();
        let mut wrong = Vec::new();
        for (id, want) in expected_new_rows() {
            if !book.is_known(id) {
                wrong.push(format!("{id}: no row, priced at the fallback"));
                continue;
            }
            let p = book.price(id).unwrap();
            let got = (
                p.input_per_mtok.0,
                p.output_per_mtok.0,
                p.cache_read_per_mtok.0,
                p.cache_write_per_mtok.0,
                p.cache_write_1h_per_mtok.0,
            );
            if got != want {
                wrong.push(format!("{id}: got {got:?}, list is {want:?}"));
            }
        }
        assert!(
            wrong.is_empty(),
            "{} ids wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    /// Anthropic's footnote: cache hits on Opus 5.5 and Sonnet 5.5 are 0.05x
    /// base input, so Sonnet 5.5's is 0.10, not the 0.20 Sonnet 5 pays. The
    /// regional endpoint is 0.11.
    #[test]
    fn sonnet_5_5_cache_hits_are_five_percent_of_input() {
        let book = default_price_book();
        let read = |id: &str| book.price(id).unwrap().cache_read_per_mtok;
        assert_eq!(read("claude-sonnet-5-5"), Microusd(100_000));
        assert_eq!(read("anthropic/claude-sonnet-5.5"), Microusd(100_000));
        assert_eq!(read("anthropic.claude-sonnet-5-5"), Microusd(110_000));
        assert_eq!(
            read("claude-sonnet-5"),
            Microusd(200_000),
            "Sonnet 5 is unchanged"
        );
    }

    /// claude-haiku-5-5, 1000 input and 500 output, a short prompt: 1000 x
    /// 0.10 + 500 x 0.50 = 100 + 250 = 350 micro-USD. At the 15 / 75 fallback
    /// it was 15000 + 37500 = 52500.
    #[test]
    fn a_haiku_5_5_short_call_is_priced_at_its_base_rate() {
        let book = default_price_book();
        let usage = Usage {
            input_tokens: 1000,
            output_tokens: 500,
            ..Default::default()
        };
        assert_eq!(book.cost("claude-haiku-5-5", &usage), Some(Microusd(350)));
        assert_eq!(
            book.cost("anthropic/claude-haiku-5.5", &usage),
            Some(Microusd(350))
        );
        // Bedrock's bare id, the regional rate: 110 + 275 = 385.
        assert_eq!(
            book.cost("anthropic.claude-haiku-5-5", &usage),
            Some(Microusd(385))
        );
    }

    /// claude-haiku-5-5, 150000 input and 1000 output: over 100,000, so every
    /// token at 0.50 / 2.50: 75000 + 2500 = 77500 micro-USD (not 15500 at the
    /// base rate). Bedrock's bare id: list plus 10 percent on the long tier
    /// too, 82500 + 2750 = 85250.
    #[test]
    fn a_haiku_5_5_long_call_is_priced_at_its_long_rate() {
        let book = default_price_book();
        let usage = Usage {
            input_tokens: 150_000,
            output_tokens: 1_000,
            ..Default::default()
        };
        assert_eq!(
            book.cost("claude-haiku-5-5", &usage),
            Some(Microusd(77_500))
        );
        assert_eq!(
            book.cost("anthropic.claude-haiku-5-5", &usage),
            Some(Microusd(85_250))
        );
    }

    /// gpt-6.1-sol, 300000 input and 1000 output: over 272K, so 4 / 15:
    /// 1,200,000 + 15,000 = 1,215,000 micro-USD.
    #[test]
    fn a_gpt_6_1_sol_long_call_is_priced_at_its_long_rate() {
        let book = default_price_book();
        let usage = Usage {
            input_tokens: 300_000,
            output_tokens: 1_000,
            ..Default::default()
        };
        assert_eq!(book.cost("gpt-6.1-sol", &usage), Some(Microusd(1_215_000)));
    }

    /// Claude Fable 5.2 is a current Anthropic model (its pricing page lists it
    /// above "Additional models", read 2026-11-11), so it is priced at its own
    /// row and not at the fallback's 15 / 75. Short call, 100000 input and
    /// 10000 output at 8 / 40: 800,000 + 400,000 = 1,200,000 micro-USD. At the
    /// fallback the same call is 1,500,000 + 750,000 = 2,250,000. The Bedrock
    /// id is list plus 10 percent (8.80 / 44): 880,000 + 440,000 = 1,320,000.
    /// Cache read 0.20, writes 10 / 16.
    #[test]
    fn claude_fable_5_2_is_priced_at_its_own_row_not_the_fallback() {
        let book = default_price_book();
        let call = Usage {
            input_tokens: 100_000,
            output_tokens: 10_000,
            ..Default::default()
        };
        assert!(book.is_known("claude-fable-5-2"));
        assert_eq!(
            book.cost("claude-fable-5-2", &call),
            Some(Microusd(1_200_000))
        );
        assert!(book.is_known("anthropic.claude-fable-5-2"));
        assert_eq!(
            book.cost("anthropic.claude-fable-5-2", &call),
            Some(Microusd(1_320_000))
        );
        let p = book.price("claude-fable-5-2").unwrap();
        let cache = p.cache_read_per_mtok.0;
        assert_eq!(cache, 200_000);
        assert_eq!(p.cache_write_per_mtok.0, 10_000_000);
        assert_eq!(p.cache_write_1h_per_mtok.0, 16_000_000);
    }

    /// gpt-6.1-terra is a current OpenAI model (its page lists it, read
    /// 2026-10-28), so it is priced at its own row and not at the fallback's
    /// 15 / 75. Short call, 100000 input and 10000 output at 1 / 5:
    /// 100,000 + 50,000 = 150,000 micro-USD. Long call, 300000 input and 1000
    /// output, over 272K, at 2 / 7.5: 600,000 + 7,500 = 607,500 micro-USD. The
    /// OpenRouter name is the same price.
    #[test]
    fn gpt_6_1_terra_is_priced_at_its_own_row_not_the_fallback() {
        let book = default_price_book();
        let short = Usage {
            input_tokens: 100_000,
            output_tokens: 10_000,
            ..Default::default()
        };
        let long = Usage {
            input_tokens: 300_000,
            output_tokens: 1_000,
            ..Default::default()
        };
        for id in ["gpt-6.1-terra", "openai/gpt-6.1-terra"] {
            assert!(book.is_known(id), "{id}");
            assert_eq!(book.cost(id, &short), Some(Microusd(150_000)), "{id}");
            assert_eq!(book.cost(id, &long), Some(Microusd(607_500)), "{id}");
        }
    }

    /// gpt-6.2-astra and gpt-6.2-sol are current OpenAI models (the page lists
    /// both, read 2026-11-22), so each is priced at its own row and not at the
    /// fallback's 15 / 75. Until then estate-gates C23 was red
    /// (`c23.current-model-missing`, 2026-11-20 on) and an unlisted call to
    /// either was reserved at 15 / 75. gpt-6.3-astra joined the page's
    /// flagship table at the same rates (read 2026-12-13; C23 red from
    /// 2026-12-11 on), so it is held to the same figures here.
    ///
    /// Written out by hand from the page's Standard table. 100000 input and
    /// 10000 output: astra at 8 / 40 is 800,000 + 400,000 = 1,200,000
    /// micro-USD, sol at 2 / 10 is 200,000 + 100,000 = 300,000. Above 272K the
    /// page (read 2026-12-24) lists 16 / 60 and 4 / 15, so 300000 input and
    /// 1000 output is 4,800,000 + 60,000 for astra and 1,200,000 + 15,000 for
    /// sol. The OpenRouter name is the same price.
    #[test]
    fn gpt_6_2_astra_and_sol_are_priced_at_their_own_rows_not_the_fallback() {
        let book = default_price_book();
        let short = Usage {
            input_tokens: 100_000,
            output_tokens: 10_000,
            ..Default::default()
        };
        let long = Usage {
            input_tokens: 300_000,
            output_tokens: 1_000,
            ..Default::default()
        };
        for (model, short_cost, long_cost) in [
            ("gpt-6.3-astra", 1_200_000, 4_860_000),
            ("gpt-6.2-astra", 1_200_000, 4_860_000),
            ("gpt-6.2-sol", 300_000, 1_215_000),
        ] {
            for id in [model.to_string(), format!("openai/{model}")] {
                assert!(book.is_known(&id), "{id}");
                assert_eq!(book.cost(&id, &short), Some(Microusd(short_cost)), "{id}");
                assert_eq!(book.cost(&id, &long), Some(Microusd(long_cost)), "{id}");
            }
        }
    }

    /// A model nobody has priced still says so: no invented row, the
    /// conservative fallback, and `is_known` false (which is what makes the
    /// gateway answer `x-fuse-price: fallback`).
    #[test]
    fn a_truly_unknown_id_still_falls_back() {
        let book = default_price_book();
        for id in [
            "claude-sonnet-6",
            "anthropic.claude-sonnet-5-v9",
            "openrouter/auto",
            "",
        ] {
            assert!(!book.is_known(id), "{id} must not have a row");
            assert_eq!(
                book.price(id)
                    .map(|p| (p.input_per_mtok.0, p.output_per_mtok.0)),
                Some((15_000_000, 75_000_000)),
                "{id} must price at the fallback"
            );
        }
    }

    /// ADR-8 over the whole book, long-prompt tiers included: no row and no
    /// tier is dearer than the fallback in any column, except the models named
    /// here. Each is a decision not to raise the fallback, which would move the
    /// price of every unknown model: `o1`'s cached input, the long tier of the
    /// three Astra models, and the models whose own list is above 15 / 75.
    /// Every other cell is checked, so nothing can join them silently, and
    /// every name must earn its place.
    #[test]
    fn the_fallback_is_at_least_every_row_in_every_column() {
        const DEARER: &[&str] = &[
            "claude-fable-5-2-fast",
            "claude-mythos-5-2-fast",
            "gpt-5.2-pro",
            "gpt-5.4-pro",
            "gpt-5.4-pro long",
            "gpt-5.5-pro",
            "gpt-5.5-pro long",
            "gpt-5.6-cyber",
            "gpt-5.6-cyber long",
            "gpt-6-astra long",
            "gpt-6-cyber",
            "gpt-6-cyber long",
            "gpt-6.2-astra long",
            "gpt-6.2-cyber",
            "gpt-6.2-cyber long",
            "gpt-6.3-astra long",
            "o1",
        ];
        let book = default_price_book();
        let f = book.fallback().unwrap();
        let mut rows: Vec<(String, ModelPrice)> = book
            .entries()
            .into_iter()
            .map(|(id, p)| (id.to_string(), p))
            .collect();
        rows.extend(
            book.long_context_entries()
                .into_iter()
                .map(|(id, t)| (format!("{id} long"), t.price)),
        );
        let mut over = Vec::new();
        let mut used = std::collections::BTreeSet::new();
        for (id, p) in &rows {
            for (column, got, cap) in [
                ("input", p.input_per_mtok, f.input_per_mtok),
                ("output", p.output_per_mtok, f.output_per_mtok),
                ("read", p.cache_read_per_mtok, f.cache_read_per_mtok),
                ("write", p.cache_write_per_mtok, f.cache_write_per_mtok),
                (
                    "write 1h",
                    p.cache_write_1h_per_mtok,
                    f.cache_write_1h_per_mtok,
                ),
            ] {
                if got <= cap {
                    continue;
                }
                // The model under whatever name and seller: `openai/<id>`,
                // `<geo>.openai.<id>`, and an alias under its row's name.
                let tail = id.rsplit('/').next().unwrap_or(id);
                let tail = tail.split_once("openai.").map_or(tail, |(_, t)| t);
                let (name, long) = match tail.strip_suffix(" long") {
                    Some(n) => (n, " long"),
                    None => (tail, ""),
                };
                let name = OPENAI_ALIASES
                    .iter()
                    .find(|(a, _, _)| a.rsplit('/').next() == Some(name))
                    .map_or(name, |(_, row, _)| *row);
                let name = format!("{name}{long}");
                match DEARER.iter().find(|d| **d == name) {
                    Some(d) if *d != "o1" || column == "read" => {
                        used.insert(*d);
                    }
                    _ => over.push(format!("{id} {column}: {} > {}", got.0, cap.0)),
                }
            }
        }
        assert!(over.is_empty(), "above the fallback:\n{}", over.join("\n"));
        // The exceptions are real, so a stale entry does not sit here forever.
        assert_eq!(used.into_iter().collect::<Vec<_>>(), DEARER);
    }

    /// Every id a vendor sells above the 15 / 75 fallback is priced at its own
    /// rate, not at the fallback, which is less than its bill. By hand from
    /// OpenAI's, OpenRouter's and Bedrock's pages read 2026-12-24, in cents per
    /// million tokens: input, output, cache read, cache write, and the same
    /// four above 272K input tokens.
    #[test]
    fn every_id_dearer_than_the_fallback_has_its_own_row() {
        type Four = (i64, i64, i64, i64);
        let want: Vec<(&str, Four, Option<Four>)> = vec![
            (
                "openai/gpt-5.5-pro:batch",
                (1500, 9000, 1500, 1500),
                Some((3000, 13500, 3000, 3000)),
            ),
            ("openai/gpt-5.2-pro:batch", (1050, 8400, 1050, 1050), None),
            (
                "gpt-5.5-pro",
                (3000, 18000, 3000, 3000),
                Some((6000, 27000, 6000, 6000)),
            ),
            (
                "openai/gpt-5.5-pro",
                (3000, 18000, 3000, 3000),
                Some((6000, 27000, 6000, 6000)),
            ),
            (
                "openai/gpt-5.4-pro",
                (3000, 18000, 3000, 3000),
                Some((6000, 27000, 6000, 6000)),
            ),
            ("openai/gpt-5.2-pro", (2100, 16800, 2100, 2100), None),
            (
                "gpt-6.2-cyber",
                (4000, 20000, 200, 5000),
                Some((8000, 30000, 400, 10000)),
            ),
            (
                "openai/gpt-6.2-cyber",
                (4000, 20000, 200, 5000),
                Some((8000, 30000, 400, 10000)),
            ),
            (
                "gpt-6-cyber",
                (2000, 10000, 200, 2500),
                Some((4000, 15000, 400, 5000)),
            ),
            (
                "global.openai.gpt-6.2-cyber",
                (4000, 20000, 200, 5000),
                Some((8000, 30000, 400, 10000)),
            ),
            (
                "us.openai.gpt-6.2-cyber",
                (4400, 22000, 220, 5500),
                Some((8800, 33000, 440, 11000)),
            ),
            (
                "openai.gpt-6.2-cyber",
                (4400, 22000, 220, 5500),
                Some((8800, 33000, 440, 11000)),
            ),
            (
                "us.openai.gpt-6-cyber",
                (2200, 11000, 220, 2750),
                Some((4400, 16500, 440, 5500)),
            ),
            (
                "openai/gpt-6-astra-pro",
                (1000, 5000, 100, 1250),
                Some((2000, 7500, 200, 2500)),
            ),
            (
                "gpt-6-rosalind",
                (1000, 5000, 100, 1250),
                Some((2000, 7500, 200, 2500)),
            ),
            (
                "gpt-6.3-astra-law",
                (800, 4000, 40, 1000),
                Some((1600, 6000, 80, 2000)),
            ),
            (
                "global.openai.gpt-6-astra",
                (1000, 5000, 100, 1250),
                Some((2000, 7500, 200, 2500)),
            ),
            (
                "us.openai.gpt-6-astra",
                (1100, 5500, 110, 1375),
                Some((2200, 8250, 220, 2750)),
            ),
            (
                "openai.gpt-6.3-astra",
                (880, 4400, 44, 1100),
                Some((1760, 6600, 88, 2200)),
            ),
            // Below the fallback, listed beside them: each kind of geography.
            (
                "us.openai.gpt-5.5",
                (550, 3300, 55, 550),
                Some((1100, 4950, 110, 1100)),
            ),
            (
                "global.openai.gpt-5.4",
                (275, 1650, 0, 275),
                Some((550, 2475, 55, 550)),
            ),
            (
                "in.openai.gpt-5.6-terra",
                (220, 1320, 22, 275),
                Some((440, 1980, 44, 550)),
            ),
            (
                "us-gov.openai.gpt-5.6-terra",
                (270, 1620, 27, 0),
                Some((540, 2430, 54, 675)),
            ),
            (
                "us.openai.gpt-daybreak-blue-6-sol",
                (220, 1100, 22, 275),
                Some((440, 1650, 44, 550)),
            ),
        ];
        let book = default_price_book();
        let mut wrong = Vec::new();
        for (id, base, long) in want {
            // A zero is a figure that is not a whole number of cents; it is
            // checked in micro-USD below.
            let four = |p: ModelPrice, like: Four| {
                let c = |v: Microusd, w: i64| if w == 0 { 0 } else { v.0 / 10_000 };
                (
                    c(p.input_per_mtok, like.0),
                    c(p.output_per_mtok, like.1),
                    c(p.cache_read_per_mtok, like.2),
                    c(p.cache_write_per_mtok, like.3),
                )
            };
            if !book.is_known(id) {
                wrong.push(format!("{id}: no row, priced at the fallback"));
                continue;
            }
            let got = four(book.price(id).unwrap(), base);
            if got != base {
                wrong.push(format!("{id}: got {got:?}, the page says {base:?}"));
            }
            let got = book
                .long_context(id)
                .map(|t| four(t.price, long.unwrap_or((1, 1, 1, 1))));
            if got != long {
                wrong.push(format!("{id} long: got {got:?}, the page says {long:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        let row = |id: &str| book.price(id).unwrap();
        let cyber = row("us-gov.openai.gpt-5.6-cyber");
        assert_eq!(cyber.input_per_mtok, Microusd(16_875_000));
        assert_eq!(cyber.output_per_mtok, Microusd(101_250_000));
        assert_eq!(cyber.cache_read_per_mtok, Microusd(1_687_500));
        assert_eq!(cyber.cache_write_per_mtok, Microusd(21_093_750));
        assert_eq!(
            row("us.openai.gpt-5.6-cyber").output_per_mtok,
            Microusd(82_500_000)
        );
        assert_eq!(
            row("global.openai.gpt-5.4").cache_read_per_mtok,
            Microusd(275_000)
        );
        assert_eq!(
            row("us-gov.openai.gpt-5.6-terra").cache_write_per_mtok,
            Microusd(3_375_000)
        );
    }

    /// Every long-prompt tier in the shipped book, written out by hand from
    /// the vendors' pages read 2026-10-13 (gpt-5.6-sol's and the bare
    /// gemini-3.1-pro-preview's on 2026-12-09): (id, the prompt length it starts
    /// ABOVE, the long rate). The set of tiered ids is exactly this list, so a
    /// tier cannot be added or dropped without this test changing.
    #[test]
    fn every_long_prompt_tier_is_the_vendors_written_out_by_hand() {
        let haiku: Rates = (500_000, 2_500_000, 50_000, 625_000, 1_000_000);
        let haiku_r: Rates = (550_000, 2_750_000, 55_000, 687_500, 1_100_000);
        let want: Vec<(&str, u64, Rates)> = vec![
            ("anthropic.claude-haiku-5-5", 100_000, haiku_r),
            ("anthropic/claude-haiku-5.5", 100_000, haiku),
            ("claude-haiku-5-5", 100_000, haiku),
            // The Bedrock profiles read on 2026-11-23.
            ("global.anthropic.claude-haiku-5-5", 100_000, haiku),
            ("us.anthropic.claude-haiku-5-5", 100_000, haiku_r),
            ("eu.anthropic.claude-haiku-5-5", 100_000, haiku_r),
            ("jp.anthropic.claude-haiku-5-5", 100_000, haiku_r),
            ("au.anthropic.claude-haiku-5-5", 100_000, haiku_r),
            (
                "gemini-3.1-pro-preview",
                200_000,
                (4_000_000, 18_000_000, 400_000, 4_000_000, 4_000_000),
            ),
            (
                "google/gemini-2.5-pro",
                200_000,
                (2_500_000, 15_000_000, 250_000, 2_500_000, 2_500_000),
            ),
            (
                "google/gemini-3.1-pro-preview",
                200_000,
                (4_000_000, 18_000_000, 400_000, 4_000_000, 4_000_000),
            ),
            (
                "gpt-5.4",
                272_000,
                (5_000_000, 22_500_000, 500_000, 5_000_000, 5_000_000),
            ),
            (
                "gpt-5.5",
                272_000,
                (10_000_000, 45_000_000, 1_000_000, 10_000_000, 10_000_000),
            ),
            (
                "gpt-5.6-luna",
                272_000,
                (400_000, 1_800_000, 40_000, 500_000, 500_000),
            ),
            (
                "gpt-5.6-sol",
                272_000,
                (10_000_000, 45_000_000, 1_000_000, 12_500_000, 12_500_000),
            ),
            (
                "gpt-5.6-terra",
                272_000,
                (4_000_000, 18_000_000, 400_000, 5_000_000, 5_000_000),
            ),
            (
                "gpt-6-astra",
                272_000,
                (20_000_000, 75_000_000, 2_000_000, 25_000_000, 25_000_000),
            ),
            (
                "gpt-6-luna",
                272_000,
                (200_000, 750_000, 20_000, 250_000, 250_000),
            ),
            (
                "gpt-6-sol",
                272_000,
                (4_000_000, 15_000_000, 400_000, 5_000_000, 5_000_000),
            ),
            (
                "gpt-6.1-sol",
                272_000,
                (4_000_000, 15_000_000, 200_000, 5_000_000, 5_000_000),
            ),
            (
                "gpt-6.1-terra",
                272_000,
                (2_000_000, 7_500_000, 100_000, 2_500_000, 2_500_000),
            ),
            (
                "gpt-6.3-astra",
                272_000,
                (16_000_000, 60_000_000, 800_000, 20_000_000, 20_000_000),
            ),
            (
                "gpt-6.2-astra",
                272_000,
                (16_000_000, 60_000_000, 800_000, 20_000_000, 20_000_000),
            ),
            (
                "gpt-6.2-sol",
                272_000,
                (4_000_000, 15_000_000, 200_000, 5_000_000, 5_000_000),
            ),
            (
                "gpt-5.5-pro",
                272_000,
                (60_000_000, 270_000_000, 60_000_000, 60_000_000, 60_000_000),
            ),
            (
                "gpt-5.4-pro",
                272_000,
                (60_000_000, 270_000_000, 60_000_000, 60_000_000, 60_000_000),
            ),
            (
                "gpt-6.2-cyber",
                272_000,
                (80_000_000, 300_000_000, 4_000_000, 100_000_000, 100_000_000),
            ),
            (
                "gpt-6-cyber",
                272_000,
                (40_000_000, 150_000_000, 4_000_000, 50_000_000, 50_000_000),
            ),
            (
                "gpt-5.6-cyber",
                272_000,
                (25_000_000, 112_500_000, 2_500_000, 31_250_000, 31_250_000),
            ),
        ];
        let book = default_price_book();
        let got: Vec<(String, u64, Rates)> = book
            .long_context_entries()
            .into_iter()
            .map(|(id, t)| {
                let p = t.price;
                (
                    id.to_string(),
                    t.above_prompt_tokens,
                    (
                        p.input_per_mtok.0,
                        p.output_per_mtok.0,
                        p.cache_read_per_mtok.0,
                        p.cache_write_per_mtok.0,
                        p.cache_write_1h_per_mtok.0,
                    ),
                )
            })
            .collect();
        let mut want: Vec<(String, u64, Rates)> = want
            .into_iter()
            .map(|(id, a, r)| (id.to_string(), a, r))
            .collect();
        // Invariant 107: every OpenAI tier above is also OpenRouter's
        // `openai/` id, at the same rates.
        let openrouter: Vec<(String, u64, Rates)> = want
            .iter()
            .filter(|(id, _, _)| id.starts_with("gpt-"))
            .map(|(id, a, r)| (format!("{OPENROUTER_OPENAI}{id}"), *a, *r))
            .collect();
        want.extend(openrouter);
        // The ids sold at another row's rates are held by
        // `every_id_dearer_than_the_fallback_has_its_own_row`.
        let got: Vec<_> = got
            .into_iter()
            .filter(|(id, _, _)| {
                !id.contains("openai.") && !OPENAI_ALIASES.iter().any(|(a, _, _)| a == id)
            })
            .collect();
        // `long_context_entries` answers in id order.
        want.sort();
        assert_eq!(got, want);
    }

    /// Invariant 155: no row in the shipped book is left without a cache
    /// floor, so the book answers "how long must a prompt be to reach the
    /// cached rate" for every id it prices, with a number or with "the vendor
    /// names none". A row added without one fails here by name.
    #[test]
    fn every_row_in_the_shipped_book_has_a_cache_floor() {
        let book = default_price_book();
        let missing: Vec<&str> = book
            .entries()
            .into_iter()
            .map(|(id, _)| id)
            .filter(|id| book.cache_floor(id).is_none())
            .collect();
        assert!(book.entries().len() > 150, "the shipped book was read");
        assert!(missing.is_empty(), "no cache floor: {missing:?}");
    }

    /// `@decided 2026-12-10`: Vertex AI's Gemini 3.8, 3.7 and 3.6 Flash carry
    /// both dated prices the page lists, the introductory one through 2026-12-31
    /// and the standard one from 2027-01-01, non-global as every `google/`
    /// row (0.825 then 1.65 a Mtok in; 0.75 then 1.50 global). A million
    /// input tokens cost 0.825 until 10:00 UTC on 2026-12-31, when the date
    /// has begun somewhere, and 1.65 from then: the dearer side through the
    /// published window to 12:00 UTC on 2027-01-01, and after it.
    #[test]
    fn vertex_3_8_3_7_and_3_6_flash_carry_their_introductory_and_standard_prices() {
        let book = default_price_book();
        let usage = Usage {
            input_tokens: 1_000_000,
            ..Usage::default()
        };
        let new_year = Day::new(2027, 1, 1);
        for id in [
            "google/gemini-3.8-flash",
            "google/gemini-3.7-flash",
            "google/gemini-3.6-flash",
        ] {
            let at = |ms: i64| book.cost_at(id, &usage, ms);
            let (open, close) = (new_year.earliest_millis(), new_year.latest_millis());
            assert_eq!(at(open - 1), Some(Microusd(825_000)), "{id}");
            assert_eq!(at(open), Some(Microusd(1_650_000)), "{id}");
            assert_eq!(at(close - 1), Some(Microusd(1_650_000)), "{id}");
            assert_eq!(at(close), Some(Microusd(1_650_000)), "{id}");
        }
    }

    /// Invariant 155 beside 161: a Gemini API row whose platform caches below
    /// the floor its page writes publishes how it caches beside that floor,
    /// and from where: 3.8 Flash and the ids it serves as measured, Gemini 4
    /// as its page states. Vertex AI's 3.8 Flash and every other row publish
    /// nothing more than the floor.
    #[test]
    fn a_row_publishes_how_its_platform_caches_beside_the_written_floor() {
        let book = default_price_book();
        for id in ["gemini-3.8-flash", "gemini-3.7-flash", "gemini-2.5-pro"] {
            let ic = answers(&book, id).unwrap().platform_caches;
            let ic = ic.unwrap_or_else(|| panic!("{id}: no platform cache"));
            assert_eq!(
                (ic.from_prompt_tokens, ic.uncached_tail_tokens),
                (2_540, 2_030)
            );
            assert!(ic.source.starts_with("measured"), "{id}: {}", ic.source);
        }
        let carbon = answers(&book, "gemini-4-carbon").unwrap().platform_caches;
        let carbon = carbon.expect("gemini-4-carbon: no platform cache");
        assert_eq!(carbon.uncached_tail_tokens, 2_050);
        assert!(carbon.source.starts_with("https://"), "{}", carbon.source);
        for id in [
            "google/gemini-3.8-flash",
            "gemini-3.6-flash",
            "claude-opus-5-5",
            "gpt",
        ] {
            assert_eq!(answers(&book, id).unwrap().platform_caches, None, "{id}");
        }
    }

    /// An OpenRouter id whose model's own vendor has announced a retirement
    /// says so on its lifecycle answer, though OpenRouter lists no
    /// expiration date for it: OpenAI shuts GPT-4o, 4o mini, 4.1 and 4.1 mini
    /// down on 2027-01-14 and shut 4.1 nano down on 2026-10-23; Anthropic
    /// retires Opus 4.5 on 2027-01-22. An id whose vendor announces nothing
    /// carries no note.
    #[test]
    fn an_openrouter_id_names_its_vendors_announced_retirement() {
        let book = default_price_book();
        for id in [
            "openai/gpt-4o",
            "openai/gpt-4o-mini",
            "openai/gpt-4.1",
            "openai/gpt-4.1-mini",
            "openai/gpt-4.1-nano",
            "anthropic/claude-opus-4.5",
        ] {
            let a = answers(&book, id).unwrap();
            assert!(a.lifecycle.note.is_some(), "{id}");
        }
        for id in ["openai/gpt-6-sol", "anthropic/claude-opus-5.5"] {
            assert_eq!(answers(&book, id).unwrap().lifecycle.note, None, "{id}");
        }
    }

    /// An `https://` address with a host that has a dot and a path after it.
    fn names_a_page(url: &str) -> bool {
        let Some(rest) = url.strip_prefix("https://") else {
            return false;
        };
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host_ok = host.contains('.') && !host.starts_with('.') && !host.ends_with('.');
        host_ok && !path.trim_matches('/').is_empty()
    }

    /// A calendar day written `YYYY-MM-DD`, from 2026 on.
    fn is_a_day(s: &str) -> bool {
        let field = |r: std::ops::Range<usize>| s.get(r).and_then(|f| f.parse::<u32>().ok());
        let shape = s.len() == 10 && s.as_bytes()[4] == b'-' && s.as_bytes()[7] == b'-';
        let (Some(y), Some(m), Some(d)) = (field(0..4), field(5..7), field(8..10)) else {
            return false;
        };
        let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
        let days = match m {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return false,
        };
        shape && y >= 2026 && (1..=days).contains(&d)
    }

    /// Invariant 161: every row of the shipped book answers all three
    /// questions (when its price ends, where calls go after it retires, the
    /// shortest prompt its platform caches) from a vendor page read on a
    /// named day, and a row with no cache-floor number says what the page
    /// says instead. Only the three illustrative rows, which name no
    /// platform, answer with a note alone. A row added without a platform,
    /// or with no floor where its platform's page names one for every row,
    /// fails here by name.
    #[test]
    fn every_row_answers_all_three_questions_from_a_page() {
        let book = default_price_book();
        let mut wrong = Vec::new();
        let mut reads = Vec::new();
        for (id, _) in book.entries() {
            let Some(a) = answers(&book, id) else {
                wrong.push(format!("{id}: no answers"));
                continue;
            };
            for (q, ans) in [
                ("schedule", a.schedule),
                ("lifecycle", a.lifecycle),
                ("cache_floor", a.cache_floor),
            ] {
                match (ans.source, ans.note) {
                    (Some(src), _) => {
                        if !names_a_page(src.url) || !is_a_day(src.read) {
                            wrong.push(format!("{id}: {q} source {src:?}"));
                        } else {
                            reads.push((format!("{id}: {q}"), src.read));
                        }
                    }
                    (None, Some(_)) if a.platform == "illustrative" => {}
                    other => wrong.push(format!("{id}: {q} unanswered {other:?}")),
                }
            }
            let stated = matches!(book.cache_floor(id), Some(CacheFloor::Tokens(_)));
            if stated == a.cache_floor.note.is_some() {
                wrong.push(format!(
                    "{id}: floor {:?} with note {:?}",
                    book.cache_floor(id),
                    a.cache_floor.note
                ));
            }
        }
        // A platform whose page was not read again when the others were: no
        // source may be older than the newest read by more than 30 days.
        let day = |s: &str| {
            let n = |r: std::ops::Range<usize>| s[r].parse::<u8>().unwrap_or(0);
            let y = s[0..4].parse::<i32>().unwrap_or(0);
            Day::new(y, n(5..7), n(8..10)).earliest_millis() / 86_400_000
        };
        let newest = reads.iter().map(|(_, r)| day(r)).max().unwrap_or(0);
        for (what, read) in &reads {
            let lag = newest - day(read);
            if lag > 30 {
                wrong.push(format!("{what}: read {read}, {lag} days old"));
            }
        }
        assert!(book.entries().len() > 150, "the shipped book was read");
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        // The platform each kind of id is answered from.
        for (id, platform) in [
            ("gemini-3.8-flash", "gemini-api"),
            ("google/gemini-3.8-flash", "vertex-ai"),
            ("claude-opus-5-5", "anthropic"),
            ("claude-sonnet-4-5@20250929", "google-cloud-claude"),
            ("eu.anthropic.claude-sonnet-5-5", "bedrock"),
            ("in.anthropic.claude-sonnet-5-6", "bedrock"),
            ("openai.gpt-oss-120b", "bedrock"),
            ("us.openai.gpt-6-astra", "bedrock-openai"),
            ("openai.gpt-5.4", "bedrock-openai"),
            ("gpt-6-rosalind", "openai"),
            ("openai/gpt-6-astra-pro", "openrouter-openai"),
            ("anthropic/claude-opus-5.5", "openrouter-anthropic"),
            ("openai/gpt-4o", "openrouter-openai"),
            ("gpt-4o", "openai"),
            ("deepseek-v4-pro", "deepseek"),
            ("kimi-k3", "moonshot"),
            ("glm-5.3", "zai"),
            ("gpt", "illustrative"),
        ] {
            assert_eq!(
                answers(&book, id).map(|a| a.platform),
                Some(platform),
                "{id}"
            );
        }
        assert_eq!(answers(&book, "no-such-model"), None);
    }

    /// Invariant 156: no row in the shipped book is left without a lifecycle,
    /// so the book answers "is this model retiring, and what happens then"
    /// for every id it prices.
    #[test]
    fn every_row_in_the_shipped_book_has_a_lifecycle() {
        let book = default_price_book();
        let missing: Vec<&str> = book
            .entries()
            .into_iter()
            .map(|(id, _)| id)
            .filter(|id| book.lifecycle(id).is_none())
            .collect();
        assert!(missing.is_empty(), "no lifecycle: {missing:?}");
        let unpriced: Vec<&str> = RETIREMENTS
            .iter()
            .map(|(id, _, _)| *id)
            .filter(|id| !book.is_known(id))
            .collect();
        assert!(
            unpriced.is_empty(),
            "a retirement for an unpriced id: {unpriced:?}"
        );
    }

    /// Every reroute ends at an id the book prices with no retirement of its
    /// own announced as a reroute (no chain, no cycle), and every named
    /// replacement is priced.
    #[test]
    fn every_reroute_ends_at_a_priced_id_and_every_replacement_is_priced() {
        let book = default_price_book();
        let mut wrong = Vec::new();
        for (id, l) in book.lifecycle_entries() {
            if let Lifecycle::Retires(r) = l {
                if let AfterRetirement::ServedBy(t) = &r.then {
                    if !book.is_known(t) {
                        wrong.push(format!("{id} -> {t}: unpriced"));
                    }
                    if let Some(Lifecycle::Retires(Retirement {
                        then: AfterRetirement::ServedBy(next),
                        ..
                    })) = book.lifecycle(t)
                    {
                        wrong.push(format!("{id} -> {t} -> {next}: a chain"));
                    }
                }
                if let Some(rep) = &r.replacement {
                    if !book.is_known(rep) {
                        wrong.push(format!("{id}: replacement {rep} unpriced"));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The retirements written out by hand from the vendors' pages read
    /// 2026-12-09, 2026-12-10 and 2026-12-24 (the Claude API's): `(id, date or None for in effect, served-by
    /// or None for a refusal, replacement)`.
    #[test]
    fn retirements_are_the_vendors_written_out_by_hand() {
        let book = default_price_book();
        let d = |y, m, dd| Some(Day::new(y, m, dd));
        type Want = (
            &'static str,
            Option<Day>,
            Option<&'static str>,
            Option<&'static str>,
        );
        let want: &[Want] = &[
            (
                "gemini-2.5-pro",
                d(2026, 12, 1),
                Some("gemini-3.8-flash"),
                None,
            ),
            (
                "gemini-2.5-flash",
                d(2026, 12, 1),
                Some("gemini-3.5-flash-lite"),
                None,
            ),
            ("gemini-3.7-flash", None, Some("gemini-3.8-flash"), None),
            ("gemini-3.5-flash", None, Some("gemini-3.6-flash"), None),
            (
                "gemini-3.1-flash-lite",
                d(2027, 5, 7),
                None,
                Some("gemini-3.5-flash-lite"),
            ),
            (
                "gemini-4-argon",
                d(2026, 12, 15),
                Some("gemini-4-carbon"),
                None,
            ),
            (
                "google/gemini-2.5-pro",
                d(2026, 10, 20),
                None,
                Some("google/gemini-3.8-flash"),
            ),
            (
                "google/gemini-3.6-flash",
                d(2027, 1, 28),
                None,
                Some("google/gemini-4-hydrogen"),
            ),
            (
                "google/gemini-3.7-flash",
                d(2027, 1, 28),
                None,
                Some("google/gemini-4-hydrogen"),
            ),
            ("gpt-4o", d(2027, 1, 14), None, Some("gpt-6-luna")),
            ("gpt-4.1-mini", d(2027, 1, 14), None, Some("gpt-6-luna")),
            ("o1", d(2026, 10, 23), None, Some("gpt-5.6-sol")),
            ("gpt-4.1-nano", d(2026, 10, 23), None, Some("gpt-5.6-luna")),
            ("openai/o1", None, None, Some("openai/gpt-5.6-sol")),
            (
                "claude-opus-4-5",
                d(2027, 1, 22),
                None,
                Some("claude-opus-5-6"),
            ),
            (
                "claude-sonnet-4-5-20250929",
                d(2026, 11, 30),
                None,
                Some("claude-sonnet-5-6"),
            ),
            (
                "claude-sonnet-4-5",
                d(2026, 11, 30),
                None,
                Some("claude-sonnet-5-6"),
            ),
            ("claude-opus-4-5@20251101", d(2027, 1, 22), None, None),
            (
                "claude-sonnet-4-5@20250929",
                d(2026, 12, 8),
                None,
                Some("claude-sonnet-4-6"),
            ),
            (
                "anthropic.claude-sonnet-4-5-20250929-v1:0",
                d(2027, 4, 8),
                None,
                Some("anthropic.claude-sonnet-5-5"),
            ),
            (
                "jp.anthropic.claude-sonnet-4-5-20250929-v1:0",
                d(2027, 4, 8),
                None,
                Some("jp.anthropic.claude-sonnet-5-5"),
            ),
            (
                "global.anthropic.claude-opus-4-5-20251101-v1:0",
                d(2027, 5, 23),
                None,
                Some("global.anthropic.claude-opus-5-5"),
            ),
        ];
        let mut wrong = Vec::new();
        for (id, on, served_by, replacement) in want {
            let got = match book.lifecycle(id) {
                Some(Lifecycle::Retires(r)) => (
                    r.on,
                    match &r.then {
                        AfterRetirement::ServedBy(t) => Some(t.as_str()),
                        AfterRetirement::Refused => None,
                    },
                    r.replacement.as_deref(),
                ),
                other => {
                    wrong.push(format!("{id}: {other:?}"));
                    continue;
                }
            };
            if got != (*on, *served_by, *replacement) {
                wrong.push(format!("{id}: got {got:?}"));
            }
        }
        // Not announced: a current model, an OpenRouter twin of a retiring
        // OpenAI model (OpenRouter's `expiration_date` is null), a current
        // Bedrock model, and 2.5 Flash-Lite on the Gemini API.
        for id in [
            "gpt-6-luna",
            "openai/gpt-4o",
            "openai/gpt-4.1-nano",
            "anthropic/claude-opus-4.5",
            "anthropic.claude-sonnet-4-6",
            "gemini-2.5-flash-lite",
        ] {
            if book.lifecycle(id) != Some(&Lifecycle::NotAnnounced) {
                wrong.push(format!("{id}: {:?}, none announced", book.lifecycle(id)));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// `gemini-2.5-pro` on the Gemini API is billed as `gemini-3.8-flash`
    /// after 2026-12-01: through the step, the row follows its replacement.
    #[test]
    fn a_rerouted_gemini_id_is_priced_as_its_replacement_after_the_date() {
        let book = default_price_book();
        let u = Usage {
            input_tokens: 2_900,
            ..Usage::default()
        };
        let after = Day::new(2026, 12, 2).latest_millis();
        // The row already carries 3.8 Flash's rate, so the two costs agree on
        // any date: this pins the row, not the reroute. The reroute is held by
        // the served-by answer below and by `tests/it/retired_models.rs`'s
        // book whose rates differ.
        assert_eq!(book.price("gemini-2.5-pro"), book.price("gemini-3.8-flash"));
        assert_eq!(
            book.cost_at("gemini-2.5-pro", &u, after),
            book.cost_at("gemini-3.8-flash", &u, after)
        );
        assert_eq!(
            book.served_by_at("gemini-2.5-pro", after).as_deref(),
            Some("gemini-3.8-flash")
        );
        // 3.1 Flash-Lite is shut down on 2027-05-07, not rerouted: nothing
        // serves it after the date, and its row keeps its own rate (0.25 /
        // 1.50), not 3.5 Flash-Lite's (0.30 / 2.50).
        let later = Day::new(2027, 5, 8).latest_millis();
        assert_eq!(book.served_by_at("gemini-3.1-flash-lite", after), None);
        assert_eq!(book.served_by_at("gemini-3.1-flash-lite", later), None);
        let lite = Usage {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            ..Usage::default()
        };
        assert_eq!(
            book.cost_at("gemini-3.1-flash-lite", &lite, after),
            Some(Microusd(1_750_000))
        );
        assert_eq!(
            book.cost_at("gemini-3.1-flash-lite", &lite, later),
            Some(Microusd(1_750_000))
        );
    }

    /// Invariant 157: no row in the shipped book is left without a schedule,
    /// so the book answers "when does this price end" for every id it prices,
    /// with a date or with "no change announced".
    #[test]
    fn every_row_in_the_shipped_book_has_a_schedule() {
        let book = default_price_book();
        let missing: Vec<&str> = book
            .entries()
            .into_iter()
            .map(|(id, _)| id)
            .filter(|id| book.schedule(id).is_none())
            .collect();
        assert!(missing.is_empty(), "no schedule: {missing:?}");
        let unpriced: Vec<&str> = SCHEDULES
            .iter()
            .map(|(id, _, _)| *id)
            .filter(|id| !book.is_known(id))
            .collect();
        assert!(
            unpriced.is_empty(),
            "a schedule for an unpriced id: {unpriced:?}"
        );
    }

    /// The five rates an id is charged at an instant, read back through
    /// `cost_at` one million tokens of each kind at a time: input, output,
    /// cache read, 5-minute write, 1-hour write.
    fn rates_at(book: &PriceBook, id: &str, at: i64) -> Option<Rates> {
        let one = |u: Usage| book.cost_at(id, &u, at).map(|c| c.0);
        let m = 1_000_000;
        Some((
            one(Usage {
                input_tokens: m,
                ..Usage::default()
            })?,
            one(Usage {
                output_tokens: m,
                ..Usage::default()
            })?,
            one(Usage {
                cache_read_tokens: m,
                ..Usage::default()
            })?,
            one(Usage {
                cache_write_tokens: m,
                ..Usage::default()
            })?,
            one(Usage {
                cache_write_tokens: m,
                cache_write_1h_tokens: m,
                ..Usage::default()
            })?,
        ))
    }

    /// The dated prices written out by hand from the pages read 2026-12-09,
    /// every one of the five rates on both sides of each step: Gemini 3.8
    /// and 3.6 Flash on the Gemini API go from 0.75 / 3.75 / 0.075 (the
    /// writes at the input rate) to 1.50 / 7.50 / 0.15 on 2027-01-01, and the
    /// ids rerouted to them follow; Vertex AI's non-global Gemini 4 Neon and
    /// Hydrogen keep their input, output and read and gain a cache write of
    /// 4.125 and 2.0625 on 2027-01-12. Vertex AI's non-global 3.8, 3.7
    /// and 3.6 Flash go from 0.825 / 4.125 / 0.0825 to 1.65 / 8.25 / 0.165 on
    /// 2027-01-01.
    #[test]
    fn dated_prices_are_the_vendors_written_out_by_hand() {
        let book = default_price_book();
        let before = Day::new(2026, 12, 30).latest_millis();
        let jan = Day::new(2027, 1, 2).latest_millis();
        let mid_jan = Day::new(2027, 1, 13).latest_millis();
        let flash_now: Rates = (750_000, 3_750_000, 75_000, 750_000, 750_000);
        let flash_2027: Rates = (1_500_000, 7_500_000, 150_000, 1_500_000, 1_500_000);
        let vertex_flash: Rates = (1_650_000, 8_250_000, 165_000, 1_650_000, 1_650_000);
        let mut want: Vec<(&str, i64, Rates)> = Vec::new();
        for id in [
            "gemini-3.8-flash",
            "gemini-3.6-flash",
            "gemini-3.7-flash",
            "gemini-3.5-flash",
            "gemini-2.5-pro",
        ] {
            want.push((id, before, flash_now));
            want.push((id, jan, flash_2027));
        }
        want.extend([
            (
                "google/gemini-4-neon",
                jan,
                (3_300_000, 16_500_000, 165_000, 3_300_000, 3_300_000),
            ),
            (
                "google/gemini-4-neon",
                mid_jan,
                (3_300_000, 16_500_000, 165_000, 4_125_000, 4_125_000),
            ),
            (
                "google/gemini-4-hydrogen",
                jan,
                (1_650_000, 8_250_000, 82_500, 1_650_000, 1_650_000),
            ),
            (
                "google/gemini-4-hydrogen",
                mid_jan,
                (1_650_000, 8_250_000, 82_500, 2_062_500, 2_062_500),
            ),
        ]);
        let vertex_intro: Rates = (825_000, 4_125_000, 82_500, 825_000, 825_000);
        for id in [
            "google/gemini-3.8-flash",
            "google/gemini-3.7-flash",
            "google/gemini-3.6-flash",
        ] {
            want.push((id, before, vertex_intro));
            want.push((id, jan, vertex_flash));
        }
        let wrong: Vec<String> = want
            .into_iter()
            .filter_map(|(id, at, r)| {
                let got = rates_at(&book, id, at);
                (got != Some(r)).then(|| format!("{id} at {at}: got {got:?}, want {r:?}"))
            })
            .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// A step repeats every column of the row, so a column the vendor does
    /// not change at the step must equal the row's own: otherwise an edit of
    /// the row would be undone on the step's date by a stale copy. Written
    /// out per step: which of input, output, cache read, write and 1-hour
    /// write the vendor changes there.
    #[test]
    fn a_steps_unchanged_columns_are_the_rows_own() {
        let book = default_price_book();
        let changed: &[(&str, [bool; 5])] = &[
            ("gemini-3.8-flash", [true; 5]),
            ("gemini-3.6-flash", [true; 5]),
            ("google/gemini-3.8-flash", [true; 5]),
            ("google/gemini-3.7-flash", [true; 5]),
            ("google/gemini-3.6-flash", [true; 5]),
            ("google/gemini-4-neon", [false, false, false, true, true]),
            (
                "google/gemini-4-hydrogen",
                [false, false, false, true, true],
            ),
        ];
        let cols = |p: &ModelPrice| {
            [
                p.input_per_mtok.0,
                p.output_per_mtok.0,
                p.cache_read_per_mtok.0,
                p.cache_write_per_mtok.0,
                p.cache_write_1h_per_mtok.0,
            ]
        };
        let mut wrong = Vec::new();
        for (id, change) in changed {
            let row = cols(&book.price(id).unwrap());
            let Some(Schedule::Steps(steps)) = book.schedule(id) else {
                wrong.push(format!("{id}: no steps"));
                continue;
            };
            let step = cols(&steps[0].price);
            for i in 0..5 {
                if change[i] == (row[i] == step[i]) {
                    wrong.push(format!(
                        "{id} column {i}: row {}, step {}, the vendor {} it",
                        row[i],
                        step[i],
                        if change[i] { "changes" } else { "keeps" }
                    ));
                }
            }
        }
        assert_eq!(
            SCHEDULES.len(),
            changed.len(),
            "every SCHEDULES row is listed here"
        );
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Every id the floor tables name is an id the book prices, so a typo in a
    /// table cannot drop a floor silently (`insert_cache_floor` keeps nothing
    /// for an unpriced id).
    #[test]
    fn every_id_the_floor_tables_name_is_priced() {
        let book = default_price_book();
        let named = GEMINI_CACHE_FLOOR
            .iter()
            .map(|(id, _)| *id)
            .chain(OPENAI_CACHE_FLOOR_1024.iter().copied());
        let unpriced: Vec<&str> = named.filter(|id| !book.is_known(id)).collect();
        assert!(
            unpriced.is_empty(),
            "floor for an unpriced id: {unpriced:?}"
        );
    }

    /// Amazon Bedrock in Europe (Frankfurt), eu-central-1, written out by hand
    /// from AWS's Price List offer file for that region (publication
    /// 2026-12-04, read 2026-12-09), per Mtok: input, output, cache read,
    /// cache write, 1-hour write.
    #[test]
    fn bedrock_eu_central_1_ids_price_at_the_regions_rate() {
        let book = default_price_book();
        let want: &[(&str, Rates)] = &[
            (
                "amazon.nova-2-lite-v1:0",
                (429_000, 3_597_000, 107_250, 0, 0),
            ),
            (
                "eu.amazon.nova-2-lite-v1:0",
                (429_000, 3_597_000, 107_250, 0, 0),
            ),
            (
                "global.amazon.nova-2-lite-v1:0",
                (390_000, 3_270_000, 97_500, 0, 0),
            ),
            ("amazon.nova-micro-v1:0", (46_000, 184_000, 11_500, 0, 0)),
            ("eu.amazon.nova-micro-v1:0", (46_000, 184_000, 11_500, 0, 0)),
            ("amazon.nova-lite-v1:0", (78_000, 312_000, 19_500, 0, 0)),
            ("eu.amazon.nova-lite-v1:0", (78_000, 312_000, 19_500, 0, 0)),
            (
                "amazon.nova-pro-v1:0",
                (1_050_000, 4_200_000, 262_500, 0, 0),
            ),
            (
                "eu.amazon.nova-pro-v1:0",
                (1_050_000, 4_200_000, 262_500, 0, 0),
            ),
            (
                "openai.gpt-oss-20b-1:0",
                (90_000, 400_000, 90_000, 90_000, 90_000),
            ),
            (
                "openai.gpt-oss-20b",
                (90_000, 400_000, 90_000, 90_000, 90_000),
            ),
            (
                "openai.gpt-oss-120b-1:0",
                (200_000, 790_000, 200_000, 200_000, 200_000),
            ),
            (
                "openai.gpt-oss-120b",
                (200_000, 790_000, 200_000, 200_000, 200_000),
            ),
        ];
        let mut wrong = Vec::new();
        for (id, r) in want {
            if !book.is_known(id) {
                wrong.push(format!("{id}: no row, priced at the fallback"));
                continue;
            }
            let p = book.price(id).unwrap();
            let got = (
                p.input_per_mtok.0,
                p.output_per_mtok.0,
                p.cache_read_per_mtok.0,
                p.cache_write_per_mtok.0,
                p.cache_write_1h_per_mtok.0,
            );
            if got != *r {
                wrong.push(format!("{id}: got {got:?}, the offer file says {r:?}"));
            }
            let floor = if id.contains("amazon.nova") {
                CacheFloor::Tokens(1_000)
            } else {
                CacheFloor::NotStated
            };
            if book.cache_floor(id) != Some(floor) {
                wrong.push(format!(
                    "{id}: floor {:?}, the page says {floor:?}",
                    book.cache_floor(id)
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The `us.` profile of every Nova model that has a bare row, written out
    /// by hand from AWS's Price List offer files for us-east-1, us-east-2 and
    /// us-west-2 (publication 2026-12-11, read 2026-12-16; the three files
    /// quote the same rates), per Mtok: input, output, cache read, cache write,
    /// 1-hour write. Without these rows the profile fell to the fallback, which
    /// is tens of times the real price.
    #[test]
    fn the_us_profile_of_a_nova_model_is_priced_at_the_us_rate_not_the_fallback() {
        let book = default_price_book();
        let want: Vec<(&str, Rates)> = vec![
            (
                "us.amazon.nova-2-lite-v1:0",
                (330_000, 2_750_000, 82_500, 0, 0),
            ),
            ("us.amazon.nova-micro-v1:0", (35_000, 140_000, 8_750, 0, 0)),
            ("us.amazon.nova-lite-v1:0", (60_000, 240_000, 15_000, 0, 0)),
            (
                "us.amazon.nova-pro-v1:0",
                (800_000, 3_200_000, 200_000, 0, 0),
            ),
        ];
        let mut wrong = Vec::new();
        for (id, r) in want {
            if !book.is_known(id) {
                wrong.push(format!("{id}: no row, priced at the fallback"));
                continue;
            }
            let p = book.price(id).unwrap();
            let got = (
                p.input_per_mtok.0,
                p.output_per_mtok.0,
                p.cache_read_per_mtok.0,
                p.cache_write_per_mtok.0,
                p.cache_write_1h_per_mtok.0,
            );
            if got != r {
                wrong.push(format!("{id}: got {got:?}, the offer files say {r:?}"));
            }
            if book.cache_floor(id) != Some(CacheFloor::Tokens(1_000)) {
                wrong.push(format!("{id}: no Nova cache floor"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// An id that names a model nobody priced is charged the fallback rate
    /// (15 / 75 per Mtok) and says so; it is never free.
    #[test]
    fn a_well_formed_id_nobody_priced_costs_the_fallback_and_never_zero() {
        let book = default_price_book();
        let id = "apac.amazon.nova-lite-v1:0";
        assert!(!book.is_known(id), "apac is priced per source region: none");
        let usage = Usage {
            input_tokens: 1_000,
            output_tokens: 1_000,
            ..Usage::default()
        };
        assert_eq!(book.cost(id, &usage), Some(Microusd(90_000)));
    }

    /// The call that settled at the fallback: 1,000 input and 200 output
    /// tokens to Nova 2 Lite in Frankfurt cost 1,000 x 0.429 + 200 x 3.597 =
    /// 1,148.4 micro-USD, rounded up to 1,149, not the fallback's 30,000.
    #[test]
    fn a_nova_2_lite_call_in_frankfurt_is_priced_at_its_rate_not_the_fallback() {
        let usage = Usage {
            input_tokens: 1_000,
            output_tokens: 200,
            ..Usage::default()
        };
        assert_eq!(
            default_price_book().cost("eu.amazon.nova-2-lite-v1:0", &usage),
            Some(Microusd(1_149))
        );
    }

    /// The floors written out by hand from the vendors' pages read 2026-12-09
    /// (invariant 155): Anthropic's and Bedrock's prompt-caching pages, the
    /// Gemini API's and Vertex AI's context-caching pages, OpenAI's
    /// prompt-caching guide, DeepSeek's, Moonshot's and Z.ai's caching guides
    /// (none names a minimum). `None` is "the vendor names none".
    #[test]
    fn cache_floors_are_the_vendors_written_out_by_hand() {
        let book = default_price_book();
        let want: Vec<(&str, Option<u32>)> = vec![
            ("claude-fable-5-2", Some(512)),
            ("claude-opus-5-6", Some(512)),
            ("claude-sonnet-5-6", Some(512)),
            ("us.anthropic.claude-opus-5-6", Some(512)),
            ("in.anthropic.claude-sonnet-5-6", Some(512)),
            ("anthropic/claude-opus-5.6", Some(512)),
            ("global.anthropic.claude-sonnet-5-5", Some(512)),
            ("claude-haiku-5-5", Some(512)),
            ("claude-opus-4-8", Some(1_024)),
            ("claude-sonnet-5", Some(1_024)),
            // Opus 4.7: 2,048 on the Claude API, 4,096 on Bedrock, and the
            // higher on OpenRouter, which may route to either.
            ("claude-opus-4-7", Some(2_048)),
            ("anthropic.claude-opus-4-7", Some(4_096)),
            ("anthropic/claude-opus-4.7", Some(4_096)),
            ("claude-haiku-4-5", Some(4_096)),
            ("us.anthropic.claude-haiku-4-5-20251001-v1:0", Some(4_096)),
            ("claude-sonnet-4-5", None),
            ("gemini-4-carbon", Some(4_096)),
            ("gemini-3.8-flash", Some(4_096)),
            // Served by gemini-3.8-flash since 2026-12-01.
            ("gemini-2.5-pro", Some(4_096)),
            ("gemini-2.5-flash", Some(4_096)),
            ("gemini-2.5-flash-lite", Some(2_048)),
            ("google/gemini-3.8-flash", Some(6_144)),
            ("google/gemini-3.8-flash-cyber", Some(6_144)),
            ("google/gemini-3.7-flash", Some(6_144)),
            ("google/gemini-3.1-pro-preview", Some(6_144)),
            ("google/gemini-3.6-flash", Some(4_096)),
            ("google/gemini-4-neon", Some(4_096)),
            ("google/gemini-2.5-pro", Some(2_048)),
            ("gpt-6.1-sol", Some(1_024)),
            ("openai/gpt-6.1-sol", Some(1_024)),
            ("gpt-5.6-luna", Some(1_024)),
            ("gpt-5.5", None),
            ("gpt-4o", None),
            ("openai/gpt-4o", None),
            ("deepseek-flash", None),
            ("kimi-k3", None),
            ("glm-5.3", None),
            ("eu.amazon.nova-2-lite-v1:0", Some(1_000)),
            ("amazon.nova-pro-v1:0", Some(1_000)),
            ("openai.gpt-oss-120b", None),
            ("us.openai.gpt-6-astra", Some(1_024)),
            ("openai.gpt-6.3-astra", None),
            ("us-gov.openai.gpt-5.4", None),
            ("gpt-6.2-cyber", Some(1_024)),
            ("gpt-6-rosalind", Some(1_024)),
            ("gpt-5.5-pro", None),
            ("claude-sonnet", None),
        ];
        let mut wrong = Vec::new();
        for (id, floor) in want {
            let got = book.cache_floor(id).map(CacheFloor::tokens);
            if got != Some(floor) {
                wrong.push(format!("{id}: got {got:?}, the page says {floor:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn opus_4_5_is_the_most_expensive_entry_the_fallback_stays_conservative() {
        // ADR-8: the fallback should remain at least as expensive as any
        // known model, so an unrecognized model is never under-reserved
        // relative to what we do know how to price.
        let book = default_price_book();
        let usage = Usage {
            input_tokens: 1_000_000,
            output_tokens: 1_000_000,
            ..Default::default()
        };
        let opus_cost = book.cost("claude-opus-4-5", &usage).unwrap();
        let fallback_cost = book.cost("truly-unknown-model", &usage).unwrap();
        assert!(fallback_cost >= opus_cost);
    }
}
