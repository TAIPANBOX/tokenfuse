//! Invariant 198: a body the gateway cannot read is stopped at the LLM doors wherever
//! something that judges what a call says can stop it, and is never answered from the cache.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use tokenfuse_core::cache::{CacheConfig, CacheMode, HashEmbedder, SemanticCache};
use tokenfuse_core::taint::FirewallMode;
use tokenfuse_core::{DlpMode, Microusd, Mode};
use tokenfuse_gateway::firewall::FirewallConfig;
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wardryx::{FailMode, Wardryx, WardryxMode};
use tokenfuse_gateway::wasmpolicy::WasmEval;
use tokenfuse_gateway::wire::Wire;

use super::masking_works_on_values::{assert_malformed, through, Said};

const DOORS: [Wire; 2] = [Wire::Anthropic, Wire::OpenAi];

/// Bodies that ask `text` and that a scanner of JSON text reads to the end, and one that
/// nothing does.
fn bodies(text: &str) -> Vec<(&'static str, String)> {
    let asks = |text: &str, more: &str| {
        format!(
            "{{\"model\":\"gpt-4o\",\"max_tokens\":10,\"messages\":[\
             {{\"role\":\"user\",\"content\":\"{text}\"}}]{more}}}"
        )
    };
    let deep = format!(",\"metadata\":{}1{}", "[".repeat(200), "]".repeat(200));
    vec![
        ("half an emoji", asks(&format!("{text} \\ud83d"), "")),
        ("nested over 128", asks(text, &deep)),
        (
            "a number out of range",
            asks(text, ",\"temperature\":1e999"),
        ),
        ("a member twice", asks(text, ",\"max_tokens\":20")),
        (
            "a member twice deep inside",
            asks(text, ",\"metadata\":{\"a\":{\"b\":1,\"b\":2}}"),
        ),
        (
            "a member in another spelling",
            asks(text, ",\"Max_Tokens\":20"),
        ),
        (
            "a member in letters outside ASCII",
            asks(text, ",\"\u{17f}ystem\":\"a\""),
        ),
        (
            "a block's member in another spelling",
            asks(
                text,
                ",\"system\":[{\"type\":\"text\",\"text\":\"a\",\"Text\":\"b\"}]",
            ),
        ),
        ("plain text", text.to_string()),
    ]
}

/// A loaded policy that stops nothing.
struct Allows;

impl WasmEval for Allows {
    fn evaluate(&self, _: i64, _: i64, _: i64, _: u32, _: u32) -> i32 {
        0
    }
}

/// A policy plane that nobody answers for.
fn wardryx(mode: WardryxMode) -> Arc<Wardryx> {
    Arc::new(Wardryx::new(
        mode,
        FailMode::Open,
        "http://127.0.0.1:1",
        None,
        Duration::from_millis(200),
        Duration::ZERO,
    ))
}

fn firewall(mode: FirewallMode) -> Arc<FirewallConfig> {
    Arc::new(FirewallConfig::defaults(mode))
}

fn off(st: AppState) -> AppState {
    st.with_dlp(DlpMode::Off).with_dlp_pii(DlpMode::Off)
}

type Set = fn(AppState) -> AppState;

fn assert_nothing_spent(what: &str, said: &Said) {
    let run = said.run.unwrap();
    assert_eq!(run.reserved, Microusd::ZERO, "{what}");
    assert_eq!(run.spent, Microusd::ZERO, "{what}");
    assert_eq!(run.steps, 0, "{what}");
}

#[tokio::test]
async fn it_is_refused_where_what_a_call_says_can_stop_it() {
    let judges: [(&str, Mode, Set); 8] = [
        ("the budget", Mode::Enforce, off),
        ("secrets are masked", Mode::Shadow, |st| {
            off(st).with_dlp(DlpMode::Mask)
        }),
        ("secrets are blocked", Mode::Shadow, |st| {
            off(st).with_dlp(DlpMode::Block)
        }),
        ("PII is masked", Mode::Shadow, |st| {
            off(st).with_dlp_pii(DlpMode::Mask)
        }),
        ("PII is blocked", Mode::Shadow, |st| {
            off(st).with_dlp_pii(DlpMode::Block)
        }),
        ("the firewall", Mode::Shadow, |st| {
            off(st).with_firewall(firewall(FirewallMode::Enforce))
        }),
        ("Wardryx", Mode::Shadow, |st| {
            off(st).with_wardryx(wardryx(WardryxMode::Enforce))
        }),
        ("a loaded policy", Mode::Warn, |st| {
            off(st).with_wasm(Arc::new(Allows))
        }),
    ];
    for (judge, mode, set) in judges {
        for wire in DOORS {
            for (kind, body) in bodies("hi") {
                let what = format!("{judge}, {wire:?}, {kind}");
                let app = tokenfuse_gateway::app;
                let said = through(app, wire, mode, &set, Some("run-unread"), body.as_bytes());
                let said = said.await;
                assert_malformed(&what, wire, &said);
                assert_nothing_spent(&what, &said);
            }
        }
    }
}

#[tokio::test]
async fn it_goes_on_as_it_came_where_nothing_stops_a_call_and_the_answer_says_so() {
    let modes: [(&str, Mode, Set); 3] = [
        ("everything off", Mode::Shadow, off),
        ("a warning", Mode::Warn, off),
        ("everything in shadow", Mode::Shadow, |st| {
            st.with_dlp(DlpMode::Shadow)
                .with_dlp_pii(DlpMode::Shadow)
                .with_firewall(firewall(FirewallMode::Shadow))
                .with_wardryx(wardryx(WardryxMode::Shadow))
        }),
    ];
    for (name, mode, set) in modes {
        for wire in DOORS {
            for (kind, body) in bodies("hi") {
                let what = format!("{name}, {wire:?}, {kind}");
                let app = tokenfuse_gateway::app;
                let said = through(app, wire, mode, &set, Some("run-unread"), body.as_bytes());
                let said = said.await;
                assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
                assert_eq!(said.sent, [body], "{what}");
                assert!(
                    said.would.contains("unread_body: the request body is not"),
                    "{what}: {}",
                    said.would
                );
            }
        }
    }
}

/// Only the members this gateway reads have one spelling. What a caller names is its own.
#[tokio::test]
async fn names_that_a_caller_gives_are_its_own() {
    let own = r#"{"Name":"a","name":"b","ID":1,"id":2,"Type":3}"#;
    let body = format!(
        "{{\"model\":\"gpt-4o\",\"max_tokens\":10,\"metadata\":{own},\"X_Extra\":1,\
         \"tools\":[{{\"name\":\"t\",\"input_schema\":{{\"type\":\"object\",\"properties\":{own}}}}}],\
         \"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}},\
         {{\"role\":\"assistant\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{own}}}]}},\
         {{\"role\":\"user\",\"content\":[{{\"type\":\"tool_result\",\"tool_use_id\":\"1\",\"content\":\"ok\"}}]}}]}}"
    );
    for wire in DOORS {
        let app = tokenfuse_gateway::app;
        let run = Some("run-own-names");
        let said = through(app, wire, Mode::Enforce, &|st| st, run, body.as_bytes()).await;
        assert_eq!(said.status, StatusCode::OK, "{wire:?}: {}", said.body);
        assert_eq!(said.sent, [body.as_str()], "{wire:?}");
        assert_eq!(said.would, "", "{wire:?}");
    }
}

/// A call that names no run is metered by nobody and judged by nobody.
#[tokio::test]
async fn it_goes_on_as_it_came_in_a_call_that_names_no_run() {
    for wire in DOORS {
        for (kind, body) in bodies("hi") {
            let what = format!("{wire:?}, {kind}");
            let app = tokenfuse_gateway::app;
            let said = through(app, wire, Mode::Enforce, &|st| st, None, body.as_bytes()).await;
            assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
            assert_eq!(said.sent, [body], "{what}");
            assert_eq!(said.would, "", "{what}");
        }
    }
}

/// Two prompts nobody can read look the same to the cache, whatever they ask.
#[tokio::test]
async fn it_is_never_answered_from_the_cache() {
    let readable = |text: &str| {
        format!(
            "{{\"model\":\"gpt-4o\",\"max_tokens\":10,\"messages\":[\
             {{\"role\":\"user\",\"content\":\"{text}\"}}]}}"
        )
    };
    let first = bodies("what is the capital of France");
    let second = bodies("how do I boil an egg");
    let asked =
        |(kind, one): (&'static str, String), (_, two): (&'static str, String)| (kind, one, two, 1);
    let mut pairs: Vec<_> = first
        .into_iter()
        .zip(second)
        .map(|(a, b)| asked(a, b))
        .collect();
    // The cache is on: the same prompt twice is one call.
    pairs.push(("a prompt it can read", readable("hi"), readable("hi"), 0));
    for (kind, one, two, calls) in pairs {
        for wire in DOORS {
            let cache = Arc::new(SemanticCache::new(
                Box::new(HashEmbedder::default()),
                CacheConfig {
                    mode: CacheMode::On,
                    ..Default::default()
                },
            ));
            let set = |st| off(st).with_cache(Arc::clone(&cache));
            let app = tokenfuse_gateway::app;
            for (run, body, calls) in [("run-1", &one, 1), ("run-2", &two, calls)] {
                let what = format!("{wire:?}, {kind}, {run}");
                let said = through(app, wire, Mode::Shadow, &set, Some(run), body.as_bytes()).await;
                assert_eq!(said.status, StatusCode::OK, "{what}: {}", said.body);
                assert_eq!(said.sent.len(), calls, "{what}");
            }
        }
    }
}
