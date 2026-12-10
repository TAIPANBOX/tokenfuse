//! Invariant 156 end to end: the real `HttpProvider` against a local upstream
//! through `app()`, priced by the book the binary ships. A retired id the
//! Gemini API reroutes is charged as its replacement and says so; an answer
//! naming another model can raise a charge and never lower it; and
//! `GET /v1/price-book` lists every row's lifecycle and what the process saw.
//!
//! Expected figures are read from the shipped book at the moment of the call
//! rather than written as numbers, because the book's rates are dated and the
//! test must hold on any day: what is asserted is which model the call was
//! priced as.
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use serde_json::json;
use std::sync::Arc;
use tokenfuse_core::{
    AfterRetirement, Day, Ledger, Lifecycle, Microusd, Mode, ModelPrice, Policy, PriceBook,
    Retirement, Usage,
};
use tokenfuse_gateway::provider::HttpProvider;
use tokenfuse_gateway::{state::AppState, wire::Wire};
use tower::ServiceExt;

const USAGE: &str = r#"{"prompt_tokens":1000,"completion_tokens":500,"total_tokens":1500}"#;

fn usage() -> Usage {
    Usage {
        input_tokens: 1_000,
        output_tokens: 500,
        ..Usage::default()
    }
}

/// Serves one HTTP answer on a local port and returns its address.
async fn upstream(body: String) -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 8192];
        #[allow(clippy::unused_io_amount)]
        socket.read(&mut request).await.unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        socket.write_all(head.as_bytes()).await.unwrap();
        socket.write_all(body.as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    address
}

fn book() -> PriceBook {
    tokenfuse_gateway::pricebook::default_price_book()
}

/// One call for `requested` answered as `answered`; the run's spend and the
/// `x-fuse-model-retired` header.
async fn call(run: &str, requested: &str, answered: &str) -> (Microusd, Option<String>, AppState) {
    call_with(book(), run, requested, answered).await
}

/// [`call`] priced by `prices` rather than the shipped book.
async fn call_with(
    prices: PriceBook,
    run: &str,
    requested: &str,
    answered: &str,
) -> (Microusd, Option<String>, AppState) {
    let body = format!(
        r#"{{"id":"x","object":"chat.completion","model":"{answered}","choices":[{{"index":0,"message":{{"role":"assistant","content":"hi"}},"finish_reason":"stop"}}],"usage":{USAGE}}}"#
    );
    let address = upstream(body).await;
    let ledger = Arc::new(Ledger::new());
    let st = AppState::new(
        ledger.clone(),
        Arc::new(prices),
        Arc::new(Policy {
            mode: Mode::Enforce,
            ..Default::default()
        }),
        Arc::new(HttpProvider::new(format!("http://{address}"))),
        "retired-models",
    )
    .with_wire(Wire::OpenAi);
    let response = tokenfuse_gateway::app(st.clone())
        .oneshot(
            Request::post("/v1/chat/completions")
                .header("content-type", "application/json")
                .header("x-fuse-run-id", run)
                .header("x-fuse-budget-usd", "10")
                .body(Body::from(
                    json!({
                        "model": requested,
                        "max_tokens": 1000,
                        "messages": [{"role": "user", "content": "hi"}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let retired = response
        .headers()
        .get("x-fuse-model-retired")
        .map(|v| v.to_str().unwrap().to_string());
    let _ = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (ledger.snapshot(run).unwrap().spent, retired, st)
}

fn now() -> i64 {
    tokenfuse_gateway::sink::now_millis()
}

/// `gemini-2.5-pro` on the Gemini API has been served by `gemini-3.8-flash`
/// since 2026-12-01: charged as 3.8 Flash and named as retired, whether the
/// answer names the replacement or keeps the id asked for.
#[tokio::test]
async fn a_rerouted_gemini_api_id_is_charged_as_its_replacement_and_says_so() {
    for answered in ["gemini-3.8-flash", "gemini-2.5-pro"] {
        let (spent, retired, _) =
            call(&format!("reroute-{answered}"), "gemini-2.5-pro", answered).await;
        let want = book().cost_at("gemini-3.8-flash", &usage(), now()).unwrap();
        assert_eq!(spent, want, "answered {answered}");
        assert_eq!(
            retired.as_deref(),
            Some("on=2026-12-01; served-by=gemini-3.8-flash"),
            "answered {answered}"
        );
    }
}

/// An answer naming a dearer model the book prices is charged at that model;
/// one naming a cheaper model is charged at the model asked for.
#[tokio::test]
async fn an_answering_model_raises_a_charge_and_never_lowers_it() {
    let (raised, retired, _) = call("dearer", "gpt-6-luna", "gpt-6-astra").await;
    assert_eq!(
        raised,
        book().cost_at("gpt-6-astra", &usage(), now()).unwrap()
    );
    assert_eq!(retired, None);
    let (kept, _, _) = call("cheaper", "gpt-6-astra", "gpt-6-luna").await;
    assert_eq!(
        kept,
        book().cost_at("gpt-6-astra", &usage(), now()).unwrap()
    );
    let (snapshot, _, _) = call("snapshot", "gpt-6-luna", "gpt-6-luna-2026-11-01").await;
    assert_eq!(
        snapshot,
        book().cost_at("gpt-6-luna", &usage(), now()).unwrap()
    );
}

/// `GET /v1/price-book` lists every row's lifecycle and the substitution the
/// process saw.
#[tokio::test]
async fn the_price_book_route_lists_lifecycles_and_what_was_seen() {
    let (_, _, st) = call("route", "gpt-6-luna", "gpt-6-sol").await;
    let response = tokenfuse_gateway::app(st)
        .oneshot(Request::get("/v1/price-book").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let doc: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
    let rows = doc["lifecycle"].as_array().unwrap();
    assert_eq!(
        rows.len(),
        doc["rows"].as_u64().unwrap() as usize,
        "one per row"
    );
    let row = rows.iter().find(|r| r["model"] == "o1").unwrap();
    assert_eq!(row["retires_on"], "2026-10-23");
    assert_eq!(row["after"], "refused");
    let findings = doc["model_findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["kind"] == "substituted"
            && f["model"] == "gpt-6-luna"
            && f["answered"] == "gpt-6-sol"),
        "{findings:?}"
    );
}

/// A book in which a rerouted id and the model that serves it are priced
/// apart, which the shipped book's Gemini rows are not (each rerouted row
/// already carries its replacement's rate): `cheap-old` (1 USD a Mtok) is
/// served by `dear-new` (4) since 2026-12-01, and `dear-old` (9) by
/// `cheap-new` (1).
fn rerouting_book() -> PriceBook {
    let p = |usd: f64| ModelPrice::per_mtok_usd(usd, usd, 0.0, 0.0);
    let mut b = PriceBook::new()
        .with("cheap-old", p(1.0))
        .with("dear-new", p(4.0))
        .with("dear-old", p(9.0))
        .with("cheap-new", p(1.0));
    for (old, new) in [("cheap-old", "dear-new"), ("dear-old", "cheap-new")] {
        assert!(b.insert_lifecycle(
            old,
            Lifecycle::Retires(Retirement {
                on: Some(Day::new(2026, 12, 1)),
                then: AfterRetirement::ServedBy(new.into()),
                replacement: None,
            }),
        ));
    }
    b
}

/// Through the gateway, a rerouted id is charged at the price of the model
/// that serves it, whatever the answer names; and an answer that names the id
/// asked for, saying the reroute did not happen, is charged the dearer of the
/// id's own row and the replacement. 1,000 in and 500 out is 1,500 tokens:
/// 1,500 micro-USD a dollar-per-Mtok.
#[tokio::test]
async fn the_gateway_charges_a_rerouted_id_at_the_model_that_serves_it() {
    for (run, requested, answered, usd_per_mtok) in [
        ("up-new", "cheap-old", "dear-new", 4),
        ("up-own", "cheap-old", "cheap-old", 4),
        ("down-new", "dear-old", "cheap-new", 1),
        ("down-own", "dear-old", "dear-old", 9),
    ] {
        let (spent, retired, _) = call_with(rerouting_book(), run, requested, answered).await;
        assert_eq!(
            spent,
            Microusd(1_500 * usd_per_mtok),
            "{requested} answered as {answered}"
        );
        assert!(
            retired.is_some_and(|h| h.starts_with("on=2026-12-01; served-by=")),
            "{requested}"
        );
    }
}
