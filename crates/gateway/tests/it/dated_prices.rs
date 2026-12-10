//! Invariant 157 end to end: `GET /v1/price-book` on the router the binary
//! serves lists every row's schedule, when its price ends and the dated price
//! that follows, so a forecast shows the step.
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use std::sync::Arc;
use tokenfuse_core::{Ledger, Policy};
use tokenfuse_gateway::provider::StubProvider;
use tokenfuse_gateway::state::AppState;
use tower::ServiceExt;

#[tokio::test]
async fn the_price_book_route_lists_when_each_price_ends_and_what_follows() {
    let st = AppState::new(
        Arc::new(Ledger::new()),
        Arc::new(tokenfuse_gateway::pricebook::default_price_book()),
        Arc::new(Policy::default()),
        Arc::new(StubProvider::default()),
        "dated-prices",
    );
    let response = tokenfuse_gateway::app(st)
        .oneshot(Request::get("/v1/price-book").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let doc: serde_json::Value =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
    let rows = doc["schedule"].as_array().unwrap();
    assert_eq!(
        rows.len(),
        doc["rows"].as_u64().unwrap() as usize,
        "one per row"
    );
    let row = |id: &str| rows.iter().find(|r| r["model"] == id).cloned().unwrap();
    let neon = row("google/gemini-4-neon");
    assert_eq!(neon["price_ends"], "2027-01-11");
    assert_eq!(neon["steps"][0]["from"], "2027-01-12");
    assert_eq!(
        neon["steps"][0]["rates"]["cache_write_per_mtok_microusd"],
        4_125_000
    );
    assert_eq!(row("deepseek-flash")["status"], "not_announced");
}
