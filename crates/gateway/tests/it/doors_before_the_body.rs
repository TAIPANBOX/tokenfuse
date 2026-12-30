//! Invariant 195: every door of the gateway that asks who is calling asks it before it
//! reads the body, and an admitted caller gets what it got.

use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tokenfuse_core::{Ledger, Mode, Policy};
use tokenfuse_gateway::clientkeys::{ClientKeys, CLIENT_KEY_HEADER};
use tokenfuse_gateway::defaults::Profile;
use tokenfuse_gateway::provider::StubProvider;
use tokenfuse_gateway::ratelimit::Limits;
use tokenfuse_gateway::state::AppState;
use tokenfuse_gateway::wire::Wire;
use tower::ServiceExt;

fn gateway(wire: Wire) -> AppState {
    AppState::new(
        Arc::new(Ledger::new()),
        Arc::new(tokenfuse_gateway::pricebook::default_price_book()),
        Arc::new(Policy {
            mode: Mode::Enforce,
            ..Default::default()
        }),
        Arc::new(StubProvider::default()),
        "doors-test",
    )
    .with_wire(wire)
    .with_client_keys(Arc::new(ClientKeys::from_spec("sk-a:a").unwrap()))
}

/// A body whose reading ends the test.
fn unread() -> Body {
    Body::from_stream(futures::stream::poll_fn(
        |_| -> Poll<Option<Result<Bytes, std::io::Error>>> { panic!("the body was read") },
    ))
}

fn to(path: &str, key: &str, body: Body) -> Request<Body> {
    Request::post(path)
        .header("content-type", "application/json")
        .header("x-fuse-run-id", "run-doors")
        .header(CLIENT_KEY_HEADER, key)
        .body(body)
        .unwrap()
}

const CONVERSE: &str = "/model/amazon.nova-lite-v1%3A0/converse";

const DOORS: [(&str, Wire); 5] = [
    ("/v1/messages", Wire::Anthropic),
    ("/v1/chat/completions", Wire::OpenAi),
    (CONVERSE, Wire::Converse),
    ("/v1/fuse/check-tool-call", Wire::Anthropic),
    ("/v1/fuse/observed-act", Wire::Anthropic),
];

#[tokio::test]
async fn a_stranger_is_refused_with_its_body_unread() {
    for (path, wire) in DOORS {
        let asked = to(path, "sk-stranger", unread());
        let resp = tokenfuse_gateway::app(gateway(wire))
            .oneshot(asked)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
}

/// The clearance door answers 200 to everybody, so its refusal is in the body.
#[tokio::test]
async fn a_clearance_nobody_may_make_is_refused_with_its_body_unread() {
    let st = gateway(Wire::Anthropic).with_profile(Profile::Governed);
    let asked = to("/v1/fuse/declassify", "sk-a", unread());
    let resp = tokenfuse_gateway::app(st).oneshot(asked).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let said = resp.into_body().collect().await.unwrap().to_bytes();
    let said: serde_json::Value = serde_json::from_slice(&said).unwrap();
    assert!(said["error"].as_str().unwrap().contains("closed"), "{said}");
}

/// A call over its key's rate is known to be refused before its body is read.
#[tokio::test]
async fn a_call_over_its_rate_is_refused_with_its_body_unread() {
    let st = gateway(Wire::Anthropic).with_key_limits(Limits {
        rps: Some(1.0),
        burst: 1.0,
        concurrency: None,
    });
    let first = to("/v1/messages", "sk-a", Body::from("{}"));
    let resp = tokenfuse_gateway::app(st.clone())
        .oneshot(first)
        .await
        .unwrap();
    assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let second = to("/v1/messages", "sk-a", unread());
    let resp = tokenfuse_gateway::app(st).oneshot(second).await.unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn an_admitted_caller_gets_the_refusals_of_a_body_it_got() {
    // The default cap is 16 MiB.
    let over = format!("\"{}\"", "x".repeat(16 << 20));
    for (path, wire) in DOORS {
        let asked = to(path, "sk-a", Body::from(over.clone()));
        let resp = tokenfuse_gateway::app(gateway(wire))
            .oneshot(asked)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        assert_eq!(
            resp.headers().contains_key("x-amzn-errortype"),
            path == CONVERSE,
            "{path}"
        );
    }
    for path in [
        "/v1/fuse/check-tool-call",
        "/v1/fuse/observed-act",
        "/v1/fuse/declassify",
    ] {
        for (what, kind, body, status) in [
            ("no JSON type", "text/plain", "{}", 415),
            ("no JSON", "application/json", "{\"run_id\":", 400),
            ("another shape", "application/json", "{\"labels\":7}", 422),
        ] {
            let mut asked = to(path, "sk-a", Body::from(body));
            asked
                .headers_mut()
                .insert("content-type", kind.parse().unwrap());
            let resp = tokenfuse_gateway::app(gateway(Wire::Anthropic))
                .oneshot(asked)
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), status, "{path}: {what}");
        }
    }
}

/// With a limit on calls at once, a call counts while its body comes, so a body that stops
/// coming gives the place back. With none, nothing is held and nothing is cut.
#[tokio::test(start_paused = true)]
async fn a_body_that_stops_coming_gives_its_place_back() {
    let stopped = || Body::from_stream(futures::stream::pending::<Result<Bytes, std::io::Error>>());
    let limits = Limits {
        rps: None,
        burst: 1.0,
        concurrency: Some(1),
    };
    let st = gateway(Wire::Anthropic).with_key_limits(limits);
    let slow = to("/v1/messages", "sk-a", stopped());
    let read = tokenfuse_gateway::app(st.clone()).oneshot(slow);
    let cut = tokio::time::timeout(Duration::from_secs(60), read).await;
    let resp = cut.expect("the call was never cut").unwrap();
    assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
    drop(resp);
    let next = to("/v1/messages", "sk-a", Body::from("{}"));
    let resp = tokenfuse_gateway::app(st).oneshot(next).await.unwrap();
    assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

    let slow = to("/v1/messages", "sk-a", stopped());
    let read = tokenfuse_gateway::app(gateway(Wire::Anthropic)).oneshot(slow);
    let waited = tokio::time::timeout(Duration::from_secs(60), read).await;
    assert!(waited.is_err(), "an uncounted call was cut");
}
