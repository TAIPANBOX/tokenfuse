//! Invariant 195 on the Cloud's doors: a caller it does not know, or knows and does not let
//! in here, is refused with its body unread. The body of a caller let in is read as before,
//! which the tests of each door hold.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tokenfuse_cloud::keys::digest;
use tokenfuse_cloud::{app, AppState, Principal, Store};
use tower::ServiceExt;

/// Every door that has a body and a credential of its own in the headers. The code that
/// `/v1/pair` takes is in its body, so that door reads it first.
const DOORS: [&str; 8] = [
    "/v1/ingest",
    "/v1/provider-failures",
    "/v1/runs/r1/budget",
    "/v1/units/treasury/budget",
    "/v1/findings",
    "/v1/pair/new",
    "/v1/devices/d1/apns",
    "/v1/devices/d1/activity",
];

/// A body whose reading ends the test.
fn unread() -> Body {
    Body::from_stream(tokio_stream::iter(std::iter::from_fn(
        || -> Option<Result<Vec<u8>, std::io::Error>> { panic!("the body was read") },
    )))
}

fn cloud() -> AppState {
    let keys = ["viewer", "ingest", "admin"].map(|role| {
        let principal = Principal {
            org: "acme".into(),
            role: role.into(),
            site: None,
        };
        (digest(role), principal)
    });
    AppState::new(Arc::new(Store::new()), Arc::new(HashMap::from(keys)), 0.8)
}

async fn status(path: &str, bearer: Option<&str>) -> StatusCode {
    let mut asked = Request::post(path).header("content-type", "application/json");
    if let Some(token) = bearer {
        asked = asked.header("authorization", format!("Bearer {token}"));
    }
    let asked = asked.body(unread()).unwrap();
    app(cloud()).oneshot(asked).await.unwrap().status()
}

#[tokio::test]
async fn a_stranger_is_refused_with_its_body_unread() {
    for path in DOORS {
        for bearer in [None, Some("stranger")] {
            let said = status(path, bearer).await;
            assert_eq!(said, StatusCode::UNAUTHORIZED, "{path} {bearer:?}");
        }
    }
}

#[tokio::test]
async fn a_key_that_may_not_is_refused_with_its_body_unread() {
    for path in DOORS {
        // A key is no device, so a device's own doors do not know it.
        let refused = if path.starts_with("/v1/devices/") {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::FORBIDDEN
        };
        assert_eq!(status(path, Some("viewer")).await, refused, "{path}");
        if !matches!(path, "/v1/ingest" | "/v1/provider-failures") {
            assert_eq!(status(path, Some("ingest")).await, refused, "{path}");
        }
    }
}
