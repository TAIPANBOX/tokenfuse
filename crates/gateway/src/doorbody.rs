//! Reading a request's body once its door has let the caller in (CLAUDE.md
//! invariant 195).
//!
//! A handler that takes `Bytes` or `Json` as an argument is given them before its
//! first line runs, so whoever can open a connection has up to
//! `TOKENFUSE_MAX_BODY_BYTES` read for it before anybody asks who it is. A door
//! takes the whole [`Request`] instead, judges the headers, and then calls one of
//! these two. The refusals of a body (its type, its size, its JSON) are axum's own,
//! as they were.

use std::sync::atomic::Ordering;

use axum::extract::{FromRequest, Request};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use serde::de::DeserializeOwned;

/// The whole body of `req`, under the router's body limit. With `held`, something of
/// the caller's is held while the body comes, so it also has to keep the pace of
/// `tokenfuse_inbound::paced`, or it is answered 408.
#[allow(clippy::result_large_err)]
pub async fn whole(req: Request, held: bool) -> Result<Bytes, Response> {
    if !held {
        return Bytes::from_request(req, &())
            .await
            .map_err(IntoResponse::into_response);
    }
    let (parts, body) = req.into_parts();
    let (body, late) = tokenfuse_inbound::paced(body);
    Bytes::from_request(Request::from_parts(parts, body), &())
        .await
        .map_err(|refused| {
            if late.load(Ordering::Relaxed) {
                tokenfuse_inbound::too_late("the request body came too slowly")
            } else {
                refused.into_response()
            }
        })
}

/// The JSON body of `req`, under the router's body limit.
#[allow(clippy::result_large_err)]
pub async fn json<T: DeserializeOwned>(req: Request) -> Result<T, Response> {
    Json::<T>::from_request(req, &())
        .await
        .map(|Json(read)| read)
        .map_err(IntoResponse::into_response)
}
