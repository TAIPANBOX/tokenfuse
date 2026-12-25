//! Invariant 171, end to end: a call that asks for a dearer speed or geography
//! is reserved and settled at that price, through `app()`, the real
//! `HttpProvider` and the book the binary ships. The answer's word is the last.
//!
//! Figures by hand. claude-opus-5-6 is 4 / 20 USD per Mtok, so 1,000 tokens in
//! and 1,000 out cost 24,000 micro-USD; fast is 48,000; US residency 26,400.
//! gpt-5.6-sol is 5 / 30, so the same call costs 35,000, and fast 70,000.
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokenfuse_core::{Ledger, Microusd, Mode, Policy};
use tokenfuse_gateway::provider::HttpProvider;
use tokenfuse_gateway::router::{default_rules, Router, RouterMode};
use tokenfuse_gateway::{state::AppState, wire::Wire};
use tower::ServiceExt;

/// An upstream that answers every request with `body`, and counts them.
async fn upstream(content_type: &str, body: String) -> (String, Arc<AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let (seen, content_type) = (calls.clone(), content_type.to_string());
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let mut request = [0u8; 16384];
            // Drained only so the client's write completes; never parsed.
            #[allow(clippy::unused_io_amount)]
            socket.read(&mut request).await.unwrap();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            socket.write_all(head.as_bytes()).await.unwrap();
            socket.write_all(body.as_bytes()).await.unwrap();
            socket.shutdown().await.unwrap();
        }
    });
    (address, calls)
}

struct Outcome {
    status: StatusCode,
    spent: Microusd,
    calls: usize,
    router: Option<String>,
}

/// One call through the gateway: `extra` is merged into the request.
async fn call(wire: Wire, extra: Value, answer: (&str, String), budget: &str) -> Outcome {
    let (address, calls) = upstream(answer.0, answer.1).await;
    let ledger = Arc::new(Ledger::new());
    let mut st = AppState::new(
        ledger.clone(),
        Arc::new(tokenfuse_gateway::pricebook::default_price_book()),
        Arc::new(Policy {
            mode: Mode::Enforce,
            ..Default::default()
        }),
        Arc::new(HttpProvider::new(address)),
        "price-mode",
    )
    .with_wire(wire);
    let (path, model) = match wire {
        Wire::Anthropic => ("/v1/messages", "claude-opus-5-6"),
        _ => ("/v1/chat/completions", "gpt-5.6-sol"),
    };
    // On, so that a call which names a mode is seen to keep its model.
    if wire == Wire::Anthropic {
        st.router = Arc::new(Router::new(RouterMode::On, default_rules()));
    }
    let mut body = json!({
        "model": model,
        "max_tokens": 1000,
        "messages": [{"role": "user", "content": "hi"}]
    });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    let request = Request::post(path)
        .header("content-type", "application/json")
        .header("x-fuse-run-id", "price-mode")
        .header("x-fuse-budget-usd", budget)
        .header("x-fuse-task-type", "hard")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = tokenfuse_gateway::app(st).oneshot(request).await.unwrap();
    let status = response.status();
    let router = response
        .headers()
        .get("x-fuse-router")
        .map(|v| v.to_str().unwrap().to_string());
    let _ = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let snapshot = ledger.snapshot("price-mode").unwrap();
    assert_eq!(snapshot.reserved, Microusd(0));
    Outcome {
        status,
        spent: snapshot.spent,
        calls: calls.load(Ordering::SeqCst),
        router,
    }
}

/// A Messages answer whose usage also holds `stated`.
fn message(stated: Value) -> (&'static str, String) {
    let mut usage = json!({"input_tokens": 1000, "output_tokens": 1000});
    for (k, v) in stated.as_object().unwrap() {
        usage[k] = v.clone();
    }
    let body = json!({
        "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6",
        "content": [{"type": "text", "text": "hi"}], "stop_reason": "end_turn", "usage": usage
    });
    ("application/json", body.to_string())
}

/// A Chat Completions answer with `tier` as its `service_tier`.
fn completion(tier: Value) -> (&'static str, String) {
    let body = json!({
        "id": "c1", "object": "chat.completion", "model": "gpt-5.6-sol", "service_tier": tier,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1000, "completion_tokens": 1000, "total_tokens": 2000}
    });
    ("application/json", body.to_string())
}

#[tokio::test]
async fn a_fast_or_us_only_claude_call_settles_at_what_anthropic_bills() {
    for (asked, stated, want) in [
        (json!({"speed": "fast"}), json!({"speed": "fast"}), 48_000),
        (json!({"speed": "fast"}), json!({}), 48_000),
        // Downgraded by the provider, which says so and bills standard.
        (
            json!({"speed": "fast"}),
            json!({"speed": "standard"}),
            24_000,
        ),
        (
            json!({"inference_geo": "us"}),
            json!({"speed": "standard", "inference_geo": "us"}),
            26_400,
        ),
        (
            json!({"speed": "fast", "inference_geo": "us"}),
            json!({"speed": "fast", "inference_geo": "us"}),
            52_800,
        ),
    ] {
        let got = call(Wire::Anthropic, asked.clone(), message(stated.clone()), "1").await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.spent, Microusd(want), "asked {asked}, stated {stated}");
        assert_eq!(got.router.as_deref(), Some("claude-opus-5-6=kept"));
    }
}

#[tokio::test]
async fn a_dearer_openai_tier_settles_at_what_openai_bills() {
    for (asked, stated, want) in [
        (json!({"service_tier": "fast"}), json!("fast"), 70_000),
        (
            json!({"service_tier": "priority"}),
            json!("priority"),
            70_000,
        ),
        (json!({"service_tier": "fast"}), json!("default"), 35_000),
        // A project whose default tier is Fast: only the answer shows it.
        (json!({}), json!("priority"), 70_000),
        (json!({"service_tier": "flex"}), json!("flex"), 35_000),
        (json!({}), Value::Null, 35_000),
    ] {
        let got = call(Wire::OpenAi, asked.clone(), completion(stated.clone()), "1").await;
        assert_eq!(got.status, StatusCode::OK);
        assert_eq!(got.spent, Microusd(want), "asked {asked}, stated {stated}");
    }
    // Ultrafast is sold for four models. gpt-6.1-sol is 2 / 10: 12,000 at the
    // row, six times that.
    let (kind, body) = completion(json!("ultrafast"));
    let body = body.replace("gpt-5.6-sol", "gpt-6.1-sol");
    let ask = json!({"model": "gpt-6.1-sol", "service_tier": "ultrafast"});
    let got = call(Wire::OpenAi, ask, (kind, body), "1").await;
    assert_eq!(got.spent, Microusd(72_000));
}

/// A stream states its mode on its first event and its usage on later ones; a
/// stream with no usage block settles on the estimate, in the mode asked for.
#[tokio::test]
async fn a_streamed_fast_call_settles_at_the_fast_rate() {
    let sse = |events: &[Value]| {
        let text: String = events
            .iter()
            .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()))
            .collect();
        ("text/event-stream", text)
    };
    let whole = sse(&[
        json!({"type": "message_start", "message": {"model": "claude-opus-5-6",
            "usage": {"input_tokens": 1000, "output_tokens": 1, "speed": "fast"}}}),
        json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"},
            "usage": {"output_tokens": 1000}}),
        json!({"type": "message_stop"}),
    ]);
    let ask = json!({"speed": "fast", "stream": true});
    let got = call(Wire::Anthropic, ask.clone(), whole, "1").await;
    assert_eq!(got.spent, Microusd(48_000));

    let silent = || sse(&[json!({"type": "message_stop"})]);
    let fast = call(Wire::Anthropic, ask, silent(), "1").await;
    let plain = json!({"speed": "standard", "stream": true});
    let plain = call(Wire::Anthropic, plain, silent(), "1").await;
    // 1,000 output tokens at 20 USD per Mtok and the 15 percent margin are
    // 23,000 before the prompt's few tokens; fast is twice that.
    assert!(plain.spent > Microusd(23_000) && plain.spent < Microusd(24_000));
    assert!(fast.spent > Microusd(46_000) && fast.spent < Microusd(48_000));
}

/// The reservation is made in the mode asked for: a budget that covers the
/// call at the row and not at the fast rate refuses it before it is sent.
#[tokio::test]
async fn a_fast_call_the_budget_cannot_cover_is_refused_before_it_is_sent() {
    let standard = json!({"speed": "standard"});
    let plain = call(Wire::Anthropic, standard, message(json!({})), "0.03").await;
    assert_eq!((plain.status, plain.calls), (StatusCode::OK, 1));
    let fast = json!({"speed": "fast"});
    let got = call(
        Wire::Anthropic,
        fast,
        message(json!({"speed": "fast"})),
        "0.03",
    )
    .await;
    assert_ne!(got.status, StatusCode::OK);
    assert_eq!((got.spent, got.calls), (Microusd(0), 0));

    let plain = call(Wire::OpenAi, json!({}), completion(Value::Null), "0.05").await;
    assert_eq!((plain.status, plain.calls), (StatusCode::OK, 1));
    let fast = json!({"service_tier": "fast"});
    let got = call(Wire::OpenAi, fast, completion(json!("fast")), "0.05").await;
    assert_ne!(got.status, StatusCode::OK);
    assert_eq!((got.spent, got.calls), (Microusd(0), 0));
}
