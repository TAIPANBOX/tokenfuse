//! The loop detector stops a loop and leaves working agents alone (CLAUDE.md
//! invariant 165), proved on the real binary with the thresholds it ships.
//!
//! The shapes are the ones recorded 2026-12-15, when agents repairing a cluster
//! through this gateway were stopped while they were making progress: by the
//! growth of their first few small prompts, and by reading `get pods` again
//! after each change. The rules themselves are unit-tested in
//! `tokenfuse_core::loops`; only the binary shows which thresholds run.

use crate::common::binary::Running;
use serde_json::{json, Value};

/// Budgets and loops enforce, everything else observes: the only refusal these
/// requests can meet is the one under test.
fn gateway() -> Running {
    Running::start(
        "127.0.0.1",
        &[
            ("TOKENFUSE_PROFILE", "observe"),
            ("TOKENFUSE_MODE", "enforce"),
        ],
    )
}

/// A history in which `kubectl get pods` was called once per result.
fn checked(results: &[&str]) -> Value {
    let mut messages = vec![json!({"role": "user", "content": "repair the deployment"})];
    for (i, result) in results.iter().enumerate() {
        let id = format!("toolu_{i}");
        messages.push(json!({"role": "assistant", "content": [
            {"type": "tool_use", "id": id, "name": "kubectl", "input": {"args": ["get", "pods"]}}
        ]}));
        messages.push(json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": id, "content": result}
        ]}));
    }
    json!({"model": "claude-haiku-5-5", "max_tokens": 100, "messages": messages})
}

/// A call whose body is about `tokens` tokens by the gateway's estimate (four
/// bytes each).
fn sized(tokens: usize) -> Value {
    json!({
        "model": "claude-haiku-5-5",
        "max_tokens": 100,
        "messages": [{"role": "user", "content": "x".repeat(tokens * 4)}],
    })
}

async fn call(gw: &Running, run: &str, body: &Value) -> (u16, String) {
    let resp = reqwest::Client::new()
        .post(format!("{}/v1/messages", gw.url()))
        .header("x-fuse-run-id", run)
        .header("x-fuse-budget-usd", "50")
        .json(body)
        .send()
        .await
        .expect("the gateway answers");
    (resp.status().as_u16(), resp.text().await.unwrap())
}

#[tokio::test]
async fn an_agent_that_checks_its_work_three_times_is_not_a_loop() {
    let gw = gateway();
    let body = checked(&["0/1 Pending", "0/1 ContainerCreating", "1/1 Running"]);
    let (status, text) = call(&gw, "checks-its-work", &body).await;
    assert_eq!(status, 200, "{text}");
}

#[tokio::test]
async fn the_same_answer_three_times_is_still_a_loop() {
    let gw = gateway();
    let body = checked(&["0/1 Pending", "0/1 Pending", "0/1 Pending"]);
    let (status, text) = call(&gw, "stuck", &body).await;
    assert_eq!(status, 402, "{text}");
    assert!(text.contains("loop_detected"), "{text}");
    assert!(text.contains("identical tool call repeated 3x"), "{text}");
}

#[tokio::test]
async fn polling_that_always_returns_something_new_is_stopped_at_the_fifth_call() {
    let gw = gateway();
    let ages = ["age 1s", "age 2s", "age 3s", "age 4s", "age 5s"];
    let (status, text) = call(&gw, "polls-four", &checked(&ages[..4])).await;
    assert_eq!(status, 200, "{text}");
    let (status, text) = call(&gw, "polls-five", &checked(&ages)).await;
    assert_eq!(status, 402, "{text}");
    assert!(text.contains("same tool call made 5x"), "{text}");
}

#[tokio::test]
async fn the_first_steps_of_a_small_conversation_are_not_a_runaway() {
    let gw = gateway();
    for tokens in [800, 1_300, 3_400, 5_400] {
        let (status, text) = call(&gw, "small-start", &sized(tokens)).await;
        assert_eq!(status, 200, "at {tokens}: {text}");
    }
}

#[tokio::test]
async fn a_large_context_that_keeps_growing_is_still_a_runaway() {
    let gw = gateway();
    for tokens in [8_100, 12_500, 19_000] {
        let (status, text) = call(&gw, "balloon", &sized(tokens)).await;
        assert_eq!(status, 200, "at {tokens}: {text}");
    }
    let (status, text) = call(&gw, "balloon", &sized(29_000)).await;
    assert_eq!(status, 402, "{text}");
    assert!(text.contains("context grew"), "{text}");
}
