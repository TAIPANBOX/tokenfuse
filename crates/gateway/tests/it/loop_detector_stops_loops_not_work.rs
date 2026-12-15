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

/// A history of `kubectl` calls, each as (arguments, what it returned).
fn history<A: AsRef<str>, R: AsRef<str>>(calls: &[(A, R)]) -> Value {
    let mut messages = vec![json!({"role": "user", "content": "repair the deployment"})];
    for (i, (args, result)) in calls.iter().enumerate() {
        let id = format!("toolu_{i}");
        messages.push(json!({"role": "assistant", "content": [
            {"type": "tool_use", "id": id, "name": "kubectl", "input": {"args": args.as_ref()}}
        ]}));
        messages.push(json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": id, "content": result.as_ref()}
        ]}));
    }
    json!({"model": "claude-haiku-5-5", "max_tokens": 100, "messages": messages})
}

/// A history in which `kubectl get pods` was called once per result.
fn checked(results: &[&str]) -> Value {
    history(&results.iter().map(|r| ("get pods", r)).collect::<Vec<_>>())
}

/// `n` calls going round `kinds`, each answer carrying its own age.
fn going_round(kinds: &[&str], n: usize) -> Value {
    let calls: Vec<_> = (0..n)
        .map(|i| (kinds[i % kinds.len()], format!("age {i}s")))
        .collect();
    history(&calls)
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
async fn an_agent_that_checks_after_every_change_is_not_a_loop() {
    let gw = gateway();
    let calls: Vec<_> = (0..24)
        .map(|i| match i % 2 {
            0 => (format!("set image web=web:{i}"), "updated".to_string()),
            _ => ("get pods".to_string(), format!("age {i}s")),
        })
        .collect();
    let (status, text) = call(&gw, "change-and-check", &history(&calls)).await;
    assert_eq!(status, 200, "{text}");
}

#[tokio::test]
async fn polling_that_always_returns_something_new_is_stopped_at_the_seventh_call() {
    let gw = gateway();
    let (status, text) = call(&gw, "polls-six", &going_round(&["get pods"], 6)).await;
    assert_eq!(status, 200, "{text}");
    let (status, text) = call(&gw, "polls-seven", &going_round(&["get pods"], 7)).await;
    assert_eq!(status, 402, "{text}");
    assert!(text.contains("loop_detected"), "{text}");
    assert!(text.contains("no new tool call"), "{text}");
}

#[tokio::test]
async fn a_cycle_of_different_calls_is_stopped_whatever_they_return() {
    let gw = gateway();
    let kinds = ["describe pod web", "logs web", "get events"];
    let (status, text) = call(&gw, "cycles-eight", &going_round(&kinds, 8)).await;
    assert_eq!(status, 200, "{text}");
    let (status, text) = call(&gw, "cycles-nine", &going_round(&kinds, 9)).await;
    assert_eq!(status, 402, "{text}");
    assert!(text.contains("no new tool call"), "{text}");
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
