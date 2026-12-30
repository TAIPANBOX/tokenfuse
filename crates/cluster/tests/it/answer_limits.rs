//! What a write waits for, and for how long (gateway CLAUDE.md invariant 189): a reserve is
//! given up on soon, because a call waits for it, and a settle is not, because nothing does
//! and a lost one leaves its reservation open.
//!
//! Every wait here is bounded, so a missing limit is a failed test and never a hung job.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Request as HttpRequest;
use axum::middleware::{from_fn, Next};
use tokenfuse_cluster::net_http::Peers;
use tokenfuse_cluster::server::{self, Client, HttpNode, WriteLimits};
use tokenfuse_cluster::types::Request;

const RUN: &str = "limits-run";

/// Three nodes with a leader every one of them knows, and that leader's place in the list.
/// Each answers a write that reaches it over HTTP `delay` late.
async fn cluster(delay: Duration) -> (Vec<Arc<HttpNode>>, usize) {
    let mut listeners = Vec::new();
    let mut peers = BTreeMap::new();
    for id in 1..=3u64 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        peers.insert(id, format!("http://{}", l.local_addr().unwrap()));
        listeners.push(l);
    }
    let peers: Peers = Arc::new(peers);
    let mut nodes = Vec::new();
    for (id, l) in (1..=3u64).zip(listeners) {
        let node = HttpNode::build(id, peers.clone(), None).await.unwrap();
        nodes.push(node.clone());
        let late = from_fn(move |req: HttpRequest, next: Next| async move {
            if req.uri().path() == "/api/write" {
                tokio::time::sleep(delay).await;
            }
            next.run(req).await
        });
        let app = server::router(node).layer(late);
        tokio::spawn(async move { axum::serve(l, app).await });
    }
    nodes[0].init().await.unwrap();
    let agreed = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let said: Vec<_> = nodes
                .iter()
                .map(|n| n.raft.metrics().borrow().current_leader)
                .collect();
            if let [Some(a), Some(b), Some(c)] = said[..] {
                if a == b && b == c {
                    break a;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let leader = agreed.await.expect("a leader every node knows");
    let leader = nodes.iter().position(|n| n.id == leader).unwrap();
    let opened = nodes[leader].submit(Request::Open {
        run: RUN.into(),
        budget_micros: 1_000,
        parent: None,
    });
    assert!(opened.await.unwrap().accepted);
    (nodes, leader)
}

fn reserve() -> Request {
    Request::Reserve {
        run: RUN.into(),
        micros: 40,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_settle_outlasts_a_slow_leader_and_a_reserve_does_not() {
    let (nodes, leader) = cluster(Duration::from_secs(2)).await;
    assert!(nodes[leader].submit(reserve()).await.unwrap().accepted);
    let follower = &nodes[(leader + 1) % 3];
    let limits = WriteLimits {
        answer: Duration::from_millis(500),
        settle: Duration::from_secs(20),
    };
    let refused = follower.submit_within(reserve(), limits).await;
    assert_eq!(
        refused.unwrap_err(),
        "the peer did not answer within 500ms",
        "a call waits for a reserve"
    );
    let settled = follower.submit_within(
        Request::Settle {
            run: RUN.into(),
            reserved_micros: 40,
            actual_micros: 10,
        },
        limits,
    );
    let settled = settled
        .await
        .expect("a settle that is late is still applied");
    assert_eq!((settled.spent_micros, settled.reserved_micros), (10, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_without_a_quorum_gives_up_on_a_write_and_on_a_read() {
    let (nodes, leader) = cluster(Duration::ZERO).await;
    for (i, node) in nodes.iter().enumerate() {
        if i != leader {
            node.raft.shutdown().await.unwrap();
        }
    }
    let alone = &nodes[leader];
    let limit = Duration::from_secs(1);
    let limits = WriteLimits {
        answer: limit,
        settle: limit,
    };
    let bound = limit * 20;
    let wrote = tokio::time::timeout(bound, alone.submit_within(reserve(), limits)).await;
    assert_eq!(
        wrote.expect("the leader's own write ended").unwrap_err(),
        "no quorum within 1s"
    );
    let read = tokio::time::timeout(bound, alone.read_run_linearizable_within(RUN, limit)).await;
    assert!(read.expect("the leader's own read ended").is_err());

    // The same write asked of it over HTTP, within the limit it has in production.
    let client = Client::new(alone.peers[&alone.id].clone());
    let asked = reserve();
    let wrote = tokio::time::timeout(bound, client.write_within(&asked, bound * 2)).await;
    assert_eq!(
        wrote.expect("the leader answered").unwrap().unwrap_err(),
        "no quorum within 10s"
    );
}
