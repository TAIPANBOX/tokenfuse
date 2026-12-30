//! Every wait of a test is bounded, so a missing limit is a failed test and never a hung job.

use super::*;
use axum::routing::{get, post};
use std::sync::atomic::AtomicUsize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const SHORT: Duration = Duration::from_millis(300);
const LONG: Duration = Duration::from_secs(60);
/// How long a test waits for what a limit of [`SHORT`] should have ended.
const BOUND: Duration = Duration::from_secs(10);

async fn start(app: Router, limits: Limits) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, app, limits, std::future::pending()));
    addr
}

fn echo() -> Router {
    Router::new().route("/", post(|body: Bytes| async move { body }))
}

/// Everything the server says until it ends the connection, or what a test must not see.
async fn until_closed(sock: &mut TcpStream) -> Result<String, &'static str> {
    let mut said = Vec::new();
    match tokio::time::timeout(BOUND, sock.read_to_end(&mut said)).await {
        // A reset is an end too.
        Ok(_) => Ok(String::from_utf8_lossy(&said).into_owned()),
        Err(_) => Err("the connection is still open"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_does_not_finish_a_head_is_ended() {
    let limits = Limits {
        head: SHORT,
        body: LONG,
    };
    let addr = start(echo(), limits).await;
    for sent in [
        "",
        "P",
        "PRI * HTTP/2.0\r\n",
        "POST / HTTP/1.1\r\nhost: x\r\nx-slow: ",
        // A finished request, and then nothing: an idle connection.
        "POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 2\r\n\r\nok",
    ] {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(sent.as_bytes()).await.unwrap();
        let said = until_closed(&mut sock).await;
        assert!(said.is_ok(), "{sent:?}: {said:?}");
        if sent.ends_with("ok") {
            assert!(said.unwrap().ends_with("\r\n\r\nok"), "answered first");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_does_not_end_in_time_is_answered_408() {
    let limits = Limits {
        head: LONG,
        body: SHORT,
    };
    let addr = start(echo(), limits).await;
    for drips in [false, true] {
        let sock = TcpStream::connect(addr).await.unwrap();
        let (mut read, mut write) = sock.into_split();
        write
            .write_all(b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 1000\r\n\r\n{")
            .await
            .unwrap();
        let dripping = tokio::spawn(async move {
            // Keeps the write half open either way: a client that hung up is another case.
            while drips && write.write_all(b" ").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            std::future::pending::<()>().await;
        });
        let mut said = Vec::new();
        let ended = tokio::time::timeout(BOUND, read.read_to_end(&mut said)).await;
        dripping.abort();
        let said = String::from_utf8_lossy(&said).into_owned();
        assert!(ended.is_ok(), "drips {drips}: still open: {said:?}");
        assert!(said.starts_with("HTTP/1.1 408 "), "drips {drips}: {said:?}");
        assert!(
            said.contains(r#""error":"request_timeout""#),
            "drips {drips}: {said:?}"
        );
    }
}

/// A body of `pieces` single letters, one every 100 ms.
struct Slow {
    pieces: usize,
    next: Pin<Box<Sleep>>,
}

impl HttpBody for Slow {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.pieces == 0 {
            return Poll::Ready(None);
        }
        ready!(self.next.as_mut().poll(cx));
        self.pieces -= 1;
        self.next = Box::pin(tokio::time::sleep(Duration::from_millis(100)));
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"z")))))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_takes_longer_than_every_limit_is_not_cut() {
    let limits = Limits {
        head: SHORT,
        body: SHORT,
    };
    let app = Router::new().route(
        "/",
        post(|_: Bytes| async {
            Body::new(Slow {
                pieces: 12,
                next: Box::pin(tokio::time::sleep(SHORT * 2)),
            })
        }),
    );
    let addr = start(app, limits).await;
    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        b"POST / HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-length: 1\r\n\r\n.",
    )
    .await
    .unwrap();
    let said = until_closed(&mut sock).await.unwrap();
    assert_eq!(said.matches("1\r\nz\r\n").count(), 12, "{said:?}");
    assert!(said.ends_with("0\r\n\r\n"), "the answer is whole: {said:?}");
}

struct Counted(Arc<AtomicUsize>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Serves 64 MiB, more than any socket buffer takes, under a guard that is counted.
fn large(dropped: &Arc<AtomicUsize>) -> Router {
    let dropped = Arc::clone(dropped);
    Router::new().route(
        "/",
        get(move || {
            let guard = Counted(Arc::clone(&dropped));
            async move { held(Bytes::from(vec![b'x'; 64 << 20]), guard) }
        }),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_takes_nothing_of_its_answer_is_given_up_on() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let limits = Limits {
        head: LONG,
        body: Duration::from_secs(1),
    };
    let addr = start(large(&dropped), limits).await;
    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(SHORT).await;
    assert_eq!(
        dropped.load(Ordering::SeqCst),
        0,
        "held while the answer waits for its client"
    );
    let given_up = tokio::time::timeout(BOUND, async {
        while dropped.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    assert!(given_up.await.is_ok(), "still held after {BOUND:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_answer_is_whole_and_says_its_length() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let addr = start(large(&dropped), Limits::default()).await;
    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let said = until_closed(&mut sock).await.unwrap();
    let (head, body) = said.split_once("\r\n\r\n").unwrap();
    assert!(
        head.contains(&format!("content-length: {}", 64 << 20)),
        "{head}"
    );
    assert_eq!(body.len(), 64 << 20);
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_begins_with_http2_is_still_answered() {
    let addr = start(echo(), Limits::default()).await;
    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(PREFACE).await.unwrap();
    // An empty SETTINGS frame.
    sock.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap();
    let mut head = [0u8; 9];
    let read = tokio::time::timeout(BOUND, sock.read_exact(&mut head)).await;
    assert!(matches!(read, Ok(Ok(_))), "{read:?}");
    assert_eq!(head[3], 4, "the server's own SETTINGS: {head:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_finishes_the_request_in_flight_and_takes_no_other() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let app = Router::new().route(
        "/",
        get(|| async {
            tokio::time::sleep(SHORT * 2).await;
            "done"
        }),
    );
    let server = tokio::spawn(serve(listener, app, Limits::default(), async {
        let _ = stopped.await;
    }));
    let mut sock = TcpStream::connect(addr).await.unwrap();
    sock.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(SHORT).await;
    stop.send(()).unwrap();
    tokio::time::sleep(SHORT / 3).await;
    assert!(
        !server.is_finished(),
        "the process ends with this future, and a request is in flight"
    );
    let said = until_closed(&mut sock).await.unwrap();
    assert!(said.ends_with("done"), "{said:?}");
    let ended = tokio::time::timeout(BOUND, server).await;
    assert!(matches!(ended, Ok(Ok(()))), "the server returned");
    assert!(TcpStream::connect(addr).await.is_err(), "nobody listens");
}

#[test]
fn a_limit_is_a_positive_whole_number_of_seconds_or_the_default() {
    let with = |name: &'static str, value: &'static str| {
        Limits::from(move |n| (n == name).then(|| value.to_string()))
    };
    assert_eq!(Limits::from(|_| None), Ok(Limits::default()));
    assert_eq!(with(HEAD_VAR, "  "), Ok(Limits::default()));
    assert_eq!(with(HEAD_VAR, " 5 ").unwrap().head, Duration::from_secs(5));
    assert_eq!(with(BODY_VAR, "7").unwrap().body, Duration::from_secs(7));
    for name in [HEAD_VAR, BODY_VAR] {
        for bad in ["0", "-1", "1.5", "5s", "none"] {
            let refused = with(name, bad).unwrap_err();
            assert!(refused.contains(name), "{refused}");
        }
    }
}
