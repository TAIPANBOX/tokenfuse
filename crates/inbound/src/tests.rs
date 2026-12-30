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
fn large(dropped: &Arc<AtomicUsize>, idle: Duration) -> Router {
    let dropped = Arc::clone(dropped);
    Router::new().route(
        "/",
        get(move || {
            let guard = Counted(Arc::clone(&dropped));
            async move { held(Bytes::from(vec![b'x'; 64 << 20]), guard, idle) }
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
    // The connection's own limit is what ends this one.
    let addr = start(large(&dropped, LONG), limits).await;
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
    let addr = start(large(&dropped, LONG), Limits::default()).await;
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

/// One HTTP/2 frame.
fn frame(kind: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0, 0, payload.len() as u8, kind, flags, 0, 0, 0, stream];
    f.extend_from_slice(payload);
    f
}

/// Nothing waits to be written for a stream whose client opens no window, so the limit on a
/// stalled connection never starts, and the connection answers a PING for as long as it is
/// asked.
#[tokio::test(flavor = "multi_thread")]
async fn an_http2_stream_whose_client_takes_nothing_gives_its_answer_up() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let limits = Limits {
        head: LONG,
        body: LONG,
    };
    let addr = start(large(&dropped, SHORT * 3), limits).await;
    let mut sock = TcpStream::connect(addr).await.unwrap();
    let mut asked = PREFACE.to_vec();
    // SETTINGS with an initial window of 0, then HEADERS: GET / of "x", whole.
    asked.extend(frame(4, 0, 0, &[0, 4, 0, 0, 0, 0]));
    asked.extend(frame(1, 5, 1, &[0x82, 0x84, 0x86, 0x41, 1, b'x']));
    sock.write_all(&asked).await.unwrap();
    tokio::time::sleep(SHORT).await;
    assert_eq!(dropped.load(Ordering::SeqCst), 0, "held at first");
    let given_up = tokio::time::timeout(BOUND, async {
        while dropped.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    assert!(given_up.await.is_ok(), "still held after {BOUND:?}");

    // And it was the answer that went, not the connection.
    sock.write_all(&frame(6, 0, 0, b"stillup?")).await.unwrap();
    let pong = frame(6, 1, 0, b"stillup?");
    let mut said = Vec::new();
    let answered = tokio::time::timeout(BOUND, async {
        while !said.windows(pong.len()).any(|w| w == pong) {
            assert_ne!(sock.read_buf(&mut said).await.unwrap(), 0, "it ended");
        }
    });
    assert!(answered.await.is_ok(), "no answer to a PING: {said:?}");
}

/// One piece within each look is enough: the limit is on taking nothing and not on being slow.
#[tokio::test(start_paused = true)]
async fn a_held_answer_that_is_still_being_taken_is_not_given_up() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let bytes = Bytes::from(vec![b'x'; PIECE * 4]);
    let mut body = pin!(held(bytes, Counted(Arc::clone(&dropped)), LONG));
    let mut taken = 0;
    for _ in 0..4 {
        tokio::time::sleep(LONG - SHORT).await;
        let piece = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
        taken += piece.unwrap().unwrap().into_data().unwrap().len();
    }
    assert_eq!(taken, PIECE * 4);
    assert!(body.is_end_stream());
    assert_eq!(dropped.load(Ordering::SeqCst), 1);

    let dropped = Arc::new(AtomicUsize::new(0));
    let bytes = Bytes::from_static(b"x");
    let mut body = pin!(held(bytes, Counted(Arc::clone(&dropped)), LONG));
    tokio::time::sleep(LONG + SHORT).await;
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert!(
        !body.is_end_stream(),
        "a cut answer does not look like a whole one"
    );
    let piece = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
    assert!(piece.unwrap().is_err());
}

/// Bytes that say when their memory is let go.
struct Memory {
    bytes: Vec<u8>,
    _counted: Counted,
}

impl AsRef<[u8]> for Memory {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// A connection may keep a piece queued for as long as it lives. The memory of the answer
/// goes with its guard all the same.
#[tokio::test(start_paused = true)]
async fn a_piece_that_is_queued_does_not_keep_the_answer_in_memory() {
    for take in [1, 4] {
        let freed = Arc::new(AtomicUsize::new(0));
        let memory = Memory {
            bytes: vec![b'x'; PIECE * 4],
            _counted: Counted(Arc::clone(&freed)),
        };
        let mut body = pin!(held(Bytes::from_owner(memory), (), LONG));
        let mut queued = Vec::new();
        for _ in 0..take {
            let piece = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
            queued.push(piece.unwrap().unwrap().into_data().unwrap());
        }
        // Two looks: a piece was taken before the first of them.
        tokio::time::sleep(LONG * 2 + SHORT).await;
        assert_eq!(freed.load(Ordering::SeqCst), 1, "{take} queued");
        assert!(queued.iter().all(|p| p.len() == PIECE));
    }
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

/// A body that gives a piece of `size` bytes after every `gap`, `pieces` times and then no
/// more, and how long it was read for and whether it came whole.
async fn read_paced(size: usize, gap: Duration, pieces: usize) -> (Duration, bool, bool) {
    struct Slow(Pin<Box<Sleep>>, usize, Duration, usize);
    impl HttpBody for Slow {
        type Data = Bytes;
        type Error = axum::Error;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
            ready!(self.0.as_mut().poll(cx));
            if self.3 == 0 {
                return Poll::Ready(None);
            }
            self.3 -= 1;
            let next = tokio::time::Instant::now() + self.2;
            self.0.as_mut().reset(next);
            Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![b'x'; self.1])))))
        }
    }
    let first = Box::pin(tokio::time::sleep(gap));
    let (body, late) = paced(Body::new(Slow(first, size, gap, pieces)));
    let began = tokio::time::Instant::now();
    let whole = axum::body::to_bytes(body, usize::MAX).await;
    let late = late.load(Ordering::SeqCst);
    (
        began.elapsed(),
        whole.is_ok_and(|b| b.len() == size * pieces),
        late,
    )
}

/// The clock is paused, so these are the limits of production.
#[tokio::test(start_paused = true)]
async fn a_paced_body_is_cut_for_its_pace_and_never_for_its_size() {
    let second = Duration::from_secs(1);
    let near = |took: Duration, secs: f64| (took.as_secs_f64() - secs).abs() < 0.1;

    // Nothing at all: the grace, and no more.
    let (took, whole, late) = read_paced(1, second * 3600, 1).await;
    assert!(near(took, 5.0) && !whole && late, "{took:?}");
    // A byte a second is a trickle, however long it goes on.
    let (took, whole, late) = read_paced(1, second, 3600).await;
    assert!(near(took, 5.0) && !whole && late, "{took:?}");
    // Just under the pace is cut once it is five seconds behind, just over it never is.
    let (took, whole, late) = read_paced(56_250, second, 300).await;
    assert!(
        took > second * 40 && took < second * 60 && !whole && late,
        "{took:?}"
    );
    let (took, whole, late) = read_paced(62_500, second, 269).await;
    assert!(took >= second * 269 && whole && !late, "{took:?}");
    // A pause is paid for by what came before it: a megabyte is given 16 seconds.
    let (took, whole, late) = read_paced(1 << 20, second * 20, 3).await;
    assert!(
        !whole && late,
        "the first piece came after the grace: {took:?}"
    );
    let (_, whole, late) = read_paced(1 << 20, second * 4, 3).await;
    assert!(whole && !late);
}
