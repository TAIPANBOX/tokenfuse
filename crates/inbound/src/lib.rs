//! How long a TokenFuse server waits for a slow client (CLAUDE.md invariant 189).
//!
//! `axum::serve` waits for ever: for the first byte of a connection, for the end of a
//! request's head, for the next piece of its body, and for a client to take the answer.
//! [`serve`] is the same loop with a limit on each. Over HTTP/2 an idle connection and an
//! unfinished head are kept for as long as the peer answers a PING (invariant 189). None of them measures how long an
//! ANSWER takes, so a model's stream that is still being read is never cut.

use std::future::Future;
use std::io;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};
use std::time::Duration;

use axum::body::{Body, HttpBody};
use axum::extract::Request;
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use bytes::Bytes;
use http_body::{Frame, SizeHint};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

/// Sets [`Limits::head`], in seconds.
pub const HEAD_VAR: &str = "TOKENFUSE_REQUEST_HEAD_TIMEOUT_SECS";

/// Sets [`Limits::body`], in seconds.
pub const BODY_VAR: &str = "TOKENFUSE_REQUEST_BODY_TIMEOUT_SECS";

/// Longer than the 60 s for which common load balancers keep an idle connection, so it is
/// they who close one first and never this server under a request just sent.
pub const DEFAULT_HEAD: Duration = Duration::from_secs(75);

/// The default body cap, 16 MiB, at about half a megabit a second.
pub const DEFAULT_BODY: Duration = Duration::from_secs(300);

/// The waits of one server on its clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// From the moment a connection is open, or the last answer on it has gone out, to the
    /// end of the next request's head. An idle connection ends by it too.
    pub head: Duration,
    /// From the head to the last byte of the request's body. Also the longest a client may
    /// take NOTHING of an answer that is waiting for it.
    pub body: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            head: DEFAULT_HEAD,
            body: DEFAULT_BODY,
        }
    }
}

impl Limits {
    /// The limits the operator set. Unset or blank is the default; a value that is not a
    /// positive whole number is refused, zero included: there is no "no limit".
    pub fn from(get: impl Fn(&str) -> Option<String>) -> Result<Limits, String> {
        let seconds = |name: &str, default: Duration| -> Result<Duration, String> {
            let value = get(name).unwrap_or_default();
            let set = value.trim();
            if set.is_empty() {
                return Ok(default);
            }
            match set.parse::<u64>() {
                Ok(n) if n > 0 => Ok(Duration::from_secs(n)),
                _ => Err(format!(
                    "{name} ({set}) is not a positive whole number of seconds."
                )),
            }
        };
        Ok(Limits {
            head: seconds(HEAD_VAR, DEFAULT_HEAD)?,
            body: seconds(BODY_VAR, DEFAULT_BODY)?,
        })
    }

    /// [`Limits::from`] against the process environment.
    pub fn from_env() -> Result<Limits, String> {
        Limits::from(|name| std::env::var(name).ok())
    }
}

/// Serve `app` on `listener` until `stop` is ready, then finish the requests in flight.
/// `axum::serve(listener, app).with_graceful_shutdown(stop)` with [`Limits`].
pub async fn serve(
    mut listener: tokio::net::TcpListener,
    app: Router,
    limits: Limits,
    stop: impl Future<Output = ()> + Send + 'static,
) {
    let service = TowerToHyperService::new(bounded(app, limits));
    let mut builder = Builder::new(TokioExecutor::new());
    configure(&mut builder, limits);

    // As axum does it: the sender is closed when every receiver is gone, so `stopping` says
    // "stop" to the connections and `open` says "all closed" to this loop.
    let (stopping, waiting) = tokio::sync::watch::channel(());
    tokio::spawn(async move {
        stop.await;
        drop(waiting);
    });
    let (all_closed, open) = tokio::sync::watch::channel(());
    loop {
        let (io, _) = tokio::select! {
            // axum's own `accept`: an error of one connection is not an error of the server.
            accepted = axum::serve::Listener::accept(&mut listener) => accepted,
            _ = stopping.closed() => break,
        };
        let (builder, service) = (builder.clone(), service.clone());
        let (stopping, open) = (stopping.clone(), open.clone());
        tokio::spawn(async move {
            let io = TokioIo::new(Watched::new(io, limits));
            let mut conn = pin!(builder.serve_connection_with_upgrades(io, service));
            let mut told = false;
            loop {
                tokio::select! {
                    // An error here is a client that went away or was given up on.
                    _ = conn.as_mut() => break,
                    _ = stopping.closed(), if !told => {
                        told = true;
                        conn.as_mut().graceful_shutdown();
                    }
                }
            }
            drop(open);
        });
    }
    drop(open);
    drop(listener);
    all_closed.closed().await;
}

/// The part of [`Limits`] the HTTP library holds itself.
pub fn configure(builder: &mut Builder<TokioExecutor>, limits: Limits) {
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.head);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(limits.head)
        .keep_alive_timeout(limits.head);
}

/// `app` with [`Limits::body`] on the body of every request.
pub fn bounded(app: Router, limits: Limits) -> Router {
    app.layer(axum::middleware::from_fn(
        move |req: Request, next: Next| body_within(limits.body, req, next),
    ))
}

async fn body_within(limit: Duration, req: Request, next: Next) -> Response {
    let late = Arc::new(AtomicBool::new(false));
    let (parts, body) = req.into_parts();
    let body = Body::new(Timed {
        inner: body,
        until: Box::pin(tokio::time::sleep(limit)),
        late: Arc::clone(&late),
    });
    let answer = next.run(Request::from_parts(parts, body)).await;
    if !late.load(Ordering::Relaxed) {
        return answer;
    }
    // A handler reads a cut body as a malformed one and says so. This says what happened.
    too_late(&format!(
        "the request body was not whole within {} s",
        limit.as_secs_f64()
    ))
}

/// A request body that fails once its time is over.
struct Timed {
    inner: Body,
    until: Pin<Box<Sleep>>,
    late: Arc<AtomicBool>,
}

impl HttpBody for Timed {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        if let Poll::Ready(frame) = Pin::new(&mut self.inner).poll_frame(cx) {
            return Poll::Ready(frame);
        }
        ready!(self.until.as_mut().poll(cx));
        self.late.store(true, Ordering::Relaxed);
        Poll::Ready(Some(Err(axum::Error::new(io::Error::from(
            io::ErrorKind::TimedOut,
        )))))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// How long a [`paced`] body may be behind before it is cut.
pub const PACE_GRACE: Duration = Duration::from_secs(5);

/// What one byte of a [`paced`] body is given: half a megabit a second, the rate
/// [`DEFAULT_BODY`] gives the largest one.
const PACE_BYTE: Duration = Duration::from_micros(16);

/// A request body that has to keep coming while something is held for it. It fails, and the
/// flag beside it is set, once more time has passed than [`PACE_GRACE`] and [`PACE_BYTE`] for
/// every byte that came. A limit on the pace and not on the time, so a large body on a slow
/// line is read whole and one that trickles is not.
pub fn paced(body: Body) -> (Body, Arc<AtomicBool>) {
    let late = Arc::new(AtomicBool::new(false));
    let paced = Body::new(Paced {
        inner: body,
        until: Box::pin(tokio::time::sleep(PACE_GRACE)),
        due: Instant::now() + PACE_GRACE,
        late: Arc::clone(&late),
    });
    (paced, late)
}

struct Paced {
    inner: Body,
    until: Pin<Box<Sleep>>,
    due: Instant,
    late: Arc<AtomicBool>,
}

impl HttpBody for Paced {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        if let Poll::Ready(frame) = Pin::new(&mut self.inner).poll_frame(cx) {
            if let Some(piece) = frame
                .as_ref()
                .and_then(|f| f.as_ref().ok()?.data_ref().map(Bytes::len))
            {
                self.due += PACE_BYTE * u32::try_from(piece).unwrap_or(u32::MAX);
                let due = self.due;
                self.until.as_mut().reset(due);
            }
            return Poll::Ready(frame);
        }
        ready!(self.until.as_mut().poll(cx));
        self.late.store(true, Ordering::Relaxed);
        Poll::Ready(Some(Err(axum::Error::new(io::Error::from(
            io::ErrorKind::TimedOut,
        )))))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// The answer to a client whose body was cut, `why` in its message.
pub fn too_late(why: &str) -> Response {
    (
        StatusCode::REQUEST_TIMEOUT,
        [(header::CONTENT_TYPE, "application/json")],
        format!("{{\"error\":\"request_timeout\",\"message\":\"{why}\"}}"),
    )
        .into_response()
}

/// How an HTTP/2 connection begins. The HTTP library reads this much to tell the two
/// versions apart, and puts no limit on that wait.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// A connection that ends when its client keeps the server waiting in one of the two
/// places the HTTP library does not time: before the version of HTTP is known, and when an
/// answer is ready and the client takes none of it.
pub struct Watched<T> {
    io: T,
    /// How much of [`PREFACE`] has come, and until when the rest may. `None` once the
    /// version is known.
    beginning: Option<(usize, Pin<Box<Sleep>>)>,
    /// When the write that is waiting now is given up.
    stalled: Option<Pin<Box<Sleep>>>,
    patience: Duration,
}

impl<T> Watched<T> {
    pub fn new(io: T, limits: Limits) -> Self {
        Watched {
            io,
            beginning: Some((0, Box::pin(tokio::time::sleep(limits.head)))),
            stalled: None,
            patience: limits.body,
        }
    }

    /// `written`, or the end of the connection when nothing could be written for too long.
    fn unless_stalled<R>(
        &mut self,
        cx: &mut Context<'_>,
        written: Poll<io::Result<R>>,
    ) -> Poll<io::Result<R>> {
        if written.is_ready() {
            self.stalled = None;
            return written;
        }
        let patience = self.patience;
        let until = self
            .stalled
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(patience)));
        ready!(until.as_mut().poll(cx));
        Poll::Ready(Err(io::ErrorKind::TimedOut.into()))
    }
}

/// Whether `bytes`, after the `matched` bytes of [`PREFACE`] before them, settle the version.
fn settles(matched: &mut usize, bytes: &[u8]) -> bool {
    for b in bytes {
        if *b != PREFACE[*matched] {
            return true;
        }
        *matched += 1;
        if *matched == PREFACE.len() {
            return true;
        }
    }
    false
}

impl<T: AsyncRead + Unpin> AsyncRead for Watched<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let before = buf.filled().len();
        let read = Pin::new(&mut me.io).poll_read(cx, buf);
        if let Some((matched, until)) = &mut me.beginning {
            if read.is_pending() {
                ready!(until.as_mut().poll(cx));
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            if settles(matched, &buf.filled()[before..]) {
                me.beginning = None;
            }
        }
        read
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Watched<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let written = Pin::new(&mut me.io).poll_write(cx, buf);
        me.unless_stalled(cx, written)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let written = Pin::new(&mut me.io).poll_write_vectored(cx, bufs);
        me.unless_stalled(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let flushed = Pin::new(&mut me.io).poll_flush(cx);
        me.unless_stalled(cx, flushed)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let shut = Pin::new(&mut me.io).poll_shutdown(cx);
        me.unless_stalled(cx, shut)
    }
}

/// How much of a [`held`] answer is given to the connection at a time.
const PIECE: usize = 64 * 1024;

/// `bytes` as a body that keeps `guard` until the client has taken all but the last of it,
/// or is gone, or has taken no further piece from one look to the next, `idle` apart. For a
/// guard that counts what the process holds in memory.
///
/// The last of the three is for HTTP/2, where a client that opens no window for one stream
/// keeps the connection alive: nothing waits to be written, so [`Watched`] sees no stall.
pub fn held<G: Send + 'static>(bytes: Bytes, guard: G, idle: Duration) -> Body {
    let kept = Arc::new(Mutex::new(Kept::Waiting(bytes, guard)));
    let taken = Arc::new(AtomicU64::new(0));
    let (weak, seen) = (Arc::downgrade(&kept), Arc::clone(&taken));
    let watch = tokio::spawn(async move {
        let mut last = 0;
        loop {
            tokio::time::sleep(idle).await;
            let Some(kept) = weak.upgrade() else { return };
            let now = seen.load(Ordering::Relaxed);
            if now == last {
                *kept.lock().unwrap() = Kept::GivenUp;
                return;
            }
            last = now;
        }
    });
    Body::new(Held { kept, taken, watch })
}

/// What a [`held`] answer still has.
enum Kept<G> {
    Waiting(Bytes, G),
    Taken,
    GivenUp,
}

struct Held<G> {
    kept: Arc<Mutex<Kept<G>>>,
    /// How many pieces the connection has asked for.
    taken: Arc<AtomicU64>,
    watch: tokio::task::JoinHandle<()>,
}

impl<G> Drop for Held<G> {
    fn drop(&mut self) {
        self.watch.abort();
    }
}

impl<G: Send + 'static> HttpBody for Held<G> {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let mut kept = self.kept.lock().unwrap();
        let (piece, rest_is_empty) = match &mut *kept {
            Kept::Taken => return Poll::Ready(None),
            Kept::GivenUp => return Poll::Ready(Some(Err(io::ErrorKind::TimedOut.into()))),
            Kept::Waiting(rest, _) => {
                let n = rest.len().min(PIECE);
                // A copy: a slice would keep the whole answer in memory for as long as the
                // connection has this piece queued, after `guard` is gone.
                let piece = Bytes::copy_from_slice(&rest.split_to(n));
                (piece, rest.is_empty())
            }
        };
        if rest_is_empty {
            *kept = Kept::Taken;
        }
        self.taken.fetch_add(1, Ordering::Relaxed);
        Poll::Ready((!piece.is_empty()).then(|| Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        match &*self.kept.lock().unwrap() {
            Kept::Waiting(rest, _) => rest.is_empty(),
            Kept::Taken => true,
            Kept::GivenUp => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match &*self.kept.lock().unwrap() {
            Kept::Waiting(rest, _) => SizeHint::with_exact(rest.len() as u64),
            Kept::Taken => SizeHint::with_exact(0),
            Kept::GivenUp => SizeHint::default(),
        }
    }
}

#[cfg(test)]
mod tests;
