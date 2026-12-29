//! The issuer's key set, fetched from a URL and polled (`TOKENFUSE_DELEGATION_JWKS_URL`).
//!
//! The file form (`TOKENFUSE_DELEGATION_JWKS`) is read once at start and never
//! changes, so a vouchryx key rotation needed a restart of every door. The URL
//! form is fetched once at start and then polled the way the revocation list
//! is polled (`revocations.rs`): one background task per process, the set held
//! behind a lock, and a synchronous read on the request path.
//!
//! # Refusing to start without the set
//!
//! The first fetch must succeed. A door that has never fetched holds no keys,
//! and every delegation it is asked about is refused while its log says the
//! door is on. `start` returns the error and the caller exits 2, as the
//! revocation feed does.
//!
//! # A poll replaces the set, and a failed poll keeps it
//!
//! A successful poll replaces the held set whole, so a key the server no longer
//! names stops verifying at that poll. A poll that fails, or that serves a body
//! this module refuses, leaves the set held. There is no age limit on a held
//! set: a verifier that cannot reach its issuer keeps the keys it has, which is
//! the cache the design asks for (KEYRYX-DESIGN section 2.6).

use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokenfuse_delegation::{parse_key_set, KeySet};

/// How often the poller asks, when the operator names no interval. A set is
/// rotated with an overlap window far longer than a minute, so a minute of lag
/// never strands a token.
pub const DEFAULT_INTERVAL_MS: u64 = 60_000;

/// A body bigger than this is refused, as the revocation poller refuses its own.
pub const MAX_KEYSET_BYTES: usize = 4 << 20;

/// The longest one fetch of the set may take, from the name lookup to the last
/// byte of the body (invariant 187). A held set has no maximum age for it to stay
/// under; it is a sixth of [`DEFAULT_INTERVAL_MS`], so a server that stays silent
/// costs one poll and not the polling.
pub const FETCH_LIMIT: Duration = Duration::from_secs(10);

/// The set a door holds, shared with the poller that replaces it.
pub type Live = Arc<RwLock<KeySet>>;

/// What the environment asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wanted {
    /// No URL named. The file variable, or nothing, decides the keys.
    Off,
    /// A set to fetch and poll.
    On { url: String, interval_ms: u64 },
    /// The configuration cannot be honoured. The caller prints this and exits.
    Refused(String),
}

/// Read the environment: the URL, the file variable, the issuer and the interval.
pub fn wanted(get: impl Fn(&str) -> Option<String>) -> Wanted {
    let url = get("TOKENFUSE_DELEGATION_JWKS_URL")
        .unwrap_or_default()
        .trim()
        .to_string();
    if url.is_empty() {
        return Wanted::Off;
    }
    if get("TOKENFUSE_DELEGATION_JWKS").is_some_and(|f| !f.trim().is_empty()) {
        return Wanted::Refused(
            "TOKENFUSE_DELEGATION_JWKS_URL and TOKENFUSE_DELEGATION_JWKS both name a key set. \
             Name one: the file is read once at start, the URL is fetched and polled."
                .to_string(),
        );
    }
    let issuer = get("TOKENFUSE_DELEGATION_ISSUER").unwrap_or_default();
    if issuer.trim().is_empty() {
        return Wanted::Refused(format!(
            "TOKENFUSE_DELEGATION_JWKS_URL ({}) names a key set, but \
             TOKENFUSE_DELEGATION_ISSUER is not set. A key set with no issuer verifies nothing.",
            crate::peer::shown_url(&url)
        ));
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Wanted::Refused(format!(
            "TOKENFUSE_DELEGATION_JWKS_URL ({}) is not an absolute http(s) URL.",
            crate::peer::shown_url(&url)
        ));
    }
    let interval_ms =
        match get("TOKENFUSE_DELEGATION_JWKS_INTERVAL_MS").filter(|v| !v.trim().is_empty()) {
            None => DEFAULT_INTERVAL_MS,
            Some(v) => match v.trim().parse::<u64>() {
                Ok(n) if n > 0 => n,
                _ => {
                    return Wanted::Refused(format!(
                        "TOKENFUSE_DELEGATION_JWKS_INTERVAL_MS ({v}) is not a positive number of \
                     milliseconds."
                    ));
                }
            },
        };
    Wanted::On { url, interval_ms }
}

/// A key set from a body. Refuses a body over the cap, a body that is not a
/// JWKS, and a set with no keys, which would refuse every token while the door
/// reports itself as on.
pub fn accept(body: &str) -> Result<KeySet, String> {
    parse_key_set(body, MAX_KEYSET_BYTES)
}

async fn fetch_body(
    client: &reqwest::Client,
    url: &str,
    limit: Duration,
) -> Result<String, String> {
    let shown = crate::peer::shown_url(url);
    let res = client
        .get(url)
        .timeout(limit)
        .send()
        .await
        .map_err(|e| format!("fetching {shown}: {}", crate::peer::why(e, limit)))?;
    if !res.status().is_success() {
        return Err(format!("fetching {shown}: HTTP {}", res.status()));
    }
    let body = crate::peer::read_capped(res, MAX_KEYSET_BYTES, limit)
        .await
        .map_err(|why| format!("{shown}: {why}"))?;
    String::from_utf8(body).map_err(|e| format!("{shown} is not UTF-8: {e}"))
}

/// One fetch, and the same acceptance rule for the first fetch and every poll.
/// `limit` covers the whole of it, the body included.
pub async fn fetch(client: &reqwest::Client, url: &str, limit: Duration) -> Result<KeySet, String> {
    accept(&fetch_body(client, url, limit).await?).map_err(|why| {
        let shown = crate::peer::shown_url(url);
        format!("{shown}: {why}")
    })
}

/// The first fetch, which must succeed. Only then does the poller start, so a
/// door never holds a set nobody has read.
pub async fn start(
    client: &reqwest::Client,
    url: &str,
    interval_ms: u64,
    limit: Duration,
) -> Result<Live, String> {
    let live: Live = Arc::new(RwLock::new(fetch(client, url, limit).await?));
    spawn_poller(
        live.clone(),
        client.clone(),
        url.to_string(),
        interval_ms,
        limit,
    );
    Ok(live)
}

/// One poll: fetch, and replace the held set only if the body was accepted.
/// A refused or failed poll leaves the held set exactly as it was.
pub async fn poll_once(
    client: &reqwest::Client,
    url: &str,
    live: &Live,
    limit: Duration,
) -> Result<(), String> {
    let set = fetch(client, url, limit).await?;
    install(live, set);
    Ok(())
}

/// Replace the whole held set. Whole, not merged: a key the set no longer names
/// stops verifying with the poll that stopped naming it.
fn install(live: &Live, set: KeySet) {
    *live.write().unwrap_or_else(|p| p.into_inner()) = set;
}

/// The background poll, one task per process. A failed poll is logged and the
/// held set is kept. A fetch that got no answer within `limit` is a failed poll,
/// and the next one follows it; polls missed meanwhile are skipped (invariant 187).
pub fn spawn_poller(
    live: Live,
    client: reqwest::Client,
    url: String,
    interval_ms: u64,
    limit: Duration,
) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await; // fires at once; the first fetch has already run
        loop {
            ticker.tick().await;
            if let Err(why) = poll_once(&client, &url, &live, limit).await {
                tracing::warn!(
                    url = %crate::peer::shown_url(&url),
                    "key set poll failed, holding the keys already held: {why}"
                );
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokenfuse_delegation::testing::{proof, token, Key, AUD, ISS, URL};
    use tokenfuse_delegation::{verify_delegation, DelegationConfig, KeySource};

    const NOW: i64 = 1_800_000_000;
    const KEYS_URL: &str = "https://vouchryx.internal/.well-known/jwks.json";

    /// A stand-in for the process environment, as `revocations.rs` tests use.
    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    /// A set holding `issuer`'s key under `kid`, as the server would serve it.
    fn set_of(issuer: &Key, kid: &str) -> String {
        serde_json::json!({"keys": [issuer.jwk_value(Some(kid))]}).to_string()
    }

    /// Whether a token `issuer` signs, presented by `holder`, verifies against
    /// the set `live` holds at this moment. The token names kid "v-1".
    fn verifies(live: &Live, issuer: &Key, holder: &Key) -> bool {
        let cfg = DelegationConfig {
            jwks: KeySource::Live(live.clone()),
            issuer: ISS.into(),
            audience: AUD.into(),
        };
        let tok = token(issuer, holder, NOW, serde_json::json!({}));
        let prf = proof(holder, NOW);
        verify_delegation(
            &cfg,
            &tok,
            Some(prf.as_str()),
            "POST",
            URL,
            NOW,
            |_, _, _| false,
        )
        .is_ok()
    }

    /// A stand-in key server: each connection is answered with the body
    /// `current` holds at that moment, or with a 500 while it holds none.
    async fn key_server(current: Arc<Mutex<Option<String>>>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let body = current.lock().unwrap_or_else(|p| p.into_inner()).clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut request = [0u8; 4096];
                    let _ = sock.read(&mut request).await;
                    let reply = match body {
                        Some(b) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n{b}",
                            b.len(),
                        ),
                        None => "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\
                                 Connection: close\r\n\r\n"
                            .to_string(),
                    };
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://{addr}/jwks.json")
    }

    #[test]
    fn naming_no_key_url_leaves_the_file_behaviour_alone() {
        assert_eq!(wanted(env(&[])), Wanted::Off);
        assert_eq!(
            wanted(env(&[
                ("TOKENFUSE_DELEGATION_JWKS", "/etc/keys.json"),
                ("TOKENFUSE_DELEGATION_ISSUER", ISS),
            ])),
            Wanted::Off,
            "the file variable on its own names no URL and must switch nothing"
        );
        assert_eq!(
            wanted(env(&[("TOKENFUSE_DELEGATION_JWKS_URL", "   ")])),
            Wanted::Off,
            "whitespace is not a URL"
        );
    }

    #[test]
    fn a_key_url_together_with_a_key_file_refuses_to_start() {
        let w = wanted(env(&[
            ("TOKENFUSE_DELEGATION_JWKS_URL", KEYS_URL),
            ("TOKENFUSE_DELEGATION_JWKS", "/etc/keys.json"),
            ("TOKENFUSE_DELEGATION_ISSUER", ISS),
        ]));
        let Wanted::Refused(why) = w else {
            panic!("a URL and a file were both accepted as the key set: {w:?}");
        };
        assert!(why.contains("TOKENFUSE_DELEGATION_JWKS"), "{why}");
    }

    #[test]
    fn a_key_url_with_no_issuer_refuses_to_start() {
        let w = wanted(env(&[("TOKENFUSE_DELEGATION_JWKS_URL", KEYS_URL)]));
        let Wanted::Refused(why) = w else {
            panic!("a key set with no issuer was accepted: {w:?}");
        };
        assert!(why.contains("TOKENFUSE_DELEGATION_ISSUER"), "{why}");
    }

    #[test]
    fn a_key_url_that_is_not_absolute_http_is_refused() {
        for bad in [
            "/.well-known/jwks.json",
            "keys.internal",
            "file:///tmp/keys.json",
        ] {
            let w = wanted(env(&[
                ("TOKENFUSE_DELEGATION_JWKS_URL", bad),
                ("TOKENFUSE_DELEGATION_ISSUER", ISS),
            ]));
            assert!(
                matches!(w, Wanted::Refused(_)),
                "{bad} was accepted as somewhere to fetch keys from: {w:?}"
            );
        }
    }

    #[test]
    fn the_interval_defaults_and_a_bad_one_is_refused() {
        let w = wanted(env(&[
            ("TOKENFUSE_DELEGATION_JWKS_URL", KEYS_URL),
            ("TOKENFUSE_DELEGATION_ISSUER", ISS),
        ]));
        assert_eq!(
            w,
            Wanted::On {
                url: KEYS_URL.to_string(),
                interval_ms: DEFAULT_INTERVAL_MS,
            }
        );
        for bad in ["soon", "0"] {
            let w = wanted(env(&[
                ("TOKENFUSE_DELEGATION_JWKS_URL", KEYS_URL),
                ("TOKENFUSE_DELEGATION_ISSUER", ISS),
                ("TOKENFUSE_DELEGATION_JWKS_INTERVAL_MS", bad),
            ]));
            assert!(
                matches!(w, Wanted::Refused(_)),
                "interval {bad} was quietly turned into something: {w:?}"
            );
        }
    }

    #[test]
    fn an_empty_or_unparsable_key_set_is_never_installed() {
        assert!(
            accept("not json").is_err(),
            "a body that is not a JWKS was accepted"
        );
        assert!(
            accept(r#"{"keys":[]}"#).is_err(),
            "a key set with no keys was accepted, which would refuse every token while \
             the door reports itself as on"
        );
        assert!(
            accept(&set_of(&Key::default(), "v-1")).is_ok(),
            "a valid key set was refused"
        );
    }

    #[test]
    fn a_key_set_over_the_size_cap_is_refused_before_it_is_read() {
        let body = " ".repeat(MAX_KEYSET_BYTES + 1);
        assert!(accept(&body).is_err(), "a body over the cap was accepted");
    }

    #[tokio::test]
    async fn a_first_fetch_that_fails_refuses_to_start() {
        let client = reqwest::Client::new();
        // Port 1 refuses every connection on the machines this runs on.
        let res = start(
            &client,
            "http://127.0.0.1:1/jwks.json",
            DEFAULT_INTERVAL_MS,
            FETCH_LIMIT,
        )
        .await;
        assert!(
            res.is_err(),
            "a door that never fetched its key set started anyway"
        );
    }

    #[tokio::test]
    async fn a_poll_installs_the_set_the_server_now_holds() {
        let first = Key::default();
        let second = Key::default();
        let holder = Key::default();
        let current = Arc::new(Mutex::new(Some(set_of(&first, "v-1"))));
        let url = key_server(current.clone()).await;
        let client = reqwest::Client::new();
        let live = start(&client, &url, DEFAULT_INTERVAL_MS, FETCH_LIMIT)
            .await
            .expect("the first fetch");
        assert!(
            verifies(&live, &first, &holder),
            "the first set must verify its key"
        );

        *current.lock().unwrap_or_else(|p| p.into_inner()) = Some(set_of(&second, "v-1"));
        poll_once(&client, &url, &live, FETCH_LIMIT)
            .await
            .expect("the poll");
        assert!(
            verifies(&live, &second, &holder),
            "after a poll the key the server now serves must verify"
        );
        assert!(
            !verifies(&live, &first, &holder),
            "after a poll the key it replaced must not verify"
        );
    }

    #[tokio::test]
    async fn a_removed_key_stops_verifying_after_a_poll() {
        let gone = Key::default();
        let holder = Key::default();
        let current = Arc::new(Mutex::new(Some(set_of(&gone, "v-1"))));
        let url = key_server(current.clone()).await;
        let client = reqwest::Client::new();
        let live = start(&client, &url, DEFAULT_INTERVAL_MS, FETCH_LIMIT)
            .await
            .expect("the first fetch");
        assert!(
            verifies(&live, &gone, &holder),
            "before the poll it verifies"
        );

        let successor = Key::default();
        *current.lock().unwrap_or_else(|p| p.into_inner()) = Some(set_of(&successor, "v-2"));
        poll_once(&client, &url, &live, FETCH_LIMIT)
            .await
            .expect("the poll");
        assert!(
            !verifies(&live, &gone, &holder),
            "a key the polled set no longer names must stop verifying"
        );
    }

    #[tokio::test]
    async fn a_failed_poll_keeps_the_keys_already_held() {
        let issuer = Key::default();
        let holder = Key::default();
        let current = Arc::new(Mutex::new(Some(set_of(&issuer, "v-1"))));
        let url = key_server(current.clone()).await;
        let client = reqwest::Client::new();
        let live = start(&client, &url, DEFAULT_INTERVAL_MS, FETCH_LIMIT)
            .await
            .expect("the first fetch");
        assert!(
            verifies(&live, &issuer, &holder),
            "the first set must verify its key"
        );

        // The server now answers 500 to every request.
        *current.lock().unwrap_or_else(|p| p.into_inner()) = None;
        assert!(
            poll_once(&client, &url, &live, FETCH_LIMIT).await.is_err(),
            "a 500 is a failed poll"
        );
        assert!(
            verifies(&live, &issuer, &holder),
            "a failed poll must keep the keys already held, not empty the set"
        );
    }

    /// A key server that answers its first connection with `first`, says nothing on
    /// the second, and answers every later one with `then`. With no `first` it says
    /// nothing at all.
    async fn hanging_key_server(first: Option<String>, then: String) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let mut seen = 0;
            while let Ok((mut sock, _)) = listener.accept().await {
                seen += 1;
                let body = match (&first, seen) {
                    (None, _) | (_, 2) => None,
                    (Some(first), 1) => Some(first.clone()),
                    _ => Some(then.clone()),
                };
                tokio::spawn(async move {
                    let mut request = [0u8; 4096];
                    let _ = sock.read(&mut request).await;
                    let Some(body) = body else {
                        return std::future::pending::<()>().await;
                    };
                    let reply = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}");
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        format!("http://{addr}/jwks.json")
    }

    #[tokio::test]
    async fn a_hung_poll_does_not_stop_the_key_polling() {
        let first = Key::default();
        let second = Key::default();
        let holder = Key::default();
        let url = hanging_key_server(Some(set_of(&first, "v-1")), set_of(&second, "v-1")).await;
        let client = reqwest::Client::new();
        let live = start(&client, &url, 50, Duration::from_millis(300))
            .await
            .expect("the first fetch");
        assert!(verifies(&live, &first, &holder));
        let rotated = tokio::time::timeout(Duration::from_secs(5), async {
            while !verifies(&live, &second, &holder) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            rotated.is_ok(),
            "one hung answer stopped the polling, so the rotated key never arrived"
        );
    }

    #[tokio::test]
    async fn a_first_fetch_that_hangs_refuses_to_start() {
        let url = hanging_key_server(None, String::new()).await;
        let client = reqwest::Client::new();
        let started = tokio::time::timeout(
            Duration::from_secs(5),
            start(&client, &url, 50, Duration::from_millis(300)),
        )
        .await;
        assert!(
            matches!(&started, Ok(Err(why)) if why.ends_with("no answer within 300ms")),
            "a key server that says nothing must end the start, not hold it, and say so"
        );
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_failed_key_poll_logs_no_credential_of_its_url() {
        use crate::testlog::{captured_log, log_lock};
        let _serial = log_lock();
        captured_log().lock().unwrap().clear();
        let user = "u:MARKED-SECRET";
        let url = format!("http://{user}@127.0.0.1:1/marked-keys?key=MARKED-SECRET");
        let held: Live = Arc::new(RwLock::new(
            accept(&set_of(&Key::default(), "v-1")).expect("a key set"),
        ));
        spawn_poller(held, crate::tls::client(), url, 20, FETCH_LIMIT);
        let read = || String::from_utf8_lossy(&captured_log().lock().unwrap()).into_owned();
        let logged = tokio::time::timeout(Duration::from_secs(5), async {
            while !read().contains("127.0.0.1:1/marked-keys") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        let log = read();
        assert!(logged.is_ok(), "the failed poll is in the log: {log}");
        assert!(!log.contains("MARKED-SECRET"), "{log}");
    }

    #[tokio::test]
    async fn a_key_set_is_read_no_further_than_its_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/jwks.json", listener.local_addr().expect("addr"));
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut request = [0u8; 4096];
            let _ = sock.read(&mut request).await;
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            // More than the cap and then silence: reading on ends in a timeout.
            let _ = sock.write_all(&vec![b' '; MAX_KEYSET_BYTES + 4096]).await;
            std::future::pending::<()>().await;
        });
        let client = crate::tls::client();
        let fetched = tokio::time::timeout(
            Duration::from_secs(5),
            fetch(&client, &url, Duration::from_secs(3)),
        )
        .await
        .expect("the fetch ends");
        assert_eq!(
            fetched.err(),
            Some(format!("{url}: the answer is over the 4194304-byte cap"))
        );
    }
}
