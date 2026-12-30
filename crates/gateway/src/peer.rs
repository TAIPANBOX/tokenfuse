//! What this gateway writes about a peer's address, and how much of a peer's answer it
//! holds (CLAUDE.md invariant 187).

use std::time::Duration;

/// What stands for an address that cannot be shown without a risk.
const NOT_SHOWN: &str = "<an address not shown: it is not a URL and may hold a credential>";

/// `url` as a log line, a record or a refusal may carry it: without its user info, its
/// query and its fragment, where a key may stand. A URL with none of them is returned as
/// it is written, so a reader that compares it with the configuration still finds it.
///
/// An address that does not parse is shown only when it has no character that could set
/// off a credential. `user:key@host/x` is a URL to the parser, with the scheme `user`, so
/// a URL that has no host part is treated the same way.
pub fn shown_url(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(mut u) if !u.cannot_be_a_base() => {
            let bare = u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none();
            if bare {
                return url.to_string();
            }
            u.set_query(None);
            u.set_fragment(None);
            if u.set_username("").is_err() || u.set_password(None).is_err() {
                return NOT_SHOWN.to_string();
            }
            u.to_string()
        }
        _ if url.contains(['@', '?', '#']) => NOT_SHOWN.to_string(),
        _ => url.to_string(),
    }
}

/// Why a request with the time limit `limit` failed, without its URL. The limit is said
/// when it is the reason, because "error sending request" does not tell an operator that
/// the peer was there and said nothing.
pub fn why(e: reqwest::Error, limit: Duration) -> String {
    if e.is_timeout() {
        return format!("no answer within {limit:?}");
    }
    e.without_url().to_string()
}

/// Whether a refusal with this status passes by itself: the peer, or what stands in
/// front of it, said that it cannot answer now (invariant 196).
pub fn may_pass(status: u16) -> bool {
    matches!(status, 408 | 429 | 500..=599)
}

/// Read an answer whole, giving up before the piece that would take it past `cap`. The
/// request's own time limit, `limit`, covers the reading.
pub async fn read_capped(
    mut answer: reqwest::Response,
    cap: usize,
    limit: Duration,
) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    while let Some(piece) = answer
        .chunk()
        .await
        .map_err(|e| format!("reading the answer: {}", why(e, limit)))?
    {
        if body.len() + piece.len() > cap {
            return Err(format!("the answer is over the {cap}-byte cap"));
        }
        body.extend_from_slice(&piece);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_passes_only_when_the_peer_cannot_answer_now() {
        for status in [408, 429, 500, 502, 503, 504] {
            assert!(may_pass(status), "{status}");
        }
        for status in [200, 302, 400, 401, 403, 404, 422] {
            assert!(!may_pass(status), "{status}");
        }
    }

    #[test]
    fn a_shown_address_never_holds_a_credential() {
        for (url, shown) in [
            ("http://h:1/mcp?key=MARK", "http://h:1/mcp"),
            ("https://u:MARK@h/mcp", "https://h/mcp"),
            ("https://MARK@h/mcp", "https://h/mcp"),
            ("https://u:MARK@h/mcp?k=MARK#MARK", "https://h/mcp"),
            ("https://h/mcp#MARK", "https://h/mcp"),
            ("u:MARK@h/mcp", NOT_SHOWN),
            ("h/mcp?key=MARK", NOT_SHOWN),
            ("http://u:MA/RK@h/mcp", NOT_SHOWN),
            ("http://u:MA?RK@h/mcp", NOT_SHOWN),
        ] {
            assert_eq!(shown_url(url), shown, "{url}");
        }
    }

    #[test]
    fn an_address_with_nothing_to_hide_is_shown_as_it_is_written() {
        for url in [
            "http://h:1",
            "http://h:1/",
            "https://H.example/a@b",
            "vouchryx",
            "",
        ] {
            assert_eq!(shown_url(url), url);
        }
    }

    #[tokio::test]
    async fn an_endless_answer_is_read_no_further_than_its_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/?key=MARK", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut request = [0u8; 4096];
                    let _ = sock.read(&mut request).await;
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                    // Twice the cap and then silence: reading on never ends.
                    let _ = sock.write_all(&[b' '; 8192]).await;
                    std::future::pending::<()>().await;
                });
            }
        });
        let answer = crate::tls::client().get(&url).send().await.unwrap();
        let limit = Duration::from_secs(5);
        let read = tokio::time::timeout(limit, read_capped(answer, 4096, limit)).await;
        assert_eq!(
            read,
            Ok(Err("the answer is over the 4096-byte cap".to_string()))
        );
    }
}
