//! The Bedrock event stream (`application/vnd.amazon.eventstream`): an
//! incremental frame decoder that hands back only frames whose two checksums
//! hold, and an encoder for the frames this gateway makes itself.
//!
//! Frame, big-endian: `total_length` (4), `headers_length` (4), `prelude_crc`
//! (4, CRC32 of the first eight bytes), headers, payload, `message_crc` (4,
//! CRC32 of everything before it). The specification says a stream with an
//! invalid checksum MUST be terminated, so the decoder fails closed: the bad
//! frame and everything after it are never returned, and a later `push` returns
//! the same error. See `docs/29-the-bedrock-converse-door.md`.
//!
//! The decoder holds at most one frame, and refuses a frame past
//! [`FRAME_CAP`]. A length field is judged as soon as the prelude checksum
//! holds, so a hostile length cannot make the decoder wait for four gigabytes.

use std::collections::HashSet;

/// The most one frame may hold, in bytes: the usage parser's own cap
/// (`provider::UsageParser::CAP`), below the specification's 24 MiB payload
/// limit on purpose, because the frame is held in memory whole.
pub const FRAME_CAP: usize = 8 * 1024 * 1024;
/// The specification's limit on the headers of one frame.
pub const MAX_HEADERS_BYTES: usize = 128 * 1024;

const PRELUDE: usize = 12;
const TRAILER: usize = 4;

/// Why a stream could not be decoded further.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// The checksum over `total_length` and `headers_length` did not hold.
    PreludeCrc,
    /// The checksum over the whole frame did not hold.
    MessageCrc,
    /// `total_length` or `headers_length` cannot describe a frame.
    BadLength,
    /// The frame is larger than [`FRAME_CAP`].
    TooLarge,
    /// A header is unreadable, of an unknown type, or repeated.
    BadHeaders(&'static str),
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::PreludeCrc => write!(f, "event-stream prelude checksum mismatch"),
            DecodeError::MessageCrc => write!(f, "event-stream message checksum mismatch"),
            DecodeError::BadLength => write!(f, "event-stream frame length is impossible"),
            DecodeError::TooLarge => write!(f, "event-stream frame is over the cap"),
            DecodeError::BadHeaders(why) => write!(f, "event-stream headers: {why}"),
        }
    }
}

/// One verified frame: its bytes exactly as they arrived, and what its headers
/// say about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The whole frame, prelude to trailing checksum.
    pub raw: Vec<u8>,
    /// `:message-type`: `event`, `exception` or `error`.
    pub message_type: Option<String>,
    /// `:event-type`.
    pub event_type: Option<String>,
    /// `:exception-type`.
    pub exception_type: Option<String>,
    /// `:error-code`.
    pub error_code: Option<String>,
    /// The payload bytes.
    pub payload: Vec<u8>,
}

/// What one [`FrameDecoder::push`] produced: the frames that verified, in
/// order, and the error that ended the stream, if one did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    pub frames: Vec<Frame>,
    pub error: Option<DecodeError>,
}

/// The incremental decoder.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    failed: Option<DecodeError>,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes held that are not yet a whole frame. Non-zero at the end of a
    /// stream means the final frame was incomplete.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    /// Take one chunk of the stream, at any boundary.
    pub fn push(&mut self, chunk: &[u8]) -> Decoded {
        if let Some(e) = &self.failed {
            return Decoded {
                frames: Vec::new(),
                error: Some(e.clone()),
            };
        }
        self.buf.extend_from_slice(chunk);
        let mut frames = Vec::new();
        loop {
            match next_frame(&self.buf) {
                Ok(Some(frame)) => {
                    self.buf.drain(..frame.raw.len());
                    frames.push(frame);
                }
                Ok(None) => break,
                Err(e) => {
                    self.failed = Some(e.clone());
                    self.buf.clear();
                    return Decoded {
                        frames,
                        error: Some(e),
                    };
                }
            }
        }
        Decoded {
            frames,
            error: None,
        }
    }
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn next_frame(buf: &[u8]) -> Result<Option<Frame>, DecodeError> {
    if buf.len() < PRELUDE {
        return Ok(None);
    }
    let total = be32(&buf[0..4]) as usize;
    let headers_len = be32(&buf[4..8]) as usize;
    if crc32fast::hash(&buf[..8]) != be32(&buf[8..12]) {
        return Err(DecodeError::PreludeCrc);
    }
    if total < PRELUDE + TRAILER {
        return Err(DecodeError::BadLength);
    }
    if total > FRAME_CAP {
        return Err(DecodeError::TooLarge);
    }
    if headers_len > MAX_HEADERS_BYTES || headers_len > total - PRELUDE - TRAILER {
        return Err(DecodeError::BadLength);
    }
    if buf.len() < total {
        return Ok(None);
    }
    if crc32fast::hash(&buf[..total - TRAILER]) != be32(&buf[total - TRAILER..total]) {
        return Err(DecodeError::MessageCrc);
    }
    let headers = parse_headers(&buf[PRELUDE..PRELUDE + headers_len])?;
    Ok(Some(Frame {
        raw: buf[..total].to_vec(),
        message_type: headers.message_type,
        event_type: headers.event_type,
        exception_type: headers.exception_type,
        error_code: headers.error_code,
        payload: buf[PRELUDE + headers_len..total - TRAILER].to_vec(),
    }))
}

#[derive(Default)]
struct Headers {
    message_type: Option<String>,
    event_type: Option<String>,
    exception_type: Option<String>,
    error_code: Option<String>,
}

fn parse_headers(mut h: &[u8]) -> Result<Headers, DecodeError> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Headers::default();
    while !h.is_empty() {
        let name_len = h[0] as usize;
        if name_len == 0 {
            return Err(DecodeError::BadHeaders("a header has no name"));
        }
        if h.len() < 2 + name_len {
            return Err(DecodeError::BadHeaders("a header is cut short"));
        }
        let name = std::str::from_utf8(&h[1..1 + name_len])
            .map_err(|_| DecodeError::BadHeaders("a header name is not UTF-8"))?
            .to_string();
        let kind = h[1 + name_len];
        let rest = &h[2 + name_len..];
        let (prefix, value_len) = match kind {
            0 | 1 => (0, 0),
            2 => (0, 1),
            3 => (0, 2),
            4 => (0, 4),
            5 | 8 => (0, 8),
            9 => (0, 16),
            6 | 7 => {
                if rest.len() < 2 {
                    return Err(DecodeError::BadHeaders("a header is cut short"));
                }
                (2, u16::from_be_bytes([rest[0], rest[1]]) as usize)
            }
            _ => return Err(DecodeError::BadHeaders("a header has an unknown type")),
        };
        if rest.len() < prefix + value_len {
            return Err(DecodeError::BadHeaders("a header value is cut short"));
        }
        let value = &rest[prefix..prefix + value_len];
        if !seen.insert(name.clone()) {
            return Err(DecodeError::BadHeaders("a header is repeated"));
        }
        if kind == 7 {
            let text = std::str::from_utf8(value)
                .map_err(|_| DecodeError::BadHeaders("a header value is not UTF-8"))?
                .to_string();
            match name.as_str() {
                ":message-type" => out.message_type = Some(text),
                ":event-type" => out.event_type = Some(text),
                ":exception-type" => out.exception_type = Some(text),
                ":error-code" => out.error_code = Some(text),
                _ => {}
            }
        }
        h = &rest[prefix + value_len..];
    }
    Ok(out)
}

/// Encode one frame whose headers are all strings.
pub fn encode_frame(headers: &[(&str, &str)], payload: &[u8]) -> Vec<u8> {
    let mut hb: Vec<u8> = Vec::new();
    for (name, value) in headers {
        hb.push(name.len() as u8);
        hb.extend_from_slice(name.as_bytes());
        hb.push(7);
        hb.extend_from_slice(&(value.len() as u16).to_be_bytes());
        hb.extend_from_slice(value.as_bytes());
    }
    let total = PRELUDE + hb.len() + payload.len() + TRAILER;
    let mut out: Vec<u8> = Vec::with_capacity(total);
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&(hb.len() as u32).to_be_bytes());
    let prelude_crc = crc32fast::hash(&out);
    out.extend_from_slice(&prelude_crc.to_be_bytes());
    out.extend_from_slice(&hb);
    out.extend_from_slice(payload);
    let message_crc = crc32fast::hash(&out);
    out.extend_from_slice(&message_crc.to_be_bytes());
    out
}

/// One `event` frame as Bedrock sends it: JSON content type, the event type.
pub fn encode_event(event_type: &str, payload: &[u8]) -> Vec<u8> {
    encode_frame(
        &[
            (":event-type", event_type),
            (":content-type", "application/json"),
            (":message-type", "event"),
        ],
        payload,
    )
}

/// One modelled-error `exception` frame carrying `{"message": ...}`. boto3
/// raises it as `EventStreamError` with `exception_type` as the code.
pub fn encode_exception(exception_type: &str, message: &str) -> Vec<u8> {
    let payload = serde_json::json!({ "message": message }).to_string();
    encode_frame(
        &[
            (":exception-type", exception_type),
            (":content-type", "application/json"),
            (":message-type", "exception"),
        ],
        payload.as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // The byte vectors below the "botocore" marker are copied from
    // `tests/unit/test_eventstream.py` of github.com/boto/botocore at commit
    // d8c99a3dc211, which is licensed under the Apache License 2.0
    // (Copyright 2018 Amazon.com, Inc. or its affiliates). They are data
    // here, so this decoder is checked against bytes this repository did not
    // write. The licence text is in that repository's LICENSE.txt.
    const BOTOCORE_EMPTY: &[u8] = b"\x00\x00\x00\x10\x00\x00\x00\x00\x05\xc2H\xeb}\x98\xc8\xff";
    const BOTOCORE_NO_HEADERS: &[u8] =
        b"\x00\x00\x00\x1d\x00\x00\x00\x00\xfdR\x8cZ{'foo':'bar'}\xc3e96";
    const BOTOCORE_ONE_STR_HEADER: &[u8] = b"\x00\x00\x00=\x00\x00\x00 \x07\xfd\x83\x96\x0ccontent-type\x07\x00\x10application/json{'foo':'bar'}\x8d\x9c\x08\xb1";
    const BOTOCORE_CORRUPTED_HEADER_LENGTH: &[u8] = b"\x00\x00\x00=\xff\x00\x01\x02\x07\xfd\x83\x96\x0ccontent-type\x07\x00\x10application/json{'foo':'bar'}\x8d\x9c\x08\xb1";
    const BOTOCORE_CORRUPTED_HEADERS: &[u8] = b"\x00\x00\x00=\x00\x00\x00 \x07\xfd\x83\x96\x0ccontent+type\x07\x00\x10application/json{'foo':'bar'}\x8d\x9c\x08\xb1";
    const BOTOCORE_CORRUPTED_LENGTH: &[u8] =
        b"\x01\x00\x00\x1d\x00\x00\x00\x00\xfdR\x8cZ{'foo':'bar'}\xc3e96";
    const BOTOCORE_CORRUPTED_PAYLOAD: &[u8] =
        b"\x00\x00\x00\x1d\x00\x00\x00\x00\xfdR\x8cZ{'foo':'bar'\x8d\xc3e96";
    const BOTOCORE_DUPLICATE_HEADER: &[u8] =
        b"\x00\x00\x00\x24\x00\x00\x00\x14\x4b\xb9\x82\xd0\x04test\x04asdf\x04test\x04asdf\xf3\xf4\x75\x63";
    const BOTOCORE_INVALID_HEADERS_LENGTH: &[u8] = b"\x00\x00\x00\x3d\xff\x00\x01\x02\x15\x83\xf5\xc2\x0ccontent-type\x07\x00\x10application/json{'foo':'bar'}\x2f\x37\x7f\x5d";

    /// Real Bedrock streams, recorded 2026-12-16 (see testdata/converse/README.md).
    const FIXTURE_STREAMS: [(&str, &[u8]); 6] = [
        (
            "text-stream",
            include_bytes!("../testdata/converse/text-stream.response.bin") as &[u8],
        ),
        (
            "tool-stream",
            include_bytes!("../testdata/converse/tool-stream.response.bin") as &[u8],
        ),
        (
            "reasoning-stream",
            include_bytes!("../testdata/converse/reasoning-stream.response.bin") as &[u8],
        ),
        (
            "unicode-stream",
            include_bytes!("../testdata/converse/unicode-stream.response.bin") as &[u8],
        ),
        (
            "cache-read-stream",
            include_bytes!("../testdata/converse/cache-read-stream.response.bin") as &[u8],
        ),
        (
            "max-tokens-stream",
            include_bytes!("../testdata/converse/max-tokens-stream.response.bin") as &[u8],
        ),
    ];

    fn decode_all(bytes: &[u8]) -> Decoded {
        FrameDecoder::new().push(bytes)
    }

    fn event_types(d: &Decoded) -> Vec<String> {
        d.frames
            .iter()
            .map(|f| f.event_type.clone().unwrap_or_default())
            .collect()
    }

    #[test]
    fn botocores_published_vectors_decode_to_what_botocore_expects() {
        let empty = decode_all(BOTOCORE_EMPTY);
        assert_eq!(empty.error, None);
        assert_eq!(empty.frames.len(), 1);
        assert!(empty.frames[0].payload.is_empty());
        assert_eq!(empty.frames[0].raw, BOTOCORE_EMPTY);

        let plain = decode_all(BOTOCORE_NO_HEADERS);
        assert_eq!(plain.error, None);
        assert_eq!(plain.frames[0].payload, b"{'foo':'bar'}".to_vec());

        let one = decode_all(BOTOCORE_ONE_STR_HEADER);
        assert_eq!(one.error, None);
        assert_eq!(one.frames.len(), 1);
        assert_eq!(one.frames[0].payload, b"{'foo':'bar'}".to_vec());
        assert_eq!(one.frames[0].raw, BOTOCORE_ONE_STR_HEADER);
    }

    #[test]
    fn botocores_corrupt_vectors_are_refused_for_the_reason_botocore_gives() {
        for (name, bytes, want) in [
            (
                "corrupted header length",
                BOTOCORE_CORRUPTED_HEADER_LENGTH,
                DecodeError::PreludeCrc,
            ),
            (
                "corrupted length",
                BOTOCORE_CORRUPTED_LENGTH,
                DecodeError::PreludeCrc,
            ),
            (
                "corrupted headers",
                BOTOCORE_CORRUPTED_HEADERS,
                DecodeError::MessageCrc,
            ),
            (
                "corrupted payload",
                BOTOCORE_CORRUPTED_PAYLOAD,
                DecodeError::MessageCrc,
            ),
            (
                "invalid headers length",
                BOTOCORE_INVALID_HEADERS_LENGTH,
                DecodeError::BadLength,
            ),
        ] {
            let d = decode_all(bytes);
            assert!(d.frames.is_empty(), "{name}: no frame may come out");
            assert_eq!(d.error, Some(want), "{name}");
        }
        let dup = decode_all(BOTOCORE_DUPLICATE_HEADER);
        assert!(dup.frames.is_empty());
        assert!(
            matches!(dup.error, Some(DecodeError::BadHeaders(_))),
            "a repeated header is refused: {:?}",
            dup.error
        );
    }

    #[test]
    fn every_frame_of_every_recorded_stream_verifies_and_relays_byte_for_byte() {
        for (name, bytes) in FIXTURE_STREAMS {
            let d = decode_all(bytes);
            assert_eq!(d.error, None, "{name}");
            assert!(!d.frames.is_empty(), "{name} decoded no frame");
            let relayed: Vec<u8> = d.frames.iter().flat_map(|f| f.raw.clone()).collect();
            assert_eq!(relayed, bytes, "{name}: the relay must be byte-identical");
            let types = event_types(&d);
            assert_eq!(types.first().map(String::as_str), Some("messageStart"));
            assert_eq!(
                types.last().map(String::as_str),
                Some("metadata"),
                "{name}: usage arrives last"
            );
            assert!(
                d.frames
                    .iter()
                    .all(|f| f.message_type.as_deref() == Some("event")),
                "{name}"
            );
        }
    }

    #[test]
    fn a_recorded_stream_split_at_every_byte_boundary_decodes_the_same() {
        let (_, bytes) = FIXTURE_STREAMS[1];
        let whole = decode_all(bytes);
        for cut in 0..=bytes.len() {
            let mut dec = FrameDecoder::new();
            let mut frames = dec.push(&bytes[..cut]).frames;
            let second = dec.push(&bytes[cut..]);
            assert_eq!(second.error, None, "split at {cut}");
            frames.extend(second.frames);
            assert_eq!(frames, whole.frames, "split at {cut}");
            assert_eq!(dec.pending(), 0);
        }
    }

    #[test]
    fn a_recorded_stream_fed_one_byte_at_a_time_decodes_the_same() {
        for (name, bytes) in FIXTURE_STREAMS {
            let whole = decode_all(bytes);
            let mut dec = FrameDecoder::new();
            let mut frames = Vec::new();
            for b in bytes {
                let d = dec.push(std::slice::from_ref(b));
                assert_eq!(d.error, None, "{name}");
                frames.extend(d.frames);
            }
            assert_eq!(frames, whole.frames, "{name}");
        }
    }

    #[test]
    fn a_wrong_prelude_checksum_ends_the_stream_before_any_frame() {
        let (_, bytes) = FIXTURE_STREAMS[0];
        let mut bad = bytes.to_vec();
        bad[9] ^= 0x01;
        let d = decode_all(&bad);
        assert!(d.frames.is_empty());
        assert_eq!(d.error, Some(DecodeError::PreludeCrc));
    }

    #[test]
    fn a_wrong_message_checksum_delivers_the_frames_before_it_and_nothing_after() {
        let (_, bytes) = FIXTURE_STREAMS[0];
        let good = decode_all(bytes);
        assert!(good.frames.len() >= 3);
        let first = good.frames[0].raw.len();
        let second = good.frames[1].raw.len();
        let mut bad = bytes.to_vec();
        // The last byte of the second frame is its message checksum.
        bad[first + second - 1] ^= 0xff;
        let d = decode_all(&bad);
        assert_eq!(d.frames.len(), 1, "only the frame before the bad one");
        assert_eq!(d.frames[0], good.frames[0]);
        assert_eq!(d.error, Some(DecodeError::MessageCrc));
        let mut dec = FrameDecoder::new();
        let _ = dec.push(&bad);
        let after = dec.push(&bytes[..first]);
        assert!(after.frames.is_empty(), "a failed decoder stays failed");
        assert_eq!(after.error, Some(DecodeError::MessageCrc));
    }

    fn prelude(total: u32, headers: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&total.to_be_bytes());
        v.extend_from_slice(&headers.to_be_bytes());
        let crc = crc32fast::hash(&v);
        v.extend_from_slice(&crc.to_be_bytes());
        v
    }

    #[test]
    fn an_impossible_or_oversized_length_with_a_valid_prelude_is_refused_at_once() {
        // total below the 16 bytes an empty frame needs
        assert_eq!(
            decode_all(&prelude(10, 0)).error,
            Some(DecodeError::BadLength)
        );
        // headers longer than the frame
        assert_eq!(
            decode_all(&prelude(64, 100)).error,
            Some(DecodeError::BadLength)
        );
        // headers past the specification's limit
        assert_eq!(
            decode_all(&prelude(1 << 20, (MAX_HEADERS_BYTES + 1) as u32)).error,
            Some(DecodeError::BadLength)
        );
        // a frame the decoder will not hold: refused without waiting for it
        assert_eq!(
            decode_all(&prelude(u32::MAX, 0)).error,
            Some(DecodeError::TooLarge)
        );
        assert_eq!(
            decode_all(&prelude((FRAME_CAP + 1) as u32, 0)).error,
            Some(DecodeError::TooLarge)
        );
    }

    #[test]
    fn a_header_that_is_unreadable_or_repeated_is_refused_even_with_good_checksums() {
        fn frame_with_headers(headers: &[u8]) -> Vec<u8> {
            let total = (PRELUDE + headers.len() + TRAILER) as u32;
            let mut v = prelude(total, headers.len() as u32);
            v.extend_from_slice(headers);
            let crc = crc32fast::hash(&v);
            v.extend_from_slice(&crc.to_be_bytes());
            v
        }
        // a zero-length name
        let d = decode_all(&frame_with_headers(&[0, 7, 0, 0]));
        assert!(matches!(d.error, Some(DecodeError::BadHeaders(_))));
        // an unknown value type (10)
        let d = decode_all(&frame_with_headers(&[1, b'a', 10]));
        assert!(matches!(d.error, Some(DecodeError::BadHeaders(_))));
        // a string whose length runs past the headers
        let d = decode_all(&frame_with_headers(&[1, b'a', 7, 0, 9, b'x']));
        assert!(matches!(d.error, Some(DecodeError::BadHeaders(_))));
        // a duplicate :event-type
        let mut dup = Vec::new();
        for _ in 0..2 {
            dup.extend_from_slice(&[11]);
            dup.extend_from_slice(b":event-type");
            dup.extend_from_slice(&[7, 0, 1, b'x']);
        }
        let d = decode_all(&frame_with_headers(&dup));
        assert!(matches!(d.error, Some(DecodeError::BadHeaders(_))));
        assert!(d.frames.is_empty());
    }

    #[test]
    fn an_incomplete_final_frame_is_held_and_never_returned() {
        let (_, bytes) = FIXTURE_STREAMS[0];
        let whole = decode_all(bytes);
        let last = whole.frames.last().unwrap().raw.len();
        let mut dec = FrameDecoder::new();
        let d = dec.push(&bytes[..bytes.len() - 1]);
        assert_eq!(d.error, None);
        assert_eq!(d.frames.len(), whole.frames.len() - 1);
        assert_eq!(dec.pending(), last - 1);
    }

    #[test]
    fn what_this_module_encodes_it_decodes_and_boto_would_read() {
        let e = encode_event("messageStop", br#"{"stopReason":"end_turn"}"#);
        let d = decode_all(&e);
        assert_eq!(d.error, None);
        assert_eq!(d.frames[0].event_type.as_deref(), Some("messageStop"));
        assert_eq!(d.frames[0].message_type.as_deref(), Some("event"));
        assert_eq!(d.frames[0].raw, e);

        let x = encode_exception("validationException", "no tool call for you");
        let d = decode_all(&x);
        assert_eq!(d.error, None);
        assert_eq!(d.frames[0].message_type.as_deref(), Some("exception"));
        assert_eq!(
            d.frames[0].exception_type.as_deref(),
            Some("validationException")
        );
        let body: serde_json::Value = serde_json::from_slice(&d.frames[0].payload).unwrap();
        assert_eq!(body["message"], "no tool call for you");
    }

    /// A tiny deterministic generator, so a failing seed can be rerun.
    fn next(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn hostile_bytes_never_panic_and_never_yield_a_frame_that_does_not_verify() {
        let (_, bytes) = FIXTURE_STREAMS[1];
        for seed in 1..=200u64 {
            let mut s = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut data = bytes.to_vec();
            // flip a few bytes, then cut at a random place, then feed in
            // random-sized pieces
            for _ in 0..(next(&mut s) % 4) {
                let at = (next(&mut s) as usize) % data.len();
                data[at] ^= (next(&mut s) % 255 + 1) as u8;
            }
            let cut = (next(&mut s) as usize) % (data.len() + 1);
            data.truncate(cut);
            let mut dec = FrameDecoder::new();
            let mut at = 0;
            while at < data.len() {
                let n = (next(&mut s) as usize) % 97 + 1;
                let end = (at + n).min(data.len());
                let d = dec.push(&data[at..end]);
                for f in &d.frames {
                    // every frame handed out decodes alone, by itself
                    let again = FrameDecoder::new().push(&f.raw);
                    assert_eq!(again.error, None, "seed {seed}");
                    assert_eq!(again.frames.len(), 1, "seed {seed}");
                }
                at = end;
            }
        }
    }
}
