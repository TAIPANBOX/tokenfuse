//! `TOKENFUSE_DECLARED_TOOL_PINS`: tool descriptions an operator reviewed,
//! pinned by fingerprint (invariant 154).
//!
//! The declared-tools scan (invariant 93) labels a run `suspected_injection`
//! when a tool the request declares reads like poisoning. A vendor's honest
//! description can read that way ("Secrets are never returned" carries two of
//! the scanner's words), and the operator cannot edit a vendor's text. A pin
//! says: this exact name, description and schema was read by a person, and
//! the scanner's `High` findings on it are acknowledged rather than labelled.
//!
//! The file is the lockfile `tokenfuse mcp-scan --write-lock` writes, so a
//! reviewed listing is pinned with the tool that already reviews listings:
//!
//! ```json
//! {"algorithm": "sha256", "version": 1,
//!  "tools": {"uci_get": "9f2c...64 hex digits..."}}
//! ```
//!
//! A pin matches only the fingerprint over the exact text
//! ([`tokenfuse_core::mcp`]'s length-framed SHA-256 of name, description and
//! schema), so any change to any of the three is an unpinned tool again. What
//! a pin may answer is decided in core ([`tokenfuse_core::mcp::pin_may_acknowledge`]):
//! never a `Critical` finding, never hidden text.
//!
//! It is read as hostile input, like `TOKENFUSE_PRICE_BOOK`: a pin silences a
//! detector, so a set but unusable file stops the process (exit 2, the reason
//! named) rather than running with pins the operator did not mean. Only the
//! current algorithm and lockfile version are accepted: a pin this build
//! cannot reproduce would match nothing, and saying so at startup beats a pin
//! that silently never applies. Every key is required and nothing else is
//! accepted. The file is capped at [`MAX_FILE_BYTES`] and [`MAX_PINS`] tools, a
//! name is 1 to [`MAX_NAME_BYTES`] bytes, and a pin is 64 lowercase hex digits.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use tokenfuse_core::mcp::{FINGERPRINT_ALGORITHM, LOCK_VERSION};

/// The environment variable naming the file.
pub const ENV: &str = "TOKENFUSE_DECLARED_TOOL_PINS";
/// 1 MiB: about 10,000 pins at the lockfile's shape, past any real listing.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// More tools than any MCP server lists.
pub const MAX_PINS: usize = 4096;
/// Longer than any tool name seen; a name is the caller's string.
pub const MAX_NAME_BYTES: usize = 256;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    algorithm: String,
    version: u32,
    tools: BTreeMap<String, String>,
}

/// The validated pins: tool name to the fingerprint of its reviewed text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclaredPins {
    by_name: BTreeMap<String, String>,
    /// SHA-256 over the pins, so a memo keyed on a tool set can never answer
    /// for another pin set. All zeros for no pins.
    digest: [u8; 32],
}

impl DeclaredPins {
    /// No pins: every finding labels, exactly as before this existed.
    pub fn none() -> Self {
        Self::default()
    }

    /// Parse and validate a file's bytes. Every refusal names what to fix.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(format!(
                "the file is {} bytes, over the {MAX_FILE_BYTES}-byte cap",
                bytes.len()
            ));
        }
        let file: File = serde_json::from_slice(bytes).map_err(|e| {
            format!(
                "not a tool lockfile: {e}; expected {{\"algorithm\": \"{FINGERPRINT_ALGORITHM}\", \
                 \"version\": {LOCK_VERSION}, \"tools\": {{\"<name>\": \"<64 hex>\"}}}}, as \
                 `tokenfuse mcp-scan <tools.json> --lock <file> --write-lock` writes it"
            )
        })?;
        if file.algorithm != FINGERPRINT_ALGORITHM || file.version != LOCK_VERSION {
            return Err(format!(
                "written by algorithm {:?}, version {}; this build pins with algorithm \
                 {FINGERPRINT_ALGORITHM:?}, version {LOCK_VERSION}: write the lock again with \
                 `tokenfuse mcp-scan --write-lock`",
                file.algorithm, file.version
            ));
        }
        if file.tools.is_empty() {
            return Err(
                "`tools` is empty: a pin file that pins nothing is a mistake; unset the \
                        variable instead"
                    .to_string(),
            );
        }
        if file.tools.len() > MAX_PINS {
            return Err(format!(
                "{} pins, over the {MAX_PINS}-pin cap",
                file.tools.len()
            ));
        }
        for (name, pin) in &file.tools {
            if name.is_empty() || name.len() > MAX_NAME_BYTES {
                return Err(format!(
                    "a tool name of {} bytes; a name is 1 to {MAX_NAME_BYTES} bytes",
                    name.len()
                ));
            }
            if pin.len() != 64
                || !pin
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(format!(
                    "the pin for tool {:?} is not 64 lowercase hex digits",
                    name.chars().take(64).collect::<String>()
                ));
            }
        }
        let mut h = Sha256::new();
        for (name, pin) in &file.tools {
            h.update((name.len() as u64).to_le_bytes());
            h.update(name.as_bytes());
            h.update(pin.as_bytes());
        }
        Ok(DeclaredPins {
            by_name: file.tools,
            digest: h.finalize().into(),
        })
    }

    /// Read `path`, bounded before it is read whole.
    pub fn load(path: &str) -> Result<Self, String> {
        let f = std::fs::File::open(path).map_err(|e| format!("cannot open {path}: {e}"))?;
        let mut bytes = Vec::new();
        f.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("cannot read {path}: {e}"))?;
        Self::parse(&bytes)
    }

    /// The pins `ENV` names, or none when it is unset or blank. A set but
    /// unusable value is the error, with the variable and the reason.
    pub fn from_vars(value: Option<&str>) -> Result<Self, String> {
        match value.map(str::trim) {
            None | Some("") => Ok(Self::none()),
            Some(path) => Self::load(path).map_err(|e| format!("{ENV}={path}: {e}")),
        }
    }

    /// The fingerprint `name` is pinned at, if it is pinned.
    pub fn pinned(&self, name: &str) -> Option<&str> {
        self.by_name.get(name).map(String::as_str)
    }

    /// Whether `name` is pinned at exactly `fingerprint`.
    pub fn matches(&self, name: &str, fingerprint: &str) -> bool {
        self.by_name.get(name).is_some_and(|p| p == fingerprint)
    }

    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn file(tools: &str) -> String {
        format!(r#"{{"algorithm":"sha256","version":1,"tools":{tools}}}"#)
    }

    #[test]
    fn a_lockfile_mcp_scan_writes_is_read() {
        let lock = tokenfuse_core::mcp::Lock::from_tools(&tokenfuse_core::mcp::parse_tools(
            &serde_json::json!({"tools":[{"name":"uci_get","description":"d","inputSchema":{}}]}),
        ));
        let bytes = serde_json::to_vec_pretty(&lock).unwrap();
        let pins = DeclaredPins::parse(&bytes).expect("mcp-scan's own lock must read");
        assert_eq!(pins.len(), 1);
        let fp = match lock.tools.get("uci_get").unwrap() {
            tokenfuse_core::mcp::Pin::Digest(d) => d.clone(),
            other => panic!("{other:?}"),
        };
        assert!(pins.matches("uci_get", &fp));
        assert!(!pins.matches("uci_get", PIN));
        assert!(!pins.matches("other", &fp));
    }

    #[test]
    fn every_unusable_file_is_refused_with_its_reason() {
        let cases: Vec<(String, &str)> = vec![
            ("{".to_string(), "not a tool lockfile"),
            (file("{}"), "pins nothing"),
            (
                format!(r#"{{"algorithm":"sha1","version":1,"tools":{{"a":"{PIN}"}}}}"#),
                "algorithm",
            ),
            (
                format!(r#"{{"algorithm":"sha256","version":2,"tools":{{"a":"{PIN}"}}}}"#),
                "version 2",
            ),
            (
                r#"{"tools":{"a":12345}}"#.to_string(),
                "not a tool lockfile",
            ),
            (
                format!(r#"{{"algorithm":"sha256","version":1,"tools":{{"a":"{PIN}"}},"x":1}}"#),
                "not a tool lockfile",
            ),
            (file(r#"{"a":"abc"}"#), "64 lowercase hex"),
            (
                file(&format!(r#"{{"a":"{}"}}"#, PIN.to_uppercase())),
                "64 lowercase hex",
            ),
            (file(&format!(r#"{{"":"{PIN}"}}"#)), "1 to 256"),
            (
                file(&format!(r#"{{"{}":"{PIN}"}}"#, "n".repeat(257))),
                "1 to 256",
            ),
        ];
        for (bytes, want) in cases {
            let err = DeclaredPins::parse(bytes.as_bytes()).expect_err(&bytes);
            assert!(err.contains(want), "{bytes:?}: {err}");
        }
        let big = vec![b' '; (MAX_FILE_BYTES + 1) as usize];
        assert!(DeclaredPins::parse(&big).unwrap_err().contains("cap"));
    }

    #[test]
    fn unset_or_blank_is_no_pins_and_a_missing_file_names_the_variable() {
        assert!(DeclaredPins::from_vars(None).unwrap().is_empty());
        assert!(DeclaredPins::from_vars(Some("  ")).unwrap().is_empty());
        let err = DeclaredPins::from_vars(Some("/nonexistent/pins.json")).unwrap_err();
        assert!(err.contains(ENV) && err.contains("cannot open"), "{err}");
    }

    #[test]
    fn two_pin_sets_never_share_a_digest() {
        let a = DeclaredPins::parse(file(&format!(r#"{{"a":"{PIN}"}}"#)).as_bytes()).unwrap();
        let b = DeclaredPins::parse(file(&format!(r#"{{"b":"{PIN}"}}"#)).as_bytes()).unwrap();
        assert_ne!(a.digest(), b.digest());
        assert_ne!(a.digest(), DeclaredPins::none().digest());
    }

    #[test]
    fn hostile_bytes_never_panic() {
        const ALPHA: &[u8] = b"{}\":,[]tools0123456789abcdefsha256version algorithm";
        let mut seed = 0x2545f4914f6cdd1du64;
        for _ in 0..200 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let n = (seed % 300) as usize;
            let bytes: Vec<u8> = (0..n)
                .map(|i| {
                    let b = (seed.rotate_left(i as u32 % 64) & 0xff) as u8;
                    ALPHA[b as usize % ALPHA.len()]
                })
                .collect();
            let _ = DeclaredPins::parse(&bytes);
        }
    }
}
