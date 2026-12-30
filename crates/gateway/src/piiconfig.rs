//! The operator's file about personal data, read once at start.
//!
//! `TOKENFUSE_PII_CONFIG` (the gateway) and `TOKENFUSE_MCP_PII_CONFIG` (the MCP
//! broker) each name one JSON file: which packs are on, how far each may go, the
//! operator's own rules and the values they allow. With no file a door scans as
//! it did before packs existed. What a file may hold, and every reason to refuse
//! one, is `tokenfuse_core::dlp::config`.

use std::io::Read;
use std::sync::Arc;
use tokenfuse_core::dlp::config::MAX_BYTES;
use tokenfuse_core::dlp::engine::Scanner;
use tokenfuse_core::dlp::People;
use tokenfuse_core::DlpMode;

/// The process that reads the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    Gateway,
    Broker,
}

impl Door {
    fn variable(self) -> &'static str {
        match self {
            Door::Gateway => "TOKENFUSE_PII_CONFIG",
            Door::Broker => "TOKENFUSE_MCP_PII_CONFIG",
        }
    }

    fn mode_variable(self) -> &'static str {
        match self {
            Door::Gateway => "TOKENFUSE_DLP_PII",
            Door::Broker => "TOKENFUSE_MCP_DLP_PII",
        }
    }
}

/// The scanner the file at `path` asks for. `None` with no path; a file that
/// cannot be used is a reason not to start, whatever `mode` is, so that a fault
/// is not found on the day the scan is turned on.
pub fn scanner_from(
    door: Door,
    path: Option<&str>,
    mode: DlpMode,
) -> Result<Option<Arc<Scanner>>, String> {
    let Some(path) = path.map(str::trim).filter(|p| !p.is_empty()) else {
        return Ok(None);
    };
    let variable = door.variable();
    let refuse = |why: String| format!("tokenfuse: refusing to start: {variable} {path}: {why}");
    let file = std::fs::File::open(path).map_err(|e| refuse(e.to_string()))?;
    // One byte past the limit is enough for `from_config` to refuse it.
    let mut text = String::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|e| refuse(e.to_string()))?;
    let scanner = Scanner::from_config(&text).map_err(refuse)?;
    if mode == DlpMode::Off {
        tracing::warn!(
            "{variable} is set and {} is off: nothing is scanned for personal data",
            door.mode_variable()
        );
    }
    Ok(Some(Arc::new(scanner)))
}

/// [`scanner_from`] against the process environment; ends the process on a
/// refusal.
pub fn from_env(door: Door, mode: DlpMode) -> Option<Arc<Scanner>> {
    // A path that is no text is a file that is not there, and not a variable that is not set.
    let path = std::env::var_os(door.variable()).map(|p| p.to_string_lossy().into_owned());
    crate::defaults::exit_on_refusal(scanner_from(door, path.as_deref(), mode))
}

/// Who looks for personal data at a door in this `mode`: the scanner of its file, and
/// without a file what looked before there were files.
pub fn people(mode: DlpMode, file: &Option<Arc<Scanner>>) -> People<'_> {
    match (mode, file) {
        (DlpMode::Off, _) => People::Nobody,
        (_, Some(scanner)) => People::Scanner(scanner),
        (_, None) => People::BuiltIn,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file of its own for each test, gone when the test ends.
    struct Temp(std::path::PathBuf);

    impl Temp {
        fn path(&self) -> &str {
            self.0.to_str().unwrap()
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            std::fs::remove_file(&self.0).ok();
        }
    }

    fn file(name: &str, text: &str) -> Temp {
        let name = format!("tokenfuse-pii-{name}-{}.json", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, text).unwrap();
        Temp(path)
    }

    fn read(name: &str, text: &str) -> Result<Option<Arc<Scanner>>, String> {
        let file = file(name, text);
        scanner_from(Door::Gateway, Some(file.path()), DlpMode::Block)
    }

    #[test]
    fn with_no_file_there_is_no_scanner_of_packs() {
        for path in [None, Some(""), Some("  ")] {
            let got = scanner_from(Door::Gateway, path, DlpMode::Block);
            assert!(matches!(got, Ok(None)), "{path:?}");
        }
    }

    #[test]
    fn a_file_gives_the_scanner_it_asks_for() {
        let scanner = read("off", r#"{"version":1,"packs":{"base":"off"}}"#)
            .unwrap()
            .expect("a scanner");
        assert!(scanner.scan("write to anna@example.com").is_empty());
        let scanner = read("base", r#"{"version":1}"#)
            .unwrap()
            .expect("a scanner");
        assert_eq!(scanner.scan("write to anna@example.com").len(), 1);
    }

    #[test]
    fn a_file_that_cannot_be_used_is_refused_by_the_name_of_its_variable() {
        for (door, variable) in [
            (Door::Gateway, "TOKENFUSE_PII_CONFIG"),
            (Door::Broker, "TOKENFUSE_MCP_PII_CONFIG"),
        ] {
            // Off as well: a fault is not left for the day the scan is turned on.
            for mode in [DlpMode::Off, DlpMode::Block] {
                let bad = file(variable, r#"{"version":1,"packs":{"atlantis":"block"}}"#);
                for path in [bad.path(), "/nowhere/pii.json"] {
                    let why = scanner_from(door, Some(path), mode)
                        .map(|_| ())
                        .unwrap_err();
                    let start = format!("tokenfuse: refusing to start: {variable} {path}: ");
                    assert!(why.starts_with(&start), "{why}");
                }
            }
        }
    }

    #[test]
    fn a_file_over_its_limit_is_refused_and_not_cut() {
        // Whole JSON up to the limit, so a reader that cut it would take it.
        let mut text = String::from(r#"{"version":1}"#);
        text.push_str(&" ".repeat(MAX_BYTES + 1));
        let why = read("long", &text).map(|_| ()).unwrap_err();
        assert!(why.contains("larger than"), "{why}");
    }
}
