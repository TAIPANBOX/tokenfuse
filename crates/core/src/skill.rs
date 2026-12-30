//! The canonical digest of an agent skill folder, the lock that pins it, and the
//! comparison that names what changed (invariant 184).
//!
//! A skill is a folder an agent reads and runs: `SKILL.md`, and whatever scripts
//! and references stand beside it. A pin has to answer for all of them, so the
//! digest covers every entry of the folder and nothing outside it. The form is
//! written out in `docs/skill-digest.md` and pinned by
//! `testdata/skill-digest-vectors.json`, which another implementation can
//! reproduce without reading this file. It cannot change without a version 2:
//! every pin anybody has reviewed is a digest in this form.
//!
//! This is the one module of core that reads a folder and writes a file. What it
//! reads is what it hashes, so the reading cannot be left to a caller.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::Path;

mod lock;
mod names;
mod reach;
#[cfg(all(
    test,
    any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]
mod tests;
#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod walk;
#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
mod walk {
    //! [`super::supported`] has refused by the time this would run; it is here so
    //! that the rest of core still builds where a skill cannot be pinned.
    pub fn walk(
        _: &std::path::Path,
        _: &super::Limits,
        _: &mut dyn FnMut(()),
    ) -> Result<super::SkillDigest, super::SkillError> {
        Err(super::SkillError::UnsupportedPlatform(
            std::env::consts::OS.to_string(),
        ))
    }
}

pub use lock::{
    compare, read_lock, write_lock, LockError, LockFile, PathChange, SkillLock, SkillPin, SkillSet,
    SkillState, LOCK_ALGORITHM, LOCK_FILE, LOCK_SCHEMA, LOCK_VERSION, MAX_LOCK_BYTES,
};

pub use reach::Uncovered;

/// The bytes every digest starts with, so that a digest of a skill is never the
/// digest of something else that hashes the same bytes.
pub const DIGEST_DOMAIN: &str = "tokenfuse.skill.digest.v1";

/// The one name left out, and only directly in the skill's folder: a `.git`
/// directory, or the `.git` file of a worktree or a submodule. It is reported in
/// [`SkillDigest::excluded`], and a skill that has one is never simply pinned
/// ([`SkillState::PinnedExcept`]). Every other name is in the digest, `.DS_Store`
/// included, because a name that is left out is a place where content can change
/// without the pin seeing it.
pub const EXCLUDED_AT_ROOT: &str = ".git";

/// How much of a folder a digest reads before it gives up with
/// [`SkillError::TooLarge`]. The bounds are part of the form: past them there is
/// no digest, here or in another implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Names in one path: `a/b/c` is three.
    pub depth: usize,
    /// Names listed in the whole folder: files, links and directories, and the
    /// `.git` that is left out.
    pub entries: usize,
    /// Bytes of one relative path.
    pub path_bytes: usize,
    /// Bytes of content in the whole folder, the targets of links included.
    pub content_bytes: u64,
}

/// The bounds of version 1.
pub const LIMITS: Limits = Limits {
    depth: 64,
    entries: 65_536,
    path_bytes: 1024,
    content_bytes: 1 << 30,
};

/// A SHA-256, written as 64 lower-case hex digits.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentHash(pub [u8; 32]);

impl ContentHash {
    pub fn of(content: &[u8]) -> Self {
        ContentHash(Sha256::digest(content).into())
    }

    /// Exactly 64 lower-case hex digits, or nothing: one digest has one spelling.
    pub fn parse(text: &str) -> Option<Self> {
        let digit = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        };
        let text = text.as_bytes();
        if text.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = digit(text[2 * i])? << 4 | digit(text[2 * i + 1])?;
        }
        Some(ContentHash(out))
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::audit::hex_lower(&self.0))
    }
}

impl fmt::Debug for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Serialize for ContentHash {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ContentHash {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        ContentHash::parse(&text)
            .ok_or_else(|| serde::de::Error::custom("a hash is 64 lower-case hex digits"))
    }
}

/// What an entry of a skill folder is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EntryKind {
    /// A regular file. Its content is its bytes.
    File,
    /// A symbolic link. Its content is the text of its target, and nothing it
    /// points at is read.
    Link,
    /// A directory with nothing in it. Its content is empty. A directory with
    /// something in it is not an entry: the paths below it already say it.
    Dir,
}

/// One entry of a skill folder, as it is framed in the digest and listed in a lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillEntry {
    /// Relative to the skill's folder, names joined by `/`.
    pub path: String,
    #[serde(rename = "type")]
    pub kind: EntryKind,
    pub sha256: ContentHash,
    /// The owner's execute bit of a file. No other mode bit is in the digest.
    pub x: bool,
}

/// The bytes one entry adds to the digest:
/// `type (1) || len(path) (8, little-endian) || path || x or - (1) || sha256(content) (32)`.
///
/// Everything but the path has a fixed size and the path carries its length, so
/// no two different lists of entries are the same bytes.
pub fn frame(entry: &SkillEntry) -> Vec<u8> {
    let mut out = Vec::with_capacity(entry.path.len() + 42);
    out.push(match entry.kind {
        EntryKind::File => b'f',
        EntryKind::Link => b'l',
        EntryKind::Dir => b'd',
    });
    out.extend_from_slice(&(entry.path.len() as u64).to_le_bytes());
    out.extend_from_slice(entry.path.as_bytes());
    out.push(if entry.x { b'x' } else { b'-' });
    out.extend_from_slice(&entry.sha256.0);
    out
}

/// The digest of a list of entries: SHA-256 over [`DIGEST_DOMAIN`] and then the
/// [`frame`] of each entry, in the byte order of the whole path. The order the
/// caller has them in does not matter.
pub fn digest_of(entries: &[SkillEntry]) -> ContentHash {
    let mut sorted: Vec<&SkillEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let mut hash = Sha256::new();
    hash.update(DIGEST_DOMAIN.as_bytes());
    for entry in sorted {
        hash.update(frame(entry));
    }
    ContentHash(hash.finalize().into())
}

/// What was left out of a digest: `.git` in the skill's own folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Excluded {
    pub path: String,
    #[serde(rename = "type")]
    pub kind: EntryKind,
}

/// A skill folder, read once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDigest {
    pub digest: ContentHash,
    /// Every entry, in the order of the digest.
    pub entries: Vec<SkillEntry>,
    /// The target of each link by the link's path, as it was read. A target need
    /// not be UTF-8. What a link points at is not in the digest: see
    /// [`SkillDigest::uncovered`].
    pub link_targets: BTreeMap<String, Vec<u8>>,
    pub excluded: Vec<Excluded>,
}

impl SkillDigest {
    /// What the skill can reach and this digest does not hold: `.git` when it is
    /// there, and every link that leads into it or out of the folder, through other
    /// links too. Empty is what lets a skill be [`SkillState::Pinned`].
    pub fn uncovered(&self) -> Vec<Uncovered> {
        reach::uncovered(self)
    }
}

/// Why a folder has no digest. There is no partial answer: an entry that could
/// not be read is never left out of one.
#[derive(Debug, thiserror::Error)]
pub enum SkillError {
    #[error(
        "a skill folder cannot be pinned on {0}: the digest holds the execute bit and is read \
         through directory handles, on Linux (x86_64, aarch64) and macOS only"
    )]
    UnsupportedPlatform(String),
    #[error("cannot read {path:?} in the skill folder: {source}")]
    Unreadable { path: String, source: io::Error },
    #[error(
        "{path:?} in the skill folder is a device, a pipe or a socket, which has no content to pin"
    )]
    SpecialFile { path: String },
    #[error("the name \"{escaped}\" in the skill folder is not UTF-8")]
    NotUtf8 { escaped: String },
    #[error(
        "{first:?} and {second:?} in the skill folder differ only in case, in Unicode \
         normalisation or in an invisible character, so another machine can take one for the other"
    )]
    SameName { first: String, second: String },
    #[error("{path:?} in the skill folder changed while it was read; read it again")]
    ChangedWhileRead { path: String },
    #[error("the skill folder is over the limit of {limit} {what}, at {path:?}")]
    TooLarge {
        what: &'static str,
        limit: u64,
        path: String,
    },
}

impl SkillError {
    /// The name of the refusal in the published vectors and in a report.
    pub fn code(&self) -> &'static str {
        match self {
            SkillError::UnsupportedPlatform(_) => "unsupported_platform",
            SkillError::Unreadable { .. } => "unreadable",
            SkillError::SpecialFile { .. } => "special_file",
            SkillError::NotUtf8 { .. } | SkillError::SameName { .. } => "ambiguous_path",
            SkillError::ChangedWhileRead { .. } => "changed_while_read",
            SkillError::TooLarge { .. } => "too_large",
        }
    }

    /// The path the refusal is about, `.` for the folder itself.
    pub fn path(&self) -> &str {
        match self {
            SkillError::UnsupportedPlatform(_) => ".",
            SkillError::NotUtf8 { escaped } => escaped,
            SkillError::SameName { second, .. } => second,
            SkillError::Unreadable { path, .. }
            | SkillError::SpecialFile { path }
            | SkillError::ChangedWhileRead { path }
            | SkillError::TooLarge { path, .. } => path,
        }
    }
}

/// Whether a folder can be pinned on this platform at all. A system with no
/// execute bit would write a digest that no other machine reproduces, and one
/// whose open flags this build does not know could follow a link.
fn supported(os: &str, arch: &str) -> Result<(), SkillError> {
    match (os, arch) {
        ("macos", _) | ("linux", "x86_64" | "aarch64") => Ok(()),
        _ => Err(SkillError::UnsupportedPlatform(format!("{os} ({arch})"))),
    }
}

/// Read the skill folder at `root` and take its digest.
///
/// `root` is the caller's word and is followed if it is a link: the folder that
/// is pinned is the one that was opened. Below it nothing is followed.
pub fn digest_folder(root: &Path) -> Result<SkillDigest, SkillError> {
    supported(std::env::consts::OS, std::env::consts::ARCH)?;
    walk::walk(root, &LIMITS, &mut |_| {})
}
