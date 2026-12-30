//! The skill lock, `.skills.lock.json`: what a reviewer pinned, and the comparison
//! of it with what is there now.

use super::{
    digest_of, names, ContentHash, EntryKind, Excluded, SkillDigest, SkillEntry, SkillError,
    Uncovered, EXCLUDED_AT_ROOT, LIMITS,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The name a lock has unless its owner says otherwise.
pub const LOCK_FILE: &str = ".skills.lock.json";
pub const LOCK_SCHEMA: &str = "tokenfuse.skill-lock/v1";
/// The hash the digests are made with.
pub const LOCK_ALGORITHM: &str = "sha256";
/// The version of the canonical form ([`super::DIGEST_DOMAIN`]). Another version
/// is another form, whose digests this build cannot reproduce.
pub const LOCK_VERSION: u32 = 1;
/// The largest lock that is read.
pub const MAX_LOCK_BYTES: u64 = 64 << 20;

/// One pinned skill: its digest, and the entries the digest was taken over, so
/// that a change can always be named by its paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillPin {
    digest: ContentHash,
    /// What was there and left out when the pin was taken. It is no part of the
    /// digest, so it is written down: a `.git` that was not there at the review is
    /// a change, and without this line nobody would see it.
    excluded: Vec<Excluded>,
    files: Vec<SkillEntry>,
}

impl SkillPin {
    pub fn digest(&self) -> ContentHash {
        self.digest
    }

    pub fn excluded(&self) -> &[Excluded] {
        &self.excluded
    }

    pub fn files(&self) -> &[SkillEntry] {
        &self.files
    }
}

/// A lock this build can compare against. There is no way to hold one whose
/// digests do not follow from its entries: it comes from folders that were read,
/// or from a file that was checked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillLock {
    skills: BTreeMap<String, SkillPin>,
}

/// What a lock file turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockFile {
    Readable(SkillLock),
    /// Written in another schema, algorithm or version. Carries what it says of
    /// itself. This is not a change of any skill and must never be reported as
    /// one: the question cannot be answered from this file, and the answer is to
    /// review and pin again.
    NotComparable(String),
}

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error("cannot use the skill lock: {0}")]
    Io(#[from] io::Error),
    #[error("the skill lock is over {} bytes", MAX_LOCK_BYTES)]
    TooLarge,
    #[error("the skill lock is not readable JSON of its schema: {0}")]
    Malformed(#[from] serde_json::Error),
    #[error("the skill lock contradicts itself at {skill:?}: {reason}")]
    Inconsistent { skill: String, reason: String },
    #[error("{0:?} cannot name a skill: an id is the name of one folder")]
    BadId(String),
}

/// The part of a lock that says what it is. Read first and on its own, because a
/// lock of a later version may hold fields this build has never heard of.
#[derive(Deserialize)]
struct Header {
    schema: Option<Value>,
    algorithm: Option<Value>,
    version: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    #[serde(rename = "schema")]
    _schema: Value,
    #[serde(rename = "algorithm")]
    _algorithm: Value,
    #[serde(rename = "version")]
    _version: Value,
    #[serde(deserialize_with = "each_id_once")]
    skills: BTreeMap<String, SkillPin>,
}

/// `serde` keeps the last of two equal keys in a map. In a lock that would let the
/// pin a reviewer reads and the pin that counts be two different ones.
fn each_id_once<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, SkillPin>, D::Error> {
    struct Once;
    impl<'de> serde::de::Visitor<'de> for Once {
        type Value = BTreeMap<String, SkillPin>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("skills by id")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((id, pin)) = map.next_entry::<String, SkillPin>()? {
                if out.contains_key(&id) {
                    return Err(serde::de::Error::custom(format!(
                        "the skill {id:?} is there twice"
                    )));
                }
                out.insert(id, pin);
            }
            Ok(out)
        }
    }
    d.deserialize_map(Once)
}

/// How a type is written in the lock.
fn word(kind: EntryKind) -> &'static str {
    match kind {
        EntryKind::File => "file",
        EntryKind::Link => "link",
        EntryKind::Dir => "dir",
    }
}

/// An id is the name of the skill's folder, so it is one name and not a path.
fn is_id(id: &str) -> bool {
    !matches!(id, "" | "." | "..") && !id.contains(['/', '\0'])
}

fn check(pin: &SkillPin) -> Result<(), String> {
    let left_out = |e: &Excluded| e.path == EXCLUDED_AT_ROOT && e.kind != EntryKind::Link;
    if pin.excluded.len() > 1 || !pin.excluded.iter().all(left_out) {
        return Err("only .git, once, a directory or a file, is ever left out".to_string());
    }
    if pin.files.len() > LIMITS.entries {
        return Err(format!("it lists more than {} entries", LIMITS.entries));
    }
    let mut paths: BTreeSet<&str> = BTreeSet::new();
    let mut last: Option<&str> = None;
    for entry in &pin.files {
        let path = entry.path.as_str();
        // No folder has such a path, and what follows costs the square of its names.
        if path.len() > LIMITS.path_bytes || path.split('/').count() > LIMITS.depth {
            let start: String = path.chars().take(80).collect();
            return Err(format!(
                "the path that starts {start:?} is longer or deeper than a folder has"
            ));
        }
        if !path.split('/').all(is_id) {
            return Err(format!("{path:?} is not a path inside the skill's folder"));
        }
        if last.is_some_and(|l| l.as_bytes() >= path.as_bytes()) {
            return Err(format!("{path:?} is out of order or there twice"));
        }
        if entry.kind != EntryKind::File && entry.x {
            return Err(format!("{path:?} is not a file and is marked executable"));
        }
        let git = path.split('/').next() == Some(EXCLUDED_AT_ROOT);
        let link = path == EXCLUDED_AT_ROOT && entry.kind == EntryKind::Link;
        if git && (!link || !pin.excluded.is_empty()) {
            return Err(format!("{path:?} is left out of every digest"));
        }
        if entry.kind == EntryKind::Dir && entry.sha256 != ContentHash::of(b"") {
            return Err(format!("{path:?} is an empty directory with content"));
        }
        let above = path.match_indices('/').map(|(i, _)| &path[..i]);
        if let Some(above) = above.into_iter().find(|a| paths.contains(a)) {
            return Err(format!("{path:?} is below {above:?}, which holds nothing"));
        }
        paths.insert(path);
        last = Some(path);
    }
    let digest = digest_of(&pin.files);
    if digest != pin.digest {
        return Err(format!(
            "its digest is {}, and its files make {digest}",
            pin.digest
        ));
    }
    Ok(())
}

impl SkillLock {
    /// The lock of the skills as they are. A skill whose id is there twice gets no
    /// pin.
    pub fn pin(current: &SkillSet) -> Self {
        SkillLock {
            skills: current
                .skills
                .iter()
                .map(|(id, skill)| {
                    let pin = SkillPin {
                        digest: skill.digest,
                        excluded: skill.excluded.clone(),
                        files: skill.entries.clone(),
                    };
                    (id.clone(), pin)
                })
                .collect(),
        }
    }

    pub fn skills(&self) -> &BTreeMap<String, SkillPin> {
        &self.skills
    }

    /// The text of the lock. Skills by id, files by path and one file a line, so
    /// that a change of a pin reads as the lines of the files that changed; and
    /// the same skills are always the same bytes.
    pub fn to_json(&self) -> String {
        let text = |s: &str| Value::from(s).to_string();
        let mut out = format!(
            "{{\n  \"schema\": {},\n  \"algorithm\": {},\n  \"version\": {LOCK_VERSION},\n  \"skills\": {{",
            text(LOCK_SCHEMA),
            text(LOCK_ALGORITHM),
        );
        // Writing to a String does not fail.
        for (i, (id, pin)) in self.skills.iter().enumerate() {
            let comma = if i == 0 { "" } else { "," };
            let _ = write!(
                out,
                "{comma}\n    {}: {{\n      \"digest\": \"{}\",\n      \"excluded\": [",
                text(id),
                pin.digest
            );
            for left in &pin.excluded {
                let _ = write!(
                    out,
                    "{{\"path\": {}, \"type\": \"{}\"}}",
                    text(&left.path),
                    word(left.kind)
                );
            }
            out.push_str("],\n      \"files\": [");
            for (i, file) in pin.files.iter().enumerate() {
                let comma = if i == 0 { "" } else { "," };
                let _ = write!(
                    out,
                    "{comma}\n        {{\"path\": {}, \"type\": \"{}\", \"sha256\": \"{}\", \"x\": {}}}",
                    text(&file.path),
                    word(file.kind),
                    file.sha256,
                    file.x
                );
            }
            out.push_str(if pin.files.is_empty() {
                "]\n    }"
            } else {
                "\n      ]\n    }"
            });
        }
        out.push_str(if self.skills.is_empty() {
            "}\n}\n"
        } else {
            "\n  }\n}\n"
        });
        out
    }
}

impl LockFile {
    pub fn parse(text: &[u8]) -> Result<Self, LockError> {
        let head: Header = serde_json::from_slice(text)?;
        let says = |v: &Option<Value>| match v {
            None => "unnamed".to_string(),
            Some(v) => v.to_string().chars().take(80).collect(),
        };
        if head.schema != Some(json!(LOCK_SCHEMA))
            || head.algorithm != Some(json!(LOCK_ALGORITHM))
            || head.version != Some(json!(LOCK_VERSION))
        {
            return Ok(LockFile::NotComparable(format!(
                "schema {}, algorithm {}, version {}",
                says(&head.schema),
                says(&head.algorithm),
                says(&head.version)
            )));
        }
        let body: Body = serde_json::from_slice(text)?;
        for (id, pin) in &body.skills {
            if !is_id(id) {
                return Err(LockError::BadId(id.clone()));
            }
            check(pin).map_err(|reason| LockError::Inconsistent {
                skill: id.clone(),
                reason,
            })?;
        }
        let lock = SkillLock {
            skills: body.skills,
        };
        // `serde` also takes a list where a record is meant. The file has to say
        // what this lock says and nothing in another shape.
        let given: Value = serde_json::from_slice(text)?;
        let meant: Value = serde_json::from_str(&lock.to_json())?;
        if given != meant {
            return Err(LockError::Inconsistent {
                skill: String::new(),
                reason: "a record is written in another shape".to_string(),
            });
        }
        Ok(LockFile::Readable(lock))
    }
}

/// Read a lock. A file that is missing, cut short or changed by hand into
/// something that does not add up is an error, never an empty lock.
pub fn read_lock(path: &Path) -> Result<LockFile, LockError> {
    let mut text = Vec::new();
    File::open(path)?
        .take(MAX_LOCK_BYTES + 1)
        .read_to_end(&mut text)?;
    if text.len() as u64 > MAX_LOCK_BYTES {
        return Err(LockError::TooLarge);
    }
    LockFile::parse(&text)
}

/// Write a lock whole or not at all: into a new file beside it, to the disk, and
/// then over the old one by name. A reader sees the old lock or the new one. An
/// error before the rename leaves the old one as it was; after it only the sync of
/// the directory is left, and an error there means that the new lock is in place and
/// may not survive a loss of power.
pub fn write_lock(path: &Path, lock: &SkillLock) -> Result<(), LockError> {
    let folder = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let (mut file, temporary) = new_file_beside(path, folder)?;
    let written = file
        .write_all(lock.to_json().as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&temporary, path));
    if let Err(error) = written {
        let _ = fs::remove_file(&temporary);
        return Err(error.into());
    }
    // The new name is in the directory, and that has to reach the disk too.
    #[cfg(unix)]
    File::open(folder)?.sync_all()?;
    Ok(())
}

fn new_file_beside(path: &Path, folder: &Path) -> io::Result<(File, PathBuf)> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "it names no file"))?
        .to_string_lossy();
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let temporary = folder.join(format!("{name}.{}.{n}.tmp", std::process::id()));
        // Only ever a new file: a name somebody put there first is not written to.
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => return Ok((file, temporary)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
}

/// The skills that are there now, by id.
///
/// Two folders with one id are both without a pin: which of them an agent loads
/// is decided by the order it looks in, not by the id a pin is kept under. Ids
/// that differ only in case or normalisation are one id for the same reason.
#[derive(Debug, Clone, Default)]
pub struct SkillSet {
    skills: BTreeMap<String, SkillDigest>,
    unreadable: BTreeMap<String, (&'static str, String)>,
    duplicates: BTreeSet<String>,
    first_by_key: BTreeMap<String, String>,
}

impl SkillSet {
    pub fn add(&mut self, id: &str, skill: SkillDigest) -> Result<(), LockError> {
        if self.is_first(id)? {
            self.skills.insert(id.to_string(), skill);
        }
        Ok(())
    }

    /// A skill that is there and has no digest. It has to be said, or it would read
    /// as one that is gone.
    pub fn add_unreadable(&mut self, id: &str, why: &SkillError) -> Result<(), LockError> {
        if self.is_first(id)? {
            let why = (why.code(), why.path().to_string());
            self.unreadable.insert(id.to_string(), why);
        }
        Ok(())
    }

    /// Whether this is the only folder with the id so far. If not, none keeps it.
    fn is_first(&mut self, id: &str) -> Result<bool, LockError> {
        if !is_id(id) {
            return Err(LockError::BadId(id.to_string()));
        }
        let key = names::key(id).into_owned();
        if let Some(first) = self.first_by_key.get(&key) {
            self.skills.remove(first);
            self.unreadable.remove(first);
            self.duplicates.insert(first.clone());
            self.duplicates.insert(id.to_string());
            return Ok(false);
        }
        self.first_by_key.insert(key, id.to_string());
        Ok(true)
    }

    /// The skills that have an id of their own.
    pub fn skills(&self) -> &BTreeMap<String, SkillDigest> {
        &self.skills
    }

    /// The ids that more than one folder has.
    pub fn duplicates(&self) -> &BTreeSet<String> {
        &self.duplicates
    }
}

/// One path that is not what was pinned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathChange {
    Added(String),
    Removed(String),
    /// The path is there in both, with another content, type or execute bit.
    Changed(String),
}

impl PathChange {
    pub fn path(&self) -> &str {
        match self {
            PathChange::Added(p) | PathChange::Removed(p) | PathChange::Changed(p) => p,
        }
    }
}

/// One skill against the lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillState {
    /// These are the bytes somebody reviewed, and the skill reaches no others by a
    /// link or in a folder that was left out.
    Pinned,
    /// The digest is the pinned one, and there is content it does not hold: the
    /// `.git` that is left out, or links that lead there or out of the folder. Never
    /// empty. This is NOT a pinned skill: whoever requires a pin has to refuse it.
    PinnedExcept(Vec<Uncovered>),
    /// Every path that differs, in path order. Never empty.
    Changed(Vec<PathChange>),
    /// The lock has no pin for it.
    Unpinned,
    /// The lock has a pin and the skill is not there.
    Removed,
    /// It is there and has no digest: the code and the path of the [`SkillError`].
    Unreadable { code: &'static str, path: String },
    /// More than one folder has this id, so none of them is pinned.
    Duplicate,
    /// The lock was written in another form, and says nothing either way.
    LockNotComparable(String),
}

/// Every skill that is there or pinned, by id, against the lock.
pub fn compare(lock: &LockFile, current: &SkillSet) -> BTreeMap<String, SkillState> {
    let mut out = BTreeMap::new();
    let none = BTreeMap::new();
    let pins = match lock {
        LockFile::Readable(lock) => &lock.skills,
        LockFile::NotComparable(says) => {
            for id in current.skills.keys() {
                out.insert(id.clone(), SkillState::LockNotComparable(says.clone()));
            }
            &none
        }
    };
    for id in pins.keys() {
        out.insert(id.clone(), SkillState::Removed);
    }
    for (id, skill) in &current.skills {
        match pins.get(id) {
            Some(pin) => {
                out.insert(id.clone(), against(pin, skill));
            }
            None => {
                out.entry(id.clone()).or_insert(SkillState::Unpinned);
            }
        }
    }
    for (id, (code, path)) in &current.unreadable {
        let path = path.clone();
        out.insert(id.clone(), SkillState::Unreadable { code, path });
    }
    for id in &current.duplicates {
        out.insert(id.clone(), SkillState::Duplicate);
    }
    out
}

fn against(pin: &SkillPin, skill: &SkillDigest) -> SkillState {
    let mut paths = changes(&pin.files, &skill.entries);
    // A `.git` that is gone took nothing with it that the pin answered for. One that
    // is there and was not, or is of another type, nobody has seen.
    for now in skill.excluded.iter().filter(|e| !pin.excluded.contains(e)) {
        let path = now.path.clone();
        // Something else had the name at the review: `.git` of another type, or a
        // link, which is an entry.
        let was = !pin.excluded.is_empty() || paths.iter().any(|p| p.path() == path);
        paths.retain(|p| p.path() != path);
        paths.push(if was {
            PathChange::Changed(path)
        } else {
            PathChange::Added(path)
        });
    }
    if pin.digest != skill.digest || !paths.is_empty() {
        paths.sort_by(|a, b| a.path().as_bytes().cmp(b.path().as_bytes()));
        return SkillState::Changed(paths);
    }
    match skill.uncovered() {
        none if none.is_empty() => SkillState::Pinned,
        some => SkillState::PinnedExcept(some),
    }
}

fn by_path(entries: &[SkillEntry]) -> BTreeMap<&str, &SkillEntry> {
    entries.iter().map(|e| (e.path.as_str(), e)).collect()
}

fn changes(pinned: &[SkillEntry], now: &[SkillEntry]) -> Vec<PathChange> {
    let (pinned, now) = (by_path(pinned), by_path(now));
    let every: BTreeSet<&str> = pinned.keys().chain(now.keys()).copied().collect();
    every
        .into_iter()
        .filter_map(|path| match (pinned.get(path), now.get(path)) {
            (None, _) => Some(PathChange::Added(path.to_string())),
            (_, None) => Some(PathChange::Removed(path.to_string())),
            (was, is) if was != is => Some(PathChange::Changed(path.to_string())),
            _ => None,
        })
        .collect()
}
