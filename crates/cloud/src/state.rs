//! The control plane's state file: how it is opened and how it is written
//! (CLAUDE.md invariant 172).
//!
//! The file holds budgets, kills, paired devices and the audit chain. A plane
//! that forgot them and kept answering is worse than one that is down, so a
//! file that is there and cannot be used stops the start. `@decided
//! 2026-12-25`: an unusable file is set aside, never overwritten, and an empty
//! start happens only when the operator asks for one.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::store::Store;

/// Set to `1` or `true` to start with no state when the state file was set
/// aside as corrupt. It never discards a file that loads.
pub const START_EMPTY_ENV: &str = "TOKENFUSE_CLOUD_START_EMPTY";

/// How a start that went ahead got its state.
#[derive(Debug)]
pub enum Start {
    /// The file was read.
    Loaded,
    /// There is no file and none was ever set aside.
    FirstStart,
    /// The operator asked for an empty start over a file that was set aside.
    Empty { kept: Vec<PathBuf> },
}

/// Why the control plane does not start.
#[derive(Debug)]
pub enum Refusal {
    /// The file or its directory cannot be read (permissions, I/O). Nothing is
    /// renamed: that says nothing about what the file holds.
    Unreadable { path: PathBuf, error: io::Error },
    /// The file does not parse and was set aside under `kept`.
    Corrupt {
        path: PathBuf,
        kept: PathBuf,
        error: io::Error,
    },
    /// The file does not parse and could not be set aside, so it is still there.
    CannotSetAside {
        path: PathBuf,
        parse: io::Error,
        error: io::Error,
    },
    /// An earlier start set a file aside and nothing has replaced it.
    SetAside { path: PathBuf, kept: Vec<PathBuf> },
    /// The empty state an operator asked for could not be written.
    Unwritable { path: PathBuf, error: io::Error },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Unreadable { path, error } => write!(
                f,
                "refusing to start: the state file {} or its directory cannot be read ({error}). \
                 Nothing has been touched. Fix the permissions or the disk and start again",
                path.display()
            ),
            Refusal::Corrupt { path, kept, error } => write!(
                f,
                "refusing to start: the state file {} does not parse ({error}). It is kept as {}. \
                 {}",
                path.display(),
                kept.display(),
                way_out(path)
            ),
            Refusal::CannotSetAside { path, parse, error } => write!(
                f,
                "refusing to start: the state file {} does not parse ({parse}) and could not be \
                 renamed ({error}). It has not been touched. Move it out of the way by hand \
                 (keep it) or put a good state file there; {START_EMPTY_ENV} does not override \
                 this",
                path.display()
            ),
            Refusal::SetAside { path, kept } => write!(
                f,
                "refusing to start: there is no state file {} and an earlier start kept an \
                 unusable one as {}. {}",
                path.display(),
                list(kept),
                way_out(path)
            ),
            Refusal::Unwritable { path, error } => write!(
                f,
                "refusing to start: saving the empty state file {} failed ({error})",
                path.display()
            ),
        }
    }
}

fn list(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn way_out(path: &Path) -> String {
    format!(
        "Either put a good state file at {} (from a backup, or a repaired copy of the kept one), \
         or set {START_EMPTY_ENV}=1 to start with no budgets, kills, paired devices or audit \
         history, and unset it afterwards",
        path.display()
    )
}

/// Give `store` the state at `path`, or say why the plane must not start.
pub fn open(
    store: &Store,
    path: &Path,
    start_empty: bool,
    now_secs: u64,
) -> Result<Start, Refusal> {
    let unreadable = |error| Refusal::Unreadable {
        path: path.to_path_buf(),
        error,
    };
    match std::fs::read(path) {
        Ok(data) => {
            let Err(parse) = store.install(&data) else {
                return Ok(Start::Loaded);
            };
            let kept = match set_aside(path, now_secs) {
                Ok(kept) => kept,
                Err(error) => {
                    return Err(Refusal::CannotSetAside {
                        path: path.to_path_buf(),
                        parse,
                        error,
                    })
                }
            };
            if !start_empty {
                return Err(Refusal::Corrupt {
                    path: path.to_path_buf(),
                    kept,
                    error: parse,
                });
            }
            write_empty(store, path)?;
            Ok(Start::Empty { kept: vec![kept] })
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let kept = kept_files(path).map_err(unreadable)?;
            if kept.is_empty() {
                return Ok(Start::FirstStart);
            }
            if !start_empty {
                return Err(Refusal::SetAside {
                    path: path.to_path_buf(),
                    kept,
                });
            }
            write_empty(store, path)?;
            Ok(Start::Empty { kept })
        }
        Err(e) => Err(unreadable(e)),
    }
}

/// Write the empty state at once, so the next start does not depend on the
/// flag that allowed this one.
fn write_empty(store: &Store, path: &Path) -> Result<(), Refusal> {
    store.save(path).map_err(|error| Refusal::Unwritable {
        path: path.to_path_buf(),
        error,
    })
}

fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// `<file name>.corrupt-`, what every set-aside copy of `path` begins with.
fn kept_prefix(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    format!("{name}.corrupt-")
}

/// The copies of `path` set aside earlier. A directory that does not exist
/// holds none.
fn kept_files(path: &Path) -> io::Result<Vec<PathBuf>> {
    let prefix = kept_prefix(path);
    let entries = match std::fs::read_dir(directory_of(path)) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut kept = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            kept.push(entry.path());
        }
    }
    kept.sort();
    Ok(kept)
}

/// Rename `path` to a name no earlier copy holds.
fn set_aside(path: &Path, now_secs: u64) -> io::Result<PathBuf> {
    let dir = directory_of(path);
    let base = format!("{}{now_secs}", kept_prefix(path));
    let mut target = dir.join(&base);
    let mut n = 0u32;
    loop {
        match std::fs::symlink_metadata(&target) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
            Ok(_) => {
                n += 1;
                target = dir.join(format!("{base}-{n}"));
            }
        }
    }
    std::fs::rename(path, &target)?;
    if let Err(e) = RealDisk.sync_dir(dir) {
        tracing::warn!("could not sync {} after the rename: {e}", dir.display());
    }
    Ok(target)
}

/// The file operations a durable write is made of, so their order and their
/// failures can be tested.
pub(crate) trait Disk {
    type File;
    fn write(&mut self, path: &Path, data: &[u8]) -> io::Result<Self::File>;
    fn sync(&mut self, file: &Self::File) -> io::Result<()>;
    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()>;
    fn sync_dir(&mut self, dir: &Path) -> io::Result<()>;
}

pub(crate) struct RealDisk;

impl Disk for RealDisk {
    type File = std::fs::File;

    /// Owner-only permissions on unix: the snapshot holds budget and kill state.
    fn write(&mut self, path: &Path, data: &[u8]) -> io::Result<std::fs::File> {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.write_all(data)?;
        Ok(file)
    }

    fn sync(&mut self, file: &std::fs::File) -> io::Result<()> {
        file.sync_all()
    }

    fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        // Only unix lets a directory be opened and synced.
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        #[cfg(not(unix))]
        let _ = dir;
        Ok(())
    }
}

/// Replace `path` with `data` so that a crash or a power cut leaves either the
/// old file or the new one whole: temporary file, sync it, rename, sync the
/// directory. The error says whether the new file is in place.
pub(crate) fn persist<D: Disk>(disk: &mut D, path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let replaced = disk.write(&tmp, data).and_then(|file| {
        disk.sync(&file)?;
        drop(file);
        disk.rename(&tmp, path)
    });
    replaced.map_err(|e| explained(&e, "not written, the change is only in memory"))?;
    match disk.sync_dir(directory_of(path)) {
        Ok(()) => Ok(()),
        // Some filesystems (SMB mounts among them) cannot sync a directory at
        // all: the file is in place, and writing it again would change nothing.
        Err(e) if cannot_sync_a_directory(&e) => {
            static SAID: AtomicBool = AtomicBool::new(false);
            if !SAID.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "this filesystem cannot sync a directory ({e}): a power cut right after a \
                     save could bring the previous state file back"
                );
            }
            Ok(())
        }
        Err(e) => Err(explained(
            &e,
            "written, but its directory could not be synced, so a power cut could bring the \
             previous file back",
        )),
    }
}

fn cannot_sync_a_directory(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
    )
}

fn explained(e: &io::Error, what: &str) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// One autosave pass: nothing when nothing changed. A write that failed, or
/// panicked, leaves the store dirty, so the next pass tries again.
pub fn autosave_once(store: &Store, path: &Path) -> Option<io::Result<()>> {
    autosave_with(store, || store.save(path))
}

fn autosave_with(
    store: &Store,
    save: impl FnOnce() -> io::Result<()>,
) -> Option<io::Result<()>> {
    struct Pending<'a>(&'a Store, bool);
    impl Drop for Pending<'_> {
        fn drop(&mut self) {
            if !self.1 {
                self.0.mark_dirty();
            }
        }
    }
    if !store.take_dirty() {
        return None;
    }
    let mut pending = Pending(store, false);
    let saved = save();
    pending.1 = saved.is_ok();
    Some(saved)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records what was asked of the disk, and fails at one named step.
    #[derive(Default)]
    struct Recorded {
        steps: Vec<String>,
        fail: Option<&'static str>,
        kind: Option<io::ErrorKind>,
    }

    impl Recorded {
        fn step(&mut self, name: &str, detail: String) -> io::Result<()> {
            self.steps.push(format!("{name} {detail}"));
            if self.fail == Some(name) {
                let kind = self.kind.unwrap_or(io::ErrorKind::Other);
                return Err(io::Error::new(kind, name.to_string()));
            }
            Ok(())
        }
    }

    impl Disk for Recorded {
        type File = PathBuf;
        fn write(&mut self, path: &Path, _: &[u8]) -> io::Result<PathBuf> {
            self.step("write", path.display().to_string())?;
            Ok(path.to_path_buf())
        }
        fn sync(&mut self, file: &PathBuf) -> io::Result<()> {
            self.step("sync", file.display().to_string())
        }
        fn rename(&mut self, from: &Path, to: &Path) -> io::Result<()> {
            self.step("rename", format!("{} {}", from.display(), to.display()))
        }
        fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
            self.step("sync_dir", dir.display().to_string())
        }
    }

    #[test]
    fn a_save_syncs_the_file_before_the_rename_and_the_directory_after_it() {
        let mut disk = Recorded::default();
        persist(&mut disk, Path::new("/d/state.json"), b"{}").unwrap();
        assert_eq!(
            disk.steps,
            [
                "write /d/state.tmp",
                "sync /d/state.tmp",
                "rename /d/state.tmp /d/state.json",
                "sync_dir /d",
            ]
        );
    }

    #[test]
    fn a_failed_step_is_an_error_and_nothing_after_it_happens() {
        for (fail, steps) in [("write", 1), ("sync", 2), ("rename", 3), ("sync_dir", 4)] {
            let mut disk = Recorded {
                fail: Some(fail),
                ..Default::default()
            };
            let got = persist(&mut disk, Path::new("/d/state.json"), b"{}");
            let got = got.expect_err(fail).to_string();
            assert!(got.ends_with(fail), "{fail}: {got}");
            assert_eq!(disk.steps.len(), steps, "{fail}: {:?}", disk.steps);
        }
    }

    #[test]
    fn an_error_says_whether_the_new_file_is_in_place() {
        for (fail, said) in [
            ("write", "not written"),
            ("sync", "not written"),
            ("rename", "not written"),
            ("sync_dir", "written, but its directory could not be synced"),
        ] {
            let mut disk = Recorded {
                fail: Some(fail),
                ..Default::default()
            };
            let got = persist(&mut disk, Path::new("/d/state.json"), b"{}");
            let got = got.expect_err(fail).to_string();
            assert!(got.starts_with(said), "{fail}: {got}");
        }
    }

    #[test]
    fn a_filesystem_that_cannot_sync_a_directory_is_not_a_failed_save() {
        for kind in [io::ErrorKind::InvalidInput, io::ErrorKind::Unsupported] {
            let mut disk = Recorded {
                fail: Some("sync_dir"),
                kind: Some(kind),
                ..Default::default()
            };
            let got = persist(&mut disk, Path::new("/d/state.json"), b"{}");
            assert!(got.is_ok(), "{kind:?}: {got:?}");

            // The same kind from the rename is a save that did not happen.
            let mut disk = Recorded {
                fail: Some("rename"),
                kind: Some(kind),
                ..Default::default()
            };
            assert!(persist(&mut disk, Path::new("/d/state.json"), b"{}").is_err());
        }
    }

    #[test]
    fn a_save_that_panicked_leaves_the_store_to_be_saved() {
        let store = Store::new();
        store.set_budget("acme", "r1", 1);

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            autosave_with(&store, || panic!("the save panicked"))
        }));

        assert!(panicked.is_err());
        assert!(store.take_dirty(), "the change is still waiting for a save");
    }

    #[test]
    fn a_bare_file_name_syncs_the_working_directory() {
        let mut disk = Recorded::default();
        persist(&mut disk, Path::new("state.json"), b"{}").unwrap();
        assert_eq!(disk.steps.last().map(String::as_str), Some("sync_dir ."));
    }

    #[test]
    fn a_save_that_failed_is_tried_again() {
        let dir = std::env::temp_dir().join(format!("tf-autosave-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("state.json");
        let store = Store::new();
        store.set_budget("acme", "r1", 1);

        let failed = autosave_once(&store, &path).expect("dirty");
        assert!(failed.is_err(), "the directory does not exist yet");

        std::fs::create_dir_all(&dir).unwrap();
        let retried = autosave_once(&store, &path).expect("still dirty after a failure");
        assert!(retried.is_ok(), "{retried:?}");
        assert!(autosave_once(&store, &path).is_none(), "and clean after it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_file_set_aside_in_the_same_second_keeps_the_first() {
        let dir = std::env::temp_dir().join(format!("tf-aside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        for body in ["one", "two", "three"] {
            std::fs::write(&path, body).unwrap();
            set_aside(&path, 7).unwrap();
        }
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
        assert_eq!(read("state.json.corrupt-7"), "one");
        assert_eq!(read("state.json.corrupt-7-1"), "two");
        assert_eq!(read("state.json.corrupt-7-2"), "three");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
