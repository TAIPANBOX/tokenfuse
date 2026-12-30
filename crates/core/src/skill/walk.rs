//! Reading a skill folder: one handle per level, every name opened relative to
//! the handle of its directory, nothing followed, and whatever moved while it was
//! read is an error.

use super::{
    digest_of, names, ContentHash, EntryKind, Excluded, Limits, SkillDigest, SkillEntry,
    SkillError, EXCLUDED_AT_ROOT,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

mod sys;

/// The two moments a test steps into: a directory has been listed and none of its
/// names opened, and a file has been opened and none of its bytes read.
#[cfg_attr(not(test), allow(dead_code))]
pub enum Step<'a> {
    Listed(&'a str),
    Opened(&'a str),
}

/// What says that a file or a directory is still the same one with the same
/// content. The change time is here because a writer cannot set it back, while
/// the modification time is theirs to choose.
#[derive(PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    mode: u32,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Stamp {
    fn of(file: &File, path: &str) -> Result<Self, SkillError> {
        let m = file.metadata().map_err(unreadable(path))?;
        Ok(Stamp {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            size: m.size(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
        })
    }
}

/// The skill's own folder has the empty path; a message calls it `.`.
fn shown(path: &str) -> String {
    if path.is_empty() { "." } else { path }.to_string()
}

fn unreadable(path: &str) -> impl FnOnce(io::Error) -> SkillError + '_ {
    move |source| SkillError::Unreadable {
        path: shown(path),
        source,
    }
}

/// A directory being read.
struct Level {
    dir: File,
    path: String,
    stamp: Stamp,
    names: std::vec::IntoIter<(String, CString)>,
}

struct Walk<'a> {
    limits: &'a Limits,
    step: &'a mut dyn FnMut(Step<'_>),
    names_seen: usize,
    bytes_seen: u64,
    entries: Vec<SkillEntry>,
    link_targets: BTreeMap<String, Vec<u8>>,
    excluded: Vec<Excluded>,
}

pub fn walk(
    root: &Path,
    limits: &Limits,
    step: &mut dyn FnMut(Step<'_>),
) -> Result<SkillDigest, SkillError> {
    let mut walk = Walk {
        limits,
        step,
        names_seen: 0,
        bytes_seen: 0,
        entries: Vec::new(),
        link_targets: BTreeMap::new(),
        excluded: Vec::new(),
    };
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(sys::OPEN_ROOT)
        .open(root)
        .map_err(unreadable(""))?;
    // A stack of our own, not recursion: the depth is somebody else's choice.
    let mut levels = vec![walk.enter(dir, String::new())?];
    loop {
        let depth = levels.len();
        let Some(level) = levels.last_mut() else {
            break;
        };
        let Some((name, raw)) = level.names.next() else {
            // Whatever was added, removed or swapped here since the listing moved
            // the directory's own times.
            if Stamp::of(&level.dir, &level.path)? != level.stamp {
                return Err(changed(&level.path));
            }
            levels.pop();
            continue;
        };
        let path = join(&level.path, &name);
        if let Some(below) = walk.visit(&level.dir, path, &raw, depth)? {
            levels.push(below);
        }
    }
    let Walk {
        mut entries,
        link_targets,
        excluded,
        ..
    } = walk;
    entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    Ok(SkillDigest {
        digest: digest_of(&entries),
        entries,
        link_targets,
        excluded,
    })
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn changed(path: &str) -> SkillError {
    SkillError::ChangedWhileRead { path: shown(path) }
}

impl Walk<'_> {
    /// List a directory that has just been opened.
    fn enter(&mut self, dir: File, path: String) -> Result<Level, SkillError> {
        let stamp = Stamp::of(&dir, &path)?;
        let left = self.limits.entries - self.names_seen;
        let mut listed = sys::list(&dir, left).map_err(unreadable(&path))?;
        if listed.len() > left {
            return Err(self.over("names", self.limits.entries as u64, &path));
        }
        self.names_seen += listed.len();
        listed.sort_by(|a, b| a.name.cmp(&b.name));
        let mut names = Vec::with_capacity(listed.len());
        for sys::Listed { name: raw, special } in listed {
            let Ok(name) = raw.to_str() else {
                return Err(SkillError::NotUtf8 {
                    escaped: join(&path, &raw.as_bytes().escape_ascii().to_string()),
                });
            };
            let name = name.to_string();
            if special {
                return Err(SkillError::SpecialFile {
                    path: join(&path, &name),
                });
            }
            names.push((name, raw));
        }
        if let Some((first, second)) = names::same_name(names.iter().map(|(n, _)| n.as_str())) {
            return Err(SkillError::SameName {
                first: join(&path, first),
                second: join(&path, second),
            });
        }
        if names.is_empty() && !path.is_empty() {
            self.entries.push(SkillEntry {
                path: path.clone(),
                kind: EntryKind::Dir,
                sha256: ContentHash::of(b""),
                x: false,
            });
        }
        (self.step)(Step::Listed(&path));
        Ok(Level {
            dir,
            path,
            stamp,
            names: names.into_iter(),
        })
    }

    /// Open one name and record what was opened, whatever the listing took it for.
    /// Returns the level below when it is a directory.
    fn visit(
        &mut self,
        dir: &File,
        path: String,
        raw: &CString,
        depth: usize,
    ) -> Result<Option<Level>, SkillError> {
        if depth > self.limits.depth {
            return Err(self.over("levels", self.limits.depth as u64, &path));
        }
        if path.len() > self.limits.path_bytes {
            return Err(self.over("bytes in one path", self.limits.path_bytes as u64, &path));
        }
        let opened = sys::open_at(dir, raw).map_err(|e| {
            // Where the listing gives no types, only the open tells a socket.
            if sys::has_no_content(&e) {
                SkillError::SpecialFile { path: path.clone() }
            } else {
                unreadable(&path)(e)
            }
        })?;
        let Some(file) = opened else {
            let target = sys::read_link_at(dir, raw).map_err(unreadable(&path))?;
            self.count(target.len() as u64, &path)?;
            self.entries.push(SkillEntry {
                path: path.clone(),
                kind: EntryKind::Link,
                sha256: ContentHash::of(&target),
                x: false,
            });
            self.link_targets.insert(path, target);
            return Ok(None);
        };
        let kind = file.metadata().map_err(unreadable(&path))?.file_type();
        let excluded = path == EXCLUDED_AT_ROOT;
        if kind.is_dir() {
            if excluded {
                self.exclude(path, EntryKind::Dir);
                return Ok(None);
            }
            return self.enter(file, path).map(Some);
        }
        if !kind.is_file() {
            return Err(SkillError::SpecialFile { path });
        }
        if excluded {
            self.exclude(path, EntryKind::File);
            return Ok(None);
        }
        let (sha256, x) = self.read(file, &path)?;
        self.entries.push(SkillEntry {
            path,
            kind: EntryKind::File,
            sha256,
            x,
        });
        Ok(None)
    }

    fn exclude(&mut self, path: String, kind: EntryKind) {
        self.excluded.push(Excluded { path, kind });
    }

    /// The hash of the bytes of `file`, and its owner's execute bit.
    fn read(&mut self, mut file: File, path: &str) -> Result<(ContentHash, bool), SkillError> {
        let stamp = Stamp::of(&file, path)?;
        // A file that says it is over the limit is refused before a byte is read.
        if stamp.size > self.limits.content_bytes - self.bytes_seen {
            return Err(self.over("bytes of content", self.limits.content_bytes, path));
        }
        (self.step)(Step::Opened(path));
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut size = 0u64;
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    size += n as u64;
                    // Again here, for a file that grows as fast as it is read.
                    self.count(n as u64, path)?;
                    hash.update(&buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(unreadable(path)(e)),
            }
        }
        if size != stamp.size || Stamp::of(&file, path)? != stamp {
            return Err(changed(path));
        }
        Ok((ContentHash(hash.finalize().into()), stamp.mode & 0o100 != 0))
    }

    fn count(&mut self, bytes: u64, path: &str) -> Result<(), SkillError> {
        self.bytes_seen += bytes;
        if self.bytes_seen > self.limits.content_bytes {
            return Err(self.over("bytes of content", self.limits.content_bytes, path));
        }
        Ok(())
    }

    fn over(&self, what: &'static str, limit: u64, path: &str) -> SkillError {
        SkillError::TooLarge {
            what,
            limit,
            path: shown(path),
        }
    }
}
