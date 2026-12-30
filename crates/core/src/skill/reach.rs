//! What a skill can reach that its digest does not hold: the `.git` that was left
//! out, and links that lead there or out of the folder.
//!
//! The digest is right about all of them, as far as it goes: a link is its target.
//! But a pin is read as "these are the bytes somebody reviewed", and behind each of
//! these there are bytes nobody did. So they are said beside the digest, and a
//! skill that has one is never simply pinned.

use super::{names, EntryKind, Excluded, SkillDigest, EXCLUDED_AT_ROOT};
use std::borrow::Cow;
use std::collections::HashMap;

/// A place in a skill folder whose content no digest of the folder covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Uncovered {
    /// Left out of the digest, and there on the disk for the skill to run.
    LeftOut(Excluded),
    /// A link into the `.git` that is left out.
    LinkToLeftOut { path: String },
    /// A link out of the folder, or one that cannot be told to stay in it.
    LinkOut { path: String },
}

impl Uncovered {
    /// The name in the published vectors and in a report, and the path.
    pub fn code_and_path(&self) -> (&'static str, &str) {
        match self {
            Uncovered::LeftOut(e) => ("left_out", &e.path),
            Uncovered::LinkToLeftOut { path } => ("link_to_left_out", path),
            Uncovered::LinkOut { path } => ("link_out", path),
        }
    }
}

/// How many links one name is followed through. Linux gives up at the same number.
const MAX_LINKS: usize = 40;
/// How many names are looked up for one folder. Real skills stay far below it, and
/// past it a link counts as leading out: a folder of links that multiply each other
/// must not keep the reader busy for hours.
const MAX_STEPS: usize = 1_000_000;

enum Reach {
    Inside,
    LeftOut,
    Out,
}

/// The folder as a system without case or normalisation sees it. No directory has
/// two names that are the same to it, or there would be no digest, so looking a
/// path up this way finds at most one entry, and never fewer than any system does.
struct Tree<'a> {
    links: HashMap<String, Cow<'a, str>>,
    /// An entry at `.git` or below it, under another spelling: that one is in the
    /// digest like everything else.
    git_is_an_entry: bool,
    steps: usize,
}

fn key_of(path: &str) -> String {
    let names: Vec<_> = path.split('/').map(names::key).collect();
    names.join("/")
}

/// Everything the digest does not cover, `.git` first and then the links by path.
pub fn uncovered(skill: &SkillDigest) -> Vec<Uncovered> {
    let mut out: Vec<Uncovered> = skill
        .excluded
        .iter()
        .cloned()
        .map(Uncovered::LeftOut)
        .collect();
    let mut tree = Tree {
        links: skill
            .link_targets
            .iter()
            .map(|(path, target)| (key_of(path), String::from_utf8_lossy(target)))
            .collect(),
        git_is_an_entry: skill.entries.iter().any(|e| {
            let first = e.path.split('/').next().unwrap_or_default();
            e.kind != EntryKind::Link && names::key(first) == EXCLUDED_AT_ROOT
        }),
        steps: 0,
    };
    for path in skill.link_targets.keys() {
        let path = path.clone();
        match tree.follow(&path) {
            Reach::Inside => {}
            Reach::LeftOut => out.push(Uncovered::LinkToLeftOut { path }),
            Reach::Out => out.push(Uncovered::LinkOut { path }),
        }
    }
    out
}

impl Tree<'_> {
    /// Where the link at `path` ends, by its own target and those of the links on
    /// the way. A name that is not there is taken for a plain directory: it could be
    /// one tomorrow, and the digest of the link would be the same.
    fn follow(&mut self, path: &str) -> Reach {
        // The names still to walk, the next one last.
        let mut ahead: Vec<String> = path.rsplit('/').map(str::to_string).collect();
        // Where the walk stands, as names that have been looked up.
        let mut here: Vec<String> = Vec::new();
        let mut seen = 0;
        while let Some(name) = ahead.pop() {
            self.steps += 1;
            if self.steps > MAX_STEPS {
                return Reach::Out;
            }
            match name.as_str() {
                "" | "." => continue,
                ".." => {
                    if here.pop().is_none() {
                        return Reach::Out;
                    }
                    continue;
                }
                _ => here.push(names::key(&name).into_owned()),
            }
            if let Some(target) = self.links.get(&here.join("/")) {
                seen += 1;
                if target.starts_with('/') || seen > MAX_LINKS {
                    return Reach::Out;
                }
                here.pop();
                ahead.extend(target.rsplit('/').map(str::to_string));
            } else if here.len() == 1 && here[0] == EXCLUDED_AT_ROOT && !self.git_is_an_entry {
                return Reach::LeftOut;
            }
        }
        Reach::Inside
    }
}
