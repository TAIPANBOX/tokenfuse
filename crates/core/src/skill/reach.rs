//! What a skill can reach that its digest does not hold: the `.git` that was left
//! out, and links that lead there or out of the folder.
//!
//! The digest is right about all of them, as far as it goes: a link is its target.
//! But a pin is read as "these are the bytes somebody reviewed", and behind each of
//! these there are bytes nobody did. So they are said beside the digest, and a
//! skill that has one is never simply pinned.

use super::{names, EntryKind, Excluded, SkillDigest, EXCLUDED_AT_ROOT, LIMITS};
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
/// How many names are put ahead of the walks of one folder, all links together. Real
/// skills stay far below it, and past it a link counts as leading out: a folder of
/// links that multiply each other must not keep the reader busy for hours.
pub(super) const MAX_STEPS: usize = 1_000_000;

pub(super) enum Reach {
    Inside,
    LeftOut,
    Out,
}

/// The folder as a system without case or normalisation sees it. No directory has
/// two names that are the same to it, or there would be no digest, so looking a
/// path up this way finds at most one entry, and never fewer than any system does.
pub(super) struct Tree<'a> {
    /// The target of each link, or nothing for one that is not UTF-8.
    links: HashMap<String, Option<&'a str>>,
    /// An entry at `.git` or below it, under another spelling: that one is in the
    /// digest like everything else.
    git_is_an_entry: bool,
    pub(super) steps: usize,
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
    let mut tree = Tree::new(skill);
    for path in skill.link_targets.keys() {
        let reach = tree.follow(path);
        let path = path.clone();
        match reach {
            Reach::Inside => {}
            Reach::LeftOut => out.push(Uncovered::LinkToLeftOut { path }),
            Reach::Out => out.push(Uncovered::LinkOut { path }),
        }
    }
    out
}

impl<'a> Tree<'a> {
    pub(super) fn new(skill: &'a SkillDigest) -> Self {
        Tree {
            links: skill
                .link_targets
                .iter()
                .map(|(path, target)| (key_of(path), std::str::from_utf8(target).ok()))
                .collect(),
            git_is_an_entry: skill.entries.iter().any(|e| {
                let first = e.path.split('/').next().unwrap_or_default();
                e.kind != EntryKind::Link && names::key(first) == EXCLUDED_AT_ROOT
            }),
            steps: 0,
        }
    }

    /// Where the link at `path` ends, by its own target and those of the links on
    /// the way. A name that is not there is taken for a plain directory: it could be
    /// one tomorrow, and the digest of the link would be the same.
    pub(super) fn follow(&mut self, path: &'a str) -> Reach {
        // The names still to walk, the next one last.
        let mut ahead: Vec<&'a str> = Vec::new();
        self.put_ahead(&mut ahead, path);
        // Where the walk stands, as names that have been looked up.
        let mut here: Vec<String> = Vec::new();
        let mut seen = 0;
        while let Some(name) = ahead.pop() {
            if self.steps > MAX_STEPS {
                return Reach::Out;
            }
            match name {
                "" | "." => continue,
                ".." => {
                    if here.pop().is_none() {
                        return Reach::Out;
                    }
                    continue;
                }
                _ => here.push(names::key(name).into_owned()),
            }
            // No entry is deeper than a folder may be, so there is nothing to look up.
            let link = match here.len() {
                n if n > LIMITS.depth => None,
                _ => self.links.get(&here.join("/")).copied(),
            };
            if let Some(target) = link {
                seen += 1;
                // A target that is not text cannot be told to stay inside.
                let Some(target) = target else {
                    return Reach::Out;
                };
                if target.starts_with('/') || seen > MAX_LINKS {
                    return Reach::Out;
                }
                here.pop();
                self.put_ahead(&mut ahead, target);
            } else if here.len() == 1 && here[0] == EXCLUDED_AT_ROOT && !self.git_is_an_entry {
                return Reach::LeftOut;
            }
        }
        Reach::Inside
    }

    /// The names are what the walk costs, so they are counted where they are put
    /// down: a target of two thousand names is not one step.
    fn put_ahead(&mut self, ahead: &mut Vec<&'a str>, path: &'a str) {
        let before = ahead.len();
        ahead.extend(path.rsplit('/'));
        self.steps += ahead.len() - before;
    }
}
