//! Which file a name of the skill leads to.
//!
//! A reader opens `SKILL.md` and gets whatever is behind it. So a file is held to the
//! rules of every name that leads to it: `SKILL.md` that is a link to `notes.txt`
//! makes `notes.txt` the instructions, and Markdown.

use crate::skill::{EntryKind, SkillDigest};
use std::collections::{BTreeMap, VecDeque};

/// As many as Linux follows.
const MAX_LINKS: usize = 40;
/// How many names are walked for one skill. Past it a link leads nowhere, which is
/// reported where it matters.
const MAX_STEPS: usize = 1_000_000;

/// A name as a system without case sees it. Some take `ſ` for `s`, so it goes through
/// upper case too, and HFS+ passes over what is invisible.
pub fn folded(name: &str) -> String {
    name.chars()
        .filter(|c| super::hidden::in_name(c.encode_utf8(&mut [0; 4])).is_none())
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

/// Every regular file by its path, with the links that end at it, and the links that
/// end at none.
pub struct Names<'a> {
    pub of_file: BTreeMap<&'a str, Vec<&'a str>>,
    pub nowhere: Vec<&'a str>,
    /// Whether every link was walked to its end, which [`MAX_STEPS`] can stop.
    pub all_followed: bool,
}

pub fn names(skill: &SkillDigest) -> Names<'_> {
    let mut files = BTreeMap::new();
    let mut folders = std::collections::BTreeSet::new();
    let mut links = BTreeMap::new();
    let mut of_file = BTreeMap::new();
    for entry in &skill.entries {
        let key = folded(&entry.path);
        for (i, _) in key.match_indices('/') {
            folders.insert(key[..i].to_string());
        }
        match entry.kind {
            EntryKind::File => {
                of_file.insert(entry.path.as_str(), vec![entry.path.as_str()]);
                files.insert(key, entry.path.as_str());
            }
            EntryKind::Link => {
                if let Some(target) = skill.link_targets.get(&entry.path) {
                    links.insert(key, String::from_utf8_lossy(target).into_owned());
                }
            }
            EntryKind::Dir => {
                folders.insert(key);
            }
        }
    }
    let mut steps = 0;
    let mut nowhere = Vec::new();
    for link in skill.link_targets.keys() {
        match follow(&folded(link), &links, &mut steps) {
            Some(end) if files.contains_key(&end) => {
                if let Some(names) = of_file.get_mut(files[&end]) {
                    names.push(link.as_str());
                }
            }
            Some(end) if end.is_empty() || folders.contains(&end) => {}
            _ => nowhere.push(link.as_str()),
        }
    }
    Names {
        of_file,
        nowhere,
        all_followed: steps <= MAX_STEPS,
    }
}

/// Where a path ends once every link on the way is followed, or `None` for out of the
/// folder and for a walk with no end.
fn follow(path: &str, links: &BTreeMap<String, String>, steps: &mut usize) -> Option<String> {
    let mut ahead: VecDeque<String> = path.split('/').map(str::to_string).collect();
    let mut at: Vec<String> = Vec::new();
    let mut followed = 0;
    while let Some(name) = ahead.pop_front() {
        match name.as_str() {
            "" | "." => continue,
            ".." => {
                at.pop()?;
                continue;
            }
            _ => at.push(name),
        }
        *steps += at.len();
        if *steps > MAX_STEPS {
            return None;
        }
        if let Some(target) = links.get(&at.join("/")) {
            followed += 1;
            *steps += target.len();
            if followed > MAX_LINKS || target.starts_with('/') {
                return None;
            }
            at.pop();
            for name in folded(target).rsplit('/') {
                ahead.push_front(name.to_string());
            }
        }
    }
    Some(at.join("/"))
}
