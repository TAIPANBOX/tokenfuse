//! `tokenfuse skill-scan` and `tokenfuse skill-verify`: agent skill folders against
//! their shapes and their pins (invariants 185 and 186, `docs/skill-scan.md`).
//!
//! The digest, the lock and the comparison are `tokenfuse_core::skill`, the shapes
//! are `tokenfuse_core::skillscan`. This file finds the folders, opens the files,
//! writes the report and decides the exit code. Everything that comes from a skill is
//! printed escaped: a file name can hold a line end or an order to the terminal.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokenfuse_core::skill::{
    compare, digest_folder, read_lock, write_lock, ContentHash, LockFile, PathChange, SkillDigest,
    SkillError, SkillLock, SkillSet, SkillState,
};
use tokenfuse_core::skillscan::{
    duplicate_finding, folded, is_skill_file, pin_answers, refusal_finding, scan_skill, Content,
    NotScanned, NotScannedReason, SkillFinding, Source, MAX_FINDINGS, SKILL_FILE,
};
use tokenfuse_core::{mcpreport::should_fail, Severity};

pub const REPORT_SCHEMA: &str = "tokenfuse.skill-scan/v1";

/// How long one run may read. Each skill is bounded by its size already; this bounds
/// a folder of many.
const TIME: Duration = Duration::from_secs(300);
/// How deep below a given folder skills are looked for, and in how many names.
const SEARCH_DEPTH: usize = 128;
const SEARCH_NAMES: usize = 200_000;

/// `println!` ends the process with 101 when the reader of a pipe is gone, and only 0,
/// 1 and 2 mean something here.
macro_rules! say {
    ($($text:tt)*) => {{
        let _ = writeln!(io::stdout(), $($text)*);
    }};
}

macro_rules! warn {
    ($($text:tt)*) => {{
        let _ = writeln!(io::stderr(), $($text)*);
    }};
}

const SCAN_USAGE: &str = "usage: tokenfuse skill-scan <dir>... [--lock <file>] [--write-lock | --require-pinned] [--agent agent://<domain>/<name>] [--json-out <file>] [--fail-on critical|high|medium|low|none]";
const VERIFY_USAGE: &str = "usage: tokenfuse skill-verify <skill-dir> --lock <file>";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ScanArgs {
    pub dirs: Vec<PathBuf>,
    pub lock: Option<PathBuf>,
    pub write_lock: bool,
    pub require_pinned: bool,
    pub agent: Option<String>,
    pub json_out: Option<PathBuf>,
    /// `None` is `--fail-on none`.
    pub fail_on: Option<Severity>,
}

/// Every flag is known, has its value and is given once, or the run does not start: a
/// mistyped `--require-pinned` must not be a gate that is quietly open. After `--`
/// everything is a folder.
pub fn parse_scan(args: &[String]) -> Result<ScanArgs, String> {
    let mut out = ScanArgs {
        fail_on: Some(Severity::High),
        ..ScanArgs::default()
    };
    let mut seen = BTreeSet::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            out.dirs.extend(args.by_ref().map(PathBuf::from));
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            out.dirs.push(PathBuf::from(arg));
            continue;
        }
        if !seen.insert(arg.clone()) {
            return Err(format!("{arg} is given twice\n{SCAN_USAGE}"));
        }
        let mut value = || match args.next() {
            Some(v) if !v.is_empty() && !v.starts_with("--") => Ok(v.clone()),
            _ => Err(format!("{arg} needs a value\n{SCAN_USAGE}")),
        };
        match arg.as_str() {
            "--write-lock" => out.write_lock = true,
            "--require-pinned" => out.require_pinned = true,
            "--lock" => out.lock = Some(value()?.into()),
            "--json-out" => out.json_out = Some(value()?.into()),
            "--agent" => out.agent = Some(value()?),
            "--fail-on" => {
                out.fail_on = match value()?.as_str() {
                    "none" => None,
                    other => Some(other.parse()?),
                }
            }
            _ => return Err(format!("unknown option {arg:?}\n{SCAN_USAGE}")),
        }
    }
    if out.dirs.is_empty() {
        return Err(format!("no folder to scan\n{SCAN_USAGE}"));
    }
    if out.lock.is_none() && (out.write_lock || out.require_pinned) {
        return Err("--write-lock and --require-pinned need --lock <file>".to_string());
    }
    if out.write_lock && out.require_pinned {
        return Err(
            "--write-lock pins what is there, so --require-pinned beside it asks nothing: \
             run them one after the other, with a review of the lock between"
                .to_string(),
        );
    }
    Ok(out)
}

/// One skill of the report. A skill that is pinned and gone has neither path nor digest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillReport {
    /// The name of the folder. Two skills of one report can have the same.
    pub id: String,
    pub path: Option<String>,
    pub digest: Option<ContentHash>,
    pub state: State,
    /// What differs from the pin. Empty unless `state` is `changed`.
    pub changed_paths: Vec<ChangedPath>,
    /// What the skill reaches and no digest of it holds. Empty for a pinned skill.
    pub uncovered: Vec<UncoveredPath>,
    /// Nobody answered for these.
    pub findings: Vec<SkillFinding>,
    /// A pin of exactly these bytes answers for these.
    pub acknowledged: Vec<SkillFinding>,
    /// How many findings are left out of the two lists, the least severe.
    pub findings_omitted: usize,
    /// The worst of `findings`, and what `--fail-on` is compared with.
    pub max_finding: Option<Severity>,
    pub not_scanned: Vec<NotScanned>,
    pub declared_tools: Vec<String>,
    pub declared_tools_omitted: usize,
    /// Why there is no digest, or no scan of it.
    pub error: Option<SkillFailure>,
    /// The whole skill was read. `false` is not an answer about what was not.
    pub complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Pinned,
    PinnedExcept,
    Changed,
    Unpinned,
    Removed,
    Duplicate,
    NotComparable,
    Unreadable,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            State::Pinned => "pinned",
            State::PinnedExcept => "pinned, except for content no digest holds",
            State::Changed => "CHANGED since it was pinned",
            State::Unpinned => "not pinned",
            State::Removed => "pinned, and not there",
            State::Duplicate => "two folders have this id, so neither is pinned",
            State::NotComparable => "not comparable with the lock",
            State::Unreadable => "not readable",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangedPath {
    pub path: String,
    pub change: Change,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Added,
    Removed,
    Changed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UncoveredPath {
    pub path: String,
    /// `left_out`, `link_to_left_out` or `link_out`, as in the published vectors.
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillFailure {
    pub code: String,
    pub message: String,
}

/// A place below a given folder where no skill was looked for.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotSearched {
    pub path: String,
    /// `git_directory` or [`DANGLING`].
    pub reason: String,
}

/// `docs/schemas/skill-scan-report.v1.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    pub tool_version: String,
    /// RFC 3339, UTC.
    pub scanned_at: String,
    /// The agent these skills are for, when the run named one.
    pub agent_id: Option<String>,
    pub fail_on: String,
    pub require_pinned: bool,
    pub skills: Vec<SkillReport>,
    pub not_searched: Vec<NotSearched>,
    pub complete: bool,
    pub exit_code: i32,
    /// Why the run has no answer at all.
    pub error: Option<SkillFailure>,
}

struct Found {
    id: String,
    path: PathBuf,
}

/// Why a place was not searched: a link that leads to nothing that can be opened. What it
/// will lead to tomorrow is what nobody looked at, so the run has no answer.
const DANGLING: &str = "dangling_link";

/// The skills at and below the given folders. Nothing is passed over in silence.
struct Search {
    found: Vec<Found>,
    not_searched: Vec<NotSearched>,
    names: usize,
    /// Folders behind links that were searched, so that a circle of links ends.
    behind: BTreeSet<PathBuf>,
}

impl Search {
    fn run(dirs: &[PathBuf]) -> Result<Self, String> {
        let mut search = Search {
            found: Vec::new(),
            not_searched: Vec::new(),
            names: 0,
            behind: BTreeSet::new(),
        };
        for dir in dirs {
            let before = search.found.len();
            search.below(dir, 0)?;
            if search.found.len() == before {
                return Err(format!(
                    "no skill in {dir:?}: neither it nor a folder below it has a {SKILL_FILE}"
                ));
            }
        }
        // One folder named twice, or named and also below another, is one skill.
        let mut seen = BTreeSet::new();
        let mut unique = Vec::new();
        for skill in search.found {
            let place = fs::canonicalize(&skill.path)
                .map_err(|e| format!("cannot open {:?}: {e}", skill.path))?;
            if seen.insert((skill.id.clone(), place)) {
                unique.push(skill);
            }
        }
        unique.sort_by(|a, b| (&a.id, &a.path).cmp(&(&b.id, &b.path)));
        search.found = unique;
        Ok(search)
    }

    fn below(&mut self, dir: &Path, depth: usize) -> Result<(), String> {
        let entries = self.list(dir)?;
        if has_skill_file(&entries) {
            self.add(dir)?;
        }
        if depth == SEARCH_DEPTH {
            return Err(format!(
                "{dir:?} is more than {SEARCH_DEPTH} levels down: name the folder of the skills"
            ));
        }
        for (name, kind) in entries {
            let path = dir.join(&name);
            if name == ".git" && !kind.is_file() {
                self.pass_over(&path, "git_directory");
            } else if kind.is_dir() {
                self.below(&path, depth + 1)?;
            } else if kind.is_symlink() {
                self.through(&path, depth)?;
            }
        }
        Ok(())
    }

    /// An agent loads a skill through a link, so this does too, and looks below it.
    fn through(&mut self, link: &Path, depth: usize) -> Result<(), String> {
        match fs::metadata(link) {
            Ok(to) if to.is_dir() => {
                let place = fs::canonicalize(link).map_err(|e| format!("{link:?}: {e}"))?;
                if self.behind.insert(place) {
                    self.below(link, depth + 1)?;
                } else if has_skill_file(&self.list(link)?) {
                    self.add(link)?;
                }
            }
            Ok(_) => {}
            Err(_) => self.pass_over(link, DANGLING),
        }
        Ok(())
    }

    fn list(&mut self, dir: &Path) -> Result<Vec<(std::ffi::OsString, fs::FileType)>, String> {
        let cannot = |e: io::Error| format!("cannot read {dir:?}: {e}");
        let mut entries = Vec::new();
        for entry in fs::read_dir(dir).map_err(cannot)? {
            let entry = entry.map_err(cannot)?;
            self.names += 1;
            if self.names > SEARCH_NAMES {
                return Err(format!(
                    "more than {SEARCH_NAMES} names on the way to the skills, at {dir:?}: name the \
                     folder of the skills"
                ));
            }
            entries.push((entry.file_name(), entry.file_type().map_err(cannot)?));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(entries)
    }

    fn add(&mut self, path: &Path) -> Result<(), String> {
        self.found.push(Found {
            id: id_of(path)?,
            path: path.to_path_buf(),
        });
        Ok(())
    }

    fn pass_over(&mut self, path: &Path, reason: &str) {
        self.not_searched.push(NotSearched {
            path: path.display().to_string(),
            reason: reason.to_string(),
        });
    }
}

/// In any letters, because some systems open `skill.md` when asked for `SKILL.md`.
fn has_skill_file(entries: &[(std::ffi::OsString, fs::FileType)]) -> bool {
    entries
        .iter()
        .any(|(name, kind)| !kind.is_dir() && name.to_str().is_some_and(is_skill_file))
}

/// The name an agent knows the skill by: the name of its folder, or of the link to it.
fn id_of(path: &Path) -> Result<String, String> {
    let named = match path.file_name() {
        Some(name) => name.to_owned(),
        // `.`, `..` or `/`.
        None => fs::canonicalize(path)
            .map_err(|e| format!("cannot open {path:?}: {e}"))?
            .file_name()
            .ok_or_else(|| format!("{path:?} has no name to pin it under"))?
            .to_owned(),
    };
    named
        .into_string()
        .map_err(|name| format!("the name of the folder {name:?} is not UTF-8"))
}

/// The files of one skill on the disk.
struct Disk<'a> {
    root: &'a Path,
    deadline: Instant,
}

impl Source for Disk<'_> {
    fn read(&mut self, path: &str, limit: u64) -> io::Result<Content> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        // The digest took this name for a regular file. If it is a pipe by now, opening
        // it must not wait for a writer that never comes.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            const NONBLOCK: i32 = if cfg!(target_os = "macos") {
                0x4
            } else {
                0x800
            };
            options.custom_flags(NONBLOCK);
        }
        let file = options.open(self.root.join(path))?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("it is no longer a regular file"));
        }
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            bytes.truncate(4096);
            return Ok(Content::Larger(bytes));
        }
        Ok(Content::Whole(bytes))
    }

    fn out_of_time(&mut self) -> bool {
        Instant::now() >= self.deadline
    }
}

/// Run `skill-scan` and give the exit code: 0 clean, 1 a finding or a pin that does not
/// hold, 2 it could not do its work.
pub fn run_scan(args: &[String]) -> i32 {
    let args = match parse_scan(args) {
        Ok(args) => args,
        Err(e) => return refuse("skill-scan", &e),
    };
    match scan(&args) {
        Ok(report) => report.exit_code,
        Err(e) => {
            // A report of an earlier run, or one that came with the skills, must not
            // stand there as the answer of this one.
            if let Some(place) = place_of_no_answer(&args) {
                let written = to_json(&no_answer(&args, &e))
                    .and_then(|json| replace(&place, &json).map_err(|e| e.to_string()));
                if let Err(e) = written {
                    warn!("skill-scan: cannot write {place:?}: {e}");
                }
            }
            refuse("skill-scan", &e)
        }
    }
}

/// Where the report of a run without an answer goes. The skills are perhaps not known
/// then, so a folder above that has a `SKILL.md` is enough to leave the place alone, as
/// is every refusal of the place itself.
fn place_of_no_answer(args: &ScanArgs) -> Option<PathBuf> {
    let place = is_outside("--json-out", args.json_out.as_ref()?, &[]).ok()?;
    let lock = args.lock.as_ref();
    let is_lock = lock.is_some_and(|lock| {
        fs::canonicalize(lock).is_ok_and(|l| l == place)
            || is_outside("--lock", lock, &[]).is_ok_and(|l| l == place)
    });
    let in_a_skill = place.ancestors().skip(1).any(|folder| {
        fs::read_dir(folder).is_ok_and(|names| {
            names
                .flatten()
                .any(|n| n.file_name().to_str().is_some_and(is_skill_file))
        })
    });
    (!is_lock && !in_a_skill).then_some(place)
}

fn no_answer(args: &ScanArgs, why: &str) -> Report {
    Report {
        error: Some(SkillFailure {
            code: "no_answer".to_string(),
            message: why.to_string(),
        }),
        ..report_of(args, None)
    }
}

/// A report with nothing in it and no answer, to be filled.
fn report_of(args: &ScanArgs, agent_id: Option<String>) -> Report {
    Report {
        schema: REPORT_SCHEMA.to_string(),
        tool_version: option_env!("TOKENFUSE_VERSION")
            .unwrap_or(concat!(env!("CARGO_PKG_VERSION"), "-dev"))
            .to_string(),
        scanned_at: now(),
        agent_id,
        fail_on: args.fail_on.map_or("none", Severity::as_str).to_string(),
        require_pinned: args.require_pinned,
        skills: Vec::new(),
        not_searched: Vec::new(),
        complete: false,
        exit_code: 2,
        error: None,
    }
}

fn to_json(report: &Report) -> Result<String, String> {
    let mut json = serde_json::to_string_pretty(report).map_err(|e| e.to_string())?;
    json.push('\n');
    Ok(json)
}

fn refuse(command: &str, error: &str) -> i32 {
    warn!("{command} error: {error}");
    2
}

fn scan(args: &ScanArgs) -> Result<Report, String> {
    let agent_id = agent_id(args)?;
    let search = Search::run(&args.dirs)?;
    let lock_place = match args.lock.as_ref().filter(|_| args.write_lock) {
        Some(path) => Some(is_outside("--lock", path, &search.found)?),
        None => None,
    };
    let report_place = match &args.json_out {
        Some(path) => Some(is_outside("--json-out", path, &search.found)?),
        None => None,
    };
    let lock_file = args.lock.as_ref().and_then(|l| fs::canonicalize(l).ok());
    if report_place.is_some() && (report_place == lock_place || report_place == lock_file) {
        return Err("--json-out would write the report over the lock".to_string());
    }
    // Before the skills are read, so that a lock that cannot answer stops the run early.
    let mut lock = match &args.lock {
        Some(path) if !args.write_lock => Some(read_lock(path).map_err(|e| e.to_string())?),
        _ => None,
    };

    let deadline = Instant::now() + TIME;
    let mut set = SkillSet::default();
    let mut skills = Vec::new();
    for found in &search.found {
        let (report, digest) = read_skill(found, deadline);
        // A folder without a digest is still there, or its pin would read as removed and
        // another folder with the same id as the only one.
        match digest {
            Ok(digest) => set.add(&found.id, digest),
            Err(why) => set.add_unreadable(&found.id, &why),
        }
        .map_err(|e| e.to_string())?;
        skills.push(report);
    }
    let mut complete = skills.iter().all(|s| s.complete);

    let mut not_to_pin = Vec::new();
    if let Some(path) = &lock_place {
        // A pin would say that a reviewer answered for it, and skill-verify would load it.
        let cannot = |s: &&SkillReport| {
            set.duplicates().contains(&s.id) || s.findings.iter().any(|f| !pin_answers(f))
        };
        not_to_pin = skills.iter().filter(cannot).map(|s| s.id.clone()).collect();
        if skills.iter().any(|s| s.digest.is_none() || !s.complete) {
            warn!("skill-scan: the lock is not written, because not every skill could be read");
            complete = false;
        } else if !not_to_pin.is_empty() {
            warn!(
                "skill-scan: the lock is not written, because no pin answers for what is in {}",
                quoted(&not_to_pin)
            );
        } else {
            let pins = SkillLock::pin(&set);
            write_lock(path, &pins).map_err(|e| e.to_string())?;
            say!(
                "  lock: pinned {} skill(s) in {path:?}",
                pins.skills().len()
            );
            lock = Some(LockFile::Readable(pins));
        }
    }

    let states = lock.as_ref().map(|lock| compare(lock, &set));
    let pinned: BTreeSet<&String> = match &lock {
        Some(LockFile::Readable(lock)) => lock.skills().keys().collect(),
        _ => BTreeSet::new(),
    };
    for skill in &mut skills {
        let state = match &states {
            Some(states) => states.get(&skill.id).cloned(),
            None if set.duplicates().contains(&skill.id) => Some(SkillState::Duplicate),
            None => None,
        };
        settle(
            skill,
            state.unwrap_or(SkillState::Unpinned),
            args.write_lock,
        );
    }
    for (id, _) in states
        .iter()
        .flatten()
        .filter(|(_, state)| **state == SkillState::Removed)
    {
        let mut gone = blank(id.clone(), State::Removed);
        // In other letters it is the same folder to some systems, so it is not gone. It
        // is not the pinned one either.
        if let Some(there) = search.found.iter().find(|f| folded(&f.id) == folded(id)) {
            gone.state = State::Unreadable;
            gone.complete = false;
            gone.error = Some(SkillFailure {
                code: "spelled_otherwise".to_string(),
                message: format!(
                    "the folder is there as {:?}: give it its name back",
                    there.id
                ),
            });
            complete = false;
        }
        skills.push(gone);
    }

    skills.sort_by(|a, b| (&a.id, &a.path).cmp(&(&b.id, &b.path)));
    complete &= !search.not_searched.iter().any(|n| n.reason == DANGLING);
    let not_comparable = matches!(lock, Some(LockFile::NotComparable(_)));
    let fails = |s: &SkillReport| {
        // It was pinned, and what is there now is not something a pin can be held to.
        let lost_its_pin = s.state == State::Duplicate && pinned.contains(&s.id);
        // Critical all of them, and said again: no threshold but `none` passes over what
        // the pin cannot hold.
        let unanswered = args.fail_on.is_some() && s.findings.iter().any(|f| !pin_answers(f));
        should_fail(s.max_finding, args.fail_on)
            || unanswered
            // Nothing of it was read, and that is not a matter of severity.
            || matches!(s.state, State::Changed | State::Unreadable)
            || lost_its_pin
            || args.require_pinned && !matches!(s.state, State::Pinned | State::Removed)
    };
    let exit_code = if !complete || not_comparable {
        2
    } else {
        i32::from(!not_to_pin.is_empty() || skills.iter().any(fails))
    };
    let report = Report {
        skills,
        not_searched: search.not_searched,
        complete,
        exit_code,
        ..report_of(args, agent_id)
    };
    // Before anything is said: a report that cannot be written changes the answer.
    if let Some(path) = &report_place {
        replace(path, &to_json(&report)?).map_err(|e| format!("cannot write {path:?}: {e}"))?;
    }
    print(&report);
    if let Some(LockFile::NotComparable(says)) = &lock {
        warn!(
            "skill-scan: the lock was written as {says:?}, which this build cannot compare. That is \
             no sign that a skill changed: review the skills and pin them again with --write-lock"
        );
    }
    Ok(report)
}

/// `--agent`, or `AGENT_PASSPORT_ID`, the variable agent-passport names for this. An id
/// no consumer would take is an error here and not a report nobody can place.
fn agent_id(args: &ScanArgs) -> Result<Option<String>, String> {
    let from_env = || {
        std::env::var("AGENT_PASSPORT_ID")
            .ok()
            .filter(|v| !v.is_empty())
    };
    let Some(id) = args.agent.clone().or_else(from_env) else {
        return Ok(None);
    };
    if !tokenfuse_core::agent_event::is_canonical_agent_id(&id) {
        return Err(format!(
            "{id:?} is not an agent id: expected {}",
            crate::agentids::EXPECTED_GRAMMAR
        ));
    }
    Ok(Some(id))
}

/// A file this run writes must not land in a skill: it would change the digest that was
/// just taken, and the pin would never match again.
///
/// Gives the place itself, with every link on the way followed. A link in the place of
/// the file is refused: whoever put it there chose where the file goes.
fn is_outside(flag: &str, path: &Path, skills: &[Found]) -> Result<PathBuf, String> {
    let cannot = |e: io::Error| format!("cannot write {path:?}: {e}");
    let name = path
        .file_name()
        .ok_or_else(|| format!("{flag} {path:?} is no name of a file"))?;
    let place = fs::canonicalize(folder_of(path))
        .map_err(cannot)?
        .join(name);
    match fs::symlink_metadata(&place) {
        Ok(there) if there.file_type().is_symlink() => {
            return Err(format!("{flag} {path:?} is a link: name the file itself"));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(cannot(e)),
        _ => {}
    }
    for skill in skills {
        let folder = fs::canonicalize(&skill.path)
            .map_err(|e| format!("cannot open {:?}: {e}", skill.path))?;
        if place.starts_with(&folder) {
            return Err(format!(
                "{flag} {path:?} is inside the skill {:?}: writing it there changes the skill, so \
                 no pin of it would hold",
                skill.id
            ));
        }
    }
    Ok(place)
}

fn folder_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Write a report into a new file beside its place and put it there by name. A link or
/// a pipe that took the place in the meantime is replaced and never written through.
fn replace(place: &Path, text: &str) -> io::Result<()> {
    let name = place.file_name().unwrap_or_default().to_string_lossy();
    let new = folder_of(place).join(format!(".{name}.{}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&new)?;
    let done = file
        .write_all(text.as_bytes())
        .and_then(|()| fs::rename(&new, place));
    if done.is_err() {
        let _ = fs::remove_file(&new);
    }
    done
}

fn blank(id: String, state: State) -> SkillReport {
    SkillReport {
        id,
        path: None,
        digest: None,
        state,
        changed_paths: Vec::new(),
        uncovered: Vec::new(),
        findings: Vec::new(),
        acknowledged: Vec::new(),
        findings_omitted: 0,
        max_finding: None,
        not_scanned: Vec::new(),
        declared_tools: Vec::new(),
        declared_tools_omitted: 0,
        error: None,
        complete: true,
    }
}

/// The digest and the scan of one skill, before anything is said about its pin.
fn read_skill(found: &Found, deadline: Instant) -> (SkillReport, Result<SkillDigest, SkillError>) {
    let mut report = blank(found.id.clone(), State::Unreadable);
    report.path = Some(found.path.display().to_string());
    let mut disk = Disk {
        root: &found.path,
        deadline,
    };
    let mut unread = |code: &str, message: String, complete: bool| {
        report.error = Some(SkillFailure {
            code: code.to_string(),
            message,
        });
        report.complete = complete;
        report.not_scanned = vec![NotScanned {
            path: String::new(),
            reason: NotScannedReason::NoDigest,
        }];
    };
    if disk.out_of_time() {
        let limit = TIME.as_secs();
        unread(
            "out_of_time",
            format!("the run is over its {limit} seconds"),
            false,
        );
        let why = SkillError::Unreadable {
            path: ".".to_string(),
            source: io::ErrorKind::TimedOut.into(),
        };
        return (report, Err(why));
    }
    let read = digest_folder(&found.path)
        .and_then(|digest| Ok((scan_skill(&found.id, &digest, &mut disk)?, digest)));
    match read {
        Err(e) => {
            let finding = refusal_finding(&e);
            // What is wrong with the folder is an answer. That it could not be read is not.
            unread(e.code(), e.to_string(), finding.is_some());
            report.findings.extend(finding);
            (report, Err(e))
        }
        Ok((scan, digest)) => {
            report.state = State::Unpinned;
            report.digest = Some(digest.digest);
            report.uncovered = digest
                .uncovered()
                .iter()
                .map(|u| {
                    let (reason, path) = u.code_and_path();
                    UncoveredPath {
                        path: path.to_string(),
                        reason: reason.to_string(),
                    }
                })
                .collect();
            report.findings = scan.findings;
            // The worst first, and what no pin answers for is always of the worst.
            let kept = report.findings.len().min(MAX_FINDINGS);
            report.findings_omitted = scan.findings_omitted + report.findings.len() - kept;
            report.findings.truncate(kept);
            report.not_scanned = scan.not_scanned;
            report.declared_tools = scan.declared_tools;
            report.declared_tools_omitted = scan.declared_tools_omitted;
            report.complete = scan.complete;
            (report, Ok(digest))
        }
    }
}

/// Put the answer of the lock into the report, and divide the findings by it.
///
/// The run that writes a pin answers for nothing with it: its findings are what the
/// review of that lock has to read.
fn settle(skill: &mut SkillReport, state: SkillState, just_pinned: bool) {
    let state = match state {
        SkillState::Duplicate => {
            skill.findings.push(duplicate_finding());
            State::Duplicate
        }
        SkillState::Unreadable { .. } => State::Unreadable,
        _ if skill.digest.is_none() => State::Unreadable,
        SkillState::Pinned => State::Pinned,
        SkillState::PinnedExcept(_) => State::PinnedExcept,
        SkillState::Changed(paths) => {
            skill.changed_paths = paths.into_iter().map(changed_path).collect();
            State::Changed
        }
        SkillState::Unpinned | SkillState::Removed => State::Unpinned,
        SkillState::LockNotComparable(_) => State::NotComparable,
    };
    skill.state = state;
    if matches!(state, State::Pinned | State::PinnedExcept) && !just_pinned {
        let all = std::mem::take(&mut skill.findings);
        (skill.acknowledged, skill.findings) = all.into_iter().partition(pin_answers);
    }
    skill
        .findings
        .sort_by_key(|f| std::cmp::Reverse(f.severity));
    skill.max_finding = skill.findings.first().map(|f| f.severity);
    for list in [&mut skill.findings, &mut skill.acknowledged] {
        skill.findings_omitted += list.len().saturating_sub(MAX_FINDINGS);
        list.truncate(MAX_FINDINGS);
    }
}

fn quoted(names: &[String]) -> String {
    let names: Vec<_> = names.iter().map(|n| format!("{n:?}")).collect();
    names.join(", ")
}

fn changed_path(change: PathChange) -> ChangedPath {
    let (path, change) = match change {
        PathChange::Added(p) => (p, Change::Added),
        PathChange::Removed(p) => (p, Change::Removed),
        PathChange::Changed(p) => (p, Change::Changed),
    };
    ChangedPath { path, change }
}

fn now() -> String {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    tokenfuse_core::timefmt::ts_millis_to_rfc3339(since.as_millis() as i64)
}

/// How many lines of one list a person is shown. The report has them all.
const SHOWN: usize = 40;

fn print(report: &Report) {
    say!("Skill scan: {} skill(s)", report.skills.len());
    for skill in &report.skills {
        say!("  {:?}: {}", skill.id, skill.state.as_str());
        if let Some(error) = &skill.error {
            say!("    {}: {}", error.code, error.message);
        }
        let changed = skill.changed_paths.iter().map(|c| {
            let how = match c.change {
                Change::Added => "added",
                Change::Removed => "removed",
                Change::Changed => "changed",
            };
            format!("{how} {:?}", c.path)
        });
        show(changed);
        show(
            skill
                .uncovered
                .iter()
                .map(|u| format!("not in the digest: {:?} ({})", u.path, u.reason)),
        );
        show(skill.findings.iter().map(finding_line));
        if !skill.acknowledged.is_empty() {
            say!(
                "    {} finding(s) the pin answers for",
                skill.acknowledged.len()
            );
        }
        if skill.findings_omitted > 0 {
            say!(
                "    {} more finding(s) are not listed",
                skill.findings_omitted
            );
        }
        if !skill.not_scanned.is_empty() {
            say!(
                "    {} file(s) not read for every shape",
                skill.not_scanned.len()
            );
        }
        offer_a_pin(skill);
    }
    show(
        report
            .not_searched
            .iter()
            .map(|n| format!("not searched: {:?} ({})", n.path, n.reason)),
    );
    let count = |severity: Severity| {
        let all = report.skills.iter().flat_map(|s| &s.findings);
        all.filter(|f| f.severity == severity).count()
    };
    say!("  A scan shows known signs and is no guarantee. A pin is: it holds the reviewed bytes.");
    say!(
        "RESULT: {} critical, {} high, {} medium, {} low, exit {} (fail-on: {})",
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
        report.exit_code,
        report.fail_on
    );
}

fn show(lines: impl ExactSizeIterator<Item = String>) {
    let all = lines.len();
    lines.take(SHOWN).for_each(|line| say!("    {line}"));
    if all > SHOWN {
        say!("    and {} more, in the report", all - SHOWN);
    }
}

fn finding_line(f: &SkillFinding) -> String {
    let place = match (f.path.is_empty(), f.line) {
        (true, _) => String::new(),
        (false, None) => format!(" {:?}", f.path),
        (false, Some(line)) => format!(" {:?} line {line}", f.path),
    };
    format!("[{}] {}{place}: {}", f.severity, f.kind.as_str(), f.message)
}

/// What to put in the lock, for a skill whose review can end in a pin. A finding no pin
/// answers for has to be fixed, so for that skill the line is not offered.
fn offer_a_pin(skill: &SkillReport) {
    let (State::Unpinned | State::Changed, Some(digest)) = (skill.state, skill.digest) else {
        return;
    };
    let unanswerable = skill.findings.iter().filter(|f| !pin_answers(f)).count();
    if unanswerable > 0 {
        warn!(
            "skill-scan: {:?} has {unanswerable} finding(s) no pin answers for: fix them first",
            skill.id
        );
    } else {
        warn!(
            "skill-scan: to accept {:?} after a review, pin digest {digest} (run this again with \
             --lock <file> --write-lock)",
            skill.id
        );
    }
}

/// Run `skill-verify`: the digest of one folder against its pin, and nothing else. 0 is
/// pinned and only that; 1 is anything else the lock can say; 2 is no answer.
pub fn run_verify(args: &[String]) -> i32 {
    match verify(args) {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => refuse("skill-verify", &e),
    }
}

fn verify(args: &[String]) -> Result<bool, String> {
    let (dir, lock) = match args {
        [dir, flag, lock] | [flag, lock, dir] if flag == "--lock" => (dir, lock),
        _ => return Err(VERIFY_USAGE.to_string()),
    };
    if dir.starts_with("--") || lock.is_empty() || dir.is_empty() {
        return Err(VERIFY_USAGE.to_string());
    }
    let dir = Path::new(dir);
    let id = id_of(dir)?;
    let lock = read_lock(Path::new(lock)).map_err(|e| e.to_string())?;
    let digest = digest_folder(dir).map_err(|e| e.to_string())?;
    let hash = digest.digest;
    let mut set = SkillSet::default();
    set.add(&id, digest).map_err(|e| e.to_string())?;
    let state = compare(&lock, &set).remove(&id);
    let refused = |why: String| {
        warn!("skill-verify: {id:?} {why}");
        Ok(false)
    };
    match state {
        Some(SkillState::Pinned) => {
            say!("skill-verify: {id:?} is pinned, {hash}");
            Ok(true)
        }
        Some(SkillState::PinnedExcept(places)) => {
            let places: Vec<_> = places
                .iter()
                .map(|p| format!("{:?}", p.code_and_path().1))
                .collect();
            refused(format!(
                "matches its pin and reaches content no digest holds: {}",
                places.join(", ")
            ))
        }
        Some(SkillState::Changed(paths)) => {
            let named: Vec<_> = paths
                .iter()
                .take(SHOWN)
                .map(|p| format!("{:?}", p.path()))
                .collect();
            refused(format!(
                "changed since it was pinned, {} path(s): {}",
                paths.len(),
                named.join(", ")
            ))
        }
        Some(SkillState::LockNotComparable(says)) => Err(format!(
            "the lock was written as {says:?}, which this build cannot compare"
        )),
        _ => refused(format!("is not in the lock; its digest is {hash}")),
    }
}
