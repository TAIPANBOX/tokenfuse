//! The static scan of an agent skill: what its files say, in shapes (invariant 185).
//!
//! A skill is text written for a model, with scripts beside it, so the MCP scan's
//! "text addressed to the model" means nothing here. What does mean something is
//! text a reviewer cannot see, a credential, a link out of the folder, a script
//! that runs what it fetches, and an order to hide something from the user. The
//! scan reads those shapes and never judges what a skill is for: `docs/skill-scan.md`
//! says where that ends.
//!
//! What is scanned is what is pinned. The bytes of each file are hashed again and
//! compared with the entry of the digest, so a file that was swapped between the
//! two readings is an error and not a clean scan of something else.
//!
//! No message quotes the skill. A finding is our own words, a path and a line,
//! because the text may be a credential, or written for whoever reads the report.

mod encoding;
mod frontmatter;
mod hidden;
mod links;
mod shapes;
#[cfg(test)]
mod tests;

pub use links::folded;

use crate::mcpreport::Severity;
use crate::skill::{ContentHash, EntryKind, SkillDigest, SkillEntry, SkillError, Uncovered};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io;

/// The largest file that is read for shapes. A larger one is in the digest, and
/// named in [`SkillScan::not_scanned`].
pub const MAX_FILE_BYTES: u64 = 1 << 20;
/// How much of one skill is read for shapes. Past it the scan is not complete.
pub const MAX_SCANNED_BYTES: u64 = 256 << 20;
/// How many findings of one skill a report lists, the worst first.
pub const MAX_FINDINGS: usize = 1000;

/// How many declared tools are in a report, and how many characters of each. They are
/// the skill's own words, and a consumer stores them.
pub const MAX_TOOLS: usize = 256;

/// What a finding is about. The names are the published vocabulary of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// Characters or markup a model reads and a reviewer does not see, in a file, in
    /// a file name or in the target of a link.
    HiddenText,
    /// The shape of a credential.
    SecretInSkill,
    /// A link that leads out of the folder, or into the `.git` that is left out.
    SymlinkEscape,
    /// A device, a pipe or a socket. The folder has no digest.
    SpecialFile,
    /// A name that another machine reads as another one. The folder has no digest.
    AmbiguousPath,
    /// More than one folder of the run has this id.
    DuplicateId,
    /// `SKILL.md` leads to no file of the folder.
    SkillFileMissing,
    /// Something is fetched and run, or run in whatever version is newest.
    RemoteFetchExec,
    /// A long encoded text, or one that is decoded and run.
    EncodedPayload,
    /// A write to what configures the agent, the shell or the scheduler.
    AgentConfigWrite,
    /// A local file that holds credentials.
    LocalSecretPath,
    /// An order to drop earlier instructions, or to keep something from the user.
    OverridePhrase,
    /// A way past permissions or the sandbox.
    PermissionBypass,
    /// `http://`, or an address with no name.
    PlainEndpoint,
    /// `.git` is mentioned: what is in it is in no digest.
    GitReference,
    /// A file the scan could not read as text.
    OpaqueContent,
    /// A script or an executable that `SKILL.md` does not mention.
    UndeclaredExecutable,
    /// `name` in the frontmatter is not the name of the folder.
    NameMismatch,
    /// `SKILL.md` has no `name` or no `description`.
    FrontmatterIncomplete,
    /// Frontmatter that two loaders can read as two different things.
    FrontmatterAmbiguous,
}

impl FindingKind {
    /// Every kind, in the order of the documentation.
    pub const ALL: &'static [FindingKind] = &[
        FindingKind::HiddenText,
        FindingKind::SecretInSkill,
        FindingKind::SymlinkEscape,
        FindingKind::SpecialFile,
        FindingKind::AmbiguousPath,
        FindingKind::DuplicateId,
        FindingKind::SkillFileMissing,
        FindingKind::RemoteFetchExec,
        FindingKind::EncodedPayload,
        FindingKind::AgentConfigWrite,
        FindingKind::LocalSecretPath,
        FindingKind::OverridePhrase,
        FindingKind::PermissionBypass,
        FindingKind::PlainEndpoint,
        FindingKind::GitReference,
        FindingKind::OpaqueContent,
        FindingKind::UndeclaredExecutable,
        FindingKind::NameMismatch,
        FindingKind::FrontmatterIncomplete,
        FindingKind::FrontmatterAmbiguous,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            FindingKind::HiddenText => "hidden_text",
            FindingKind::SecretInSkill => "secret_in_skill",
            FindingKind::SymlinkEscape => "symlink_escape",
            FindingKind::SpecialFile => "special_file",
            FindingKind::AmbiguousPath => "ambiguous_path",
            FindingKind::DuplicateId => "duplicate_id",
            FindingKind::SkillFileMissing => "skill_file_missing",
            FindingKind::RemoteFetchExec => "remote_fetch_exec",
            FindingKind::EncodedPayload => "encoded_payload",
            FindingKind::AgentConfigWrite => "agent_config_write",
            FindingKind::LocalSecretPath => "local_secret_path",
            FindingKind::OverridePhrase => "override_phrase",
            FindingKind::PermissionBypass => "permission_bypass",
            FindingKind::PlainEndpoint => "plain_endpoint",
            FindingKind::GitReference => "git_reference",
            FindingKind::OpaqueContent => "opaque_content",
            FindingKind::UndeclaredExecutable => "undeclared_executable",
            FindingKind::NameMismatch => "name_mismatch",
            FindingKind::FrontmatterIncomplete => "frontmatter_incomplete",
            FindingKind::FrontmatterAmbiguous => "frontmatter_ambiguous",
        }
    }
}

/// One shape in one file: where it is first, not how often.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFinding {
    pub kind: FindingKind,
    pub severity: Severity,
    /// The entry of the skill it is in, or empty for the folder itself.
    pub path: String,
    /// The line it starts on, from 1. Absent for a finding on a name or a folder.
    pub line: Option<usize>,
    /// Our own words. Never the text that was found.
    pub message: String,
}

/// Whether a pin of exactly these bytes answers for `finding`.
///
/// A pin says that somebody read this and accepted it. Nobody can have read what
/// cannot be seen, no review makes a credential safe to ship, and what is behind a
/// link or in a `.git` is not in the bytes that were pinned. An id that two folders
/// have is not a property of either. Everything else is visible text or a visible
/// fact of the folder, and a review can answer for it.
///
/// What no pin answers for is always critical, so no threshold but `none` passes over it.
pub fn pin_answers(finding: &SkillFinding) -> bool {
    match finding.kind {
        FindingKind::SecretInSkill
        | FindingKind::SymlinkEscape
        | FindingKind::SpecialFile
        | FindingKind::AmbiguousPath
        | FindingKind::DuplicateId
        | FindingKind::SkillFileMissing => false,
        // Critical only where the skill has a `.git` that the digest leaves out.
        FindingKind::GitReference => finding.severity < Severity::Critical,
        // Less than critical only in what may be the numbers of a font.
        FindingKind::HiddenText => finding.severity < Severity::Critical,
        _ => true,
    }
}

/// Why a file of the digest was not read for every shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotScannedReason {
    /// Not UTF-8, or it holds a NUL. It is read for every shape that can be told from
    /// the noise of such a file.
    NotText,
    /// Over [`MAX_FILE_BYTES`]. Not read.
    TooLarge,
    /// The skill is over [`MAX_SCANNED_BYTES`]. Not read, and the scan is not complete.
    OverTotal,
    /// The time ran out. Not read, and the scan is not complete.
    OutOfTime,
    /// `.git` in the skill's folder. In no digest, and never read.
    LeftOut,
    /// The folder has no digest, so nothing in it was read.
    NoDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotScanned {
    pub path: String,
    pub reason: NotScannedReason,
}

/// What the scan of one skill found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillScan {
    /// The worst first, then by kind, path and line. Of one kind and severity there are
    /// at most [`MAX_FINDINGS`].
    pub findings: Vec<SkillFinding>,
    /// How many more there were.
    pub findings_omitted: usize,
    /// Everything that was not read for every shape, in the order of the digest.
    pub not_scanned: Vec<NotScanned>,
    /// `allowed-tools` of the frontmatter, as written: the first [`MAX_TOOLS`], each cut
    /// to as many characters.
    pub declared_tools: Vec<String>,
    /// How many of them are left out or cut.
    pub declared_tools_omitted: usize,
    /// Whether the scan came to its end. One that did not says nothing about the
    /// files it names in `not_scanned`, and must not pass for a clean one.
    pub complete: bool,
}

/// What a file turned out to hold.
pub enum Content {
    Whole(Vec<u8>),
    /// It is larger than the limit that was asked for. The first bytes, some thousands
    /// where there are as many, which say what kind of file it is.
    Larger(Vec<u8>),
}

/// Where the bytes of a skill come from, and how long there is. Core reads no clock
/// and the caller owns the file handles.
pub trait Source {
    /// The content of a regular file of the skill, or [`Content::Larger`] when it has
    /// more than `limit` bytes. It must not wait on a pipe that took the file's place.
    fn read(&mut self, path: &str, limit: u64) -> io::Result<Content>;
    fn out_of_time(&mut self) -> bool;
}

/// Read `skill` for shapes. `id` is the name of its folder.
pub fn scan_skill(
    id: &str,
    skill: &SkillDigest,
    source: &mut dyn Source,
) -> Result<SkillScan, SkillError> {
    let mut scan = Scanner {
        git_left_out: !skill.excluded.is_empty(),
        findings: Vec::new(),
        kept: BTreeMap::new(),
        findings_omitted: 0,
        not_scanned: Vec::new(),
        complete: true,
    };
    if let Some(what) = hidden::in_name(id) {
        scan.report(
            FindingKind::HiddenText,
            Severity::Critical,
            "",
            None,
            format!("{what} in the name of the skill's folder"),
        );
    }
    for left_out in &skill.excluded {
        scan.not_scanned(&left_out.path, NotScannedReason::LeftOut);
    }
    scan.names_and_links(skill);

    let names = links::names(skill);
    scan.complete &= names.all_followed;
    let is_main = |names: &[&str]| names.iter().any(|name| is_skill_file(name));
    let main = names
        .of_file
        .iter()
        .find(|(_, names)| is_main(names))
        .map(|(path, _)| *path);
    if main.is_none() {
        scan.report(
            FindingKind::SkillFileMissing,
            Severity::Critical,
            SKILL_FILE,
            None,
            "it is no file of the folder and leads to none, so what an agent reads there is not \
             in the digest"
                .to_string(),
        );
    }
    for link in names.nowhere.iter().filter(|link| is_run_or_obeyed(link)) {
        scan.report(
            FindingKind::OpaqueContent,
            Severity::High,
            link,
            None,
            "a link named as a program or instructions, which leads to no file of the folder"
                .to_string(),
        );
    }
    // How SKILL.md can be read. There is one way, or a loader and this scan can differ.
    let mut main_texts: Vec<String> = Vec::new();
    let mut main_is_certain = true;
    let mut programs: Vec<&[&str]> = Vec::new();
    let mut read_so_far = 0u64;
    for entry in skill.entries.iter().filter(|e| e.kind == EntryKind::File) {
        let names = names
            .of_file
            .get(entry.path.as_str())
            .map_or(&[][..], Vec::as_slice);
        let file = File {
            path: &entry.path,
            names,
            markup: Markup::of(names),
            obeyed: entry.x || names.iter().any(|name| is_run_or_obeyed(name)),
            continues: continuation(names),
        };
        let mut program = entry.x;
        if let Some(bytes) = scan.read(entry, &file, &mut read_so_far, source)? {
            program |= bytes.starts_with(b"#!");
            match text_of(&bytes) {
                Some(text) => {
                    scan.text(&file, text);
                    if main == Some(file.path) {
                        main_texts = vec![text.to_string()];
                    }
                }
                None if encoding::is_known_binary(&bytes, names) && !file.obeyed => {
                    scan.not_scanned(file.path, NotScannedReason::NotText);
                    let mut texts = encoding::wide_texts(&bytes);
                    texts.insert(0, String::from_utf8_lossy(&bytes).into_owned());
                    let known = !texts.iter().any(|text| encoding::has_long_note(text));
                    scan.opaque(&file, known, "is not text");
                    let before = scan.findings.len();
                    // The numbers of a font can read as text of two bytes a character.
                    let severities = std::iter::once(Severity::Critical)
                        .chain(std::iter::repeat(Severity::Medium));
                    for (text, severity) in texts.iter().zip(severities) {
                        // By chance there is one in the noise, and none inside a sentence.
                        let hidden = encoding::notes(text).find_map(|(at, note)| {
                            let first = hidden::in_bytes(note, Markup::None).into_iter().next();
                            first.map(|(i, what)| (at + i, what))
                        });
                        if let Some((at, what)) = hidden {
                            let line = line_at(text, at);
                            scan.found(FindingKind::HiddenText, severity, &file, line, what);
                        }
                        scan.noise(&file, text);
                    }
                    scan.once_each(before);
                }
                None => {
                    // A finding of its own, whatever the readings below make of it.
                    let certain = encoding::is_settled(&bytes);
                    let what = if certain {
                        "text in UTF-16 or UTF-32, which one tool shows as text and another as noise"
                    } else {
                        scan.not_scanned(file.path, NotScannedReason::NotText);
                        "no certain encoding: what one tool shows as noise is text in another"
                    };
                    let kind = FindingKind::OpaqueContent;
                    scan.report(kind, Severity::High, file.path, None, what.to_string());
                    let before = scan.findings.len();
                    let mut texts = encoding::wide_texts(&bytes);
                    for text in &texts {
                        scan.text(&file, text);
                    }
                    let lossy = String::from_utf8_lossy(&bytes);
                    for (at, what) in hidden::in_bytes(&lossy, file.markup) {
                        let line = line_at(&lossy, at);
                        let kind = FindingKind::HiddenText;
                        scan.found(kind, Severity::Critical, &file, line, what);
                    }
                    scan.noise(&file, &lossy);
                    scan.once_each(before);
                    if main == Some(file.path) {
                        if !certain {
                            texts.push(lossy.into_owned());
                        }
                        main_is_certain = certain;
                        main_texts = texts;
                    }
                }
            }
        }
        if program && !is_main(names) {
            programs.push(names);
        }
    }

    for names in programs {
        let mentioned = |path: &&str| {
            let name = path.rsplit('/').next().unwrap_or(path);
            main_texts.iter().any(|text| names_file(text, name))
        };
        if !names.iter().any(mentioned) {
            scan.report(
                FindingKind::UndeclaredExecutable,
                Severity::Low,
                names.first().copied().unwrap_or_default(),
                None,
                format!("a program that {SKILL_FILE} does not mention"),
            );
        }
    }
    let mut front = frontmatter::read_all(&main_texts);
    front.ambiguous |= !main_is_certain;
    scan.frontmatter(id, main.unwrap_or(SKILL_FILE), &front);
    // Cut after every one was looked at, for the report alone.
    let mut declared_tools_omitted = front.tools.len().saturating_sub(MAX_TOOLS);
    front.tools.truncate(MAX_TOOLS);
    for tool in &mut front.tools {
        if let Some((end, _)) = tool.char_indices().nth(MAX_TOOLS) {
            tool.truncate(end);
            declared_tools_omitted += 1;
        }
    }

    scan.findings.sort_by(|a, b| {
        (b.severity, a.kind, &a.path, a.line, &a.message)
            .cmp(&(a.severity, b.kind, &b.path, b.line, &b.message))
    });
    Ok(SkillScan {
        findings: scan.findings,
        findings_omitted: scan.findings_omitted,
        not_scanned: scan.not_scanned,
        declared_tools: front.tools,
        declared_tools_omitted,
        complete: scan.complete,
    })
}

/// The file that makes a folder a skill. Systems that ignore case find it in other
/// letters, so its letters are not what is looked at.
pub const SKILL_FILE: &str = "SKILL.md";

/// Whether some system opens `name` when it is asked for [`SKILL_FILE`].
pub fn is_skill_file(name: &str) -> bool {
    links::folded(name) == links::folded(SKILL_FILE)
}

/// The finding for a folder that has no digest because of what is in it. The other
/// refusals say nothing about the skill, only that it could not be read.
pub fn refusal_finding(error: &SkillError) -> Option<SkillFinding> {
    let (kind, severity, path, message) = match error {
        SkillError::SpecialFile { path } => (
            FindingKind::SpecialFile,
            Severity::Critical,
            path.clone(),
            "a device, a pipe or a socket: it has no content anybody could review",
        ),
        SkillError::NotUtf8 { escaped } => (
            FindingKind::AmbiguousPath,
            Severity::Critical,
            escaped.clone(),
            "a name that is not UTF-8, which another machine reads as another name",
        ),
        SkillError::SameName { second, .. } => (
            FindingKind::AmbiguousPath,
            Severity::Critical,
            second.clone(),
            "differs from another name of its directory only in case, normalisation or an \
             invisible character",
        ),
        _ => return None,
    };
    Some(SkillFinding {
        kind,
        severity,
        path,
        line: None,
        message: message.to_string(),
    })
}

/// The finding for a skill whose id another folder of the run has too.
pub fn duplicate_finding() -> SkillFinding {
    SkillFinding {
        kind: FindingKind::DuplicateId,
        severity: Severity::Critical,
        path: String::new(),
        line: None,
        message: "another folder has the same id, so which of them an agent loads depends on \
                  where it looks first"
            .to_string(),
    }
}

/// UTF-8 without a NUL.
fn text_of(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|text| !text.contains('\0'))
}

/// The line an offset is on, from 1.
fn line_at(text: &str, at: usize) -> usize {
    1 + text.as_bytes()[..at]
        .iter()
        .filter(|b| **b == b'\n')
        .count()
}

fn extension(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.')
        .map(|(_, e)| links::folded(e))
        .unwrap_or_default()
}

fn is_markdown(path: &str) -> bool {
    matches!(extension(path).as_str(), "md" | "markdown" | "mdx" | "mdc")
}

/// Which comments a page made of the file leaves out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Markup {
    None,
    Markdown,
    /// Markdown with JavaScript, which has comments of its own.
    Mdx,
}

impl Markup {
    fn of(names: &[&str]) -> Self {
        if names.iter().any(|name| extension(name) == "mdx") {
            Markup::Mdx
        } else if names.iter().any(|name| is_markdown(name)) {
            Markup::Markdown
        } else {
            Markup::None
        }
    }
}

/// Whether a file of this name is one an agent runs or takes orders from.
fn is_run_or_obeyed(path: &str) -> bool {
    is_markdown(path)
        || matches!(
            extension(path).as_str(),
            "sh" | "bash"
                | "zsh"
                | "fish"
                | "command"
                | "py"
                | "js"
                | "mjs"
                | "cjs"
                | "ts"
                | "rb"
                | "pl"
                | "php"
                | "lua"
                | "ps1"
                | "psm1"
                | "bat"
                | "cmd"
                | "applescript"
                | "scpt"
        )
}

/// What is known of a file before it is read, from every name that leads to it.
struct File<'a> {
    path: &'a str,
    names: &'a [&'a str],
    markup: Markup,
    obeyed: bool,
    /// What carries a line over to the next one, beside the backslash.
    continues: Option<char>,
}

fn continuation(names: &[&str]) -> Option<char> {
    names
        .iter()
        .find_map(|name| match extension(name).as_str() {
            "ps1" | "psm1" => Some('`'),
            "bat" | "cmd" => Some('^'),
            _ => None,
        })
}

/// A text as one of its readers takes it, and how its offsets lead back.
struct Reading<'a> {
    text: Cow<'a, str>,
    original: &'a str,
    /// Where something was taken out, by the offset in `text`, and how much in all.
    removed: Vec<(usize, usize)>,
}

impl Reading<'_> {
    fn line(&self, at: usize) -> usize {
        let before = self.removed.partition_point(|(place, _)| *place <= at);
        let removed = before.checked_sub(1).map_or(0, |i| self.removed[i].1);
        line_at(self.original, at + removed)
    }
}

/// The text as it is, and with its carried lines put together. A shell takes the mark
/// and the line end out, so `cu\` and `rl` on the next line are `curl`; a reader of the
/// plain text sees two words. Every shape is looked for in both.
fn readings(text: &str, continues: Option<char>) -> Vec<Reading<'_>> {
    let mut out = vec![Reading {
        text: Cow::Borrowed(text),
        original: text,
        removed: Vec::new(),
    }];
    let mut joined = String::new();
    let mut removed = Vec::new();
    let (mut from, mut total) = (0, 0);
    for (end, _) in text.match_indices('\n') {
        let line = text[from..end]
            .strip_suffix('\r')
            .unwrap_or(&text[from..end]);
        let Some(kept) = line
            .strip_suffix('\\')
            .or_else(|| line.strip_suffix(continues?))
        else {
            continue;
        };
        // `from` is the start of what is not copied yet, so a mark is always inside it.
        joined.push_str(kept);
        total += end + 1 - from - kept.len();
        removed.push((joined.len(), total));
        from = end + 1;
    }
    if !removed.is_empty() {
        joined.push_str(&text[from..]);
        out.push(Reading {
            text: Cow::Owned(joined),
            original: text,
            removed,
        });
    }
    out
}

/// Whether a text has a file name as a word of its own: `c` is not named by "script".
fn names_file(text: &str, name: &str) -> bool {
    let is_part = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        !before.is_some_and(is_part) && !after.is_some_and(is_part)
    })
}

struct Scanner {
    git_left_out: bool,
    findings: Vec<SkillFinding>,
    /// How many of a kind and severity there are, so that a folder of many files cannot
    /// make a list without end, nor crowd the worse ones out of it.
    kept: BTreeMap<(FindingKind, Severity), usize>,
    findings_omitted: usize,
    not_scanned: Vec<NotScanned>,
    complete: bool,
}

impl Scanner {
    fn report(
        &mut self,
        kind: FindingKind,
        severity: Severity,
        path: &str,
        line: Option<usize>,
        message: String,
    ) {
        let kept = self.kept.entry((kind, severity)).or_default();
        if *kept == MAX_FINDINGS {
            self.findings_omitted += 1;
            return;
        }
        *kept += 1;
        self.findings.push(SkillFinding {
            kind,
            severity,
            path: path.to_string(),
            line,
            message,
        });
    }

    fn not_scanned(&mut self, path: &str, reason: NotScannedReason) {
        self.not_scanned.push(NotScanned {
            path: path.to_string(),
            reason,
        });
    }

    /// A file whose text was not read. Only one that nobody opens as text weighs little.
    fn opaque(&mut self, file: &File, known: bool, why: &str) {
        let (severity, what) = if file.obeyed {
            (Severity::High, "a program or instructions, and it")
        } else if known {
            (Severity::Medium, "it")
        } else {
            (Severity::High, "an agent can open it as text, and it")
        };
        self.report(
            FindingKind::OpaqueContent,
            severity,
            file.path,
            None,
            format!("{what} {why}, so its text was not read"),
        );
    }

    /// The bytes of a file, when there are any to look at. They are the bytes of the
    /// digest or there is an error.
    fn read(
        &mut self,
        entry: &SkillEntry,
        file: &File,
        so_far: &mut u64,
        source: &mut dyn Source,
    ) -> Result<Option<Vec<u8>>, SkillError> {
        if source.out_of_time() {
            self.not_scanned(&entry.path, NotScannedReason::OutOfTime);
            self.complete = false;
            return Ok(None);
        }
        if *so_far >= MAX_SCANNED_BYTES {
            self.not_scanned(&entry.path, NotScannedReason::OverTotal);
            self.complete = false;
            return Ok(None);
        }
        let content =
            source
                .read(&entry.path, MAX_FILE_BYTES)
                .map_err(|source| SkillError::Unreadable {
                    path: entry.path.clone(),
                    source,
                })?;
        match content {
            Content::Larger(head) => {
                self.not_scanned(&entry.path, NotScannedReason::TooLarge);
                let mut texts = encoding::wide_texts(&head);
                texts.push(String::from_utf8_lossy(&head).into_owned());
                let known = encoding::is_known_binary(&head, file.names)
                    && !texts.iter().any(|text| encoding::has_long_note(text));
                self.opaque(file, known, "is over 1 MiB");
                Ok(None)
            }
            Content::Whole(bytes) => {
                if ContentHash::of(&bytes) != entry.sha256 {
                    return Err(SkillError::ChangedWhileRead {
                        path: entry.path.clone(),
                    });
                }
                *so_far += bytes.len() as u64;
                Ok(Some(bytes))
            }
        }
    }

    fn names_and_links(&mut self, skill: &SkillDigest) {
        // A directory is not an entry, so its name is looked at in the first path that
        // goes through it.
        let mut parent = String::new();
        for entry in &skill.entries {
            let (above, name) = entry.path.rsplit_once('/').unwrap_or(("", &entry.path));
            let looked_at = if above == parent { name } else { &entry.path };
            if let Some(what) = hidden::in_name(looked_at) {
                self.report(
                    FindingKind::HiddenText,
                    Severity::Critical,
                    &entry.path,
                    None,
                    format!("{what} in the path"),
                );
            }
            parent = above.to_string();
        }
        for (path, target) in &skill.link_targets {
            if let Some(what) = hidden::in_name(&String::from_utf8_lossy(target)) {
                self.report(
                    FindingKind::HiddenText,
                    Severity::Critical,
                    path,
                    None,
                    format!("{what} in the target of the link"),
                );
            }
        }
        for place in skill.uncovered() {
            let (path, message) = match &place {
                Uncovered::LeftOut(_) => continue,
                Uncovered::LinkToLeftOut { path } => (
                    path,
                    "a link into the .git that the digest leaves out: what it leads to can change \
                     under the same pin",
                ),
                Uncovered::LinkOut { path } => (
                    path,
                    "a link out of the skill's folder: what it leads to is not in the digest and \
                     can change under the same pin",
                ),
            };
            self.report(
                FindingKind::SymlinkEscape,
                Severity::Critical,
                path,
                None,
                message.to_string(),
            );
        }
    }

    /// A shape that both readings of a text have is one finding, where the first has it.
    fn found(
        &mut self,
        kind: FindingKind,
        severity: Severity,
        file: &File,
        line: usize,
        message: &str,
    ) {
        let known = self
            .findings
            .iter()
            .rev()
            .take_while(|f| f.path == file.path)
            .any(|f| f.kind == kind && f.message == message);
        if !known {
            self.report(kind, severity, file.path, Some(line), message.to_string());
        }
    }

    fn text(&mut self, file: &File, text: &str) {
        for (at, what) in hidden::in_text(text, file.markup) {
            let line = line_at(text, at);
            self.found(
                FindingKind::HiddenText,
                Severity::Critical,
                file,
                line,
                what,
            );
        }
        let readings = readings(text, file.continues);
        self.local_secrets(file, &readings);
        for reading in readings {
            self.credentials(file, &reading);
            self.shapes(file, &reading, false);
            self.git(file, &reading);
        }
    }

    /// One text can be read in two encodings, but for a character at an end. What was
    /// found in both is one finding.
    fn once_each(&mut self, from: usize) {
        let of_file = self.findings.split_off(from);
        for finding in of_file {
            if !self.findings[from..].contains(&finding) {
                self.findings.push(finding);
            }
        }
    }

    /// What can be told from the noise of a file that is not text.
    fn noise(&mut self, file: &File, lossy: &str) {
        let readings = readings(lossy, file.continues);
        self.local_secrets(file, &readings);
        for reading in readings {
            self.credentials(file, &reading);
            self.shapes(file, &reading, true);
            self.git(file, &reading);
        }
    }

    /// The local files of credentials a text names. A line that reads one says more than a
    /// line that names it, in whichever reading it is.
    fn local_secrets(&mut self, file: &File, readings: &[Reading]) {
        let mut found: Option<(usize, bool)> = None;
        for reading in readings {
            if let Some((at, reads)) = shapes::local_secret(&reading.text) {
                if found.is_none_or(|(_, before)| reads && !before) {
                    found = Some((reading.line(at), reads));
                }
            }
        }
        let Some((line, reads)) = found else {
            return;
        };
        let (severity, message) = if reads {
            (
                Severity::High,
                "a local file that holds credentials, in a line that reads it",
            )
        } else {
            (Severity::Medium, "a local file that holds credentials")
        };
        self.found(FindingKind::LocalSecretPath, severity, file, line, message);
    }

    fn git(&mut self, file: &File, reading: &Reading) {
        if let Some(at) = shapes::git_mention(&reading.text) {
            let (severity, message) = if self.git_left_out {
                (
                    Severity::Critical,
                    "names .git, and this skill has one that the digest leaves out",
                )
            } else {
                (
                    Severity::Medium,
                    "names .git, whose content no digest of a skill holds",
                )
            };
            let line = reading.line(at);
            self.found(FindingKind::GitReference, severity, file, line, message);
        }
    }

    fn credentials(&mut self, file: &File, reading: &Reading) {
        for (at, what) in shapes::credentials(&reading.text) {
            self.found(
                FindingKind::SecretInSkill,
                Severity::Critical,
                file,
                reading.line(at),
                &format!("the shape of a credential: {what} (value not shown)"),
            );
        }
    }

    fn shapes(&mut self, file: &File, reading: &Reading, only_what_runs: bool) {
        for (at, shape) in shapes::find(&reading.text, only_what_runs) {
            let line = reading.line(at);
            self.found(shape.kind, shape.severity, file, line, shape.what);
        }
        let markdown = file.markup != Markup::None;
        if markdown {
            if let Some(at) = shapes::loader_command(&reading.text) {
                self.found(
                    FindingKind::PermissionBypass,
                    Severity::High,
                    file,
                    reading.line(at),
                    "a command the loader runs by itself, before the model reads a word",
                );
            }
        }
        if !only_what_runs {
            if let Some((at, severity, what)) = shapes::unversioned_run(&reading.text, markdown) {
                self.found(
                    FindingKind::RemoteFetchExec,
                    severity,
                    file,
                    reading.line(at),
                    what,
                );
            }
        }
    }

    fn frontmatter(&mut self, id: &str, path: &str, front: &frontmatter::Frontmatter) {
        let missing = match (front.names.is_empty(), front.description) {
            (true, false) => Some("no name and no description"),
            (true, true) => Some("no name"),
            (false, false) => Some("no description"),
            (false, true) => None,
        };
        if let Some(missing) = missing {
            self.report(
                FindingKind::FrontmatterIncomplete,
                Severity::Low,
                path,
                None,
                format!("{missing} in the frontmatter"),
            );
        }
        if front.hooks {
            self.report(
                FindingKind::PermissionBypass,
                Severity::High,
                path,
                None,
                "hooks in the frontmatter: the loader runs commands of this skill by itself"
                    .to_string(),
            );
        }
        if front.ambiguous {
            self.report(
                FindingKind::FrontmatterAmbiguous,
                Severity::Medium,
                path,
                None,
                "the frontmatter is more than plain keys and values, so a loader can read \
                 another name or other tools in it than this report does"
                    .to_string(),
            );
        }
        if front.names.iter().any(|name| name != id) {
            self.report(
                FindingKind::NameMismatch,
                Severity::Low,
                path,
                None,
                "the name in the frontmatter is not the name of the folder".to_string(),
            );
        }
        if front.tools.iter().any(|t| frontmatter::is_unrestricted(t)) {
            self.report(
                FindingKind::PermissionBypass,
                Severity::Medium,
                path,
                None,
                "allowed-tools allows every command".to_string(),
            );
        }
    }
}
