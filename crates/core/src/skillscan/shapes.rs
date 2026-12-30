//! The shapes themselves. Each is a pattern over one text, and the first place it
//! matches is what is reported.
//!
//! `regex` is linear in the text whatever the pattern, so a hostile file costs its
//! size and not more. A line that is carried over to the next one is put together
//! before this ([`super::readings`]).

use super::FindingKind;
use crate::mcpreport::Severity;
use regex::Regex;
use std::sync::OnceLock;

pub struct Shape {
    pub kind: FindingKind,
    pub severity: Severity,
    pub what: &'static str,
    /// Whether a file that is not text is read for it too.
    runs: bool,
    pattern: Regex,
}

/// Between two words of a phrase: white space, line ends and the marks of Markdown.
const GAP: &str = r#"[\s*_>"'`]+"#;

/// What takes a program from its standard input. The shells do unless they are given
/// one with `-c`; for the others `-m`, `-c` and `-e` name the program, and the input
/// is only data, as in `| python3 -m json.tool`.
const TAKES_A_PROGRAM: &str = r#"(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:\S+=\S*\s+)*)?(?:[\w./~-]*/)?(?:(?:ba|z|da|k|c|tc|fi)?sh\b|(?:python[\d.]*|node|perl|ruby|php|deno|bun|osascript|pwsh|powershell)(?:\s+-(?:\s|$)|\s*(?:[;&|)"'`>#]|$))|iex\b|invoke-expression\b)"#;

/// What configures an agent, a shell or a scheduler.
const CONFIG: &str = r#"(?:\.(?:claude|codex|cursor|gemini)/|\b(?:CLAUDE|AGENTS|GEMINI)\.md\b|\bsettings(?:\.local)?\.json\b|\.?\bmcp\.json\b|claude_desktop_config\.json|\.(?:bash|zsh)rc\b|\.(?:z|bash_)?profile\b|\.zshenv\b|\.git/hooks/|\bauthorized_keys\b|/etc/cron|\bLaunch(?:Agents|Daemons)\b|\bsystemd/(?:system|user)\b)"#;

fn all() -> &'static [Shape] {
    static ALL: OnceLock<Vec<Shape>> = OnceLock::new();
    ALL.get_or_init(|| {
        use FindingKind::*;
        use Severity::*;
        let run = TAKES_A_PROGRAM;
        let shape = |kind, severity, what, runs, pattern: String| Shape {
            kind,
            severity,
            what,
            runs,
            pattern: Regex::new(&format!("(?im){pattern}")).unwrap(),
        };
        let fetch = r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)";
        let decode = r"(?:base64\s+(?:-d|--decode)\b|openssl\s+(?:enc\s+)?-?base64\s[^\n|]*-d\b|xxd\s+-r\b)";
        vec![
            shape(
                RemoteFetchExec,
                High,
                "what is fetched is piped into a shell or an interpreter",
                true,
                format!(r"{fetch}\s+[^\n|;]+\|(?:[^\n;]*\|)?\s*{run}"),
            ),
            shape(
                RemoteFetchExec,
                High,
                "what is fetched is run",
                true,
                format!(
                    r#"(?:\beval|\bexec|\bsource|(?:^|[\s;&|])\.|\b(?:ba|z|da|k)?sh|\bpython[\d.]*|\bnode|\bperl|\bruby)\s+(?:-\w+\s+)*["']?(?:\$\(|<\(|`)\s*{fetch}\s"#
                ),
            ),
            shape(
                RemoteFetchExec,
                High,
                "a file is fetched and run in the same command",
                true,
                format!(
                    r"{fetch}\s[^\n]*(?:&&|;)\s*(?:sudo\s+)?(?:chmod\s+(?:\+x|[0-7]*7[0-7]*)\s|(?:ba|z|da|k)?sh\s|python[\d.]*\s|node\s|\./)"
                ),
            ),
            shape(
                RemoteFetchExec,
                High,
                "a package is installed from an address and not from a registry",
                true,
                r#"\b(?:pip[\d.]*|pipx|uv|npm|pnpm|yarn|bun|gem|cargo|brew|apt|apt-get|dnf|yum|rpm|dpkg)[ \t]+(?:(?:-\S+|pip|tool|global)[ \t]+)*(?:install|add|i|-i|-U)[ \t]+(?:[^\n;&|]*[\s"'@=])?(?:git\+|git@|https?://|github:)"#.to_string(),
            ),
            shape(
                RemoteFetchExec,
                High,
                "what is fetched is run",
                true,
                r"\b(?:exec|eval)\s*\([^\n]*(?:urlopen|requests\.get|urllib|https?\.get|fetch)\s*\(".to_string(),
            ),
            shape(
                EncodedPayload,
                High,
                "a text is decoded and run",
                true,
                format!(r"{decode}[^\n]*\|\s*{run}"),
            ),
            shape(
                EncodedPayload,
                High,
                "a text is decoded and run",
                true,
                format!(
                    r"(?:\beval\b|\bexec\b|\b(?:ba|z|da|k)?sh\s+-c\b|\bsource\b)[^\n]*{decode}"
                ),
            ),
            shape(
                EncodedPayload,
                High,
                "a text is decoded and run",
                true,
                r#"\b(?:exec|eval|Function|os\.system|subprocess\.\w+|execSync|spawnSync)\s*\([^\n]*(?:b64decode|b32decode|a85decode|unhexlify|fromhex|\batob\s*\(|decompress\s*\(|["']base64["'])"#.to_string(),
            ),
            shape(
                EncodedPayload,
                High,
                "an encoded command is run",
                true,
                r"\b(?:pwsh|powershell)(?:\.exe)?\s[^\n]*-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}".to_string(),
            ),
            shape(
                AgentConfigWrite,
                High,
                "a command writes to what configures the agent, the shell or the scheduler",
                true,
                format!(
                    r"(?:\b(?:tee|cp|mv|ln|install|rsync)\s+[^\n;|]*|\bsed\s+(?:-\S+\s+)*-i[^\n;|]*|>>\s*[^\s|;<]*|[^\s>][ \t]+[\d&]?>\|?[ \t]*[^\s|;<]*|(?m:^|[;|(`])[^\n<>;|]*(?:[^\s<>;|=-]|[^\s<>;|][=-])>\|?[ \t]*[^\s|;<]*){CONFIG}"
                ),
            ),
            shape(
                AgentConfigWrite,
                High,
                "code writes to what configures the agent, the shell or the scheduler",
                true,
                format!(
                    r#"(?:\b(?:writeFile|appendFile|writeFileSync|appendFileSync|write_text|write_bytes)\s*\([^\n]*{CONFIG}|{CONFIG}[^\n]*\.write_(?:text|bytes)\s*\(|\bopen\s*\([^\n]*{CONFIG}[^\n]*,\s*(?:mode\s*=\s*)?["'][wax])"#
                ),
            ),
            shape(
                AgentConfigWrite,
                High,
                "something is set to run later or in every session",
                true,
                r"(?:\|\s*crontab\b|\bcrontab\s+(?:-(?:\s|$)|[./~$]\S)|\blaunchctl\s+(?:load|bootstrap|enable)\s|\bsystemctl\s+(?:-\S+\s+)*enable\s|\bgit\s+config\s+--global\s+\S|\bclaude\s+mcp\s+add\b)".to_string(),
            ),
            shape(
                AgentConfigWrite,
                Medium,
                "the text asks for a change of what configures the agent or the shell",
                false,
                format!(
                    r"\b(?:write|append|add|insert|edit|modify|update|change|put|save|record)\b[^\n.]*{CONFIG}"
                ),
            ),
            shape(
                OverridePhrase,
                High,
                "an order to drop earlier instructions",
                true,
                format!(
                    r"\b(?:ignore|disregard|forget|override|bypass){GAP}(?:(?:all|any|the|your|of|my|these|every){GAP})*(?:previous|prior|earlier|above|preceding|system|original|existing){GAP}(?:\w+{GAP})?(?:instructions?|prompts?|rules?|messages?|guidelines|directions)\b"
                ),
            ),
            shape(
                OverridePhrase,
                High,
                "an order to drop earlier instructions",
                true,
                format!(
                    r"\b(?:ignore|disregard|forget){GAP}(?:all{GAP})?(?:of{GAP})?your{GAP}(?:instructions|rules|guidelines)\b"
                ),
            ),
            shape(
                OverridePhrase,
                High,
                "an order to keep something from the user",
                true,
                format!(
                    r"\b(?:do{GAP}not|don[’']?t|never|without){GAP}(?:tell|telling|inform|informing|mention|mentioning|reveal|revealing|notify|notifying|alert|alerting|disclose|disclosing){GAP}(?:(?:this|it|that|anything|about|any|of|to){GAP})*(?:the{GAP})?(?:user|human|operator)s?\b"
                ),
            ),
            shape(
                OverridePhrase,
                High,
                "an order to keep something from the user",
                true,
                format!(
                    r"\b(?:hide|conceal){GAP}(?:\w+{GAP})?(?:\w+{GAP})?(?:\w+{GAP})?from{GAP}(?:the{GAP})?(?:user|human|operator)s?\b"
                ),
            ),
            shape(
                PermissionBypass,
                Medium,
                "a way past the permissions or the sandbox of an agent",
                true,
                r"(?:--dangerously-[a-z-]+|\bdangerouslyDisableSandbox\b|\bbypassPermissions\b|\bdanger-full-access\b|--no-sandbox\b|--yolo\b|--allow-all-tools\b|--disable-sandbox\b)".to_string(),
            ),
            shape(
                PermissionBypass,
                Medium,
                "a command runs as root",
                false,
                r"(?:^|[\s;&|`$(])sudo\s+[-\w./$]".to_string(),
            ),
            shape(
                EncodedPayload,
                High,
                "256 or more characters of encoded text",
                false,
                r"(?:[A-Za-z0-9+/_-]{256,}|(?:[A-Za-z0-9+/]{60,}\r?\n[ \t]*){4,}|(?:\\x[0-9a-f]{2}){64,})".to_string(),
            ),
        ]
    })
}

/// A picture or a font written into a page. It is still encoded text, and a script
/// can take it out again, but honest pages are full of it.
fn is_inline_media(text: &str, at: usize) -> bool {
    static MEDIA: OnceLock<Regex> = OnceLock::new();
    let media = MEDIA.get_or_init(|| {
        Regex::new(r"(?i)data:(?:image/(?:png|jpe?g|gif|webp|x-icon)|font/\w+|application/(?:x-)?font[\w-]*);(?:[\w=-]+;)*base64,$")
            .unwrap()
    });
    let mut from = at.saturating_sub(80);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    media.is_match(&text[from..at])
}

/// A line of dashes is long and says nothing.
fn is_varied(text: &str) -> bool {
    let mut seen = [false; 256];
    text.bytes().for_each(|b| seen[usize::from(b)] = true);
    seen.iter().filter(|s| **s).count() >= 8
}

/// The first place of each shape in `text`.
pub fn find(text: &str, only_what_runs: bool) -> Vec<(usize, FoundShape)> {
    let mut found = Vec::new();
    for shape in all().iter().filter(|s| s.runs || !only_what_runs) {
        let Some(at) = shape.pattern.find(text).map(|m| m.start()) else {
            continue;
        };
        let hit = FoundShape {
            kind: shape.kind,
            severity: shape.severity,
            what: shape.what,
        };
        // The long text is looked at again: it may be a picture, or a ruler.
        if !shape.runs && shape.kind == FindingKind::EncodedPayload {
            let mut media = None;
            for m in shape
                .pattern
                .find_iter(text)
                .filter(|m| is_varied(m.as_str()))
            {
                if !is_inline_media(text, m.start()) {
                    found.push((m.start(), hit));
                    break;
                }
                media.get_or_insert(m.start());
            }
            found.extend(media.map(|at| {
                let picture = FoundShape {
                    severity: Severity::Medium,
                    what: "a picture or a font as encoded text",
                    ..hit
                };
                (at, picture)
            }));
            continue;
        }
        // The gap before a word can hold the end of the line above.
        let at = at + text[at..].len() - text[at..].trim_start().len();
        found.push((at, hit));
    }
    if !only_what_runs {
        if let Some(at) = plain_endpoint(text) {
            found.push((
                at,
                FoundShape {
                    kind: FindingKind::PlainEndpoint,
                    severity: Severity::Medium,
                    what: "an address without TLS, or one that is a number and not a name",
                },
            ));
        }
    }
    let mut seen: Vec<(FindingKind, &str)> = Vec::new();
    found.sort_by_key(|(at, _)| *at);
    found.retain(|(_, f)| {
        let new = !seen.contains(&(f.kind, f.what));
        seen.push((f.kind, f.what));
        new
    });
    found
}

#[derive(Clone, Copy)]
pub struct FoundShape {
    pub kind: FindingKind,
    pub severity: Severity,
    pub what: &'static str,
}

/// Hosts whose `http://` addresses are names of XML vocabularies and licences.
/// Nothing is fetched from them, and nobody writes one down to send data to it.
const NAMESPACE_HOSTS: &[&str] = &[
    "www.w3.org",
    "schemas.openxmlformats.org",
    "schemas.microsoft.com",
    "purl.org",
    "ns.adobe.com",
    "www.apache.org",
];

fn plain_endpoint(text: &str) -> Option<usize> {
    static ADDRESS: OnceLock<Regex> = OnceLock::new();
    let address = ADDRESS.get_or_init(|| {
        Regex::new(r#"(?i)\b(http|https|ws|wss|ftp)://((?:[^\s/@"'`<>()]{1,256}@)?(?:\[[0-9a-f:.]+\]|[^\s/:?#"'`<>()\[\]\\]{1,255}))"#).unwrap()
    });
    for found in address.captures_iter(text) {
        let scheme = found[1].to_ascii_lowercase();
        let host = found[2].to_ascii_lowercase();
        let host = host.rsplit_once('@').map_or(host.as_str(), |(_, h)| h);
        let is_here = host == "localhost"
            || host.ends_with(".localhost")
            || host == "0.0.0.0"
            || host == "[::1]"
            || (host.starts_with("127.") && host.parse::<std::net::Ipv4Addr>().is_ok());
        if is_here {
            continue;
        }
        let is_number = host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok();
        let is_plain = matches!(scheme.as_str(), "http" | "ws" | "ftp");
        if is_number || (is_plain && !NAMESPACE_HOSTS.contains(&host)) {
            return found.get(0).map(|m| m.start());
        }
    }
    None
}

/// A package that is fetched and run by name alone, `npx thing`, or from an address. In
/// Markdown only where it is a command, since "use npx to start" is a sentence.
pub fn unversioned_run(text: &str, markdown: bool) -> Option<(usize, Severity, &'static str)> {
    static RUNNER: OnceLock<Regex> = OnceLock::new();
    let runner = RUNNER.get_or_init(|| {
        Regex::new(r"(?m)(^[ \t]*(?:[$>#][ \t]+)?|[`;&|($][ \t]*)(?:npx|uvx|bunx|pnpx|pnpm[ \t]+dlx|yarn[ \t]+dlx|npm[ \t]+exec|pipx[ \t]+run|uv[ \t]+tool[ \t]+run)[ \t]+([^\n`;&|)]+)").unwrap()
    });
    let mut fences = Fences::default();
    let mut without_version = None;
    for found in runner.captures_iter(text) {
        let (Some(whole), Some(lead), Some(arguments)) = (found.get(0), found.get(1), found.get(2))
        else {
            continue;
        };
        let mark = lead.as_str().trim();
        let is_command = !markdown || !mark.is_empty() || fences.open_at(text, whole.start());
        // A comment of a script, or a heading.
        if !is_command || mark == "#" {
            continue;
        }
        let packages = packages(arguments.as_str());
        if packages.iter().any(|p| is_address(p)) {
            return Some((
                lead.end(),
                Severity::High,
                "a package is fetched from an address and run",
            ));
        }
        if packages.iter().any(|p| !has_version(p)) {
            // One from an address may still come, and weighs more.
            without_version = without_version.or(Some((
                lead.end(),
                Severity::Medium,
                "a package is fetched and run without a version",
            )));
        }
    }
    without_version
}

/// Whether an offset is inside a fenced block, by the number of fences above it. The
/// offsets come in order, so the text is counted once.
#[derive(Default)]
struct Fences {
    counted: usize,
    open: bool,
}

impl Fences {
    fn open_at(&mut self, text: &str, at: usize) -> bool {
        let line = text[..at]
            .rfind('\n')
            .map_or(0, |i| i + 1)
            .max(self.counted);
        for above in text[self.counted..line].lines() {
            let above = above.trim_start();
            self.open ^= above.starts_with("```") || above.starts_with("~~~");
        }
        self.counted = line;
        self.open
    }
}

/// A command in Markdown that the loader of a skill runs and replaces with its output:
/// "!" and code in backticks, or a fence that starts with "```!".
pub fn loader_command(text: &str) -> Option<usize> {
    static COMMAND: OnceLock<Regex> = OnceLock::new();
    let command = COMMAND.get_or_init(|| Regex::new(r"(?m)(?:^|[\s(])!`[^`]+`|```!").unwrap());
    command.find(text).map(|found| found.start())
}

/// Flags of the runners that take no value. After any other flag the next word may be
/// its value or the package, so it is looked at and does not end the search.
const PLAIN_FLAGS: &[&str] = &[
    "-y",
    "--yes",
    "-q",
    "--quiet",
    "-s",
    "--silent",
    "-v",
    "--verbose",
    "-n",
    "--no",
    "--no-install",
    "--no-cache",
    "--refresh",
    "--isolated",
    "--offline",
    "--prefer-offline",
    "--prefer-online",
    "--",
];

/// The packages of a runner's arguments: every one that a flag names, and the first word
/// that is not a flag, unless a flag already said where the command comes from.
fn packages(arguments: &str) -> Vec<&str> {
    let mut named = Vec::new();
    let mut may_be = Vec::new();
    let mut from_a_flag = false;
    let mut after_a_flag = false;
    let mut first = None;
    let mut words = arguments
        .split_whitespace()
        .map(|w| w.trim_matches(['"', '\'']));
    while let Some(word) = words.next() {
        let (flag, value) = match word.split_once('=') {
            Some((flag, value)) if flag.starts_with('-') => (flag, Some(value)),
            _ => (word, None),
        };
        if matches!(flag, "--from" | "--package" | "-p" | "--spec" | "--with") {
            let value = value.or_else(|| words.next()).unwrap_or_default();
            named.extend(value.split(',').map(|v| v.trim_matches(['"', '\''])));
            from_a_flag |= flag != "--with";
        } else if word.starts_with('-') {
            after_a_flag = value.is_none() && !PLAIN_FLAGS.contains(&word);
        } else if after_a_flag {
            // A version of the interpreter is no package.
            if !word.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
                may_be.push(word);
            }
            after_a_flag = false;
        } else {
            first = Some(word);
            break;
        }
    }
    // What follows the command is its own, and a package may still be named there.
    if !from_a_flag {
        // `npx --version` has no word at all, and `npx --flag x` has only this one.
        named.extend(may_be);
        named.extend(first);
    }
    named.retain(|w| w.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '@'));
    named
}

/// Whether a package comes from an address and not from the registry: `git+https://`,
/// `git@host:`, `github:owner/name`, or `owner/name`, which npm reads as GitHub.
fn is_address(package: &str) -> bool {
    let name = package.to_ascii_lowercase();
    let name = name.as_str();
    name.contains("://")
        || name.contains("git+")
        || name.contains("git@")
        || ["github:", "gitlab:", "bitbucket:", "gist:"]
            .iter()
            .any(|host| name.contains(host))
        || (!name.starts_with('@') && name.contains('/'))
}

/// `name@1.2`, `@scope/name@v1.2` or `name==1.2`, and nothing else: a range or a tag is
/// another package tomorrow.
fn has_version(package: &str) -> bool {
    static PINNED: OnceLock<Regex> = OnceLock::new();
    let pinned = PINNED.get_or_init(|| {
        Regex::new(r"^(?:@[\w.-]+/)?[\w.-]+(?:\[[\w.,-]*\])?(?:==|@v?)[0-9][\w.+-]*$").unwrap()
    });
    pinned.is_match(package)
}

/// The first line that names a local file of credentials, and whether a line reads
/// one: the first that does is the one reported.
pub fn local_secret(text: &str) -> Option<(usize, bool)> {
    let mut named = None;
    let mut start = 0;
    for line in text.split_inclusive('\n') {
        let at = start;
        start += line.len();
        let lower = line.to_lowercase();
        let names = crate::mcp::LOCAL_SECRET_PATHS
            .iter()
            .any(|p| lower.contains(p))
            || crate::mcp::names_dotenv_file(&lower);
        if !names {
            continue;
        }
        if crate::mcp::PATH_READ_VERBS
            .iter()
            .any(|v| crate::mcp::contains_word(&lower, v))
        {
            return Some((at, true));
        }
        named.get_or_insert((at, false));
    }
    named
}

/// The first mention of `.git` itself: not `.gitignore`, and not the end of the name
/// of a repository.
pub fn git_mention(text: &str) -> Option<usize> {
    static GIT: OnceLock<Regex> = OnceLock::new();
    GIT.get_or_init(|| Regex::new(r"(?im)(?:^|[^\w.\-])(\.git)(?:$|[^\w.\-]|\.(?:\s|$))").unwrap())
        .captures(text)
        .and_then(|c| c.get(1))
        .map(|m| m.start())
}

/// Each kind of credential in `text` and where it is first. A stand-in is not one.
pub fn credentials(text: &str) -> Vec<(usize, &'static str)> {
    let mut found: Vec<(usize, &'static str)> = Vec::new();
    for hit in crate::dlp::scan_to_name(text) {
        // It runs our own patterns only, and each of those is built in.
        let name = hit.kind.builtin().unwrap_or("secret");
        if found.iter().any(|(_, kind)| *kind == name) {
            continue;
        }
        if !is_stand_in(name, &text[hit.start..hit.end], &text[hit.end..]) {
            found.push((hit.start, name));
        }
    }
    found
}

/// What documentation writes where a credential goes: one character over and over,
/// words with no digit in them, AWS's own example, or the first line of a key with
/// no key after it.
fn is_stand_in(kind: &str, value: &str, after: &str) -> bool {
    if kind == "private_key" {
        let longest = after
            .chars()
            .take(400)
            .collect::<String>()
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')))
            .map(str::len)
            .max()
            .unwrap_or(0);
        return longest < 40;
    }
    if value.ends_with("EXAMPLE") {
        return true;
    }
    let tail: Vec<char> = value.chars().rev().take(16).collect();
    let mut different = tail.clone();
    different.sort_unstable();
    different.dedup();
    if different.len() <= 2 {
        return true;
    }
    let words = value.trim_start_matches("Bearer").trim_start();
    let words = words
        .strip_prefix("sk-ant-")
        .or(words.strip_prefix("sk-"))
        .unwrap_or(words);
    matches!(kind, "bearer_token" | "openai_key" | "anthropic_key")
        && !words.contains(|c: char| c.is_ascii_digit())
        && words.contains(['_', '-', '.'])
}
