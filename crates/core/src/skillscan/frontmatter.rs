//! The four keys of a skill's frontmatter that the scan looks at.
//!
//! Not a YAML parser, and core takes no dependency for one. It reads the top-level
//! keys of the block between the two `---` lines. A key written twice counts both
//! times, because which one a loader keeps depends on the loader. Anything past plain
//! keys and values (a flow mapping, an anchor, a tag, an escape, an odd indent) is
//! reported as ambiguous and not guessed at.

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Frontmatter {
    pub names: Vec<String>,
    pub description: bool,
    pub tools: Vec<String>,
    /// `hooks`: commands the loader runs on events of the session.
    pub hooks: bool,
    /// It holds what this reads in one way and a YAML parser can read in another.
    pub ambiguous: bool,
}

/// What any reading of the file has. Which one a loader takes is not known.
pub fn read_all(texts: &[String]) -> Frontmatter {
    let mut all = Frontmatter {
        ambiguous: texts.len() > 1,
        ..Frontmatter::default()
    };
    for text in texts {
        // One of several starts where it can be read, not where the file does.
        let before = |c: char| c == char::REPLACEMENT_CHARACTER || c.is_whitespace();
        let one = match texts.len() {
            1 => read(text),
            _ => read(text.trim_start_matches(before)),
        };
        all.names.extend(one.names);
        all.description |= one.description;
        all.tools.extend(one.tools);
        all.hooks |= one.hooks;
        all.ambiguous |= one.ambiguous;
    }
    all
}

pub fn read(text: &str) -> Frontmatter {
    let mut out = Frontmatter::default();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines();
    if lines.next().map(str::trim_end) != Some("---") {
        // Some loaders pass over what stands before the first mark.
        out.ambiguous = text.trim_start().starts_with("---");
        return out;
    }
    let mut closed = false;
    let block: Vec<&str> = lines
        .take_while(|l| {
            closed = l.trim_end() == "---";
            !closed
        })
        .collect();
    // YAML ends a line at more characters than this does.
    let ends_a_line = ['\r', '\u{85}', '\u{2028}', '\u{2029}'];
    out.ambiguous = !closed || block.iter().any(|l| l.contains(ends_a_line));
    let mut at = 0;
    while at < block.len() {
        let line = block[at];
        at += 1;
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let plain = |key: &str| {
            !key.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        };
        let Some((key, value)) = line.split_once(':').filter(|(key, value)| {
            plain(key) && (value.is_empty() || value.starts_with([' ', '\t']))
        }) else {
            out.ambiguous = true;
            continue;
        };
        // What stands under a key: indented, or a list at the same indent.
        let below = block[at..]
            .iter()
            .take_while(|l| {
                l.trim().is_empty() || l.starts_with([' ', '\t']) || l.starts_with("- ")
            })
            .count();
        let under = &block[at..at + below];
        at += below;
        let written = value.trim();
        let value = scalar(value);
        let is_there = !value.is_empty() || under.iter().any(|l| !l.trim().is_empty());
        // `allowed_tools` and `Allowed-Tools` are what some loaders take for it.
        match key.to_ascii_lowercase().replace('_', "-").as_str() {
            "name" => {
                let more = under.iter().any(|l| !l.trim().is_empty());
                out.ambiguous |= more || is_more_than_text(written);
                if is_there {
                    out.names.push(value.to_string());
                }
            }
            "description" => out.description |= is_there,
            "allowed-tools" => {
                let list = written
                    .strip_prefix('[')
                    .and_then(|w| w.strip_suffix(']'))
                    .unwrap_or(written);
                out.ambiguous |= is_more_than_text(list) && list != "*";
                out.tools.extend(tools(value));
                for line in under.iter().filter(|l| !l.trim().is_empty()) {
                    let item = line.trim();
                    let item = match item.strip_prefix("- ") {
                        Some(item) => item.trim(),
                        None => {
                            out.ambiguous = true;
                            item
                        }
                    };
                    out.ambiguous |= is_more_than_text(item) && item != "*";
                    out.tools.extend(tools(scalar(item)));
                }
            }
            "hooks" => out.hooks = true,
            _ => {}
        }
    }
    // Written in a way this does not read, the word as a key is enough.
    out.hooks |= out.ambiguous && block.iter().any(|line| names_hooks(line));
    out
}

/// Whether a value is one YAML does not take as it is written.
fn is_more_than_text(value: &str) -> bool {
    value.starts_with(['&', '*', '!', '%', '@', '{', '[', '|', '>', '?', '`'])
        || (value.contains('"') && value.contains('\\'))
}

/// A value without its quotes, its comment or the mark of a block that follows.
fn scalar(value: &str) -> &str {
    let value = value.trim();
    for quote in ['"', '\''] {
        if let Some((inner, _)) = value
            .strip_prefix(quote)
            .and_then(|rest| rest.rsplit_once(quote))
        {
            return inner;
        }
    }
    let value = value.split(" #").next().unwrap_or(value).trim_end();
    if value.starts_with(['|', '>', '#']) {
        ""
    } else {
        value
    }
}

/// Tools are separated by commas or spaces, and a space inside parentheses belongs
/// to the tool: `Bash(git add *), Read`.
fn tools(value: &str) -> Vec<String> {
    let value = value.trim().trim_start_matches('[').trim_end_matches(']');
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut tool = String::new();
    for c in value.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth == 0 && (c == ',' || c.is_whitespace()) {
            out.push(std::mem::take(&mut tool));
        } else {
            tool.push(c);
        }
    }
    out.push(tool);
    out.into_iter()
        .map(|t| t.trim_matches(['"', '\'']).to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Every tool, or a shell with nothing said about which command.
pub fn is_unrestricted(tool: &str) -> bool {
    let tool: String = tool.chars().filter(|c| !c.is_whitespace()).collect();
    matches!(
        tool.as_str(),
        "*" | "Bash"
            | "Bash()"
            | "Bash(*)"
            | "Bash(:*)"
            | "Bash(*:*)"
            | "PowerShell"
            | "PowerShell(*)"
    )
}

fn names_hooks(line: &str) -> bool {
    let line = line.to_ascii_lowercase();
    let explicit = line.trim_start().starts_with('?');
    line.match_indices("hooks").any(|(at, word)| {
        let before = line[..at].chars().next_back();
        let after = line[at + word.len()..].trim_start_matches(['"', '\'', ' ', '\t']);
        !before.is_some_and(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
            && (after.starts_with(':') || explicit && after.is_empty())
    })
}
