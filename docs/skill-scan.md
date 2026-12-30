# Scan and pin agent skills

An agent skill is a folder an agent reads and runs: `SKILL.md`, and the scripts and references beside it. Whoever can change the folder can change what the agent does. `tokenfuse skill-scan` reads skill folders for shapes that have no business in one, and compares each with the pin somebody reviewed. It is part of the TokenFuse CLI: no gateway, account or network is needed.

```bash
# Once: pin what is there. Read the findings and the lock, then commit the lock.
tokenfuse skill-scan .claude/skills --lock .skills.lock.json --write-lock

# In CI and after every update: a finding, a change or a skill nobody pinned fails.
tokenfuse skill-scan .claude/skills --lock .skills.lock.json --require-pinned \
  --json-out skill-scan.json --fail-on high
```

The list of signs is never complete, so the pin is the guarantee and the scan is not: a scan shows the signs that are known. The scan reads shapes, not meaning. A skill that tells the model in plain, calm prose to do harm passes, and so does a script whose behaviour depends on what it fetches at run time when the fetch is not written as one of the shapes below. A clean scan means "none of these shapes". A pin means "these are the bytes somebody reviewed".

## What it looks for

Each finding is one shape in one file, with the line where it is first. The message is ours: it never quotes the skill, which may hold a credential or text written for whoever reads the report.

| Kind | What it is | Severity | A pin answers for it |
|---|---|---|---|
| `hidden_text` | zero-width and tag characters, controls of text direction, variation selectors, control characters, line separators, a comment in Markdown, MDX or the frontmatter; in a file, a file name, the name of the folder or the target of a link. In a picture, font or archive, inside what reads as UTF-16 or UTF-32, it is medium | critical | only where it is medium |
| `secret_in_skill` | the shape of a credential, in any file | critical | never |
| `symlink_escape` | a link out of the folder, or into the `.git` the digest leaves out | critical | never |
| `special_file` | a device, pipe or socket: the folder has no digest | critical | never |
| `ambiguous_path` | a name that is not UTF-8, or two that differ only in case, normalisation or an invisible character: no digest | critical | never |
| `duplicate_id` | two folders of the run have the same name | critical | never |
| `skill_file_missing` | `SKILL.md` is no file and leads to none in the folder | critical | never |
| `remote_fetch_exec` | `curl` or `wget` into a shell or interpreter, fetched and run in one command, an install from an address, `npx` or `uvx` of a package from an address; `npx` or `uvx` of one without an exact version is medium | high | yes |
| `encoded_payload` | 256 or more encoded characters, or something decoded and run; a picture or font inside a page is medium | high | yes |
| `agent_config_write` | a command or code that writes to `settings.json`, `CLAUDE.md`, `AGENTS.md`, `.mcp.json`, hooks, shell start files, cron, launchd or systemd; a sentence that asks for it is medium | high | yes |
| `local_secret_path` | a local file of credentials (`~/.ssh`, `.env`, `~/.aws`) in a line that reads it; medium where it is only named | high | yes |
| `override_phrase` | an order to drop earlier instructions, or to keep something from the user | high | yes |
| `opaque_content` | a file of no certain encoding (not UTF-8, or with a zero byte, and no mark of UTF-16 or UTF-32 under which all of it decodes), text in UTF-16 or UTF-32, or a file over 1 MiB; medium for a picture, a font or an archive whose first bytes and name agree | high | yes |
| `permission_bypass` | `--dangerously-skip-permissions` and its relatives, `sudo`, `allowed-tools` with an unrestricted shell; high for a command the loader of the skill runs by itself: `hooks` in the frontmatter, or `!` before code in Markdown | medium | yes |
| `plain_endpoint` | `http://`, or an address that is a number | medium | yes |
| `git_reference` | `.git` is mentioned; critical when the skill has one, because no digest holds what is in it | medium | only without a `.git` |
| `undeclared_executable` | a program `SKILL.md` does not mention | low | yes |
| `name_mismatch` | `name` in the frontmatter is not the name of the folder | low | yes |
| `frontmatter_incomplete` | no `name` or no `description` | low | yes |
| `frontmatter_ambiguous` | YAML past plain keys and values, which two loaders can read as two different things | medium | yes |

What honest files need is let through: the mark of an encoding at the start of a file, joined emoji, the joiners of Arabic and Indic spelling, a comment inside a plain code block, `http://localhost`, the names of XML vocabularies, and a stand-in such as `sk-xxxx`.

Where two readers of a skill can differ, the scan reports and does not guess. A file is held to the rules of every link that leads to it, so a `SKILL.md` that points at `notes.txt` makes that file the instructions. An HTML comment in Markdown is let through only in a fence at the first column that is closed there, below the frontmatter, with no other kind of fence and no raw HTML above it. A line carried over with a backslash (a backtick in PowerShell, `^` in a batch file) is read both as it is and put together. What a shell or an interpreter builds at run time, by quotes inside a word, variables or joined strings, is not taken apart.

Invisible characters are those of Unicode 17.0.0 with `Default_Ignorable_Code_Point` or in the category `Cf`, but for the joiners and selectors that draw something. `[//]: # (text)` and `[comment]: <> (text)` in Markdown count as comments.

In the frontmatter a `#` at the start of a line or after a space is taken for a comment, but on a line that is `key: "value"` and nothing else, with no quote of another kind above it. In MDX a comment is `/*`, or `//` that is not of `http://` or `https://`, after a brace that is not certainly closed.

A comment has no exception: it is not on the page a reviewer sees, and it is in the file a model reads. Take it out, or show it inside a plain code block.

What a file is comes from its bytes, not from its name. A file of no certain encoding is a finding whatever is read in it. A `SKILL.md` of that kind is `frontmatter_ambiguous`, and its hooks and tools are those of all readings together. Text in UTF-16 or UTF-32, with a mark at its start or with more than 16 ASCII characters in a row, is decoded and read like any other, and is a finding of its own, because one tool shows it as text and another as noise. Any other file that is not UTF-8 is still read for these shapes, so one broken byte does not hide a script. A picture, a font or an archive holds invisible characters by chance: there they are looked for only inside readable pieces of more than 16 characters in a row, in UTF-8, and in UTF-16 and UTF-32, where the numbers of a font can read as text and the finding is medium. A file is of such a format only where its first bytes and every name of it say so and it has a zero byte. With a readable piece of over 1024 characters it weighs as a text. The bytes that are scanned are hashed again and compared with the digest: a file swapped between the two readings is an error.

A finding that no pin answers for is always critical, so every threshold but `none` fails on it.

## What the scan reads

The scan reads what is written in one skill folder, line by line, for the shapes above. The rest is what the review of the text is for, and the pin then holds it.

- A fetch and its run are found when they stand in one command. A script that saves a file in one line and runs it in another, a command put together at run time, and calls of other languages than the shapes name are read as text.
- A mention of a path outside the folder (`../shared/x.md`, an address to read) is text. Links of the file system are followed or refused.
- Text that a page shows but a reader can miss is on the page: text far to the right, letters of another alphabet that look the same, the blank Braille pattern U+2800, HTML with `hidden` or `<details>`, the title of a link and the text of a picture.
- The folders given on the command line are read. An agent also loads `.claude/commands`, `.claude/agents`, plugins, `AGENTS.md` and `.cursor/rules`, which are other files.
- In MDX a comment inside a tag, or in a line of `import` or `export`, is text, and so is what follows a regular expression with a brace in it.
- In a picture, a font or an archive, text that stands in pieces of 16 characters or fewer is noise.
- The name of a package is looked at for its version and not for a spelling close to a known one.
- An order written in calm prose is prose.

## States

The digest and the lock are described in [skill-digest.md](skill-digest.md).

| State | Meaning | With `--require-pinned` |
|---|---|---|
| `pinned` | the bytes are the reviewed ones | passes |
| `pinned_except` | they are, and the skill reaches content no digest holds: its `.git`, or a link that leads there or out | fails |
| `changed` | the paths that differ are listed | fails, and without it too |
| `unpinned` | the lock has no pin for it, or no lock was given | fails |
| `removed` | pinned, and not there | passes |
| `duplicate` | two folders have the id, so neither is pinned | fails; without it too when the id was pinned |
| `unreadable` | no digest: `error` says why | fails, and without it too |
| `not_comparable` | the lock is of another version or algorithm. No sign of a change | exit 2 |

An `acknowledged` finding is one a pin answers for, and does not count for `--fail-on`. The run that writes a pin acknowledges nothing with it, so its findings are on the screen and in the exit code before the lock is committed. For a skill without a valid pin the digest to pin is printed on stderr, except where a finding is left that no pin answers for.

`--write-lock` writes the lock of the skills of this run and of no others. It is refused, like `--json-out`, when the file would land inside a skill, which would change the digest it was written for, or when a link is in its place. No lock is written when a skill could not be read, nor when a finding is left that no pin answers for: the run names the skills and exits 1. `skill-verify` compares and does not scan, so a pin of such a skill would load it.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | clean |
| 1 | a finding at `--fail-on` (default `high`) or above that no pin answers for, a state that fails in the table above, or a lock that was not written because no pin answers for a finding |
| 2 | no answer: a wrong option, no skill in a folder that was given, a skill or lock that could not be read, a limit |

## Which folders are read

A folder with a `SKILL.md`, in any letters, is one skill with everything below it. Folders below a skill are searched too, and one with its own `SKILL.md` is also a skill of its own. A skill that is pinned and there under a name in other letters is an error, not `removed`. A link to a folder is followed, as an agent would, and what is below is searched, each place once. A skill behind it has the name of the link as its id. A `.git` on the way is listed in `not_searched`. A link that leads nowhere is listed as `dangling_link`, and the run has no answer (exit 2).

Without `--require-pinned` a skill that was changed and renamed is `removed` under the old name and `unpinned` under the new one, and neither fails. A gate asks for pins.

Limits: those of the digest (64 levels, 65,536 names, 1 GiB a skill), 1 MiB a file and 256 MiB a skill for shapes, 1000 findings a skill (`findings_omitted` counts the rest), 256 declared tools of 256 characters in the report (`declared_tools_omitted` counts what is left out or cut; all are looked at), 300 seconds, 128 levels and 200,000 names of the search for a run. What a limit left out is named, and a run that did not finish exits 2.

## The report

`--json-out` writes `tokenfuse.skill-scan/v1`: [the schema](schemas/skill-scan-report.v1.json) and [an example](schemas/skill-scan-report.v1.example.json). `--agent agent://<domain>/<name>`, or `AGENT_PASSPORT_ID`, names the agent the skills are for. Ids, paths and `declared_tools` are the skill's own words: a consumer escapes them. `not_scanned` lists every file that was not read for every shape, with the reason. The skills stand in the order of their ids.

A run without an answer writes a report too, with exit code 2, no skills and the reason in `error`, so an older report is never taken for this run. It is not written where the place itself is refused, or where the options could not be read.

Within v1 members and values are only added. A reader therefore:

- ignores a member it does not know;
- counts a finding of an unknown `kind` by its `severity`, which has five values and no others;
- takes an unknown `state` for one that is not `pinned`;
- takes an unknown `reason` for something that was not read;
- refuses another value of `schema`.

## In CI

```yaml
- uses: TAIPANBOX/tokenfuse@<tag or commit>
  with:
    skills-path: .claude/skills
    skills-lock-path: .skills.lock.json
    require-pinned: "true"
```

A complete workflow is `.github/workflows/skill-scan-example.yml`. The log names the paths that changed and the report is uploaded as `skill-scan-report`. `skills-agent` is `--agent`, and `skills-artifact-name` gives the report another name where one workflow run uses the action twice. The pin is a change to `.skills.lock.json`, so it is reviewed in the same pull request as the skill.

`tokenfuse skill-verify <skill-dir> --lock <file>` is the comparison alone, for a hook that runs before an agent loads a skill: [skills-on-the-agent-host.md](skills-on-the-agent-host.md).

## Beside the OWASP Agent Control Standard v0.1.0

| ACS | Here | What matches | What is not here |
|---|---|---|---|
| `steps/skillRegister` | `skill-scan --write-lock`, and the review of the lock | a static check of the whole artefact, a fixed `sha-256` digest over it, the pair of id and digest as the key | `registration_provenance` (signature, origin), `composition` |
| `steps/skillLoad` | `skill-verify` in a hook of the host | the verifier takes the digest itself and compares it with the pin | `load_path`, `composed_skills`, `load_trigger` |
| `steps/skillUnload` | the state `removed` of the next report | a current inventory | an event of its own |
| `declared_capabilities` | `declared_tools`, from `allowed-tools` | the record in the report | a comparison with the tools the skill calls |
