# The digest of a skill folder

An agent skill is a folder: `SKILL.md`, and the scripts, references and assets beside it. TokenFuse pins it by one
SHA-256 over all of them. This page is the canonical form, version 1. `crates/core/testdata/skill-digest-vectors.json`
holds the same rule as examples: a tree, every entry with the bytes it adds in hex, and the digest. An implementation in
another language is right when it reproduces that file: the `entries`, `excluded`, `digest` and `uncovered` of each vector,
the `error` of each refusal, and the text of the lock.

## What is hashed

```text
digest = hex(sha256(domain || frame(entry 1) || frame(entry 2) || ...))
domain = "tokenfuse.skill.digest.v1"
frame  = type (1 byte) || length of path (8 bytes, unsigned, little-endian) || path || x (1 byte) || sha256(content) (32 bytes)
```

Entries stand in the byte order of their whole relative path. That is not the order of a walk that sorts each directory
by itself: `a-b`, `a.txt`, `a/b`, `a0` is right.

| Entry | type | x | content |
|---|---|---|---|
| a regular file | `f` | `x` if its owner may execute it, otherwise `-` | its bytes |
| a symbolic link | `l` | `-` | the text of its target, as stored |
| a directory with nothing in it | `d` | `-` | nothing |

- A path is relative to the skill's folder, in UTF-8, with `/` between names. It is hashed as the file system spells it:
  nothing is escaped, normalised or put in one case.
- A directory with something in it is not an entry. The paths below it say that it is there.
- An empty directory counts. git does not carry one, so a pin of such a folder fails after a checkout and names the
  directory. Remove it, or put a file in it, before the pin.
- A link is never followed. **What it points at is not in the digest** of the link. Inside the folder it is an entry of
  its own; outside it nothing pins it.
- A hard link is a file like any other: its bytes are in the digest, and nothing says that they are shared.
- The skill's folder itself may be given through a link. The folder that is read is the one that was opened.
- Of the mode only the owner's execute bit is in the digest. Setuid, setgid, sticky, the bits of group and others, the
  owner, times, access lists and extended attributes are not.

One thing is left out: a directory or a file named exactly `.git`, directly in the skill's folder. It is reported beside
the digest. A link of that name is an entry, and so is a `.git` further down. `.DS_Store` and everything else counts,
because a name that is left out is a place where content can change without the pin seeing it.

## What the digest does not cover

A pin is read as "these are the bytes somebody reviewed". Three things a skill can reach are not among them, and they
are listed beside the digest:

| Name | What it is |
|---|---|
| `left_out` | the `.git` in the skill's folder, when it is there |
| `link_to_left_out` | a link that ends in that `.git` |
| `link_out` | a link that ends outside the folder: an absolute target, too many steps up, or a link that goes round in a circle |

Each link is walked by its text, the links in the byte order of their paths. Start with no position, and with the names
of the link's own path as the names ahead. Take the next name:

- an empty name or `.` is passed over;
- `..` gives up the last name of the position, and with none to give up the link is `link_out`;
- any other name is added to the position as its key (see "When two names are one"). If the position is now the path of a
  link, compared by keys, one more link is followed. It is `link_out` when that target is absolute or is not UTF-8, or when
  this is the 41st link followed. Otherwise the name is taken back off the position, and the names of the target go in
  front of the names ahead. If the position is now `.git` alone, and no entry other than a link stands at or below a name
  with that key, the link is `link_to_left_out` at once, whatever follows.

A name that is not there counts as a directory: it can come later, and the digest would be the same. When no name is ahead,
the link stays inside. Every name that is put ahead counts as a step, the empty ones too, over all links of the folder
together. Once the count is past 1,000,000, a link that still has a name to take is `link_out`.

A skill with any of these whose digest matches is in a state of its own, **pinned except** for what is listed. It is not
a pinned skill.

## What has no digest

There is no digest of a part. Each of these is an error with a code and the path.

| Code | When |
|---|---|
| `unreadable` | an entry could not be listed, opened or read |
| `special_file` | a pipe, a socket or a device |
| `ambiguous_path` | a name that is not UTF-8, or two names in one directory that differ only in case, in Unicode normalisation or in an invisible character (zero-width characters, joiners, controls of writing direction) |
| `changed_while_read` | the size or the times of a file moved between its opening and its last byte, or those of a directory between its listing and its last entry |
| `too_large` | more than 64 names in one path, 1024 bytes in one path, 65,536 names in the folder, or 1 GiB of content |
| `unsupported_platform` | not Linux on x86_64 or aarch64, and not macOS |

When more than one refusal applies, which one is reported is not part of the form.

The names that are counted are those of files, links and directories, and the `.git` that is left out. The content is the
bytes of files and the targets of links.

A folder keeps its digest on another machine as long as it arrives the same. Four things change it on the way: git with
`core.autocrlf` rewrites line endings, a file system without an execute bit loses it, and a copy may leave out empty
directories or follow links. A file system may also rewrite names: HFS+ stores an accent as a character of its
own, and a path is hashed as the file system spells it. Each shows as a change that names the paths.

### When two names are one

`key(name) = NFD(fold(NFD(name without its invisible characters)))`, and two names are one when their keys are equal. The
invisible characters are U+200B to U+200F, U+202A to U+202E, U+2060 to U+206F and U+FEFF. `fold` takes each character to its
full lower-case mapping, each result to its full upper-case mapping, and each of those to its full lower-case mapping again,
with no condition of context or language. NFD is that of Unicode 17, which `crates/core/src/skill/nfd.txt` holds as data.
The key of an ASCII name is its lower case. This decides what is refused and where a link leads, and never a digest. An
implementation on a later Unicode may take more names for one.

## The lock

`.skills.lock.json` is what somebody reviewed:

```json
{
  "schema": "tokenfuse.skill-lock/v1",
  "algorithm": "sha256",
  "version": 1,
  "skills": {
    "pdf-forms": {
      "digest": "<64 hex digits>",
      "excluded": [],
      "files": [
        {"path": "SKILL.md", "type": "file", "sha256": "<64 hex digits>", "x": false},
        {"path": "scripts/fill.sh", "type": "file", "sha256": "<64 hex digits>", "x": true}
      ]
    }
  }
}
```

`type` is `file`, `link` or `dir`. `excluded` is what was left out at the review: nothing, or
`{"path": ".git", "type": "dir"}` (or `file`). It is no part of the digest. A `.git` that is there now and is not in this
list, or is of the other type, is a change of the skill, named by its path; one that is gone is not. A skill's id is the name of its folder. The digest follows from `files`, and a lock in
which it does not is refused. So is one with an unknown field, an id or a field written twice, a path that leads out of
the folder or is longer or deeper than the limits, or an end that is missing. A lock with another `schema`, `algorithm` or `version` is not comparable: that is
said as such, and never as a change of a skill.

It is written as UTF-8 with two spaces a level, the keys in the order above, skills in the byte order of their ids, one
entry of `files` a line, `excluded` on one line, and one newline at the end. In a string only `"`, `\` and U+0000 to U+001F
are escaped (`\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r`, otherwise `\u00xx` in lower case); everything else is written as it
is. A reader takes any JSON with the same content.

A skill that is there and has no digest is reported as unreadable, with the code and the path, and never as removed.

Two folders with one id are both without a pin, and ids that differ only in case are one id. Keep the lock outside the
folders it pins: a lock inside one is part of what it pins, and writing it changes the digest it holds.
