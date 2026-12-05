#!/usr/bin/env bash
# Every label a run gains goes through one module, and that module is the only
# writer of `taint_raised` (CLAUDE.md invariant 152).
#
# WHY THIS EXISTS
#
# Until 2026-12-05 five call sites added labels to a run and one of them, the
# labels of the tools a model asks for (`proxy::judge_model_tool_calls`), wrote
# no event. Taint is monotonic, so the next turn found nothing new and wrote
# nothing either, and a run was refused 403 `taint_blocked` for a label the bus
# never named (found by a live home-lab run). Each site carried its own copy of
# the emit, so the one without it compiled, passed every test that did not read
# the bus, and looked like the others.
#
# THE FIRST LINE IS THE COMPILER
#
# The run's taint store (`AppState`'s `taint` field), `AppState::accumulate_taint`
# and `TaintStore::accumulate` are private to `crate::state`, and
# `crate::taintraise` is a child of it, so another file that adds a label does
# not compile. This gate is the second line: it catches the field or a method
# made public again, and a second writer of the event, which no visibility rule
# can stop.
#
# WHAT IT CHECKS
#
# In every Rust file under crates/gateway/src, reading code only (comments and
# string literals masked, every `#[cfg(test)]` item skipped, and every file
# declared by a `#[cfg(test)] mod name;` left out entirely), with all whitespace
# removed so a call rustfmt split over lines reads as one:
#   - `TaintRaised` and `taint_raised_data` appear only in taintraise.rs
#     (constants.rs, which lists every type for the published artifact, may name
#     `TaintRaised`, and it emits nothing);
#   - `accumulate_taint`, `.accumulate(` on a `taint` receiver, and
#     `TaintStore::accumulate` appear only in taintraise.rs and state.rs;
#   - in state.rs, neither the `taint` field nor either adder is `pub`.
#
# WHAT IT REFUSES TO PASS ON
#
# taintraise.rs or state.rs missing, taintraise.rs no longer naming `TaintRaised`
# and `accumulate_taint`, state.rs no longer defining the field and both adders,
# or no product file scanned: each means a clean scan measured nothing.
#
# WHAT IT DOES NOT CHECK
#
# That each site gives the right labels and tools: the tests in
# `tests/it/taint_raised_for_every_label.rs` and the per-stage tests hold that.
# A name built at runtime, or a macro that assembles one, is not seen.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

# The file list is read by the Python below, not handed over as a bash array:
# `mapfile` is bash 4, and macOS still ships bash 3.2, where an empty array
# under `set -u` is an unbound variable.
python3 -I - <<'PY'
import os
import re
import subprocess
import sys

OWNER = "crates/gateway/src/taintraise.rs"
STATE = "crates/gateway/src/state.rs"
CONSTANTS = "crates/gateway/src/constants.rs"


def mask(src):
    """Blank out comments and string/char literals, keeping newlines and length."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if c == "/" and nxt == "*":
            depth = 0
            while i < n:
                if src.startswith("/*", i):
                    depth += 1
                    out.append("  ")
                    i += 2
                elif src.startswith("*/", i):
                    depth -= 1
                    out.append("  ")
                    i += 2
                    if depth == 0:
                        break
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        m = re.match(r'b?r(#*)"', src[i:])
        if m and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            close = '"' + m.group(1)
            j = src.find(close, i + m.end())
            j = n if j < 0 else j + len(close)
            out.append("".join("\n" if ch == "\n" else " " for ch in src[i:j]))
            i = j
            continue
        if c == '"' or (c == "b" and nxt == '"'):
            j = i + (2 if c == "b" else 1)
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            j = min(j + 1, n)
            out.append("".join("\n" if ch == "\n" else " " for ch in src[i:j]))
            i = j
            continue
        if c == "'":
            m = re.match(r"'(\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|.)|[^\\'\n])'", src[i:])
            if m:
                out.append(" " * m.end())
                i += m.end()
                continue
        out.append(c)
        i += 1
    return "".join(out)


ITEM_END = re.compile(r"[;{]")


def strip_test_items(code, path, test_files):
    """Remove every item a `#[cfg(test)]` attribute guards; note test-only files."""
    keep = list(code)
    for m in re.finditer(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]", code):
        start = m.start()
        j = m.end()
        # Further attributes on the same item.
        while True:
            a = re.compile(r"\s*#\s*\[").match(code, j)
            if not a:
                break
            depth, k = 0, a.end() - 1
            while k < len(code):
                if code[k] == "[":
                    depth += 1
                elif code[k] == "]":
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            j = k + 1
        e = ITEM_END.search(code, j)
        if not e:
            end = len(code)
        elif e.group() == ";":
            end = e.end()
            decl = re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", code[j:end])
            if decl:
                name = decl.group(1)
                d = os.path.dirname(path)
                stem = os.path.splitext(os.path.basename(path))[0]
                base = d if stem in ("lib", "main", "mod") else os.path.join(d, stem)
                test_files.add(os.path.join(base, name + ".rs"))
                test_files.add(os.path.join(base, name, "mod.rs"))
        else:
            depth, k = 0, e.start()
            while k < len(code):
                if code[k] == "{":
                    depth += 1
                elif code[k] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                k += 1
            end = k + 1
        for x in range(start, min(end, len(code))):
            if keep[x] != "\n":
                keep[x] = " "
    return "".join(keep)


def compact(code):
    """All whitespace removed, with the source line of each kept character."""
    chars, lines, line = [], [], 1
    for ch in code:
        if ch == "\n":
            line += 1
        elif not ch.isspace():
            chars.append(ch)
            lines.append(line)
    return "".join(chars), lines


WRITES = re.compile(r"(?<![A-Za-z0-9_])(TaintRaised|taint_raised_data)(?![A-Za-z0-9_])")
ADDS = re.compile(
    r"(?<![A-Za-z0-9_])accumulate_taint(?![A-Za-z0-9_])"
    r"|\btaint(\(\))?\.accumulate\("
    r"|TaintStore::accumulate(?![A-Za-z0-9_])"
)
PUBLIC = re.compile(
    r"\bpub(\([^)]*\))?(taint:Arc<TaintStore>|fnaccumulate_taint\(|fnaccumulate\()"
)

listed = subprocess.run(
    ["git", "ls-files", "-z", "crates/gateway/src/*.rs"],
    capture_output=True,
    check=False,
)
if listed.returncode != 0:
    print("FAIL: git ls-files did not answer, so this gate measured nothing.")
    sys.exit(1)
files = sorted(set(a for a in listed.stdout.decode("utf-8").split("\0") if a))
for must in (OWNER, STATE):
    if must not in files or not os.path.isfile(must):
        print(f"FAIL: {must} is not there, so this gate measured nothing.")
        sys.exit(1)

code_of, test_files = {}, set()
for f in files:
    with open(f, encoding="utf-8") as fh:
        code_of[f] = strip_test_items(mask(fh.read()), f, test_files)

owner, _ = compact(code_of[OWNER])
if not WRITES.search(owner) or "accumulate_taint(" not in owner:
    print(f"FAIL: {OWNER} no longer writes taint_raised or adds a label, so this gate measured nothing.")
    sys.exit(1)
state, state_lines = compact(code_of[STATE])
for needed in ("taint:Arc<TaintStore>", "fnaccumulate_taint(", "fnaccumulate("):
    if needed not in state:
        print(f"FAIL: {STATE} no longer defines `{needed}`, so this gate measured nothing.")
        sys.exit(1)

found, scanned = [], 0
for f in files:
    if f == OWNER or f in test_files:
        continue
    scanned += 1
    text, lines = compact(code_of[f])
    for m in WRITES.finditer(text):
        if f == CONSTANTS and m.group(1) == "TaintRaised":
            continue
        found.append(f"WRITES taint_raised  {f}:{lines[m.start()]}: {m.group(1)}")
    if f != STATE:
        for m in ADDS.finditer(text):
            found.append(f"ADDS A LABEL  {f}:{lines[m.start()]}: {m.group(0)}")
    else:
        for m in PUBLIC.finditer(text):
            found.append(f"MADE PUBLIC  {f}:{lines[m.start()]}: {m.group(0)}")

if scanned == 0:
    print("FAIL: no Rust file under crates/gateway/src to scan, so this gate measured nothing.")
    sys.exit(1)

if found:
    for line in found:
        print(line)
    print(f"\n{len(found)} finding(s) outside {OWNER}.")
    print("A label a run gains is added and recorded by crate::taintraise::Raiser")
    print("(invariant 152), so no addition can skip its taint_raised.")
    sys.exit(1)

left_out = sorted(t for t in test_files if t in files)
print(
    f"OK: {scanned} file(s) scanned, {len(left_out)} test-only file(s) left out; "
    f"only {OWNER} adds a label or writes taint_raised."
)
PY
