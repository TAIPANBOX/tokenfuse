#!/usr/bin/env bash
# Every tool this project's CI installs by name is installed at a named
# version. An unpinned install is a dependency with no lockfile: it resolves to
# whatever is newest at the moment the job runs, so the build that passes today
# and the build that fails tomorrow are the same commit.
#
# WHY THIS EXISTS, AND IT IS NOT HYPOTHETICAL
#
# The radar job ran `cargo install bpf-linker` with no version and no
# `--locked`. bpf-linker 0.11.0 was published on 2026-08-12, the day after that
# job last went green, and it links system LLVM dynamically, which `System
# deps` does not install. main went red on 2026-08-20 with nothing in this
# repository having changed, and the first pull request opened afterwards
# arrived with a red check that looked like its own fault. That is the
# expensive part: not the build minutes, but a failure attributed to the wrong
# change.
#
# WHAT IS CHECKED
#
#   cargo install    a version AND --locked. The version alone still lets the
#                    crate's own dependencies float, which is the same failure
#                    one level down.
#   pip install      `==`, or `-r <file>`, which moves the pin into the file.
#   pipx / uv tool   same as pip.
#   npm install -g   `name@version`.
#   go install       `path@version`, and `@latest` is not a version.
#
#   apt-get install  a snapshot (--snapshot YYYYMMDDTHHMMSSZ), or an explicit
#                    pkg=version. Added 2026-08-20 (`@decided 2026-08-20`), reversing the argument
#                    in this header for leaving apt alone.
#   runs-on          a released image label, never a `-latest` one.
#
#   A line that names several packages needs a pin on EVERY one. Until
#   2026-12-25 one `==` anywhere on the line was enough, so `pip install pytest
#   build==1.6.1` read as pinned.
#
#   zig              (since 2026-12-10, the musl linker) only from PyPI, with
#                    `pip install --require-hashes -r <file>` where the file
#                    pins `ziglang==X.Y.Z` with a `--hash=sha256:` per wheel.
#                    `ziglang` on a command line, a requirements file without
#                    `==` or without hashes, an install without
#                    --require-hashes, and zig from any other source
#                    (setup-zig actions, ziglang.org downloads) all fail.
#   container        (since 2026-12-10) a job's `container:` image, a
#                    `services:` image and a `uses: docker://` step name the
#                    image by digest (`@sha256:<64 hex>`). A tag alone, or a
#                    variable this script cannot read, fails: a tag is a name
#                    the registry can point at other bytes tomorrow.
#   cargo zigbuild   a workflow that runs it must install cargo-zigbuild with
#                    `cargo install --version X.Y.Z --locked` and zig as above,
#                    in the same file. The two pins are REQUIRED, not merely
#                    checked when present: deleting either install while the
#                    build still runs fails this.
#
# WHY ZIG, AND NOT THE SNAPSHOT
#
# The musl release legs installed `musl-tools` from the Ubuntu snapshot
# service until 2026-12-10, and that service failed for hours on 2026-12-09
# and 2026-12-10 (502, then 500 and 503), blocking every pull request that
# touched a workflow. A snapshot is a pin on a service being up. A PyPI
# release or a crates.io version cannot be replaced once published, so a pin
# on one names bytes that exist for as long as the registry does. The hash
# makes pip refuse any other bytes, which is the half `==` alone leaves open.
#
# WHY APT IS IN SCOPE AFTER ALL, since this header used to argue the opposite
#
# The argument against was that pinning apt on a hosted runner pins to versions
# that exist only in the image the runner happens to boot, so the pin breaks on
# the next image roll and the gate demanding it gets deleted by whoever is
# unblocking CI. That argument was right about `pkg=version` and wrong about
# apt, because it assumed a version number is the only way to pin.
#
# The Ubuntu snapshot service serves the archive as it stood at a timestamp,
# for any date after 1 March 2023, and apt in 24.04 speaks it natively. A
# snapshot does not break when the image rolls, because it does not describe
# the image; it describes the archive. That is the pin the earlier argument
# said did not exist.
#
# It only holds with the runner image pinned too, which is why `runs-on` is
# checked here rather than somewhere else. `ubuntu-latest` is a rolling label:
# it is 24.04 today, 26.04 is already in public preview, and GitHub migrates
# the label over one to two months during which any workflow using it may see
# the OS change underneath. A snapshot pin on a rolling image is half a pin.
#
# WHAT IS STILL NOT CHECKED
#
# That the snapshot timestamp is recent, or that it is the same one everywhere.
# Both are judgement: an old snapshot is a deliberate choice as often as it is
# neglect, and a job may legitimately need a different one.
#
# `rustup toolchain install` is not a tool install, it is a channel, and
# `npm ci` is driven by a lockfile that is committed. Both must NOT fail this,
# and both have cases in gates-have-teeth.sh saying so.
#
# COMMENTS ARE STRIPPED, and that is load-bearing rather than tidy. The comment
# above the pinned bpf-linker step quotes the old unpinned command verbatim, to
# explain what went wrong. A scanner that reads comments fails on the very
# sentence that records the fix, which is how a gate teaches people to stop
# writing down why.
#
# The known limit of stripping `#` by text: a `#` inside a quoted string is
# treated as a comment. No workflow here has one, and the alternative is a YAML
# parser this repository would have to install. Stated rather than hidden.

set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 1

python3 - "$@" <<'PY'
import glob
import re
import sys

WORKFLOWS = sorted(glob.glob(".github/workflows/*.yml") + glob.glob(".github/workflows/*.yaml"))

problems = []
checked = 0


def note(*lines):
    problems.append(lines[0])
    for line in lines:
        print(line)


def measured_nothing(what):
    print("FAIL: this check measured nothing, so no claim about pinning is verified.")
    print(f"      {what}")
    print("      Fix this script before trusting a green run.")
    sys.exit(1)


def strip_comment(line):
    """Drop a YAML/shell comment. A '#' only starts one at the beginning of the
    line or after whitespace, so `foo#bar` and a URL fragment survive."""
    out = re.split(r"(?:^|\s)#", line, maxsplit=1)[0]
    return out


# Options whose value is the next word, so that the value is not read as the name
# of a package. An option missing here makes the gate refuse a pinned line, never
# accept a floating one.
TAKES_VALUE = {
    "-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url",
    "-t", "--target", "--prefix", "--root", "--only-binary", "--no-binary", "--python",
    "--registry", "--features", "-F", "--profile", "-o", "--option", "--snapshot",
}


def packages(rest):
    """The words of an install command that name packages: up to the end of the
    shell command, without options and their values."""
    out, skip = [], False
    for word in re.split(r"&&|\|\||[;|]", rest, maxsplit=1)[0].split():
        word = word.strip("'\"")
        if skip:
            skip = False
        elif word.startswith("-"):
            skip = word in TAKES_VALUE
        elif word and word != "\\":
            out.append(word)
    return out


def every(rest, pin):
    names = packages(rest)
    return bool(names) and all(re.search(pin, n) for n in names)


# (verb pattern, human name, predicate deciding whether the rest is pinned)
def cargo_pinned(rest):
    missing = []
    if not re.search(r"--version[= ]\S+", rest) and not every(rest, r"^[^@]+@\S+"):
        missing.append("a version (--version X.Y.Z)")
    if "--locked" not in rest:
        missing.append("--locked")
    return missing


def pip_pinned(rest):
    if re.search(r"(^|\s)-r(\s|=)", rest) and not packages(rest):
        return []
    if every(rest, r"^[^=]+==[^=]"):
        return []
    return ["a version (pkg==X.Y.Z), or -r a requirements file"]


def npm_pinned(rest):
    # a pin is name@version; the leading @ of a scope is not one
    if every(rest, r"^.+@[\w.-]+$"):
        return []
    return ["a version (pkg@X.Y.Z)"]


def apt_pinned(rest):
    if re.search(r"--snapshot[= ]\S+", rest):
        return []
    # An explicit pkg=version is accepted, but it is the weaker form: it holds
    # only until the archive publishes a new build inside the same release.
    if every(rest, r"^[\w.+:-]+=[\w.:+~-]+$"):
        return []
    return ["a snapshot (--snapshot YYYYMMDDTHHMMSSZ), or an explicit pkg=version"]


def go_pinned(rest):
    m = re.search(r"\S+@(\S+)", rest)
    if m and m.group(1) != "latest":
        return []
    return ["a version (path@vX.Y.Z); @latest is not a version"]


VERBS = [
    (re.compile(r"(?<!rustup )\bcargo install\b(?P<rest>.*)"), "cargo install", cargo_pinned),
    (re.compile(r"\bpip3?\s+install\b(?P<rest>.*)"), "pip install", pip_pinned),
    (re.compile(r"\bpipx\s+install\b(?P<rest>.*)"), "pipx install", pip_pinned),
    (re.compile(r"\buv\s+tool\s+install\b(?P<rest>.*)"), "uv tool install", pip_pinned),
    (re.compile(r"\bnpm\s+(?:install|i)\s+(?:-g|--global)\b(?P<rest>.*)"), "npm install -g", npm_pinned),
    (re.compile(r"\bgo\s+install\b(?P<rest>.*)"), "go install", go_pinned),
    (re.compile(r"\bapt(?:-get)?\s+install\b(?P<rest>.*)"), "apt-get install", apt_pinned),
]

# `rustup toolchain install stable` contains the word install and is a channel,
# not a crate. `npm ci` is lockfile-driven. Neither is a finding.
IGNORE = re.compile(r"\brustup\s+toolchain\s+install\b|\bnpm\s+ci\b")

if not WORKFLOWS:
    measured_nothing(
        "no workflow files matched .github/workflows/*.yml, so nothing was scanned. "
        "Either the directory moved or this glob is wrong."
    )

for path in WORKFLOWS:
    for lineno, raw in enumerate(open(path).read().split("\n"), 1):
        line = strip_comment(raw)
        if not line.strip() or IGNORE.search(line):
            continue
        for pattern, verb, predicate in VERBS:
            m = pattern.search(line)
            if not m:
                continue
            checked += 1
            missing = predicate(m.group("rest"))
            if missing:
                note(
                    f"{path}:{lineno} floats: {line.strip()}",
                    f"    this {verb} needs {' and '.join(missing)}.",
                    "    Unpinned, this resolves to whatever is newest when the job runs, so",
                    "    the commit that passes today is the commit that fails tomorrow.",
                )
            break

# --- the musl linker: zig and cargo-zigbuild --------------------------------
#
# Zig is installed by pip, so the pip rule above already sees the command; what
# it cannot see is whether the requirements file it names pins zig to bytes.
# These checks read that file, and they REQUIRE both pins wherever
# `cargo zigbuild` runs.


def logical_lines(text):
    """A requirements file's entries: comments dropped, `\\` continuations
    joined, blanks skipped."""
    out, cur = [], ""
    for raw in text.split("\n"):
        line = re.split(r"(?:^|\s)#", raw, maxsplit=1)[0].rstrip()
        if line.endswith("\\"):
            cur += line[:-1] + " "
            continue
        cur += line
        if cur.strip():
            out.append(cur.strip())
        cur = ""
    if cur.strip():
        out.append(cur.strip())
    return out


def zig_requirements_faults(req_path):
    """What is wrong with a requirements file that is meant to pin zig."""
    try:
        text = open(req_path).read()
    except OSError:
        return [f"the requirements file {req_path} does not exist"]
    entries = logical_lines(text)
    zig = [e for e in entries if re.match(r"ziglang\b", e, re.I)]
    if not zig:
        return [f"{req_path} names no ziglang requirement"]
    faults = []
    for e in zig:
        if not re.match(r"ziglang==[0-9][\w.]*(\s|$)", e, re.I):
            faults.append(f"{req_path}: `{e.split()[0]}` needs an exact version (ziglang==X.Y.Z)")
    for e in entries:
        if not re.search(r"--hash=sha256:[0-9a-f]{64}\b", e):
            faults.append(f"{req_path}: `{e.split()[0]}` carries no --hash=sha256:<64 hex>")
    return faults


ZIG_ELSEWHERE = re.compile(r"setup-zig|ziglang\.org/(?:download|builds)|\b(?:snap|brew|apt(?:-get)?)\s+install\b.*\bzig\b")
zig_checked = 0

for path in WORKFLOWS:
    code = [(n, strip_comment(r)) for n, r in enumerate(open(path).read().split("\n"), 1)]
    zig_installs = 0
    zigbuild_installs = 0
    zigbuild_runs = []
    for lineno, line in code:
        if not line.strip():
            continue
        if ZIG_ELSEWHERE.search(line):
            zig_checked += 1
            note(
                f"{path}:{lineno} zig from another source: {line.strip()}",
                "    zig comes only from PyPI through a hash-pinned requirements file",
                "    (pip install --require-hashes -r <file>); any other source is a",
                "    pin nothing here can check.",
            )
            continue
        pip = re.search(r"\bpip3?\s+install\b(?P<rest>.*)", line)
        if pip:
            rest = pip.group("rest")
            req = re.search(r"(?:^|\s)-r(?:\s+|=)(?P<f>\S+)", rest)
            req_path = req.group("f").strip("'\"") if req else None
            names_zig = re.search(r"\bziglang\b", rest, re.I)
            file_zig = False
            if req_path and not req_path.startswith("$"):
                try:
                    file_zig = re.search(r"^\s*ziglang\b", open(req_path).read(), re.I | re.M) is not None
                except OSError:
                    file_zig = "ziglang" in req_path
            if names_zig and not req_path:
                zig_checked += 1
                zig_installs += 1
                note(
                    f"{path}:{lineno} zig installed by name: {line.strip()}",
                    "    zig must come from a hash-pinned requirements file",
                    "    (pip install --require-hashes -r <file>), so pip refuses any",
                    "    bytes other than the ones the file names.",
                )
            elif file_zig or (names_zig and req_path):
                zig_checked += 1
                zig_installs += 1
                faults = []
                if "--require-hashes" not in rest:
                    faults.append("this zig install needs --require-hashes")
                if req_path.startswith("$"):
                    faults.append(f"the requirements file is named by a variable ({req_path}); name it literally so it can be read")
                else:
                    faults += zig_requirements_faults(req_path)
                for f in faults:
                    note(
                        f"{path}:{lineno} zig floats: {line.strip()}",
                        f"    {f}.",
                    )
            continue
        if re.search(r"\bcargo\s+install\b.*\bcargo-zigbuild\b", line):
            zigbuild_installs += 1
            continue
        if re.search(r"\bzigbuild\b", line):
            zigbuild_runs.append(lineno)
    if zigbuild_runs:
        zig_checked += 1
        first = zigbuild_runs[0]
        if zig_installs == 0:
            note(
                f"{path}:{first} cargo zigbuild runs with no pinned zig installed in this file",
                "    install zig with pip install --require-hashes -r <file pinning ziglang==X.Y.Z>.",
            )
        if zigbuild_installs == 0:
            note(
                f"{path}:{first} cargo zigbuild runs with no pinned cargo-zigbuild installed in this file",
                "    install it with cargo install cargo-zigbuild --version X.Y.Z --locked.",
            )

# --- container images ------------------------------------------------------
#
# A job that runs in a container gets its whole toolchain from that image, so
# the image is the pin for every tool inside it. Only a digest holds still.

DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
containers = 0


def image_problem(ref):
    ref = ref.strip().strip("'\"")
    if "${{" in ref or ref.startswith("$"):
        return "is named by a variable; name it literally so its digest can be read"
    if not DIGEST.search(ref):
        return "has no digest (@sha256:<64 hex>); a tag can be moved to other bytes"
    return None


for path in WORKFLOWS:
    lines = [strip_comment(r) for r in open(path).read().split("\n")]
    for i, line in enumerate(lines):
        refs = []
        m = re.match(r"^(?P<ind>\s*)(?:-\s+)?(?P<key>container|services):\s*(?P<val>\S.*)?$", line)
        if m:
            ind = len(m.group("ind"))
            if m.group("key") == "container" and m.group("val"):
                refs.append((i, m.group("val")))
            else:
                for j in range(i + 1, len(lines)):
                    nxt = lines[j]
                    if not nxt.strip():
                        continue
                    if len(nxt) - len(nxt.lstrip()) <= ind:
                        break
                    im = re.match(r"^\s*(?:-\s+)?image:\s*(?P<val>\S.*)$", nxt)
                    if im:
                        refs.append((j, im.group("val")))
        d = re.search(r"\buses:\s*['\"]?docker://(?P<val>[^\s'\"]+)", line)
        if d:
            refs.append((i, d.group("val")))
        for j, ref in refs:
            containers += 1
            why = image_problem(ref)
            if why:
                note(
                    f"{path}:{j + 1} image floats: {ref.strip()}",
                    f"    this container image {why}.",
                )

# --- the runner image ------------------------------------------------------
#
# A rolling image label is the same fault one layer out, and it is the layer a
# snapshot pin above depends on. `ubuntu-latest` is 24.04 today, 26.04 is in
# public preview, and the migration takes one to two months during which a
# workflow using the label may see the OS change underneath it.
runners = 0
for path in WORKFLOWS:
    for lineno, raw in enumerate(open(path).read().split("\n"), 1):
        line = strip_comment(raw)
        m = re.search(r"runs-on:\s*(?P<label>[\w.-]+)", line)
        if not m:
            continue
        runners += 1
        label = m.group("label")
        if label.endswith("-latest"):
            note(
                f"{path}:{lineno} floats: runs-on: {label}",
                "    a -latest label rolls to the next OS release on GitHub's schedule,",
                "    over one to two months, and a workflow using it sees the change",
                "    underneath. Name the release the job is tested against.",
            )

# --- the validator's own environment ----------------------------------------
#
# scripts/focus-validator.sh installs a tool CI then runs, and two of its
# packages are built from source. A hash on the list does not cover what pip
# fetches to build one, so the flags that stop the fetch are held here.
VALIDATOR = "scripts/focus-validator.sh"
WANTED = {
    "$BUILD_REQUIREMENTS": ["--require-hashes", "--only-binary :all:"],
    "$REQUIREMENTS": [
        "--require-hashes", "--no-deps", "--no-build-isolation",
        "--only-binary :all:", "--no-binary pandasql,focus-validator",
    ],
}
# Counted apart: the workflows have to show installs of their own below.
validator_checked = 0
seen = set()
try:
    validator = open(VALIDATOR).read()
except OSError:
    measured_nothing(f"{VALIDATOR} is not there")
validator = "\n".join(strip_comment(line) for line in validator.split("\n"))
for line in validator.replace("\\\n", " ").split("\n"):
    if not re.search(r"\bpip3?[\"']?\s+install\b", line):
        continue
    validator_checked += 1
    reads = re.search(r"\s-r\s+[\"']?(\$\w+)", line)
    name = reads.group(1) if reads else None
    if name not in WANTED:
        note(f"{VALIDATOR}: an install outside its two lists: {line.strip()}")
        continue
    seen.add(name)
    for flag in WANTED[name]:
        if not re.search(re.escape(flag) + r"(\s|$)", line):
            note(
                f"{VALIDATOR}: the install of {name} lost {flag}",
                "    without it pip may run code no hash covers.",
            )
if seen != set(WANTED):
    measured_nothing(f"{VALIDATOR} no longer holds both pinned installs (read: {sorted(seen)})")

if runners == 0:
    measured_nothing(
        f"{len(WORKFLOWS)} workflow file(s) were read and not one `runs-on:` was found. "
        "Either these are not workflow files or this pattern no longer matches."
    )

if checked == 0:
    measured_nothing(
        f"{len(WORKFLOWS)} workflow file(s) were read and not one install command was "
        "recognised. Either CI stopped installing tools by name, or these patterns no "
        "longer match the way it does."
    )

if problems:
    print(f"\n{len(problems)} unpinned install(s) across {len(WORKFLOWS)} workflow file(s).")
    sys.exit(1)

print(
    f"{checked} tool install(s), {validator_checked} in {VALIDATOR}, {zig_checked} zig check(s), {containers} container image(s) "
    f"and {runners} runner label(s) across "
    f"{len(WORKFLOWS)} workflow file(s), every one pinned."
)
PY
