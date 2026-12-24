#!/usr/bin/env bash
# Every command this repository tells a reader to run against the gateway can
# actually start one.
#
# WHY THIS EXISTS
#
# On 2026-08-05 the gateway learned to refuse to start with neither
# `TOKENFUSE_UPSTREAM` nor `TOKENFUSE_ALLOW_STUB` set, because without a
# provider it answers from a stub and meters a fixed 1000/500 tokens as real
# spend, and a live cluster had been doing exactly that with nobody warned. The
# refusal is right. Nothing that advertised the old behaviour moved with it: the
# README's headline "try it in one command", its own get-started step, the
# Dockerfile's comment, the crates.io crate's doc, the Show HN draft, and the
# `docker compose` stack, which would have crash-looped the moment its image was
# rebuilt. `grep -r ALLOW_STUB docs/` returned nothing at all.
#
# That is a specific and very common failure: **the code got a new precondition
# and the documented command did not.** It is invisible to every other check
# here, because a document does not compile, and it is exactly the class a
# regular expression CAN hold, so it gets one.
#
# WHAT IT CHECKS
#
# Two shapes, because those are the two ways this repository tells somebody to
# start a gateway:
#
#   1. `docker run ... ghcr.io/taipanbox/tokenfuse[:tag]`, in any tracked text
#      file, continuation lines joined;
#   2. `cargo run -p tokenfuse-gateway`, excluding `--example` runs, which build
#      a benchmark rather than the server.
#
# plus the gateway service in `cloud/docker-compose.yml`, which is the same
# claim in a different syntax and was the one place that would have failed
# silently on somebody else's machine.
#
# Each must carry `TOKENFUSE_UPSTREAM` or `TOKENFUSE_ALLOW_STUB`.
#
# WHAT IT DOES NOT CHECK
#
# That the command is otherwise correct, that the image exists, or that prose
# ABOUT the image is right. It holds one precondition, the one the binary
# enforces at startup, and says so rather than implying more.
#
# Two exclusions are deliberate and both are load-bearing. A SUBCOMMAND
# invocation (`... -- constants`, `tokenfuse top`) shares the binary with the
# gateway and needs no provider. An ELLIPSIS means the line is prose about a
# command rather than a command, and this document is full of prose about the
# very invocation that fails. Either would make the gate fire on something
# correct, and a gate that cries wolf gets deleted by whoever is unblocking CI.

set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 1

python3 - "$@" <<'PY'
import re
import subprocess
import sys
from pathlib import Path

# The gateway image, and only it: `-control-plane` and `-dashboard` are
# different programs with different preconditions, so the boundary is explicit.
IMAGE = re.compile(r"ghcr\.io/taipanbox/tokenfuse(:[A-Za-z0-9._-]+)?(?![\w./-])")
CARGO = re.compile(r"cargo run\b[^\n]*-p tokenfuse-gateway")
REQUIRED = ("TOKENFUSE_UPSTREAM", "TOKENFUSE_ALLOW_STUB")
# The second precondition, for the IMAGE only (invariant 136). The image binds
# 0.0.0.0, and under the governed profile, which is the default, a wide bind that
# nothing authenticates refuses to start. So a command or a service that runs the
# image must name something that authenticates its callers, or the observe
# profile. `=` or `:` between name and value, because compose writes the second.
# `off` is refused as a value, since it authenticates nobody.
AUTH = re.compile(
    r"TOKENFUSE_CLIENT_KEYS\s*[=:]\s*[^\s\"']"
    r"|TOKENFUSE_AGENT_TOKENS\s*[=:]\s*[\"']?(accept|require)\b"
    r"|TOKENFUSE_PROFILE\s*[=:]\s*[\"']?observe\b",
    re.IGNORECASE,
)

TEXT_SUFFIXES = {".md", ".yml", ".yaml", ".rs", ".sh", ".toml"}
EXTRA_FILES = {"Dockerfile"}

problems = []
checked = 0


def note(msg):
    problems.append(msg)
    print(msg)


def measured_nothing(what):
    print("FAIL: this check measured nothing, so it proves nothing.")
    print(f"      {what}")
    print("      Fix this script before trusting a green run.")
    sys.exit(1)


def tracked_files():
    out = subprocess.run(
        ["git", "ls-files"], capture_output=True, text=True, check=True
    ).stdout.split()
    for f in out:
        p = Path(f)
        if p.suffix in TEXT_SUFFIXES or p.name in EXTRA_FILES:
            yield p


def commands(text):
    """Yield whole commands, with backslash continuations joined."""
    joined, buf = [], ""
    for line in text.splitlines():
        stripped = line.rstrip()
        # A markdown code fence, a comment marker or a doc-comment prefix does
        # not change what the command IS, and a command in a `//!` doc comment
        # is one a reader will copy.
        cleaned = re.sub(r"^\s*(//!|///|#|>|\*)\s?", "", stripped)
        if cleaned.endswith("\\"):
            buf += cleaned[:-1] + " "
            continue
        joined.append(buf + cleaned)
        buf = ""
    if buf:
        joined.append(buf)
    return joined


for path in tracked_files():
    # This script names the variables it looks for, so it would match itself.
    if path.name == "runnable-quickstart.sh":
        continue
    try:
        text = path.read_text()
    except (UnicodeDecodeError, OSError):
        continue
    for cmd in commands(text):
        # An ellipsis means prose, not a command. A document explaining that
        # `docker run ... ghcr.io/taipanbox/tokenfuse` exits 2 is describing the
        # fault this gate exists for, and failing on it would make the gate
        # break on a true sentence, which is how `stated-numbers.sh` learned the
        # same lesson one file over. Nothing with an ellipsis in it is
        # copy-pasteable anyway.
        if "..." in cmd or "…" in cmd:
            continue
        # A SUBCOMMAND is not the server. `tokenfuse constants`, `tokenfuse
        # top`, `tokenfuse mcp-scan` and friends share one binary with the
        # gateway and need no provider, so a command that names one is not
        # making the claim this script holds. `scripts/constants.sh` is exactly
        # that case, and flagging it would teach whoever unblocks CI that this
        # gate cries wolf.
        docker_m = IMAGE.search(cmd) if "docker run" in cmd else None
        docker = bool(docker_m) and not re.match(
            r"\s+[A-Za-z]", cmd[docker_m.end() :] if docker_m else ""
        )
        cargo_m = CARGO.search(cmd)
        cargo = (
            bool(cargo_m)
            and "--example" not in cmd
            and not re.search(r"--\s+[A-Za-z]", cmd)
        )
        if not (docker or cargo):
            continue
        checked += 1
        if not any(v in cmd for v in REQUIRED):
            note(
                f"{path}: this command cannot start a gateway:\n"
                f"    {cmd.strip()}\n"
                "  With neither TOKENFUSE_UPSTREAM nor TOKENFUSE_ALLOW_STUB the process\n"
                "  exits 2 rather than metering invented usage as spend. Add the provider,\n"
                "  or add TOKENFUSE_ALLOW_STUB=1 and say in the surrounding text that the\n"
                "  numbers are then fictional."
            )
        if docker and not AUTH.search(cmd):
            note(
                f"{path}: this command starts the gateway image without anything that\n"
                f"    authenticates its callers:\n    {cmd.strip()}\n"
                "  The image binds 0.0.0.0, and the governed profile (the default) refuses\n"
                "  to start a wide bind with nothing authenticating it. Add\n"
                "  TOKENFUSE_CLIENT_KEYS, TOKENFUSE_AGENT_TOKENS=accept, or\n"
                "  TOKENFUSE_PROFILE=observe, and say in the surrounding text what that means."
            )

# --- the compose stack, which is the same claim in another syntax ------------

compose = Path("cloud/docker-compose.yml")
if not compose.exists():
    measured_nothing(f"{compose} is gone; this script still expects to check it.")

blocks = re.split(r"\n(?=  \w[\w-]*:\n)", compose.read_text())
gateway_blocks = [b for b in blocks if IMAGE.search(b) and "image:" in b]
if not gateway_blocks:
    measured_nothing(
        f"no service in {compose} names the gateway image, so the stack this "
        "repository tells people to run was not checked at all."
    )
for b in gateway_blocks:
    checked += 1
    # Comments are stripped first, and that is the whole difference between
    # this check working and looking like it works: this file keeps
    # `# TOKENFUSE_UPSTREAM: ...` commented out beside the live setting as the
    # instruction for going real, and a substring search reads that as
    # configured. The first version of this gate did exactly that and reported
    # a clean run on a service that could not start.
    live = "\n".join(line.split("#", 1)[0] for line in b.splitlines())
    if not AUTH.search(live):
        name = b.strip().split(":", 1)[0]
        note(
            f"{compose}: service `{name}` runs the gateway image with nothing that "
            "authenticates its callers, so under the governed profile it refuses to "
            "start on the image's 0.0.0.0 bind. Give it TOKENFUSE_CLIENT_KEYS, "
            "TOKENFUSE_AGENT_TOKENS=accept, or TOKENFUSE_PROFILE=observe."
        )
    if not any(v in live for v in REQUIRED):
        name = b.strip().split(":", 1)[0]
        note(
            f"{compose}: service `{name}` runs the gateway image with neither "
            "TOKENFUSE_UPSTREAM nor TOKENFUSE_ALLOW_STUB, so the container exits 2 and "
            "the stack crash-loops."
        )

# --- the compose control plane, which binds loopback unless told otherwise ----
#
# The same failure one service over, found on 2026-10-09 by reading the file
# rather than by a stranger running it. Since 22 July 2026 (c5deb17) the
# control plane binds 127.0.0.1 unless `TOKENFUSE_CLOUD_HOST` says otherwise,
# and inside a container that loopback is the container's own: the gateway on
# the compose network and the published port both find nothing listening. The
# stack kept its old shape for eleven weeks, because a precondition that lands
# in `main.rs` opens no YAML. Three things are held for every service that runs
# the control-plane image:
#
#   1. a live, non-loopback `TOKENFUSE_CLOUD_HOST`, or nothing can reach it;
#   2. every published port bound to 127.0.0.1 on the host, because the wider
#      bind inside the container is safe only behind that mapping, and the
#      plane's own rule is loopback unless somebody chose otherwise;
#   3. no key written into the file. `TOKENFUSE_CLOUD_KEYS` and the gateway's
#      `TOKENFUSE_CLOUD_KEY` take their secrets from `${...}` interpolation, so
#      a key in this public file cannot become everybody's key.
PLANE = re.compile(r"ghcr\.io/taipanbox/tokenfuse-control-plane(:[A-Za-z0-9._-]+)?(?![\w./-])")
LOOPBACK = ("127.0.0.1", "localhost", "::1")


def live_lines(block):
    return "\n".join(line.split("#", 1)[0] for line in block.splitlines())


def published_ports(live):
    """The `ports:` list of one service, as written."""
    out, inside, indent = [], False, 0
    for line in live.splitlines():
        if re.match(r"^\s+ports:\s*$", line):
            inside, indent = True, len(line) - len(line.lstrip())
            continue
        if inside:
            if not line.strip():
                continue
            if len(line) - len(line.lstrip()) <= indent:
                inside = False
                continue
            m = re.match(r"^\s+-\s*[\"']?([^\"'\s]+)", line)
            if m:
                out.append(m.group(1))
    return out


def literal_keys(value):
    """Entries of a key spec whose secret is written out rather than interpolated."""
    value = value.strip().strip("\"'")
    without = re.sub(r"\$\{[^}]*\}", "", value)
    return [e for e in without.split(",") if e.strip() and e.split(":", 1)[0].strip()]


plane_blocks = [b for b in blocks if PLANE.search(b) and "image:" in b]
if not plane_blocks:
    measured_nothing(
        f"no service in {compose} names the control-plane image, so the plane "
        "this stack runs was not checked at all."
    )
for b in plane_blocks:
    checked += 1
    live = live_lines(b)
    name = b.strip().split(":", 1)[0]
    host = re.search(r"^\s+TOKENFUSE_CLOUD_HOST:\s*[\"']?([^\"'\s]+)", live, re.M)
    if not host or host.group(1) in LOOPBACK:
        note(
            f"{compose}: service `{name}` runs the control plane without a wider "
            "TOKENFUSE_CLOUD_HOST, so it binds the container's own loopback and "
            "nothing outside the container can reach it."
        )
    ports = published_ports(live)
    if not ports:
        note(f"{compose}: service `{name}` publishes no port, so the dashboard has nothing to call.")
    for port in ports:
        if not port.startswith("127.0.0.1:"):
            note(
                f"{compose}: service `{name}` publishes `{port}` on every interface, "
                "which puts the money plane on the host's network; publish it as "
                "127.0.0.1:<host>:<container>."
            )
    keys = re.search(r"^\s+TOKENFUSE_CLOUD_KEYS:\s*(.+)$", live, re.M)
    if not keys:
        note(f"{compose}: service `{name}` sets no TOKENFUSE_CLOUD_KEYS, so every request gets 401.")
    elif literal_keys(keys.group(1)):
        note(
            f"{compose}: service `{name}` has a key written into the file; take it "
            "from the environment with ${...} instead."
        )

for b in gateway_blocks:
    key = re.search(r"^\s+TOKENFUSE_CLOUD_KEY:\s*(.+)$", live_lines(b), re.M)
    if key and literal_keys(key.group(1)):
        name = b.strip().split(":", 1)[0]
        note(
            f"{compose}: service `{name}` has a key written into the file; take it "
            "from the environment with ${...} instead."
        )

# --- the compose images name a release that exists ---------------------------
#
# Since #273 the release workflow publishes version tags only: no `:latest`, no
# moving tag. The compose file kept `:latest` on all three images for four
# weeks after that, so `docker compose up` asked the registry for three tags it
# had never been given (@measured `docker buildx imagetools inspect` 2026-10-09:
# `:latest` not found, `:v1.8.0` found, for each of the three). The README's
# release badge is the version `stated-numbers.sh` holds against the newest
# tag, so the compose pins are held against the badge: one bump, two files,
# and this says which one was forgotten.
badge = re.search(r"badge/release-(v\d+\.\d+\.\d+)-", Path("README.md").read_text())
if not badge:
    measured_nothing("README.md carries no release badge, so the compose pins were not compared with anything.")
FAMILY = re.compile(r"image:\s*ghcr\.io/taipanbox/(tokenfuse(?:-control-plane|-dashboard)?)(?::([A-Za-z0-9._-]+))?\s*$", re.M)
pins = FAMILY.findall("\n".join(line.split("#", 1)[0] for line in compose.read_text().splitlines()))
if not pins:
    measured_nothing(f"no image in {compose} is one of the three this repository publishes.")
for image, tag in pins:
    checked += 1
    if tag != badge.group(1):
        note(
            f"{compose}: `{image}:{tag or '(no tag)'}` is a tag no release publishes "
            f"as the current one; the README badge says {badge.group(1)}, so pin `{image}:{badge.group(1)}`."
        )

# The pages the README's commands moved to name the same release. They are the
# current instructions, so a tag left behind there sends a reader to an old
# image. Release notes and dated design notes are history and are not listed.
CURRENT_PAGES = ["README.md", "docs/get-started.md", "docs/verify.md"]
TAGGED = re.compile(r"ghcr\.io/taipanbox/tokenfuse(?:-control-plane|-dashboard)?:([A-Za-z0-9._-]+)")
for page in CURRENT_PAGES:
    path = Path(page)
    tags = TAGGED.findall(path.read_text()) if path.exists() else []
    if not tags:
        measured_nothing(f"{page} names no tagged image, so its release was not compared with the badge.")
    for tag in tags:
        if tag != badge.group(1):
            note(f"{page}: names the image tag `{tag}` and the README badge says {badge.group(1)}.")

if checked == 0:
    measured_nothing(
        "no gateway invocation was found in any tracked file, which means the "
        "patterns above stopped matching rather than that the documents are clean."
    )

if problems:
    print(
        f"\n{len(problems)} documented command(s) that cannot start a gateway, "
        f"out of {checked} checked."
    )
    sys.exit(1)

print(f"{checked} documented gateway invocations, every one of which can start.")
PY
