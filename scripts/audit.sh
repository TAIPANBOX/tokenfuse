#!/usr/bin/env bash
# Runs cargo-audit over both lockfiles, and re-establishes the reason behind
# every ignored advisory before it lets one through.
#
# WHY THIS IS A SCRIPT AND NOT TWO CI LINES.
#
# `crates/cluster` is its own workspace with its own Cargo.lock, so it needs its
# own audit run. cargo-audit reads `.cargo/audit.toml` from the CURRENT
# directory and does not walk upwards, so the obvious fix is a second copy of
# the ignore list in `crates/cluster/.cargo/audit.toml`. That is the shape this
# estate has already been bitten by twice: a check living in two copies, one of
# them updated, and the pair disagreeing at the worst possible moment. There is
# one list, at `.cargo/audit.toml`, and this script hands it to both runs.
#
# WHY AN IGNORE NEEDS A CHECK OF ITS OWN.
#
# An ignore is a claim that an advisory cannot reach us. The claim is usually
# true when it is written and there is nothing that notices when it stops being
# true, so it silently turns into protection against nothing. The reason this
# script accepts is a checkable fact, so it is checked on every run:
#
#   * "the crate is never built". rkyv (RUSTSEC-2026-0235) is recorded in
#     Cargo.lock behind an optional feature nothing enables, so it is never
#     compiled. Checked with the cluster feature explicitly on, because that is
#     the only graph the crate can enter through.
#
# A second kind, "built, but only through callers the advisory does not touch,
# until a named release", held the zstd and zstd-safe ignores from 2026-10-28
# to 2026-12-05 (a version range per crate, the callers allowed to depend on it,
# and an expiry at parquet and arrow-ipc 60, all read from the lockfiles as
# text). Upstream then published fixes on the 0.13 and 7.x lines, the lockfiles
# took them, and both ignores and that check were removed together: a table
# with nothing in it measures nothing. The code is in git history before the
# commit that removed it, if an ignore of that kind is ever argued again.
#
# This file is the ONE copy of this check. CI calls it; run it by hand the same
# way.

set -euo pipefail

cd "$(dirname "$0")/.."

# The tools first, by name, because without them this script does not measure
# a weaker version of the same thing: it dies inside a python subprocess call
# with a FileNotFoundError, several screens from the cause. An advisory check
# that cannot run has to say so.
for tool in cargo cargo-audit; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "FAIL: $tool is not on PATH, so this check measured nothing."
    echo "      An ignore is a claim that an advisory cannot reach us, and that"
    echo "      claim is worth nothing unless something re-establishes it."
    echo "      Install it with: cargo install cargo-audit --locked"
    exit 1
  }
done

# THE ADVISORY DATABASE MUST BE CLEAN, AND THIS IS NOT PEDANTRY.
#
# `cargo audit` fetches by pulling into ~/.cargo/advisory-db, and `git pull`
# never removes an UNTRACKED file. It then reads the DIRECTORY rather than git
# HEAD, so any stale file that ever landed there is loaded as an advisory
# forever while every subsequent fetch reports success.
#
# On 2026-08-09 that cost hours. Upstream renamed an advisory between two
# crate directories; the old path survived locally as untracked, cargo-audit
# saw the id twice, and refused to load the ENTIRE database with
#
#   error loading advisory database: parse error: duplicate advisory ID
#
# Every audit in the estate was red, `--ignore` did not help (the failure is at
# database LOAD, before any ignore is evaluated), and the finding was written up
# as an upstream outage. It was not: `git grep -l <id> HEAD -- crates/` returned
# exactly one path throughout. `git clean -fd` fixed it in one command.
#
# The diagnosis is one line and nobody runs it, so it runs here. Naming the
# files is the whole value: the cargo-audit error names an advisory id, which
# sends a reader to the wrong repository.
# ASKING ANOTHER REPOSITORY A QUESTION NEEDS THE ENVIRONMENT CLEARED.
#
# git runs a hook with GIT_DIR set to the repository being pushed. `git -C
# <elsewhere>` changes the DIRECTORY and keeps that variable, so the command
# below would read the advisory database's working tree against TOKENFUSE's
# index: every one of the database's entries comes back untracked, this check
# refuses, and the failure is invisible from a terminal because GIT_DIR is only
# set inside a hook.
#
# Found in trailryx on 2026-08-26, where it cost three push attempts before
# anybody looked at the environment rather than at the disk, and found here by
# estate-gates C9, which exists because of it. This repository installs no hook
# today, so the fault was latent rather than live. That is a fact about this
# repository on this date and not about this script.
#
# The half worth naming is the remediation printed below. `git clean -fd` in a
# terminal tidies nothing, because nothing is untracked there. In the
# environment where that message would actually appear, it deletes the advisory
# database.
dbgit() { env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE git "$@"; }

db="${CARGO_HOME:-$HOME/.cargo}/advisory-db"
if [ -d "$db/.git" ]; then
  dirty="$(dbgit -C "$db" status --porcelain 2>/dev/null || true)"
  if [ -n "$dirty" ]; then
    echo "FAIL: the advisory database at $db has files git does not track."
    echo
    printf '%s\n' "$dirty" | sed 's/^/      /'
    echo
    echo "      cargo-audit reads that DIRECTORY, not git HEAD, and \`git pull\`"
    echo "      never removes an untracked file, so these are loaded as advisories"
    echo "      on every run and no upstream fix will ever clear them. A duplicate"
    echo "      id among them makes cargo-audit refuse the whole database, which"
    echo "      looks exactly like an upstream outage and is not one."
    echo
    echo "      Fix it with:  git -C $db clean -fd"
    echo "      (from a terminal. NOT from inside a hook, where GIT_DIR points"
    echo "       at the repository being pushed and this would delete the"
    echo "       database rather than tidy it.)"
    exit 1
  fi
else
  # Not a failure and not a pass. A machine that has never run cargo-audit has
  # no database yet, so there is nothing here to be clean or dirty, and a check
  # that reported nothing would read as agreement.
  echo "note: no advisory database at $db yet, so its cleanliness was not checked."
fi

config=".cargo/audit.toml"
[ -f "$config" ] || {
  echo "FAIL: $config is missing, so the ignore list has no single source"
  exit 1
}

# The ids, from the one file that carries them and their reasons.
ids=$(grep -oE 'RUSTSEC-[0-9]{4}-[0-9]{4}' "$config" | sort -u)

args=()
for id in $ids; do
  args+=(--ignore "$id")
done

echo "ignored advisories, from $config:"
if [ -z "$ids" ]; then
  echo "  (none)"
else
  printf '  %s\n' $ids
fi
echo

# What each ignore rests on is re-established here, in this order, and an ignore
# with no recorded reason is refused rather than trusted.
#
# 1. Every ignored advisory has a recorded reason.
# 2. A "never built" crate must be absent from the BUILT graph. cargo-audit reads
#    the lockfile, which is the right thing for it to do; this asserts the
#    narrower claim the ignore actually rests on. `--all-features --target all`
#    is deliberately the widest possible reading: if the crate cannot get in
#    under every feature of every target, it cannot get in.
echo "checking that each ignored advisory's reason still holds"
python3 - "$ids" <<'PY'
import json
import re
import subprocess
import sys

# "Never built": the crate this advisory concerns must be in no build graph.
# An ignore with no entry here is refused rather than trusted: the
# point of the file is that a reason exists and is checked.
REACHABILITY = {
    "RUSTSEC-2026-0235": "rkyv",
}

# "Unmaintained, and only through others": the advisory is a notice with no
# vulnerability, and no manifest of ours names the crate. The day one does, the
# choice of an unmaintained crate is ours and the ignore has to be argued again.
TRANSITIVE = {
    "RUSTSEC-2026-0542": "humantime",
    "RUSTSEC-2026-0543": "chrono",
    "RUSTSEC-2026-0555": "chrono-tz",
}

ids = [i for i in sys.argv[1].split() if i]
fail = False

# 1. a recorded reason
for advisory in ids:
    if advisory not in REACHABILITY and advisory not in TRANSITIVE:
        print(f"FAIL: {advisory} is ignored but this script has no reason recorded for it.")
        print("      Add the crate it concerns to REACHABILITY or TRANSITIVE, or stop ignoring it.")
        fail = True

# 2. the "only through others" reasons
direct = {}
if not fail and any(a in TRANSITIVE for a in ids):
    for manifest in ["Cargo.toml", "crates/cluster/Cargo.toml", "crates/radar/Cargo.toml"]:
        out = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1",
             "--manifest-path", manifest],
            capture_output=True,
            text=True,
        )
        packages = json.loads(out.stdout)["packages"] if out.returncode == 0 else []
        if not packages:
            print(f"FAIL: cargo metadata read no package from {manifest}, so whether an "
                  "ignored crate is a direct dependency was not checked.")
            fail = True
        for package in packages:
            for dependency in package["dependencies"]:
                direct.setdefault(dependency["name"], package["name"])
    for advisory in ids:
        crate = TRANSITIVE.get(advisory)
        if crate is None or fail:
            continue
        if crate in direct:
            print(f"FAIL: {advisory} is ignored because '{crate}' only comes through "
                  f"dependencies, but it is a direct dependency of {direct[crate]}.")
            fail = True
        else:
            print(f"  ok  {advisory}: no manifest of ours names '{crate}'")

# 3. the "never built" reasons
if not fail:
    for advisory in ids:
        crate = REACHABILITY.get(advisory)
        if crate is None:
            continue
        found = False
        for manifest in ["Cargo.toml", "crates/cluster/Cargo.toml"]:
            out = subprocess.run(
                [
                    "cargo", "tree",
                    "--manifest-path", manifest,
                    "-i", crate,
                    "--all-features",
                    "--target", "all",
                ],
                capture_output=True,
                text=True,
            )
            # A crate outside the graph makes `cargo tree -i` say so on stderr and
            # print nothing; a crate inside it prints the dependents.
            if out.returncode == 0 and re.search(rf"^{re.escape(crate)} v", out.stdout, re.M):
                print(f"FAIL: {advisory} is ignored because '{crate}' is never built, "
                      f"but it IS in the build graph of {manifest}:")
                print(out.stdout.strip()[:800])
                found = True

        if found:
            fail = True
        else:
            print(f"  ok  {advisory}: '{crate}' is in no build graph, only in the lockfile")

if fail:
    print()
    print("An ignore whose reason has stopped holding is worse than no ignore:")
    print("it reports zero for a vulnerability that now reaches production code.")
    sys.exit(1)
PY

echo
echo "auditing the workspace"
cargo audit "${args[@]}"

echo
echo "auditing crates/cluster"
(cd crates/cluster && cargo audit "${args[@]}")

# The third nested workspace, and until 2026-09-09 it had no lockfile at all, so
# nothing here audited it and nothing pinned it. That is the crate whose output
# is loaded into the kernel: aya, aya-ebpf and their trees were the one part of
# this repository's dependency graph no advisory had ever been compared against.
# Clean on the first run, 65 crates.
#
# Its lockfile going missing fails this step rather than skipping it: cargo audit
# has nothing to scan and says so, which is the "measured nothing" answer the
# other two subjects already give.
echo
echo "auditing crates/radar"
(cd crates/radar && cargo audit "${args[@]}")
