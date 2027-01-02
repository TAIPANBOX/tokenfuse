#!/usr/bin/env bash
# Checks that the gates in `scripts/` still FAIL on the faults they exist to
# catch, still PASS on the things they must not catch, and REFUSE to report
# success when they measured nothing at all.
#
# WHY
#
# Most of these gates parse text with regular expressions. That kind of parser
# does not break loudly: it stops matching and reports success. Three of the
# first four broke exactly that way while being written, and each time the only
# reason anybody noticed was that a mutant was supposed to fail and did not.
#
# (This header said "Four gates hold four invariants" until 2026-08-09, when
# eight gates held rather more. A count written into prose beside the thing it
# counts is the same defect invariant 12 exists for, one file in.)
#
# So the mutants existed as prose in commit messages and in the `*(gate: ...)*`
# markers in CLAUDE.md, which is a record of what was true once. Nothing ran
# them again. A gate that has quietly stopped catching anything looks exactly
# like a gate with nothing to catch, and it stays that way until the fault it
# was written for ships.
#
# HOW IT MUTATES WITHOUT LEAVING A MESS
#
# It edits tracked files in place, so it refuses to start unless the tree is
# clean, restores with `git checkout` after every case, restores again from a
# trap on any exit path including a kill, and asserts the tree is clean before
# reporting success. If this script ever leaves residue, its own last check
# fails and says so.
#
#
# A GATE THAT IS ALREADY FAILING CANNOT BE JUDGED
#
# No case proves anything if the gate was already failing before the mutation.
# So every case runs the gate on the UNMUTATED tree first and reports
# UNJUDGEABLE. Found on 2026-08-09 in it-rat, where one gate was legitimately
# red and a case against it would have been indistinguishable from a working
# one.
#
# It covered only the fail-cases at first, which left the mirror of the same
# bug: on a red gate a pass-case reports OVEREAGER, "the gate failed on
# something it must not catch", and sends the reader to look at a harmless
# mutation. The verdict was being given without the predicate it depends on.
#
# A MUTATION THAT DID NOT APPLY PROVES NOTHING
#
# Every edit below asserts it changed the file, and a case whose edit applied
# nothing is a failure rather than a pass. That is not hypothetical either: an
# early mutant here edited zero bytes because the string it looked for was not
# in the manifest in the form assumed, and reported a clean run.
#
# It caught three more on 2026-08-09, all in the cases added that day, and all
# the same fault: a mutation written with one level of escaping too many, which
# is invisible until something asserts the file changed. Each of the three had
# been verified BY HAND against the same gate minutes earlier and worked. The
# hand version and the harness version differ only in how many layers of quoting
# sit between the text and python, which is exactly the difference nobody sees.
#
# WHAT THE THIRD PROPERTY IS FOR
#
# A gate whose subject has been renamed, emptied or deleted must say so. Cases
# below that take a subject away include: cargo off PATH, a renamed type, a
# catalog whose shape stopped parsing, a renamed image, the ignore list
# deleted, the badge deleted, the published artifact deleted, features/
# removed, every install command neutralised, the relevant-not-enforced
# category emptied, and every crate manifest removed. (This said "Ten cases"
# until 2026-10-06 while more had arrived; the list names examples now rather
# than carrying a count nothing checks.)
# Each must fail as "measured nothing" rather than pass on an empty read. This
# is the estate's most expensive recurring mistake and it lives in tooling
# rather than product code, because tooling is where a silent pass looks like a
# result.
#
# The list said seven while the count elsewhere said nine, which is the same
# defect one file in: it was written once and the cases kept arriving. Brought
# to ten on 2026-08-26 in the commit that added the tenth.

set -uo pipefail

# This file's own path, taken before the cd below, because the baseline pass
# (further down) runs this file again.
self="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"

cd "$(git rev-parse --show-toplevel)" || exit 1

# TEETH_PHASE=baseline marks the second run of this file that a normal run starts
# for itself (see the baseline pass below); it is read once and removed from the
# environment, so that no gate run from here sees it and takes it for its own.
phase="${TEETH_PHASE:-}"
baseline_in="${TEETH_BASELINE_DIR:-}"
unset TEETH_PHASE TEETH_BASELINE_DIR

# TEETH_SHARD=i/N runs only the cases the shard map gives to shard i (see shard_of
# below), so CI can split the harness across N jobs. Unset runs every case, as
# before. TEETH_LIST=1 prints the names this run would run, in order, and stops. It
# mutates nothing, so it needs no clean tree and no restore trap: a nested list
# run that restored the tree would undo the edit its caller had just planted.
if [ -n "${TEETH_SHARD:-}" ]; then
	shard_re='^([1-9][0-9]*)/([1-9][0-9]*)$'
	if ! [[ "$TEETH_SHARD" =~ $shard_re ]] || [ "${BASH_REMATCH[1]}" -gt "${BASH_REMATCH[2]}" ]; then
		printf 'TEETH_SHARD must be i/N with 1 <= i <= N, got: %s\n' "$TEETH_SHARD"
		exit 2
	fi
	shard_i="${BASH_REMATCH[1]}"
	shard_n="${BASH_REMATCH[2]}"
fi

# Which shard runs which case. scripts/teeth-shards.tsv gives each case a shard BY
# NAME, balanced by the seconds each case took in CI (scripts/teeth-rebalance.py
# writes it; the cover gate checks it). A case the file does not name falls back to
# its position, the way the shards were cut before the file existed, so a case
# added without touching the file still runs in exactly one shard and the
# partition the cover gate requires holds either way. The file is read once into
# two arrays; the lookup is a compare in the shell, not a process, because it runs
# for every case of every list the cover gate takes (and a glob over one big string
# was seconds per list on the bash 3.2 a Mac ships). The file lists the cases in the
# order this one calls them, so the lookup tries the entry after the last one found
# before it searches the rest.
shard_map="scripts/teeth-shards.tsv"
map_names=()
map_shards=()
if [ -f "$shard_map" ]; then
	while IFS=$'\t' read -r map_shard map_secs map_name; do
		case "$map_shard" in '' | '#'*) continue ;; esac
		map_names+=("$map_name")
		map_shards+=("$map_shard")
	done <"$shard_map"
fi
map_count=${#map_names[@]}
map_next=0
# Sets shard_for to the shard that runs the case called $1 (it sets a variable and
# prints nothing, so that no call forks).
shard_for=""
shard_of() {
	local s="" k
	if [ "$map_next" -lt "$map_count" ] && [ "${map_names[$map_next]}" = "$1" ]; then
		s="${map_shards[$map_next]}"
		map_next=$((map_next + 1))
	else
		k=0
		while [ "$k" -lt "$map_count" ]; do
			if [ "${map_names[$k]}" = "$1" ]; then
				s="${map_shards[$k]}"
				map_next=$((k + 1))
				break
			fi
			k=$((k + 1))
		done
	fi
	case "$s" in
	'' | *[!0-9]*) s=$(( (case_no - 1) % shard_n + 1 )) ;;
	*) if [ "$s" -lt 1 ] || [ "$s" -gt "$shard_n" ]; then s=$(( (case_no - 1) % shard_n + 1 )); fi ;;
	esac
	shard_for="$s"
}

if [ -z "${TEETH_LIST:-}" ] && [ -n "$(git status --porcelain)" ]; then
	printf 'this script mutates tracked files, so it needs a clean tree.\n'
	printf 'commit or stash first; it restores with `git checkout` and cannot\n'
	printf 'tell your edits from its own.\n'
	exit 1
fi

# `git clean` as well as `git checkout`, because a case that PLANTS a file
# (invariant 78's second test binary) leaves an untracked file `checkout`
# cannot see. It is safe only because of the clean-tree refusal above: nothing
# untracked existed before this script started, so nothing of anybody's can be
# removed. Ignored files (target/) are not touched, since there is no `-x`.
restore() {
	git checkout -- . 2>/dev/null
	git clean -fdq -- crates scripts 2>/dev/null
}

# One trap for both, because a second `trap ... EXIT` REPLACES the first
# rather than adding to it. Writing them separately disarmed `restore` on
# every interrupt path, which would leave a mutated tree behind on Ctrl-C.
cleanup() {
	restore
	rm -rf "$baseline_dir"
}
# Made in every mode: a case's gate string names $baseline_dir, and that string is
# expanded when the case is called, before run_case has any chance to skip it. The
# baseline pass runs with the directory of the run that started it, and neither
# removes it nor installs the trap that would.
baseline_dir="${baseline_in:-$(mktemp -d)}"
if [ -z "${TEETH_LIST:-}" ] && [ -z "$phase" ]; then
	trap cleanup EXIT INT TERM
fi


failures=0
cases=0
case_no=0

# run_case <name> <expect: fail|pass> <gate> <python edit> [required output]
#
# The optional last argument is what separates "it failed" from "it failed for
# the reason this case is about". Without it, a case that expects a failure is
# satisfied by any failure at all, including one caused by the harness itself.
run_case() {
	local name="$1" expect="$2" gate="$3" edit="$4" needle="${5:-}"
	# Every call takes a position, in a run, a shard and a list alike, so that the
	# shards and the list agree on which case is which.
	case_no=$((case_no + 1))
	if [ -n "${TEETH_SHARD:-}" ]; then
		shard_of "$name"
		if [ "$shard_for" -ne "$shard_i" ]; then
			return
		fi
	fi
	if [ -n "${TEETH_LIST:-}" ]; then
		printf '%s\n' "$name"
		return
	fi
	cases=$((cases + 1))
	local began=$SECONDS

	# The baseline applies to EVERY case, not only the ones expecting a failure.
	# It was `fail`-only until 2026-08-09, which left the mirror of the bug it was
	# written for: on a gate that is already red, a `pass` case reports OVEREAGER,
	# "the gate failed on something it must not catch", and sends the reader to
	# look at a harmless mutation while the gate was failing without it. Neither
	# verdict means anything on a red gate, so neither is given.
	skip_baseline=0
	if [ "$expect" = fail_env ]; then
		# `fail` with the baseline skipped, for cases whose fault IS the command
		# rather than a mutation: red before and after is the point there.
		expect=fail
		skip_baseline=1
	fi

	# The baseline pass (see below) is this same file run once before the cases,
	# with TEETH_PHASE=baseline: it takes every baseline on the clean tree, keeps
	# them in $baseline_dir, and mutates nothing. A case then finds its baseline
	# already taken. Taken inside the case, as it was until 2026-10-28, a baseline
	# came right after the previous case's restore, which gives every file it put
	# back a new modification time, so cargo rebuilt the crate once for the
	# baseline and a second time for the mutation: two builds per case where one
	# is the case. The verdicts are the same: the baseline is still the gate on
	# the unmutated tree, taken before any mutation instead of between them.
	if [ "$skip_baseline" = 0 ]; then
		local key base_out
		key="$baseline_dir/$(printf '%s' "$gate" | cksum | tr -d ' ')"
		if [ ! -f "$key" ]; then
			local base_began=$SECONDS
			if eval "$gate" >/dev/null 2>&1; then printf 'green' >"$key"; else printf 'red' >"$key"; fi
			# Whatever a gate left behind on the clean tree must not ride into the
			# case that mutates it next.
			restore
			if [ -n "$phase" ]; then
				printf 'baseline  %s  %ss\n' "$name" "$((SECONDS - base_began))"
			fi
		fi
		if [ -z "$phase" ]; then
			base_out="$(cat "$key")"
			if [ "$base_out" = red ]; then
				printf 'UNJUDGEABLE  %s\n             the gate is already failing on a clean tree, so neither a\n             failure nor a pass after the mutation would prove anything\n' "$name"
				failures=$((failures + 1))
				return
			fi
		fi
	fi
	if [ -n "$phase" ]; then
		return
	fi

	if ! python3 -c "$edit"; then
		printf 'BROKEN  %s\n        its mutation did not apply, so this case proved nothing\n' "$name"
		failures=$((failures + 1))
		restore
		return
	fi

	# shellcheck disable=SC2086
	local out
	out=$(eval "$gate" 2>&1)
	local rc=$?
	restore

	# Exit code first. A needle checked before the expectation turns "it did not
	# fail at all" into "it failed for the wrong reason", which is a worse
	# diagnosis than the fault: it sends the reader looking at wording when the
	# gate is toothless. This harness reported exactly that on its own new cases.
	if [ "$expect" = fail ] && [ "$rc" -ne 0 ] && [ -n "$needle" ] &&
		! grep -qF -- "$needle" <<<"$out"; then
		printf 'WRONG REASON  %s\n              it failed, but not saying %s\n' "$name" "$needle"
		failures=$((failures + 1))
		return
	fi

	if [ "$expect" = fail ] && [ "$rc" -eq 0 ]; then
		printf 'TOOTHLESS  %s\n           the gate passed on a fault it exists to catch\n' "$name"
		failures=$((failures + 1))
	elif [ "$expect" = pass ] && [ "$rc" -ne 0 ]; then
		printf 'OVEREAGER  %s\n           the gate failed on something it must not catch\n' "$name"
		failures=$((failures + 1))
	else
		# The seconds are what scripts/teeth-rebalance.py reads from a CI log to
		# balance the shards; they are the case itself, its baseline is the
		# `baseline` line the baseline pass printed.
		printf 'ok  %-58s (%s)  %ss\n' "$name" "$expect" "$((SECONDS - began))"
	fi
}

# A tiny helper for the edits: replace once, and prove it happened.
py() { printf 'import sys\ndef edit(p, a, b):\n    s = open(p).read()\n    assert a in s, "pattern not found in " + p\n    open(p, "w").write(s.replace(a, b, 1))\ndef edit_all(p, a, b):\n    s = open(p).read()\n    assert a in s, "pattern not found in " + p\n    open(p, "w").write(s.replace(a, b))\n%s\n' "$1"; }

# --- the baseline pass ---------------------------------------------------------
#
# Before the first case, the baseline of every case this run will judge is taken
# on the unmutated tree, by running this file once more with TEETH_PHASE=baseline
# (see run_case). It runs the gates and prints a `baseline` line for each one it
# took, and it neither mutates nor judges. A baseline already kept is not taken
# again, so a gate several cases share is run once, as before. A list run takes none.
if [ -z "${TEETH_LIST:-}" ] && [ -z "$phase" ]; then
	pass_began=$SECONDS
	if ! TEETH_PHASE=baseline TEETH_BASELINE_DIR="$baseline_dir" bash "$self"; then
		printf 'BROKEN  the baseline pass did not finish, so no case can be judged\n'
		exit 1
	fi
	printf 'baselines taken on the clean tree in %ss\n' "$((SECONDS - pass_began))"
fi

# --- the teeth run is split into shards, and the split must cover every case ---
#
# The shards are this list filtered by TEETH_SHARD (see the head of this file), and
# scripts/teeth-shards-cover-every-case.sh checks them against the full list. Its
# planted faults edit a COPY of this file, never this one: a case must not rewrite
# the harness that is running it. The copy exists only after the edit, so these
# cases skip the baseline (fail_env); the unmutated harness is judged by the first.
run_case "teeth-shards: the shards together run every case once" pass \
	"./scripts/teeth-shards-cover-every-case.sh" \
	"pass"

run_case "teeth-shards: a filter that drops every fifth case is not a partition" fail_env \
	"./scripts/teeth-shards-cover-every-case.sh scripts/planted-teeth.sh" \
	"$(py 'import shutil
shutil.copy("scripts/gates-have-teeth.sh", "scripts/planted-teeth.sh")
edit("scripts/planted-teeth.sh", "if [ \"$shard_for\" -ne \"$shard_i\" ]; then", "if [ \"$shard_for\" -ne \"$shard_i\" ] || [ $(( case_no % 5 )) -eq 0 ]; then")')" \
	"not a partition"

run_case "teeth-shards: a filter that runs a case in every shard up to its own is not a partition" fail_env \
	"./scripts/teeth-shards-cover-every-case.sh scripts/planted-teeth.sh" \
	"$(py 'import shutil
shutil.copy("scripts/gates-have-teeth.sh", "scripts/planted-teeth.sh")
edit("scripts/planted-teeth.sh", "if [ \"$shard_for\" -ne \"$shard_i\" ]; then", "if [ \"$shard_for\" -gt \"$shard_i\" ]; then")')" \
	"not a partition"

run_case "teeth-shards: a harness that is gone, so the shards measured nothing" fail_env \
	"./scripts/teeth-shards-cover-every-case.sh scripts/no-such-harness.sh" \
	"pass" \
	"measured nothing"

# The shard count is read from ci.yml, where the matrix, TEETH_SHARD and the job
# name each state it. These edit the workflow itself, which `restore` puts back.
run_case "teeth-shards: a matrix that skips a shard disagrees with its divisor" fail \
	"./scripts/teeth-shards-cover-every-case.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "shard: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]", "shard: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13]")')" \
	"disagrees with itself"

run_case "teeth-shards: a divisor left at four under a matrix of twelve" fail \
	"./scripts/teeth-shards-cover-every-case.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "TEETH_SHARD: ${{ matrix.shard }}/12", "TEETH_SHARD: ${{ matrix.shard }}/4")')" \
	"disagrees with itself"

run_case "teeth-shards: the matrix gone from the workflow, so the count measured nothing" fail \
	"./scripts/teeth-shards-cover-every-case.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "shard: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]", "shard: all")')" \
	"measured nothing"

# The shard map (scripts/teeth-shards.tsv) decides which shard runs which case, so it
# is a second place a case can be dropped or doubled. The partition checks above judge
# what the shards LIST and catch a map that drops or doubles a case; these cover what
# only the map can get wrong without changing a list, and the one thing it must not
# break: a case it does not name still runs, once.
run_case "teeth-shards: a map line naming a case that does not exist" fail \
	"./scripts/teeth-shards-cover-every-case.sh" \
	"$(py 'p = "scripts/teeth-shards.tsv"
s = open(p).read()
open(p, "w").write(s + "1\t5\ta case that was renamed away\n")')" \
	"names no case"

run_case "teeth-shards: a map line putting a case in a shard that does not exist" fail \
	"./scripts/teeth-shards-cover-every-case.sh" \
	"$(py 'p = "scripts/teeth-shards.tsv"
lines = open(p).read().split("\n")
i = next(n for n, l in enumerate(lines) if l and not l.startswith("#"))
f = lines[i].split("\t")
f[0] = "999"
lines[i] = "\t".join(f)
open(p, "w").write("\n".join(lines))')" \
	"is not a shard"

run_case "teeth-shards: a map that names one case twice" fail \
	"./scripts/teeth-shards-cover-every-case.sh" \
	"$(py 'p = "scripts/teeth-shards.tsv"
lines = open(p).read().split("\n")
i = next(n for n, l in enumerate(lines) if l and not l.startswith("#"))
lines.insert(i, lines[i])
open(p, "w").write("\n".join(lines))')" \
	"more than once"

run_case "teeth-shards: a map that is gone, so the balance measured nothing" fail \
	"./scripts/teeth-shards-cover-every-case.sh" \
	"$(py 'import os
os.remove("scripts/teeth-shards.tsv")')" \
	"measured nothing"

# Must NOT fail: a case the map does not name is placed by its position, so it runs in
# exactly one shard. This is what lets somebody add a case without touching the map.
run_case "teeth-shards: a case the map does not name still runs in exactly one shard" pass \
	"./scripts/teeth-shards-cover-every-case.sh" \
	"$(py 'p = "scripts/teeth-shards.tsv"
lines = open(p).read().split("\n")
i = next(n for n, l in enumerate(lines) if l and not l.startswith("#"))
del lines[i]
open(p, "w").write("\n".join(lines))')"

# --- invariant 1: core stays dependency-minimal ----------------------------

run_case "core-deps: a dependency core is not allowed" fail \
	"./scripts/core-deps.sh" \
	"$(py 'edit("crates/core/Cargo.toml", "sha2 = \"0.10\"", "sha2 = \"0.10\"\nutoipa = \"5\"")')"

run_case "core-deps: an allowed dependency removed" fail \
	"./scripts/core-deps.sh" \
	"$(py 'edit("crates/core/Cargo.toml", "regex = \"1\"", "")')"

# No mutation: the fault is the environment, so the edit is a no-op that still
# has to be a real statement for the harness to accept it.
run_case "core-deps: cargo missing, so it measured nothing" fail_env \
	"env PATH=/usr/bin:/bin ./scripts/core-deps.sh" \
	"pass" \
	"measured nothing"

# --- invariant 3: core types stay behind the Cloud DTO boundary ------------

run_case "dto-boundary: a core type on a DTO through value_type" fail \
	"./scripts/dto-boundary.sh" \
	"$(py 'edit("crates/cloud/src/http.rs", "struct BudgetBody {\n    budget_usd: f64,", "struct BudgetBody {\n    budget_usd: f64,\n    #[schema(value_type = String)]\n    entry: tokenfuse_core::audit::AuditEntry,")')"

run_case "dto-boundary: an exception whose reason stopped holding" fail \
	"./scripts/dto-boundary.sh" \
	"$(py 'edit("crates/core/src/mcpreport.rs", "pub enum Severity {", "pub enum Severity {\n    Custom(String),")')" \
	"has stopped being true"

# --- invariant 5: the replicated ledger keeps its recorded shape -----------

run_case "replicated-shape: a field added to the replicated state" fail \
	"./scripts/replicated-shape.sh" \
	"$(py 'edit("crates/cluster/src/types.rs", "    pub steps: u32,", "    pub steps: u32,\n    pub tenant: String,")')"

run_case "replicated-shape: a type renamed, so it measured nothing" fail \
	"./scripts/replicated-shape.sh" \
	"$(py 'edit("crates/cluster/src/types.rs", "pub struct RunState {", "pub struct RunAccounting {")')" \
	"cannot be checked"

# --- invariant 12: stated numbers match the repository ---------------------

# The gate counts the suite by running `cargo test --all`, which is the whole
# workspace, and each case below used to run it twice (the baseline, then the
# mutation): 300 seconds a case. None of these mutations touches a line of Rust, so
# the count is the same for every one of them, and the gate can be handed the output
# of one run. The first case in a run that needs it makes the file; the rest read it.
# The count is still the real one: the gate runs the suite itself when it has no file.
stated_gate="STATED_NUMBERS_SUITE_OUTPUT=$baseline_dir/suite-output.txt ./scripts/stated-numbers.sh"

# The mutant reads the badge and adds one, rather than naming today's figure.
# It used to name it, and that made this case break every time the suite grew:
# the count moved to 757, the pattern stopped matching, and the harness reported
# BROKEN on a gate that was working. A case that has to be edited whenever the
# thing it watches changes is a case somebody deletes.
badge_now=$(grep -o 'badge/tests-[0-9]*-' README.md | head -1)
badge_next="badge/tests-$(($(printf '%s' "$badge_now" | tr -dc '0-9') + 1))-"

run_case "stated-numbers: the badge disagrees with the suite" fail \
	"$stated_gate" \
	"$(py "edit(\"README.md\", \"$badge_now\", \"$badge_next\")")"

# The version badge, planted the same way: read today's value rather than
# naming it, so this case does not go BROKEN the next time a tag is cut and
# the README is bumped to match. v0.0.1 is safe as the stale target because
# no real tag will ever sort behind it.
version_badge_now=$(grep -oE 'badge/release-v[0-9]+\.[0-9]+\.[0-9]+-brightgreen' README.md | head -1)

run_case "stated-numbers: the version badge disagrees with the newest tag" fail \
	"$stated_gate" \
	"$(py "edit(\"README.md\", \"$version_badge_now\", \"badge/release-v0.0.1-brightgreen\")")" \
	"the release badge says"

# The one case that must NOT fail. PROGRESS.md is prose that will keep quoting
# older counts while explaining how they drifted, and reading the whole file
# once made this gate fail on a paragraph recording its own history lesson.
run_case "stated-numbers: an old count quoted in prose elsewhere" pass \
	"$stated_gate" \
	"$(py 'edit("PROGRESS.md", "## Current stage", "Once **512 passing**, now more.\n\n## Current stage")')"

# The suite output the gate is handed is read, and counted exactly as a run of its own
# would be. These three take the suite out of the picture, so they run no cargo: a count
# that disagrees with the badge fails (and the real suite, which agrees with it, would
# have passed, so a gate that ignored the file would be caught here), an output with no
# result line in it measured nothing, and an output that agrees passes. The first two
# are the fault itself and not a mutation, so they skip the baseline (fail_env).
badge_count="$(printf '%s' "$badge_now" | tr -dc '0-9')"

run_case "stated-numbers: a suite output that counts fewer tests than the badge says" fail_env \
	"printf 'test result: ok. 1 passed; 0 failed\n' >\"$baseline_dir/short-suite.txt\" && STATED_NUMBERS_SUITE_OUTPUT=\"$baseline_dir/short-suite.txt\" ./scripts/stated-numbers.sh" \
	"pass" \
	"the badge says"

run_case "stated-numbers: a suite output with no result line in it, so it measured nothing" fail_env \
	"printf 'Compiling tokenfuse-core\n' >\"$baseline_dir/empty-suite.txt\" && STATED_NUMBERS_SUITE_OUTPUT=\"$baseline_dir/empty-suite.txt\" ./scripts/stated-numbers.sh" \
	"pass" \
	"measured nothing"

run_case "stated-numbers: a suite output that agrees with the badge passes without a second run" pass \
	"printf 'test result: ok. $badge_count passed; 0 failed\n' >\"$baseline_dir/agreeing-suite.txt\" && STATED_NUMBERS_SUITE_OUTPUT=\"$baseline_dir/agreeing-suite.txt\" ./scripts/stated-numbers.sh" \
	"pass"

# --- invariant 4: claims about coverage stay recorded ----------------------

run_case "honest-claims: a control upgraded, which is over-claiming" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("crates/core/src/compliance.rs", "enforcement: Enforcement::Partial", "enforcement: Enforcement::Enforced")')" \
	"UPGRADED"

# 2026-10-13, the OWASP MCP rows. A Partial row that gained Enforced is the same
# over-claim as any upgrade, and the row's own limits are what make Partial true.
run_case "honest-claims: the MCP door row upgraded to Enforced, which is over-claiming" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("crates/core/src/compliance.rs", "feature: \"crate::mcpdoor, crate::xaadoor, crate::mcpbroker bind refusal\",\n        enforcement: Enforcement::Partial,", "feature: \"crate::mcpdoor, crate::xaadoor, crate::mcpbroker bind refusal\",\n        enforcement: Enforcement::Enforced,")')" \
	"UPGRADED"

# The framework declared under a different id than the rows cite. The rows still
# claim OWASP-MCP-2025, so the list the surfaces render no longer carries it.
run_case "honest-claims: the OWASP MCP framework id renamed in FRAMEWORK_VERSIONS" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("crates/core/src/compliance.rs", "        \"OWASP-MCP-2025\",\n        \"OWASP MCP Top 10\",", "        \"OWASP-MCP-2026\",\n        \"OWASP MCP Top 10\",")')" \
	"gone from the catalog entirely"

run_case "honest-claims: README stops stating a limitation" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit_all("README.md", "fail-open", "resilient-mode"); edit_all("README.md", "Fail-open", "Resilient-mode")')" \
	"no longer states"

# 2026-12-29: FOCUS 1.5 was ratified on 2026-12-03, and a file that names it no
# longer calls it a candidate. Each of the three spellings, a candidate of
# something else that must not fire it, and the subject taken away.
run_case "honest-claims: FOCUS 1.5 called a release candidate again" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "// -- FOCUS 1.5 (ratified 2026-12-03)", "// -- FOCUS 1.5 (release candidate)")')" \
	"release candidate"

run_case "honest-claims: the hyphenated spelling in the --spec refusal" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "or FOCUS 1.5 names (--spec 1.5)", "or FOCUS 1.5 release-candidate names (--spec 1.5)")')" \
	"release candidate"

run_case "honest-claims: release candidate wrapped over two comment lines" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "// -- FOCUS 1.5 (ratified 2026-12-03)", "// -- FOCUS 1.5 (release\n// candidate)")')" \
	"release candidate"

run_case "honest-claims: 1.5 RC in the subcommand help" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("crates/gateway/src/main.rs", "(FOCUS 1.5: --spec 1.5 --billing-account-id <id>)", "(FOCUS 1.5 RC: --spec 1.5 --billing-account-id <id>)")')" \
	"release candidate"

run_case "honest-claims: a release candidate of something that is not FOCUS" pass \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("docs/invariants/1.md", "`tokenfuse-core`", "`tokenfuse-core` (never pin a release candidate here)")')"

run_case "honest-claims: nothing names FOCUS 1.5, so the wording rule measured nothing" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'import subprocess
for p in subprocess.run(["git", "grep", "-lE", "FOCUS 1[.]5|--spec 1[.]5", "--", "README.md", "crates", "docs", "features", "compat", "contracts"], capture_output=True, text=True, check=True).stdout.split():
    s = open(p).read().replace("FOCUS 1.5", "FOCUS next").replace("--spec 1.5", "--spec next")
    open(p, "w").write(s)')" \
	"measured nothing"

run_case "honest-claims: the catalog parse broke, so it measured nothing" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit_all("crates/core/src/compliance.rs", "control_id:", "control_ident:")')" \
	"measured nothing"

# The same invariant one level up. A control's GRADE is a claim about how well
# this product enforces something; which of the two framework lists a framework
# sits in is the claim about whether it enforces any of it at all, and moving a
# framework from the relevant-not-enforced list into the enforced one is the
# same over-claim where `Enforcement` cannot see it.

run_case "honest-claims: a merely-relevant framework promoted to enforced" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("crates/core/src/compliance.rs", "    (\n        \"NIS2\",", "    (\"ISO-23894\", \"ISO/IEC 23894\", \"2023\"),\n    (\n        \"NIS2\",")')" \
	"does NOT enforce and is now in the enforced framework list"

# Renaming the id rather than inserting a whole second row, and the reason is
# this file's own warning about escaping rather than taste. The insert version
# was written first and its replacement text contained `{ ..., ..., ... }`,
# which bash BRACE-EXPANDS even inside the quoted command substitution: one
# argument became seven, `run_case` was called with eleven, the python program
# arrived as the needle, and the mutation applied a mangled edit. It was
# reported as WRONG REASON and not as a pass, which is the only reason anybody
# saw it. `@measured` 2026-08-26. A mutation here may not contain a brace pair
# with a comma between the braces.
#
# The rename fires two findings and that is honest about what it is: the new id
# is unrecorded and the old one has gone from the catalog. The needle pins the
# branch this case exists for, so the other cannot stand in for it.
run_case "honest-claims: a new relevance claim nobody recorded" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("crates/core/src/compliance.rs", "framework_id: \"ISO-23894\"", "framework_id: \"ISO-42001\"")')" \
	"claims to be relevant to"

# The subject taken away. An emptied category is the shape this one actually
# arrives in: a framework is dropped, the list goes to `&[]`, and every Rust
# assertion over it becomes vacuously true at the same moment. The gate has to
# say it measured nothing rather than report a clean run.
run_case "honest-claims: the relevance category emptied, so it measured nothing" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'import re
s = open("crates/core/src/compliance.rs").read()
a = s.index("pub const RELEVANT_FRAMEWORKS")
b = s.index("\n}];", a) + 4
open("crates/core/src/compliance.rs", "w").write(
    s[:a] + "pub const RELEVANT_FRAMEWORKS: &[RelevantFramework] = &[];" + s[b:])')" \
	"measured nothing"

# And the one it must NOT fire on. The three prose fields on a relevance row are
# the argument, not the claim, and they will be reworded: a gate that fails on
# an edit to `relevance` would be turned off by the first person to improve the
# wording, and it would take the promotion check with it.
run_case "honest-claims: a relevance row reworded but not moved" pass \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("crates/core/src/compliance.rs", "    relevance: \"Its risk-treatment clauses", "    relevance: \"REWORDED. Its risk-treatment clauses")')"

# --- invariant 16: a documented command can start a gateway ----------------

run_case "runnable-quickstart: the headline command loses its flag" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("README.md", "docker run -p 4100:4100 -e TOKENFUSE_ALLOW_STUB=1 -e TOKENFUSE_PROFILE=observe ghcr.io/taipanbox/tokenfuse", "docker run -p 4100:4100 -e TOKENFUSE_PROFILE=observe ghcr.io/taipanbox/tokenfuse")')" \
	"cannot start a gateway"

# Invariant 136: the image binds 0.0.0.0, and the governed profile refuses that
# with nothing authenticating its callers. A command that drops the profile and
# names no auth must be named, even though it still names the stub.
run_case "runnable-quickstart: the headline command loses its profile" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("README.md", "docker run -p 4100:4100 -e TOKENFUSE_ALLOW_STUB=1 -e TOKENFUSE_PROFILE=observe ghcr.io/taipanbox/tokenfuse", "docker run -p 4100:4100 -e TOKENFUSE_ALLOW_STUB=1 ghcr.io/taipanbox/tokenfuse")')" \
	"authenticates its callers"

run_case "runnable-quickstart: the compose gateway loses its profile" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("cloud/docker-compose.yml", "      TOKENFUSE_PROFILE: \"observe\"", "")')" \
	"authenticates its callers"

# The compose stack is the case that would have failed on somebody else's
# machine rather than in a document, so it gets its own case.
run_case "runnable-quickstart: the compose gateway loses its flag" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("cloud/docker-compose.yml", "      TOKENFUSE_ALLOW_STUB: \"1\"", "")')" \
	"crash-loops"

# The one that must NOT fire, carrying both exclusions. `tokenfuse mcp-scan`,
# `tokenfuse top` and `tokenfuse constants` share the binary with the gateway
# and need no provider; and a line with an ellipsis is prose ABOUT a command,
# which this repository writes a great deal of, since the fault the gate exists
# for has to be explained somewhere. A gate that flags either is deleted by
# whoever is unblocking CI.
run_case "runnable-quickstart: a subcommand and a prose ellipsis" pass \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("README.md", "## 📜 License", "```bash\ndocker run ghcr.io/taipanbox/tokenfuse mcp-scan --url https://mcp.example.com/rpc\n```\n\nRunning `docker run ... ghcr.io/taipanbox/tokenfuse` with no provider exits 2.\n\n## 📜 License")')"

run_case "runnable-quickstart: the compose image renamed, so it measured nothing" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("cloud/docker-compose.yml", "image: ghcr.io/taipanbox/tokenfuse:", "image: ghcr.io/taipanbox/tokenfuse-gw:")')" \
	"measured nothing"

# The control plane in the same stack, which binds loopback unless told
# otherwise: without the host variable nothing outside its container reaches it,
# published on every interface it is on the host's network, and a key written
# into this public file is everybody's key.
run_case "runnable-quickstart: the compose control plane loses its host" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("cloud/docker-compose.yml", "      TOKENFUSE_CLOUD_HOST: \"0.0.0.0\"\n", "")')" \
	"nothing outside the container can reach it"

run_case "runnable-quickstart: the control plane published on every interface" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("cloud/docker-compose.yml", "\"127.0.0.1:8080:8080\"", "\"8080:8080\"")')" \
	"on every interface"

run_case "runnable-quickstart: a key written into the compose file" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("cloud/docker-compose.yml", "TOKENFUSE_CLOUD_KEYS: \"${TOKENFUSE_DEMO_ADMIN_KEY", "TOKENFUSE_CLOUD_KEYS: \"devkey:demo:admin,${TOKENFUSE_DEMO_ADMIN_KEY")')" \
	"written into the file"

run_case "runnable-quickstart: the control-plane image renamed, so it measured nothing" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("cloud/docker-compose.yml", "tokenfuse-control-plane:", "tokenfuse-cp:")')" \
	"measured nothing"

# The compose images name the release the README badge names, because the
# release workflow publishes version tags only (since #273, no `:latest`): a
# stack pinned to `:latest` asks for an image that does not exist.
run_case "runnable-quickstart: a compose image back on latest" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("cloud/docker-compose.yml", "image: ghcr.io/taipanbox/tokenfuse-dashboard:v", "image: ghcr.io/taipanbox/tokenfuse-dashboard:latest-was-v")')" \
	"no release publishes"

# The commands that moved out of the README carry the release too.
run_case "runnable-quickstart: a docs page left on an older image" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit("docs/get-started.md", "ghcr.io/taipanbox/tokenfuse:v", "ghcr.io/taipanbox/tokenfuse:v0.0.1-was-v")')" \
	"and the README badge says"

run_case "runnable-quickstart: a docs page that names no image" fail \
	"./scripts/runnable-quickstart.sh" \
	"$(py 'edit_all("docs/verify.md", "ghcr.io/taipanbox/tokenfuse:", "ghcr.io/taipanbox/tokenfuse at ")')" \
	"names no tagged image"

# --- the published stack constants match the Rust --------------------------
#
# The odd one out among the gates: it BUILDS instead of parsing text, so this
# case costs a recompile of core and the gateway. That is the right price for
# the one check whose whole job is that a published value is what the code says
# it is, and no regex can ask `EventType::severity` what it returns.
#
# The mutation is the fault this exists for, in the form it actually arrives:
# somebody edits a wire string and does not regenerate the file other
# repositories read. The needle keeps a failed BUILD from passing as a caught
# fault, which would be the toothless case wearing the right exit code.

run_case "constants: a wire string changed without regenerating" fail \
	"./scripts/constants.sh" \
	"$(py 'edit("crates/core/src/breaker.rs", "BreakerReason::LoopDetected => \"loop_detected\",", "BreakerReason::LoopDetected => \"loop_detected_v2\",")')" \
	"disagrees with the Rust"

# --- invariant 11: a silenced advisory carries a reason that still holds ----
#
# This gate had no case here at all until 2026-08-09, while CLAUDE.md said it
# was "verified by pointing the recorded crate at one that IS built, which fails
# it, and by adding an ignore with no recorded reason, which also fails it".
# Both were true. Both were done by hand once, in the session that wrote it, and
# nothing had run them since. That is the state this whole harness exists to end,
# and the gate holding the ignore list is a poor one to leave in it: an ignore
# that has stopped being justified reports zero for a vulnerability that now
# reaches production code.
#
# None of the three reaches `cargo audit` itself, so they cost no advisory-db
# fetch. They fail in the reachability check that runs before it.

# A check that asks another repository a question must give the same answer
# whether or not it inherited a hook's environment. git exports GIT_DIR into a
# hook, `git -C <elsewhere>` keeps it, and this check read the advisory
# database's working tree against this repository's index. Found in trailryx on
# 2026-08-26 and here by estate-gates C9.
#
# There is deliberately no matching `fail` case putting the leak back: the
# check sits behind the database existing, a machine that has never run
# cargo-audit has none, and the case would then report TOOTHLESS rather than
# proving anything. trailryx wrote one, watched CI call it toothless, and
# removed it. The fail direction is pinned by the measurement in audit.sh's own
# comment and not by this harness.
run_case "audit: the same answer under a hook's environment" pass \
	"GIT_DIR=\"\$PWD/.git\" ./scripts/audit.sh" \
	""

run_case "audit: an ignore with no reason recorded" fail \
	"./scripts/audit.sh" \
	"$(py 'edit(".cargo/audit.toml", "RUSTSEC-2026-0235", "RUSTSEC-2026-0235\", \"RUSTSEC-2020-0001")')" \
	"no reason recorded for it"

# The recorded reason lives in the gate, so this case mutates the gate rather
# than the tree it reads. Pointing it at a crate that IS compiled is the exact
# shape of an ignore whose justification has stopped holding.
run_case "audit: a recorded crate that is actually built" fail \
	"./scripts/audit.sh" \
	"$(py 'edit("scripts/audit.sh", "\"RUSTSEC-2026-0235\": \"rkyv\",", "\"RUSTSEC-2026-0235\": \"serde\",")')" \
	"IS in the build graph"

# The other kind of reason: an unmaintained crate we only get through others.
run_case "audit: an ignored unmaintained crate becomes a direct dependency" fail \
	"./scripts/audit.sh" \
	"$(py 'edit("crates/core/Cargo.toml", "[dependencies]\n", "[dependencies]\nhumantime = \"2\"\n")')" \
	"is a direct dependency of tokenfuse-core"

run_case "audit: no ignore list left to check" fail \
	"./scripts/audit.sh" \
	"$(py 'import os; os.remove(".cargo/audit.toml")')" \
	"no single source"

# The second kind of reason ("built, but only through callers the advisory does
# not touch, until a named release") carried nine cases here while it held the
# zstd and zstd-safe ignores. Those ignores and that check were removed on
# 2026-12-05, when upstream published fixes the lockfiles could take, and the
# cases went with them: a case that plants faults into a check that no longer
# exists measures nothing.

# --- two subjects taken away, on gates that had no such case ----------------
#
# Both refuse correctly today. Neither had anything asserting it, which is the
# difference between a property and a property somebody has watched hold.

run_case "stated-numbers: no badge left to compare against" fail \
	"$stated_gate" \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"!\[[^]]*\]\(https://img.shields.io/badge/tests-\d+-[a-z]+[^)]*\)", s)
assert m, "no test badge in README.md"
open("README.md","w").write(s.replace(m.group(0), "", 1))')" \
	"nothing to compare against"

run_case "stated-numbers: the version badge line removed, so it measured nothing" fail \
	"$stated_gate" \
	"$(py 'import re
s = open("README.md").read()
m = re.search(r"!\[release\]\(https://img.shields.io/badge/release-v\d+\.\d+\.\d+-[a-z]+\)", s)
assert m, "no release badge in README.md"
open("README.md","w").write(s.replace(m.group(0), "", 1))')" \
	"measured nothing"

run_case "constants: the published artifact deleted" fail \
	"./scripts/constants.sh" \
	"$(py 'import os; os.remove("contracts/tokenfuse-constants.json")')" \
	"does not exist"

# --- the scenarios stay bound to tests --------------------------------------
#
# Three cases, because this gate's three ways of being useless are different
# faults. A binding pointing at a test that was renamed is the one that happens
# on its own; a scenario nobody bound is the one that happens while somebody is
# writing prose in a hurry; and a features/ directory that has gone missing is
# the shape this repository has been bitten by twice, where a check reads
# nothing and reports success.

run_case "features-are-bound: a binding names a test that is gone" fail \
	"./scripts/features-are-bound.sh" \
	"$(py 'edit("features/dependency-failed.feature", "@test:a_provider_that_cannot_be_reached_is_recorded", "@test:a_provider_that_cannot_be_reached")')" \
	"names no test"

run_case "features-are-bound: a scenario with nothing behind it" fail \
	"./scripts/features-are-bound.sh" \
	"$(py 'edit("features/dependency-failed.feature", "  # @test:a_healthy_call_reports_no_dependency_failure\n", "")')" \
	"proves nothing"

run_case "features-are-bound: the subject taken away entirely" fail \
	"./scripts/features-are-bound.sh" \
	"$(py 'import shutil; shutil.rmtree("features")')" \
	"not a pass"

# And the one it must NOT fire on. A scenario may be bound to a test in
# crates/*/tests/ as well as to one inside a module, and the two are written
# differently (`async fn name(` against `fn name(`); a gate that only found one
# of them would send somebody deleting perfectly good scenarios.
run_case "features-are-bound: an integration-test binding is still a binding" pass \
	"./scripts/features-are-bound.sh" \
	"$(py 'edit("features/dependency-failed.feature", "Scenario: Governance is silently off", "Scenario: governance is silently off")')"

# --- invariant 22: every tool CI installs is pinned ------------------------
#
# The two `pass` cases here matter as much as the failures. This gate reads
# workflow files as text, and the comment above the radar step quotes the old
# unpinned command verbatim to explain what went wrong; a scanner that fails on
# that sentence teaches people to stop writing down why. `rustup toolchain
# install` is a channel rather than a crate and must never be a finding either.

run_case "pinned-installs: a cargo install loses its version" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "cargo install cargo-audit --version 0.22.2 --locked", "cargo install cargo-audit --locked")')" \
	"needs a version"

run_case "pinned-installs: a cargo install loses --locked" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "cargo install bpf-linker --version 0.10.4 --locked", "cargo install bpf-linker --version 0.10.4")')" \
	"--locked"

run_case "pinned-installs: a pip install loses its ==" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "pip install pytest==9.1.1", "pip install pytest")')" \
	"pkg==X.Y.Z"

run_case "pinned-installs: a floating package after a pinned one" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "pip install openapi-spec-validator==0.9.0", "pip install openapi-spec-validator==0.9.0 requests")')" \
	"pkg==X.Y.Z"

run_case "pinned-installs: a floating package beside a requirements file" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "pip install openapi-spec-validator==0.9.0", "pip install -r requirements.txt requests")')" \
	"pkg==X.Y.Z"

run_case "pinned-installs: a floating npm package beside a pinned one" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "pip install openapi-spec-validator==0.9.0", "npm install -g left@1.0.0 right")')" \
	"pkg@X.Y.Z"

run_case "pinned-installs: a floating apt package beside a pinned one" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "pip install openapi-spec-validator==0.9.0", "apt-get install -y left=1.0 right")')" \
	"or an explicit pkg=version"

run_case "pinned-installs: a floating crate beside a pinned one" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "pip install openapi-spec-validator==0.9.0", "cargo install --locked left@1.0.0 right")')" \
	"a version (--version X.Y.Z)"

run_case "pinned-installs: options with values beside pinned packages" pass \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "pip install openapi-spec-validator==0.9.0", "pip install --only-binary :all: --index-url https://pypi.org/simple openapi-spec-validator==0.9.0 && true")')"

run_case "pinned-installs: a toolchain channel is not a tool install" pass \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "      - run: rustup toolchain install stable", "      - run: rustup toolchain install stable\\n      - run: rustup toolchain install nightly")')"

run_case "pinned-installs: an unpinned command quoted in a comment" pass \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "      # Pinned, and the pin is the point.", "      # Historic note: this step read `cargo install bpf-linker` and `pip install foo`.\\n      # Pinned, and the pin is the point.")')"

# Take the subject away. Every install command in this repository lives in
# so neutralising the verb in every workflow that carries one leaves the gate
# with nothing to read, and a check that cannot tell "found no faults" from
# "found nothing to check" is the most expensive mistake this estate makes in
# its tooling.
#
# EVERY file, and the list grew on 2026-09-01. It named ci.yml and bench.yml,
# which was the whole set until release.yml gained a musl-tools install. One
# install left standing anywhere means the gate correctly reports OK, the
# mutation no longer empties anything, and this case went TOOTHLESS: it passed
# on the fault it exists to catch. Nothing about the gate changed. A case added
# for one file was quietly disarmed by an install added to another.
run_case "pinned-installs: no install commands left, so it measured nothing" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit_all(".github/workflows/ci.yml", " install ", " nstall ")
edit_all(".github/workflows/bench.yml", " install ", " nstall ")
edit_all(".github/workflows/release.yml", " install ", " nstall ")
edit_all(".github/workflows/sdk-publish.yml", " install ", " nstall ")
edit_all(".github/workflows/mutation.yml", " install ", " nstall ")')" \
	"measured nothing"

# --- the snapshot probe: fails in a minute, not an hour -------------------
# All three run offline. The fault is a base address nothing listens on (port
# 9, discard, closed everywhere this runs); the non-fault is a one-shot local
# server that answers the pinned InRelease once and exits on its own, so no
# process is left behind and nothing here needs kill; and with APT_SNAPSHOT
# unset the probe must say so rather than probe nothing and pass.
run_case "apt-snapshot-probe: the service is unreachable" fail_env \
	"env APT_SNAPSHOT=20260820T000000Z APT_SNAPSHOT_BASE=http://127.0.0.1:9 ./scripts/apt-snapshot-probe.sh" \
	"pass" \
	"is not serving snapshot"

run_case "apt-snapshot-probe: the service answers, so it must not fire" pass \
	"( d=\$(mktemp -d); mkdir -p \"\$d/ubuntu/20260820T000000Z/dists/noble\"; echo Origin: Ubuntu >\"\$d/ubuntu/20260820T000000Z/dists/noble/InRelease\"
	python3 - \"\$d\" <<'PYSRV' &
import http.server, os, socketserver, sys
os.chdir(sys.argv[1])
class Q(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
srv = socketserver.TCPServer(('127.0.0.1', 0), Q)
open(os.path.join(sys.argv[1], 'port'), 'w').write(str(srv.server_address[1]))
srv.timeout = 15
srv.handle_request()
srv.server_close()
PYSRV
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do [ -s \"\$d/port\" ] && break; sleep 0.25; done
	if [ ! -s \"\$d/port\" ]; then echo 'the one-shot server never bound a port, so this case measured nothing'; wait; rm -rf \"\$d\"; exit 1; fi
	env APT_SNAPSHOT=20260820T000000Z APT_SNAPSHOT_BASE=http://127.0.0.1:\$(cat \"\$d/port\") ./scripts/apt-snapshot-probe.sh; rc=\$?; wait; rm -rf \"\$d\"; exit \$rc )" \
	"pass"

run_case "apt-snapshot-probe: no pin given, so it measured nothing" fail_env \
	"env -u APT_SNAPSHOT ./scripts/apt-snapshot-probe.sh" \
	"pass" \
	"APT_SNAPSHOT is not set"

run_case "pinned-installs: an apt install loses its snapshot" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/bench.yml", "sudo apt-get install -y --snapshot \"$APT_SNAPSHOT\" wrk", "sudo apt-get install -y wrk")')" \
	"--snapshot YYYYMMDDTHHMMSSZ"

# The runner image is the layer the snapshot pin above stands on. A snapshot
# pinned onto a rolling label is half a pin, so the same gate holds both.
run_case "pinned-installs: a runner label goes back to -latest" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "runs-on: ubuntu-24.04", "runs-on: ubuntu-latest")')" \
	"rolls to the next OS release"

# A container is the pin for every tool inside it, so it is named by digest
# (2026-12-10, the radar job moved into the shared builder image). A tag alone
# and a variable fail; a tag beside a digest is still a digest and passes.
run_case "pinned-installs: a container named by tag only" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'import re
p = ".github/workflows/ci.yml"
s = open(p).read()
t = re.sub(r"rust-builder@sha256:[0-9a-f]{64}", "rust-builder:stable", s, count=1)
assert t != s, "no digest-pinned container in " + p
open(p, "w").write(t)')" \
	"has no digest"

run_case "pinned-installs: a container named by a variable" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'import re
p = ".github/workflows/ci.yml"
s = open(p).read()
t = re.sub(r"ghcr\.io/taipanbox/rust-builder@sha256:[0-9a-f]{64}", "${{ vars.BUILDER_IMAGE }}", s, count=1)
assert t != s, "no digest-pinned container in " + p
open(p, "w").write(t)')" \
	"named by a variable"

run_case "pinned-installs: an inline container with a tag" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "    name: cloud apns (feature build)\n    runs-on: ubuntu-24.04\n", "    name: cloud apns (feature build)\n    runs-on: ubuntu-24.04\n    container: rust:1.100\n")')" \
	"has no digest"

run_case "pinned-installs: a container with a tag beside its digest is pinned" pass \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "rust-builder@sha256:", "rust-builder:stable@sha256:")')"

# The musl linker (2026-12-10): zig from PyPI by version and wheel hash,
# cargo-zigbuild from crates.io by version with --locked, and both REQUIRED
# wherever `cargo zigbuild` runs. Each case removes one half of one pin; the
# last two remove an install outright while the build still names zigbuild,
# which the per-command rules above cannot see because there is no command
# left for them to read.
run_case "pinned-installs: zig installed without --require-hashes" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/release.yml", "-m pip install --require-hashes --no-deps", "-m pip install --no-deps")')" \
	"needs --require-hashes"

run_case "pinned-installs: the zig requirements lose their hashes" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'import re
p = ".github/requirements/ziglang.txt"
s = open(p).read()
t = re.sub(r" \\\n\s+--hash=sha256:[0-9a-f]+", "", s)
assert t != s, "no hash to remove in " + p
open(p, "w").write(t)')" \
	"carries no --hash=sha256"

run_case "pinned-installs: the zig requirement loses its ==" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/requirements/ziglang.txt", "ziglang==0.17.1", "ziglang")')" \
	"ziglang==X.Y.Z"

run_case "pinned-installs: zig installed by name, not from the hashed file" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/release.yml", "-r .github/requirements/ziglang.txt", "ziglang==0.17.1")')" \
	"zig installed by name"

run_case "pinned-installs: zig from a download instead of PyPI" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/release.yml", "python3 -m venv \"$RUNNER_TEMP/zig\"", "python3 -m venv \"$RUNNER_TEMP/zig\"\n          curl -LO https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz")')" \
	"zig from another source"

run_case "pinned-installs: cargo-zigbuild loses its version" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/release.yml", "cargo install cargo-zigbuild --version 0.24.1 --locked", "cargo install cargo-zigbuild --locked")')" \
	"needs a version"

run_case "pinned-installs: cargo-zigbuild loses --locked" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/release.yml", "cargo install cargo-zigbuild --version 0.24.1 --locked", "cargo install cargo-zigbuild --version 0.24.1")')" \
	"needs --locked"

run_case "pinned-installs: cargo zigbuild runs with no zig installed" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'import re
p = ".github/workflows/release.yml"
s = open(p).read()
t = re.sub(r"\n[^\n]*-m pip install --require-hashes[^\n]*", "", s, count=1)
assert t != s, "no zig install to remove in " + p
open(p, "w").write(t)')" \
	"no pinned zig installed"

run_case "pinned-installs: cargo zigbuild runs with no cargo-zigbuild installed" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit(".github/workflows/release.yml", "          cargo install cargo-zigbuild --version 0.24.1 --locked\n", "")')" \
	"no pinned cargo-zigbuild installed"

# --- the publish workflow tests with what CI tests with (invariant 174) -----

run_case "sdk-publish: the publish job lacks what the tests need" fail \
	"./scripts/sdk-publish-matches-ci.sh" \
	"$(py 'edit(".github/workflows/sdk-publish.yml", "          pip install httpx==0.28.1 cryptography==46.0.7\n", "")')" \
	"does not install httpx==0.28.1"

run_case "sdk-publish: CI moves a version and the publish job stays" fail \
	"./scripts/sdk-publish-matches-ci.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "cryptography==46.0.7", "cryptography==46.0.8")')" \
	"does not install cryptography==46.0.8"

run_case "sdk-publish: the publish job installs what CI does not" fail \
	"./scripts/sdk-publish-matches-ci.sh" \
	"$(py 'edit(".github/workflows/sdk-publish.yml", "pytest==9.1.1 build", "pytest==9.1.1 requests==2.32.5 build")')" \
	"installs requests==2.32.5"

run_case "sdk-publish: the pins in another order and on one line are the same" pass \
	"./scripts/sdk-publish-matches-ci.sh" \
	"$(py 'edit(".github/workflows/sdk-publish.yml", "          pip install pytest==9.1.1 build==1.6.1\n          pip install httpx==0.28.1 cryptography==46.0.7\n", "          pip install cryptography==46.0.7 httpx==0.28.1 build==1.6.1 pytest==9.1.1\n")')"

run_case "sdk-publish: the build tool moves in the publish job alone" fail \
	"./scripts/sdk-publish-matches-ci.sh" \
	"$(py 'edit(".github/workflows/sdk-publish.yml", "build==1.6.1", "build==1.3.0")')" \
	"installs build==1.3.0"

run_case "sdk-publish: CI stops building the package" fail \
	"./scripts/sdk-publish-matches-ci.sh" \
	"$(py 'edit(".github/workflows/ci.yml", "        run: python -m build\n", "        run: python --version\n")')" \
	"does not build the package"

run_case "sdk-publish: the job with the token checks the code out" fail \
	"./scripts/sdk-publish-matches-ci.sh" \
	"$(py 'edit(".github/workflows/sdk-publish.yml", "      - uses: actions/download-artifact@", "      - uses: actions/checkout@v7\n      - uses: actions/download-artifact@")')" \
	"holds the PyPI token and brings code in"

run_case "sdk-publish: the job that runs the code can mint a token" fail \
	"./scripts/sdk-publish-matches-ci.sh" \
	"$(py 'edit(".github/workflows/sdk-publish.yml", "    permissions:\n      contents: read\n    env:", "    permissions:\n      contents: read\n      id-token: write\n    env:")')" \
	"runs the code and can mint a token"

run_case "sdk-publish: the build job renamed, so it measured nothing" fail \
	"./scripts/sdk-publish-matches-ci.sh" \
	"$(py 'edit(".github/workflows/sdk-publish.yml", "\n  build:\n", "\n  package:\n")')" \
	"measured nothing"

# --- both processes configure the same doors --------------------------------

# The fault this gate was written for, planted as it actually happened: a door
# wired into one process and not the other. Measured on 2026-08-26 with
# `chainproof`, which the broker configured and the proxy did not. The gate is
# symmetric, so killing either side is the same fault; this kills the first,
# which is the broker's.
run_case "same-doors: a door configured in one process only" fail \
	"./scripts/both-processes-configure-the-same-doors.sh" \
	"$(py 'edit("crates/gateway/src/main.rs", "let chain_proof = tokenfuse_gateway::chainproof::from_env(&broker_client).await;", "let chain_proof = None;")')" \
	"and not in"

# An exception has to be written in the form the gate reads. A near-miss is how
# an exemption quietly stops being one while still looking like an explanation.
run_case "same-doors: an exception written in a form nothing reads" fail \
	"./scripts/both-processes-configure-the-same-doors.sh" \
	"$(py 'edit_all("crates/gateway/src/main.rs", "process-local:", "process local:")')" \
	"and not in"

# Once the broker reads the governance profile, its policy hook is configured in
# both processes. A `process-local:` exception left above that call is stale: it
# was true when written and is now a claim nobody checks. The gate must say so.
run_case "same-doors: a stale process-local exception on a door both processes configure" fail \
	"./scripts/both-processes-configure-the-same-doors.sh" \
	"$(py 'edit("crates/gateway/src/main.rs", "    let wardryx = Arc::new(tokenfuse_gateway::wardryx::Wardryx::from_env(profile));", "    // process-local: the broker keeps the observe defaults.\n    let wardryx = Arc::new(tokenfuse_gateway::wardryx::Wardryx::from_env(profile));")')" \
	"stale exception"

# The same door with its broker call removed: the hook is configured in `serve`
# alone, and nothing in the broker says why.
run_case "same-doors: the broker's policy hook removed while serve keeps its own" fail \
	"./scripts/both-processes-configure-the-same-doors.sh" \
	"$(py 'edit("crates/gateway/src/main.rs", "    let wardryx = Arc::new(tokenfuse_gateway::wardryx::Wardryx::from_env(profile));", "    let wardryx = Arc::new(tokenfuse_gateway::wardryx::Wardryx::disabled());")')" \
	"and not in"

# The subject list is DISCOVERED, so a gate that can no longer find any door
# must say it measured nothing rather than report success over an empty set.
run_case "same-doors: the startup wiring it reads is gone" fail \
	"./scripts/both-processes-configure-the-same-doors.sh" \
	"$(py 'edit_all("crates/gateway/src/main.rs", "::from_env(", "::built(")')" \
	"measured nothing"

# And it must not fire on a legitimate one-sided door that still says why.
run_case "same-doors: an explained one-sided door, reworded" pass \
	"./scripts/both-processes-configure-the-same-doors.sh" \
	"$(py 'edit("crates/gateway/src/main.rs", "process-local: the broker forwards MCP messages and picks no model", "process-local: the broker picks no model at all")')"

# --- the OpenAI door: two doors, one upstream, and a loud refusal ----------
#
# Not a scripts/*.sh gate: the wire guard is enforcement code, held by
# `cargo test` rather than by a shell script that parses text. `run_case`'s
# mechanism (mutate, run a command, expect a status) does not care which kind
# of command it runs, so the "gate" here is the exact test named in
# docs/26-the-openai-door.md's mutation table for this fault
# (crates/gateway/tests/it/wire_door.rs).
run_case "the-openai-door: serve the mismatched door instead of refusing" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact wire_door::a_gateway_pointed_at_anthropic_refuses_the_openai_door_before_it_reserves_anything" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    if wire != st.wire {", "    if false && wire != st.wire {")')" \
	"a_gateway_pointed_at_anthropic_refuses_the_openai_door_before_it_reserves_anything ... FAILED"

# --- invariant 49: a chain the ledger cannot check admits nothing ------------
#
# Not a scripts/*.sh gate: the rule is enforcement code held by cargo test. The
# mutant is the exact fault the review found (ledger.rs `None => break`), planted
# by its text in the one walker every admission path shares, and the probe that
# found it must go red. The planted text still constructs the variant, so the
# mutant compiles under CI's `RUSTFLAGS=-D warnings` (a never-constructed variant
# is a dead_code error there, and a mutant that does not compile is WRONG REASON,
# not a caught fault).
run_case "hierarchical-budgets: an unknown parent walked past silently" fail \
	"cargo test -p tokenfuse-core --test it -- --exact fable_missed::missed1_a_child_naming_an_unopened_parent_is_checked_against_nothing" \
	"$(py 'edit("crates/core/src/ledger.rs", "return (links, Some(Stop::UnknownParent(id)));", "let _ = Stop::UnknownParent(id); break;")')" \
	"missed1_a_child_naming_an_unopened_parent_is_checked_against_nothing ... FAILED"

# --- invariant 50: an unknown outcome keeps its exposure ---------------------
#
# Not a scripts/*.sh gate: the rule is the settle guard's disposition table,
# held by cargo test. The mutant is the one D7 forbids, a retained reservation
# quietly released, planted by its text in the one function that decides, and
# the guard-level test that reads the ledger, the registry and the log must go
# red. The planted text still constructs the variant, so the mutant compiles
# under CI's `RUSTFLAGS=-D warnings` (a never-constructed variant is a
# dead_code error there, and a mutant that does not compile is WRONG REASON,
# not a caught fault).
run_case "settlement-owns-the-call: a retained reservation released instead" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact settle::tests::a_guard_dropped_while_the_provider_holds_the_request_retains_and_warns" \
	"$(py 'edit("crates/gateway/src/settle.rs", "CallOutcome::Unknown => Disposition::Retain,", "CallOutcome::Unknown => { let _ = Disposition::Retain; Disposition::Release }")')" \
	"a_guard_dropped_while_the_provider_holds_the_request_retains_and_warns ... FAILED"

# --- invariant 55: usage is read from SSE events, not from lines ---------------
#
# Not a scripts/*.sh gate: the rule is the parser's event assembly, held by
# cargo test. The mutant is the fault the review found, one data line parsed on
# its own: a `data` field REPLACES the buffer instead of appending to it, so a
# usage object split across two lines never parses and the review's own probe
# must go red with the output charged at the request's cap (30030 for 15030,
# invariant 43; it read 30 for 15030 before a stream could be charged the cap).
run_case "usage-is-read-from-events: a data field replaces the buffer instead of appending" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact codex_money_review::codex_f06_multiline_sse_usage_is_not_silently_partial" \
	"$(py 'edit("crates/gateway/src/provider.rs", "data.push_str(value);", "data.clear(); data.push_str(value);")')" \
	"codex_f06_multiline_sse_usage_is_not_silently_partial ... FAILED"

# --- invariant 44: the 1.0 surface is frozen --------------------------------
#
# compat/1.0.json is the promise of this major and compat-surface.sh is what
# holds it. Seven cases, the same seven the other 1.0 planes carry: three
# frozen names leaving the code (a route, an env name, a subcommand), the
# human form edited by hand, an additive name that must NOT fire, and the two
# ways the subject can be taken away, which must read as measured nothing.

# A route gone from the router. `/v1/policy-plane` is one occurrence in
# lib.rs, the only file the manifest names for `http.routes`.
run_case "compat-surface: a frozen route renamed in lib.rs" fail \
	"./scripts/compat-surface.sh" \
	"$(py 'edit("crates/gateway/src/lib.rs", "\"/v1/policy-plane\"", "\"/v1/policy-plane-renamed\"")')" \
	"'/v1/policy-plane' is promised"

# An environment name the manifest stops declaring. `TOKENFUSE_WIRE` is one
# occurrence in components.json, the only file named for `env`, so a single
# replace is the whole of the drift. (manifest.rs would catch the same rename
# from the other side, against the code; this gate catches it against the
# promise.)
run_case "compat-surface: an env name gone from components.json" fail \
	"./scripts/compat-surface.sh" \
	"$(py 'edit("components.json", "\"TOKENFUSE_WIRE\"", "\"TOKENFUSE_WIRE_RENAMED\"")')" \
	"'TOKENFUSE_WIRE' is promised"

# A subcommand renamed at the dispatch. `focus-export` is one quoted
# occurrence in main.rs; the cloud's main.rs, the other `where` file, never
# carried it.
run_case "compat-surface: a subcommand renamed in main.rs" fail \
	"./scripts/compat-surface.sh" \
	"$(py 'edit("crates/gateway/src/main.rs", "Some(\"focus-export\")", "Some(\"focus-exported\")")')" \
	"'focus-export' is promised"

# The human form, edited by hand rather than rendered. The same failure
# invariant 12 names for the README's own numbers: a copy with no gate rots
# first, and the rendering is the one place the promise is written for a
# reader rather than for the check.
run_case "compat-surface: COMPATIBILITY.md edited by hand" fail \
	"./scripts/compat-surface.sh" \
	"$(py 'edit("COMPATIBILITY.md", "# Compatibility", "# Compatibility (hand-edited)")')" \
	"is not the rendering of"

# An additive name is documentation for a reader and is never checked against
# the code, by design: a new event type, a new price-book model, a new
# subcommand are additive rather than frozen, and adding one must not fail the
# gate the way removing a FROZEN one must. The mutation edits the manifest and
# regenerates the rendering in the same step, so the case is judged on the
# property it names rather than on the unrelated fact that a stale rendering
# would also fail.
run_case "compat-surface: an additive name added" pass \
	"./scripts/compat-surface.sh" \
	"$(cat <<'PY'
import json
import subprocess

p = "compat/1.0.json"
m = json.load(open(p))
before = len(m["additive"])
m["additive"].append("a teeth-test additive name, never checked against the code")
assert len(m["additive"]) == before + 1, "additive list did not grow"
json.dump(m, open(p, "w"), indent=2, ensure_ascii=False)
open(p, "a").write("\n")
r = subprocess.run(["./scripts/compat-surface.sh", "--write"], capture_output=True, text=True)
assert r.returncode == 0, "regenerating after the additive edit failed:\n" + r.stdout + r.stderr
PY
)"

# The manifest itself gone. Every case above assumes compat/1.0.json is there
# to compare against; this is the check on that assumption, and the answer has
# to be "measured nothing" rather than a silent pass on an absent promise.
run_case "compat-surface: the manifest is gone" fail \
	"./scripts/compat-surface.sh" \
	"$(py 'import os; os.remove("compat/1.0.json")')" \
	"measured nothing"

# A file a `where` entry names, gone. The check cannot tell "this name left the
# code" from "the file it lived in left the repository", and it must not try:
# both are measured nothing rather than a pass, because a literal cannot be
# found in a file that is not there either way. The published constants file
# is the one taken away here, the same subject the constants case above takes.
run_case "compat-surface: a file a where entry names is gone" fail \
	"./scripts/compat-surface.sh" \
	"$(py 'import os; os.remove("contracts/tokenfuse-constants.json")')" \
	"measured nothing"

# D9: product mutations, the definite-unsent control, and empty-subject refusal.
#
# The D9 gate runs its suite with --nocapture, and its tests print while they
# run in parallel. libtest writes "test <name> ... " and "FAILED" as two
# separate writes, so another test's line can land between them and a needle of
# the form "<name> ... FAILED" then misses a failure that happened. Seen once in
# CI on tokenfuse#361 (WRONG REASON on the request-build case) and reproduced
# once in 300 local runs of that mutant's test binary: "test
# a_request_that_cannot_be_built_releases_both_ledgers ... upstream accepted 57
# POST body bytes". So these needles name the test in libtest's "failures:"
# list, indented by four spaces, which is printed after every test has
# finished and so has nothing to interleave with. Since the suite became a
# module of the gateway's one test binary (invariant 78) that list names it by
# its module path, so the needles carry `send_failure_retention::`.
run_case "D9: all send errors release" fail "./scripts/d9-send-retention.sh" \
    "$(py 'edit("crates/gateway/src/proxy.rs", "if matches!(&e, ProviderError::NotSent(_))", "if true")')" \
    "an ambiguous send must keep its exposure"
run_case "D9: a followed redirect" fail "./scripts/d9-send-retention.sh" \
    "$(py 'edit("crates/gateway/src/provider.rs", ".redirect(reqwest::redirect::Policy::none())", "")')" \
    "    send_failure_retention::a_redirect_from_the_provider_is_not_followed_and_the_key_stays_home"
run_case "D9: a refused connection retained" fail "./scripts/d9-send-retention.sh" \
    "$(py 'edit("crates/gateway/src/provider.rs", "if e.is_connect() {", "if false {")')" \
    "    send_failure_retention::a_refused_connection_on_the_only_hop_releases_both_ledgers"
run_case "D9: request-build failure retained" fail "./scripts/d9-send-retention.sh" \
    "$(py 'edit("crates/gateway/src/provider.rs", "ProviderError::NotSent(e.without_url().to_string())", "ProviderError::Upstream(e.without_url().to_string())")')" \
    "    send_failure_retention::a_request_that_cannot_be_built_releases_both_ledgers"
run_case "D9: harmless source comment" pass "./scripts/d9-send-retention.sh" \
    "$(py 'edit("crates/gateway/src/provider.rs", "pub enum ProviderError {", "pub enum ProviderError { // harmless comment")')"
run_case "D9: suite removed" fail "./scripts/d9-send-retention.sh" \
    "$(py 'import os; os.remove("crates/gateway/tests/it/send_failure_retention.rs")')" \
    "measured nothing"

# --- invariant 78: one integration-test binary per crate ---------------------
#
# A second file directly under a crate's tests/ is a second binary that links
# the whole dependency graph again on every test run. It compiles and passes,
# so nothing but this gate notices it. Four cases: the planted binary, a
# module file under tests/it/ that must NOT fire, an allow-list entry whose
# file is gone, and every crate manifest taken away, which must read as
# measured nothing rather than as zero crates with zero problems.
run_case "one-test-binary: a second tests/*.rs planted" fail \
	"./scripts/one-test-binary-per-crate.sh" \
	"$(py 'open("crates/cloud/tests/planted.rs", "w").write("#[test]\nfn planted() {}\n")')" \
	"crates/cloud has 2 integration-test binaries"

run_case "one-test-binary: a module file under tests/it is not a binary" pass \
	"./scripts/one-test-binary-per-crate.sh" \
	"$(py 'open("crates/cloud/tests/it/planted.rs", "w").write("#[test]\nfn planted() {}\n")')"

run_case "one-test-binary: an allowed binary that no longer exists" fail \
	"./scripts/one-test-binary-per-crate.sh" \
	"$(py 'import os; os.remove("crates/gateway/tests/cluster_backend.rs")')" \
	"STALE  crates/gateway/tests/cluster_backend.rs"

run_case "one-test-binary: no crates at all, so it measured nothing" fail \
	"./scripts/one-test-binary-per-crate.sh" \
	"$(py 'import glob, os
paths = glob.glob("crates/**/Cargo.toml", recursive=True)
assert paths, "no manifests to remove"
for p in paths:
    os.remove(p)')" \
	"measured nothing"

# --- the price book: every listed id at its vendor's rate (#305, #313) -------
#
# Not a scripts/*.sh gate: the rows are held by a test whose expectations are
# written out by hand. The first mutant is #305's own fault, a listed id with
# no row, so the fallback prices it; the second lets an absurd rate through the
# operator's file, which is a wrong bill nobody would see.
run_case "price-book: claude-sonnet-5 loses its row and falls back" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::every_vendor_listed_id_prices_at_its_list_rate" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "            \"claude-sonnet-5\",\n            \"anthropic/claude-sonnet-5\",\n", "            \"anthropic/claude-sonnet-5\",\n")')" \
	"every_vendor_listed_id_prices_at_its_list_rate ... FAILED"

run_case "price-book: the operator file's rate cap is gone" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricefile::tests::hostile_files_are_refused_and_say_why" \
	"$(py 'edit("crates/gateway/src/pricefile.rs", "                if v > MAX_RATE_MICROUSD {", "                if v > MAX_RATE_MICROUSD.saturating_mul(u64::MAX) {")')" \
	"hostile_files_are_refused_and_say_why ... FAILED"

# --- invariant 80: a total above prompt + completion is billed output -------
#
# Not a scripts/*.sh gate: the rule is the OpenAI usage parser, held by cargo
# test. The first mutant is the defect itself, the output read from
# completion_tokens alone, so Google's reasoning tokens go unpriced; the second
# is the tempting wrong fix, the reasoning detail added on top, which counts
# OpenAI's reasoning twice; the third takes the gap against the prompt with the
# cached subset already netted out, which charges the cached tokens again as
# output. Each planted text still uses `gap`, so it compiles under CI's
# `RUSTFLAGS=-D warnings`.
run_case "reasoning-is-output: the output read from completion_tokens alone" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::a_vertex_reasoning_usage_is_charged_its_reasoning_as_output" \
	"$(py 'edit("crates/gateway/src/provider.rs", "    let output = net.completion.max(gap);", "    let output = { let _ = gap; net.completion };")')" \
	"a_vertex_reasoning_usage_is_charged_its_reasoning_as_output ... FAILED"

run_case "reasoning-is-output: the reasoning detail added on top of completion" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::an_openai_reasoning_usage_is_not_counted_twice" \
	"$(py 'edit("crates/gateway/src/provider.rs", "    let output = net.completion.max(gap);", "    let output = net.completion.max(gap).saturating_add(u[\"completion_tokens_details\"][\"reasoning_tokens\"].as_u64().unwrap_or(0));")')" \
	"an_openai_reasoning_usage_is_not_counted_twice ... FAILED"

run_case "reasoning-is-output: the gap taken against the prompt net of the cache" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::a_vertex_usage_with_cached_tokens_nets_the_cache_and_keeps_the_reasoning" \
	"$(py 'edit("crates/gateway/src/provider.rs", "    let gap = net.total.saturating_sub(net.gross_prompt);", "    let gap = net.total.saturating_sub(net.gross_prompt.saturating_sub(net.cached));")')" \
	"a_vertex_usage_with_cached_tokens_nets_the_cache_and_keeps_the_reasoning ... FAILED"

# --- invariant 81: a call refused for identity is filed under its key -------
#
# Not a scripts/*.sh gate: the rule is focusexport's projection, held by cargo
# test. The first mutant is the R6 defect itself, a row refused for identity
# filed under the agent id it claimed; the second names a block reason on rows
# the Breaker did not block; the third drops the key from the export. Each
# planted text compiles under CI's `RUSTFLAGS=-D warnings`.
run_case "focus-export: an identity refusal filed under the claimed agent" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::an_identity_refused_row_is_filed_under_the_credential_not_the_claim" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    if rec.decision == BreakerReason::IdentityMismatch.as_wire_str() {", "    if false && rec.decision == BreakerReason::IdentityMismatch.as_wire_str() {")')" \
	"an_identity_refused_row_is_filed_under_the_credential_not_the_claim ... FAILED"

run_case "focus-export: a block reason on a row the Breaker did not block" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_blocked_row_names_its_reason_and_any_other_row_names_none" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    let block_reason = if blocked {", "    let block_reason = if blocked || !rec.decision.is_empty() {")')" \
	"a_blocked_row_names_its_reason_and_any_other_row_names_none ... FAILED"

run_case "focus-export: the key dropped from the export" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::every_row_carries_the_key_it_was_made_with" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "        rec.key_id.clone(),                                        // x_key_id", "        String::new(),                                             // x_key_id")')" \
	"every_row_carries_the_key_it_was_made_with ... FAILED"
# --- invariant 82: Gemini on Vertex at Google's listed rate -----------------
#
# Not a scripts/*.sh gate: the rows are held by a test whose expectations are
# written out by hand. The first mutant is the defect itself, the measured
# model with no row, so the fallback prices it; the second drops Gemini 2.5
# Pro's long-prompt tier (invariant 99), which under-charges every long prompt.
run_case "gemini-price-book: gemini-2.5-flash loses its row and falls back" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::every_gemini_id_on_vertex_prices_at_its_list_rate" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        \"google/gemini-2.5-flash\",\n        (300_000,", "        \"google/gemini-2.5-flash-gone\",\n        (300_000,")')" \
	"every_gemini_id_on_vertex_prices_at_its_list_rate ... FAILED"

run_case "gemini-price-book: gemini-2.5-pro loses its long-prompt tier" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::gemini_2_5_pro_is_priced_by_its_prompt_length" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        Some((2_500_000, 15_000_000, 250_000)),", "        None,")')" \
	"gemini_2_5_pro_is_priced_by_its_prompt_length ... FAILED"

# --- invariant 79, read 2026-12-09: the Gemini API at its current rate ------
#
# The first mutant is the defect found that day: Gemini 4 Carbon still at the
# November promotional rate a week after it ended. The second prices the id
# the API reroutes (gemini-2.5-pro) at its own old rate instead of the rate of
# the model that serves it.
run_case "gemini-api: Carbon left at the promotional rate" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::gemini_4_on_the_gemini_api_prices_at_its_list_rate" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "    (\"gemini-4-carbon\", (4_000_000, 20_000_000, 200_000), None),", "    (\"gemini-4-carbon\", (2_000_000, 10_000_000, 100_000), None),")')" \
	"gemini_4_on_the_gemini_api_prices_at_its_list_rate ... FAILED"

run_case "gemini-api: a rerouted id priced at its own old rate" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::a_rerouted_gemini_api_id_costs_what_its_replacement_costs" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "    (\"gemini-2.5-pro\", (750_000, 3_750_000, 75_000), None),", "    (\"gemini-2.5-pro\", (1_250_000, 10_000_000, 125_000), None),")')" \
	"a_rerouted_gemini_api_id_costs_what_its_replacement_costs ... FAILED"

# --- invariant 155: every row has a cache floor, and a short workload is flagged
#
# Not a scripts/*.sh gate: held by cargo test. The mutants: Claude's floors
# never written (rows left without one), an OpenRouter id given the lower of
# two platforms' floors, a prompt of exactly the floor counted as below it,
# the cached tokens left out of a prompt's length, the padded call priced
# as free (the cache-read rate dropped from the saving), and a new price row
# (an operator's) wiping the floor. A review of the first version added the
# cache lifetime: every padded call priced as a read, every one as a write,
# the uncached tail not cut to the prompt, the 1-hour write at the 5-minute
# rate, the trace's 1-hour column not read, a row with no cached rate priced
# as free, a hiding character written raw to the JSON, and the table's id
# cleaning reduced to spaces; and from its second round, a burst read as
# reads (no read delay), a zero write rate making a padded write free, and
# the calls judged in trace order. Each planted text compiles under CI's
# `RUSTFLAGS=-D warnings`.
run_case "cache-floor: Claude rows left without a floor" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::every_row_in_the_shipped_book_has_a_cache_floor" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "            book.insert_cache_floor(id, claude_floor(id, m.floor));", "            let _ = claude_floor(id, m.floor);")')" \
	"every_row_in_the_shipped_book_has_a_cache_floor ... FAILED"

run_case "cache-floor: an OpenRouter id takes the lower floor" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::cache_floors_are_the_vendors_written_out_by_hand" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        floor(api).higher(floor(bedrock))", "        floor(api)")')" \
	"cache_floors_are_the_vendors_written_out_by_hand ... FAILED"

run_case "cache-floor: a prompt of exactly the floor counted as below it" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_prompt_at_the_floor_is_not_below_it_and_one_token_less_is" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "            if prompt < floor as u64 {", "            if prompt <= floor as u64 {")')" \
	"a_prompt_at_the_floor_is_not_below_it_and_one_token_less_is ... FAILED"

run_case "cache-floor: cached tokens left out of a prompt" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_prompt_counts_its_cache_reads_and_writes" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "    input.saturating_add(cache_read).saturating_add(cache_write)", "    input.saturating_add(cache_read.min(0)).saturating_add(cache_write)")')" \
	"a_prompt_counts_its_cache_reads_and_writes ... FAILED"

run_case "cache-floor: the padded call priced as free" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_dense_stream_reads_the_padded_prefix_on_every_call_but_the_first" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "    let prefix_rate = if reads {\n        p.cache_read_per_mtok\n", "    let prefix_rate = if reads {\n        Microusd(0)\n")')" \
	"a_dense_stream_reads_the_padded_prefix_on_every_call_but_the_first ... FAILED"

run_case "cache-floor: a new price row drops the floor" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::a_cache_floor_is_kept_only_for_a_known_model_and_survives_a_new_price" \
	"$(py 'edit("crates/core/src/pricing.rs", "        self.prices.insert(model, price);", "        self.cache_floor.remove(&model);\n        self.prices.insert(model, price);")')" \
	"a_cache_floor_is_kept_only_for_a_known_model_and_survives_a_new_price ... FAILED"

run_case "cache-floor: a row with no counts judged as a prompt of zero" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact cache_floor_report::a_row_with_no_token_counts_is_unmeasured_not_a_short_prompt" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "        if c.is_unmeasured() {", "        if c.is_unmeasured() && c.model.is_empty() {")')" \
	"a_row_with_no_token_counts_is_unmeasured_not_a_short_prompt ... FAILED"

run_case "cache-floor: a cached call priced as if uncached" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact cache_floor_report::a_call_already_read_from_the_cache_is_priced_at_what_it_cost" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "n(c.cache_read_tokens, p.cache_read_per_mtok)", "n(c.cache_read_tokens, p.input_per_mtok)")')" \
	"a_call_already_read_from_the_cache_is_priced_at_what_it_cost ... FAILED"

run_case "cache-floor: a trace that cannot be read reported as empty" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact cache_floor_report::a_trace_that_cannot_be_read_is_an_error_not_an_empty_report" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "        load_calls(dir).await?", "        load_calls(dir).await.unwrap_or_default()")')" \
	"a_trace_that_cannot_be_read_is_an_error_not_an_empty_report ... FAILED"

run_case "cache-floor: the window floored while the page rounds it" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact cache_floor_report::the_window_printed_is_the_window_scaled_by" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "    (span / DAY_MILLIS + i64::from(span % DAY_MILLIS != 0)).max(1)\n", "    (span / DAY_MILLIS).max(1)\n")')" \
	"the_window_printed_is_the_window_scaled_by ... FAILED"

run_case "cache-floor: a burst of calls read as reads" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::calls_sent_together_all_write_the_prefix" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "let delay_millis = (MIN_READ_DELAY_SECONDS as i64).saturating_mul(1_000);", "let delay_millis = (MIN_READ_DELAY_SECONDS as i64).saturating_mul(0);")')" \
	"calls_sent_together_all_write_the_prefix ... FAILED"

run_case "cache-floor: a zero write rate makes a padded write free" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_write_rate_below_the_input_rate_is_taken_at_the_input_rate" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "p.cache_write_per_mtok.max(p.input_per_mtok)", "p.cache_write_per_mtok.max(Microusd(0))")')" \
	"a_write_rate_below_the_input_rate_is_taken_at_the_input_rate ... FAILED"

run_case "cache-floor: the calls judged in trace order" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::calls_are_judged_in_time_order_not_trace_order" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "a.calls.sort_by_key(|c| c.ts_millis);", "a.calls.sort_by_key(|_| 0);")')" \
	"calls_are_judged_in_time_order_not_trace_order ... FAILED"

run_case "cache-floor: every padded call priced as a read" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_sparse_workload_writes_on_every_call_and_padding_does_not_pay" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "c.ts_millis.saturating_sub(p) < ttl_millis", "c.ts_millis.saturating_sub(p) < ttl_millis.max(i64::MAX)")')" \
	"a_sparse_workload_writes_on_every_call_and_padding_does_not_pay ... FAILED"

run_case "cache-floor: the platform cache left out of what a call costs today" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_platform_that_caches_below_the_floor_is_priced_as_it_caches" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "        Some(ic) if reads && prompt >= ic.from_prompt_tokens => {", "        Some(ic) if reads && prompt > u64::MAX - ic.from_prompt_tokens => {")')" \
	"a_platform_that_caches_below_the_floor_is_priced_as_it_caches ... FAILED"

run_case "cache-floor: the platform model preferred to the counters" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_platform_that_caches_below_the_floor_is_priced_as_it_caches" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "            counted.min(own)", "            own")')" \
	"a_platform_that_caches_below_the_floor_is_priced_as_it_caches ... FAILED"

run_case "cache-floor: a padded read with no trailing window" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_padded_gemini_4_read_leaves_its_trailing_window_uncached" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "    let window = implicit.map_or(0, |ic| ic.uncached_tail_tokens);", "    let window = implicit.map_or(0, |_| 0);")')" \
	"a_padded_gemini_4_read_leaves_its_trailing_window_uncached ... FAILED"

run_case "cache-floor: the platform cache of the id, not of the model serving it" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::the_platform_caches_of_the_gemini_api_are_named" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "    implicit_cache(served.as_deref().unwrap_or(model))", "    implicit_cache(served.as_deref().map_or(model, |_| model))")')" \
	"the_platform_caches_of_the_gemini_api_are_named ... FAILED"

run_case "cache-floor: every padded call priced as a write" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_dense_stream_reads_the_padded_prefix_on_every_call_but_the_first" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "c.ts_millis.saturating_sub(p) < ttl_millis", "c.ts_millis.saturating_sub(p) < ttl_millis.min(0)")')" \
	"a_dense_stream_reads_the_padded_prefix_on_every_call_but_the_first ... FAILED"

run_case "cache-floor: the uncached tail not cut to the prompt" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_dynamic_tail_longer_than_the_prompt_is_cut_to_the_prompt" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "    let dynamic = dynamic.min(prompt);", "    let dynamic = dynamic.max(prompt.min(0));")')" \
	"a_dynamic_tail_longer_than_the_prompt_is_cut_to_the_prompt ... FAILED"

run_case "cache-floor: a 1-hour write priced at the 5-minute rate" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_one_hour_cache_write_is_priced_at_the_one_hour_rate" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "n(c.cache_write_1h_tokens, p.cache_write_1h_per_mtok)", "n(c.cache_write_1h_tokens, p.cache_write_per_mtok)")')" \
	"a_one_hour_cache_write_is_priced_at_the_one_hour_rate ... FAILED"

run_case "cache-floor: the trace's 1-hour column not read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact cache_floor_report::the_traces_one_hour_cache_writes_are_priced_at_their_rate" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "cache_write_1h_tokens: counter(b.column(7).as_ref(), i)?,", "cache_write_1h_tokens: counter(b.column(7).as_ref(), i)?.min(0),")')" \
	"the_traces_one_hour_cache_writes_are_priced_at_their_rate ... FAILED"

run_case "cache-floor: a row with no cached rate priced as free" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_row_with_no_cached_rate_is_unpriced_never_free" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "    if p.cache_read_per_mtok.0 <= 0 {", "    if p.cache_read_per_mtok.0 < 0 {")')" \
	"a_row_with_no_cached_rate_is_unpriced_never_free ... FAILED"

run_case "cache-floor: a hiding character written raw to the JSON" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::the_json_escapes_what_could_hide_text_and_keeps_the_id" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "        if is_hiding(c) && !c.is_ascii() {", "        if is_hiding(c) && !c.is_ascii() && c.is_ascii() {")')" \
	"the_json_escapes_what_could_hide_text_and_keeps_the_id ... FAILED"

# From the review of 2026-12-10 (the Inbox Hero figure of January read at
# December's rate): a call priced at the undated row, a call judged by the
# row's own floor after the vendor reroutes the id, every workload scaled by
# the whole trace's window, and a read that does not refresh the prefix.
run_case "cache-floor: a call priced at the undated row" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::the_inbox_hero_january_trace_is_priced_at_the_january_rate" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "    let p = book.rate_at(&c.model, &c.usage(), c.ts_millis)?;", "    let p = book.price(&c.model)?;")')" \
	"the_inbox_hero_january_trace_is_priced_at_the_january_rate ... FAILED"

run_case "cache-floor: a rerouted id judged by its own floor" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_call_is_judged_by_the_floor_of_the_model_serving_it_that_day" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "        .and_then(|served| book.cache_floor(&served))", "        .and_then(|_: String| None::<CacheFloor>)")')" \
	"a_call_is_judged_by_the_floor_of_the_model_serving_it_that_day ... FAILED"

run_case "cache-floor: every workload scaled by the whole trace" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_workload_is_scaled_from_its_first_call_to_the_end_of_the_trace" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "let own_first = a.calls.first().map_or(first, |c| c.ts_millis);", "let own_first = a.calls.first().map_or(first, |_| first);")')" \
	"a_workload_is_scaled_from_its_first_call_to_the_end_of_the_trace ... FAILED"

run_case "cache-floor: a read that does not refresh the prefix" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_read_refreshes_the_padded_prefix" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "                touched = Some(c.ts_millis);", "                if !reads {\n                    touched = Some(c.ts_millis);\n                }")')" \
	"a_read_refreshes_the_padded_prefix ... FAILED"

run_case "pricing: rate_at drifts from cost_at in a window" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::rate_at_bills_what_cost_at_charges" \
	"$(py 'edit("crates/core/src/pricing.rs", "                    Phase::Window => current = pick(usage, current, rate),", "                    Phase::Window => current = pick(usage, rate, rate),")')" \
	"rate_at_bills_what_cost_at_charges ... FAILED"

run_case "cache-floor: the table's id cleaning reduced to spaces" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::every_hiding_or_field_forging_character_is_printed_as_a_question_mark" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "    let hidden = |c: char| is_hiding(c) || c.is_whitespace();", "    let hidden = |c: char| c.is_whitespace();")')" \
	"every_hiding_or_field_forging_character_is_printed_as_a_question_mark ... FAILED"

# A December trace scaled by December's rate past a step the book holds, and
# a row that publishes its written floor without what its platform caches.
run_case "cache-floor: the next rate change looked for before the trace" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cachefloor::tests::a_trace_before_a_known_rate_change_names_it_and_prices_the_year_after" \
	"$(py 'edit("crates/gateway/src/cachefloor.rs", "    let later = |d: &Day| d.earliest_millis() > after_millis;", "    let later = |d: &Day| d.earliest_millis() < after_millis;")')" \
	"a_trace_before_a_known_rate_change_names_it_and_prices_the_year_after ... FAILED"

run_case "cache-floor: a row's platform cache judged by the id, not what serves it" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::a_row_publishes_how_its_platform_caches_beside_the_written_floor" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        platform_caches: crate::cachefloor::implicit_cache(served.as_deref().unwrap_or(id)),", "        platform_caches: crate::cachefloor::implicit_cache(served.as_deref().map_or(id, |_| id)),")')" \
	"a_row_publishes_how_its_platform_caches_beside_the_written_floor ... FAILED"

# --- Bedrock eu-central-1 rows (invariant 79, 2026-12-09) ---------------------
#
# Not a scripts/*.sh gate: held by cargo test. The mutants: Nova 2 Lite's
# regional row priced at the global endpoint's rate, a gpt-oss row read as
# per-Mtok where the file quotes per-1K (a thousand times too cheap), and
# the Nova cache floor left unstated.
run_case "bedrock-euc1: the regional Nova 2 Lite row at the global rate" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::bedrock_eu_central_1_ids_price_at_the_regions_rate" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        \"eu.amazon.nova-2-lite-v1:0\",\n        (429_000, 3_597_000, 107_250, 0, 0),", "        \"eu.amazon.nova-2-lite-v1:0\",\n        (390_000, 3_270_000, 97_500, 0, 0),")')" \
	"bedrock_eu_central_1_ids_price_at_the_regions_rate ... FAILED"

run_case "bedrock-euc1: a gpt-oss row off by the 1K-to-1M factor" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::bedrock_eu_central_1_ids_price_at_the_regions_rate" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "(200_000, 790_000, 200_000, 200_000, 200_000)", "(200, 790, 200, 200, 200)")')" \
	"bedrock_eu_central_1_ids_price_at_the_regions_rate ... FAILED"

run_case "bedrock-euc1: the Nova cache floor left unstated" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::cache_floors_are_the_vendors_written_out_by_hand" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "const BEDROCK_NOVA_CACHE_FLOOR: CacheFloor = CacheFloor::Tokens(1_000);", "const BEDROCK_NOVA_CACHE_FLOOR: CacheFloor = CacheFloor::NotStated;")')" \
	"cache_floors_are_the_vendors_written_out_by_hand ... FAILED"

# --- invariant 156: retired models and the model that answered --------------
#
# The gate `scripts/production-prices-name-their-instant.sh` (run in CI by
# `tests/it/production_prices_name_their_instant.rs`) and seven product
# mutants, each silent on the money: a settlement at the admission price only,
# an answering model allowed to lower a charge, a step's window priced as its
# far side, a chain the book cannot follow priced at the first id, an
# operator's row still priced by the vendor's reroute, a 2xx after a refusal
# date charged as usual, and any suffix read as a dated snapshot.
run_case "prices-dated: the proxy's estimate undated" fail \
	"./scripts/production-prices-name-their-instant.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    let estimate = estimate_cost_at(\n        &st.prices,\n        &parsed.model,\n        parsed.mode,\n        body.len(),\n        parsed.max_tokens,\n        parsed.completions,\n        admitted_at,\n    )\n    .unwrap_or(Microusd::ZERO);\n    report_price_fallback(", "    let estimate = crate::estimate::estimate_cost(\n        &st.prices,\n        &parsed.model,\n        body.len(),\n        parsed.max_tokens,\n        parsed.completions,\n    )\n    .unwrap_or(Microusd::ZERO);\n    report_price_fallback(")')" \
	"UNDATED PRICE  crates/gateway/src/proxy.rs"

run_case "prices-dated: a comment naming the undated form" pass \
	"./scripts/production-prices-name-their-instant.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    let estimate = estimate_cost_at(\n        &st.prices,\n        &parsed.model,", "    // estimate_cost( is the undated form; this is not it.\n    let estimate = estimate_cost_at(\n        &st.prices,\n        &parsed.model,")')"

run_case "prices-dated: an allowance that excuses nothing" fail \
	"./scripts/production-prices-name-their-instant.sh" \
	"$(py 'edit("crates/gateway/src/pricebookreport.rs", "let mut current = (book.price(model)?,", "let mut current = (book.price(&*model)?,")')" \
	"STALE ALLOWANCE"

run_case "prices-dated: an undated call rustfmt split over lines" fail \
	"./scripts/production-prices-name-their-instant.sh" \
	"$(py 'edit("crates/gateway/src/settle.rs", "            .cost_at(model, u, at.admitted)?", "            .cost(model, u)?")')" \
	"UNDATED PRICE  crates/gateway/src/settle.rs"

run_case "retired: a settlement at the admission price only" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact settle::tests::a_call_that_spans_a_step_pays_the_dearer_side" \
	"$(py 'edit("crates/gateway/src/settle.rs", "            .cost_at(model, u, at.admitted)?\n            .max(prices.cost_at(model, u, at.settled)?);", "            .cost_at(model, u, at.admitted)?;")')" \
	"a_call_that_spans_a_step_pays_the_dearer_side ... FAILED"

run_case "retired: an answering model lowers the charge" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact settle::tests::an_answering_model_only_raises_the_settlement" \
	"$(py 'edit("crates/gateway/src/settle.rs", "            acc.max(prices.cost_at(other, u, at.settled).unwrap_or(acc))", "            acc.min(prices.cost_at(other, u, at.settled).unwrap_or(acc))")')" \
	"an_answering_model_only_raises_the_settlement ... FAILED"

run_case "retired: the window priced as its far side" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::a_rerouted_id_is_priced_as_its_replacement_from_the_step" \
	"$(py 'edit("crates/core/src/pricing.rs", "            Phase::Window => own.max(served),", "            Phase::Window => served,")')" \
	"a_rerouted_id_is_priced_as_its_replacement_from_the_step ... FAILED"

run_case "retired: a broken chain priced at the first id" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::chains_cycles_refusals_and_unknown_targets" \
	"$(py 'edit("crates/core/src/pricing.rs", "            Err(dearest) => Err(own.max(dearest)),", "            Err(_) => Err(own),")')" \
	"chains_cycles_refusals_and_unknown_targets ... FAILED"

run_case "retired: an operator row still priced by the reroute" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::chains_cycles_refusals_and_unknown_targets" \
	"$(py 'edit("crates/core/src/pricing.rs", "        self.priced_by_replacement.remove(&model);\n", "")')" \
	"chains_cycles_refusals_and_unknown_targets ... FAILED"

run_case "retired: a 2xx after a refusal date charged as usual" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact modelwatch::tests::a_2xx_after_a_refusal_date_raises_to_the_replacement" \
	"$(py 'edit("crates/gateway/src/modelwatch.rs", "    if at.answered_2xx {\n", "    if at.answered_2xx && answered.len() > 99 {\n")')" \
	"a_2xx_after_a_refusal_date_raises_to_the_replacement ... FAILED"

run_case "retired: any suffix read as a dated snapshot" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact modelwatch::tests::a_snapshot_or_a_prefix_names_the_same_model_and_a_longer_name_does_not" \
	"$(py 'edit("crates/gateway/src/modelwatch.rs", "        3 => digits(0..3),\n", "        3 => digits(0..3),\n        _ if !tag.is_empty() && tag.bytes().all(|c| c.is_ascii_digit() || c == 45) => true,\n")')" \
	"a_snapshot_or_a_prefix_names_the_same_model_and_a_longer_name_does_not ... FAILED"

run_case "prices-dated: an undated call whose argument is itself a call" fail \
	"./scripts/production-prices-name-their-instant.sh" \
	"$(py 'edit("crates/gateway/src/settle.rs", "book = book.max(prices.own_cost_at(model, u, at.settled)?);", "book = book.max(prices.cost(model.trim(), u)?);")')" \
	"UNDATED PRICE  crates/gateway/src/settle.rs"

run_case "prices-dated: an undated call written as a path" fail \
	"./scripts/production-prices-name-their-instant.sh" \
	"$(py 'edit("crates/gateway/src/settle.rs", "book = book.max(prices.own_cost_at(model, u, at.settled)?);", "book = book.max(PriceBook::cost(prices, model, u)?);")')" \
	"UNDATED PRICE  crates/gateway/src/settle.rs"

run_case "retired: the reroute not applied in the gateway" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact retired_models::the_gateway_charges_a_rerouted_id_at_the_model_that_serves_it" \
	"$(py 'edit("crates/gateway/src/settle.rs", "            .cost_at(model, u, at.admitted)?\n            .max(prices.cost_at(model, u, at.settled)?);", "            .own_cost_at(model, u, at.admitted)?\n            .max(prices.own_cost_at(model, u, at.settled)?);")')" \
	"the_gateway_charges_a_rerouted_id_at_the_model_that_serves_it ... FAILED"

run_case "retired: an alias answered by its snapshot called a substitution" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact modelwatch::tests::an_alias_answered_by_its_dated_snapshot_at_one_price_is_the_same_model" \
	"$(py 'edit("crates/gateway/src/modelwatch.rs", "            && prices.rows_agree(requested, answered)\n", "            && prices.rows_agree(requested, answered)\n            && answered.is_empty()\n")')" \
	"an_alias_answered_by_its_dated_snapshot_at_one_price_is_the_same_model ... FAILED"

run_case "retired: a 2xx inside the refusal window charged as the replacement" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact modelwatch::tests::a_2xx_inside_the_refusal_dates_window_is_charged_as_usual" \
	"$(py 'edit("crates/gateway/src/modelwatch.rs", "AfterRetirement::Refused && phase == Phase::After {", "AfterRetirement::Refused && phase != Phase::Before {")')" \
	"a_2xx_inside_the_refusal_dates_window_is_charged_as_usual ... FAILED"

run_case "retired: an unpriced answering name leaves the charge" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact modelwatch::tests::an_unpriced_answering_name_raises_to_the_fallback" \
	"$(py 'edit("crates/gateway/src/modelwatch.rs", "note(Kind::Unpriced, requested, name);\n                if !out.contains(name) {", "note(Kind::Unpriced, requested, name);\n                if !out.contains(name) && name.is_empty() {")')" \
	"an_unpriced_answering_name_raises_to_the_fallback ... FAILED"

run_case "retired: an answer keeping a rerouted id ignores its own row" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact modelwatch::tests::an_answer_naming_the_rerouted_id_takes_its_own_row_too" \
	"$(py 'edit("crates/gateway/src/modelwatch.rs", "Answered::Same => own_row |= rerouted,", "Answered::Same => own_row |= rerouted && answered.is_empty(),")')" \
	"an_answer_naming_the_rerouted_id_takes_its_own_row_too ... FAILED"

# --- invariant 157: a row's price follows its schedule --------------------
#
# Not a scripts/*.sh gate: held by cargo test (and by invariant 156's gate,
# which keeps production on the dated path). Seventeen mutants, each silent
# on the money or on what is published: a step never taken, a step's window
# priced as its far side, an operator's row still following the vendor's
# schedule, a step's tier ignored, a dated cache write dropped from the data,
# a step in its window ending the walk, two steps on one date accepted, a step
# dropping the row's tier, an operator's row dropping a schedule silently, a
# rerouted id priced without the schedule; and from a review of these: Neon's
# step input moved, a Gemini API step's write left at the old rate, the Neon
# row edited without its step, a rerouted id published as not announced, an
# empty schedule accepted, a tier given after a tierless schedule, and the
# dropped schedule's note naming no rerouted id.
run_case "dated: a step never taken" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::dated_prices_are_the_vendors_written_out_by_hand" \
	"$(py 'edit("crates/core/src/pricing.rs", "                    Phase::After => current = step.cost(usage),", "                    Phase::After => {}")')" \
	"dated_prices_are_the_vendors_written_out_by_hand ... FAILED"

run_case "dated: a step's window priced as its far side" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::a_scheduled_price_takes_effect_on_its_date" \
	"$(py 'edit("crates/core/src/pricing.rs", "                    Phase::Window => current = current.max(step.cost(usage)),", "                    Phase::Window => current = step.cost(usage),")')" \
	"a_scheduled_price_takes_effect_on_its_date ... FAILED"

run_case "dated: an operator's row still follows the schedule" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::a_scheduled_price_takes_effect_on_its_date" \
	"$(py 'edit("crates/core/src/pricing.rs", "        self.schedule.remove(&model);\n", "")')" \
	"a_scheduled_price_takes_effect_on_its_date ... FAILED"

# Invariant 171: a settlement at the row whatever the call was served in, and
# a built-in route to a model its vendor refuses.
run_case "price-mode: the settlement ignores the mode" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_call_is_priced_in_its_mode::a_fast_or_us_only_claude_call_settles_at_what_anthropic_bills" \
	"$(py 'edit("crates/gateway/src/settle.rs", "mode.settled(stated).over(prices)", "PriceMode { speed: Default::default(), ..mode.settled(stated) }.over(prices)")')" \
	"a_fast_or_us_only_claude_call_settles_at_what_anthropic_bills ... FAILED"

run_case "price-mode: the reservation ignores the mode" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_call_is_priced_in_its_mode::a_fast_call_the_budget_cannot_cover_is_refused_before_it_is_sent" \
	"$(py 'edit("crates/gateway/src/estimate.rs", "mode.over(prices).cost_at(", "PriceMode { speed: Default::default(), ..mode }.over(prices).cost_at(")')" \
	"a_fast_call_the_budget_cannot_cover_is_refused_before_it_is_sent ... FAILED"

run_case "router: a default candidate its vendor refuses" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact router::tests::the_default_rules_name_no_model_its_vendor_refuses" \
	"$(py 'edit("crates/gateway/src/router.rs", "                model: \x22claude-sonnet-5-6\x22.to_string(),\n                tier: Tier::Sonnet,\n            },\n            Candidate {\n                model: \x22claude-opus-5-6\x22.to_string(),", "                model: \x22claude-sonnet-4-5\x22.to_string(),\n                tier: Tier::Sonnet,\n            },\n            Candidate {\n                model: \x22claude-opus-5-6\x22.to_string(),")')" \
	"the_default_rules_name_no_model_its_vendor_refuses ... FAILED"

run_case "dated: a step's long-prompt tier ignored" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::steps_are_ordered_carry_their_tier_and_reach_a_rerouted_id" \
	"$(py 'edit("crates/core/src/pricing.rs", "            Some(t) if t.applies(usage) => t.price.cost(usage),", "            Some(t) if t.applies(usage) => self.price.cost(usage),")')" \
	"steps_are_ordered_carry_their_tier_and_reach_a_rerouted_id ... FAILED"

run_case "dated: Vertex Neon's dated cache write dropped" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::dated_prices_are_the_vendors_written_out_by_hand" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        (3_300_000, 16_500_000, 165_000, 4_125_000, 4_125_000),", "        (3_300_000, 16_500_000, 165_000, 3_300_000, 3_300_000),")')" \
	"dated_prices_are_the_vendors_written_out_by_hand ... FAILED"

run_case "dated: a step in its window ends the walk" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::overlapping_windows_charge_the_dearest_step_in_reach" \
	"$(py 'edit("crates/core/src/pricing.rs", "                    Phase::Window => current = current.max(step.cost(usage)),", "                    Phase::Window => {\n                        current = current.max(step.cost(usage));\n                        break;\n                    }")')" \
	"overlapping_windows_charge_the_dearest_step_in_reach ... FAILED"

run_case "dated: two steps on one date accepted" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::overlapping_windows_charge_the_dearest_step_in_reach" \
	"$(py 'edit("crates/core/src/pricing.rs", "                if steps.windows(2).any(|w| w[0].from == w[1].from) {", "                if steps.windows(2).any(|w| w[0].from == w[1].from && false) {")')" \
	"overlapping_windows_charge_the_dearest_step_in_reach ... FAILED"

run_case "dated: a step may drop the row's long tier" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::a_step_that_would_drop_the_rows_long_tier_is_refused" \
	"$(py 'edit("crates/core/src/pricing.rs", "steps.iter().any(|s| s.long.is_none())", "steps.iter().all(|s| s.long.is_none() && false)")')" \
	"a_step_that_would_drop_the_rows_long_tier_is_refused ... FAILED"

run_case "dated: an operator's row drops a schedule silently" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricefile::tests::an_operator_row_replaces_the_base_rate_and_drops_the_tier" \
	"$(py 'edit("crates/gateway/src/pricefile.rs", "                applied.dropped_schedule_models.push(model.clone());\n", "")')" \
	"an_operator_row_replaces_the_base_rate_and_drops_the_tier ... FAILED"

run_case "dated: a rerouted id priced without the schedule" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::dated_prices_are_the_vendors_written_out_by_hand" \
	"$(py 'edit("crates/core/src/pricing.rs", "        let own = self.own_cost_at(model, usage, at_millis)?;", "        let own = self.cost(model, usage)?;")')" \
	"dated_prices_are_the_vendors_written_out_by_hand ... FAILED"

run_case "dated: Neon's step input moved" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::dated_prices_are_the_vendors_written_out_by_hand" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "(3_300_000, 16_500_000, 165_000, 4_125_000, 4_125_000)", "(3_000_000, 16_500_000, 165_000, 4_125_000, 4_125_000)")')" \
	"dated_prices_are_the_vendors_written_out_by_hand ... FAILED"

run_case "dated: a Gemini API step's write left at the old rate" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::dated_prices_are_the_vendors_written_out_by_hand" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "(1_500_000, 7_500_000, 150_000, 1_500_000, 1_500_000)", "(1_500_000, 7_500_000, 150_000, 750_000, 1_500_000)")')" \
	"dated_prices_are_the_vendors_written_out_by_hand ... FAILED"

run_case "dated: the Neon row edited without its step" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::a_steps_unchanged_columns_are_the_rows_own" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        \"google/gemini-4-neon\",\n        (3_300_000, 16_500_000, 165_000),", "        \"google/gemini-4-neon\",\n        (3_000_000, 16_500_000, 165_000),")')" \
	"a_steps_unchanged_columns_are_the_rows_own ... FAILED"

run_case "dated: a rerouted id published as not announced" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebookreport::schedule_tests::a_rerouted_id_publishes_the_schedule_it_is_charged_on" \
	"$(py 'edit("crates/gateway/src/pricebookreport.rs", "Schedule::NotAnnounced => match followed(book, model) {", "Schedule::NotAnnounced => match followed(book, model).filter(|_| model.is_empty()) {")')" \
	"a_rerouted_id_publishes_the_schedule_it_is_charged_on ... FAILED"

run_case "dated: an empty schedule accepted" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::a_tier_after_a_tierless_schedule_and_an_empty_schedule_are_refused" \
	"$(py 'edit("crates/core/src/pricing.rs", "                if steps.is_empty() {", "                if steps.is_empty() && model.is_empty() {")')" \
	"a_tier_after_a_tierless_schedule_and_an_empty_schedule_are_refused ... FAILED"

run_case "dated: a tier given after a tierless schedule" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::a_tier_after_a_tierless_schedule_and_an_empty_schedule_are_refused" \
	"$(py 'edit("crates/core/src/pricing.rs", "            if steps.iter().any(|step| step.long.is_none()) {", "            if steps.iter().any(|step| step.long.is_none()) && model.is_empty() {")')" \
	"a_tier_after_a_tierless_schedule_and_an_empty_schedule_are_refused ... FAILED"

# --- invariant 161: every row answers three questions from a page ----------
#
# A row whose platform no table names, and a platform whose page names no
# number while its rows carry no note, each leave a row unanswered.
run_case "answers: a row whose platform no table names" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::every_row_answers_all_three_questions_from_a_page" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "    } else if id.starts_with(\"kimi-\") {", "    } else if id.starts_with(\"kimi-x\") {")')" \
	"every_row_answers_all_three_questions_from_a_page ... FAILED"

run_case "answers: a row with no floor and no note" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::every_row_answers_all_three_questions_from_a_page" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        no_floor: Some(\"Z.ai caches automatically and names no minimum prompt length\"),", "        no_floor: None,")')" \
	"every_row_answers_all_three_questions_from_a_page ... FAILED"

# A source whose address names no page, and a read date that is no date,
# each leave an answer read from nowhere.
run_case "answers: a source with no page" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::every_row_answers_all_three_questions_from_a_page" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        prices: \"https://docs.z.ai/guides/overview/pricing\",", "        prices: \"https://\",")')" \
	"every_row_answers_all_three_questions_from_a_page ... FAILED"

run_case "answers: a read date that is no date" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::every_row_answers_all_three_questions_from_a_page" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        name: \"zai\",\n        read: \"2026-12-10\",", "        name: \"zai\",\n        read: \"2026-02-30\",")')" \
	"every_row_answers_all_three_questions_from_a_page ... FAILED"

# One platform's page left unread when every other was read again.
run_case "answers: one platform's read date left behind the others" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::every_row_answers_all_three_questions_from_a_page" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        name: \"zai\",\n        read: \"2026-12-10\",", "        name: \"zai\",\n        read: \"2026-06-01\",")')" \
	"every_row_answers_all_three_questions_from_a_page ... FAILED"

run_case "answers: an OpenRouter row silent on its vendor's retirement" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::an_openrouter_id_names_its_vendors_announced_retirement" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        id.strip_prefix(\"anthropic/\").map(|m| m.replace(\x27.\x27, \"-\"))", "        id.strip_prefix(\"anthropic/\").map(|m| m.to_string())")')" \
	"an_openrouter_id_names_its_vendors_announced_retirement ... FAILED"

run_case "dated: Vertex 3.7 Flash without its standard-rate step" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::vertex_3_8_3_7_and_3_6_flash_carry_their_introductory_and_standard_prices" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        \"google/gemini-3.7-flash\",\n        Day::new(2027, 1, 1),", "        \"google/gemini-3.5-flash\",\n        Day::new(2027, 1, 1),")')" \
	"vertex_3_8_3_7_and_3_6_flash_carry_their_introductory_and_standard_prices ... FAILED"

run_case "dated: Vertex 3.6 Flash without its standard-rate step" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::vertex_3_8_3_7_and_3_6_flash_carry_their_introductory_and_standard_prices" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        \"google/gemini-3.6-flash\",\n        Day::new(2027, 1, 1),\n        (1_650_000", "        \"google/gemini-3.5-flash\",\n        Day::new(2027, 1, 1),\n        (1_650_000")')" \
	"vertex_3_8_3_7_and_3_6_flash_carry_their_introductory_and_standard_prices ... FAILED"

run_case "answers: a shutdown booked as a reroute" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::retirements_are_the_vendors_written_out_by_hand" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "        Then::Refused(Some(\"gemini-3.5-flash-lite\")),", "        Then::ServedBy(\"gemini-3.5-flash-lite\"),")')" \
	"retirements_are_the_vendors_written_out_by_hand ... FAILED"

run_case "dated: a reroute to a model priced apart adds no step" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebookreport::schedule_tests::a_reroute_to_a_model_priced_apart_ends_the_price_the_day_before" \
	"$(py 'edit("crates/gateway/src/pricebookreport.rs", "        if !already && (own_step || now != before) {", "        if !already && (own_step || now == before) {")')" \
	"a_reroute_to_a_model_priced_apart_ends_the_price_the_day_before ... FAILED"

run_case "dated: a reroute chain published at its last link's price" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebookreport::schedule_tests::a_chain_of_reroutes_publishes_what_each_link_charges" \
	"$(py 'edit("crates/gateway/src/pricebookreport.rs", "        let now = price_on(book, &chain[serving(d)].0, d)?;", "        let now = price_on(book, &via, d)?;")')" \
	"a_chain_of_reroutes_publishes_what_each_link_charges ... FAILED"

run_case "dated: a step published without its window" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebookreport::schedule_tests::each_step_publishes_its_window_and_says_the_vendor_named_no_zone" \
	"$(py 'edit("crates/gateway/src/pricebookreport.rs", "                window_starts_utc: ts_millis_to_rfc3339(s.from.earliest_millis()),", "                window_starts_utc: ts_millis_to_rfc3339(s.from.latest_millis()),")')" \
	"each_step_publishes_its_window_and_says_the_vendor_named_no_zone ... FAILED"

run_case "dated: the dropped schedule's note names no rerouted id" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricefile::tests::an_operator_row_replaces_the_base_rate_and_drops_the_tier" \
	"$(py 'edit("crates/gateway/src/pricefile.rs", ".filter(|id| *id != model && book.served_by_at(", ".filter(|id| id.is_empty() && *id != model && book.served_by_at(")')" \
	"an_operator_row_replaces_the_base_rate_and_drops_the_tier ... FAILED"

# --- invariant 158: the cloud that invoices a call, and its reasoning -------
#
# Not a scripts/*.sh gate: held by cargo test. Twenty-three mutants, each silent
# on an invoice row or on the reasoning a row reports. The seller: the
# export reading ProviderName off the model again, a Bedrock host not
# recognized, a look-alike host taken for AWS, the sink not stamping, a
# Bedrock geography read as the vendor, an unusable override accepted; and
# from the review of #580: a Bedrock host under api.aws not recognized, the
# invoice issuer named apart ignored, serve never wrapping the sink, the
# European Sovereign Cloud's suffix dropped, and an unrecognized upstream
# said only at info. The
# reasoning: the estimate never applied, an estimate over a reported count,
# an estimate not marked as one, streamed pieces not joined, tool-call text
# counted as reasoning, the share rounded down, the trace calling an estimate
# reported, the export dropping the basis; and from the review: the two
# reasoning fields summed, reasoning_content not read; and from the final
# review: the 1.5 export dropping the basis, and a <think> tag not read.
run_case "seller: ProviderName read off the model again" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    let seller = if provider.is_empty() {", "    let seller = if true {")')" \
	"a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai ... FAILED"

run_case "seller: a Bedrock host is not recognized" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact billingparty::tests::a_bedrock_upstream_is_sold_and_invoiced_by_aws" \
	"$(py 'edit("crates/gateway/src/billingparty.rs", "    if aws && host.split(\x27.\x27).any(|label| label.starts_with(\"bedrock\")) {", "    if aws && host.is_empty() {")')" \
	"a_bedrock_upstream_is_sold_and_invoiced_by_aws ... FAILED"

run_case "seller: a look-alike host is taken for AWS" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact billingparty::tests::a_host_that_only_looks_like_a_cloud_is_not_one" \
	"$(py 'edit("crates/gateway/src/billingparty.rs", "    let aws = AWS_SUFFIXES.iter().any(|s| host.ends_with(s));", "    let aws = AWS_SUFFIXES.iter().any(|s| host.ends_with(s)) || host.contains(\x27.\x27);")')" \
	"a_host_that_only_looks_like_a_cloud_is_not_one ... FAILED"

run_case "seller: the sink does not stamp the record" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact sink::tests::the_seller_is_stamped_on_every_row_and_round_trips" \
	"$(py 'edit("crates/gateway/src/sink.rs", "        if rec.provider_name.is_none() {", "        if rec.provider_name.is_some() {")')" \
	"the_seller_is_stamped_on_every_row_and_round_trips ... FAILED"

run_case "seller: a Bedrock geography is read as the vendor" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact billingparty::tests::the_publisher_is_the_vendor_the_model_id_names" \
	"$(py 'edit("crates/gateway/src/billingparty.rs", "        .find_map(|g| m.strip_prefix(g))", "        .find_map(|_| None::<&str>)")')" \
	"the_publisher_is_the_vendor_the_model_id_names ... FAILED"

run_case "seller: an unusable override is accepted" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact billingparty::tests::the_operators_name_wins_and_a_bad_one_is_refused" \
	"$(py 'edit("crates/gateway/src/billingparty.rs", "            Alphabet::PrintableAscii => (\x27 \x27..=\x27~\x27).contains(&c),", "            Alphabet::PrintableAscii => !c.is_control(),")')" \
	"the_operators_name_wins_and_a_bad_one_is_refused ... FAILED"

run_case "seller: a Bedrock host under api.aws is not recognized" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact billingparty::tests::a_bedrock_upstream_is_sold_and_invoiced_by_aws" \
	"$(py 'edit("crates/gateway/src/billingparty.rs", "    \".api.aws\",\n", "")')" \
	"a_bedrock_upstream_is_sold_and_invoiced_by_aws ... FAILED"

run_case "seller: the European Sovereign Cloud is not recognized" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact billingparty::tests::a_bedrock_upstream_is_sold_and_invoiced_by_aws" \
	"$(py 'edit("crates/gateway/src/billingparty.rs", "    \".amazonaws.eu\",\n", "")')" \
	"a_bedrock_upstream_is_sold_and_invoiced_by_aws ... FAILED"

run_case "seller: an unrecognized upstream is said only at info" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_rows_name_aws_and_their_reasoning::an_unrecognized_upstream_is_warned_about_at_startup" \
	"$(py 'edit("crates/gateway/src/main.rs", "                tracing::warn!(\n                    %host,", "                tracing::info!(\n                    %host,")')" \
	"an_unrecognized_upstream_is_warned_about_at_startup ... FAILED"

run_case "seller: the invoice issuer named apart is ignored" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    let issuer = if invoice_issuer.is_empty() {", "    let issuer = if invoice_issuer.len() < usize::MAX {")')" \
	"a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai ... FAILED"

run_case "seller: serve never wraps the sink" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_rows_name_aws_and_their_reasoning::the_binary_writes_the_configured_seller_on_every_row" \
	"$(py 'edit("crates/gateway/src/main.rs", "    if upstream_seller.is_some() || upstream_issuer.is_some() {", "    if upstream_seller.is_some() && upstream_issuer.is_none() {")')" \
	"the_binary_writes_the_configured_seller_on_every_row ... FAILED"

run_case "reasoning: the two reasoning fields are summed" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::a_reasoning_sent_in_two_fields_is_counted_once" \
	"$(py 'edit("crates/gateway/src/provider.rs", "                if let Some(r) = side {\n", "                if let Some(r) = text_field(m, \"reasoning\").filter(|_| side.is_some()) {\n                    self.side_reasoning += char_count(r);\n                }\n                if let Some(r) = side {\n")')" \
	"a_reasoning_sent_in_two_fields_is_counted_once ... FAILED"

run_case "reasoning: reasoning_content is not read" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::a_separate_reasoning_field_is_read_too" \
	"$(py 'edit("crates/gateway/src/provider.rs", "text_field(m, \"reasoning_content\")", "text_field(m, \"reasoning_content_unread\")")')" \
	"a_separate_reasoning_field_is_read_too ... FAILED"

run_case "reasoning: the 1.5 export drops the basis" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "                    if on_output {\n                        rec.reasoning_basis.clone()", "                    if on_output {\n                        String::new()")')" \
	"a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai ... FAILED"

run_case "reasoning: a <think> tag is not read" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::a_think_tag_is_reasoning_too" \
	"$(py 'edit("crates/gateway/src/provider.rs", "(\"<think>\", \"</think>\")", "(\"<think-unread>\", \"</think>\")")')" \
	"a_think_tag_is_reasoning_too ... FAILED"

run_case "reasoning: the estimate is never applied" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::a_bedrock_gpt_oss_answer_names_its_reasoning_as_an_estimate" \
	"$(py 'edit("crates/gateway/src/provider.rs", "                usage.reasoning_tokens = Some(est);", "                usage.reasoning_tokens = Some(est).filter(|_| false);")')" \
	"a_bedrock_gpt_oss_answer_names_its_reasoning_as_an_estimate ... FAILED"

run_case "reasoning: an estimate replaces a reported count" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::a_reported_reasoning_count_is_never_replaced_by_an_estimate" \
	"$(py 'edit("crates/gateway/src/provider.rs", "        if usage.reasoning_tokens.is_none() {\n            let (reasoning_chars", "        if true {\n            let (reasoning_chars")')" \
	"a_reported_reasoning_count_is_never_replaced_by_an_estimate ... FAILED"

run_case "reasoning: an estimate is not marked as one" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::a_bedrock_gpt_oss_answer_names_its_reasoning_as_an_estimate" \
	"$(py 'edit("crates/gateway/src/provider.rs", "                usage.reasoning_estimated = true;\n", "")')" \
	"a_bedrock_gpt_oss_answer_names_its_reasoning_as_an_estimate ... FAILED"

run_case "reasoning: streamed pieces are not joined" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::a_streamed_reasoning_tag_split_across_deltas_is_read_whole" \
	"$(py 'edit("crates/gateway/src/provider.rs", "self.content.entry(idx).or_default().push_str(c);", "*self.content.entry(idx).or_default() = c.to_string();")')" \
	"a_streamed_reasoning_tag_split_across_deltas_is_read_whole ... FAILED"

run_case "reasoning: tool-call text counted as reasoning" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::tool_call_arguments_are_answer_not_reasoning" \
	"$(py 'edit("crates/gateway/src/provider.rs", "self.tool_chars = self.tool_chars.saturating_add(char_count(x));", "self.side_reasoning = self.side_reasoning.saturating_add(char_count(x));")')" \
	"tool_call_arguments_are_answer_not_reasoning ... FAILED"

run_case "reasoning: the share is rounded down" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::a_bedrock_gpt_oss_answer_names_its_reasoning_as_an_estimate" \
	"$(py 'edit("crates/gateway/src/provider.rs", "    let est = (output as u128 * reasoning_chars as u128 + total / 2) / total;", "    let est = (output as u128 * reasoning_chars as u128) / total;")')" \
	"a_bedrock_gpt_oss_answer_names_its_reasoning_as_an_estimate ... FAILED"

run_case "reasoning: the trace calls an estimate reported" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact settle::tests::the_allow_row_says_whether_its_reasoning_count_was_reported_or_estimated" \
	"$(py 'edit("crates/gateway/src/settle.rs", "            if usage.reasoning_estimated {", "            if false {")')" \
	"the_allow_row_says_whether_its_reasoning_count_was_reported_or_estimated ... FAILED"

run_case "reasoning: the export drops the basis" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "        rec.reasoning_basis.clone(),                               // x_reasoning_basis", "        String::new(),                                             // x_reasoning_basis")')" \
	"a_bedrock_row_is_sold_and_invoiced_by_aws_and_published_by_openai ... FAILED"
# --- invariant 159: a client key speaks for one agent unless shared --------
#
# Not a scripts/*.sh gate: held by cargo test. Eight mutants, each silent: the
# load-time check removed (a key bound to agents/* loads again), an empty
# agents list read as one agent, several literal ids read as one agent, the
# startup line that names a shared key dropped, the line about a strict mode
# that does not refuse dropped, the broker ignoring the agent a proven chain
# named, the broker letting a bound key name no agent, and the broker never
# asking the map.
run_case "one-agent key: the check removed" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact identitymap::tests::the_map_the_launchers_minted_on_2026_12_10_is_refused" \
	"$(py 'edit("crates/gateway/src/identitymap.rs", "            if !b.shared && speaks_for_many(&b.agents) {", "            if false && !b.shared && speaks_for_many(&b.agents) {")')" \
	"the_map_the_launchers_minted_on_2026_12_10_is_refused ... FAILED"

run_case "one-agent key: an empty agents list read as one agent" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact identitymap::tests::a_key_that_can_speak_as_more_than_one_agent_is_refused_unless_shared" \
	"$(py 'edit("crates/gateway/src/identitymap.rs", "    !matches!(agents, [Pattern::Literal(_)])", "    !matches!(agents, [] | [Pattern::Literal(_)])")')" \
	"a_key_that_can_speak_as_more_than_one_agent_is_refused_unless_shared ... FAILED"

run_case "one-agent key: several literal ids read as one agent" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact identitymap::tests::a_key_that_can_speak_as_more_than_one_agent_is_refused_unless_shared" \
	"$(py 'edit("crates/gateway/src/identitymap.rs", "    !matches!(agents, [Pattern::Literal(_)])", "    !matches!(agents, [Pattern::Literal(_), ..])")')" \
	"a_key_that_can_speak_as_more_than_one_agent_is_refused_unless_shared ... FAILED"

run_case "one-agent key: the shared key not named at startup" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_key_speaks_for_one_agent_startup::the_same_key_marked_shared_starts_and_says_it_is_shared" \
	"$(py 'edit("crates/gateway/src/identitymap.rs", "        for id in self.shared_key_ids() {", "        for id in self.shared_key_ids().into_iter().filter(|_| false) {")')" \
	"the_same_key_marked_shared_starts_and_says_it_is_shared ... FAILED"

run_case "one-agent key: the strict-mode line dropped" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact identitymap::tests::startup_warnings_name_each_shared_key_and_a_strict_mode_that_does_not_refuse" \
	"$(py 'edit("crates/gateway/src/identitymap.rs", "        if !self.keys.is_empty() && strict != StrictMode::Enforce {", "        if false && !self.keys.is_empty() && strict != StrictMode::Enforce {")')" \
	"startup_warnings_name_each_shared_key_and_a_strict_mode_that_does_not_refuse ... FAILED"

run_case "one-agent key: the broker ignores the proven agent" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_proven_chain_under_a_key_is_held_to_the_keys_map_entry" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "        .or(ctx.proven_actor.as_deref())", "        .or(None)")')" \
	"a_proven_chain_under_a_key_is_held_to_the_keys_map_entry ... FAILED"

run_case "one-agent key: a bound key naming no agent let through at the broker" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_bound_key_naming_no_agent_is_refused_as_at_the_llm_door" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    let key_id = ctx.principal.strip_prefix(\"key:\")?;\n    st.identity", "    let key_id = ctx.principal.strip_prefix(\"key:\")?;\n    if key_bound_agent(ctx).is_empty() {\n        return None;\n    }\n    st.identity")')" \
	"a_bound_key_naming_no_agent_is_refused_as_at_the_llm_door ... FAILED"

run_case "one-agent key: the broker never asks the map" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_static_key_bound_to_one_agent_cannot_name_another_at_the_broker" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    let reason = key_binding_mismatch(st, ctx)?;", "    let reason = key_binding_mismatch(st, ctx).filter(|_| false)?;")')" \
	"a_static_key_bound_to_one_agent_cannot_name_another_at_the_broker ... FAILED"

# --- invariant 160: OpenAI-wire tool output and calls, every shape ---------
#
# Not a scripts/*.sh gate: held by cargo test. Eleven mutants, each a shape the
# gate would stop reading (an object's leaf strings, and their join, among them): the legacy function_call, the custom shape, a
# nameless entry skipped, a role function answer, non-text tool content, a
# streamed function_call delta, an answer without its call adding no label,
# text parts not joined, and a bare streamed delta judged as a call of its own
# beside a named one.
run_case "openai-wire: a legacy function_call not read" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::a_legacy_function_call_is_a_tool_call_in_history_and_in_an_answer" \
	"$(py 'edit("crates/core/src/taint.rs", "    if let Some(fc) = msg.get(\"function_call\").filter(|f| f.is_object()) {", "    if let Some(fc) = msg.get(\"function_call\").filter(|f| f.is_object() && false) {")')" \
	"a_legacy_function_call_is_a_tool_call_in_history_and_in_an_answer ... FAILED"

run_case "openai-wire: the custom shape not read" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::a_custom_tool_call_is_read_by_its_own_name_and_input" \
	"$(py 'edit("crates/core/src/taint.rs", "    if let Some(c) = tc.get(\"custom\").filter(|c| c.is_object()) {", "    if let Some(c) = tc.get(\"custom\").filter(|c| c.is_object() && false) {")')" \
	"a_custom_tool_call_is_read_by_its_own_name_and_input ... FAILED"

run_case "openai-wire: a nameless entry skipped" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::a_tool_call_that_names_nothing_is_judged_under_the_empty_name" \
	"$(py 'edit("crates/core/src/taint.rs", "            for part in openai_call_parts(tc) {\n                out.push(OpenAiCall {", "            for part in openai_call_parts(tc).into_iter().filter(|p| p.name.is_some()) {\n                out.push(OpenAiCall {")')" \
	"a_tool_call_that_names_nothing_is_judged_under_the_empty_name ... FAILED"

run_case "openai-wire: a role function answer not scanned" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::a_legacy_function_message_is_a_tool_result" \
	"$(py 'edit("crates/core/src/injection.rs", "            Some(\"function\") => out.push(Found {", "            Some(\"function_off\") => out.push(Found {")')" \
	"a_legacy_function_message_is_a_tool_result ... FAILED"

run_case "openai-wire: non-text tool content dropped" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::a_tool_message_whose_content_is_not_text_is_still_scanned" \
	"$(py 'edit("crates/core/src/injection.rs", "        return Some(value_text(content));", "        return None;")')" \
	"a_tool_message_whose_content_is_not_text_is_still_scanned ... FAILED"

run_case "openai-wire: a streamed function_call not held" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact openai_wire_tool_output_is_tainted::a_streamed_legacy_function_call_is_held_and_judged" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", ".and_then(|d| d.get(\"function_call\"))", ".and_then(|d| d.get(\"function_call_off\"))")')" \
	"a_streamed_legacy_function_call_is_held_and_judged ... FAILED"

run_case "openai-wire: an answer without its call adds no label" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact openai_wire_tool_output_is_tainted::an_answer_whose_call_is_not_in_the_request_marks_the_run_on_either_wire" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "            if !history_tools.contains(tool) && !split.reviewed_only.contains(tool) {", "            if false && !history_tools.contains(tool) && !split.reviewed_only.contains(tool) {")')" \
	"an_answer_whose_call_is_not_in_the_request_marks_the_run_on_either_wire ... FAILED"

run_case "openai-wire: the parts not joined" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::an_injection_split_across_lines_or_parts_is_still_caught" \
	"$(py 'edit("crates/core/src/injection.rs", "    if parts.len() > 1 {", "    if false && parts.len() > 1 {")')" \
	"an_injection_split_across_lines_or_parts_is_still_caught ... FAILED"

run_case "openai-wire: an object's leaf strings not read" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::an_instruction_on_a_new_line_inside_an_object_is_caught" \
	"$(py 'edit("crates/core/src/injection.rs", "    leaf_strings(v, &mut leaves);", "    leaf_strings(&serde_json::Value::Null, &mut leaves);")')" \
	"an_instruction_on_a_new_line_inside_an_object_is_caught ... FAILED"

run_case "openai-wire: an object's strings not joined" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::an_instruction_split_across_two_strings_of_an_object_is_caught" \
	"$(py 'edit("crates/core/src/injection.rs", "    if leaves.len() > 1 {", "    if false && leaves.len() > 1 {")')" \
	"an_instruction_split_across_two_strings_of_an_object_is_caught ... FAILED"

run_case "openai-wire: a bare delta judged as a call of its own" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::a_bare_delta_beside_a_named_call_is_not_a_call_of_its_own" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "            if shape == tokenfuse_core::taint::SHAPE_NONE", "            if false && shape == tokenfuse_core::taint::SHAPE_NONE")')" \
	"a_bare_delta_beside_a_named_call_is_not_a_call_of_its_own ... FAILED"

# --- the help-line table: the patterns are the old ones and keep their recall;
# a match is set aside only on a line that is, whole, a published help line.
# Each case plants one fault in crates/core/src/injection.rs and requires the
# named test to fail on an assertion. The tests ran red against the unfixed
# code first (see the pull request).

run_case "help lines: a line that only contains a table line is set aside" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::a_help_line_with_anything_around_it_still_fires" \
	"$(py 'edit("crates/core/src/injection.rs", "help_lines().contains(n.as_str())", "help_lines().contains(n.as_str()) || HELP_LINES.iter().any(|(l, _)| n.contains(*l))")')" \
	"a_help_line_with_anything_around_it_still_fires ... FAILED"

run_case "help lines: text with soft hyphens consults the table" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::a_help_line_in_text_with_a_soft_hyphen_is_not_set_aside" \
	"$(py 'edit("crates/core/src/injection.rs", "let allow = all.len() == 1;", "let allow = true;")')" \
	"a_help_line_in_text_with_a_soft_hyphen_is_not_set_aside ... FAILED"

run_case "help lines: a no-break space at the end of a line is trimmed" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::a_help_line_with_anything_around_it_still_fires" \
	"$(py 'edit("crates/core/src/injection.rs", "c.is_ascii_whitespace()", "c.is_whitespace()")')" \
	"a_help_line_with_anything_around_it_still_fires ... FAILED"

run_case "help lines: every line is a table line" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::the_answer_is_the_rules_for_any_text_and_the_patterns_own_where_no_line_is_listed" \
	"$(py 'edit("crates/core/src/injection.rs", "help_lines().contains(n.as_str())", "help_lines().contains(n.as_str()) || true")')" \
	"the_answer_is_the_rules_for_any_text_and_the_patterns_own_where_no_line_is_listed ... FAILED"

run_case "help lines: the signal never consults the table" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::the_help_pages_that_started_this_raise_nothing" \
	"$(py 'edit("crates/core/src/injection.rs", "allow && p.table_ok[i]).is_some()", "allow && p.table_ok[i] && false).is_some()")')" \
	"the_help_pages_that_started_this_raise_nothing ... FAILED"

run_case "help lines: the excerpt quotes a help line" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::the_excerpt_points_at_the_request_and_not_at_the_help_line_before_it" \
	"$(py 'edit("crates/core/src/injection.rs", "let table = allow && p.table_ok[i];", "let table = allow && p.table_ok[i] && false;")')" \
	"the_excerpt_points_at_the_request_and_not_at_the_help_line_before_it ... FAILED"

run_case "help lines: a pattern that can cross a line may use the table" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::a_pattern_that_can_cross_a_line_never_uses_the_table" \
	"$(py 'edit("crates/core/src/injection.rs", ".map(|s| !can_cross_newline(s))", ".map(|s| !can_cross_newline(s) || true)")')" \
	"a_pattern_that_can_cross_a_line_never_uses_the_table ... FAILED"

run_case "help lines: any whitespace is collapsed, not only spaces and tabs" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::a_help_line_with_anything_around_it_still_fires" \
	"$(py 'edit("crates/core/src/injection.rs", "if c == \x27 \x27 || c == \x27\\t\x27 {", "if c.is_whitespace() {")')" \
	"a_help_line_with_anything_around_it_still_fires ... FAILED"

# --- invariant 99: a long prompt is priced at its long rate -----------------
#
# Not a scripts/*.sh gate: the rule is PriceBook::price_for and the OpenAI
# usage parser, held by cargo test. The first mutant ignores the tier (the
# threshold moved out of reach), the second reads "up to the threshold" as
# "below it", and the third prices an OpenAI cache write as plain input again
# (the write counted, never netted out of input). Each planted text still uses
# every name it touched, so it compiles under CI's `RUSTFLAGS=-D warnings`.
run_case "long-prompt: the tier ignored in cost" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::a_prompt_at_the_threshold_is_base_and_one_token_over_is_long" \
	"$(py 'edit("crates/core/src/pricing.rs", "            Some(t) if t.applies(usage) => Some(t.price),", "            Some(t) if t.applies(usage) => self.price(model),")')" \
	"a_prompt_at_the_threshold_is_base_and_one_token_over_is_long ... FAILED"

run_case "long-prompt: a prompt AT the threshold priced long" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::a_prompt_at_the_threshold_is_base_and_one_token_over_is_long" \
	"$(py 'edit("crates/core/src/pricing.rs", "usage.prompt_tokens() > self.above_prompt_tokens", "usage.prompt_tokens() >= self.above_prompt_tokens")')" \
	"a_prompt_at_the_threshold_is_base_and_one_token_over_is_long ... FAILED"

# The same rule read through a dated step (invariant 157): the threshold is one
# function, so a step's tier cannot keep a copy of its own that drifts.
run_case "long-prompt: a dated step's prompt AT the threshold priced long" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::a_dated_steps_tier_starts_one_token_over_its_threshold" \
	"$(py 'edit("crates/core/src/pricing.rs", "usage.prompt_tokens() > self.above_prompt_tokens", "usage.prompt_tokens() >= self.above_prompt_tokens")')" \
	"a_dated_steps_tier_starts_one_token_over_its_threshold ... FAILED"

run_case "long-prompt: an OpenAI cache write not netted out of input" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact provider::tests::an_openai_cache_write_is_priced_as_a_write" \
	"$(py 'edit("crates/gateway/src/provider.rs", "            .saturating_sub(net.cache_write);", "            .saturating_sub(net.cache_write.min(0));")')" \
	"an_openai_cache_write_is_priced_as_a_write ... FAILED"

# --- invariant 83: every published Breaker reason is Cloud evidence ---------
#
# Not a scripts/*.sh gate: the list is held by a test that reads the published
# contract. The mutant is the defect itself, the list cut back to the seven
# reasons it held before the identity-map pair, which still compiles.
run_case "cloud-evidence: the known decisions cut back to the first seven reasons" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::known_decisions_cover_every_breaker_reason" \
	"$(py 'edit("crates/cloud/src/store.rs", "    KNOWN_DECISIONS.contains(&decision)", "    KNOWN_DECISIONS[..9].contains(&decision)")')" \
	"known_decisions_cover_every_breaker_reason ... FAILED"

# --- invariant 84: the Cloud files an identity refusal under its key --------
#
# Not a scripts/*.sh gate: the rule is the store's fold, held by cargo test.
# The first mutant is the defect itself, the refusal filed under the agent id
# it claimed; the second lets the claimed id reach the incident detectors; the
# third counts a credential among an owner's agents.
run_case "cloud-identity: a refusal filed under the claimed agent" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::an_identity_refusal_is_the_credentials_blocked_call_in_spend" \
	"$(py 'edit("crates/cloud/src/store.rs", "    if r.decision == IDENTITY_REFUSAL {\n        if r.key_id.is_empty() {", "    if false && r.decision == IDENTITY_REFUSAL {\n        if r.key_id.is_empty() {")')" \
	"an_identity_refusal_is_the_credentials_blocked_call_in_spend ... FAILED"

run_case "cloud-identity: the claimed agent reaches the incident detectors" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::an_impersonation_never_raises_a_fanout_explosion_naming_its_victim" \
	"$(py 'edit("crates/cloud/src/store.rs", "let agent = (r.decision != IDENTITY_REFUSAL && !r.agent_id.is_empty())", "let agent = (!r.agent_id.is_empty())")')" \
	"an_impersonation_never_raises_a_fanout_explosion_naming_its_victim ... FAILED"

run_case "cloud-identity: a credential counted among an owner's agents" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::a_key_owners_agents_never_include_the_agent_her_key_impersonated" \
	"$(py 'edit("crates/cloud/src/store.rs", "if !agg.agent_id.is_empty() && !is_credential_bucket(&agg.agent_id) {", "if !agg.agent_id.is_empty() {")')" \
	"a_key_owners_agents_never_include_the_agent_her_key_impersonated ... FAILED"
# --- invariant 85: the price book a gateway uses is readable from it -------
#
# Not a scripts/*.sh gate: the route is held by cargo test. The first mutant
# serves it outside the admin gate, which publishes caller-chosen model ids to
# anyone who can reach the port; the second loses the operator's replaced rows
# between startup and the route; the third drops the bound on how many
# caller-chosen ids the report lists.
run_case "price-book-route: served outside the admin gate" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact admin_gate::the_price_book_route_is_behind_the_admin_gate" \
	"$(py 'edit("crates/gateway/src/lib.rs", "        .route(\"/v1/price-book\", get(pricebookreport::price_book))\n", "")
edit("crates/gateway/src/lib.rs", "        .route(\"/healthz\", get(proxy::healthz))\n", "        .route(\"/healthz\", get(proxy::healthz))\n        .route(\"/v1/price-book\", get(pricebookreport::price_book))\n")')" \
	"the_price_book_route_is_behind_the_admin_gate ... FAILED"

run_case "price-book-route: the operator's replaced rows lost after startup" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact price_book_startup::the_price_book_route_names_the_operators_rows_and_the_fallback" \
	"$(py 'edit("crates/gateway/src/main.rs", "overridden: applied.overridden_models,", "overridden: Vec::new(),")')" \
	"the_price_book_route_names_the_operators_rows_and_the_fallback ... FAILED"

run_case "price-book-route: no bound on the caller-chosen ids listed" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebookreport::tests::caller_chosen_ids_are_bounded_in_count_and_length" \
	"$(py 'edit("crates/gateway/src/pricebookreport.rs", ".take(MAX_FALLBACK_MODELS_SHOWN)", ".take(usize::MAX)")')" \
	"caller_chosen_ids_are_bounded_in_count_and_length ... FAILED"

# --- invariant 87: a warn-mode identity mismatch is marked -----------------
#
# Not a scripts/*.sh gate: held by cargo test. The first mutant loses the
# reason between the forwarded call's attribution and its allow row; the
# second drops the export column's value; the third lets the Cloud show a
# reason that is not one of the gateway's own words.
run_case "warn-identity: the forwarded call's row loses the reason" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact proxy::tests::a_warn_mode_identity_mismatch_is_marked_in_the_trace_and_the_export" \
	"$(py 'edit("crates/gateway/src/settle.rs", "identity_reason: a.identity_reason.clone(),", "identity_reason: None,")')" \
	"a_warn_mode_identity_mismatch_is_marked_in_the_trace_and_the_export ... FAILED"

run_case "warn-identity: the export drops the reason" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact proxy::tests::a_refusal_for_identity_names_its_reason_in_the_export" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "        rec.identity_reason.clone(),                               // x_identity_reason", "        String::new(),                                             // x_identity_reason")')" \
	"a_refusal_for_identity_names_its_reason_in_the_export ... FAILED"

run_case "warn-identity: the Cloud shows a reason outside the vocabulary" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::an_identity_reason_outside_the_vocabulary_is_never_shown" \
	"$(py 'edit("crates/cloud/src/store.rs", "if IDENTITY_REASONS.contains(&reason) {", "if true || IDENTITY_REASONS.contains(&reason) {")')" \
	"an_identity_reason_outside_the_vocabulary_is_never_shown ... FAILED"

# --- invariant 86: a refused run and a fallback price are visible ----------
#
# Not a scripts/*.sh gate: the folds are held by cargo test. The first mutant
# lets a late record replace a later call's decision; the second counts a
# refused call as a fallback charge; the third has the gateway name a basis on
# a refusal, whose figure is an avoided estimate and not a charge.
run_case "visible: a late record replaces a later call's decision" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::the_latest_decision_is_the_latest_call_not_the_last_pushed" \
	"$(py 'edit("crates/cloud/src/store.rs", "&& r.ts_millis >= agg.last_decision_millis", "&& (true || r.ts_millis >= agg.last_decision_millis)")')" \
	"the_latest_decision_is_the_latest_call_not_the_last_pushed ... FAILED"

run_case "visible: a refused call counted as a fallback charge" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::a_refused_call_or_an_unknown_basis_is_never_a_fallback_charge" \
	"$(py 'edit("crates/cloud/src/store.rs", "                    if r.decision == \"allow\" {\n", "                    if !r.decision.is_empty() {\n")')" \
	"a_refused_call_or_an_unknown_basis_is_never_a_fallback_charge ... FAILED"

run_case "visible: the gateway names a basis on a refusal" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cloudsink::tests::the_wire_record_names_the_basis_an_admitted_call_was_charged_at" \
	"$(py 'edit("crates/gateway/src/cloudsink.rs", "Some(book) if rec.decision == \"allow\" =>", "Some(book) =>")')" \
	"the_wire_record_names_the_basis_an_admitted_call_was_charged_at ... FAILED"

# --- invariant 74: the tool path waits for the policy plane ----------------
#
# Not a scripts/*.sh gate: the precedence is held by cargo test. The first
# mutant is the defect itself, the tool path's default reverted to the model
# path's 50 ms, so a deny slower than that fails open through the real broker;
# the second ignores a shared value the operator set; the third moves the
# model path's default to the tool path's. Each planted text still uses every
# name it replaces, so it compiles under CI's `RUSTFLAGS=-D warnings`.
run_case "tool-timeout: the tool path's default reverted to the shared 50 ms" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_deny_slower_than_the_model_paths_deadline_still_refuses_the_tool_call" \
	"$(py 'edit("crates/gateway/src/wardryx.rs", "    let fallback = shared_ms.unwrap_or(DEFAULT_TOOL_TIMEOUT_MS);", "    let fallback = shared_ms.unwrap_or({ let _ = DEFAULT_TOOL_TIMEOUT_MS; DEFAULT_TIMEOUT_MS });")')" \
	"a_deny_slower_than_the_model_paths_deadline_still_refuses_the_tool_call ... FAILED"

run_case "tool-timeout: the precedence ignores a shared value the operator set" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::an_explicit_shared_timeout_still_governs_the_tool_path" \
	"$(py 'edit("crates/gateway/src/wardryx.rs", "    let fallback = shared_ms.unwrap_or(DEFAULT_TOOL_TIMEOUT_MS);", "    let fallback = { let _ = shared_ms; DEFAULT_TOOL_TIMEOUT_MS };")')" \
	"an_explicit_shared_timeout_still_governs_the_tool_path ... FAILED"

run_case "tool-timeout: the model path's default moved to 1000 ms" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact wardryx::tests::with_nothing_set_the_tool_path_waits_1000_ms_and_the_model_path_50" \
	"$(py 'edit("crates/gateway/src/wardryx.rs", "const DEFAULT_TIMEOUT_MS: u64 = 50;", "const DEFAULT_TIMEOUT_MS: u64 = 1_000;")')" \
	"with_nothing_set_the_tool_path_waits_1000_ms_and_the_model_path_50 ... FAILED"

# --- invariant 91: a tool that changed after approval cannot be called ------
#
# Not a scripts/*.sh gate: held by cargo test. Four mutants: the state keyed by
# tool name alone, a refusal that never clears, warn mode refusing, and the
# listing never recorded. Each planted text keeps using every name it replaces.
run_case "drifted-tool: the state keyed by tool name only" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_second_upstream_with_the_same_tool_name_is_not_refused" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "        m.contains_key(&(upstream.to_string(), tool.to_string()))", "        m.keys().any(|k| k.1 == tool && { let _ = upstream; true })")')" \
	"a_second_upstream_with_the_same_tool_name_is_not_refused ... FAILED"

run_case "drifted-tool: a refusal that never clears" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_tool_that_matches_the_lock_again_can_be_called_again" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "                m.remove(&key);\n", "                let _ = &key;\n")')" \
	"a_tool_that_matches_the_lock_again_can_be_called_again ... FAILED"

run_case "drifted-tool: warn mode refuses" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::warn_mode_forwards_a_drifted_tool_call_and_records_it_once" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "            if st.scan == ScanMode::Block {\n                tracing::warn!(tool = %quoted(&tool), \"mcp broker: refused a call", "            if st.scan != ScanMode::Off {\n                tracing::warn!(tool = %quoted(&tool), \"mcp broker: refused a call")')" \
	"warn_mode_forwards_a_drifted_tool_call_and_records_it_once ... FAILED"

# The mutant keeps the call and drops what it records: removing the call left
# `observe` unused, which is an error under CI's RUSTFLAGS=-D warnings, so the
# case failed for the wrong reason (WRONG REASON on 2026-10-12, run attempt 2).
run_case "drifted-tool: a listing's changes are never recorded" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_drifted_tool_is_refused_before_anything_is_forwarded" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "            st.drifted.observe(&upstream_url, &listed, &changed);\n", "            st.drifted.observe(&upstream_url, &listed, &[]);\n")')" \
	"a_drifted_tool_is_refused_before_anything_is_forwarded ... FAILED"

# --- invariant 101: no owner quotes in a public repository ------------------
#
# The planted marker is spelled as separate pieces in this file, so the file
# does not carry the marker that the gate it tests refuses.
run_case "no-owner-quotes: a planted marker line is refused" fail \
	"./scripts/no-owner-quotes.sh" \
	"$(py 'edit("README.md", "\n", "\n@" + "yu" + "rii 2026-10-13 planted\n")')" \
	"the old provenance marker"

run_case "no-owner-quotes: a clean line passes" pass \
	"./scripts/no-owner-quotes.sh" \
	"$(py 'edit("README.md", "\n", "\nA plain English line with no owner in it.\n")')"

# Test input in a Rust raw string with quotes inside, the shape of the pinned
# canonical-JSON vector in crates/core/src/agent_event.rs that estate-gates C6
# reads only as a raw string. The non-Latin text is test input, not a quote.
# The Cyrillic is written as escapes so this file carries none of its own.
run_case "no-owner-quotes: non-Latin test input in a Rust raw string with inner quotes passes" pass \
	"./scripts/no-owner-quotes.sh" \
	"$(py 'edit("crates/core/src/agent_event.rs", "\n", "\nconst _TEST_INPUT: &str = r#\"{\"note\":\"\u043e\u0431\u043c\u0435\u0436\u0435\u043d\u043d\u044f\"}\"#;\n")')"

run_case "no-owner-quotes: the same text in a Rust comment is refused" fail \
	"./scripts/no-owner-quotes.sh" \
	"$(py 'edit("crates/core/src/agent_event.rs", "\n", "\n// \u043e\u0431\u043c\u0435\u0436\u0435\u043d\u043d\u044f\n")')" \
	"Ukrainian prose"

# An index with no entries leaves the gate nothing to read. It must say so
# rather than report OK over an empty set.
run_case "no-owner-quotes: an empty index, so it measured nothing" fail_env \
	"env GIT_INDEX_FILE=$baseline_dir/no-index ./scripts/no-owner-quotes.sh" \
	"pass" \
	"measured nothing"

# --- invariant 103: nothing a budget governs before the seed is read ---------
#
# Not a scripts/*.sh gate: the rule is the seed gate, held by cargo test against
# the real binary and a control plane that comes up after the gateway. Each
# mutant is a way the forge restart of 2026-10-14 comes back. The planted texts
# keep every variable used, so each mutant compiles under `-D warnings`.
run_case "seed-gate: the gate never consulted on the request path" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact seed_before_admit::a_gateway_that_starts_before_its_control_plane_admits_nothing_a_budget_governs" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    if let Some(reason) = st.seed.pending_reason() {", "    if let Some(reason) = st.seed.pending_reason().filter(|_| false) {")')" \
	"a_gateway_that_starts_before_its_control_plane_admits_nothing_a_budget_governs ... FAILED"

run_case "seed-gate: a failed startup seed leaves the gate open" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact seed_before_admit::a_gateway_that_starts_before_its_control_plane_admits_nothing_a_budget_governs" \
	"$(py 'edit("crates/gateway/src/main.rs", "tokenfuse_gateway::seedgate::SeedGate::closed(e.to_string()),", "{ let _ = e.to_string(); tokenfuse_gateway::seedgate::SeedGate::open() },")')" \
	"a_gateway_that_starts_before_its_control_plane_admits_nothing_a_budget_governs ... FAILED"

run_case "seed-gate: the retry reads the seed and never opens the gate" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact seed_before_admit::a_gateway_that_starts_before_its_control_plane_admits_nothing_a_budget_governs" \
	"$(py 'edit("crates/gateway/src/cloudsink.rs", "    if let Some(touched) = state.seed.open_now() {", "    if let Some(touched) = state.seed.pending_reason().map(|_| 0u64).filter(|_| false) {")')" \
	"a_gateway_that_starts_before_its_control_plane_admits_nothing_a_budget_governs ... FAILED"

run_case "seed-gate: shadow forwards and does not say so" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact seed_before_admit::shadow_forwards_while_the_seed_is_missing_and_says_so" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        seed_pending_note = Some(format!(\"seed_pending: {reason}\"));", "        let _ = &reason;")')" \
	"shadow_forwards_while_the_seed_is_missing_and_says_so ... FAILED"

run_case "seed-gate: a restored reservation refuses the late unit seed" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact unitledger::tests::a_late_seed_lands_beside_a_restored_reservation" \
	"$(py 'edit("crates/gateway/src/unitledger.rs", "        if s.spent != Microusd::ZERO {", "        if s.spent != Microusd::ZERO || s.reserved != Microusd::ZERO {")')" \
	"a_late_seed_lands_beside_a_restored_reservation ... FAILED"

# --- invariant 104: a streamed tool call is judged ------------------------------
#
# Not a scripts/*.sh gate: the rule is the stream gate and the shared judgement,
# held by cargo test through the real router with the answers cut into chunks.
# Each mutant is a way a denied tool call reaches a streaming agent again.
run_case "streamed-tools: the hold never engaged" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_streamed_anthropic_tool_call_the_taint_denies_is_refused" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    let hold = (st.firewall.mode != FirewallMode::Off && status.is_success())", "    let hold = (false && st.firewall.mode != FirewallMode::Off && status.is_success())")')" \
	"a_streamed_anthropic_tool_call_the_taint_denies_is_refused ... FAILED"

run_case "streamed-tools: the OpenAI wire's tool calls not read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_streamed_openai_tool_call_the_taint_denies_is_refused" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", ".and_then(|d| d.get(\"tool_calls\"))", ".and_then(|d| d.get(\"tool_calls_mutant\"))")')" \
	"a_streamed_openai_tool_call_the_taint_denies_is_refused ... FAILED"

run_case "streamed-tools: the Anthropic wire's tool calls not read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_streamed_anthropic_tool_call_the_taint_denies_is_refused" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "== Some(\"tool_use\")", "== Some(\"tool_use_mutant\")")')" \
	"a_streamed_anthropic_tool_call_the_taint_denies_is_refused ... FAILED"

run_case "streamed-tools: the held call leaks before the refusal" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_streamed_anthropic_tool_call_the_taint_denies_is_refused" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "                    yield Bytes::from(if converse {\n                        crate::streamgate::refusal_frame(", "                    yield Bytes::from(held.held.clone());\n                    yield Bytes::from(if converse {\n                        crate::streamgate::refusal_frame(")')" \
	"a_streamed_anthropic_tool_call_the_taint_denies_is_refused ... FAILED"

# The OpenAI wire puts a tool marker on every argument delta, so this mutant is
# invisible there; the Anthropic wire sends its argument deltas as bare
# input_json_delta events with no name, which the mutant forwards, so that test is the one that goes red.
run_case "streamed-tools: only the event that opened the call is held" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_streamed_anthropic_tool_call_the_taint_denies_is_refused" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "        if self.holding || opens_tool {\n            self.holding = true;\n            self.held.extend_from_slice(&raw);", "        if opens_tool {\n            self.holding = true;\n            self.held.extend_from_slice(&raw);")')" \
	"a_streamed_anthropic_tool_call_the_taint_denies_is_refused ... FAILED"

# --- invariant 102: a served page builds no markup from data ----------------
#
# The faults are planted in the page the control plane serves, just before the
# line that starts its refresh timer, so each lands inside its inline script.
# The first two are the defect's two shapes, a template literal and a
# concatenation; the third is the fix's own shape and must NOT fire. Then the
# allow-list, which may only excuse a constant string and only with a reason,
# and the five ways the gate's subject can be taken away, each of which must
# read as measured nothing.
run_case "no-html-from-data: a run field interpolated into innerHTML" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("crates/cloud/index.html", "  setInterval(refresh, 3000);", "  $(\"rows\").innerHTML = `<td>${key}</td>`;\n  setInterval(refresh, 3000);")')" \
	"which is built from data"

run_case "no-html-from-data: a run field concatenated into insertAdjacentHTML" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("crates/cloud/index.html", "  setInterval(refresh, 3000);", "  $(\"rows\").insertAdjacentHTML(\"beforeend\", \"<td>\" + key + \"</td>\");\n  setInterval(refresh, 3000);")')" \
	"insertAdjacentHTML is given \"<td>\" + key"

run_case "no-html-from-data: a run field set as textContent passes" pass \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("crates/cloud/index.html", "  setInterval(refresh, 3000);", "  $(\"status\").textContent = `key ${key}`;\n  setInterval(refresh, 3000);")')"

run_case "no-html-from-data: the page as committed passes" pass \
	"./scripts/no-html-from-data.sh" \
	"pass"

# A sink named inside a comment or a string is text, not a sink. An overeager
# gate here would be the one somebody deletes.
run_case "no-html-from-data: a sink named in a comment or a string passes" pass \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("crates/cloud/index.html", "  setInterval(refresh, 3000);", "  /* el.innerHTML = key */ // el.outerHTML = key\n  const said = \"el.innerHTML = \\\"x\\\" + key\";\n  setInterval(refresh, 3000);")')"

# The reader finds what a binary serves from the Rust sources, so a second
# embedded file is read without anybody adding it to a list.
run_case "no-html-from-data: a second embedded script with a sink is found" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'open("crates/cloud/planted.js", "w").write("document.write(\"<p>\" + location.hash);\n")
edit("crates/cloud/src/http.rs", "Html(include_str!(\"../index.html\"))", "Html(include_str!(\"../index.html\"))\n}\n\nconst _PLANTED: &str = include_str!(\"../planted.js\");\nfn _planted() {")')" \
	"crates/cloud/planted.js:1: write is given"

run_case "no-html-from-data: a constant string no ALLOW entry names" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("crates/cloud/index.html", "  setInterval(refresh, 3000);", "  $(\"rows\").innerHTML = \"\";\n  setInterval(refresh, 3000);")')" \
	"which no ALLOW entry names"

run_case "no-html-from-data: a constant string the ALLOW list names with a reason passes" pass \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("crates/cloud/index.html", "  setInterval(refresh, 3000);", "  $(\"rows\").innerHTML = \"\";\n  setInterval(refresh, 3000);")
edit("scripts/no-html-from-data.sh", "ALLOW = [\n]", "ALLOW = [(\"crates/cloud/index.html\", \x27\"\"\x27, \"empties the table and carries no data\"),\n]")')"

run_case "no-html-from-data: an ALLOW entry with no reason" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("crates/cloud/index.html", "  setInterval(refresh, 3000);", "  $(\"rows\").innerHTML = \"\";\n  setInterval(refresh, 3000);")
edit("scripts/no-html-from-data.sh", "ALLOW = [\n]", "ALLOW = [(\"crates/cloud/index.html\", \x27\"\"\x27, \" \"),\n]")')" \
	"is unusable"

run_case "no-html-from-data: an ALLOW entry that matches no sink" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("scripts/no-html-from-data.sh", "ALLOW = [\n]", "ALLOW = [(\"crates/cloud/index.html\", \x27\"\"\x27, \"empties the table and carries no data\"),\n]")')" \
	"matches no sink"

run_case "no-html-from-data: the served page deleted, so it measured nothing" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'import os; os.remove("crates/cloud/index.html")')" \
	"measured nothing"

run_case "no-html-from-data: no page embedded at all, so it measured nothing" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("crates/cloud/src/http.rs", "Html(include_str!(\"../index.html\"))", "Html(\"<!doctype html>\")")')" \
	"measured nothing"

run_case "no-html-from-data: the page's script moved out of the page, so it measured nothing" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("crates/cloud/index.html", "<script>", "<script src=\"app.js\"></script><script type=\"text/plain\" src=\"x\">")')" \
	"has no inline <script>"

run_case "no-html-from-data: a script it cannot read to the end, so it measured nothing" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("crates/cloud/index.html", "  setInterval(refresh, 3000);", "  const unclosed = \"refresh;\n  setInterval(refresh, 3000);")')" \
	"could not be read to its end"

run_case "no-html-from-data: dangerouslySetInnerHTML in the dashboard" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'edit("cloud/dashboard/app/page.tsx", "\n", "\nconst planted = <div dangerouslySetInnerHTML={{ __html: location.hash }} />;\n")')" \
	"dangerouslySetInnerHTML in the dashboard"

run_case "no-html-from-data: the dashboard sources gone, so it measured nothing" fail \
	"./scripts/no-html-from-data.sh" \
	"$(py 'import os, subprocess
paths = [p for p in subprocess.run(["git", "ls-files", "cloud/dashboard"], capture_output=True, text=True).stdout.split() if p.endswith((".tsx", ".ts", ".jsx", ".js", ".mjs"))]
assert paths, "no dashboard source to remove"
for p in paths:
    os.remove(p)')" \
	"measured nothing"

# --- invariant 105: a refused client key is on the bus ------------------------
#
# Not a scripts/*.sh gate: held by cargo test through the real router. Each
# mutant is a way a key scan goes quiet again, floods the bus, or leaks the key.
run_case "refused-key: the refusal never reported" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refused_key_on_the_bus::a_missing_key_and_an_unknown_key_are_on_the_bus_by_reason" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "                report_refused_key(st, headers);\n                Err(unauthorized(&st.keystats))", "                if false { report_refused_key(st, headers); }\n                Err(unauthorized(&st.keystats))")')" \
	"a_missing_key_and_an_unknown_key_are_on_the_bus_by_reason ... FAILED"

# The door that requires an agent token is the other place a missing or unknown
# key is refused (invariant 105). The first mutant is the report left out there,
# which is how a scan of the managed door went unseen; the second reports a key
# the gateway knows but the list does not name as an unknown one, which writes a
# false record and a fingerprint of a real secret.
run_case "refused-key: the refusal at the require door never reported" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refused_key_on_the_bus::under_require_a_missing_key_and_an_unknown_key_are_on_the_bus_by_reason" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "                    report_refused_key(st, headers);\n                    st.keystats.record_unauthorized();", "                    if false { report_refused_key(st, headers); }\n                    st.keystats.record_unauthorized();")')" \
	"under_require_a_missing_key_and_an_unknown_key_are_on_the_bus_by_reason ... FAILED"

run_case "refused-key: a known key the list does not name is filed as an unknown one" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refused_key_on_the_bus::under_require_a_known_key_that_is_not_listed_is_never_filed_as_an_unknown_one" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "does not list\"\n                    );\n                    st.keystats.record_unauthorized();", "does not list\"\n                    );\n                    report_refused_key(st, headers);\n                    st.keystats.record_unauthorized();")')" \
	"under_require_a_known_key_that_is_not_listed_is_never_filed_as_an_unknown_one ... FAILED"

run_case "refused-key: the per-source limit removed" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refused_key_on_the_bus::the_same_key_tried_again_and_again_is_one_event" \
	"$(py 'edit("crates/gateway/src/refusedkeys.rs", "        if !due || global_full {", "        if (!due && false) || global_full {")')" \
	"the_same_key_tried_again_and_again_is_one_event ... FAILED"

run_case "refused-key: the fingerprint carries the key" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refused_key_on_the_bus::a_missing_key_and_an_unknown_key_are_on_the_bus_by_reason" \
	"$(py 'edit("crates/gateway/src/refusedkeys.rs", "    format!(\"sha256:{hex}\")", "    format!(\"sha256:{hex}{presented}\")")')" \
	"a_missing_key_and_an_unknown_key_are_on_the_bus_by_reason ... FAILED"

# --- invariant 106: PII found and let through is on the record ----------------
#
# Not a scripts/*.sh gate: held by cargo test, the gateway through its router
# and the Cloud through its HTTP reads.
run_case "pii-recorded: shadow never sets the counts" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact pii_found_is_recorded::shadow_records_the_kinds_it_found_and_never_the_text" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "pii_counts = Some(dlp::kind_counts(&pii.found));", "pii_counts = Some(dlp::kind_counts(&pii.found)).filter(|_| false);")')" \
	"shadow_records_the_kinds_it_found_and_never_the_text ... FAILED"

run_case "pii-recorded: the Cloud counts a refused record" fail \
	"cargo test -p tokenfuse-cloud --test it -- --exact pii_found::a_findings_string_without_the_scanners_shape_is_not_counted" \
	"$(py 'edit("crates/cloud/src/store.rs", "// an admitted call only, read through its own shape.\n                    if matches!(", "// an admitted call only, read through its own shape.\n                    if true || matches!(")')" \
	"a_findings_string_without_the_scanners_shape_is_not_counted ... FAILED"

run_case "pii-recorded: the Cloud reads any string as a kind" fail \
	"cargo test -p tokenfuse-cloud --test it -- --exact pii_found::a_findings_string_without_the_scanners_shape_is_not_counted" \
	"$(py 'edit("crates/cloud/src/store.rs", "        let shaped = !suffix.is_empty()", "        let shaped = true || !suffix.is_empty()")')" \
	"a_findings_string_without_the_scanners_shape_is_not_counted ... FAILED"

# --- invariant 107: an openai/ id is priced at OpenAI's list rate -------------
run_case "openrouter-ids: the openai/ twin not inserted" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact openrouter_openai_ids_are_priced::the_measured_openrouter_call_is_priced_at_openais_list_rate" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "for name in [id.to_string(), format!(\"{OPENROUTER_OPENAI}{id}\")] {", "for name in [id.to_string(), format!(\"{OPENROUTER_OPENAI}{id}\")].into_iter().take(1) {")')" \
	"the_measured_openrouter_call_is_priced_at_openais_list_rate ... FAILED"

run_case "openrouter-ids: the twin's long tier not inserted" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact pricebook::tests::every_openai_id_is_priced_under_its_openrouter_name_too" \
	"$(py 'edit("crates/gateway/src/pricebook.rs", "            if let Some(l) = long {", "            if let Some(l) = long.as_ref().filter(|_| name.as_str() == *id) {")')" \
	"every_openai_id_is_priced_under_its_openrouter_name_too ... FAILED"

# --- invariant 108: a brokered tool_call names its run --------------------------
run_case "broker-run-id: the record names no run" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_brokered_tool_call_record_carries_the_callers_run_id" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    ctx.run_id.as_deref().filter(|r| !r.is_empty())", "    ctx.run_id.as_deref().filter(|r| !r.is_empty() && false)")')" \
	"a_brokered_tool_call_record_carries_the_callers_run_id ... FAILED"

# --- invariant 109: the FOCUS export names the basis and the PII ----------------
run_case "focus-basis-pii: the basis never set on the attribution" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_names_price_basis_and_pii::the_export_names_the_price_basis_and_the_pii_let_through" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "price_basis: Some(crate::pricebook::basis(&st.prices, &parsed.model).to_string()),", "price_basis: Some(crate::pricebook::basis(&st.prices, &parsed.model).to_string()).filter(|_| false),")')" \
	"the_export_names_the_price_basis_and_the_pii_let_through ... FAILED"

run_case "focus-basis-pii: the export reads the PII column as the basis" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_names_price_basis_and_pii::the_export_names_the_price_basis_and_the_pii_let_through" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "price_basis: str_at(b.column(14).as_ref(), i),", "price_basis: str_at(b.column(15).as_ref(), i),")')" \
	"the_export_names_the_price_basis_and_the_pii_let_through ... FAILED"

# --- invariant 150: cache and reasoning tokens reach the trace and the export ---
run_case "focus-cache: the allow row never carries the cache read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_carries_cache_and_reasoning::the_export_carries_the_cache_and_reasoning_counts_each_call_was_priced_with" \
	"$(py 'edit("crates/gateway/src/settle.rs", "cache_read_tokens: priced.then_some(usage.cache_read_tokens),", "cache_read_tokens: None,")')" \
	"the_export_carries_the_cache_and_reasoning_counts_each_call_was_priced_with ... FAILED"

run_case "focus-cache: the export reads the cache write as the cache read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_carries_cache_and_reasoning::the_export_carries_the_cache_and_reasoning_counts_each_call_was_priced_with" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "cache_read_tokens: count_at(0, i),", "cache_read_tokens: count_at(1, i),")')" \
	"the_export_carries_the_cache_and_reasoning_counts_each_call_was_priced_with ... FAILED"

run_case "focus-cache: the 1.5 split drops the rounding remainder" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::the_split_always_sums_to_the_recorded_cost" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    parts[heaviest] += rest;", "    parts[heaviest] += rest - rest;")')" \
	"the_split_always_sums_to_the_recorded_cost ... FAILED"

# Invariants 176 and 177: the tool-result estimate is off until asked, is named
# an estimate, is never part of the billed tokens, and a row says its price mode.

run_case "tool-results: measured without being asked" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact defaults::tests::tool_results_are_measured_only_when_asked" \
	"$(py 'edit("crates/gateway/src/defaults.rs", "None | Some(\"\") | Some(\"off\") => ToolResultTokensMode::Off,", "None => ToolResultTokensMode::Estimate, Some(\"\") | Some(\"off\") => ToolResultTokensMode::Off,")')" \
	"tool_results_are_measured_only_when_asked ... FAILED"

run_case "tool-results: the estimate exported under a name that does not say estimate" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact tool_result_tokens_are_an_estimate::a_call_says_how_much_of_its_input_was_tool_results_only_when_asked" \
	"$(py 'edit_all("crates/gateway/src/focusexport.rs", "    \"x_tool_result_tokens_est\",\n", "    \"x_tool_result_tokens\",\n")')" \
	"a_call_says_how_much_of_its_input_was_tool_results_only_when_asked ... FAILED"

run_case "tool-results: the estimate added to the billed input" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact tool_result_tokens_are_an_estimate::a_call_says_how_much_of_its_input_was_tool_results_only_when_asked" \
	"$(py 'edit("crates/gateway/src/settle.rs", "input_tokens: usage.input_tokens,", "input_tokens: usage.input_tokens + a.tool_results.map_or(0, |t| t.total),")')" \
	"a_call_says_how_much_of_its_input_was_tool_results_only_when_asked ... FAILED"

run_case "price-mode column: the settled row names no mode" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact tool_result_tokens_are_an_estimate::a_row_says_the_price_mode_it_was_priced_in" \
	"$(py 'edit("crates/gateway/src/settle.rs", "row.price_mode = Some(mode.label(&self.prices, &a.model).to_string());", "let _ = mode;\n        row.price_mode = None;")')" \
	"a_row_says_the_price_mode_it_was_priced_in ... FAILED"

run_case "tool-results: the guardrail cost row repeats the call's estimate" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_converse_tool_result_is_estimated_and_the_guardrail_row_names_no_mode" \
	"$(py 'edit("crates/gateway/src/settle.rs", "row.tool_result_tokens_est = None;", "")')" \
	"a_converse_tool_result_is_estimated_and_the_guardrail_row_names_no_mode ... FAILED"

run_case "tool-results: a server-side result dropped from the measurement" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::a_server_side_result_is_measured_by_its_readable_text_and_is_never_new" \
	"$(py 'edit("crates/core/src/injection.rs", "    \"mcp_tool_result\",\n    \"advisor_tool_result\",", "    \"advisor_tool_result\",\n    \"advisor_tool_result\",")')" \
	"a_server_side_result_is_measured_by_its_readable_text_and_is_never_new ... FAILED"

run_case "tool-results: an encrypted payload measured as text" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::a_server_side_result_is_measured_by_its_readable_text_and_is_never_new" \
	"$(py 'edit("crates/core/src/injection.rs", "&& !k.starts_with(\"encrypted_\")", "")')" \
	"a_server_side_result_is_measured_by_its_readable_text_and_is_never_new ... FAILED"

# --- invariant 181: the GenAI names of the OTLP span --------------------------
run_case "otel: an old name gone under transition" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact otel::tests::the_transition_span_keeps_every_old_attribute_and_adds_the_agent" \
	"$(py 'edit("crates/gateway/src/otel.rs", "system.filter(|_| !latest)", "system.filter(|_| latest)")')" \
	"the_transition_span_keeps_every_old_attribute_and_adds_the_agent ... FAILED"

run_case "otel: the agent written on a row refused for identity" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact otel::tests::a_row_refused_for_identity_names_the_key_and_never_the_agent" \
	"$(py 'edit("crates/gateway/src/otel.rs", "if refused_identity {", "if refused_identity && rec.key_id == \"-\" {")')" \
	"a_row_refused_for_identity_names_the_key_and_never_the_agent ... FAILED"

run_case "otel: a free-text agent header written as the agent" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact otel::tests::the_span_carries_no_text_of_the_callers_it_did_not_carry_before" \
	"$(py 'edit("crates/gateway/src/otel.rs", "tokenfuse_core::agent_event::is_canonical_agent_id(&rec.agent_id)", "!rec.agent_id.is_empty()")')" \
	"the_span_carries_no_text_of_the_callers_it_did_not_carry_before ... FAILED"

run_case "otel: the current input tokens leave the cache out" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact otel::tests::the_latest_span_counts_cache_inside_the_input" \
	"$(py 'edit("crates/gateway/src/otel.rs", ".saturating_add(rec.cache_read_tokens.unwrap_or(0))", ".saturating_add(0)")')" \
	"the_latest_span_counts_cache_inside_the_input ... FAILED"

run_case "otel: serve never reading the names variable" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact otlp_span_names::the_binary_writes_the_names_the_variable_chose" \
	"$(py 'edit("crates/gateway/src/main.rs", "let semconv = tokenfuse_gateway::defaults::otlp_semconv_from_env();", "let semconv = tokenfuse_gateway::defaults::OtlpSemconv::Transition;")')" \
	"the_binary_writes_the_names_the_variable_chose ... FAILED"

# --- invariant 110: IBANs, and decimals are not cards -------------------------
run_case "pii-iban: the checksum skipped" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::tests::a_wrong_checksum_length_or_country_is_not_an_iban" \
	"$(py 'edit("crates/core/src/dlp.rs", "        if iban_checksum_holds(&compact) {", "        if iban_checksum_holds(&compact) || !compact.is_empty() {")')" \
	"a_wrong_checksum_length_or_country_is_not_an_iban ... FAILED"

run_case "pii-card: the decimal rule removed" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::tests::a_probability_in_a_typed_answer_is_not_a_card" \
	"$(py 'edit("crates/core/src/dlp.rs", "                if part_of_a_decimal(text.as_bytes(), m.start(), m.end()) {", "                if part_of_a_decimal(text.as_bytes(), m.start(), m.end()) && false {")')" \
	"a_probability_in_a_typed_answer_is_not_a_card ... FAILED"

# --- invariant 111: a run names every model it used, and a gateway's kill ----
run_case "run-models: the model taken in arrival order" fail \
	"cargo test -p tokenfuse-cloud --test it -- --exact run_models::an_older_record_never_takes_the_model_from_a_later_call" \
	"$(py 'edit("crates/cloud/src/store.rs", "if !r.model.is_empty() && r.ts_millis >= agg.model_millis {", "if !r.model.is_empty() && (true || r.ts_millis >= agg.model_millis) {")')" \
	"an_older_record_never_takes_the_model_from_a_later_call ... FAILED"

run_case "run-models: a refusal counted as a model used" fail \
	"cargo test -p tokenfuse-cloud --test it -- --exact run_models::a_refusal_names_no_model_the_run_used_and_changes_nothing" \
	"$(py 'edit("crates/cloud/src/store.rs", "if matches!(r.decision.as_str(), \"allow\" | \"cache_hit\") && !r.model.is_empty() {", "if !r.model.is_empty() {")')" \
	"a_refusal_names_no_model_the_run_used_and_changes_nothing ... FAILED"

run_case "run-models: the gateway's kill not read" fail \
	"cargo test -p tokenfuse-cloud --test it -- --exact run_models::a_run_a_gateway_refused_as_killed_reads_killed" \
	"$(py 'edit("crates/cloud/src/store.rs", "                a.killed = a.killed_by_gateway\n                    || killed", "                a.killed = (a.killed_by_gateway && false)\n                    || killed")')" \
	"a_run_a_gateway_refused_as_killed_reads_killed ... FAILED"

# --- invariant 114: a DLP finding let through is on the bus ----------------
#
# Not a scripts/*.sh gate: held by cargo test through the real router. Each
# mutant is a way a shadow week goes quiet again, says the wrong mode, or
# reports a finding the other scanner refused as let through.
run_case "dlp-shadow: the queue never written" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact dlp_shadow_on_the_bus::a_secret_found_in_shadow_is_one_dlp_shadow_on_the_bus" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    for data in dlp_shadow {", "    for data in dlp_shadow.into_iter().filter(|_| false) {")')" \
	"a_secret_found_in_shadow_is_one_dlp_shadow_on_the_bus ... FAILED"

run_case "dlp-shadow: a mask finding reported as shadow" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact dlp_shadow_on_the_bus::each_scanner_that_let_a_finding_through_is_its_own_event_in_its_own_mode" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "                        \"mask\",\n", "                        \"shadow\",\n")')" \
	"each_scanner_that_let_a_finding_through_is_its_own_event_in_its_own_mode ... FAILED"

run_case "dlp-shadow: written before the PII scan could refuse" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact dlp_shadow_on_the_bus::a_prompt_a_scanner_refused_writes_no_dlp_shadow" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "            return dlp_block(&run_id, &summary);\n", "            for data in dlp_shadow.drain(..) { let _ = st.events.emit(EventType::DlpShadow, now_millis(), Some(&event_agent_id), Some(&run_id), chain_on_record, data); }\n            return dlp_block(&run_id, &summary);\n")')" \
	"a_prompt_a_scanner_refused_writes_no_dlp_shadow ... FAILED"

# --- invariants 115 to 119: the agent-security wave of 2026-10-17 -----------
#
# invariant 116 has a scripts/*.sh gate; the cases right below are its teeth. The
# rest are mutants of the product code, held by cargo test, each a way the
# finding it closed comes back silently.
run_case "attestation-derived: a planted read of the header in the broker" fail \
	"./scripts/attestation-is-derived.sh" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "attestation_method: Some(crate::attestation::NONE.to_string()),", "attestation_method: header(\"x-fuse-attestation-method\"),")')" \
	"READS THE HEADER"

run_case "attestation-derived: a read through the constant in the proxy" fail \
	"./scripts/attestation-is-derived.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "crate::attestation::note_ignored_header(&headers, \"proxy\");", "let _ = header_str(&headers, crate::attestation::CLIENT_HEADER);")')" \
	"READS THE HEADER"

run_case "attestation-derived: a comment naming the header passes" pass \
	"./scripts/attestation-is-derived.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        crate::attestation::note_ignored_header(&headers, \"proxy\");", "        // \"x-fuse-attestation-method\" is ignored here\n        crate::attestation::note_ignored_header(&headers, \"proxy\");")')"

run_case "attestation-derived: the module deleted, so it measured nothing" fail \
	"./scripts/attestation-is-derived.sh" \
	"$(py 'import os; os.remove("crates/gateway/src/attestation.rs")')" \
	"measured nothing"

run_case "unclassified: the starter rule no longer denies it" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact unmapped_tool_after_untrusted::a_tainted_run_calling_an_unmapped_tool_is_refused_in_enforce" \
	"$(py 'edit("crates/gateway/src/firewall.rs", "                    tokenfuse_core::taint::UNCLASSIFIED_CAPABILITY.into(),\n", "")')" \
	"a_tainted_run_calling_an_unmapped_tool_is_refused_in_enforce ... FAILED"

run_case "unclassified: an unmapped tool requests nothing again" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::a_tool_neither_map_names_exercises_the_unclassified_capability" \
	"$(py 'edit("crates/core/src/taint.rs", "None if is_unclassified(n, sources) =>", "None if false && is_unclassified(n, sources) =>")')" \
	"a_tool_neither_map_names_exercises_the_unclassified_capability ... FAILED"

run_case "attestation: the LLM path reads the caller's header again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact wardryx::a_client_attestation_header_never_reaches_the_pdp" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "crate::attestation::from_door(chain_proven || caller.proved_possession()).to_string(),", "header_str(&headers, \"x-fuse-attestation-method\").unwrap_or_else(|| crate::attestation::from_door(chain_proven || caller.proved_possession()).to_string()),")')" \
	"a_client_attestation_header_never_reaches_the_pdp ... FAILED"

run_case "attestation: the broker's proof door is not counted" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_call_admitted_by_a_proof_of_possession_is_attested_as_dpop_key" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "from_door(door_proof || chain_proven)", "from_door(door_proof && chain_proven)")')" \
	"a_call_admitted_by_a_proof_of_possession_is_attested_as_dpop_key ... FAILED"

run_case "failmode: an enforcing hook nobody configured fails open again" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact wardryx::tests::enforce_with_no_failmode_fails_closed" \
	"$(py 'edit("crates/gateway/src/defaults.rs", "None if mode == WardryxMode::Enforce => FailMode::Closed,", "None if mode == WardryxMode::Enforce => FailMode::Open,")')" \
	"enforce_with_no_failmode_fails_closed ... FAILED"

run_case "tool-check: the key is not asked for" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact toolcheck::tests::with_client_keys_a_check_without_a_key_is_refused" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "crate::agenttoken::Door::NotPresented => match resolve_client_key(st, headers) {", "crate::agenttoken::Door::NotPresented => match resolve_client_key(st, headers).or(Some(String::new())) {")')" \
	"with_client_keys_a_check_without_a_key_is_refused ... FAILED"

run_case "tool-check: another key's run is described" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact check_tool_call_answers_its_callers_runs::a_check_about_another_keys_run_says_nothing_about_it" \
	"$(py 'edit("crates/gateway/src/toolcheck.rs", "let foreign = !principal.is_empty()", "let foreign = false && !principal.is_empty()")')" \
	"a_check_about_another_keys_run_says_nothing_about_it ... FAILED"

run_case "tool-check: the broker reads a refusal as an answer" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_check_the_gateway_refuses_to_answer_is_not_read_as_permission" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "Ok(r) if r.status().is_success() => {\n            let body", "Ok(r) if true || r.status().is_success() => {\n            let body")')" \
	"a_check_the_gateway_refuses_to_answer_is_not_read_as_permission ... FAILED"

run_case "open-bind: the warning is never printed" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact open_bind_without_client_keys::an_open_bind_with_no_client_keys_is_said_at_startup" \
	"$(py 'edit("crates/gateway/src/main.rs", "open_bind_warning(&addr, client_keys.enabled())", "open_bind_warning(&addr, true)")')" \
	"an_open_bind_with_no_client_keys_is_said_at_startup ... FAILED"

# --- invariant 120: a run belongs to the principal that opened it -----------
#
# The script gate holds the ORDER (the owner settled before the run is touched,
# a declared parent judged before anything is opened); the product mutants are
# the ways the residual comes back silently: another key's run answered, a
# foreign parent adopted, the journal not replayed, the held parent unchecked.
run_case "run-owner-first: the run's tool blocks recorded before the claim" fail \
	"./scripts/run-owner-is-checked-first.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    let principal = caller.principal.clone();\n", "    st.taint.note_blocks(&run_id, &[]);\n    let principal = caller.principal.clone();\n")')" \
	"TOUCHES THE RUN BEFORE ITS OWNER"

run_case "run-owner-first: the metered door never claims" fail \
	"./scripts/run-owner-is-checked-first.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "st.run_owners.claim(&run_id, &principal)", "crate::runowners::Claim::Opened")')" \
	"NEVER CLAIMS"

run_case "run-owner-first: the declared parent judged only after it is opened" fail \
	"./scripts/run-owner-is-checked-first.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "foreign_parent_refusal(\n            &st,\n            &headers,\n            &key_id,\n            &principal,\n            &run_id,\n            p,\n            &delegated_by,\n        )", "None::<Response>")')" \
	"PARENT JUDGED ONLY AFTER IT IS OPENED"

# --- invariant 148: per-key limits on the LLM doors -----------------------------
run_case "key-limits: the door never asks the limiter" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact key_limits::a_key_over_its_rate_is_refused_429_and_another_key_is_not" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    if let Some(limiter) = st.key_limits.as_ref() {", "    if let Some(limiter) = st.key_limits.as_ref().filter(|_| false) {")')" \
	"a_key_over_its_rate_is_refused_429_and_another_key_is_not ... FAILED"

run_case "key-limits: the permit is given back when the headers go out" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact key_limits::a_call_counts_against_concurrency_until_its_body_has_gone_out" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    if let Some(permit) = permit {\n        let (parts, body) = resp.into_parts();", "    if let Some(permit) = permit {\n        drop(permit);\n        let permit = ();\n        let (parts, body) = resp.into_parts();")')" \
	"a_call_counts_against_concurrency_until_its_body_has_gone_out ... FAILED"

# --- invariant 149: a refused provider credential is one incident ----------------
run_case "provider-auth: the gateway never counts a refused credential" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact proxy::tests::a_providers_401_or_403_is_counted_for_the_cloud_by_the_caller" \
	"$(py 'edit("crates/gateway/src/providerreport.rs", "    if !matches!(status, 401 | 403) {", "    if true || !matches!(status, 401 | 403) {")')" \
	"a_providers_401_or_403_is_counted_for_the_cloud_by_the_caller ... FAILED"

run_case "provider-auth: one event per report, not per incident" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::three_refused_credentials_open_one_incident_and_one_event_under_the_agent" \
	"$(py 'edit("crates/cloud/src/store.rs", "        let (inc, new) = opened?;\n        if new {", "        let (inc, _new) = opened?;\n        if true {")')" \
	"three_refused_credentials_open_one_incident_and_one_event_under_the_agent ... FAILED"

# --- tokenfuse#364: an MCP upstream gets the operator's credential ---------------
run_case "upstream-credentials: the broker sends no credential" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::the_broker_sends_each_upstream_its_own_credential_and_never_the_callers" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    if let Some(credential) = st.upstream_credentials.get(&upstream_key(&upstream_url)) {", "    if let Some(credential) = st.upstream_credentials.get(&upstream_key(&upstream_url)).filter(|_| false) {")')" \
	"the_broker_sends_each_upstream_its_own_credential_and_never_the_callers ... FAILED"

# --- invariant 120's delegated arm: a proven chain naming the parent's agent ------
#
# Product mutants, held by cargo test: each lets a call roll up into a parent
# another agent owns without the proof the arm requires.
run_case "delegated-parent: a claimed chain read as proven" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact delegated_parent_by_chain::a_claimed_chain_naming_the_parent_owner_is_refused" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        proven_chain: delegation_proof\n            .is_some()\n            .then_some(on_behalf_of_chain.as_slice()),", "        proven_chain: Some(on_behalf_of_chain.as_slice()),")')" \
	"a_claimed_chain_naming_the_parent_owner_is_refused ... FAILED"

run_case "delegated-parent: the ancestors above the parent are not judged" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact delegated_parent_by_chain::a_grandchild_without_the_delegation_is_refused_under_the_owners_run" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    let (above, cut_off) = st.run_ancestors(parent);", "    let (above, cut_off) = (Vec::<String>::new(), false);")')" \
	"a_grandchild_without_the_delegation_is_refused_under_the_owners_run ... FAILED"

run_case "delegated-parent: any proven chain passes" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact delegated_parent_by_chain::a_proven_chain_that_does_not_name_the_parent_owner_is_refused" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "            && before.iter().any(|entry| entry == owner_agent)", "            && !before.is_empty()")')" \
	"a_proven_chain_that_does_not_name_the_parent_owner_is_refused ... FAILED"

run_case "delegated-parent: a prefix of the owner's agent passes" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact delegated_parent_by_chain::a_near_match_of_the_owners_agent_is_refused" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "            && before.iter().any(|entry| entry == owner_agent)", "            && before.iter().any(|entry| owner_agent.starts_with(entry.as_str()))")')" \
	"a_near_match_of_the_owners_agent_is_refused ... FAILED"

# --- invariant 148: a per-key refusal and a fallback price are on the bus ------
run_case "rate-limited-event: every refusal written" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact limits_and_fallback_on_the_bus::a_caller_over_its_rate_is_one_rate_limited_event_a_minute" \
	"$(py 'edit("crates/gateway/src/state.rs", "                *unreported = unreported.saturating_add(1);\n                None", "                *unreported = unreported.saturating_add(1);\n                Some(0)")')" \
	"a_caller_over_its_rate_is_one_rate_limited_event_a_minute ... FAILED"

run_case "price-fallback-event: written for every call" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact limits_and_fallback_on_the_bus::a_model_with_no_price_row_is_one_price_fallback_per_model" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "crate::state::FallbackEvent::AlreadyWritten => return,", "crate::state::FallbackEvent::AlreadyWritten => {}")')" \
	"a_model_with_no_price_row_is_one_price_fallback_per_model ... FAILED"

# --- invariant 143: the label an enforcement point reports comes from the act ------
#
# The script gate holds the shape: no name can reach the route or the report, the
# classification follows the server, and the report sits before the answer can leave.
# What the label then does is held by tests/it/observed_act.rs.
run_case "act-label: a tool member on the route" fail \
	"./scripts/taint-comes-from-the-act.sh" \
	"$(py 'edit("crates/gateway/src/observedact.rs", "    pub source: String,\n", "    pub source: String,\n    pub tool: String,\n")')" \
	"ObservedAct carries"

run_case "act-label: the route left open to members it does not read" fail \
	"./scripts/taint-comes-from-the-act.sh" \
	"$(py 'edit("crates/gateway/src/observedact.rs", "#[serde(deny_unknown_fields)]\n", "")')" \
	"not closed"

run_case "act-label: the route reads the name map" fail \
	"./scripts/taint-comes-from-the-act.sh" \
	"$(py 'edit("crates/gateway/src/observedact.rs", "    let delta = crate::taintraise::Raiser {", "    let _ = tokenfuse_core::taint::labels_for_tools(&[], &st.firewall.sources);\n    let delta = crate::taintraise::Raiser {")')" \
	"reads a name"

run_case "act-label: a comment naming the name map is not reading it" pass \
	"./scripts/taint-comes-from-the-act.sh" \
	"$(py 'edit("crates/gateway/src/observedact.rs", "    let delta = crate::taintraise::Raiser {", "    // labels_for_tools has no part in this.\n    let delta = crate::taintraise::Raiser {")')"

run_case "act-label: the report takes the tool" fail \
	"./scripts/taint-comes-from-the-act.sh" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    up: &ClassifiedUpstream,\n) -> Result<(), String> {", "    up: &ClassifiedUpstream,\n    tool: &str,\n) -> Result<(), String> {")')" \
	"takes the tool"

run_case "act-label: the classification read by the name a request chose" fail \
	"./scripts/taint-comes-from-the-act.sh" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "st.upstream_labels.get(&upstream_key(upstream_url))", "st.upstream_labels.get(upstream_url)")')" \
	"looked up by the server"

run_case "act-label: nothing reports what the upstream answered" fail \
	"./scripts/taint-comes-from-the-act.sh" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if let Err(msg) = report_observed_act(st, ctx, up).await {", "if let Err(msg) = Ok::<(), String>(()) {")')" \
	"never reports"

run_case "act-label: the report after the checks that can return the answer" fail \
	"./scripts/taint-comes-from-the-act.sh" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    // The act the agent cannot rename", "    if method == \"tools/list\" && st.scan != ScanMode::Off { return out; }\n    // The act the agent cannot rename")')" \
	"belongs between"

run_case "act-label: a call naming no run is no longer refused" fail \
	"./scripts/taint-comes-from-the-act.sh" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if observed.is_some() && record_run_id(ctx).is_none() {", "if false {")')" \
	"NAMES NO RUN"

run_case "act-label: the route gone, so the gate measured nothing" fail \
	"./scripts/taint-comes-from-the-act.sh" \
	"$(py 'import os; os.remove("crates/gateway/src/observedact.rs")')" \
	"measured nothing"

run_case "act-label: the report renamed away, so the gate measured nothing" fail \
	"./scripts/taint-comes-from-the-act.sh" \
	"$(py 'edit_all("crates/gateway/src/mcpbroker.rs", "async fn report_observed_act(", "async fn tell_the_gateway(")')" \
	"measured nothing"

# --- invariant 122: a brokered gateway never forwards the caller's provider key ---
#
# The script gate holds the copy loop in HttpProvider::dispatch (the skip is taken only when the
# gateway holds the key, the header list is exactly the two credentials, the gateway's own key
# is sent). The product mutants are the ways the bypass comes back silently: the caller's key
# refused less often, the stock SDK's key header ignored, the gateway's key never sent.
run_case "upstream-key: the copy loop skips the caller's credential unconditionally" fail \
	"./scripts/upstream-key-is-never-forwarded.sh" \
	"$(py 'edit("crates/gateway/src/provider.rs", "if self.upstream_key.is_some() && PROVIDER_CREDENTIAL_HEADERS.contains(name) {", "if PROVIDER_CREDENTIAL_HEADERS.contains(name) {")')" \
	"no longer skips the caller"

run_case "upstream-key: the copy loop never skips the caller's credential" fail \
	"./scripts/upstream-key-is-never-forwarded.sh" \
	"$(py 'edit("crates/gateway/src/provider.rs", "if self.upstream_key.is_some() && PROVIDER_CREDENTIAL_HEADERS.contains(name) {", "if false && self.upstream_key.is_some() && PROVIDER_CREDENTIAL_HEADERS.contains(name) {")')" \
	"no longer skips the caller"

run_case "upstream-key: the copy loop forwards the caller's credential beside a per-agent signature" fail \
	"./scripts/upstream-key-is-never-forwarded.sh" \
	"$(py 'edit("crates/gateway/src/provider.rs", "if self.role_per_agent.is_some() && PROVIDER_CREDENTIAL_HEADERS.contains(name) {", "if false && PROVIDER_CREDENTIAL_HEADERS.contains(name) {")')" \
	"when the gateway signs per agent"

run_case "upstream-key: the gateway's own key is not sent upstream" fail \
	"./scripts/upstream-key-is-never-forwarded.sh" \
	"$(py 'edit("crates/gateway/src/provider.rs", "let (name, value) = key.header();", "let (name, value) = (\"x-api-key\", String::new());")')" \
	"no longer takes the upstream header"

# --- invariants 132 and 133: credentials are held by digest, and the dashboard's
# key is read from the fragment and stripped from the address bar ---------------

run_case "cloud-credentials: an org-key lookup by the raw bearer" fail \
	"./scripts/cloud-credentials-are-digested.sh" \
	"$(py 'edit("crates/cloud/src/http.rs", "if let Some(p) = self.keys.get(&digest(token)) {", "if let Some(p) = self.keys.get(token) {")')" \
	"looked up or stored by something other than a digest"

run_case "cloud-credentials: a device stored under the raw token" fail \
	"./scripts/cloud-credentials-are-digested.sh" \
	"$(py 'edit("crates/cloud/src/store.rs", "inner.devices.insert(digest(&token), device.clone());", "inner.devices.insert(token.clone(), device.clone());")')" \
	"looked up or stored by something other than a digest"

run_case "cloud-credentials: parse_keys keys the map by the raw secret" fail \
	"./scripts/cloud-credentials-are-digested.sh" \
	"$(py 'edit("crates/cloud/src/keys.rs", "            digest(parts[0].trim()),", "            parts[0].trim().to_string(),")')" \
	"parse_keys keys the map by something other than a digest"

run_case "cloud-credentials: the digest function is gone, so it measured nothing" fail \
	"./scripts/cloud-credentials-are-digested.sh" \
	"$(py 'edit("crates/cloud/src/keys.rs", "pub fn digest(", "pub fn digest_removed(")')" \
	"defines no digest function"

run_case "cloud-credentials: a comment naming the old raw lookup is not a fault" pass \
	"./scripts/cloud-credentials-are-digested.sh" \
	"$(py 'edit("crates/cloud/src/http.rs", "fn principal_for(", "// was: self.keys.get(token)\n    fn principal_for(")')"

run_case "dashboard-key: the query is read before the fragment" fail \
	"./scripts/dashboard-key-stays-out-of-the-query.sh" \
	"$(py 'edit("cloud/dashboard/app/page.tsx", "    const fragment = new URLSearchParams(window.location.hash.replace(/^#/, \"\"));\n    const q = new URLSearchParams(window.location.search);", "    const q = new URLSearchParams(window.location.search);\n    const fragment = new URLSearchParams(window.location.hash.replace(/^#/, \"\"));")')" \
	"before the fragment"

run_case "dashboard-key: the key is pushed into the history instead of stripped" fail \
	"./scripts/dashboard-key-stays-out-of-the-query.sh" \
	"$(py 'edit("cloud/dashboard/app/page.tsx", "window.history.replaceState(null", "window.history.pushState(null")')" \
	"never strips the key from the address bar"

run_case "dashboard-key: the query is no longer read, so old links break" fail \
	"./scripts/dashboard-key-stays-out-of-the-query.sh" \
	"$(py 'edit("cloud/dashboard/app/page.tsx", "const q = new URLSearchParams(window.location.search);", "const q = new URLSearchParams(window.location.href);")')" \
	"no longer reads location.search"

run_case "dashboard-key: the page is gone, so it measured nothing" fail \
	"./scripts/dashboard-key-stays-out-of-the-query.sh" \
	"import os; os.remove('cloud/dashboard/app/page.tsx')" \
	"measured nothing"

run_case "dashboard-key: a comment naming location.hash above the code is not a fault" pass \
	"./scripts/dashboard-key-stays-out-of-the-query.sh" \
	"$(py 'edit("cloud/dashboard/app/page.tsx", "export default function Page() {", "// location.hash is read first; this comment is not a fault\nexport default function Page() {")')"

run_case "upstream-key: the credential list drops x-api-key" fail \
	"./scripts/upstream-key-is-never-forwarded.sh" \
	"$(py 'edit("crates/gateway/src/provider.rs", "const PROVIDER_CREDENTIAL_HEADERS: &[&str] = &[\"authorization\", \"x-api-key\"];", "const PROVIDER_CREDENTIAL_HEADERS: &[&str] = &[\"authorization\"];")')" \
	"no longer declares PROVIDER_CREDENTIAL_HEADERS"

run_case "upstream-key: a comment naming the list passes" pass \
	"./scripts/upstream-key-is-never-forwarded.sh" \
	"$(py 'edit("crates/gateway/src/provider.rs", "const PROVIDER_CREDENTIAL_HEADERS: &[&str] = &[\"authorization\", \"x-api-key\"];", "// Read by scripts/upstream-key-is-never-forwarded.sh.\nconst PROVIDER_CREDENTIAL_HEADERS: &[&str] = &[\"authorization\", \"x-api-key\"];")')"

run_case "upstream-key: provider.rs gone, so the gate measured nothing" fail \
	"./scripts/upstream-key-is-never-forwarded.sh" \
	"$(py 'import os; os.rename("crates/gateway/src/provider.rs", "crates/gateway/src/provider.rs.moved")')" \
	"measured nothing"

run_case "upstream-key: the caller's provider credential is not refused" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_gateway_holds_the_provider_key::a_caller_supplied_x_api_key_is_refused_when_brokered" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        st.provider.brokers_key(),\n        &st.client_keys,", "        false,\n        &st.client_keys,")')" \
	"a_caller_supplied_x_api_key_is_refused_when_brokered ... FAILED"

run_case "upstream-key: a stock SDK's key header is no longer read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_gateway_holds_the_provider_key::a_stock_sdk_key_is_the_gateway_key_on_the_anthropic_door" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "if presented.trim().is_empty() && st.provider.brokers_key() {", "if false && st.provider.brokers_key() {")')" \
	"a_stock_sdk_key_is_the_gateway_key_on_the_anthropic_door ... FAILED"

run_case "run-owner-first: the check reads the taint before the owner" fail \
	"./scripts/run-owner-is-checked-first.sh" \
	"$(py 'edit("crates/gateway/src/toolcheck.rs", "    let principal = caller.principal.as_str();\n", "    let _ = st.inherited_taint(&req.run_id);\n    let principal = caller.principal.as_str();\n")')" \
	"TOUCHES THE RUN BEFORE ITS OWNER"

run_case "run-owner-first: a comment naming open_run above the claim passes" pass \
	"./scripts/run-owner-is-checked-first.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    let principal = caller.principal.clone();\n", "    // st.ledger.open_run(..) and st.taint.note_blocks(..) come after the claim\n    let principal = caller.principal.clone();\n")')"

run_case "run-owner-first: handle_call renamed, so it measured nothing" fail \
	"./scripts/run-owner-is-checked-first.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "async fn handle_call(", "async fn handle_one_call(")')" \
	"measured nothing"

run_case "run-ownership: another principal's run is answered" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact run_belongs_to_its_principal::another_keys_run_is_refused_and_says_nothing_about_it" \
	"$(py 'edit("crates/gateway/src/runowners.rs", "Some(o) => return Claim::Elsewhere(o.clone()),", "Some(_) => return Claim::Own,")')" \
	"another_keys_run_is_refused_and_says_nothing_about_it ... FAILED"

run_case "run-ownership: a foreign parent is adopted" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact run_belongs_to_its_principal::a_child_naming_another_keys_run_as_parent_is_refused_and_inherits_nothing" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    if owner == principal || delegated {", "    if true || owner == principal || delegated {")')" \
	"a_child_naming_another_keys_run_as_parent_is_refused_and_inherits_nothing ... FAILED"

run_case "run-ownership: the journal is not replayed" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact runowners::tests::a_claim_is_journaled_and_replayed_first_owner_wins" \
	"$(py 'edit("crates/gateway/src/runowners.rs", "    let loaded = owners.load(&kept);", "    let loaded = owners.load(&[]);")')" \
	"a_claim_is_journaled_and_replayed_first_owner_wins ... FAILED"

run_case "run-ownership: the parent the ledger holds is not checked" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact run_belongs_to_its_principal::a_parent_held_by_the_ledger_is_checked_when_the_header_is_omitted" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    if parent.is_none() && !parent_run_id.is_empty() {", "    if false && parent.is_none() && !parent_run_id.is_empty() {")')" \
	"a_parent_held_by_the_ledger_is_checked_when_the_header_is_omitted ... FAILED"

# --- invariants 123 and 124: an agent's own token at every door ------------
#
# Product mutants, held by cargo test: each is a way the agent-token door
# admits a token it should refuse, or lets a header or a static key back in.
# The first is the both-processes gate's case for the new switch.
run_case "agent-tokens: the door read in one process only" fail \
	"./scripts/both-processes-configure-the-same-doors.sh" \
	"$(py 'edit("crates/gateway/src/main.rs", "    let agent_tokens = tokenfuse_gateway::agenttoken::from_env(\n        &chain_proof,\n        tokenfuse_gateway::agenttoken::STATIC_KEYS_VAR,\n        \"TOKENFUSE_CLIENT_KEYS\",\n        &configured,\n    );\n", "    let agent_tokens: tokenfuse_gateway::agenttoken::Tokens = None;\n")')" \
	"agenttoken"

run_case "agent-tokens: typ unchecked, a delegation token read as an agent token" fail \
	"cargo test -p tokenfuse-delegation --lib -- --exact tests::a_delegation_token_is_never_an_agent_token_and_the_reverse" \
	"$(py 'edit("crates/delegation/src/lib.rs", "    if typ.as_deref() != Some(AGENT_TOKEN_TYP) {", "    if false && typ.as_deref() != Some(AGENT_TOKEN_TYP) {")')" \
	"a_delegation_token_is_never_an_agent_token_and_the_reverse ... FAILED"

run_case "agent-tokens: the proof's ath skipped" fail \
	"cargo test -p tokenfuse-delegation --lib -- --exact tests::a_proof_that_does_not_name_this_token_is_refused" \
	"$(py 'edit("crates/delegation/src/lib.rs", "    if presented.ath.as_deref() != Some(", "    if false && presented.ath.as_deref() != Some(")')" \
	"a_proof_that_does_not_name_this_token_is_refused ... FAILED"

run_case "agent-tokens: the replay cache bypassed at the LLM door" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact agent_token_is_the_door_credential::a_replayed_agent_token_proof_is_refused_the_second_time" \
	"$(py 'edit("crates/gateway/src/agenttoken.rs", "    if !agent.proof_jti.is_empty() && !tokens.first_use(", "    if false && !agent.proof_jti.is_empty() && !tokens.first_use(")')" \
	"a_replayed_agent_token_proof_is_refused_the_second_time ... FAILED"

run_case "agent-tokens: the revocation hook not passed" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact agent_token_is_the_door_credential::a_revoked_agent_is_refused_at_the_door" \
	"$(py 'edit("crates/gateway/src/agenttoken.rs", "        crate::revocations::hook(feed, now),", "        crate::revocations::hook(&feed.clone().filter(|_| false), now),")')" \
	"a_revoked_agent_is_refused_at_the_door ... FAILED"

run_case "agent-tokens: the header's agent not compared with the token's" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact agent_token_is_the_door_credential::a_header_naming_another_agent_beside_its_token_is_refused_whatever_the_strict_mode" \
	"$(py 'edit("crates/gateway/src/agenttoken.rs", "    if !header_agent.is_empty() && header_agent != agent.subject {", "    if false && !header_agent.is_empty() && header_agent != agent.subject {")')" \
	"a_header_naming_another_agent_beside_its_token_is_refused_whatever_the_strict_mode ... FAILED"

run_case "agent-tokens: require lets a static key in" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact agent_token_is_the_door_credential::require_refuses_a_static_key_and_admits_an_agent_token" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "Door::NotPresented if crate::agenttoken::required(&st.agent_tokens) => {", "Door::NotPresented if false && crate::agenttoken::required(&st.agent_tokens) => {")')" \
	"require_refuses_a_static_key_and_admits_an_agent_token ... FAILED"

run_case "agent-tokens: an empty audience accepted at startup" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact agenttoken::tests::agent_tokens_on_need_the_door_a_named_audience_and_a_list_that_fails_closed" \
	"$(py 'edit("crates/gateway/src/agenttoken.rs", "    if proving.cfg.audience.trim().is_empty() {", "    if false && proving.cfg.audience.trim().is_empty() {")')" \
	"agent_tokens_on_need_the_door_a_named_audience_and_a_list_that_fails_closed ... FAILED"

run_case "identity-source: a token's call told client-key" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact agent_token_is_the_door_credential::the_policy_plane_is_told_how_the_door_knew_the_agent" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "crate::agenttoken::identity_source(self.agent.is_some(),", "crate::agenttoken::identity_source(false && self.agent.is_some(),")')" \
	"the_policy_plane_is_told_how_the_door_knew_the_agent ... FAILED"

run_case "checkpoints: prefix over the wrong bytes, the LF left out" fail \
	"cargo test -p tokenfuse-core --lib -- --exact checkpoint::tests::every_64_lines_writes_one_record" \
	"$(py 'edit("crates/core/src/checkpoint.rs", "self.sum.update(written);", "self.sum.update(&written[..written.len() - 1]);")')" \
	"every_64_lines_writes_one_record ... FAILED"

run_case "checkpoints: prev not chained to the record before" fail \
	"cargo test -p tokenfuse-core --lib -- --exact checkpoint::tests::prev_chains_from_genesis_through_every_record_and_across_a_reopen" \
	"$(py 'edit("crates/core/src/checkpoint.rs", "self.prev = sha256_hex(record);", "")')" \
	"prev_chains_from_genesis_through_every_record_and_across_a_reopen ... FAILED"

run_case "checkpoints: an unsigned record counted as signed" fail \
	"cargo test -p tokenfuse-core --lib -- --exact checkpoint::tests::an_unsigned_record_is_written_when_no_key_is_valid_and_counted_as_unsigned" \
	"$(py 'edit("crates/core/src/checkpoint.rs", "self.stats.unsigned += 1;", "self.stats.signed += 1;")')" \
	"an_unsigned_record_is_written_when_no_key_is_valid_and_counted_as_unsigned ... FAILED"

run_case "checkpoints: the signature over non-canonical bytes" fail \
	"cargo test -p tokenfuse-core --lib -- --exact checkpoint::tests::the_signature_covers_the_canonical_signing_input" \
	"$(py 'edit("crates/core/src/checkpoint.rs", "let sig = key.sign(&signing_input)?;", "let sig = key.sign(&serde_json::to_vec_pretty(&Value::Object(m.clone())).unwrap())?;")')" \
	"the_signature_covers_the_canonical_signing_input ... FAILED"

run_case "checkpoints: a key used after its statement expired" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact checkpoints::tests::a_key_past_its_statement_is_never_used_and_the_record_is_unsigned" \
	"$(py 'edit("crates/gateway/src/checkpoints.rs", ".filter(|k| k.not_before <= at && at < k.not_after)", ".filter(|k| k.not_before <= at)")')" \
	"a_key_past_its_statement_is_never_used_and_the_record_is_unsigned ... FAILED"

# --- invariant 129: the broker's own key for the taint check --------------
#
# Product mutants, held by cargo test: the refusal removed from the broker's
# main.rs (what main did before), and the decision that never refuses.
run_case "broker-key: the refusal removed, the broker listens without its own key" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact broker_needs_its_own_key::agent_tokens_and_a_taint_gateway_without_the_brokers_key_stop_the_broker" \
	"$(py 'edit("crates/gateway/src/main.rs", "    if let Some(refusal) = relay_refusal {", "    if let Some(refusal) = relay_refusal.filter(|_| false) {")')" \
	"agent_tokens_and_a_taint_gateway_without_the_brokers_key_stop_the_broker ... FAILED"

run_case "broker-key: the decision never refuses" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact mcpbroker::tests::agent_tokens_and_a_taint_gateway_need_the_brokers_own_key" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    if taint_gateway.is_none_or(|g| g.trim().is_empty()) || relay_key.is_some() {", "    if true || taint_gateway.is_none_or(|g| g.trim().is_empty()) || relay_key.is_some() {")')" \
	"agent_tokens_and_a_taint_gateway_need_the_brokers_own_key ... FAILED"

# --- invariant 130: the audit manifest signed by keyryx custody -------------
#
# Product mutants, held by cargo test: an unusable signer left running, keyryx's
# answer served unverified, an unreachable keyryx replaced by the key in the
# environment, and a kid served that does not name the key that signed.
run_case "audit-keyryx: an unusable signer configuration left running" fail \
	"cargo test -p tokenfuse-cloud --test it -- --exact audit_manifest_keyryx::the_keyryx_signer_with_nothing_else_refuses_to_start" \
	"$(py 'edit("crates/cloud/src/main.rs", "            Err(refusal) => {\n                tracing::error!(\"{refusal}\");\n                std::process::exit(2);\n            }", "            Err(_refusal) => (None, None),")')" \
	"the_keyryx_signer_with_nothing_else_refuses_to_start ... FAILED"

run_case "audit-keyryx: keyryx's signature served unverified" fail \
	"cargo test -p tokenfuse-cloud --test it -- --exact audit_manifest_keyryx::an_answer_that_does_not_verify_or_is_not_es256_is_never_served" \
	"$(py 'edit("crates/cloud/src/audit_keyryx.rs", "    public.verify(bytes, &sig).map_err(|_| {", "    public.verify(bytes, &sig).or(Ok::<(), p256::ecdsa::Error>(())).map_err(|_| {")')" \
	"an_answer_that_does_not_verify_or_is_not_es256_is_never_served ... FAILED"

run_case "audit-keyryx: an unreachable keyryx replaced by the key in the environment" fail \
	"cargo test -p tokenfuse-cloud --test it -- --exact audit_manifest_keyryx::an_unreachable_keyryx_fails_closed_and_no_other_key_signs_instead" \
	"$(py 'edit("crates/cloud/src/http.rs", "    if let Some(signer) = st.audit_keyryx.as_ref() {", "    if let Some(signer) = st.audit_keyryx.as_ref().filter(|_| st.audit_signing_key.is_none()) {")')" \
	"an_unreachable_keyryx_fails_closed_and_no_other_key_signs_instead ... FAILED"

run_case "audit-keyryx: a kid that is not the signing key's thumbprint served" fail \
	"cargo test -p tokenfuse-cloud --test it -- --exact audit_manifest_keyryx::a_kid_that_names_another_key_is_never_served" \
	"$(py 'edit("crates/cloud/src/audit_keyryx.rs", "    if kid != thumbprint {", "    if kid != thumbprint && false {")')" \
	"a_kid_that_names_another_key_is_never_served ... FAILED"

# --- invariant 134: client keys are looked up by digest (F-023) ----------------

run_case "client-keys: the map keyed by a raw secret again" fail \
	"./scripts/client-keys-are-digested.sh" \
	"$(py 'edit("crates/gateway/src/clientkeys.rs", "by_digest: HashMap<[u8; 32], String>,", "by_digest: HashMap<[u8; 32], String>,\n    by_secret: HashMap<String, String>,")')" \
	"keyed by text"

run_case "client-keys: the lookup key no longer SHA-256 of the secret" fail \
	"./scripts/client-keys-are-digested.sh" \
	"$(py 'edit("crates/gateway/src/clientkeys.rs", "Sha256::digest(secret.as_bytes()).into()", "secret.as_bytes().try_into().unwrap_or([0u8; 32])")')" \
	"does not compute the lookup key"

run_case "client-keys: the declassify key compared with == again" fail \
	"./scripts/client-keys-are-digested.sh" \
	"$(py 'edit("crates/gateway/src/declassify.rs", "(Some(want), Some(got)) if crate::clientkeys::secret_eq(want, got) => true,", "(Some(want), Some(got)) if want == got => true,")')" \
	"compares the declassify key with =="

run_case "client-keys: a comment naming the old map passes" pass \
	"./scripts/client-keys-are-digested.sh" \
	"$(py 'edit("crates/gateway/src/clientkeys.rs", "pub struct ClientKeys {", "// The old shape was HashMap<String, String>, keyed by the raw secret.\npub struct ClientKeys {")')"

run_case "client-keys: clientkeys.rs gone, so the gate measured nothing" fail \
	"./scripts/client-keys-are-digested.sh" \
	"$(py 'import os; os.rename("crates/gateway/src/clientkeys.rs", "crates/gateway/src/clientkeys.rs.moved")')" \
	"measured nothing"

# --- invariant 135: a run's budget is fixed once open (F-025) -----------------
#
# These run the rule's own tests against a mutated product file. Each mutant is a
# silent fault: the request still succeeds, so only an assertion on the budget
# (or the refused raise) can see it.

run_case "run-budget: the proxy hands a caller's budget the operator's basis" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact proxy::tests::a_raise_on_an_open_run_is_refused_and_the_run_keeps_its_budget" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        tokenfuse_core::BudgetBasis::Caller\n    };", "        tokenfuse_core::BudgetBasis::Operator\n    };")')" \
	"a_raise_on_an_open_run_is_refused_and_the_run_keeps_its_budget ... FAILED"

run_case "run-budget: the in-process ledger applies a caller's raise" fail \
	"cargo test -p tokenfuse-core --lib -- --exact ledger::budget_basis_tests::a_caller_may_not_raise_an_open_budget" \
	"$(py 'edit("crates/core/src/ledger.rs", "BudgetBasis::Caller => (s.budget, Some(budget)),", "BudgetBasis::Caller => (budget, None),")')" \
	"a_caller_may_not_raise_an_open_budget ... FAILED"

run_case "run-budget: an operator's raise capped at the held budget" fail \
	"cargo test -p tokenfuse-core --lib -- --exact ledger::budget_basis_tests::an_operator_budget_moves_an_open_run_either_way" \
	"$(py 'edit("crates/core/src/ledger.rs", "BudgetBasis::Operator => (budget, None),", "BudgetBasis::Operator if budget > s.budget => (s.budget, None),\n                    BudgetBasis::Operator => (budget, None),")')" \
	"an_operator_budget_moves_an_open_run_either_way ... FAILED"

run_case "run-budget: the answer names the declared budget instead of the kept one" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refused_raise_on_the_wire::anthropic_buffered_answer_names_the_refused_raise_and_the_kept_budget" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "*raise_kept = Some(budget);", "*raise_kept = Some(refused);")')" \
	"anthropic_buffered_answer_names_the_refused_raise_and_the_kept_budget ... FAILED"

# Invariant 145. Under pipefail a pipe into grep -q fails when the writer is still writing, so a healthy tree
# goes red at random on a loaded machine. The first cases plant the construct; the middle ones are what
# must not be flagged; the last ones break the gate itself, because a reader that has stopped matching
# reports what a clean tree reports.

run_case "no-reader-leaves-a-pipe-early: a gate pipes its text into grep -q again" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/taint-comes-from-the-act.sh", "if ! grep -qF \"deny_unknown_fields\" <<<\"$(production \"$act\")\"; then", "if ! production \"$act\" | grep -qF \"deny_unknown_fields\"; then")')" \
	'scripts/taint-comes-from-the-act.sh:'

run_case "no-reader-leaves-a-pipe-early: the pipe is carried over a line" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/taint-comes-from-the-act.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nprintf \x27%s\\n\x27 \"$x\" \\\n  | grep -q y\n")')" \
	'scripts/taint-comes-from-the-act.sh:'

run_case "no-reader-leaves-a-pipe-early: a workflow step reads through the pipe" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit(".github/workflows/ci.yml", "run: ./scripts/taint-comes-from-the-act.sh", "run: printf x | grep -q x")')" \
	'.github/workflows/ci.yml:'

run_case "no-reader-leaves-a-pipe-early: the words are only in a comment" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/taint-comes-from-the-act.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\n# printf x | grep -q x\n")')"

run_case "no-reader-leaves-a-pipe-early: the words are a command handed to another shell" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/taint-comes-from-the-act.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nsh -c \"printf x | grep -q x\"\n")')"

run_case "no-reader-leaves-a-pipe-early: the words are in a here-document" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/taint-comes-from-the-act.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\ncat <<\x27EOF\x27\nprintf x | grep -q x\nEOF\n")')"

run_case "no-reader-leaves-a-pipe-early: grep -c reads to the end of a pipe" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/taint-comes-from-the-act.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nprintf x | grep -c x >/dev/null\n")')"

run_case "no-reader-leaves-a-pipe-early: a here-string has no pipe to leave" pass \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/taint-comes-from-the-act.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\ngrep -q x <<<x\n")')"

run_case "no-reader-leaves-a-pipe-early: a substitution in quotes reads through the pipe" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/taint-comes-from-the-act.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nx=\"$(printf y | grep -m1 y)\"\n")')" \
	'scripts/taint-comes-from-the-act.sh:2 pipes into `grep -m1`'

run_case "no-reader-leaves-a-pipe-early: a long option leaves as early as a short one" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/taint-comes-from-the-act.sh", "#!/usr/bin/env bash\n", "#!/usr/bin/env bash\nprintf y | grep --quiet y\n")')" \
	'scripts/taint-comes-from-the-act.sh:2 pipes into `grep --quiet`'

run_case "no-reader-leaves-a-pipe-early: a quote left open loses the reader its place" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 's = open("scripts/taint-comes-from-the-act.sh").read()
open("scripts/taint-comes-from-the-act.sh", "w").write(s + "echo \"open\n")')" \
	'lost its place'

run_case "no-reader-leaves-a-pipe-early: the reader stops knowing -q" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "if ch in \"qmlL\":", "if ch in \"mlL\":")')" \
	'the reader missed'

run_case "no-reader-leaves-a-pipe-early: the reader stops reporting what it finds" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "found.append((m.start(), flag))", "pass")')" \
	'the reader missed'

run_case "no-reader-leaves-a-pipe-early: the reader starts reading quoted text" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "blank(i, end + 1)", "pass")')" \
	'the reader flagged'

run_case "no-reader-leaves-a-pipe-early: the control writes less than a pipe holds" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "WRITER = \"seq 1 400000\"", "WRITER = \"seq 1 3\"")')" \
	'it must fail every time'

run_case "no-reader-leaves-a-pipe-early: no pipe is read" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "pipes += len(PIPE.findall(masked))", "pipes += 0")')" \
	'measured NOTHING'

run_case "no-reader-leaves-a-pipe-early: no shell file is read" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "if path.endswith(\".sh\") or path.startswith(\".githooks/\") or (first.startswith(\"#!\") and \"bash\" in first):", "if False:")')" \
	'measured NOTHING'

run_case "no-reader-leaves-a-pipe-early: no workflow step is read" fail \
	'./scripts/no-reader-leaves-a-pipe-early.sh' \
	"$(py 'edit("scripts/no-reader-leaves-a-pipe-early.sh", "elif path.startswith(\".github/workflows/\") and", "elif path.startswith(\".github/flows/\") and")')" \
	'measured NOTHING'

# --- invariant 147: a person's delegation beside the agent token -----------
#
# Product mutants, held by cargo test: each is a way the chain door would take
# a delegation the agent token cannot vouch for, or drop the one it can. Every
# planted text still uses what it disables, so it compiles under CI's
# `RUSTFLAGS=-D warnings`.
run_case "delegation-beside: the key check removed" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact chainproof::beside_agent_tests::a_delegation_bound_to_another_key_than_the_agent_token_is_refused" \
	"$(py 'edit("crates/gateway/src/chainproof.rs", "    if verified.jkt != agent.jkt {", "    if false && verified.jkt != agent.jkt {")')" \
	"a_delegation_bound_to_another_key_than_the_agent_token_is_refused ... FAILED"

run_case "delegation-beside: the actor check removed" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact chainproof::beside_agent_tests::a_delegation_whose_last_actor_is_not_the_agent_is_refused" \
	"$(py 'edit("crates/gateway/src/chainproof.rs", "    if verified.chain.last() != Some(&agent.subject) {", "    if false && verified.chain.last() != Some(&agent.subject) {")')" \
	"a_delegation_whose_last_actor_is_not_the_agent_is_refused ... FAILED"

run_case "delegation-beside: the proof's ath not required" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact chainproof::beside_agent_tests::a_delegation_proof_must_name_the_delegation" \
	"$(py 'edit("crates/gateway/src/chainproof.rs", "    if verified.proof_ath.as_deref() != Some(ath.as_str()) {", "    if false && verified.proof_ath.as_deref() != Some(ath.as_str()) {")')" \
	"a_delegation_proof_must_name_the_delegation ... FAILED"

run_case "delegation-beside: the replay check removed" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact chainproof::beside_agent_tests::a_delegation_proof_is_single_use_beside_an_agent_token" \
	"$(py 'edit("crates/gateway/src/chainproof.rs", "ChainRefusal::NotTheAgentsChain);\n    }\n    if !tokens.first_use(", "ChainRefusal::NotTheAgentsChain);\n    }\n    if false && !tokens.first_use(")')" \
	"a_delegation_proof_is_single_use_beside_an_agent_token ... FAILED"

run_case "delegation-beside: the revocation hook not passed at the LLM door" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact delegation_beside_agent_token::a_revoked_person_stops_the_agent_acting_for_them" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        crate::revocations::hook(&st.revocations, chain_now),", "        crate::revocations::hook(&st.revocations.clone().filter(|_| false), chain_now),")')" \
	"a_revoked_person_stops_the_agent_acting_for_them ... FAILED"

run_case "delegation-beside: the header with no agent token read as a claim" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact chainproof::beside_agent_tests::a_delegation_header_with_no_agent_token_is_refused" \
	"$(py 'edit("crates/gateway/src/chainproof.rs", "        (None, Some(_)) => Chain::Refused(ChainRefusal::Unanchored),", "        (None, Some(_)) => Chain::Claimed(declared.to_vec()),")')" \
	"a_delegation_header_with_no_agent_token_is_refused ... FAILED"

run_case "delegation-beside: the broker tells the policy plane nothing was proven" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_agent_token::the_broker_tells_the_pdp_a_persons_delegation_beside_the_agent_token_is_proven" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "                on_behalf_of,\n                chain_proven,\n", "                on_behalf_of,\n                chain_proven: false && chain_proven,\n")')" \
	"the_broker_tells_the_pdp_a_persons_delegation_beside_the_agent_token_is_proven ... FAILED"

# The coverage-floor cases are not run_case mutations: they take about a
# second and run once per teeth run (unsharded, or shard 1), never in a list
# run or the baseline pass, so the shard map and the case list are untouched.
if [ -z "${TEETH_LIST:-}" ] && [ -z "$phase" ] && { [ -z "${TEETH_SHARD:-}" ] || [ "$shard_i" = 1 ]; }; then
# --- ./scripts/coverage-floor.sh -------------------------------------------
# The coverage floor reads a report the toolchain wrote, so its cases plant
# reports in a scratch directory instead of mutating a tracked file: one per
# format the gate reads (go, rust, python, js), each below the floor (must
# fail), above it (must pass), and with nothing in it (must say MEASURED
# NOTHING). Then the ratchet: a floor that went down must fail, one that rose
# must pass, and no floor file at all is MEASURED NOTHING.
cov_dir="$(mktemp -d)"
cov_failures=0
cov_case() { # name, expect (fail|pass|nothing), command...
	local name="$1" expect="$2" out rc ok=0 said=0
	shift 2
	cases=$((cases + 1))
	if out="$("$@" 2>&1)"; then rc=0; else rc=$?; fi
	if grep -q 'MEASURED NOTHING' <<<"$out"; then said=1; fi
	case "$expect" in
	fail) if [ "$rc" -ne 0 ] && [ "$said" -eq 0 ]; then ok=1; fi ;;
	pass) if [ "$rc" -eq 0 ]; then ok=1; fi ;;
	nothing) if [ "$rc" -ne 0 ] && [ "$said" -eq 1 ]; then ok=1; fi ;;
	esac
	if [ "$ok" -eq 1 ]; then
		printf 'ok    coverage-floor: %s\n' "$name"
	else
		printf 'FAIL  coverage-floor: %s (expected %s, exit %s)\n' "$name" "$expect" "$rc"
		printf '%s\n' "$out" | sed 's/^/      /'
		cov_failures=$((cov_failures + 1))
	fi
}
printf '50\n' >"$cov_dir/floor"
printf 'a.go:1:\tF\t40.0%%\ntotal:\t(statements)\t40.0%%\n' >"$cov_dir/go-low"
printf 'a.go:1:\tF\t60.0%%\ntotal:\t(statements)\t60.0%%\n' >"$cov_dir/go-high"
printf 'total:\t(statements)\t0.0%%\n' >"$cov_dir/go-empty"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":4,"percent":40.0}}}]}' >"$cov_dir/rust-low"
printf '{"data":[{"totals":{"lines":{"count":10,"covered":6,"percent":60.0}}}]}' >"$cov_dir/rust-high"
printf '{"data":[{"totals":{"lines":{"count":0,"covered":0,"percent":0}}}]}' >"$cov_dir/rust-empty"
printf '{"totals":{"num_statements":10,"percent_covered":40.0}}' >"$cov_dir/py-low"
printf '{"totals":{"num_statements":10,"percent_covered":60.0}}' >"$cov_dir/py-high"
printf '{"totals":{"num_statements":0,"percent_covered":100.0}}' >"$cov_dir/py-empty"
printf '{"total":{"lines":{"total":10,"covered":4,"pct":40}}}' >"$cov_dir/js-low"
printf '{"total":{"lines":{"total":10,"covered":6,"pct":60}}}' >"$cov_dir/js-high"
printf '{"total":{"lines":{"total":0,"covered":0,"pct":100}}}' >"$cov_dir/js-empty"
for f in go rust py js; do
	cov_case "$f below the floor" fail ./scripts/coverage-floor.sh check "$cov_dir/$f-low" "$cov_dir/floor"
	cov_case "$f above the floor" pass ./scripts/coverage-floor.sh check "$cov_dir/$f-high" "$cov_dir/floor"
	cov_case "$f counting nothing" nothing ./scripts/coverage-floor.sh check "$cov_dir/$f-empty" "$cov_dir/floor"
done
cov_case "no report at all" nothing ./scripts/coverage-floor.sh check "$cov_dir/absent" "$cov_dir/floor"
printf 'not a report\n' >"$cov_dir/garbage"
cov_case "a file that is not a report" nothing ./scripts/coverage-floor.sh check "$cov_dir/garbage" "$cov_dir/floor"
cov_case "no floor recorded" nothing ./scripts/coverage-floor.sh check "$cov_dir/go-high" "$cov_dir/absent"
printf '49.5\n' >"$cov_dir/lower"
printf '# comment\n51\n' >"$cov_dir/higher"
cov_case "ratchet: floor went down" fail ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/lower"
cov_case "ratchet: floor rose" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/higher"
cov_case "ratchet: no floor file" nothing ./scripts/coverage-floor.sh ratchet "$cov_dir/floor" "$cov_dir/absent"
# The floor this repository actually records must be one the gate can read.
cov_case "the recorded floor parses" pass ./scripts/coverage-floor.sh ratchet "$cov_dir/absent" "${COVERAGE_FLOOR_FILE:-.coverage-floor}"
rm -rf "$cov_dir"
if [ "$cov_failures" -gt 0 ]; then
	if [ -n "${failures+x}" ]; then
		failures=$((failures + cov_failures))
	else
		echo "TOOTHLESS: coverage-floor, $cov_failures case(s) above" >&2
		exit 1
	fi
fi
# ---------------------------------------------------------------------------
fi

# --- invariant 168: the ledger agrees with its model ------------------------
#
# Product mutants, held by cargo test: each is a way the ledger answers a money
# question wrongly without an error. The Kani proofs have their own four in the
# `ledger` job of ci.yml, which is the only job that installs Kani.
run_case "ledger: a record numbered at the end of a counter is taken back" fail \
	"cargo test -p tokenfuse-core --lib -- --exact ledger::tests::a_record_numbered_at_the_end_of_a_counter_is_refused" \
	"$(py 'edit("crates/core/src/ledger.rs", "const MAX_RESTORED_NUMBER: u64 = u64::MAX / 2;", "const MAX_RESTORED_NUMBER: u64 = u64::MAX - 1;")')" \
	"a_record_numbered_at_the_end_of_a_counter_is_refused ... FAILED"

run_case "ledger: a step count at its ceiling wraps" fail \
	"cargo test -p tokenfuse-core --lib -- --exact ledger::tests::a_step_count_at_its_ceiling_stays_there" \
	"$(py 'edit_all("crates/core/src/ledger.rs", "leaf.steps.saturating_add(1)", "leaf.steps.wrapping_add(1)")')" \
	"a_step_count_at_its_ceiling_stays_there ... FAILED"

run_case "ledger: the leaf's ancestors are not asked" fail \
	"cargo test -p tokenfuse-core --test it -- --exact ledger_model::the_ledger_agrees_with_its_model_on_every_sequence" \
	"$(py 'edit("crates/core/src/ledger.rs", "        // Check every level first (all-or-nothing).\n        for link in &links {", "        for link in links.iter().take(1) {")')" \
	"the_ledger_agrees_with_its_model_on_every_sequence ... FAILED"

run_case "ledger: a call that uses the budget up exactly is refused" fail \
	"cargo test -p tokenfuse-core --test it -- --exact ledger_model::the_ledger_agrees_with_its_model_on_every_sequence" \
	"$(py 'edit("crates/core/src/ledger.rs", "Some(would) if would <= s.budget => None,", "Some(would) if would < s.budget => None,")')" \
	"the_ledger_agrees_with_its_model_on_every_sequence ... FAILED"

run_case "ledger: a settlement charges a run reopened since" fail \
	"cargo test -p tokenfuse-core --test it -- --exact ledger_model::the_ledger_agrees_with_its_model_on_every_sequence" \
	"$(py 'edit("crates/core/src/ledger.rs", "Some(s) if s.generation == link.generation => {\n                    release(", "Some(s) => {\n                    release(")')" \
	"the_ledger_agrees_with_its_model_on_every_sequence ... FAILED"

run_case "ledger: a reservation can be settled twice" fail \
	"cargo test -p tokenfuse-core --test it -- --exact ledger_model::the_ledger_agrees_with_its_model_on_every_sequence" \
	"$(py 'edit("crates/core/src/ledger.rs", "if !inner.outstanding.remove(&reservation.id) {", "if !inner.outstanding.contains(&reservation.id) {")')" \
	"the_ledger_agrees_with_its_model_on_every_sequence ... FAILED"

run_case "ledger: the bound on a restored number moves down" fail \
	"cargo test -p tokenfuse-core --test it -- --exact ledger_model::the_ledger_agrees_with_its_model_on_every_sequence" \
	"$(py 'edit("crates/core/src/ledger.rs", "const MAX_RESTORED_NUMBER: u64 = u64::MAX / 2;", "const MAX_RESTORED_NUMBER: u64 = u64::MAX / 2 - 1;")')" \
	"the_ledger_agrees_with_its_model_on_every_sequence ... FAILED"

run_case "ledger: a record refused for its number is not named" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact retainedjournal::tests::a_record_numbered_out_of_range_is_named_and_its_line_is_kept" \
	"$(py 'edit("crates/core/src/ledger.rs", "report.out_of_range.push(r.id);", "report.invalid += 1;")')" \
	"a_record_numbered_out_of_range_is_named_and_its_line_is_kept ... FAILED"

run_case "ledger: a restore leaves the id counter behind" fail \
	"cargo test -p tokenfuse-core --test it -- --exact ledger_model::the_ledger_agrees_with_its_model_on_every_sequence" \
	"$(py 'edit("crates/core/src/ledger.rs", "            inner.next_reservation = inner.next_reservation.max(r.id);\n", "")')" \
	"the_ledger_agrees_with_its_model_on_every_sequence ... FAILED"

# --- every gate in scripts/ has a case here ---------------------------------
#
# This harness is a hand-written list of cases, which is the shape that goes
# stale silently: a gate added without a case looks exactly like a gate with
# nothing to catch, and that is the whole thing this file exists to deny. So
# the list is checked against what is actually on disk.
# --- invariant 121: every door judges a call's own arguments ---------------
#
# Product mutants, held by cargo test: each is a way a read carrying the run's
# private data reaches a client unjudged.
run_case "streamed-args: Anthropic fragments not joined" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_streamed_anthropic_read_carrying_data_after_private_data_is_refused" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "                    call.args.push(part);", "                    let _ = (call, part);")')" \
	"a_streamed_anthropic_read_carrying_data_after_private_data_is_refused ... FAILED"

run_case "streamed-args: OpenAI fragments not joined" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_streamed_openai_read_carrying_data_after_private_data_is_refused" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "            entry.args.push(&part);", "            let _ = &part;")')" \
	"a_streamed_openai_read_carrying_data_after_private_data_is_refused ... FAILED"

run_case "streamed-args: the stream hands the judge no arguments" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_streamed_anthropic_read_carrying_data_after_private_data_is_refused" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "                &held.calls,", "                &[],")')" \
	"a_streamed_anthropic_read_carrying_data_after_private_data_is_refused ... FAILED"

run_case "streamed-args: the hold cap made exclusive" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::arguments_past_the_cap_are_dropped_and_read_as_over_the_cap" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "if self.text.len() + part.len() > tokenfuse_core::taint::TOOL_ARGUMENTS_CAP_BYTES {", "if self.text.len() + part.len() >= tokenfuse_core::taint::TOOL_ARGUMENTS_CAP_BYTES {")')" \
	"arguments_past_the_cap_are_dropped_and_read_as_over_the_cap ... FAILED"

run_case "streamed-args: arguments over the cap carry no finding" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::findings_name_an_unreadable_or_oversized_call_and_never_read_a_prefix" \
	"$(py 'edit("crates/core/src/taint.rs", "        ToolArgs::OverCap => vec![ARGUMENTS_OVER_CAP.to_string()],", "        ToolArgs::OverCap => vec![],")')" \
	"findings_name_an_unreadable_or_oversized_call_and_never_read_a_prefix ... FAILED"

run_case "streamed-args: unreadable arguments read as none" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_buffered_read_with_unreadable_arguments_after_private_data_is_refused" \
	"$(py 'edit("crates/core/src/taint.rs", "            None => ToolArgs::Unreadable(raw.to_string()),", "            None => ToolArgs::Parsed(serde_json::Value::Null),")')" \
	"a_buffered_read_with_unreadable_arguments_after_private_data_is_refused ... FAILED"

run_case "streamed-args: a read judged on the whole answer's capabilities" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_large_argument_on_another_call_does_not_refuse_a_clean_read" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "                std::slice::from_ref(&call.name),", "                resp_tools,")')" \
	"a_large_argument_on_another_call_does_not_refuse_a_clean_read ... FAILED"

run_case "streamed-args: the check ignores the arguments it is sent" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::the_check_refuses_a_read_whose_arguments_carry_data" \
	"$(py 'edit("crates/gateway/src/toolcheck.rs", "        req.arguments.as_ref().map(taint::ToolArgs::from_value)", "        None::<taint::ToolArgs>")')" \
	"the_check_refuses_a_read_whose_arguments_carry_data ... FAILED"

run_case "streamed-args: the broker sends no arguments" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::the_broker_sends_arguments_to_the_check_and_oversized_ones_as_truncated" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "        payload[member] = carried;", "        if member.is_empty() {\n            payload[member] = carried;\n        }")')" \
	"the_broker_sends_arguments_to_the_check_and_oversized_ones_as_truncated ... FAILED"

# --- invariant 151: outbound TLS is hybrid post-quantum, groups pinned -------
#
# ./scripts/outbound-tls-is-pinned.sh holds that every client is handed the
# pinned configuration; the product mutants after it are held by cargo test.
run_case "outbound-tls: a client built with reqwest::Client::new" fail \
	"./scripts/outbound-tls-is-pinned.sh" \
	"$(py 'edit("crates/gateway/src/otel.rs", "client: crate::tls::client(),", "client: reqwest::Client::new(),")')" \
	"BUILDS ITS OWN TLS"

run_case "outbound-tls: a builder not handed the pinned configuration" fail \
	"./scripts/outbound-tls-is-pinned.sh" \
	"$(py 'edit("crates/cluster/src/net_http.rs", "        .use_preconfigured_tls(crate::tls::client_config(ca_pem, identity_pem))\n", "")')" \
	"NOT HANDED THE PINNED TLS"

run_case "outbound-tls: a comment naming reqwest::Client::new passes" pass \
	"./scripts/outbound-tls-is-pinned.sh" \
	"$(py 'edit("crates/gateway/src/otel.rs", "            client: crate::tls::client(),", "            // not reqwest::Client::new(): it would build its own TLS\n            client: crate::tls::client(),")')"

run_case "outbound-tls: the module deleted, so it measured nothing" fail \
	"./scripts/outbound-tls-is-pinned.sh" \
	"$(py 'import os; os.remove("crates/gateway/src/tls.rs")')" \
	"measured nothing"

run_case "outbound-tls: the hybrid group dropped from the gateway's pin" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact upstream_tls_is_hybrid_pq::the_gateways_provider_client_negotiates_x25519mlkem768" \
	"$(py 'edit("crates/gateway/src/tls.rs", "pub static KX_GROUPS: [&dyn SupportedKxGroup; 3] = [\n    kx_group::X25519MLKEM768,\n    kx_group::X25519,\n", "pub static KX_GROUPS: [&dyn SupportedKxGroup; 3] = [\n    kx_group::X25519,\n    kx_group::SECP384R1,\n")')" \
	"the_gateways_provider_client_negotiates_x25519mlkem768 ... FAILED"

run_case "outbound-tls: the provider default list taken instead of the pin" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact tls::tests::the_groups_are_pinned_in_order" \
	"$(py 'edit("crates/gateway/src/tls.rs", "        kx_groups: KX_GROUPS.to_vec(),\n", "        kx_groups: aws_lc_rs::DEFAULT_KX_GROUPS.to_vec(),\n")')" \
	"the_groups_are_pinned_in_order ... FAILED"

# --- invariant 152: every label a run gains is one taint_raised ------------
#
# The first line is the compiler: the taint store and both adders are private to
# crate::state, whose child is crate::taintraise. ./scripts/taint-raised-has-one-writer.sh
# is the second, and the product mutants after it are held by cargo test.
run_case "taint-raised: a silent label addition planted in the proxy" fail \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    st.name_unclassified(resp_tools);\n", "    st.name_unclassified(resp_tools);\n    st.accumulate_taint(run_id, taint::labels_for_tools(resp_tools, &st.firewall.sources));\n")')" \
	"ADDS A LABEL"

run_case "taint-raised: a silent addition after lib.rs declares its test module" fail \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'edit("crates/gateway/src/lib.rs", "pub fn app(state: AppState) -> Router {\n", "pub fn app(state: AppState) -> Router {\n    let _ = state.accumulate_taint(\"r\", Default::default());\n")')" \
	"ADDS A LABEL"

run_case "taint-raised: a file hidden by a cfg(test) mod declaration at its top" fail \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'edit("crates/gateway/src/observedact.rs", "use tokenfuse_core::agent_event::TaintStage;", "#[cfg(test)]\nmod hidden;\nuse tokenfuse_core::agent_event::TaintStage;\npub fn sneak(st: &AppState) { let _ = st.accumulate_taint(\"r\", Default::default()); }")')" \
	"ADDS A LABEL"

run_case "taint-raised: an addition rustfmt split over three lines" fail \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    st.name_unclassified(resp_tools);\n", "    st.name_unclassified(resp_tools);\n    let _ = st\n        .taint()\n        .accumulate(run_id, Default::default());\n")')" \
	"ADDS A LABEL"

run_case "taint-raised: a second writer of the event planted in observedact" fail \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'edit("crates/gateway/src/observedact.rs", "use tokenfuse_core::agent_event::TaintStage;", "use tokenfuse_core::agent_event::{EventType, TaintStage};\npub const SECOND_WRITER: EventType = EventType::TaintRaised;")')" \
	"WRITES taint_raised"

run_case "taint-raised: a second writer under a renamed import" fail \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'edit("crates/gateway/src/observedact.rs", "use tokenfuse_core::agent_event::TaintStage;", "use tokenfuse_core::agent_event::{EventType as E, TaintStage};\npub const SECOND_WRITER: E = E::TaintRaised;")')" \
	"WRITES taint_raised"

run_case "taint-raised: the taint field made public again" fail \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'edit("crates/gateway/src/state.rs", "    taint: Arc<TaintStore>,\n", "    pub taint: Arc<TaintStore>,\n")')" \
	"MADE PUBLIC"

run_case "taint-raised: the adder made public again" fail \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'edit("crates/gateway/src/state.rs", "    fn accumulate_taint(", "    pub fn accumulate_taint(")')" \
	"MADE PUBLIC"

run_case "taint-raised: the compiler refuses an addition outside state" fail \
	"cargo check -p tokenfuse-gateway --lib" \
	"$(py 'edit("crates/gateway/src/observedact.rs", "use tokenfuse_core::agent_event::TaintStage;", "use tokenfuse_core::agent_event::TaintStage;\npub fn sneak(st: &AppState) { let t = st.taint(); let _ = t.accumulate(\"r\", Default::default()); }")')" \
	"is private"

run_case "taint-raised: a comment and a string naming the event and the call pass" pass \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    st.name_unclassified(resp_tools);\n", "    // not st.accumulate_taint(run_id, ..) nor EventType::TaintRaised: taintraise owns both\n    let _ = \"st.accumulate_taint(run_id, x) and EventType::TaintRaised\";\n    st.name_unclassified(resp_tools);\n")')"

run_case "taint-raised: a test-only file naming the event passes" pass \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'open("crates/gateway/src/checkpoints/tests.rs", "a").write("\n#[test]\nfn names_it() { let _ = tokenfuse_core::agent_event::EventType::TaintRaised; }\n")')"

run_case "taint-raised: the module deleted, so it measured nothing" fail \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'import os; os.remove("crates/gateway/src/taintraise.rs")')" \
	"measured nothing"

run_case "taint-raised: state.rs without the adders, so it measured nothing" fail \
	"./scripts/taint-raised-has-one-writer.sh" \
	"$(py 'edit_all("crates/gateway/src/state.rs", "accumulate", "merge_labels")')" \
	"measured nothing"

run_case "taint-raised: the labels of a tool the model asks for added with no event" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact taint_raised_for_every_label::the_lab_run_a_tool_read_then_a_refused_write_has_its_label_on_the_bus" \
	"$(py 'edit("crates/gateway/src/taintraise.rs", "        self.record(st, stage, &added, &credit, &delta.carrying, &[]);", "        let _ = (stage, credit);")')" \
	"the_lab_run_a_tool_read_then_a_refused_write_has_its_label_on_the_bus ... FAILED"

run_case "taint-raised: the carried set written as what was added" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact taint_raised_for_every_label::a_tool_call_on_a_run_already_carrying_a_label_names_only_what_is_new" \
	"$(py 'edit("crates/gateway/src/taintraise.rs", "        let added: Vec<String> = delta.added.iter().cloned().collect();\n        let credit", "        let added: Vec<String> = delta.carrying.iter().cloned().collect();\n        let credit")')" \
	"a_tool_call_on_a_run_already_carrying_a_label_names_only_what_is_new ... FAILED"

run_case "taint-raised: the partition reads the declared set, so a carried label is written again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact taint_raised_for_every_label::a_carried_label_beside_a_new_one_is_not_written_again" \
	"$(py 'edit("crates/gateway/src/taintraise.rs", "        for l in &delta.added {", "        for l in delta.added.iter().chain(src.declared.iter()) {")')" \
	"a_carried_label_beside_a_new_one_is_not_written_again ... FAILED"

run_case "taint-raised: every label reported new, so a carried one is written again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact taint_raised_for_every_label::the_next_turn_that_carries_the_tool_in_its_history_raises_nothing_again" \
	"$(py 'edit("crates/gateway/src/state.rs", "        let added: Labels = new_labels.difference(entry).cloned().collect();", "        let added: Labels = new_labels.clone();")')" \
	"the_next_turn_that_carries_the_tool_in_its_history_raises_nothing_again ... FAILED"

run_case "taint-raised: a call that names no agent skipped again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact taint_raised_for_every_label::a_run_that_names_no_agent_still_has_its_label_on_the_bus" \
	"$(py 'edit("crates/gateway/src/taintraise.rs", "crate::refusedkeys::subject_or_unidentified(self.agent_id);", "self.agent_id;")')" \
	"a_run_that_names_no_agent_still_has_its_label_on_the_bus ... FAILED"

run_case "taint-raised: one label written under two sources" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact taint_raised_for_every_label::an_injection_on_a_child_whose_parent_carries_the_signal_is_written_once" \
	"$(py 'edit("crates/gateway/src/taintraise.rs", "                by_signal.push(l.clone());\n            } else if src.inherited.contains(l) {", "                by_signal.push(l.clone());\n            }\n            if src.inherited.contains(l) {")')" \
	"an_injection_on_a_child_whose_parent_carries_the_signal_is_written_once ... FAILED"

run_case "taint-raised: every requested tool credited" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact taint_raised_for_every_label::a_label_is_credited_to_the_tool_that_brought_it" \
	"$(py 'edit("crates/gateway/src/taintraise.rs", "        if brought {", "        if brought || true {")')" \
	"a_label_is_credited_to_the_tool_that_brought_it ... FAILED"

run_case "taint-raised: an empty name credited" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact taint_raised_for_every_label::an_answer_nobody_could_read_names_no_tool" \
	"$(py 'edit("crates/gateway/src/taintraise.rs", "        if t.is_empty() || out.contains(t) {", "        if out.contains(t) {")')" \
	"an_answer_nobody_could_read_names_no_tool ... FAILED"

run_case "taint-raised: the detector's label accepted in a source map" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact firewall::config_tests::a_source_mapped_to_the_detectors_label_is_refused" \
	"$(py 'edit("crates/gateway/src/firewall.rs", ".any(|l| l == reserved)", ".any(|l| l == reserved && false)")')" \
	"a_source_mapped_to_the_detectors_label_is_refused ... FAILED"

run_case "anonymous refusals: a binding mismatch skipped again" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact proxy::tests::a_binding_mismatch_for_a_call_that_names_no_agent_is_on_the_bus" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "                    EventType::IdentityMismatch,\n                    now_millis(),\n                    Some(crate::refusedkeys::subject_or_unidentified(&event_agent_id)),", "                    EventType::IdentityMismatch,\n                    now_millis(),\n                    Some(&event_agent_id),")')" \
	"a_binding_mismatch_for_a_call_that_names_no_agent_is_on_the_bus ... FAILED"

run_case "anonymous refusals: no ceiling on the reserved subject" fail \
	"cargo test -p tokenfuse-core --lib -- --exact agent_event::tests::the_reserved_subject_is_capped_per_minute_and_a_named_agent_is_not" \
	"$(py 'edit("crates/core/src/agent_event.rs", "            if window.1 >= UNIDENTIFIED_EVENTS_PER_MINUTE {", "            if false {")')" \
	"the_reserved_subject_is_capped_per_minute_and_a_named_agent_is_not ... FAILED"

run_case "anonymous refusals: no ceiling on the reserved subject, through the gateway" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::the_reserved_subject_carries_at_most_sixty_events_a_minute" \
	"$(py 'edit("crates/core/src/agent_event.rs", "            if window.1 >= UNIDENTIFIED_EVENTS_PER_MINUTE {", "            if false {")')" \
	"the_reserved_subject_carries_at_most_sixty_events_a_minute ... FAILED"

run_case "anonymous refusals: the ceiling held against every subject" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::the_reserved_subject_carries_at_most_sixty_events_a_minute" \
	"$(py 'edit("crates/core/src/agent_event.rs", "        if under_subject_ceiling && event.agent_id == UNIDENTIFIED_CALLER {", "        if under_subject_ceiling {")')" \
	"the_reserved_subject_carries_at_most_sixty_events_a_minute ... FAILED"

run_case "anonymous refusals: the ceiling never starts a new minute" fail \
	"cargo test -p tokenfuse-core --lib -- --exact agent_event::tests::the_reserved_subject_is_capped_per_minute_and_a_named_agent_is_not" \
	"$(py 'edit("crates/core/src/agent_event.rs", "                *window = (minute, 0);", "                window.0 = minute;")')" \
	"the_reserved_subject_is_capped_per_minute_and_a_named_agent_is_not ... FAILED"

run_case "anonymous refusals: taint_raised held by the anonymous ceiling" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_label_an_anonymous_run_gains_is_on_the_bus_past_the_ceiling" \
	"$(py 'edit("crates/gateway/src/taintraise.rs", "st.events.emit_with_own_limit(", "st.events.emit(")')" \
	"a_label_an_anonymous_run_gains_is_on_the_bus_past_the_ceiling ... FAILED"

run_case "anonymous refusals: a refused key held by the anonymous ceiling" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_refused_key_is_on_the_bus_past_the_anonymous_ceiling" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "st.events.emit_with_own_limit(\n        EventType::IdentityMismatch,\n        now_millis(),\n        Some(subject),\n        run_id.as_deref(),\n        None,\n        crate::refusedkeys::refused_key_data(\n            reason,", "st.events.emit(\n        EventType::IdentityMismatch,\n        now_millis(),\n        Some(subject),\n        run_id.as_deref(),\n        None,\n        crate::refusedkeys::refused_key_data(\n            reason,")')" \
	"a_refused_key_is_on_the_bus_past_the_anonymous_ceiling ... FAILED"

run_case "anonymous refusals: the own-limit path still capped" fail \
	"cargo test -p tokenfuse-core --lib -- --exact agent_event::tests::an_event_with_its_own_limit_is_not_held_by_the_subject_ceiling" \
	"$(py 'edit("crates/core/src/agent_event.rs", "        if under_subject_ceiling && event.agent_id == UNIDENTIFIED_CALLER {", "        if (under_subject_ceiling || true) && event.agent_id == UNIDENTIFIED_CALLER {")')" \
	"an_event_with_its_own_limit_is_not_held_by_the_subject_ceiling ... FAILED"

# --- an operator's pin of a reviewed tool description (invariant 154) -------
#
# A pin acknowledges the declared-tools scan's findings on one exact text. Each
# mutant widens what a pin answers in the silent direction: a rug pull, hidden
# text or a credential acknowledged, a second tool borrowing the pin, a memo
# answering for another pin set, or an unusable file ignored.

run_case "declared pins: matched by name, not by fingerprint" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact declared_tool_pins::a_changed_description_or_schema_loses_its_pin" \
	"$(py 'edit("crates/gateway/src/declaredscan.rs", "pins.matches(&t.name, &t.fingerprint) && mcp::pin_may_acknowledge(t, &f)", "pins.len() > 0 && mcp::pin_may_acknowledge(t, &f)")')" \
	"a_changed_description_or_schema_loses_its_pin ... FAILED"

run_case "declared pins: hidden text acknowledged" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact declared_tool_pins::hidden_text_or_a_credential_is_never_acknowledged_even_when_pinned" \
	"$(py 'edit("crates/core/src/mcp.rs", "f.severity < Severity::Critical && f.kind != KIND_HIDDEN && !carries_hidden_text(tool)", "f.severity < Severity::Critical && f.kind != KIND_HIDDEN && (!carries_hidden_text(tool) || true)")')" \
	"hidden_text_or_a_credential_is_never_acknowledged_even_when_pinned ... FAILED"

run_case "declared pins: a credential acknowledged" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact declared_tool_pins::hidden_text_or_a_credential_is_never_acknowledged_even_when_pinned" \
	"$(py 'edit("crates/core/src/mcp.rs", "f.severity < Severity::Critical && f.kind != KIND_HIDDEN", "f.severity <= Severity::Critical && f.kind != KIND_HIDDEN")')" \
	"hidden_text_or_a_credential_is_never_acknowledged_even_when_pinned ... FAILED"

run_case "declared pins: a hidden-text finding acknowledged" fail \
	"cargo test -p tokenfuse-core --lib -- --exact mcp::tests::a_pin_never_acknowledges_hidden_text_or_a_critical_finding" \
	"$(py 'edit("crates/core/src/mcp.rs", "f.severity < Severity::Critical && f.kind != KIND_HIDDEN && ", "f.severity < Severity::Critical && ")')" \
	"a_pin_never_acknowledges_hidden_text_or_a_critical_finding ... FAILED"

run_case "declared pins: a parameter's hidden text not read" fail \
	"cargo test -p tokenfuse-core --lib -- --exact mcp::tests::a_pin_never_acknowledges_hidden_text_or_a_critical_finding" \
	"$(py 'edit("crates/core/src/mcp.rs", "        || tool.param_descriptions.iter().any(|(_, d)| hidden(d))\n", "\n")')" \
	"a_pin_never_acknowledges_hidden_text_or_a_critical_finding ... FAILED"

run_case "declared pins: one tool of a shared name enough" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact declared_tool_pins::a_second_tool_of_the_same_name_does_not_borrow_the_pin" \
	"$(py 'edit("crates/gateway/src/declaredscan.rs", "                .all(|t| pins.matches(&t.name, &t.fingerprint) && mcp::pin_may_acknowledge(t, &f));", "                .any(|t| pins.matches(&t.name, &t.fingerprint) && mcp::pin_may_acknowledge(t, &f));")')" \
	"a_second_tool_of_the_same_name_does_not_borrow_the_pin ... FAILED"

run_case "declared pins: the memo ignores the pins" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact declared_tool_pins::a_pin_set_never_answers_from_another_pin_sets_memo" \
	"$(py 'edit("crates/gateway/src/declaredscan.rs", "    h.update(pins.digest());\n", "")')" \
	"a_pin_set_never_answers_from_another_pin_sets_memo ... FAILED"

run_case "declared pins: a declared tool carries no fingerprint" fail \
	"cargo test -p tokenfuse-core --lib -- --exact mcp::tests::a_declared_tool_carries_the_fingerprint_mcp_scan_pins" \
	"$(py 'edit("crates/core/src/mcp.rs", "            fingerprint: fingerprint(name, &description, &schema_text),", "            fingerprint: { let _ = &schema_text; String::new() },")')" \
	"a_declared_tool_carries_the_fingerprint_mcp_scan_pins ... FAILED"

run_case "declared pins: an unusable file ignored" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact declared_tool_pins::an_unusable_pin_file_stops_the_gateway_naming_the_variable" \
	"$(py 'edit("crates/gateway/src/declaredpins.rs", "            Some(path) => Self::load(path).map_err(|e| format!(\"{ENV}={path}: {e}\")),", "            Some(path) => Ok(Self::load(path).unwrap_or_default()),")')" \
	"an_unusable_pin_file_stops_the_gateway_naming_the_variable ... FAILED"

run_case "declared pins: the schema not read for hidden text" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact declared_tool_pins::hidden_text_anywhere_in_a_pinned_schema_is_never_acknowledged" \
	"$(py 'edit("crates/core/src/mcp.rs", "        || hidden(&tool.schema)\n", "\n")')" \
	"hidden_text_anywhere_in_a_pinned_schema_is_never_acknowledged ... FAILED"

run_case "declared pins: a changed pinned tool not reported" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact declared_tool_pins::a_pinned_tool_whose_text_changed_is_named_on_the_answer_and_warned" \
	"$(py 'edit("crates/gateway/src/declaredscan.rs", "            if p != t.fingerprint {", "            if p != t.fingerprint && t.name.is_empty() {")')" \
	"a_pinned_tool_whose_text_changed_is_named_on_the_answer_and_warned ... FAILED"

run_case "declared pins: a change warned on every call" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact declared_tool_pins::a_pinned_tool_whose_text_changed_is_named_on_the_answer_and_warned" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "if st.note_pin_logged(\"changed\", &c.tool, &c.declared) {", "if st.note_pin_logged(\"changed\", &c.tool, &c.declared) || c.tool.len() < 4096 {")')" \
	"a_pinned_tool_whose_text_changed_is_named_on_the_answer_and_warned ... FAILED"

run_case "declared pins: a pin offered for text no pin may answer" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact declared_tool_pins::a_finding_no_pin_may_answer_offers_no_pin_line" \
	"$(py 'edit("crates/gateway/src/declaredscan.rs", ".all(|f| mcp::pin_may_acknowledge(t, f));", ".all(|f| mcp::pin_may_acknowledge(t, f) || f.severity >= Severity::High);")')" \
	"a_finding_no_pin_may_answer_offers_no_pin_line ... FAILED"

run_case "declared pins: no pin line offered" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact declared_tool_pins::an_unpinned_finding_logs_the_pin_line_for_the_name_the_gateway_sees" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "if st.note_pin_logged(\"offered\", &o.tool, &o.fingerprint) {", "if st.note_pin_logged(\"offered\", &o.tool, &o.fingerprint) && o.tool.is_empty() {")')" \
	"an_unpinned_finding_logs_the_pin_line_for_the_name_the_gateway_sees ... FAILED"

# The baseline pass stops here: it has taken its baselines and judged nothing, and
# the run that started it owns the baseline directory and the restore.
# --- a call that names no agent: its refusals are on the bus too ----------
#
# Each emit site that records a refusal, a shadow verdict or a failure files a
# call naming no agent under refusedkeys::UNIDENTIFIED_CALLER (invariants 6 and
# 152). Each mutant puts one site back to the raw, possibly empty, subject, which
# the exporter skips; the last two hold what must not move: a named call keeps
# its own subject, and price_fallback still waits for a named call.
run_case "anonymous refusals: a refused tool call skipped again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_refused_tool_call_that_names_no_agent_is_on_the_bus" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "EventType::TaintBlock,\n                now_millis(),\n                Some(crate::refusedkeys::subject_or_unidentified(event_agent_id)),", "EventType::TaintBlock,\n                now_millis(),\n                Some(event_agent_id),")')" \
	"a_refused_tool_call_that_names_no_agent_is_on_the_bus ... FAILED"

run_case "anonymous refusals: the claimed-chain test sees the refusal skipped" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact proxy::tests::a_claimed_chain_does_not_file_the_record" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "EventType::TaintBlock,\n                now_millis(),\n                Some(crate::refusedkeys::subject_or_unidentified(event_agent_id)),", "EventType::TaintBlock,\n                now_millis(),\n                Some(event_agent_id),")')" \
	"a_claimed_chain_does_not_file_the_record ... FAILED"

run_case "anonymous refusals: a shadow verdict skipped again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_shadow_verdict_that_names_no_agent_is_on_the_bus" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "EventType::TaintShadow,\n            now_millis(),\n            Some(crate::refusedkeys::subject_or_unidentified(event_agent_id)),", "EventType::TaintShadow,\n            now_millis(),\n            Some(event_agent_id),")')" \
	"a_shadow_verdict_that_names_no_agent_is_on_the_bus ... FAILED"

run_case "anonymous refusals: a secret refusal skipped again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_secret_refused_for_a_call_that_names_no_agent_is_on_the_bus" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "EventType::DlpBlock,\n                now_millis(),\n                Some(crate::refusedkeys::subject_or_unidentified(&event_agent_id)),", "EventType::DlpBlock,\n                now_millis(),\n                Some(&event_agent_id),")')" \
	"a_secret_refused_for_a_call_that_names_no_agent_is_on_the_bus ... FAILED"

run_case "anonymous refusals: a secret let through skipped again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_secret_let_through_for_a_call_that_names_no_agent_is_on_the_bus" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "EventType::DlpShadow,\n            now_millis(),\n            Some(crate::refusedkeys::subject_or_unidentified(&event_agent_id)),", "EventType::DlpShadow,\n            now_millis(),\n            Some(&event_agent_id),")')" \
	"a_secret_let_through_for_a_call_that_names_no_agent_is_on_the_bus ... FAILED"

run_case "anonymous refusals: a budget refusal skipped again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_budget_refusal_that_names_no_agent_is_on_the_bus" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    let agent_id = crate::refusedkeys::subject_or_unidentified(agent_id);\n    let outcome = st.events.emit(\n        EventType::BreakerTripped,", "    let outcome = st.events.emit(\n        EventType::BreakerTripped,")')" \
	"a_budget_refusal_that_names_no_agent_is_on_the_bus ... FAILED"

run_case "anonymous refusals: a budget would-block skipped again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_budget_would_block_that_names_no_agent_is_on_the_bus" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "EventType::BreakerShadow,\n        now_millis(),\n        Some(crate::refusedkeys::subject_or_unidentified(agent_id)),", "EventType::BreakerShadow,\n        now_millis(),\n        Some(agent_id),")')" \
	"a_budget_would_block_that_names_no_agent_is_on_the_bus ... FAILED"

run_case "anonymous refusals: a provider failure skipped again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_provider_failure_for_a_call_that_names_no_agent_is_on_the_bus" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        Some(crate::refusedkeys::subject_or_unidentified(agent_id)),\n        run_id,", "        (!agent_id.is_empty()).then_some(agent_id),\n        run_id,")')" \
	"a_provider_failure_for_a_call_that_names_no_agent_is_on_the_bus ... FAILED"

run_case "anonymous refusals: an over-cap chain skipped again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::an_over_cap_chain_that_names_no_agent_is_on_the_bus" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "Some(crate::refusedkeys::subject_or_unidentified(&agent_id)),\n                Some(&run_id),\n                None,\n                on_behalf_of_over_cap_data(", "Some(&agent_id),\n                Some(&run_id),\n                None,\n                on_behalf_of_over_cap_data(")')" \
	"an_over_cap_chain_that_names_no_agent_is_on_the_bus ... FAILED"

run_case "anonymous refusals: a tool-check refusal skipped again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_tool_check_refusal_that_names_no_agent_is_on_the_bus" \
	"$(py 'edit("crates/gateway/src/toolcheck.rs", "Some(crate::refusedkeys::subject_or_unidentified(&agent_id)),", "Some(&agent_id),")')" \
	"a_tool_check_refusal_that_names_no_agent_is_on_the_bus ... FAILED"

run_case "anonymous refusals: a named call filed under the reserved subject" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_call_that_names_its_agent_is_filed_under_it_and_never_the_reserved_subject" \
	"$(py 'edit("crates/gateway/src/refusedkeys.rs", "    } else {\n        agent_id\n    }\n}", "    } else {\n        UNIDENTIFIED_CALLER\n    }\n}")')" \
	"a_call_that_names_its_agent_is_filed_under_it_and_never_the_reserved_subject ... FAILED"

run_case "anonymous refusals: an unnamed call spends the model's one fallback event" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact refusals_without_an_agent_on_the_bus::a_fallback_price_for_a_call_that_names_no_agent_is_left_for_a_named_call" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    if event_agent_id.is_empty() {\n        st.note_price_fallback_unreported();", "    if false {\n        st.note_price_fallback_unreported();")')" \
	"a_fallback_price_for_a_call_that_names_no_agent_is_left_for_a_named_call ... FAILED"

# Invariant 162: an answer the provider was paid for names its price. Three
# product mutants, each silent: the buffered 403 losing its price headers, the
# broken 2xx's 502 losing them, and the streamed refusal event losing cost_usd.
run_case "a paid refusal: the buffered 403 names no price" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_buffered_refusal_after_the_answer_names_what_the_call_cost" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "                return with_price(\n                    firewall_block(guard.run_id(), &reason),", "                return no_price(\n                    firewall_block(guard.run_id(), &reason),")
edit("crates/gateway/src/proxy.rs", "fn firewall_block(run_id: &str, reason: &str) -> Response {", "fn no_price(r: Response, _: Microusd, _: Microusd, _: &str) -> Response {\n    r\n}\n\nfn firewall_block(run_id: &str, reason: &str) -> Response {")')" \
	"a_buffered_refusal_after_the_answer_names_what_the_call_cost ... FAILED"

run_case "a paid refusal: the broken 2xx's 502 names no price" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact proxy::tests::a_2xx_whose_body_broke_answers_with_the_price_it_was_charged" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "                    with_price(answer, actual, spent, price_basis(st, model))", "                    { let _ = (actual, spent); answer }")')" \
	"a_2xx_whose_body_broke_answers_with_the_price_it_was_charged ... FAILED"

run_case "a paid refusal: the streamed refusal event names no price" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::a_streamed_refusal_names_what_the_call_cost" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "crate::streamgate::refusal_event(openai_wire, &ev_run_id, &reason, charged)", "crate::streamgate::refusal_event(openai_wire, &ev_run_id, &reason, charged.filter(|_| false))")')" \
	"a_streamed_refusal_names_what_the_call_cost ... FAILED"

# Invariant 163: header text is made legal. Two product mutants: the conversion
# turned into the identity (a sign outside ASCII reaches the builder and panics),
# and the streamed answer's would-block header set from the raw reason again.
run_case "header text: the conversion lets a sign outside ASCII through" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact proxy::tests::header_text_writes_known_signs_out_and_never_splits_a_character" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "fn header_text(s: &str) -> String {\n    let mut out", "fn header_text(s: &str) -> String {\n    if !s.is_empty() {\n        return s.to_string();\n    }\n    let mut out")')" \
	"header_text_writes_known_signs_out_and_never_splits_a_character ... FAILED"

run_case "header text: the streamed would-block header set from the raw reason" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact proxy::tests::a_streamed_shadow_would_block_reason_with_a_non_ascii_sign_is_a_header_too" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        builder = builder.header(\"x-fuse-would-block\", header_text(&reason));", "        builder = builder.header(\"x-fuse-would-block\", reason);")')" \
	"a_streamed_shadow_would_block_reason_with_a_non_ascii_sign_is_a_header_too ... FAILED"

# Invariant 164: the 1.5 export names the 1.5 party columns. Two product mutants:
# the old deprecated name back in the 1.5 header, and the host provider filled
# with the model's maker instead of the seller.
run_case "focus 1.5: the deprecated ProviderName back in the 1.5 header" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::the_1_5_export_names_the_provider_columns_1_5_defines_and_the_default_keeps_the_1_2_ones" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    \"ServiceProviderName\",\n    \"ServiceSubcategory\",", "    \"ProviderName\",\n    \"ServiceSubcategory\",")')" \
	"the_1_5_export_names_the_provider_columns_1_5_defines_and_the_default_keeps_the_1_2_ones ... FAILED"

run_case "focus 1.5: the host provider named after the model's maker" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_1_5_bedrock_row_names_aws_as_service_host_and_invoice_issuer_and_keeps_the_maker" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "(\"HostProviderName\", provider.clone()),", "(\"HostProviderName\", publisher.clone()),")')" \
	"a_1_5_bedrock_row_names_aws_as_service_host_and_invoice_issuer_and_keeps_the_maker ... FAILED"

# Invariant 178: the 1.5 export is the ratified text's shape. Named product
# mutants, each planted alone and caught on an assertion of the test it names.
run_case "focus 1.5: a price for a thousand tokens and not a million" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::every_row_keeps_the_rules_the_text_sets" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "const PRICING_UNIT_SCALE: u32 = 6;", "const PRICING_UNIT_SCALE: u32 = 3;")')" \
	"every_row_keeps_the_rules_the_text_sets ... FAILED"

run_case "focus 1.5: the list cost rounded to a microdollar" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::every_row_keeps_the_rules_the_text_sets" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "decimal(unit(p) * i128::from(*n), PRICE_SCALE + PRICING_UNIT_SCALE)", "decimal(unit(p) * i128::from(*n) / 1_000_000_000_000, 6)")')" \
	"every_row_keeps_the_rules_the_text_sets ... FAILED"

run_case "focus 1.5: price details on a row with no SKU" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::every_row_keeps_the_rules_the_text_sets" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "(\"SkuPriceDetails\", sold(&|p, _, _| p.details.clone())),", "(\"SkuPriceDetails\", priced.as_ref().map_or(\"{}\".to_string(), |(p, _, _)| p.details.clone())),")')" \
	"every_row_keeps_the_rules_the_text_sets ... FAILED"

run_case "focus 1.5: a charge period that ends when it starts" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::every_row_keeps_the_rules_the_text_sets" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "ts_millis_to_rfc3339(rec.ts_millis + 1_000)", "ts_millis_to_rfc3339(rec.ts_millis + 1)")')" \
	"every_row_keeps_the_rules_the_text_sets ... FAILED"

run_case "focus 1.5: the split weighed at the undated rate" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::a_unit_price_carries_the_mode_the_tier_and_the_date" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "book.rate_at(priced_as(rec), &usage_of(rec), rec.ts_millis)", "book.price_for(priced_as(rec), &usage_of(rec))")')" \
	"a_unit_price_carries_the_mode_the_tier_and_the_date ... FAILED"

run_case "focus 1.5: the price mode left out of the unit price" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::a_unit_price_carries_the_mode_the_tier_and_the_date" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "list_multiple(&rec.price_mode, model, at)", "list_multiple(\"standard\", model, at)")')" \
	"a_unit_price_carries_the_mode_the_tier_and_the_date ... FAILED"

run_case "focus 1.5: a long prompt under the price id of a short one" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::a_unit_price_carries_the_mode_the_tier_and_the_date" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    if long {\n        price_id", "    if false && long {\n        price_id")')" \
	"a_unit_price_carries_the_mode_the_tier_and_the_date ... FAILED"

run_case "focus 1.5: the list price of a mode at its rounded multiple" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::a_unit_price_carries_the_mode_the_tier_and_the_date" \
	"$(py 'edit("crates/gateway/src/pricemode.rs", "1_667 => (5, 3),", "1_667 => (1_667, 1_000),")')" \
	"a_unit_price_carries_the_mode_the_tier_and_the_date ... FAILED"

run_case "focus 1.5: the one-hour write billed as a five-minute one" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::a_one_hour_write_is_its_own_row_and_every_figure_is_the_list" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "(TokenKind::InputWrite5m, written.saturating_sub(one_hour)),", "(TokenKind::InputWrite5m, written),"); edit("crates/gateway/src/focusexport.rs", "(TokenKind::InputWrite1h, one_hour),", "(TokenKind::InputWrite1h, one_hour & 0),")')" \
	"a_one_hour_write_is_its_own_row_and_every_figure_is_the_list ... FAILED"

run_case "focus 1.5: the rounding remainder given to another part" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::the_split_always_sums_to_the_recorded_cost" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    parts[heaviest] += rest;", "    parts[(heaviest + 1) % weights.len()] += rest;")')" \
	"the_split_always_sums_to_the_recorded_cost ... FAILED"

run_case "focus 1.5: an unrecorded price mode called standard" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::unknown_is_empty_and_a_call_never_sent_consumed_a_known_zero" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "\"mode-unrecorded\"\n", "\"standard\"\n")')" \
	"unknown_is_empty_and_a_call_never_sent_consumed_a_known_zero ... FAILED"

run_case "focus 1.5: an unknown quantity written as zero" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::unknown_is_empty_and_a_call_never_sent_consumed_a_known_zero" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "return vec![Part { sold: None, cost }];", "return vec![Part { sold: Some((TokenKind::InputUncached, 0)), cost }];")')" \
	"unknown_is_empty_and_a_call_never_sent_consumed_a_known_zero ... FAILED"

run_case "focus 1.5: the tool-result estimate added to the consumed quantity" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::a_tool_result_estimate_reaches_no_quantity" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "sold(&|_, _, n| n.to_string())", "sold(&|_, _, n| (n + rec.tool_result_tokens_est.unwrap_or(0)).to_string())")')" \
	"a_tool_result_estimate_reaches_no_quantity ... FAILED"

run_case "focus 1.5: the operator rate left out of the contracted price" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::an_operators_row_is_the_contracted_price_and_not_the_list" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "unit_price(rate(&prices.charged, &usage), multiple)", "unit_price(rate(book, &usage), multiple)")')" \
	"an_operators_row_is_the_contracted_price_and_not_the_list ... FAILED"

run_case "focus 1.5: one bare account id for two invoice issuers" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::the_billing_account_is_asked_for_and_filed_under_its_issuer" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "Some(_) if issuers.len() > 1 =>", "Some(_) if issuers.len() > 2 =>")')" \
	"the_billing_account_is_asked_for_and_filed_under_its_issuer ... FAILED"

run_case "focus 1.5: an account flag dropped in silence by the default export" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::the_billing_account_is_asked_for_and_filed_under_its_issuer" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    if !args.billing_account_ids.is_empty() {\n", "    if false && !args.billing_account_ids.is_empty() {\n")')" \
	"the_billing_account_is_asked_for_and_filed_under_its_issuer ... FAILED"

run_case "focus 1.5: a Principal entry with no PrincipalId" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::a_resource_has_a_type_and_the_requester_its_two_entries" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    if !principal.is_empty() {\n", "    if !principal.is_empty() || !credential.is_empty() {\n")')" \
	"a_resource_has_a_type_and_the_requester_its_two_entries ... FAILED"

run_case "focus 1.5: the default export moved by one byte" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::the_default_export_is_byte_for_byte_what_it_was" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "        description_of(rec),                                       // ChargeDescription", "        description_of(rec) + \" \",                                 // ChargeDescription")')" \
	"the_default_export_is_byte_for_byte_what_it_was ... FAILED"

run_case "focus 1.5: a list rate that depends on the call" fail \
	"cargo test -p tokenfuse-core --lib -- --exact pricing::tests::a_list_rate_is_one_rate_for_every_call_of_an_instant" \
	"$(py 'edit("crates/core/src/pricing.rs", "output_per_mtok: a.output_per_mtok.max(b.output_per_mtok),", "output_per_mtok: a.output_per_mtok.min(b.output_per_mtok),")')" \
	"a_list_rate_is_one_rate_for_every_call_of_an_instant ... FAILED"

run_case "focus 1.5: a caller text that opens as a formula written as it is" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_text_cell_never_opens_as_a_formula_and_gives_its_value_back" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", " || opens_as_formula(rest)) {", " || (false && opens_as_formula(rest))) {")')" \
	"a_text_cell_never_opens_as_a_formula_and_gives_its_value_back ... FAILED"

run_case "focus 1.5: two values in one cell, an apostrophe of its own not marked" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_text_cell_never_opens_as_a_formula_and_gives_its_value_back" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "(rest.starts_with(MARK) ||", "(false && rest.starts_with(MARK) ||")')" \
	"a_text_cell_never_opens_as_a_formula_and_gives_its_value_back ... FAILED"

run_case "focus 1.5: a number treated as text by a look at its value" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_number_is_never_quoted_as_text_and_every_other_column_is_text" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    if NUMBERS_1_5.contains(&name) {", "    if NUMBERS_1_5.contains(&name) && !opens_as_formula(value) {")')" \
	"a_number_is_never_quoted_as_text_and_every_other_column_is_text ... FAILED"

run_case "focus 1.5: the text rule left out of the file" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::no_cell_a_caller_writes_opens_as_a_formula" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "let cell = cell_1_5(name, value);", "let cell = cell_1_5(NUMBERS_1_5[0], value);")')" \
	"no_cell_a_caller_writes_opens_as_a_formula ... FAILED"

run_case "focus 1.5: a formula behind a separator inside a text" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_text_cell_never_opens_as_a_formula_and_gives_its_value_back" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "starts = SEPARATORS.contains(&c);\n    }\n    out\n}\n\n/// The 1.5 columns that hold JSON", "starts = false && SEPARATORS.contains(&c);\n    }\n    out\n}\n\n/// The 1.5 columns that hold JSON")')" \
	"a_text_cell_never_opens_as_a_formula_and_gives_its_value_back ... FAILED"

run_case "focus 1.5: a formula behind a separator and a quote" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_text_cell_never_opens_as_a_formula_and_gives_its_value_back" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "            || c == '"'"'\"'"'"'\n", "            || (false && c == '"'"'\"'"'"')\n")')" \
	"a_text_cell_never_opens_as_a_formula_and_gives_its_value_back ... FAILED"

run_case "focus 1.5: an apostrophe written into a JSON string" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_json_cell_has_no_separator_and_the_same_value" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "} else if JSON_1_5.contains(&name) {", "} else if false && JSON_1_5.contains(&name) {")')" \
	"a_json_cell_has_no_separator_and_the_same_value ... FAILED"

run_case "focus 1.5: a billed figure from a party that does not invoice" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::every_row_keeps_the_rules_the_text_sets" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "(\"BilledCost\", \"0\".to_string()),", "(\"BilledCost\", usd_string(part.cost)),")')" \
	"every_row_keeps_the_rules_the_text_sets ... FAILED"

run_case "focus 1.5: a row that does not say where its figure comes from" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::every_row_says_its_figure_is_the_gateways" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "(\"x_cost_source\", COST_SOURCE.to_string()),", "(\"x_cost_source\", String::new()),")')" \
	"every_row_says_its_figure_is_the_gateways ... FAILED"

run_case "focus 1.5: a half file under the final name" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::an_unfinished_file_never_takes_the_name" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "        if device {\n", "        if device || path.len() < usize::MAX {\n")')" \
	"an_unfinished_file_never_takes_the_name ... FAILED"

run_case "focus 1.5: a failed export that leaves its temporary file" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::an_unfinished_file_never_takes_the_name" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "            let _ = std::fs::remove_file(temporary);", "            let _ = temporary;")')" \
	"an_unfinished_file_never_takes_the_name ... FAILED"

run_case "focus 1.5: the sign of a decimal inside its fraction" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_decimal_is_exact_and_plain" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "let sign = if value < 0 { \"-\" } else { \"\" };", "let sign = if value <= -(10i128.pow(scale)) { \"-\" } else { \"\" };")')" \
	"a_decimal_is_exact_and_plain ... FAILED"

run_case "focus 1.5: the fallback asked of the book of today" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::a_later_price_book_does_not_rewrite_an_old_row" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    let fallback = rec.price_basis == \"fallback\";", "    let fallback = !book.is_known(model);")')" \
	"a_later_price_book_does_not_rewrite_an_old_row ... FAILED"

run_case "focus 1.5: an old fallback call priced at a row listed since" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::a_later_price_book_does_not_rewrite_an_old_row" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    if rec.price_basis == \"fallback\" {\n        \"\"", "    if rec.price_basis == \"fallback!\" {\n        \"\"")')" \
	"a_later_price_book_does_not_rewrite_an_old_row ... FAILED"

run_case "focus 1.5: a list price of today on an older call" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::a_later_price_book_does_not_rewrite_an_old_row" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "book.list_rate_at(listed_as, usage, at)\n", "book.list_rate_at(listed_as, usage, 4_102_444_800_000)\n")')" \
	"a_later_price_book_does_not_rewrite_an_old_row ... FAILED"

run_case "focus 1.5: a call on the bound of two windows in both" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::two_adjacent_windows_hold_every_call_once" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "takes_its_end: spec == Spec::Default,", "takes_its_end: spec == Spec::Default || spec == Spec::Focus15,")')" \
	"two_adjacent_windows_hold_every_call_once ... FAILED"

run_case "focus 1.5: a window bound with its fraction dropped" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::two_adjacent_windows_hold_every_call_once" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "Spec::Focus15 => parse_rfc3339_millis_up,", "Spec::Focus15 => |s: &str| parse_rfc3339_millis_up(s).and(parse_rfc3339_millis(s)),")')" \
	"two_adjacent_windows_hold_every_call_once ... FAILED"

run_case "focus 1.5: marked cells not counted" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::the_export_says_what_the_file_does_not" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "*marked.entry(*name).or_default() += 1", "*marked.entry(*name).or_default() = 1")')" \
	"the_export_says_what_the_file_does_not ... FAILED"

run_case "focus 1.5: an unused account dropped in silence" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::the_export_says_what_the_file_does_not" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "!issuer.is_empty() && !issuers.contains(*issuer)", "issuer.is_empty() && !issuers.contains(*issuer)")')" \
	"the_export_says_what_the_file_does_not ... FAILED"

run_case "focus 1.5: a status line inside a file on standard output" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::the_export_says_what_the_file_does_not" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    if direct {\n", "    if !direct {\n")')" \
	"the_export_says_what_the_file_does_not ... FAILED"

run_case "focus 1.5: the account in the environment over the flag" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::the_account_comes_from_the_environment_when_no_flag_names_it" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    if !flag.is_empty() {\n        return flag.to_vec();", "    if !flag.is_empty() && std::env::var(variable).is_err() {\n        return flag.to_vec();")')" \
	"the_account_comes_from_the_environment_when_no_flag_names_it ... FAILED"

run_case "focus 1.5: a cost below zero recorded as none" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact focus_1_5_is_the_ratified_shape::the_rows_of_a_call_add_up_to_its_cost_in_every_mode" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "    (rec.cost_microusd, basis)", "    (rec.cost_microusd.max(0), basis)")')" \
	"the_rows_of_a_call_add_up_to_its_cost_in_every_mode ... FAILED"

# Invariant 165: a repeat is a loop when it brings nothing new. Nine product
# mutants: six in the rules, and three in the thresholds the binary ships, each
# caught by a test over that binary.
run_case "loops: a repeat counted whatever it returned" fail \
	"cargo test -p tokenfuse-core --lib -- --exact loops::tests::the_same_call_with_a_new_result_each_time_is_not_identical" \
	"$(py 'edit("crates/core/src/loops.rs", "*answered.entry((c.signature, r)).or_insert(0) += 1", "*answered.entry((c.signature, r & 0)).or_insert(0) += 1")')" \
	"the_same_call_with_a_new_result_each_time_is_not_identical ... FAILED"

run_case "loops: a call with no result left out of the count" fail \
	"cargo test -p tokenfuse-core --lib -- --exact loops::tests::a_call_with_no_result_counts_as_bringing_nothing_new" \
	"$(py 'edit("crates/core/src/loops.rs", "n + unanswered.get(sig).copied().unwrap_or(0)", "n + unanswered.get(sig).copied().unwrap_or(0) * 0")')" \
	"a_call_with_no_result_counts_as_bringing_nothing_new ... FAILED"

run_case "loops: ping-pong blind to what the calls returned" fail \
	"cargo test -p tokenfuse-core --lib -- --exact loops::tests::pingpong_is_an_alternation_that_returns_nothing_new" \
	"$(py 'edit("crates/core/src/loops.rs", "(Some(a), Some(b)) => a == b,", "(Some(a), Some(b)) => a == b || a != b,")')" \
	"pingpong_is_an_alternation_that_returns_nothing_new ... FAILED"

run_case "loops: growth counted from any size" fail \
	"cargo test -p tokenfuse-core --lib -- --exact loops::tests::context_growth_does_not_count_steps_below_the_floor" \
	"$(py 'edit("crates/core/src/loops.rs", "pair[0] >= cfg.min_tokens", "pair[0] >= cfg.min_tokens.min(1)")')" \
	"context_growth_does_not_count_steps_below_the_floor ... FAILED"

run_case "loops: an OpenAI result never read into its call" fail \
	"cargo test -p tokenfuse-core --lib -- --exact loops::tests::an_openai_result_is_read_into_its_call" \
	"$(py 'edit("crates/core/src/loops.rs", "== Some(\"tool\") {", "== Some(\"tool_\") {")')" \
	"an_openai_result_is_read_into_its_call ... FAILED"

run_case "loops: a new call does not end the count of old ones" fail \
	"cargo test -p tokenfuse-core --lib -- --exact loops::tests::one_new_call_ends_the_count_of_old_ones" \
	"$(py 'edit("crates/core/src/loops.rs", "        if seen.insert(c.signature) {\n            in_a_row = 0;", "        if seen.insert(c.signature) {\n            in_a_row += 0;")')" \
	"one_new_call_ends_the_count_of_old_ones ... FAILED"

run_case "loops: the binary ships without the stop for a cycle" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact loop_detector_stops_loops_not_work::a_cycle_of_different_calls_is_stopped_whatever_they_return" \
	"$(py 'edit("crates/gateway/src/main.rs", "no_new_call: Some(6)", "no_new_call: None")')" \
	"a_cycle_of_different_calls_is_stopped_whatever_they_return ... FAILED"

run_case "loops: the binary ships an identical-call threshold nothing reaches" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact loop_detector_stops_loops_not_work::the_same_answer_three_times_is_still_a_loop" \
	"$(py 'edit("crates/gateway/src/main.rs", "            identical_tool_call: Some(Window {\n                window: 10,\n                threshold: 3,", "            identical_tool_call: Some(Window {\n                window: 10,\n                threshold: 30,")')" \
	"the_same_answer_three_times_is_still_a_loop ... FAILED"

run_case "loops: the binary ships growth with no floor" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact loop_detector_stops_loops_not_work::the_first_steps_of_a_small_conversation_are_not_a_runaway" \
	"$(py 'edit("crates/gateway/src/main.rs", "min_tokens: 8_000", "min_tokens: 0")')" \
	"the_first_steps_of_a_small_conversation_are_not_a_runaway ... FAILED"

# --- invariant 23: where a secret may stand (T3) ---
run_case "secret: a handle outside the arguments and the meta is filled" fail \
	"cargo test -p tokenfuse-core --lib -- --exact secretbroker::tests::a_handle_stands_in_the_arguments_and_the_meta_and_nowhere_else" \
	"$(py 'edit("crates/core/src/secretbroker.rs", "Some(ARGUMENTS | META)) {\n            return false;", "Some(ARGUMENTS | META)) {\n            return true;")')" \
	"a_handle_stands_in_the_arguments_and_the_meta_and_nowhere_else ... FAILED"

run_case "secret: a handle in the meta reaches the server as text" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_handle_in_the_meta_of_a_call_reaches_the_upstream_as_the_secret" \
	"$(py 'edit("crates/core/src/secretbroker.rs", "Some(ARGUMENTS | META)) {", "Some(ARGUMENTS)) {")')" \
	"a_handle_in_the_meta_of_a_call_reaches_the_upstream_as_the_secret ... FAILED"

run_case "secret: a dotted meta key is a path" fail \
	"cargo test -p tokenfuse-core --lib -- --exact secretbroker::tests::a_secret_can_be_held_to_one_meta_key" \
	"$(py 'edit("crates/core/src/secretbroker.rs", "Some(key) => path == [META, key],", "Some(_) => p.split(\x27.\x27).eq(path.iter().map(|c| &**c)),")')" \
	"a_secret_can_be_held_to_one_meta_key ... FAILED"

run_case "secret: a misplaced handle is forwarded" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_handle_where_no_secret_may_stand_is_refused_and_nothing_is_forwarded" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if let Some((name, path)) = inj.misplaced.first() {", "if let Some((name, path)) = inj.misplaced.first().filter(|_| false) {")')" \
	"a_handle_where_no_secret_may_stand_is_refused_and_nothing_is_forwarded ... FAILED"

run_case "secret: a prefix in another case is taken for Bearer" fail \
	"cargo test -p tokenfuse-core --lib -- --exact secretbroker::tests::a_path_scoped_secret_is_never_part_of_a_longer_string" \
	"$(py 'edit("crates/core/src/secretbroker.rs", "value.strip_prefix(BEARER).unwrap_or(value)", "value.strip_prefix(BEARER).or_else(|| value.strip_prefix(\"bearer \")).unwrap_or(value)")')" \
	"a_path_scoped_secret_is_never_part_of_a_longer_string ... FAILED"

run_case "secret: a path-scoped one stands anywhere" fail \
	"cargo test -p tokenfuse-core --lib -- --exact secretbroker::tests::a_path_scoped_secret_anywhere_else_is_refused" \
	"$(py 'edit("crates/core/src/secretbroker.rs", "&& paths.iter().any(|p| match meta_key(p) {", "&& paths.iter().any(|p| true || match meta_key(p) {")')" \
	"a_path_scoped_secret_anywhere_else_is_refused ... FAILED"

run_case "secret: a dotted key is two members" fail \
	"cargo test -p tokenfuse-core --lib -- --exact secretbroker::tests::a_path_scoped_secret_anywhere_else_is_refused" \
	"$(py 'edit("crates/core/src/secretbroker.rs", "None => p.split(\x27.\x27).eq(path.iter().map(|c| &**c)),", "None => *p == path.join(\".\"),")')" \
	"a_path_scoped_secret_anywhere_else_is_refused ... FAILED"

run_case "secret: a path-scoped one is part of a longer string" fail \
	"cargo test -p tokenfuse-core --lib -- --exact secretbroker::tests::a_path_scoped_secret_is_never_part_of_a_longer_string" \
	"$(py 'edit("crates/core/src/secretbroker.rs", "w.strip_suffix(CLOSE)) == Some(name)", "w.strip_suffix(CLOSE)).map_or(true, |_| true)")')" \
	"a_path_scoped_secret_is_never_part_of_a_longer_string ... FAILED"

run_case "secret: an args clause takes any name" fail \
	"cargo test -p tokenfuse-core --lib -- --exact secretbroker::tests::an_args_clause_that_names_no_argument_refuses_the_spec" \
	"$(py 'edit("crates/core/src/secretbroker.rs", "values.iter().find(|p| !is_argument_path(p))", "values.iter().find(|p| !is_argument_path(p) && p.is_empty())")')" \
	"an_args_clause_that_names_no_argument_refuses_the_spec ... FAILED"

run_case "secret: an args clause alone counts as a scope" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact agent_tokens_startup::a_governed_broker_refuses_to_start_with_an_args_only_rule" \
	"$(py 'edit("crates/core/src/secretbroker.rs", ".is_none_or(|r| r.agents.is_none() && r.tools.is_none())", ".is_none_or(|r| r.agents.is_none() && r.tools.is_none() && r.args.is_none())")')" \
	"a_governed_broker_refuses_to_start_with_an_args_only_rule ... FAILED"

run_case "secret: governed starts with an unscoped one" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact agent_tokens_startup::a_governed_broker_refuses_to_start_with_an_unscoped_secret" \
	"$(py 'edit("crates/gateway/src/defaults.rs", "return Ok(profile.is_governed());", "return Ok(profile.is_governed() && value.is_some());")')" \
	"a_governed_broker_refuses_to_start_with_an_unscoped_secret ... FAILED"

# --- invariant 166: the Converse door forwards what it judged to the model it priced ---
#
# Not a script gate: held by cargo test, through the real router, a real HttpProvider and a
# stand-in for Bedrock that answers with recorded bytes. Each case plants one fault that
# would be silent on the money or on the policy, and requires the test named for it to go
# red. In order: the settlement reads only the first metadata; the default maxTokens is
# not what the reservation covers; the caller's bytes go on instead of the canonical body;
# the decoded bytes of a text document are never scanned; a streamed tool call reaches the
# agent before the policy decides (released early, never held, held only at its opening
# frame); the refusal frame names no price and is not told it, and is built with a wrong
# checksum; a frame that fails its checksum is passed on; two run ids are accepted as one;
# an ARN of another region is accepted; the id as sent reaches the price and the policy; a
# SigV4 caller is not refused; the provider key travels over plain http or is echoed to
# the caller; the semantic cache serves this wire; the proof is checked against the wrong
# path. Then the faults of the review of the first pull request: an s3Location allowed, an
# unclassified member inert, the additional-fields allowlist open to an output limit, the
# priority tier allowed, cache tokens added into the input count, the upstream path taken
# from the caller, a model id decoded twice, an unknown stream member read as text or
# opening no call, InvokeModel served, a refusal without its type or with the wrong one,
# the wire inferred from the URL, a caller's maxTokens replaced, a reason left out of the
# message, SigV4A accepted, a caller's own tool use marked as the provider's. Every needle
# names the test that must fail, so a fault that breaks something else is WRONG REASON and
# not a pass. The first nineteen follow the order of docs/29 section 11; docs/29 section 14
# names the faults of section 11 that have no case and why.
# --- invariant 169: Bedrock Guardrails on the Converse door, named mutants (T3) ---
run_case "guardrail: its charge is not reserved before the call" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::the_guardrail_is_reserved_before_the_call_and_refused_when_it_does_not_fit" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    let estimate = estimate.saturating_add(meter.as_ref().map_or(Microusd::ZERO, |m| m.reserve()));\n", "    let estimate = estimate;\n")')" \
	"the_guardrail_is_reserved_before_the_call_and_refused_when_it_does_not_fit ... FAILED"

run_case "guardrail: the settlement leaves it out of the budget" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_answered_call_settles_tokens_and_guardrail_units_from_the_trace" \
	"$(py 'edit("crates/gateway/src/settle.rs", "let total = actual.saturating_add(guard.map_or(Microusd::ZERO, |g| g.cost));", "let total = actual;")')" \
	"an_answered_call_settles_tokens_and_guardrail_units_from_the_trace ... FAILED"

run_case "guardrail: a refused call is charged for it" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_bedrock_refusal_charges_no_guardrail" \
	"$(py 'edit("crates/gateway/src/settle.rs", "            .filter(|_| unmeasured_is_estimate)\n", "            .filter(|_| true)\n")')" \
	"a_bedrock_refusal_charges_no_guardrail ... FAILED"

run_case "guardrail: a blocked input is charged the token estimate" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_blocked_input_costs_only_the_guardrail_and_has_its_own_row" \
	"$(py 'edit("crates/gateway/src/settle.rs", "if guard.is_some_and(|g| g.input_blocked) {", "if false && guard.is_some_and(|g| g.input_blocked) {")')" \
	"a_blocked_input_costs_only_the_guardrail_and_has_its_own_row ... FAILED"

run_case "guardrail: an unreadable trace settles at what was read, down to zero" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_missing_or_unreadable_trace_settles_the_guardrail_at_its_reservation" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "cost: Microusd(self.reserve.0.max(partial.map_or(0, |(c, _)| c))),", "cost: Microusd(partial.map_or(0, |(c, _)| c)),")')" \
	"a_missing_or_unreadable_trace_settles_the_guardrail_at_its_reservation ... FAILED"

run_case "guardrail: a tool call alone is charged the reservation" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_answer_of_tool_use_alone_settles_at_the_units_the_trace_names" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "|| seen.nothing_to_judge();", "|| (false && seen.nothing_to_judge());")')" \
	"an_answer_of_tool_use_alone_settles_at_the_units_the_trace_names ... FAILED"

run_case "guardrail: text beside a tool call is left out of the estimate" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "self.wrote_tool_use && !self.wrote_other && self.stopped_for_tool", "self.wrote_tool_use && (!self.wrote_other || true) && self.stopped_for_tool")')" \
	"an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated ... FAILED"

run_case "guardrail: an answer of no block at all counts as tool use" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "self.wrote_tool_use && !self.wrote_other && self.stopped_for_tool", "(self.wrote_tool_use || true) && !self.wrote_other && self.stopped_for_tool")')" \
	"an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated ... FAILED"

run_case "guardrail: a tool call that did not end the answer counts as the whole of it" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "self.wrote_tool_use && !self.wrote_other && self.stopped_for_tool", "self.wrote_tool_use && !self.wrote_other && (self.stopped_for_tool || true)")')" \
	"an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated ... FAILED"

run_case "guardrail: a block with more than a tool call counts as tool use" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "b.len() == 1 && b.contains_key(\"toolUse\")", "b.contains_key(\"toolUse\")")')" \
	"an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated ... FAILED"

run_case "guardrail: a stream event nobody knows is passed over" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "_ => seen.wrote_other = true,", "_ => {}")')" \
	"an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated ... FAILED"

run_case "guardrail: a stream delta that is not tool use is passed over" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "Some(\"contentBlockDelta\") => seen.wrote_in(&frame.payload, \"delta\"),", "Some(\"contentBlockDelta\") => {}")')" \
	"an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated ... FAILED"

run_case "guardrail: a stream block that starts as something else is passed over" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "Some(\"contentBlockStart\") => seen.wrote_in(&frame.payload, \"start\"),", "Some(\"contentBlockStart\") => {}")')" \
	"an_answer_with_more_than_tool_use_and_no_output_assessment_is_estimated ... FAILED"

run_case "guardrail: the trace reaches a caller who did not ask for it" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::the_trace_reaches_only_a_caller_who_asked_for_it" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "if self.strip && v.as_object_mut().is_some_and(remove_guardrail_trace) {\n            return", "if false && v.as_object_mut().is_some_and(remove_guardrail_trace) {\n            return")')" \
	"the_trace_reaches_only_a_caller_who_asked_for_it ... FAILED"

run_case "guardrail: a callers other version is accepted" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_callers_own_guardrail_pair_must_match_the_operators" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "|| text(\"guardrailVersion\") != Some(self.version.as_str())", "|| false")')" \
	"a_callers_own_guardrail_pair_must_match_the_operators ... FAILED"

run_case "guardrail: guardContent narrows what it reads" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::guard_content_is_refused_with_a_guardrail_on_unless_the_operator_allows_it" \
	"$(py 'edit("crates/gateway/src/converse.rs", "if !g.allow_guard_content {", "if false && !g.allow_guard_content {")')" \
	"guard_content_is_refused_with_a_guardrail_on_unless_the_operator_allows_it ... FAILED"

run_case "guardrail: DRAFT is accepted as a version" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::the_guardrail_settings_refuse_to_start_on_anything_but_an_id_and_a_numeric_version" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", ".filter(|(id, v)| is_identifier(id) && is_numeric_version(v));", ".filter(|(id, v)| is_identifier(id) && (is_numeric_version(v) || !v.is_empty()));")')" \
	"the_guardrail_settings_refuse_to_start_on_anything_but_an_id_and_a_numeric_version ... FAILED"

run_case "guardrail: the output ceiling is counted in tokens, not characters" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::the_reservation_counts_what_the_guardrail_reads_and_the_output_ceiling_in_characters" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "let output = max_tokens.saturating_mul(crate::estimate::CHARS_PER_TOKEN);", "let output = max_tokens;")')" \
	"the_reservation_counts_what_the_guardrail_reads_and_the_output_ceiling_in_characters ... FAILED"

run_case "guardrail: a caller who asks is given the trace without the operator" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_caller_who_asks_for_the_trace_is_not_given_it_unless_the_operator_allows" \
	"$(py 'edit("crates/gateway/src/converse.rs", "g.check_caller(own, stream)?.filter(|_| g.allow_trace);", "g.check_caller(own, stream)?;")')" \
	"a_caller_who_asks_for_the_trace_is_not_given_it_unless_the_operator_allows ... FAILED"

run_case "guardrail: a trace member nobody priced is passed over" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_missing_or_unreadable_trace_settles_the_guardrail_at_its_reservation" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "let mut whole = known && !inputs.is_empty();", "let mut whole = known || !inputs.is_empty();")')" \
	"a_missing_or_unreadable_trace_settles_the_guardrail_at_its_reservation ... FAILED"

run_case "guardrail: reasoning units with no policy count are priced as one" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_missing_or_unreadable_trace_settles_the_guardrail_at_its_reservation" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "if reasoning > 0 && policies == 0 {", "if reasoning > 0 && policies == u64::MAX as i64 {")')" \
	"a_missing_or_unreadable_trace_settles_the_guardrail_at_its_reservation ... FAILED"

run_case "guardrail: raw response fields pass with a guardrail on" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::raw_fields_of_the_models_answer_are_refused_with_a_guardrail_on" \
	"$(py 'edit("crates/gateway/src/converse.rs", "if guardrail.is_some() && !pointers.is_empty() {", "if guardrail.is_none() && !pointers.is_empty() {")')" \
	"raw_fields_of_the_models_answer_are_refused_with_a_guardrail_on ... FAILED"

# --- invariant 170: session identity and requestMetadata, named mutants (T3) ---
run_case "identity: a run session is held under the agent alone" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::each_run_has_its_own_session_named_for_the_run_and_its_source_identity" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "let key = format!(\"{run_id}\\n{agent_id}\");", "let key = agent_id.to_string();")')" \
	"each_run_has_its_own_session_named_for_the_run_and_its_source_identity ... FAILED"

run_case "identity: a run session is served to another agent" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::a_run_session_is_never_served_to_another_agent" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "let key = format!(\"{run_id}\\n{agent_id}\");", "let key = run_id.to_string();")')" \
	"a_run_session_is_never_served_to_another_agent ... FAILED"

run_case "identity: a refused run session falls back to the shared one" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::a_run_session_sts_refuses_never_falls_back_to_a_shared_one" \
	"$(py 'edit("crates/gateway/src/provider.rs", "let creds = role.credentials_for_run(agent_id, run_id).await;", "let creds = match role.credentials_for_run(agent_id, run_id).await { Err(_) => role.credentials_for(&crate::awsauth::session_name(agent_id)).await, ok => ok };")')" \
	"a_run_session_sts_refuses_never_falls_back_to_a_shared_one ... FAILED"

run_case "identity: a name too long is cut instead of refused" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::a_name_sts_would_not_take_is_refused_and_never_cut" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "    if !valid_session_name(run_id) {\n", "    let cut: String = run_id.chars().take(64).collect();\n    let run_id: &str = &cut;\n    if !valid_session_name(run_id) {\n")')" \
	"a_name_sts_would_not_take_is_refused_and_never_cut ... FAILED"

run_case "identity: the caller overrides our key" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::the_gateways_request_metadata_is_all_there_is_and_the_callers_is_dropped" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "    let mut meta = serde_json::Map::new();\n    let mut omitted = 0;", "    let mut meta = obj.get(\"requestMetadata\").and_then(|m| m.as_object()).cloned().unwrap_or_default();\n    let mut omitted = 0;"); edit("crates/gateway/src/awsauth.rs", "            meta.insert(key.to_string(), value.into());", "            meta.entry(key.to_string()).or_insert(value.into());")')" \
	"the_gateways_request_metadata_is_all_there_is_and_the_callers_is_dropped ... FAILED"

# --- invariants 169 and 170: the review of the guardrail door, named mutants (T3) ---
run_case "refusal: a refused call leaves its estimate on the team" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::a_refused_call_leaves_nothing_on_the_unit" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    if conv.is_some() && st.provider.signs_per_agent() {\n", "    let _ = st.units.reserve_unchecked(&unit, estimate, now_millis());\n    if conv.is_some() && st.provider.signs_per_agent() {\n")')" \
	"a_refused_call_leaves_nothing_on_the_unit ... FAILED"

run_case "guardrail: an answer stopped on the way out is free of tokens" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_answer_stopped_on_the_way_out_is_charged_for_its_tokens" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "seen.intervened && seen.input_tokens == Some(0) && seen.output_tokens == Some(0);", "seen.intervened && seen.input_tokens != Some(u64::MAX);")')" \
	"an_answer_stopped_on_the_way_out_is_charged_for_its_tokens ... FAILED"

run_case "guardrail: zero usage with no intervention is free" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::zero_token_usage_without_an_intervention_is_not_free" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "seen.intervened && seen.input_tokens == Some(0)", "seen.input_tokens == Some(0)")')" \
	"zero_token_usage_without_an_intervention_is_not_free ... FAILED"

run_case "guardrail: a stream frame keeps its trace" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_trace_on_any_stream_frame_is_taken_out_and_the_frame_keeps_its_type" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "if self.strip && v.as_object_mut().is_some_and(remove_guardrail_trace) {\n                let kind", "if false && v.as_object_mut().is_some_and(remove_guardrail_trace) {\n                let kind")')" \
	"a_trace_on_any_stream_frame_is_taken_out_and_the_frame_keeps_its_type ... FAILED"

run_case "guardrail: a stripped frame loses its type" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_trace_on_any_stream_frame_is_taken_out_and_the_frame_keeps_its_type" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "let kind = kind.unwrap_or(\"metadata\");", "let kind = \"metadata\";")')" \
	"a_trace_on_any_stream_frame_is_taken_out_and_the_frame_keeps_its_type ... FAILED"

run_case "guardrail: an unreadable metadata frame is relayed" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_metadata_frame_that_cannot_be_read_is_not_relayed" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "if !(self.strip && kind == Some(\"metadata\")) {", "if true {")')" \
	"a_metadata_frame_that_cannot_be_read_is_not_relayed ... FAILED"

run_case "guardrail: a second trace replaces the first" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_second_trace_in_a_stream_is_added_to_the_first" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "held.saturating_add(cost)", "held.min(0).saturating_add(cost)")')" \
	"a_second_trace_in_a_stream_is_added_to_the_first ... FAILED"

run_case "guardrail: a setting that is not text reads as unset" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_guardrail_setting_that_is_not_text_refuses_to_start" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "Some(Err(_)) => Err(format!(\"{name} is not UTF-8 text\")),", "Some(Err(_)) => Ok::<_, String>(None),")')" \
	"a_guardrail_setting_that_is_not_text_refuses_to_start ... FAILED"

run_case "identity: a setting that is not text reads as unset" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_guardrail_setting_that_is_not_text_refuses_to_start" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "v.map(|v| v.to_string_lossy().into_owned())", "v.and_then(|v| v.into_string().ok())")')" \
	"a_guardrail_setting_that_is_not_text_refuses_to_start ... FAILED"

run_case "guardrail: its prices carry another day" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::the_guardrail_prices_say_the_day_they_were_read" \
	"$(py 'edit("crates/gateway/src/guardrail.rs", "pub const PRICES_AS_OF: &str = \"2026-12-23\";", "pub const PRICES_AS_OF: &str = \"2026-01-01\";")')" \
	"the_guardrail_prices_say_the_day_they_were_read ... FAILED"

run_case "guardrail: an intervention cannot be told in the trace" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_answer_stopped_on_the_way_out_is_charged_for_its_tokens" \
	"$(py 'edit("crates/gateway/src/settle.rs", "} else if g.intervened {", "} else if false && g.intervened {")')" \
	"an_answer_stopped_on_the_way_out_is_charged_for_its_tokens ... FAILED"

run_case "guardrail: the export calls a stopped call estimated" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact focusexport::tests::a_guardrail_row_is_settled_unless_its_figure_is_the_reservation" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "GUARDRAIL | GUARDRAIL_INTERVENED => false,", "GUARDRAIL => false,\n        GUARDRAIL_INTERVENED => true,")')" \
	"a_guardrail_row_is_settled_unless_its_figure_is_the_reservation ... FAILED"

run_case "guardrail: the key history counts a stopped call twice" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact keysreport::tests::history_fold_computes_counts_and_first_last_seen_per_key" \
	"$(py 'edit("crates/gateway/src/keysreport.rs", "\x27guardrail_intervened\x27, ", "")')" \
	"history_fold_computes_counts_and_first_last_seen_per_key ... FAILED"

run_case "cloud: a sites count takes a guardrail row as a call" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::a_guardrail_row_counts_no_call_in_any_rollup" \
	"$(py 'edit("crates/cloud/src/store.rs", "gacc.calls += counts;", "gacc.calls += 1;")')" \
	"a_guardrail_row_counts_no_call_in_any_rollup ... FAILED"

run_case "cloud: the team month counts a guardrail row as a call" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::a_guardrail_row_counts_no_call_in_any_rollup" \
	"$(py 'edit("crates/cloud/src/store.rs", " acc.calls += counts;", " acc.calls += 1;")')" \
	"a_guardrail_row_counts_no_call_in_any_rollup ... FAILED"

run_case "cloud: the day counts a guardrail row as a call" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::a_guardrail_row_counts_no_call_in_any_rollup" \
	"$(py 'edit("crates/cloud/src/store.rs", "d.calls += counts;", "d.calls += 1;")')" \
	"a_guardrail_row_counts_no_call_in_any_rollup ... FAILED"

run_case "cloud: the series counts a guardrail row as a call" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::a_guardrail_row_counts_no_call_in_any_rollup" \
	"$(py 'edit("crates/cloud/src/store.rs", "b.calls += u64::from(s.call);", "b.calls += u64::from(s.call || true);")')" \
	"a_guardrail_row_counts_no_call_in_any_rollup ... FAILED"

run_case "cloud: a guardrail row is the runs last decision" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::a_guardrail_row_counts_no_call_in_any_rollup" \
	"$(py 'edit("crates/cloud/src/store.rs", "if !is_cost_only_decision(&r.decision)\n                            && r.ts_millis", "if true\n                            && r.ts_millis")')" \
	"a_guardrail_row_counts_no_call_in_any_rollup ... FAILED"

run_case "cloud: the model loses the guardrails charge" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::a_guardrail_row_counts_no_call_in_any_rollup" \
	"$(py 'edit("crates/cloud/src/store.rs", "if is_cost_only_decision(&r.decision) && !r.model.is_empty() {", "if false && is_cost_only_decision(&r.decision) && !r.model.is_empty() {")')" \
	"a_guardrail_row_counts_no_call_in_any_rollup ... FAILED"

run_case "cloud: the model counts a guardrail row as a call" fail \
	"cargo test -p tokenfuse-cloud --lib -- --exact store::tests::a_guardrail_row_counts_no_call_in_any_rollup" \
	"$(py 'edit("crates/cloud/src/store.rs", "r.cost_microusd.max(0), 0);", "r.cost_microusd.max(0), 1);")')" \
	"a_guardrail_row_counts_no_call_in_any_rollup ... FAILED"

run_case "identity: first calls of a run each ask sts" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::first_calls_of_one_run_made_together_ask_sts_once" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "let _turn = flight.lock().await;", "let _turn = flight;")')" \
	"first_calls_of_one_run_made_together_ask_sts_once ... FAILED"

run_case "identity: a refusal by sts is asked again at once" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::a_refusal_by_sts_is_held_for_a_few_seconds" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "if now < *until {", "if false && now < *until {")')" \
	"a_refusal_by_sts_is_held_for_a_few_seconds ... FAILED"

# --- invariant 167: a role session per agent on the Converse door, named mutants (T3) ---

run_case "per-agent: every agent signs under one shared session" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::two_agents_behind_one_gateway_sign_as_two_principals" \
	"$(py 'edit("crates/gateway/src/provider.rs", "let session = crate::awsauth::session_name(agent_id);", "let session = crate::awsauth::session_name(\"agent://shared\");")')" \
	"two_agents_behind_one_gateway_sign_as_two_principals ... FAILED"

run_case "per-agent: the door sends a per-agent call unsigned" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::two_agents_behind_one_gateway_sign_as_two_principals" \
	"$(py 'edit("crates/gateway/src/proxy.rs", ".send_at_as(&path, &agent_id, &session_run, headers, body)\n", ".send_at(&path, headers, body)\n")')" \
	"two_agents_behind_one_gateway_sign_as_two_principals ... FAILED"

run_case "per-agent: a call that names no agent is not refused at the door" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::a_call_that_names_no_agent_is_refused_before_anything_is_reserved_or_sent" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    if agent_id.trim().is_empty() {\n        return Some(\n", "    if agent_id.trim().is_empty() && false {\n        return Some(\n")')" \
	"a_call_that_names_no_agent_is_refused_before_anything_is_reserved_or_sent ... FAILED"

run_case "per-agent: an agent named only by a header is signed for" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::an_agent_named_only_by_a_header_is_never_signed_for" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "if token_admitted || (strict == StrictMode::Enforce && key_names_its_agents) {", "if token_admitted || strict == StrictMode::Enforce || key_names_its_agents || !agent_id.is_empty() {")')" \
	"an_agent_named_only_by_a_header_is_never_signed_for ... FAILED"

run_case "per-agent: the caller's requestMetadata agent is kept" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact awsauth::tests::request_metadata_carries_the_gateways_agent_and_team" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "    meta.insert(\n        \"agent\".to_string(),\n        serde_json::Value::String(metadata_value(agent_id)),\n    );", "    meta.entry(\"agent\".to_string())\n        .or_insert(serde_json::Value::String(metadata_value(agent_id)));")')" \
	"request_metadata_carries_the_gateways_agent_and_team ... FAILED"

run_case "per-agent: an agent's session is asked of STS on every call" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact bedrock_per_agent_principal::an_agents_session_is_held_and_not_asked_for_again" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", ".filter(|h| h.until > now.saturating_add(REFRESH_MARGIN_SECS))", ".filter(|h| false && h.until > now.saturating_add(REFRESH_MARGIN_SECS))")')" \
	"an_agents_session_is_held_and_not_asked_for_again ... FAILED"

run_case "per-agent: a key file is accepted beside the per-agent role" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact awsauth::tests::the_mode_is_closed_by_default_and_every_fault_refuses" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "    if key_file_set {", "    if false && key_file_set {")')" \
	"the_mode_is_closed_by_default_and_every_fault_refuses ... FAILED"

run_case "per-agent: the session token is sent but not signed" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact awsauth::tests::a_session_credential_signs_its_token_and_sends_it" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "        headers.push((\"x-amz-security-token\".to_string(), t.to_string()));", "        let _ = t;")')" \
	"a_session_credential_signs_its_token_and_sends_it ... FAILED"

run_case "per-agent: the model id path is signed encoded once" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact awsauth::tests::the_model_ids_colon_is_signed_encoded_twice" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "    uri_encode(url.path(), true)\n}", "    url.path().to_string()\n}")')" \
	"the_model_ids_colon_is_signed_encoded_twice ... FAILED"

run_case "per-agent: two agent ids map to one session name" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact awsauth::tests::an_agent_id_becomes_a_readable_session_name" \
	"$(py 'edit("crates/gateway/src/awsauth.rs", "            b\x27/\x27 => out.push(\x27+\x27),", "            b\x27/\x27 | b\x27+\x27 => out.push(\x27+\x27),")')" \
	"an_agent_id_becomes_a_readable_session_name ... FAILED"

run_case "converse: the settlement ignores the last metadata" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::usage_is_the_largest_metadata_in_the_stream" \
	"$(py 'edit("crates/gateway/src/provider.rs", "        if let Some(u) = crate::converse::event_usage(kind, &payload) {\n            self.seen_usage = true;", "        if let Some(u) = crate::converse::event_usage(kind, &payload).filter(|_| !self.seen_usage) {\n            self.seen_usage = true;")')" \
	"usage_is_the_largest_metadata_in_the_stream ... FAILED"

run_case "converse: the default maxTokens is not reserved" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::a_call_with_no_max_tokens_is_forwarded_with_the_gateways_and_reserved_for_it" \
	"$(py 'edit("crates/gateway/src/converse.rs", "(default, Some(default))", "(1024, Some(default))")')" \
	"a_call_with_no_max_tokens_is_forwarded_with_the_gateways_and_reserved_for_it ... FAILED"

run_case "converse: the caller's bytes are forwarded, not the canonical body" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_call_with_no_max_tokens_is_forwarded_with_the_gateways_and_reserved_for_it" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    *body = Bytes::from(checked.body);\n    call.max_tokens_added", "    let _ = checked.body;\n    call.max_tokens_added")')" \
	"a_call_with_no_max_tokens_is_forwarded_with_the_gateways_and_reserved_for_it ... FAILED"

run_case "converse: the text of a document is not scanned by DLP" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_secret_in_any_text_member_is_found_whatever_its_json_spelling" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "Some(call) => std::mem::take(&mut call.beside),", "Some(call) => {\n                call.beside.texts.clear();\n                std::mem::take(&mut call.beside)\n            }")')" \
	"a_secret_in_any_text_member_is_found_whatever_its_json_spelling ... FAILED"

run_case "converse: a streamed tool call is released before the policy decides" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_streamed_tool_call_denied_by_taint_becomes_an_exception_frame" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "                    yield Bytes::from(if converse {\n                        crate::streamgate::refusal_frame(", "                    yield Bytes::from(held.held.clone());\n                    yield Bytes::from(if converse {\n                        crate::streamgate::refusal_frame(")')" \
	"a_streamed_tool_call_denied_by_taint_becomes_an_exception_frame ... FAILED"

run_case "converse: the frame hold is never engaged" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_streamed_tool_call_denied_by_taint_becomes_an_exception_frame" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "            crate::streamgate::ToolCallHold::new_frames()\n        } else {", "            crate::streamgate::ToolCallHold::new()\n        } else {")')" \
	"a_streamed_tool_call_denied_by_taint_becomes_an_exception_frame ... FAILED"

run_case "converse: only the frame that opened the call is held" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_streamed_tool_call_denied_by_taint_becomes_an_exception_frame" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "            if self.holding || opens_tool {\n                self.holding = true;\n                self.held.extend_from_slice(&frame.raw);", "            if opens_tool {\n                self.holding = true;\n                self.held.extend_from_slice(&frame.raw);")')" \
	"a_streamed_tool_call_denied_by_taint_becomes_an_exception_frame ... FAILED"

run_case "converse: the refusal frame names no price" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::a_refusal_frame_is_one_verified_exception_that_names_the_price_it_was_charged" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", ".map(|c| format!(\", cost_usd {:.6}\", c.as_usd()))", ".map(|_c| String::new())")')" \
	"a_refusal_frame_is_one_verified_exception_that_names_the_price_it_was_charged ... FAILED"

run_case "converse: the streamed refusal is not told what the call cost" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_streamed_tool_call_denied_by_taint_becomes_an_exception_frame" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "crate::streamgate::refusal_frame(&ev_run_id, &reason, charged)", "crate::streamgate::refusal_frame(&ev_run_id, &reason, charged.filter(|_| false))")')" \
	"a_streamed_tool_call_denied_by_taint_becomes_an_exception_frame ... FAILED"

run_case "converse: the refusal frame is built with a wrong checksum" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::a_refusal_frame_is_one_verified_exception_that_names_the_price_it_was_charged" \
	"$(py 'edit("crates/gateway/src/eventstream.rs", "    let message_crc = crc32fast::hash(&out);", "    let message_crc = crc32fast::hash(&out) ^ 1;")')" \
	"a_refusal_frame_is_one_verified_exception_that_names_the_price_it_was_charged ... FAILED"

run_case "converse: a frame that fails its message checksum is passed through" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_frame_that_fails_its_crc_ends_the_stream_and_is_never_forwarded" \
	"$(py 'edit("crates/gateway/src/eventstream.rs", "    if crc32fast::hash(&buf[..total - TRAILER]) != be32(&buf[total - TRAILER..total]) {", "    if false && crc32fast::hash(&buf[..total - TRAILER]) != be32(&buf[total - TRAILER..total]) {")')" \
	"a_frame_that_fails_its_crc_ends_the_stream_and_is_never_forwarded ... FAILED"

run_case "converse: a path and a header naming two runs are accepted" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::a_run_id_in_the_path_and_a_different_one_in_the_header_are_refused" \
	"$(py 'edit("crates/gateway/src/converse.rs", "        (Some(p), Some(h)) if p != h => Err(", "        (Some(p), Some(h)) if false && p != h => Err(")')" \
	"a_run_id_in_the_path_and_a_different_one_in_the_header_are_refused ... FAILED"

run_case "converse: an ARN of another region is accepted" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::an_arn_of_another_region_or_a_wrong_account_is_refused" \
	"$(py 'edit("crates/gateway/src/converse.rs", "        if region != up {", "        if false && region != up {")')" \
	"an_arn_of_another_region_or_a_wrong_account_is_refused ... FAILED"

run_case "converse: the id as sent, not the canonical one, reaches the price and the policy" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::an_arn_a_profile_arn_and_the_bare_id_are_one_model_to_price_and_policy" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        model: canonical,\n        max_tokens: Some(checked.max_tokens),", "        model: call.route.model_id.clone(),\n        max_tokens: Some(checked.max_tokens),")')" \
	"an_arn_a_profile_arn_and_the_bare_id_are_one_model_to_price_and_policy ... FAILED"

run_case "converse: a SigV4 caller is not refused" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_sigv4_signed_call_is_refused_and_nothing_it_sent_is_forwarded" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        .any(|v| crate::converse::is_sigv4(v.to_str().ok()))", "        .any(|v| false && crate::converse::is_sigv4(v.to_str().ok()))")')" \
	"a_sigv4_signed_call_is_refused_and_nothing_it_sent_is_forwarded ... FAILED"

run_case "converse: the key goes over plain http to a host that is not loopback" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::the_provider_key_never_travels_over_plain_http_to_a_host_that_is_not_loopback" \
	"$(py 'edit("crates/gateway/src/provider.rs", "        if self.upstream_key.is_some() && !https_or_loopback(&self.endpoint) {", "        if false && self.upstream_key.is_some() && !https_or_loopback(&self.endpoint) {")')" \
	"the_provider_key_never_travels_over_plain_http_to_a_host_that_is_not_loopback ... FAILED"

run_case "converse: the gateway's own provider key is echoed to the caller" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::nothing_that_identifies_the_gateways_provider_key_reaches_the_caller" \
	"$(py 'edit("crates/gateway/src/provider.rs", "        let mut relay_headers = Vec::new();\n        if converse {", "        let mut relay_headers = Vec::new();\n        if let Some(key) = &self.upstream_key {\n            let (n, v) = key.header();\n            relay_headers.push((n.to_string(), v));\n        }\n        if converse {")')" \
	"nothing_that_identifies_the_gateways_provider_key_reaches_the_caller ... FAILED"

run_case "converse: the semantic cache serves this wire" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_cached_answer_is_never_served_on_this_wire" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        && wire != Wire::Converse\n        && st.cache.mode()", "        && st.cache.mode()")')" \
	"a_cached_answer_is_never_served_on_this_wire ... FAILED"

run_case "converse: the proof is checked against another door's path" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_dpop_bound_agent_token_works_on_this_door_and_a_missing_or_wrong_proof_is_refused" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "|c| c.path.clone());", "|c| { let _ = &c.path; wire.route_path().to_string() });")')" \
	"a_dpop_bound_agent_token_works_on_this_door_and_a_missing_or_wrong_proof_is_refused ... FAILED"

run_case "converse: the upstream path is the caller's raw path" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::the_run_id_may_ride_in_the_endpoint_path" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "let path = crate::converse::upstream_path(call.route.operation, &parsed.model);", "let path = call.path.clone();")')" \
	"the_run_id_may_ride_in_the_endpoint_path ... FAILED"

run_case "converse: the model id is decoded twice" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::double_encoding_is_refused" \
	"$(py 'edit("crates/gateway/src/converse.rs", "    if model_id.contains(\x27%\x27) {", "    if model_id.contains(\x27\\u{1}\x27) {")')" \
	"double_encoding_is_refused ... FAILED"

run_case "converse: a caller's own maxTokens is replaced by the default" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::a_callers_own_max_tokens_is_never_changed" \
	"$(py 'edit("crates/gateway/src/converse.rs", "        Some(n) => (n, None),", "        Some(_) => (default, Some(default)),")')" \
	"a_callers_own_max_tokens_is_never_changed ... FAILED"

run_case "converse: an unclassified member is inert" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::a_member_the_table_does_not_name_is_refused" \
	"$(py 'edit("crates/gateway/src/converse.rs", "        \x22citationsContent\x22 => need_object(v, &p).map(|_| ()),\n        _ => Err(not_served(&p)),", "        \x22citationsContent\x22 => need_object(v, &p).map(|_| ()),\n        _ => Ok(()),")')" \
	"a_member_the_table_does_not_name_is_refused ... FAILED"

run_case "converse: an s3Location source is allowed" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::any_s3_location_is_refused_with_every_rule_off" \
	"$(py 'edit("crates/gateway/src/converse.rs", "    if source.contains_key(\x22s3Location\x22) {", "    if source.contains_key(\x22s3Location-never\x22) {"); edit("crates/gateway/src/converse.rs", "    closed(s, &sp, &[\x22bytes\x22])?;", "    closed(s, &sp, &[\x22bytes\x22, \x22s3Location\x22])?;")')" \
	"any_s3_location_is_refused_with_every_rule_off ... FAILED"

run_case "converse: the additionalModelRequestFields allowlist lets an output limit through" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::an_output_limit_tools_or_a_prompt_cannot_ride_in_the_additional_fields" \
	"$(py 'edit("crates/gateway/src/converse.rs", "            \x22top_k\x22 | \x22topK\x22 => {", "            \x22top_k\x22 | \x22topK\x22 | \x22max_tokens\x22 | \x22maxTokens\x22 => {")')" \
	"an_output_limit_tools_or_a_prompt_cannot_ride_in_the_additional_fields ... FAILED"

run_case "converse: the json of a tool result is left out of the view" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::a_json_tool_result_is_in_the_view_as_its_text" \
	"$(py 'edit("crates/gateway/src/converse.rs", "                        if k == \x22json\x22 {\n                            content.push(text_block(&x.to_string()));", "                        if k == \x22json\x22 {\n                            let _ = &x;")')" \
	"a_json_tool_result_is_in_the_view_as_its_text ... FAILED"

run_case "converse: cache tokens are added into the input count" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::cache_tokens_are_never_added_into_the_input_count" \
	"$(py 'edit("crates/gateway/src/converse.rs", "        input_tokens,\n        output_tokens: output.unwrap_or(0).max(left_over),", "        input_tokens: input_tokens + cache_read + cache_write,\n        output_tokens: output.unwrap_or(0).max(left_over),")')" \
	"cache_tokens_are_never_added_into_the_input_count ... FAILED"

run_case "converse: an unknown member of a stream start is read as text" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::an_unknown_member_in_start_opens_an_unnamed_call" \
	"$(py 'edit("crates/gateway/src/converse.rs", "                Some(_) => json!({\x22type\x22: \x22tool_use\x22, \x22id\x22: \x22\x22, \x22name\x22: \x22\x22, \x22input\x22: {}}),", "                Some(_) => json!({\x22type\x22: \x22text\x22, \x22text\x22: \x22\x22}),")')" \
	"an_unknown_member_in_start_opens_an_unnamed_call ... FAILED"

run_case "converse: an unknown member of a stream delta opens no call" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::an_unknown_member_in_delta_opens_an_unnamed_call_with_its_text_as_input" \
	"$(py 'edit("crates/gateway/src/converse.rs", "                out.insert(0, unnamed_call_start(&ix));", "                let _ = &ix;")')" \
	"an_unknown_member_in_delta_opens_an_unnamed_call_with_its_text_as_input ... FAILED"

run_case "converse: InvokeModel is served through the door" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::other_bedrock_operations_are_recognised_by_name" \
	"$(py 'edit("crates/gateway/src/converse.rs", "        \x22invoke\x22 => return Ok(out_of_scope(\x22InvokeModel\x22)),", "        \x22invoke\x22 => Operation::Converse,")')" \
	"other_bedrock_operations_are_recognised_by_name ... FAILED"

run_case "converse: a refusal loses its error type" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_run_that_cannot_afford_the_call_is_stopped_before_bedrock" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        let dressed = crate::converse::dress_refusal(status, &bytes);", "        let mut dressed = crate::converse::dress_refusal(status, &bytes);\n        dressed.error_type = \x22\x22;")')" \
	"a_run_that_cannot_afford_the_call_is_stopped_before_bedrock ... FAILED"

run_case "converse: a budget refusal is a ThrottlingException" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::every_refusal_status_gets_a_modelled_error_type" \
	"$(py 'edit("crates/gateway/src/converse.rs", "        402 => \x22ServiceQuotaExceededException\x22,", "        402 => \x22ThrottlingException\x22,")')" \
	"every_refusal_status_gets_a_modelled_error_type ... FAILED"

run_case "converse: the priority tier is allowed" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::a_price_changing_tier_is_refused" \
	"$(py 'edit("crates/gateway/src/converse.rs", "        Some(\x22priority\x22 | \x22reserved\x22) => Err(bad(\n            &tp,\n            \x22is a price-changing tier this door does not serve at the list price\x22,\n        )),", "        Some(\x22priority\x22 | \x22reserved\x22) => Ok(()),")')" \
	"a_price_changing_tier_is_refused ... FAILED"

run_case "converse: the wire is inferred from a Bedrock upstream URL" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact wire::tests::a_bedrock_upstream_url_alone_never_makes_the_converse_wire" \
	"$(py 'edit("crates/gateway/src/wire.rs", "            Some(u) if u.contains(\x22/chat/completions\x22) => Wire::OpenAi,", "            Some(u) if u.contains(\x22/chat/completions\x22) => Wire::OpenAi,\n            Some(u) if u.contains(\x22bedrock-runtime\x22) => Wire::Converse,")')" \
	"a_bedrock_upstream_url_alone_never_makes_the_converse_wire ... FAILED"

run_case "converse: the stream keeps relaying after a frame fails its checksum" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_frame_that_fails_its_crc_ends_the_stream_and_is_never_forwarded" \
	"$(py 'edit("crates/gateway/src/provider.rs", "if let Some(e) = failed {", "if let Some(e) = failed.filter(|_| false) {")')" \
	"a_frame_that_fails_its_crc_ends_the_stream_and_is_never_forwarded ... FAILED"

run_case "converse: a refusal's reason is left out of the message" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::every_body_the_pipeline_produces_reaches_the_message_with_its_reason" \
	"$(py 'edit("crates/gateway/src/converse.rs", "            match (named(\x22/error/type\x22), named(\x22/error/reason\x22)) {", "            match (named(\x22/error/type\x22), named(\x22/error/reason-never\x22)) {")')" \
	"every_body_the_pipeline_produces_reaches_the_message_with_its_reason ... FAILED"

run_case "converse: an unknown block of a buffered answer is read as text" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::an_answer_block_the_reading_does_not_know_is_judged_as_a_call_with_no_name" \
	"$(py 'edit("crates/gateway/src/converse.rs", "                if KNOWN_BLOCK_MEMBERS.contains(&k.as_str()) {", "                if true || KNOWN_BLOCK_MEMBERS.contains(&k.as_str()) {")')" \
	"an_answer_block_the_reading_does_not_know_is_judged_as_a_call_with_no_name ... FAILED"

run_case "converse: a caller marks its own tool use as one the provider ran" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::a_caller_cannot_mark_a_tool_use_in_its_history_as_one_the_provider_ran" \
	"$(py 'edit("crates/gateway/src/converse.rs", "    closed(o, p, &[\x22toolUseId\x22, \x22name\x22, \x22input\x22])?;", "    closed(o, p, &[\x22toolUseId\x22, \x22name\x22, \x22input\x22, \x22type\x22])?;")')" \
	"a_caller_cannot_mark_a_tool_use_in_its_history_as_one_the_provider_ran ... FAILED"

run_case "converse: a SigV4A signature is not refused" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::sigv4_and_sigv4a_signatures_are_both_recognised" \
	"$(py 'edit("crates/gateway/src/converse.rs", "        scheme.eq_ignore_ascii_case(\x22AWS4-HMAC-SHA256\x22)\n            || scheme.eq_ignore_ascii_case(\x22AWS4-ECDSA-P256-SHA256\x22)", "        scheme.eq_ignore_ascii_case(\x22AWS4-HMAC-SHA256\x22)")')" \
	"sigv4_and_sigv4a_signatures_are_both_recognised ... FAILED"

# --- a silent peer: invariant 187 ----------------------------------------------
#
# A wait taken away is planted as one a thousand times longer: the parameter stays used,
# so the plant compiles, and every one of these tests bounds its own wait.
run_case "silent peer: a name lookup with no limit" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_name_that_never_resolves_ends_the_call_at_the_connect_limit" \
	"$(py 'edit("crates/gateway/src/tls.rs", "\n        .connect_timeout(CONNECT_LIMIT)\n", "\n")')" \
	"a_name_that_never_resolves_ends_the_call_at_the_connect_limit ... FAILED"

run_case "silent peer: an upstream waited for without end" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_tool_call_the_upstream_never_answers_says_it_may_have_run" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "tokio::time::timeout(wait, forward.body(payload).send())", "tokio::time::timeout(wait * 1000, forward.body(payload).send())")')" \
	"a_tool_call_the_upstream_never_answers_says_it_may_have_run ... FAILED"

run_case "silent peer: a body waited for without end" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_upstream_that_goes_silent_inside_its_answer_is_given_up_on" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "tokio::time::timeout(wait, upstream.chunk())", "tokio::time::timeout(wait * 1000, upstream.chunk())")')" \
	"an_upstream_that_goes_silent_inside_its_answer_is_given_up_on ... FAILED"

run_case "silent peer: the silence clock is not started again by a piece" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_upstream_that_keeps_sending_is_not_cut" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    let mut body = Vec::new();\n    loop {\n        // Asked", "    let mut body = Vec::new();\n    let deadline = deadline.min(tokio::time::Instant::now() + limits.upstream_silence);\n    loop {\n        // Asked")')" \
	"an_upstream_that_keeps_sending_is_not_cut ... FAILED"

run_case "silent peer: an upstream that drips is never cut" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_upstream_that_drips_for_ever_is_cut_at_the_total_limit" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "now.checked_add(self.upstream_total)", "now.checked_add(self.upstream_total * 1000)")')" \
	"an_upstream_that_drips_for_ever_is_cut_at_the_total_limit ... FAILED"

run_case "silent peer: an answer of any size is held" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_answer_over_the_byte_cap_is_refused_and_one_at_the_cap_is_not" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if body.len() + part.len() > limits.upstream_body {", "if false && body.len() + part.len() > limits.upstream_body {")')" \
	"an_answer_over_the_byte_cap_is_refused_and_one_at_the_cap_is_not ... FAILED"

run_case "silent peer: an answer at the byte cap is refused" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_answer_over_the_byte_cap_is_refused_and_one_at_the_cap_is_not" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if body.len() + part.len() > limits.upstream_body {", "if body.len() + part.len() >= limits.upstream_body {")')" \
	"an_answer_over_the_byte_cap_is_refused_and_one_at_the_cap_is_not ... FAILED"

run_case "silent peer: a stream left open holds the answer it has given" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_answer_that_is_here_is_the_answer_though_its_stream_stays_open" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if upstream_reply(content_type, &body, id).is_ok() {", "if false && upstream_reply(content_type, &body, id).is_ok() {")')" \
	"an_answer_that_is_here_is_the_answer_though_its_stream_stays_open ... FAILED"

run_case "silent peer: a stream is left at an event that is not the answer" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_answer_that_is_here_is_the_answer_though_its_stream_stays_open" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if upstream_reply(content_type, &body, id).is_ok() {", "if true || upstream_reply(content_type, &body, id).is_ok() {")')" \
	"an_answer_that_is_here_is_the_answer_though_its_stream_stays_open ... FAILED"

run_case "silent peer: a line that ends in two bytes ends an event" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact mcpbroker::tests::the_answer_found_piece_by_piece_is_the_one_the_whole_stream_holds" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "let second_half = b == b\x27\\n\x27 && self.after_cr;", "let second_half = false && b == b\x27\\n\x27 && self.after_cr;")')" \
	"the_answer_found_piece_by_piece_is_the_one_the_whole_stream_holds ... FAILED"

run_case "silent peer: a silent tool call is not said to have an unknown outcome" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_tool_call_the_upstream_never_answers_says_it_may_have_run" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    if !lost.may_have_run(method) {", "    if true || !lost.may_have_run(method) {")')" \
	"a_tool_call_the_upstream_never_answers_says_it_may_have_run ... FAILED"

run_case "silent peer: a silent listing is said to have run a tool" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_listing_the_upstream_never_answers_does_not_say_something_ran" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "        method == \x22tools/call\x22 && !matches!", "        (true || method == \x22tools/call\x22) && !matches!")')" \
	"a_listing_the_upstream_never_answers_does_not_say_something_ran ... FAILED"

run_case "silent peer: a call that never left is said to have run" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_call_that_never_left_does_not_say_it_may_have_run" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "!matches!(self, Lost::Unreached(_))", "(true || !matches!(self, Lost::Unreached(_)))")')" \
	"a_call_that_never_left_does_not_say_it_may_have_run ... FAILED"

run_case "silent peer: a call lost on the wire reads as never sent" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_call_lost_after_it_was_sent_says_it_may_have_run" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "let unreached = e.is_connect() || e.is_builder();", "let unreached = true || e.is_connect() || e.is_builder();")')" \
	"a_call_lost_after_it_was_sent_says_it_may_have_run ... FAILED"

run_case "silent peer: the agent is told to repeat a call that may have run" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_approved_call_that_got_no_answer_is_not_told_to_repeat" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "\x22kind\x22: \x22outcome_unknown\x22, \x22may_have_run\x22: true }", "\x22kind\x22: \x22outcome_unknown\x22, \x22may_have_run\x22: true, \x22retry\x22: \x22same_call\x22 }")')" \
	"an_approved_call_that_got_no_answer_is_not_told_to_repeat ... FAILED"

run_case "silent peer: the agent reads the URL a send failed on" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::no_failure_shows_the_key_in_an_upstreams_url" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "let what = format!(\x22upstream error: {}\x22, e.without_url());", "let what = format!(\x22upstream error: {e}\x22);")')" \
	"no_failure_shows_the_key_in_an_upstreams_url ... FAILED"

run_case "silent peer: the agent reads the URL that answered an error" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::no_failure_shows_the_key_in_an_upstreams_url" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "let refused = format!(\x22upstream error: {}\x22, e.without_url());", "let refused = format!(\x22upstream error: {e}\x22);")')" \
	"no_failure_shows_the_key_in_an_upstreams_url ... FAILED"

run_case "silent peer: the record holds the upstream's whole URL" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::no_failure_shows_the_key_in_an_upstreams_url" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "\x22upstream\x22: crate::peer::shown_url(upstream),\n            \x22decision\x22: decision_str", "\x22upstream\x22: upstream,\n            \x22decision\x22: decision_str")')" \
	"no_failure_shows_the_key_in_an_upstreams_url ... FAILED"

run_case "silent peer: the log of a lost call holds the upstream's URL" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact security_switches_startup::a_key_in_an_upstreams_url_reaches_no_log_answer_or_record" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "        log_lost(&tool, &method, &upstream_target(ctx, &upstream_url), &lost);", "        log_lost(&tool, &method, &upstream_url, &lost);")')" \
	"a_key_in_an_upstreams_url_reaches_no_log_answer_or_record ... FAILED"

run_case "silent peer: the broker's first line holds the upstream's URL" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact security_switches_startup::a_key_in_an_upstreams_url_reaches_no_log_answer_or_record" \
	"$(py 'edit("crates/gateway/src/main.rs", "        upstream = %tokenfuse_gateway::peer::shown_url(&upstream),\n        \x22mcp credential-broker listening\x22", "        %upstream,\n        \x22mcp credential-broker listening\x22")')" \
	"a_key_in_an_upstreams_url_reaches_no_log_answer_or_record ... FAILED"

run_case "silent peer: a shown address keeps its query" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact peer::tests::a_shown_address_never_holds_a_credential" \
	"$(py 'edit("crates/gateway/src/peer.rs", "            u.set_query(None);\n", "")')" \
	"a_shown_address_never_holds_a_credential ... FAILED"

run_case "silent peer: a shown address keeps its password" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact peer::tests::a_shown_address_never_holds_a_credential" \
	"$(py 'edit("crates/gateway/src/peer.rs", " || u.set_password(None).is_err()", "")')" \
	"a_shown_address_never_holds_a_credential ... FAILED"

run_case "silent peer: an address that does not parse is shown whole" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact peer::tests::a_shown_address_never_holds_a_credential" \
	"$(py 'edit("crates/gateway/src/peer.rs", "        _ if url.contains(", "        _ if false && url.contains(")')" \
	"a_shown_address_never_holds_a_credential ... FAILED"

run_case "silent peer: a key poll's log holds its URL" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact keysfeed::tests::a_failed_key_poll_logs_no_credential_of_its_url" \
	"$(py 'edit("crates/gateway/src/keysfeed.rs", "                    url = %crate::peer::shown_url(&url),", "                    url = %url,")')" \
	"a_failed_key_poll_logs_no_credential_of_its_url ... FAILED"

run_case "silent peer: a revocation poll's log holds its URL" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact revocations::tests::a_failed_revocation_poll_logs_no_credential_of_its_url" \
	"$(py 'edit("crates/gateway/src/revocations.rs", "tracing::warn!(url = %crate::peer::shown_url(&url), age_secs", "tracing::warn!(url = %url, age_secs")')" \
	"a_failed_revocation_poll_logs_no_credential_of_its_url ... FAILED"

run_case "silent peer: a peer's answer is read past its cap" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact peer::tests::an_endless_answer_is_read_no_further_than_its_cap" \
	"$(py 'edit("crates/gateway/src/peer.rs", "if body.len() + piece.len() > cap {", "if false && body.len() + piece.len() > cap {")')" \
	"an_endless_answer_is_read_no_further_than_its_cap ... FAILED"

run_case "silent peer: a key set of any size is read" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact keysfeed::tests::a_key_set_is_read_no_further_than_its_cap" \
	"$(py 'edit("crates/gateway/src/keysfeed.rs", "read_capped(res, MAX_KEYSET_BYTES, limit)", "read_capped(res, MAX_KEYSET_BYTES * 8, limit)")')" \
	"a_key_set_is_read_no_further_than_its_cap ... FAILED"

run_case "silent peer: a revocation answer of any size is read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_revocation_answer_is_read_no_further_than_its_cap" \
	"$(py 'edit("crates/gateway/src/revocations.rs", "read_capped(res, MAX_SNAPSHOT_BYTES, limit)", "read_capped(res, MAX_SNAPSHOT_BYTES * 8, limit)")')" \
	"a_revocation_answer_is_read_no_further_than_its_cap ... FAILED"

run_case "silent peer: the taint gateway waited for without end" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_silent_taint_gateway_leaves_the_call_to_the_failmode" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "        st.limits.gateway_answer,", "        st.limits.gateway_answer * 1000,")')" \
	"a_silent_taint_gateway_leaves_the_call_to_the_failmode ... FAILED"

run_case "silent peer: a withheld answer reads as a call that never ran" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_answer_withheld_by_a_silent_label_gateway_says_the_call_has_run" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "&format!(\x22{msg}; the call has run and its answer is withheld\x22)", "&msg")')" \
	"an_answer_withheld_by_a_silent_label_gateway_says_the_call_has_run ... FAILED"

run_case "slow client: a request's head waited for without end" fail \
	"cargo test -p tokenfuse-inbound --lib -- --exact tests::a_connection_that_does_not_finish_a_head_is_ended" \
	"$(py 'edit("crates/inbound/src/lib.rs", ".header_read_timeout(limits.head)", ".header_read_timeout(limits.head * 1000)")')" \
	"a_connection_that_does_not_finish_a_head_is_ended ... FAILED"

run_case "slow client: a request's body waited for without end" fail \
	"cargo test -p tokenfuse-inbound --lib -- --exact tests::a_body_that_does_not_end_in_time_is_answered_408" \
	"$(py 'edit("crates/inbound/src/lib.rs", "tokio::time::sleep(limit)", "tokio::time::sleep(limit * 1000)")')" \
	"a_body_that_does_not_end_in_time_is_answered_408 ... FAILED"

run_case "slow client: an answer nobody takes is kept without end" fail \
	"cargo test -p tokenfuse-inbound --lib -- --exact tests::a_client_that_takes_nothing_of_its_answer_is_given_up_on" \
	"$(py 'edit("crates/inbound/src/lib.rs", "tokio::time::sleep(patience)", "tokio::time::sleep(patience * 1000)")')" \
	"a_client_that_takes_nothing_of_its_answer_is_given_up_on ... FAILED"

run_case "silent peer: a decision of any size is read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_endless_decision_is_no_decision" \
	"$(py 'edit("crates/gateway/src/wardryx.rs", "        let bytes = crate::peer::read_capped(resp, ANSWER_MAX_BYTES, timeout)\n            .await\n            .map_err(WardryxError::Transport)?;\n        let wire: DecideWireResponse", "        let bytes = crate::peer::read_capped(resp, usize::MAX, timeout)\n            .await\n            .map_err(WardryxError::Transport)?;\n        let wire: DecideWireResponse")')" \
	"an_endless_decision_is_no_decision ... FAILED"

run_case "broker ceiling: any number of calls at once" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_call_over_the_limit_is_refused_before_the_policy_or_the_upstream_hears_of_it" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "Semaphore::new(state.limits.calls)", "Semaphore::new(1000)")')" \
	"a_call_over_the_limit_is_refused_before_the_policy_or_the_upstream_hears_of_it ... FAILED"

run_case "broker ceiling: a place is free before its answer has gone out" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_place_is_kept_until_the_client_has_taken_the_answer" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    http_answer(out, &ctx.principal, slot, st.limits.client_takes)", "    drop(slot);\n    http_answer(out, &ctx.principal, (), st.limits.client_takes)")')" \
	"a_place_is_kept_until_the_client_has_taken_the_answer ... FAILED"

run_case "held question: a user who said no is asked again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_user_who_declines_or_cancels_ends_the_call" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if brought.refused && method", "if !brought.refused && method")')" \
	"a_user_who_declines_or_cancels_ends_the_call ... FAILED"

run_case "held question: our entry is forwarded to the upstream" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_repeat_is_judged_as_any_call_and_our_keys_go_no_further" \
	"$(py 'edit("crates/gateway/src/heldinput.rs", "responses.remove(KEY)", "responses.get(KEY).cloned()")')" \
	"a_repeat_is_judged_as_any_call_and_our_keys_go_no_further ... FAILED"

run_case "held question: asked where a repeat would not open the call" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_held_call_with_one_condition_missing_is_answered_as_before" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "                                    && ctx.approval_token.is_none()\n", "")')" \
	"a_held_call_with_one_condition_missing_is_answered_as_before ... FAILED"

run_case "held question: an id with a path makes an address" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::hostile_input_never_opens_a_call_or_shapes_an_address" \
	"$(py 'edit("crates/gateway/src/heldinput.rs", "approval_id.bytes().all(word)", "approval_id.bytes().any(word)")')" \
	"hostile_input_never_opens_a_call_or_shapes_an_address ... FAILED"

run_case "slow client: an answer nobody takes over HTTP/2 keeps its place" fail \
	"cargo test -p tokenfuse-inbound --lib -- --exact tests::an_http2_stream_whose_client_takes_nothing_gives_its_answer_up" \
	"$(py 'edit("crates/inbound/src/lib.rs", "            if now == last {", "            if now == last && idle.is_zero() {")')" \
	"an_http2_stream_whose_client_takes_nothing_gives_its_answer_up ... FAILED"

run_case "slow client: a queued piece keeps the whole answer in memory" fail \
	"cargo test -p tokenfuse-inbound --lib -- --exact tests::a_piece_that_is_queued_does_not_keep_the_answer_in_memory" \
	"$(py 'edit("crates/inbound/src/lib.rs", "Bytes::copy_from_slice(&rest.split_to(n))", "rest.split_to(n)")')" \
	"a_piece_that_is_queued_does_not_keep_the_answer_in_memory ... FAILED"

run_case "slow client: a connection that never says its version is kept" fail \
	"cargo test -p tokenfuse-inbound --lib -- --exact tests::a_connection_that_does_not_finish_a_head_is_ended" \
	"$(py 'edit("crates/inbound/src/lib.rs", "tokio::time::sleep(limits.head)", "tokio::time::sleep(limits.head * 1000)")')" \
	"a_connection_that_does_not_finish_a_head_is_ended ... FAILED"

run_case "slow client: a late body is answered as a broken one" fail \
	"cargo test -p tokenfuse-inbound --lib -- --exact tests::a_body_that_does_not_end_in_time_is_answered_408" \
	"$(py 'edit("crates/inbound/src/lib.rs", "self.late.store(true, Ordering::Relaxed)", "self.late.store(false, Ordering::Relaxed)")')" \
	"a_body_that_does_not_end_in_time_is_answered_408 ... FAILED"

run_case "broker ceiling: a place is kept for a client that takes nothing" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_http2_client_that_takes_no_answer_gives_its_place_back" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "slot, st.limits.client_takes)", "slot, st.limits.client_takes * 1000)")')" \
	"an_http2_client_that_takes_no_answer_gives_its_place_back ... FAILED"

run_case "held question: a client that accepted is asked again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_held_call_with_one_condition_missing_is_answered_as_before" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "                                    && !brought.asked\n", "")')" \
	"a_held_call_with_one_condition_missing_is_answered_as_before ... FAILED"

run_case "held question: asked in the middle of the upstream's own round" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_held_call_with_one_condition_missing_is_answered_as_before" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "                                    && !brought.of_others\n", "")')" \
	"a_held_call_with_one_condition_missing_is_answered_as_before ... FAILED"

run_case "held question: a notification is asked" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_held_call_with_one_condition_missing_is_answered_as_before" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "                                    && !out.notification;", ";")')" \
	"a_held_call_with_one_condition_missing_is_answered_as_before ... FAILED"

run_case "held question: an older revision is asked" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_held_call_with_one_condition_missing_is_answered_as_before" \
	"$(py 'edit("crates/gateway/src/heldinput.rs", "v >= SINCE", "v >= \"2000-01-01\"")')" \
	"a_held_call_with_one_condition_missing_is_answered_as_before ... FAILED"

run_case "held question: any word about addresses is a yes" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact heldinput::tests::a_client_that_did_not_say_it_can_be_asked_is_not" \
	"$(py 'edit("crates/gateway/src/heldinput.rs", ".is_some_and(Value::is_object);", ".is_some();")')" \
	"a_client_that_did_not_say_it_can_be_asked_is_not ... FAILED"

run_case "held question: our state is forwarded to the upstream" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_repeat_is_judged_as_any_call_and_our_keys_go_no_further" \
	"$(py 'edit("crates/gateway/src/heldinput.rs", ".is_some_and(is_ours) {", ".is_some_and(|s| is_ours(s) && s.is_null()) {")')" \
	"a_repeat_is_judged_as_any_call_and_our_keys_go_no_further ... FAILED"

run_case "held question: an upstream speaks under our key" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::an_upstream_that_uses_our_names_is_not_relayed" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "let uses_ours = crate::heldinput::uses_ours(&out);", "let uses_ours = crate::heldinput::uses_ours(&Value::Null);")')" \
	"an_upstream_that_uses_our_names_is_not_relayed ... FAILED"

run_case "broker outcome: a call that got no answer leaves no word" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::every_way_to_get_no_answer_is_one_unknown_outcome" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "                call.lost();\n            } else {", "                call.over();\n            } else {")')" \
	"every_way_to_get_no_answer_is_one_unknown_outcome ... FAILED"

run_case "broker outcome: a call that got no answer is said twice" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::every_way_to_get_no_answer_is_one_unknown_outcome" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "        state.over = true;\n        if !state.sent {", "        state.over = caller_left;\n        if !state.sent {")')" \
	"every_way_to_get_no_answer_is_one_unknown_outcome ... FAILED"

run_case "broker outcome: a call that reached nobody is said to have run" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::an_answer_a_refusal_and_a_call_that_reached_nobody_have_no_outcome" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "            if lost.may_have_run(&method) {", "            if !lost.may_have_run(&method) || lost.may_have_run(&method) {")')" \
	"an_answer_a_refusal_and_a_call_that_reached_nobody_have_no_outcome ... FAILED"

run_case "broker outcome: an answered call is abandoned" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::an_answer_a_refusal_and_a_call_that_reached_nobody_have_no_outcome" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "        self.call.state().over = true;", "        self.call.state().over = false;")')" \
	"an_answer_a_refusal_and_a_call_that_reached_nobody_have_no_outcome ... FAILED"

run_case "broker outcome: a caller that left leaves no word" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_caller_that_disconnects_leaves_one_abandoned_outcome" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "        self.call.end(true);", "        self.over();")')" \
	"a_caller_that_disconnects_leaves_one_abandoned_outcome ... FAILED"

run_case "broker outcome: the records of a call do not share its id" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::the_records_of_one_call_are_the_specs_and_share_an_id" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "            \x22call_id\x22: call_id,\n            \x22tool\x22: shown_tool(tool),\n            \x22upstream\x22: crate::peer::shown_url(upstream),\n            \x22decision\x22: decision_str,", "            \x22call_id\x22: call_id.len(),\n            \x22tool\x22: shown_tool(tool),\n            \x22upstream\x22: crate::peer::shown_url(upstream),\n            \x22decision\x22: decision_str,")')" \
	"the_records_of_one_call_are_the_specs_and_share_an_id ... FAILED"

run_case "broker outcome: a caller cancels a call of another credential" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::nobody_cancels_a_call_that_is_not_theirs" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "            principal: ctx.principal.clone(),", "            principal: String::new(),")')" \
	"nobody_cancels_a_call_that_is_not_theirs ... FAILED"

run_case "broker outcome: a caller cancels a call of another session" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::nobody_cancels_a_call_that_is_not_theirs" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "            session: ctx.session.as_ref().map(", "            session: ctx.session.as_ref().filter(|_| false).map(")')" \
	"nobody_cancels_a_call_that_is_not_theirs ... FAILED"

run_case "broker outcome: one of two calls with one name is picked" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_cancel_that_could_mean_two_calls_cancels_neither" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "            one.filter(|_| waiting.is_empty())", "            one")')" \
	"a_cancel_that_could_mean_two_calls_cancels_neither ... FAILED"

run_case "broker outcome: a caller nobody can tell apart cancels" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_cancel_that_could_mean_two_calls_cancels_neither" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "(ctx.run_id.is_none() && ctx.session.is_none())", "(false && ctx.session.is_none())")')" \
	"a_cancel_that_could_mean_two_calls_cancels_neither ... FAILED"

run_case "broker outcome: a call cancelled before it left is sent" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_call_cancelled_while_it_is_judged_is_never_sent" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "        if state.taken_back.is_some() {\n            state.over", "        if false && state.taken_back.is_some() {\n            state.over")')" \
	"a_call_cancelled_while_it_is_judged_is_never_sent ... FAILED"

run_case "broker outcome: a cancelled call keeps its place" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_cancelled_call_with_no_answer_is_abandoned_soon_after" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "sleep_until(at + grace)", "sleep_until(at + grace * 1000)")')" \
	"a_cancelled_call_with_no_answer_is_abandoned_soon_after ... FAILED"

run_case "broker outcome: a call that is over stays in memory" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact brokeredcall::tests::a_call_that_is_over_is_not_kept" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "                same.retain(|c| !Arc::ptr_eq(c, &self.call));", "                same.retain(|c| !Arc::ptr_eq(c, &self.call) || !c.record.tool.is_empty());")')" \
	"a_call_that_is_over_is_not_kept ... FAILED"

run_case "broker outcome: a caller cancels a call of another agent" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::nobody_cancels_a_call_that_is_not_theirs" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "            agent: ctx.agent_id.clone(),", "            agent: None,")')" \
	"nobody_cancels_a_call_that_is_not_theirs ... FAILED"

run_case "broker outcome: a caller cancels a call of another run" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::nobody_cancels_a_call_that_is_not_theirs" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "            run: ctx.run_id.clone(),", "            run: None,")')" \
	"nobody_cancels_a_call_that_is_not_theirs ... FAILED"

run_case "broker outcome: a caller cancels a call for another person" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::nobody_cancels_a_call_that_is_not_theirs" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "            on_behalf_of: ctx.on_behalf_of.clone(),", "            on_behalf_of: Vec::new(),")')" \
	"nobody_cancels_a_call_that_is_not_theirs ... FAILED"

run_case "broker outcome: a caller cancels a call to another server" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::nobody_cancels_a_call_that_is_not_theirs" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "            upstream: upstream_url.to_string(),", "            upstream: upstream_url[..0].to_string(),")')" \
	"nobody_cancels_a_call_that_is_not_theirs ... FAILED"

run_case "broker outcome: an id as long as a body is kept" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::an_id_over_the_cap_names_nothing_and_a_tool_name_is_cut_alike_in_every_record" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "id.len() > KEPT_MAX", "id.len() > KEPT_MAX << 20")')" \
	"an_id_over_the_cap_names_nothing_and_a_tool_name_is_cut_alike_in_every_record ... FAILED"

run_case "broker outcome: a tool name as long as a body is kept" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::an_id_over_the_cap_names_nothing_and_a_tool_name_is_cut_alike_in_every_record" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "floor_char_boundary(KEPT_MAX)", "floor_char_boundary(KEPT_MAX << 20)")')" \
	"an_id_over_the_cap_names_nothing_and_a_tool_name_is_cut_alike_in_every_record ... FAILED"

run_case "broker outcome: a tool name writes a line of the log" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_tool_name_writes_no_line_of_the_log" \
	"$(py 'edit("crates/gateway/src/brokeredcall.rs", "info!(\n            tool = %quoted(&self.record.tool),", "info!(\n            tool = %self.record.tool,")')" \
	"a_tool_name_writes_no_line_of_the_log ... FAILED"

run_case "broker door: a stranger's body is read first" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_stranger_is_refused_with_its_body_unread_and_takes_no_place" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    let (uri, headers) = (req.uri().clone(), req.headers().clone());\n", "    let (uri, headers) = (req.uri().clone(), req.headers().clone());\n    let (parts, body) = req.into_parts();\n    let body = axum::body::to_bytes(body, 1 << 24).await.unwrap_or_default();\n    let req = Request::from_parts(parts, body.into());\n")')" \
	"a_stranger_is_refused_with_its_body_unread_and_takes_no_place ... FAILED"

run_case "broker door: a call over the limit is read to the end" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_call_over_the_limit_is_not_read_to_the_end" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    let req = if slot.is_some() {", "    let req = if slot.is_some() || slot.is_none() {")')" \
	"a_call_over_the_limit_is_not_read_to_the_end ... FAILED"

run_case "broker door: a call that names no agent is refused by its key first" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_call_that_names_no_agent_is_refused_as_before_the_door_moved" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    if !method_decides {", "    if !method_decides || method_decides {")')" \
	"a_call_that_names_no_agent_is_refused_as_before_the_door_moved ... FAILED"

run_case "broker door: a body that stops coming keeps its place" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_body_that_stops_coming_gives_its_place_back_in_seconds" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    let (body, late) = tokenfuse_inbound::paced(body);", "    let (_, late) = tokenfuse_inbound::paced(axum::body::Body::empty());")')" \
	"a_body_that_stops_coming_gives_its_place_back_in_seconds ... FAILED"

run_case "broker door: a large body on a slow line is cut" fail \
	"cargo test -p tokenfuse-inbound --lib -- --exact tests::a_paced_body_is_cut_for_its_pace_and_never_for_its_size" \
	"$(py 'edit("crates/inbound/src/lib.rs", "u32::try_from(piece)", "u32::try_from(piece / 2)")')" \
	"a_paced_body_is_cut_for_its_pace_and_never_for_its_size ... FAILED"

run_case "broker door: a byte now and then keeps a place" fail \
	"cargo test -p tokenfuse-inbound --lib -- --exact tests::a_paced_body_is_cut_for_its_pace_and_never_for_its_size" \
	"$(py 'edit("crates/inbound/src/lib.rs", "reset(due);", "reset(due.max(Instant::now() + PACE_GRACE));")')" \
	"a_paced_body_is_cut_for_its_pace_and_never_for_its_size ... FAILED"

run_case "broker door: the body is read before the place is taken" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_body_that_stops_coming_gives_its_place_back_in_seconds" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    let slot = Arc::clone(slots).try_acquire_owned().ok();", "    let slot = (slots.available_permits() > 0).then_some(());"); edit("crates/gateway/src/mcpbroker.rs", "    let Some(slot) = slot else {", "    let Some(slot) = slot.and_then(|()| Arc::clone(slots).try_acquire_owned().ok()) else {")')" \
	"a_body_that_stops_coming_gives_its_place_back_in_seconds ... FAILED"

run_case "masking: a prompt that cannot be masked goes on" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::a_prompt_that_cannot_be_masked_is_refused_and_recorded" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "refused = Some(format!(\"{found} that could not be masked\"));", "let _ = found;")')" \
	"a_prompt_that_cannot_be_masked_is_refused_and_recorded ... FAILED"

run_case "masking: a PII block is not recorded" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::a_prompt_blocked_for_pii_is_recorded_as_one_blocked_for_a_secret" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "refused = Some(format!(\"{summary}{}\", in_a_file(&pii)));", "return dlp_block(&run_id, &format!(\"{summary}{}\", in_a_file(&pii)));")')" \
	"a_prompt_blocked_for_pii_is_recorded_as_one_blocked_for_a_secret ... FAILED"

run_case "masking: a card behind an escape is not looked for" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::a_masked_prompt_is_the_same_body_but_for_what_was_masked" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "let in_body = in_body.map(|f| f.pii);", "let in_body = in_body.map(|_| dlp::scan_pii(&String::from_utf8_lossy(body)));")')" \
	"a_masked_prompt_is_the_same_body_but_for_what_was_masked ... FAILED"

run_case "masking: arguments that cannot be masked are sent" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::a_call_whose_arguments_cannot_be_masked_is_not_made" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "can_mask.then(|| masked(text, false, people(st))).flatten()", "can_mask\n                .then(|| masked(text, false, people(st)).or_else(|| serde_json::from_str(text).ok()))\n                .flatten()")')" \
	"a_call_whose_arguments_cannot_be_masked_is_not_made ... FAILED"

run_case "masking: an answer that cannot be masked is shown" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::an_answer_that_cannot_be_masked_is_withheld_and_says_that_the_call_ran" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "let Some(clean) = masked(&text, !secrets.is_empty(), people) else {", "let Some(clean) = masked(&text, !secrets.is_empty(), people).or_else(|| Some(out.clone())) else {")')" \
	"an_answer_that_cannot_be_masked_is_withheld_and_says_that_the_call_ran ... FAILED"

run_case "masking: the id of a call is judged" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::the_id_of_a_call_is_never_masked_or_judged" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "Some(there) if *there == id => Some(there.take()),", "Some(there) if *there == id && there.is_null() => Some(there.take()),")')" \
	"the_id_of_a_call_is_never_masked_or_judged ... FAILED"

run_case "masking: a number is no argument" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::a_card_written_as_a_number_is_a_finding_when_pii_blocks" \
	"$(py 'edit("crates/core/src/taint.rs", "scan_json(&document, true, people)", "scan_json(&document, true, Some(people.into()).filter(|_| document.is_empty()).unwrap_or(People::Nobody))")')" \
	"a_card_written_as_a_number_is_a_finding_when_pii_blocks ... FAILED"

run_case "doors: a stranger's body is read first at the LLM doors" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact doors_before_the_body::a_stranger_is_refused_with_its_body_unread" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "async fn handle(wire: Wire, st: AppState, req: Request) -> Response {\n", "async fn handle(wire: Wire, st: AppState, req: Request) -> Response {\n    let (parts, body) = req.into_parts();\n    let body = axum::body::to_bytes(body, 1 << 24).await.unwrap_or_default();\n    let req = Request::from_parts(parts, Body::from(body));\n")')" \
	"a_stranger_is_refused_with_its_body_unread ... FAILED"

run_case "doors: a clearance reads its body before its key" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact doors_before_the_body::a_clearance_nobody_may_make_is_refused_with_its_body_unread" \
	"$(py 'edit("crates/gateway/src/declassify.rs", "pub async fn declassify(State(st): State<AppState>, req: Request) -> Response {\n", "pub async fn declassify(State(st): State<AppState>, req: Request) -> Response {\n    let (parts, body) = req.into_parts();\n    let body = axum::body::to_bytes(body, 1 << 24).await.unwrap_or_default();\n    let req = Request::from_parts(parts, axum::body::Body::from(body));\n")')" \
	"a_clearance_nobody_may_make_is_refused_with_its_body_unread ... FAILED"

run_case "doors: a body that stops coming keeps its place" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact doors_before_the_body::a_body_that_stops_coming_gives_its_place_back" \
	"$(py 'edit("crates/gateway/src/doorbody.rs", "    if !held {", "    if !held || true {")')" \
	"a_body_that_stops_coming_gives_its_place_back ... FAILED"

run_case "doors: an uncounted call is cut for its pace" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact doors_before_the_body::a_body_that_stops_coming_gives_its_place_back" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "crate::doorbody::whole(req, permit_slot.is_some())", "crate::doorbody::whole(req, true)")')" \
	"a_body_that_stops_coming_gives_its_place_back ... FAILED"

run_case "doors: the Cloud reads a stranger's body" fail \
	"cargo test -p tokenfuse-cloud --test it -- --exact doors_before_the_body::a_stranger_is_refused_with_its_body_unread" \
	"$(py 'edit("crates/cloud/src/http.rs", "            None => Err(AuthError::Unauthorized),\n        }\n    }\n\n    /// The body of a request", "            None => Ok(()),\n        }\n    }\n\n    /// The body of a request")')" \
	"a_stranger_is_refused_with_its_body_unread ... FAILED"

run_case "doors: the Cloud reads the body of a role that may not" fail \
	"cargo test -p tokenfuse-cloud --test it -- --exact doors_before_the_body::a_key_that_may_not_is_refused_with_its_body_unread" \
	"$(py 'edit("crates/cloud/src/http.rs", "return if role == \"admin\" || pushes {", "return if role == \"admin\" || pushes || role == \"viewer\" {")')" \
	"a_key_that_may_not_is_refused_with_its_body_unread ... FAILED"

run_case "policy away: a model call is told not to try again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact policy_plane_away::an_llm_call_says_whether_its_refusal_passes" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "\"retryable\": outcome.may_pass,", "\"retryable\": false,")')" \
	"an_llm_call_says_whether_its_refusal_passes ... FAILED"

run_case "policy away: a deny says that it passes" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact policy_plane_away::a_brokered_call_says_whether_its_refusal_passes" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "WardryxDecision::Deny if outcome.may_pass => {", "WardryxDecision::Deny if outcome.may_pass || !outcome.unreachable => {")')" \
	"a_brokered_call_says_whether_its_refusal_passes ... FAILED"

run_case "policy away: a wrong key says that it passes" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact policy_plane_away::an_llm_call_says_whether_its_refusal_passes" \
	"$(py 'edit("crates/gateway/src/peer.rs", "matches!(status, 408 | 429 | 500..=599)", "matches!(status, 400..=599)")')" \
	"an_llm_call_says_whether_its_refusal_passes ... FAILED"

run_case "policy away: a silent taint gate is a verdict" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact policy_plane_away::a_call_the_taint_gate_did_not_judge_says_whether_that_passes" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "            may_pass: unanswered.may_pass,", "            may_pass: unanswered.may_pass && false,")')" \
	"a_call_the_taint_gate_did_not_judge_says_whether_that_passes ... FAILED"

run_case "exit code: a query that failed exits 0" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact cli_exit_codes::a_report_that_failed_exits_non_zero_and_one_that_did_not_exits_0" \
	"$(py 'edit("crates/gateway/src/main.rs", "eprintln!(\"sql error: {e}\");\n                std::process::exit(1);", "eprintln!(\"sql error: {e}\");")')" \
	"a_report_that_failed_exits_non_zero_and_one_that_did_not_exits_0 ... FAILED"

run_case "exit code: damaged savings read as none" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact cli_exit_codes::a_trace_that_cannot_be_read_is_not_an_empty_one" \
	"$(py 'edit("crates/gateway/src/savingscli.rs", "load_trace(dir, None, None).await?.unwrap_or_default();", "load_trace(dir, None, None).await.unwrap_or_default().unwrap_or_default();")')" \
	"a_trace_that_cannot_be_read_is_not_an_empty_one ... FAILED"

run_case "exit code: a damaged file is not named" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact cli_exit_codes::a_trace_that_cannot_be_read_is_not_an_empty_one" \
	"$(py 'edit("crates/gateway/src/sqlq.rs", "            Ok(_) => continue,", "            Ok(_) | Err(_) if !file.is_empty() => continue,\n            Ok(_) => continue,")')" \
	"a_trace_that_cannot_be_read_is_not_an_empty_one ... FAILED"

run_case "exit code: an empty file is passed over" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact cli_exit_codes::a_trace_that_cannot_be_read_is_not_an_empty_one" \
	"$(py 'edit("crates/gateway/src/sqlq.rs", "about.is_file() && about.len() == 0", "about.is_file() && about.len() == 0 && file.to_string().is_empty()")')" \
	"a_trace_that_cannot_be_read_is_not_an_empty_one ... FAILED"

run_case "masking: a shadow door is silent about what it could not read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::what_a_scanner_cannot_read_is_let_through_in_shadow_mode_only" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "secrets.unread.or(pii.unread)", "secrets.unread.and(pii.unread)")')" \
	"what_a_scanner_cannot_read_is_let_through_in_shadow_mode_only ... FAILED"

run_case "masking: a shadow broker is silent about what it could not read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::what_a_scanner_cannot_read_is_let_through_in_shadow_mode_only" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if !unread.contains(&part) {", "if unread.contains(&part) {")')" \
	"what_a_scanner_cannot_read_is_let_through_in_shadow_mode_only ... FAILED"

run_case "masking: a reported secret keeps PII in a prompt" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::each_scanner_of_a_prompt_does_its_part_whatever_the_other_is_set_to" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "let mask_pii = pii.mode(st.dlp_pii) == DlpMode::Mask;", "let mask_pii = pii.mode(st.dlp_pii) == DlpMode::Mask && secrets.found.is_empty();")')" \
	"each_scanner_of_a_prompt_does_its_part_whatever_the_other_is_set_to ... FAILED"

run_case "masking: a reported secret lets a PII block through" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::each_scanner_of_a_prompt_does_its_part_whatever_the_other_is_set_to" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "let mode = pii.mode(st.dlp_pii);", "let mode = if secrets.found.is_empty() { pii.mode(st.dlp_pii) } else { DlpMode::Shadow };")')" \
	"each_scanner_of_a_prompt_does_its_part_whatever_the_other_is_set_to ... FAILED"

run_case "masking: a reported secret keeps PII in the arguments" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::each_scanner_of_the_arguments_does_its_part_whatever_the_other_is_set_to" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if !acted.is_empty() {", "if !acted.is_empty() && dlp::scan(text).is_empty() {")')" \
	"each_scanner_of_the_arguments_does_its_part_whatever_the_other_is_set_to ... FAILED"

run_case "masking: a reported secret stays in an answer" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::each_scanner_of_an_answer_does_its_part_whatever_the_other_is_set_to" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "let Some(clean) = masked(&text, !secrets.is_empty(), people) else {", "let Some(clean) = masked(&text, st.dlp == DlpMode::Block, people) else {")')" \
	"each_scanner_of_an_answer_does_its_part_whatever_the_other_is_set_to ... FAILED"

run_case "masking: raw text is masked by hand" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::nobody_masks_raw_text_by_hand" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "let clean = dlp::mask_json(text, secrets, people).ok()?;", "let clean = dlp::mask_json(&dlp::redact(text, &[]), secrets, people).ok()?;")')" \
	"nobody_masks_raw_text_by_hand ... FAILED"

run_case "masking: an excerpt is scanned without its document" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::nothing_hidden_is_quoted_wherever_the_edge_of_the_excerpt_falls" \
	"$(py 'edit("crates/core/src/injection.rs", "crate::dlp::redact(quoted, &local)", "crate::dlp::mask_text(quoted, !local.is_empty() || true, true)")')" \
	"nothing_hidden_is_quoted_wherever_the_edge_of_the_excerpt_falls ... FAILED"

run_case "masking: an excerpt is cut inside a card" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::a_card_that_a_secret_covers_in_part_is_never_quoted_in_part" \
	"$(py 'edit("crates/core/src/injection.rs", "last.end = last.end.max(f.end);", "last.end = last.end.max(f.start);")')" \
	"a_card_that_a_secret_covers_in_part_is_never_quoted_in_part ... FAILED"

run_case "exit code: a reader that panics is not caught" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact cli_exit_codes::a_trace_that_cannot_be_read_is_not_an_empty_one" \
	"$(py 'edit("crates/gateway/src/sqlq.rs", "Err(ended) => Err(ended.to_string()),", "Err(ended) => std::panic::resume_unwind(ended.into_panic()),")')" \
	"a_trace_that_cannot_be_read_is_not_an_empty_one ... FAILED"

run_case "masking: a shadow scanner is silent about a body nobody read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::a_prompt_that_is_not_one_json_document_is_let_through_in_shadow_mode_only" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "in_body.as_ref().err().copied()", "in_body.as_ref().err().copied().filter(|why| *why != dlp::CannotMask::NotJson)")')" \
	"a_prompt_that_is_not_one_json_document_is_let_through_in_shadow_mode_only ... FAILED"

run_case "masking: a body that is not UTF-8 is read as if it were" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::a_prompt_that_is_not_one_json_document_is_let_through_in_shadow_mode_only" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "onereading::parse(body)?", "onereading::parse(String::from_utf8_lossy(body).as_bytes())?")')" \
	"a_prompt_that_is_not_one_json_document_is_let_through_in_shadow_mode_only ... FAILED"

run_case "unread body: it goes on where it can be stopped" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_body_it_cannot_read::it_is_refused_where_what_a_call_says_can_stop_it" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        if stops {\n", "        if stops && wire == Wire::Converse {\n")')" \
	"it_is_refused_where_what_a_call_says_can_stop_it ... FAILED"

run_case "unread body: only what the scanner refuses counts" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_body_it_cannot_read::it_is_refused_where_what_a_call_says_can_stop_it" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "                unread = Some(why);\n", "                unread = serde_json::from_slice::<serde::de::IgnoredAny>(&body).err().map(|_| why);\n")')" \
	"it_is_refused_where_what_a_call_says_can_stop_it ... FAILED"

run_case "unread body: the budget does not mind it" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_body_it_cannot_read::it_is_refused_where_what_a_call_says_can_stop_it" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    st.policy.mode == Mode::Enforce\n        || stops(st.dlp)\n", "    stops(st.dlp)\n")')" \
	"it_is_refused_where_what_a_call_says_can_stop_it ... FAILED"

run_case "unread body: the firewall does not mind it" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_body_it_cannot_read::it_is_refused_where_what_a_call_says_can_stop_it" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        || st.firewall.mode == FirewallMode::Enforce\n        || st.wardryx", "        || st.wardryx")')" \
	"it_is_refused_where_what_a_call_says_can_stop_it ... FAILED"

run_case "unread body: Wardryx does not mind it" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_body_it_cannot_read::it_is_refused_where_what_a_call_says_can_stop_it" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        || st.wardryx.mode == WardryxMode::Enforce\n        // A loaded", "        // A loaded")')" \
	"it_is_refused_where_what_a_call_says_can_stop_it ... FAILED"

run_case "unread body: a loaded policy does not mind it" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_body_it_cannot_read::it_is_refused_where_what_a_call_says_can_stop_it" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        || st.wasm.is_some()\n}", "}")')" \
	"it_is_refused_where_what_a_call_says_can_stop_it ... FAILED"

run_case "unread body: it goes on in silence" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_body_it_cannot_read::it_goes_on_as_it_came_where_nothing_stops_a_call_and_the_answer_says_so" \
	"$(py 'edit("crates/gateway/src/proxy.rs", ".chain(unread_note) {", ".chain(unread_note.filter(|note| note.is_empty())) {")')" \
	"it_goes_on_as_it_came_where_nothing_stops_a_call_and_the_answer_says_so ... FAILED"

run_case "unread body: the cache answers it" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_body_it_cannot_read::it_is_never_answered_from_the_cache" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        && unread.is_none()\n        && cache_eligible(&request)", "        && cache_eligible(&request)")')" \
	"it_is_never_answered_from_the_cache ... FAILED"

run_case "masking: JSON nested too deep is read as text" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::what_a_scanner_cannot_read_is_let_through_in_shadow_mode_only" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "in_body.as_ref().err().copied()", "in_body.as_ref().err().copied().filter(|why| *why != dlp::CannotMask::TooDeep)")')" \
	"what_a_scanner_cannot_read_is_let_through_in_shadow_mode_only ... FAILED"

run_case "masking: JSON with too many parts is read as text" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::what_has_too_many_parts_is_let_through_in_shadow_mode_only" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "in_body.as_ref().err().copied()", "in_body.as_ref().err().copied().filter(|why| *why != dlp::CannotMask::TooMany)")')" \
	"what_has_too_many_parts_is_let_through_in_shadow_mode_only ... FAILED"

run_case "masking: a private key is its BEGIN line again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::no_part_of_a_private_key_goes_to_the_model_in_mask_mode" \
	"$(py 'edit("crates/core/src/dlp.rs", "start, first.end() + end)", "start, first.end() + if i == 0 { 0 } else { end })")')" \
	"no_part_of_a_private_key_goes_to_the_model_in_mask_mode ... FAILED"

run_case "what is sent: only a tool call is scanned" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::every_message_to_a_tool_server_is_scanned_whole" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if st.dlp == DlpMode::Off && st.dlp_pii == DlpMode::Off {\n        return Ok(());", "if method != \"tools/call\" || (st.dlp == DlpMode::Off && st.dlp_pii == DlpMode::Off) {\n        return Ok(());")')" \
	"every_message_to_a_tool_server_is_scanned_whole ... FAILED"

run_case "what is sent: only the params of a message are scanned" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::every_message_to_a_tool_server_is_scanned_whole" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    let text = req.to_string();\n    let handles", "    let text = req.get(\"params\").unwrap_or(&Value::Null).to_string();\n    let handles")')" \
	"every_message_to_a_tool_server_is_scanned_whole ... FAILED"

run_case "what is sent: a text for an id is not judged" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::a_text_handle_is_judged_and_a_number_is_not" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "handles.iter().filter_map(|(_, handle)| handle.as_str());", "handles.iter().take(0).filter_map(|(_, handle)| handle.as_str());")')" \
	"a_text_handle_is_judged_and_a_number_is_not ... FAILED"

run_case "what is sent: an object for an id is not judged" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::every_message_to_a_tool_server_is_scanned_whole" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", ".is_some_and(|v| v.is_string() || v.is_number())", ".is_some()")')" \
	"every_message_to_a_tool_server_is_scanned_whole ... FAILED"

run_case "what is sent: an id is not put back" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::a_text_handle_is_judged_and_a_number_is_not" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    put_back(req, handles);", "    put_back(req, handles.into_iter().take(0).collect());")')" \
	"a_text_handle_is_judged_and_a_number_is_not ... FAILED"

run_case "what is sent: an id that reads as a card refuses the message" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::a_text_handle_is_judged_and_a_number_is_not" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "found.retain(|f| can_mask || f.kind != CARD);", "found.retain(|f| can_mask || !f.kind.as_str().is_empty());")')" \
	"a_text_handle_is_judged_and_a_number_is_not ... FAILED"

run_case "what is sent: the taint gate is asked about the arguments alone" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::the_taint_gate_is_asked_about_everything_a_call_carries" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    if top.is_empty() && meta.is_empty()", "    if true || top.is_empty() && meta.is_empty()")')" \
	"the_taint_gate_is_asked_about_everything_a_call_carries ... FAILED"

run_case "what is sent: arguments nobody can read are asked about in a wrap" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::arguments_are_judged_by_themselves_whatever_stands_beside_them" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "Some((sent, _)) => return Some((\"arguments\", sent.clone())),", "Some((sent, _)) => Some(sent.clone()),")')" \
	"arguments_are_judged_by_themselves_whatever_stands_beside_them ... FAILED"

run_case "what is sent: a question too deep to be read is asked" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::arguments_too_deep_for_the_question_are_judged_as_left_out" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "(&payload.to_string()).is_err() {", "(&payload.to_string()).is_err() && tool.is_empty() {")')" \
	"arguments_too_deep_for_the_question_are_judged_as_left_out ... FAILED"

run_case "what is sent: a refused cancellation still cancels" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::a_refused_notification_is_an_error_status_and_takes_nothing_back" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    if let Err((code, why)) = judge_message(", "    if let Some(id) = req.pointer(\"/params/requestId\") {\n        if let Some(named) = Named::of(ctx, &upstream_url, id) {\n            let _ = st.in_flight.take_back(&named);\n        }\n    }\n    if let Err((code, why)) = judge_message(")')" \
	"a_refused_notification_is_an_error_status_and_takes_nothing_back ... FAILED"

run_case "what is sent: a call that names no tool goes on" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::a_message_that_does_not_say_what_it_is_is_refused" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "(method == \"tools/call\" && !named())", "(method == \"tools/call\" && !named() && method.is_empty())")')" \
	"a_message_that_does_not_say_what_it_is_is_refused ... FAILED"

run_case "what is sent: a message that is no answer goes on as one" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::a_message_that_does_not_say_what_it_is_is_refused" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "(!answers).then_some(", "(!answers && message.is_empty()).then_some(")')" \
	"a_message_that_does_not_say_what_it_is_is_refused ... FAILED"

run_case "what is sent: a name the gates judged is masked" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::a_name_that_was_judged_is_never_masked" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "is_named_as(req, clean)) {", "is_named_as(req, clean) || true) {")')" \
	"a_name_that_was_judged_is_never_masked ... FAILED"

run_case "what is sent: a second spelling in the params goes on" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::a_known_name_in_another_spelling_is_refused" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "req.get(\"params\"), PARAMS_MEMBERS)", "req.get(\"params\"), &PARAMS_MEMBERS[..0])")')" \
	"a_known_name_in_another_spelling_is_refused ... FAILED"

run_case "what is sent: a long s is no s" fail \
	"cargo test -p tokenfuse-core --lib -- --exact onereading::tests::a_known_name_has_one_spelling" \
	"$(py 'edit("crates/core/src/onereading.rs", "u{17f}", "u{17e}")')" \
	"a_known_name_has_one_spelling ... FAILED"

run_case "what is sent: a kelvin sign is no k" fail \
	"cargo test -p tokenfuse-core --lib -- --exact onereading::tests::a_known_name_has_one_spelling" \
	"$(py 'edit("crates/core/src/onereading.rs", "u{212a}", "u{212b}")')" \
	"a_known_name_has_one_spelling ... FAILED"

run_case "what is sent: an answer with two spellings is shown" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::an_answer_is_read_where_a_client_reads_it" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if answer_has_other_spelling(&method, &out) {", "if answer_has_other_spelling(&method, &out) && method.is_empty() {")')" \
	"an_answer_is_read_where_a_client_reads_it ... FAILED"

run_case "what is sent: a listed tool with two spellings is shown" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::an_answer_is_read_where_a_client_reads_it" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    if method != \"tools/list\" {\n        return false;", "    if method != \"tools/list\" || true {\n        return false;")')" \
	"an_answer_is_read_where_a_client_reads_it ... FAILED"

run_case "what is sent: a listing is scanned beside its result" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::an_answer_is_read_where_a_client_reads_it" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "mcp::parse_tools(out.get(\"result\").unwrap_or(&out))", "mcp::parse_tools(&out)")')" \
	"an_answer_is_read_where_a_client_reads_it ... FAILED"

run_case "what is sent: a note gives way to what a server wrote" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact masking_works_on_values::a_note_is_written_whatever_the_server_put_in_its_place" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    if !notes.is_object() {", "    if notes.is_null() {")')" \
	"a_note_is_written_whatever_the_server_put_in_its_place ... FAILED"

run_case "arguments read: they are scanned as they stand" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::arguments_are_read_as_the_scanner_reads_them" \
	"$(py 'edit("crates/core/src/taint.rs", ".and_then(|()| crate::dlp::scan_json(&document, true, people))", ".map(|()| crate::dlp::JsonFindings {\n            secrets: crate::dlp::scan(&document),\n            pii: Into::<People>::into(people).scan(&document),\n        })")')" \
	"arguments_are_read_as_the_scanner_reads_them ... FAILED"

run_case "arguments read: the shape caps see whole values alone" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::the_shape_caps_see_every_reading" \
	"$(py 'edit("crates/core/src/taint.rs", "each_reading(&document, &mut shape)", "each_reading(&document, |_| ())")')" \
	"the_shape_caps_see_every_reading ... FAILED"

run_case "arguments read: what no scan can read is clean" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::arguments_nobody_can_read_are_a_finding" \
	"$(py 'edit("crates/core/src/taint.rs", "        Err(_) => {\n            found.insert(ARGUMENTS_UNREADABLE.to_string());", "        Err(_) => {\n            let _ = ARGUMENTS_UNREADABLE;")')" \
	"arguments_nobody_can_read_are_a_finding ... FAILED"

run_case "arguments read: the last of two members counts" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::arguments_that_name_a_member_twice_are_unreadable" \
	"$(py 'edit("crates/core/src/taint.rs", "crate::onereading::parse(raw.as_bytes()).ok();", "serde_json::from_str::<serde_json::Value>(raw).ok();")')" \
	"arguments_that_name_a_member_twice_are_unreadable ... FAILED"

run_case "arguments read: the last of two members counts in a string" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::arguments_that_name_a_member_twice_are_unreadable" \
	"$(py 'edit("crates/core/src/taint.rs", "match crate::onereading::parse(s.as_bytes()) {", "match serde_json::from_str::<serde_json::Value>(s) {")')" \
	"arguments_that_name_a_member_twice_are_unreadable ... FAILED"

run_case "unread event: it goes on" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::an_event_nobody_can_read_is_held_and_judged" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "            return self.nobody_can_read();", "            self.unread = true;\n            return false;")')" \
	"an_event_nobody_can_read_is_held_and_judged ... FAILED"

run_case "unread event: it is held and gives no call" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::an_event_nobody_can_read_is_held_and_judged" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "        if self.unread {\n", "        if self.unread && out.len() > 99 {\n")')" \
	"an_event_nobody_can_read_is_held_and_judged ... FAILED"

run_case "unread event: the end mark counts as one" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::what_is_no_call_is_never_held" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", " && *line != \"[DONE]\"", "")')" \
	"what_is_no_call_is_never_held ... FAILED"

run_case "unread event: half an emoji counts as one" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::what_is_no_call_is_never_held" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "&without_half_pairs(text)?", "&without_half_pairs(text).filter(String::is_empty)?")')" \
	"what_is_no_call_is_never_held ... FAILED"

run_case "unread event: a line of no event stream goes on" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::an_event_nobody_can_read_is_held_and_judged" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "            if read.stray {\n", "            if read.stray && read.names.is_empty() {\n")')" \
	"an_event_nobody_can_read_is_held_and_judged ... FAILED"

run_case "unread event: a whole answer is a call nobody named" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::a_whole_answer_to_a_streamed_call_is_read_as_one" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "asked_by(answer.as_ref());", "asked_by(answer.as_ref().filter(|v| v.is_null()));")')" \
	"a_whole_answer_to_a_streamed_call_is_read_as_one ... FAILED"

run_case "unread event: the name in the event line is not read" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::an_event_named_in_its_own_line_is_read" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "let opens = matches!(name,", "let opens = name.is_empty() && matches!(name,")')" \
	"an_event_named_in_its_own_line_is_read ... FAILED"

run_case "unread event: a frame nobody can read goes on" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact streamgate::tests::a_frame_nobody_can_read_is_held" \
	"$(py 'edit("crates/gateway/src/streamgate.rs", "None => opens_tool = self.nobody_can_read(),", "None => {}")')" \
	"a_frame_nobody_can_read_is_held ... FAILED"

run_case "beside the body: a declared text passes by its first bytes" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_nobody_can_read_is_let_through_in_shadow_only" \
	"$(py 'edit("crates/gateway/src/wire.rs", "let known = !is_declared_text(kind) &&", "let known = (true || !is_declared_text(kind)) &&")')" \
	"a_document_nobody_can_read_is_let_through_in_shadow_only ... FAILED"

run_case "beside the body: a text passes as the picture it begins as" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_text_is_read_whatever_it_is_called" \
	"$(py 'edit("crates/gateway/src/wire.rs", "if known && (!may_be_text(&begins) ||", "if known && (true || !may_be_text(&begins) ||")')" \
	"a_text_is_read_whatever_it_is_called ... FAILED"

run_case "beside the body: an archive is bytes that nobody can read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_no_scanner_reads_is_refused_where_a_scanner_stops" \
	"$(py 'edit("crates/gateway/src/wire.rs", "is_picture(bytes)\n        || first.iter().any(", "is_picture(bytes)\n        || first.iter().take(1).any(")')" \
	"a_document_no_scanner_reads_is_refused_where_a_scanner_stops ... FAILED"

run_case "beside the body: a PDF is not known by its printed beginning" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_no_scanner_reads_is_refused_where_a_scanner_stops" \
	"$(py 'edit("crates/gateway/src/wire.rs", "        if !is_declared_text(kind) && is_known", "        if bytes.is_empty() && !is_declared_text(kind) && is_known")')" \
	"a_document_no_scanner_reads_is_refused_where_a_scanner_stops ... FAILED"

run_case "masking: a backslash that is no escape takes room" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::json::tests::a_large_text_with_backslashes_in_it_is_read_to_its_end" \
	"$(py 'edit("crates/core/src/dlp/json.rs", "if !backslashes.any(|(i, _)| escape(&content.as_bytes()[i..]).is_some()) {", "if !backslashes.any(|(i, _)| i < content.len()) {")')" \
	"a_large_text_with_backslashes_in_it_is_read_to_its_end ... FAILED"

run_case "arguments read: a quotation mark at the start makes a text JSON" fail \
	"cargo test -p tokenfuse-core --lib -- --exact taint::tests::free_text_that_begins_with_a_quotation_mark_is_a_text" \
	"$(py 'edit("crates/core/src/taint.rs", "|| is_json(raw)) =>", "|| raw.len() > 1) =>")')" \
	"free_text_that_begins_with_a_quotation_mark_is_a_text ... FAILED"

run_case "beside the body: a picture mark before an older encoding passes" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_text_is_read_whatever_it_is_called" \
	"$(py 'edit("crates/gateway/src/wire.rs", "        || is_text_in_bytes(begins)\n", "")')" \
	"a_text_is_read_whatever_it_is_called ... FAILED"

run_case "beside the body: a picture mark before UTF-16 passes" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_text_is_read_whatever_it_is_called" \
	"$(py 'edit("crates/gateway/src/wire.rs", "        || utf16(begins, u16::from_le_bytes).1\n", "")')" \
	"a_text_is_read_whatever_it_is_called ... FAILED"

run_case "beside the body: a large PDF is decoded to its end" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact wire::tests::a_large_known_document_is_not_decoded_to_its_end" \
	"$(py 'edit("crates/gateway/src/wire.rs", "|| a_part_is_no_text(data)) {", "|| (a_part_is_no_text(data) && data.is_empty())) {")')" \
	"a_large_known_document_is_not_decoded_to_its_end ... FAILED"

run_case "beside the body: a PDF with bytes before its mark is not known" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_no_scanner_reads_is_refused_where_a_scanner_stops" \
	"$(py 'edit("crates/gateway/src/wire.rs", "return &bytes[at..];", "return &bytes[at.min(0)..];")')" \
	"a_document_no_scanner_reads_is_refused_where_a_scanner_stops ... FAILED"

run_case "beside the body: a picture after white space is not known" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_picture_goes_on_and_says_so" \
	"$(py 'edit("crates/gateway/src/wire.rs", "&rest[blank.count()..]", "&rest[blank.count().min(0)..]")')" \
	"a_picture_goes_on_and_says_so ... FAILED"

run_case "beside the body: a declared text nobody can read passes by its mark" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_nobody_can_read_is_let_through_in_shadow_only" \
	"$(py 'edit("crates/gateway/src/wire.rs", "        if !is_declared_text(kind) && is_known", "        if kind.len() < 4096 && is_known")')" \
	"a_document_nobody_can_read_is_let_through_in_shadow_only ... FAILED"

run_case "what is sent: a question over the cap is asked as it is" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact what_is_sent_is_what_was_judged::arguments_are_judged_by_themselves_whatever_stands_beside_them" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "let fits = arguments.is_none_or(", "let fits = !tool.is_empty() || arguments.is_none_or(")')" \
	"arguments_are_judged_by_themselves_whatever_stands_beside_them ... FAILED"

run_case "beside the body: one bad byte hides the letters of UTF-8" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_text_is_read_whatever_it_is_called" \
	"$(py 'edit("crates/gateway/src/wire.rs", "&String::from_utf8_lossy(bytes)", "&String::from_utf8(bytes.to_vec()).unwrap_or_default()")')" \
	"a_text_is_read_whatever_it_is_called ... FAILED"

run_case "beside the body: UTF-16 is not read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_text_is_read_whatever_it_is_called" \
	"$(py 'edit("crates/gateway/src/wire.rs", "out.texts.extend([little, big]);", "out.texts\n        .extend([little, big].into_iter().filter(String::is_empty));")')" \
	"a_text_is_read_whatever_it_is_called ... FAILED"

run_case "beside the body: one bad unit hides a text in UTF-16" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_text_is_read_whatever_it_is_called" \
	"$(py 'edit("crates/gateway/src/wire.rs", "        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))\n        .collect();", "        .collect::<Result<String, _>>()\n        .unwrap_or_default();")')" \
	"a_text_is_read_whatever_it_is_called ... FAILED"

run_case "beside the body: a letter of an old encoding joins a number" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_text_is_read_whatever_it_is_called" \
	"$(py 'edit("crates/gateway/src/wire.rs", "        _ => char::REPLACEMENT_CHARACTER,\n    });", "        _ => char::from(*b),\n    });")')" \
	"a_text_is_read_whatever_it_is_called ... FAILED"

run_case "beside the body: bytes of no encoding count as read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_nobody_can_read_is_let_through_in_shadow_only" \
	"$(py 'edit("crates/gateway/src/wire.rs", "|| is_text_in_bytes(bytes)) {", "|| is_text_in_bytes(bytes) || true) {")')" \
	"a_document_nobody_can_read_is_let_through_in_shadow_only ... FAILED"

run_case "beside the body: a clean text in an old encoding is refused" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_with_nothing_to_find_goes_on_as_it_came" \
	"$(py 'edit("crates/gateway/src/wire.rs", " | 0x80..)", ")")')" \
	"a_document_with_nothing_to_find_goes_on_as_it_came ... FAILED"

run_case "beside the body: a document that is no base64 is clean" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_nobody_can_read_is_let_through_in_shadow_only" \
	"$(py 'edit("crates/gateway/src/wire.rs", "usize::MAX) else {\n        out.unread = Some(UNREAD_DOCUMENT);\n", "usize::MAX) else {\n")')" \
	"a_document_nobody_can_read_is_let_through_in_shadow_only ... FAILED"

run_case "beside the body: only the first of two addresses is read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_text_is_read_whatever_it_is_called" \
	"$(py 'edit("crates/gateway/src/wire.rs", "for name in ADDRESSES {", "for name in &ADDRESSES[..1] {")')" \
	"a_text_is_read_whatever_it_is_called ... FAILED"

run_case "beside the body: a document with two spellings goes on" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_is_named_in_one_spelling" \
	"$(py 'edit("crates/gateway/src/wire.rs", "    \"file_data\",\n    \"file_id\",", "    \"file_id\",")')" \
	"a_document_is_named_in_one_spelling ... FAILED"

run_case "beside the body: a document is scanned as it stands" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_text_document_beside_the_prompt_is_scanned" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "dlp::scan_text(text, false, people).map(|f| f.pii);", "Ok(people.scan(text));")')" \
	"a_text_document_beside_the_prompt_is_scanned ... FAILED"

run_case "beside the body: nobody minds a document nobody can read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_nobody_can_read_is_let_through_in_shadow_only" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        unread = unread.or(beside.unread);", "        let _ = beside.unread;")')" \
	"a_document_nobody_can_read_is_let_through_in_shadow_only ... FAILED"

run_case "beside the body: the headers are not scanned" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_forwarded_header_is_scanned" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "forwarded_texts(&headers));", "forwarded_texts(&headers).into_iter().take(0));")')" \
	"a_forwarded_header_is_scanned ... FAILED"

run_case "beside the body: letters in percent are read as they stand" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_percent_encoded_address_is_read" \
	"$(py 'edit("crates/gateway/src/wire.rs", "if !rest.contains(&b'\''%'\'') {", "if !rest.contains(&b'\''%'\'') || rest.len() > 1 {")')" \
	"a_percent_encoded_address_is_read ... FAILED"

run_case "beside the body: a text that the body shows cannot be masked" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_percent_encoded_address_is_read" \
	"$(py 'edit("crates/gateway/src/wire.rs", "more_than_the_body = *bytes != *data.as_bytes() ||", "more_than_the_body = !bytes.is_empty() ||")')" \
	"a_percent_encoded_address_is_read ... FAILED"

run_case "beside the body: an address in the place of its object is not read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_percent_encoded_address_is_read" \
	"$(py 'edit("crates/gateway/src/wire.rs", "name.ends_with(\"_url\")", "name.ends_with(\"_url/\")")')" \
	"a_percent_encoded_address_is_read ... FAILED"

run_case "beside the body: the word base64 is looked for in one place" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::an_address_is_read_as_every_reader_of_it_reads_it" \
	"$(py 'edit("crates/gateway/src/wire.rs", "if base64 || parts().any(is_base64) {", "if base64 || parts().last().is_some_and(is_base64) {")')" \
	"an_address_is_read_as_every_reader_of_it_reads_it ... FAILED"

run_case "beside the body: base64 that is not named is not looked at" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::an_address_is_read_as_every_reader_of_it_reads_it" \
	"$(py 'edit("crates/gateway/src/wire.rs", "    out.texts.append(&mut all_the_same.texts);", "    all_the_same.texts.clear();")')" \
	"an_address_is_read_as_every_reader_of_it_reads_it ... FAILED"

run_case "beside the body: a file that is no base64 passes as an address" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::an_address_is_read_as_every_reader_of_it_reads_it" \
	"$(py 'edit("crates/gateway/src/wire.rs", "if base64 || parts().any(is_base64) {", "if (base64 && data.is_empty()) || parts().any(is_base64) {")')" \
	"an_address_is_read_as_every_reader_of_it_reads_it ... FAILED"

run_case "beside the body: the word base64 counts wherever it stands" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::an_address_is_read_as_every_reader_of_it_reads_it" \
	"$(py 'edit("crates/gateway/src/wire.rs", "if !parts().last().is_some_and(is_base64) &&", "if !parts().any(is_base64) &&")')" \
	"an_address_is_read_as_every_reader_of_it_reads_it ... FAILED"

run_case "beside the body: letters that are none of base64 end it" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::an_address_is_read_as_every_reader_of_it_reads_it" \
	"$(py 'edit("crates/gateway/src/wire.rs", "data.chars().filter(of_base64).collect();", "data.chars().take_while(of_base64).collect();")')" \
	"an_address_is_read_as_every_reader_of_it_reads_it ... FAILED"

run_case "beside the body: a comma in quotation marks ends what an address says" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::an_address_is_read_as_every_reader_of_it_reads_it" \
	"$(py 'edit("crates/gateway/src/wire.rs", "count() % 2 == 1) {", "count() % 2 == 2) {")')" \
	"an_address_is_read_as_every_reader_of_it_reads_it ... FAILED"

run_case "beside the body: a sound is not read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_text_that_is_called_a_sound_or_a_film_is_read" \
	"$(py 'edit("crates/gateway/src/wire.rs", "if *name == \"input_audio\" {", "if *name == \"input_audio\" && inner.is_null() {")')" \
	"a_text_that_is_called_a_sound_or_a_film_is_read ... FAILED"

run_case "beside the body: a film is not read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_text_that_is_called_a_sound_or_a_film_is_read" \
	"$(py 'edit("crates/gateway/src/wire.rs", "    \"system\",\n    \"video_url\",\n];", "    \"system\",\n];")')" \
	"a_text_that_is_called_a_sound_or_a_film_is_read ... FAILED"

run_case "beside the body: a tool is described in two spellings" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_tool_is_described_in_one_spelling" \
	"$(py 'edit("crates/gateway/src/wire.rs", "    \"description\",\n    \"document_url\",", "    \"document_url\",")')" \
	"a_tool_is_described_in_one_spelling ... FAILED"

run_case "office: two versions of one thing are read as one" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact office::a_number_is_one_as_it_is_shown" \
	"$(py 'edit("crates/filetext/src/words.rs", "Is::Newer => self.newer == Some(false)", "Is::Newer => false && self.newer == Some(false)")')" \
	"a_number_is_one_as_it_is_shown ... FAILED"

run_case "office: what is hidden stands between what is shown" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact office::a_number_is_one_as_it_is_shown" \
	"$(py 'edit("crates/filetext/src/words.rs", "Is::Code | Is::Hidden => !self.hidden", "Is::Code | Is::Hidden => false && !self.hidden")')" \
	"a_number_is_one_as_it_is_shown ... FAILED"

run_case "office: the text before a change is not read" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact office::a_deleted_number_and_its_replacement_are_both_found" \
	"$(py 'edit("crates/filetext/src/words.rs", "Is::Inserted => self.side == Side::Before", "Is::Inserted => false && self.side == Side::Before")')" \
	"a_deleted_number_and_its_replacement_are_both_found ... FAILED"

run_case "office: two paragraphs are one" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact office::two_neighbours_do_not_become_one" \
	"$(py 'edit("crates/filetext/src/words.rs", "if !paragraph.goes_on {", "if !paragraph.goes_on && limits.text == 0 {")')" \
	"two_neighbours_do_not_become_one ... FAILED"

run_case "office: a name is not read" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact office::a_number_in_a_name_is_found" \
	"$(py 'edit("crates/filetext/src/words.rs", "names.into_iter().try_for_each(line)?;", "names.into_iter().take(0).try_for_each(line)?;")')" \
	"a_number_in_a_name_is_found ... FAILED"

run_case "office: a part of an unknown kind is passed over" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact office::a_part_of_an_unknown_kind_is_not_read" \
	"$(py 'edit("crates/filetext/src/package.rs", "types.of(name).and_then(role).ok_or(Why::Part)?", "types.of(name).and_then(role).unwrap_or(Role::Xml(Holds::Other))")')" \
	"a_part_of_an_unknown_kind_is_not_read ... FAILED"

run_case "office: a picture is what it is called" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact office::a_picture_in_a_document_is_a_picture" \
	"$(py 'edit("crates/filetext/src/package.rs", "Role::Picture if is_picture(&entry.begins()) =>", "Role::Picture if is_picture(&entry.begins()) || entry.size > 0 =>")')" \
	"a_picture_in_a_document_is_a_picture ... FAILED"

run_case "office: a font is what it is called" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact office::a_font_and_a_printer_are_what_they_are_called" \
	"$(py 'edit("crates/filetext/src/package.rs", "if !parts.fonts.iter().all(|begins| is_font(begins, &keys)) {", "if !parts.fonts.iter().all(|begins| is_font(begins, &keys)) && keys.len() > MOST_KEYS {")')" \
	"a_font_and_a_printer_are_what_they_are_called ... FAILED"

run_case "office: a file that is a PDF too is read" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact office::a_file_that_is_a_pdf_too_is_not_read" \
	"$(py 'edit("crates/filetext/src/lib.rs", ".any(|few| few == PDF) {", ".any(|few| few == PDF) && bytes.is_empty() {")')" \
	"a_file_that_is_a_pdf_too_is_not_read ... FAILED"

run_case "office: two cells are one" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact sheets::two_cells_do_not_become_one_number" \
	"$(py 'edit("crates/filetext/src/cells.rs", "put(to, text, limits)?;\n            put(to, \"\\t\", limits)?;", "put(to, text, limits)?;\n            put(to, \" \", limits)?;")')" \
	"two_cells_do_not_become_one_number ... FAILED"

run_case "office: the look of a cell is not read" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact sheets::a_number_is_read_as_its_cell_shows_it" \
	"$(py 'edit("crates/filetext/src/cells.rs", "all.retain(says);", "all.retain(|look| says(look) && look.is_empty());")')" \
	"a_number_is_read_as_its_cell_shows_it ... FAILED"

run_case "office: how a text is read aloud cuts it" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact sheets::a_number_in_a_workbook_is_found_wherever_it_stands" \
	"$(py 'edit("crates/filetext/src/cells.rs", "filter(|n| !aloud(n))", "filter(|n| !aloud(n) || n.is_element())")')" \
	"a_number_in_a_workbook_is_found_wherever_it_stands ... FAILED"

run_case "office: a number keeps its exponent" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact sheets::a_number_with_an_exponent_is_written_out" \
	"$(py 'edit("crates/filetext/src/spelled.rs", "(done > 0).then_some(all)", "(done > text.len()).then_some(all)")')" \
	"a_number_with_an_exponent_is_written_out ... FAILED"

run_case "office: a letter stays the code it is written as" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact sheets::a_letter_that_is_written_as_its_code_is_read" \
	"$(py 'edit("crates/filetext/src/spelled.rs", "(all != text).then_some(all)", "(all != text && all.is_empty()).then_some(all)")')" \
	"a_letter_that_is_written_as_its_code_is_read ... FAILED"

run_case "office: the codes of a header cut its number" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact sheets::a_number_in_a_workbook_is_found_wherever_it_stands" \
	"$(py 'edit("crates/filetext/src/words.rs", "put(to, &without_codes(text), limits)?;", "put(to, &format!(\"{}{text}\", without_codes(\"\")), limits)?;")')" \
	"a_number_in_a_workbook_is_found_wherever_it_stands ... FAILED"

run_case "office: of two tables of texts one is read" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact sheets::a_workbook_that_two_readers_read_differently_is_not_read" \
	"$(py 'edit("crates/filetext/src/package.rs", "== table).count() > 1 {", "== table).count() > 2 {")')" \
	"a_workbook_that_two_readers_read_differently_is_not_read ... FAILED"

run_case "office: the queries of a workbook are letters" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact sheets::a_part_of_a_workbook_that_is_no_text_is_not_read" \
	"$(py 'edit("crates/filetext/src/package.rs", "if root.name() == \"DataMashup\" {", "if root.name() == \"DataMashup\" && limits.depth == 0 {")')" \
	"a_part_of_a_workbook_that_is_no_text_is_not_read ... FAILED"

run_case "office: what is called sealed may be a text" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact sheets::a_part_of_a_workbook_that_is_no_text_is_not_read" \
	"$(py 'edit("crates/filetext/src/package.rs", "&& read.is_err_and(|why| why.error_len().is_some())", "&& read.map_or_else(|why| why.error_len().is_some(), |_| true)")')" \
	"a_part_of_a_workbook_that_is_no_text_is_not_read ... FAILED"

run_case "office: the settings of the printer of a Mac are passed over" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact sheets::the_settings_of_a_printer_are_no_hiding_place" \
	"$(py 'edit("crates/filetext/src/package.rs", "parts.letters.push(entry);", "parts.letters.clear();")')" \
	"the_settings_of_a_printer_are_no_hiding_place ... FAILED"

run_case "office: a workbook that is not read whole is passed over" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact embedded::a_file_in_a_file_that_is_not_read_whole_is_not_read" \
	"$(py 'edit("crates/filetext/src/package.rs", "            _ => return Err(Why::Part),\n        };", "            _ => return Ok(()),\n        };")')" \
	"a_file_in_a_file_that_is_not_read_whole_is_not_read ... FAILED"

run_case "office: a file in a file may have one in it" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact embedded::a_file_in_a_file_that_is_not_read_whole_is_not_read" \
	"$(py 'edit("crates/filetext/src/package.rs", "if !may_hold && !parts.workbooks.is_empty() {", "if !may_hold && !parts.workbooks.is_empty() && limits.depth == 0 {")')" \
	"a_file_in_a_file_that_is_not_read_whole_is_not_read ... FAILED"

run_case "office: a workbook in a file may be a PDF too" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact embedded::a_file_in_a_file_that_is_not_read_whole_is_not_read" \
	"$(py 'edit("crates/filetext/src/package.rs", "Ok((Kind::Sheet, came)) if !is_two => came,", "Ok((Kind::Sheet, came)) if !is_two || came.has_words => came,")')" \
	"a_file_in_a_file_that_is_not_read_whole_is_not_read ... FAILED"

run_case "office: the words of a layout are those of a slide" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact slides::a_presentation_of_pictures_has_no_words_of_its_own" \
	"$(py 'edit("crates/filetext/src/package.rs", "of_part.has_words && holds != Holds::Patterns", "of_part.has_words")')" \
	"a_presentation_of_pictures_has_no_words_of_its_own ... FAILED"

run_case "office: the number of a slide is a word of it" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact slides::a_presentation_of_pictures_has_no_words_of_its_own" \
	"$(py 'edit("crates/filetext/src/words.rs", "&& !is_put_in(node)", "&& (!is_put_in(node) || node.is_element())")')" \
	"a_presentation_of_pictures_has_no_words_of_its_own ... FAILED"

run_case "office: bytes after an entry are passed over" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact archive::bytes_that_belong_to_no_entry_are_not_read" \
	"$(py 'edit("crates/filetext/src/zip.rs", "    must(whole.0.is_empty())\n}", "    must(whole.0.len() < usize::MAX)\n}")')" \
	"bytes_that_belong_to_no_entry_are_not_read ... FAILED"

run_case "office: an entry the directory does not name is passed over" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact archive::bytes_that_belong_to_no_entry_are_not_read" \
	"$(py 'edit("crates/filetext/src/zip.rs", "must(entry.at == begins)?;", "must(entry.at == begins || begins == 0)?;")')" \
	"bytes_that_belong_to_no_entry_are_not_read ... FAILED"

run_case "office: the header in front of an entry says nothing" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact archive::a_local_header_that_differs_is_not_read" \
	"$(py 'edit("crates/filetext/src/zip.rs", "must(here == says || (later && here == unknown))?;", "must(here == says || says.size < usize::MAX || (later && here == unknown))?;")')" \
	"a_local_header_that_differs_is_not_read ... FAILED"

run_case "office: two entries have one name" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact archive::two_entries_of_one_name_are_not_read" \
	"$(py 'edit("crates/filetext/src/zip.rs", "must(names.len() == listed.len())?;", "must(names.len() <= listed.len())?;")')" \
	"two_entries_of_one_name_are_not_read ... FAILED"

run_case "office: the sum of the bytes is not asked for" fail \
	"cargo test -p tokenfuse-filetext --test it -- --exact archive::an_entry_that_inflates_past_its_size_is_not_read" \
	"$(py 'edit("crates/filetext/src/zip.rs", "crc32fast::hash(&bytes) == self.crc)?;", "(self.crc < u32::MAX || crc32fast::hash(&bytes) == self.crc))?;")')" \
	"an_entry_that_inflates_past_its_size_is_not_read ... FAILED"

run_case "files: a scan is a text" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact files_are_read::a_picture_in_a_file_follows_the_switch" \
	"$(py 'edit("crates/gateway/src/files.rs", "Pictures::Only => AtPlace::Unread(Some(ONLY_PICTURES)),", "Pictures::Only => AtPlace::Read(!ONLY_PICTURES.is_empty()),")')" \
	"a_picture_in_a_file_follows_the_switch ... FAILED"

run_case "files: one reading of two is enough" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact files::tests::a_file_in_two_readings_is_read_when_both_are" \
	"$(py 'edit("crates/gateway/src/files.rs", "*so_far = stricter(*so_far, this)", "*so_far = stricter(this, this)")')" \
	"a_file_in_two_readings_is_read_when_both_are ... FAILED"

run_case "files: a file sent twice is read twice" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact files::tests::a_file_sent_twice_is_read_once" \
	"$(py 'edit("crates/gateway/src/files.rs", "match known.get(&bytes) {", "match known.get(&bytes).filter(|_| at.is_empty()) {")')" \
	"a_file_sent_twice_is_read_once ... FAILED"

run_case "files: what is called a PDF is read as a Word file" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact files_are_read::a_file_that_may_be_a_pdf_is_not_read" \
	"$(py 'edit("crates/gateway/src/wire.rs", "if is_called_pdf(kind) {", "if is_called_pdf(kind) && bytes.is_none() {")')" \
	"a_file_that_may_be_a_pdf_is_not_read ... FAILED"

run_case "files: a file whose name is one of a PDF is read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact files_are_read::a_file_that_may_be_a_pdf_is_not_read" \
	"$(py 'edit("crates/gateway/src/wire.rs", "                if is_pdf {\n", "                if is_pdf && out.seen.is_empty() {\n")')" \
	"a_file_that_may_be_a_pdf_is_not_read ... FAILED"

run_case "files: a file in two readings is counted twice" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact files_are_read::a_file_in_several_readings_is_one" \
	"$(py 'edit("crates/gateway/src/wire.rs", "each.truncate(each.len().saturating_sub(twice));", "each.truncate(each.len().saturating_sub(twice / 1000));")')" \
	"a_file_in_several_readings_is_one ... FAILED"

run_case "files: a refusal does not say where the file stands" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact files_are_read::a_file_with_a_number_is_refused_for_the_number" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "and_then(|text| beside.file_of(text));", "and_then(|text| beside.file_of(text).filter(|at| at.is_empty()));")')" \
	"a_file_with_a_number_is_refused_for_the_number ... FAILED"

run_case "files: the switch does not stop the reader" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact files_are_read::with_files_off_no_file_is_read" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "if st.dlp_files {", "if st.dlp_files || beside.files == 0 {")')" \
	"with_files_off_no_file_is_read ... FAILED"

run_case "files: unset is off" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact defaults::tests::a_misspelt_files_switch_stops_the_start" \
	"$(py 'edit("crates/gateway/src/defaults.rs", "&[\"read\", \"off\"])? != Some(\"off\"))", "&[\"read\", \"off\"])? == Some(\"read\"))")')" \
	"a_misspelt_files_switch_stops_the_start ... FAILED"

run_case "beside the body: a PDF of printed bytes is a text" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_pdf_of_printable_bytes_is_a_pdf" \
	"$(py 'edit("crates/gateway/src/wire.rs", "else if is_printed_pdf(kind, bytes) {", "else if is_printed_pdf(kind, bytes) && bytes.is_empty() {")')" \
	"a_pdf_of_printable_bytes_is_a_pdf ... FAILED"

run_case "beside the body: the mark of a printed PDF counts at its start only" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_pdf_of_printable_bytes_is_a_pdf" \
	"$(py 'edit("crates/gateway/src/wire.rs", "usize::MAX } else { 1024 }", "usize::MAX } else { 32 }")')" \
	"a_pdf_of_printable_bytes_is_a_pdf ... FAILED"

run_case "beside the body: what is called a PDF and has no mark is a text" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_pdf_of_printable_bytes_is_a_pdf" \
	"$(py 'edit("crates/gateway/src/wire.rs", "first.contains(\"pdf\")", "first.contains(\"pdf \")")')" \
	"a_pdf_of_printable_bytes_is_a_pdf ... FAILED"

run_case "beside the body: one PDF in two readings is two" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_pdf_of_printable_bytes_is_a_pdf" \
	"$(py 'edit("crates/gateway/src/wire.rs", "documents.saturating_sub(one_more)", "documents.saturating_sub(one_more + 1)")')" \
	"a_pdf_of_printable_bytes_is_a_pdf ... FAILED"

run_case "beside the body: a text that begins as a PDF is one" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_pdf_of_printable_bytes_is_a_pdf" \
	"$(py 'edit("crates/gateway/src/wire.rs", "    !is_declared_text(kind)\n        && (is_called_pdf", "    (!is_declared_text(kind) || !bytes.is_empty())\n        && (is_called_pdf")')" \
	"a_pdf_of_printable_bytes_is_a_pdf ... FAILED"

run_case "beside the body: the Converse door does not say what is called a PDF" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_text_under_image_is_scanned_at_the_converse_door" \
	"$(py 'edit("crates/gateway/src/converse.rs", "crate::wire::read_document(format, false, b64, &mut ctx.beside);", "crate::wire::read_document(\"\", false, b64, &mut ctx.beside);")')" \
	"a_text_under_image_is_scanned_at_the_converse_door ... FAILED"

run_case "beside the body: the name of a file says nothing" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_pdf_of_printable_bytes_is_a_pdf" \
	"$(py 'edit("crates/gateway/src/wire.rs", "if is_pdf && out.unscanned.documents == documents {", "if is_pdf && out.unscanned.documents < documents {")')" \
	"a_pdf_of_printable_bytes_is_a_pdf ... FAILED"

run_case "beside the body: a long name of a file hides a printed PDF" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_pdf_of_printable_bytes_is_a_pdf" \
	"$(py 'edit("crates/gateway/src/wire.rs", "{ usize::MAX } else { 1024 }", "{ 1000 } else { 1024 }")')" \
	"a_pdf_of_printable_bytes_is_a_pdf ... FAILED"

run_case "beside the body: a printed PDF in an address is a text" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_pdf_of_printable_bytes_is_a_pdf" \
	"$(py 'edit("crates/gateway/src/wire.rs", " || is_printed_pdf(says, &bytes);", ";")')" \
	"a_pdf_of_printable_bytes_is_a_pdf ... FAILED"

run_case "beside the body: a document that no scanner reads goes on" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_no_scanner_reads_is_refused_where_a_scanner_stops" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "refused = beside.unscanned.refused(st.dlp_unread);", "refused = beside.unscanned.refused(crate::defaults::DlpUnread::Note);")')" \
	"a_document_no_scanner_reads_is_refused_where_a_scanner_stops ... FAILED"

run_case "beside the body: only one of the two scanners stops what nobody reads" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_no_scanner_reads_is_refused_where_a_scanner_stops" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "(stops(st.dlp) || stops(st.dlp_pii))", "(stops(st.dlp) || (stops(st.dlp_pii) && stops(st.dlp)))")')" \
	"a_document_no_scanner_reads_is_refused_where_a_scanner_stops ... FAILED"

run_case "beside the body: shadow refuses what nobody reads" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_no_scanner_reads_is_refused_where_a_scanner_stops" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "let stops = |mode| matches!(mode, DlpMode::Mask | DlpMode::Block);\n        if refused.is_none()", "let stops = |mode| matches!(mode, DlpMode::Mask | DlpMode::Block | DlpMode::Shadow);\n        if refused.is_none()")')" \
	"a_document_no_scanner_reads_is_refused_where_a_scanner_stops ... FAILED"

run_case "beside the body: nobody says that a picture was not read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_picture_goes_on_and_says_so" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "beside.unscanned.said().filter(|_| refused.is_none())", "beside.unscanned.said().filter(|_| refused.is_some())")')" \
	"a_picture_goes_on_and_says_so ... FAILED"

run_case "beside the body: a document that is only named is not seen" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_by_address_is_refused_as_one_sent_whole" \
	"$(py 'edit("crates/gateway/src/wire.rs", "    if let Some(picture) = held {\n        out.unscanned.named(picture, &out.at);", "    if let Some(picture) = held.filter(|_| address.is_empty()) {\n        out.unscanned.named(picture, &out.at);")')" \
	"a_document_by_address_is_refused_as_one_sent_whole ... FAILED"

run_case "beside the body: a document that is only named is a picture" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_by_address_is_refused_as_one_sent_whole" \
	"$(py 'edit("crates/gateway/src/wire.rs", "(*name == \"source\" && kind == Some(\"image\"))", "(*name == \"source\" && kind.is_some())")')" \
	"a_document_by_address_is_refused_as_one_sent_whole ... FAILED"

run_case "beside the body: a document of an id is not seen" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_by_address_is_refused_as_one_sent_whole" \
	"$(py 'edit("crates/gateway/src/wire.rs", "        if by_id {", "        if by_id && kind.is_none() && !picture {")')" \
	"a_document_by_address_is_refused_as_one_sent_whole ... FAILED"

run_case "beside the body: a page that a search found is a document" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_with_nothing_to_find_goes_on_as_it_came" \
	"$(py 'edit("crates/gateway/src/wire.rs", "ONE_DOCUMENT.contains(name).then_some(picture)", "(*name == \"content\" || ONE_DOCUMENT.contains(name)).then_some(picture)")')" \
	"a_document_with_nothing_to_find_goes_on_as_it_came ... FAILED"

run_case "beside the body: the switch opens pictures where it is to refuse them" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::the_switch_opens_known_formats_only" \
	"$(py 'edit("crates/gateway/src/wire.rs", "(DlpUnread::Refuse, None, Some(picture)) =>", "(DlpUnread::Refuse, None, Some(picture)) if picture.is_empty() =>")')" \
	"the_switch_opens_known_formats_only ... FAILED"

run_case "beside the body: the switch opens bytes of no format" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::the_switch_opens_known_formats_only" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "        if let Some(why) = stopped {", "        if let Some(why) = stopped.filter(|_| st.dlp_unread != crate::defaults::DlpUnread::Note) {")')" \
	"the_switch_opens_known_formats_only ... FAILED"

run_case "beside the body: a switch nobody can read opens everything" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact defaults::tests::a_misspelt_switch_stops_the_start" \
	"$(py 'edit("crates/gateway/src/defaults.rs", "switch_word(\"TOKENFUSE_DLP_UNREAD\", value, &words)? {", "switch_word(\"TOKENFUSE_DLP_UNREAD\", value, &words).unwrap_or(Some(\"note\")) {")')" \
	"a_misspelt_switch_stops_the_start ... FAILED"

run_case "beside the body: the Converse door does not look at a picture" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_text_under_image_is_scanned_at_the_converse_door" \
	"$(py 'edit("crates/gateway/src/converse.rs", "crate::wire::read_document(\"\", picture, data, &mut ctx.beside);", "crate::wire::read_document(\"\", picture, data, &mut Default::default());\n    let _ = &ctx.beside;")')" \
	"a_text_under_image_is_scanned_at_the_converse_door ... FAILED"

run_case "beside the body: the Converse door does not look at a PDF" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_member_the_rules_cannot_read_is_refused_while_a_rule_is_on" \
	"$(py 'edit("crates/gateway/src/converse.rs", "crate::wire::read_document(format, false, b64, &mut ctx.beside);", "crate::wire::read_document(format, false, b64, &mut Default::default());")')" \
	"a_member_the_rules_cannot_read_is_refused_while_a_rule_is_on ... FAILED"

run_case "beside the body: the firewall lets by an answer that nobody read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_tool_result_nobody_read_stops_the_firewall" \
	"$(py 'edit("crates/gateway/src/converse.rs", "ctx.rules.unread_results_stop && binary", "ctx.rules.unread_results_stop && !binary")')" \
	"a_tool_result_nobody_read_stops_the_firewall ... FAILED"

run_case "beside the body: the operator cannot open an answer that nobody read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_bedrock_converse_door::a_tool_result_nobody_read_stops_the_firewall" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "&& st.dlp_unread != crate::defaults::DlpUnread::Note,", "|| st.dlp_unread == crate::defaults::DlpUnread::Note,")')" \
	"a_tool_result_nobody_read_stops_the_firewall ... FAILED"

run_case "beside the body: what is called a PDF is a picture" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_picture_sent_as_a_document_is_one" \
	"$(py 'edit("crates/gateway/src/wire.rs", "kind.is_empty() || kind.starts_with(\"image/\")", "kind.len() < 4096 || kind.starts_with(\"image/\")")')" \
	"a_picture_sent_as_a_document_is_one ... FAILED"

run_case "beside the body: a picture in the place of a document is one" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_picture_sent_as_a_document_is_one" \
	"$(py 'edit("crates/gateway/src/wire.rs", "read_document(kind.unwrap_or_default(), held == Some(true), data, out);", "read_document(kind.unwrap_or_default(), held.is_some(), data, out);")')" \
	"a_picture_sent_as_a_document_is_one ... FAILED"

run_case "beside the body: a PDF without the word base64 is a text" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::an_address_is_read_as_every_reader_of_it_reads_it" \
	"$(py 'edit("crates/gateway/src/wire.rs", "if let Some(first) = seen.each.first() {", "if let Some(first) = seen.each.first().filter(|_| says.len() > 4096) {")')" \
	"an_address_is_read_as_every_reader_of_it_reads_it ... FAILED"

run_case "beside the body: the letters of the other alphabet are not passed over" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::an_address_is_read_as_every_reader_of_it_reads_it" \
	"$(py 'edit("crates/gateway/src/wire.rs", "        out.texts.append(&mut other.texts);", "        other.texts.clear();")')" \
	"an_address_is_read_as_every_reader_of_it_reads_it ... FAILED"

run_case "beside the body: a document in the other alphabet is not counted" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::an_address_is_read_as_every_reader_of_it_reads_it" \
	"$(py 'edit("crates/gateway/src/wire.rs", "out.unscanned.documents == documents)", "out.unscanned.documents != documents)")')" \
	"an_address_is_read_as_every_reader_of_it_reads_it ... FAILED"

run_case "beside the body: a refusal does not say where the file stands" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_file_in_a_conversation_is_named_at_every_turn" \
	"$(py 'edit("crates/gateway/src/wire.rs", "None => nobody(&format!(\"{at}: {what}\")),", "None => nobody(&format!(\"{}: {what}\", &at[..0])),")')" \
	"a_file_in_a_conversation_is_named_at_every_turn ... FAILED"

run_case "beside the body: a large address is read without an end" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact wire::tests::an_address_read_in_many_ways_is_held_within_a_bound" \
	"$(py 'edit("crates/gateway/src/wire.rs", "if out.tolerant > MOST_TOLERANT {", "if out.tolerant > MOST_TOLERANT * 1000 {")')" \
	"an_address_read_in_many_ways_is_held_within_a_bound ... FAILED"

run_case "beside the body: a file of an address of its own name is not seen" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::a_document_by_address_is_refused_as_one_sent_whole" \
	"$(py 'edit("crates/gateway/src/wire.rs", "    \"audio_url\",\n    \"document_url\",\n    \"file\",\n    \"file_url\",\n    \"image_url\",\n    \"input_audio\",\n    \"source\",", "    \"audio_url\",\n    \"file\",\n    \"file_url\",\n    \"image_url\",\n    \"input_audio\",\n    \"source\",")')" \
	"a_document_by_address_is_refused_as_one_sent_whole ... FAILED"

run_case "beside the body: media are read with no scanner on" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact converse::tests::media_and_binary_documents_are_counted_and_a_tools_are_refused" \
	"$(py 'edit("crates/gateway/src/converse.rs", "        } else if ctx.rules.scans {", "        } else if ctx.rules.scans || p.len() < 4096 {")')" \
	"media_and_binary_documents_are_counted_and_a_tools_are_refused ... FAILED"

run_case "beside the body: a picture that is called a text is not counted" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact beside_the_body::an_address_is_read_as_every_reader_of_it_reads_it" \
	"$(py 'edit("crates/gateway/src/wire.rs", "} else if seen.pictures > 0 {", "} else if seen.pictures > 0 && !is_declared_text(says) {")')" \
	"an_address_is_read_as_every_reader_of_it_reads_it ... FAILED"

run_case "card by value: an exponent is not read" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::json::tests::a_card_is_a_card_however_the_number_is_written" \
	"$(py 'edit("crates/core/src/dlp/json.rs", "let power: i32 = power.parse().ok()?;", "let power: i32 = power.parse().ok().filter(|e| *e == 0)?;")')" \
	"a_card_is_a_card_however_the_number_is_written ... FAILED"

run_case "card by value: a fraction of zeros is a decimal" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::json::tests::a_card_is_a_card_however_the_number_is_written" \
	"$(py 'edit("crates/core/src/dlp.rs", "decimals.any(|b| *b !=", "decimals.any(|b| *b ==")')" \
	"a_card_is_a_card_however_the_number_is_written ... FAILED"

run_case "card by value: a round magnitude is one" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::json::tests::an_amount_is_no_card" \
	"$(py 'edit("crates/core/src/dlp/json.rs", "if power != 0 && digits.len() < SHORTEST_NUMBER {", "if power != 0 && digits.len() < SHORTEST_NUMBER.min(1) {")')" \
	"an_amount_is_no_card ... FAILED"

run_case "masking: an excerpt shows a secret behind an escape" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::a_secret_behind_an_escape_is_never_quoted" \
	"$(py 'edit("crates/core/src/injection.rs", ".chain(decoded.secrets)", ".chain(decoded.secrets.into_iter().take(0))")')" \
	"a_secret_behind_an_escape_is_never_quoted ... FAILED"

run_case "masking: an excerpt quotes what no scan can read" fail \
	"cargo test -p tokenfuse-core --lib -- --exact injection::tests::what_cannot_be_read_is_not_quoted" \
	"$(py 'edit("crates/core/src/injection.rs", "scan_text(text, true, people).ok()?", "scan_text(text, true, people).unwrap_or_default()")')" \
	"what_cannot_be_read_is_not_quoted ... FAILED"

run_case "unread body: a second spelling is one reading" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_body_it_cannot_read::it_is_refused_where_what_a_call_says_can_stop_it" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "match crate::wire::other_spelling(&read) {", "match crate::wire::other_spelling(&read).filter(|name| name.is_empty()) {")')" \
	"it_is_refused_where_what_a_call_says_can_stop_it ... FAILED"

run_case "unread body: a second spelling in a block is one reading" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_body_it_cannot_read::it_is_refused_where_what_a_call_says_can_stop_it" \
	"$(py 'edit("crates/gateway/src/wire.rs", "other_spelling(of.get(name)?))", "other_spelling(of.get(name)?).filter(|found| found.is_empty()))")')" \
	"it_is_refused_where_what_a_call_says_can_stop_it ... FAILED"

run_case "unread body: a member named twice is one reading" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact a_body_it_cannot_read::it_is_refused_where_what_a_call_says_can_stop_it" \
	"$(py 'edit("crates/core/src/onereading.rs", "if out.insert(key, v).is_some() {", "if out.insert(key, v).is_some() && out.is_empty() {")')" \
	"it_is_refused_where_what_a_call_says_can_stop_it ... FAILED"

run_case "policy away: an SDK gives up on a refusal that passes" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact policy_plane_away::an_llm_call_says_whether_its_refusal_passes" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "\"x-should-retry\", \"true\"", "\"x-should-retry\", \"false\"")')" \
	"an_llm_call_says_whether_its_refusal_passes ... FAILED"

run_case "policy away: an SDK repeats a call that was denied" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact policy_plane_away::an_llm_call_says_whether_its_refusal_passes" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "    if outcome.may_pass {\n        // The SDKs", "    if outcome.may_pass || true {\n        // The SDKs")')" \
	"an_llm_call_says_whether_its_refusal_passes ... FAILED"

run_case "held question: a declined approval stays pending" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_decline_withdraws_the_approval_it_names_and_nothing_else_does" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if let Some(state) = &brought.declined {", "if let Some(state) = brought.declined.as_ref().filter(|_| false) {")')" \
	"a_decline_withdraws_the_approval_it_names_and_nothing_else_does ... FAILED"

run_case "held question: a page the user closed withdraws the approval" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_decline_withdraws_the_approval_it_names_and_nothing_else_does" \
	"$(py 'edit("crates/gateway/src/heldinput.rs", "            declined = action == Some(\x22decline\x22);", "            declined = brought.refused;")')" \
	"a_decline_withdraws_the_approval_it_names_and_nothing_else_does ... FAILED"

run_case "held question: an id the client made up is withdrawn" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_decline_withdraws_the_approval_it_names_and_nothing_else_does" \
	"$(py 'edit("crates/gateway/src/heldinput.rs", "        .verify_truncated_left(&tag)\n        .ok()?;", "        .verify_truncated_left(&tag)\n        .map_or(Some(()), Some)?;")')" \
	"a_decline_withdraws_the_approval_it_names_and_nothing_else_does ... FAILED"

run_case "held question: a shadow gate withdraws" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_decline_withdraws_the_approval_it_names_and_nothing_else_does" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    if st.wardryx.mode != WardryxMode::Enforce {\n        return;", "    if st.wardryx.mode == WardryxMode::Off {\n        return;")')" \
	"a_decline_withdraws_the_approval_it_names_and_nothing_else_does ... FAILED"

run_case "held question: a key withdraws what another agent asked for" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_key_that_does_not_speak_for_the_agent_withdraws_nothing" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    if identity_contradicted(ctx) || key_binding_mismatch(st, ctx).is_some() {", "    if identity_contradicted(ctx) {")')" \
	"a_key_that_does_not_speak_for_the_agent_withdraws_nothing ... FAILED"

run_case "held question: a missing withdraw route is said at every decline" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_withdrawal_that_fails_is_a_warning_and_what_never_works_is_said_once" \
	"$(py 'edit("crates/gateway/src/wardryx.rs", "Some(&hook.warned_withdraw_not_found)", "Some(&hook.warned_withdraw_not_found).filter(|_| false)")')" \
	"a_withdrawal_that_fails_is_a_warning_and_what_never_works_is_said_once ... FAILED"

run_case "held question: a policy plane that hangs is sent any number of withdrawals" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_policy_plane_that_hangs_does_not_delay_the_refusal" \
	"$(py 'edit("crates/gateway/src/wardryx.rs", "const WITHDRAWALS_AT_ONCE: usize = 16;", "const WITHDRAWALS_AT_ONCE: usize = 1600;")')" \
	"a_policy_plane_that_hangs_does_not_delay_the_refusal ... FAILED"

run_case "held question: a caller withdraws what another credential was asked about" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_caller_withdraws_only_what_it_was_asked_about_itself" \
	"$(py 'edit("crates/gateway/src/heldinput.rs", "[whom.agent, whom.principal, approval_id]", "[whom.agent, \x22\x22, approval_id]")')" \
	"a_caller_withdraws_only_what_it_was_asked_about_itself ... FAILED"

run_case "held question: a caller withdraws what another agent was asked about" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_caller_withdraws_only_what_it_was_asked_about_itself" \
	"$(py 'edit("crates/gateway/src/heldinput.rs", "[whom.agent, whom.principal, approval_id]", "[\x22\x22, whom.principal, approval_id]")')" \
	"a_caller_withdraws_only_what_it_was_asked_about_itself ... FAILED"

run_case "held question: a mark is good for any approval" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_decline_withdraws_the_approval_it_names_and_nothing_else_does" \
	"$(py 'edit("crates/gateway/src/heldinput.rs", "[whom.agent, whom.principal, approval_id]", "[whom.agent, whom.principal, &approval_id[..0]]")')" \
	"a_decline_withdraws_the_approval_it_names_and_nothing_else_does ... FAILED"

run_case "held question: a mark cut short is a mark" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact mcp_broker::a_decline_withdraws_the_approval_it_names_and_nothing_else_does" \
	"$(py 'edit("crates/gateway/src/heldinput.rs", ".filter(|t| t.len() == TAG_BYTES)?", ".filter(|t| t.len() <= TAG_BYTES)?")')" \
	"a_decline_withdraws_the_approval_it_names_and_nothing_else_does ... FAILED"

run_case "held question: a refusal for want of an agent token is said at every decline" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact brokered_calls::a_withdrawal_that_fails_is_a_warning_and_what_never_works_is_said_once" \
	"$(py 'edit("crates/gateway/src/wardryx.rs", "Some(&hook.warned_withdraw_needs_token)", "Some(&hook.warned_withdraw_needs_token).filter(|_| false)")')" \
	"a_withdrawal_that_fails_is_a_warning_and_what_never_works_is_said_once ... FAILED"

run_case "silent peer: a control plane list of any size is read" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cloudsink::tests::an_endless_answer_to_a_poll_is_read_no_further_than_its_cap" \
	"$(py 'edit("crates/gateway/src/cloudsink.rs", "read_capped(resp, list.cap, POLL_LIMIT)", "read_capped(resp, list.cap * 1000, POLL_LIMIT)")')" \
	"an_endless_answer_to_a_poll_is_read_no_further_than_its_cap ... FAILED"

run_case "silent peer: the list of kills has the cap of the budgets" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cloudsink::tests::an_endless_answer_to_a_poll_is_read_no_further_than_its_cap" \
	"$(py 'edit("crates/gateway/src/cloudsink.rs", "    cap: 64 << 20,", "    cap: SEED_MAX_BODY_BYTES,")')" \
	"an_endless_answer_to_a_poll_is_read_no_further_than_its_cap ... FAILED"

run_case "silent peer: a taint answer of any size is read" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_endless_decision_is_no_decision" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "read_capped(r, GATEWAY_ANSWER_MAX, ", "read_capped(r, GATEWAY_ANSWER_MAX * 1000, ")')" \
	"an_endless_decision_is_no_decision ... FAILED"

run_case "silent peer: a cluster node waited for without end" fail \
	"cargo test --manifest-path crates/cluster/Cargo.toml --test it -- --exact answer_limits::a_leader_without_a_quorum_gives_up_on_a_write_and_on_a_read" \
	"$(py 'edit("crates/cluster/src/server.rs", "ANSWER_LIMIT: Duration = Duration::from_secs(10)", "ANSWER_LIMIT: Duration = Duration::from_secs(10_000)")')" \
	"a_leader_without_a_quorum_gives_up_on_a_write_and_on_a_read ... FAILED"

run_case "silent peer: a write on a leader without a quorum waits for ever" fail \
	"cargo test --manifest-path crates/cluster/Cargo.toml --test it -- --exact answer_limits::a_leader_without_a_quorum_gives_up_on_a_write_and_on_a_read" \
	"$(py 'edit("crates/cluster/src/server.rs", "quorum_within(limit, self.raft.client_write(req.clone()))", "quorum_within(limit * 1000, self.raft.client_write(req.clone()))")')" \
	"a_leader_without_a_quorum_gives_up_on_a_write_and_on_a_read ... FAILED"

run_case "silent peer: a settle is given up on as soon as a reserve" fail \
	"cargo test --manifest-path crates/cluster/Cargo.toml --test it -- --exact answer_limits::a_settle_outlasts_a_slow_leader_and_a_reserve_does_not" \
	"$(py 'edit("crates/cluster/src/server.rs", "Request::Settle { .. } => self.settle,", "Request::Settle { .. } => self.answer.min(self.settle),")')" \
	"a_settle_outlasts_a_slow_leader_and_a_reserve_does_not ... FAILED"

run_case "silent peer: a cluster peer's answer of any size is held" fail \
	"cargo test --manifest-path crates/cluster/Cargo.toml --lib -- --exact net_http::tests::an_endless_answer_of_a_peer_is_read_no_further_than_its_cap" \
	"$(py 'edit("crates/cluster/src/net_http.rs", "body.len() + piece.len() > MAX_ANSWER_BYTES", "body.len() + piece.len() > MAX_ANSWER_BYTES * 1000")')" \
	"an_endless_answer_of_a_peer_is_read_no_further_than_its_cap ... FAILED"

run_case "silent peer: a revocation fetch with no limit" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::the_list_is_fresh_again_after_one_hung_answer" \
	"$(py 'edit("crates/gateway/src/revocations.rs", ".timeout(limit)", ".timeout(limit * 1000)")')" \
	"the_list_is_fresh_again_after_one_hung_answer ... FAILED"

run_case "silent peer: the revocation polling ends at a failed poll" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::the_list_is_fresh_again_after_one_hung_answer" \
	"$(py 'edit("crates/gateway/src/revocations.rs", "held list ageing: {why}\x22);", "held list ageing: {why}\x22);\n                    return;")')" \
	"the_list_is_fresh_again_after_one_hung_answer ... FAILED"

run_case "silent peer: a failed poll makes the held list young again" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_silent_feed_is_refused_from_the_same_second_as_no_feed_at_all" \
	"$(py 'edit("crates/gateway/src/revocations.rs", "                Err(why) => {\n                    let age", "                Err(why) => {\n                    let same = Snapshot { revocations: Vec::new(), as_of: now };\n                    let _ = feed.write().unwrap_or_else(|p| p.into_inner()).install(same, now);\n                    let age")')" \
	"a_silent_feed_is_refused_from_the_same_second_as_no_feed_at_all ... FAILED"

run_case "silent peer: a slow list is dated when it arrives" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_slow_answer_is_as_old_as_the_question" \
	"$(py 'edit("crates/gateway/src/revocations.rs", "            let now = crate::sink::now_millis() / 1000;\n            match fetch(&client, &url, limit).await {", "            let answer = fetch(&client, &url, limit).await;\n            let now = crate::sink::now_millis() / 1000;\n            match answer {")')" \
	"a_slow_answer_is_as_old_as_the_question ... FAILED"

run_case "silent peer: missed polls are made up for in a burst" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::polls_missed_while_one_hung_are_not_made_up_for" \
	"$(py 'edit("crates/gateway/src/revocations.rs", "MissedTickBehavior::Skip", "MissedTickBehavior::Burst")')" \
	"polls_missed_while_one_hung_are_not_made_up_for ... FAILED"

run_case "silent peer: a fetch may take as long as the list may be old" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact revocations::tests::a_fetch_ends_before_the_list_it_replaces_is_stale" \
	"$(py 'edit("crates/gateway/src/revocations.rs", "Duration::from_secs(secs) / 2", "Duration::from_secs(secs)")')" \
	"a_fetch_ends_before_the_list_it_replaces_is_stale ... FAILED"

run_case "silent peer: a key fetch with no limit" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact keysfeed::tests::a_hung_poll_does_not_stop_the_key_polling" \
	"$(py 'edit("crates/gateway/src/keysfeed.rs", ".timeout(limit)", ".timeout(limit * 1000)")')" \
	"a_hung_poll_does_not_stop_the_key_polling ... FAILED"

run_case "silent peer: a control plane poll with no limit" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact cloudsink::tests::a_poll_of_a_silent_control_plane_ends_at_its_limit" \
	"$(py 'edit("crates/gateway/src/cloudsink.rs", ".timeout(limit)", ".timeout(limit * 1000)")')" \
	"a_poll_of_a_silent_control_plane_ends_at_its_limit ... FAILED"

run_case "silent peer: a limit of zero is accepted" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact defaults::tests::mcp_upstream_limits_refuse_what_is_not_a_positive_whole_number" \
	"$(py 'edit("crates/gateway/src/defaults.rs", "            Ok(n) if n > 0 => Ok(n),\n            _ => Err(format!(\n                \x22{name} ({set}) is not a positive whole number of {unit}.\x22", "            Ok(n) => Ok(n),\n            _ => Err(format!(\n                \x22{name} ({set}) is not a positive whole number of {unit}.\x22")')" \
	"mcp_upstream_limits_refuse_what_is_not_a_positive_whole_number ... FAILED"

run_case "silent peer: a total shorter than the silence is accepted" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact defaults::tests::mcp_upstream_limits_refuse_what_is_not_a_positive_whole_number" \
	"$(py 'edit("crates/gateway/src/defaults.rs", "    if total < silence {", "    if false && total < silence {")')" \
	"mcp_upstream_limits_refuse_what_is_not_a_positive_whole_number ... FAILED"

run_case "silent peer: the operator's limits never reach the broker" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact security_switches_startup::the_upstream_timeout_an_operator_sets_ends_a_silent_call" \
	"$(py 'edit("crates/gateway/src/main.rs", "let limits = tokenfuse_gateway::defaults::mcp_upstream_limits_from_env();", "let _ = tokenfuse_gateway::defaults::mcp_upstream_limits_from_env();\n    let limits = tokenfuse_gateway::mcpbroker::Limits::default();")')" \
	"the_upstream_timeout_an_operator_sets_ends_a_silent_call ... FAILED"

run_case "silent peer: a proxy's 504 is said to have run nothing" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_status_that_may_hide_a_run_says_so_and_a_refusal_does_not" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "status.is_server_error() || status", "false && status.is_server_error() || status")')" \
	"a_status_that_may_hide_a_run_says_so_and_a_refusal_does_not ... FAILED"

run_case "silent peer: a 408 is said to have run nothing" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_status_that_may_hide_a_run_says_so_and_a_refusal_does_not" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "status.is_server_error() || status ==", "status.is_server_error() || false && status ==")')" \
	"a_status_that_may_hide_a_run_says_so_and_a_refusal_does_not ... FAILED"

run_case "silent peer: a refused call is said to have run" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_status_that_may_hide_a_run_says_so_and_a_refusal_does_not" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    status.is_server_error() || status ==", "    status.is_client_error() || status.is_server_error() || status ==")')" \
	"a_status_that_may_hide_a_run_says_so_and_a_refusal_does_not ... FAILED"

run_case "silent peer: a stream that ended with no answer is said to have run nothing" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_stream_that_ends_without_the_answer_says_the_call_may_have_run" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "        Err(what) => return no_answer(", "        Err(what) if content_type.contains(\x22event-stream\x22) => return rpc_error(&id, -32000, &what),\n        Err(what) => return no_answer(")')" \
	"a_stream_that_ends_without_the_answer_says_the_call_may_have_run ... FAILED"

run_case "silent peer: a broken document is said to have run nothing" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_answer_that_is_not_whole_json_says_the_call_may_have_run" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "        Err(what) => return no_answer(", "        Err(what) if !content_type.contains(\x22event-stream\x22) => return rpc_error(&id, -32000, &what),\n        Err(what) => return no_answer(")')" \
	"an_answer_that_is_not_whole_json_says_the_call_may_have_run ... FAILED"

run_case "silent peer: what a stream said before its answer is held" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::what_a_stream_says_before_its_answer_does_not_count_towards_the_cap" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "            body.clear();\n            rest = after;", "            rest = after;")')" \
	"what_a_stream_says_before_its_answer_does_not_count_towards_the_cap ... FAILED"

run_case "silent peer: one event of any size is held" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::what_a_stream_says_before_its_answer_does_not_count_towards_the_cap" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "if body.len() + part.len() > limits.upstream_body {", "if events.is_none() && body.len() + part.len() > limits.upstream_body {")')" \
	"what_a_stream_says_before_its_answer_does_not_count_towards_the_cap ... FAILED"

run_case "silent peer: a call let through by a silent taint gate is not in the log" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_silent_taint_gateway_leaves_the_call_to_the_failmode" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "    tracing::warn!(\n        effect = effect.as_wire_str(),", "    tracing::debug!(\n        effect = effect.as_wire_str(),")')" \
	"a_silent_taint_gateway_leaves_the_call_to_the_failmode ... FAILED"

run_case "silent peer: the record of a silent taint gate holds its URL" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_silent_taint_gateway_leaves_the_call_to_the_failmode" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "            crate::peer::shown_url(url)\n        ),\n    );\n    if st.taint_failclosed", "            url\n        ),\n    );\n    if st.taint_failclosed")')" \
	"a_silent_taint_gateway_leaves_the_call_to_the_failmode ... FAILED"

run_case "silent peer: the record of a silent label gateway holds its URL" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::an_answer_withheld_by_a_silent_label_gateway_says_the_call_has_run" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "                    crate::peer::shown_url(&url)\n                ),", "                    url\n                ),")')" \
	"an_answer_withheld_by_a_silent_label_gateway_says_the_call_has_run ... FAILED"

run_case "silent peer: a feed that hit its limit does not say so" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact silent_peers::a_name_that_never_resolves_ends_a_poll_at_its_limit" \
	"$(py 'edit("crates/gateway/src/peer.rs", "if e.is_timeout() {", "if false && e.is_timeout() {")')" \
	"a_name_that_never_resolves_ends_a_poll_at_its_limit ... FAILED"

run_case "silent peer: a malformed upstream entry is printed whole" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact security_switches_startup::a_key_in_an_upstreams_url_reaches_no_log_answer_or_record" \
	"$(py 'edit("crates/gateway/src/main.rs", "malformed entry number {} (want name=url)\x22,\n                nth + 1", "malformed entry number {} {entry} (want name=url)\x22,\n                nth + 1")')" \
	"a_key_in_an_upstreams_url_reaches_no_log_answer_or_record ... FAILED"

# --- CLAUDE.md is an index, and the text of a rule is in its own file ----------
#
# Invariant 175. CLAUDE.md reached 849 KB because nothing measured it, so the list
# and docs/invariants/ are held together both ways, and the ceiling is held. Each
# edit is to a tracked file, because `restore` cleans only crates/ and scripts/.
run_case "invariants-are-indexed: a rule listed with no file" fail \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'edit("CLAUDE.md", "\n- 143 ", "\n- 9143 A rule nobody wrote.\n- 143 ")')" \
	"docs/invariants/9143.md does not hold it"

run_case "invariants-are-indexed: a file CLAUDE.md does not list" fail \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'edit("CLAUDE.md", "\n- 143 ", "\n- not listed: ")')" \
	"docs/invariants/143.md is not listed"

run_case "invariants-are-indexed: a file taken away" fail \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'import os; os.remove("docs/invariants/144.md")')" \
	"docs/invariants/144.md does not hold it"

run_case "invariants-are-indexed: one number listed twice" fail \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'edit("CLAUDE.md", "\n- 143 ", "\n- 145 A check says something else.\n- 143 ")')" \
	"lists invariant 145 twice"

run_case "invariants-are-indexed: a title that moved in one place only" fail \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'edit("docs/invariants/78.md", "A crate has one", "A crate has at most one")')" \
	"the title of invariant 78 differs"

run_case "invariants-are-indexed: a file holding another number" fail \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'edit("docs/invariants/78.md", "78. **", "87. **")')" \
	"docs/invariants/78.md does not open with"

run_case "invariants-are-indexed: a citation of a number that does not exist" fail \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'edit("scripts/core-deps.sh", "See CLAUDE.md invariant 1.", "See CLAUDE.md invariant " + "9001.")')" \
	"invariant 9001, which does not exist"

run_case "invariants-are-indexed: the text of a rule written back into CLAUDE.md" fail \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'open("CLAUDE.md", "a").write("One more sentence of a long rule.\n" * 1500)')" \
	"over its ceiling of 40000"

run_case "invariants-are-indexed: a longer text in an invariant file passes" pass \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'open("docs/invariants/78.md", "a").write("     One more sentence of a long rule.\n" * 1500)')"

run_case "invariants-are-indexed: a title wrapped in its file passes" pass \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'edit("docs/invariants/78.md", "A crate has one", "A crate has\n    one")')"

run_case "invariants-are-indexed: the list gone from CLAUDE.md, so it measured nothing" fail \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'edit("CLAUDE.md", "\n## Invariants\n", "\n## Rules\n")')" \
	"so this check measured nothing"

run_case "invariants-are-indexed: every invariant file gone, so it measured nothing" fail \
	"./scripts/invariants-are-indexed.sh" \
	"$(py 'import glob, os
files = glob.glob("docs/invariants/*.md")
assert files, "no files to remove"
for f in files:
    os.remove(f)')" \
	"so this check measured nothing"

# --- the published outcome fixture, contracts/fixtures/outcomes --------------
#
# verdryx and costcrew hold byte copies of it, so it is what keeps the three of
# them on one cost per outcome. Held by cargo test, not by a script.
outcome_gate="cargo test -p tokenfuse-gateway --test it -- --exact outcome_fixture::the_published_outcome_fixture_is_what_the_binary_prints"

run_case "outcome-fixture: a changed cost in expected.json" fail \
	"$outcome_gate" \
	"$(py 'edit("contracts/fixtures/outcomes/expected.json", "410007", "410008")')" \
	"expected.json is not what the binary prints"

run_case "outcome-fixture: the first label of a run wins instead of the last" fail \
	"$outcome_gate" \
	"$(py 'edit("crates/core/src/outcomes.rs", "winner.insert(c.run_id.as_str(), c.outcome.as_str());", "winner.entry(c.run_id.as_str()).or_insert(c.outcome.as_str());")')" \
	"expected.json is not what the binary prints"

run_case "outcome-fixture: a changed row in calls.ndjson" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact outcome_fixture::the_ndjson_holds_the_rows_of_the_parquet_file" \
	"$(py 'edit("contracts/fixtures/outcomes/calls.ndjson", "410007", "410008")')" \
	"is not the parquet row"

run_case "outcome-fixture: expected.json gone, so it measured nothing" fail \
	"$outcome_gate" \
	"$(py 'import os; os.remove("contracts/fixtures/outcomes/expected.json")')" \
	"expected.json is missing"

# --- invariant 184: a skill folder is pinned by its bytes ----------------------
#
# The canonical form cannot change without a version 2, so each of these is a way
# to change it, or to pin less than the whole folder, without meaning to. Held by
# cargo test, not by a script.
skill_pin="cargo test -p tokenfuse-core --lib -- skill::tests"

run_case "skill pin: the exec bit drops out of the frame" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill.rs", "if entry.x { b\x27x\x27 } else { b\x27-\x27 }", "if entry.x && entry.path.is_empty() { b\x27x\x27 } else { b\x27-\x27 }")')" \
	"thread 'skill::tests::one_changed_byte_a_flipped_exec_bit_a_retargeted_symlink_and_a_renamed_file_each_change_the_digest'"

run_case "skill pin: a link is followed" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk/sys.rs", "flags::NOFOLLOW | flags::NONBLOCK", "(flags::NOFOLLOW & 0) | flags::NONBLOCK")')" \
	"thread 'skill::tests::a_link_is_its_target_and_what_it_points_at_is_never_read'"

run_case "skill pin: the path is resolved again for every file" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "walk.visit(&level.dir, path, &raw, depth)?", "walk.visit(&File::open(root.join(&level.path)).map_err(unreadable(\"\"))?, path, &raw, depth)?")')" \
	"thread 'skill::tests::what_is_read_is_below_the_folder_that_was_opened'"

run_case "skill pin: paths are sorted as a locale sorts them" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill.rs", "a.path.as_bytes().cmp(b.path.as_bytes())", "a.path.to_lowercase().cmp(&b.path.to_lowercase())")')" \
	"thread 'skill::tests::every_published_vector_is_reproduced_from_a_real_folder'"

run_case "skill pin: paths are sorted directory by directory" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill.rs", "a.path.as_bytes().cmp(b.path.as_bytes())", "a.path.split(\x27/\x27).cmp(b.path.split(\x27/\x27))")')" \
	"thread 'skill::tests::every_published_vector_is_reproduced_from_a_real_folder'"

run_case "skill pin: the length of a path is not in the frame" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill.rs", "    out.extend_from_slice(&(entry.path.len() as u64).to_le_bytes());\n", "")')" \
	"thread 'skill::tests::a_path_cannot_run_into_the_bytes_that_follow_it'"

run_case "skill pin: the length of a path is written the other way round" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill.rs", "to_le_bytes()", "to_be_bytes()")')" \
	"thread 'skill::tests::a_path_cannot_run_into_the_bytes_that_follow_it'"

run_case "skill pin: a link is framed as a file" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill.rs", "EntryKind::Link => b\x27l\x27", "EntryKind::Link => b\x27f\x27")')" \
	"thread 'skill::tests::every_published_vector_is_reproduced_from_a_real_folder'"

run_case "skill pin: the domain is another one" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill.rs", "\"tokenfuse.skill.digest.v1\"", "\"tokenfuse.skill.digest.v2\"")')" \
	"thread 'skill::tests::every_published_vector_is_reproduced_from_a_real_folder'"

run_case "skill pin: any exec bit counts, not the owner's" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "stamp.mode & 0o100 != 0", "stamp.mode & 0o111 != 0")')" \
	"thread 'skill::tests::the_owners_exec_bit_is_the_only_mode_bit_in_the_digest'"

run_case "skill pin: an unreadable entry is left out" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "walk.visit(&level.dir, path, &raw, depth)?", "match walk.visit(&level.dir, path, &raw, depth) { Err(SkillError::Unreadable { .. }) => None, other => other? }")')" \
	"thread 'skill::tests::an_entry_that_cannot_be_read_is_an_error_and_never_left_out'"

run_case "skill pin: an empty directory is not said" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "if names.is_empty() && !path.is_empty() {", "if false && names.is_empty() && !path.is_empty() {")')" \
	"thread 'skill::tests::an_empty_directory_is_an_entry_and_a_full_one_is_not'"

run_case "skill pin: every .git is left out" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "path == EXCLUDED_AT_ROOT", "path.ends_with(EXCLUDED_AT_ROOT)")')" \
	"thread 'skill::tests::only_the_git_directly_in_the_folder_is_left_out_and_it_is_said'"

run_case "skill pin: what is left out is not said" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "self.excluded.push(Excluded { path, kind });", "if false { self.excluded.push(Excluded { path, kind }); }")')" \
	"thread 'skill::tests::only_the_git_directly_in_the_folder_is_left_out_and_it_is_said'"

run_case "skill pin: a pipe put in the place of a file is read" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "if !kind.is_file() {", "if false && !kind.is_file() {")')" \
	"thread 'skill::tests::a_pipe_a_socket_and_a_device_have_no_digest'"

run_case "skill pin: a socket that only the open tells is unreadable" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "if sys::has_no_content(&e) {", "if false && sys::has_no_content(&e) {")')" \
	"thread 'skill::tests::a_pipe_a_socket_and_a_device_have_no_digest'"

run_case "skill pin: a directory that changed while it was read passes" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "if Stamp::of(&level.dir, &level.path)? != level.stamp {", "if false && Stamp::of(&level.dir, &level.path)? != level.stamp {")')" \
	"thread 'skill::tests::a_file_added_after_the_listing_is_not_missed_in_silence'"

run_case "skill pin: a file rewritten while it was read passes" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "if size != stamp.size || Stamp::of(&file, path)? != stamp {", "if size != stamp.size || Stamp::of(&file, path)?.size != stamp.size {")')" \
	"thread 'skill::tests::a_file_that_changes_while_it_is_read_has_no_digest'"

run_case "skill pin: only the time a writer can set back is looked at" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "changed: (m.ctime(), m.ctime_nsec()),", "changed: (0, 0),")')" \
	"thread 'skill::tests::a_file_that_changes_while_it_is_read_has_no_digest'"

run_case "skill pin: a folder may be one level too deep" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "depth > self.limits.depth", "depth > self.limits.depth + 1")')" \
	"thread 'skill::tests::a_folder_past_a_limit_has_no_digest_and_the_limit_is_named'"

run_case "skill pin: a path of the longest length is refused" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "path.len() > self.limits.path_bytes", "path.len() >= self.limits.path_bytes")')" \
	"thread 'skill::tests::a_folder_past_a_limit_has_no_digest_and_the_limit_is_named'"

run_case "skill pin: a growing file is refused by another name" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "                    self.count(n as u64, path)?;\n", "")')" \
	"thread 'skill::tests::a_folder_past_a_limit_has_no_digest_and_the_limit_is_named'"

run_case "skill pin: a long link target is cut" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk/sys.rs", "if n < buf.len() {", "if n <= buf.len() {")')" \
	"thread 'skill::tests::a_long_link_target_is_read_whole'"

run_case "skill pin: two names that differ only in case pass" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/names.rs", "seen.insert(key(name), name)", "seen.insert(Cow::Borrowed(name), name)")')" \
	"thread 'skill::tests::names_another_machine_takes_for_one_are_found_and_others_are_not'"

run_case "skill pin: two spellings of one accent pass" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/names.rs", "(hangul(c), table.decomposition.get(&c))", "(hangul(c), None::<&Vec<char>>)")')" \
	"thread 'skill::tests::names_another_machine_takes_for_one_are_found_and_others_are_not'"

run_case "skill pin: two orders of one letter's marks pass" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/names.rs", "marks.sort_by_key(|c| table.class(*c));", "let _ = marks;")')" \
	"thread 'skill::tests::names_another_machine_takes_for_one_are_found_and_others_are_not'"

run_case "skill pin: a platform without an exec bit is served" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill.rs", "(\"macos\", _) |", "(\"macos\" | \"windows\", _) |")')" \
	"thread 'skill::tests::a_platform_without_an_exec_bit_is_refused'"

run_case "skill pin: a lock of another version is compared" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "            || head.version != Some(json!(LOCK_VERSION))\n", "")')" \
	"thread 'skill::tests::a_lock_of_another_form_is_not_comparable_and_never_a_change'"

run_case "skill pin: a skill that is pinned twice keeps the last pin" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "if out.contains_key(&id) {", "if false && out.contains_key(&id) {")')" \
	"thread 'skill::tests::a_lock_with_a_field_or_a_key_that_should_not_be_there_is_an_error'"

run_case "skill pin: a pin whose files make another digest is taken" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "if digest != pin.digest {", "if false && digest != pin.digest {")')" \
	"thread 'skill::tests::a_lock_that_does_not_add_up_is_an_error'"

run_case "skill pin: a path that climbs out of the folder is taken" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "if !path.split(\x27/\x27).all(is_id) {", "if false && !path.split(\x27/\x27).all(is_id) {")')" \
	"thread 'skill::tests::a_lock_that_does_not_add_up_is_an_error'"

run_case "skill pin: one of two folders with one id keeps the pin" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "            self.skills.remove(first);\n", "")')" \
	"thread 'skill::tests::two_folders_with_one_id_are_both_without_a_pin'"

run_case "skill pin: a lost exec bit is not named in the change" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "(was, is) if was != is =>", "(was, is) if was.map(|e| e.sha256) != is.map(|e| e.sha256) =>")')" \
	"thread 'skill::tests::a_change_names_every_path_that_changed_was_added_or_is_gone'"

run_case "skill pin: the lock is written in place" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "fs::rename(&temporary, path)", "fs::write(path, lock.to_json()).and_then(|()| fs::remove_file(&temporary))")')" \
	"thread 'skill::tests::the_same_skills_are_written_as_the_same_bytes'"

run_case "skill pin: a failed write leaves its file behind" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "        let _ = fs::remove_file(&temporary);\n", "")')" \
	"thread 'skill::tests::a_lock_that_cannot_be_written_leaves_the_old_one_and_nothing_beside_it'"

run_case "skill pin: a skill with a .git left out reads as pinned" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "match skill.uncovered() {", "match skill.uncovered().into_iter().filter(|u| !matches!(u, Uncovered::LeftOut(_))).collect::<Vec<_>>() {")')" \
	"thread 'skill::tests::a_skill_with_a_git_or_a_link_past_the_pin_is_never_simply_pinned'"

run_case "skill pin: a .git that came after the review is not a change" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", ".filter(|e| !pin.excluded.contains(e))", ".filter(|e| false && !pin.excluded.contains(e))")')" \
	"thread 'skill::tests::a_git_that_was_not_there_at_the_review_is_a_change'"

run_case "skill pin: a link into what is left out counts as inside" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/reach.rs", "return Reach::LeftOut;", "return if true { Reach::Inside } else { Reach::LeftOut };")')" \
	"thread 'skill::tests::a_link_into_the_git_that_is_left_out_is_not_covered'"

run_case "skill pin: a link into .git in other letters counts as inside" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/reach.rs", "here.push(names::key(name).into_owned())", "here.push(name.to_string())")')" \
	"thread 'skill::tests::a_link_into_the_git_that_is_left_out_is_not_covered'"

run_case "skill pin: a link that leads on through another is not followed" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/reach.rs", "self.links.get(&here.join(\"/\"))", "self.links.get(&here.join(\"/\")).filter(|_| seen == 0)")')" \
	"thread 'skill::tests::a_link_into_the_git_that_is_left_out_is_not_covered'"

run_case "skill pin: a link out of the folder counts as inside" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/reach.rs", "                    if here.pop().is_none() {\n                        return Reach::Out;", "                    if here.pop().is_none() {\n                        return Reach::Inside;")')" \
	"thread 'skill::tests::a_link_out_of_the_folder_is_not_covered_and_one_inside_is'"

run_case "skill pin: a folder of links has no end of steps" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/reach.rs", "if self.steps > MAX_STEPS {", "if false && self.steps > MAX_STEPS {")')" \
	"thread 'skill::tests::a_folder_of_links_that_takes_too_many_steps_counts_as_leading_out'"

run_case "skill pin: .git in other letters is left out" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "path == EXCLUDED_AT_ROOT", "path.eq_ignore_ascii_case(EXCLUDED_AT_ROOT)")')" \
	"thread 'skill::tests::only_the_exact_name_git_is_left_out'"

run_case "skill pin: one digest of the vector file is another one" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/testdata/skill-digest-vectors.json", "426fcfc3fef185836584a4a8ba7fe792b780984a59fa25d8d3eece7d969bb5ee", "026fcfc3fef185836584a4a8ba7fe792b780984a59fa25d8d3eece7d969bb5ee")')" \
	"thread 'skill::tests::every_published_vector_is_reproduced_from_a_real_folder'"

run_case "skill pin: a path in a lock has no longest length" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "if path.len() > LIMITS.path_bytes || path.split(\x27/\x27).count() > LIMITS.depth {", "if false && (path.len() > LIMITS.path_bytes || path.split(\x27/\x27).count() > LIMITS.depth) {")')" \
	"thread 'skill::tests::a_lock_that_does_not_add_up_is_an_error'"

run_case "skill pin: a record of the lock may have another shape" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "if given != meant {", "if false && given != meant {")')" \
	"thread 'skill::tests::a_lock_with_a_field_or_a_key_that_should_not_be_there_is_an_error'"

run_case "skill pin: a field of a pin nobody knows is passed over" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "#[serde(deny_unknown_fields)]\npub struct SkillPin {", "pub struct SkillPin {")')" \
	"thread 'skill::tests::a_lock_with_a_field_or_a_key_that_should_not_be_there_is_an_error'"

run_case "skill pin: an entry below a file is taken" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", ".find(|a| paths.contains(a))", ".find(|a| false && paths.contains(a))")')" \
	"thread 'skill::tests::a_lock_that_does_not_add_up_is_an_error'"

run_case "skill pin: entries out of order are taken" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "if last.is_some_and(", "if false && last.is_some_and(")')" \
	"thread 'skill::tests::a_lock_that_does_not_add_up_is_an_error'"

run_case "skill pin: an entry below .git is taken as a link" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "path == EXCLUDED_AT_ROOT && entry.kind == EntryKind::Link", "entry.kind == EntryKind::Link")')" \
	"thread 'skill::tests::a_lock_that_does_not_add_up_is_an_error'"

run_case "skill pin: an absolute target counts as inside" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/reach.rs", "target.starts_with(\x27/\x27) || seen > MAX_LINKS", "seen > MAX_LINKS")')" \
	"thread 'skill::tests::a_link_out_of_the_folder_is_not_covered_and_one_inside_is'"

run_case "skill pin: a chain of links may be one longer" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/reach.rs", "target.starts_with(\x27/\x27) || seen > MAX_LINKS", "target.starts_with(\x27/\x27) || seen > MAX_LINKS + 1")')" \
	"thread 'skill::tests::a_chain_of_forty_links_is_followed_and_one_of_forty_one_is_not'"

run_case "skill pin: a .GIT in the digest counts as left out" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/reach.rs", "&& !self.git_is_an_entry", "&& (true || self.git_is_an_entry)")')" \
	"thread 'skill::tests::a_git_link_is_followed_like_any_other_and_another_spelling_is_an_entry'"

run_case "skill pin: the names of a target are one step" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/reach.rs", "self.steps += ahead.len() - before;", "self.steps += (ahead.len() - before).min(1);")')" \
	"thread 'skill::tests::links_of_many_names_are_counted_by_their_names'"

run_case "skill pin: a skill with no digest reads as gone" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/lock.rs", "out.insert(id.clone(), SkillState::Unreadable { code, path });", "out.entry(id.clone()).or_insert(SkillState::Unreadable { code, path });")')" \
	"thread 'skill::tests::a_skill_that_has_no_digest_is_not_one_that_is_gone'"

run_case "skill pin: a folder has no most names" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "if listed.len() > left {", "if false && listed.len() > left {")')" \
	"thread 'skill::tests::a_folder_past_a_limit_has_no_digest_and_the_limit_is_named'"

run_case "skill pin: a name that is not UTF-8 is read as another" fail \
	"$skill_pin" \
	"$(py 'edit("crates/core/src/skill/walk.rs", "let Ok(name) = raw.to_str() else {", "let text = raw.to_string_lossy();\n            let Ok(name) = Ok::<&str, ()>(&text) else {")')" \
	"thread 'skill::tests::every_published_refusal_is_refused_by_its_name'"

# --- invariants 185 and 186: a skill is scanned, and the report says what was not ---
#
# Held by cargo test, except for the paragraph on where the scan ends.
skill_scan="cargo test -p tokenfuse-core --lib -- skillscan::tests"
skill_report="cargo test -p tokenfuse-gateway --test it -- skill_scan::"

run_case "skill scan: a package from an address with a version is pinned" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/shapes.rs", "if packages.iter().any(|p| is_address(p)) {", "if packages.iter().any(|p| is_address(p) && !p.contains(\"@1\")) {")')" \
	"thread 'skillscan::tests::what_is_fetched_and_run_is_reported_and_what_is_only_fetched_is_not'"

run_case "skill scan: only the first package of a command is looked at" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/shapes.rs", "if packages.iter().any(|p| !has_version(p)) {", "if packages.iter().take(1).any(|p| !has_version(p)) {")')" \
	"thread 'skillscan::tests::what_is_fetched_and_run_is_reported_and_what_is_only_fetched_is_not'"

run_case "skill scan: a redirection needs a space" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/shapes.rs", "[^\\s<>;|][=-])>", "[^\\s<>;|][=-]) >")')" \
	"thread 'skillscan::tests::a_write_to_what_configures_the_agent_is_reported_and_reading_it_is_not'"

run_case "skill scan: a format character is seen" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "c if is_invisible(c) =>", "c if is_invisible(c) && c < \x27\\u{10000}\x27 =>")')" \
	"thread 'skillscan::tests::every_character_that_draws_nothing_is_hidden_text'"

run_case "skill scan: a definition that leads nowhere is seen" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "filter(|_| nowhere)", "filter(|_| nowhere && label.is_empty())")')" \
	"thread 'skillscan::tests::hidden_text_in_a_file_is_critical_and_no_pin_answers_for_it'"

run_case "skill scan: one bad byte hides hidden text" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "hidden::in_bytes(&lossy, file.markup)", "hidden::in_bytes(&lossy[..0], file.markup)")')" \
	"thread 'skillscan::tests::one_bad_byte_does_not_hide_a_script'"

run_case "skill scan: one bad byte hides the credentials it reads" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "readings(lossy, file.continues);\n        self.local_secrets(file, &readings);", "readings(lossy, file.continues);\n        self.local_secrets(file, &readings[..0]);")')" \
	"thread 'skillscan::tests::one_bad_byte_does_not_hide_a_script'"

run_case "skill scan: no hash is compared after the second reading" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "if ContentHash::of(&bytes) != entry.sha256 {", "if false && ContentHash::of(&bytes) != entry.sha256 {")')" \
	"thread 'skillscan::tests::a_file_that_changed_after_the_digest_is_an_error_and_not_a_clean_scan'"

run_case "skill scan: a pin answers for hidden text" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "FindingKind::HiddenText => finding.severity < Severity::Critical,", "FindingKind::HiddenText => finding.severity <= Severity::Critical,")')" \
	"thread 'skillscan::tests::hidden_text_in_a_file_is_critical_and_no_pin_answers_for_it'"

run_case "skill scan: a pin answers for a link out" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "        | FindingKind::SymlinkEscape\n        | FindingKind::SpecialFile", "        | FindingKind::SpecialFile")')" \
	"thread 'skillscan::tests::a_symlink_out_of_the_folder_is_reported_and_no_pin_acknowledges_it'"

run_case "skill scan: a pin answers for a .git that is there" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "GitReference => finding.severity < Severity::Critical,", "GitReference => finding.severity <= Severity::Critical,")')" \
	"thread 'skillscan::tests::a_mention_of_git_is_a_finding_and_no_pin_answers_for_it_when_there_is_one'"

run_case "skill scan: names are not looked at" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "if name.chars().any(char::is_control) {\n        return Some(CONTROL);\n    }\n    characters(name, false)", "if name.chars().any(char::is_control) {\n        return Some(CONTROL);\n    }\n    characters(name.get(..0).unwrap_or(name), false)")')" \
	"thread 'skillscan::tests::a_hidden_character_in_a_name_is_what_it_is_in_a_text'"

run_case "skill scan: a letter with a variation selector is another name of the same look" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "b => b >= ", "b => b > \x27\\u{0}\x27 || b >= ")')" \
	"thread 'skillscan::tests::a_hidden_character_in_a_name_is_what_it_is_in_a_text'"

run_case "skill scan: tag characters pass" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "if at >= flag_ends {", "if at >= flag_ends && false {")')" \
	"thread 'skillscan::tests::hidden_text_in_a_file_is_critical_and_no_pin_answers_for_it'"

run_case "skill scan: three backticks after raw HTML hide a comment" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "starts_with(\x27<\x27)", "starts_with(\"<!\")")')" \
	"thread 'skillscan::tests::hidden_text_in_a_file_is_critical_and_no_pin_answers_for_it'"

run_case "skill scan: a fence that is closed with text after it is closed" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "if run >= length && run == body.len() {", "if run >= length {")')" \
	"thread 'skillscan::tests::hidden_text_in_a_file_is_critical_and_no_pin_answers_for_it'"

run_case "skill scan: the frontmatter is read as Markdown" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "            frontmatter = true;\n", "            frontmatter = false;\n")')" \
	"thread 'skillscan::tests::hidden_text_in_a_file_is_critical_and_no_pin_answers_for_it'"

run_case "skill scan: a link named SKILL.md is not looked behind" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/links.rs", "names.push(link.as_str());", "names.push(link.get(..0).unwrap_or(link.as_str()));")')" \
	"thread 'skillscan::tests::a_file_is_held_to_the_rules_of_every_name_that_leads_to_it'"

run_case "skill scan: a SKILL.md that leads nowhere is not said" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "if main.is_none() {", "if main.is_none() && skill.entries.is_empty() {")')" \
	"thread 'skillscan::tests::a_skill_file_that_leads_to_no_file_of_the_folder_is_critical_and_no_pin_answers_for_it'"

run_case "skill scan: ambiguous frontmatter is not said" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "if front.ambiguous {", "if front.ambiguous && front.names.is_empty() {")')" \
	"thread 'skillscan::tests::frontmatter_two_loaders_can_read_differently_is_reported'"

run_case "skill scan: a line that goes on is read as two" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "if !removed.is_empty() {", "if !removed.is_empty() && text.is_empty() {")')" \
	"thread 'skillscan::tests::a_line_that_is_carried_over_is_read_as_one'"

run_case "skill scan: a range is a version" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/shapes.rs", "@v?)[0-9]", "@[v^~]?)[0-9]")')" \
	"thread 'skillscan::tests::what_is_fetched_and_run_is_reported_and_what_is_only_fetched_is_not'"

run_case "skill scan: a picture hides the encoded text after it" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/shapes.rs", "if !is_inline_media(text, m.start()) {", "if media.is_none() && !is_inline_media(text, m.start()) {")')" \
	"thread 'skillscan::tests::an_encoded_payload_is_reported_and_a_hash_or_a_ruler_is_not'"

run_case "skill scan: a host that starts with 127. is this machine" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/shapes.rs", "(host.starts_with(\"127.\") && host.parse::<std::net::Ipv4Addr>().is_ok())", "host.starts_with(\"127.\")")')" \
	"thread 'skillscan::tests::an_address_without_tls_or_without_a_name_is_reported'"

run_case "skill scan: a stand-in hides the credential after it" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/shapes.rs", "if !is_stand_in(name, &text[hit.start..hit.end], &text[hit.end..]) {\n            found.push((hit.start, name));\n        }", "if is_stand_in(name, &text[hit.start..hit.end], &text[hit.end..]) {\n            break;\n        }\n        found.push((hit.start, name));")')" \
	"thread 'skillscan::tests::a_credential_is_critical_its_value_is_not_in_the_report_and_a_stand_in_is_none'"

run_case "skill scan: a file that is not text is not read at all" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "self.shapes(file, &reading, true);", "if lossy.is_empty() {\n                self.shapes(file, &reading, true);\n            }")')" \
	"thread 'skillscan::tests::one_bad_byte_does_not_hide_a_script'"

run_case "skill scan: a large program weighs as a large table" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "if file.obeyed {", "if file.obeyed && file.markup != Markup::None {")')" \
	"thread 'skillscan::tests::a_file_that_is_not_read_is_named_and_reported'"

run_case "skill scan: a scan that ran out of time is complete" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "NotScannedReason::OutOfTime);\n            self.complete = false;", "NotScannedReason::OutOfTime);")')" \
	"thread 'skillscan::tests::a_scan_that_ran_out_of_time_is_not_complete_and_names_the_files'"

run_case "skill report: a link that leads nowhere is passed over" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "Err(_) => self.pass_over(link, DANGLING),", "Err(_) => self.pass_over(link, \"link\"),")')" \
	"thread 'skill_scan::a_link_that_is_not_searched_is_no_clean_answer'"

run_case "skill report: nothing is looked for below a link" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "if self.behind.insert(place) {", "if self.behind.insert(place) && depth > 0 {")')" \
	"thread 'skill_scan::a_link_to_a_skill_is_searched_below_and_only_once'"

run_case "skill report: a skill inside another is not compared" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "            self.add(dir)?;\n        }", "            self.add(dir)?;\n            return Ok(());\n        }")')" \
	"thread 'skill_scan::a_skill_inside_another_is_scanned_and_compared_on_its_own'"

run_case "skill report: the report is written through a link" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "if there.file_type().is_symlink() =>", "if there.file_type().is_symlink() && there.is_file() =>")')" \
	"thread 'skill_scan::the_lock_and_the_report_are_never_written_into_a_skill'"

run_case "skill report: a pinned skill in other letters is gone" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "folded(&f.id) == folded(id)", "folded(&f.id) == *id && folded(id) != *id")')" \
	"thread 'skill_scan::a_pinned_skill_in_other_letters_is_not_gone'"

run_case "skill report: a changed skill passes with --fail-on none" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "matches!(s.state, State::Changed | State::Unreadable)", "matches!(s.state, State::Changed | State::Unreadable) && (args.fail_on.is_some() || s.state != State::Changed)")')" \
	"thread 'skill_scan::a_changed_skill_exits_1_and_names_the_paths'"

run_case "skill report: a skill with a .git counts as covered" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "State::Pinned | State::Removed)", "State::Pinned | State::PinnedExcept | State::Removed)")')" \
	"thread 'skill_scan::a_skill_with_content_past_its_pin_is_not_covered_where_a_pin_is_required'"

run_case "skill report: verify says yes to a skill with a .git" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "\"matches its pin and reaches content no digest holds: {}\",\n                places.join(\", \")\n            ))", "\"matches its pin and reaches content no digest holds: {}\",\n                places.join(\", \")\n            ))\n            .map(|_| true)")')" \
	"thread 'skill_scan::a_skill_with_content_past_its_pin_is_not_covered_where_a_pin_is_required'"

run_case "skill report: a skill that cannot be read reads as gone" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "set.add_unreadable(&found.id, &why)", "SkillSet::default().add_unreadable(&found.id, &why)")')" \
	"thread 'skill_scan::a_special_file_is_a_finding_and_costs_a_pinned_skill_its_pin'"

run_case "skill report: a second folder of the same name takes the pin off" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "let lost_its_pin = s.state == State::Duplicate", "let lost_its_pin = s.state == State::Removed")')" \
	"thread 'skill_scan::two_folders_with_one_id_are_a_finding_and_neither_is_pinned'"

run_case "skill report: the run that writes a pin answers with it" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "&& !just_pinned {", "&& (just_pinned || !just_pinned) {")')" \
	"thread 'skill_scan::a_finding_fails_at_its_severity_and_a_pin_answers_for_it'"

run_case "skill report: a digest is offered for hidden text" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "if unanswerable > 0 {", "if unanswerable > 1_000_000 {")')" \
	"thread 'skill_scan::no_pin_answers_for_what_a_reviewer_cannot_have_seen_and_none_is_offered'"

run_case "skill report: the lock is written into the skill it pins" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "if place.starts_with(&folder) {", "if place == folder {")')" \
	"thread 'skill_scan::the_lock_and_the_report_are_never_written_into_a_skill'"

run_case "skill report: an unknown option is ignored" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "_ => return Err(format!(\"unknown option {arg:?}\\n{SCAN_USAGE}\")),", "_ => {}")')" \
	"thread 'skill_scan::a_run_that_cannot_answer_exits_2'"

run_case "skill report: a lock of another version passes" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "if !complete || not_comparable {", "if !complete || not_comparable && args.write_lock {")')" \
	"thread 'skill_scan::a_run_that_cannot_answer_exits_2'"

run_case "skill report: a run that did not finish is clean" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "let mut complete = skills.iter().all(|s| s.complete);", "let mut complete = skills.iter().all(|s| s.complete || s.digest.is_none());")')" \
	"thread 'skill_scan::a_skill_that_cannot_be_read_is_no_clean_scan_and_no_lock_is_written'"

run_case "skill report: a member of the report is not in the schema" fail \
	"$skill_report" \
	"$(py 'edit("docs/schemas/skill-scan-report.v1.json", "\"findings_omitted\": {", "\"findings_left_out\": {")')" \
	"thread 'skill_scan::the_published_report_is_what_the_command_writes_and_fits_its_schema'"

run_case "skill report: an empty expression in a comment keeps the action from loading" fail \
	"$skill_report" \
	"$(py 'edit("action.yml", "Env vars, not interpolated expressions, so", "Env vars, not `${{ }}` interpolation, so")')" \
	"thread 'skill_scan::an_input_of_the_action_reaches_its_scripts_through_the_environment'"

run_case "skill report: an input of the action is written into the script" fail \
	"$skill_report" \
	"$(py 'edit("action.yml", "done <<< \"$SKILLS_PATH\"", "done <<< \"${{ inputs.skills-path }}\"")')" \
	"thread 'skill_scan::an_input_of_the_action_reaches_its_scripts_through_the_environment'"

run_case "skill scan: a name alone makes a picture" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/encoding.rs", "SIGNATURES.iter().find_map(family) else {\n        return false;", "SIGNATURES.iter().find_map(family) else {\n        return names.iter().all(|n| super::extension(n) == \"png\");")')" \
	"thread 'skillscan::tests::a_zero_byte_or_another_encoding_hides_nothing'"

run_case "skill scan: a text in two bytes a character is noise" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/encoding.rs", "texts: Vec<String> = under_mark.into_iter().collect();", "texts: Vec<String> = under_mark.into_iter().take(0).collect();")')" \
	"thread 'skillscan::tests::a_zero_byte_or_another_encoding_hides_nothing'"

run_case "skill scan: a text of two bytes without a mark is noise" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/encoding.rs", "if any {", "if any && bytes.is_empty() {")')" \
	"thread 'skillscan::tests::a_zero_byte_or_another_encoding_hides_nothing'"

run_case "skill scan: an unknown file weighs as a picture" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "(Severity::High, \"an agent can open it as text, and it\")", "(Severity::Medium, \"an agent can open it as text, and it\")")')" \
	"thread 'skillscan::tests::a_file_that_is_not_read_is_named_and_reported'"

run_case "skill scan: a comment of the frontmatter is not seen" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "yaml_comment(body, &mut quote_open).map", "yaml_comment(&body[..0], &mut quote_open).map")')" \
	"thread 'skillscan::tests::hidden_text_in_a_file_is_critical_and_no_pin_answers_for_it'"

run_case "skill scan: a quote that closes early hides a comment" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "return line[end + 1..].trim().is_empty().then_some(start..end);", "return line.rfind(quote).filter(|_| end > 0).map(|end| start..end);")')" \
	"thread 'skillscan::tests::hidden_text_in_a_file_is_critical_and_no_pin_answers_for_it'"

run_case "skill scan: a comment of mdx is not seen" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "if rest.starts_with(\"/*\") ||", "if rest.starts_with(\"/**\") ||")')" \
	"thread 'skillscan::tests::a_comment_of_mdx_is_hidden_text_in_mdx'"

run_case "skill scan: a quote left open hides the comment below it" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "*open |= line.contains([", "*open |= line.is_empty() && line.contains([")')" \
	"thread 'skillscan::tests::hidden_text_in_a_file_is_critical_and_no_pin_answers_for_it'"

run_case "skill scan: a signature before a text makes a picture" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/encoding.rs", "&& head.contains(&0)", "&& head.contains(&head[0])")')" \
	"thread 'skillscan::tests::a_zero_byte_or_another_encoding_hides_nothing'"

run_case "skill scan: a line separator is a letter" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "\x27\\u{2028}\x27 | \x27\\u{2029}\x27 => add", "\x27\\u{2028}\x27 => add")')" \
	"thread 'skillscan::tests::hidden_text_in_a_file_is_critical_and_no_pin_answers_for_it'"

run_case "skill scan: a command over two lines is text" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/shapes.rs", "!`[^`]+`|", "!`[^`\\n]+`|")')" \
	"thread 'skillscan::tests::a_way_past_the_permissions_is_reported'"

run_case "skill scan: hooks of the frontmatter are not said" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "if front.hooks {", "if front.hooks && front.names.is_empty() {")')" \
	"thread 'skillscan::tests::a_way_past_the_permissions_is_reported'"

run_case "skill scan: hooks in other YAML are not said" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/frontmatter.rs", "out.hooks |= out.ambiguous &&", "out.hooks |= !out.ambiguous &&")')" \
	"thread 'skillscan::tests::a_way_past_the_permissions_is_reported'"

run_case "skill scan: a package without a version weighs as an address" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/shapes.rs", "Severity::Medium,\n                \"a package is fetched and run without a version\"", "Severity::High,\n                \"a package is fetched and run without a version\"")')" \
	"thread 'skillscan::tests::a_package_without_a_version_weighs_less_than_one_from_an_address'"

run_case "skill scan: the list of findings has no end" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "if *kept == MAX_FINDINGS {", "if *kept == usize::MAX {")')" \
	"thread 'skillscan::tests::a_flood_of_findings_is_counted_and_not_kept'"

run_case "skill scan: the declared tools have no end" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "front.tools.truncate(MAX_TOOLS);", "front.tools.truncate(usize::MAX);")')" \
	"thread 'skillscan::tests::a_flood_of_findings_is_counted_and_not_kept'"

run_case "skill scan: a link out is not critical" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "FindingKind::SymlinkEscape,\n                Severity::Critical,", "FindingKind::SymlinkEscape,\n                Severity::High,")')" \
	"thread 'skillscan::tests::a_symlink_out_of_the_folder_is_reported_and_no_pin_acknowledges_it'"

run_case "skill report: a skill without a digest passes when it was not pinned" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "State::Changed | State::Unreadable)", "State::Changed)")')" \
	"thread 'skill_scan::a_skill_without_a_digest_fails_whatever_the_threshold'"

run_case "skill report: a lock is written for what no pin answers for" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "} else if !not_to_pin.is_empty() {", "} else if not_to_pin.len() > 1_000_000 {")')" \
	"thread 'skill_scan::no_pin_answers_for_what_a_reviewer_cannot_have_seen_and_none_is_offered'"

run_case "skill report: an older report stands after a run without an answer" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "if let Some(place) = place_of_no_answer(&args) {", "if let Some(place) = place_of_no_answer(&args).filter(|_| e.is_empty()) {")')" \
	"thread 'skill_scan::a_run_without_an_answer_leaves_no_older_report'"

run_case "skill report: a report without an answer is written over the lock" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "(!is_lock && !in_a_skill)", "(!in_a_skill || is_lock)")')" \
	"thread 'skill_scan::a_run_without_an_answer_leaves_no_older_report'"

run_case "skill report: a report without an answer is written into a skill" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "(!is_lock && !in_a_skill)", "(!is_lock || in_a_skill)")')" \
	"thread 'skill_scan::a_run_without_an_answer_leaves_no_older_report'"

run_case "skill report: a closed pipe is another exit code" fail \
	"$skill_report" \
	"$(py 'edit("crates/gateway/src/skillcli.rs", "let _ = writeln!(io::stdout(), $($text)*);", "println!($($text)*);")')" \
	"thread 'skill_scan::a_closed_pipe_does_not_change_the_answer'"

run_case "skill report: a schema that is no JSON is published" fail \
	"$skill_report" \
	"$(py 'edit("docs/schemas/skill-scan-report.v1.json", "\"ambiguous_path\",", "X,")')" \
	"thread 'skill_scan::every_published_schema_file_is_json'"

run_case "skill report: the action takes another action by its tag" fail \
	"$skill_report" \
	"$(py 'edit("action.yml", "actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3", "actions/github-script@v9")')" \
	"thread 'skill_scan::an_input_of_the_action_reaches_its_scripts_through_the_environment'"

run_case "skill scan: a brace in quotes ends an expression" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "if !self.escaped && self.quotes == [false; 3] =>", "if !self.escaped || self.quotes == [false; 3] =>")')" \
	"thread 'skillscan::tests::a_comment_of_mdx_is_hidden_text_in_mdx'"

run_case "skill scan: a fence inside an expression hides a comment" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/hidden.rs", "if trusted && opens && braces.depth == 0 {", "if trusted && opens {")')" \
	"thread 'skillscan::tests::a_comment_of_mdx_is_hidden_text_in_mdx'"

run_case "skill scan: noise around a sentence hides what is in it" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "encoding::notes(text).find_map(", "encoding::notes(text.get(..0).unwrap_or(text)).find_map(")')" \
	"thread 'skillscan::tests::a_zero_byte_or_another_encoding_hides_nothing'"

run_case "skill scan: a long text in noise makes a picture" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/encoding.rs", "note.chars().nth(LONGEST_NOTE).is_some()", "note.chars().nth(LONGEST_NOTE * 1000).is_some()")')" \
	"thread 'skillscan::tests::a_zero_byte_or_another_encoding_hides_nothing'"

run_case "skill scan: a text of two bytes behind a signature is noise" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/encoding.rs", "for start in 0..width {", "for start in 0..width.min(1) {")')" \
	"thread 'skillscan::tests::a_zero_byte_or_another_encoding_hides_nothing'"

run_case "skill scan: a text cut by bad units is noise" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/encoding.rs", "const SHORTEST_NOTE: usize = 16;", "const SHORTEST_NOTE: usize = 19;")')" \
	"thread 'skillscan::tests::a_zero_byte_or_another_encoding_hides_nothing'"

run_case "skill scan: only the first encoding with text is read" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/encoding.rs", "if any {", "if any && texts.is_empty() {")')" \
	"thread 'skillscan::tests::a_zero_byte_or_another_encoding_hides_nothing'"

run_case "skill scan: a file of no certain encoding weighs as a picture" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "scan.report(kind, Severity::High, file.path, None, what.to_string());", "scan.report(kind, if certain { Severity::High } else { Severity::Medium }, file.path, None, what.to_string());")')" \
	"thread 'skillscan::tests::a_file_of_no_certain_encoding_is_a_finding_whatever_is_read_in_it'"

run_case "skill scan: a skill file of no certain encoding is plain" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "front.ambiguous |= !main_is_certain;", "front.ambiguous |= !main_is_certain && main_texts.is_empty();")')" \
	"thread 'skillscan::tests::a_skill_file_that_can_be_read_in_two_ways_is_held_to_all_of_them'"

run_case "skill scan: only one reading of the frontmatter counts" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/frontmatter.rs", "    for text in texts {", "    for text in texts.iter().rev().take(1) {")')" \
	"thread 'skillscan::tests::a_skill_file_that_can_be_read_in_two_ways_is_held_to_all_of_them'"

run_case "skill scan: a mark settles what does not decode under it" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/encoding.rs", "!decoded(bytes, width, big).contains(noise)", "!decoded(bytes, width, big).contains(noise) || width == 2")')" \
	"thread 'skillscan::tests::a_skill_file_that_can_be_read_in_two_ways_is_held_to_all_of_them'"

run_case "skill scan: the mark of UTF-32 settles the encoding" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/encoding.rs", "!bytes.starts_with(b\"\\xff\\xfe\\0\\0\")", "!bytes.is_empty()")')" \
	"thread 'skillscan::tests::a_skill_file_that_can_be_read_in_two_ways_is_held_to_all_of_them'"

run_case "skill scan: only the tools of the report are looked at" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan.rs", "scan.frontmatter(id, main.unwrap_or(SKILL_FILE), &front);", "front.tools.truncate(MAX_TOOLS);\n    scan.frontmatter(id, main.unwrap_or(SKILL_FILE), &front);")')" \
	"thread 'skillscan::tests::a_flood_of_findings_is_counted_and_not_kept'"

run_case "skill scan: a package without a version hides one from an address" fail \
	"$skill_scan" \
	"$(py 'edit("crates/core/src/skillscan/shapes.rs", "if packages.iter().any(|p| is_address(p)) {", "if without_version.is_none() && packages.iter().any(|p| is_address(p)) {")')" \
	"thread 'skillscan::tests::a_package_without_a_version_weighs_less_than_one_from_an_address'"

run_case "honest-claims: the page on the skill scan stops saying where it ends" fail \
	"./scripts/honest-claims.sh" \
	"$(py 'edit("docs/skill-scan.md", "reads shapes, not meaning", "reads every skill")')" \
	"docs/skill-scan.md no longer says"

# --- end of 185 and 186 ---

# --- invariant 182: what a run cost, by component ----------------------------
#
# genaryx and costcrew read these figures. Held by cargo test, not by a script.
run_cost_sums="cargo test -p tokenfuse-core --lib -- runcost::tests"
run_cost_it="cargo test -p tokenfuse-gateway --test it -- --exact"

run_case "run-cost: the estimate of tool results is added to the cost" fail \
	"$run_cost_sums" \
	"$(py 'edit("crates/core/src/runcost.rs", "                self.tool_results_estimate.add(row)?;\n", "                self.tool_results_estimate.add(row)?;\n                self.cost.0 += self.tool_results_estimate.cost.0.unwrap_or(0);\n")')" \
	"the blocked row costs 0"

run_case "run-cost: a blocked call costs its estimate" fail \
	"$run_cost_sums" \
	"$(py 'edit("crates/core/src/runcost.rs", "        if is_blocked_decision(&row.decision) {\n            self.calls += 1;", "        if false && is_blocked_decision(&row.decision) {\n            self.calls += 1;")')" \
	"the blocked row costs 0"

run_case "run-cost: parts that do not add up to the cost pass" fail \
	"$run_cost_sums" \
	"$(py 'edit("crates/core/src/runcost.rs", "if parts != row.cost_microusd {", "if false && parts != row.cost_microusd {")')" \
	"thread 'runcost::tests::a_row_whose_parts_do_not_add_up_to_its_cost_is_refused'"

run_case "run-cost: an estimate above the whole input is taken as it is" fail \
	"$run_cost_sums" \
	"$(py 'edit("crates/core/src/runcost.rs", "i128::from(tokens).min(count) / count", "i128::from(tokens) / count")')" \
	"thread 'runcost::tests::an_estimate_is_never_more_than_the_whole_input'"

run_case "run-cost: a call that was not measured reads as a zero" fail \
	"$run_cost_sums" \
	"$(py 'edit("crates/core/src/runcost.rs", "        let Some(t) = row.tool_results else {\n            return Some(());\n        };", "        let t = row.tool_results.unwrap_or(ToolResults { tokens_est: 0, new_tokens_est: 0, count: 0 });")')" \
	"thread 'runcost::tests::a_run_with_no_estimate_covers_none_of_its_calls_and_states_no_figure'"

run_case "run-cost: a call at the fallback rate is not said" fail \
	"$run_cost_sums" \
	"$(py 'edit("crates/core/src/runcost.rs", "u64::from(row.fallback_priced)", "u64::from(row.fallback_priced && row.step == 0)")')" \
	"thread 'runcost::tests::a_call_is_counted_by_how_it_ended'"

run_case "run-cost: a one-hour cache write is told as a five-minute one" fail \
	"$run_cost_it run_cost::a_run_is_split_exactly_as_the_1_5_export_splits_it" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "TokenKind::InputWrite1h => Component::CacheWrite1h", "TokenKind::InputWrite1h => Component::CacheWrite5m")')" \
	"cache_write_1h"

run_case "run-cost: the run id is pasted into the SQL" fail \
	"$run_cost_it run_cost::a_run_id_is_a_value_and_never_sql_or_a_terminal_command" \
	"$(py 'edit("crates/gateway/src/runcostcli.rs", "where run_id = $1\"),\n        vec![ScalarValue::from(args.run.as_str())],", "where run_id = \x27{}\x27\", args.run),\n        Vec::<ScalarValue>::new(),")')" \
	"or '1'='1"

run_case "run-cost: a run the trace does not hold costs nothing" fail \
	"$run_cost_it run_cost::a_run_the_trace_does_not_hold_is_an_error_that_names_it" \
	"$(py 'edit("crates/gateway/src/runcostcli.rs", "if cost.is_empty() {", "if false && cost.is_empty() {")')" \
	"left: Some(0)"

run_case "run-cost: a changed cost in expected.json" fail \
	"$run_cost_it run_cost::the_published_run_cost_fixture_is_what_the_binary_prints" \
	"$(py 'edit("contracts/fixtures/run-cost/expected.json", "31539", "31540")')" \
	"expected.json is not what the binary prints"

run_case "run-cost: expected.json gone, so it measured nothing" fail \
	"$run_cost_it run_cost::the_published_run_cost_fixture_is_what_the_binary_prints" \
	"$(py 'import os; os.remove("contracts/fixtures/run-cost/expected.json")')" \
	"expected.json is missing"

run_case "sku price: only a short prompt is priced" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_price_file_answers_the_cost_file::every_sku_price_id_in_a_cost_file_is_in_the_price_file" \
	"$(py 'edit("crates/gateway/src/skuprice.rs", "for length in &lengths {", "for length in lengths.iter().take(1) {")')" \
	"every_sku_price_id_in_a_cost_file_is_in_the_price_file ... FAILED"

run_case "sku price: a dated change of price is not a period" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_price_file_answers_the_cost_file::a_price_change_inside_the_period_is_two_periods_that_touch" \
	"$(py 'edit("crates/gateway/src/skuprice.rs", ".chain(bounds).collect();", ".chain(bounds.into_iter().take(0)).collect();")')" \
	"a_price_change_inside_the_period_is_two_periods_that_touch ... FAILED"

run_case "sku price: equal neighbouring periods are not one" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_price_file_answers_the_cost_file::a_price_change_inside_the_period_is_two_periods_that_touch" \
	"$(py 'edit("crates/gateway/src/skuprice.rs", "last.2 == price(rates) =>", "last.2 == price(rates) && *start == *end =>")')" \
	"a_price_change_inside_the_period_is_two_periods_that_touch ... FAILED"

run_case "sku price: the contracted price is left out" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_price_file_answers_the_cost_file::an_operators_row_is_listed_as_a_contracted_price" \
	"$(py 'edit("crates/gateway/src/skuprice.rs", "if contracted {", "if contracted && seller.is_empty() {")')" \
	"an_operators_row_is_listed_as_a_contracted_price ... FAILED"

run_case "sku price: the configured seller is ignored" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_price_file_answers_the_cost_file::the_price_file_needs_no_trace_and_names_the_configured_seller" \
	"$(py 'edit("crates/gateway/src/skuprice.rs", "seller.map_or_else(", "seller.filter(|_| false).map_or_else(")')" \
	"the_price_file_needs_no_trace_and_names_the_configured_seller ... FAILED"

run_case "sku price: the trace adds no id" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact the_price_file_answers_the_cost_file::every_sku_price_id_in_a_cost_file_is_in_the_price_file" \
	"$(py 'edit("crates/gateway/src/skuprice.rs", "if let Some(traces) = traces {", "if let Some(traces) = traces.filter(|_| false) {")')" \
	"every_sku_price_id_in_a_cost_file_is_in_the_price_file ... FAILED"

run_case "focus validator: a service category FOCUS does not name" fail \
	"./scripts/focus-validator.sh" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "(\"ServiceCategory\", \"AI and Machine Learning\".to_string()),", "(\"ServiceCategory\", \"AI\".to_string()),")')" \
	"fails and is not waived"

run_case "focus validator: ListCost gone from the file" fail \
	"./scripts/focus-validator.sh" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "return Ok((0..HEADER_1_5.len()).collect());", "return Ok((0..HEADER_1_5.len()).filter(|i| HEADER_1_5[*i] != \"ListCost\").collect());")')" \
	"fails and is not waived"

run_case "focus validator: a waiver that no longer fires" fail \
	"./scripts/focus-validator.sh" \
	"$(py 'edit("scripts/focus-validator-waivers.txt", "fires fails the script.\n", "fires fails the script.\nCAU-BilledCost-C-000-M | absent-column | planted\n")')" \
	"is waived and no longer fires"

run_case "focus validator: a rule set that is not the pinned one" fail \
	"./scripts/focus-validator.sh" \
	"$(py 'edit("scripts/focus-validator.sh", "RULES_SHA256=\"59344286", "RULES_SHA256=\"69344286")')" \
	"measured nothing"

run_case "focus validator: a work directory others can write" fail_env \
	'd=$(mktemp -d) && chmod 0777 "$d" && FOCUS_VALIDATOR_DIR="$d" ./scripts/focus-validator.sh' \
	"$(py 'pass')" \
	"is writable by group or others"

run_case "focus validator: a work directory that is a link" fail_env \
	'd=$(mktemp -d) && mkdir -m 0700 "$d/real" && ln -s real "$d/link" && FOCUS_VALIDATOR_DIR="$d/link" ./scripts/focus-validator.sh' \
	"$(py 'pass')" \
	"is a symbolic link"

run_case "focus validator: a work directory another user owns" fail_env \
	'FOCUS_VALIDATOR_DIR=/usr ./scripts/focus-validator.sh' \
	"$(py 'pass')" \
	"is owned by another user"

run_case "pinned-installs: the validator builds with whatever pip fetches" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit("scripts/focus-validator.sh", " --no-build-isolation \\\n", " \\\n")')" \
	"lost --no-build-isolation"

run_case "pinned-installs: the validator takes dependencies nobody listed" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit("scripts/focus-validator.sh", " --no-deps --no-build-isolation", " --no-build-isolation")')" \
	"lost --no-deps"

run_case "pinned-installs: the validator's build tools may come as source" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit("scripts/focus-validator.sh", "--require-hashes --only-binary :all: -r", "--require-hashes -r")')" \
	"lost --only-binary :all:"

run_case "pinned-installs: the validator list is installed without hashes" fail \
	"./scripts/pinned-installs.sh" \
	"$(py 'edit("scripts/focus-validator.sh", "--retries 8 --require-hashes --no-deps", "--retries 8 --no-deps")')" \
	"lost --require-hashes"

run_case "sku price: two prices for one id are written" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact skuprice::tests::two_prices_for_one_id_stop_the_listing" \
	"$(py 'edit("crates/gateway/src/skuprice.rs", "if *held != (end, rates) {", "if *held != (end, rates) && false {")')" \
	"two_prices_for_one_id_stop_the_listing ... FAILED"

run_case "sku price: a cut starts when a raise would" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact skuprice::tests::a_cut_starts_at_the_latest_instant_and_a_raise_at_the_earliest" \
	"$(py 'edit("crates/gateway/src/skuprice.rs", "day.earliest_millis(), day.latest_millis()", "day.earliest_millis()")')" \
	"a_cut_starts_at_the_latest_instant_and_a_raise_at_the_earliest ... FAILED"

run_case "sku price: a tier only the charged book has shares an id" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact skuprice::tests::a_tier_only_the_charged_book_has_is_an_id_of_its_own" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "tiered(book) || tiered(&prices.charged);", "tiered(book);")')" \
	"a_tier_only_the_charged_book_has_is_an_id_of_its_own ... FAILED"

run_case "sku price: an unlisted model does not say so" fail \
	"cargo test -p tokenfuse-gateway --lib -- --exact skuprice::tests::a_model_neither_book_lists_says_so" \
	"$(py 'edit("crates/gateway/src/skuprice.rs", "if unlisted {", "if unlisted && long {")')" \
	"a_model_neither_book_lists_says_so ... FAILED"

run_case "focus validator: a real fault waived as an absent column" fail \
	"./scripts/focus-validator.sh" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "(\"ServiceCategory\", \"AI and Machine Learning\".to_string()),", "(\"ServiceCategory\", \"AI\".to_string()),")
edit("scripts/focus-validator-waivers.txt", "fires fails the script.\n", "fires fails the script.\nCAU-ServiceCategory-C-003-M | absent-column | planted\n")')" \
	"fails with the absent columns added"

run_case "focus validator: a rule waived as unnamed-condition that is about no pricing currency" fail \
	"./scripts/focus-validator.sh" \
	"$(py 'edit("crates/gateway/src/focusexport.rs", "(\"ServiceCategory\", \"AI and Machine Learning\".to_string()),", "(\"ServiceCategory\", \"AI\".to_string()),")
edit("scripts/focus-validator-waivers.txt", "fires fails the script.\n", "fires fails the script.\nCAU-ServiceCategory-C-003-M | unnamed-condition | planted\n")')" \
	"is not about a PricingCurrency column"

# --- invariant 202: a key stands apart, or its own structure says it is one ----
run_case "keys: a run of random letters counts as an edge" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::random_base64url_has_no_key_in_it" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "=> ends_in_an_escape(before),", "=> ends_in_an_escape(before) || true,")')" \
	"random_base64url_has_no_key_in_it ... FAILED"

run_case "keys: the start of a text is no edge" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_that_stands_apart_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "        _ => true,\n", "        _ => !before.is_empty(),\n")')" \
	"a_key_that_stands_apart_is_found ... FAILED"

run_case "keys: a name before a key hides it" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_that_stands_apart_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "&& others.count() <= 5", "&& others.count() <= 32")')" \
	"a_key_that_stands_apart_is_found ... FAILED"

run_case "keys: a false match takes the key after it along" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_false_match_does_not_hide_the_key_after_it" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "from = at + 1;", "from = m.end();")')" \
	"a_false_match_does_not_hide_the_key_after_it ... FAILED"

run_case "keys: a key ends at its shortest" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::all_of_a_key_is_masked" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "run_end(bytes, m.end(), shape.more);", "run_end(bytes, m.end(), shape.more).min(m.end());")')" \
	"all_of_a_key_is_masked ... FAILED"

run_case "keys: escapes are not read" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_after_an_escape_nobody_decoded_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "=> ends_in_an_escape(before),", "=> ends_in_an_escape(before) && at == 0,")')" \
	"a_key_after_an_escape_nobody_decoded_is_found ... FAILED"

run_case "keys: the letter of an escape" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_after_an_escape_nobody_decoded_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "[abefnrtv0]|", "")')" \
	"a_key_after_an_escape_nobody_decoded_is_found ... FAILED"

run_case "keys: an octal escape" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_after_an_escape_nobody_decoded_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "[0-7]{3}|", "")')" \
	"a_key_after_an_escape_nobody_decoded_is_found ... FAILED"

run_case "keys: a hexadecimal escape" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_after_an_escape_nobody_decoded_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "x[0-9A-Fa-f]{2}|", "")')" \
	"a_key_after_an_escape_nobody_decoded_is_found ... FAILED"

run_case "keys: a unicode escape" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_after_an_escape_nobody_decoded_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "|u[0-9A-Fa-f]{4}", "")')" \
	"a_key_after_an_escape_nobody_decoded_is_found ... FAILED"

run_case "keys: an escape of an address" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_after_an_escape_nobody_decoded_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "%[0-9A-Fa-f]{2,6}|", "")')" \
	"a_key_after_an_escape_nobody_decoded_is_found ... FAILED"

run_case "keys: an escape of a mail" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_after_an_escape_nobody_decoded_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "=[0-9A-F]{2}|", "")')" \
	"a_key_after_an_escape_nobody_decoded_is_found ... FAILED"

run_case "keys: a colour of a terminal" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_after_an_escape_nobody_decoded_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "|\\[[0-9;?]{1,20}[A-Za-z]", "")')" \
	"a_key_after_an_escape_nobody_decoded_is_found ... FAILED"

run_case "keys: the mark of OpenAI looked for too near" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_with_a_structure_is_found_inside_a_run" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "const MARK_WITHIN: usize = 200;", "const MARK_WITHIN: usize = 80;")')" \
	"a_key_with_a_structure_is_found_inside_a_run ... FAILED"

run_case "keys: the mark of OpenAI looked for anywhere" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::the_mark_of_openai_is_looked_for_in_the_key_and_near" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "mark <= at + MARK_WITHIN &&", "mark <= at + 2 * MARK_WITHIN &&")')" \
	"the_mark_of_openai_is_looked_for_in_the_key_and_near ... FAILED"

run_case "keys: the letters after the mark not asked for" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::the_mark_of_openai_is_looked_for_in_the_key_and_near" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "const AFTER_MARK: usize = 20;", "const AFTER_MARK: usize = 0;")')" \
	"the_mark_of_openai_is_looked_for_in_the_key_and_near ... FAILED"

run_case "keys: the longer prefix of Anthropic" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_with_a_structure_is_found_inside_a_run" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "sk-ant-[a-z]{2,16}[0-9]{2}-|", "")')" \
	"a_key_with_a_structure_is_found_inside_a_run ... FAILED"

run_case "keys: the longer prefix of OpenRouter" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_with_a_structure_is_found_inside_a_run" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "sk-or-v1-[0-9a-f]{20}|", "")')" \
	"a_key_with_a_structure_is_found_inside_a_run ... FAILED"

run_case "keys: any digit is a workspace of Slack" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_short_prefix_inside_a_run_is_no_key" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "[0-9]{8,}-)", "[0-9]{1,}-)")')" \
	"a_short_prefix_inside_a_run_is_no_key ... FAILED"

run_case "keys: AKIA inside base32" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::other_random_text_has_no_key_in_it" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "!(b.is_ascii_uppercase() || b.is_ascii_digit())", "!b.is_ascii_control()")')" \
	"other_random_text_has_no_key_in_it ... FAILED"

run_case "keys: any AIza inside a run" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_short_prefix_inside_a_run_is_no_key" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "starts_with(\"AIzaSy\")", "starts_with(\"AIza\")")')" \
	"a_short_prefix_inside_a_run_is_no_key ... FAILED"

run_case "keys: the checksum of GitHub not compared" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_github_token_inside_a_run_is_one_only_with_its_checksum" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "        *b == digit\n", "        *b == digit || digit > 0\n")')" \
	"a_github_token_inside_a_run_is_one_only_with_its_checksum ... FAILED"

run_case "keys: another checksum" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::the_checksum_is_the_one_github_uses" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "0xEDB8_8320", "0x82F6_3B78")')" \
	"the_checksum_is_the_one_github_uses ... FAILED"

run_case "keys: a plus in base64 begins a phone number" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_plus_inside_base64_begins_no_phone_number" \
	"$(py 'edit("crates/core/src/dlp.rs", "in_base64(text.as_bytes(), m.start(), m.end())", "in_base64(text.as_bytes(), 0, m.end())")')" \
	"a_plus_inside_base64_begins_no_phone_number ... FAILED"

run_case "keys: capitals are not asked for" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_that_stands_apart_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "        && has(u8::is_ascii_uppercase)\n", "")')" \
	"a_key_that_stands_apart_is_found ... FAILED"

run_case "keys: a number at the end of random text is base64" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_plus_inside_base64_begins_no_phone_number" \
	"$(py 'edit("crates/core/src/dlp.rs", "matches!(text.get(end), ", "matches!(text.get(end.min(start)), ")')" \
	"a_plus_inside_base64_begins_no_phone_number ... FAILED"

run_case "keys: small letters are not asked for" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_that_stands_apart_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "        && has(u8::is_ascii_lowercase)\n", "")')" \
	"a_key_that_stands_apart_is_found ... FAILED"

run_case "keys: digits are not asked for" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_key_that_stands_apart_is_found" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "        && has(u8::is_ascii_digit)\n", "")')" \
	"a_key_that_stands_apart_is_found ... FAILED"

run_case "keys: a long run before a line is a name" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::a_short_prefix_inside_a_run_is_no_key" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", ".checked_sub(32)", ".checked_sub(64)")')" \
	"a_short_prefix_inside_a_run_is_no_key ... FAILED"

run_case "keys: the end of a run is looked for once" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::the_mark_of_openai_is_looked_for_in_the_key_and_near" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "if self.run <= at {", "if self.run == 0 {")')" \
	"the_mark_of_openai_is_looked_for_in_the_key_and_near ... FAILED"

run_case "keys: the mark of a key before counts for this one" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::keys::tests::the_mark_of_openai_is_looked_for_in_the_key_and_near" \
	"$(py 'edit("crates/core/src/dlp/keys.rs", "Some(mark) if mark >= at => mark", "Some(mark) if mark > 0 => mark")')" \
	"the_mark_of_openai_is_looked_for_in_the_key_and_near ... FAILED"

# --- invariant 201: a door acts only on what the scanner is sure of -----------
run_case "pii scanner: a medium finding acts" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::tests::a_medium_finding_only_records_whatever_the_door_says" \
	"$(py 'edit("crates/core/src/dlp.rs", "        if self.level == Level::Medium {\n            return Action::Record;", "        if self.level == Level::Medium && false {\n            return Action::Record;")')" \
	"a_medium_finding_only_records_whatever_the_door_says ... FAILED"

run_case "pii scanner: the ceiling of a pack ignored" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::tests::a_high_finding_acts_no_further_than_its_ceiling" \
	"$(py 'edit("crates/core/src/dlp.rs", "match door.weaker(self.ceiling) {", "match door.weaker(DlpMode::Block) {")')" \
	"a_high_finding_acts_no_further_than_its_ceiling ... FAILED"

run_case "pii scanner: kinds past the sixteenth dropped in silence" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::tests::seventeen_kinds_are_fifteen_and_pii_more" \
	"$(py 'edit("crates/core/src/dlp.rs", "        named.push((MORE_KINDS.to_string(), rest));", "        named.push((MORE_KINDS.to_string(), rest * 0));")')" \
	"seventeen_kinds_are_fifteen_and_pii_more ... FAILED"

run_case "pii scanner: a word makes a number less" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::config::tests::a_word_beside_a_number_never_makes_it_less" \
	"$(py 'edit("crates/core/src/dlp/engine.rs", "        Some(_) => with.max(without),", "        Some(_) => with,")')" \
	"a_word_beside_a_number_never_makes_it_less ... FAILED"

run_case "pii scanner: a shared word makes a number act" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::engine::tests::only_a_word_of_its_own_makes_a_number_act" \
	"$(py 'edit("crates/core/src/dlp/engine.rs", "worth.0 = worth.0.min(Some(Level::Medium));", "worth.0 = worth.0.min(Some(Level::High));")')" \
	"only_a_word_of_its_own_makes_a_number_act ... FAILED"

run_case "pii scanner: a number that is no card read as one" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::engine::tests::a_number_that_shadows_a_card_is_never_one" \
	"$(py 'edit("crates/core/src/dlp/engine.rs", "                if no_card.contains(&(start, end)) {", "                if no_card.contains(&(start, end)) && false {")')" \
	"a_number_that_shadows_a_card_is_never_one ... FAILED"

run_case "country packs: a short name is one in small letters" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::packs::tests::small_letters_and_groups_need_the_own_word" \
	"$(py 'edit("crates/core/src/dlp/packs/us.rs", "acronym(\"SOCIAL\")", "word(\"social\")")')" \
	"small_letters_and_groups_need_the_own_word ... FAILED"

run_case "country packs: a number in small letters needs no name" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::packs::tests::small_letters_and_groups_need_the_own_word" \
	"$(py 'edit("crates/core/src/dlp/packs/de.rs", "// As it is typed in a hurry.\n        KindSpec {\n            kind: \"pii_de_kvnr\",\n            class: Class::CheckedNeedsWord,", "KindSpec {\n            kind: \"pii_de_kvnr\",\n            class: Class::Strong,")')" \
	"small_letters_and_groups_need_the_own_word ... FAILED"

run_case "country packs: a way to group a number is not known" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::packs::tests::a_number_as_it_is_typed_is_found_beside_its_own_word" \
	"$(py 'edit("crates/core/src/dlp/packs/nl.rs", "                split(\" .\", &[digits(3), digits(2), digits(2), digits(2)]),\n", "")')" \
	"a_number_as_it_is_typed_is_found_beside_its_own_word ... FAILED"

run_case "country packs: a number of a firm is acted on" fail \
	"cargo test -p tokenfuse-core --lib -- --exact dlp::packs::tests::the_numbers_of_a_business_are_not_taken_for_a_persons" \
	"$(py 'edit("crates/core/src/dlp/engine.rs", "(Class::FormatOnly | Class::Organisation, _, true) => Some(Level::Medium),", "(Class::FormatOnly | Class::Organisation, _, true) => Some(Level::High),")')" \
	"the_numbers_of_a_business_are_not_taken_for_a_persons ... FAILED"

run_case "pii doors: the file ignored" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact packs_at_the_doors::a_prompt_with_a_persons_number_is_treated_as_the_file_says" \
	"$(py 'edit("crates/gateway/src/piiconfig.rs", "(_, Some(scanner)) => People::Scanner(scanner),", "(_, Some(scanner)) if scanner.scan(\"\").is_empty() => People::BuiltIn,\n        (_, Some(scanner)) => People::Scanner(scanner),")')" \
	"a_prompt_with_a_persons_number_is_treated_as_the_file_says ... FAILED"

run_case "pii doors: the broker refuses what it is to mask" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact packs_at_the_doors::the_broker_masks_what_it_is_sure_of_and_records_the_rest" \
	"$(py 'edit("crates/gateway/src/mcpbroker.rs", "acted.iter().any(|f| f.action(mode) == dlp::Action::Block)", "acted.iter().any(|f| f.action(mode) == dlp::Action::Block || mode == DlpMode::Mask)")')" \
	"the_broker_masks_what_it_is_sure_of_and_records_the_rest ... FAILED"

run_case "pii doors: the gateway does not stop what it cannot mask" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact packs_at_the_doors::a_document_beside_the_prompt_is_read_by_the_same_scanner" \
	"$(py 'edit("crates/gateway/src/proxy.rs", "|| asks(beside, dlp::Action::Mask)", "|| (asks(beside, dlp::Action::Mask) && mode == DlpMode::Off)")')" \
	"a_document_beside_the_prompt_is_read_by_the_same_scanner ... FAILED"

run_case "pii doors: a read is refused for what is only recorded" fail \
	"cargo test -p tokenfuse-gateway --test it -- --exact streamed_tool_calls_are_judged::the_check_reads_arguments_with_the_scanner_of_the_file" \
	"$(py 'edit("crates/core/src/taint.rs", "f.action(DlpMode::Block) != Action::Record;", "f.action(DlpMode::Block) != Action::Record || f.level == crate::dlp::Level::Medium;")')" \
	"the_check_reads_arguments_with_the_scanner_of_the_file ... FAILED"

if [ -n "$phase" ]; then
	exit 0
fi

# A list run stops here: it has printed its names, and nothing else may be printed.
if [ -n "${TEETH_LIST:-}" ]; then
	rm -rf "$baseline_dir"
	exit 0
fi

uncovered=""
for gate in scripts/*.sh; do
	base="$(basename "$gate")"
	case "$base" in
	gates-have-teeth.sh) continue ;;
	esac
	grep -qF -- "./scripts/$base" "$0" || uncovered="$uncovered $base"
done
if [ -n "$uncovered" ]; then
	printf '\nno case in this file exercises:%s\n' "$uncovered"
	printf 'A gate with no case here is a gate nothing proves can go red.\n'
	failures=$((failures + 1))
fi

# --- the harness cleans up after itself ------------------------------------

restore
if [ -n "$(git status --porcelain)" ]; then
	printf '\nthis script left the tree dirty, which means a case restored badly:\n'
	git status --porcelain
	failures=$((failures + 1))
fi

# A shard that ran no case has measured nothing, and must say so rather than pass.
if [ -n "${TEETH_SHARD:-}" ] && [ "$cases" -eq 0 ]; then
	printf '\nshard %s ran no cases, so it measured nothing\n' "$TEETH_SHARD"
	failures=$((failures + 1))
fi

if [ "$failures" -gt 0 ]; then
	printf '\n%d of %d cases did not behave. A gate that stopped catching its fault\n' "$failures" "$cases"
	printf 'looks exactly like a gate with nothing to catch, which is why this runs.\n'
	exit 1
fi

printf '\n%d cases: every gate still fails on its fault and passes on what it must not catch.\n' "$cases"
