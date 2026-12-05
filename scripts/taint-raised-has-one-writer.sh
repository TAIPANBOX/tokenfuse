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
# WHAT IT CHECKS
#
# In every Rust file under crates/gateway/src, with line comments and the
# `#[cfg(test)]` module removed:
#   - `EventType::TaintRaised` appears only in taintraise.rs (constants.rs,
#     which lists every type for the published artifact, is the one other
#     place, and it emits nothing);
#   - `accumulate_taint(` appears only in taintraise.rs and state.rs (the
#     definition), except as a read that adds nothing, `Default::default()`;
#   - `.taint.accumulate(` appears only in state.rs.
#
# WHAT IT REFUSES TO PASS ON
#
# taintraise.rs missing, or no longer naming `EventType::TaintRaised` and
# `accumulate_taint(`: the owner is gone or renamed, so a clean scan of the rest
# measured nothing. No product file scanned: the same.
#
# WHAT IT DOES NOT CHECK
#
# That each site gives the right labels and tools: the tests in
# `tests/it/taint_raised_for_every_label.rs` and the per-stage tests hold that.
# A label added through a name built at runtime is not seen.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

owner="crates/gateway/src/taintraise.rs"
state="crates/gateway/src/state.rs"
constants="crates/gateway/src/constants.rs"

# Product code only: stop at the first `#[cfg(test)]` that opens a module, and
# drop every line comment. A `#[cfg(test)]` on a single item is kept, so a
# product line after it is still read.
product() {
	awk 'cfg && /^[[:space:]]*(pub(\([a-z]+\))? )?mod / { exit }
		{ cfg = ($0 ~ /^#\[cfg\(test\)\]/) }
		{ print NR ":" $0 }' "$1" |
		sed -E 's#//.*$##'
}

if [ ! -f "$owner" ]; then
	printf 'FAIL: %s is not there, so this gate measured nothing.\n' "$owner"
	exit 1
fi
owner_code=$(product "$owner")
if ! grep -qF 'EventType::TaintRaised' <<<"$owner_code" ||
	! grep -qF 'accumulate_taint(' <<<"$owner_code"; then
	printf 'FAIL: %s no longer emits taint_raised or adds a label, so this gate measured nothing.\n' "$owner"
	exit 1
fi

found=0
scanned=0
while IFS= read -r f; do
	[ "$f" = "$owner" ] && continue
	scanned=$((scanned + 1))
	code=$(product "$f")
	if [ "$f" != "$constants" ]; then
		hits=$(grep -F 'EventType::TaintRaised' <<<"$code" || true)
		if [ -n "$hits" ]; then
			while IFS= read -r h; do
				printf 'WRITES taint_raised  %s:%s\n' "$f" "$h"
			done <<<"$hits"
			found=$((found + 1))
		fi
	fi
	if [ "$f" != "$state" ]; then
		hits=$(grep -E 'accumulate_taint\(|\.taint\.accumulate\(' <<<"$code" |
			grep -vE 'accumulate_taint\([^,]*,[[:space:]]*Default::default\(\)\)' || true)
		# A call split over lines: the argument on the next line is not read, so
		# a split call is reported, and a read is kept on one line.
		if [ -n "$hits" ]; then
			while IFS= read -r h; do
				printf 'ADDS A LABEL  %s:%s\n' "$f" "$h"
			done <<<"$hits"
			found=$((found + 1))
		fi
	fi
done < <(git ls-files 'crates/gateway/src/*.rs')

if [ "$scanned" -eq 0 ]; then
	printf 'FAIL: no Rust file under crates/gateway/src to scan, so this gate measured nothing.\n'
	exit 1
fi

if [ "$found" -gt 0 ]; then
	printf '\n%d finding(s) outside %s.\n' "$found" "$owner"
	printf 'A label a run gains is added and recorded by crate::taintraise::Raiser\n'
	printf '(invariant 152), so no addition can skip its taint_raised.\n'
	exit 1
fi

printf 'OK: %d file(s) scanned; only %s adds a label or writes taint_raised.\n' "$scanned" "$owner"
