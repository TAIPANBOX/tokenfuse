#!/usr/bin/env bash
# The --spec 1.5 file is checked by the official FOCUS validator (invariant 183).
#
# The gateway is built, a fixed trace holding every kind of row is exported, and
# FinOps Foundation's focus-validator reads the file against the FOCUS 1.5 rule
# set. A violation is either in scripts/focus-validator-waivers.txt, with the
# rows it comes from and why, or it fails this script. So does a waiver that no
# longer fires.
#
# EVERYTHING IT FETCHES IS PINNED, AND NOTHING FOREIGN IS IN THIS REPOSITORY.
#
# The validator and all it installs are pinned by hash in
# scripts/focus-validator-requirements.txt. The rule set is the release asset
# model-1.5.0.1.json of the specification repository's v1.5 release (tag commit
# 381876ab3ede90dcf23b74ea92af70c9c044a189), pinned by sha256 below. A download
# that fails, or bytes that are not the pinned ones, means nothing was measured,
# and that is a failure here, never a pass.
#
# ONE CHANGE IS MADE TO THE RULE SET, IN A SCRATCH COPY. focus-validator 2.3.0
# lists FOCUS 1.5 and cannot load it: the released 1.5 model names each rule's
# `Conditions` where the validator requires `ApplicabilityCriteria`
# (finopsfoundation/focus_validator issue 212). The key is renamed, no rule is
# touched, and the script stops if the released model stops looking like that,
# so a validator that reads it takes the step away.
#
# THE OPERATING-MODEL CONDITIONS NAMED are the ones that hold for a gateway
# (docs/focus-export.md, "FOCUS columns that are not written"). Naming all of
# them would ask for regions, commitment discounts and invoices that no call has.
# Provisioned resources and multiple pricing categories are off too, so the
# validator does not run its rules for `ResourceId`, `ResourceName` and
# `PricingCategory`; this repository's tests hold those columns.
#
# Needs a Linux x86_64 with python3 3.12 and venv, curl and the Rust toolchain.
# This project builds Rust in CI only, so it is run there.

set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 1
ROOT=$(pwd)

VERSION="1.5"
RULES_URL="https://github.com/FinOps-Open-Cost-and-Usage-Spec/FOCUS_Spec/releases/download/v1.5/model-1.5.0.1.json"
RULES_SHA256="59344286dede4bd99428c21d70e23d3a76ad287066af1599d3fe886138013506"
CONDITIONS="IncludesRequesterAttribution,IncludesResourceTypeAssignment,IncludesUnitPricing,IncludesUsageMeasurement"
ABSENT_COLUMNS="CommitmentDiscountStatus ContractApplied AllocatedMethodDetails CommitmentProgramEligibilityDetails"
REQUIREMENTS="$ROOT/scripts/focus-validator-requirements.txt"
BUILD_REQUIREMENTS="$ROOT/scripts/focus-validator-build-requirements.txt"
WAIVERS="${FOCUS_VALIDATOR_WAIVERS:-$ROOT/scripts/focus-validator-waivers.txt}"

nothing_measured() {
  echo "FAIL: this check measured nothing: $*"
  exit 1
}

# The work directory holds a venv this script runs, so nobody else may be able to
# have made it or to write into it. It is under the runner's own temporary
# directory in CI and under the user's cache elsewhere, outside target/ (the CI
# cache walks that and stops on the installed packages' `tests/target` folders),
# and never under a name in a shared /tmp.
work="${FOCUS_VALIDATOR_DIR:-${RUNNER_TEMP:-${XDG_CACHE_HOME:-$HOME/.cache}}/tokenfuse-focus-validator}"
while [ "${work%/}" != "$work" ]; do work="${work%/}"; done
[ -n "$work" ] || nothing_measured "the work directory has no name"
[ -L "$work" ] && nothing_measured "the work directory $work is a symbolic link"
if [ ! -e "$work" ]; then
  mkdir -p "$(dirname "$work")" && mkdir -m 0700 "$work" || nothing_measured "no work directory at $work"
fi
[ -d "$work" ] || nothing_measured "the work directory $work is not a directory"
[ -O "$work" ] || nothing_measured "the work directory $work is owned by another user"
open_to_others=$(find "$work" -maxdepth 0 \( -perm -020 -o -perm -002 \)) \
  || nothing_measured "the permissions of $work could not be read"
[ -z "$open_to_others" ] || nothing_measured "the work directory $work is writable by group or others"

# A fresh directory for every run, so no earlier trace or report is read.
run=$(mktemp -d "$work/run.XXXXXX") || nothing_measured "no run directory"

# --- the validator ----------------------------------------------------------
python3 -I -c 'import sys; sys.exit(sys.version_info[:2] != (3, 12))' \
  || nothing_measured "python3 is not 3.12, which the pinned list is for"
stamp="$work/venv/installed-$(cat "$BUILD_REQUIREMENTS" "$REQUIREMENTS" | sha256sum | cut -c1-16)"
if [ ! -f "$stamp" ]; then
  python3 -m venv --clear "$work/venv" || nothing_measured "python3 could not make a venv"
  # Two packages have no wheel on PyPI and are built here. What builds them is
  # installed first, by hash and as wheels, and the second install is told to
  # fetch nothing to build with and nothing the list does not name: otherwise
  # pip downloads a build tool without a hash and runs it. `pip check` then says
  # whether the list is whole. scripts/pinned-installs.sh holds these flags.
  "$work/venv/bin/pip" install --quiet --retries 8 --require-hashes --only-binary :all: -r "$BUILD_REQUIREMENTS" \
    || nothing_measured "the pinned build tools could not be installed"
  "$work/venv/bin/pip" install --quiet --retries 8 --require-hashes --no-deps --no-build-isolation \
    --only-binary :all: --no-binary pandasql,focus-validator -r "$REQUIREMENTS" \
    || nothing_measured "the pinned validator could not be installed"
  "$work/venv/bin/pip" check || nothing_measured "the pinned list leaves a dependency out"
  touch "$stamp"
fi

# --- the rule set -----------------------------------------------------------
pinned="$work/model-pinned.json"
right_bytes() { [ -f "$1" ] && [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$RULES_SHA256" ]; }
if ! right_bytes "$pinned"; then
  # No fixed delay between retries: curl backs off and honours Retry-After.
  curl -fsSL --retry 8 --retry-max-time 300 --retry-all-errors -o "$run/download" "$RULES_URL" \
    || nothing_measured "the rule set could not be downloaded from $RULES_URL"
  right_bytes "$run/download" || nothing_measured "the downloaded rule set is not the pinned one (sha256)"
  mv "$run/download" "$pinned"
fi
python3 -I - "$pinned" "$run/model-$VERSION.json" <<'PY' || nothing_measured "the rule set is not in the shape this script expects"
import json
import sys

model = json.load(open(sys.argv[1]))
rules = model["ModelRules"]
if "ApplicabilityCriteria" in model or any("ApplicabilityCriteria" in r for r in rules.values()):
    sys.exit("the rule set already names ApplicabilityCriteria: remove the renaming step")
if "Conditions" not in model or not all("Conditions" in r for r in rules.values()):
    sys.exit("the rule set no longer names Conditions on every rule")
model["ApplicabilityCriteria"] = model.pop("Conditions")
for rule in rules.values():
    rule["ApplicabilityCriteria"] = rule.pop("Conditions")
json.dump(model, open(sys.argv[2], "w"))
PY

# --- the file under test ----------------------------------------------------
cargo build --quiet -p tokenfuse-gateway --bin tokenfuse || { echo "FAIL: the gateway did not build"; exit 1; }
TOKENFUSE_FOCUS_FIXTURE="$run" cargo test --quiet -p tokenfuse-gateway --test it -- \
  --exact the_price_file_answers_the_cost_file::writes_the_trace_the_validator_reads \
  || nothing_measured "the fixture trace was not written"
env -u TOKENFUSE_PRICE_BOOK -u TOKENFUSE_BILLING_ACCOUNT_ID -u TOKENFUSE_BILLING_ACCOUNT_NAME \
  "${CARGO_TARGET_DIR:-$ROOT/target}/debug/tokenfuse" focus-export --spec 1.5 \
  --traces "$run/traces" --out "$run/all.csv" \
  --billing-account-id Seller=acct-seller \
  --billing-account-id AWS=acct-aws \
  --billing-account-id Anthropic=acct-anthropic \
  --billing-account-name Seller=seller \
  --billing-account-name AWS=aws \
  --billing-account-name Anthropic=anthropic \
  || { echo "FAIL: the export did not run"; exit 1; }

# A second copy with the conditional columns this gateway does not write, empty.
# validator 2.3.0 fails some rules for their absence alone; on this copy they
# have the column, so what they ask of the rows is checked after all.
python3 -I - "$run/all.csv" "$run/completed.csv" $ABSENT_COLUMNS <<'PY' || nothing_measured "the second copy was not written"
import csv
import sys

with open(sys.argv[1], newline="") as src:
    rows = list(csv.DictReader(src))
added = sys.argv[3:]
if not rows or any(c in rows[0] for c in added):
    sys.exit(f"the file has {len(rows)} rows, or already has one of {added}")
with open(sys.argv[2], "w", newline="") as dst:
    writer = csv.DictWriter(dst, fieldnames=list(rows[0]) + added, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
PY

# The validator opens its currency list relative to the working directory (its
# issue 163), so it is run from beside the installed package.
site=$("$work/venv/bin/python" -c 'import focus_validator, os; print(os.path.dirname(os.path.dirname(focus_validator.__file__)))') \
  || nothing_measured "the validator is not installed"
for part in all completed; do
  (cd "$site" && "$work/venv/bin/focus-validator" \
    --data-file "$run/$part.csv" --validate-version "$VERSION" \
    --focus-dataset CostAndUsage --applicability-criteria "$CONDITIONS" \
    --output-type unittest --output-destination "$run/$part.xml" \
    --block-download --rule-set-path "$run") >"$run/$part.log" 2>&1 || {
    tail -20 "$run/$part.log"
    nothing_measured "the validator stopped on $part.csv"
  }
done

python3 -I - "$run/all.xml" "$run/completed.xml" "$WAIVERS" "$run/model-$VERSION.json" "$CONDITIONS" <<'PY'
import json
import sys
import xml.etree.ElementTree as ET

# Fewer passing rules than this means the rules were not run, whatever they said.
FLOOR = 225
CLASSES = {"absent-column", "unnamed-condition"}


def read(path):
    failed, passed = {}, 0
    for case in ET.parse(path).getroot().iter("testcase"):
        rule = case.get("name", "").split(" :: ")[0]
        bad = [c for c in case if c.tag in ("failure", "error")]
        if bad:
            failed[rule] = (bad[0].get("message") or "")[:300]
        elif not list(case):
            passed += 1
    return failed, passed


problems = []
waived = {}
for number, line in enumerate(open(sys.argv[3]), 1):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    fields = [f.strip() for f in line.split("|")]
    if len(fields) != 3 or not all(fields) or fields[1] not in CLASSES or fields[0] in waived:
        problems.append(f"waiver line {number} is not `<rule id> | <class> | <reason>`: {line}")
        continue
    waived[fields[0]] = fields[1]

rules = json.load(open(sys.argv[4]))["ModelRules"]
NAMED = set(sys.argv[5].split(","))


def conditions_of(rule_id):
    own = rules.get(rule_id, {}).get("ApplicabilityCriteria") or []
    entity = rule_id.rsplit("-", 3)[0]
    root = next((r for k, r in rules.items() if k.startswith(entity + "-") and "-000-" in k), {})
    return set(own) | set(root.get("ApplicabilityCriteria") or [])


everything, passed = read(sys.argv[1])
completed, passed_completed = read(sys.argv[2])
print(f"{passed} rules passed on the file, {passed_completed} with the absent columns added")
# Listed with the other problems, not instead of them: a fault that takes a
# column away also takes the passed count under the floor.
if passed < FLOOR or passed_completed < FLOOR:
    problems.append(f"this check measured nothing: fewer than {FLOOR} rules passed")
for rule, message in sorted(everything.items()):
    if rule not in waived:
        problems.append(f"{rule} fails and is not waived: {message}")
for rule, message in sorted(completed.items()):
    if waived.get(rule) != "unnamed-condition":
        problems.append(f"{rule} fails with the absent columns added: {message}")
for rule, kind in sorted(waived.items()):
    if rule not in everything:
        problems.append(f"{rule} is waived and no longer fires: take the line out")
    text = rules.get(rule, {}).get("ValidationCriteria", {}).get("MustSatisfy", "")
    if kind == "unnamed-condition" and rule in everything and (
        "PricingCurrency" not in text or not conditions_of(rule) - NAMED
    ):
        problems.append(
            f"{rule} is waived as unnamed-condition and is not about a PricingCurrency column "
            "of a condition left unnamed"
        )

if problems:
    for p in problems:
        print("FAIL: " + p)
    sys.exit(1)
print(f"OK: {len(waived)} rules waived, each firing and each explained by its class")
PY
