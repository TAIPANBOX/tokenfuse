#!/usr/bin/env bash
# Checks two things about .github/workflows/sdk-publish.yml (invariant 174).
#
# 1. The job that tests the Python SDK before publishing installs what the
#    `python-sdk` job of ci.yml installs, at the same versions and nothing more,
#    and both build the package. On 2026-12-25 ci.yml had gained httpx and
#    cryptography with the agent helper and the publish workflow had not, so the
#    first publish of v1.37.0 stopped at its tests, with the fault already frozen
#    into the tag. The second stopped at the build: build 1.3.0 does not start on
#    Python 3.15, and no job of CI had ever built the package.
# 2. The job that can mint a PyPI token (`pypi`) checks no code out and installs
#    nothing, and the job that runs the code (`build`) can mint none.
#
# It reads text, not YAML: a job is the lines from `  <name>:` to the next line
# indented by two. If a job or its installs cannot be found it says it measured
# nothing rather than passing.
#
# What it does not read: whether the tests are the same, only what they stand on.

set -uo pipefail

cd "$(git rev-parse --show-toplevel)" || exit 1

python3 - <<'PY'
import re
import sys

CI = ".github/workflows/ci.yml"
PUBLISH = ".github/workflows/sdk-publish.yml"


def measured_nothing(what):
    print(f"FAIL: this check measured nothing: {what}")
    sys.exit(1)


def job(path, name):
    try:
        source = open(path).read()
    except OSError:
        measured_nothing(f"{path} cannot be read")
    found = re.search(rf"^  {re.escape(name)}:\n((?:(?:   .*| *)\n)*)", source, re.M)
    if not found:
        measured_nothing(f"{path} has no job `{name}`")
    return "\n".join(re.split(r"(?:^|\s)#", line, maxsplit=1)[0] for line in found.group(1).split("\n"))


def installs(path, name):
    pins = set()
    for line in re.findall(r"\bpip3?\s+install\b(.*)", job(path, name)):
        pins.update(line.split())
    if not pins:
        measured_nothing(f"job `{name}` of {path} installs nothing with pip")
    return pins


problems = []
tested = installs(CI, "python-sdk")
published = installs(PUBLISH, "build")
for pin in sorted(tested - published):
    problems.append(f"{PUBLISH} does not install {pin}, which the python-sdk job of {CI} tests with")
for pin in sorted(published - tested):
    problems.append(f"{PUBLISH} installs {pin}, which the python-sdk job of {CI} does not test with")
for path, name in ((CI, "python-sdk"), (PUBLISH, "build")):
    if not re.search(r"\bpython3? -m build\b", job(path, name)):
        problems.append(f"job `{name}` of {path} does not build the package with `python -m build`")

TOKEN = re.compile(r"\bid-token:\s*write\b|\bwrite-all\b")
publisher = job(PUBLISH, "pypi")
if not TOKEN.search(publisher):
    measured_nothing(f"job `pypi` of {PUBLISH} mints no token")
if re.search(r"actions/checkout@|\bgit\s+clone\b|\bpip3?\s+install\b", publisher):
    problems.append(f"job `pypi` of {PUBLISH} holds the PyPI token and brings code in; only `build` may")
if TOKEN.search(job(PUBLISH, "build")):
    problems.append(f"job `build` of {PUBLISH} runs the code and can mint a token; only `pypi` may")

for problem in problems:
    print(f"FAIL: {problem}")
if problems:
    sys.exit(1)
print(f"OK: the publish job tests and builds with the same {len(tested)} pins as CI, and the job with the token runs none of the code")
PY
