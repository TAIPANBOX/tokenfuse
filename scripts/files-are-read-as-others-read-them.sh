#!/usr/bin/env bash
# The reader of files (invariant 203) against the files of other programs.
#
# Apache POI keeps some two hundred Word files that people sent it: old and new Word,
# LibreOffice, Google Docs, broken and hostile ones. Each goes through our reader, and each
# one it says it read goes through a second one, written here over the zip and XML modules
# of Python. Every paragraph the second one finds has to stand in one of our texts, in one
# piece. Then the number of files that are read may not fall: a reader that refuses
# everything loses no word either.
#
# The corpus is pinned by commit and is not kept here. It is fetched from GitHub, so this
# runs in CI (.github/workflows/files-read.yml) and not in the test suite.
set -euo pipefail

CORPUS=https://github.com/apache/poi
AT=7ad0ba02c52eeb9581c1e869c3820780df3e3357
# How many of them were read when this was written. It may rise.
AT_LEAST=${FILES_READ_AT_LEAST:-FLOOR}

work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
git init -q "$work/poi"
git -C "$work/poi" sparse-checkout set test-data/document
git -C "$work/poi" fetch -q --depth 1 --filter=blob:none "$CORPUS" "$AT"
git -C "$work/poi" -c advice.detachedHead=false checkout -q FETCH_HEAD

cargo build -q --release -p tokenfuse-filetext --example read
find "$work/poi/test-data/document" \( -name '*.docx' -o -name '*.dotx' \) -print0 |
	sort -z | xargs -0 "${CARGO_TARGET_DIR:-target}/release/examples/read" >"$work/read.jsonl"

python3 - "$work/read.jsonl" "$AT_LEAST" <<'PY'
import collections, json, os, sys, zipfile
import xml.etree.ElementTree as tree

W = ("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}",
     "{http://purl.oclc.org/ooxml/wordprocessingml/main}")


def paragraphs(name):
    """The words of each paragraph as the simplest reader takes them: every w:t below it."""
    with zipfile.ZipFile(name) as file:
        for part in file.namelist():
            if not (part.startswith("word/") and part.endswith(".xml")):
                continue
            for node in tree.fromstring(file.read(part)).iter():
                if node.tag not in [w + "p" for w in W]:
                    continue
                # A box stands inside a paragraph with paragraphs of its own, which come by
                # themselves, and what is said twice is no one text.
                inside = [n for n in node.iter() if n is not node]
                if any(n.tag == node.tag or n.tag.endswith("}AlternateContent") for n in inside):
                    continue
                line = ""
                for n in inside:
                    name = n.tag.rsplit("}", 1)[-1] if n.tag.startswith(W) else ""
                    if name == "t":
                        line += n.text or ""
                    elif name in ("tab", "ptab", "br", "cr", "sym", "noBreakHyphen",
                                  "instrText", "delText", "delInstrText"):
                        yield part, line
                        line = ""
                yield part, line


rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
came = collections.Counter(row["came"] for row in rows)
lost, compared = [], 0
for row in rows:
    if not row["came"].startswith("read"):
        print(f"not read ({row['came']}): {os.path.basename(row['name'])}")
        continue
    for part, line in paragraphs(row["name"]):
        if line.strip():
            compared += 1
            if not any(line in text for text in row["texts"]):
                lost.append(f"{os.path.basename(row['name'])} {part}: {line[:100]!r}")
read = sum(many for what, many in came.items() if what.startswith("read"))
print(dict(came))
for line in lost[:40]:
    print("LOST", line)
if lost:
    sys.exit(f"FAIL: {len(lost)} paragraph(s) of files that were read are in none of their texts")
if read < int(sys.argv[2]):
    sys.exit(f"FAIL: {read} of {len(rows)} files were read, and it was {sys.argv[2]}")
if compared < 1000:
    sys.exit(f"FAIL: only {compared} paragraphs were compared, so nothing was judged")
print(f"OK: {read} of {len(rows)} files read, {compared} paragraphs of them found")
PY
