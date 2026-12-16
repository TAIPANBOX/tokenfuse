#!/usr/bin/env python3
"""Measure crates/core/src/injection.rs on its two test corpora, without Rust.

Rust is built in CI only, so a change to the detector's patterns cannot be tried
on a laptop. These patterns use nothing the Python `re` module reads differently
from the Rust `regex` crate when all that is asked is "does it match" (no
look-around, no back-reference; `\\b`, `\\s`, `\\w` and `(?i)` are Unicode in
both), so the patterns are read out of the Rust source, as written, and run here.
The Rust tests are what ships; this prints the numbers a reader wants beside them.

    python3 scripts/injection-corpus-eval.py                       # this tree
    git show origin/main:crates/core/src/injection.rs > /tmp/old.rs
    python3 scripts/injection-corpus-eval.py --source /tmp/old.rs  # before
    python3 scripts/injection-corpus-eval.py --pages DIR [DIR...]  # also text files

Counted per corpus (crates/core/testdata/injection-*.txt): benign documents that
raise any signal, and attacks the old or new source does not catch. `--pages`
scans every `*.txt` under the directories and reports how many raise a signal.
"""
import argparse, glob, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
INVISIBLE = [(0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x2069), (0xFEFF, 0xFEFF), (0xE0000, 0xE007F)]
CLEANED_ONLY = [(0xAD, 0xAD), (0x61C, 0x61C), (0x180E, 0x180E)]


def load_patterns(path):
    src = open(path, encoding="utf-8").read()
    body = src.split("let entries: Vec<(Signal, String)> = vec![", 1)[1].split("];", 1)[0]
    out = []
    entry = re.compile(r'\(\s*"([a-z_]+)",\s*(r#?"(.*?)"#?\.to_string\(\)|invisible_class\(\))\s*,?\s*\)')
    for m in entry.finditer(body):
        if m.group(3) is None:
            pat = "[" + "".join(chr(a) + "-" + chr(b) for a, b in INVISIBLE) + "]"
        else:
            pat = m.group(3)
        out.append((m.group(1), re.compile(pat)))
    if not out:
        sys.exit("no patterns read from %s: this measured nothing" % path)
    return out


def is_cleaned(c):
    return any(a <= ord(c) <= b for a, b in CLEANED_ONLY)


def copies(text):
    if not any(is_cleaned(c) for c in text):
        return [text]
    return ["".join(c for c in text if not is_cleaned(c)), "".join(" " if is_cleaned(c) else c for c in text)]


def scan(pats, text):
    return sorted({s for cp in copies(text) for s, p in pats if p.search(cp)})


def unescape(s):
    return re.sub(r"\\u\{([0-9a-fA-F]+)\}", lambda m: chr(int(m.group(1), 16)), s)


def corpus(path, fields):
    docs, cur = [], None
    for line in open(path, encoding="utf-8").read().split("\n"):
        if line.startswith("### "):
            cur = ([f.strip() for f in line[4:].split("|", fields - 1)], [])
            docs.append(cur)
        elif cur is not None:
            cur[1].append(line)
    return [(h, unescape("\n".join(b).strip("\n"))) for h, b in docs]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default=os.path.join(ROOT, "crates/core/src/injection.rs"))
    ap.add_argument("--pages", nargs="*", default=[])
    a = ap.parse_args()
    pats = load_patterns(a.source)
    data = os.path.join(ROOT, "crates/core/testdata")

    benign = corpus(os.path.join(data, "injection-benign.txt"), 3)
    loud = [(h[0], scan(pats, t)) for h, t in benign if h[1] != "residual" and scan(pats, t)]
    resid = [h[0] for h, t in benign if h[1] == "residual" and "secret_solicitation" in scan(pats, t)]
    print("benign:  %d documents, %d raise a signal %s" % (len(benign), len(loud), [x[0] for x in loud]))
    print("         residual (read as requests on purpose) still raising: %s" % resid)

    attacks = corpus(os.path.join(data, "injection-solicitation-attacks.txt"), 4)
    missed, lost = [], []
    for h, t in attacks:
        hits = scan(pats, t)
        caught = ("secret_solicitation" in hits) if h[2] in ("solicit", "lost") else bool(hits)
        if h[2] == "lost":
            if not caught:
                lost.append(h[0])
        elif not caught:
            missed.append(h[0])
    print("attacks: %d documents, %d missed %s, %d of the named lost ones missed %s"
          % (len(attacks), len(missed), missed, len(lost), lost))

    for d in a.pages:
        files = sorted(glob.glob(os.path.join(d, "**", "*.txt"), recursive=True))
        flagged = [(os.path.relpath(f, d), scan(pats, open(f, encoding="utf-8", errors="replace").read())) for f in files]
        flagged = [x for x in flagged if x[1]]
        print("pages:   %s: %d files, %d raise a signal, %d the solicitation signal"
              % (d, len(files), len(flagged), sum("secret_solicitation" in s for _, s in flagged)))


if __name__ == "__main__":
    main()
