#!/usr/bin/env bash
# Every price the gateway charges is the price book's on the call's own date
# (CLAUDE.md invariant 156).
#
# WHY THIS EXISTS
#
# The price book knows when a model retires and what serves it afterwards, so
# the price of an id depends on the instant it is called. `PriceBook::cost`,
# `estimate_cost`, `settle_amount` and `Router::route` are the undated forms,
# kept for tests and for the published constants; production code that called
# one of them would compile, pass every test that does not cross a date, and
# charge a retired id at its old price after the vendor moved it.
#
# WHAT IT CHECKS
#
# In every Rust file under crates/gateway/src, with the file's test module
# (from a `#[cfg(test)]` line followed by `mod`) and `//` comments left out,
# and all whitespace removed so a call rustfmt split over lines reads as one,
# no undated price is called: `estimate_cost(`, `settle_amount(`,
# `.router.route(`, `.price_for(`, `.price(`, a `.cost(` with two or more
# arguments however each is written (the price book's; a model price's `cost`
# takes one), or `PriceBook::cost(` called as a path, except the calls ALLOWED
# names with a reason.

# WHAT IT REFUSES TO PASS ON
#
# No Rust file to scan, or no production call of `cost_at(` anywhere (the dated
# path is gone or renamed): exit 1, measured nothing. An ALLOWED entry that no
# longer matches a line: exit 1, so the list cannot outlive what it excuses.
#
# WHAT IT DOES NOT CHECK
#
# That the instant passed is the right one (the settlement tests hold that), or
# a call through a name built at runtime.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

git ls-files 'crates/gateway/src/*.rs' | python3 -I -c '
import re, sys
# file, the call in its context with whitespace removed, reason
ALLOWED = [
    ("crates/gateway/src/estimate.rs", "estimate_with(|u:&Usage|prices.cost(model,u)", "the undated estimate_cost itself"),
    ("crates/gateway/src/settle.rs", "settle_with(|u:&Usage|prices.cost(model,u)", "the undated settle_amount itself"),
    ("crates/gateway/src/router.rs", "|model:&str|{estimate_cost(prices,model,body_len,max_tokens,completions)", "the undated Router::route itself"),
    ("crates/gateway/src/pricebookreport.rs", "letmutcurrent=(book.price(model)", "the published schedule reads the rate of a row on a day to compare two rows; it charges nothing"),
    ("crates/gateway/src/focusexport.rs", "book.price_for(&rec.model,&usage)", "splits a recorded cost in proportion; the cost itself is the one the trace holds"),
]
PATTERN = re.compile(r"(?<![A-Za-z0-9_])(estimate_cost|settle_amount)\(|\.router\.route\(|\.price_for\(|\.price\(|\.cost\(|PriceBook::cost\(")

def args_end(text, open_at):
    # The index past the closing parenthesis of the call, and its argument
    # count at depth zero (an argument may itself hold calls and commas).
    depth, commas, i, seen = 0, 0, open_at, False
    while i < len(text):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1, (commas + 1 if seen else 0)
        elif ch == "," and depth == 1:
            commas += 1
        elif depth >= 1 and not ch.isspace():
            seen = True
        i += 1
    return len(text), commas + 1
CALL = re.compile(r"[A-Za-z0-9_.&]*$")
files = [l.strip() for l in sys.stdin if l.strip()]
used, found, dated = set(), 0, 0
for f in files:
    text = open(f).read()
    m = re.search(r"^#\[cfg\(test\)\]\s*\n\s*(pub(\([a-z]+\))? )?mod ", text, re.M)
    if m:
        text = text[:m.start()]
    lines = [re.sub(r"//.*$", "", l) for l in text.split("\n")]
    compact = re.sub(r"\s+", "", "\n".join(lines))
    if "cost_at(" in compact:
        dated += 1
    for hit in PATTERN.finditer(compact):
        start = hit.start()
        if compact[max(0, start - 3):start] == "fn" or compact[max(0, start - 2):start] == "fn":
            continue
        prefix = CALL.search(compact[:start]).group(0)
        end, nargs = args_end(compact, hit.end() - 1)
        if hit.group(0) == ".cost(" and nargs < 2:
            continue
        call = prefix + compact[start:end]
        context = compact[max(0, start - 60):end]
        ok = [i for i, (af, ac, _) in enumerate(ALLOWED) if af == f and context.endswith(ac)]
        if ok:
            used.update(ok)
        else:
            print("UNDATED PRICE  %s: %s" % (f, call))
            found += 1
if not files:
    print("FAIL: no Rust file under crates/gateway/src to scan, so this gate measured nothing.")
    sys.exit(1)
if dated == 0:
    print("FAIL: no production code calls cost_at(, so the dated path is gone and this gate measured nothing.")
    sys.exit(1)
stale = [a for i, a in enumerate(ALLOWED) if i not in used]
for a in stale:
    print("STALE ALLOWANCE  %s: %s (%s)" % a)
if found or stale:
    print("\n%d undated price call(s), %d stale allowance(s)." % (found, len(stale)))
    print("Production prices go through PriceBook::cost_at, estimate_cost_at,")
    print("settle_amount_at or Router::route_at (invariant 156).")
    sys.exit(1)
print("OK: %d file(s) scanned; every production price names its instant (%d file(s) call cost_at)." % (len(files), dated))
'
