# Invariants

One file per invariant, named by its number: "CLAUDE.md invariant 143", as code comments and scripts cite it, is
[143.md](143.md). `CLAUDE.md` carries the number and the title of each, by area; the rule itself, its reasons and what
holds it are here. The texts were moved out of `CLAUDE.md` on 2026-12-28 word for word, so "this file" in a text older
than that means `CLAUDE.md`. There are no invariants 56 to 59.

To add one:

1. Take the next number. Write `<number>.md`, opening with `<number>. **The rule in one sentence.**`, then the reasons and
   the `*(gate: ...)*`, `*(test: ...)*` or `*(not enforced)*` marker.
2. Add `- <number> The rule in one sentence.` under its area in `CLAUDE.md`, the title exactly as in the file.
3. Run `./scripts/invariants-are-indexed.sh`.

[about-the-gates.md](about-the-gates.md) is why the gates are shaped as they are. [without-a-gate.md](without-a-gate.md)
is what no script or test holds.
