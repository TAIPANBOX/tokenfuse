# Constants other repositories read

Anything downstream that has to agree with this gateway on a literal value reads
[`contracts/tokenfuse-constants.json`](../contracts/tokenfuse-constants.json)
rather than retyping it. One versioned file carries the Breaker block-decision
wire strings with their HTTP statuses, the flat blocked-decision set (whether a
trace row's `cost_microusd` is avoided spend or real spend), the agent-event
types with the severity each one always carries, both Parquet trace schemas
(write and read: the difference between them is the backward-compatibility
contract), and the default price book in microdollars per Mtok.

It is **generated from the Rust**, never hand-maintained: `tokenfuse constants`
prints it, `./scripts/constants.sh --write` regenerates the committed copy, and
CI fails when the file and the source disagree. A hand-written constants file is
the same defect one level up, a file that can drift from the constants it names,
which is exactly what happened at the far end of a retyped copy: a downstream
mirror carried seven block reasons while this repository had nine, for eleven
days, so avoided estimates were counted as real spend.

Consume it by pinning a tag and reading the path, from a checkout or over raw
HTTP. `schema_version` is the compatibility signal; the path deliberately
carries no version, because a versioned filename is how a consumer keeps reading
the old file forever without noticing there was a new one.

What is **not** here: the stack's fixed local port map. This repository owns only
its own defaults (`TOKENFUSE_ADDR`, `TOKENFUSE_MCP_ADDR`); the assignments that
make services agree with each other are decided by the local orchestrators
(`taipan`, `stack-up`), which is also where collisions get resolved.
