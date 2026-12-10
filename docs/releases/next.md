# TokenFuse, next release (not yet tagged)

Notes gathered for the release after v1.29.0. When it is tagged, this file
becomes `docs/releases/v<version>.md`.

## BREAKING: a client key speaks for one agent (invariant 159)

An identity-map `keys[]` entry that can speak as more than one agent (an
`agents` pattern ending in `*`, more than one entry, or no `agents` list at
all) refuses to load unless the entry says `"shared": true`. A gateway or MCP
broker started with such a map **exits with status 2 before it listens**, and
stderr names `TOKENFUSE_IDENTITY_MAP`, the key and the opt-in.

Why: with one key bound to `agent://<domain>/agents/*`, any agent holding that
key could name any other agent under `agents/` and spend under its identity and
budget. Measured on a cluster run on 2026-12-10.

What an operator must change before taking this release:

1. For each key handed to agents, give every agent its own key whose entry
   names exactly that agent, for example
   `{"key_id": "recon", "unit": "ops", "agents": ["agent://acme.example/agents/recon"]}`,
   or move those agents to agent tokens (`TOKENFUSE_AGENT_TOKENS`) and take the
   shared key off `TOKENFUSE_AGENT_TOKENS_STATIC_KEYS`.
2. Only where one process genuinely speaks for many agents (an MCP broker
   relaying its callers, a drill harness), add `"shared": true` to its entry.
   The gateway then names that key in a startup warning, every start.
3. Hand the broker the same map (`TOKENFUSE_IDENTITY_MAP`): the broker now
   holds a static key to the agents its entry names too, under the same
   `TOKENFUSE_IDENTITY_STRICT` dial, and refuses `403 identity_mismatch`.
   Under a key the map binds, an MCP client must send `x-fuse-agent-id` on
   every call, `initialize` and `tools/list` included, as the LLM doors already
   require: a call naming no agent is refused `agent_id_missing`. The agent a
   proven delegation chain names counts when no header is sent. Every static
   key the broker admits must also have a `keys[]` entry in the map, or its
   calls are refused `key_has_no_unit_binding`.

Both launchers in this estate mint maps this release refuses, so neither may
take this release until its own change lands:

- stack-k8s, `lib/identity-mint.sh` (the minted map: `agents`, `broker`,
  `drills`, `drills-broker`, `costcrew`) and `agents` in `STACK_STATIC_KEY_IDS`
  (`manifests/10-planes.yaml`).
- stack-single, `install.sh` (the minted map: `agents`, `broker`, `drills`,
  `costcrew`, and the broker caller entries it writes with any pattern), the
  same for the second door's map (`OPENAI_DOOR_IDENTITY_MAP_FILE`) and for an
  operator's own map passed as `IDENTITY_MAP_FILE`.

A startup warning now also says when `TOKENFUSE_IDENTITY_STRICT` is `off` or
`warn` while the map binds keys: in those modes a key used with an agent it
does not name is not refused.

Rollback: set the image tag back to `v1.29.0` and restore the previous map.

## Tool output on the OpenAI chat wire (invariant 160)

The gateway now reads every shape the OpenAI chat wire uses for a tool: a
legacy `function_call` and its `role: "function"` answer, a `custom` tool
call, an entry carrying both shapes (two calls, both judged), an entry naming
no tool (judged as an unclassified action), tool content that is not text, an
answer whose call is not in the request (it carries its tool's label, or
`unclassified`), and declared `custom` tools and `functions[]`. A run that
reaches any of these after untrusted input can now be refused where it was
let through before. No setting changes meaning.
