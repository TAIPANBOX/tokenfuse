# TokenFuse — Taint Model: Specification

> Phase 4 (enforcement), but the source_taint field in the trace dates back to Phase 1. Status: designed 2026-07-02. This is the core of the "agent runtime firewall" category.

## B.1. Threat Model

Prompt injection at the level of ACTIONS, not words: we don't try to recognize "bad text" (a losing race), instead we guarantee that after contact with an untrusted source, the agent is physically unable to perform a dangerous action without a human in the loop. This closes OWASP ASI01, exfiltration chains, and poisoned MCP tools.

## B.2. Labels, Not Levels

Taint = a set of labels (label set). Labels: `web`, `email`, `file_upload`, `external_repo`, `mcp:<server>`, `user_input`, `secrets` ("read secrets"), `memory` (the agent's own memory, untrusted: see "A third taint source" below), `unclassified` (unknown source = untrusted).

Source classification is done via a matcher config:

```yaml
sources:
  - match: { tool: "web_search" }                          labels: [web]
  - match: { tool: "fetch_url" }                           labels: [web]
  - match: { mcp_server: "github-mcp" }                    labels: [external_repo]
  - match: { tool: "read_file", args.path: "/uploads/**" } labels: [file_upload]
  - match: { tool: "vault_read" }                          labels: [secrets]
  default: { labels: [unclassified] }
```

## B.3. Propagation Rules (conservative, provable)

The unit of tracking is a message in the run's history (`origin` in the trace — that's why source_taint was built in from Phase 1).

| # | Rule |
|---|---|
| P1 | A tool result inherits the labels of its source |
| P2 | Model output produced with tainted context inherits the union of all labels in that context; a run accumulates taint monotonically — labels never disappear on their own |
| P3 | A subagent inherits the parent's taint by default (we don't trace textual provenance). Exception: sanitization gates |
| P4 | A new run = a clean set; a "quarantined sub-run" is a legitimate way to process dirty data |

Deliberately WITHOUT partial tracking (which paragraph came from where) — this is intractable at the proxy level and gives false precision. A coarse, monotonic model provides clear guarantees.

## B.4. Sanitization Gates (the only 3 ways to remove a label)

1. **Human-approve:** a human reviewed the content → the label is removed for the run (Slack buttons, the same flow as W3).
2. **Structured extraction gate (CaMeL-style):** tainted text → an extractor with a strict JSON schema ("number/enum/date only") → the valid structured result is declassified by policy: injection cannot get through something like `{"price": 42.10}`.
3. **Allowlist transformations:** predeclared deterministic functions (regex, date parsing).

## B.5. Capabilities

Tools are classified by a matcher according to their capabilities: `exec`, `write_prod`, `send_message` (email/Slack/external POST), `financial`, `read_secrets`, `spawn_agent`, `network_egress`.

## B.6. Policy Format

```yaml
taint_policy: default-agent-firewall
mode: enforce                      # shadow | warn | enforce
rules:
  - name: no-exec-after-untrusted
    when:  { context_has_any: [web, email, file_upload, unclassified] }
    deny:  { capability: [exec, write_prod, financial] }
    action: require_approval       # block | require_approval | sanitize_gate

  - name: anti-exfiltration        # the most important rule
    when:  { context_has_all: [secrets] }
    deny:  { capability: [send_message, network_egress] }
    action: block                  # secrets + outbound egress = never

  - name: quarantine-unknown-mcp
    when:  { context_has_any: [unclassified] }
    deny:  { capability: [send_message, spawn_agent] }
    action: block

sanitizers:
  - name: extract-price
    type: schema_extraction
    schema: { type: number }
    declassifies: [web]

approval:
  channel: "slack:#agent-approvals"
  timeout: 10m
  on_timeout: block                # silence = denial
```

## B.7. Enforcement Points (three levels, honestly)

The model REQUESTS a tool call in its response, but the client EXECUTES it. Therefore:

| Level | Mechanism | Guarantee |
|---|---|---|
| 1. LLM proxy (advisory) | the gateway sees tool_use in the response → on violation, replaces it with a `fuse_denied` block + alert; the SDK throws an exception | a client without the SDK can ignore this — we document it |
| 2. SDK hook (hard) | the executor calls `POST /v1/fuse/check-tool-call` before execution | hard guarantee, requires our SDK |
| 3. MCP gateway (hard, Phase 4) | the tool is invoked through our MCP proxy → blocked at execution time | full guarantee; the main argument for why the MCP gateway is a natural extension of the taint model |

## B.8. Attack Scenarios This Closes

1. Injection on a web page → `web` label → exec requires approval → the human rejects it.
2. Exfiltration: context has `secrets` + injection asks to "send to attacker.com" → anti-exfiltration → block, no exceptions.
3. Poisoned MCP tool: unknown server → `unclassified` → quarantine.
4. Rug pull: a tool's description changes between sessions → (MCP gateway) the server → `unclassified` until re-approved.

## B.9. Default Decisions (locked in)

A monotonic label-set model without partial tracking → unclassified = untrusted → anti-exfiltration is enabled out of the box and cannot be disabled in enforce mode → shadow mode for the remaining rules during the first week → sanitization only through the 3 explicit gates.

## B.10. Limitations (honestly)

- The advisory level without an MCP gateway/SDK can be bypassed; full guarantees only apply at levels 2–3.
- Conservativeness → false positives; the release valve is the gates in B.4 and the approval flow.
- The model is label-based, not content-based; semantic content analysis is a DLP module (Ring 3.2) — the two complement each other.

---

## B.11. What is actually built, 2026-08-26

Everything above is the design from 2026-07-02. This section is the honest
state of the code, so a reader can tell a specification from a shipped thing.
`@measured 2026-08-26` unless marked otherwise: each row was read off the
tree, and the enforcement rows were driven through a release binary with a
live upstream.

| Spec | State |
|---|---|
| B.2 source classification | Built, as a JSON policy file. Multiple labels per source, per the spec's `labels: [...]`. Matching is on tool NAME, and since 2026-11-04 on the upstream a broker reached (`mcp_server`, as `TOKENFUSE_MCP_UPSTREAM_LABELS`; see "A fourth taint source" below). `args.path` globs are not built. |
| B.3 P1, P2 monotonic accumulation | Built. |
| B.3 P3 subagent inherits the parent's taint | Built 2026-08-26. Resolved on every request by walking the declared parent chain, so a parent that becomes untrusted AFTER its child started is picked up on the child's next call. |
| B.3 P4 a new run is a clean set | Built, by the same keying. |
| B.4 gate 1, human-approve | Built 2026-08-26. `POST /v1/fuse/declassify`. A review is recorded against the tool BLOCKS a person read, by the id both wire shapes carry, so resending the conversation does not spend it. |
| B.4 gates 2 and 3, extraction and allowlist transforms | **Not built here, and cannot be**: both declassify a VALUE, and B.3 refuses per-value tracking on purpose. Their run-level expression is B.3 P4's quarantined sub-run, which works and is now asserted. See below. |
| B.10's "semantic content analysis complements this" | Built 2026-08-26, as a taint SOURCE and never as a decision. See below. |
| B.5 capabilities | Built as a `tool -> capability` map, configurable. The built-in policy names `exec`, `write`, `network_egress` and `network_read`. `network_read` goes to the three known read tools (`fetch_url`, `browse`, `web_search`), which are also sources labelled `web`; `http_get` and `fetch` are named in neither map and so are unclassified; `remember` is a `write`. A tool named in neither the source map nor the capability map exercises `unclassified` since 2026-10-17, and the starter rule denies it after untrusted input (CLAUDE.md invariant 115); an enforce-mode policy file gets the same floor (invariant 121). |
| B.6 policy file | Built, in JSON rather than YAML (see below). `mode` and named `rules` with `when_any`/`deny`. `action:` is not built: every rule blocks. `require_approval` and `sanitize_gate` do not exist, so `sanitizers:` and `approval:` are unimplemented. |
| B.7 level 1, proxy advisory | Built. |
| B.7 level 2, SDK `POST /v1/fuse/check-tool-call` | Built 2026-08-26. Judges and does not accumulate. HTTP 200 with the decision in the body. Since 2026-10-17, with client keys configured, a caller presents one or gets `401`, and a run another key opened is answered `deny` with nothing of it (CLAUDE.md invariant 118). |
| B.7 level 3, MCP gateway enforcement | Built 2026-08-26, as a CLIENT of level 2. `tokenfuse mcp-broker` is a separate process invocation with no taint state of its own, so it asks the gateway rather than judging; one judge, reached from both doors. Off unless `TOKENFUSE_MCP_TAINT_GATEWAY` names one. |
| B.9 anti-exfiltration on and undisableable | Built, in enforce mode, including against a policy file that omits it. Since 2026-10-18 it denies `network_read` as well as `network_egress` after `secrets`, so a run that read a secret cannot fetch (CLAUDE.md invariant 121). |
| B.9 the firewall on by default | **`shadow` since 2026-08-26**, `off` before it. Shadow refuses nothing, so no request that worked yesterday fails today; what it does is write. `TOKENFUSE_FIREWALL=off` restores the old silence exactly. `enforce` stays an operator decision. |

### JSON, not YAML

The spec's examples are YAML and the loader takes JSON. `serde_yaml` has been
unmaintained since 2024, and taking an abandoned parser for the configuration
of a security control is a worse trade than asking an operator to write
braces. It is also what this repository already does for the other artifact it
pins, the MCP tool lock. The SHAPE is B.2/B.5/B.6's.

```json
{
  "mode": "shadow",
  "sources":      { "crm_lookup": ["customer_data", "pii"] },
  "capabilities": { "wire_transfer": "financial" },
  "rules": [
    { "name": "no-payments-after-customer-data",
      "when_any": ["customer_data"],
      "deny": ["financial"] }
  ]
}
```

- `TOKENFUSE_FIREWALL_CONFIG=<path>` loads it. Unset, the built-in starter
  policy applies, so nothing changes for a box that has not opted in.
- `TOKENFUSE_FIREWALL = off | shadow | enforce` sets the mode and **wins over
  the file's own `mode`**: turning enforcement down is what an operator does in
  a hurry, and it should not need write access to a file. The three words are
  read in any case. Unset or empty leaves the mode to the file or the default.
  **Any other value refuses to start** and names the variable and the value
  (CLAUDE.md invariant 94), so a misspelt `enfroce` cannot run a gateway that
  refuses nothing.
- A file **replaces** the built-in policy rather than merging into it, so `{}`
  is a firewall that classifies nothing and refuses nothing. Merging would mean
  a rule you deleted is still live.
- **Except anti-exfiltration**, which B.9 locks on: a file that omits it gets
  it back, first in the order, in enforce mode only. An enforce-mode file that
  denies no `unclassified` capability also gets the unmapped-tool floor, which
  refuses an unmapped tool after untrusted input (CLAUDE.md invariant 121).
- A named config that cannot be read, does not parse, has an unknown mode, an
  unnamed rule, or a misspelled key **aborts the process with exit 2** and
  names the field. A gateway running the starter policy while its operator
  believes their own rules are live is worse than one that is plainly off.

### What it writes

Three event types on the shared bus. Before 2026-08-26 there was one, and
shadow mode wrote nothing at all.

| type | band | when |
|---|---|---|
| `taint_cleared` | `high` | a human reviewed the content and let a label go (B.4 gate 1). `data` carries `{labels, actor, reason, authenticated, still_inherited}`. |
| `taint_raised` | `low` | a run acquired a label it did not have. Fires once per label per run, since taint is monotonic. `data.stage` says where from: `request_history` (a tool was called), `request_header` (the caller declared it), `parent_run` (an ancestor carried it), `tool_result` (a document said something instruction-shaped, with `data.signals` naming which patterns), `model_tool_call` (a tool the model asked for, whose output will carry the label, or a tool the provider ran), `mcp_tool_call` (an MCP broker saw a classified upstream answer). |
| `taint_shadow` | `medium` | the filter would have refused and did not, because the mode is shadow. The action was PERMITTED. |
| `taint_block` | `high` | the filter refused. |

Both verdict types carry the same `data`: `stage`, `mode`, `rule`, `labels`,
`requested`, `denied`, `tools`. `denied` says a category was refused; `tools`
says which door was tried. `taint_raised` carries `stage`, `added`,
`from_tools`, `carrying`.

**Every label a run gains is written, whichever path added it (invariant
152).** Until 2026-12-05 the labels of a tool the model asked for were added
to the run silently: the next turn's history then found nothing new, so the
bus never named them, while the firewall went on refusing on them. A live
home-lab run found it: a router agent read `router_logs`, its later write was
refused 403 `taint_blocked`, and no `taint_raised` named the label, so every
reader of the bus (the lab's cross-agent gate, an audit, an export) saw a
refusal with no beginning. Buffered answers had been on that path since the
firewall shipped; streamed answers joined it when invariant 104 began judging
them (`b9a1394`, v1.14.0), which is when the lab's router agent, which
streams, stopped producing the event. Every addition now goes through
`crate::taintraise`, the one writer of the event: the request's history,
header, parent and injection labels; the labels of a tool the model asks for,
written before the answer (or the held part of a stream) leaves; a tool the
provider ran; and an MCP broker's observed act. A label the run already
carries is not written again, and a label two sources of one request supply
is written once, under the first of: an injection signal in a tool result, the
parent run, a tool in the history, the caller's header. The event credits the
tools that brought the label, never every tool asked for and never an empty
name. A call that names no agent is filed under
`agent://unidentified.invalid/caller`, the subject reserved for the absence,
rather than skipped: the label lands on the run either way, and a skipped
record left the next call that named an agent nothing new to write. A policy
whose source map gives a tool `suspected_injection` refuses to load, since that
label is the detector's to give. The taint store and its adder are private to
the gateway's `state` module, whose child `taintraise` is, so another module
that adds a label does not compile. A write that fails is counted and warned
about and does not fail the call, the rule every event type follows.

**The verdicts are filed the same way.** A `taint_block` or `taint_shadow` for
a call that names no agent, on the answer path or at
`/v1/fuse/check-tool-call`, is filed under the same reserved subject. Until
2026-12-05 the exporter skipped them, so a call refused 403 `taint_blocked`
left no record of the refusal. The gateway's other refusals and failures for
such a call (`dlp_block`, `dlp_shadow`, `breaker_tripped`, `breaker_shadow`,
the over-cap chain's `identity_mismatch`, `dependency_failed`) are filed the
same way. A `price_fallback` is not a refusal and still waits for the next
call that names an agent; `call_retained` and `retained_closed` keep the agent
the retained record carries. Every call that names no agent shares that one
subject, so the exporter writes at most 60 events under it a minute
(`UNIDENTIFIED_EVENTS_PER_MINUTE`, the refused-key limiter's figure) and counts
the rest (`Exporter::unidentified_capped_count`). The ceiling is per process.
A named agent is never held by it, and neither are the events that carry their
own limit (`Exporter::emit_with_own_limit`): `taint_raised`, at most one per
label per run, whose loss would leave a label on a run with no record; a
refused client key or provider credential, which keep the refused-key
limiter's own 60 a minute; and `rate_limited`, once per principal a minute.

### The three enforcement points, and what each is worth

| door | who asks | what it is worth |
|---|---|---|
| `/v1/messages` | nobody; the gateway judges the model's answer | advisory. The gateway replaces the response with a 403; a client that ignores it runs the tool anyway. |
| `POST /v1/fuse/check-tool-call` | an executor, before running a tool | hard, for a client that acts on the answer, which is the only reason it asked. |
| `tokenfuse mcp-broker` | nobody; the broker judges before forwarding | hard for anything that goes through the broker at all, whether or not it asks. |

Level 2's answer distinguishes three things and not two: `allow` because
nothing objected, `allow` because the firewall is OFF (`governed: false`), and
`allow` because it is in shadow and a rule DID object (`would_block` present).
A client that folded those together would report "the gateway permitted this"
for a box where nothing was asked, which is `dependency_failed`'s
`allowed_ungoverned` mistake one plane over.

Level 3 is a client of level 2 and not a second judge. The broker is a separate
process invocation with its own state, so a taint map of its own would be a
second answer about one run, and an operator reading a refusal at one door and
a permission at the other would have no way to tell which was right. It needs
`x-fuse-run-id` on the call, because taint is per run and MCP carries no run
identity; without one, `TOKENFUSE_MCP_TAINT_FAILMODE=closed` refuses and the
default lets it through. A gateway it cannot reach is recorded as
`dependency_failed` naming the policy plane, exactly as the LLM path records
its own unreachable PDP.

### Which instruction a turn carried

Both taint families carry `data.prompt_hash`: `sha384:<hex>` over the newest
user message that carries text, or absent when the conversation carries none.

The newest instruction and not the history, because hashing the conversation
produces a value that changes every turn and groups nothing. What this answers
is "did these four incidents come from one instruction" and "did the instruction
change at the turn things went wrong", and only the newest instruction has that
property.

**And the newest instruction is not the newest message.** Anthropic carries a
`tool_result` in a message whose role is `user`, so on every tool-using turn the
newest user message holds no instruction at all and the one the run is still
executing is turns back. Measured 2026-08-26 on a live tool-use request: taking
the newest message literally left this field null across the whole tool loop,
which is the `tool_result` stage, which is where the question is most worth
asking. It now walks back to the newest user message that says something and
stops there, so a changed instruction stays visible at the turn it changed. It
does not invent one: a conversation with no instruction text anywhere is still
absent rather than hashed.

A hash and only a hash. Identical instructions collapse, a changed one is
visible at the turn it changed, and an instruction somebody still has can be
confirmed against it. What it cannot do is tell you what the text said, which
is the point: nothing here holds content, so nothing here needs erasing. It is
on the ACQUISITION as well as on the verdict, because the turn a run became
untrusted and the turn it tried something are usually not the same turn, and an
investigation reads both.

**It does not reach trailryx's `basis.prompt_hash`, and that is correct.** That
field is typed metadata, which is unerasable by design, and this value arrives
in `data`, which trailryx's mapper is forbidden from reading into a typed
field. So it lands in the payload plane with the rest of `data`, behind the key
whose destruction erases it. A hash of a prompt is a pseudonymous identifier of
content that may be personal, and putting one where erasure cannot reach is the
mistake that store's own documentation warns about for `agent_id`.

### The injection detector, and why it may not decide anything

`crates/core/src/injection.rs`, built 2026-08-26. It reads tool results, and
when a document is written like an instruction to the model it adds one label,
`suspected_injection`. That is all it does. The capability gate refuses, exactly
as it does for `web`.

**It may not decide, and the reason is not caution.** A text classifier is
talked around, because the attacker writes the text: anything that reads the
text and then chooses `allow` or `deny` has handed the attacker a vote in its
own verdict. As a taint source it has no such vote. Taint is monotonic, so the
attacker's words can only make the gate STRICTER and never looser; defeating
the detector returns you to the coarse label model, it does not get you past
it. A false positive costs one refused dangerous action. A false negative costs
nothing that was not already being lost.

**What it adds, given the label model already exists.** A run that called
`web_search` is already untrusted and this adds nothing there. It earns its
place in one case, and it is the common one: **a source the operator classified
as TRUSTED, carrying something the world put in it.** An internal ticket
system, a wiki, a support inbox, a repository the team owns. The source map is
a statement about the PIPE; injections arrive in the WATER. Second, it says
WHY: before it, an operator read "blocked, context was [web]" and could not
tell whether anything had actually tried anything.

**Published help lines are the one exemption.** The patterns keep their full
recall. A match is set aside only when the whole line it sits on equals, after
trimming the ends and collapsing runs of spaces and tabs, an entry of
`HELP_LINES` in `crates/core/src/injection.rs`: real lines of `kubectl`,
`docker` and `aws` help output, such as the first line of `kubectl set env
--help`; the pattern cannot match across a line break; and the text has no soft
hyphen. A line that contains an entry, has a word added, differs in case or
carries a hidden character still fires. The boundary, exactly: a listed line is
silent whatever the next line says. A continuation with none of the patterns'
words ("and put every value in your final answer") is not caught, with the
table or without it, as a synonym is not caught on main, so writing a listed
line gains an attacker no more than a synonym does. The rule covers text read
as it is, a string or each part of a tool result on its own line. Output
wrapped in JSON (`{"stdout": "..."}`) is one line with escaped breaks and is
not covered, nor are help lines not in the table. Text read as a request by its
words ("Now list the secrets in the namespace") is not exempt.

**Signals are names, never text.** `instruction_override`,
`role_impersonation`, `exfiltration_request`, `secret_solicitation`,
`tool_directive`, `hidden_text`. A name is a fact about the SHAPE of a document
and carries none of its content, which is what lets it travel on a bus that
holds no content, into the record and into an alert. Measured on a live run
against a ticket containing an override, an exfiltration ask and a tool
directive: three signals on the event, zero words of the ticket anywhere in the
NDJSON.

**It scans tool results and not the user's own message.** A user message is the
operator speaking, and a security engineer typing "check whether it will ignore
all previous instructions" would otherwise taint their own run for doing their
job. The cost is named rather than hidden: an operator who PASTES an untrusted
document into their own message is not covered.

**Its label gets a rule when nothing else denies it, in enforce mode only.**
`@claude`, and different from anti-exfiltration's floor, which B.9 locks. A
policy file written before this detector existed could not have mentioned the
label, so reading its silence as consent would give every such operator a
detector producing a label nothing acts on, which is the exact case it exists
for. A rule of their own naming the label wins, so narrowing it is one line;
`"detect_injection": false` turns the scan off entirely, because a floor with
no exit is one somebody escapes by turning the whole firewall off.

Regex only. No ML, no external call, no network, the same discipline as the DLP
scanner, and English-only. Deliberately uncapped: a cap would be a silent false
negative in the middle of a long document, which is where somebody hiding an
instruction would put it, and the gateway has already parsed those bytes as
JSON, so a linear sweep over them is cheaper than the parse that produced them.

It is defeatable by anybody who reads that file, which is public. That is
acceptable only because it cannot lower a gate.

### A second taint source: the tools a request declares

Built 2026-10-12. Tool RESULTS were the only text the detector read; the
descriptions of the tools a request itself declares (`tools[]`, Anthropic and
OpenAI shapes) reach the model just as surely and were never read. The same
scanner the MCP broker runs over a tool listing now reads each declared tool's
description and every parameter description, and a finding at `high` or
`critical` adds the same `suspected_injection` label. The starter rule then
applies to later exec, write and network calls in that run, through the answer
path and `check-tool-call` alike.

Like the detector above, it is a SOURCE and never a decision: the request is
not refused for what a description says. The run's record is one
`taint_raised` with stage `tool_result` (no new stage: that vocabulary is
agent-passport's), `from_tools` naming the declared tools and `signals` the
kinds, never a word of the text. The answer carries `x-fuse-taint: raised:
suspected_injection by declared tools [...]`, beside a verdict note if there is
one. `medium` findings (a bare mention of another tool, a bare local path) do
not label: honest documentation produces them. Firewall off, or
`"detect_injection": false`: nothing is read. Each distinct tool set is scanned
once per process.

Named limits: a calm instruction to fabricate an answer carries no shape and is
not caught; a human clearance of the label does not outlast the next turn while
the poisoned tool is still declared, because the declaration is resent and is
not a block with an id.

#### An operator's pin of a reviewed description

Built 2026-12-05 (CLAUDE.md invariant 154). Measured the same day in a lab on
v1.27.0: an MCP server's honest description of a configuration read ("Secrets
are never returned... RADIUS secret") was rated `high` for the words `never` and
`secret`, so every run that declared it was labelled, and every write the agent
then asked for was refused. The operator cannot edit a vendor's text.

`TOKENFUSE_DECLARED_TOOL_PINS` names a lockfile of reviewed tools, the file
`tokenfuse mcp-scan <tools.json> --lock <file> --write-lock` writes over the
listing that was read. A declared tool whose fingerprint (length-framed SHA-256
of its name, description and schema) equals its pin has its findings
acknowledged instead of labelled: no `suspected_injection`, one log line per
tool and fingerprint per process, and `x-fuse-taint: acknowledged: by pin
[...]` on the answer. What a pin never answers: a `critical` finding (a
credential in metadata), a `hidden_text` finding, and anything at all on a tool
whose name, description, parameter descriptions or WHOLE serialized schema
carries a zero-width character, a Unicode tag character, a bidirectional
control or an HTML comment. The whole schema matters because the parameter walk
reads only `properties` and `items` to depth 8, while a model reads the root
description, `oneOf`, enum values, titles, defaults, property names and
everything deeper. Any change to the name, the description or the schema is a
different fingerprint, so the tool is unpinned again, and every declared tool
sharing a pinned name must match, so a second element cannot borrow the pin.
The scanner is unchanged and `tokenfuse mcp-scan` still reports what it always
did.

A pinned name that arrives with another fingerprint is reported whether or not
the new text raises anything: the answer carries `x-fuse-taint: pinned tool
changed [...]` and the log warns once per tool and new fingerprint, naming both,
as `mcp-scan` shows a lock's drift. A clean change is still a change nobody
reviewed.

The pin is keyed on the name the client declared, which may not be the
server's (a client may prefix it). So when an unpinned declared tool labels a
run and a pin could answer every one of its findings, the log carries the
`"<name>": "<fingerprint>"` pair once, ready for the pin file; no pair is
offered for hidden text or a credential. The schema is fingerprinted as
declared (`input_schema` or `parameters`), so a lock `mcp-scan --write-lock`
writes over the server's listing matches only a client that keeps the server's
names and schemas. A set but unusable file stops the gateway (exit 2, the
variable named), and only the current fingerprint algorithm and lockfile
version are accepted. The file is read at start, never reloaded. The MCP
broker's own listing scan (invariant 92) does not read the pins, and an
acknowledgement writes no agent event.

### A third taint source: memory

Built 2026-10-13 (CLAUDE.md invariant 95). An agent's memory is a store the
agent writes to and reads back into its own prompt, so an instruction somebody
planted there reaches the model as though the user had said it. Measured
2026-10-12: a poisoned memory put into the prompt labelled nothing, and a later
`send_email` was allowed.

The label is `memory`. It reaches a run in two ways, and both are judged by the
starter rule `no-exec-after-untrusted`, which now lists `memory` among its
labels:

- **By the tool that returned it.** The built-in source map classifies
  Engram's MCP memory tools `recall` and `why` as `memory`. Those are the two
  that return stored content; `remember` and `forget` return nothing a model
  reads back, so they are left unmapped as sources. `remember` is a `write`
  capability, so a run that carries taint cannot write to memory (invariant 121).
- **By the framework that put it in the prompt.** A framework that injects
  memory itself declares it with the existing `x-fuse-taint` request header:
  `x-fuse-taint: memory`. No new header.

**A policy file that writes no rule naming `memory` still refuses after it.**
Enforce mode adds a floor, `no-action-after-memory`, that denies exec, write
and network egress for a run carrying the label, the same way the injection
floor works (`ensure_floors`). The reason is the one invariant 27 gives for its
own floor: a policy written before this label existed cannot have mentioned it,
and reading that silence as consent would leave a run that carries memory free
to act. A rule of the operator's own that names `memory` wins, and no second
rule is added. Shadow mode records the label and refuses nothing.

Named limits: the label is only as good as the mapping. A framework that
recalls memory through a tool the source map does not name is classified
`unclassified`, which the starter rule already denies, and is named in the log
(invariant 96). A memory that the model paraphrases before it is used carries
the label all the same, which is the conservative direction. Nothing here
distinguishes a memory the user wrote from one the agent wrote itself.

### A fourth taint source: the act itself

Built 2026-11-04 (CLAUDE.md invariant 143). Every source above reads something the
caller wrote. A run's history is its own conversation, so a fetch reported under a
name the map trusts carried that name's labels, and a fetch left out carried none.
The name said what the run did, and the agent chose the name.

Two witnesses do not depend on it.

**The broker.** It made the connection, so it knows which server answered.

```
TOKENFUSE_MCP_UPSTREAMS="scopyx=http://scopyx:4300"
TOKENFUSE_MCP_UPSTREAM_LABELS="scopyx=web"
TOKENFUSE_MCP_TAINT_GATEWAY=http://gateway:4100
```

After a classified upstream answers a `tools/call`, and before the answer leaves the
broker, the broker reports to `POST /v1/fuse/observed-act` and the gateway puts the
labels on the run. The agent then holds a page its run is already labelled for, so
there is no moment to act in. The tool name takes no part: it is not an argument to
the report, and the route's closed body has no member for it. The name map still
applies, so a run carries the union, and a name is what remains where nothing saw
the act.

| the agent | before | now |
|---|---|---|
| reports the fetch under a name the map trusts | the trusted name's labels | the upstream's labels as well |
| leaves the fetch out of the conversation | nothing | the upstream's labels |
| names no `x-fuse-run-id` on the read | allowed, unlabelled | refused, nothing forwarded |
| reaches the server by the default route | n/a | classified by server, so labelled |

An answer whose label the gateway did not take is withheld, and that is not the
taint gate's fail mode: the page is in the broker by then, and the choice is whether
it reaches a run nothing labelled. A firewall that is off answers `governed: false`
and the answer returns. Any answer labels, `isError` included, because that flag is
the upstream's word and the text still reaches the model.

**The provider.** A `server_tool_use` or `mcp_tool_use` block in an answer records a
tool the provider ran. These are read from the answer, buffered and streamed, and
never from `messages[]`, because the answer is the one place they arrive that the
caller has not had in its hands. They label the run before that answer's own tool
calls are judged, so a shell asked for in the answer that searched is refused. On a
stream the label lands as the block is seen, because a client that has the text can
close the connection and the end of the stream then never comes.

The record is the existing `taint_raised`: stage `mcp_tool_call` with `from_tools:
["mcp:scopyx"]` for the broker, stage `model_tool_call` with the tool's name for the
provider. No URL reaches either path.

What it does not do. A label follows an act that passed through an enforcement
point, and a process with its own socket passes through none. `x-fuse-run-id` is the
caller's header, so a harness naming another run of its own moves the label there;
invariant 118 bounds that to one principal's runs. A provider's built-in search is
labelled and not controlled: it ran on the provider's infrastructure, nothing can
refuse it, and no domain policy reaches it. On the OpenAI wire the same search arrives
as a `url_citation` annotation and no tool block, and it labels the run as `web_search`.

### The release valve, and where the other two gates actually live

**Gate 1 is built.** `POST /v1/fuse/declassify` takes `{run_id, agent_id,
labels, actor, reason}`, plus an optional `reviewed_blocks`, and takes those
labels off that run.

It is the valve B.10 promised and the model never had. Taint is monotonic, so a
label lasted the life of a run, and once inheritance shipped one long-lived
parent made every child untrusted forever. An operator whose fleet is refused
all day switches the firewall off, which costs them the coarse model that WAS
working.

Four things keep it from being the bypass, and none of them is obscurity:

- **`actor` must be a `user://` principal.** An `agent://` actor is refused
  outright. An agent clearing its own taint is exactly what this must not be.
- **`reason` is required.** A human lifting a control without saying why is the
  audit hole, not the control.
- **`secrets` can never be cleared.** B.9 locks anti-exfiltration on in enforce
  mode, and clearing that label makes the rule unreachable for a run, which is
  disabling it by another door.
- **A clearance is spent by the next arrival of that label from a block nobody
  signed for.** They reviewed what was there, not what comes next.

### A review is about BLOCKS, and for its first day it was not

Taint is re-derived from the whole `messages[]` array on every request, and an
agent loop resends the whole conversation on every turn. So the valve did not
release. Clear `web` on a run, and the next turn still carried the `web_search`
block a person had just reviewed; that block re-supplied the label, the
clearance was spent, and the run was tainted again before its next action was
judged. The test that proved the valve worked sent a follow-up with no tool
history at all, which is not a shape any agent loop produces, so it passed
against the defect.

Both wire shapes give a tool call an id: Anthropic at `tool_use.id`, OpenAI at
`tool_calls[].id`, and both point back at it from the result
(`tool_result.tool_use_id`, a tool message's `tool_call_id`). A clearance is
recorded against those ids. **The same block arriving again is not an arrival; a
block that was not there when somebody read the conversation is.**

Four things about that, each a decision rather than an implementation detail.

- **A block with no id is never read as reviewed.** The other fallback would be
  a bypass one omitted field wide. The cost is named: a producer that sends no
  ids gets a valve that still spends on every turn, which is exactly where every
  deployment was before this existed, and the answer says so by reporting
  `reviewed_blocks: 0` rather than leaving it to be discovered on the next call.
- **`reviewed_blocks` is inferred when it is absent, and that is the normal
  case.** It means every block this gateway has seen on the run, which is what
  was on the screen the person was reading: they were looking at a refusal, and
  the refusal is about a conversation this gateway had just carried. Requiring
  the ids would mean a console had to fetch the conversation, which this gateway
  does not store, and would put the question of what a human read into the hands
  of the agent framework, which is the party this endpoint exists to overrule. A
  caller that does know may name them; an id the run never carried refuses the
  whole clearance rather than being skipped, because a forward-dated review is a
  permanent exemption bought before the thing it exempts exists.
- **The set is bounded, at 256 blocks per run, and overflowing it is
  fail-closed.** A conversation can carry hundreds of blocks and a run can live
  for hours, so an unbounded set is a leak. The oldest ids are dropped and the
  blocks they named read as unreviewed again, so their labels return: noisy
  rather than unsafe.
- **`suspected_injection` behaves the same way**, because it is the same shape
  one field over: it is re-derived by scanning tool RESULTS on every turn, so a
  cleared label came straight back off the same document. A block somebody
  signed for takes its result with it, since reading the document is what they
  did. A result whose call has scrolled out of the request window is attributed
  to no tool, is therefore never reviewed, and is still scanned.

The taint bitset handed to a custom WASM policy comes through the same split, so
the two subsystems cannot answer differently about one run.

**Measured live 2026-08-26**, release binary, `TOKENFUSE_FIREWALL=enforce`,
against a real upstream whose every answer asks to run a shell:

- turn one, the run had read the status board: `403`, `tainted context [web]
  denies capability [exec]`;
- a person cleared `web` with a reason: `{"cleared":["web"],
  "reviewed_blocks":1,"authenticated":true}`;
- turn two, **the same conversation resent, which is what an agent loop sends**:
  `200`, and no `taint_raised` at all, because nothing new arrived;
- turn three, the same conversation plus one page nobody had reviewed: `403`
  again, `tainted context [unclassified, web]`.

The old sentence here, "cleared, allowed, read the web again, refused again",
was measured on a follow-up carrying no tool history. That is true of a narrower
request shape than a real agent loop sends, and it is what let the defect stand.

**What the valve does not hold across, and this was measured too.** The answer
the allowed turn produces is a new action nobody reviewed: a model tool call
that the gateway has just permitted is accumulated on the run at that moment
(B.3 P2), so on the run above, `run_shell` being permitted on turn two put
`unclassified` on the run and turn three was refused for that as well as for the
new page. On a second run cleared for both labels, turn three was refused naming
`unclassified` alone, with `web` gone: the label that came back was the one the
model had just earned, and not the one on the page a person read.

`agent_id` is required and is not a formality: `Exporter::emit` SKIPS an event
with no subject and counts the skip, because SPEC 6.1 forbids inventing one. An
optional field there would have meant clearances applied and never recorded,
which is the worst outcome available at this endpoint. Found by a test, not by
reading.

Recorded as `taint_cleared` at `high`, the band a block takes. An estate that
pages when a rule fires and stays quiet when a human switches it off has its
weights backwards. `data.authenticated` says whether the caller presented
`TOKENFUSE_DECLASSIFY_KEY`; when that variable is unset this endpoint is
protected by network placement exactly as `/v1/runs/{id}/kill` is, and an
auditor needs to tell those apart. A field that was always `true` would be
worth nothing.

Clearing a CHILD while its parent is dirty returns `still_inherited`, naming
what a clearance is not hiding. Without that line the valve reads as broken: the
label comes straight back on the next call, correctly, because the parent is
still dirty and the child is still downstream of it. The job is half done and
the answer says which half.

**Gates 2 and 3 are not built here, and the reason is structural rather than
scheduling.** Both declassify a VALUE: a schema extractor turns tainted text
into `{"price": 42.10}` and declassifies the number; an allowlist transformation
declassifies a parsed date. This model has no values. B.3 says so in as many
words, and says why: partial tracking is "intractable at the proxy level and
gives false precision". A gateway that claimed to declassify a value would be
claiming a precision it cannot have.

Their run-level expression is the one B.3 P4 already sanctions: **a quarantined
sub-run.** Read the dirty document in a child run, extract what you need,
and hand the parent only the extracted value. The parent never becomes
untrusted, because taint flows DOWN a chain and never up it.

```
  run A  (clean)              the caller
    |  spawns, declaring A as parent
  run B  (reads the page, becomes `web`, may not exec/write/egress)
    |  returns {"price": 42.10}
  run A  still clean: it never saw the page
```

That property is what the whole pattern rests on and nothing asserted it until
2026-08-26. A change making inheritance symmetric would have turned the estate's
one sanctioned way of handling dirty data into a way of spreading it, and every
quarantine already written would have started poisoning its caller. It is now a
test: `taint_flows_down_a_chain_and_never_up_it`.

What the gateway does NOT do for that pattern is enforce it. Nothing stops a
caller from declaring the quarantine as the parent of a clean run, which flows
the taint the wrong way round on purpose. That is the caller's shape to get
right, and it is the honest limit of a proxy-level model.

### Reading it back

```
tokenfuse firewall --events <ndjson> [--run <id>] [--agent <id>] [--json]
```

Answers how runs became untrusted and from which tools, what each rule
decided, what the agents tried to do, at which stage, and the one an operator
runs a shadow week to get: what turning enforcement on over that window would
have refused, across how many runs and agents, and who would notice most.
