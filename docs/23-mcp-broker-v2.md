# 23 - mcp-broker v2: named upstreams, a policy gate, and tool-call audit

Status: v2, shipped as `feat/mcp-broker-v2`. Four additions to the existing
MCP credential-broker, each additive and off by default so a broker with no
new config behaves exactly as before.

The framing is unchanged and deliberate (see CLAUDE.md): the broker is one capability pack, not a product, and this is
not an "MCP security scanner". It is a second Policy Enforcement Point for an
operator governing their OWN agents' MCP tool use.

## 1. Named upstreams

The broker forwarded to one `TOKENFUSE_MCP_UPSTREAM`. It can now hold several:

```
TOKENFUSE_MCP_UPSTREAMS="github=https://mcp.github.example, files=http://127.0.0.1:9001"
```

A request selects one with the `X-Fuse-Mcp-Upstream` header; with no header it
goes to the default `TOKENFUSE_MCP_UPSTREAM` (or, with no default and exactly
one named upstream, to that one). An unknown name is **refused** with JSON-RPC
error `-32005`, never silently re-routed: forwarding a request, and the
secrets the broker is about to inject, to a server the operator did not name
is exactly the mistake the refusal prevents. The stdio transport has no
per-message header channel, so it always uses the default upstream.

### A call that names none, with no default

With several named upstreams and no `TOKENFUSE_MCP_UPSTREAM` there is no
default. A call with no `X-Fuse-Mcp-Upstream` header is refused with `-32005`
before any upstream is contacted and before any secret is read, and the message
lists the names, never a URL. Over stdio no name can be given, so such a broker
needs `TOKENFUSE_MCP_UPSTREAM` set. The broker says at start that it has no
default, with the same names. Every caller the door admits may name every
configured upstream, so the list tells nobody about a server it could not use.
In a credential or label list, `default` names nothing while there is no
default, and the broker refuses to start on it. An entry of
`TOKENFUSE_MCP_UPSTREAMS` whose name holds `://` is a URL written without its
name; it is skipped and counted by its place (invariant 188).

Before 1.39.0 such a call went to the name that sorts first. To keep that, set
`TOKENFUSE_MCP_UPSTREAM` to that upstream's URL.

### An upstream's own credential

An MCP server that answers only callers holding its own token can sit behind
the broker directly (tokenfuse#364). `TOKENFUSE_MCP_UPSTREAM_CREDENTIALS` names
a mounted file per upstream:

```
TOKENFUSE_MCP_UPSTREAM_CREDENTIALS="default=/run/secrets/files-mcp, github=/run/secrets/github-mcp"
```

Each file holds one bearer token on its first line (at most 4 KiB). The broker
sends it to that upstream as `Authorization: Bearer <token>` on every message,
whatever name the request used to reach that server, and to no other server.
It never forwards the caller's own `Authorization`. One bad entry refuses the
whole value and the broker exits 2 before it listens: a malformed entry, a name
no upstream carries, a name given twice, two names for one server, a file that
cannot be read, an empty one, one over the cap, a token that is not a valid
header value. The message names the variable and the file, never the token.
The broker's client follows no redirect, so the credential cannot be carried to
a host the answer names. The token is read once at start, so a rotation needs a
restart.

## 2. The second PEP: Wardryx on `tools/call`

Every `tools/call` is now put to the same Wardryx PDP the LLM path uses
(`proxy::messages` -> `Wardryx::decide`), so a `deny_tool` policy (or
`deny_if_unattested`, or an approval `hold`) enforces at the MCP layer, not
only on the model-call path. The gate runs **before** secret injection and
forwarding, so a denied tool never receives a real secret and never reaches
the upstream.

Config is the shared `TOKENFUSE_WARDRYX_*` (mode, URL, key, failmode, timeout,
cache): configure Wardryx once and both the gateway and the broker enforce.
The gate is off unless `TOKENFUSE_WARDRYX_MODE` is `shadow`/`enforce` and
`TOKENFUSE_WARDRYX_URL` is set.

Decisions:

- **enforce + allow**: the call proceeds (secrets injected, forwarded).
- **enforce + deny**: JSON-RPC error `-32004`, naming the tool and the PDP's
  reason. The tool never runs.
- The reason, and the approval id, are cleaned before a refusal quotes them:
  control and hidden characters (the list in `tokenfuse_core::injection`) are
  removed, whitespace is collapsed, and the reason is cut to 200 characters.
- **enforce + hold**: JSON-RPC error `-32004` stating approval is required
  (with the approval id when the PDP gave one, and the PDP's reason). The
  reason is cleaned before it is quoted: control and invisible characters are
  removed, and it is cut to 200 characters. The broker cannot run the
  interactive approval ceremony, so a hold is a refusal-with-reason here; the
  approval row Wardryx created can be granted and the call retried with
  `x-fuse-approval-token`, which the broker forwards to the PDP.
- **enforce + hold that a repeat opens**: when Wardryx answers the hold with
  `approval_delivery: "retry"`, it applies the grant to the agent's repeat of
  the same call, so no token is carried. The code and the start of the message
  stay as above, followed by the instruction to repeat the same call with the
  same arguments once a person approves it, and `error.data` is
  `{"kind":"approval_required","approval_id":"<id>","retry":"same_call","retry_after_s":15}`.
  The approval opens the call once; a changed call is held again as a new one.
  A call that presented `x-fuse-approval-token` is also told to send the retry
  without it. An answer without the field (an older Wardryx), with any other
  value or with no approval id is the refusal above and nothing more. Only the
  broker reads the field: the LLM proxy's `403` is unchanged (invariant 179).
- **the same hold, for a client that can ask its user**: an MCP client of
  revision 2026-07-28 that declares `elicitation.url` is not refused when the
  operator set `TOKENFUSE_APPROVAL_URL_BASE`. It is answered with a result it
  acts on by itself:
  `{"resultType":"input_required","inputRequests":{"io.taipanbox/approval":{"method":"elicitation/create","params":{"mode":"url","message":"...","url":"<base>/approvals/<id>"}}},"requestState":"tbx1.<id>.<mark>"}`.
  The base is the address of a console that opens the approval `<id>` at
  `/approvals/<id>`; Genaryx does from 0.4.0, so set the variable together with
  that version.
  The client shows the page and sends the call again, and Wardryx judges that
  repeat as any call: what the client sends back opens nothing. A client is
  asked once per call: a repeat that says the user agreed and is still held gets
  the answer above, with its `retry_after_s`. A user who declines or cancels ends
  that request with `-32004`. A `decline` also withdraws the approval in Wardryx
  2.8.0 and later; after a `cancel`, or where that did not work, it stays
  pending, and a grant given later still opens a repeat. The broker takes its own entry and state out
  before it forwards a message, and it does not relay an upstream's answer that
  uses those names. Every other client, a call
  that presented `x-fuse-approval-token` and one in the middle of the
  upstream's own rounds get the answer above (invariant 191).
- **shadow**: never blocks; the response is annotated
  `{"_tokenfuse": {"wardryx": "would-<decision>"}}` so a rollout can see what
  enforce would do.

The `DecideContext` for a `tools/call` sends `agent_id` (from
`X-Fuse-Agent-Id`), `tool_names = [the called tool]`, `on_behalf_of` and
`attestation_method` from their headers, and a stable per-agent `run_id`
(`mcp:<agent>`). The broker has no run/budget/step/model state, so `steps`,
`domains`, `model`, and `est_cost_usd` are sent empty; Wardryx reads an empty
value as "nothing to restrict", never as a denial, so tool and attestation
rules still apply and the cost/step rules simply do not fire here.

**The call itself.** The same request also carries
`tool_call: {name, arguments, target}`, so a policy that depends on what a call
does has something to read:

- `name` is `params.name`; `target` is the upstream server the broker routes
  this call to: the `X-Fuse-Mcp-Upstream` name when the request named one, else
  the host (and port) of the default upstream's URL, never the whole URL
  (userinfo and paths stay out).
- `arguments` is `params.arguments` as the agent sent it, **before** secret
  injection: a `{{secret:NAME}}` handle reaches the PDP as that text and the
  value never does. It is taken after the DLP and PII-mask steps, so a span
  those steps redact is not sent to the PDP either.
- It is capped at 16 KiB of compact JSON. Over the cap the object is sent
  without `arguments` and with `arguments_truncated: true`; never a prefix of
  the JSON. The cap bounds what the PDP is shown, not what the tool receives:
  the upstream still gets the whole call.
- `arguments` is a parsed value, so the PDP sees the same JSON the broker
  does, not the agent's original byte layout (object keys may come in a
  different order).
- The decision cache key is unchanged and does not include the arguments. A
  PDP whose answer depends on arguments must say `cacheable: false`, as it
  already must for any per-request rule; one that does not will have its
  answer reused for other arguments of the same tool for the cache TTL.
- A decide that carries a `tool_call` waits up to
  `TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS`; unset, the shared
  `TOKENFUSE_WARDRYX_TIMEOUT_MS` when the operator set it, else 1000 ms. The
  LLM path never sends one and keeps the shared budget (50 ms by default).
  The tool path's default is longer because a deny that arrives after the
  timeout is lost to the failmode (closed under enforce since invariant 117,
  open when an operator chooses it), and a PDP behind
  the typed-signal proxy routinely takes more than 50 ms (CLAUDE.md
  invariant 74).

**No identity, no call (enforce mode).** Without an `X-Fuse-Agent-Id` (every
stdio call, and any HTTP call that omits it) an enforcing gate **refuses** the
`tools/call`. It does not fabricate an id, and it no longer skips.

This is a correction, made 2026-08-05. The gate used to skip, on the stated
reasoning that "an empty agent id would match no policy anyway (an allow), so
skipping yields the same result made explicit". That is an assumption about
another service's behaviour, and it is false for exactly the policy this gate
was added to enforce: a tool-scoped `deny_tool` denies the TOOL, whoever calls
it, so dropping one header the caller writes turned the deny into an allow.
Secret injection then ran anyway, four lines below a comment promising it would
not.

The refusal matches the LLM path byte for byte, because it is the LLM path's
own function (`proxy::identity_required`): HTTP `400`, body
`{"error":{"type":"identity_required","reason":"... send one in
`x-fuse-agent-id`","retryable":false}}`. Enforce only, also mirroring the LLM
path: shadow mode blocks nothing by definition and keeps observing with
whatever attribution it was given, and a broker with no Wardryx configured is
untouched.

Consequences worth naming rather than burying:

- **stdio + enforce is now a refusal on every `tools/call`.** The transport has
  no per-message header channel, so it can never carry the subject the policy
  keys on. The JSON-RPC form of the same decision is error `-32007`, since
  stdio has no status line. An operator who wants both must use the HTTP
  transport with `X-Fuse-Agent-Id`, or run the gate in shadow.
- **`tools/list` is never refused for want of an identity.** The gate only
  covers `tools/call`, so the poisoning and rug-pull scan still answers an
  unidentified caller: refusing it would remove a control that works in the
  name of adding one. A listing that names no agent is also not narrowed (see
  the next section).
- A header that is present but blank names nobody, and is read as absent
  everywhere here, including for the `agent_id` on an emitted event.

The broker holds no signer and mutates no plane: it can refuse a call, never
perform one.

### What `tools/list` shows

With the gate enforcing and the caller named, the broker leaves out of a
`tools/list` answer the tools Wardryx refuses that agent outright: the ones its
`deny_tool` names and the ones an `allow_tool` list leaves out, two refusals no
approval lifts. Nothing else is left out (CLAUDE.md invariant 146). It asks
`POST /v1/filter-tools` about the names the listing carries, through the same
cache and TTL as the model path's shadow measurement, within
`TOKENFUSE_MCP_WARDRYX_TIMEOUT_MS`.

- **A tool with no grant stays listed.** Its call is the one Wardryx holds for
  approval (`when_no_grant: hold`, refused here as `-32004` with the reason),
  and a person can only be asked about a tool the agent can see. An entry
  under a rule the broker does not know, or under none, also stays listed:
  only `deny_tool` and `allow_tool` remove.
- **Shadow narrows nothing** and writes `_tokenfuse.tools_would_hide`, the
  count enforce would leave out. Off asks nothing.
- **No answer, no narrowing.** A Wardryx that cannot be reached, refuses the
  question or predates the route leaves the listing whole in every failmode,
  with a warning in the log (the missing route once per process). The list is
  what an agent is shown and never the boundary: each `tools/call` is still
  judged at the gate, where the failmode applies.
- **No agent, no question.** stdio, or an HTTP call with no `X-Fuse-Agent-Id`
  and no agent token, gets the upstream's listing as it came.

### Labels from the upstream

`TOKENFUSE_MCP_UPSTREAM_LABELS="scopyx=web"` says what an upstream's output carries.
The broker tells the taint gateway before it hands an answer back, so the label does
not depend on the tool name or on what the conversation reports. It needs
`TOKENFUSE_MCP_TAINT_GATEWAY`, a call naming no `x-fuse-run-id` is refused, and an
answer whose label the gateway did not take is withheld. `default` names the default
upstream. See docs/07, "A fourth taint source", and CLAUDE.md invariant 143.

## 3. `tool_call` audit events

Every `tools/call` this broker acts on emits exactly one `tool_call`
agent-event (agent-passport SPEC.md §6 envelope) carrying
`data: {call_id, tool, upstream, decision}`. `decision` is `allow|deny|hold` where a
Wardryx PDP judged the call, `would-<decision>` in shadow, and
`allowed-ungoverned` where nothing judged it: a broker with no PDP configured,
which is the default, or one in shadow that could not attribute the call. That
last value is deliberately not `allow`. Whether a policy JUDGED a call is a
separate fact from whether the call OCCURRED, and writing `allow` for an
unjudged call records a governance gap as a permission, which is the same
mistake `dependency_failed.effect` and `/v1/fuse/check-tool-call`'s
`governed: false` both exist to refuse.

A call refused because its tool changed since it was pinned (invariant 91) is the
second exception: it writes one `tool_call` with `decision: "refused-tool-changed"`,
the broker's own word rather than a PDP's, because the lock judged it and a
refusal is the row worth having.

One record per call, and only for a call that was brokered. A refusal that
returns before the upstream is contacted (the DLP block, the taint gate, the
identity refusals, an unknown named upstream, a scope-denied secret) writes no
`tool_call`, because a record of a call the upstream never received sends an
auditor after an action nobody took. A PDP's own deny or hold is the exception
and keeps its record: the policy judged it, and a refusal is the row worth
having.

Severity is `low`: this is a per-action audit signal, not an alert, so an
allowed call never pages like an incident; the verdict lives in
`data.decision`. Like every event here it is skipped (not fabricated) when
`agent_id` is absent, though the emit is still ATTEMPTED so the exporter counts
and warns about the skip, and it is zero-cost when the exporter
(`TOKENFUSE_EVENTS_PATH`) is unset.

Two further records may follow it, and `call_id` joins them (invariant 192).
`tool_call_cancelled` (`low`) says that the caller took the call back.
`tool_call_outcome` (`medium`) says that the server may have the call and gave no
answer: `outcome` is `unknown`, or `abandoned` when the caller had left or had
cancelled. A call that was answered, was refused by its server or never reached
one gets no outcome. Count calls by `tool_call` alone.

This is the MCP-layer tool-invocation signal. It is distinct from the I1
`tool_calls` Parquet column (docs/21), which counts the tool-use blocks a
MODEL emits in an LLM response and inspects no MCP traffic. Both are "tool
call" signals; they measure different things and neither replaces the other.

## 4. Secret scoping: who may resolve which secret

Until this, `{{secret:NAME}}` resolved against the whole vault for ANY
authenticated caller, as any agent, calling any tool: the vault's own lookup
took only a name (CLAUDE.md invariant 23). A secret can now optionally carry
a rule naming which agent ids and/or which tool names may resolve it, and at
which arguments it may stand. The handle syntax is unchanged; a caller still
only ever holds `{{secret:NAME}}`.

A handle is substituted inside `params.arguments` and `params._meta`; a server
that keeps its key out of a tool's arguments (scopyx) takes it in the
second. A handle of a configured secret anywhere else in `params`, `params.name`
included, refuses the call with `-32008` and names the place. Until v1.36.1 the
broker filled a handle wherever it stood in `params`.

```
TOKENFUSE_MCP_SECRET_SCOPES="github_token=agents:ci-bot|release-bot;tools:create_issue;args:arguments.headers.Authorization,stripe_key=agents:billing-agent"
```

Each comma-separated entry binds one secret name to an optional `agents:`,
`tools:` and `args:` clause (`;`-separated), each a `|`-joined set. A clause that is absent leaves that
dimension unconstrained: `agents:ci-bot` with no `tools:` clause lets
`ci-bot` use the secret with any tool. A secret named in NO entry at all is
**unscoped**: resolvable by any agent, any tool, anywhere in the arguments and
`_meta`.

**`args:` names paths**: `arguments.NAME`, deeper with more dots, an array item
by its number (an object member named by the same number is the same path), or
`_meta.KEY`. A secret with that clause stands only at one of them, and only as
the whole value or after exactly `Bearer `: a tool that sends one of its
arguments somewhere else cannot be handed the value inside a URL or a message
body. Anywhere else, or inside a longer string, the call is refused. Argument
paths are compared member by member, so a key that contains a dot is not two and
cannot be named; keys of `_meta` carry dots of their own (`com.example/key`), so
everything after `_meta.` is one key. Paths are case-sensitive, unlike the names
of HTTP headers: name the spelling your agent sends.

**What a rule does not decide.** `args:` fixes the place and not the destination:
with a tool that takes both a URL and headers, the agent still chooses where the
header goes. `tools:` names a tool and not a server: with several named
upstreams, any of them that offers a tool of that name can be sent the secret.
`agents:` is as strong as the door in front of it: with neither keys bound to
agents nor the proof door, `x-fuse-agent-id` is the caller's own word. Over
`--stdio` a call carries no agent id, so an `agents:` rule never resolves there;
use `tools:`.

Unlike a malformed `TOKENFUSE_MCP_UPSTREAMS`/`TOKENFUSE_MCP_SECRETS` entry
(skipped with a warning, the rest of the spec still usable), **one malformed
`TOKENFUSE_MCP_SECRET_SCOPES` entry refuses the whole spec and the process
does not start.** A dropped upstream entry only makes one alias missing; a
dropped scope entry would silently unscope the secret it was meant to
protect, the exact failure this feature exists to close.

**A refused resolution refuses the whole `tools/call`, JSON-RPC error
`-32008`**, rather than forwarding the call with the handle left as an
unsubstituted placeholder. The handle is never substituted and the value
never put on the wire either way, but a "leave it as a placeholder and
forward anyway" call would still reach the upstream MCP server and could
still trigger whatever side effect that tool has, carrying a syntactically
broken credential in place of a real one. An agent with no authorization for
a secret has no business causing that tool to run at all, so the call is
refused at the same point the Wardryx gate above refuses one: before
forwarding, with nothing sent upstream. The refusal names the secret and either
the calling agent and the tool, or the place the handle may not stand at; it
never names or logs the secret's value.

**Visibility is not optional even though scoping is.** An unscoped secret is
resolvable by any agent, any tool, which is a real risk that must never be
silent: the broker logs, at startup, how many configured secrets are held to no
agent and no tool. **Under the governed profile, which is the default, the broker
refuses to start while there is one**, naming the secrets and how to fix it. `TOKENFUSE_MCP_REQUIRE_SECRET_SCOPES`
(`1`/`true`/`0`/`false`) overrides the profile either way; under
`TOKENFUSE_PROFILE=observe` it is off unless set. A rule with `agents:` or
`tools:` alone satisfies it. A rule with `args:` alone does not: it says where
the secret may stand and leaves every agent and tool free to use it, so the
secret counts as unscoped. There is no word for "every agent and every tool, on
purpose" for one secret (`tools:*` is a tool named `*`); `0` says it for the whole
vault. The startup line carries `secret_scopes=required` or `optional` and whether
the profile or the environment decided it.

This is a separate axis from the door (`TOKENFUSE_MCP_KEYS`,
`refuse_open_bind`, section "The broker's own door" in docs/12): the door
decides whether a caller can reach the broker at all, scoping decides which
secrets that caller may pull once inside. Neither substitutes for the other.

## 5. A tool that changed after it was pinned cannot be called

With `TOKENFUSE_MCP_SCAN=block` and a `TOKENFUSE_MCP_LOCK`, a `tools/list` that
shows a pinned tool's definition changed is refused (-32003), as before. Clients
cache listings, so the broker also remembers, per upstream and tool name, that
it saw the change, and refuses a later `tools/call` for that tool with the same
code (`blocked: tool "x" changed since it was pinned (rug-pull); ...`) before
any argument is read, any secret resolved or anything forwarded. One
`tool_call` record is written for the refusal (section 3). Other tools on that
upstream, and the same tool name on another upstream, are unaffected. The mark
clears when a later `tools/list` for that upstream shows the tool matching the
lock again. In `warn` mode the call is forwarded and the first one per tool is
logged; with scan `off` or no lock nothing changes. The stdio transport behaves
the same.

Limits: the state is in memory, so a restart forgets it (re-pinning the lock
does too); the broker does not fetch listings itself, so a change no client
re-listed is not seen; only a changed definition counts, not an added or
removed tool; and a server that changes behaviour without changing its listing
is not detected.

## 6. An upstream that does not answer

The broker gives a connection 10 s, the name lookup included, and gives an upstream
that sends nothing `TOKENFUSE_MCP_UPSTREAM_TIMEOUT_SECS` seconds, 600 by default. The
second is a limit on silence and not on the whole answer: a tool that runs longer keeps
its call by sending anything, for example the keep-alive comments of an event stream.
Two more limits hold however steadily it sends: `TOKENFUSE_MCP_UPSTREAM_TOTAL_TIMEOUT_SECS`
(4 hours) for the whole request, and `TOKENFUSE_MCP_UPSTREAM_MAX_BODY_BYTES` (64 MiB) for
the answer. An event stream is read up to the event that answers the request; what comes
after it was never relayed, so a server may leave the stream open. Progress and log events
before it are not relayed either and do not count towards the byte cap, which there holds
for one event.

A `tools/call` that got no answer may still have run. The agent is told so:

```json
{"code": -32000,
 "message": "the upstream did not answer in time: it sent nothing for 600s; this call may have run, so do not repeat it before checking whether it did",
 "data": {"kind": "outcome_unknown", "may_have_run": true}}
```

The same words follow the reason when a connection broke after the call was sent, an answer
was not whole in time or was over the byte cap, a stream ended before the answer, the body
is not an answer, or the status is 5xx or 408. A connection that was never made does not
get them, because nothing was sent, and neither do a 3xx and the other 4xx, 429 included:
those refuse a request before it is acted on. The error never asks for a repeat, also when
the call was let through by a person's approval, because that approval is spent. The
`tool_call` record says the call was brokered, as it always did; how it ended is in a
`tool_call_outcome` record (section 3) and in the broker's log.

An upstream's URL may hold a key. The log names the upstream by its configured name, or by
host and port. The `upstream` of a `tool_call` record is the URL without its user info, its
query and its fragment, and no error text carries a URL.

What an operator should set and know:

- **The client's own limit comes first.** The MCP TypeScript SDK gives up on a request after
  60 s unless told otherwise, so its agent leaves before the broker does and never reads
  `outcome_unknown`. For long tools raise the client's limit above the broker's.
- **An ingress has a limit too.** A proxy between the broker and the tool server that waits
  60 s answers 504 long before the broker's 600 s. The agent is told that the call may have
  run; to get the answer instead, raise the proxy's limit.
- **Keep-alive comments hold a call for up to 4 hours,** the total limit. Lower
  `TOKENFUSE_MCP_UPSTREAM_TOTAL_TIMEOUT_SECS` if no tool of yours runs that long.
- **A taint gateway that is slow lets calls pass when its failmode is open,** the default.
  After 5 s the call goes on ungoverned. The broker writes a warning that says so, with
  `effect="allowed_ungoverned"`; set `TOKENFUSE_MCP_TAINT_FAILMODE=closed` to refuse instead.

The broker works on at most `TOKENFUSE_MCP_MAX_CONCURRENT_CALLS` calls at once, 128 by
default, because each may read an answer of 64 MiB (8 GiB in all; held parsed, an answer
can take several times that, up to about 16 times for one made of the shortest values).
With DLP on in any mode, one scan holds, beyond the text it reads, up to 3.25 times the
size of that text and 13 MiB while it runs (221 MiB for an answer of 64 MiB), one text at
a time per call. One more call than the limit gets `-32011` with
`{"kind": "busy", "may_have_run": false, "retry_after_s": 1}`: it was not sent, no approval
was spent on it, and it can be repeated.

The caller is known from its headers before the body is read, and the body is read once the
call has its place (invariant 193). When every place is taken, a body over 64 KiB, or one
that is not here within 5 s, is not read for its id: the answer is then status 503 with the
same error under a null id. A body also has to keep coming: it is given 5 s, and half a megabit a
second for what came, and then it is answered 408.

A call its caller cancelled is waited for 5 s more and then given up.

See CLAUDE.md invariants 187, 190, 192 and 193.

## Wire error codes (broker JSON-RPC)

The broker's own codes stay in `-32000` to `-32019`, the range implementations use, and never
in `-32020` to `-32099`, which MCP's 2026-07-28 revision keeps for the specification.

- `-32000` the upstream could not be reached, answered an error, or did not answer (existing); `error.data.kind` `outcome_unknown` marks a call that may have run (section 6)
- `-32001` poisoned tool description (existing)
- `-32002` raw secret in tool arguments (existing) or in any other message of a client (invariant 199), or a secret in the answer that could not be masked: that call has run (invariant 194)
- `-32003` rug-pull: tool definition changed (existing); also a `tools/call` of a tool seen to have changed (section 5)
- `-32004` Wardryx denied or held the tool call (new). With `error.data.kind` `policy_unavailable` nobody judged it, because Wardryx or the taint gate is away: nothing was sent, and the call can be repeated after `retry_after_s` (invariant 196)
- `-32005` unknown named upstream (new), or a call that names none when several are named and none is the default
- `-32006` pii in tool arguments, in any other message of a client (invariant 199) or in a response (`TOKENFUSE_MCP_DLP_PII=block`), or pii that `mask` could not mask; for a response the message says that the call has run (invariant 194)
- `-32007` the call named no agent, so an enforcing gate could not judge it.
  Distinct from `-32004` on purpose: a refusal because the gate could not RUN
  is a different fact from one the gate decided, and a client that retries on
  the second should not retry on the first. The HTTP transport answers this
  case with `400 identity_required` instead, matching the LLM path.
- `-32008` a `{{secret:NAME}}` handle names a secret that HAS a
  `TOKENFUSE_MCP_SECRET_SCOPES` rule, and this call's (agent, tool) does not
  satisfy it, or the handle stands where the secret may not; the message says
  which. Distinct from `-32004`: this is the vault's own decision and
  fires whether or not Wardryx is configured at all. Distinct from `-32007`:
  this call DID present an identity, just not one the rule admits.
- `-32011` the broker is at `TOKENFUSE_MCP_MAX_CONCURRENT_CALLS`; the call was not sent
  and can be repeated (section 6)

## Out of scope for v2 (named, not hidden)

- Tool-namespacing federation (merging several upstreams' `tools/list` under
  name prefixes) is not done; v2 selects one upstream per request by header.
- The broker still forwards to an HTTP upstream from either transport; it does
  not yet spawn a child stdio MCP server (the `docs/12` follow-up stands).
- No budget/step accounting exists in the broker, so the Wardryx cost and
  step rules do not apply to `tools/call` (only tool, domain, attestation, and
  approval rules do).
