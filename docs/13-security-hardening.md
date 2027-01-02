# 13 · Security model & hardening

> Status: **engineering hardening pass** (not an independent third-party audit).
> This documents TokenFuse's trust boundaries, the deliberate design choices that
> have security consequences, and the concrete controls that are implemented.

## What TokenFuse is (and isn't) trusted for

TokenFuse sits **in the request path** between an agent and an LLM/tool provider.
It is a control point for *cost* and *agent-runtime safety*, not a general WAF or
an authentication provider. The two honest framings:

- **In scope:** bounding spend per run, stopping runaway loops, kill-switch,
  keeping secrets out of the model's context (MCP broker), replicating budgets so
  the enforcer isn't a single point of truth, and not itself becoming a new way
  to crash or exfiltrate.
- **Out of scope:** being the *only* network control in front of a provider,
  terminating public TLS for untrusted internet clients (put a hardened reverse
  proxy in front for that), or defending against a fully-compromised host.

## Trust boundaries

```
 ┌ agent (semi-trusted) ─────────────────┐
 │  sends prompts + a run id + budget    │
 └───────────────┬───────────────────────┘
                 │  (1) request-body limit, header allow-list
                 ▼
        ┌──────────────────┐   (3) budget check in replicated SM
        │  TokenFuse gw     │───────────────────────────────┐
        │  proxy + ledger   │                                ▼
        └────────┬──────────┘                        ┌──────────────┐
                 │ (2) connect-timeout, header       │ raft peers   │
                 │     allow-list on egress          │ (mTLS+token) │
                 ▼                                    └──────────────┘
        ┌──────────────────┐
        │ LLM / MCP upstream│  (trusted target you configured)
        └──────────────────┘
```

1. **Agent → gateway** is the least-trusted edge. Controls: request-body size
   limit, an explicit forward-header allow-list (only known headers are proxied
   upstream — arbitrary client headers are dropped), and the kill-switch.
2. **Gateway → upstream** egress uses a fixed, operator-configured endpoint and a
   connect timeout so a stalled upstream can't pin a connection open forever
   during the handshake.
3. **Gateway ↔ raft peers** (HA mode) is authenticated with a shared bearer
   token and, when configured, **mutual TLS** — an unauthenticated TCP client
   can't even complete the handshake. See [10 · HA cluster](10-ha-cluster.md).

## Implemented controls

| Control | Where | Notes |
|---|---|---|
| **Request-body size limit** | `app()` in `lib.rs`, `mcpbroker::app` | `DefaultBodyLimit`, default 16 MiB, `TOKENFUSE_MAX_BODY_BYTES`. Bounds memory a single client can force the gateway to buffer. The MCP broker reads a body only for a caller it admitted (invariant 193). |
| **Slow clients** | `crates/inbound`, in the gateway, the broker, the Cloud and the cluster node | 75 s for a request's head and an idle connection, 300 s for its body and for a client that takes nothing of its answer (over HTTP/2: the body, a peer with no sign of life, a broker answer nobody takes): `TOKENFUSE_REQUEST_HEAD_TIMEOUT_SECS`, `TOKENFUSE_REQUEST_BODY_TIMEOUT_SECS` (invariant 189). |
| **Broker calls at once** | `mcpbroker::app` | Default 128, `TOKENFUSE_MCP_MAX_CONCURRENT_CALLS`; one more is refused before anything is asked or sent (invariant 190). |
| **Upstream connect timeout** | `provider::HttpProvider::new` | Default 10 s, `TOKENFUSE_UPSTREAM_CONNECT_TIMEOUT_SECS`. **No** whole-request timeout — responses stream (SSE) and may run for minutes. |
| **Egress header allow-list** | `provider::FORWARD_HEADERS` | Only known headers are forwarded upstream; arbitrary client headers are dropped. |
| **Cluster auth (bearer token)** | `crates/cluster` | Every endpoint except `/healthz` requires `Authorization: Bearer <token>`. |
| **Cluster mutual TLS** | `server::serve_mtls` | Client-cert peer authentication over rustls `WebPkiClientVerifier`, on top of the token. |
| **Cloud RBAC** | `crates/cloud` | `admin` vs `viewer` roles; mutations (kill, set-budget) require `admin`. Orgs isolated by key. |
| **Secrets kept out of context** | MCP broker + DLP | `{{secret:NAME}}` handles injected only on the wire; raw-secret DLP on args; response redaction. See [12](12-mcp-credential-broker.md). The scanner is pattern-based over contiguous text (`TOKENFUSE_DLP`, `block` when unset since 2026-08-06), so it catches carelessness and not intent: measured against a real provider on 2026-08-04, a whole `AKIA…` key was refused, while the AWS secret key on its own and a key split across the text both passed. The broker is the control that keeps a secret out of the context in the first place; the scanner is the one that catches a mistake. |
| **Run budget ceiling** | `proxy::handle`, `defaults::max_run_budget_from` | `TOKENFUSE_MAX_RUN_BUDGET_USD`, unset by default. The budget of a run comes from the caller's `x-fuse-budget-usd` header, so with no client keys the agent chooses its own cap at the run's first call, and a later call can lower it but not raise it (invariant 135). When set, a budget the caller or a default chose is clamped to the ceiling before the run opens (`x-fuse-budget-clamped` on the response, one log line per run); a Cloud-managed budget is the operator's and is not clamped. Not a per-agent limit, and not a substitute for client keys. |
| **Dependency audit** | CI `security` job | `cargo audit` on every push/PR, for both the workspace and `crates/cluster`. |

### PII masks (optional, env-gated)

A separate extension of the same DLP scanner, off by default so an existing
secret-scanning deployment sees no behavior change until an operator turns it
on. Gateway: `TOKENFUSE_DLP_PII`. MCP broker: `TOKENFUSE_MCP_DLP_PII`. Both
accept the same four values as their `_DLP` counterpart: `off` (default),
`shadow` (flag, forward unchanged), `mask` (replace with
`[REDACTED:pii_kind]`), `block` (refuse the call/response).

The scan reads the values of the JSON: strings with their escapes decoded, member
names and numbers. In `mask` a number that holds a finding becomes the string
`[REDACTED:pii_card]`, a member name is masked too, and masking changes
nothing else in the body. What cannot be masked is refused as in `block`. A body
at an LLM door that is not one JSON document in UTF-8, or that the gateway cannot
read for another reason, gets 400 from `mask` and `block`, with no DLP record, and
`shadow` says that it was not read. The budget, the firewall and Wardryx in
`enforce` stop it too. Since invariants 194 and 198.

Four kinds, all pattern-based:

- **`pii_email`**: a standard email-address shape.
- **`pii_card`**: a 13 to 19 digit run that also passes the Luhn checksum
  and is not all the same digit (a common false-positive shape). A run that is
  part of a decimal number is not a candidate: a fraction after a `.`
  (`0.41935483870967744`, a typed answer's probability that passes Luhn, which
  had the MCP broker in `block` refuse a clean answer on 2026-10-14) or an
  integer part before `.` and a digit; an exponent never matched in the first
  place. Since invariant 110.
- **`pii_iban`**: an IBAN in upper case, compact or in groups of four
  (`GB82 WEST 1234 5698 7654 32`): a country of the ISO 13616 registry (89 of
  them), exactly that country's length, and the mod-97 checksum, which is what
  keeps a random alphanumeric run from being called one. Since invariant 110;
  before it the forge prompt's `GB82WEST12345698765432` was a documented miss.
- **`pii_phone`**: international form only (a leading `+`); a bare national
  number never matches.

Honest limits: regex-only, no ML, no external call. False negatives are
expected by design, the same way a missed secret pattern is - a compact
format like `(415) 555-2671` or a national number with no `+` will not be
caught. When a PII span and a secret span overlap, the name of the
secret stands for both and all of both is hidden, where secrets are masked. See `crates/core/src/dlp.rs`'s module doc for the full writeup.

### Countries and your own rules

`TOKENFUSE_PII_CONFIG` (gateway) and `TOKENFUSE_MCP_PII_CONFIG` (MCP broker) each
name one JSON file. With no file the four kinds above are all that is looked for.
The mode (`TOKENFUSE_DLP_PII`, `TOKENFUSE_MCP_DLP_PII`) stays the main switch.
Where the broker asks a gateway about its calls (`TOKENFUSE_MCP_TAINT_GATEWAY`), give
both the same file: the broker's decides which text ids of a call the gateway is shown.

```json
{
  "version": 1,
  "packs": { "de": "mask", "ua": "block", "auth": "mask", "custom": "block" },
  "rules": [
    { "kind": "pii_x_patient", "pattern": "PT-[0-9]{8}", "words": ["patient"], "level": "high" }
  ],
  "allow": [ { "kind": "pii_email", "values": ["support@example.com"] } ]
}
```

- **`packs`**: how far a pack may go, `off`, `shadow`, `mask` or `block`. A door does
  the weaker of this and its own mode. A country that is not named is off, and `base`
  (e-mail, card, IBAN, phone) is on.
- **`auth`** is passwords and one-time codes beside a word for them, **`custom`** is
  the rules of this file.
- **`levels`**: per kind, `with_word` and `without_word`, each `off`, `medium` or `high`.
- **`rules`**: up to 64 patterns, each named `pii_x_...`, with words that may have to
  stand near.
- **`allow`**: values that are never a finding.
- **`context_window`**: how far a word may stand from its number, in characters.

A number the scanner is sure of (its check digit or its format is right and its own
word stands near) is masked or blocked. One it is not sure of, and every company
number, is a line on the record and goes on as it came.

| Pack | Personal numbers | Recorded only |
|---|---|---|
| `ua` | RNOKPP (the tax number), UNZR | EDRPOU |
| `de` | Steuer-ID, Krankenversichertennummer | |
| `us` | SSN, ITIN | EIN, NPI |
| `gb` | NHS number, National Insurance number | |
| `ch` | AHV | UID |
| `nl` | BSN | BTW, KVK |
| `ie` | PPSN | VAT number |
| `fr` | NIR, numéro fiscal | SIRET, SIREN |
| `es` | DNI, NIE | NIF, número de afiliación |
| `it` | codice fiscale | partita IVA |
| `dk` | CPR | CVR |
| `se` | personnummer | organisationsnummer |
| `no` | fødselsnummer | organisasjonsnummer |

A file with a name nobody knows, a pattern that costs too much or a word that could
never match stops the start. The reason says where it is wrong and repeats no value.
Start with `shadow`, read `x-fuse-dlp` and `pii_findings`, then go to `mask`.

#### How much it finds

What decides is the name of the number beside it: `BSN 174559434` is masked,
`174559434` alone is not. On 130 sentences written by somebody who had not seen the
rules, ten for each country, 94 numbers were found, and 76 of them were masked or
stopped by a door in `block`. Measured on 2027-01-01:

| Pack | Masked or stopped | Only recorded | Not found |
|---|---|---|---|
| `ch` | 5 | 0 | 5 |
| `de` | 6 | 1 | 3 |
| `dk` | 5 | 0 | 5 |
| `es` | 6 | 2 | 2 |
| `fr` | 7 | 3 | 0 |
| `gb` | 5 | 0 | 5 |
| `ie` | 7 | 0 | 3 |
| `it` | 7 | 2 | 1 |
| `nl` | 7 | 0 | 3 |
| `no` | 6 | 3 | 1 |
| `se` | 4 | 5 | 1 |
| `ua` | 6 | 2 | 2 |
| `us` | 5 | 0 | 5 |
| all, of 130 | **76** | **18** | **36** |

The rules of 1.42.0 found 89 of the same numbers and acted on 67. Most of what was not
found had no name of the number near it. Such a number is left alone: it cannot be told
from an order number, and one that has a check digit can be acted on by kind, as below.

What is taken for a person's number by mistake was measured on 260 sentences of business
letters with order, invoice, parcel and part numbers in them, twenty for each country:
1 was acted on and 10 were recorded, the same as with the rules of 1.42.0.

`most_of_what_people_write_is_found` and `the_numbers_of_a_business_are_not_taken_for_a_persons`
keep these figures from getting worse. The first reads two older sets of 130 sentences
too. The packs were improved on those, so they are regression tests and say nothing of
how much is found in new text.

#### Stricter, for numbers with a check digit

A number with a check digit can be acted on with no word near it. The operator asks
for that by kind, with `without_word`:

```json
{
  "version": 1,
  "packs": { "nl": "mask" },
  "levels": { "pii_nl_bsn": { "without_word": "high" } }
}
```

Now `174559434` alone is masked. The price is more false finds: about one in eleven
numbers of nine digits passes the check of a BSN, so some order and invoice numbers
are masked too. Try it in `shadow` on your own texts first. Since invariant 201.

**Files that are read.** The text of a Word file (`.docx`, `.dotx`), a workbook (`.xlsx`,
`.xltx`) and a presentation (`.pptx`, `.potx`, `.ppsx`) is read, with its hidden and deleted
text, hidden sheets and slides, formulas, comments, notes and properties. Two cells of a
workbook are never joined, so a number over several cells is not found. A clean one goes on and the answer says
`x-fuse-dlp: read 1 file(s)`. A finding in one refuses the call in `mask` too, because
nothing in a file can be masked, and the refusal names where the file stands. A file that
cannot be read whole (a macro, an embedded file other than the workbook of a chart, an encrypted one, one that two readers may
read differently) is refused, and the refusal says why. A picture beside its text goes on
with a note, and a file that is only a picture is refused: it may be a scan.
`TOKENFUSE_DLP_FILES=off` reads none. Since invariant 203.

**What no scanner reads.** A picture, a PDF, any other office document, a sound, a film or
an archive holds no text that a scanner here can read, and a document that is only named by
an address never comes through the gateway. Where a scanner masks or blocks, a picture
goes on and the answer says so (`x-fuse-dlp: not scanned: 1 picture(s)`), and everything
else of these is refused. `TOKENFUSE_DLP_UNREAD=refuse` stops pictures too, and `note`
lets all of them go on with a note. Send the text of a document instead of the file where
you can: then it is read.

A refused file stays in the history of a conversation, so every later turn is refused
too, until the file is taken out. The refusal says where it stands, what it is, and which
setting lets it go on. This stops a leak by accident and not one on purpose: a page of a
PDF sent as a picture goes on with a note. Since invariant 200.

**What shadow and mask record (invariant 106, 2026-10-14).** A call the
gateway forwards with PII in its prompt, as written (`shadow`) or redacted
(`mask`), carries the kinds found and how often on its `allow` trace row, the
nullable `pii_findings` column (`pii_card=1,pii_email=2`), and on its Cloud
record; the control plane counts `pii_calls` per run on `/v1/runs` and
`pii_calls` plus `pii_kinds` (most calls first, at most 64 kinds) on
`/v1/summary`, reading only strings shaped like the scanner's output. Kinds
and counts only, never a matched span. A `block` refusal is unchanged (a
`403 dlp_blocked`). The agent-event bus carries no shadow finding yet: the
`dlp_shadow` type waits for its row in agent-passport's registry.

## OIDC bearer authentication (optional, offline)

The Cloud control plane authenticates every request at a single chokepoint. The
default credential is an API key (`TOKENFUSE_CLOUD_KEYS`, `key:org[:role][:plan]`).
Enterprises that already run an IdP can additionally accept an **OIDC ID-token /
JWT** as a bearer alternative, so their existing identities work without minting
TokenFuse keys. This is implemented in `crates/cloud/src/oidc.rs`.

- **Default OFF.** OIDC is enabled only when `TOKENFUSE_CLOUD_OIDC_ISSUER`,
  `TOKENFUSE_CLOUD_OIDC_AUDIENCE` and `TOKENFUSE_CLOUD_OIDC_JWKS` are all set.
  When unconfigured the auth path is **byte-for-byte identical** to a keys-only
  deployment — the JWT branch is never consulted.
- **Keys win.** The API-key map is tried first; a JWT is only checked when no key
  matched. A valid API key always takes precedence.
- **Offline JWKS only.** `TOKENFUSE_CLOUD_OIDC_JWKS` holds the JWKS JSON inline or
  a path to a static file. There is **no** network fetch of the issuer's
  `.well-known` document or its keys — key rotation is an ops action (update the
  env/file and restart), not a runtime HTTP call.
- **Conservative validation.** A token is accepted only if: it is a well-formed
  JWS with a `kid`; the `kid` matches a key in the configured JWKS; the signature
  verifies; `exp` is present and not past; `iss` equals the configured issuer; and
  `aud` equals the configured audience. Allowed algorithms are derived from the
  **JWK key type** (RSA ⇒ RS256/384/512, EC ⇒ ES256/384), never from the
  attacker-controlled token header — closing the RS256→HS256 "alg confusion"
  downgrade. Any failure rejects the token (`401`).
- **Least privilege.** A verified token maps to `viewer` unless the roles claim
  (`TOKENFUSE_CLOUD_OIDC_ROLES_CLAIM`, default `roles`) contains the admin role
  (`TOKENFUSE_CLOUD_OIDC_ADMIN_ROLE`, default `admin`). A missing/empty org claim
  (`TOKENFUSE_CLOUD_OIDC_ORG_CLAIM`, default `org`) is rejected — no org, no
  access. Mutations by an OIDC admin are attributed in the audit trail as
  `oidc:<sub>` (a stable, non-secret id), never the raw token.
- **Deferred for this verifier (not built here):** a live, networked JWKS
  fetch, SAML, SCIM, and session cookies. This is the control plane's OIDC
  bearer check only. The gateway's delegation and agent-token doors are a
  separate verifier, and they can poll their issuer's key set from a URL
  (`TOKENFUSE_DELEGATION_JWKS_URL`, CLAUDE.md invariant 127).

## Deliberate design choices with security consequences

These are **intentional**, documented, and configurable — not oversights.

- **Fail-open enforcement.** If the ledger/consensus path errors, `reserve`
  returns a reservation rather than blocking the agent. For a component whose job
  is to *stop* runaway spend, "the enforcer had a problem, so we stopped all
  traffic" is a worse failure than "we briefly stopped enforcing". Operators who
  want fail-*closed* semantics for a specific deployment can layer that policy
  above the gateway; the default stays fail-open on purpose. (HA mode exists
  precisely to make the fail-open window rare — budgets survive a node crash.)
- **Wildcard CORS on the Cloud API.** Auth is a bearer token in a header, not a
  cookie, so a permissive `Access-Control-Allow-Origin` does not enable CSRF: a
  malicious page still has no token to send.
- **No public-internet TLS assumption for the gateway data plane.** The gateway
  is designed to sit behind your own ingress. mTLS is provided for the *cluster*
  mesh (peer-to-peer), which is the part that genuinely spans hosts.

## `cargo audit` status

The audit gate is green: **0 vulnerabilities**. wasmtime (the optional `wasm`
policy-plugin feature, off by default and not in the shipped image) was bumped
from 27 → 43 to clear a batch of advisories including two critical Cranelift/
Winch sandbox-escape issues. Three transitive **unmaintained** *warnings* remain
(`paste`, `number_prefix`, `rustls-pemfile`) — informational, not
vulnerabilities, and none are on the request path in a way that affects safety.

## Explicitly not claimed

- This is an internal engineering hardening pass, **not** an independent security
  audit or a penetration test.
- No formal verification of the raft state machine beyond the property tests.
- Rate-limiting per-client is **not** built in — run the gateway behind an
  ingress/proxy that provides it if you expose it to untrusted callers. (Body
  limits and connect timeouts bound per-request resource use; they are not a
  substitute for request-rate limiting.)
