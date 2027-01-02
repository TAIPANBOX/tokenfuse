# Safe by default

A cloud range on 2026-08-04 ran this stack against a real provider and found
that its guarantees were all opt-in: secret scanning was off unless you set a
variable, a call with no run id reached the provider and was recorded nowhere,
and the check for "is the policy plane on the data path" read environment
variables rather than asking whether a decision had ever come back. Separately
each is defensible. Together they mean a deployment can pass every check it has
and be **governed on paper**. Three things changed, and the old behaviour is one
explicit variable away in each case.

| Setting | Default | The old behaviour |
|---|---|---|
| `TOKENFUSE_DLP` | **`block`**: prompts are scanned and a call carrying a recognised secret is refused with `403 dlp_blocked` | `TOKENFUSE_DLP=off` |
| `TOKENFUSE_DLP_FILES` | **`read`**: the text of a Word file, a workbook and a presentation is scanned as a text is, and one that cannot be read whole is refused as below | `TOKENFUSE_DLP_FILES=off` |
| `TOKENFUSE_DLP_UNREAD` | **`pictures`**: where a scanner masks or blocks, a file that none of them reads (a PDF, an office document that is not read, a sound, a film, an archive, or one named by an address or an id) is refused with `403 dlp_blocked`. A picture goes on and the answer says so | `TOKENFUSE_DLP_UNREAD=note` |
| `TOKENFUSE_REQUIRE_RUN_ID` | **on**: a call with no `x-fuse-run-id` is refused with `400 metering_required` rather than reaching the provider unmetered | `TOKENFUSE_REQUIRE_RUN_ID=0` |
| `GET /v1/policy-plane` | new read-only report: what the policy PDP has actually answered | n/a, there was no such fact |
| `TOKENFUSE_PROFILE` | **`governed`**: budgets and the firewall enforce, the policy hook enforces with a closed failmode once `TOKENFUSE_WARDRYX_URL` is set, declassification needs its key, the admin routes need `TOKENFUSE_ADMIN_KEYS` even on loopback, and a listener beyond loopback refuses to start until `TOKENFUSE_CLIENT_KEYS` or `TOKENFUSE_AGENT_TOKENS` authenticates its callers; the MCP broker refuses to start with a secret held to no agent and no tool | `TOKENFUSE_PROFILE=observe`, which reproduces v1.18.0's defaults and prints one startup line saying it enforces nothing that is not set explicitly |

Every variable you set still wins over the profile, so a deployment that chose `TOKENFUSE_MODE=shadow` keeps it. At startup one line lists the profile and each governed setting with where its value came from (`profile` or `env`), and `GET /healthz?detail=1` carries the profile.

**Upgrading to v1.19.0 from v1.18.0.** An unconfigured gateway now enforces, and a
gateway that listens beyond loopback with nothing authenticating its callers refuses
to start. To keep v1.18.0's behaviour set `TOKENFUSE_PROFILE=observe`. Every other
setting is unchanged, and the admin routes and the declassify endpoint now refuse
what they used to answer on loopback until their keys are set.

Two more changes follow from the profile. The MCP credential broker reads the same
profile, so its policy hook enforces with a closed failmode once `TOKENFUSE_WARDRYX_URL`
is set. A firewall policy file that names no `mode` now runs in enforce under `governed`,
where it ran off before; name a mode in the file, or set `TOKENFUSE_PROFILE=observe`.

**What this costs you on upgrade.** Both are behaviour changes on a live path.
If your prompts legitimately carry things that match a secret pattern, those
calls now get a `403` where they used to succeed; `TOKENFUSE_DLP=mask` redacts
instead of refusing, and `off` is unchanged from before. If any of your traffic
reaches the gateway without a run id, it now gets a `400`; add the header or set
`TOKENFUSE_REQUIRE_RUN_ID=0`. Neither default changes what `TOKENFUSE_MODE`
governs: the budget is enforced by default under the governed profile (see the table above).

**What the secret scanner does, stated plainly.** It reads contiguous text and
matches patterns, so it **catches carelessness**: an agent that pasted a config
file, a key, or a `.env` into a prompt. Measured against a real provider on
2026-08-04, a whole `AKIAIOSFODNN7EXAMPLE` was refused before it left. Two
things went through, and both are inherent rather than bugs: the 40-character
AWS **secret** key on its own, which has no distinctive prefix to match, and the
same access key **split across the text**. A pattern scanner cannot stop
somebody who intends to leak a secret, only somebody who did not mean to, and
nothing here should be read as though it did. Keeping the secret out of the
model's context entirely is a different control, and that one is the
[MCP credential-broker](12-mcp-credential-broker.md).

**Whether the policy plane is really there.** `GET /v1/policy-plane` reports
what the [Wardryx](https://github.com/TAIPANBOX/wardryx) PDP has ANSWERED, not
what is configured: counts of real `allow` / `deny` / `hold` verdicts, the
fallbacks this gateway synthesized when the PDP could not be reached (which are
deliberately not counted as verdicts, since fail-open turns an outage into an
allow), and two facts a deployment check can act on.

```bash
curl -s localhost:4100/v1/policy-plane?window_ms=3600000
```

`on_data_path` is true when a real verdict came back inside the window;
`allow_and_deny_seen` is true only when a real allow **and** a real deny both
did. The second is deliberately hard: it stays false until a deployment drill
sends one call the policy must refuse, which is the point, because a check that
cannot fail reports zero forever. The endpoint carries no prompt content. It sits behind the [admin keys](configuration.md): on a loopback bind it needs nothing, and on a wide bind it is refused with `403 admin_keys_required` until `TOKENFUSE_ADMIN_KEYS` is set, so set that before you publish the port.

**An agent's own token.** With `TOKENFUSE_AGENT_TOKENS=accept`, an agent can present the five-minute token [vouchryx](https://github.com/TAIPANBOX/vouchryx) mints it (`Authorization: DPoP`, with a proof of possession that names the token) instead of a static `x-fuse-key`, at both doors, the MCP broker and the tool-call check. The agent, its unit and its run's owner then come from the token, never from `x-fuse-agent-id`, and the policy plane is told the agent was proven. Static keys keep working beside it. Under `require` a static key is refused unless `TOKENFUSE_AGENT_TOKENS_STATIC_KEYS` (or, at the MCP broker, `TOKENFUSE_MCP_AGENT_TOKENS_STATIC_KEYS`) lists its key id, for a client that cannot sign a proof. The policy plane is given the token as presented, never the proof. It needs the delegation door's issuer, key set, origin and audience and a revocation list that fails closed, or the process refuses to start. [docs/25](25-the-delegation-door.md) section 7 has the rules; CLAUDE.md invariants 123, 124, 138, 139 and 140 hold them.

**The protected resource document.** With the agent-token door on, the broker publishes RFC 9728 protected resource metadata at `/.well-known/oauth-protected-resource`, and at the path-suffixed twin of its resource's own path, as the MCP authorization specification requires. A refused agent token is answered with a DPoP challenge that names that document. Two configurations refuse to start: an agent audience that is not an absolute https URL, and XAA naming a resource other than the audience. CLAUDE.md invariant 126 holds the rules.

**Post-quantum TLS to your providers.** The gateway's leg to a model provider carries every prompt, completion and provider key, so it is where a recording made today is worth the most to whoever can open it later. Every outbound client offers the hybrid post-quantum group X25519MLKEM768 first, then X25519, then secp256r1, on aws-lc-rs, with the list written out so a dependency bump cannot move it; a provider that supports the hybrid group agrees it, and one that does not is still reached on X25519 or secp256r1. The HA cluster's node server and peer client pin the same three. A provider that offers only secp384r1 is not reached. [docs/28](28-post-quantum-tls.md) has what was measured, including the CNSA 2.0 facts (no SecP384r1MLKEM1024 in this rustls; ML-DSA-65 and ML-DSA-87 certificates verify); CLAUDE.md invariant 151 holds it.
