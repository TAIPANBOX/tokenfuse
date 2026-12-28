# Decisions that have no gate yet

Moved from `CLAUDE.md` on 2026-12-28, word for word. A new debt note goes here.

This list is debt, and it is here to stay visible rather than to be tidy.

**Held by this file alone: invariants 4 and 21.** Invariant 6 is only partly
held, and invariant 2 is held by one golden test that must never be deleted.

- **Invariant 21** has a known end date as prose: it stops being judgement the
  moment radar emits the shared envelope, because a shape is checkable and a
  terminal table is distinguishable from NDJSON by any script. It is recorded
  here rather than left implicit, because a rule about WHERE work happens
  breaks silently. Nothing goes red when the next sensor capability lands in
  this crate instead of idryx: it compiles, its job stays green, and the
  duplicate work is only visible to somebody who reads both repositories.

- **Invariant 3 came off this list on 2026-08-06**, and how it came off is worth
  keeping. The note here said it was "mechanically checkable: fail if any
  `utoipa` derive names a `tokenfuse-core` type. That is the exact regression
  mode." It was not the exact regression mode. Writing the mutants first showed
  the compiler already refuses all three shapes that note described, and that
  the one shape it does NOT refuse, `#[schema(value_type = ..)]`, was already
  in use on two fields and unmentioned. A gate built from the note would have
  passed forever while the real hole stayed open. The lesson generalises past
  this entry: **a debt note is a guess about a regression, and the guess is
  worth testing before it is worth implementing.**
- **Invariant 5 came off this list on 2026-08-06, and the note here was wrong
  in the same way invariant 3's was.** It said the rule "cannot be scripted" and
  proposed a comment. The replicated schema is four types in one file, so it
  pins exactly as mechanically as invariant 1's dependency list does, and the
  comment went in beside the gate rather than instead of it. Twice now, a debt
  note has underestimated what was checkable; both times the cost of finding out
  was half an hour of reading the code the note described.
- **Invariant 6**'s exporter half is now five tests, plus the startup report
  added on 2026-09-18 (tokenfuse#292). Both promises stop being
  true quietly, which is why they needed tests rather than comments: nothing
  crashes when a disabled exporter starts doing work, it just gets slower, in
  production, per request; and nothing warns when a broken path stops being
  fail-open, the gateway simply refuses to start on somebody else's machine
  because an optional audit export could not open a file.

  Verified by breaking both: making `emit` build an event before checking
  whether it is disabled fails three of them, and turning the open error into a
  panic fails two. The Parquet read path is still the tested part of this
  invariant, and the write-schema evolution is still not.

  Writing them turned up a latent race worth recording. Every test here mutates
  one process-wide environment variable, and cargo runs a binary's tests on
  parallel threads. The two original tests had that race and passed on luck;
  four more would have made it bite. They now serialise on a mutex, which is
  std-only, because adding a dev-dependency to this repo is an escalation and a
  flaky test is worse than no test.
- **Invariant 4** ("honesty is a feature") is judgement, and stays judgement. It
  is also the one most worth re-reading before writing a README.
- **Invariant 8's siblings were audited on 2026-08-03, and two are still
  open.** Every incident kind and every event type was read against its
  producing code. `mcp_drift`, `dlp_block`, `identity_mismatch`,
  `sustained_loop`, `budget_threshold` and `quality_drift` say what they do.
  Two do not:

  - ~~**`spend_spike` is not a spike.**~~ Fixed 2026-08-03, invariant 10.
  - ~~**`spend_spike` can never reach a notifier.**~~ Still true, no longer
    debt: accepted as a BOUNDARY by the user on 2026-08-03 and documented for
    operators in heraldyx's README, where somebody choosing what to rely on
    will read it.

    It is org-scoped with no `agent_id`, and the exporter refuses to invent one
    (invariant 6, correctly), so a `high` incident is visible in the console and
    structurally invisible to any consumer of the event log. Measured on a live
    cluster 2026-08-02: `agent-event skipped: incident has no attributed
    agent_id, event=spend_spike, skipped_total=6`.

    What this forecloses is the tempting fix. Do not give the incident a
    fallback subject, a "various" agent, or the org id in the `agent_id` field
    to make it travel: each makes every downstream count wrong and puts a name
    on a subject line that did not do the thing. Mailing org-wide facts means
    the envelope grows a subject kind and every product moves together, which
    is a change to agent-passport, not to this crate.

  `fanout_explosion` was a third case of the same shape and was fixed the same
  day; see invariant 10.
