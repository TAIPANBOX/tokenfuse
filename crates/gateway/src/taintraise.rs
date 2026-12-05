//! The one place a run's taint grows, and the one place `taint_raised` is
//! written (CLAUDE.md invariant 152).
//!
//! # Why one place
//!
//! Until 2026-12-05 five call sites added labels to a run and four of them
//! wrote the event; the fifth, the labels of the tools a model ASKS for
//! (`proxy::judge_model_tool_calls`, docs/07 B.3 P2), added them silently.
//! Taint is monotonic, so the next turn's history then found nothing new and
//! wrote nothing either: a run could be refused for a label the bus never
//! named. A live home-lab run found it (a router agent read `router_logs`, its
//! write was refused 403 `taint_blocked`, and no reader of the bus saw a label).
//! The streamed path joined the silent one with invariant 104 (`b9a1394`), which
//! is how the lab's router agent, which streams, lost every such event.
//!
//! So every addition goes through [`Raiser::raise`] (or
//! [`Raiser::raise_request`] for the request, whose one addition is attributed
//! to up to four sources), and the event is written by [`Raiser::record`] and
//! nowhere else. `scripts/taint-raised-has-one-writer.sh` holds that no other
//! product file in the gateway emits `taint_raised` or adds a label.
//!
//! # Who an event is filed under
//!
//! The label lands on the run whether or not the call names an agent, so the
//! event has to land too. A call that names none (no `x-fuse-agent-id` and no
//! proven chain) is filed under [`crate::refusedkeys::UNIDENTIFIED_CALLER`],
//! the subject invariant 105 reserved for exactly this: it names the absence
//! and no agent anybody issued. Skipping it, as the exporter does for a record
//! with no subject, left the next call that did name an agent with nothing new
//! to report, and its refusal with no beginning. Not adding the label until it
//! can be recorded was the other way out, and it would let a run escape its
//! taint by leaving one header out.
//!
//! # One label, one event
//!
//! The request attributes each new label to exactly one source, in a fixed
//! order: an injection signal in a tool result, then the parent run, then a
//! tool in the history, then the caller's header. A label two sources supply is
//! written once, under the first.
//!
//! # Why the compiler holds it
//!
//! This module is a child of `crate::state` (re-exported as
//! `crate::taintraise`), because the run's taint store and the one method that
//! adds to it are private to `state`: only `state` and this module can call
//! them, so another file that adds a label does not compile. The gate reads the
//! source as a second line.
//!
//! # What a failed write does
//!
//! The same as for every event type (invariants 6 and 90): the exporter counts
//! it (`write_error_count`), `events::log_outcome` warns, it is not retried, and
//! the call goes on. The label is on the run either way, so the decision the
//! event would have described is still made.

use crate::state::{AppState, TaintDelta};
use std::collections::HashMap;
use tokenfuse_core::agent_event::{taint_raised_data, ChainOnRecord, EventType, TaintStage};
use tokenfuse_core::injection::SUSPECTED_INJECTION;
use tokenfuse_core::taint::{is_unclassified, labels_for_tools, Labels};

/// The tools among `tools` that brought one of `added`: a tool's mapped labels,
/// or `unclassified` for a tool the map does not name, exactly as
/// [`labels_for_tools`] decides it. An empty name names no tool and is never
/// credited (invariant 121's unread answer is judged under it).
fn culprits(
    tools: &[String],
    added: &[String],
    sources: &HashMap<String, Vec<String>>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tools {
        if t.is_empty() || out.contains(t) {
            continue;
        }
        let brought = if is_unclassified(t, sources) {
            added.iter().any(|l| l == "unclassified")
        } else {
            sources
                .get(t)
                .is_some_and(|mapped| mapped.iter().any(|l| added.contains(l)))
        };
        if brought {
            out.push(t.clone());
        }
    }
    out
}

/// The envelope every `taint_raised` of one call shares: who, which run, the
/// chain they act for, the instruction hash and the unit.
#[derive(Debug, Clone, Copy)]
pub struct Raiser<'a> {
    pub agent_id: &'a str,
    pub run_id: &'a str,
    pub chain: Option<ChainOnRecord<'a>>,
    pub prompt: Option<&'a str>,
    pub unit: &'a str,
}

/// What the request path read, so one addition can be attributed by source.
pub struct RequestSources<'a> {
    /// Labels the caller declared in `x-fuse-taint`.
    pub declared: &'a Labels,
    /// Labels the unreviewed tool calls in the history carry.
    pub from_history: &'a Labels,
    /// Those tool calls' names.
    pub history_tools: &'a [String],
    /// Labels an ancestor run carries (docs/07 B.3 P3).
    pub inherited: &'a Labels,
    /// The declared parent, named as the source of an inherited label.
    pub parent_run_id: &'a str,
    /// Injection signals the tool results carried, by name.
    pub signals: &'a [&'a str],
    /// The tools whose results carried them.
    pub suspect_tools: &'a [String],
    /// The source map, to credit each history label to the tool that carried it.
    pub sources: &'a std::collections::HashMap<String, Vec<String>>,
}

impl Raiser<'_> {
    /// Add the labels `tools` carry under the source map and write one
    /// `taint_raised` naming what was new, credited to the tools that brought
    /// it. Nothing is written when nothing is new.
    pub fn raise_tools(
        &self,
        st: &AppState,
        stage: TaintStage,
        tools: &[String],
        sources: &HashMap<String, Vec<String>>,
    ) -> TaintDelta {
        let delta = st.accumulate_taint(self.run_id, labels_for_tools(tools, sources));
        let added: Vec<String> = delta.added.iter().cloned().collect();
        let credit = culprits(tools, &added, sources);
        self.record(st, stage, &added, &credit, &delta.carrying, &[]);
        delta
    }

    /// Add `labels` to the run and write one `taint_raised` naming what was
    /// new, credited to `from_tools`, which brought all of them (an act a
    /// control point saw, invariant 143). Nothing is written when nothing is new.
    pub fn raise(
        &self,
        st: &AppState,
        stage: TaintStage,
        labels: Labels,
        from_tools: &[String],
    ) -> TaintDelta {
        let delta = st.accumulate_taint(self.run_id, labels);
        let added: Vec<String> = delta.added.iter().cloned().collect();
        self.record(st, stage, &added, from_tools, &delta.carrying, &[]);
        delta
    }

    /// The request's one addition: the declared, history, inherited and
    /// injection labels together, then one event per source that contributed
    /// something new, so the record says where a label came from.
    ///
    /// A label supplied by both a tool and the header is credited to the tool:
    /// it is the more specific evidence, and counting it twice would make "how
    /// did runs become untrusted this week" add up to more than the runs.
    pub fn raise_request(&self, st: &AppState, src: &RequestSources<'_>) -> TaintDelta {
        let mut labels = src.declared.clone();
        labels.extend(src.from_history.iter().cloned());
        labels.extend(src.inherited.iter().cloned());
        if !src.signals.is_empty() {
            labels.insert(SUSPECTED_INJECTION.to_string());
        }
        let delta = st.accumulate_taint(self.run_id, labels);
        if delta.added.is_empty() {
            return delta;
        }

        // Each new label to exactly one source, first match wins.
        let injected = !src.signals.is_empty();
        let mut by_signal: Vec<String> = Vec::new();
        let mut by_parent: Vec<String> = Vec::new();
        let mut by_tools: Vec<String> = Vec::new();
        let mut by_header: Vec<String> = Vec::new();
        for l in &delta.added {
            if injected && l == SUSPECTED_INJECTION {
                by_signal.push(l.clone());
            } else if src.inherited.contains(l) {
                by_parent.push(l.clone());
            } else if src.from_history.contains(l) {
                by_tools.push(l.clone());
            } else {
                by_header.push(l.clone());
            }
        }

        // The tools that carried these labels in, not every tool in the
        // history: an operator reading this is looking for the one to stop
        // calling.
        let credit = culprits(src.history_tools, &by_tools, src.sources);
        self.record(
            st,
            TaintStage::RequestHistory,
            &by_tools,
            &credit,
            &delta.carrying,
            &[],
        );

        // A label on a child that came from its parent was never about anything
        // the child did; the ancestor is named so the trail walks one hop up.
        self.record(
            st,
            TaintStage::ParentRun,
            &by_parent,
            std::slice::from_ref(&src.parent_run_id.to_string()),
            &delta.carrying,
            &[],
        );

        // What a tool PUT IN the context, as opposed to which tool was called.
        self.record(
            st,
            TaintStage::ToolResult,
            &by_signal,
            src.suspect_tools,
            &delta.carrying,
            src.signals,
        );

        self.record(
            st,
            TaintStage::RequestHeader,
            &by_header,
            &[],
            &delta.carrying,
            &[],
        );
        delta
    }

    /// Write one `taint_raised`. Nothing when `added` is empty: taint is
    /// monotonic, so a run that reads the web on forty turns writes once.
    fn record(
        &self,
        st: &AppState,
        stage: TaintStage,
        added: &[String],
        from_tools: &[String],
        carrying: &Labels,
        signals: &[&str],
    ) {
        if added.is_empty() {
            return;
        }
        let carrying: Vec<String> = carrying.iter().cloned().collect();
        let agent_id = crate::refusedkeys::subject_or_unidentified(self.agent_id);
        // Outside the anonymous ceiling: one event per label per run, and a
        // dropped one leaves the label on the run unrecorded (invariant 152).
        let outcome = st.events.emit_with_own_limit(
            EventType::TaintRaised,
            crate::sink::now_millis(),
            Some(agent_id),
            Some(self.run_id),
            self.chain,
            taint_raised_data(
                stage,
                added,
                from_tools,
                &carrying,
                self.prompt,
                signals,
                self.unit,
            ),
        );
        crate::events::log_outcome(EventType::TaintRaised, outcome);
    }
}
