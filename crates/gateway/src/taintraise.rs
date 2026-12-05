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
//! # What a failed write does
//!
//! The same as for every event type (invariants 6 and 90): the exporter counts
//! it (`write_error_count`), `events::log_outcome` warns, it is not retried, and
//! the call goes on. The label is on the run either way, so the decision the
//! event would have described is still made.

use crate::state::{AppState, TaintDelta};
use tokenfuse_core::agent_event::{taint_raised_data, ChainOnRecord, EventType, TaintStage};
use tokenfuse_core::injection::SUSPECTED_INJECTION;
use tokenfuse_core::taint::Labels;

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
    /// Add `labels` to the run and write one `taint_raised` naming what was
    /// new, credited to `from_tools`. Nothing is written when nothing is new.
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

        let by_tools: Vec<String> = delta
            .added
            .iter()
            .filter(|l| {
                src.from_history.contains(*l)
                    && !src.inherited.contains(*l)
                    && *l != SUSPECTED_INJECTION
            })
            .cloned()
            .collect();
        // The tools that carried these labels in, not every tool in the
        // history: an operator reading this is looking for the one to stop
        // calling. Unmapped, or mapped to nothing, means `unclassified`, exactly
        // as `labels_for_tools` decides it, so the two never disagree.
        let culprits: Vec<String> = src
            .history_tools
            .iter()
            .filter(|t| match src.sources.get(*t) {
                Some(mapped) if !mapped.is_empty() => mapped.iter().any(|l| by_tools.contains(l)),
                _ => by_tools.iter().any(|l| l == "unclassified"),
            })
            .cloned()
            .collect();
        self.record(
            st,
            TaintStage::RequestHistory,
            &by_tools,
            &culprits,
            &delta.carrying,
            &[],
        );

        // A label on a child that came from its parent was never about anything
        // the child did; the ancestor is named so the trail walks one hop up.
        let by_parent: Vec<String> = delta
            .added
            .iter()
            .filter(|l| src.inherited.contains(*l))
            .cloned()
            .collect();
        self.record(
            st,
            TaintStage::ParentRun,
            &by_parent,
            std::slice::from_ref(&src.parent_run_id.to_string()),
            &delta.carrying,
            &[],
        );

        // What a tool PUT IN the context, as opposed to which tool was called.
        if !src.signals.is_empty() && delta.added.contains(SUSPECTED_INJECTION) {
            self.record(
                st,
                TaintStage::ToolResult,
                &[SUSPECTED_INJECTION.to_string()],
                src.suspect_tools,
                &delta.carrying,
                src.signals,
            );
        }

        let by_header: Vec<String> = delta
            .added
            .iter()
            .filter(|l| {
                src.declared.contains(*l)
                    && !src.from_history.contains(*l)
                    && !src.inherited.contains(*l)
            })
            .cloned()
            .collect();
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
        let outcome = st.events.emit(
            EventType::TaintRaised,
            crate::sink::now_millis(),
            Some(self.agent_id),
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
