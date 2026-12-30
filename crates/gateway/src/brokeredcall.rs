//! How a brokered tool call ended, on the bus (CLAUDE.md invariant 192).
//!
//! The `tool_call` record is written before the call goes out and says that it was
//! brokered. A [`Brokered`] is that call from the moment the broker takes it up until it
//! stops waiting for the tool server, and it writes the two records that may follow:
//! `tool_call_cancelled` when the caller takes the call back, and `tool_call_outcome` when
//! the call ends with no answer. A call that is dropped, because its caller left, ends in
//! [`Brokered`]'s `Drop`, so no path out of the broker can skip it.
//!
//! The shapes are agent-passport SPEC 6.2's.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use tokenfuse_core::agent_event::{
    tool_call_cancelled_data, tool_call_outcome_data, ChainOnRecord, DelegationProof, EventType,
    Exporter, NoAnswer,
};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::mcpbroker::{CallContext, SessionId};
use crate::wardryx::quoted;

/// The calls of one broker that a cancellation can still name.
#[derive(Default)]
pub struct InFlight(Mutex<HashMap<Named, Vec<Arc<Call>>>>);

/// What a cancellation has to say to mean one call: the JSON-RPC id, which every client
/// counts from the start, and everything the broker knows of who sent it. A caller can
/// name no call but its own, and a caller who says less than it said with the call names
/// none. A run or a session has to be among it: without either, two copies of one agent
/// are one caller, and the id of one is the id of the other.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Named {
    principal: String,
    agent: Option<String>,
    on_behalf_of: Vec<String>,
    run: Option<String>,
    session: Option<String>,
    upstream: String,
    id: String,
}

/// The most of a caller's own words that is kept for each call under way. An id or a tool
/// name may be as long as the body it came in, and here it would be a second copy of it.
const KEPT_MAX: usize = 256;

/// A tool's name as the records of a call have it: cut at [`KEPT_MAX`] bytes, at a character.
pub fn shown_tool(tool: &str) -> &str {
    &tool[..tool.floor_char_boundary(KEPT_MAX)]
}

impl Named {
    /// `None` for an id that is not one (MCP's are text or a number), and for a caller
    /// that names neither its run nor its session. An id over [`KEPT_MAX`] bytes names
    /// nothing either: cut, it could be another call's.
    pub fn of(ctx: &CallContext, upstream_url: &str, id: &Value) -> Option<Named> {
        if !(id.is_string() || id.is_number()) || (ctx.run_id.is_none() && ctx.session.is_none()) {
            return None;
        }
        if id.as_str().is_some_and(|id| id.len() > KEPT_MAX) {
            return None;
        }
        Some(Named {
            principal: ctx.principal.clone(),
            agent: ctx.agent_id.clone(),
            on_behalf_of: ctx.on_behalf_of.clone(),
            run: ctx.run_id.clone(),
            session: ctx.session.as_ref().map(|s| match s {
                SessionId::Presented(s) | SessionId::Held(s) => s.clone(),
            }),
            upstream: upstream_url.to_string(),
            // Its JSON text, so the number 1 and the text "1" stay two ids.
            id: id.to_string(),
        })
    }
}

/// What the records of one call share: the envelope of its `tool_call` record and the
/// members that say which call it is.
pub struct Record {
    pub agent: Option<String>,
    pub run: Option<String>,
    pub on_behalf_of: Vec<String>,
    pub proof: Option<DelegationProof>,
    pub tool: String,
    /// As the `tool_call` record shows it, without a credential.
    pub upstream: String,
}

struct Call {
    call_id: String,
    record: Record,
    events: Arc<Exporter>,
    state: Mutex<State>,
    told: Notify,
}

#[derive(Default)]
struct State {
    /// The request may have left the broker.
    sent: bool,
    /// When the caller took it back.
    taken_back: Option<Instant>,
    /// Nothing more is written about this call.
    over: bool,
}

/// A brokered call the broker is still busy with.
pub struct Brokered<'a> {
    calls: &'a InFlight,
    named: Option<Named>,
    call: Arc<Call>,
}

impl InFlight {
    /// Take up a call. `named` is `None` for one no cancellation can name.
    pub fn begin(
        &self,
        named: Option<Named>,
        events: Arc<Exporter>,
        record: Record,
    ) -> Brokered<'_> {
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).expect("os rng");
        let call = Arc::new(Call {
            call_id: format!("{:032x}", u128::from_be_bytes(random)),
            record,
            events,
            state: Mutex::default(),
            told: Notify::new(),
        });
        if let Some(named) = &named {
            self.lock()
                .entry(named.clone())
                .or_default()
                .push(Arc::clone(&call));
        }
        Brokered {
            calls: self,
            named,
            call,
        }
    }

    /// The caller takes the call `named` back. `false` when it names none that is still
    /// waited for, or more than one: nobody can say then which was meant.
    pub fn take_back(&self, named: &Named) -> bool {
        let one = {
            let calls = self.lock();
            let mut waiting: Vec<Arc<Call>> = calls
                .get(named)
                .into_iter()
                .flatten()
                .filter(|c| !c.state().over)
                .cloned()
                .collect();
            let one = waiting.pop();
            one.filter(|_| waiting.is_empty())
        };
        one.is_some_and(|call| call.take_back())
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Named, Vec<Arc<Call>>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Call {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take_back(&self) -> bool {
        let mut state = self.state();
        if state.over || state.taken_back.is_some() {
            return false;
        }
        state.taken_back = Some(Instant::now());
        // Of a call that has not been sent, `Brokered::leave` says it, after the
        // `tool_call` record this one follows.
        if state.sent {
            self.write_cancelled(true);
        }
        drop(state);
        self.told.notify_one();
        true
    }

    /// The end of the wait with no answer. Once, and only for a call that was sent.
    fn end(&self, caller_left: bool) {
        let mut state = self.state();
        if state.over {
            return;
        }
        state.over = true;
        if !state.sent {
            return;
        }
        let outcome = if caller_left || state.taken_back.is_some() {
            NoAnswer::Abandoned
        } else {
            NoAnswer::Unknown
        };
        if caller_left {
            tracing::warn!(
                tool = %quoted(&self.record.tool),
                upstream = %self.record.upstream,
                call_id = %self.call_id,
                "mcp broker: the caller left, or this broker stopped, before the upstream answered; \
                 the call may have run"
            );
        }
        self.write(
            EventType::ToolCallOutcome,
            tool_call_outcome_data(
                &self.call_id,
                &self.record.tool,
                &self.record.upstream,
                outcome,
            ),
        );
    }

    fn write_cancelled(&self, may_have_run: bool) {
        tracing::info!(
            tool = %quoted(&self.record.tool),
            upstream = %self.record.upstream,
            call_id = %self.call_id,
            may_have_run,
            "mcp broker: the caller cancelled a tool call"
        );
        self.write(
            EventType::ToolCallCancelled,
            tool_call_cancelled_data(
                &self.call_id,
                &self.record.tool,
                &self.record.upstream,
                may_have_run,
            ),
        );
    }

    fn write(&self, kind: EventType, data: Value) {
        let r = &self.record;
        let chain = (!r.on_behalf_of.is_empty()).then(|| match &r.proof {
            Some(p) => ChainOnRecord::proven(&r.on_behalf_of, p),
            None => ChainOnRecord::claimed(&r.on_behalf_of),
        });
        let outcome = self.events.emit(
            kind,
            crate::sink::now_millis(),
            r.agent.as_deref(),
            r.run.as_deref(),
            chain,
            data,
        );
        crate::events::log_outcome(kind, outcome);
    }
}

impl Brokered<'_> {
    /// The id this call's records share.
    pub fn call_id(&self) -> &str {
        &self.call.call_id
    }

    /// The request goes out now. `false` when the caller took it back while it was being
    /// judged, and then it must not be sent.
    pub fn leave(&self) -> bool {
        let mut state = self.call.state();
        if state.taken_back.is_some() {
            state.over = true;
            self.call.write_cancelled(false);
            return false;
        }
        state.sent = true;
        true
    }

    /// The upstream answered, a refusal included, or was never reached: there is no
    /// outcome to write.
    pub fn over(&self) {
        self.call.state().over = true;
    }

    /// The upstream may have the call and gave nothing that is an answer.
    pub fn lost(&self) {
        self.call.end(false);
    }

    /// Ready `grace` after the caller took the call back.
    pub async fn taken_back(&self, grace: Duration) {
        let at = loop {
            let at = self.call.state().taken_back;
            if let Some(at) = at {
                break at;
            }
            // Told between the look and the wait, it is ready at once.
            self.call.told.notified().await;
        };
        tokio::time::sleep_until(at + grace).await;
    }
}

impl Drop for Brokered<'_> {
    fn drop(&mut self) {
        if let Some(named) = &self.named {
            let mut calls = self.calls.lock();
            if let Some(same) = calls.get_mut(named) {
                same.retain(|c| !Arc::ptr_eq(c, &self.call));
                if same.is_empty() {
                    calls.remove(named);
                }
            }
        }
        // Still waited for: the caller is gone, or this process is.
        self.call.end(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The map is as long as the calls under way, however each of them ended.
    #[test]
    fn a_call_that_is_over_is_not_kept() {
        let calls = InFlight::default();
        let ctx = CallContext {
            run_id: Some("run-7".to_string()),
            ..CallContext::default()
        };
        let begin = |id: Value| {
            let record = Record {
                agent: None,
                run: None,
                on_behalf_of: Vec::new(),
                proof: None,
                tool: "deploy".to_string(),
                upstream: "http://up".to_string(),
            };
            let named = Named::of(&ctx, "http://up", &id);
            calls.begin(named, Arc::new(Exporter::disabled()), record)
        };
        let (one, two, same) = (begin(1.into()), begin(2.into()), begin(2.into()));
        assert!(one.leave() && two.leave());
        one.over();
        drop(one);
        two.lost();
        drop(two);
        let left: usize = calls.lock().values().map(Vec::len).sum();
        assert_eq!(left, 1, "the second call with that id is still under way");
        drop(same);
        assert!(calls.lock().is_empty());
    }
}
