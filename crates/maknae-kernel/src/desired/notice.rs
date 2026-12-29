//! A run ordered stopped that is still active, held open until an administrator acknowledges
//! it (#775).
use maknae_config::AgentId;
use maknae_graph::control::Trigger;
use maknae_proto::desired::TaskRun;
use maknae_proto::TaskClose;

use super::{wall_ms, Component, Desired, Inner, Order};
use crate::task::CutCause;

pub(crate) const NOTICES_PER_AGENT_MAX: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Notice {
    pub(crate) id: u64,
    pub(crate) run: TaskRun,
    pub(crate) agent: AgentId,
    pub(crate) order: Order,
    pub(crate) opened: u64,
    pub(crate) trigger: Trigger,
    pub(crate) component: Option<String>,
    pub(crate) refused: u64,
}

/// What showed the run still active: a request from its agent, or a component's answer.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(not(test), expect(dead_code, reason = "the triggers build it (#775)"))]
pub(crate) enum Raise<'a> {
    Acted,
    Unacknowledged,
    StillRunning(&'a Component),
}

/// What the kernel holds of a run: a stop order, a hold, or neither.
enum Was {
    Stop(Order),
    Hold,
    Neither,
}

fn was(cause: Option<CutCause>, order: Option<Order>) -> Was {
    match cause {
        Some(CutCause::Close(TaskClose::Stopped))
        | Some(CutCause::Close(TaskClose::Dropped))
        | Some(CutCause::Close(TaskClose::ParentEnded)) => order.map_or(Was::Neither, Was::Stop),
        Some(CutCause::Hold(_)) => Was::Hold,
        Some(CutCause::Close(TaskClose::AgentGone))
        | Some(CutCause::Close(TaskClose::AgentLost))
        | Some(CutCause::Close(TaskClose::Withdrawn))
        | None => Was::Neither,
    }
}

impl Inner {
    /// For `Acted`, what the agent acknowledged of exactly `run`; else the cut of exactly `run`.
    fn was(&self, run: TaskRun, agent: &AgentId, by: Raise<'_>) -> Was {
        let (cause, order) = match by {
            Raise::Acted => self
                .acked
                .get(agent)
                .and_then(|a| a.runs.iter().find(|r| r.run == run))
                .map(|r| (r.cause, r.order.clone())),
            Raise::Unacknowledged | Raise::StillRunning(_) => self
                .cuts
                .get(&run.task)
                .filter(|c| c.run == run && c.agent == *agent)
                .map(|c| (Some(c.cause), c.order.clone())),
        }
        .unwrap_or((None, None));
        was(cause, order)
    }
}

impl Desired {
    /// Whether a notice for `run` is open after the call.
    #[cfg_attr(not(test), expect(dead_code, reason = "the triggers call it (#775)"))]
    pub(crate) fn raise(&self, run: TaskRun, agent: &AgentId, by: Raise<'_>) -> bool {
        let (trigger, component, request) = match by {
            Raise::Acted => (Trigger::Acted, None, true),
            Raise::Unacknowledged => (Trigger::Unacknowledged, None, true),
            Raise::StillRunning(c) => (Trigger::StillRunning, Some(c.name()), false),
        };
        let refused = u64::from(request);
        {
            let mut inner = self.lock();
            let open = inner.notices.values().find(|n| n.run == run).map(|n| n.id);
            if request && inner.facts.agents.contains(agent) {
                return open.is_some();
            }
            let was = inner.was(run, agent, by);
            if let Some(id) = open {
                if let Some(n) = inner.notices.get_mut(&id) {
                    n.refused = n.refused.saturating_add(refused);
                }
                return true;
            }
            let order = match was {
                Was::Stop(order) => order,
                Was::Hold | Was::Neither => return false,
            };
            let agents = inner.notices.values().filter(|n| n.agent == *agent);
            if agents.count() >= NOTICES_PER_AGENT_MAX {
                return false;
            }
            inner.ordinal += 1;
            let notice = Notice {
                id: inner.ordinal,
                run,
                agent: agent.clone(),
                order,
                opened: wall_ms() / 1000,
                trigger,
                component,
                refused,
            };
            inner.notices.insert(notice.id, notice.clone());
            inner.opened.push(notice);
            inner.changed();
        }
        self.unsaved.notify_one();
        self.changed.notify_one();
        true
    }

    /// Lowest id first.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the notice verbs call it (#775)")
    )]
    pub(crate) fn notices(&self) -> Vec<Notice> {
        self.lock().notices.values().cloned().collect()
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the status verb calls it (#775)")
    )]
    pub(crate) fn open_notices(&self) -> u64 {
        u64::try_from(self.lock().notices.len()).unwrap_or(u64::MAX)
    }

    /// `false` when no such notice is open.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the notice verbs call it (#775)")
    )]
    pub(crate) fn acknowledge(&self, id: u64) -> bool {
        {
            let mut inner = self.lock();
            if inner.notices.remove(&id).is_none() {
                return false;
            }
            inner.changed();
            inner.person = Some(inner.version);
        }
        self.unsaved.notify_one();
        true
    }

    /// Every notice opened since the last call.
    pub(crate) fn take_opened(&self) -> Vec<Notice> {
        std::mem::take(&mut self.lock().opened)
    }
}
