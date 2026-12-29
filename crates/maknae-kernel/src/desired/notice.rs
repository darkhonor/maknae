//! A run ordered stopped that is still active, and an agent or its work still active after a
//! containment, each held open until an administrator acknowledges it (#775).
use std::collections::BTreeMap;
use std::time::Duration;

use maknae_config::AgentId;
use maknae_graph::control::Trigger;
use maknae_proto::desired::{AgentResource, TaskRun, APPLY_LATE_AFTER};
use maknae_proto::{TaskClose, TaskId};
use tokio::time::Instant;

use super::{project, wall_ms, Component, Desired, Inner, Order};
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
    /// Its opening is in the audit trail.
    pub(crate) recorded: bool,
}

/// A containment not obeyed: `agent` acted, or a component reported its work, while `contained`
/// (`agent:<id>` or `uid:<n>`) was contained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Incident {
    pub(crate) id: u64,
    pub(crate) agent: AgentId,
    pub(crate) contained: String,
    pub(crate) since: u64,
    pub(crate) trigger: Trigger,
    pub(crate) component: Option<String>,
    pub(crate) task: Option<TaskRun>,
    pub(crate) opened: u64,
    pub(crate) refused: u64,
    pub(crate) session_down: bool,
    /// Its opening is in the audit trail.
    pub(crate) recorded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Notice,
    Incident,
}

/// An open report whose opening is not yet recorded.
#[derive(Debug)]
pub(crate) enum Opening {
    Notice(Notice),
    Incident(Incident),
}

impl Opening {
    pub(crate) fn id(&self) -> u64 {
        match self {
            Opening::Notice(n) => n.id,
            Opening::Incident(i) => i.id,
        }
    }
}

/// What an acknowledgement did: removed a report, found none open, or found one whose opening
/// is not yet recorded and left it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Cleared {
    Was(Kind),
    Nothing,
    Owed,
}

/// What a raise left open for its run: the stop notice, or the incident of one contained subject.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Raised {
    Notice,
    Incident(String),
}

/// What still-running answers left open for a run, and the number of its agent's containment
/// then, 0 for none.
pub(crate) type RaisedFor = BTreeMap<(TaskRun, Raised), u64>;

/// What showed the run still active: a request from its agent, or a component's answer;
/// `StillRunningContained` once the caller judged the run's agent contained and the component
/// told of it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Raise<'a> {
    Acted,
    Unacknowledged,
    StillRunning(&'a Component),
    StillRunningContained(&'a Component),
}

/// What a raise did to the account it landed on: opened it, changed what it says, or only
/// counted on it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Account {
    Opened,
    Changed,
    Counted,
}

/// What the kernel holds of a run: a stop order, a hold for someone since its cut, or neither.
enum Was {
    Stop(Order),
    Hold { held_for: String, since: u64 },
    Neither,
}

fn was(cause: Option<CutCause>, order: Option<Order>, held_for: Option<String>) -> Was {
    match cause {
        Some(CutCause::Close(TaskClose::Stopped))
        | Some(CutCause::Close(TaskClose::Dropped))
        | Some(CutCause::Close(TaskClose::ParentEnded)) => order.map_or(Was::Neither, Was::Stop),
        Some(CutCause::Hold(_)) => match (held_for, order) {
            (Some(held_for), Some(o)) => Was::Hold {
                held_for,
                since: o.at,
            },
            (None, _) | (_, None) => Was::Neither,
        },
        Some(CutCause::Close(TaskClose::AgentGone))
        | Some(CutCause::Close(TaskClose::AgentLost))
        | Some(CutCause::Close(TaskClose::Withdrawn))
        | None => Was::Neither,
    }
}

impl Inner {
    /// For `Acted`, what the agent acknowledged of exactly `run`; else the cut of exactly `run`.
    fn was(&self, run: TaskRun, agent: &AgentId, by: Raise<'_>) -> Was {
        let (cause, order, held_for) = match by {
            Raise::Acted => self
                .acked
                .get(agent)
                .and_then(|a| a.runs.iter().find(|r| r.run == run))
                .map(|r| (r.cause, r.order.clone(), r.held_for.clone())),
            Raise::Unacknowledged | Raise::StillRunning(_) | Raise::StillRunningContained(_) => {
                self.cuts
                    .get(&run.task)
                    .filter(|c| c.run == run && c.agent == *agent)
                    .map(|c| (Some(c.cause), c.order.clone(), c.held_for.clone()))
            }
        }
        .unwrap_or((None, None, None));
        was(cause, order, held_for)
    }

    /// Whether no control session of `agent`'s own is open.
    fn session_down(&self, agent: &AgentId) -> bool {
        !self
            .published
            .iter()
            .any(|(c, p)| p.open && matches!(c, Component::Agent { agent: a, .. } if a == agent))
    }

    /// What is open for `run` after the call, and what the call did to it: a hold, or a run of
    /// a contained agent, opens or counts an incident; a stop order a stop notice.
    fn raise(&mut self, run: TaskRun, agent: &AgentId, by: Raise<'_>) -> (Option<Raised>, Account) {
        let (trigger, component, request) = match by {
            Raise::Acted => (Trigger::Acted, None, true),
            Raise::Unacknowledged => (Trigger::Unacknowledged, None, true),
            Raise::StillRunning(c) | Raise::StillRunningContained(c) => {
                (Trigger::StillRunning, Some(c.name()), false)
            }
        };
        let refused = u64::from(request);
        let open = self.notices.values().find(|n| n.run == run).map(|n| n.id);
        if request && self.contained.contains_key(agent) {
            return (open.map(|_| Raised::Notice), Account::Counted);
        }
        let held = match by {
            Raise::StillRunningContained(_) => match self.contained.get(agent) {
                Some(k) => Some((agent_subject(agent), k.since)),
                None => return (None, Account::Counted),
            },
            Raise::Acted | Raise::Unacknowledged | Raise::StillRunning(_) => None,
        };
        let was = match held {
            Some((held_for, since)) => Was::Hold { held_for, since },
            None => self.was(run, agent, by),
        };
        let order = match was {
            Was::Hold { held_for, since } => {
                let session_down = match by {
                    Raise::Unacknowledged => self.session_down(agent),
                    Raise::Acted | Raise::StillRunning(_) | Raise::StillRunningContained(_) => {
                        false
                    }
                };
                let account = self.incident(
                    agent,
                    &held_for,
                    since,
                    trigger,
                    component,
                    Some(run),
                    refused,
                    session_down,
                );
                return (Some(Raised::Incident(held_for)), account);
            }
            Was::Stop(order) => Some(order),
            Was::Neither => None,
        };
        if let Some(n) = open.and_then(|id| self.notices.get_mut(&id)) {
            n.refused = n.refused.saturating_add(refused);
            if trigger != Trigger::Acted || n.trigger == Trigger::Acted {
                return (Some(Raised::Notice), Account::Counted);
            }
            n.trigger = Trigger::Acted;
            self.changed();
            return (Some(Raised::Notice), Account::Changed);
        }
        let Some(order) = order else {
            return (None, Account::Counted);
        };
        let agents = self.notices.values().filter(|n| n.agent == *agent);
        if agents.count() >= NOTICES_PER_AGENT_MAX {
            return (None, Account::Counted);
        }
        self.ordinal += 1;
        let notice = Notice {
            id: self.ordinal,
            run,
            agent: agent.clone(),
            order,
            opened: wall_ms() / 1000,
            trigger,
            component,
            refused,
            recorded: false,
        };
        self.notices.insert(notice.id, notice);
        self.changed();
        (Some(Raised::Notice), Account::Opened)
    }

    /// What `c`'s still-running answer at `generation` naming the cut run `named` is due: its
    /// contained agent's incident, with the containment's number, once `c` was told of that,
    /// else, once `c` was told of the cut, a stop notice or the incident of its hold.
    fn still_due(
        &self,
        c: &Component,
        named: TaskRun,
        generation: u64,
    ) -> Option<(AgentId, Raised, Option<u64>)> {
        let cut = self.cuts.get(&named.task).filter(|cut| cut.run == named)?;
        if !project::routes_agent(c, &cut.agent) {
            return None;
        }
        let k = self.contained.get(&cut.agent);
        if k.and_then(|k| k.told.get(c))
            .is_some_and(|g| *g <= generation)
        {
            return Some((
                cut.agent.clone(),
                Raised::Incident(agent_subject(&cut.agent)),
                k.map(|k| k.number),
            ));
        }
        if cut
            .told
            .get(c)
            .copied()
            .flatten()
            .is_none_or(|g| g > generation)
        {
            return None;
        }
        let due = match was(Some(cut.cause), cut.order.clone(), cut.held_for.clone()) {
            Was::Stop(_) => Raised::Notice,
            Was::Hold { held_for, .. } => Raised::Incident(held_for),
            Was::Neither => return None,
        };
        Some((cut.agent.clone(), due, None))
    }

    /// Counts a request on the open incident of `agent` and `contained`, which then says the
    /// agent acted if this one did, and its session up if this one was late with it up; or
    /// opens one.
    #[allow(clippy::too_many_arguments)]
    fn incident(
        &mut self,
        agent: &AgentId,
        contained: &str,
        since: u64,
        trigger: Trigger,
        component: Option<String>,
        task: Option<TaskRun>,
        refused: u64,
        session_down: bool,
    ) -> Account {
        let open = self
            .incidents
            .values_mut()
            .find(|i| i.agent == *agent && i.contained == contained);
        if let Some(i) = open {
            i.refused = i.refused.saturating_add(refused);
            let acted = trigger == Trigger::Acted && i.trigger != Trigger::Acted;
            let up = trigger == Trigger::Unacknowledged && i.session_down && !session_down;
            if !acted && !up {
                return Account::Counted;
            }
            if acted {
                i.trigger = Trigger::Acted;
            }
            i.session_down = false;
            self.changed();
            return Account::Changed;
        }
        self.ordinal += 1;
        let incident = Incident {
            id: self.ordinal,
            agent: agent.clone(),
            contained: contained.to_owned(),
            since,
            trigger,
            component,
            task,
            opened: wall_ms() / 1000,
            refused,
            session_down,
            recorded: false,
        };
        self.incidents.insert(incident.id, incident);
        self.changed();
        Account::Opened
    }
}

/// `agent:<id>`, as a contained agent is named.
pub(crate) fn agent_subject(agent: &AgentId) -> String {
    format!("agent:{}", agent.as_str())
}

impl Desired {
    fn wake(&self, account: Account) {
        match account {
            Account::Opened => {
                self.unsaved.notify_one();
                self.changed.notify_one();
            }
            Account::Changed => self.unsaved.notify_one(),
            Account::Counted => {}
        }
    }

    /// What is open for `run` after the call: a hold, or a run of a contained agent, opens or
    /// counts an incident; a stop order a stop notice.
    pub(crate) fn raise(&self, run: TaskRun, agent: &AgentId, by: Raise<'_>) -> Option<Raised> {
        let (raised, account) = self.lock().raise(run, agent, by);
        self.wake(account);
        raised
    }

    /// A component's answer that `named` is still running at `generation`, raised once per
    /// thing due for that run in `raised`, and once more for each later containment of its agent.
    pub(crate) fn still_running(
        &self,
        c: &Component,
        named: TaskRun,
        generation: u64,
        raised: &mut RaisedFor,
    ) {
        let account = {
            let mut inner = self.lock();
            raised
                .retain(|(run, _), _| inner.cuts.get(&run.task).is_some_and(|cut| cut.run == *run));
            let Some((agent, due, containment)) = inner.still_due(c, named, generation) else {
                return;
            };
            let key = (named, due);
            if raised
                .get(&key)
                .is_some_and(|last| containment.is_none_or(|n| n <= *last))
            {
                return;
            }
            let under = inner.contained.get(&agent).map_or(0, |k| k.number);
            let by = match containment {
                Some(_) => Raise::StillRunningContained(c),
                None => Raise::StillRunning(c),
            };
            let (left, account) = inner.raise(named, &agent, by);
            if left.as_ref() == Some(&key.1) {
                raised.insert(key, under);
            }
            account
        };
        self.wake(account);
    }

    /// The run of `cited` that was in `agent`'s published content `APPLY_LATE_AFTER` before
    /// `now` and that the agent has not acknowledged.
    pub(crate) fn unacknowledged(
        &self,
        agent: &AgentId,
        cited: TaskId,
        now: Instant,
    ) -> Option<TaskRun> {
        let inner = self.lock();
        let acked = inner.acked.get(agent)?;
        let (run, at) = acked.told.iter().find(|(run, _)| run.task == cited)?;
        let late = now.saturating_duration_since(*at) >= APPLY_LATE_AFTER;
        (late && !acked.runs.iter().any(|r| r.run == *run)).then_some(*run)
    }

    /// Judges a request of `agent` while it is contained: one that acted under a stop it had
    /// acknowledged (`under`, as `acted_under` gave it) at once, any other once the containment
    /// was published to it `APPLY_LATE_AFTER` before `now` with no whole stop acknowledged.
    pub(crate) fn contained_request(
        &self,
        agent: &AgentId,
        under: Option<AgentResource>,
        now: Instant,
        cited: Option<TaskRun>,
    ) {
        let account = {
            let mut inner = self.lock();
            let Some(k) = inner.contained.get(agent) else {
                return;
            };
            let (trigger, session_down) = match under {
                Some(_) => (Trigger::Acted, false),
                None => {
                    let whole = inner.acked.get(agent).is_some_and(|a| a.agent.is_some());
                    let late = k
                        .issued
                        .is_some_and(|at| now.saturating_duration_since(at) >= APPLY_LATE_AFTER);
                    if whole || !late {
                        return;
                    }
                    (Trigger::Unacknowledged, inner.session_down(agent))
                }
            };
            let since = k.since;
            let subject = agent_subject(agent);
            inner.incident(
                agent,
                &subject,
                since,
                trigger,
                None,
                cited,
                1,
                session_down,
            )
        };
        self.wake(account);
    }

    /// Lowest id first.
    pub(crate) fn incidents(&self) -> Vec<Incident> {
        self.lock().incidents.values().cloned().collect()
    }

    pub(crate) fn open_incidents(&self) -> u64 {
        u64::try_from(self.lock().incidents.len()).unwrap_or(u64::MAX)
    }

    pub(crate) fn kind_of(&self, id: u64) -> Option<Kind> {
        let inner = self.lock();
        if inner.notices.contains_key(&id) {
            Some(Kind::Notice)
        } else if inner.incidents.contains_key(&id) {
            Some(Kind::Incident)
        } else {
            None
        }
    }

    /// Lowest id first.
    pub(crate) fn notices(&self) -> Vec<Notice> {
        self.lock().notices.values().cloned().collect()
    }

    pub(crate) fn open_notices(&self) -> u64 {
        u64::try_from(self.lock().notices.len()).unwrap_or(u64::MAX)
    }

    /// The open report of lowest id whose opening is not yet recorded.
    pub(crate) fn owed(&self) -> Option<Opening> {
        let inner = self.lock();
        let notice = inner.notices.values().find(|n| !n.recorded);
        let incident = inner.incidents.values().find(|i| !i.recorded);
        match (notice, incident) {
            (Some(n), Some(i)) if i.id < n.id => Some(Opening::Incident(i.clone())),
            (Some(n), _) => Some(Opening::Notice(n.clone())),
            (None, Some(i)) => Some(Opening::Incident(i.clone())),
            (None, None) => None,
        }
    }

    /// Marks the opening of `id` recorded, while that report is open.
    pub(crate) fn mark_recorded(&self, id: u64) {
        {
            let mut inner = self.lock();
            let Inner {
                notices, incidents, ..
            } = &mut *inner;
            let recorded = match notices.get_mut(&id) {
                Some(n) => &mut n.recorded,
                None => match incidents.get_mut(&id) {
                    Some(i) => &mut i.recorded,
                    None => return,
                },
            };
            if std::mem::replace(recorded, true) {
                return;
            }
            inner.changed();
        }
        self.unsaved.notify_one();
        self.marked.notify_waiters();
    }

    /// Asked for a record of an opening now, whatever the recorder's backoff.
    pub(crate) async fn asked(&self) {
        self.asked.notified().await;
    }

    /// Removes the notice or the incident `id` once its opening is recorded.
    fn clear(&self, id: u64) -> Cleared {
        let kind = {
            let mut inner = self.lock();
            let notice = inner.notices.get(&id).map(|n| n.recorded);
            let incident = inner.incidents.get(&id).map(|i| i.recorded);
            let kind = match (notice, incident) {
                (Some(false), _) | (_, Some(false)) => return Cleared::Owed,
                (Some(true), _) => {
                    inner.notices.remove(&id);
                    Kind::Notice
                }
                (None, Some(true)) => {
                    inner.incidents.remove(&id);
                    Kind::Incident
                }
                (None, None) => return Cleared::Nothing,
            };
            inner.changed();
            inner.person = Some(inner.version);
            kind
        };
        self.unsaved.notify_one();
        Cleared::Was(kind)
    }

    /// Removes the notice or the incident `id`, waiting at most `within` for its opening to be
    /// recorded and asking the recorder for it.
    pub(crate) async fn acknowledge_within(&self, id: u64, within: Duration) -> Cleared {
        let cleared = tokio::time::timeout(within, async {
            loop {
                let marked = self.marked.notified();
                match self.clear(id) {
                    Cleared::Owed => self.asked.notify_one(),
                    done @ (Cleared::Was(_) | Cleared::Nothing) => return done,
                }
                marked.await;
            }
        });
        cleared.await.unwrap_or(Cleared::Owed)
    }

    /// As the verb clears `id` once its opening is recorded.
    #[cfg(test)]
    pub(crate) fn acknowledge(&self, id: u64) -> Option<Kind> {
        self.mark_recorded(id);
        match self.clear(id) {
            Cleared::Was(kind) => Some(kind),
            Cleared::Nothing => None,
            Cleared::Owed => panic!("{id} was marked recorded"),
        }
    }

    /// Every notice owed a record, each marked recorded as the recorder marks it.
    #[cfg(test)]
    pub(crate) fn mark_owed_notices(&self) -> Vec<Notice> {
        let owed: Vec<Notice> = self
            .lock()
            .notices
            .values()
            .filter(|n| !n.recorded)
            .cloned()
            .collect();
        for n in &owed {
            self.mark_recorded(n.id);
        }
        owed
    }

    /// Every incident owed a record, each marked recorded as the recorder marks it.
    #[cfg(test)]
    pub(crate) fn mark_owed_incidents(&self) -> Vec<Incident> {
        let owed: Vec<Incident> = self
            .lock()
            .incidents
            .values()
            .filter(|i| !i.recorded)
            .cloned()
            .collect();
        for i in &owed {
            self.mark_recorded(i.id);
        }
        owed
    }
}
