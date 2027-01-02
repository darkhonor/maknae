//! Desired state (#875): what each component must hold stopped, under its own generation,
//! published to a watch per component; the cuts and generations are kept in the kernel graph's
//! control layer.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use maknae_config::AgentId;
use maknae_graph::control::Revoked;
use maknae_proto::component::person_graph_name;
use maknae_proto::desired::{Ack, AgentResource, Applied, Resource, State, TaskRun};
use maknae_proto::{TaskClose, TaskId};
use maknae_vault::Audience;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::enrollment::EnrollmentView;
use crate::task::{Contained, CutCause, CutLog, NewCut, StopFacts, TaskStore};
use crate::task_store::StoreError;

#[cfg(any(test, feature = "test-support"))]
mod for_test;
pub(crate) mod graphs;
pub(crate) mod guard;
pub(crate) mod link;
pub(crate) mod notice;
mod project;
pub(crate) mod status;
mod store;

#[cfg(any(test, feature = "test-support"))]
pub use for_test::{
    control_for_test, follow_once, order_endpoint, plane_endpoint, ControlForTest, Kept, Refusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use link::{StandingDial, StandingIo};
pub use project::{project, Projection};
pub use status::{Status, Transition};
pub use store::Initiator;
#[cfg(any(test, feature = "hermetic-test-seam"))]
pub use store::MemControl;
pub(crate) use store::{loaded, ControlSource, ControlStore, Loaded, Unsaved};

/// `effect`'s output, unless `guard` trips first, which drops `effect`.
pub(crate) async fn unless_tripped<F: std::future::Future>(
    guard: &mut guard::Guard,
    effect: F,
) -> Result<F::Output, guard::Tripped> {
    tokio::select! {
        biased;
        tripped = guard.ended() => Err(tripped),
        done = effect => Ok(done),
    }
}

/// Cuts one component may owe for one agent before they fold into one `Agent` entry.
pub const OWED_FOLD_AT: usize = 256;
/// How far a component's reported generation may be ahead of the kernel's.
pub const RECEIVED_AHEAD_MAX: u64 = 1 << 32;
/// Task runs remembered for one agent as acknowledged applied.
pub const ACKED_RUNS_MAX: usize = 256;
/// Readings of the facts tried while a reload keeps replacing the view.
const READINGS: usize = 4;
pub(crate) const REVOKED_KEPT_SECS: u64 = maknae_proto::CERT_REVOKED_KEPT_SECS;
const SAVE_RETRY_FIRST: Duration = maknae_proto::CONTROL_POLL_EVERY;
const SAVE_RETRY_MAX: Duration = Duration::from_secs(300);

/// The wait before a failed attempt is tried again, after `waited` before this one: it doubles
/// after each failure to `SAVE_RETRY_MAX`, and the caller starts over after one that lands.
pub(crate) fn retry_after(waited: Option<Duration>) -> Duration {
    waited.map_or(SAVE_RETRY_FIRST, |wait| (wait * 2).min(SAVE_RETRY_MAX))
}
const EPOCH_DRAWS: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Component {
    Agent { agent: AgentId, uid: u32 },
    Helper { agent: AgentId, uid: u32 },
    Runner(Audience),
    PersonHelper(u32),
    Egress,
    Proxy,
}

impl Component {
    pub fn name(&self) -> String {
        match self {
            Component::Agent { agent, uid } => format!("agent-{}-{uid}", agent.as_str()),
            Component::Helper { agent, uid } => format!("helper-{}-{uid}", agent.as_str()),
            Component::Runner(audience) => format!("runner-{}", audience.as_str()),
            Component::PersonHelper(uid) => person_graph_name(*uid),
            Component::Egress => "egress".into(),
            Component::Proxy => "proxy".into(),
        }
    }

    /// The test agents' components, at the uids the test views enroll them at.
    #[cfg(test)]
    pub(crate) fn agent_named(name: &str) -> Component {
        Component::Agent {
            agent: AgentId::parse(name).unwrap(),
            uid: Self::test_uid(name),
        }
    }

    #[cfg(test)]
    pub(crate) fn helper_named(name: &str) -> Component {
        Component::Helper {
            agent: AgentId::parse(name).unwrap(),
            uid: Self::test_uid(name),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_uid(name: &str) -> u32 {
        match name {
            "hobi" => 2001,
            "jin" => 2002,
            "suga" => 2003,
            other => panic!("no test uid for {other}"),
        }
    }

    fn rank(&self) -> (u8, &str, u32) {
        match self {
            Component::Agent { agent, uid } => (0, agent.as_str(), *uid),
            Component::Helper { agent, uid } => (1, agent.as_str(), *uid),
            Component::Runner(Audience::People) => (2, "", 0),
            Component::Runner(Audience::Agents) => (2, "", 1),
            Component::PersonHelper(uid) => (3, "", *uid),
            Component::Egress => (4, "", 0),
            Component::Proxy => (5, "", 0),
        }
    }
}

impl Ord for Component {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

impl PartialOrd for Component {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// A run the kernel cut, kept until every component in `owed` has applied it and its
/// record has left `Working`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cut {
    pub ordinal: u64,
    pub run: TaskRun,
    pub agent: AgentId,
    pub cause: CutCause,
    pub owed: BTreeSet<Component>,
    pub order: Option<Order>,
    /// For a hold, who is contained.
    pub held_for: Option<String>,
    /// Per component routed this cut, the generation since which its content has covered the
    /// cut without a break, or `None` while it does not; in memory only.
    pub told: BTreeMap<Component, Option<u64>>,
}

/// The tasker of a run stopped or held by order, and when it was cut, in unix seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub tasker: String,
    pub at: u64,
}

fn ordered(cause: CutCause) -> bool {
    match cause {
        CutCause::Close(TaskClose::Stopped)
        | CutCause::Close(TaskClose::Dropped)
        | CutCause::Close(TaskClose::ParentEnded)
        | CutCause::Hold(Contained::Tasker)
        | CutCause::Hold(Contained::Root)
        | CutCause::Hold(Contained::Agent) => true,
        CutCause::Close(TaskClose::AgentGone)
        | CutCause::Close(TaskClose::AgentLost)
        | CutCause::Close(TaskClose::Withdrawn) => false,
    }
}

/// A component owed too many cuts for one agent: it is sent that agent whole instead.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Backlog(pub BTreeSet<(Component, AgentId)>);

/// What a component's answer did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acked {
    /// Its applied content covered this many cuts and backlog entries, now retired for it.
    Retired(usize),
    Resend,
    /// Its report was ahead; the kernel's generation for it is now `to`.
    Passed {
        to: u64,
    },
    Kept,
    Refused,
}

/// One component's new generation, and what it gained and lost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub component: Component,
    pub generation: u64,
    pub added: Vec<Resource>,
    pub removed: Vec<Resource>,
}

/// The generation the recorder last read for a component, the last one published since, and
/// everything each publish gained and lost, so a stop added and retired between two reads is
/// named in both. It outlives the component, so a stop published as it goes is named.
struct Unrecorded {
    read: u64,
    last: u64,
    added: Vec<Resource>,
    removed: Vec<Resource>,
}

fn gather(into: &mut Vec<Resource>, from: &[Resource]) {
    for r in from {
        if !into.contains(r) {
            into.push(r.clone());
        }
    }
}

struct Published {
    generation: u64,
    content: Projection,
    member: watch::Sender<Arc<State<Resource>>>,
    agent: Arc<State<AgentResource>>,
    /// A session to the component is open: its link, or an agent's seated control session.
    open: bool,
    /// The token of the session that last opened it; only that session's close closes it.
    session: u64,
    /// The highest generation the member has said it applied this run.
    applied: u64,
}

impl Published {
    fn new(epoch: u64, c: &Component, (generation, content): (u64, Projection)) -> Published {
        let mut p = Published {
            generation,
            content,
            member: watch::channel(Arc::new(State {
                epoch,
                generation,
                stopped: Vec::new(),
            }))
            .0,
            agent: Arc::new(State {
                epoch,
                generation,
                stopped: Vec::new(),
            }),
            open: false,
            session: 0,
            applied: 0,
        };
        p.send(epoch, c);
        p
    }

    fn send(&mut self, epoch: u64, c: &Component) {
        let generation = self.generation;
        self.member.send_replace(Arc::new(State {
            epoch,
            generation,
            stopped: self.content.resources(c),
        }));
        self.agent = Arc::new(State {
            epoch,
            generation,
            stopped: match &self.content {
                Projection::Agent(set) => set.iter().copied().collect(),
                Projection::Member(_) => Vec::new(),
            },
        });
    }

    /// Publishes `next` under the next generation of the run, drawn from `shared` unless a
    /// report has pushed this component past it.
    fn offer(
        &mut self,
        epoch: u64,
        c: &Component,
        next: Projection,
        shared: &mut u64,
    ) -> Option<Change> {
        if next == self.content {
            return None;
        }
        let drawn = self.generation <= *shared;
        let generation = self.generation.max(*shared).saturating_add(1);
        if drawn {
            *shared = generation;
        }
        let (before, after) = (self.content.resources(c), next.resources(c));
        let added = after
            .iter()
            .filter(|r| !before.contains(r))
            .cloned()
            .collect();
        let removed = before
            .iter()
            .filter(|r| !after.contains(r))
            .cloned()
            .collect();
        (self.generation, self.content) = (generation, next);
        self.send(epoch, c);
        Some(Change {
            component: c.clone(),
            generation,
            added,
            removed,
        })
    }
}

/// What an agent has acknowledged applying of what is still in force, each with when the kernel
/// first took its acknowledgement; a run loaded at open is taken at the open.
#[derive(Default)]
struct AckedStops {
    site: Option<Instant>,
    agent: Option<Instant>,
    runs: VecDeque<AckedRun>,
    /// The highest `seq` taken.
    seq: u64,
    /// When each task run in the agent's published content first appeared there, this kernel run.
    told: BTreeMap<TaskRun, Instant>,
}

struct AckedRun {
    run: TaskRun,
    /// The agent's count of acknowledged runs when this one was taken.
    seq: u64,
    order: Option<Order>,
    /// The cause of the cut of exactly this run, when the kernel held one.
    cause: Option<CutCause>,
    held_for: Option<String>,
    at: Instant,
}

/// An agent held contained: since when, in unix seconds, kept through a restart; when this
/// kernel run first published that to the agent; and, per component told of its work, the
/// generation first published to it this run that stops the agent whole.
struct Containment {
    /// Distinct for each containment this kernel run.
    number: u64,
    since: u64,
    issued: Option<Instant>,
    told: BTreeMap<Component, u64>,
}

impl AckedStops {
    fn remember(
        &mut self,
        set: &BTreeSet<AgentResource>,
        cuts: &BTreeMap<TaskId, Cut>,
        at: Instant,
    ) {
        self.site = set
            .contains(&AgentResource::Site)
            .then_some(self.site.unwrap_or(at));
        self.agent = set
            .contains(&AgentResource::Agent)
            .then_some(self.agent.unwrap_or(at));
        for r in set {
            let AgentResource::Task(run) = r else {
                continue;
            };
            let cut = cuts.get(&run.task).filter(|c| c.run == *run);
            match self.runs.iter().position(|kept| kept.run.task == run.task) {
                Some(i) if self.runs[i].run == *run => {
                    let kept = &mut self.runs[i];
                    if let (None, Some(c)) = (kept.cause, cut) {
                        (kept.order, kept.cause) = (c.order.clone(), Some(c.cause));
                        kept.held_for = c.held_for.clone();
                    }
                    continue;
                }
                Some(i) if self.runs[i].run.run > run.run => continue,
                Some(i) => {
                    self.runs.remove(i);
                }
                None => {}
            }
            while self.runs.len() >= ACKED_RUNS_MAX {
                self.runs.pop_front();
            }
            self.seq = self.seq.saturating_add(1);
            self.runs.push_back(AckedRun {
                run: *run,
                seq: self.seq,
                order: cut.and_then(|c| c.order.clone()),
                cause: cut.map(|c| c.cause),
                held_for: cut.and_then(|c| c.held_for.clone()),
                at,
            });
        }
    }

    fn lifted(&mut self, set: &BTreeSet<AgentResource>) {
        if !set.contains(&AgentResource::Site) {
            self.site = None;
        }
        if !set.contains(&AgentResource::Agent) {
            self.agent = None;
        }
    }

    fn told(&mut self, set: &BTreeSet<AgentResource>, at: Instant) {
        self.told
            .retain(|run, _| set.contains(&AgentResource::Task(*run)));
        for r in set {
            if let AgentResource::Task(run) = r {
                self.told.entry(*run).or_insert(at);
            }
        }
    }
}

/// A resource as the control records name it.
pub(crate) fn resource_name(r: &Resource) -> String {
    match r {
        Resource::Task(run) => format!("task {} run {}", run.task, run.run),
        Resource::Agent(a) => format!("agent {a}"),
        Resource::User(uid) => format!("user {uid}"),
        Resource::UserWork { uid, through } => format!("user {uid} through {through}"),
        Resource::Site => "site".into(),
    }
}

#[derive(Default)]
struct Inner {
    held: BTreeSet<Component>,
    cuts: BTreeMap<TaskId, Cut>,
    backlog: Backlog,
    ordinal: u64,
    /// The highest generation published this run, or stored; never a reported one.
    generations: u64,
    facts: StopFacts,
    published: BTreeMap<Component, Published>,
    stored: BTreeMap<Component, store::Stored>,
    /// Moved by every change to what the control layer holds.
    version: u64,
    saved: u64,
    /// The version of the latest change a person caused that is not yet saved.
    person: Option<u64>,
    acked: BTreeMap<AgentId, AckedStops>,
    /// Each component published since the recorder last read it.
    unrecorded: BTreeMap<Component, Unrecorded>,
    /// Agents a reload is removing, each at the uid it leaves, stopped whole until it installs.
    removing: BTreeSet<(AgentId, u32)>,
    /// Each person's stop, by uid.
    work: BTreeMap<u32, PersonEntry>,
    /// The revision of the last durable control commit that held every person's stop entered.
    since: u64,
    /// The version at which the latest person's stop was entered.
    work_version: u64,
    /// The last session token handed out.
    sessions: u64,
    /// The last containment number handed out.
    containments: u64,
    notices: BTreeMap<u64, notice::Notice>,
    /// Each agent the facts hold contained.
    contained: BTreeMap<AgentId, Containment>,
    /// Since when each agent was contained, as stored, until a pass has read the facts.
    contained_stored: BTreeMap<AgentId, u64>,
    incidents: BTreeMap<u64, notice::Incident>,
    /// Keyed by certificate serial.
    revoked: BTreeMap<Vec<u8>, Revoked>,
}

impl Inner {
    fn changed(&mut self) {
        self.version += 1;
    }

    fn expire_revoked(&mut self, now: u64) {
        let before = self.revoked.len();
        self.revoked
            .retain(|_, r| r.until.saturating_add(REVOKED_KEPT_SECS) >= now);
        if self.revoked.len() != before {
            self.changed();
        }
    }

    fn owed_by(&self, agent: &AgentId) -> BTreeSet<Component> {
        self.held
            .iter()
            .filter(|c| project::routes_agent(c, agent))
            .filter(|c| !self.backlog.0.contains(&((*c).clone(), agent.clone())))
            .cloned()
            .collect()
    }

    /// One cut per task, the highest run's, which is also owed wherever the lower run
    /// still was and no backlog covers it; `false` when an equal or higher one is kept.
    fn insert(&mut self, new: &NewCut) -> bool {
        let lower = match self.cuts.get(&new.run.task) {
            Some(c) if c.run.run >= new.run.run => return false,
            Some(c) => c.owed.clone(),
            None => BTreeSet::new(),
        };
        let mut owed = self.owed_by(&new.agent);
        owed.extend(
            lower
                .into_iter()
                .filter(|c| !self.backlog.0.contains(&(c.clone(), new.agent.clone()))),
        );
        self.ordinal += 1;
        let cut = Cut {
            ordinal: self.ordinal,
            run: new.run,
            agent: new.agent.clone(),
            cause: new.cause,
            owed,
            order: ordered(new.cause).then(|| Order {
                tasker: maknae_proto::tasker_text(&new.tasker),
                at: wall_ms() / 1000,
            }),
            held_for: new.held_for.clone(),
            told: BTreeMap::new(),
        };
        self.cuts.insert(new.run.task, cut);
        self.changed();
        match new.by {
            Initiator::Person => self.person = Some(self.version),
            Initiator::Kernel => {}
        }
        true
    }

    /// A component owed more than `OWED_FOLD_AT` cuts for one agent owes none of them and
    /// is sent that agent whole.
    fn fold(&mut self) {
        let mut owed: BTreeMap<(Component, AgentId), usize> = BTreeMap::new();
        for cut in self.cuts.values() {
            for c in &cut.owed {
                *owed.entry((c.clone(), cut.agent.clone())).or_default() += 1;
            }
        }
        let folded: Vec<(Component, AgentId)> = owed
            .into_iter()
            .filter(|(_, n)| *n > OWED_FOLD_AT)
            .map(|(key, _)| key)
            .collect();
        for (c, agent) in folded {
            for cut in self.cuts.values_mut().filter(|cut| cut.agent == agent) {
                cut.owed.remove(&c);
            }
            self.backlog.0.insert((c, agent));
            self.changed();
        }
    }

    /// `c`'s published state; one with nothing stored that arrives once this run has drawn a
    /// generation starts at a fresh one, so no member that kept its seat is ahead of it.
    fn published(&mut self, epoch: u64, c: &Component) -> &mut Published {
        if !self.published.contains_key(c) {
            let start = match self.stored.get(c) {
                Some(s) => (s.generation, s.content.clone()),
                None if self.generations > 0 => {
                    self.generations = self.generations.saturating_add(1);
                    (self.generations, Projection::empty(c))
                }
                None => (0, Projection::empty(c)),
            };
            let p = Published::new(epoch, c, start);
            self.published.insert(c.clone(), p);
        }
        self.published
            .get_mut(c)
            .expect("the component was published above")
    }

    fn publish_to(&mut self, epoch: u64, c: &Component, cuts: &[Cut]) -> Option<Change> {
        let work: BTreeMap<u32, u64> = self.work.iter().map(|(u, e)| (*u, e.through)).collect();
        let next = project(&self.facts, cuts, &self.backlog, &work, c);
        if let (Component::Agent { agent: a, .. }, Projection::Agent(set)) = (c, &next) {
            let acked = self.acked.entry(a.clone()).or_default();
            acked.lifted(set);
            acked.told(set, Instant::now());
        }
        self.published(epoch, c);
        let change = self
            .published
            .get_mut(c)
            .expect("the component was published above")
            .offer(epoch, c, next, &mut self.generations);
        if let Some(change) = &change {
            self.changed();
            let read = change.generation.saturating_sub(1);
            let u = self.unrecorded.entry(c.clone()).or_insert(Unrecorded {
                read,
                last: read,
                added: Vec::new(),
                removed: Vec::new(),
            });
            u.last = change.generation;
            gather(&mut u.added, &change.added);
            gather(&mut u.removed, &change.removed);
        }
        self.told(c);
        self.told_cuts(c, change.is_some());
        change
    }

    /// Keeps on each cut routed to `c` the generation since which `c`'s content has covered
    /// it, judging again only a cut new to `c` unless the content `changed`.
    fn told_cuts(&mut self, c: &Component, changed: bool) {
        let Inner {
            cuts, published, ..
        } = self;
        let Some(p) = published.get(c) else {
            return;
        };
        let mut covers = p.content.covers_each();
        for cut in cuts
            .values_mut()
            .filter(|cut| project::routes_agent(c, &cut.agent))
        {
            if !changed && cut.told.contains_key(c) {
                continue;
            }
            let covered = covers(cut);
            let told = cut.told.entry(c.clone()).or_insert(None);
            *told = covered.then(|| told.unwrap_or(p.generation));
        }
    }

    /// Keeps one containment for each agent the facts hold contained, stamped when first seen.
    fn contain(&mut self) {
        let Inner {
            contained,
            contained_stored,
            containments,
            facts,
            ..
        } = self;
        let before = contained.len();
        contained.retain(|a, _| facts.contained.contains(a));
        let mut moved = contained.len() != before;
        for a in &facts.contained {
            if contained.contains_key(a) {
                continue;
            }
            let since = contained_stored.remove(a).unwrap_or_else(|| {
                moved = true;
                wall_ms() / 1000
            });
            *containments += 1;
            let k = Containment {
                number: *containments,
                since,
                issued: None,
                told: BTreeMap::new(),
            };
            contained.insert(a.clone(), k);
        }
        moved |= !contained_stored.is_empty();
        contained_stored.clear();
        if moved {
            self.changed();
        }
    }

    /// For each agent held contained whose work `c` is told of, the generation at which `c` was
    /// first published since, which stops it whole as the facts hold it in `agents` too; for the
    /// agent's own component, when.
    fn told(&mut self, c: &Component) {
        let Inner {
            contained,
            published,
            ..
        } = self;
        let Some(p) = published.get(c) else {
            return;
        };
        for (a, k) in contained
            .iter_mut()
            .filter(|(a, _)| project::routes_agent(c, a))
        {
            k.told.entry(c.clone()).or_insert(p.generation);
            if matches!(c, Component::Agent { agent, .. } if agent == a) {
                k.issued.get_or_insert_with(Instant::now);
            }
        }
    }

    fn unrecorded_as_is(&mut self, epoch: u64, c: &Component) {
        if !self.unrecorded.contains_key(c) {
            let read = self.published(epoch, c).generation;
            self.unrecorded.insert(
                c.clone(),
                Unrecorded {
                    read,
                    last: read,
                    added: Vec::new(),
                    removed: Vec::new(),
                },
            );
        }
    }

    fn publish_held(&mut self, epoch: u64) -> Vec<Change> {
        let cuts: Vec<Cut> = self.cuts.values().cloned().collect();
        let held: Vec<Component> = self.held.iter().cloned().collect();
        held.iter()
            .filter_map(|c| self.publish_to(epoch, c, &cuts))
            .collect()
    }

    fn kernel(&self) -> Vec<Resource> {
        let mut set: BTreeSet<Resource> = self
            .facts
            .held
            .iter()
            .map(|(task, h)| {
                Resource::Task(TaskRun {
                    task: *task,
                    run: h.run,
                })
            })
            .chain(self.cuts.values().map(|c| Resource::Task(c.run)))
            .collect();
        set.extend(
            self.facts
                .agents
                .iter()
                .map(|a| Resource::Agent(a.as_str().to_owned())),
        );
        set.extend(self.facts.people.iter().copied().map(Resource::User));
        set.extend(self.work.iter().map(|(uid, e)| Resource::UserWork {
            uid: *uid,
            through: e.through,
        }));
        if self.facts.site {
            set.insert(Resource::Site);
        }
        set.into_iter().collect()
    }

    /// Enters `uid`'s stop through the revision last stamped, owed by every held component its
    /// work reaches; it replaces an earlier one.
    fn enter_person(&mut self, uid: u32, retire_at: u64, by: Initiator) -> u64 {
        let through = self.since;
        let owed = self
            .held
            .iter()
            .filter(|c| project::routes_person(c, uid))
            .cloned()
            .collect();
        self.work.insert(
            uid,
            PersonEntry {
                through,
                retire_at,
                owed,
            },
        );
        self.changed();
        self.work_version = self.version;
        match by {
            Initiator::Person => self.person = Some(self.version),
            Initiator::Kernel => {}
        }
        through
    }
}

/// The kernel's desired state. `state` is the publish lock: held only to compute, compare
/// and send, never across I/O.
pub struct Desired {
    epoch: u64,
    state: Mutex<Inner>,
    leaves: Arc<crate::issuer::Leaves>,
    store: Box<dyn ControlStore>,
    refreshing: Mutex<()>,
    kernel: watch::Sender<Arc<Vec<Resource>>>,
    wake: tokio::sync::Notify,
    unsaved: tokio::sync::Notify,
    changed: tokio::sync::Notify,
    applied: tokio::sync::Notify,
    /// Rung when an acknowledgement waits on an opening not yet recorded.
    asked: tokio::sync::Notify,
    /// Rung when an opening is marked recorded.
    marked: tokio::sync::Notify,
    status: Arc<Status>,
    graphs: Arc<graphs::Graphs>,
    site: std::sync::atomic::AtomicBool,
}

impl Desired {
    /// Loads every stored component and cut; a control layer that cannot be read refuses
    /// the open.
    pub(crate) fn open(store: Box<dyn ControlStore>, epoch: u64) -> Result<Self, StoreError> {
        Self::open_at(store, epoch, wall_ms() / 1000)
    }

    fn open_at(
        store: Box<dyn ControlStore>,
        epoch: u64,
        now_secs: u64,
    ) -> Result<Self, StoreError> {
        let loaded = store.load()?;
        let now = Instant::now();
        let acked = loaded
            .acked
            .into_iter()
            .map(|(a, runs)| {
                let runs = runs
                    .into_iter()
                    .map(|r| AckedRun {
                        run: r.run,
                        seq: r.seq,
                        order: r.order,
                        cause: r.cause,
                        held_for: r.held_for,
                        at: now,
                    })
                    .collect::<VecDeque<_>>();
                let stops = AckedStops {
                    seq: runs.back().map_or(0, |r| r.seq),
                    runs,
                    ..AckedStops::default()
                };
                (a, stops)
            })
            .collect();
        let mut inner = Inner {
            held: loaded.held,
            cuts: loaded.cuts,
            backlog: loaded.backlog,
            ordinal: loaded.ordinal,
            generations: loaded.generations,
            stored: loaded.components,
            work: loaded.work,
            since: loaded.revision,
            acked,
            notices: loaded.notices,
            incidents: loaded.incidents,
            revoked: loaded.revoked,
            ..Inner::default()
        };
        inner.expire_revoked(now_secs);
        let leaves = Arc::new(crate::issuer::Leaves::stored(loaded.issued));
        for (c, s) in &inner.stored {
            let (Component::Agent { agent, .. }, Some(since)) = (c, s.contained_since) else {
                continue;
            };
            inner.contained_stored.insert(agent.clone(), since);
        }
        let stored: Vec<Component> = inner.stored.keys().cloned().collect();
        for c in &stored {
            inner.published(epoch, c);
        }
        let kernel = watch::channel(Arc::new(inner.kernel())).0;
        Ok(Desired {
            epoch,
            state: Mutex::new(inner),
            leaves,
            store,
            refreshing: Mutex::new(()),
            kernel,
            wake: tokio::sync::Notify::new(),
            unsaved: tokio::sync::Notify::new(),
            changed: tokio::sync::Notify::new(),
            applied: tokio::sync::Notify::new(),
            asked: tokio::sync::Notify::new(),
            marked: tokio::sync::Notify::new(),
            status: Arc::default(),
            graphs: Arc::default(),
            site: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Gives `self` to its store as the source of every commit.
    pub(crate) fn serve(self: &Arc<Self>) {
        let source: Weak<dyn ControlSource> = Arc::downgrade(self) as Weak<Desired>;
        self.store.serve(source);
    }

    /// Opened over an empty store in memory, and served.
    #[cfg(any(test, feature = "hermetic-test-seam"))]
    pub fn in_memory(epoch: u64) -> Result<Arc<Self>, StoreError> {
        Self::over(&MemControl::default(), epoch)
    }

    #[cfg(any(test, feature = "hermetic-test-seam"))]
    pub fn over(store: &MemControl, epoch: u64) -> Result<Arc<Self>, StoreError> {
        let d = Arc::new(Self::open(Box::new(store.clone()), epoch)?);
        d.serve();
        Ok(d)
    }

    /// `members` tracked and each one's session open, as their links make them.
    #[cfg(any(test, feature = "hermetic-test-seam"))]
    pub fn connect_for_test(&self, members: &BTreeSet<Component>) {
        self.status.track(members);
        for c in members {
            self.opened(c, true);
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn is_open(&self, c: &Component) -> bool {
        self.lock().published.get(c).is_some_and(|p| p.open)
    }

    /// Whether a session to `c` is open. The caller orders its opens and closes of `c`.
    pub(crate) fn opened(&self, c: &Component, open: bool) {
        if open {
            self.session_opened(c);
            return;
        }
        if let Some(p) = self.lock().published.get_mut(c) {
            p.open = false;
        }
        self.applied.notify_waiters();
    }

    /// Marks a session to `c` open; the token closes it, and no session opened after it.
    pub(crate) fn session_opened(&self, c: &Component) -> u64 {
        let token = {
            let mut inner = self.lock();
            inner.sessions += 1;
            let token = inner.sessions;
            if let Some(p) = inner.published.get_mut(c) {
                (p.open, p.session) = (true, token);
            }
            token
        };
        self.applied.notify_waiters();
        token
    }

    pub(crate) fn session_closed(&self, c: &Component, token: u64) {
        if let Some(p) = self
            .lock()
            .published
            .get_mut(c)
            .filter(|p| p.session == token)
        {
            p.open = false;
        }
        self.applied.notify_waiters();
    }

    /// Stops `agents` whole on every component, each while it is still enrolled at its uid,
    /// and waits, at most `within`, until each component with an open session that is told
    /// of them, and not lost, has applied that state. They stay stopped until the returned
    /// guard is dropped.
    pub(crate) async fn stop_before_removal(
        self: &Arc<Self>,
        tasks: &TaskStore,
        view: &dyn EnrollmentView,
        agents: BTreeSet<(AgentId, u32)>,
        within: Duration,
    ) -> Removing {
        let guard = Removing(Arc::clone(self));
        self.lock().removing.extend(agents.iter().cloned());
        self.refresh(tasks, view);
        let due: BTreeMap<Component, u64> = {
            let inner = self.lock();
            inner
                .held
                .iter()
                .filter(|c| agents.iter().any(|(a, _)| project::routes_agent(c, a)))
                .filter_map(|c| Some((c.clone(), inner.published.get(c)?.generation)))
                .collect()
        };
        self.applied_within(&due, within).await;
        guard
    }

    /// Waits, at most `within`, until each component in `due` with an open session, and not
    /// tracked as lost, has applied the generation named; whether every one had.
    pub(crate) async fn applied_within(
        &self,
        due: &BTreeMap<Component, u64>,
        within: Duration,
    ) -> bool {
        self.settled_within(
            || due.clone(),
            |c| self.status.lost(c) == Some(true),
            within,
        )
        .await
    }

    /// Whether, at most `within` later, each component with an open session has applied what
    /// it owes of `uid`'s stop, read again at each wake. One tracked as lost with its session
    /// still open has not.
    pub(crate) async fn person_applied_within(
        &self,
        tasks: &TaskStore,
        uid: u32,
        within: Duration,
    ) -> bool {
        self.settled_within(|| self.owing_person(tasks, uid), |_| false, within)
            .await
    }

    async fn settled_within(
        &self,
        due: impl Fn() -> BTreeMap<Component, u64>,
        excused: impl Fn(&Component) -> bool,
        within: Duration,
    ) -> bool {
        let settled = || {
            let due = due();
            let inner = self.lock();
            due.iter().all(|(c, g)| {
                inner
                    .published
                    .get(c)
                    .is_none_or(|p| !p.open || p.applied >= *g)
                    || excused(c)
            })
        };
        tokio::time::timeout(within, async {
            loop {
                let applied = self.applied.notified();
                if settled() {
                    return;
                }
                applied.await;
            }
        })
        .await
        .is_ok()
    }

    /// One per kernel run: never stored, never 0.
    pub fn draw_epoch() -> Result<u64, StoreError> {
        for _ in 0..EPOCH_DRAWS {
            let mut b = [0u8; 8];
            maknae_crypto::random::fill(&mut b[..])
                .map_err(|e| StoreError::Io(format!("no epoch could be drawn: {e}")))?;
            let epoch = u64::from_le_bytes(b);
            if epoch != 0 {
                return Ok(epoch);
            }
        }
        Err(StoreError::Io("no epoch could be drawn".into()))
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    // Every change is made whole under the lock and nothing in it panics mid-change, so a
    // poisoned guard still holds a consistent state.
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lists `serial`, whose certificate ends by `until` in unix seconds, and drops every serial
    /// `REVOKED_KEPT_SECS` past its end. One already listed keeps its first time and the later
    /// end. Nothing is committed here.
    pub fn revoke(&self, serial: Vec<u8>, until: u64, by: Initiator) {
        self.revoke_at(serial, until, by, wall_ms() / 1000);
    }

    fn revoke_at(&self, serial: Vec<u8>, until: u64, by: Initiator, now: u64) {
        {
            let mut inner = self.lock();
            let listed = inner
                .revoked
                .entry(serial)
                .or_insert(Revoked { at: now, until });
            listed.until = listed.until.max(until);
            inner.changed();
            inner.expire_revoked(now);
            match by {
                Initiator::Person => inner.person = Some(inner.version),
                Initiator::Kernel => {}
            }
        }
        self.unsaved.notify_one();
    }

    /// The leaves the issuer holds, which the control layer stores.
    pub(crate) fn leaves(&self) -> Arc<crate::issuer::Leaves> {
        Arc::clone(&self.leaves)
    }

    /// The leaves held have changed. Nothing is committed here.
    pub(crate) fn leaves_changed(&self) {
        self.lock().changed();
        self.unsaved.notify_one();
    }

    /// The revoked serials, in serial order.
    pub fn revoked(&self) -> Vec<(Vec<u8>, Revoked)> {
        let inner = self.lock();
        inner.revoked.iter().map(|(s, r)| (s.clone(), *r)).collect()
    }

    /// The components the kernel links. One dropped owes nothing any more and keeps its
    /// generation; one added owes every stored cut routed to it.
    pub fn reconcile(&self, held: BTreeSet<Component>) -> Vec<Change> {
        let changes = {
            let mut inner = self.lock();
            let dropped: Vec<Component> = inner.held.difference(&held).cloned().collect();
            let added: Vec<Component> = held.difference(&inner.held).cloned().collect();
            for c in &dropped {
                for cut in inner.cuts.values_mut() {
                    cut.owed.remove(c);
                    cut.told.remove(c);
                }
                for e in inner.work.values_mut() {
                    e.owed.remove(c);
                }
                inner.backlog.0.retain(|(b, _)| b != c);
                if let Component::Agent { agent: a, .. } = c {
                    inner.acked.remove(a);
                }
                for k in inner.contained.values_mut() {
                    k.told.remove(c);
                }
            }
            for c in &added {
                for cut in inner.cuts.values_mut() {
                    if project::routes_agent(c, &cut.agent) {
                        cut.owed.insert(c.clone());
                    }
                }
                for (uid, e) in inner.work.iter_mut() {
                    if project::routes_person(c, *uid) {
                        e.owed.insert(c.clone());
                    }
                }
            }
            if !dropped.is_empty() || !added.is_empty() {
                inner.changed();
            }
            let gone: Vec<Component> = inner
                .published
                .keys()
                .chain(inner.stored.keys())
                .filter(|c| !held.contains(c))
                .cloned()
                .collect();
            for c in gone {
                inner.published.remove(&c);
                inner.stored.remove(&c);
                inner.changed();
            }
            inner.held = held;
            inner.fold();
            inner.publish_held(self.epoch)
        };
        self.unsaved.notify_one();
        self.changed.notify_one();
        changes
    }

    /// One pass: the outbox merged, the landed cuts removed, every linked component's
    /// projection compared and, where it differs, published under its next generation.
    pub fn publish(&self, facts: &StopFacts, cuts: Vec<NewCut>) -> Vec<Change> {
        self.pass(facts, cuts, u64::MAX, wall_ms())
    }

    /// A pass whose facts were read once every cut up to `read_after` was in; a cut stored
    /// after that is not removed, whatever the facts say of its run. A person's stop nobody owes
    /// is removed once `now` has reached its `retire_at`.
    fn pass(&self, facts: &StopFacts, cuts: Vec<NewCut>, read_after: u64, now: u64) -> Vec<Change> {
        let changes = {
            let mut inner = self.lock();
            let facts = self.injected(facts);
            for cut in &cuts {
                if facts.working.contains(&cut.run) {
                    inner.insert(cut);
                }
            }
            inner.fold();
            let landed: Vec<TaskId> = inner
                .cuts
                .iter()
                .filter(|(_, c)| {
                    c.owed.is_empty() && !facts.working.contains(&c.run) && c.ordinal <= read_after
                })
                .map(|(task, _)| *task)
                .collect();
            for task in &landed {
                inner.cuts.remove(task);
            }
            let retired = inner.work.len();
            inner
                .work
                .retain(|_, e| !e.owed.is_empty() || e.retire_at >= now);
            if !landed.is_empty() || inner.work.len() != retired {
                inner.changed();
            }
            inner.facts = facts;
            inner.contain();
            let changes = inner.publish_held(self.epoch);
            let kernel = inner.kernel();
            self.kernel.send_if_modified(|k| {
                let moved = **k != kernel;
                if moved {
                    *k = Arc::new(kernel);
                }
                moved
            });
            changes
        };
        self.unsaved.notify_one();
        if !changes.is_empty() {
            self.changed.notify_one();
        }
        changes
    }

    /// Takes the outbox and reads the facts; a reload that replaced the view between two
    /// readings has them read again. Passes run one at a time, and each agent whose state
    /// changed is rung.
    pub fn refresh(&self, tasks: &TaskStore, view: &dyn EnrollmentView) -> Vec<Change> {
        self.refresh_at(tasks, view, wall_ms())
    }

    /// [`Desired::refresh`] at `now`, in unix milliseconds.
    pub(crate) fn refresh_at(
        &self,
        tasks: &TaskStore,
        view: &dyn EnrollmentView,
        now: u64,
    ) -> Vec<Change> {
        let _one = self
            .refreshing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cuts = tasks.take_cuts();
        let read_after = self.lock().ordinal;
        let mut facts = StopFacts::default();
        for _ in 0..READINGS {
            let before = view.load();
            facts = tasks.stop_facts(view);
            let removing = self.lock().removing.clone();
            facts.agents.extend(
                removing
                    .into_iter()
                    .filter(|(a, uid)| view.agent_uid(a) == Some(*uid))
                    .map(|(a, _)| a),
            );
            if view.load().same(&before) {
                break;
            }
        }
        let changes = self.pass(&facts, cuts, read_after, now);
        ring(tasks, &changes);
        changes
    }

    /// The revision a unit of work accepted now is stamped with: that of the last durable
    /// control commit holding every person's stop entered so far.
    pub(crate) fn since(&self) -> u64 {
        self.lock().since
    }

    /// Stops the work `uid` began at or before the revision last stamped, and nothing begun
    /// after it. The entry and `cuts` enter under one hold of the lock, the components are
    /// published, then `retire_at` moves later if the clock now reads later. Nothing is
    /// committed here: the caller's [`CutLog::store`] commits it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stop_person(
        &self,
        tasks: &TaskStore,
        view: &dyn EnrollmentView,
        uid: u32,
        cuts: &[NewCut],
        life: Duration,
        by: Initiator,
        now: &dyn Fn() -> u64,
    ) -> PersonStop {
        let life = u64::try_from(life.as_millis()).unwrap_or(u64::MAX);
        let at = now();
        let through = {
            let mut inner = self.lock();
            for cut in cuts {
                inner.insert(cut);
            }
            inner.enter_person(uid, at.saturating_add(life), by)
        };
        self.refresh_at(tasks, view, at);
        let later = now().saturating_add(life);
        {
            let mut inner = self.lock();
            if let Some(e) = inner.work.get_mut(&uid).filter(|e| e.retire_at < later) {
                e.retire_at = later;
                inner.changed();
                match by {
                    Initiator::Person => inner.person = Some(inner.version),
                    Initiator::Kernel => {}
                }
            }
        }
        self.unsaved.notify_one();
        PersonStop { through }
    }

    /// Each held component, at its published generation, that still owes `uid`'s entry, a cut
    /// of a task `uid` roots or whose record is gone, or a backlog entry.
    pub(crate) fn owing_person(&self, tasks: &TaskStore, uid: u32) -> BTreeMap<Component, u64> {
        let (entry, cuts, backlog) = {
            let inner = self.lock();
            let entry = inner
                .work
                .get(&uid)
                .map(|e| e.owed.clone())
                .unwrap_or_default();
            let cuts: Vec<(TaskId, BTreeSet<Component>)> = inner
                .cuts
                .iter()
                .map(|(id, c)| (*id, c.owed.clone()))
                .collect();
            let backlog: Vec<Component> = inner.backlog.0.iter().map(|(c, _)| c.clone()).collect();
            (entry, cuts, backlog)
        };
        let person = crate::task_store::RootTasker::Person { uid };
        let mut owing: BTreeSet<Component> = entry;
        owing.extend(backlog);
        for (id, owed) in cuts {
            if tasks.record(&id).is_none_or(|r| r.root == person) {
                owing.extend(owed);
            }
        }
        let inner = self.lock();
        owing
            .into_iter()
            .filter_map(|c| Some((c.clone(), inner.published.get(&c)?.generation)))
            .collect()
    }

    pub fn stored_cuts(&self) -> Vec<(TaskRun, CutCause)> {
        self.lock()
            .cuts
            .values()
            .map(|c| (c.run, c.cause))
            .collect()
    }

    /// `c`'s state, or `None` when `c` is not held, which is told nothing and gets no entry.
    pub fn member(&self, c: &Component) -> Option<watch::Receiver<Arc<State<Resource>>>> {
        let mut inner = self.lock();
        if !inner.held.contains(c) {
            return None;
        }
        Some(inner.published(self.epoch, c).member.subscribe())
    }

    /// The generation `c` was last published at, 0 when it is not held.
    pub(crate) fn generation(&self, c: &Component) -> u64 {
        let mut inner = self.lock();
        if !inner.held.contains(c) {
            return 0;
        }
        inner.published(self.epoch, c).generation
    }

    /// `None` when the agent's own component is not held.
    pub fn agent(&self, a: &AgentId, uid: u32) -> Option<Arc<State<AgentResource>>> {
        let c = Component::Agent {
            agent: a.clone(),
            uid,
        };
        let mut inner = self.lock();
        if !inner.held.contains(&c) {
            return None;
        }
        Some(Arc::clone(&inner.published(self.epoch, &c).agent))
    }

    /// On `Retired` the component's next projection is already published.
    pub fn acknowledged(&self, c: &Component, ack: &Ack) -> Acked {
        let acked = {
            let mut inner = self.lock();
            let epoch = self.epoch;
            if !inner.held.contains(c) {
                return Acked::Kept;
            }
            let p = inner.published(epoch, c);
            let generation = p.generation;
            if ack.received > generation {
                if ack.received - generation > RECEIVED_AHEAD_MAX {
                    return Acked::Refused;
                }
                let to = ack.received.saturating_add(1);
                inner.unrecorded_as_is(epoch, c);
                let p = inner.published(epoch, c);
                p.generation = to;
                p.send(epoch, c);
                inner.changed();
                Acked::Passed { to }
            } else if ack.epoch == epoch && ack.applied == Applied::Through(generation) {
                p.applied = generation;
                self.applied.notify_waiters();
                let content = p.content.clone();
                if let (Component::Agent { agent: a, .. }, Projection::Agent(set)) = (c, &content) {
                    if inner.held.contains(c) {
                        let at = Instant::now();
                        let Inner { acked, cuts, .. } = &mut *inner;
                        acked.entry(a.clone()).or_default().remember(set, cuts, at);
                    }
                }
                let mut n = 0;
                for cut in inner.cuts.values_mut() {
                    if cut.owed.contains(c) && content.covers(cut) {
                        cut.owed.remove(c);
                        n += 1;
                    }
                }
                let before = inner.backlog.0.len();
                inner
                    .backlog
                    .0
                    .retain(|(b, agent)| b != c || !content.stops_agent(agent));
                n += before - inner.backlog.0.len();
                for (uid, e) in inner.work.iter_mut() {
                    if e.owed.contains(c) && content.stops_person(*uid, e.through) {
                        e.owed.remove(c);
                        n += 1;
                    }
                }
                if n == 0 {
                    return Acked::Kept;
                }
                inner.changed();
                let cuts: Vec<Cut> = inner.cuts.values().cloned().collect();
                inner.publish_to(epoch, c, &cuts);
                Acked::Retired(n)
            } else if ack.epoch != epoch || ack.received < generation {
                return Acked::Resend;
            } else {
                return Acked::Kept;
            }
        };
        self.unsaved.notify_one();
        match acked {
            Acked::Retired(_) => {
                self.wake.notify_one();
                self.changed.notify_one();
            }
            Acked::Passed { .. } => self.changed.notify_one(),
            Acked::Resend | Acked::Kept | Acked::Refused => {}
        }
        acked
    }

    /// Every generation published since the last call, latest wins per component, with all
    /// it gained and lost since the one last read.
    pub(crate) fn take_changes(&self) -> Vec<Change> {
        let mut inner = self.lock();
        let unrecorded = std::mem::take(&mut inner.unrecorded);
        let epoch = self.epoch;
        unrecorded
            .into_iter()
            .filter_map(|(c, u)| {
                let generation = match inner.held.contains(&c) {
                    true => inner.published(epoch, &c).generation,
                    false => u.last,
                };
                (generation != u.read).then_some(Change {
                    generation,
                    added: u.added,
                    removed: u.removed,
                    component: c,
                })
            })
            .collect()
    }

    pub(crate) async fn changed(&self) {
        self.changed.notified().await;
    }

    pub fn status(&self) -> &Arc<Status> {
        &self.status
    }

    pub(crate) fn graphs(&self) -> &Arc<graphs::Graphs> {
        &self.graphs
    }

    /// `admin.status`'s control lines: the link counts, then the graph lines.
    pub fn control_view(&self) -> Vec<String> {
        let mut lines = self.status.view();
        lines.extend(self.graphs.view());
        lines
    }

    /// What a request from `agent` other than its poll, on a connection opened at `opened`,
    /// acts under: a stop of the whole site or agent it acknowledged by then while that stop is
    /// still in force, else the acknowledged run of the task it cites, unless that task's
    /// record, or a cut of it not yet applied, is now at a higher run. A request on a connection
    /// opened before the acknowledgement acts under none, and is refused as any other.
    pub fn acted_under(
        &self,
        agent: &AgentId,
        cited: Option<TaskId>,
        current_run: Option<u64>,
        opened: Instant,
    ) -> Option<AgentResource> {
        let inner = self.lock();
        let acked = inner.acked.get(agent)?;
        let by_then = |at: &Instant| *at <= opened;
        if acked.site.as_ref().is_some_and(by_then) {
            return Some(AgentResource::Site);
        }
        if acked.agent.as_ref().is_some_and(by_then) {
            return Some(AgentResource::Agent);
        }
        let cited = cited?;
        let run = &acked
            .runs
            .iter()
            .find(|r| r.run.task == cited && by_then(&r.at))?
            .run;
        let cut = inner.cuts.get(&cited).map(|c| c.run.run);
        match current_run.max(cut) {
            Some(later) if later > run.run => None,
            Some(_) | None => Some(AgentResource::Task(*run)),
        }
    }

    /// Drops each acknowledged run whose task is now at a later run.
    pub(crate) fn drop_superseded(&self, current_run: impl Fn(&TaskId) -> Option<u64>) {
        {
            let mut inner = self.lock();
            let mut dropped = false;
            for acked in inner.acked.values_mut() {
                let before = acked.runs.len();
                acked
                    .runs
                    .retain(|r| current_run(&r.run.task).is_none_or(|now| now <= r.run.run));
                dropped |= acked.runs.len() != before;
            }
            if !dropped {
                return;
            }
            inner.changed();
        }
        self.unsaved.notify_one();
    }

    /// Moves back by `by` when this run told `agent` of each of its task runs and of its
    /// containment.
    #[cfg(test)]
    pub(crate) fn told_earlier(&self, agent: &AgentId, by: Duration) {
        let mut inner = self.lock();
        let back = |at: &mut Instant| *at = at.checked_sub(by).expect("a clock past `by`");
        if let Some(acked) = inner.acked.get_mut(agent) {
            acked.told.values_mut().for_each(back);
        }
        if let Some(at) = inner
            .contained
            .get_mut(agent)
            .and_then(|k| k.issued.as_mut())
        {
            back(at);
        }
    }

    #[cfg(test)]
    pub(crate) fn owes(&self, c: &Component) -> bool {
        let inner = self.lock();
        inner.cuts.values().any(|cut| cut.owed.contains(c))
            || inner.backlog.0.iter().any(|(b, _)| b == c)
    }

    #[cfg(test)]
    pub(crate) fn published_for_test(&self) -> BTreeSet<Component> {
        let inner = self.lock();
        inner
            .published
            .keys()
            .chain(inner.stored.keys())
            .cloned()
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn held(&self) -> BTreeSet<Component> {
        self.lock().held.clone()
    }

    #[cfg(test)]
    pub(crate) fn owed_of(&self, task: &TaskId) -> Option<BTreeSet<Component>> {
        self.lock().cuts.get(task).map(|c| c.owed.clone())
    }

    pub fn kernel(&self) -> watch::Receiver<Arc<Vec<Resource>>> {
        self.kernel.subscribe()
    }

    /// `facts`, with the site stopped too while a test has injected it.
    fn injected(&self, facts: &StopFacts) -> StopFacts {
        let site = self.site.load(std::sync::atomic::Ordering::SeqCst);
        StopFacts {
            site: facts.site || site,
            ..facts.clone()
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn inject_site(&self, on: bool) {
        self.site.store(on, std::sync::atomic::Ordering::SeqCst);
        self.wake.notify_one();
    }

    /// Commits what the control layer holds that is not yet saved; what fails stays unsaved
    /// for the next call.
    pub fn save(&self) -> Result<(), StoreError> {
        self.store.commit()
    }

    /// The refresher: a pass on every stop, every retirement and every poll period; the
    /// writes run beside it, so a stalled disk never delays a publish.
    pub async fn run(self: Arc<Self>, tasks: Arc<TaskStore>, view: Arc<dyn EnrollmentView>) {
        let _saver = maknae_launch_gate::AbortOnDrop::spawn(Arc::clone(&self).save_loop());
        let mut stops = tasks.stops();
        let mut tick = tokio::time::interval(maknae_proto::CONTROL_POLL_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            self.refresh(&tasks, &*view);
            tokio::select! {
                changed = stops.changed() => if changed.is_err() { break },
                _ = self.wake.notified() => {}
                _ = tick.tick() => {}
            }
        }
    }

    async fn save_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(maknae_proto::CONTROL_POLL_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut retry: Option<Duration> = None;
        loop {
            match retry {
                None => tokio::select! {
                    _ = self.unsaved.notified() => {}
                    _ = tick.tick() => {}
                },
                Some(wait) => tokio::time::sleep(wait).await,
            }
            let me = Arc::clone(&self);
            let saved = tokio::task::spawn_blocking(move || me.save()).await;
            let failed = match saved {
                Ok(Ok(())) => {
                    retry = None;
                    continue;
                }
                Ok(Err(e)) => {
                    format!("maknaed: control state not committed, retried with backoff: {e}")
                }
                Err(e) => format!("maknaed: control state commit did not finish: {e}"),
            };
            if retry.is_none() {
                crate::run::journal(failed);
            }
            retry = Some(retry_after(retry));
        }
    }
}

pub(crate) fn ring(tasks: &TaskStore, changes: &[Change]) {
    for change in changes {
        if let Component::Agent { agent, uid } = &change.component {
            tasks.ring(agent, *uid);
        }
    }
}

impl CutLog for Desired {
    fn store(&self, cuts: &[NewCut]) -> Result<(), StoreError> {
        {
            let mut inner = self.lock();
            for cut in cuts {
                inner.insert(cut);
            }
        }
        self.store.commit()
    }

    /// A report is taken only while its run works, so every stop of `task` that `agent`
    /// acknowledged was of an earlier run.
    fn reported(&self, agent: &AgentId, task: TaskId) {
        {
            let mut inner = self.lock();
            let Some(acked) = inner.acked.get_mut(agent) else {
                return;
            };
            let before = acked.runs.len();
            acked.runs.retain(|r| r.run.task != task);
            if acked.runs.len() == before {
                return;
            }
            inner.changed();
        }
        self.unsaved.notify_one();
    }

    fn stops_person(&self, uid: u32, since: u64) -> bool {
        self.lock()
            .work
            .get(&uid)
            .is_some_and(|e| since <= e.through)
    }

    fn stop_person(
        &self,
        tasks: &TaskStore,
        view: &dyn EnrollmentView,
        uid: u32,
        cuts: &[NewCut],
        life: Duration,
        by: Initiator,
    ) -> PersonStop {
        Desired::stop_person(self, tasks, view, uid, cuts, life, by, &wall_ms)
    }
}

impl ControlSource for Desired {
    fn layer(&self) -> Option<Unsaved> {
        let inner = self.lock();
        if inner.version <= inner.saved {
            return None;
        }
        let loaded = Loaded {
            components: inner
                .published
                .iter()
                .map(|(c, p)| {
                    let contained_since = match c {
                        Component::Agent { agent, .. } => inner
                            .contained
                            .get(agent)
                            .map(|k| k.since)
                            .or_else(|| inner.contained_stored.get(agent).copied()),
                        Component::Helper { .. }
                        | Component::Runner(_)
                        | Component::PersonHelper(_)
                        | Component::Egress
                        | Component::Proxy => None,
                    };
                    let stored = store::Stored {
                        generation: p.generation,
                        content: p.content.clone(),
                        contained_since,
                    };
                    (c.clone(), stored)
                })
                .collect(),
            cuts: inner.cuts.clone(),
            backlog: inner.backlog.clone(),
            ordinal: inner.ordinal,
            generations: inner.generations,
            held: inner.held.clone(),
            work: inner.work.clone(),
            acked: inner
                .acked
                .iter()
                .map(|(a, acked)| {
                    let runs = acked.runs.iter().map(|r| store::StoredRun {
                        run: r.run,
                        seq: r.seq,
                        order: r.order.clone(),
                        cause: r.cause,
                        held_for: r.held_for.clone(),
                    });
                    (a.clone(), runs.collect())
                })
                .collect(),
            notices: inner.notices.clone(),
            incidents: inner.incidents.clone(),
            revoked: inner.revoked.clone(),
            issued: self.leaves.issued(),
            revision: inner.since,
        };
        Some(Unsaved {
            layer: store::layer_of(&loaded),
            version: inner.version,
            by: match inner.person {
                Some(_) => Initiator::Person,
                None => Initiator::Kernel,
            },
        })
    }

    fn saved(&self, version: u64, revision: u64) {
        let mut inner = self.lock();
        inner.saved = inner.saved.max(version);
        if inner.work_version <= version {
            inner.since = inner.since.max(revision);
        }
        if inner.person.is_some_and(|p| p <= version) {
            inner.person = None;
        }
    }
}

/// A person's stop of their work stamped at or before `through`, held until every component in
/// `owed` has applied it and `retire_at`, in unix milliseconds, has passed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonEntry {
    pub through: u64,
    pub retire_at: u64,
    pub owed: BTreeSet<Component>,
}

/// What [`Desired::stop_person`] did: the revision it stops through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonStop {
    pub through: u64,
}

/// Unix milliseconds by the wall clock.
pub(crate) fn wall_ms() -> u64 {
    maknae_io::now_since_epoch().map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Keeps a reload's removed agents stopped whole; dropped once it has installed.
pub(crate) struct Removing(Arc<Desired>);

impl Drop for Removing {
    fn drop(&mut self) {
        self.0.lock().removing.clear();
    }
}

#[cfg(test)]
mod tests;
