//! The control state as the kernel graph's control layer holds it: each component's generation
//! and the content last published to it, the cuts, the backlog, the ordinal and the components
//! held (ADR-0029, ADR-0041 statement 10).
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Weak;

use maknae_config::AgentId;
use maknae_graph::control::{
    AckedEntry, Cause, ComponentState, ControlLayer, CutEntry, IncidentEntry, Issued, NoticeEntry,
    PersonStop, Revoked,
};
use maknae_proto::desired::{AgentResource, Resource, TaskRun};
use maknae_proto::{TaskClose, TaskId};
use maknae_vault::{Audience, PlaneSubject};

use super::notice::{Incident, Notice};
use super::project::Projection;
use super::{resource_name, Backlog, Component, Cut, Order, PersonEntry};
use crate::task::{Contained, CutCause};
use crate::task_store::StoreError;

/// Who caused a control transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Initiator {
    Kernel,
    Person,
}

/// The layer as the source holds it, the version it was read at, and who caused what it carries.
pub(crate) struct Unsaved {
    pub(crate) layer: ControlLayer,
    pub(crate) version: u64,
    pub(crate) by: Initiator,
}

pub(crate) trait ControlSource: Send + Sync {
    /// `None` when every change it holds is saved.
    fn layer(&self) -> Option<Unsaved>;
    /// What was read at `version` is durable in the store at `revision`.
    fn saved(&self, version: u64, revision: u64);
}

pub(crate) trait ControlStore: Send + Sync {
    fn load(&self) -> Result<Loaded, StoreError>;
    fn serve(&self, source: Weak<dyn ControlSource>);
    /// Returns once a commit taken after the call has saved what the source held.
    fn commit(&self) -> Result<(), StoreError>;
}

/// A component's generation and the content last published to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stored {
    pub(crate) generation: u64,
    pub(crate) content: Projection,
    /// On an agent's own component: since when the agent is contained, in unix seconds.
    pub(crate) contained_since: Option<u64>,
}

/// An acknowledged run, with its cut's order, cause and who it is held for when the kernel held
/// that cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredRun {
    pub(crate) run: TaskRun,
    pub(crate) seq: u64,
    pub(crate) order: Option<Order>,
    pub(crate) cause: Option<CutCause>,
    pub(crate) held_for: Option<String>,
}

/// Everything at rest, read once at open.
#[derive(Debug, Default)]
pub(crate) struct Loaded {
    pub(crate) components: BTreeMap<Component, Stored>,
    pub(crate) cuts: BTreeMap<TaskId, Cut>,
    pub(crate) backlog: Backlog,
    pub(crate) ordinal: u64,
    pub(crate) generations: u64,
    pub(crate) held: BTreeSet<Component>,
    pub(crate) work: BTreeMap<u32, PersonEntry>,
    pub(crate) acked: BTreeMap<AgentId, Vec<StoredRun>>,
    pub(crate) notices: BTreeMap<u64, Notice>,
    pub(crate) incidents: BTreeMap<u64, Incident>,
    pub(crate) revoked: BTreeMap<Vec<u8>, Revoked>,
    /// The unexpired leaves issued to agents and their helpers, by serial.
    pub(crate) issued: BTreeMap<Vec<u8>, Issued>,
    /// The store's revision at open; not part of the layer.
    pub(crate) revision: u64,
}

pub(crate) fn cause_of(c: CutCause) -> Cause {
    match c {
        CutCause::Close(TaskClose::Stopped) => Cause::CloseStopped,
        CutCause::Close(TaskClose::Dropped) => Cause::CloseDropped,
        CutCause::Close(TaskClose::AgentGone) => Cause::CloseAgentGone,
        CutCause::Close(TaskClose::AgentLost) => Cause::CloseAgentLost,
        CutCause::Close(TaskClose::Withdrawn) => Cause::CloseWithdrawn,
        CutCause::Close(TaskClose::ParentEnded) => Cause::CloseParentEnded,
        CutCause::Hold(Contained::Tasker) => Cause::HoldTasker,
        CutCause::Hold(Contained::Root) => Cause::HoldRoot,
        CutCause::Hold(Contained::Agent) => Cause::HoldAgent,
    }
}

pub(crate) fn cut_cause(c: Cause) -> CutCause {
    match c {
        Cause::CloseStopped => CutCause::Close(TaskClose::Stopped),
        Cause::CloseDropped => CutCause::Close(TaskClose::Dropped),
        Cause::CloseAgentGone => CutCause::Close(TaskClose::AgentGone),
        Cause::CloseAgentLost => CutCause::Close(TaskClose::AgentLost),
        Cause::CloseWithdrawn => CutCause::Close(TaskClose::Withdrawn),
        Cause::CloseParentEnded => CutCause::Close(TaskClose::ParentEnded),
        Cause::HoldTasker => CutCause::Hold(Contained::Tasker),
        Cause::HoldRoot => CutCause::Hold(Contained::Root),
        Cause::HoldAgent => CutCause::Hold(Contained::Agent),
    }
}

fn agent(raw: &str) -> Result<AgentId, String> {
    AgentId::parse(raw).map_err(|e| e.to_string())
}

fn number(raw: &str, of: &str) -> Result<u32, String> {
    raw.parse().map_err(|_| format!("{of} names no uid"))
}

/// The component `name` names, refused unless `Component::name` gives `name` back.
pub(crate) fn component_named(name: &str) -> Result<Component, String> {
    let agent_at = |rest: &str| {
        let (a, uid) = rest
            .rsplit_once('-')
            .ok_or_else(|| format!("component {name} names no uid"))?;
        Ok::<_, String>((agent(a)?, number(uid, name)?))
    };
    let c = if let Some(rest) = name.strip_prefix("agent-") {
        let (agent, uid) = agent_at(rest)?;
        Component::Agent { agent, uid }
    } else if let Some(rest) = name.strip_prefix("helper-") {
        let (agent, uid) = agent_at(rest)?;
        Component::Helper { agent, uid }
    } else if let Some(uid) = name.strip_prefix("person-") {
        Component::PersonHelper(number(uid, name)?)
    } else {
        match name {
            "runner-people" => Component::Runner(Audience::People),
            "runner-agents" => Component::Runner(Audience::Agents),
            "egress" => Component::Egress,
            "proxy" => Component::Proxy,
            _ => return Err(format!("{name} names no component")),
        }
    };
    match c.name() == name {
        true => Ok(c),
        false => Err(format!("{name} is not a component's own name")),
    }
}

fn agent_entry(r: &AgentResource) -> String {
    match r {
        AgentResource::Task(run) => resource_name(&Resource::Task(*run)),
        AgentResource::Agent => "agent".into(),
        AgentResource::Site => "site".into(),
    }
}

fn task_run(entry: &str) -> Option<TaskRun> {
    let (task, run) = entry.strip_prefix("task ")?.split_once(" run ")?;
    Some(TaskRun {
        task: task.parse().ok()?,
        run: run.parse().ok()?,
    })
}

fn agent_resource(entry: &str) -> Option<AgentResource> {
    match entry {
        "agent" => Some(AgentResource::Agent),
        "site" => Some(AgentResource::Site),
        _ => task_run(entry).map(AgentResource::Task),
    }
}

fn member_resource(entry: &str) -> Result<Option<Resource>, String> {
    if let Some(a) = entry.strip_prefix("agent ") {
        return Ok(Some(Resource::Agent(agent(a)?.as_str().to_owned())));
    }
    if let Some(rest) = entry.strip_prefix("user ") {
        return Ok(match rest.split_once(" through ") {
            Some((uid, through)) => uid
                .parse()
                .ok()
                .zip(through.parse().ok())
                .map(|(uid, through)| Resource::UserWork { uid, through }),
            None => rest.parse().ok().map(Resource::User),
        });
    }
    Ok(match entry {
        "site" => Some(Resource::Site),
        _ => task_run(entry).map(Resource::Task),
    })
}

fn entries(content: &Projection) -> BTreeSet<String> {
    match content {
        Projection::Agent(set) => set.iter().map(agent_entry).collect(),
        Projection::Member(set) => set.iter().map(resource_name).collect(),
    }
}

/// An agent's content holds agent entries and every other component's member entries; each
/// entry must be written back as it reads.
fn projection(c: &Component, published: &BTreeSet<String>) -> Result<Projection, String> {
    let refused = |e: &str| format!("{} holds no entry {e:?}", c.name());
    match c {
        Component::Agent { .. } => published
            .iter()
            .map(|e| {
                agent_resource(e)
                    .filter(|r| agent_entry(r) == *e)
                    .ok_or_else(|| refused(e))
            })
            .collect::<Result<_, _>>()
            .map(Projection::Agent),
        Component::Helper { .. }
        | Component::Runner(_)
        | Component::PersonHelper(_)
        | Component::Egress
        | Component::Proxy => published
            .iter()
            .map(|e| {
                member_resource(e)?
                    .filter(|r| resource_name(r) == *e)
                    .ok_or_else(|| refused(e))
            })
            .collect::<Result<_, _>>()
            .map(Projection::Member),
    }
}

pub(super) fn stored_order(o: &Order) -> maknae_graph::control::Order {
    maknae_graph::control::Order {
        tasker: o.tasker.clone(),
        at: o.at,
    }
}

fn order_of(o: &maknae_graph::control::Order) -> Order {
    Order {
        tasker: o.tasker.clone(),
        at: o.at,
    }
}

fn names(of: &BTreeSet<Component>) -> BTreeSet<String> {
    of.iter().map(Component::name).collect()
}

fn components(of: &BTreeSet<String>) -> Result<BTreeSet<Component>, String> {
    of.iter().map(|n| component_named(n)).collect()
}

/// Every component held or owed anything is in the layer, at generation 0 when nothing
/// was published to it.
pub(crate) fn layer_of(loaded: &Loaded) -> ControlLayer {
    let state = |c: &Component, s: Option<&Stored>| ComponentState {
        generation: s.map_or(0, |s| s.generation),
        shared: loaded.generations,
        held: loaded.held.contains(c),
        published: s.map(|s| entries(&s.content)).unwrap_or_default(),
        contained_since: s.and_then(|s| s.contained_since),
    };
    let mut components: BTreeMap<String, ComponentState> = loaded
        .components
        .iter()
        .map(|(c, s)| (c.name(), state(c, Some(s))))
        .collect();
    let owing = loaded
        .held
        .iter()
        .chain(loaded.cuts.values().flat_map(|cut| cut.owed.iter()))
        .chain(loaded.backlog.0.iter().map(|(c, _)| c))
        .chain(loaded.work.values().flat_map(|e| e.owed.iter()));
    for c in owing {
        components.entry(c.name()).or_insert_with(|| state(c, None));
    }
    ControlLayer {
        ordinal: loaded.ordinal,
        components,
        cuts: loaded
            .cuts
            .iter()
            .map(|(task, cut)| {
                let entry = CutEntry {
                    run: cut.run.run,
                    ordinal: cut.ordinal,
                    agent: cut.agent.as_str().to_owned(),
                    cause: cause_of(cut.cause),
                    owed: names(&cut.owed),
                    order: cut.order.as_ref().map(stored_order),
                    held_for: cut.held_for.clone(),
                };
                (task.0, entry)
            })
            .collect(),
        backlog: loaded
            .backlog
            .0
            .iter()
            .map(|(c, a)| (c.name(), a.as_str().to_owned()))
            .collect(),
        person_stops: loaded
            .work
            .iter()
            .map(|(uid, e)| {
                let stop = PersonStop {
                    through: e.through,
                    retire_at: e.retire_at,
                    owed: names(&e.owed),
                };
                (*uid, stop)
            })
            .collect(),
        acked: loaded
            .acked
            .iter()
            .flat_map(|(a, runs)| {
                runs.iter().map(move |r| {
                    let entry = AckedEntry {
                        run: r.run.run,
                        seq: r.seq,
                        order: r.order.as_ref().map(stored_order),
                        cause: r.cause.map(cause_of),
                        held_for: r.held_for.clone(),
                    };
                    ((a.as_str().to_owned(), r.run.task.0), entry)
                })
            })
            .collect(),
        notices: loaded
            .notices
            .iter()
            .map(|(id, n)| {
                let entry = NoticeEntry {
                    task: n.run.task.0,
                    run: n.run.run,
                    agent: n.agent.as_str().to_owned(),
                    order: stored_order(&n.order),
                    opened: n.opened,
                    trigger: n.trigger,
                    component: n.component.clone(),
                    refused: n.refused,
                    recorded: n.recorded,
                };
                (*id, entry)
            })
            .collect(),
        incidents: loaded
            .incidents
            .values()
            .map(|i| {
                let entry = IncidentEntry {
                    id: i.id,
                    since: i.since,
                    trigger: i.trigger,
                    component: i.component.clone(),
                    task: i.task.map(|r| (r.task.0, r.run)),
                    opened: i.opened,
                    refused: i.refused,
                    session_down: i.session_down,
                    recorded: i.recorded,
                };
                ((i.agent.as_str().to_owned(), i.contained.clone()), entry)
            })
            .collect(),
        revoked: loaded.revoked.clone(),
        issued: loaded.issued.clone(),
    }
}

/// Who is contained, as a hold or an incident names it: `agent:<id>` or `uid:<n>`, each read
/// back as it was written.
fn subject(raw: &str) -> Result<String, String> {
    if let Some(a) = raw.strip_prefix("agent:") {
        agent(a)?;
    } else if let Some(uid) = raw.strip_prefix("uid:") {
        if number(uid, raw)?.to_string() != uid {
            return Err(format!("{raw} names no uid"));
        }
    } else {
        return Err(format!("{raw} names nobody contained"));
    }
    Ok(raw.to_owned())
}

fn held_for(raw: &Option<String>) -> Result<Option<String>, StoreError> {
    raw.as_deref().map(subject).transpose().map_err(refused)
}

fn within(ordinal: u64, of: &str, id: u64) -> Result<(), StoreError> {
    match id > ordinal {
        true => Err(refused(format!("{of} {id} is above the ordinal {ordinal}"))),
        false => Ok(()),
    }
}

fn refused(why: String) -> StoreError {
    StoreError::Io(format!("the control layer cannot be read: {why}"))
}

/// Every name in `layer` is parsed, or the open is refused.
pub(crate) fn loaded(layer: &ControlLayer) -> Result<Loaded, StoreError> {
    let mut loaded = Loaded {
        ordinal: layer.ordinal,
        revoked: layer.revoked.clone(),
        issued: layer.issued.clone(),
        ..Loaded::default()
    };
    for issued in layer.issued.values() {
        match PlaneSubject::from_identity_name(&issued.name) {
            Some(PlaneSubject::Agent(_) | PlaneSubject::Helper(_)) => {}
            Some(PlaneSubject::Fixed(_)) | None => {
                return Err(refused(format!(
                    "a leaf is issued to {}, which is no agent's or helper's name",
                    issued.name
                )))
            }
        }
    }
    for (name, s) in &layer.components {
        let c = component_named(name).map_err(refused)?;
        let content = projection(&c, &s.published).map_err(refused)?;
        loaded.generations = loaded.generations.max(s.shared);
        if s.held {
            loaded.held.insert(c.clone());
        }
        let contained_since = match (&c, s.contained_since) {
            (Component::Agent { .. }, since) | (_, since @ None) => since,
            (_, Some(_)) => {
                return Err(refused(format!("{name} is not an agent's own component")));
            }
        };
        match (s.generation, s.published.is_empty()) {
            (0, true) => {}
            (0, false) => return Err(refused(format!("{name} publishes at generation 0"))),
            (generation, _) => {
                loaded.components.insert(
                    c,
                    Stored {
                        generation,
                        content,
                        contained_since,
                    },
                );
            }
        }
    }
    for (task, e) in &layer.cuts {
        let run = TaskRun {
            task: TaskId(*task),
            run: e.run,
        };
        let cut = Cut {
            ordinal: e.ordinal,
            run,
            agent: agent(&e.agent).map_err(refused)?,
            cause: cut_cause(e.cause),
            owed: components(&e.owed).map_err(refused)?,
            order: e.order.as_ref().map(order_of),
            held_for: held_for(&e.held_for)?,
            told: BTreeMap::new(),
        };
        loaded.cuts.insert(run.task, cut);
    }
    for (c, a) in &layer.backlog {
        let entry = (
            component_named(c).map_err(refused)?,
            agent(a).map_err(refused)?,
        );
        loaded.backlog.0.insert(entry);
    }
    for (uid, p) in &layer.person_stops {
        let entry = PersonEntry {
            through: p.through,
            retire_at: p.retire_at,
            owed: components(&p.owed).map_err(refused)?,
        };
        loaded.work.insert(*uid, entry);
    }
    for ((a, task), e) in &layer.acked {
        let run = TaskRun {
            task: TaskId(*task),
            run: e.run,
        };
        let entry = StoredRun {
            run,
            seq: e.seq,
            order: e.order.as_ref().map(order_of),
            cause: e.cause.map(cut_cause),
            held_for: held_for(&e.held_for)?,
        };
        loaded
            .acked
            .entry(agent(a).map_err(refused)?)
            .or_default()
            .push(entry);
    }
    for runs in loaded.acked.values_mut() {
        runs.sort_by_key(|r| r.seq);
    }
    for (id, e) in &layer.notices {
        within(layer.ordinal, "notice", *id)?;
        let notice = Notice {
            id: *id,
            run: TaskRun {
                task: TaskId(e.task),
                run: e.run,
            },
            agent: agent(&e.agent).map_err(refused)?,
            order: order_of(&e.order),
            opened: e.opened,
            trigger: e.trigger,
            component: e.component.clone(),
            refused: e.refused,
            recorded: e.recorded,
        };
        if let Some(c) = &e.component {
            component_named(c).map_err(refused)?;
        }
        loaded.notices.insert(*id, notice);
    }
    for ((a, contained), e) in &layer.incidents {
        within(layer.ordinal, "incident", e.id)?;
        if let Some(c) = &e.component {
            component_named(c).map_err(refused)?;
        }
        let incident = Incident {
            id: e.id,
            agent: agent(a).map_err(refused)?,
            contained: subject(contained).map_err(refused)?,
            since: e.since,
            trigger: e.trigger,
            component: e.component.clone(),
            task: e.task.map(|(task, run)| TaskRun {
                task: TaskId(task),
                run,
            }),
            opened: e.opened,
            refused: e.refused,
            session_down: e.session_down,
            recorded: e.recorded,
        };
        loaded.incidents.insert(e.id, incident);
    }
    Ok(loaded)
}

/// A control store in memory for tests: commits run on the caller's thread, one at a time.
#[cfg(any(test, feature = "hermetic-test-seam"))]
#[derive(Clone, Default)]
pub struct MemControl(std::sync::Arc<MemInner>);

#[cfg(any(test, feature = "hermetic-test-seam"))]
#[derive(Default)]
pub struct MemInner {
    layer: std::sync::Mutex<ControlLayer>,
    source: std::sync::Mutex<Option<Weak<dyn ControlSource>>>,
    fail: std::sync::Mutex<Option<StoreError>>,
    held: std::sync::Mutex<bool>,
    released: std::sync::Condvar,
    stalls: std::sync::atomic::AtomicUsize,
    commits: std::sync::Mutex<Vec<Initiator>>,
    attempts: std::sync::Mutex<Vec<tokio::time::Instant>>,
    writing: std::sync::Mutex<()>,
    revision: std::sync::atomic::AtomicU64,
}

#[cfg(any(test, feature = "hermetic-test-seam"))]
fn locked<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(any(test, feature = "hermetic-test-seam"))]
const MEM_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

#[cfg(any(test, feature = "hermetic-test-seam"))]
impl MemControl {
    pub fn with_layer(layer: ControlLayer) -> MemControl {
        let m = MemControl::default();
        *locked(&m.0.layer) = layer;
        m
    }

    pub fn layer(&self) -> ControlLayer {
        locked(&self.0.layer).clone()
    }

    /// Each commit after this is refused with `fail` until it is `None` again.
    pub fn fail(&self, fail: Option<StoreError>) {
        *locked(&self.0.fail) = fail;
    }

    /// While held, a commit waits after reading its source and before it stores.
    pub fn hold(&self, on: bool) {
        *locked(&self.0.held) = on;
        self.0.released.notify_all();
    }

    /// Returns once `n` commits have waited on the hold.
    pub fn await_stalls(&self, n: usize) {
        let until = std::time::Instant::now() + MEM_WAIT;
        while self.0.stalls.load(std::sync::atomic::Ordering::SeqCst) < n {
            assert!(std::time::Instant::now() < until, "no commit stalled");
            std::thread::yield_now();
        }
    }

    /// The revision of the last commit stored, as a graph store counts it.
    pub fn revision(&self) -> u64 {
        self.0.revision.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The initiator of each transition stored, in order.
    pub fn commits(&self) -> Vec<Initiator> {
        locked(&self.0.commits).clone()
    }

    /// When each commit was asked for, in order.
    pub fn attempts(&self) -> Vec<tokio::time::Instant> {
        locked(&self.0.attempts).clone()
    }
}

#[cfg(any(test, feature = "hermetic-test-seam"))]
impl ControlStore for MemControl {
    fn load(&self) -> Result<Loaded, StoreError> {
        Ok(Loaded {
            revision: self.revision(),
            ..loaded(&self.layer())?
        })
    }

    fn serve(&self, source: Weak<dyn ControlSource>) {
        *locked(&self.0.source) = Some(source);
    }

    fn commit(&self) -> Result<(), StoreError> {
        let _one = locked(&self.0.writing);
        locked(&self.0.attempts).push(tokio::time::Instant::now());
        let source = locked(&self.0.source).as_ref().and_then(Weak::upgrade);
        let source = source.ok_or_else(|| StoreError::Io("the control state is gone".into()))?;
        let Some(unsaved) = source.layer() else {
            return Ok(());
        };
        let mut held = locked(&self.0.held);
        if *held {
            self.0
                .stalls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            held = self
                .0
                .released
                .wait_timeout_while(held, MEM_WAIT, |h| *h)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        drop(held);
        if let Some(e) = locked(&self.0.fail).clone() {
            return Err(e);
        }
        *locked(&self.0.layer) = unsaved.layer;
        locked(&self.0.commits).push(unsaved.by);
        let revision = 1 + self
            .0
            .revision
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        source.saved(unsaved.version, revision);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_AGENT: &str = "Not An Agent";

    fn every_component() -> [Component; 7] {
        [
            Component::agent_named("hobi"),
            Component::helper_named("hobi"),
            Component::Runner(Audience::People),
            Component::Runner(Audience::Agents),
            Component::PersonHelper(1000),
            Component::Egress,
            Component::Proxy,
        ]
    }

    #[test]
    fn every_cut_cause_maps_to_its_own_stored_cause_and_back() {
        let causes = [
            TaskClose::Stopped,
            TaskClose::Dropped,
            TaskClose::AgentGone,
            TaskClose::AgentLost,
            TaskClose::Withdrawn,
            TaskClose::ParentEnded,
        ]
        .map(CutCause::Close)
        .into_iter()
        .chain([Contained::Tasker, Contained::Root, Contained::Agent].map(CutCause::Hold));
        let stored: BTreeSet<Cause> = causes
            .map(|c| {
                assert_eq!(cut_cause(cause_of(c)), c);
                cause_of(c)
            })
            .collect();
        assert_eq!(stored, Cause::ALL.into_iter().collect());
    }

    #[test]
    fn every_component_name_parses_back_and_no_other_does() {
        let dashed = Component::Agent {
            agent: AgentId::parse("a-b.c").unwrap(),
            uid: 7,
        };
        for c in every_component().into_iter().chain([dashed]) {
            assert_eq!(component_named(&c.name()), Ok(c));
        }
        for bad in [
            "agent-hobi",
            "agent-hobi-",
            "agent-hobi-07",
            "helper--1",
            "person-x",
            "person-01",
            "runner-nobody",
            "Egress",
            "",
        ] {
            assert!(component_named(bad).is_err(), "{bad:?}");
        }
        let why = AgentId::parse(NO_AGENT).unwrap_err().to_string();
        let said = component_named(&format!("agent-{NO_AGENT}-1")).unwrap_err();
        assert!(said.contains(&why), "{said}");
    }

    fn run(n: u8, r: u64) -> TaskRun {
        TaskRun {
            task: TaskId([n; 16]),
            run: r,
        }
    }

    fn order() -> Order {
        Order {
            tasker: "agent:jin".into(),
            at: 1_767_000_000,
        }
    }

    fn full() -> Loaded {
        let all: BTreeSet<Component> = every_component().into();
        let hobi = AgentId::parse("hobi").unwrap();
        let components = every_component()
            .into_iter()
            .enumerate()
            .map(|(i, c)| {
                let content = match &c {
                    Component::Agent { .. } => Projection::Agent(
                        [
                            AgentResource::Task(run(1, 2)),
                            AgentResource::Agent,
                            AgentResource::Site,
                        ]
                        .into(),
                    ),
                    _ => Projection::Member(
                        [
                            Resource::Task(run(1, 2)),
                            Resource::Agent("hobi".into()),
                            Resource::User(u32::MAX),
                            Resource::UserWork {
                                uid: u32::MAX,
                                through: u64::MAX,
                            },
                            Resource::Site,
                        ]
                        .into(),
                    ),
                };
                let contained_since = match &c {
                    Component::Agent { .. } => Some(1_767_000_050),
                    _ => None,
                };
                let stored = Stored {
                    generation: 3 + i as u64,
                    content,
                    contained_since,
                };
                (c, stored)
            })
            .collect();
        Loaded {
            components,
            cuts: [
                (
                    run(1, 2).task,
                    Cut {
                        ordinal: 4,
                        run: run(1, 2),
                        agent: hobi.clone(),
                        cause: CutCause::Hold(Contained::Root),
                        owed: all.clone(),
                        order: Some(order()),
                        held_for: Some("uid:1000".into()),
                        told: Default::default(),
                    },
                ),
                (
                    run(2, 5).task,
                    Cut {
                        ordinal: 3,
                        run: run(2, 5),
                        agent: hobi.clone(),
                        cause: CutCause::Close(TaskClose::AgentLost),
                        owed: BTreeSet::new(),
                        order: None,
                        held_for: None,
                        told: Default::default(),
                    },
                ),
            ]
            .into(),
            backlog: Backlog([(Component::Egress, hobi.clone())].into()),
            ordinal: 9,
            generations: 11,
            revoked: [(
                vec![0x5a; 16],
                Revoked {
                    at: 1_766_000_000,
                    until: 1_767_000_000,
                },
            )]
            .into(),
            issued: [(
                vec![0x5b; 16],
                Issued {
                    name: "maknae-helper-hobi".into(),
                    until: 1_767_000_000,
                    identity: [0x5c; 32],
                },
            )]
            .into(),
            work: [(
                1000,
                PersonEntry {
                    through: 3,
                    retire_at: 86_400_000,
                    owed: [Component::PersonHelper(1000), Component::Proxy].into(),
                },
            )]
            .into(),
            held: all,
            acked: [(
                hobi,
                vec![
                    StoredRun {
                        run: run(4, 1),
                        seq: 5,
                        order: None,
                        cause: Some(CutCause::Close(TaskClose::AgentLost)),
                        held_for: None,
                    },
                    StoredRun {
                        run: run(1, 2),
                        seq: 7,
                        order: Some(order()),
                        cause: Some(CutCause::Hold(Contained::Root)),
                        held_for: Some("uid:1000".into()),
                    },
                    StoredRun {
                        run: run(3, 1),
                        seq: 9,
                        order: None,
                        cause: None,
                        held_for: None,
                    },
                ],
            )]
            .into(),
            notices: [
                Notice {
                    id: 2,
                    run: run(1, 2),
                    agent: AgentId::parse("hobi").unwrap(),
                    order: order(),
                    opened: 1_767_000_100,
                    trigger: maknae_graph::control::Trigger::Acted,
                    component: None,
                    refused: u64::MAX,
                    recorded: true,
                },
                Notice {
                    id: 9,
                    run: run(5, 1),
                    agent: AgentId::parse("jin").unwrap(),
                    order: order(),
                    opened: 0,
                    trigger: maknae_graph::control::Trigger::StillRunning,
                    component: Some("egress".into()),
                    refused: 0,
                    recorded: false,
                },
            ]
            .map(|n| (n.id, n))
            .into(),
            incidents: [
                Incident {
                    id: 5,
                    agent: AgentId::parse("hobi").unwrap(),
                    contained: "uid:1000".into(),
                    since: 1_767_000_000,
                    trigger: maknae_graph::control::Trigger::StillRunning,
                    component: Some("runner-agents".into()),
                    task: Some(run(1, 2)),
                    opened: 1_767_000_200,
                    refused: 0,
                    session_down: false,
                    recorded: false,
                },
                Incident {
                    id: 7,
                    agent: AgentId::parse("jin").unwrap(),
                    contained: "agent:jin".into(),
                    since: 1_767_000_050,
                    trigger: maknae_graph::control::Trigger::Unacknowledged,
                    component: None,
                    task: None,
                    opened: 1_767_000_300,
                    refused: u64::MAX,
                    session_down: true,
                    recorded: true,
                },
            ]
            .map(|n| (n.id, n))
            .into(),
            revision: 0,
        }
    }

    fn same(a: &Loaded, b: &Loaded) {
        assert_eq!(
            (
                &a.components,
                &a.cuts,
                &a.backlog,
                a.ordinal,
                a.generations,
                &a.held,
                &a.work,
                &a.acked,
                &a.notices,
                &a.incidents,
                &a.revoked,
                &a.issued
            ),
            (
                &b.components,
                &b.cuts,
                &b.backlog,
                b.ordinal,
                b.generations,
                &b.held,
                &b.work,
                &b.acked,
                &b.notices,
                &b.incidents,
                &b.revoked,
                &b.issued
            )
        );
    }

    #[test]
    fn a_loaded_state_round_trips_through_the_control_layer() {
        let l = full();
        let layer = layer_of(&l);
        assert!(layer.components.values().all(|s| s.shared == 11));
        same(&loaded(&layer).unwrap(), &l);
        same(
            &loaded(&ControlLayer::default()).unwrap(),
            &Loaded::default(),
        );
    }

    #[test]
    fn a_component_held_or_owed_with_nothing_published_is_in_the_layer_at_generation_0() {
        let mut l = full();
        l.components.clear();
        let layer = layer_of(&l);
        assert_eq!(layer.components.len(), every_component().len());
        for (name, s) in &layer.components {
            assert_eq!(
                (s.generation, s.held, s.published.is_empty()),
                (0, true, true),
                "{name}"
            );
        }
        same(&loaded(&layer).unwrap(), &l);
        l.held.clear();
        let layer = layer_of(&l);
        assert_eq!(layer.components.len(), every_component().len());
        assert!(layer.components.values().all(|s| !s.held));
    }

    #[test]
    fn a_component_that_publishes_at_generation_0_is_refused() {
        let mut l = layer_of(&full());
        let egress = l.components.get_mut("egress").unwrap();
        assert!(egress.generation > 0 && !egress.published.is_empty());
        egress.generation = 0;
        let said = loaded(&l).unwrap_err().to_string();
        assert_eq!(
            said,
            "the control layer cannot be read: egress publishes at generation 0"
        );
    }

    type Edit<'a> = dyn Fn(&mut ControlLayer) + 'a;

    #[test]
    fn a_layer_naming_no_real_agent_component_or_entry_is_refused() {
        let good = layer_of(&full());
        let why = AgentId::parse(NO_AGENT).unwrap_err().to_string();
        let empty = AgentId::parse("").unwrap_err().to_string();
        let task = run(1, 2).task.0;
        let edits: [(&Edit<'_>, &str); 24] = [
            (
                &|l| l.cuts.get_mut(&task).unwrap().agent = NO_AGENT.into(),
                &why,
            ),
            (
                &|l| {
                    l.cuts
                        .get_mut(&task)
                        .unwrap()
                        .owed
                        .insert(format!("helper-{NO_AGENT}-7"));
                },
                &why,
            ),
            (
                &|l| {
                    l.backlog.insert(("egress".into(), NO_AGENT.into()));
                },
                &why,
            ),
            (
                &|l| {
                    let entry = l.acked.pop_first().unwrap().1;
                    l.acked.insert((NO_AGENT.into(), task), entry);
                },
                &why,
            ),
            (
                &|l| l.notices.get_mut(&9).unwrap().agent = NO_AGENT.into(),
                &why,
            ),
            (
                &|l| {
                    l.backlog.insert(("nobody".into(), "hobi".into()));
                },
                "nobody names no component",
            ),
            (
                &|l| l.notices.get_mut(&9).unwrap().component = Some("nobody".into()),
                "nobody names no component",
            ),
            (
                &|l| {
                    let n = l.notices.pop_last().unwrap().1;
                    l.notices.insert(10, n);
                },
                "notice 10 is above the ordinal 9",
            ),
            (
                &|l| {
                    let (_, e) = l.incidents.pop_first().unwrap();
                    l.incidents.insert((NO_AGENT.into(), "uid:1000".into()), e);
                },
                &why,
            ),
            (
                &|l| {
                    let (_, e) = l.incidents.pop_first().unwrap();
                    l.incidents
                        .insert(("hobi".into(), format!("agent:{NO_AGENT}")), e);
                },
                &why,
            ),
            (
                &|l| {
                    let (_, e) = l.incidents.pop_first().unwrap();
                    l.incidents.insert(("hobi".into(), "uid:07".into()), e);
                },
                "uid:07 names no uid",
            ),
            (
                &|l| {
                    let (_, e) = l.incidents.pop_first().unwrap();
                    l.incidents.insert(("hobi".into(), "hobi".into()), e);
                },
                "hobi names nobody contained",
            ),
            (
                &|l| {
                    let (_, e) = l.incidents.pop_first().unwrap();
                    l.incidents.insert(("hobi".into(), "remote:x".into()), e);
                },
                "remote:x names nobody contained",
            ),
            (
                &|l| {
                    let e = l.incidents.values_mut().next().unwrap();
                    e.component = Some("nobody".into());
                },
                "nobody names no component",
            ),
            (
                &|l| l.incidents.values_mut().next().unwrap().id = 10,
                "incident 10 is above the ordinal 9",
            ),
            (
                &|l| l.cuts.get_mut(&task).unwrap().held_for = Some("uid:x".into()),
                "uid:x names no uid",
            ),
            (
                &|l| l.cuts.get_mut(&task).unwrap().held_for = Some("agent:".into()),
                &empty,
            ),
            (
                &|l| {
                    let e = l.acked.values_mut().next().unwrap();
                    e.held_for = Some("uid:1000 ".into());
                },
                "uid:1000  names no uid",
            ),
            (
                &|l| {
                    let s = l.components.get_mut("egress").unwrap();
                    s.contained_since = Some(1);
                },
                "egress is not an agent's own component",
            ),
            (
                &|l| {
                    let s = l.components.get_mut("helper-hobi-2001").unwrap();
                    s.contained_since = Some(1);
                },
                "helper-hobi-2001 is not an agent's own component",
            ),
            (
                &|l| {
                    l.components
                        .insert(format!("agent-{NO_AGENT}-7"), ComponentState::default());
                },
                &why,
            ),
            (
                &|l| {
                    let s = l.components.get_mut("egress").unwrap();
                    s.published.insert(format!("agent {NO_AGENT}"));
                },
                &why,
            ),
            (
                &|l| {
                    let s = l.components.get_mut("agent-hobi-2001").unwrap();
                    s.published.insert("user 7".into());
                },
                "agent-hobi-2001 holds no entry \"user 7\"",
            ),
            (
                &|l| {
                    let s = l.components.get_mut("proxy").unwrap();
                    s.published.insert("user 07".into());
                },
                "proxy holds no entry \"user 07\"",
            ),
        ];
        for (n, (edit, want)) in edits.into_iter().enumerate() {
            let mut l = good.clone();
            edit(&mut l);
            let said = loaded(&l).unwrap_err().to_string();
            assert!(
                said.starts_with("the control layer cannot be read: "),
                "{said}"
            );
            assert!(said.contains(want), "case {n}: {said}");
        }
        for bad in ["task 01 run 2", "agent x", "Site", "task  run 1"] {
            let mut l = good.clone();
            let s = l.components.get_mut("agent-hobi-2001").unwrap();
            s.published.insert(bad.into());
            assert!(loaded(&l).is_err(), "{bad}");
        }
    }
}
