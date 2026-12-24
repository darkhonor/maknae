//! Each enrolled agent's own session in the desired state: linked while it is enrolled,
//! owed the cuts routed to it, rung when its state changes, and what it acknowledged.
use super::cuts::{apply_all, control, over_control, run, three, working_task};
use super::*;
use crate::desired::{Component, Desired, ACKED_RUNS_MAX};
use crate::enrollment::Containing;
use crate::task_store::{ManualClock, MemTaskBlobs};
use maknae_proto::desired::{Ack, AgentResource, Applied};

fn agent(a: &str) -> Component {
    Component::Agent(id(a))
}

fn agent_state(d: &Desired, a: &str) -> BTreeSet<AgentResource> {
    d.agent(&id(a)).stopped.iter().copied().collect()
}

fn without_hobi() -> FixedEnrollment {
    view(&[("jin", JIN), ("suga", SUGA)])
}

fn contained(uids: &[u32]) -> Containing<FixedEnrollment> {
    Containing(three(), uids.iter().copied().collect())
}

/// The agent's answer for the state it was last given, applied through it, in `epoch`.
fn applied(d: &Desired, a: &str, epoch: u64) {
    apply_all(d, &agent(a), epoch);
}

fn subscribed(store: &TaskStore, a: &str, uid: u32) -> tokio::sync::watch::Receiver<u64> {
    store.subscribe(&id(a), uid, &three()).unwrap()
}

fn follow(d: &Arc<Desired>, store: &Arc<TaskStore>, v: impl EnrollmentView + 'static) {
    crate::desired::follow_once(d, store, Arc::new(v));
}

/// As `follow`, with egress a linked member, as these tests held it before following.
fn follow_with_egress(d: &Arc<Desired>, store: &Arc<TaskStore>, v: impl EnrollmentView + 'static) {
    let egress: Arc<dyn crate::desired::link::StandingDial> = Arc::new(Silent);
    crate::desired::link::Links::new(
        Arc::clone(d),
        Arc::clone(store),
        Arc::new(v),
        Arc::new(crate::desired::link::Fixed(
            [(Component::Egress, egress)].into(),
        )),
        crate::desired::status::Notes::channel().0,
    )
    .follow();
}

fn now() -> tokio::time::Instant {
    tokio::time::Instant::now()
}

fn rung(rx: &mut tokio::sync::watch::Receiver<u64>) -> bool {
    let changed = rx.has_changed().unwrap();
    rx.mark_unchanged();
    changed
}

#[test]
fn after_boot_an_enrolled_agents_session_is_owed_a_tasker_stop_until_it_applies_it() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = Arc::new(over_control(&tasks, &desired));
    let t = working_task(&store, Tasker::Uid(BOB));
    follow(&desired, &store, three());
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    desired.refresh(&store, &three());
    assert_eq!(
        agent_state(&desired, "hobi"),
        [AgentResource::Task(run(t, 1))].into()
    );
    assert_eq!(desired.owed_of(&t), Some([agent("hobi")].into()));
    desired.refresh(&store, &three());
    assert_eq!(
        desired.stored_cuts().len(),
        1,
        "kept until the agent applies it"
    );
    applied(&desired, "hobi", 1);
    desired.refresh(&store, &three());
    assert!(desired.stored_cuts().is_empty());
    assert!(agent_state(&desired, "hobi").is_empty());
}

#[tokio::test]
async fn an_agent_enrolled_while_running_is_owed_the_stored_cuts_routed_to_it() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    desired.reconcile([Component::Egress].into());
    let store = Arc::new(over_control(&tasks, &desired));
    let t = working_task(&store, Tasker::Uid(BOB));
    follow_with_egress(&desired, &store, without_hobi());
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    desired.refresh(&store, &without_hobi());
    assert_eq!(desired.owed_of(&t), Some([Component::Egress].into()));
    let mut hobi = subscribed(&store, "hobi", HOBI);
    follow_with_egress(&desired, &store, three());
    assert!(
        rung(&mut hobi),
        "its session is rung with the state it is owed"
    );
    assert_eq!(
        desired.owed_of(&t),
        Some([agent("hobi"), Component::Egress].into())
    );
    assert_eq!(
        agent_state(&desired, "hobi"),
        [AgentResource::Task(run(t, 1))].into()
    );
}

#[test]
fn an_unenrolled_agent_is_dropped_and_its_cut_leaves_the_store_once_its_record_has() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = Arc::new(over_control(&tasks, &desired));
    follow(&desired, &store, three());
    let t = working_task(&store, Tasker::Uid(BOB));
    store.mark_unenrolled(&without_hobi());
    follow(&desired, &store, without_hobi());
    assert!(!desired.held().contains(&agent("hobi")));
    assert!(desired.held().contains(&agent("jin")));
    assert_eq!(desired.owed_of(&t), Some(BTreeSet::new()), "owed by no one");
    store.close_all_due();
    desired.refresh(&store, &without_hobi());
    assert!(desired.stored_cuts().is_empty());
}

#[tokio::test]
async fn a_restart_owes_nothing_again_to_an_agent_that_had_applied_a_cut() {
    let tasks = MemTaskBlobs::default();
    let (cuts, desired) = control();
    desired.reconcile([Component::Egress].into());
    let store = Arc::new(over_control(&tasks, &desired));
    follow_with_egress(&desired, &store, three());
    let t = working_task(&store, Tasker::Uid(BOB));
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    desired.refresh(&store, &three());
    applied(&desired, "hobi", 1);
    assert_eq!(desired.owed_of(&t), Some([Component::Egress].into()));
    let generation = desired.agent(&id("hobi")).generation;
    desired.save().unwrap();
    drop(desired);
    let again = Arc::new(Desired::open(Box::new(cuts.clone()), 2).unwrap());
    let reopened = Arc::new(over_control(&tasks, &again));
    follow_with_egress(&again, &reopened, three());
    assert_eq!(again.owed_of(&t), Some([Component::Egress].into()));
    assert!(agent_state(&again, "hobi").is_empty());
    assert_eq!(again.agent(&id("hobi")).generation, generation);
}

#[test]
fn a_state_change_rings_the_agent_and_an_unchanged_state_rings_no_one() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = Arc::new(over_control(&tasks, &desired));
    follow(&desired, &store, three());
    let (mut hobi, mut jin) = (
        subscribed(&store, "hobi", HOBI),
        subscribed(&store, "jin", JIN),
    );
    let t = working_task(&store, Tasker::Uid(BOB));
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    assert!(rung(&mut hobi), "the stop's own ring");
    desired.refresh(&store, &three());
    assert!(rung(&mut hobi), "and the state it publishes");
    assert!(!rung(&mut jin));
    desired.refresh(&store, &three());
    assert!(!rung(&mut hobi), "an unchanged state rings no one");
    applied(&desired, "hobi", 1);
    desired.refresh(&store, &three());
    assert!(!rung(&mut hobi), "the agent's own answer is not rung back");
}

#[test]
fn containing_an_agent_rings_it_once_its_state_holds_the_agent() {
    let (_cuts, desired) = control();
    let store = Arc::new(TaskStore::new());
    follow(&desired, &store, three());
    let mut hobi = subscribed(&store, "hobi", HOBI);
    store.mark_unenrolled(&contained(&[HOBI]));
    assert!(!rung(&mut hobi));
    follow(&desired, &store, contained(&[HOBI]));
    assert!(rung(&mut hobi));
    assert_eq!(agent_state(&desired, "hobi"), [AgentResource::Agent].into());
}

#[test]
fn a_lapsed_lease_the_sweep_closes_rings_the_agent_once_queued_and_again_for_its_state() {
    let blobs = MemTaskBlobs::default();
    let clock = Arc::new(ManualClock::at(1_000));
    let (_cuts, desired) = control();
    let store = Arc::new(
        TaskStore::open(Box::new(blobs.clone()), clock.clone())
            .unwrap()
            .with_cut_log(desired.clone()),
    );
    follow(&desired, &store, three());
    let mut hobi = subscribed(&store, "hobi", HOBI);
    let t = working_task(&store, Tasker::Uid(BOB));
    clock.set(1_001 + CLAIM_LEASE.as_secs() as i64);
    store.sweep();
    assert!(rung(&mut hobi), "the stop the sweep queued");
    desired.refresh(&store, &three());
    assert!(rung(&mut hobi), "and the state it publishes");
    assert_eq!(
        agent_state(&desired, "hobi"),
        [AgentResource::Task(run(t, 1))].into()
    );
}

#[test]
fn a_tasker_stop_rings_its_agent_once_queued_even_when_its_folded_state_is_unchanged() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = Arc::new(over_control(&tasks, &desired));
    follow(&desired, &store, three());
    for _ in 0..=crate::desired::OWED_FOLD_AT {
        let t = working_task(&store, Tasker::Uid(BOB));
        store.stop(&t, &Tasker::Uid(BOB)).unwrap();
        store.retire_stops(&id("hobi"));
        desired.refresh(&store, &three());
    }
    assert_eq!(agent_state(&desired, "hobi"), [AgentResource::Agent].into());
    let mut hobi = subscribed(&store, "hobi", HOBI);
    let t = working_task(&store, Tasker::Uid(BOB));
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    assert!(
        rung(&mut hobi),
        "rung by the stop itself, its notice already queued"
    );
    let queued: Vec<_> = store
        .notices_for(&id("hobi"))
        .into_iter()
        .map(|n| n.task)
        .collect();
    assert_eq!(queued, [Some(t)]);
    desired.refresh(&store, &three());
    assert_eq!(agent_state(&desired, "hobi"), [AgentResource::Agent].into());
    assert!(
        !rung(&mut hobi),
        "the refresher rings no one for an unchanged state"
    );
}

fn ack(d: &Desired, a: &str, epoch: u64) -> Ack {
    let generation = d.agent(&id(a)).generation;
    Ack {
        epoch,
        received: generation,
        applied: Applied::Through(generation),
    }
}

#[test]
fn an_acknowledged_task_run_is_acted_under_until_a_higher_run_of_it_works() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = Arc::new(over_control(&tasks, &desired));
    follow(&desired, &store, three());
    let t = working_task(&store, Tasker::Uid(BOB));
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    desired.refresh(&store, &three());
    let hobi = id("hobi");
    assert_eq!(
        desired.acted_under(&hobi, Some(t), None, now()),
        None,
        "not yet applied"
    );
    applied(&desired, "hobi", 1);
    desired.refresh(&store, &three());
    assert!(agent_state(&desired, "hobi").is_empty(), "the cut retired");
    for working in [None, Some(0), Some(1)] {
        assert_eq!(
            desired.acted_under(&hobi, Some(t), working, now()),
            Some(AgentResource::Task(run(t, 1))),
            "{working:?}"
        );
    }
    assert_eq!(desired.acted_under(&hobi, Some(t), Some(2), now()), None);
    assert_eq!(desired.acted_under(&hobi, None, None, now()), None);
    assert_eq!(
        desired.acted_under(&hobi, Some(TaskId([9; 16])), None, now()),
        None
    );
    assert_eq!(desired.acted_under(&id("jin"), Some(t), None, now()), None);
}

#[test]
fn an_acknowledgement_from_another_epoch_or_generation_remembers_nothing() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = Arc::new(over_control(&tasks, &desired));
    follow(&desired, &store, three());
    let t = working_task(&store, Tasker::Uid(BOB));
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    desired.refresh(&store, &three());
    let c = agent("hobi");
    desired.acknowledged(&c, &ack(&desired, "hobi", 2));
    let mut behind = ack(&desired, "hobi", 1);
    behind.applied = Applied::Through(behind.received - 1);
    desired.acknowledged(&c, &behind);
    let mut none = ack(&desired, "hobi", 1);
    none.applied = Applied::Nothing;
    desired.acknowledged(&c, &none);
    assert_eq!(desired.acted_under(&id("hobi"), Some(t), None, now()), None);
    assert_eq!(desired.owed_of(&t), Some([c].into()));
}

#[test]
fn a_contained_agents_acknowledgement_holds_until_the_containment_is_lifted() {
    let (_cuts, desired) = control();
    let store = Arc::new(TaskStore::new());
    follow(&desired, &store, contained(&[HOBI]));
    let hobi = id("hobi");
    assert_eq!(
        desired.acted_under(&hobi, None, None, now()),
        None,
        "not yet applied"
    );
    applied(&desired, "hobi", 1);
    assert_eq!(
        desired.acted_under(&hobi, None, None, now()),
        Some(AgentResource::Agent)
    );
    desired.inject_site(true);
    desired.refresh(&store, &contained(&[HOBI]));
    applied(&desired, "hobi", 1);
    assert_eq!(
        desired.acted_under(&hobi, None, None, now()),
        Some(AgentResource::Site)
    );
    desired.inject_site(false);
    follow(&desired, &store, three());
    assert_eq!(
        desired.acted_under(&hobi, None, None, now()),
        None,
        "cleared when the state without it is published, before any answer"
    );
}

#[test]
fn past_its_bound_the_oldest_acknowledged_run_is_forgotten() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = Arc::new(over_control(&tasks, &desired));
    follow(&desired, &store, three());
    let mut stopped = Vec::new();
    for _ in 0..=ACKED_RUNS_MAX {
        let t = working_task(&store, Tasker::Uid(BOB));
        store.stop(&t, &Tasker::Uid(BOB)).unwrap();
        store.retire_stops(&id("hobi"));
        desired.refresh(&store, &three());
        applied(&desired, "hobi", 1);
        stopped.push(t);
    }
    let hobi = id("hobi");
    assert_eq!(
        desired.acted_under(&hobi, Some(stopped[0]), None, now()),
        None
    );
    for t in &stopped[1..] {
        assert_eq!(
            desired.acted_under(&hobi, Some(*t), None, now()),
            Some(AgentResource::Task(run(*t, 1)))
        );
    }
}

#[test]
fn unenrolment_drops_what_the_agent_acknowledged() {
    let (_cuts, desired) = control();
    let store = Arc::new(TaskStore::new());
    follow(&desired, &store, contained(&[HOBI]));
    applied(&desired, "hobi", 1);
    follow(&desired, &store, Containing(without_hobi(), [HOBI].into()));
    follow(&desired, &store, contained(&[HOBI]));
    assert_eq!(agent_state(&desired, "hobi"), [AgentResource::Agent].into());
    assert_eq!(desired.acted_under(&id("hobi"), None, None, now()), None);
}

#[test]
fn only_a_working_task_has_a_working_run() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = Arc::new(over_control(&tasks, &desired));
    let t = working_task(&store, Tasker::Uid(BOB));
    assert_eq!(store.working_run(&t), Some(1));
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    assert_eq!(store.record(&t).unwrap().starts, 1);
    assert_eq!(store.working_run(&t), None);
    assert_eq!(store.working_run(&TaskId([9; 16])), None);
}

/// Each enrolled agent's helper, over a dial that never answers.
struct Helpers;

struct Silent;

impl crate::desired::link::StandingDial for Silent {
    fn open(
        &self,
    ) -> crate::launch_order::BoxFuture<'_, Result<crate::desired::link::StandingIo, String>> {
        Box::pin(std::future::pending())
    }
}

impl crate::desired::link::Wanting for Helpers {
    fn wanted(
        &self,
        view: &dyn EnrollmentView,
    ) -> std::collections::BTreeMap<Component, Arc<dyn crate::desired::link::StandingDial>> {
        view.agents()
            .into_iter()
            .map(|(a, _)| {
                let dial: Arc<dyn crate::desired::link::StandingDial> = Arc::new(Silent);
                (Component::Helper(a), dial)
            })
            .collect()
    }

    fn dial(
        &self,
        c: &Component,
        view: &dyn EnrollmentView,
    ) -> Option<Arc<dyn crate::desired::link::StandingDial>> {
        match c {
            Component::Helper(a) if view.agent_uid(a).is_some() => Some(Arc::new(Silent)),
            _ => None,
        }
    }
}

/// A view the test replaces, as a reload replaces the live one.
struct Swap(std::sync::RwLock<Arc<dyn EnrollmentView>>);

impl Swap {
    fn now(&self) -> Arc<dyn EnrollmentView> {
        Arc::clone(&self.0.read().unwrap())
    }

    fn set(&self, v: impl EnrollmentView + 'static) {
        *self.0.write().unwrap() = Arc::new(v);
    }
}

impl EnrollmentView for Swap {
    fn agent_uid(&self, a: &AgentId) -> Option<u32> {
        self.now().agent_uid(a)
    }

    fn agents(&self) -> Vec<(AgentId, u32)> {
        self.now().agents()
    }

    fn is_enrolled(&self, uid: u32) -> bool {
        self.now().is_enrolled(uid)
    }

    fn contained(&self, uid: u32) -> bool {
        self.now().contained(uid)
    }

    fn contained_uids(&self) -> BTreeSet<u32> {
        self.now().contained_uids()
    }

    fn unresolved(&self, uid: u32) -> bool {
        self.now().unresolved(uid)
    }

    fn board(&self, a: &AgentId) -> bool {
        self.now().board(a)
    }
}

fn helper(a: &str) -> Component {
    Component::Helper(id(a))
}

/// Hobi's helper linked with a working task of his, then hobi unenrolled at the reconcile
/// site: the close is marked first, then the links follow the new view.
fn unenrolled_with_a_working_run() -> (
    Arc<Desired>,
    Arc<TaskStore>,
    TaskId,
    crate::desired::link::Links,
) {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = Arc::new(over_control(&tasks, &desired));
    let t = working_task(&store, Tasker::Uid(BOB));
    let view = Arc::new(Swap(std::sync::RwLock::new(Arc::new(three()))));
    let links = crate::desired::link::Links::new(
        Arc::clone(&desired),
        Arc::clone(&store),
        Arc::clone(&view) as Arc<dyn EnrollmentView>,
        Arc::new(Helpers),
        crate::desired::status::Notes::channel().0,
    );
    links.follow();
    assert!(desired.held().contains(&helper("hobi")));
    view.set(without_hobi());
    store.mark_unenrolled(&*view);
    links.follow();
    (desired, store, t, links)
}

#[tokio::test]
async fn an_unenrolled_agents_helper_owes_the_cut_of_its_working_run_before_it_is_judged() {
    let (desired, _store, t, links) = unenrolled_with_a_working_run();
    assert!(desired.owed_of(&t).unwrap().contains(&helper("hobi")));
    let projected = desired.member(&helper("hobi")).borrow().stopped.clone();
    assert_eq!(
        projected,
        [maknae_proto::desired::Resource::Task(run(t, 1))]
    );
    assert_eq!(links.retiring(), [helper("hobi")].into());
    assert!(links.running().contains(&helper("hobi")));
    assert!(
        !desired.held().contains(&agent("hobi")),
        "its session has ended"
    );
}

#[tokio::test]
async fn an_unenrolled_agent_loses_its_helper_link_once_its_cuts_are_applied() {
    let (desired, _store, t, links) = unenrolled_with_a_working_run();
    apply_all(&desired, &helper("hobi"), desired.epoch());
    assert!(!desired
        .owed_of(&t)
        .unwrap_or_default()
        .contains(&helper("hobi")));
    links.tick();
    assert!(links.retiring().is_empty());
    assert!(!links.running().contains(&helper("hobi")));
    assert!(!desired.held().contains(&helper("hobi")));
}

#[tokio::test]
async fn an_unenrolled_agents_silent_helper_is_retired_at_the_missed_bound() {
    let (desired, _store, t, links) = unenrolled_with_a_working_run();
    for _ in 1..maknae_proto::desired::CONTROL_MISSED_MAX {
        links.tick();
    }
    assert_eq!(links.retiring(), [helper("hobi")].into());
    links.tick();
    assert!(links.retiring().is_empty());
    assert!(!desired.held().contains(&helper("hobi")));
    assert!(!desired
        .owed_of(&t)
        .unwrap_or_default()
        .contains(&helper("hobi")));
}

#[test]
fn an_acknowledgement_once_the_agent_is_dropped_remembers_nothing() {
    let (_cuts, desired) = control();
    let store = Arc::new(TaskStore::new());
    follow(&desired, &store, contained(&[HOBI]));
    let late = ack(&desired, "hobi", 1);
    follow(&desired, &store, Containing(without_hobi(), [HOBI].into()));
    desired.acknowledged(&agent("hobi"), &late);
    assert_eq!(desired.acted_under(&id("hobi"), None, None, now()), None);
}

/// The instant now, then the paused clock a millisecond on.
async fn tick() -> tokio::time::Instant {
    let at = now();
    tokio::time::advance(std::time::Duration::from_millis(1)).await;
    at
}

#[tokio::test(start_paused = true)]
async fn a_request_read_before_a_stop_was_acknowledged_acted_under_nothing() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = Arc::new(over_control(&tasks, &desired));
    follow(&desired, &store, three());
    let t = working_task(&store, Tasker::Uid(BOB));
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    desired.refresh(&store, &three());
    let hobi = id("hobi");
    let before = tick().await;
    applied(&desired, "hobi", 1);
    let at = tick().await;
    assert_eq!(desired.acted_under(&hobi, Some(t), None, before), None);
    assert_eq!(
        desired.acted_under(&hobi, Some(t), None, at),
        Some(AgentResource::Task(run(t, 1))),
        "read as the acknowledgement was taken"
    );
}

#[tokio::test(start_paused = true)]
async fn each_acknowledged_stop_of_the_whole_agent_counts_from_its_first_acknowledgement() {
    let (_cuts, desired) = control();
    let store = Arc::new(TaskStore::new());
    follow(&desired, &store, contained(&[HOBI]));
    let hobi = id("hobi");
    let before = tick().await;
    applied(&desired, "hobi", 1);
    let agent_acked = tick().await;
    assert_eq!(desired.acted_under(&hobi, None, None, before), None);
    assert_eq!(
        desired.acted_under(&hobi, None, None, agent_acked),
        Some(AgentResource::Agent)
    );
    desired.inject_site(true);
    desired.refresh(&store, &contained(&[HOBI]));
    applied(&desired, "hobi", 1);
    assert_eq!(
        desired.acted_under(&hobi, None, None, agent_acked),
        Some(AgentResource::Agent),
        "the site was acknowledged later; the agent's stop still counts from its first"
    );
    assert_eq!(
        desired.acted_under(&hobi, None, None, now()),
        Some(AgentResource::Site)
    );
    desired.inject_site(false);
    desired.refresh(&store, &contained(&[HOBI]));
    assert_eq!(
        desired.acted_under(&hobi, None, None, now()),
        Some(AgentResource::Agent),
        "lifting the site leaves the agent's stop"
    );
}

#[tokio::test(start_paused = true)]
async fn a_site_stop_counts_from_its_first_acknowledgement_while_it_stays_in_force() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = Arc::new(over_control(&tasks, &desired));
    desired.inject_site(true);
    follow(&desired, &store, three());
    applied(&desired, "hobi", 1);
    let site_acked = tick().await;
    let t = working_task(&store, Tasker::Uid(BOB));
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    desired.refresh(&store, &three());
    applied(&desired, "hobi", 1);
    assert_eq!(
        desired.acted_under(&id("hobi"), None, None, site_acked),
        Some(AgentResource::Site)
    );
}
