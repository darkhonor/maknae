//! The projections and their retirement, from the facts of a real `TaskStore`.
use super::cuts::{
    apply_all, control, idle, on_disk, over_control, run, sub_task, three, working_task,
};
use super::*;
use crate::desired::{Component, Desired, MemControl};
use crate::enrollment::{Containing, Load};
use crate::task_store::{name_of, MemTaskBlobs};
use maknae_proto::desired::{AgentResource, Resource};
use std::time::Duration;

struct Wired {
    tasks: MemTaskBlobs,
    cuts: MemControl,
    desired: Arc<Desired>,
    store: TaskStore,
}

fn wired(held: &[Component]) -> Wired {
    let tasks = MemTaskBlobs::default();
    let (cuts, desired) = control();
    desired.reconcile(held.iter().cloned().collect());
    let store = over_control(&tasks, &desired);
    Wired {
        tasks,
        cuts,
        desired,
        store,
    }
}

fn of(uids: &[u32]) -> Containing<FixedEnrollment> {
    Containing(three(), uids.iter().copied().collect())
}

fn stopped_of(d: &Desired, c: &Component) -> BTreeSet<Resource> {
    d.member(c)
        .unwrap()
        .borrow()
        .stopped
        .iter()
        .cloned()
        .collect()
}

fn task_of(t: TaskId, r: u64) -> Resource {
    Resource::Task(run(t, r))
}

fn components() -> Vec<Component> {
    vec![
        Component::agent_named("hobi"),
        Component::agent_named("jin"),
        Component::helper_named("hobi"),
        Component::helper_named("jin"),
        Component::Runner(maknae_vault::Audience::People),
        Component::Runner(maknae_vault::Audience::Agents),
        Component::PersonHelper(BOB),
        Component::PersonHelper(1001),
        Component::Egress,
        Component::Proxy,
    ]
}

/// T1, BOB's task for hobi, and T2, hobi's for jin under it, both working.
fn bobs_chain(store: &TaskStore) -> (TaskId, TaskId) {
    let t1 = working_task(store, Tasker::Uid(BOB));
    let t2 = sub_task(store, ("hobi", HOBI), t1, ("jin", JIN));
    store.start_for_test(&t2);
    (t1, t2)
}

#[test]
fn containing_a_person_projects_their_working_tasks_as_tasker_and_as_root() {
    let w = wired(&components());
    let (t1, t2) = bobs_chain(&w.store);
    let v = of(&[BOB]);
    w.store.mark_unenrolled(&v);
    w.desired.refresh(&w.store, &v);
    assert_eq!(
        stopped_of(&w.desired, &Component::Egress),
        [task_of(t1, 1), task_of(t2, 1), Resource::User(BOB)].into()
    );
    assert_eq!(
        stopped_of(&w.desired, &Component::helper_named("hobi")),
        [task_of(t1, 1)].into()
    );
    assert_eq!(
        stopped_of(&w.desired, &Component::helper_named("jin")),
        [task_of(t2, 1)].into()
    );
}

#[test]
fn containing_an_agent_projects_its_open_tasks_and_its_tasks_as_tasker() {
    let w = wired(&components());
    let (t1, t2) = bobs_chain(&w.store);
    let queued = held_by(&w.store, Tasker::Uid(BOB));
    let v = of(&[HOBI]);
    w.store.mark_unenrolled(&v);
    w.desired.refresh(&w.store, &v);
    assert_eq!(
        stopped_of(&w.desired, &Component::Egress),
        [
            task_of(t1, 1),
            task_of(t2, 1),
            Resource::Agent("hobi".into())
        ]
        .into()
    );
    assert_eq!(
        *w.desired
            .agent(&id("hobi"), Component::test_uid("hobi"))
            .unwrap()
            .stopped,
        [AgentResource::Task(run(t1, 1)), AgentResource::Agent]
    );
    assert_eq!(
        *w.desired
            .agent(&id("jin"), Component::test_uid("jin"))
            .unwrap()
            .stopped,
        [AgentResource::Task(run(t2, 1))]
    );
    assert_eq!(w.store.hold_mark(&queued), Some(Contained::Agent));
    assert!(stopped_of(
        &w.desired,
        &Component::Runner(maknae_vault::Audience::People)
    )
    .is_empty());
}

#[test]
fn containing_the_agent_of_a_closed_task_projects_nothing_for_it() {
    let w = wired(&components());
    let t = working_task(&w.store, Tasker::Uid(BOB));
    w.store
        .report(&t, &id("hobi"), HOBI, text("done"), None)
        .unwrap();
    let v = of(&[HOBI]);
    w.store.mark_unenrolled(&v);
    w.store.close_all_due();
    w.desired.refresh(&w.store, &v);
    assert_eq!(w.store.record(&t).unwrap().state, TaskState::Reported);
    assert_eq!(
        stopped_of(&w.desired, &Component::Egress),
        [Resource::Agent("hobi".into())].into()
    );
    assert_eq!(
        *w.desired
            .agent(&id("hobi"), Component::test_uid("hobi"))
            .unwrap()
            .stopped,
        [AgentResource::Agent]
    );
}

#[test]
fn an_agents_projection_never_holds_a_user() {
    let w = wired(&components());
    let t = working_task(&w.store, Tasker::Uid(BOB));
    let v = of(&[BOB, 1001]);
    w.store.mark_unenrolled(&v);
    w.desired.refresh(&w.store, &v);
    assert_eq!(
        *w.desired
            .agent(&id("hobi"), Component::test_uid("hobi"))
            .unwrap()
            .stopped,
        [AgentResource::Task(run(t, 1))]
    );
    for c in [
        Component::Runner(maknae_vault::Audience::People),
        Component::Egress,
        Component::Proxy,
    ] {
        let got = stopped_of(&w.desired, &c);
        assert!(
            got.contains(&Resource::User(BOB)) && got.contains(&Resource::User(1001)),
            "{c:?}"
        );
    }
}

#[test]
fn a_helpers_projection_is_its_agents_and_names_no_person() {
    let w = wired(&components());
    let (t1, t2) = bobs_chain(&w.store);
    let v = of(&[BOB]);
    w.store.mark_unenrolled(&v);
    w.desired.refresh(&w.store, &v);
    for (helper, t) in [("hobi", t1), ("jin", t2)] {
        assert_eq!(
            stopped_of(&w.desired, &Component::helper_named(helper)),
            [task_of(t, 1)].into(),
            "{helper}"
        );
    }
    assert!(stopped_of(
        &w.desired,
        &Component::Runner(maknae_vault::Audience::Agents)
    )
    .iter()
    .all(|r| matches!(r, Resource::Task(_))));
}

#[test]
fn a_persons_helper_is_told_only_of_its_own_uid() {
    let w = wired(&components());
    bobs_chain(&w.store);
    let v = of(&[BOB, 1001]);
    w.store.mark_unenrolled(&v);
    w.desired.refresh(&w.store, &v);
    for uid in [BOB, 1001] {
        assert_eq!(
            stopped_of(&w.desired, &Component::PersonHelper(uid)),
            [Resource::User(uid)].into()
        );
    }
}

#[test]
fn a_cut_leaves_only_the_component_that_applied_it_and_the_store_when_all_have() {
    let w = wired(&[Component::Egress, Component::Proxy]);
    let t = working_task(&w.store, Tasker::Uid(BOB));
    w.store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    w.desired.refresh(&w.store, &three());
    apply_all(&w.desired, &Component::Egress, 1);
    assert!(stopped_of(&w.desired, &Component::Egress).is_empty());
    assert_eq!(
        stopped_of(&w.desired, &Component::Proxy),
        [task_of(t, 1)].into()
    );
    w.desired.refresh(&w.store, &three());
    assert_eq!(w.desired.stored_cuts().len(), 1);
    apply_all(&w.desired, &Component::Proxy, 1);
    w.desired.refresh(&w.store, &three());
    assert!(w.desired.stored_cuts().is_empty());
    w.desired.save().unwrap();
    let again = Desired::over(&w.cuts, 2).unwrap();
    assert!(again.stored_cuts().is_empty());
}

#[test]
fn a_stop_acknowledged_by_its_tasker_while_a_component_is_owed_keeps_the_cut_for_it() {
    let w = wired(&[Component::Egress]);
    let t = working_task(&w.store, Tasker::Uid(BOB));
    w.store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    let rseq = w.store.record(&t).unwrap().rseq.unwrap();
    w.store
        .acknowledge(&Tasker::Uid(BOB), &id("hobi"), rseq)
        .unwrap();
    assert!(w.store.record(&t).is_none(), "the record is gone");
    w.desired.refresh(&w.store, &three());
    assert_eq!(
        stopped_of(&w.desired, &Component::Egress),
        [task_of(t, 1)].into()
    );
    assert_eq!(w.desired.stored_cuts().len(), 1);
}

#[test]
fn a_release_while_a_component_is_owed_keeps_the_cut_and_does_not_cover_the_resumed_run() {
    let w = wired(&[Component::Egress]);
    let t = working_task(&w.store, Tasker::Uid(BOB));
    hold(&w.store, &[BOB]);
    w.desired.refresh(&w.store, &containing(&[BOB]));
    w.store.release(&t, &containing(&[])).unwrap();
    assert_eq!(run_delivered(&w.store), 2);
    w.desired.refresh(&w.store, &containing(&[]));
    let got = stopped_of(&w.desired, &Component::Egress);
    assert_eq!(got, [task_of(t, 1)].into(), "the cut, not the resumed run");
    let resumed = crate::desired::Cut {
        ordinal: 0,
        run: run(t, 2),
        agent: id("hobi"),
        cause: CutCause::Close(TaskClose::Stopped),
        owed: BTreeSet::new(),
        order: None,
        held_for: None,
        told: Default::default(),
    };
    assert!(!crate::desired::Projection::Member(got).covers(&resumed));
}

#[test]
fn a_held_task_stays_in_every_projection_while_it_is_held_even_once_applied() {
    let held = [
        Component::agent_named("hobi"),
        Component::helper_named("hobi"),
        Component::Runner(maknae_vault::Audience::Agents),
        Component::Egress,
        Component::Proxy,
    ];
    let w = wired(&held);
    let t = working_task(&w.store, Tasker::Uid(BOB));
    hold(&w.store, &[BOB]);
    w.desired.refresh(&w.store, &containing(&[BOB]));
    for c in &held {
        let g = w.desired.member(c).unwrap().borrow().generation;
        let ack = maknae_proto::desired::Ack {
            epoch: 1,
            received: g,
            applied: maknae_proto::desired::Applied::Through(g),
        };
        w.desired.acknowledged(c, &ack);
    }
    w.desired.refresh(&w.store, &containing(&[BOB]));
    assert_eq!(w.store.record(&t).unwrap().state, TaskState::Held);
    for c in held
        .iter()
        .filter(|c| !matches!(c, Component::Agent { .. }))
    {
        assert!(stopped_of(&w.desired, c).contains(&task_of(t, 1)), "{c:?}");
    }
    assert_eq!(
        *w.desired
            .agent(&id("hobi"), Component::test_uid("hobi"))
            .unwrap()
            .stopped,
        [AgentResource::Task(run(t, 1))]
    );
    assert!(
        w.desired.stored_cuts().is_empty(),
        "the cut itself is retired"
    );
}

#[test]
fn a_cut_whose_removed_record_is_still_exposed_has_not_landed() {
    let w = wired(&[]);
    let (t1, t2) = bobs_chain(&w.store);
    w.store.mark_unenrolled(&view(&[("jin", JIN)]));
    w.tasks.stick(Some(name_of(&t2)));
    w.store.close_all_due();
    assert!(w.store.record(&t2).is_none(), "taken back from memory");
    assert!(w.tasks.has(&name_of(&t2)), "still on disk");
    w.desired.refresh(&w.store, &three());
    let cut_of_t2 = |d: &Desired| d.stored_cuts().iter().any(|(r, _)| r.task == t2);
    assert!(cut_of_t2(&w.desired), "kept while the record is exposed");
    w.tasks.stick(None);
    w.store.pass();
    assert!(!w.tasks.has(&name_of(&t2)));
    w.desired.refresh(&w.store, &three());
    assert!(!cut_of_t2(&w.desired));
    assert_eq!(closed(&w.store, &t1), Some(TaskClose::AgentGone));
}

#[test]
fn lifting_a_containment_removes_the_person_and_keeps_their_held_tasks() {
    let w = wired(&[Component::Egress]);
    let t = working_task(&w.store, Tasker::Uid(BOB));
    hold(&w.store, &[BOB]);
    w.desired.refresh(&w.store, &containing(&[BOB]));
    assert_eq!(
        stopped_of(&w.desired, &Component::Egress),
        [task_of(t, 1), Resource::User(BOB)].into()
    );
    w.store.mark_unenrolled(&containing(&[]));
    w.desired.refresh(&w.store, &containing(&[]));
    assert_eq!(
        stopped_of(&w.desired, &Component::Egress),
        [task_of(t, 1)].into()
    );
}

#[test]
fn a_held_release_is_a_new_generation_without_the_task_once_its_cut_is_applied() {
    let w = wired(&[Component::Egress, Component::Proxy]);
    let t = working_task(&w.store, Tasker::Uid(BOB));
    hold(&w.store, &[BOB]);
    w.desired.refresh(&w.store, &containing(&[]));
    apply_all(&w.desired, &Component::Egress, 1);
    let before = w
        .desired
        .member(&Component::Egress)
        .unwrap()
        .borrow()
        .generation;
    assert_eq!(
        stopped_of(&w.desired, &Component::Egress),
        [task_of(t, 1)].into()
    );
    w.store.release(&t, &containing(&[])).unwrap();
    w.desired.refresh(&w.store, &containing(&[]));
    let after = w
        .desired
        .member(&Component::Egress)
        .unwrap()
        .borrow()
        .clone();
    assert!(after.generation > before);
    assert!(after.stopped.is_empty());
    assert_eq!(
        stopped_of(&w.desired, &Component::Proxy),
        [task_of(t, 1)].into()
    );
}

/// A reload lands while the first reading is taken: that reading saw nobody contained.
struct Reloading {
    base: FixedEnrollment,
    load: Mutex<(Arc<u8>, bool)>,
}

impl EnrollmentView for Reloading {
    fn agent_uid(&self, id: &AgentId) -> Option<u32> {
        self.base.agent_uid(id)
    }
    fn agents(&self) -> Vec<(AgentId, u32)> {
        self.base.agents()
    }
    fn is_enrolled(&self, uid: u32) -> bool {
        self.base.is_enrolled(uid)
    }
    fn contained(&self, uid: u32) -> bool {
        self.contained_uids().contains(&uid)
    }
    fn contained_uids(&self) -> BTreeSet<u32> {
        let mut load = self.load.lock().unwrap();
        if load.1 {
            return [BOB].into();
        }
        *load = (Arc::new(1), true);
        BTreeSet::new()
    }
    fn unresolved(&self, uid: u32) -> bool {
        self.base.unresolved(uid)
    }
    fn board(&self, agent: &AgentId) -> bool {
        self.base.board(agent)
    }
    fn load(&self) -> Load {
        Load::installed(self.load.lock().unwrap().0.clone())
    }
}

#[test]
fn a_reload_between_the_two_readings_recomputes_the_facts_and_loses_no_cut() {
    let w = wired(&[Component::Egress]);
    let t = working_task(&w.store, Tasker::Uid(BOB));
    w.store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    let v = Reloading {
        base: three(),
        load: Mutex::new((Arc::new(0), false)),
    };
    w.desired.refresh(&w.store, &v);
    assert_eq!(
        stopped_of(&w.desired, &Component::Egress),
        [task_of(t, 1), Resource::User(BOB)].into()
    );
    assert!(idle(&w.store, "hobi", HOBI));
}

#[test]
fn a_component_added_after_a_stop_is_owed_its_cut_and_one_dropped_is_not() {
    let w = wired(&[Component::Egress]);
    let t = working_task(&w.store, Tasker::Uid(BOB));
    w.store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    w.desired.refresh(&w.store, &three());
    w.desired.reconcile(
        [
            Component::helper_named("hobi"),
            Component::helper_named("jin"),
        ]
        .into(),
    );
    assert_eq!(
        stopped_of(&w.desired, &Component::helper_named("hobi")),
        [task_of(t, 1)].into()
    );
    assert!(stopped_of(&w.desired, &Component::helper_named("jin")).is_empty());
    apply_all(&w.desired, &Component::helper_named("hobi"), 1);
    w.desired.refresh(&w.store, &three());
    assert!(
        w.desired.stored_cuts().is_empty(),
        "the dropped egress owes nothing"
    );
}

type Hook = Box<dyn FnOnce() + Send>;

/// Runs `during` while the first pass reads who is contained.
struct During {
    base: FixedEnrollment,
    during: Mutex<Option<Hook>>,
}

impl During {
    fn new(during: impl FnOnce() + Send + 'static) -> During {
        During {
            base: three(),
            during: Mutex::new(Some(Box::new(during))),
        }
    }
}

impl EnrollmentView for During {
    fn agent_uid(&self, id: &AgentId) -> Option<u32> {
        self.base.agent_uid(id)
    }
    fn agents(&self) -> Vec<(AgentId, u32)> {
        self.base.agents()
    }
    fn is_enrolled(&self, uid: u32) -> bool {
        self.base.is_enrolled(uid)
    }
    fn contained(&self, uid: u32) -> bool {
        self.base.contained(uid)
    }
    fn contained_uids(&self) -> BTreeSet<u32> {
        let during = self.during.lock().unwrap().take();
        if let Some(during) = during {
            during();
        }
        self.base.contained_uids()
    }
    fn unresolved(&self, uid: u32) -> bool {
        self.base.unresolved(uid)
    }
    fn board(&self, agent: &AgentId) -> bool {
        self.base.board(agent)
    }
}

#[test]
fn a_cut_stored_while_a_pass_reads_the_facts_outlives_that_pass() {
    let w = wired(&[]);
    let late = TaskId([9; 16]);
    let desired = Arc::clone(&w.desired);
    let v = During::new(move || {
        let cut = NewCut {
            run: run(late, 1),
            agent: id("hobi"),
            cause: CutCause::Close(TaskClose::Stopped),
            by: crate::desired::Initiator::Kernel,
            tasker: maknae_proto::Tasker::Uid(1002),
            held_for: None,
        };
        desired.store(&[cut]).unwrap();
    });
    w.desired.refresh(&w.store, &v);
    assert_eq!(
        w.desired.stored_cuts(),
        [(run(late, 1), CutCause::Close(TaskClose::Stopped))]
    );
    w.desired.refresh(&w.store, &three());
    assert!(
        w.desired.stored_cuts().is_empty(),
        "the next pass reads that it is not working"
    );
}

#[test]
fn two_passes_never_overlap() {
    let w = wired(&[Component::Egress]);
    let inside = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let entered = |first: bool| {
        let (inside, most) = (Arc::clone(&inside), Arc::clone(&most));
        During::new(move || {
            let n = inside.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(n, Ordering::SeqCst);
            if first {
                std::thread::sleep(Duration::from_millis(300));
            }
            inside.fetch_sub(1, Ordering::SeqCst);
        })
    };
    let (first, second) = (entered(true), entered(false));
    std::thread::scope(|s| {
        s.spawn(|| w.desired.refresh(&w.store, &first));
        let began = std::time::Instant::now();
        while inside.load(Ordering::SeqCst) == 0 {
            assert!(
                began.elapsed() < Duration::from_secs(5),
                "the first pass began"
            );
            std::thread::yield_now();
        }
        s.spawn(|| w.desired.refresh(&w.store, &second));
    });
    assert_eq!(most.load(Ordering::SeqCst), 1);
}

/// A refresher running over a store whose cuts go to `log`, once its first passes are done.
async fn refreshing(
    held: &[Component],
    clock: Arc<dyn crate::task_store::Clock>,
    log: impl FnOnce(Arc<Desired>) -> Arc<dyn CutLog>,
) -> (Arc<Desired>, Arc<TaskStore>, tokio::task::JoinHandle<()>) {
    let (_cuts, desired) = control();
    desired.reconcile(held.iter().cloned().collect());
    let store = Arc::new(
        TaskStore::open(Box::new(MemTaskBlobs::default()), clock)
            .unwrap()
            .with_cut_log(log(Arc::clone(&desired))),
    );
    let view: Arc<dyn EnrollmentView> = Arc::new(three());
    let refresher = tokio::spawn(Arc::clone(&desired).run(Arc::clone(&store), view));
    tokio::time::sleep(Duration::from_millis(1)).await;
    (desired, store, refresher)
}

fn as_log(d: Arc<Desired>) -> Arc<dyn CutLog> {
    d
}

const AT_ONCE: Duration = Duration::from_millis(500);

#[tokio::test(start_paused = true)]
async fn a_stop_reaches_a_members_watch_well_inside_the_poll() {
    assert!(AT_ONCE * 10 <= maknae_proto::CONTROL_POLL_EVERY);
    let clock = Arc::new(crate::task_store::SystemClock);
    let (d, store, refresher) = refreshing(&[Component::Egress], clock, as_log).await;
    let t = working_task(&store, Tasker::Uid(BOB));
    tokio::time::sleep(Duration::from_millis(1)).await;
    let mut egress = d.member(&Component::Egress).unwrap();
    egress.borrow_and_update();
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    tokio::time::timeout(AT_ONCE, egress.changed())
        .await
        .expect("published before the poll")
        .unwrap();
    assert_eq!(stopped_of(&d, &Component::Egress), [task_of(t, 1)].into());
    refresher.abort();
}

#[tokio::test(start_paused = true)]
async fn a_retirement_reaches_the_kernels_watch_well_inside_the_poll() {
    let clock = Arc::new(crate::task_store::SystemClock);
    let (d, store, refresher) = refreshing(&[Component::Egress], clock, as_log).await;
    let t = working_task(&store, Tasker::Uid(BOB));
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    tokio::time::sleep(Duration::from_millis(1)).await;
    let mut kernel = d.kernel();
    assert!(kernel.borrow_and_update().contains(&task_of(t, 1)));
    let mut egress = d.member(&Component::Egress).unwrap();
    egress.borrow_and_update();
    apply_all(&d, &Component::Egress, d.epoch());
    assert!(egress.has_changed().unwrap(), "its own next state at once");
    tokio::time::timeout(AT_ONCE, kernel.changed())
        .await
        .expect("the landed cut left before the poll")
        .unwrap();
    assert!(!kernel.borrow().contains(&task_of(t, 1)));
    refresher.abort();
}

/// Holds the first store until released, for at most ten seconds.
struct Stalls {
    desired: Arc<Desired>,
    release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl CutLog for Stalls {
    fn store(&self, cuts: &[NewCut]) -> Result<(), StoreError> {
        let release = self.release.lock().unwrap().take();
        if let Some(release) = release {
            let _ = release.recv_timeout(Duration::from_secs(10));
        }
        self.desired.store(cuts)
    }

    fn reported(&self, agent: &AgentId, task: TaskId) {
        self.desired.reported(agent, task);
    }

    fn stops_person(&self, uid: u32, since: u64) -> bool {
        self.desired.stops_person(uid, since)
    }

    fn stop_person(
        &self,
        tasks: &TaskStore,
        view: &dyn EnrollmentView,
        uid: u32,
        cuts: &[NewCut],
        life: Duration,
        by: crate::desired::Initiator,
    ) -> crate::desired::PersonStop {
        self.desired
            .stop_person(tasks, view, uid, cuts, life, by, &crate::desired::wall_ms)
    }
}

#[tokio::test]
async fn a_close_the_sweep_marks_reaches_a_members_watch_while_its_cut_is_being_stored() {
    let clock = Arc::new(crate::task_store::ManualClock::at(1_000));
    let (go, release) = std::sync::mpsc::channel();
    let (d, store, refresher) = refreshing(&[Component::Egress], clock.clone(), |desired| {
        Arc::new(Stalls {
            desired,
            release: Mutex::new(Some(release)),
        })
    })
    .await;
    let t = working_task(&store, Tasker::Uid(BOB));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut egress = d.member(&Component::Egress).unwrap();
    egress.borrow_and_update();
    clock.set(1_000 + CLAIM_LEASE.as_secs() as i64 + 1);
    let sweep = tokio::task::spawn_blocking({
        let store = Arc::clone(&store);
        move || store.close_all_due()
    });
    let reached = tokio::time::timeout(Duration::from_secs(5), egress.changed()).await;
    let _ = go.send(());
    sweep.await.unwrap();
    reached
        .expect("published while the cut was stalled")
        .unwrap();
    assert!(stopped_of(&d, &Component::Egress).contains(&task_of(t, 1)));
    assert_eq!(closed(&store, &t), Some(TaskClose::AgentLost));
    refresher.abort();
}

const LIFE: Duration = Duration::from_secs(60);

fn queued_for(store: &TaskStore, agent: &str, uid: u32, tasker: u32) -> TaskId {
    store
        .insert_for_test(
            signer().sign(TaskObject::for_test(agent, tasker)).unwrap(),
            uid,
        )
        .task
        .task_id
}

fn state(store: &TaskStore, t: &TaskId) -> Option<(TaskState, Option<TaskClose>)> {
    store.record(t).map(|r| (r.state, r.close))
}

fn work_of(uid: u32, through: u64) -> Resource {
    Resource::UserWork { uid, through }
}

#[test]
fn stop_all_stops_working_drops_queued_withdraws_pending_and_keeps_held_and_reported() {
    let w = wired(&components());
    let v = three();
    let held = queued_for(&w.store, "jin", JIN, BOB);
    w.store.mark_unenrolled(&Containing(three(), [JIN].into()));
    w.store.close_all_due();
    assert_eq!(state(&w.store, &held), Some((TaskState::Held, None)));
    w.store.mark_unenrolled(&v);
    let working = working_task(&w.store, Tasker::Uid(BOB));
    let queued = queued_for(&w.store, "suga", SUGA, BOB);
    let reported = working_task(&w.store, Tasker::Uid(BOB));
    w.store
        .publish_report(&reported, SecretText::new(String::from("r")), None)
        .unwrap();
    let pending = w
        .store
        .mint(
            signer(),
            &v,
            at(w.store.generation(&id("hobi")), HOBI),
            Tasker::Uid(BOB),
            None,
            sub("hobi"),
            Vec::new(),
            w.desired.since(),
        )
        .unwrap()
        .task
        .task_id;
    let others = working_task(&w.store, Tasker::Uid(1001));

    let all = w
        .store
        .stop_all_of(
            &*w.desired,
            &v,
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();

    assert_eq!((all.stopped, all.dropped, all.aborted), (1, 1, 1));
    let closed = |c| Some((TaskState::Closed, Some(c)));
    assert_eq!(state(&w.store, &working), closed(TaskClose::Stopped));
    assert_eq!(state(&w.store, &queued), closed(TaskClose::Dropped));
    assert_eq!(state(&w.store, &held), Some((TaskState::Held, None)));
    assert!(
        !w.tasks.records().contains_key(&name_of(&pending)),
        "the submission is withdrawn"
    );
    assert_eq!(
        state(&w.store, &reported),
        Some((TaskState::Reported, None))
    );
    assert_eq!(state(&w.store, &others), Some((TaskState::Working, None)));
    assert_eq!(
        w.desired.stored_cuts(),
        [(run(working, 1), CutCause::Close(TaskClose::Stopped))]
    );
    assert!(w.cuts.layer().person_stops.contains_key(&BOB));
    assert_eq!(
        w.cuts.commits().last(),
        Some(&crate::desired::Initiator::Person)
    );
    assert!(
        w.store.close_all_due().is_empty(),
        "nothing is left for the sweep"
    );
}

#[test]
fn a_sub_task_an_agent_gave_under_the_persons_root_is_stopped_and_an_agent_rooted_task_is_not() {
    let w = wired(&components());
    let (t1, t2) = bobs_chain(&w.store);
    let mut own = TaskObject::for_test("suga", 0);
    own.tasker = Tasker::Agent {
        agent: "jin".into(),
        uid: JIN,
    };
    let agents = w
        .store
        .insert_for_test(signer().sign(own).unwrap(), SUGA)
        .task
        .task_id;
    w.store.start_for_test(&agents);

    let all = w
        .store
        .stop_all_of(
            &*w.desired,
            &three(),
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();

    assert_eq!((all.stopped, all.dropped, all.aborted), (2, 0, 0));
    for t in [t1, t2] {
        assert_eq!(
            state(&w.store, &t),
            Some((TaskState::Closed, Some(TaskClose::Stopped)))
        );
    }
    assert_eq!(state(&w.store, &agents), Some((TaskState::Working, None)));
    let stopped = CutCause::Close(TaskClose::Stopped);
    let mut cuts = w.desired.stored_cuts();
    cuts.sort_by_key(|(r, _)| *r);
    let mut want = vec![(run(t1, 1), stopped), (run(t2, 1), stopped)];
    want.sort_by_key(|(r, _)| *r);
    assert_eq!(cuts, want);
}

#[test]
fn a_person_with_nothing_running_is_answered_zeroes_and_their_stop_is_still_stored() {
    let w = wired(&components());
    let through = w.desired.since();
    let all = w
        .store
        .stop_all_of(
            &*w.desired,
            &three(),
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();
    assert_eq!((all.stopped, all.dropped, all.aborted), (0, 0, 0));
    assert_eq!(w.cuts.layer().person_stops[&BOB].through, through);
    assert_eq!(w.cuts.commits(), [crate::desired::Initiator::Person]);
    assert!(stopped_of(&w.desired, &Component::Egress).contains(&work_of(BOB, through)));
    assert!(
        owing(&w).contains_key(&Component::PersonHelper(BOB))
            && owing(&w).contains_key(&Component::Egress),
        "{:?}",
        owing(&w)
    );
    assert!(!owing(&w).contains_key(&Component::PersonHelper(1001)));
}

#[test]
fn when_the_transition_cannot_persist_no_record_leaves_working_and_the_orders_still_go() {
    let w = wired(&components());
    let (t1, t2) = bobs_chain(&w.store);
    let queued = queued_for(&w.store, "suga", SUGA, BOB);
    w.cuts.fail(Some(StoreError::Io(
        "sentinel-881-stop-all-unstored".into(),
    )));

    let refused = w.store.stop_all_of(
        &*w.desired,
        &three(),
        BOB,
        crate::desired::Initiator::Person,
        LIFE,
    );

    assert!(
        matches!(&refused, Err(TaskRefusal::Unavailable(why))
            if why.starts_with("outcome unknown: ") && why.contains("sentinel-881-stop-all-unstored")),
        "{refused:?}"
    );
    for t in [t1, t2] {
        assert_eq!(state(&w.store, &t), Some((TaskState::Working, None)));
        assert_eq!(on_disk(&w.tasks, &t), Some(TaskState::Working));
    }
    assert_eq!(
        state(&w.store, &queued),
        Some((TaskState::Closed, Some(TaskClose::Dropped)))
    );
    assert_eq!(on_disk(&w.tasks, &queued), Some(TaskState::Closed));
    for c in [
        Component::Egress,
        Component::Proxy,
        Component::PersonHelper(BOB),
        Component::Runner(maknae_vault::Audience::People),
    ] {
        let stopped = stopped_of(&w.desired, &c);
        assert!(
            stopped
                .iter()
                .any(|r| matches!(r, Resource::UserWork { uid: BOB, .. })),
            "{c:?}: {stopped:?}"
        );
    }
    assert!(w.cuts.layer().person_stops.is_empty());

    w.cuts.fail(None);
    w.store.close_all_due();
    assert_eq!(
        state(&w.store, &t1),
        Some((TaskState::Closed, Some(TaskClose::Stopped))),
        "the sweep closes what the stop marked once its cut stores"
    );
    assert_ne!(on_disk(&w.tasks, &t2), Some(TaskState::Working));
}

/// The control state, with its stop times read from `at`.
struct Clocked {
    desired: Arc<Desired>,
    at: std::sync::atomic::AtomicU64,
}

impl CutLog for Clocked {
    fn store(&self, cuts: &[NewCut]) -> Result<(), StoreError> {
        self.desired.store(cuts)
    }

    fn reported(&self, agent: &AgentId, task: TaskId) {
        self.desired.reported(agent, task);
    }

    fn stops_person(&self, uid: u32, since: u64) -> bool {
        self.desired.stops_person(uid, since)
    }

    fn stop_person(
        &self,
        tasks: &TaskStore,
        view: &dyn EnrollmentView,
        uid: u32,
        cuts: &[NewCut],
        life: Duration,
        by: crate::desired::Initiator,
    ) -> crate::desired::PersonStop {
        let at = || self.at.load(std::sync::atomic::Ordering::SeqCst);
        self.desired
            .stop_person(tasks, view, uid, cuts, life, by, &at)
    }
}

#[test]
fn a_second_stop_all_replaces_the_first_entry_with_the_later_revision_and_retire_time() {
    let w = wired(&components());
    let first_at = 1_000_000;
    let clocked = Arc::new(Clocked {
        desired: Arc::clone(&w.desired),
        at: first_at.into(),
    });
    let store = TaskStore::open(
        Box::new(w.tasks.clone()),
        Arc::new(crate::task_store::SystemClock),
    )
    .unwrap()
    .with_cut_log(Arc::clone(&clocked) as Arc<dyn CutLog>);
    store
        .stop_all_of(
            &*clocked,
            &three(),
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();
    let first = w.cuts.layer().person_stops[&BOB].clone();
    clocked
        .at
        .store(first_at + 5_000, std::sync::atomic::Ordering::SeqCst);
    store
        .stop_all_of(
            &*clocked,
            &three(),
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();
    let layer = w.cuts.layer();
    assert_eq!(layer.person_stops.len(), 1);
    let second = &layer.person_stops[&BOB];
    assert!(second.through > first.through, "{first:?} {second:?}");
    assert_eq!(first.retire_at, first_at + 60_000);
    assert_eq!(second.retire_at, first_at + 5_000 + 60_000);
    let entries: Vec<Resource> = stopped_of(&w.desired, &Component::Egress)
        .into_iter()
        .filter(|r| matches!(r, Resource::UserWork { .. }))
        .collect();
    assert_eq!(entries, [work_of(BOB, second.through)]);
}

#[test]
fn a_stop_whose_record_writes_fail_is_stored_and_says_how_many_are_left_to_the_sweep() {
    let w = wired(&components());
    let (t1, t2) = bobs_chain(&w.store);
    let queued = queued_for(&w.store, "suga", SUGA, BOB);
    w.tasks.fail(Some(crate::task_store::Fail::Records));

    let refused = w.store.stop_all_of(
        &*w.desired,
        &three(),
        BOB,
        crate::desired::Initiator::Person,
        LIFE,
    );

    assert!(
        matches!(&refused, Err(TaskRefusal::Unavailable(why))
            if why == "outcome unknown: 3 of the person's tasks are left to a later store write"),
        "{refused:?}"
    );
    assert!(w.cuts.layer().person_stops.contains_key(&BOB));
    for t in [&t1, &t2] {
        assert_eq!(state(&w.store, t), Some((TaskState::Working, None)));
    }
    assert_eq!(state(&w.store, &queued), Some((TaskState::Queued, None)));
    w.tasks.fail(None);
    w.store.close_all_due();
    assert_eq!(on_disk(&w.tasks, &t1), Some(TaskState::Closed));
    assert_ne!(on_disk(&w.tasks, &queued), Some(TaskState::Queued));
}

#[test]
fn a_stop_all_leaves_held_tasks_and_tasks_due_a_hold_exactly_as_they_are() {
    for unstored in [false, true] {
        let w = wired(&components());
        let me = Tasker::Uid(BOB);
        let from_queued = queued_for(&w.store, "hobi", HOBI, BOB);
        let from_working = working_task(&w.store, me.clone());
        let from_reported = working_task(&w.store, me.clone());
        w.store
            .publish_report(
                &from_reported,
                SecretText::new(String::from("sentinel-881-held-report")),
                None,
            )
            .unwrap();
        let from_closed = working_task(&w.store, me.clone());
        w.store.stop(&from_closed, &me).unwrap();
        w.store.close_all_due();
        assert_eq!(
            state(&w.store, &from_closed),
            Some((TaskState::Closed, Some(TaskClose::Stopped)))
        );
        w.store.mark_unenrolled(&Containing(three(), [BOB].into()));
        w.store.close_all_due();
        let held = [from_queued, from_working, from_reported, from_closed];
        for t in &held {
            assert_eq!(state(&w.store, t).map(|s| s.0), Some(TaskState::Held));
        }
        let due_working = queued_for(&w.store, "jin", JIN, BOB);
        w.store.start_for_test(&due_working);
        let due_queued = queued_for(&w.store, "jin", JIN, BOB);
        let contained = Containing(three(), [JIN].into());
        w.store.mark_unenrolled(&contained);
        let before = w.tasks.records();
        let marks = |s: &TaskStore| {
            let h = s.held();
            (h.holding.clone(), h.hold_said.clone(), h.closing.clone())
        };
        let marked = marks(&w.store);
        if unstored {
            w.cuts
                .fail(Some(StoreError::Io("sentinel-881-unstored".into())));
        }

        let all = w.store.stop_all_of(
            &*w.desired,
            &contained,
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        );

        match &all {
            Ok(all) => assert_eq!((all.stopped, all.dropped, all.aborted), (0, 0, 0)),
            Err(why) => assert!(unstored, "{why:?}"),
        }
        assert_eq!(marks(&w.store), marked, "unstored: {unstored}");
        for t in held.iter().chain([&due_working, &due_queued]) {
            assert_eq!(
                w.tasks.records().get(&name_of(t)),
                before.get(&name_of(t)),
                "unstored: {unstored}"
            );
        }
        w.cuts.fail(None);
        w.store.close_all_due();
        for t in held.iter().chain([&due_working, &due_queued]) {
            assert_eq!(
                state(&w.store, t).map(|s| s.0),
                Some(TaskState::Held),
                "unstored: {unstored}"
            );
        }
        let report = w
            .store
            .record(&from_reported)
            .and_then(|r| r.report)
            .map(|(r, _)| r.expose().to_owned());
        assert_eq!(report.as_deref(), Some("sentinel-881-held-report"));
        assert_eq!(
            state(&w.store, &from_closed).map(|s| s.0),
            Some(TaskState::Held)
        );
        assert_eq!(
            w.store.record(&from_closed).and_then(|r| r.close),
            Some(TaskClose::Stopped)
        );
    }
}

#[test]
fn a_submission_due_a_hold_is_left_to_its_hold_and_not_withdrawn() {
    let w = wired(&components());
    let pending = w
        .store
        .mint(
            signer(),
            &three(),
            at(w.store.generation(&id("jin")), JIN),
            Tasker::Uid(BOB),
            None,
            sub("jin"),
            Vec::new(),
            w.desired.since(),
        )
        .unwrap()
        .task
        .task_id;
    let contained = Containing(three(), [JIN].into());
    w.store.mark_unenrolled(&contained);
    assert!(w.store.held().holding.contains_key(&pending));
    let before = w.tasks.records().get(&name_of(&pending)).cloned();
    assert!(before.is_some());

    let all = w
        .store
        .stop_all_of(
            &*w.desired,
            &contained,
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();

    assert_eq!(all.aborted, 0);
    assert_eq!(w.tasks.records().get(&name_of(&pending)), before.as_ref());
    assert!(w.store.held().holding.contains_key(&pending));
}

#[test]
fn a_task_already_closing_keeps_its_cause_when_the_person_stops_all_their_work() {
    let w = wired(&components());
    let working = working_task(&w.store, Tasker::Uid(BOB));
    let queued = queued_for(&w.store, "hobi", HOBI, BOB);
    let moved = FixedEnrollment(
        [
            (id("hobi"), HOBI + 50),
            (id("jin"), JIN),
            (id("suga"), SUGA),
        ]
        .into(),
    );
    w.store.mark_unenrolled(&moved);
    for t in [&working, &queued] {
        assert_eq!(w.store.held().closing.get(t), Some(&TaskClose::AgentGone));
    }

    let all = w
        .store
        .stop_all_of(
            &*w.desired,
            &moved,
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();

    assert_eq!((all.stopped, all.dropped), (1, 1));
    let gone = Some((TaskState::Closed, Some(TaskClose::AgentGone)));
    assert_eq!(state(&w.store, &working), gone);
    assert_eq!(state(&w.store, &queued), gone);
    assert_eq!(
        w.desired.stored_cuts(),
        [(run(working, 1), CutCause::Close(TaskClose::AgentGone))]
    );
}

/// The control state, running `meanwhile` once inside the first publish of a person's stop.
struct Meanwhile {
    desired: Arc<Desired>,
    meanwhile: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl CutLog for Meanwhile {
    fn store(&self, cuts: &[NewCut]) -> Result<(), StoreError> {
        self.desired.store(cuts)
    }

    fn reported(&self, agent: &AgentId, task: TaskId) {
        self.desired.reported(agent, task);
    }

    fn stops_person(&self, uid: u32, since: u64) -> bool {
        self.desired.stops_person(uid, since)
    }

    fn stop_person(
        &self,
        tasks: &TaskStore,
        view: &dyn EnrollmentView,
        uid: u32,
        cuts: &[NewCut],
        life: Duration,
        by: crate::desired::Initiator,
    ) -> crate::desired::PersonStop {
        let meanwhile = self.meanwhile.lock().unwrap().take();
        if let Some(meanwhile) = meanwhile {
            meanwhile();
        }
        CutLog::stop_person(&*self.desired, tasks, view, uid, cuts, life, by)
    }
}

#[test]
fn a_task_due_a_hold_marked_while_the_stop_is_published_is_left_to_its_hold() {
    let w = wired(&components());
    let log = Arc::new(Meanwhile {
        desired: Arc::clone(&w.desired),
        meanwhile: Mutex::new(None),
    });
    let store = Arc::new(
        TaskStore::open(
            Box::new(w.tasks.clone()),
            Arc::new(crate::task_store::SystemClock),
        )
        .unwrap()
        .with_cut_log(Arc::clone(&log) as Arc<dyn CutLog>),
    );
    let queued = queued_for(&store, "jin", JIN, BOB);
    let working = queued_for(&store, "jin", JIN, BOB);
    store.start_for_test(&working);
    let weak = Arc::downgrade(&store);
    *log.meanwhile.lock().unwrap() = Some(Box::new(move || {
        weak.upgrade()
            .unwrap()
            .mark_unenrolled(&Containing(three(), [JIN].into()));
    }));

    let all = store
        .stop_all_of(
            &*log,
            &three(),
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();

    assert_eq!((all.stopped, all.dropped), (0, 0));
    assert_eq!(state(&store, &queued), Some((TaskState::Queued, None)));
    assert_eq!(state(&store, &working), Some((TaskState::Working, None)));
    store.close_all_due();
    for t in [queued, working] {
        assert_eq!(state(&store, &t).map(|s| s.0), Some(TaskState::Held));
    }
}

#[test]
fn a_stop_whose_one_record_write_fails_says_one_is_left_to_the_sweep() {
    let w = wired(&components());
    let working = working_task(&w.store, Tasker::Uid(BOB));
    w.tasks.fail(Some(crate::task_store::Fail::Records));

    let refused = w.store.stop_all_of(
        &*w.desired,
        &three(),
        BOB,
        crate::desired::Initiator::Person,
        LIFE,
    );

    assert!(
        matches!(&refused, Err(TaskRefusal::Unavailable(why))
            if why == "outcome unknown: 1 of the person's tasks are left to a later store write"),
        "{refused:?}"
    );
    w.tasks.fail(None);
    w.store.close_all_due();
    assert_eq!(on_disk(&w.tasks, &working), Some(TaskState::Closed));
}

async fn applied(w: &Wired) -> bool {
    w.desired
        .person_applied_within(&w.store, BOB, Duration::from_secs(2))
        .await
}

fn owing(w: &Wired) -> BTreeMap<Component, u64> {
    w.desired.owing_person(&w.store, BOB)
}

#[tokio::test(start_paused = true)]
async fn a_second_stop_all_waits_for_a_runner_that_has_not_applied_the_first_ones_cut() {
    let w = wired(&components());
    let runner = Component::Runner(maknae_vault::Audience::Agents);
    w.desired.opened(&runner, true);
    working_task(&w.store, Tasker::Uid(BOB));
    w.store
        .stop_all_of(
            &*w.desired,
            &three(),
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();
    assert!(!applied(&w).await);

    w.store
        .stop_all_of(
            &*w.desired,
            &three(),
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();

    assert!(owing(&w).contains_key(&runner), "{:?}", owing(&w));
    assert!(!applied(&w).await);
    apply_all(&w.desired, &runner, w.desired.epoch());
    assert!(applied(&w).await);
}

#[tokio::test(start_paused = true)]
async fn a_stop_all_after_one_that_was_not_stored_waits_for_a_runner_owed_its_cut() {
    let w = wired(&components());
    let runner = Component::Runner(maknae_vault::Audience::Agents);
    w.desired.opened(&runner, true);
    working_task(&w.store, Tasker::Uid(BOB));
    w.cuts
        .fail(Some(StoreError::Io("sentinel-881-unstored".into())));
    assert!(w
        .store
        .stop_all_of(
            &*w.desired,
            &three(),
            BOB,
            crate::desired::Initiator::Person,
            LIFE
        )
        .is_err());
    w.cuts.fail(None);

    w.store
        .stop_all_of(
            &*w.desired,
            &three(),
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();

    assert!(owing(&w).contains_key(&runner), "{:?}", owing(&w));
    assert!(!applied(&w).await);
    apply_all(&w.desired, &runner, w.desired.epoch());
    assert!(applied(&w).await);
}

#[tokio::test(start_paused = true)]
async fn another_agents_mute_helper_owed_only_another_persons_cut_is_not_waited_for() {
    let w = wired(&components());
    let helper = Component::helper_named("jin");
    let theirs = queued_for(&w.store, "jin", JIN, 1001);
    w.store.start_for_test(&theirs);
    w.store.stop(&theirs, &Tasker::Uid(1001)).unwrap();
    assert!(w
        .desired
        .stored_cuts()
        .iter()
        .any(|(r, _)| r.task == theirs));
    w.desired.opened(&helper, true);
    let mine = working_task(&w.store, Tasker::Uid(BOB));

    w.store
        .stop_all_of(
            &*w.desired,
            &three(),
            BOB,
            crate::desired::Initiator::Person,
            LIFE,
        )
        .unwrap();

    assert_eq!(state(&w.store, &mine).map(|s| s.0), Some(TaskState::Closed));
    assert!(!owing(&w).contains_key(&helper), "{:?}", owing(&w));
    assert!(applied(&w).await);
}

#[test]
fn a_stop_all_that_cannot_be_stored_hands_out_nothing_queued() {
    for records in [false, true] {
        let w = wired(&components());
        let queued = queued_for(&w.store, "suga", SUGA, BOB);
        w.cuts
            .fail(Some(StoreError::Io("sentinel-881-unstored".into())));
        if records {
            w.tasks.fail(Some(crate::task_store::Fail::Records));
        }

        assert!(w
            .store
            .stop_all_of(
                &*w.desired,
                &three(),
                BOB,
                crate::desired::Initiator::Person,
                LIFE
            )
            .is_err());

        assert!(idle(&w.store, "suga", SUGA), "records failing: {records}");
        if !records {
            assert_eq!(
                on_disk(&w.tasks, &queued),
                Some(TaskState::Closed),
                "closed before the commit"
            );
        }
        w.tasks.fail(None);
        w.store.close_all_due();
        assert_eq!(
            on_disk(&w.tasks, &queued),
            Some(TaskState::Closed),
            "records failing: {records}"
        );
        assert!(idle(&w.store, "suga", SUGA), "records failing: {records}");
    }
}
