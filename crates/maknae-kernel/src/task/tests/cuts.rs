//! Every place a `Working` record leaves that state marks and cuts it in one section,
//! and no record leaves `Working` on disk before its cut is stored.
use super::*;
use crate::desired::{Component, Desired, Initiator, MemControl};
use crate::task_store::{name_of, Fail, ManualClock, MemTaskBlobs, SystemClock};
use maknae_proto::desired::{Ack, Applied};

type During = Box<dyn FnOnce() + Send>;

/// Records each cut it stores with the state its record's blob held then, and refuses,
/// recording nothing, while `refusing`.
struct Recorder {
    blobs: MemTaskBlobs,
    seen: Mutex<Vec<(NewCut, Option<TaskState>)>>,
    refusing: std::sync::atomic::AtomicBool,
    during: Mutex<Option<During>>,
}

impl Recorder {
    fn over(blobs: &MemTaskBlobs) -> Arc<Recorder> {
        Arc::new(Recorder {
            blobs: blobs.clone(),
            seen: Mutex::default(),
            refusing: Default::default(),
            during: Mutex::default(),
        })
    }

    fn refuse(&self, on: bool) {
        self.refusing.store(on, Ordering::SeqCst);
    }

    fn seen(&self) -> Vec<(NewCut, Option<TaskState>)> {
        self.seen.lock().unwrap().clone()
    }

    fn stored(&self, task: &TaskId) -> Vec<Option<TaskState>> {
        self.seen()
            .into_iter()
            .filter(|(c, _)| c.run.task == *task)
            .map(|(_, s)| s)
            .collect()
    }
}

impl CutLog for Recorder {
    fn store(&self, cuts: &[NewCut]) -> Result<(), StoreError> {
        if let Some(during) = self.during.lock().unwrap().take() {
            during();
        }
        if self.refusing.load(Ordering::SeqCst) {
            return Err(StoreError::Io("sentinel-875-cut-refused".into()));
        }
        let disk = self.blobs.records();
        for cut in cuts {
            let state = disk.get(&name_of(&cut.run.task)).map(|b| {
                ciborium::from_reader::<TaskRecord, _>(b.as_slice())
                    .unwrap()
                    .state
            });
            self.seen.lock().unwrap().push((cut.clone(), state));
        }
        Ok(())
    }

    fn reported(&self, _: &AgentId, _: TaskId) {}

    fn stops_person(&self, _: u32, _: u64) -> bool {
        false
    }

    fn stop_person(
        &self,
        _: &TaskStore,
        _: &dyn EnrollmentView,
        _: u32,
        _: &[NewCut],
        _: std::time::Duration,
        _: Initiator,
    ) -> crate::desired::PersonStop {
        crate::desired::PersonStop { through: 0 }
    }
}

struct Fx {
    blobs: MemTaskBlobs,
    clock: Arc<ManualClock>,
    store: Arc<TaskStore>,
    log: Arc<Recorder>,
}

fn fx() -> Fx {
    let blobs = MemTaskBlobs::default();
    let clock = Arc::new(ManualClock::at(1_000));
    let log = Recorder::over(&blobs);
    let store = TaskStore::open(Box::new(blobs.clone()), clock.clone())
        .unwrap()
        .with_cut_log(log.clone());
    Fx {
        blobs,
        clock,
        store: Arc::new(store),
        log,
    }
}

pub(super) fn on_disk(blobs: &MemTaskBlobs, task: &TaskId) -> Option<TaskState> {
    blobs.records().get(&name_of(task)).map(|b| {
        ciborium::from_reader::<TaskRecord, _>(b.as_slice())
            .unwrap()
            .state
    })
}

pub(super) fn run(task: TaskId, run: u64) -> TaskRun {
    TaskRun { task, run }
}

fn runs(cuts: &[NewCut]) -> Vec<(TaskRun, CutCause)> {
    let mut runs: Vec<(TaskRun, CutCause)> = cuts.iter().map(|c| (c.run, c.cause)).collect();
    runs.sort_by_key(|(r, _)| *r);
    runs.dedup();
    runs
}

pub(super) fn stopped() -> CutCause {
    CutCause::Close(TaskClose::Stopped)
}

fn parent_ended() -> CutCause {
    CutCause::Close(TaskClose::ParentEnded)
}

pub(super) fn three() -> FixedEnrollment {
    view(&[("hobi", HOBI), ("jin", JIN), ("suga", SUGA)])
}

pub(super) fn working_task(store: &TaskStore, tasker: Tasker) -> TaskId {
    let task = held_by(store, tasker);
    store.start_for_test(&task);
    task
}

/// A task given under `parent` by `by`'s agent to `agent`.
pub(super) fn sub_task(
    store: &TaskStore,
    by: (&str, u32),
    parent: TaskId,
    agent: (&str, u32),
) -> TaskId {
    store
        .mint_live(
            signer(),
            &three(),
            at(store.generation(&id(agent.0)), agent.1),
            Tasker::Agent {
                agent: by.0.into(),
                uid: by.1,
            },
            Some(parent),
            sub(agent.0),
            Vec::new(),
        )
        .unwrap()
        .task
        .task_id
}

/// T1 is hobi's, given by a person; T2 is jin's, given under T1; T3 is suga's, under T2.
fn chain3(store: &TaskStore, t3_working: bool) -> (TaskId, TaskId, TaskId) {
    let t1 = working_task(store, Tasker::Uid(BOB));
    let t2 = sub_task(store, ("hobi", HOBI), t1, ("jin", JIN));
    store.start_for_test(&t2);
    let t3 = sub_task(store, ("jin", JIN), t2, ("suga", SUGA));
    if t3_working {
        store.start_for_test(&t3);
    }
    (t1, t2, t3)
}

pub(super) fn idle(store: &TaskStore, agent: &str, uid: u32) -> bool {
    matches!(
        claim_head(store, &id(agent), uid, signer()),
        Ok(Claimed::Idle)
    )
}

#[test]
fn no_record_leaves_working_on_disk_before_its_cut_is_stored() {
    let check = |site: &str, blobs: &MemTaskBlobs, log: &Recorder, task: &TaskId| {
        let stored = log.stored(task);
        assert!(!stored.is_empty(), "{site}: no cut was stored");
        assert!(
            stored.iter().all(|s| *s == Some(TaskState::Working)),
            "{site}: the record was written first: {stored:?}"
        );
        assert_ne!(on_disk(blobs, task), Some(TaskState::Working), "{site}");
    };

    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    f.store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    check("stop", &f.blobs, &f.log, &t);

    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    f.store.mark_unenrolled(&view(&[]));
    f.store.close_all_due();
    check("close_durably", &f.blobs, &f.log, &t);

    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    hold(&f.store, &[BOB]);
    check("hold_durably", &f.blobs, &f.log, &t);

    let f = fx();
    let t1 = working_task(&f.store, Tasker::Uid(BOB));
    let t2 = sub_task(&f.store, ("hobi", HOBI), t1, ("jin", JIN));
    f.store.start_for_test(&t2);
    f.store.mark_unenrolled(&view(&[("jin", JIN)]));
    f.store.close_all_due();
    assert!(f.store.record(&t2).is_none(), "the sub-task is removed");
    check("the ParentEnded removal", &f.blobs, &f.log, &t2);
}

fn ended_parent_with_a_sub_task(working: bool) -> (Fx, TaskId, TaskId) {
    let f = fx();
    let t1 = working_task(&f.store, Tasker::Uid(BOB));
    let t2 = sub_task(&f.store, ("hobi", HOBI), t1, ("jin", JIN));
    if working {
        f.store.start_for_test(&t2);
    }
    f.store.mark_unenrolled(&view(&[("jin", JIN)]));
    f.blobs.stick(Some(name_of(&t1)));
    (f, t1, t2)
}

#[test]
fn a_sweep_whose_disk_has_refused_leaves_a_working_record_alone() {
    let (f, t1, t2) = ended_parent_with_a_sub_task(true);
    let due = f.store.due(64);
    assert_eq!(
        due.iter().map(|d| (d.task, d.why)).collect::<Vec<_>>(),
        [
            (t1, DueFor::Close(TaskClose::AgentGone)),
            (t2, DueFor::Close(TaskClose::ParentEnded))
        ]
    );
    let attempts = f.blobs.attempts();
    f.store.perform(&due);
    assert_eq!(
        f.blobs.attempts(),
        attempts + 1,
        "only T1's write was tried"
    );
    assert!(f.log.stored(&t2).is_empty(), "no cut was stored for T2");
    let rec = f.store.record(&t2).expect("T2 is still in memory");
    assert_eq!(rec.state, TaskState::Working);
    assert_eq!(on_disk(&f.blobs, &t2), Some(TaskState::Working));
    assert!(
        f.store.working(&t2, &id("jin"), JIN).is_err(),
        "still marked"
    );
    assert!(idle(&f.store, "jin", JIN));
    f.blobs.stick(None);
    f.store.close_all_due();
    assert_eq!(f.log.stored(&t2), [Some(TaskState::Working)]);
    assert!(f.store.record(&t2).is_none() && on_disk(&f.blobs, &t2).is_none());
}

#[test]
fn a_sweep_whose_disk_has_refused_still_takes_back_a_queued_sub_task() {
    let (f, _t1, t2) = ended_parent_with_a_sub_task(false);
    f.store.perform(&f.store.due(64));
    assert!(f.store.record(&t2).is_none(), "taken back from memory");
    assert!(f.log.stored(&t2).is_empty(), "a queued task has no cut");
}

#[test]
fn a_mark_made_with_a_cut_is_never_withdrawn() {
    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    f.store.mark_unenrolled(&containing(&[BOB]));
    assert_eq!(
        runs(&f.store.take_cuts()),
        [(run(t, 1), CutCause::Hold(Contained::Tasker))]
    );
    f.store.mark_unenrolled(&containing(&[]));
    f.store.close_all_due();
    let rec = f.store.record(&t).unwrap();
    assert_eq!(
        (rec.state, rec.held_from),
        (TaskState::Held, Some(TaskState::Working))
    );
    f.store.release(&t, &containing(&[])).unwrap();
    assert_eq!(run_delivered(&f.store), 2, "resumed at the next run");
}

#[test]
fn a_failed_cut_write_sends_the_order_and_leaves_the_record_working() {
    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    f.log.refuse(true);
    let refused = f.store.stop(&t, &Tasker::Uid(BOB));
    assert!(
        matches!(&refused, Err(TaskRefusal::Store(why)) if why.contains("sentinel-875-cut-refused")),
        "{refused:?}"
    );
    assert_eq!(runs(&f.store.take_cuts()), [(run(t, 1), stopped())]);
    assert_eq!(on_disk(&f.blobs, &t), Some(TaskState::Working));
    assert!(f.store.working(&t, &id("hobi"), HOBI).is_err());
    assert!(idle(&f.store, "hobi", HOBI));
    f.store.close_all_due();
    assert_eq!(
        on_disk(&f.blobs, &t),
        Some(TaskState::Working),
        "nor by the sweep"
    );
    f.log.refuse(false);
    f.store.close_all_due();
    assert_eq!(closed(&f.store, &t), Some(TaskClose::Stopped));
}

#[test]
fn a_graph_at_its_bound_leaves_the_record_working_and_still_sends_the_order() {
    let tasks = MemTaskBlobs::default();
    let (cuts, desired) = control();
    desired.reconcile([Component::Egress].into());
    let store = over_control(&tasks, &desired);
    let t = working_task(&store, Tasker::Uid(BOB));
    let bound = maknae_state::store::StoreError::TooLarge {
        bytes: maknae_state::store::MAX_STORE_BYTES + 1,
        max: maknae_state::store::MAX_STORE_BYTES,
    };
    cuts.fail(Some(StoreError::Io(format!(
        "the control layer is not stored: {bound}"
    ))));
    let refused = store.stop(&t, &Tasker::Uid(BOB));
    assert!(
        matches!(&refused, Err(TaskRefusal::Store(why)) if why.contains("over its bound")),
        "{refused:?}"
    );
    assert_eq!(on_disk(&tasks, &t), Some(TaskState::Working));
    desired.refresh(&store, &three());
    assert_eq!(
        desired.member(&Component::Egress).unwrap().borrow().stopped,
        [maknae_proto::desired::Resource::Task(run(t, 1))],
        "the order is sent"
    );
    assert_eq!(cuts.layer(), maknae_graph::control::ControlLayer::default());
}

#[test]
fn a_kernel_stopped_before_the_cut_is_stored_decides_the_end_again_on_start() {
    let f = fx();
    let by_stop = working_task(&f.store, Tasker::Uid(BOB));
    let by_hold = working_task(&f.store, Tasker::Uid(1001));
    let by_lease = working_task(&f.store, Tasker::Uid(1002));
    f.log.refuse(true);
    assert!(matches!(
        f.store.stop(&by_stop, &Tasker::Uid(BOB)),
        Err(TaskRefusal::Store(_))
    ));
    f.store.mark_unenrolled(&containing(&[1001]));
    f.store.close_all_due();
    f.clock.set(1_000 + CLAIM_LEASE.as_secs() as i64 + 1);
    f.store.acted(&by_stop, 0);
    f.store.acted(&by_hold, 0);
    f.store.close_all_due();
    for t in [by_stop, by_hold, by_lease] {
        assert_eq!(on_disk(&f.blobs, &t), Some(TaskState::Working));
    }

    let log = Recorder::over(&f.blobs);
    let clock = Arc::new(ManualClock::at(5_000));
    let again = TaskStore::open(Box::new(f.blobs.clone()), clock.clone())
        .unwrap()
        .with_cut_log(log.clone());
    assert!(
        again.due(64).is_empty(),
        "nothing is decided before the view is read"
    );
    assert!(
        again.working(&by_stop, &id("hobi"), HOBI).is_ok(),
        "a tasker's stop is not made again"
    );
    again.mark_unenrolled(&containing(&[1001]));
    clock.set(5_000 + CLAIM_LEASE.as_secs() as i64 + 1);
    again.acted(&by_stop, 0);
    again.close_all_due();
    assert_eq!(again.record(&by_hold).unwrap().state, TaskState::Held);
    assert_eq!(closed(&again, &by_lease), Some(TaskClose::AgentLost));
    assert_eq!(again.record(&by_stop).unwrap().state, TaskState::Working);
    assert_eq!(log.stored(&by_hold), [Some(TaskState::Working)]);
    assert_eq!(log.stored(&by_lease), [Some(TaskState::Working)]);
}

pub(super) fn control() -> (MemControl, Arc<Desired>) {
    let blobs = MemControl::default();
    let desired = Desired::over(&blobs, 1).unwrap();
    (blobs, desired)
}

pub(super) fn over_control(blobs: &MemTaskBlobs, desired: &Arc<Desired>) -> TaskStore {
    TaskStore::open(Box::new(blobs.clone()), Arc::new(SystemClock))
        .unwrap()
        .with_cut_log(desired.clone())
}

pub(super) fn apply_all(desired: &Desired, c: &Component, epoch: u64) {
    let generation = desired.member(c).unwrap().borrow().generation;
    let ack = Ack {
        epoch,
        received: generation,
        applied: Applied::Through(generation),
    };
    desired.acknowledged(c, &ack);
}

#[test]
fn a_kernel_stopped_between_the_cut_write_and_the_close_write_closes_the_task_on_start() {
    let tasks = MemTaskBlobs::default();
    let (cuts, desired) = control();
    desired.reconcile([Component::Egress].into());
    let store = over_control(&tasks, &desired);
    let t = working_task(&store, Tasker::Uid(BOB));
    tasks.stick(Some(name_of(&t)));
    assert!(store.stop(&t, &Tasker::Uid(BOB)).is_err());
    desired.refresh(&store, &three());
    apply_all(&desired, &Component::Egress, 1);
    desired.refresh(&store, &three());
    assert_eq!(desired.stored_cuts(), [(run(t, 1), stopped())]);
    tasks.stick(None);

    let desired = Desired::over(&cuts, 2).unwrap();
    assert_eq!(
        desired.stored_cuts(),
        [(run(t, 1), stopped())],
        "the cut is still stored"
    );
    let store = over_control(&tasks, &desired);
    assert!(
        store.working(&t, &id("hobi"), HOBI).is_ok(),
        "before the boot step"
    );
    store.mark_stored_cuts(&desired.stored_cuts());
    assert!(idle(&store, "hobi", HOBI), "not handed out again");
    store.close_all_due();
    assert_eq!(closed(&store, &t), Some(TaskClose::Stopped));
}

#[test]
fn a_stored_cut_for_an_earlier_run_does_not_mark_the_resumed_task_on_start() {
    let tasks = MemTaskBlobs::default();
    let (cuts, desired) = control();
    let store = over_control(&tasks, &desired);
    let t = working_task(&store, Tasker::Uid(BOB));
    hold(&store, &[BOB]);
    store.release(&t, &containing(&[])).unwrap();
    assert_eq!(run_delivered(&store), 2);
    assert_eq!(
        desired.stored_cuts(),
        [(run(t, 1), CutCause::Hold(Contained::Tasker))]
    );

    let desired = Desired::over(&cuts, 2).unwrap();
    let store = over_control(&tasks, &desired);
    store.mark_stored_cuts(&desired.stored_cuts());
    assert!(store.due(64).is_empty());
    assert_eq!(run_delivered(&store), 2, "the resumed run is handed out");
}

#[test]
fn at_boot_an_acknowledged_run_of_a_task_since_given_a_later_run_is_dropped() {
    let tasks = MemTaskBlobs::default();
    let (cuts, desired) = control();
    let own = Component::agent_named("hobi");
    desired.reconcile([own.clone()].into());
    let store = over_control(&tasks, &desired);
    let t = working_task(&store, Tasker::Uid(BOB));
    let kept = working_task(&store, Tasker::Uid(BOB));
    hold(&store, &[BOB]);
    desired.refresh(&store, &containing(&[BOB]));
    apply_all(&desired, &own, 1);
    store.release(&t, &containing(&[])).unwrap();
    assert_eq!(run_delivered(&store), 2);
    desired.save().unwrap();
    assert_eq!(cuts.layer().acked.len(), 2);

    let desired = Desired::over(&cuts, 2).unwrap();
    let store = over_control(&tasks, &desired);
    let hobi = id("hobi");
    let now = tokio::time::Instant::now();
    let acted = |task| desired.acted_under(&hobi, Some(task), None, now);
    assert_eq!(
        acted(t),
        Some(maknae_proto::desired::AgentResource::Task(run(t, 1))),
        "before the boot step"
    );
    crate::run::reconcile_cuts_at_boot(&store, &desired);
    assert_eq!(acted(t), None);
    assert_eq!(
        acted(kept),
        Some(maknae_proto::desired::AgentResource::Task(run(kept, 1)))
    );
    desired.save().unwrap();
    assert_eq!(
        cuts.layer().acked.into_keys().collect::<Vec<_>>(),
        [("hobi".to_owned(), kept.0)]
    );
}

#[test]
fn at_boot_the_stored_cause_wins_over_a_containment_lifted_meanwhile() {
    let tasks = MemTaskBlobs::default();
    let (cuts, desired) = control();
    let store = over_control(&tasks, &desired);
    let t = working_task(&store, Tasker::Uid(BOB));
    tasks.stick(Some(name_of(&t)));
    hold(&store, &[BOB]);
    assert_eq!(on_disk(&tasks, &t), Some(TaskState::Working));
    tasks.stick(None);

    let desired = Desired::over(&cuts, 2).unwrap();
    let store = over_control(&tasks, &desired);
    store.mark_stored_cuts(&desired.stored_cuts());
    store.mark_unenrolled(&containing(&[]));
    assert!(idle(&store, "hobi", HOBI));
    store.close_all_due();
    let rec = store.record(&t).unwrap();
    assert_eq!(
        (rec.state, rec.held_for),
        (TaskState::Held, Some(Contained::Tasker))
    );
}

/// The three-level chain on disk, and a fresh control store holding only T1's cut.
fn booted_with(cause: CutCause) -> (TaskStore, TaskId, TaskId, TaskId) {
    let tasks = MemTaskBlobs::default();
    let first = TaskStore::open(Box::new(tasks.clone()), Arc::new(SystemClock)).unwrap();
    let (t1, t2, t3) = chain3(&first, false);
    let (_cuts, desired) = control();
    desired
        .store(&[NewCut {
            run: run(t1, 1),
            agent: id("hobi"),
            cause,
            by: crate::desired::Initiator::Kernel,
            tasker: maknae_proto::Tasker::Uid(1002),
            held_for: None,
        }])
        .unwrap();
    let store = over_control(&tasks, &desired);
    store.mark_stored_cuts(&desired.stored_cuts());
    (store, t1, t2, t3)
}

#[test]
fn at_boot_a_stored_close_marks_every_open_sub_task_and_cuts_the_working_ones() {
    let (store, t1, t2, t3) = booted_with(stopped());
    assert!(
        idle(&store, "suga", SUGA),
        "the queued grandchild is not handed out"
    );
    assert!(idle(&store, "jin", JIN));
    assert_eq!(
        runs(&store.take_cuts()),
        [(run(t2, 1), parent_ended())],
        "none new for T1's stored run"
    );
    assert!(store.working(&t1, &id("hobi"), HOBI).is_err());
    let due: BTreeMap<TaskId, DueFor> =
        store.due(64).into_iter().map(|d| (d.task, d.why)).collect();
    assert_eq!(due.get(&t3), Some(&DueFor::Close(TaskClose::ParentEnded)));
}

#[test]
fn at_boot_a_stored_hold_ends_no_sub_task() {
    let (store, t1, t2, t3) = booted_with(CutCause::Hold(Contained::Tasker));
    assert!(store.take_cuts().is_empty());
    assert_eq!(store.hold_mark(&t1), Some(Contained::Tasker));
    assert!(store.working(&t2, &id("jin"), JIN).is_ok());
    assert!(matches!(
        claim_head(&store, &id("suga"), SUGA, signer()),
        Ok(Claimed::Delivered { signed, .. }) if signed.task.task_id == t3
    ));
}

#[test]
fn a_tasker_stop_cuts_the_run_before_its_close_is_written() {
    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    f.store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    assert_eq!(runs(&f.store.take_cuts()), [(run(t, 1), stopped())]);
    assert_eq!(f.log.stored(&t), [Some(TaskState::Working)]);
    assert_eq!(closed(&f.store, &t), Some(TaskClose::Stopped));
}

#[test]
fn a_stop_marks_the_task_in_the_section_that_cuts_it() {
    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    let seen = Arc::new(Mutex::new(None));
    let (store, saw) = (Arc::clone(&f.store), Arc::clone(&seen));
    *f.log.during.lock().unwrap() = Some(Box::new(move || {
        let working = store.working(&t, &id("hobi"), HOBI).is_ok();
        *saw.lock().unwrap() = Some((working, idle(&store, "hobi", HOBI)));
    }));
    f.store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        Some((false, true)),
        "refused, and not handed out"
    );
}

#[test]
fn a_stop_whose_close_write_fails_still_cuts_the_run_and_leaves_the_task_due_a_close() {
    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    f.blobs.fail(Some(Fail::Records));
    let refused = f.store.stop(&t, &Tasker::Uid(BOB));
    assert!(
        matches!(&refused, Err(TaskRefusal::Store(why)) if why.contains("sentinel-628-write-refused")),
        "{refused:?}"
    );
    assert_eq!(runs(&f.store.take_cuts()), [(run(t, 1), stopped())]);
    assert_eq!(f.log.stored(&t), [Some(TaskState::Working)]);
    assert!(f.store.working(&t, &id("hobi"), HOBI).is_err());
    f.blobs.fail(None);
    f.store.close_all_due();
    assert_eq!(closed(&f.store, &t), Some(TaskClose::Stopped));
}

#[test]
fn unenrolling_an_agent_cuts_its_working_run() {
    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    let queued = held_by(&f.store, Tasker::Uid(BOB));
    f.store.mark_unenrolled(&view(&[]));
    assert_eq!(
        runs(&f.store.take_cuts()),
        [(run(t, 1), CutCause::Close(TaskClose::AgentGone))]
    );
    assert!(f.log.seen().is_empty(), "marking does no I/O");
    let due: Vec<TaskId> = f.store.due(64).into_iter().map(|d| d.task).collect();
    assert!(due.contains(&t) && due.contains(&queued));
}

#[test]
fn a_lapsed_lease_cuts_the_run_when_the_close_is_marked() {
    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    f.clock.set(1_000 + CLAIM_LEASE.as_secs() as i64 + 1);
    f.blobs.stick(Some(name_of(&t)));
    f.store.perform(&f.store.due(64));
    assert_eq!(
        runs(&f.store.take_cuts()),
        [(run(t, 1), CutCause::Close(TaskClose::AgentLost))]
    );
    assert_eq!(f.log.stored(&t), [Some(TaskState::Working)]);
    assert!(f.store.working(&t, &id("hobi"), HOBI).is_err());
}

#[test]
fn a_close_that_cannot_be_stored_keeps_its_cut() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = over_control(&tasks, &desired);
    let t = working_task(&store, Tasker::Uid(BOB));
    store.mark_unenrolled(&view(&[]));
    tasks.fail(Some(Fail::Unsynced));
    store.close_all_due();
    assert_eq!(store.record(&t).unwrap().state, TaskState::Working);
    desired.refresh(&store, &three());
    assert_eq!(
        desired.stored_cuts(),
        [(run(t, 1), CutCause::Close(TaskClose::AgentGone))],
        "kept with nobody owing it"
    );
    tasks.fail(None);
    store.close_all_due();
    assert_eq!(closed(&store, &t), Some(TaskClose::AgentGone));
    desired.refresh(&store, &three());
    assert!(desired.stored_cuts().is_empty());
}

#[test]
fn a_stop_ends_a_three_level_chain_at_once() {
    let (_cuts, desired) = control();
    let suga = Component::agent_named("suga");
    desired.reconcile([suga.clone()].into());
    let tasks = MemTaskBlobs::default();
    let store = over_control(&tasks, &desired);
    let (t1, t2, t3) = chain3(&store, true);
    store.stop(&t1, &Tasker::Uid(BOB)).unwrap();
    assert_eq!(runs(&store.take_cuts()), {
        let mut want = vec![
            (run(t1, 1), stopped()),
            (run(t2, 1), parent_ended()),
            (run(t3, 1), parent_ended()),
        ];
        want.sort_by_key(|(r, _)| *r);
        want
    });
    assert!(store.working(&t2, &id("jin"), JIN).is_err());
    assert!(store.working(&t3, &id("suga"), SUGA).is_err());
    desired.refresh(&store, &three());
    assert!(desired
        .agent(&id("suga"), Component::test_uid("suga"))
        .unwrap()
        .stopped
        .contains(&maknae_proto::desired::AgentResource::Task(run(t3, 1))));
    apply_all(&desired, &suga, 1);
    assert!(
        idle(&store, "suga", SUGA),
        "the grandchild is not handed out again"
    );
    assert!(idle(&store, "jin", JIN));
}

#[test]
fn a_normal_report_ends_the_two_levels_under_it_at_once() {
    let f = fx();
    let (t1, t2, t3) = chain3(&f.store, true);
    f.store
        .report(&t1, &id("hobi"), HOBI, text("done"), None)
        .unwrap();
    assert_eq!(runs(&f.store.take_cuts()), {
        let mut want = vec![(run(t2, 1), parent_ended()), (run(t3, 1), parent_ended())];
        want.sort_by_key(|(r, _)| *r);
        want
    });
    assert!(idle(&f.store, "suga", SUGA));
    assert!(idle(&f.store, "jin", JIN));
}

#[test]
fn a_parent_whose_report_is_not_stored_cuts_no_sub_task() {
    let f = fx();
    let (t1, t2, t3) = chain3(&f.store, true);
    f.blobs.stick(Some(name_of(&t1)));
    assert!(f
        .store
        .report(&t1, &id("hobi"), HOBI, text("done"), None)
        .is_err());
    assert!(f.store.take_cuts().is_empty());
    assert!(f.store.working(&t2, &id("jin"), JIN).is_ok());
    assert!(f.store.working(&t3, &id("suga"), SUGA).is_ok());
}

#[test]
fn a_queued_grandchild_of_an_ended_task_is_not_handed_out() {
    let f = fx();
    let (t1, t2, t3) = chain3(&f.store, false);
    f.store.stop(&t1, &Tasker::Uid(BOB)).unwrap();
    let cut: Vec<TaskRun> = runs(&f.store.take_cuts())
        .into_iter()
        .map(|(r, _)| r)
        .collect();
    assert!(
        cut.contains(&run(t2, 1)) && !cut.iter().any(|r| r.task == t3),
        "marked, not cut"
    );
    assert!(idle(&f.store, "suga", SUGA));
}

#[test]
fn a_sub_task_submitted_before_its_parent_is_stopped_is_withdrawn_unconfirmed() {
    let f = fx();
    let t1 = working_task(&f.store, Tasker::Uid(BOB));
    let late = f
        .store
        .mint(
            signer(),
            &three(),
            at(0, JIN),
            Tasker::Agent {
                agent: "hobi".into(),
                uid: HOBI,
            },
            Some(t1),
            sub("jin"),
            Vec::new(),
            0,
        )
        .unwrap()
        .task
        .task_id;
    f.log.refuse(true);
    assert!(f.store.stop(&t1, &Tasker::Uid(BOB)).is_err());
    assert_eq!(f.store.record(&t1).unwrap().state, TaskState::Working);
    assert_eq!(
        f.store.confirm(&late, None, Confirm::Queued),
        Err(TaskRefusal::Unknown),
        "the submission is withdrawn"
    );
    assert!(idle(&f.store, "jin", JIN));
    assert!(!f.blobs.has(&name_of(&late)));
}

#[test]
fn releasing_a_held_parent_cuts_its_working_sub_tasks() {
    let f = fx();
    let t1 = working_task(&f.store, Tasker::Uid(BOB));
    let t2 = sub_task(&f.store, ("hobi", HOBI), t1, ("jin", JIN));
    f.store.start_for_test(&t2);
    let t3 = sub_task(&f.store, ("jin", JIN), t2, ("suga", SUGA));
    f.store.start_for_test(&t3);
    let hobi_contained = crate::enrollment::Containing(three(), [HOBI].into());
    f.store.mark_unenrolled(&hobi_contained);
    f.store.close_all_due();
    assert_eq!(f.store.record(&t1).unwrap().state, TaskState::Held);
    assert_eq!(f.store.record(&t2).unwrap().state, TaskState::Held);
    assert!(f.store.working(&t3, &id("suga"), SUGA).is_ok());
    f.store.take_cuts();
    let free = crate::enrollment::Containing(three(), BTreeSet::new());
    f.store.release(&t1, &free).unwrap();
    assert!(f.store.take_cuts().is_empty(), "T2 is held, not ended");
    assert!(f.store.working(&t3, &id("suga"), SUGA).is_ok());
    f.store.release(&t2, &free).unwrap();
    assert_eq!(runs(&f.store.take_cuts()), [(run(t3, 1), parent_ended())]);
    assert!(f.store.working(&t3, &id("suga"), SUGA).is_err());
}

#[test]
fn holding_a_parent_ends_no_sub_task() {
    let f = fx();
    let t1 = working_task(&f.store, Tasker::Uid(BOB));
    let t2 = sub_task(&f.store, ("hobi", HOBI), t1, ("jin", JIN));
    f.store.start_for_test(&t2);
    let t3 = sub_task(&f.store, ("jin", JIN), t2, ("suga", SUGA));
    f.store.start_for_test(&t3);
    f.store
        .mark_unenrolled(&crate::enrollment::Containing(three(), [HOBI].into()));
    assert_eq!(runs(&f.store.take_cuts()), {
        let mut want = vec![
            (run(t1, 1), CutCause::Hold(Contained::Agent)),
            (run(t2, 1), CutCause::Hold(Contained::Tasker)),
        ];
        want.sort_by_key(|(r, _)| *r);
        want
    });
    assert!(f.store.working(&t3, &id("suga"), SUGA).is_ok());
}

#[test]
fn containing_a_tasker_cuts_the_working_run_it_holds() {
    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    let queued = held_by(&f.store, Tasker::Uid(BOB));
    f.store.mark_unenrolled(&containing(&[BOB]));
    assert_eq!(
        runs(&f.store.take_cuts()),
        [(run(t, 1), CutCause::Hold(Contained::Tasker))]
    );
    assert_eq!(
        f.store.hold_mark(&queued),
        Some(Contained::Tasker),
        "marked, not cut"
    );
}

#[test]
fn a_hold_that_cannot_be_stored_keeps_its_cut() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let store = over_control(&tasks, &desired);
    let t = working_task(&store, Tasker::Uid(BOB));
    store.mark_unenrolled(&containing(&[BOB]));
    tasks.fail(Some(Fail::Unsynced));
    store.close_all_due();
    assert_eq!(store.record(&t).unwrap().state, TaskState::Working);
    desired.refresh(&store, &three());
    assert_eq!(
        desired.stored_cuts(),
        [(run(t, 1), CutCause::Hold(Contained::Tasker))]
    );
    tasks.fail(None);
    store.close_all_due();
    assert_eq!(store.record(&t).unwrap().state, TaskState::Held);
}

#[test]
fn a_start_that_lands_as_the_task_is_marked_is_cut_at_its_new_run() {
    let f = fx();
    let t = held_by(&f.store, Tasker::Uid(BOB));
    let marking = Arc::clone(&f.store);
    f.blobs
        .after_save(move || marking.mark_unenrolled(&view(&[])));
    assert_eq!(
        claim_head(&f.store, &id("hobi"), HOBI, signer()),
        Err(TaskRefusal::AgentGone)
    );
    assert_eq!(
        runs(&f.store.take_cuts()),
        [(run(t, 1), CutCause::Close(TaskClose::AgentGone))]
    );
}

#[test]
fn ending_a_queued_or_reported_task_makes_no_cut() {
    let f = fx();
    let me = Tasker::Uid(BOB);
    let dropped = held_by(&f.store, me.clone());
    f.store.drop_queued(&dropped, &me).unwrap();
    let reported = working_task(&f.store, me.clone());
    f.store
        .report(&reported, &id("hobi"), HOBI, text("done"), None)
        .unwrap();
    let acked = f.store.record(&reported).unwrap().rseq.unwrap();
    f.store.acknowledge(&me, &id("hobi"), acked).unwrap();
    let expiring = working_task(&f.store, me.clone());
    f.store
        .report(&expiring, &id("hobi"), HOBI, text("done"), None)
        .unwrap();
    f.clock.set(1_000 + REPORT_HOLD.as_secs() as i64 + 1);
    f.store.close_all_due();
    assert!(f.store.record(&expiring).is_none(), "expired");
    mint(&f.store, &view(&[("hobi", HOBI)]), "hobi");
    assert!(f.store.take_cuts().is_empty());
    assert!(f.log.seen().is_empty());

    let f = fx();
    let t = working_task(&f.store, Tasker::Uid(BOB));
    hold(&f.store, &[BOB]);
    assert_eq!(f.store.take_cuts().len(), 1);
    f.store.release(&t, &containing(&[])).unwrap();
    assert!(f.store.take_cuts().is_empty(), "the release makes none");
}

#[test]
fn a_run_is_cut_once() {
    let tasks = MemTaskBlobs::default();
    let (_cuts, desired) = control();
    let log = Recorder::over(&tasks);
    log.refuse(true);
    let store = TaskStore::open(Box::new(tasks.clone()), Arc::new(SystemClock))
        .unwrap()
        .with_cut_log(log.clone());
    let t = working_task(&store, Tasker::Uid(BOB));
    assert!(store.stop(&t, &Tasker::Uid(BOB)).is_err());
    store.mark_unenrolled(&containing(&[BOB]));
    store.mark_unenrolled(&view(&[]));
    assert_eq!(runs(&store.take_cuts()), [(run(t, 1), stopped())]);

    let cut = NewCut {
        run: run(t, 1),
        agent: id("hobi"),
        cause: stopped(),
        by: crate::desired::Initiator::Kernel,
        tasker: maknae_proto::Tasker::Uid(1002),
        held_for: None,
    };
    desired.store(std::slice::from_ref(&cut)).unwrap();
    let facts = StopFacts {
        working: [run(t, 1)].into(),
        ..StopFacts::default()
    };
    desired.publish(&facts, vec![cut.clone(), cut]);
    assert_eq!(desired.stored_cuts(), [(run(t, 1), stopped())]);
}

#[test]
fn a_stop_retried_after_its_cut_was_refused_stores_the_cut_before_the_close() {
    let f = fx();
    let (t1, t2, _t3) = chain3(&f.store, true);
    f.log.refuse(true);
    assert!(f.store.stop(&t1, &Tasker::Uid(BOB)).is_err());
    f.store.take_cuts();
    f.log.refuse(false);
    f.store.stop(&t1, &Tasker::Uid(BOB)).unwrap();
    assert_eq!(f.log.stored(&t1), [Some(TaskState::Working)]);
    assert_eq!(f.log.stored(&t2), [Some(TaskState::Working)], "with T1's");
    assert_eq!(closed(&f.store, &t1), Some(TaskClose::Stopped));
    f.store.close_all_due();
    assert!(f
        .log
        .stored(&t2)
        .iter()
        .all(|s| *s == Some(TaskState::Working)));
    assert!(f.store.record(&t2).is_none());

    let tasks = MemTaskBlobs::default();
    let (cuts, desired) = control();
    let store = over_control(&tasks, &desired);
    let t = working_task(&store, Tasker::Uid(BOB));
    cuts.fail(Some(StoreError::Io("disk".into())));
    assert!(store.stop(&t, &Tasker::Uid(BOB)).is_err());
    cuts.fail(None);
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    let reopened = Desired::over(&cuts, 2).unwrap();
    assert_eq!(reopened.stored_cuts(), [(run(t, 1), stopped())]);
}

#[test]
fn a_stop_of_a_task_another_site_marked_stores_every_cut_before_the_close() {
    let f = fx();
    let (t1, t2, t3) = chain3(&f.store, true);
    f.store
        .mark_unenrolled(&view(&[("jin", JIN), ("suga", SUGA)]));
    assert!(f.log.seen().is_empty(), "the marks stored nothing");
    f.store.stop(&t1, &Tasker::Uid(BOB)).unwrap();
    for t in [t1, t2, t3] {
        assert_eq!(f.log.stored(&t), [Some(TaskState::Working)]);
    }
    assert_ne!(on_disk(&f.blobs, &t1), Some(TaskState::Working));

    let tasks = MemTaskBlobs::default();
    let (cuts, desired) = control();
    let store = over_control(&tasks, &desired);
    let t = working_task(&store, Tasker::Uid(BOB));
    store.mark_unenrolled(&view(&[]));
    store.stop(&t, &Tasker::Uid(BOB)).unwrap();
    desired.refresh(&store, &three());
    let reopened = Desired::over(&cuts, 2).unwrap();
    assert_eq!(reopened.stored_cuts(), [(run(t, 1), stopped())]);
    assert_eq!(closed(&store, &t), Some(TaskClose::Stopped));
}

#[test]
fn a_working_sub_task_whose_parent_is_found_ended_with_no_mark_stores_its_cut_first() {
    let f = fx();
    let t1 = working_task(&f.store, Tasker::Uid(BOB));
    let t2 = sub_task(&f.store, ("hobi", HOBI), t1, ("jin", JIN));
    f.store.start_for_test(&t2);
    f.store.stop(&t1, &Tasker::Uid(BOB)).unwrap();
    assert_eq!(on_disk(&f.blobs, &t2), Some(TaskState::Working));
    let log = Recorder::over(&f.blobs);
    let again = TaskStore::open(Box::new(f.blobs.clone()), f.clock.clone())
        .unwrap()
        .with_cut_log(log.clone());
    assert_eq!(
        again
            .due(64)
            .iter()
            .map(|d| (d.task, d.why))
            .collect::<Vec<_>>(),
        [(t2, DueFor::Close(TaskClose::ParentEnded))]
    );
    again.close_all_due();
    assert_eq!(log.stored(&t2), [Some(TaskState::Working)]);
    assert!(again.record(&t2).is_none() && on_disk(&f.blobs, &t2).is_none());
}

/// A working task given by a person, and a working task of jin's under it.
fn parent_and_sub(store: &TaskStore) -> (TaskId, TaskId) {
    let parent = working_task(store, Tasker::Uid(BOB));
    let sub = sub_task(store, ("hobi", HOBI), parent, ("jin", JIN));
    store.start_for_test(&sub);
    (parent, sub)
}

fn closing_runs(store: &TaskStore, id: &TaskId) -> Vec<TaskRun> {
    let mut cut: Vec<TaskRun> = store
        .held()
        .closing_cuts(id, stopped(), Initiator::Kernel)
        .into_iter()
        .map(|c| c.run)
        .collect();
    cut.sort();
    cut
}

fn sorted(mut runs: Vec<TaskRun>) -> Vec<TaskRun> {
    runs.sort();
    runs
}

#[test]
fn a_close_cuts_a_working_task_under_its_run_and_not_one_given_under_no_parent() {
    let store = TaskStore::new();
    let (parent, sub) = parent_and_sub(&store);
    let other = working_task(&store, Tasker::Uid(BOB));
    assert_eq!(store.record(&other).unwrap().parent, None);
    assert_eq!(
        closing_runs(&store, &parent),
        sorted(vec![run(parent, 1), run(sub, 1)])
    );
}

#[test]
fn a_close_reaches_no_further_through_a_task_under_it_that_is_no_longer_open() {
    let store = TaskStore::new();
    let (parent, sub) = parent_and_sub(&store);
    let below = sub_task(&store, ("jin", JIN), sub, ("suga", SUGA));
    store.start_for_test(&below);
    store.held().tasks.get_mut(&sub).unwrap().state = TaskState::Reported;
    assert_eq!(closing_runs(&store, &parent), [run(parent, 1)]);
}

#[test]
fn a_close_does_not_cut_a_task_given_under_another_run_of_it() {
    let store = TaskStore::new();
    let (parent, sub) = parent_and_sub(&store);
    let rec = store.held().tasks.get(&sub).unwrap().clone();
    assert_eq!(rec.parent_start, Some(1));
    store.held().tasks.get_mut(&sub).unwrap().parent_start = Some(7);
    assert_eq!(closing_runs(&store, &parent), [run(parent, 1)]);
}

#[test]
fn a_report_stores_the_cuts_of_the_tasks_it_ends_before_it_returns() {
    let f = fx();
    let (t1, t2, t3) = chain3(&f.store, true);
    f.store
        .report(&t1, &id("hobi"), HOBI, text("done"), None)
        .unwrap();
    assert_eq!(f.log.stored(&t2), [Some(TaskState::Working)]);
    assert_eq!(f.log.stored(&t3), [Some(TaskState::Working)]);
}

#[test]
fn releasing_a_held_parent_stores_its_sub_tasks_cuts_before_it_returns() {
    let f = fx();
    let (t1, t2, t3) = chain3(&f.store, true);
    f.store
        .mark_unenrolled(&crate::enrollment::Containing(three(), [HOBI].into()));
    f.store.close_all_due();
    assert_eq!(f.store.record(&t2).unwrap().state, TaskState::Held);
    assert!(f.log.stored(&t3).is_empty());
    let free = crate::enrollment::Containing(three(), BTreeSet::new());
    f.store.release(&t1, &free).unwrap();
    assert!(f.log.stored(&t3).is_empty(), "its parent is still held");
    f.store.release(&t2, &free).unwrap();
    assert_eq!(f.log.stored(&t3), [Some(TaskState::Working)]);
}

#[test]
fn only_a_task_held_while_working_is_a_held_run() {
    let f = fx();
    let working = working_task(&f.store, Tasker::Uid(BOB));
    let queued = held_by(&f.store, Tasker::Uid(BOB));
    let reported = working_task(&f.store, Tasker::Uid(BOB));
    f.store
        .report(&reported, &id("hobi"), HOBI, text("done"), None)
        .unwrap();
    let bob = containing(&[BOB]);
    f.store.mark_unenrolled(&bob);
    f.store.close_all_due();
    for t in [working, queued, reported] {
        assert_eq!(f.store.record(&t).unwrap().state, TaskState::Held, "{t:?}");
    }
    let held: Vec<TaskId> = f.store.stop_facts(&bob).held.into_keys().collect();
    assert_eq!(held, [working]);
}

#[test]
fn run_now_names_every_state_of_a_run() {
    let f = fx();
    let start_of = |t: &TaskId| f.store.working(t, &id("hobi"), HOBI).unwrap().start;
    let now = |t: &TaskId, start: u64| f.store.run_now(t, start);

    let working = working_task(&f.store, Tasker::Uid(BOB));
    let start = start_of(&working);
    assert_eq!(now(&working, start), RunNow::Working);
    assert_eq!(now(&working, start + 1), RunNow::Cut, "another start");

    let marked = working_task(&f.store, Tasker::Uid(BOB));
    let start = start_of(&marked);
    f.log.refuse(true);
    assert!(f.store.stop(&marked, &Tasker::Uid(BOB)).is_err());
    f.log.refuse(false);
    assert_eq!(f.store.record(&marked).unwrap().state, TaskState::Working);
    assert_eq!(now(&marked, start), RunNow::Closed, "a closing mark");

    let closed = working_task(&f.store, Tasker::Uid(BOB));
    let start = start_of(&closed);
    f.store.stop(&closed, &Tasker::Uid(BOB)).unwrap();
    assert_eq!(f.store.record(&closed).unwrap().state, TaskState::Closed);
    assert_eq!(now(&closed, start), RunNow::Closed);

    let reported = working_task(&f.store, Tasker::Uid(BOB));
    let start = start_of(&reported);
    f.store
        .report(&reported, &id("hobi"), HOBI, text("r"), None)
        .unwrap();
    assert_eq!(
        f.store.record(&reported).unwrap().state,
        TaskState::Reported
    );
    assert_eq!(now(&reported, start), RunNow::Closed);

    let removed = held_by(&TaskStore::new(), Tasker::Uid(BOB));
    assert_eq!(now(&removed, 1), RunNow::Closed, "no live record");

    let held = working_task(&f.store, Tasker::Uid(1501));
    let start = start_of(&held);
    f.store.mark_unenrolled(&containing(&[1501]));
    assert_eq!(f.store.record(&held).unwrap().state, TaskState::Working);
    assert!(f.store.hold_mark(&held).is_some());
    assert_eq!(now(&held, start), RunNow::Cut, "a holding mark");
    f.store.close_all_due();
    assert_eq!(f.store.record(&held).unwrap().state, TaskState::Held);
    assert_eq!(now(&held, start), RunNow::Cut, "held");
    f.store.release(&held, &containing(&[])).unwrap();
    assert_eq!(f.store.record(&held).unwrap().state, TaskState::Queued);
    assert_eq!(now(&held, start), RunNow::Cut, "queued after a release");
}

#[test]
fn run_now_reads_an_ended_parent_with_no_mark_as_closed() {
    let f = fx();
    let t1 = working_task(&f.store, Tasker::Uid(BOB));
    let t2 = sub_task(&f.store, ("hobi", HOBI), t1, ("jin", JIN));
    f.store.start_for_test(&t2);
    f.store.stop(&t1, &Tasker::Uid(BOB)).unwrap();
    assert_eq!(on_disk(&f.blobs, &t2), Some(TaskState::Working));
    let again = TaskStore::open(Box::new(f.blobs.clone()), f.clock.clone()).unwrap();
    assert_eq!(again.record(&t2).unwrap().state, TaskState::Working);
    assert_eq!(again.hold_mark(&t2), None);
    assert_eq!(again.run_now(&t2, 0), RunNow::Closed);
}

#[test]
fn a_stop_all_stores_each_cut_while_its_task_is_still_working_on_disk() {
    let f = fx();
    let working = working_task(&f.store, Tasker::Uid(BOB));
    let all = f
        .store
        .stop_all_of(
            &*f.log,
            &three(),
            BOB,
            Initiator::Person,
            std::time::Duration::from_secs(60),
        )
        .unwrap();
    assert_eq!(all.stopped, 1);
    assert_eq!(f.log.stored(&working), [Some(TaskState::Working)]);
    assert_eq!(f.log.seen()[0].0.cause, stopped());
    assert_eq!(f.log.seen()[0].0.by, Initiator::Person);
    assert_eq!(on_disk(&f.blobs, &working), Some(TaskState::Closed));
}

#[test]
fn each_cut_names_the_tasker_of_its_own_record() {
    let f = fx();
    let (t1, t2, t3) = chain3(&f.store, true);
    let want = [
        (run(t1, 1), Tasker::Uid(BOB)),
        (
            run(t2, 1),
            Tasker::Agent {
                agent: "hobi".into(),
                uid: HOBI,
            },
        ),
        (
            run(t3, 1),
            Tasker::Agent {
                agent: "jin".into(),
                uid: JIN,
            },
        ),
    ];
    let taskers = |cuts: Vec<NewCut>| {
        let mut named: Vec<(TaskRun, Tasker)> =
            cuts.into_iter().map(|c| (c.run, c.tasker)).collect();
        named.sort_by_key(|(r, _)| *r);
        named.dedup();
        named
    };
    let mut want = want.to_vec();
    want.sort_by_key(|(r, _)| *r);
    assert_eq!(
        taskers(
            f.store
                .held()
                .closing_cuts(&t1, stopped(), Initiator::Kernel)
        ),
        want
    );
    f.store.stop(&t1, &Tasker::Uid(BOB)).unwrap();
    assert_eq!(taskers(f.store.take_cuts()), want, "marked and ended under");
    let stored = f.log.seen().into_iter().map(|(c, _)| c).collect();
    assert_eq!(taskers(stored), want, "stored before the close");
}

#[test]
fn a_hold_names_who_is_contained_and_a_close_names_nobody() {
    let held_for = |cuts: Vec<NewCut>| -> Vec<(TaskRun, CutCause, Option<String>)> {
        let mut got: Vec<_> = cuts
            .into_iter()
            .map(|c| (c.run, c.cause, c.held_for))
            .collect();
        got.sort_by_key(|(r, _, _)| *r);
        got
    };
    let sorted = |mut want: Vec<(TaskRun, CutCause, Option<String>)>| {
        want.sort_by_key(|(r, _, _)| *r);
        want
    };
    let f = fx();
    let (t1, t2, _) = chain3(&f.store, true);
    f.store
        .mark_unenrolled(&crate::enrollment::Containing(three(), [HOBI].into()));
    assert_eq!(
        held_for(f.store.take_cuts()),
        sorted(vec![
            (
                run(t1, 1),
                CutCause::Hold(Contained::Agent),
                Some("agent:hobi".into())
            ),
            (
                run(t2, 1),
                CutCause::Hold(Contained::Tasker),
                Some("agent:hobi".into())
            ),
        ]),
        "hobi's own run, and the run hobi gave jin under a person's task"
    );
    let f = fx();
    let (t1, t2, t3) = chain3(&f.store, true);
    f.store
        .mark_unenrolled(&crate::enrollment::Containing(three(), [BOB].into()));
    assert_eq!(
        held_for(f.store.take_cuts()),
        sorted(vec![
            (
                run(t1, 1),
                CutCause::Hold(Contained::Tasker),
                Some("uid:1000".into())
            ),
            (
                run(t2, 1),
                CutCause::Hold(Contained::Root),
                Some("uid:1000".into())
            ),
            (
                run(t3, 1),
                CutCause::Hold(Contained::Root),
                Some("uid:1000".into())
            ),
        ]),
        "a person at the root of agents' sub-tasks"
    );
    let f = fx();
    let top = working_task(
        &f.store,
        Tasker::Agent {
            agent: "jin".into(),
            uid: JIN,
        },
    );
    let under = sub_task(&f.store, ("hobi", HOBI), top, ("suga", SUGA));
    f.store.start_for_test(&under);
    f.store
        .mark_unenrolled(&crate::enrollment::Containing(three(), [JIN].into()));
    assert_eq!(
        held_for(f.store.take_cuts()),
        sorted(vec![
            (
                run(top, 1),
                CutCause::Hold(Contained::Tasker),
                Some("agent:jin".into())
            ),
            (
                run(under, 1),
                CutCause::Hold(Contained::Root),
                Some("agent:jin".into())
            ),
        ]),
        "an agent at the root"
    );
    let f = fx();
    let (t1, t2, t3) = chain3(&f.store, true);
    f.store.stop(&t1, &Tasker::Uid(BOB)).unwrap();
    assert_eq!(
        held_for(f.store.take_cuts()),
        sorted(vec![
            (run(t1, 1), stopped(), None),
            (run(t2, 1), parent_ended(), None),
            (run(t3, 1), parent_ended(), None),
        ])
    );
}
