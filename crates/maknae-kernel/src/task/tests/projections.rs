//! D2's projections and their retirement, from the facts of a real `TaskStore`.
use super::cuts::{apply_all, control, idle, over_control, run, sub_task, three, working_task};
use super::*;
use crate::desired::{Component, Desired};
use crate::enrollment::{Containing, Load};
use crate::task_store::{name_of, MemTaskBlobs};
use maknae_proto::desired::{AgentResource, Resource};

struct Wired {
    tasks: MemTaskBlobs,
    cuts: MemTaskBlobs,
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
    d.member(c).borrow().stopped.iter().cloned().collect()
}

fn task_of(t: TaskId, r: u64) -> Resource {
    Resource::Task(run(t, r))
}

fn components() -> Vec<Component> {
    vec![
        Component::Agent(id("hobi")),
        Component::Agent(id("jin")),
        Component::Helper(id("hobi")),
        Component::Helper(id("jin")),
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
        stopped_of(&w.desired, &Component::Helper(id("hobi"))),
        [task_of(t1, 1)].into()
    );
    assert_eq!(
        stopped_of(&w.desired, &Component::Helper(id("jin"))),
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
        *w.desired.agent(&id("hobi")).stopped,
        [AgentResource::Task(run(t1, 1)), AgentResource::Agent]
    );
    assert_eq!(
        *w.desired.agent(&id("jin")).stopped,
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
        *w.desired.agent(&id("hobi")).stopped,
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
        *w.desired.agent(&id("hobi")).stopped,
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
            stopped_of(&w.desired, &Component::Helper(id(helper))),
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
    let again = Desired::open(Box::new(w.cuts.clone()), 2).unwrap();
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
    };
    assert!(!crate::desired::Projection::Member(got).covers(&resumed));
}

#[test]
fn a_held_task_stays_in_every_projection_while_it_is_held_even_once_applied() {
    let held = [
        Component::Agent(id("hobi")),
        Component::Helper(id("hobi")),
        Component::Runner(maknae_vault::Audience::Agents),
        Component::Egress,
        Component::Proxy,
    ];
    let w = wired(&held);
    let t = working_task(&w.store, Tasker::Uid(BOB));
    hold(&w.store, &[BOB]);
    w.desired.refresh(&w.store, &containing(&[BOB]));
    for c in &held {
        let g = w.desired.member(c).borrow().generation;
        let ack = maknae_proto::desired::Ack {
            epoch: 1,
            received: g,
            applied: maknae_proto::desired::Applied::Through(g),
        };
        w.desired.acknowledged(c, &ack);
    }
    w.desired.refresh(&w.store, &containing(&[BOB]));
    assert_eq!(w.store.record(&t).unwrap().state, TaskState::Held);
    for c in held.iter().filter(|c| !matches!(c, Component::Agent(_))) {
        assert!(stopped_of(&w.desired, c).contains(&task_of(t, 1)), "{c:?}");
    }
    assert_eq!(
        *w.desired.agent(&id("hobi")).stopped,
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
    let before = w.desired.member(&Component::Egress).borrow().generation;
    assert_eq!(
        stopped_of(&w.desired, &Component::Egress),
        [task_of(t, 1)].into()
    );
    w.store.release(&t, &containing(&[])).unwrap();
    w.desired.refresh(&w.store, &containing(&[]));
    let after = w.desired.member(&Component::Egress).borrow().clone();
    assert_eq!(after.generation, before + 1);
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
    w.desired
        .reconcile([Component::Helper(id("hobi")), Component::Helper(id("jin"))].into());
    assert_eq!(
        stopped_of(&w.desired, &Component::Helper(id("hobi"))),
        [task_of(t, 1)].into()
    );
    assert!(stopped_of(&w.desired, &Component::Helper(id("jin"))).is_empty());
    apply_all(&w.desired, &Component::Helper(id("hobi")), 1);
    w.desired.refresh(&w.store, &three());
    assert!(
        w.desired.stored_cuts().is_empty(),
        "the dropped egress owes nothing"
    );
}
