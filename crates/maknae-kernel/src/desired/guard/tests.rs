use std::collections::BTreeSet;

use maknae_proto::Tasker;

use super::*;
use crate::enrollment::{Containing, FixedEnrollment};
use crate::task::CitedTask;
use crate::test_fixtures::Swap;

const HOBI: u32 = 2001;
const BOB: u32 = 1000;

fn hobi() -> AgentId {
    AgentId::parse("hobi").unwrap()
}

fn enrolled() -> FixedEnrollment {
    FixedEnrollment([(hobi(), HOBI)].into())
}

fn containing(uids: &[u32]) -> Containing<FixedEnrollment> {
    Containing(enrolled(), uids.iter().copied().collect())
}

struct Fx {
    desired: Arc<Desired>,
    tasks: Arc<TaskStore>,
    view: Arc<Swap>,
    guards: Guards,
}

fn fx() -> Fx {
    let desired = Desired::in_memory(1).unwrap();
    let tasks = Arc::new(TaskStore::new().with_cut_log(desired.clone()));
    let view = Arc::new(Swap::over(enrolled()));
    let guards = Guards::new(Arc::clone(&desired), Arc::clone(&tasks), view.clone());
    Fx {
        desired,
        tasks,
        view,
        guards,
    }
}

impl Fx {
    fn working(&self) -> CitedTask {
        crate::test_fixtures::cited_task_in(&self.tasks, "hobi", HOBI, Vec::new())
    }

    fn guard_on(&self, cited: &CitedTask) -> Guard {
        let stamp = TaskStamp::of(cited);
        self.guards.guard(HOBI, Some(&hobi()), Some(&stamp), 0)
    }

    fn publish(&self, view: &dyn EnrollmentView) {
        self.desired.refresh(&self.tasks, view);
    }

    fn stop(&self, cited: &CitedTask) {
        self.tasks
            .stop(&cited.signed.task.task_id, &Tasker::Uid(BOB))
            .unwrap();
    }
}

#[test]
fn a_guard_scopes_what_it_was_made_for() {
    let f = fx();
    let cited = f.working();
    let g = f.guard_on(&cited);
    assert_eq!(
        g.scope(),
        &WorkScope {
            uid: HOBI,
            agent: Some("hobi".into()),
            task: Some(TaskRun {
                task: cited.signed.task.task_id,
                run: cited.run,
            }),
            since: 0,
        }
    );
    let person = f.guards.guard(BOB, None, None, 0);
    assert_eq!(
        person.scope(),
        &WorkScope {
            uid: BOB,
            agent: None,
            task: None,
            since: 0,
        }
    );
}

#[test]
fn a_guards_debug_output_names_its_scope() {
    let shown = format!("{:?}", fx().guards.guard(BOB, None, None, 0));
    assert_eq!(
        shown,
        format!(
            "Guard {{ scope: WorkScope {{ uid: {BOB}, agent: None, task: None, since: 0 }}, cited: None, .. }}"
        )
    );
}

#[test]
fn a_guard_trips_on_the_cited_run_the_containment_and_the_set_and_on_nothing_else() {
    let f = fx();
    let cited = f.working();
    let other = f.working();
    let mut g = f.guard_on(&cited);
    let mut person = f.guards.guard(BOB, None, None, 0);
    assert_eq!(g.check(), None);
    assert_eq!(person.check(), None);

    f.stop(&other);
    f.view.set(containing(&[4242]));
    f.publish(&containing(&[4242]));
    assert!(
        !f.desired.kernel().borrow().is_empty(),
        "another run is cut"
    );
    assert_eq!(g.check(), None, "another task's stop and another uid");
    assert_eq!(person.check(), None);

    f.view.set(containing(&[BOB]));
    assert_eq!(
        person.check(),
        Some(Tripped::Stopped(ResourceKind::User)),
        "the person's containment, read from the view"
    );
    f.view.set(enrolled());
    assert_eq!(person.check(), None, "a release lifts it");

    f.desired.inject_site(true);
    f.publish(&enrolled());
    assert_eq!(person.check(), Some(Tripped::Stopped(ResourceKind::Site)));
    assert_eq!(g.check(), Some(Tripped::Stopped(ResourceKind::Site)));
    f.desired.inject_site(false);
    f.publish(&enrolled());
    assert_eq!(g.check(), None);

    f.stop(&cited);
    assert_eq!(g.check(), Some(Tripped::Closed), "the cited run");
}

#[test]
fn a_guard_reads_the_run_it_was_cited_at_not_a_later_one() {
    let f = fx();
    let cited = f.working();
    let id = cited.signed.task.task_id;
    let mut g = f.guard_on(&cited);
    f.tasks.mark_unenrolled(&containing(&[BOB]));
    f.tasks.close_all_due();
    f.tasks.release(&id, &enrolled()).unwrap();
    f.tasks.start_for_test(&id);
    let resumed = f.tasks.working(&id, &hobi(), HOBI).unwrap();
    assert_eq!(resumed.run, cited.run + 1);
    let mut later = f.guard_on(&resumed);
    f.publish(&enrolled());
    assert_eq!(
        later.check(),
        None,
        "the earlier run's cut covers no later run"
    );
    assert_eq!(g.check(), Some(Tripped::Stopped(ResourceKind::Task)));
}

#[test]
fn a_tasker_stop_is_named_task_closed_whichever_wake_comes_first() {
    for published in [false, true] {
        let f = fx();
        let cited = f.working();
        let mut g = f.guard_on(&cited);
        f.desired
            .reconcile([super::super::Component::Egress].into());
        f.stop(&cited);
        if published {
            f.publish(&enrolled());
            assert!(f
                .desired
                .kernel()
                .borrow()
                .contains(&Resource::Task(TaskRun {
                    task: cited.signed.task.task_id,
                    run: cited.run,
                })));
        }
        assert_eq!(g.check(), Some(Tripped::Closed), "published: {published}");
        assert_eq!(g.check().map(Tripped::name), Some("task-closed"));
    }
}

#[test]
fn a_hold_is_named_control_stop_task_before_and_after_its_entry_is_published() {
    for published in [false, true] {
        let f = fx();
        let cited = f.working();
        let mut g = f.guard_on(&cited);
        f.tasks.mark_unenrolled(&containing(&[BOB]));
        if published {
            f.publish(&containing(&[BOB]));
            assert!(!f.desired.kernel().borrow().is_empty());
        }
        assert_eq!(
            g.check(),
            Some(Tripped::Stopped(ResourceKind::Task)),
            "published: {published}"
        );
        assert_eq!(g.check().map(Tripped::name), Some("control-stop-task"));
    }
}

#[test]
fn containing_the_agent_is_named_control_stop_agent_before_and_after_its_tasks_are_marked() {
    for marked in [false, true] {
        let f = fx();
        let cited = f.working();
        let mut g = f.guard_on(&cited);
        f.view.set(containing(&[HOBI]));
        if marked {
            f.tasks.mark_unenrolled(&containing(&[HOBI]));
            f.publish(&containing(&[HOBI]));
            assert!(f.tasks.hold_mark(&cited.signed.task.task_id).is_some());
        }
        assert_eq!(
            g.check(),
            Some(Tripped::Stopped(ResourceKind::Agent)),
            "marked: {marked}"
        );
        assert_eq!(g.check().map(Tripped::name), Some("control-stop-agent"));
    }
}

#[test]
fn when_several_entries_cover_the_widest_kind_is_named() {
    let f = fx();
    let cited = f.working();
    let mut g = f.guard_on(&cited);
    let mut person = f.guards.guard(BOB, None, None, 0);
    let both = containing(&[HOBI, BOB]);
    f.tasks.mark_unenrolled(&both);
    f.publish(&both);
    let set = f.desired.kernel().borrow().clone();
    assert!(set.contains(&Resource::Agent("hobi".into())));
    assert!(set.contains(&Resource::User(BOB)));
    assert!(set.iter().any(|r| matches!(r, Resource::Task(_))));
    assert_eq!(g.check(), Some(Tripped::Stopped(ResourceKind::Agent)));
    assert_eq!(person.check(), Some(Tripped::Stopped(ResourceKind::User)));
    f.desired.inject_site(true);
    f.publish(&both);
    assert_eq!(g.check(), Some(Tripped::Stopped(ResourceKind::Site)));
    assert_eq!(person.check(), Some(Tripped::Stopped(ResourceKind::Site)));
}

#[test]
fn a_kernel_entry_alone_trips_a_guard_whose_view_and_run_say_nothing() {
    let f = fx();
    let cited = f.working();
    let mut g = f.guard_on(&cited);
    let mut person = f.guards.guard(BOB, None, None, 0);
    f.publish(&containing(&[HOBI, BOB]));
    assert_eq!(g.check(), Some(Tripped::Stopped(ResourceKind::Agent)));
    assert_eq!(person.check(), Some(Tripped::Stopped(ResourceKind::User)));
}

#[test]
fn work_with_no_task_trips_once_its_agent_is_not_enrolled_at_its_uid() {
    let f = fx();
    let mut g = f.guards.guard(HOBI, Some(&hobi()), None, 0);
    let mut person = f.guards.guard(BOB, None, None, 0);
    assert_eq!(g.check(), None);
    f.view.set(FixedEnrollment(Default::default()));
    assert_eq!(g.check(), Some(Tripped::Stopped(ResourceKind::Agent)));
    assert_eq!(person.check(), None, "a person's work has no agent to lose");
    f.view.set(FixedEnrollment([(hobi(), HOBI + 1)].into()));
    assert_eq!(g.check(), Some(Tripped::Stopped(ResourceKind::Agent)));
    f.view.set(enrolled());
    assert_eq!(g.check(), None);
}

/// A view whose first read of hobi's enrollment answers as before and then finishes his
/// removal: the reload installs without him and the kernel's entry goes.
struct FinishesOnRead {
    removing: std::sync::Mutex<Option<crate::desired::Removing>>,
    desired: Arc<Desired>,
    tasks: Arc<TaskStore>,
    gone: std::sync::atomic::AtomicBool,
}

impl FinishesOnRead {
    fn now(&self) -> FixedEnrollment {
        match self.gone.load(std::sync::atomic::Ordering::SeqCst) {
            true => FixedEnrollment(Default::default()),
            false => enrolled(),
        }
    }
}

impl EnrollmentView for FinishesOnRead {
    fn agent_uid(&self, id: &AgentId) -> Option<u32> {
        let answer = self.now().agent_uid(id);
        if let Some(removing) = self.removing.lock().unwrap().take() {
            self.gone.store(true, std::sync::atomic::Ordering::SeqCst);
            drop(removing);
            self.desired.refresh(&self.tasks, &self.now());
        }
        answer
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
    fn board(&self, agent: &AgentId) -> bool {
        self.now().board(agent)
    }
}

#[tokio::test(start_paused = true)]
async fn a_removal_that_finishes_between_the_guards_reads_still_trips_it() {
    let desired = Desired::in_memory(1).unwrap();
    let tasks = Arc::new(TaskStore::new().with_cut_log(desired.clone()));
    let removing = desired
        .stop_before_removal(
            &tasks,
            &enrolled(),
            BTreeSet::from([(hobi(), HOBI)]),
            Duration::ZERO,
        )
        .await;
    let view = Arc::new(FinishesOnRead {
        removing: std::sync::Mutex::new(Some(removing)),
        desired: Arc::clone(&desired),
        tasks: Arc::clone(&tasks),
        gone: Default::default(),
    });
    let guards = Guards::new(Arc::clone(&desired), tasks, view.clone());
    let mut g = guards.guard(HOBI, Some(&hobi()), None, 0);
    assert_eq!(g.check(), Some(Tripped::Stopped(ResourceKind::Agent)));
    assert!(view.gone.load(std::sync::atomic::Ordering::SeqCst));
    assert!(
        desired.kernel().borrow().is_empty(),
        "the kernel's entry went"
    );
}

#[tokio::test(start_paused = true)]
async fn an_agent_a_reload_is_removing_trips_its_guards_until_the_reload_installs() {
    let f = fx();
    let cited = f.working();
    let mut g = f.guard_on(&cited);
    let removing = f
        .desired
        .stop_before_removal(
            &f.tasks,
            &enrolled(),
            BTreeSet::from([(hobi(), HOBI)]),
            Duration::ZERO,
        )
        .await;
    assert_eq!(g.check(), Some(Tripped::Stopped(ResourceKind::Agent)));
    drop(removing);
    f.publish(&enrolled());
    assert_eq!(g.check(), None);
}

#[tokio::test(start_paused = true)]
async fn ended_resolves_at_once_for_a_guard_already_tripped() {
    let f = fx();
    let cited = f.working();
    let mut g = f.guard_on(&cited);
    f.stop(&cited);
    let ended = tokio::time::timeout(Duration::ZERO, g.ended()).await;
    assert_eq!(ended, Ok(Tripped::Closed));
}

#[test]
fn ended_yields_to_its_caller_while_nothing_trips() {
    let (yielded, seen) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let pending = rt.block_on(async {
            let f = fx();
            let cited = f.working();
            let mut g = f.guard_on(&cited);
            tokio::select! {
                biased;
                _ = g.ended() => false,
                () = std::future::ready(()) => true,
            }
        });
        let _ = yielded.send(pending);
    });
    let seen = seen.recv_timeout(std::time::Duration::from_secs(10));
    assert_eq!(seen, Ok(true), "ended() returned control untripped");
}

fn ended_with_gone_senders(kernel_gone: bool, stops_gone: bool) -> Result<(), String> {
    let (done, seen) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        let checked = rt.block_on(async {
            let f = fx();
            let cited = f.working();
            let mut g = f.guard_on(&cited);
            if kernel_gone {
                g.kernel = watch::channel(Arc::new(Vec::new())).1;
            }
            if stops_gone {
                g.stops = watch::channel(0).1;
            }
            let quiet = tokio::time::timeout(TASK_TICK * 3, g.ended()).await;
            if quiet.is_ok() {
                return Err("it tripped with nothing stopped".to_owned());
            }
            let tasks = Arc::clone(&f.tasks);
            let id = cited.signed.task.task_id;
            tokio::spawn(async move {
                tokio::time::sleep(TASK_TICK / 2).await;
                tasks.stop(&id, &Tasker::Uid(BOB)).unwrap();
            });
            let at = tokio::time::Instant::now();
            let ended = tokio::time::timeout(TASK_TICK * 2, g.ended()).await;
            if ended != Ok(Tripped::Closed) {
                return Err(format!("the next read gave {ended:?}"));
            }
            let read_at = if stops_gone { TASK_TICK } else { TASK_TICK / 2 };
            if at.elapsed() != read_at {
                return Err(format!("read at {:?}, not {read_at:?}", at.elapsed()));
            }
            Ok(())
        });
        let _ = done.send(checked);
    });
    seen.recv_timeout(std::time::Duration::from_secs(10))
        .map_err(|_| "ended() never returned control".to_owned())?
}

#[test]
fn a_gone_sender_leaves_ended_waiting_for_the_tick_and_tripping_on_the_next_read() {
    for (kernel_gone, stops_gone) in [(true, false), (false, true), (true, true)] {
        assert_eq!(
            ended_with_gone_senders(kernel_gone, stops_gone),
            Ok(()),
            "kernel sender gone: {kernel_gone}, stops sender gone: {stops_gone}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn ended_waits_while_nothing_trips_and_wakes_on_a_stop_before_any_tick() {
    let f = fx();
    let cited = f.working();
    let mut g = f.guard_on(&cited);
    let quiet = tokio::time::timeout(TASK_TICK * 3, g.ended()).await;
    assert!(quiet.is_err(), "nothing trips it");
    let tasks = Arc::clone(&f.tasks);
    let id = cited.signed.task.task_id;
    let at = tokio::time::Instant::now();
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        tasks.stop(&id, &Tasker::Uid(BOB)).unwrap();
    });
    let ended = tokio::time::timeout(TASK_TICK * 2, g.ended()).await;
    assert_eq!(ended, Ok(Tripped::Closed));
    assert!(at.elapsed() < TASK_TICK, "woken by the stop, not the tick");
}

#[tokio::test(start_paused = true)]
async fn ended_wakes_on_the_kernels_set_and_reads_the_view_each_tick() {
    let f = fx();
    let cited = f.working();
    let mut g = f.guard_on(&cited);
    let desired = Arc::clone(&f.desired);
    let tasks = Arc::clone(&f.tasks);
    let at = tokio::time::Instant::now();
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        desired.inject_site(true);
        desired.refresh(&tasks, &enrolled());
    });
    let ended = tokio::time::timeout(TASK_TICK * 2, g.ended()).await;
    assert_eq!(ended, Ok(Tripped::Stopped(ResourceKind::Site)));
    assert!(at.elapsed() < TASK_TICK, "woken by the set, not the tick");

    let f = fx();
    let cited = f.working();
    let mut g = f.guard_on(&cited);
    let at = tokio::time::Instant::now();
    let view = Arc::clone(&f.view);
    tokio::spawn(async move {
        tokio::task::yield_now().await;
        view.set(containing(&[HOBI]));
    });
    let ended = tokio::time::timeout(TASK_TICK * 2, g.ended()).await;
    assert_eq!(ended, Ok(Tripped::Stopped(ResourceKind::Agent)));
    assert_eq!(
        at.elapsed(),
        TASK_TICK,
        "a view change rings nothing; the tick reads it"
    );
}

#[test]
fn each_tripped_cause_has_its_name() {
    for (t, name) in [
        (Tripped::Closed, "task-closed"),
        (Tripped::Stopped(ResourceKind::Task), "control-stop-task"),
        (Tripped::Stopped(ResourceKind::Agent), "control-stop-agent"),
        (Tripped::Stopped(ResourceKind::User), "control-stop-user"),
        (Tripped::Stopped(ResourceKind::Site), "control-stop-site"),
    ] {
        assert_eq!(t.name(), name);
    }
}

#[test]
fn a_guard_stamped_after_the_stop_does_not_trip_and_one_stamped_before_ends_stopped_work() {
    let f = fx();
    let through = f.desired.since();
    let mut before = f.guards.guard(BOB, None, None, through);
    let mut after = f.guards.guard(BOB, None, None, through + 1);
    let mut hobis = f.guards.guard(HOBI, Some(&hobi()), None, through);
    let stop = f.desired.stop_person(
        &f.tasks,
        &enrolled(),
        BOB,
        &[],
        std::time::Duration::from_secs(60),
        crate::desired::Initiator::Person,
        &crate::desired::wall_ms,
    );
    assert_eq!(stop.through, through);
    assert_eq!(before.check(), Some(Tripped::StoppedWork));
    assert_eq!(Tripped::StoppedWork.name(), "control-stop-user-work");
    assert_eq!(after.check(), None, "stamped after the stop");
    assert_eq!(hobis.check(), None, "another uid's work");

    f.view.set(containing(&[BOB]));
    assert_eq!(
        before.check(),
        Some(Tripped::Stopped(ResourceKind::User)),
        "a containment from the view"
    );
    f.publish(&containing(&[BOB]));
    f.view.set(enrolled());
    assert_eq!(
        before.check(),
        Some(Tripped::Stopped(ResourceKind::User)),
        "a containment in the kernel's set ranks before the stop of their work"
    );
    f.desired.inject_site(true);
    f.publish(&enrolled());
    assert_eq!(before.check(), Some(Tripped::Stopped(ResourceKind::Site)));
}
