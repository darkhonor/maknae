//! Liveness, the kernel's channel and the control records.
use super::*;
use crate::desired::for_test::Kept;
use crate::task::{CutCause, NewCut, StopFacts};
use maknae_config::AgentId;
use maknae_proto::desired::{ApplyFailure, TaskRun};
use maknae_proto::{TaskClose, TaskId};
use maknae_vault::Audience;

fn id(s: &str) -> AgentId {
    AgentId::parse(s).unwrap()
}

fn set(cs: &[Component]) -> BTreeSet<Component> {
    cs.iter().cloned().collect()
}

fn egress_proxy() -> BTreeSet<Component> {
    set(&[Component::Egress, Component::Proxy])
}

fn ticks(s: &Status, n: u32) -> Vec<Transition> {
    (0..n).flat_map(|_| s.tick()).collect()
}

/// Egress and the proxy tracked, both having answered once and then missed nothing.
fn both_answered() -> Status {
    let s = Status::default();
    s.track(&egress_proxy());
    s.exchanged(&Component::Egress);
    s.exchanged(&Component::Proxy);
    assert!(s.tick().is_empty());
    s
}

#[test]
fn six_missed_exchanges_mark_the_channel_lost_once_and_one_exchange_recovers_it_once() {
    let s = both_answered();
    let mut got = Vec::new();
    for _ in 0..CONTROL_MISSED_MAX {
        s.exchanged(&Component::Proxy);
        got.extend(s.tick());
    }
    assert_eq!(got, [Transition::Lost(Component::Egress)]);
    assert_eq!(s.lost(&Component::Egress), Some(true));
    s.exchanged(&Component::Proxy);
    assert!(s.tick().is_empty(), "lost once");
    s.exchanged(&Component::Egress);
    assert_eq!(s.lost(&Component::Egress), Some(false));
    assert_eq!(s.drain(), [Transition::Recovered(Component::Egress)]);
    s.exchanged(&Component::Egress);
    assert!(s.drain().is_empty(), "recovered once");
}

#[test]
fn five_do_not() {
    let s = both_answered();
    for _ in 1..CONTROL_MISSED_MAX {
        s.exchanged(&Component::Proxy);
        assert!(s.tick().is_empty());
    }
    assert_eq!(s.lost(&Component::Egress), Some(false));
    s.exchanged(&Component::Egress);
    assert!(
        s.drain().is_empty(),
        "nothing was lost, so nothing recovers"
    );
}

#[test]
fn every_member_silent_at_once_is_each_named_and_the_kernels_channel_beside_them() {
    let s = both_answered();
    assert_eq!(
        ticks(&s, CONTROL_MISSED_MAX),
        [
            Transition::Lost(Component::Egress),
            Transition::Lost(Component::Proxy),
            Transition::KernelLost,
        ]
    );
    assert_eq!(s.view()[2], "kernel_channel=lost");
    assert!(ticks(&s, 3).is_empty());
    s.exchanged(&Component::Proxy);
    assert_eq!(
        s.drain(),
        [
            Transition::KernelRecovered,
            Transition::Recovered(Component::Proxy),
        ]
    );
    assert_eq!(s.view()[2], "kernel_channel=ok");
    s.exchanged(&Component::Egress);
    assert_eq!(
        s.drain(),
        [Transition::Recovered(Component::Egress)],
        "the kernel recovers once and every member by name"
    );
}

#[test]
fn a_member_lost_before_the_rest_is_named_once_and_the_last_with_the_kernel() {
    let s = both_answered();
    for _ in 0..CONTROL_MISSED_MAX - 1 {
        s.exchanged(&Component::Proxy);
        assert!(s.tick().is_empty());
    }
    s.exchanged(&Component::Proxy);
    assert_eq!(s.tick(), [Transition::Lost(Component::Egress)]);
    assert_eq!(
        ticks(&s, CONTROL_MISSED_MAX),
        [Transition::Lost(Component::Proxy), Transition::KernelLost]
    );
    s.exchanged(&Component::Egress);
    assert_eq!(
        s.drain(),
        [
            Transition::KernelRecovered,
            Transition::Recovered(Component::Egress),
        ]
    );
}

#[test]
fn the_kernels_channel_is_lost_when_the_last_answering_member_leaves_and_the_rest_are_lost() {
    let s = both_answered();
    let mut got = Vec::new();
    for _ in 0..CONTROL_MISSED_MAX {
        s.exchanged(&Component::Egress);
        got.extend(s.tick());
    }
    assert_eq!(got, [Transition::Lost(Component::Proxy)]);
    s.track(&set(&[Component::Proxy]));
    assert_eq!(s.tick(), [Transition::KernelLost]);
    assert!(s.tick().is_empty());
}

#[test]
fn the_kernels_channel_is_not_lost_while_nothing_is_tracked() {
    let s = both_answered();
    ticks(&s, CONTROL_MISSED_MAX);
    assert_eq!(s.view()[2], "kernel_channel=lost");
    s.track(&BTreeSet::new());
    assert_eq!(s.view(), ["members=0", "lost=0", "kernel_channel=ok"]);
    s.track(&egress_proxy());
    s.exchanged(&Component::Proxy);
    assert!(s.drain().is_empty(), "nothing it was told of is recovered");
}

#[test]
fn a_member_tracked_after_the_kernels_channel_was_lost_recovers_it_alone() {
    let s = Status::default();
    s.track(&set(&[Component::Egress]));
    s.exchanged(&Component::Egress);
    ticks(&s, CONTROL_MISSED_MAX + 1);
    s.track(&egress_proxy());
    s.exchanged(&Component::Proxy);
    assert_eq!(s.drain(), [Transition::KernelRecovered]);
    assert_eq!(s.view(), ["members=2", "lost=1", "kernel_channel=ok"]);
}

#[test]
fn a_member_that_never_answered_is_lost_at_the_sixth_miss() {
    let s = Status::default();
    s.track(&egress_proxy());
    for _ in 1..CONTROL_MISSED_MAX {
        s.exchanged(&Component::Proxy);
        assert!(s.tick().is_empty());
    }
    s.exchanged(&Component::Proxy);
    assert_eq!(s.tick(), [Transition::Lost(Component::Egress)]);
    assert_eq!(s.lost(&Component::Egress), Some(true));
}

#[test]
fn a_component_no_longer_tracked_is_forgotten_and_an_untracked_answer_ignored() {
    let s = both_answered();
    for _ in 0..CONTROL_MISSED_MAX {
        s.exchanged(&Component::Proxy);
        s.tick();
    }
    assert_eq!(s.lost(&Component::Egress), Some(true));
    s.track(&set(&[Component::Proxy]));
    assert_eq!(s.lost(&Component::Egress), None);
    s.exchanged(&Component::Egress);
    assert_eq!(s.lost(&Component::Egress), None);
    assert!(s.drain().is_empty(), "an untracked answer recovers nothing");
    s.track(&egress_proxy());
    assert_eq!(
        s.lost(&Component::Egress),
        Some(false),
        "tracked again, it starts over"
    );
    for _ in 1..CONTROL_MISSED_MAX {
        s.exchanged(&Component::Proxy);
        assert!(s.tick().is_empty(), "its old misses are gone");
    }
}

#[test]
fn status_shows_counts_and_never_a_members_name() {
    let s = Status::default();
    let hobi = Component::Helper {
        agent: id("hobi"),
        uid: 2001,
    };
    let answering = [
        Component::Helper {
            agent: id("jin"),
            uid: 2002,
        },
        Component::Egress,
        Component::Proxy,
    ];
    let mut tracked = set(&answering);
    tracked.extend([hobi.clone(), Component::Runner(Audience::People)]);
    s.track(&tracked);
    for _ in 0..CONTROL_MISSED_MAX {
        for c in &answering {
            s.exchanged(c);
        }
        s.tick();
    }
    let view = s.view();
    assert_eq!(view, ["members=5", "lost=2", "kernel_channel=ok"]);
    assert!(view
        .iter()
        .all(|l| !l.contains("hobi") && !l.contains("jin") && !l.contains("egress")));
}

fn task(n: u32) -> TaskId {
    let mut b = [0u8; 16];
    b[..4].copy_from_slice(&n.to_be_bytes());
    TaskId(b)
}

fn run(n: u32) -> TaskRun {
    TaskRun {
        task: task(n),
        run: 1,
    }
}

fn cut(d: &Desired, n: u32) {
    let facts = StopFacts {
        working: [run(n)].into(),
        ..StopFacts::default()
    };
    let cut = NewCut {
        run: run(n),
        agent: id("hobi"),
        cause: CutCause::Close(TaskClose::Stopped),
        by: crate::desired::Initiator::Kernel,
        tasker: maknae_proto::Tasker::Uid(1002),
        held_for: None,
    };
    d.publish(&facts, vec![cut]);
}

fn trail(kept: &Arc<Kept>) -> Arc<ControlTrail<Kept>> {
    Arc::new(ControlTrail {
        emit: Arc::clone(kept),
        host: "sentinel-875-host".into(),
        socket: "s".into(),
        euid: 0,
        au3_1: serde_json::json!({}),
        session_ids: Arc::new(SessionIds::new()),
        append_bound: Duration::from_secs(5),
    })
}

async fn until_records(kept: &Kept, n: usize) -> Vec<maknae_audit_append::AuditRecord> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let got = kept.records();
            if got.len() >= n {
                return got;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the recorder wrote in time")
}

fn recorded(rec: &maknae_audit_append::AuditRecord) -> (&str, &str, &str, &str) {
    (
        rec.action.as_str(),
        rec.outcome.result.as_str(),
        rec.outcome.reason.as_str(),
        rec.outcome.posture.as_str(),
    )
}

#[test]
fn a_projection_change_is_recorded_with_what_was_added_and_removed() {
    crate::test_fixtures::within_wait(a_projection_change_is_recorded);
}

async fn a_projection_change_is_recorded() {
    let d = Desired::in_memory(7).unwrap();
    d.reconcile(set(&[Component::Egress]));
    let kept = Arc::new(Kept::default());
    let (_notes, rx) = Notes::channel();
    let _recorder =
        maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
    cut(&d, 1);
    let recs = until_records(&kept, 1).await;
    assert_eq!(
        recorded(&recs[0]),
        (STATE_ACTION, "recorded", "egress generation 1", "recorded")
    );
    let control = recs[0].control.as_deref().unwrap();
    assert_eq!(control.component, "egress");
    assert_eq!(control.generation, 1);
    let first = "task 00000001000000000000000000000000 run 1".to_owned();
    assert_eq!(control.added, std::slice::from_ref(&first));
    assert!(control.removed.is_empty());
    cut(&d, 2);
    let recs = until_records(&kept, 2).await;
    let control = recs[1].control.as_deref().unwrap();
    assert_eq!(recs[1].outcome.reason, "egress generation 2");
    assert_eq!(
        control.added,
        ["task 00000002000000000000000000000000 run 1"]
    );
    assert!(control.removed.is_empty());
    d.publish(&StopFacts::default(), Vec::new());
    tokio::task::yield_now().await;
    assert_eq!(kept.records().len(), 2, "an unchanged pass writes nothing");
    let ack = maknae_proto::desired::Ack {
        epoch: 7,
        received: 2,
        applied: maknae_proto::desired::Applied::Through(2),
    };
    d.acknowledged(&Component::Egress, &ack);
    let recs = until_records(&kept, 3).await;
    let control = recs[2].control.as_deref().unwrap();
    assert_eq!(recs[2].outcome.reason, "egress generation 3");
    assert!(control.added.is_empty());
    assert_eq!(control.removed.len(), 2, "{:?}", control.removed);
    assert!(control.removed.contains(&first));
}

#[tokio::test]
async fn a_passed_generation_is_recorded() {
    let d = Desired::in_memory(7).unwrap();
    d.reconcile(set(&[Component::Proxy]));
    let ack = maknae_proto::desired::Ack {
        epoch: 7,
        received: 9,
        applied: maknae_proto::desired::Applied::Nothing,
    };
    d.acknowledged(&Component::Proxy, &ack);
    let changes = d.take_changes();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].generation, 10);
    assert!(changes[0].added.is_empty() && changes[0].removed.is_empty());
    assert!(d.take_changes().is_empty(), "taken once");
}

#[test]
fn a_stop_added_and_retired_between_two_reads_is_named_in_both() {
    let d = Desired::in_memory(7).unwrap();
    d.reconcile(set(&[Component::Egress]));
    assert!(d.take_changes().is_empty());
    cut(&d, 1);
    let ack = maknae_proto::desired::Ack {
        epoch: 7,
        received: 1,
        applied: maknae_proto::desired::Applied::Through(1),
    };
    d.acknowledged(&Component::Egress, &ack);
    let member = d.member(&Component::Egress).unwrap();
    assert!(member.borrow().stopped.is_empty(), "the stop retired");
    let changes = d.take_changes();
    let run = maknae_proto::desired::Resource::Task(run(1));
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].generation, 2);
    assert_eq!(
        (&changes[0].added, &changes[0].removed),
        (&vec![run.clone()], &vec![run])
    );
    assert!(d.take_changes().is_empty(), "taken once");
}

#[test]
fn a_component_dropped_before_the_recorder_reads_it_is_still_named_and_not_held_again() {
    let d = Desired::in_memory(7).unwrap();
    let hobi = Component::Agent {
        agent: id("hobi"),
        uid: 2001,
    };
    d.reconcile(set(&[hobi.clone(), Component::Egress]));
    assert!(d.take_changes().is_empty());
    cut(&d, 1);
    d.reconcile(set(&[Component::Egress]));
    let changes: Vec<_> = d
        .take_changes()
        .into_iter()
        .filter(|c| c.component == hobi)
        .collect();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(
        changes[0].added,
        [maknae_proto::desired::Resource::Task(run(1))]
    );
    assert_eq!(
        d.published_for_test(),
        set(&[Component::Egress]),
        "nothing is kept for it"
    );
    assert!(d.take_changes().is_empty(), "taken once");
}

#[test]
fn a_pass_is_recorded_once_and_the_polls_after_it_write_nothing() {
    let d = Desired::in_memory(7).unwrap();
    d.reconcile(set(&[Component::Proxy]));
    let ack = |received, applied| maknae_proto::desired::Ack {
        epoch: 7,
        received,
        applied,
    };
    d.acknowledged(
        &Component::Proxy,
        &ack(9, maknae_proto::desired::Applied::Nothing),
    );
    assert_eq!(d.take_changes().len(), 1);
    for applied in [
        maknae_proto::desired::Applied::Nothing,
        maknae_proto::desired::Applied::Through(10),
        maknae_proto::desired::Applied::Through(10),
    ] {
        d.acknowledged(&Component::Proxy, &ack(10, applied));
        assert!(d.take_changes().is_empty(), "{applied:?}");
    }
}

#[test]
fn the_latest_generation_wins_with_what_changed_since_the_last_read() {
    let d = Desired::in_memory(7).unwrap();
    d.reconcile(set(&[Component::Egress]));
    cut(&d, 1);
    cut(&d, 2);
    let changes = d.take_changes();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].generation, 2);
    assert_eq!(changes[0].added.len(), 2);
}

#[test]
fn every_kind_of_resource_is_recorded_by_its_name() {
    crate::test_fixtures::within_wait(every_kind_recorded);
}

async fn every_kind_recorded() {
    let d = Desired::in_memory(7).unwrap();
    d.reconcile(set(&[Component::Egress]));
    let kept = Arc::new(Kept::default());
    let (_notes, rx) = Notes::channel();
    let _recorder =
        maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
    let facts = StopFacts {
        working: [run(3)].into(),
        agents: [id("hobi")].into(),
        people: [1000].into(),
        site: true,
        ..StopFacts::default()
    };
    let cut = NewCut {
        run: run(3),
        agent: id("hobi"),
        cause: CutCause::Close(TaskClose::Stopped),
        by: crate::desired::Initiator::Kernel,
        tasker: maknae_proto::Tasker::Uid(1002),
        held_for: None,
    };
    d.publish(&facts, vec![cut]);
    let recs = until_records(&kept, 1).await;
    let mut added = recs[0].control.as_deref().unwrap().added.clone();
    added.sort();
    assert_eq!(
        added,
        [
            "agent hobi",
            "site",
            "task 00000003000000000000000000000000 run 1",
            "user 1000"
        ]
    );
}

#[test]
fn each_note_is_recorded_under_its_action_and_a_channel_note_is_journaled() {
    crate::test_fixtures::within_wait(each_note_is_recorded);
}

async fn each_note_is_recorded() {
    let d = Desired::in_memory(7).unwrap();
    let kept = Arc::new(Kept::default());
    let (notes, rx) = Notes::channel();
    let _recorder =
        maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
    notes.send(Note::Apply {
        component: Component::Helper {
            agent: id("hobi"),
            uid: 2001,
        },
        generation: 4,
        reason: "failed: still-running".into(),
        code: None,
        claim: Some((
            Ack {
                epoch: 7,
                received: 5,
                applied: Applied::Failed {
                    code: ApplyFailure::StillRunning,
                    generation: 4,
                    task: None,
                },
            },
            true,
        )),
    });
    for t in [
        Transition::Lost(Component::Proxy),
        Transition::Recovered(Component::Proxy),
        Transition::KernelLost,
        Transition::KernelRecovered,
    ] {
        notes.send(Note::Channel(t));
    }
    let recs = until_records(&kept, 5).await;
    let got: Vec<(&str, &str, &str, &str)> = recs.iter().map(recorded).collect();
    assert_eq!(
        got,
        [
            (
                APPLY_ACTION,
                "recorded",
                "failed: still-running",
                "recorded"
            ),
            (CHANNEL_ACTION, "recorded", "lost", "recorded"),
            (CHANNEL_ACTION, "recorded", "recovered", "recorded"),
            (CHANNEL_ACTION, "recorded", "lost", "recorded"),
            (CHANNEL_ACTION, "recorded", "recovered", "recorded"),
        ]
    );
    let components: Vec<(String, u64, Option<String>)> = recs
        .iter()
        .map(|r| {
            let c = r.control.as_deref().unwrap();
            (c.component.clone(), c.generation, c.code.clone())
        })
        .collect();
    assert_eq!(
        components,
        [
            ("helper-hobi-2001".into(), 4, None),
            ("proxy".into(), 0, None),
            ("proxy".into(), 0, None),
            ("kernel".into(), 0, None),
            ("kernel".into(), 0, None),
        ]
    );
    assert!(recs.iter().all(|r| r.where_.host == "sentinel-875-host"));
    let apply = recs[0].control.as_deref().unwrap();
    assert_eq!(
        (
            apply.received,
            apply.applied,
            apply.failed,
            apply.failure.as_deref(),
            apply.stale
        ),
        (Some(5), None, Some(4), Some("still-running"), true)
    );
    assert!(recs[1..].iter().all(|r| {
        let c = r.control.as_deref().unwrap();
        c.received.is_none() && c.failed.is_none() && c.failure.is_none() && !c.stale
    }));
}

#[test]
fn a_claim_applied_through_a_generation_is_recorded_as_applied() {
    let ack = Ack {
        epoch: 7,
        received: 9,
        applied: Applied::Through(8),
    };
    let c = claimed(
        &Component::Egress,
        9,
        Some((&ack, false)),
        Some("generation"),
    );
    assert_eq!(
        (
            c.received,
            c.applied,
            c.failed,
            c.failure,
            c.stale,
            c.code.as_deref()
        ),
        (Some(9), Some(8), None, None, false, Some("generation"))
    );
    let none = claimed(&Component::Egress, 9, None, None);
    assert_eq!(
        (none.received, none.applied, none.stale),
        (None, None, false)
    );
}

#[tokio::test]
async fn the_recorder_ends_when_every_note_sender_is_gone() {
    let d = Desired::in_memory(7).unwrap();
    let kept = Arc::new(Kept::default());
    let (notes, rx) = Notes::channel();
    let recorder = tokio::spawn(record(d, trail(&kept), rx));
    drop(notes);
    tokio::time::timeout(Duration::from_secs(10), recorder)
        .await
        .expect("the recorder ended")
        .unwrap();
}

#[test]
fn a_full_note_queue_drops_the_note_and_never_waits() {
    let (notes, mut rx) = Notes::channel();
    for n in 0..=NOTES_MAX as u64 {
        notes.send(Note::Apply {
            component: Component::Egress,
            generation: n,
            reason: "r".into(),
            code: None,
            claim: None,
        });
    }
    let mut got = 0;
    while rx.try_recv().is_ok() {
        got += 1;
    }
    assert_eq!(got, NOTES_MAX);
    assert_eq!(NOTES_MAX, 1024);
    drop(rx);
    notes.send(Note::Channel(Transition::KernelLost));
}

#[test]
fn an_opened_notice_is_recorded_once_under_control_notice() {
    crate::test_fixtures::within_wait(an_opened_notice_is_recorded_once);
}

async fn an_opened_notice_is_recorded_once() {
    use crate::desired::notice::{Raise, Raised};
    let d = Desired::in_memory(7).unwrap();
    d.reconcile(set(&[Component::Egress]));
    let kept = Arc::new(Kept::default());
    let (_notes, rx) = Notes::channel();
    let _recorder =
        maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
    cut(&d, 1);
    cut(&d, 2);
    let hobi = id("hobi");
    assert_eq!(
        d.raise(run(1), &hobi, Raise::StillRunning(&Component::Egress)),
        Some(Raised::Notice)
    );
    assert_eq!(
        d.raise(run(2), &hobi, Raise::Unacknowledged),
        Some(Raised::Notice)
    );
    let notices = |kept: &Kept| -> Vec<maknae_audit_append::AuditRecord> {
        kept.records()
            .into_iter()
            .filter(|r| r.action == NOTICE_ACTION)
            .collect()
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while notices(&kept).len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the recorder wrote in time");
    let got: Vec<_> = notices(&kept)
        .iter()
        .map(|r| {
            let c = r.control.as_deref().unwrap();
            (
                r.event.clone(),
                recorded(r).2.to_owned(),
                r.subject.agent.clone(),
                r.subject.task_id.clone(),
                c.component.clone(),
                c.generation,
                c.code.clone(),
            )
        })
        .collect();
    let named = |n: u32| Some(task(n).to_string());
    assert_eq!(
        got,
        [
            (
                "control".to_owned(),
                "notice 3 opened: still-running".to_owned(),
                Some("hobi".to_owned()),
                named(1),
                "egress".to_owned(),
                0,
                Some("still-running".to_owned()),
            ),
            (
                "control".to_owned(),
                "notice 4 opened: unacknowledged".to_owned(),
                Some("hobi".to_owned()),
                named(2),
                "kernel".to_owned(),
                0,
                Some("unacknowledged".to_owned()),
            ),
        ]
    );
    assert_eq!(
        d.raise(run(1), &hobi, Raise::StillRunning(&Component::Egress)),
        Some(Raised::Notice)
    );
    assert_eq!(
        d.raise(run(2), &hobi, Raise::Unacknowledged),
        Some(Raised::Notice)
    );
    let before = kept.records().len();
    cut(&d, 3);
    until_records(&kept, before + 1).await;
    assert_eq!(notices(&kept).len(), 2, "a repeat is not recorded");
}

#[test]
fn an_opened_incident_is_recorded_once_under_control_incident() {
    crate::test_fixtures::within_wait(an_opened_incident_is_recorded_once);
}

async fn an_opened_incident_is_recorded_once() {
    use crate::desired::notice::{Raise, Raised};
    let d = Desired::in_memory(7).unwrap();
    let own = Component::agent_named("hobi");
    d.reconcile(set(&[Component::Egress, own.clone()]));
    let kept = Arc::new(Kept::default());
    let (_notes, rx) = Notes::channel();
    let _recorder =
        maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
    let held = NewCut {
        run: run(1),
        agent: id("hobi"),
        cause: CutCause::Hold(crate::task::Contained::Tasker),
        by: crate::desired::Initiator::Kernel,
        tasker: maknae_proto::Tasker::Uid(1002),
        held_for: Some("uid:1002".into()),
    };
    let facts = StopFacts {
        working: [run(1)].into(),
        ..StopFacts::default()
    };
    d.publish(&facts, vec![held]);
    let hobi = id("hobi");
    let egress = Raise::StillRunning(&Component::Egress);
    let held_for = Some(Raised::Incident("uid:1002".into()));
    assert_eq!(d.raise(run(1), &hobi, egress), held_for);
    let view = crate::enrollment::Containing(
        crate::enrollment::FixedEnrollment([(hobi.clone(), 2001)].into()),
        [2001].into(),
    );
    d.refresh(&crate::task::TaskStore::new(), &view);
    let under = Some(maknae_proto::desired::AgentResource::Agent);
    d.contained_request(&hobi, under, tokio::time::Instant::now(), None);
    let incidents = |kept: &Kept| -> Vec<maknae_audit_append::AuditRecord> {
        kept.records()
            .into_iter()
            .filter(|r| r.action == INCIDENT_ACTION)
            .collect()
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        while incidents(&kept).len() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the recorder wrote in time");
    let got: Vec<_> = incidents(&kept)
        .iter()
        .map(|r| {
            let c = r.control.as_deref().unwrap();
            (
                r.event.clone(),
                recorded(r).2.to_owned(),
                r.subject.agent.clone(),
                r.subject.task_id.clone(),
                c.component.clone(),
                c.generation,
                c.code.clone(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "control".to_owned(),
                "incident 2 opened: still-running; contained uid:1002".to_owned(),
                Some("hobi".to_owned()),
                Some(task(1).to_string()),
                "egress".to_owned(),
                0,
                Some("still-running".to_owned()),
            ),
            (
                "control".to_owned(),
                "incident 3 opened: acted; contained agent:hobi".to_owned(),
                Some("hobi".to_owned()),
                None,
                "kernel".to_owned(),
                0,
                Some("acted".to_owned()),
            ),
        ]
    );
    assert!(kept.records().iter().all(|r| r.action != NOTICE_ACTION));
    assert_eq!(d.raise(run(1), &hobi, egress), held_for);
    d.contained_request(&hobi, under, tokio::time::Instant::now(), None);
    let before = kept.records().len();
    cut(&d, 3);
    until_records(&kept, before + 1).await;
    assert_eq!(incidents(&kept).len(), 2, "a repeat is not recorded");
}

/// Hobi's run 1 cut stopped and run 2 held for uid 1002, each raised unacknowledged: a notice
/// and an incident, neither recorded.
fn a_notice_and_an_incident(d: &Desired) -> (u64, u64) {
    use crate::desired::notice::{Raise, Raised};
    let held = NewCut {
        run: run(2),
        agent: id("hobi"),
        cause: CutCause::Hold(crate::task::Contained::Tasker),
        by: crate::desired::Initiator::Kernel,
        tasker: maknae_proto::Tasker::Uid(1002),
        held_for: Some("uid:1002".into()),
    };
    let stopped = NewCut {
        run: run(1),
        cause: CutCause::Close(TaskClose::Stopped),
        held_for: None,
        ..held.clone()
    };
    let facts = StopFacts {
        working: [run(1), run(2)].into(),
        ..StopFacts::default()
    };
    d.publish(&facts, vec![stopped, held]);
    let hobi = id("hobi");
    assert_eq!(
        d.raise(run(1), &hobi, Raise::Unacknowledged),
        Some(Raised::Notice)
    );
    assert_eq!(
        d.raise(run(2), &hobi, Raise::Unacknowledged),
        Some(Raised::Incident("uid:1002".into()))
    );
    let (notices, incidents) = (d.notices(), d.incidents());
    assert!(!notices[0].recorded && !incidents[0].recorded);
    (notices[0].id, incidents[0].id)
}

/// Whether the notice and the incident are each marked recorded.
fn marked(d: &Desired) -> (bool, bool) {
    (d.notices()[0].recorded, d.incidents()[0].recorded)
}

fn openings(kept: &Kept) -> Vec<(String, String)> {
    kept.records()
        .into_iter()
        .filter(|r| [NOTICE_ACTION, INCIDENT_ACTION].contains(&r.action.as_str()))
        .map(|r| (r.action, r.outcome.reason))
        .collect()
}

/// Each once, lowest id first.
fn opened_as(notice: u64, incident: u64) -> Vec<(String, String)> {
    assert!(notice < incident);
    vec![
        (
            NOTICE_ACTION.to_owned(),
            format!("notice {notice} opened: unacknowledged"),
        ),
        (
            INCIDENT_ACTION.to_owned(),
            format!("incident {incident} opened: unacknowledged; contained uid:1002"),
        ),
    ]
}

async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..10_000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what}");
}

#[test]
fn an_opening_whose_append_fails_is_retried_with_backoff_and_recorded_once_it_lands() {
    crate::test_fixtures::within_wait_paused(an_opening_whose_append_fails_is_retried);
}

async fn an_opening_whose_append_fails_is_retried() {
    let d = Desired::in_memory(7).unwrap();
    d.reconcile(set(&[Component::Egress]));
    let kept = Arc::new(Kept::default());
    kept.refuse(
        &[NOTICE_ACTION, INCIDENT_ACTION],
        crate::desired::Refusal::Fail,
    );
    let (_, from) = crate::run::journal_capture::since(usize::MAX, "");
    let (notice, incident) = a_notice_and_an_incident(&d);
    let (_notes, rx) = Notes::channel();
    let _recorder =
        maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        kept.refusals().len(),
        4,
        "tried at 0, 5, 15 and 35 s: {:?}",
        kept.refusals()
    );
    assert_eq!(marked(&d), (false, false), "a failed append marks nothing");
    assert!(openings(&kept).is_empty());
    kept.refuse(&[], crate::desired::Refusal::Fail);
    until("both are recorded", || marked(&d) == (true, true)).await;
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(openings(&kept), opened_as(notice, incident));
    let journaled = crate::run::journal_capture::on_this_thread(from, "sentinel-775-refused");
    assert_eq!(journaled.len(), 1, "{journaled:?}");
    assert!(journaled[0].contains("AUDIT WRITE FAILED"), "{journaled:?}");
}

#[test]
fn an_opening_recorded_late_takes_the_trigger_it_holds_then_with_the_kernel_for_acted() {
    crate::test_fixtures::within_wait_paused(recorded_late_takes_the_trigger_held);
}

async fn recorded_late_takes_the_trigger_held() {
    use crate::desired::notice::{Raise, Raised};
    let d = Desired::in_memory(7).unwrap();
    let own = Component::agent_named("hobi");
    d.reconcile(set(&[Component::Egress, own.clone()]));
    let kept = Arc::new(Kept::default());
    kept.refuse(&[NOTICE_ACTION], crate::desired::Refusal::Fail);
    let (_notes, rx) = Notes::channel();
    let _recorder =
        maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
    cut(&d, 1);
    let hobi = id("hobi");
    assert_eq!(
        d.raise(run(1), &hobi, Raise::StillRunning(&Component::Egress)),
        Some(Raised::Notice)
    );
    until("the opening is tried", || !kept.refusals().is_empty()).await;
    let g = d.member(&own).unwrap().borrow().generation;
    d.acknowledged(
        &own,
        &Ack {
            epoch: d.epoch(),
            received: g,
            applied: Applied::Through(g),
        },
    );
    assert_eq!(d.raise(run(1), &hobi, Raise::Acted), Some(Raised::Notice));
    kept.refuse(&[], crate::desired::Refusal::Fail);
    until("the opening is recorded", || d.notices()[0].recorded).await;
    let id = d.notices()[0].id;
    let got: Vec<_> = kept
        .records()
        .into_iter()
        .filter(|r| r.action == NOTICE_ACTION)
        .map(|r| {
            let c = r.control.unwrap();
            (r.outcome.reason, c.component, c.code)
        })
        .collect();
    assert_eq!(
        got,
        [(
            format!("notice {id} opened: acted"),
            "kernel".to_owned(),
            Some("acted".to_owned())
        )]
    );
}

#[test]
fn other_control_records_still_flow_while_an_opening_is_failing() {
    crate::test_fixtures::within_wait_paused(other_control_records_still_flow);
}

async fn other_control_records_still_flow() {
    let d = Desired::in_memory(7).unwrap();
    d.reconcile(set(&[Component::Egress]));
    let kept = Arc::new(Kept::default());
    kept.refuse(
        &[NOTICE_ACTION, INCIDENT_ACTION],
        crate::desired::Refusal::Stall,
    );
    a_notice_and_an_incident(&d);
    let (notes, rx) = Notes::channel();
    let _recorder =
        maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
    let bound = trail(&kept).append_bound;
    let start = tokio::time::Instant::now();
    for (n, at) in [(3u32, 1u64), (4, 11), (5, 40), (6, 41)] {
        let wait = Duration::from_secs(at).saturating_sub(start.elapsed());
        tokio::time::sleep(wait).await;
        let sent = tokio::time::Instant::now();
        let before = kept.records().len();
        cut(&d, n);
        notes.send(Note::Channel(Transition::Lost(Component::Egress)));
        until("the cut and the note are recorded", || {
            kept.records().len() >= before + 2
        })
        .await;
        assert!(
            sent.elapsed() <= bound,
            "cut {n} waited {:?} behind the openings",
            sent.elapsed()
        );
        let mut got: Vec<String> = kept.records()[before..]
            .iter()
            .map(|r| r.action.clone())
            .collect();
        got.sort();
        assert_eq!(got, [CHANNEL_ACTION, STATE_ACTION], "cut {n}");
    }
    assert_eq!(marked(&d), (false, false));
    assert!(openings(&kept).is_empty());
}

#[test]
fn a_kernel_that_died_between_the_save_and_the_append_records_each_opening_at_start() {
    crate::test_fixtures::within_wait_paused(died_between_the_save_and_the_append);
}

async fn died_between_the_save_and_the_append() {
    let mem = crate::desired::MemControl::default();
    let (notice, incident) = {
        let d = Desired::over(&mem, 7).unwrap();
        d.reconcile(set(&[Component::Egress]));
        let opened = a_notice_and_an_incident(&d);
        d.save().unwrap();
        opened
    };
    let stored = mem.layer();
    assert!(!stored.notices[&notice].recorded);
    assert!(stored.incidents.values().all(|i| !i.recorded));
    let d = Desired::over(&mem, 8).unwrap();
    assert_eq!(marked(&d), (false, false));
    let saver_woken = || async {
        tokio::time::timeout(Duration::ZERO, d.unsaved.notified())
            .await
            .is_ok()
    };
    saver_woken().await;
    assert!(!saver_woken().await);
    let kept = Arc::new(Kept::default());
    let (_notes, rx) = Notes::channel();
    let _recorder =
        maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
    until("both are recorded", || marked(&d) == (true, true)).await;
    assert!(saver_woken().await, "a mark wakes the saver");
    d.save().unwrap();
    let stored = mem.layer();
    assert!(stored.notices[&notice].recorded);
    assert!(stored.incidents.values().all(|i| i.recorded));
    assert_eq!(openings(&kept), opened_as(notice, incident));
}

#[test]
fn a_stored_report_already_recorded_is_not_recorded_again_at_start() {
    crate::test_fixtures::within_wait(already_recorded_is_not_recorded_again);
}

async fn already_recorded_is_not_recorded_again() {
    let mem = crate::desired::MemControl::default();
    {
        let d = Desired::over(&mem, 7).unwrap();
        d.reconcile(set(&[Component::Egress]));
        let kept = Arc::new(Kept::default());
        let (_notes, rx) = Notes::channel();
        let _recorder =
            maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
        a_notice_and_an_incident(&d);
        until("both are recorded", || marked(&d) == (true, true)).await;
        d.save().unwrap();
        assert_eq!(openings(&kept).len(), 2);
    }
    let d = Desired::over(&mem, 8).unwrap();
    assert_eq!(marked(&d), (true, true));
    let kept = Arc::new(Kept::default());
    let (_notes, rx) = Notes::channel();
    let _recorder =
        maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
    for n in [3, 4] {
        let before = kept.records().len();
        cut(&d, n);
        until("the cut is recorded", || kept.records().len() > before).await;
    }
    assert!(openings(&kept).is_empty(), "{:?}", openings(&kept));
}
