//! Liveness, the kernel's channel and the control records.
use super::*;
use crate::desired::for_test::Kept;
use crate::task::{CutCause, NewCut, StopFacts};
use crate::task_store::MemTaskBlobs;
use maknae_config::AgentId;
use maknae_proto::desired::{ApplyFailure, Resource, TaskRun};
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
    s.track(&egress_proxy(), &BTreeSet::new());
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
    assert_eq!(s.channel(&Component::Egress), Some(Channel::Lost));
    s.exchanged(&Component::Proxy);
    assert!(s.tick().is_empty(), "lost once");
    s.exchanged(&Component::Egress);
    assert_eq!(s.channel(&Component::Egress), Some(Channel::Ok));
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
    assert_eq!(s.misses(&Component::Egress), CONTROL_MISSED_MAX - 1);
    assert_eq!(s.channel(&Component::Egress), Some(Channel::Ok));
    s.exchanged(&Component::Egress);
    assert!(
        s.drain().is_empty(),
        "nothing was lost, so nothing recovers"
    );
}

#[test]
fn every_member_silent_at_once_is_reported_as_the_kernels_channel_once() {
    let s = both_answered();
    assert_eq!(
        ticks(&s, CONTROL_MISSED_MAX),
        [Transition::KernelLost],
        "the losses of that tick are replaced"
    );
    assert_eq!(s.view()[3], "kernel_channel=lost");
    assert!(ticks(&s, 3).is_empty());
    s.exchanged(&Component::Proxy);
    assert_eq!(s.drain(), [Transition::KernelRecovered]);
    assert_eq!(s.view()[3], "kernel_channel=ok");
    s.exchanged(&Component::Egress);
    assert!(
        s.drain().is_empty(),
        "one kernel recovered, not one per member"
    );
}

#[test]
fn a_member_lost_before_the_rest_is_reported_alone_and_the_kernel_after() {
    let s = both_answered();
    for _ in 0..CONTROL_MISSED_MAX - 1 {
        s.exchanged(&Component::Proxy);
        assert!(s.tick().is_empty());
    }
    s.exchanged(&Component::Proxy);
    assert_eq!(s.tick(), [Transition::Lost(Component::Egress)]);
    assert_eq!(
        ticks(&s, CONTROL_MISSED_MAX),
        [Transition::KernelLost],
        "the last one going is the kernel's channel"
    );
    s.exchanged(&Component::Egress);
    assert_eq!(
        s.drain(),
        [Transition::KernelRecovered],
        "the kernel's channel recovers first"
    );
}

#[test]
fn a_member_never_reached_is_absent_and_never_lost() {
    let s = Status::default();
    s.track(&set(&[Component::Proxy]), &BTreeSet::new());
    assert_eq!(s.channel(&Component::Proxy), Some(Channel::Absent));
    assert!(ticks(&s, CONTROL_MISSED_MAX * 3).is_empty());
    assert_eq!(s.channel(&Component::Proxy), Some(Channel::Absent));
    assert_eq!(
        s.view(),
        ["members=1", "absent=1", "lost=0", "kernel_channel=ok"]
    );
}

#[test]
fn an_absent_member_takes_no_part_in_the_kernel_channel_verdict() {
    let s = Status::default();
    s.track(&egress_proxy(), &BTreeSet::new());
    s.exchanged(&Component::Egress);
    assert!(s.tick().is_empty());
    assert_eq!(ticks(&s, CONTROL_MISSED_MAX), [Transition::KernelLost]);
    assert_eq!(s.channel(&Component::Proxy), Some(Channel::Absent));
}

#[test]
fn a_retiring_component_is_counted_nowhere_and_judged_by_no_verdict() {
    let s = Status::default();
    s.track(&set(&[Component::Proxy]), &set(&[Component::Egress]));
    s.exchanged(&Component::Proxy);
    s.exchanged(&Component::Egress);
    assert_eq!(
        s.view(),
        ["members=1", "absent=0", "lost=0", "kernel_channel=ok"]
    );
    s.exchanged(&Component::Proxy);
    let mut got = s.tick();
    for _ in 0..CONTROL_MISSED_MAX {
        s.exchanged(&Component::Proxy);
        got.extend(s.tick());
    }
    assert!(got.is_empty(), "{got:?}");
    assert_eq!(s.misses(&Component::Egress), CONTROL_MISSED_MAX);
    s.exchanged(&Component::Egress);
    assert!(s.drain().is_empty());
}

#[test]
fn a_component_no_longer_tracked_is_forgotten_and_an_untracked_answer_ignored() {
    let s = both_answered();
    s.track(&set(&[Component::Proxy]), &BTreeSet::new());
    assert_eq!(s.channel(&Component::Egress), None);
    s.exchanged(&Component::Egress);
    assert_eq!(s.channel(&Component::Egress), None);
    assert_eq!(s.misses(&Component::Egress), 0);
    s.track(&egress_proxy(), &BTreeSet::new());
    assert_eq!(s.channel(&Component::Egress), Some(Channel::Absent));
    assert_eq!(
        s.channel(&Component::Proxy),
        Some(Channel::Ok),
        "one already judged keeps its standing"
    );
}

#[test]
fn status_shows_counts_and_never_a_members_name() {
    let s = Status::default();
    let hobi = Component::Helper(id("hobi"));
    let answering = [
        Component::Helper(id("jin")),
        Component::Egress,
        Component::Proxy,
    ];
    let mut tracked = set(&answering);
    tracked.extend([
        hobi.clone(),
        Component::Runner(Audience::People),
        Component::Runner(Audience::Agents),
    ]);
    s.track(&tracked, &BTreeSet::new());
    s.exchanged(&hobi);
    for _ in 0..=CONTROL_MISSED_MAX {
        for c in &answering {
            s.exchanged(c);
        }
        s.tick();
    }
    let view = s.view();
    assert_eq!(
        view,
        ["members=6", "absent=2", "lost=1", "kernel_channel=ok"]
    );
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

#[tokio::test]
async fn a_projection_change_is_recorded_with_what_was_added_and_removed() {
    let d = Arc::new(Desired::open(Box::new(MemTaskBlobs::default()), 7).unwrap());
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
    let first = super::super::resource_name(&Resource::Task(run(1)));
    assert_eq!(control.added, std::slice::from_ref(&first));
    assert!(control.removed.is_empty());
    cut(&d, 2);
    let recs = until_records(&kept, 2).await;
    let control = recs[1].control.as_deref().unwrap();
    assert_eq!(recs[1].outcome.reason, "egress generation 2");
    assert_eq!(
        control.added,
        [super::super::resource_name(&Resource::Task(run(2)))]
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
    let d = Arc::new(Desired::open(Box::new(MemTaskBlobs::default()), 7).unwrap());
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
fn the_latest_generation_wins_with_what_changed_since_the_last_read() {
    let d = Desired::open(Box::new(MemTaskBlobs::default()), 7).unwrap();
    d.reconcile(set(&[Component::Egress]));
    cut(&d, 1);
    cut(&d, 2);
    let changes = d.take_changes();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].generation, 2);
    assert_eq!(changes[0].added.len(), 2);
}

#[tokio::test]
async fn each_note_is_recorded_under_its_action_and_a_channel_note_is_journaled() {
    let d = Arc::new(Desired::open(Box::new(MemTaskBlobs::default()), 7).unwrap());
    let kept = Arc::new(Kept::default());
    let (notes, rx) = Notes::channel();
    let _recorder =
        maknae_launch_gate::AbortOnDrop::spawn(record(Arc::clone(&d), trail(&kept), rx));
    notes.send(Note::Apply {
        component: Component::Helper(id("hobi")),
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
                },
            },
            true,
        )),
    });
    for t in [
        Transition::Lost(Component::Proxy),
        Transition::Recovered(Component::Proxy),
        Transition::Retired(Component::Egress),
        Transition::KernelLost,
        Transition::KernelRecovered,
    ] {
        notes.send(Note::Channel(t));
    }
    let recs = until_records(&kept, 6).await;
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
            (CHANNEL_ACTION, "recorded", "retired", "recorded"),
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
            ("helper-hobi".into(), 4, None),
            ("proxy".into(), 0, None),
            ("proxy".into(), 0, None),
            ("egress".into(), 0, None),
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
    let d = Arc::new(Desired::open(Box::new(MemTaskBlobs::default()), 7).unwrap());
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
