//! `Desired`: cuts, retirement, generations and the control store.
use super::notice::{Incident, Kind, Notice, Raise, Raised, NOTICES_PER_AGENT_MAX};
use super::*;
use crate::task::Contained;
use crate::task_store::MemTaskBlobs;
use maknae_graph::control::Trigger;
use maknae_proto::{TaskClose, TaskId};
use std::time::Duration;

const EPOCH: u64 = 7;

fn id(s: &str) -> AgentId {
    AgentId::parse(s).unwrap()
}

fn task(n: u32) -> TaskId {
    let mut b = [0u8; 16];
    b[..4].copy_from_slice(&n.to_be_bytes());
    TaskId(b)
}

fn run(n: u32, r: u64) -> TaskRun {
    TaskRun {
        task: task(n),
        run: r,
    }
}

fn cut_of(agent: &str, n: u32, r: u64) -> NewCut {
    NewCut {
        run: run(n, r),
        agent: id(agent),
        cause: CutCause::Close(TaskClose::Stopped),
        by: Initiator::Kernel,
        tasker: maknae_proto::Tasker::Uid(1002),
        held_for: None,
    }
}

fn working(runs: &[TaskRun]) -> StopFacts {
    StopFacts {
        working: runs.iter().copied().collect(),
        ..StopFacts::default()
    }
}

fn open(mem: &MemControl, epoch: u64) -> Arc<Desired> {
    Desired::over(mem, epoch).unwrap()
}

fn fresh() -> (MemControl, Arc<Desired>) {
    let mem = MemControl::default();
    let d = open(&mem, EPOCH);
    (mem, d)
}

fn stored(mem: &MemControl, name: &str) -> bool {
    mem.layer().components.contains_key(name)
}

fn state(d: &Desired, c: &Component) -> (u64, Vec<Resource>) {
    let s = d.member(c).unwrap().borrow().clone();
    (s.generation, s.stopped.clone())
}

fn through(d: &Desired, c: &Component) -> Ack {
    let g = d.member(c).unwrap().borrow().generation;
    Ack {
        epoch: d.epoch(),
        received: g,
        applied: Applied::Through(g),
    }
}

fn owed(d: &Desired, n: u32) -> BTreeSet<Component> {
    d.lock()
        .cuts
        .get(&task(n))
        .map(|c| c.owed.clone())
        .unwrap_or_default()
}

fn egress_proxy() -> BTreeSet<Component> {
    [Component::Egress, Component::Proxy].into()
}

/// Egress holding one cut of hobi's at `generation` 1.
fn one_cut() -> (MemControl, Arc<Desired>) {
    let (blobs, d) = fresh();
    d.reconcile(egress_proxy());
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    assert_eq!(
        state(&d, &Component::Egress),
        (1, vec![Resource::Task(run(1, 1))])
    );
    (blobs, d)
}

#[test]
fn a_component_is_named_and_ordered_by_its_kind() {
    let named = [
        (Component::agent_named("hobi"), "agent-hobi-2001"),
        (Component::helper_named("hobi"), "helper-hobi-2001"),
        (Component::Runner(Audience::People), "runner-people"),
        (Component::Runner(Audience::Agents), "runner-agents"),
        (Component::PersonHelper(1000), "person-1000"),
        (Component::Egress, "egress"),
        (Component::Proxy, "proxy"),
    ];
    for (c, name) in &named {
        assert_eq!(c.name(), *name);
    }
    let sorted: Vec<Component> = named.iter().map(|(c, _)| c.clone()).collect();
    let mut shuffled = sorted.clone();
    shuffled.reverse();
    shuffled.sort();
    assert_eq!(shuffled, sorted);
    assert!(Component::agent_named("hobi") < Component::agent_named("jin"));
    let moved = Component::Agent {
        agent: AgentId::parse("hobi").unwrap(),
        uid: 2009,
    };
    assert_ne!(moved, Component::agent_named("hobi"));
    assert_eq!(moved.name(), "agent-hobi-2009");
    assert!(Component::agent_named("hobi") < moved);
    assert!(Component::PersonHelper(1000) < Component::PersonHelper(1001));
    assert_eq!(
        Component::helper_named("hobi").cmp(&Component::helper_named("hobi")),
        std::cmp::Ordering::Equal
    );
}

#[test]
fn an_applied_from_another_epoch_retires_nothing() {
    let (_blobs, d) = one_cut();
    let ack = Ack {
        epoch: EPOCH + 1,
        ..through(&d, &Component::Egress)
    };
    assert_eq!(d.acknowledged(&Component::Egress, &ack), Acked::Resend);
    assert_eq!(owed(&d, 1), egress_proxy());
}

#[test]
fn an_applied_below_the_published_generation_retires_nothing() {
    let (_blobs, d) = one_cut();
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![cut_of("hobi", 2, 1)],
    );
    let ack = Ack {
        epoch: EPOCH,
        received: state(&d, &Component::Egress).0,
        applied: Applied::Through(1),
    };
    assert_eq!(d.acknowledged(&Component::Egress, &ack), Acked::Kept);
    assert_eq!(owed(&d, 1), egress_proxy());
}

#[test]
fn only_an_ack_behind_in_epoch_or_received_asks_for_a_resend() {
    let (_blobs, d) = one_cut();
    let e = Component::Egress;
    let at = |received, applied| Ack {
        epoch: EPOCH,
        received,
        applied,
    };
    for applied in [
        Applied::Nothing,
        Applied::Failed {
            generation: 1,
            code: maknae_proto::desired::ApplyFailure::StillRunning,
            task: None,
        },
        Applied::Through(0),
    ] {
        assert_eq!(
            d.acknowledged(&e, &at(1, applied)),
            Acked::Kept,
            "{applied:?}"
        );
    }
    assert_eq!(d.acknowledged(&e, &at(0, Applied::Nothing)), Acked::Resend);
    let other = Ack {
        epoch: 0,
        received: 1,
        applied: Applied::Nothing,
    };
    assert_eq!(d.acknowledged(&e, &other), Acked::Resend);
    assert_eq!(owed(&d, 1), egress_proxy());
}

#[test]
fn a_received_of_u64_max_is_refused_and_moves_nothing() {
    let (_blobs, d) = one_cut();
    let ack = Ack {
        epoch: EPOCH,
        received: u64::MAX,
        applied: Applied::Through(u64::MAX),
    };
    assert_eq!(d.acknowledged(&Component::Egress, &ack), Acked::Refused);
    assert_eq!(state(&d, &Component::Egress).0, 1);
    assert_eq!(owed(&d, 1), egress_proxy());
}

#[test]
fn a_received_two_to_the_thirty_two_ahead_moves_the_generation_and_one_further_is_refused() {
    let (_blobs, d) = one_cut();
    let e = Component::Egress;
    let ahead = |received| Ack {
        epoch: EPOCH,
        received,
        applied: Applied::Nothing,
    };
    assert_eq!(
        d.acknowledged(&e, &ahead(1 + RECEIVED_AHEAD_MAX + 1)),
        Acked::Refused
    );
    assert_eq!(state(&d, &e).0, 1);
    let to = 1 + RECEIVED_AHEAD_MAX + 1;
    assert_eq!(
        d.acknowledged(&e, &ahead(1 + RECEIVED_AHEAD_MAX)),
        Acked::Passed { to }
    );
    assert_eq!(state(&d, &e), (to, vec![Resource::Task(run(1, 1))]));
    assert_eq!(
        d.acknowledged(&e, &ahead(to + 1)),
        Acked::Passed { to: to + 2 }
    );
}

#[test]
fn a_cut_with_nobody_owing_it_stays_until_its_record_has_landed() {
    let (_blobs, d) = fresh();
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    assert!(owed(&d, 1).is_empty());
    d.publish(&working(&[run(1, 1)]), Vec::new());
    assert_eq!(d.stored_cuts().len(), 1, "kept while the run is working");
    d.publish(&working(&[]), Vec::new());
    assert!(d.stored_cuts().is_empty());
}

#[test]
fn a_cut_is_removed_only_in_a_pass_and_only_after_that_passes_outbox_is_merged() {
    let (_blobs, d) = one_cut();
    for c in egress_proxy() {
        assert_eq!(d.acknowledged(&c, &through(&d, &c)), Acked::Retired(1));
    }
    assert_eq!(
        d.stored_cuts().len(),
        1,
        "an acknowledgement removes no cut"
    );
    d.store(&[cut_of("hobi", 3, 1)]).unwrap();
    d.publish(&working(&[run(3, 1)]), vec![cut_of("hobi", 3, 1)]);
    assert_eq!(
        d.stored_cuts(),
        [(run(3, 1), CutCause::Close(TaskClose::Stopped))]
    );
    assert_eq!(owed(&d, 3), egress_proxy(), "inserted once, owed by both");
}

#[test]
fn an_outbox_cut_for_a_run_that_landed_and_left_the_store_is_not_inserted_again() {
    let (_blobs, d) = one_cut();
    for c in egress_proxy() {
        d.acknowledged(&c, &through(&d, &c));
    }
    d.publish(&working(&[]), Vec::new());
    assert!(d.stored_cuts().is_empty());
    let before = state(&d, &Component::Egress);
    d.publish(&working(&[]), vec![cut_of("hobi", 1, 1)]);
    assert!(d.stored_cuts().is_empty());
    assert_eq!(state(&d, &Component::Egress), before);
}

#[test]
fn an_applied_that_retires_a_cut_publishes_that_components_next_generation_at_once() {
    let (_blobs, d) = one_cut();
    let mut watch = d.member(&Component::Egress).unwrap();
    watch.borrow_and_update();
    assert_eq!(
        d.acknowledged(&Component::Egress, &through(&d, &Component::Egress)),
        Acked::Retired(1)
    );
    assert!(watch.has_changed().unwrap());
    assert!(watch.borrow().stopped.is_empty());
    assert_eq!(watch.borrow().generation, 3);
    assert_eq!(
        state(&d, &Component::Proxy),
        (2, vec![Resource::Task(run(1, 1))])
    );
    assert_eq!(owed(&d, 1), [Component::Proxy].into());
}

#[test]
fn a_component_added_later_is_owed_every_stored_cut_routed_to_it() {
    let (_blobs, d) = fresh();
    d.reconcile([Component::Egress].into());
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![cut_of("hobi", 1, 1), cut_of("jin", 2, 1)],
    );
    let changes = d.reconcile(
        [
            Component::Egress,
            Component::helper_named("hobi"),
            Component::PersonHelper(1000),
        ]
        .into(),
    );
    assert_eq!(
        owed(&d, 1),
        [Component::helper_named("hobi"), Component::Egress].into()
    );
    assert_eq!(owed(&d, 2), [Component::Egress].into());
    assert_eq!(
        state(&d, &Component::helper_named("hobi")),
        (3, vec![Resource::Task(run(1, 1))])
    );
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].added, [Resource::Task(run(1, 1))]);
}

#[test]
fn a_component_that_is_dropped_has_nothing_kept_for_it_and_returns_owing_afresh() {
    let (blobs, d) = one_cut();
    d.save().unwrap();
    assert!(stored(&blobs, "egress"));
    d.reconcile([Component::Proxy].into());
    assert_eq!(owed(&d, 1), [Component::Proxy].into());
    assert!(!d.published_for_test().contains(&Component::Egress));
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![cut_of("hobi", 2, 1)],
    );
    assert_eq!(owed(&d, 2), [Component::Proxy].into());
    d.save().unwrap();
    assert!(!stored(&blobs, "egress"));
    let again = open(&blobs, EPOCH + 1);
    assert!(!again.published_for_test().contains(&Component::Egress));
    again.reconcile(egress_proxy());
    assert_eq!(owed(&again, 1), egress_proxy());
    assert_eq!(owed(&again, 2), egress_proxy());
    assert_eq!(
        state(&again, &Component::Egress),
        (
            5,
            vec![Resource::Task(run(1, 1)), Resource::Task(run(2, 1))]
        ),
        "it starts from nothing and is sent what it owes"
    );
}

#[test]
fn three_hundred_stops_with_one_member_never_up_fold_for_that_member_alone() {
    let (_blobs, d) = fresh();
    let hobi = Component::helper_named("hobi");
    d.reconcile([hobi.clone(), Component::Egress, Component::Proxy].into());
    let runs: Vec<TaskRun> = (0..300).map(|n| run(n, 1)).chain([run(999, 1)]).collect();
    for n in 0..300 {
        d.publish(&working(&runs), vec![cut_of("hobi", n, 1)]);
        for c in egress_proxy() {
            d.acknowledged(&c, &through(&d, &c));
        }
    }
    let folded = d.lock().backlog.clone();
    assert_eq!(folded, Backlog([(hobi.clone(), id("hobi"))].into()));
    let stored = d
        .lock()
        .cuts
        .values()
        .filter(|c| c.owed.contains(&hobi))
        .count();
    assert_eq!(stored, 0, "none stays owed by it");
    assert_eq!(state(&d, &hobi).1, [Resource::Agent("hobi".into())]);
    for c in egress_proxy() {
        assert!(state(&d, &c).1.is_empty(), "{c:?} holds exact runs only");
    }
    let kernel = d.kernel().borrow().clone();
    assert!(kernel.iter().all(|r| matches!(r, Resource::Task(_))));
    assert!(
        !kernel.contains(&Resource::Task(run(999, 1))),
        "a live run is covered by neither"
    );
    assert_eq!(
        d.acknowledged(&hobi, &through(&d, &hobi)),
        Acked::Retired(1)
    );
    assert!(d.lock().backlog.0.is_empty());
    d.publish(&working(&[run(999, 1)]), Vec::new());
    assert!(d.stored_cuts().is_empty());
    assert!(state(&d, &hobi).1.is_empty());
}

#[test]
fn a_backlog_takes_the_later_cuts_of_its_agent_in_place_of_owed() {
    let (_blobs, d) = fresh();
    let hobi = Component::helper_named("hobi");
    d.reconcile([hobi.clone()].into());
    let cuts: Vec<NewCut> = (0..=OWED_FOLD_AT as u32)
        .map(|n| cut_of("hobi", n, 1))
        .collect();
    let runs: Vec<TaskRun> = cuts.iter().map(|c| c.run).collect();
    d.publish(
        &working(&runs[..OWED_FOLD_AT]),
        cuts[..OWED_FOLD_AT].to_vec(),
    );
    assert!(
        d.lock().backlog.0.is_empty(),
        "at the threshold nothing folds"
    );
    d.publish(&working(&runs), cuts[OWED_FOLD_AT..].to_vec());
    assert_eq!(d.lock().backlog.0.len(), 1);
    d.publish(&working(&[run(5000, 1)]), vec![cut_of("hobi", 5000, 1)]);
    assert!(owed(&d, 5000).is_empty(), "joins the entry");
}

#[test]
fn a_projection_past_its_cap_is_coarsened_and_shrinks_on_acknowledgement() {
    use maknae_proto::desired::{AGENT_STOPPED_MAX, MEMBER_STOPPED_MAX};
    let (_blobs, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone(), Component::Egress].into());
    let held: BTreeMap<TaskId, crate::task::HeldRun> = (10_000
        ..10_000 + MEMBER_STOPPED_MAX as u32 - 300)
        .map(|n| {
            (
                task(n),
                crate::task::HeldRun {
                    agent: id("jin"),
                    run: 1,
                },
            )
        })
        .chain((20_000..20_000 + AGENT_STOPPED_MAX as u32 - 100).map(|n| {
            (
                task(n),
                crate::task::HeldRun {
                    agent: id("hobi"),
                    run: 1,
                },
            )
        }))
        .collect();
    let cuts: Vec<NewCut> = (0..200).map(|n| cut_of("hobi", n, 1)).collect();
    let facts = StopFacts {
        held,
        working: cuts.iter().map(|c| c.run).collect(),
        ..StopFacts::default()
    };
    d.publish(&facts, cuts);
    assert_eq!(
        *d.agent(&id("hobi"), Component::test_uid("hobi"))
            .unwrap()
            .stopped,
        [AgentResource::Agent]
    );
    let member = state(&d, &Component::Egress).1;
    assert!(
        member.contains(&Resource::Agent("jin".into())),
        "jin holds the most"
    );
    assert!(member.len() <= MEMBER_STOPPED_MAX);
    for c in [own.clone(), Component::Egress] {
        assert!(
            matches!(d.acknowledged(&c, &through(&d, &c)), Acked::Retired(_)),
            "{c:?}"
        );
    }
    assert_eq!(
        d.agent(&id("hobi"), Component::test_uid("hobi"))
            .unwrap()
            .stopped
            .len(),
        AGENT_STOPPED_MAX - 100
    );
    assert!(!d
        .agent(&id("hobi"), Component::test_uid("hobi"))
        .unwrap()
        .stopped
        .contains(&AgentResource::Agent));
    let member = state(&d, &Component::Egress).1;
    assert_eq!(
        member.len(),
        MEMBER_STOPPED_MAX - 300 + AGENT_STOPPED_MAX - 100
    );
    assert!(!member.iter().any(|r| matches!(r, Resource::Agent(_))));
}

#[test]
fn an_unchanged_projection_keeps_its_generation() {
    let (_blobs, d) = one_cut();
    assert!(d.publish(&working(&[run(1, 1)]), Vec::new()).is_empty());
    assert_eq!(state(&d, &Component::Egress).0, 1);
}

#[test]
fn each_publish_draws_the_next_generation_of_the_run() {
    let (_blobs, d) = fresh();
    let hobi = Component::helper_named("hobi");
    d.reconcile(
        [
            hobi.clone(),
            Component::Egress,
            Component::PersonHelper(1000),
        ]
        .into(),
    );
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    d.publish(&working(&[run(1, 1), run(2, 1)]), vec![cut_of("jin", 2, 1)]);
    assert_eq!(state(&d, &hobi).0, 1);
    assert_eq!(state(&d, &Component::Egress).0, 3);
    assert_eq!(state(&d, &Component::PersonHelper(1000)).0, 0);
    let facts = StopFacts {
        people: [1000].into(),
        ..working(&[run(1, 1), run(2, 1)])
    };
    let changes = d.publish(&facts, Vec::new());
    let moved: Vec<(Component, u64)> = changes
        .iter()
        .map(|c| (c.component.clone(), c.generation))
        .collect();
    assert_eq!(
        moved,
        [(Component::PersonHelper(1000), 4), (Component::Egress, 5)]
    );
}

#[test]
fn a_persons_helper_back_in_the_same_run_is_never_told_a_generation_it_already_holds() {
    let (_blobs, d) = fresh();
    let bob = Component::PersonHelper(1000);
    let contained = StopFacts {
        people: [1000].into(),
        ..StopFacts::default()
    };
    d.reconcile([bob.clone()].into());
    d.publish(&contained, Vec::new());
    d.acknowledged(&bob, &through(&d, &bob));
    d.publish(&StopFacts::default(), Vec::new());
    let lifted = through(&d, &bob);
    d.acknowledged(&bob, &lifted);
    d.reconcile(BTreeSet::new());
    d.reconcile([bob.clone()].into());
    if let Acked::Passed { .. } = d.acknowledged(&bob, &lifted) {
        d.acknowledged(&bob, &through(&d, &bob));
    }
    let held = through(&d, &bob);
    d.acknowledged(&bob, &held);
    d.reconcile(BTreeSet::new());
    d.publish(&contained, Vec::new());
    d.reconcile([bob.clone()].into());
    d.publish(&contained, Vec::new());
    let (generation, stopped) = state(&d, &bob);
    assert_eq!(stopped, [Resource::User(1000)]);
    assert_ne!(
        generation, held.received,
        "it already holds {generation} without the containment"
    );
    assert_eq!(d.acknowledged(&bob, &held), Acked::Resend);
}

#[test]
fn asking_after_a_component_that_is_not_held_keeps_nothing_for_it() {
    let (_blobs, d) = one_cut();
    let hobi = Component::agent_named("hobi");
    let helper = Component::helper_named("hobi");
    assert!(d.member(&helper).is_none());
    assert_eq!(d.generation(&helper), 0);
    let Component::Agent { agent, uid } = &hobi else {
        unreachable!()
    };
    assert!(d.agent(agent, *uid).is_none());
    let ack = Ack {
        epoch: d.epoch(),
        received: 7,
        applied: Applied::Through(7),
    };
    assert_eq!(d.acknowledged(&helper, &ack), Acked::Kept);
    let kept = d.published_for_test();
    assert!(!kept.contains(&hobi) && !kept.contains(&helper), "{kept:?}");
    d.save().unwrap();
    d.reconcile([Component::Egress, Component::Proxy, helper.clone()].into());
    assert_eq!(
        owed(&d, 1),
        [Component::Egress, Component::Proxy, helper.clone()].into()
    );
    assert!(
        state(&d, &helper).0 < 7,
        "nothing it was told while away moved it"
    );
}

#[test]
fn an_agent_enrolled_again_in_the_same_run_is_owed_its_cut_until_it_applies_it_anew() {
    let (_blobs, d) = fresh();
    let hobi = Component::agent_named("hobi");
    let both: BTreeSet<Component> = [hobi.clone(), Component::Egress].into();
    d.reconcile(both.clone());
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    let old = through(&d, &hobi);
    d.acknowledged(&hobi, &old);
    assert_eq!(owed(&d, 1), [Component::Egress].into());
    d.reconcile([Component::Egress].into());
    d.reconcile(both);
    assert_eq!(owed(&d, 1), [hobi.clone(), Component::Egress].into());
    let (generation, stopped) = state(&d, &hobi);
    assert_eq!(stopped, [Resource::Task(run(1, 1))]);
    assert!(generation > old.received, "{generation}");
    d.acknowledged(&hobi, &old);
    assert_eq!(
        owed(&d, 1),
        [hobi.clone(), Component::Egress].into(),
        "an answer from before it went retires nothing"
    );
    d.acknowledged(&hobi, &through(&d, &hobi));
    assert_eq!(owed(&d, 1), [Component::Egress].into());
}

#[test]
fn a_report_ahead_moves_only_its_own_component_and_never_the_shared_count() {
    let (_blobs, d) = fresh();
    let bob = Component::PersonHelper(1000);
    d.reconcile([Component::Egress, bob.clone()].into());
    let ahead = Ack {
        epoch: d.epoch(),
        received: RECEIVED_AHEAD_MAX,
        applied: Applied::Through(RECEIVED_AHEAD_MAX),
    };
    assert_eq!(
        d.acknowledged(&bob, &ahead),
        Acked::Passed {
            to: RECEIVED_AHEAD_MAX + 1
        }
    );
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    assert_eq!(state(&d, &Component::Egress).0, 1, "egress is not pushed");
    let facts = StopFacts {
        people: [1000].into(),
        ..working(&[run(1, 1)])
    };
    d.publish(&facts, Vec::new());
    assert_eq!(state(&d, &bob).0, RECEIVED_AHEAD_MAX + 2);
    assert_eq!(state(&d, &Component::Egress).0, 2);
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![cut_of("hobi", 2, 1)],
    );
    assert_eq!(
        state(&d, &Component::Egress).0,
        3,
        "the helper's own number never became the shared one"
    );
}

#[test]
fn a_restart_counts_on_from_the_stored_count_and_never_from_a_pushed_number() {
    let (blobs, d) = one_cut();
    let bob = Component::PersonHelper(1000);
    let all: BTreeSet<Component> = [Component::Egress, Component::Proxy, bob.clone()].into();
    d.reconcile(all.clone());
    let ahead = Ack {
        epoch: d.epoch(),
        received: RECEIVED_AHEAD_MAX,
        applied: Applied::Nothing,
    };
    d.acknowledged(&bob, &ahead);
    d.save().unwrap();
    let again = open(&blobs, EPOCH + 1);
    again.reconcile(all);
    assert_eq!(state(&again, &bob).0, RECEIVED_AHEAD_MAX + 1);
    assert_eq!(
        state(&again, &Component::Egress).0,
        1,
        "unchanged, it keeps its number"
    );
    again.reconcile(egress_proxy());
    again.reconcile([Component::Egress].into());
    again.reconcile(egress_proxy());
    assert_eq!(
        state(&again, &Component::Proxy).0,
        5,
        "back in this run, above every number the store held and below the pushed one"
    );
}

#[test]
fn a_failed_store_write_still_publishes_the_state_and_is_retried() {
    let (blobs, d) = fresh();
    d.reconcile([Component::Egress].into());
    blobs.fail(Some(StoreError::Io("disk".into())));
    assert!(d.store(&[cut_of("hobi", 1, 1)]).is_err());
    d.publish(&working(&[run(1, 1)]), Vec::new());
    assert_eq!(
        state(&d, &Component::Egress),
        (1, vec![Resource::Task(run(1, 1))])
    );
    assert!(d.save().is_err());
    assert_eq!(
        blobs.layer(),
        maknae_graph::control::ControlLayer::default()
    );
    blobs.fail(None);
    d.save().unwrap();
    let again = open(&blobs, EPOCH + 1);
    assert_eq!(again.stored_cuts().len(), 1);
    assert_eq!(state(&again, &Component::Egress).0, 1);
}

#[test]
fn a_save_writes_only_what_changed_since_the_last() {
    let (blobs, d) = one_cut();
    d.save().unwrap();
    let commits = blobs.commits().len();
    d.save().unwrap();
    assert_eq!(blobs.commits().len(), commits, "nothing new is written");
    d.acknowledged(&Component::Egress, &through(&d, &Component::Egress));
    d.save().unwrap();
    assert_eq!(blobs.commits().len(), commits + 1, "one transition");
}

#[test]
fn a_restart_republishes_the_same_generations_with_the_same_content_under_a_new_epoch() {
    let (blobs, d) = one_cut();
    d.save().unwrap();
    let again = open(&blobs, EPOCH + 1);
    let s = again.member(&Component::Egress).unwrap().borrow().clone();
    assert_eq!((s.epoch, s.generation), (EPOCH + 1, 1));
    assert_eq!(s.stopped, [Resource::Task(run(1, 1))]);
    again.reconcile(egress_proxy());
    assert!(again.publish(&working(&[run(1, 1)]), Vec::new()).is_empty());
    assert_eq!(state(&again, &Component::Egress).0, 1);
}

#[test]
fn a_restart_keeps_every_stored_cut_and_what_each_component_owes() {
    let (blobs, d) = one_cut();
    d.acknowledged(&Component::Egress, &through(&d, &Component::Egress));
    d.save().unwrap();
    let again = open(&blobs, EPOCH + 1);
    assert_eq!(again.stored_cuts(), d.stored_cuts());
    assert_eq!(owed(&again, 1), [Component::Proxy].into());
    assert_eq!(again.lock().ordinal, 1);
}

#[test]
fn a_restart_after_a_lost_write_lands_new_content_on_the_same_generation() {
    let (blobs, d) = one_cut();
    d.save().unwrap();
    blobs.fail(Some(StoreError::Io("disk".into())));
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![cut_of("hobi", 2, 1)],
    );
    assert_eq!(state(&d, &Component::Egress).0, 3);
    assert!(d.save().is_err());
    blobs.fail(None);
    let again = open(&blobs, EPOCH + 1);
    again.reconcile(egress_proxy());
    again.publish(
        &working(&[run(1, 1), run(3, 1)]),
        vec![cut_of("hobi", 3, 1)],
    );
    assert_eq!(
        state(&again, &Component::Egress),
        (
            3,
            vec![Resource::Task(run(1, 1)), Resource::Task(run(3, 1))]
        )
    );
    let stale = Ack {
        epoch: EPOCH,
        received: 2,
        applied: Applied::Through(2),
    };
    assert_eq!(
        again.acknowledged(&Component::Egress, &stale),
        Acked::Resend
    );
    assert!(owed(&again, 3).contains(&Component::Egress));
}

#[test]
fn a_restart_after_a_lost_write_is_passed_by_the_components_higher_report() {
    let (blobs, d) = one_cut();
    d.save().unwrap();
    let again = open(&blobs, EPOCH + 1);
    let report = Ack {
        epoch: EPOCH,
        received: 3,
        applied: Applied::Through(3),
    };
    assert_eq!(
        again.acknowledged(&Component::Egress, &report),
        Acked::Passed { to: 4 }
    );
    assert_eq!(
        state(&again, &Component::Egress),
        (4, vec![Resource::Task(run(1, 1))])
    );
}

#[test]
fn a_restart_that_finds_a_different_projection_publishes_a_new_generation() {
    let (blobs, d) = one_cut();
    d.save().unwrap();
    let again = open(&blobs, EPOCH + 1);
    again.reconcile(egress_proxy());
    let changes = again.publish(
        &StopFacts {
            site: true,
            ..working(&[run(1, 1)])
        },
        Vec::new(),
    );
    assert_eq!(changes.len(), 2);
    assert_eq!(state(&again, &Component::Egress).0, 3);
    assert_eq!(changes[0].added, [Resource::Site]);
    assert!(changes[0].removed.is_empty());
}

#[test]
fn two_boots_never_share_an_epoch_and_none_is_zero() {
    let drawn: BTreeSet<u64> = (0..64).map(|_| Desired::draw_epoch().unwrap()).collect();
    assert_eq!(drawn.len(), 64);
    assert!(!drawn.contains(&0));
}

#[test]
fn publish_holds_no_lock_across_a_store_write() {
    let (blobs, d) = one_cut();
    blobs.hold(true);
    let saver = {
        let d = Arc::clone(&d);
        std::thread::spawn(move || d.store(&[cut_of("hobi", 2, 1)]))
    };
    blobs.await_stalls(1);
    d.publish(&working(&[run(1, 1), run(2, 1)]), Vec::new());
    d.acknowledged(&Component::Proxy, &through(&d, &Component::Proxy));
    assert!(
        !saver.is_finished(),
        "published while the store was written"
    );
    assert_eq!(state(&d, &Component::Egress).0, 3);
    blobs.hold(false);
    saver.join().unwrap().unwrap();
}

#[test]
fn site_reaches_every_component_by_injection() {
    let (_blobs, d) = fresh();
    let all: BTreeSet<Component> = [
        Component::agent_named("hobi"),
        Component::helper_named("hobi"),
        Component::Runner(Audience::People),
        Component::Runner(Audience::Agents),
        Component::PersonHelper(1000),
        Component::Egress,
        Component::Proxy,
    ]
    .into();
    d.reconcile(all.clone());
    d.inject_site(true);
    assert_eq!(
        d.publish(&StopFacts::default(), Vec::new()).len(),
        all.len()
    );
    assert_eq!(
        *d.agent(&id("hobi"), Component::test_uid("hobi"))
            .unwrap()
            .stopped,
        [AgentResource::Site]
    );
    for c in all.iter().filter(|c| !matches!(c, Component::Agent { .. })) {
        assert_eq!(state(&d, c).1, [Resource::Site], "{c:?}");
    }
    assert_eq!(*d.kernel().borrow().clone(), [Resource::Site]);
    d.inject_site(false);
    d.publish(&StopFacts::default(), Vec::new());
    assert!(d.kernel().borrow().is_empty());
}

#[test]
fn the_kernel_holds_every_standing_fact_and_every_stored_cut() {
    let (_blobs, d) = fresh();
    let facts = StopFacts {
        held: [(
            task(5),
            crate::task::HeldRun {
                agent: id("jin"),
                run: 2,
            },
        )]
        .into(),
        agents: [id("suga")].into(),
        people: [1000].into(),
        ..working(&[run(1, 1)])
    };
    d.publish(
        &facts,
        vec![NewCut {
            cause: CutCause::Hold(Contained::Tasker),
            ..cut_of("hobi", 1, 1)
        }],
    );
    let mut kernel = d.kernel();
    assert_eq!(
        **kernel.borrow_and_update(),
        [
            Resource::Task(run(1, 1)),
            Resource::Task(run(5, 2)),
            Resource::Agent("suga".into()),
            Resource::User(1000),
        ]
    );
    d.publish(&facts, Vec::new());
    assert!(
        !kernel.has_changed().unwrap(),
        "unchanged is not sent again"
    );
}

#[tokio::test(start_paused = true)]
async fn the_refresher_publishes_on_a_wake_a_stop_and_each_poll() {
    let blobs = MemTaskBlobs::default();
    let d = open(&MemControl::default(), EPOCH);
    d.reconcile([Component::Egress].into());
    let tasks = Arc::new(
        TaskStore::open(Box::new(blobs), Arc::new(crate::task_store::SystemClock))
            .unwrap()
            .with_cut_log(d.clone()),
    );
    let view: Arc<dyn EnrollmentView> =
        Arc::new(crate::enrollment::FixedEnrollment(Default::default()));
    let mut egress = d.member(&Component::Egress).unwrap();
    let refresher = tokio::spawn(Arc::clone(&d).run(Arc::clone(&tasks), view));
    tokio::time::sleep(Duration::from_millis(1)).await;
    d.inject_site(true);
    tokio::time::timeout(Duration::from_millis(100), egress.changed())
        .await
        .expect("a pass ran on the wake")
        .unwrap();
    assert_eq!(egress.borrow().stopped, [Resource::Site]);
    d.site.store(false, std::sync::atomic::Ordering::SeqCst);
    tokio::time::timeout(
        maknae_proto::CONTROL_POLL_EVERY + Duration::from_millis(100),
        egress.changed(),
    )
    .await
    .expect("a pass ran on the poll")
    .unwrap();
    assert!(egress.borrow().stopped.is_empty());
    refresher.abort();
}

#[test]
fn a_restart_owes_nothing_again_to_the_components_it_held() {
    let (blobs, d) = one_cut();
    for c in [Component::Egress, Component::Proxy] {
        d.acknowledged(&c, &through(&d, &c));
    }
    assert!(owed(&d, 1).is_empty());
    let before = [state(&d, &Component::Egress), state(&d, &Component::Proxy)];
    d.save().unwrap();
    let again = open(&blobs, EPOCH + 1);
    assert!(
        again.reconcile(egress_proxy()).is_empty(),
        "no generation moves"
    );
    assert!(owed(&again, 1).is_empty(), "nothing is owed again");
    assert_eq!(
        [
            state(&again, &Component::Egress),
            state(&again, &Component::Proxy)
        ],
        before
    );
    let mut wider = egress_proxy();
    wider.insert(Component::Runner(Audience::Agents));
    again.reconcile(wider);
    assert_eq!(
        owed(&again, 1),
        [Component::Runner(Audience::Agents)].into(),
        "a component added later is still owed every stored cut routed to it"
    );
}

#[test]
fn a_replacement_cut_keeps_what_the_lower_run_was_still_owed_unless_a_backlog_covers_it() {
    let (_blobs, d) = fresh();
    let helper = Component::helper_named("hobi");
    let mut held = egress_proxy();
    held.insert(helper.clone());
    d.reconcile(held);
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    assert!(owed(&d, 1).contains(&helper));
    d.publish(&working(&[run(1, 2)]), vec![cut_of("jin", 1, 2)]);
    let mut want = egress_proxy();
    want.insert(helper.clone());
    assert_eq!(owed(&d, 1), want, "jin's run is still owed hobi's helper");
    d.lock().backlog.0.insert((helper.clone(), id("jin")));
    d.publish(&working(&[run(1, 3)]), vec![cut_of("jin", 1, 3)]);
    assert_eq!(owed(&d, 1), egress_proxy());
}

#[tokio::test(start_paused = true)]
async fn the_saver_ends_with_the_refresher() {
    let (_blobs, d) = fresh();
    let tasks = Arc::new(TaskStore::new());
    let view: Arc<dyn EnrollmentView> =
        Arc::new(crate::enrollment::FixedEnrollment(Default::default()));
    let refresher = tokio::spawn(Arc::clone(&d).run(tasks, view));
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(Arc::strong_count(&d), 3, "the refresher and the saver");
    refresher.abort();
    let _ = refresher.await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(Arc::strong_count(&d), 1);
}

/// One tasker stops and resubmits against `agents` while egress never answers, `batch`
/// stops to a pass.
fn stop_and_resubmit(agents: &[&str], rounds: u32, batch: u32) {
    let (_blobs, d) = fresh();
    d.reconcile([Component::Egress].into());
    let mut runs = Vec::new();
    for first in (0..rounds).step_by(batch as usize) {
        let cuts: Vec<NewCut> = (first..(first + batch).min(rounds))
            .map(|n| cut_of(agents[n as usize % agents.len()], n, 1))
            .collect();
        runs.extend(cuts.iter().map(|c| c.run));
        d.publish(&working(&runs), cuts);
        let (_, stopped) = state(&d, &Component::Egress);
        assert!(
            stopped.len() <= maknae_proto::desired::MEMBER_STOPPED_MAX,
            "round {first}: over the cap"
        );
        assert!(
            !stopped.contains(&Resource::Site),
            "round {first}: the site"
        );
    }
}

#[test]
fn one_taskers_stop_and_resubmit_loop_never_makes_the_site() {
    stop_and_resubmit(&["hobi"], 600, 1);
    let several: Vec<String> = (0..17).map(|i| format!("agent{i}")).collect();
    let several: Vec<&str> = several.iter().map(String::as_str).collect();
    stop_and_resubmit(&several, 17 * 260, 34);
}

#[test]
fn a_higher_run_of_an_acknowledged_task_replaces_the_lower_in_the_agents_memory() {
    let (_blobs, d) = fresh();
    let hobi = Component::agent_named("hobi");
    d.reconcile([hobi.clone()].into());
    for r in [1, 2] {
        d.publish(&working(&[run(1, r)]), vec![cut_of("hobi", 1, r)]);
        d.acknowledged(&hobi, &through(&d, &hobi));
        d.publish(&StopFacts::default(), Vec::new());
    }
    let hobi = id("hobi");
    assert_eq!(
        d.acted_under(&hobi, Some(task(1)), Some(2), Instant::now()),
        Some(AgentResource::Task(run(1, 2)))
    );
    assert_eq!(
        d.acted_under(&hobi, Some(task(1)), Some(3), Instant::now()),
        None
    );
    assert_eq!(d.lock().acked[&hobi].runs.len(), 1);
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    let own = Component::agent_named("hobi");
    assert_eq!(state(&d, &own).1, [Resource::Task(run(1, 1))].to_vec());
    d.acknowledged(&own, &through(&d, &own));
    assert_eq!(
        d.lock().acked[&hobi]
            .runs
            .iter()
            .map(|r| r.run)
            .collect::<Vec<_>>(),
        [run(1, 2)],
        "a lower run is not kept"
    );
}

#[test]
fn a_late_lower_run_or_a_repeated_cut_changes_nothing_and_owes_nothing_again() {
    let (_blobs, d) = fresh();
    d.reconcile(egress_proxy());
    d.publish(&working(&[run(1, 2)]), vec![cut_of("hobi", 1, 2)]);
    d.acknowledged(&Component::Egress, &through(&d, &Component::Egress));
    assert_eq!(owed(&d, 1), [Component::Proxy].into());
    let egress = state(&d, &Component::Egress);
    let version = d.lock().version;
    for late in [cut_of("hobi", 1, 1), cut_of("hobi", 1, 2)] {
        d.publish(&working(&[run(1, 2)]), vec![late]);
        assert_eq!(owed(&d, 1), [Component::Proxy].into());
        assert_eq!(state(&d, &Component::Egress), egress);
    }
    assert_eq!(d.lock().version, version);
}

/// `components` held, and `OWED_FOLD_AT + 1` working runs of each of `agents` cut, none
/// acknowledged, so each component owes each agent whole.
fn folded(components: &[Component], agents: &[&str]) -> (MemControl, Arc<Desired>) {
    let (blobs, d) = fresh();
    d.reconcile(components.iter().cloned().collect());
    let mut cuts = Vec::new();
    for (i, agent) in agents.iter().enumerate() {
        let base = 10_000 * (i as u32 + 1);
        cuts.extend((0..=OWED_FOLD_AT as u32).map(|n| cut_of(agent, base + n, 1)));
    }
    let runs: Vec<TaskRun> = cuts.iter().map(|c| c.run).collect();
    d.publish(&working(&runs), cuts);
    let expect: BTreeSet<(Component, AgentId)> = components
        .iter()
        .flat_map(|c| agents.iter().map(move |a| (c.clone(), id(a))))
        .collect();
    assert_eq!(d.lock().backlog.0, expect);
    (blobs, d)
}

#[test]
fn a_folded_backlog_is_stored_and_still_sends_that_agent_whole_after_a_restart() {
    let hobi = Component::helper_named("hobi");
    let (blobs, d) = folded(std::slice::from_ref(&hobi), &["hobi"]);
    d.save().unwrap();
    let again = open(&blobs, EPOCH + 1);
    assert_eq!(again.lock().backlog, d.lock().backlog);
    again.publish(&working(&[]), Vec::new());
    assert_eq!(state(&again, &hobi).1, [Resource::Agent("hobi".into())]);
}

#[test]
fn dropping_one_component_clears_its_backlog_entries_and_keeps_the_others() {
    let hobi = Component::helper_named("hobi");
    let (_blobs, d) = folded(&[hobi.clone(), Component::Egress], &["hobi"]);
    d.reconcile([hobi.clone()].into());
    assert_eq!(d.lock().backlog, Backlog([(hobi, id("hobi"))].into()));
}

#[test]
fn a_reconcile_saves_the_cuts_when_it_adds_or_drops_a_component_and_only_then() {
    let (_blobs, d) = one_cut();
    let version = || d.lock().version;
    let before = version();
    d.reconcile(egress_proxy());
    assert_eq!(version(), before, "neither added nor dropped");
    d.reconcile(
        [
            Component::Egress,
            Component::Proxy,
            Component::helper_named("hobi"),
        ]
        .into(),
    );
    let added = version();
    assert!(added > before, "one added");
    d.reconcile(egress_proxy());
    assert!(version() > added, "one dropped");
}

#[test]
fn a_pass_saves_the_cuts_when_it_removes_a_landed_one_and_only_then() {
    let (_blobs, d) = one_cut();
    for c in egress_proxy() {
        d.acknowledged(&c, &through(&d, &c));
    }
    let before = d.lock().version;
    d.publish(&working(&[run(1, 1)]), Vec::new());
    assert_eq!(d.lock().version, before, "still working: nothing lands");
    d.publish(&working(&[]), Vec::new());
    assert!(d.stored_cuts().is_empty());
    assert!(d.lock().version > before);
}

#[test]
fn an_acknowledgement_retires_exactly_its_own_backlog_entries() {
    let (_blobs, d) = folded(&[Component::Egress, Component::Proxy], &["hobi", "jin"]);
    assert_eq!(
        d.acknowledged(&Component::Egress, &through(&d, &Component::Egress)),
        Acked::Retired(2)
    );
    assert_eq!(
        d.lock().backlog,
        Backlog(
            [
                (Component::Proxy, id("hobi")),
                (Component::Proxy, id("jin"))
            ]
            .into()
        )
    );
}

#[test]
fn the_facts_pass_through_unchanged_unless_a_site_is_injected() {
    let (_blobs, d) = fresh();
    let facts = StopFacts {
        held: [(
            task(2),
            crate::task::HeldRun {
                agent: id("jin"),
                run: 3,
            },
        )]
        .into(),
        working: [run(1, 1)].into(),
        agents: [id("hobi")].into(),
        contained: [id("jin")].into(),
        people: [1002].into(),
        site: false,
    };
    assert_eq!(d.injected(&facts), facts);
    let site = StopFacts {
        site: true,
        ..facts.clone()
    };
    assert_eq!(d.injected(&site), site);
    d.inject_site(true);
    assert_eq!(d.injected(&facts), site);
}

const NOT_COMMITTED: &str = "maknaed: control state not committed";

async fn until(what: &str, done: impl Fn() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{what}");
}

async fn attempted(mem: &MemControl, n: usize) -> Vec<tokio::time::Instant> {
    for _ in 0..10_000 {
        let attempts = mem.attempts();
        if attempts.len() >= n {
            return attempts;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("{n} commits were not asked for");
}

fn gaps(at: &[tokio::time::Instant]) -> Vec<Duration> {
    at.windows(2).map(|w| w[1] - w[0]).collect()
}

#[tokio::test(start_paused = true)]
async fn a_failing_save_is_retried_after_doubling_waits_to_its_cap_and_from_the_first_after_a_success(
) {
    let (mem, d) = one_cut();
    mem.fail(Some(StoreError::Io("sentinel-881-backoff".into())));
    let saver = maknae_launch_gate::AbortOnDrop::spawn(Arc::clone(&d).save_loop());
    let failing = attempted(&mem, 9).await;
    let first = SAVE_RETRY_FIRST;
    assert_eq!(
        gaps(&failing[..9]),
        [
            first,
            first * 2,
            first * 4,
            first * 8,
            first * 16,
            first * 32,
            SAVE_RETRY_MAX,
            SAVE_RETRY_MAX
        ]
    );
    assert!(first * 64 > SAVE_RETRY_MAX);
    mem.fail(None);
    let saved = attempted(&mem, 10).await;
    assert_eq!(saved[9] - saved[8], SAVE_RETRY_MAX);
    assert_eq!(mem.commits().len(), 1);
    mem.fail(Some(StoreError::Io("sentinel-881-backoff".into())));
    d.acknowledged(&Component::Egress, &through(&d, &Component::Egress));
    let n = mem.attempts().len();
    let again = attempted(&mem, n + 2).await;
    drop(saver);
    assert_eq!(mem.commits().len(), 1);
    assert_eq!(again[n + 1] - again[n], first, "the waits start over");
}

#[tokio::test(start_paused = true)]
async fn a_refused_control_commit_is_journaled_once_and_the_next_one_stores_everything() {
    let (mem, d) = one_cut();
    let (_, from) = crate::run::journal_capture::since(usize::MAX, "");
    mem.fail(Some(StoreError::Io("sentinel-881-refused".into())));
    let saver = maknae_launch_gate::AbortOnDrop::spawn(Arc::clone(&d).save_loop());
    let journaled = || crate::run::journal_capture::since(from, NOT_COMMITTED).0;
    until("the refusal is journaled", || !journaled().is_empty()).await;
    tokio::time::sleep(maknae_proto::CONTROL_POLL_EVERY * 3).await;
    d.acknowledged(&Component::Egress, &through(&d, &Component::Egress));
    mem.fail(None);
    tokio::time::sleep(SAVE_RETRY_MAX).await;
    until("the next commit lands", || !mem.commits().is_empty()).await;
    drop(saver);
    let lines = journaled();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("sentinel-881-refused"), "{lines:?}");
    let again = open(&mem, EPOCH + 1);
    assert_eq!(again.stored_cuts(), d.stored_cuts(), "the cut");
    assert_eq!(
        owed(&again, 1),
        [Component::Proxy].into(),
        "the acknowledgement"
    );
}

const BOB: u32 = 1000;
const LIFE: Duration = Duration::from_secs(24 * 60 * 60);
const LIFE_MS: u64 = 24 * 60 * 60 * 1000;

fn bobs() -> BTreeSet<Component> {
    [
        Component::Runner(Audience::People),
        Component::PersonHelper(BOB),
        Component::Egress,
        Component::Proxy,
    ]
    .into()
}

fn nobody_enrolled() -> crate::enrollment::FixedEnrollment {
    crate::enrollment::FixedEnrollment(Default::default())
}

fn stop_bob(d: &Desired, cuts: &[NewCut]) -> PersonStop {
    stop_bob_at(d, cuts, &crate::desired::wall_ms)
}

fn stop_bob_at(d: &Desired, cuts: &[NewCut], now: &dyn Fn() -> u64) -> PersonStop {
    let tasks = TaskStore::new();
    d.stop_person(
        &tasks,
        &nobody_enrolled(),
        BOB,
        cuts,
        LIFE,
        Initiator::Person,
        now,
    )
}

fn refresh_at(d: &Desired, now: u64) {
    d.refresh_at(&TaskStore::new(), &nobody_enrolled(), now);
}

fn bobs_entry(d: &Desired) -> Option<PersonEntry> {
    d.lock().work.get(&BOB).cloned()
}

fn stored_entry(mem: &MemControl) -> Option<maknae_graph::control::PersonStop> {
    mem.layer().person_stops.get(&BOB).cloned()
}

fn apply_all(d: &Desired, to: &BTreeSet<Component>) {
    for c in to {
        d.acknowledged(c, &through(d, c));
    }
}

#[test]
fn work_accepted_after_the_stop_is_stamped_past_it() {
    let (mem, d) = fresh();
    d.reconcile(bobs());
    d.save().unwrap();
    let before = d.since();
    assert_eq!(before, mem.revision());
    let stop = stop_bob(&d, &[]);
    assert_eq!(stop.through, before);
    assert_eq!(d.since(), stop.through, "read before the commit persists");
    d.save().unwrap();
    assert_eq!(d.since(), stop.through + 1, "read after the commit");
    assert_eq!(d.since(), mem.revision());
}

#[test]
fn a_commit_read_before_the_entry_does_not_stamp_past_it() {
    let (mem, d) = fresh();
    d.reconcile(bobs());
    let unsaved = d.layer().unwrap();
    let stop = stop_bob(&d, &[]);
    d.saved(unsaved.version, 7);
    assert_eq!(d.since(), stop.through, "a layer without the entry");
    d.save().unwrap();
    assert_eq!(d.since(), mem.revision());
}

#[test]
fn a_restart_keeps_a_persons_stop_and_who_owes_it() {
    let (mem, d) = fresh();
    d.reconcile(bobs());
    let stop = stop_bob_at(&d, &[], &|| 5_000);
    d.acknowledged(&Component::Egress, &through(&d, &Component::Egress));
    d.save().unwrap();
    let again = open(&mem, EPOCH + 1);
    let mut owed = bobs();
    owed.remove(&Component::Egress);
    assert_eq!(
        bobs_entry(&again),
        Some(PersonEntry {
            through: stop.through,
            retire_at: 5_000 + LIFE_MS,
            owed,
        })
    );
    assert_eq!(again.since(), mem.revision());
    let work = Resource::UserWork {
        uid: BOB,
        through: stop.through,
    };
    assert!(again.lock().kernel().contains(&work));
}

#[test]
fn the_entry_stays_in_the_graph_until_every_member_has_applied_and_its_retire_time_has_passed() {
    let (mem, d) = fresh();
    d.reconcile(bobs());
    stop_bob_at(&d, &[], &|| 1_000);
    d.save().unwrap();
    let retire_at = 1_000 + LIFE_MS;
    let mut owing = bobs();
    owing.remove(&Component::Proxy);
    apply_all(&d, &owing);
    refresh_at(&d, retire_at + 1);
    d.save().unwrap();
    assert!(stored_entry(&mem).is_some(), "the proxy has not applied");
    d.acknowledged(&Component::Proxy, &through(&d, &Component::Proxy));
    d.save().unwrap();
    assert!(stored_entry(&mem).is_some_and(|e| e.owed.is_empty()));
    refresh_at(&d, retire_at);
    d.save().unwrap();
    assert!(
        stored_entry(&mem).is_some(),
        "its retire time has not passed"
    );
    let commits = mem.commits().len();
    refresh_at(&d, retire_at + 1);
    d.save().unwrap();
    assert_eq!(stored_entry(&mem), None);
    assert_eq!(mem.commits()[commits..], [Initiator::Kernel]);
    let (_, egress) = state(&d, &Component::Egress);
    assert!(egress.is_empty(), "{egress:?}");
}

#[test]
fn a_restarted_kernel_keeps_an_applied_entry_until_its_stored_retire_time() {
    let (mem, d) = fresh();
    d.reconcile(bobs());
    let stop = stop_bob_at(&d, &[], &|| 1_000);
    apply_all(&d, &bobs());
    d.save().unwrap();
    let again = open(&mem, EPOCH + 1);
    again.reconcile(bobs());
    let retire_at = 1_000 + LIFE_MS;
    refresh_at(&again, retire_at);
    again.save().unwrap();
    assert!(stored_entry(&mem).is_some());
    let guards = crate::desired::guard::Guards::new(
        Arc::clone(&again),
        Arc::new(TaskStore::new()),
        Arc::new(nobody_enrolled()),
    );
    let tripped = guards.guard(BOB, None, None, stop.through).check();
    assert_eq!(tripped, Some(crate::desired::guard::Tripped::StoppedWork));
    refresh_at(&again, retire_at + 1);
    again.save().unwrap();
    assert_eq!(stored_entry(&mem), None);
}

#[test]
fn the_retire_time_is_set_at_insert_and_only_moves_later_after_the_publish() {
    for (first, second, want) in [(1_000, 4_000, 4_000), (4_000, 1_000, 4_000)] {
        let (mem, d) = fresh();
        d.reconcile(bobs());
        let seen: Arc<std::sync::Mutex<Vec<Option<PersonEntry>>>> = Arc::default();
        let readings = std::sync::Mutex::new(vec![second, first]);
        stop_bob_at(&d, &[], &|| {
            seen.lock().unwrap().push(bobs_entry(&d));
            readings.lock().unwrap().pop().unwrap()
        });
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[0], None, "no entry before the first reading");
        assert_eq!(
            seen[1].as_ref().map(|e| e.retire_at),
            Some(first + LIFE_MS),
            "published with the first reading"
        );
        d.save().unwrap();
        assert_eq!(
            stored_entry(&mem).map(|e| e.retire_at),
            Some(want + LIFE_MS),
            "{first} then {second}"
        );
    }
}

#[test]
fn a_persons_later_retire_time_saved_after_a_save_between_the_readings_is_the_persons() {
    let (mem, d) = fresh();
    d.reconcile(bobs());
    d.save().unwrap();
    let readings = std::sync::Mutex::new(vec![4_000, 1_000]);
    stop_bob_at(&d, &[], &|| {
        let reading = readings.lock().unwrap().pop().unwrap();
        if reading == 4_000 {
            d.save().unwrap();
        }
        reading
    });
    let before = mem.commits().len();
    d.save().unwrap();
    assert_eq!(
        stored_entry(&mem).map(|e| e.retire_at),
        Some(4_000 + LIFE_MS)
    );
    assert_eq!(mem.commits()[before..], [Initiator::Person]);
}

#[test]
fn a_dropped_component_no_longer_owes_a_persons_stop_and_an_added_one_owes_it() {
    let (mem, d) = fresh();
    let mut held = bobs();
    held.remove(&Component::Proxy);
    d.reconcile(held.clone());
    stop_bob_at(&d, &[], &|| 1_000);
    d.reconcile(bobs());
    assert_eq!(bobs_entry(&d).unwrap().owed, bobs(), "the proxy is added");
    let mut applying = bobs();
    applying.remove(&Component::PersonHelper(BOB));
    apply_all(&d, &applying);
    refresh_at(&d, 1_000 + LIFE_MS + 1);
    assert!(bobs_entry(&d).is_some(), "the helper never applied");
    d.reconcile(applying);
    assert!(bobs_entry(&d).unwrap().owed.is_empty());
    refresh_at(&d, 1_000 + LIFE_MS + 1);
    d.save().unwrap();
    assert_eq!(bobs_entry(&d), None);
    assert_eq!(stored_entry(&mem), None);
}

#[test]
fn a_person_stop_is_published_to_each_component_their_work_reaches_and_named_due() {
    let (_mem, d) = fresh();
    let mut held = bobs();
    held.insert(Component::Runner(Audience::Agents));
    held.insert(Component::PersonHelper(BOB + 1));
    d.reconcile(held);
    let stop = stop_bob(&d, &[]);
    let work = Resource::UserWork {
        uid: BOB,
        through: stop.through,
    };
    let owing = d.owing_person(&TaskStore::new(), BOB);
    let due: BTreeSet<Component> = owing.keys().cloned().collect();
    assert_eq!(due, bobs());
    for (c, g) in &owing {
        assert_eq!(state(&d, c), (*g, vec![work.clone()]), "{c:?}");
    }
    for c in [
        Component::Runner(Audience::Agents),
        Component::PersonHelper(BOB + 1),
    ] {
        assert!(state(&d, &c).1.is_empty(), "{c:?}");
    }
    assert!(d.stops_person(BOB, stop.through));
    assert!(!d.stops_person(BOB, stop.through + 1));
    assert!(!d.stops_person(BOB + 1, 0));
}

#[tokio::test(start_paused = true)]
async fn the_reply_waits_for_connected_components_and_no_longer_than_the_bound() {
    const BOUND: Duration = Duration::from_secs(2);
    let (_mem, d) = fresh();
    d.reconcile(bobs());
    let (runner, helper, egress, proxy) = (
        Component::Runner(Audience::People),
        Component::PersonHelper(BOB),
        Component::Egress,
        Component::Proxy,
    );
    d.status().track(&bobs());
    for _ in 0..maknae_proto::desired::CONTROL_MISSED_MAX {
        for c in [&runner, &helper, &egress] {
            d.status().exchanged(c);
        }
        d.status().tick();
    }
    assert_eq!(d.status().lost(&proxy), Some(true));
    for c in [&runner, &egress, &proxy] {
        d.opened(c, true);
    }
    let before: BTreeMap<Component, u64> = bobs()
        .into_iter()
        .map(|c| (c.clone(), d.generation(&c)))
        .collect();
    stop_bob(&d, &[]);
    let due = d.owing_person(&TaskStore::new(), BOB);
    assert_eq!(due.len(), 4, "{due:?}");
    for (c, g) in &due {
        assert!(*g > before[c], "the entry alone is published to {c:?}");
    }

    d.acknowledged(&egress, &through(&d, &egress));
    let began = tokio::time::Instant::now();
    assert!(
        !d.person_applied_within(&TaskStore::new(), BOB, BOUND).await,
        "the runner is mute"
    );
    assert_eq!(began.elapsed(), BOUND);

    d.acknowledged(&runner, &through(&d, &runner));
    let began = tokio::time::Instant::now();
    assert!(
        !d.person_applied_within(&TaskStore::new(), BOB, BOUND).await,
        "the proxy is lost and its session is open"
    );
    assert_eq!(began.elapsed(), BOUND);

    let (applying, d2) = (proxy.clone(), Arc::clone(&d));
    let late = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        d2.acknowledged(&applying, &through(&d2, &applying));
    });
    let began = tokio::time::Instant::now();
    assert!(
        d.person_applied_within(&TaskStore::new(), BOB, BOUND).await,
        "the helper has no session"
    );
    assert_eq!(began.elapsed(), Duration::from_millis(300));
    late.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_component_dropped_after_the_stop_is_not_waited_for() {
    let (_mem, d) = fresh();
    d.reconcile(bobs());
    d.status().track(&bobs());
    for c in bobs() {
        d.opened(&c, true);
    }
    stop_bob(&d, &[]);
    let rest: BTreeSet<Component> = bobs()
        .into_iter()
        .filter(|c| *c != Component::Egress)
        .collect();
    for c in &rest {
        d.acknowledged(c, &through(&d, c));
    }
    d.reconcile(rest);
    let began = tokio::time::Instant::now();
    assert!(
        d.person_applied_within(&TaskStore::new(), BOB, Duration::from_secs(2))
            .await
    );
    assert_eq!(began.elapsed(), Duration::ZERO);
}

#[test]
fn a_stop_through_the_cut_log_retires_by_the_wall_clock() {
    let (_mem, d) = fresh();
    d.reconcile(bobs());
    let ms = || {
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    };
    let before = ms();
    crate::task::CutLog::stop_person(
        &*d,
        &TaskStore::new(),
        &nobody_enrolled(),
        BOB,
        &[],
        LIFE,
        Initiator::Person,
    );
    let after = ms();
    let retire_at = bobs_entry(&d).unwrap().retire_at;
    assert!(
        (before + LIFE_MS..=after + LIFE_MS).contains(&retire_at),
        "{before} {retire_at} {after}"
    );
}

#[test]
fn a_component_owed_a_backlog_entry_is_waited_for_by_a_persons_stop() {
    let (_mem, d) = fresh();
    let runner = Component::Runner(Audience::Agents);
    let mut held = bobs();
    held.insert(runner.clone());
    d.reconcile(held);
    d.lock().backlog.0.insert((runner.clone(), id("jin")));
    stop_bob(&d, &[]);
    let due = d.owing_person(&TaskStore::new(), BOB);
    assert_eq!(due.get(&runner), Some(&d.generation(&runner)), "{due:?}");
}

#[test]
fn an_ordered_cut_keeps_its_tasker_and_when_it_was_cut_and_a_lapse_keeps_none() {
    let (_mem, d) = fresh();
    let causes = [
        (CutCause::Close(TaskClose::Stopped), true),
        (CutCause::Close(TaskClose::Dropped), true),
        (CutCause::Close(TaskClose::ParentEnded), true),
        (CutCause::Hold(Contained::Tasker), true),
        (CutCause::Hold(Contained::Root), true),
        (CutCause::Hold(Contained::Agent), true),
        (CutCause::Close(TaskClose::AgentLost), false),
        (CutCause::Close(TaskClose::AgentGone), false),
        (CutCause::Close(TaskClose::Withdrawn), false),
    ];
    let cuts: Vec<NewCut> = (1..)
        .zip(causes)
        .map(|(n, (cause, _))| NewCut {
            cause,
            tasker: maknae_proto::Tasker::Uid(1000 + n),
            ..cut_of("hobi", n, 1)
        })
        .collect();
    let runs: Vec<TaskRun> = cuts.iter().map(|c| c.run).collect();
    let before = wall_ms() / 1000;
    d.publish(&working(&runs), cuts.clone());
    let after = wall_ms() / 1000;
    for (n, (cause, ordered)) in (1..).zip(causes) {
        let order = d.lock().cuts[&task(n)].order.clone();
        match (ordered, order) {
            (true, Some(o)) => {
                assert_eq!(o.tasker, format!("uid:{}", 1000 + n), "{cause:?}");
                assert!((before..=after).contains(&o.at), "{cause:?}: {}", o.at);
            }
            (false, None) => {}
            (_, order) => panic!("{cause:?}: {order:?}"),
        }
    }
    d.lock()
        .cuts
        .get_mut(&task(1))
        .and_then(|c| c.order.as_mut())
        .unwrap()
        .at = 5;
    let again = NewCut {
        tasker: maknae_proto::Tasker::Uid(7),
        ..cuts[0].clone()
    };
    d.publish(&working(&runs), vec![again]);
    assert_eq!(
        d.lock().cuts[&task(1)].order,
        Some(Order {
            tasker: "uid:1001".into(),
            at: 5
        })
    );
}

/// hobi's own component held and owed one cut of task 1, saved.
fn hobi_owes_a_cut() -> (MemControl, Arc<Desired>, Component) {
    let (mem, d) = fresh();
    let hobi = Component::agent_named("hobi");
    d.reconcile([hobi.clone()].into());
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    d.save().unwrap();
    (mem, d, hobi)
}

#[test]
fn an_acknowledged_run_is_stored_with_its_order_in_the_commit_that_takes_the_agent_out_of_owed() {
    let (mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    let held = StopFacts {
        held: [(
            task(2),
            crate::task::HeldRun {
                agent: id("hobi"),
                run: 2,
            },
        )]
        .into(),
        ..working(&[run(1, 1), run(2, 1)])
    };
    d.publish(&held, vec![cut_of("hobi", 1, 1), cut_of("hobi", 2, 1)]);
    d.save().unwrap();
    let commits = mem.commits().len();
    assert!(mem.layer().acked.is_empty());
    let order = d.lock().cuts[&task(1)].order.clone().unwrap();
    assert_eq!(d.acknowledged(&own, &through(&d, &own)), Acked::Retired(2));
    assert_eq!(owed(&d, 1), BTreeSet::new());
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 1);
    let seq = |n: u32| {
        let inner = d.lock();
        let runs = &inner.acked[&id("hobi")].runs;
        runs.iter().find(|r| r.run.task == task(n)).unwrap().seq
    };
    let entry = |n: u32, run: u64, order: Option<&Order>| {
        let entry = maknae_graph::control::AckedEntry {
            run,
            seq: seq(n),
            order: order.map(store::stored_order),
            cause: order.map(|_| maknae_graph::control::Cause::CloseStopped),
            held_for: None,
        };
        (("hobi".to_owned(), task(n).0), entry)
    };
    assert_eq!(
        mem.layer().acked,
        [entry(1, 1, Some(&order)), entry(2, 2, None)].into(),
        "task 2's acknowledged run is not the run of its cut"
    );
}

#[test]
fn the_next_kernel_run_still_judges_a_request_under_a_stored_acknowledgement() {
    let (mem, d, own) = hobi_owes_a_cut();
    let order = d.lock().cuts[&task(1)].order.clone();
    d.acknowledged(&own, &through(&d, &own));
    d.publish(&StopFacts::default(), Vec::new());
    assert!(d.stored_cuts().is_empty(), "the cut retired");
    d.save().unwrap();
    let older = Instant::now();
    let next = open(&MemControl::with_layer(mem.layer()), EPOCH + 1);
    let hobi = id("hobi");
    assert_eq!(
        next.acted_under(&hobi, Some(task(1)), None, Instant::now()),
        Some(AgentResource::Task(run(1, 1)))
    );
    assert_eq!(
        next.acted_under(&hobi, Some(task(1)), None, older),
        None,
        "a connection older than the kernel run"
    );
    let kept: Vec<(TaskRun, Option<Order>)> = next.lock().acked[&hobi]
        .runs
        .iter()
        .map(|r| (r.run, r.order.clone()))
        .collect();
    assert_eq!(kept, [(run(1, 1), order)]);
}

#[tokio::test]
async fn a_report_taken_drops_the_stored_acknowledgement_of_its_task() {
    let (mem, d, own) = hobi_owes_a_cut();
    d.acknowledged(&own, &through(&d, &own));
    d.save().unwrap();
    assert_eq!(mem.layer().acked.len(), 1);
    let woken = || tokio::time::timeout(Duration::ZERO, d.unsaved.notified());
    let _ = woken().await;
    let commits = mem.commits().len();
    let hobi = id("hobi");
    d.reported(&hobi, task(9));
    assert!(
        woken().await.is_err(),
        "nothing dropped, the saver is not woken"
    );
    d.save().unwrap();
    assert_eq!(
        mem.commits().len(),
        commits,
        "nothing dropped, nothing to commit"
    );
    d.reported(&hobi, task(1));
    assert!(woken().await.is_ok(), "the saver is woken");
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 1);
    assert!(mem.layer().acked.is_empty());
}

#[test]
fn a_run_acknowledged_before_its_cut_takes_the_cuts_order_and_keeps_when_it_was_acknowledged() {
    let (mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    let held = StopFacts {
        held: [(
            task(1),
            crate::task::HeldRun {
                agent: id("hobi"),
                run: 1,
            },
        )]
        .into(),
        ..working(&[run(1, 1)])
    };
    d.publish(&held, Vec::new());
    d.acknowledged(&own, &through(&d, &own));
    let hobi = id("hobi");
    let first = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
    {
        let mut inner = d.lock();
        let kept = &mut inner.acked.get_mut(&hobi).unwrap().runs[0];
        assert_eq!((kept.run, &kept.order), (run(1, 1), &None));
        kept.at = first;
    }
    d.publish(&held, vec![cut_of("hobi", 1, 1)]);
    let order = d.lock().cuts[&task(1)].order.clone().unwrap();
    assert_eq!(d.acknowledged(&own, &through(&d, &own)), Acked::Retired(1));
    {
        let inner = d.lock();
        let runs = &inner.acked[&hobi].runs;
        assert_eq!(runs.len(), 1);
        assert_eq!(
            (
                runs[0].run,
                runs[0].order.as_ref(),
                runs[0].cause,
                runs[0].at
            ),
            (
                run(1, 1),
                Some(&order),
                Some(CutCause::Close(TaskClose::Stopped)),
                first
            )
        );
    }
    d.save().unwrap();
    assert_eq!(
        mem.layer().acked[&("hobi".to_owned(), task(1).0)].order,
        Some(store::stored_order(&order))
    );
}

#[test]
fn a_stored_layer_past_the_acknowledged_run_bound_is_brought_back_to_it() {
    let over = ACKED_RUNS_MAX as u32 + 44;
    let layer = maknae_graph::control::ControlLayer {
        acked: (1000..1000 + over)
            .map(|n| {
                let entry = maknae_graph::control::AckedEntry {
                    run: 1,
                    seq: u64::from(n - 999),
                    order: None,
                    cause: None,
                    held_for: None,
                };
                (("hobi".to_owned(), task(n).0), entry)
            })
            .collect(),
        ..Default::default()
    };
    let mem = MemControl::with_layer(layer);
    let d = open(&mem, EPOCH);
    let hobi = id("hobi");
    assert_eq!(d.lock().acked[&hobi].runs.len(), over as usize);
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    d.acknowledged(&own, &through(&d, &own));
    let inner = d.lock();
    let runs = &inner.acked[&hobi].runs;
    assert_eq!(runs.len(), ACKED_RUNS_MAX);
    assert_eq!(runs.back().map(|r| r.run), Some(run(1, 1)));
}

#[test]
fn after_a_restart_the_acknowledgement_past_the_bound_forgets_the_oldest_run() {
    let (mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    let max = ACKED_RUNS_MAX as u32;
    let acknowledge = |d: &Desired, n: u32| {
        d.publish(&working(&[run(n, 1)]), vec![cut_of("hobi", n, 1)]);
        d.acknowledged(&own, &through(d, &own));
        d.publish(&StopFacts::default(), Vec::new());
    };
    for n in (1..=max).rev() {
        acknowledge(&d, n);
    }
    d.save().unwrap();
    let mem = MemControl::with_layer(mem.layer());
    let next = open(&mem, EPOCH + 1);
    next.reconcile([own.clone()].into());
    acknowledge(&next, max + 1);
    let hobi = id("hobi");
    let kept: BTreeSet<TaskRun> = next.lock().acked[&hobi]
        .runs
        .iter()
        .map(|r| r.run)
        .collect();
    assert_eq!(kept.len(), ACKED_RUNS_MAX);
    assert!(!kept.contains(&run(max, 1)), "the oldest is forgotten");
    assert!(kept.contains(&run(1, 1)) && kept.contains(&run(max + 1, 1)));
    assert_eq!(
        next.raise(run(1, 1), &hobi, Raise::Acted),
        Some(Raised::Notice)
    );
    assert_eq!(next.raise(run(max, 1), &hobi, Raise::Acted), None);
    next.save().unwrap();
    let last = open(&MemControl::with_layer(mem.layer()), EPOCH + 2);
    last.reconcile([own.clone()].into());
    acknowledge(&last, max + 2);
    let kept: BTreeSet<TaskRun> = last.lock().acked[&hobi]
        .runs
        .iter()
        .map(|r| r.run)
        .collect();
    assert!(
        !kept.contains(&run(max - 1, 1)),
        "the next oldest is forgotten"
    );
    assert!(kept.contains(&run(max + 1, 1)) && kept.contains(&run(max + 2, 1)));
}

async fn saver_woken(d: &Desired) -> bool {
    tokio::time::timeout(Duration::ZERO, d.unsaved.notified())
        .await
        .is_ok()
}

#[tokio::test]
async fn dropping_superseded_acknowledged_runs_wakes_the_saver_and_commits_only_when_one_went() {
    let (mem, d) = fresh();
    let (hobi, jin) = (
        Component::agent_named("hobi"),
        Component::agent_named("jin"),
    );
    d.reconcile([hobi.clone(), jin.clone()].into());
    d.publish(
        &working(&[run(1, 1), run(2, 1), run(3, 1)]),
        vec![
            cut_of("hobi", 1, 1),
            cut_of("jin", 2, 1),
            cut_of("jin", 3, 1),
        ],
    );
    d.acknowledged(&hobi, &through(&d, &hobi));
    d.acknowledged(&jin, &through(&d, &jin));
    d.save().unwrap();
    assert_eq!(mem.layer().acked.len(), 3);
    saver_woken(&d).await;
    let commits = mem.commits().len();
    d.drop_superseded(|t| (*t == task(9)).then_some(5));
    assert!(!saver_woken(&d).await, "nothing went");
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits);
    d.drop_superseded(|t| match *t {
        t if t == task(1) || t == task(2) => Some(2),
        t if t == task(3) => Some(1),
        _ => None,
    });
    assert!(saver_woken(&d).await);
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 1);
    assert_eq!(
        mem.layer().acked.into_keys().collect::<Vec<_>>(),
        [("jin".to_owned(), task(3).0)]
    );
}

#[test]
fn an_acknowledged_run_keeps_whether_its_cut_was_a_stop_a_hold_or_a_lapse() {
    let (mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    let causes = [
        CutCause::Close(TaskClose::Stopped),
        CutCause::Hold(Contained::Tasker),
        CutCause::Close(TaskClose::AgentLost),
    ];
    let cuts: Vec<NewCut> = (1..)
        .zip(causes)
        .map(|(n, cause)| NewCut {
            cause,
            ..cut_of("hobi", n, 1)
        })
        .collect();
    let runs: Vec<TaskRun> = cuts.iter().map(|c| c.run).collect();
    d.publish(&working(&runs), cuts);
    d.acknowledged(&own, &through(&d, &own));
    let kept = |d: &Desired| -> Vec<(TaskRun, Option<CutCause>)> {
        d.lock().acked[&id("hobi")]
            .runs
            .iter()
            .map(|r| (r.run, r.cause))
            .collect()
    };
    let want: Vec<(TaskRun, Option<CutCause>)> =
        runs.iter().copied().zip(causes.map(Some)).collect();
    assert_eq!(kept(&d), want);
    d.save().unwrap();
    let stored: Vec<Option<maknae_graph::control::Cause>> =
        mem.layer().acked.values().map(|e| e.cause).collect();
    assert_eq!(stored, causes.map(|c| Some(store::cause_of(c))));
    let next = open(&MemControl::with_layer(mem.layer()), EPOCH + 1);
    assert_eq!(kept(&next), want, "read back");
}

async fn recorder_woken(d: &Desired) -> bool {
    tokio::time::timeout(Duration::ZERO, d.changed.notified())
        .await
        .is_ok()
}

/// hobi's acknowledged stop of task 1 at run 1, its cut retired and saved.
fn hobi_acknowledged() -> (MemControl, Arc<Desired>, Order) {
    let (mem, d, own) = hobi_owes_a_cut();
    let order = d.lock().cuts[&task(1)].order.clone().unwrap();
    d.acknowledged(&own, &through(&d, &own));
    d.publish(&StopFacts::default(), Vec::new());
    assert!(d.stored_cuts().is_empty(), "the cut retired");
    d.save().unwrap();
    (mem, d, order)
}

#[tokio::test]
async fn a_raise_opens_one_notice_for_a_run_and_a_repeat_counts_without_a_commit() {
    let (mem, d, order) = hobi_acknowledged();
    let hobi = id("hobi");
    let commits = mem.commits().len();
    saver_woken(&d).await;
    recorder_woken(&d).await;
    let before = wall_ms() / 1000;
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Acted),
        Some(Raised::Notice)
    );
    let after = wall_ms() / 1000;
    assert_eq!(
        d.raise(run(1, 2), &hobi, Raise::Acted),
        None,
        "another run of the task"
    );
    assert!(saver_woken(&d).await, "the saver is woken");
    assert!(recorder_woken(&d).await, "the recorder is woken");
    d.save().unwrap();
    assert_eq!(
        mem.commits(),
        [&mem.commits()[..commits], &[Initiator::Kernel]].concat()
    );
    assert_eq!(mem.layer().ordinal, 2, "the id is drawn from the ordinal");
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Acted),
        Some(Raised::Notice)
    );
    assert!(!saver_woken(&d).await, "a repeat wakes no saver");
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 1, "a repeat commits nothing");
    assert_eq!(mem.layer().notices[&2].refused, 1);
    let notices = d.notices();
    assert_eq!(notices.len(), 1);
    let n = &notices[0];
    assert_eq!(
        (
            n.id,
            n.run,
            &n.agent,
            &n.order,
            n.trigger,
            &n.component,
            n.refused
        ),
        (2, run(1, 1), &hobi, &order, Trigger::Acted, &None, 2)
    );
    assert!((before..=after).contains(&n.opened), "{}", n.opened);
    assert_eq!(d.open_notices(), 1);
    d.lock().notices.get_mut(&2).unwrap().refused = u64::MAX;
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Unacknowledged),
        Some(Raised::Notice)
    );
    assert_eq!(d.notices()[0].refused, u64::MAX, "the count saturates");
}

#[test]
fn the_count_is_stored_with_the_next_transition() {
    let (mem, d, _) = hobi_acknowledged();
    let hobi = id("hobi");
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Acted),
        Some(Raised::Notice)
    );
    d.save().unwrap();
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Acted),
        Some(Raised::Notice)
    );
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Unacknowledged),
        Some(Raised::Notice)
    );
    d.publish(&working(&[run(2, 1)]), vec![cut_of("hobi", 2, 1)]);
    d.save().unwrap();
    let layer = mem.layer();
    assert!(layer.cuts.contains_key(&task(2).0));
    assert_eq!(layer.notices[&2].refused, 3);
}

#[test]
fn acknowledge_then_restart_then_cite_opens_one_notice() {
    let (mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![cut_of("hobi", 1, 1), cut_of("hobi", 2, 1)],
    );
    let order = d.lock().cuts[&task(1)].order.clone().unwrap();
    d.acknowledged(&own, &through(&d, &own));
    let hobi = id("hobi");
    assert_eq!(
        d.raise(run(2, 1), &hobi, Raise::Acted),
        Some(Raised::Notice)
    );
    let before = d.notices();
    d.publish(&StopFacts::default(), Vec::new());
    assert!(d.stored_cuts().is_empty(), "the cuts retired");
    d.save().unwrap();
    let next = open(&MemControl::with_layer(mem.layer()), EPOCH + 1);
    assert_eq!(next.notices(), before, "read back as it was");
    let cited = next.acted_under(&hobi, Some(task(1)), None, Instant::now());
    let Some(AgentResource::Task(acted)) = cited else {
        panic!("{cited:?}");
    };
    assert_eq!(next.raise(acted, &hobi, Raise::Acted), Some(Raised::Notice));
    let notices = next.notices();
    assert_eq!(notices.len(), 2);
    assert_eq!(notices[0], before[0]);
    let n = &notices[1];
    assert_eq!((n.run, &n.order, n.refused), (run(1, 1), &order, 1));
    assert!(n.id > before[0].id, "{} after {}", n.id, before[0].id);
}

#[tokio::test]
async fn an_acknowledged_notice_is_gone_and_acting_again_opens_a_new_one() {
    let (mem, d, _) = hobi_acknowledged();
    let hobi = id("hobi");
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Acted),
        Some(Raised::Notice)
    );
    d.save().unwrap();
    let commits = mem.commits().len();
    let first = d.notices()[0].id;
    saver_woken(&d).await;
    assert_eq!(d.acknowledge(first), Some(Kind::Notice));
    assert!(saver_woken(&d).await, "the saver is woken");
    assert_eq!(d.acknowledge(first), None, "acknowledged once");
    assert!(!saver_woken(&d).await);
    assert_eq!((d.notices(), d.open_notices()), (Vec::new(), 0));
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 1);
    assert_eq!(mem.commits().last(), Some(&Initiator::Person));
    assert!(mem.layer().notices.is_empty());
    assert_eq!(d.acknowledge(first + 1), None, "no such notice");
    d.save().unwrap();
    assert_eq!(
        mem.commits().len(),
        commits + 1,
        "nothing removed, nothing to commit"
    );
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Acted),
        Some(Raised::Notice)
    );
    let again = d.notices();
    assert_eq!(again.len(), 1);
    assert!(again[0].id > first, "{} after {first}", again[0].id);
    d.save().unwrap();
    assert_eq!(mem.commits().last(), Some(&Initiator::Kernel));
}

#[test]
fn a_ninth_run_of_one_agent_opens_nothing_and_another_agents_still_opens() {
    let (mem, d) = fresh();
    d.reconcile(
        [
            Component::agent_named("hobi"),
            Component::agent_named("jin"),
        ]
        .into(),
    );
    let mut cuts: Vec<NewCut> = (1..=9).map(|n| cut_of("hobi", n, 1)).collect();
    cuts.push(cut_of("jin", 10, 1));
    let runs: Vec<TaskRun> = cuts.iter().map(|c| c.run).collect();
    d.publish(&working(&runs), cuts);
    let (hobi, jin) = (id("hobi"), id("jin"));
    assert_eq!(
        d.raise(run(1, 2), &hobi, Raise::Unacknowledged),
        None,
        "the cut is of run 1"
    );
    assert_eq!(
        d.raise(run(10, 1), &hobi, Raise::Unacknowledged),
        None,
        "jin's run is not hobi's"
    );
    for n in 1..=NOTICES_PER_AGENT_MAX as u32 {
        assert_eq!(
            d.raise(run(n, 1), &hobi, Raise::Unacknowledged),
            Some(Raised::Notice),
            "{n}"
        );
    }
    assert_eq!(d.mark_owed_notices().len(), NOTICES_PER_AGENT_MAX);
    d.save().unwrap();
    let counts = |d: &Desired| {
        let inner = d.lock();
        (inner.version, inner.ordinal)
    };
    let (notices, before) = (d.notices(), counts(&d));
    let commits = mem.commits().len();
    let egress = Component::Egress;
    for by in [Raise::Unacknowledged, Raise::StillRunning(&egress)] {
        assert_eq!(d.raise(run(9, 1), &hobi, by), None, "{by:?}");
    }
    assert_eq!(d.notices(), notices);
    assert!(d.mark_owed_notices().is_empty());
    assert_eq!(counts(&d), before);
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits);
    assert_eq!(
        d.raise(run(10, 1), &jin, Raise::Unacknowledged),
        Some(Raised::Notice)
    );
    assert_eq!(d.notices().last().unwrap().agent, jin);
    assert_eq!(d.acknowledge(notices[0].id), Some(Kind::Notice));
    assert_eq!(
        d.raise(run(9, 1), &hobi, Raise::Unacknowledged),
        Some(Raised::Notice)
    );
    let hobis = d.notices().iter().filter(|n| n.agent == hobi).count();
    assert_eq!(hobis, NOTICES_PER_AGENT_MAX);
}

#[test]
fn a_run_closed_because_its_agent_was_lost_raises_nothing() {
    let (mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone(), Component::Egress].into());
    let lost = NewCut {
        cause: CutCause::Close(TaskClose::AgentLost),
        ..cut_of("hobi", 1, 1)
    };
    d.publish(&working(&[run(1, 1)]), vec![lost]);
    d.acknowledged(&own, &through(&d, &own));
    let hobi = id("hobi");
    assert_eq!(
        d.acted_under(&hobi, Some(task(1)), None, Instant::now()),
        Some(AgentResource::Task(run(1, 1)))
    );
    let egress = Component::Egress;
    for by in [
        Raise::Acted,
        Raise::Unacknowledged,
        Raise::StillRunning(&egress),
    ] {
        assert_eq!(d.raise(run(1, 1), &hobi, by), None, "{by:?}");
    }
    assert!(d.notices().is_empty());
    d.save().unwrap();
    assert!(mem.layer().notices.is_empty());
}

#[test]
fn a_contained_agents_request_and_a_held_run_open_no_stop_notice() {
    let (mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone(), Component::Egress].into());
    let held = held_cut(3, Contained::Tasker, "uid:1002");
    let runs = [run(1, 1), run(2, 1), run(3, 1)];
    d.publish(
        &working(&runs),
        vec![cut_of("hobi", 1, 1), cut_of("hobi", 2, 1), held],
    );
    d.acknowledged(&own, &through(&d, &own));
    let hobi = id("hobi");
    assert!(
        d.lock().cuts[&task(3)].order.is_some(),
        "a hold keeps its tasker"
    );
    let egress = Component::Egress;
    let incident = Some(Raised::Incident("uid:1002".into()));
    for by in [
        Raise::Acted,
        Raise::Unacknowledged,
        Raise::StillRunning(&egress),
    ] {
        assert_eq!(
            d.raise(run(3, 1), &hobi, by),
            incident,
            "{by:?}: a hold is no stop"
        );
    }
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Acted),
        Some(Raised::Notice)
    );
    let contained = StopFacts {
        agents: [hobi.clone()].into(),
        contained: [hobi.clone()].into(),
        ..working(&runs)
    };
    d.publish(&contained, Vec::new());
    for by in [Raise::Acted, Raise::Unacknowledged] {
        assert_eq!(
            d.raise(run(1, 1), &hobi, by),
            Some(Raised::Notice),
            "{by:?}: the notice stays"
        );
        assert_eq!(d.raise(run(2, 1), &hobi, by), None, "{by:?}");
        assert_eq!(d.raise(run(3, 1), &hobi, by), None, "{by:?}");
    }
    let notices = d.notices();
    assert_eq!(
        notices.iter().map(|n| n.run).collect::<Vec<_>>(),
        [run(1, 1)]
    );
    assert_eq!(
        notices[0].refused, 1,
        "a contained agent's requests add nothing"
    );
    assert_eq!(
        d.raise(run(2, 1), &hobi, Raise::StillRunning(&egress)),
        Some(Raised::Notice),
        "a component's answer on a contained agent's stopped run is a stop"
    );
    assert_eq!(
        d.raise(run(3, 1), &hobi, Raise::StillRunning(&egress)),
        incident
    );
    assert_eq!(d.notices().len(), 2);
    d.publish(&StopFacts::default(), Vec::new());
    d.save().unwrap();
    let next = open(&MemControl::with_layer(mem.layer()), EPOCH + 1);
    assert_eq!(
        next.raise(run(3, 1), &hobi, Raise::Acted),
        incident,
        "a hold acknowledged before a restart is still no stop"
    );
    assert_eq!(next.notices().len(), 2);
    assert_eq!(next.incidents().len(), 1);
}

fn enrolled() -> crate::enrollment::FixedEnrollment {
    crate::enrollment::FixedEnrollment([(id("hobi"), 2001), (id("jin"), 2002)].into())
}

/// A pass over an empty task store with `uids` contained.
fn contain(d: &Desired, uids: &[u32]) {
    let view = crate::enrollment::Containing(enrolled(), uids.iter().copied().collect());
    d.refresh(&TaskStore::new(), &view);
}

fn held_cut(n: u32, who: Contained, held_for: &str) -> NewCut {
    NewCut {
        cause: CutCause::Hold(who),
        held_for: Some(held_for.into()),
        ..cut_of("hobi", n, 1)
    }
}

fn issued(d: &Desired, agent: &str) -> Instant {
    d.lock().contained[&id(agent)].issued.unwrap()
}

#[test]
fn a_stop_never_opens_an_incident_and_a_containment_never_opens_a_stop_notice() {
    let (mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone(), Component::Egress].into());
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![
            cut_of("hobi", 1, 1),
            held_cut(2, Contained::Tasker, "uid:1002"),
        ],
    );
    let held_at = d.lock().cuts[&task(2)].order.clone().unwrap().at;
    d.acknowledged(&own, &through(&d, &own));
    let hobi = id("hobi");
    let egress = Component::Egress;
    let every = [
        Raise::Acted,
        Raise::Unacknowledged,
        Raise::StillRunning(&egress),
    ];
    for by in every {
        assert_eq!(
            d.raise(run(1, 1), &hobi, by),
            Some(Raised::Notice),
            "{by:?}"
        );
    }
    assert!(d.incidents().is_empty(), "a stop is no containment");
    for by in every {
        assert_eq!(
            d.raise(run(2, 1), &hobi, by),
            Some(Raised::Incident("uid:1002".into())),
            "{by:?}"
        );
    }
    let notices = d.notices();
    assert_eq!(
        notices.iter().map(|n| n.run).collect::<Vec<_>>(),
        [run(1, 1)],
        "a hold is no stop"
    );
    let incidents = d.incidents();
    assert_eq!(incidents.len(), 1);
    let i = &incidents[0];
    assert_eq!(
        (
            &i.agent,
            i.contained.as_str(),
            i.since,
            i.trigger,
            &i.component,
            i.task,
            i.refused,
            i.session_down
        ),
        (
            &hobi,
            "uid:1002",
            held_at,
            Trigger::Acted,
            &None,
            Some(run(2, 1)),
            2,
            false
        )
    );
    assert!(i.id > notices[0].id, "one ordinal names both");
    let opened: Vec<u64> = d.mark_owed_incidents().iter().map(|i| i.id).collect();
    assert_eq!(opened, [i.id]);
    contain(&d, &[2001]);
    d.acknowledged(&own, &through(&d, &own));
    let under = d.acted_under(&hobi, Some(task(1)), None, Instant::now());
    assert_eq!(under, Some(AgentResource::Agent));
    d.contained_request(&hobi, under, Instant::now(), Some(run(1, 1)));
    assert_eq!(
        d.notices(),
        notices,
        "a contained agent's request is no stop"
    );
    let incidents = d.incidents();
    assert_eq!(incidents.len(), 2);
    let i = &incidents[1];
    assert_eq!(
        (&i.agent, i.contained.as_str(), i.trigger, i.task, i.refused),
        (&hobi, "agent:hobi", Trigger::Acted, Some(run(1, 1)), 1)
    );
    assert_eq!(d.open_incidents(), 2);
    assert_eq!(d.open_notices(), 1);
    d.save().unwrap();
    assert_eq!(mem.layer().incidents.len(), 2);
    assert_eq!(mem.layer().notices.len(), 1);
}

#[test]
fn eight_open_stop_notices_do_not_keep_an_incident_from_opening() {
    let (_mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    let mut cuts: Vec<NewCut> = (1..=NOTICES_PER_AGENT_MAX as u32)
        .map(|n| cut_of("hobi", n, 1))
        .collect();
    cuts.push(held_cut(9, Contained::Root, "uid:1000"));
    let runs: Vec<TaskRun> = cuts.iter().map(|c| c.run).collect();
    d.publish(&working(&runs), cuts);
    let hobi = id("hobi");
    for n in 1..=NOTICES_PER_AGENT_MAX as u32 {
        d.raise(run(n, 1), &hobi, Raise::Unacknowledged);
    }
    assert_eq!(d.open_notices(), NOTICES_PER_AGENT_MAX as u64);
    assert_eq!(
        d.raise(run(9, 1), &hobi, Raise::Unacknowledged),
        Some(Raised::Incident("uid:1000".into()))
    );
    contain(&d, &[2001]);
    d.acknowledged(&own, &through(&d, &own));
    d.contained_request(&hobi, Some(AgentResource::Agent), Instant::now(), None);
    let contained: Vec<String> = d.incidents().into_iter().map(|i| i.contained).collect();
    assert_eq!(contained, ["uid:1000", "agent:hobi"]);
}

#[tokio::test]
async fn one_incident_is_open_per_agent_and_containment_and_a_repeat_counts_without_a_commit() {
    let (mem, d) = fresh();
    d.reconcile([Component::agent_named("hobi")].into());
    let cuts = vec![
        held_cut(1, Contained::Tasker, "uid:1002"),
        held_cut(2, Contained::Root, "uid:1002"),
        held_cut(3, Contained::Tasker, "uid:1003"),
        NewCut {
            agent: id("jin"),
            ..held_cut(4, Contained::Tasker, "uid:1002")
        },
    ];
    let runs: Vec<TaskRun> = cuts.iter().map(|c| c.run).collect();
    d.publish(&working(&runs), cuts);
    let hobi = id("hobi");
    let of = |who: &str| Some(Raised::Incident(who.into()));
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Unacknowledged),
        of("uid:1002")
    );
    d.save().unwrap();
    saver_woken(&d).await;
    recorder_woken(&d).await;
    let commits = mem.commits().len();
    assert_eq!(
        d.raise(run(2, 1), &hobi, Raise::Unacknowledged),
        of("uid:1002")
    );
    let egress = Component::Egress;
    assert_eq!(
        d.raise(run(2, 1), &hobi, Raise::StillRunning(&egress)),
        of("uid:1002")
    );
    assert!(!saver_woken(&d).await, "a repeat wakes no saver");
    assert!(!recorder_woken(&d).await, "nor the recorder");
    let owed = d.incidents().into_iter().filter(|i| !i.recorded).count();
    assert_eq!(owed, 1, "the first open only");
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits, "a repeat commits nothing");
    let incidents = d.incidents();
    assert_eq!(incidents.len(), 1);
    assert_eq!(
        (incidents[0].task, incidents[0].refused),
        (Some(run(1, 1)), 2)
    );
    assert_eq!(
        d.raise(run(3, 1), &hobi, Raise::Unacknowledged),
        of("uid:1003")
    );
    assert!(saver_woken(&d).await);
    assert!(recorder_woken(&d).await);
    assert_eq!(
        d.raise(run(4, 1), &id("jin"), Raise::Unacknowledged),
        of("uid:1002"),
        "another agent's run held for the same tasker"
    );
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 1);
    let stored = mem.layer().incidents;
    let pairs: Vec<((String, String), u64)> =
        stored.iter().map(|(k, e)| (k.clone(), e.refused)).collect();
    assert_eq!(
        pairs,
        [
            (("hobi".to_owned(), "uid:1002".to_owned()), 2),
            (("hobi".to_owned(), "uid:1003".to_owned()), 1),
            (("jin".to_owned(), "uid:1002".to_owned()), 1),
        ]
    );
    d.lock().incidents.values_mut().next().unwrap().refused = u64::MAX;
    d.raise(run(1, 1), &hobi, Raise::Unacknowledged);
    assert_eq!(d.incidents()[0].refused, u64::MAX, "the count saturates");
}

#[tokio::test]
async fn a_containment_unacknowledged_for_thirty_seconds_is_late_and_not_before() {
    let (_mem, d) = fresh();
    let (own, jins) = (
        Component::agent_named("hobi"),
        Component::agent_named("jin"),
    );
    d.reconcile([own.clone(), jins.clone()].into());
    d.opened(&own, true);
    contain(&d, &[2001, 2002]);
    let hobi = id("hobi");
    let at = issued(&d, "hobi");
    let late = maknae_proto::desired::APPLY_LATE_AFTER;
    saver_woken(&d).await;
    recorder_woken(&d).await;
    d.contained_request(&hobi, None, at + late - Duration::from_secs(1), None);
    assert!(d.incidents().is_empty(), "29 s");
    d.contained_request(&hobi, None, at + late, Some(run(4, 1)));
    let incidents = d.incidents();
    assert_eq!(incidents.len(), 1, "30 s");
    assert!(saver_woken(&d).await, "the saver is woken");
    assert!(recorder_woken(&d).await, "the recorder is woken");
    let i = &incidents[0];
    assert_eq!(
        (
            i.contained.as_str(),
            i.trigger,
            i.task,
            i.refused,
            i.session_down
        ),
        (
            "agent:hobi",
            Trigger::Unacknowledged,
            Some(run(4, 1)),
            1,
            false
        )
    );
    let jin = id("jin");
    d.contained_request(&jin, None, issued(&d, "jin") + late, None);
    let down: Vec<(String, bool)> = d
        .incidents()
        .into_iter()
        .map(|i| (i.contained, i.session_down))
        .collect();
    assert_eq!(
        down,
        [("agent:hobi".into(), false), ("agent:jin".into(), true)],
        "jin's control session is down"
    );
    assert_eq!(d.acknowledge(i.id), Some(Kind::Incident));
    d.acknowledged(&own, &through(&d, &own));
    d.contained_request(&hobi, None, at + late * 2, None);
    assert_eq!(
        d.incidents().len(),
        1,
        "a connection older than its acknowledgement"
    );
    d.contained_request(&hobi, Some(AgentResource::Agent), at, None);
    let incidents = d.incidents();
    assert_eq!(incidents.len(), 2);
    let i = &incidents[1];
    assert_eq!(
        (i.contained.as_str(), i.trigger, i.session_down),
        ("agent:hobi", Trigger::Acted, false)
    );
}

#[test]
fn an_agent_told_whole_without_a_containment_opens_nothing() {
    let jins = Component::agent_named("jin");
    let (_mem, d) = folded(std::slice::from_ref(&jins), &["jin"]);
    let own = Component::agent_named("hobi");
    let mut held = d.held();
    held.insert(own.clone());
    d.reconcile(held);
    d.lock().removing.insert((id("hobi"), 2001));
    let view = enrolled();
    d.refresh(&TaskStore::new(), &view);
    d.publish(
        &StopFacts {
            agents: [id("hobi")].into(),
            ..working(&[run(1, 1)])
        },
        vec![cut_of("hobi", 1, 1)],
    );
    assert_eq!(
        d.raise(run(1, 1), &id("hobi"), Raise::Unacknowledged),
        Some(Raised::Notice),
        "an agent being removed is not contained, and its stopped run is a stop"
    );
    d.refresh(&TaskStore::new(), &view);
    let late = maknae_proto::desired::APPLY_LATE_AFTER;
    for (c, agent) in [(&jins, "jin"), (&own, "hobi")] {
        let a = id(agent);
        assert!(
            d.agent(&a, Component::test_uid(agent))
                .unwrap()
                .stopped
                .contains(&AgentResource::Agent),
            "{agent} is told whole"
        );
        d.contained_request(&a, None, Instant::now() + late * 2, None);
        if agent == "hobi" {
            d.acknowledged(c, &through(&d, c));
            let under = d.acted_under(&a, None, None, Instant::now());
            assert_eq!(under, Some(AgentResource::Agent), "{agent}");
        }
        d.contained_request(&a, Some(AgentResource::Agent), Instant::now(), None);
    }
    assert!(d.incidents().is_empty(), "{:?}", d.incidents());
}

#[test]
fn an_incident_outlives_release_and_a_restart_and_only_acknowledgement_clears_it() {
    let (mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    contain(&d, &[2001]);
    d.lock().contained.get_mut(&id("hobi")).unwrap().since = 1_000;
    let hobi = id("hobi");
    let before = wall_ms() / 1000;
    d.contained_request(&hobi, Some(AgentResource::Agent), Instant::now(), None);
    let after = wall_ms() / 1000;
    let opened = d.incidents();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].since, 1_000);
    assert!((before..=after).contains(&opened[0].opened));
    contain(&d, &[]);
    assert!(d.lock().contained.is_empty(), "released");
    assert_eq!(d.incidents(), opened, "a release does not clear it");
    d.save().unwrap();
    let next = open(&MemControl::with_layer(mem.layer()), EPOCH + 1);
    assert_eq!(next.incidents(), opened, "read back as it was");
    assert_eq!(next.kind_of(opened[0].id), Some(Kind::Incident));
    assert_eq!(next.acknowledge(opened[0].id), Some(Kind::Incident));
    assert_eq!(next.acknowledge(opened[0].id), None, "acknowledged once");
    assert_eq!(next.kind_of(opened[0].id), None);
    assert!(next.incidents().is_empty());
    next.reconcile([own.clone()].into());
    contain(&next, &[2001]);
    next.contained_request(&hobi, Some(AgentResource::Agent), Instant::now(), None);
    let again = next.incidents();
    assert_eq!(again.len(), 1);
    assert!(
        again[0].id > opened[0].id,
        "{} after {}",
        again[0].id,
        opened[0].id
    );
    assert_ne!(again[0].since, 1_000, "contained anew");
}

#[tokio::test]
async fn acknowledging_an_incident_is_a_persons_commit_and_names_its_kind() {
    let (mem, d) = fresh();
    d.reconcile([Component::agent_named("hobi")].into());
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![
            cut_of("hobi", 1, 1),
            held_cut(2, Contained::Agent, "agent:hobi"),
        ],
    );
    let hobi = id("hobi");
    d.raise(run(1, 1), &hobi, Raise::Unacknowledged);
    d.raise(run(2, 1), &hobi, Raise::Unacknowledged);
    let (notice, incident) = (d.notices()[0].id, d.incidents()[0].id);
    assert_eq!(
        (
            d.kind_of(notice),
            d.kind_of(incident),
            d.kind_of(incident + 1)
        ),
        (Some(Kind::Notice), Some(Kind::Incident), None)
    );
    d.save().unwrap();
    saver_woken(&d).await;
    assert_eq!(d.acknowledge(incident), Some(Kind::Incident));
    assert!(saver_woken(&d).await, "the saver is woken");
    d.save().unwrap();
    assert_eq!(mem.commits().last(), Some(&Initiator::Person));
    assert!(mem.layer().incidents.is_empty());
    assert_eq!(mem.layer().notices.len(), 1);
    assert_eq!(d.acknowledge(notice), Some(Kind::Notice));
}

#[test]
fn since_when_an_agent_is_contained_is_kept_through_a_restart() {
    let (mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone(), Component::Egress].into());
    let before = wall_ms() / 1000;
    contain(&d, &[2001]);
    let since = d.lock().contained[&id("hobi")].since;
    assert!((before..=wall_ms() / 1000).contains(&since), "{since}");
    d.lock().contained.get_mut(&id("hobi")).unwrap().since = 1_000;
    d.lock().changed();
    d.save().unwrap();
    let stored = |mem: &MemControl, name: &str| mem.layer().components[name].contained_since;
    assert_eq!(stored(&mem, "agent-hobi-2001"), Some(1_000));
    assert_eq!(stored(&mem, "egress"), None);
    let reopened = MemControl::with_layer(mem.layer());
    let next = open(&reopened, EPOCH + 1);
    let hobi = id("hobi");
    let egress = Component::Egress;
    let by = Raise::StillRunningContained(&egress);
    assert_eq!(next.raise(run(1, 1), &hobi, by), None, "no facts read yet");
    next.contained_request(&hobi, Some(AgentResource::Agent), Instant::now(), None);
    assert!(next.incidents().is_empty(), "no facts read yet");
    next.lock().changed();
    next.save().unwrap();
    assert_eq!(
        stored(&reopened, "agent-hobi-2001"),
        Some(1_000),
        "a commit before the facts are read keeps it"
    );
    next.reconcile([own.clone(), Component::Egress].into());
    contain(&next, &[2001]);
    next.contained_request(&hobi, Some(AgentResource::Agent), Instant::now(), None);
    assert_eq!(next.incidents()[0].since, 1_000);
    let mem = MemControl::with_layer(mem.layer());
    let next = open(&mem, EPOCH + 2);
    next.reconcile([own.clone(), Component::Egress].into());
    contain(&next, &[]);
    next.save().unwrap();
    assert_eq!(stored(&mem, "agent-hobi-2001"), None, "released");
    contain(&next, &[2001]);
    assert_ne!(next.lock().contained[&hobi].since, 1_000, "contained anew");
}

#[test]
fn each_component_told_of_a_contained_agent_keeps_the_generation_that_first_stopped_it_whole() {
    let (own, helper) = (
        Component::agent_named("hobi"),
        Component::helper_named("hobi"),
    );
    let (_mem, d) = folded(std::slice::from_ref(&helper), &["hobi"]);
    d.publish(&StopFacts::default(), Vec::new());
    assert!(d.stored_cuts().is_empty(), "only the backlog is left");
    let mut held = d.held();
    held.extend([Component::Egress, Component::PersonHelper(1000)]);
    d.reconcile(held.clone());
    let (folded_at, egress_at) = (d.generation(&helper), d.generation(&Component::Egress));
    contain(&d, &[2001]);
    let told = |d: &Desired| d.lock().contained[&id("hobi")].told.clone();
    assert!(!told(&d).contains_key(&own));
    assert_eq!(
        d.lock().contained[&id("hobi")].issued,
        None,
        "not issued while its own component is not held"
    );
    let before = Instant::now();
    held.insert(own.clone());
    d.reconcile(held.clone());
    let first = told(&d);
    assert_eq!(
        first,
        [
            (own.clone(), d.generation(&own)),
            (helper.clone(), folded_at),
            (Component::Egress, d.generation(&Component::Egress)),
        ]
        .into(),
        "the helper held hobi whole already; a person's helper is told of no agent"
    );
    assert!(d.generation(&Component::Egress) > egress_at);
    let at = issued(&d, "hobi");
    assert!(at >= before && at <= Instant::now());
    d.publish(
        &StopFacts {
            agents: [id("hobi")].into(),
            contained: [id("hobi")].into(),
            ..working(&[run(1, 1)])
        },
        vec![cut_of("jin", 1, 1)],
    );
    assert!(d.generation(&Component::Egress) > first[&Component::Egress]);
    assert_eq!(told(&d), first, "kept from the first");
    assert_eq!(issued(&d, "hobi"), at);
    held.remove(&Component::Egress);
    d.reconcile(held.clone());
    assert!(
        !told(&d).contains_key(&Component::Egress),
        "dropped with it"
    );
    contain(&d, &[]);
    assert!(d.lock().contained.is_empty());
    contain(&d, &[2001]);
    assert_eq!(told(&d)[&own], d.generation(&own), "contained anew");
    assert!(told(&d)[&own] > first[&own]);
    d.inject_site(true);
    contain(&d, &[2001]);
    assert!(
        !told(&d).contains_key(&Component::PersonHelper(1000)),
        "a person's helper told the site is still told of no agent"
    );
}

#[test]
fn a_components_answer_on_a_contained_agents_run_opens_its_incident_whatever_the_cut() {
    let (_mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone(), Component::Egress].into());
    let lost = NewCut {
        cause: CutCause::Close(TaskClose::AgentLost),
        ..cut_of("hobi", 2, 1)
    };
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![cut_of("hobi", 1, 1), lost],
    );
    let (hobi, jin) = (id("hobi"), id("jin"));
    let egress = Component::Egress;
    let by = Raise::StillRunningContained(&egress);
    assert_eq!(d.raise(run(1, 1), &hobi, by), None, "not contained");
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::StillRunning(&egress)),
        Some(Raised::Notice)
    );
    contain(&d, &[2001]);
    let since = d.lock().contained[&hobi].since;
    let of_hobi = Some(Raised::Incident("agent:hobi".into()));
    assert_eq!(d.raise(run(1, 1), &hobi, by), of_hobi, "a stopped run");
    assert_eq!(d.raise(run(2, 1), &hobi, by), of_hobi, "a lapsed one");
    assert_eq!(d.raise(run(9, 1), &jin, by), None, "jin is not contained");
    let incidents = d.incidents();
    assert_eq!(incidents.len(), 1);
    let i = &incidents[0];
    assert_eq!(
        (
            &i.agent,
            i.contained.as_str(),
            i.since,
            i.trigger,
            i.component.as_deref(),
            i.task,
            i.refused
        ),
        (
            &hobi,
            "agent:hobi",
            since,
            Trigger::StillRunning,
            Some("egress"),
            Some(run(1, 1)),
            0
        )
    );
    assert_eq!(d.notices().len(), 1, "the stop notice stays beside it");
}

#[test]
fn a_containment_of_an_agent_already_told_whole_is_still_stored() {
    let (mem, d) = fresh();
    d.reconcile([Component::agent_named("hobi")].into());
    d.lock().removing.insert((id("hobi"), 2001));
    d.refresh(&TaskStore::new(), &enrolled());
    d.save().unwrap();
    let commits = mem.commits().len();
    contain(&d, &[2001]);
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 1);
    let since = d.lock().contained[&id("hobi")].since;
    assert_eq!(
        mem.layer().components["agent-hobi-2001"].contained_since,
        Some(since)
    );
}

#[test]
fn a_run_acknowledged_before_its_hold_takes_who_the_hold_is_for() {
    let (_mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    let held = StopFacts {
        held: [(
            task(1),
            crate::task::HeldRun {
                agent: id("hobi"),
                run: 1,
            },
        )]
        .into(),
        ..working(&[run(1, 1)])
    };
    d.publish(&held, Vec::new());
    d.acknowledged(&own, &through(&d, &own));
    let hobi = id("hobi");
    assert_eq!(d.raise(run(1, 1), &hobi, Raise::Acted), None, "no cut yet");
    d.publish(&held, vec![held_cut(1, Contained::Tasker, "uid:1002")]);
    d.acknowledged(&own, &through(&d, &own));
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Acted),
        Some(Raised::Incident("uid:1002".into()))
    );
}

#[test]
fn a_held_run_unacknowledged_says_whether_the_agents_session_is_down() {
    let (_mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    let cuts = vec![
        held_cut(1, Contained::Tasker, "uid:1002"),
        held_cut(2, Contained::Tasker, "uid:1003"),
        held_cut(3, Contained::Tasker, "uid:1004"),
        held_cut(4, Contained::Tasker, "uid:1005"),
    ];
    let runs: Vec<TaskRun> = cuts.iter().map(|c| c.run).collect();
    d.publish(&working(&runs), cuts);
    d.acknowledged(&own, &through(&d, &own));
    let hobi = id("hobi");
    let egress = Component::Egress;
    d.opened(&own, true);
    d.raise(run(1, 1), &hobi, Raise::Unacknowledged);
    d.opened(&own, false);
    d.raise(run(2, 1), &hobi, Raise::Unacknowledged);
    d.raise(run(3, 1), &hobi, Raise::StillRunning(&egress));
    d.raise(run(4, 1), &hobi, Raise::Acted);
    let down: Vec<(String, Trigger, bool)> = d
        .incidents()
        .into_iter()
        .map(|i| (i.contained, i.trigger, i.session_down))
        .collect();
    assert_eq!(
        down,
        [
            ("uid:1002".into(), Trigger::Unacknowledged, false),
            ("uid:1003".into(), Trigger::Unacknowledged, true),
            ("uid:1004".into(), Trigger::StillRunning, false),
            ("uid:1005".into(), Trigger::Acted, false),
        ]
    );
}

#[tokio::test]
async fn a_contained_agents_incident_opened_unacknowledged_takes_acted_from_its_next_acted_request()
{
    let (mem, d) = fresh();
    d.reconcile([Component::agent_named("hobi")].into());
    contain(&d, &[2001]);
    let hobi = id("hobi");
    let late = issued(&d, "hobi") + maknae_proto::desired::APPLY_LATE_AFTER;
    d.contained_request(&hobi, None, late, None);
    let first = d.incidents()[0].clone();
    assert_eq!(
        (first.trigger, first.session_down),
        (Trigger::Unacknowledged, true)
    );
    assert_eq!(d.mark_owed_incidents(), std::slice::from_ref(&first));
    d.save().unwrap();
    saver_woken(&d).await;
    recorder_woken(&d).await;
    let commits = mem.commits().len();
    d.contained_request(&hobi, Some(AgentResource::Agent), late, None);
    assert!(saver_woken(&d).await, "the saver is woken");
    assert!(!recorder_woken(&d).await, "nothing new to record");
    assert!(d.mark_owed_incidents().is_empty());
    assert_eq!(
        d.incidents(),
        [Incident {
            trigger: Trigger::Acted,
            session_down: false,
            refused: 2,
            recorded: true,
            ..first.clone()
        }]
    );
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 1);
    let stored = &mem.layer().incidents[&("hobi".to_owned(), "agent:hobi".to_owned())];
    assert_eq!(
        (stored.trigger, stored.session_down, stored.refused),
        (Trigger::Acted, false, 2)
    );
    d.contained_request(&hobi, Some(AgentResource::Agent), late, None);
    d.contained_request(&hobi, None, late, None);
    assert!(!saver_woken(&d).await, "a count wakes no saver");
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 1, "a count commits nothing");
    assert_eq!(
        (d.incidents()[0].trigger, d.incidents()[0].refused),
        (Trigger::Acted, 4)
    );
}

#[tokio::test]
async fn a_held_runs_incident_and_a_stop_notice_take_acted_from_the_next_acted_request() {
    let (mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![
            cut_of("hobi", 1, 1),
            held_cut(2, Contained::Tasker, "uid:1002"),
        ],
    );
    let hobi = id("hobi");
    let egress = Component::Egress;
    d.raise(run(1, 1), &hobi, Raise::StillRunning(&egress));
    d.raise(run(2, 1), &hobi, Raise::Unacknowledged);
    let (notice, incident) = (d.notices()[0].clone(), d.incidents()[0].clone());
    assert_eq!(
        (notice.trigger, incident.trigger, incident.session_down),
        (Trigger::StillRunning, Trigger::Unacknowledged, true)
    );
    d.mark_owed_notices();
    d.mark_owed_incidents();
    d.acknowledged(&own, &through(&d, &own));
    d.save().unwrap();
    saver_woken(&d).await;
    recorder_woken(&d).await;
    let commits = mem.commits().len();
    assert_eq!(
        d.raise(run(1, 1), &hobi, Raise::Acted),
        Some(Raised::Notice)
    );
    assert!(saver_woken(&d).await, "the saver is woken");
    assert!(!recorder_woken(&d).await, "nothing new to record");
    assert!(d.mark_owed_notices().is_empty());
    assert_eq!(
        d.notices(),
        [Notice {
            trigger: Trigger::Acted,
            refused: 1,
            recorded: true,
            ..notice.clone()
        }]
    );
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 1);
    assert_eq!(mem.layer().notices[&notice.id].trigger, Trigger::Acted);
    assert_eq!(
        d.raise(run(2, 1), &hobi, Raise::Acted),
        Some(Raised::Incident("uid:1002".into()))
    );
    assert!(saver_woken(&d).await, "the saver is woken");
    assert!(!recorder_woken(&d).await, "nothing new to record");
    assert!(d.mark_owed_incidents().is_empty());
    assert_eq!(
        d.incidents(),
        [Incident {
            trigger: Trigger::Acted,
            session_down: false,
            refused: 2,
            recorded: true,
            ..incident.clone()
        }]
    );
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 2);
    d.raise(run(1, 1), &hobi, Raise::Acted);
    d.raise(run(2, 1), &hobi, Raise::Acted);
    d.raise(run(1, 1), &hobi, Raise::Unacknowledged);
    assert!(!saver_woken(&d).await, "a count wakes no saver");
    d.save().unwrap();
    assert_eq!(mem.commits().len(), commits + 2, "a count commits nothing");
    assert_eq!(
        (d.notices()[0].trigger, d.notices()[0].refused),
        (Trigger::Acted, 3)
    );
}

#[tokio::test]
async fn an_incident_opened_with_the_session_down_is_up_from_the_next_late_request_with_it_up() {
    let own = Component::agent_named("hobi");
    let hobi = id("hobi");
    let egress = Component::Egress;
    for held in [true, false] {
        let (mem, d) = fresh();
        d.reconcile([own.clone()].into());
        let late = if held {
            let cut = held_cut(1, Contained::Tasker, "uid:1002");
            d.publish(&working(&[run(1, 1)]), vec![cut]);
            None
        } else {
            contain(&d, &[2001]);
            Some(issued(&d, "hobi") + maknae_proto::desired::APPLY_LATE_AFTER)
        };
        let unacknowledged = || match late {
            None => {
                d.raise(run(1, 1), &hobi, Raise::Unacknowledged);
            }
            Some(at) => d.contained_request(&hobi, None, at, Some(run(1, 1))),
        };
        unacknowledged();
        let first = d.incidents()[0].clone();
        assert_eq!(
            (first.trigger, first.session_down),
            (Trigger::Unacknowledged, true),
            "held {held}"
        );
        let still = if held {
            Raise::StillRunning(&egress)
        } else {
            Raise::StillRunningContained(&egress)
        };
        d.raise(run(1, 1), &hobi, still);
        unacknowledged();
        assert!(d.incidents()[0].session_down, "held {held}");
        d.mark_owed_incidents();
        d.save().unwrap();
        saver_woken(&d).await;
        unacknowledged();
        assert!(!saver_woken(&d).await, "still down, held {held}");
        d.opened(&own, true);
        d.save().unwrap();
        saver_woken(&d).await;
        recorder_woken(&d).await;
        let commits = mem.commits().len();
        unacknowledged();
        assert!(saver_woken(&d).await, "held {held}");
        assert!(!recorder_woken(&d).await, "held {held}");
        assert!(d.mark_owed_incidents().is_empty());
        assert_eq!(
            d.incidents(),
            [Incident {
                session_down: false,
                refused: 4,
                recorded: true,
                ..first.clone()
            }],
            "held {held}"
        );
        d.save().unwrap();
        assert_eq!(mem.commits().len(), commits + 1, "held {held}");
        let stored = &mem.layer().incidents[&("hobi".to_owned(), first.contained.clone())];
        assert_eq!(
            (stored.trigger, stored.session_down),
            (Trigger::Unacknowledged, false),
            "held {held}"
        );
        unacknowledged();
        assert!(!saver_woken(&d).await, "already up, held {held}");
        d.opened(&own, false);
        d.save().unwrap();
        saver_woken(&d).await;
        let commits = mem.commits().len();
        unacknowledged();
        assert!(!saver_woken(&d).await, "held {held}");
        d.save().unwrap();
        assert_eq!(mem.commits().len(), commits, "held {held}");
        assert_eq!(
            d.incidents(),
            [Incident {
                session_down: false,
                refused: 6,
                recorded: true,
                ..first
            }],
            "held {held}"
        );
    }
}

fn notices_by(d: &Desired) -> Vec<(TaskRun, Option<String>)> {
    d.notices()
        .into_iter()
        .map(|n| (n.run, n.component))
        .collect()
}

#[test]
fn a_reopen_over_unchanged_facts_counts_a_still_running_answer_at_the_stored_generation() {
    let egress = Component::Egress;
    let (mem, d) = fresh();
    d.reconcile([egress.clone()].into());
    let facts = working(&[run(1, 1)]);
    d.publish(&facts, vec![cut_of("hobi", 1, 1)]);
    let g = d.generation(&egress);
    d.save().unwrap();
    let next = open(&MemControl::with_layer(mem.layer()), EPOCH + 1);
    next.reconcile([egress.clone()].into());
    next.publish(&facts, Vec::new());
    assert_eq!(
        next.generation(&egress),
        g,
        "the reopen publishes nothing new"
    );
    next.still_running(&egress, run(1, 1), g, &mut BTreeMap::new());
    assert_eq!(notices_by(&next), [(run(1, 1), Some("egress".to_owned()))]);
}

#[test]
fn a_run_cut_for_an_agent_folded_counts_a_still_running_answer_at_the_current_generation() {
    let egress = Component::Egress;
    let (_mem, d) = folded(std::slice::from_ref(&egress), &["hobi"]);
    let g = d.generation(&egress);
    let one_more = run(10_000 + OWED_FOLD_AT as u32 + 1, 1);
    let mut runs: Vec<TaskRun> = d.lock().cuts.values().map(|c| c.run).collect();
    runs.push(one_more);
    let cut = NewCut {
        run: one_more,
        ..cut_of("hobi", 0, 1)
    };
    d.publish(&working(&runs), vec![cut]);
    assert_eq!(d.generation(&egress), g, "folded, the cut changes nothing");
    d.still_running(&egress, one_more, g, &mut BTreeMap::new());
    assert_eq!(notices_by(&d), [(one_more, Some("egress".to_owned()))]);
}

#[test]
fn a_component_let_go_is_no_longer_told_of_a_cut() {
    let (_mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone(), Component::Egress].into());
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    let told = |d: &Desired| -> BTreeSet<Component> {
        d.lock().cuts[&run(1, 1).task]
            .told
            .keys()
            .cloned()
            .collect()
    };
    assert_eq!(told(&d), [own.clone(), Component::Egress].into());
    d.reconcile([own.clone()].into());
    assert_eq!(told(&d), [own].into());
}

#[test]
fn a_stored_containment_time_the_facts_no_longer_hold_is_dropped_from_the_store() {
    let (mem, d) = fresh();
    d.reconcile([Component::agent_named("hobi")].into());
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    d.save().unwrap();
    let mut layer = mem.layer();
    let own = layer.components.get_mut("agent-hobi-2001").unwrap();
    assert_eq!((own.generation, own.contained_since), (1, None));
    own.contained_since = Some(1_000);
    let mem = MemControl::with_layer(layer);
    let next = open(&mem, EPOCH + 1);
    contain(&next, &[]);
    next.save().unwrap();
    assert_eq!(
        mem.layer().components["agent-hobi-2001"].contained_since,
        None
    );
}

#[test]
fn a_stop_unacknowledged_for_thirty_seconds_is_late_and_not_before() {
    let (_mem, d) = fresh();
    let own = Component::agent_named("hobi");
    d.reconcile([own.clone()].into());
    let before = Instant::now();
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    let hobi = id("hobi");
    let told = |d: &Desired, n: u32| d.lock().acked[&hobi].told.get(&run(n, 1)).copied();
    let at = told(&d, 1).expect("told when it was published");
    assert!(at >= before && at <= Instant::now());
    let late = maknae_proto::desired::APPLY_LATE_AFTER;
    let second = Duration::from_secs(1);
    assert_eq!(
        d.unacknowledged(&hobi, task(1), at + late - second),
        None,
        "29 s"
    );
    assert_eq!(
        d.unacknowledged(&hobi, task(1), at + late),
        Some(run(1, 1)),
        "30 s"
    );
    assert_eq!(
        d.unacknowledged(&hobi, task(2), at + late),
        None,
        "another task"
    );
    assert_eq!(
        d.unacknowledged(&id("jin"), task(1), at + late),
        None,
        "another agent"
    );
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![cut_of("hobi", 2, 1)],
    );
    assert_eq!(told(&d, 1), Some(at), "kept from when it first appeared");
    d.acknowledged(&own, &through(&d, &own));
    assert_eq!(told(&d, 1), None, "gone from its content");
    assert_eq!(
        d.unacknowledged(&hobi, task(1), at + late),
        None,
        "acknowledged"
    );
    let held = StopFacts {
        held: [(
            task(3),
            crate::task::HeldRun {
                agent: hobi.clone(),
                run: 1,
            },
        )]
        .into(),
        ..working(&[run(3, 1)])
    };
    d.publish(&held, vec![held_cut(3, Contained::Tasker, "uid:1002")]);
    let at = told(&d, 3).unwrap();
    assert_eq!(d.unacknowledged(&hobi, task(3), at + late), Some(run(3, 1)));
    d.acknowledged(&own, &through(&d, &own));
    assert_eq!(told(&d, 3), Some(at), "a held run stays in its content");
    assert_eq!(
        d.unacknowledged(&hobi, task(3), at + late),
        None,
        "its acknowledgement is kept"
    );
}

fn serial(n: u8) -> Vec<u8> {
    vec![n; 16]
}

fn now_secs() -> u64 {
    wall_ms() / 1000
}

fn listed(at: u64, until: u64) -> Revoked {
    Revoked { at, until }
}

fn stored_revocations(revoked: impl IntoIterator<Item = (Vec<u8>, Revoked)>) -> MemControl {
    MemControl::with_layer(maknae_graph::control::ControlLayer {
        revoked: revoked.into_iter().collect(),
        ..Default::default()
    })
}

/// Opened over `mem` as a start at `now`, in unix seconds, would.
fn open_at(mem: &MemControl, now: u64) -> Arc<Desired> {
    let d = Arc::new(Desired::open_at(Box::new(mem.clone()), EPOCH, now).unwrap());
    d.serve();
    d
}

#[test]
fn a_revocation_is_committed_by_its_initiator_and_read_back_by_the_next_kernel_run() {
    let (mem, d) = fresh();
    let before = now_secs();
    let until = before + 3600;
    d.revoke(serial(0x0a), until, Initiator::Person);
    d.save().unwrap();
    d.revoke(serial(0x0b), until + 1, Initiator::Kernel);
    d.save().unwrap();
    let after = now_secs();
    assert_eq!(mem.commits(), [Initiator::Person, Initiator::Kernel]);
    let revoked = d.revoked();
    let ends: Vec<_> = revoked.iter().map(|(s, r)| (s.clone(), r.until)).collect();
    assert_eq!(ends, [(serial(0x0a), until), (serial(0x0b), until + 1)]);
    assert!(revoked
        .iter()
        .all(|(_, r)| (before..=after).contains(&r.at)));
    let next = open(&MemControl::with_layer(mem.layer()), EPOCH + 1);
    assert_eq!(next.revoked(), revoked);
}

#[test]
fn a_serial_past_its_time_leaves_at_the_next_revocation() {
    let (mem, d) = fresh();
    let kept = REVOKED_KEPT_SECS;
    d.revoke_at(serial(1), 100, Initiator::Kernel, 40);
    d.revoke_at(serial(2), kept + 500, Initiator::Kernel, kept + 100);
    assert_eq!(
        d.revoked(),
        [
            (serial(1), listed(40, 100)),
            (serial(2), listed(kept + 100, kept + 500))
        ]
    );
    d.revoke_at(serial(3), kept + 900, Initiator::Kernel, kept + 101);
    let left = [
        (serial(2), listed(kept + 100, kept + 500)),
        (serial(3), listed(kept + 101, kept + 900)),
    ];
    assert_eq!(d.revoked(), left);
    d.save().unwrap();
    assert_eq!(mem.layer().revoked, left.into());
}

#[test]
fn a_revocation_judges_the_stored_serials_by_the_clock() {
    let now = now_secs();
    let gone = listed(1, now - REVOKED_KEPT_SECS - 10);
    let held = listed(2, now - REVOKED_KEPT_SECS + 3600);
    let mem = stored_revocations([(serial(1), gone), (serial(2), held)]);
    let d = open_at(&mem, 0);
    assert_eq!(d.revoked(), [(serial(1), gone), (serial(2), held)]);
    d.revoke(serial(3), now + 3600, Initiator::Person);
    let ends: Vec<_> = d.revoked().into_iter().map(|(s, r)| (s, r.until)).collect();
    assert_eq!(ends, [(serial(2), held.until), (serial(3), now + 3600)]);
}

#[test]
fn a_serial_past_its_time_leaves_at_the_next_boot() {
    let stored = [(serial(1), listed(1, 100)), (serial(2), listed(2, 101))];
    let at_bound = stored_revocations(stored.clone());
    let d = open_at(&at_bound, REVOKED_KEPT_SECS + 100);
    assert_eq!(d.revoked(), stored);
    d.save().unwrap();
    assert_eq!(at_bound.commits(), []);

    let past = stored_revocations(stored.clone());
    let d = open_at(&past, REVOKED_KEPT_SECS + 101);
    assert_eq!(d.revoked(), stored[1..]);
    d.save().unwrap();
    assert_eq!(past.layer().revoked, [(serial(2), listed(2, 101))].into());
    assert_eq!(past.commits(), [Initiator::Kernel]);
}

#[test]
fn a_start_judges_the_stored_serials_by_the_clock() {
    let now = now_secs();
    let gone = listed(1, now - REVOKED_KEPT_SECS - 10);
    let held = listed(2, now - REVOKED_KEPT_SECS + 3600);
    let mem = stored_revocations([(serial(1), gone), (serial(2), held)]);
    assert_eq!(open(&mem, EPOCH).revoked(), [(serial(2), held)]);
}

#[test]
fn a_clock_ahead_by_less_than_the_margin_erases_no_live_revocation() {
    let right = 1_000_000;
    let live = [(serial(1), listed(right - 100, right + 600))];
    let ahead = right + 5 * 3600;

    let started = stored_revocations(live.clone());
    open_at(&started, ahead).save().unwrap();
    let corrected = stored_revocations(started.layer().revoked);
    assert_eq!(open_at(&corrected, right).revoked(), live);

    let revoking = stored_revocations(live.clone());
    let d = open_at(&revoking, right);
    d.revoke_at(serial(2), ahead + 600, Initiator::Kernel, ahead);
    d.save().unwrap();
    let corrected = stored_revocations(revoking.layer().revoked);
    assert_eq!(
        open_at(&corrected, right).revoked(),
        [live[0].clone(), (serial(2), listed(ahead, ahead + 600))]
    );
}

#[test]
fn a_serial_ending_at_the_last_second_there_is_never_leaves() {
    let (_mem, d) = fresh();
    d.revoke_at(serial(1), u64::MAX, Initiator::Kernel, u64::MAX);
    assert_eq!(d.revoked(), [(serial(1), listed(u64::MAX, u64::MAX))]);
}

#[test]
fn a_serial_revoked_twice_keeps_its_first_time_and_the_later_end() {
    let (mem, d) = fresh();
    let end = now_secs() + 3600;
    d.revoke_at(serial(1), end, Initiator::Kernel, 100);
    d.revoke_at(serial(1), end + 100, Initiator::Person, 200);
    assert_eq!(d.revoked(), [(serial(1), listed(100, end + 100))]);
    d.revoke_at(serial(1), end + 50, Initiator::Kernel, 300);
    assert_eq!(d.revoked(), [(serial(1), listed(100, end + 100))]);
    d.save().unwrap();
    let next = open(&MemControl::with_layer(mem.layer()), EPOCH + 1);
    next.revoke(serial(1), end, Initiator::Person);
    assert_eq!(next.revoked(), [(serial(1), listed(100, end + 100))]);
}

#[tokio::test(start_paused = true)]
async fn a_revocation_wakes_the_save_loop() {
    let (mem, d) = fresh();
    let saver = maknae_launch_gate::AbortOnDrop::spawn(Arc::clone(&d).save_loop());
    let first = attempted(&mem, 1).await[0];
    d.revoke(serial(1), now_secs() + 3600, Initiator::Kernel);
    let woken = attempted(&mem, 2).await[1];
    drop(saver);
    assert!(woken - first < maknae_proto::CONTROL_POLL_EVERY);
}
