//! `Desired`: cuts, retirement, generations and the control store.
use super::*;
use crate::task::Contained;
use crate::task_store::{Fail, MemTaskBlobs, TaskBlobs};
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
    }
}

fn working(runs: &[TaskRun]) -> StopFacts {
    StopFacts {
        working: runs.iter().copied().collect(),
        ..StopFacts::default()
    }
}

fn open(blobs: &MemTaskBlobs, epoch: u64) -> Desired {
    Desired::open(Box::new(blobs.clone()), epoch).unwrap()
}

fn fresh() -> (MemTaskBlobs, Desired) {
    let blobs = MemTaskBlobs::default();
    let d = open(&blobs, EPOCH);
    (blobs, d)
}

fn state(d: &Desired, c: &Component) -> (u64, Vec<Resource>) {
    let s = d.member(c).borrow().clone();
    (s.generation, s.stopped.clone())
}

fn through(d: &Desired, c: &Component) -> Ack {
    let g = d.member(c).borrow().generation;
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
fn one_cut() -> (MemTaskBlobs, Desired) {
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

fn planted(generation: u64, content: Projection) -> MemTaskBlobs {
    let blobs = MemTaskBlobs::default();
    let plain = store::encode_component(&Component::Egress, (generation, 0), &content).unwrap();
    blobs.put("egress", &plain);
    blobs
}

#[test]
fn a_generation_at_its_maximum_is_not_wrapped_and_publishes_nothing_new() {
    let blobs = planted(u64::MAX - 1, Projection::Member(BTreeSet::new()));
    let d = open(&blobs, EPOCH);
    d.reconcile(egress_proxy());
    d.publish(&working(&[run(1, 1)]), vec![cut_of("hobi", 1, 1)]);
    assert_eq!(state(&d, &Component::Egress).0, u64::MAX);
    assert!(!d.spent(&Component::Egress));
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![cut_of("hobi", 2, 1)],
    );
    assert_eq!(
        state(&d, &Component::Egress),
        (u64::MAX, vec![Resource::Task(run(1, 1))]),
        "the watch keeps the last state"
    );
    assert!(d.spent(&Component::Egress));
    assert_eq!(
        d.acknowledged(&Component::Egress, &through(&d, &Component::Egress)),
        Acked::Kept
    );
    assert!(
        owed(&d, 1).contains(&Component::Egress),
        "its cuts stay owed"
    );
    assert_eq!(state(&d, &Component::Proxy).0, 2, "the proxy goes on");
    d.save().unwrap();
    let again = open(&blobs, EPOCH + 1);
    assert_eq!(
        again.member(&Component::Egress).borrow().generation,
        u64::MAX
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
    let mut watch = d.member(&Component::Egress);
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
        (2, vec![Resource::Task(run(1, 1))])
    );
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].added, [Resource::Task(run(1, 1))]);
}

#[test]
fn a_component_that_is_dropped_has_nothing_kept_for_it_and_returns_owing_afresh() {
    let (blobs, d) = one_cut();
    d.save().unwrap();
    assert!(blobs.names().unwrap().contains(&"egress".to_owned()));
    d.reconcile([Component::Proxy].into());
    assert_eq!(owed(&d, 1), [Component::Proxy].into());
    assert!(!d.published_for_test().contains(&Component::Egress));
    d.publish(
        &working(&[run(1, 1), run(2, 1)]),
        vec![cut_of("hobi", 2, 1)],
    );
    assert_eq!(owed(&d, 2), [Component::Proxy].into());
    d.save().unwrap();
    assert!(!blobs.names().unwrap().contains(&"egress".to_owned()));
    let again = open(&blobs, EPOCH + 1);
    assert!(!again.published_for_test().contains(&Component::Egress));
    again.reconcile(egress_proxy());
    assert_eq!(owed(&again, 1), egress_proxy());
    assert_eq!(owed(&again, 2), egress_proxy());
    assert_eq!(
        state(&again, &Component::Egress),
        (
            4,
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
        *d.agent(&id("hobi"), Component::test_uid("hobi")).stopped,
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
            .stopped
            .len(),
        AGENT_STOPPED_MAX - 100
    );
    assert!(!d
        .agent(&id("hobi"), Component::test_uid("hobi"))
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
fn a_persons_helper_back_in_the_same_run_takes_a_generation_above_any_it_was_sent() {
    let (_blobs, d) = fresh();
    let bob = Component::PersonHelper(1000);
    let contained = StopFacts {
        people: [1000].into(),
        ..StopFacts::default()
    };
    d.reconcile([Component::Egress, bob.clone()].into());
    d.publish(&contained, Vec::new());
    let first = through(&d, &bob);
    d.acknowledged(&bob, &first);
    d.publish(&StopFacts::default(), Vec::new());
    let lifted = through(&d, &bob);
    d.acknowledged(&bob, &lifted);
    d.reconcile([Component::Egress].into());
    d.reconcile([Component::Egress, bob.clone()].into());
    d.publish(&contained, Vec::new());
    let (generation, stopped) = state(&d, &bob);
    assert_eq!(stopped, [Resource::User(1000)]);
    assert!(
        generation > lifted.received,
        "{generation} must be above {}, which the helper has seen",
        lifted.received
    );
    for old in [first, lifted] {
        assert_ne!(old.applied, Applied::Through(generation));
    }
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
        3,
        "back in this run, above every number the store held and below the pushed one"
    );
}

#[test]
fn a_failed_store_write_still_publishes_the_state_and_is_retried() {
    let (blobs, d) = fresh();
    d.reconcile([Component::Egress].into());
    blobs.fail(Some(Fail::Every));
    assert!(d.store(&[cut_of("hobi", 1, 1)]).is_err());
    d.publish(&working(&[run(1, 1)]), Vec::new());
    assert_eq!(
        state(&d, &Component::Egress),
        (1, vec![Resource::Task(run(1, 1))])
    );
    assert!(d.save().is_err());
    assert!(!blobs.has("egress") && !blobs.has("cuts"));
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
    let attempts = blobs.attempts();
    d.save().unwrap();
    assert_eq!(blobs.attempts(), attempts, "nothing new is written");
    d.acknowledged(&Component::Egress, &through(&d, &Component::Egress));
    d.save().unwrap();
    assert_eq!(blobs.attempts(), attempts + 2, "egress and the cuts");
}

#[test]
fn a_restart_republishes_the_same_generations_with_the_same_content_under_a_new_epoch() {
    let (blobs, d) = one_cut();
    d.save().unwrap();
    let again = open(&blobs, EPOCH + 1);
    let s = again.member(&Component::Egress).borrow().clone();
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
    blobs.fail(Some(Fail::Every));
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
fn a_control_record_that_cannot_be_read_refuses_start() {
    for (name, plain) in [
        ("egress", b"not cbor".as_slice()),
        ("cuts", b"\xa0".as_slice()),
    ] {
        let blobs = MemTaskBlobs::default();
        blobs.put(name, plain);
        assert!(Desired::open(Box::new(blobs), EPOCH).is_err(), "{name}");
    }
    let misnamed = MemTaskBlobs::default();
    let plain = store::encode_component(
        &Component::Proxy,
        (1, 1),
        &Projection::Member(BTreeSet::new()),
    )
    .unwrap();
    misnamed.put("egress", &plain);
    assert!(Desired::open(Box::new(misnamed), EPOCH).is_err());
    let kind = MemTaskBlobs::default();
    let plain = store::encode_component(
        &Component::Egress,
        (1, 1),
        &Projection::Agent(BTreeSet::new()),
    )
    .unwrap();
    kind.put("egress", &plain);
    assert!(Desired::open(Box::new(kind), EPOCH).is_err());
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
    let d = Arc::new(d);
    blobs.slow(Some(Duration::from_secs(2)));
    let saver = {
        let d = Arc::clone(&d);
        std::thread::spawn(move || d.store(&[cut_of("hobi", 2, 1)]))
    };
    blobs.await_stalls(1);
    let began = std::time::Instant::now();
    d.publish(&working(&[run(1, 1), run(2, 1)]), Vec::new());
    d.acknowledged(&Component::Proxy, &through(&d, &Component::Proxy));
    assert!(
        began.elapsed() < Duration::from_secs(1),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(state(&d, &Component::Egress).0, 3);
    blobs.slow(None);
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
        *d.agent(&id("hobi"), Component::test_uid("hobi")).stopped,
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
    let d = Arc::new(open(&MemTaskBlobs::default(), EPOCH));
    d.reconcile([Component::Egress].into());
    let tasks = Arc::new(
        TaskStore::open(Box::new(blobs), Arc::new(crate::task_store::SystemClock))
            .unwrap()
            .with_cut_log(d.clone()),
    );
    let view: Arc<dyn EnrollmentView> =
        Arc::new(crate::enrollment::FixedEnrollment(Default::default()));
    let mut egress = d.member(&Component::Egress);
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
    let d = Arc::new(d);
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
            .map(|(r, _)| *r)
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
    let version = d.lock().cuts_version;
    for late in [cut_of("hobi", 1, 1), cut_of("hobi", 1, 2)] {
        d.publish(&working(&[run(1, 2)]), vec![late]);
        assert_eq!(owed(&d, 1), [Component::Proxy].into());
        assert_eq!(state(&d, &Component::Egress), egress);
    }
    assert_eq!(d.lock().cuts_version, version);
}

/// `components` held, and `OWED_FOLD_AT + 1` working runs of each of `agents` cut, none
/// acknowledged, so each component owes each agent whole.
fn folded(components: &[Component], agents: &[&str]) -> (MemTaskBlobs, Desired) {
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
    let version = || d.lock().cuts_version;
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
    assert_eq!(version(), before + 1, "one added");
    d.reconcile(egress_proxy());
    assert_eq!(version(), before + 2, "one dropped");
}

#[test]
fn a_pass_saves_the_cuts_when_it_removes_a_landed_one_and_only_then() {
    let (_blobs, d) = one_cut();
    for c in egress_proxy() {
        d.acknowledged(&c, &through(&d, &c));
    }
    let before = d.lock().cuts_version;
    d.publish(&working(&[run(1, 1)]), Vec::new());
    assert_eq!(
        d.lock().cuts_version,
        before,
        "still working: nothing lands"
    );
    d.publish(&working(&[]), Vec::new());
    assert!(d.stored_cuts().is_empty());
    assert_eq!(d.lock().cuts_version, before + 1);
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
