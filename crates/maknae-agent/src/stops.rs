//! What the agent must hold stopped (#773, #875): the last state its control session read,
//! latched until a later one replaces it, and what it has applied of it. A stop that arrives
//! before the work it covers is still in force when that work looks.
use maknae_proto::desired::{
    Ack, AgentResource, Applied, ApplyFailure, Resource, ResourceKind, State, TaskRun, WorkScope,
};
use maknae_proto::TaskId;
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

/// Task entries kept after they leave the state, so a claim reply for one of their runs is
/// not started.
pub const APPLIED_RUNS_MAX: usize = 256;

/// The agent's own entries as a member would name them, so `WorkScope::covering` decides.
const ME: &str = "self";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Kept {
    run: u64,
    at: u64,
}

#[derive(Debug)]
struct Held {
    epoch: u64,
    received: u64,
    applied: Applied,
    /// The generation in force under `epoch`.
    taken: Option<u64>,
    /// Taken, and not yet applied.
    pending: Option<u64>,
    everything: bool,
    in_force: Vec<AgentResource>,
    named: Vec<Resource>,
    kept: BTreeMap<TaskId, Kept>,
    order: BTreeMap<u64, TaskId>,
    next: u64,
    claims: usize,
    working: BTreeMap<u64, TaskRun>,
    wakers: BTreeMap<u64, Waker>,
    slots: u64,
}

impl Held {
    fn new() -> Self {
        Held {
            epoch: 0,
            received: 0,
            applied: Applied::Nothing,
            taken: None,
            pending: None,
            everything: true,
            in_force: Vec::new(),
            named: Vec::new(),
            kept: BTreeMap::new(),
            order: BTreeMap::new(),
            next: 0,
            claims: 0,
            working: BTreeMap::new(),
            wakers: BTreeMap::new(),
            slots: 0,
        }
    }

    fn slot(&mut self) -> u64 {
        self.slots = self.slots.wrapping_add(1);
        self.slots
    }

    fn cutting(&self, run: TaskRun) -> Option<ResourceKind> {
        match self.everything {
            true => Some(ResourceKind::Site),
            false => scope(run).covering(&self.named),
        }
    }

    fn covers(&self, run: TaskRun) -> Option<ResourceKind> {
        self.cutting(run).or_else(|| {
            let kept = self.kept.get(&run.task)?;
            scope(run).covering(&[Resource::Task(TaskRun {
                task: run.task,
                run: kept.run,
            })])
        })
    }

    fn may_claim(&self) -> bool {
        !self.everything
            && self.in_force.iter().all(|entry| match entry {
                AgentResource::Task(_) => true,
                AgentResource::Agent | AgentResource::Site => false,
            })
    }

    /// A state is applied once nothing it cuts is worked and no claim is outstanding.
    fn settle(&mut self) -> bool {
        let Some(generation) = self.pending else {
            return false;
        };
        if self.claims > 0 || self.working.values().any(|r| self.cutting(*r).is_some()) {
            return false;
        }
        self.applied = Applied::Through(generation);
        self.pending = None;
        true
    }

    fn ack(&self) -> Ack {
        Ack {
            epoch: self.epoch,
            received: self.received,
            applied: self.applied,
        }
    }

    fn put(&mut self, stopped: Vec<AgentResource>) {
        let mut highest = BTreeMap::new();
        for entry in &stopped {
            if let AgentResource::Task(t) = entry {
                let run = highest.entry(t.task).or_insert(t.run);
                *run = (*run).max(t.run);
            }
        }
        for entry in std::mem::replace(&mut self.in_force, stopped) {
            match entry {
                AgentResource::Task(t) => {
                    if highest.get(&t.task).is_none_or(|&run| run < t.run) {
                        self.keep(t);
                    }
                }
                AgentResource::Agent | AgentResource::Site => {}
            }
        }
        for (task, run) in highest {
            if self.kept.get(&task).is_some_and(|k| k.run <= run) {
                self.forget(task);
            }
        }
        self.named = self.in_force.iter().map(|r| r.for_member(ME)).collect();
    }

    fn keep(&mut self, t: TaskRun) {
        let run = self.kept.get(&t.task).map_or(t.run, |k| k.run.max(t.run));
        self.forget(t.task);
        let at = self.next;
        self.next = self.next.wrapping_add(1);
        self.kept.insert(t.task, Kept { run, at });
        self.order.insert(at, t.task);
        while self.kept.len() > APPLIED_RUNS_MAX {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.kept.remove(&oldest);
        }
    }

    fn forget(&mut self, task: TaskId) {
        if let Some(k) = self.kept.remove(&task) {
            self.order.remove(&k.at);
        }
    }

    fn woken(&mut self) -> Vec<Waker> {
        std::mem::take(&mut self.wakers).into_values().collect()
    }
}

fn scope(run: TaskRun) -> WorkScope {
    WorkScope {
        uid: u32::MAX,
        agent: Some(ME.to_owned()),
        task: Some(run),
        since: 0,
    }
}

type Shared = Arc<Mutex<Held>>;

// Every write under the lock is a plain field store or a whole-collection swap, so a
// panicking holder leaves it whole.
fn lock(shared: &Shared) -> MutexGuard<'_, Held> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wake(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

/// Nothing is applied and nothing may be claimed until the first state is read.
pub fn stops() -> (StopsSender, Stops) {
    let shared = Arc::new(Mutex::new(Held::new()));
    (StopsSender(Arc::clone(&shared)), Stops(shared))
}

/// The control session's end.
#[derive(Clone)]
pub struct StopsSender(Shared);

impl StopsSender {
    /// A state of a new epoch is taken whole; under the epoch held, only a higher generation.
    pub fn replace(&self, state: State<AgentResource>) {
        let wakers = {
            let mut h = lock(&self.0);
            if state.epoch != h.epoch {
                h.epoch = state.epoch;
                h.applied = Applied::Nothing;
                h.taken = None;
                h.pending = None;
            }
            h.received = h.received.max(state.generation);
            if h.taken.is_some_and(|g| state.generation <= g) {
                return;
            }
            h.put(state.stopped);
            h.everything = false;
            h.taken = Some(state.generation);
            h.pending = Some(state.generation);
            h.settle();
            h.woken()
        };
        wake(wakers);
    }

    /// A new control session: what was taken, and a success reported, are forgotten, so its
    /// first state is taken whole whatever its generation; a failure, and what is in force,
    /// stay until then.
    pub fn session_opened(&self) {
        let mut h = lock(&self.0);
        h.taken = None;
        h.pending = None;
        if let Applied::Through(_) = h.applied {
            h.applied = Applied::Nothing;
        }
    }

    /// Cuts every step and refuses every claim until the next state, which is taken whole.
    pub fn stop_everything(&self) {
        let wakers = {
            let mut h = lock(&self.0);
            h.everything = true;
            h.epoch = 0;
            h.taken = None;
            h.pending = None;
            h.applied = Applied::Failed {
                generation: h.received,
                code: ApplyFailure::Undecodable,
                task: None,
            };
            h.woken()
        };
        wake(wakers);
    }

    pub fn ack(&self) -> Ack {
        lock(&self.0).ack()
    }

    /// Resolves when the acknowledgement is no longer `from`, at once if it already is not.
    pub fn moved(&self, from: Ack) -> Moved {
        let slot = lock(&self.0).slot();
        Moved {
            shared: Arc::clone(&self.0),
            from,
            slot,
        }
    }
}

#[must_use = "a moved acknowledgement is seen only by awaiting it"]
pub struct Moved {
    shared: Shared,
    from: Ack,
    slot: u64,
}

impl Future for Moved {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut h = lock(&self.shared);
        if h.ack() != self.from {
            h.wakers.remove(&self.slot);
            return Poll::Ready(());
        }
        h.wakers.insert(self.slot, cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for Moved {
    fn drop(&mut self) {
        lock(&self.shared).wakers.remove(&self.slot);
    }
}

/// The task driver's end.
#[derive(Clone)]
pub struct Stops(Shared);

impl Stops {
    /// By an entry in force, or by a task entry kept after it left.
    pub fn covers(&self, run: TaskRun) -> Option<ResourceKind> {
        lock(&self.0).covers(run)
    }

    /// False under `Agent`, `Site`, a stop of everything, or before the first state.
    pub fn may_claim(&self) -> bool {
        lock(&self.0).may_claim()
    }

    /// Resolves when `run` is covered, at once if it already is.
    pub fn until(&self, run: TaskRun) -> Until {
        let slot = lock(&self.0).slot();
        Until {
            shared: Arc::clone(&self.0),
            run,
            slot,
        }
    }

    /// Resolves when a claim may be made, at once if one may.
    pub fn released(&self) -> Released {
        let slot = lock(&self.0).slot();
        Released {
            shared: Arc::clone(&self.0),
            slot,
        }
    }

    /// Held from a delivery to the end of its task: a state that cuts `run` is not applied
    /// while this lives.
    pub fn working(&self, run: TaskRun) -> Working {
        let mut h = lock(&self.0);
        let slot = h.slot();
        h.working.insert(slot, run);
        Working {
            shared: Arc::clone(&self.0),
            slot,
            run,
        }
    }

    /// A claim may be made: held across it, until its reply is read and checked; while one
    /// lives no state becomes applied. Checked and registered under one lock, so no state is
    /// applied between the two.
    pub fn try_claim(&self) -> Option<Claiming> {
        let mut h = lock(&self.0);
        if !h.may_claim() {
            return None;
        }
        h.claims += 1;
        Some(Claiming(Arc::clone(&self.0)))
    }
}

#[must_use = "a stop cuts only a step that awaits it"]
pub struct Until {
    shared: Shared,
    run: TaskRun,
    slot: u64,
}

impl Future for Until {
    type Output = ResourceKind;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ResourceKind> {
        let mut h = lock(&self.shared);
        match h.covers(self.run) {
            Some(kind) => {
                h.wakers.remove(&self.slot);
                Poll::Ready(kind)
            }
            None => {
                h.wakers.insert(self.slot, cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl Drop for Until {
    fn drop(&mut self) {
        lock(&self.shared).wakers.remove(&self.slot);
    }
}

#[must_use = "a release is seen only by awaiting it"]
pub struct Released {
    shared: Shared,
    slot: u64,
}

impl Future for Released {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut h = lock(&self.shared);
        match h.may_claim() {
            true => {
                h.wakers.remove(&self.slot);
                Poll::Ready(())
            }
            false => {
                h.wakers.insert(self.slot, cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl Drop for Released {
    fn drop(&mut self) {
        lock(&self.shared).wakers.remove(&self.slot);
    }
}

pub struct Working {
    shared: Shared,
    slot: u64,
    run: TaskRun,
}

impl Working {
    pub fn run(&self) -> TaskRun {
        self.run
    }
}

impl Drop for Working {
    fn drop(&mut self) {
        let wakers = {
            let mut h = lock(&self.shared);
            h.working.remove(&self.slot);
            match h.settle() {
                true => h.woken(),
                false => Vec::new(),
            }
        };
        wake(wakers);
    }
}

pub struct Claiming(Shared);

impl Drop for Claiming {
    fn drop(&mut self) {
        let wakers = {
            let mut h = lock(&self.0);
            h.claims -= 1;
            match h.settle() {
                true => h.woken(),
                false => Vec::new(),
            }
        };
        wake(wakers);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> TaskId {
        TaskId([n; 16])
    }

    fn run(n: u8, run: u64) -> TaskRun {
        TaskRun { task: id(n), run }
    }

    fn task(n: u8, r: u64) -> AgentResource {
        AgentResource::Task(run(n, r))
    }

    fn state(epoch: u64, generation: u64, stopped: Vec<AgentResource>) -> State<AgentResource> {
        State {
            epoch,
            generation,
            stopped,
        }
    }

    fn ack(epoch: u64, received: u64, applied: Applied) -> Ack {
        Ack {
            epoch,
            received,
            applied,
        }
    }

    fn cut(w: &mut Until) -> Option<ResourceKind> {
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(w).poll(&mut cx) {
            Poll::Ready(kind) => Some(kind),
            Poll::Pending => None,
        }
    }

    fn released(r: &mut Released) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        Pin::new(r).poll(&mut cx).is_ready()
    }

    /// Stops with one state read and applied: epoch 7, generation 1, nothing stopped.
    fn running() -> (StopsSender, Stops) {
        let (sender, stops) = stops();
        sender.replace(state(7, 1, vec![]));
        (sender, stops)
    }

    #[test]
    fn a_new_session_takes_its_first_state_whole_at_a_generation_already_taken() {
        let (sender, stops) = stops();
        sender.replace(state(7, 3, vec![]));
        assert_eq!(sender.ack().applied, Applied::Through(3));
        sender.session_opened();
        assert_eq!(
            sender.ack(),
            Ack {
                epoch: 7,
                received: 3,
                applied: Applied::Nothing
            }
        );
        sender.replace(state(7, 3, vec![AgentResource::Site]));
        assert!(!stops.may_claim());
        assert_eq!(sender.ack().applied, Applied::Through(3));
    }

    #[test]
    fn what_is_in_force_stays_in_force_across_a_new_session_until_its_first_state() {
        let (sender, stops) = stops();
        sender.replace(state(7, 3, vec![task(1, 1)]));
        sender.session_opened();
        assert_eq!(stops.covers(run(1, 1)), Some(ResourceKind::Task));
        assert!(stops.may_claim());
        sender.replace(state(7, 3, vec![AgentResource::Agent]));
        assert!(!stops.may_claim());
        sender.session_opened();
        assert!(!stops.may_claim());
        sender.stop_everything();
        sender.session_opened();
        assert_eq!(stops.covers(run(2, 1)), Some(ResourceKind::Site));
    }

    #[test]
    fn a_stop_that_arrives_before_the_wait_is_registered_still_cuts_it() {
        let (sender, stops) = running();
        sender.replace(state(7, 2, vec![task(1, 1)]));
        let mut w = stops.until(run(1, 1));
        assert_eq!(cut(&mut w), Some(ResourceKind::Task));
    }

    #[test]
    fn a_stop_that_arrives_after_the_wait_is_registered_cuts_it() {
        let (sender, stops) = running();
        let mut w = stops.until(run(1, 1));
        assert_eq!(cut(&mut w), None);
        sender.replace(state(7, 2, vec![task(2, 1)]));
        assert_eq!(cut(&mut w), None);
        sender.replace(state(7, 3, vec![task(2, 1), task(1, 1)]));
        assert_eq!(cut(&mut w), Some(ResourceKind::Task));
    }

    #[test]
    fn a_replaced_state_releases_what_it_no_longer_names() {
        let (sender, stops) = running();
        sender.replace(state(7, 2, vec![AgentResource::Agent]));
        assert!(!stops.may_claim());
        let mut r = stops.released();
        assert!(!released(&mut r));
        sender.replace(state(7, 3, vec![]));
        assert!(stops.may_claim());
        assert!(released(&mut r));
        assert_eq!(stops.covers(run(1, 1)), None);
        let mut w = stops.until(run(1, 1));
        assert_eq!(cut(&mut w), None);
    }

    #[test]
    fn an_undecodable_state_stops_everything_and_is_reported() {
        let (sender, stops) = running();
        sender.replace(state(7, 4, vec![]));
        let worked = stops.working(run(1, 1));
        let mut w = stops.until(run(1, 1));
        assert_eq!(cut(&mut w), None);
        sender.stop_everything();
        assert_eq!(cut(&mut w), Some(ResourceKind::Site));
        assert!(stops.covers(run(9, 9)).is_some());
        assert!(!stops.may_claim());
        let failed = Applied::Failed {
            generation: 4,
            code: ApplyFailure::Undecodable,
            task: None,
        };
        assert_eq!(sender.ack(), ack(0, 4, failed));
        drop(worked);
        assert_eq!(sender.ack(), ack(0, 4, failed));
    }

    #[test]
    fn after_an_undecodable_state_the_same_state_read_again_is_applied_and_claiming_resumes() {
        let (sender, stops) = running();
        sender.replace(state(7, 2, vec![task(3, 1)]));
        sender.stop_everything();
        assert!(!stops.may_claim());
        let mut r = stops.released();
        sender.replace(state(7, 2, vec![task(3, 1)]));
        assert_eq!(sender.ack(), ack(7, 2, Applied::Through(2)));
        assert!(stops.may_claim());
        assert!(released(&mut r));
        assert_eq!(stops.covers(run(1, 1)), None);
        assert!(stops.covers(run(3, 1)).is_some());
    }

    #[test]
    fn each_resource_kind_covers_what_it_should() {
        let (sender, stops) = running();
        sender.replace(state(7, 2, vec![task(1, 3)]));
        let covered = |n, r| {
            let mut w = stops.until(run(n, r));
            cut(&mut w)
        };
        for (n, r, want) in [
            (1, 2, Some(ResourceKind::Task)),
            (1, 3, Some(ResourceKind::Task)),
            (1, 4, None),
            (2, 3, None),
        ] {
            assert_eq!(covered(n, r), want, "task {n} run {r}");
            assert_eq!(stops.covers(run(n, r)), want, "task {n} run {r}");
        }
        assert!(stops.may_claim());
        for (entry, kind) in [
            (AgentResource::Agent, ResourceKind::Agent),
            (AgentResource::Site, ResourceKind::Site),
        ] {
            sender.replace(state(7, sender.ack().received + 1, vec![entry]));
            for (n, r) in [(1, 1), (2, 9), (200, 0)] {
                assert_eq!(covered(n, r), Some(kind), "{entry:?} task {n} run {r}");
            }
            assert!(!stops.may_claim(), "{entry:?}");
        }
    }

    #[test]
    fn a_state_that_cuts_nothing_worked_is_applied_at_once() {
        let (sender, stops) = running();
        let _worked = stops.working(run(1, 1));
        sender.replace(state(7, 2, vec![task(2, 1)]));
        assert_eq!(sender.ack(), ack(7, 2, Applied::Through(2)));
    }

    #[test]
    fn a_state_that_cuts_the_worked_run_is_applied_only_once_its_work_ends() {
        for entry in [task(1, 1), AgentResource::Agent, AgentResource::Site] {
            let (sender, stops) = running();
            let worked = stops.working(run(1, 1));
            assert_eq!(worked.run(), run(1, 1));
            sender.replace(state(7, 2, vec![entry]));
            assert_eq!(sender.ack(), ack(7, 2, Applied::Through(1)), "{entry:?}");
            drop(worked);
            assert_eq!(sender.ack(), ack(7, 2, Applied::Through(2)), "{entry:?}");
        }
    }

    #[test]
    fn a_later_state_that_no_longer_cuts_the_worked_run_is_applied_while_it_is_worked() {
        let (sender, stops) = running();
        let _worked = stops.working(run(1, 1));
        sender.replace(state(7, 2, vec![AgentResource::Agent]));
        assert_eq!(sender.ack().applied, Applied::Through(1));
        sender.replace(state(7, 3, vec![]));
        assert_eq!(sender.ack().applied, Applied::Through(3));
    }

    #[test]
    fn a_state_of_a_new_epoch_replaces_the_set_at_a_generation_already_seen() {
        let (sender, stops) = running();
        sender.replace(state(7, 5, vec![task(1, 1)]));
        sender.replace(state(9, 3, vec![task(2, 1)]));
        assert!(stops.covers(run(2, 1)).is_some());
        assert_eq!(stops.covers(run(1, 2)), None);
        assert_eq!(sender.ack(), ack(9, 5, Applied::Through(3)));
        sender.replace(state(9, 3, vec![]));
        assert!(
            stops.covers(run(2, 1)).is_some(),
            "a generation already taken"
        );
        sender.replace(state(9, 2, vec![]));
        assert!(stops.covers(run(2, 1)).is_some(), "a lower generation");
        assert_eq!(sender.ack(), ack(9, 5, Applied::Through(3)));
        sender.replace(state(9, 4, vec![]));
        assert_eq!(sender.ack(), ack(9, 5, Applied::Through(4)));
        let mut w = stops.until(run(2, 2));
        assert_eq!(cut(&mut w), None);
    }

    #[test]
    fn nothing_is_reported_applied_before_this_epochs_state_is() {
        let (sender, stops) = stops();
        assert_eq!(sender.ack(), ack(0, 0, Applied::Nothing));
        let worked = stops.working(run(1, 1));
        sender.replace(state(7, 4, vec![task(1, 1)]));
        assert_eq!(sender.ack(), ack(7, 4, Applied::Nothing));
        drop(worked);
        assert_eq!(sender.ack(), ack(7, 4, Applied::Through(4)));
        let worked = stops.working(run(2, 1));
        sender.replace(state(8, 2, vec![task(2, 1)]));
        assert_eq!(
            sender.ack(),
            ack(8, 4, Applied::Nothing),
            "the earlier epoch's applied carries over"
        );
        drop(worked);
        assert_eq!(sender.ack(), ack(8, 4, Applied::Through(2)));
    }

    #[test]
    fn nothing_may_be_claimed_or_worked_before_the_first_state() {
        let (sender, stops) = stops();
        assert!(!stops.may_claim());
        let mut w = stops.until(run(1, 1));
        assert_eq!(cut(&mut w), Some(ResourceKind::Site));
        let mut r = stops.released();
        assert!(!released(&mut r));
        sender.replace(state(7, 1, vec![]));
        assert!(released(&mut r));
    }

    #[test]
    fn a_claim_is_refused_whenever_claiming_is_and_a_refused_one_holds_nothing() {
        let (sender, stops) = stops();
        assert!(stops.try_claim().is_none(), "before the first state");
        sender.replace(state(7, 1, vec![AgentResource::Agent]));
        assert!(stops.try_claim().is_none());
        sender.replace(state(7, 2, vec![]));
        assert_eq!(sender.ack().applied, Applied::Through(2));
        let claim = stops.try_claim().expect("released");
        sender.replace(state(7, 3, vec![AgentResource::Site]));
        assert!(stops.try_claim().is_none());
        assert_eq!(sender.ack().applied, Applied::Through(2));
        drop(claim);
        assert_eq!(sender.ack().applied, Applied::Through(3));
        sender.stop_everything();
        assert!(stops.try_claim().is_none());
    }

    #[test]
    fn applied_is_not_reported_while_a_claim_is_outstanding() {
        let (sender, stops) = running();
        let first = stops.try_claim().unwrap();
        let second = stops.try_claim().unwrap();
        sender.replace(state(7, 2, vec![task(1, 1)]));
        assert_eq!(sender.ack(), ack(7, 2, Applied::Through(1)));
        drop(first);
        assert_eq!(sender.ack(), ack(7, 2, Applied::Through(1)));
        drop(second);
        assert_eq!(sender.ack(), ack(7, 2, Applied::Through(2)));
    }

    struct Flag(std::sync::atomic::AtomicBool);

    impl std::task::Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Polls `moved` once with a waker of its own; the waker's flag.
    fn waiting(moved: &mut Pin<&mut Moved>) -> Arc<Flag> {
        let flag = Arc::new(Flag(Default::default()));
        let waker = Waker::from(Arc::clone(&flag));
        assert!(moved
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending());
        flag
    }

    fn woken(flag: &Flag) -> bool {
        flag.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    #[test]
    fn a_wait_on_the_acknowledgement_wakes_when_ending_work_or_a_claim_moves_it() {
        let (sender, stops) = running();
        let worked = stops.working(run(1, 1));
        let claim = stops.try_claim().unwrap();
        sender.replace(state(7, 2, vec![task(1, 1)]));
        let mut moved = std::pin::pin!(sender.moved(sender.ack()));
        let flag = waiting(&mut moved);
        drop(worked);
        assert!(!woken(&flag), "a claim is still outstanding: nothing moved");
        drop(claim);
        assert!(woken(&flag));
        assert!(moved
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready());

        let (sender, stops) = running();
        let worked = stops.working(run(1, 1));
        sender.replace(state(7, 2, vec![task(1, 1)]));
        let mut moved = std::pin::pin!(sender.moved(sender.ack()));
        let flag = waiting(&mut moved);
        drop(worked);
        assert!(woken(&flag));
    }

    #[test]
    fn a_wait_on_an_acknowledgement_that_already_moved_is_ready_at_once() {
        let (sender, _stops) = running();
        let from = sender.ack();
        sender.replace(state(7, 2, vec![]));
        let mut moved = std::pin::pin!(sender.moved(from));
        assert!(moved
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready());
        let mut still = std::pin::pin!(sender.moved(sender.ack()));
        assert!(still
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending());
    }

    #[test]
    fn a_run_whose_entry_was_applied_and_has_left_the_state_is_still_covered() {
        let (sender, stops) = running();
        sender.replace(state(7, 2, vec![task(1, 3)]));
        sender.replace(state(7, 3, vec![]));
        for r in [1, 3] {
            assert!(stops.covers(run(1, r)).is_some(), "run {r}");
            let mut w = stops.until(run(1, r));
            assert_eq!(cut(&mut w), Some(ResourceKind::Task), "run {r}");
        }
        let worked = stops.working(run(1, 3));
        sender.replace(state(7, 4, vec![]));
        assert_eq!(
            sender.ack().applied,
            Applied::Through(4),
            "a kept run cuts nothing"
        );
        drop(worked);
        sender.replace(state(9, 1, vec![AgentResource::Site]));
        sender.replace(state(9, 2, vec![]));
        assert!(stops.covers(run(1, 3)).is_some(), "kept across an epoch");
    }

    #[test]
    fn a_kept_run_does_not_cover_the_resumed_run_and_blocks_no_claim() {
        let (sender, stops) = running();
        sender.replace(state(7, 2, vec![task(1, 1)]));
        sender.replace(state(7, 3, vec![]));
        assert!(stops.may_claim());
        assert_eq!(stops.covers(run(1, 2)), None);
        let mut w = stops.until(run(1, 2));
        assert_eq!(cut(&mut w), None);
        sender.replace(state(7, 4, vec![task(1, 2)]));
        sender.replace(state(7, 5, vec![task(1, 1)]));
        assert!(
            stops.covers(run(1, 2)).is_some(),
            "the higher kept run is not lowered"
        );
        assert_eq!(stops.covers(run(1, 3)), None);
    }

    #[test]
    fn past_its_bound_the_oldest_kept_run_is_forgotten() {
        let id = |n: usize| {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&(n as u64).to_be_bytes());
            TaskId(b)
        };
        let entry = |n: usize| {
            AgentResource::Task(TaskRun {
                task: id(n),
                run: 1,
            })
        };
        let covered = |stops: &Stops, n: usize| {
            stops
                .covers(TaskRun {
                    task: id(n),
                    run: 1,
                })
                .is_some()
        };
        let (sender, stops) = running();
        sender.replace(state(7, 2, (0..=APPLIED_RUNS_MAX).map(entry).collect()));
        sender.replace(state(7, 3, vec![]));
        assert!(!covered(&stops, 0));
        for n in [1, APPLIED_RUNS_MAX / 2, APPLIED_RUNS_MAX] {
            assert!(covered(&stops, n), "{n}");
        }
        sender.replace(state(7, 4, vec![entry(1)]));
        sender.replace(state(7, 5, vec![entry(APPLIED_RUNS_MAX + 1)]));
        sender.replace(state(7, 6, vec![]));
        assert!(!covered(&stops, 2));
        assert!(covered(&stops, 1));
        assert!(covered(&stops, 3));
        assert!(covered(&stops, APPLIED_RUNS_MAX + 1));
    }

    #[test]
    fn a_dropped_wait_leaves_no_waker_behind() {
        let (sender, stops) = running();
        let mut w = stops.until(run(1, 1));
        let mut r = stops.released();
        sender.replace(state(7, 2, vec![AgentResource::Agent]));
        assert_eq!(cut(&mut w), Some(ResourceKind::Agent));
        assert!(!released(&mut r));
        let mut later = stops.until(run(2, 1));
        assert_eq!(cut(&mut later), Some(ResourceKind::Agent));
        assert_eq!(lock(&stops.0).wakers.len(), 1);
        drop(r);
        drop(w);
        drop(later);
        assert!(lock(&stops.0).wakers.is_empty());
    }

    #[test]
    fn a_pending_wait_dropped_leaves_no_waker_behind() {
        let (sender, stops) = running();
        sender.replace(state(7, 2, vec![AgentResource::Agent]));
        let mut w = stops.until(run(1, 1));
        let mut r = stops.released();
        sender.replace(state(7, 3, vec![]));
        assert_eq!(cut(&mut w), None);
        assert_eq!(lock(&stops.0).wakers.len(), 1);
        drop(w);
        assert!(lock(&stops.0).wakers.is_empty());
        sender.replace(state(7, 4, vec![AgentResource::Agent]));
        assert!(!released(&mut r));
        assert_eq!(lock(&stops.0).wakers.len(), 1);
        drop(r);
        assert!(lock(&stops.0).wakers.is_empty());
    }

    #[test]
    fn a_task_entry_that_stays_in_the_state_pushes_no_kept_run_out() {
        let id = |n: usize| {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&(n as u64).to_be_bytes());
            TaskId(b)
        };
        let entry = |n: usize| {
            AgentResource::Task(TaskRun {
                task: id(n),
                run: 1,
            })
        };
        let (sender, stops) = running();
        sender.replace(state(7, 2, (0..APPLIED_RUNS_MAX).map(entry).collect()));
        sender.replace(state(7, 3, vec![entry(APPLIED_RUNS_MAX)]));
        sender.replace(state(7, 4, vec![entry(APPLIED_RUNS_MAX)]));
        sender.replace(state(7, 5, vec![entry(APPLIED_RUNS_MAX)]));
        let kept = |n: usize| {
            stops
                .covers(TaskRun {
                    task: id(n),
                    run: 1,
                })
                .is_some()
        };
        assert!(kept(0), "the oldest kept run is still kept");
        assert!(kept(APPLIED_RUNS_MAX - 1));
    }

    #[tokio::test]
    async fn a_state_wakes_the_step_it_cuts_and_a_release_wakes_the_claimer() {
        let (sender, stops) = running();
        let waiting = stops.clone();
        let (ready, registered) = tokio::sync::oneshot::channel();
        let step = tokio::spawn(async move {
            let mut w = waiting.until(run(1, 1));
            assert_eq!(cut(&mut w), None);
            ready.send(()).unwrap();
            w.await
        });
        registered.await.unwrap();
        sender.replace(state(7, 2, vec![AgentResource::Agent]));
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), step)
            .await
            .expect("the state did not wake the step")
            .unwrap();
        assert_eq!(got, ResourceKind::Agent);
        let claimer = tokio::spawn(stops.released());
        tokio::task::yield_now().await;
        sender.replace(state(7, 3, vec![]));
        tokio::time::timeout(std::time::Duration::from_secs(5), claimer)
            .await
            .expect("the release did not wake the claimer")
            .unwrap();
    }

    #[test]
    fn the_futures_and_guards_are_send() {
        fn send<T: Send>(_: &T) {}
        let (sender, stops) = stops();
        send(&sender);
        send(&stops.until(run(1, 1)));
        send(&stops.released());
        send(&stops.working(run(1, 1)));
        send(&running().1.try_claim().unwrap());
    }
}
