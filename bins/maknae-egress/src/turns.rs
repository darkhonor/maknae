//! The turns, mints and reaches egress is running, and the kernel's stop state that refuses new
//! ones and cuts those it covers (#875).

use maknae_proto::desired::{ApplyFailure, Resource, ResourceKind, State, TaskRun, WorkScope};
use maknae_vault::standing::{Apply, BoxFuture, StopSet};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::sync::{watch, Notify};

/// The registry every unit of work begins in, and the stop state it is judged by.
#[derive(Clone, Default)]
pub struct Turns(Arc<Shared>);

#[derive(Default)]
struct Shared {
    held: Mutex<Held>,
    ended: Notify,
}

#[derive(Default)]
struct Held {
    stops: StopSet,
    running: BTreeMap<u64, Running>,
    next: u64,
}

struct Running {
    scope: WorkScope,
    cut: Option<ResourceKind>,
    closed: bool,
    cancel: watch::Sender<bool>,
}

/// One unit of work, registered until it is dropped.
pub struct Turn {
    shared: Arc<Shared>,
    id: u64,
    cancelled: watch::Receiver<bool>,
}

// Every write under the lock is a field store or a map insert or remove, so a panicking holder
// leaves it whole.
fn lock(held: &Mutex<Held>) -> MutexGuard<'_, Held> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Held {
    fn cut_covered(&mut self) -> usize {
        let Held { stops, running, .. } = self;
        let mut cut = 0;
        for unit in running
            .values_mut()
            .filter(|u| u.cut.is_none() && !u.closed)
        {
            if let Some(kind) = stops.cutting(&unit.scope) {
                unit.cut = Some(kind);
                unit.cancel.send_replace(true);
                cut += 1;
            }
        }
        cut
    }
}

impl Turns {
    fn held(&self) -> MutexGuard<'_, Held> {
        lock(&self.0.held)
    }

    /// Registers a unit of work for `scope`, unless the stop state refuses it.
    pub(crate) fn begin(&self, scope: WorkScope) -> Result<Turn, ResourceKind> {
        let mut held = self.held();
        if let Some(kind) = held.stops.refusing(&scope) {
            return Err(kind);
        }
        let id = held.next;
        held.next = held.next.wrapping_add(1);
        let (cancel, cancelled) = watch::channel(false);
        held.running.insert(
            id,
            Running {
                scope,
                cut: None,
                closed: false,
                cancel,
            },
        );
        Ok(Turn {
            shared: Arc::clone(&self.0),
            id,
            cancelled,
        })
    }

    /// Puts `stopped` in force and cuts every running unit it covers; answers how many it cut.
    pub(crate) fn replace(&self, stopped: Vec<Resource>) -> usize {
        let mut held = self.held();
        held.stops.replace(stopped);
        held.cut_covered()
    }

    fn stop_everything(&self) -> usize {
        let mut held = self.held();
        held.stops.stop_everything();
        held.cut_covered()
    }

    /// Units cut by a stop that have not ended yet.
    pub(crate) fn running_covered(&self) -> usize {
        self.held()
            .running
            .values()
            .filter(|u| u.cut.is_some())
            .count()
    }

    async fn settle(&self) {
        loop {
            let ended = self.0.ended.notified();
            tokio::pin!(ended);
            ended.as_mut().enable();
            if self.running_covered() == 0 {
                return;
            }
            ended.await;
        }
    }
}

impl Turn {
    /// Resolves once a stop has cut this unit.
    pub(crate) fn cancelled(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut cancelled = self.cancelled.clone();
        async move {
            let _ = cancelled.wait_for(|cut| *cut).await;
        }
    }

    /// The kind of the entry that cut this unit, read under the turns lock.
    pub(crate) fn stopped(&self) -> Option<ResourceKind> {
        lock(&self.shared.held)
            .running
            .get(&self.id)
            .and_then(|u| u.cut)
    }

    /// [`Self::stopped`], after which no stop cuts this unit; a cut one still runs until it drops.
    pub(crate) fn close(&self) -> Option<ResourceKind> {
        let mut held = lock(&self.shared.held);
        let unit = held.running.get_mut(&self.id)?;
        unit.closed = true;
        unit.cut
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let gone = lock(&self.shared.held).running.remove(&self.id);
        drop(gone);
        self.shared.ended.notify_waiters();
    }
}

impl Apply for Turns {
    fn apply(&self, state: State<Resource>) -> BoxFuture<'_, Result<(), ApplyFailure>> {
        self.replace(state.stopped);
        Box::pin(async move {
            self.settle().await;
            Ok(())
        })
    }

    fn settled(&self) -> bool {
        self.running_covered() == 0
    }

    fn stop_everything(&self) -> BoxFuture<'_, ()> {
        Turns::stop_everything(self);
        Box::pin(self.settle())
    }

    fn running(&self) -> Vec<TaskRun> {
        let runs: BTreeSet<TaskRun> = self
            .held()
            .running
            .values()
            .filter(|u| u.cut.is_some())
            .filter_map(|u| u.scope.task)
            .collect();
        runs.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_proto::TaskId;
    use std::time::Duration;

    const T: TaskId = TaskId([3; 16]);

    fn person(uid: u32) -> WorkScope {
        WorkScope {
            uid,
            agent: None,
            task: None,
            since: 0,
        }
    }

    fn agents(uid: u32, agent: &str, task: Option<TaskRun>) -> WorkScope {
        WorkScope {
            uid,
            agent: Some(agent.into()),
            task,
            since: 0,
        }
    }

    fn run(n: u64) -> TaskRun {
        TaskRun { task: T, run: n }
    }

    fn state(stopped: Vec<Resource>) -> State<Resource> {
        State {
            epoch: 1,
            generation: 1,
            stopped,
        }
    }

    fn ready<F: Future>(f: F) -> Option<F::Output> {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut f = std::pin::pin!(f);
        match f.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(v) => Some(v),
            std::task::Poll::Pending => None,
        }
    }

    #[test]
    fn each_resource_kind_aborts_exactly_its_turns() {
        let scopes = [
            person(1000),
            person(1001),
            agents(2001, "coder", None),
            agents(2002, "tester", Some(run(4))),
            agents(
                2001,
                "coder",
                Some(TaskRun {
                    task: TaskId([9; 16]),
                    run: 1,
                }),
            ),
        ];
        let cases: [(Resource, ResourceKind, &[usize]); 4] = [
            (Resource::User(1000), ResourceKind::User, &[0]),
            (
                Resource::Agent("coder".into()),
                ResourceKind::Agent,
                &[2, 4],
            ),
            (Resource::Task(run(4)), ResourceKind::Task, &[3]),
            (Resource::Site, ResourceKind::Site, &[0, 1, 2, 3, 4]),
        ];
        for (entry, kind, covered) in cases {
            let turns = Turns::default();
            let running: Vec<Turn> = scopes
                .iter()
                .map(|s| turns.begin(s.clone()).unwrap())
                .collect();
            assert_eq!(turns.running_covered(), 0);
            assert_eq!(
                turns.replace(vec![entry.clone()]),
                covered.len(),
                "{entry:?}"
            );
            for (i, turn) in running.iter().enumerate() {
                let want = covered.contains(&i).then_some(kind);
                assert_eq!(turn.stopped(), want, "{entry:?} turn {i}");
                assert_eq!(
                    ready(turn.cancelled()).is_some(),
                    want.is_some(),
                    "{entry:?} turn {i}"
                );
            }
            assert_eq!(turns.running_covered(), covered.len(), "{entry:?}");
            assert_eq!(turns.replace(vec![entry.clone()]), 0, "a unit is cut once");
        }
    }

    #[test]
    fn a_cut_turn_still_running_is_named_by_its_task_run() {
        let turns = Turns::default();
        let later = turns.begin(agents(2001, "coder", Some(run(5)))).unwrap();
        let cut = turns.begin(agents(2001, "coder", Some(run(3)))).unwrap();
        let again = turns.begin(agents(2002, "coder", Some(run(3)))).unwrap();
        let _untasked = turns.begin(agents(2001, "coder", None)).unwrap();
        let other = TaskRun {
            task: TaskId([9; 16]),
            run: 1,
        };
        let _uncut = turns.begin(agents(2003, "tester", Some(other))).unwrap();
        assert_eq!(Apply::running(&turns), []);
        turns.replace(vec![Resource::Agent("coder".into())]);
        assert_eq!(Apply::running(&turns), [run(3), run(5)]);
        drop((cut, again));
        assert_eq!(Apply::running(&turns), [run(5)]);
        drop(later);
        assert_eq!(Apply::running(&turns), []);
    }

    #[test]
    fn a_user_work_entry_cuts_the_turn_begun_before_it_and_admits_one_begun_after() {
        let at = |uid, since| WorkScope {
            since,
            ..person(uid)
        };
        let turns = Turns::default();
        let before = turns.begin(at(1000, 5)).unwrap();
        let after = turns.begin(at(1000, 6)).unwrap();
        let other = turns.begin(at(1001, 0)).unwrap();
        let stop = Resource::UserWork {
            uid: 1000,
            through: 5,
        };
        assert_eq!(turns.replace(vec![stop]), 1);
        assert_eq!(before.stopped(), Some(ResourceKind::User));
        assert!(ready(before.cancelled()).is_some());
        for running in [&after, &other] {
            assert_eq!(running.stopped(), None);
            assert!(ready(running.cancelled()).is_none());
        }
        assert_eq!(turns.begin(at(1000, 5)).err(), Some(ResourceKind::User));
        assert!(turns.begin(at(1000, 6)).is_ok());
    }

    #[test]
    fn a_task_entry_aborts_the_run_it_names_and_not_the_resumed_one() {
        let turns = Turns::default();
        let earlier = turns.begin(agents(2001, "coder", Some(run(2)))).unwrap();
        let named = turns.begin(agents(2001, "coder", Some(run(3)))).unwrap();
        let resumed = turns.begin(agents(2001, "coder", Some(run(4)))).unwrap();
        assert_eq!(turns.replace(vec![Resource::Task(run(3))]), 2);
        assert_eq!(earlier.stopped(), Some(ResourceKind::Task));
        assert_eq!(named.stopped(), Some(ResourceKind::Task));
        assert_eq!(resumed.stopped(), None);
        assert!(ready(resumed.cancelled()).is_none());
        assert_eq!(
            turns.begin(agents(2001, "coder", Some(run(3)))).err(),
            Some(ResourceKind::Task)
        );
        assert!(turns.begin(agents(2001, "coder", Some(run(4)))).is_ok());
    }

    #[test]
    fn a_new_turn_for_a_stopped_resource_is_refused_and_a_release_admits_it_again() {
        let turns = Turns::default();
        turns.replace(vec![Resource::User(1000), Resource::Agent("coder".into())]);
        assert_eq!(turns.begin(person(1000)).err(), Some(ResourceKind::User));
        assert_eq!(
            turns.begin(agents(2001, "coder", None)).err(),
            Some(ResourceKind::Agent)
        );
        assert!(turns.begin(person(1001)).is_ok());
        assert_eq!(turns.running_covered(), 0, "a refused unit never ran");
        turns.replace(vec![]);
        assert!(turns.begin(person(1000)).is_ok());
        assert!(turns.begin(agents(2001, "coder", None)).is_ok());
    }

    #[test]
    fn a_turn_begun_after_its_runs_entry_left_the_state_is_refused() {
        let turns = Turns::default();
        turns.replace(vec![Resource::Task(run(3))]);
        turns.replace(vec![]);
        assert_eq!(
            turns.begin(agents(2001, "coder", Some(run(3)))).err(),
            Some(ResourceKind::Task)
        );
        assert!(turns.begin(agents(2001, "coder", Some(run(4)))).is_ok());
    }

    #[test]
    fn a_turn_begun_as_the_state_arrives_is_cancelled_or_refused() {
        for _ in 0..200 {
            let turns = Turns::default();
            let begun = {
                let turns = turns.clone();
                std::thread::spawn(move || turns.begin(person(1000)))
            };
            turns.replace(vec![Resource::User(1000)]);
            match begun.join().unwrap() {
                Ok(turn) => {
                    assert_eq!(turn.stopped(), Some(ResourceKind::User));
                    assert!(ready(turn.cancelled()).is_some());
                }
                Err(kind) => assert_eq!(kind, ResourceKind::User),
            }
        }
    }

    #[test]
    fn a_cut_turn_stays_cut_when_the_next_state_releases_it() {
        let turns = Turns::default();
        let turn = turns.begin(person(1000)).unwrap();
        turns.replace(vec![Resource::User(1000)]);
        turns.replace(vec![]);
        assert_eq!(turn.stopped(), Some(ResourceKind::User));
        assert_eq!(turns.running_covered(), 1);
        drop(turn);
        assert_eq!(turns.running_covered(), 0);
    }

    #[test]
    fn a_closed_turn_keeps_its_cut_and_no_later_stop_cuts_it() {
        let turns = Turns::default();
        let open = turns.begin(person(1000)).unwrap();
        assert_eq!(open.close(), None);
        assert_eq!(turns.replace(vec![Resource::User(1000)]), 0);
        assert_eq!(open.stopped(), None);
        assert!(ready(open.cancelled()).is_none());
        assert_eq!(turns.running_covered(), 0);

        let cut = turns.begin(person(1001)).unwrap();
        turns.replace(vec![Resource::User(1001)]);
        assert_eq!(cut.close(), Some(ResourceKind::User));
        assert_eq!(turns.running_covered(), 1, "a cut unit runs until it drops");
        drop(cut);
        assert_eq!(turns.running_covered(), 0);
    }

    #[test]
    fn stop_everything_cuts_every_turn_and_refuses_every_new_one_until_the_next_state() {
        let turns = Turns::default();
        let a = turns.begin(person(1000)).unwrap();
        let b = turns.begin(agents(2001, "coder", Some(run(1)))).unwrap();
        let stopping = Apply::stop_everything(&turns);
        assert_eq!(a.stopped(), Some(ResourceKind::Site));
        assert_eq!(b.stopped(), Some(ResourceKind::Site));
        assert_eq!(turns.begin(person(1001)).err(), Some(ResourceKind::Site));
        drop((a, b));
        assert_eq!(ready(stopping), Some(()));
        assert_eq!(turns.begin(person(1001)).err(), Some(ResourceKind::Site));
        let _ = ready(turns.apply(state(vec![])));
        assert!(turns.begin(person(1001)).is_ok());
    }

    #[test]
    fn applied_follows_the_last_covered_turns_end() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let turns = Turns::default();
        let first = turns.begin(person(1000)).unwrap();
        let second = turns.begin(person(1000)).unwrap();
        let other = turns.begin(person(1001)).unwrap();
        rt.block_on(async {
            let applied = turns.apply(state(vec![Resource::User(1000)]));
            tokio::pin!(applied);
            assert!(!Apply::settled(&turns));
            let wait = Duration::from_millis(50);
            assert!(tokio::time::timeout(wait, &mut applied).await.is_err());
            drop(first);
            assert!(tokio::time::timeout(wait, &mut applied).await.is_err());
            drop(second);
            let applied = tokio::time::timeout(Duration::from_secs(5), applied).await;
            assert_eq!(
                applied.expect("applied once the last covered turn ended"),
                Ok(())
            );
            assert!(Apply::settled(&turns));
        });
        assert_eq!(other.stopped(), None, "another person's turn runs on");
    }

    #[test]
    fn a_state_covering_nothing_running_is_applied_at_once() {
        let turns = Turns::default();
        let _other = turns.begin(person(1001)).unwrap();
        assert_eq!(
            ready(turns.apply(state(vec![Resource::User(1000)]))),
            Some(Ok(()))
        );
        assert!(Apply::settled(&turns));
    }
}
