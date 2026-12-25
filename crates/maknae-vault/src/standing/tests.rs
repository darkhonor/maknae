#![cfg(test)]
use super::*;
use crate::framed::{read_framed, write_framed};
use maknae_proto::launch_wire::encode_frame;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::Instant;

const IO: Duration = Duration::from_secs(5);
const FAKE_BOUND: Duration = Duration::from_secs(600);
const ANSWER_WITHIN: Duration = Duration::from_secs(120);
const E: u64 = 0x5eed;
const E2: u64 = 0x5eed + 1;
const T: TaskId = TaskId([7; 16]);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    Swapped(u64),
    Waited(u64),
    StoppedAll,
    StopEnded,
}

struct Fake {
    log: Mutex<Vec<Seen>>,
    holding: Mutex<Vec<Resource>>,
    hold_apply: AtomicBool,
    hold_stop: AtomicBool,
    applies: Semaphore,
    stops: Semaphore,
    fail: Mutex<Option<ApplyFailure>>,
    settled: AtomicBool,
    asked: AtomicUsize,
}

impl Fake {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            log: Mutex::new(Vec::new()),
            holding: Mutex::new(Vec::new()),
            hold_apply: AtomicBool::new(false),
            hold_stop: AtomicBool::new(false),
            applies: Semaphore::new(0),
            stops: Semaphore::new(0),
            fail: Mutex::new(None),
            settled: AtomicBool::new(false),
            asked: AtomicUsize::new(0),
        })
    }

    fn holding() -> Arc<Self> {
        let fake = Self::new();
        fake.hold_apply.store(true, SeqCst);
        fake
    }

    fn see(&self, seen: Seen) {
        self.log.lock().unwrap().push(seen);
    }

    fn log(&self) -> Vec<Seen> {
        self.log.lock().unwrap().clone()
    }

    fn release_apply(&self) {
        self.applies.add_permits(1);
    }

    fn fail_with(&self, code: ApplyFailure) {
        *self.fail.lock().unwrap() = Some(code);
    }
}

async fn wait_on(held: &AtomicBool, gate: &Semaphore) {
    if held.load(SeqCst) {
        if let Ok(Ok(permit)) = timeout(FAKE_BOUND, gate.acquire()).await {
            permit.forget();
        }
    }
}

impl Apply for Fake {
    fn apply(&self, state: State<Resource>) -> BoxFuture<'_, Result<(), ApplyFailure>> {
        Box::pin(async move {
            *self.holding.lock().unwrap() = state.stopped;
            self.see(Seen::Swapped(state.generation));
            wait_on(&self.hold_apply, &self.applies).await;
            self.see(Seen::Waited(state.generation));
            match *self.fail.lock().unwrap() {
                Some(code) => Err(code),
                None => Ok(()),
            }
        })
    }

    fn settled(&self) -> bool {
        self.asked.fetch_add(1, SeqCst);
        self.settled.load(SeqCst)
    }

    fn stop_everything(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.see(Seen::StoppedAll);
            wait_on(&self.hold_stop, &self.stops).await;
            self.see(Seen::StopEnded);
        })
    }
}

struct Kernel {
    io: DuplexStream,
    session: JoinHandle<StandingEnd>,
}

fn session_on(seat: &Arc<Seat>, fake: &Arc<Fake>, buffer: usize) -> Kernel {
    let (io, member) = tokio::io::duplex(buffer);
    let seat = seat.clone();
    let apply: Arc<dyn Apply> = fake.clone();
    let session = tokio::spawn(async move { serve_standing(member, &seat, apply, IO).await });
    Kernel { io, session }
}

fn session(seat: &Arc<Seat>, fake: &Arc<Fake>) -> Kernel {
    session_on(seat, fake, 1 << 20)
}

fn state(epoch: u64, generation: u64) -> StandingDown {
    StandingDown::State(State {
        epoch,
        generation,
        stopped: vec![Resource::Task(TaskRun {
            task: T,
            run: generation,
        })],
    })
}

fn beat() -> StandingDown {
    StandingDown::Beat {
        epoch: E,
        generation: 0,
    }
}

fn ack(epoch: u64, received: u64, applied: Applied) -> Ack {
    Ack {
        epoch,
        received,
        applied,
    }
}

fn still(generation: u64) -> Applied {
    Applied::Failed {
        generation,
        code: ApplyFailure::StillRunning,
    }
}

impl Kernel {
    async fn send(&mut self, down: StandingDown) {
        timeout(IO, write_framed(&mut self.io, &down))
            .await
            .expect("the member read the frame")
            .unwrap();
    }

    async fn ack(&mut self) -> Ack {
        let up = timeout(ANSWER_WITHIN, read_framed::<StandingUp, _>(&mut self.io))
            .await
            .expect("the member answered")
            .unwrap();
        match up {
            StandingUp::Ack(ack) => ack,
        }
    }

    async fn exchange(&mut self, down: StandingDown) -> Ack {
        self.send(down).await;
        self.ack().await
    }

    async fn ended(self) -> StandingEnd {
        let Kernel { io, session } = self;
        let end = timeout(ANSWER_WITHIN, session)
            .await
            .expect("the session ended")
            .unwrap();
        drop(io);
        end
    }

    /// Beats as the kernel does until `want` is among the answers, then reads every answer due.
    async fn beat_until(&mut self, want: Ack) {
        for _ in 0..16 {
            tokio::time::sleep(CONTROL_POLL_EVERY).await;
            let mut got = vec![self.exchange(beat()).await];
            while let Ok(Ok(StandingUp::Ack(more))) = timeout(
                Duration::from_millis(10),
                read_framed::<StandingUp, _>(&mut self.io),
            )
            .await
            {
                got.push(more);
            }
            if got.contains(&want) {
                return;
            }
        }
        panic!("the member never answered {want:?}");
    }
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(10)).await;
}

#[tokio::test(start_paused = true)]
async fn a_state_is_answered_received_before_its_cut_finishes_and_applied_after() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::holding());
    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(state(E, 1)).await, ack(E, 1, Applied::Nothing));
    settle().await;
    assert_eq!(fake.log(), [Seen::Swapped(1)]);
    fake.release_apply();
    assert_eq!(k.ack().await, ack(E, 1, Applied::Through(1)));
    assert_eq!(fake.log(), [Seen::Swapped(1), Seen::Waited(1)]);
}

#[tokio::test(start_paused = true)]
async fn a_beat_is_answered_while_a_cut_is_still_running() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::holding());
    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(state(E, 1)).await, ack(E, 1, Applied::Nothing));
    assert_eq!(k.exchange(beat()).await, ack(E, 1, Applied::Nothing));
    assert_eq!(k.exchange(state(E, 1)).await, ack(E, 1, Applied::Nothing));
    assert_eq!(k.exchange(beat()).await, ack(E, 1, Applied::Nothing));
    fake.release_apply();
    assert_eq!(k.ack().await, ack(E, 1, Applied::Through(1)));
    assert_eq!(fake.log(), [Seen::Swapped(1), Seen::Waited(1)]);
}

#[tokio::test(start_paused = true)]
async fn a_newer_state_supersedes_a_running_apply_and_only_it_is_reported_applied() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::holding());
    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(state(E, 1)).await, ack(E, 1, Applied::Nothing));
    assert_eq!(k.exchange(state(E, 2)).await, ack(E, 2, Applied::Nothing));
    fake.release_apply();
    assert_eq!(k.ack().await, ack(E, 2, Applied::Through(2)));
    assert_eq!(k.exchange(beat()).await, ack(E, 2, Applied::Through(2)));
    assert_eq!(
        fake.log(),
        [Seen::Swapped(1), Seen::Swapped(2), Seen::Waited(2)]
    );
}

#[tokio::test(start_paused = true)]
async fn an_undecodable_frame_stops_everything_and_reports_the_failure() {
    let failed = |generation| Applied::Failed {
        generation,
        code: ApplyFailure::Undecodable,
    };
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(state(E, 3)).await, ack(E, 3, Applied::Nothing));
    assert_eq!(k.ack().await, ack(E, 3, Applied::Through(3)));
    k.io.write_all(&[0, 0, 0, 1, 0xff]).await.unwrap();
    assert_eq!(k.ack().await, ack(0, 3, failed(3)));
    assert_eq!(k.ended().await, StandingEnd::Undecodable);
    assert_eq!(
        fake.log(),
        [
            Seen::Swapped(3),
            Seen::Waited(3),
            Seen::StoppedAll,
            Seen::StopEnded
        ]
    );

    let mut k = session(&seat, &fake);
    k.io.write_all(&[0xff; 4]).await.unwrap();
    assert_eq!(k.ack().await, ack(0, 3, failed(3)));
    assert_eq!(k.ended().await, StandingEnd::Undecodable);
    assert_eq!(fake.log()[4..], [Seen::StoppedAll, Seen::StopEnded]);
}

#[tokio::test(start_paused = true)]
async fn an_undecodable_failure_the_kernel_never_read_is_answered_on_the_next_session() {
    let failed = Applied::Failed {
        generation: 3,
        code: ApplyFailure::Undecodable,
    };
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut k = session(&seat, &fake);
    k.send(state(E, 3)).await;
    k.ack().await;
    assert_eq!(k.ack().await, ack(E, 3, Applied::Through(3)));
    let Kernel { mut io, session } = k;
    io.write_all(&[0, 0, 0, 1, 0xff]).await.unwrap();
    drop(io);
    assert_eq!(
        timeout(ANSWER_WITHIN, session).await.unwrap().unwrap(),
        StandingEnd::Undecodable
    );
    let mut next = session_on(&seat, &fake, 1 << 20);
    assert_eq!(next.exchange(beat()).await, ack(0, 3, failed));
}

#[tokio::test(start_paused = true)]
async fn an_undecodable_frame_during_a_cut_stops_everything_at_once() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::holding());
    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(state(E, 1)).await, ack(E, 1, Applied::Nothing));
    let began = Instant::now();
    k.io.write_all(&[0, 0, 0, 1, 0xff]).await.unwrap();
    let failed = Applied::Failed {
        generation: 1,
        code: ApplyFailure::Undecodable,
    };
    assert_eq!(k.ack().await, ack(0, 1, failed));
    assert!(began.elapsed() < IO, "{:?}", began.elapsed());
    assert_eq!(k.ended().await, StandingEnd::Undecodable);
    assert_eq!(
        fake.log(),
        [Seen::Swapped(1), Seen::StoppedAll, Seen::StopEnded]
    );
}

#[tokio::test(start_paused = true)]
async fn after_an_undecodable_frame_the_same_state_sent_again_is_applied_and_lifts_stop_everything()
{
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut k = session(&seat, &fake);
    k.send(state(E, 3)).await;
    k.ack().await;
    assert_eq!(k.ack().await, ack(E, 3, Applied::Through(3)));
    k.io.write_all(&[0, 0, 0, 1, 0xff]).await.unwrap();
    k.ack().await;
    assert_eq!(k.ended().await, StandingEnd::Undecodable);

    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(state(E, 3)).await, ack(E, 3, Applied::Nothing));
    assert_eq!(k.ack().await, ack(E, 3, Applied::Through(3)));
    assert_eq!(
        fake.log(),
        [
            Seen::Swapped(3),
            Seen::Waited(3),
            Seen::StoppedAll,
            Seen::StopEnded,
            Seen::Swapped(3),
            Seen::Waited(3)
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_still_running_apply_is_checked_on_every_beat_and_answered_applied_when_it_ends() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    fake.fail_with(ApplyFailure::StillRunning);
    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(state(E, 1)).await, ack(E, 1, Applied::Nothing));
    assert_eq!(k.ack().await, ack(E, 1, still(1)));
    assert_eq!(fake.asked.load(SeqCst), 0);
    for asked in 1..=3 {
        assert_eq!(k.exchange(beat()).await, ack(E, 1, still(1)));
        assert_eq!(fake.asked.load(SeqCst), asked);
    }
    fake.settled.store(true, SeqCst);
    assert_eq!(k.exchange(beat()).await, ack(E, 1, Applied::Through(1)));
    assert_eq!(k.exchange(beat()).await, ack(E, 1, Applied::Through(1)));
    assert_eq!(fake.asked.load(SeqCst), 4);
}

#[tokio::test(start_paused = true)]
async fn a_state_right_after_a_beat_is_read_without_delay() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    fake.fail_with(ApplyFailure::StillRunning);
    let mut k = session(&seat, &fake);
    k.send(state(E, 1)).await;
    k.ack().await;
    assert_eq!(k.ack().await, ack(E, 1, still(1)));
    *fake.fail.lock().unwrap() = None;
    let began = Instant::now();
    k.send(beat()).await;
    k.send(state(E, 2)).await;
    assert_eq!(k.ack().await, ack(E, 1, still(1)));
    assert_eq!(k.ack().await, ack(E, 2, still(1)));
    assert_eq!(k.ack().await, ack(E, 2, Applied::Through(2)));
    assert_eq!(began.elapsed(), Duration::ZERO);
    assert_eq!(fake.asked.load(SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_stop_owed_while_another_holds_the_member_runs_before_a_newer_state() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut first = session(&seat, &fake);
    first.send(state(E, 1)).await;
    first.ack().await;
    assert_eq!(first.ack().await, ack(E, 1, Applied::Through(1)));
    let third_party = seat.acting.clone().lock_owned().await;

    first.io.write_all(&[0, 0, 0, 1, 0xff]).await.unwrap();
    let mut second = session(&seat, &fake);
    second.send(state(E, 2)).await;
    settle().await;
    assert_eq!(first.ended().await, StandingEnd::Displaced);
    assert_eq!(second.ack().await, ack(E, 2, Applied::Nothing));
    assert_eq!(fake.log(), [Seen::Swapped(1), Seen::Waited(1)]);

    drop(third_party);
    assert_eq!(second.ack().await, ack(E, 2, Applied::Through(2)));
    settle().await;
    assert_eq!(
        fake.log(),
        [
            Seen::Swapped(1),
            Seen::Waited(1),
            Seen::StoppedAll,
            Seen::StopEnded,
            Seen::Swapped(2),
            Seen::Waited(2)
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_apply_is_reported_with_its_code_and_never_as_applied() {
    let failed = Applied::Failed {
        generation: 1,
        code: ApplyFailure::Undecodable,
    };
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    fake.fail_with(ApplyFailure::Undecodable);
    fake.settled.store(true, SeqCst);
    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(state(E, 1)).await, ack(E, 1, Applied::Nothing));
    assert_eq!(k.ack().await, ack(E, 1, failed));
    for _ in 0..3 {
        assert_eq!(k.exchange(beat()).await, ack(E, 1, failed));
    }
    assert_eq!(fake.asked.load(SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn a_state_of_a_new_epoch_is_applied_at_a_generation_already_seen() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut k = session(&seat, &fake);
    k.send(state(E, 5)).await;
    k.ack().await;
    assert_eq!(k.ack().await, ack(E, 5, Applied::Through(5)));
    let restarted = StandingDown::State(State {
        epoch: E2,
        generation: 5,
        stopped: vec![Resource::Site],
    });
    assert_eq!(k.exchange(restarted).await, ack(E2, 5, Applied::Nothing));
    assert_eq!(k.ack().await, ack(E2, 5, Applied::Through(5)));
    assert_eq!(*fake.holding.lock().unwrap(), [Resource::Site]);
    assert_eq!(
        fake.log(),
        [
            Seen::Swapped(5),
            Seen::Waited(5),
            Seen::Swapped(5),
            Seen::Waited(5)
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn before_this_epochs_state_is_applied_the_answer_is_received_with_nothing_applied() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::holding());
    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(beat()).await, ack(0, 0, Applied::Nothing));
    k.send(state(E, 4)).await;
    k.ack().await;
    fake.release_apply();
    assert_eq!(k.ack().await, ack(E, 4, Applied::Through(4)));
    assert_eq!(k.exchange(state(E2, 9)).await, ack(E2, 9, Applied::Nothing));
    assert_eq!(k.exchange(beat()).await, ack(E2, 9, Applied::Nothing));
    fake.release_apply();
    assert_eq!(k.ack().await, ack(E2, 9, Applied::Through(9)));
}

#[tokio::test(start_paused = true)]
async fn under_one_epoch_only_a_higher_generation_is_applied() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut k = session(&seat, &fake);
    k.send(state(E, 5)).await;
    k.ack().await;
    assert_eq!(k.ack().await, ack(E, 5, Applied::Through(5)));
    for again in [5, 4, 0] {
        assert_eq!(
            k.exchange(state(E, again)).await,
            ack(E, 5, Applied::Through(5))
        );
    }
    assert_eq!(k.exchange(beat()).await, ack(E, 5, Applied::Through(5)));
    assert_eq!(
        k.exchange(state(E, 6)).await,
        ack(E, 6, Applied::Through(5))
    );
    assert_eq!(k.ack().await, ack(E, 6, Applied::Through(6)));
    assert_eq!(
        fake.log(),
        [
            Seen::Swapped(5),
            Seen::Waited(5),
            Seen::Swapped(6),
            Seen::Waited(6)
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn the_highest_generation_seen_is_reported_across_epochs() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut k = session(&seat, &fake);
    k.send(state(E, 10)).await;
    k.ack().await;
    assert_eq!(k.ack().await, ack(E, 10, Applied::Through(10)));
    assert_eq!(
        k.exchange(state(E2, 3)).await,
        ack(E2, 10, Applied::Nothing)
    );
    assert_eq!(k.ack().await, ack(E2, 10, Applied::Through(3)));
    assert_eq!(
        k.exchange(state(E2, 4)).await,
        ack(E2, 10, Applied::Through(3))
    );
    assert_eq!(k.ack().await, ack(E2, 10, Applied::Through(4)));
}

#[tokio::test(start_paused = true)]
async fn a_second_session_displaces_the_first() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut first = session(&seat, &fake);
    first.send(state(E, 1)).await;
    first.ack().await;
    assert_eq!(first.ack().await, ack(E, 1, Applied::Through(1)));
    let mut second = session(&seat, &fake);
    assert_eq!(first.ended().await, StandingEnd::Displaced);
    assert_eq!(second.exchange(beat()).await, ack(E, 1, Applied::Nothing));
    let mut third = session(&seat, &fake);
    assert_eq!(second.ended().await, StandingEnd::Displaced);
    assert_eq!(
        third.exchange(state(E, 2)).await,
        ack(E, 2, Applied::Nothing)
    );
    assert_eq!(third.ack().await, ack(E, 2, Applied::Through(2)));
}

#[tokio::test(start_paused = true)]
async fn a_reply_the_kernel_never_reads_ends_the_session_stalled() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut k = session_on(&seat, &fake, 8);
    let began = Instant::now();
    k.send(state(E, 1)).await;
    let end = timeout(ANSWER_WITHIN, &mut k.session)
        .await
        .expect("the session ended")
        .unwrap();
    assert_eq!(end, StandingEnd::Stalled);
    assert!(began.elapsed() >= IO, "{:?}", began.elapsed());
    assert!(!fake.log().contains(&Seen::StoppedAll));
}

#[tokio::test(start_paused = true)]
async fn a_silent_kernel_ends_the_session_stalled() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut k = session(&seat, &fake);
    let began = Instant::now();
    assert_eq!(k.exchange(beat()).await, ack(0, 0, Applied::Nothing));
    let end = timeout(ANSWER_WITHIN, &mut k.session)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(end, StandingEnd::Stalled);
    assert!(began.elapsed() >= QUIET_MAX, "{:?}", began.elapsed());
}

#[tokio::test(start_paused = true)]
async fn a_session_that_ends_stalled_closed_or_displaced_changes_nothing_held_stopped() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let applied = ack(E, 1, Applied::Through(1));
    let unapplied = ack(E, 1, Applied::Nothing);
    let mut k = session(&seat, &fake);
    k.send(state(E, 1)).await;
    k.ack().await;
    assert_eq!(k.ack().await, applied);

    drop(k.io);
    assert_eq!(
        timeout(ANSWER_WITHIN, k.session).await.unwrap().unwrap(),
        StandingEnd::Closed
    );
    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(beat()).await, unapplied);

    let end = timeout(ANSWER_WITHIN, &mut k.session)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(end, StandingEnd::Stalled);
    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(beat()).await, unapplied);

    let mut next = session(&seat, &fake);
    assert_eq!(k.ended().await, StandingEnd::Displaced);
    assert_eq!(next.exchange(beat()).await, unapplied);
    assert_eq!(fake.log(), [Seen::Swapped(1), Seen::Waited(1)]);
    assert_eq!(
        *fake.holding.lock().unwrap(),
        [Resource::Task(TaskRun { task: T, run: 1 })]
    );
}

#[tokio::test(start_paused = true)]
async fn an_apply_dropped_or_out_of_time_has_already_swapped_its_state() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::holding());
    let mut k = session(&seat, &fake);
    let began = Instant::now();
    assert_eq!(k.exchange(state(E, 1)).await, ack(E, 1, Applied::Nothing));
    k.beat_until(ack(E, 1, still(1))).await;
    assert!(began.elapsed() >= APPLY_WITHIN, "{:?}", began.elapsed());
    assert_eq!(fake.log(), [Seen::Swapped(1)]);

    assert_eq!(k.exchange(state(E, 2)).await, ack(E, 2, still(1)));
    assert_eq!(k.exchange(state(E, 3)).await, ack(E, 3, still(1)));
    settle().await;
    assert_eq!(
        fake.log(),
        [Seen::Swapped(1), Seen::Swapped(2), Seen::Swapped(3)]
    );
    assert_eq!(
        *fake.holding.lock().unwrap(),
        [Resource::Task(TaskRun { task: T, run: 3 })]
    );
}

#[tokio::test(start_paused = true)]
async fn a_displacing_session_applies_nothing_until_stop_everything_has_finished() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    fake.hold_stop.store(true, SeqCst);
    let mut first = session(&seat, &fake);
    first.io.write_all(&[0, 0, 0, 1, 0xff]).await.unwrap();
    settle().await;
    assert_eq!(fake.log(), [Seen::StoppedAll]);

    let mut second = session(&seat, &fake);
    assert_eq!(first.ended().await, StandingEnd::Displaced);
    assert_eq!(
        second.exchange(state(E, 1)).await,
        ack(E, 1, Applied::Nothing)
    );
    assert_eq!(second.exchange(beat()).await, ack(E, 1, Applied::Nothing));
    settle().await;
    assert_eq!(fake.log(), [Seen::StoppedAll]);
    fake.stops.add_permits(1);
    assert_eq!(second.ack().await, ack(E, 1, Applied::Through(1)));
    assert_eq!(
        fake.log(),
        [
            Seen::StoppedAll,
            Seen::StopEnded,
            Seen::Swapped(1),
            Seen::Waited(1)
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_displacing_session_applies_once_stop_everything_has_hit_its_bound() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    fake.hold_stop.store(true, SeqCst);
    let mut first = session(&seat, &fake);
    let began = Instant::now();
    first.io.write_all(&[0, 0, 0, 1, 0xff]).await.unwrap();
    settle().await;
    let mut second = session(&seat, &fake);
    assert_eq!(first.ended().await, StandingEnd::Displaced);
    assert_eq!(
        second.exchange(state(E, 1)).await,
        ack(E, 1, Applied::Nothing)
    );
    second.beat_until(ack(E, 1, Applied::Through(1))).await;
    assert!(began.elapsed() >= APPLY_WITHIN, "{:?}", began.elapsed());
    assert_eq!(
        fake.log(),
        [Seen::StoppedAll, Seen::Swapped(1), Seen::Waited(1)]
    );
}

#[tokio::test(start_paused = true)]
async fn a_state_resent_after_a_displaced_apply_is_applied() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::holding());
    let mut first = session(&seat, &fake);
    assert_eq!(
        first.exchange(state(E, 5)).await,
        ack(E, 5, Applied::Nothing)
    );
    settle().await;
    let mut second = session(&seat, &fake);
    assert_eq!(first.ended().await, StandingEnd::Displaced);
    assert_eq!(
        second.exchange(state(E, 5)).await,
        ack(E, 5, Applied::Nothing)
    );
    fake.release_apply();
    assert_eq!(second.ack().await, ack(E, 5, Applied::Through(5)));
    assert_eq!(
        fake.log(),
        [Seen::Swapped(5), Seen::Swapped(5), Seen::Waited(5)]
    );
}

fn other_state(epoch: u64, generation: u64) -> StandingDown {
    StandingDown::State(State {
        epoch,
        generation,
        stopped: vec![Resource::Site],
    })
}

#[tokio::test(start_paused = true)]
async fn a_new_sessions_first_state_is_applied_whole_at_a_generation_an_earlier_one_finished() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut first = session(&seat, &fake);
    first.send(state(E, 15)).await;
    first.ack().await;
    assert_eq!(first.ack().await, ack(E, 15, Applied::Through(15)));
    drop(first.io);
    assert_eq!(
        timeout(ANSWER_WITHIN, first.session)
            .await
            .unwrap()
            .unwrap(),
        StandingEnd::Closed
    );
    let mut second = session(&seat, &fake);
    assert_eq!(
        second.exchange(other_state(E, 15)).await,
        ack(E, 15, Applied::Nothing)
    );
    assert_eq!(second.ack().await, ack(E, 15, Applied::Through(15)));
    assert_eq!(*fake.holding.lock().unwrap(), [Resource::Site]);
    assert_eq!(
        fake.log(),
        [
            Seen::Swapped(15),
            Seen::Waited(15),
            Seen::Swapped(15),
            Seen::Waited(15)
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_new_session_answers_nothing_applied_until_its_own_state_is() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::new());
    let mut first = session(&seat, &fake);
    first.send(state(E, 15)).await;
    first.ack().await;
    assert_eq!(first.ack().await, ack(E, 15, Applied::Through(15)));
    let mut second = session(&seat, &fake);
    assert_eq!(first.ended().await, StandingEnd::Displaced);
    assert_eq!(second.exchange(beat()).await, ack(E, 15, Applied::Nothing));
}

#[tokio::test(start_paused = true)]
async fn an_apply_in_hand_when_its_session_is_displaced_does_not_make_the_same_generation_taken() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::holding());
    let mut first = session(&seat, &fake);
    assert_eq!(
        first.exchange(state(E, 5)).await,
        ack(E, 5, Applied::Nothing)
    );
    settle().await;
    let mut second = session(&seat, &fake);
    assert_eq!(first.ended().await, StandingEnd::Displaced);
    assert_eq!(
        second.exchange(other_state(E, 5)).await,
        ack(E, 5, Applied::Nothing)
    );
    fake.release_apply();
    assert_eq!(second.ack().await, ack(E, 5, Applied::Through(5)));
    assert_eq!(*fake.holding.lock().unwrap(), [Resource::Site]);
    assert_eq!(
        fake.log(),
        [Seen::Swapped(5), Seen::Swapped(5), Seen::Waited(5)]
    );
}

#[tokio::test(start_paused = true)]
async fn a_frame_split_across_an_applys_completion_is_read_whole() {
    let (seat, fake) = (Arc::new(Seat::new()), Fake::holding());
    let mut k = session(&seat, &fake);
    assert_eq!(k.exchange(state(E, 1)).await, ack(E, 1, Applied::Nothing));
    let frame = encode_frame(&state(E, 2)).unwrap();
    let (head, tail) = frame.split_at(frame.len() / 2);
    k.io.write_all(head).await.unwrap();
    settle().await;
    fake.release_apply();
    assert_eq!(k.ack().await, ack(E, 1, Applied::Through(1)));
    k.io.write_all(tail).await.unwrap();
    assert_eq!(k.ack().await, ack(E, 2, Applied::Through(1)));
    fake.release_apply();
    assert_eq!(k.ack().await, ack(E, 2, Applied::Through(2)));
    assert!(!fake.log().contains(&Seen::StoppedAll));
}

fn scope(task: TaskId, run: u64) -> WorkScope {
    WorkScope {
        uid: 1000,
        agent: Some("hobi".into()),
        task: Some(TaskRun { task, run }),
    }
}

fn task(task: TaskId, run: u64) -> Resource {
    Resource::Task(TaskRun { task, run })
}

#[test]
fn a_task_entry_that_leaves_the_state_still_refuses_its_run_and_cuts_nothing() {
    let mut set = StopSet::new();
    set.replace(vec![task(T, 3)]);
    assert_eq!(set.cutting(&scope(T, 3)), Some(ResourceKind::Task));
    assert_eq!(set.refusing(&scope(T, 3)), Some(ResourceKind::Task));
    set.replace(vec![]);
    assert_eq!(set.cutting(&scope(T, 3)), None);
    assert_eq!(set.refusing(&scope(T, 3)), Some(ResourceKind::Task));
    let untasked = WorkScope {
        task: None,
        ..scope(T, 3)
    };
    assert_eq!(set.refusing(&untasked), None);
    assert_eq!(set.refusing(&scope(TaskId([8; 16]), 3)), None);
}

#[test]
fn a_kept_entry_refuses_its_run_and_every_earlier_one_and_not_the_resumed_run() {
    let mut set = StopSet::new();
    set.replace(vec![task(T, 3)]);
    set.replace(vec![]);
    for (run, refused) in [(0, true), (2, true), (3, true), (4, false)] {
        assert_eq!(set.refusing(&scope(T, run)).is_some(), refused, "run {run}");
    }
    set.replace(vec![task(T, 5)]);
    set.replace(vec![]);
    for (run, refused) in [(3, true), (5, true), (6, false)] {
        assert_eq!(set.refusing(&scope(T, run)).is_some(), refused, "run {run}");
    }
    assert_eq!(set.kept.len(), 1);
    set.replace(vec![task(T, 2)]);
    set.replace(vec![]);
    assert_eq!(set.kept[&T].run, 5);

    set.replace(vec![task(T, 5)]);
    assert!(set.kept.is_empty() && set.order.is_empty());
    assert_eq!(set.cutting(&scope(T, 5)), Some(ResourceKind::Task));
    set.replace(vec![task(T, 7)]);
    assert!(set.kept.is_empty());
    set.replace(vec![]);
    assert_eq!(set.kept.len(), 1);
    assert_eq!(set.refusing(&scope(T, 7)), Some(ResourceKind::Task));
    assert_eq!(set.refusing(&scope(T, 8)), None);
}

#[test]
fn an_agent_user_or_site_entry_that_leaves_is_not_kept() {
    let mut set = StopSet::new();
    let person = WorkScope {
        uid: 1000,
        agent: None,
        task: None,
    };
    for entry in [
        Resource::Agent("hobi".into()),
        Resource::User(1000),
        Resource::Site,
    ] {
        set.replace(vec![entry.clone()]);
        assert!(set.refusing(&scope(T, 1)).is_some(), "{entry:?}");
        set.replace(vec![]);
        assert_eq!(set.refusing(&scope(T, 1)), None, "{entry:?}");
        assert_eq!(set.refusing(&person), None, "{entry:?}");
        assert!(set.kept.is_empty());
    }
    set.replace(vec![Resource::Agent("hobi".into())]);
    set.replace(vec![task(T, 1)]);
    set.replace(vec![]);
    assert_eq!(set.refusing(&scope(T, 1)), Some(ResourceKind::Task));
    assert_eq!(set.refusing(&scope(T, 2)), None);
}

#[test]
fn past_its_bound_the_oldest_kept_entry_is_forgotten() {
    let id = |n: usize| {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(n as u64).to_be_bytes());
        TaskId(b)
    };
    let mut set = StopSet::new();
    set.replace((0..=MEMBER_STOPPED_MAX).map(|n| task(id(n), 1)).collect());
    set.replace(vec![]);
    assert_eq!(set.kept.len(), MEMBER_STOPPED_MAX);
    assert_eq!(set.order.len(), MEMBER_STOPPED_MAX);
    assert_eq!(set.refusing(&scope(id(0), 1)), None);
    for n in [1, MEMBER_STOPPED_MAX / 2, MEMBER_STOPPED_MAX] {
        assert_eq!(
            set.refusing(&scope(id(n), 1)),
            Some(ResourceKind::Task),
            "{n}"
        );
    }
    set.replace(vec![task(id(1), 1)]);
    set.replace(vec![]);
    set.replace(vec![task(id(MEMBER_STOPPED_MAX + 1), 1)]);
    set.replace(vec![]);
    assert_eq!(set.kept.len(), MEMBER_STOPPED_MAX);
    assert_eq!(set.refusing(&scope(id(2), 1)), None);
    assert_eq!(set.refusing(&scope(id(1), 1)), Some(ResourceKind::Task));
    assert_eq!(set.refusing(&scope(id(3), 1)), Some(ResourceKind::Task));

    let staying = id(MEMBER_STOPPED_MAX + 2);
    for in_force in [task(staying, 1), task(staying, 1), task(staying, 2)] {
        set.replace(vec![in_force]);
        assert_eq!(set.kept.len(), MEMBER_STOPPED_MAX);
        assert_eq!(set.refusing(&scope(id(3), 1)), Some(ResourceKind::Task));
    }
}

#[test]
fn a_kept_entry_survives_a_state_of_a_new_epoch() {
    let mut set = StopSet::new();
    set.replace(vec![task(T, 3), Resource::User(7)]);
    set.replace(vec![Resource::Agent("rubi".into())]);
    set.replace(vec![Resource::User(9)]);
    assert_eq!(set.refusing(&scope(T, 3)), Some(ResourceKind::Task));
    assert_eq!(set.cutting(&scope(T, 3)), None);
}

#[test]
fn stop_everything_cuts_and_refuses_all_work_until_the_next_replace() {
    let person = WorkScope {
        uid: 1000,
        agent: None,
        task: None,
    };
    let mut set = StopSet::new();
    set.replace(vec![task(T, 3)]);
    set.stop_everything();
    for s in [scope(T, 4), scope(TaskId([8; 16]), 1), person.clone()] {
        assert_eq!(set.cutting(&s), Some(ResourceKind::Site), "{s:?}");
        assert_eq!(set.refusing(&s), Some(ResourceKind::Site), "{s:?}");
    }
    set.replace(vec![]);
    assert_eq!(set.cutting(&scope(T, 4)), None);
    assert_eq!(set.refusing(&scope(T, 4)), None);
    assert_eq!(set.refusing(&person), None);
    assert_eq!(set.refusing(&scope(T, 3)), Some(ResourceKind::Task));
}

#[test]
fn an_entry_in_force_is_named_before_a_kept_one() {
    let mut set = StopSet::new();
    set.replace(vec![task(T, 3)]);
    set.replace(vec![Resource::Agent("hobi".into())]);
    assert_eq!(set.refusing(&scope(T, 3)), Some(ResourceKind::Agent));
    assert_eq!(set.cutting(&scope(T, 3)), Some(ResourceKind::Agent));
}
