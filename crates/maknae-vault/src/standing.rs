//! A member's end of the standing control session (#875): it applies the kernel's stop state
//! beside the read loop and answers what it has read and applied.
use crate::framed::write_framed;
use crate::graph_hold::{Checked, GraphHold};
use crate::{Crl, CrlParts, GraphParts};
use maknae_proto::desired::{
    Ack, Applied, ApplyFailure, CrlPart, GraphReport, Resource, ResourceKind, StandingDown,
    StandingUp, State, TaskRun, WorkScope, APPLY_WITHIN, CONTROL_MISSED_MAX, MEMBER_STOPPED_MAX,
};
use maknae_proto::launch_wire::{decode_frame, frame_len};
use maknae_proto::{TaskId, CONTROL_POLL_EVERY};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::{watch, OwnedMutexGuard};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::Zeroizing;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The kernel beats every `CONTROL_POLL_EVERY`; this much silence ends the session.
const QUIET_MAX: Duration = CONTROL_POLL_EVERY.saturating_mul(CONTROL_MISSED_MAX);
/// The longest an apply or a stop waits for the one before it to let go.
const ACT_WAIT: Duration = APPLY_WITHIN.saturating_mul(2);

/// A member's hold on what the kernel tells it to stop.
pub trait Apply: Send + Sync {
    /// Swaps the stop state and tells the work it covers to stop before the future's first await,
    /// then waits for that work to end. A future dropped or out of time has still swapped.
    fn apply(&self, state: State<Resource>) -> BoxFuture<'_, Result<(), ApplyFailure>>;
    /// Nothing the applied state covers still runs, answered from memory.
    fn settled(&self) -> bool;
    /// Tells every unit of work to stop before the future's first await, then waits for them; a
    /// future dropped or out of time has still told them. No new work is admitted until the next
    /// `apply` ([`StopSet::stop_everything`]).
    fn stop_everything(&self) -> BoxFuture<'_, ()>;
    /// The task runs of the covered work that has not ended, sorted and without repeats; work
    /// with no task adds none.
    fn running(&self) -> Vec<TaskRun>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandingEnd {
    Displaced,
    Closed,
    Undecodable,
    Stalled,
}

/// A member's one standing session: a newer session displaces the older, and the epoch and the
/// highest generation read outlast both.
pub struct Seat {
    held: Arc<Mutex<Held>>,
    turn: watch::Sender<u64>,
    acting: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Debug)]
struct Held {
    turn: u64,
    epoch: u64,
    received: u64,
    done: Option<u64>,
    applied: Applied,
    /// A stop everything not yet run: whoever next holds `acting` runs it first.
    owed_stop: bool,
}

impl Held {
    /// The run after the one the last still-running answer named, wrapping.
    fn next_named(&self, running: &[TaskRun]) -> Option<TaskRun> {
        let last = match self.applied {
            Applied::Failed {
                code: ApplyFailure::StillRunning,
                task,
                ..
            } => task,
            Applied::Failed {
                code: ApplyFailure::Undecodable,
                ..
            }
            | Applied::Nothing
            | Applied::Through(_) => None,
        };
        let after = running
            .iter()
            .filter(|r| last.is_some_and(|l| **r > l))
            .min();
        after.or_else(|| running.iter().min()).copied()
    }
}

impl Default for Seat {
    fn default() -> Self {
        Self::new()
    }
}

impl Seat {
    pub fn new() -> Self {
        Self {
            held: Arc::new(Mutex::new(Held {
                turn: 0,
                epoch: 0,
                received: 0,
                done: None,
                applied: Applied::Nothing,
                owed_stop: false,
            })),
            turn: watch::Sender::new(0),
            acting: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        lock(&self.held)
    }

    /// A new session forgets what was finished and a success it reported, so its first state is
    /// applied whole; a failure stays until a state replaces it.
    fn take(&self) -> u64 {
        let mut held = self.held();
        held.done = None;
        if let Applied::Through(_) = held.applied {
            held.applied = Applied::Nothing;
        }
        held.turn = held.turn.wrapping_add(1);
        self.turn.send_replace(held.turn);
        held.turn
    }

    /// `None` once another session has taken the seat.
    fn current(&self, id: u64) -> Option<MutexGuard<'_, Held>> {
        let held = self.held();
        (held.turn == id).then_some(held)
    }

    /// The answer, and whether the state is applied: a new epoch's whole, otherwise only a
    /// generation above every one finished or in hand.
    fn read_state(
        &self,
        id: u64,
        state: &State<Resource>,
        in_hand: Option<(u64, u64)>,
    ) -> Option<(Ack, bool)> {
        let mut held = self.current(id)?;
        let fresh = state.epoch != held.epoch;
        let above = |seen: Option<u64>| seen.is_none_or(|g| state.generation > g);
        let in_hand = in_hand.and_then(|(epoch, g)| (epoch == state.epoch).then_some(g));
        let take = fresh || (above(held.done) && above(in_hand));
        if fresh {
            held.epoch = state.epoch;
            held.done = None;
            held.applied = Applied::Nothing;
        }
        held.received = held.received.max(state.generation);
        Some((answer(&held), take))
    }

    fn finished(
        &self,
        id: u64,
        generation: u64,
        result: Result<(), ApplyFailure>,
        running: &[TaskRun],
    ) -> Option<Ack> {
        let mut held = self.current(id)?;
        held.done = Some(generation);
        held.applied = match result {
            Ok(()) => Applied::Through(generation),
            Err(ApplyFailure::StillRunning) => Applied::Failed {
                generation,
                code: ApplyFailure::StillRunning,
                task: held.next_named(running),
            },
            Err(ApplyFailure::Undecodable) => Applied::Failed {
                generation,
                code: ApplyFailure::Undecodable,
                task: None,
            },
        };
        Some(answer(&held))
    }

    fn still_running(&self, id: u64) -> Option<Option<u64>> {
        Some(still_running_at(self.current(id)?.applied))
    }

    fn settled(&self, id: u64, generation: u64) -> Option<Ack> {
        let mut held = self.current(id)?;
        if still_running_at(held.applied) == Some(generation) {
            held.applied = Applied::Through(generation);
        }
        Some(answer(&held))
    }

    fn name_next(&self, id: u64, generation: u64, running: &[TaskRun]) -> Option<Ack> {
        let mut held = self.current(id)?;
        if still_running_at(held.applied) == Some(generation) {
            held.applied = Applied::Failed {
                generation,
                code: ApplyFailure::StillRunning,
                task: held.next_named(running),
            };
        }
        Some(answer(&held))
    }

    fn answer(&self, id: u64) -> Option<Ack> {
        self.current(id).map(|held| answer(&held))
    }

    /// Forgets the epoch and what was applied, so the next state is applied whole, owes the stop,
    /// and takes the member for it if no one holds it.
    fn undecodable(
        &self,
        id: u64,
    ) -> Option<(Ack, Result<OwnedMutexGuard<()>, tokio::sync::TryLockError>)> {
        let mut held = self.current(id)?;
        held.epoch = 0;
        held.done = None;
        held.applied = Applied::Failed {
            generation: held.received,
            code: ApplyFailure::Undecodable,
            task: None,
        };
        held.owed_stop = true;
        let acting = self.acting.clone().try_lock_owned();
        Some((answer(&held), acting))
    }
}

fn still_running_at(applied: Applied) -> Option<u64> {
    match applied {
        Applied::Failed {
            generation,
            code: ApplyFailure::StillRunning,
            ..
        } => Some(generation),
        Applied::Failed {
            code: ApplyFailure::Undecodable,
            ..
        }
        | Applied::Nothing
        | Applied::Through(_) => None,
    }
}

// Every write under the lock is a plain field store, so a panicking holder leaves it whole.
fn lock(held: &Mutex<Held>) -> MutexGuard<'_, Held> {
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

fn take_owed(held: &Mutex<Held>) -> bool {
    std::mem::take(&mut lock(held).owed_stop)
}

/// Runs the owed stop; the caller holds `acting`, except past `ACT_WAIT`. A stop owed after the
/// take is run by its own stopper, which waits for `acting`.
async fn run_owed(held: &Mutex<Held>, apply: &dyn Apply) {
    if take_owed(held) {
        let _ = timeout(APPLY_WITHIN, apply.stop_everything()).await;
    }
}

fn answer(held: &Held) -> Ack {
    Ack {
        epoch: held.epoch,
        received: held.received,
        applied: held.applied,
    }
}

enum Read {
    Frame(StandingDown),
    Undecodable,
    Closed,
    Quiet,
}

async fn read_down<R: AsyncRead + Unpin>(r: &mut R) -> Read {
    let mut prefix = [0u8; 4];
    if r.read_exact(&mut prefix).await.is_err() {
        return Read::Closed;
    }
    let Ok(len) = frame_len::<StandingDown>(prefix) else {
        return Read::Undecodable;
    };
    let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    if r.read_exact(&mut frame[4..]).await.is_err() {
        return Read::Closed;
    }
    match decode_frame::<StandingDown>(&frame) {
        Ok(down) => Read::Frame(down),
        Err(_) => Read::Undecodable,
    }
}

async fn read_one<R: AsyncRead + Unpin>(mut r: R) -> (R, Read) {
    let read = timeout(QUIET_MAX, read_down(&mut r))
        .await
        .unwrap_or(Read::Quiet);
    (r, read)
}

enum Wrote {
    Done,
    Closed,
    Stalled,
}

async fn write_one<W: AsyncWrite + Unpin>(
    mut w: W,
    up: StandingUp,
    within: Duration,
) -> (W, Wrote) {
    let wrote = match timeout(within, write_framed(&mut w, &up)).await {
        Ok(Ok(())) => Wrote::Done,
        Ok(Err(_)) => Wrote::Closed,
        Err(_) => Wrote::Stalled,
    };
    (w, wrote)
}

enum Outcome {
    Done(u64, Result<(), ApplyFailure>),
    Displaced,
    Blocked,
}

/// Waits for the stop or apply before it to let go of the member and runs an owed stop, so
/// neither lands on a later state.
async fn applying(seat: &Seat, id: u64, apply: &dyn Apply, state: State<Resource>) -> Outcome {
    let Ok(_acting) = timeout(ACT_WAIT, seat.acting.lock()).await else {
        return Outcome::Blocked;
    };
    run_owed(&seat.held, apply).await;
    if seat.current(id).is_none() {
        return Outcome::Displaced;
    }
    let generation = state.generation;
    let result = timeout(APPLY_WITHIN, apply.apply(state))
        .await
        .unwrap_or(Err(ApplyFailure::StillRunning));
    Outcome::Done(generation, result)
}

async fn displaced(turn: &mut watch::Receiver<u64>, id: u64) {
    let _ = turn.wait_for(|now| *now != id).await;
}

async fn poll_some<F: Future + Unpin>(slot: &mut Option<F>) -> F::Output {
    match slot.as_mut() {
        Some(f) => f.await,
        None => std::future::pending().await,
    }
}

enum Event<R, W> {
    Wrote(W, Wrote),
    Finished(Outcome),
    Read(R, Read),
    Checked(Result<Checked, tokio::task::JoinError>),
}

/// Gathers `part` and installs the whole list into `crl`; why a list that cannot be gathered or
/// installed is dropped, once, at its last part. The list held stays.
pub fn take_part(parts: &mut CrlParts, crl: &Crl, part: &CrlPart) -> Option<String> {
    match parts.push(part.index, part.last, &part.bytes.0) {
        Some(list) => crl.install(&list).err().map(|e| e.to_string()),
        None if part.last => Some("its parts did not arrive in order or within its cap".into()),
        None => None,
    }
}

/// Gathers `part` into `parts`: the whole at its last part, or why a graph that cannot be
/// gathered is dropped, once, at its last part.
fn gather_graph(parts: &mut GraphParts, part: &CrlPart) -> Result<Option<Vec<u8>>, &'static str> {
    match parts.push(part.index, part.last, &part.bytes.0) {
        Some(whole) => Ok(Some(whole)),
        None if part.last => Err("its parts did not arrive in order or within its cap"),
        None => Ok(None),
    }
}

/// Serves one standing session on `seat` until it is displaced, closed, stalled or sent a frame
/// it cannot read. The revocation list it is sent is installed into `crl`, and the policy graph
/// into `graph`, whose report is sent whenever it changes and no acknowledgement is due. Each
/// write is bounded by `io_within`.
pub async fn serve_standing<S>(
    stream: S,
    seat: &Seat,
    apply: Arc<dyn Apply>,
    crl: &Crl,
    graph: &Arc<GraphHold>,
    io_within: Duration,
) -> StandingEnd
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let id = seat.take();
    let mut turn = seat.turn.subscribe();
    let (reader, writer) = tokio::io::split(stream);
    let mut reading = Box::pin(read_one(reader));
    let mut idle = Some(writer);
    let mut writing = None;
    let mut queued: Option<Ack> = None;
    let mut pending: Option<BoxFuture<'_, Outcome>> = None;
    let mut in_hand: Option<(u64, u64)> = None;
    let mut parts = CrlParts::default();
    let mut graph_parts = GraphParts::default();
    let mut checking: Option<JoinHandle<Checked>> = None;
    let mut reported = GraphReport::default();
    loop {
        if let Some(w) = idle.take() {
            let up = match queued.take() {
                Some(ack) => Some(StandingUp::Ack(ack)),
                None => {
                    let report = graph.report();
                    (report != reported).then(|| {
                        reported = report;
                        StandingUp::Graph(report)
                    })
                }
            };
            match up {
                Some(up) => writing = Some(Box::pin(write_one(w, up, io_within))),
                None => idle = Some(w),
            }
        }
        let event = tokio::select! {
            biased;
            () = displaced(&mut turn, id) => return StandingEnd::Displaced,
            (w, wrote) = poll_some(&mut writing) => Event::Wrote(w, wrote),
            outcome = poll_some(&mut pending) => Event::Finished(outcome),
            (r, read) = &mut reading => Event::Read(r, read),
            joined = poll_some(&mut checking) => Event::Checked(joined),
        };
        match event {
            Event::Wrote(w, Wrote::Done) => {
                writing = None;
                idle = Some(w);
            }
            Event::Wrote(_, Wrote::Closed) => return StandingEnd::Closed,
            Event::Wrote(_, Wrote::Stalled) => return StandingEnd::Stalled,
            Event::Checked(joined) => {
                checking = None;
                let checked = joined.unwrap_or(Err((None, "its check did not finish")));
                if let Some(why) = graph.take(checked) {
                    eprintln!(
                        "maknae-vault: the kernel's policy graph was dropped ({why}); the graph \
                         held stays"
                    );
                }
            }
            Event::Finished(outcome) => {
                pending = None;
                in_hand = None;
                let ack = match outcome {
                    Outcome::Done(generation, result) => {
                        let running = match result {
                            Err(ApplyFailure::StillRunning) => apply.running(),
                            Ok(()) | Err(ApplyFailure::Undecodable) => Vec::new(),
                        };
                        seat.finished(id, generation, result, &running)
                    }
                    Outcome::Displaced => None,
                    Outcome::Blocked => return StandingEnd::Stalled,
                };
                let Some(ack) = ack else {
                    return StandingEnd::Displaced;
                };
                queued = Some(ack);
            }
            Event::Read(r, read) => {
                reading = Box::pin(read_one(r));
                let ack = match read {
                    Read::Closed => return StandingEnd::Closed,
                    Read::Quiet => return StandingEnd::Stalled,
                    Read::Undecodable => {
                        drop(pending.take());
                        let (writing, idle) = (writing.take(), idle.take());
                        return stop_everything(
                            seat, id, &apply, &mut turn, writing, idle, io_within,
                        )
                        .await;
                    }
                    Read::Frame(StandingDown::State(state)) => {
                        let Some((ack, take)) = seat.read_state(id, &state, in_hand) else {
                            return StandingEnd::Displaced;
                        };
                        if take {
                            in_hand = Some((state.epoch, state.generation));
                            pending = Some(Box::pin(applying(seat, id, &*apply, state)));
                        }
                        Some(ack)
                    }
                    Read::Frame(StandingDown::CrlPart(part)) => {
                        if let Some(why) = take_part(&mut parts, crl, &part) {
                            eprintln!(
                                "maknae-vault: the kernel's revocation list was dropped ({why}); \
                                 the list held stays"
                            );
                        }
                        continue;
                    }
                    Read::Frame(StandingDown::GraphPart(part)) => {
                        if part.index == 0 {
                            checking = None;
                        }
                        match gather_graph(&mut graph_parts, &part) {
                            Ok(Some(whole)) => {
                                let graph = Arc::clone(graph);
                                checking =
                                    Some(tokio::task::spawn_blocking(move || graph.check(&whole)));
                            }
                            Ok(None) => {}
                            Err(why) => eprintln!(
                                "maknae-vault: the kernel's policy graph was dropped ({why}); the \
                                 graph held stays"
                            ),
                        }
                        continue;
                    }
                    Read::Frame(StandingDown::Beat { graph: named, .. }) => {
                        graph.named(named);
                        let running = match in_hand {
                            Some(_) => Some(None),
                            None => seat.still_running(id),
                        };
                        match running {
                            None => None,
                            Some(None) => seat.answer(id),
                            Some(Some(generation)) => match apply.settled() {
                                true => seat.settled(id, generation),
                                false => seat.name_next(id, generation, &apply.running()),
                            },
                        }
                    }
                };
                let Some(ack) = ack else {
                    return StandingEnd::Displaced;
                };
                queued = Some(ack);
            }
        }
    }
}

/// The stop is owed under the seat's lock: this session's own task runs it, which displacement
/// does not cancel, or whoever holds the member first runs it before any apply. Past `ACT_WAIT`
/// without the member, the task runs it anyway.
async fn stop_everything<F, W>(
    seat: &Seat,
    id: u64,
    apply: &Arc<dyn Apply>,
    turn: &mut watch::Receiver<u64>,
    writing: Option<Pin<Box<F>>>,
    idle: Option<W>,
    io_within: Duration,
) -> StandingEnd
where
    F: Future<Output = (W, Wrote)>,
    W: AsyncWrite + Unpin,
{
    let Some((failed, acting)) = seat.undecodable(id) else {
        return StandingEnd::Displaced;
    };
    let stopper = apply.clone();
    let waiting = seat.acting.clone();
    let held = seat.held.clone();
    let stopping = tokio::spawn(async move {
        let _acting = match acting {
            Ok(guard) => Some(guard),
            Err(_) => timeout(ACT_WAIT, waiting.lock_owned()).await.ok(),
        };
        run_owed(&held, &*stopper).await;
    });
    tokio::select! {
        biased;
        () = displaced(turn, id) => return StandingEnd::Displaced,
        _ = stopping => {}
    }
    let w = match (writing, idle) {
        (Some(f), _) => match f.await {
            (w, Wrote::Done) => w,
            (_, Wrote::Closed | Wrote::Stalled) => return StandingEnd::Undecodable,
        },
        (None, Some(w)) => w,
        (None, None) => return StandingEnd::Undecodable,
    };
    let _ = write_one(w, StandingUp::Ack(failed), io_within).await;
    StandingEnd::Undecodable
}

/// A member's stop state: the entries in force, and the most recent [`MEMBER_STOPPED_MAX`] task
/// entries that have left it. A task run that left never works again, so keeping it is safe.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StopSet {
    everything: bool,
    in_force: Vec<Resource>,
    kept: BTreeMap<TaskId, Kept>,
    order: BTreeMap<u64, TaskId>,
    next: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Kept {
    run: u64,
    at: u64,
}

impl StopSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Puts `stopped` in force and lifts [`Self::stop_everything`]; a task entry that leaves it is
    /// kept, and nothing else is.
    pub fn replace(&mut self, stopped: Vec<Resource>) {
        self.everything = false;
        let mut highest = BTreeMap::new();
        for entry in &stopped {
            if let Resource::Task(t) = entry {
                let run = highest.entry(t.task).or_insert(t.run);
                *run = (*run).max(t.run);
            }
        }
        for entry in std::mem::replace(&mut self.in_force, stopped) {
            match entry {
                Resource::Task(t) => {
                    if highest.get(&t.task).is_none_or(|&run| run < t.run) {
                        self.keep(t);
                    }
                }
                Resource::Agent(_)
                | Resource::User(_)
                | Resource::UserWork { .. }
                | Resource::Site => {}
            }
        }
        for (task, run) in highest {
            if self.kept.get(&task).is_some_and(|k| k.run <= run) {
                self.forget(task);
            }
        }
    }

    fn keep(&mut self, t: TaskRun) {
        let run = self.kept.get(&t.task).map_or(t.run, |k| k.run.max(t.run));
        self.forget(t.task);
        let at = self.next;
        self.next = self.next.wrapping_add(1);
        self.kept.insert(t.task, Kept { run, at });
        self.order.insert(at, t.task);
        while self.kept.len() > MEMBER_STOPPED_MAX {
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

    /// Cuts and refuses every unit of work, as `Site`, until the next [`Self::replace`].
    pub fn stop_everything(&mut self) {
        self.everything = true;
    }

    /// What running work is cut by: everything after a stop of everything, else the entries in force.
    pub fn cutting(&self, scope: &WorkScope) -> Option<ResourceKind> {
        match self.everything {
            true => Some(ResourceKind::Site),
            false => scope.covering(&self.in_force),
        }
    }

    /// What new work is refused by: an entry in force, or a kept task entry.
    pub fn refusing(&self, scope: &WorkScope) -> Option<ResourceKind> {
        self.cutting(scope).or_else(|| {
            let task = scope.task?.task;
            let kept = self.kept.get(&task)?;
            scope.covering(&[Resource::Task(TaskRun {
                task,
                run: kept.run,
            })])
        })
    }
}

#[cfg(test)]
mod tests;
