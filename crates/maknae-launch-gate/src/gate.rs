//! The gate: it verifies the kernel's signature, refuses a replayed or expired launch, checks the
//! uid, the credential frame and the workspace descriptor, bounds the launches running at once,
//! and cuts by launcher, by the dead-man rule, by the kernel's `Stop` and at each launch's
//! deadline. The seen ids persist across restarts.
use crate::records::{self, FileState, Seen, StateDir, Unpublished};
use crate::{delivery_slot, LaunchExit, LaunchInputs, MAX_CONCURRENT_LAUNCHES};
use maknae_io::credential::{CredentialSlot, LaunchCredentials};
use maknae_io::IoError;
use maknae_proto::desired::{
    ApplyFailure, Resource, State as StopState, TaskRun, WorkScope, APPLY_WITHIN,
};
use maknae_proto::launch::{
    CREDENTIAL_DELIVERY, DEADLINE, FILES_PATH, FILES_SHA256, IMAGE_CREDENTIAL,
    IMAGE_CREDENTIAL_DELIVERY, INVOCATION_ID, ISSUED, NETWORK_VIA, PULL, SINCE, STDIN_SHA256,
    SUBJECT_UID, VIA_PROXY, WORKSPACE_DEV, WORKSPACE_INO, WORKSPACE_ROOT,
};
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{
    is_identity_hex, InvocationId, LaunchSeq, LauncherId, TaskId, WireAttr, WireObligation,
};
use maknae_vault::launch_sig::{verify_launch, LaunchSignatureError};
use maknae_vault::standing::{Apply, BoxFuture, StopSet};
use maknae_vault::ControlTrust;
use std::collections::BTreeMap;
use std::future::Future;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::watch;

/// Unix milliseconds, or `None` when the clock cannot be read.
pub type Clock = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    BadSignature(LaunchSignatureError),
    Replayed,
    Expired,
    Issued,
    Seen,
    Frame,
    Credentials,
    NotMine,
    WorkspaceMismatch,
    Inputs,
    UnknownLauncher,
    Clock,
    Full,
    Busy,
    Stopped,
}

impl Refusal {
    /// The code a refusal travels as.
    pub fn code(self) -> LaunchRefusalCode {
        match self {
            Refusal::BadSignature(_) => LaunchRefusalCode::BadSignature,
            Refusal::Replayed => LaunchRefusalCode::Replayed,
            Refusal::Expired => LaunchRefusalCode::Expired,
            Refusal::Issued => LaunchRefusalCode::Issued,
            Refusal::Seen => LaunchRefusalCode::Seen,
            Refusal::Frame => LaunchRefusalCode::Frame,
            Refusal::Credentials => LaunchRefusalCode::Credentials,
            Refusal::NotMine => LaunchRefusalCode::NotMine,
            Refusal::WorkspaceMismatch => LaunchRefusalCode::WorkspaceMismatch,
            Refusal::Inputs => LaunchRefusalCode::Inputs,
            Refusal::UnknownLauncher => LaunchRefusalCode::UnknownLauncher,
            Refusal::Clock => LaunchRefusalCode::Clock,
            Refusal::Full => LaunchRefusalCode::Full,
            Refusal::Busy => LaunchRefusalCode::Busy,
            Refusal::Stopped => LaunchRefusalCode::Stopped,
        }
    }
}

#[derive(Debug)]
pub enum GateError {
    StateDir(IoError),
    StateFile(IoError),
    Held(std::path::PathBuf),
}

const ORDERED: LauncherId = LauncherId([0; 16]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    Stopped,
    Deadline,
    /// The kernel's stop state or its `RunUp::Cut`: killed at once, with no grace, and it
    /// overrides an ordinary cut already ending the launch.
    Isolated,
}

/// Resolves once the launch is cut; a launch cut at admission is cut already.
#[derive(Debug, Clone)]
pub struct CutHandle {
    rx: watch::Receiver<Option<Cut>>,
}

impl CutHandle {
    /// A launch the gate no longer tracks reads as stopped.
    pub fn wait(&self) -> impl Future<Output = Cut> + Send + 'static {
        let mut rx = self.rx.clone();
        async move {
            match rx.wait_for(Option::is_some).await {
                Ok(cut) => (*cut).unwrap_or(Cut::Stopped),
                Err(_) => Cut::Stopped,
            }
        }
    }

    pub fn now(&self) -> Option<Cut> {
        *self.rx.borrow()
    }

    /// Resolves once the launch is [`Cut::Isolated`]; never for one the gate no longer tracks.
    pub fn isolated(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut rx = self.rx.clone();
        async move {
            if rx
                .wait_for(|cut| *cut == Some(Cut::Isolated))
                .await
                .is_err()
            {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Each launch holding one of the gate's [`MAX_CONCURRENT_LAUNCHES`] places, with its `since`.
type Places = watch::Sender<BTreeMap<InvocationId, u64>>;

/// Holds one of the gate's places until it is dropped.
#[derive(Debug)]
struct Place(Arc<Places>, InvocationId);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.send_modify(|held| {
            held.remove(&self.1);
        });
    }
}

/// A launch that runs holds its place in the gate's count until this is dropped, whether or not
/// it was cut; a launch cut at admission holds none.
#[derive(Debug)]
pub struct Admitted {
    pub invocation: InvocationId,
    pub deadline_ms: u64,
    pub cut: CutHandle,
    _place: Option<Place>,
}

/// A launch the gate has counted, before any of its frames is read.
#[derive(Debug)]
pub struct Registration {
    launcher: LauncherId,
    seq: u64,
}

struct Running {
    launcher: LauncherId,
    seq: u64,
    #[cfg(any(test, feature = "test-support"))]
    task: Option<TaskId>,
    deadline: u64,
    since: u64,
    cut: watch::Sender<Option<Cut>>,
}

#[derive(Default)]
struct LauncherState {
    cutoff_all: u64,
    dropped: bool,
}

#[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
#[derive(Debug, Clone, Default)]
pub struct Observations {
    pub refusals: Vec<Refusal>,
    pub launches: Vec<WireObligation>,
    pub exits: Vec<(InvocationId, LaunchExit)>,
    pub running: Vec<(InvocationId, Option<TaskId>)>,
    /// How many `stop_all` calls there were; the dead-man is not one.
    pub stop_calls: usize,
    pub dropped_launchers: usize,
    pub launchers: usize,
}

#[derive(Default)]
struct Journal {
    #[cfg(any(test, feature = "test-support"))]
    seen: Observations,
}

impl Journal {
    fn note(&mut self, f: impl FnOnce(&mut Observations)) {
        #[cfg(any(test, feature = "test-support"))]
        f(&mut self.seen);
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = f;
    }
}

/// The stop state and the launches' cuts; the seen ids are under their own lock, so a stop never
/// waits behind a launch's fsync.
struct State {
    running: BTreeMap<InvocationId, Running>,
    /// Launches already cut and not yet finished, with their `since`, which a [`Cut::Isolated`]
    /// still reaches.
    stopping: BTreeMap<InvocationId, (u64, watch::Sender<Option<Cut>>)>,
    launchers: BTreeMap<LauncherId, LauncherState>,
    stops: StopSet,
    journal: Journal,
}

impl State {
    fn stop_where(&mut self, why: Cut, stop: impl Fn(&InvocationId, &Running) -> bool) {
        self.stopping.retain(|_, (_, cut)| !cut.is_closed());
        let ids: Vec<InvocationId> = self
            .running
            .iter()
            .filter(|(id, r)| stop(id, r))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(r) = self.running.remove(&id) {
                self.journal
                    .note(|o| o.exits.push((id, LaunchExit::Stopped)));
                r.cut.send_replace(Some(why));
                self.stopping.insert(id, (r.since, r.cut));
            }
        }
    }

    /// Cuts each running launch `isolate` names as [`Cut::Isolated`], and moves each one already
    /// ending under an ordinary cut to it.
    fn isolate_where(&mut self, isolate: impl Fn(&InvocationId) -> bool) {
        self.stop_where(Cut::Isolated, |id, _| isolate(id));
        for (_, (_, cut)) in self.stopping.iter().filter(|(id, _)| isolate(id)) {
            cut.send_if_modified(|cut| {
                let ordinary = *cut != Some(Cut::Isolated);
                *cut = Some(Cut::Isolated);
                ordinary
            });
        }
    }

    /// A launcher's `stop_all` cuts each of its launches numbered at or below the stop's
    /// `through`, whichever the helper saw first, and a dropped or pruned launcher cuts all of
    /// them.
    fn cut(&self, reg: &Registration) -> bool {
        self.launchers
            .get(&reg.launcher)
            .is_none_or(|l| reg.seq <= l.cutoff_all)
    }
}

#[cfg(any(test, feature = "test-support"))]
pub struct Pause {
    pub reached: std::sync::mpsc::Receiver<()>,
    pub release: std::sync::mpsc::Sender<()>,
}

#[cfg(any(test, feature = "test-support"))]
struct PauseHook {
    reached: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
struct Hooks {
    pause: Mutex<Option<PauseHook>>,
    persisted: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

pub struct Gate {
    dir: StateDir,
    trust: Arc<ControlTrust>,
    trust_domain: String,
    uid: u32,
    clock: Clock,
    places: Arc<Places>,
    applied: watch::Sender<bool>,
    seen: Mutex<FileState>,
    state: Mutex<State>,
    #[cfg(any(test, feature = "test-support"))]
    hooks: Hooks,
}

/// How long a launch at a person's helper waits for the kernel's first stop state: one connect
/// to the component socket and one reconnect after the shortest backoff.
pub const FIRST_STATE_WITHIN: Duration =
    crate::report::REPORT_IO_TIMEOUT.saturating_add(crate::report::BACKOFF_MIN);

/// What applies the kernel's stop state to a person's helper's gate, which admits nothing until
/// this has applied a first one.
#[derive(Clone)]
pub struct StopFeed(Arc<Gate>);

impl Gate {
    /// A gate whose launches all come from the kernel's orders, which the kernel checks against
    /// its own stops as it sends them. `uid` is the subject uid every obligation must name. The
    /// state directory and its file must be owned by the effective uid and private to it, or the
    /// gate does not open. A missing seen-id file is a first run; one that does not decode
    /// refuses every launch and is never overwritten.
    pub fn open(
        state_dir: &Path,
        trust: Arc<ControlTrust>,
        trust_domain: &str,
        uid: u32,
        clock: Clock,
    ) -> Result<Gate, GateError> {
        Self::opened(state_dir, trust, trust_domain, uid, clock, true)
    }

    /// [`Gate::open`] for a person's helper, which takes launches from the person's own session:
    /// it refuses every launch until its [`StopFeed`] has applied the kernel's first state.
    pub fn open_fed(
        state_dir: &Path,
        trust: Arc<ControlTrust>,
        trust_domain: &str,
        uid: u32,
        clock: Clock,
    ) -> Result<(Arc<Gate>, StopFeed), GateError> {
        let gate = Arc::new(Self::opened(
            state_dir,
            trust,
            trust_domain,
            uid,
            clock,
            false,
        )?);
        Ok((Arc::clone(&gate), StopFeed(gate)))
    }

    fn opened(
        state_dir: &Path,
        trust: Arc<ControlTrust>,
        trust_domain: &str,
        uid: u32,
        clock: Clock,
        applied: bool,
    ) -> Result<Gate, GateError> {
        let dir = StateDir::open(state_dir).map_err(|e| match e {
            IoError::Locked { path } => GateError::Held(path),
            e => GateError::StateDir(e),
        })?;
        let seen = dir.first_run::<Seen>().map_err(GateError::StateFile)?;
        Ok(Gate {
            dir,
            trust,
            trust_domain: trust_domain.to_owned(),
            uid,
            clock,
            places: Arc::new(watch::Sender::new(BTreeMap::new())),
            applied: watch::Sender::new(applied),
            seen: Mutex::new(seen),
            state: Mutex::new(State {
                running: BTreeMap::new(),
                stopping: BTreeMap::new(),
                launchers: BTreeMap::new(),
                stops: StopSet::new(),
                journal: Journal::default(),
            }),
            #[cfg(any(test, feature = "test-support"))]
            hooks: Hooks::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn seen_lock(&self) -> MutexGuard<'_, FileState> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts the launch before any frame of it is read, so a `seq` a stop of its launcher
    /// already covers, or one from a launcher dropped while its frames are in flight, is cut
    /// when it is admitted. A launcher that was dropped registers nothing more.
    pub fn register(&self, launcher: LauncherId, seq: LaunchSeq) -> Result<Registration, Refusal> {
        let mut st = self.lock();
        if st.launchers.get(&launcher).is_some_and(|l| l.dropped) {
            st.journal
                .note(|o| o.refusals.push(Refusal::UnknownLauncher));
            return Err(Refusal::UnknownLauncher);
        }
        st.launchers.entry(launcher).or_default();
        Ok(Registration {
            launcher,
            seq: seq.0,
        })
    }

    /// A launch the kernel ordered itself: no launcher holds it, so its own [`Gate::stop_launch`]
    /// or its deadline cuts it.
    pub fn admit_ordered(
        &self,
        signed: &WireObligation,
        credentials: &LaunchCredentials,
        inputs: &LaunchInputs,
        workspace: Option<&OwnedFd>,
    ) -> Result<Admitted, Refusal> {
        let reg = self.register(ORDERED, LaunchSeq(1))?;
        self.admit(&reg, signed, credentials, inputs, workspace)
    }

    /// Cuts the one launch the kernel's `Stop` names.
    pub fn stop_launch(&self, invocation: InvocationId) {
        self.lock()
            .stop_where(Cut::Stopped, |id, _| *id == invocation);
    }

    /// Cuts the one launch the kernel's stop state covers, or its `RunUp::Cut` names, at once.
    pub fn isolate(&self, invocation: InvocationId) {
        self.lock().isolate_where(|id| *id == invocation);
    }

    /// A registration whose frames could not be read: recorded, and nothing launches.
    pub fn refuse(&self, _: Registration, why: Refusal) {
        self.lock().journal.note(|o| o.refusals.push(why));
    }

    pub fn admit(
        &self,
        reg: &Registration,
        signed: &WireObligation,
        credentials: &LaunchCredentials,
        inputs: &LaunchInputs,
        workspace: Option<&OwnedFd>,
    ) -> Result<Admitted, Refusal> {
        let admitted = self.check(reg, signed, credentials, inputs, workspace);
        if let Err(why) = &admitted {
            let why = *why;
            self.lock().journal.note(|o| o.refusals.push(why));
        }
        admitted
    }

    fn check(
        &self,
        reg: &Registration,
        signed: &WireObligation,
        credentials: &LaunchCredentials,
        inputs: &LaunchInputs,
        workspace: Option<&OwnedFd>,
    ) -> Result<Admitted, Refusal> {
        #[cfg(any(test, feature = "test-support"))]
        self.paused();
        let invocation = invocation_of(signed).ok_or(Refusal::Credentials)?;
        if credentials.invocation() != invocation.0 {
            return Err(Refusal::Credentials);
        }
        let now = (self.clock)().ok_or(Refusal::Clock)?;
        verify_launch(
            &self.trust,
            &self.trust_domain,
            signed,
            Duration::from_millis(now),
        )
        .map_err(Refusal::BadSignature)?;
        if !credentials_match(signed, credentials) {
            return Err(Refusal::Credentials);
        }
        let deadline = signed_int(signed, DEADLINE)
            .and_then(|d| u64::try_from(d).ok())
            .filter(|d| *d > now)
            .ok_or(Refusal::Expired)?;
        signed_int(signed, ISSUED)
            .and_then(|i| u64::try_from(i).ok())
            .filter(|i| {
                deadline
                    .checked_sub(*i)
                    .is_some_and(|span| span <= records::span_ms())
            })
            .ok_or(Refusal::Issued)?;
        let mut seen_file = self.seen_lock();
        let locked = (self.clock)().ok_or(Refusal::Clock)?;
        let mut seen = self.seen(&mut seen_file, locked)?;
        if seen.contains_key(&invocation.0) {
            return Err(Refusal::Replayed);
        }
        let uid = i64::from(self.uid);
        if signed_int(signed, SUBJECT_UID) != Some(uid) {
            return Err(Refusal::NotMine);
        }
        let since = signed_int(signed, SINCE)
            .and_then(|s| u64::try_from(s).ok())
            .unwrap_or(0);
        if signed.params.contains_key(WORKSPACE_ROOT) && !same_directory(signed, workspace) {
            return Err(Refusal::WorkspaceMismatch);
        }
        if !inputs_match(signed, inputs) {
            return Err(Refusal::Inputs);
        }
        let place = {
            let st = self.lock();
            self.not_stopped(&st, since)?;
            match st.cut(reg) {
                true => None,
                false if self.places.borrow().len() >= MAX_CONCURRENT_LAUNCHES => {
                    return Err(Refusal::Busy);
                }
                false => {
                    self.places.send_modify(|held| {
                        held.insert(invocation, since);
                    });
                    Some(Place(Arc::clone(&self.places), invocation))
                }
            }
        };
        seen.insert(invocation.0, deadline);
        match self.dir.publish(&mut seen_file, &seen) {
            Ok(()) => {}
            Err(Unpublished::TooLarge) => return Err(Refusal::Full),
            Err(Unpublished::Failed) => return Err(Refusal::Seen),
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(then) = self
            .hooks
            .persisted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            then();
        }
        drop(seen_file);
        let mut st = self.lock();
        let Some(place) = place.filter(|_| !st.cut(reg)) else {
            st.journal
                .note(|o| o.exits.push((invocation, LaunchExit::Stopped)));
            let (_, rx) = watch::channel(Some(Cut::Stopped));
            return Ok(Admitted {
                invocation,
                deadline_ms: deadline,
                cut: CutHandle { rx },
                _place: None,
            });
        };
        self.not_stopped(&st, since)?;
        match (self.clock)() {
            Some(now) if deadline > now => {}
            Some(_) => return Err(Refusal::Expired),
            None => return Err(Refusal::Clock),
        }
        st.journal.note(|o| o.launches.push(signed.clone()));
        let (tx, rx) = watch::channel(None);
        st.running.insert(
            invocation,
            Running {
                launcher: reg.launcher,
                seq: reg.seq,
                #[cfg(any(test, feature = "test-support"))]
                task: match signed.params.get(maknae_proto::launch::TASK) {
                    Some(WireAttr::Str(t)) => t.parse().ok(),
                    _ => None,
                },
                deadline,
                since,
                cut: tx,
            },
        );
        Ok(Admitted {
            invocation,
            deadline_ms: deadline,
            cut: CutHandle { rx },
            _place: Some(place),
        })
    }

    /// Refuses while no first stop state has been applied, or while one covers this gate's uid;
    /// checked before the seen id is published and again after.
    fn not_stopped(&self, st: &State, since: u64) -> Result<(), Refusal> {
        match !*self.applied.borrow() || st.stops.refusing(&self.scope(since)).is_some() {
            true => Err(Refusal::Stopped),
            false => Ok(()),
        }
    }

    /// The seen ids still inside their deadline. A file gone after start, or one that cannot be
    /// read, refuses this launch and every later one.
    fn seen(&self, file: &mut FileState, now: u64) -> Result<Seen, Refusal> {
        let mut seen: Seen = self.dir.held(file).ok_or(Refusal::Seen)?;
        seen.retain(|_, deadline| *deadline > now);
        Ok(seen)
    }

    /// Stops every launch of `launcher` numbered at or below `through`, and remembers `through`
    /// so such a launch that reaches the gate later is cut too.
    pub fn stop_all(&self, launcher: LauncherId, through: LaunchSeq) {
        let mut st = self.lock();
        st.journal.note(|o| o.stop_calls += 1);
        let l = st.launchers.entry(launcher).or_default();
        l.cutoff_all = l.cutoff_all.max(through.0);
        st.stop_where(Cut::Stopped, |_, r| {
            r.launcher == launcher && r.seq <= through.0
        });
    }

    /// The dead-man: `launcher`'s connection closed, so everything it registered is cut and it
    /// registers nothing more.
    pub fn drop_launcher(&self, launcher: LauncherId) {
        let mut st = self.lock();
        let l = st.launchers.entry(launcher).or_default();
        l.dropped = true;
        l.cutoff_all = u64::MAX;
        st.stop_where(Cut::Stopped, |_, r| r.launcher == launcher);
        st.journal.note(|o| o.dropped_launchers += 1);
    }

    /// Forgets every dropped launcher. Dropping one cut each of its launches, so none has a live
    /// record, and a launch still in flight from it is cut at admission as from a launcher the
    /// gate does not know.
    pub fn prune_dropped(&self) {
        self.lock().launchers.retain(|_, l| !l.dropped);
    }

    /// The launch ended on its own; a launch already cut is left as it was.
    pub fn finished(&self, invocation: InvocationId, exit: LaunchExit) {
        let mut st = self.lock();
        st.stopping.remove(&invocation);
        if st.running.remove(&invocation).is_some() {
            st.journal.note(|o| o.exits.push((invocation, exit)));
        }
    }

    /// What a person's helper runs is the gate's uid, for no agent and no task, stamped at the
    /// obligation's `since`.
    fn scope(&self, since: u64) -> WorkScope {
        WorkScope {
            uid: self.uid,
            agent: None,
            task: None,
            since,
        }
    }

    /// Puts `stopped` in force: every launch it covers is cut and every later one refused until
    /// a state that does not cover them. Answers how many it cut.
    pub fn replace_stops(&self, stopped: Vec<Resource>) -> usize {
        let mut st = self.lock();
        st.stops.replace(stopped);
        self.applied.send_replace(true);
        self.cut_covered(&mut st)
    }

    /// Waits, holding no lock, until a first stop state has been applied or
    /// [`FIRST_STATE_WITHIN`] has passed; a gate still without one refuses the launch.
    pub async fn first_state(&self) {
        let mut applied = self.applied.subscribe();
        let _ =
            tokio::time::timeout(FIRST_STATE_WITHIN, applied.wait_for(|applied| *applied)).await;
    }

    fn cut_covered(&self, st: &mut State) -> usize {
        let covered = |since| st.stops.cutting(&self.scope(since)).is_some();
        let cut = st.running.values().filter(|r| covered(r.since)).count();
        let reached: std::collections::BTreeSet<InvocationId> = st
            .running
            .iter()
            .map(|(id, r)| (id, r.since))
            .chain(st.stopping.iter().map(|(id, (since, _))| (id, *since)))
            .filter(|(_, since)| covered(*since))
            .map(|(id, _)| *id)
            .collect();
        st.isolate_where(|id| reached.contains(id));
        cut
    }

    /// The launches the stops in force cover that still hold their place.
    pub fn covered_running(&self) -> usize {
        let st = self.lock();
        let held = self.places.borrow();
        held.values()
            .filter(|since| st.stops.cutting(&self.scope(**since)).is_some())
            .count()
    }

    /// Whether every covered launch ended within [`APPLY_WITHIN`].
    async fn covered_ended(&self) -> Result<(), ApplyFailure> {
        let mut places = self.places.subscribe();
        let ended = async {
            loop {
                places.borrow_and_update();
                if self.covered_running() == 0 {
                    return;
                }
                if places.changed().await.is_err() {
                    return;
                }
            }
        };
        tokio::time::timeout(APPLY_WITHIN, ended)
            .await
            .map_err(|_| ApplyFailure::StillRunning)
    }

    /// Cuts every launch whose deadline has passed, and every launch while the clock is
    /// unreadable.
    pub fn tick(&self) {
        let mut st = self.lock();
        let now = (self.clock)();
        st.stop_where(Cut::Deadline, |_, r| {
            now.is_none_or(|now| r.deadline <= now)
        });
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn observe(&self) -> Observations {
        let st = self.lock();
        let mut seen = st.journal.seen.clone();
        seen.running = st.running.iter().map(|(id, r)| (*id, r.task)).collect();
        seen.launchers = st.launchers.len();
        seen
    }

    /// The next `admit` waits at its start, before any check, until the pause is released.
    #[cfg(any(test, feature = "test-support"))]
    pub fn pause_next_admit(&self) -> Pause {
        let (reached, at_pause) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        *self
            .hooks
            .pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(PauseHook {
            reached,
            release: released,
        });
        Pause {
            reached: at_pause,
            release,
        }
    }

    /// Runs `then` once, right after the next admitted launch's id is persisted.
    #[cfg(any(test, feature = "test-support"))]
    pub fn after_next_persist(&self, then: Box<dyn FnOnce() + Send>) {
        *self
            .hooks
            .persisted
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(then);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn paused(&self) {
        let pause = self
            .hooks
            .pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(p) = pause {
            let _ = p.reached.send(());
            let _ = p.release.recv_timeout(PAUSE_MAX);
        }
    }
}

impl Apply for StopFeed {
    fn apply(&self, state: StopState<Resource>) -> BoxFuture<'_, Result<(), ApplyFailure>> {
        self.0.replace_stops(state.stopped);
        Box::pin(self.0.covered_ended())
    }

    fn settled(&self) -> bool {
        self.0.covered_running() == 0
    }

    fn stop_everything(&self) -> BoxFuture<'_, ()> {
        {
            let mut st = self.0.lock();
            st.stops.stop_everything();
            self.0.cut_covered(&mut st);
        }
        Box::pin(async move {
            let _ = self.0.covered_ended().await;
        })
    }

    fn running(&self) -> Vec<TaskRun> {
        Vec::new()
    }
}

#[cfg(any(test, feature = "test-support"))]
const PAUSE_MAX: Duration = Duration::from_secs(5);

/// The credential slots are exactly those the signed `credential.delivery` names, plus the image
/// pull slot exactly when an `image.credential` is signed with a pull delivery; a proxy identity,
/// in the shape the proxy accepts, travels exactly when the signed network route is the proxy;
/// and every launch carries a pull identity in that shape, distinct from the proxy identity.
fn credentials_match(signed: &WireObligation, credentials: &LaunchCredentials) -> bool {
    let named: Vec<CredentialSlot> = match signed.params.get(CREDENTIAL_DELIVERY) {
        None => Vec::new(),
        Some(WireAttr::Set(delivery)) => {
            let mut slots = Vec::with_capacity(delivery.len());
            for d in delivery {
                match delivery_slot(d) {
                    Some(slot) if !slots.contains(&slot) => slots.push(slot),
                    Some(_) | None => return false,
                }
            }
            slots
        }
        Some(WireAttr::Str(_) | WireAttr::Int(_) | WireAttr::Bool(_) | WireAttr::List(_)) => {
            return false
        }
    };
    let image_credential = match signed.params.get(IMAGE_CREDENTIAL) {
        None => false,
        Some(WireAttr::Str(class)) if !class.is_empty() => {
            match signed.params.get(IMAGE_CREDENTIAL_DELIVERY) {
                Some(WireAttr::Set(delivery))
                    if delivery.len() == 1 && delivery.contains(&PULL.to_owned()) => {}
                _ => return false,
            }
            true
        }
        Some(_) => return false,
    };
    let given: Vec<&CredentialSlot> = credentials
        .slots()
        .filter(|s| **s != CredentialSlot::ImagePull)
        .collect();
    let proxied = matches!(
        signed.params.get(NETWORK_VIA),
        Some(WireAttr::Str(via)) if via == VIA_PROXY
    );
    let shaped = !proxied
        || credentials.proxy_identity_is(|id| std::str::from_utf8(id).is_ok_and(is_identity_hex));
    given.len() == named.len()
        && named.iter().all(|slot| given.contains(&slot))
        && image_credential == credentials.image_pull_credential().is_some()
        && proxied == credentials.carries_proxy_identity()
        && shaped
        && credentials.pull_identity_is(|id| std::str::from_utf8(id).is_ok_and(is_identity_hex))
        && credentials.identities_are_distinct()
}

pub fn invocation_of(signed: &WireObligation) -> Option<InvocationId> {
    match signed.params.get(INVOCATION_ID)? {
        WireAttr::Str(hex) => InvocationId::parse_hex(hex),
        WireAttr::Int(_) | WireAttr::Bool(_) | WireAttr::Set(_) | WireAttr::List(_) => None,
    }
}

fn signed_int(signed: &WireObligation, key: &str) -> Option<i64> {
    match signed.params.get(key)? {
        WireAttr::Int(n) => Some(*n),
        WireAttr::Str(_) | WireAttr::Bool(_) | WireAttr::Set(_) | WireAttr::List(_) => None,
    }
}

/// The descriptor's own inode, never `workspace.root` opened by name.
fn same_directory(signed: &WireObligation, workspace: Option<&OwnedFd>) -> bool {
    let Some(fd) = workspace else {
        return false;
    };
    let Ok(id) = maknae_io::directory_identity(fd.as_fd()) else {
        return false;
    };
    let (Ok(dev), Ok(ino)) = (i64::try_from(id.dev), i64::try_from(id.ino)) else {
        return false;
    };
    signed_int(signed, WORKSPACE_DEV) == Some(dev) && signed_int(signed, WORKSPACE_INO) == Some(ino)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    maknae_crypto::sha256(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn signed_list<'a>(signed: &'a WireObligation, key: &str) -> Option<&'a [String]> {
    match signed.params.get(key) {
        None => Some(&[]),
        Some(WireAttr::List(items)) => Some(items),
        Some(WireAttr::Str(_) | WireAttr::Int(_) | WireAttr::Bool(_) | WireAttr::Set(_)) => None,
    }
}

fn inputs_match(signed: &WireObligation, inputs: &LaunchInputs) -> bool {
    let stdin = match (signed.params.get(STDIN_SHA256), &inputs.stdin) {
        (None, None) => true,
        (Some(WireAttr::Str(want)), Some(got)) => *want == sha256_hex(got),
        _ => false,
    };
    let (Some(paths), Some(hashes)) = (
        signed_list(signed, FILES_PATH),
        signed_list(signed, FILES_SHA256),
    ) else {
        return false;
    };
    let want: BTreeMap<&str, &str> = paths
        .iter()
        .map(String::as_str)
        .zip(hashes.iter().map(String::as_str))
        .collect();
    let given: BTreeMap<&str, String> = inputs
        .files
        .iter()
        .map(|(path, got)| (path.as_str(), sha256_hex(got)))
        .collect();
    stdin
        && paths.len() == hashes.len()
        && want.len() == paths.len()
        && given.len() == inputs.files.len()
        && want.len() == given.len()
        && want
            .iter()
            .all(|(path, hash)| given.get(path).is_some_and(|got| got == hash))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;

    use crate::records::SEEN_FILE;
    use crate::suite::{rig, task, Rig, MINUTE};
    use maknae_io::credential::CredentialSlot;
    use maknae_io::{MaknaeSecretBytes, Zeroizing};

    const SENTINEL: &[u8] = b"sentinel-806-credential";
    const PULL_IDENTITY: &[u8] =
        b"0808abcd0808abcd0808abcd0808abcd0808abcd0808abcd0808abcd08080002";

    const PROXY_IDENTITY: &[u8] =
        b"0806abcd0806abcd0806abcd0806abcd0806abcd0806abcd0806abcd0806abcd";

    fn launcher(n: u8) -> LauncherId {
        LauncherId([n; 16])
    }

    fn bare(ob: &WireObligation) -> LaunchCredentials {
        let mut lc = LaunchCredentials::new(invocation_of(ob).unwrap().0);
        credential(PULL_IDENTITY).deliver_as_pull_identity(&mut lc);
        lc
    }

    fn go(
        g: &Gate,
        l: u8,
        seq: u64,
        ob: &WireObligation,
        credentials: &LaunchCredentials,
    ) -> Result<Admitted, Refusal> {
        let reg = g.register(launcher(l), LaunchSeq(seq))?;
        g.admit(&reg, ob, credentials, &LaunchInputs::default(), None)
    }

    fn ran(g: &Gate, admitted: &Admitted) -> bool {
        admitted.cut.now().is_none()
            && g.observe()
                .running
                .iter()
                .any(|(id, _)| *id == admitted.invocation)
    }

    fn cut_at_admission(admitted: &Admitted) -> bool {
        admitted.cut.now() == Some(Cut::Stopped)
    }

    fn ordered(g: &Gate, ob: &WireObligation) -> Result<Admitted, Refusal> {
        g.admit_ordered(ob, &bare(ob), &LaunchInputs::default(), None)
    }

    #[test]
    fn each_refusal_travels_as_its_own_code() {
        let pairs = [
            (
                Refusal::BadSignature(LaunchSignatureError::Unsigned),
                LaunchRefusalCode::BadSignature,
            ),
            (Refusal::Replayed, LaunchRefusalCode::Replayed),
            (Refusal::Expired, LaunchRefusalCode::Expired),
            (Refusal::Issued, LaunchRefusalCode::Issued),
            (Refusal::Seen, LaunchRefusalCode::Seen),
            (Refusal::Frame, LaunchRefusalCode::Frame),
            (Refusal::Credentials, LaunchRefusalCode::Credentials),
            (Refusal::NotMine, LaunchRefusalCode::NotMine),
            (
                Refusal::WorkspaceMismatch,
                LaunchRefusalCode::WorkspaceMismatch,
            ),
            (Refusal::Inputs, LaunchRefusalCode::Inputs),
            (Refusal::UnknownLauncher, LaunchRefusalCode::UnknownLauncher),
            (Refusal::Clock, LaunchRefusalCode::Clock),
            (Refusal::Full, LaunchRefusalCode::Full),
            (Refusal::Busy, LaunchRefusalCode::Busy),
            (Refusal::Stopped, LaunchRefusalCode::Stopped),
        ];
        for (why, code) in pairs {
            assert_eq!(why.code(), code, "{why:?}");
        }
    }

    #[test]
    fn an_ordered_launch_is_admitted_without_a_launcher_and_cut_only_by_its_own_stop() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let one = ordered(&g, &r.signed(1, Some(task(1)))).unwrap();
        let two = ordered(&g, &r.signed(2, None)).unwrap();
        assert!(ran(&g, &one) && ran(&g, &two));
        assert_eq!(
            ordered(&g, &r.signed(1, None)).unwrap_err(),
            Refusal::Replayed
        );
        let mut other = r.unsigned(3, None);
        other
            .params
            .insert(SUBJECT_UID.into(), WireAttr::Int(i64::from(r.euid() + 1)));
        assert_eq!(ordered(&g, &r.sign(other)).unwrap_err(), Refusal::NotMine);
        let mut stolen = LaunchCredentials::new([9; 16]);
        credential(PULL_IDENTITY).deliver_as_pull_identity(&mut stolen);
        assert_eq!(
            g.admit_ordered(&r.signed(4, None), &stolen, &LaunchInputs::default(), None)
                .unwrap_err(),
            Refusal::Credentials
        );

        g.stop_launch(two.invocation);
        assert_eq!(two.cut.now(), Some(Cut::Stopped));
        assert!(ran(&g, &one));
        g.stop_launch(InvocationId([0xee; 16]));
        assert!(ran(&g, &one));
        let after = ordered(&g, &r.signed(5, None)).unwrap();
        assert!(ran(&g, &after));
    }

    #[test]
    fn past_the_launches_at_once_the_next_is_busy_until_a_running_one_ends() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let mut running: Vec<Admitted> = (1..=MAX_CONCURRENT_LAUNCHES as u8)
            .map(|id| ordered(&g, &r.signed(id, None)).unwrap())
            .collect();
        let next = r.signed(0x71, None);
        assert_eq!(ordered(&g, &next).unwrap_err(), Refusal::Busy);
        let first = running.remove(0);
        g.stop_launch(first.invocation);
        assert_eq!(
            ordered(&g, &next).unwrap_err(),
            Refusal::Busy,
            "a cut launch holds its place until it ends"
        );
        g.finished(first.invocation, LaunchExit::Stopped);
        assert_eq!(ordered(&g, &next).unwrap_err(), Refusal::Busy);
        drop(first);
        let admitted = ordered(&g, &next).unwrap();
        assert!(ran(&g, &admitted), "the refused id was not spent");
        g.stop_all(launcher(1), LaunchSeq(1));
        let covered = r.signed(0x72, None);
        let got = go(&g, 1, 1, &covered, &bare(&covered)).unwrap();
        assert!(
            cut_at_admission(&got),
            "a launch cut at admission is not refused Busy"
        );
    }

    #[test]
    fn a_launch_cut_at_admission_holds_no_place() {
        let r = rig();
        let g = r.open_gate().unwrap();
        g.stop_all(launcher(1), LaunchSeq(u64::MAX));
        let cut: Vec<Admitted> = (1..=MAX_CONCURRENT_LAUNCHES as u8)
            .map(|id| {
                let ob = r.signed(id, None);
                go(&g, 1, u64::from(id), &ob, &bare(&ob)).unwrap()
            })
            .collect();
        assert!(cut.iter().all(cut_at_admission));
        let ob = r.signed(0x73, None);
        assert!(ran(&g, &ordered(&g, &ob).unwrap()));
    }

    #[test]
    fn an_ordered_workspace_must_be_the_signed_directory() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let dir = r.work_dir("ws");
        let ob = r.mounting(6, &dir);
        let fd = maknae_io::open_directory_for_delegation(&dir).unwrap();
        let other = maknae_io::open_directory_for_delegation(&r.work_dir("other")).unwrap();
        for given in [None, Some(&other)] {
            assert_eq!(
                g.admit_ordered(&ob, &bare(&ob), &LaunchInputs::default(), given)
                    .unwrap_err(),
                Refusal::WorkspaceMismatch
            );
        }
        let ob = r.mounting(7, &dir);
        assert!(g
            .admit_ordered(&ob, &bare(&ob), &LaunchInputs::default(), Some(&fd))
            .is_ok());
    }

    #[test]
    fn state_files_must_be_owned_by_the_helper_and_private() {
        let r = rig();
        let mut empty = Vec::new();
        ciborium::into_writer(&Seen::new(), &mut empty).unwrap();
        r.write_state(SEEN_FILE, &empty, 0o644);
        assert!(
            matches!(
                r.open_gate(),
                Err(GateError::StateFile(IoError::InsecurePermissions { .. }))
            ),
            "a group-readable seen-ids file refuses the start"
        );
        r.write_state(SEEN_FILE, &empty, 0o600);
        assert!(r.open_gate().is_ok(), "private files open");
        let perms = std::os::unix::fs::PermissionsExt::from_mode(0o750);
        std::fs::set_permissions(r.state_dir(), perms).unwrap();
        assert!(
            matches!(r.open_gate(), Err(GateError::StateDir(_))),
            "a group-readable state directory refuses the start"
        );
    }

    #[test]
    fn a_state_file_removed_after_start_refuses_every_launch() {
        type Damage = fn(&Rig, &str);
        let damages: [(&str, Damage); 2] = [
            ("removed", |r, file| r.remove_state(file)),
            ("replaced", |r, file| {
                let bytes = r.read_state(file);
                r.write_state("replacement", &bytes, 0o600);
                std::fs::rename(r.state_file("replacement"), r.state_file(file)).unwrap();
            }),
        ];
        for (file, refusal) in [(SEEN_FILE, Refusal::Seen)] {
            for (how, damage) in damages {
                let r = rig();
                let g = r.open_gate().unwrap();
                let first = r.signed(1, None);
                assert!(go(&g, 1, 1, &first, &bare(&first)).is_ok(), "{file} {how}");
                damage(&r, file);
                for id in [2, 3] {
                    let ob = r.signed(id, None);
                    assert_eq!(
                        go(&g, 1, u64::from(id), &ob, &bare(&ob)).unwrap_err(),
                        refusal,
                        "{file} {how}"
                    );
                }
                assert_eq!(g.observe().launches.len(), 1, "{file} {how}");
            }
        }
    }

    #[test]
    fn a_stop_all_cutoff_cuts_a_later_registration() {
        let r = rig();
        let g = r.open_gate().unwrap();
        g.stop_all(launcher(1), LaunchSeq(3));
        let early = r.signed(1, None);
        let got = go(&g, 1, 2, &early, &bare(&early)).unwrap();
        assert!(cut_at_admission(&got));
        assert!(g.observe().launches.is_empty());
        let later = r.signed(2, None);
        let got = go(&g, 1, 4, &later, &bare(&later)).unwrap();
        assert!(ran(&g, &got), "a seq past the cutoff runs");
        let other = r.signed(3, None);
        let got = go(&g, 2, 1, &other, &bare(&other)).unwrap();
        assert!(ran(&g, &got), "another launcher's seq is its own");
    }

    #[test]
    fn a_dropped_launcher_refuses_later_registrations() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let in_flight = g.register(launcher(1), LaunchSeq(1)).unwrap();
        g.drop_launcher(launcher(1));
        assert_eq!(
            g.register(launcher(1), LaunchSeq(2)).unwrap_err(),
            Refusal::UnknownLauncher
        );
        assert_eq!(g.observe().refusals, [Refusal::UnknownLauncher]);
        let ob = r.signed(1, None);
        let got = g
            .admit(&in_flight, &ob, &bare(&ob), &LaunchInputs::default(), None)
            .unwrap();
        assert!(cut_at_admission(&got), "a launch in flight when it dropped");
        let other = r.signed(2, None);
        assert!(go(&g, 2, 1, &other, &bare(&other)).is_ok());
    }

    #[test]
    fn pruning_forgets_each_dropped_launcher_and_keeps_every_live_one() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let in_flight = g.register(launcher(1), LaunchSeq(1)).unwrap();
        g.register(launcher(2), LaunchSeq(1)).unwrap();
        g.register(launcher(3), LaunchSeq(1)).unwrap();
        g.drop_launcher(launcher(1));
        g.drop_launcher(launcher(3));
        assert_eq!(g.observe().launchers, 3);
        g.prune_dropped();
        assert_eq!(g.observe().launchers, 1);
        let ob = r.signed(1, None);
        let got = g
            .admit(&in_flight, &ob, &bare(&ob), &LaunchInputs::default(), None)
            .unwrap();
        assert!(
            cut_at_admission(&got),
            "a launch in flight when its launcher was pruned"
        );
        let other = r.signed(2, None);
        assert!(ran(&g, &go(&g, 2, 2, &other, &bare(&other)).unwrap()));
    }

    fn stop_state(generation: u64, stopped: Vec<Resource>) -> StopState<Resource> {
        StopState {
            epoch: 1,
            generation,
            stopped,
        }
    }

    #[test]
    fn a_user_stop_cuts_every_launch_of_the_gates_uid_and_refuses_the_next() {
        for stop in [Resource::User(maknae_io::effective_uid()), Resource::Site] {
            let r = rig();
            let g = r.open_gate().unwrap();
            let one = r.signed(1, None);
            let two = r.signed(2, Some(task(2)));
            let one = go(&g, 1, 1, &one, &bare(&one)).unwrap();
            let two = go(&g, 1, 2, &two, &bare(&two)).unwrap();
            assert_eq!(g.covered_running(), 0, "{stop:?}");
            assert_eq!(g.replace_stops(vec![stop.clone()]), 2, "{stop:?}");
            assert_eq!(one.cut.now(), Some(Cut::Isolated), "{stop:?}");
            assert_eq!(two.cut.now(), Some(Cut::Isolated), "{stop:?}");
            assert_eq!(g.covered_running(), 2, "a cut launch runs until it ends");
            let next = r.signed(3, None);
            assert_eq!(
                go(&g, 1, 3, &next, &bare(&next)).unwrap_err(),
                Refusal::Stopped,
                "{stop:?}"
            );
            assert_eq!(g.observe().refusals.last(), Some(&Refusal::Stopped));
            drop(one);
            assert_eq!(g.covered_running(), 1);
            drop(two);
            assert_eq!(g.covered_running(), 0);
            assert_eq!(
                g.replace_stops(vec![stop.clone()]),
                0,
                "nothing left to cut"
            );
            assert_eq!(g.replace_stops(Vec::new()), 0);
            let after = go(&g, 1, 3, &next, &bare(&next)).unwrap();
            assert!(ran(&g, &after), "a release admits at once: {stop:?}");
        }
    }

    fn stamped(r: &Rig, id: u8, since: u64) -> WireObligation {
        let mut ob = r.unsigned(id, None);
        ob.params
            .insert(SINCE.into(), WireAttr::Int(i64::try_from(since).unwrap()));
        r.sign(ob)
    }

    #[test]
    fn a_user_work_entry_cuts_the_launch_begun_before_it_and_admits_one_begun_after() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let (before, at, unstamped) = (stamped(&r, 1, 4), stamped(&r, 2, 5), r.signed(3, None));
        let before = go(&g, 1, 1, &before, &bare(&before)).unwrap();
        let at = go(&g, 1, 2, &at, &bare(&at)).unwrap();
        let unstamped = go(&g, 1, 3, &unstamped, &bare(&unstamped)).unwrap();
        let after = stamped(&r, 4, 6);
        let after = go(&g, 1, 4, &after, &bare(&after)).unwrap();
        let stop = Resource::UserWork {
            uid: maknae_io::effective_uid(),
            through: 5,
        };
        assert_eq!(g.replace_stops(vec![stop.clone()]), 3);
        for cut in [&before, &at, &unstamped] {
            assert_eq!(cut.cut.now(), Some(Cut::Isolated));
        }
        assert_eq!(after.cut.now(), None);
        assert!(ran(&g, &after));
        assert_eq!(g.covered_running(), 3, "a cut launch runs until it ends");
        let late = stamped(&r, 5, 5);
        assert_eq!(
            go(&g, 1, 5, &late, &bare(&late)).unwrap_err(),
            Refusal::Stopped
        );
        let new = stamped(&r, 6, 6);
        assert!(ran(&g, &go(&g, 1, 6, &new, &bare(&new)).unwrap()));
        drop((before, at, unstamped));
        assert_eq!(g.covered_running(), 0);
        assert_eq!(g.replace_stops(vec![stop]), 0, "nothing left to cut");
        assert!(ran(&g, &after));
    }

    #[test]
    fn a_user_work_entry_isolates_a_launch_already_ending_under_an_ordinary_cut_only_if_it_covers_it(
    ) {
        let r = rig();
        let g = r.open_gate().unwrap();
        let (old, new) = (stamped(&r, 1, 2), stamped(&r, 2, 9));
        let old = go(&g, 1, 1, &old, &bare(&old)).unwrap();
        let new = go(&g, 1, 2, &new, &bare(&new)).unwrap();
        g.stop_all(launcher(1), LaunchSeq(2));
        assert_eq!(old.cut.now(), Some(Cut::Stopped));
        assert_eq!(new.cut.now(), Some(Cut::Stopped));
        let stop = Resource::UserWork {
            uid: maknae_io::effective_uid(),
            through: 2,
        };
        assert_eq!(g.replace_stops(vec![stop]), 0, "neither is running");
        assert_eq!(old.cut.now(), Some(Cut::Isolated));
        assert_eq!(new.cut.now(), Some(Cut::Stopped));
    }

    #[test]
    fn a_task_or_agent_entry_cuts_nothing_at_a_persons_helper() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let ob = r.signed(1, Some(task(1)));
        let running = go(&g, 1, 1, &ob, &bare(&ob)).unwrap();
        let stops = vec![
            Resource::Task(maknae_proto::desired::TaskRun {
                task: task(1),
                run: u64::MAX,
            }),
            Resource::Agent("hobi".into()),
        ];
        assert_eq!(g.replace_stops(stops.clone()), 0);
        assert!(ran(&g, &running));
        assert_eq!(g.covered_running(), 0);
        let next = r.signed(2, Some(task(1)));
        assert!(ran(&g, &go(&g, 1, 2, &next, &bare(&next)).unwrap()));
        assert_eq!(g.replace_stops(Vec::new()), 0);
        let again = r.signed(3, Some(task(1)));
        assert!(
            ran(&g, &go(&g, 1, 3, &again, &bare(&again)).unwrap()),
            "a task entry that left keeps nothing at a person's helper"
        );
    }

    #[test]
    fn a_stop_never_waits_behind_a_publish_and_the_launch_published_never_runs() {
        let r = rig();
        let g = Arc::new(r.open_gate().unwrap());
        let first = r.signed(1, None);
        let running = go(&g, 1, 1, &first, &bare(&first)).unwrap();
        let (held, publish_held) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        g.after_next_persist(Box::new(move || {
            held.send(()).unwrap();
            let _ = released.recv_timeout(Duration::from_secs(10));
        }));
        let second = r.signed(2, None);
        let publishing = {
            let g = Arc::clone(&g);
            let credentials = bare(&second);
            std::thread::spawn(move || go(&g, 1, 2, &second, &credentials))
        };
        publish_held
            .recv_timeout(Duration::from_secs(5))
            .expect("the second launch is publishing");
        let (done, stopped) = std::sync::mpsc::channel();
        let stopping = {
            let g = Arc::clone(&g);
            let euid = r.euid();
            std::thread::spawn(move || {
                g.replace_stops(vec![Resource::User(euid)]);
                g.stop_launch(InvocationId([7; 16]));
                done.send(()).unwrap();
            })
        };
        let landed = stopped.recv_timeout(Duration::from_secs(1)).is_ok();
        release.send(()).unwrap();
        assert!(landed, "the stop waited behind the publish");
        stopping.join().unwrap();
        assert_eq!(running.cut.now(), Some(Cut::Isolated));
        assert_eq!(publishing.join().unwrap().unwrap_err(), Refusal::Stopped);
        assert_eq!(g.observe().launches.len(), 1, "only the first ran");
        assert_eq!(g.covered_running(), 1);
        drop(running);
        assert_eq!(g.covered_running(), 0, "the refused launch holds no place");
    }

    #[tokio::test(start_paused = true)]
    async fn an_isolation_wakes_a_launch_waiting_in_an_ordinary_cuts_grace() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let ob = r.signed(1, None);
        let admitted = go(&g, 1, 1, &ob, &bare(&ob)).unwrap();
        let isolated = admitted.cut.isolated();
        tokio::pin!(isolated);
        let poll = Duration::from_secs(1);
        let pending = tokio::time::timeout(poll, &mut isolated).await;
        assert!(pending.is_err(), "a launch not cut is not isolated");
        g.stop_all(launcher(1), LaunchSeq(1));
        let pending = tokio::time::timeout(poll, &mut isolated).await;
        assert!(pending.is_err(), "an ordinary cut is not an isolation");
        g.isolate(admitted.invocation);
        tokio::time::timeout(poll, &mut isolated)
            .await
            .expect("the isolation wakes it");
    }

    #[test]
    fn an_isolation_reaches_a_launch_already_ending_under_an_ordinary_cut() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let ob = r.signed(1, None);
        let stopped = go(&g, 1, 1, &ob, &bare(&ob)).unwrap();
        let late = r.signed(2, None);
        let lapsed = go(&g, 2, 1, &late, &bare(&late)).unwrap();
        g.stop_all(launcher(1), LaunchSeq(1));
        g.drop_launcher(launcher(2));
        assert_eq!(stopped.cut.now(), Some(Cut::Stopped));
        g.isolate(stopped.invocation);
        assert_eq!(stopped.cut.now(), Some(Cut::Isolated));
        assert_eq!(lapsed.cut.now(), Some(Cut::Stopped), "only the one named");
        g.stop_all(launcher(1), LaunchSeq(1));
        assert_eq!(
            stopped.cut.now(),
            Some(Cut::Isolated),
            "never back to ordinary"
        );
        g.finished(lapsed.invocation, LaunchExit::Stopped);
        g.replace_stops(vec![Resource::Site]);
        assert_eq!(
            lapsed.cut.now(),
            Some(Cut::Stopped),
            "a finished launch is forgotten"
        );
    }

    #[test]
    fn a_stop_for_another_uid_cuts_nothing() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let ob = r.signed(1, None);
        let running = go(&g, 1, 1, &ob, &bare(&ob)).unwrap();
        assert_eq!(g.replace_stops(vec![Resource::User(r.euid() + 1)]), 0);
        assert!(ran(&g, &running));
        let next = r.signed(2, None);
        assert!(ran(&g, &go(&g, 1, 2, &next, &bare(&next)).unwrap()));
    }

    #[tokio::test(start_paused = true)]
    async fn the_gates_apply_ends_only_when_each_cut_launch_has_ended() {
        let r = rig();
        let (g, feed) = r.open_fed_gate().unwrap();
        assert_eq!(feed.apply(stop_state(0, Vec::new())).await, Ok(()));
        let ob = r.signed(1, None);
        let running = go(&g, 1, 1, &ob, &bare(&ob)).unwrap();
        let mut applying = feed.apply(stop_state(1, vec![Resource::User(r.euid())]));
        assert_eq!(
            running.cut.now(),
            Some(Cut::Isolated),
            "cut before any await"
        );
        assert!(!feed.settled());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut applying)
                .await
                .is_err(),
            "the apply waits while the launch holds its place"
        );
        drop(running);
        assert_eq!(applying.await, Ok(()));
        assert!(feed.settled());
        assert_eq!(feed.apply(stop_state(2, Vec::new())).await, Ok(()));
        let ob = r.signed(2, None);
        let held = go(&g, 1, 2, &ob, &bare(&ob)).unwrap();
        let started = tokio::time::Instant::now();
        assert_eq!(
            feed.apply(stop_state(3, vec![Resource::Site])).await,
            Err(ApplyFailure::StillRunning)
        );
        assert_eq!(started.elapsed(), APPLY_WITHIN);
        assert!(!feed.settled());
        drop(held);
        assert!(feed.settled());
    }

    #[tokio::test(start_paused = true)]
    async fn stop_everything_cuts_every_launch_and_refuses_until_the_next_state() {
        let r = rig();
        let (g, feed) = r.open_fed_gate().unwrap();
        assert_eq!(feed.apply(stop_state(0, Vec::new())).await, Ok(()));
        let ob = r.signed(1, None);
        let running = go(&g, 1, 1, &ob, &bare(&ob)).unwrap();
        let stopping = feed.stop_everything();
        assert_eq!(
            running.cut.now(),
            Some(Cut::Isolated),
            "cut before any await"
        );
        let next = r.signed(2, None);
        assert_eq!(
            go(&g, 1, 2, &next, &bare(&next)).unwrap_err(),
            Refusal::Stopped
        );
        drop(running);
        stopping.await;
        assert!(feed.settled());
        assert_eq!(
            go(&g, 1, 2, &next, &bare(&next)).unwrap_err(),
            Refusal::Stopped,
            "still refused after the stop has run"
        );
        assert_eq!(feed.apply(stop_state(1, Vec::new())).await, Ok(()));
        assert!(ran(&g, &go(&g, 1, 2, &next, &bare(&next)).unwrap()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_before_the_first_state_waits_and_then_runs() {
        let r = rig();
        let (g, feed) = r.open_fed_gate().unwrap();
        let ob = r.signed(1, None);
        let started = tokio::time::Instant::now();
        let waiting = {
            let g = Arc::clone(&g);
            tokio::spawn(async move { g.first_state().await })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiting.is_finished(), "it waits for the first state");
        assert_eq!(feed.apply(stop_state(1, Vec::new())).await, Ok(()));
        waiting.await.unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert!(ran(&g, &go(&g, 1, 1, &ob, &bare(&ob)).unwrap()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_covered_by_the_first_state_is_refused_and_never_runs() {
        let r = rig();
        let (g, feed) = r.open_fed_gate().unwrap();
        let ob = r.signed(1, None);
        assert_eq!(
            feed.apply(stop_state(1, vec![Resource::User(r.euid())]))
                .await,
            Ok(())
        );
        g.first_state().await;
        assert_eq!(go(&g, 1, 1, &ob, &bare(&ob)).unwrap_err(), Refusal::Stopped);
        assert!(g.observe().launches.is_empty());
        assert_eq!(g.covered_running(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_with_no_kernel_reachable_is_refused_at_the_bound() {
        let r = rig();
        let (g, _feed) = r.open_fed_gate().unwrap();
        let ob = r.signed(1, None);
        let started = tokio::time::Instant::now();
        g.first_state().await;
        assert_eq!(started.elapsed(), FIRST_STATE_WITHIN);
        assert_eq!(go(&g, 1, 1, &ob, &bare(&ob)).unwrap_err(), Refusal::Stopped);
        assert!(g.observe().launches.is_empty());
        assert_eq!(
            FIRST_STATE_WITHIN,
            crate::report::REPORT_IO_TIMEOUT + crate::report::BACKOFF_MIN
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiting_launch_holds_no_lock_and_does_not_block_a_stop() {
        let r = rig();
        let (g, feed) = r.open_fed_gate().unwrap();
        let waiting = {
            let g = Arc::clone(&g);
            tokio::spawn(async move { g.first_state().await })
        };
        tokio::task::yield_now().await;
        let before = tokio::time::Instant::now();
        g.stop_all(launcher(1), LaunchSeq(1));
        feed.stop_everything().await;
        let reg = g.register(launcher(2), LaunchSeq(1)).unwrap();
        g.refuse(reg, Refusal::Frame);
        assert_eq!(
            before.elapsed(),
            Duration::ZERO,
            "nothing waited on the launch"
        );
        assert!(!waiting.is_finished());
        assert_eq!(
            feed.apply(stop_state(1, vec![Resource::User(r.euid())]))
                .await,
            Ok(())
        );
        waiting.await.unwrap();
        let ob = r.signed(1, None);
        assert_eq!(go(&g, 1, 1, &ob, &bare(&ob)).unwrap_err(), Refusal::Stopped);
    }

    #[tokio::test(start_paused = true)]
    async fn stop_everything_is_not_a_first_state() {
        let r = rig();
        let (g, feed) = r.open_fed_gate().unwrap();
        feed.stop_everything().await;
        let started = tokio::time::Instant::now();
        g.first_state().await;
        assert_eq!(started.elapsed(), FIRST_STATE_WITHIN);
        let ob = r.signed(1, None);
        assert_eq!(go(&g, 1, 1, &ob, &bare(&ob)).unwrap_err(), Refusal::Stopped);
    }

    #[tokio::test(start_paused = true)]
    async fn a_gate_for_the_kernels_orders_never_waits() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let started = tokio::time::Instant::now();
        g.first_state().await;
        assert_eq!(started.elapsed(), Duration::ZERO);
        let ob = r.signed(1, None);
        assert!(ran(&g, &go(&g, 1, 1, &ob, &bare(&ob)).unwrap()));
    }

    fn credential(bytes: &[u8]) -> maknae_io::credential::DeliveredCredential {
        MaknaeSecretBytes::new(Zeroizing::new(bytes.to_vec()))
            .unwrap()
            .into_delivered()
    }

    fn placed(ob: &WireObligation, slots: &[CredentialSlot], proxy: bool) -> LaunchCredentials {
        let mut lc = bare(ob);
        for slot in slots {
            credential(SENTINEL)
                .deliver_to(&mut lc, slot.clone())
                .unwrap();
        }
        if proxy {
            credential(PROXY_IDENTITY).deliver_as_proxy_identity(&mut lc);
        }
        lc
    }

    fn delivering(r: &Rig, id: u8, delivery: &[&str], via: Option<&str>) -> WireObligation {
        let mut ob = r.unsigned(id, None);
        ob.params.insert(
            "credential.source".into(),
            WireAttr::Str("own-forge".into()),
        );
        ob.params.insert(
            "credential.server".into(),
            WireAttr::Str("github.com".into()),
        );
        ob.params.insert(
            "credential.delivery".into(),
            WireAttr::Set(delivery.iter().map(|d| d.to_string()).collect()),
        );
        if let Some(via) = via {
            ob.params
                .insert("network.via".into(), WireAttr::Str(via.into()));
        }
        r.sign(ob)
    }

    fn env(name: &str) -> CredentialSlot {
        CredentialSlot::env_var(name).unwrap()
    }

    #[test]
    fn an_unnamed_credential_refuses_the_launch() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let plain = r.signed(1, None);
        let got = go(&g, 1, 1, &plain, &placed(&plain, &[env("GH_TOKEN")], false));
        assert_eq!(got.unwrap_err(), Refusal::Credentials);
        let one = delivering(&r, 2, &["env:GH_TOKEN"], None);
        let extra = placed(&one, &[env("GH_TOKEN"), env("SENTINEL_EXTRA")], false);
        assert_eq!(
            go(&g, 1, 2, &one, &extra).unwrap_err(),
            Refusal::Credentials
        );
        let twice = delivering(&r, 4, &["env:GH_TOKEN", "env:GH_TOKEN"], None);
        let padded = placed(&twice, &[env("GH_TOKEN"), env("SENTINEL_EXTRA")], false);
        assert_eq!(
            go(&g, 1, 4, &twice, &padded).unwrap_err(),
            Refusal::Credentials,
            "a slot named twice is refused, never counted twice"
        );
        assert!(g.observe().launches.is_empty());
        let exact = delivering(&r, 3, &["env:GH_TOKEN"], None);
        let given = placed(&exact, &[env("GH_TOKEN")], false);
        assert!(ran(&g, &go(&g, 1, 3, &exact, &given).unwrap()));
    }

    #[test]
    fn a_named_credential_missing_refuses_the_launch() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let both = ["env:GH_TOKEN", "git-credential-file"];
        let ob = delivering(&r, 1, &both, None);
        let short = placed(&ob, &[env("GH_TOKEN")], false);
        assert_eq!(go(&g, 1, 1, &ob, &short).unwrap_err(), Refusal::Credentials);
        let ob = delivering(&r, 2, &both, None);
        let none = bare(&ob);
        assert_eq!(go(&g, 1, 2, &ob, &none).unwrap_err(), Refusal::Credentials);
        for (id, bad) in [(3, "env:PATH"), (4, "sentinel-806-nowhere")] {
            let ob = delivering(&r, id, &[bad], None);
            let given = placed(&ob, &[env("GH_TOKEN")], false);
            assert_eq!(
                go(&g, 1, u64::from(id), &ob, &given).unwrap_err(),
                Refusal::Credentials,
                "{bad}"
            );
        }
        let mut odd = r.unsigned(5, None);
        odd.params.insert(
            "credential.delivery".into(),
            WireAttr::Str("env:GH_TOKEN".into()),
        );
        let odd = r.sign(odd);
        let given = placed(&odd, &[env("GH_TOKEN")], false);
        assert_eq!(
            go(&g, 1, 5, &odd, &given).unwrap_err(),
            Refusal::Credentials
        );
        assert!(g.observe().launches.is_empty());
        let ob = delivering(&r, 6, &both, None);
        let given = placed(
            &ob,
            &[env("GH_TOKEN"), CredentialSlot::GitCredentialHelper],
            false,
        );
        assert!(ran(&g, &go(&g, 1, 6, &ob, &given).unwrap()));
    }

    #[test]
    fn a_proxy_identity_without_network_via_proxy_refuses_the_launch() {
        let r = rig();
        let g = r.open_gate().unwrap();
        for (id, via) in [(1, None), (2, Some("none"))] {
            let mut ob = r.unsigned(id, None);
            if let Some(via) = via {
                ob.params
                    .insert("network.via".into(), WireAttr::Str(via.into()));
            }
            let ob = r.sign(ob);
            let given = placed(&ob, &[], true);
            assert_eq!(
                go(&g, 1, u64::from(id), &ob, &given).unwrap_err(),
                Refusal::Credentials,
                "{via:?}"
            );
        }
        let mut proxied = r.unsigned(3, None);
        proxied
            .params
            .insert("network.via".into(), WireAttr::Str("maknae-proxy".into()));
        let proxied = r.sign(proxied);
        assert_eq!(
            go(&g, 1, 3, &proxied, &bare(&proxied)).unwrap_err(),
            Refusal::Credentials,
            "the proxy route needs its identity"
        );
        assert!(g.observe().launches.is_empty());
        let mut proxied = r.unsigned(4, None);
        proxied
            .params
            .insert("network.via".into(), WireAttr::Str("maknae-proxy".into()));
        let proxied = r.sign(proxied);
        let given = placed(&proxied, &[], true);
        assert!(ran(&g, &go(&g, 1, 4, &proxied, &given).unwrap()));
    }

    #[test]
    fn a_proxy_identity_not_in_the_proxys_shape_refuses_the_launch() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let upper = PROXY_IDENTITY.to_ascii_uppercase();
        let mut not_utf8 = PROXY_IDENTITY.to_vec();
        not_utf8[0] = 0xff;
        let bad: [&[u8]; 5] = [
            b"sentinel-806-proxy",
            &PROXY_IDENTITY[1..],
            &[PROXY_IDENTITY, b"0"].concat(),
            &upper,
            &not_utf8,
        ];
        for (n, identity) in (1u8..).zip(bad) {
            let mut ob = r.unsigned(n, None);
            ob.params
                .insert("network.via".into(), WireAttr::Str("maknae-proxy".into()));
            let ob = r.sign(ob);
            let mut given = bare(&ob);
            credential(identity).deliver_as_proxy_identity(&mut given);
            assert_eq!(
                go(&g, 1, u64::from(n), &ob, &given).unwrap_err(),
                Refusal::Credentials,
                "{:?}",
                String::from_utf8_lossy(identity)
            );
        }
        assert!(g.observe().launches.is_empty());
    }

    fn proxied(r: &Rig, id: u8) -> WireObligation {
        let mut ob = r.unsigned(id, None);
        ob.params
            .insert("network.via".into(), WireAttr::Str("maknae-proxy".into()));
        r.sign(ob)
    }

    #[test]
    fn a_launch_without_a_pull_identity_is_refused() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let ob = r.signed(1, None);
        let none = LaunchCredentials::new(invocation_of(&ob).unwrap().0);
        assert_eq!(go(&g, 1, 1, &ob, &none).unwrap_err(), Refusal::Credentials);
        assert!(g.observe().launches.is_empty());
        let ob = r.signed(2, None);
        assert!(ran(&g, &go(&g, 1, 2, &ob, &bare(&ob)).unwrap()));
    }

    #[test]
    fn a_pull_identity_equal_to_the_tool_identity_is_refused() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let ob = proxied(&r, 1);
        let mut same = LaunchCredentials::new(invocation_of(&ob).unwrap().0);
        credential(PROXY_IDENTITY).deliver_as_proxy_identity(&mut same);
        credential(PROXY_IDENTITY).deliver_as_pull_identity(&mut same);
        assert_eq!(go(&g, 1, 1, &ob, &same).unwrap_err(), Refusal::Credentials);
        assert!(g.observe().launches.is_empty());
        let ob = proxied(&r, 2);
        let mut apart = bare(&ob);
        credential(PROXY_IDENTITY).deliver_as_proxy_identity(&mut apart);
        assert!(ran(&g, &go(&g, 1, 2, &ob, &apart).unwrap()));
    }

    #[test]
    fn a_malformed_pull_identity_is_refused() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let upper = PULL_IDENTITY.to_ascii_uppercase();
        let mut not_utf8 = PULL_IDENTITY.to_vec();
        not_utf8[0] = 0xff;
        let bad: [&[u8]; 5] = [
            b"sentinel-808-pull",
            &PULL_IDENTITY[1..],
            &[PULL_IDENTITY, b"0"].concat(),
            &upper,
            &not_utf8,
        ];
        for (n, identity) in (1u8..).zip(bad) {
            let ob = r.signed(n, None);
            let mut given = LaunchCredentials::new(invocation_of(&ob).unwrap().0);
            credential(identity).deliver_as_pull_identity(&mut given);
            assert_eq!(
                go(&g, 1, u64::from(n), &ob, &given).unwrap_err(),
                Refusal::Credentials,
                "{:?}",
                String::from_utf8_lossy(identity)
            );
        }
        assert!(g.observe().launches.is_empty());
    }

    fn with_image_credential(r: &Rig, id: u8, delivery: Option<&[&str]>) -> WireObligation {
        let mut ob = r.unsigned(id, None);
        ob.params.insert(
            "image.credential".into(),
            WireAttr::Str("harbor-pull".into()),
        );
        if let Some(delivery) = delivery {
            ob.params.insert(
                "image.credential.delivery".into(),
                WireAttr::Set(delivery.iter().map(|d| d.to_string()).collect()),
            );
        }
        r.sign(ob)
    }

    #[test]
    fn an_image_pull_credential_without_a_signed_image_credential_is_refused() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let ob = r.signed(1, None);
        let mut given = bare(&ob);
        credential(SENTINEL)
            .deliver_to(&mut given, CredentialSlot::ImagePull)
            .unwrap();
        assert_eq!(go(&g, 1, 1, &ob, &given).unwrap_err(), Refusal::Credentials);
        assert!(g.observe().launches.is_empty());
    }

    #[test]
    fn a_signed_image_credential_without_its_value_is_refused() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let ob = with_image_credential(&r, 1, Some(&["pull"]));
        assert_eq!(
            go(&g, 1, 1, &ob, &bare(&ob)).unwrap_err(),
            Refusal::Credentials
        );
        for (id, delivery) in [
            (2u8, None),
            (3, Some(&["env:GH_TOKEN"][..])),
            (4, Some(&["pull", "env:GH_TOKEN"][..])),
            (5, Some(&[][..])),
        ] {
            let ob = with_image_credential(&r, id, delivery);
            let mut given = bare(&ob);
            credential(SENTINEL)
                .deliver_to(&mut given, CredentialSlot::ImagePull)
                .unwrap();
            assert_eq!(
                go(&g, 1, u64::from(id), &ob, &given).unwrap_err(),
                Refusal::Credentials,
                "{delivery:?}"
            );
        }
        assert!(g.observe().launches.is_empty());
        let ob = with_image_credential(&r, 6, Some(&["pull"]));
        let mut given = bare(&ob);
        credential(SENTINEL)
            .deliver_to(&mut given, CredentialSlot::ImagePull)
            .unwrap();
        assert!(ran(&g, &go(&g, 1, 6, &ob, &given).unwrap()));
    }

    #[test]
    fn an_empty_or_non_string_image_credential_class_is_refused() {
        let r = rig();
        let g = r.open_gate().unwrap();
        for (id, class) in [(1u8, WireAttr::Str(String::new())), (2, WireAttr::Int(1))] {
            let mut ob = r.unsigned(id, None);
            ob.params.insert("image.credential".into(), class.clone());
            ob.params.insert(
                "image.credential.delivery".into(),
                WireAttr::Set(["pull".to_string()].into_iter().collect()),
            );
            let ob = r.sign(ob);
            let mut given = bare(&ob);
            credential(SENTINEL)
                .deliver_to(&mut given, CredentialSlot::ImagePull)
                .unwrap();
            assert_eq!(
                go(&g, 1, u64::from(id), &ob, &given).unwrap_err(),
                Refusal::Credentials,
                "{class:?}"
            );
        }
        assert!(g.observe().launches.is_empty());
    }

    fn sentinel_in_state(r: &Rig) -> Vec<String> {
        let mut found = Vec::new();
        let mut dirs = vec![r.state_dir()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if std::fs::read(&path)
                    .unwrap()
                    .windows(SENTINEL.len())
                    .any(|w| w == SENTINEL)
                {
                    found.push(path.display().to_string());
                }
            }
        }
        found
    }

    #[test]
    fn a_sentinel_credential_never_reaches_the_state_files() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let slot = [env("SENTINEL_TOKEN")];
        type End = Box<dyn Fn(&Gate, &Rig, LauncherId, &Admitted)>;
        let ends: Vec<(&str, End)> = vec![
            (
                "exit",
                Box::new(|g, _, _, a| g.finished(a.invocation, LaunchExit::Code(0))),
            ),
            (
                "stop all",
                Box::new(|g, _, l, _| g.stop_all(l, LaunchSeq(1))),
            ),
            (
                "deadline",
                Box::new(|g, r, _, _| {
                    r.advance(MINUTE);
                    g.tick();
                }),
            ),
            ("dead-man", Box::new(|g, _, l, _| g.drop_launcher(l))),
        ];
        for (n, (how, end)) in ends.into_iter().enumerate() {
            let id = n as u8 + 1;
            let ob = {
                let mut ob = r.unsigned(id, Some(task(id)));
                ob.params.insert(
                    "credential.delivery".into(),
                    WireAttr::Set(vec!["env:SENTINEL_TOKEN".into()]),
                );
                r.sign(ob)
            };
            let given = placed(&ob, &slot, false);
            let admitted = go(&g, id, 1, &ob, &given).unwrap();
            assert!(ran(&g, &admitted), "{how}");
            end(&g, &r, launcher(id), &admitted);
            assert!(g.observe().running.is_empty(), "{how}");
            assert_eq!(sentinel_in_state(&r), Vec::<String>::new(), "{how}");
        }
        let refused = r.signed(9, None);
        let given = placed(&refused, &slot, false);
        assert!(go(&g, 9, 1, &refused, &given).is_err());
        assert_eq!(sentinel_in_state(&r), Vec::<String>::new(), "refused");
    }

    #[test]
    fn an_unreadable_clock_cuts_every_running_launch_and_a_launch_in_admission() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let first = r.signed(1, None);
        let running = go(&g, 1, 1, &first, &bare(&first)).unwrap();
        g.tick();
        assert!(ran(&g, &running));
        r.clock_unreadable(true);
        g.tick();
        assert_eq!(running.cut.now(), Some(Cut::Deadline));
        r.clock_unreadable(false);
        g.after_next_persist(r.unreadable_later());
        let second = r.signed(2, None);
        assert_eq!(
            go(&g, 1, 2, &second, &bare(&second)).unwrap_err(),
            Refusal::Clock
        );
    }

    #[test]
    fn a_second_gate_on_a_held_state_directory_is_refused() {
        let r = rig();
        let first = r.open_gate().unwrap();
        assert!(matches!(r.open_gate(), Err(GateError::Held(_))));
        drop(first);
        assert!(r.open_gate().is_ok());
    }

    /// The encoding of the most entries `build` makes that fits under the read cap.
    fn largest_under<T: records::Records>(build: impl Fn(u32) -> T) -> Vec<u8> {
        let encode = |n| build(n).encode().unwrap();
        let (mut low, mut high) = (0, 1 << 20);
        while low + 1 < high {
            let mid = (low + high) / 2;
            match encode(mid).len() as u64 > records::RECORD_MAX {
                true => high = mid,
                false => low = mid,
            }
        }
        encode(low)
    }

    fn seen_near_the_cap(r: &Rig, deadline: u64) -> Vec<u8> {
        let bytes = largest_under(|count| {
            (0..count)
                .map(|n| {
                    let mut id = [0u8; 16];
                    for (i, digit) in id.iter_mut().rev().take(6).enumerate() {
                        *digit = (n / 20u32.pow(i as u32) % 20) as u8;
                    }
                    (id, deadline)
                })
                .collect::<Seen>()
        });
        r.write_state(SEEN_FILE, &bytes, 0o600);
        bytes
    }

    #[test]
    fn a_launch_that_would_take_the_seen_ids_past_the_cap_is_refused_until_they_expire() {
        let r = rig();
        let seeded = seen_near_the_cap(&r, r.now() + MINUTE);
        let g = r.open_gate().unwrap();
        let over = r.signed(1, None);
        assert_eq!(
            go(&g, 1, 1, &over, &bare(&over)).unwrap_err(),
            Refusal::Full
        );
        assert_eq!(r.read_state(SEEN_FILE), seeded);
        r.advance(MINUTE);
        let after = r.signed(2, None);
        let got = go(&g, 1, 2, &after, &bare(&after)).unwrap();
        assert!(ran(&g, &got));
    }

    #[test]
    fn a_state_file_of_exactly_the_read_cap_is_published_and_read_back() {
        use records::Records;
        #[derive(Debug, Default, PartialEq)]
        struct Probe(BTreeMap<String, bool>);
        impl Records for Probe {
            const FILE: &'static str = "probe";
            fn decode(bytes: &[u8]) -> Option<Self> {
                ciborium::from_reader(bytes).ok().map(Probe)
            }
            fn encode(&self) -> Option<Vec<u8>> {
                let mut bytes = Vec::new();
                ciborium::into_writer(&self.0, &mut bytes).ok()?;
                Some(bytes)
            }
        }
        let r = rig();
        let g = r.open_gate().unwrap();
        let sized = |len: u64| Probe(BTreeMap::from([("p".repeat(len as usize), true)]));
        let at_cap = sized(records::RECORD_MAX - 7);
        assert_eq!(at_cap.encode().unwrap().len() as u64, records::RECORD_MAX);
        let mut state = FileState::Gone;
        assert_eq!(g.dir.publish(&mut state, &at_cap), Ok(()));
        assert_eq!(g.dir.held::<Probe>(&mut state), Some(at_cap));
        assert_eq!(
            g.dir.publish(&mut state, &sized(records::RECORD_MAX - 6)),
            Err(Unpublished::TooLarge)
        );
    }
}
