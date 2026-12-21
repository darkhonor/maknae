//! The gate: it verifies the kernel's signature, refuses a replayed or expired launch, checks the
//! uid, the credential frame and the workspace descriptor, and cuts by task, by launcher, by the
//! dead-man rule, by the kernel's control-plane order and at each launch's deadline. A scope's
//! stop at time S refuses every obligation it covers issued at or before S, and a non-task stop
//! holds the rest until its release; the stop records persist beside the seen ids.
use crate::records::{self, FileState, Held, Pending, Seen, StateDir, Stops, Unpublished};
use crate::{delivery_slot, LaunchExit, LaunchInputs};
use maknae_config::AgentId;
use maknae_io::credential::{CredentialSlot, LaunchCredentials};
use maknae_io::IoError;
use maknae_proto::launch::{
    CREDENTIAL_DELIVERY, DEADLINE, FILES_PATH, FILES_SHA256, IMAGE_CREDENTIAL,
    IMAGE_CREDENTIAL_DELIVERY, INVOCATION_ID, ISSUED, NETWORK_VIA, PULL, STDIN_SHA256, SUBJECT_UID,
    TASK, VIA_PROXY, WORKSPACE_DEV, WORKSPACE_INO, WORKSPACE_ROOT,
};
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{
    is_identity_hex, HelperNotice, InvocationId, LaunchSeq, LauncherId, Notice, StopScope, TaskId,
    WireAttr, WireObligation,
};
use maknae_vault::launch_sig::{verify_launch, LaunchSignatureError};
use maknae_vault::TrustBundle;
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
    Stops,
    Frame,
    Credentials,
    NotMine,
    WorkspaceMismatch,
    Inputs,
    UnknownLauncher,
    Clock,
    Full,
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
            Refusal::Stops => LaunchRefusalCode::Stops,
            Refusal::Frame => LaunchRefusalCode::Frame,
            Refusal::Credentials => LaunchRefusalCode::Credentials,
            Refusal::NotMine => LaunchRefusalCode::NotMine,
            Refusal::WorkspaceMismatch => LaunchRefusalCode::WorkspaceMismatch,
            Refusal::Inputs => LaunchRefusalCode::Inputs,
            Refusal::UnknownLauncher => LaunchRefusalCode::UnknownLauncher,
            Refusal::Clock => LaunchRefusalCode::Clock,
            Refusal::Full => LaunchRefusalCode::Full,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopRequest {
    Task(TaskId),
    All,
}

#[derive(Debug)]
pub enum GateError {
    StateDir(IoError),
    StateFile(IoError),
    Held(std::path::PathBuf),
}

/// The stop cut what it covers, but could not be written to the state directory, which is
/// now damaged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotDurable;

pub const MAX_TASK_STOPS_PER_LAUNCHER: usize = 1024;
const ORDERED: LauncherId = LauncherId([0; 16]);
pub const MAX_TASK_CUTOFFS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cut {
    Stopped,
    Deadline,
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
}

#[derive(Debug)]
pub struct Admitted {
    pub invocation: InvocationId,
    pub task: Option<TaskId>,
    pub deadline_ms: u64,
    pub cut: CutHandle,
}

/// A launch the gate has counted, before any of its frames is read.
#[derive(Debug)]
pub struct Registration {
    launcher: LauncherId,
    seq: u64,
    helper_seq: u64,
}

struct Running {
    launcher: LauncherId,
    seq: u64,
    task: Option<TaskId>,
    deadline: u64,
    cut: watch::Sender<Option<Cut>>,
}

#[derive(Default)]
struct LauncherState {
    cutoff_all: u64,
    task_stops: BTreeMap<TaskId, u64>,
    dropped: bool,
}

#[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
#[derive(Debug, Clone, Default)]
pub struct Observations {
    pub refusals: Vec<Refusal>,
    pub launches: Vec<WireObligation>,
    pub exits: Vec<(InvocationId, LaunchExit)>,
    pub running: Vec<(InvocationId, Option<TaskId>)>,
    /// Each `stop_task` and `stop_all` call, in order; the dead-man is not one.
    pub stop_requests: Vec<StopRequest>,
    /// Agent names an order named that the gate's map does not hold.
    pub unresolved_agents: Vec<String>,
    pub unheld_releases: Vec<StopScope>,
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

struct State {
    seen: FileState,
    stops: FileState,
    running: BTreeMap<InvocationId, Running>,
    launchers: BTreeMap<LauncherId, LauncherState>,
    task_cutoffs: BTreeMap<TaskId, u64>,
    registered_all: u64,
    cutoff_helper: u64,
    pending: FileState,
    journal: Journal,
}

impl State {
    fn stop_where(&mut self, why: Cut, stop: impl Fn(&Running) -> bool) {
        let ids: Vec<InvocationId> = self
            .running
            .iter()
            .filter(|(_, r)| stop(r))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(r) = self.running.remove(&id) {
                self.journal
                    .note(|o| o.exits.push((id, LaunchExit::Stopped)));
                r.cut.send_replace(Some(why));
            }
        }
    }

    /// Every stop cuts a launch registered at or before it, whenever its obligation was issued;
    /// a launcher's own stops also cut each of its launches numbered at or below the stop's
    /// `through`, whichever the helper saw first.
    fn cut(&self, reg: &Registration, task: Option<TaskId>) -> bool {
        task.and_then(|t| self.task_cutoffs.get(&t))
            .is_some_and(|cutoff| reg.helper_seq <= *cutoff)
            || reg.helper_seq <= self.cutoff_helper
            || self.launchers.get(&reg.launcher).is_none_or(|l| {
                reg.seq <= l.cutoff_all
                    || task
                        .and_then(|t| l.task_stops.get(&t))
                        .is_some_and(|through| reg.seq <= *through)
            })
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
    trust: Arc<TrustBundle>,
    trust_domain: String,
    uid: u32,
    agents: BTreeMap<AgentId, u32>,
    clock: Clock,
    state: Mutex<State>,
    #[cfg(any(test, feature = "test-support"))]
    hooks: Hooks,
}

impl Gate {
    /// `uid` is the subject uid every obligation must name. The state directory and its files
    /// must be owned by the effective uid and private to it, or the gate does not open. A
    /// missing seen-id or stop-record file is a first run; one that does not decode refuses
    /// every launch and is never overwritten.
    pub fn open(
        state_dir: &Path,
        trust: Arc<TrustBundle>,
        trust_domain: &str,
        uid: u32,
        agents: BTreeMap<AgentId, u32>,
        clock: Clock,
    ) -> Result<Gate, GateError> {
        let dir = StateDir::open(state_dir).map_err(|e| match e {
            IoError::Locked { path } => GateError::Held(path),
            e => GateError::StateDir(e),
        })?;
        let seen = dir.first_run::<Seen>().map_err(GateError::StateFile)?;
        let stops = dir.first_run::<Stops>().map_err(GateError::StateFile)?;
        let pending = dir.first_run::<Pending>().map_err(GateError::StateFile)?;
        Ok(Gate {
            dir,
            trust,
            trust_domain: trust_domain.to_owned(),
            uid,
            agents,
            clock,
            state: Mutex::new(State {
                seen,
                stops,
                running: BTreeMap::new(),
                launchers: BTreeMap::new(),
                task_cutoffs: BTreeMap::new(),
                registered_all: 0,
                cutoff_helper: 0,
                pending,
                journal: Journal::default(),
            }),
            #[cfg(any(test, feature = "test-support"))]
            hooks: Hooks::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts the launch before any frame of it is read, so a stop that arrives while its frames
    /// are in flight still cuts it, and a `seq` a stop of its launcher already covers is cut when
    /// it is admitted. A launcher that was dropped registers nothing more.
    pub fn register(&self, launcher: LauncherId, seq: LaunchSeq) -> Result<Registration, Refusal> {
        let mut st = self.lock();
        if st.launchers.get(&launcher).is_some_and(|l| l.dropped) {
            st.journal
                .note(|o| o.refusals.push(Refusal::UnknownLauncher));
            return Err(Refusal::UnknownLauncher);
        }
        st.registered_all += 1;
        let helper_seq = st.registered_all;
        st.launchers.entry(launcher).or_default();
        Ok(Registration {
            launcher,
            seq: seq.0,
            helper_seq,
        })
    }

    /// A launch the kernel ordered itself: no launcher holds it, so a task or scope stop, its own
    /// [`Gate::stop_launch`] or its deadline cuts it.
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
        let mut st = self.lock();
        if let Some(r) = st.running.remove(&invocation) {
            st.journal
                .note(|o| o.exits.push((invocation, LaunchExit::Stopped)));
            r.cut.send_replace(Some(Cut::Stopped));
        }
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
        let issued = signed_int(signed, ISSUED)
            .and_then(|i| u64::try_from(i).ok())
            .filter(|i| {
                deadline
                    .checked_sub(*i)
                    .is_some_and(|span| span <= records::span_ms())
            })
            .ok_or(Refusal::Issued)?;
        let task = match signed.params.get(TASK) {
            Some(WireAttr::Str(t)) => t.parse().ok(),
            _ => None,
        };
        let mut st = self.lock();
        let locked = (self.clock)().ok_or(Refusal::Clock)?;
        let mut seen = self.seen(&mut st, locked)?;
        let stops = self.stops(&mut st, locked)?;
        if seen.contains_key(&invocation.0) {
            return Err(Refusal::Replayed);
        }
        let uid = i64::from(self.uid);
        if signed_int(signed, SUBJECT_UID) != Some(uid) {
            return Err(Refusal::NotMine);
        }
        if signed.params.contains_key(WORKSPACE_ROOT) && !same_directory(signed, workspace) {
            return Err(Refusal::WorkspaceMismatch);
        }
        if !inputs_match(signed, inputs) {
            return Err(Refusal::Inputs);
        }
        seen.insert(invocation.0, deadline);
        match self.dir.publish(&mut st.seen, &seen) {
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
        if st.cut(reg, task) || records::stopped(&stops, task, issued) {
            st.journal
                .note(|o| o.exits.push((invocation, LaunchExit::Stopped)));
            let (_, rx) = watch::channel(Some(Cut::Stopped));
            return Ok(Admitted {
                invocation,
                task,
                deadline_ms: deadline,
                cut: CutHandle { rx },
            });
        }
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
                task,
                deadline,
                cut: tx,
            },
        );
        Ok(Admitted {
            invocation,
            task,
            deadline_ms: deadline,
            cut: CutHandle { rx },
        })
    }

    /// The seen ids still inside their deadline. A file gone after start, or one that cannot be
    /// read, refuses this launch and every later one.
    fn seen(&self, st: &mut State, now: u64) -> Result<Seen, Refusal> {
        let mut seen: Seen = self.dir.held(&mut st.seen).ok_or(Refusal::Seen)?;
        seen.retain(|_, deadline| *deadline > now);
        Ok(seen)
    }

    /// The stop records, pruned and with each pending stop recorded at `now`, which must be read
    /// under the state lock so it is no earlier than any pending stop.
    fn stops(&self, st: &mut State, now: u64) -> Result<Stops, Refusal> {
        let mut stops: Stops = self.dir.held(&mut st.stops).ok_or(Refusal::Stops)?;
        let pending: Pending = self.dir.held(&mut st.pending).ok_or(Refusal::Stops)?;
        let before = stops.len();
        stops.retain(|_, (at, held)| *held || at.saturating_add(records::span_ms()) > now);
        let changed = stops.len() != before || !pending.is_empty();
        for (key, hold) in &pending {
            records::add_stop(&mut stops, key.clone(), now, *hold);
        }
        if changed && self.dir.publish_or_damage(&mut st.stops, &stops).is_err() {
            return Err(Refusal::Stops);
        }
        if !pending.is_empty()
            && self
                .dir
                .publish_or_damage(&mut st.pending, &Pending::new())
                .is_err()
        {
            return Err(Refusal::Stops);
        }
        Ok(stops)
    }

    /// A record the stop-record file cannot take leaves it damaged, which refuses every launch.
    /// With the clock unreadable the stop is written to the pending file, and recorded at the
    /// next reading, which is no earlier than the stop.
    fn record_stop(&self, st: &mut State, key: String, hold: bool) -> Result<(), NotDurable> {
        let Some(now) = (self.clock)() else {
            let mut pending: Pending = self.dir.held(&mut st.pending).ok_or(NotDurable)?;
            *pending.entry(key).or_default() |= hold;
            return self
                .dir
                .publish_or_damage(&mut st.pending, &pending)
                .map_err(|_| NotDurable);
        };
        let mut stops = self.stops(st, now).map_err(|_| NotDurable)?;
        records::add_stop(&mut stops, key, now, hold);
        self.dir
            .publish_or_damage(&mut st.stops, &stops)
            .map_err(|_| NotDurable)
    }

    /// Lifts a held stop, keeping its time; false when `key` holds nothing. With the clock
    /// unreadable nothing is pruned, and a pending stop is lifted in the pending file.
    fn release(&self, st: &mut State, key: &str) -> Result<bool, NotDurable> {
        let (stops, lifted) = match (self.clock)() {
            Some(now) => (self.stops(st, now).ok(), false),
            None => {
                let lifted = self.release_pending(st, key)?;
                (self.dir.held::<Stops>(&mut st.stops), lifted)
            }
        };
        let mut stops = stops.ok_or(NotDurable)?;
        match stops.get_mut(key) {
            Some((_, held)) if *held => *held = false,
            Some(_) | None => return Ok(lifted),
        }
        self.dir
            .publish_or_damage(&mut st.stops, &stops)
            .map_err(|_| NotDurable)?;
        Ok(true)
    }

    fn release_pending(&self, st: &mut State, key: &str) -> Result<bool, NotDurable> {
        let mut pending: Pending = self.dir.held(&mut st.pending).ok_or(NotDurable)?;
        match pending.get_mut(key) {
            Some(held) if *held => *held = false,
            Some(_) | None => return Ok(false),
        }
        self.dir
            .publish_or_damage(&mut st.pending, &pending)
            .map_err(|_| NotDurable)?;
        Ok(true)
    }

    /// Past `MAX_TASK_CUTOFFS` tasks the cutoffs widen to every launch registered so far.
    fn stop_task_in(&self, st: &mut State, task: TaskId) -> Result<(), NotDurable> {
        let recorded = self.record_stop(st, records::task_key(task), false);
        if !st.task_cutoffs.contains_key(&task) && st.task_cutoffs.len() >= MAX_TASK_CUTOFFS {
            st.task_cutoffs.clear();
            st.cutoff_helper = st.registered_all;
        }
        st.task_cutoffs.insert(task, st.registered_all);
        st.stop_where(Cut::Stopped, |r| r.task == Some(task));
        recorded
    }

    /// The held stop a non-task scope names when it covers this helper's uid; every launch here
    /// runs as that uid, so such a scope covers all of them.
    fn covering(&self, st: &mut State, scope: &StopScope) -> Option<Held> {
        match scope {
            StopScope::Task(_) => None,
            StopScope::Agent(name) => {
                let agent = AgentId::parse(name.as_str())
                    .ok()
                    .filter(|a| self.agents.contains_key(a));
                let Some(agent) = agent else {
                    st.journal
                        .note(|o| o.unresolved_agents.push(name.as_str().to_owned()));
                    return None;
                };
                (self.agents.get(&agent) == Some(&self.uid)).then_some(Held::Agent(agent))
            }
            StopScope::User(uid) => (*uid == self.uid).then_some(Held::User(*uid)),
            StopScope::Site => Some(Held::Site),
        }
    }

    /// Stops `task`'s launches from every launcher, and refuses every obligation for it issued at
    /// or before now. A launch of `task` from `launcher` numbered at or below `through` is cut
    /// even when it reaches the gate after the stop; past `MAX_TASK_STOPS_PER_LAUNCHER` tasks
    /// that widens to every launch of `launcher` at or below the highest `through`. The cut
    /// happens even when the stop cannot be made durable.
    pub fn stop_task(
        &self,
        launcher: LauncherId,
        task: TaskId,
        through: LaunchSeq,
    ) -> Result<(), NotDurable> {
        let mut st = self.lock();
        st.journal
            .note(|o| o.stop_requests.push(StopRequest::Task(task)));
        let l = st.launchers.entry(launcher).or_default();
        let mut widened = None;
        if !l.dropped {
            if !l.task_stops.contains_key(&task)
                && l.task_stops.len() >= MAX_TASK_STOPS_PER_LAUNCHER
            {
                let highest = l.task_stops.values().fold(through.0, |a, b| a.max(*b));
                l.task_stops.clear();
                l.cutoff_all = l.cutoff_all.max(highest);
                widened = Some(highest);
            } else {
                let cutoff = l.task_stops.entry(task).or_default();
                *cutoff = (*cutoff).max(through.0);
            }
        }
        if let Some(highest) = widened {
            st.stop_where(Cut::Stopped, |r| r.launcher == launcher && r.seq <= highest);
        }
        self.stop_task_in(&mut st, task)
    }

    /// Stops every launch of `launcher` numbered at or below `through`, and remembers `through`
    /// so such a launch that reaches the gate later is cut too.
    pub fn stop_all(&self, launcher: LauncherId, through: LaunchSeq) {
        let mut st = self.lock();
        st.journal.note(|o| o.stop_requests.push(StopRequest::All));
        let l = st.launchers.entry(launcher).or_default();
        l.cutoff_all = l.cutoff_all.max(through.0);
        st.stop_where(Cut::Stopped, |r| {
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
        l.task_stops.clear();
        st.stop_where(Cut::Stopped, |r| r.launcher == launcher);
        st.journal.note(|o| o.dropped_launchers += 1);
    }

    /// Forgets every dropped launcher. Dropping one cut each of its launches, so none has a live
    /// record, and a launch still in flight from it is cut at admission as from a launcher the
    /// gate does not know.
    pub fn prune_dropped(&self) {
        self.lock().launchers.retain(|_, l| !l.dropped);
    }

    /// The kernel's control-plane order. A non-task stop holds until its `Release`; a task stop
    /// has none. A stop cuts even when it cannot be made durable.
    pub fn order(&self, notice: &Notice<HelperNotice>) -> Result<(), NotDurable> {
        let mut st = self.lock();
        match &notice.body {
            HelperNotice::Stop(StopScope::Task(t)) => self.stop_task_in(&mut st, *t),
            HelperNotice::Stop(scope) => {
                let Some(held) = self.covering(&mut st, scope) else {
                    return Ok(());
                };
                let recorded = self.record_stop(&mut st, held.key(), true);
                st.cutoff_helper = st.registered_all;
                st.stop_where(Cut::Stopped, |_| true);
                recorded
            }
            HelperNotice::Release(scope) => {
                let lifted = match self.covering(&mut st, scope) {
                    Some(held) => self.release(&mut st, &held.key())?,
                    None => false,
                };
                if !lifted {
                    st.journal.note(|o| o.unheld_releases.push(scope.clone()));
                }
                Ok(())
            }
        }
    }

    /// The launch ended on its own; a launch already cut is left as it was.
    pub fn finished(&self, invocation: InvocationId, exit: LaunchExit) {
        let mut st = self.lock();
        if st.running.remove(&invocation).is_some() {
            st.journal.note(|o| o.exits.push((invocation, exit)));
        }
    }

    /// Cuts every launch whose deadline has passed, and every launch while the clock is
    /// unreadable.
    pub fn tick(&self) {
        let mut st = self.lock();
        let now = (self.clock)();
        st.stop_where(Cut::Deadline, |r| now.is_none_or(|now| r.deadline <= now));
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
    use super::*;

    use crate::records::{PENDING_FILE, SEEN_FILE, STOPS_FILE, STOP_RECORDS_MAX};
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

    fn task_n(n: u16) -> TaskId {
        let mut id = [0u8; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        TaskId(id)
    }

    fn signed_for(r: &Rig, id: u8, task: TaskId) -> WireObligation {
        r.signed(id, Some(task))
    }

    fn records_on_disk(r: &Rig) -> Stops {
        ciborium::from_reader(r.read_state(STOPS_FILE).as_slice()).unwrap()
    }

    fn pending_on_disk(r: &Rig) -> Pending {
        ciborium::from_reader(r.read_state(PENDING_FILE).as_slice()).unwrap()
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
            (Refusal::Stops, LaunchRefusalCode::Stops),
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
        g.stop_task(launcher(7), task(1), LaunchSeq(0)).unwrap();
        assert_eq!(one.cut.now(), Some(Cut::Stopped));
        let after = ordered(&g, &r.signed(5, None)).unwrap();
        assert!(ran(&g, &after));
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
        r.write_state(STOPS_FILE, &empty, 0o640);
        assert!(matches!(
            r.open_gate(),
            Err(GateError::StateFile(IoError::InsecurePermissions { .. }))
        ));
        r.write_state(STOPS_FILE, &empty, 0o600);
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
        for (file, refusal) in [
            (SEEN_FILE, Refusal::Seen),
            (STOPS_FILE, Refusal::Stops),
            (PENDING_FILE, Refusal::Stops),
        ] {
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

    fn full_stop_file(r: &Rig, extra: &[(&str, u64, bool)]) {
        let mut stops = Stops::new();
        for (key, at, held) in extra {
            stops.insert((*key).into(), (*at, *held));
        }
        for n in 0..STOP_RECORDS_MAX as u16 {
            stops.insert(
                records::task_key(task_n(n)),
                (r.now() + u64::from(n), false),
            );
        }
        let mut bytes = Vec::new();
        ciborium::into_writer(&stops, &mut bytes).unwrap();
        r.state_dir();
        r.write_state(STOPS_FILE, &bytes, 0o600);
    }

    #[test]
    fn the_stop_records_coalesce_at_the_cap() {
        let r = rig();
        let merged_before = signed_for(&r, 1, task_n(0));
        full_stop_file(&r, &[]);
        r.advance(600);
        let kept_before = signed_for(&r, 2, task_n(1000));
        r.advance(STOP_RECORDS_MAX as u64 - 600);
        let g = r.open_gate().unwrap();
        g.stop_task(launcher(1), task_n(STOP_RECORDS_MAX as u16), LaunchSeq(0))
            .unwrap();
        let on_disk = records_on_disk(&r);
        assert!(on_disk.len() <= STOP_RECORDS_MAX, "{}", on_disk.len());
        assert!(!on_disk.contains_key(&records::task_key(task_n(0))));
        assert!(on_disk.contains_key(&records::task_key(task_n(1000))));
        r.advance(1);
        let merged_after = signed_for(&r, 3, task_n(0));
        for (n, ob) in [merged_before, kept_before].iter().enumerate() {
            let got = go(&g, 2, n as u64 + 1, ob, &bare(ob)).unwrap();
            assert!(cut_at_admission(&got), "{ob:?}");
        }
        let got = go(&g, 2, 3, &merged_after, &bare(&merged_after)).unwrap();
        assert!(
            ran(&g, &got),
            "an obligation issued after the merged cutoff runs"
        );
    }

    #[test]
    fn a_stop_already_recorded_at_the_cap_merges_nothing() {
        let r = rig();
        full_stop_file(&r, &[]);
        r.advance(STOP_RECORDS_MAX as u64);
        let g = r.open_gate().unwrap();
        g.stop_task(launcher(1), task_n(0), LaunchSeq(0)).unwrap();
        g.order(&crate::suite::notice(StopScope::Site)).unwrap();
        let on_disk = records_on_disk(&r);
        assert!(on_disk.contains_key(&records::task_key(task_n(0))));
        assert!(on_disk.contains_key(&records::task_key(task_n(1))));
        assert_eq!(on_disk.len(), STOP_RECORDS_MAX + 1);
    }

    #[test]
    fn a_merge_never_lowers_the_merged_cutoff() {
        let r = rig();
        let high = r.now() + 5 * MINUTE;
        full_stop_file(&r, &[(records::MERGED_KEY, high, false)]);
        r.advance(STOP_RECORDS_MAX as u64);
        let g = r.open_gate().unwrap();
        g.stop_task(launcher(1), task_n(STOP_RECORDS_MAX as u16), LaunchSeq(0))
            .unwrap();
        let on_disk = records_on_disk(&r);
        assert!(!on_disk.contains_key(&records::task_key(task_n(0))));
        assert_eq!(on_disk.get(records::MERGED_KEY), Some(&(high, false)));
        r.advance(1);
        let between = signed_for(&r, 1, task_n(2000));
        let got = go(&g, 2, 1, &between, &bare(&between)).unwrap();
        assert!(
            cut_at_admission(&got),
            "issued after every merged task stop, before the earlier merged cutoff"
        );
    }

    #[test]
    fn a_held_scope_record_is_never_coalesced() {
        let r = rig();
        let held_at = r.now();
        full_stop_file(&r, &[("agent:hobi", held_at, true)]);
        r.advance(STOP_RECORDS_MAX as u64);
        let g = r.open_gate().unwrap();
        g.stop_task(launcher(1), task_n(STOP_RECORDS_MAX as u16), LaunchSeq(0))
            .unwrap();
        let on_disk = records_on_disk(&r);
        assert!(on_disk.len() <= STOP_RECORDS_MAX, "{}", on_disk.len());
        assert!(!on_disk.contains_key(&records::task_key(task_n(1))));
        assert_eq!(on_disk.get("agent:hobi"), Some(&(held_at, true)));
        r.advance(MINUTE);
        let fresh = r.signed(1, None);
        let got = go(&g, 2, 1, &fresh, &bare(&fresh)).unwrap();
        assert!(cut_at_admission(&got), "the hold survives the merge");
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
    fn a_stop_task_cutoff_cuts_a_later_registration_of_that_launcher() {
        let r = rig();
        let g = r.open_gate().unwrap();
        g.stop_task(launcher(1), task(1), LaunchSeq(2)).unwrap();
        r.advance(1);
        let overtaken = r.signed(1, Some(task(1)));
        let got = go(&g, 1, 2, &overtaken, &bare(&overtaken)).unwrap();
        assert!(
            cut_at_admission(&got),
            "issued after the stop, but at or below the launcher's seq"
        );
        let next = r.signed(2, Some(task(1)));
        let got = go(&g, 1, 3, &next, &bare(&next)).unwrap();
        assert!(ran(&g, &got), "a seq past the stop runs");
        let elsewhere = r.signed(3, Some(task(1)));
        let got = go(&g, 2, 1, &elsewhere, &bare(&elsewhere)).unwrap();
        assert!(ran(&g, &got), "another launcher's seq is its own");
        let unrelated = r.signed(4, Some(task(2)));
        let got = go(&g, 1, 1, &unrelated, &bare(&unrelated)).unwrap();
        assert!(ran(&g, &got), "another task is not cut");
    }

    #[test]
    fn a_task_stop_cuts_another_launchers_launch_registered_before_it_whatever_its_issued() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let in_flight = g.register(launcher(2), LaunchSeq(1)).unwrap();
        let mut late = r.unsigned(1, Some(task(1)));
        late.params
            .insert("issued".into(), WireAttr::Int(r.now() as i64 + 1));
        let late = r.sign(late);
        g.stop_task(launcher(1), task(1), LaunchSeq(0)).unwrap();
        let got = g
            .admit(
                &in_flight,
                &late,
                &bare(&late),
                &LaunchInputs::default(),
                None,
            )
            .unwrap();
        assert!(
            cut_at_admission(&got),
            "registered before the stop, though issued after it"
        );
        let after = g.register(launcher(2), LaunchSeq(2)).unwrap();
        let mut fresh = r.unsigned(2, Some(task(1)));
        fresh
            .params
            .insert("issued".into(), WireAttr::Int(r.now() as i64 + 1));
        let fresh = r.sign(fresh);
        let got = g
            .admit(
                &after,
                &fresh,
                &bare(&fresh),
                &LaunchInputs::default(),
                None,
            )
            .unwrap();
        assert!(
            ran(&g, &got),
            "registered after the stop and issued after it"
        );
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
                "task stop",
                Box::new(|g, _, l, a| g.stop_task(l, a.task.unwrap(), LaunchSeq(0)).unwrap()),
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
    fn an_unreadable_clock_prunes_no_stop_record_and_refuses_every_launch() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let before_first = signed_for(&r, 1, task_n(1));
        g.stop_task(launcher(1), task_n(1), LaunchSeq(0)).unwrap();
        let before_second = signed_for(&r, 2, task_n(2));
        r.advance(1);
        r.clock_unreadable(true);
        g.stop_task(launcher(1), task_n(2), LaunchSeq(0)).unwrap();
        let on_disk = records_on_disk(&r);
        assert!(on_disk.contains_key(&records::task_key(task_n(1))));
        assert!(!on_disk.contains_key(&records::task_key(task_n(2))));
        let fresh = r.signed(3, None);
        assert_eq!(
            go(&g, 2, 1, &fresh, &bare(&fresh)).unwrap_err(),
            Refusal::Clock
        );
        r.clock_unreadable(false);
        r.advance(1);
        let recovered = r.now();
        for (n, ob) in [before_first, before_second].iter().enumerate() {
            let got = go(&g, 3, n as u64 + 1, ob, &bare(ob)).unwrap();
            assert!(cut_at_admission(&got), "{n}");
        }
        assert_eq!(
            records_on_disk(&r).get(&records::task_key(task_n(2))),
            Some(&(recovered, false))
        );
        r.advance(1);
        let after = signed_for(&r, 4, task_n(2));
        let got = go(&g, 3, 3, &after, &bare(&after)).unwrap();
        assert!(ran(&g, &got));
    }

    #[test]
    fn a_stop_taken_while_the_clock_is_unreadable_survives_a_restart() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let before = signed_for(&r, 1, task_n(1));
        r.clock_unreadable(true);
        g.stop_task(launcher(1), task_n(1), LaunchSeq(0)).unwrap();
        drop(g);
        let g = r.open_gate().unwrap();
        assert_eq!(
            go(&g, 1, 1, &before, &bare(&before)).unwrap_err(),
            Refusal::Clock
        );
        r.clock_unreadable(false);
        r.advance(1);
        let got = go(&g, 1, 2, &before, &bare(&before)).unwrap();
        assert!(cut_at_admission(&got));
        assert!(pending_on_disk(&r).is_empty());
        assert_eq!(
            records_on_disk(&r).get(&records::task_key(task_n(1))),
            Some(&(r.now(), false))
        );
    }

    #[test]
    fn a_pending_stop_is_recorded_at_a_reading_taken_under_the_lock() {
        let r = rig();
        let script = Arc::new(Mutex::new(std::collections::VecDeque::<Option<u64>>::new()));
        let clock: Clock = {
            let script = Arc::clone(&script);
            let fallback = r.clock();
            Arc::new(move || {
                script
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| fallback())
            })
        };
        let g = Gate::open(
            &r.state_dir(),
            r.trust(),
            r.trust_domain(),
            r.euid(),
            r.agents(),
            clock,
        )
        .unwrap();
        let stale = r.now();
        let probe = r.signed(1, None);
        r.advance(10);
        let between = signed_for(&r, 2, task_n(1));
        script.lock().unwrap().push_back(None);
        g.stop_task(launcher(1), task_n(1), LaunchSeq(0)).unwrap();
        r.advance(1);
        script.lock().unwrap().push_back(Some(stale));
        let got = go(&g, 2, 1, &probe, &bare(&probe)).unwrap();
        assert!(ran(&g, &got));
        drop(g);
        let at = records_on_disk(&r)[&records::task_key(task_n(1))].0;
        assert!(at >= r.now(), "{at} < {}", r.now());
        let g = r.open_gate().unwrap();
        let got = go(&g, 3, 1, &between, &bare(&between)).unwrap();
        assert!(cut_at_admission(&got));
    }

    #[test]
    fn a_pending_stop_never_reaches_the_merge() {
        let r = rig();
        full_stop_file(&r, &[]);
        r.advance(STOP_RECORDS_MAX as u64);
        let full = records_on_disk(&r);
        let g = r.open_gate().unwrap();
        r.clock_unreadable(true);
        g.stop_task(launcher(1), task_n(STOP_RECORDS_MAX as u16), LaunchSeq(0))
            .unwrap();
        assert_eq!(records_on_disk(&r), full);
        assert_eq!(
            pending_on_disk(&r),
            Pending::from([(records::task_key(task_n(STOP_RECORDS_MAX as u16)), false)])
        );
        r.clock_unreadable(false);
        let fresh = r.signed(1, None);
        let _ = go(&g, 2, 1, &fresh, &bare(&fresh)).unwrap();
        let on_disk = records_on_disk(&r);
        assert!(on_disk
            .get(records::MERGED_KEY)
            .is_some_and(|(at, _)| *at < r.now()));
        assert_eq!(
            on_disk.get(&records::task_key(task_n(STOP_RECORDS_MAX as u16))),
            Some(&(r.now(), false))
        );
    }

    #[test]
    fn a_hold_made_or_lifted_while_the_clock_is_unreadable_is_kept() {
        use crate::suite::{notice, release};
        let hobi = || StopScope::Agent(maknae_proto::AgentName::parse("hobi").unwrap());
        let r = rig();
        let g = r.open_gate().unwrap();
        g.stop_task(launcher(1), task_n(1), LaunchSeq(0)).unwrap();
        g.order(&notice(StopScope::Site)).unwrap();
        r.advance(records::span_ms() + 1);
        r.clock_unreadable(true);
        g.order(&release(StopScope::Site)).unwrap();
        let on_disk = records_on_disk(&r);
        assert!(on_disk.contains_key(&records::task_key(task_n(1))));
        assert!(
            matches!(on_disk.get("site"), Some((_, false))),
            "{on_disk:?}"
        );
        g.order(&notice(StopScope::User(r.euid()))).unwrap();
        g.order(&notice(hobi())).unwrap();
        g.order(&release(hobi())).unwrap();
        assert!(g.observe().unheld_releases.is_empty());
        g.order(&release(hobi())).unwrap();
        assert_eq!(g.observe().unheld_releases, [hobi()]);
        r.clock_unreadable(false);
        r.advance(1);
        let fresh = r.signed(1, None);
        let got = go(&g, 2, 1, &fresh, &bare(&fresh)).unwrap();
        assert!(
            cut_at_admission(&got),
            "the hold made while unreadable stands"
        );
        let on_disk = records_on_disk(&r);
        assert_eq!(on_disk.get("agent:hobi"), Some(&(r.now(), false)));
        g.order(&release(StopScope::User(r.euid()))).unwrap();
        assert_eq!(g.observe().unheld_releases, [hobi()]);
        r.advance(1);
        let later = r.signed(2, None);
        let got = go(&g, 2, 2, &later, &bare(&later)).unwrap();
        assert!(ran(&g, &got));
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

    fn read_only_state(r: &Rig, read_only: bool) {
        let mode = if read_only { 0o500 } else { 0o700 };
        let perms = std::os::unix::fs::PermissionsExt::from_mode(mode);
        std::fs::set_permissions(r.state_dir(), perms).unwrap();
    }

    fn as_root() -> bool {
        maknae_io::effective_uid() == 0
    }

    #[test]
    fn a_stop_that_cannot_be_written_is_not_durable_cuts_and_refuses_every_later_launch() {
        if as_root() {
            return;
        }
        let r = rig();
        let g = r.open_gate().unwrap();
        let first = signed_for(&r, 1, task_n(1));
        let running = go(&g, 1, 1, &first, &bare(&first)).unwrap();
        let before = r.read_state(STOPS_FILE);
        read_only_state(&r, true);
        assert_eq!(
            g.stop_task(launcher(1), task_n(1), LaunchSeq(1)),
            Err(NotDurable)
        );
        assert_eq!(
            g.order(&crate::suite::notice(StopScope::Site)),
            Err(NotDurable)
        );
        assert_eq!(
            g.order(&crate::suite::release(StopScope::Site)),
            Err(NotDurable)
        );
        read_only_state(&r, false);
        assert_eq!(running.cut.now(), Some(Cut::Stopped));
        assert_eq!(r.read_state(STOPS_FILE), before);
        let later = r.signed(2, None);
        assert_eq!(
            go(&g, 2, 1, &later, &bare(&later)).unwrap_err(),
            Refusal::Stops
        );
    }

    #[test]
    fn a_stop_or_release_that_cannot_be_pended_is_not_durable() {
        if as_root() {
            return;
        }
        let r = rig();
        let g = r.open_gate().unwrap();
        g.order(&crate::suite::notice(StopScope::Site)).unwrap();
        r.clock_unreadable(true);
        g.order(&crate::suite::notice(StopScope::User(r.euid())))
            .unwrap();
        read_only_state(&r, true);
        assert_eq!(
            g.order(&crate::suite::release(StopScope::User(r.euid()))),
            Err(NotDurable)
        );
        assert_eq!(
            g.stop_task(launcher(1), task_n(1), LaunchSeq(0)),
            Err(NotDurable)
        );
        read_only_state(&r, false);
        r.clock_unreadable(false);
        let later = r.signed(1, None);
        assert_eq!(
            go(&g, 1, 1, &later, &bare(&later)).unwrap_err(),
            Refusal::Stops
        );
    }

    #[test]
    fn a_release_of_a_damaged_stop_file_is_not_durable() {
        let r = rig();
        let g = r.open_gate().unwrap();
        g.order(&crate::suite::notice(StopScope::Site)).unwrap();
        r.remove_state(STOPS_FILE);
        assert_eq!(
            g.order(&crate::suite::release(StopScope::Site)),
            Err(NotDurable)
        );
        r.clock_unreadable(true);
        assert_eq!(
            g.order(&crate::suite::release(StopScope::Site)),
            Err(NotDurable)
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
    fn a_pending_file_past_the_cap_is_not_durable_and_refuses_every_launch() {
        let r = rig();
        let bytes = largest_under(|count| {
            (0..count)
                .map(|n| (format!("task:{n:0>32}"), false))
                .collect::<Pending>()
        });
        r.write_state(PENDING_FILE, &bytes, 0o600);
        let g = r.open_gate().unwrap();
        r.clock_unreadable(true);
        assert_eq!(
            g.stop_task(launcher(1), task_n(1), LaunchSeq(0)),
            Err(NotDurable)
        );
        assert_eq!(r.read_state(PENDING_FILE), bytes);
        r.clock_unreadable(false);
        let later = r.signed(1, None);
        assert_eq!(
            go(&g, 1, 1, &later, &bare(&later)).unwrap_err(),
            Refusal::Stops
        );
    }

    #[test]
    fn a_state_file_of_exactly_the_read_cap_is_published_and_read_back() {
        use records::Records;
        let r = rig();
        let g = r.open_gate().unwrap();
        let sized = |len: u64| Pending::from([("p".repeat(len as usize), true)]);
        let at_cap = sized(records::RECORD_MAX - 7);
        assert_eq!(at_cap.encode().unwrap().len() as u64, records::RECORD_MAX);
        let mut st = g.lock();
        assert_eq!(g.dir.publish(&mut st.pending, &at_cap), Ok(()));
        assert_eq!(g.dir.held::<Pending>(&mut st.pending), Some(at_cap));
        assert_eq!(
            g.dir
                .publish(&mut st.pending, &sized(records::RECORD_MAX - 6)),
            Err(Unpublished::TooLarge)
        );
    }

    #[test]
    fn the_largest_stop_file_the_cap_allows_is_far_under_the_read_cap() {
        let mut stops = Stops::new();
        for n in 0..STOP_RECORDS_MAX as u16 {
            stops.insert(records::task_key(task_n(n)), (u64::MAX, false));
        }
        stops.insert(records::MERGED_KEY.into(), (u64::MAX, false));
        stops.insert("site".into(), (u64::MAX, true));
        stops.insert(format!("user:{}", u32::MAX), (u64::MAX, true));
        stops.insert(format!("agent:{}", "a".repeat(32)), (u64::MAX, true));
        let mut bytes = Vec::new();
        ciborium::into_writer(&stops, &mut bytes).unwrap();
        assert!(
            (bytes.len() as u64) < records::RECORD_MAX / 8,
            "{}",
            bytes.len()
        );
    }

    #[test]
    fn task_stops_past_the_launcher_cap_widen_to_its_stop_all() {
        let r = rig();
        let g = r.open_gate().unwrap();
        g.lock()
            .launchers
            .entry(launcher(1))
            .or_default()
            .task_stops
            .extend((1..MAX_TASK_STOPS_PER_LAUNCHER as u16).map(|n| (task_n(n), 2)));
        g.stop_task(launcher(1), task_n(0), LaunchSeq(5)).unwrap();
        r.advance(1);
        let running = r.signed(1, None);
        let running = go(&g, 1, 4, &running, &bare(&running)).unwrap();
        assert!(ran(&g, &running));
        let other = r.signed(4, None);
        let other = go(&g, 2, 1, &other, &bare(&other)).unwrap();
        let unregistered = g.register(launcher(1), LaunchSeq(5)).unwrap();
        g.stop_task(
            launcher(1),
            task_n(MAX_TASK_STOPS_PER_LAUNCHER as u16),
            LaunchSeq(3),
        )
        .unwrap();
        assert_eq!(running.cut.now(), Some(Cut::Stopped));
        assert!(ran(&g, &other), "the widening cuts only its own launcher");
        r.advance(1);
        let covered = r.signed(2, None);
        let got = g
            .admit(
                &unregistered,
                &covered,
                &bare(&covered),
                &LaunchInputs::default(),
                None,
            )
            .unwrap();
        assert!(cut_at_admission(&got));
        let past = r.signed(3, None);
        let got = go(&g, 1, 6, &past, &bare(&past)).unwrap();
        assert!(ran(&g, &got));
    }

    #[test]
    fn task_cutoffs_past_the_helper_cap_widen_to_every_registered_launch() {
        let r = rig();
        let g = r.open_gate().unwrap();
        let registered = g.register(launcher(1), LaunchSeq(1)).unwrap();
        let reg = g.register(launcher(1), LaunchSeq(2)).unwrap();
        g.lock()
            .task_cutoffs
            .extend((1..MAX_TASK_CUTOFFS as u16).map(|n| (task_n(n), 1)));
        g.order(&crate::suite::notice(StopScope::Task(task_n(0))))
            .unwrap();
        g.order(&crate::suite::notice(StopScope::Task(task_n(1))))
            .unwrap();
        r.advance(1);
        let before = r.signed(1, None);
        let got = g
            .admit(
                &reg,
                &before,
                &bare(&before),
                &LaunchInputs::default(),
                None,
            )
            .unwrap();
        assert!(
            ran(&g, &got),
            "under the cap a task stop cuts only its task"
        );
        g.order(&crate::suite::notice(StopScope::Task(task_n(
            MAX_TASK_CUTOFFS as u16,
        ))))
        .unwrap();
        r.advance(1);
        let late = r.signed(2, None);
        let got = g
            .admit(
                &registered,
                &late,
                &bare(&late),
                &LaunchInputs::default(),
                None,
            )
            .unwrap();
        assert!(cut_at_admission(&got));
        let fresh = r.signed(3, None);
        let got = go(&g, 1, 3, &fresh, &bare(&fresh)).unwrap();
        assert!(ran(&g, &got));
    }

    #[test]
    fn the_wire_agent_name_rule_is_the_agent_id_rule() {
        let long = "a".repeat(32);
        let longer = "a".repeat(33);
        let corpus = [
            "", "a", &long, &longer, "data", "list", "datas", "list_", "-a", "a-", ".a", "a.",
            "_a", "a_", "a.b", "a-b", "Hobi", "hoBi", "h", "9", "_", "a..b", "a b", "é",
        ];
        for n in corpus {
            assert_eq!(
                maknae_proto::AgentName::parse(n).is_some(),
                AgentId::parse(n).is_ok(),
                "{n:?}"
            );
        }
    }
}
