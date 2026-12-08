//! The gate: it verifies the kernel's signature, refuses a replayed or expired launch, checks the
//! uid, the credential frame and the workspace descriptor, and cuts by task, by launcher, by the
//! dead-man rule, by the kernel's control-plane order and at each launch's deadline. A scope's
//! stop at time S refuses every obligation it covers issued at or before S, and a non-task stop
//! holds the rest until its release; the stop records persist beside the seen ids.
use crate::records::{self, FileState, Held, Seen, Stops};
use crate::{LaunchExit, LaunchInputs};
use maknae_config::AgentId;
use maknae_io::credential::LaunchCredentials;
use maknae_io::{Anchor, AnchorRequired, IoError, StrategyPref};
use maknae_proto::{
    HelperNotice, InvocationId, LaunchSeq, LauncherId, Notice, StopScope, TaskId, WireAttr,
    WireObligation,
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

/// Unix milliseconds.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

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
}

/// A `stop_task` or `stop_all` call that reached the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopRequest {
    Task(TaskId),
    All,
}

#[derive(Debug)]
pub enum GateError {
    StateDir(IoError),
}

/// Why a running launch must end.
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

/// A launch that passed every check, and its cut.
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
    task: Option<TaskId>,
    deadline: u64,
    cut: watch::Sender<Option<Cut>>,
}

#[derive(Default)]
struct LauncherState {
    registered: u64,
    cutoff_all: u64,
}

/// What the suite reads back: every refusal, launch, exit and stop the gate saw. Kept only
/// under `test-support`.
#[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
#[derive(Debug, Clone, Default)]
pub struct Observations {
    pub refusals: Vec<Refusal>,
    /// Every launch that passed its checks and started, in order.
    pub launches: Vec<WireObligation>,
    /// How each launch the gate ended or cut ended, in order.
    pub exits: Vec<(InvocationId, LaunchExit)>,
    pub running: Vec<(InvocationId, Option<TaskId>)>,
    /// Each `stop_task` and `stop_all` call, in order; the dead-man is not one.
    pub stop_requests: Vec<StopRequest>,
    /// Agent names an order named that the gate's map does not hold.
    pub unresolved_agents: Vec<String>,
    /// `Release` orders that lifted nothing.
    pub unheld_releases: Vec<StopScope>,
    pub dropped_launchers: usize,
}

#[derive(Default)]
struct Journal {
    #[cfg(any(test, feature = "test-support"))]
    seen: Observations,
}

impl Journal {
    #[cfg(any(test, feature = "test-support"))]
    fn note(&mut self, f: impl FnOnce(&mut Observations)) {
        f(&mut self.seen);
    }

    #[cfg(not(any(test, feature = "test-support")))]
    fn note(&mut self, _: impl FnOnce(&mut Observations)) {}
}

struct State {
    seen: FileState,
    stops: FileState,
    running: BTreeMap<InvocationId, Running>,
    launchers: BTreeMap<LauncherId, LauncherState>,
    task_cutoffs: BTreeMap<TaskId, u64>,
    registered_all: u64,
    cutoff_helper: u64,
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

    /// Every stop cuts a launch registered at or before it, whenever its obligation was issued.
    fn cut(&self, reg: &Registration, task: Option<TaskId>) -> bool {
        task.and_then(|t| self.task_cutoffs.get(&t))
            .is_some_and(|cutoff| reg.helper_seq <= *cutoff)
            || reg.helper_seq <= self.cutoff_helper
            || self
                .launchers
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
    dir: Anchor,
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
    /// `uid` is the subject uid every obligation must name. A missing seen-id or stop-record file
    /// is a first run; one that cannot be read or decoded refuses every launch and is never
    /// overwritten.
    pub fn open(
        state_dir: &Path,
        trust: Arc<TrustBundle>,
        trust_domain: &str,
        uid: u32,
        agents: BTreeMap<AgentId, u32>,
        clock: Clock,
    ) -> Result<Gate, GateError> {
        let dir = maknae_io::open_anchor(
            state_dir,
            AnchorRequired {
                owner: None,
                mode_mask: Some(0o022),
            },
            StrategyPref::Auto,
        )
        .map_err(GateError::StateDir)?;
        let seen = records::first_run::<Seen>(&dir);
        let stops = records::first_run::<Stops>(&dir);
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
    /// are in flight still cuts it.
    pub fn register(&self, launcher: LauncherId, seq: LaunchSeq) -> Result<Registration, Refusal> {
        let mut st = self.lock();
        st.registered_all += 1;
        let helper_seq = st.registered_all;
        let l = st.launchers.entry(launcher).or_default();
        l.registered = l.registered.max(seq.0);
        Ok(Registration {
            launcher,
            seq: seq.0,
            helper_seq,
        })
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
        let now = (self.clock)();
        verify_launch(
            &self.trust,
            &self.trust_domain,
            signed,
            Duration::from_millis(now),
        )
        .map_err(Refusal::BadSignature)?;
        let deadline = signed_int(signed, "deadline")
            .and_then(|d| u64::try_from(d).ok())
            .filter(|d| *d > now)
            .ok_or(Refusal::Expired)?;
        let issued = signed_int(signed, "issued")
            .and_then(|i| u64::try_from(i).ok())
            .filter(|i| {
                deadline
                    .checked_sub(*i)
                    .is_some_and(|span| span <= records::span_ms())
            })
            .ok_or(Refusal::Issued)?;
        let task = match signed.params.get("task") {
            Some(WireAttr::Str(t)) => t.parse().ok(),
            _ => None,
        };
        let mut st = self.lock();
        let mut seen = self.seen(&mut st, now)?;
        let stops = self.stops(&mut st, now)?;
        if seen.contains_key(&invocation.0) {
            return Err(Refusal::Replayed);
        }
        let uid = i64::from(self.uid);
        if signed_int(signed, "subject.uid") != Some(uid) {
            return Err(Refusal::NotMine);
        }
        if signed.params.contains_key("workspace.root") && !same_directory(signed, workspace) {
            return Err(Refusal::WorkspaceMismatch);
        }
        if !inputs_match(signed, inputs) {
            return Err(Refusal::Inputs);
        }
        seen.insert(invocation.0, deadline);
        if records::publish(&self.dir, &seen).is_err() {
            st.seen = FileState::Damaged;
            return Err(Refusal::Seen);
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
        if deadline <= (self.clock)() {
            return Err(Refusal::Expired);
        }
        st.journal.note(|o| o.launches.push(signed.clone()));
        let (tx, rx) = watch::channel(None);
        st.running.insert(
            invocation,
            Running {
                launcher: reg.launcher,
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
        let mut seen: Seen = records::held_file(&self.dir, &mut st.seen).ok_or(Refusal::Seen)?;
        seen.retain(|_, deadline| *deadline > now);
        Ok(seen)
    }

    /// The stop records, pruned of every released one older than the longest launch span, under
    /// the seen ids' rules.
    fn stops(&self, st: &mut State, now: u64) -> Result<Stops, Refusal> {
        let mut stops: Stops =
            records::held_file(&self.dir, &mut st.stops).ok_or(Refusal::Stops)?;
        let before = stops.len();
        stops.retain(|_, (at, held)| *held || at.saturating_add(records::span_ms()) > now);
        if stops.len() != before && records::publish(&self.dir, &stops).is_err() {
            st.stops = FileState::Damaged;
            return Err(Refusal::Stops);
        }
        Ok(stops)
    }

    /// A record the stop-record file cannot take leaves it damaged, which refuses every launch.
    fn record_stop(&self, st: &mut State, key: String, hold: bool) {
        let now = (self.clock)();
        let Ok(mut stops) = self.stops(st, now) else {
            return;
        };
        let record = stops.entry(key).or_insert((now, hold));
        record.0 = record.0.max(now);
        record.1 |= hold;
        if records::publish(&self.dir, &stops).is_err() {
            st.stops = FileState::Damaged;
        }
    }

    /// Lifts a held stop, keeping its time; false when `key` holds nothing.
    fn release(&self, st: &mut State, key: &str) -> bool {
        let now = (self.clock)();
        let Ok(mut stops) = self.stops(st, now) else {
            return false;
        };
        match stops.get_mut(key) {
            Some((_, held)) if *held => *held = false,
            Some(_) | None => return false,
        }
        if records::publish(&self.dir, &stops).is_err() {
            st.stops = FileState::Damaged;
        }
        true
    }

    fn stop_task_in(&self, st: &mut State, task: TaskId) {
        self.record_stop(st, records::task_key(task), false);
        st.task_cutoffs.insert(task, st.registered_all);
        st.stop_where(Cut::Stopped, |r| r.task == Some(task));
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
    /// or before now.
    pub fn stop_task(&self, launcher: LauncherId, task: TaskId, through: LaunchSeq) {
        let _ = (launcher, through);
        let mut st = self.lock();
        st.journal
            .note(|o| o.stop_requests.push(StopRequest::Task(task)));
        self.stop_task_in(&mut st, task);
    }

    /// Stops what `launcher` registered at or before this call.
    pub fn stop_all(&self, launcher: LauncherId, through: LaunchSeq) {
        let _ = through;
        let mut st = self.lock();
        st.journal.note(|o| o.stop_requests.push(StopRequest::All));
        let l = st.launchers.entry(launcher).or_default();
        l.cutoff_all = l.registered;
        st.stop_where(Cut::Stopped, |r| r.launcher == launcher);
    }

    /// The dead-man: `launcher`'s connection closed, so everything it registered is cut.
    pub fn drop_launcher(&self, launcher: LauncherId) {
        let mut st = self.lock();
        if let Some(l) = st.launchers.get_mut(&launcher) {
            l.cutoff_all = u64::MAX;
        }
        st.stop_where(Cut::Stopped, |r| r.launcher == launcher);
        st.journal.note(|o| o.dropped_launchers += 1);
    }

    /// The kernel's control-plane order. A non-task stop holds until its `Release`; a task stop
    /// has none.
    pub fn order(&self, notice: &Notice<HelperNotice>) {
        let mut st = self.lock();
        match &notice.body {
            HelperNotice::Stop(StopScope::Task(t)) => self.stop_task_in(&mut st, *t),
            HelperNotice::Stop(scope) => {
                if let Some(held) = self.covering(&mut st, scope) {
                    self.record_stop(&mut st, held.key(), true);
                    st.cutoff_helper = st.registered_all;
                    st.stop_where(Cut::Stopped, |_| true);
                }
            }
            HelperNotice::Release(scope) => {
                let lifted = self
                    .covering(&mut st, scope)
                    .is_some_and(|held| self.release(&mut st, &held.key()));
                if !lifted {
                    st.journal.note(|o| o.unheld_releases.push(scope.clone()));
                }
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

    /// Cuts every launch whose deadline has passed.
    pub fn tick(&self) {
        let now = (self.clock)();
        self.lock().stop_where(Cut::Deadline, |r| r.deadline <= now);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn observe(&self) -> Observations {
        let st = self.lock();
        let mut seen = st.journal.seen.clone();
        seen.running = st.running.iter().map(|(id, r)| (*id, r.task)).collect();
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

pub(crate) fn invocation_of(signed: &WireObligation) -> Option<InvocationId> {
    match signed.params.get("invocation.id")? {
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
    signed_int(signed, "workspace.dev") == Some(dev)
        && signed_int(signed, "workspace.ino") == Some(ino)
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

/// Each file is matched to the signed hash beside its own `files.path`, in any order.
fn inputs_match(signed: &WireObligation, inputs: &LaunchInputs) -> bool {
    let stdin = match (signed.params.get("stdin.sha256"), &inputs.stdin) {
        (None, None) => true,
        (Some(WireAttr::Str(want)), Some(got)) => *want == sha256_hex(got),
        _ => false,
    };
    let (Some(paths), Some(hashes)) = (
        signed_list(signed, "files.path"),
        signed_list(signed, "files.sha256"),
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
