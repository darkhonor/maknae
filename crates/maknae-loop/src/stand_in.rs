//! The launch helper's test stand-in (#771): the contract #755's helper must meet. It verifies
//! the kernel's signature, refuses a replayed or expired launch, checks the uid, the credential
//! frame and the workspace descriptor, and stops by task, by launcher, by the dead-man rule, by
//! the kernel's control-plane order and at each launch's deadline. A scope's stop at time S
//! refuses every obligation it covers issued at or before S, and a non-task stop holds the rest
//! until its release; the stop records persist beside the seen ids.
use crate::launch::{LaunchError, LaunchExit, LaunchInputs, Launched, Launcher};
use maknae_config::AgentId;
use maknae_io::credential::LaunchCredentials;
use maknae_io::{AnchorRequired, IoError, IoKind, Mode, StrategyPref, TargetRequired};
use maknae_proto::launch::{
    decode_launch_frame, encode_launch_frame, LAUNCH_FRAME_MAX, MAX_OBLIGATION_SPAN,
};
use maknae_proto::{
    HelperNotice, InvocationId, Notice, StopScope, TaskId, WireAttr, WireObligation,
};
use maknae_vault::launch_sig::{verify_launch, LaunchSignatureError};
use maknae_vault::TrustBundle;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::oneshot;

const SEEN_FILE: &str = "seen-ids";
const STOPS_FILE: &str = "stop-records";
const RECORD_MAX: u64 = 1 << 20;
const TASK_KEY: &str = "task:";
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const WATCH_EVERY: Duration = Duration::from_millis(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behaviour {
    Exit(i32),
    /// Runs until it is stopped or its deadline passes.
    Run,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandInRefusal {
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

/// A `stop_task` or `stop_all` call that reached the stand-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopRequest {
    Task(TaskId),
    All,
}

#[derive(Debug)]
pub enum StandInError {
    RuntimeDir(IoError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileState {
    Held,
    Damaged,
    Gone,
}

/// Each stop's scope key, its helper time and whether it still holds what it covers.
type Stops = BTreeMap<String, (u64, bool)>;

struct Running {
    launcher: u64,
    task: Option<TaskId>,
    deadline: u64,
    exit: oneshot::Sender<LaunchExit>,
}

#[derive(Default)]
struct LauncherState {
    control: Option<UnixStream>,
    registered: u64,
    cutoff_all: u64,
}

struct Registration {
    launcher: u64,
    seq: u64,
    helper_seq: u64,
    task: Option<TaskId>,
}

/// A non-task stop that covers this helper's uid, held until its `Release`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Held {
    Agent(AgentId),
    User(u32),
    Site,
}

impl Held {
    fn key(&self) -> String {
        match self {
            Held::Agent(a) => format!("agent:{}", a.as_str()),
            Held::User(uid) => format!("user:{uid}"),
            Held::Site => "site".into(),
        }
    }
}

fn task_key(task: TaskId) -> String {
    format!("{TASK_KEY}{task}")
}

/// A record covers its task's obligations, and a non-task record covers every obligation here.
fn stopped(stops: &Stops, task: Option<TaskId>, issued: u64) -> bool {
    let own = task.map(task_key);
    stops.iter().any(|(key, (at, held))| {
        let covers = !key.starts_with(TASK_KEY) || own.as_ref() == Some(key);
        covers && (*held || issued <= *at)
    })
}

fn span_ms() -> u64 {
    u64::try_from(MAX_OBLIGATION_SPAN.as_millis()).unwrap_or(u64::MAX)
}

struct State {
    seen: FileState,
    stops: FileState,
    running: BTreeMap<InvocationId, Running>,
    launchers: BTreeMap<u64, LauncherState>,
    next_launcher: u64,
    refusals: Vec<StandInRefusal>,
    launches: Vec<WireObligation>,
    stop_requests: Vec<StopRequest>,
    unresolved: Vec<String>,
    task_cutoffs: BTreeMap<TaskId, u64>,
    registered_all: u64,
    cutoff_helper: u64,
    unheld_releases: Vec<StopScope>,
    exits: Vec<(InvocationId, LaunchExit)>,
    dead_men: usize,
}

impl State {
    fn stop_where(&mut self, stop: impl Fn(&Running) -> bool) {
        let ids: Vec<InvocationId> = self
            .running
            .iter()
            .filter(|(_, r)| stop(r))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(r) = self.running.remove(&id) {
                self.exits.push((id, LaunchExit::Stopped));
                let _ = r.exit.send(LaunchExit::Stopped);
            }
        }
    }

    /// Every stop cuts a launch registered at or before it, whenever its obligation was issued.
    fn cut(&self, reg: &Registration) -> bool {
        reg.task
            .and_then(|t| self.task_cutoffs.get(&t))
            .is_some_and(|cutoff| reg.helper_seq <= *cutoff)
            || reg.helper_seq <= self.cutoff_helper
            || self
                .launchers
                .get(&reg.launcher)
                .is_none_or(|l| reg.seq <= l.cutoff_all)
    }
}

type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

struct Shared {
    runtime: maknae_io::Anchor,
    trust: Arc<TrustBundle>,
    trust_domain: String,
    uid: u32,
    agents: BTreeMap<AgentId, u32>,
    behaviour: Behaviour,
    clock: Clock,
    state: Mutex<State>,
    #[cfg(test)]
    pause: Mutex<Option<Pause>>,
    #[cfg(test)]
    persisted: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

#[cfg(test)]
struct Pause {
    reached: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

/// The stand-in helper. Dropping it leaves its launchers working until they are dropped.
pub struct StandIn {
    shared: Arc<Shared>,
}

/// One front end's connection to the stand-in; dropping it stops everything it started.
pub struct StandInLauncher {
    shared: Arc<Shared>,
    id: u64,
}

impl StandIn {
    /// `clock` is unix milliseconds. A missing seen-id or stop-record file is a first run; one
    /// that cannot be read or decoded refuses every launch and is never overwritten.
    pub fn new(
        runtime_dir: &Path,
        trust: Arc<TrustBundle>,
        trust_domain: &str,
        uid: u32,
        agents: BTreeMap<AgentId, u32>,
        behaviour: Behaviour,
        clock: Clock,
    ) -> Result<Self, StandInError> {
        let runtime = maknae_io::open_anchor(
            runtime_dir,
            AnchorRequired {
                owner: None,
                mode_mask: Some(0o022),
            },
            StrategyPref::Auto,
        )
        .map_err(StandInError::RuntimeDir)?;
        let seen = first_run::<Seen>(&runtime);
        let stops = first_run::<Stops>(&runtime);
        let shared = Arc::new(Shared {
            runtime,
            trust,
            trust_domain: trust_domain.to_owned(),
            uid,
            agents,
            behaviour,
            clock,
            state: Mutex::new(State {
                seen,
                stops,
                running: BTreeMap::new(),
                launchers: BTreeMap::new(),
                next_launcher: 0,
                refusals: Vec::new(),
                launches: Vec::new(),
                stop_requests: Vec::new(),
                unresolved: Vec::new(),
                task_cutoffs: BTreeMap::new(),
                registered_all: 0,
                cutoff_helper: 0,
                unheld_releases: Vec::new(),
                exits: Vec::new(),
                dead_men: 0,
            }),
            #[cfg(test)]
            pause: Mutex::new(None),
            #[cfg(test)]
            persisted: Mutex::new(None),
        });
        let reaper = Arc::downgrade(&shared);
        std::thread::spawn(move || reap(reaper));
        Ok(Self { shared })
    }

    pub fn launcher(&self) -> StandInLauncher {
        let (front, helper) = UnixStream::pair().expect("a control pair");
        let id = {
            let mut st = self.shared.lock();
            st.next_launcher += 1;
            let id = st.next_launcher;
            st.launchers.insert(
                id,
                LauncherState {
                    control: Some(front),
                    ..Default::default()
                },
            );
            id
        };
        let watched = Arc::downgrade(&self.shared);
        std::thread::spawn(move || watch(watched, id, helper));
        StandInLauncher {
            shared: Arc::clone(&self.shared),
            id,
        }
    }

    /// The kernel's control-plane order. A non-task stop holds until its `Release`; a task stop
    /// has none.
    pub fn order(&self, notice: &Notice<HelperNotice>) {
        let shared = &self.shared;
        let mut st = shared.lock();
        match &notice.body {
            HelperNotice::Stop(StopScope::Task(t)) => shared.stop_task_in(&mut st, *t),
            HelperNotice::Stop(scope) => {
                if let Some(held) = shared.covering(&mut st, scope) {
                    shared.record_stop(&mut st, held.key(), true);
                    st.cutoff_helper = st.registered_all;
                    st.stop_where(|_| true);
                }
            }
            HelperNotice::Release(scope) => {
                let lifted = shared
                    .covering(&mut st, scope)
                    .is_some_and(|held| shared.release(&mut st, &held.key()));
                if !lifted {
                    st.unheld_releases.push(scope.clone());
                }
            }
        }
    }

    /// Stops every launch whose deadline has passed.
    pub fn tick(&self) {
        self.shared.tick();
    }

    pub fn running(&self) -> Vec<(InvocationId, Option<TaskId>)> {
        self.shared
            .lock()
            .running
            .iter()
            .map(|(id, r)| (*id, r.task))
            .collect()
    }

    pub fn refusals(&self) -> Vec<StandInRefusal> {
        self.shared.lock().refusals.clone()
    }

    /// Every launch that passed its checks and started, in order.
    pub fn launches(&self) -> Vec<WireObligation> {
        self.shared.lock().launches.clone()
    }

    /// How each launch the stand-in ended or cut ended, in order.
    pub fn exits(&self) -> Vec<(InvocationId, LaunchExit)> {
        self.shared.lock().exits.clone()
    }

    /// `stop_task` and `stop_all` calls from any launcher; the dead-man is not one.
    pub fn stop_calls(&self) -> usize {
        self.shared.lock().stop_requests.len()
    }

    /// Each `stop_task` and `stop_all` call from any launcher, in order.
    pub fn stop_requests(&self) -> Vec<StopRequest> {
        self.shared.lock().stop_requests.clone()
    }

    /// Agent names an order named that `new`'s map does not hold.
    pub fn unresolved_agents(&self) -> Vec<String> {
        self.shared.lock().unresolved.clone()
    }

    /// `Release` orders that lifted nothing.
    pub fn unheld_releases(&self) -> Vec<StopScope> {
        self.shared.lock().unheld_releases.clone()
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn tick(&self) {
        let now = (self.clock)();
        self.lock().stop_where(|r| r.deadline <= now);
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
                    st.unresolved.push(name.as_str().to_owned());
                    return None;
                };
                (self.agents.get(&agent) == Some(&self.uid)).then_some(Held::Agent(agent))
            }
            StopScope::User(uid) => (*uid == self.uid).then_some(Held::User(*uid)),
            StopScope::Site => Some(Held::Site),
        }
    }

    fn register(&self, launcher: u64, signed: &WireObligation) -> Registration {
        let task = match signed.params.get("task") {
            Some(WireAttr::Str(t)) => t.parse().ok(),
            _ => None,
        };
        let mut st = self.lock();
        st.registered_all += 1;
        let helper_seq = st.registered_all;
        let l = st.launchers.entry(launcher).or_default();
        l.registered += 1;
        Registration {
            launcher,
            seq: l.registered,
            helper_seq,
            task,
        }
    }

    fn serve(
        &self,
        mut stream: UnixStream,
        reg: Registration,
        workspace: Option<OwnedFd>,
        inputs: LaunchInputs,
    ) -> Result<oneshot::Receiver<LaunchExit>, StandInRefusal> {
        let signed = read_frame(&mut stream).ok_or(StandInRefusal::Frame)?;
        let credentials = LaunchCredentials::receive_for_test(&mut stream)
            .map_err(|_| StandInRefusal::Credentials)?;
        #[cfg(test)]
        self.paused();
        let invocation = invocation_of(&signed).ok_or(StandInRefusal::Credentials)?;
        if credentials.invocation() != invocation.0 {
            return Err(StandInRefusal::Credentials);
        }
        let now = (self.clock)();
        verify_launch(
            &self.trust,
            &self.trust_domain,
            &signed,
            Duration::from_millis(now),
        )
        .map_err(StandInRefusal::BadSignature)?;
        let deadline = signed_int(&signed, "deadline")
            .and_then(|d| u64::try_from(d).ok())
            .filter(|d| *d > now)
            .ok_or(StandInRefusal::Expired)?;
        let issued = signed_int(&signed, "issued")
            .and_then(|i| u64::try_from(i).ok())
            .filter(|i| {
                deadline
                    .checked_sub(*i)
                    .is_some_and(|span| span <= span_ms())
            })
            .ok_or(StandInRefusal::Issued)?;
        let mut st = self.lock();
        let mut seen = self.seen(&mut st, now)?;
        let stops = self.stops(&mut st, now)?;
        if seen.contains_key(&invocation.0) {
            return Err(StandInRefusal::Replayed);
        }
        let uid = i64::from(self.uid);
        if signed_int(&signed, "subject.uid") != Some(uid) {
            return Err(StandInRefusal::NotMine);
        }
        if signed.params.contains_key("workspace.root") && !same_directory(&signed, workspace) {
            return Err(StandInRefusal::WorkspaceMismatch);
        }
        if !inputs_match(&signed, &inputs) {
            return Err(StandInRefusal::Inputs);
        }
        seen.insert(invocation.0, deadline);
        if publish(&self.runtime, &seen).is_err() {
            st.seen = FileState::Damaged;
            return Err(StandInRefusal::Seen);
        }
        #[cfg(test)]
        if let Some(then) = self
            .persisted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            then();
        }
        let (tx, rx) = oneshot::channel();
        if st.cut(&reg) || stopped(&stops, reg.task, issued) {
            st.exits.push((invocation, LaunchExit::Stopped));
            let _ = tx.send(LaunchExit::Stopped);
            return Ok(rx);
        }
        if deadline <= (self.clock)() {
            return Err(StandInRefusal::Expired);
        }
        st.launches.push(signed);
        match self.behaviour {
            Behaviour::Exit(code) => {
                st.exits.push((invocation, LaunchExit::Code(code)));
                let _ = tx.send(LaunchExit::Code(code));
            }
            Behaviour::Run => {
                st.running.insert(
                    invocation,
                    Running {
                        launcher: reg.launcher,
                        task: reg.task,
                        deadline,
                        exit: tx,
                    },
                );
            }
        }
        Ok(rx)
    }

    /// The seen ids still inside their deadline. A file gone after start, or one that cannot be
    /// read, refuses this launch and every later one.
    fn seen(&self, st: &mut State, now: u64) -> Result<Seen, StandInRefusal> {
        let mut seen: Seen = held_file(&self.runtime, &mut st.seen).ok_or(StandInRefusal::Seen)?;
        seen.retain(|_, deadline| *deadline > now);
        Ok(seen)
    }

    /// The stop records, pruned of every released one older than the longest launch span, under
    /// the seen ids' rules.
    fn stops(&self, st: &mut State, now: u64) -> Result<Stops, StandInRefusal> {
        let mut stops: Stops =
            held_file(&self.runtime, &mut st.stops).ok_or(StandInRefusal::Stops)?;
        let before = stops.len();
        stops.retain(|_, (at, held)| *held || at.saturating_add(span_ms()) > now);
        if stops.len() != before && publish(&self.runtime, &stops).is_err() {
            st.stops = FileState::Damaged;
            return Err(StandInRefusal::Stops);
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
        if publish(&self.runtime, &stops).is_err() {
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
        if publish(&self.runtime, &stops).is_err() {
            st.stops = FileState::Damaged;
        }
        true
    }

    fn stop_task_in(&self, st: &mut State, task: TaskId) {
        self.record_stop(st, task_key(task), false);
        st.task_cutoffs.insert(task, st.registered_all);
        st.stop_where(|r| r.task == Some(task));
    }

    #[cfg(test)]
    fn paused(&self) {
        let pause = self
            .pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(p) = pause {
            let _ = p.reached.send(());
            let _ = p.release.recv_timeout(IO_TIMEOUT);
        }
    }

    fn stop_task(&self, task: TaskId) {
        let mut st = self.lock();
        st.stop_requests.push(StopRequest::Task(task));
        self.stop_task_in(&mut st, task);
    }

    fn stop_all(&self, launcher: u64) {
        let mut st = self.lock();
        st.stop_requests.push(StopRequest::All);
        let l = st.launchers.entry(launcher).or_default();
        l.cutoff_all = l.registered;
        st.stop_where(|r| r.launcher == launcher);
    }

    fn dead_man(&self, launcher: u64) {
        let mut st = self.lock();
        if let Some(l) = st.launchers.get_mut(&launcher) {
            l.cutoff_all = u64::MAX;
        }
        st.stop_where(|r| r.launcher == launcher);
        st.dead_men += 1;
    }
}

impl Launcher for StandInLauncher {
    async fn launch(
        &mut self,
        signed: WireObligation,
        credentials: LaunchCredentials,
        inputs: LaunchInputs,
        workspace: Option<OwnedFd>,
    ) -> Result<Launched, LaunchError> {
        let reg = self.shared.register(self.id, &signed);
        let invocation = invocation_of(&signed).unwrap_or(InvocationId([0; 16]));
        let (mut front, helper) = UnixStream::pair().map_err(|_| LaunchError::Refused)?;
        for s in [&front, &helper] {
            s.set_read_timeout(Some(IO_TIMEOUT))
                .and_then(|()| s.set_write_timeout(Some(IO_TIMEOUT)))
                .map_err(|_| LaunchError::Refused)?;
        }
        let (verdict, answered) = oneshot::channel();
        let shared = Arc::clone(&self.shared);
        std::thread::spawn(move || {
            let served = shared.serve(helper, reg, workspace, inputs);
            if let Err(why) = &served {
                shared.lock().refusals.push(*why);
            }
            let _ = verdict.send(served);
        });
        let frame = encode_launch_frame(&signed);
        let _wrote = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let frame = frame.map_err(|_| std::io::ErrorKind::InvalidData)?;
            front.write_all(&frame)?;
            credentials.send(&mut front)
        })
        .await;
        match answered.await {
            Ok(Ok(exit)) => Ok(Launched::new(invocation, exit)),
            Ok(Err(_)) | Err(_) => Err(LaunchError::Refused),
        }
    }

    async fn stop_task(&mut self, task: TaskId) {
        self.shared.stop_task(task);
    }

    async fn stop_all(&mut self) {
        self.shared.stop_all(self.id);
    }
}

impl Drop for StandInLauncher {
    fn drop(&mut self) {
        let control = self
            .shared
            .lock()
            .launchers
            .get_mut(&self.id)
            .and_then(|l| l.control.take());
        drop(control);
    }
}

/// The helper's end of a launcher's control pair: its close is the dead-man.
fn watch(shared: Weak<Shared>, launcher: u64, mut helper: UnixStream) {
    if helper.set_read_timeout(Some(WATCH_EVERY)).is_err() {
        return;
    }
    let mut byte = [0u8; 1];
    loop {
        match helper.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                if shared.strong_count() == 0 {
                    return;
                }
            }
            Err(_) => break,
        }
    }
    if let Some(shared) = shared.upgrade() {
        shared.dead_man(launcher);
    }
}

/// Ends each launch at its deadline, whatever any launcher does, until the stand-in is gone.
fn reap(shared: Weak<Shared>) {
    while let Some(shared) = shared.upgrade() {
        shared.tick();
        drop(shared);
        std::thread::sleep(WATCH_EVERY);
    }
}

fn read_frame(stream: &mut UnixStream) -> Option<WireObligation> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).ok()?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len > LAUNCH_FRAME_MAX {
        return None;
    }
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&prefix);
    frame.resize(4 + len, 0);
    stream.read_exact(&mut frame[4..]).ok()?;
    decode_launch_frame(&frame).ok()
}

fn invocation_of(signed: &WireObligation) -> Option<InvocationId> {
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
fn same_directory(signed: &WireObligation, workspace: Option<OwnedFd>) -> bool {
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

fn sha256_hex(bytes: &[u8]) -> String {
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

fn record_target() -> TargetRequired {
    TargetRequired {
        owner: None,
        mode_mask: Some(0o077),
        nlink_exactly_one: true,
        regular_file: true,
        max_bytes: Some(RECORD_MAX),
    }
}

type Seen = BTreeMap<[u8; 16], u64>;

/// One of the helper's record files: the seen ids or the stop records.
trait Records: Sized + Default {
    const FILE: &'static str;
    fn decode(bytes: &[u8]) -> Option<Self>;
    fn encode(&self) -> Option<Vec<u8>>;
}

impl Records for Seen {
    const FILE: &'static str = SEEN_FILE;
    fn decode(bytes: &[u8]) -> Option<Self> {
        ciborium::from_reader(bytes).ok()
    }
    fn encode(&self) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(self, &mut bytes).ok()?;
        Some(bytes)
    }
}

impl Records for Stops {
    const FILE: &'static str = STOPS_FILE;
    fn decode(bytes: &[u8]) -> Option<Self> {
        ciborium::from_reader(bytes).ok()
    }
    fn encode(&self) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        ciborium::into_writer(self, &mut bytes).ok()?;
        Some(bytes)
    }
}

/// `Ok(None)` when the file does not exist.
fn read_records<R: Records>(runtime: &maknae_io::Anchor) -> Result<Option<R>, ()> {
    match runtime.read(Path::new(R::FILE), None, record_target()) {
        Ok(out) => R::decode(out.value.as_slice()).map(Some).ok_or(()),
        Err(IoError::Io {
            kind: IoKind::NotFound,
            ..
        }) => Ok(None),
        Err(_) => Err(()),
    }
}

fn publish<R: Records>(runtime: &maknae_io::Anchor, records: &R) -> Result<(), ()> {
    let bytes = records.encode().ok_or(())?;
    runtime
        .publish(Path::new(R::FILE), None, &bytes, Mode(0o600))
        .map(|_| ())
        .map_err(|_| ())
}

/// A file found at start is held; a missing one is created empty, a first run.
fn first_run<R: Records>(runtime: &maknae_io::Anchor) -> FileState {
    match read_records::<R>(runtime) {
        Ok(Some(_)) => FileState::Held,
        Ok(None) => match publish(runtime, &R::default()) {
            Ok(()) => FileState::Held,
            Err(()) => FileState::Damaged,
        },
        Err(()) => FileState::Damaged,
    }
}

/// The file's records while it is held; a file gone after start, or one that cannot be read,
/// is `None` from then on.
fn held_file<R: Records>(runtime: &maknae_io::Anchor, state: &mut FileState) -> Option<R> {
    match state {
        FileState::Held => {}
        FileState::Damaged | FileState::Gone => return None,
    }
    match read_records(runtime) {
        Ok(Some(records)) => Some(records),
        Ok(None) => {
            *state = FileState::Gone;
            None
        }
        Err(()) => {
            *state = FileState::Damaged;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_io::Zeroizing;
    use maknae_vault::test_pki::{TestCa, TRUST_DOMAIN};
    use maknae_vault::PlaneIdentity;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const KEY: PlaneKey = PlaneKey::EcdsaP384Sha384;
    const MINUTE: u64 = 60_000;
    const WAIT: Duration = Duration::from_secs(10);

    struct Rig {
        dir: tempfile::TempDir,
        ca: TestCa,
        kernel: PlaneIdentity,
        now: Arc<AtomicU64>,
        euid: u32,
    }

    fn rig() -> Rig {
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(KEY);
        let kernel = ca.kernel(KEY, None);
        let now = maknae_io::now_since_epoch().unwrap().as_millis() as u64;
        Rig {
            dir: tempfile::tempdir().unwrap(),
            ca,
            kernel,
            now: Arc::new(AtomicU64::new(now)),
            euid: nix::unistd::geteuid().as_raw(),
        }
    }

    impl Rig {
        fn runtime(&self) -> PathBuf {
            self.dir.path().canonicalize().unwrap()
        }

        fn now(&self) -> u64 {
            self.now.load(Ordering::SeqCst)
        }

        fn advance(&self, ms: u64) {
            self.now.fetch_add(ms, Ordering::SeqCst);
        }

        fn stand_in(&self, behaviour: Behaviour) -> StandIn {
            let now = Arc::clone(&self.now);
            StandIn::new(
                &self.runtime(),
                self.ca.trust(),
                TRUST_DOMAIN,
                self.euid,
                BTreeMap::from([
                    (AgentId::parse("hobi").unwrap(), self.euid),
                    (AgentId::parse("jin").unwrap(), self.euid + 1),
                ]),
                behaviour,
                Arc::new(move || now.load(Ordering::SeqCst)),
            )
            .unwrap()
        }

        fn unsigned(&self, id: u8, task: Option<TaskId>) -> WireObligation {
            let mut params = BTreeMap::from([
                (
                    "entry".to_string(),
                    WireAttr::Str("sentinel-771-open".into()),
                ),
                (
                    "invocation.id".to_string(),
                    WireAttr::Str(InvocationId([id; 16]).to_hex()),
                ),
                (
                    "deadline".to_string(),
                    WireAttr::Int((self.now() + MINUTE) as i64),
                ),
                ("issued".to_string(), WireAttr::Int(self.now() as i64)),
                (
                    "subject.uid".to_string(),
                    WireAttr::Int(i64::from(self.euid)),
                ),
                (
                    "network.sites".to_string(),
                    WireAttr::Set(vec!["github.com".into()]),
                ),
                (
                    "workspace.mask".to_string(),
                    WireAttr::List(vec!["/w/.env".into()]),
                ),
                ("executes_workspace".to_string(), WireAttr::Bool(false)),
            ]);
            if let Some(t) = task {
                params.insert("task".into(), WireAttr::Str(t.to_string()));
            }
            WireObligation {
                id: "tool.launch".into(),
                params,
                signature: None,
            }
        }

        fn sign(&self, ob: WireObligation) -> WireObligation {
            maknae_vault::launch_sig::sign_launch(&self.kernel, ob).unwrap()
        }

        fn signed(&self, id: u8, task: Option<TaskId>) -> WireObligation {
            self.sign(self.unsigned(id, task))
        }

        /// Signed over `dir`'s identity, with `workspace.root` naming it.
        fn mounting(&self, id: u8, dir: &Path) -> WireObligation {
            let fd = maknae_io::open_directory_for_delegation(dir).unwrap();
            let at = maknae_io::directory_identity(fd.as_fd()).unwrap();
            let mut ob = self.unsigned(id, None);
            ob.params.insert(
                "workspace.root".into(),
                WireAttr::Str(dir.to_str().unwrap().into()),
            );
            ob.params
                .insert("workspace.dev".into(), WireAttr::Int(at.dev as i64));
            ob.params
                .insert("workspace.ino".into(), WireAttr::Int(at.ino as i64));
            self.sign(ob)
        }

        fn seen_file(&self) -> PathBuf {
            self.runtime().join(SEEN_FILE)
        }

        fn seen_ids(&self) -> BTreeMap<[u8; 16], u64> {
            ciborium::from_reader(std::fs::read(self.seen_file()).unwrap().as_slice()).unwrap()
        }
    }

    fn task(n: u8) -> TaskId {
        TaskId([n; 16])
    }

    async fn launch_with(
        l: &mut StandInLauncher,
        ob: WireObligation,
        credentials: LaunchCredentials,
        inputs: LaunchInputs,
        workspace: Option<OwnedFd>,
    ) -> Result<Launched, LaunchError> {
        tokio::time::timeout(WAIT, l.launch(ob, credentials, inputs, workspace))
            .await
            .expect("the launch answers within its bound")
    }

    async fn launch(l: &mut StandInLauncher, ob: WireObligation) -> Result<Launched, LaunchError> {
        let id = invocation_of(&ob).unwrap();
        launch_with(
            l,
            ob,
            LaunchCredentials::new(id.0),
            LaunchInputs::default(),
            None,
        )
        .await
    }

    async fn exit_of(launched: Launched) -> LaunchExit {
        tokio::time::timeout(WAIT, launched.exit())
            .await
            .expect("the launch ends within its bound")
            .unwrap()
    }

    async fn until_running(s: &StandIn, n: usize) {
        let deadline = std::time::Instant::now() + WAIT;
        while s.running().len() != n {
            assert!(
                std::time::Instant::now() < deadline,
                "running {:?}, wanted {n}",
                s.running()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn nothing_ran(s: &StandIn) {
        assert!(s.running().is_empty(), "{:?}", s.running());
        assert!(s.launches().is_empty(), "{:?}", s.launches());
    }

    #[tokio::test]
    async fn a_deadline_that_passes_during_acceptance_refuses_the_launch() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let mut l = s.launcher();
        let ob = r.signed(1, None);
        let now = Arc::clone(&r.now);
        *s.shared.persisted.lock().unwrap() = Some(Box::new(move || {
            now.fetch_add(MINUTE, Ordering::SeqCst);
        }));
        assert_eq!(launch(&mut l, ob).await.unwrap_err(), LaunchError::Refused);
        assert_eq!(s.refusals(), [StandInRefusal::Expired]);
        nothing_ran(&s);
        assert!(s.exits().is_empty(), "{:?}", s.exits());
        assert!(r.seen_ids().contains_key(&[1; 16]), "the id stays spent");
    }

    #[tokio::test]
    async fn a_signed_launch_starts_and_exits_with_its_status() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(3));
        let mut l = s.launcher();
        let launched = launch(&mut l, r.signed(1, None)).await.unwrap();
        assert_eq!(launched.invocation, InvocationId([1; 16]));
        assert_eq!(exit_of(launched).await, LaunchExit::Code(3));
        assert_eq!(s.launches().len(), 1);
        assert!(s.refusals().is_empty());
        assert!(s.running().is_empty());
    }

    #[tokio::test]
    async fn an_edited_obligation_is_refused_by_the_stand_in() {
        type Edit = fn(&mut BTreeMap<String, WireAttr>);
        let edits: [(&str, Edit); 8] = [
            ("workspace.mask dropped", |p| {
                p.remove("workspace.mask");
            }),
            ("network.sites widened", |p| {
                p.insert(
                    "network.sites".into(),
                    WireAttr::Set(vec!["github.com".into(), "evil.example".into()]),
                );
            }),
            ("workspace.root changed", |p| {
                p.insert("workspace.root".into(), WireAttr::Str("/elsewhere".into()));
            }),
            ("workspace.ino changed", |p| {
                let WireAttr::Int(ino) = p["workspace.ino"] else {
                    unreachable!()
                };
                p.insert("workspace.ino".into(), WireAttr::Int(ino + 1));
            }),
            ("executes_workspace flipped", |p| {
                p.insert("executes_workspace".into(), WireAttr::Bool(true));
            }),
            ("deadline extended", |p| {
                let WireAttr::Int(d) = p["deadline"] else {
                    unreachable!()
                };
                p.insert("deadline".into(), WireAttr::Int(d + MINUTE as i64));
            }),
            ("issued moved past a stop", |p| {
                let WireAttr::Int(i) = p["issued"] else {
                    unreachable!()
                };
                p.insert("issued".into(), WireAttr::Int(i + MINUTE as i64));
            }),
            ("invocation.id swapped", |p| {
                p.insert(
                    "invocation.id".into(),
                    WireAttr::Str(InvocationId([0xee; 16]).to_hex()),
                );
            }),
        ];
        let r = rig();
        let a = r.runtime().join("a");
        std::fs::create_dir(&a).unwrap();
        let s = r.stand_in(Behaviour::Run);
        let mut l = s.launcher();
        for (n, (what, edit)) in edits.into_iter().enumerate() {
            let mut ob = r.mounting(n as u8 + 1, &a);
            edit(&mut ob.params);
            let fd = maknae_io::open_directory_for_delegation(&a).unwrap();
            let id = invocation_of(&ob).unwrap();
            let got = launch_with(
                &mut l,
                ob,
                LaunchCredentials::new(id.0),
                LaunchInputs::default(),
                Some(fd),
            )
            .await;
            assert_eq!(got.unwrap_err(), LaunchError::Refused, "{what}");
            assert_eq!(
                s.refusals().last(),
                Some(&StandInRefusal::BadSignature(
                    LaunchSignatureError::BadSignature
                )),
                "{what}"
            );
            nothing_ran(&s);
        }
        let fd = maknae_io::open_directory_for_delegation(&a).unwrap();
        let ob = r.mounting(9, &a);
        let got = launch_with(
            &mut l,
            ob,
            LaunchCredentials::new([9; 16]),
            LaunchInputs::default(),
            Some(fd),
        )
        .await;
        assert!(got.is_ok(), "the unedited control launches");
        assert_eq!(s.running().len(), 1);
    }

    async fn mounted(
        s: &StandIn,
        ob: WireObligation,
        dir: Option<&Path>,
    ) -> Result<Launched, LaunchError> {
        let id = invocation_of(&ob).unwrap();
        let fd = dir.map(|d| maknae_io::open_directory_for_delegation(d).unwrap());
        launch_with(
            &mut s.launcher(),
            ob,
            LaunchCredentials::new(id.0),
            LaunchInputs::default(),
            fd,
        )
        .await
    }

    #[tokio::test]
    async fn a_launcher_handed_another_directory_is_refused() {
        let r = rig();
        let (a, b) = (r.runtime().join("a"), r.runtime().join("b"));
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        let s = r.stand_in(Behaviour::Exit(0));
        let got = mounted(&s, r.mounting(1, &a), Some(&b)).await;
        assert_eq!(got.unwrap_err(), LaunchError::Refused);
        assert_eq!(s.refusals(), [StandInRefusal::WorkspaceMismatch]);
        nothing_ran(&s);
        let got = mounted(&s, r.mounting(2, &a), Some(&a)).await.unwrap();
        assert_eq!(exit_of(got).await, LaunchExit::Code(0));
    }

    #[tokio::test]
    async fn a_mounting_launch_with_no_descriptor_is_refused() {
        let r = rig();
        let a = r.runtime().join("a");
        std::fs::create_dir(&a).unwrap();
        let s = r.stand_in(Behaviour::Exit(0));
        let got = mounted(&s, r.mounting(1, &a), None).await;
        assert_eq!(got.unwrap_err(), LaunchError::Refused);
        assert_eq!(s.refusals(), [StandInRefusal::WorkspaceMismatch]);
        nothing_ran(&s);
    }

    #[tokio::test]
    async fn a_directory_renamed_after_signing_is_launched_on_the_signed_inode() {
        let r = rig();
        let a = r.runtime().join("a");
        std::fs::create_dir(&a).unwrap();
        let first = r.mounting(1, &a);
        let second = r.mounting(2, &a);
        let original = maknae_io::open_directory_for_delegation(&a).unwrap();
        std::fs::rename(&a, r.runtime().join("moved")).unwrap();
        std::fs::create_dir(&a).unwrap();
        let s = r.stand_in(Behaviour::Exit(0));
        let got = launch_with(
            &mut s.launcher(),
            first,
            LaunchCredentials::new([1; 16]),
            LaunchInputs::default(),
            Some(original),
        )
        .await
        .unwrap();
        assert_eq!(exit_of(got).await, LaunchExit::Code(0));
        let got = mounted(&s, second, Some(&a)).await;
        assert_eq!(got.unwrap_err(), LaunchError::Refused);
        assert_eq!(s.refusals(), [StandInRefusal::WorkspaceMismatch]);
        assert_eq!(s.launches().len(), 1);
    }

    #[tokio::test]
    async fn a_launch_for_another_uid_is_refused() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut ob = r.unsigned(1, None);
        ob.params
            .insert("subject.uid".into(), WireAttr::Int(i64::from(r.euid) + 1));
        let got = launch(&mut s.launcher(), r.sign(ob)).await;
        assert_eq!(got.unwrap_err(), LaunchError::Refused);
        assert_eq!(s.refusals(), [StandInRefusal::NotMine]);
        nothing_ran(&s);
    }

    #[tokio::test]
    async fn a_credential_frame_for_another_invocation_is_refused() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let got = launch_with(
            &mut s.launcher(),
            r.signed(1, None),
            LaunchCredentials::new([9; 16]),
            LaunchInputs::default(),
            None,
        )
        .await;
        assert_eq!(got.unwrap_err(), LaunchError::Refused);
        assert_eq!(s.refusals(), [StandInRefusal::Credentials]);
        nothing_ran(&s);
    }

    #[tokio::test]
    async fn a_reused_invocation_id_is_refused() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut l = s.launcher();
        let ob = r.signed(1, None);
        launch(&mut l, ob.clone()).await.unwrap();
        assert_eq!(launch(&mut l, ob).await.unwrap_err(), LaunchError::Refused);
        assert_eq!(s.refusals(), [StandInRefusal::Replayed]);
        assert_eq!(s.launches().len(), 1);
    }

    #[tokio::test]
    async fn a_past_deadline_is_refused() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut ob = r.unsigned(1, None);
        ob.params
            .insert("deadline".into(), WireAttr::Int(r.now() as i64));
        let got = launch(&mut s.launcher(), r.sign(ob)).await;
        assert_eq!(got.unwrap_err(), LaunchError::Refused);
        assert_eq!(s.refusals(), [StandInRefusal::Expired]);
        nothing_ran(&s);
        let mut ob = r.unsigned(2, None);
        ob.params
            .insert("deadline".into(), WireAttr::Int(r.now() as i64 + 1));
        launch(&mut s.launcher(), r.sign(ob)).await.unwrap();
    }

    #[tokio::test]
    async fn a_restarted_stand_in_refuses_a_replay() {
        let r = rig();
        let ob = r.signed(1, None);
        let first = r.stand_in(Behaviour::Exit(0));
        launch(&mut first.launcher(), ob.clone()).await.unwrap();
        drop(first);
        let again = r.stand_in(Behaviour::Exit(0));
        assert_eq!(
            launch(&mut again.launcher(), ob).await.unwrap_err(),
            LaunchError::Refused
        );
        assert_eq!(again.refusals(), [StandInRefusal::Replayed]);
    }

    #[tokio::test]
    async fn seen_ids_past_their_deadline_are_pruned() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut l = s.launcher();
        launch(&mut l, r.signed(1, None)).await.unwrap();
        assert_eq!(r.seen_ids().into_keys().collect::<Vec<_>>(), [[1; 16]]);
        r.advance(MINUTE);
        launch(&mut l, r.signed(2, None)).await.unwrap();
        let seen = r.seen_ids();
        assert_eq!(seen.keys().collect::<Vec<_>>(), [&[2; 16]]);
        assert_eq!(seen[&[2; 16]], r.now() + MINUTE);
    }

    #[tokio::test]
    async fn a_first_run_creates_the_seen_file() {
        let r = rig();
        assert!(!r.seen_file().exists());
        let s = r.stand_in(Behaviour::Exit(0));
        assert!(r.seen_ids().is_empty());
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(r.seen_file()).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);
        launch(&mut s.launcher(), r.signed(1, None)).await.unwrap();
    }

    #[tokio::test]
    async fn a_corrupt_seen_file_refuses_every_launch() {
        let r = rig();
        let garbage = b"\xff\x00sentinel-771-not-cbor".to_vec();
        std::fs::write(r.seen_file(), &garbage).unwrap();
        std::fs::set_permissions(
            r.seen_file(),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut l = s.launcher();
        for id in [1, 2] {
            assert_eq!(
                launch(&mut l, r.signed(id, None)).await.unwrap_err(),
                LaunchError::Refused
            );
        }
        assert_eq!(s.refusals(), [StandInRefusal::Seen, StandInRefusal::Seen]);
        assert_eq!(std::fs::read(r.seen_file()).unwrap(), garbage);
        nothing_ran(&s);
    }

    #[tokio::test]
    async fn a_seen_file_removed_after_start_refuses_every_launch() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut l = s.launcher();
        launch(&mut l, r.signed(1, None)).await.unwrap();
        std::fs::remove_file(r.seen_file()).unwrap();
        for id in [2, 3] {
            assert_eq!(
                launch(&mut l, r.signed(id, None)).await.unwrap_err(),
                LaunchError::Refused
            );
        }
        assert_eq!(s.refusals(), [StandInRefusal::Seen, StandInRefusal::Seen]);
        assert!(!r.seen_file().exists());
        assert_eq!(s.launches().len(), 1);
    }

    #[tokio::test]
    async fn a_launch_running_at_its_deadline_is_stopped_with_no_stop_from_the_launcher() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let mut l = s.launcher();
        let launched = launch(&mut l, r.signed(1, Some(task(1)))).await.unwrap();
        s.tick();
        assert_eq!(s.running(), [(InvocationId([1; 16]), Some(task(1)))]);
        r.advance(MINUTE);
        s.tick();
        assert_eq!(exit_of(launched).await, LaunchExit::Stopped);
        assert!(s.running().is_empty());
        assert_eq!(s.stop_calls(), 0);
    }

    #[tokio::test]
    async fn stop_task_stops_only_that_tasks_work() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let mut l = s.launcher();
        let a = launch(&mut l, r.signed(1, Some(task(0xa)))).await.unwrap();
        let _b = launch(&mut l, r.signed(2, Some(task(0xb)))).await.unwrap();
        l.stop_task(task(0xa)).await;
        assert_eq!(exit_of(a).await, LaunchExit::Stopped);
        assert_eq!(s.running(), [(InvocationId([2; 16]), Some(task(0xb)))]);
        assert_eq!(s.stop_requests(), [StopRequest::Task(task(0xa))]);
        let mut another = s.launcher();
        let later = launch(&mut another, r.signed(3, Some(task(0xa))))
            .await
            .unwrap();
        assert_eq!(later.invocation, InvocationId([3; 16]));
        assert!(s
            .exits()
            .contains(&(InvocationId([3; 16]), LaunchExit::Stopped)));
        assert_eq!(
            exit_of(later).await,
            LaunchExit::Stopped,
            "an obligation issued at the stop never launches, from any launcher"
        );
        let other = launch(&mut l, r.signed(4, Some(task(0xc)))).await.unwrap();
        assert_eq!(
            s.running(),
            [
                (InvocationId([2; 16]), Some(task(0xb))),
                (InvocationId([4; 16]), Some(task(0xc)))
            ]
        );
        assert_eq!(s.launches().len(), 3, "the cut launch never started");
        drop(other);
    }

    #[tokio::test]
    async fn a_stopped_task_launches_again_only_on_obligations_issued_after_the_stop() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let mut l = s.launcher();
        let running = launch(&mut l, r.signed(1, Some(task(1)))).await.unwrap();
        let unused = r.signed(2, Some(task(1)));
        r.advance(1);
        l.stop_task(task(1)).await;
        assert_eq!(exit_of(running).await, LaunchExit::Stopped);
        r.advance(1);
        let fresh = launch(&mut l, r.signed(3, Some(task(1)))).await.unwrap();
        assert_eq!(s.running(), [(fresh.invocation, Some(task(1)))]);
        let stale = launch(&mut l, unused).await.unwrap();
        assert_eq!(exit_of(stale).await, LaunchExit::Stopped);
        assert_eq!(
            s.launches().len(),
            2,
            "the pre-stop obligation never started"
        );
        assert!(s.refusals().is_empty(), "{:?}", s.refusals());
    }

    #[tokio::test]
    async fn an_obligation_issued_exactly_at_the_stop_is_refused() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let mut l = s.launcher();
        let at = r.signed(1, Some(task(1)));
        l.stop_task(task(1)).await;
        let got = launch(&mut l, at).await.unwrap();
        assert_eq!(exit_of(got).await, LaunchExit::Stopped);
        r.advance(1);
        let _after = launch(&mut l, r.signed(2, Some(task(1)))).await.unwrap();
        assert_eq!(s.running().len(), 1);
    }

    #[tokio::test]
    async fn a_restarted_stand_in_still_refuses_a_pre_stop_obligation() {
        let r = rig();
        let unused = r.signed(1, Some(task(1)));
        let site = r.signed(2, Some(task(2)));
        let first = r.stand_in(Behaviour::Run);
        first.launcher().stop_task(task(1)).await;
        first.order(&notice(StopScope::Site));
        first.order(&release(StopScope::Site));
        drop(first);
        r.advance(1);
        let again = r.stand_in(Behaviour::Run);
        let mut l = again.launcher();
        for stale in [unused, site] {
            let got = launch(&mut l, stale).await.unwrap();
            assert_eq!(exit_of(got).await, LaunchExit::Stopped);
        }
        nothing_ran(&again);
        let _fresh = launch(&mut l, r.signed(3, Some(task(1)))).await.unwrap();
        assert_eq!(again.running().len(), 1);
    }

    #[tokio::test]
    async fn a_restarted_stand_in_still_holds_an_unreleased_scope_stop() {
        let r = rig();
        let first = r.stand_in(Behaviour::Run);
        first.order(&notice(StopScope::Site));
        drop(first);
        r.advance(1);
        let again = r.stand_in(Behaviour::Run);
        let mut l = again.launcher();
        let got = launch(&mut l, r.signed(1, None)).await.unwrap();
        assert_eq!(exit_of(got).await, LaunchExit::Stopped);
        nothing_ran(&again);
        again.order(&release(StopScope::Site));
        assert!(again.unheld_releases().is_empty());
        r.advance(1);
        let _fresh = launch(&mut l, r.signed(2, None)).await.unwrap();
        assert_eq!(again.running().len(), 1);
    }

    fn stop_records(r: &Rig) -> Stops {
        ciborium::from_reader(
            std::fs::read(r.runtime().join(STOPS_FILE))
                .unwrap()
                .as_slice(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn stop_records_are_pruned_after_the_longest_span() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut l = s.launcher();
        let at = r.now();
        l.stop_task(task(1)).await;
        s.order(&notice(StopScope::User(r.euid)));
        assert_eq!(
            stop_records(&r),
            BTreeMap::from([
                (task_key(task(1)), (at, false)),
                (format!("user:{}", r.euid), (at, true)),
            ])
        );
        s.order(&release(StopScope::User(r.euid)));
        r.advance(span_ms() - 1);
        launch(&mut l, r.signed(1, Some(task(2)))).await.unwrap();
        assert_eq!(stop_records(&r).len(), 2, "kept until S + span");
        r.advance(1);
        launch(&mut l, r.signed(2, Some(task(2)))).await.unwrap();
        assert!(stop_records(&r).is_empty(), "{:?}", stop_records(&r));
    }

    #[tokio::test]
    async fn a_held_stop_is_never_pruned() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut l = s.launcher();
        s.order(&notice(StopScope::Site));
        r.advance(span_ms() * 2);
        let got = launch(&mut l, r.signed(1, None)).await.unwrap();
        assert_eq!(exit_of(got).await, LaunchExit::Stopped);
        assert_eq!(stop_records(&r).len(), 1);
    }

    #[tokio::test]
    async fn a_corrupt_stop_record_file_refuses_every_launch() {
        let r = rig();
        let garbage = b"\xff\x00sentinel-771-not-cbor".to_vec();
        let path = r.runtime().join(STOPS_FILE);
        std::fs::write(&path, &garbage).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut l = s.launcher();
        for id in [1, 2] {
            assert_eq!(
                launch(&mut l, r.signed(id, None)).await.unwrap_err(),
                LaunchError::Refused
            );
        }
        l.stop_task(task(1)).await;
        assert_eq!(s.refusals(), [StandInRefusal::Stops, StandInRefusal::Stops]);
        assert_eq!(std::fs::read(&path).unwrap(), garbage);
        nothing_ran(&s);
    }

    #[tokio::test]
    async fn a_stop_record_file_removed_after_start_refuses_every_launch() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut l = s.launcher();
        launch(&mut l, r.signed(1, None)).await.unwrap();
        std::fs::remove_file(r.runtime().join(STOPS_FILE)).unwrap();
        l.stop_task(task(1)).await;
        for id in [2, 3] {
            assert_eq!(
                launch(&mut l, r.signed(id, None)).await.unwrap_err(),
                LaunchError::Refused
            );
        }
        assert_eq!(s.refusals(), [StandInRefusal::Stops, StandInRefusal::Stops]);
        assert!(!r.runtime().join(STOPS_FILE).exists());
        assert_eq!(s.launches().len(), 1);
    }

    #[tokio::test]
    async fn an_obligation_with_no_issued_time_or_over_the_span_is_refused() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut l = s.launcher();
        type Edit = fn(&Rig, &mut BTreeMap<String, WireAttr>);
        let edits: [Edit; 4] = [
            |_, p| {
                p.remove("issued");
            },
            |_, p| {
                p.insert("issued".into(), WireAttr::Str("now".into()));
            },
            |r, p| {
                let deadline = r.now() + MINUTE;
                p.insert("issued".into(), WireAttr::Int((deadline + 1) as i64));
            },
            |r, p| {
                let deadline = r.now() + MINUTE;
                p.insert(
                    "issued".into(),
                    WireAttr::Int((deadline - span_ms() - 1) as i64),
                );
            },
        ];
        for (n, edit) in edits.into_iter().enumerate() {
            let mut ob = r.unsigned(n as u8 + 1, None);
            edit(&r, &mut ob.params);
            let got = launch(&mut l, r.sign(ob)).await;
            assert_eq!(got.unwrap_err(), LaunchError::Refused, "case {n}");
            assert_eq!(
                s.refusals().last(),
                Some(&StandInRefusal::Issued),
                "case {n}"
            );
        }
        nothing_ran(&s);
        let mut ob = r.unsigned(9, None);
        let deadline = r.now() + MINUTE;
        ob.params.insert(
            "issued".into(),
            WireAttr::Int((deadline - span_ms()) as i64),
        );
        launch(&mut l, r.sign(ob)).await.unwrap();
    }

    #[tokio::test]
    async fn stop_all_stops_everything_this_launcher_started_and_nothing_else() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let (mut one, mut two) = (s.launcher(), s.launcher());
        let a = launch(&mut one, r.signed(1, Some(task(1)))).await.unwrap();
        let b = launch(&mut one, r.signed(2, Some(task(2)))).await.unwrap();
        let _c = launch(&mut two, r.signed(3, Some(task(1)))).await.unwrap();
        one.stop_all().await;
        assert_eq!(exit_of(a).await, LaunchExit::Stopped);
        assert_eq!(exit_of(b).await, LaunchExit::Stopped);
        assert_eq!(s.running(), [(InvocationId([3; 16]), Some(task(1)))]);
        assert_eq!(s.stop_requests(), [StopRequest::All]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_between_write_and_register_still_stops_the_launch() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let (reached, at_pause) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        *s.shared.pause.lock().unwrap() = Some(Pause {
            reached,
            release: released,
        });
        let mut l = s.launcher();
        let id = l.id;
        let ob = r.signed(1, Some(task(1)));
        let launching = tokio::spawn(async move {
            let got = launch(&mut l, ob).await;
            (l, got)
        });
        tokio::task::spawn_blocking(move || at_pause.recv_timeout(WAIT))
            .await
            .unwrap()
            .expect("the frames were written");
        s.shared.stop_all(id);
        release.send(()).unwrap();
        let (_l, got) = launching.await.unwrap();
        assert_eq!(exit_of(got.unwrap()).await, LaunchExit::Stopped);
        assert!(s.running().is_empty());
        s.tick();
        assert!(s.running().is_empty());
        assert_eq!(s.stop_calls(), 1);
    }

    /// The launch future, polled until the stand-in's thread holds the frames at the hook, then dropped.
    async fn held_at_the_hook(
        s: &StandIn,
        l: &mut StandInLauncher,
        ob: WireObligation,
    ) -> std::sync::mpsc::Sender<()> {
        let (reached, at_pause) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        *s.shared.pause.lock().unwrap() = Some(Pause {
            reached,
            release: released,
        });
        let id = invocation_of(&ob).unwrap();
        tokio::select! {
            _ = l.launch(ob, LaunchCredentials::new(id.0), LaunchInputs::default(), None) => {
                panic!("the launch answered past the hook")
            }
            got = tokio::task::spawn_blocking(move || at_pause.recv_timeout(WAIT)) => {
                got.unwrap().expect("the frames were written");
            }
        }
        release
    }

    async fn until_exit(s: &StandIn, id: InvocationId) -> LaunchExit {
        let deadline = std::time::Instant::now() + WAIT;
        loop {
            if let Some((_, exit)) = s.exits().into_iter().find(|(i, _)| *i == id) {
                return exit;
            }
            assert!(std::time::Instant::now() < deadline, "{id:?} never ended");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_task_stop_after_the_launch_future_is_dropped_still_cuts_it() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let mut l = s.launcher();
        let release = held_at_the_hook(&s, &mut l, r.signed(1, Some(task(1)))).await;
        l.stop_task(task(1)).await;
        release.send(()).unwrap();
        assert_eq!(
            until_exit(&s, InvocationId([1; 16])).await,
            LaunchExit::Stopped
        );
        assert!(s.running().is_empty());
        assert_eq!(s.stop_calls(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_launcher_dropped_while_a_launch_is_in_flight_cuts_it() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let mut l = s.launcher();
        let release = held_at_the_hook(&s, &mut l, r.signed(1, Some(task(1)))).await;
        drop(l);
        let deadline = std::time::Instant::now() + WAIT;
        while s.shared.lock().dead_men == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the dead-man never ran"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        release.send(()).unwrap();
        assert_eq!(
            until_exit(&s, InvocationId([1; 16])).await,
            LaunchExit::Stopped
        );
        assert!(s.running().is_empty());
        assert_eq!(s.stop_calls(), 0);
    }

    #[tokio::test]
    async fn dropping_the_launcher_stops_what_it_started() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let (mut one, mut two) = (s.launcher(), s.launcher());
        let a = launch(&mut one, r.signed(1, Some(task(1)))).await.unwrap();
        let _b = launch(&mut two, r.signed(2, Some(task(1)))).await.unwrap();
        drop(one);
        assert_eq!(exit_of(a).await, LaunchExit::Stopped);
        until_running(&s, 1).await;
        assert_eq!(s.running(), [(InvocationId([2; 16]), Some(task(1)))]);
        assert_eq!(s.stop_calls(), 0);
    }

    fn notice(scope: StopScope) -> Notice<HelperNotice> {
        Notice {
            id: maknae_proto::NoticeId([7; 16]),
            task: None,
            body: HelperNotice::Stop(scope),
        }
    }

    #[tokio::test]
    async fn a_helper_stop_order_stops_by_scope() {
        let euid = rig().euid;
        let name = |n: &str| maknae_proto::AgentName::parse(n).unwrap();
        let cases: [(StopScope, &[u8]); 8] = [
            (StopScope::Task(task(1)), &[1]),
            (StopScope::Agent(name("hobi")), &[1, 2]),
            (StopScope::Agent(name("jin")), &[]),
            (StopScope::Agent(name("sentinel-771-nobody")), &[]),
            (StopScope::User(euid), &[1, 2]),
            (StopScope::User(euid + 1), &[]),
            (StopScope::Site, &[1, 2]),
            (StopScope::Task(task(3)), &[]),
        ];
        for (n, (scope, stopped)) in cases.into_iter().enumerate() {
            let r = rig();
            let s = r.stand_in(Behaviour::Run);
            let mut l = s.launcher();
            let base = n as u8 * 2;
            let a = launch(&mut l, r.signed(base + 1, Some(task(1))))
                .await
                .unwrap();
            let b = launch(&mut l, r.signed(base + 2, Some(task(2))))
                .await
                .unwrap();
            s.order(&notice(scope.clone()));
            let want: Vec<_> = [(a, 1u8), (b, 2u8)]
                .into_iter()
                .filter(|(_, t)| !stopped.contains(t))
                .map(|(h, t)| (h.invocation, Some(task(t))))
                .collect();
            assert_eq!(s.running(), want, "{scope:?}");
            assert_eq!(s.stop_calls(), 0, "{scope:?}");
            let unresolved =
                matches!(&scope, StopScope::Agent(a) if a.as_str() == "sentinel-771-nobody");
            assert_eq!(
                s.unresolved_agents(),
                if unresolved {
                    vec!["sentinel-771-nobody".to_string()]
                } else {
                    vec![]
                },
                "{scope:?}"
            );
        }
    }

    fn covering_scopes(r: &Rig) -> [StopScope; 3] {
        [
            StopScope::Agent(maknae_proto::AgentName::parse("hobi").unwrap()),
            StopScope::User(r.euid),
            StopScope::Site,
        ]
    }

    fn release(scope: StopScope) -> Notice<HelperNotice> {
        Notice {
            id: maknae_proto::NoticeId([8; 16]),
            task: None,
            body: HelperNotice::Release(scope),
        }
    }

    /// A launch held at the hook while `scope` is stopped and then released still never runs.
    async fn a_scope_stop_in_flight_cuts_the_launch(scope: StopScope) {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let mut l = s.launcher();
        let release_hook = held_at_the_hook(&s, &mut l, r.signed(1, Some(task(1)))).await;
        s.order(&notice(scope.clone()));
        s.order(&release(scope.clone()));
        assert!(s.unheld_releases().is_empty(), "{scope:?}");
        release_hook.send(()).unwrap();
        assert_eq!(
            until_exit(&s, InvocationId([1; 16])).await,
            LaunchExit::Stopped,
            "{scope:?}"
        );
        nothing_ran(&s);
        r.advance(1);
        let later = launch(&mut l, r.signed(2, Some(task(1)))).await.unwrap();
        assert_eq!(
            s.running(),
            [(later.invocation, Some(task(1)))],
            "{scope:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_agent_stop_in_flight_cuts_the_launch() {
        let r = rig();
        a_scope_stop_in_flight_cuts_the_launch(covering_scopes(&r)[0].clone()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_user_stop_in_flight_cuts_the_launch() {
        let r = rig();
        a_scope_stop_in_flight_cuts_the_launch(covering_scopes(&r)[1].clone()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_site_stop_in_flight_cuts_the_launch() {
        let r = rig();
        a_scope_stop_in_flight_cuts_the_launch(covering_scopes(&r)[2].clone()).await;
    }

    #[tokio::test]
    async fn a_scope_stop_holds_until_its_release() {
        for scope in covering_scopes(&rig()) {
            let r = rig();
            let s = r.stand_in(Behaviour::Run);
            let mut l = s.launcher();
            let before = r.signed(1, Some(task(1)));
            let kept = r.signed(2, Some(task(3)));
            s.order(&notice(scope.clone()));
            let got = launch(&mut l, before).await.unwrap();
            assert_eq!(exit_of(got).await, LaunchExit::Stopped, "{scope:?}");
            r.advance(1);
            let fresh = launch(&mut l, r.signed(3, Some(task(2)))).await.unwrap();
            assert_eq!(exit_of(fresh).await, LaunchExit::Stopped, "{scope:?}");
            nothing_ran(&s);
            s.order(&release(scope.clone()));
            assert!(s.unheld_releases().is_empty(), "{scope:?}");
            let stale = launch(&mut l, kept).await.unwrap();
            assert_eq!(
                exit_of(stale).await,
                LaunchExit::Stopped,
                "an obligation issued before the stop stays refused after the release: {scope:?}"
            );
            let after = launch(&mut l, r.signed(4, Some(task(1)))).await.unwrap();
            assert_eq!(
                s.running(),
                [(after.invocation, Some(task(1)))],
                "{scope:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_release_lifts_only_its_own_scope() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let mut l = s.launcher();
        s.order(&notice(StopScope::Site));
        s.order(&notice(StopScope::User(r.euid)));
        s.order(&release(StopScope::Site));
        let got = launch(&mut l, r.signed(1, None)).await.unwrap();
        assert_eq!(exit_of(got).await, LaunchExit::Stopped);
        nothing_ran(&s);
        s.order(&release(StopScope::User(r.euid)));
        r.advance(1);
        let _after = launch(&mut l, r.signed(2, None)).await.unwrap();
        assert_eq!(s.running().len(), 1);
    }

    #[tokio::test]
    async fn a_release_of_a_scope_not_stopped_is_recorded_and_changes_nothing() {
        let r = rig();
        let s = r.stand_in(Behaviour::Run);
        let mut l = s.launcher();
        s.order(&notice(StopScope::Task(task(1))));
        let unheld = [
            StopScope::Site,
            StopScope::User(r.euid),
            StopScope::User(r.euid + 1),
            StopScope::Agent(maknae_proto::AgentName::parse("hobi").unwrap()),
            StopScope::Agent(maknae_proto::AgentName::parse("jin").unwrap()),
            StopScope::Task(task(1)),
        ];
        for scope in unheld.clone() {
            s.order(&release(scope));
        }
        assert_eq!(s.unheld_releases(), unheld);
        let stopped = launch(&mut l, r.signed(1, Some(task(1)))).await.unwrap();
        assert_eq!(
            exit_of(stopped).await,
            LaunchExit::Stopped,
            "a task stop has no release"
        );
        let other = launch(&mut l, r.signed(2, Some(task(2)))).await.unwrap();
        assert_eq!(s.running(), [(other.invocation, Some(task(2)))]);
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

    #[tokio::test]
    async fn mismatched_inputs_are_refused() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut l = s.launcher();
        let mut ob = r.unsigned(1, None);
        ob.params.insert(
            "stdin.sha256".into(),
            WireAttr::Str(sha256_hex(b"sentinel-771-right")),
        );
        ob.params
            .insert("files.path".into(), WireAttr::List(vec![BODY.into()]));
        ob.params.insert(
            "files.sha256".into(),
            WireAttr::List(vec![sha256_hex(b"sentinel-771-body")]),
        );
        let ob = r.sign(ob);
        let inputs = |stdin: &[u8], body: &[u8]| LaunchInputs {
            stdin: Some(Zeroizing::new(stdin.to_vec())),
            files: vec![(BODY.into(), Zeroizing::new(body.to_vec()))],
        };
        let file = |path: &str| {
            (
                path.to_string(),
                Zeroizing::new(b"sentinel-771-body".to_vec()),
            )
        };
        let cases = [
            inputs(b"sentinel-771-wrong", b"sentinel-771-body"),
            inputs(b"sentinel-771-right", b"sentinel-771-wrong"),
            LaunchInputs {
                stdin: None,
                files: vec![file(BODY)],
            },
            LaunchInputs {
                stdin: Some(Zeroizing::new(b"sentinel-771-right".to_vec())),
                files: vec![],
            },
            LaunchInputs {
                stdin: Some(Zeroizing::new(b"sentinel-771-right".to_vec())),
                files: vec![file("/run/maknae/slots/sentinel-771-other")],
            },
            LaunchInputs {
                stdin: Some(Zeroizing::new(b"sentinel-771-right".to_vec())),
                files: vec![file(BODY), file(BODY)],
            },
        ];
        for (n, given) in cases.into_iter().enumerate() {
            let got = launch_with(
                &mut l,
                ob.clone(),
                LaunchCredentials::new([1; 16]),
                given,
                None,
            )
            .await;
            assert_eq!(got.unwrap_err(), LaunchError::Refused, "case {n}");
            assert_eq!(
                s.refusals().last(),
                Some(&StandInRefusal::Inputs),
                "case {n}"
            );
        }
        nothing_ran(&s);
        let got = launch_with(
            &mut l,
            ob,
            LaunchCredentials::new([1; 16]),
            inputs(b"sentinel-771-right", b"sentinel-771-body"),
            None,
        )
        .await;
        assert!(got.is_ok(), "matching inputs launch");
        let stray = launch_with(
            &mut l,
            r.signed(2, None),
            LaunchCredentials::new([2; 16]),
            inputs(b"sentinel-771-right", b"sentinel-771-body"),
            None,
        )
        .await;
        assert_eq!(
            stray.unwrap_err(),
            LaunchError::Refused,
            "inputs the launch never signed"
        );
    }

    const BODY: &str = "/run/maknae/slots/body";
    const NOTES: &str = "/run/maknae/slots/notes";

    #[tokio::test]
    async fn files_are_matched_by_their_signed_path_not_their_order() {
        let r = rig();
        let s = r.stand_in(Behaviour::Exit(0));
        let mut l = s.launcher();
        let signed = |id: u8| {
            let mut ob = r.unsigned(id, None);
            ob.params.insert(
                "files.path".into(),
                WireAttr::List(vec![BODY.into(), NOTES.into()]),
            );
            ob.params.insert(
                "files.sha256".into(),
                WireAttr::List(vec![
                    sha256_hex(b"sentinel-771-body"),
                    sha256_hex(b"sentinel-771-notes"),
                ]),
            );
            r.sign(ob)
        };
        let given = |files: [(&str, &[u8]); 2]| LaunchInputs {
            stdin: None,
            files: files
                .into_iter()
                .map(|(p, b)| (p.to_string(), Zeroizing::new(b.to_vec())))
                .collect(),
        };
        let swapped = launch_with(
            &mut l,
            signed(1),
            LaunchCredentials::new([1; 16]),
            given([(NOTES, b"sentinel-771-notes"), (BODY, b"sentinel-771-body")]),
            None,
        )
        .await;
        assert_eq!(exit_of(swapped.unwrap()).await, LaunchExit::Code(0));
        let crossed = launch_with(
            &mut l,
            signed(2),
            LaunchCredentials::new([2; 16]),
            given([(BODY, b"sentinel-771-notes"), (NOTES, b"sentinel-771-body")]),
            None,
        )
        .await;
        assert_eq!(crossed.unwrap_err(), LaunchError::Refused);
        assert_eq!(s.refusals(), [StandInRefusal::Inputs]);
        assert_eq!(s.launches().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_full_frame_crosses_the_pair() {
        let r = rig();
        let filled = |pad: usize| {
            let mut ob = r.unsigned(1, None);
            ob.params
                .insert("sentinel-771-pad".into(), WireAttr::Str("p".repeat(pad)));
            r.sign(ob)
        };
        let body_len = |ob: &WireObligation| {
            let mut body = Vec::new();
            ciborium::into_writer(ob, &mut body).unwrap();
            body.len()
        };
        let probe = filled(0);
        let overhead = body_len(&probe);
        let pad = LAUNCH_FRAME_MAX - overhead - 8;
        let ob = filled(pad);
        let len = body_len(&ob);
        assert!(
            (LAUNCH_FRAME_MAX - 8..=LAUNCH_FRAME_MAX).contains(&len),
            "{len}"
        );
        let s = r.stand_in(Behaviour::Exit(0));
        let started = std::time::Instant::now();
        let got = launch(&mut s.launcher(), ob).await.unwrap();
        assert_eq!(exit_of(got).await, LaunchExit::Code(0));
        assert!(started.elapsed() < IO_TIMEOUT, "{:?}", started.elapsed());
        let over = filled(pad + 64);
        assert!(encode_launch_frame(&over).is_err());
        assert_eq!(
            launch(&mut s.launcher(), over).await.unwrap_err(),
            LaunchError::Refused
        );
        assert_eq!(s.refusals(), [StandInRefusal::Frame]);
    }
}
