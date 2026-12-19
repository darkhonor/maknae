//! The helper's socket. Every connection is refused unless its peer runs as the helper's own
//! uid. A control connection says `Hello` once and carries its launcher's stops; its close is the
//! dead-man. A launch connection names a launcher whose control connection is open, then sends
//! its frames; what the gate admits goes to the target, and the reply ends with its exit.
use crate::target::{LaunchRequest, Target};
use maknae_io::credential::{LaunchCredentials, LockedCredentials, ReceiveError};
use maknae_io::RamLocks;
use maknae_io::Zeroizing;
use maknae_launch_gate::report::Reporter;
use maknae_launch_gate::{Admitted, Gate, LaunchExit, LaunchInputs, Refusal, ToolOutput};
use maknae_proto::component::{ComponentEvent, ComponentReport, Resource};
use maknae_proto::launch_wire::{
    decode_frame, encode_frame, frame_len, ControlDown, ControlUp, Framed, LaunchDown,
    LaunchInputsWire, LaunchOpen, LaunchRefusalCode, OutputStream, WireExit, NO_WORKSPACE,
    OUTPUT_CHUNK_MAX, WORKSPACE_ATTACHED,
};
use maknae_proto::{Bytes, LauncherId, WireObligation};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};
use tokio::time::{Instant, MissedTickBehavior};

pub use maknae_launch_gate::MAX_CONCURRENT_LAUNCHES;
pub const MAX_LIVE_LAUNCHERS: usize = 64;
pub const MAX_LAUNCHERS: usize = 4096;
pub const LAUNCH_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const IDLE_EXIT: Duration = Duration::from_secs(300);
const TICK: Duration = Duration::from_secs(1);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

pub type PeerUid = Arc<dyn Fn(&UnixStream) -> io::Result<u32> + Send + Sync>;

#[derive(Debug)]
pub enum ServeError {
    Accept(io::Error),
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServeError::Accept(e) => write!(f, "the launch socket stopped accepting: {e}"),
        }
    }
}

pub fn peer_uid() -> PeerUid {
    Arc::new(|stream| maknae_io::peercred::capture(stream).map(|creds| creds.uid))
}

#[derive(Debug, PartialEq, Eq)]
pub enum AcceptStep {
    Retry,
    BackOff,
    Fatal,
}

pub fn accept_step(e: &io::Error) -> AcceptStep {
    let raw = e.raw_os_error();
    if raw == Some(rustix::io::Errno::MFILE.raw_os_error())
        || raw == Some(rustix::io::Errno::NFILE.raw_os_error())
    {
        return AcceptStep::BackOff;
    }
    match e.kind() {
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted => AcceptStep::Retry,
        _ => AcceptStep::Fatal,
    }
}

pub fn refusal_code(why: Refusal) -> LaunchRefusalCode {
    match why {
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

pub async fn serve(
    listener: UnixListener,
    gate: Arc<Gate>,
    target: Arc<dyn Target>,
    locks: Arc<RamLocks>,
    peer: PeerUid,
    idle: Option<Duration>,
    reporter: Option<Arc<Reporter>>,
) -> Result<(), ServeError> {
    let mut shared = Shared::new(gate, target, locks, peer, Receive::Production);
    shared.reporter = reporter;
    accept_until_idle(listener, shared, idle).await
}

/// [`serve`], receiving credentials without denying core dumps, so the test process stays
/// dumpable, and with `switches` to hold a connection.
#[cfg(feature = "test-support")]
pub async fn serve_for_test(
    listener: UnixListener,
    gate: Arc<Gate>,
    target: Arc<dyn Target>,
    locks: Arc<RamLocks>,
    peer: PeerUid,
    idle: Option<Duration>,
    switches: Switches,
) -> Result<(), ServeError> {
    let mut shared = Shared::new(gate, target, locks, peer, Receive::Test);
    shared.switches = switches;
    accept_until_idle(listener, shared, idle).await
}

#[derive(Clone, Copy)]
enum Receive {
    Production,
    #[cfg(feature = "test-support")]
    Test,
}

#[derive(Default)]
struct Launchers {
    live: BTreeSet<LauncherId>,
    said: BTreeSet<LauncherId>,
}

impl Launchers {
    /// A launcher id is said once for the helper's life, so a closed launcher's id never opens
    /// again. At most `MAX_LIVE_LAUNCHERS` are open at once and `MAX_LAUNCHERS` are said in one
    /// run; the helper's idle exit starts a new run.
    fn hello(&mut self, launcher: LauncherId) -> bool {
        if self.live.len() >= MAX_LIVE_LAUNCHERS
            || self.said.len() >= MAX_LAUNCHERS
            || !self.said.insert(launcher)
        {
            return false;
        }
        self.live.insert(launcher);
        true
    }
}

struct Shared {
    gate: Arc<Gate>,
    target: Arc<dyn Target>,
    locks: Arc<RamLocks>,
    peer: PeerUid,
    euid: u32,
    launchers: Mutex<Launchers>,
    slots: Arc<Semaphore>,
    active: watch::Sender<usize>,
    receive: Receive,
    reporter: Option<Arc<Reporter>>,
    #[cfg(feature = "test-support")]
    switches: Switches,
}

struct Active(watch::Sender<usize>);

impl Active {
    fn new(count: &watch::Sender<usize>) -> Self {
        count.send_modify(|n| *n += 1);
        Self(count.clone())
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

enum First {
    Control(ControlUp),
    Launch(LaunchOpen),
}

/// A launch the gate admitted and `Accepted` was said for; its exit goes back on `stream`.
pub struct Accepted {
    pub stream: std::os::unix::net::UnixStream,
    pub open: LaunchOpen,
    pub admitted: Admitted,
    pub signed: WireObligation,
    pub credentials: LockedCredentials,
    pub inputs: LaunchInputs,
    pub workspace: Option<OwnedFd>,
}

pub type Frames = (
    WireObligation,
    LaunchCredentials,
    LaunchInputs,
    Option<OwnedFd>,
);

async fn accept_until_idle(
    listener: UnixListener,
    shared: Shared,
    idle: Option<Duration>,
) -> Result<(), ServeError> {
    let shared = Arc::new(shared);
    let mut active = shared.active.subscribe();
    let mut ticks = tokio::time::interval(TICK);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut quiet_since = None;
    loop {
        quiet_since = match *active.borrow_and_update() {
            0 => quiet_since.or_else(|| Some(Instant::now())),
            _ => None,
        };
        let idle_at = quiet_since.zip(idle).map(|(since, idle)| since + idle);
        tokio::select! {
            accepted = next_connection(&listener, &shared) => match accepted {
                Ok(stream) => {
                    let open = Active::new(&shared.active);
                    tokio::spawn(connection(Arc::clone(&shared), stream, open));
                }
                Err(e) => match accept_step(&e) {
                    AcceptStep::Retry => {}
                    AcceptStep::BackOff => tokio::time::sleep(ACCEPT_BACKOFF).await,
                    AcceptStep::Fatal => return Err(ServeError::Accept(e)),
                },
            },
            _ = ticks.tick() => shared.gate.tick(),
            _ = active.changed() => {}
            () = until(idle_at) => return Ok(()),
        }
    }
}

async fn next_connection(listener: &UnixListener, shared: &Shared) -> io::Result<UnixStream> {
    #[cfg(feature = "test-support")]
    if let Some(e) = shared.switches.injected_accept_error() {
        return Err(e);
    }
    let _ = shared;
    listener.accept().await.map(|(stream, _)| stream)
}

async fn until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

async fn connection(shared: Arc<Shared>, mut stream: UnixStream, _open: Active) {
    if !(shared.peer)(&stream).is_ok_and(|uid| uid == shared.euid) {
        return;
    }
    #[cfg(feature = "test-support")]
    shared.switches.hold().await;
    let read_by = Instant::now() + shared.read_window();
    let Ok(Ok(first)) = tokio::time::timeout_at(read_by, first_frame(&mut stream)).await else {
        return;
    };
    match first {
        First::Control(up) => shared.control(stream, up).await,
        First::Launch(open) => shared.launch(stream, open, read_by).await,
    }
}

async fn first_frame(stream: &mut UnixStream) -> io::Result<First> {
    let frame = read_async::<ControlUp>(stream).await?;
    if let Ok(open) = decode_frame::<LaunchOpen>(&frame) {
        return Ok(First::Launch(open));
    }
    decode_frame::<ControlUp>(&frame)
        .map(First::Control)
        .map_err(io::Error::other)
}

async fn read_async<T: Framed>(stream: &mut UnixStream) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).await?;
    let len = frame_len::<T>(prefix).map_err(io::Error::other)?;
    let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    stream.read_exact(&mut frame[4..]).await?;
    Ok(frame)
}

async fn write_async<T: Framed>(stream: &mut UnixStream, v: &T) -> io::Result<()> {
    let frame = encode_frame(v).map_err(io::Error::other)?;
    stream.write_all(&frame).await
}

pub fn read_blocking<T: Framed>(stream: &mut std::os::unix::net::UnixStream) -> Option<T> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).ok()?;
    let len = frame_len::<T>(prefix).ok()?;
    let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    stream.read_exact(&mut frame[4..]).ok()?;
    decode_frame::<T>(&frame).ok()
}

pub fn reply(stream: &mut std::os::unix::net::UnixStream, down: &LaunchDown) -> io::Result<()> {
    let frame = encode_frame(down).map_err(io::Error::other)?;
    stream.write_all(&frame)
}

pub fn refused(code: LaunchRefusalCode) -> LaunchDown {
    LaunchDown::Refused { code }
}

/// The workspace marker, read only through `recv_delegated` so an attached descriptor is
/// never dropped by a plain read.
pub fn workspace(stream: &std::os::unix::net::UnixStream) -> Option<Option<OwnedFd>> {
    let mut marker = [0u8; 1];
    let mut got = maknae_io::recv_delegated(stream.as_fd(), &mut marker).ok()?;
    match (got.bytes, marker[0], got.fds.len()) {
        (1, NO_WORKSPACE, 0) => Some(None),
        (1, WORKSPACE_ATTACHED, 1) => got.fds.pop().map(Some),
        _ => None,
    }
}

pub fn inputs_of(wire: LaunchInputsWire) -> LaunchInputs {
    LaunchInputs {
        stdin: wire.stdin.map(|b| b.0),
        files: wire
            .files
            .into_iter()
            .map(|(path, b)| (path, b.0))
            .collect(),
    }
}

fn blocking(stream: UnixStream) -> io::Result<std::os::unix::net::UnixStream> {
    let stream = stream.into_std()?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(LAUNCH_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(LAUNCH_IO_TIMEOUT))?;
    Ok(stream)
}

impl Shared {
    fn new(
        gate: Arc<Gate>,
        target: Arc<dyn Target>,
        locks: Arc<RamLocks>,
        peer: PeerUid,
        receive: Receive,
    ) -> Self {
        Self {
            gate,
            target,
            locks,
            peer,
            euid: maknae_io::effective_uid(),
            launchers: Mutex::default(),
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT_LAUNCHES)),
            active: watch::Sender::new(0),
            receive,
            reporter: None,
            #[cfg(feature = "test-support")]
            switches: Switches::default(),
        }
    }

    fn say(&self, line: &str) {
        #[cfg(feature = "test-support")]
        if let Some(said) = self.switches.journal() {
            return said(line);
        }
        eprintln!("{line}");
    }

    fn reporter(&self) -> Option<Arc<Reporter>> {
        #[cfg(feature = "test-support")]
        if let Some(reporter) = self.switches.reporter() {
            return Some(reporter);
        }
        self.reporter.clone()
    }

    fn read_window(&self) -> Duration {
        #[cfg(feature = "test-support")]
        if let Some(window) = self.switches.read_window() {
            return window;
        }
        LAUNCH_IO_TIMEOUT
    }

    fn launchers(&self) -> MutexGuard<'_, Launchers> {
        self.launchers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn hello(&self, launcher: LauncherId) -> bool {
        self.launchers().hello(launcher)
    }

    async fn control(&self, mut stream: UnixStream, first: ControlUp) {
        let launcher = match first {
            ControlUp::Hello { launcher } if self.hello(launcher) => launcher,
            ControlUp::Hello { .. } | ControlUp::StopTask { .. } | ControlUp::StopAll { .. } => {
                let _ = write_async(&mut stream, &ControlDown::Refused).await;
                return;
            }
        };
        let mut open = write_async(&mut stream, &ControlDown::Ready).await.is_ok();
        while open {
            let up = read_async::<ControlUp>(&mut stream)
                .await
                .and_then(|frame| decode_frame::<ControlUp>(&frame).map_err(io::Error::other));
            let gate = Arc::clone(&self.gate);
            let answer = match up {
                Ok(ControlUp::StopTask { task, through }) => {
                    match tokio::task::spawn_blocking(move || {
                        gate.stop_task(launcher, task, through)
                    })
                    .await
                    {
                        Ok(Ok(())) => Some(ControlDown::Done),
                        Ok(Err(_)) => {
                            let _ = write_async(&mut stream, &ControlDown::Refused).await;
                            None
                        }
                        Err(_) => None,
                    }
                }
                Ok(ControlUp::StopAll { through }) => {
                    tokio::task::spawn_blocking(move || gate.stop_all(launcher, through))
                        .await
                        .map(|()| ControlDown::Done)
                        .ok()
                }
                Ok(ControlUp::Hello { .. }) => {
                    let _ = write_async(&mut stream, &ControlDown::Refused).await;
                    None
                }
                Err(_) => None,
            };
            open = match answer {
                Some(down) => write_async(&mut stream, &down).await.is_ok(),
                None => false,
            };
        }
        self.launchers().live.remove(&launcher);
        let gate = Arc::clone(&self.gate);
        let _ = tokio::task::spawn_blocking(move || gate.drop_launcher(launcher)).await;
    }

    /// Every read of a launch, from its open to its workspace marker, ends by `read_by`: past
    /// it the connection's read side is shut, so a peer dripping bytes is refused as cut.
    async fn launch(self: Arc<Self>, mut stream: UnixStream, open: LaunchOpen, read_by: Instant) {
        let Ok(_slot) = Arc::clone(&self.slots).try_acquire_owned() else {
            let _ = write_async(&mut stream, &refused(LaunchRefusalCode::Busy)).await;
            return;
        };
        if !self.launchers().live.contains(&open.launcher) {
            let refusal = refused(LaunchRefusalCode::UnknownLauncher);
            let _ = write_async(&mut stream, &refusal).await;
            return;
        }
        let Ok(stream) = blocking(stream) else {
            return;
        };
        let Ok(watched) = stream.try_clone() else {
            return;
        };
        let shared = Arc::clone(&self);
        let mut accepting = tokio::task::spawn_blocking(move || shared.accept(stream, open));
        let accepted = tokio::select! {
            accepted = &mut accepting => accepted,
            () = tokio::time::sleep_until(read_by) => {
                let _ = watched.shutdown(std::net::Shutdown::Read);
                accepting.await
            }
        };
        drop(watched);
        let Ok(Some(accepted)) = accepted else {
            return;
        };
        let reporter = self.reporter();
        let say = |line: &str| self.say(line);
        run(
            &self.gate,
            &*self.target,
            accepted,
            &say,
            reporter.as_deref(),
        )
        .await;
    }

    fn accept(
        &self,
        mut stream: std::os::unix::net::UnixStream,
        open: LaunchOpen,
    ) -> Option<Accepted> {
        let reg = match self.gate.register(open.launcher, open.seq) {
            Ok(reg) => reg,
            Err(why) => {
                let _ = reply(&mut stream, &refused(refusal_code(why)));
                return None;
            }
        };
        let (signed, credentials, inputs, workspace) = match self.frames(&mut stream) {
            Ok(frames) => frames,
            Err(why) => {
                self.gate.refuse(reg, why);
                let _ = reply(&mut stream, &refused(refusal_code(why)));
                return None;
            }
        };
        let Ok(credentials) = credentials.lock_in_ram(&self.locks) else {
            self.gate.refuse(reg, Refusal::Credentials);
            let _ = reply(&mut stream, &refused(LaunchRefusalCode::Credentials));
            return None;
        };
        let admitted = match self.gate.admit(
            &reg,
            &signed,
            credentials.credentials(),
            &inputs,
            workspace.as_ref(),
        ) {
            Ok(admitted) => admitted,
            Err(why) => {
                let _ = reply(&mut stream, &refused(refusal_code(why)));
                return None;
            }
        };
        let _ = reply(&mut stream, &LaunchDown::Accepted);
        Some(Accepted {
            stream,
            open,
            admitted,
            signed,
            credentials,
            inputs,
            workspace,
        })
    }

    fn frames(&self, stream: &mut std::os::unix::net::UnixStream) -> Result<Frames, Refusal> {
        frames(
            stream,
            match self.receive {
                Receive::Production => LaunchCredentials::receive,
                #[cfg(feature = "test-support")]
                Receive::Test => LaunchCredentials::receive_for_test,
            },
        )
    }
}

pub type ReceiveCredentials =
    fn(&mut std::os::unix::net::UnixStream) -> Result<LaunchCredentials, ReceiveError>;

/// The frames after a launch's open: the signed obligation, the credentials, the inputs and the
/// workspace marker.
pub fn frames(
    stream: &mut std::os::unix::net::UnixStream,
    receive: ReceiveCredentials,
) -> Result<Frames, Refusal> {
    let signed = read_blocking::<WireObligation>(stream).ok_or(Refusal::Frame)?;
    let credentials = receive(stream).map_err(|_| Refusal::Credentials)?;
    let inputs = read_blocking::<LaunchInputsWire>(stream).ok_or(Refusal::Frame)?;
    let workspace = workspace(stream).ok_or(Refusal::Frame)?;
    Ok((signed, credentials, inputs_of(inputs), workspace))
}

/// The target starts the launch after `Accepted`; it runs until it exits or is cut, and the
/// launch connection's close does not stop it. Only a launch that ran to an exit code sends
/// its output, before the exit.
pub async fn run(
    gate: &Gate,
    target: &dyn Target,
    accepted: Accepted,
    say: &(dyn Fn(&str) + Sync),
    reporter: Option<&Reporter>,
) {
    let Accepted {
        mut stream,
        open,
        admitted,
        signed,
        credentials,
        inputs,
        workspace,
    } = accepted;
    let mut output = ToolOutput::empty();
    let queued = std::sync::atomic::AtomicBool::new(false);
    let exit = match admitted.cut.now() {
        Some(_) => LaunchExit::Stopped,
        None => {
            let started = target
                .start(LaunchRequest {
                    launcher: open.launcher,
                    seq: open.seq,
                    admitted: &admitted,
                    signed: &signed,
                    credentials: &credentials,
                    inputs: &inputs,
                    workspace: workspace.as_ref(),
                })
                .await;
            drop((credentials, inputs, workspace));
            let report = |e: &crate::target::TargetError| {
                if let (Some(reporter), Some(cause)) = (reporter, e.cause()) {
                    let LaunchExit::NotStarted(code) = e.clone().exit() else {
                        return;
                    };
                    reporter.send(ComponentReport {
                        seq: 0,
                        resource: Resource::Launch(admitted.invocation),
                        body: ComponentEvent::LaunchNotStarted { code, cause },
                    });
                    queued.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            };
            let ended = match started {
                Err(e) => {
                    report(&e);
                    e.exit()
                }
                Ok(mut running) => {
                    let ended = tokio::select! {
                        code = running.wait() => Some(code),
                        _ = admitted.cut.wait() => None,
                    };
                    match ended {
                        Some(Ok(code)) => {
                            output = running.output();
                            LaunchExit::Code(code)
                        }
                        Some(Err(e)) => {
                            report(&e);
                            e.exit()
                        }
                        None => {
                            running.kill().await;
                            LaunchExit::Stopped
                        }
                    }
                }
            };
            gate.finished(admitted.invocation, ended);
            match admitted.cut.now() {
                Some(_) => LaunchExit::Stopped,
                None => ended,
            }
        }
    };
    match exit {
        LaunchExit::NotStarted(code) => say(&not_started(
            &admitted.invocation.to_hex(),
            code,
            queued.load(std::sync::atomic::Ordering::Relaxed),
        )),
        LaunchExit::Code(code) if code == i32::from(maknae_confine::REFUSED) => say(&format!(
            "maknae-launch: launch {} exited {code} with an empty confine status",
            admitted.invocation.to_hex()
        )),
        LaunchExit::Code(_) | LaunchExit::Stopped => {}
    }
    let frames = match exit {
        LaunchExit::Code(_) => output_frames(output),
        LaunchExit::Stopped | LaunchExit::NotStarted(_) => Vec::new(),
    };
    let exit = wire_exit(exit);
    let _ = tokio::task::spawn_blocking(move || {
        stream.set_write_timeout(Some(LAUNCH_IO_TIMEOUT))?;
        for down in &frames {
            reply(&mut stream, down)?;
        }
        reply(&mut stream, &LaunchDown::Exit { exit })
    })
    .await;
}

/// `queued` when a report of why was sent to `maknaed`.
pub fn not_started(hex: &str, code: LaunchRefusalCode, queued: bool) -> String {
    let code = code.as_str();
    match queued {
        true => format!("maknae-launch: launch {hex} not started: {code}; queued"),
        false => format!("maknae-launch: launch {hex} not started: {code}"),
    }
}

/// Each stream in chunks of at most [`OUTPUT_CHUNK_MAX`], stdout first, then `Cut` if the
/// capture was cut.
pub fn output_frames(output: ToolOutput) -> Vec<LaunchDown> {
    let mut frames = Vec::new();
    for (stream, bytes) in [
        (OutputStream::Stdout, &output.stdout),
        (OutputStream::Stderr, &output.stderr),
    ] {
        for chunk in bytes.chunks(OUTPUT_CHUNK_MAX) {
            frames.push(LaunchDown::Output {
                stream,
                bytes: Bytes::new(Zeroizing::new(chunk.to_vec())),
            });
        }
    }
    if output.cut {
        frames.push(LaunchDown::Cut);
    }
    frames
}

pub fn wire_exit(exit: LaunchExit) -> WireExit {
    match exit {
        LaunchExit::Code(code) => WireExit::Code(code),
        LaunchExit::Stopped => WireExit::Stopped,
        LaunchExit::NotStarted(code) => WireExit::NotStarted { code },
    }
}

#[cfg(feature = "test-support")]
pub use switches::Switches;

#[cfg(feature = "test-support")]
mod switches {
    use maknae_launch_gate::Pause;
    use std::collections::VecDeque;
    use std::io;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    type Journal = fn(&str);

    const PAUSE_MAX: Duration = Duration::from_secs(5);

    type Hook = (Sender<()>, Receiver<()>);

    #[derive(Clone, Default)]
    pub struct Switches {
        pause: Arc<Mutex<Option<Hook>>>,
        accept_errors: Arc<Mutex<VecDeque<io::Error>>>,
        read_window: Arc<Mutex<Option<Duration>>>,
        journal: Arc<Mutex<Option<Journal>>>,
        reporter: Arc<Mutex<Option<Arc<maknae_launch_gate::report::Reporter>>>>,
    }

    impl Switches {
        /// Each later launch's reports go to `reporter`.
        pub fn report_to(&self, reporter: Arc<maknae_launch_gate::report::Reporter>) {
            *self.reporter.lock().unwrap_or_else(PoisonError::into_inner) = Some(reporter);
        }

        pub(super) fn reporter(&self) -> Option<Arc<maknae_launch_gate::report::Reporter>> {
            self.reporter
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// The next connection whose peer is admitted waits, before its first frame is read,
        /// until the pause is released.
        pub fn pause_next_connection(&self) -> Pause {
            let (reached, at_pause) = channel();
            let (release, released) = channel();
            *self.pause.lock().unwrap_or_else(PoisonError::into_inner) = Some((reached, released));
            Pause {
                reached: at_pause,
                release,
            }
        }

        /// The accept loop takes these errors, in order, before it accepts again.
        pub fn fail_accepts(&self, errors: impl IntoIterator<Item = io::Error>) {
            self.accept_errors
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend(errors);
        }

        /// A connection's reads must end within `window` instead of the production bound.
        pub fn set_read_window(&self, window: Duration) {
            *self
                .read_window
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(window);
        }

        /// The helper's journal lines go to `said` instead of standard error.
        pub fn journal_to(&self, said: Journal) {
            *self.journal.lock().unwrap_or_else(PoisonError::into_inner) = Some(said);
        }

        pub(super) fn journal(&self) -> Option<Journal> {
            *self.journal.lock().unwrap_or_else(PoisonError::into_inner)
        }

        pub(super) fn injected_accept_error(&self) -> Option<io::Error> {
            self.accept_errors
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop_front()
        }

        pub(super) fn read_window(&self) -> Option<Duration> {
            *self
                .read_window
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        }

        pub(super) async fn hold(&self) {
            let hook = self
                .pause
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some((reached, released)) = hook {
                let _ = reached.send(());
                let _ = tokio::task::spawn_blocking(move || released.recv_timeout(PAUSE_MAX)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_vault::launch_sig::LaunchSignatureError;

    #[test]
    fn an_accept_error_retries_backs_off_or_ends_by_its_cause() {
        let raw = |e: rustix::io::Errno| io::Error::from_raw_os_error(e.raw_os_error());
        let cases = [
            (raw(rustix::io::Errno::CONNABORTED), AcceptStep::Retry),
            (raw(rustix::io::Errno::INTR), AcceptStep::Retry),
            (io::ErrorKind::Interrupted.into(), AcceptStep::Retry),
            (io::ErrorKind::ConnectionAborted.into(), AcceptStep::Retry),
            (raw(rustix::io::Errno::MFILE), AcceptStep::BackOff),
            (raw(rustix::io::Errno::NFILE), AcceptStep::BackOff),
            (raw(rustix::io::Errno::BADF), AcceptStep::Fatal),
            (raw(rustix::io::Errno::INVAL), AcceptStep::Fatal),
            (io::Error::other("sentinel-806"), AcceptStep::Fatal),
        ];
        for (i, (e, want)) in cases.into_iter().enumerate() {
            assert_eq!(accept_step(&e), want, "case {i}");
        }
    }

    fn numbered(n: u16) -> LauncherId {
        let mut id = [0xa0; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        LauncherId(id)
    }

    #[test]
    fn a_hello_past_the_live_cap_is_refused_until_one_closes() {
        let mut l = Launchers::default();
        for n in 0..MAX_LIVE_LAUNCHERS as u16 {
            assert!(l.hello(numbered(n)));
        }
        assert!(!l.hello(numbered(MAX_LIVE_LAUNCHERS as u16)));
        l.live.remove(&numbered(0));
        assert!(l.hello(numbered(MAX_LIVE_LAUNCHERS as u16 + 1)));
        assert!(!l.hello(numbered(1)), "an id is said once");
    }

    #[test]
    fn a_hello_past_the_lifetime_cap_is_refused() {
        let mut l = Launchers::default();
        l.said.extend((0..MAX_LAUNCHERS as u16 - 1).map(numbered));
        assert!(l.hello(numbered(MAX_LAUNCHERS as u16)));
        l.live.clear();
        assert!(!l.hello(numbered(MAX_LAUNCHERS as u16 + 1)));
        assert_eq!(l.said.len(), MAX_LAUNCHERS);
        assert!(l.live.is_empty());
    }

    #[test]
    fn each_exit_travels_as_its_own_wire_exit() {
        assert_eq!(wire_exit(LaunchExit::Code(-3)), WireExit::Code(-3));
        assert_eq!(wire_exit(LaunchExit::Stopped), WireExit::Stopped);
        assert_eq!(
            wire_exit(LaunchExit::NotStarted(LaunchRefusalCode::Image)),
            WireExit::NotStarted {
                code: LaunchRefusalCode::Image
            }
        );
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
            assert_eq!(refusal_code(why), code, "{why:?}");
        }
    }
}
