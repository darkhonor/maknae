//! The runner's socket (#845). Each connection is decided from its peer before any frame is read,
//! then carries one helper launch from its `LaunchOpen` on: the runner admits it through the
//! peer's gate, says `Accepted` and sends exactly one exit frame, or refuses it and sends nothing
//! more. A write-side close, or the signed deadline, stops the launch.
use crate::admit::{
    admit_uid, helper_unit, in_helper_unit, Awaiting, AwaitingGuard, Bounded, Bounds, Connection,
    Gates, RunnerRefusal, PER_SOCKET,
};
use crate::Audience;
use maknae_io::RamLocks;
use maknae_launch::serve::{
    accept_step, frames, read_blocking, refusal_code, refused, reply, run, AcceptStep, Accepted,
    ReceiveCredentials, LAUNCH_IO_TIMEOUT,
};
use maknae_launch::target::Target;
use maknae_launch_gate::{invocation_of, Refusal};
use maknae_proto::launch_wire::{LaunchDown, LaunchOpen, LaunchRefusalCode};
use maknae_proto::WireObligation;
use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::MissedTickBehavior;

/// The code the helper ends its launch with: a uid this socket does not serve is `NotMine`,
/// and a lookup that did not answer is the runtime's.
pub fn code_of(why: RunnerRefusal) -> LaunchRefusalCode {
    match why {
        RunnerRefusal::Root | RunnerRefusal::NotInGroup(_) | RunnerRefusal::WrongClass => {
            LaunchRefusalCode::NotMine
        }
        RunnerRefusal::Lookup => LaunchRefusalCode::Runtime,
        RunnerRefusal::Busy => LaunchRefusalCode::Busy,
        RunnerRefusal::Gate(why) => refusal_code(why),
    }
}

const TICK: Duration = Duration::from_secs(1);
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

pub type PeerUid = Arc<dyn Fn(&UnixStream) -> io::Result<u32> + Send + Sync>;

/// The connection's peer process, held so its cgroup can be read again.
pub trait Pinned: Send {
    fn cgroup(&self, stream: &UnixStream) -> io::Result<String>;
}

impl Pinned for maknae_io::cgroup::PeerProcess {
    fn cgroup(&self, stream: &UnixStream) -> io::Result<String> {
        maknae_io::cgroup::PeerProcess::cgroup(self, stream)
    }
}

pub type PeerProcess = Arc<dyn Fn(&UnixStream) -> io::Result<Box<dyn Pinned>> + Send + Sync>;
/// The tool's container label, from the connection's peer.
pub type PeerLabel = Arc<dyn Fn(&UnixStream) -> Result<Vec<String>, String> + Send + Sync>;

/// The uid a launch runs as, and the label its container takes.
pub struct Caller {
    pub uid: u32,
    pub gid: u32,
    pub label: Vec<String>,
}

pub type Targets = Arc<dyn Fn(&Caller) -> Result<Arc<dyn Target>, String> + Send + Sync>;
pub type Say = Arc<dyn Fn(&str) + Send + Sync>;

pub struct Runner {
    pub audience: Audience,
    /// One for the whole process, so its bound on lookups in flight holds across connections.
    pub identity: Bounded,
    pub bounds: Bounds,
    pub gates: Gates,
    pub targets: Targets,
    pub peer: PeerUid,
    pub process: PeerProcess,
    pub label: PeerLabel,
    pub locks: Arc<RamLocks>,
    pub receive: ReceiveCredentials,
    pub say: Say,
    /// Where the causes of the Podman steps this runner ran are reported (#772).
    pub reporter: Option<Arc<maknae_launch_gate::report::Reporter>>,
    /// How long a connection may take before its first frame is read.
    pub pre_read: Duration,
}

/// The three bounded lookups before the first read, and one second more.
pub const PRE_READ_WITHIN: Duration =
    Duration::from_secs(3 * crate::admit::LOOKUP_BOUND.as_secs() + 1);

#[derive(Debug)]
pub struct ServeError(pub io::Error);

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the runner socket stopped accepting: {}", self.0)
    }
}

pub fn peer_uid() -> PeerUid {
    Arc::new(|stream| maknae_io::peercred::capture(stream).map(|creds| creds.uid))
}

/// The connection's peer, held by `SO_PEERPIDFD`; by `SO_PEERCRED`'s pid only where the kernel
/// lacks `SO_PEERPIDFD` and `by_pid`, asked for this connection, allows it.
pub fn peer_process(by_pid: fn() -> io::Result<bool>) -> PeerProcess {
    Arc::new(move |stream| {
        Ok(Box::new(maknae_io::cgroup::PeerProcess::of(stream, by_pid)?) as Box<dyn Pinned>)
    })
}

/// Under SELinux the peer is a helper domain and its context names the tool's; otherwise the
/// tool takes the runtime's default label.
pub fn peer_label(selinux: bool, audience: Audience) -> PeerLabel {
    Arc::new(move |stream| {
        if !selinux {
            return Ok(Vec::new());
        }
        let mut seed = [0u8; 16];
        maknae_crypto::random::fill(&mut seed)
            .map_err(|_| "the launch's category pair cannot be drawn".to_owned())?;
        label_for(
            maknae_io::peer_identity::peer_security_context(stream),
            audience,
            seed,
        )
    })
}

/// The tool's label from its helper's context: an agent's helper is `maknae_launch_t`, a
/// person's `maknae_launch_user_t`.
pub fn label_for(
    context: io::Result<Option<String>>,
    audience: Audience,
    seed: [u8; 16],
) -> Result<Vec<String>, String> {
    let context = context
        .map_err(|e| format!("the peer's SELinux context cannot be read: {e}"))?
        .ok_or("the peer has no SELinux context")?;
    let agent = match audience {
        Audience::Agents => true,
        Audience::People => false,
    };
    maknae_launch::podman::render::launch_label(&context, agent, seed)
}

/// Which of the admission and its deadline came first; whichever claims it, the other yields.
#[derive(Default)]
struct Admitting(AtomicU8);

const READING: u8 = 0;
const ACCEPTING: u8 = 1;
const EXPIRED: u8 = 2;

impl Admitting {
    fn accept(&self) -> bool {
        self.claim(ACCEPTING)
    }

    fn expire(&self) -> bool {
        self.claim(EXPIRED)
    }

    fn claim(&self, to: u8) -> bool {
        self.0
            .compare_exchange(READING, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

struct Admission {
    accepted: Accepted,
    connection: Connection,
    target: Arc<dyn Target>,
}

fn blocking(stream: UnixStream) -> io::Result<UnixStream> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(LAUNCH_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(LAUNCH_IO_TIMEOUT))?;
    Ok(stream)
}

impl Runner {
    /// The peer must be in its caller's helper unit.
    fn in_helper(&self, process: &dyn Pinned, stream: &UnixStream, uid: u32) -> Result<(), String> {
        let cgroup = process
            .cgroup(stream)
            .map_err(|e| format!("uid {uid}: its process's cgroup cannot be read: {e}"))?;
        match in_helper_unit(&cgroup, self.audience, uid) {
            true => Ok(()),
            false => Err(format!(
                "uid {uid}: its process is in {cgroup}, not in {}",
                helper_unit(self.audience, uid)
            )),
        }
    }

    fn refuse(&self, stream: &mut UnixStream, code: LaunchRefusalCode, why: &str) {
        (self.say)(&format!(
            "maknae-tool-run: {} connection refused: {why}",
            self.audience.name()
        ));
        let _ = reply(stream, &refused(code));
    }

    fn refuse_launch(
        &self,
        stream: &mut UnixStream,
        uid: u32,
        signed: Option<&WireObligation>,
        code: LaunchRefusalCode,
    ) {
        let launch = match signed.and_then(invocation_of) {
            Some(id) => format!("launch {}", id.to_hex()),
            None => "launch".to_owned(),
        };
        (self.say)(&format!(
            "maknae-tool-run: {} {launch} from uid {uid} refused: {}",
            self.audience.name(),
            code.as_str()
        ));
        let _ = reply(stream, &refused(code));
    }

    /// `reading` is told just before the first frame is read; from then the caller bounds every
    /// read by one deadline, and `Accepted` is sent only if `admitting` is claimed before it.
    fn admit(
        &self,
        mut stream: UnixStream,
        uid: u32,
        reading: oneshot::Sender<()>,
        admitting: &Admitting,
    ) -> Option<Admission> {
        let process = match (self.process)(&stream) {
            Ok(process) => process,
            Err(e) => {
                let why = format!("uid {uid}: its process cannot be held: {e}");
                self.refuse(&mut stream, LaunchRefusalCode::Runtime, &why);
                return None;
            }
        };
        if let Err(why) = self.in_helper(&*process, &stream, uid) {
            self.refuse(&mut stream, LaunchRefusalCode::NotMine, &why);
            return None;
        }
        let peer = match admit_uid(self.audience, uid, &self.bounds, &self.identity) {
            Ok(peer) => peer,
            Err(why) => {
                self.refuse(&mut stream, code_of(why), &format!("uid {uid}: {why:?}"));
                return None;
            }
        };
        let label = match (self.label)(&stream) {
            Ok(label) => label,
            Err(why) => {
                self.refuse(&mut stream, LaunchRefusalCode::Runtime, &why);
                return None;
            }
        };
        let caller = Caller {
            uid,
            gid: peer.gid(),
            label,
        };
        let target = match (self.targets)(&caller) {
            Ok(target) => target,
            Err(why) => {
                let why = format!("uid {uid}'s launch trees cannot be used: {why}");
                self.refuse(&mut stream, LaunchRefusalCode::Runtime, &why);
                return None;
            }
        };
        let connection = match Connection::open(&self.gates, peer) {
            Ok(connection) => connection,
            Err(e) => {
                let why = format!("uid {uid}'s gate cannot be opened: {e:?}");
                self.refuse(&mut stream, LaunchRefusalCode::Runtime, &why);
                return None;
            }
        };
        let _ = reading.send(());
        let Some(open) = read_blocking::<LaunchOpen>(&mut stream) else {
            self.refuse_launch(&mut stream, uid, None, LaunchRefusalCode::Frame);
            return None;
        };
        let reg = match connection.register(open.seq) {
            Ok(reg) => reg,
            Err(why) => {
                self.refuse_launch(&mut stream, uid, None, code_of(why));
                return None;
            }
        };
        let (signed, credentials, inputs, workspace) = match frames(&mut stream, self.receive) {
            Ok(frames) => frames,
            Err(why) => {
                connection.gate().refuse(reg, why);
                self.refuse_launch(&mut stream, uid, None, refusal_code(why));
                return None;
            }
        };
        if let Err(why) = self.in_helper(&*process, &stream, uid) {
            connection.gate().refuse(reg, Refusal::NotMine);
            (self.say)(&format!(
                "maknae-tool-run: {} connection refused: {why}",
                self.audience.name()
            ));
            let code = LaunchRefusalCode::NotMine;
            self.refuse_launch(&mut stream, uid, Some(&signed), code);
            return None;
        }
        let Ok(credentials) = credentials.lock_in_ram(&self.locks) else {
            connection.gate().refuse(reg, Refusal::Credentials);
            let code = LaunchRefusalCode::Credentials;
            self.refuse_launch(&mut stream, uid, Some(&signed), code);
            return None;
        };
        let admitted = match connection.admit(
            &reg,
            &signed,
            credentials.credentials(),
            &inputs,
            workspace.as_ref(),
        ) {
            Ok(admitted) => admitted,
            Err(why) => {
                self.refuse_launch(&mut stream, uid, Some(&signed), code_of(why));
                return None;
            }
        };
        if !admitting.accept() {
            let code = LaunchRefusalCode::Frame;
            self.refuse_launch(&mut stream, uid, Some(&signed), code);
            return None;
        }
        reply(&mut stream, &LaunchDown::Accepted).ok()?;
        stream.set_read_timeout(None).ok()?;
        Some(Admission {
            accepted: Accepted {
                stream,
                open: LaunchOpen {
                    launcher: connection.launcher(),
                    seq: open.seq,
                },
                admitted,
                signed,
                credentials,
                inputs,
                workspace,
            },
            connection,
            target,
        })
    }
}

/// Past `Accepted` the helper sends nothing; a read that returns is its write side closing.
fn closed(mut watched: UnixStream) {
    let mut byte = [0u8; 1];
    let _ = watched.read(&mut byte);
}

async fn connection(
    runner: Arc<Runner>,
    stream: UnixStream,
    uid: u32,
    awaiting: AwaitingGuard,
    _permit: OwnedSemaphorePermit,
) {
    let Ok(stream) = blocking(stream) else {
        return;
    };
    let Ok(watched) = stream.try_clone() else {
        return;
    };
    let admitter = Arc::clone(&runner);
    let admitting = Arc::new(Admitting::default());
    let claimed = Arc::clone(&admitting);
    let (reading, read_from) = oneshot::channel();
    let mut admit =
        tokio::task::spawn_blocking(move || admitter.admit(stream, uid, reading, &claimed));
    let pre_read = runner.pre_read;
    let read_by = async {
        match tokio::time::timeout(pre_read, read_from).await {
            Ok(Ok(())) => {
                tokio::time::sleep(LAUNCH_IO_TIMEOUT).await;
                std::net::Shutdown::Read
            }
            Ok(Err(_)) => std::future::pending().await,
            Err(_) => std::net::Shutdown::Both,
        }
    };
    let admitted = tokio::select! {
        biased;
        admitted = &mut admit => admitted,
        how = read_by => {
            if admitting.expire() {
                let _ = watched.shutdown(how);
            }
            admit.await
        }
    };
    drop(watched);
    drop(awaiting);
    let Ok(Some(admission)) = admitted else {
        return;
    };
    let Admission {
        accepted,
        connection,
        target,
    } = admission;
    let (Ok(watched), Ok(ending)) = (accepted.stream.try_clone(), accepted.stream.try_clone())
    else {
        return;
    };
    let gate = Arc::clone(connection.gate());
    let launcher = connection.launcher();
    let watch = tokio::task::spawn_blocking(move || {
        closed(watched);
        gate.drop_launcher(launcher);
    });
    let reporter = runner.reporter.as_deref();
    run(
        connection.gate(),
        &*target,
        accepted,
        &*runner.say,
        reporter,
    )
    .await;
    let _ = ending.shutdown(std::net::Shutdown::Both);
    let _ = watch.await;
    drop(connection);
}

/// What became of an accepted connection.
enum Taken {
    Served,
    Busy,
    Unread(String),
}

/// Hands an accepted connection to its own task once its uid's and the socket's permits are
/// taken; a connection whose peer cannot be read, or past either permit, is refused at once.
fn taken(
    runner: &Arc<Runner>,
    permits: &Arc<Semaphore>,
    awaiting: &Awaiting,
    mut stream: UnixStream,
) -> Taken {
    let uid = match (runner.peer)(&stream) {
        Ok(uid) => uid,
        Err(e) => {
            let _ = reply(&mut stream, &refused(code_of(RunnerRefusal::Lookup)));
            return Taken::Unread(e.to_string());
        }
    };
    let held = awaiting.enter(uid).and_then(|guard| {
        Arc::clone(permits)
            .try_acquire_owned()
            .ok()
            .map(|p| (guard, p))
    });
    match held {
        Some((guard, permit)) => {
            tokio::spawn(connection(Arc::clone(runner), stream, uid, guard, permit));
            Taken::Served
        }
        None => {
            let _ = reply(&mut stream, &refused(LaunchRefusalCode::Busy));
            Taken::Busy
        }
    }
}

/// The connections refused at accept since the last tick, journalled once a tick.
#[derive(Default)]
struct Refusals {
    busy: usize,
    unread: usize,
    last_unread: String,
}

impl Refusals {
    fn count(&mut self, taken: Taken) {
        match taken {
            Taken::Served => {}
            Taken::Busy => self.busy += 1,
            Taken::Unread(why) => {
                self.unread += 1;
                self.last_unread = why;
            }
        }
    }

    fn say(&mut self, runner: &Runner) {
        let aud = runner.audience.name();
        let plural = |n: usize| if n == 1 { "" } else { "s" };
        if self.busy > 0 {
            (runner.say)(&format!(
                "maknae-tool-run: {aud}: {} connection{} turned away busy before admission",
                self.busy,
                plural(self.busy)
            ));
        }
        if self.unread > 0 {
            (runner.say)(&format!(
                "maknae-tool-run: {aud}: {} connection{} refused: its peer cannot be read: {}",
                self.unread,
                plural(self.unread),
                self.last_unread
            ));
        }
        *self = Refusals::default();
    }
}

/// Serves until the socket fails, and returns how.
pub async fn serve(listener: UnixListener, runner: Arc<Runner>) -> ServeError {
    let permits = Arc::new(Semaphore::new(PER_SOCKET));
    let awaiting = Awaiting::default();
    let mut refusals = Refusals::default();
    let mut ticks = tokio::time::interval(TICK);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    if let Ok(stream) = stream.into_std() {
                        refusals.count(taken(&runner, &permits, &awaiting, stream));
                    }
                }
                Err(e) => match accept_step(&e) {
                    AcceptStep::Retry => {}
                    AcceptStep::BackOff => tokio::time::sleep(ACCEPT_BACKOFF).await,
                    AcceptStep::Fatal => return ServeError(e),
                },
            },
            _ = ticks.tick() => {
                runner.gates.tick();
                refusals.say(&runner);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admit::{AWAITING_PER_UID, LOOKUPS_IN_FLIGHT};
    use crate::tests::fixture::{runner, Fake, Runner as Fixture, ANN, BOB, DOMAIN};
    use maknae_io::credential::LaunchCredentials;
    use maknae_launch::target::{BoxFuture, LaunchRequest, Running, TargetError};
    use maknae_launch_gate::suite::{self, MINUTE};
    use maknae_launch_gate::ToolOutput;
    use maknae_proto::launch_wire::{
        encode_frame, LaunchInputsWire, OutputStream, WireExit, NO_WORKSPACE,
    };
    use maknae_proto::{LaunchSeq, LauncherId, WireObligation};
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Mutex, PoisonError};
    use std::time::Instant;

    /// What each launch does, by the first byte of its invocation id.
    #[derive(Clone, Copy)]
    enum Does {
        Exit(i32),
        Run,
        Prints(i32),
        Fails,
    }

    #[derive(Default)]
    struct Seen {
        started: Vec<(u32, u8, LaunchSeq)>,
        removed: Vec<(u8, Instant)>,
    }

    struct Fakes {
        does: fn(u8) -> Does,
        seen: Arc<Mutex<Seen>>,
        uid: u32,
        running: Arc<AtomicUsize>,
    }

    struct Ran {
        id: u8,
        does: Does,
        seen: Arc<Mutex<Seen>>,
        running: Arc<AtomicUsize>,
    }

    impl Target for Fakes {
        fn start<'a>(
            &'a self,
            launch: LaunchRequest<'a>,
        ) -> BoxFuture<'a, Result<Box<dyn Running>, TargetError>> {
            Box::pin(async move {
                let id = launch.admitted.invocation.0[0];
                self.seen
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .started
                    .push((self.uid, id, launch.seq));
                self.running.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(Ran {
                    id,
                    does: (self.does)(id),
                    seen: Arc::clone(&self.seen),
                    running: Arc::clone(&self.running),
                }) as Box<dyn Running>)
            })
        }
    }

    impl Running for Ran {
        fn wait(&mut self) -> BoxFuture<'_, Result<i32, TargetError>> {
            Box::pin(async move {
                match self.does {
                    Does::Exit(code) | Does::Prints(code) => {
                        self.running.fetch_sub(1, Ordering::SeqCst);
                        Ok(code)
                    }
                    Does::Run => std::future::pending().await,
                    Does::Fails => {
                        self.running.fetch_sub(1, Ordering::SeqCst);
                        Err(TargetError::Runtime {
                            step: maknae_proto::component::RuntimeStep::Start,
                            stderr: maknae_proto::component::ReportText::from_tail(
                                b"sentinel-831-runner",
                            ),
                        })
                    }
                }
            })
        }

        fn output(&mut self) -> ToolOutput {
            let mut output = ToolOutput::preallocated();
            if let Does::Prints(_) = self.does {
                output.append(OutputStream::Stdout, b"sentinel-767-runner-out");
                output.append(OutputStream::Stderr, b"sentinel-767-runner-err");
                output.cut = true;
            }
            output
        }

        fn kill(&mut self) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                self.running.fetch_sub(1, Ordering::SeqCst);
                self.seen
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .removed
                    .push((self.id, Instant::now()));
            })
        }
    }

    struct Served {
        fixture: Fixture,
        runner: Arc<Runner>,
        socket: PathBuf,
        seen: Arc<Mutex<Seen>>,
        running: Arc<AtomicUsize>,
        lines: Arc<Mutex<Vec<String>>>,
        _dir: tempfile::TempDir,
    }

    impl Served {
        fn said(&self) -> Vec<String> {
            self.lines
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }

    /// Answers each read of the peer's cgroup in turn, the last for every read after.
    struct Moving(Mutex<Vec<io::Result<String>>>);

    impl Pinned for Moving {
        fn cgroup(&self, _: &UnixStream) -> io::Result<String> {
            let mut answers = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            match answers.len() {
                1 => match &answers[0] {
                    Ok(cgroup) => Ok(cgroup.clone()),
                    Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
                },
                _ => answers.remove(0),
            }
        }
    }

    fn in_cgroups(answers: fn(u32) -> Vec<io::Result<String>>, uid: u32) -> PeerProcess {
        Arc::new(move |_| Ok(Box::new(Moving(Mutex::new(answers(uid)))) as Box<dyn Pinned>))
    }

    struct Fixed(String);

    impl Pinned for Fixed {
        fn cgroup(&self, _: &UnixStream) -> io::Result<String> {
            Ok(self.0.clone())
        }
    }

    /// Each connection's peer is a uid of its own, in that uid's helper unit.
    fn each_its_own_uid() -> (PeerUid, PeerProcess) {
        use std::os::fd::AsRawFd;
        let next = Arc::new(AtomicUsize::new(0));
        let uids = Arc::new(Mutex::new(BTreeMap::new()));
        let seen = Arc::clone(&uids);
        let peer: PeerUid = Arc::new(move |s: &UnixStream| {
            let uid = 6000 + u32::try_from(next.fetch_add(1, Ordering::SeqCst)).unwrap();
            seen.lock().unwrap().insert(s.as_raw_fd(), uid);
            Ok(uid)
        });
        let process: PeerProcess = Arc::new(move |s: &UnixStream| {
            let uid = uids.lock().unwrap()[&s.as_raw_fd()];
            Ok(Box::new(Fixed(helper_unit(Audience::People, uid))) as Box<dyn Pinned>)
        });
        (peer, process)
    }

    struct Options {
        identity: Bounded,
        peer: PeerUid,
        process: PeerProcess,
        label: PeerLabel,
        targets: Option<Targets>,
        does: fn(u8) -> Does,
        locks: RamLocks,
        pre_read: Duration,
        reporter: Option<Arc<maknae_launch_gate::report::Reporter>>,
    }

    fn options(uid: u32) -> Options {
        Options {
            identity: Bounded::new(Arc::new(Fake::person(uid))),
            peer: Arc::new(move |_| Ok(uid)),
            process: in_cgroups(|uid| vec![Ok(helper_unit(Audience::People, uid))], uid),
            label: Arc::new(|_| Ok(Vec::new())),
            targets: None,
            does: |id| match id {
                0x10..=0x1f => Does::Run,
                0x2e => Does::Prints(7),
                0x3c => Does::Fails,
                id => Does::Exit(i32::from(id)),
            },
            locks: RamLocks::traced(None).0,
            pre_read: PRE_READ_WITHIN,
            reporter: None,
        }
    }

    async fn serving(o: Options) -> Served {
        let fixture = runner();
        let seen = Arc::<Mutex<Seen>>::default();
        let running = Arc::<AtomicUsize>::default();
        let lines = Arc::<Mutex<Vec<String>>>::default();
        let (s, r, does) = (Arc::clone(&seen), Arc::clone(&running), o.does);
        let targets = o.targets.unwrap_or_else(|| {
            Arc::new(move |caller: &Caller| {
                Ok(Arc::new(Fakes {
                    does,
                    seen: Arc::clone(&s),
                    uid: caller.uid,
                    running: Arc::clone(&r),
                }) as Arc<dyn Target>)
            })
        });
        let runner = Arc::new(Runner {
            audience: Audience::People,
            identity: o.identity,
            bounds: Bounds::default(),
            gates: Gates::new(
                &fixture.root.path().canonicalize().unwrap(),
                fixture.ca.trust(),
                DOMAIN,
                fixture.rig.clock(),
            ),
            targets,
            peer: o.peer,
            process: o.process,
            label: o.label,
            locks: Arc::new(o.locks),
            receive: LaunchCredentials::receive_for_test,
            say: {
                let lines = Arc::clone(&lines);
                Arc::new(move |line: &str| {
                    lines
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(line.to_owned())
                })
            },
            reporter: o.reporter,
            pre_read: o.pre_read,
        });
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let socket = dir.path().join("run.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        tokio::spawn(serve(listener, Arc::clone(&runner)));
        Served {
            fixture,
            runner,
            socket,
            seen,
            running,
            lines,
            _dir: dir,
        }
    }

    const L: LauncherId = LauncherId([0x4c; 16]);

    fn write_launch(
        s: &mut UnixStream,
        open: &LaunchOpen,
        signed: &WireObligation,
        id: maknae_proto::InvocationId,
    ) {
        s.write_all(&encode_frame(open).unwrap()).unwrap();
        s.write_all(&encode_frame(signed).unwrap()).unwrap();
        suite::credentials(id.0).send_ref(s).unwrap();
        s.write_all(&encode_frame(&LaunchInputsWire::default()).unwrap())
            .unwrap();
        s.write_all(&[NO_WORKSPACE]).unwrap();
    }

    impl Served {
        fn connect(&self) -> UnixStream {
            let s = UnixStream::connect(&self.socket).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
            s
        }

        fn signed(&self, id: u8) -> WireObligation {
            self.fixture.signed(id, ANN)
        }

        /// A helper's launch connection, as `forward` writes it; the reply is read off it.
        fn launch(&self, id: u8, seq: u64) -> (UnixStream, Option<LaunchDown>) {
            self.launch_signed(&self.signed(id), seq)
        }

        fn launch_signed(
            &self,
            signed: &WireObligation,
            seq: u64,
        ) -> (UnixStream, Option<LaunchDown>) {
            let mut s = self.connect();
            let id = maknae_launch_gate::invocation_of(signed).unwrap();
            let open = LaunchOpen {
                launcher: L,
                seq: LaunchSeq(seq),
            };
            write_launch(&mut s, &open, signed, id);
            let reply = read_blocking::<LaunchDown>(&mut s);
            (s, reply)
        }

        async fn until(&self, what: impl Fn(&Seen) -> bool) {
            let began = Instant::now();
            while !what(&self.seen.lock().unwrap()) {
                assert!(began.elapsed() < Duration::from_secs(4), "timed out");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        fn launchers(&self, uid: u32) -> usize {
            self.runner.gates.for_uid(uid).unwrap().observe().launchers
        }
    }

    fn exit(s: &mut UnixStream) -> Option<LaunchDown> {
        read_blocking::<LaunchDown>(s)
    }

    async fn blocking_exit(mut s: UnixStream) -> (UnixStream, Option<LaunchDown>, Instant) {
        tokio::task::spawn_blocking(move || {
            let down = exit(&mut s);
            (s, down, Instant::now())
        })
        .await
        .unwrap()
    }

    fn code(code: i32) -> Option<LaunchDown> {
        Some(LaunchDown::Exit {
            exit: WireExit::Code(code),
        })
    }

    fn stopped() -> Option<LaunchDown> {
        Some(LaunchDown::Exit {
            exit: WireExit::Stopped,
        })
    }

    fn refused_with(code: LaunchRefusalCode) -> Option<LaunchDown> {
        Some(LaunchDown::Refused { code })
    }

    async fn launched(served: &Arc<Served>, id: u8, seq: u64) -> (UnixStream, Option<LaunchDown>) {
        let served = Arc::clone(served);
        tokio::task::spawn_blocking(move || served.launch(id, seq))
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_launch_is_accepted_then_ends_with_its_one_exit_frame() {
        let served = Arc::new(serving(options(ANN)).await);
        let (mut s, reply) = launched(&served, 0x21, 9).await;
        assert_eq!(reply, Some(LaunchDown::Accepted));
        let (_s, down, _) = blocking_exit(s.try_clone().unwrap()).await;
        assert_eq!(down, code(0x21));
        assert_eq!(exit(&mut s), None, "nothing follows the exit frame");
        assert_eq!(
            served.seen.lock().unwrap().started,
            [(ANN, 0x21, LaunchSeq(9))]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_runner_reports_the_cause_of_a_podman_step_it_ran() {
        use maknae_proto::component::{ComponentEvent, ComponentReport, NotStartedCause};
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("component.sock");
        let kernel = tokio::net::UnixListener::bind(&path).unwrap();
        let mut o = options(ANN);
        o.reporter = Some(Arc::new(maknae_launch_gate::report::Reporter::connect(
            path,
            Arc::new(|_: &str| {}),
        )));
        let served = Arc::new(serving(o).await);
        let (mut s, reply) = launched(&served, 0x21, 1).await;
        assert_eq!(reply, Some(LaunchDown::Accepted));
        assert_eq!(exit(&mut s), code(0x21));
        let (mut s, reply) = launched(&served, 0x3c, 2).await;
        assert_eq!(reply, Some(LaunchDown::Accepted));
        assert_eq!(
            exit(&mut s),
            Some(LaunchDown::Exit {
                exit: WireExit::NotStarted {
                    code: LaunchRefusalCode::Runtime
                }
            })
        );
        let (mut conn, _) = tokio::time::timeout(Duration::from_secs(4), kernel.accept())
            .await
            .expect("the runner reports")
            .unwrap();
        let mut prefix = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut conn, &mut prefix)
            .await
            .unwrap();
        let len = maknae_proto::launch_wire::frame_len::<ComponentReport>(prefix).unwrap();
        let mut frame = vec![0u8; 4 + len];
        frame[..4].copy_from_slice(&prefix);
        tokio::io::AsyncReadExt::read_exact(&mut conn, &mut frame[4..])
            .await
            .unwrap();
        let report = maknae_proto::launch_wire::decode_frame::<ComponentReport>(&frame).unwrap();
        let id = maknae_launch_gate::invocation_of(&served.signed(0x3c)).unwrap();
        assert_eq!(report.seq, 1, "the exit-coded launch sent no report");
        assert_eq!(
            report.resource,
            maknae_proto::component::Resource::Launch(id)
        );
        assert_eq!(
            report.body,
            ComponentEvent::LaunchNotStarted {
                code: LaunchRefusalCode::Runtime,
                cause: NotStartedCause::Runtime {
                    step: maknae_proto::component::RuntimeStep::Start,
                    stderr: maknae_proto::component::ReportText::from_tail(b"sentinel-831-runner"),
                },
            }
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_runner_sends_a_launchs_output_before_its_exit() {
        let served = Arc::new(serving(options(ANN)).await);
        let (mut s, reply) = launched(&served, 0x2e, 1).await;
        assert_eq!(reply, Some(LaunchDown::Accepted));
        let bytes = |b: &[u8]| maknae_proto::Bytes::new(maknae_io::Zeroizing::new(b.to_vec()));
        let frames =
            tokio::task::spawn_blocking(move || (0..4).map(|_| exit(&mut s)).collect::<Vec<_>>())
                .await
                .unwrap();
        assert_eq!(
            frames,
            [
                Some(LaunchDown::Output {
                    stream: OutputStream::Stdout,
                    bytes: bytes(b"sentinel-767-runner-out"),
                }),
                Some(LaunchDown::Output {
                    stream: OutputStream::Stderr,
                    bytes: bytes(b"sentinel-767-runner-err"),
                }),
                Some(LaunchDown::Cut),
                code(7),
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_concurrent_launches_from_one_uid_both_run() {
        let served = Arc::new(serving(options(ANN)).await);
        let (first, a) = launched(&served, 0x11, 1).await;
        let (second, b) = launched(&served, 0x12, 1).await;
        assert_eq!(
            (a, b),
            (Some(LaunchDown::Accepted), Some(LaunchDown::Accepted))
        );
        served.until(|s| s.started.len() == 2).await;
        assert_eq!(served.running.load(Ordering::SeqCst), 2);
        assert_eq!(served.launchers(ANN), 2);
        for s in [&first, &second] {
            s.shutdown(std::net::Shutdown::Write).unwrap();
        }
        let ((_, a, _), (_, b, _)) = (blocking_exit(first).await, blocking_exit(second).await);
        assert_eq!((a, b), (stopped(), stopped()));
        assert_eq!(served.running.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_write_side_close_stops_and_removes_before_the_exit_frame() {
        let served = Arc::new(serving(options(ANN)).await);
        let (s, reply) = launched(&served, 0x13, 1).await;
        assert_eq!(reply, Some(LaunchDown::Accepted));
        served.until(|s| s.started.len() == 1).await;
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let (_, down, read_at) = blocking_exit(s).await;
        assert_eq!(down, stopped());
        let removed = served.seen.lock().unwrap().removed.clone();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].0, 0x13);
        assert!(removed[0].1 <= read_at);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_deadline_stops_a_container_whose_connection_is_still_open() {
        let served = Arc::new(serving(options(ANN)).await);
        let (s, reply) = launched(&served, 0x14, 1).await;
        assert_eq!(reply, Some(LaunchDown::Accepted));
        served.until(|s| s.started.len() == 1).await;
        served.fixture.rig.advance(MINUTE);
        let (s, down, _) = blocking_exit(s).await;
        assert_eq!(down, stopped());
        assert_eq!(served.seen.lock().unwrap().removed.len(), 1);
        drop(s);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sequential_launches_from_one_maknaed_launcher_all_run() {
        let served = Arc::new(serving(options(ANN)).await);
        for n in 1..=5u8 {
            let (s, reply) = launched(&served, 0x30 + n, u64::from(n)).await;
            assert_eq!(reply, Some(LaunchDown::Accepted), "{n}");
            let (_, down, _) = blocking_exit(s).await;
            assert_eq!(down, code(i32::from(0x30 + n)), "{n}");
        }
        let seqs: Vec<LaunchSeq> = served
            .seen
            .lock()
            .unwrap()
            .started
            .iter()
            .map(|s| s.2)
            .collect();
        assert_eq!(seqs, (1..=5).map(LaunchSeq).collect::<Vec<_>>());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dropped_runner_launchers_are_pruned() {
        let served = Arc::new(serving(options(ANN)).await);
        let (s, _) = launched(&served, 0x15, 1).await;
        served.until(|s| s.started.len() == 1).await;
        assert_eq!(served.launchers(ANN), 1);
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let (s, _, _) = blocking_exit(s).await;
        drop(s);
        let began = Instant::now();
        while served.launchers(ANN) != 0 {
            assert!(began.elapsed() < Duration::from_secs(4));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (s, _) = launched(&served, 0x22, 1).await;
        let (_, down, _) = blocking_exit(s).await;
        assert_eq!(down, code(0x22));
        let began = Instant::now();
        while served.launchers(ANN) != 0 {
            assert!(began.elapsed() < Duration::from_secs(4));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_outside_its_helpers_unit_is_refused_before_any_lookup_or_frame() {
        const AGENTD: &str =
            r"/system.slice/system-maknae\x2dagent.slice/maknae-agent@hobi.service";
        let agentd = AGENTD;
        let mut o = options(ANN);
        o.process = in_cgroups(|_| vec![Ok(AGENTD.to_owned())], ANN);
        o.identity = Bounded::new(Arc::new(Fake {
            failing: true,
            ..Fake::person(ANN)
        }));
        let served = serving(o).await;
        let mut s = served.connect();
        let down = tokio::task::spawn_blocking(move || exit(&mut s))
            .await
            .unwrap();
        assert_eq!(down, refused_with(LaunchRefusalCode::NotMine));
        let want = format!(
            "maknae-tool-run: people connection refused: uid {ANN}: its process is in {agentd}, not in {}",
            helper_unit(Audience::People, ANN)
        );
        assert!(served.said().contains(&want), "{want}");

        let mut o = options(ANN);
        o.process = in_cgroups(|_| vec![Err(io::Error::other("sentinel-845-cgroup"))], ANN);
        let served = serving(o).await;
        let mut s = served.connect();
        let down = tokio::task::spawn_blocking(move || exit(&mut s))
            .await
            .unwrap();
        assert_eq!(down, refused_with(LaunchRefusalCode::NotMine));
        let want = format!(
            "maknae-tool-run: people connection refused: uid {ANN}: its process's cgroup cannot be read: sentinel-845-cgroup"
        );
        assert!(served.said().contains(&want), "{want}");

        let mut o = options(ANN);
        o.process = Arc::new(|_| Err(io::Error::other("sentinel-845-pidfd")));
        let served = serving(o).await;
        let mut s = served.connect();
        let down = tokio::task::spawn_blocking(move || exit(&mut s))
            .await
            .unwrap();
        assert_eq!(down, refused_with(LaunchRefusalCode::Runtime));
        let want = format!(
            "maknae-tool-run: people connection refused: uid {ANN}: its process cannot be held: sentinel-845-pidfd"
        );
        assert!(served.said().contains(&want), "{want}");
        assert!(served.seen.lock().unwrap().started.is_empty());
    }

    #[test]
    fn the_connections_own_peer_is_held_and_its_cgroup_read_through_the_socket() {
        let (a, _b) = UnixStream::pair().unwrap();
        let own = std::fs::read_to_string("/proc/self/cgroup").unwrap();
        let own = own.lines().find_map(|l| l.strip_prefix("0::")).unwrap();
        let held = peer_process(|| Ok(true))(&a).unwrap();
        assert_eq!(held.cgroup(&a).unwrap(), own);
        match peer_process(|| Ok(false))(&a) {
            Ok(held) => assert_eq!(held.cgroup(&a).unwrap(), own),
            Err(e) => assert_eq!(e.kind(), io::ErrorKind::Unsupported),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_that_leaves_its_helpers_unit_before_admission_is_refused() {
        let mut o = options(ANN);
        o.process = in_cgroups(
            |uid| {
                vec![
                    Ok(helper_unit(Audience::People, uid)),
                    Ok("/user.slice/user-4100000101.slice/session-1.scope".to_owned()),
                ]
            },
            ANN,
        );
        let served = Arc::new(serving(o).await);
        let (mut s, reply) = launched(&served, 0x26, 1).await;
        assert_eq!(reply, refused_with(LaunchRefusalCode::NotMine));
        assert_eq!(exit(&mut s), None);
        assert!(served.seen.lock().unwrap().started.is_empty());
        let id = invocation_of(&served.signed(0x26)).unwrap().to_hex();
        let said = served.said();
        for want in [
            format!(
                "maknae-tool-run: people connection refused: uid {ANN}: its process is in /user.slice/user-4100000101.slice/session-1.scope, not in {}",
                helper_unit(Audience::People, ANN)
            ),
            format!("maknae-tool-run: people launch {id} from uid {ANN} refused: not-mine"),
        ] {
            assert!(said.contains(&want), "{want}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_the_audience_does_not_serve_is_refused_before_any_frame() {
        for (uid, identity, code) in [
            (0, Fake::person(0), LaunchRefusalCode::NotMine),
            (BOB, Fake::person(ANN), LaunchRefusalCode::NotMine),
            (BOB, Fake::agent(BOB), LaunchRefusalCode::NotMine),
            (
                ANN,
                Fake {
                    failing: true,
                    ..Fake::person(ANN)
                },
                LaunchRefusalCode::Runtime,
            ),
        ] {
            let mut o = options(uid);
            o.identity = Bounded::new(Arc::new(identity));
            let served = serving(o).await;
            let mut s = tokio::task::spawn_blocking({
                let socket = served.socket.clone();
                move || {
                    let s = UnixStream::connect(socket).unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
                    s
                }
            })
            .await
            .unwrap();
            let down = tokio::task::spawn_blocking(move || exit(&mut s))
                .await
                .unwrap();
            assert_eq!(down, refused_with(code), "{uid}");
            assert!(served.seen.lock().unwrap().started.is_empty());
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_that_cannot_be_read_is_refused() {
        let mut o = options(ANN);
        o.peer = Arc::new(|_| Err(io::Error::other("sentinel-845-peer")));
        let served = serving(o).await;
        for _ in 0..3 {
            let mut s = served.connect();
            let down = tokio::task::spawn_blocking(move || exit(&mut s))
                .await
                .unwrap();
            assert_eq!(down, refused_with(LaunchRefusalCode::Runtime));
        }
        let tail = " refused: its peer cannot be read: sentinel-845-peer";
        let counted = |said: &[String]| -> usize {
            said.iter()
                .filter_map(|l| {
                    l.strip_prefix("maknae-tool-run: people: ")?
                        .strip_suffix(tail)
                })
                .map(|n| n.split(' ').next().unwrap().parse::<usize>().unwrap())
                .sum()
        };
        let began = Instant::now();
        while counted(&served.said()) < 3 {
            assert!(
                began.elapsed() < Duration::from_secs(3),
                "{:?}",
                served.said()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let said = served.said();
        assert_eq!(counted(&said), 3, "{said:?}");
        assert!(
            said.len() < 3,
            "one line covers the refusals of a tick: {said:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_label_or_a_target_that_cannot_be_had_refuses_the_connection() {
        let mut o = options(ANN);
        o.label = Arc::new(|_| Err("sentinel-845-label".into()));
        let served = serving(o).await;
        let mut s = served.connect();
        let down = tokio::task::spawn_blocking(move || exit(&mut s))
            .await
            .unwrap();
        assert_eq!(down, refused_with(LaunchRefusalCode::Runtime));
        assert!(served.said().contains(
            &"maknae-tool-run: people connection refused: sentinel-845-label".to_owned()
        ));

        let mut o = options(ANN);
        o.targets = Some(Arc::new(|caller: &Caller| {
            assert_eq!((caller.uid, caller.gid), (ANN, ANN + 7));
            Err("sentinel-845-trees".into())
        }));
        let served = serving(o).await;
        let mut s = served.connect();
        let down = tokio::task::spawn_blocking(move || exit(&mut s))
            .await
            .unwrap();
        assert_eq!(down, refused_with(LaunchRefusalCode::Runtime));
        let want = format!(
            "maknae-tool-run: people connection refused: uid {ANN}'s launch trees cannot be used: sentinel-845-trees"
        );
        assert!(served.said().contains(&want), "{want}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_label_the_peer_gives_is_the_callers() {
        let mut o = options(ANN);
        o.label = Arc::new(|_| Ok(vec!["sentinel-845-label".into()]));
        let labels = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&labels);
        o.targets = Some(Arc::new(move |caller: &Caller| {
            seen.lock().unwrap().push(caller.label.clone());
            Err("stop".into())
        }));
        let served = serving(o).await;
        let mut s = served.connect();
        let _ = tokio::task::spawn_blocking(move || exit(&mut s)).await;
        assert_eq!(
            *labels.lock().unwrap(),
            [vec!["sentinel-845-label".to_owned()]]
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_launch_the_gate_refuses_is_refused_with_its_code_and_nothing_after() {
        let served = Arc::new(serving(options(ANN)).await);
        let (s, first) = launched(&served, 0x23, 1).await;
        assert_eq!(first, Some(LaunchDown::Accepted));
        let (_, _, _) = blocking_exit(s).await;
        let (mut again, reply) = launched(&served, 0x23, 2).await;
        assert_eq!(reply, refused_with(LaunchRefusalCode::Replayed));
        assert_eq!(exit(&mut again), None);

        let resigned = served.fixture.signed(0x24, BOB);
        let foreign = invocation_of(&resigned).unwrap().to_hex();
        let (_, reply) = tokio::task::spawn_blocking({
            let served = Arc::clone(&served);
            move || served.launch_signed(&resigned, 3)
        })
        .await
        .unwrap();
        assert_eq!(reply, refused_with(LaunchRefusalCode::NotMine));
        let replayed = invocation_of(&served.signed(0x23)).unwrap().to_hex();
        let said = served.said();
        for want in [
            format!("maknae-tool-run: people launch {replayed} from uid {ANN} refused: replayed"),
            format!("maknae-tool-run: people launch {foreign} from uid {ANN} refused: not-mine"),
        ] {
            assert!(said.contains(&want), "{want}\n{said:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn credentials_that_cannot_be_locked_in_ram_refuse_the_launch() {
        let served = Arc::new(
            serving(Options {
                locks: RamLocks::traced(Some(0)).0,
                ..options(ANN)
            })
            .await,
        );
        let (mut s, reply) = launched(&served, 0x25, 1).await;
        assert_eq!(reply, refused_with(LaunchRefusalCode::Credentials));
        assert_eq!(exit(&mut s), None);
        assert!(served.seen.lock().unwrap().started.is_empty());
    }

    #[test]
    fn the_helper_waits_out_the_runners_longest_admission() {
        let longest = PRE_READ_WITHIN + LAUNCH_IO_TIMEOUT;
        let margin = Duration::from_secs(2);
        assert!(
            longest + margin <= maknae_launch::forward::RUNNER_REPLY_WITHIN,
            "{longest:?} before the first read and of frames is not {margin:?} inside the helper's reply bound"
        );
        let unread = 3 * crate::admit::LOOKUP_BOUND;
        assert!(
            unread < PRE_READ_WITHIN && PRE_READ_WITHIN < maknae_launch::forward::RUNNER_WRITE_WITHIN,
            "{unread:?} of lookups, then {PRE_READ_WITHIN:?} before the first read, is not inside the helper's write bound"
        );
    }

    #[test]
    fn the_admission_and_its_deadline_each_claim_it_once_and_the_other_yields() {
        let accepted = Admitting::default();
        assert!(accepted.accept());
        assert!(!accepted.expire());
        assert!(!accepted.accept());
        let expired = Admitting::default();
        assert!(expired.expire());
        assert!(!expired.accept());
        assert!(!expired.expire());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_stalled_before_its_first_read_is_closed_at_its_own_deadline() {
        let mut o = options(ANN);
        o.pre_read = Duration::from_secs(1);
        o.targets = Some(Arc::new(|_: &Caller| {
            std::thread::sleep(Duration::from_secs(5));
            Err("sentinel-845-late".into())
        }));
        let served = serving(o).await;
        let mut s = served.connect();
        s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        let began = Instant::now();
        let down = tokio::task::spawn_blocking(move || exit(&mut s))
            .await
            .unwrap();
        let took = began.elapsed();
        assert_eq!(down, None, "no reply after the deadline");
        assert!(took < Duration::from_secs(3), "{took:?}");
        assert!(served.seen.lock().unwrap().started.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_admission_whose_deadline_fired_is_refused_and_never_accepted() {
        let served = Arc::new(serving(options(ANN)).await);
        let (server, mut client) = UnixStream::pair().unwrap();
        for s in [&server, &client] {
            s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
        }
        let signed = served.signed(0x26);
        let id = maknae_launch_gate::invocation_of(&signed).unwrap();
        let open = LaunchOpen {
            launcher: L,
            seq: LaunchSeq(1),
        };
        write_launch(&mut client, &open, &signed, id);
        let admitting = Admitting::default();
        assert!(admitting.expire());
        let (reading, _read_from) = oneshot::channel();
        let runner = Arc::clone(&served.runner);
        let admitted = tokio::task::spawn_blocking(move || {
            runner.admit(server, ANN, reading, &admitting).is_some()
        })
        .await
        .unwrap();
        assert!(!admitted);
        assert_eq!(exit(&mut client), refused_with(LaunchRefusalCode::Frame));
        assert_eq!(exit(&mut client), None);
        assert!(served.seen.lock().unwrap().started.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_malformed_open_or_frame_is_refused() {
        let served = Arc::new(serving(options(ANN)).await);
        let mut s = served.connect();
        s.write_all(&[0xff; 8]).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let down = tokio::task::spawn_blocking(move || exit(&mut s))
            .await
            .unwrap();
        assert_eq!(down, refused_with(LaunchRefusalCode::Frame));

        let mut s = served.connect();
        let open = LaunchOpen {
            launcher: L,
            seq: LaunchSeq(1),
        };
        s.write_all(&encode_frame(&open).unwrap()).unwrap();
        s.write_all(&[0xff; 8]).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let down = tokio::task::spawn_blocking(move || exit(&mut s))
            .await
            .unwrap();
        assert_eq!(down, refused_with(LaunchRefusalCode::Frame));
        assert!(served.seen.lock().unwrap().started.is_empty());
        let began = Instant::now();
        while served.launchers(ANN) != 0 {
            assert!(began.elapsed() < Duration::from_secs(4));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_peer_that_dribbles_its_frames_is_refused_at_one_deadline_and_freed() {
        let served = Arc::new(serving(options(ANN)).await);
        let mut s = served.connect();
        s.set_read_timeout(Some(LAUNCH_IO_TIMEOUT * 2)).unwrap();
        let open = LaunchOpen {
            launcher: L,
            seq: LaunchSeq(1),
        };
        s.write_all(&encode_frame(&open).unwrap()).unwrap();
        let signed = encode_frame(&served.signed(0x25)).unwrap();
        let mut dribbling = s.try_clone().unwrap();
        let began = Instant::now();
        let dribbler = std::thread::spawn(move || {
            for byte in signed.iter() {
                if began.elapsed() > LAUNCH_IO_TIMEOUT + Duration::from_secs(3)
                    || dribbling.write_all(&[*byte]).is_err()
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(400));
            }
            let _ = dribbling.shutdown(std::net::Shutdown::Both);
        });
        let down = tokio::task::spawn_blocking(move || exit(&mut s))
            .await
            .unwrap();
        let took = began.elapsed();
        assert_eq!(down, refused_with(LaunchRefusalCode::Frame));
        assert!(
            took >= LAUNCH_IO_TIMEOUT - Duration::from_secs(1),
            "{took:?}"
        );
        assert!(
            took < LAUNCH_IO_TIMEOUT + Duration::from_secs(4),
            "{took:?}"
        );
        let began = Instant::now();
        while served.runner.bounds.uids() != 0 || served.launchers(ANN) != 0 {
            assert!(began.elapsed() < Duration::from_secs(5), "the slot is held");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        dribbler.join().unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_ninth_concurrent_lookup_across_connections_is_busy() {
        let (release, held) = mpsc::channel();
        let held = Fake {
            hold: Some(Mutex::new(held)),
            ..Fake::person(ANN)
        };
        let mut o = options(ANN);
        o.identity = Bounded::new(Arc::new(held));
        (o.peer, o.process) = each_its_own_uid();
        let served = Arc::new(serving(o).await);
        let mut waiting = Vec::new();
        for _ in 0..LOOKUPS_IN_FLIGHT {
            waiting.push(served.connect());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut ninth = served.connect();
        let down = tokio::task::spawn_blocking(move || exit(&mut ninth))
            .await
            .unwrap();
        assert_eq!(down, refused_with(LaunchRefusalCode::Busy));
        for _ in 0..64 {
            let _ = release.send(());
        }
        drop(waiting);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_connection_past_the_sockets_permits_is_busy_before_any_work() {
        static PEERS: AtomicUsize = AtomicUsize::new(0);
        static HELD: AtomicUsize = AtomicUsize::new(0);
        let (release, held) = mpsc::channel::<()>();
        let held = Arc::new(Mutex::new(held));
        let mut o = options(ANN);
        o.peer = Arc::new(|_| Ok(5000 + PEERS.fetch_add(1, Ordering::SeqCst) as u32));
        o.process = Arc::new(move |_| {
            HELD.fetch_add(1, Ordering::SeqCst);
            let _ = held.lock().unwrap_or_else(PoisonError::into_inner).recv();
            Err(io::Error::other("released"))
        });
        let served = Arc::new(serving(o).await);
        let open: Vec<UnixStream> = (0..PER_SOCKET).map(|_| served.connect()).collect();
        let began = Instant::now();
        while HELD.load(Ordering::SeqCst) < PER_SOCKET {
            assert!(
                began.elapsed() < Duration::from_secs(5),
                "the permits are not all taken"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut excess = served.connect();
        let began = Instant::now();
        let down = tokio::task::spawn_blocking(move || exit(&mut excess))
            .await
            .unwrap();
        assert_eq!(down, refused_with(LaunchRefusalCode::Busy));
        assert!(
            began.elapsed() < Duration::from_secs(1),
            "{:?}",
            began.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(HELD.load(Ordering::SeqCst), PER_SOCKET);
        let want = "maknae-tool-run: people: 1 connection turned away busy before admission";
        let began = Instant::now();
        while !served.said().iter().any(|l| l == want) {
            assert!(began.elapsed() < Duration::from_secs(3), "{want}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(TICK + TICK / 2).await;
        let said = served.said();
        assert_eq!(said.iter().filter(|l| *l == want).count(), 1, "{said:?}");
        assert!(
            !said.iter().any(|l| l.contains(": 0 connections")),
            "{said:?}"
        );
        drop(release);
        drop(open);
        let began = Instant::now();
        let _next = loop {
            let next = served.connect();
            tokio::time::sleep(Duration::from_millis(50)).await;
            if HELD.load(Ordering::SeqCst) > PER_SOCKET {
                break next;
            }
            assert!(
                began.elapsed() < Duration::from_secs(5),
                "no permit is freed"
            );
        };
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn five_of_one_uids_launches_awaiting_admission_all_reach_admission() {
        static HELD: AtomicUsize = AtomicUsize::new(0);
        let (release, held) = mpsc::channel::<()>();
        let held = Arc::new(Mutex::new(held));
        let mut o = options(ANN);
        o.process = Arc::new(move |_| {
            HELD.fetch_add(1, Ordering::SeqCst);
            let _ = held.lock().unwrap_or_else(PoisonError::into_inner).recv();
            Ok(Box::new(Fixed(helper_unit(Audience::People, ANN))) as Box<dyn Pinned>)
        });
        let served = Arc::new(serving(o).await);
        let burst: Vec<UnixStream> = (0..5).map(|_| served.connect()).collect();
        let began = Instant::now();
        while HELD.load(Ordering::SeqCst) < 5 {
            assert!(
                began.elapsed() < Duration::from_secs(3),
                "only {HELD:?} of 5 reached admission"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !served.said().iter().any(|l| l.contains("busy")),
            "{:?}",
            served.said()
        );
        drop(release);
        drop(burst);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_uid_awaiting_admission_at_its_limit_does_not_stop_another() {
        static PEERS: AtomicUsize = AtomicUsize::new(0);
        static HELD: AtomicUsize = AtomicUsize::new(0);
        let (release, held) = mpsc::channel::<()>();
        let held = Arc::new(Mutex::new(held));
        let mut o = options(ANN);
        o.peer = Arc::new(
            |_| match PEERS.fetch_add(1, Ordering::SeqCst) < PER_SOCKET {
                true => Ok(ANN),
                false => Ok(BOB),
            },
        );
        o.process = Arc::new(move |_| {
            HELD.fetch_add(1, Ordering::SeqCst);
            let _ = held.lock().unwrap_or_else(PoisonError::into_inner).recv();
            Err(io::Error::other("released"))
        });
        let served = Arc::new(serving(o).await);
        let mut mine: Vec<UnixStream> = (0..PER_SOCKET).map(|_| served.connect()).collect();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut last = mine.pop().unwrap();
        let down = tokio::task::spawn_blocking(move || exit(&mut last))
            .await
            .unwrap();
        assert_eq!(down, refused_with(LaunchRefusalCode::Busy));
        let _other = served.connect();
        let began = Instant::now();
        while HELD.load(Ordering::SeqCst) != AWAITING_PER_UID + 1 {
            assert!(
                began.elapsed() < Duration::from_secs(3),
                "the other uid is not admitted: {HELD:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(release);
        drop(mine);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_uid_past_its_connection_bound_is_busy() {
        let served = Arc::new(serving(options(ANN)).await);
        let mut open = Vec::new();
        for n in 0..16u8 {
            let (s, reply) = launched(&served, 0x10 + n, 1).await;
            assert_eq!(reply, Some(LaunchDown::Accepted));
            open.push(s);
        }
        let mut seventeenth = served.connect();
        let down = tokio::task::spawn_blocking(move || exit(&mut seventeenth))
            .await
            .unwrap();
        assert_eq!(down, refused_with(LaunchRefusalCode::Busy));
        drop(open);
    }

    #[test]
    fn each_runner_refusal_has_its_code() {
        for (why, code) in [
            (RunnerRefusal::Root, LaunchRefusalCode::NotMine),
            (
                RunnerRefusal::NotInGroup(maknae_io::MAKNAE_GROUP),
                LaunchRefusalCode::NotMine,
            ),
            (RunnerRefusal::WrongClass, LaunchRefusalCode::NotMine),
            (RunnerRefusal::Lookup, LaunchRefusalCode::Runtime),
            (RunnerRefusal::Busy, LaunchRefusalCode::Busy),
            (
                RunnerRefusal::Gate(Refusal::Replayed),
                LaunchRefusalCode::Replayed,
            ),
            (
                RunnerRefusal::Gate(Refusal::NotMine),
                LaunchRefusalCode::NotMine,
            ),
        ] {
            assert_eq!(code_of(why), code, "{why:?}");
        }
    }

    #[test]
    fn the_tool_label_follows_the_audience_of_the_helper() {
        let person = || Ok(Some("staff_u:staff_r:maknae_launch_user_t:s0".to_owned()));
        let agent = || Ok(Some("system_u:system_r:maknae_launch_t:s0".to_owned()));
        let seed = [3; 16];
        assert!(label_for(person(), Audience::People, seed).is_ok());
        assert!(label_for(agent(), Audience::Agents, seed).is_ok());
        assert!(label_for(person(), Audience::Agents, seed).is_err());
        assert!(label_for(agent(), Audience::People, seed).is_err());
        assert_eq!(
            label_for(Ok(None), Audience::People, seed),
            Err("the peer has no SELinux context".into())
        );
        assert_eq!(
            label_for(
                Err(io::Error::other("sentinel-845-sec")),
                Audience::People,
                seed
            ),
            Err("the peer's SELinux context cannot be read: sentinel-845-sec".into())
        );
        let staff = || {
            Ok(Some(
                "staff_u:staff_r:maknae_launch_user_t:s0-s0:c0.c1023".to_owned(),
            ))
        };
        let a = label_for(staff(), Audience::People, [1; 16]).unwrap();
        let b = label_for(staff(), Audience::People, [2; 16]).unwrap();
        assert_ne!(a.last(), b.last(), "each launch draws its own pair");
        assert!(a
            .last()
            .unwrap()
            .starts_with("--security-opt=label=level:s0:c"));
    }

    #[test]
    fn the_peer_is_read_from_the_socket() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid()(&a).unwrap(), maknae_io::effective_uid());
        assert_eq!(peer_label(false, Audience::People)(&a), Ok(Vec::new()));
        let own = std::fs::read_to_string("/proc/self/attr/current").unwrap_or_default();
        let labelled = peer_label(true, Audience::People)(&a);
        if own.contains(":maknae_launch_user_t:") {
            assert!(labelled.is_ok());
        } else {
            assert!(labelled.is_err(), "{labelled:?}");
        }
        assert_eq!(
            ServeError(io::Error::other("sentinel-845")).to_string(),
            "the runner socket stopped accepting: sentinel-845"
        );
    }
}
