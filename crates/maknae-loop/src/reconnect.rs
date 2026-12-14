//! A front end's launcher that outlives its helper (#809): a person's helper exits when idle
//! or restarts, so each launch first reconnects if the control connection is gone.
use crate::helper::HelperLauncher;
use crate::launch::{LaunchError, LaunchInputs, Launched, Launcher};
use maknae_io::credential::LaunchCredentials;
use maknae_io::program::Program;
use maknae_io::{IoError, IoKind};
use maknae_proto::{TaskId, WireObligation};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

pub use maknae_launch_gate::{agent_helper_socket, person_helper_socket};

/// How long a reconnect waits for a helper it has just started to listen.
pub const HELPER_START_WAIT: Duration = Duration::from_secs(10);
/// How long after a start that was refused, or whose helper never answered, no start is tried
/// again.
pub const START_BACKOFF: Duration = Duration::from_secs(60);
const CONNECT_POLL: Duration = Duration::from_millis(100);
const PROBE_EVERY: Duration = Duration::from_millis(500);

/// Asks for the helper to be started; `true` once the start is queued. Readiness is the
/// connect's to find.
pub trait StartHelper: Send + Sync + 'static {
    fn start(&self) -> bool;

    /// Whether a queued start has already failed, so the wait for it can end.
    fn failed(&self) -> bool {
        false
    }

    /// A start was queued and no helper answered within [`HELPER_START_WAIT`].
    fn unanswered(&self) {}
}

/// A front end that never starts its helper.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoStart;

impl StartHelper for NoStart {
    fn start(&self) -> bool {
        false
    }
}

impl<S: StartHelper> StartHelper for Option<S> {
    fn start(&self) -> bool {
        self.as_ref().is_some_and(S::start)
    }

    fn failed(&self) -> bool {
        self.as_ref().is_some_and(S::failed)
    }

    fn unanswered(&self) {
        if let Some(s) = self {
            s.unanswered();
        }
    }
}

/// Starts the helper by running `program` with `args`; a zero exit is a start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandStart {
    pub program: Program,
    pub args: Vec<String>,
}

impl StartHelper for CommandStart {
    fn start(&self) -> bool {
        maknae_io::program::command(self.program)
            .args(&self.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

/// A [`HelperLauncher`] that is replaced, before a launch, once its control connection is gone.
/// A launch in flight when the helper dies is still `Lost`.
pub struct ReconnectingLauncher<S: StartHelper> {
    socket: PathBuf,
    from: PathBuf,
    start: Arc<S>,
    held: Option<HelperLauncher>,
    backoff_from: Option<Instant>,
}

impl<S: StartHelper> ReconnectingLauncher<S> {
    /// Connects at the first launch.
    pub fn unconnected(socket: PathBuf, start: S) -> Self {
        ReconnectingLauncher {
            socket,
            from: PathBuf::from("/"),
            start: Arc::new(start),
            held: None,
            backoff_from: None,
        }
    }

    pub fn socket(&self) -> &std::path::Path {
        &self.socket
    }

    /// A socket that is gone is no helper; one in a directory another uid may write is refused.
    async fn connect(&self) -> Result<HelperLauncher, LaunchError> {
        match maknae_io::owned_socket_from(&self.from, &self.socket, maknae_io::effective_uid()) {
            Ok(()) => HelperLauncher::connect(&self.socket).await,
            Err(IoError::Io {
                kind: IoKind::NotFound,
                ..
            }) => Err(LaunchError::NoHelper),
            Err(_) => Err(LaunchError::Refused),
        }
    }

    /// A helper that does not listen is started at most once per [`START_BACKOFF`], and only
    /// when `may_start`; one that answers, even with a refusal, is running.
    async fn reconnect(&mut self, may_start: bool) -> Result<(), LaunchError> {
        self.held = None;
        let first = match self.connect().await {
            Ok(held) => {
                self.held = Some(held);
                return Ok(());
            }
            Err(e) => e,
        };
        let backing_off = self
            .backoff_from
            .is_some_and(|at| at.elapsed() < START_BACKOFF);
        if !may_start || first != LaunchError::NoHelper || backing_off {
            return Err(first);
        }
        let start = Arc::clone(&self.start);
        let started = tokio::task::spawn_blocking(move || start.start())
            .await
            .unwrap_or(false);
        if !started {
            self.backoff_from = Some(Instant::now());
            return Err(first);
        }
        let deadline = Instant::now() + HELPER_START_WAIT;
        let mut next_probe = Instant::now();
        let mut last = LaunchError::NoHelper;
        let outcome = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, self.connect()).await {
                Ok(Ok(held)) => {
                    self.held = Some(held);
                    return Ok(());
                }
                Ok(Err(e)) if Instant::now() < deadline => {
                    last = e;
                    tokio::time::sleep(CONNECT_POLL).await;
                    if Instant::now() < next_probe {
                        continue;
                    }
                    next_probe = Instant::now() + PROBE_EVERY;
                    let start = Arc::clone(&self.start);
                    let failed = tokio::task::spawn_blocking(move || start.failed())
                        .await
                        .unwrap_or(false);
                    if failed {
                        break LaunchError::NoHelper;
                    }
                }
                Ok(Err(e)) => break e,
                Err(_) => break last,
            }
        };
        self.backoff_from = Some(Instant::now());
        if outcome == LaunchError::NoHelper {
            self.start.unanswered();
        }
        Err(outcome)
    }

    fn lost(&self) -> bool {
        self.held.as_ref().is_none_or(HelperLauncher::control_lost)
    }
}

impl<S: StartHelper> Launcher for ReconnectingLauncher<S> {
    async fn launch(
        &mut self,
        signed: WireObligation,
        credentials: LaunchCredentials,
        inputs: LaunchInputs,
        workspace: Option<OwnedFd>,
    ) -> Result<Launched, LaunchError> {
        if self.lost() {
            self.reconnect(true).await?;
        }
        let Some(held) = self.held.as_mut() else {
            return Err(LaunchError::NoHelper);
        };
        held.launch(signed, credentials, inputs, workspace).await
    }

    async fn stop_task(&mut self, task: TaskId) {
        if self.lost() {
            let _ = self.reconnect(false).await;
        }
        if let Some(held) = self.held.as_mut() {
            held.stop_task(task).await;
        }
    }

    async fn stop_all(&mut self) {
        if let Some(held) = self.held.as_mut() {
            held.stop_all().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::{read_async, write_async};
    use maknae_io::credential::LaunchCredentials;
    use maknae_proto::launch_wire::{
        decode_frame, frame_len, ControlDown, ControlUp, LaunchDown, LaunchOpen,
    };
    use maknae_proto::{InvocationId, LauncherId, TaskId, WireAttr, WireObligation};
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;
    use tokio::net::{UnixListener, UnixStream};

    #[derive(Default)]
    struct Seen {
        hellos: Vec<LauncherId>,
        launches: Vec<LauncherId>,
        ups: usize,
    }

    /// How a scripted helper answers `Hello`: `Ready` and every stop `Done`, `Ready` then a closed
    /// control stream, `Refused`, or nothing at all. Every launch is accepted.
    #[derive(Clone, Copy)]
    enum Mode {
        Serve,
        Close,
        Refuse,
        Silent,
    }

    struct Scripted {
        seen: Arc<Mutex<Seen>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Scripted {
        fn seen<R>(&self, f: impl FnOnce(&Seen) -> R) -> R {
            f(&self.seen.lock().unwrap())
        }
    }

    impl Drop for Scripted {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn scripted(socket: &Path, mode: Mode) -> Scripted {
        maknae_crypto::init().unwrap();
        let listener = UnixListener::bind(socket).unwrap();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let shared = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(answer(stream, mode, Arc::clone(&shared)));
            }
        });
        Scripted { seen, task }
    }

    async fn answer(mut stream: UnixStream, mode: Mode, seen: Arc<Mutex<Seen>>) {
        let mut prefix = [0u8; 4];
        if stream.read_exact(&mut prefix).await.is_err() {
            return;
        }
        let mut frame = prefix.to_vec();
        frame.resize(4 + frame_len::<ControlUp>(prefix).unwrap(), 0);
        stream.read_exact(&mut frame[4..]).await.unwrap();
        if let Ok(open) = decode_frame::<LaunchOpen>(&frame) {
            seen.lock().unwrap().launches.push(open.launcher);
            let _ = write_async(&mut stream, &LaunchDown::Accepted).await;
            return;
        }
        let Ok(ControlUp::Hello { launcher }) = decode_frame::<ControlUp>(&frame) else {
            return;
        };
        seen.lock().unwrap().hellos.push(launcher);
        match mode {
            Mode::Serve => {}
            Mode::Close => {
                write_async(&mut stream, &ControlDown::Ready).await.unwrap();
                return;
            }
            Mode::Refuse => {
                write_async(&mut stream, &ControlDown::Refused)
                    .await
                    .unwrap();
                return;
            }
            Mode::Silent => {
                std::future::pending::<()>().await;
            }
        }
        write_async(&mut stream, &ControlDown::Ready).await.unwrap();
        while read_async::<ControlUp>(&mut stream).await.is_ok() {
            seen.lock().unwrap().ups += 1;
            if write_async(&mut stream, &ControlDown::Done).await.is_err() {
                break;
            }
        }
    }

    fn unconnected<S: StartHelper>(socket: PathBuf, start: S) -> ReconnectingLauncher<S> {
        let from = socket.parent().unwrap().to_path_buf();
        ReconnectingLauncher {
            from,
            ..ReconnectingLauncher::unconnected(socket, start)
        }
    }

    async fn open<S: StartHelper>(socket: PathBuf, start: S) -> ReconnectingLauncher<S> {
        let mut l = unconnected(socket, start);
        let _ = tokio::time::timeout(HELPER_START_WAIT * 4, l.reconnect(true))
            .await
            .expect("the wait ends");
        l
    }

    fn signed(id: u8) -> WireObligation {
        WireObligation {
            id: "tool.launch".into(),
            params: BTreeMap::from([(
                "invocation.id".to_string(),
                WireAttr::Str(InvocationId([id; 16]).to_hex()),
            )]),
            signature: None,
        }
    }

    async fn launch<S: StartHelper>(
        l: &mut ReconnectingLauncher<S>,
        id: u8,
    ) -> Result<Launched, LaunchError> {
        l.launch(
            signed(id),
            LaunchCredentials::new([id; 16]),
            LaunchInputs::default(),
            None,
        )
        .await
    }

    async fn until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !cond() {
            assert!(std::time::Instant::now() < deadline, "never: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn bounded<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(2), f)
            .await
            .expect("answered promptly")
    }

    fn place() -> (tempfile::TempDir, PathBuf) {
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let socket = dir.path().join("launch.sock");
        (dir, socket)
    }

    /// Counts its calls; when `binds` is set, a start binds a scripted helper on the socket,
    /// after `delay`.
    #[derive(Clone)]
    struct Starts {
        answer: bool,
        fails: bool,
        calls: Arc<AtomicUsize>,
        probes: Arc<AtomicUsize>,
        unanswered: Arc<AtomicUsize>,
        binds: Option<(tokio::runtime::Handle, PathBuf, Duration, Mode)>,
        helpers: Arc<Mutex<Vec<Scripted>>>,
    }

    impl Starts {
        fn answering(answer: bool) -> Starts {
            Starts {
                answer,
                fails: false,
                calls: Arc::default(),
                probes: Arc::default(),
                unanswered: Arc::default(),
                binds: None,
                helpers: Arc::default(),
            }
        }

        fn binding(socket: &Path, delay: Duration) -> Starts {
            Starts::binding_as(socket, delay, Mode::Serve)
        }

        fn binding_as(socket: &Path, delay: Duration, mode: Mode) -> Starts {
            Starts {
                binds: Some((
                    tokio::runtime::Handle::current(),
                    socket.to_path_buf(),
                    delay,
                    mode,
                )),
                ..Starts::answering(true)
            }
        }

        fn failing() -> Starts {
            Starts {
                fails: true,
                ..Starts::answering(true)
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn unanswered(&self) -> usize {
            self.unanswered.load(Ordering::SeqCst)
        }
    }

    impl StartHelper for Starts {
        fn start(&self) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some((handle, socket, delay, mode)) = self.binds.clone() {
                let helpers = Arc::clone(&self.helpers);
                handle.spawn(async move {
                    tokio::time::sleep(delay).await;
                    helpers.lock().unwrap().push(scripted(&socket, mode));
                });
            }
            self.answer
        }

        fn failed(&self) -> bool {
            self.probes.fetch_add(1, Ordering::SeqCst);
            self.fails
        }

        fn unanswered(&self) {
            self.unanswered.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_unit_ends_the_wait_early_and_says_so_once() {
        let (_dir, socket) = place();
        let starts = Starts::failing();
        let at = tokio::time::Instant::now();
        let mut l = tokio::time::timeout(HELPER_START_WAIT * 2, open(socket, starts.clone()))
            .await
            .expect("the wait ends");
        assert!(l.held.is_none());
        assert_eq!(at.elapsed(), CONNECT_POLL);
        assert_eq!(starts.calls(), 1);
        assert_eq!(starts.unanswered(), 1);
        assert_eq!(launch(&mut l, 1).await.unwrap_err(), LaunchError::NoHelper);
        assert_eq!(starts.calls(), 1);
        assert_eq!(starts.unanswered(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_failure_probe_runs_at_most_every_probe_interval() {
        let (_dir, socket) = place();
        let starts = Starts::answering(true);
        let l = open(socket, starts.clone()).await;
        assert!(l.held.is_none());
        let probes = starts.probes.load(Ordering::SeqCst);
        let most = HELPER_START_WAIT.as_millis() / PROBE_EVERY.as_millis();
        assert_eq!(probes as u128, most);
    }

    #[tokio::test(start_paused = true)]
    async fn a_helper_that_refuses_until_the_deadline_is_its_refusal_not_unanswered() {
        let (_dir, socket) = place();
        let starts = Starts::binding_as(&socket, Duration::ZERO, Mode::Refuse);
        let mut l = unconnected(socket, starts.clone());
        let got = tokio::time::timeout(HELPER_START_WAIT * 2, l.reconnect(true))
            .await
            .expect("the wait ends");
        assert_eq!(got.unwrap_err(), LaunchError::Refused);
        assert_eq!(starts.calls(), 1);
        assert_eq!(starts.unanswered(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_unit_still_starting_is_not_read_as_failed() {
        let (_dir, socket) = place();
        let starts = Starts::binding(&socket, Duration::from_millis(350));
        let mut l = open(socket, starts.clone()).await;
        assert!(l.held.is_some());
        assert!(starts.probes.load(Ordering::SeqCst) >= 1);
        assert_eq!(starts.unanswered(), 0);
        assert!(launch(&mut l, 1).await.is_ok());
    }

    #[tokio::test]
    async fn a_restarted_helper_is_reconnected_before_the_next_launch() {
        let (_dir, socket) = place();
        let a = scripted(&socket, Mode::Close);
        let mut l = open(socket.clone(), NoStart).await;
        until("helper A's control stream reads as lost", || {
            l.held.as_ref().is_some_and(HelperLauncher::control_lost)
        })
        .await;
        let first = a.seen(|s| s.hellos.clone());
        assert_eq!(first.len(), 1);
        drop(a);
        std::fs::remove_file(&socket).unwrap();
        let b = scripted(&socket, Mode::Serve);
        assert!(launch(&mut l, 1).await.is_ok());
        b.seen(|s| {
            assert_eq!(s.hellos.len(), 1);
            assert_eq!(s.launches, s.hellos);
            assert_ne!(s.launches[0], first[0]);
        });
    }

    #[tokio::test]
    async fn a_socket_whose_directory_others_may_write_is_refused_and_never_started() {
        let (dir, socket) = place();
        let h = scripted(&socket, Mode::Serve);
        let mode = |m: u32| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(0o770);
        let starts = Starts::answering(true);
        let mut l = unconnected(socket.clone(), starts.clone());
        assert_eq!(
            bounded(launch(&mut l, 1)).await.unwrap_err(),
            LaunchError::Refused
        );
        assert_eq!(starts.calls(), 0);
        h.seen(|s| assert!(s.hellos.is_empty()));
        mode(0o700);
        assert!(bounded(launch(&mut l, 2)).await.is_ok());
        h.seen(|s| assert_eq!(s.hellos.len(), 1));
    }

    #[test]
    fn a_front_end_trusts_its_helper_socket_from_the_root_down() {
        let l = ReconnectingLauncher::unconnected(PathBuf::from("/run/x/launch.sock"), NoStart);
        assert_eq!(l.from, Path::new("/"));
        assert_eq!(l.socket(), Path::new("/run/x/launch.sock"));
    }

    #[tokio::test]
    async fn a_live_helper_is_not_reconnected() {
        let (_dir, socket) = place();
        let h = scripted(&socket, Mode::Serve);
        let mut l = open(socket, NoStart).await;
        assert!(launch(&mut l, 1).await.is_ok());
        assert!(launch(&mut l, 2).await.is_ok());
        h.seen(|s| {
            assert_eq!(s.hellos.len(), 1);
            assert_eq!(s.launches, [s.hellos[0], s.hellos[0]]);
        });
    }

    #[tokio::test]
    async fn stops_reach_the_held_launcher() {
        let (_dir, socket) = place();
        let h = scripted(&socket, Mode::Serve);
        let mut l = open(socket, NoStart).await;
        l.stop_task(TaskId([1; 16])).await;
        l.stop_all().await;
        h.seen(|s| assert_eq!(s.ups, 2));
        let (_dir, nowhere) = place();
        let mut unconnected = bounded(open(nowhere, NoStart)).await;
        unconnected.stop_task(TaskId([1; 16])).await;
        unconnected.stop_all().await;
    }

    #[tokio::test]
    async fn no_socket_starts_the_helper_once_and_connects() {
        let (_dir, socket) = place();
        let starts = Starts::binding(&socket, Duration::ZERO);
        let mut l = open(socket.clone(), starts.clone()).await;
        assert!(l.held.is_some());
        assert_eq!(starts.calls(), 1);
        assert_eq!(starts.unanswered(), 0);
        assert!(launch(&mut l, 1).await.is_ok());
        assert_eq!(starts.calls(), 1);

        let (_dir, socket) = place();
        let refusing = Starts::answering(false);
        let mut l = bounded(open(socket, refusing.clone())).await;
        assert!(l.held.is_none());
        assert_eq!(refusing.calls(), 1);
        assert_eq!(refusing.unanswered(), 0);
        assert_eq!(
            bounded(launch(&mut l, 1)).await.unwrap_err(),
            LaunchError::NoHelper
        );
        assert_eq!(
            bounded(launch(&mut l, 2)).await.unwrap_err(),
            LaunchError::NoHelper
        );
        assert_eq!(refusing.calls(), 1);
    }

    #[tokio::test]
    async fn a_started_helper_is_polled_for_until_it_listens() {
        let (_dir, socket) = place();
        let starts = Starts::binding(&socket, Duration::from_millis(350));
        let at = std::time::Instant::now();
        let mut l = open(socket, starts.clone()).await;
        assert!(l.held.is_some());
        assert!(
            at.elapsed() >= Duration::from_millis(350),
            "{:?}",
            at.elapsed()
        );
        assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
        assert!(launch(&mut l, 1).await.is_ok());
        assert_eq!(starts.calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_started_helper_that_never_listens_is_waited_for_helper_start_wait() {
        let (_dir, socket) = place();
        let starts = Starts::answering(true);
        let at = tokio::time::Instant::now();
        let mut l = tokio::time::timeout(HELPER_START_WAIT * 2, open(socket, starts.clone()))
            .await
            .expect("the wait ends");
        assert!(l.held.is_none());
        assert_eq!(at.elapsed(), HELPER_START_WAIT);
        assert_eq!(starts.calls(), 1);
        assert_eq!(starts.unanswered(), 1);
        let at = tokio::time::Instant::now();
        let got = tokio::time::timeout(HELPER_START_WAIT * 2, launch(&mut l, 1))
            .await
            .expect("the wait ends");
        assert_eq!(got.unwrap_err(), LaunchError::NoHelper);
        assert_eq!(at.elapsed(), Duration::ZERO);
        assert_eq!(starts.calls(), 1);
        tokio::time::advance(START_BACKOFF).await;
        let got = tokio::time::timeout(HELPER_START_WAIT * 2, launch(&mut l, 2))
            .await
            .expect("the wait ends");
        assert_eq!(got.unwrap_err(), LaunchError::NoHelper);
        assert_eq!(starts.calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_a_started_helper_is_bounded_when_it_never_says_ready() {
        let (_dir, socket) = place();
        let starts = Starts::binding_as(&socket, Duration::from_millis(9_550), Mode::Silent);
        let at = tokio::time::Instant::now();
        let l = tokio::time::timeout(HELPER_START_WAIT * 4, open(socket, starts.clone()))
            .await
            .expect("the wait ends");
        assert!(l.held.is_none());
        assert!(at.elapsed() <= HELPER_START_WAIT, "{:?}", at.elapsed());
        assert_eq!(starts.calls(), 1);
        assert_eq!(starts.unanswered(), 1);
    }

    #[tokio::test]
    async fn a_helper_that_refuses_hello_is_running_and_is_not_started() {
        let (_dir, socket) = place();
        let h = scripted(&socket, Mode::Refuse);
        let starts = Starts::answering(true);
        let mut l = bounded(open(socket, starts.clone())).await;
        assert!(l.held.is_none());
        assert_eq!(
            bounded(launch(&mut l, 1)).await.unwrap_err(),
            LaunchError::Refused
        );
        assert_eq!(starts.calls(), 0);
        h.seen(|s| assert_eq!(s.hellos.len(), 2));
    }

    #[tokio::test]
    async fn a_stop_for_a_task_reaches_a_restarted_helper_without_starting_one() {
        let (_dir, socket) = place();
        let a = scripted(&socket, Mode::Close);
        let starts = Starts::answering(true);
        let mut l = open(socket.clone(), starts.clone()).await;
        until("helper A's control stream reads as lost", || {
            l.held.as_ref().is_some_and(HelperLauncher::control_lost)
        })
        .await;
        drop(a);
        std::fs::remove_file(&socket).unwrap();
        let b = scripted(&socket, Mode::Serve);
        bounded(l.stop_task(TaskId([4; 16]))).await;
        b.seen(|s| {
            assert_eq!(s.hellos.len(), 1);
            assert_eq!(s.ups, 1);
        });
        drop(b);
        std::fs::remove_file(&socket).unwrap();
        let (_dir, nowhere) = place();
        let mut unconnected = unconnected(nowhere, starts.clone());
        bounded(unconnected.stop_task(TaskId([4; 16]))).await;
        bounded(unconnected.stop_all()).await;
        assert_eq!(starts.calls(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_start_is_not_tried_again_inside_start_backoff() {
        let (_dir, socket) = place();
        let refusing = Starts::answering(false);
        let mut l = open(socket, refusing.clone()).await;
        assert_eq!(refusing.calls(), 1);
        tokio::time::advance(START_BACKOFF - Duration::from_millis(1)).await;
        assert_eq!(launch(&mut l, 1).await.unwrap_err(), LaunchError::NoHelper);
        assert_eq!(refusing.calls(), 1);
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(launch(&mut l, 2).await.unwrap_err(), LaunchError::NoHelper);
        assert_eq!(refusing.calls(), 2);
    }

    #[tokio::test]
    async fn an_unconnected_launcher_connects_at_its_first_launch() {
        let (_dir, socket) = place();
        let h = scripted(&socket, Mode::Serve);
        let mut l = unconnected(socket, NoStart);
        assert!(l.held.is_none());
        h.seen(|s| assert!(s.hellos.is_empty()));
        assert!(launch(&mut l, 1).await.is_ok());
        h.seen(|s| assert_eq!(s.launches, s.hellos));
    }

    #[tokio::test]
    async fn an_agent_never_starts_its_helper() {
        let (_dir, socket) = place();
        let mut l = bounded(open(socket, NoStart)).await;
        assert_eq!(
            bounded(launch(&mut l, 1)).await.unwrap_err(),
            LaunchError::NoHelper
        );
        assert!(!NoStart.start());
    }

    #[test]
    fn a_command_start_is_its_commands_zero_exit() {
        let ls = |arg: &str| CommandStart {
            program: Program::Ls,
            args: vec![arg.to_string()],
        };
        assert!(ls("/").start());
        assert!(!ls("/nonexistent-sentinel-809").start());
    }

    #[test]
    fn an_absent_start_never_starts() {
        assert!(!None::<Starts>.start());
        assert!(!None::<Starts>.failed());
        None::<Starts>.unanswered();
        let present = Starts::answering(true);
        assert!(Some(present.clone()).start());
        assert_eq!(present.calls(), 1);
        assert!(!Some(present.clone()).failed());
        assert!(Some(Starts::failing()).failed());
        Some(present.clone()).unanswered();
        assert_eq!(present.unanswered(), 1);
        assert!(!Some(Starts::answering(false)).start());
        assert!(!NoStart.failed());
        NoStart.unanswered();
    }
}
