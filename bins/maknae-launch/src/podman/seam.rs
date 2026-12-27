//! The one way the runtime adapter starts Podman or cosign, so its decisions are tested
//! through a recording stand-in and only `exec.rs` spawns.
use maknae_io::program::Program;
use std::ffi::OsString;
use std::fmt;
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, PartialEq, Eq)]
pub struct ExecSpec {
    pub program: Program,
    pub args: Vec<OsString>,
    pub env: Vec<(&'static str, OsString)>,
    pub stdin: Option<PathBuf>,
    /// The cgroup, below the root, the child joins before it execs.
    pub cgroup: Option<String>,
}

/// The environment carries the launch's proxy credential, so only its keys are shown.
impl fmt::Debug for ExecSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.env.iter().map(|(k, _)| *k).collect();
        f.debug_struct("ExecSpec")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("env", &keys)
            .field("stdin", &self.stdin)
            .field("cgroup", &self.cgroup)
            .finish()
    }
}

/// `stderr` is at most the last [`STDERR_TAIL`] bytes the child wrote there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecOutput {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl ExecOutput {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

pub trait ExecChild: Send {
    fn wait(&mut self) -> BoxFuture<'_, io::Result<Option<i32>>>;
    fn kill(&mut self) -> io::Result<()>;
    /// Standard output up to and including its first newline, at most [`MAX_LINE`] bytes;
    /// empty for a child spawned by [`Exec::spawn`].
    fn line(&mut self) -> BoxFuture<'_, io::Result<Vec<u8>>>;
    /// The child's pid while it may still run.
    fn pid(&self) -> Option<u32>;
    /// Standard output and standard error of a child started by [`Exec::spawn`], once.
    fn pipes(&mut self) -> Option<(Pipe, Pipe)>;
}

pub type Pipe = Box<dyn tokio::io::AsyncRead + Send + Unpin>;

pub const MAX_LINE: usize = 64;
/// Past the reported tail, room for a value the cut tore to lie wholly in what is dropped.
pub const STDERR_TAIL: usize =
    maknae_proto::component::REPORT_TEXT_MAX + maknae_io::filter::LONGEST_FORM_MAX;

/// Only [`output_within`] can make one, so every run of [`Exec::output`] is bounded.
///
/// ```compile_fail
/// use maknae_launch::podman::seam::{Exec, ExecSpec};
/// fn unbounded(exec: &dyn Exec, spec: ExecSpec) {
///     let _ = exec.output(spec);
/// }
/// ```
///
/// ```compile_fail
/// let _ = maknae_launch::podman::seam::Limited(());
/// ```
pub struct Limited(());

pub trait Exec: Send + Sync {
    /// Reads standard output and standard error at once, each to its end.
    fn output(&self, spec: ExecSpec, limited: Limited) -> BoxFuture<'_, io::Result<ExecOutput>>;
    /// `output`, with `pass` as the child's descriptor 3.
    fn output_passing(
        &self,
        spec: ExecSpec,
        pass: OwnedFd,
        limited: Limited,
    ) -> BoxFuture<'_, io::Result<ExecOutput>>;
    /// Standard output and standard error are piped, for [`ExecChild::pipes`].
    fn spawn(&self, spec: ExecSpec) -> io::Result<Box<dyn ExecChild>>;
    /// `spawn`, with standard output kept for [`ExecChild::line`].
    fn spawn_reporting(&self, spec: ExecSpec) -> io::Result<Box<dyn ExecChild>>;
    /// `spawn_reporting`, with `stdin` as the child's standard input; `spec.stdin` must be unset.
    fn spawn_reporting_from(
        &self,
        spec: ExecSpec,
        stdin: OwnedFd,
    ) -> io::Result<Box<dyn ExecChild>>;
}

pub const MAX_STDOUT: usize = 1 << 20;

/// Every child `exec` starts joins `cgroup` before it execs.
pub struct Placing {
    pub exec: Arc<dyn Exec>,
    pub cgroup: String,
}

impl Placing {
    fn placed(&self, mut spec: ExecSpec) -> ExecSpec {
        spec.cgroup = Some(self.cgroup.clone());
        spec
    }
}

impl Exec for Placing {
    fn output(&self, spec: ExecSpec, limited: Limited) -> BoxFuture<'_, io::Result<ExecOutput>> {
        self.exec.output(self.placed(spec), limited)
    }

    fn output_passing(
        &self,
        spec: ExecSpec,
        pass: OwnedFd,
        limited: Limited,
    ) -> BoxFuture<'_, io::Result<ExecOutput>> {
        self.exec.output_passing(self.placed(spec), pass, limited)
    }

    fn spawn(&self, spec: ExecSpec) -> io::Result<Box<dyn ExecChild>> {
        self.exec.spawn(self.placed(spec))
    }

    fn spawn_reporting(&self, spec: ExecSpec) -> io::Result<Box<dyn ExecChild>> {
        self.exec.spawn_reporting(self.placed(spec))
    }

    fn spawn_reporting_from(
        &self,
        spec: ExecSpec,
        stdin: OwnedFd,
    ) -> io::Result<Box<dyn ExecChild>> {
        self.exec.spawn_reporting_from(self.placed(spec), stdin)
    }
}

#[derive(Debug)]
pub enum Bounded {
    Io(io::Error),
    TimedOut(Duration),
    TooLarge,
}

impl std::fmt::Display for Bounded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Bounded::Io(e) => e.fmt(f),
            Bounded::TimedOut(limit) => write!(f, "timed out after {}s", limit.as_secs()),
            Bounded::TooLarge => write!(f, "printed more than {MAX_STDOUT} bytes"),
        }
    }
}

/// `exec.output` within `limit`; a run past it is dropped, which kills the child, and one
/// that prints more than [`MAX_STDOUT`] is refused.
pub async fn output_within(
    exec: &dyn Exec,
    spec: ExecSpec,
    limit: Duration,
) -> Result<ExecOutput, Bounded> {
    bounded(limit, exec.output(spec, Limited(()))).await
}

/// [`output_within`], with `pass` as the child's descriptor 3.
pub async fn output_passing_within(
    exec: &dyn Exec,
    spec: ExecSpec,
    pass: OwnedFd,
    limit: Duration,
) -> Result<ExecOutput, Bounded> {
    bounded(limit, exec.output_passing(spec, pass, Limited(()))).await
}

async fn bounded(
    limit: Duration,
    run: BoxFuture<'_, io::Result<ExecOutput>>,
) -> Result<ExecOutput, Bounded> {
    match tokio::time::timeout(limit, run).await {
        Err(_) => Err(Bounded::TimedOut(limit)),
        Ok(Err(e)) if e.kind() == io::ErrorKind::FileTooLarge => Err(Bounded::TooLarge),
        Ok(Err(e)) => Err(Bounded::Io(e)),
        Ok(Ok(out)) if out.stdout.len() > MAX_STDOUT => Err(Bounded::TooLarge),
        Ok(Ok(out)) => Ok(out),
    }
}

/// How a run failed, with the scrubbed tail of what it printed on standard error.
pub fn said(out: Result<ExecOutput, Bounded>) -> Result<(), String> {
    match out {
        Ok(out) => {
            let why = match out.code {
                Some(0) => return Ok(()),
                Some(code) => format!("exited {code}"),
                None => "was killed by a signal".to_owned(),
            };
            Err(with_stderr(why, &out.stderr))
        }
        Err(Bounded::Io(e)) => Err(format!("could not run: {e}")),
        Err(bound) => Err(bound.to_string()),
    }
}

pub fn with_stderr(why: String, stderr: &[u8]) -> String {
    match stderr.trim_ascii_end() {
        [] => why,
        tail => format!(
            "{why}: {}",
            maknae_proto::component::ReportText::from_tail(tail).as_str()
        ),
    }
}

/// The last `REPORT_TEXT_MAX` bytes of `text`, every value `filter` holds redacted over all of
/// it first. A value cut at the head of a text cut to [`STDERR_TAIL`] lies wholly before them.
pub fn screened(filter: &maknae_io::filter::ValueFilter, text: &[u8]) -> String {
    filter.redact_tail(text, maknae_proto::component::REPORT_TEXT_MAX, false)
}

/// The journal line of a launch `maknae-confine` refused with `class`: the tool never ran, so
/// its standard error is confine's own text, screened by `filter` and then cut to its tail.
/// `cut`: the capture lost the text's end.
pub fn confine_refused(
    hex: &str,
    class: &str,
    stderr: &[u8],
    cut: bool,
    filter: &maknae_io::filter::ValueFilter,
) -> String {
    let said = filter.redact_tail(stderr, maknae_proto::component::REPORT_TEXT_MAX, cut);
    with_stderr(
        format!("maknae-launch: launch {hex}: maknae-confine refused to start the tool ({class})"),
        said.as_bytes(),
    )
}

#[cfg(any(test, feature = "test-support"))]
pub use fake::{recorded, RecordingExec, FAKE_PID};

#[cfg(any(test, feature = "test-support"))]
mod fake {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    type Respond = dyn Fn(&ExecSpec) -> io::Result<ExecOutput> + Send + Sync;

    /// Pushes `item`, panicking past [`maknae_io::cgroup::RECORDED_MAX`] entries.
    pub fn recorded<T>(into: &Mutex<Vec<T>>, item: T) {
        let mut into = into.lock().unwrap_or_else(PoisonError::into_inner);
        let max = maknae_io::cgroup::RECORDED_MAX;
        assert!(into.len() < max, "{max} calls recorded: a loop without end");
        into.push(item);
    }

    /// Records every spec and answers each from `respond`; a spawned child exits with the code
    /// `respond` gives it, or only when killed if that is `None`, and a reporting one prints its
    /// stdout, or nothing ever when that is empty. An output run lasts `delay`, and one dropped before then counts as
    /// a kill.
    #[derive(Clone)]
    pub struct RecordingExec {
        calls: Arc<Mutex<Vec<ExecSpec>>>,
        kills: Arc<AtomicUsize>,
        respond: Arc<Respond>,
        delay: Duration,
        stdins: Arc<Mutex<Vec<OwnedFd>>>,
        passes: Arc<Mutex<Vec<(ExecSpec, OwnedFd)>>>,
    }

    struct Running {
        kills: Arc<AtomicUsize>,
        done: bool,
    }

    impl Drop for Running {
        fn drop(&mut self) {
            if !self.done {
                self.kills.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    impl RecordingExec {
        pub fn new(
            respond: impl Fn(&ExecSpec) -> io::Result<ExecOutput> + Send + Sync + 'static,
        ) -> Self {
            Self {
                calls: Arc::default(),
                kills: Arc::default(),
                respond: Arc::new(respond),
                delay: Duration::ZERO,
                stdins: Arc::default(),
                passes: Arc::default(),
            }
        }

        pub fn delayed(self, delay: Duration) -> Self {
            Self { delay, ..self }
        }

        pub fn calls(&self) -> Vec<ExecSpec> {
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        /// The standard inputs `spawn_reporting_from` was given, in order.
        pub fn stdins(&self) -> Vec<OwnedFd> {
            std::mem::take(&mut *self.stdins.lock().unwrap_or_else(PoisonError::into_inner))
        }

        /// Each run `output_passing` was given and the descriptor it passed, in order.
        pub fn passes(&self) -> Vec<(ExecSpec, OwnedFd)> {
            std::mem::take(&mut *self.passes.lock().unwrap_or_else(PoisonError::into_inner))
        }

        pub fn kills(&self) -> usize {
            self.kills.load(Ordering::SeqCst)
        }

        fn answer(&self, spec: ExecSpec) -> io::Result<ExecOutput> {
            let out = (self.respond)(&spec);
            recorded(&self.calls, spec);
            out
        }
    }

    pub const FAKE_PID: u32 = 4545;

    struct FakeChild {
        code: Option<i32>,
        killed: bool,
        kills: Arc<AtomicUsize>,
        stdout: Vec<u8>,
        pipes: Option<(Vec<u8>, Vec<u8>)>,
    }

    impl ExecChild for FakeChild {
        fn wait(&mut self) -> BoxFuture<'_, io::Result<Option<i32>>> {
            Box::pin(async move {
                if let (None, false) = (self.code, self.killed) {
                    std::future::pending::<()>().await;
                }
                Ok(self.code)
            })
        }

        fn kill(&mut self) -> io::Result<()> {
            self.kills.fetch_add(1, Ordering::SeqCst);
            self.code = None;
            self.killed = true;
            Ok(())
        }

        fn line(&mut self) -> BoxFuture<'_, io::Result<Vec<u8>>> {
            Box::pin(async move {
                let Some(first) = self.stdout.split_inclusive(|b| *b == b'\n').next() else {
                    return std::future::pending().await;
                };
                let end = first.len().min(MAX_LINE);
                Ok(self.stdout.drain(..end).collect())
            })
        }

        fn pid(&self) -> Option<u32> {
            (!self.killed).then_some(FAKE_PID)
        }

        fn pipes(&mut self) -> Option<(Pipe, Pipe)> {
            let (stdout, stderr) = self.pipes.take()?;
            Some((
                Box::new(io::Cursor::new(stdout)),
                Box::new(io::Cursor::new(stderr)),
            ))
        }
    }

    impl Exec for RecordingExec {
        fn output(&self, spec: ExecSpec, _: Limited) -> BoxFuture<'_, io::Result<ExecOutput>> {
            Box::pin(async move {
                let mut running = Running {
                    kills: Arc::clone(&self.kills),
                    done: false,
                };
                tokio::time::sleep(self.delay).await;
                running.done = true;
                self.answer(spec)
            })
        }

        fn output_passing(
            &self,
            spec: ExecSpec,
            pass: OwnedFd,
            limited: Limited,
        ) -> BoxFuture<'_, io::Result<ExecOutput>> {
            recorded(&self.passes, (spec.clone(), pass));
            self.output(spec, limited)
        }

        fn spawn(&self, spec: ExecSpec) -> io::Result<Box<dyn ExecChild>> {
            let out = self.answer(spec)?;
            Ok(Box::new(FakeChild {
                code: out.code,
                killed: false,
                kills: Arc::clone(&self.kills),
                stdout: Vec::new(),
                pipes: Some((out.stdout, out.stderr)),
            }))
        }

        fn spawn_reporting(&self, spec: ExecSpec) -> io::Result<Box<dyn ExecChild>> {
            let out = self.answer(spec)?;
            Ok(Box::new(FakeChild {
                code: out.code,
                killed: false,
                kills: Arc::clone(&self.kills),
                stdout: out.stdout,
                pipes: None,
            }))
        }

        fn spawn_reporting_from(
            &self,
            spec: ExecSpec,
            stdin: OwnedFd,
        ) -> io::Result<Box<dyn ExecChild>> {
            if spec.stdin.is_some() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            recorded(&self.stdins, stdin);
            self.spawn_reporting(spec)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_confine_refusal_journals_its_own_text_screened_then_cut_to_its_tail() {
        use maknae_io::credential::{CredentialSlot, LaunchCredentials};
        use maknae_io::{MaknaeSecretBytes, Zeroizing};
        use maknae_proto::component::REPORT_TEXT_MAX;
        let mut credentials = LaunchCredentials::new([8; 16]);
        MaknaeSecretBytes::new(Zeroizing::new(b"sentinel-881-token-value".to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(&mut credentials, CredentialSlot::env_var("T").unwrap())
            .unwrap();
        let filter = credentials.value_filter().unwrap();
        let head = "maknae-launch: launch ab: maknae-confine refused to start the tool (spec)";
        let quoted = b"maknae-confine: cannot exec \"/x\": sentinel-881-token-value\n";
        assert_eq!(
            confine_refused("ab", "spec", quoted, false, &filter),
            format!("{head}: maknae-confine: cannot exec \"/x\": <redacted>")
        );
        assert_eq!(
            confine_refused("ab", "spec", b"why sentinel-881-tok", true, &filter),
            format!("{head}: why <redacted>")
        );
        assert_eq!(confine_refused("ab", "spec", b"", false, &filter), head);
        assert_eq!(
            confine_refused("ab", "missing", b"x\nmaknae-launch: forged\n", false, &filter),
            "maknae-launch: launch ab: maknae-confine refused to start the tool (missing): x\u{fffd}maknae-launch: forged"
        );
        let mut long = "a".repeat(2 * REPORT_TEXT_MAX).into_bytes();
        long.extend_from_slice(b" sentinel-881-tail");
        let line = confine_refused("ab", "spec", &long, false, &filter);
        let said = line.strip_prefix(&format!("{head}: ")).unwrap();
        assert_eq!(said.len(), REPORT_TEXT_MAX, "{line}");
        assert!(said.ends_with(" sentinel-881-tail"), "{line}");
        let mut straddled = "b".repeat(100).into_bytes();
        straddled.extend_from_slice(b"sentinel-881-token-value");
        straddled.extend_from_slice("y".repeat(REPORT_TEXT_MAX - 4).as_bytes());
        let line = confine_refused("ab", "spec", &straddled, false, &filter);
        let said = line.strip_prefix(&format!("{head}: ")).unwrap();
        assert_eq!(said, format!("ted>{}", "y".repeat(REPORT_TEXT_MAX - 4)));
    }

    #[test]
    fn a_record_holds_up_to_its_bound_and_panics_past_it() {
        let max = maknae_io::cgroup::RECORDED_MAX;
        let record = std::sync::Mutex::new(Vec::new());
        for n in 0..max {
            recorded(&record, n);
        }
        assert_eq!(record.lock().unwrap().len(), max);
        let past = std::panic::catch_unwind(|| recorded(&record, max)).unwrap_err();
        let why = past.downcast_ref::<String>().unwrap();
        assert!(why.contains("a loop without end"), "{why}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[should_panic(expected = "a loop without end")]
    fn the_exec_and_proc_fakes_record_through_the_bound() {
        use crate::podman::target::{Proc, RecordingProc};
        let exec = RecordingExec::new(|_| Err(io::ErrorKind::NotFound.into()));
        let proc = RecordingProc::default();
        for _ in 0..maknae_io::cgroup::RECORDED_MAX {
            let _ = exec.spawn(spec("inspect"));
            let _ = proc.pause_alive(std::path::Path::new("/run/pause.pid"));
        }
        assert_eq!(exec.calls().len(), proc.pause_checked().len());
        let _ = proc.pause_alive(std::path::Path::new("/run/pause.pid"));
    }

    fn spec(arg: &str) -> ExecSpec {
        ExecSpec {
            program: Program::Podman,
            args: vec![arg.into()],
            env: vec![("PATH", "/usr/bin".into())],
            stdin: None,
            cgroup: None,
        }
    }

    #[test]
    fn what_a_run_said_carries_its_stderr_tail() {
        let out = |code, stderr: &[u8]| {
            Ok(ExecOutput {
                code,
                stdout: b"sentinel-848-stdout".to_vec(),
                stderr: stderr.to_vec(),
            })
        };
        assert_eq!(said(out(Some(0), b"Warning: sentinel-848-ok\n")), Ok(()));
        assert_eq!(said(out(Some(2), b"")), Err("exited 2".to_owned()));
        assert_eq!(
            said(out(Some(2), b"Error: sentinel-848-rm\n")),
            Err("exited 2: Error: sentinel-848-rm".to_owned())
        );
        assert_eq!(
            said(out(None, b"Error: \x1b[31msentinel-848-killed\n\n")),
            Err("was killed by a signal: Error: \u{fffd}[31msentinel-848-killed".to_owned())
        );
        let mut long = vec![b'x'; 2000];
        long.extend_from_slice(b"sentinel-848-tail");
        let Err(why) = said(out(Some(1), &long)) else {
            panic!("a failure")
        };
        assert!(why.ends_with("sentinel-848-tail"), "{why}");
        assert_eq!(
            why.len(),
            "exited 1: ".len() + maknae_proto::component::REPORT_TEXT_MAX
        );
        assert_eq!(
            said(Err(Bounded::TimedOut(Duration::from_secs(30)))),
            Err(Bounded::TimedOut(Duration::from_secs(30)).to_string())
        );
        assert_eq!(
            Bounded::Io(io::Error::other("sentinel-848-io")).to_string(),
            "sentinel-848-io"
        );
    }

    #[tokio::test]
    async fn a_spawned_child_hands_over_its_pipes_once_and_a_reporting_one_has_none() {
        use tokio::io::AsyncReadExt;
        let exec = RecordingExec::new(|_| {
            Ok(ExecOutput {
                code: Some(0),
                stdout: b"sentinel-848-out".to_vec(),
                stderr: b"sentinel-848-err".to_vec(),
            })
        });
        let mut child = exec.spawn(spec("pull")).unwrap();
        let (mut out, mut err) = child.pipes().expect("a spawned child's pipes");
        let (mut o, mut e) = (Vec::new(), Vec::new());
        out.read_to_end(&mut o).await.unwrap();
        err.read_to_end(&mut e).await.unwrap();
        assert_eq!(
            (o, e),
            (b"sentinel-848-out".to_vec(), b"sentinel-848-err".to_vec())
        );
        assert!(child.pipes().is_none());
        assert!(exec.spawn_reporting(spec("run")).unwrap().pipes().is_none());
    }

    #[test]
    fn debug_names_the_environment_keys_and_never_a_value() {
        let mut s = spec("pull");
        s.env.push((
            "HTTPS_PROXY",
            "http://maknae:sentinel-808-identity@127.0.0.1:9797".into(),
        ));
        let shown = format!("{s:?} {s:#?}");
        assert!(!shown.contains("sentinel-808-identity"), "{shown}");
        assert!(!shown.contains("/usr/bin"), "{shown}");
        assert!(
            shown.contains("HTTPS_PROXY") && shown.contains("PATH"),
            "{shown}"
        );
        assert!(
            shown.contains("\"pull\"") && shown.contains("Podman"),
            "{shown}"
        );
    }

    #[test]
    fn a_child_spawned_from_a_given_stdin_keeps_it_and_reports_its_pid_until_killed() {
        let exec = RecordingExec::new(|_| {
            Ok(ExecOutput {
                code: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        });
        let (given, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        use std::os::fd::AsRawFd;
        let given = OwnedFd::from(given);
        let want = given.as_raw_fd();
        let mut child = exec.spawn_reporting_from(spec("relay"), given).unwrap();
        assert_eq!(child.pid(), Some(FAKE_PID));
        let kept = exec.stdins();
        assert_eq!(
            kept.iter().map(AsRawFd::as_raw_fd).collect::<Vec<_>>(),
            [want]
        );
        child.kill().unwrap();
        assert_eq!(child.pid(), None);
        let mut piped = spec("relay");
        piped.stdin = Some("/dev/null".into());
        let (other, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(exec.spawn_reporting_from(piped, other.into()).is_err());
        assert!(exec.stdins().is_empty());
    }

    #[tokio::test]
    async fn placing_names_its_cgroup_on_every_spawn_and_run() {
        let exec = Arc::new(RecordingExec::new(|_| Ok(ExecOutput::default())));
        let placing = Placing {
            exec: Arc::clone(&exec) as Arc<dyn Exec>,
            cgroup: "sentinel-845/podman".into(),
        };
        placing.output(spec("output"), Limited(())).await.unwrap();
        let (_read, write) = std::io::pipe().unwrap();
        let passed = std::os::fd::AsRawFd::as_raw_fd(&write);
        placing
            .output_passing(spec("passing"), write.into(), Limited(()))
            .await
            .unwrap();
        placing.spawn(spec("spawn")).unwrap();
        placing.spawn_reporting(spec("reporting")).unwrap();
        let (given, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        placing
            .spawn_reporting_from(spec("from"), given.into())
            .unwrap();
        let seen: Vec<_> = exec
            .calls()
            .into_iter()
            .map(|s| (s.args[0].to_string_lossy().into_owned(), s.cgroup))
            .collect();
        let placed = Some("sentinel-845/podman".to_owned());
        assert_eq!(
            seen,
            ["output", "passing", "spawn", "reporting", "from"]
                .map(|a| (a.to_owned(), placed.clone()))
        );
        let passes: Vec<_> = exec
            .passes()
            .into_iter()
            .map(|(s, fd)| (s.cgroup, std::os::fd::AsRawFd::as_raw_fd(&fd)))
            .collect();
        assert_eq!(passes, [(placed, passed)]);
    }

    #[tokio::test]
    async fn the_recording_exec_records_and_answers() {
        let exec = RecordingExec::new(|s| match s.args[0].to_str() {
            Some("ok") => Ok(ExecOutput {
                code: Some(0),
                stdout: b"sentinel-807".to_vec(),
                stderr: Vec::new(),
            }),
            Some("seven") => Ok(ExecOutput {
                code: Some(7),
                stdout: Vec::new(),
                stderr: Vec::new(),
            }),
            _ => Err(io::Error::from(io::ErrorKind::NotFound)),
        });
        let ok = exec.output(spec("ok"), Limited(())).await.unwrap();
        assert!(ok.success());
        assert_eq!(ok.stdout, b"sentinel-807");
        assert!(!exec
            .output(spec("seven"), Limited(()))
            .await
            .unwrap()
            .success());
        assert!(!ExecOutput::default().success());
        assert_eq!(
            exec.output(spec("gone"), Limited(()))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let mut child = exec.spawn(spec("seven")).unwrap();
        assert_eq!(child.wait().await.unwrap(), Some(7));
        assert_eq!(exec.kills(), 0);
        child.kill().unwrap();
        assert_eq!(child.wait().await.unwrap(), None);
        assert_eq!(exec.kills(), 1);
        assert!(exec.spawn(spec("gone")).is_err());
        let mut reporting = exec.spawn_reporting(spec("ok")).unwrap();
        assert_eq!(reporting.line().await.unwrap(), b"sentinel-807");
        assert!(exec.spawn_reporting(spec("gone")).is_err());
        let args: Vec<_> = exec
            .calls()
            .into_iter()
            .map(|s| s.args[0].clone())
            .collect();
        assert_eq!(args, ["ok", "seven", "gone", "seven", "gone", "ok", "gone"]);
        assert_eq!(exec.calls()[0], spec("ok"));
    }

    fn printing(bytes: usize) -> RecordingExec {
        RecordingExec::new(move |_| {
            Ok(ExecOutput {
                code: Some(0),
                stdout: vec![b'x'; bytes],
                stderr: Vec::new(),
            })
        })
    }

    #[tokio::test]
    async fn a_bounded_run_is_killed_at_its_limit_and_its_output_is_capped() {
        let limit = Duration::from_millis(20);
        let ok = output_within(&printing(MAX_STDOUT), spec("ok"), limit)
            .await
            .unwrap();
        assert_eq!(ok.stdout.len(), MAX_STDOUT);

        let slow = printing(1).delayed(Duration::from_secs(30));
        let late = output_within(&slow, spec("slow"), limit).await.unwrap_err();
        assert!(
            matches!(late, Bounded::TimedOut(d) if d == limit),
            "{late:?}"
        );
        assert_eq!(slow.kills(), 1);
        assert!(slow.calls().is_empty());
        assert_eq!(
            Bounded::TimedOut(Duration::from_secs(30)).to_string(),
            "timed out after 30s"
        );

        let on_time = printing(1).delayed(Duration::from_millis(1));
        output_within(&on_time, spec("ok"), Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(on_time.kills(), 0);

        let large = output_within(&printing(MAX_STDOUT + 1), spec("big"), limit).await;
        assert!(matches!(large, Err(Bounded::TooLarge)), "{large:?}");
        let refused = RecordingExec::new(|_| Err(io::Error::from(io::ErrorKind::FileTooLarge)));
        let large = output_within(&refused, spec("big"), limit).await;
        assert!(matches!(large, Err(Bounded::TooLarge)), "{large:?}");
        assert_eq!(
            Bounded::TooLarge.to_string(),
            format!("printed more than {MAX_STDOUT} bytes")
        );
        let gone = RecordingExec::new(|_| Err(io::Error::from(io::ErrorKind::NotFound)));
        let gone = output_within(&gone, spec("gone"), limit).await;
        assert!(matches!(gone, Err(Bounded::Io(e)) if e.kind() == io::ErrorKind::NotFound));
    }
}
