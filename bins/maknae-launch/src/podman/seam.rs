//! The one way the runtime adapter starts Podman or cosign, so its decisions are tested
//! through a recording stand-in and only `exec.rs` spawns.
use maknae_io::program::Program;
use std::ffi::OsString;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecSpec {
    pub program: Program,
    pub args: Vec<OsString>,
    pub env: Vec<(&'static str, OsString)>,
    pub stdin: Option<PathBuf>,
}

/// A finished run: its exit code (`None` when a signal ended it) and its standard output.
/// Standard error is never kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecOutput {
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
}

impl ExecOutput {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

pub trait ExecChild: Send {
    fn wait(&mut self) -> BoxFuture<'_, io::Result<Option<i32>>>;
    fn kill(&mut self) -> io::Result<()>;
}

pub trait Exec: Send + Sync {
    fn output(&self, spec: ExecSpec) -> BoxFuture<'_, io::Result<ExecOutput>>;
    fn spawn(&self, spec: ExecSpec) -> io::Result<Box<dyn ExecChild>>;
}

#[cfg(any(test, feature = "test-support"))]
pub use fake::RecordingExec;

#[cfg(any(test, feature = "test-support"))]
mod fake {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    type Respond = dyn Fn(&ExecSpec) -> io::Result<ExecOutput> + Send + Sync;

    /// Records every spec and answers each from `respond`; a spawned child exits with the code
    /// `respond` gives it.
    #[derive(Clone)]
    pub struct RecordingExec {
        calls: Arc<Mutex<Vec<ExecSpec>>>,
        kills: Arc<AtomicUsize>,
        respond: Arc<Respond>,
    }

    impl RecordingExec {
        pub fn new(
            respond: impl Fn(&ExecSpec) -> io::Result<ExecOutput> + Send + Sync + 'static,
        ) -> Self {
            Self {
                calls: Arc::default(),
                kills: Arc::default(),
                respond: Arc::new(respond),
            }
        }

        pub fn calls(&self) -> Vec<ExecSpec> {
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        pub fn kills(&self) -> usize {
            self.kills.load(Ordering::SeqCst)
        }

        fn answer(&self, spec: ExecSpec) -> io::Result<ExecOutput> {
            let out = (self.respond)(&spec);
            self.calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(spec);
            out
        }
    }

    struct FakeChild {
        code: Option<i32>,
        kills: Arc<AtomicUsize>,
    }

    impl ExecChild for FakeChild {
        fn wait(&mut self) -> BoxFuture<'_, io::Result<Option<i32>>> {
            Box::pin(async move { Ok(self.code) })
        }

        fn kill(&mut self) -> io::Result<()> {
            self.kills.fetch_add(1, Ordering::SeqCst);
            self.code = None;
            Ok(())
        }
    }

    impl Exec for RecordingExec {
        fn output(&self, spec: ExecSpec) -> BoxFuture<'_, io::Result<ExecOutput>> {
            Box::pin(async move { self.answer(spec) })
        }

        fn spawn(&self, spec: ExecSpec) -> io::Result<Box<dyn ExecChild>> {
            let out = self.answer(spec)?;
            Ok(Box::new(FakeChild {
                code: out.code,
                kills: Arc::clone(&self.kills),
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(arg: &str) -> ExecSpec {
        ExecSpec {
            program: Program::Podman,
            args: vec![arg.into()],
            env: vec![("PATH", "/usr/bin".into())],
            stdin: None,
        }
    }

    #[tokio::test]
    async fn the_recording_exec_records_and_answers() {
        let exec = RecordingExec::new(|s| match s.args[0].to_str() {
            Some("ok") => Ok(ExecOutput {
                code: Some(0),
                stdout: b"sentinel-807".to_vec(),
            }),
            Some("seven") => Ok(ExecOutput {
                code: Some(7),
                stdout: Vec::new(),
            }),
            _ => Err(io::Error::from(io::ErrorKind::NotFound)),
        });
        let ok = exec.output(spec("ok")).await.unwrap();
        assert!(ok.success());
        assert_eq!(ok.stdout, b"sentinel-807");
        assert!(!exec.output(spec("seven")).await.unwrap().success());
        assert!(!ExecOutput::default().success());
        assert_eq!(
            exec.output(spec("gone")).await.unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let mut child = exec.spawn(spec("seven")).unwrap();
        assert_eq!(child.wait().await.unwrap(), Some(7));
        assert_eq!(exec.kills(), 0);
        child.kill().unwrap();
        assert_eq!(child.wait().await.unwrap(), None);
        assert_eq!(exec.kills(), 1);
        assert!(exec.spawn(spec("gone")).is_err());
        let args: Vec<_> = exec
            .calls()
            .into_iter()
            .map(|s| s.args[0].clone())
            .collect();
        assert_eq!(args, ["ok", "seven", "gone", "seven", "gone"]);
        assert_eq!(exec.calls()[0], spec("ok"));
    }
}
