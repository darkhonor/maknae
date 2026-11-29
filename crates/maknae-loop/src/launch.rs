//! The launch-helper interface (#771): the front end hands the kernel's signed launch to a
//! helper and waits on its exit. The helper verifies the signature; #755 builds it.
use maknae_io::credential::LaunchCredentials;
use maknae_proto::{InvocationId, TaskId, WireObligation};
use std::future::Future;
use std::os::fd::OwnedFd;
use std::time::Duration;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// How often a call waiting on a launch looks at its session's stop flag.
pub const LAUNCH_STOP_POLL: Duration = Duration::from_millis(100);

/// The call's stdin and file slot contents, which the helper checks against the signed hashes.
/// Each file is keyed by its signed `files.path`, and the helper matches it by that path, never
/// by position.
#[derive(Default)]
pub struct LaunchInputs {
    pub stdin: Option<Zeroizing<Vec<u8>>>,
    pub files: Vec<(String, Zeroizing<Vec<u8>>)>,
}

impl std::fmt::Debug for LaunchInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchInputs")
            .field(
                "stdin",
                &self.stdin.as_ref().map(|b| format!("<{} bytes>", b.len())),
            )
            .field(
                "files",
                &self
                    .files
                    .iter()
                    .map(|(name, b)| format!("{name}: <{} bytes>", b.len()))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchExit {
    Code(i32),
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchError {
    NoHelper,
    Refused,
    Lost,
}

/// A launch the helper accepted; [`Launched::exit`] waits for how it ended.
#[derive(Debug)]
pub struct Launched {
    pub invocation: InvocationId,
    exit: oneshot::Receiver<LaunchExit>,
}

impl Launched {
    pub fn new(invocation: InvocationId, exit: oneshot::Receiver<LaunchExit>) -> Self {
        Self { invocation, exit }
    }

    /// `Lost` when the helper dropped the launch without saying how it ended.
    pub async fn exit(self) -> Result<LaunchExit, LaunchError> {
        self.exit.await.map_err(|_| LaunchError::Lost)
    }
}

/// Dropping the launcher closes its connection, and the helper then stops everything it started.
///
/// A launch is registered with the helper before its first await. `stop_task(t)` is helper-wide:
/// it stops `t`'s launches from every launcher, and refuses every obligation for `t` whose signed
/// `issued` is at or before the stop, across a helper restart. `stop_all` stops what this
/// launcher registered at or before it.
///
/// The helper checks `inputs` against the signed `stdin.sha256`, and each file against the
/// `files.sha256` entry beside its own `files.path`, in any order.
///
/// `launch` must return within a bound the implementation sets (#755).
pub trait Launcher: Send {
    fn launch(
        &mut self,
        signed: WireObligation,
        credentials: LaunchCredentials,
        inputs: LaunchInputs,
        workspace: Option<OwnedFd>,
    ) -> impl Future<Output = Result<Launched, LaunchError>> + Send;
    fn stop_task(&mut self, task: TaskId) -> impl Future<Output = ()> + Send;
    fn stop_all(&mut self) -> impl Future<Output = ()> + Send;
}

/// No helper is installed: every launch is refused, and there is nothing to stop.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoHelper;

impl Launcher for NoHelper {
    async fn launch(
        &mut self,
        _: WireObligation,
        _: LaunchCredentials,
        _: LaunchInputs,
        _: Option<OwnedFd>,
    ) -> Result<Launched, LaunchError> {
        Err(LaunchError::NoHelper)
    }
    async fn stop_task(&mut self, _: TaskId) {}
    async fn stop_all(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn signed() -> WireObligation {
        WireObligation {
            id: "tool.launch".into(),
            params: BTreeMap::new(),
            signature: None,
        }
    }

    #[tokio::test]
    async fn no_helper_answers_no_helper_and_stops_nothing() {
        let mut helper = NoHelper;
        let got = helper
            .launch(
                signed(),
                LaunchCredentials::new([7; 16]),
                LaunchInputs::default(),
                None,
            )
            .await;
        assert_eq!(got.unwrap_err(), LaunchError::NoHelper);
        helper.stop_task(TaskId([1; 16])).await;
        helper.stop_all().await;
    }

    #[tokio::test]
    async fn a_launched_handle_whose_helper_vanished_is_lost() {
        let (tx, rx) = oneshot::channel();
        drop(tx);
        let gone = Launched::new(InvocationId([3; 16]), rx);
        assert_eq!(gone.invocation, InvocationId([3; 16]));
        assert_eq!(gone.exit().await, Err(LaunchError::Lost));
        for exit in [LaunchExit::Code(4), LaunchExit::Stopped] {
            let (tx, rx) = oneshot::channel();
            tx.send(exit).unwrap();
            assert_eq!(
                Launched::new(InvocationId([3; 16]), rx).exit().await,
                Ok(exit)
            );
        }
    }

    #[test]
    fn launch_inputs_debug_never_prints_their_bytes() {
        let inputs = LaunchInputs {
            stdin: Some(Zeroizing::new(b"sentinel-771-stdin".to_vec())),
            files: vec![("body".into(), Zeroizing::new(b"sentinel-771-file".to_vec()))],
        };
        let d = format!("{inputs:?}");
        assert!(!d.contains("sentinel-771"), "{d}");
        assert_eq!(
            d,
            r#"LaunchInputs { stdin: Some("<18 bytes>"), files: ["body: <17 bytes>"] }"#
        );
    }
}
