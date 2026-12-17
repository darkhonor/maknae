//! The launch helper's gate (#806): the checks a kernel-signed `tool.launch` passes before it
//! runs, the seen ids and stop records that persist across restarts, and every way a launch is
//! cut. The front end's side of the launch interface lives here too, so the helper and the front
//! end share one definition of it.
mod gate;
mod records;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;

pub use gate::{
    invocation_of, Admitted, Clock, Cut, CutHandle, Gate, GateError, NotDurable, Refusal,
    Registration, StopRequest, MAX_TASK_CUTOFFS, MAX_TASK_STOPS_PER_LAUNCHER,
};
#[cfg(any(test, feature = "test-support"))]
pub use gate::{Observations, Pause};
pub use records::STOP_RECORDS_MAX;

/// The launches a helper runs at once, and the connections a rootful runner serves for one uid.
pub const MAX_CONCURRENT_LAUNCHES: usize = 16;

use maknae_io::credential::{CredentialSlot, LaunchCredentials};
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{InvocationId, TaskId, WireObligation};
use std::future::Future;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// The call's stdin and file slot contents, which the helper checks against the signed hashes.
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
    /// Accepted, then refused by the runtime before the tool started.
    NotStarted(LaunchRefusalCode),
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
/// A launch is registered with the helper before its first await, so dropping its future at any
/// await leaves a launch `stop_all` reaches. `stop_task(t)` is helper-wide:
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

/// The socket of an agent's helper, a system unit.
pub fn agent_helper_socket(uid: u32) -> PathBuf {
    PathBuf::from(format!("/run/maknae-launch/{uid}/launch.sock"))
}

/// The socket of a person's helper, a unit of their own user manager.
pub fn person_helper_socket(uid: u32) -> PathBuf {
    PathBuf::from(format!("/run/user/{uid}/maknae-launch/launch.sock"))
}

/// The slot a signed `credential.delivery` entry names: `env:<NAME>` or `git-credential-file`.
pub fn delivery_slot(delivery: &str) -> Option<CredentialSlot> {
    match delivery.strip_prefix(maknae_config::DELIVERY_ENV_PREFIX) {
        Some(name) => CredentialSlot::env_var(name).ok(),
        None => (delivery == maknae_config::DELIVERY_GIT_CREDENTIAL_FILE)
            .then_some(CredentialSlot::GitCredentialHelper),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_launched_handle_whose_helper_vanished_is_lost() {
        let (tx, rx) = oneshot::channel();
        drop(tx);
        let gone = Launched::new(InvocationId([3; 16]), rx);
        assert_eq!(gone.invocation, InvocationId([3; 16]));
        assert_eq!(gone.exit().await, Err(LaunchError::Lost));
        for exit in [
            LaunchExit::Code(4),
            LaunchExit::Stopped,
            LaunchExit::NotStarted(LaunchRefusalCode::Mount),
        ] {
            let (tx, rx) = oneshot::channel();
            tx.send(exit).unwrap();
            assert_eq!(
                Launched::new(InvocationId([3; 16]), rx).exit().await,
                Ok(exit)
            );
        }
    }

    #[test]
    fn an_agents_helper_socket_is_under_run_and_a_persons_under_their_runtime_dir() {
        assert_eq!(
            agent_helper_socket(990),
            std::path::Path::new("/run/maknae-launch/990/launch.sock")
        );
        assert_eq!(
            person_helper_socket(1001),
            std::path::Path::new("/run/user/1001/maknae-launch/launch.sock")
        );
    }

    #[test]
    fn launch_inputs_debug_names_sizes_never_bytes() {
        let inputs = LaunchInputs {
            stdin: Some(Zeroizing::new(b"sentinel-806-stdin".to_vec())),
            files: vec![(
                "/run/maknae/slots/body".into(),
                Zeroizing::new(b"sentinel-806-body".to_vec()),
            )],
        };
        let shown = format!("{inputs:?}");
        assert_eq!(
            shown,
            "LaunchInputs { stdin: Some(\"<18 bytes>\"), files: [\"/run/maknae/slots/body: <17 bytes>\"] }"
        );
    }
}
