//! Where an admitted launch runs. The helper has already said `Accepted`; a target that does
//! not start the tool ends the launch `NotStarted`, or `Stopped` when it was cut.
use maknae_io::credential::LockedCredentials;
use maknae_launch_gate::{Admitted, LaunchExit, LaunchInputs, ToolOutput};
use maknae_proto::component::{ReportText, RuntimeStep};
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{LaunchSeq, LauncherId, WireObligation};
use std::future::Future;
use std::os::fd::OwnedFd;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// `launcher` and `seq` are the helper's own launch's, as `maknaed` opened it.
pub struct LaunchRequest<'a> {
    pub launcher: LauncherId,
    pub seq: LaunchSeq,
    pub admitted: &'a Admitted,
    pub signed: &'a WireObligation,
    pub credentials: &'a LockedCredentials,
    pub inputs: &'a LaunchInputs,
    pub workspace: Option<&'a OwnedFd>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetError {
    Render,
    Placement,
    Mask,
    Image,
    Mount,
    Runtime {
        step: RuntimeStep,
        stderr: ReportText,
    },
    Stopped,
    Refused(LaunchRefusalCode),
    Confine {
        reason: ReportText,
    },
}

impl TargetError {
    /// A runtime failure at `step` with nothing from Podman to say.
    pub fn runtime(step: RuntimeStep) -> Self {
        TargetError::Runtime {
            step,
            stderr: ReportText::default(),
        }
    }

    pub fn exit(self) -> LaunchExit {
        let code = match self {
            TargetError::Render => LaunchRefusalCode::Render,
            TargetError::Placement => LaunchRefusalCode::Placement,
            TargetError::Mask => LaunchRefusalCode::Mask,
            TargetError::Image => LaunchRefusalCode::Image,
            TargetError::Mount => LaunchRefusalCode::Mount,
            TargetError::Runtime { .. } => LaunchRefusalCode::Runtime,
            TargetError::Stopped => return LaunchExit::Stopped,
            TargetError::Refused(code) => code,
            TargetError::Confine { .. } => LaunchRefusalCode::Confine,
        };
        LaunchExit::NotStarted(code)
    }
}

pub trait Target: Send + Sync + 'static {
    fn start<'a>(
        &'a self,
        launch: LaunchRequest<'a>,
    ) -> BoxFuture<'a, Result<Box<dyn Running>, TargetError>>;
}

pub trait Running: Send {
    fn wait(&mut self) -> BoxFuture<'_, Result<i32, TargetError>>;
    /// What the tool wrote, once `wait` has returned its exit code.
    fn output(&mut self) -> ToolOutput;
    fn kill(&mut self) -> BoxFuture<'_, ()>;
}

#[cfg(all(feature = "test-support", target_os = "linux"))]
pub use scripted::ScriptedTarget;

#[cfg(all(feature = "test-support", target_os = "linux"))]
mod scripted;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_target_error_ends_the_launch_as_its_own_exit() {
        let pairs = [
            (TargetError::Render, LaunchRefusalCode::Render),
            (TargetError::Placement, LaunchRefusalCode::Placement),
            (TargetError::Mask, LaunchRefusalCode::Mask),
            (TargetError::Image, LaunchRefusalCode::Image),
            (TargetError::Mount, LaunchRefusalCode::Mount),
            (
                TargetError::Runtime {
                    step: RuntimeStep::Create,
                    stderr: ReportText::scrub(b"Error: sentinel-831"),
                },
                LaunchRefusalCode::Runtime,
            ),
            (
                TargetError::Confine {
                    reason: ReportText::scrub(b"sentinel-848"),
                },
                LaunchRefusalCode::Confine,
            ),
        ];
        for (e, code) in pairs {
            assert_eq!(e.clone().exit(), LaunchExit::NotStarted(code), "{e:?}");
        }
        assert_eq!(TargetError::Stopped.exit(), LaunchExit::Stopped);
        for code in [LaunchRefusalCode::NotMine, LaunchRefusalCode::Busy] {
            assert_eq!(
                TargetError::Refused(code).exit(),
                LaunchExit::NotStarted(code)
            );
        }
    }

    #[cfg(all(feature = "test-support", target_os = "linux"))]
    #[test]
    fn a_scripted_refusal_ends_as_its_own_code() {
        for code in [
            LaunchRefusalCode::Render,
            LaunchRefusalCode::Placement,
            LaunchRefusalCode::Mask,
            LaunchRefusalCode::Image,
            LaunchRefusalCode::Mount,
            LaunchRefusalCode::Runtime,
            LaunchRefusalCode::Confine,
        ] {
            assert_eq!(scripted::refusal(code).exit(), LaunchExit::NotStarted(code));
        }
    }

    #[cfg(all(feature = "test-support", target_os = "linux"))]
    #[test]
    #[should_panic(expected = "is the gate's")]
    fn a_gate_code_is_never_a_scripted_refusal() {
        scripted::refusal(LaunchRefusalCode::Seen);
    }
}
