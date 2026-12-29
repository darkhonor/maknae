//! Where an admitted launch runs. The helper has already said `Accepted`; a target that does
//! not start the tool ends the launch `NotStarted`, or `Stopped` when it was cut.
use maknae_io::credential::LockedCredentials;
use maknae_io::filter::ValueFilter;
use maknae_launch_gate::ordered::diagnostic;
use maknae_launch_gate::{Admitted, LaunchExit, LaunchInputs, ToolOutput};
use maknae_proto::component::{ReportText, RuntimeStep};
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::run_order::NotStartedStep;
use maknae_proto::WireObligation;
use std::future::Future;
use std::os::fd::OwnedFd;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub struct LaunchRequest<'a> {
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

    /// The step a launch did not start at and what it said there: a runtime or confine failure
    /// only (#772).
    pub fn not_started(&self) -> (NotStartedStep, ReportText) {
        match self {
            TargetError::Runtime { step, stderr } => {
                (NotStartedStep::Runtime(*step), stderr.clone())
            }
            TargetError::Confine { reason } => (NotStartedStep::Confine, reason.clone()),
            TargetError::Render
            | TargetError::Placement
            | TargetError::Mask
            | TargetError::Image
            | TargetError::Mount
            | TargetError::Stopped
            | TargetError::Refused(_) => (NotStartedStep::Other, ReportText::default()),
        }
    }

    /// The code of a launch that did not start, or `None` for one that was cut.
    pub fn refusal_code(&self) -> Option<LaunchRefusalCode> {
        Some(match self {
            TargetError::Render => LaunchRefusalCode::Render,
            TargetError::Placement => LaunchRefusalCode::Placement,
            TargetError::Mask => LaunchRefusalCode::Mask,
            TargetError::Image => LaunchRefusalCode::Image,
            TargetError::Mount => LaunchRefusalCode::Mount,
            TargetError::Runtime { .. } => LaunchRefusalCode::Runtime,
            TargetError::Stopped => return None,
            TargetError::Refused(code) => *code,
            TargetError::Confine { .. } => LaunchRefusalCode::Confine,
        })
    }

    /// The error with the launch's credential values redacted from what a runtime said.
    pub fn redacted(self, filter: &ValueFilter) -> Self {
        match self {
            TargetError::Runtime { step, stderr } => TargetError::Runtime {
                step,
                stderr: diagnostic(filter, &stderr),
            },
            TargetError::Confine { reason } => TargetError::Confine {
                reason: diagnostic(filter, &reason),
            },
            silent @ (TargetError::Render
            | TargetError::Placement
            | TargetError::Mask
            | TargetError::Image
            | TargetError::Mount
            | TargetError::Stopped
            | TargetError::Refused(_)) => silent,
        }
    }

    pub fn exit(self) -> LaunchExit {
        self.refusal_code()
            .map_or(LaunchExit::Stopped, LaunchExit::NotStarted)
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
    use maknae_io::credential::{CredentialSlot, LaunchCredentials};
    use maknae_io::{MaknaeSecretBytes, Zeroizing};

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
        let nothing = (NotStartedStep::Other, ReportText::default());
        for e in [
            TargetError::Render,
            TargetError::Placement,
            TargetError::Mask,
            TargetError::Image,
            TargetError::Mount,
            TargetError::Stopped,
            TargetError::Refused(LaunchRefusalCode::Runtime),
            TargetError::Refused(LaunchRefusalCode::Confine),
        ] {
            assert_eq!(e.not_started(), nothing, "{e:?}");
        }
        assert_eq!(
            TargetError::Runtime {
                step: RuntimeStep::Runner,
                stderr: ReportText::scrub(b"sentinel-831"),
            }
            .not_started(),
            (
                NotStartedStep::Runtime(RuntimeStep::Runner),
                ReportText::scrub(b"sentinel-831")
            )
        );
        assert_eq!(
            TargetError::Confine {
                reason: ReportText::scrub(b"sentinel-848"),
            }
            .not_started(),
            (NotStartedStep::Confine, ReportText::scrub(b"sentinel-848"))
        );
        for code in [LaunchRefusalCode::NotMine, LaunchRefusalCode::Busy] {
            assert_eq!(
                TargetError::Refused(code).exit(),
                LaunchExit::NotStarted(code)
            );
        }
    }

    #[test]
    fn runtime_text_is_redacted_of_the_launchs_credential_values() {
        let mut credentials = LaunchCredentials::new([8; 16]);
        MaknaeSecretBytes::new(Zeroizing::new(b"sentinel-881-token-value".to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(&mut credentials, CredentialSlot::env_var("T").unwrap())
            .unwrap();
        let filter = credentials.value_filter().unwrap();
        let said = |text: &str| ReportText::scrub(text.as_bytes());
        let quoted = || said("sentinel-881 before sentinel-881-token-value after");
        let redacted = || said("sentinel-881 before <redacted> after");
        assert_eq!(
            TargetError::Runtime {
                step: RuntimeStep::Create,
                stderr: quoted(),
            }
            .redacted(&filter),
            TargetError::Runtime {
                step: RuntimeStep::Create,
                stderr: redacted(),
            }
        );
        assert_eq!(
            TargetError::Confine { reason: quoted() }.redacted(&filter),
            TargetError::Confine { reason: redacted() }
        );
        for e in [
            TargetError::Image,
            TargetError::Stopped,
            TargetError::Refused(LaunchRefusalCode::Unhardened),
        ] {
            assert_eq!(e.clone().redacted(&filter), e);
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
            LaunchRefusalCode::Unhardened,
            LaunchRefusalCode::Stopped,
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
