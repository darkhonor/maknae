//! Where an admitted launch runs. The helper has already said `Accepted`; a target that does
//! not start the tool ends the launch `NotStarted`, or `Stopped` when it was cut.
use maknae_io::credential::LockedCredentials;
use maknae_launch_gate::{Admitted, LaunchExit, LaunchInputs};
use maknae_proto::launch_wire::LaunchRefusalCode;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetError {
    Render,
    Placement,
    Mask,
    Image,
    Mount,
    Runtime,
    Stopped,
}

impl TargetError {
    pub fn exit(self) -> LaunchExit {
        let code = match self {
            TargetError::Render => LaunchRefusalCode::Render,
            TargetError::Placement => LaunchRefusalCode::Placement,
            TargetError::Mask => LaunchRefusalCode::Mask,
            TargetError::Image => LaunchRefusalCode::Image,
            TargetError::Mount => LaunchRefusalCode::Mount,
            TargetError::Runtime => LaunchRefusalCode::Runtime,
            TargetError::Stopped => return LaunchExit::Stopped,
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

/// `wait` and `kill` each end the launch whole: every process, the container and the placed
/// files are gone when they return.
pub trait Running: Send {
    fn wait(&mut self) -> BoxFuture<'_, Result<i32, TargetError>>;
    fn kill(&mut self) -> BoxFuture<'_, ()>;
}

#[cfg(all(feature = "test-support", target_os = "linux"))]
pub use scripted::ScriptedTarget;

#[cfg(all(feature = "test-support", target_os = "linux"))]
mod scripted {
    use super::*;
    use maknae_launch_gate::suite::Behaviour;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use tokio::sync::oneshot;

    pub struct ScriptedTarget {
        behaviour: Mutex<Behaviour>,
        held: Mutex<Option<oneshot::Receiver<()>>>,
        starts: AtomicUsize,
        kills: Arc<AtomicUsize>,
    }

    impl Default for ScriptedTarget {
        fn default() -> Self {
            Self {
                behaviour: Mutex::new(Behaviour::Exit(0)),
                held: Mutex::default(),
                starts: AtomicUsize::new(0),
                kills: Arc::default(),
            }
        }
    }

    pub(super) fn refusal(code: LaunchRefusalCode) -> TargetError {
        match code {
            LaunchRefusalCode::Render => TargetError::Render,
            LaunchRefusalCode::Placement => TargetError::Placement,
            LaunchRefusalCode::Mask => TargetError::Mask,
            LaunchRefusalCode::Image => TargetError::Image,
            LaunchRefusalCode::Mount => TargetError::Mount,
            LaunchRefusalCode::Runtime => TargetError::Runtime,
            LaunchRefusalCode::BadSignature
            | LaunchRefusalCode::Replayed
            | LaunchRefusalCode::Expired
            | LaunchRefusalCode::Issued
            | LaunchRefusalCode::Seen
            | LaunchRefusalCode::Stops
            | LaunchRefusalCode::Frame
            | LaunchRefusalCode::Credentials
            | LaunchRefusalCode::NotMine
            | LaunchRefusalCode::WorkspaceMismatch
            | LaunchRefusalCode::Inputs
            | LaunchRefusalCode::UnknownLauncher
            | LaunchRefusalCode::NoRuntime
            | LaunchRefusalCode::Busy
            | LaunchRefusalCode::Clock
            | LaunchRefusalCode::Full => unreachable!("{code:?} is the gate's, not a target's"),
        }
    }

    impl ScriptedTarget {
        pub fn set(&self, behaviour: Behaviour) {
            *self
                .behaviour
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = behaviour;
        }

        /// The next start waits, after it is counted, until the sender is used or dropped.
        pub fn hold_next_start(&self) -> oneshot::Sender<()> {
            let (release, held) = oneshot::channel();
            *self.held.lock().unwrap_or_else(PoisonError::into_inner) = Some(held);
            release
        }

        pub fn starts(&self) -> usize {
            self.starts.load(Ordering::SeqCst)
        }

        pub fn kills(&self) -> usize {
            self.kills.load(Ordering::SeqCst)
        }
    }

    struct Scripted {
        behaviour: Behaviour,
        kills: Arc<AtomicUsize>,
    }

    impl Target for ScriptedTarget {
        fn start<'a>(
            &'a self,
            _: LaunchRequest<'a>,
        ) -> BoxFuture<'a, Result<Box<dyn Running>, TargetError>> {
            Box::pin(async move {
                self.starts.fetch_add(1, Ordering::SeqCst);
                let held = self
                    .held
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                if let Some(held) = held {
                    let _ = held.await;
                }
                let behaviour = *self
                    .behaviour
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                match behaviour {
                    Behaviour::NotStarted(code) => Err(refusal(code)),
                    Behaviour::Exit(_) | Behaviour::Run => Ok(Box::new(Scripted {
                        behaviour,
                        kills: Arc::clone(&self.kills),
                    })
                        as Box<dyn Running>),
                }
            })
        }
    }

    impl Running for Scripted {
        fn wait(&mut self) -> BoxFuture<'_, Result<i32, TargetError>> {
            Box::pin(async move {
                match self.behaviour {
                    Behaviour::Exit(code) => Ok(code),
                    Behaviour::Run | Behaviour::NotStarted(_) => std::future::pending().await,
                }
            })
        }

        fn kill(&mut self) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                self.kills.fetch_add(1, Ordering::SeqCst);
            })
        }
    }
}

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
            (TargetError::Runtime, LaunchRefusalCode::Runtime),
        ];
        for (e, code) in pairs {
            assert_eq!(e.exit(), LaunchExit::NotStarted(code), "{e:?}");
        }
        assert_eq!(TargetError::Stopped.exit(), LaunchExit::Stopped);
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
