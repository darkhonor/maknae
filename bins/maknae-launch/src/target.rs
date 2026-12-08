//! Where an admitted launch runs. The production target refuses every launch until the
//! container runtime lands (#807).
use maknae_launch_gate::Admitted;
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::WireObligation;
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetError {
    NoRuntime,
}

impl TargetError {
    pub fn code(self) -> LaunchRefusalCode {
        match self {
            TargetError::NoRuntime => LaunchRefusalCode::NoRuntime,
        }
    }
}

pub trait Target: Send + Sync + 'static {
    fn start(
        &self,
        admitted: &Admitted,
        signed: &WireObligation,
    ) -> Result<Box<dyn Running>, TargetError>;
}

pub trait Running: Send {
    fn wait(&mut self) -> BoxFuture<'_, i32>;
    fn kill(&mut self) -> BoxFuture<'_, ()>;
}

pub struct NoRuntime;

impl Target for NoRuntime {
    fn start(&self, _: &Admitted, _: &WireObligation) -> Result<Box<dyn Running>, TargetError> {
        Err(TargetError::NoRuntime)
    }
}

#[cfg(feature = "test-support")]
pub use scripted::ScriptedTarget;

#[cfg(feature = "test-support")]
mod scripted {
    use super::*;
    use maknae_launch_gate::suite::Behaviour;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};
    use tokio::sync::Notify;

    /// A target whose every launch exits at once with a set code, or runs until it is killed.
    pub struct ScriptedTarget {
        behaviour: Mutex<Behaviour>,
        starts: AtomicUsize,
        kills: Arc<AtomicUsize>,
    }

    impl Default for ScriptedTarget {
        fn default() -> Self {
            Self {
                behaviour: Mutex::new(Behaviour::Exit(0)),
                starts: AtomicUsize::new(0),
                kills: Arc::default(),
            }
        }
    }

    impl ScriptedTarget {
        pub fn set(&self, behaviour: Behaviour) {
            *self
                .behaviour
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = behaviour;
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
        killed: Arc<Notify>,
        kills: Arc<AtomicUsize>,
    }

    impl Target for ScriptedTarget {
        fn start(&self, _: &Admitted, _: &WireObligation) -> Result<Box<dyn Running>, TargetError> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Scripted {
                behaviour: *self
                    .behaviour
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner),
                killed: Arc::default(),
                kills: Arc::clone(&self.kills),
            }))
        }
    }

    impl Running for Scripted {
        fn wait(&mut self) -> BoxFuture<'_, i32> {
            Box::pin(async move {
                match self.behaviour {
                    Behaviour::Exit(code) => code,
                    Behaviour::Run => {
                        self.killed.notified().await;
                        -9
                    }
                }
            })
        }

        fn kill(&mut self) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                self.kills.fetch_add(1, Ordering::SeqCst);
                self.killed.notify_one();
            })
        }
    }
}
