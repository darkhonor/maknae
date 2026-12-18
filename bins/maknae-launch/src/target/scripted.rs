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
        | LaunchRefusalCode::Full
        | LaunchRefusalCode::Confine => unreachable!("{code:?} is the gate's, not a target's"),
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
                Behaviour::Exit(_) | Behaviour::Prints { .. } | Behaviour::Run => {
                    Ok(Box::new(Scripted {
                        behaviour,
                        kills: Arc::clone(&self.kills),
                    }) as Box<dyn Running>)
                }
            }
        })
    }
}

impl Running for Scripted {
    fn wait(&mut self) -> BoxFuture<'_, Result<i32, TargetError>> {
        Box::pin(async move {
            match self.behaviour {
                Behaviour::Exit(code) | Behaviour::Prints { code, .. } => Ok(code),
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
