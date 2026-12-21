use super::*;
use maknae_launch_gate::suite::Behaviour;
use maknae_proto::launch_wire::OutputStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::oneshot;

pub struct ScriptedTarget {
    behaviour: Mutex<Behaviour>,
    held: Mutex<Option<oneshot::Receiver<()>>>,
    starts: AtomicUsize,
    kills: Arc<AtomicUsize>,
    ends_with: Mutex<Option<TargetError>>,
}

impl Default for ScriptedTarget {
    fn default() -> Self {
        Self {
            behaviour: Mutex::new(Behaviour::Exit(0)),
            held: Mutex::default(),
            starts: AtomicUsize::new(0),
            kills: Arc::default(),
            ends_with: Mutex::default(),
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
        LaunchRefusalCode::Runtime => TargetError::runtime(RuntimeStep::Create),
        LaunchRefusalCode::Confine => TargetError::Confine {
            reason: ReportText::default(),
        },
        LaunchRefusalCode::Unhardened => TargetError::Refused(code),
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

    /// Every later launch that starts ends with `error` from its wait, its output still held.
    pub fn end_with(&self, error: TargetError) {
        *self
            .ends_with
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(error);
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
    ends_with: Option<TargetError>,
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
                        ends_with: self
                            .ends_with
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone(),
                    }) as Box<dyn Running>)
                }
            }
        })
    }
}

impl Running for Scripted {
    fn wait(&mut self) -> BoxFuture<'_, Result<i32, TargetError>> {
        Box::pin(async move {
            if let Some(error) = self.ends_with.clone() {
                return Err(error);
            }
            match self.behaviour {
                Behaviour::Exit(code) | Behaviour::Prints { code, .. } => Ok(code),
                Behaviour::Run | Behaviour::NotStarted(_) => std::future::pending().await,
            }
        })
    }

    fn output(&mut self) -> ToolOutput {
        let mut output = ToolOutput::preallocated();
        if let Behaviour::Prints { stdout, stderr, .. } = self.behaviour {
            output.append(OutputStream::Stdout, stdout);
            output.append(OutputStream::Stderr, stderr);
        }
        output
    }

    fn kill(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.kills.fetch_add(1, Ordering::SeqCst);
        })
    }
}
