//! The relay budget and the relay itself (#874). A launch the kernel ordered holds a place in
//! the budget for its life; deciding, `Stop` and control work hold none. Its output crosses the
//! kernel one frame at a time through a channel of [`RELAY_FRAMES`], so a slow front end slows
//! the kernel's read from the runner.
use maknae_proto::component::ReportText;
use maknae_proto::run_order::{Release, RunOutput};
pub(crate) use maknae_vault::framed::{read_framed, write_framed};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

pub const RELAY_FRAMES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    Launches,
    PerUid,
}

impl Bound {
    pub fn audit(self) -> &'static str {
        match self {
            Bound::Launches => "tool.invoke: the relay budget is spent: relay_max_launches",
            Bound::PerUid => "tool.invoke: the relay budget is spent: relay_max_per_uid",
        }
    }
}

pub struct RelayBudget {
    launches: Arc<Semaphore>,
    per_uid: usize,
    held: Mutex<BTreeMap<u32, usize>>,
}

/// A launch's place in the budget, given back when it drops.
pub struct RelayHold {
    budget: Arc<RelayBudget>,
    uid: u32,
    _launch: OwnedSemaphorePermit,
}

impl RelayBudget {
    pub fn new(launches: u32, per_uid: u32) -> Arc<Self> {
        Arc::new(Self {
            launches: Arc::new(Semaphore::new(launches as usize)),
            per_uid: per_uid as usize,
            held: Mutex::default(),
        })
    }

    pub fn of(transport: &maknae_config::TransportConfig) -> Arc<Self> {
        Self::new(transport.relay_max_launches, transport.relay_max_per_uid)
    }

    fn held(&self) -> MutexGuard<'_, BTreeMap<u32, usize>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn take(self: &Arc<Self>, uid: u32) -> Result<RelayHold, Bound> {
        let mut held = self.held();
        let mine = held.get(&uid).copied().unwrap_or(0);
        if mine >= self.per_uid {
            return Err(Bound::PerUid);
        }
        let launch = Arc::clone(&self.launches)
            .try_acquire_owned()
            .map_err(|_| Bound::Launches)?;
        held.insert(uid, mine + 1);
        Ok(RelayHold {
            budget: Arc::clone(self),
            uid,
            _launch: launch,
        })
    }
}

impl Drop for RelayHold {
    fn drop(&mut self) {
        let mut held = self.budget.held();
        match held.get(&self.uid).copied() {
            Some(n) if n > 1 => {
                held.insert(self.uid, n - 1);
            }
            Some(_) | None => {
                held.remove(&self.uid);
            }
        }
    }
}

/// How a relay ended: the runner's `End` and the cause it reported, or one side gone first.
#[derive(Debug, PartialEq, Eq)]
pub enum Relayed {
    Ended {
        cut: bool,
        diagnostic: Option<ReportText>,
    },
    RunnerGone,
    FrontGone,
}

/// Relays the runner's output to the front end, `Chunk` and `End` frames as they come, each
/// written `within` or the front end is gone; a `Diagnostic` stays in the kernel, and unless
/// `release` is `Output` so does every `Chunk` and `End`'s `cut`.
pub async fn relay_output<R, W>(
    mut relay: R,
    front: &mut W,
    release: Release,
    within: Duration,
) -> Relayed
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    let (frames, mut queued) = mpsc::channel::<RunOutput>(RELAY_FRAMES);
    let _reading = maknae_launch_gate::AbortOnDrop::spawn(async move {
        while let Ok(frame) = read_framed::<RunOutput, _>(&mut relay).await {
            if frames.send(frame).await.is_err() {
                break;
            }
        }
    });
    let mut diagnostic = None;
    let relayed = loop {
        let Some(frame) = queued.recv().await else {
            break Relayed::RunnerGone;
        };
        match frame {
            RunOutput::Diagnostic(text) => diagnostic = Some(text),
            RunOutput::Chunk { .. } => {
                if released(release) && !written(front, &frame, within).await {
                    break Relayed::FrontGone;
                }
            }
            RunOutput::End { cut } => {
                let end = RunOutput::End {
                    cut: cut && released(release),
                };
                if !written(front, &end, within).await {
                    break Relayed::FrontGone;
                }
                break Relayed::Ended { cut, diagnostic };
            }
        }
    };
    relayed
}

/// Whether `frame` reached the front end within the bound.
pub(crate) async fn written<W, T>(front: &mut W, frame: &T, within: Duration) -> bool
where
    W: AsyncWrite + Unpin,
    T: maknae_proto::launch_wire::Framed,
{
    matches!(
        tokio::time::timeout(within, write_framed(front, frame)).await,
        Ok(Ok(()))
    )
}

fn released(release: Release) -> bool {
    match release {
        Release::Output => true,
        Release::StatusOnly => false,
    }
}

#[cfg(test)]
mod tests;
