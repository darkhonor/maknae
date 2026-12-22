//! The relay budget and the relay itself (#874). A launch the kernel ordered holds a place in
//! the budget for its life; deciding, `Stop` and control work hold none. Its output crosses the
//! kernel one frame at a time through a channel of [`RELAY_FRAMES`], so a slow front end slows
//! the kernel's read from the runner.
use maknae_io::Zeroizing;
use maknae_proto::component::ReportText;
use maknae_proto::launch_wire::{decode_frame, encode_frame, frame_len, Framed};
use maknae_proto::run_order::{Release, RunOutput};
use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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

pub(crate) async fn read_framed<T: Framed, R: AsyncRead + Unpin>(r: &mut R) -> io::Result<T> {
    let mut prefix = [0u8; 4];
    r.read_exact(&mut prefix).await?;
    let len = frame_len::<T>(prefix).map_err(io::Error::other)?;
    let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    r.read_exact(&mut frame[4..]).await?;
    decode_frame::<T>(&frame).map_err(io::Error::other)
}

pub(crate) async fn write_framed<T: Framed, W: AsyncWrite + Unpin>(
    w: &mut W,
    v: &T,
) -> io::Result<()> {
    let frame = encode_frame(v).map_err(io::Error::other)?;
    w.write_all(&frame).await?;
    w.flush().await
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

/// Relays the runner's output to the front end, `Chunk` and `End` frames as they come; a
/// `Diagnostic` stays in the kernel, and unless `release` is `Output` so does every `Chunk` and
/// `End`'s `cut`.
pub async fn relay_output<R, W>(mut relay: R, front: &mut W, release: Release) -> Relayed
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    let (frames, mut queued) = mpsc::channel::<RunOutput>(RELAY_FRAMES);
    let reading = tokio::spawn(async move {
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
                if released(release) && write_framed(front, &frame).await.is_err() {
                    break Relayed::FrontGone;
                }
            }
            RunOutput::End { cut } => {
                let end = RunOutput::End {
                    cut: cut && released(release),
                };
                if write_framed(front, &end).await.is_err() {
                    break Relayed::FrontGone;
                }
                break Relayed::Ended { cut, diagnostic };
            }
        }
    };
    reading.abort();
    relayed
}

fn released(release: Release) -> bool {
    match release {
        Release::Output => true,
        Release::StatusOnly => false,
    }
}

#[cfg(test)]
mod tests;
