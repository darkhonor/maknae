//! Test-only stand-ins shared by the module test suites: a fake `maknaed` and a captured journal.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use maknae_proto::{decode_proxy_frame, encode_proxy_reply, ProxyFrame, ProxyReply};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;

use crate::audit::Journal;

pub(crate) type Answer = Arc<dyn Fn(&ProxyFrame) -> Option<ProxyReply> + Send + Sync>;

/// A `maknaed` stand-in: records every frame and answers it, after `delay`.
pub(crate) struct FakeKernel {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) frames: Arc<Mutex<Vec<ProxyFrame>>>,
}

impl FakeKernel {
    pub(crate) fn path(&self) -> PathBuf {
        self.dir.path().join("proxy.sock")
    }

    pub(crate) fn frames(&self) -> Vec<String> {
        self.frames
            .lock()
            .unwrap()
            .iter()
            .map(|f| format!("{f:?}"))
            .collect()
    }

    pub(crate) fn taken(&self) -> Vec<ProxyFrame> {
        std::mem::take(&mut *self.frames.lock().unwrap())
    }
}

pub(crate) fn me() -> u32 {
    nix::unistd::geteuid().as_raw()
}

pub(crate) fn start(delay: Duration, answer: Answer) -> FakeKernel {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let listener = UnixListener::bind(dir.path().join("proxy.sock")).unwrap();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&frames);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let (seen, answer) = (Arc::clone(&seen), Arc::clone(&answer));
            tokio::spawn(async move {
                let mut len = [0u8; 4];
                if s.read_exact(&mut len).await.is_err() {
                    return;
                }
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                s.read_exact(&mut body).await.unwrap();
                let frame = decode_proxy_frame(&body).unwrap();
                let reply = answer(&frame);
                seen.lock().unwrap().push(frame);
                tokio::time::sleep(delay).await;
                if let Some(reply) = reply {
                    let out = encode_proxy_reply(&reply).unwrap();
                    let _ = s.write_all(&(out.len() as u32).to_be_bytes()).await;
                    let _ = s.write_all(&out).await;
                }
            });
        }
    });
    FakeKernel { dir, frames }
}

pub(crate) fn journal() -> (Journal, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&lines);
    (Arc::new(move |l| seen.lock().unwrap().push(l)), lines)
}
