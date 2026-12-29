//! The proxy channel to `maknaed`: one Unix-socket connection per frame, its listener's uid
//! checked before the first write, one length-prefixed frame out and one reply back.

use std::path::PathBuf;
use std::time::Duration;

use maknae_io::Zeroizing;
use maknae_proto::{decode_proxy_reply, encode_proxy, ProxyFrame, ProxyReply, PROXY_FRAME_MAX};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

pub(crate) const UNAVAILABLE: &str = "maknaed unavailable";

pub(crate) struct Kernel {
    pub(crate) path: PathBuf,
    pub(crate) expected_uid: u32,
    pub(crate) bound: Duration,
}

impl Kernel {
    /// The reply, or why there is none; the reason never carries frame content.
    pub(crate) async fn exchange(&self, frame: &ProxyFrame) -> Result<ProxyReply, String> {
        let body = encode_proxy(frame).map_err(|e| format!("encode: {e}"))?;
        tokio::time::timeout(self.bound, self.send(&body))
            .await
            .map_err(|_| "timed out".to_owned())?
    }

    async fn send(&self, body: &[u8]) -> Result<ProxyReply, String> {
        let mut stream = UnixStream::connect(&self.path)
            .await
            .map_err(|e| format!("connect: {e}"))?;
        if !matches!(
            maknae_io::peer_identity::listener_uid_is(&stream, self.expected_uid),
            Ok(true)
        ) {
            return Err("the socket's listener is not maknaed's".into());
        }
        let mut out = Zeroizing::new(Vec::with_capacity(4 + body.len()));
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        stream
            .write_all(&out)
            .await
            .map_err(|e| format!("write: {e}"))?;
        let read = |e: std::io::Error| format!("read: {e}");
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).await.map_err(read)?;
        let n = u32::from_be_bytes(len) as usize;
        if n > PROXY_FRAME_MAX {
            return Err(format!(
                "the reply is {n} bytes, over the {PROXY_FRAME_MAX}-byte cap"
            ));
        }
        let mut reply = Zeroizing::new(vec![0u8; n]);
        stream.read_exact(&mut reply).await.map_err(read)?;
        decode_proxy_reply(&reply).map_err(|e| format!("decode: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use maknae_proto::{ProxyIdentityHex, ProxyMethod, ScreenRule};
    use tokio::net::UnixListener;

    use super::*;
    use crate::test_fakes::{me, start};

    const SENTINEL: &str = "5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe0566";

    fn decide() -> ProxyFrame {
        ProxyFrame::Decide {
            identity: ProxyIdentityHex::new(Zeroizing::new(SENTINEL.into())).unwrap(),
            host: "example.com".into(),
            port: 443,
            peer_uid: Some(7),
            method: ProxyMethod::Connect,
        }
    }

    fn kernel(path: PathBuf, expected_uid: u32, ms: u64) -> Kernel {
        Kernel {
            path,
            expected_uid,
            bound: Duration::from_millis(ms),
        }
    }

    #[tokio::test]
    async fn one_frame_out_and_its_reply_back() {
        fn admit() -> ProxyReply {
            ProxyReply::Admit {
                ticket: "t".into(),
                capacity_key: "k".into(),
                expires_at_unix_ms: 9,
                screen: ScreenRule::Named,
                attribution: "subject=s; invocation=i".into(),
                scope: maknae_proto::desired::WorkScope {
                    uid: me(),
                    agent: None,
                    task: None,
                    since: 0,
                },
            }
        }
        let fake = start(Duration::ZERO, Arc::new(|_| Some(admit())));
        let k = kernel(fake.path(), me(), 5_000);
        assert_eq!(k.exchange(&decide()).await, Ok(admit()));
        assert_eq!(fake.taken(), vec![decide()]);
        let closed = ProxyFrame::Closed {
            ticket: "t".into(),
            reason: "done".into(),
            bytes_up: 1,
            bytes_down: 2,
            duration_ms: 3,
        };
        k.exchange(&closed).await.unwrap();
        assert_eq!(fake.taken(), vec![closed]);
    }

    #[tokio::test]
    async fn an_absent_socket_is_unavailable() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let k = kernel(dir.path().join("absent.sock"), me(), 5_000);
        let e = k.exchange(&decide()).await.unwrap_err();
        assert!(e.starts_with("connect: "), "{e}");
    }

    #[tokio::test]
    async fn a_listener_of_another_uid_is_refused_before_the_first_write() {
        let fake = start(Duration::ZERO, Arc::new(|_| Some(ProxyReply::Challenge)));
        let k = kernel(fake.path(), me().wrapping_add(1), 5_000);
        if me() == 0 {
            return;
        }
        assert_eq!(
            k.exchange(&decide()).await,
            Err("the socket's listener is not maknaed's".into())
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(fake.frames().is_empty());
    }

    #[tokio::test]
    async fn a_silent_kernel_times_out_within_the_bound() {
        let fake = start(Duration::from_secs(30), Arc::new(|_| None));
        let k = kernel(fake.path(), me(), 100);
        let started = std::time::Instant::now();
        assert_eq!(k.exchange(&decide()).await, Err("timed out".into()));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    async fn raw_reply(bytes: Vec<u8>) -> Result<ProxyReply, String> {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("raw.sock");
        let listener = UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut len = [0u8; 4];
            s.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut body).await.unwrap();
            let _ = s.write_all(&bytes).await;
        });
        kernel(path, me(), 5_000).exchange(&decide()).await
    }

    #[tokio::test]
    async fn an_oversize_length_is_refused_unread() {
        let len = (PROXY_FRAME_MAX as u32 + 1).to_be_bytes().to_vec();
        assert_eq!(
            raw_reply(len).await,
            Err(format!(
                "the reply is {} bytes, over the {PROXY_FRAME_MAX}-byte cap",
                PROXY_FRAME_MAX + 1
            ))
        );
    }

    #[tokio::test]
    async fn a_reply_of_exactly_the_cap_is_read_and_a_short_or_garbled_one_refused() {
        let mut at_cap = (PROXY_FRAME_MAX as u32).to_be_bytes().to_vec();
        at_cap.extend(vec![0xff; PROXY_FRAME_MAX]);
        let e = raw_reply(at_cap).await.unwrap_err();
        assert!(e.starts_with("decode: "), "{e}");
        let mut short = 8u32.to_be_bytes().to_vec();
        short.extend([0u8; 3]);
        let e = raw_reply(short).await.unwrap_err();
        assert!(e.starts_with("read: "), "{e}");
        let e = raw_reply(vec![0, 0]).await.unwrap_err();
        assert!(e.starts_with("read: "), "{e}");
    }

    #[tokio::test]
    async fn a_frame_too_large_to_encode_is_refused_before_connecting() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let k = kernel(dir.path().join("absent.sock"), me(), 5_000);
        let big = ProxyFrame::Closed {
            ticket: "t".repeat(PROXY_FRAME_MAX),
            reason: String::new(),
            bytes_up: 0,
            bytes_down: 0,
            duration_ms: 0,
        };
        let e = k.exchange(&big).await.unwrap_err();
        assert!(e.starts_with("encode: "), "{e}");
    }
}
