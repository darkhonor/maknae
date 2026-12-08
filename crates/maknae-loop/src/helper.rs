//! The front end's side of the launch helper's protocol (#806): one control connection per
//! launcher, whose close is the helper's dead-man, and one launch connection per launch.
use crate::launch::{LaunchError, LaunchExit, LaunchInputs, Launched, Launcher};
use maknae_io::credential::LaunchCredentials;
use maknae_io::Zeroizing;
use maknae_launch_gate::invocation_of;
use maknae_proto::launch_wire::{
    decode_frame, encode_frame, frame_len, ControlDown, ControlUp, Framed, LaunchDown,
    LaunchInputsWire, LaunchOpen, LaunchRefusalCode, WireExit, NO_WORKSPACE, WORKSPACE_ATTACHED,
};
use maknae_proto::{Bytes, LaunchSeq, LauncherId, TaskId, WireObligation};
use std::future::Future;
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::oneshot;

/// How long a launch waits for `Accepted` or `Refused` once its frames are written; the helper
/// starts the launch's target before it answers.
pub const LAUNCH_ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a launch's frames may take to write: the helper's own read window.
pub const LAUNCH_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long `connect`, `stop_task` or `stop_all` waits for the helper's answer.
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// A launcher over the helper's socket. It does not reconnect: once its control connection is
/// gone, every later launch is `Lost`.
pub struct HelperLauncher {
    socket: PathBuf,
    id: LauncherId,
    seq: AtomicU64,
    control: Option<UnixStream>,
    lost: Arc<AtomicBool>,
}

impl HelperLauncher {
    /// Says `Hello` with a fresh random launcher id and waits for `Ready`.
    pub async fn connect(socket: &Path) -> Result<HelperLauncher, LaunchError> {
        let mut id = [0u8; 16];
        maknae_crypto::random::fill(&mut id).map_err(|_| LaunchError::NoHelper)?;
        let id = LauncherId(id);
        let hello = async {
            let mut control = UnixStream::connect(socket)
                .await
                .map_err(|_| LaunchError::NoHelper)?;
            write_async(&mut control, &ControlUp::Hello { launcher: id })
                .await
                .map_err(|_| LaunchError::NoHelper)?;
            match read_async::<ControlDown>(&mut control).await {
                Ok(ControlDown::Ready) => Ok(control),
                Ok(_) => Err(LaunchError::Refused),
                Err(_) => Err(LaunchError::NoHelper),
            }
        };
        let control = tokio::time::timeout(CONTROL_TIMEOUT, hello)
            .await
            .unwrap_or(Err(LaunchError::NoHelper))?;
        Ok(HelperLauncher {
            socket: socket.to_path_buf(),
            id,
            seq: AtomicU64::new(0),
            control: Some(control),
            lost: Arc::default(),
        })
    }

    fn live(&mut self) -> bool {
        if self.lost.load(Ordering::SeqCst) {
            self.control = None;
        }
        self.control.is_some()
    }

    fn last_assigned(&self) -> LaunchSeq {
        LaunchSeq(self.seq.load(Ordering::SeqCst))
    }

    /// A stop the helper does not confirm closes the control connection, and the helper's
    /// dead-man then stops everything this launcher started.
    async fn stop(&mut self, up: ControlUp) {
        if !self.live() {
            return;
        }
        let Some(mut control) = self.control.take() else {
            return;
        };
        let answer = tokio::time::timeout(CONTROL_TIMEOUT, async {
            write_async(&mut control, &up).await?;
            read_async::<ControlDown>(&mut control).await
        })
        .await;
        match answer {
            Ok(Ok(ControlDown::Done)) => self.control = Some(control),
            _ => self.lost.store(true, Ordering::SeqCst),
        }
    }
}

impl Launcher for HelperLauncher {
    fn launch(
        &mut self,
        signed: WireObligation,
        credentials: LaunchCredentials,
        inputs: LaunchInputs,
        workspace: Option<OwnedFd>,
    ) -> impl Future<Output = Result<Launched, LaunchError>> + Send {
        let seq = LaunchSeq(self.seq.fetch_add(1, Ordering::SeqCst) + 1);
        let live = self.live();
        let open = LaunchOpen {
            launcher: self.id,
            seq,
        };
        let socket = self.socket.clone();
        let lost = Arc::clone(&self.lost);
        async move {
            if !live {
                return Err(LaunchError::Lost);
            }
            let invocation = invocation_of(&signed).ok_or(LaunchError::Refused)?;
            let stream = UnixStream::connect(&socket)
                .await
                .map_err(|_| LaunchError::Lost)?;
            let stream = written(stream, open, signed, credentials, inputs, workspace).await?;
            let mut stream = UnixStream::from_std(stream).map_err(|_| LaunchError::Lost)?;
            let reply =
                tokio::time::timeout(LAUNCH_ACCEPT_TIMEOUT, read_async::<LaunchDown>(&mut stream))
                    .await;
            match reply {
                Ok(Ok(LaunchDown::Accepted)) => {
                    let (tx, rx) = oneshot::channel();
                    tokio::spawn(exit_of(stream, tx));
                    Ok(Launched::new(invocation, rx))
                }
                Ok(Ok(LaunchDown::Refused {
                    code: LaunchRefusalCode::UnknownLauncher,
                })) => {
                    lost.store(true, Ordering::SeqCst);
                    Err(LaunchError::Lost)
                }
                Ok(Ok(LaunchDown::Refused { .. })) => Err(LaunchError::Refused),
                Ok(Ok(LaunchDown::Exit { .. }) | Err(_)) | Err(_) => Err(LaunchError::Lost),
            }
        }
    }

    async fn stop_task(&mut self, task: TaskId) {
        let through = self.last_assigned();
        self.stop(ControlUp::StopTask { task, through }).await;
    }

    async fn stop_all(&mut self) {
        let through = self.last_assigned();
        self.stop(ControlUp::StopAll { through }).await;
    }
}

/// Writes every frame on a blocking thread that finishes even if the launch is dropped, so a
/// launch the helper registers always arrives whole. A frame that cannot be written shuts the
/// write side, and the helper answers with its refusal.
async fn written(
    stream: UnixStream,
    open: LaunchOpen,
    signed: WireObligation,
    credentials: LaunchCredentials,
    inputs: LaunchInputs,
    workspace: Option<OwnedFd>,
) -> Result<std::os::unix::net::UnixStream, LaunchError> {
    let mut stream = stream.into_std().map_err(|_| LaunchError::Lost)?;
    stream
        .set_nonblocking(false)
        .and_then(|()| stream.set_write_timeout(Some(LAUNCH_WRITE_TIMEOUT)))
        .map_err(|_| LaunchError::Lost)?;
    let watched = stream.try_clone().map_err(|_| LaunchError::Lost)?;
    let mut writing = tokio::task::spawn_blocking(move || {
        if write_frames(&mut stream, &open, &signed, credentials, inputs, workspace).is_err() {
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
        stream
    });
    let stream = tokio::select! {
        done = &mut writing => done,
        () = tokio::time::sleep(LAUNCH_WRITE_TIMEOUT) => {
            let _ = watched.shutdown(std::net::Shutdown::Both);
            return Err(LaunchError::Lost);
        }
    }
    .map_err(|_| LaunchError::Lost)?;
    stream
        .set_nonblocking(true)
        .map_err(|_| LaunchError::Lost)?;
    Ok(stream)
}

fn write_frames(
    stream: &mut std::os::unix::net::UnixStream,
    open: &LaunchOpen,
    signed: &WireObligation,
    credentials: LaunchCredentials,
    inputs: LaunchInputs,
    workspace: Option<OwnedFd>,
) -> io::Result<()> {
    stream.write_all(&encode_frame(open).map_err(io::Error::other)?)?;
    stream.write_all(&encode_frame(signed).map_err(io::Error::other)?)?;
    credentials.send(stream)?;
    let inputs = LaunchInputsWire {
        stdin: inputs.stdin.map(Bytes::new),
        files: inputs
            .files
            .into_iter()
            .map(|(path, b)| (path, Bytes::new(b)))
            .collect(),
    };
    stream.write_all(&encode_frame(&inputs).map_err(io::Error::other)?)?;
    let sent = match workspace {
        None => stream.write(&[NO_WORKSPACE])?,
        Some(fd) => maknae_io::send_delegated(stream.as_fd(), &[WORKSPACE_ATTACHED], fd.as_fd())?,
    };
    match sent {
        1 => Ok(()),
        _ => Err(io::ErrorKind::WriteZero.into()),
    }
}

async fn exit_of(mut stream: UnixStream, tx: oneshot::Sender<LaunchExit>) {
    let exit = match read_async::<LaunchDown>(&mut stream).await {
        Ok(LaunchDown::Exit {
            exit: WireExit::Code(code),
        }) => LaunchExit::Code(code),
        Ok(LaunchDown::Exit {
            exit: WireExit::Stopped,
        }) => LaunchExit::Stopped,
        Ok(LaunchDown::Accepted | LaunchDown::Refused { .. }) | Err(_) => return,
    };
    let _ = tx.send(exit);
}

async fn read_async<T: Framed>(stream: &mut UnixStream) -> io::Result<T> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).await?;
    let len = frame_len::<T>(prefix).map_err(io::Error::other)?;
    let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    stream.read_exact(&mut frame[4..]).await?;
    decode_frame::<T>(&frame).map_err(io::Error::other)
}

async fn write_async<T: Framed>(stream: &mut UnixStream, v: &T) -> io::Result<()> {
    let frame = encode_frame(v).map_err(io::Error::other)?;
    stream.write_all(&frame).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_proto::{InvocationId, WireAttr};
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use tokio::net::UnixListener;

    #[derive(Default)]
    struct Seen {
        ups: Vec<ControlUp>,
        opens: Vec<LaunchOpen>,
        controls_closed: usize,
    }

    struct Fake {
        socket: PathBuf,
        seen: Arc<Mutex<Seen>>,
        _dir: tempfile::TempDir,
    }

    impl Fake {
        fn seen<R>(&self, f: impl FnOnce(&Seen) -> R) -> R {
            f(&self.seen.lock().unwrap())
        }
    }

    /// A helper that answers `Hello` with `hello` (closing on `None`), every stop with `stop`,
    /// and each launch connection, in turn, with the next of `launches` before it closes.
    fn fake(hello: Option<ControlDown>, stop: ControlDown, launches: Vec<Vec<LaunchDown>>) -> Fake {
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("launch.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let launches = Arc::new(Mutex::new(launches.into_iter()));
        let shared = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let seen = Arc::clone(&shared);
                let launches = Arc::clone(&launches);
                tokio::spawn(async move {
                    answer(stream, hello, stop, seen, launches).await;
                });
            }
        });
        Fake {
            socket,
            seen,
            _dir: dir,
        }
    }

    async fn answer(
        mut stream: UnixStream,
        hello: Option<ControlDown>,
        stop: ControlDown,
        seen: Arc<Mutex<Seen>>,
        launches: Arc<Mutex<std::vec::IntoIter<Vec<LaunchDown>>>>,
    ) {
        let mut prefix = [0u8; 4];
        stream.read_exact(&mut prefix).await.unwrap();
        let mut frame = prefix.to_vec();
        frame.resize(4 + frame_len::<ControlUp>(prefix).unwrap(), 0);
        stream.read_exact(&mut frame[4..]).await.unwrap();
        if let Ok(open) = decode_frame::<LaunchOpen>(&frame) {
            seen.lock().unwrap().opens.push(open);
            let replies = launches.lock().unwrap().next().unwrap_or_default();
            for down in replies {
                write_async(&mut stream, &down).await.unwrap();
            }
            return;
        }
        assert!(matches!(
            decode_frame::<ControlUp>(&frame),
            Ok(ControlUp::Hello { .. })
        ));
        let Some(hello) = hello else {
            return;
        };
        write_async(&mut stream, &hello).await.unwrap();
        while let Ok(up) = read_async::<ControlUp>(&mut stream).await {
            seen.lock().unwrap().ups.push(up);
            if write_async(&mut stream, &stop).await.is_err() || stop != ControlDown::Done {
                break;
            }
        }
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
        seen.lock().unwrap().controls_closed += 1;
    }

    fn signed(id: u8) -> WireObligation {
        WireObligation {
            id: "tool.launch".into(),
            params: BTreeMap::from([(
                "invocation.id".to_string(),
                WireAttr::Str(InvocationId([id; 16]).to_hex()),
            )]),
            signature: None,
        }
    }

    async fn launch(l: &mut HelperLauncher, ob: WireObligation) -> Result<Launched, LaunchError> {
        let credentials = LaunchCredentials::new(invocation_of(&ob).map_or([0; 16], |i| i.0));
        tokio::time::timeout(
            Duration::from_secs(5),
            l.launch(ob, credentials, LaunchInputs::default(), None),
        )
        .await
        .expect("the launch answers")
    }

    async fn until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !cond() {
            assert!(std::time::Instant::now() < deadline, "never: {what}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn refused(code: LaunchRefusalCode) -> Vec<LaunchDown> {
        vec![LaunchDown::Refused { code }]
    }

    #[tokio::test]
    async fn connect_without_a_helper_is_no_helper() {
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let got = HelperLauncher::connect(&dir.path().join("launch.sock")).await;
        assert_eq!(got.err(), Some(LaunchError::NoHelper));
    }

    #[tokio::test]
    async fn a_hello_the_helper_refuses_or_never_answers_is_not_a_launcher() {
        let refusing = fake(Some(ControlDown::Refused), ControlDown::Done, vec![]);
        let got = HelperLauncher::connect(&refusing.socket).await;
        assert_eq!(got.err(), Some(LaunchError::Refused));
        let silent = fake(None, ControlDown::Done, vec![]);
        let got = HelperLauncher::connect(&silent.socket).await;
        assert_eq!(got.err(), Some(LaunchError::NoHelper));
    }

    #[tokio::test]
    async fn each_launcher_says_hello_with_its_own_id() {
        let f = fake(Some(ControlDown::Ready), ControlDown::Done, vec![]);
        let (one, two) = (
            HelperLauncher::connect(&f.socket).await.unwrap(),
            HelperLauncher::connect(&f.socket).await.unwrap(),
        );
        assert_ne!(one.id, two.id);
    }

    #[tokio::test]
    async fn stops_carry_the_last_assigned_seq_whatever_the_helper_answered() {
        let f = fake(
            Some(ControlDown::Ready),
            ControlDown::Done,
            vec![
                refused(LaunchRefusalCode::Inputs),
                vec![LaunchDown::Accepted],
                vec![],
            ],
        );
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        assert_eq!(
            launch(&mut l, signed(1)).await.unwrap_err(),
            LaunchError::Refused
        );
        assert!(launch(&mut l, signed(2)).await.is_ok());
        assert_eq!(
            launch(&mut l, signed(3)).await.unwrap_err(),
            LaunchError::Lost
        );
        let mut unnamed = signed(4);
        unnamed.params.clear();
        assert_eq!(
            launch(&mut l, unnamed).await.unwrap_err(),
            LaunchError::Refused
        );
        l.stop_task(TaskId([9; 16])).await;
        l.stop_all().await;
        let id = l.id;
        f.seen(|s| {
            assert_eq!(
                s.opens,
                [1, 2, 3].map(|n| LaunchOpen {
                    launcher: id,
                    seq: LaunchSeq(n)
                })
            );
            assert_eq!(
                s.ups,
                [
                    ControlUp::StopTask {
                        task: TaskId([9; 16]),
                        through: LaunchSeq(4)
                    },
                    ControlUp::StopAll {
                        through: LaunchSeq(4)
                    },
                ]
            );
        });
        assert!(l.live());
    }

    #[tokio::test]
    async fn an_unknown_launcher_is_lost_and_so_is_every_later_launch() {
        let f = fake(
            Some(ControlDown::Ready),
            ControlDown::Done,
            vec![refused(LaunchRefusalCode::UnknownLauncher)],
        );
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        assert_eq!(
            launch(&mut l, signed(1)).await.unwrap_err(),
            LaunchError::Lost
        );
        assert_eq!(
            launch(&mut l, signed(2)).await.unwrap_err(),
            LaunchError::Lost
        );
        l.stop_all().await;
        until("the control connection closes", || {
            f.seen(|s| s.controls_closed == 1)
        })
        .await;
        f.seen(|s| {
            assert_eq!(s.opens.len(), 1);
            assert!(s.ups.is_empty(), "{:?}", s.ups);
        });
    }

    #[tokio::test]
    async fn a_stop_the_helper_does_not_confirm_closes_the_control_connection() {
        let f = fake(Some(ControlDown::Ready), ControlDown::Refused, vec![]);
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        l.stop_task(TaskId([1; 16])).await;
        until("the control connection closes", || {
            f.seen(|s| s.controls_closed == 1)
        })
        .await;
        assert_eq!(
            launch(&mut l, signed(1)).await.unwrap_err(),
            LaunchError::Lost
        );
        l.stop_all().await;
        f.seen(|s| {
            assert!(s.opens.is_empty());
            assert_eq!(s.ups.len(), 1);
        });
    }

    #[tokio::test]
    async fn dropping_the_launcher_closes_its_control_connection() {
        let f = fake(Some(ControlDown::Ready), ControlDown::Done, vec![]);
        let l = HelperLauncher::connect(&f.socket).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(f.seen(|s| s.controls_closed), 0);
        drop(l);
        until("the control connection closes", || {
            f.seen(|s| s.controls_closed == 1)
        })
        .await;
    }

    #[tokio::test]
    async fn the_exit_is_read_from_the_helpers_last_frame() {
        let exit = |exit| LaunchDown::Exit { exit };
        let f = fake(
            Some(ControlDown::Ready),
            ControlDown::Done,
            vec![
                vec![LaunchDown::Accepted, exit(WireExit::Code(7))],
                vec![LaunchDown::Accepted, exit(WireExit::Stopped)],
                vec![LaunchDown::Accepted],
                vec![LaunchDown::Accepted, LaunchDown::Accepted],
                vec![exit(WireExit::Code(0))],
            ],
        );
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        for (n, want) in [
            (1, Ok(LaunchExit::Code(7))),
            (2, Ok(LaunchExit::Stopped)),
            (3, Err(LaunchError::Lost)),
            (4, Err(LaunchError::Lost)),
        ] {
            let launched = launch(&mut l, signed(n)).await.unwrap();
            assert_eq!(launched.invocation, InvocationId([n; 16]));
            assert_eq!(launched.exit().await, want, "{n}");
        }
        assert_eq!(
            launch(&mut l, signed(5)).await.unwrap_err(),
            LaunchError::Lost
        );
        assert_eq!(
            launch(&mut l, signed(5)).await.unwrap_err(),
            LaunchError::Lost
        );
    }
}
