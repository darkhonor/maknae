//! The front end's side of the launch helper's protocol (#806): one control connection per
//! launcher, whose close is the helper's dead-man, and one launch connection per launch.
use crate::launch::{LaunchError, LaunchExit, LaunchInputs, Launched, Launcher};
use maknae_io::credential::LaunchCredentials;
use maknae_io::Zeroizing;
use maknae_launch_gate::{invocation_of, LaunchEnd, ToolOutput};
use maknae_proto::launch_wire::{
    decode_frame, encode_frame, frame_len, ControlDown, ControlUp, Framed, LaunchDown,
    LaunchInputsWire, LaunchOpen, LaunchRefusalCode, WireExit, NO_WORKSPACE, OUTPUT_CHUNK_MAX,
    WORKSPACE_ATTACHED,
};
use maknae_proto::{Bytes, LaunchSeq, LauncherId, TaskId, WireObligation};
use nix::errno::Errno;
use nix::sys::socket::{recv, MsgFlags};
use std::future::Future;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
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

#[derive(Clone, Copy)]
struct Bounds {
    accept: Duration,
    write: Duration,
    control: Duration,
}

const BOUNDS: Bounds = Bounds {
    accept: LAUNCH_ACCEPT_TIMEOUT,
    write: LAUNCH_WRITE_TIMEOUT,
    control: CONTROL_TIMEOUT,
};

/// A launcher over the helper's socket. It does not reconnect: once its control connection is
/// gone, every later launch is `Lost`.
pub struct HelperLauncher {
    socket: PathBuf,
    peer: u32,
    bounds: Bounds,
    id: LauncherId,
    seq: AtomicU64,
    control: Option<UnixStream>,
    lost: Arc<AtomicBool>,
}

impl HelperLauncher {
    /// Says `Hello` with a fresh random launcher id and waits for `Ready`. Only a helper running
    /// as the caller's own uid is spoken to, on this and every later connection.
    pub async fn connect(socket: &Path) -> Result<HelperLauncher, LaunchError> {
        Self::connect_as(socket, maknae_io::effective_uid()).await
    }

    async fn connect_as(socket: &Path, peer: u32) -> Result<HelperLauncher, LaunchError> {
        let mut id = [0u8; 16];
        maknae_crypto::random::fill(&mut id).map_err(|_| LaunchError::NoHelper)?;
        let id = LauncherId(id);
        let hello = async {
            let mut control = UnixStream::connect(socket)
                .await
                .map_err(|_| LaunchError::NoHelper)?;
            own_peer(&control, peer)?;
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
            peer,
            bounds: BOUNDS,
            id,
            seq: AtomicU64::new(0),
            control: Some(control),
            lost: Arc::default(),
        })
    }

    /// The helper said this launcher is unknown, or the control stream reads as closed. A peek
    /// consumes nothing, so the next stop still reads its own `Done`.
    pub fn control_lost(&self) -> bool {
        if self.lost.load(Ordering::SeqCst) {
            return true;
        }
        let Some(control) = &self.control else {
            return true;
        };
        let mut byte = [0u8; 1];
        match recv(
            control.as_raw_fd(),
            &mut byte,
            MsgFlags::MSG_PEEK.union(MsgFlags::MSG_DONTWAIT),
        ) {
            Ok(n) => n == 0,
            Err(e) => e != Errno::EAGAIN,
        }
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
        let answer = tokio::time::timeout(self.bounds.control, async {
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
        let peer = self.peer;
        let bounds = self.bounds;
        let lost = Arc::clone(&self.lost);
        async move {
            if !live {
                return Err(LaunchError::Lost);
            }
            let invocation = invocation_of(&signed).ok_or(LaunchError::Refused)?;
            let stream = UnixStream::connect(&socket)
                .await
                .map_err(|_| LaunchError::Lost)?;
            own_peer(&stream, peer)?;
            let stream = written(
                stream,
                bounds.write,
                open,
                signed,
                credentials,
                inputs,
                workspace,
            )
            .await?;
            let mut stream = UnixStream::from_std(stream).map_err(|_| LaunchError::Lost)?;
            let reply =
                tokio::time::timeout(bounds.accept, read_async::<LaunchDown>(&mut stream)).await;
            match reply {
                Ok(Ok(LaunchDown::Accepted)) => {
                    let (tx, rx) = oneshot::channel();
                    tokio::spawn(end_of(stream, tx, bounds.write));
                    Ok(Launched::new(invocation, rx))
                }
                Ok(Ok(LaunchDown::Refused {
                    code: LaunchRefusalCode::UnknownLauncher,
                })) => {
                    lost.store(true, Ordering::SeqCst);
                    Err(LaunchError::Lost)
                }
                Ok(Ok(LaunchDown::Refused { .. })) => Err(LaunchError::Refused),
                Ok(
                    Ok(LaunchDown::Exit { .. } | LaunchDown::Output { .. } | LaunchDown::Cut)
                    | Err(_),
                )
                | Err(_) => Err(LaunchError::Lost),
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

fn own_peer(stream: &UnixStream, uid: u32) -> Result<(), LaunchError> {
    match maknae_io::peercred::capture(stream) {
        Ok(cred) if cred.uid == uid => Ok(()),
        _ => Err(LaunchError::Refused),
    }
}

/// Writes every frame on a blocking thread that finishes even if the launch is dropped, so a
/// launch the helper registers always arrives whole. A frame that cannot be written shuts the
/// write side, and the helper answers with its refusal.
async fn written(
    stream: UnixStream,
    bound: Duration,
    open: LaunchOpen,
    signed: WireObligation,
    credentials: LaunchCredentials,
    inputs: LaunchInputs,
    workspace: Option<OwnedFd>,
) -> Result<std::os::unix::net::UnixStream, LaunchError> {
    let mut stream = stream.into_std().map_err(|_| LaunchError::Lost)?;
    stream
        .set_nonblocking(false)
        .and_then(|()| stream.set_write_timeout(Some(bound)))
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
        () = tokio::time::sleep(bound) => {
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

/// The helper sends a launch's output only once the tool has exited, so from its first frame
/// the rest, through the exit, must arrive within `within`.
async fn end_of(mut stream: UnixStream, tx: oneshot::Sender<LaunchEnd>, within: Duration) {
    let mut output = ToolOutput::preallocated();
    let mut deadline = None;
    let exit = loop {
        let read = read_async::<LaunchDown>(&mut stream);
        let down = match deadline {
            None => read.await,
            Some(by) => match tokio::time::timeout_at(by, read).await {
                Ok(down) => down,
                Err(_) => return,
            },
        };
        deadline.get_or_insert_with(|| tokio::time::Instant::now() + within);
        match down {
            Ok(LaunchDown::Output { stream, bytes }) if bytes.0.len() <= OUTPUT_CHUNK_MAX => {
                output.append(stream, &bytes.0);
            }
            Ok(LaunchDown::Cut) => output.cut = true,
            Ok(LaunchDown::Exit {
                exit: WireExit::Code(code),
            }) => break LaunchExit::Code(code),
            Ok(LaunchDown::Exit {
                exit: WireExit::Stopped,
            }) => break LaunchExit::Stopped,
            Ok(LaunchDown::Exit {
                exit: WireExit::NotStarted { code },
            }) => break LaunchExit::NotStarted(code),
            Ok(LaunchDown::Accepted | LaunchDown::Refused { .. } | LaunchDown::Output { .. })
            | Err(_) => return,
        }
    };
    let _ = tx.send(LaunchEnd { exit, output });
}

pub(crate) async fn read_async<T: Framed>(stream: &mut UnixStream) -> io::Result<T> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).await?;
    let len = frame_len::<T>(prefix).map_err(io::Error::other)?;
    let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    stream.read_exact(&mut frame[4..]).await?;
    decode_frame::<T>(&frame).map_err(io::Error::other)
}

pub(crate) async fn write_async<T: Framed>(stream: &mut UnixStream, v: &T) -> io::Result<()> {
    let frame = encode_frame(v).map_err(io::Error::other)?;
    stream.write_all(&frame).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_launch_gate::TOOL_OUTPUT_MAX;
    use maknae_proto::launch_wire::{OutputStream, OUTPUT_FRAME_MAX};
    use maknae_proto::{InvocationId, WireAttr};
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use tokio::net::UnixListener;

    #[derive(Default)]
    struct Seen {
        ups: Vec<ControlUp>,
        opens: Vec<LaunchOpen>,
        controls_closed: usize,
        held: Vec<std::os::unix::net::UnixStream>,
    }

    struct Fake {
        socket: PathBuf,
        seen: Arc<Mutex<Seen>>,
        _dir: tempfile::TempDir,
    }

    enum Reply {
        Down(LaunchDown),
        Raw(Vec<u8>),
    }

    /// One launch connection's answer; `hold` keeps it open, unread, once the replies are sent.
    #[derive(Default)]
    struct Script {
        replies: Vec<Reply>,
        hold: bool,
    }

    fn downs(downs: impl IntoIterator<Item = LaunchDown>) -> Script {
        Script {
            replies: downs.into_iter().map(Reply::Down).collect(),
            hold: false,
        }
    }

    fn held(replies: Vec<Reply>) -> Script {
        Script {
            replies,
            hold: true,
        }
    }

    impl Fake {
        fn seen<R>(&self, f: impl FnOnce(&Seen) -> R) -> R {
            f(&self.seen.lock().unwrap())
        }
    }

    /// A helper that answers `Hello` with `hello` (closing on `None`), every stop with `stop`
    /// (never answering on `None`), and each launch connection, in turn, with the next script.
    fn fake(hello: Option<ControlDown>, stop: Option<ControlDown>, launches: Vec<Script>) -> Fake {
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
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
        stop: Option<ControlDown>,
        seen: Arc<Mutex<Seen>>,
        launches: Arc<Mutex<std::vec::IntoIter<Script>>>,
    ) {
        let mut prefix = [0u8; 4];
        stream.read_exact(&mut prefix).await.unwrap();
        let mut frame = prefix.to_vec();
        frame.resize(4 + frame_len::<ControlUp>(prefix).unwrap(), 0);
        stream.read_exact(&mut frame[4..]).await.unwrap();
        if let Ok(open) = decode_frame::<LaunchOpen>(&frame) {
            seen.lock().unwrap().opens.push(open);
            let script = launches.lock().unwrap().next().unwrap_or_default();
            for reply in script.replies {
                match reply {
                    Reply::Down(down) => write_async(&mut stream, &down).await.unwrap(),
                    Reply::Raw(bytes) => stream.write_all(&bytes).await.unwrap(),
                }
            }
            if script.hold {
                seen.lock().unwrap().held.push(stream.into_std().unwrap());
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
            let Some(stop) = stop else {
                continue;
            };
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

    fn refused(code: LaunchRefusalCode) -> Script {
        downs([LaunchDown::Refused { code }])
    }

    #[tokio::test]
    async fn connect_without_a_helper_is_no_helper() {
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let got = HelperLauncher::connect(&dir.path().join("launch.sock")).await;
        assert_eq!(got.err(), Some(LaunchError::NoHelper));
    }

    #[tokio::test]
    async fn a_hello_the_helper_refuses_or_never_answers_is_not_a_launcher() {
        let refusing = fake(Some(ControlDown::Refused), Some(ControlDown::Done), vec![]);
        let got = HelperLauncher::connect(&refusing.socket).await;
        assert_eq!(got.err(), Some(LaunchError::Refused));
        let silent = fake(None, Some(ControlDown::Done), vec![]);
        let got = HelperLauncher::connect(&silent.socket).await;
        assert_eq!(got.err(), Some(LaunchError::NoHelper));
    }

    #[tokio::test]
    async fn a_helper_listening_as_another_uid_is_refused_on_every_connection() {
        let f = fake(
            Some(ControlDown::Ready),
            Some(ControlDown::Done),
            vec![downs([LaunchDown::Accepted])],
        );
        let me = maknae_io::effective_uid();
        let got = HelperLauncher::connect_as(&f.socket, me.wrapping_add(1)).await;
        assert_eq!(got.err(), Some(LaunchError::Refused));
        f.seen(|s| assert!(s.opens.is_empty()));
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        assert_eq!(l.peer, me);
        l.peer = me.wrapping_add(1);
        assert_eq!(
            launch(&mut l, signed(1)).await.unwrap_err(),
            LaunchError::Refused
        );
        f.seen(|s| assert!(s.opens.is_empty()));
        l.peer = me;
        assert!(launch(&mut l, signed(2)).await.is_ok());
    }

    #[tokio::test]
    async fn each_launcher_says_hello_with_its_own_id() {
        let f = fake(Some(ControlDown::Ready), Some(ControlDown::Done), vec![]);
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
            Some(ControlDown::Done),
            vec![
                refused(LaunchRefusalCode::Inputs),
                downs([LaunchDown::Accepted]),
                Script::default(),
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
            Some(ControlDown::Done),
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
        let f = fake(Some(ControlDown::Ready), Some(ControlDown::Refused), vec![]);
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
        let f = fake(Some(ControlDown::Ready), Some(ControlDown::Done), vec![]);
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
            Some(ControlDown::Done),
            vec![
                downs([LaunchDown::Accepted, exit(WireExit::Code(7))]),
                downs([LaunchDown::Accepted, exit(WireExit::Stopped)]),
                downs([
                    LaunchDown::Accepted,
                    exit(WireExit::NotStarted {
                        code: LaunchRefusalCode::Runtime,
                    }),
                ]),
                downs([LaunchDown::Accepted]),
                downs([LaunchDown::Accepted, LaunchDown::Accepted]),
                downs([exit(WireExit::Code(0))]),
            ],
        );
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        for (n, want) in [
            (1, Ok(LaunchExit::Code(7))),
            (2, Ok(LaunchExit::Stopped)),
            (3, Ok(LaunchExit::NotStarted(LaunchRefusalCode::Runtime))),
            (4, Err(LaunchError::Lost)),
            (5, Err(LaunchError::Lost)),
        ] {
            let launched = launch(&mut l, signed(n)).await.unwrap();
            assert_eq!(launched.invocation, InvocationId([n; 16]));
            assert_eq!(launched.end().await.map(|e| e.exit), want, "{n}");
        }
        assert_eq!(
            launch(&mut l, signed(6)).await.unwrap_err(),
            LaunchError::Lost
        );
        assert_eq!(
            launch(&mut l, signed(6)).await.unwrap_err(),
            LaunchError::Lost
        );
    }

    fn out(stream: OutputStream, bytes: &[u8]) -> LaunchDown {
        LaunchDown::Output {
            stream,
            bytes: Bytes::new(Zeroizing::new(bytes.to_vec())),
        }
    }

    fn chunks(stream: OutputStream, n: usize) -> impl Iterator<Item = LaunchDown> {
        (0..n.div_ceil(OUTPUT_CHUNK_MAX)).map(move |i| {
            out(
                stream,
                &vec![b'o'; OUTPUT_CHUNK_MAX.min(n - i * OUTPUT_CHUNK_MAX)],
            )
        })
    }

    #[tokio::test]
    async fn the_helper_launcher_collects_output_then_the_exit() {
        let exit = |exit| LaunchDown::Exit { exit };
        let f = fake(
            Some(ControlDown::Ready),
            Some(ControlDown::Done),
            vec![
                downs([
                    LaunchDown::Accepted,
                    out(OutputStream::Stdout, b"one "),
                    out(OutputStream::Stderr, b"err"),
                    out(OutputStream::Stdout, b"two"),
                    exit(WireExit::Code(2)),
                ]),
                downs([LaunchDown::Accepted, out(OutputStream::Stdout, b"x")]),
            ],
        );
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        let end = launch(&mut l, signed(1))
            .await
            .unwrap()
            .end()
            .await
            .unwrap();
        assert_eq!(end.exit, LaunchExit::Code(2));
        assert_eq!(end.output.stdout.as_slice(), b"one two");
        assert_eq!(end.output.stderr.as_slice(), b"err");
        assert!(!end.output.cut);
        assert_eq!(end.output.stdout.capacity(), TOOL_OUTPUT_MAX);
        assert_eq!(end.output.stderr.capacity(), TOOL_OUTPUT_MAX);
        let lost = launch(&mut l, signed(2)).await.unwrap().end().await;
        assert_eq!(lost, Err(LaunchError::Lost));
    }

    #[tokio::test]
    async fn output_that_stops_short_of_its_exit_is_lost_at_the_write_bound() {
        let f = fake(
            Some(ControlDown::Ready),
            Some(ControlDown::Done),
            vec![
                held(vec![
                    Reply::Down(LaunchDown::Accepted),
                    Reply::Down(out(OutputStream::Stdout, b"half")),
                ]),
                held(vec![Reply::Down(LaunchDown::Accepted)]),
            ],
        );
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        short(&mut l);
        let launched = launch(&mut l, signed(1)).await.unwrap();
        let at = std::time::Instant::now();
        let end = tokio::time::timeout(Duration::from_secs(5), launched.end())
            .await
            .expect("the bound ends it");
        assert_eq!(end, Err(LaunchError::Lost));
        assert!(
            at.elapsed() >= Duration::from_millis(200),
            "{:?}",
            at.elapsed()
        );
        let running = launch(&mut l, signed(2)).await.unwrap();
        let waiting = tokio::time::timeout(Duration::from_millis(600), running.end()).await;
        assert!(
            waiting.is_err(),
            "a running tool's first frame has no bound"
        );
    }

    #[tokio::test]
    async fn bytes_past_the_cap_set_cut_and_are_dropped() {
        let exit = LaunchDown::Exit {
            exit: WireExit::Code(0),
        };
        let mut over = vec![LaunchDown::Accepted];
        over.extend(chunks(OutputStream::Stdout, TOOL_OUTPUT_MAX - 10));
        over.push(out(OutputStream::Stderr, b"0123456789abcdef"));
        over.push(out(OutputStream::Stdout, b"more"));
        over.push(exit);
        let mut flagged = vec![LaunchDown::Accepted, out(OutputStream::Stdout, b"a")];
        flagged.extend([
            LaunchDown::Cut,
            LaunchDown::Exit {
                exit: WireExit::Code(0),
            },
        ]);
        let mut oversized = vec![LaunchDown::Accepted];
        oversized.push(out(OutputStream::Stdout, &vec![b'o'; OUTPUT_CHUNK_MAX + 1]));
        oversized.push(LaunchDown::Exit {
            exit: WireExit::Code(0),
        });
        let f = fake(
            Some(ControlDown::Ready),
            Some(ControlDown::Done),
            vec![downs(over), downs(flagged), downs(oversized)],
        );
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        let end = launch(&mut l, signed(1))
            .await
            .unwrap()
            .end()
            .await
            .unwrap();
        assert!(end.output.cut);
        assert_eq!(end.output.stdout.len(), TOOL_OUTPUT_MAX - 10);
        assert_eq!(end.output.stderr.as_slice(), b"0123456789");
        assert_eq!(end.output.stdout.capacity(), TOOL_OUTPUT_MAX);
        let end = launch(&mut l, signed(2))
            .await
            .unwrap()
            .end()
            .await
            .unwrap();
        assert!(end.output.cut);
        assert_eq!(end.output.stdout.as_slice(), b"a");
        let lost = launch(&mut l, signed(3)).await.unwrap().end().await;
        assert_eq!(lost, Err(LaunchError::Lost));
    }

    fn short(l: &mut HelperLauncher) {
        l.bounds = Bounds {
            accept: Duration::from_millis(200),
            write: Duration::from_millis(200),
            control: Duration::from_millis(200),
        };
    }

    #[tokio::test]
    async fn a_launch_the_helper_never_answers_is_lost_at_the_accept_bound() {
        let f = fake(
            Some(ControlDown::Ready),
            Some(ControlDown::Done),
            vec![held(vec![])],
        );
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        short(&mut l);
        let at = std::time::Instant::now();
        assert_eq!(
            launch(&mut l, signed(1)).await.unwrap_err(),
            LaunchError::Lost
        );
        assert!(
            at.elapsed() >= Duration::from_millis(200),
            "{:?}",
            at.elapsed()
        );
        assert_eq!(f.seen(|s| s.opens.len()), 1);
    }

    #[tokio::test]
    async fn a_refused_stop_closes_the_control_connection() {
        let f = fake(Some(ControlDown::Ready), Some(ControlDown::Refused), vec![]);
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        l.stop_task(maknae_proto::TaskId([1; 16])).await;
        until("the control connection closes", || {
            f.seen(|s| s.controls_closed == 1)
        })
        .await;
        assert_eq!(
            launch(&mut l, signed(1)).await.unwrap_err(),
            LaunchError::Lost
        );
        f.seen(|s| assert!(s.opens.is_empty()));
    }

    #[tokio::test]
    async fn a_stop_met_with_silence_times_out_and_closes_the_control_connection() {
        let f = fake(Some(ControlDown::Ready), None, vec![]);
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        short(&mut l);
        tokio::time::timeout(Duration::from_secs(5), l.stop_all())
            .await
            .expect("the stop ends at its bound");
        until("the control connection closes", || {
            f.seen(|s| s.controls_closed == 1)
        })
        .await;
        assert_eq!(
            launch(&mut l, signed(1)).await.unwrap_err(),
            LaunchError::Lost
        );
        f.seen(|s| {
            assert_eq!(s.ups.len(), 1);
            assert!(s.opens.is_empty());
        });
    }

    #[test]
    fn a_launch_whose_frames_are_never_read_is_lost_and_its_writer_released() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let f = rt.block_on(async {
            let f = fake(
                Some(ControlDown::Ready),
                Some(ControlDown::Done),
                vec![held(vec![])],
            );
            let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
            short(&mut l);
            let inputs = LaunchInputs {
                stdin: Some(Zeroizing::new(vec![b's'; 900_000])),
                files: vec![],
            };
            let at = std::time::Instant::now();
            let got = tokio::time::timeout(
                Duration::from_secs(5),
                l.launch(signed(1), LaunchCredentials::new([1; 16]), inputs, None),
            )
            .await
            .expect("the launch ends at its write bound");
            assert_eq!(got.unwrap_err(), LaunchError::Lost);
            assert!(
                at.elapsed() >= Duration::from_millis(200),
                "{:?}",
                at.elapsed()
            );
            f
        });
        let at = std::time::Instant::now();
        drop(rt);
        assert_eq!(f.seen(|s| s.held.len()), 1);
        assert!(
            at.elapsed() < LAUNCH_WRITE_TIMEOUT / 2,
            "the writer stayed blocked for {:?}",
            at.elapsed()
        );
    }

    #[test]
    fn a_dropped_launch_whose_frames_are_never_read_releases_its_writer_at_the_bound() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let f = rt.block_on(async {
            let f = fake(
                Some(ControlDown::Ready),
                Some(ControlDown::Done),
                vec![held(vec![])],
            );
            let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
            short(&mut l);
            let inputs = LaunchInputs {
                stdin: Some(Zeroizing::new(vec![b's'; 900_000])),
                files: vec![],
            };
            let dropped = tokio::time::timeout(
                Duration::from_millis(50),
                l.launch(signed(1), LaunchCredentials::new([1; 16]), inputs, None),
            )
            .await;
            assert!(dropped.is_err(), "the launch is dropped mid-write");
            f
        });
        let at = std::time::Instant::now();
        drop(rt);
        assert!(
            at.elapsed() < LAUNCH_WRITE_TIMEOUT / 2,
            "the writer stayed blocked for {:?}",
            at.elapsed()
        );
        drop(f);
    }

    #[tokio::test]
    async fn a_timed_out_launch_keeps_the_control_connection() {
        let f = fake(
            Some(ControlDown::Ready),
            Some(ControlDown::Done),
            vec![held(vec![]), downs([LaunchDown::Accepted])],
        );
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        short(&mut l);
        assert_eq!(
            launch(&mut l, signed(1)).await.unwrap_err(),
            LaunchError::Lost
        );
        assert!(!l.control_lost());
        assert!(launch(&mut l, signed(2)).await.is_ok());
        assert!(!l.control_lost());
        f.seen(|s| {
            assert_eq!(s.controls_closed, 0);
            assert_eq!(s.opens.len(), 2);
        });
    }

    #[tokio::test]
    async fn stop_still_gets_done() {
        let f = fake(Some(ControlDown::Ready), Some(ControlDown::Done), vec![]);
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        let at = std::time::Instant::now();
        l.stop_task(TaskId([2; 16])).await;
        l.stop_all().await;
        assert!(at.elapsed() < CONTROL_TIMEOUT / 4, "{:?}", at.elapsed());
        assert!(!l.control_lost());
        f.seen(|s| {
            assert_eq!(s.ups.len(), 2);
            assert_eq!(s.controls_closed, 0);
        });
        let silent = fake(Some(ControlDown::Ready), None, vec![]);
        let mut l = HelperLauncher::connect(&silent.socket).await.unwrap();
        short(&mut l);
        assert!(!l.control_lost());
        l.stop_all().await;
        assert!(l.control_lost());
    }

    /// A helper that answers `Hello` with `Ready`, sends `extra`, then holds the control stream
    /// open for `hold` before it closes it.
    fn closing(extra: Vec<u8>, hold: Duration) -> (PathBuf, tempfile::TempDir) {
        maknae_crypto::init().unwrap();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let socket = dir.path().join("launch.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_async::<ControlUp>(&mut stream).await.unwrap();
            write_async(&mut stream, &ControlDown::Ready).await.unwrap();
            stream.write_all(&extra).await.unwrap();
            tokio::time::sleep(hold).await;
        });
        (socket, dir)
    }

    #[tokio::test]
    async fn a_closed_control_stream_is_lost_without_reading_it() {
        let (socket, _dir) = closing(vec![], Duration::ZERO);
        let l = HelperLauncher::connect(&socket).await.unwrap();
        until("the control stream reads as lost", || l.control_lost()).await;
        assert!(!l.lost.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn an_open_control_stream_with_bytes_waiting_is_not_lost() {
        let (socket, _dir) = closing(vec![0, 0, 0, 1], Duration::from_secs(5));
        let mut l = HelperLauncher::connect(&socket).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!l.control_lost());
        assert!(!l.control_lost());
        let mut waiting = [9u8; 4];
        tokio::time::timeout(
            Duration::from_secs(1),
            l.control.as_mut().unwrap().read_exact(&mut waiting),
        )
        .await
        .expect("the peek consumed nothing")
        .unwrap();
        assert_eq!(waiting, [0, 0, 0, 1]);
    }

    #[tokio::test]
    async fn an_unknown_launcher_reads_as_lost() {
        let f = fake(
            Some(ControlDown::Ready),
            Some(ControlDown::Done),
            vec![refused(LaunchRefusalCode::UnknownLauncher)],
        );
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        assert!(!l.control_lost());
        let _ = launch(&mut l, signed(1)).await;
        assert!(l.control_lost());
    }

    #[tokio::test]
    async fn a_reply_longer_than_its_cap_is_lost_before_its_body_is_read() {
        let over = (OUTPUT_FRAME_MAX as u32 + 1).to_be_bytes().to_vec();
        let f = fake(
            Some(ControlDown::Ready),
            Some(ControlDown::Done),
            vec![
                held(vec![Reply::Raw(over.clone())]),
                held(vec![Reply::Down(LaunchDown::Accepted), Reply::Raw(over)]),
            ],
        );
        let mut l = HelperLauncher::connect(&f.socket).await.unwrap();
        let at = std::time::Instant::now();
        assert_eq!(
            launch(&mut l, signed(1)).await.unwrap_err(),
            LaunchError::Lost
        );
        let launched = launch(&mut l, signed(2)).await.unwrap();
        let end = tokio::time::timeout(Duration::from_secs(2), launched.end())
            .await
            .expect("the exit is refused without waiting for a body");
        assert_eq!(end, Err(LaunchError::Lost));
        assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
    }
}
