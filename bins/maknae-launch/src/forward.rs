//! The rootful helper's target (#845): each admitted launch is handed to `maknae-tool-run` on its
//! channel's runner socket, and the runner's exit frame ends the launch.
use crate::serve::read_blocking;
use crate::target::{BoxFuture, LaunchRequest, Running, Target, TargetError};
use maknae_io::Zeroizing;
use maknae_launch_gate::{LaunchInputs, ToolOutput};
use maknae_proto::component::RuntimeStep;
use maknae_proto::launch_wire::{
    encode_frame, Framed, LaunchDown, LaunchInputsWire, LaunchOpen, WireExit, NO_WORKSPACE,
    OUTPUT_CHUNK_MAX, WORKSPACE_ATTACHED,
};
use maknae_proto::Bytes;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;
use tokio::task::JoinHandle;

pub const RUNNER_STOP_WAIT: Duration = Duration::from_secs(30);
/// The runner decides a connection with up to three bounded lookups before it reads a frame.
pub const RUNNER_REPLY_WITHIN: Duration = Duration::from_secs(30);
/// A write can wait on those same lookups when the frames outgrow the socket's buffer.
pub const RUNNER_WRITE_WITHIN: Duration = RUNNER_REPLY_WITHIN;

pub struct Forwarding {
    pub socket: PathBuf,
    pub runner_uid: u32,
    pub say: fn(&str),
    pub stop_wait: Duration,
    /// One deadline for the whole reply, however its bytes arrive.
    pub reply_within: Duration,
}

impl Forwarding {
    pub fn to_runner(socket: PathBuf, say: fn(&str)) -> Self {
        Self {
            socket,
            runner_uid: 0,
            say,
            stop_wait: RUNNER_STOP_WAIT,
            reply_within: RUNNER_REPLY_WITHIN,
        }
    }
}

fn wire_inputs(inputs: &LaunchInputs) -> LaunchInputsWire {
    LaunchInputsWire {
        stdin: inputs.stdin.clone().map(Bytes::new),
        files: inputs
            .files
            .iter()
            .map(|(path, bytes)| (path.clone(), Bytes::new(bytes.clone())))
            .collect(),
    }
}

fn frame<T: Framed>(stream: &mut UnixStream, v: &T) -> io::Result<()> {
    let bytes: Zeroizing<Vec<u8>> = encode_frame(v).map_err(io::Error::other)?;
    stream.write_all(&bytes)
}

enum Handed {
    Refused(String),
    Lost(io::Error),
    /// The runner may have refused before reading everything; its answer is still to be read.
    Cut(UnixStream, io::Error),
}

impl Forwarding {
    fn connect(&self) -> Result<UnixStream, Handed> {
        let stream = UnixStream::connect(&self.socket).map_err(Handed::Lost)?;
        stream
            .set_write_timeout(Some(RUNNER_WRITE_WITHIN))
            .map_err(Handed::Lost)?;
        stream
            .set_read_timeout(Some(RUNNER_REPLY_WITHIN))
            .map_err(Handed::Lost)?;
        let uid = maknae_io::peercred::capture(&stream)
            .map_err(Handed::Lost)?
            .uid;
        if uid != self.runner_uid {
            return Err(Handed::Refused(format!(
                "the runner socket {} is served by uid {uid}, not by uid {}",
                self.socket.display(),
                self.runner_uid
            )));
        }
        Ok(stream)
    }

    /// The credentials are written from the caller's pinned copy; nothing here holds them.
    fn hand(&self, req: &LaunchRequest<'_>) -> Result<UnixStream, Handed> {
        let mut stream = self.connect()?;
        let open = LaunchOpen {
            launcher: req.launcher,
            seq: req.seq,
        };
        let sent = frame(&mut stream, &open)
            .and_then(|()| frame(&mut stream, req.signed))
            .and_then(|()| req.credentials.credentials().send_ref(&mut stream))
            .and_then(|()| frame(&mut stream, &wire_inputs(req.inputs)))
            .and_then(|()| match req.workspace {
                Some(ws) => {
                    maknae_io::send_delegated(stream.as_fd(), &[WORKSPACE_ATTACHED], ws.as_fd())
                        .map(drop)
                }
                None => stream.write_all(&[NO_WORKSPACE]),
            });
        match sent {
            Ok(()) => Ok(stream),
            Err(e) => Err(Handed::Cut(stream, e)),
        }
    }
}

fn lost() -> TargetError {
    TargetError::runtime(RuntimeStep::Runner)
}

fn exit_of(down: Option<LaunchDown>) -> Result<i32, TargetError> {
    match down {
        Some(LaunchDown::Exit {
            exit: WireExit::Code(code),
        }) => Ok(code),
        Some(LaunchDown::Exit {
            exit: WireExit::Stopped,
        }) => Err(TargetError::Stopped),
        Some(LaunchDown::Exit {
            exit: WireExit::NotStarted { code },
        }) => Err(TargetError::Refused(code)),
        Some(
            LaunchDown::Accepted
            | LaunchDown::Refused { .. }
            | LaunchDown::Output { .. }
            | LaunchDown::Cut,
        )
        | None => Err(lost()),
    }
}

/// The runner's frames up to its `Exit`; once its output begins, the rest must all arrive
/// within `within`.
fn forwarded(reading: &mut UnixStream, within: Duration) -> (Option<LaunchDown>, ToolOutput) {
    let mut output = ToolOutput::preallocated();
    let mut deadline = None;
    loop {
        let down = read_blocking::<LaunchDown>(reading);
        match down {
            Some(LaunchDown::Output { stream, bytes }) if bytes.0.len() <= OUTPUT_CHUNK_MAX => {
                output.append(stream, &bytes.0);
            }
            Some(LaunchDown::Cut) => output.cut = true,
            Some(LaunchDown::Exit { .. }) => return (down, output),
            Some(LaunchDown::Accepted | LaunchDown::Refused { .. } | LaunchDown::Output { .. })
            | None => return (None, ToolOutput::empty()),
        }
        let left = deadline
            .get_or_insert_with(|| std::time::Instant::now() + within)
            .checked_duration_since(std::time::Instant::now())
            .filter(|left| !left.is_zero());
        match left.map(|left| reading.set_read_timeout(Some(left))) {
            Some(Ok(())) => {}
            Some(Err(_)) | None => return (None, ToolOutput::empty()),
        }
    }
}

type Ended = (Option<LaunchDown>, ToolOutput);

struct Forwarded {
    hex: String,
    say: fn(&str),
    stop_wait: Duration,
    stream: UnixStream,
    exit: Option<JoinHandle<Ended>>,
    ended: Option<Result<i32, TargetError>>,
    output: Option<ToolOutput>,
}

impl Forwarded {
    async fn ended(&mut self) -> Result<i32, TargetError> {
        if let Some(ended) = &self.ended {
            return ended.clone();
        }
        let (read, output) = match self.exit.as_mut() {
            Some(exit) => exit.await.unwrap_or((None, ToolOutput::empty())),
            None => (None, ToolOutput::empty()),
        };
        self.exit = None;
        let ended = exit_of(read);
        self.output = ended.is_ok().then_some(output);
        self.ended.insert(ended).clone()
    }
}

impl Running for Forwarded {
    fn wait(&mut self) -> BoxFuture<'_, Result<i32, TargetError>> {
        Box::pin(self.ended())
    }

    fn output(&mut self) -> ToolOutput {
        self.output.take().unwrap_or_else(ToolOutput::empty)
    }

    fn kill(&mut self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self.stream.shutdown(std::net::Shutdown::Write);
            let wait = self.stop_wait;
            if tokio::time::timeout(wait, self.ended()).await.is_err() {
                (self.say)(&format!(
                    "maknae-launch: launch {} is lost: maknae-tool-run did not report it stopped within {}s",
                    self.hex,
                    wait.as_secs()
                ));
                let _ = self.stream.shutdown(std::net::Shutdown::Both);
            }
        })
    }
}

impl Target for Forwarding {
    fn start<'a>(
        &'a self,
        req: LaunchRequest<'a>,
    ) -> BoxFuture<'a, Result<Box<dyn Running>, TargetError>> {
        Box::pin(async move {
            let hex = req.admitted.invocation.to_hex();
            let refused = |why: String| {
                (self.say)(&format!("maknae-launch: launch {hex} refused: {why}"));
                lost()
            };
            let lost = |e: io::Error| {
                format!(
                    "it cannot be handed to maknae-tool-run on {}: {e}",
                    self.socket.display()
                )
            };
            let (stream, cut) = match tokio::task::block_in_place(|| self.hand(&req)) {
                Ok(stream) => (stream, None),
                Err(Handed::Refused(why)) => return Err(refused(why)),
                Err(Handed::Lost(e)) => return Err(refused(lost(e))),
                Err(Handed::Cut(stream, e)) => (stream, Some(e)),
            };
            let (mut reading, watched) = match (stream.try_clone(), stream.try_clone()) {
                (Ok(reading), Ok(watched)) => (reading, watched),
                (Err(e), _) | (_, Err(e)) => return Err(refused(e.to_string())),
            };
            let mut replied = tokio::task::spawn_blocking(move || {
                let reply = read_blocking::<LaunchDown>(&mut reading);
                (reply, reading)
            });
            let reply = tokio::select! {
                biased;
                reply = &mut replied => reply,
                () = tokio::time::sleep(self.reply_within) => {
                    let _ = watched.shutdown(std::net::Shutdown::Read);
                    replied.await
                }
            };
            drop(watched);
            let Ok((reply, mut reading)) = reply else {
                return Err(refused("the runner's reply was not read".into()));
            };
            match (reply, cut) {
                (Some(LaunchDown::Refused { code }), _) => {
                    (self.say)(&format!(
                        "maknae-launch: launch {hex} refused by maknae-tool-run: {}",
                        code.as_str()
                    ));
                    return Err(TargetError::Refused(code));
                }
                (_, Some(e)) => return Err(refused(lost(e))),
                (Some(LaunchDown::Accepted), None) => {}
                (
                    Some(LaunchDown::Exit { .. } | LaunchDown::Output { .. } | LaunchDown::Cut)
                    | None,
                    None,
                ) => return Err(refused("maknae-tool-run did not accept it".into())),
            }
            reading
                .set_read_timeout(None)
                .map_err(|e| refused(e.to_string()))?;
            let within = self.reply_within;
            let exit = tokio::task::spawn_blocking(move || forwarded(&mut reading, within));
            Ok(Box::new(Forwarded {
                hex,
                say: self.say,
                stop_wait: self.stop_wait,
                stream,
                exit: Some(exit),
                ended: None,
                output: None,
            }) as Box<dyn Running>)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::runner::{
        fake_runner, forwarding, launch, launch_carrying, said, Answer, LAUNCHER, SAID,
    };
    use maknae_launch_gate::LaunchExit;
    use maknae_proto::launch_wire::{LaunchRefusalCode, OutputStream};
    use maknae_proto::{InvocationId, LaunchSeq};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixListener;
    use std::time::Instant;

    #[test]
    fn a_runner_that_stalls_the_hand_off_does_not_stall_the_helpers_other_tasks() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let runner = fake_runner(Answer::Stall(Duration::from_secs(3)));
            let fw = forwarding(&runner);
            let l = launch_carrying(0x47, vec![0x5a; 600 * 1024]);
            let handing = tokio::spawn(async move {
                let started = fw.start(l.request()).await;
                (Instant::now(), started.is_err())
            });
            tokio::time::sleep(Duration::from_millis(100)).await;
            let ticked = tokio::spawn(async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Instant::now()
            })
            .await
            .unwrap();
            let (handed, refused) = handing.await.unwrap();
            assert!(refused);
            assert!(
                handed.duration_since(ticked) > Duration::from_secs(1),
                "a task spawned beside the hand-off ran only {:?} before it ended",
                handed.duration_since(ticked)
            );
            assert!(runner.heard.join().unwrap().is_none());
        });
    }

    fn same_dir(a: &OwnedFd, b: &OwnedFd) -> bool {
        let id = |fd: &OwnedFd| maknae_io::directory_identity(fd.as_fd()).unwrap();
        let (a, b) = (id(a), id(b));
        (a.dev, a.ino) == (b.dev, b.ino)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_launch_is_handed_whole_and_its_exit_is_the_runners() {
        let runner = fake_runner(Answer::Exit(WireExit::Code(23)));
        let l = launch(0x41);
        let mut running = forwarding(&runner).start(l.request()).await.unwrap();
        assert_eq!(running.wait().await, Ok(23));
        assert_eq!(running.wait().await, Ok(23));
        let heard = runner.heard.join().unwrap().unwrap();
        assert_eq!(
            heard.open,
            LaunchOpen {
                launcher: LAUNCHER,
                seq: LaunchSeq(7)
            }
        );
        assert_eq!(heard.signed, l.signed);
        assert_eq!(heard.credentials.invocation(), [0x41; 16]);
        assert_eq!(
            heard.credentials.slots().collect::<Vec<_>>(),
            l.credentials.credentials().slots().collect::<Vec<_>>()
        );
        assert_eq!(
            heard.inputs.stdin.as_ref().map(|b| b.0.to_vec()),
            Some(b"sentinel-845-stdin".to_vec())
        );
        assert_eq!(heard.inputs.files.len(), 1);
        assert_eq!(heard.inputs.files[0].0, "/w/in");
        assert_eq!(heard.inputs.files[0].1 .0.as_slice(), b"sentinel-845-file");
        assert!(same_dir(heard.workspace.as_ref().unwrap(), &l.workspace));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_launch_without_a_workspace_says_so() {
        let runner = fake_runner(Answer::Exit(WireExit::Code(0)));
        let l = launch(0x42);
        let mut req = l.request();
        req.workspace = None;
        let mut running = forwarding(&runner).start(req).await.unwrap();
        assert_eq!(running.wait().await, Ok(0));
        let heard = runner.heard.join().unwrap().unwrap();
        assert!(heard.workspace.is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_runner_exit_is_the_launchs_own() {
        for (exit, want) in [
            (WireExit::Stopped, LaunchExit::Stopped),
            (
                WireExit::NotStarted {
                    code: LaunchRefusalCode::Mount,
                },
                LaunchExit::NotStarted(LaunchRefusalCode::Mount),
            ),
        ] {
            let runner = fake_runner(Answer::Exit(exit));
            let l = launch(0x43);
            let mut running = forwarding(&runner).start(l.request()).await.unwrap();
            assert_eq!(running.wait().await.unwrap_err().exit(), want);
        }
        for down in [
            None,
            Some(LaunchDown::Accepted),
            Some(LaunchDown::Refused {
                code: LaunchRefusalCode::Busy,
            }),
            Some(LaunchDown::Cut),
            Some(out(OutputStream::Stdout, b"x")),
        ] {
            assert_eq!(
                exit_of(down),
                Err(TargetError::Runtime {
                    step: RuntimeStep::Runner,
                    stderr: Default::default(),
                })
            );
        }
    }

    fn out(stream: OutputStream, bytes: &[u8]) -> LaunchDown {
        LaunchDown::Output {
            stream,
            bytes: Bytes::new(Zeroizing::new(bytes.to_vec())),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_runner_forwards_output_frames_unchanged() {
        let runner = fake_runner(Answer::Frames(
            || {
                vec![
                    out(OutputStream::Stdout, b"sentinel-767-out"),
                    out(OutputStream::Stderr, b"sentinel-767-err"),
                    out(OutputStream::Stdout, b"-more"),
                    LaunchDown::Cut,
                    LaunchDown::Exit {
                        exit: WireExit::Code(5),
                    },
                ]
            },
            Duration::ZERO,
        ));
        let l = launch(0x4d);
        let mut running = forwarding(&runner).start(l.request()).await.unwrap();
        assert_eq!(running.wait().await, Ok(5));
        let output = running.output();
        assert_eq!(output.stdout.as_slice(), b"sentinel-767-out-more");
        assert_eq!(output.stderr.as_slice(), b"sentinel-767-err");
        assert!(output.cut);
        assert_eq!(running.output(), ToolOutput::empty());
        assert_eq!(running.wait().await, Ok(5));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_runners_output_is_dropped_when_its_launch_did_not_run_to_an_exit() {
        let runner = fake_runner(Answer::Frames(
            || {
                vec![
                    out(OutputStream::Stdout, b"sentinel-833-out"),
                    LaunchDown::Exit {
                        exit: WireExit::NotStarted {
                            code: LaunchRefusalCode::Mount,
                        },
                    },
                ]
            },
            Duration::ZERO,
        ));
        let l = launch(0x4e);
        let mut running = forwarding(&runner).start(l.request()).await.unwrap();
        assert_eq!(
            running.wait().await,
            Err(TargetError::Refused(LaunchRefusalCode::Mount))
        );
        assert_eq!(running.output(), ToolOutput::empty());
        let runner = fake_runner(Answer::Frames(
            || {
                vec![
                    out(OutputStream::Stderr, b"sentinel-833-err"),
                    LaunchDown::Exit {
                        exit: WireExit::Stopped,
                    },
                ]
            },
            Duration::ZERO,
        ));
        let l = launch(0x4f);
        let mut running = forwarding(&runner).start(l.request()).await.unwrap();
        assert_eq!(running.wait().await, Err(TargetError::Stopped));
        assert_eq!(running.output(), ToolOutput::empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_runner_that_stops_mid_output_or_oversends_is_lost() {
        let runner = fake_runner(Answer::Frames(
            || vec![out(OutputStream::Stdout, b"sentinel-767-half")],
            Duration::ZERO,
        ));
        let l = launch(0x50);
        let mut f = forwarding(&runner);
        f.reply_within = Duration::from_millis(300);
        let mut running = f.start(l.request()).await.unwrap();
        let began = Instant::now();
        assert_eq!(running.wait().await, Err(lost()));
        assert!(
            began.elapsed() < Duration::from_millis(1500),
            "{:?}",
            began.elapsed()
        );
        assert_eq!(running.output(), ToolOutput::empty());
        let runner = fake_runner(Answer::Frames(
            || {
                let mut frames = vec![out(OutputStream::Stdout, b"d"); 6];
                frames.push(LaunchDown::Exit {
                    exit: WireExit::Code(0),
                });
                frames
            },
            Duration::from_millis(100),
        ));
        let l = launch(0x52);
        let mut f = forwarding(&runner);
        f.reply_within = Duration::from_millis(300);
        let mut running = f.start(l.request()).await.unwrap();
        assert_eq!(
            running.wait().await,
            Err(lost()),
            "one deadline for all the output"
        );
        let runner = fake_runner(Answer::Frames(
            || {
                vec![
                    out(OutputStream::Stdout, &[b'o'; OUTPUT_CHUNK_MAX + 1]),
                    LaunchDown::Exit {
                        exit: WireExit::Code(0),
                    },
                ]
            },
            Duration::ZERO,
        ));
        let l = launch(0x51);
        let mut running = forwarding(&runner).start(l.request()).await.unwrap();
        assert_eq!(running.wait().await, Err(lost()));
        assert_eq!(running.output(), ToolOutput::empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_runner_refusal_ends_the_helper_launch_as_not_started_with_the_runner_code() {
        let runner = fake_runner(Answer::Refuse(LaunchRefusalCode::Busy));
        let l = launch(0x44);
        let refused = forwarding(&runner).start(l.request()).await.err();
        assert_eq!(refused, Some(TargetError::Refused(LaunchRefusalCode::Busy)));
        assert_eq!(
            refused.unwrap().exit(),
            LaunchExit::NotStarted(LaunchRefusalCode::Busy)
        );
        assert!(runner.heard.join().unwrap().is_some());
        let want = format!(
            "maknae-launch: launch {} refused by maknae-tool-run: busy",
            InvocationId([0x44; 16]).to_hex()
        );
        assert!(SAID.lock().unwrap().contains(&want), "{want}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_runner_that_refuses_before_reading_the_launch_still_names_its_code() {
        for code in [LaunchRefusalCode::NotMine, LaunchRefusalCode::Busy] {
            let runner = fake_runner(Answer::RefuseUnread(code));
            let mut l = launch(0x4a);
            l.inputs.stdin = Some(Zeroizing::new(vec![0x4a; 900 << 10]));
            let refused = forwarding(&runner).start(l.request()).await.err();
            assert_eq!(refused, Some(TargetError::Refused(code)), "{code:?}");
            assert!(runner.heard.join().unwrap().is_none());
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_runner_that_closes_unanswered_mid_launch_loses_it() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let socket = dir.path().join("run.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let closing = std::thread::spawn(move || drop(listener.accept().unwrap()));
        let mut l = launch(0x4b);
        l.inputs.stdin = Some(Zeroizing::new(vec![0x4b; 900 << 10]));
        let f = Forwarding {
            socket,
            runner_uid: maknae_io::effective_uid(),
            say: said,
            stop_wait: RUNNER_STOP_WAIT,
            reply_within: RUNNER_REPLY_WITHIN,
        };
        assert_eq!(f.start(l.request()).await.err(), Some(lost()));
        closing.join().unwrap();
        let want = format!(
            "maknae-launch: launch {} refused: it cannot be handed to maknae-tool-run on {}: ",
            InvocationId([0x4b; 16]).to_hex(),
            f.socket.display()
        );
        assert!(
            SAID.lock().unwrap().iter().any(|l| l.starts_with(&want)),
            "{want}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_reply_dribbled_past_its_one_deadline_refuses_the_launch() {
        let runner = fake_runner(Answer::DribbleReply);
        let l = launch(0x4c);
        let mut f = forwarding(&runner);
        f.reply_within = Duration::from_millis(400);
        let began = Instant::now();
        assert_eq!(f.start(l.request()).await.err(), Some(lost()));
        assert!(
            began.elapsed() < Duration::from_millis(400 + 400),
            "{:?}",
            began.elapsed()
        );
        assert!(runner.heard.join().unwrap().is_some());
        let want = format!(
            "maknae-launch: launch {} refused: maknae-tool-run did not accept it",
            InvocationId([0x4c; 16]).to_hex()
        );
        assert!(SAID.lock().unwrap().contains(&want), "{want}");
        assert_eq!(RUNNER_REPLY_WITHIN, Duration::from_secs(30));
        assert_eq!(
            Forwarding::to_runner("/x".into(), said).reply_within,
            RUNNER_REPLY_WITHIN
        );
    }

    #[test]
    fn a_write_to_the_runner_waits_out_its_admission_as_the_reply_does() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let socket = dir.path().join("run.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let f = Forwarding {
            socket,
            runner_uid: maknae_io::effective_uid(),
            say: said,
            stop_wait: RUNNER_STOP_WAIT,
            reply_within: RUNNER_REPLY_WITHIN,
        };
        let Ok(s) = f.connect() else {
            panic!("the runner socket was not connected");
        };
        assert_eq!(s.write_timeout().unwrap(), Some(RUNNER_WRITE_WITHIN));
        assert_eq!(s.read_timeout().unwrap(), Some(RUNNER_REPLY_WITHIN));
        assert_eq!(RUNNER_WRITE_WITHIN, RUNNER_REPLY_WITHIN);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_runner_socket_not_served_by_root_is_sent_nothing() {
        let runner = fake_runner(Answer::Exit(WireExit::Code(0)));
        let l = launch(0x46);
        let mut f = forwarding(&runner);
        f.runner_uid = maknae_io::effective_uid().wrapping_add(1);
        assert_eq!(f.start(l.request()).await.err(), Some(lost()));
        assert!(runner.heard.join().unwrap().is_none(), "no byte reached it");
        let want = format!(
            "maknae-launch: launch {} refused: the runner socket {} is served by uid {}, not by uid {}",
            InvocationId([0x46; 16]).to_hex(),
            runner.socket.display(),
            maknae_io::effective_uid(),
            f.runner_uid
        );
        assert!(SAID.lock().unwrap().contains(&want), "{want}");
        assert_eq!(Forwarding::to_runner("/x".into(), said).runner_uid, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_runner_that_is_not_listening_refuses_the_launch() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let l = launch(0x47);
        let f = Forwarding {
            socket: dir.path().join("absent.sock"),
            runner_uid: 0,
            say: said,
            stop_wait: RUNNER_STOP_WAIT,
            reply_within: RUNNER_REPLY_WITHIN,
        };
        assert_eq!(f.start(l.request()).await.err(), Some(lost()));
        let want = format!(
            "maknae-launch: launch {} refused: it cannot be handed to maknae-tool-run on {}",
            InvocationId([0x47; 16]).to_hex(),
            f.socket.display()
        );
        assert!(
            SAID.lock().unwrap().iter().any(|l| l.starts_with(&want)),
            "{want}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_rootful_helper_kill_returns_only_after_the_runner_reports_stopped() {
        let runner = fake_runner(Answer::StopOnClose(Duration::from_millis(300)));
        let l = launch(0x48);
        let mut running = forwarding(&runner).start(l.request()).await.unwrap();
        running.kill().await;
        let returned = Instant::now();
        let heard = runner.heard.join().unwrap().unwrap();
        assert!(heard.closed_at.is_some());
        assert!(heard.stopped_at.unwrap() <= returned);
        assert!(heard.stopped_at.unwrap() >= heard.closed_at.unwrap() + Duration::from_millis(300));
        assert_eq!(running.wait().await, Err(TargetError::Stopped));
        assert_eq!(RUNNER_STOP_WAIT, Duration::from_secs(30));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_runner_that_never_reports_stopped_loses_the_launch_at_the_bound() {
        let runner = fake_runner(Answer::Silent);
        let l = launch(0x49);
        let mut f = forwarding(&runner);
        f.stop_wait = Duration::from_millis(200);
        let mut running = f.start(l.request()).await.unwrap();
        let began = Instant::now();
        running.kill().await;
        assert!(began.elapsed() >= Duration::from_millis(200));
        assert!(runner.heard.join().unwrap().is_some());
        let want = format!(
            "maknae-launch: launch {} is lost: maknae-tool-run did not report it stopped within 0s",
            InvocationId([0x49; 16]).to_hex()
        );
        assert!(SAID.lock().unwrap().contains(&want), "{want}");
        assert_eq!(running.wait().await, Err(lost()));
    }
}
