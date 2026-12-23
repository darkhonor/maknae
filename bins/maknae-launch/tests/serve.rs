#[cfg(target_os = "macos")]
#[test]
#[allow(clippy::disallowed_methods)]
fn main_refuses_on_macos() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_maknae-launch"))
        .args(["--runtime-dir", "/tmp/x", "--state-dir", "/tmp/y"])
        .output()
        .expect("the binary runs");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "maknae-launch: refusing to start: tool execution is not built on macOS (#478)\n"
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use maknae_config::{AgentId, ConfigError, LaunchFile};
    use maknae_io::credential::{CredentialSlot, LaunchCredentials};
    use maknae_io::{MaknaeSecretBytes, RamLocks, SwapDevice, SwapKind, Zeroizing};
    use maknae_launch::boot::{boot, BootError, Booted, GateInputs, SOCKET};
    use maknae_launch::serve::{
        not_started, peer_uid, serve, serve_for_test, PeerUid, ServeError, Switches, IDLE_EXIT,
        MAX_LIVE_LAUNCHERS,
    };
    use maknae_launch::target::{ScriptedTarget, Target, TargetError};
    use maknae_launch_gate::report::Reporter;
    use maknae_launch_gate::suite::{rig, send_state, Behaviour, FakeKernel, Rig, MINUTE};
    use maknae_launch_gate::{
        invocation_of, Gate, GateError, LaunchExit, Refusal, StopFeed, FIRST_STATE_WITHIN,
        TOOL_OUTPUT_MAX,
    };
    use maknae_proto::component::{
        ComponentEvent, NotStartedCause, ReportText, Resource, RuntimeStep,
    };
    use maknae_proto::launch::LAUNCH_FRAME_MAX;
    use maknae_proto::launch_wire::{
        decode_frame, encode_frame, frame_len, ControlDown, ControlUp, Framed, LaunchDown,
        LaunchInputsWire, LaunchOpen, LaunchRefusalCode, OutputStream, WireExit, NO_WORKSPACE,
        OUTPUT_CHUNK_MAX, WORKSPACE_ATTACHED,
    };
    use maknae_proto::Bytes;
    use maknae_proto::InvocationId;
    use maknae_proto::{LaunchSeq, LauncherId, WireAttr, WireObligation};
    use std::collections::BTreeMap;
    use std::io::{self, Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::task::JoinHandle;

    const IO: Duration = Duration::from_secs(2);
    const LONG: Duration = Duration::from_secs(600);

    fn private_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .expect("a private directory")
    }

    fn inputs(r: &Rig) -> GateInputs {
        GateInputs {
            trust: r.trust(),
            trust_domain: r.trust_domain().into(),
            uid: r.euid(),
            is_agent: false,
            agents: Ok(BTreeMap::new()),
            clock: r.clock(),
        }
    }

    fn booted(r: &Rig, dir: &Path) -> Booted {
        boot(
            dir,
            dir,
            &r.state_dir(),
            &LaunchFile::default(),
            &[],
            true,
            inputs(r),
        )
        .expect("a boot")
    }

    enum Served {
        Scripted,
        Production,
    }

    struct Helper {
        rig: Rig,
        gate: Arc<Gate>,
        stops: StopFeed,
        kernel: FakeKernel,
        scripted: Arc<ScriptedTarget>,
        socket: PathBuf,
        switches: Switches,
        served: JoinHandle<Result<(), ServeError>>,
        _runtime: tempfile::TempDir,
    }

    fn start_on(
        peer: PeerUid,
        served: Served,
        locks: RamLocks,
        idle: impl Into<Option<Duration>>,
    ) -> Helper {
        start_with(peer, served, locks, idle, FakeKernel::nothing_stopped)
    }

    /// A helper whose kernel sends nothing until the test does.
    fn start_unstated() -> Helper {
        start_with(
            peer_uid(),
            Served::Scripted,
            RamLocks::process().clone(),
            LONG,
            FakeKernel::bind,
        )
    }

    fn start_with(
        peer: PeerUid,
        served: Served,
        locks: RamLocks,
        idle: impl Into<Option<Duration>>,
        kernel: fn(StopFeed) -> FakeKernel,
    ) -> Helper {
        let idle = idle.into();
        let r = rig();
        let runtime = private_dir();
        let b = booted(&r, runtime.path());
        let stops = b.stops.clone();
        let kernel = kernel(b.stops);
        b.listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::UnixListener::from_std(b.listener).unwrap();
        let scripted = Arc::new(ScriptedTarget::default());
        let switches = Switches::default();
        let gate = Arc::clone(&b.gate);
        let locks = Arc::new(locks);
        let served = match served {
            Served::Scripted => tokio::spawn(serve_for_test(
                listener,
                b.gate,
                Arc::clone(&scripted) as Arc<dyn Target>,
                locks,
                peer,
                idle,
                switches.clone(),
            )),
            Served::Production => tokio::spawn(serve(
                listener,
                b.gate,
                Arc::clone(&scripted) as Arc<dyn Target>,
                locks,
                peer,
                idle,
                None,
            )),
        };
        Helper {
            socket: runtime.path().join(SOCKET),
            rig: r,
            gate,
            stops,
            kernel,
            scripted,
            switches,
            served,
            _runtime: runtime,
        }
    }

    fn start() -> Helper {
        start_on(
            peer_uid(),
            Served::Scripted,
            RamLocks::process().clone(),
            LONG,
        )
    }

    fn connect(h: &Helper) -> UnixStream {
        let s = UnixStream::connect(&h.socket).expect("a connection");
        s.set_read_timeout(Some(IO)).unwrap();
        s.set_write_timeout(Some(IO)).unwrap();
        s
    }

    fn send<T: Framed>(s: &mut UnixStream, v: &T) {
        s.write_all(&encode_frame(v).unwrap())
            .expect("a frame written");
    }

    fn recv<T: Framed>(s: &mut UnixStream) -> T {
        let mut prefix = [0u8; 4];
        s.read_exact(&mut prefix).expect("a reply");
        let len = frame_len::<T>(prefix).unwrap();
        let mut frame = vec![0u8; 4 + len];
        frame[..4].copy_from_slice(&prefix);
        s.read_exact(&mut frame[4..]).expect("its body");
        decode_frame::<T>(&frame).unwrap()
    }

    fn closed(s: &mut UnixStream) -> bool {
        let mut byte = [0u8; 1];
        match s.read(&mut byte) {
            Ok(0) => true,
            Err(e) => e.kind() == io::ErrorKind::ConnectionReset,
            Ok(_) => false,
        }
    }

    fn launcher(n: u8) -> LauncherId {
        LauncherId([n; 16])
    }

    fn hello(h: &Helper, n: u8) -> UnixStream {
        let mut c = connect(h);
        send(
            &mut c,
            &ControlUp::Hello {
                launcher: launcher(n),
            },
        );
        assert_eq!(recv::<ControlDown>(&mut c), ControlDown::Ready);
        c
    }

    fn stop_all(c: &mut UnixStream, through: u64) {
        send(
            c,
            &ControlUp::StopAll {
                through: LaunchSeq(through),
            },
        );
        assert_eq!(recv::<ControlDown>(c), ControlDown::Done);
    }

    fn open_only(h: &Helper, n: u8, seq: u64) -> UnixStream {
        let mut l = connect(h);
        send(
            &mut l,
            &LaunchOpen {
                launcher: launcher(n),
                seq: LaunchSeq(seq),
            },
        );
        l
    }

    fn bare(ob: &WireObligation) -> LaunchCredentials {
        maknae_launch_gate::suite::credentials(invocation_of(ob).unwrap().0)
    }

    fn open_with(
        h: &Helper,
        n: u8,
        seq: u64,
        ob: &WireObligation,
        credentials: LaunchCredentials,
    ) -> UnixStream {
        let mut l = open_only(h, n, seq);
        send(&mut l, ob);
        credentials.send(&mut l).expect("the credentials written");
        send(&mut l, &LaunchInputsWire::default());
        l.write_all(&[NO_WORKSPACE]).unwrap();
        l
    }

    fn open(h: &Helper, n: u8, seq: u64, ob: &WireObligation) -> UnixStream {
        open_with(h, n, seq, ob, bare(ob))
    }

    fn answer(l: &mut UnixStream) -> LaunchDown {
        recv::<LaunchDown>(l)
    }

    fn accepted(h: &Helper, n: u8, seq: u64, ob: &WireObligation) -> UnixStream {
        let mut l = open(h, n, seq, ob);
        assert_eq!(answer(&mut l), LaunchDown::Accepted, "{:?}", refusals(h));
        l
    }

    fn exit(l: &mut UnixStream) -> WireExit {
        match answer(l) {
            LaunchDown::Exit { exit } => exit,
            other => panic!("not an exit: {other:?}"),
        }
    }

    fn refused(code: LaunchRefusalCode) -> LaunchDown {
        LaunchDown::Refused { code }
    }

    fn refusals(h: &Helper) -> Vec<Refusal> {
        h.gate.observe().refusals
    }

    fn until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + IO;
        while !cond() {
            assert!(Instant::now() < deadline, "never: {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn invocation(ob: &WireObligation) -> maknae_proto::InvocationId {
        invocation_of(ob).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_of_another_uid_is_refused_before_any_frame() {
        let euid = maknae_io::effective_uid();
        let peers: [PeerUid; 2] = [
            Arc::new(move |_| Ok(euid + 1)),
            Arc::new(|_| Err(io::Error::other("no credentials"))),
        ];
        for peer in peers {
            let h = start_on(peer, Served::Scripted, RamLocks::process().clone(), LONG);
            let mut c = connect(&h);
            let at = Instant::now();
            assert!(closed(&mut c), "closed with nothing read");
            assert!(at.elapsed() < IO);
            let mut c = connect(&h);
            let _ = c.write_all(
                &encode_frame(&ControlUp::Hello {
                    launcher: launcher(1),
                })
                .unwrap(),
            );
            assert!(closed(&mut c), "a Hello is never answered");
            let seen = h.gate.observe();
            assert!(seen.refusals.is_empty() && seen.stop_calls == 0);
            assert_eq!(seen.dropped_launchers, 0);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_launch_citing_an_unknown_launcher_is_refused() {
        let h = start();
        let mut l = open_only(&h, 9, 1);
        assert_eq!(answer(&mut l), refused(LaunchRefusalCode::UnknownLauncher));
        assert!(closed(&mut l));
        drop(hello(&h, 2));
        until("the launcher is dropped", || {
            h.gate.observe().dropped_launchers == 1
        });
        let mut l = open_only(&h, 2, 1);
        assert_eq!(answer(&mut l), refused(LaunchRefusalCode::UnknownLauncher));
        let seen = h.gate.observe();
        assert!(
            seen.refusals.is_empty(),
            "the gate was never asked: {:?}",
            seen.refusals
        );
        assert!(seen.launches.is_empty());
        assert_eq!(h.scripted.starts(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_duplicate_hello_is_refused() {
        let h = start();
        let mut first = hello(&h, 1);
        let mut again = connect(&h);
        send(
            &mut again,
            &ControlUp::Hello {
                launcher: launcher(1),
            },
        );
        assert_eq!(recv::<ControlDown>(&mut again), ControlDown::Refused);
        assert!(closed(&mut again));
        stop_all(&mut first, 0);
        send(
            &mut first,
            &ControlUp::Hello {
                launcher: launcher(1),
            },
        );
        assert_eq!(recv::<ControlDown>(&mut first), ControlDown::Refused);
        assert!(closed(&mut first), "a second Hello on its own connection");
        until("the launcher is dropped", || {
            h.gate.observe().dropped_launchers == 1
        });
        let mut reused = connect(&h);
        send(
            &mut reused,
            &ControlUp::Hello {
                launcher: launcher(1),
            },
        );
        assert_eq!(
            recv::<ControlDown>(&mut reused),
            ControlDown::Refused,
            "a closed launcher's id never opens again"
        );
        let mut nameless = connect(&h);
        send(
            &mut nameless,
            &ControlUp::StopAll {
                through: LaunchSeq(1),
            },
        );
        assert_eq!(recv::<ControlDown>(&mut nameless), ControlDown::Refused);
        assert!(closed(&mut nameless));
        assert_eq!(h.gate.observe().stop_calls, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_accepted_launch_reports_its_exit_code() {
        let h = start();
        h.scripted.set(Behaviour::Exit(7));
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = accepted(&h, 1, 1, &ob);
        assert_eq!(exit(&mut l), WireExit::Code(7));
        assert!(closed(&mut l));
        assert_eq!(h.scripted.starts(), 1);
        let seen = h.gate.observe();
        assert_eq!(seen.exits, [(invocation(&ob), LaunchExit::Code(7))]);
        assert!(seen.running.is_empty());
        let mut replay = open(&h, 1, 2, &ob);
        assert_eq!(answer(&mut replay), refused(LaunchRefusalCode::Replayed));
        assert_eq!(h.scripted.starts(), 1);
    }

    fn open_mounting(h: &Helper, seq: u64, ob: &WireObligation, dir: &Path) -> UnixStream {
        let mut l = open_only(h, 1, seq);
        send(&mut l, ob);
        bare(ob).send(&mut l).expect("the credentials written");
        send(&mut l, &LaunchInputsWire::default());
        let fd = maknae_io::open_directory_for_delegation(dir).expect("a workspace");
        let sent = maknae_io::send_delegated(l.as_fd(), &[WORKSPACE_ATTACHED], fd.as_fd());
        assert_eq!(sent.unwrap(), 1);
        l
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_launch_is_admitted_on_its_workspace_descriptor() {
        let h = start();
        let _c = hello(&h, 1);
        let work = h.rig.work_dir("work");
        let elsewhere = h.rig.work_dir("elsewhere");
        let ob = h.rig.mounting(1, &work);
        let mut wrong = open_mounting(&h, 1, &ob, &elsewhere);
        assert_eq!(
            answer(&mut wrong),
            refused(LaunchRefusalCode::WorkspaceMismatch)
        );
        let mut l = open_mounting(&h, 2, &ob, &work);
        assert_eq!(answer(&mut l), LaunchDown::Accepted, "{:?}", refusals(&h));
        assert_eq!(exit(&mut l), WireExit::Code(0));
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        maknae_crypto::sha256(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn bytes(b: &[u8]) -> Bytes {
        Bytes::new(Zeroizing::new(b.to_vec()))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_inputs_reach_the_gate_as_sent() {
        let h = start();
        let _c = hello(&h, 1);
        let body = "/run/maknae/slots/body";
        let mut ob = h.rig.unsigned(1, None);
        ob.params.insert(
            "stdin.sha256".into(),
            WireAttr::Str(sha256_hex(b"sentinel-806-stdin")),
        );
        ob.params
            .insert("files.path".into(), WireAttr::List(vec![body.into()]));
        ob.params.insert(
            "files.sha256".into(),
            WireAttr::List(vec![sha256_hex(b"sentinel-806-body")]),
        );
        let ob = h.rig.sign(ob);
        let send_inputs = |seq: u64, file: &[u8]| {
            let mut l = open_only(&h, 1, seq);
            send(&mut l, &ob);
            bare(&ob).send(&mut l).expect("the credentials written");
            send(
                &mut l,
                &LaunchInputsWire {
                    stdin: Some(bytes(b"sentinel-806-stdin")),
                    files: vec![(body.into(), bytes(file))],
                },
            );
            l.write_all(&[NO_WORKSPACE]).unwrap();
            l
        };
        let mut edited = send_inputs(1, b"sentinel-806-edited");
        assert_eq!(answer(&mut edited), refused(LaunchRefusalCode::Inputs));
        let mut l = send_inputs(2, b"sentinel-806-body");
        assert_eq!(answer(&mut l), LaunchDown::Accepted, "{:?}", refusals(&h));
        assert_eq!(refusals(&h), [Refusal::Inputs]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_closed_control_connection_stops_its_launches() {
        let h = start();
        h.scripted.set(Behaviour::Run);
        let c = hello(&h, 1);
        let mut l = accepted(&h, 1, 1, &h.rig.signed(1, None));
        until("the target started", || h.scripted.starts() == 1);
        drop(c);
        assert_eq!(exit(&mut l), WireExit::Stopped);
        assert_eq!(h.scripted.kills(), 1);
        assert!(h.gate.observe().running.is_empty());
    }

    fn hello_as(h: &Helper, id: LauncherId) -> (UnixStream, ControlDown) {
        let mut c = connect(h);
        send(&mut c, &ControlUp::Hello { launcher: id });
        let down = recv::<ControlDown>(&mut c);
        (c, down)
    }

    fn numbered(n: u16) -> LauncherId {
        let mut id = [0xa0; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        LauncherId(id)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn control_connections_past_the_live_cap_are_refused() {
        let h = start();
        let mut open: Vec<UnixStream> = (0..MAX_LIVE_LAUNCHERS as u16)
            .map(|n| {
                let (c, down) = hello_as(&h, numbered(n));
                assert_eq!(down, ControlDown::Ready);
                c
            })
            .collect();
        let (mut extra, down) = hello_as(&h, numbered(MAX_LIVE_LAUNCHERS as u16));
        assert_eq!(down, ControlDown::Refused);
        assert!(closed(&mut extra));
        drop(open.pop());
        until("a launcher is dropped", || {
            h.gate.observe().dropped_launchers == 1
        });
        let (_c, down) = hello_as(&h, numbered(MAX_LIVE_LAUNCHERS as u16 + 1));
        assert_eq!(down, ControlDown::Ready);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stop_all_overtaking_its_launch_still_cuts_it() {
        let h = start();
        let mut c = hello(&h, 1);
        stop_all(&mut c, 1);
        let mut l = accepted(&h, 1, 1, &h.rig.signed(1, None));
        assert_eq!(exit(&mut l), WireExit::Stopped);
        assert_eq!(h.scripted.starts(), 0, "the target never started");
        let mut next = accepted(&h, 1, 2, &h.rig.signed(2, None));
        assert_eq!(exit(&mut next), WireExit::Code(0));
        assert_eq!(h.scripted.starts(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_seventeenth_concurrent_launch_is_refused() {
        let h = start();
        h.scripted.set(Behaviour::Run);
        let _c = hello(&h, 1);
        let running: Vec<UnixStream> = (1..=16u8)
            .map(|n| accepted(&h, 1, u64::from(n), &h.rig.signed(n, None)))
            .collect();
        let mut l = open_only(&h, 1, 17);
        assert_eq!(answer(&mut l), refused(LaunchRefusalCode::Busy));
        assert!(closed(&mut l));
        until("every target started", || h.scripted.starts() == 16);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(h.scripted.starts(), 16, "never a 17th start");
        drop(running);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_deadline_kills_a_running_launch() {
        let h = start();
        h.scripted.set(Behaviour::Run);
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = accepted(&h, 1, 1, &ob);
        until("the target started", || h.scripted.starts() == 1);
        h.rig.advance(2 * MINUTE);
        assert_eq!(exit(&mut l), WireExit::Stopped);
        assert_eq!(h.scripted.kills(), 1);
        assert_eq!(
            h.gate.observe().exits,
            [(invocation(&ob), LaunchExit::Stopped)]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_launch_connection_closed_mid_frame_registers_nothing() {
        let h = start();
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let frame = encode_frame(&ob).unwrap();
        let credentials = {
            let mut pair = UnixStream::pair().unwrap();
            pair.0.set_write_timeout(Some(IO)).unwrap();
            bare(&ob).send(&mut pair.0).unwrap();
            let mut bytes = Vec::new();
            drop(pair.0);
            pair.1.read_to_end(&mut bytes).unwrap();
            bytes
        };
        let inputs = encode_frame(&LaunchInputsWire::default()).unwrap();
        let over = u32::try_from(LAUNCH_FRAME_MAX + 1).unwrap().to_be_bytes();
        let cuts: [(Vec<u8>, Refusal); 6] = [
            (frame[..frame.len() / 2].to_vec(), Refusal::Frame),
            (over.to_vec(), Refusal::Frame),
            (
                [&frame[..], &credentials[..credentials.len() / 2]].concat(),
                Refusal::Credentials,
            ),
            ([&frame[..], &credentials[..]].concat(), Refusal::Frame),
            (
                [&frame[..], &credentials[..], &inputs[..], &[7u8]].concat(),
                Refusal::Frame,
            ),
            (
                [&frame[..], &credentials[..], &inputs[..], &[1u8]].concat(),
                Refusal::Frame,
            ),
        ];
        let mut want = Vec::new();
        for (seq, (bytes, why)) in (1u64..).zip(cuts) {
            let mut l = open_only(&h, 1, seq);
            l.write_all(&bytes).unwrap();
            l.shutdown(std::net::Shutdown::Write).unwrap();
            want.push(why);
            assert_eq!(
                answer(&mut l),
                refused(match why {
                    Refusal::Credentials => LaunchRefusalCode::Credentials,
                    _ => LaunchRefusalCode::Frame,
                })
            );
            until("the refusal is recorded", || refusals(&h) == want);
        }
        let seen = h.gate.observe();
        assert!(seen.launches.is_empty() && seen.running.is_empty());
        assert_eq!(h.scripted.starts(), 0);
        let mut whole = accepted(&h, 1, 9, &ob);
        assert_eq!(
            exit(&mut whole),
            WireExit::Code(0),
            "the id was never consumed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_runtime_refusal_after_acceptance_ends_not_started() {
        let h = start();
        h.scripted
            .set(Behaviour::NotStarted(LaunchRefusalCode::Runtime));
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = accepted(&h, 1, 1, &ob);
        assert_eq!(
            exit(&mut l),
            WireExit::NotStarted {
                code: LaunchRefusalCode::Runtime
            }
        );
        assert!(closed(&mut l));
        let seen = h.gate.observe();
        assert!(seen.running.is_empty(), "{:?}", seen.running);
        assert_eq!(
            seen.exits,
            [(
                invocation(&ob),
                LaunchExit::NotStarted(LaunchRefusalCode::Runtime)
            )]
        );
    }

    /// Every frame after `Accepted`, through the exit.
    fn through_exit(l: &mut UnixStream) -> Vec<LaunchDown> {
        let mut frames = Vec::new();
        loop {
            let down = answer(l);
            let done = matches!(down, LaunchDown::Exit { .. });
            frames.push(down);
            if done {
                return frames;
            }
        }
    }

    fn out(stream: OutputStream, bytes: &[u8]) -> LaunchDown {
        LaunchDown::Output {
            stream,
            bytes: Bytes::new(Zeroizing::new(bytes.to_vec())),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_helper_streams_stdout_and_stderr_before_the_exit() {
        let h = start();
        h.scripted.set(Behaviour::Prints {
            stdout: b"sentinel-767-out",
            stderr: b"sentinel-767-err",
            code: 3,
        });
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = accepted(&h, 1, 1, &ob);
        assert_eq!(
            through_exit(&mut l),
            [
                out(OutputStream::Stdout, b"sentinel-767-out"),
                out(OutputStream::Stderr, b"sentinel-767-err"),
                LaunchDown::Exit {
                    exit: WireExit::Code(3)
                },
            ]
        );
        assert!(closed(&mut l));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_tool_that_fills_both_streams_is_cut_and_still_exits() {
        let h = start();
        let flood: &'static [u8] = Box::leak(vec![b'f'; 2 << 20].into_boxed_slice());
        h.scripted.set(Behaviour::Prints {
            stdout: flood,
            stderr: flood,
            code: 0,
        });
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = accepted(&h, 1, 1, &ob);
        let frames = through_exit(&mut l);
        let (last, rest) = frames.split_last().unwrap();
        assert_eq!(
            *last,
            LaunchDown::Exit {
                exit: WireExit::Code(0)
            }
        );
        let (cut, outputs) = rest.split_last().unwrap();
        assert_eq!(*cut, LaunchDown::Cut);
        let mut total = 0;
        for down in outputs {
            let LaunchDown::Output { bytes, .. } = down else {
                panic!("not an output frame: {down:?}");
            };
            assert!(!bytes.0.is_empty() && bytes.0.len() <= OUTPUT_CHUNK_MAX);
            total += bytes.0.len();
        }
        assert_eq!(total, TOOL_OUTPUT_MAX);
        assert_eq!(outputs.len(), TOOL_OUTPUT_MAX / OUTPUT_CHUNK_MAX);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_not_started_launch_sends_no_output_frames() {
        let h = start();
        h.scripted.set(Behaviour::Prints {
            stdout: b"sentinel-767-out",
            stderr: b"sentinel-767-err",
            code: 0,
        });
        let _c = hello(&h, 1);
        for (n, (error, exit)) in [
            (
                TargetError::runtime(RuntimeStep::Start),
                WireExit::NotStarted {
                    code: LaunchRefusalCode::Runtime,
                },
            ),
            (TargetError::Stopped, WireExit::Stopped),
        ]
        .into_iter()
        .enumerate()
        {
            h.scripted.end_with(error);
            let n = n as u8 + 1;
            let ob = h.rig.signed(n, None);
            let mut l = accepted(&h, 1, u64::from(n), &ob);
            assert_eq!(through_exit(&mut l), [LaunchDown::Exit { exit }]);
        }
        assert_eq!(
            not_started("ab01", LaunchRefusalCode::Runtime, true),
            "maknae-launch: launch ab01 not started: runtime; queued"
        );
        assert_eq!(
            not_started("ab01", LaunchRefusalCode::Mount, false),
            "maknae-launch: launch ab01 not started: mount"
        );
    }

    fn reporting(h: &Helper) -> (Arc<Reporter>, tempfile::TempDir) {
        let dir = private_dir();
        let reporter = Arc::new(Reporter::connect(
            dir.path().join("absent-component.sock"),
            Arc::new(|_: &str| {}),
            Arc::new(h.stops.clone()),
        ));
        h.switches.report_to(Arc::clone(&reporter));
        (reporter, dir)
    }

    fn quiet(l: &mut UnixStream, within: Duration) -> bool {
        l.set_read_timeout(Some(within)).unwrap();
        let mut byte = [0u8; 1];
        let quiet = matches!(
            l.read(&mut byte),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut
        );
        l.set_read_timeout(Some(IO)).unwrap();
        quiet
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_contained_persons_helper_stops_its_launches_and_refuses_new_ones() {
        let mut h = start_unstated();
        let mut kernel = h.kernel.link().await;
        send_state(&mut kernel, 1, Vec::new()).await;
        h.scripted.set(Behaviour::Run);
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = accepted(&h, 1, 1, &ob);
        until("the launch runs", || h.scripted.starts() == 1);
        let euid = maknae_io::effective_uid();
        send_state(
            &mut kernel,
            2,
            vec![maknae_proto::desired::Resource::User(euid)],
        )
        .await;
        assert_eq!(h.scripted.kills(), 1, "applied only once it has ended");
        assert_eq!(exit(&mut l), WireExit::Stopped);
        let mut next = open(&h, 1, 2, &h.rig.signed(2, None));
        assert_eq!(answer(&mut next), refused(LaunchRefusalCode::Stopped));
        assert_eq!(refusals(&h).last(), Some(&Refusal::Stopped));
        send_state(&mut kernel, 3, Vec::new()).await;
        h.scripted.set(Behaviour::Exit(0));
        let mut after = accepted(&h, 1, 3, &h.rig.signed(3, None));
        assert_eq!(
            exit(&mut after),
            WireExit::Code(0),
            "the release admits at once"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_launch_before_the_first_state_waits_and_then_runs() {
        let mut h = start_unstated();
        let mut kernel = h.kernel.link().await;
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = open(&h, 1, 1, &ob);
        assert!(quiet(&mut l, Duration::from_millis(500)), "it waits");
        assert!(h.gate.observe().launches.is_empty());
        send_state(&mut kernel, 1, Vec::new()).await;
        assert_eq!(answer(&mut l), LaunchDown::Accepted, "{:?}", refusals(&h));
        assert_eq!(exit(&mut l), WireExit::Code(0));
        assert_eq!(h.scripted.starts(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_launch_covered_by_the_first_state_is_refused_and_never_runs() {
        let mut h = start_unstated();
        let mut kernel = h.kernel.link().await;
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = open(&h, 1, 1, &ob);
        assert!(quiet(&mut l, Duration::from_millis(300)), "it waits");
        let euid = maknae_io::effective_uid();
        send_state(
            &mut kernel,
            1,
            vec![maknae_proto::desired::Resource::User(euid)],
        )
        .await;
        assert_eq!(answer(&mut l), refused(LaunchRefusalCode::Stopped));
        assert_eq!(refusals(&h), [Refusal::Stopped]);
        assert_eq!(h.scripted.starts(), 0);
        assert!(h.gate.observe().launches.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_launch_with_no_kernel_reachable_is_refused_at_the_bound() {
        let h = start_unstated();
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let began = Instant::now();
        let mut l = open(&h, 1, 1, &ob);
        l.set_read_timeout(Some(FIRST_STATE_WITHIN + IO)).unwrap();
        assert_eq!(answer(&mut l), refused(LaunchRefusalCode::Stopped));
        assert!(
            began.elapsed() >= FIRST_STATE_WITHIN,
            "{:?}",
            began.elapsed()
        );
        assert_eq!(h.scripted.starts(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_link_lost_after_the_first_state_still_admits() {
        let mut h = start_unstated();
        let mut kernel = h.kernel.link().await;
        send_state(&mut kernel, 1, Vec::new()).await;
        drop(kernel);
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let began = Instant::now();
        let mut l = accepted(&h, 1, 1, &ob);
        assert!(
            began.elapsed() < FIRST_STATE_WITHIN,
            "{:?}",
            began.elapsed()
        );
        assert_eq!(exit(&mut l), WireExit::Code(0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_launch_never_waits_on_the_reporter() {
        let h = start();
        let (reporter, _dir) = reporting(&h);
        h.scripted
            .set(Behaviour::NotStarted(LaunchRefusalCode::Runtime));
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let began = Instant::now();
        let mut l = accepted(&h, 1, 1, &ob);
        assert_eq!(
            exit(&mut l),
            WireExit::NotStarted {
                code: LaunchRefusalCode::Runtime
            }
        );
        assert!(began.elapsed() < IO, "{:?}", began.elapsed());
        let held = reporter.unacknowledged();
        assert_eq!(held.len(), 1, "queued, never sent: the socket is absent");
        assert_eq!(held[0].resource, Resource::Launch(invocation(&ob)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_helper_reports_only_a_runtime_or_confine_cause() {
        let h = start();
        let (reporter, _dir) = reporting(&h);
        let _c = hello(&h, 1);
        let mut sent = Vec::new();
        for (n, behaviour) in [
            (1, Behaviour::NotStarted(LaunchRefusalCode::Mount)),
            (2, Behaviour::Exit(0)),
            (3, Behaviour::NotStarted(LaunchRefusalCode::Confine)),
            (4, Behaviour::NotStarted(LaunchRefusalCode::Image)),
            (5, Behaviour::NotStarted(LaunchRefusalCode::Runtime)),
        ] {
            h.scripted.set(behaviour);
            let ob = h.rig.signed(n, None);
            let mut l = accepted(&h, 1, u64::from(n), &ob);
            exit(&mut l);
            sent.push(invocation(&ob));
        }
        h.scripted.set(Behaviour::Exit(0));
        h.scripted.end_with(TargetError::Runtime {
            step: RuntimeStep::Runner,
            stderr: ReportText::scrub(b"sentinel-831-lost"),
        });
        let ob = h.rig.signed(6, None);
        let mut l = accepted(&h, 1, 6, &ob);
        exit(&mut l);
        let held: Vec<(InvocationId, ComponentEvent)> = reporter
            .unacknowledged()
            .into_iter()
            .map(|r| {
                let Resource::Launch(id) = r.resource;
                (id, r.body)
            })
            .collect();
        assert_eq!(
            held,
            [
                (
                    sent[2],
                    ComponentEvent::LaunchNotStarted {
                        code: LaunchRefusalCode::Confine,
                        cause: NotStartedCause::Confine {
                            reason: ReportText::default()
                        },
                    }
                ),
                (
                    sent[4],
                    ComponentEvent::LaunchNotStarted {
                        code: LaunchRefusalCode::Runtime,
                        cause: NotStartedCause::Runtime {
                            step: RuntimeStep::Create,
                            stderr: ReportText::default()
                        },
                    }
                ),
                (
                    invocation(&ob),
                    ComponentEvent::LaunchNotStarted {
                        code: LaunchRefusalCode::Runtime,
                        cause: NotStartedCause::Runtime {
                            step: RuntimeStep::Runner,
                            stderr: ReportText::scrub(b"sentinel-831-lost")
                        },
                    }
                ),
            ]
        );
    }

    static JOURNAL: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_not_started_launch_with_nothing_to_report_is_journalled_unqueued() {
        let h = start();
        h.switches
            .journal_to(|line| JOURNAL.lock().unwrap().push(line.to_owned()));
        h.scripted
            .set(Behaviour::NotStarted(LaunchRefusalCode::Mount));
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = accepted(&h, 1, 1, &ob);
        assert_eq!(
            exit(&mut l),
            WireExit::NotStarted {
                code: LaunchRefusalCode::Mount
            }
        );
        let want = format!(
            "maknae-launch: launch {} not started: mount",
            invocation(&ob).to_hex()
        );
        assert_eq!(*JOURNAL.lock().unwrap(), [want]);
        h.scripted.set(Behaviour::Exit(0));
        let ob = h.rig.signed(2, None);
        let mut l = accepted(&h, 1, 2, &ob);
        assert_eq!(exit(&mut l), WireExit::Code(0));
        assert_eq!(
            JOURNAL.lock().unwrap().len(),
            1,
            "an exit is not journalled"
        );
    }

    static EMPTY_STATUS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn exit_122_is_journalled_as_an_empty_confine_status() {
        let h = start();
        h.switches
            .journal_to(|line| EMPTY_STATUS.lock().unwrap().push(line.to_owned()));
        h.scripted.set(Behaviour::Exit(122));
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = accepted(&h, 1, 1, &ob);
        assert_eq!(exit(&mut l), WireExit::Code(122));
        let want = format!(
            "maknae-launch: launch {} exited 122 with an empty confine status",
            invocation(&ob).to_hex()
        );
        assert_eq!(*EMPTY_STATUS.lock().unwrap(), [want]);
        for (n, code) in [(2, 0), (3, 121), (4, 123)] {
            h.scripted.set(Behaviour::Exit(code));
            let ob = h.rig.signed(n, None);
            let mut l = accepted(&h, 1, u64::from(n), &ob);
            assert_eq!(exit(&mut l), WireExit::Code(code));
        }
        assert_eq!(
            EMPTY_STATUS.lock().unwrap().len(),
            1,
            "only 122 is journalled"
        );
        h.scripted
            .set(Behaviour::NotStarted(LaunchRefusalCode::Confine));
        let ob = h.rig.signed(5, None);
        let mut l = accepted(&h, 1, 5, &ob);
        assert_eq!(
            exit(&mut l),
            WireExit::NotStarted {
                code: LaunchRefusalCode::Confine
            }
        );
        let want = format!(
            "maknae-launch: launch {} not started: confine",
            invocation(&ob).to_hex()
        );
        assert_eq!(EMPTY_STATUS.lock().unwrap()[1], want);
    }

    static QUEUED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_not_started_launch_is_journalled_queued_only_when_its_report_was_sent() {
        let h = start();
        let (reporter, _dir) = reporting(&h);
        h.switches
            .journal_to(|line| QUEUED.lock().unwrap().push(line.to_owned()));
        let _c = hello(&h, 1);
        let mut want = Vec::new();
        for (n, code, queued) in [
            (1, LaunchRefusalCode::Runtime, "; queued"),
            (2, LaunchRefusalCode::Mount, ""),
            (3, LaunchRefusalCode::Confine, "; queued"),
            (4, LaunchRefusalCode::Image, ""),
        ] {
            h.scripted.set(Behaviour::NotStarted(code));
            let ob = h.rig.signed(n, None);
            let mut l = accepted(&h, 1, u64::from(n), &ob);
            assert_eq!(exit(&mut l), WireExit::NotStarted { code });
            want.push(format!(
                "maknae-launch: launch {} not started: {}{queued}",
                invocation(&ob).to_hex(),
                code.as_str()
            ));
        }
        let said: Vec<String> = QUEUED
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains(" not started: "))
            .cloned()
            .collect();
        assert_eq!(said, want);
        assert_eq!(reporter.unacknowledged().len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn accepted_is_sent_before_runtime_work() {
        let h = start();
        let _c = hello(&h, 1);
        let release = h.scripted.hold_next_start();
        let mut l = open(&h, 1, 1, &h.rig.signed(1, None));
        assert_eq!(answer(&mut l), LaunchDown::Accepted, "{:?}", refusals(&h));
        until("the target is starting", || h.scripted.starts() == 1);
        l.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut byte = [0u8; 1];
        let early = l.read(&mut byte);
        assert!(
            early.as_ref().is_err_and(|e| matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            )),
            "nothing follows Accepted while the target starts: {early:?}"
        );
        l.set_read_timeout(Some(IO)).unwrap();
        release.send(()).unwrap();
        assert_eq!(exit(&mut l), WireExit::Code(0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_stop_while_the_target_starts_ends_the_launch_stopped() {
        let h = start();
        let mut c = hello(&h, 1);
        h.scripted.set(Behaviour::Run);
        let release = h.scripted.hold_next_start();
        let mut l = accepted(&h, 1, 1, &h.rig.signed(1, None));
        until("the target is starting", || h.scripted.starts() == 1);
        stop_all(&mut c, 1);
        release.send(()).unwrap();
        assert_eq!(exit(&mut l), WireExit::Stopped);
        assert_eq!(h.scripted.kills(), 1);
    }

    fn delivering_a_token(r: &Rig) -> (WireObligation, LaunchCredentials) {
        let mut ob = r.unsigned(1, None);
        ob.params.insert(
            "credential.source".into(),
            WireAttr::Str("own-forge".into()),
        );
        ob.params.insert(
            "credential.server".into(),
            WireAttr::Str("github.com".into()),
        );
        ob.params.insert(
            "credential.delivery".into(),
            WireAttr::Set(vec!["env:GH_TOKEN".into()]),
        );
        let ob = r.sign(ob);
        let mut credentials = bare(&ob);
        MaknaeSecretBytes::new(Zeroizing::new(b"sentinel-806-token".to_vec()))
            .unwrap()
            .into_delivered()
            .deliver_to(
                &mut credentials,
                CredentialSlot::env_var("GH_TOKEN").unwrap(),
            )
            .unwrap();
        (ob, credentials)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_credential_that_cannot_be_locked_in_ram_refuses_the_launch() {
        let (failing, _trace) = RamLocks::traced(Some(0));
        let h = start_on(peer_uid(), Served::Scripted, failing, LONG);
        let _c = hello(&h, 1);
        let (ob, credentials) = delivering_a_token(&h.rig);
        let mut l = open_with(&h, 1, 1, &ob, credentials);
        assert_eq!(answer(&mut l), refused(LaunchRefusalCode::Credentials));
        assert_eq!(refusals(&h), [Refusal::Credentials]);
        assert_eq!(h.scripted.starts(), 0);

        let (locking, _trace) = RamLocks::traced(None);
        let h = start_on(peer_uid(), Served::Scripted, locking, LONG);
        let _c = hello(&h, 1);
        let (ob, credentials) = delivering_a_token(&h.rig);
        let mut l = open_with(&h, 1, 1, &ob, credentials);
        assert_eq!(answer(&mut l), LaunchDown::Accepted);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_pause_holds_a_connection_before_its_first_frame() {
        let h = start();
        let pause = h.switches.pause_next_connection();
        let mut c = connect(&h);
        send(
            &mut c,
            &ControlUp::Hello {
                launcher: launcher(1),
            },
        );
        pause
            .reached
            .recv_timeout(IO)
            .expect("the connection paused");
        c.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut byte = [0u8; 1];
        let held = c.read(&mut byte).unwrap_err();
        assert_eq!(
            held.kind(),
            io::ErrorKind::WouldBlock,
            "no reply while held"
        );
        pause.release.send(()).unwrap();
        c.set_read_timeout(Some(IO)).unwrap();
        assert_eq!(recv::<ControlDown>(&mut c), ControlDown::Ready);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_production_server_answers_a_launcher() {
        let h = start_on(
            peer_uid(),
            Served::Production,
            RamLocks::process().clone(),
            Duration::from_millis(300),
        );
        let mut c = hello(&h, 1);
        stop_all(&mut c, 0);
        drop(c);
        let ended = tokio::time::timeout(IO, h.served).await;
        assert!(matches!(ended, Ok(Ok(Ok(())))), "{ended:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_connection_whose_first_frame_is_not_a_hello_or_a_launch_is_closed() {
        let h = start();
        let garbage = [0u8, 0, 0, 2, 0xff, 0xff];
        let firsts: [&[u8]; 4] = [&[], &1000u32.to_be_bytes(), &[0, 0, 0, 9, 0xa1], &garbage];
        for first in firsts {
            let mut c = connect(&h);
            c.write_all(first).unwrap();
            c.shutdown(std::net::Shutdown::Write).unwrap();
            assert!(closed(&mut c), "{first:?}");
        }
        let seen = h.gate.observe();
        assert!(seen.refusals.is_empty() && seen.stop_calls == 0);
        drop(hello(&h, 1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_server_exits_when_idle() {
        let idle = Duration::from_millis(300);
        let h = start_on(
            peer_uid(),
            Served::Scripted,
            RamLocks::process().clone(),
            idle,
        );
        let c = hello(&h, 1);
        tokio::time::sleep(idle * 3).await;
        assert!(!h.served.is_finished(), "an open connection keeps it");
        drop(c);
        let ended = tokio::time::timeout(IO, h.served).await;
        assert!(matches!(ended, Ok(Ok(Ok(())))), "{ended:?}");

        let h = start_on(
            peer_uid(),
            Served::Scripted,
            RamLocks::process().clone(),
            idle,
        );
        let ended = tokio::time::timeout(IO, h.served).await;
        assert!(matches!(ended, Ok(Ok(Ok(())))), "{ended:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn no_idle_exit_keeps_an_unconnected_helper_up() {
        for served in [Served::Production, Served::Scripted] {
            let h = start_on(peer_uid(), served, RamLocks::process().clone(), None);
            tokio::time::sleep(IDLE_EXIT * 3).await;
            assert!(!h.served.is_finished(), "no idle exit keeps it");
        }
        let h = start_on(
            peer_uid(),
            Served::Production,
            RamLocks::process().clone(),
            IDLE_EXIT,
        );
        tokio::time::sleep(IDLE_EXIT / 2).await;
        assert!(!h.served.is_finished(), "it is not yet idle for IDLE_EXIT");
        let ended = tokio::time::timeout(IDLE_EXIT, h.served).await;
        assert!(matches!(ended, Ok(Ok(Ok(())))), "{ended:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_accept_retries_or_ends_by_its_cause() {
        let h = start();
        let raw = |e: rustix::io::Errno| io::Error::from_raw_os_error(e.raw_os_error());
        h.switches.fail_accepts([
            raw(rustix::io::Errno::CONNABORTED),
            raw(rustix::io::Errno::INTR),
            raw(rustix::io::Errno::MFILE),
            raw(rustix::io::Errno::NFILE),
        ]);
        let at = Instant::now();
        drop(hello(&h, 1));
        drop(hello(&h, 2));
        assert!(
            at.elapsed() >= Duration::from_millis(200),
            "EMFILE and ENFILE back off"
        );
        assert!(!h.served.is_finished());

        h.switches
            .fail_accepts([io::Error::other("sentinel-806-fatal")]);
        let _ = UnixStream::connect(&h.socket);
        let ended = tokio::time::timeout(IO, h.served).await;
        assert!(
            matches!(&ended, Ok(Ok(Err(ServeError::Accept(e)))) if e.to_string() == "sentinel-806-fatal"),
            "only the sentinel error ends serve"
        );
    }

    /// A `LaunchOpen` whose first `heads` CBOR heads take their nine-byte form.
    fn stretched_open(n: u8, heads: usize) -> Vec<u8> {
        let wide = |major: u8, len: u64| {
            let mut head = vec![major | 27];
            head.extend_from_slice(&len.to_be_bytes());
            head
        };
        let short = |major: u8, len: u8| vec![major | len];
        let pick = |i: usize, major: u8, len: u8| match i < heads {
            true => wide(major, len.into()),
            false => short(major, len),
        };
        let mut body = Vec::new();
        body.extend(pick(0, 0xa0, 2));
        body.extend(pick(1, 0x60, 8));
        body.extend_from_slice(b"launcher");
        body.extend(pick(2, 0x40, 16));
        body.extend_from_slice(&[n; 16]);
        body.extend(pick(3, 0x60, 3));
        body.extend_from_slice(b"seq");
        body.extend(pick(4, 0x00, 1));
        let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        frame.extend(body);
        frame
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_launch_open_over_its_cap_is_closed() {
        let h = start();
        let within = stretched_open(9, 2);
        assert!(within.len() - 4 <= 64, "{}", within.len());
        let mut l = connect(&h);
        l.write_all(&within).unwrap();
        assert_eq!(
            answer(&mut l),
            refused(LaunchRefusalCode::UnknownLauncher),
            "a stretched open within its cap is read as an open"
        );
        let over = stretched_open(9, 5);
        assert!((65..=256).contains(&(over.len() - 4)), "{}", over.len());
        let mut l = connect(&h);
        l.write_all(&over).unwrap();
        assert!(closed(&mut l), "an open over 64 bytes is never answered");
        assert!(h.gate.observe().refusals.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_dripping_launch_is_cut_at_its_read_deadline() {
        let h = start();
        let window = Duration::from_millis(600);
        h.switches.set_read_window(window);
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let frame = encode_frame(&ob).unwrap();
        let at = Instant::now();
        let mut l = open_only(&h, 1, 1);
        for byte in frame.iter() {
            if l.write_all(&[*byte]).is_err() || at.elapsed() > window * 4 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(answer(&mut l), refused(LaunchRefusalCode::Frame));
        assert!(at.elapsed() < window * 4, "cut at {:?}", at.elapsed());
        assert_eq!(refusals(&h), [Refusal::Frame]);
        let seen = h.gate.observe();
        assert!(seen.launches.is_empty() && seen.running.is_empty());
        assert_eq!(h.scripted.starts(), 0);
        let mut whole = accepted(&h, 1, 2, &ob);
        assert_eq!(
            exit(&mut whole),
            WireExit::Code(0),
            "the id was never consumed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_launch_paced_within_its_read_window_is_accepted() {
        let h = start();
        let _c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = open_only(&h, 1, 1);
        std::thread::sleep(Duration::from_millis(300));
        send(&mut l, &ob);
        bare(&ob).send(&mut l).expect("the credentials written");
        std::thread::sleep(Duration::from_millis(300));
        send(&mut l, &LaunchInputsWire::default());
        l.write_all(&[NO_WORKSPACE]).unwrap();
        assert_eq!(answer(&mut l), LaunchDown::Accepted, "{:?}", refusals(&h));
        assert_eq!(exit(&mut l), WireExit::Code(0));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_running_launch_keeps_the_helper_past_idle() {
        let idle = Duration::from_millis(300);
        let h = start_on(
            peer_uid(),
            Served::Scripted,
            RamLocks::process().clone(),
            idle,
        );
        h.scripted.set(Behaviour::Run);
        let mut c = hello(&h, 1);
        let ob = h.rig.signed(1, None);
        let mut l = accepted(&h, 1, 1, &ob);
        tokio::time::sleep(idle * 4).await;
        assert!(!h.served.is_finished(), "a running launch keeps the helper");
        stop_all(&mut c, 1);
        assert_eq!(exit(&mut l), WireExit::Stopped);
        drop((c, l));
        let ended = tokio::time::timeout(IO, h.served).await;
        assert!(matches!(ended, Ok(Ok(Ok(())))), "{ended:?}");
    }

    #[test]
    fn a_serve_error_names_the_socket() {
        let e = ServeError::Accept(io::Error::other("sentinel-806-accept"));
        assert_eq!(
            e.to_string(),
            "the launch socket stopped accepting: sentinel-806-accept"
        );
    }

    fn swap(name: &str, kind: SwapKind) -> SwapDevice {
        SwapDevice {
            name: name.into(),
            kind,
        }
    }

    fn boot_with(
        r: &Rig,
        dir: &Path,
        site: LaunchFile,
        swaps: &[SwapDevice],
        tmpfs: bool,
        gate: GateInputs,
    ) -> Result<Booted, BootError> {
        boot(dir, dir, &r.state_dir(), &site, swaps, tmpfs, gate)
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn boot_binds_the_socket_in_the_socket_dir_and_nothing_in_the_runtime_dir() {
        let r = rig();
        let runtime = private_dir();
        let socket = private_dir();
        let _booted = boot(
            runtime.path(),
            socket.path(),
            &r.state_dir(),
            &LaunchFile::default(),
            &[],
            true,
            inputs(&r),
        )
        .expect("a boot");
        assert!(socket.path().join(SOCKET).exists());
        assert_eq!(std::fs::read_dir(runtime.path()).unwrap().count(), 0);
    }

    #[test]
    fn boot_refuses_a_runtime_dir_not_on_tmpfs() {
        let r = rig();
        let dir = private_dir();
        let got = boot_with(
            &r,
            dir.path(),
            LaunchFile::default(),
            &[],
            false,
            inputs(&r),
        );
        assert!(matches!(&got, Err(BootError::NotTmpfs(d)) if d == dir.path()));
        assert!(!dir.path().join(SOCKET).exists());
    }

    #[test]
    fn boot_refuses_unencrypted_swap_without_the_override() {
        let r = rig();
        let dir = private_dir();
        let swaps = [
            swap("/dev/zram0", SwapKind::Zram),
            swap("/dev/sda2", SwapKind::Unencrypted),
            swap("/dev/dm-1", SwapKind::Encrypted),
            swap("/swapfile", SwapKind::Unencrypted),
        ];
        let got = boot_with(
            &r,
            dir.path(),
            LaunchFile::default(),
            &swaps,
            true,
            inputs(&r),
        );
        match got {
            Err(BootError::UnencryptedSwap(names)) => {
                assert_eq!(names, ["/dev/sda2", "/swapfile"]);
            }
            Err(e) => panic!("{e}"),
            Ok(_) => panic!("booted"),
        }
        assert!(!dir.path().join(SOCKET).exists());
        let safe = [
            swap("/dev/zram0", SwapKind::Zram),
            swap("/dev/dm-1", SwapKind::Encrypted),
        ];
        let b = boot_with(
            &r,
            dir.path(),
            LaunchFile::default(),
            &safe,
            true,
            inputs(&r),
        )
        .expect("zram and dm-crypt swap boot");
        assert!(b.warnings.is_empty());
    }

    #[test]
    fn boot_accepts_it_with_the_override_and_warns() {
        let r = rig();
        let dir = private_dir();
        let swaps = [
            swap("/dev/sda2", SwapKind::Unencrypted),
            swap("/dev/zram0", SwapKind::Zram),
            swap("/swapfile", SwapKind::Unencrypted),
        ];
        let site = LaunchFile {
            allow_unencrypted_swap: true,
            ..LaunchFile::default()
        };
        let b = boot_with(&r, dir.path(), site, &swaps, true, inputs(&r)).expect("a boot");
        assert_eq!(b.warnings.len(), 2, "{:?}", b.warnings);
        assert!(b.warnings[0].contains("/dev/sda2"), "{:?}", b.warnings);
        assert!(b.warnings[1].contains("/swapfile"), "{:?}", b.warnings);
        assert_eq!(mode(&dir.path().join(SOCKET)), 0o600);
    }

    fn enrolled(r: &Rig) -> BTreeMap<AgentId, u32> {
        BTreeMap::from([
            (AgentId::parse("hobi").unwrap(), r.euid()),
            (AgentId::parse("jin").unwrap(), r.euid() + 1),
        ])
    }

    fn agent_inputs(
        r: &Rig,
        agents: Result<BTreeMap<AgentId, u32>, ConfigError>,
        is_agent: bool,
    ) -> GateInputs {
        GateInputs {
            is_agent,
            agents,
            ..inputs(r)
        }
    }

    #[test]
    fn an_agent_helper_missing_from_the_agent_map_refuses_to_start() {
        let r = rig();
        let dir = private_dir();
        let jin_only = BTreeMap::from([(AgentId::parse("jin").unwrap(), r.euid() + 1)]);
        let got = boot_with(
            &r,
            dir.path(),
            LaunchFile::default(),
            &[],
            true,
            agent_inputs(&r, Ok(jin_only), true),
        );
        assert!(matches!(got, Err(BootError::NotAnAgent(uid)) if uid == r.euid()));
        let unreadable = Err(ConfigError::InvalidLaunchFile("sentinel-806".into()));
        let got = boot_with(
            &r,
            dir.path(),
            LaunchFile::default(),
            &[],
            true,
            agent_inputs(&r, unreadable, true),
        );
        assert!(matches!(got, Err(BootError::Agents(_))));
        assert!(!dir.path().join(SOCKET).exists());

        boot_with(
            &r,
            dir.path(),
            LaunchFile::default(),
            &[],
            true,
            agent_inputs(&r, Ok(enrolled(&r)), true),
        )
        .expect("an enrolled agent boots");
    }

    #[test]
    fn a_persons_helper_has_no_agent_map() {
        let r = rig();
        let dir = private_dir();
        let unreadable = Err(ConfigError::InvalidLaunchFile("sentinel-806".into()));
        boot_with(
            &r,
            dir.path(),
            LaunchFile::default(),
            &[],
            true,
            agent_inputs(&r, unreadable, false),
        )
        .expect("a person's helper never reads the agent map");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_people_helper_still_serves_launch_sock() {
        let h = start();
        assert_eq!(h.socket.file_name().unwrap(), SOCKET);
        drop(hello(&h, 1));

        let r = rig();
        let dir = private_dir();
        let (person, listener) = boot_as(&r, dir.path(), inputs(&r));
        assert!(person.warnings.is_empty());
        let bound = listener.expect("a person's helper binds launch.sock");
        assert_eq!(
            bound.local_addr().unwrap().as_pathname(),
            Some(dir.path().join(SOCKET).as_path())
        );
        drop((person, bound));

        let r = rig();
        let dir = private_dir();
        let (ordered, listener) = boot_as(&r, dir.path(), agent_inputs(&r, Ok(enrolled(&r)), true));
        assert!(
            listener.is_none(),
            "an agent's helper binds no launch socket"
        );
        assert!(ordered.warnings.is_empty());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    fn boot_as(
        r: &Rig,
        dir: &Path,
        gate: GateInputs,
    ) -> (
        maknae_launch::boot::Gated,
        Option<std::os::unix::net::UnixListener>,
    ) {
        maknae_launch::boot::boot_as(
            dir,
            dir,
            &r.state_dir(),
            &LaunchFile::default(),
            &[],
            true,
            gate,
        )
        .expect("a helper boots")
    }

    #[test]
    fn boot_replaces_a_stale_socket_and_refuses_a_live_one() {
        let r = rig();
        let dir = private_dir();
        let path = dir.path().join(SOCKET);
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        let live = booted(&r, dir.path());
        assert_eq!(mode(&path), 0o600);
        let held = private_dir();
        let held = boot_with(
            &r,
            held.path(),
            LaunchFile::default(),
            &[],
            true,
            inputs(&r),
        );
        assert!(matches!(&held, Err(BootError::Gate(GateError::Held(_)))));
        assert_eq!(
            held.err().unwrap().to_string(),
            format!(
                "the state directory {} is held by a running helper; stop it before starting another",
                r.state_dir().display()
            )
        );
        let other = rig();
        let again = boot_with(
            &other,
            dir.path(),
            LaunchFile::default(),
            &[],
            true,
            inputs(&other),
        );
        assert!(matches!(&again, Err(BootError::Live(p)) if *p == path));
        drop(live);
        assert!(booted(&r, dir.path()).listener.local_addr().is_ok());
    }

    #[test]
    fn boot_refuses_when_the_socket_cannot_be_probed_and_leaves_it() {
        if maknae_io::effective_uid() == 0 {
            return;
        }
        let dir = private_dir();
        let path = dir.path().join(SOCKET);
        let held = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let other = rig();
        let again = boot_with(
            &other,
            dir.path(),
            LaunchFile::default(),
            &[],
            true,
            inputs(&other),
        );
        let err = again
            .err()
            .expect("a socket that cannot be probed refuses the start");
        assert!(
            matches!(&err, BootError::Probe(p, e) if *p == path && e.kind() == std::io::ErrorKind::PermissionDenied),
            "{err:?}"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
        drop(held);
    }

    #[test]
    fn boot_refuses_a_runtime_or_state_dir_others_can_reach() {
        let r = rig();
        let open = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o755))
            .tempdir()
            .unwrap();
        let got = boot_with(
            &r,
            open.path(),
            LaunchFile::default(),
            &[],
            true,
            inputs(&r),
        );
        assert!(matches!(got, Err(BootError::SocketDir(_))));
        let dir = private_dir();
        std::fs::set_permissions(r.state_dir(), std::fs::Permissions::from_mode(0o750)).unwrap();
        let got = boot_with(&r, dir.path(), LaunchFile::default(), &[], true, inputs(&r));
        assert!(matches!(got, Err(BootError::Gate(_))));
        assert!(!dir.path().join(SOCKET).exists());
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn the_binary_refuses_a_host_it_cannot_serve() {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_maknae-launch"))
            .args([
                "--runtime-dir",
                "/nonexistent-806/run",
                "--state-dir",
                "/nonexistent-806/state",
            ])
            .output()
            .expect("the binary runs");
        assert_eq!(out.status.code(), Some(1));
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.starts_with("maknae-launch: refusing to start: "),
            "{said}"
        );
        assert!(!said.contains("usage:"), "{said}");
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn the_binary_refuses_a_socket_dir_given_through_a_symlink_with_its_real_path() {
        let base = private_dir();
        let base = base.path().canonicalize().unwrap();
        for dir in ["run", "state", "parent/sock"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
            std::fs::set_permissions(base.join(dir), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        std::os::unix::fs::symlink(base.join("parent"), base.join("link")).unwrap();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_maknae-launch"))
            .arg("--runtime-dir")
            .arg(base.join("run"))
            .arg("--state-dir")
            .arg(base.join("state"))
            .arg("--socket-dir")
            .arg(base.join("link/sock"))
            .output()
            .expect("the binary runs");
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!(
                "maknae-launch: refusing to start: --socket-dir {} is not the directory's real path; give {}\n",
                base.join("link/sock").display(),
                base.join("parent/sock").display()
            )
        );
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn the_binary_refuses_without_its_directories() {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_maknae-launch"))
            .output()
            .expect("the binary runs");
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "maknae-launch: refusing to start: usage: maknae-launch --runtime-dir <dir> --state-dir <dir> [--socket-dir <dir>] [--no-idle-exit] [--agent <id>]\n"
        );
    }

    #[test]
    #[allow(clippy::disallowed_methods)]
    fn the_relay_refuses_bad_arguments_and_a_cgroup_it_cannot_join() {
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = free.local_addr().unwrap().to_string();
        drop(free);
        let run = |args: &[&str]| {
            std::process::Command::new(env!("CARGO_BIN_EXE_maknae-launch"))
                .arg("relay")
                .args(args)
                .output()
                .expect("the binary runs")
        };
        let bad = run(&["--listen", &listen]);
        assert_eq!(bad.status.code(), Some(1));
        let said = String::from_utf8_lossy(&bad.stderr);
        assert!(
            said.starts_with("maknae-launch: refusing to start: "),
            "{said}"
        );
        let outside = run(&[
            "--listen",
            &listen,
            "--upstream",
            "127.0.0.1:9",
            "--cgroup",
            "/maknae-808-absent/relay",
        ]);
        assert_eq!(outside.status.code(), Some(1));
        assert!(outside.stdout.is_empty(), "it never said ready");
        let said = String::from_utf8_lossy(&outside.stderr);
        assert!(
            said.starts_with(
                "maknae-launch: refusing to start: cannot join /maknae-808-absent/relay"
            ),
            "{said}"
        );
        assert!(std::net::TcpStream::connect(&listen).is_err());
    }
}

#[cfg(target_os = "linux")]
mod ordered_874 {
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_crypto::rcgen::PKCS_ML_DSA_87;
    use maknae_io::credential::LaunchCredentials;
    use maknae_io::Zeroizing;
    use maknae_launch::ordered::{HelperOrders, OnTarget};
    use maknae_launch::target::{ScriptedTarget, Target};
    use maknae_launch_gate::held::HeldStore;
    use maknae_launch_gate::invocation_of;
    use maknae_launch_gate::ordered::Say;
    use maknae_launch_gate::suite::{rig, task, Behaviour, Rig};
    use maknae_proto::launch_wire::{Framed, LaunchInputsWire, OutputStream, WireExit};
    use maknae_proto::run_order::{RelayAttach, RelayTicket, RunDown, RunOrder, RunOutput, RunUp};
    use maknae_proto::ProxyIdentityHex;
    use maknae_vault::agent_enroll::AgentId;
    use maknae_vault::test_pki::TestCa;
    use maknae_vault::{
        ControlTrust, KernelOnly, MemberEnd, Plane, PlaneConnector, Role, ServerIdentity,
    };
    use std::os::fd::OwnedFd;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
    use tokio::net::UnixStream;

    const WITHIN: Duration = Duration::from_secs(5);
    const PULL: &str = "0874abcd0874abcd0874abcd0874abcd0874abcd0874abcd0874abcd08740006";

    use maknae_vault::framed::read_framed;

    async fn write_framed<T: Framed, W: AsyncWrite + Unpin>(w: &mut W, v: &T) {
        maknae_vault::framed::write_framed(w, v).await.unwrap();
    }

    fn hobi() -> AgentId {
        AgentId::parse("hobi").unwrap()
    }

    struct Helper {
        rig: Rig,
        int: TestCa,
        trust: Arc<ControlTrust>,
        scripted: Arc<ScriptedTarget>,
        said: Arc<Mutex<Vec<String>>>,
        order: PathBuf,
        relay: PathBuf,
        _dirs: (tempfile::TempDir, tempfile::TempDir),
    }

    /// hobi's rootless helper, serving its own leaf on its order socket to a kernel at
    /// `kernel_uid`.
    fn helper(kernel_uid: u32) -> Helper {
        maknae_crypto::init().unwrap();
        let rig = rig();
        let root = TestCa::new(PlaneKey::MlDsa87);
        let int = root.intermediate("maknae-int", &PKCS_ML_DSA_87);
        let trust = ControlTrust::from_pin(&root.pin_over(&int)).unwrap();
        let sockets = tempfile::tempdir_in("/tmp").unwrap();
        let state = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let said: Arc<Mutex<Vec<String>>> = Arc::default();
        let journal = Arc::clone(&said);
        let say: Say = Arc::new(move |line: &str| journal.lock().unwrap().push(line.into()));
        let anchor = maknae_io::open_anchor(
            state.path(),
            maknae_io::AnchorRequired {
                owner: Some(rig.euid()),
                mode_mask: Some(0o077),
            },
            maknae_io::StrategyPref::Auto,
        )
        .unwrap();
        let held = HeldStore::open(anchor, rig.clock(), Arc::clone(&say)).unwrap();
        let scripted = Arc::new(ScriptedTarget::default());
        let orders = HelperOrders {
            uid: rig.euid(),
            agent: "hobi".into(),
            gate: Arc::new(rig.open_gate().unwrap()),
            launch: Arc::new(OnTarget(Arc::clone(&scripted) as Arc<dyn Target>)),
        };
        let server = maknae_launch::ordered::order_server(
            Arc::new(orders),
            KernelOnly::new(kernel_uid, false),
            Arc::new(held),
            say,
        );
        let order = sockets.path().join("order.sock");
        let relay = sockets.path().join("relay.sock");
        let (chain, key) = int.leaf_der(
            &maknae_vault::helper_uri_san(rig.trust_domain(), &hobi()),
            &PKCS_ML_DSA_87,
        );
        let fd = OwnedFd::from(std::os::unix::net::UnixListener::bind(&order).unwrap());
        let listener = maknae_launch::ordered::order_listener(
            fd,
            ServerIdentity::from_leaf_for_test(chain, key),
            Arc::clone(&trust),
            rig.trust_domain(),
        )
        .unwrap();
        let relays = tokio::net::UnixListener::bind(&relay).unwrap();
        tokio::spawn(maknae_launch::ordered::serve(
            server,
            listener,
            relays,
            Arc::new(|| {}),
        ));
        Helper {
            rig,
            int,
            trust,
            scripted,
            said,
            order,
            relay,
            _dirs: (sockets, state),
        }
    }

    impl Helper {
        async fn dial_as(
            &self,
            san: &str,
        ) -> Result<maknae_vault::AuthenticatedStream, maknae_vault::VaultError> {
            let (chain, key) = self.int.leaf_der(san, &PKCS_ML_DSA_87);
            let end = MemberEnd::new(Role::Helper(hobi()), self.rig.euid()).unwrap();
            PlaneConnector::connect_control_as_for_test(
                &self.order,
                chain,
                key,
                &self.trust,
                end.san_rule(self.rig.trust_domain()),
            )
            .await
        }

        async fn kernel(&self) -> maknae_vault::AuthenticatedStream {
            self.dial_as(&Plane::Kernel.uri_san(self.rig.trust_domain()))
                .await
                .expect("the kernel reaches hobi's helper")
        }

        fn order(&self, id: u8, ticket: u8) -> RunUp {
            let ob = self.rig.signed(id, Some(task(id)));
            RunUp::Order(RunOrder {
                invocation: invocation_of(&ob).unwrap(),
                obligation: ob,
                pull: Some(ProxyIdentityHex::new(Zeroizing::new(PULL.into())).unwrap()),
                proxy: None,
                ticket: RelayTicket::new([ticket; 32]),
                scope: maknae_proto::desired::WorkScope {
                    uid: self.rig.euid(),
                    agent: Some("hobi".into()),
                    task: Some(maknae_proto::desired::TaskRun {
                        task: task(id),
                        run: 1,
                    }),
                },
            })
        }

        async fn attach(&self, order: &RunUp) -> UnixStream {
            let RunUp::Order(order) = order else {
                unreachable!("an order")
            };
            let mut relay = UnixStream::connect(&self.relay).await.unwrap();
            let attach = RelayAttach {
                invocation: order.invocation,
                ticket: order.ticket.clone(),
            };
            write_framed(&mut relay, &attach).await;
            relay
        }

        fn said(&self) -> Vec<String> {
            self.said.lock().unwrap().clone()
        }

        async fn journalled(&self, line: &str) {
            let deadline = tokio::time::Instant::now() + WITHIN;
            while !self.said().iter().any(|l| l.starts_with(line)) {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "never journalled {line:?}: {:?}",
                    self.said()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    async fn closed<R: AsyncRead + Unpin>(r: &mut R) -> bool {
        let mut byte = [0u8; 1];
        matches!(
            tokio::time::timeout(WITHIN, r.read(&mut byte)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    #[tokio::test]
    async fn a_rootless_agents_helper_serves_the_kernels_order() {
        let h = helper(maknae_io::effective_uid());
        h.scripted.set(Behaviour::Prints {
            stdout: b"sentinel-874-helper-out",
            stderr: b"",
            code: 7,
        });
        let mut kernel = h.kernel().await;
        let order = h.order(1, 1);
        let RunUp::Order(ordered) = &order else {
            unreachable!()
        };
        let id = ordered.invocation;
        write_framed(&mut kernel, &order).await;
        let mut relay = h.attach(&order).await;
        maknae_launch_gate::credential_frame::write_credentials(
            &mut relay,
            &LaunchCredentials::new(id.0),
        )
        .await
        .unwrap();
        write_framed(&mut relay, &LaunchInputsWire::default()).await;
        let started = tokio::time::timeout(WITHIN, read_framed::<RunDown, _>(&mut kernel))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(started, RunDown::Accepted, "{:?}", h.said());
        let mut out = Vec::new();
        loop {
            match read_framed::<RunOutput, _>(&mut relay).await.unwrap() {
                RunOutput::Chunk {
                    stream: OutputStream::Stdout,
                    bytes,
                } => out.extend_from_slice(&bytes.0),
                RunOutput::End { .. } => break,
                _ => {}
            }
        }
        assert_eq!(out, b"sentinel-874-helper-out");
        let exit = read_framed::<RunDown, _>(&mut kernel).await.unwrap();
        assert_eq!(exit, RunDown::Exit(WireExit::Code(7)));
        assert_eq!(h.scripted.starts(), 1);
    }

    #[tokio::test]
    async fn agentd_cannot_connect_to_the_order_or_relay_socket() {
        let me = maknae_io::effective_uid();
        let open = helper(me);
        let agentd = maknae_vault::agent_uri_san(open.rig.trust_domain(), &hobi());
        match open.dial_as(&agentd).await {
            Err(_) => {}
            Ok(mut refused) => {
                write_framed(&mut refused, &open.order(1, 1)).await;
                assert!(closed(&mut refused).await, "an agent's leaf was served");
            }
        }
        open.journalled(&format!(
            "1 order connections refused from uid {me}; the latest: "
        ))
        .await;
        assert_eq!(open.scripted.starts(), 0);

        let h = helper(me + 1);
        let kernel = Plane::Kernel.uri_san(h.rig.trust_domain());
        if let Ok(mut stolen) = h.dial_as(&kernel).await {
            write_framed(&mut stolen, &h.order(2, 2)).await;
            assert!(closed(&mut stolen).await, "a kernel leaf off maknaed's uid");
        }
        let mut relay = h.attach(&h.order(3, 3)).await;
        assert!(closed(&mut relay).await, "a relay peer off maknaed's uid");
        assert_eq!(h.scripted.starts(), 0);
        let said = h.said();
        assert!(
            said.iter().any(|l| l.starts_with(&format!(
                "1 order connections refused from uid {me}; the latest: "
            ))),
            "{said:?}"
        );
        assert!(
            said.iter().any(|l| l.starts_with(&format!(
                "1 relay connections refused from uid {me}; the latest: "
            ))),
            "{said:?}"
        );
    }
}
