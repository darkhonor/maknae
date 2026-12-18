#![cfg(test)]
use crate::forward::{Forwarding, RUNNER_REPLY_WITHIN, RUNNER_STOP_WAIT};
use crate::serve::{read_blocking, workspace};
use crate::target::LaunchRequest;
use maknae_io::credential::{LaunchCredentials, LockedCredentials};
use maknae_io::{RamLocks, Zeroizing};
use maknae_launch_gate::suite::{credentials, rig, Rig};
use maknae_launch_gate::{Admitted, Gate, LaunchInputs};
use maknae_proto::launch_wire::{
    encode_frame, LaunchDown, LaunchInputsWire, LaunchOpen, LaunchRefusalCode, WireExit,
};
use maknae_proto::{LaunchSeq, LauncherId, WireObligation};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub(crate) enum Answer {
    Exit(WireExit),
    Refuse(LaunchRefusalCode),
    RefuseUnread(LaunchRefusalCode),
    StopOnClose(Duration),
    Silent,
    DribbleReply,
    Stall(Duration),
    /// `Accepted`, these frames with the gap before each, then the connection held open a while.
    Frames(fn() -> Vec<LaunchDown>, Duration),
}

pub(crate) struct Heard {
    pub open: LaunchOpen,
    pub signed: WireObligation,
    pub credentials: LaunchCredentials,
    pub inputs: LaunchInputsWire,
    pub workspace: Option<OwnedFd>,
    pub closed_at: Option<Instant>,
    pub stopped_at: Option<Instant>,
}

pub(crate) struct FakeRunner {
    pub socket: PathBuf,
    pub heard: std::thread::JoinHandle<Option<Heard>>,
    _dir: tempfile::TempDir,
}

/// One connection, answered by `answer`; `None` when nothing at all was sent.
pub(crate) fn fake_runner(answer: Answer) -> FakeRunner {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let socket = dir.path().join("run.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let heard = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        if let Answer::Stall(held) = answer {
            std::thread::sleep(held);
            return None;
        }
        if let Answer::RefuseUnread(code) = answer {
            s.write_all(&encode_frame(&LaunchDown::Refused { code }).unwrap())
                .unwrap();
            return None;
        }
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut first = [0u8; 1];
        if s.read(&mut first).unwrap_or(0) == 0 {
            return None;
        }
        let mut rest = [0u8; 3];
        s.read_exact(&mut rest).unwrap();
        let prefix = [first[0], rest[0], rest[1], rest[2]];
        let len = maknae_proto::launch_wire::frame_len::<LaunchOpen>(prefix).unwrap();
        let mut f = vec![0u8; 4 + len];
        f[..4].copy_from_slice(&prefix);
        s.read_exact(&mut f[4..]).unwrap();
        let open = maknae_proto::launch_wire::decode_frame::<LaunchOpen>(&f).unwrap();
        let signed = read_blocking::<WireObligation>(&mut s).unwrap();
        let credentials = LaunchCredentials::receive_for_test(&mut s).unwrap();
        let inputs = read_blocking::<LaunchInputsWire>(&mut s).unwrap();
        let workspace = workspace(&s).unwrap();
        let mut heard = Heard {
            open,
            signed,
            credentials,
            inputs,
            workspace,
            closed_at: None,
            stopped_at: None,
        };
        let reply = |s: &mut UnixStream, down: LaunchDown| {
            s.write_all(&encode_frame(&down).unwrap()).unwrap()
        };
        match answer {
            Answer::Exit(exit) => {
                reply(&mut s, LaunchDown::Accepted);
                reply(&mut s, LaunchDown::Exit { exit });
            }
            Answer::Refuse(code) => reply(&mut s, LaunchDown::Refused { code }),
            Answer::Frames(frames, gap) => {
                reply(&mut s, LaunchDown::Accepted);
                for down in frames() {
                    std::thread::sleep(gap);
                    if s.write_all(&encode_frame(&down).unwrap()).is_err() {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_secs(2));
            }
            Answer::RefuseUnread(_) | Answer::Stall(_) => unreachable!(),
            Answer::StopOnClose(after) => {
                reply(&mut s, LaunchDown::Accepted);
                s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
                let mut byte = [0u8; 1];
                assert_eq!(s.read(&mut byte).unwrap(), 0, "only the write side closes");
                heard.closed_at = Some(Instant::now());
                std::thread::sleep(after);
                heard.stopped_at = Some(Instant::now());
                let _ = s.write_all(
                    &encode_frame(&LaunchDown::Exit {
                        exit: WireExit::Stopped,
                    })
                    .unwrap(),
                );
            }
            Answer::DribbleReply => {
                let frame = encode_frame(&LaunchDown::Accepted).unwrap();
                for byte in frame.iter() {
                    if s.write_all(&[*byte]).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
            Answer::Silent => {
                reply(&mut s, LaunchDown::Accepted);
                let mut byte = [0u8; 1];
                s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
                let _ = s.read(&mut byte);
                std::thread::sleep(Duration::from_secs(2));
            }
        }
        Some(heard)
    });
    FakeRunner {
        socket,
        heard,
        _dir: dir,
    }
}

pub(crate) static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());

pub(crate) fn said(line: &str) {
    SAID.lock().unwrap().push(line.to_owned());
}

pub(crate) fn forwarding(runner: &FakeRunner) -> Forwarding {
    Forwarding {
        socket: runner.socket.clone(),
        runner_uid: maknae_io::effective_uid(),
        say: said,
        stop_wait: RUNNER_STOP_WAIT,
        reply_within: RUNNER_REPLY_WITHIN,
    }
}

pub(crate) struct Launch {
    _rig: Rig,
    _gate: Gate,
    pub admitted: Admitted,
    pub signed: WireObligation,
    pub credentials: LockedCredentials,
    pub inputs: LaunchInputs,
    pub workspace: OwnedFd,
}

pub(crate) const LAUNCHER: LauncherId = LauncherId([0x6c; 16]);

pub(crate) fn launch(id: u8) -> Launch {
    launch_carrying(id, b"sentinel-845-file".to_vec())
}

pub(crate) fn launch_carrying(id: u8, file: Vec<u8>) -> Launch {
    let rig = rig();
    let gate = rig.open_gate().unwrap();
    let signed = rig.signed(id, None);
    let lc = credentials([id; 16]);
    let inputs = LaunchInputs {
        stdin: Some(Zeroizing::new(b"sentinel-845-stdin".to_vec())),
        files: vec![("/w/in".into(), Zeroizing::new(file))],
    };
    let reg = gate.register(LAUNCHER, LaunchSeq(7)).unwrap();
    let admitted = gate
        .admit(&reg, &signed, &lc, &LaunchInputs::default(), None)
        .unwrap();
    let credentials = lc.lock_in_ram(RamLocks::process()).unwrap();
    let ws = rig.work_dir("ws");
    Launch {
        workspace: maknae_io::open_directory_for_delegation(&ws).unwrap(),
        _rig: rig,
        _gate: gate,
        admitted,
        signed,
        credentials,
        inputs,
    }
}

impl Launch {
    pub(crate) fn request(&self) -> LaunchRequest<'_> {
        LaunchRequest {
            launcher: LAUNCHER,
            seq: LaunchSeq(7),
            admitted: &self.admitted,
            signed: &self.signed,
            credentials: &self.credentials,
            inputs: &self.inputs,
            workspace: Some(&self.workspace),
        }
    }
}
