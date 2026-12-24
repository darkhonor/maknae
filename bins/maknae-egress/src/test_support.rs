//! The deputy as an in-process test drives it (#875): the real frame loop and the real control
//! endpoint over the caller's sockets.

use crate::capacity::{self, Slots};
use crate::control::{self, Control, Say};
use crate::serve::{self, Frames, MintFrames, ReachFrames};
use crate::turns::{Turn, Turns};
use maknae_config::EgressBounds;
use maknae_crypto::rustls::pki_types::CertificateDer;
use maknae_deputy::call::CallBounds;
use maknae_deputy::handle::Admitted;
use maknae_deputy::unseal::KeyOpener;
use maknae_proto::{ReachRefusal, ReachReply, ReachRequest};
use maknae_vault::{ControlTrust, KernelOnly, PlaneListener, SanRule, ServerIdentity};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::sync::Arc;

/// The control endpoint's own leaf, and whom it admits.
pub struct ControlPlane {
    /// The egress leaf, then its chain, in DER.
    pub chain: Vec<CertificateDer<'static>>,
    /// The leaf's PKCS#8 key, in DER.
    pub key: Vec<u8>,
    pub trust: Arc<ControlTrust>,
    /// The kernel's SAN rule.
    pub kernel: SanRule,
}

/// A running deputy. Dropping it stops the control endpoint and the runtime; the frame loop's
/// thread stays parked in `accept` until the process exits.
pub struct Served {
    pub turns: Turns,
    control: Option<tokio::task::JoinHandle<std::io::Error>>,
    rt: Option<tokio::runtime::Runtime>,
}

impl Drop for Served {
    fn drop(&mut self) {
        if let Some(control) = self.control.take() {
            control.abort();
        }
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

struct NoGithub;

impl ReachFrames for NoGithub {
    fn reach(&self, _: &ReachRequest, _: &dyn Fn() -> bool) -> ReachReply {
        ReachReply::Refused(ReachRefusal::Unanswered)
    }
}

/// The mint and reach answerers a test serves egress with.
pub type Answerers = (Option<Arc<dyn MintFrames>>, Option<Arc<dyn ReachFrames>>);

/// Serves `frames` and `control` as the daemon does, with the kernel at this process's uid:
/// `opener` opens each prompt's sealed key, `minter` answers mint frames, and `reach` answers
/// reach frames, or without it they are answered as by a deputy without a GitHub client. A prompt
/// names its own provider, which may be plain HTTP on loopback.
pub fn serve<O: KeyOpener + Send + Sync + 'static>(
    frames: UnixListener,
    control: UnixListener,
    plane: ControlPlane,
    bounds: EgressBounds,
    opener: O,
    (minter, reach): Answerers,
) -> Result<Served, String> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("the runtime: {e}"))?;
    let kernel_uid = maknae_io::effective_uid();
    let turns = Turns::default();
    let say: Say = Arc::new(|l: &str| eprintln!("maknae-egress: {l}"));
    let endpoint = Arc::new(Control::new(
        KernelOnly::new(kernel_uid, false),
        minter.clone(),
        turns.clone(),
        say,
        control::ORDER_WITHIN,
    ));
    let serving = {
        let _entered = rt.enter();
        let listener = PlaneListener::control_from_inherited(
            OwnedFd::from(control),
            ServerIdentity::from_leaf_for_test(plane.chain, plane.key),
            plane.trust,
            plane.kernel,
        )
        .map_err(|e| format!("the control socket: {e}"))?;
        tokio::spawn(control::serve(listener, endpoint))
    };
    let handle = rt.handle().clone();
    let call_bounds = CallBounds::from_bounds(&bounds);
    let fulfil = move |admitted: &Admitted<'_>, turn: &Turn| {
        serve::fulfil_until_cut(&handle, admitted, turn, &opener, call_bounds, &mut |l| {
            eprintln!("{l}")
        })
    };
    let wired = Frames {
        mint: minter,
        reach: reach.unwrap_or_else(|| Arc::new(NoGithub)),
        turns: turns.clone(),
    };
    std::thread::Builder::new()
        .name("maknae-egress-frames".into())
        .spawn(move || {
            serve::accept_loop(
                frames,
                Slots::new(capacity::deputy_capacity()),
                kernel_uid,
                Arc::new(bounds),
                serve::FRAME_IO_TIMEOUT,
                wired,
                Arc::new(fulfil),
            )
        })
        .map_err(|e| format!("the frame loop: {e}"))?;
    Ok(Served {
        turns,
        control: Some(serving),
        rt: Some(rt),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_frames::{
        ack as answer, bounds, connect, encoded_frame, prefixed, request, Rig, ALICE, DOMAIN,
    };
    use maknae_deputy::unseal::{OpenFailure, OpenRequest};
    use maknae_proto::desired::{Ack, Applied, Resource, StandingDown, StandingUp, State};
    use maknae_proto::{EgressFrame, EgressOrder, EgressSocketReply};
    use maknae_vault::framed::write_framed;
    use std::io::{Read, Write};
    use std::time::Duration;

    struct Key;

    impl KeyOpener for Key {
        async fn open(
            &self,
            _: &[u8],
            _: &OpenRequest<'_>,
        ) -> Result<maknae_io::MaknaeSecret, OpenFailure> {
            Ok(
                maknae_io::MaknaeSecret::new(zeroize::Zeroizing::new("sk-test-not-real".into()))
                    .unwrap(),
            )
        }
    }

    /// Reads one request, says so, then reports whether the egress closed before a 20 s bound.
    fn provider() -> (
        String,
        std::sync::mpsc::Receiver<()>,
        std::thread::JoinHandle<bool>,
    ) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/v1/chat/completions", l.local_addr().unwrap());
        let (received, seen) = std::sync::mpsc::channel();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
            let by = std::time::Instant::now() + Duration::from_secs(20);
            let mut buf = [0u8; 8192];
            let mut told = false;
            while std::time::Instant::now() < by {
                match s.read(&mut buf) {
                    Ok(0) => return true,
                    Ok(_) if !told => {
                        told = true;
                        let _ = received.send(());
                    }
                    Ok(_) => {}
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => return true,
                }
            }
            false
        });
        (endpoint, seen, h)
    }

    #[test]
    fn a_stop_on_the_served_control_session_cuts_a_served_prompt() {
        let rig = Rig::new();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let (frames_path, control_path) = (dir.path().join("e.sock"), dir.path().join("c.sock"));
        let (chain, key) = rig.as_plane(maknae_vault::Plane::Egress);
        let trust = ControlTrust::from_pin(&rig.root.pin_over(&rig.int)).unwrap();
        let served = serve(
            UnixListener::bind(&frames_path).unwrap(),
            UnixListener::bind(&control_path).unwrap(),
            ControlPlane {
                chain,
                key,
                trust: Arc::clone(&trust),
                kernel: SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN),
            },
            bounds(),
            Key,
            (None, None),
        )
        .unwrap();

        let (endpoint, seen, upstream) = provider();
        let mut r = request(ALICE);
        r.endpoint = endpoint;
        let bytes = prefixed(&encoded_frame(&EgressFrame::Prompt(r)));
        let prompt = std::thread::spawn(move || {
            let mut s = std::os::unix::net::UnixStream::connect(&frames_path).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            s.write_all(&bytes).unwrap();
            let mut len = [0u8; 4];
            s.read_exact(&mut len).unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut body).unwrap();
            maknae_proto::decode_egress_socket_reply(&body).unwrap()
        });
        seen.recv_timeout(Duration::from_secs(20))
            .expect("the provider was reached");

        let rt = crate::test_frames::runtime();
        rt.block_on(async {
            let (chain, key) = rig.kernel();
            let mut session = connect(&control_path, chain, key, &trust).await.unwrap();
            write_framed(&mut session, &EgressOrder::Control)
                .await
                .unwrap();
            let state = StandingDown::State(State {
                epoch: 3,
                generation: 1,
                stopped: vec![Resource::User(1000)],
            });
            write_framed(&mut session, &state).await.unwrap();
            let ack = |applied| {
                StandingUp::Ack(Ack {
                    epoch: 3,
                    received: 1,
                    applied,
                })
            };
            assert_eq!(answer(&mut session).await, Some(ack(Applied::Nothing)));
            assert_eq!(answer(&mut session).await, Some(ack(Applied::Through(1))));
        });
        assert!(
            upstream.join().unwrap(),
            "the provider saw the egress close"
        );
        assert_eq!(prompt.join().unwrap(), EgressSocketReply::StoppedInFlight);
        assert_eq!(served.turns.running_covered(), 0);
        drop(served);
    }
}
