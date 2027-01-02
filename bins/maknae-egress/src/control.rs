//! The Egress Daemon's control-plane endpoint (#874): its plane leaf, and the kernel's orders,
//! one per connection, and its standing session (#875), admitted from the kernel alone.

use crate::serve::MintFrames;
use crate::turns::Turns;
use maknae_deputy::mint::admit::admit_revoke;
use maknae_launch_gate::accept::accepted;
use maknae_launch_gate::throttle::{self, PerUid};
use maknae_proto::{EgressOrder, EgressOrderReply, MintRefusal, RevokeReply, RevokeRequest};
use maknae_vault::framed::{read_framed, write_framed};
use maknae_vault::graph_hold::GraphHold;
use maknae_vault::standing::{serve_standing, Apply, Seat};
use maknae_vault::{
    AuthenticatedStream, CaBundle, ControlTrust, IdentityKey, KernelOnly, PeerCreds, PlaneClient,
    PlaneListener, PlaneSubject, RawAcceptError, RawPlaneConn, RejectReason, SanRule,
    ServerIdentity, SocketIssuer,
};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);
/// Each read and write of an order connection, and each write of a standing session; the revoke
/// between them is bounded by its own forge call.
pub const ORDER_WITHIN: Duration = Duration::from_secs(10);
/// Connections held from accept to their first frame.
pub(crate) const OPENING: usize = 8;
/// Orders served at once; the standing session takes none.
pub(crate) const CONNECTIONS: usize = 8;

pub type Say = Arc<dyn Fn(&str) + Send + Sync>;

const SUBJECT: PlaneSubject = PlaneSubject::Fixed(maknae_vault::Plane::Egress);

/// The daemon's plane client before its leaf is issued, and the kernel's trust.
pub struct Plane {
    pub client: Arc<PlaneClient>,
    pub trust: Arc<ControlTrust>,
    pub kernel: SanRule,
    /// The issuer's list `trust` checks against, which the kernel's standing session fills.
    pub crl: Arc<maknae_vault::Crl>,
    /// The daemon's policy graph, which the kernel's standing session fills.
    pub graph: Arc<GraphHold>,
}

/// The issuer pin in `ca_dir`, `owner`'s from `from` down, the identity key and the plane client
/// that asks the kernel's issue socket for its leaf; nothing is issued.
pub fn plane(
    trust_domain: &str,
    ca_dir: &Path,
    owner: u32,
    from: &Path,
    credentials_dir: Option<&str>,
    internal: maknae_crypto::Internal,
) -> Result<Plane, String> {
    let pin = maknae_vault::load_owned_ca_pin_in(ca_dir, owner, from)
        .map_err(|e| format!("the plane issuer pin: {e}"))?;
    let key = maknae_vault::read_identity_key(&SUBJECT, credentials_dir.map(Path::new))
        .map_err(|e| format!("the identity key: {e}"))?;
    plane_over(
        PathBuf::from(maknae_config::ISSUE_SOCKET),
        trust_domain,
        &pin,
        key,
        internal,
    )
}

fn plane_over(
    issue_socket: PathBuf,
    trust_domain: &str,
    pin: &CaBundle,
    key: IdentityKey,
    internal: maknae_crypto::Internal,
) -> Result<Plane, String> {
    let crl = maknae_vault::Crl::none();
    let trust = ControlTrust::from_pin(pin, Arc::clone(&crl), internal)
        .map_err(|e| format!("the plane issuer pin: {e}"))?;
    let issuer = SocketIssuer::new(issue_socket, SUBJECT, key, Arc::clone(&trust), trust_domain);
    let client = PlaneClient::with_source(SUBJECT, trust_domain, Arc::new(issuer))
        .map_err(|e| format!("the plane client: {e}"))?;
    let graph = GraphHold::new(Arc::clone(&trust), trust_domain, &SUBJECT.identity_name());
    Ok(Plane {
        client: Arc::new(client),
        trust,
        kernel: SanRule::for_plane(maknae_vault::Plane::Kernel, trust_domain),
        crl,
        graph,
    })
}

/// Where the control endpoint listens: the socket the init system passed, or one it binds.
pub enum ControlSocket {
    Inherited(std::os::fd::OwnedFd),
    Bound {
        path: std::path::PathBuf,
        group: nix::unistd::Gid,
    },
}

/// Asks for the leaf until it is issued, saying each refusal, and listens with it on `socket`;
/// called on the runtime.
pub async fn listening(
    plane: &Plane,
    socket: ControlSocket,
    say: &Say,
) -> Result<PlaneListener, String> {
    plane.client.mint_until_held(&**say).await;
    listen(plane, socket)
}

fn listen(plane: &Plane, socket: ControlSocket) -> Result<PlaneListener, String> {
    let identity =
        ServerIdentity::attach(&plane.client).map_err(|e| format!("the plane leaf: {e}"))?;
    let (trust, kernel) = (Arc::clone(&plane.trust), plane.kernel.clone());
    match socket {
        ControlSocket::Inherited(fd) => {
            PlaneListener::control_from_inherited(fd, identity, trust, kernel)
        }
        ControlSocket::Bound { path, group } => PlaneListener::bind(
            &path,
            identity,
            trust,
            &maknae_vault::PeerAuth::PlaneLeaf { accept: kernel },
            maknae_vault::SocketAccess::Group(Some(group)),
        ),
    }
    .map_err(|e| format!("the control socket: {e}"))
}

/// Waits for `started` to be issued the leaf and listen with it. A stop first, or a failure of
/// `started`, retires any leaf held and is the exit code returned as the error.
pub async fn start<S: std::future::Future<Output = ()> + Unpin>(
    client: &PlaneClient,
    started: impl std::future::Future<Output = Result<PlaneListener, String>>,
    mut stop: S,
    say: &Say,
) -> Result<(PlaneListener, S), i32> {
    let started = tokio::select! {
        biased;
        got = started => got,
        () = &mut stop => return Err(match client.current_identity() {
            Some(_) => retired(client, None, say).await,
            None => {
                say("stopped by SIGTERM or SIGINT");
                0
            }
        }),
    };
    match started {
        Ok(listener) => Ok((listener, stop)),
        Err(why) => Err(retired(client, Some(format!("refusing to start: {why}")), say).await),
    }
}

/// Who the endpoint answers, and with what.
pub struct Control {
    kernel: KernelOnly,
    crl: Arc<maknae_vault::Crl>,
    graph: Arc<GraphHold>,
    mint: Option<Arc<dyn MintFrames>>,
    seat: Seat,
    apply: Arc<dyn Apply>,
    orders: Arc<Semaphore>,
    say: Say,
    within: Duration,
    refused: PerUid,
    busy: PerUid,
    #[cfg(test)]
    accept_errors: std::sync::Mutex<std::collections::VecDeque<RawAcceptError>>,
}

/// Serves orders and the standing session from `listener` until an accept error ends it.
pub async fn serve(listener: PlaneListener, control: Arc<Control>) -> io::Error {
    let listener = Arc::new(listener);
    let permits = Arc::new(Semaphore::new(OPENING));
    loop {
        let got = match next_accept(&listener, &control).await {
            Ok(got) => Ok(got),
            Err(RawAcceptError::Accept(e)) => Err(e),
            Err(e) => {
                control.refused(None, &format!("{e}"));
                continue;
            }
        };
        let (raw, creds) = match accepted(got).await {
            Ok(Some(got)) => got,
            Ok(None) => continue,
            Err(e) => return e,
        };
        if !control.kernel.uid_holds(&creds) {
            control.refused(
                Some(creds.uid),
                &format!("{:?}", RejectReason::NotTheKernel),
            );
            continue;
        }
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            if let Some(tally) = control.busy.count(Some(creds.uid)) {
                (control.say)(&throttle::line(
                    tally,
                    "control connections closed unanswered, every slot busy,",
                    Some(creds.uid),
                ));
            }
            continue;
        };
        let (listener, control) = (Arc::clone(&listener), Arc::clone(&control));
        tokio::spawn(async move {
            let uid = creds.uid;
            match listener
                .finish_handshake(raw, creds, HANDSHAKE_WITHIN)
                .await
            {
                Ok(stream) => control.order(stream, permit).await,
                Err(why) => control.refused(Some(uid), &format!("{:?}", why.reason)),
            }
        });
    }
}

async fn next_accept(
    listener: &PlaneListener,
    control: &Control,
) -> Result<(RawPlaneConn, PeerCreds), RawAcceptError> {
    #[cfg(test)]
    if let Some(e) = control.accept_errors.lock().unwrap().pop_front() {
        return Err(e);
    }
    let _ = control;
    listener.accept_raw().await
}

/// SIGTERM or SIGINT, taken on the current runtime.
pub fn stopped() -> io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    })
}

/// Runs the leaf's supervisor until a stop, the endpoint's failure or the leaf's lapse, then
/// retires the leaf; a failure ready with a stop wins. The exit code is 0 for a stop alone.
pub async fn until_ended(
    client: Arc<PlaneClient>,
    serving: impl std::future::Future<Output = io::Error>,
    stop: impl std::future::Future<Output = ()>,
    say: &Say,
) -> i32 {
    let supervisor = client.spawn_supervisor();
    let abort = supervisor.abort_handle();
    let failed = tokio::select! {
        biased;
        e = serving => Some(format!("the control endpoint failed: {e}")),
        why = supervisor => Some(format!("the plane leaf can no longer be renewed: {why:?}")),
        () = stop => None,
    };
    abort.abort();
    retired(&client, failed, say).await
}

/// Retires the leaf and journals why the daemon ended.
async fn retired(client: &PlaneClient, failed: Option<String>, say: &Say) -> i32 {
    client.retire();
    match &failed {
        None => say("stopped by SIGTERM or SIGINT; the leaf is retired"),
        Some(why) => say(why),
    }
    i32::from(failed.is_some())
}

impl Control {
    /// The kernel's standing session installs each list it sends in `crl`, and each graph in
    /// `graph`.
    pub fn new(
        (kernel, crl, graph): (KernelOnly, Arc<maknae_vault::Crl>, Arc<GraphHold>),
        mint: Option<Arc<dyn MintFrames>>,
        turns: Turns,
        say: Say,
        within: Duration,
    ) -> Self {
        Self {
            kernel,
            crl,
            graph,
            mint,
            seat: Seat::new(),
            apply: Arc::new(turns),
            orders: Arc::new(Semaphore::new(CONNECTIONS)),
            say,
            within,
            refused: PerUid::default(),
            busy: PerUid::default(),
            #[cfg(test)]
            accept_errors: std::sync::Mutex::default(),
        }
    }

    fn refused(&self, uid: Option<u32>, why: &str) {
        if let Some(tally) = self.refused.count(uid) {
            let line = throttle::line(tally, "control connections refused", uid);
            (self.say)(&format!("{line}; the latest: {why}"));
        }
    }

    /// One connection: refused before its first frame unless its peer is the kernel. `opening`
    /// is held until that frame is read; an order then takes an order slot, the standing session
    /// the seat.
    async fn order(&self, mut stream: AuthenticatedStream, opening: OwnedSemaphorePermit) {
        if let Err(why) = self.kernel.admit(&stream) {
            self.refused(Some(stream.peer_creds().uid), &format!("{why:?}"));
            return;
        }
        let order = match tokio::time::timeout(self.within, read_framed(&mut stream)).await {
            Ok(Ok(order)) => order,
            Ok(Err(e)) => return (self.say)(&format!("control order unreadable: {e}")),
            Err(_) => return (self.say)("control order not read in time"),
        };
        drop(opening);
        let (reply, _slot) = match order {
            EgressOrder::Control => {
                let apply = Arc::clone(&self.apply);
                let standing = serve_standing(
                    stream,
                    &self.seat,
                    apply,
                    &self.crl,
                    &self.graph,
                    self.within,
                );
                let end = standing.await;
                return (self.say)(&format!("control session ended: {end:?}"));
            }
            EgressOrder::Revoke(req) => {
                let Ok(slot) = Arc::clone(&self.orders).try_acquire_owned() else {
                    let uid = stream.peer_creds().uid;
                    if let Some(tally) = self.busy.count(Some(uid)) {
                        (self.say)(&throttle::line(
                            tally,
                            "control orders closed unanswered, every order slot busy,",
                            Some(uid),
                        ));
                    }
                    return;
                };
                let mint = self.mint.clone();
                let revoked =
                    tokio::task::spawn_blocking(move || revoke(mint.as_deref(), &req)).await;
                match revoked {
                    Ok(reply) => (EgressOrderReply::Revoke(reply), slot),
                    Err(e) => return (self.say)(&format!("control revoke ended: {e}")),
                }
            }
        };
        match tokio::time::timeout(self.within, write_framed(&mut stream, &reply)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => (self.say)(&format!("control reply not delivered: {e}")),
            Err(_) => (self.say)("control reply not delivered in time"),
        }
    }
}

/// A revoke, decided as the data socket decided it: absent minting refuses it `Request`,
/// unavailable minting `Signer`, an inadmissible request by its own refusal.
pub(crate) fn revoke(minting: Option<&dyn MintFrames>, req: &RevokeRequest) -> RevokeReply {
    let Some(m) = minting else {
        return RevokeReply::Refused(MintRefusal::Request);
    };
    match m.config() {
        Err(why) => {
            crate::serve::unavailable("revoke", &req.task, &req.agent, why);
            RevokeReply::Refused(MintRefusal::Signer)
        }
        Ok(config) => match admit_revoke(req, Some(config)) {
            Err(r) => RevokeReply::Refused(r),
            Ok((agent, _, app)) => m.revoke(req, &agent, app),
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::test_frames::{ack, order, send, Rig, DOMAIN};
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_proto::desired::{
        Ack, Applied, ApplyFailure, Resource, ResourceKind, StandingDown, StandingUp, State,
        WorkScope,
    };
    use maknae_vault::test_pki::{IssueAnswer, TestCa, TRUST_DOMAIN};
    use maknae_vault::Audience;

    fn person(uid: u32) -> WorkScope {
        WorkScope {
            uid,
            agent: None,
            task: None,
            since: 0,
        }
    }

    fn state(epoch: u64, generation: u64, stopped: Vec<Resource>) -> StandingDown {
        StandingDown::State(State {
            epoch,
            generation,
            stopped,
        })
    }

    fn acked(epoch: u64, received: u64, applied: Applied) -> Option<StandingUp> {
        Some(StandingUp::Ack(Ack {
            epoch,
            received,
            applied,
        }))
    }

    #[test]
    fn the_control_endpoint_admits_only_the_kernel() {
        let rig = Rig::new();
        let refused = || {
            Some(EgressOrderReply::Revoke(RevokeReply::Refused(
                MintRefusal::Request,
            )))
        };
        let (outcomes, said) = rig.ordered(
            None,
            vec![
                (rig.kernel(), order()),
                (rig.as_plane(maknae_vault::Plane::Egress), order()),
                (
                    rig.as_plane(maknae_vault::Plane::Runner(Audience::People)),
                    order(),
                ),
                (rig.kernel(), order()),
            ],
        );
        assert_eq!(outcomes, [refused(), None, None, refused()], "{said:?}");
        let turns = Turns::default();
        let endpoint = rig.serve(None, turns.clone());
        let stopped = state(4, 1, vec![Resource::User(1000)]);
        endpoint.rt.block_on(async {
            for plane in [
                maknae_vault::Plane::Egress,
                maknae_vault::Plane::Runner(Audience::People),
            ] {
                let (chain, key) = rig.as_plane(plane);
                let Ok(mut session) = endpoint.connect(chain, key).await else {
                    continue;
                };
                let _ = write_framed(&mut session, &EgressOrder::Control).await;
                let _ = write_framed(&mut session, &stopped).await;
                assert_eq!(
                    ack(&mut session).await,
                    None,
                    "{plane:?} is answered nothing"
                );
            }
        });
        assert!(
            turns.begin(person(1000)).is_ok(),
            "no stranger's state was applied"
        );
        endpoint.rt.block_on(async {
            let mut session = endpoint.standing(rig.kernel()).await;
            send(&mut session, &stopped).await;
            assert_eq!(ack(&mut session).await, acked(4, 1, Applied::Nothing));
            assert_eq!(ack(&mut session).await, acked(4, 1, Applied::Through(1)));
        });
        assert_eq!(turns.begin(person(1000)).err(), Some(ResourceKind::User));
        drop(endpoint);

        let unlabelled = Rig {
            selinux: true,
            ..Rig::new()
        };
        let turns = Turns::default();
        let endpoint = unlabelled.serve(None, turns.clone());
        endpoint.rt.block_on(async {
            let (chain, key) = unlabelled.kernel();
            let mut session = endpoint
                .connect(chain, key)
                .await
                .expect("the refusal comes after the handshake");
            let _ = write_framed(&mut session, &EgressOrder::Control).await;
            let _ = write_framed(&mut session, &stopped).await;
            assert_eq!(
                ack(&mut session).await,
                None,
                "a kernel leaf outside maknaed_t"
            );
        });
        drop(endpoint);
        assert!(
            turns.begin(person(1000)).is_ok(),
            "no unlabelled kernel's state was applied"
        );

        let rig = Rig {
            kernel_uid: rig.kernel_uid + 1,
            ..rig
        };
        let turns = Turns::default();
        let endpoint = rig.serve(None, turns.clone());
        endpoint.rt.block_on(async {
            let (chain, key) = rig.kernel();
            if let Ok(mut session) = endpoint.connect(chain, key).await {
                let _ = write_framed(&mut session, &EgressOrder::Control).await;
                let _ = write_framed(&mut session, &stopped).await;
                assert_eq!(
                    ack(&mut session).await,
                    None,
                    "a kernel leaf at another uid"
                );
            }
        });
        drop(endpoint);
        assert!(
            turns.begin(person(1000)).is_ok(),
            "no state from another uid was applied"
        );
        let (outcomes, said) = rig.ordered(None, vec![(rig.kernel(), order())]);
        assert_eq!(outcomes, [None]);
        assert!(
            said.iter().any(|l| l
                == &format!(
                    "1 control connections refused from uid {}; the latest: NotTheKernel",
                    maknae_io::effective_uid()
                )),
            "{said:?}"
        );
    }

    /// Holds every revoke until released, counting those inside.
    struct Holding {
        config: maknae_config::MintingConfig,
        inside: std::sync::atomic::AtomicUsize,
        release: std::sync::atomic::AtomicBool,
    }

    impl MintFrames for Holding {
        fn config(&self) -> Result<&maknae_config::MintingConfig, &'static str> {
            Ok(&self.config)
        }

        fn mint(
            &self,
            _: &maknae_deputy::mint::admit::AdmittedMint<'_>,
            _: &dyn Fn() -> bool,
        ) -> (
            maknae_deputy::mint::minter::MintOutcome,
            maknae_deputy::mint::minter::LiveTokens,
        ) {
            unreachable!()
        }

        fn revoke(
            &self,
            _: &RevokeRequest,
            _: &maknae_config::AgentId,
            _: &maknae_config::GithubAppConfig,
        ) -> RevokeReply {
            use std::sync::atomic::Ordering;
            self.inside.fetch_add(1, Ordering::SeqCst);
            let by = std::time::Instant::now() + Duration::from_secs(20);
            while !self.release.load(Ordering::SeqCst) && std::time::Instant::now() < by {
                std::thread::sleep(Duration::from_millis(2));
            }
            RevokeReply::AlreadyGone
        }

        fn revoke_all(&self, _: maknae_deputy::mint::minter::LiveTokens) {}
    }

    #[test]
    fn a_control_session_is_served_while_every_order_slot_is_busy() {
        use std::sync::atomic::Ordering;
        let rig = Rig {
            within: Duration::from_secs(10),
            ..Rig::new()
        };
        let holding = Arc::new(Holding {
            config: deploy(),
            inside: std::sync::atomic::AtomicUsize::new(0),
            release: std::sync::atomic::AtomicBool::new(false),
        });
        let turns = Turns::default();
        let running = turns.begin(person(1000)).unwrap();
        let endpoint = rig.serve(Some(holding.clone()), turns.clone());
        let bytes = maknae_proto::launch_wire::encode_frame(&order())
            .unwrap()
            .to_vec();
        let endpoint = Arc::new(endpoint);
        let rt = endpoint.rt.handle().clone();
        let held: Vec<_> = (0..CONNECTIONS)
            .map(|_| {
                let (endpoint, bytes, (chain, key)) =
                    (endpoint.clone(), bytes.clone(), rig.kernel());
                rt.spawn(async move { endpoint.dial(chain, key, &bytes).await })
            })
            .collect();
        let by = std::time::Instant::now() + Duration::from_secs(10);
        while holding.inside.load(Ordering::SeqCst) < CONNECTIONS && std::time::Instant::now() < by
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(holding.inside.load(Ordering::SeqCst), CONNECTIONS);
        rt.block_on(async {
            let (chain, key) = rig.kernel();
            assert_eq!(
                endpoint.dial(chain, key, &bytes).await,
                None,
                "past every order slot"
            );
            let mut session = endpoint.standing(rig.kernel()).await;
            send(&mut session, &state(9, 2, vec![Resource::User(1000)])).await;
            assert_eq!(ack(&mut session).await, acked(9, 2, Applied::Nothing));
            assert_eq!(running.stopped(), Some(ResourceKind::User));
            drop(running);
            assert_eq!(ack(&mut session).await, acked(9, 2, Applied::Through(2)));
        });
        assert_eq!(
            holding.inside.load(Ordering::SeqCst),
            CONNECTIONS,
            "the ninth order never ran"
        );
        holding.release.store(true, Ordering::SeqCst);
        for h in held {
            assert_eq!(
                rt.block_on(h).unwrap(),
                Some(EgressOrderReply::Revoke(RevokeReply::AlreadyGone))
            );
        }
        let said = endpoint.said();
        assert!(
            said.iter().any(|l| l.starts_with(
                "1 control orders closed unanswered, every order slot busy, from uid "
            )),
            "{said:?}"
        );
    }

    #[test]
    fn an_undecodable_state_aborts_every_turn() {
        let rig = Rig::new();
        let turns = Turns::default();
        let endpoint = rig.serve(None, turns.clone());
        let mut running = vec![
            turns.begin(person(1000)).unwrap(),
            turns
                .begin(WorkScope {
                    uid: 2001,
                    agent: Some("coder".into()),
                    task: None,
                    since: 0,
                })
                .unwrap(),
        ];
        endpoint.rt.block_on(async {
            use tokio::io::AsyncWriteExt;
            let mut session = endpoint.standing(rig.kernel()).await;
            send(&mut session, &state(3, 1, vec![])).await;
            assert_eq!(ack(&mut session).await, acked(3, 1, Applied::Nothing));
            assert_eq!(ack(&mut session).await, acked(3, 1, Applied::Through(1)));
            session
                .write_all(&[0, 0, 0, 3, 0xff, 0xff, 0xff])
                .await
                .unwrap();
            session.flush().await.unwrap();
            let by = std::time::Instant::now() + Duration::from_secs(10);
            while running.iter().any(|t| t.stopped().is_none()) && std::time::Instant::now() < by {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            for t in &running {
                assert_eq!(t.stopped(), Some(ResourceKind::Site));
            }
            assert_eq!(turns.begin(person(1001)).err(), Some(ResourceKind::Site));
            running.clear();
            assert_eq!(
                ack(&mut session).await,
                acked(
                    0,
                    1,
                    Applied::Failed {
                        generation: 1,
                        code: ApplyFailure::Undecodable,
                        task: None,
                    }
                )
            );
            assert_eq!(ack(&mut session).await, None, "the session ends");

            let mut session = endpoint.standing(rig.kernel()).await;
            send(&mut session, &state(3, 1, vec![])).await;
            assert_eq!(ack(&mut session).await, acked(3, 1, Applied::Nothing));
            assert_eq!(ack(&mut session).await, acked(3, 1, Applied::Through(1)));
        });
        assert!(
            turns.begin(person(1001)).is_ok(),
            "the next state lifts the stop"
        );
        assert!(
            endpoint
                .said()
                .iter()
                .any(|l| l == "control session ended: Undecodable"),
            "{:?}",
            endpoint.said()
        );
    }

    #[test]
    fn a_lost_ack_is_answered_again_once_the_next_session_applies_its_state() {
        let rig = Rig::new();
        let turns = Turns::default();
        let endpoint = rig.serve(None, turns.clone());
        endpoint.rt.block_on(async {
            let mut first = endpoint.standing(rig.kernel()).await;
            send(&mut first, &state(5, 3, vec![Resource::User(1000)])).await;
            assert_eq!(ack(&mut first).await, acked(5, 3, Applied::Nothing));
            let _lost = ack(&mut first).await;
            drop(first);
            let mut second = endpoint.standing(rig.kernel()).await;
            send(&mut second, &state(5, 3, vec![Resource::User(1000)])).await;
            assert_eq!(ack(&mut second).await, acked(5, 3, Applied::Nothing));
            assert_eq!(ack(&mut second).await, acked(5, 3, Applied::Through(3)));
        });
        assert_eq!(turns.begin(person(1000)).err(), Some(ResourceKind::User));
    }

    fn said() -> (Say, Arc<std::sync::Mutex<Vec<String>>>) {
        let said = Arc::new(std::sync::Mutex::new(Vec::new()));
        let journal = Arc::clone(&said);
        let say: Say = Arc::new(move |l: &str| journal.lock().unwrap().push(l.to_string()));
        (say, said)
    }

    #[test]
    fn egress_refuses_to_start_without_its_identity_key_or_its_issuer_pin() {
        use std::os::unix::fs::PermissionsExt;
        let rig = Rig::new();
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let creds = tempfile::tempdir().unwrap();
        let me = maknae_io::effective_uid();
        let refused = |trust_domain: &str| {
            plane(
                trust_domain,
                dir.path(),
                me,
                dir.path(),
                creds.path().to_str(),
                maknae_crypto::Internal::default(),
            )
            .err()
            .expect("no start")
        };
        let why = refused(DOMAIN);
        assert!(why.starts_with("the plane issuer pin: "), "{why}");
        let pin = dir.path().join(maknae_vault::INT_CA_FILE);
        std::fs::write(&pin, rig.int.pem()).unwrap();
        std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(0o644)).unwrap();
        let why = refused(DOMAIN);
        assert!(why.starts_with("the identity key: "), "{why}");
        let key = IdentityKey::generate().unwrap();
        std::fs::write(
            creds
                .path()
                .join(maknae_vault::EGRESS_IDENTITY_KEY_CRED_NAME),
            &*key.to_pkcs8().unwrap(),
        )
        .unwrap();
        #[cfg(target_os = "macos")]
        {
            let why = refused(DOMAIN);
            assert!(why.starts_with("the identity key: "), "{why}");
        }
        #[cfg(not(target_os = "macos"))]
        {
            let why = refused("not a trust domain");
            assert!(why.starts_with("the plane client: "), "{why}");
            let plane = plane(
                DOMAIN,
                dir.path(),
                me,
                dir.path(),
                creds.path().to_str(),
                maknae_crypto::Internal::default(),
            )
            .unwrap();
            assert_eq!(
                plane.kernel,
                SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN)
            );
            assert!(
                plane.client.current_identity().is_none(),
                "nothing is minted"
            );
            std::fs::remove_file(dir.path().join(maknae_vault::INT_CA_FILE)).unwrap();
            let why = refused(DOMAIN);
            assert!(why.starts_with("the plane issuer pin: "), "{why}");
        }
    }

    #[test]
    fn egress_refuses_by_name_an_issuer_pin_another_could_change() {
        use std::os::unix::fs::PermissionsExt;
        let rig = Rig::new();
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let pin = dir.path().join(maknae_vault::INT_CA_FILE);
        std::fs::write(&pin, rig.int.pem()).unwrap();
        let me = maknae_io::effective_uid();
        let named = format!(
            "the plane issuer pin: the CA pin {} cannot be trusted: ",
            pin.display()
        );
        for (owner, mode) in [(me + 1, 0o644), (me, 0o664)] {
            std::fs::set_permissions(&pin, std::fs::Permissions::from_mode(mode)).unwrap();
            let why = plane(
                DOMAIN,
                dir.path(),
                owner,
                dir.path(),
                None,
                maknae_crypto::Internal::default(),
            )
            .err()
            .expect("no start");
            assert!(why.starts_with(&named), "{why}");
        }
    }

    #[test]
    fn the_egress_anchors_under_the_setting_it_is_given() {
        maknae_crypto::init().unwrap();
        let anchor = TestCa::root_on(&maknae_crypto::rcgen::PKCS_ECDSA_P384_SHA384);
        let over = |internal| {
            plane_over(
                PathBuf::from("/nonexistent/issue.sock"),
                TRUST_DOMAIN,
                &anchor.pin(),
                IdentityKey::generate().unwrap(),
                internal,
            )
        };
        let outside = maknae_crypto::Internal {
            own_ca: false,
            ..maknae_crypto::Internal::default()
        };
        assert!(over(outside).is_ok());
        assert_eq!(
            over(maknae_crypto::Internal::default())
                .err()
                .expect("no start"),
            format!(
                "the plane issuer pin: {}",
                maknae_vault::VaultError::ControlAnchor("ecdsa-p384-sha384".into())
            )
        );
    }

    #[tokio::test(start_paused = true)]
    async fn egress_refused_its_leaf_asks_again_and_listens_once_it_holds_one() {
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let issue = dir.path().join("issue.sock");
        let _kernel = ca.serve_issue(
            &issue,
            ca.kernel(PlaneKey::MlDsa87, None),
            vec![IssueAnswer::Refuse, IssueAnswer::Issue],
        );
        let plane = plane_over(
            issue,
            TRUST_DOMAIN,
            &ca.pin(),
            IdentityKey::generate().unwrap(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let (say, said) = said();
        let path = dir.path().join("control.sock");
        let socket = ControlSocket::Bound {
            path: path.clone(),
            group: nix::unistd::getegid(),
        };
        let listener = listening(&plane, socket, &say).await.unwrap();
        tokio::time::resume();
        let said = said.lock().unwrap().clone();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("asking for the plane leaf failed (")
                && said[0].ends_with("; asking again in 1s"),
            "{said:?}"
        );
        assert!(plane.client.current_identity().is_some());

        let me = maknae_io::effective_uid();
        let control = Arc::new(Control::new(
            (
                KernelOnly::new(me, false),
                Arc::clone(&plane.crl),
                Arc::clone(&plane.graph),
            ),
            None,
            Turns::default(),
            say,
            Duration::from_secs(10),
        ));
        let _serving = tokio::spawn(serve(listener, control));
        let (chain, key) = ca.leaf_der(
            &maknae_vault::Plane::Kernel.uri_san(TRUST_DOMAIN),
            &maknae_crypto::rcgen::PKCS_ML_DSA_87,
        );
        let mut stream = maknae_vault::PlaneConnector::connect_control_as_for_test(
            &path,
            chain,
            key,
            &ca.trust(),
            SanRule::for_plane(maknae_vault::Plane::Egress, TRUST_DOMAIN),
        )
        .await
        .expect("the kernel verifies the issued leaf against the issuer alone");
        write_framed(&mut stream, &order()).await.unwrap();
        assert_eq!(
            read_framed::<EgressOrderReply, _>(&mut stream)
                .await
                .unwrap(),
            EgressOrderReply::Revoke(RevokeReply::Refused(MintRefusal::Request))
        );
    }

    #[tokio::test]
    async fn the_egress_daemon_holds_only_the_graph_named_for_it() {
        use maknae_proto::desired::{CrlPart, GraphReport};
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let issue = dir.path().join("issue.sock");
        let _kernel = ca.serve_issue(
            &issue,
            ca.kernel(PlaneKey::MlDsa87, None),
            vec![IssueAnswer::Issue],
        );
        let plane = plane_over(
            issue,
            TRUST_DOMAIN,
            &ca.pin(),
            IdentityKey::generate().unwrap(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let (say, _said) = said();
        let path = dir.path().join("control.sock");
        let socket = ControlSocket::Bound {
            path: path.clone(),
            group: nix::unistd::getegid(),
        };
        let listener = listening(&plane, socket, &say).await.unwrap();
        let me = maknae_io::effective_uid();
        let control = Arc::new(Control::new(
            (
                KernelOnly::new(me, false),
                Arc::clone(&plane.crl),
                Arc::clone(&plane.graph),
            ),
            None,
            Turns::default(),
            say,
            Duration::from_secs(10),
        ));
        let _serving = tokio::spawn(serve(listener, control));
        let (chain, key) = ca.leaf_der(
            &maknae_vault::Plane::Kernel.uri_san(TRUST_DOMAIN),
            &maknae_crypto::rcgen::PKCS_ML_DSA_87,
        );
        let mut session = maknae_vault::PlaneConnector::connect_control_as_for_test(
            &path,
            chain,
            key,
            &ca.trust(),
            SanRule::for_plane(maknae_vault::Plane::Egress, TRUST_DOMAIN),
        )
        .await
        .unwrap();
        write_framed(&mut session, &EgressOrder::Control)
            .await
            .unwrap();
        let sent = |whole: Vec<u8>| -> Vec<StandingDown> {
            (0..)
                .map_while(|i| CrlPart::of(&whole, i))
                .map(StandingDown::GraphPart)
                .collect()
        };
        let (proxy, theirs) = ca.kernel_graph("maknae-proxy", TRUST_DOMAIN, 1, &[]);
        for part in sent(proxy) {
            write_framed(&mut session, &part).await.unwrap();
        }
        let refused = GraphReport {
            received: Some(theirs),
            applied: None,
        };
        let up = read_framed::<StandingUp, _>(&mut session).await.unwrap();
        assert_eq!(up, StandingUp::Graph(refused));
        let (egress, own) = ca.kernel_graph("maknae-egress", TRUST_DOMAIN, 1, &[]);
        for part in sent(egress) {
            write_framed(&mut session, &part).await.unwrap();
        }
        let held = GraphReport {
            received: Some(own),
            applied: Some(own),
        };
        let up = read_framed::<StandingUp, _>(&mut session).await.unwrap();
        assert_eq!(up, StandingUp::Graph(held));
        let beat = StandingDown::Beat {
            epoch: 7,
            generation: 0,
            graph: Some(own),
        };
        write_framed(&mut session, &beat).await.unwrap();
        let up = read_framed::<StandingUp, _>(&mut session).await.unwrap();
        assert!(matches!(up, StandingUp::Ack(_)), "{up:?}");
        let component = plane.graph.valid().map(|g| g.component.clone());
        assert_eq!(component.as_deref(), Some("maknae-egress"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_while_egress_waits_for_its_leaf_exits_zero_having_served_nothing() {
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let issue = dir.path().join("issue.sock");
        let (asked, mut refused) = tokio::sync::mpsc::unbounded_channel();
        let _kernel =
            ca.serve_issue_with(&issue, ca.kernel(PlaneKey::MlDsa87, None), move |_, _| {
                let _ = asked.send(());
                maknae_proto::issue::IssueReply::Refused
            });
        let plane = plane_over(
            issue,
            TRUST_DOMAIN,
            &ca.pin(),
            IdentityKey::generate().unwrap(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let (say, said) = said();
        let path = dir.path().join("control.sock");
        let socket = ControlSocket::Bound {
            path: path.clone(),
            group: nix::unistd::getegid(),
        };
        let stop = Box::pin(async move {
            refused.recv().await;
        });
        let code = start(&plane.client, listening(&plane, socket, &say), stop, &say)
            .await
            .err()
            .expect("nothing listens");
        assert_eq!(code, 0);
        assert!(!path.exists(), "no control socket was bound");
        assert!(plane.client.current_identity().is_none());
        let said = said.lock().unwrap().clone();
        assert_eq!(
            said.last().map(String::as_str),
            Some("stopped by SIGTERM or SIGINT"),
            "{said:?}"
        );
    }

    #[test]
    fn a_minted_leaf_listens_on_the_passed_or_the_bound_socket_and_the_start_keeps_it() {
        let rig = Rig::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sockets = tempfile::tempdir_in("/tmp").unwrap();
        let say: Say = Arc::new(|_: &str| {});
        let minted = || {
            let client = unminted(&rig, maknae_vault::Plane::Egress);
            client.install_identity_for_test(rig.int.leaf(
                &maknae_vault::Plane::Egress.uri_san(DOMAIN),
                PlaneKey::MlDsa87,
                None,
            ));
            Plane {
                client,
                trust: ControlTrust::from_pin(
                    &rig.int.pin(),
                    maknae_vault::Crl::none(),
                    maknae_crypto::Internal::default(),
                )
                .unwrap(),
                kernel: SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN),
                crl: maknae_vault::Crl::none(),
                graph: rig.graph(),
            }
        };
        rt.block_on(async {
            let plane = minted();
            let path = sockets.path().join("bound.sock");
            let bound = listen(
                &plane,
                ControlSocket::Bound {
                    path: path.clone(),
                    group: nix::unistd::getegid(),
                },
            );
            assert!(bound.is_ok(), "{:?}", bound.err());
            assert!(path.exists());
            let again = listen(
                &plane,
                ControlSocket::Bound {
                    path: sockets.path().join("again.sock"),
                    group: nix::unistd::getegid(),
                },
            );
            assert!(again
                .err()
                .is_some_and(|e| e.starts_with("the plane leaf: ")));

            let plane = minted();
            let path = sockets.path().join("passed.sock");
            let fd =
                std::os::fd::OwnedFd::from(std::os::unix::net::UnixListener::bind(&path).unwrap());
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o660))
                .unwrap();
            let passed = listen(&plane, ControlSocket::Inherited(fd)).unwrap();
            let stop = Box::pin(std::future::pending::<()>());
            let started = start(&plane.client, async { Ok(passed) }, stop, &say).await;
            assert!(started.is_ok());
            assert!(
                plane.client.current_identity().is_some(),
                "the leaf is kept"
            );
        });
    }

    #[test]
    fn a_refusal_or_a_stop_before_the_endpoint_listens_retires_the_leaf() {
        let rig = Rig::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ends = |refused: bool| {
            let client = unminted(&rig, maknae_vault::Plane::Egress);
            client.install_identity_for_test(rig.int.leaf(
                &maknae_vault::Plane::Egress.uri_san(DOMAIN),
                PlaneKey::MlDsa87,
                None,
            ));
            let said = Arc::new(std::sync::Mutex::new(Vec::new()));
            let journal = Arc::clone(&said);
            let say: Say = Arc::new(move |l: &str| journal.lock().unwrap().push(l.to_string()));
            let started = async move {
                match refused {
                    true => Err("sentinel-874-after-mint".to_string()),
                    false => std::future::pending().await,
                }
            };
            let stop = Box::pin(async move {
                if refused {
                    std::future::pending::<()>().await;
                }
            });
            let code = rt
                .block_on(start(&client, started, stop, &say))
                .err()
                .expect("nothing listens");
            assert!(client.current_identity().is_none(), "the leaf is retired");
            let said = said.lock().unwrap().clone();
            (code, said)
        };
        assert_eq!(
            ends(true),
            (
                1,
                vec!["refusing to start: sentinel-874-after-mint".to_string()]
            )
        );
        assert_eq!(
            ends(false),
            (
                0,
                vec!["stopped by SIGTERM or SIGINT; the leaf is retired".to_string()]
            )
        );
    }

    struct Panicking(maknae_config::MintingConfig);

    impl MintFrames for Panicking {
        fn config(&self) -> Result<&maknae_config::MintingConfig, &'static str> {
            Ok(&self.0)
        }

        fn mint(
            &self,
            _: &maknae_deputy::mint::admit::AdmittedMint<'_>,
            _: &dyn Fn() -> bool,
        ) -> (
            maknae_deputy::mint::minter::MintOutcome,
            maknae_deputy::mint::minter::LiveTokens,
        ) {
            unreachable!()
        }

        fn revoke(
            &self,
            _: &RevokeRequest,
            _: &maknae_config::AgentId,
            _: &maknae_config::GithubAppConfig,
        ) -> RevokeReply {
            panic!("sentinel-874-revoke")
        }

        fn revoke_all(&self, _: maknae_deputy::mint::minter::LiveTokens) {}
    }

    fn deploy() -> maknae_config::MintingConfig {
        maknae_config::MintingConfig {
            vault: maknae_config::MintVault {
                approle_mount: "approle".into(),
            },
            github_apps: std::collections::BTreeMap::from([(
                "deploy".to_string(),
                maknae_config::GithubAppConfig {
                    app_id: 1,
                    installation_id: 2,
                    host: "github.example".into(),
                    api: maknae_config::ApiBase::parse("https://api.github.example").unwrap(),
                    transit_mount: "transit".into(),
                    transit_key: "deploy-app".into(),
                },
            )]),
        }
    }

    #[test]
    fn an_order_that_is_not_one_or_whose_revoke_panics_is_journalled_and_unanswered() {
        let rig = Rig::new();
        let junk = [0u8, 0, 0, 3, 0xff, 0xff, 0xff].to_vec();
        let oversize = ((maknae_proto::EGRESS_ORDER_MAX + 1) as u32)
            .to_be_bytes()
            .to_vec();
        let encoded = maknae_proto::launch_wire::encode_frame(&order())
            .unwrap()
            .to_vec();
        let mint: Arc<dyn MintFrames> = Arc::new(Panicking(deploy()));
        let (outcomes, said) = rig.exchanged(
            Some(Arc::clone(&mint)),
            0,
            vec![
                (rig.kernel(), junk),
                (rig.kernel(), oversize),
                (rig.kernel(), encoded),
            ],
        );
        assert_eq!(outcomes, [None, None, None]);
        let unreadable = said
            .iter()
            .filter(|l| l.starts_with("control order unreadable: "))
            .count();
        assert_eq!(unreadable, 2, "{said:?}");
        assert!(
            said.iter().any(|l| l.starts_with("control revoke ended: ")),
            "{said:?}"
        );
    }

    #[test]
    fn a_connection_past_every_slot_is_closed_unanswered() {
        let rig = Rig {
            within: Duration::from_secs(10),
            ..Rig::new()
        };
        let (outcomes, said) = rig.exchanged(
            None,
            CONNECTIONS,
            vec![(
                rig.kernel(),
                maknae_proto::launch_wire::encode_frame(&order())
                    .unwrap()
                    .to_vec(),
            )],
        );
        assert_eq!(outcomes, [None]);
        assert!(
            said.iter().any(|l| l.starts_with(
                "1 control connections closed unanswered, every slot busy, from uid "
            )),
            "{said:?}"
        );
    }

    #[test]
    fn an_order_not_sent_in_time_is_journalled_and_unanswered() {
        let rig = Rig::new();
        let (outcomes, said) = rig.exchanged(None, 0, vec![(rig.kernel(), Vec::new())]);
        assert_eq!(outcomes, [None]);
        assert!(
            said.iter().any(|l| l == "control order not read in time"),
            "{said:?}"
        );
    }
    /// A client for `plane` whose issue socket no one answers.
    fn unminted(rig: &Rig, plane: maknae_vault::Plane) -> Arc<PlaneClient> {
        let subject = PlaneSubject::Fixed(plane);
        let issuer = SocketIssuer::new(
            std::path::PathBuf::from("/nonexistent/issue.sock"),
            subject.clone(),
            IdentityKey::generate().unwrap(),
            ControlTrust::from_pin(
                &rig.int.pin(),
                maknae_vault::Crl::none(),
                maknae_crypto::Internal::default(),
            )
            .unwrap(),
            DOMAIN,
        );
        Arc::new(PlaneClient::with_source(subject, DOMAIN, Arc::new(issuer)).unwrap())
    }

    #[test]
    fn the_daemon_ends_on_a_stop_the_endpoints_failure_or_the_leafs_lapse() {
        let rig = Rig::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ended = |serving_fails: bool, stops: bool, holds_a_leaf: bool| {
            let client = unminted(&rig, maknae_vault::Plane::Egress);
            if holds_a_leaf {
                client.install_identity_for_test(rig.int.leaf(
                    &maknae_vault::Plane::Egress.uri_san(DOMAIN),
                    PlaneKey::MlDsa87,
                    None,
                ));
            }
            let (say, said) = said();
            let serving = async move {
                match serving_fails {
                    true => io::Error::other("sentinel-874-accept"),
                    false => std::future::pending().await,
                }
            };
            let stop = async move {
                if !stops {
                    std::future::pending::<()>().await;
                }
            };
            let code = rt.block_on(until_ended(Arc::clone(&client), serving, stop, &say));
            assert!(client.current_identity().is_none());
            let said = said.lock().unwrap().clone();
            (code, said)
        };
        let failed = || {
            (
                1,
                vec!["the control endpoint failed: sentinel-874-accept".to_string()],
            )
        };
        assert_eq!(
            ended(true, true, true),
            failed(),
            "a failure ready with a stop wins"
        );
        assert_eq!(ended(true, false, false), failed());
        let stopped = || {
            (
                0,
                vec!["stopped by SIGTERM or SIGINT; the leaf is retired".to_string()],
            )
        };
        assert_eq!(ended(false, true, true), stopped());
        assert_eq!(ended(false, true, false), stopped());
        let (code, said) = ended(false, false, false);
        assert_eq!(code, 1);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("the plane leaf can no longer be renewed: "),
            "{said:?}"
        );
    }

    #[test]
    fn a_peer_not_at_the_kernels_uid_is_refused_before_its_handshake_and_throttled() {
        let rig = Rig::new();
        let rig = Rig {
            kernel_uid: rig.kernel_uid + 1,
            ..rig
        };
        let stranger = rig.as_plane(maknae_vault::Plane::Egress);
        let (outcomes, said) = rig.ordered(
            None,
            vec![
                (stranger.clone(), order()),
                (stranger.clone(), order()),
                (stranger, order()),
            ],
        );
        assert_eq!(outcomes, [None, None, None]);
        let uid = maknae_io::effective_uid();
        assert_eq!(
            said,
            [
                format!("1 control connections refused from uid {uid}; the latest: NotTheKernel"),
                format!("2 control connections refused from uid {uid}; the latest: NotTheKernel"),
            ]
        );
    }

    #[test]
    fn a_kernel_leaf_outside_maknaed_t_is_refused_after_its_handshake() {
        let rig = Rig {
            selinux: true,
            ..Rig::new()
        };
        let (outcomes, said) = rig.ordered(None, vec![(rig.kernel(), order())]);
        assert_eq!(outcomes, [None]);
        let uid = maknae_io::effective_uid();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with(&format!(
                "1 control connections refused from uid {uid}; the latest: "
            )),
            "{said:?}"
        );
    }

    #[test]
    fn a_sigterm_or_a_sigint_is_a_stop() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for signal in [nix::sys::signal::SIGTERM, nix::sys::signal::SIGINT] {
            rt.block_on(async {
                let stop = stopped().unwrap();
                nix::sys::signal::raise(signal).unwrap();
                tokio::time::timeout(Duration::from_secs(5), stop)
                    .await
                    .unwrap_or_else(|_| panic!("{signal} stops the daemon"));
            });
        }
    }

    #[test]
    fn a_fatal_accept_error_ends_the_endpoint() {
        let rig = Rig::new();
        let said = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let journal = Arc::clone(&said);
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let bound = std::os::unix::net::UnixListener::bind(dir.path().join("c.sock")).unwrap();
        let trust = ControlTrust::from_pin(
            &rig.int.pin(),
            maknae_vault::Crl::none(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let (chain, key) = rig.as_plane(maknae_vault::Plane::Egress);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ended = rt.block_on(async {
            let listener = PlaneListener::control_from_inherited(
                std::os::fd::OwnedFd::from(bound),
                ServerIdentity::from_leaf_for_test(chain, key),
                trust,
                SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN),
            )
            .unwrap();
            let control = Arc::new(Control::new(
                (
                    KernelOnly::new(rig.kernel_uid, false),
                    maknae_vault::Crl::none(),
                    rig.graph(),
                ),
                None,
                Turns::default(),
                Arc::new(move |l: &str| journal.lock().unwrap().push(l.to_string())),
                rig.within,
            ));
            control.accept_errors.lock().unwrap().extend([
                RawAcceptError::Accept(io::Error::from(io::ErrorKind::Interrupted)),
                RawAcceptError::PeerCreds("sentinel-874-creds".into()),
                RawAcceptError::Accept(io::Error::from(io::ErrorKind::ConnectionAborted)),
                RawAcceptError::Accept(io::Error::from(io::ErrorKind::PermissionDenied)),
            ]);
            tokio::time::timeout(Duration::from_secs(10), serve(listener, control)).await
        });
        let e = ended.expect("a fatal accept error ends the endpoint");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert_eq!(
            *said.lock().unwrap(),
            ["1 control connections refused from uid unknown; the latest: peer credentials: sentinel-874-creds"]
        );
    }

    struct Gone(maknae_config::MintingConfig);

    impl MintFrames for Gone {
        fn config(&self) -> Result<&maknae_config::MintingConfig, &'static str> {
            Ok(&self.0)
        }

        fn mint(
            &self,
            _: &maknae_deputy::mint::admit::AdmittedMint<'_>,
            _: &dyn Fn() -> bool,
        ) -> (
            maknae_deputy::mint::minter::MintOutcome,
            maknae_deputy::mint::minter::LiveTokens,
        ) {
            unreachable!()
        }

        fn revoke(
            &self,
            req: &RevokeRequest,
            agent: &maknae_config::AgentId,
            app: &maknae_config::GithubAppConfig,
        ) -> RevokeReply {
            assert_eq!(
                (req.task.as_str(), agent.as_str(), app.transit_key.as_str()),
                ("task-1", "coder", "deploy-app")
            );
            RevokeReply::AlreadyGone
        }

        fn revoke_all(&self, _: maknae_deputy::mint::minter::LiveTokens) {}
    }

    #[test]
    fn a_revoke_is_answered_with_no_policy_graph_held() {
        let rig = Rig::new();
        assert_eq!(
            rig.graph().report(),
            maknae_proto::desired::GraphReport::default()
        );
        let (replies, _) = rig.ordered(
            Some(Arc::new(Gone(deploy()))),
            vec![(rig.kernel(), order())],
        );
        assert_eq!(
            replies,
            vec![Some(EgressOrderReply::Revoke(RevokeReply::AlreadyGone))]
        );
    }

    #[test]
    fn the_kernels_revoke_is_answered_by_this_endpoint() {
        let rig = Rig::new();
        let kernel = unminted(&rig, maknae_vault::Plane::Kernel);
        kernel.install_identity_for_test(rig.int.leaf(
            &maknae_vault::Plane::Kernel.uri_san(DOMAIN),
            PlaneKey::MlDsa87,
            None,
        ));
        let trust = ControlTrust::from_pin(
            &rig.int.pin(),
            maknae_vault::Crl::none(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let sockets = tempfile::tempdir_in("/tmp").unwrap();
        let path = sockets.path().join("control.sock");
        let me = maknae_io::effective_uid();
        let (chain, key) = rig.as_plane(maknae_vault::Plane::Egress);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let reply = rt.block_on(async {
            let fd =
                std::os::fd::OwnedFd::from(std::os::unix::net::UnixListener::bind(&path).unwrap());
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o660))
                .unwrap();
            let listener = PlaneListener::control_from_inherited(
                fd,
                ServerIdentity::from_leaf_for_test(chain, key),
                Arc::clone(&trust),
                SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN),
            )
            .unwrap();
            let control = Arc::new(Control::new(
                (
                    KernelOnly::new(me, false),
                    maknae_vault::Crl::none(),
                    rig.graph(),
                ),
                Some(Arc::new(Gone(deploy()))),
                Turns::default(),
                Arc::new(|_: &str| {}),
                rig.within,
            ));
            let serving = tokio::spawn(serve(listener, control));
            let mut stream = maknae_vault::MemberEnd::egress(me)
                .with_walk_for_test(sockets.path(), me)
                .connect(&path, &kernel, &trust)
                .await
                .unwrap();
            write_framed(&mut stream, &order()).await.unwrap();
            let reply = read_framed::<EgressOrderReply, _>(&mut stream).await;
            serving.abort();
            reply
        });
        assert_eq!(
            reply.unwrap(),
            EgressOrderReply::Revoke(RevokeReply::AlreadyGone)
        );
    }

    #[test]
    fn a_member_given_a_crl_refuses_a_listed_kernel_leaf_at_its_next_handshake() {
        use maknae_proto::desired::{CrlPart, StandingDown, StandingUp, State};
        use tokio::io::AsyncReadExt;
        let rig = Rig::new();
        let kernel = unminted(&rig, maknae_vault::Plane::Kernel);
        let leaf = rig.int.leaf(
            &maknae_vault::Plane::Kernel.uri_san(DOMAIN),
            PlaneKey::MlDsa87,
            None,
        );
        let listed =
            maknae_vault::encode_list([maknae_vault::test_pki::identity_serial(&leaf).as_slice()]);
        kernel.install_identity_for_test(leaf);
        let pin = rig.int.pin();
        let dialer = ControlTrust::from_pin(
            &pin,
            maknae_vault::Crl::none(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let crl = maknae_vault::Crl::none();
        let trust =
            ControlTrust::from_pin(&pin, Arc::clone(&crl), maknae_crypto::Internal::default())
                .unwrap();
        let sockets = tempfile::tempdir_in("/tmp").unwrap();
        let path = sockets.path().join("control.sock");
        let me = maknae_io::effective_uid();
        let (chain, key) = rig.as_plane(maknae_vault::Plane::Egress);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let fd =
                std::os::fd::OwnedFd::from(std::os::unix::net::UnixListener::bind(&path).unwrap());
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o660))
                .unwrap();
            let listener = PlaneListener::control_from_inherited(
                fd,
                ServerIdentity::from_leaf_for_test(chain, key),
                trust,
                SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN),
            )
            .unwrap();
            let control = Arc::new(Control::new(
                (KernelOnly::new(me, false), Arc::clone(&crl), rig.graph()),
                None,
                Turns::default(),
                Arc::new(|_: &str| {}),
                rig.within,
            ));
            let _serving = tokio::spawn(serve(listener, control));
            let member = maknae_vault::MemberEnd::egress(me).with_walk_for_test(sockets.path(), me);
            let dial = || member.connect(&path, &kernel, &dialer);
            let mut session = dial().await.unwrap();
            write_framed(&mut session, &EgressOrder::Control)
                .await
                .unwrap();
            let state = StandingDown::State(State {
                epoch: 7,
                generation: 1,
                stopped: Vec::new(),
            });
            write_framed(&mut session, &state).await.unwrap();
            loop {
                let StandingUp::Ack(ack) = read_framed(&mut session).await.unwrap() else {
                    panic!("a graph report from a member sent no graph")
                };
                if ack.applied == maknae_proto::desired::Applied::Through(1) {
                    break;
                }
            }
            for part in (0..).map_while(|i| CrlPart::of(&listed, i)) {
                write_framed(&mut session, &StandingDown::CrlPart(part))
                    .await
                    .unwrap();
            }
            let mut byte = [0u8; 1];
            let ended = tokio::time::timeout(Duration::from_secs(30), session.read(&mut byte))
                .await
                .expect("the listed kernel's session is ended");
            assert!(matches!(ended, Ok(0) | Err(_)), "{ended:?}");
            if let Ok(mut again) = dial().await {
                let _ = write_framed(&mut again, &EgressOrder::Control).await;
                let refused = tokio::time::timeout(Duration::from_secs(30), again.read(&mut byte))
                    .await
                    .expect("the listed leaf's handshake is answered");
                assert!(matches!(refused, Ok(0) | Err(_)), "{refused:?}");
            }
        });
    }
}
