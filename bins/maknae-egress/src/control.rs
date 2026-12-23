//! The Egress Daemon's control-plane endpoint (#874): its plane leaf, and the kernel's orders,
//! one per connection, admitted from the kernel alone.

use crate::serve::MintFrames;
use maknae_deputy::mint::admit::admit_revoke;
use maknae_launch_gate::accept::accepted;
use maknae_launch_gate::throttle::{self, PerUid};
use maknae_proto::{EgressOrder, EgressOrderReply, MintRefusal, RevokeReply, RevokeRequest};
use maknae_vault::framed::{read_framed, write_framed};
use maknae_vault::{
    AuthenticatedStream, ControlTrust, EgressLogin, KernelOnly, PeerCreds, PlaneClient,
    PlaneListener, RawAcceptError, RawPlaneConn, RejectReason, SanRule, ServerIdentity,
};
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

pub(crate) const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);
/// Each read and write of an order connection; the revoke between them is bounded by its own
/// forge call.
pub(crate) const ORDER_WITHIN: Duration = Duration::from_secs(10);
pub(crate) const CONNECTIONS: usize = 8;

pub(crate) type Say = Arc<dyn Fn(&str) + Send + Sync>;

/// The daemon's plane client before its leaf is minted, and the kernel's trust.
pub(crate) struct Plane {
    pub(crate) client: Arc<PlaneClient>,
    pub(crate) trust: Arc<ControlTrust>,
    pub(crate) kernel: SanRule,
}

/// The CA pins and the plane client; nothing is minted.
pub(crate) fn plane(login: &EgressLogin, credentials_dir: Option<&str>) -> Result<Plane, String> {
    let ca = maknae_vault::load_ca_pin_in(&login.ca_dir)
        .map_err(|e| format!("the plane CA pins: {e}"))?;
    let trust = ControlTrust::from_pin(&ca).map_err(|e| format!("the plane CA pins: {e}"))?;
    let client = PlaneClient::for_egress(login, credentials_dir)
        .map_err(|e| format!("the plane client: {e}"))?;
    Ok(Plane {
        client: Arc::new(client),
        trust,
        kernel: SanRule::for_plane(maknae_vault::Plane::Kernel, &login.trust_domain),
    })
}

/// Where the control endpoint listens: the socket the init system passed, or one it binds.
pub(crate) enum ControlSocket {
    Inherited(std::os::fd::OwnedFd),
    Bound {
        path: std::path::PathBuf,
        group: nix::unistd::Gid,
    },
}

/// Mints the leaf and listens with it on `socket`; called on the runtime.
pub(crate) async fn listening(
    plane: &Plane,
    socket: ControlSocket,
) -> Result<PlaneListener, String> {
    plane
        .client
        .mint()
        .await
        .map_err(|e| format!("the plane leaf: {e}"))?;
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
        ControlSocket::Bound { path, group } => {
            PlaneListener::bind_control(&path, identity, trust, kernel, Some(group))
        }
    }
    .map_err(|e| format!("the control socket: {e}"))
}

/// Waits for `started` to mint the leaf and listen with it. A stop first, or a failure of
/// `started`, retires the leaf, revokes its token and is the exit code returned as the error.
pub(crate) async fn start<S: std::future::Future<Output = ()> + Unpin>(
    client: &PlaneClient,
    started: impl std::future::Future<Output = Result<PlaneListener, String>>,
    mut stop: S,
    say: &Say,
) -> Result<(PlaneListener, S), i32> {
    let started = tokio::select! {
        biased;
        got = started => got,
        () = &mut stop => return Err(retired(client, None, say).await),
    };
    match started {
        Ok(listener) => Ok((listener, stop)),
        Err(why) => Err(retired(client, Some(format!("refusing to start: {why}")), say).await),
    }
}

/// Who the endpoint answers, and with what.
pub(crate) struct Control {
    kernel: KernelOnly,
    mint: Option<Arc<dyn MintFrames>>,
    say: Say,
    within: Duration,
    refused: PerUid,
    busy: PerUid,
    #[cfg(test)]
    accept_errors: std::sync::Mutex<std::collections::VecDeque<RawAcceptError>>,
}

/// Serves orders from `listener` until an accept error ends it.
pub(crate) async fn serve(listener: PlaneListener, control: Arc<Control>) -> io::Error {
    let listener = Arc::new(listener);
    let permits = Arc::new(Semaphore::new(CONNECTIONS));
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
            let _permit = permit;
            let uid = creds.uid;
            match listener
                .finish_handshake(raw, creds, HANDSHAKE_WITHIN)
                .await
            {
                Ok(stream) => control.order(stream).await,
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
pub(crate) fn stopped() -> io::Result<impl std::future::Future<Output = ()>> {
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
/// retires the leaf and revokes its token; a failure ready with a stop wins. The exit code is 0
/// for a stop alone.
pub(crate) async fn until_ended(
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

/// Retires the leaf, revokes its token and journals why the daemon ended.
async fn retired(client: &PlaneClient, failed: Option<String>, say: &Say) -> i32 {
    let unrevoked = client.shutdown().await.err();
    match (&failed, unrevoked) {
        (None, None) => {
            say("stopped by SIGTERM or SIGINT; the leaf is retired and its Vault token revoked")
        }
        (None, Some(f)) => say(&format!(
            "stopped by SIGTERM or SIGINT; the leaf is retired, but its Vault token was not revoked ({f}) and may stay valid until its TTL"
        )),
        (Some(why), unrevoked) => {
            say(why);
            if let Some(f) = unrevoked {
                say(&format!(
                    "its Vault token was not revoked ({f}) and may stay valid until its TTL"
                ));
            }
        }
    }
    i32::from(failed.is_some())
}

impl Control {
    pub(crate) fn new(
        kernel: KernelOnly,
        mint: Option<Arc<dyn MintFrames>>,
        say: Say,
        within: Duration,
    ) -> Self {
        Self {
            kernel,
            mint,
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

    /// One order connection: refused before its first frame unless its peer is the kernel.
    pub(crate) async fn order(&self, mut stream: AuthenticatedStream) {
        if let Err(why) = self.kernel.admit(&stream) {
            self.refused(Some(stream.peer_creds().uid), &format!("{why:?}"));
            return;
        }
        let order = match tokio::time::timeout(self.within, read_framed(&mut stream)).await {
            Ok(Ok(order)) => order,
            Ok(Err(e)) => return (self.say)(&format!("control order unreadable: {e}")),
            Err(_) => return (self.say)("control order not read in time"),
        };
        let reply = match order {
            EgressOrder::Revoke(req) => {
                let mint = self.mint.clone();
                let revoked =
                    tokio::task::spawn_blocking(move || revoke(mint.as_deref(), &req)).await;
                match revoked {
                    Ok(reply) => EgressOrderReply::Revoke(reply),
                    Err(e) => return (self.say)(&format!("control revoke ended: {e}")),
                }
            }
            EgressOrder::Control => return (self.say)("control order refused"),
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
    use crate::test_frames::{order, Rig, DOMAIN};
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_vault::Audience;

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

        let rig = Rig {
            kernel_uid: rig.kernel_uid + 1,
            ..rig
        };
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

    #[test]
    fn a_standing_session_is_refused_and_closed() {
        let rig = Rig::new();
        let (outcomes, said) = rig.ordered(None, vec![(rig.kernel(), EgressOrder::Control)]);
        assert_eq!(outcomes, [None]);
        assert_eq!(said, ["control order refused"]);
    }

    #[test]
    fn egress_refuses_to_start_without_its_leaf() {
        let rig = Rig::new();
        let dir = tempfile::tempdir().unwrap();
        let creds = tempfile::tempdir().unwrap();
        std::fs::write(
            creds.path().join(maknae_vault::EGRESS_SECRET_ID_CRED_NAME),
            "secret-sentinel\n",
        )
        .unwrap();
        let login = EgressLogin {
            addr: "https://127.0.0.1:1".into(),
            trust_domain: DOMAIN.into(),
            pki_int_mount: "pki-int".into(),
            plane_key: PlaneKey::MlDsa87,
            approle_mount: "maknae-egress-approle".into(),
            role_id: "role-sentinel".into(),
            credential: maknae_vault::EGRESS_SECRET_ID_CRED_NAME.into(),
            ca_dir: dir.path().to_path_buf(),
            keychain_dir: dir.path().to_path_buf(),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let socket = tempfile::tempdir_in("/tmp").unwrap();
        let started = |login: &EgressLogin| match plane(login, creds.path().to_str()) {
            Err(why) => why,
            Ok(plane) => {
                let at = ControlSocket::Bound {
                    path: socket.path().join("control.sock"),
                    group: nix::unistd::getegid(),
                };
                rt.block_on(listening(&plane, at))
                    .err()
                    .expect("no leaf, no start")
            }
        };
        assert!(started(&login).starts_with("the plane CA pins: "));
        for (name, pem) in [
            (maknae_vault::ROOT_CA_FILE, rig.root.pem()),
            (maknae_vault::INT_CA_FILE, rig.int.pem()),
            (
                maknae_vault::EGRESS_VAULT_CA_FILE,
                crate::opener::tests::TEST_CA_PEM,
            ),
        ] {
            std::fs::write(dir.path().join(name), pem).unwrap();
        }
        let blank = EgressLogin {
            role_id: " ".into(),
            ..login.clone()
        };
        assert!(started(&blank).starts_with("the plane client: "));
        let why = started(&login);
        assert!(why.starts_with("the plane leaf: "), "{why}");
        assert!(!socket.path().join("control.sock").exists());

        let plane = plane(&login, creds.path().to_str()).unwrap();
        assert_eq!(
            plane.kernel,
            SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN)
        );
        assert!(
            plane.client.current_identity().is_none(),
            "nothing is minted"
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
            let (dir, creds, client) = offline_client(&rig);
            client.install_identity_for_test(rig.int.leaf(
                &maknae_vault::Plane::Egress.uri_san(DOMAIN),
                PlaneKey::MlDsa87,
                None,
            ));
            let plane = Plane {
                client,
                trust: ControlTrust::from_pin(&rig.root.pin_over(&rig.int)).unwrap(),
                kernel: SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN),
            };
            (dir, creds, plane)
        };
        rt.block_on(async {
            let (_dir, _creds, plane) = minted();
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

            let (_dir, _creds, plane) = minted();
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
            let (_dir, _creds, client) = offline_client(&rig);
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
                vec![
                    "stopped by SIGTERM or SIGINT; the leaf is retired and its Vault token revoked"
                        .to_string()
                ]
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
        ) -> (
            maknae_proto::MintReply,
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
    fn offline_client(rig: &Rig) -> (tempfile::TempDir, tempfile::TempDir, Arc<PlaneClient>) {
        let dir = tempfile::tempdir().unwrap();
        let creds = tempfile::tempdir().unwrap();
        std::fs::write(
            creds.path().join(maknae_vault::EGRESS_SECRET_ID_CRED_NAME),
            "secret-sentinel\n",
        )
        .unwrap();
        for (name, pem) in [
            (maknae_vault::ROOT_CA_FILE, rig.root.pem()),
            (maknae_vault::INT_CA_FILE, rig.int.pem()),
            (
                maknae_vault::EGRESS_VAULT_CA_FILE,
                crate::opener::tests::TEST_CA_PEM,
            ),
        ] {
            std::fs::write(dir.path().join(name), pem).unwrap();
        }
        let login = EgressLogin {
            addr: "https://127.0.0.1:1".into(),
            trust_domain: DOMAIN.into(),
            pki_int_mount: "pki-int".into(),
            plane_key: PlaneKey::MlDsa87,
            approle_mount: "maknae-egress-approle".into(),
            role_id: "role-sentinel".into(),
            credential: maknae_vault::EGRESS_SECRET_ID_CRED_NAME.into(),
            ca_dir: dir.path().to_path_buf(),
            keychain_dir: dir.path().to_path_buf(),
        };
        let client = PlaneClient::for_egress(&login, creds.path().to_str()).unwrap();
        (dir, creds, Arc::new(client))
    }

    #[test]
    fn the_units_stop_budget_covers_the_token_revoke() {
        const SLACK: Duration = Duration::from_secs(15);
        let chain = maknae_vault::PLANE_SHUTDOWN_BOUND;
        let unit = include_str!("../../../packaging/common/maknae-egress.service");
        let stops: Vec<&str> = unit
            .lines()
            .filter_map(|l| l.strip_prefix("TimeoutStopSec="))
            .collect();
        let [stop] = stops[..] else {
            panic!("maknae-egress.service states TimeoutStopSec= once: {stops:?}");
        };
        let plist = include_str!("../../../packaging/macos/io.maknae.maknae-egress.plist");
        let after = &plist[plist
            .find("<key>ExitTimeOut</key>")
            .expect("the plist states ExitTimeOut")..];
        let s = after.find("<integer>").unwrap() + "<integer>".len();
        let e = s + after[s..].find("</integer>").unwrap();
        for (name, secs) in [("TimeoutStopSec", stop), ("ExitTimeOut", &after[s..e])] {
            let budget = Duration::from_secs(secs.parse().unwrap());
            assert!(
                budget > chain,
                "{name}: {budget:?} does not cover {chain:?}"
            );
            assert!(
                budget <= chain + SLACK,
                "{name}: {budget:?} is past {chain:?} + {SLACK:?}"
            );
        }
    }

    #[test]
    fn the_daemon_ends_on_a_stop_the_endpoints_failure_or_the_leafs_lapse() {
        let rig = Rig::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let ended = |serving_fails: bool, stops: bool, unanswered_login: bool| {
            let (_dir, _creds, client) = offline_client(&rig);
            if unanswered_login {
                assert!(rt.block_on(client.mint()).is_err());
            }
            let said = Arc::new(std::sync::Mutex::new(Vec::new()));
            let journal = Arc::clone(&said);
            let say: Say = Arc::new(move |l: &str| journal.lock().unwrap().push(l.to_string()));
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
        let (code, said) = ended(true, true, true);
        assert_eq!(code, 1, "a failure ready with a stop wins");
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(said[0], "the control endpoint failed: sentinel-874-accept");
        assert!(
            said[1].starts_with("its Vault token was not revoked ("),
            "{said:?}"
        );
        let (code, said) = ended(false, true, true);
        assert_eq!(code, 0);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("stopped by SIGTERM or SIGINT; the leaf is retired, but its Vault token was not revoked ("),
            "{said:?}"
        );
        let (code, said) = ended(true, false, true);
        assert_eq!(code, 1);
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(said[0], "the control endpoint failed: sentinel-874-accept");
        assert!(
            said[1].starts_with("its Vault token was not revoked ("),
            "{said:?}"
        );
        assert_eq!(
            ended(false, true, false),
            (
                0,
                vec![
                    "stopped by SIGTERM or SIGINT; the leaf is retired and its Vault token revoked"
                        .to_string()
                ]
            )
        );
        assert_eq!(
            ended(true, false, false),
            (
                1,
                vec!["the control endpoint failed: sentinel-874-accept".to_string()]
            )
        );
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
        let trust = ControlTrust::from_pin(&rig.root.pin_over(&rig.int)).unwrap();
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
                KernelOnly::new(rig.kernel_uid, false),
                None,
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
        ) -> (
            maknae_proto::MintReply,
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
    fn the_kernels_revoke_is_answered_by_this_endpoint() {
        let rig = Rig::new();
        let (_dir, _creds, kernel) = offline_client(&rig);
        kernel.install_identity_for_test(rig.int.leaf(
            &maknae_vault::Plane::Kernel.uri_san(DOMAIN),
            PlaneKey::MlDsa87,
            None,
        ));
        let trust = ControlTrust::from_pin(&rig.root.pin_over(&rig.int)).unwrap();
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
                KernelOnly::new(me, false),
                Some(Arc::new(Gone(deploy()))),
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
}
