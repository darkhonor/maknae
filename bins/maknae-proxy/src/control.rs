//! The proxy's control-plane endpoint (#875): its plane leaf, and the kernel's standing session,
//! admitted from the kernel alone, whose stop state closes the tunnels it covers.

use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use maknae_config::{ConfigError, ProxyPlane};
use maknae_crypto::plane_key::PlaneKey;
use maknae_launch_gate::accept::accepted;
use maknae_launch_gate::throttle::{self, PerUid};
use maknae_proto::desired::{ApplyFailure, Resource, State, TaskRun};
use maknae_vault::standing::{serve_standing, Apply, BoxFuture, Seat, StandingEnd};
use maknae_vault::{
    AuthenticatedStream, ControlTrust, EgressLogin, KernelOnly, PeerCreds, PlaneClient,
    PlaneListener, RawAcceptError, RawPlaneConn, RejectReason, SanRule, ServerIdentity,
};
use tokio::sync::Semaphore;

use crate::audit::Journal;
use crate::boot::Proxy;
use crate::tickets::Tickets;

pub const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);
/// Each answer the standing session writes.
pub const WRITE_WITHIN: Duration = Duration::from_secs(10);
/// Connections held from their accept to the end of their handshake.
pub const OPENING: usize = 8;
/// The name the socket unit gives the control socket (`FileDescriptorName=`).
pub const CONTROL_NAME: &str = "control";

/// The proxy's plane login: its AppRole's role id, read from `dir` by `role_id`, and the plane
/// facts `maknae enroll` writes.
pub fn login(
    dir: &Path,
    plane: &ProxyPlane,
    role_id: impl FnOnce(&Path) -> Result<String, ConfigError>,
) -> Result<EgressLogin, String> {
    let facts = &plane.plane;
    let plane_key = PlaneKey::parse(&facts.plane_key)
        .ok_or_else(|| format!("unknown plane key {:?}", facts.plane_key))?;
    let role_id = role_id(&dir.join(maknae_config::MINT_ROLE_ID_FILE))
        .map_err(|e| format!("the role id could not be read: {e}"))?;
    Ok(EgressLogin {
        addr: plane.vault_addr.clone(),
        trust_domain: facts.trust_domain.clone(),
        pki_int_mount: facts.pki_int_mount.clone(),
        plane_key,
        approle_mount: facts.approle_mount.clone(),
        role_id,
        credential: maknae_vault::PROXY_SECRET_ID_CRED_NAME.to_string(),
        ca_dir: dir.to_path_buf(),
        keychain_dir: dir.to_path_buf(),
    })
}

/// The proxy's plane client before its leaf is minted, and the kernel's trust.
pub struct Plane {
    pub client: Arc<PlaneClient>,
    trust: Arc<ControlTrust>,
    kernel: SanRule,
    /// The CA's list `trust` checks against, which the kernel's standing session fills.
    pub crl: Arc<maknae_vault::Crl>,
}

/// The CA pins and the plane client; nothing is minted.
pub fn plane(login: &EgressLogin, credentials_dir: Option<&str>) -> Result<Plane, String> {
    let ca = maknae_vault::load_ca_pin_in(&login.ca_dir)
        .map_err(|e| format!("the plane CA pins: {e}"))?;
    let crl = maknae_vault::Crl::none();
    let trust = ControlTrust::from_pin(&ca, Arc::clone(&crl))
        .map_err(|e| format!("the plane CA pins: {e}"))?;
    let client = PlaneClient::for_proxy(login, credentials_dir)
        .map_err(|e| format!("the plane client: {e}"))?;
    Ok(Plane {
        client: Arc::new(client),
        trust,
        kernel: SanRule::for_plane(maknae_vault::Plane::Kernel, &login.trust_domain),
        crl,
    })
}

/// Where the control endpoint listens: the socket systemd passed, or one the proxy binds.
pub enum ControlSocket {
    Inherited(OwnedFd),
    Bound {
        path: PathBuf,
        group: nix::unistd::Gid,
    },
}

/// The socket systemd passed, the one named `control`; or, where the proxy binds its own (`bind`,
/// on macOS), that path, with nothing passed.
pub fn control_socket(
    passed: usize,
    names: Option<&str>,
    take: impl FnOnce(usize) -> io::Result<Option<std::os::unix::net::UnixListener>>,
    bind: Option<(PathBuf, nix::unistd::Gid)>,
) -> Result<ControlSocket, String> {
    match (passed, bind) {
        (0, Some((path, group))) => Ok(ControlSocket::Bound { path, group }),
        (0, None) => Err("systemd passed no control socket".into()),
        (_, Some(_)) => Err(format!(
            "{passed} sockets were passed, but this proxy binds its own control socket"
        )),
        (1, None) if names == Some(CONTROL_NAME) => match take(0) {
            Ok(Some(listener)) => Ok(ControlSocket::Inherited(OwnedFd::from(listener))),
            Ok(None) => Err("no control socket was passed".into()),
            Err(e) => Err(format!("the control socket: {e}")),
        },
        (_, None) => Err(format!(
            "systemd passed {passed} sockets named {names:?}, not one named \"{CONTROL_NAME}\""
        )),
    }
}

/// Mints the leaf and listens with it on `socket`; called on the runtime.
pub async fn listening(plane: &Plane, socket: ControlSocket) -> Result<PlaneListener, String> {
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

/// Waits for `started` to mint the leaf and listen with it. A stop first, or a failure of
/// `started`, retires the leaf, revokes its token and is the exit code returned as the error.
pub async fn start<S: Future<Output = ()> + Unpin>(
    client: &PlaneClient,
    started: impl Future<Output = Result<PlaneListener, String>>,
    mut stop: S,
    journal: &Journal,
) -> Result<(PlaneListener, S), i32> {
    let started = tokio::select! {
        biased;
        got = started => got,
        () = &mut stop => return Err(retired(client, None, journal).await),
    };
    match started {
        Ok(listener) => Ok((listener, stop)),
        Err(why) => Err(retired(client, Some(format!("refusing to start: {why}")), journal).await),
    }
}

/// SIGTERM or SIGINT, taken on the current runtime.
pub fn stopped() -> io::Result<impl Future<Output = ()>> {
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

/// Runs the leaf's supervisor until a stop, `serving`'s failure or the leaf's lapse, then
/// retires the leaf and revokes its token; a failure ready with a stop wins, and is answered by
/// `halt` before the leaf is retired. The exit code is 0 for a stop alone.
pub async fn until_ended(
    client: Arc<PlaneClient>,
    serving: impl Future<Output = String>,
    stop: impl Future<Output = ()>,
    halt: impl FnOnce(),
    journal: &Journal,
) -> i32 {
    let supervisor = client.spawn_supervisor();
    let abort = supervisor.abort_handle();
    let failed = tokio::select! {
        biased;
        why = serving => Some(why),
        why = supervisor => Some(format!("the plane leaf can no longer be renewed: {why:?}")),
        () = stop => None,
    };
    abort.abort();
    if failed.is_some() {
        halt();
    }
    retired(&client, failed, journal).await
}

/// Retires the leaf, revokes its token and journals why the proxy ended.
async fn retired(client: &PlaneClient, failed: Option<String>, journal: &Journal) -> i32 {
    let say = |line: String| journal(format!("maknae-proxy: {line}"));
    let unrevoked = client.shutdown().await.err();
    match (&failed, unrevoked) {
        (None, None) => {
            say("stopped by SIGTERM or SIGINT; the leaf is retired and its Vault token revoked".into())
        }
        (None, Some(f)) => say(format!(
            "stopped by SIGTERM or SIGINT; the leaf is retired, but its Vault token was not revoked ({f}) and may stay valid until its TTL"
        )),
        (Some(why), unrevoked) => {
            say(why.clone());
            if let Some(f) = unrevoked {
                say(format!(
                    "its Vault token was not revoked ({f}) and may stay valid until its TTL"
                ));
            }
        }
    }
    i32::from(failed.is_some())
}

/// The kernel's stop state over the proxy's tickets.
struct Stops(Arc<Tickets>);

impl Apply for Stops {
    fn apply(&self, state: State<Resource>) -> BoxFuture<'_, Result<(), ApplyFailure>> {
        self.0.replace_stops(state.stopped);
        Box::pin(async move {
            self.0.uncovered().await;
            Ok(())
        })
    }

    fn settled(&self) -> bool {
        self.0.held_covered() == 0
    }

    fn stop_everything(&self) -> BoxFuture<'_, ()> {
        self.0.stop_everything();
        Box::pin(self.0.uncovered())
    }

    fn running(&self) -> Vec<TaskRun> {
        self.0.held_covered_runs()
    }
}

/// Who the endpoint answers, and the one seat its standing session takes.
pub struct Control {
    kernel: KernelOnly,
    crl: Arc<maknae_vault::Crl>,
    seat: Seat,
    stops: Arc<dyn Apply>,
    journal: Journal,
    refused: PerUid,
    busy: PerUid,
    #[cfg(test)]
    accept_errors: std::sync::Mutex<std::collections::VecDeque<RawAcceptError>>,
}

impl Control {
    /// The kernel's standing session installs each list it sends in the list `kernel` names.
    pub fn new(
        kernel: (KernelOnly, Arc<maknae_vault::Crl>),
        proxy: &Proxy,
        journal: Journal,
    ) -> Self {
        Self::over(kernel, Arc::clone(&proxy.tickets), journal)
    }

    pub(crate) fn over(
        (kernel, crl): (KernelOnly, Arc<maknae_vault::Crl>),
        tickets: Arc<Tickets>,
        journal: Journal,
    ) -> Self {
        Self {
            kernel,
            crl,
            seat: Seat::new(),
            stops: Arc::new(Stops(tickets)),
            journal,
            refused: PerUid::default(),
            busy: PerUid::default(),
            #[cfg(test)]
            accept_errors: std::sync::Mutex::default(),
        }
    }

    fn say(&self, line: &str) {
        (self.journal)(format!("maknae-proxy: {line}"));
    }

    fn refused(&self, uid: Option<u32>, why: &str) {
        if let Some(tally) = self.refused.count(uid) {
            let line = throttle::line(tally, "control connections refused", uid);
            self.say(&format!("{line}; the latest: {why}"));
        }
    }

    /// One standing session, refused before its first frame unless its peer is the kernel.
    async fn session(&self, stream: AuthenticatedStream) {
        if let Err(why) = self.kernel.admit(&stream) {
            self.refused(Some(stream.peer_creds().uid), &format!("{why:?}"));
            return;
        }
        let stops = Arc::clone(&self.stops);
        let ended = match serve_standing(stream, &self.seat, stops, &self.crl, WRITE_WITHIN).await {
            StandingEnd::Displaced => return,
            StandingEnd::Closed => "closed",
            StandingEnd::Undecodable => "sent a frame it could not read; every tunnel is closed",
            StandingEnd::Stalled => "stalled",
        };
        self.say(&format!("the kernel's standing session {ended}"));
    }
}

/// Serves standing sessions from `listener` until an accept error ends it. A connection holds an
/// opening slot until its handshake ends; past every slot it is closed unanswered.
pub async fn serve(listener: PlaneListener, control: Arc<Control>) -> io::Error {
    let listener = Arc::new(listener);
    let opening = Arc::new(Semaphore::new(OPENING));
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
        let Ok(permit) = Arc::clone(&opening).try_acquire_owned() else {
            if let Some(tally) = control.busy.count(Some(creds.uid)) {
                control.say(&throttle::line(
                    tally,
                    "control connections closed unanswered, every opening slot busy,",
                    Some(creds.uid),
                ));
            }
            continue;
        };
        let (listener, control) = (Arc::clone(&listener), Arc::clone(&control));
        tokio::spawn(async move {
            let uid = creds.uid;
            let shaken = listener
                .finish_handshake(raw, creds, HANDSHAKE_WITHIN)
                .await;
            drop(permit);
            match shaken {
                Ok(stream) => control.session(stream).await,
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

#[cfg(test)]
mod tests;
