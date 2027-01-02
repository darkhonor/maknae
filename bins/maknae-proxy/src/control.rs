//! The proxy's control-plane endpoint (#875): its plane leaf, and the kernel's standing session,
//! admitted from the kernel alone, whose stop state closes the tunnels it covers.

use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use maknae_launch_gate::accept::accepted;
use maknae_launch_gate::throttle::{self, PerUid};
use maknae_proto::desired::{ApplyFailure, Resource, State, TaskRun};
use maknae_vault::graph_hold::GraphHold;
use maknae_vault::standing::{serve_standing, Apply, BoxFuture, Seat, StandingEnd};
use maknae_vault::{
    AuthenticatedStream, CaBundle, ControlTrust, IdentityKey, KernelOnly, PeerCreds, PlaneClient,
    PlaneListener, PlaneSubject, RawAcceptError, RawPlaneConn, RejectReason, SanRule,
    ServerIdentity, SocketIssuer,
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

const SUBJECT: PlaneSubject = PlaneSubject::Fixed(maknae_vault::Plane::Proxy);

/// The proxy's plane client before its leaf is issued, and the kernel's trust.
pub struct Plane {
    pub client: Arc<PlaneClient>,
    trust: Arc<ControlTrust>,
    kernel: SanRule,
    /// The issuer's list `trust` checks against, which the kernel's standing session fills.
    pub crl: Arc<maknae_vault::Crl>,
    /// The proxy's policy graph, which the kernel's standing session fills.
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

/// Asks for the leaf until it is issued, journalling each refusal, and listens with it on
/// `socket`; called on the runtime.
pub async fn listening(
    plane: &Plane,
    socket: ControlSocket,
    journal: &Journal,
) -> Result<PlaneListener, String> {
    let say = |line: &str| journal(format!("maknae-proxy: {line}"));
    plane.client.mint_until_held(&say).await;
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
pub async fn start<S: Future<Output = ()> + Unpin>(
    client: &PlaneClient,
    started: impl Future<Output = Result<PlaneListener, String>>,
    mut stop: S,
    journal: &Journal,
) -> Result<(PlaneListener, S), i32> {
    let started = tokio::select! {
        biased;
        got = started => got,
        () = &mut stop => return Err(match client.current_identity() {
            Some(_) => retired(client, None, journal).await,
            None => {
                journal("maknae-proxy: stopped by SIGTERM or SIGINT".into());
                0
            }
        }),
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
/// retires the leaf; a failure ready with a stop wins, and is answered by `halt` before the leaf
/// is retired. The exit code is 0 for a stop alone.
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

/// Retires the leaf and journals why the proxy ended.
async fn retired(client: &PlaneClient, failed: Option<String>, journal: &Journal) -> i32 {
    client.retire();
    let line = match &failed {
        None => "stopped by SIGTERM or SIGINT; the leaf is retired",
        Some(why) => why,
    };
    journal(format!("maknae-proxy: {line}"));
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
    graph: Arc<GraphHold>,
    seat: Seat,
    stops: Arc<dyn Apply>,
    journal: Journal,
    refused: PerUid,
    busy: PerUid,
    #[cfg(test)]
    accept_errors: std::sync::Mutex<std::collections::VecDeque<RawAcceptError>>,
}

impl Control {
    /// The kernel's standing session installs each list it sends in the list `kernel` names, and
    /// each graph in its holder.
    pub fn new(
        kernel: (KernelOnly, Arc<maknae_vault::Crl>, Arc<GraphHold>),
        proxy: &Proxy,
        journal: Journal,
    ) -> Self {
        Self::over(kernel, Arc::clone(&proxy.tickets), journal)
    }

    pub(crate) fn over(
        (kernel, crl, graph): (KernelOnly, Arc<maknae_vault::Crl>, Arc<GraphHold>),
        tickets: Arc<Tickets>,
        journal: Journal,
    ) -> Self {
        Self {
            kernel,
            crl,
            graph,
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
        let standing = serve_standing(
            stream,
            &self.seat,
            stops,
            &self.crl,
            &self.graph,
            WRITE_WITHIN,
        );
        let ended = match standing.await {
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
