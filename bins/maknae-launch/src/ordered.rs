//! Serving the kernel's orders (#874), shared by the rootful runner and a rootless agent's helper:
//! the two sockets systemd passes, the order listener that serves the member's leaf to the
//! kernel's alone, the held store, and the target an admitted order starts on.
use crate::target::{LaunchRequest, Running, Target, TargetError};
use maknae_launch_gate::exit::End;
use maknae_launch_gate::held::HeldStore;
use maknae_launch_gate::ordered::{
    relay_peer, BoxFuture, Launch, LaunchFailure, OrderServer, OrderedRequest, Orders, Say, Serves,
    Started, Subject, ORDER_IO_WITHIN,
};
use maknae_launch_gate::{Gate, ToolOutput};
use maknae_proto::launch::SUBJECT_UID;
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{WireAttr, WireObligation};
use maknae_vault::graph_hold::GraphHold;
use maknae_vault::{
    ControlTrust, KernelOnly, PlaneClient, PlaneListener, PlaneSubject, ServerIdentity,
    SocketIssuer,
};
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::time::MissedTickBehavior;

pub const ORDER_NAME: &str = "order";
pub const RELAY_NAME: &str = "relay";
pub const HELD_DIR: &str = "held";
const TICK: Duration = Duration::from_secs(1);

/// What the serving loop does every second: a member's gates pass their deadlines.
pub type Tick = Arc<dyn Fn() + Send + Sync>;

/// The order and relay sockets, each by the name its unit gives it, in either order.
pub fn inherited(
    names: Option<&str>,
    mut take: impl FnMut(usize) -> io::Result<Option<std::os::unix::net::UnixListener>>,
) -> Result<(OwnedFd, std::os::unix::net::UnixListener), String> {
    let listed: Vec<&str> = names.map(|n| n.split(':').collect()).unwrap_or_default();
    let at = |name: &str| match listed.iter().position(|l| *l == name) {
        Some(i) if listed.len() == 2 => Ok(i),
        _ => Err(format!(
            "systemd passed sockets named {names:?}, not one \"{ORDER_NAME}\" and one \
             \"{RELAY_NAME}\"; start it through its .socket units"
        )),
    };
    let (order, relay) = (at(ORDER_NAME)?, at(RELAY_NAME)?);
    let mut taken = |n: usize, what: &str| {
        take(n)
            .map_err(|e| format!("the {what} socket systemd passes cannot be taken: {e}"))?
            .ok_or_else(|| format!("no {what} socket was passed"))
    };
    let order = taken(order, ORDER_NAME)?;
    let relay = taken(relay, RELAY_NAME)?;
    Ok((OwnedFd::from(order), relay))
}

/// Serves until either socket fails, calling `tick` every second meanwhile.
pub async fn serve(
    server: Arc<OrderServer>,
    order: PlaneListener,
    relay: UnixListener,
    tick: Tick,
) -> String {
    let mut ticks = tokio::time::interval(TICK);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let _ticker = maknae_launch_gate::AbortOnDrop::spawn(async move {
        loop {
            ticks.tick().await;
            tick();
        }
    });
    let why = tokio::select! {
        e = Arc::clone(&server).serve_orders(order) => {
            format!("the order socket stopped accepting: {e}")
        }
        e = server.serve_relays(relay) => format!("the relay socket stopped accepting: {e}"),
    };
    why
}

/// What a member serves the kernel's orders with.
pub struct Member<'a> {
    pub orders: Arc<dyn Orders>,
    pub held: Arc<HeldStore>,
    pub say: Say,
    /// The internal issuer the order socket and the issue socket are verified against, and the
    /// list the kernel's session fills.
    pub control: Arc<ControlTrust>,
    pub trust_domain: &'a str,
    pub tick: Tick,
}

/// A member under systemd: admits `maknaed` alone on the two sockets its unit passes, asks the
/// kernel's issue socket for `subject`'s leaf until it holds one, and serves until a socket or the
/// leaf's supervisor fails, or a signal stops it.
pub fn serve_from_systemd(
    runtime: &tokio::runtime::Runtime,
    member: Member<'_>,
    subject: PlaneSubject,
) -> Result<(), End> {
    let kernel = kernel_only(host_uid)?;
    let credentials = maknae_vault::credentials_directory_env().map_err(|e| e.to_string())?;
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let mut fds = listenfd::ListenFd::from_env();
    let sockets = inherited(names.as_deref(), |n| fds.take_unix_listener(n))?;
    let say = Arc::clone(&member.say);
    let graph = graph_hold(&member, &subject);
    let (control, trust_domain) = (Arc::clone(&member.control), member.trust_domain);
    let client = move || {
        issued_client(
            subject,
            credentials.as_deref().map(Path::new),
            PathBuf::from(maknae_config::ISSUE_SOCKET),
            &control,
            trust_domain,
        )
    };
    let ready = || crate::notify::ready(std::env::var_os("NOTIFY_SOCKET"));
    runtime.block_on(async move {
        let served = match stopped() {
            Ok(stop) => serve_member(member, kernel, sockets, graph, client, ready, stop).await,
            Err(e) => Err(format!("cannot take SIGTERM or SIGINT: {e}")),
        };
        ended(served, &say)
    })
}

/// The holder of the policy graph the kernel signs for `subject` on the member's host.
pub fn graph_hold(member: &Member<'_>, subject: &PlaneSubject) -> Arc<GraphHold> {
    GraphHold::new(
        Arc::clone(&member.control),
        member.trust_domain,
        &subject.identity_name(),
    )
}

/// `subject`'s client: its identity key from its unit's credentials, each leaf asked of the
/// kernel on `issue_socket`.
fn issued_client(
    subject: PlaneSubject,
    credentials_dir: Option<&Path>,
    issue_socket: PathBuf,
    control: &Arc<ControlTrust>,
    trust_domain: &str,
) -> Result<PlaneClient, String> {
    let key = maknae_vault::read_identity_key(&subject, credentials_dir).map_err(|e| {
        format!(
            "the identity key of {} cannot be read: {e}",
            subject.identity_name()
        )
    })?;
    let source = SocketIssuer::new(
        issue_socket,
        subject.clone(),
        key,
        Arc::clone(control),
        trust_domain,
    );
    PlaneClient::with_source(subject, trust_domain, Arc::new(source)).map_err(|e| e.to_string())
}

/// Serves `member` once its client holds a leaf, telling `ready` only then; `stop` ends it
/// cleanly while it waits for the leaf or while it serves.
async fn serve_member(
    member: Member<'_>,
    kernel: KernelOnly,
    (order, relay): (OwnedFd, std::os::unix::net::UnixListener),
    graph: Arc<GraphHold>,
    client: impl FnOnce() -> Result<PlaneClient, String>,
    ready: impl FnOnce() -> io::Result<bool>,
    stop: impl Future<Output = ()>,
) -> Result<Served, String> {
    let client = client()?;
    let say = Arc::clone(&member.say);
    let crl = member.control.crl();
    let server = order_server(member.orders, kernel, member.held, member.say, crl, graph);
    tokio::pin!(stop);
    tokio::select! {
        biased;
        () = &mut stop => return Ok(Served::Stopped),
        () = client.mint_until_held(&*say) => {}
    }
    let identity = ServerIdentity::attach(&client).map_err(|e| e.to_string())?;
    let order = order_listener(order, identity, member.control, member.trust_domain)?;
    relay.set_nonblocking(true).map_err(|e| e.to_string())?;
    let relay = UnixListener::from_std(relay).map_err(|e| e.to_string())?;
    ready().map_err(|e| format!("systemd cannot be told the order socket is served: {e}"))?;
    let mut supervisor = client.spawn_supervisor();
    let served = first_end(
        serve(server, order, relay, member.tick),
        &mut supervisor,
        stop,
    )
    .await;
    supervisor.abort();
    Ok(served)
}

/// The first of serving, the supervisor and a stop to end; a failure ready with a stop wins.
pub async fn first_end<E: std::fmt::Display, J: std::fmt::Display>(
    serving: impl Future<Output = String>,
    supervisor: impl Future<Output = Result<E, J>>,
    stop: impl Future<Output = ()>,
) -> Served {
    tokio::select! {
        biased;
        why = serving => Served::Ended(why),
        ended = supervisor => Served::Ended(match ended {
            Ok(e) => format!("the member's leaf lapsed: {e}"),
            Err(e) => format!("the member's leaf supervisor ended: {e}"),
        }),
        () = stop => Served::Stopped,
    }
}

/// How a member's serving ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Served {
    Stopped,
    Ended(String),
}

/// A stop by signal is a clean end, journalled; anything else is the refusal the member exits on.
pub fn ended(served: Result<Served, String>, say: &Say) -> Result<(), End> {
    match served {
        Ok(Served::Stopped) => {
            say("stopped by SIGTERM or SIGINT");
            Ok(())
        }
        Ok(Served::Ended(why)) => Err(End::Ended(why)),
        Err(why) => Err(End::Refused(why)),
    }
}

/// Resolves at the first SIGTERM or SIGINT, both taken from the moment it is called.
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

/// The order server every member runs, for `orders`, admitting `kernel` alone.
pub fn order_server(
    orders: Arc<dyn Orders>,
    kernel: KernelOnly,
    held: Arc<HeldStore>,
    say: Say,
    crl: Arc<maknae_vault::Crl>,
    graph: Arc<GraphHold>,
) -> Arc<OrderServer> {
    OrderServer::new(
        orders,
        (kernel, crl, graph),
        held,
        Arc::new(maknae_io::RamLocks::process().clone()),
        say,
        relay_peer(),
        ORDER_IO_WITHIN,
    )
}

/// The kernel-only admission for this host: `maknaed`'s uid, and its domain wherever SELinux is
/// present.
pub fn kernel_only(
    lookup: impl FnOnce(&str) -> io::Result<Option<u32>>,
) -> Result<KernelOnly, String> {
    KernelOnly::for_host(kernel_uid(lookup)?)
        .map_err(|e| format!("whether SELinux enforces cannot be read: {e}"))
}

pub fn host_uid(name: &str) -> io::Result<Option<u32>> {
    maknae_io::user_by_name(name)
        .map(|user| user.map(|user| user.uid.as_raw()))
        .map_err(io::Error::from)
}

/// The order socket, serving `identity` over the control plane to the kernel's leaf alone.
pub fn order_listener(
    fd: OwnedFd,
    identity: Arc<ServerIdentity>,
    control: Arc<ControlTrust>,
    trust_domain: &str,
) -> Result<PlaneListener, String> {
    PlaneListener::control_from_inherited(
        fd,
        identity,
        control,
        maknae_vault::SanRule::for_plane(maknae_vault::Plane::Kernel, trust_domain),
    )
    .map_err(|e| e.to_string())
}

/// The uid the order socket's one peer, `maknaed`, runs as.
pub fn kernel_uid(lookup: impl FnOnce(&str) -> io::Result<Option<u32>>) -> Result<u32, String> {
    let account = maknae_io::MAKNAE_DAEMON_ACCOUNTS[0];
    match lookup(account) {
        Ok(Some(uid)) => Ok(uid),
        Ok(None) => Err(format!(
            "the account {account} does not exist; the order socket serves only maknaed"
        )),
        Err(e) => Err(format!("the account {account} could not be looked up: {e}")),
    }
}

/// The held-output store in `root`, private to the member; `shown` names `root` in a refusal.
pub fn held_store(
    root: &maknae_io::Anchor,
    shown: &Path,
    say: &Say,
) -> Result<Arc<HeldStore>, String> {
    let dir = maknae_io::placement::private_dir(root, HELD_DIR)
        .map_err(|e| format!("{}/{HELD_DIR} cannot be made: {e}", shown.display()))?;
    let said = Arc::clone(say);
    HeldStore::open(
        dir,
        crate::boot::system_clock(),
        Arc::new(move |line: &str| said(line)),
    )
    .map(Arc::new)
    .map_err(|e| format!("{}/{HELD_DIR} cannot be read: {e}", shown.display()))
}

pub fn subject_uid(signed: &WireObligation) -> Option<u32> {
    match signed.params.get(SUBJECT_UID)? {
        WireAttr::Int(uid) => u32::try_from(*uid).ok(),
        _ => None,
    }
}

/// A rootless agent's helper takes orders for its own uid and agent alone, on its own gate and
/// target.
pub struct HelperOrders {
    pub uid: u32,
    pub agent: String,
    pub gate: Arc<Gate>,
    pub launch: Arc<dyn Launch>,
}

impl Orders for HelperOrders {
    fn subject(&self, signed: &WireObligation) -> Result<Subject, LaunchRefusalCode> {
        match subject_uid(signed) {
            Some(uid) if uid == self.uid => Ok(Subject {
                uid,
                gate: Arc::clone(&self.gate),
                launch: Arc::clone(&self.launch),
            }),
            Some(_) => Err(LaunchRefusalCode::NotMine),
            None => Err(LaunchRefusalCode::Frame),
        }
    }

    fn serves(&self) -> Serves {
        Serves::Agent(self.agent.clone())
    }
}

fn failure(e: TargetError) -> LaunchFailure {
    match e.refusal_code() {
        Some(code) => {
            let (step, said) = e.not_started();
            LaunchFailure::NotStarted { code, step, said }
        }
        None => LaunchFailure::Stopped,
    }
}

pub struct OnTarget(pub Arc<dyn Target>);

impl Launch for OnTarget {
    fn start<'a>(
        &'a self,
        request: OrderedRequest<'a>,
    ) -> BoxFuture<'a, Result<Box<dyn Started>, LaunchFailure>> {
        Box::pin(async move {
            self.0
                .start(LaunchRequest {
                    admitted: request.admitted,
                    signed: request.signed,
                    credentials: request.credentials,
                    inputs: request.inputs,
                    workspace: request.workspace,
                })
                .await
                .map(|running| Box::new(OnRunning(running)) as Box<dyn Started>)
                .map_err(failure)
        })
    }
}

struct OnRunning(Box<dyn Running>);

impl Started for OnRunning {
    fn wait(&mut self) -> BoxFuture<'_, Result<i32, LaunchFailure>> {
        Box::pin(async move { self.0.wait().await.map_err(failure) })
    }

    fn output(&mut self) -> ToolOutput {
        self.0.output()
    }

    fn kill(&mut self) -> BoxFuture<'_, ()> {
        self.0.kill()
    }
}

#[cfg(test)]
mod tests;
