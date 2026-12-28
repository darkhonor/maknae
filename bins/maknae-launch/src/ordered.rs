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
use maknae_vault::{
    ControlTrust, KernelOnly, PlaneClient, PlaneListener, RevokeFailure, ServerIdentity,
};
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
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

/// What a member serves the kernel's orders with; only its login differs between members.
pub struct Member<'a> {
    pub orders: Arc<dyn Orders>,
    pub held: Arc<HeldStore>,
    pub say: Say,
    pub ca_dir: &'a Path,
    pub trust_domain: &'a str,
    pub tick: Tick,
    /// The CA's list the member's gate checks against, which the kernel's session fills.
    pub crl: Arc<maknae_vault::Crl>,
}

/// A member under systemd: admits `maknaed` alone on the two sockets its unit passes, mints its
/// leaf with `client` and serves until a socket or the leaf's supervisor fails, or a signal stops
/// it.
pub fn serve_from_systemd(
    runtime: &tokio::runtime::Runtime,
    member: Member<'_>,
    client: impl FnOnce() -> Result<PlaneClient, String>,
) -> Result<(), End> {
    let kernel = kernel_only(host_uid)?;
    let control = control_trust(member.ca_dir, &member.crl)?;
    let names = std::env::var("LISTEN_FDNAMES").ok();
    let mut fds = listenfd::ListenFd::from_env();
    let (order, relay) = inherited(names.as_deref(), |n| fds.take_unix_listener(n))?;
    let say = Arc::clone(&member.say);
    let server = order_server(member.orders, kernel, member.held, member.say, member.crl);
    let (trust_domain, tick) = (member.trust_domain, member.tick);
    runtime.block_on(async move {
        let client = client()?;
        // An Option set or taken whole, so a holder that panicked leaves it valid.
        let supervising = Mutex::new(None);
        let served = async {
            let stop = stopped().map_err(|e| format!("cannot take SIGTERM or SIGINT: {e}"))?;
            client.mint().await.map_err(|e| e.to_string())?;
            let supervisor = client.spawn_supervisor();
            *supervising.lock().unwrap_or_else(PoisonError::into_inner) =
                Some(supervisor.abort_handle());
            let identity = ServerIdentity::attach(&client).map_err(|e| e.to_string())?;
            let order = order_listener(order, identity, control, trust_domain)?;
            relay.set_nonblocking(true).map_err(|e| e.to_string())?;
            let relay = UnixListener::from_std(relay).map_err(|e| e.to_string())?;
            crate::notify::ready(std::env::var_os("NOTIFY_SOCKET"))
                .map_err(|e| format!("systemd cannot be told the order socket is served: {e}"))?;
            Ok(first_end(serve(server, order, relay, tick), supervisor, stop).await)
        };
        let retired = async {
            let supervisor = supervising
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(supervisor) = supervisor {
                supervisor.abort();
            }
            client.shutdown().await
        };
        let (served, revoked) = then_retire(served, retired).await;
        ended(served, revoked, &say)
    })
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
            Ok(e) => format!("the member's Vault identity lapsed: {e}"),
            Err(e) => format!("the member's Vault supervisor ended: {e}"),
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

/// A stop by signal is a clean end, journalled, whether or not the token's revoke failed; anything
/// else is the refusal the member exits on. A failed revoke is journalled without Vault's text.
pub fn ended(
    served: Result<Served, String>,
    revoked: Result<(), RevokeFailure>,
    say: &Say,
) -> Result<(), End> {
    let unrevoked = revoked.err().map(|failure| match failure {
        RevokeFailure::Busy => "its Vault client stayed busy",
        RevokeFailure::Refused(_) => "Vault refused the revoke or did not answer it",
    });
    match (served, unrevoked) {
        (Ok(Served::Stopped), None) => {
            say("stopped by SIGTERM or SIGINT; the leaf is retired and its Vault token revoked");
            Ok(())
        }
        (Ok(Served::Stopped), Some(cause)) => {
            say(&format!("stopped by SIGTERM or SIGINT; the leaf is retired, but its Vault token was not revoked ({cause}) and may stay valid until its TTL"));
            Ok(())
        }
        (Ok(Served::Ended(why)), unrevoked) => {
            unrevoked_said(unrevoked, say);
            Err(End::Ended(why))
        }
        (Err(why), unrevoked) => {
            unrevoked_said(unrevoked, say);
            Err(End::Refused(why))
        }
    }
}

fn unrevoked_said(unrevoked: Option<&str>, say: &Say) {
    if let Some(cause) = unrevoked {
        say(&format!(
            "its Vault token was not revoked ({cause}) and may stay valid until its TTL"
        ));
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

/// `work`'s result and `retire`'s, once `retire` has run whatever `work` returned.
pub async fn then_retire<T, R>(
    work: impl Future<Output = Result<T, String>>,
    retire: impl Future<Output = R>,
) -> (Result<T, String>, R) {
    let done = work.await;
    (done, retire.await)
}

/// The order server every member runs, for `orders`, admitting `kernel` alone.
pub fn order_server(
    orders: Arc<dyn Orders>,
    kernel: KernelOnly,
    held: Arc<HeldStore>,
    say: Say,
    crl: Arc<maknae_vault::Crl>,
) -> Arc<OrderServer> {
    OrderServer::new(
        orders,
        (kernel, crl),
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

/// The control-plane trust anchors pinned in `ca_dir`.
pub fn control_trust(
    ca_dir: &Path,
    crl: &Arc<maknae_vault::Crl>,
) -> Result<Arc<ControlTrust>, String> {
    maknae_vault::load_ca_pin(ca_dir)
        .and_then(|ca| ControlTrust::from_pin(&ca, Arc::clone(crl)))
        .map_err(|e| e.to_string())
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
