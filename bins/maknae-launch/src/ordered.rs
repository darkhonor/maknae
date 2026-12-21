//! Serving the kernel's orders (#874), shared by the rootful runner and a rootless agent's helper:
//! the two sockets systemd passes, the order listener that serves the member's leaf to the
//! kernel's alone, the held store, and the target an admitted order starts on.
use crate::target::{LaunchRequest, Running, Target, TargetError};
use maknae_launch_gate::held::HeldStore;
use maknae_launch_gate::ordered::{
    BoxFuture, Launch, LaunchFailure, OrderServer, OrderedRequest, Orders, Say, Started, Subject,
};
use maknae_launch_gate::{Gate, LaunchExit, ToolOutput};
use maknae_proto::launch::SUBJECT_UID;
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{LaunchSeq, LauncherId, WireAttr, WireObligation};
use maknae_vault::{ControlTrust, PlaneClient, PlaneListener, ServerIdentity};
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixListener;
use tokio::time::MissedTickBehavior;

pub const SOCKET_NAMES: &str = "order:relay";
pub const HELD_DIR: &str = "held";
const TICK: Duration = Duration::from_secs(1);

/// What the serving loop does every second: a member's gates pass their deadlines.
pub type Tick = Arc<dyn Fn() + Send + Sync>;

/// The order and relay sockets, in that order, named so by their unit.
pub fn inherited(
    names: Option<&str>,
    mut take: impl FnMut(usize) -> io::Result<Option<std::os::unix::net::UnixListener>>,
) -> Result<(OwnedFd, std::os::unix::net::UnixListener), String> {
    if names != Some(SOCKET_NAMES) {
        return Err(format!(
            "systemd passed sockets named {names:?}, not {SOCKET_NAMES:?}; start it through its \
             .socket unit"
        ));
    }
    let mut taken = |n: usize, what: &str| {
        take(n)
            .map_err(|e| format!("the {what} socket systemd passes cannot be taken: {e}"))?
            .ok_or_else(|| format!("no {what} socket was passed"))
    };
    let order = taken(0, "order")?;
    let relay = taken(1, "relay")?;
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
    let ticker = tokio::spawn(async move {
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
    ticker.abort();
    why
}

/// Mints the member's leaf, attaches it to the order socket and serves until a socket or the
/// leaf's supervisor fails.
pub async fn serve_as(
    client: &PlaneClient,
    server: Arc<OrderServer>,
    order: OwnedFd,
    relay: std::os::unix::net::UnixListener,
    control: Arc<ControlTrust>,
    trust_domain: &str,
    tick: Tick,
) -> Result<String, String> {
    client.mint().await.map_err(|e| e.to_string())?;
    let supervisor = client.spawn_supervisor();
    let identity = ServerIdentity::attach(client).map_err(|e| e.to_string())?;
    let order = order_listener(order, identity, control, trust_domain)?;
    relay.set_nonblocking(true).map_err(|e| e.to_string())?;
    let relay = UnixListener::from_std(relay).map_err(|e| e.to_string())?;
    crate::notify::ready(std::env::var_os("NOTIFY_SOCKET"))
        .map_err(|e| format!("systemd cannot be told the order socket is served: {e}"))?;
    let served = tokio::select! {
        why = serve(server, order, relay, tick) => why,
        ended = supervisor => match ended {
            Ok(e) => format!("the member's Vault identity lapsed: {e}"),
            Err(e) => format!("the member's Vault supervisor ended: {e}"),
        },
    };
    Ok(served)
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

/// A rootless agent's helper takes orders for its own uid alone, on its own gate and target.
pub struct HelperOrders {
    pub uid: u32,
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
}

fn failure(e: TargetError) -> LaunchFailure {
    let cause = e.cause();
    match e.exit() {
        LaunchExit::NotStarted(code) => LaunchFailure::NotStarted { code, cause },
        LaunchExit::Stopped | LaunchExit::Code(_) => LaunchFailure::Stopped,
    }
}

/// The gate admitted an ordered launch under no launcher; the target reads neither field.
pub struct OnTarget(pub Arc<dyn Target>);

impl Launch for OnTarget {
    fn start<'a>(
        &'a self,
        request: OrderedRequest<'a>,
    ) -> BoxFuture<'a, Result<Box<dyn Started>, LaunchFailure>> {
        Box::pin(async move {
            self.0
                .start(LaunchRequest {
                    launcher: LauncherId([0; 16]),
                    seq: LaunchSeq(1),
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
