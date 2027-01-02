//! A member serving the kernel's orders (#874). An order connection is refused before its first
//! frame unless its peer is the kernel. It carries one `RunUp::Order`, whose credentials and
//! inputs then arrive on a relay connection that presents the order's ticket; the gate admits the
//! launch, and the connection takes `Stop` and `Delivered` until the exit is answered. A bare close
//! leaves the launch running. Its screened outcome stays in memory, and reaches the held store on
//! disk only when it cannot be delivered. A `RunUp::Control` connection is the kernel's standing
//! session (#875): its stop state cuts the launches it covers and refuses new ones.
use crate::accept::accepted;
use crate::credential_frame::read_credentials;
use crate::held::{HeldLaunch, HeldStore};
use crate::{invocation_of, Admitted, Gate, LaunchExit, LaunchInputs, Refusal, ToolOutput};
use maknae_io::credential::LockedCredentials;
use maknae_io::filter::ValueFilter;
use maknae_io::{MaknaeSecretBytes, RamLocks, Zeroizing};
use maknae_proto::component::ReportText;
use maknae_proto::desired::{ApplyFailure, Resource, State, TaskRun, WorkScope, APPLY_WITHIN};
use maknae_proto::launch::{SUBJECT_UID, TASK, WORKSPACE_ROOT};
use maknae_proto::launch_wire::{
    Framed, LaunchInputsWire, LaunchRefusalCode, OutputStream, WireExit, OUTPUT_CHUNK_MAX,
};
use maknae_proto::run_order::{
    NotStartedStep, RelayAttach, RelayTicket, RunDown, RunOrder, RunOutput, RunUp,
};
use maknae_proto::{Bytes, InvocationId, ProxyIdentityHex, TaskId, WireAttr, WireObligation};
use maknae_vault::framed::{read_framed, write_framed};
use maknae_vault::graph_hold::GraphHold;
use maknae_vault::standing::{serve_standing, Apply, Seat, StandingEnd, StopSet};
use maknae_vault::{AuthenticatedStream, KernelOnly, PeerCreds, PlaneListener};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type Say = Arc<dyn Fn(&str) + Send + Sync>;
/// The relay peer's credentials and SELinux context, read from its socket.
pub type RelayPeer =
    Arc<dyn Fn(&UnixStream) -> io::Result<(PeerCreds, Option<String>)> + Send + Sync>;

pub const ORDER_IO_WITHIN: Duration = Duration::from_secs(10);
pub const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);
/// Order connections from accept to their first frame.
pub const OPENING: usize = 8;
/// Order and relay connections served at once, each.
pub const CONNECTIONS: usize = 4 * crate::MAX_CONCURRENT_LAUNCHES;
const TICK: Duration = Duration::from_secs(1);

/// Why an admitted launch did not run to an exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchFailure {
    Stopped,
    NotStarted {
        code: LaunchRefusalCode,
        step: NotStartedStep,
        /// Empty when the step has nothing to say.
        said: ReportText,
    },
}

pub struct OrderedRequest<'a> {
    pub admitted: &'a Admitted,
    pub signed: &'a WireObligation,
    pub credentials: &'a LockedCredentials,
    pub inputs: &'a LaunchInputs,
    pub workspace: Option<&'a OwnedFd>,
}

pub trait Launch: Send + Sync {
    fn start<'a>(
        &'a self,
        request: OrderedRequest<'a>,
    ) -> BoxFuture<'a, Result<Box<dyn Started>, LaunchFailure>>;
}

pub trait Started: Send {
    fn wait(&mut self) -> BoxFuture<'_, Result<i32, LaunchFailure>>;
    /// What the tool wrote, once `wait` has returned its exit code.
    fn output(&mut self) -> ToolOutput;
    fn kill(&mut self) -> BoxFuture<'_, ()>;
}

/// The launch's subject, as the member resolves it from the signed obligation.
pub struct Subject {
    pub uid: u32,
    pub gate: Arc<Gate>,
    pub launch: Arc<dyn Launch>,
}

/// The agent an order's scope must name at this member. No signed field names an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Serves {
    People,
    Agent(String),
    /// Every agent: which one is not checked.
    Agents,
}

impl Serves {
    fn admits(&self, agent: Option<&str>) -> bool {
        match (self, agent) {
            (Serves::People, named) => named.is_none(),
            (Serves::Agent(own), named) => named == Some(own.as_str()),
            (Serves::Agents, named) => named.is_some(),
        }
    }
}

pub trait Orders: Send + Sync + 'static {
    /// May block on lookups; refused with the code the order is answered with.
    fn subject(&self, signed: &WireObligation) -> Result<Subject, LaunchRefusalCode>;
    fn serves(&self) -> Serves;
}

type Admission = (
    Subject,
    Admitted,
    UnixStream,
    LockedCredentials,
    LaunchInputs,
    Option<OwnedFd>,
    ValueFilter,
);

struct Pending {
    serial: u64,
    ticket: RelayTicket,
    deliver: oneshot::Sender<UnixStream>,
}

#[derive(Debug, Clone)]
struct Ended {
    exit: WireExit,
    step: NotStartedStep,
}

/// What stands between a launch's outcome and the kernel.
#[derive(Default)]
struct Delivery {
    relay: Option<UnixStream>,
    /// Reattach relays awaited; the outcome waits for them rather than for the attached one.
    coming: usize,
    /// Order connections answering for the launch.
    attending: usize,
    /// The kernel sent `RunUp::Stop`; its outcome is never held.
    stopped: bool,
    delivered: bool,
    outcome: Option<HeldLaunch>,
}

struct Live {
    invocation: InvocationId,
    obligation: WireObligation,
    scope: WorkScope,
    gate: Arc<Gate>,
    delivery: Mutex<Delivery>,
    relay_set: watch::Sender<()>,
    ended: watch::Sender<Option<Ended>>,
    /// Flipped once the ended outcome is no longer in memory and is on disk if it is held.
    settled: watch::Sender<bool>,
}

impl Live {
    fn delivery(&self) -> MutexGuard<'_, Delivery> {
        self.delivery.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The launches in memory and the stop state, under one lock: a launch is registered, and the
/// stops are swapped and the covered launches collected, only while it is held.
#[derive(Default)]
struct Registry {
    live: BTreeMap<InvocationId, Arc<Live>>,
    stops: StopSet,
    /// Whether any stop is in force, which refuses held output that names no scope.
    any_in_force: bool,
}

impl Registry {
    fn withholding(&self, scope: Option<&WorkScope>) -> bool {
        match scope {
            Some(scope) => self.stops.refusing(scope).is_some(),
            None => self.any_in_force,
        }
    }

    fn cutting(&self) -> impl Iterator<Item = &Arc<Live>> {
        self.live
            .values()
            .filter(|live| self.stops.cutting(&live.scope).is_some())
    }
}

pub struct OrderServer {
    orders: Arc<dyn Orders>,
    kernel: KernelOnly,
    held: Arc<HeldStore>,
    locks: Arc<RamLocks>,
    say: Say,
    relay_peer: RelayPeer,
    within: Duration,
    crl: Arc<maknae_vault::Crl>,
    graph: Arc<GraphHold>,
    running: Mutex<Registry>,
    seat: Seat,
    tickets: Mutex<BTreeMap<InvocationId, Pending>>,
    tickets_set: watch::Sender<()>,
    serial: std::sync::atomic::AtomicU64,
    refused_orders: crate::throttle::PerUid,
    refused_relays: crate::throttle::PerUid,
    #[cfg(test)]
    hooks: tests::Hooks,
}

/// The relay peer's facts, from `SO_PEERCRED` and its SELinux context.
pub fn relay_peer() -> RelayPeer {
    Arc::new(|stream| {
        let creds = maknae_io::peercred::capture(stream)?;
        let context = maknae_io::peer_identity::peer_security_context(stream)?;
        Ok((creds, context))
    })
}

fn inputs_of(wire: LaunchInputsWire) -> LaunchInputs {
    LaunchInputs {
        stdin: wire.stdin.map(|b| b.0),
        files: wire
            .files
            .into_iter()
            .map(|(path, b)| (path, b.0))
            .collect(),
    }
}

fn identity(hex: &ProxyIdentityHex) -> io::Result<maknae_io::credential::DeliveredCredential> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(hex.as_str().len()));
    bytes.extend_from_slice(hex.as_str().as_bytes());
    MaknaeSecretBytes::new(bytes)
        .map(MaknaeSecretBytes::into_delivered)
        .map_err(|_| io::Error::other("the identity cannot be held"))
}

fn screened(filter: &ValueFilter, mut output: ToolOutput) -> ToolOutput {
    filter.mask_in_place(&mut output.stdout);
    filter.mask_in_place(&mut output.stderr);
    output
}

pub fn diagnostic(filter: &ValueFilter, said: &ReportText) -> ReportText {
    ReportText::scrub(filter.redact_text(said.as_str()).as_bytes())
}

/// The relay frames of an outcome: its output, its diagnostic, and the end.
fn frames_of(outcome: &HeldLaunch) -> Vec<RunOutput> {
    let mut frames = Vec::new();
    for (stream, bytes) in [
        (OutputStream::Stdout, &outcome.output.stdout),
        (OutputStream::Stderr, &outcome.output.stderr),
    ] {
        for chunk in bytes.chunks(OUTPUT_CHUNK_MAX) {
            let mut copy = Zeroizing::new(Vec::with_capacity(chunk.len()));
            copy.extend_from_slice(chunk);
            frames.push(RunOutput::Chunk {
                stream,
                bytes: Bytes::new(copy),
            });
        }
    }
    frames.extend(outcome.diagnostic.clone().map(RunOutput::Diagnostic));
    frames.push(RunOutput::End {
        cut: outcome.output.cut,
    });
    frames
}

async fn down<T: Framed, W: AsyncWrite + Unpin>(w: &mut W, v: &T, within: Duration) -> bool {
    matches!(
        tokio::time::timeout(within, write_framed(w, v)).await,
        Ok(Ok(()))
    )
}

/// Whether every frame was written within `within`.
async fn send_output(relay: &mut UnixStream, frames: &[RunOutput], within: Duration) -> bool {
    let sent = async {
        for frame in frames {
            write_framed(relay, frame).await?;
        }
        Ok::<_, io::Error>(())
    };
    matches!(tokio::time::timeout(within, sent).await, Ok(Ok(())))
}

fn reply_of(ended: &Ended) -> RunDown {
    match ended.exit {
        WireExit::NotStarted { code } => RunDown::NotStarted {
            code,
            step: ended.step,
        },
        WireExit::Code(_) | WireExit::Stopped => RunDown::Exit(ended.exit),
    }
}

fn held_reply(outcome: &HeldLaunch) -> RunDown {
    RunDown::Held {
        exit: outcome.exit,
        step: outcome.step,
        obligation: outcome.obligation.clone(),
    }
}

impl OrderServer {
    /// `crl` is the revocation list the kernel's standing session fills, and the order listener's
    /// trust checks the kernel's leaf against; `graph` holds the policy graph it sends.
    pub fn new(
        orders: Arc<dyn Orders>,
        (kernel, crl, graph): (KernelOnly, Arc<maknae_vault::Crl>, Arc<GraphHold>),
        held: Arc<HeldStore>,
        locks: Arc<RamLocks>,
        say: Say,
        relay_peer: RelayPeer,
        within: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            orders,
            kernel,
            held,
            locks,
            say,
            relay_peer,
            within,
            crl,
            graph,
            running: Mutex::default(),
            seat: Seat::new(),
            tickets: Mutex::default(),
            tickets_set: watch::channel(()).0,
            serial: std::sync::atomic::AtomicU64::new(0),
            refused_orders: crate::throttle::PerUid::default(),
            refused_relays: crate::throttle::PerUid::default(),
            #[cfg(test)]
            hooks: Mutex::default(),
        })
    }

    /// A pause point for tests; nothing elsewhere.
    async fn at(&self, _point: &'static str) {
        #[cfg(test)]
        {
            let hook = self
                .hooks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(_point);
            if let Some((reached, go)) = hook {
                let _ = reached.send(());
                let _ = go.await;
            }
        }
    }

    fn running(&self) -> MutexGuard<'_, Registry> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn tickets(&self) -> MutexGuard<'_, BTreeMap<InvocationId, Pending>> {
        self.tickets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A later order or reattach for the same invocation replaces an earlier ticket.
    fn expect(
        &self,
        invocation: InvocationId,
        ticket: RelayTicket,
    ) -> (u64, oneshot::Receiver<UnixStream>) {
        let serial = self
            .serial
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (deliver, rx) = oneshot::channel();
        self.tickets().insert(
            invocation,
            Pending {
                serial,
                ticket,
                deliver,
            },
        );
        self.tickets_set.send_replace(());
        (serial, rx)
    }

    /// Withdraws the ticket `expect` returned `serial` for, and no later one.
    fn forget(&self, invocation: InvocationId, serial: u64) {
        let mut tickets = self.tickets();
        if tickets.get(&invocation).map(|p| p.serial) == Some(serial) {
            tickets.remove(&invocation);
        }
    }

    /// The pending ticket the attach presents, consumed; an attach may come before its order
    /// is read, so an absent ticket is waited for, a wrong one refused at once.
    async fn claim(&self, attach: &RelayAttach) -> Option<Pending> {
        let mut changed = self.tickets_set.subscribe();
        let wait = async {
            loop {
                {
                    let mut tickets = self.tickets();
                    match tickets.get(&attach.invocation) {
                        Some(p) if p.ticket.matches(&attach.ticket) => {
                            return tickets.remove(&attach.invocation)
                        }
                        Some(_) => return None,
                        None => {}
                    }
                }
                if changed.changed().await.is_err() {
                    return None;
                }
            }
        };
        tokio::time::timeout(self.within, wait).await.ok().flatten()
    }

    /// Output or a diagnostic is withheld while a stop covers `scope`; an end alone is not.
    fn withheld(&self, scope: Option<&WorkScope>, frames: &[RunOutput]) -> bool {
        let carries = frames.iter().any(|frame| match frame {
            RunOutput::Chunk { .. } | RunOutput::Diagnostic(_) => true,
            RunOutput::End { .. } => false,
        });
        carries && self.running().withholding(scope)
    }

    async fn relay_for(&self, invocation: InvocationId, ticket: RelayTicket) -> Option<UnixStream> {
        let (serial, rx) = self.expect(invocation, ticket);
        let got = tokio::time::timeout(self.within, rx).await;
        self.forget(invocation, serial);
        got.ok()?.ok()
    }

    /// The relay socket: a peer that is not the kernel, or an attach that does not present a
    /// pending ticket, is closed and nothing of it is used.
    pub async fn relay(self: &Arc<Self>, stream: UnixStream) {
        let peer = (self.relay_peer)(&stream);
        let uid = peer.as_ref().ok().map(|(creds, _)| creds.uid);
        let admitted = peer
            .map_err(|_| maknae_vault::RejectReason::PeerCredCapture)
            .and_then(|(creds, context)| self.kernel.admit_local(&creds, context.as_deref()));
        if let Err(why) = admitted {
            self.refused(&self.refused_relays, "relay connections refused", uid, why);
            return;
        }
        let mut stream = stream;
        let attach = tokio::time::timeout(self.within, read_framed::<RelayAttach, _>(&mut stream));
        let Ok(Ok(attach)) = attach.await else {
            return;
        };
        let pending = self.claim(&attach).await;
        match pending {
            Some(p) => {
                self.at("relay.claimed").await;
                let _ = p.deliver.send(stream);
            }
            None => (self.say)(&format!(
                "relay attach for launch {} refused: no such ticket",
                attach.invocation.to_hex()
            )),
        }
    }

    fn refused_order(&self, uid: u32, why: maknae_vault::RejectReason) {
        self.refused(
            &self.refused_orders,
            "order connections refused",
            Some(uid),
            why,
        );
    }

    fn refused(
        &self,
        counts: &crate::throttle::PerUid,
        what: &str,
        uid: Option<u32>,
        why: maknae_vault::RejectReason,
    ) {
        if let Some(tally) = counts.count(uid) {
            let line = crate::throttle::line(tally, what, uid);
            (self.say)(&format!("{line}; the latest: {why:?}"));
        }
    }

    /// One order connection: refused before its first frame unless its peer is the kernel. Its
    /// `opening` permit is let go at the first frame; an order or reattach then takes one of
    /// `connections` or is refused busy, and the control session takes none.
    async fn order(
        self: &Arc<Self>,
        mut stream: AuthenticatedStream,
        opening: OwnedSemaphorePermit,
        connections: &Arc<Semaphore>,
    ) {
        if let Err(why) = self.kernel.admit(&stream) {
            let uid = stream.peer_creds().uid;
            self.refused_order(uid, why);
            return;
        }
        let first = tokio::time::timeout(self.within, read_framed::<RunUp, _>(&mut stream)).await;
        drop(opening);
        let Ok(Ok(first)) = first else {
            return;
        };
        let workspace = stream.delegated().take();
        let invocation = match &first {
            RunUp::Order(order) => order.invocation,
            RunUp::Reattach { invocation, .. } => *invocation,
            RunUp::Control => {
                drop(workspace);
                self.control(stream).await;
                return;
            }
            RunUp::Delivered | RunUp::Stop | RunUp::Cut => {
                drop(workspace);
                let _ = down(
                    &mut stream,
                    &RunDown::Refused(LaunchRefusalCode::Frame),
                    self.within,
                )
                .await;
                return;
            }
        };
        let Ok(_permit) = Arc::clone(connections).try_acquire_owned() else {
            drop(workspace);
            return self
                .refuse(&mut stream, invocation, LaunchRefusalCode::Busy)
                .await;
        };
        match first {
            RunUp::Order(order) => self.fresh(stream, order, workspace).await,
            RunUp::Reattach { invocation, ticket } => {
                drop(workspace);
                self.reattach(stream, invocation, ticket).await;
            }
            RunUp::Delivered | RunUp::Stop | RunUp::Control | RunUp::Cut => {}
        }
    }

    /// The kernel's standing session on this member.
    pub async fn control<S>(self: &Arc<Self>, stream: S) -> StandingEnd
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let apply: Arc<dyn Apply> = Arc::clone(self) as Arc<dyn Apply>;
        let end = serve_standing(
            stream,
            &self.seat,
            apply,
            &self.crl,
            &self.graph,
            self.within,
        )
        .await;
        (self.say)(&format!("the kernel's control session ended: {end:?}"));
        end
    }

    /// Swaps the stops with `swap` and cuts the launches they then cover.
    fn cut(&self, swap: impl FnOnce(&mut StopSet), any_in_force: bool) -> Vec<Arc<Live>> {
        let covered: Vec<Arc<Live>> = {
            let mut registry = self.running();
            swap(&mut registry.stops);
            registry.any_in_force = any_in_force;
            registry.cutting().cloned().collect()
        };
        for live in &covered {
            live.gate.isolate(live.invocation);
        }
        covered
    }

    async fn refuse(
        &self,
        stream: &mut AuthenticatedStream,
        invocation: InvocationId,
        code: LaunchRefusalCode,
    ) {
        (self.say)(&format!(
            "launch {} refused: {}",
            invocation.to_hex(),
            code.as_str()
        ));
        down(stream, &RunDown::Refused(code), self.within).await;
    }

    async fn fresh(
        self: &Arc<Self>,
        mut stream: AuthenticatedStream,
        order: RunOrder,
        workspace: Option<OwnedFd>,
    ) {
        let invocation = order.invocation;
        let (serial, relay) = self.expect(invocation, order.ticket.clone());
        let admission = self.admit(&order, workspace, relay).await;
        self.forget(invocation, serial);
        let (subject, admitted, relay, credentials, inputs, workspace, filter) = match admission {
            Ok(admission) => admission,
            Err(code) => return self.refuse(&mut stream, invocation, code).await,
        };
        let live = Arc::new(Live {
            invocation,
            obligation: order.obligation,
            scope: order.scope,
            gate: Arc::clone(&subject.gate),
            delivery: Mutex::new(Delivery {
                relay: Some(relay),
                attending: 1,
                ..Delivery::default()
            }),
            relay_set: watch::channel(()).0,
            ended: watch::channel(None).0,
            settled: watch::channel(false).0,
        });
        let stopped = {
            let mut registry = self.running();
            let stopped = registry.stops.refusing(&live.scope);
            if stopped.is_none() {
                registry.live.insert(invocation, Arc::clone(&live));
            }
            stopped
        };
        if stopped.is_some() {
            subject.gate.isolate(invocation);
            drop((admitted, credentials, inputs, workspace, live));
            return self
                .refuse(&mut stream, invocation, LaunchRefusalCode::Stopped)
                .await;
        }
        self.at("fresh.registered").await;
        if !down(&mut stream, &RunDown::Accepted, self.within).await {
            (self.say)(&format!(
                "launch {} accepted with its kernel gone",
                invocation.to_hex()
            ));
        }
        let server = Arc::clone(self);
        let run = Arc::clone(&live);
        tokio::spawn(async move {
            server
                .run(
                    run,
                    subject,
                    admitted,
                    credentials,
                    inputs,
                    workspace,
                    filter,
                )
                .await;
        });
        self.attend(stream, live).await;
    }

    /// The order's subject, its relayed credentials and inputs with the order's identities
    /// added, the filter over all of them, and the gate's admission.
    async fn admit(
        &self,
        order: &RunOrder,
        workspace: Option<OwnedFd>,
        relay: oneshot::Receiver<UnixStream>,
    ) -> Result<Admission, LaunchRefusalCode> {
        if invocation_of(&order.obligation) != Some(order.invocation)
            || !scope_agrees(order, &self.orders.serves())
        {
            return Err(LaunchRefusalCode::Frame);
        }
        if self.running().stops.refusing(&order.scope).is_some() {
            return Err(LaunchRefusalCode::Stopped);
        }
        if workspace.is_some() && !order.obligation.params.contains_key(WORKSPACE_ROOT) {
            return Err(LaunchRefusalCode::WorkspaceMismatch);
        }
        let orders = Arc::clone(&self.orders);
        let signed = order.obligation.clone();
        let subject = tokio::task::spawn_blocking(move || orders.subject(&signed))
            .await
            .map_err(|_| LaunchRefusalCode::Runtime)??;
        let mut relay = match tokio::time::timeout(self.within, relay).await {
            Ok(Ok(relay)) => relay,
            Ok(Err(_)) | Err(_) => return Err(LaunchRefusalCode::Frame),
        };
        let received = tokio::time::timeout(self.within, async {
            let credentials = read_credentials(&mut relay).await.ok();
            let inputs = read_framed::<LaunchInputsWire, _>(&mut relay).await.ok();
            (credentials, inputs)
        })
        .await;
        let (mut credentials, inputs) = match received {
            Ok((Some(credentials), Some(inputs))) => (credentials, inputs_of(inputs)),
            Ok((None, _)) => return Err(LaunchRefusalCode::Credentials),
            Ok((Some(_), None)) | Err(_) => return Err(LaunchRefusalCode::Frame),
        };
        if credentials.carries_identity() {
            return Err(LaunchRefusalCode::Credentials);
        }
        if let Some(pull) = &order.pull {
            identity(pull)
                .map_err(|_| LaunchRefusalCode::Credentials)?
                .deliver_as_pull_identity(&mut credentials);
        }
        if let Some(proxy) = &order.proxy {
            identity(proxy)
                .map_err(|_| LaunchRefusalCode::Credentials)?
                .deliver_as_proxy_identity(&mut credentials);
        }
        let filter = credentials
            .value_filter()
            .map_err(|_| LaunchRefusalCode::Credentials)?;
        let credentials = credentials
            .lock_in_ram(&self.locks)
            .map_err(|_| LaunchRefusalCode::Credentials)?;
        let gate = Arc::clone(&subject.gate);
        let signed = order.obligation.clone();
        let (admitted, credentials, inputs, workspace) = tokio::task::spawn_blocking(move || {
            let admitted = gate.admit_ordered(
                &signed,
                credentials.credentials(),
                &inputs,
                workspace.as_ref(),
            );
            (admitted, credentials, inputs, workspace)
        })
        .await
        .map_err(|_| LaunchRefusalCode::Runtime)?;
        let admitted = admitted.map_err(Refusal::code)?;
        Ok((
            subject,
            admitted,
            relay,
            credentials,
            inputs,
            workspace,
            filter,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run(
        self: Arc<Self>,
        live: Arc<Live>,
        subject: Subject,
        admitted: Admitted,
        credentials: LockedCredentials,
        inputs: LaunchInputs,
        workspace: Option<OwnedFd>,
        filter: ValueFilter,
    ) {
        let mut output = ToolOutput::empty();
        let mut failure = None;
        let exit = match admitted.cut.now() {
            Some(_) => LaunchExit::Stopped,
            None => {
                let started = subject
                    .launch
                    .start(OrderedRequest {
                        admitted: &admitted,
                        signed: &live.obligation,
                        credentials: &credentials,
                        inputs: &inputs,
                        workspace: workspace.as_ref(),
                    })
                    .await;
                drop((credentials, inputs, workspace));
                let mut failed = |f: LaunchFailure| match f {
                    LaunchFailure::Stopped => LaunchExit::Stopped,
                    LaunchFailure::NotStarted { code, step, said } => {
                        failure = Some((step, said));
                        LaunchExit::NotStarted(code)
                    }
                };
                let ended = match started {
                    Err(f) => failed(f),
                    Ok(mut running) => {
                        let ended = tokio::select! {
                            code = running.wait() => Some(code),
                            _ = admitted.cut.wait() => None,
                        };
                        match ended {
                            Some(Ok(code)) => {
                                output = running.output();
                                LaunchExit::Code(code)
                            }
                            Some(Err(f)) => failed(f),
                            None => {
                                running.kill().await;
                                LaunchExit::Stopped
                            }
                        }
                    }
                };
                live.gate.finished(live.invocation, ended);
                match admitted.cut.now() {
                    Some(_) => LaunchExit::Stopped,
                    None => ended,
                }
            }
        };
        let deadline = admitted.deadline_ms;
        drop(admitted);
        let (step, said) = failure.unwrap_or((NotStartedStep::Other, ReportText::default()));
        let (exit, step) = match exit {
            LaunchExit::Code(code) => (WireExit::Code(code), NotStartedStep::Other),
            LaunchExit::Stopped => (WireExit::Stopped, NotStartedStep::Other),
            LaunchExit::NotStarted(code) => (WireExit::NotStarted { code }, step),
        };
        let outcome = HeldLaunch {
            uid: subject.uid,
            deadline,
            exit,
            step,
            diagnostic: (!said.as_str().is_empty()).then(|| diagnostic(&filter, &said)),
            obligation: live.obligation.clone(),
            output: screened(&filter, output),
            scope: Some(live.scope.clone()),
        };
        let frames = frames_of(&outcome);
        let mut outcome = Some(outcome);
        let mut sent = false;
        while let Some(mut relay) = self.relay_or_publish(&live, &mut outcome).await {
            self.at("run.relay").await;
            if self.withheld(Some(&live.scope), &frames) {
                drop(relay);
                continue;
            }
            if send_output(&mut relay, &frames, self.within).await {
                sent = true;
                self.at("run.sent").await;
            }
        }
        live.ended.send_replace(Some(Ended { exit, step }));
        self.settle(&live, !sent).await;
    }

    /// The next relay to send a launch's output on: the one attached, or one a reattach is
    /// bringing. With none, `outcome` is published under the same lock a reattach decides by, so
    /// a reattach answered `Running` always brings a relay this loop still sends on.
    async fn relay_or_publish(
        &self,
        live: &Live,
        outcome: &mut Option<HeldLaunch>,
    ) -> Option<UnixStream> {
        loop {
            let mut set = {
                let mut delivery = live.delivery();
                if let Some(relay) = delivery.relay.take() {
                    return Some(relay);
                }
                if delivery.coming == 0 {
                    delivery.outcome = outcome.take();
                    return None;
                }
                live.relay_set.subscribe()
            };
            self.at("run.awaiting_relay").await;
            if set.changed().await.is_err() {
                return None;
            }
        }
    }

    /// Ends the outcome's wait in memory once nothing can still deliver it, or at once when
    /// `undeliverable`: it is held, unless the kernel stopped the launch or took it.
    async fn settle(&self, live: &Live, undeliverable: bool) {
        let kept = {
            let mut delivery = live.delivery();
            if delivery.outcome.is_none() || (delivery.attending > 0 && !undeliverable) {
                return;
            }
            let outcome = delivery.outcome.take();
            match delivery.stopped || delivery.delivered {
                true => None,
                false => outcome,
            }
        };
        if let Some(outcome) = kept {
            self.at("settle.holding").await;
            self.hold(live.invocation, outcome).await;
        }
        live.settled.send_replace(true);
        self.running().live.remove(&live.invocation);
    }

    async fn hold(&self, invocation: InvocationId, outcome: HeldLaunch) {
        let held = Arc::clone(&self.held);
        let stored = tokio::task::spawn_blocking(move || held.hold(invocation, &outcome)).await;
        if !matches!(stored, Ok(Ok(()))) {
            (self.say)(&format!(
                "launch {}'s output could not be held",
                invocation.to_hex()
            ));
        }
    }

    /// An order connection stopped answering for `live`, having been told `Delivered` or not.
    async fn detach(&self, live: &Live, delivered: bool) {
        {
            let mut delivery = live.delivery();
            delivery.attending -= 1;
            if delivered {
                delivery.delivered = true;
                delivery.outcome = None;
            }
        }
        if delivered {
            live.settled.send_replace(true);
            self.at("delivered.settled").await;
            self.running().live.remove(&live.invocation);
            self.delivered(live.invocation).await;
        } else {
            self.settle(live, false).await;
        }
    }

    async fn delivered(&self, invocation: InvocationId) {
        let held = Arc::clone(&self.held);
        let _ = tokio::task::spawn_blocking(move || held.delivered(invocation)).await;
    }

    /// The order connection's frames after its first, read until it closes.
    fn frames_up<R: AsyncRead + Unpin + Send + 'static>(
        mut reader: R,
    ) -> (mpsc::Receiver<RunUp>, crate::AbortOnDrop) {
        let (ups, up) = mpsc::channel(4);
        let reading = crate::AbortOnDrop::spawn(async move {
            while let Ok(frame) = read_framed::<RunUp, _>(&mut reader).await {
                if ups.send(frame).await.is_err() {
                    break;
                }
            }
        });
        (up, reading)
    }

    /// The connection takes `Stop` and `Delivered` for `live`, which counts it as attending,
    /// and is answered its exit.
    async fn attend(&self, stream: AuthenticatedStream, live: Arc<Live>) {
        let (reader, mut writer) = tokio::io::split(stream);
        let (mut up, reading) = Self::frames_up(reader);
        let mut ended = live.ended.subscribe();
        let answered = loop {
            let frame = tokio::select! {
                frame = up.recv() => frame,
                got = ended.wait_for(Option::is_some) => match got {
                    Ok(got) => break got.clone(),
                    Err(_) => break None,
                },
            };
            match frame {
                Some(RunUp::Stop) => {
                    live.delivery().stopped = true;
                    live.gate.stop_launch(live.invocation);
                }
                Some(RunUp::Cut) => live.gate.isolate(live.invocation),
                Some(RunUp::Delivered) => {}
                Some(RunUp::Order(_) | RunUp::Reattach { .. } | RunUp::Control) => {
                    let refused = RunDown::Refused(LaunchRefusalCode::Frame);
                    down(&mut writer, &refused, self.within).await;
                    break None;
                }
                None => break None,
            }
        };
        let delivered = match answered {
            Some(end) => {
                down(&mut writer, &reply_of(&end), self.within).await
                    && self.await_delivered(&mut up, &mut writer).await
            }
            None => false,
        };
        drop(reading);
        self.detach(&live, delivered).await;
    }

    /// Whether the kernel says `Delivered` within the bound; a second order or reattach is
    /// refused and ends the wait.
    async fn await_delivered<W: AsyncWrite + Unpin>(
        &self,
        up: &mut mpsc::Receiver<RunUp>,
        writer: &mut W,
    ) -> bool {
        let delivered = tokio::time::timeout(self.within, async {
            loop {
                match up.recv().await {
                    Some(RunUp::Delivered) => return true,
                    Some(RunUp::Stop | RunUp::Cut) => {}
                    Some(RunUp::Order(_) | RunUp::Reattach { .. } | RunUp::Control) => {
                        down(
                            writer,
                            &RunDown::Refused(LaunchRefusalCode::Frame),
                            self.within,
                        )
                        .await;
                        return false;
                    }
                    None => return false,
                }
            }
        })
        .await;
        delivered == Ok(true)
    }

    async fn reattach(
        self: &Arc<Self>,
        mut stream: AuthenticatedStream,
        invocation: InvocationId,
        ticket: RelayTicket,
    ) {
        let found = {
            let registry = self.running();
            registry.live.get(&invocation).map(|live| {
                let stopped = registry.stops.refusing(&live.scope).is_some();
                (Arc::clone(live), stopped)
            })
        };
        if let Some((_, true)) = found {
            return self
                .refuse(&mut stream, invocation, LaunchRefusalCode::Stopped)
                .await;
        }
        if let Some((live, _)) = found {
            enum Found {
                Running(u64, oneshot::Receiver<UnixStream>),
                Ended(RunDown, Vec<RunOutput>),
                Settled,
            }
            let ended = live.ended.borrow().is_some();
            let found = {
                let mut delivery = live.delivery();
                let memory = delivery
                    .outcome
                    .as_ref()
                    .map(|outcome| (held_reply(outcome), frames_of(outcome)));
                match (memory, ended) {
                    (Some((reply, frames)), _) => {
                        delivery.attending += 1;
                        Found::Ended(reply, frames)
                    }
                    (None, true) => Found::Settled,
                    (None, false) => {
                        delivery.attending += 1;
                        delivery.coming += 1;
                        let (serial, rx) = self.expect(invocation, ticket.clone());
                        Found::Running(serial, rx)
                    }
                }
            };
            match found {
                Found::Running(serial, rx) => {
                    return self.reattach_running(stream, live, serial, rx).await;
                }
                Found::Ended(reply, frames) => {
                    return self
                        .reattach_ended(stream, live, ticket, reply, frames)
                        .await;
                }
                Found::Settled => {
                    let mut settled = live.settled.subscribe();
                    self.at("reattach.awaiting_hold").await;
                    let _ = tokio::time::timeout(self.within, settled.wait_for(|s| *s)).await;
                }
            }
        }
        let held = Arc::clone(&self.held);
        let found = tokio::task::spawn_blocking(move || held.get(invocation)).await;
        let Ok(Some(held)) = found else {
            down(&mut stream, &RunDown::Unknown, self.within).await;
            return;
        };
        let frames = frames_of(&held);
        if self.withheld(held.scope.as_ref(), &frames) {
            return self
                .refuse(&mut stream, invocation, LaunchRefusalCode::Stopped)
                .await;
        }
        if !down(&mut stream, &held_reply(&held), self.within).await {
            return;
        }
        if let Some(mut relay) = self.relay_for(invocation, ticket).await {
            if self.withheld(held.scope.as_ref(), &frames) {
                return;
            }
            send_output(&mut relay, &frames, self.within).await;
        }
        let (reader, mut writer) = tokio::io::split(stream);
        let (mut up, _reading) = Self::frames_up(reader);
        if self.await_delivered(&mut up, &mut writer).await {
            self.delivered(invocation).await;
        }
    }

    /// A reattach to a launch still running: the relay it brings replaces the attached one
    /// only once it connects.
    async fn reattach_running(
        self: &Arc<Self>,
        mut stream: AuthenticatedStream,
        live: Arc<Live>,
        serial: u64,
        rx: oneshot::Receiver<UnixStream>,
    ) {
        let server = Arc::clone(self);
        let to = Arc::clone(&live);
        tokio::spawn(async move {
            let got = tokio::time::timeout(server.within, rx).await;
            server.forget(to.invocation, serial);
            {
                let mut delivery = to.delivery();
                if let Ok(Ok(relay)) = got {
                    delivery.relay = Some(relay);
                }
                delivery.coming -= 1;
            }
            to.relay_set.send_replace(());
        });
        self.at("reattach.marked").await;
        let running = RunDown::Running {
            obligation: live.obligation.clone(),
        };
        if !down(&mut stream, &running, self.within).await {
            self.forget(live.invocation, serial);
            return self.detach(&live, false).await;
        }
        self.attend(stream, live).await;
    }

    /// A reattach to a launch that ended with its outcome still in memory.
    async fn reattach_ended(
        &self,
        mut stream: AuthenticatedStream,
        live: Arc<Live>,
        ticket: RelayTicket,
        reply: RunDown,
        frames: Vec<RunOutput>,
    ) {
        if !down(&mut stream, &reply, self.within).await {
            return self.detach(&live, false).await;
        }
        let sent = match self.relay_for(live.invocation, ticket).await {
            Some(relay) if self.withheld(Some(&live.scope), &frames) => {
                drop(relay);
                return self.detach(&live, false).await;
            }
            Some(mut relay) => send_output(&mut relay, &frames, self.within).await,
            None => false,
        };
        if !sent {
            self.settle(&live, true).await;
        }
        let (reader, mut writer) = tokio::io::split(stream);
        let (mut up, reading) = Self::frames_up(reader);
        let delivered = self.await_delivered(&mut up, &mut writer).await;
        drop(reading);
        self.detach(&live, delivered).await;
    }

    /// Serves order connections from `listener` until it fails; past [`OPENING`] connections
    /// not yet at their first frame, a connection is dropped before its handshake.
    pub async fn serve_orders(self: Arc<Self>, listener: PlaneListener) -> io::Error {
        let listener = Arc::new(listener);
        let opening = Arc::new(Semaphore::new(OPENING));
        let connections = Arc::new(Semaphore::new(CONNECTIONS));
        let mut ticks = tokio::time::interval(TICK);
        let mut sweep: Option<tokio::task::JoinHandle<()>> = None;
        loop {
            tokio::select! {
                got = listener.accept_raw() => {
                    let got = match got {
                        Ok(got) => Ok(got),
                        Err(maknae_vault::RawAcceptError::Accept(e)) => Err(e),
                        Err(_) => continue,
                    };
                    let (raw, creds) = match accepted(got).await {
                        Ok(Some(got)) => got,
                        Ok(None) => continue,
                        Err(e) => return e,
                    };
                    if !self.kernel.uid_holds(&creds) {
                        self.refused_order(creds.uid, maknae_vault::RejectReason::NotTheKernel);
                        continue;
                    }
                    let Ok(permit) = Arc::clone(&opening).try_acquire_owned() else {
                        continue;
                    };
                    let server = Arc::clone(&self);
                    let listener = Arc::clone(&listener);
                    let connections = Arc::clone(&connections);
                    tokio::spawn(async move {
                        let uid = creds.uid;
                        match listener.finish_handshake(raw, creds, HANDSHAKE_WITHIN).await {
                            Ok(stream) => server.order(stream, permit, &connections).await,
                            Err(why) => server.refused_order(uid, why.reason),
                        }
                    });
                }
                _ = ticks.tick() => {
                    if sweep.as_ref().is_none_or(|s| s.is_finished()) {
                        let server = Arc::clone(&self);
                        sweep = Some(tokio::spawn(async move {
                            server.at("expire").await;
                            let held = Arc::clone(&server.held);
                            let _ = tokio::task::spawn_blocking(move || held.expire()).await;
                        }));
                    }
                }
            }
        }
    }

    /// Serves relay connections from `listener` until it fails.
    pub async fn serve_relays(self: Arc<Self>, listener: UnixListener) -> io::Error {
        let permits = Arc::new(Semaphore::new(CONNECTIONS));
        loop {
            let stream = match accepted(listener.accept().await).await {
                Ok(Some((stream, _))) => stream,
                Ok(None) => continue,
                Err(e) => return e,
            };
            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                continue;
            };
            let server = Arc::clone(&self);
            tokio::spawn(async move {
                let _permit = permit;
                server.relay(stream).await;
            });
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn running_ids(&self) -> Vec<InvocationId> {
        self.running().live.keys().copied().collect()
    }

    #[cfg(test)]
    fn hook(&self, point: &'static str) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (reached, at) = oneshot::channel();
        let (go, wait) = oneshot::channel();
        self.hooks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(point, (reached, wait));
        (at, go)
    }
}

/// Whether every covered launch has ended within [`APPLY_WITHIN`].
async fn ended(covered: Vec<Arc<Live>>) -> Result<(), ApplyFailure> {
    let all = async {
        for live in covered {
            let mut ended = live.ended.subscribe();
            let _ = ended.wait_for(Option::is_some).await;
        }
    };
    tokio::time::timeout(APPLY_WITHIN, all)
        .await
        .map_err(|_| ApplyFailure::StillRunning)
}

impl Apply for OrderServer {
    fn apply(&self, state: State<Resource>) -> BoxFuture<'_, Result<(), ApplyFailure>> {
        let any_in_force = !state.stopped.is_empty();
        let covered = self.cut(|stops| stops.replace(state.stopped), any_in_force);
        Box::pin(ended(covered))
    }

    fn settled(&self) -> bool {
        let registry = self.running();
        let mut covered = registry.cutting();
        !covered.any(|live| live.ended.borrow().is_none())
    }

    fn stop_everything(&self) -> BoxFuture<'_, ()> {
        let covered = self.cut(StopSet::stop_everything, true);
        Box::pin(async move {
            let _ = ended(covered).await;
        })
    }

    fn running(&self) -> Vec<TaskRun> {
        let registry = self.running();
        let runs: BTreeSet<TaskRun> = registry
            .cutting()
            .filter(|live| live.ended.borrow().is_none())
            .filter_map(|live| live.scope.task)
            .collect();
        runs.into_iter().collect()
    }
}

fn signed_uid(signed: &WireObligation) -> Option<u32> {
    match signed.params.get(SUBJECT_UID)? {
        WireAttr::Int(uid) => u32::try_from(*uid).ok(),
        WireAttr::Str(_) | WireAttr::Bool(_) | WireAttr::Set(_) | WireAttr::List(_) => None,
    }
}

/// The task the obligation is signed for; `Err` when the field is there and names none.
fn signed_task(signed: &WireObligation) -> Result<Option<TaskId>, ()> {
    match signed.params.get(TASK) {
        None => Ok(None),
        Some(WireAttr::Str(task)) => task.parse().map(Some).map_err(|_| ()),
        Some(WireAttr::Int(_) | WireAttr::Bool(_) | WireAttr::Set(_) | WireAttr::List(_)) => {
            Err(())
        }
    }
}

/// The scope names the signed subject and task, and an agent this member serves.
fn scope_agrees(order: &RunOrder, serves: &Serves) -> bool {
    signed_uid(&order.obligation) == Some(order.scope.uid)
        && signed_task(&order.obligation) == Ok(order.scope.task.map(|t| t.task))
        && serves.admits(order.scope.agent.as_deref())
}

#[cfg(test)]
mod tests;
