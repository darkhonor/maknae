//! A member serving the kernel's orders (#874). An order connection is refused before its first
//! frame unless its peer is the kernel. It carries one `RunUp::Order`, whose credentials and
//! inputs then arrive on a relay connection that presents the order's ticket; the gate admits the
//! launch, and the connection takes `Stop` and `Delivered` until the exit is answered. A bare close
//! leaves the launch running: its screened output is held until a `Reattach` takes it.
use crate::credential_frame::read_credentials;
use crate::held::{HeldLaunch, HeldStore};
use crate::{invocation_of, Admitted, Gate, LaunchExit, LaunchInputs, Refusal, ToolOutput};
use maknae_io::credential::{LaunchCredentials, LockedCredentials};
use maknae_io::filter::ValueFilter;
use maknae_io::{MaknaeSecretBytes, RamLocks, Zeroizing};
use maknae_proto::component::{NotStartedCause, ReportText};
use maknae_proto::launch::WORKSPACE_ROOT;
use maknae_proto::launch_wire::{
    decode_frame, encode_frame, frame_len, Framed, LaunchInputsWire, LaunchRefusalCode,
    OutputStream, WireExit, OUTPUT_CHUNK_MAX,
};
use maknae_proto::run_order::{
    NotStartedStep, RelayAttach, RelayTicket, RunDown, RunOrder, RunOutput, RunUp,
};
use maknae_proto::{Bytes, InvocationId, ProxyIdentityHex, WireObligation};
use maknae_vault::{AuthenticatedStream, KernelOnly, PeerCreds, PlaneListener};
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch, Semaphore};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type Say = Arc<dyn Fn(&str) + Send + Sync>;
/// The relay peer's credentials and SELinux context, read from its socket.
pub type RelayPeer =
    Arc<dyn Fn(&UnixStream) -> io::Result<(PeerCreds, Option<String>)> + Send + Sync>;

pub const ORDER_IO_WITHIN: Duration = Duration::from_secs(10);
pub const HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);
/// Order and relay connections served at once, each.
pub const CONNECTIONS: usize = 4 * crate::MAX_CONCURRENT_LAUNCHES;
const TICK: Duration = Duration::from_secs(1);

/// Why an admitted launch did not run to an exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchFailure {
    Stopped,
    NotStarted {
        code: LaunchRefusalCode,
        cause: Option<NotStartedCause>,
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

pub trait Orders: Send + Sync + 'static {
    /// May block on lookups; refused with the code the order is answered with.
    fn subject(&self, signed: &WireObligation) -> Result<Subject, LaunchRefusalCode>;
}

type Admission = (
    Subject,
    Admitted,
    UnixStream,
    LockedCredentials,
    LaunchInputs,
    Option<OwnedFd>,
    Option<ValueFilter>,
);

struct Pending {
    ticket: RelayTicket,
    deliver: oneshot::Sender<UnixStream>,
}

#[derive(Debug, Clone)]
struct Ended {
    exit: WireExit,
    step: NotStartedStep,
}

struct Live {
    invocation: InvocationId,
    obligation: WireObligation,
    gate: Arc<Gate>,
    relay: Mutex<Option<UnixStream>>,
    relay_set: watch::Sender<()>,
    ended: watch::Sender<Option<Ended>>,
}

impl Live {
    fn install(&self, relay: UnixStream) {
        *self.relay.lock().unwrap_or_else(PoisonError::into_inner) = Some(relay);
        self.relay_set.send_replace(());
    }

    fn take_relay(&self) -> Option<UnixStream> {
        self.relay
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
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
    running: Mutex<BTreeMap<InvocationId, Arc<Live>>>,
    tickets: Mutex<BTreeMap<InvocationId, Pending>>,
    tickets_set: watch::Sender<()>,
}

/// The relay peer's facts, from `SO_PEERCRED` and its SELinux context.
pub fn relay_peer() -> RelayPeer {
    Arc::new(|stream| {
        let creds = maknae_io::peercred::capture(stream)?;
        let context = maknae_io::peer_identity::peer_security_context(stream)?;
        Ok((creds, context))
    })
}

async fn read_framed<T: Framed, R: AsyncRead + Unpin>(r: &mut R) -> io::Result<T> {
    let mut prefix = [0u8; 4];
    r.read_exact(&mut prefix).await?;
    let len = frame_len::<T>(prefix).map_err(io::Error::other)?;
    let mut frame = Zeroizing::new(vec![0u8; 4 + len]);
    frame[..4].copy_from_slice(&prefix);
    r.read_exact(&mut frame[4..]).await?;
    decode_frame::<T>(&frame).map_err(io::Error::other)
}

async fn write_framed<T: Framed, W: AsyncWrite + Unpin>(w: &mut W, v: &T) -> io::Result<()> {
    let frame = encode_frame(v).map_err(io::Error::other)?;
    w.write_all(&frame).await?;
    w.flush().await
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

/// The filter over the order's proxy identity and its placed forms; the front end screens for
/// its own credentials.
fn proxy_filter(order: &RunOrder) -> io::Result<Option<ValueFilter>> {
    let Some(proxy) = &order.proxy else {
        return Ok(None);
    };
    let mut only = LaunchCredentials::new(order.invocation.0);
    identity(proxy)?.deliver_as_proxy_identity(&mut only);
    only.value_filter()
        .map(Some)
        .map_err(|e| io::Error::other(format!("{e:?}")))
}

fn screened(filter: Option<&ValueFilter>, mut output: ToolOutput) -> ToolOutput {
    if let Some(filter) = filter {
        filter.mask_in_place(&mut output.stdout);
        filter.mask_in_place(&mut output.stderr);
    }
    output
}

fn diagnostic(filter: Option<&ValueFilter>, cause: &NotStartedCause) -> ReportText {
    let text = match cause {
        NotStartedCause::Runtime { stderr, .. } => stderr.as_str(),
        NotStartedCause::Confine { reason } => reason.as_str(),
    };
    match filter {
        Some(filter) => ReportText::scrub(filter.redact_text(text).as_bytes()),
        None => ReportText::scrub(text.as_bytes()),
    }
}

fn output_frames(output: &ToolOutput) -> Vec<RunOutput> {
    let mut frames = Vec::new();
    for (stream, bytes) in [
        (OutputStream::Stdout, &output.stdout),
        (OutputStream::Stderr, &output.stderr),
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
    frames
}

async fn send_output(relay: &mut UnixStream, frames: &[RunOutput], within: Duration) {
    let sent = async {
        for frame in frames {
            write_framed(relay, frame).await?;
        }
        Ok::<_, io::Error>(())
    };
    let _ = tokio::time::timeout(within, sent).await;
}

/// An accept that failed for its own connection, not the listener's.
fn retried(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
    )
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

impl OrderServer {
    pub fn new(
        orders: Arc<dyn Orders>,
        kernel: KernelOnly,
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
            running: Mutex::default(),
            tickets: Mutex::default(),
            tickets_set: watch::channel(()).0,
        })
    }

    fn running(&self) -> MutexGuard<'_, BTreeMap<InvocationId, Arc<Live>>> {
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
    ) -> oneshot::Receiver<UnixStream> {
        let (deliver, rx) = oneshot::channel();
        self.tickets()
            .insert(invocation, Pending { ticket, deliver });
        self.tickets_set.send_replace(());
        rx
    }

    fn forget(&self, invocation: InvocationId) {
        self.tickets().remove(&invocation);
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

    async fn relay_for(&self, invocation: InvocationId, ticket: RelayTicket) -> Option<UnixStream> {
        let rx = self.expect(invocation, ticket);
        let got = tokio::time::timeout(self.within, rx).await;
        self.forget(invocation);
        got.ok()?.ok()
    }

    /// The relay socket: a peer that is not the kernel, or an attach that does not present a
    /// pending ticket, is closed and nothing of it is used.
    pub async fn relay(self: &Arc<Self>, stream: UnixStream) {
        let admitted = (self.relay_peer)(&stream)
            .map_err(|_| maknae_vault::RejectReason::PeerCredCapture)
            .and_then(|(creds, context)| self.kernel.admit_local(&creds, context.as_deref()));
        if let Err(why) = admitted {
            (self.say)(&format!(
                "maknae-tool-run: relay connection refused: {why:?}"
            ));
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
                let _ = p.deliver.send(stream);
            }
            None => (self.say)(&format!(
                "maknae-tool-run: relay attach for launch {} refused: no such ticket",
                attach.invocation.to_hex()
            )),
        }
    }

    /// One order connection: refused before its first frame unless its peer is the kernel.
    pub async fn order(self: &Arc<Self>, mut stream: AuthenticatedStream) {
        if let Err(why) = self.kernel.admit(&stream) {
            (self.say)(&format!(
                "maknae-tool-run: order connection from uid {} refused: {why:?}",
                stream.peer_creds().uid
            ));
            return;
        }
        let first = tokio::time::timeout(self.within, read_framed::<RunUp, _>(&mut stream)).await;
        let Ok(Ok(first)) = first else {
            return;
        };
        let workspace = stream.delegated().take();
        match first {
            RunUp::Order(order) => self.fresh(stream, order, workspace).await,
            RunUp::Reattach { invocation, ticket } => {
                drop(workspace);
                self.reattach(stream, invocation, ticket).await;
            }
            RunUp::Delivered | RunUp::Stop => {
                drop(workspace);
                let _ =
                    write_framed(&mut stream, &RunDown::Refused(LaunchRefusalCode::Frame)).await;
            }
        }
    }

    async fn refuse(
        &self,
        stream: &mut AuthenticatedStream,
        invocation: InvocationId,
        code: LaunchRefusalCode,
    ) {
        (self.say)(&format!(
            "maknae-tool-run: launch {} refused: {}",
            invocation.to_hex(),
            code.as_str()
        ));
        let _ = write_framed(stream, &RunDown::Refused(code)).await;
    }

    async fn fresh(
        self: &Arc<Self>,
        mut stream: AuthenticatedStream,
        order: RunOrder,
        workspace: Option<OwnedFd>,
    ) {
        let invocation = order.invocation;
        let relay = self.expect(invocation, order.ticket.clone());
        let admission = self.admit(&order, workspace, relay).await;
        self.forget(invocation);
        let (subject, admitted, relay, credentials, inputs, workspace, filter) = match admission {
            Ok(admission) => admission,
            Err(code) => return self.refuse(&mut stream, invocation, code).await,
        };
        if write_framed(&mut stream, &RunDown::Accepted).await.is_err() {
            (self.say)(&format!(
                "maknae-tool-run: launch {} accepted with its kernel gone",
                invocation.to_hex()
            ));
        }
        let (ended, _) = watch::channel(None);
        let (relay_set, _) = watch::channel(());
        let live = Arc::new(Live {
            invocation,
            obligation: order.obligation,
            gate: Arc::clone(&subject.gate),
            relay: Mutex::new(Some(relay)),
            relay_set,
            ended,
        });
        self.running().insert(invocation, Arc::clone(&live));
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
    /// added, and the gate's admission.
    async fn admit(
        &self,
        order: &RunOrder,
        workspace: Option<OwnedFd>,
        relay: oneshot::Receiver<UnixStream>,
    ) -> Result<Admission, LaunchRefusalCode> {
        if invocation_of(&order.obligation) != Some(order.invocation) {
            return Err(LaunchRefusalCode::Frame);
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
        let filter = proxy_filter(order).map_err(|_| LaunchRefusalCode::Credentials)?;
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
        filter: Option<ValueFilter>,
    ) {
        let mut output = ToolOutput::empty();
        let mut cause = None;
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
                let failed = |f: LaunchFailure, cause: &mut Option<NotStartedCause>| match f {
                    LaunchFailure::Stopped => LaunchExit::Stopped,
                    LaunchFailure::NotStarted { code, cause: why } => {
                        *cause = why;
                        LaunchExit::NotStarted(code)
                    }
                };
                let ended = match started {
                    Err(f) => failed(f, &mut cause),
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
                            Some(Err(f)) => failed(f, &mut cause),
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
        let output = screened(filter.as_ref(), output);
        let (wire, step, mut frames) = match exit {
            LaunchExit::Code(code) => (
                WireExit::Code(code),
                NotStartedStep::Other,
                output_frames(&output),
            ),
            LaunchExit::Stopped => (WireExit::Stopped, NotStartedStep::Other, Vec::new()),
            LaunchExit::NotStarted(code) => {
                let frames = cause
                    .as_ref()
                    .map(|c| vec![RunOutput::Diagnostic(diagnostic(filter.as_ref(), c))])
                    .unwrap_or_default();
                (
                    WireExit::NotStarted { code },
                    NotStartedStep::of(cause.as_ref()),
                    frames,
                )
            }
        };
        frames.push(RunOutput::End { cut: output.cut });
        if wire != WireExit::Stopped {
            self.hold(&live, subject.uid, admitted.deadline_ms, wire, &output)
                .await;
        }
        self.running().remove(&live.invocation);
        if let Some(mut relay) = self.relay_of(&live).await {
            send_output(&mut relay, &frames, self.within).await;
        }
        live.ended.send_replace(Some(Ended { exit: wire, step }));
    }

    async fn hold(
        &self,
        live: &Live,
        uid: u32,
        deadline: u64,
        exit: WireExit,
        output: &ToolOutput,
    ) {
        let held = Arc::clone(&self.held);
        let invocation = live.invocation;
        let obligation = live.obligation.clone();
        let output = ToolOutput {
            stdout: output.stdout.clone(),
            stderr: output.stderr.clone(),
            cut: output.cut,
        };
        let stored = tokio::task::spawn_blocking(move || {
            held.hold(invocation, uid, deadline, exit, &obligation, &output)
        })
        .await;
        if !matches!(stored, Ok(Ok(()))) {
            (self.say)(&format!(
                "maknae-tool-run: launch {}'s output could not be held",
                invocation.to_hex()
            ));
        }
    }

    /// The relay to send a launch's output on: the one attached, or one a reattach is bringing.
    async fn relay_of(&self, live: &Live) -> Option<UnixStream> {
        if let Some(relay) = live.take_relay() {
            return Some(relay);
        }
        if !self.tickets().contains_key(&live.invocation) {
            return None;
        }
        let mut set = live.relay_set.subscribe();
        let _ = tokio::time::timeout(self.within, set.changed()).await;
        live.take_relay()
    }

    /// The connection takes `Stop` and `Delivered` for `live`, and is answered its exit.
    async fn attend(&self, stream: AuthenticatedStream, live: Arc<Live>) {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (ups, mut up) = mpsc::channel(4);
        let reading = tokio::spawn(async move {
            while let Ok(frame) = read_framed::<RunUp, _>(&mut reader).await {
                if ups.send(frame).await.is_err() {
                    break;
                }
            }
        });
        let mut ended = live.ended.subscribe();
        let answered = loop {
            tokio::select! {
                frame = up.recv() => match frame {
                    Some(RunUp::Stop) => live.gate.stop_launch(live.invocation),
                    Some(RunUp::Delivered | RunUp::Order(_) | RunUp::Reattach { .. }) => {}
                    None => break None,
                },
                got = ended.wait_for(Option::is_some) => {
                    let Ok(got) = got else { break None };
                    break got.clone();
                }
            }
        };
        if let Some(end) = answered {
            if write_framed(&mut writer, &reply_of(&end)).await.is_ok() {
                self.await_delivered(&mut up, live.invocation).await;
            }
        }
        reading.abort();
    }

    async fn await_delivered(&self, up: &mut mpsc::Receiver<RunUp>, invocation: InvocationId) {
        let delivered = tokio::time::timeout(self.within, async {
            loop {
                match up.recv().await {
                    Some(RunUp::Delivered) => return true,
                    Some(RunUp::Stop | RunUp::Order(_) | RunUp::Reattach { .. }) => {}
                    None => return false,
                }
            }
        })
        .await;
        if delivered == Ok(true) {
            let held = Arc::clone(&self.held);
            let _ = tokio::task::spawn_blocking(move || held.delivered(invocation)).await;
        }
    }

    async fn reattach(
        self: &Arc<Self>,
        mut stream: AuthenticatedStream,
        invocation: InvocationId,
        ticket: RelayTicket,
    ) {
        let live = self.running().get(&invocation).cloned();
        if let Some(live) = live {
            if write_framed(
                &mut stream,
                &RunDown::Running {
                    obligation: live.obligation.clone(),
                },
            )
            .await
            .is_err()
            {
                return;
            }
            drop(live.take_relay());
            let rx = self.expect(invocation, ticket);
            let server = Arc::clone(self);
            let to = Arc::clone(&live);
            tokio::spawn(async move {
                if let Ok(Ok(relay)) = tokio::time::timeout(server.within, rx).await {
                    to.install(relay);
                }
                server.forget(to.invocation);
            });
            return self.attend(stream, live).await;
        }
        let held = Arc::clone(&self.held);
        let found = tokio::task::spawn_blocking(move || held.get(invocation)).await;
        let Ok(Some(held)) = found else {
            let _ = write_framed(&mut stream, &RunDown::Unknown).await;
            return;
        };
        let HeldLaunch {
            exit,
            obligation,
            output,
            ..
        } = held;
        if write_framed(&mut stream, &RunDown::Held { exit, obligation })
            .await
            .is_err()
        {
            return;
        }
        if let Some(mut relay) = self.relay_for(invocation, ticket).await {
            let mut frames = output_frames(&output);
            frames.push(RunOutput::End { cut: output.cut });
            send_output(&mut relay, &frames, self.within).await;
        }
        let (mut reader, _writer) = tokio::io::split(stream);
        let (ups, mut up) = mpsc::channel(4);
        let reading = tokio::spawn(async move {
            while let Ok(frame) = read_framed::<RunUp, _>(&mut reader).await {
                if ups.send(frame).await.is_err() {
                    break;
                }
            }
        });
        self.await_delivered(&mut up, invocation).await;
        reading.abort();
    }

    /// Serves order connections from `listener` until it fails; past [`CONNECTIONS`] a
    /// connection is dropped before its handshake.
    pub async fn serve_orders(self: Arc<Self>, listener: PlaneListener) -> io::Error {
        let listener = Arc::new(listener);
        let permits = Arc::new(Semaphore::new(CONNECTIONS));
        let mut ticks = tokio::time::interval(TICK);
        loop {
            tokio::select! {
                accepted = listener.accept_raw() => {
                    let (raw, creds) = match accepted {
                        Ok(got) => got,
                        Err(maknae_vault::RawAcceptError::Accept(e)) => {
                            if retried(&e) {
                                continue;
                            }
                            return e;
                        }
                        Err(_) => continue,
                    };
                    let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                        continue;
                    };
                    let server = Arc::clone(&self);
                    let listener = Arc::clone(&listener);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Ok(stream) = listener.finish_handshake(raw, creds, HANDSHAKE_WITHIN).await {
                            server.order(stream).await;
                        }
                    });
                }
                _ = ticks.tick() => self.held.expire(),
            }
        }
    }

    /// Serves relay connections from `listener` until it fails.
    pub async fn serve_relays(self: Arc<Self>, listener: UnixListener) -> io::Error {
        let permits = Arc::new(Semaphore::new(CONNECTIONS));
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(e) => {
                    if retried(&e) {
                        continue;
                    }
                    return e;
                }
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
        self.running().keys().copied().collect()
    }
}

#[cfg(test)]
mod tests;
