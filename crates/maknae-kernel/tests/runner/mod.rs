//! A stand-in rootful runner on the order protocol (#874), over the test PKI: it records what
//! the kernel sends it and answers as its script says.
#![allow(dead_code)]

use maknae_crypto::rcgen;
use maknae_io::credential::LaunchCredentials;
use maknae_kernel::launch_order::{BoxFuture, LaunchError, MemberDial};
use maknae_proto::launch_wire::{LaunchInputsWire, LaunchRefusalCode, WireExit};
use maknae_proto::run_order::{
    NotStartedStep, RelayAttach, RelayTicket, RunDown, RunOrder, RunOutput, RunUp,
};
use maknae_proto::{InvocationId, WireObligation};
use maknae_vault::test_pki::TestCa;
use maknae_vault::{
    Audience, AuthenticatedStream, ControlTrust, Plane, PlaneConnector, PlaneListener, SanRule,
    ServerIdentity,
};
use std::collections::BTreeMap;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};

pub const TD: &str = maknae_vault::test_pki::TRUST_DOMAIN;
const WITHIN: Duration = Duration::from_secs(5);

pub use maknae_vault::framed::{read_framed, write_framed};

/// What the runner does with an order.
pub struct Script {
    pub refuse: Option<LaunchRefusalCode>,
    pub output: Vec<RunOutput>,
    pub skip_end: bool,
    pub exit: WireExit,
    /// The launch runs until this reads `true`, a `Stop`, or for ever when `None` is not given.
    pub release: Option<watch::Receiver<bool>>,
    /// Every reattach is answered with this frame, whatever the runner holds.
    pub reattach_answer: Option<RunDown>,
    /// A stopped launch, its output sent, ends only once this reads `true`.
    pub stop_answer: Option<watch::Receiver<bool>>,
    /// Held output is relayed on a reattach only once this reads `true`.
    pub held_relay: Option<watch::Receiver<bool>>,
    /// Written in place of `Accepted`; the launch runs all the same.
    pub accept_frame: Option<Vec<u8>>,
}

impl Default for Script {
    fn default() -> Self {
        Script {
            refuse: None,
            output: Vec::new(),
            skip_end: false,
            exit: WireExit::Code(0),
            release: None,
            reattach_answer: None,
            stop_answer: None,
            held_relay: None,
            accept_frame: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Up {
    Stop(InvocationId),
    Cut(InvocationId),
    Delivered(InvocationId),
    Closed(InvocationId),
}

/// How the runner's wait for `Delivered` on one order connection ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled {
    Delivered,
    KernelClosed,
    TimedOut,
    NoRelay,
    Unexpected(&'static str),
}

#[derive(Default)]
pub struct Seen {
    pub orders: Vec<RunOrder>,
    pub workspaces: Vec<Option<(u64, u64)>>,
    pub credentials: Vec<LaunchCredentials>,
    pub stdin: Vec<Option<Vec<u8>>>,
    pub ups: Vec<Up>,
    pub reattaches: Vec<InvocationId>,
    pub bad_tickets: usize,
    pub settled: Vec<(InvocationId, Settled)>,
}

struct Held {
    obligation: WireObligation,
    exit: WireExit,
    output: Vec<RunOutput>,
}

/// A launch still running: a reattach's relay replaces the attached one once it connects.
struct Live {
    obligation: WireObligation,
    relays: mpsc::UnboundedSender<UnixStream>,
    stop: watch::Sender<bool>,
    ended: watch::Sender<Option<WireExit>>,
    attending: AtomicUsize,
    /// Reattaches whose relay has not yet replaced the attached one, or timed out.
    relaying: watch::Sender<usize>,
}

#[derive(Default)]
struct Shared {
    running: Mutex<BTreeMap<InvocationId, Arc<Live>>>,
    seen: Mutex<Seen>,
    tickets: Mutex<BTreeMap<InvocationId, (RelayTicket, oneshot::Sender<UnixStream>)>>,
    ticketed: tokio::sync::Notify,
    held: Mutex<BTreeMap<InvocationId, Held>>,
    script: Mutex<Script>,
    written: AtomicUsize,
}

pub struct Runner {
    _dir: tempfile::TempDir,
    pub order_path: PathBuf,
    pub relay_path: PathBuf,
    shared: Arc<Shared>,
    trust: Arc<ControlTrust>,
    kernel: (
        Vec<maknae_crypto::rustls::pki_types::CertificateDer<'static>>,
        Vec<u8>,
    ),
    serving: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Runner {
    fn drop(&mut self) {
        for task in &self.serving {
            task.abort();
        }
    }
}

impl Runner {
    pub fn start(ca: &TestCa, script: Script) -> Runner {
        maknae_crypto::init().unwrap();
        let int = ca.intermediate("maknae-int", &rcgen::PKCS_ML_DSA_87);
        let trust = ControlTrust::from_pin(
            &int.pin(),
            maknae_vault::Crl::none(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let order_path = dir.path().join("run.sock");
        let relay_path = dir.path().join("relay.sock");
        let (chain, key) = int.leaf_der(
            &Plane::Runner(Audience::People).uri_san(TD),
            &rcgen::PKCS_ML_DSA_87,
        );
        let fd = OwnedFd::from(std::os::unix::net::UnixListener::bind(&order_path).unwrap());
        let listener = PlaneListener::control_from_inherited(
            fd,
            ServerIdentity::from_leaf_for_test(chain, key),
            Arc::clone(&trust),
            SanRule::for_plane(Plane::Kernel, TD),
        )
        .unwrap();
        let shared = Arc::new(Shared {
            script: Mutex::new(script),
            ..Shared::default()
        });
        let relays = UnixListener::bind(&relay_path).unwrap();
        let serving = vec![
            tokio::spawn(serve_orders(listener, Arc::clone(&shared))),
            tokio::spawn(serve_relays(relays, Arc::clone(&shared))),
        ];
        let kernel = int.leaf_der(&Plane::Kernel.uri_san(TD), &rcgen::PKCS_ML_DSA_87);
        Runner {
            _dir: dir,
            order_path,
            relay_path,
            shared,
            trust,
            kernel,
            serving,
        }
    }

    pub fn dial(&self) -> Arc<dyn MemberDial> {
        Arc::new(TestDial {
            order: self.order_path.clone(),
            relay: self.relay_path.clone(),
            trust: Arc::clone(&self.trust),
            chain: self.kernel.0.clone(),
            key: self.kernel.1.clone(),
        })
    }

    pub fn seen<T>(&self, read: impl FnOnce(&Seen) -> T) -> T {
        read(&self.shared.seen.lock().unwrap())
    }

    pub fn script(&self, edit: impl FnOnce(&mut Script)) {
        edit(&mut self.shared.script.lock().unwrap());
    }

    pub fn written(&self) -> usize {
        self.shared.written.load(Ordering::SeqCst)
    }

    /// Holds an outcome as though its launch had ended with no kernel attending.
    pub fn hold(&self, invocation: InvocationId, obligation: WireObligation, exit: WireExit) {
        let held = Held {
            obligation,
            exit,
            output: Vec::new(),
        };
        self.shared.held.lock().unwrap().insert(invocation, held);
    }

    pub fn held(&self) -> Vec<InvocationId> {
        self.shared.held.lock().unwrap().keys().copied().collect()
    }

    /// Waits until the runner's wait for `Delivered` on `invocation`'s connection has ended, so
    /// every frame the kernel sent on it has been read; a stray frame fails the test.
    pub async fn settled(&self, invocation: InvocationId) -> Settled {
        self.until(|s| s.settled.iter().any(|(i, _)| *i == invocation))
            .await;
        let settled = self.seen(|s| {
            s.settled
                .iter()
                .find(|(i, _)| *i == invocation)
                .map(|(_, how)| *how)
                .unwrap()
        });
        assert!(
            !matches!(settled, Settled::Unexpected(_)),
            "the kernel sent a stray frame: {settled:?}"
        );
        settled
    }

    /// Waits until `holds` reads `true` of what the runner has seen.
    pub async fn until(&self, holds: impl Fn(&Seen) -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !self.seen(&holds) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the runner reached the awaited state");
    }
}

struct TestDial {
    order: PathBuf,
    relay: PathBuf,
    trust: Arc<ControlTrust>,
    chain: Vec<maknae_crypto::rustls::pki_types::CertificateDer<'static>>,
    key: Vec<u8>,
}

impl MemberDial for TestDial {
    fn order(&self) -> BoxFuture<'_, Result<AuthenticatedStream, LaunchError>> {
        Box::pin(async move {
            PlaneConnector::connect_control_as_for_test(
                &self.order,
                self.chain.clone(),
                self.key.clone(),
                &self.trust,
                SanRule::for_plane(Plane::Runner(Audience::People), TD),
            )
            .await
            .map_err(|e| LaunchError::Dial(e.to_string()))
        })
    }

    fn relay(&self) -> BoxFuture<'_, Result<UnixStream, LaunchError>> {
        Box::pin(async move {
            UnixStream::connect(&self.relay)
                .await
                .map_err(|e| LaunchError::Dial(e.to_string()))
        })
    }
}

async fn serve_orders(listener: PlaneListener, shared: Arc<Shared>) {
    let listener = Arc::new(listener);
    loop {
        let Ok((raw, creds)) = listener.accept_raw().await else {
            continue;
        };
        let (listener, shared) = (Arc::clone(&listener), Arc::clone(&shared));
        tokio::spawn(async move {
            if let Ok(stream) = listener.finish_handshake(raw, creds, WITHIN).await {
                order(stream, shared).await;
            }
        });
    }
}

async fn serve_relays(listener: UnixListener, shared: Arc<Shared>) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            continue;
        };
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let Ok(attach) = read_framed::<RelayAttach, _>(&mut stream).await else {
                return;
            };
            let deadline = tokio::time::Instant::now() + WITHIN;
            let pending = loop {
                let ticketed = shared.ticketed.notified();
                tokio::pin!(ticketed);
                ticketed.as_mut().enable();
                if let Some(p) = shared.tickets.lock().unwrap().remove(&attach.invocation) {
                    break Some(p);
                }
                if tokio::time::timeout_at(deadline, ticketed).await.is_err() {
                    break None;
                }
            };
            match pending {
                Some((ticket, deliver)) if ticket.matches(&attach.ticket) => {
                    let _ = deliver.send(stream);
                }
                _ => shared.seen.lock().unwrap().bad_tickets += 1,
            }
        });
    }
}

fn expect(
    shared: &Shared,
    invocation: InvocationId,
    ticket: RelayTicket,
) -> oneshot::Receiver<UnixStream> {
    let (deliver, relay) = oneshot::channel();
    shared
        .tickets
        .lock()
        .unwrap()
        .insert(invocation, (ticket, deliver));
    shared.ticketed.notify_waiters();
    relay
}

async fn send_output(shared: &Shared, relay: &mut UnixStream, output: &[RunOutput], end: bool) {
    for frame in output {
        if write_framed(relay, frame).await.is_err() {
            return;
        }
        shared.written.fetch_add(1, Ordering::SeqCst);
    }
    if end {
        let _ = write_framed(relay, &RunOutput::End { cut: false }).await;
    }
}

fn ups_of(reader: tokio::io::ReadHalf<AuthenticatedStream>) -> mpsc::Receiver<RunUp> {
    let (ups, up) = mpsc::channel(8);
    tokio::spawn(async move {
        let mut reader = reader;
        loop {
            let frame = tokio::select! {
                frame = read_framed::<RunUp, _>(&mut reader) => frame,
                () = ups.closed() => return,
            };
            let Ok(frame) = frame else { return };
            if ups.send(frame).await.is_err() {
                return;
            }
        }
    });
    up
}

async fn delivered(
    shared: &Shared,
    up: &mut mpsc::Receiver<RunUp>,
    invocation: InvocationId,
) -> bool {
    let wait = async {
        loop {
            match up.recv().await {
                Some(RunUp::Delivered) => return Settled::Delivered,
                Some(RunUp::Stop) => shared.seen.lock().unwrap().ups.push(Up::Stop(invocation)),
                Some(RunUp::Order(_)) => return Settled::Unexpected("Order"),
                Some(RunUp::Reattach { .. }) => return Settled::Unexpected("Reattach"),
                Some(RunUp::Control) => return Settled::Unexpected("Control"),
                Some(RunUp::Cut) => shared.seen.lock().unwrap().ups.push(Up::Cut(invocation)),
                None => return Settled::KernelClosed,
            }
        }
    };
    let settled = tokio::time::timeout(WITHIN, wait)
        .await
        .unwrap_or(Settled::TimedOut);
    let mut seen = shared.seen.lock().unwrap();
    if settled == Settled::Delivered {
        seen.ups.push(Up::Delivered(invocation));
    }
    seen.settled.push((invocation, settled));
    settled == Settled::Delivered
}

async fn order(mut stream: AuthenticatedStream, shared: Arc<Shared>) {
    let Ok(first) = read_framed::<RunUp, _>(&mut stream).await else {
        return;
    };
    let workspace = stream.delegated().take();
    match first {
        RunUp::Order(order) => fresh(stream, shared, order, workspace).await,
        RunUp::Reattach { invocation, ticket } => {
            reattach(stream, shared, invocation, ticket).await
        }
        RunUp::Delivered | RunUp::Stop | RunUp::Control | RunUp::Cut => {}
    }
}

async fn fresh(
    mut stream: AuthenticatedStream,
    shared: Arc<Shared>,
    order: RunOrder,
    workspace: Option<OwnedFd>,
) {
    let invocation = order.invocation;
    let relay = expect(&shared, invocation, order.ticket.clone());
    let identity = workspace.map(|fd| {
        let meta = std::fs::File::from(fd).metadata().unwrap();
        (meta.dev(), meta.ino())
    });
    let obligation = order.obligation.clone();
    {
        let mut seen = shared.seen.lock().unwrap();
        seen.orders.push(order);
        seen.workspaces.push(identity);
    }
    let Ok(Ok(mut relay)) = tokio::time::timeout(WITHIN, relay).await else {
        return;
    };
    let Ok(credentials) = maknae_launch_gate::credential_frame::read_credentials(&mut relay).await
    else {
        return;
    };
    let Ok(inputs) = read_framed::<LaunchInputsWire, _>(&mut relay).await else {
        return;
    };
    {
        let mut seen = shared.seen.lock().unwrap();
        seen.credentials.push(credentials);
        seen.stdin.push(inputs.stdin.map(|b| b.0.to_vec()));
    }
    let (refuse, release, output, skip_end, exit, accept_frame) = {
        let script = shared.script.lock().unwrap();
        (
            script.refuse,
            script.release.clone(),
            script.output.clone(),
            script.skip_end,
            script.exit,
            script.accept_frame.clone(),
        )
    };
    if let Some(code) = refuse {
        let _ = write_framed(&mut stream, &RunDown::Refused(code)).await;
        return;
    }
    let accepted = match accept_frame {
        Some(raw) => tokio::io::AsyncWriteExt::write_all(&mut stream, &raw).await,
        None => write_framed(&mut stream, &RunDown::Accepted).await,
    };
    if accepted.is_err() {
        return;
    }
    let (relays, mut replaced) = mpsc::unbounded_channel();
    let live = Arc::new(Live {
        obligation: obligation.clone(),
        relays,
        stop: watch::channel(false).0,
        ended: watch::channel(None).0,
        attending: AtomicUsize::new(0),
        relaying: watch::channel(0).0,
    });
    shared
        .running
        .lock()
        .unwrap()
        .insert(invocation, Arc::clone(&live));
    let mut stopped = live.stop.subscribe();
    let (reader, mut writer) = tokio::io::split(stream);
    let mut up = ups_of(reader);
    let mut release = release;
    let mut attended = true;
    let exit = loop {
        let released = async {
            match release.as_mut() {
                None => (),
                Some(r) => {
                    if r.wait_for(|go| *go).await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            }
        };
        tokio::select! {
            () = released => break exit,
            _ = stopped.wait_for(|s| *s) => break WireExit::Stopped,
            frame = up.recv(), if attended => match frame {
                Some(RunUp::Stop) => {
                    shared.seen.lock().unwrap().ups.push(Up::Stop(invocation));
                    break WireExit::Stopped;
                }
                Some(RunUp::Cut) => {
                    shared.seen.lock().unwrap().ups.push(Up::Cut(invocation));
                    break WireExit::Stopped;
                }
                Some(_) => {}
                None => {
                    shared.seen.lock().unwrap().ups.push(Up::Closed(invocation));
                    attended = false;
                }
            },
        }
    };
    let mut relay = relay;
    let mut relaying = live.relaying.subscribe();
    let _ = tokio::time::timeout(WITHIN, relaying.wait_for(|n| *n == 0)).await;
    while let Ok(newer) = replaced.try_recv() {
        relay = newer;
    }
    if !attended && live.attending.load(Ordering::SeqCst) == 0 {
        shared.running.lock().unwrap().remove(&invocation);
        shared.held.lock().unwrap().insert(
            invocation,
            Held {
                obligation,
                exit,
                output,
            },
        );
        return;
    }
    send_output(&shared, &mut relay, &output, !skip_end).await;
    drop(relay);
    let stop_answer = shared.script.lock().unwrap().stop_answer.clone();
    if let (WireExit::Stopped, Some(mut answer)) = (exit, stop_answer) {
        let _ = answer.wait_for(|go| *go).await;
    }
    live.ended.send_replace(Some(exit));
    shared.running.lock().unwrap().remove(&invocation);
    if !attended {
        return;
    }
    if write_framed(&mut writer, &RunDown::Exit(exit))
        .await
        .is_err()
    {
        return;
    }
    delivered(&shared, &mut up, invocation).await;
}

async fn reattach(
    mut stream: AuthenticatedStream,
    shared: Arc<Shared>,
    invocation: InvocationId,
    ticket: RelayTicket,
) {
    shared.seen.lock().unwrap().reattaches.push(invocation);
    let answer = shared.script.lock().unwrap().reattach_answer.clone();
    if let Some(answer) = answer {
        let _ = write_framed(&mut stream, &answer).await;
        return;
    }
    let live = shared.running.lock().unwrap().get(&invocation).cloned();
    if let Some(live) = live {
        return reattach_running(stream, shared, live, invocation, ticket).await;
    }
    let held = shared
        .held
        .lock()
        .unwrap()
        .get(&invocation)
        .map(|h| (h.obligation.clone(), h.exit, h.output.clone()));
    let Some((obligation, exit, output)) = held else {
        let _ = write_framed(&mut stream, &RunDown::Unknown).await;
        return;
    };
    let reply = RunDown::Held {
        exit,
        step: NotStartedStep::Other,
        obligation,
    };
    let relay = expect(&shared, invocation, ticket);
    if write_framed(&mut stream, &reply).await.is_err() {
        return;
    }
    let (reader, _writer) = tokio::io::split(stream);
    let mut up = ups_of(reader);
    let Ok(Ok(mut relay)) = tokio::time::timeout(WITHIN, relay).await else {
        shared.tickets.lock().unwrap().remove(&invocation);
        let mut seen = shared.seen.lock().unwrap();
        seen.settled.push((invocation, Settled::NoRelay));
        return;
    };
    let held_relay = shared.script.lock().unwrap().held_relay.clone();
    if let Some(mut go) = held_relay {
        let _ = go.wait_for(|go| *go).await;
    }
    send_output(&shared, &mut relay, &output, true).await;
    if delivered(&shared, &mut up, invocation).await {
        shared.held.lock().unwrap().remove(&invocation);
    }
}

async fn reattach_running(
    mut stream: AuthenticatedStream,
    shared: Arc<Shared>,
    live: Arc<Live>,
    invocation: InvocationId,
    ticket: RelayTicket,
) {
    live.attending.fetch_add(1, Ordering::SeqCst);
    let relay = expect(&shared, invocation, ticket);
    let relays = live.relays.clone();
    live.relaying.send_modify(|n| *n += 1);
    let replacing = Arc::clone(&live);
    tokio::spawn(async move {
        if let Ok(Ok(relay)) = tokio::time::timeout(WITHIN, relay).await {
            let _ = relays.send(relay);
        }
        replacing.relaying.send_modify(|n| *n -= 1);
    });
    let running = RunDown::Running {
        obligation: live.obligation.clone(),
    };
    if write_framed(&mut stream, &running).await.is_err() {
        live.attending.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    let (reader, mut writer) = tokio::io::split(stream);
    let mut up = ups_of(reader);
    let mut ended = live.ended.subscribe();
    let exit = loop {
        tokio::select! {
            got = ended.wait_for(Option::is_some) => break got.ok().and_then(|e| *e),
            frame = up.recv() => match frame {
                Some(RunUp::Stop) => {
                    shared.seen.lock().unwrap().ups.push(Up::Stop(invocation));
                    live.stop.send_replace(true);
                }
                Some(RunUp::Cut) => {
                    shared.seen.lock().unwrap().ups.push(Up::Cut(invocation));
                    live.stop.send_replace(true);
                }
                Some(_) => {}
                None => break None,
            },
        }
    };
    live.attending.fetch_sub(1, Ordering::SeqCst);
    if let Some(exit) = exit {
        if write_framed(&mut writer, &RunDown::Exit(exit))
            .await
            .is_ok()
        {
            delivered(&shared, &mut up, invocation).await;
        }
    }
}
