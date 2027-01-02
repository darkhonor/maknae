#![cfg(test)]
#![allow(clippy::disallowed_methods)]

use super::*;
use crate::credential_frame::write_credentials;
use crate::suite::{rig, Rig};
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rcgen;
use maknae_io::credential::LaunchCredentials;
use maknae_io::{AnchorRequired, StrategyPref};
use maknae_proto::WireAttr;
use maknae_vault::agent_enroll::AgentId;
use maknae_vault::test_pki::TestCa;
use maknae_vault::{Audience, ControlTrust, Plane, PlaneConnector, SanRule, ServerIdentity};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use tokio::io::AsyncReadExt;

use maknae_crypto::rustls::pki_types as rustls_der;

pub(super) type Hooks = std::sync::Mutex<
    std::collections::BTreeMap<
        &'static str,
        (
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        ),
    >,
>;

const TD: &str = "d";
const RUNNER: &str = "maknae-tool-run-people";
const WITHIN: Duration = Duration::from_millis(600);
const PULL: &str = "0874abcd0874abcd0874abcd0874abcd0874abcd0874abcd0874abcd08740002";
const IDENT: &str = "5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe5e17e1d0cafe0874";

fn me() -> u32 {
    maknae_io::effective_uid()
}

fn hex(s: &str) -> ProxyIdentityHex {
    ProxyIdentityHex::new(Zeroizing::new(s.to_owned())).unwrap()
}

fn ticket(b: u8) -> RelayTicket {
    RelayTicket::new([b; 32])
}

#[derive(Default)]
struct Script {
    code: i32,
    stdout: Vec<u8>,
    fail: Option<LaunchFailure>,
    hold: bool,
    release: Mutex<Option<oneshot::Receiver<()>>>,
    started: AtomicUsize,
    killed: AtomicBool,
    /// The launch's cut as its kill began.
    killed_by: Mutex<Option<crate::Cut>>,
    /// Runs as the launch exits, before its exit is returned.
    on_exit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    stdin: Mutex<Option<Vec<u8>>>,
}

struct Run {
    script: Arc<Script>,
    release: Option<oneshot::Receiver<()>>,
    cut: crate::CutHandle,
}

impl Started for Run {
    fn wait(&mut self) -> BoxFuture<'_, Result<i32, LaunchFailure>> {
        Box::pin(async move {
            if let Some(release) = self.release.take() {
                let _ = release.await;
            }
            if self.script.hold {
                std::future::pending::<()>().await;
            }
            if let Some(exiting) = self.script.on_exit.lock().unwrap().take() {
                exiting();
            }
            match &self.script.fail {
                Some(f) => Err(f.clone()),
                None => Ok(self.script.code),
            }
        })
    }

    fn output(&mut self) -> ToolOutput {
        ToolOutput {
            stdout: Zeroizing::new(self.script.stdout.clone()),
            stderr: Zeroizing::new(b"sentinel-874-err".to_vec()),
            cut: false,
        }
    }

    fn kill(&mut self) -> BoxFuture<'_, ()> {
        *self.script.killed_by.lock().unwrap() = self.cut.now();
        self.script.killed.store(true, Ordering::SeqCst);
        Box::pin(async {})
    }
}

struct ScriptLaunch(Arc<Script>);

impl Launch for ScriptLaunch {
    fn start<'a>(
        &'a self,
        request: OrderedRequest<'a>,
    ) -> BoxFuture<'a, Result<Box<dyn Started>, LaunchFailure>> {
        assert!(request.credentials.credentials().carries_pull_identity());
        *self.0.stdin.lock().unwrap() = request.inputs.stdin.as_ref().map(|b| b.to_vec());
        self.0.started.fetch_add(1, Ordering::SeqCst);
        let release = self.0.release.lock().unwrap().take();
        let cut = request.admitted.cut.clone();
        Box::pin(async move {
            Ok(Box::new(Run {
                script: Arc::clone(&self.0),
                release,
                cut,
            }) as Box<dyn Started>)
        })
    }
}

struct Fake {
    gate: Arc<Gate>,
    /// The gate of [`other`]'s launches.
    other: Arc<Gate>,
    script: Arc<Script>,
    refuse: Option<LaunchRefusalCode>,
    serves: Serves,
    asked: AtomicUsize,
}

/// A second subject uid, whose launches run on their own gate.
fn other() -> u32 {
    me() + 1
}

impl Orders for Fake {
    fn subject(&self, signed: &WireObligation) -> Result<Subject, LaunchRefusalCode> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if let Some(code) = self.refuse {
            return Err(code);
        }
        let (uid, gate) = match signed_uid(signed) {
            Some(uid) if uid == other() => (uid, &self.other),
            _ => (me(), &self.gate),
        };
        Ok(Subject {
            uid,
            gate: Arc::clone(gate),
            launch: Arc::new(ScriptLaunch(Arc::clone(&self.script))),
        })
    }

    fn serves(&self) -> Serves {
        self.serves.clone()
    }
}

struct Pki {
    int: TestCa,
    trust: Arc<ControlTrust>,
    /// The member's list, which its order listener's trust is checked against.
    crl: Arc<maknae_vault::Crl>,
    member: Arc<ControlTrust>,
}

fn pki() -> Pki {
    maknae_crypto::init().unwrap();
    let root = TestCa::new(PlaneKey::MlDsa87);
    let int = root.intermediate("maknae-int", &rcgen::PKCS_ML_DSA_87);
    let pin = int.pin();
    pki_over(int, &pin)
}

fn pki_over(int: TestCa, pin: &maknae_vault::CaBundle) -> Pki {
    let trust = ControlTrust::from_pin(
        pin,
        maknae_vault::Crl::none(),
        maknae_crypto::Internal::default(),
    )
    .unwrap();
    let crl = maknae_vault::Crl::none();
    let member =
        ControlTrust::from_pin(pin, Arc::clone(&crl), maknae_crypto::Internal::default()).unwrap();
    Pki {
        int,
        trust,
        crl,
        member,
    }
}

struct Options {
    kernel: KernelOnly,
    script: Script,
    refuse: Option<LaunchRefusalCode>,
    relay_uid: Option<Arc<AtomicU32>>,
    within: Duration,
    serves: Serves,
    /// The order listener and the gate are under the rig's CA and share its list, as a
    /// runner's are.
    one_ca: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            kernel: KernelOnly::new(me(), false),
            script: Script {
                code: 3,
                stdout: b"sentinel-874-out".to_vec(),
                ..Script::default()
            },
            refuse: None,
            relay_uid: None,
            within: WITHIN,
            serves: Serves::People,
            one_ca: false,
        }
    }
}

struct H {
    rig: Rig,
    pki: Pki,
    _sockets: tempfile::TempDir,
    _other_state: tempfile::TempDir,
    held_dir: tempfile::TempDir,
    order_path: std::path::PathBuf,
    relay_path: std::path::PathBuf,
    server: Arc<OrderServer>,
    held: Arc<HeldStore>,
    graph: Arc<GraphHold>,
    fake: Arc<Fake>,
    said: Arc<Mutex<Vec<String>>>,
}

fn held_store(dir: &std::path::Path, rig: &Rig) -> Arc<HeldStore> {
    let anchor = maknae_io::open_anchor(
        dir,
        AnchorRequired {
            owner: Some(me()),
            mode_mask: Some(0o077),
        },
        StrategyPref::Auto,
    )
    .unwrap();
    Arc::new(HeldStore::open(anchor, rig.clock(), Arc::new(|_: &str| {})).unwrap())
}

async fn harness(o: Options) -> H {
    let rig = rig();
    let pki = if o.one_ca {
        pki_over(rig.ca().clone(), &rig.pin())
    } else {
        pki()
    };
    let gate = if o.one_ca {
        rig.open_gate_revoking(Arc::clone(&pki.crl))
    } else {
        rig.open_gate()
    };
    let sockets = tempfile::tempdir_in("/tmp").unwrap();
    let held_dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let held = held_store(held_dir.path(), &rig);
    let order_path = sockets.path().join("order.sock");
    let relay_path = sockets.path().join("relay.sock");
    let other_state = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let other_gate = Gate::open(
        other_state.path(),
        rig.trust(),
        rig.trust_domain(),
        other(),
        rig.clock(),
    )
    .unwrap();
    let fake = Arc::new(Fake {
        gate: Arc::new(gate.unwrap()),
        other: Arc::new(other_gate),
        script: Arc::new(o.script),
        refuse: o.refuse,
        serves: o.serves,
        asked: AtomicUsize::new(0),
    });
    let said: Arc<Mutex<Vec<String>>> = Arc::default();
    let journal = Arc::clone(&said);
    let peer = match o.relay_uid {
        None => relay_peer(),
        Some(uid) => Arc::new(move |_: &UnixStream| {
            Ok((
                PeerCreds {
                    uid: uid.load(Ordering::SeqCst),
                    gid: None,
                    pid: None,
                },
                None,
            ))
        }) as RelayPeer,
    };
    let graph = GraphHold::new(Arc::clone(&pki.member), TD, RUNNER);
    let server = OrderServer::new(
        Arc::clone(&fake) as Arc<dyn Orders>,
        (o.kernel, Arc::clone(&pki.crl), Arc::clone(&graph)),
        Arc::clone(&held),
        Arc::new(RamLocks::process().clone()),
        Arc::new(move |line: &str| journal.lock().unwrap().push(line.to_owned())),
        peer,
        o.within,
    );
    let (chain, key) = pki.int.leaf_der(
        &Plane::Runner(Audience::People).uri_san(TD),
        &rcgen::PKCS_ML_DSA_87,
    );
    let fd = OwnedFd::from(std::os::unix::net::UnixListener::bind(&order_path).unwrap());
    let listener = PlaneListener::control_from_inherited(
        fd,
        ServerIdentity::from_leaf_for_test(chain, key),
        Arc::clone(&pki.member),
        SanRule::for_plane(Plane::Kernel, TD),
    )
    .unwrap();
    tokio::spawn(Arc::clone(&server).serve_orders(listener));
    let relays = UnixListener::bind(&relay_path).unwrap();
    tokio::spawn(Arc::clone(&server).serve_relays(relays));
    H {
        rig,
        pki,
        _sockets: sockets,
        _other_state: other_state,
        held_dir,
        order_path,
        relay_path,
        server,
        held,
        graph,
        fake,
        said,
    }
}

struct Launched {
    order: AuthenticatedStream,
    relay: UnixStream,
    reply: RunDown,
}

impl H {
    async fn dial_as(&self, san: &str) -> Result<AuthenticatedStream, maknae_vault::VaultError> {
        self.dial_with(self.pki.int.leaf_der(san, &rcgen::PKCS_ML_DSA_87))
            .await
    }

    async fn dial_with(
        &self,
        (chain, key): (Vec<rustls_der::CertificateDer<'static>>, Vec<u8>),
    ) -> Result<AuthenticatedStream, maknae_vault::VaultError> {
        PlaneConnector::connect_control_as_for_test(
            &self.order_path,
            chain,
            key,
            &self.pki.trust,
            SanRule::for_plane(Plane::Runner(Audience::People), TD),
        )
        .await
    }

    async fn kernel(&self) -> AuthenticatedStream {
        self.dial_as(&Plane::Kernel.uri_san(TD)).await.unwrap()
    }

    fn proxied(&self, id: u8) -> WireObligation {
        let mut ob = self.rig.unsigned(id, None);
        ob.params
            .insert("network.via".into(), WireAttr::Str("maknae-proxy".into()));
        self.rig.sign(ob)
    }

    fn run_order(ob: WireObligation, ticket: RelayTicket, proxy: bool) -> RunUp {
        let scope = WorkScope {
            uid: me(),
            agent: None,
            task: None,
            since: 0,
        };
        Self::scoped_order(ob, ticket, proxy, scope)
    }

    fn scoped_order(
        ob: WireObligation,
        ticket: RelayTicket,
        proxy: bool,
        scope: WorkScope,
    ) -> RunUp {
        RunUp::Order(RunOrder {
            invocation: invocation_of(&ob).unwrap(),
            obligation: ob,
            pull: Some(hex(PULL)),
            proxy: proxy.then(|| hex(IDENT)),
            ticket,
            scope,
        })
    }

    async fn send_order(
        &self,
        ob: &WireObligation,
        ticket: RelayTicket,
        workspace: Option<OwnedFd>,
    ) -> AuthenticatedStream {
        let mut k = self.kernel().await;
        if let Some(fd) = workspace {
            k.armer().unwrap().arm(fd);
        }
        let proxied =
            matches!(ob.params.get("network.via"), Some(WireAttr::Str(v)) if v == "maknae-proxy");
        let _ = write_framed(&mut k, &Self::run_order(ob.clone(), ticket, proxied)).await;
        k
    }

    async fn attach(&self, invocation: InvocationId, ticket: RelayTicket) -> UnixStream {
        let mut relay = UnixStream::connect(&self.relay_path).await.unwrap();
        write_framed(&mut relay, &RelayAttach { invocation, ticket })
            .await
            .unwrap();
        relay
    }

    async fn deliver(relay: &mut UnixStream, credentials: &LaunchCredentials) {
        write_credentials(relay, credentials).await.unwrap();
        write_framed(relay, &LaunchInputsWire::default())
            .await
            .unwrap();
    }

    async fn launch_with(
        &self,
        ob: &WireObligation,
        credentials: LaunchCredentials,
        workspace: Option<OwnedFd>,
    ) -> Launched {
        let id = invocation_of(ob).unwrap();
        let mut order = self.send_order(ob, ticket(1), workspace).await;
        let mut relay = self.attach(id, ticket(1)).await;
        Self::deliver(&mut relay, &credentials).await;
        let reply = reply(&mut order).await;
        Launched {
            order,
            relay,
            reply,
        }
    }

    async fn launch(&self, ob: &WireObligation) -> Launched {
        let id = invocation_of(ob).unwrap();
        self.launch_with(ob, LaunchCredentials::new(id.0), None)
            .await
    }

    fn released(&self) -> oneshot::Sender<()> {
        let (tx, rx) = oneshot::channel();
        *self.fake.script.release.lock().unwrap() = Some(rx);
        tx
    }

    async fn until(&self, what: impl Fn(&H) -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !what(self) {
            assert!(tokio::time::Instant::now() < deadline, "never came to pass");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    fn said(&self) -> Vec<String> {
        self.said.lock().unwrap().clone()
    }

    fn on_disk(&self) -> usize {
        std::fs::read_dir(self.held_dir.path()).unwrap().count()
    }

    async fn reattach(&self, invocation: InvocationId, ticket: RelayTicket) -> AuthenticatedStream {
        let mut k = self.kernel().await;
        write_framed(&mut k, &RunUp::Reattach { invocation, ticket })
            .await
            .unwrap();
        k
    }
}

async fn reached(at: oneshot::Receiver<()>) {
    tokio::time::timeout(Duration::from_secs(5), at)
        .await
        .expect("the point is reached in time")
        .unwrap();
}

async fn reply(order: &mut AuthenticatedStream) -> RunDown {
    tokio::time::timeout(Duration::from_secs(5), read_framed::<RunDown, _>(order))
        .await
        .expect("an answer in time")
        .expect("a reply frame")
}

async fn closed<R: AsyncRead + Unpin>(r: &mut R) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), r.read(&mut byte)).await,
        Ok(Ok(0) | Err(_))
    )
}

/// The output frames until `End`, joined per stream, and the cut.
async fn output_of(relay: &mut UnixStream) -> (Vec<u8>, Vec<u8>, bool) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    loop {
        let frame =
            tokio::time::timeout(Duration::from_secs(5), read_framed::<RunOutput, _>(relay))
                .await
                .expect("output in time")
                .expect("an output frame");
        match frame {
            RunOutput::Chunk {
                stream: OutputStream::Stdout,
                bytes,
            } => out.extend_from_slice(&bytes.0),
            RunOutput::Chunk {
                stream: OutputStream::Stderr,
                bytes,
            } => err.extend_from_slice(&bytes.0),
            RunOutput::Diagnostic(text) => err.extend_from_slice(text.as_str().as_bytes()),
            RunOutput::End { cut } => return (out, err, cut),
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn basic(identity: &str) -> Vec<u8> {
    let plain = format!("maknae:{identity}");
    base64_of(plain.as_bytes()).into_bytes()
}

fn base64_of(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ABC[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[tokio::test]
async fn a_granted_order_is_accepted_and_its_output_and_exit_come_back() {
    let h = harness(Options::default()).await;
    let ob = h.rig.signed(1, None);
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    let (out, err, cut) = output_of(&mut l.relay).await;
    assert_eq!(
        (out.as_slice(), err.as_slice(), cut),
        (&b"sentinel-874-out"[..], &b"sentinel-874-err"[..], false)
    );
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Code(3)));
    assert_eq!(h.fake.asked.load(Ordering::SeqCst), 1);
    assert_eq!(h.fake.script.started.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn the_runner_admits_only_the_kernel() {
    let h = harness(Options::default()).await;
    let hobi = AgentId::parse("hobi").unwrap();
    for san in [
        maknae_vault::agent_uri_san(TD, &hobi),
        maknae_vault::helper_uri_san(TD, &hobi),
        Plane::Runner(Audience::Agents).uri_san(TD),
        Plane::Egress.uri_san(TD),
    ] {
        match h.dial_as(&san).await {
            Err(_) => {}
            Ok(mut stream) => {
                let _ = write_framed(&mut stream, &RunUp::Stop).await;
                assert!(closed(&mut stream).await, "{san} was served");
            }
        }
    }
    let latest = format!("order connections refused from uid {}; the latest: ", me());
    h.until(|h| {
        h.said()
            .iter()
            .any(|l| l.starts_with(&format!("4 {latest}")))
    })
    .await;
    let counted: Vec<String> = h
        .said()
        .iter()
        .filter_map(|l| count_of(l, &latest))
        .collect();
    assert_eq!(counted, ["1", "2", "4"]);
    assert_eq!(h.fake.asked.load(Ordering::SeqCst), 0);

    let h = harness(Options {
        kernel: KernelOnly::new(me(), true),
        ..Options::default()
    })
    .await;
    let ob = h.rig.signed(2, None);
    let mut order = h.send_order(&ob, ticket(1), None).await;
    assert!(closed(&mut order).await);
    assert_eq!(h.fake.asked.load(Ordering::SeqCst), 0);
    assert!(h.said().iter().any(|l| l.contains("NotTheKernel")));

    let h = harness(Options {
        kernel: KernelOnly::new(me() + 1, false),
        ..Options::default()
    })
    .await;
    assert!(
        h.dial_as(&Plane::Kernel.uri_san(TD)).await.is_err(),
        "a peer at another uid is refused before its handshake"
    );
    assert_eq!(h.fake.asked.load(Ordering::SeqCst), 0);
    assert!(h.said().iter().any(|l| l.contains("NotTheKernel")));
}

#[tokio::test]
async fn one_uids_refusals_never_hide_anothers_first() {
    let uid = Arc::new(AtomicU32::new(me() + 1));
    let h = harness(Options {
        relay_uid: Some(Arc::clone(&uid)),
        ..Options::default()
    })
    .await;
    let id = InvocationId([0x44; 16]);
    for _ in 0..5 {
        let mut relay = h.attach(id, ticket(1)).await;
        assert!(closed(&mut relay).await);
    }
    uid.store(me() + 2, Ordering::SeqCst);
    let mut relay = h.attach(id, ticket(1)).await;
    assert!(closed(&mut relay).await);
    let first = format!(
        "1 relay connections refused from uid {}; the latest: NotTheKernel",
        me() + 2
    );
    h.until(|h| h.said().contains(&first)).await;
}

/// The count a throttled refusal line leads with, when the rest of it starts with `latest`.
fn count_of(line: &str, latest: &str) -> Option<String> {
    let (n, rest) = line.split_once(' ')?;
    rest.starts_with(latest).then(|| n.to_string())
}

#[tokio::test]
async fn a_relay_attach_with_a_wrong_ticket_is_refused() {
    let h = harness(Options::default()).await;
    let ob = h.rig.signed(3, None);
    let id = invocation_of(&ob).unwrap();
    let mut order = h.send_order(&ob, ticket(1), None).await;
    let mut wrong = h.attach(id, ticket(2)).await;
    assert!(closed(&mut wrong).await);
    let mut relay = h.attach(id, ticket(1)).await;
    H::deliver(&mut relay, &LaunchCredentials::new(id.0)).await;
    assert_eq!(reply(&mut order).await, RunDown::Accepted);
    let mut elsewhere = h.attach(InvocationId([0x33; 16]), ticket(1)).await;
    assert!(closed(&mut elsewhere).await);

    let h = harness(Options {
        relay_uid: Some(Arc::new(AtomicU32::new(me() + 1))),
        ..Options::default()
    })
    .await;
    let ob = h.rig.signed(4, None);
    let id = invocation_of(&ob).unwrap();
    let mut order = h.send_order(&ob, ticket(1), None).await;
    let mut relay = h.attach(id, ticket(1)).await;
    assert!(closed(&mut relay).await);
    assert_eq!(
        reply(&mut order).await,
        RunDown::Refused(LaunchRefusalCode::Frame)
    );
    assert_eq!(h.fake.script.started.load(Ordering::SeqCst), 0);
    for _ in 0..3 {
        let mut relay = h.attach(id, ticket(1)).await;
        assert!(closed(&mut relay).await);
    }
    let latest = format!(
        "relay connections refused from uid {}; the latest: NotTheKernel",
        me() + 1
    );
    h.until(|h| h.said().iter().any(|l| *l == format!("4 {latest}")))
        .await;
    let counted: Vec<String> = h
        .said()
        .iter()
        .filter_map(|l| count_of(l, &latest))
        .collect();
    assert_eq!(counted, ["1", "2", "4"]);
}

#[tokio::test]
async fn a_relay_ticket_is_single_use() {
    let h = harness(Options::default()).await;
    let ob = h.rig.signed(5, None);
    let id = invocation_of(&ob).unwrap();
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    let mut again = h.attach(id, ticket(1)).await;
    assert!(closed(&mut again).await);
    output_of(&mut l.relay).await;
}

#[tokio::test]
async fn an_attach_that_comes_before_its_order_waits_for_its_ticket() {
    let h = harness(Options::default()).await;
    let ob = h.rig.signed(6, None);
    let id = invocation_of(&ob).unwrap();
    let mut relay = h.attach(id, ticket(1)).await;
    tokio::time::sleep(WITHIN / 3).await;
    let mut order = h.send_order(&ob, ticket(1), None).await;
    H::deliver(&mut relay, &LaunchCredentials::new(id.0)).await;
    assert_eq!(reply(&mut order).await, RunDown::Accepted);
}

#[tokio::test]
async fn relayed_credentials_carrying_an_identity_are_refused() {
    let h = harness(Options::default()).await;
    for (id, proxy) in [(7u8, false), (8, true)] {
        let ob = h.rig.signed(id, None);
        let inv = invocation_of(&ob).unwrap();
        let mut carried = LaunchCredentials::new(inv.0);
        let bearer = identity(&hex(PULL)).unwrap();
        match proxy {
            true => bearer.deliver_as_proxy_identity(&mut carried),
            false => bearer.deliver_as_pull_identity(&mut carried),
        }
        let l = h.launch_with(&ob, carried, None).await;
        assert_eq!(l.reply, RunDown::Refused(LaunchRefusalCode::Credentials));
    }
    assert_eq!(h.fake.script.started.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_subject_the_member_refuses_is_answered_with_its_code_before_any_relay() {
    let h = harness(Options {
        refuse: Some(LaunchRefusalCode::NotMine),
        ..Options::default()
    })
    .await;
    let ob = h.rig.signed(9, None);
    let mut order = h.send_order(&ob, ticket(1), None).await;
    assert_eq!(
        reply(&mut order).await,
        RunDown::Refused(LaunchRefusalCode::NotMine)
    );
    let mut relay = h.attach(invocation_of(&ob).unwrap(), ticket(1)).await;
    assert!(closed(&mut relay).await);
    assert!(
        h.said().iter().any(|l| l.contains("no such ticket")),
        "{:?}",
        h.said()
    );
}

#[tokio::test]
async fn an_order_whose_invocation_is_not_its_obligations_is_refused() {
    let h = harness(Options::default()).await;
    let ob = h.rig.signed(10, None);
    let mut k = h.kernel().await;
    let mut order = H::run_order(ob, ticket(1), false);
    if let RunUp::Order(o) = &mut order {
        o.invocation = InvocationId([0x44; 16]);
    }
    write_framed(&mut k, &order).await.unwrap();
    assert_eq!(
        reply(&mut k).await,
        RunDown::Refused(LaunchRefusalCode::Frame)
    );
    assert_eq!(h.fake.asked.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_non_directory_or_mismatched_workspace_is_refused() {
    let h = harness(Options::default()).await;
    let dir = h.rig.work_dir("ws");
    let other = h.rig.work_dir("other");
    let file = h.rig.state_dir().join("file");
    std::fs::write(&file, b"x").unwrap();
    let given: [(u8, OwnedFd); 2] = [
        (11, OwnedFd::from(std::fs::File::open(&file).unwrap())),
        (
            12,
            maknae_io::open_directory_for_delegation(&other).unwrap(),
        ),
    ];
    for (n, fd) in given {
        let ob = h.rig.mounting(n, &dir);
        let inv = invocation_of(&ob).unwrap();
        let l = h
            .launch_with(&ob, LaunchCredentials::new(inv.0), Some(fd))
            .await;
        assert_eq!(
            l.reply,
            RunDown::Refused(LaunchRefusalCode::WorkspaceMismatch),
            "{n}"
        );
    }
    let ob = h.rig.mounting(13, &dir);
    let inv = invocation_of(&ob).unwrap();
    let l = h
        .launch_with(&ob, LaunchCredentials::new(inv.0), None)
        .await;
    assert_eq!(
        l.reply,
        RunDown::Refused(LaunchRefusalCode::WorkspaceMismatch)
    );
    let ob = h.rig.signed(14, None);
    let mut order = h
        .send_order(
            &ob,
            ticket(1),
            Some(maknae_io::open_directory_for_delegation(&dir).unwrap()),
        )
        .await;
    assert_eq!(
        reply(&mut order).await,
        RunDown::Refused(LaunchRefusalCode::WorkspaceMismatch)
    );
    assert_eq!(h.fake.script.started.load(Ordering::SeqCst), 0);
    let ob = h.rig.mounting(15, &dir);
    let inv = invocation_of(&ob).unwrap();
    let fd = maknae_io::open_directory_for_delegation(&dir).unwrap();
    let l = h
        .launch_with(&ob, LaunchCredentials::new(inv.0), Some(fd))
        .await;
    assert_eq!(l.reply, RunDown::Accepted);
}

const TOKEN: &[u8] = b"sentinel-874-relayed-token";

fn credentialed(h: &H, id: u8) -> (WireObligation, LaunchCredentials) {
    let mut ob = h.rig.unsigned(id, None);
    ob.params
        .insert("network.via".into(), WireAttr::Str("maknae-proxy".into()));
    ob.params.insert(
        "credential.delivery".into(),
        WireAttr::Set(vec![format!(
            "{}GH_TOKEN",
            maknae_config::DELIVERY_ENV_PREFIX
        )]),
    );
    let ob = h.rig.sign(ob);
    let mut credentials = LaunchCredentials::new(invocation_of(&ob).unwrap().0);
    MaknaeSecretBytes::new(Zeroizing::new(TOKEN.to_vec()))
        .unwrap()
        .into_delivered()
        .deliver_to(
            &mut credentials,
            maknae_io::credential::CredentialSlot::env_var("GH_TOKEN").unwrap(),
        )
        .unwrap();
    (ob, credentials)
}

#[tokio::test]
async fn a_tool_that_echoes_a_relayed_credential_or_its_proxy_identity_has_them_screened() {
    let printed = [
        format!("HTTPS_PROXY=http://maknae:{IDENT}@127.0.0.1:3128\n").into_bytes(),
        b"Proxy-Authorization: Basic ".to_vec(),
        basic(IDENT),
        b"\nGH_TOKEN=".to_vec(),
        TOKEN.to_vec(),
        b"\nsentinel-874-kept\n".to_vec(),
    ]
    .concat();
    let h = harness(Options {
        script: Script {
            code: 0,
            stdout: printed,
            ..Script::default()
        },
        ..Options::default()
    })
    .await;
    let screened = |out: &[u8]| {
        assert!(contains(out, b"sentinel-874-kept"));
        assert!(!contains(out, IDENT.as_bytes()));
        assert!(!contains(out, &basic(IDENT)));
        assert!(!contains(out, TOKEN));
    };
    let (ob, credentials) = credentialed(&h, 16);
    let mut l = h.launch_with(&ob, credentials, None).await;
    assert_eq!(l.reply, RunDown::Accepted);
    let (out, _, _) = output_of(&mut l.relay).await;
    screened(&out);

    let (ob, credentials) = credentialed(&h, 17);
    let inv = invocation_of(&ob).unwrap();
    let l = h.launch_with(&ob, credentials, None).await;
    assert_eq!(l.reply, RunDown::Accepted);
    drop(l);
    h.until(|h| h.held.held().contains(&inv)).await;
    screened(&h.held.get(inv).unwrap().output.stdout);
    let on_disk: Vec<u8> = std::fs::read_dir(h.held_dir.path())
        .unwrap()
        .flat_map(|e| std::fs::read(e.unwrap().path()).unwrap())
        .collect();
    assert!(!contains(&on_disk, TOKEN) && !contains(&on_disk, IDENT.as_bytes()));
}

#[tokio::test]
async fn a_normally_delivered_launch_never_touches_the_disk() {
    let h = harness(Options::default()).await;
    let ob = h.rig.signed(40, None);
    let inv = invocation_of(&ob).unwrap();
    let mut l = h.launch(&ob).await;
    output_of(&mut l.relay).await;
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Code(3)));
    assert_eq!(h.on_disk(), 0, "nothing is written before Delivered");
    write_framed(&mut l.order, &RunUp::Delivered).await.unwrap();
    h.until(|h| h.server.running_ids().is_empty()).await;
    assert_eq!(h.on_disk(), 0);
    assert!(h.held.held().is_empty());
    let mut k = h.reattach(inv, ticket(2)).await;
    assert_eq!(reply(&mut k).await, RunDown::Unknown);
}

#[tokio::test]
async fn output_whose_relay_fails_is_held_while_the_kernel_still_attends() {
    let h = harness(Options::default()).await;
    let release = h.released();
    let ob = h.rig.signed(41, None);
    let inv = invocation_of(&ob).unwrap();
    let Launched {
        mut order,
        relay,
        reply: accepted,
    } = h.launch(&ob).await;
    assert_eq!(accepted, RunDown::Accepted);
    drop(relay);
    release.send(()).unwrap();
    assert_eq!(reply(&mut order).await, RunDown::Exit(WireExit::Code(3)));
    h.until(|h| h.held.held().contains(&inv)).await;
    write_framed(&mut order, &RunUp::Delivered).await.unwrap();
    h.until(|h| h.held.held().is_empty()).await;
    assert_eq!(h.on_disk(), 0);
}

#[tokio::test]
async fn a_launch_cut_by_its_deadline_is_held_as_stopped() {
    let h = harness(Options::default()).await;
    let _release = h.released();
    let ob = h.rig.signed(42, None);
    let inv = invocation_of(&ob).unwrap();
    drop(h.launch(&ob).await);
    h.until(|h| h.fake.script.started.load(Ordering::SeqCst) == 1)
        .await;
    h.rig.advance(crate::suite::MINUTE + 1);
    h.fake.gate.tick();
    h.until(|h| h.held.held().contains(&inv)).await;
    assert!(h.fake.script.killed.load(Ordering::SeqCst));
    let mut k = h.reattach(inv, ticket(7)).await;
    assert_eq!(
        reply(&mut k).await,
        RunDown::Held {
            exit: WireExit::Stopped,
            step: NotStartedStep::Other,
            obligation: ob,
        }
    );
    let mut relay = h.attach(inv, ticket(7)).await;
    let (out, _, _) = output_of(&mut relay).await;
    assert!(out.is_empty());
}

#[tokio::test]
async fn a_held_launch_that_did_not_start_keeps_its_step_and_screened_diagnostic() {
    let h = harness(Options {
        script: Script {
            fail: Some(LaunchFailure::NotStarted {
                code: LaunchRefusalCode::Runtime,
                step: NotStartedStep::Runtime(maknae_proto::component::RuntimeStep::Create),
                said: ReportText::scrub(format!("Error: sentinel-874 {IDENT}").as_bytes()),
            }),
            ..Script::default()
        },
        ..Options::default()
    })
    .await;
    let ob = h.proxied(43);
    let inv = invocation_of(&ob).unwrap();
    drop(h.launch(&ob).await);
    h.until(|h| h.held.held().contains(&inv)).await;
    let mut k = h.reattach(inv, ticket(8)).await;
    assert_eq!(
        reply(&mut k).await,
        RunDown::Held {
            exit: WireExit::NotStarted {
                code: LaunchRefusalCode::Runtime
            },
            step: NotStartedStep::Runtime(maknae_proto::component::RuntimeStep::Create),
            obligation: ob,
        }
    );
    let mut relay = h.attach(inv, ticket(8)).await;
    let (_, said, _) = output_of(&mut relay).await;
    assert!(contains(&said, b"sentinel-874"));
    assert!(!contains(&said, IDENT.as_bytes()));
}

#[tokio::test]
async fn a_second_order_or_reattach_on_a_live_connection_is_refused_and_closes_it() {
    let h = harness(Options::default()).await;
    let _release = h.released();
    let ob = h.rig.signed(44, None);
    let inv = invocation_of(&ob).unwrap();
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    write_framed(&mut l.order, &H::run_order(ob.clone(), ticket(2), false))
        .await
        .unwrap();
    assert_eq!(
        reply(&mut l.order).await,
        RunDown::Refused(LaunchRefusalCode::Frame)
    );
    assert!(closed(&mut l.order).await);

    let mut k = h.reattach(inv, ticket(3)).await;
    assert_eq!(reply(&mut k).await, RunDown::Running { obligation: ob });
    write_framed(
        &mut k,
        &RunUp::Reattach {
            invocation: inv,
            ticket: ticket(4),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        reply(&mut k).await,
        RunDown::Refused(LaunchRefusalCode::Frame)
    );
    assert!(closed(&mut k).await);
    assert_eq!(h.server.running_ids(), [inv], "the launch runs on");
}

#[tokio::test]
async fn a_standing_session_frame_on_a_live_connection_is_refused_and_closes_it() {
    let h = harness(Options::default()).await;
    let release = h.released();
    let ob = h.rig.signed(45, None);
    let inv = invocation_of(&ob).unwrap();
    let mut running = h.launch(&ob).await;
    assert_eq!(running.reply, RunDown::Accepted);
    write_framed(&mut running.order, &RunUp::Control)
        .await
        .unwrap();
    assert_eq!(
        reply(&mut running.order).await,
        RunDown::Refused(LaunchRefusalCode::Frame)
    );
    assert!(closed(&mut running.order).await);
    assert_eq!(h.server.running_ids(), [inv], "the launch runs on");

    release.send(()).unwrap();
    let ob = h.rig.signed(46, None);
    let mut ended = h.launch(&ob).await;
    output_of(&mut ended.relay).await;
    assert_eq!(
        reply(&mut ended.order).await,
        RunDown::Exit(WireExit::Code(3))
    );
    write_framed(&mut ended.order, &RunUp::Control)
        .await
        .unwrap();
    assert_eq!(
        reply(&mut ended.order).await,
        RunDown::Refused(LaunchRefusalCode::Frame)
    );
    assert!(closed(&mut ended.order).await);
}

#[tokio::test]
async fn a_launch_that_did_not_start_says_where_on_the_order_and_why_on_the_relay() {
    let h = harness(Options {
        script: Script {
            fail: Some(LaunchFailure::NotStarted {
                code: LaunchRefusalCode::Runtime,
                step: NotStartedStep::Runtime(maknae_proto::component::RuntimeStep::Create),
                said: ReportText::scrub(format!("Error: sentinel-874 {IDENT}").as_bytes()),
            }),
            ..Script::default()
        },
        ..Options::default()
    })
    .await;
    let ob = h.proxied(18);
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    let (out, said, _) = output_of(&mut l.relay).await;
    assert!(out.is_empty());
    assert!(contains(&said, b"sentinel-874"));
    assert!(!contains(&said, IDENT.as_bytes()));
    assert_eq!(
        reply(&mut l.order).await,
        RunDown::NotStarted {
            code: LaunchRefusalCode::Runtime,
            step: NotStartedStep::Runtime(maknae_proto::component::RuntimeStep::Create),
        }
    );
}

#[tokio::test]
async fn undelivered_output_is_held_and_delivered_output_is_not() {
    let h = harness(Options::default()).await;
    let ob = h.rig.signed(19, None);
    let inv = invocation_of(&ob).unwrap();
    let mut l = h.launch(&ob).await;
    output_of(&mut l.relay).await;
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Code(3)));
    write_framed(&mut l.order, &RunUp::Delivered).await.unwrap();
    h.until(|h| !h.held.held().contains(&inv)).await;

    let ob = h.rig.signed(20, None);
    let kept = invocation_of(&ob).unwrap();
    let mut l = h.launch(&ob).await;
    output_of(&mut l.relay).await;
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Code(3)));
    drop(l);
    tokio::time::sleep(WITHIN * 2).await;
    assert_eq!(h.held.held(), [kept]);
    let held = h.held.get(kept).unwrap();
    assert_eq!(held.exit, WireExit::Code(3));
    assert_eq!(held.obligation, ob);
    assert_eq!(held.uid, me());
    assert!(!h.said().iter().any(|l| l.contains("could not be held")));
}

#[tokio::test]
async fn a_stopped_launch_is_not_held() {
    let h = harness(Options::default()).await;
    let _release = h.released();
    let ob = h.rig.signed(21, None);
    let inv = invocation_of(&ob).unwrap();
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    h.until(|h| h.server.running_ids().contains(&inv)).await;
    write_framed(&mut l.order, &RunUp::Stop).await.unwrap();
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Stopped));
    let (out, _, _) = output_of(&mut l.relay).await;
    assert!(out.is_empty());
    assert!(h.fake.script.killed.load(Ordering::SeqCst));
    drop(l);
    tokio::time::sleep(WITHIN * 2).await;
    assert!(h.held.held().is_empty());
}

#[tokio::test]
async fn the_kernels_cut_ends_the_launch_at_once_and_keeps_its_output() {
    let h = harness(Options::default()).await;
    let _release = h.released();
    let ob = h.rig.signed(23, None);
    let inv = invocation_of(&ob).unwrap();
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    h.until(|h| h.server.running_ids().contains(&inv)).await;
    write_framed(&mut l.order, &RunUp::Cut).await.unwrap();
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Stopped));
    assert_eq!(
        *h.fake.script.killed_by.lock().unwrap(),
        Some(crate::Cut::Isolated)
    );
}

#[tokio::test]
async fn an_ordinary_stop_ends_the_launch_with_its_grace() {
    let h = harness(Options::default()).await;
    let _release = h.released();
    let ob = h.rig.signed(24, None);
    let inv = invocation_of(&ob).unwrap();
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    h.until(|h| h.server.running_ids().contains(&inv)).await;
    write_framed(&mut l.order, &RunUp::Stop).await.unwrap();
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Stopped));
    assert_eq!(
        *h.fake.script.killed_by.lock().unwrap(),
        Some(crate::Cut::Stopped)
    );
}

#[tokio::test]
async fn a_bare_close_leaves_the_launch_running_and_stop_stops_it() {
    let h = harness(Options::default()).await;
    let _release = h.released();
    let ob = h.rig.signed(22, None);
    let inv = invocation_of(&ob).unwrap();
    let l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    drop(l);
    tokio::time::sleep(WITHIN * 2).await;
    assert_eq!(h.server.running_ids(), [inv]);
    assert!(!h.fake.script.killed.load(Ordering::SeqCst));

    let mut k = h.kernel().await;
    write_framed(
        &mut k,
        &RunUp::Reattach {
            invocation: inv,
            ticket: ticket(9),
        },
    )
    .await
    .unwrap();
    assert_eq!(reply(&mut k).await, RunDown::Running { obligation: ob });
    let mut relay = h.attach(inv, ticket(9)).await;
    write_framed(&mut k, &RunUp::Stop).await.unwrap();
    assert_eq!(reply(&mut k).await, RunDown::Exit(WireExit::Stopped));
    assert!(h.fake.script.killed.load(Ordering::SeqCst));
    output_of(&mut relay).await;
    drop(k);
    h.until(|h| h.server.running_ids().is_empty()).await;
    assert!(h.held.held().is_empty(), "an explicit Stop is not held");
}

#[tokio::test]
async fn a_bare_closed_launch_keeps_its_place_and_the_next_past_the_cap_is_busy() {
    let h = harness(Options {
        script: Script {
            hold: true,
            ..Script::default()
        },
        ..Options::default()
    })
    .await;
    let cap = crate::MAX_CONCURRENT_LAUNCHES as u8;
    for id in 1..=cap {
        let l = h.launch(&h.rig.signed(id, None)).await;
        assert_eq!(l.reply, RunDown::Accepted, "{id}");
        drop(l);
    }
    tokio::time::sleep(WITHIN * 2).await;
    assert_eq!(h.server.running_ids().len(), usize::from(cap));
    let next = h.rig.signed(cap + 1, None);
    let refused = h.launch(&next).await;
    assert_eq!(refused.reply, RunDown::Refused(LaunchRefusalCode::Busy));
    let mut k = h.reattach(InvocationId([1; 16]), ticket(9)).await;
    assert!(matches!(reply(&mut k).await, RunDown::Running { .. }));
    let mut relay = h.attach(InvocationId([1; 16]), ticket(9)).await;
    write_framed(&mut k, &RunUp::Stop).await.unwrap();
    assert_eq!(reply(&mut k).await, RunDown::Exit(WireExit::Stopped));
    output_of(&mut relay).await;
    h.until(|h| h.server.running_ids().len() < usize::from(cap))
        .await;
    let again = h.rig.signed(cap + 2, None);
    assert_eq!(h.launch(&again).await.reply, RunDown::Accepted);
}

#[tokio::test]
async fn an_order_is_accepted_while_the_held_store_is_swept() {
    let h = harness(Options::default()).await;
    let (at, go) = h.server.hook("expire");
    reached(at).await;
    let ob = h.rig.signed(31, None);
    let l = tokio::time::timeout(Duration::from_secs(5), h.launch(&ob))
        .await
        .expect("an order is served while the sweep runs");
    assert_eq!(l.reply, RunDown::Accepted);
    let _ = go.send(());
}

#[tokio::test]
async fn reattach_answers_running_held_or_unknown_with_the_signed_obligation() {
    let h = harness(Options::default()).await;
    let release = h.released();
    let ob = h.rig.signed(23, None);
    let inv = invocation_of(&ob).unwrap();
    drop(h.launch(&ob).await);
    h.until(|h| h.server.running_ids().contains(&inv)).await;

    let mut k = h.kernel().await;
    write_framed(
        &mut k,
        &RunUp::Reattach {
            invocation: inv,
            ticket: ticket(7),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        reply(&mut k).await,
        RunDown::Running {
            obligation: ob.clone()
        }
    );
    let mut relay = h.attach(inv, ticket(7)).await;
    release.send(()).unwrap();
    let (out, _, _) = output_of(&mut relay).await;
    assert_eq!(out, b"sentinel-874-out");
    assert_eq!(reply(&mut k).await, RunDown::Exit(WireExit::Code(3)));
    write_framed(&mut k, &RunUp::Delivered).await.unwrap();
    h.until(|h| h.held.held().is_empty()).await;

    let ob = h.rig.signed(24, None);
    let inv = invocation_of(&ob).unwrap();
    drop(h.launch(&ob).await);
    h.until(|h| h.held.held().contains(&inv)).await;
    let mut k = h.kernel().await;
    write_framed(
        &mut k,
        &RunUp::Reattach {
            invocation: inv,
            ticket: ticket(8),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        reply(&mut k).await,
        RunDown::Held {
            exit: WireExit::Code(3),
            step: NotStartedStep::Other,
            obligation: ob
        }
    );
    let mut relay = h.attach(inv, ticket(8)).await;
    let (out, err, cut) = output_of(&mut relay).await;
    assert_eq!(
        (out.as_slice(), err.as_slice(), cut),
        (&b"sentinel-874-out"[..], &b"sentinel-874-err"[..], false)
    );
    assert!(h.held.held().contains(&inv), "held until delivered");
    write_framed(&mut k, &RunUp::Delivered).await.unwrap();
    h.until(|h| h.held.held().is_empty()).await;

    let mut k = h.kernel().await;
    write_framed(
        &mut k,
        &RunUp::Reattach {
            invocation: InvocationId([0x55; 16]),
            ticket: ticket(9),
        },
    )
    .await
    .unwrap();
    assert_eq!(reply(&mut k).await, RunDown::Unknown);
}

#[tokio::test]
async fn a_first_frame_that_is_not_an_order_or_reattach_is_refused() {
    let h = harness(Options::default()).await;
    for up in [RunUp::Stop, RunUp::Delivered, RunUp::Cut] {
        let mut k = h.kernel().await;
        write_framed(&mut k, &up).await.unwrap();
        assert_eq!(
            reply(&mut k).await,
            RunDown::Refused(LaunchRefusalCode::Frame)
        );
    }
}

#[tokio::test]
async fn the_relayed_inputs_reach_the_launch() {
    let h = harness(Options::default()).await;
    let mut ob = h.rig.unsigned(30, None);
    ob.params.insert(
        "stdin.sha384".into(),
        WireAttr::Str(crate::gate::sha384_hex(b"sentinel-874-stdin")),
    );
    let ob = h.rig.sign(ob);
    let id = invocation_of(&ob).unwrap();
    let mut order = h.send_order(&ob, ticket(1), None).await;
    let mut relay = h.attach(id, ticket(1)).await;
    write_credentials(&mut relay, &LaunchCredentials::new(id.0))
        .await
        .unwrap();
    let inputs = LaunchInputsWire {
        stdin: Some(Bytes::new(Zeroizing::new(b"sentinel-874-stdin".to_vec()))),
        files: Vec::new(),
    };
    write_framed(&mut relay, &inputs).await.unwrap();
    assert_eq!(reply(&mut order).await, RunDown::Accepted);
    output_of(&mut relay).await;
    assert_eq!(
        h.fake.script.stdin.lock().unwrap().as_deref(),
        Some(&b"sentinel-874-stdin"[..])
    );
}

#[tokio::test]
async fn a_launch_that_ends_before_its_reattach_is_answered_sends_its_output_on_the_new_relay() {
    let h = harness(Options {
        within: Duration::from_secs(4),
        ..Options::default()
    })
    .await;
    let release = h.released();
    let ob = h.rig.signed(31, None);
    let inv = invocation_of(&ob).unwrap();
    drop(h.launch(&ob).await);
    let (marked, answer) = h.server.hook("reattach.marked");
    let (waiting, wait_on) = h.server.hook("run.awaiting_relay");
    wait_on.send(()).unwrap();
    let mut k = h.reattach(inv, ticket(5)).await;
    reached(marked).await;
    release.send(()).unwrap();
    reached(waiting).await;
    answer.send(()).unwrap();
    assert_eq!(reply(&mut k).await, RunDown::Running { obligation: ob });
    let mut relay = h.attach(inv, ticket(5)).await;
    let (out, _, _) = output_of(&mut relay).await;
    assert_eq!(out, b"sentinel-874-out");
    assert_eq!(reply(&mut k).await, RunDown::Exit(WireExit::Code(3)));
    write_framed(&mut k, &RunUp::Delivered).await.unwrap();
    h.until(|h| h.server.running_ids().is_empty()).await;
    assert_eq!(h.on_disk(), 0);
}

#[tokio::test]
async fn a_launch_that_ends_between_its_relays_claim_and_install_sends_on_that_relay() {
    let h = harness(Options {
        within: Duration::from_secs(4),
        ..Options::default()
    })
    .await;
    let release = h.released();
    let ob = h.rig.signed(36, None);
    let inv = invocation_of(&ob).unwrap();
    drop(h.launch(&ob).await);
    let mut k = h.reattach(inv, ticket(6)).await;
    assert_eq!(reply(&mut k).await, RunDown::Running { obligation: ob });
    let (claimed, install) = h.server.hook("relay.claimed");
    let (waiting, wait_on) = h.server.hook("run.awaiting_relay");
    wait_on.send(()).unwrap();
    let mut relay = h.attach(inv, ticket(6)).await;
    reached(claimed).await;
    release.send(()).unwrap();
    reached(waiting).await;
    install.send(()).unwrap();
    let (out, _, _) = output_of(&mut relay).await;
    assert_eq!(out, b"sentinel-874-out");
    assert_eq!(reply(&mut k).await, RunDown::Exit(WireExit::Code(3)));
}

#[tokio::test]
async fn a_reattach_answered_running_while_the_output_is_sent_still_gets_it_and_the_exit() {
    let h = harness(Options {
        within: Duration::from_secs(4),
        ..Options::default()
    })
    .await;
    let release = h.released();
    let ob = h.rig.signed(37, None);
    let inv = invocation_of(&ob).unwrap();
    let mut first = h.launch(&ob).await;
    let (sent, publish) = h.server.hook("run.sent");
    release.send(()).unwrap();
    reached(sent).await;
    let (out, _, _) = output_of(&mut first.relay).await;
    assert_eq!(out, b"sentinel-874-out");
    let mut k = h.reattach(inv, ticket(10)).await;
    assert_eq!(
        reply(&mut k).await,
        RunDown::Running {
            obligation: ob.clone()
        }
    );
    let mut relay = h.attach(inv, ticket(10)).await;
    let live = h.server.running().live.get(&inv).cloned().unwrap();
    h.until(|_| live.delivery().coming == 0).await;
    publish.send(()).unwrap();
    let (out, _, _) = output_of(&mut relay).await;
    assert_eq!(out, b"sentinel-874-out", "sentinel-874-replacement");
    assert_eq!(reply(&mut k).await, RunDown::Exit(WireExit::Code(3)));
}

#[tokio::test]
async fn an_order_connections_reader_goes_with_its_guard() {
    let (ours, mut kernel) = UnixStream::pair().unwrap();
    let (_up, reading) = OrderServer::frames_up(ours);
    tokio::time::sleep(Duration::from_millis(20)).await;
    drop(reading);
    assert!(closed(&mut kernel).await, "sentinel-874-reader-gone");
}

#[test]
fn the_bounds_are_the_rulings() {
    assert_eq!(OPENING, 8);
    assert_eq!(CONNECTIONS, 64);
    assert_eq!(ORDER_IO_WITHIN, Duration::from_secs(10));
    assert_eq!(HANDSHAKE_WITHIN, Duration::from_secs(10));
}

#[tokio::test]
async fn a_relay_that_comes_after_its_wait_finds_no_ticket() {
    let h = harness(Options {
        within: Duration::from_millis(500),
        ..Options::default()
    })
    .await;
    let ob = h.rig.signed(32, None);
    let inv = invocation_of(&ob).unwrap();
    let launched = h.launch(&ob).await;
    drop(launched);
    h.until(|h| {
        h.server.running_ids().is_empty() && h.fake.script.started.load(Ordering::SeqCst) == 1
    })
    .await;
    let mut k = h.kernel().await;
    write_framed(
        &mut k,
        &RunUp::Reattach {
            invocation: inv,
            ticket: ticket(6),
        },
    )
    .await
    .unwrap();
    assert!(matches!(reply(&mut k).await, RunDown::Held { .. }));
    tokio::time::sleep(Duration::from_millis(800)).await;
    let mut relay = h.attach(inv, ticket(6)).await;
    assert!(closed(&mut relay).await);
    assert!(
        h.said().iter().any(|l| l.contains("no such ticket")),
        "{:?}",
        h.said()
    );
}

#[tokio::test]
async fn a_reattach_to_an_outcome_in_memory_is_answered_held_and_takes_its_output() {
    let h = harness(Options {
        within: Duration::from_secs(4),
        ..Options::default()
    })
    .await;
    let ob = h.rig.signed(45, None);
    let inv = invocation_of(&ob).unwrap();
    let Launched {
        mut order,
        mut relay,
        ..
    } = h.launch(&ob).await;
    output_of(&mut relay).await;
    assert_eq!(reply(&mut order).await, RunDown::Exit(WireExit::Code(3)));
    let mut k = h.reattach(inv, ticket(9)).await;
    assert_eq!(
        reply(&mut k).await,
        RunDown::Held {
            exit: WireExit::Code(3),
            step: NotStartedStep::Other,
            obligation: ob,
        }
    );
    let mut again = h.attach(inv, ticket(9)).await;
    let (out, _, _) = output_of(&mut again).await;
    assert_eq!(out, b"sentinel-874-out");
    drop((order, relay));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(h.on_disk(), 0, "the reattach still answers for it");
    write_framed(&mut k, &RunUp::Delivered).await.unwrap();
    h.until(|h| h.server.running_ids().is_empty()).await;
    assert_eq!(h.on_disk(), 0);
    assert!(h.held.held().is_empty());
}

#[tokio::test]
async fn an_outcome_in_memory_whose_reattach_relay_never_comes_is_held() {
    let h = harness(Options {
        within: Duration::from_secs(2),
        ..Options::default()
    })
    .await;
    let ob = h.rig.signed(46, None);
    let inv = invocation_of(&ob).unwrap();
    let Launched {
        mut order,
        mut relay,
        ..
    } = h.launch(&ob).await;
    output_of(&mut relay).await;
    assert_eq!(reply(&mut order).await, RunDown::Exit(WireExit::Code(3)));
    let asked = tokio::time::Instant::now();
    let mut k = h.reattach(inv, ticket(10)).await;
    assert!(matches!(reply(&mut k).await, RunDown::Held { .. }));
    h.until(|h| h.held.held().contains(&inv)).await;
    assert!(
        asked.elapsed() < Duration::from_secs(3),
        "held when its relay's wait ended, not when every connection gave up: {:?}",
        asked.elapsed()
    );
    write_framed(&mut k, &RunUp::Delivered).await.unwrap();
    h.until(|h| h.held.held().is_empty()).await;
    drop((order, relay));
}

#[tokio::test]
async fn a_running_launch_whose_reattach_relay_never_comes_is_held() {
    let h = harness(Options {
        within: Duration::from_millis(500),
        ..Options::default()
    })
    .await;
    let release = h.released();
    let ob = h.rig.signed(47, None);
    let inv = invocation_of(&ob).unwrap();
    drop(h.launch(&ob).await);
    let mut k = h.reattach(inv, ticket(11)).await;
    assert_eq!(reply(&mut k).await, RunDown::Running { obligation: ob });
    tokio::time::sleep(Duration::from_millis(700)).await;
    release.send(()).unwrap();
    assert_eq!(reply(&mut k).await, RunDown::Exit(WireExit::Code(3)));
    h.until(|h| h.held.held().contains(&inv)).await;
}

#[tokio::test]
async fn a_reattach_whose_relay_never_comes_leaves_the_attached_relay_delivering() {
    let h = harness(Options {
        within: Duration::from_millis(500),
        ..Options::default()
    })
    .await;
    let release = h.released();
    let ob = h.rig.signed(48, None);
    let inv = invocation_of(&ob).unwrap();
    let Launched {
        mut order,
        mut relay,
        reply: accepted,
    } = h.launch(&ob).await;
    assert_eq!(accepted, RunDown::Accepted);
    let mut k = h.reattach(inv, ticket(12)).await;
    assert_eq!(reply(&mut k).await, RunDown::Running { obligation: ob });
    drop(k);
    tokio::time::sleep(Duration::from_millis(700)).await;
    release.send(()).unwrap();
    let (out, _, _) = output_of(&mut relay).await;
    assert_eq!(out, b"sentinel-874-out");
    assert_eq!(reply(&mut order).await, RunDown::Exit(WireExit::Code(3)));
    write_framed(&mut order, &RunUp::Delivered).await.unwrap();
    h.until(|h| h.held.held().is_empty() && h.server.running_ids().is_empty())
        .await;
}

#[tokio::test]
async fn a_reattach_while_its_outcome_is_being_held_waits_for_the_hold() {
    let h = harness(Options::default()).await;
    let ob = h.rig.signed(48, None);
    let inv = invocation_of(&ob).unwrap();
    let (holding, hold) = h.server.hook("settle.holding");
    let (awaiting, await_on) = h.server.hook("reattach.awaiting_hold");
    await_on.send(()).unwrap();
    drop(h.launch(&ob).await);
    reached(holding).await;
    assert!(h.held.held().is_empty(), "paused before the write");
    let mut k = h.reattach(inv, ticket(12)).await;
    reached(awaiting).await;
    hold.send(()).unwrap();
    assert_eq!(
        reply(&mut k).await,
        RunDown::Held {
            exit: WireExit::Code(3),
            step: NotStartedStep::Other,
            obligation: ob,
        }
    );
    let mut relay = h.attach(inv, ticket(12)).await;
    let (out, _, _) = output_of(&mut relay).await;
    assert_eq!(out, b"sentinel-874-out");
}

#[tokio::test]
async fn a_reattach_to_a_delivered_launch_is_answered_unknown_without_waiting() {
    let h = harness(Options {
        within: Duration::from_secs(4),
        ..Options::default()
    })
    .await;
    let ob = h.rig.signed(49, None);
    let inv = invocation_of(&ob).unwrap();
    let (settled, remove) = h.server.hook("delivered.settled");
    let mut l = h.launch(&ob).await;
    output_of(&mut l.relay).await;
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Code(3)));
    write_framed(&mut l.order, &RunUp::Delivered).await.unwrap();
    reached(settled).await;
    assert_eq!(h.server.running_ids(), [inv], "still visible");
    let mut k = h.reattach(inv, ticket(13)).await;
    let answer = tokio::time::timeout(Duration::from_secs(1), reply(&mut k))
        .await
        .expect("a delivered launch is not waited on");
    assert_eq!(answer, RunDown::Unknown);
    remove.send(()).unwrap();
}

#[tokio::test]
async fn a_hold_that_cannot_be_written_still_answers_a_waiting_reattach() {
    let h = harness(Options {
        within: Duration::from_secs(4),
        ..Options::default()
    })
    .await;
    let ob = h.rig.signed(50, None);
    let inv = invocation_of(&ob).unwrap();
    let (holding, hold) = h.server.hook("settle.holding");
    let (awaiting, await_on) = h.server.hook("reattach.awaiting_hold");
    await_on.send(()).unwrap();
    drop(h.launch(&ob).await);
    reached(holding).await;
    let occupied = h.held_dir.path().join(inv.to_hex());
    std::fs::create_dir(&occupied).unwrap();
    std::fs::write(occupied.join("x"), b"x").unwrap();
    let mut k = h.reattach(inv, ticket(14)).await;
    reached(awaiting).await;
    hold.send(()).unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(2), reply(&mut k))
        .await
        .expect("a failed hold still settles the launch");
    assert_eq!(answer, RunDown::Unknown);
    assert!(h.said().iter().any(|l| l.contains("could not be held")));
    assert!(h.held.held().is_empty());
    assert!(
        occupied.join("x").exists(),
        "the write failed, not the directory"
    );
    h.until(|h| h.server.running_ids().is_empty()).await;
}

use maknae_proto::desired::{
    Ack, Applied, CrlPart, GraphReport, StandingDown, StandingUp, TaskRun,
};

const LONG: Duration = Duration::from_secs(30);

fn holding() -> Options {
    Options {
        script: Script {
            hold: true,
            ..Script::default()
        },
        ..Options::default()
    }
}

fn task_of(n: u8) -> TaskId {
    TaskId([n; 16])
}

fn scope(uid: u32, agent: Option<&str>, task: Option<(TaskId, u64)>) -> WorkScope {
    WorkScope {
        uid,
        agent: agent.map(str::to_owned),
        task: task.map(|(task, run)| TaskRun { task, run }),
        since: 0,
    }
}

fn run_of(task: TaskId, run: u64) -> Resource {
    Resource::Task(TaskRun { task, run })
}

fn state(generation: u64, stopped: Vec<Resource>) -> StandingDown {
    StandingDown::State(State {
        epoch: 7,
        generation,
        stopped,
    })
}

async fn ack<S: AsyncRead + Unpin>(control: &mut S) -> Ack {
    let up = tokio::time::timeout(
        Duration::from_secs(10),
        read_framed::<StandingUp, _>(control),
    )
    .await
    .expect("an ack in time")
    .expect("an ack frame");
    match up {
        StandingUp::Ack(ack) => ack,
        StandingUp::Graph(report) => panic!("{report:?}"),
    }
}

/// Reads acks until one reports `generation` applied; each before it is only received.
async fn applied<S: AsyncRead + Unpin>(control: &mut S, generation: u64) -> Vec<Ack> {
    let mut seen = Vec::new();
    loop {
        let got = ack(control).await;
        seen.push(got);
        match got.applied {
            Applied::Through(g) if g == generation => return seen,
            Applied::Nothing | Applied::Through(_) => {}
            Applied::Failed { .. } => panic!("not applied: {seen:?}"),
        }
    }
}

async fn no_frame<R: AsyncRead + Unpin>(r: &mut R, within: Duration) -> bool {
    let mut byte = [0u8; 1];
    tokio::time::timeout(within, r.read(&mut byte))
        .await
        .is_err()
}

impl H {
    async fn control(&self) -> AuthenticatedStream {
        let mut k = self.kernel().await;
        write_framed(&mut k, &RunUp::Control).await.unwrap();
        k
    }

    /// Applies `stopped` as `generation` and waits until it is answered applied.
    async fn stop(
        &self,
        control: &mut AuthenticatedStream,
        generation: u64,
        stopped: Vec<Resource>,
    ) {
        write_framed(control, &state(generation, stopped))
            .await
            .unwrap();
        applied(control, generation).await;
    }

    /// An obligation for `uid`, citing `task`.
    fn for_subject(&self, id: u8, uid: u32, task: Option<TaskId>) -> WireObligation {
        let mut ob = self.rig.unsigned(id, task);
        ob.params
            .insert(SUBJECT_UID.into(), WireAttr::Int(i64::from(uid)));
        self.rig.sign(ob)
    }

    async fn launch_scoped(&self, ob: &WireObligation, scope: WorkScope) -> Launched {
        let id = invocation_of(ob).unwrap();
        let mut order = self.kernel().await;
        write_framed(
            &mut order,
            &Self::scoped_order(ob.clone(), ticket(1), false, scope),
        )
        .await
        .unwrap();
        let mut relay = self.attach(id, ticket(1)).await;
        Self::deliver(&mut relay, &LaunchCredentials::new(id.0)).await;
        let reply = reply(&mut order).await;
        Launched {
            order,
            relay,
            reply,
        }
    }

    /// Orders that wait for their relay, one per order permit, each read before the next.
    async fn every_permit(&self) -> Vec<AuthenticatedStream> {
        let asked = self.fake.asked.load(Ordering::SeqCst);
        let mut held = Vec::new();
        for n in 0..CONNECTIONS {
            let ob = self.rig.signed(100 + n as u8, None);
            held.push(self.send_order(&ob, ticket(2), None).await);
            self.until(|h| h.fake.asked.load(Ordering::SeqCst) == asked + n + 1)
                .await;
        }
        held
    }
}

#[tokio::test]
async fn an_order_servers_control_session_fills_its_holder() {
    let h = harness(Options {
        within: LONG,
        ..Options::default()
    })
    .await;
    let mut control = h.control().await;
    let (whole, v) = h.pki.int.kernel_graph(RUNNER, TD, 1, &[]);
    let beat = StandingDown::Beat {
        epoch: 7,
        generation: 0,
        graph: Some(v),
    };
    write_framed(&mut control, &beat).await.unwrap();
    ack(&mut control).await;
    for part in (0..).map_while(|i| CrlPart::of(&whole, i)) {
        write_framed(&mut control, &StandingDown::GraphPart(part))
            .await
            .unwrap();
    }
    let up = tokio::time::timeout(LONG, read_framed::<StandingUp, _>(&mut control));
    let held = GraphReport {
        received: Some(v),
        applied: Some(v),
    };
    assert_eq!(up.await.unwrap().unwrap(), StandingUp::Graph(held));
    assert_eq!(
        h.graph.valid().map(|g| g.component.clone()).as_deref(),
        Some(RUNNER)
    );
}

#[tokio::test]
async fn a_control_session_is_admitted_while_every_order_permit_is_held() {
    let h = harness(Options {
        within: LONG,
        ..Options::default()
    })
    .await;
    let _held = h.every_permit().await;
    let mut control = h.control().await;
    write_framed(&mut control, &state(1, Vec::new()))
        .await
        .unwrap();
    let acks = applied(&mut control, 1).await;
    assert_eq!(acks[0].epoch, 7);
    assert_eq!(acks[0].received, 1);
}

#[tokio::test]
async fn a_control_session_takes_no_order_permit() {
    let h = harness(Options {
        within: LONG,
        ..Options::default()
    })
    .await;
    let mut control = h.control().await;
    h.stop(&mut control, 1, Vec::new()).await;
    let held = h.every_permit().await;
    assert_eq!(held.len(), CONNECTIONS, "every order took a permit");
    let ob = h.rig.signed(1, None);
    let mut busy = h.send_order(&ob, ticket(1), None).await;
    assert_eq!(
        reply(&mut busy).await,
        RunDown::Refused(LaunchRefusalCode::Busy)
    );
    write_framed(&mut control, &state(2, Vec::new()))
        .await
        .unwrap();
    applied(&mut control, 2).await;
}

#[tokio::test]
async fn an_order_with_no_permit_free_is_refused_busy() {
    let h = harness(Options {
        within: LONG,
        ..Options::default()
    })
    .await;
    let held = h.every_permit().await;
    let asked = h.fake.asked.load(Ordering::SeqCst);
    let ob = h.rig.signed(1, None);
    let mut busy = h.send_order(&ob, ticket(1), None).await;
    assert_eq!(
        reply(&mut busy).await,
        RunDown::Refused(LaunchRefusalCode::Busy)
    );
    let mut k = h.reattach(InvocationId([1; 16]), ticket(3)).await;
    assert_eq!(
        reply(&mut k).await,
        RunDown::Refused(LaunchRefusalCode::Busy)
    );
    assert_eq!(h.fake.asked.load(Ordering::SeqCst), asked, "never admitted");
    assert!(h
        .said()
        .iter()
        .any(|l| l == &format!("launch {} refused: busy", InvocationId([1; 16]).to_hex())));
    drop(held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nine_unopened_connections_do_not_block_a_tenth_for_longer_than_the_handshake_bound() {
    let h = harness(Options::default()).await;
    let mut unopened = Vec::new();
    for _ in 0..OPENING - 1 {
        unopened.push(UnixStream::connect(&h.order_path).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(h.kernel().await);
    for _ in 0..2 {
        unopened.push(UnixStream::connect(&h.order_path).await.unwrap());
    }
    let began = std::time::Instant::now();
    while h.dial_as(&Plane::Kernel.uri_san(TD)).await.is_ok() {
        assert!(
            began.elapsed() < HANDSHAKE_WITHIN,
            "every opening permit was never held"
        );
        unopened.push(UnixStream::connect(&h.order_path).await.unwrap());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let served = loop {
        if let Ok(stream) = h.dial_as(&Plane::Kernel.uri_san(TD)).await {
            break stream;
        }
        assert!(
            began.elapsed() < HANDSHAKE_WITHIN + Duration::from_secs(3),
            "still blocked at {:?}",
            began.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let mut control = served;
    write_framed(&mut control, &RunUp::Control).await.unwrap();
    write_framed(&mut control, &state(1, Vec::new()))
        .await
        .unwrap();
    applied(&mut control, 1).await;
    drop(unopened);
}

#[tokio::test]
async fn the_runner_admits_only_the_kernel_to_its_control_session() {
    let h = harness(holding()).await;
    let ob = h.rig.signed(1, None);
    let running = h.launch(&ob).await;
    assert_eq!(running.reply, RunDown::Accepted);
    let hobi = AgentId::parse("hobi").unwrap();
    for san in [
        maknae_vault::agent_uri_san(TD, &hobi),
        maknae_vault::helper_uri_san(TD, &hobi),
        Plane::Runner(Audience::Agents).uri_san(TD),
        Plane::Egress.uri_san(TD),
    ] {
        if let Ok(mut stream) = h.dial_as(&san).await {
            let _ = write_framed(&mut stream, &RunUp::Control).await;
            let _ = write_framed(&mut stream, &state(1, vec![Resource::Site])).await;
            assert!(closed(&mut stream).await, "{san} was served");
        }
    }
    assert_eq!(h.server.running_ids(), [invocation_of(&ob).unwrap()]);
    assert!(!h.fake.script.killed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn a_second_control_session_displaces_the_first() {
    let h = harness(Options::default()).await;
    let mut first = h.control().await;
    h.stop(&mut first, 1, Vec::new()).await;
    let mut second = h.control().await;
    write_framed(
        &mut second,
        &StandingDown::Beat {
            epoch: 7,
            generation: 1,
            graph: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        ack(&mut second).await,
        Ack {
            epoch: 7,
            received: 1,
            applied: Applied::Nothing,
        },
        "what the first read outlasts it, and what it applied does not"
    );
    assert!(closed(&mut first).await, "the first session is closed");
    assert!(h
        .said()
        .iter()
        .any(|l| l == "the kernel's control session ended: Displaced"));
}

#[tokio::test]
async fn each_resource_kind_stops_exactly_its_launches() {
    let (t1, t2) = (task_of(1), task_of(2));
    for stop in [
        run_of(t1, 1),
        Resource::Agent("hobi".into()),
        Resource::User(me()),
        Resource::Site,
    ] {
        let h = harness(Options {
            serves: Serves::Agents,
            ..Options::default()
        })
        .await;
        let a = h.for_subject(1, me(), Some(t1));
        let b = h.for_subject(2, other(), Some(t2));
        let _a_runs = h.released();
        let mut la = h
            .launch_scoped(&a, scope(me(), Some("hobi"), Some((t1, 1))))
            .await;
        let b_ends = h.released();
        let mut lb = h
            .launch_scoped(&b, scope(other(), Some("jin"), Some((t2, 1))))
            .await;
        assert_eq!(
            (&la.reply, &lb.reply),
            (&RunDown::Accepted, &RunDown::Accepted)
        );
        let mut control = h.control().await;
        h.stop(&mut control, 1, vec![stop.clone()]).await;
        assert_eq!(
            reply(&mut la.order).await,
            RunDown::Exit(WireExit::Stopped),
            "{stop:?}"
        );
        let both = matches!(stop, Resource::Site);
        match both {
            true => assert_eq!(reply(&mut lb.order).await, RunDown::Exit(WireExit::Stopped)),
            false => {
                b_ends.send(()).unwrap();
                output_of(&mut lb.relay).await;
                assert_eq!(
                    reply(&mut lb.order).await,
                    RunDown::Exit(WireExit::Code(3)),
                    "{stop:?}: never cut"
                );
            }
        }
        output_of(&mut la.relay).await;
    }
}

#[tokio::test]
async fn a_user_work_entry_cuts_the_launch_begun_before_it_and_admits_one_begun_after() {
    let h = harness(Options::default()).await;
    let at = |since| WorkScope {
        since,
        ..scope(me(), None, None)
    };
    let (early, later) = (h.for_subject(1, me(), None), h.for_subject(2, me(), None));
    let _early_runs = h.released();
    let mut early = h.launch_scoped(&early, at(5)).await;
    let later_ends = h.released();
    let mut later = h.launch_scoped(&later, at(6)).await;
    assert_eq!(
        (&early.reply, &later.reply),
        (&RunDown::Accepted, &RunDown::Accepted)
    );
    let mut control = h.control().await;
    let stop = Resource::UserWork {
        uid: me(),
        through: 5,
    };
    h.stop(&mut control, 1, vec![stop]).await;
    assert_eq!(
        reply(&mut early.order).await,
        RunDown::Exit(WireExit::Stopped)
    );
    later_ends.send(()).unwrap();
    output_of(&mut later.relay).await;
    assert_eq!(
        reply(&mut later.order).await,
        RunDown::Exit(WireExit::Code(3)),
        "never cut"
    );
    let ob = h.for_subject(3, me(), None);
    assert_eq!(
        h.launch_scoped(&ob, at(5)).await.reply,
        RunDown::Refused(LaunchRefusalCode::Stopped)
    );
    let ob = h.for_subject(4, me(), None);
    assert_eq!(h.launch_scoped(&ob, at(6)).await.reply, RunDown::Accepted);
    output_of(&mut early.relay).await;
}

#[tokio::test]
async fn an_order_read_after_its_runs_entry_left_the_state_is_refused_stopped() {
    let h = harness(Options {
        serves: Serves::Agents,
        ..Options::default()
    })
    .await;
    let t = task_of(3);
    let mut control = h.control().await;
    h.stop(&mut control, 1, vec![run_of(t, 3)]).await;
    h.stop(&mut control, 2, Vec::new()).await;
    let ob = h.rig.signed(1, Some(t));
    let l = h
        .launch_scoped(&ob, scope(me(), Some("hobi"), Some((t, 3))))
        .await;
    assert_eq!(l.reply, RunDown::Refused(LaunchRefusalCode::Stopped));
    assert_eq!(h.fake.script.started.load(Ordering::SeqCst), 0);
    assert_eq!(
        h.fake.asked.load(Ordering::SeqCst),
        0,
        "refused before its subject"
    );
}

#[tokio::test]
async fn a_new_order_for_a_stopped_resource_is_refused_and_never_answered_accepted() {
    let h = harness(Options {
        serves: Serves::Agents,
        ..Options::default()
    })
    .await;
    let mut control = h.control().await;
    h.stop(&mut control, 1, vec![Resource::Agent("hobi".into())])
        .await;
    let ob = h.rig.signed(1, None);
    let mut l = h.launch_scoped(&ob, scope(me(), Some("hobi"), None)).await;
    assert_eq!(l.reply, RunDown::Refused(LaunchRefusalCode::Stopped));
    assert!(closed(&mut l.order).await, "nothing follows the refusal");
    assert!(
        h.fake.gate.observe().launches.is_empty(),
        "the gate admitted nothing"
    );
    assert_eq!(h.fake.script.started.load(Ordering::SeqCst), 0);
    assert!(h.said().iter().any(|line| line
        == &format!(
            "launch {} refused: stopped",
            invocation_of(&ob).unwrap().to_hex()
        )));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_order_admitted_as_the_state_arrives_is_cut_or_refused_and_never_runs_on() {
    let h = harness(Options {
        serves: Serves::Agents,
        ..holding()
    })
    .await;
    let t = task_of(4);
    let mut control = h.control().await;
    h.stop(&mut control, 1, Vec::new()).await;

    let crate::Pause {
        reached: paused_at,
        release,
    } = h.fake.gate.pause_next_admit();
    let ob = h.rig.signed(1, Some(t));
    let launching = h.launch_scoped(&ob, scope(me(), Some("hobi"), Some((t, 1))));
    let (hr, ctl) = (&h, &mut control);
    let stopping = async move {
        tokio::task::spawn_blocking(move || paused_at.recv_timeout(Duration::from_secs(5)))
            .await
            .unwrap()
            .expect("the admission is paused");
        hr.stop(ctl, 2, vec![run_of(t, 1)]).await;
        release.send(()).unwrap();
    };
    let (refused, ()) = tokio::join!(launching, stopping);
    assert_eq!(refused.reply, RunDown::Refused(LaunchRefusalCode::Stopped));
    assert!(h.server.running_ids().is_empty());
    assert_eq!(
        h.fake.asked.load(Ordering::SeqCst),
        1,
        "refused after its admission"
    );

    let ob = h.rig.signed(2, Some(task_of(5)));
    let (at, go) = h.server.hook("fresh.registered");
    let launching = h.launch_scoped(&ob, scope(me(), Some("hobi"), Some((task_of(5), 1))));
    let ctl = &mut control;
    let stopping = async move {
        reached(at).await;
        write_framed(ctl, &state(3, vec![run_of(task_of(5), 1)]))
            .await
            .unwrap();
        let first = ack(ctl).await;
        assert_eq!(first.received, 3);
        assert_eq!(
            first.applied,
            Applied::Through(2),
            "not applied while it runs"
        );
        go.send(()).unwrap();
    };
    let (mut cut, ()) = tokio::join!(launching, stopping);
    assert_eq!(cut.reply, RunDown::Accepted);
    assert_eq!(
        reply(&mut cut.order).await,
        RunDown::Exit(WireExit::Stopped)
    );
    applied(&mut control, 3).await;
    assert_eq!(
        h.fake.script.started.load(Ordering::SeqCst),
        0,
        "never started"
    );
}

#[tokio::test]
async fn applied_is_answered_only_after_the_launch_has_ended() {
    let h = harness(holding()).await;
    let ob = h.rig.signed(1, None);
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    let mut control = h.control().await;
    let (at, go) = h.server.hook("run.sent");
    write_framed(&mut control, &state(1, vec![Resource::User(me())]))
        .await
        .unwrap();
    let first = ack(&mut control).await;
    assert_eq!((first.received, first.applied), (1, Applied::Nothing));
    reached(at).await;
    assert!(h.fake.script.killed.load(Ordering::SeqCst));
    assert_eq!(
        *h.fake.script.killed_by.lock().unwrap(),
        Some(crate::Cut::Isolated),
        "a state's cut allows no grace"
    );
    assert!(
        no_frame(&mut control, Duration::from_millis(300)).await,
        "no applied while the launch has not ended"
    );
    go.send(()).unwrap();
    assert_eq!(ack(&mut control).await.applied, Applied::Through(1));
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Stopped));
}

#[tokio::test]
async fn a_tool_run_that_outlives_its_stop_is_named_by_its_task_run() {
    let h = harness(Options {
        serves: Serves::Agents,
        ..holding()
    })
    .await;
    let t = task_of(6);
    let ob = h.rig.signed(1, Some(t));
    let mut l = h
        .launch_scoped(&ob, scope(me(), Some("hobi"), Some((t, 2))))
        .await;
    assert_eq!(l.reply, RunDown::Accepted);
    assert_eq!(Apply::running(&*h.server), []);
    let mut control = h.control().await;
    let (at, go) = h.server.hook("run.sent");
    write_framed(&mut control, &state(1, vec![run_of(t, 2)]))
        .await
        .unwrap();
    assert_eq!(ack(&mut control).await.applied, Applied::Nothing);
    reached(at).await;
    assert_eq!(Apply::running(&*h.server), [TaskRun { task: t, run: 2 }]);
    go.send(()).unwrap();
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Stopped));
    assert_eq!(h.server.running_ids(), [invocation_of(&ob).unwrap()]);
    assert_eq!(Apply::running(&*h.server), []);
}

#[tokio::test]
async fn a_launch_that_will_not_end_is_reported_still_running() {
    let h = harness(holding()).await;
    let ob = h.rig.signed(1, None);
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    let (at, go) = h.server.hook("run.sent");
    let (mut kernel, member) = tokio::io::duplex(4096);
    let server = Arc::clone(&h.server);
    let serving = tokio::spawn(async move { server.control(member).await });
    tokio::time::pause();
    let began = tokio::time::Instant::now();
    write_framed(&mut kernel, &state(1, vec![Resource::Site]))
        .await
        .unwrap();
    assert_eq!(ack(&mut kernel).await.applied, Applied::Nothing);
    reached(at).await;
    let beat = StandingDown::Beat {
        epoch: 7,
        generation: 1,
        graph: None,
    };
    let between = Duration::from_secs(7);
    for _ in 0..4 {
        tokio::time::sleep(between).await;
        write_framed(&mut kernel, &beat).await.unwrap();
        assert_eq!(ack(&mut kernel).await.applied, Applied::Nothing);
    }
    tokio::time::sleep(between).await;
    write_framed(&mut kernel, &beat).await.unwrap();
    let still = Applied::Failed {
        generation: 1,
        code: ApplyFailure::StillRunning,
        task: None,
    };
    assert_eq!(ack(&mut kernel).await.applied, still, "at its bound");
    assert!(began.elapsed() >= APPLY_WITHIN, "{:?}", began.elapsed());
    assert_eq!(
        ack(&mut kernel).await.applied,
        still,
        "asked again on the beat"
    );
    go.send(()).unwrap();
    tokio::time::resume();
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Stopped));
    write_framed(&mut kernel, &beat).await.unwrap();
    assert_eq!(ack(&mut kernel).await.applied, Applied::Through(1));
    drop(kernel);
    assert_eq!(serving.await.unwrap(), StandingEnd::Closed);
}

#[tokio::test]
async fn a_release_lets_the_resource_launch_again() {
    let h = harness(Options {
        serves: Serves::Agents,
        ..Options::default()
    })
    .await;
    let mut control = h.control().await;
    h.stop(&mut control, 1, vec![Resource::Agent("hobi".into())])
        .await;
    let ob = h.rig.signed(1, None);
    let l = h.launch_scoped(&ob, scope(me(), Some("hobi"), None)).await;
    assert_eq!(l.reply, RunDown::Refused(LaunchRefusalCode::Stopped));
    h.stop(&mut control, 2, Vec::new()).await;
    let ob = h.rig.signed(2, None);
    let l = h.launch_scoped(&ob, scope(me(), Some("hobi"), None)).await;
    assert_eq!(l.reply, RunDown::Accepted);
}

#[tokio::test]
async fn an_order_whose_scope_disagrees_with_its_obligation_is_refused() {
    let h = harness(Options::default()).await;
    let (t1, t2) = (task_of(1), task_of(2));
    let cases = [
        (h.rig.signed(1, None), scope(other(), None, None)),
        (h.rig.signed(2, Some(t1)), scope(me(), None, Some((t2, 1)))),
        (h.rig.signed(3, Some(t1)), scope(me(), None, None)),
        (h.rig.signed(4, None), scope(me(), None, Some((t1, 1)))),
    ];
    for (ob, scope) in cases {
        let l = h.launch_scoped(&ob, scope.clone()).await;
        assert_eq!(
            l.reply,
            RunDown::Refused(LaunchRefusalCode::Frame),
            "{scope:?}"
        );
    }
    let mut bad = h.rig.unsigned(5, None);
    bad.params
        .insert(TASK.into(), WireAttr::Str("sentinel-875-no-task".into()));
    let l = h
        .launch_scoped(&h.rig.sign(bad), scope(me(), None, None))
        .await;
    assert_eq!(l.reply, RunDown::Refused(LaunchRefusalCode::Frame));
    assert_eq!(h.fake.asked.load(Ordering::SeqCst), 0);
    let ob = h.rig.signed(6, Some(t1));
    let l = h.launch_scoped(&ob, scope(me(), None, Some((t1, 9)))).await;
    assert_eq!(l.reply, RunDown::Accepted, "the run is not signed");
}

#[tokio::test]
async fn a_helper_refuses_an_order_scoped_to_another_agent() {
    let h = harness(Options {
        serves: Serves::Agent("hobi".into()),
        ..Options::default()
    })
    .await;
    for (id, agent) in [(1, Some("jin")), (2, None)] {
        let ob = h.rig.signed(id, None);
        let l = h.launch_scoped(&ob, scope(me(), agent, None)).await;
        assert_eq!(
            l.reply,
            RunDown::Refused(LaunchRefusalCode::Frame),
            "{agent:?}"
        );
    }
    let ob = h.rig.signed(3, None);
    let l = h.launch_scoped(&ob, scope(me(), Some("hobi"), None)).await;
    assert_eq!(l.reply, RunDown::Accepted);
}

#[tokio::test]
async fn the_peoples_runner_refuses_an_order_that_names_an_agent() {
    let h = harness(Options::default()).await;
    let ob = h.rig.signed(1, None);
    let l = h.launch_scoped(&ob, scope(me(), Some("hobi"), None)).await;
    assert_eq!(l.reply, RunDown::Refused(LaunchRefusalCode::Frame));
    let ob = h.rig.signed(2, None);
    assert_eq!(h.launch(&ob).await.reply, RunDown::Accepted);
}

#[tokio::test]
async fn the_agents_runner_refuses_an_order_that_names_none() {
    let h = harness(Options {
        serves: Serves::Agents,
        ..Options::default()
    })
    .await;
    let ob = h.rig.signed(1, None);
    assert_eq!(
        h.launch(&ob).await.reply,
        RunDown::Refused(LaunchRefusalCode::Frame)
    );
    for (id, agent) in [(2, "hobi"), (3, "jin")] {
        let ob = h.rig.signed(id, None);
        let l = h.launch_scoped(&ob, scope(me(), Some(agent), None)).await;
        assert_eq!(l.reply, RunDown::Accepted, "{agent}");
    }
}

#[tokio::test]
async fn an_order_for_the_resumed_run_is_admitted_while_the_earlier_run_is_stopped() {
    let h = harness(Options {
        serves: Serves::Agents,
        ..Options::default()
    })
    .await;
    let t = task_of(6);
    let mut control = h.control().await;
    h.stop(&mut control, 1, vec![run_of(t, 2)]).await;
    for (id, run, want) in [
        (1, 1, RunDown::Refused(LaunchRefusalCode::Stopped)),
        (2, 2, RunDown::Refused(LaunchRefusalCode::Stopped)),
        (3, 3, RunDown::Accepted),
    ] {
        let ob = h.rig.signed(id, Some(t));
        let l = h
            .launch_scoped(&ob, scope(me(), Some("hobi"), Some((t, run))))
            .await;
        assert_eq!(l.reply, want, "run {run}");
    }
    h.stop(&mut control, 2, Vec::new()).await;
    for (id, run, want) in [
        (4, 2, RunDown::Refused(LaunchRefusalCode::Stopped)),
        (5, 3, RunDown::Accepted),
    ] {
        let ob = h.rig.signed(id, Some(t));
        let l = h
            .launch_scoped(&ob, scope(me(), Some("hobi"), Some((t, run))))
            .await;
        assert_eq!(l.reply, want, "run {run} once its entry left");
    }
}

#[tokio::test]
async fn a_stopped_launchs_held_output_is_kept() {
    let h = harness(holding()).await;
    let ob = h.rig.signed(1, None);
    let inv = invocation_of(&ob).unwrap();
    let l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    drop(l);
    let mut control = h.control().await;
    h.stop(&mut control, 1, vec![Resource::User(me())]).await;
    h.until(|h| h.on_disk() == 1).await;
    h.stop(&mut control, 2, Vec::new()).await;
    let mut k = h.reattach(inv, ticket(5)).await;
    let mut relay = h.attach(inv, ticket(5)).await;
    assert_eq!(
        reply(&mut k).await,
        RunDown::Held {
            exit: WireExit::Stopped,
            step: NotStartedStep::Other,
            obligation: ob,
        }
    );
    let (out, err, cut) = output_of(&mut relay).await;
    assert!(out.is_empty() && err.is_empty() && !cut);
    assert_eq!(h.on_disk(), 1, "kept until the kernel takes it");
}

#[tokio::test]
async fn a_launch_that_outlived_the_kernel_is_stopped_by_the_state_sent_on_reconnect() {
    let h = harness(holding()).await;
    let t = task_of(7);
    let ob = h.rig.signed(1, Some(t));
    let inv = invocation_of(&ob).unwrap();
    let l = h.launch_scoped(&ob, scope(me(), None, Some((t, 1)))).await;
    assert_eq!(l.reply, RunDown::Accepted);
    drop(l);
    tokio::time::sleep(WITHIN).await;
    assert_eq!(h.server.running_ids(), [inv], "it runs on with no kernel");
    let mut control = h.control().await;
    h.stop(&mut control, 1, vec![run_of(t, 1)]).await;
    assert!(h.fake.script.killed.load(Ordering::SeqCst));
    h.until(|h| h.server.running_ids().is_empty()).await;
    assert!(matches!(
        h.held.get(inv),
        Some(HeldLaunch {
            exit: WireExit::Stopped,
            ..
        })
    ));
}

async fn held_on_disk(h: &H, id: u8) -> (WireObligation, InvocationId) {
    let ob = h.rig.signed(id, None);
    let inv = invocation_of(&ob).unwrap();
    drop(h.launch(&ob).await);
    h.until(|h| h.held.held().contains(&inv)).await;
    h.until(|h| h.server.running_ids().is_empty()).await;
    (ob, inv)
}

fn held_as(ob: &WireObligation) -> RunDown {
    RunDown::Held {
        exit: WireExit::Code(3),
        step: NotStartedStep::Other,
        obligation: ob.clone(),
    }
}

#[tokio::test]
async fn held_output_is_withheld_while_its_scope_is_stopped_and_read_again_after_a_release() {
    let h = harness(Options::default()).await;
    let (ob, inv) = held_on_disk(&h, 25).await;
    assert_eq!(
        h.held.get(inv).unwrap().scope,
        Some(scope(me(), None, None))
    );
    let mut control = h.control().await;
    h.stop(&mut control, 1, vec![Resource::User(other())]).await;
    assert_eq!(
        reply(&mut h.reattach(inv, ticket(9)).await).await,
        held_as(&ob)
    );
    h.stop(&mut control, 2, vec![Resource::User(me())]).await;
    assert_eq!(
        reply(&mut h.reattach(inv, ticket(10)).await).await,
        RunDown::Refused(LaunchRefusalCode::Stopped)
    );
    assert!(h.held.held().contains(&inv), "the output is kept");
    h.stop(&mut control, 3, Vec::new()).await;
    assert_eq!(
        reply(&mut h.reattach(inv, ticket(11)).await).await,
        held_as(&ob)
    );
}

#[tokio::test]
async fn a_stop_that_lands_while_the_relay_is_awaited_withholds_held_output() {
    let h = harness(Options::default()).await;
    let (ob, inv) = held_on_disk(&h, 27).await;
    let mut control = h.control().await;
    let mut k = h.reattach(inv, ticket(9)).await;
    assert_eq!(reply(&mut k).await, held_as(&ob));
    h.stop(&mut control, 1, vec![Resource::User(me())]).await;
    let mut relay = h.attach(inv, ticket(9)).await;
    assert!(closed(&mut relay).await, "no output byte is sent");
    assert!(h.held.held().contains(&inv), "the output is kept");
    h.stop(&mut control, 2, Vec::new()).await;
    let mut k = h.reattach(inv, ticket(10)).await;
    assert_eq!(reply(&mut k).await, held_as(&ob));
    let (out, _, _) = output_of(&mut h.attach(inv, ticket(10)).await).await;
    assert_eq!(out, b"sentinel-874-out");
}

#[tokio::test]
async fn a_stop_that_lands_while_the_relay_is_awaited_withholds_output_in_memory() {
    let h = harness(Options {
        within: Duration::from_secs(4),
        ..Options::default()
    })
    .await;
    let ob = h.rig.signed(28, None);
    let inv = invocation_of(&ob).unwrap();
    let Launched {
        mut order,
        mut relay,
        ..
    } = h.launch(&ob).await;
    output_of(&mut relay).await;
    assert_eq!(reply(&mut order).await, RunDown::Exit(WireExit::Code(3)));
    let mut control = h.control().await;
    let mut k = h.reattach(inv, ticket(9)).await;
    assert_eq!(reply(&mut k).await, held_as(&ob));
    h.stop(&mut control, 1, vec![Resource::User(me())]).await;
    let mut again = h.attach(inv, ticket(9)).await;
    assert!(closed(&mut again).await, "no output byte is sent");
    drop((order, relay, k));
    h.until(|h| h.held.held().contains(&inv)).await;
    h.stop(&mut control, 2, Vec::new()).await;
    let mut k = h.reattach(inv, ticket(10)).await;
    assert_eq!(reply(&mut k).await, held_as(&ob));
    let (out, _, _) = output_of(&mut h.attach(inv, ticket(10)).await).await;
    assert_eq!(out, b"sentinel-874-out");
}

#[tokio::test]
async fn a_stop_that_lands_after_the_launch_exits_withholds_its_output() {
    let h = harness(Options::default()).await;
    let (at, go) = h.server.hook("run.relay");
    let ob = h.rig.signed(29, None);
    let inv = invocation_of(&ob).unwrap();
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    reached(at).await;
    let mut control = h.control().await;
    write_framed(&mut control, &state(1, vec![Resource::User(me())]))
        .await
        .unwrap();
    h.until(|h| !h.server.settled()).await;
    go.send(()).unwrap();
    assert!(closed(&mut l.relay).await, "no output byte is sent");
    applied(&mut control, 1).await;
    h.until(|h| h.held.held().contains(&inv)).await;
    h.stop(&mut control, 2, Vec::new()).await;
    let mut k = h.reattach(inv, ticket(9)).await;
    assert_eq!(reply(&mut k).await, held_as(&ob));
    let (out, _, _) = output_of(&mut h.attach(inv, ticket(9)).await).await;
    assert_eq!(out, b"sentinel-874-out");
}

#[tokio::test]
async fn output_taken_before_a_cut_is_withheld_while_the_stop_is_in_force() {
    let h = harness(Options::default()).await;
    let server = Arc::clone(&h.server);
    *h.fake.script.on_exit.lock().unwrap() = Some(Box::new(move || {
        drop(server.apply(State {
            epoch: 9,
            generation: 1,
            stopped: vec![Resource::User(me())],
        }));
    }));
    let ob = h.rig.signed(31, None);
    let inv = invocation_of(&ob).unwrap();
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    assert!(closed(&mut l.relay).await, "no output byte is sent");
    h.until(|h| h.held.held().contains(&inv)).await;
    let mut control = h.control().await;
    h.stop(&mut control, 1, Vec::new()).await;
    let mut k = h.reattach(inv, ticket(9)).await;
    assert_eq!(
        reply(&mut k).await,
        RunDown::Held {
            exit: WireExit::Stopped,
            step: NotStartedStep::Other,
            obligation: ob,
        }
    );
    let (out, _, _) = output_of(&mut h.attach(inv, ticket(9)).await).await;
    assert_eq!(out, b"sentinel-874-out");
}

#[tokio::test]
async fn an_accepted_the_kernel_cannot_read_is_journalled_and_one_it_reads_is_not() {
    let h = harness(Options::default()).await;
    let ob = h.rig.signed(32, None);
    let inv = invocation_of(&ob).unwrap();
    let gone = inv.to_hex();
    let journalled = |h: &H| {
        h.said()
            .iter()
            .any(|l| l.contains(&gone) && l.contains("accepted with its kernel gone"))
    };
    let (at, go) = h.server.hook("fresh.registered");
    let order = h.send_order(&ob, ticket(1), None).await;
    let mut relay = h.attach(inv, ticket(1)).await;
    H::deliver(&mut relay, &LaunchCredentials::new(inv.0)).await;
    reached(at).await;
    drop(order);
    go.send(()).unwrap();
    h.until(journalled).await;

    let ob = h.rig.signed(33, None);
    let read = invocation_of(&ob).unwrap().to_hex();
    let l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    assert!(
        !h.said().iter().any(|l| l.contains(&read)),
        "{:?}",
        h.said()
    );
}

#[tokio::test]
async fn held_output_with_no_scope_is_withheld_while_any_stop_is_in_force() {
    let h = harness(Options::default()).await;
    let (ob, inv) = held_on_disk(&h, 26).await;
    let mut earlier = h.held.get(inv).unwrap();
    earlier.scope = None;
    h.held.hold(inv, &earlier).unwrap();
    let mut control = h.control().await;
    h.stop(&mut control, 1, vec![Resource::User(other())]).await;
    assert_eq!(
        reply(&mut h.reattach(inv, ticket(9)).await).await,
        RunDown::Refused(LaunchRefusalCode::Stopped)
    );
    h.stop(&mut control, 2, Vec::new()).await;
    assert_eq!(
        reply(&mut h.reattach(inv, ticket(10)).await).await,
        held_as(&ob)
    );
}

#[tokio::test]
async fn a_reattach_to_a_covered_launch_is_refused_stopped() {
    let h = harness(holding()).await;
    let ob = h.rig.signed(1, None);
    let inv = invocation_of(&ob).unwrap();
    let mut l = h.launch(&ob).await;
    assert_eq!(l.reply, RunDown::Accepted);
    let (at, go) = h.server.hook("run.sent");
    let mut control = h.control().await;
    write_framed(&mut control, &state(1, vec![Resource::Site]))
        .await
        .unwrap();
    reached(at).await;
    let mut k = h.reattach(inv, ticket(4)).await;
    assert_eq!(
        reply(&mut k).await,
        RunDown::Refused(LaunchRefusalCode::Stopped)
    );
    go.send(()).unwrap();
    applied(&mut control, 1).await;
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Stopped));
}

#[tokio::test]
async fn an_undecodable_frame_stops_every_launch_until_the_next_state() {
    let h = harness(Options {
        serves: Serves::Agents,
        ..holding()
    })
    .await;
    let ob = h.rig.signed(1, None);
    let mut l = h.launch_scoped(&ob, scope(me(), Some("hobi"), None)).await;
    assert_eq!(l.reply, RunDown::Accepted);
    let mut control = h.control().await;
    h.stop(&mut control, 1, Vec::new()).await;
    tokio::io::AsyncWriteExt::write_all(&mut control, &[0, 0, 0, 1, 0xff])
        .await
        .unwrap();
    let failed = ack(&mut control).await;
    assert!(matches!(
        failed.applied,
        Applied::Failed {
            code: ApplyFailure::Undecodable,
            ..
        }
    ));
    assert_eq!(reply(&mut l.order).await, RunDown::Exit(WireExit::Stopped));
    let ob = h.rig.signed(2, None);
    let refused = h.launch_scoped(&ob, scope(me(), Some("jin"), None)).await;
    assert_eq!(refused.reply, RunDown::Refused(LaunchRefusalCode::Stopped));
    let mut control = h.control().await;
    h.stop(&mut control, 1, Vec::new()).await;
    let ob = h.rig.signed(3, None);
    let l = h.launch_scoped(&ob, scope(me(), Some("jin"), None)).await;
    assert_eq!(l.reply, RunDown::Accepted, "the next state lifts it");
}

#[tokio::test(start_paused = true)]
async fn a_reply_the_kernel_never_reads_is_given_up_within_the_bound() {
    let (mut unread, _kept) = tokio::io::duplex(1);
    let before = tokio::time::Instant::now();
    assert!(!down(&mut unread, &RunDown::Accepted, WITHIN).await);
    assert_eq!(before.elapsed(), WITHIN);
    let (mut read, mut kernel) = tokio::io::duplex(1);
    let reading = tokio::spawn(async move { read_framed::<RunDown, _>(&mut kernel).await });
    assert!(down(&mut read, &RunDown::Accepted, WITHIN).await);
    assert_eq!(reading.await.unwrap().unwrap(), RunDown::Accepted);
}

#[tokio::test]
async fn a_member_given_a_crl_refuses_a_listed_kernel_leaf_at_its_next_handshake() {
    let h = harness(Options::default()).await;
    let listed = h
        .pki
        .int
        .leaf_der(&Plane::Kernel.uri_san(TD), &rcgen::PKCS_ML_DSA_87);
    let serial = maknae_vault::test_pki::serial(listed.0[0].as_ref());
    let mut control = h.dial_with(listed.clone()).await.unwrap();
    write_framed(&mut control, &RunUp::Control).await.unwrap();
    write_framed(&mut control, &state(1, Vec::new()))
        .await
        .unwrap();
    applied(&mut control, 1).await;
    let list = maknae_vault::encode_list([serial.as_slice()]);
    for part in (0..).map_while(|i| maknae_proto::desired::CrlPart::of(&list, i)) {
        write_framed(&mut control, &StandingDown::CrlPart(part))
            .await
            .unwrap();
    }
    let mut byte = [0u8; 1];
    let ended = tokio::time::timeout(LONG, control.read(&mut byte))
        .await
        .expect("the member ends the listed kernel's session");
    assert!(matches!(ended, Ok(0) | Err(_)), "{ended:?}");
    if let Ok(mut again) = h.dial_with(listed).await {
        write_framed(&mut again, &RunUp::Control).await.unwrap();
        let refused = tokio::time::timeout(LONG, again.read(&mut byte))
            .await
            .expect("the member answers the listed leaf's handshake");
        assert!(matches!(refused, Ok(0) | Err(_)), "{refused:?}");
    }
    let mut unlisted = h.kernel().await;
    write_framed(&mut unlisted, &RunUp::Control).await.unwrap();
    write_framed(&mut unlisted, &state(2, Vec::new()))
        .await
        .unwrap();
    applied(&mut unlisted, 2).await;
}

#[tokio::test]
async fn a_runner_given_a_crl_refuses_a_launch_obligation_signed_by_a_listed_leaf() {
    let h = harness(Options {
        one_ca: true,
        ..Options::default()
    })
    .await;
    let before = h.launch(&h.rig.signed(1, None)).await;
    assert_eq!(
        before.reply,
        RunDown::Accepted,
        "signed before the list names it"
    );
    let mut control = h.control().await;
    h.stop(&mut control, 1, Vec::new()).await;
    let mut changed = h.pki.crl.changed();
    let der = h.rig.listing_the_kernel();
    for part in (0..).map_while(|i| maknae_proto::desired::CrlPart::of(&der, i)) {
        write_framed(&mut control, &StandingDown::CrlPart(part))
            .await
            .unwrap();
    }
    tokio::time::timeout(LONG, changed.changed())
        .await
        .expect("the list is installed")
        .unwrap();
    let after = h.launch(&h.rig.signed(2, None)).await;
    assert_eq!(
        after.reply,
        RunDown::Refused(LaunchRefusalCode::BadSignature)
    );
}
