#![cfg(test)]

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
    stdin: Mutex<Option<Vec<u8>>>,
}

struct Run {
    script: Arc<Script>,
    release: Option<oneshot::Receiver<()>>,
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
        Box::pin(async move {
            Ok(Box::new(Run {
                script: Arc::clone(&self.0),
                release,
            }) as Box<dyn Started>)
        })
    }
}

struct Fake {
    gate: Arc<Gate>,
    script: Arc<Script>,
    refuse: Option<LaunchRefusalCode>,
    asked: AtomicUsize,
}

impl Orders for Fake {
    fn subject(&self, _: &WireObligation) -> Result<Subject, LaunchRefusalCode> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if let Some(code) = self.refuse {
            return Err(code);
        }
        Ok(Subject {
            uid: me(),
            gate: Arc::clone(&self.gate),
            launch: Arc::new(ScriptLaunch(Arc::clone(&self.script))),
        })
    }
}

struct Pki {
    int: TestCa,
    trust: Arc<ControlTrust>,
}

fn pki() -> Pki {
    maknae_crypto::init().unwrap();
    let root = TestCa::new(PlaneKey::MlDsa87);
    let int = root.intermediate("maknae-int", &rcgen::PKCS_ML_DSA_87);
    let trust = ControlTrust::from_pin(&root.pin_over(&int)).unwrap();
    Pki { int, trust }
}

struct Options {
    kernel: KernelOnly,
    script: Script,
    refuse: Option<LaunchRefusalCode>,
    relay_uid: Option<Arc<AtomicU32>>,
    within: Duration,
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
        }
    }
}

struct H {
    rig: Rig,
    pki: Pki,
    _sockets: tempfile::TempDir,
    held_dir: tempfile::TempDir,
    order_path: std::path::PathBuf,
    relay_path: std::path::PathBuf,
    server: Arc<OrderServer>,
    held: Arc<HeldStore>,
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
    let pki = pki();
    let sockets = tempfile::tempdir_in("/tmp").unwrap();
    let held_dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let held = held_store(held_dir.path(), &rig);
    let order_path = sockets.path().join("order.sock");
    let relay_path = sockets.path().join("relay.sock");
    let fake = Arc::new(Fake {
        gate: Arc::new(rig.open_gate().unwrap()),
        script: Arc::new(o.script),
        refuse: o.refuse,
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
    let server = OrderServer::new(
        Arc::clone(&fake) as Arc<dyn Orders>,
        o.kernel,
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
        Arc::clone(&pki.trust),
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
        held_dir,
        order_path,
        relay_path,
        server,
        held,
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
        let (chain, key) = self.pki.int.leaf_der(san, &rcgen::PKCS_ML_DSA_87);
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
        RunUp::Order(RunOrder {
            invocation: invocation_of(&ob).unwrap(),
            obligation: ob,
            pull: Some(hex(PULL)),
            proxy: proxy.then(|| hex(IDENT)),
            ticket,
            scope: maknae_proto::desired::WorkScope {
                uid: me(),
                agent: None,
                task: None,
            },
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
                cause: Some(NotStartedCause::Runtime {
                    step: maknae_proto::component::RuntimeStep::Create,
                    stderr: ReportText::scrub(format!("Error: sentinel-874 {IDENT}").as_bytes()),
                }),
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
                cause: Some(NotStartedCause::Runtime {
                    step: maknae_proto::component::RuntimeStep::Create,
                    stderr: ReportText::scrub(format!("Error: sentinel-874 {IDENT}").as_bytes()),
                }),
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
    for up in [RunUp::Stop, RunUp::Delivered, RunUp::Control] {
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
        "stdin.sha256".into(),
        WireAttr::Str(crate::gate::sha256_hex(b"sentinel-874-stdin")),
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
    let live = h.server.running().get(&inv).cloned().unwrap();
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
