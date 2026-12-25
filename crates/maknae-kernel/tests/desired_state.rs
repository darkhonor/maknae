//! The control plane end to end (#875): the real kernel handler and its links, the real order
//! servers, the real Egress Daemon and the real proxy, over in-process sockets.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::Records;
use maknae_config::AgentId;
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rcgen;
use maknae_kernel::desired::{Component, ControlForTest, Desired, StandingDial, StandingIo};
use maknae_kernel::launch_order::{BoxFuture, LaunchError, Launching, MemberDial, RunnerTarget};
use maknae_kernel::{AgentAdmission, ManualClock, MemTaskBlobs, TaskStore};
use maknae_launch_gate::ordered::{
    Launch, LaunchFailure, OrderServer, OrderedRequest, Orders, Serves, Started, Subject,
};
use maknae_launch_gate::{AbortOnDrop, Gate, ToolOutput};
use maknae_proto::desired::{AgentResource, Applied, Resource, TaskRun};
use maknae_proto::launch_wire::{LaunchRefusalCode, WireExit};
use maknae_proto::run_order::{RunDown, RunOutput};
use maknae_proto::{
    FrameClass, InvocationId, Payload, RespResult, SecretText, TaskId, TaskSubmission, Verb,
    WireAttr, WireObligation,
};
use maknae_vault::test_pki::TestCa;
use maknae_vault::{
    Audience, AuthenticatedStream, ControlTrust, KernelOnly, MemberEnd, Plane, PlaneClient,
    PlaneListener, Role, SanRule, ServerIdentity,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TD: &str = maknae_vault::test_pki::TRUST_DOMAIN;
const HOBI_UID: u32 = 12_101;
const SUGA_UID: u32 = 12_102;
const JIN_UID: u32 = 12_103;
const WITHIN: Duration = Duration::from_secs(15);
const AFTER_STOP: &[u8] = b"sentinel-875-after-stop";
const ENTRY: &str = "sentinel-875-net";

fn me() -> u32 {
    maknae_io::effective_uid()
}

fn agent(id: &str) -> AgentId {
    AgentId::parse(id).unwrap()
}

fn uid_of(id: &str) -> u32 {
    match id {
        "hobi" => HOBI_UID,
        "suga" => SUGA_UID,
        _ => JIN_UID,
    }
}

fn secret(s: &str) -> SecretText {
    SecretText::from(maknae_io::Zeroizing::new(s.into()))
}

/// A session id no other connection of this run holds, as the accept loop gives out.
fn next_session() -> u64 {
    static LAST: AtomicU64 = AtomicU64::new(0);
    LAST.fetch_add(1, Ordering::SeqCst) + 1
}

fn now_secs() -> i64 {
    maknae_io::now_since_epoch().unwrap().as_secs() as i64
}

/// Waits, at most [`WITHIN`], until `holds`.
async fn until(what: &str, holds: impl FnMut() -> bool) {
    until_within(what, WITHIN, holds).await;
}

async fn until_within(what: &str, within: Duration, mut holds: impl FnMut() -> bool) {
    let by = Instant::now() + within;
    while !holds() {
        assert!(Instant::now() < by, "not within {within:?}: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The enrolled agents and the contained uids, as the installed policy names them.
#[derive(Default)]
struct View {
    agents: Mutex<BTreeMap<AgentId, u32>>,
    contained: Mutex<BTreeSet<u32>>,
}

impl maknae_kernel::EnrollmentView for View {
    fn agent_uid(&self, id: &AgentId) -> Option<u32> {
        self.agents.lock().unwrap().get(id).copied()
    }
    fn agents(&self) -> Vec<(AgentId, u32)> {
        self.agents
            .lock()
            .unwrap()
            .iter()
            .map(|(a, u)| (a.clone(), *u))
            .collect()
    }
    fn is_enrolled(&self, uid: u32) -> bool {
        self.agents.lock().unwrap().values().any(|u| *u == uid)
    }
    fn contained(&self, uid: u32) -> bool {
        self.contained.lock().unwrap().contains(&uid)
    }
    fn contained_uids(&self) -> BTreeSet<u32> {
        self.contained.lock().unwrap().clone()
    }
    fn unresolved(&self, _: u32) -> bool {
        false
    }
    fn board(&self, _: &AgentId) -> bool {
        false
    }
}

/// The control plane's CA, its intermediate, and the kernel's own client.
struct Pki {
    root: TestCa,
    int: TestCa,
    trust: Arc<ControlTrust>,
    _client_dir: tempfile::TempDir,
    client: Arc<PlaneClient>,
}

impl Pki {
    fn new() -> Pki {
        maknae_crypto::init().unwrap();
        let root = TestCa::new(PlaneKey::MlDsa87);
        let int = root.intermediate("maknae-int", &rcgen::PKCS_ML_DSA_87);
        let trust = ControlTrust::from_pin(&root.pin_over(&int)).unwrap();
        let (client_dir, client) = kernel_client(&root, &int);
        client.install_identity_for_test(int.leaf(
            &Plane::Kernel.uri_san(TD),
            PlaneKey::MlDsa87,
            None,
        ));
        Pki {
            root,
            int,
            trust,
            _client_dir: client_dir,
            client,
        }
    }

    fn leaf(
        &self,
        san: &str,
    ) -> (
        Vec<maknae_crypto::rustls::pki_types::CertificateDer<'static>>,
        Vec<u8>,
    ) {
        self.int.leaf_der(san, &rcgen::PKCS_ML_DSA_87)
    }

    /// A control listener at `path` under `served`'s leaf, admitting the kernel alone.
    fn listener(&self, path: &Path, served: Plane) -> PlaneListener {
        let _ = std::fs::remove_file(path);
        let fd = OwnedFd::from(std::os::unix::net::UnixListener::bind(path).unwrap());
        let (chain, key) = self.leaf(&served.uri_san(TD));
        PlaneListener::control_from_inherited(
            fd,
            ServerIdentity::from_leaf_for_test(chain, key),
            Arc::clone(&self.trust),
            SanRule::for_plane(Plane::Kernel, TD),
        )
        .unwrap()
    }

    /// The kernel's dial to the member `role` at `path`, under `dir`.
    fn end(&self, role: Role, dir: &Path) -> MemberEnd {
        MemberEnd::new(role, me())
            .unwrap()
            .with_walk_for_test(dir, me())
    }
}

/// A plane client as `maknaed` builds it, from a config naming the test domain.
fn kernel_client(root: &TestCa, int: &TestCa) -> (tempfile::TempDir, Arc<PlaneClient>) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    std::fs::create_dir_all(p.join("tls")).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    let yaml = format!("core:\n  deployment_id: {TD}\nvault:\n  addr: https://127.0.0.1:1\n");
    std::fs::write(p.join("maknae.yaml"), yaml).unwrap();
    std::fs::set_permissions(
        p.join("maknae.yaml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::write(p.join("tls/maknae-root-ca.crt"), root.pem()).unwrap();
    std::fs::write(p.join("tls/maknae-int-ca.crt"), int.pem()).unwrap();
    let params = rcgen::CertificateParams::new(vec!["ca.test".to_string()]).unwrap();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    std::fs::write(
        p.join("tls/vault-ca.crt"),
        params.self_signed(&key).unwrap().pem(),
    )
    .unwrap();
    let doc = maknae_config::load_config(
        p,
        &[maknae_config::SectionSpec {
            name: "vault".to_string(),
            required: true,
        }],
    )
    .unwrap();
    let token =
        maknae_io::MaknaeSecret::vault_token(maknae_io::Zeroizing::new("hvs.sentinel-875".into()))
            .unwrap();
    let client = PlaneClient::for_user(&doc, p, token).unwrap();
    (dir, Arc::new(client))
}

/// A member whose link the test can sever: while down, the kernel cannot reach it and the
/// session it had is cut, as a partition would; the member itself keeps running. It can also
/// garble the next state the kernel sends, keeping the frame's length.
struct Severable {
    inner: Arc<dyn StandingDial>,
    down: tokio::sync::watch::Sender<bool>,
    garble: Arc<AtomicBool>,
    mute: Arc<AtomicBool>,
}

impl Severable {
    fn new(inner: Arc<dyn StandingDial>) -> Arc<Severable> {
        Arc::new(Severable {
            inner,
            down: tokio::sync::watch::channel(false).0,
            garble: Arc::default(),
            mute: Arc::default(),
        })
    }

    fn set_down(&self, down: bool) {
        self.down.send_replace(down);
    }

    fn garble_next_state(&self) {
        self.garble.store(true, Ordering::SeqCst);
    }

    /// The member hears the kernel but nothing it answers arrives.
    fn mute(&self) {
        self.mute.store(true, Ordering::SeqCst);
    }
}

/// Carries the member's answers to the kernel, dropping them while `mute` is set.
async fn upstream(
    mut from: tokio::io::ReadHalf<StandingIo>,
    mut to: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    mute: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = from.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        if !mute.load(Ordering::SeqCst) {
            to.write_all(&buf[..n]).await?;
        }
    }
}

/// Carries the kernel's frames to the member, garbling the first state while `garble` is set.
async fn downstream(
    mut from: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    mut to: tokio::io::WriteHalf<StandingIo>,
    garble: Arc<AtomicBool>,
) -> std::io::Result<()> {
    loop {
        let mut head = [0u8; 4];
        from.read_exact(&mut head).await?;
        let mut body = vec![0u8; u32::from_be_bytes(head) as usize];
        from.read_exact(&mut body).await?;
        let state = matches!(
            ciborium::from_reader::<maknae_proto::desired::StandingDown, _>(body.as_slice()),
            Ok(maknae_proto::desired::StandingDown::State(_))
        );
        if state && garble.swap(false, Ordering::SeqCst) {
            body.fill(0xff);
        }
        to.write_all(&head).await?;
        to.write_all(&body).await?;
        to.flush().await?;
    }
}

impl StandingDial for Severable {
    fn open(&self) -> BoxFuture<'_, Result<StandingIo, String>> {
        Box::pin(async move {
            if *self.down.borrow() {
                return Err("severed".into());
            }
            let far = self.inner.open().await?;
            let (near, bridge) = tokio::io::duplex(1 << 20);
            let (far_r, far_w) = tokio::io::split(far);
            let (bridge_r, bridge_w) = tokio::io::split(bridge);
            let mut down = self.down.subscribe();
            let (garble, mute) = (Arc::clone(&self.garble), Arc::clone(&self.mute));
            tokio::spawn(async move {
                tokio::select! {
                    _ = downstream(bridge_r, far_w, garble) => {}
                    _ = upstream(far_r, bridge_w, mute) => {}
                    _ = down.wait_for(|d| *d) => {}
                }
            });
            Ok(Box::new(near) as StandingIo)
        })
    }
}

/// The kernel's order dial to a runner's sockets under a test directory.
struct RunnerSockets {
    end: MemberEnd,
    order: PathBuf,
    relay: PathBuf,
    client: Arc<PlaneClient>,
    trust: Arc<ControlTrust>,
    hold: Arc<RelayHold>,
}

/// Holds a runner's output on its way to the kernel while `held` is set.
#[derive(Default)]
struct RelayHold {
    held: tokio::sync::watch::Sender<bool>,
    waiting: AtomicUsize,
}

/// Carries a relay connection, holding what the runner sends while `hold` is held.
async fn carry(far: tokio::net::UnixStream, near: tokio::net::UnixStream, hold: Arc<RelayHold>) {
    let (mut far_r, mut far_w) = far.into_split();
    let (mut near_r, mut near_w) = near.into_split();
    let up = tokio::io::copy(&mut near_r, &mut far_w);
    let down = async {
        let mut held = hold.held.subscribe();
        let mut counted = false;
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = far_r.read(&mut buf).await?;
            if n == 0 {
                return near_w.shutdown().await;
            }
            if *held.borrow() && !counted {
                counted = true;
                hold.waiting.fetch_add(1, Ordering::SeqCst);
            }
            let _ = held.wait_for(|h| !*h).await;
            near_w.write_all(&buf[..n]).await?;
        }
    };
    let _ = tokio::join!(up, down);
}

impl MemberDial for RunnerSockets {
    fn order(&self) -> BoxFuture<'_, Result<AuthenticatedStream, LaunchError>> {
        Box::pin(async move {
            self.end
                .connect(&self.order, &self.client, &self.trust)
                .await
                .map_err(|e| LaunchError::Dial(format!("{e:?}")))
        })
    }

    fn relay(&self) -> BoxFuture<'_, Result<tokio::net::UnixStream, LaunchError>> {
        Box::pin(async move {
            let far = self
                .end
                .connect_relay(&self.relay)
                .await
                .map_err(|e| LaunchError::Dial(format!("{e:?}")))?;
            let (near, bridge) =
                tokio::net::UnixStream::pair().map_err(|e| LaunchError::Dial(e.to_string()))?;
            tokio::spawn(carry(far, bridge, Arc::clone(&self.hold)));
            Ok(near)
        })
    }
}

/// What a runner's launches did. A launch runs until it is killed, or until `exit` is sent,
/// when it exits 0 having written [`AFTER_STOP`].
#[derive(Default)]
struct Launches {
    ordered: AtomicUsize,
    started: AtomicUsize,
    exit: tokio::sync::Notify,
    finished: AtomicUsize,
    proxy_identities: Mutex<Vec<String>>,
}

impl Launches {
    fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }

    /// Every order that reached the runner, started or refused.
    fn ordered(&self) -> usize {
        self.ordered.load(Ordering::SeqCst)
    }

    /// Every launch started so far exits with its output, as a tool that finishes would.
    fn finish(&self) {
        self.finished.store(self.started(), Ordering::SeqCst);
        self.exit.notify_waiters();
    }

    fn identity(&self, n: usize) -> String {
        self.proxy_identities.lock().unwrap()[n].clone()
    }
}

/// A launch and its place in the order they started.
struct Run(Arc<Launches>, usize);

impl Started for Run {
    fn wait(&mut self) -> maknae_launch_gate::ordered::BoxFuture<'_, Result<i32, LaunchFailure>> {
        Box::pin(async move {
            loop {
                let notified = self.0.exit.notified();
                if self.0.finished.load(Ordering::SeqCst) > self.1 {
                    break;
                }
                notified.await;
            }
            Ok(0)
        })
    }

    fn output(&mut self) -> ToolOutput {
        ToolOutput {
            stdout: maknae_io::Zeroizing::new(AFTER_STOP.to_vec()),
            stderr: maknae_io::Zeroizing::new(Vec::new()),
            cut: false,
        }
    }

    fn kill(&mut self) -> maknae_launch_gate::ordered::BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

struct Script(Arc<Launches>);

impl Launch for Script {
    fn start<'a>(
        &'a self,
        request: OrderedRequest<'a>,
    ) -> maknae_launch_gate::ordered::BoxFuture<'a, Result<Box<dyn Started>, LaunchFailure>> {
        if let Some(id) = request.credentials.credentials().proxy_identity() {
            self.0
                .proxy_identities
                .lock()
                .unwrap()
                .push(String::from_utf8(id.to_vec()).unwrap());
        }
        let n = self.0.started.fetch_add(1, Ordering::SeqCst);
        let run = Run(Arc::clone(&self.0), n);
        Box::pin(async move { Ok(Box::new(run) as Box<dyn Started>) })
    }
}

/// The member's subjects: one real gate per uid, each over its own state directory.
struct Subjects {
    dir: PathBuf,
    trust: Arc<maknae_vault::TrustBundle>,
    gates: Mutex<BTreeMap<u32, Arc<Gate>>>,
    launches: Arc<Launches>,
    serves: Serves,
}

fn wall_ms() -> maknae_launch_gate::Clock {
    Arc::new(|| Some(maknae_io::now_since_epoch().ok()?.as_millis() as u64))
}

impl Orders for Subjects {
    fn subject(&self, signed: &WireObligation) -> Result<Subject, LaunchRefusalCode> {
        let Some(WireAttr::Int(uid)) = signed.params.get(maknae_proto::launch::SUBJECT_UID) else {
            return Err(LaunchRefusalCode::NotMine);
        };
        let uid = u32::try_from(*uid).map_err(|_| LaunchRefusalCode::NotMine)?;
        let gate = Arc::clone(self.gates.lock().unwrap().entry(uid).or_insert_with(|| {
            let state = self.dir.join(format!("gate-{uid}"));
            std::fs::create_dir(&state).unwrap();
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
            Arc::new(Gate::open(&state, Arc::clone(&self.trust), TD, uid, wall_ms()).unwrap())
        }));
        Ok(Subject {
            uid,
            gate,
            launch: Arc::new(Script(Arc::clone(&self.launches))),
        })
    }

    fn serves(&self) -> Serves {
        self.launches.ordered.fetch_add(1, Ordering::SeqCst);
        self.serves.clone()
    }
}

/// A rootful runner: the real order server over the real gate, serving its order and relay
/// sockets until it is stopped.
struct Runner {
    audience: Audience,
    server: Arc<OrderServer>,
    launches: Arc<Launches>,
    order: PathBuf,
    relay: PathBuf,
    dial: Arc<Severable>,
    hold: Arc<RelayHold>,
    serving: Mutex<Vec<AbortOnDrop>>,
}

impl Runner {
    fn start(pki: &Pki, dir: &Path, audience: Audience) -> Runner {
        let name = audience.as_str();
        let state = dir.join(format!("runner-{name}"));
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let held_dir = state.join("held");
        std::fs::create_dir(&held_dir).unwrap();
        std::fs::set_permissions(&held_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let anchor = maknae_io::open_anchor(
            &held_dir,
            maknae_io::AnchorRequired {
                owner: Some(me()),
                mode_mask: Some(0o077),
            },
            maknae_io::StrategyPref::Auto,
        )
        .unwrap();
        let held = Arc::new(
            maknae_launch_gate::held::HeldStore::open(anchor, wall_ms(), Arc::new(|_: &str| {}))
                .unwrap(),
        );
        let launches = Arc::new(Launches::default());
        let subjects = Arc::new(Subjects {
            dir: state.clone(),
            trust: pki.root.trust(),
            gates: Mutex::default(),
            launches: Arc::clone(&launches),
            serves: match audience {
                Audience::People => Serves::People,
                Audience::Agents => Serves::Agents,
            },
        });
        let server = OrderServer::new(
            subjects,
            KernelOnly::new(me(), false),
            held,
            Arc::new(maknae_io::RamLocks::process().clone()),
            Arc::new(|line: &str| eprintln!("runner: {line}")),
            maknae_launch_gate::ordered::relay_peer(),
            Duration::from_secs(10),
        );
        let order = dir.join(format!("{name}.sock"));
        let relay = dir.join(format!("{name}-relay.sock"));
        let sockets = Arc::new(RunnerSockets {
            end: pki.end(Role::Runner(audience), dir),
            order: order.clone(),
            relay: relay.clone(),
            client: Arc::clone(&pki.client),
            trust: Arc::clone(&pki.trust),
            hold: Arc::default(),
        });
        let dial = Severable::new(maknae_kernel::desired::order_endpoint(
            sockets as Arc<dyn MemberDial>,
        ));
        let runner = Runner {
            audience,
            server,
            launches,
            order,
            relay,
            dial,
            hold: Arc::default(),
            serving: Mutex::default(),
        };
        runner.serve(pki);
        runner
    }

    fn serve(&self, pki: &Pki) {
        let listener = pki.listener(&self.order, Plane::Runner(self.audience));
        let _ = std::fs::remove_file(&self.relay);
        let relays = tokio::net::UnixListener::bind(&self.relay).unwrap();
        *self.serving.lock().unwrap() = vec![
            AbortOnDrop::spawn({
                let server = Arc::clone(&self.server);
                async move {
                    server.serve_orders(listener).await;
                }
            }),
            AbortOnDrop::spawn({
                let server = Arc::clone(&self.server);
                async move {
                    server.serve_relays(relays).await;
                }
            }),
        ];
    }

    fn target(&self, pki: &Pki, dir: &Path) -> Arc<RunnerTarget> {
        Arc::new(RunnerTarget::new(
            self.audience,
            Arc::new(RunnerSockets {
                end: pki.end(Role::Runner(self.audience), dir),
                order: self.order.clone(),
                relay: self.relay.clone(),
                client: Arc::clone(&pki.client),
                trust: Arc::clone(&pki.trust),
                hold: Arc::clone(&self.hold),
            }),
        ))
    }

    fn running(&self, invocation: &InvocationId) -> bool {
        self.server.running_ids().contains(invocation)
    }

    /// The runner stops hearing the kernel's state, so a stop sent now reaches it late.
    fn deafen(&self) {
        self.dial.set_down(true);
    }

    /// Each of the `n` running launches exits with its output, which waits on its way to the
    /// kernel until [`Runner::release_output`].
    async fn exit_held(&self, n: usize) {
        self.hold.held.send_replace(true);
        let before = self.hold.waiting.load(Ordering::SeqCst);
        self.launches.finish();
        until("the launches' output waits on its way", || {
            self.hold.waiting.load(Ordering::SeqCst) >= before + n
        })
        .await;
    }

    /// The held output reaches the kernel.
    fn release_output(&self) {
        self.hold.held.send_replace(false);
    }
}

/// Opens any sealed key as a fixed provider key.
struct Key;

impl maknae_deputy::unseal::KeyOpener for Key {
    async fn open(
        &self,
        _: &[u8],
        _: &maknae_deputy::unseal::OpenRequest<'_>,
    ) -> Result<maknae_io::MaknaeSecret, maknae_deputy::unseal::OpenFailure> {
        Ok(
            maknae_io::MaknaeSecret::new(maknae_io::Zeroizing::new("sk-test-not-real".into()))
                .unwrap(),
        )
    }
}

/// A provider that reads each request and never answers; it counts the requests it saw and
/// the connections the Egress Daemon closed.
struct Provider {
    endpoint: String,
    seen: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
    held: Arc<Mutex<Vec<std::net::TcpStream>>>,
}

impl Provider {
    fn start() -> Provider {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/v1", l.local_addr().unwrap());
        let (seen, closed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let held: Arc<Mutex<Vec<std::net::TcpStream>>> = Arc::default();
        let (s, c, h) = (Arc::clone(&seen), Arc::clone(&closed), Arc::clone(&held));
        std::thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(mut stream) = stream else { return };
                h.lock().unwrap().push(stream.try_clone().unwrap());
                let (s, c) = (Arc::clone(&s), Arc::clone(&c));
                std::thread::spawn(move || {
                    use std::io::Read;
                    let mut buf = [0u8; 8192];
                    let mut told = false;
                    loop {
                        match stream.read(&mut buf) {
                            Ok(0) | Err(_) => {
                                c.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                            Ok(_) if !told => {
                                told = true;
                                s.fetch_add(1, Ordering::SeqCst);
                            }
                            Ok(_) => {}
                        }
                    }
                });
            }
        });
        Provider {
            endpoint,
            seen,
            closed,
            held,
        }
    }
}

impl Drop for Provider {
    /// Hangs up every call it holds, so no egress call outlives the test.
    fn drop(&mut self) {
        for stream in self.held.lock().unwrap().drain(..) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// The real Egress Daemon on its frame and control sockets.
struct Egress {
    frames: PathBuf,
    control: PathBuf,
    served: Mutex<Option<maknae_egress::test_support::Served>>,
    dial: Arc<Severable>,
}

impl Egress {
    fn start(pki: &Pki, dir: &Path) -> Egress {
        let frames = dir.join("egress.sock");
        let control = dir.join("egress-control.sock");
        let end = pki.end(Role::Egress, dir);
        let dial = Severable::new(maknae_kernel::desired::plane_endpoint(
            end,
            control.clone(),
            Arc::clone(&pki.client),
            Arc::clone(&pki.trust),
        ));
        let egress = Egress {
            frames,
            control,
            served: Mutex::default(),
            dial,
        };
        egress.serve(pki, (None, None));
        egress
    }

    fn serve(&self, pki: &Pki, frames: maknae_egress::test_support::Answerers) {
        for path in [&self.frames, &self.control] {
            let _ = std::fs::remove_file(path);
        }
        let (chain, key) = pki.leaf(&Plane::Egress.uri_san(TD));
        let served = maknae_egress::test_support::serve(
            std::os::unix::net::UnixListener::bind(&self.frames).unwrap(),
            std::os::unix::net::UnixListener::bind(&self.control).unwrap(),
            maknae_egress::test_support::ControlPlane {
                chain,
                key,
                trust: Arc::clone(&pki.trust),
                kernel: SanRule::for_plane(Plane::Kernel, TD),
            },
            maknae_config::EgressBounds {
                call_timeout_ms: 30_000,
                kv_mount: "maknae-kv".into(),
                user_prefix: common::TEST_USER_PREFIX.into(),
                agent_prefix: Some("maknae/agents".into()),
                vault_addr: "https://vault.example:8200".into(),
            },
            Key,
            frames,
        )
        .unwrap();
        *self.served.lock().unwrap() = Some(served);
    }

    fn stop(&self) {
        self.served.lock().unwrap().take();
    }

    fn client(&self) -> Arc<dyn maknae_kernel::Egress> {
        Arc::new(maknae_kernel::SocketEgress::new(
            self.frames.clone(),
            me(),
            Duration::from_secs(200),
            maknae_kernel::EGRESS_MAX_REPLY_FRAME_BYTES,
        ))
    }
}

/// `frame`, written straight to the Egress Daemon as the kernel writes it, and its reply.
fn egress_send(
    frames: &Path,
    frame: &maknae_proto::EgressFrame,
) -> maknae_proto::EgressSocketReply {
    use std::io::{Read, Write};
    let body =
        maknae_proto::encode_egress_frame(frame, maknae_proto::EGRESS_REQUEST_FRAME_ENCODE_BYTES)
            .unwrap();
    let mut s = std::os::unix::net::UnixStream::connect(frames).unwrap();
    s.set_read_timeout(Some(WITHIN)).unwrap();
    s.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
    s.write_all(&body).unwrap();
    let mut len = [0u8; 4];
    s.read_exact(&mut len).unwrap();
    let mut reply = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut reply).unwrap();
    maknae_proto::decode_egress_socket_reply(&reply).unwrap()
}

/// A prompt frame for `scope`, written straight to the Egress Daemon, and its reply. Its
/// deadline is too short for any call, so one egress does not stop is refused before sending.
fn egress_frame(
    frames: &Path,
    scope: maknae_proto::desired::WorkScope,
    endpoint: &str,
) -> maknae_proto::EgressSocketReply {
    let request = maknae_proto::EgressFrameRequest {
        deadline_ms: Some(1),
        destination: "provider:openai".into(),
        endpoint: endpoint.into(),
        model: common::TEST_MODEL.into(),
        key_vault_path: format!(
            "{}/{}/openai",
            common::TEST_USER_PREFIX,
            common::euid_name()
        ),
        key_field: "api_key".into(),
        reasoning_effort: None,
        conversation: "conv1".into(),
        scope,
        turns: vec![maknae_proto::Turn::User {
            content: vec![maknae_proto::ContentBlock::Text {
                text: secret("sentinel-875-direct"),
            }],
        }],
        output_tokens: None,
        output_tokens_field: None,
        web_tools: maknae_proto::WebTools::default(),
        menu: maknae_proto::forms::MenuFrame::default(),
        sealed_key: maknae_proto::SealedKey::new(vec![7u8; maknae_proto::SEALED_KEY_MIN_BYTES])
            .unwrap(),
    };
    egress_send(frames, &maknae_proto::EgressFrame::Prompt(request))
}

fn persons_scope(uid: u32) -> maknae_proto::desired::WorkScope {
    maknae_proto::desired::WorkScope {
        uid,
        agent: None,
        task: None,
    }
}

/// A server that echoes what each tunnel sends.
async fn echo() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// The real proxy: its engine on a loopback port, asking the kernel's proxy socket, and its
/// control endpoint. Each connection is owned by `owner`.
struct Proxy {
    addr: SocketAddr,
    control: PathBuf,
    owner: Arc<AtomicU32>,
    served: Mutex<Option<maknae_proxy::test_support::Served>>,
    dial: Arc<Severable>,
}

impl Proxy {
    async fn bind(pki: &Pki, dir: &Path) -> Proxy {
        let listen = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listen.local_addr().unwrap();
        drop(listen);
        let control = dir.join("proxy-control.sock");
        let dial = Severable::new(maknae_kernel::desired::plane_endpoint(
            pki.end(Role::Proxy, dir),
            control.clone(),
            Arc::clone(&pki.client),
            Arc::clone(&pki.trust),
        ));
        Proxy {
            addr,
            control,
            owner: Arc::new(AtomicU32::new(me())),
            served: Mutex::default(),
            dial,
        }
    }

    async fn serve(&self, pki: &Pki, kernel: &Path) {
        let listen = tokio::net::TcpListener::bind(self.addr).await.unwrap();
        let owner = Arc::clone(&self.owner);
        let served = maknae_proxy::test_support::serve(
            listen,
            kernel.to_path_buf(),
            pki.listener(&self.control, Plane::Proxy),
            me(),
            Arc::new(move |_, _, _| Ok(owner.load(Ordering::SeqCst))),
        )
        .unwrap();
        *self.served.lock().unwrap() = Some(served);
    }

    /// A CONNECT to `target` under `identity`: the open tunnel, or the proxy's answer.
    async fn tunnel(
        &self,
        target: SocketAddr,
        identity: &str,
    ) -> Result<tokio::net::TcpStream, String> {
        let mut s = tokio::net::TcpStream::connect(self.addr).await.unwrap();
        let auth = base64(format!("maknae:{identity}").as_bytes());
        let ask = format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
        );
        s.write_all(ask.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match tokio::time::timeout(WITHIN, s.read(&mut b)).await {
                Ok(Ok(1)) => head.push(b[0]),
                _ => break,
            }
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        if !head.starts_with("HTTP/1.1 200") {
            return Err(head);
        }
        s.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        Ok(s)
    }
}

fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            match i <= chunk.len() {
                true => out.push(char::from(ABC[(n >> (18 - 6 * i) & 63) as usize])),
                false => out.push('='),
            }
        }
    }
    out
}

/// Whether the peer closed `s` within [`WITHIN`].
async fn closed(s: &mut tokio::net::TcpStream) -> bool {
    let mut b = [0u8; 64];
    matches!(
        tokio::time::timeout(WITHIN, s.read(&mut b)).await,
        Ok(Ok(0) | Err(_))
    )
}

/// Signs with the launch CA's kernel leaf, so the runners' gates verify what it orders.
struct CaSigner(maknae_vault::PlaneIdentity);

impl maknae_kernel::TaskSigner for CaSigner {
    fn sign(
        &self,
        task: maknae_proto::TaskObject,
    ) -> Result<maknae_proto::SignedTask, maknae_kernel::TaskRefusal> {
        maknae_vault::task_sig::sign_task(&self.0, task)
            .map_err(|_| maknae_kernel::TaskRefusal::Unsigned)
    }
    fn sign_addendum(
        &self,
        addendum: maknae_proto::TaskAddendum,
    ) -> Result<maknae_proto::SignedAddendum, maknae_kernel::TaskRefusal> {
        maknae_vault::task_sig::sign_addendum(&self.0, addendum)
            .map_err(|_| maknae_kernel::TaskRefusal::Unsigned)
    }
    fn current_leaf(&self) -> Option<[u8; 32]> {
        maknae_vault::task_sig::identity_fingerprint(&self.0).ok()
    }
    fn sign_launch(
        &self,
        ob: WireObligation,
    ) -> Result<WireObligation, maknae_kernel::TaskRefusal> {
        maknae_vault::launch_sig::sign_launch(&self.0, ob)
            .map_err(|_| maknae_kernel::TaskRefusal::Unsigned)
    }
}

struct AgentFacts {
    user: String,
    dir: PathBuf,
}

impl maknae_kernel::SessionFacts for AgentFacts {
    fn membership(
        &self,
        _: maknae_kernel::Admission,
        _: u32,
    ) -> Result<maknae_kernel::Membership, maknae_kernel::AuthzError> {
        Ok(maknae_kernel::Membership {
            in_group: false,
            user: self.user.clone(),
            dir: self.dir.clone(),
        })
    }

    fn account(&self, _: u32) -> maknae_kernel::session_facts::AccountFact {
        maknae_kernel::session_facts::AccountFact::NotChecked(
            maknae_kernel::session_facts::NotCheckedWhy::Platform,
        )
    }
}

type Pdp = maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>;

fn agent_policy() -> String {
    format!(
        "schema_version: 1\nactions:\n  allow: [\"session.task\", \"tool.invoke\", \"session.prompt\", \"net.connect\"]\npermissions:\n  allow: [\"Tool({ENTRY} sentinel:run)\"]\ntaskers: [\"uid:{}\", \"agent:hobi\", \"agent:suga\", \"agent:jin\"]\n",
        me()
    )
}

const GRAMMAR: &str = "schema_version: 1\nprogram: sentinel\ntested: { version: \"1\", date: 2026-12-24 }\nshapes:\n  run:\n    description: \"Run.\"\n    class: read\n    argv: [run]\n";

fn tools(target: SocketAddr) -> String {
    format!(
        concat!(
            "schema_version: 1\n",
            "tools:\n",
            "  {entry}:\n",
            "    executes_workspace: false\n",
            "    image: {{ ref: \"registry.example/x@sha256:0000000000000000000000000000000000000000000000000000000000000000\" }}\n",
            "    network: {{ via: maknae-proxy, sites: [\"{target}\"] }}\n",
            "    workspace: none\n",
            "    output_to_model: redacted\n",
            "    commands:\n",
            "      sentinel: {{ grammar: sentinel, shapes: [run], timeout: 1m }}\n",
        ),
        entry = ENTRY,
        target = target,
    )
}

/// The policy files and the composed PDP over them: the test's euid and `nobody` are people
/// holding `user`, and each of `agents` is enrolled at its uid.
fn pdp(root: &Path, agents: &[&str], target: SocketAddr) -> Arc<Pdp> {
    let paths = maknae_authz_basic::PolicyPaths::in_dir(root);
    common::write_0640(
        &paths.authz,
        &format!(
            "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nroles:\n  user:\n    allow: [\"session.task\", \"tool.invoke\", \"session.prompt\", \"session.new\"]\n    permissions:\n      allow: [\"Tool({ENTRY} sentinel:run)\"]\ndestinations:\n  user:\n    allow: [\"provider:openai\"]\n"
        ),
    );
    common::write_0640(&paths.sensitive, common::EMPTY_SENSITIVE);
    let user = common::euid_name();
    common::write_0640(
        &paths.bindings,
        &format!("schema_version: 1\nbindings:\n  user: [\"{user}\", \"nobody\"]\n"),
    );
    let grammars = root.join(maknae_config::GRAMMARS_DIR);
    std::fs::create_dir(&grammars).unwrap();
    std::fs::set_permissions(&grammars, std::fs::Permissions::from_mode(0o750)).unwrap();
    common::write_0640(&grammars.join("sentinel.yaml"), GRAMMAR);
    common::write_0640(&root.join(maknae_config::TOOLS_FILE), &tools(target));
    let agents_dir = root.join(maknae_config::AGENTS_DIR);
    std::fs::create_dir_all(&agents_dir).unwrap();
    std::fs::set_permissions(&agents_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    for id in agents {
        enroll_files(root, id);
    }
    let basic = maknae_authz_basic::HermeticAuthorizer::new(
        paths,
        maknae_config::Principal {
            name: "operator".into(),
            uid: me() + 1,
        },
        maknae_config::TargetRequired {
            owner: None,
            mode_mask: Some(0o022),
            nlink_exactly_one: false,
            regular_file: true,
            max_bytes: None,
        },
        maknae_crypto::sha256,
    )
    .unwrap();
    basic.set_hosts(maknae_authz_basic::HostLookups {
        account: |uid| {
            let name = match uid {
                HOBI_UID => "hobi-svc",
                SUGA_UID => "suga-svc",
                JIN_UID => "jin-svc",
                _ => return Ok(None),
            };
            Ok(Some(maknae_io::HostAccount {
                uid,
                name: name.into(),
                primary_gid: uid,
                shell: "/usr/sbin/nologin".into(),
                dir: "/var/empty".into(),
                named_groups: Vec::new(),
            }))
        },
        daemons: || {
            Ok(maknae_io::DaemonFacts {
                uids: Vec::new(),
                gids: Vec::new(),
            })
        },
        group: |_| Ok(None),
    });
    basic.reload_from_file().unwrap();
    let us = &maknae_config::BasicPolicy;
    Arc::new(maknae_kernel::Composition::new(
        basic,
        maknae_kernel::CeilingAuthorizer::new(maknae_config::Ceiling::baseline_for(us), us),
    ))
}

fn enroll_files(root: &Path, id: &str) {
    let d = root.join(maknae_config::AGENTS_DIR).join(id);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o750)).unwrap();
    common::write_0640(
        &d.join(maknae_config::ENROLLMENT_FILE),
        &format!(
            "agent_id: {id}\naccount: {id}-svc\nuid: {}\nrole: user\n",
            uid_of(id)
        ),
    );
    common::write_0640(&d.join(maknae_config::POLICY_FILE), &agent_policy());
}

/// Every member, the kernel's world and its control plane.
struct Host {
    dir: tempfile::TempDir,
    pki: Pki,
    view: Arc<View>,
    pdp: Arc<Pdp>,
    clock: Arc<ManualClock>,
    blobs: MemTaskBlobs,
    control_blobs: MemTaskBlobs,
    admission: AgentAdmission,
    people: Runner,
    agents: Runner,
    egress: Egress,
    proxy: Proxy,
    provider: Provider,
    target: SocketAddr,
    control: Option<ControlForTest>,
    _sockets: Vec<AbortOnDrop>,
    epoch: u64,
    trail: Arc<Records>,
    proxy_up: bool,
}

impl Host {
    async fn start(agents: &[&str]) -> Host {
        Self::start_with(agents, |_| {}).await
    }

    async fn start_with(agents: &[&str], before: impl FnOnce(&mut Host)) -> Host {
        let dir = tempfile::Builder::new()
            .prefix("ds")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let pki = Pki::new();
        let target = echo().await;
        let root = dir.path().join("cfg");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let pdp = pdp(&root, agents, target);
        let view = Arc::new(View::default());
        for id in agents {
            view.agents.lock().unwrap().insert(agent(id), uid_of(id));
        }
        let people = Runner::start(&pki, dir.path(), Audience::People);
        let agents_runner = Runner::start(&pki, dir.path(), Audience::Agents);
        let egress = Egress::start(&pki, dir.path());
        let proxy = Proxy::bind(&pki, dir.path()).await;
        let clock = Arc::new(ManualClock::at(now_secs()));
        let blobs = MemTaskBlobs::default();
        let control_blobs = MemTaskBlobs::default();
        let trust = pki.root.trust();
        let launching = Launching {
            people: Some(people.target(&pki, dir.path())),
            agents: Some(agents_runner.target(&pki, dir.path())),
            verify: Some(Arc::new(move |ob: &WireObligation| {
                maknae_vault::launch_sig::verify_launch(
                    &trust,
                    TD,
                    ob,
                    maknae_io::now_since_epoch().unwrap(),
                )
                .is_ok()
            })),
            ..Launching::default()
        };
        let mut admission = AgentAdmission::none();
        admission.view = Arc::clone(&view) as Arc<dyn maknae_kernel::EnrollmentView>;
        admission.signer = Arc::new(CaSigner(pki.root.kernel(PlaneKey::MlDsa87, None)));
        admission.launching = launching;
        admission.pulls = maknae_kernel::Pulls {
            launch: Arc::new(std::sync::RwLock::new(Arc::new(
                maknae_config::LaunchFile {
                    mode: maknae_config::RuntimeMode::Rootful,
                    ..maknae_config::LaunchFile::default()
                },
            ))),
            proxy: Some(proxy.addr),
        };
        let mut host = Host {
            dir,
            pki,
            view,
            pdp,
            clock,
            blobs,
            control_blobs,
            admission,
            people,
            agents: agents_runner,
            egress,
            proxy,
            provider: Provider::start(),
            target,
            control: None,
            _sockets: Vec::new(),
            epoch: 0,
            trail: Records::new(0),
            proxy_up: true,
        };
        before(&mut host);
        let kernel = host.dir.path().join("proxy-kernel.sock");
        if host.proxy_up {
            host.proxy.serve(&host.pki, &kernel).await;
        }
        host.boot();
        host
    }

    /// The members the links dial, each the kernel's own dial behind its partition switch.
    fn dials(&self) -> BTreeMap<Component, Arc<dyn StandingDial>> {
        BTreeMap::from([
            (
                Component::Runner(Audience::People),
                Arc::clone(&self.people.dial) as Arc<dyn StandingDial>,
            ),
            (
                Component::Runner(Audience::Agents),
                Arc::clone(&self.agents.dial) as Arc<dyn StandingDial>,
            ),
            (
                Component::Egress,
                Arc::clone(&self.egress.dial) as Arc<dyn StandingDial>,
            ),
            (
                Component::Proxy,
                Arc::clone(&self.proxy.dial) as Arc<dyn StandingDial>,
            ),
        ])
    }

    /// Opens the stores and starts the control plane, as boot does, at a fresh epoch.
    fn boot(&mut self) {
        self.control = None;
        self._sockets.clear();
        self.epoch += 1;
        let desired = Arc::new(
            Desired::open(Box::new(self.control_blobs.clone()), self.epoch)
                .expect("the control store opens"),
        );
        let tasks = Arc::new(
            TaskStore::open(Box::new(self.blobs.clone()), self.clock.clone())
                .expect("the task store opens")
                .with_cut_log(Arc::clone(&desired) as Arc<dyn maknae_kernel::CutLog>),
        );
        self.admission.desired = Arc::clone(&desired);
        self.admission.tasks = Arc::clone(&tasks);
        self.admission.proxies = Arc::new(maknae_kernel::ProxyIdentities::new(64, 64));
        self.admission.launches = Arc::default();
        let control = maknae_kernel::desired::control_for_test(
            tasks,
            Arc::clone(&self.view) as Arc<dyn maknae_kernel::EnrollmentView>,
            desired,
            self.dials(),
        );
        let kernel = self.dir.path().join("proxy-kernel.sock");
        let _ = std::fs::remove_file(&kernel);
        let proxy_socket = control.serve_proxy(
            tokio::net::UnixListener::bind(&kernel).unwrap(),
            Arc::clone(&self.pdp),
            &self.admission,
            me(),
        );
        let components = self.dir.path().join("component.sock");
        let _ = std::fs::remove_file(&components);
        let component_socket = control.serve_components(
            tokio::net::UnixListener::bind(&components).unwrap(),
            Arc::clone(&self.pdp),
            Arc::clone(&self.admission.launches),
        );
        self._sockets = vec![proxy_socket, component_socket];
        self.admission
            .tasks
            .mark_stored_cuts(&self.admission.desired.stored_cuts());
        self.admission.tasks.close_all_due();
        self.control = Some(control);
    }

    fn severables(&self) -> [&Severable; 4] {
        [
            &self.people.dial,
            &self.agents.dial,
            &self.egress.dial,
            &self.proxy.dial,
        ]
    }

    /// No member hears the kernel until `hear_all`.
    fn deafen_all(&self) {
        for s in self.severables() {
            s.set_down(true);
        }
    }

    fn hear_all(&self) {
        for s in self.severables() {
            s.set_down(false);
        }
    }

    fn control(&self) -> &ControlForTest {
        self.control.as_ref().expect("the kernel is up")
    }

    fn root(&self) -> PathBuf {
        self.dir.path().join("cfg")
    }

    /// What a reload does after it installs: marks, follows, and performs the closes.
    fn refresh(&self) {
        self.admission.tasks.mark_unenrolled(&*self.view);
        self.control().follow();
        self.admission.tasks.close_all_due();
    }

    fn contain(&self, uid: u32) {
        self.view.contained.lock().unwrap().insert(uid);
        self.refresh();
    }

    fn release(&self, uid: u32) {
        self.view.contained.lock().unwrap().remove(&uid);
        self.refresh();
    }

    /// What `c`, which must be held, is told to stop.
    fn held(&self, c: &Component) -> Vec<Resource> {
        let state = self
            .admission
            .desired
            .member(c)
            .expect("the member is held");
        let stopped = state.borrow().stopped.clone();
        stopped
    }

    /// The generation published to `c` and whether its member has applied it.
    fn applied(&self, c: &Component) -> Option<(u64, u64)> {
        self.control().applied(c)
    }

    /// Waits until `c`'s member has applied a state past `above` that stops `stopped`, and
    /// returns its generation.
    async fn applied_past(&self, c: &Component, above: u64, stopped: &Resource) -> u64 {
        self.applied_where(c, above, &format!("stopping {stopped:?}"), |set| {
            set.contains(stopped)
        })
        .await
    }

    /// Waits until `c`'s member has applied a state past `above` whose stopped set meets
    /// `holds`, and returns its generation.
    async fn applied_where(
        &self,
        c: &Component,
        above: u64,
        what: &str,
        holds: impl Fn(&[Resource]) -> bool,
    ) -> u64 {
        until(&format!("{c:?} applies past {above} {what}"), || {
            let meets = self
                .admission
                .desired
                .member(c)
                .is_some_and(|state| holds(&state.borrow().stopped));
            self.applied(c)
                .is_some_and(|(g, a)| meets && g > above && a == g)
        })
        .await;
        self.generation(c)
    }

    /// Waits until each of `members` has applied a state covering the cut of `run`, while
    /// `run`'s agent, which has not polled, still owes it.
    async fn cut_applied(&self, run: &TaskRun, members: &[Component]) {
        until(&format!("{members:?} apply the cut of {run:?}"), || {
            let cut = self.admission.desired.stored_cuts();
            let owed = self.control().owed(&run.task);
            cut.iter().any(|(r, _)| r == run)
                && owed.is_some_and(|o| !o.is_empty() && members.iter().all(|c| !o.contains(c)))
        })
        .await;
    }

    /// The generation each of `members` is at now.
    fn generations(&self, members: &[Component]) -> Vec<u64> {
        members.iter().map(|c| self.generation(c)).collect()
    }

    /// The `control.violation` records the kernel wrote.
    fn violations(&self) -> usize {
        self.trail
            .snapshot()
            .iter()
            .filter(|r| r.event == "control.violation")
            .count()
    }

    fn generation(&self, c: &Component) -> u64 {
        self.applied(c).map_or(0, |(g, _)| g)
    }

    /// The members a person's stop reaches.
    fn persons_members(&self) -> [Component; 3] {
        [
            Component::Runner(Audience::People),
            Component::Egress,
            Component::Proxy,
        ]
    }

    /// The members an agent's or a task's stop reaches.
    fn agents_members(&self) -> [Component; 3] {
        [
            Component::Runner(Audience::Agents),
            Component::Egress,
            Component::Proxy,
        ]
    }

    fn cfg(&self) -> maknae_config::TransportConfig {
        let mut cfg = maknae_config::transport_from_section(None).unwrap();
        cfg.prompt_max_bytes = maknae_config::PROMPT_MAX_BYTES_FLOOR;
        cfg
    }

    fn live(&self) -> Arc<maknae_kernel::LiveConfig> {
        use maknae_config::Value;
        let set = maknae_config::providers_from_section(Some(&Value::Seq(vec![Value::Map(vec![
            ("name".into(), Value::Str("openai".into())),
            (
                "endpoint".into(),
                Value::Str(self.provider.endpoint.clone()),
            ),
            (
                "models".into(),
                Value::Seq(vec![Value::Str(common::TEST_MODEL.into())]),
            ),
        ])])))
        .unwrap();
        Arc::new(maknae_kernel::LiveConfig::new(
            Default::default(),
            Some(maknae_kernel::ProviderAuthority {
                set,
                user_prefix: common::TEST_USER_PREFIX.into(),
                agent_prefix: Some("maknae/agents".into()),
            }),
        ))
    }

    fn person_session(
        &self,
        uid: u32,
    ) -> (maknae_kernel::SessionRecord, Arc<maknae_kernel::FactsGate>) {
        let user = common::euid_name();
        let session = maknae_kernel::SessionRecord::for_test(uid, Some(user.clone()))
            .with_session_id(next_session());
        let gate = maknae_kernel::FactsGate::allow_as(Some(user), Some(self.root()));
        (session, gate)
    }

    fn agent_session(
        &self,
        id: &str,
    ) -> (maknae_kernel::SessionRecord, Arc<maknae_kernel::FactsGate>) {
        let mut session =
            maknae_kernel::SessionRecord::for_test(uid_of(id), Some(format!("{id}-svc")))
                .with_session_id(next_session());
        session.admission = maknae_kernel::Admission::EnrolledAgent;
        session.channel = maknae_kernel::SessionChannel::Agent {
            agent: agent(id),
            leaf_expires: Instant::now() + Duration::from_secs(3600),
        };
        let gate = maknae_kernel::FactsGate::for_test(
            Arc::new(AgentFacts {
                user: format!("{id}-svc"),
                dir: self.root(),
            }),
            Duration::from_secs(5),
        );
        (session, gate)
    }

    /// One connection served by the real kernel, with `body` written as its request.
    async fn connect(
        &self,
        session: maknae_kernel::SessionRecord,
        gate: Arc<maknae_kernel::FactsGate>,
        first: Option<First>,
        records: &Arc<Records>,
    ) -> Front {
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let conversations = common::seeded(session.uid, self.root().to_str().unwrap());
        let served = tokio::spawn(maknae_kernel::handle_with_attempt_caps(
            server,
            Some("spiffe://d/plane/cli".into()),
            Arc::new(session),
            gate,
            Arc::clone(records),
            self.cfg(),
            serde_json::json!({}),
            Arc::clone(&self.pdp),
            self.live(),
            Arc::new("basic+ceiling".into()),
            Arc::new("US".into()),
            Arc::new("ml-dsa-87".to_string()),
            Arc::new(None),
            self.egress.client(),
            Duration::from_secs(2),
            maknae_io::DelegatedFds::new(4),
            common::no_baseline(),
            maknae_kernel::AttemptCaps::default(),
            conversations,
            self.admission.clone(),
        ));
        match first {
            Some(First::Request(body)) => common::write_frame(&mut client, &body).await.unwrap(),
            Some(First::Control(body)) => {
                maknae_proto::write_frame(&mut client, FrameClass::Control, &body)
                    .await
                    .unwrap()
            }
            None => {}
        }
        Front { client, served }
    }

    async fn request(
        &self,
        session: (maknae_kernel::SessionRecord, Arc<maknae_kernel::FactsGate>),
        verb: Verb,
        task: Option<TaskId>,
        records: &Arc<Records>,
    ) -> Front {
        let body = maknae_proto::encode_request(&maknae_proto::Request {
            task,
            protocol_version: maknae_proto::PROTOCOL_VERSION,
            verb,
        })
        .unwrap();
        self.connect(session.0, session.1, Some(First::Request(body)), records)
            .await
    }

    /// One request and its one answer.
    async fn ask(
        &self,
        session: (maknae_kernel::SessionRecord, Arc<maknae_kernel::FactsGate>),
        verb: Verb,
        task: Option<TaskId>,
    ) -> RespResult {
        let records = Arc::clone(&self.trail);
        let mut front = self.request(session, verb, task, &records).await;
        let answer = front.answer().await;
        match answer {
            Some(RespResult::Err(e)) => panic!("refused: {e:?} {:?}", reasons(&records)),
            Some(answer) => answer,
            None => panic!("no answer: {:?}", reasons(&records)),
        }
    }

    async fn submit(&self, to: &str, prompt: &str) -> TaskId {
        match self
            .ask(self.person_session(me()), submit(to, prompt), None)
            .await
        {
            RespResult::Ok(Payload::TaskAccepted(v)) => v.task.to_id(),
            other => panic!("submit refused: {other:?}"),
        }
    }

    /// `by` submits a sub-task to `to` under its claimed `parent`.
    async fn sub_task(&self, by: &str, parent: TaskId, to: &str) -> TaskId {
        match self
            .ask(self.agent_session(by), submit(to, "sub"), Some(parent))
            .await
        {
            RespResult::Ok(Payload::TaskAccepted(v)) => v.task.to_id(),
            other => panic!("sub-task refused: {other:?}"),
        }
    }

    async fn claim(&self, id: &str) -> Option<TaskRun> {
        let claim = Verb::TaskClaim {
            seen_follow_ups: None,
        };
        match self.ask(self.agent_session(id), claim, None).await {
            RespResult::Ok(Payload::TaskDelivered(d)) => {
                let signed: maknae_proto::SignedTask =
                    ciborium::from_reader(d.signed.0.as_slice()).expect("a signed task");
                Some(TaskRun {
                    task: signed.task.task_id,
                    run: d.run,
                })
            }
            RespResult::Ok(Payload::TaskIdle) => None,
            other => panic!("claim: {other:?}"),
        }
    }

    async fn claimed(&self, id: &str) -> TaskRun {
        self.claim(id).await.expect("a task")
    }

    /// The person collects `task`'s report and acknowledges it, so its record is removed.
    async fn collect(&self, task: &TaskId) {
        self.collect_through(Some(task), &[*task]).await;
    }

    /// The person reads hobi's reports, `only` the one task's when set, and acknowledges them
    /// through the last of `tasks`.
    async fn collect_through(&self, only: Option<&TaskId>, tasks: &[TaskId]) {
        let collect = |after| Verb::TaskCollect {
            agent: "hobi".into(),
            after,
            task: only.map(maknae_proto::TaskRef::from_id),
        };
        self.ask(self.person_session(me()), collect(None), None)
            .await;
        let upto = tasks
            .iter()
            .filter_map(|t| self.admission.tasks.record(t).and_then(|r| r.rseq))
            .max();
        let upto = upto.expect("the closed tasks hold reports");
        let after = Some(maknae_proto::TaskCursor::from_seq(upto));
        self.ask(self.person_session(me()), collect(after), None)
            .await;
    }

    /// A stop whose answer may be a refusal: the task's close may fail after its cut.
    async fn stop_task_answered(&self, task: &TaskId) -> RespResult {
        let stop = Verb::TaskStop {
            task: maknae_proto::TaskRef::from_id(task),
        };
        let mut front = self
            .request(self.person_session(me()), stop, None, &self.trail)
            .await;
        front.answer().await.expect("an answer")
    }

    async fn stop_task(&self, task: &TaskId) {
        let stop = Verb::TaskStop {
            task: maknae_proto::TaskRef::from_id(task),
        };
        match self.ask(self.person_session(me()), stop, None).await {
            RespResult::Ok(Payload::TaskAcknowledged(_)) => {}
            other => panic!("stop: {other:?}"),
        }
    }

    /// A tool run, its launch started at the runner, and its tunnel open through the proxy.
    async fn launch(
        &self,
        session: (maknae_kernel::SessionRecord, Arc<maknae_kernel::FactsGate>),
        task: Option<TaskId>,
        runner: &Runner,
    ) -> Launched {
        let before = runner.launches.started();
        let owner = session.0.uid;
        let records = Arc::clone(&self.trail);
        let mut front = self.request(session, tool_run(), task, &records).await;
        match front.answer().await {
            Some(RespResult::Ok(Payload::RunCredentials { .. })) => {}
            other => panic!("no credentials asked: {other:?} {:?}", reasons(&records)),
        }
        front.client.write_all(&run_trailer().await).await.unwrap();
        let invocation = match front.answer().await {
            Some(RespResult::Ok(Payload::RunStarted { invocation, .. })) => invocation,
            other => panic!("not started: {other:?} {:?}", reasons(&records)),
        };
        until("the launch starts at the runner", || {
            runner.launches.started() > before
        })
        .await;
        self.proxy.owner.store(owner, Ordering::SeqCst);
        let identity = runner.launches.identity(before);
        let tunnel = match self.proxy_up {
            false => None,
            true => Some(
                self.proxy
                    .tunnel(self.target, &identity)
                    .await
                    .unwrap_or_else(|e| {
                        panic!(
                            "the tunnel opens: {e} {:?}",
                            self.control().records.records()
                        )
                    }),
            ),
        };
        Launched {
            front,
            tunnel,
            invocation,
        }
    }

    /// A prompt on `session`, read by the provider and not answered.
    async fn prompt(
        &self,
        session: (maknae_kernel::SessionRecord, Arc<maknae_kernel::FactsGate>),
        task: Option<TaskId>,
    ) -> Front {
        let before = self.provider.seen.load(Ordering::SeqCst);
        let records = Arc::clone(&self.trail);
        let front = self.request(session, prompt(), task, &records).await;
        until("the provider reads the prompt", || {
            self.provider.seen.load(Ordering::SeqCst) > before
        })
        .await;
        front
    }

    /// A state poll from `id`'s own session, answering `applied` at `received`.
    async fn poll(&self, id: &str, received: u64, applied: Applied) -> maknae_proto::StateResponse {
        let (mut session, gate) = self.agent_session(id);
        session.plane = maknae_kernel::ChannelPlane::Control;
        let body = maknae_proto::encode_control_request(&maknae_proto::ControlRequest {
            protocol_version: maknae_proto::PROTOCOL_VERSION,
            verb: maknae_proto::ControlVerb::StatePoll {
                epoch: self.admission.desired.epoch(),
                received,
                applied,
            },
        })
        .unwrap();
        let records = Arc::clone(&self.trail);
        let mut front = self
            .connect(session, gate, Some(First::Control(body)), &records)
            .await;
        let _ = front.client.shutdown().await;
        let caps = maknae_proto::FrameCaps {
            control: maknae_proto::control_state_cap(),
            attempt: 0,
            prompt: 0,
            launch_input: 0,
        };
        loop {
            let (class, body) = tokio::time::timeout(
                WITHIN,
                maknae_proto::read_frame_zeroizing(&mut front.client, &caps),
            )
            .await
            .expect("the poll is answered")
            .unwrap_or_else(|e| panic!("{e:?} {:?}", reasons(&records)));
            assert_eq!(class, FrameClass::Control);
            match maknae_proto::decode_control_down(&body).unwrap() {
                maknae_proto::ControlDown::State(reply) => return reply,
                maknae_proto::ControlDown::Ring => {}
            }
        }
    }

    /// `id` reads its state and applies it: what it was told to stop.
    async fn agent_applies(&self, id: &str) -> Vec<AgentResource> {
        let first = self.poll(id, 0, Applied::Nothing).await;
        let state = first.result.expect("a state");
        let applied = self
            .poll(id, state.generation, Applied::Through(state.generation))
            .await;
        assert!(applied.result.is_ok(), "{applied:?}");
        state.stopped
    }
}

/// The first frame a connection writes.
enum First {
    Request(Vec<u8>),
    Control(Vec<u8>),
}

/// One connection to the kernel, as its front end holds it.
struct Front {
    client: tokio::io::DuplexStream,
    served: tokio::task::JoinHandle<()>,
}

impl Front {
    async fn answer(&mut self) -> Option<RespResult> {
        let frame = tokio::time::timeout(WITHIN, common::read_frame(&mut self.client, 1 << 20))
            .await
            .expect("an answer within the bound")
            .ok()?;
        Some(maknae_proto::decode_response(&frame).unwrap().result)
    }

    /// What the kernel relays from here until it closes: each output frame, then the exit.
    async fn rest(&mut self) -> (Vec<RunOutput>, Option<RunDown>) {
        let mut output = Vec::new();
        loop {
            match tokio::time::timeout(
                WITHIN,
                maknae_vault::framed::read_framed::<RunOutput, _>(&mut self.client),
            )
            .await
            {
                Ok(Ok(RunOutput::End { .. })) => {
                    let exit = tokio::time::timeout(
                        WITHIN,
                        maknae_vault::framed::read_framed::<RunDown, _>(&mut self.client),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok);
                    return (output, exit);
                }
                Ok(Ok(frame)) => output.push(frame),
                Ok(Err(_)) => return (output, None),
                Err(_) => panic!("the kernel neither relayed nor closed within {WITHIN:?}"),
            }
        }
    }

    /// Whether the kernel ended the connection within the bound.
    async fn ended(&mut self) -> bool {
        let mut rest = Vec::new();
        tokio::time::timeout(WITHIN, self.client.read_to_end(&mut rest))
            .await
            .is_ok()
    }
}

/// A tool run in flight: its front end, its tunnel and its invocation at the runner.
struct Launched {
    front: Front,
    tunnel: Option<tokio::net::TcpStream>,
    invocation: InvocationId,
}

impl Launched {
    /// The kernel's side of the launch ends without a word, as when the kernel process ends:
    /// the runner keeps the launch, and only its state can stop it now.
    fn orphan(self) -> InvocationId {
        self.front.served.abort();
        self.invocation
    }

    /// Once a stop has cut it, and the runner has written its output and exited
    /// ([`Runner::exit_held`]): the front end sees none of that output and no exit, the
    /// tunnel is closed, and the runner holds the launch no more.
    async fn cut(mut self, runner: &Runner) {
        let (output, exit) = self.front.rest().await;
        let leaked = output.iter().any(|f| match f {
            RunOutput::Chunk { bytes, .. } => {
                bytes.0.windows(AFTER_STOP.len()).any(|w| w == AFTER_STOP)
            }
            RunOutput::End { .. } | RunOutput::Diagnostic(_) => true,
        });
        assert!(
            !leaked,
            "the runner's output after the stop reached the front end: {output:?}"
        );
        assert!(
            !matches!(exit, Some(RunDown::Exit(WireExit::Code(_)))),
            "the runner's exit after the stop reached the front end: {exit:?}"
        );
        if let Some(tunnel) = self.tunnel.as_mut() {
            assert!(closed(tunnel).await, "the tunnel is closed");
        }
        until("the runner holds the launch no more", || {
            !runner.running(&self.invocation)
        })
        .await;
    }

    /// It is not cut: the tunnel still carries bytes and the runner still holds it.
    async fn runs(&mut self, runner: &Runner) {
        if let Some(tunnel) = self.tunnel.as_mut() {
            tunnel.write_all(b"ping").await.unwrap();
            let mut back = [0u8; 4];
            tokio::time::timeout(WITHIN, tunnel.read_exact(&mut back))
                .await
                .expect("the tunnel answers")
                .unwrap();
            assert_eq!(&back, b"ping");
        }
        assert!(
            runner.running(&self.invocation),
            "the runner holds the launch"
        );
    }
}

fn reasons(records: &Records) -> Vec<(String, String, String)> {
    records
        .snapshot()
        .into_iter()
        .map(|r| (r.action, r.outcome.result, r.outcome.reason))
        .collect()
}

fn submit(to: &str, prompt: &str) -> Verb {
    Verb::TaskSubmit {
        task: TaskSubmission {
            schema: maknae_proto::TASK_SCHEMA.into(),
            version: maknae_proto::TASK_VERSION,
            agent: to.into(),
            ask: maknae_proto::Ask::Prompt {
                prompt: secret(prompt),
            },
            labels: maknae_proto::Labels {},
            bindings: vec![],
        },
        forge_tokens: maknae_proto::ForgeTokens::default(),
    }
}

fn tool_run() -> Verb {
    Verb::ToolRun {
        call: maknae_proto::ToolCall {
            entry: ENTRY.into(),
            program: Some("sentinel".into()),
            shape: "run".into(),
            slots: Default::default(),
        },
        conversation: None,
    }
}

fn prompt() -> Verb {
    Verb::SessionPrompt {
        conversation: common::CONV.into(),
        turns: vec![maknae_proto::Turn::User {
            content: vec![maknae_proto::ContentBlock::Text {
                text: secret("sentinel-875-prompt"),
            }],
        }],
        output_tokens: None,
        choice: Some(common::test_choice()),
    }
}

/// What a tool run sends after its request: no credentials, and no stdin or files.
async fn run_trailer() -> Vec<u8> {
    let mut out = Vec::new();
    maknae_launch_gate::credential_frame::write_credentials(
        &mut out,
        &maknae_io::credential::LaunchCredentials::new([0; 16]),
    )
    .await
    .unwrap();
    let inputs = maknae_proto::launch_wire::LaunchInputsWire {
        stdin: None,
        files: Vec::new(),
    };
    let mut cbor = Vec::new();
    ciborium::into_writer(&inputs, &mut cbor).unwrap();
    maknae_proto::write_frame(&mut out, FrameClass::LaunchInput, &cbor)
        .await
        .unwrap();
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn containing_a_person_cuts_their_prompt_session_launch_turn_and_tunnel_at_once() {
    let host = Host::start(&[]).await;
    let before = host.generations(&host.persons_members());
    let launched = host
        .launch(host.person_session(me()), None, &host.people)
        .await;
    let mut prompt = host.prompt(host.person_session(me()), None).await;
    let mut idle = host
        .connect(
            host.person_session(me()).0,
            host.person_session(me()).1,
            None,
            &Records::new(0),
        )
        .await;

    host.people.exit_held(1).await;
    host.contain(me());
    host.people.release_output();

    for (c, above) in host.persons_members().iter().zip(before) {
        host.applied_past(c, above, &Resource::User(me())).await;
    }
    assert!(prompt.ended().await, "the prompt ends");
    assert!(idle.ended().await, "the idle session ends");
    until("the provider's turn is closed", || {
        host.provider.closed.load(Ordering::SeqCst) >= 1
    })
    .await;
    launched.cut(&host.people).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_issued_while_a_member_is_down_is_applied_when_it_returns() {
    let host = Host::start(&[]).await;
    host.contain(JIN_UID);
    let before = host
        .applied_past(&Component::Egress, 0, &Resource::User(JIN_UID))
        .await;
    host.egress.stop();

    host.contain(me());
    host.egress.serve(&host.pki, (None, None));

    host.applied_past(&Component::Egress, before, &Resource::User(me()))
        .await;
    let seen = host.provider.seen.load(Ordering::SeqCst);
    assert_eq!(
        egress_frame(
            &host.egress.frames,
            persons_scope(me()),
            &host.provider.endpoint
        ),
        maknae_proto::EgressSocketReply::Stopped,
        "the returned member refuses the contained person's work"
    );
    assert_eq!(host.provider.seen.load(Ordering::SeqCst), seen);
}

#[tokio::test(flavor = "multi_thread")]
async fn unenrolling_an_agent_stops_its_launch_turn_and_tunnel_before_it_is_removed() {
    let host = Host::start(&["hobi", "suga"]).await;
    let task = host.submit("hobi", "a").await;
    assert_eq!(host.claimed("hobi").await.task, task);
    let before = host.generations(&host.agents_members());
    let launched = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;
    let mut turn = host.prompt(host.agent_session("hobi"), Some(task)).await;
    let hobi = agent("hobi");
    until("every member is linked", || {
        host.agents_members()
            .iter()
            .all(|c| host.control().linked(c))
    })
    .await;

    let removed =
        host.admission
            .while_removing(BTreeSet::from([(hobi.clone(), HOBI_UID)]), async {
                host.agents.launches.finish();
                let applied: Vec<bool> = host
                    .agents_members()
                    .iter()
                    .zip(&before)
                    .map(|(c, above)| {
                        let stopped = host.held(c).contains(&Resource::Agent("hobi".into()));
                        host.applied(c)
                            .is_some_and(|(g, a)| stopped && g > *above && a == g)
                    })
                    .collect();
                host.view.agents.lock().unwrap().remove(&hobi);
                host.refresh();
                applied
            });
    let applied = tokio::time::timeout(WITHIN, removed)
        .await
        .expect("the removal ends");
    assert_eq!(
        applied, [true; 3],
        "every member applied the stop before the removal"
    );
    assert!(turn.ended().await, "the turn ends");
    until("the provider's turn is closed", || {
        host.provider.closed.load(Ordering::SeqCst) >= 1
    })
    .await;
    until("nothing is held for the removed agent", || {
        host.applied(&Component::Agent {
            agent: hobi.clone(),
            uid: HOBI_UID,
        })
        .is_none()
            && host.admission.desired.stored_cuts().is_empty()
            && host.admission.desired.kernel().borrow().is_empty()
    })
    .await;
    launched.cut(&host.agents).await;
}

fn agent_stopped(set: &[AgentResource], run: &TaskRun) -> bool {
    set.contains(&AgentResource::Task(*run))
}

#[tokio::test(flavor = "multi_thread")]
async fn containing_an_agent_stops_it_everywhere_and_its_tasks_as_tasker_are_held() {
    let host = Host::start(&["hobi", "suga"]).await;
    let task = host.submit("hobi", "a").await;
    let hobis_run = host.claimed("hobi").await;
    let sub = host.sub_task("hobi", task, "suga").await;
    let sugas_run = host.claimed("suga").await;
    assert_eq!(sugas_run.task, sub);
    let before = host.generations(&host.agents_members());
    let hobis = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;
    let sugas = host
        .launch(host.agent_session("suga"), Some(sub), &host.agents)
        .await;
    let mut turn = host.prompt(host.agent_session("hobi"), Some(task)).await;

    host.agents.exit_held(2).await;
    host.contain(HOBI_UID);
    host.agents.release_output();

    for (c, above) in host.agents_members().iter().zip(before) {
        host.applied_where(c, above, "stopping hobi and suga's run", |set| {
            set.contains(&Resource::Agent("hobi".into()))
                && set.contains(&Resource::Task(sugas_run))
        })
        .await;
    }
    assert!(host
        .agent_applies("hobi")
        .await
        .contains(&AgentResource::Agent));
    assert!(agent_stopped(&host.agent_applies("suga").await, &sugas_run));
    assert!(turn.ended().await, "hobi's turn ends");
    until("the provider's turn is closed", || {
        host.provider.closed.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert_eq!(
        host.claim("suga").await,
        None,
        "the held task is not handed out"
    );
    assert_ne!(hobis_run, sugas_run);
    hobis.cut(&host.agents).await;
    sugas.cut(&host.agents).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tasker_stop_reaches_the_agent_the_runner_egress_and_the_proxy() {
    let host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    let run = host.claimed("hobi").await;
    let launched = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;
    let mut turn = host.prompt(host.agent_session("hobi"), Some(task)).await;

    host.agents.exit_held(1).await;
    host.stop_task(&task).await;
    host.agents.release_output();

    host.cut_applied(&run, &host.agents_members()).await;
    assert!(agent_stopped(&host.agent_applies("hobi").await, &run));
    until("the cut is retired", || {
        host.control().owed(&task).is_none()
    })
    .await;
    assert!(turn.ended().await, "the turn ends");
    until("the provider's turn is closed", || {
        host.provider.closed.load(Ordering::SeqCst) >= 1
    })
    .await;
    launched.cut(&host.agents).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_released_from_containment_works_at_once_with_no_violation() {
    let host = Host::start(&["hobi"]).await;
    host.contain(HOBI_UID);
    assert!(host
        .agent_applies("hobi")
        .await
        .contains(&AgentResource::Agent));
    let before = host.generations(&host.agents_members());

    host.release(HOBI_UID);

    for (c, above) in host.agents_members().iter().zip(before) {
        host.applied_where(c, above, "stopping nothing of hobi's", |set| {
            !set.contains(&Resource::Agent("hobi".into()))
        })
        .await;
    }
    let task = host.submit("hobi", "a").await;
    assert_eq!(host.claimed("hobi").await.task, task);
    let mut launched = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;
    let _turn = host.prompt(host.agent_session("hobi"), Some(task)).await;
    launched.runs(&host.agents).await;
    assert_eq!(host.violations(), 0, "{:?}", reasons(&host.trail));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_enrolled_after_boot_is_linked_and_stopped_like_the_rest() {
    let host = Host::start_with(&["hobi", "jin"], |h| {
        h.view.agents.lock().unwrap().remove(&agent("jin"));
    })
    .await;
    let jin = Component::Agent {
        agent: agent("jin"),
        uid: JIN_UID,
    };
    assert_eq!(host.applied(&jin), None, "jin is not enrolled at boot");

    host.view
        .agents
        .lock()
        .unwrap()
        .insert(agent("jin"), JIN_UID);
    host.refresh();
    until("jin is linked", || host.applied(&jin).is_some()).await;
    let task = host.submit("jin", "a").await;
    assert_eq!(host.claimed("jin").await.task, task);
    let before = host.generations(&host.agents_members());
    let launched = host
        .launch(host.agent_session("jin"), Some(task), &host.agents)
        .await;

    host.agents.exit_held(1).await;
    host.contain(JIN_UID);
    host.agents.release_output();

    for (c, above) in host.agents_members().iter().zip(before) {
        host.applied_past(c, above, &Resource::Agent("jin".into()))
            .await;
    }
    assert!(host
        .agent_applies("jin")
        .await
        .contains(&AgentResource::Agent));
    launched.cut(&host.agents).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_cuts_the_launches_of_a_three_level_chain_and_none_of_them_is_claimed_again() {
    let host = Host::start(&["hobi", "suga", "jin"]).await;
    let top = host.submit("hobi", "a").await;
    let hobis = host.claimed("hobi").await;
    let middle = host.sub_task("hobi", top, "suga").await;
    let sugas = host.claimed("suga").await;
    let bottom = host.sub_task("suga", middle, "jin").await;
    let jins = host.claimed("jin").await;
    let launches = [
        host.launch(host.agent_session("hobi"), Some(top), &host.agents)
            .await,
        host.launch(host.agent_session("suga"), Some(middle), &host.agents)
            .await,
        host.launch(host.agent_session("jin"), Some(bottom), &host.agents)
            .await,
    ];

    host.agents.exit_held(3).await;
    host.stop_task(&top).await;
    host.agents.release_output();

    for run in [hobis, sugas, jins] {
        host.cut_applied(&run, &host.agents_members()).await;
    }
    for (id, run) in [("hobi", hobis), ("suga", sugas), ("jin", jins)] {
        assert!(agent_stopped(&host.agent_applies(id).await, &run), "{id}");
        assert_eq!(host.claim(id).await, None, "{id} is handed nothing");
    }
    for launched in launches {
        launched.cut(&host.agents).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn lifting_a_containment_resumes_the_persons_work_and_their_held_tasks_wait_for_release() {
    let host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    let run = host.claimed("hobi").await;
    assert_eq!(run.task, task);
    host.contain(me());
    for c in host.agents_members() {
        host.applied_past(&c, 0, &Resource::Task(run)).await;
    }
    let before = host.generations(&host.persons_members());

    host.release(me());

    for (c, above) in host.persons_members().iter().zip(before) {
        host.applied_where(
            c,
            above,
            "stopping the held run but not the person",
            |set| !set.contains(&Resource::User(me())),
        )
        .await;
    }
    for c in host.agents_members() {
        assert!(
            host.held(&c).contains(&Resource::Task(run)),
            "{c:?} still stops the held run"
        );
    }
    assert_eq!(
        host.claim("hobi").await,
        None,
        "the held task waits for release"
    );
    let mut launched = host
        .launch(host.person_session(me()), None, &host.people)
        .await;
    let _turn = host.prompt(host.person_session(me()), None).await;
    launched.runs(&host.people).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_release_resumes_the_task_on_every_component() {
    let host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    let first = host.claimed("hobi").await;
    host.contain(me());
    for c in host.agents_members() {
        host.applied_past(&c, 0, &Resource::Task(first)).await;
    }
    host.release(me());
    let before = host.generations(&host.agents_members());

    host.admission
        .tasks
        .release(&task, &*host.view)
        .expect("the held task is released");
    host.refresh();

    for (c, above) in host.agents_members().iter().zip(before) {
        host.applied_where(c, above, "without the old run", |set| {
            !set.contains(&Resource::Task(first))
        })
        .await;
    }
    assert!(agent_stopped(&host.agent_applies("hobi").await, &first));
    until("the old cut is retired", || {
        host.control().owed(&task).is_none()
    })
    .await;
    assert!(!agent_stopped(&host.agent_applies("hobi").await, &first));
    let second = host.claimed("hobi").await;
    assert_eq!(second.task, task);
    assert!(second.run > first.run, "{second:?} after {first:?}");
    let mut launched = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;
    launched.runs(&host.agents).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_restart_keeps_every_generation_and_a_running_launch_is_still_stopped() {
    let mut host = Host::start(&["hobi"]).await;
    let first = host.submit("hobi", "a").await;
    let cut = host.claimed("hobi").await;
    host.stop_task(&first).await;
    host.cut_applied(&cut, &host.agents_members()).await;
    host.contain(SUGA_UID);
    host.applied_past(
        &Component::Runner(Audience::People),
        0,
        &Resource::User(SUGA_UID),
    )
    .await;
    let all = [
        Component::Runner(Audience::People),
        Component::Runner(Audience::Agents),
        Component::Egress,
        Component::Proxy,
    ];
    let before = host.generations(&all);
    let task = host.submit("hobi", "b").await;
    assert_eq!(host.claimed("hobi").await.task, task);
    let launched = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;

    host.deafen_all();
    let invocation = launched.orphan();
    host.contain(HOBI_UID);
    host.boot();
    host.hear_all();

    for (c, above) in host.agents_members().iter().zip(&before[1..]) {
        host.applied_past(c, *above, &Resource::Agent("hobi".into()))
            .await;
    }
    host.applied_where(&all[0], before[0] - 1, "keeping its generation", |set| {
        set.contains(&Resource::User(SUGA_UID))
    })
    .await;
    until("the restarted kernel's state stops the launch", || {
        !host.agents.running(&invocation)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_acknowledged_by_its_tasker_while_a_member_is_down_still_cuts_the_run_when_it_returns(
) {
    let host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    let run = host.claimed("hobi").await;
    let launched = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;

    host.agents.deafen();
    let invocation = launched.orphan();
    host.stop_task(&task).await;
    host.admission.tasks.close_all_due();
    host.collect(&task).await;
    assert!(
        host.admission.tasks.record(&task).is_none(),
        "the record is gone"
    );
    assert!(host.agents.running(&invocation), "the runner has not heard");
    host.agents.dial.set_down(false);

    host.cut_applied(&run, &[Component::Runner(Audience::Agents)])
        .await;
    until("the runner's first state stops the launch", || {
        !host.agents.running(&invocation)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_release_and_resume_while_a_member_is_down_cuts_the_old_run_and_admits_the_new_one() {
    let host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    let first = host.claimed("hobi").await;
    let old = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;

    host.agents.deafen();
    let invocation = old.orphan();
    host.contain(me());
    host.release(me());
    host.admission
        .tasks
        .release(&task, &*host.view)
        .expect("the held task is released");
    host.refresh();
    let second = host.claimed("hobi").await;
    assert!(second.run > first.run, "{second:?} after {first:?}");
    assert!(host.agents.running(&invocation), "the runner has not heard");
    host.agents.dial.set_down(false);

    until("the old run's launch is stopped", || {
        !host.agents.running(&invocation)
    })
    .await;
    let mut new = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;
    new.runs(&host.agents).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_stopped_between_the_cut_and_the_close_still_closes_the_task_and_hands_it_to_no_one(
) {
    let mut host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    let run = host.claimed("hobi").await;
    host.blobs.fail(Some(maknae_kernel::Fail::Unsynced));
    host.stop_task_answered(&task).await;
    assert!(host.control().owed(&task).is_some(), "the cut is stored");

    host.blobs.crash(0);
    host.blobs.fail(None);
    host.boot();

    let record = host.admission.tasks.record(&task).expect("the record");
    assert_eq!(record.close, Some(maknae_proto::TaskClose::Stopped));
    host.cut_applied(&run, &host.agents_members()).await;
    assert_eq!(host.claim("hobi").await, None, "handed to no one");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_whose_close_write_fails_is_still_applied_everywhere() {
    let host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    let run = host.claimed("hobi").await;
    let launched = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;

    host.agents.exit_held(1).await;
    host.blobs.fail(Some(maknae_kernel::Fail::Records));
    host.stop_task_answered(&task).await;
    let record = host.admission.tasks.record(&task).expect("the record");
    assert_eq!(record.close, None, "the close was not written");
    host.agents.release_output();

    host.cut_applied(&run, &host.agents_members()).await;
    assert!(agent_stopped(&host.agent_applies("hobi").await, &run));
    launched.cut(&host.agents).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_after_a_lost_write_applies_the_new_content_on_the_same_generation() {
    let mut host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    let run = host.claimed("hobi").await;
    host.stop_task(&task).await;
    host.cut_applied(&run, &host.agents_members()).await;
    host.control_blobs.fail(Some(maknae_kernel::Fail::Unsynced));
    host.contain(SUGA_UID);
    for c in host.persons_members() {
        host.applied_past(&c, 0, &Resource::User(SUGA_UID)).await;
    }

    host.deafen_all();
    host.control_blobs.crash(0);
    host.control_blobs.fail(None);
    host.view.contained.lock().unwrap().remove(&SUGA_UID);
    host.view.contained.lock().unwrap().insert(JIN_UID);
    host.boot();
    let second = host.submit("hobi", "b").await;
    let next = host.claimed("hobi").await;
    assert_eq!(next.task, second);
    host.stop_task(&second).await;
    let owed = host.control().owed(&second).expect("the new cut is stored");
    for c in host.agents_members() {
        assert!(owed.contains(&c), "{c:?} owes the new epoch's cut");
    }

    host.hear_all();
    for c in host.persons_members() {
        host.applied_where(&c, 0, "holding the restarted kernel's content", |set| {
            set.contains(&Resource::User(JIN_UID)) && !set.contains(&Resource::User(SUGA_UID))
        })
        .await;
    }
    host.cut_applied(&next, &host.agents_members()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn after_an_undecodable_state_each_member_recovers_on_the_next_send() {
    const ONE: u32 = 12_201;
    const TWO: u32 = 12_202;
    let host = Host::start(&["hobi", "suga"]).await;
    let members = [
        Component::Runner(Audience::People),
        Component::Runner(Audience::Agents),
        Component::Egress,
        Component::Proxy,
    ];
    for s in host.severables() {
        s.garble_next_state();
    }
    host.contain(ONE);
    host.contain(HOBI_UID);
    until("each member reports the state undecodable", || {
        let records = host.control().records.records();
        members.iter().all(|c| {
            records.iter().any(|r| {
                r.outcome.reason == "failed: undecodable"
                    && r.control.as_ref().is_some_and(|k| k.component == c.name())
            })
        })
    })
    .await;
    assert_eq!(
        egress_frame(
            &host.egress.frames,
            persons_scope(me()),
            &host.provider.endpoint
        ),
        maknae_proto::EgressSocketReply::Stopped,
        "egress stopped everything"
    );

    let before = host.generations(&members);
    host.contain(TWO);
    host.contain(SUGA_UID);
    let wanted = |c: &Component| -> Vec<Resource> {
        match c {
            Component::Runner(Audience::Agents) => vec![
                Resource::Agent("hobi".into()),
                Resource::Agent("suga".into()),
            ],
            Component::Runner(Audience::People) => vec![Resource::User(ONE), Resource::User(TWO)],
            _ => vec![
                Resource::User(ONE),
                Resource::User(TWO),
                Resource::Agent("hobi".into()),
                Resource::Agent("suga".into()),
            ],
        }
    };
    for (c, above) in members.iter().zip(before) {
        let wanted = wanted(c);
        host.applied_where(c, above, "the whole state", |set| {
            wanted.iter().all(|r| set.contains(r))
        })
        .await;
    }
    assert_eq!(
        egress_frame(
            &host.egress.frames,
            persons_scope(me()),
            &host.provider.endpoint
        ),
        maknae_proto::EgressSocketReply::RefusedBeforeSend,
        "egress takes the uncontained person's work again"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_site_stop_by_injection_is_applied_by_every_component() {
    let host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    host.claimed("hobi").await;
    let members = [
        Component::Runner(Audience::People),
        Component::Runner(Audience::Agents),
        Component::Egress,
        Component::Proxy,
    ];
    let before = host.generations(&members);
    let persons = host
        .launch(host.person_session(me()), None, &host.people)
        .await;
    let agents = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;
    let mut turn = host.prompt(host.agent_session("hobi"), Some(task)).await;

    host.people.exit_held(1).await;
    host.agents.exit_held(1).await;
    host.admission.desired.inject_site(true);
    host.refresh();
    host.people.release_output();
    host.agents.release_output();

    for (c, above) in members.iter().zip(before) {
        host.applied_past(c, above, &Resource::Site).await;
    }
    assert!(host
        .agent_applies("hobi")
        .await
        .contains(&AgentResource::Site));
    assert_eq!(
        egress_frame(
            &host.egress.frames,
            persons_scope(SUGA_UID),
            &host.provider.endpoint
        ),
        maknae_proto::EgressSocketReply::Stopped,
        "egress refuses everyone's work"
    );
    assert!(turn.ended().await, "the turn ends");
    persons.cut(&host.people).await;
    agents.cut(&host.agents).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_member_that_never_answers_changes_no_other_members_outcome() {
    let host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    let run = host.claimed("hobi").await;
    let launched = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;
    host.proxy.dial.mute();
    let proxy_before = host
        .applied(&Component::Proxy)
        .expect("the proxy is linked")
        .1;

    host.agents.exit_held(1).await;
    host.stop_task(&task).await;
    host.contain(SUGA_UID);
    host.agents.release_output();

    let others = [Component::Runner(Audience::Agents), Component::Egress];
    host.cut_applied(&run, &others).await;
    for c in [Component::Runner(Audience::People), Component::Egress] {
        host.applied_past(&c, 0, &Resource::User(SUGA_UID)).await;
    }
    let (generation, applied) = host.applied(&Component::Proxy).unwrap();
    assert!(generation > proxy_before, "the proxy is sent the stop");
    assert_eq!(applied, proxy_before, "and never answers");
    assert!(
        host.control()
            .owed(&task)
            .is_some_and(|o| o.contains(&Component::Proxy)),
        "it still owes the cut"
    );
    launched.cut(&host.agents).await;
}

/// A forge whose mint has issued one token when it starts, then waits for its frame's stop; it
/// counts the tokens revoked.
struct Forge {
    config: maknae_config::MintingConfig,
    minting: AtomicBool,
    revoked: AtomicUsize,
}

impl Forge {
    fn new() -> Arc<Forge> {
        Arc::new(Forge {
            config: maknae_config::MintingConfig {
                vault: maknae_config::MintVault {
                    approle_mount: "approle".into(),
                },
                github_apps: BTreeMap::from([(
                    "deploy".to_string(),
                    maknae_config::GithubAppConfig {
                        app_id: 1,
                        installation_id: 2,
                        host: "github.example".into(),
                        api: maknae_config::ApiBase::parse("https://api.github.example").unwrap(),
                        transit_mount: "transit".into(),
                        transit_key: "deploy-app".into(),
                    },
                )]),
            },
            minting: AtomicBool::new(false),
            revoked: AtomicUsize::new(0),
        })
    }
}

/// Polls `stopped` until it holds or the bound passes.
fn wait_stopped(stopped: &dyn Fn() -> bool) {
    let by = Instant::now() + WITHIN;
    while !stopped() && Instant::now() < by {
        std::thread::sleep(Duration::from_millis(2));
    }
}

impl maknae_egress::serve::MintFrames for Forge {
    fn config(&self) -> Result<&maknae_config::MintingConfig, &'static str> {
        Ok(&self.config)
    }

    fn mint(
        &self,
        admitted: &maknae_deputy::mint::admit::AdmittedMint<'_>,
        stopped: &dyn Fn() -> bool,
    ) -> (
        maknae_deputy::mint::minter::MintOutcome,
        maknae_deputy::mint::minter::LiveTokens,
    ) {
        let token = maknae_io::MaknaeSecret::vault_token(maknae_io::Zeroizing::new(
            "sentinel-875-minted".into(),
        ))
        .unwrap();
        self.minting.store(true, Ordering::SeqCst);
        wait_stopped(stopped);
        (
            maknae_deputy::mint::minter::MintOutcome::Stopped,
            maknae_deputy::mint::minter::LiveTokens {
                api: admitted.app.api.clone(),
                label: String::new(),
                tokens: vec![token],
            },
        )
    }

    fn revoke(
        &self,
        _: &maknae_proto::RevokeRequest,
        _: &AgentId,
        _: &maknae_config::GithubAppConfig,
    ) -> maknae_proto::RevokeReply {
        maknae_proto::RevokeReply::AlreadyGone
    }

    fn revoke_all(&self, live: maknae_deputy::mint::minter::LiveTokens) {
        self.revoked.fetch_add(live.tokens.len(), Ordering::SeqCst);
    }
}

fn tasks_scope(uid: u32, id: &str, run: TaskRun) -> maknae_proto::desired::WorkScope {
    maknae_proto::desired::WorkScope {
        uid,
        agent: Some(id.into()),
        task: Some(run),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mint_in_flight_is_stopped_and_its_tokens_revoked() {
    let host = Host::start(&["hobi"]).await;
    let forge = Forge::new();
    host.egress.stop();
    host.egress.serve(
        &host.pki,
        (
            Some(Arc::clone(&forge) as Arc<dyn maknae_egress::serve::MintFrames>),
            None,
        ),
    );
    let task = host.submit("hobi", "a").await;
    let run = host.claimed("hobi").await;
    let frame = maknae_proto::EgressFrame::Mint(maknae_proto::MintRequest {
        task: task.to_string(),
        agent: "hobi".into(),
        scope: tasks_scope(HOBI_UID, "hobi", run),
        class: "git-write".into(),
        kind: "github-app-installation".into(),
        app: "deploy".into(),
        sets: vec![maknae_proto::PermissionSet {
            repositories: vec!["o-r".into()],
            permissions: BTreeMap::from([(
                maknae_proto::GithubPermission::Contents,
                maknae_proto::AccessLevel::Write,
            )]),
        }],
    });
    let frames = host.egress.frames.clone();
    let mint = tokio::task::spawn_blocking(move || egress_send(&frames, &frame));
    until("the mint is in flight", || {
        forge.minting.load(Ordering::SeqCst)
    })
    .await;

    host.stop_task(&task).await;

    assert_eq!(
        mint.await.unwrap(),
        maknae_proto::EgressSocketReply::StoppedInFlight
    );
    until("its token is revoked", || {
        forge.revoked.load(Ordering::SeqCst) == 1
    })
    .await;
    host.cut_applied(&run, &[Component::Egress]).await;
}

/// A forge whose reach check waits for its frame's stop.
#[derive(Default)]
struct Reach {
    checking: AtomicBool,
}

impl maknae_egress::serve::ReachFrames for Reach {
    fn reach(
        &self,
        _: &maknae_proto::ReachRequest,
        stopped: &dyn Fn() -> bool,
    ) -> maknae_proto::ReachReply {
        self.checking.store(true, Ordering::SeqCst);
        wait_stopped(stopped);
        maknae_proto::ReachReply::NoForgeCredential
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_during_a_reach_check_reaches_egress_on_a_host_with_no_providers() {
    let host = Host::start(&[]).await;
    let reach = Arc::new(Reach::default());
    host.egress.stop();
    host.egress.serve(
        &host.pki,
        (
            None,
            Some(Arc::clone(&reach) as Arc<dyn maknae_egress::serve::ReachFrames>),
        ),
    );
    let me_name = common::euid_name();
    let request = maknae_proto::ReachRequest::new(
        "github.com".into(),
        "github".into(),
        20_000,
        maknae_proto::ReachSide::Tasker {
            tasker: me_name.clone(),
            expected_path: format!("maknae/users/{me_name}/forges/github.com"),
            key_field: "token".into(),
            nonce: "0123456789abcdef0123456789abcdef".into(),
            sealed: maknae_proto::SealedKey::new(vec![7; 200]).unwrap(),
        },
        vec![maknae_proto::RepoAsk {
            base: "o/r".into(),
            change: None,
            head: None,
        }],
        persons_scope(me()),
    )
    .unwrap();
    let frames = host.egress.frames.clone();
    let check = tokio::task::spawn_blocking(move || {
        egress_send(&frames, &maknae_proto::EgressFrame::Reach(request))
    });
    until("the reach check is in flight", || {
        reach.checking.load(Ordering::SeqCst)
    })
    .await;

    host.contain(me());

    assert_eq!(
        check.await.unwrap(),
        maknae_proto::EgressSocketReply::StoppedInFlight
    );
    host.applied_past(&Component::Egress, 0, &Resource::User(me()))
        .await;
}

/// `until`, for a wait the control plane's own clock sets: past the misses that make a member
/// lost.
async fn until_lost(what: &str, cond: impl FnMut() -> bool) {
    let by = maknae_proto::CONTROL_POLL_EVERY * (maknae_proto::desired::CONTROL_MISSED_MAX + 3);
    until_within(what, by, cond).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn three_hundred_stops_while_the_proxy_never_started_leave_the_agent_working_everywhere_else()
{
    let host = Host::start_with(&["hobi"], |h| h.proxy_up = false).await;
    let hobi = Resource::Agent("hobi".into());
    let mut runs = Vec::new();
    for n in 0..300 {
        let task = host.submit("hobi", "a").await;
        let run = host.claimed("hobi").await;
        host.stop_task(&task).await;
        runs.push(run);
        if n % 50 == 49 {
            host.agent_applies("hobi").await;
            let stopped: Vec<TaskId> = runs[n - 49..].iter().map(|r| r.task).collect();
            host.collect_through(None, &stopped).await;
        }
    }
    let others = [Component::Runner(Audience::Agents), Component::Egress];
    until("every other member applies every cut", || {
        runs.iter().all(|r| {
            host.control()
                .owed(&r.task)
                .is_none_or(|o| others.iter().all(|c| !o.contains(c)))
        })
    })
    .await;
    until_lost("the proxy is lost", || {
        host.control().lost(&Component::Proxy) == Some(true)
    })
    .await;
    let folded = host
        .admission
        .desired
        .member(&Component::Proxy)
        .expect("the proxy is held")
        .borrow()
        .clone();
    assert!(
        folded.stopped.contains(&hobi),
        "the proxy alone is told the agent"
    );
    for c in others {
        assert!(!host
            .admission
            .desired
            .member(&c)
            .expect("the member is held")
            .borrow()
            .stopped
            .contains(&hobi));
    }
    assert!(!host.admission.desired.kernel().borrow().contains(&hobi));

    let task = host.submit("hobi", "b").await;
    assert_eq!(host.claimed("hobi").await.task, task);
    let mut launched = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;
    let _turn = host.prompt(host.agent_session("hobi"), Some(task)).await;
    launched.runs(&host.agents).await;

    let kernel = host.dir.path().join("proxy-kernel.sock");
    host.proxy.serve(&host.pki, &kernel).await;
    until("the proxy applies the agent's stop", || {
        host.applied(&Component::Proxy)
            .is_some_and(|(_, a)| a >= folded.generation)
    })
    .await;
    host.applied_where(
        &Component::Proxy,
        folded.generation,
        "exact, without the agent",
        |set| !set.contains(&hobi),
    )
    .await;
    assert!(runs.iter().all(|r| {
        host.control()
            .owed(&r.task)
            .is_none_or(|o| !o.contains(&Component::Proxy))
    }));
    assert_eq!(host.control().lost(&Component::Proxy), Some(false));
}

/// A launch the kernel approved for the person's own helper: its signed launch and the two
/// bearers the front end hands the helper.
struct Approved {
    signed: WireObligation,
    identity: String,
    pull: String,
}

impl Approved {
    fn credentials(&self) -> maknae_io::credential::LaunchCredentials {
        let invocation = maknae_launch_gate::invocation_of(&self.signed).unwrap();
        let mut lc = maknae_io::credential::LaunchCredentials::new(invocation.0);
        let bearer = |hex: &str| {
            maknae_io::MaknaeSecretBytes::new(maknae_io::Zeroizing::new(hex.as_bytes().to_vec()))
                .unwrap()
                .into_delivered()
        };
        bearer(&self.pull).deliver_as_pull_identity(&mut lc);
        bearer(&self.identity).deliver_as_proxy_identity(&mut lc);
        lc
    }
}

impl Host {
    /// The person's configured call, approved for their own helper.
    async fn approve(&self) -> Approved {
        let verb = Verb::ToolInvoke {
            call: maknae_proto::ToolCall {
                entry: ENTRY.into(),
                program: Some("sentinel".into()),
                shape: "run".into(),
                slots: Default::default(),
            },
            conversation: None,
        };
        let mut front = self
            .request(self.person_session(me()), verb, None, &self.trail)
            .await;
        let frame = tokio::time::timeout(WITHIN, common::read_frame(&mut front.client, 1 << 20))
            .await
            .expect("an answer")
            .unwrap();
        let answer = maknae_proto::decode_response(&frame).unwrap();
        let (identity, pull) = match &answer.result {
            RespResult::Ok(Payload::ToolPermittedProxy { identity, pull }) => {
                (identity.as_str().to_owned(), pull.as_str().to_owned())
            }
            other => panic!("not approved: {other:?} {:?}", reasons(&self.trail)),
        };
        let [signed] = answer
            .obligations
            .expect("the signed launch")
            .try_into()
            .unwrap();
        Approved {
            signed,
            identity,
            pull,
        }
    }
}

/// The person's own launch helper: the real gate, fed the kernel's stop state by the real
/// reporter over the kernel's component socket.
/// A host whose launches run at each person's own helper.
async fn rootless() -> Host {
    Host::start_with(&[], |h| {
        *h.admission.pulls.launch.write().unwrap() = Arc::new(maknae_config::LaunchFile {
            mode: maknae_config::RuntimeMode::Rootless,
            ..maknae_config::LaunchFile::default()
        });
    })
    .await
}

/// The helper's path to the kernel's component socket, which the test can sever: while down,
/// every connection on it is cut and a new one is closed at once.
struct ComponentPath {
    down: tokio::sync::watch::Sender<bool>,
    live: Arc<AtomicUsize>,
    _relay: AbortOnDrop,
}

impl ComponentPath {
    fn open(host: &Host, at: &std::path::Path) -> ComponentPath {
        let kernel = host.dir.path().join("component.sock");
        let listener = tokio::net::UnixListener::bind(at).unwrap();
        let down = tokio::sync::watch::channel(false).0;
        let (watch, live) = (down.clone(), Arc::new(AtomicUsize::new(0)));
        let counted = Arc::clone(&live);
        let relay = AbortOnDrop::spawn(async move {
            while let Ok((mut near, _)) = listener.accept().await {
                if *watch.borrow() {
                    continue;
                }
                let (mut cut, kernel, live) =
                    (watch.subscribe(), kernel.clone(), Arc::clone(&counted));
                live.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    if let Ok(mut far) = tokio::net::UnixStream::connect(&kernel).await {
                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                            _ = cut.wait_for(|d| *d) => {}
                        }
                    }
                    live.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        ComponentPath {
            down,
            live,
            _relay: relay,
        }
    }

    async fn sever(&self) {
        self.down.send_replace(true);
        until("the helper's connection is cut", || {
            self.live.load(Ordering::SeqCst) == 0
        })
        .await;
    }

    fn restore(&self) {
        self.down.send_replace(false);
    }
}

struct PersonsHelper {
    gate: Arc<Gate>,
    _reporter: maknae_launch_gate::report::Reporter,
    path: ComponentPath,
    seq: AtomicU64,
}

impl PersonsHelper {
    fn start(host: &Host, name: &str) -> PersonsHelper {
        let state = host.dir.path().join(format!("helper-{name}"));
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (gate, feed) =
            Gate::open_fed(&state, host.pki.root.trust(), TD, me(), wall_ms()).unwrap();
        let at = host.dir.path().join(format!("helper-{name}.sock"));
        let path = ComponentPath::open(host, &at);
        let reporter = maknae_launch_gate::report::Reporter::connect(
            at,
            Arc::new(|l: &str| eprintln!("helper: {l}")),
            Arc::new(feed),
        );
        PersonsHelper {
            gate,
            _reporter: reporter,
            path,
            seq: AtomicU64::new(1),
        }
    }

    /// The cut launch's process is gone, and its place given back, as the helper's run loop
    /// does once it has killed it.
    fn ended(&self, admitted: maknae_launch_gate::Admitted) {
        self.gate
            .finished(admitted.invocation, maknae_launch_gate::LaunchExit::Stopped);
    }

    /// `approved`, handed to the helper as the person's front end hands it: admitted once the
    /// helper has the kernel's first state, or refused.
    async fn launch(&self, approved: &Approved) -> Result<maknae_launch_gate::Admitted, String> {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let reg = self
            .gate
            .register(
                maknae_proto::launch::LauncherId([8; 16]),
                maknae_proto::launch::LaunchSeq(seq),
            )
            .map_err(|r| format!("{r:?}"))?;
        tokio::time::timeout(WITHIN, self.gate.first_state())
            .await
            .expect("the helper has the kernel's first state");
        self.gate
            .admit(
                &reg,
                &approved.signed,
                &approved.credentials(),
                &maknae_launch_gate::LaunchInputs::default(),
                None,
            )
            .map_err(|r| format!("{r:?}"))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_contained_after_their_launch_was_approved_cannot_start_it_at_a_freshly_started_helper(
) {
    let host = rootless().await;
    let first = host.approve().await;
    let fresh = PersonsHelper::start(&host, "first");
    let running = fresh
        .launch(&first)
        .await
        .expect("an uncontained person's first launch runs");
    assert_eq!(running.cut.now(), None);

    let approved = host.approve().await;
    host.contain(me());
    let started = PersonsHelper::start(&host, "after");

    let refused = started.launch(&approved).await;
    assert_eq!(
        refused.err().as_deref(),
        Some("Stopped"),
        "the contained person's launch"
    );
    until("the running launch is cut", || running.cut.now().is_some()).await;
    fresh.ended(running);
    for c in [Component::PersonHelper(me())] {
        host.applied_past(&c, 0, &Resource::User(me())).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_persons_helper_that_reconnects_after_a_containment_kills_its_launch() {
    let host = rootless().await;
    let helper = PersonsHelper::start(&host, "one");
    let approved = host.approve().await;
    let running = helper.launch(&approved).await.expect("the launch runs");

    let helper_member = Component::PersonHelper(me());
    let before = host.applied(&helper_member).map_or(0, |(g, _)| g);
    helper.path.sever().await;
    host.contain(me());
    host.applied_past(
        &Component::Runner(Audience::People),
        0,
        &Resource::User(me()),
    )
    .await;
    assert_eq!(running.cut.now(), None, "the severed helper has not heard");
    helper.path.restore();

    until("the reconnected helper kills the launch", || {
        running.cut.now().is_some()
    })
    .await;
    helper.ended(running);
    host.applied_past(&helper_member, before, &Resource::User(me()))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_applied_and_retired_while_work_is_on_its_way_starts_none_of_it() {
    let host = Host::start(&["hobi", "suga"]).await;
    let task = host.submit("hobi", "a").await;
    let run = host.claimed("hobi").await;
    let queued = host.sub_task("hobi", task, "suga").await;
    let launched = host
        .launch(host.agent_session("hobi"), Some(task), &host.agents)
        .await;
    let identity = host.agents.launches.identity(0);
    let mut held = host
        .request(
            host.agent_session("hobi"),
            tool_run(),
            Some(task),
            &host.trail,
        )
        .await;
    match held.answer().await {
        Some(RespResult::Ok(Payload::RunCredentials { .. })) => {}
        other => panic!("no credentials asked: {other:?} {:?}", reasons(&host.trail)),
    }

    host.agents.exit_held(1).await;
    host.stop_task(&task).await;
    host.agents.release_output();
    host.cut_applied(&run, &host.agents_members()).await;
    assert!(agent_stopped(&host.agent_applies("hobi").await, &run));
    until("the cut is retired", || {
        host.control().owed(&task).is_none() && host.admission.desired.kernel().borrow().is_empty()
    })
    .await;
    launched.cut(&host.agents).await;

    let (orders, turns) = (
        host.agents.launches.ordered(),
        host.provider.seen.load(Ordering::SeqCst),
    );
    held.client.write_all(&run_trailer().await).await.unwrap();
    assert!(
        !matches!(
            held.answer().await,
            Some(RespResult::Ok(Payload::RunStarted { .. }))
        ),
        "the held launch starts"
    );
    let mut prompted = host
        .request(
            host.agent_session("hobi"),
            prompt(),
            Some(task),
            &host.trail,
        )
        .await;
    assert!(
        !matches!(prompted.answer().await, Some(RespResult::Ok(_))),
        "the prompt is answered"
    );
    assert_eq!(host.claim("suga").await, None, "{queued} is delivered");
    let tunnel = host.proxy.tunnel(host.target, &identity).await;
    assert!(tunnel.is_err(), "a tunnel opens under the cut run");
    assert_eq!(
        host.agents.launches.ordered(),
        orders,
        "an order reaches the runner"
    );
    assert_eq!(
        host.provider.seen.load(Ordering::SeqCst),
        turns,
        "a turn reaches the provider"
    );
}

/// `by`'s claim of `task` at run 1, stopped by a containment `by` acknowledged, then released
/// and claimed again: its run 2.
async fn reclaimed(host: &Host, by: &str, uid: u32, task: TaskId) -> TaskRun {
    assert_eq!(host.claimed(by).await, TaskRun { task, run: 1 });
    host.contain(uid);
    let stopped = host.agent_applies(by).await;
    assert!(
        stopped.contains(&AgentResource::Task(TaskRun { task, run: 1 })),
        "{stopped:?}"
    );
    host.release(uid);
    host.admission.tasks.release(&task, &*host.view).unwrap();
    let again = host.claimed(by).await;
    assert_eq!(again, TaskRun { task, run: 2 });
    again
}

/// A ping from `by` citing `task`: the kernel's answer and the violations written for it.
async fn ping_citing(host: &Host, by: &str, task: TaskId) -> (Option<RespResult>, usize) {
    let before = host.violations();
    let mut front = host
        .request(host.agent_session(by), Verb::Ping, Some(task), &host.trail)
        .await;
    let answer = front.answer().await;
    (answer, host.violations() - before)
}

fn refused(answer: &Option<RespResult>) -> bool {
    matches!(answer, Some(RespResult::Err(_)))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_under_a_stopped_and_collected_later_run_is_an_ordinary_refusal() {
    let host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    let run = reclaimed(&host, "hobi", HOBI_UID, task).await;
    host.stop_task(&task).await;
    host.collect(&task).await;
    assert!(
        host.admission.tasks.record(&task).is_none(),
        "the record left"
    );
    assert!(host
        .admission
        .desired
        .stored_cuts()
        .iter()
        .any(|(r, _)| *r == run));
    let (answer, violations) = ping_citing(&host, "hobi", task).await;
    assert!(refused(&answer), "{answer:?}");
    assert_eq!(violations, 0, "{:?}", reasons(&host.trail));

    assert!(host
        .agent_applies("hobi")
        .await
        .contains(&AgentResource::Task(run)));
    let (answer, violations) = ping_citing(&host, "hobi", task).await;
    assert!(refused(&answer), "{answer:?}");
    assert_eq!(
        violations,
        1,
        "acting on after the stop it acknowledged: {:?}",
        reasons(&host.trail)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_under_a_later_run_of_a_sub_task_its_parent_ended_is_an_ordinary_refusal() {
    let host = Host::start(&["hobi", "suga"]).await;
    let parent = host.submit("hobi", "a").await;
    assert_eq!(host.claimed("hobi").await.task, parent);
    let sub = host.sub_task("hobi", parent, "suga").await;
    let run = reclaimed(&host, "suga", SUGA_UID, sub).await;
    host.stop_task(&parent).await;
    host.admission.tasks.close_all_due();
    until("the sub-task's record left with its parent", || {
        host.admission.tasks.record(&sub).is_none()
    })
    .await;
    assert!(host
        .admission
        .desired
        .stored_cuts()
        .iter()
        .any(|(r, _)| *r == run));
    let (answer, violations) = ping_citing(&host, "suga", sub).await;
    assert!(refused(&answer), "{answer:?}");
    assert_eq!(violations, 0, "{:?}", reasons(&host.trail));
}

#[tokio::test(flavor = "multi_thread")]
async fn once_a_later_run_is_reported_its_task_is_cited_under_no_earlier_acknowledged_run() {
    let host = Host::start(&["hobi"]).await;
    let task = host.submit("hobi", "a").await;
    reclaimed(&host, "hobi", HOBI_UID, task).await;
    let report = Verb::TaskReport {
        text: secret("sentinel-875-run-2-done"),
        seen_follow_ups: None,
    };
    let reported = host
        .ask(host.agent_session("hobi"), report, Some(task))
        .await;
    assert!(matches!(reported, RespResult::Ok(_)), "{reported:?}");
    host.collect(&task).await;
    assert!(
        host.admission.tasks.record(&task).is_none(),
        "the record left"
    );
    let (answer, violations) = ping_citing(&host, "hobi", task).await;
    assert!(refused(&answer), "{answer:?}");
    assert_eq!(violations, 0, "{:?}", reasons(&host.trail));
}
