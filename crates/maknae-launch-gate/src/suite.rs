//! The launch helper's behaviour suite (#771, #806): every case the stand-in met, as one
//! `pub async fn` each, run against any [`Harness`]. A case takes the harness's start function,
//! since several cases restart the helper over the same state or begin from damaged state.
use crate::gate::{invocation_of, sha384_hex};
use crate::records::{span_ms, SEEN_FILE};
use crate::{
    Admitted, Clock, CutHandle, Gate, GateError, LaunchEnd, LaunchError, LaunchExit, LaunchInputs,
    Launched, Launcher, Refusal, ToolOutput,
};
use maknae_crypto::plane_key::PlaneKey;
use maknae_io::credential::LaunchCredentials;
use maknae_io::MaknaeSecretBytes;
use maknae_proto::launch::{encode_launch_frame, LAUNCH_FRAME_MAX};
use maknae_proto::launch_wire::LaunchRefusalCode;
use maknae_proto::{InvocationId, TaskId, WireAttr, WireObligation};
use maknae_vault::launch_sig::LaunchSignatureError;
use maknae_vault::test_pki::{TestCa, TRUST_DOMAIN};
use maknae_vault::{ControlTrust, PlaneIdentity};
use std::collections::BTreeMap;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

const KEY: PlaneKey = PlaneKey::MlDsa87;
pub const MINUTE: u64 = 60_000;
pub const WAIT: Duration = Duration::from_secs(5);
/// How long a full launch frame may take to reach the helper.
pub const IO_BOUND: Duration = Duration::from_secs(5);

pub trait Harness {
    type L: Launcher;
    fn launcher(&self) -> Self::L;
    fn gate(&self) -> &Gate;
    /// Every later launch exits with `code` as soon as it starts.
    fn target_exit(&self, code: i32);
    /// Every later launch runs until it is cut.
    fn target_runs(&self);
    /// Every later launch is accepted, then refused by the runtime with `code`.
    fn target_refuses(&self, code: LaunchRefusalCode);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behaviour {
    Exit(i32),
    /// Runs until it is stopped or its deadline passes.
    Run,
    NotStarted(LaunchRefusalCode),
    /// Writes `stdout` and `stderr`, then exits with `code`.
    Prints {
        stdout: &'static [u8],
        stderr: &'static [u8],
        code: i32,
    },
}

/// A scripted target's end of an admitted launch: its end now, or `None` while it runs.
pub fn script(gate: &Gate, admitted: &Admitted, behaviour: Behaviour) -> Option<LaunchEnd> {
    if admitted.cut.now().is_some() {
        return Some(LaunchExit::Stopped.into());
    }
    let (ended, output) = match behaviour {
        Behaviour::Exit(code) => (LaunchExit::Code(code), ToolOutput::empty()),
        Behaviour::NotStarted(code) => (LaunchExit::NotStarted(code), ToolOutput::empty()),
        Behaviour::Prints {
            stdout,
            stderr,
            code,
        } => (
            LaunchExit::Code(code),
            ToolOutput {
                stdout: Zeroizing::new(stdout.to_vec()),
                stderr: Zeroizing::new(stderr.to_vec()),
                cut: false,
            },
        ),
        Behaviour::Run => return None,
    };
    gate.finished(admitted.invocation, ended);
    Some(match admitted.cut.now() {
        Some(_) => LaunchExit::Stopped.into(),
        None => LaunchEnd {
            exit: ended,
            output,
        },
    })
}

/// The launcher's view of a scripted launch: its end, or `Stopped` once it is cut.
pub fn exit_channel(ended: Option<LaunchEnd>, cut: CutHandle) -> oneshot::Receiver<LaunchEnd> {
    let (tx, rx) = oneshot::channel();
    match ended {
        Some(end) => {
            let _ = tx.send(end);
        }
        None => {
            tokio::spawn(async move {
                let _ = cut.wait().await;
                let _ = tx.send(LaunchExit::Stopped.into());
            });
        }
    }
    rx
}

/// A test CA, a kernel identity it signs launches with, a clock the test moves, and a state
/// directory.
pub struct Rig {
    dir: tempfile::TempDir,
    ca: TestCa,
    kernel: PlaneIdentity,
    now: Arc<AtomicU64>,
    unreadable: Arc<AtomicBool>,
    euid: u32,
}

/// A holder over a CA of its own, for a kit that sends no graph.
pub fn no_graph() -> Arc<maknae_vault::graph_hold::GraphHold> {
    let name = maknae_proto::component::person_graph_name(maknae_io::effective_uid());
    maknae_vault::graph_hold::GraphHold::new(TestCa::new(KEY).trust(), TRUST_DOMAIN, &name)
}

pub fn rig() -> Rig {
    rig_in(&std::env::temp_dir())
}

pub fn rig_in(parent: &Path) -> Rig {
    maknae_crypto::init().expect("the crypto profile installs");
    rig_with(parent, TestCa::new(KEY))
}

/// A rig whose CA is `ca`, made on the rig's key algorithm.
pub fn rig_with(parent: &Path, ca: TestCa) -> Rig {
    maknae_io::RamLocks::process();
    maknae_crypto::init().expect("the crypto profile installs");
    let kernel = ca.kernel(KEY, None);
    let now = maknae_io::now_since_epoch().expect("a clock").as_millis() as u64;
    Rig {
        dir: tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir_in(parent)
            .expect("a state directory private to its owner"),
        ca,
        kernel,
        now: Arc::new(AtomicU64::new(now)),
        unreadable: Arc::new(AtomicBool::new(false)),
        euid: maknae_io::effective_uid(),
    }
}

impl Rig {
    pub fn state_dir(&self) -> PathBuf {
        self.dir
            .path()
            .canonicalize()
            .expect("a canonical state dir")
    }

    pub fn now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    pub fn advance(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    pub fn clock(&self) -> Clock {
        let now = Arc::clone(&self.now);
        let unreadable = Arc::clone(&self.unreadable);
        Arc::new(move || (!unreadable.load(Ordering::SeqCst)).then(|| now.load(Ordering::SeqCst)))
    }

    pub fn clock_unreadable(&self, unreadable: bool) {
        self.unreadable.store(unreadable, Ordering::SeqCst);
    }

    pub fn unreadable_later(&self) -> Box<dyn FnOnce() + Send> {
        let unreadable = Arc::clone(&self.unreadable);
        Box::new(move || unreadable.store(true, Ordering::SeqCst))
    }

    pub fn euid(&self) -> u32 {
        self.euid
    }

    pub fn trust(&self) -> Arc<ControlTrust> {
        self.ca.trust()
    }

    pub fn ca_pem(&self) -> &str {
        self.ca.pem()
    }

    pub fn trust_domain(&self) -> &'static str {
        TRUST_DOMAIN
    }

    pub fn open_gate(&self) -> Result<Gate, GateError> {
        Gate::open(
            &self.state_dir(),
            self.trust(),
            TRUST_DOMAIN,
            self.euid,
            self.clock(),
        )
    }

    /// The rig's CA, which issues the leaf it signs as the kernel with.
    pub fn ca(&self) -> &TestCa {
        &self.ca
    }

    /// The rig's CA as the issuer.
    pub fn pin(&self) -> maknae_vault::CaBundle {
        self.ca.pin()
    }

    /// A gate whose trust checks the kernel's signature against `crl`.
    pub fn open_gate_revoking(&self, crl: Arc<maknae_vault::Crl>) -> Result<Gate, GateError> {
        let trust = ControlTrust::from_pin(&self.pin(), crl, maknae_crypto::Internal::default())
            .expect("the rig's pin");
        Gate::open(
            &self.state_dir(),
            trust,
            TRUST_DOMAIN,
            self.euid,
            self.clock(),
        )
    }

    /// The kernel's list naming the leaf the rig signs as the kernel with.
    pub fn listing_the_kernel(&self) -> Vec<u8> {
        maknae_vault::encode_list(
            [maknae_vault::test_pki::identity_serial(&self.kernel).as_slice()],
        )
    }

    pub fn open_fed_gate(&self) -> Result<(Arc<Gate>, crate::StopFeed), GateError> {
        Gate::open_fed(
            &self.state_dir(),
            self.trust(),
            TRUST_DOMAIN,
            self.euid,
            self.clock(),
        )
    }

    pub fn unsigned(&self, id: u8, task: Option<TaskId>) -> WireObligation {
        let mut params = BTreeMap::from([
            (
                "entry".to_string(),
                WireAttr::Str("sentinel-771-open".into()),
            ),
            (
                "invocation.id".to_string(),
                WireAttr::Str(InvocationId([id; 16]).to_hex()),
            ),
            (
                "deadline".to_string(),
                WireAttr::Int((self.now() + MINUTE) as i64),
            ),
            ("issued".to_string(), WireAttr::Int(self.now() as i64)),
            (
                "subject.uid".to_string(),
                WireAttr::Int(i64::from(self.euid)),
            ),
            (
                "network.sites".to_string(),
                WireAttr::Set(vec!["github.com".into()]),
            ),
            (
                "workspace.mask".to_string(),
                WireAttr::List(vec!["/w/.env".into()]),
            ),
            ("executes_workspace".to_string(), WireAttr::Bool(false)),
        ]);
        if let Some(t) = task {
            params.insert("task".into(), WireAttr::Str(t.to_string()));
        }
        WireObligation {
            id: "tool.launch".into(),
            params,
            signature: None,
        }
    }

    pub fn sign(&self, ob: WireObligation) -> WireObligation {
        maknae_vault::launch_sig::sign_launch(&self.kernel, ob).expect("a signed launch")
    }

    pub fn signed(&self, id: u8, task: Option<TaskId>) -> WireObligation {
        self.sign(self.unsigned(id, task))
    }

    /// Signed over `dir`'s identity, with `workspace.root` naming it.
    pub fn mounting(&self, id: u8, dir: &Path) -> WireObligation {
        let fd = maknae_io::open_directory_for_delegation(dir).expect("a workspace");
        let at = maknae_io::directory_identity(fd.as_fd()).expect("its identity");
        let mut ob = self.unsigned(id, None);
        ob.params.insert(
            "workspace.root".into(),
            WireAttr::Str(dir.to_str().expect("a UTF-8 path").into()),
        );
        ob.params
            .insert("workspace.dev".into(), WireAttr::Int(at.dev as i64));
        ob.params
            .insert("workspace.ino".into(), WireAttr::Int(at.ino as i64));
        self.sign(ob)
    }

    pub fn work_dir(&self, name: &str) -> PathBuf {
        let dir = self.state_dir().join(name);
        #[expect(
            clippy::disallowed_methods,
            reason = "#806: the behaviour suite's rig (test-support only) sets up and reads back state files beside a gate"
        )]
        let made = std::fs::create_dir(&dir);
        made.expect("a work dir");
        dir
    }

    pub fn rename(&self, from: &Path, to: &Path) {
        #[expect(
            clippy::disallowed_methods,
            reason = "#806: the behaviour suite's rig (test-support only) sets up and reads back state files beside a gate"
        )]
        let renamed = std::fs::rename(from, to);
        renamed.expect("a rename");
    }

    pub fn state_file(&self, name: &str) -> PathBuf {
        self.state_dir().join(name)
    }

    pub fn read_state(&self, name: &str) -> Vec<u8> {
        #[expect(
            clippy::disallowed_methods,
            reason = "#806: the behaviour suite's rig (test-support only) sets up and reads back state files beside a gate"
        )]
        let read = std::fs::read(self.state_file(name));
        read.expect("a state file")
    }

    pub fn write_state(&self, name: &str, bytes: &[u8], mode: u32) {
        let path = self.state_file(name);
        #[expect(
            clippy::disallowed_methods,
            reason = "#806: the behaviour suite's rig (test-support only) sets up and reads back state files beside a gate"
        )]
        let written = std::fs::write(&path, bytes);
        written.expect("a state file written");
        let perms = std::os::unix::fs::PermissionsExt::from_mode(mode);
        #[expect(
            clippy::disallowed_methods,
            reason = "#806: the behaviour suite's rig (test-support only) sets up and reads back state files beside a gate"
        )]
        let set = std::fs::set_permissions(&path, perms);
        set.expect("its mode set");
    }

    pub fn remove_state(&self, name: &str) {
        #[expect(
            clippy::disallowed_methods,
            reason = "#806: the behaviour suite's rig (test-support only) sets up and reads back state files beside a gate"
        )]
        let removed = std::fs::remove_file(self.state_file(name));
        removed.expect("a state file removed");
    }

    pub fn state_mode(&self, name: &str) -> u32 {
        #[expect(
            clippy::disallowed_methods,
            reason = "#806: the behaviour suite's rig (test-support only) sets up and reads back state files beside a gate"
        )]
        let stat = std::fs::metadata(self.state_file(name));
        let meta = stat.expect("a state file");
        std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777
    }

    pub fn seen_ids(&self) -> BTreeMap<[u8; 16], u64> {
        ciborium::from_reader(self.read_state(SEEN_FILE).as_slice()).expect("seen ids")
    }
}

/// The kernel's end of a person's helper's component socket, which the helper's standing
/// session connects to at once.
pub struct FakeKernel {
    _standing: crate::report::Standing,
    link: tokio::task::JoinHandle<Option<tokio::net::UnixStream>>,
    _dir: tempfile::TempDir,
}

impl Drop for FakeKernel {
    fn drop(&mut self) {
        self.link.abort();
    }
}

impl FakeKernel {
    /// A kernel that sends nothing until the test does, on [`FakeKernel::link`].
    pub fn bind(stops: crate::StopFeed) -> FakeKernel {
        Self::serving(stops, false)
    }

    /// A kernel whose first state stops nothing, and which then holds the link open.
    pub fn nothing_stopped(stops: crate::StopFeed) -> FakeKernel {
        Self::serving(stops, true)
    }

    fn serving(stops: crate::StopFeed, nothing_stopped: bool) -> FakeKernel {
        let dir = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir_in("/tmp")
            .expect("a private directory");
        let path = dir.path().join("component.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("a component socket");
        let standing = crate::report::Standing::connect(
            path,
            Arc::new(|_: &str| {}),
            Arc::new(stops),
            maknae_vault::Crl::none(),
            no_graph(),
            crate::report::served_by(maknae_io::effective_uid()),
        );
        let link = tokio::spawn(async move {
            let (mut link, _) = tokio::time::timeout(WAIT, listener.accept())
                .await
                .expect("the standing session connects at once")
                .expect("an accepted link");
            if !nothing_stopped {
                return Some(link);
            }
            send_state(&mut link, 1, Vec::new()).await;
            let _ = tokio::io::copy(&mut link, &mut tokio::io::sink()).await;
            None
        });
        FakeKernel {
            _standing: standing,
            link,
            _dir: dir,
        }
    }

    /// The standing session's connection, for a kernel from [`FakeKernel::bind`].
    pub async fn link(&mut self) -> tokio::net::UnixStream {
        tokio::time::timeout(WAIT, &mut self.link)
            .await
            .expect("a link in time")
            .expect("the accept ran")
            .expect("a kernel that sends its own states")
    }
}

/// Sends the state stopping `stopped` and reads the helper's acks until it is applied.
pub async fn send_state(
    link: &mut tokio::net::UnixStream,
    generation: u64,
    stopped: Vec<maknae_proto::desired::Resource>,
) {
    use maknae_proto::component::{ComponentReply, ComponentUp};
    use maknae_proto::desired::{Applied, State};
    use maknae_proto::launch_wire::{decode_frame, encode_frame, frame_len};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let state = ComponentReply::State(State {
        epoch: 3,
        generation,
        stopped,
    });
    link.write_all(&encode_frame(&state).unwrap())
        .await
        .unwrap();
    loop {
        let mut prefix = [0u8; 4];
        tokio::time::timeout(WAIT, link.read_exact(&mut prefix))
            .await
            .expect("an ack in time")
            .unwrap();
        let len = frame_len::<ComponentUp>(prefix).unwrap();
        let mut frame = vec![0u8; 4 + len];
        frame[..4].copy_from_slice(&prefix);
        link.read_exact(&mut frame[4..]).await.unwrap();
        let ComponentUp::Ack(ack) = decode_frame::<ComponentUp>(&frame).unwrap() else {
            panic!("a graph report from a helper sent no graph")
        };
        if ack.applied == Applied::Through(generation) {
            return;
        }
    }
}

pub fn task(n: u8) -> TaskId {
    TaskId([n; 16])
}

fn running(h: &impl Harness) -> Vec<(InvocationId, Option<TaskId>)> {
    h.gate().observe().running
}

fn refusals(h: &impl Harness) -> Vec<Refusal> {
    h.gate().observe().refusals
}

fn launches(h: &impl Harness) -> Vec<WireObligation> {
    h.gate().observe().launches
}

fn exits(h: &impl Harness) -> Vec<(InvocationId, LaunchExit)> {
    h.gate().observe().exits
}

fn stop_calls(h: &impl Harness) -> usize {
    h.gate().observe().stop_calls
}

pub async fn launch_with<L: Launcher>(
    l: &mut L,
    ob: WireObligation,
    credentials: LaunchCredentials,
    inputs: LaunchInputs,
    workspace: Option<OwnedFd>,
) -> Result<Launched, LaunchError> {
    tokio::time::timeout(WAIT, l.launch(ob, credentials, inputs, workspace))
        .await
        .expect("the launch answers within its bound")
}

pub const PULL_IDENTITY: &[u8] =
    b"0808abcd0808abcd0808abcd0808abcd0808abcd0808abcd0808abcd08080002";

pub fn credentials(invocation: [u8; 16]) -> LaunchCredentials {
    let mut lc = LaunchCredentials::new(invocation);
    MaknaeSecretBytes::new(Zeroizing::new(PULL_IDENTITY.to_vec()))
        .expect("a pull identity")
        .into_delivered()
        .deliver_as_pull_identity(&mut lc);
    lc
}

pub async fn launch<L: Launcher>(l: &mut L, ob: WireObligation) -> Result<Launched, LaunchError> {
    let id = invocation_of(&ob).expect("an invocation id");
    launch_with(l, ob, credentials(id.0), LaunchInputs::default(), None).await
}

pub async fn end_of(launched: Launched) -> LaunchEnd {
    tokio::time::timeout(WAIT, launched.end())
        .await
        .expect("the launch ends within its bound")
        .expect("the launch has an exit")
}

/// The launch's exit, which must come within `within`.
pub async fn exit_only(launched: Launched, within: Duration) -> Result<LaunchExit, LaunchError> {
    tokio::time::timeout(within, launched.end())
        .await
        .expect("the launch ends within its bound")
        .map(|end| end.exit)
}

pub async fn exit_of(launched: Launched) -> LaunchExit {
    end_of(launched).await.exit
}

async fn until_running(h: &impl Harness, n: usize) {
    let deadline = std::time::Instant::now() + WAIT;
    while running(h).len() != n {
        assert!(
            std::time::Instant::now() < deadline,
            "running {:?}, wanted {n}",
            running(h)
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn nothing_ran(h: &impl Harness) {
    assert!(running(h).is_empty(), "{:?}", running(h));
    assert!(launches(h).is_empty(), "{:?}", launches(h));
}

/// The launch future, polled until the gate holds the launch at its pause, then dropped.
async fn held_at_the_hook<L: Launcher>(
    h: &impl Harness,
    l: &mut L,
    ob: WireObligation,
) -> std::sync::mpsc::Sender<()> {
    let pause = h.gate().pause_next_admit();
    let at_pause = pause.reached;
    let id = invocation_of(&ob).expect("an invocation id");
    tokio::select! {
        _ = l.launch(ob, credentials(id.0), LaunchInputs::default(), None) => {
            panic!("the launch answered past the hook")
        }
        got = tokio::task::spawn_blocking(move || at_pause.recv_timeout(WAIT)) => {
            got.expect("the pause watcher").expect("the frames were written");
        }
    }
    pause.release
}

async fn until_exit(h: &impl Harness, id: InvocationId) -> LaunchExit {
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        if let Some((_, exit)) = exits(h).into_iter().find(|(i, _)| *i == id) {
            return exit;
        }
        assert!(std::time::Instant::now() < deadline, "{id:?} never ended");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

const BODY: &str = "/run/maknae/slots/body";
const NOTES: &str = "/run/maknae/slots/notes";

pub async fn a_deadline_that_passes_during_acceptance_refuses_the_launch<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let h = start(&r);
    h.target_runs();
    let mut l = h.launcher();
    let ob = r.signed(1, None);
    let now = Arc::clone(&r.now);
    h.gate().after_next_persist(Box::new(move || {
        now.fetch_add(MINUTE, Ordering::SeqCst);
    }));
    assert_eq!(launch(&mut l, ob).await.unwrap_err(), LaunchError::Refused);
    assert_eq!(refusals(&h), [Refusal::Expired]);
    nothing_ran(&h);
    assert!(exits(&h).is_empty(), "{:?}", exits(&h));
    assert!(r.seen_ids().contains_key(&[1; 16]), "the id stays spent");
}

pub async fn a_signed_launch_starts_and_exits_with_its_status<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let h = start(&r);
    h.target_exit(3);
    let mut l = h.launcher();
    let launched = launch(&mut l, r.signed(1, None)).await.unwrap();
    assert_eq!(launched.invocation, InvocationId([1; 16]));
    assert_eq!(exit_of(launched).await, LaunchExit::Code(3));
    assert_eq!(launches(&h).len(), 1);
    assert!(refusals(&h).is_empty());
    assert!(running(&h).is_empty());
}

pub async fn a_runtime_refusal_ends_not_started<H: Harness>(start: &impl Fn(&Rig) -> H) {
    let r = rig();
    let h = start(&r);
    h.target_refuses(LaunchRefusalCode::Mount);
    let mut l = h.launcher();
    let launched = launch(&mut l, r.signed(1, None)).await.unwrap();
    assert_eq!(
        exit_of(launched).await,
        LaunchExit::NotStarted(LaunchRefusalCode::Mount)
    );
    assert_eq!(
        until_exit(&h, InvocationId([1; 16])).await,
        LaunchExit::NotStarted(LaunchRefusalCode::Mount)
    );
    assert!(refusals(&h).is_empty(), "{:?}", refusals(&h));
    assert!(running(&h).is_empty());
    h.target_exit(4);
    let next = launch(&mut l, r.signed(2, None)).await.unwrap();
    assert_eq!(exit_of(next).await, LaunchExit::Code(4));
}

pub async fn an_edited_obligation_is_refused<H: Harness>(start: &impl Fn(&Rig) -> H) {
    type Edit = fn(&mut BTreeMap<String, WireAttr>);
    let edits: [(&str, Edit); 8] = [
        ("workspace.mask dropped", |p| {
            p.remove("workspace.mask");
        }),
        ("network.sites widened", |p| {
            p.insert(
                "network.sites".into(),
                WireAttr::Set(vec!["github.com".into(), "evil.example".into()]),
            );
        }),
        ("workspace.root changed", |p| {
            p.insert("workspace.root".into(), WireAttr::Str("/elsewhere".into()));
        }),
        ("workspace.ino changed", |p| {
            let WireAttr::Int(ino) = p["workspace.ino"] else {
                unreachable!()
            };
            p.insert("workspace.ino".into(), WireAttr::Int(ino + 1));
        }),
        ("executes_workspace flipped", |p| {
            p.insert("executes_workspace".into(), WireAttr::Bool(true));
        }),
        ("deadline extended", |p| {
            let WireAttr::Int(d) = p["deadline"] else {
                unreachable!()
            };
            p.insert("deadline".into(), WireAttr::Int(d + MINUTE as i64));
        }),
        ("issued moved past a stop", |p| {
            let WireAttr::Int(i) = p["issued"] else {
                unreachable!()
            };
            p.insert("issued".into(), WireAttr::Int(i + MINUTE as i64));
        }),
        ("invocation.id swapped", |p| {
            p.insert(
                "invocation.id".into(),
                WireAttr::Str(InvocationId([0xee; 16]).to_hex()),
            );
        }),
    ];
    let r = rig();
    let a = r.work_dir("a");
    let h = start(&r);
    h.target_runs();
    let mut l = h.launcher();
    for (n, (what, edit)) in edits.into_iter().enumerate() {
        let mut ob = r.mounting(n as u8 + 1, &a);
        edit(&mut ob.params);
        let fd = maknae_io::open_directory_for_delegation(&a).unwrap();
        let id = invocation_of(&ob).unwrap();
        let got = launch_with(
            &mut l,
            ob,
            credentials(id.0),
            LaunchInputs::default(),
            Some(fd),
        )
        .await;
        assert_eq!(got.unwrap_err(), LaunchError::Refused, "{what}");
        assert_eq!(
            refusals(&h).last(),
            Some(&Refusal::BadSignature(LaunchSignatureError::BadSignature)),
            "{what}"
        );
        nothing_ran(&h);
    }
    let fd = maknae_io::open_directory_for_delegation(&a).unwrap();
    let ob = r.mounting(9, &a);
    let got = launch_with(
        &mut l,
        ob,
        credentials([9; 16]),
        LaunchInputs::default(),
        Some(fd),
    )
    .await;
    assert!(got.is_ok(), "the unedited control launches");
    assert_eq!(running(&h).len(), 1);
}

async fn mounted<L: Launcher>(
    l: &mut L,
    ob: WireObligation,
    dir: Option<&Path>,
) -> Result<Launched, LaunchError> {
    let id = invocation_of(&ob).unwrap();
    let fd = dir.map(|d| maknae_io::open_directory_for_delegation(d).unwrap());
    launch_with(l, ob, credentials(id.0), LaunchInputs::default(), fd).await
}

pub async fn a_launcher_handed_another_directory_is_refused<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let (a, b) = (r.work_dir("a"), r.work_dir("b"));
    let h = start(&r);
    h.target_exit(0);
    let mut l = h.launcher();
    let got = mounted(&mut l, r.mounting(1, &a), Some(&b)).await;
    assert_eq!(got.unwrap_err(), LaunchError::Refused);
    assert_eq!(refusals(&h), [Refusal::WorkspaceMismatch]);
    nothing_ran(&h);
    let got = mounted(&mut l, r.mounting(2, &a), Some(&a)).await.unwrap();
    assert_eq!(exit_of(got).await, LaunchExit::Code(0));
}

pub async fn a_mounting_launch_with_no_descriptor_is_refused<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let a = r.work_dir("a");
    let h = start(&r);
    h.target_exit(0);
    let got = mounted(&mut h.launcher(), r.mounting(1, &a), None).await;
    assert_eq!(got.unwrap_err(), LaunchError::Refused);
    assert_eq!(refusals(&h), [Refusal::WorkspaceMismatch]);
    nothing_ran(&h);
}

pub async fn a_directory_renamed_after_signing_is_launched_on_the_signed_inode<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let a = r.work_dir("a");
    let first = r.mounting(1, &a);
    let second = r.mounting(2, &a);
    let original = maknae_io::open_directory_for_delegation(&a).unwrap();
    r.rename(&a, &r.state_dir().join("moved"));
    let a = r.work_dir("a");
    let h = start(&r);
    h.target_exit(0);
    let mut l = h.launcher();
    let got = launch_with(
        &mut l,
        first,
        credentials([1; 16]),
        LaunchInputs::default(),
        Some(original),
    )
    .await
    .unwrap();
    assert_eq!(exit_of(got).await, LaunchExit::Code(0));
    let got = mounted(&mut l, second, Some(&a)).await;
    assert_eq!(got.unwrap_err(), LaunchError::Refused);
    assert_eq!(refusals(&h), [Refusal::WorkspaceMismatch]);
    assert_eq!(launches(&h).len(), 1);
}

pub async fn a_launch_for_another_uid_is_refused<H: Harness>(start: &impl Fn(&Rig) -> H) {
    let r = rig();
    let h = start(&r);
    h.target_exit(0);
    let mut ob = r.unsigned(1, None);
    ob.params
        .insert("subject.uid".into(), WireAttr::Int(i64::from(r.euid) + 1));
    let got = launch(&mut h.launcher(), r.sign(ob)).await;
    assert_eq!(got.unwrap_err(), LaunchError::Refused);
    assert_eq!(refusals(&h), [Refusal::NotMine]);
    nothing_ran(&h);
}

pub async fn a_credential_frame_for_another_invocation_is_refused<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let h = start(&r);
    h.target_exit(0);
    let got = launch_with(
        &mut h.launcher(),
        r.signed(1, None),
        credentials([9; 16]),
        LaunchInputs::default(),
        None,
    )
    .await;
    assert_eq!(got.unwrap_err(), LaunchError::Refused);
    assert_eq!(refusals(&h), [Refusal::Credentials]);
    nothing_ran(&h);
}

pub async fn a_reused_invocation_id_is_refused<H: Harness>(start: &impl Fn(&Rig) -> H) {
    let r = rig();
    let h = start(&r);
    h.target_exit(0);
    let mut l = h.launcher();
    let ob = r.signed(1, None);
    launch(&mut l, ob.clone()).await.unwrap();
    assert_eq!(launch(&mut l, ob).await.unwrap_err(), LaunchError::Refused);
    assert_eq!(refusals(&h), [Refusal::Replayed]);
    assert_eq!(launches(&h).len(), 1);
}

pub async fn a_past_deadline_is_refused<H: Harness>(start: &impl Fn(&Rig) -> H) {
    let r = rig();
    let h = start(&r);
    h.target_exit(0);
    let mut ob = r.unsigned(1, None);
    ob.params
        .insert("deadline".into(), WireAttr::Int(r.now() as i64));
    let got = launch(&mut h.launcher(), r.sign(ob)).await;
    assert_eq!(got.unwrap_err(), LaunchError::Refused);
    assert_eq!(refusals(&h), [Refusal::Expired]);
    nothing_ran(&h);
    assert!(r.seen_ids().is_empty(), "an expired launch spends no id");
    let mut ob = r.unsigned(2, None);
    ob.params
        .insert("deadline".into(), WireAttr::Int(r.now() as i64 + 1));
    launch(&mut h.launcher(), r.sign(ob)).await.unwrap();
}

pub async fn a_restarted_helper_refuses_a_replay<H: Harness>(start: &impl Fn(&Rig) -> H) {
    let r = rig();
    let ob = r.signed(1, None);
    let first = start(&r);
    first.target_exit(0);
    launch(&mut first.launcher(), ob.clone()).await.unwrap();
    drop(first);
    let again = start(&r);
    again.target_exit(0);
    assert_eq!(
        launch(&mut again.launcher(), ob).await.unwrap_err(),
        LaunchError::Refused
    );
    assert_eq!(refusals(&again), [Refusal::Replayed]);
}

pub async fn seen_ids_past_their_deadline_are_pruned<H: Harness>(start: &impl Fn(&Rig) -> H) {
    let r = rig();
    let h = start(&r);
    h.target_exit(0);
    let mut l = h.launcher();
    launch(&mut l, r.signed(1, None)).await.unwrap();
    assert_eq!(r.seen_ids().into_keys().collect::<Vec<_>>(), [[1; 16]]);
    r.advance(MINUTE);
    launch(&mut l, r.signed(2, None)).await.unwrap();
    let seen = r.seen_ids();
    assert_eq!(seen.keys().collect::<Vec<_>>(), [&[2; 16]]);
    assert_eq!(seen[&[2; 16]], r.now() + MINUTE);
}

pub async fn a_first_run_creates_the_seen_file<H: Harness>(start: &impl Fn(&Rig) -> H) {
    let r = rig();
    assert!(!r.state_file(SEEN_FILE).exists());
    let h = start(&r);
    h.target_exit(0);
    assert!(r.seen_ids().is_empty());
    assert_eq!(r.state_mode(SEEN_FILE), 0o600);
    launch(&mut h.launcher(), r.signed(1, None)).await.unwrap();
}

pub async fn a_corrupt_seen_file_refuses_every_launch<H: Harness>(start: &impl Fn(&Rig) -> H) {
    let r = rig();
    let garbage = b"\xff\x00sentinel-771-not-cbor".to_vec();
    r.write_state(SEEN_FILE, &garbage, 0o600);
    let h = start(&r);
    h.target_exit(0);
    let mut l = h.launcher();
    for id in [1, 2] {
        assert_eq!(
            launch(&mut l, r.signed(id, None)).await.unwrap_err(),
            LaunchError::Refused
        );
    }
    assert_eq!(refusals(&h), [Refusal::Seen, Refusal::Seen]);
    assert_eq!(r.read_state(SEEN_FILE), garbage);
    nothing_ran(&h);
}

pub async fn a_seen_file_removed_after_start_refuses_every_launch<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let h = start(&r);
    h.target_exit(0);
    let mut l = h.launcher();
    launch(&mut l, r.signed(1, None)).await.unwrap();
    r.remove_state(SEEN_FILE);
    for id in [2, 3] {
        assert_eq!(
            launch(&mut l, r.signed(id, None)).await.unwrap_err(),
            LaunchError::Refused
        );
    }
    assert_eq!(refusals(&h), [Refusal::Seen, Refusal::Seen]);
    assert!(!r.state_file(SEEN_FILE).exists());
    assert_eq!(launches(&h).len(), 1);
}

pub async fn a_launch_running_at_its_deadline_is_stopped_with_no_stop_from_the_launcher<
    H: Harness,
>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let h = start(&r);
    h.target_runs();
    let mut l = h.launcher();
    let launched = launch(&mut l, r.signed(1, Some(task(1)))).await.unwrap();
    h.gate().tick();
    assert_eq!(running(&h), [(InvocationId([1; 16]), Some(task(1)))]);
    r.advance(MINUTE);
    h.gate().tick();
    assert_eq!(exit_of(launched).await, LaunchExit::Stopped);
    assert!(running(&h).is_empty());
    assert_eq!(stop_calls(&h), 0);
}

pub async fn an_obligation_with_no_issued_time_or_over_the_span_is_refused<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let h = start(&r);
    h.target_exit(0);
    let mut l = h.launcher();
    type Edit = fn(&Rig, &mut BTreeMap<String, WireAttr>);
    let edits: [Edit; 4] = [
        |_, p| {
            p.remove("issued");
        },
        |_, p| {
            p.insert("issued".into(), WireAttr::Str("now".into()));
        },
        |r, p| {
            let deadline = r.now() + MINUTE;
            p.insert("issued".into(), WireAttr::Int((deadline + 1) as i64));
        },
        |r, p| {
            let deadline = r.now() + MINUTE;
            p.insert(
                "issued".into(),
                WireAttr::Int((deadline - span_ms() - 1) as i64),
            );
        },
    ];
    for (n, edit) in edits.into_iter().enumerate() {
        let mut ob = r.unsigned(n as u8 + 1, None);
        edit(&r, &mut ob.params);
        let got = launch(&mut l, r.sign(ob)).await;
        assert_eq!(got.unwrap_err(), LaunchError::Refused, "case {n}");
        assert_eq!(refusals(&h).last(), Some(&Refusal::Issued), "case {n}");
    }
    nothing_ran(&h);
    let mut ob = r.unsigned(9, None);
    let deadline = r.now() + MINUTE;
    ob.params.insert(
        "issued".into(),
        WireAttr::Int((deadline - span_ms()) as i64),
    );
    launch(&mut l, r.sign(ob)).await.unwrap();
}

pub async fn stop_all_stops_everything_this_launcher_started_and_nothing_else<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let h = start(&r);
    h.target_runs();
    let (mut one, mut two) = (h.launcher(), h.launcher());
    let a = launch(&mut one, r.signed(1, Some(task(1)))).await.unwrap();
    let b = launch(&mut one, r.signed(2, Some(task(2)))).await.unwrap();
    let _c = launch(&mut two, r.signed(3, Some(task(1)))).await.unwrap();
    one.stop_all().await;
    assert_eq!(exit_of(a).await, LaunchExit::Stopped);
    assert_eq!(exit_of(b).await, LaunchExit::Stopped);
    assert_eq!(running(&h), [(InvocationId([3; 16]), Some(task(1)))]);
    assert_eq!(stop_calls(&h), 1);
}

/// The launch is held at the gate after its frames were written; its future is dropped, so the
/// launcher's own `stop_all` reaches it.
pub async fn a_stop_between_write_and_register_still_stops_the_launch<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let h = start(&r);
    h.target_runs();
    let mut l = h.launcher();
    let release_hook = held_at_the_hook(&h, &mut l, r.signed(1, Some(task(1)))).await;
    l.stop_all().await;
    release_hook.send(()).unwrap();
    assert_eq!(
        until_exit(&h, InvocationId([1; 16])).await,
        LaunchExit::Stopped
    );
    assert!(running(&h).is_empty());
    h.gate().tick();
    assert!(running(&h).is_empty());
    assert_eq!(stop_calls(&h), 1);
}

pub async fn a_launcher_dropped_while_a_launch_is_in_flight_cuts_it<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let h = start(&r);
    h.target_runs();
    let mut l = h.launcher();
    let release_hook = held_at_the_hook(&h, &mut l, r.signed(1, Some(task(1)))).await;
    drop(l);
    let deadline = std::time::Instant::now() + WAIT;
    while h.gate().observe().dropped_launchers == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the dead-man never ran"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    release_hook.send(()).unwrap();
    assert_eq!(
        until_exit(&h, InvocationId([1; 16])).await,
        LaunchExit::Stopped
    );
    assert!(running(&h).is_empty());
    assert_eq!(stop_calls(&h), 0);
}

pub async fn dropping_the_launcher_stops_what_it_started<H: Harness>(start: &impl Fn(&Rig) -> H) {
    let r = rig();
    let h = start(&r);
    h.target_runs();
    let (mut one, mut two) = (h.launcher(), h.launcher());
    let a = launch(&mut one, r.signed(1, Some(task(1)))).await.unwrap();
    let _b = launch(&mut two, r.signed(2, Some(task(1)))).await.unwrap();
    drop(one);
    assert_eq!(exit_of(a).await, LaunchExit::Stopped);
    until_running(&h, 1).await;
    assert_eq!(running(&h), [(InvocationId([2; 16]), Some(task(1)))]);
    assert_eq!(stop_calls(&h), 0);
}

pub async fn mismatched_inputs_are_refused<H: Harness>(start: &impl Fn(&Rig) -> H) {
    let r = rig();
    let h = start(&r);
    h.target_exit(0);
    let mut l = h.launcher();
    let mut ob = r.unsigned(1, None);
    ob.params.insert(
        "stdin.sha384".into(),
        WireAttr::Str(sha384_hex(b"sentinel-771-right")),
    );
    ob.params
        .insert("files.path".into(), WireAttr::List(vec![BODY.into()]));
    ob.params.insert(
        "files.sha384".into(),
        WireAttr::List(vec![sha384_hex(b"sentinel-771-body")]),
    );
    let ob = r.sign(ob);
    let inputs = |stdin: &[u8], body: &[u8]| LaunchInputs {
        stdin: Some(Zeroizing::new(stdin.to_vec())),
        files: vec![(BODY.into(), Zeroizing::new(body.to_vec()))],
    };
    let file = |path: &str| {
        (
            path.to_string(),
            Zeroizing::new(b"sentinel-771-body".to_vec()),
        )
    };
    let cases = [
        inputs(b"sentinel-771-wrong", b"sentinel-771-body"),
        inputs(b"sentinel-771-right", b"sentinel-771-wrong"),
        LaunchInputs {
            stdin: None,
            files: vec![file(BODY)],
        },
        LaunchInputs {
            stdin: Some(Zeroizing::new(b"sentinel-771-right".to_vec())),
            files: vec![],
        },
        LaunchInputs {
            stdin: Some(Zeroizing::new(b"sentinel-771-right".to_vec())),
            files: vec![file("/run/maknae/slots/sentinel-771-other")],
        },
        LaunchInputs {
            stdin: Some(Zeroizing::new(b"sentinel-771-right".to_vec())),
            files: vec![file(BODY), file(BODY)],
        },
    ];
    for (n, given) in cases.into_iter().enumerate() {
        let got = launch_with(&mut l, ob.clone(), credentials([1; 16]), given, None).await;
        assert_eq!(got.unwrap_err(), LaunchError::Refused, "case {n}");
        assert_eq!(refusals(&h).last(), Some(&Refusal::Inputs), "case {n}");
    }
    nothing_ran(&h);
    let got = launch_with(
        &mut l,
        ob,
        credentials([1; 16]),
        inputs(b"sentinel-771-right", b"sentinel-771-body"),
        None,
    )
    .await;
    assert!(got.is_ok(), "matching inputs launch");
    let stray = launch_with(
        &mut l,
        r.signed(2, None),
        credentials([2; 16]),
        inputs(b"sentinel-771-right", b"sentinel-771-body"),
        None,
    )
    .await;
    assert_eq!(
        stray.unwrap_err(),
        LaunchError::Refused,
        "inputs the launch never signed"
    );
}

pub async fn files_are_matched_by_their_signed_path_not_their_order<H: Harness>(
    start: &impl Fn(&Rig) -> H,
) {
    let r = rig();
    let h = start(&r);
    h.target_exit(0);
    let mut l = h.launcher();
    let signed = |id: u8| {
        let mut ob = r.unsigned(id, None);
        ob.params.insert(
            "files.path".into(),
            WireAttr::List(vec![BODY.into(), NOTES.into()]),
        );
        ob.params.insert(
            "files.sha384".into(),
            WireAttr::List(vec![
                sha384_hex(b"sentinel-771-body"),
                sha384_hex(b"sentinel-771-notes"),
            ]),
        );
        r.sign(ob)
    };
    let given = |files: [(&str, &[u8]); 2]| LaunchInputs {
        stdin: None,
        files: files
            .into_iter()
            .map(|(p, b)| (p.to_string(), Zeroizing::new(b.to_vec())))
            .collect(),
    };
    let swapped = launch_with(
        &mut l,
        signed(1),
        credentials([1; 16]),
        given([(NOTES, b"sentinel-771-notes"), (BODY, b"sentinel-771-body")]),
        None,
    )
    .await;
    assert_eq!(exit_of(swapped.unwrap()).await, LaunchExit::Code(0));
    let crossed = launch_with(
        &mut l,
        signed(2),
        credentials([2; 16]),
        given([(BODY, b"sentinel-771-notes"), (NOTES, b"sentinel-771-body")]),
        None,
    )
    .await;
    assert_eq!(crossed.unwrap_err(), LaunchError::Refused);
    assert_eq!(refusals(&h), [Refusal::Inputs]);
    assert_eq!(launches(&h).len(), 1);
}

pub async fn a_full_frame_reaches_the_helper<H: Harness>(start: &impl Fn(&Rig) -> H) {
    let r = rig();
    let filled = |pad: usize| {
        let mut ob = r.unsigned(1, None);
        ob.params
            .insert("sentinel-771-pad".into(), WireAttr::Str("p".repeat(pad)));
        r.sign(ob)
    };
    let body_len = |ob: &WireObligation| {
        let mut body = Vec::new();
        ciborium::into_writer(ob, &mut body).unwrap();
        body.len()
    };
    let probe = filled(0);
    let overhead = body_len(&probe);
    let pad = LAUNCH_FRAME_MAX - overhead - 8;
    let ob = filled(pad);
    let len = body_len(&ob);
    assert!(
        (LAUNCH_FRAME_MAX - 8..=LAUNCH_FRAME_MAX).contains(&len),
        "{len}"
    );
    let h = start(&r);
    h.target_exit(0);
    let started = std::time::Instant::now();
    let mut l = h.launcher();
    let got = launch(&mut l, ob).await.unwrap();
    assert_eq!(exit_of(got).await, LaunchExit::Code(0));
    assert!(started.elapsed() < IO_BOUND, "{:?}", started.elapsed());
    let over = filled(pad + 64);
    assert!(encode_launch_frame(&over).is_err());
    assert_eq!(
        launch(&mut h.launcher(), over).await.unwrap_err(),
        LaunchError::Refused
    );
    assert_eq!(refusals(&h), [Refusal::Frame]);
}

#[cfg(test)]
mod direct {
    use super::*;
    use crate::Registration;
    use maknae_proto::launch::decode_launch_frame;
    use maknae_proto::{LaunchSeq, LauncherId};
    use std::sync::atomic::AtomicU8;
    use std::sync::Mutex;

    /// The gate with no wire between it and its launchers: frames are encoded and decoded in
    /// place, and the gate's own tests run the suite through it.
    struct Direct {
        gate: Arc<Gate>,
        behaviour: Arc<Mutex<Behaviour>>,
        next: AtomicU8,
    }

    struct DirectLauncher {
        gate: Arc<Gate>,
        behaviour: Arc<Mutex<Behaviour>>,
        id: LauncherId,
        seq: u64,
    }

    /// A restart waits for the stopped gate's last holder to let go of the state directory.
    fn start(r: &Rig) -> Direct {
        let deadline = std::time::Instant::now() + WAIT;
        let gate = loop {
            match r.open_gate() {
                Err(GateError::Held(_)) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                gate => break gate.unwrap(),
            }
        };
        Direct {
            gate: Arc::new(gate),
            behaviour: Arc::new(Mutex::new(Behaviour::Exit(0))),
            next: AtomicU8::new(0),
        }
    }

    impl Harness for Direct {
        type L = DirectLauncher;
        fn launcher(&self) -> DirectLauncher {
            let n = self.next.fetch_add(1, Ordering::SeqCst) + 1;
            DirectLauncher {
                gate: Arc::clone(&self.gate),
                behaviour: Arc::clone(&self.behaviour),
                id: LauncherId([n; 16]),
                seq: 0,
            }
        }
        fn gate(&self) -> &Gate {
            &self.gate
        }
        fn target_exit(&self, code: i32) {
            *self.behaviour.lock().unwrap() = Behaviour::Exit(code);
        }
        fn target_runs(&self) {
            *self.behaviour.lock().unwrap() = Behaviour::Run;
        }
        fn target_refuses(&self, code: LaunchRefusalCode) {
            *self.behaviour.lock().unwrap() = Behaviour::NotStarted(code);
        }
    }

    type Served = Result<(Option<LaunchEnd>, CutHandle), ()>;

    fn serve(
        gate: &Gate,
        reg: Registration,
        signed: &WireObligation,
        credentials: &LaunchCredentials,
        inputs: &LaunchInputs,
        workspace: Option<&OwnedFd>,
        behaviour: Behaviour,
    ) -> Served {
        let frame = encode_launch_frame(signed)
            .ok()
            .and_then(|f| decode_launch_frame(&f).ok());
        let Some(signed) = frame else {
            gate.refuse(reg, Refusal::Frame);
            return Err(());
        };
        let admitted = gate
            .admit(&reg, &signed, credentials, inputs, workspace)
            .map_err(|_| ())?;
        Ok((script(gate, &admitted, behaviour), admitted.cut))
    }

    impl Launcher for DirectLauncher {
        async fn launch(
            &mut self,
            signed: WireObligation,
            credentials: LaunchCredentials,
            inputs: LaunchInputs,
            workspace: Option<OwnedFd>,
        ) -> Result<Launched, LaunchError> {
            self.seq += 1;
            let reg = self.gate.register(self.id, LaunchSeq(self.seq));
            let invocation = invocation_of(&signed).unwrap_or(InvocationId([0; 16]));
            let (verdict, answered) = oneshot::channel::<Served>();
            let gate = Arc::clone(&self.gate);
            let behaviour = Arc::clone(&self.behaviour);
            std::thread::spawn(move || {
                let served = reg.map_err(|_| ()).and_then(|reg| {
                    let behaviour = *behaviour.lock().unwrap();
                    serve(
                        &gate,
                        reg,
                        &signed,
                        &credentials,
                        &inputs,
                        workspace.as_ref(),
                        behaviour,
                    )
                });
                let _ = verdict.send(served);
            });
            match answered.await {
                Ok(Ok((ended, cut))) => Ok(Launched::new(invocation, exit_channel(ended, cut))),
                Ok(Err(())) | Err(_) => Err(LaunchError::Refused),
            }
        }

        async fn stop_all(&mut self) {
            self.gate.stop_all(self.id, LaunchSeq(self.seq));
        }
    }

    impl Drop for DirectLauncher {
        fn drop(&mut self) {
            self.gate.drop_launcher(self.id);
        }
    }

    macro_rules! cases {
        ($($case:ident),* $(,)?) => {$(
            #[tokio::test(flavor = "multi_thread")]
            async fn $case() {
                super::$case(&start).await;
            }
        )*};
    }

    cases!(
        a_deadline_that_passes_during_acceptance_refuses_the_launch,
        a_signed_launch_starts_and_exits_with_its_status,
        a_runtime_refusal_ends_not_started,
        an_edited_obligation_is_refused,
        a_launcher_handed_another_directory_is_refused,
        a_mounting_launch_with_no_descriptor_is_refused,
        a_directory_renamed_after_signing_is_launched_on_the_signed_inode,
        a_launch_for_another_uid_is_refused,
        a_credential_frame_for_another_invocation_is_refused,
        a_reused_invocation_id_is_refused,
        a_past_deadline_is_refused,
        a_restarted_helper_refuses_a_replay,
        seen_ids_past_their_deadline_are_pruned,
        a_first_run_creates_the_seen_file,
        a_corrupt_seen_file_refuses_every_launch,
        a_seen_file_removed_after_start_refuses_every_launch,
        a_launch_running_at_its_deadline_is_stopped_with_no_stop_from_the_launcher,
        an_obligation_with_no_issued_time_or_over_the_span_is_refused,
        stop_all_stops_everything_this_launcher_started_and_nothing_else,
        a_stop_between_write_and_register_still_stops_the_launch,
        a_launcher_dropped_while_a_launch_is_in_flight_cuts_it,
        dropping_the_launcher_stops_what_it_started,
        mismatched_inputs_are_refused,
        files_are_matched_by_their_signed_path_not_their_order,
        a_full_frame_reaches_the_helper,
    );
}
