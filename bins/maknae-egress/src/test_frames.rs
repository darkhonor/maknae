#![cfg(test)]
#![allow(clippy::disallowed_methods)]

use crate::serve::{serve_one, FrameRefs, MintFrames, ReachFrames, ServeError, FRAME_IO_TIMEOUT};
use crate::turns::{Turn, Turns};
use maknae_config::EgressBounds;
use maknae_proto::{
    ContentBlock, EgressFrame, EgressFrameReply, EgressFrameRequest, EgressSocketReply, ReachReply,
    ReachRequest, SecretText,
};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::atomic::AtomicBool;

pub(crate) const ALICE: &str = "maknae/users/alice/openai/personal";

/// The runtime every served connection's graph wait is driven on.
pub(crate) fn shared_runtime() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(runtime)
}

/// The Egress Daemon's graph holder under a test kernel, and how long a frame waits on it.
pub(crate) struct Graphs {
    ca: TestCa,
    pub(crate) hold: Arc<maknae_vault::graph_hold::GraphHold>,
    pub(crate) within: Duration,
}

impl Graphs {
    /// A holder that has never held a graph.
    pub(crate) fn none() -> Self {
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let hold = maknae_vault::graph_hold::GraphHold::new(
            ca.trust(),
            maknae_vault::test_pki::TRUST_DOMAIN,
            maknae_vault::Plane::Egress.identity_name(),
        );
        Self {
            ca,
            hold,
            within: FRAME_IO_TIMEOUT,
        }
    }

    /// A holder whose valid graph lists `providers`.
    pub(crate) fn confirmed(providers: &[(&str, &str)]) -> Self {
        let g = Self::none();
        g.confirm(providers);
        g
    }

    /// A holder whose valid graph lists `frame`'s provider at `frame`'s endpoint, if it names one.
    pub(crate) fn listing(frame: &EgressFrame) -> Self {
        match frame {
            EgressFrame::Prompt(req) => Self::confirmed(&[(provider(req), &req.endpoint)]),
            EgressFrame::Mint(_) | EgressFrame::Reach(_) => Self::confirmed(&[]),
        }
    }

    /// [`Self::listing`] for a length-prefixed frame; bytes that are not one list nothing.
    pub(crate) fn listing_prefixed(bytes: &[u8]) -> Self {
        match bytes
            .get(4..)
            .and_then(|b| maknae_proto::decode_egress_frame(b).ok())
        {
            Some(frame) => Self::listing(&frame),
            None => Self::confirmed(&[]),
        }
    }

    pub(crate) fn within(self, within: Duration) -> Self {
        Self { within, ..self }
    }

    /// Holds a graph listing `providers`, without a beat naming it.
    pub(crate) fn hold(&self, providers: &[(&str, &str)]) -> GraphVersion {
        let (whole, v) = self.ca.kernel_graph(
            maknae_vault::Plane::Egress.identity_name(),
            maknae_vault::test_pki::TRUST_DOMAIN,
            1,
            providers,
        );
        assert_eq!(self.hold.take(self.hold.check(&whole)), None);
        v
    }

    /// Holds a graph listing `providers` and names it in a beat.
    pub(crate) fn confirm(&self, providers: &[(&str, &str)]) -> GraphVersion {
        let v = self.hold(providers);
        self.hold.named(Some(v));
        v
    }

    pub(crate) fn refs<'a>(
        &'a self,
        mint: Option<&'a dyn MintFrames>,
        reach: &'a dyn ReachFrames,
        turns: &'a Turns,
    ) -> FrameRefs<'a> {
        FrameRefs {
            mint,
            reach,
            turns,
            graph: &self.hold,
            rt: shared_runtime().handle(),
            graph_within: self.within,
        }
    }
}

/// The provider name a prompt frame's destination carries.
pub(crate) fn provider(req: &EgressFrameRequest) -> &str {
    req.destination.trim_start_matches("provider:")
}

/// A runtime connection threads can each `block_on`, as the daemon's is.
pub(crate) fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

pub(crate) fn canned(
    _a: &maknae_deputy::handle::Admitted<'_>,
    _t: &Turn,
) -> Result<EgressFrameReply, ServeError> {
    Ok(EgressFrameReply::Reply(maknae_proto::PromptReply {
        menu_bytes: 0,
        reasoning: None,
        blocks: vec![],
        tool_calls: vec![],
        usage: None,
    }))
}

pub(crate) fn bounds() -> EgressBounds {
    EgressBounds {
        call_timeout_ms: maknae_config::DEFAULT_CALL_TIMEOUT_MS,
        kv_mount: "maknae-kv".into(),
        user_prefix: "maknae/users".into(),
        agent_prefix: None,
        vault_url: "https://vault.example:8200".into(),
    }
}

pub(crate) fn persons_scope() -> maknae_proto::desired::WorkScope {
    maknae_proto::desired::WorkScope {
        uid: 1000,
        agent: None,
        task: None,
        since: 0,
    }
}

pub(crate) fn coders_scope() -> maknae_proto::desired::WorkScope {
    maknae_proto::desired::WorkScope {
        uid: 2001,
        agent: Some("coder".into()),
        task: None,
        since: 0,
    }
}

pub(crate) const CODERS_TASK: maknae_proto::TaskId = maknae_proto::TaskId([7; 16]);

/// `CODERS_TASK` as a mint frame names it.
pub(crate) fn coders_task() -> String {
    CODERS_TASK.to_string()
}

/// `coders_scope` inside a task run, for a frame that names a task.
pub(crate) fn coders_task_scope() -> maknae_proto::desired::WorkScope {
    maknae_proto::desired::WorkScope {
        task: Some(maknae_proto::desired::TaskRun {
            task: CODERS_TASK,
            run: 1,
        }),
        ..coders_scope()
    }
}

pub(crate) fn request(key: &str) -> EgressFrameRequest {
    EgressFrameRequest {
        deadline_ms: None,
        destination: "provider:openai".into(),
        endpoint: "https://api.example.test/v1".into(),
        model: "m".into(),
        key_vault_path: key.into(),
        key_field: "api_key".into(),
        reasoning_effort: None,
        conversation: "conv1".into(),
        scope: persons_scope(),
        turns: vec![maknae_proto::Turn::User {
            content: vec![ContentBlock::Text {
                text: SecretText::from(zeroize::Zeroizing::new("hi".into())),
            }],
        }],
        output_tokens: None,
        output_tokens_field: None,
        web_tools: maknae_proto::WebTools::default(),
        menu: maknae_proto::forms::MenuFrame::default(),
        sealed_key: maknae_proto::SealedKey::new(vec![7u8; maknae_proto::SEALED_KEY_MIN_BYTES])
            .unwrap(),
    }
}

/// Sockets in this process whose remote end is `port`; one already closed has no inode.
#[cfg(target_os = "linux")]
pub(crate) fn open_to(port: u16) -> usize {
    let port = format!(":{port:04X}");
    std::fs::read_to_string("/proc/self/net/tcp")
        .unwrap()
        .lines()
        .skip(1)
        .map(|row| row.split_whitespace().collect::<Vec<_>>())
        .filter(|cols| cols[2].ends_with(&port) && cols[9] != "0")
        .count()
}

pub(crate) fn encoded_frame(f: &EgressFrame) -> Vec<u8> {
    maknae_proto::encode_egress_frame(f, maknae_proto::EGRESS_REQUEST_FRAME_ENCODE_BYTES)
        .unwrap()
        .to_vec()
}

pub(crate) fn prefixed(body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out
}

pub(crate) fn prompt_frame() -> EgressFrame {
    EgressFrame::Prompt(request(ALICE))
}

pub(crate) fn canned_reply() -> EgressSocketReply {
    EgressSocketReply::Prompt(EgressFrameReply::Reply(maknae_proto::PromptReply {
        menu_bytes: 0,
        reasoning: None,
        blocks: vec![],
        tool_calls: vec![],
        usage: None,
    }))
}

/// Answers every reach frame with one reply, counting the frames it was handed.
pub(crate) struct CannedReach {
    reply: fn() -> ReachReply,
    calls: std::sync::atomic::AtomicUsize,
}

impl CannedReach {
    pub(crate) fn answering(reply: fn() -> ReachReply) -> Self {
        Self {
            reply,
            calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(crate) fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl ReachFrames for CannedReach {
    fn reach(&self, _req: &ReachRequest, _: &dyn Fn() -> bool) -> ReachReply {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        (self.reply)()
    }
}

pub(crate) fn no_reach() -> CannedReach {
    CannedReach::answering(|| ReachReply::Refused(maknae_proto::ReachRefusal::Request))
}

/// One connection carrying `frame`, served with `minting` and the canned provider.
pub(crate) fn served_frame(
    frame: &EgressFrame,
    minting: Option<&dyn MintFrames>,
) -> (Result<(), ServeError>, Option<EgressSocketReply>) {
    served_frame_reaching(frame, minting, &no_reach())
}

pub(crate) fn served_frame_reaching(
    frame: &EgressFrame,
    minting: Option<&dyn MintFrames>,
    reach: &dyn ReachFrames,
) -> (Result<(), ServeError>, Option<EgressSocketReply>) {
    served_frame_in(frame, minting, reach, &Turns::default())
}

/// One connection carrying `frame`, served against `turns`' stop state.
pub(crate) fn served_frame_in(
    frame: &EgressFrame,
    minting: Option<&dyn MintFrames>,
    reach: &dyn ReachFrames,
    turns: &Turns,
) -> (Result<(), ServeError>, Option<EgressSocketReply>) {
    served_frame_under(&Graphs::listing(frame), frame, minting, reach, turns)
}

/// One connection carrying `frame`, served against `turns`' stop state under `graphs`.
pub(crate) fn served_frame_under(
    graphs: &Graphs,
    frame: &EgressFrame,
    minting: Option<&dyn MintFrames>,
    reach: &dyn ReachFrames,
    turns: &Turns,
) -> (Result<(), ServeError>, Option<EgressSocketReply>) {
    let (a, b) = UnixStream::pair().unwrap();
    let bytes = prefixed(&encoded_frame(frame));
    let h = std::thread::spawn(move || {
        let mut c = a;
        c.write_all(&bytes).unwrap();
        let mut back = Vec::new();
        c.read_to_end(&mut back).unwrap();
        back
    });
    let me = nix::unistd::getuid().as_raw();
    let out = serve_one(
        b,
        me,
        &bounds(),
        FRAME_IO_TIMEOUT,
        &AtomicBool::new(false),
        graphs.refs(minting, reach, turns),
        canned,
    );
    let back = h.join().unwrap();
    let reply = (!back.is_empty()).then(|| {
        let n = u32::from_be_bytes(back[..4].try_into().unwrap()) as usize;
        assert_eq!(back.len(), 4 + n);
        maknae_proto::decode_egress_socket_reply(&back[4..]).unwrap()
    });
    (out, reply)
}

pub(crate) fn tasker_reach(server: &str) -> ReachRequest {
    ReachRequest::new(
        server.into(),
        "github".into(),
        20_000,
        maknae_proto::ReachSide::Tasker {
            tasker: "alice".into(),
            expected_path: format!("maknae/users/alice/forges/{server}"),
            key_field: "token".into(),
            nonce: "0123456789abcdef0123456789abcdef".into(),
            sealed: maknae_proto::SealedKey::new(vec![7; maknae_proto::SEALED_KEY_MIN_BYTES])
                .unwrap(),
        },
        vec![repo_ask("o/r")],
        persons_scope(),
    )
    .unwrap()
}

pub(crate) fn agent_reach(server: &str, app: &str) -> ReachRequest {
    agent_reach_for(server, app, coders_scope())
}

/// `agent_reach` with `scope` in place of the coder's own.
pub(crate) fn agent_reach_for(
    server: &str,
    app: &str,
    scope: maknae_proto::desired::WorkScope,
) -> ReachRequest {
    ReachRequest::new(
        server.into(),
        "github".into(),
        20_000,
        maknae_proto::ReachSide::Agent {
            agent: "coder".into(),
            credentials: vec![maknae_proto::CredentialRef {
                kind: "github-app-installation".into(),
                name: app.into(),
            }],
        },
        vec![repo_ask("o/r")],
        scope,
    )
    .unwrap()
}

fn repo_ask(base: &str) -> maknae_proto::RepoAsk {
    maknae_proto::RepoAsk {
        base: base.into(),
        change: None,
        head: None,
    }
}

use crate::control::{serve, Control};
use maknae_crypto::plane_key::PlaneKey;
use maknae_crypto::rcgen::PKCS_ML_DSA_87;
use maknae_crypto::rustls::pki_types::CertificateDer;
use maknae_proto::desired::GraphVersion;
use maknae_proto::launch_wire::{decode_frame, encode_frame};
use maknae_proto::{EgressOrder, EgressOrderReply, RevokeRequest};
use maknae_vault::test_pki::TestCa;
use maknae_vault::{
    ControlTrust, KernelOnly, PlaneConnector, PlaneListener, SanRule, ServerIdentity,
};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub(crate) const DOMAIN: &str = "sentinel-874-egress";

pub(crate) type Dialer = (Vec<CertificateDer<'static>>, Vec<u8>);

pub(crate) struct Rig {
    pub(crate) int: TestCa,
    pub(crate) kernel_uid: u32,
    pub(crate) selinux: bool,
    pub(crate) within: Duration,
}

impl Rig {
    pub(crate) fn new() -> Self {
        maknae_crypto::init().unwrap();
        let int = TestCa::new(PlaneKey::MlDsa87).intermediate("maknae-int", &PKCS_ML_DSA_87);
        Self {
            int,
            kernel_uid: maknae_io::effective_uid(),
            selinux: false,
            within: Duration::from_millis(500),
        }
    }

    pub(crate) fn as_plane(&self, plane: maknae_vault::Plane) -> Dialer {
        self.int.leaf_der(&plane.uri_san(DOMAIN), &PKCS_ML_DSA_87)
    }

    pub(crate) fn kernel(&self) -> Dialer {
        self.as_plane(maknae_vault::Plane::Kernel)
    }

    /// A holder of the daemon's graph under this issuer.
    pub(crate) fn graph(&self) -> Arc<maknae_vault::graph_hold::GraphHold> {
        let trust = ControlTrust::from_pin(
            &self.int.pin(),
            maknae_vault::Crl::none(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let name = maknae_vault::Plane::Egress.identity_name();
        maknae_vault::graph_hold::GraphHold::new(trust, DOMAIN, name)
    }

    /// Serves the endpoint, sends each order from its dialer on its own connection and
    /// returns each reply and what the endpoint journalled.
    pub(crate) fn ordered(
        &self,
        mint: Option<Arc<dyn MintFrames>>,
        orders: Vec<(Dialer, EgressOrder)>,
    ) -> (Vec<Option<EgressOrderReply>>, Vec<String>) {
        let sends = orders
            .into_iter()
            .map(|(d, o)| (d, encode_frame(&o).unwrap().to_vec()))
            .collect();
        self.exchanged(mint, 0, sends)
    }

    /// As `ordered`, with `held` kernel connections opened first and left silent, and each send
    /// the raw bytes written.
    pub(crate) fn exchanged(
        &self,
        mint: Option<Arc<dyn MintFrames>>,
        held: usize,
        sends: Vec<(Dialer, Vec<u8>)>,
    ) -> (Vec<Option<EgressOrderReply>>, Vec<String>) {
        let endpoint = self.serve(mint, Turns::default());
        let outcomes = endpoint.rt.block_on(async {
            let mut silent = Vec::new();
            for _ in 0..held {
                let (chain, key) = self.kernel();
                silent.push(endpoint.connect(chain, key).await.unwrap());
            }
            let mut outcomes = Vec::new();
            for ((chain, key), bytes) in sends {
                outcomes.push(
                    tokio::time::timeout(
                        Duration::from_secs(20),
                        endpoint.dial(chain, key, &bytes),
                    )
                    .await
                    .expect("an order connection ends"),
                );
            }
            drop(silent);
            outcomes
        });
        let said = Arc::clone(&endpoint.said);
        drop(endpoint);
        let said = said.lock().unwrap().clone();
        (outcomes, said)
    }

    /// The real endpoint over `turns`, serving on its own runtime until dropped.
    pub(crate) fn serve(&self, mint: Option<Arc<dyn MintFrames>>, turns: Turns) -> Endpoint {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let path = dir.path().join("control.sock");
        let said = Arc::new(Mutex::new(Vec::new()));
        let journal = Arc::clone(&said);
        let control = Arc::new(Control::new(
            (
                KernelOnly::new(self.kernel_uid, self.selinux),
                maknae_vault::Crl::none(),
                self.graph(),
            ),
            mint,
            turns,
            Arc::new(move |l: &str| journal.lock().unwrap().push(l.to_string())),
            self.within,
        ));
        let trust = ControlTrust::from_pin(
            &self.int.pin(),
            maknae_vault::Crl::none(),
            maknae_crypto::Internal::default(),
        )
        .unwrap();
        let (chain, key) = self.as_plane(maknae_vault::Plane::Egress);
        let serving = {
            let _entered = rt.enter();
            let fd = OwnedFd::from(std::os::unix::net::UnixListener::bind(&path).unwrap());
            let listener = PlaneListener::control_from_inherited(
                fd,
                ServerIdentity::from_leaf_for_test(chain, key),
                Arc::clone(&trust),
                SanRule::for_plane(maknae_vault::Plane::Kernel, DOMAIN),
            )
            .unwrap();
            tokio::spawn(serve(listener, control))
        };
        Endpoint {
            serving: Some(serving),
            rt,
            path,
            trust,
            said,
            _dir: dir,
        }
    }
}

/// The control endpoint a test dials; dropping it stops the endpoint first.
pub(crate) struct Endpoint {
    serving: Option<tokio::task::JoinHandle<std::io::Error>>,
    pub(crate) rt: tokio::runtime::Runtime,
    path: std::path::PathBuf,
    trust: Arc<ControlTrust>,
    said: Arc<Mutex<Vec<String>>>,
    _dir: tempfile::TempDir,
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        if let Some(serving) = self.serving.take() {
            serving.abort();
            let _ = self.rt.block_on(serving);
        }
    }
}

impl Endpoint {
    pub(crate) fn said(&self) -> Vec<String> {
        self.said.lock().unwrap().clone()
    }

    pub(crate) async fn connect(
        &self,
        chain: Vec<CertificateDer<'static>>,
        key: Vec<u8>,
    ) -> Result<maknae_vault::AuthenticatedStream, maknae_vault::VaultError> {
        connect(&self.path, chain, key, &self.trust).await
    }

    pub(crate) async fn dial(
        &self,
        chain: Vec<CertificateDer<'static>>,
        key: Vec<u8>,
        bytes: &[u8],
    ) -> Option<EgressOrderReply> {
        dial(&self.path, chain, key, &self.trust, bytes).await
    }

    /// A standing session from `dialer`: connected and its first frame sent.
    pub(crate) async fn standing(&self, (chain, key): Dialer) -> maknae_vault::AuthenticatedStream {
        let mut stream = self.connect(chain, key).await.unwrap();
        maknae_vault::framed::write_framed(&mut stream, &EgressOrder::Control)
            .await
            .unwrap();
        stream
    }
}

/// The next answer on a standing session, or `None` once it has ended.
pub(crate) async fn ack(
    stream: &mut maknae_vault::AuthenticatedStream,
) -> Option<maknae_proto::desired::StandingUp> {
    tokio::time::timeout(
        Duration::from_secs(10),
        maknae_vault::framed::read_framed(stream),
    )
    .await
    .expect("a standing session answers or ends")
    .ok()
}

pub(crate) async fn send(
    stream: &mut maknae_vault::AuthenticatedStream,
    down: &maknae_proto::desired::StandingDown,
) {
    maknae_vault::framed::write_framed(stream, down)
        .await
        .unwrap();
}

pub(crate) const MINTING_YAML: &str = concat!(
    "vault:\n",
    "  auth:\n",
    "    type: approle\n",
    "    mount: approle-mint\n",
    "apis:\n",
    "  github.example:\n",
    "    provider: github\n",
    "    api: https://api.github.example\n",
    "github_apps:\n",
    "  deploy:\n",
    "    app_id: 5834363\n",
    "    installation_id: 77\n",
    "    host: github.example\n",
    "    api: https://api.github.example\n",
    "    transit_mount: transit\n",
    "    transit_key: deploy-app\n",
);

pub(crate) async fn connect(
    path: &std::path::Path,
    chain: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
    trust: &Arc<ControlTrust>,
) -> Result<maknae_vault::AuthenticatedStream, maknae_vault::VaultError> {
    PlaneConnector::connect_control_as_for_test(
        path,
        chain,
        key,
        trust,
        SanRule::for_plane(maknae_vault::Plane::Egress, DOMAIN),
    )
    .await
}

async fn dial(
    path: &std::path::Path,
    chain: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
    trust: &Arc<ControlTrust>,
    bytes: &[u8],
) -> Option<EgressOrderReply> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = connect(path, chain, key, trust).await.ok()?;
    stream.write_all(bytes).await.ok()?;
    stream.flush().await.ok()?;
    let mut back = Vec::new();
    stream.read_to_end(&mut back).await.ok();
    decode_frame(&back).ok()
}

pub(crate) fn order() -> EgressOrder {
    EgressOrder::Revoke(RevokeRequest {
        task: "task-1".into(),
        agent: "coder".into(),
        class: "git-write".into(),
        kind: "github-app-installation".into(),
        app: "deploy".into(),
        set: 0,
        for_revocation: maknae_proto::SealedCredentialBytes::new(vec![
            5;
            maknae_proto::SEALED_KEY_MIN_BYTES
        ])
        .unwrap(),
    })
}
