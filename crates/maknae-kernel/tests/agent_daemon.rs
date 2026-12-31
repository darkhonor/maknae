//! #629: the agent daemon's task driver and plane (`maknae-agent`'s `TaskDriver` over
//! `maknae-loop`'s `AgentPlane`) against the real kernel: every connection is served by
//! the real `handle()` on the agent channel, decided by the real composed PDP, with a
//! real task store, kernel-signed tasks verified against a test CA, and a scripted egress.
#![allow(clippy::disallowed_methods)]
mod common;
mod runner;
use common::Records;
use maknae_agent::budget::ContextBudget;
use maknae_agent::drive::Budget;
use maknae_agent::notice::poll_state;
use maknae_agent::stops::StopsSender;
use maknae_agent::task_driver::{
    Clock, DriverConfig, DriverEvent, Ending, PersonaMode, ShutdownHandle, TaskDriver,
};
use maknae_crypto::plane_key::PlaneKey;
use maknae_io::Zeroizing;
use maknae_kernel::launch_order::{HelperTarget, LaunchTarget, Launching, RunnerTarget};
use maknae_kernel::{
    AgentAdmission, ChannelPlane, ManualClock, MemTaskBlobs, TaskRefusal, TaskStore, CLAIM_LEASE,
};
use maknae_loop::agent::{AgentPlane, PersonaFiles, PersonaRead, TaskTrust};
use maknae_loop::keys::{AgentKeys, WrappedRead};
use maknae_loop::plane::{Dial, LoopPlane};
use maknae_proto::desired::{ResourceKind, TaskRun, WorkScope};
use maknae_proto::{
    ContentBlock, Payload, PromptReply, ProposedToolCall, RespResult, SecretText, TaskClose,
    TaskId, TaskState, TaskSubmission, Turn, Verb,
};
use maknae_vault::test_pki::{TestCa, TRUST_DOMAIN};
use std::collections::VecDeque;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

const HOBI_UID: u32 = 12_101;
const JIN_UID: u32 = 12_103;
const T0: i64 = 1_800_000_000;
const AGENT_PREFIX: &str = "maknae/agents";
/// The kernel's `TASK_SWEEP_EVERY`.
const SWEEP_EVERY: Duration = Duration::from_secs(60);
const _: () = assert!(
    maknae_agent::task_driver::UNDECODABLE_WAIT.as_secs()
        > CLAIM_LEASE.as_secs() + SWEEP_EVERY.as_secs()
);

/// The kernel admits one filesystem preparation per uid at a time, and every test
/// here is the same uids: one daemon runs at a time.
static ONE_DAEMON: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn secret(s: &str) -> SecretText {
    SecretText::from(Zeroizing::new(s.into()))
}

/// Signs each hand-out with a kernel leaf of the test CA, as `PlaneSigner` does.
struct CaSigner {
    identity: maknae_vault::PlaneIdentity,
    /// This many more hand-outs find no current leaf.
    unsigned: Arc<std::sync::atomic::AtomicU32>,
}

impl maknae_kernel::TaskSigner for CaSigner {
    fn sign(
        &self,
        task: maknae_proto::TaskObject,
    ) -> Result<maknae_proto::SignedTask, TaskRefusal> {
        maknae_vault::task_sig::sign_task(&self.identity, task)
            .map_err(|e| TaskRefusal::Unavailable(e.to_string()))
    }
    fn sign_addendum(
        &self,
        addendum: maknae_proto::TaskAddendum,
    ) -> Result<maknae_proto::SignedAddendum, TaskRefusal> {
        maknae_vault::task_sig::sign_addendum(&self.identity, addendum)
            .map_err(|e| TaskRefusal::Unavailable(e.to_string()))
    }
    fn current_leaf(&self) -> Option<[u8; 48]> {
        let skip = self
            .unsigned
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if skip {
            return None;
        }
        maknae_vault::task_sig::identity_fingerprint(&self.identity).ok()
    }
    fn sign_launch(
        &self,
        ob: maknae_proto::WireObligation,
    ) -> Result<maknae_proto::WireObligation, TaskRefusal> {
        maknae_vault::launch_sig::sign_launch(&self.identity, ob).map_err(|_| TaskRefusal::Unsigned)
    }
}

struct AgentFacts {
    user: String,
    dir: PathBuf,
}

impl maknae_kernel::SessionFacts for AgentFacts {
    fn membership(
        &self,
        _admission: maknae_kernel::Admission,
        _uid: u32,
    ) -> Result<maknae_kernel::Membership, maknae_kernel::AuthzError> {
        Ok(maknae_kernel::Membership {
            in_group: false,
            user: self.user.clone(),
            dir: self.dir.clone(),
        })
    }

    fn account(&self, _uid: u32) -> maknae_kernel::session_facts::AccountFact {
        maknae_kernel::session_facts::AccountFact::NotChecked(
            maknae_kernel::session_facts::NotCheckedWhy::Platform,
        )
    }

    fn root_presence(&self, _uid: u32) -> maknae_io::account::Presence {
        maknae_io::account::Presence::Present
    }
}

const ROLES: &str = "roles:\n  user:\n    allow: [\"session.task\", \"session.prompt\", \"session.new\", \"session.close\"]\ndestinations:\n  user:\n    allow: [\"provider:openai\"]\n";
const HOBI_POLICY: &str = "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Write(~/**)\"]\n  deny: []\nactions:\n  allow: [\"session.prompt\", \"session.new\", \"session.close\", \"fs.mkdir\", \"fs.read\", \"fs.write\"]\n";

const NO_POLICY: &str = "";

type Hook<T> = Box<dyn FnMut(T) + Send>;

/// The scripted model: each prompt takes the next reply; the hook sees its number first.
#[derive(Default)]
struct Model {
    agent: &'static str,
    replies: Mutex<VecDeque<Result<PromptReply, maknae_kernel::EgressFailure>>>,
    seen: Mutex<Vec<Vec<Turn>>>,
    scopes: Mutex<Vec<WorkScope>>,
    menus: Mutex<Vec<maknae_proto::forms::MenuFrame>>,
    on_prompt: Mutex<Option<Hook<usize>>>,
    deadline: Option<Duration>,
}

impl Model {
    fn script(replies: Vec<PromptReply>) -> Arc<Self> {
        Self::script_for("hobi", replies)
    }
    fn script_for(agent: &'static str, replies: Vec<PromptReply>) -> Arc<Self> {
        Self::script_results(agent, replies.into_iter().map(Ok).collect())
    }
    fn script_results(
        agent: &'static str,
        replies: Vec<Result<PromptReply, maknae_kernel::EgressFailure>>,
    ) -> Arc<Self> {
        Arc::new(Model {
            agent,
            replies: Mutex::new(replies.into()),
            ..Default::default()
        })
    }
    fn prompts(&self) -> Vec<Vec<Turn>> {
        self.seen.lock().unwrap().clone()
    }
    fn scopes(&self) -> Vec<WorkScope> {
        self.scopes.lock().unwrap().clone()
    }
}

impl maknae_kernel::Egress for Model {
    fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
        Ok(())
    }
    fn deadline(&self) -> Duration {
        self.deadline.unwrap_or(Duration::from_secs(5))
    }
    fn send(
        &self,
        _: &maknae_kernel::DurableEgressIntent,
        r: maknae_kernel::EgressRequest,
    ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
        assert_eq!(
            r.key_vault_path,
            format!("maknae/agents/{0}/openai/{0}", self.agent),
            "the agent's own key path"
        );
        let n = {
            let mut seen = self.seen.lock().unwrap();
            seen.push(r.turns.clone());
            self.menus.lock().unwrap().push(r.menu.clone());
            self.scopes.lock().unwrap().push(r.scope.clone());
            seen.len()
        };
        if let Some(hook) = self.on_prompt.lock().unwrap().as_mut() {
            hook(n);
        }
        let reply = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("the model's script ran out")?;
        Ok(maknae_kernel::EgressReply { reply })
    }
}

fn answer(text: &str) -> PromptReply {
    PromptReply {
        menu_bytes: 0,
        reasoning: None,
        blocks: vec![ContentBlock::Text { text: secret(text) }],
        tool_calls: vec![],
        usage: None,
    }
}

fn tool(name: &str, call: &str, args: String) -> PromptReply {
    PromptReply {
        menu_bytes: 0,
        reasoning: None,
        blocks: vec![],
        tool_calls: vec![ProposedToolCall {
            form: None,
            name: name.into(),
            call_id: call.into(),
            arguments: secret(&args),
            refused: None,
        }],
        usage: None,
    }
}

fn write_file(call: &str, path: &str, content: &str) -> PromptReply {
    tool(
        "write_file",
        call,
        serde_json::json!({ "path": path, "content": content }).to_string(),
    )
}

fn read_file(call: &str, path: &str) -> PromptReply {
    tool(
        "read_file",
        call,
        serde_json::json!({ "path": path }).to_string(),
    )
}

/// The text of every tool result in `turns`.
fn tool_results(turns: &[Turn]) -> Vec<String> {
    turns
        .iter()
        .filter_map(|t| match t {
            Turn::Tool { content, .. } => match content.first() {
                Some(ContentBlock::Text { text }) => Some(text.expose().to_string()),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

/// What the kernel is between restarts; the disk, the clock and the conversations
/// outlive it.
struct Kernel {
    agents: AgentAdmission,
    boot: Box<dyn Fn() -> Booted + Send>,
    refresher: maknae_launch_gate::AbortOnDrop,
    restarts: u32,
    /// Connections that still reach the kernel before it goes down.
    up_for: u32,
    /// Connections refused before the handshake, as when the kernel is down.
    down: u32,
    /// The kernel comes back from `down` restarted.
    restart_when_up: bool,
    /// The next delivery the agent sees is not a `SignedTask`.
    garble: Arc<AtomicBool>,
    unsigned: Arc<std::sync::atomic::AtomicU32>,
    /// The next connection ends after the kernel's first answer, as when the kernel
    /// dies with a write granted and its outcome not yet reported.
    cut: bool,
    /// What each boot launches through, and in which mode.
    launch: Option<(Launching, maknae_config::RuntimeMode)>,
    /// Every connection the kernel serves, ended by `crash`.
    served: Vec<tokio::task::AbortHandle>,
    /// Control connections are refused, as when the kernel is down.
    control_down: bool,
}

impl Kernel {
    fn restart(&mut self) {
        (self.agents, self.refresher) = (self.boot)();
        self.restarts += 1;
        self.install();
    }

    fn install(&mut self) {
        if let Some((launching, mode)) = &self.launch {
            self.agents.launching = launching.clone();
            let file = maknae_config::LaunchFile {
                mode: *mode,
                ..maknae_config::LaunchFile::default()
            };
            *self.agents.pulls.launch.write().unwrap() = Arc::new(file);
        }
    }

    /// The kernel goes down with every connection it serves, and boots again.
    fn crash(&mut self) {
        for served in self.served.drain(..) {
            served.abort();
        }
        self.restart();
    }

    fn out_of_reach(&self) -> bool {
        self.up_for == 0 && self.down == u32::MAX
    }

    /// Goes down after `up_for` more connections, for `down` connections.
    fn fail(&mut self, up_for: u32, down: u32, restart: bool) {
        (self.up_for, self.down, self.restart_when_up) = (up_for, down, restart);
    }

    /// `false` when this connection is refused.
    fn connects(&mut self) -> bool {
        if self.down == 0 {
            return true;
        }
        if self.up_for > 0 {
            self.up_for -= 1;
            return true;
        }
        self.down -= 1;
        if self.down == 0 && std::mem::take(&mut self.restart_when_up) {
            self.restart();
        }
        false
    }
}

struct World {
    root: common::DirGuard,
    pdp: Arc<maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>>,
    clock: Arc<ManualClock>,
    me: u32,
    user: String,
    cfg: maknae_config::TransportConfig,
    ca: Arc<TestCa>,
    kernel: Arc<Mutex<Kernel>>,
    conversations: Arc<dyn maknae_kernel::ConversationStore>,
    records: Arc<Records>,
    tap: Arc<Tap>,
    runner: Option<runner::Runner>,
}

fn world(tag: &str, hobi_policy: &str) -> World {
    world_of(tag, &[("hobi", HOBI_UID, hobi_policy)])
}

fn world_of(tag: &str, enrolled: &[(&str, u32, &str)]) -> World {
    world_over(
        tag,
        &format!("schema_version: 1\npermissions:\n  allow: []\n  deny: []\n{ROLES}"),
        enrolled,
    )
}

fn world_over(tag: &str, authz: &str, enrolled: &[(&str, u32, &str)]) -> World {
    world_with_tools(tag, authz, enrolled, common::TOOLS_771)
}

fn world_with_tools(tag: &str, authz: &str, enrolled: &[(&str, u32, &str)], tools: &str) -> World {
    let dir = std::env::temp_dir().join(format!("agentd629_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = common::DirGuard(dir.canonicalize().unwrap());
    let paths = maknae_authz_basic::PolicyPaths::in_dir(&root);
    common::write_0640(&paths.authz, authz);
    common::write_0640(&paths.sensitive, common::EMPTY_SENSITIVE);
    let user = common::euid_name();
    common::write_0640(
        &paths.bindings,
        &format!("schema_version: 1\nbindings:\n  user: [\"{user}\"]\n"),
    );
    common::write_shipped_gh_grammar(&root);
    common::write_0640(&root.join(maknae_config::TOOLS_FILE), tools);
    let agents_dir = root.join(maknae_config::AGENTS_DIR);
    std::fs::create_dir_all(&agents_dir).unwrap();
    std::fs::set_permissions(&agents_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    for &(agent, uid, policy) in enrolled {
        let dir = agents_dir.join(agent);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        common::write_0640(
            &dir.join(maknae_config::ENROLLMENT_FILE),
            &format!("agent_id: {agent}\naccount: {agent}-svc\nuid: {uid}\nrole: user\n"),
        );
        if policy != NO_POLICY {
            common::write_0640(&dir.join(maknae_config::POLICY_FILE), policy);
        }
    }
    let me = nix::unistd::geteuid().as_raw();
    let basic = maknae_authz_basic::HermeticAuthorizer::new(
        paths,
        maknae_config::Principal {
            name: "operator".into(),
            uid: me + 1,
        },
        maknae_config::TargetRequired {
            owner: None,
            mode_mask: Some(0o022),
            nlink_exactly_one: false,
            regular_file: true,
            max_bytes: None,
        },
        maknae_crypto::sha384,
    )
    .unwrap();
    basic.set_hosts(maknae_authz_basic::HostLookups {
        account: |uid| {
            let name = match uid {
                HOBI_UID => "hobi-svc",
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
    let pdp = Arc::new(maknae_kernel::Composition::new(
        basic,
        maknae_kernel::CeilingAuthorizer::new(maknae_config::Ceiling::baseline_for(us), us),
    ));
    maknae_crypto::init().unwrap();
    let ca = Arc::new(TestCa::new(PlaneKey::MlDsa87));
    let clock = Arc::new(ManualClock::at(T0));
    let blobs = MemTaskBlobs::default();
    let mut cfg = maknae_config::transport_from_section(None).unwrap();
    cfg.prompt_max_bytes = maknae_config::PROMPT_MAX_BYTES_FLOOR;
    let unsigned = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let boot = {
        let (blobs, clock, pdp, ca, unsigned) = (
            blobs.clone(),
            clock.clone(),
            pdp.clone(),
            ca.clone(),
            Arc::clone(&unsigned),
        );
        let boots = std::sync::atomic::AtomicU64::new(0);
        Box::new(move || {
            let epoch = boots.fetch_add(1, Ordering::SeqCst) + 1;
            admission(&blobs, &clock, &pdp, &ca, &unsigned, epoch)
        })
    };
    World {
        root,
        pdp,
        clock,
        me,
        user,
        cfg,
        kernel: Arc::new(Mutex::new({
            let (agents, refresher) = boot();
            Kernel {
                agents,
                boot,
                refresher,
                restarts: 0,
                up_for: 0,
                down: 0,
                restart_when_up: false,
                garble: Arc::new(AtomicBool::new(false)),
                unsigned,
                cut: false,
                launch: None,
                served: Vec::new(),
                control_down: false,
            }
        })),
        conversations: common::conversations(),
        records: Records::new(0),
        tap: Arc::default(),
        runner: None,
        ca,
    }
}

type Booted = (AgentAdmission, maknae_launch_gate::AbortOnDrop);

/// A kernel's task admission over `blobs` and its control store's refresher: opening them
/// is what a kernel boot does. Each boot is its own epoch, and its control store starts empty.
fn admission(
    blobs: &MemTaskBlobs,
    clock: &Arc<ManualClock>,
    pdp: &Arc<maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>>,
    ca: &TestCa,
    unsigned: &Arc<std::sync::atomic::AtomicU32>,
    epoch: u64,
) -> Booted {
    let desired =
        maknae_kernel::desired::Desired::in_memory(epoch).expect("an empty control store");
    let tasks = Arc::new(
        TaskStore::open(Box::new(blobs.clone()), clock.clone())
            .expect("opens")
            .with_cut_log(Arc::clone(&desired) as Arc<dyn maknae_kernel::CutLog>),
    );
    let view = Arc::new(maknae_kernel::SnapshotEnrollment(Arc::clone(pdp)));
    maknae_kernel::desired::follow_once(&desired, &tasks, Arc::clone(&view) as _);
    let refresher = maknae_launch_gate::AbortOnDrop::spawn(
        Arc::clone(&desired).run(Arc::clone(&tasks), Arc::clone(&view) as _),
    );
    let agents = AgentAdmission {
        view,
        tasks,
        signer: Arc::new(CaSigner {
            identity: ca.kernel(PlaneKey::MlDsa87, None),
            unsigned: Arc::clone(unsigned),
        }),
        banner: Default::default(),
        reach: maknae_kernel::no_reach("no egress socket in this test"),
        board: Arc::new(maknae_kernel::BoardStore::new()),
        switches: Arc::new(maknae_kernel::FixedSwitches::default()),
        count_breaker: Default::default(),
        control: Default::default(),
        homes: Default::default(),
        mutations: Default::default(),
        proxies: Arc::new(maknae_kernel::ProxyIdentities::new(64, 64)),
        web: None,
        pulls: maknae_kernel::AgentAdmission::none().pulls,
        launches: std::sync::Arc::default(),
        launching: Default::default(),
        desired,
        crl: maknae_vault::Crl::none(),
        liveness: Default::default(),
        external: Default::default(),
        internal: Default::default(),
    };
    (agents, refresher)
}

impl World {
    fn store(&self) -> Arc<TaskStore> {
        Arc::clone(&self.kernel.lock().unwrap().agents.tasks)
    }

    fn agents(&self) -> AgentAdmission {
        self.kernel.lock().unwrap().agents.clone()
    }

    /// Reloads the policy and follows it as a kernel's reload does, holds included.
    fn reload(&self) {
        self.pdp.baseline().reload_from_file().unwrap();
        let agents = self.agents();
        let view = Arc::new(maknae_kernel::SnapshotEnrollment(Arc::clone(&self.pdp)));
        agents.tasks.mark_unenrolled(&*view);
        maknae_kernel::desired::follow_once(&agents.desired, &agents.tasks, view as _);
        agents.tasks.close_all_due();
    }

    fn wiring(&self, model: &Arc<Model>) -> Wiring {
        let mut authority = common::authority(Some("openai")).unwrap();
        authority.agent_prefix = Some(AGENT_PREFIX.into());
        Wiring {
            live: Arc::new(maknae_kernel::LiveConfig::new(
                Default::default(),
                Some(authority),
            )),
            egress: model.clone(),
        }
    }

    fn partition(&self) -> PathBuf {
        self.root.join(format!("tasks/users/{}", self.me))
    }

    /// Made `0755` whatever the umask: the driver refuses a group-writable partition's persona.
    fn make_under_root(&self, dir: &Path) {
        let mut at = self.root.to_path_buf();
        for part in dir.strip_prefix(&*self.root).unwrap() {
            at.push(part);
            let _ = std::fs::create_dir(&at);
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    async fn ask(&self, verb: Verb) -> RespResult {
        let session = maknae_kernel::SessionRecord::for_test(self.me, Some(self.user.clone()))
            .with_session_id(629);
        let gate = maknae_kernel::FactsGate::allow_as(
            Some(self.user.clone()),
            Some(PathBuf::from(&*self.root)),
        );
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let served = maknae_kernel::handle_with_attempt_caps(
            server,
            Some("spiffe://d/plane/cli".into()),
            Arc::new(session),
            gate,
            Arc::clone(&self.records),
            self.cfg.clone(),
            serde_json::json!({}),
            Arc::clone(&self.pdp),
            Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
            Arc::new("basic+ceiling".into()),
            Arc::new("US".into()),
            Arc::new("ml-dsa-87".to_string()),
            Arc::new(None),
            maknae_kernel::unavailable_egress(),
            Duration::from_secs(2),
            maknae_io::DelegatedFds::new(4),
            common::no_baseline(),
            maknae_kernel::AttemptCaps::default(),
            common::conversations(),
            self.agents(),
        );
        let serving = tokio::spawn(served);
        let body = maknae_proto::encode_request(&maknae_proto::Request {
            task: None,
            protocol_version: maknae_proto::PROTOCOL_VERSION,
            verb,
        })
        .unwrap();
        common::write_frame(&mut client, &body).await.unwrap();
        let frame = common::read_frame(&mut client, 1 << 20)
            .await
            .expect("an answer");
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(5), serving).await;
        maknae_proto::decode_response(&frame).unwrap().result
    }

    async fn submit(&self, prompt: &str) -> TaskId {
        let verb = Verb::TaskSubmit {
            task: TaskSubmission {
                schema: maknae_proto::TASK_SCHEMA.into(),
                version: maknae_proto::TASK_VERSION,
                agent: "hobi".into(),
                ask: maknae_proto::Ask::Prompt {
                    prompt: secret(prompt),
                },
                labels: maknae_proto::Labels {},
                bindings: vec![],
            },
            forge_tokens: maknae_proto::ForgeTokens::default(),
        };
        match self.ask(verb).await {
            RespResult::Ok(Payload::TaskAccepted(v)) => v.task.to_id(),
            other => panic!("submit refused: {other:?}"),
        }
    }

    /// The tasker's reports, oldest first: (task, close, text).
    async fn collected(&self) -> Vec<(TaskId, Option<TaskClose>, String)> {
        match self
            .ask(Verb::TaskCollect {
                agent: "hobi".into(),
                after: None,
                task: None,
            })
            .await
        {
            RespResult::Ok(Payload::TaskReports(page)) => page
                .entries
                .iter()
                .map(|e| (e.task.to_id(), e.close, e.text.expose().to_string()))
                .collect(),
            other => panic!("collect: {other:?}"),
        }
    }

    fn state(&self, id: &TaskId) -> TaskState {
        self.store().record(id).expect("a task record").state
    }

    fn snapshot(&self) -> Vec<maknae_audit_append::AuditRecord> {
        self.records.snapshot()
    }
}

struct Wiring {
    live: Arc<maknae_kernel::LiveConfig>,
    egress: Arc<dyn maknae_kernel::Egress>,
}

#[derive(Default)]
struct Tap(Mutex<TapLog>);

/// Each connection's plane, and every chunk written in the order it was written.
#[derive(Default)]
struct TapLog {
    planes: Vec<ChannelPlane>,
    chunks: Vec<(usize, Vec<u8>)>,
    received: Vec<u8>,
}

struct Written {
    tap: Arc<Tap>,
    conn: usize,
}

impl Written {
    fn heard(&self, bytes: &[u8]) {
        self.tap.0.lock().unwrap().received.extend_from_slice(bytes);
    }

    fn record(&self, bytes: &[u8]) {
        self.tap
            .0
            .lock()
            .unwrap()
            .chunks
            .push((self.conn, bytes.to_vec()));
    }
}

impl Tap {
    /// Every byte the kernel sent the agent, on any connection.
    fn received(&self) -> Vec<u8> {
        self.0.lock().unwrap().received.clone()
    }

    fn opened(&self, plane: ChannelPlane) -> usize {
        let log = self.0.lock().unwrap();
        log.planes.iter().filter(|p| **p == plane).count()
    }

    fn open(self: &Arc<Self>, plane: ChannelPlane) -> Written {
        let mut log = self.0.lock().unwrap();
        log.planes.push(plane);
        Written {
            tap: Arc::clone(self),
            conn: log.planes.len() - 1,
        }
    }

    /// In the order each was written: every control poll, and each data connection's first
    /// request with the task it cites.
    async fn sent(&self) -> Vec<(ChannelPlane, Option<TaskId>)> {
        let (planes, chunks) = {
            let log = self.0.lock().unwrap();
            (log.planes.clone(), log.chunks.clone())
        };
        let caps = relay_caps();
        let mut pending: Vec<Vec<u8>> = vec![Vec::new(); planes.len()];
        let mut opened = vec![false; planes.len()];
        let mut sent = Vec::new();
        for (conn, chunk) in chunks {
            pending[conn].extend_from_slice(&chunk);
            loop {
                let mut bytes = pending[conn].as_slice();
                let Ok((_, body)) = maknae_proto::read_frame_zeroizing(&mut bytes, &caps).await
                else {
                    break;
                };
                let used = pending[conn].len() - bytes.len();
                pending[conn].drain(..used);
                let first = !std::mem::replace(&mut opened[conn], true);
                let task = match planes[conn] {
                    ChannelPlane::Data if !first => continue,
                    ChannelPlane::Data => maknae_proto::decode_request(&body).unwrap().task,
                    ChannelPlane::Control => {
                        maknae_proto::decode_control_request(&body).unwrap();
                        None
                    }
                };
                sent.push((planes[conn], task));
            }
        }
        sent
    }
}

/// One connection to the kernel's agent channel per dial, as the agent socket gives;
/// on the control plane, as the control socket gives.
struct KernelDial {
    agent: &'static str,
    uid: u32,
    plane: ChannelPlane,
    kernel: Arc<Mutex<Kernel>>,
    pdp: Arc<maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>>,
    cfg: maknae_config::TransportConfig,
    home: PathBuf,
    wiring: Wiring,
    conversations: Arc<dyn maknae_kernel::ConversationStore>,
    records: Arc<Records>,
    tap: Arc<Tap>,
    hold: Option<Arc<Hold>>,
}

fn relay_caps() -> maknae_proto::FrameCaps {
    maknae_proto::FrameCaps {
        control: 1 << 26,
        attempt: 1 << 26,
        prompt: 1 << 26,
        launch_input: 0,
    }
}

type HoldOn = Box<dyn Fn(&Hold, &Verb) -> bool + Send + Sync>;

/// Holds the first data-plane request `on` matches: it reaches the kernel, and its
/// answer is never relayed until `release`.
struct Hold {
    on: HoldOn,
    taken: AtomicBool,
    seen: Mutex<Vec<String>>,
    release: tokio::sync::Notify,
}

impl Hold {
    fn taken(&self) -> bool {
        self.taken.load(Ordering::SeqCst)
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

/// The client end; a delegated descriptor joins the connection's queue, as SCM_RIGHTS does.
struct Conn {
    stream: tokio::io::DuplexStream,
    delegated: maknae_io::DelegatedFds,
    tap: Written,
}

impl tokio::io::AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let read = Pin::new(&mut self.stream).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &read {
            self.tap.heard(&buf.filled()[before..]);
        }
        read
    }
}

impl tokio::io::AsyncWrite for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let wrote = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &wrote {
            self.tap.record(&buf[..*n]);
        }
        wrote
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl maknae_loop::send::Wire for Conn {
    fn arm(&self, fd: std::os::fd::OwnedFd) -> bool {
        self.delegated.push(fd);
        true
    }
}

impl Dial for KernelDial {
    type Stream = Conn;
    async fn dial(&self) -> Result<Conn, maknae_vault::VaultError> {
        // The stepped clock would spend the whole renewal budget on refusals at once.
        while self.plane == ChannelPlane::Data && self.kernel.lock().unwrap().out_of_reach() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        self.connect()
    }
}

/// A session id no other connection of this run holds, as the accept loop gives out.
fn next_session() -> u64 {
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1_000);
    LAST.fetch_add(1, Ordering::SeqCst) + 1
}

impl KernelDial {
    fn connect(&self) -> Result<Conn, maknae_vault::VaultError> {
        let held = self
            .hold
            .clone()
            .filter(|_| self.plane == ChannelPlane::Data);
        let (agents, garble) = {
            let mut k = self.kernel.lock().unwrap();
            if self.plane == ChannelPlane::Control && k.control_down {
                return Err(maknae_vault::VaultError::Io {
                    path: "maknaed-control.sock".into(),
                    source: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
                });
            } else if self.plane == ChannelPlane::Control {
                (k.agents.clone(), None)
            } else if !k.connects() {
                return Err(maknae_vault::VaultError::Io {
                    path: "maknaed-agent.sock".into(),
                    source: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
                });
            } else {
                let garble = k
                    .garble
                    .load(Ordering::SeqCst)
                    .then(|| Arc::clone(&k.garble));
                let relay = garble.is_some() || std::mem::take(&mut k.cut);
                (k.agents.clone(), relay.then_some(garble))
            }
        };
        let account = format!("{}-svc", self.agent);
        let mut session = maknae_kernel::SessionRecord::for_test(self.uid, Some(account.clone()))
            .with_session_id(next_session());
        session.admission = maknae_kernel::Admission::EnrolledAgent;
        session.plane = self.plane;
        session.channel = maknae_kernel::SessionChannel::Agent {
            agent: maknae_config::AgentId::parse(self.agent).unwrap(),
            leaf_expires: std::time::Instant::now() + Duration::from_secs(3600),
            serial: Vec::new(),
        };
        let gate = maknae_kernel::FactsGate::for_test(
            Arc::new(AgentFacts {
                user: account,
                dir: self.home.clone(),
            }),
            Duration::from_secs(5),
        );
        let delegated = maknae_io::DelegatedFds::new(4);
        let (client, server) = tokio::io::duplex(1 << 20);
        let (kernel_end, relay, holding) = match (garble, held) {
            (Some(flag), _) => {
                let (inner, kernel_end) = tokio::io::duplex(1 << 20);
                (kernel_end, Some((server, inner, flag)), None)
            }
            (None, Some(hold)) => {
                let (inner, kernel_end) = tokio::io::duplex(1 << 20);
                (kernel_end, None, Some((server, inner, hold)))
            }
            (None, None) => (server, None, None),
        };
        let served = maknae_kernel::handle_with_attempt_caps(
            kernel_end,
            Some(format!("spiffe://d/agent/{}", self.agent)),
            Arc::new(session),
            gate,
            Arc::clone(&self.records),
            self.cfg.clone(),
            serde_json::json!({}),
            Arc::clone(&self.pdp),
            Arc::clone(&self.wiring.live),
            Arc::new("basic+ceiling".into()),
            Arc::new("US".into()),
            Arc::new("ml-dsa-87".to_string()),
            Arc::new(None),
            Arc::clone(&self.wiring.egress),
            Duration::from_secs(2),
            delegated.clone(),
            common::no_baseline(),
            maknae_kernel::AttemptCaps::default(),
            Arc::clone(&self.conversations),
            agents,
        );
        let served = tokio::spawn(served).abort_handle();
        self.kernel.lock().unwrap().served.push(served);
        if let Some((outer, inner, garble)) = relay {
            tokio::spawn(relay_one_exchange(outer, inner, garble));
        }
        if let Some((outer, inner, hold)) = holding {
            tokio::spawn(relay_holding(outer, inner, hold));
        }
        Ok(Conn {
            stream: client,
            delegated,
            tap: self.tap.open(self.plane),
        })
    }
}

/// Relays one request and its answer, then ends the connection; with `garble`, a
/// delivered task's bytes are replaced with junk.
async fn relay_one_exchange(
    mut outer: tokio::io::DuplexStream,
    mut inner: tokio::io::DuplexStream,
    garble: Option<Arc<AtomicBool>>,
) {
    let caps = relay_caps();
    let Ok((class, body)) = maknae_proto::read_frame_zeroizing(&mut outer, &caps).await else {
        return;
    };
    maknae_proto::write_frame(&mut inner, class, &body)
        .await
        .unwrap();
    let Ok((class, body)) = maknae_proto::read_frame_zeroizing(&mut inner, &caps).await else {
        return;
    };
    let mut resp = maknae_proto::decode_response(&body).unwrap();
    if let (Some(flag), RespResult::Ok(Payload::TaskDelivered(d))) = (garble, &mut resp.result) {
        flag.store(false, Ordering::SeqCst);
        d.signed = maknae_proto::Bytes::new(Zeroizing::new(b"sentinel-629-not-a-task".to_vec()));
    }
    let body = maknae_proto::encode_response(&resp).unwrap();
    let _ = maknae_proto::write_frame(&mut outer, class, &body).await;
}

async fn relay_holding(
    mut outer: tokio::io::DuplexStream,
    mut inner: tokio::io::DuplexStream,
    hold: Arc<Hold>,
) {
    let caps = relay_caps();
    let Ok((class, body)) = maknae_proto::read_frame_zeroizing(&mut outer, &caps).await else {
        return;
    };
    let verb = maknae_proto::decode_request(&body).unwrap().verb;
    if let Verb::ToolInvoke { call, .. } = &verb {
        hold.seen.lock().unwrap().push(call.entry.clone());
    }
    maknae_proto::write_frame(&mut inner, class, &body)
        .await
        .unwrap();
    if !hold.taken() && (hold.on)(&hold, &verb) {
        let released = hold.release.notified();
        hold.taken.store(true, Ordering::SeqCst);
        released.await;
        drop((outer, inner));
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut outer, &mut inner).await;
}

/// The agent's Vault login: a wrapping token for whatever path it is asked for.
struct Vault;

impl WrappedRead for Vault {
    fn read_wrapped(
        &self,
        _kv_mount: &str,
        secret_path: &str,
    ) -> impl Future<Output = Result<maknae_vault::WrappedSecret, maknae_vault::VaultError>> + Send
    {
        let path = secret_path.to_string();
        async move {
            Ok(maknae_vault::WrappedSecret {
                token: maknae_io::MaknaeSecret::vault_token(Zeroizing::new(
                    "hvs.wrap-sentinel-629".into(),
                ))
                .unwrap(),
                ttl: Duration::from_secs(60),
                creation_path: path,
                creation_time: "2026-11-13T00:00:00Z".into(),
            })
        }
    }

    fn live(&self) -> bool {
        true
    }
}

/// The production persona checks over the test's home; no `/etc` persona.
struct Personas(PersonaFiles);

impl PersonaRead for Personas {
    fn etc(&mut self) -> Result<Option<SecretText>, String> {
        Ok(None)
    }
    fn present(&mut self, rel: &Path) -> Result<bool, String> {
        self.0.present(rel)
    }
    fn home(&self) -> &Path {
        self.0.home()
    }
}

/// A test clock: a sleep advances the agent's time at once, yields, and lets the
/// kernel's own clock follow when the test asks it to.
#[derive(Clone)]
struct Ticks {
    now: Arc<Mutex<Duration>>,
    slept: Arc<Mutex<Vec<Duration>>>,
    on_sleep: Arc<Mutex<Option<Hook<Duration>>>>,
}

impl Ticks {
    fn new() -> Self {
        Ticks {
            now: Arc::new(Mutex::new(Duration::ZERO)),
            slept: Arc::new(Mutex::new(Vec::new())),
            on_sleep: Arc::new(Mutex::new(None)),
        }
    }
    fn slept(&self) -> Vec<Duration> {
        self.slept.lock().unwrap().clone()
    }
}

impl Clock for Ticks {
    fn now(&self) -> Duration {
        *self.now.lock().unwrap()
    }
    fn sleep(&mut self, d: Duration) -> impl Future<Output = ()> + Send {
        *self.now.lock().unwrap() += d;
        self.slept.lock().unwrap().push(d);
        if let Some(hook) = self.on_sleep.lock().unwrap().as_mut() {
            hook(d);
        }
        tokio::time::sleep(Duration::from_millis(2))
    }
}

type Plane = AgentPlane<AgentKeys<Vault>, Personas, KernelDial>;

struct Daemon {
    shutdown: ShutdownHandle,
    events: Arc<Mutex<Vec<DriverEvent>>>,
    ticks: Ticks,
    running: tokio::task::JoinHandle<()>,
    /// The state poller `maknaed`'s agent daemon runs beside its driver.
    poller: Poller,
    stops: StopsSender,
}

impl Daemon {
    fn endings(&self) -> Vec<(Option<TaskId>, Ending)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                DriverEvent::Ended { task, ending } => Some((*task, *ending)),
                _ => None,
            })
            .collect()
    }

    /// The task's ending is noted after its report is acknowledged and before its close.
    fn ended(&self, id: &TaskId) -> bool {
        self.endings().iter().any(|(t, _)| t.as_ref() == Some(id))
    }

    fn close_failures(&self) -> usize {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, DriverEvent::CloseFailed(_)))
            .count()
    }

    /// Waits until `done` holds, up to 20 s of wall time.
    async fn until(&self, what: &str, mut done: impl FnMut(&Self) -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !done(self) {
            assert!(
                std::time::Instant::now() < deadline,
                "{what}: never happened; endings {:?}",
                self.endings()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn stop(self) {
        self.poller.running.abort();
        self.shutdown.shut_down();
        tokio::time::timeout(Duration::from_secs(20), self.running)
            .await
            .expect("the driver stops")
            .unwrap();
    }
}

/// hobi's home is the world's root; any other agent's is a directory under it.
fn home_of(w: &World, agent: &str) -> PathBuf {
    match agent {
        "hobi" => PathBuf::from(&*w.root),
        other => w.root.join(other),
    }
}

fn dial_for(w: &World, agent: &'static str, model: &Arc<Model>, plane: ChannelPlane) -> KernelDial {
    KernelDial {
        agent,
        uid: if agent == "hobi" { HOBI_UID } else { JIN_UID },
        plane,
        kernel: Arc::clone(&w.kernel),
        pdp: Arc::clone(&w.pdp),
        cfg: w.cfg.clone(),
        home: home_of(w, agent),
        wiring: w.wiring(model),
        conversations: Arc::clone(&w.conversations),
        records: Arc::clone(&w.records),
        tap: Arc::clone(&w.tap),
        hold: None,
    }
}

fn plane_for(
    w: &World,
    agent: &'static str,
    model: &Arc<Model>,
    events: &Arc<Mutex<Vec<DriverEvent>>>,
    hold: Option<Arc<Hold>>,
) -> Plane {
    let home = home_of(w, agent);
    let dial = KernelDial {
        hold,
        ..dial_for(w, agent, model, ChannelPlane::Data)
    };
    let hobi = maknae_config::AgentId::parse(agent).unwrap();
    let recipient = maknae_seal::SealPrivateKey::generate().unwrap();
    let keys = AgentKeys::new(
        Arc::new(Vault),
        maknae_config::AgentProvider {
            provider: "openai".into(),
            model: common::TEST_MODEL.into(),
            key_subpath: format!("openai/{agent}"),
            key_field: "api_key".into(),
            context_tokens: 128_000,
            output_tokens: None,
        },
        "maknae-kv".into(),
        AGENT_PREFIX.into(),
        hobi.clone(),
        recipient.public_key().clone(),
    );
    let lp = LoopPlane::with_dial(dial, w.cfg.clone(), None, w.cfg.prompt_max_bytes, keys)
        .with_listener_check(maknae_loop::web::ListenerCheck {
            expected: || Ok(nix::unistd::geteuid().as_raw()),
            ..maknae_loop::web::ListenerCheck::HOST
        });
    let seen = Arc::clone(events);
    AgentPlane::new(
        lp,
        TaskTrust {
            trust: w.ca.trust(),
            trust_domain: TRUST_DOMAIN.into(),
            agent: hobi,
        },
        Personas(PersonaFiles {
            config_dir: home.join("etc"),
            agent: maknae_config::AgentId::parse(agent).unwrap(),
            home,
            owner: nix::unistd::geteuid().as_raw(),
        }),
        Box::new(move |e| seen.lock().unwrap().push(e)),
    )
}

const BUDGET: Budget = Budget {
    max_steps: 8,
    max_tool_calls_per_step: 4,
};

fn start(w: &World, model: &Arc<Model>) -> Daemon {
    start_with(w, model, Ticks::new(), BUDGET)
}

fn start_with(w: &World, model: &Arc<Model>, ticks: Ticks, budget: Budget) -> Daemon {
    start_agent(w, "hobi", model, ticks, budget)
}

fn start_agent(
    w: &World,
    agent: &'static str,
    model: &Arc<Model>,
    ticks: Ticks,
    budget: Budget,
) -> Daemon {
    start_holding(w, agent, model, ticks, budget, None)
}

fn start_holding(
    w: &World,
    agent: &'static str,
    model: &Arc<Model>,
    ticks: Ticks,
    budget: Budget,
    hold: Option<Arc<Hold>>,
) -> Daemon {
    let events = Arc::new(Mutex::new(Vec::new()));
    let mut driver = TaskDriver::new(
        plane_for(w, agent, model, &events, hold),
        ticks.clone(),
        DriverConfig {
            home: home_of(w, agent).to_str().unwrap().to_string(),
            persona: PersonaMode::Own,
            budget,
            context: ContextBudget::new(128_000, None).unwrap(),
        },
    );
    let shutdown = driver.shutdown_handle();
    let stops = driver.stops_handle();
    let poller = start_poller(w, agent, model, stops.clone());
    let running = tokio::spawn(async move { driver.run().await });
    Daemon {
        shutdown,
        events,
        ticks,
        running,
        poller,
        stops,
    }
}

/// How many claims the kernel has answered idle, unrecorded, since it booted.
fn idle_claims(w: &World) -> u64 {
    w.agents()
        .liveness
        .view()
        .iter()
        .find_map(|l| l.strip_prefix("idle_claim=")?.parse().ok())
        .expect("the idle claim counter")
}

fn records(w: &World, action: &str, reason: &str) -> Vec<maknae_audit_append::AuditRecord> {
    w.snapshot()
        .into_iter()
        .filter(|r| r.action == action && r.outcome.reason.contains(reason))
        .collect()
}

fn closed(w: &World) -> Vec<maknae_audit_append::AuditRecord> {
    records(w, "session.close", "conversation closed")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_carries_out_a_prompt_task_in_its_taskers_partition() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("carries", HOBI_POLICY);
    let id = w.submit("sentinel-629-carry-prompt").await;
    let persona = w.root.join("persona.md");
    std::fs::write(&persona, "sentinel-629-home-persona").unwrap();
    std::fs::set_permissions(&persona, std::fs::Permissions::from_mode(0o600)).unwrap();
    let notes = w.partition().join("notes.md");
    let model = Model::script(vec![
        write_file("w1", notes.to_str().unwrap(), "sentinel-629-written"),
        answer("sentinel-629-answer"),
    ]);
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    d.until("the conversation is closed", |d| {
        !closed(&w).is_empty() || d.close_failures() > 0
    })
    .await;
    assert_eq!(d.close_failures(), 0, "{:?}", d.events.lock().unwrap());
    let endings = d.endings();
    d.stop().await;
    assert_eq!(endings, vec![(Some(id), Ending::Answered)]);
    assert_eq!(
        std::fs::read_to_string(&notes).unwrap(),
        "sentinel-629-written"
    );
    let prompts = model.prompts();
    assert_eq!(prompts.len(), 2);
    let first = match &prompts[0][0] {
        Turn::User { content } => match &content[0] {
            ContentBlock::Text { text } => text.expose().to_string(),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    };
    assert_eq!(
        first,
        format!(
            "Working directory: {}\n\nsentinel-629-home-persona\n\nsentinel-629-carry-prompt",
            w.partition().display()
        )
    );
    let persona_reads: Vec<_> = cited(&w, &id, "fs.read")
        .into_iter()
        .filter(|r| r.object.as_deref() == persona.to_str())
        .collect();
    assert!(
        persona_reads.iter().any(|r| r.outcome.result == "permit"),
        "the home persona is read through the kernel under the task: {persona_reads:?}"
    );
    let reports = w.collected().await;
    assert_eq!(reports, vec![(id, None, "sentinel-629-answer".to_string())]);
    let close = closed(&w);
    assert_eq!(close.len(), 1);
    assert_eq!(close[0].outcome.result, "permit");
    assert_eq!(close[0].subject.task_id, None, "the close is not cited");
    assert_eq!(close[0].subject.agent.as_deref(), Some("hobi"));
}

/// A site that answers one forward-proxy request and keeps its head.
async fn web_site(body: &'static str) -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let heads = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&heads);
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if conn.read(&mut byte).await.unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            kept.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).into_owned());
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(reply.as_bytes()).await;
        }
    });
    (addr, heads)
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_plane_web_fetch_reaches_the_verb_inside_a_task() {
    let _one = ONE_DAEMON.lock().await;
    let roles = ROLES.replace("\"session.close\"]", "\"session.close\", \"web.fetch\"]");
    let policy = HOBI_POLICY.replace("\"fs.write\"]", "\"fs.write\", \"web.fetch\"]");
    let w = world_over(
        "web-566",
        &format!("schema_version: 1\npermissions:\n  allow: []\n  deny: []\n{roles}"),
        &[("hobi", HOBI_UID, &policy)],
    );
    // No form of the random proxy identity holds the last byte, so no tail mask reaches it (#819).
    let (proxy, heads) = web_site("sentinel-566-agent-page.").await;
    w.kernel.lock().unwrap().agents.web = Some(Arc::new(maknae_config::WebConfig {
        proxy,
        sites: vec![maknae_config::Site::parse("site.example:8080").unwrap()],
        max_bytes: 4096,
        timeout_ms: 10_000,
        search: None,
    }));
    let id = w.submit("sentinel-566-web-prompt").await;
    let model = Model::script(vec![
        tool(
            "web_fetch",
            "f1",
            serde_json::json!({ "url": "http://site.example:8080/sentinel-566" }).to_string(),
        ),
        answer("sentinel-566-answer"),
    ]);
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    let endings = d.endings();
    d.stop().await;
    assert_eq!(endings, vec![(Some(id), Ending::Answered)]);
    let prompts = model.prompts();
    assert_eq!(prompts.len(), 2);
    let results = tool_results(&prompts[1]);
    assert_eq!(results.len(), 1, "{results:?}");
    assert!(
        results[0].starts_with(
            "<untrusted-web-content host=\"site.example\">\nsentinel-566-agent-page.\n</untrusted-web-content>"
        ),
        "{results:?}"
    );
    let heads = heads.lock().unwrap().clone();
    assert_eq!(heads.len(), 1, "{heads:?}");
    assert!(
        heads[0].starts_with("GET http://site.example:8080/sentinel-566 HTTP/1.1\r\n"),
        "{heads:?}"
    );
    assert!(
        heads[0]
            .to_ascii_lowercase()
            .contains("proxy-authorization: basic "),
        "{heads:?}"
    );
    let fetches = cited(&w, &id, "web.fetch");
    assert_eq!(fetches.len(), 1, "{fetches:?}");
    assert_eq!(fetches[0].outcome.result, "permit");
}

async fn works_one_task_on_the_tasks_right_alone(tag: &str, policy: &str) {
    let _one = ONE_DAEMON.lock().await;
    let w = world(tag, policy);
    let id = w.submit("sentinel-663-right-prompt").await;
    let notes = w.partition().join("notes.md");
    let model = Model::script(vec![
        write_file("w1", notes.to_str().unwrap(), "sentinel-663-written"),
        answer("sentinel-663-answer"),
    ]);
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    d.until("the conversation is closed", |d| {
        !closed(&w).is_empty() || d.close_failures() > 0
    })
    .await;
    assert_eq!(d.close_failures(), 0, "{:?}", d.events.lock().unwrap());
    let endings = d.endings();
    d.stop().await;
    assert_eq!(endings, vec![(Some(id), Ending::Answered)]);
    assert_eq!(
        std::fs::read_to_string(&notes).unwrap(),
        "sentinel-663-written"
    );
    let close = closed(&w);
    assert_eq!(close.len(), 1);
    assert_eq!(close[0].outcome.result, "permit");
    assert_eq!(
        w.collected().await,
        vec![(id, None, "sentinel-663-answer".to_string())]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_with_only_the_starter_policy_works_a_task_to_its_report() {
    works_one_task_on_the_tasks_right_alone("starter", maknae_config::STARTER_POLICY).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_with_no_policy_file_works_a_task_to_its_report() {
    works_one_task_on_the_tasks_right_alone("no-policy", NO_POLICY).await;
}

fn user_text(turn: &Turn) -> Option<String> {
    match turn {
        Turn::User { content } => match content.first() {
            Some(ContentBlock::Text { text }) => Some(text.expose().to_string()),
            _ => None,
        },
        _ => None,
    }
}

/// The audit records of requests that cite `id`, by action.
fn cited(w: &World, id: &TaskId, action: &str) -> Vec<maknae_audit_append::AuditRecord> {
    let id = id.to_string();
    w.snapshot()
        .into_iter()
        .filter(|r| r.action == action && r.subject.task_id.as_deref() == Some(id.as_str()))
        .collect()
}

fn deliveries(w: &World, id: &TaskId) -> usize {
    cited(w, id, "session.task")
        .iter()
        .filter(|r| r.outcome.reason == "delivered")
        .count()
}

fn reported(w: &World, id: &TaskId) -> bool {
    cited(w, id, "session.task")
        .iter()
        .any(|r| r.outcome.reason == "done")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_is_refused_what_the_site_denies_inside_its_tasks() {
    let _one = ONE_DAEMON.lock().await;
    let me = nix::unistd::geteuid().as_raw();
    let w = world_over(
        "site-denied",
        &format!("schema_version: 1\npermissions:\n  allow: []\n  deny: [\"Write(~/tasks/users/{me}/sentinel-629-denied.md)\"]\n{ROLES}"),
        &[("hobi", HOBI_UID, HOBI_POLICY)],
    );
    let id = w.submit("sentinel-629-denied-prompt").await;
    let denied = w.partition().join("sentinel-629-denied.md");
    let model = Model::script(vec![
        write_file("w1", denied.to_str().unwrap(), "sentinel-629-must-not-land"),
        answer("sentinel-629-denied-answer"),
    ]);
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    d.stop().await;
    assert!(!denied.exists(), "the denied write landed");
    let writes = cited(&w, &id, "fs.write");
    assert_eq!(writes.len(), 1, "{writes:?}");
    assert_eq!(writes[0].outcome.result, "deny");
    assert_eq!(writes[0].subject.agent.as_deref(), Some("hobi"));
    assert_eq!(
        writes[0].outcome.reason,
        format!("denied by policy entry Write(~/tasks/users/{me}/sentinel-629-denied.md)")
    );
    let results = tool_results(&model.prompts()[1]);
    assert_eq!(results.len(), 1);
    assert!(!results[0].starts_with("applied"), "{results:?}");
    assert_eq!(
        w.collected().await,
        vec![(id, None, "sentinel-629-denied-answer".to_string())]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_request_outside_its_taskers_partition_is_refused() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("out-of-partition", HOBI_POLICY);
    let theirs = w.root.join("tasks/users/31337");
    w.make_under_root(&theirs);
    let secret_file = theirs.join("notes.md");
    std::fs::write(&secret_file, "sentinel-629-another-taskers-notes").unwrap();
    let id = w.submit("sentinel-629-partition-prompt").await;
    let model = Model::script(vec![
        read_file("r1", secret_file.to_str().unwrap()),
        answer("sentinel-629-partition-answer"),
    ]);
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    d.stop().await;
    let reads = cited(&w, &id, "fs.read");
    assert_eq!(reads.len(), 1, "{reads:?}");
    assert_eq!(reads[0].outcome.result, "deny");
    assert!(
        reads[0].outcome.reason.starts_with("partition: "),
        "{:?}",
        reads[0].outcome.reason
    );
    let results = tool_results(&model.prompts()[1]);
    assert!(
        results
            .iter()
            .all(|r| !r.contains("sentinel-629-another-taskers-notes")),
        "{results:?}"
    );
    assert_eq!(
        w.collected().await,
        vec![(id, None, "sentinel-629-partition-answer".to_string())]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_resumes_its_working_task_after_a_kernel_restart() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("kernel-restart", HOBI_POLICY);
    let id = w.submit("sentinel-629-restart-prompt").await;
    let notes = w.partition().join("notes.md");
    let model = Model::script(vec![
        read_file("r1", notes.to_str().unwrap()),
        answer("sentinel-629-restart-answer"),
    ]);
    let kernel = Arc::clone(&w.kernel);
    *model.on_prompt.lock().unwrap() = Some(Box::new(move |n| {
        if n == 1 {
            kernel.lock().unwrap().fail(1, 1, true);
        }
    }));
    w.make_under_root(&w.partition());
    std::fs::write(&notes, "sentinel-629-notes").unwrap();
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    let endings = d.endings();
    let slept = d.ticks.slept();
    d.stop().await;
    assert_eq!(w.kernel.lock().unwrap().restarts, 1);
    assert_eq!(endings, vec![(Some(id), Ending::Answered)]);
    assert!(
        slept.contains(&maknae_agent::task_driver::BACKOFF_FIRST),
        "{slept:?}"
    );
    assert_eq!(deliveries(&w, &id), 1, "the task was handed out once");
    let prompts = model.prompts();
    assert_eq!(
        prompts.len(),
        2,
        "the step lost to the restart is the only one re-sent"
    );
    assert_eq!(
        user_text(&prompts[1][0]),
        Some(format!(
            "Working directory: {}\n\nsentinel-629-restart-prompt",
            w.partition().display()
        )),
        "the resumed session is the same conversation"
    );
    assert!(tool_results(&prompts[1])
        .iter()
        .any(|r| r.contains("sentinel-629-notes")));
    assert_eq!(
        w.collected().await,
        vec![(id, None, "sentinel-629-restart-answer".to_string())]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_restart_mid_step_resumes_the_same_task_with_the_lost_tool_call_closed_as_outcome_unknown(
) {
    let _one = ONE_DAEMON.lock().await;
    let w = world("mid-step", HOBI_POLICY);
    let id = w.submit("sentinel-629-mid-step-prompt").await;
    let lost = w.partition().join("sentinel-629-lost.md");
    let model = Model::script(vec![
        write_file("w1", lost.to_str().unwrap(), "sentinel-629-lost-content"),
        answer("sentinel-629-mid-step-answer"),
    ]);
    let kernel = Arc::clone(&w.kernel);
    *model.on_prompt.lock().unwrap() = Some(Box::new(move |n| {
        if n == 1 {
            let mut k = kernel.lock().unwrap();
            k.cut = true;
            k.fail(1, 1, true);
        }
    }));
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    let endings = d.endings();
    d.stop().await;
    assert_eq!(w.kernel.lock().unwrap().restarts, 1);
    assert_eq!(endings, vec![(Some(id), Ending::Answered)]);
    assert_eq!(deliveries(&w, &id), 1);
    let granted = cited(&w, &id, "fs.write");
    assert!(
        granted.iter().any(|r| r.outcome.result == "permit"),
        "the write was granted before the kernel went: {granted:?}"
    );
    let prompts = model.prompts();
    assert_eq!(prompts.len(), 2);
    let results = tool_results(&prompts[1]);
    assert_eq!(results.len(), 1);
    assert!(results[0].starts_with("outcome unknown"), "{results:?}");
    assert_eq!(
        w.collected().await,
        vec![(id, None, "sentinel-629-mid-step-answer".to_string())]
    );
}

/// The state poller ends before the hold, so the heartbeat is what tells the driver.
/// What the test puts in `slot` once the daemon it belongs to has started, which its first
/// prompt can precede.
fn handed_over<T: Clone>(slot: &Mutex<Option<T>>) -> T {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(it) = slot.lock().unwrap().clone() {
            return it;
        }
        assert!(std::time::Instant::now() < deadline, "never handed over");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_task_held_mid_work_answers_held_to_the_uncited_heartbeat_and_is_not_reported() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("held", HOBI_POLICY);
    let id = w.submit("sentinel-629-held-prompt").await;
    let notes = w.partition().join("notes.md");
    let model = Model::script(vec![read_file("r1", notes.to_str().unwrap())]);
    let ticks = Ticks::new();
    let poller: Arc<Mutex<Option<tokio::task::AbortHandle>>> = Arc::default();
    let unpolled = Arc::clone(&poller);
    let (now, pdp, view, kernel, bindings, user) = (
        Arc::clone(&ticks.now),
        Arc::clone(&w.pdp),
        Arc::new(maknae_kernel::SnapshotEnrollment(Arc::clone(&w.pdp))),
        Arc::clone(&w.kernel),
        maknae_authz_basic::PolicyPaths::in_dir(&w.root).bindings,
        w.user.clone(),
    );
    *model.on_prompt.lock().unwrap() = Some(Box::new(move |_| {
        handed_over(&unpolled).abort();
        *now.lock().unwrap() += maknae_agent::task_driver::HEARTBEAT_EVERY;
        common::write_0640(
            &bindings,
            &format!("schema_version: 1\nbindings:\n  adversary: [\"{user}\"]\n"),
        );
        pdp.baseline().reload_from_file().unwrap();
        let tasks = Arc::clone(&kernel.lock().unwrap().agents.tasks);
        tasks.retain_enrolled(&*view);
    }));
    let d = start_with(&w, &model, ticks, BUDGET);
    *poller.lock().unwrap() = Some(d.poller.running.abort_handle());
    d.until("the hold ends the task", |d| !d.endings().is_empty())
        .await;
    d.until("its conversation is closed", |d| {
        !closed(&w).is_empty() || d.close_failures() > 0
    })
    .await;
    d.until("the task is held", |_| w.state(&id) == TaskState::Held)
        .await;
    let ending = ended_once(&w, &d, &id, &stop_race_endings(true, false));
    assert_eq!(d.endings().len(), 1);
    let close_failures = d.close_failures();
    d.stop().await;
    assert_eq!(w.state(&id), TaskState::Held);
    assert!(!reported(&w, &id));
    assert!(
        cited(&w, &id, "fs.read").is_empty(),
        "no file request is made under a held task"
    );
    let beats: Vec<_> = records(&w, "session.task", "the task is held");
    assert_eq!(
        beats.len(),
        usize::from(ending == Ending::Held),
        "{beats:?}"
    );
    assert!(
        beats.iter().all(|b| b.outcome.result == "permit"),
        "{beats:?}"
    );
    assert_eq!(close_failures, 0);
    assert_eq!(
        closed(&w).len(),
        1,
        "nothing could close a held task's conversation later"
    );
    assert_eq!(model.prompts().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_stops_without_an_answer_is_reported_stopped_and_the_next_task_follows() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("no-answer", HOBI_POLICY);
    let first = w.submit("sentinel-629-first-prompt").await;
    let second = w.submit("sentinel-629-second-prompt").await;
    let notes = w.partition().join("notes.md");
    let model = Model::script(vec![
        read_file("r1", notes.to_str().unwrap()),
        answer("sentinel-629-second-answer"),
    ]);
    let d = start_with(
        &w,
        &model,
        Ticks::new(),
        Budget {
            max_steps: 1,
            max_tool_calls_per_step: 4,
        },
    );
    d.until("both reports", |d| d.ended(&first) && d.ended(&second))
        .await;
    let endings = d.endings();
    d.stop().await;
    assert_eq!(
        endings,
        vec![
            (Some(first), Ending::Stopped("step-budget")),
            (Some(second), Ending::Answered)
        ]
    );
    assert_eq!(
        w.collected().await,
        vec![
            (first, None, "stopped: step-budget".to_string()),
            (second, None, "sentinel-629-second-answer".to_string())
        ]
    );
    assert_eq!(closed(&w).len(), 2, "each conversation is closed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_task_stopped_by_an_unusable_reply_reports_its_reason_and_action_to_the_tasker() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("unusable", HOBI_POLICY);
    let id = w.submit("sentinel-524-prompt").await;
    let model = Model::script_results(
        "hobi",
        vec![Err(maknae_kernel::EgressFailure::ReplyUnusable {
            defect: maknae_proto::ReplyDefect::ProviderAuth,
            usage: None,
        })],
    );
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    let endings = d.endings();
    d.stop().await;
    assert_eq!(endings, vec![(Some(id), Ending::Stopped("reply-unusable"))]);
    assert_eq!(
        w.collected().await,
        vec![(
            id,
            None,
            "stopped: reply-unusable: provider-auth: the provider refused the agent's key, or its access to the agent's model: ask the agent's administrator to check the agent's provider key and model".to_string()
        )]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_restarted_mid_task_reports_it_stopped_and_does_not_rerun_it() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("agent-restart", HOBI_POLICY);
    let id = w.submit("sentinel-629-agent-restart-prompt").await;
    let notes = w.partition().join("notes.md");
    let model = Model::script(vec![read_file("r1", notes.to_str().unwrap())]);
    let shutdown: Arc<Mutex<Option<ShutdownHandle>>> = Arc::new(Mutex::new(None));
    let stopping = Arc::clone(&shutdown);
    *model.on_prompt.lock().unwrap() = Some(Box::new(move |_| {
        handed_over(&stopping).shut_down();
    }));
    let first = start(&w, &model);
    *shutdown.lock().unwrap() = Some(first.shutdown.clone());
    first
        .until("the first daemon ends", |d| !d.endings().is_empty())
        .await;
    let before = first.endings();
    first.stop().await;
    assert_eq!(before, vec![(Some(id), Ending::Shutdown)]);
    assert_eq!(w.state(&id), TaskState::Working);
    assert!(!reported(&w, &id));

    let second = start(&w, &model);
    second.until("the report", |d| d.ended(&id)).await;
    let after = second.endings();
    second.stop().await;
    assert_eq!(after, vec![(Some(id), Ending::Restarted)]);
    assert_eq!(model.prompts().len(), 1, "the task is never re-run");
    assert_eq!(
        w.collected().await,
        vec![(id, None, maknae_agent::task_driver::RESTARTED.to_string())]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_agents_task_held_back_by_the_signers_backoff_is_still_never_rerun() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("agent-restart-backoff", HOBI_POLICY);
    let id = w.submit("sentinel-629-backoff-prompt").await;
    let notes = w.partition().join("notes.md");
    let model = Model::script(vec![read_file("r1", notes.to_str().unwrap())]);
    let shutdown: Arc<Mutex<Option<ShutdownHandle>>> = Arc::new(Mutex::new(None));
    let stopping = Arc::clone(&shutdown);
    *model.on_prompt.lock().unwrap() = Some(Box::new(move |_| {
        handed_over(&stopping).shut_down();
    }));
    let first = start(&w, &model);
    *shutdown.lock().unwrap() = Some(first.shutdown.clone());
    first
        .until("the first daemon ends", |d| !d.endings().is_empty())
        .await;
    first.stop().await;
    assert_eq!(w.state(&id), TaskState::Working);
    let idle_before = idle_claims(&w);

    let unsigned = Arc::clone(&w.kernel.lock().unwrap().unsigned);
    unsigned.store(1, Ordering::SeqCst);
    let ticks = Ticks::new();
    let clock = Arc::clone(&w.clock);
    let mut sleeps = 0;
    *ticks.on_sleep.lock().unwrap() = Some(Box::new(move |d| {
        if unsigned.load(Ordering::SeqCst) > 0 {
            return;
        }
        sleeps += 1;
        if sleeps >= 2 {
            clock.set(maknae_kernel::Clock::now_secs(&*clock) + d.as_secs() as i64);
        }
    }));
    let second = start_with(&w, &model, ticks, BUDGET);
    second.until("the report", |d| d.ended(&id)).await;
    let after = second.endings();
    second.stop().await;
    assert!(
        idle_claims(&w) > idle_before,
        "a claim was answered idle while the task was held back"
    );
    assert_eq!(after, vec![(Some(id), Ending::Restarted)]);
    assert_eq!(model.prompts().len(), 1, "the task is never re-run");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_undecodable_delivery_lapses_to_agent_lost_under_the_real_sweep_and_the_next_task_follows(
) {
    let _one = ONE_DAEMON.lock().await;
    let w = world("undecodable", HOBI_POLICY);
    let lost = w.submit("sentinel-629-undecodable-prompt").await;
    let next = w.submit("sentinel-629-next-prompt").await;
    w.kernel
        .lock()
        .unwrap()
        .garble
        .store(true, Ordering::SeqCst);
    let model = Model::script(vec![answer("sentinel-629-next-answer")]);
    let ticks = Ticks::new();
    let (clock, kernel) = (Arc::clone(&w.clock), Arc::clone(&w.kernel));
    *ticks.on_sleep.lock().unwrap() = Some(Box::new(move |d| {
        let mut left = d;
        while !left.is_zero() {
            let step = left.min(SWEEP_EVERY);
            clock.set(maknae_kernel::Clock::now_secs(&*clock) + step.as_secs() as i64);
            let tasks = Arc::clone(&kernel.lock().unwrap().agents.tasks);
            tasks.sweep();
            left -= step;
        }
    }));
    let d = start_with(&w, &model, ticks, BUDGET);
    d.until("the next task's report", |d| d.ended(&next)).await;
    let endings = d.endings();
    let slept = d.ticks.slept();
    d.stop().await;
    assert_eq!(
        endings,
        vec![(None, Ending::Undecodable), (Some(next), Ending::Answered)]
    );
    assert!(
        slept.contains(&maknae_agent::task_driver::UNDECODABLE_WAIT),
        "{slept:?}"
    );
    let rec = w.store().record(&lost).unwrap();
    assert_eq!(
        (rec.state, rec.close),
        (TaskState::Closed, Some(TaskClose::AgentLost))
    );
    let agent_cited: Vec<_> = w
        .snapshot()
        .into_iter()
        .filter(|r| {
            r.subject.task_id.as_deref() == Some(lost.to_string().as_str())
                && r.subject.agent.as_deref() == Some("hobi")
                && r.action != "session.task"
        })
        .collect();
    assert!(
        agent_cited.is_empty(),
        "the undecodable task was never cited: {agent_cited:?}"
    );
    assert_eq!(
        w.collected().await,
        vec![
            (lost, Some(TaskClose::AgentLost), String::new()),
            (next, None, "sentinel-629-next-answer".to_string())
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_uncited_close_after_a_report_is_permitted_and_a_role_refused_close_is_not_fatal() {
    let _one = ONE_DAEMON.lock().await;
    let unclosable = ROLES.replace(", \"session.close\"]", "]\n    deny: [\"session.close\"]");
    assert_ne!(unclosable, ROLES);
    let w = world_over(
        "close",
        &format!("schema_version: 1\npermissions:\n  allow: []\n  deny: []\n{unclosable}"),
        &[("hobi", HOBI_UID, HOBI_POLICY)],
    );
    let first = w.submit("sentinel-629-close-first").await;
    let second = w.submit("sentinel-629-close-second").await;
    let model = Model::script(vec![
        answer("sentinel-629-close-first-answer"),
        answer("sentinel-629-close-second-answer"),
    ]);
    let d = start(&w, &model);
    d.until("both reports", |d| d.ended(&first) && d.ended(&second))
        .await;
    d.until("both closes", |d| d.close_failures() == 2).await;
    d.stop().await;
    let refused = records(&w, "session.close", "denied by role grant session.close");
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert!(refused
        .iter()
        .all(|r| r.outcome.result == "deny" && r.subject.task_id.is_none()));
    assert_eq!(w.collected().await.len(), 2);
}

const HOBI_TASKS: &str = "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Write(~/**)\"]\n  deny: []\nactions:\n  allow: [\"session.prompt\", \"session.new\", \"session.close\", \"session.task\", \"fs.mkdir\", \"fs.read\", \"fs.write\"]\n";

/// hobi tasks; jin works for the agents in `taskers`.
fn two_agents(tag: &str, taskers: &str) -> World {
    let jin = format!("{HOBI_POLICY}taskers: [{taskers}]\n");
    let w = world_of(
        tag,
        &[("hobi", HOBI_UID, HOBI_TASKS), ("jin", JIN_UID, &jin)],
    );
    let home = home_of(&w, "jin");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
    w
}

fn task_agent(call: &str, agent: &str, prompt: &str) -> PromptReply {
    tool(
        "task_agent",
        call,
        serde_json::json!({ "agent": agent, "prompt": prompt }).to_string(),
    )
}

/// The sub-tasks given under `parent`, as the trail recorded their submissions.
fn given_under(w: &World, parent: &TaskId) -> Vec<TaskId> {
    let parent = parent.to_string();
    w.snapshot()
        .into_iter()
        .filter(|r| {
            r.action == "session.task"
                && r.subject.task_op.as_deref() == Some("submit")
                && r.outcome.result == "permit"
                && r.subject.parent_task_id.as_deref() == Some(parent.as_str())
        })
        .filter_map(|r| r.subject.task_id?.parse().ok())
        .fold(Vec::new(), |mut ids, id| {
            if !ids.contains(&id) {
                ids.push(id);
            }
            ids
        })
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_tasks_another_and_reads_its_report_from_a_file() {
    let _one = ONE_DAEMON.lock().await;
    let w = two_agents("task-agent", "\"agent:hobi\"");
    let t1 = w.submit("sentinel-609-ask").await;
    let report = format!("sentinel-609-jin-report {}", "r".repeat(6000));
    let hobi = Model::script(vec![
        task_agent("a1", "jin", "sentinel-609-sub"),
        answer("sentinel-609-hobi-done"),
    ]);
    let jin = Model::script_for("jin", vec![answer(&report)]);
    let hd = start(&w, &hobi);
    let jd = start_agent(&w, "jin", &jin, Ticks::new(), BUDGET);
    hd.until("hobi reports", |d| d.ended(&t1)).await;
    hd.stop().await;
    jd.stop().await;
    let subs = given_under(&w, &t1);
    assert_eq!(subs.len(), 1, "the trail names the parent: {subs:?}");
    let s1 = subs[0];
    let stored = w.partition().join(format!("reports/{s1}.md"));
    assert_eq!(
        std::fs::read_to_string(&stored).unwrap(),
        report,
        "the whole report"
    );
    let said = tool_results(&hobi.prompts()[1]);
    let head = format!(
        "Report from agent jin (shown up to 4096 bytes; all of it is in {}):\nsentinel-609-jin-report r",
        stored.display()
    );
    assert!(said[0].starts_with(&head), "{}", &said[0][..200]);
    assert!(said[0].contains("[cut here — read the rest with read_file]"));
    assert!(w.store().record(&s1).is_none(), "acknowledged once stored");
    let first = user_text(&jin.prompts()[0][0]).unwrap();
    assert_eq!(
        first,
        format!(
            "Working directory: {}/tasks/users/{}\n\nTask from agent hobi:\n\nsentinel-609-sub",
            home_of(&w, "jin").display(),
            w.me
        )
    );
    assert_eq!(
        w.collected().await,
        vec![(t1, None, "sentinel-609-hobi-done".to_string())]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_task_the_other_agent_will_not_take_is_not_accepted() {
    let _one = ONE_DAEMON.lock().await;
    let w = two_agents("task-agent-refused", "");
    let t1 = w.submit("sentinel-609-ask").await;
    let hobi = Model::script(vec![
        task_agent("a1", "jin", "sentinel-609-sub"),
        answer("done"),
    ]);
    let hd = start(&w, &hobi);
    hd.until("hobi reports", |d| d.ended(&t1)).await;
    hd.stop().await;
    let said = tool_results(&hobi.prompts()[1]);
    assert!(
        said[0].starts_with("not accepted, or its outcome is unknown; do not retry it\n\n"),
        "{said:?}"
    );
    assert!(given_under(&w, &t1).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_stopping_the_waiting_task_ends_the_wait_and_closes_the_sub_task() {
    let _one = ONE_DAEMON.lock().await;
    let w = two_agents("task-agent-stopped", "\"agent:hobi\"");
    let t1 = w.submit("sentinel-609-ask").await;
    let hobi = Model::script(vec![task_agent("a1", "jin", "sentinel-609-sub")]);
    let hd = start(&w, &hobi);
    hd.until("the sub-task is given", |_| {
        !given_under(&w, &t1).is_empty()
    })
    .await;
    let s1 = given_under(&w, &t1)[0];
    let stopped = w
        .ask(Verb::TaskStop {
            task: maknae_proto::TaskRef::from_id(&t1),
        })
        .await;
    assert!(
        matches!(stopped, RespResult::Ok(Payload::TaskAcknowledged(_))),
        "{stopped:?}"
    );
    hd.until("the call returns and the driver ends the task", |d| {
        d.ended(&t1)
    })
    .await;
    hd.stop().await;
    let said = w.store().sweep();
    assert!(
        said.iter().any(|d| d.task == s1
            && d.parent == Some(t1)
            && d.why == maknae_kernel::DueFor::Close(TaskClose::ParentEnded)),
        "{said:?}"
    );
    assert!(w.store().record(&s1).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_mid_wait_drops_the_sub_task_and_the_restart_reports_restarted() {
    let _one = ONE_DAEMON.lock().await;
    let w = two_agents("task-agent-shutdown", "\"agent:hobi\"");
    let t1 = w.submit("sentinel-609-ask").await;
    let hobi = Model::script(vec![task_agent("a1", "jin", "sentinel-609-sub")]);
    let hd = start(&w, &hobi);
    hd.until("the sub-task is given", |_| {
        !given_under(&w, &t1).is_empty()
    })
    .await;
    let s1 = given_under(&w, &t1)[0];
    hd.stop().await;
    assert_eq!(w.state(&t1), TaskState::Working);
    let object = format!("task:{s1}");
    assert!(
        w.snapshot()
            .iter()
            .any(|r| r.subject.task_op.as_deref() == Some("drop")
                && r.object.as_deref() == Some(object.as_str())
                && r.outcome.result == "permit"),
        "the queued sub-task is dropped on shutdown"
    );
    assert!(w.store().record(&s1).is_none());
    let second = start(&w, &hobi);
    second.until("the restart reports", |d| d.ended(&t1)).await;
    let after = second.endings();
    second.stop().await;
    assert_eq!(after, vec![(Some(t1), Ending::Restarted)]);
    w.store().sweep();
    assert!(
        w.store().record(&s1).is_none(),
        "no sub-task outlives its parent"
    );
    assert_eq!(
        w.collected().await,
        vec![(t1, None, maknae_agent::task_driver::RESTARTED.to_string())]
    );
}

/// The poller's clock: each sleep records the time of the poll it follows and waits
/// for the test to step it.
#[derive(Clone)]
struct Stepped {
    now: Arc<Mutex<Duration>>,
    polls: Arc<Mutex<Vec<Duration>>>,
    steps: Arc<tokio::sync::Semaphore>,
}

impl Clock for Stepped {
    fn now(&self) -> Duration {
        *self.now.lock().unwrap()
    }
    fn sleep(&mut self, d: Duration) -> impl Future<Output = ()> + Send {
        self.polls.lock().unwrap().push(self.now());
        let (now, steps) = (Arc::clone(&self.now), Arc::clone(&self.steps));
        async move {
            steps.acquire().await.unwrap().forget();
            *now.lock().unwrap() += d;
        }
    }
}

struct Poller {
    clock: Stepped,
    failures: Arc<Mutex<Vec<String>>>,
    running: tokio::task::JoinHandle<()>,
}

impl Poller {
    fn polls(&self) -> Vec<Duration> {
        self.clock.polls.lock().unwrap().clone()
    }

    fn step(&self) {
        self.clock.steps.add_permits(1);
    }

    async fn until_polls(&self, n: usize) {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while self.polls().len() < n {
            assert!(
                std::time::Instant::now() < deadline,
                "poll {n} never came; polls {:?}, failures {:?}",
                self.polls(),
                self.failures.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    async fn poll_once(&self) {
        let n = self.polls().len();
        self.step();
        self.until_polls(n + 1).await;
    }
}

/// Its first poll is made at once; each later one waits for a step or a ring.
fn start_poller(w: &World, agent: &'static str, model: &Arc<Model>, stops: StopsSender) -> Poller {
    let mut link = maknae_loop::control::ControlLink::new(
        dial_for(w, agent, model, ChannelPlane::Control),
        w.cfg.clone(),
        maknae_vault::Crl::none(),
    );
    let clock = Stepped {
        now: Arc::default(),
        polls: Arc::default(),
        steps: Arc::new(tokio::sync::Semaphore::new(0)),
    };
    let failures: Arc<Mutex<Vec<String>>> = Arc::default();
    let (mut c, f) = (clock.clone(), Arc::clone(&failures));
    let running = tokio::spawn(async move {
        let mut failed = move |e| f.lock().unwrap().push(e);
        poll_state(&mut link, &mut c, &stops, &mut failed).await
    });
    Poller {
        clock,
        failures,
        running,
    }
}

/// Longer than any wait here, so a held prompt ends only when it is released.
const HOLD: Duration = Duration::from_secs(60);

/// A model whose first prompt is held until the returned sender is dropped.
fn holding(replies: Vec<PromptReply>) -> (Arc<Model>, std::sync::mpsc::Sender<()>) {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let model = Model {
        agent: "hobi",
        replies: Mutex::new(replies.into_iter().map(Ok).collect()),
        deadline: Some(HOLD),
        ..Default::default()
    };
    *model.on_prompt.lock().unwrap() = Some(Box::new(move |n| {
        if n == 1 {
            let _ = held.recv_timeout(HOLD);
        }
    }));
    (Arc::new(model), release)
}

/// The agent's working task, held at its first prompt, with poll 1 made.
async fn working_and_polled(w: &World, model: &Arc<Model>) -> Daemon {
    let d = start(w, model);
    d.until("prompt 1 is held", |_| model.prompts().len() == 1)
        .await;
    d.poller.until_polls(1).await;
    d
}

/// Whether a stop asked at `asked` ended its task inside one read timeout: by the Ring, since
/// the stepped clock never ticks and the held session's idle end is at least three read timeouts.
fn rung(w: &World, asked: std::time::Instant) -> bool {
    asked.elapsed() < Duration::from_millis(w.cfg.read_timeout_ms)
}

/// What the kernel recorded as acted under a stop the agent acknowledged.
fn violations(w: &World) -> Vec<String> {
    w.snapshot()
        .into_iter()
        .filter(|r| r.event == "control.violation")
        .map(|r| r.outcome.reason)
        .collect()
}

fn after(w: &World, from: usize) -> Vec<maknae_audit_append::AuditRecord> {
    w.snapshot().into_iter().skip(from).collect()
}

/// The endings a step can have when the kernel ends its prompt in flight on the refresh that
/// publishes its stop. The stop reaching the agent first cuts the step: `Cut(Task)`. The ended
/// prompt reaching it first has it read the task: `Held` while held, `Gone` once closed or no
/// longer delivered to it.
fn stop_race_endings(held: bool, polled: bool) -> Vec<Ending> {
    let mut endings = vec![Ending::Gone];
    if held {
        endings.push(Ending::Held);
    }
    if polled {
        endings.push(Ending::Cut(ResourceKind::Task));
    }
    endings
}

/// The task's one ending, which `allowed` holds; the agent reported nothing for the task.
fn ended_once(w: &World, d: &Daemon, id: &TaskId, allowed: &[Ending]) -> Ending {
    let endings: Vec<_> = d
        .endings()
        .into_iter()
        .filter(|(t, _)| t.as_ref() == Some(id))
        .map(|(_, e)| e)
        .collect();
    assert!(
        matches!(endings[..], [e] if allowed.contains(&e)),
        "{endings:?} is not one of {allowed:?}"
    );
    let reports: Vec<_> = cited(w, id, "session.task")
        .into_iter()
        .filter(|r| r.subject.agent.is_some() && r.outcome.reason == "done")
        .collect();
    assert!(reports.is_empty(), "{reports:?}");
    endings[0]
}

/// Waits until the agent has applied a state newer than `before`; returns how many frames it
/// had sent by then.
async fn applied_past(w: &World, d: &Daemon, before: u64) -> usize {
    d.until("the stop is applied", |d| {
        let ack = d.stops.ack();
        ack.received > before
            && ack.applied == maknae_proto::desired::Applied::Through(ack.received)
    })
    .await;
    w.tap.sent().await.len()
}

async fn nothing_cites(w: &World, id: &TaskId, from: usize) {
    let sent = w.tap.sent().await;
    assert!(
        !sent[from..].iter().any(|(_, task)| task == &Some(*id)),
        "{sent:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tasker_stop_rings_the_agent_and_cuts_its_step_without_waiting_for_a_tick() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("notice-stop", HOBI_POLICY);
    let id = w.submit("sentinel-746-stopped-prompt").await;
    let (model, release) = holding(vec![
        answer("sentinel-746-answer"),
        answer("sentinel-746-answer"),
    ]);
    let d = working_and_polled(&w, &model).await;
    let p = &d.poller;
    assert_eq!(p.polls(), [Duration::ZERO]);
    assert!(d.endings().is_empty());
    let before = d.stops.ack().received;
    let control = |sent: &[(ChannelPlane, Option<TaskId>)]| {
        sent.iter()
            .enumerate()
            .filter(|(_, (plane, _))| *plane == ChannelPlane::Control)
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    };
    let polled_before = control(&w.tap.sent().await).len();
    let asked = std::time::Instant::now();
    let stopped = w
        .ask(Verb::TaskStop {
            task: maknae_proto::TaskRef::from_id(&id),
        })
        .await;
    assert!(
        matches!(stopped, RespResult::Ok(Payload::TaskAcknowledged(_))),
        "{stopped:?}"
    );
    d.until("the stop ends the task", |d| !d.endings().is_empty())
        .await;
    assert!(rung(&w, asked), "the stop waited {:?}", asked.elapsed());
    let ending = ended_once(&w, &d, &id, &stop_race_endings(false, true));
    p.until_polls(2).await;
    assert_eq!(p.polls()[..2], [Duration::ZERO, Duration::ZERO]);
    let from = applied_past(&w, &d, before).await;
    drop(release);
    let next = w.submit("sentinel-746-next-prompt").await;
    d.until("the next task's report", |d| d.ended(&next)).await;
    assert_eq!(
        d.endings(),
        [(Some(id), ending), (Some(next), Ending::Answered)]
    );
    assert_eq!(
        w.collected().await,
        [
            (id, Some(TaskClose::Stopped), String::new()),
            (next, None, "sentinel-746-answer".to_string())
        ]
    );
    let sent = w.tap.sent().await;
    let rung_poll = *control(&sent)
        .get(polled_before)
        .expect("the rung poll was written");
    assert!(
        sent[..rung_poll].contains(&(ChannelPlane::Data, Some(id))),
        "{sent:?}"
    );
    nothing_cites(&w, &id, from).await;
    assert!(p.failures.lock().unwrap().is_empty());
    assert_eq!(violations(&w), Vec::<String>::new());
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_all_is_confirmed_by_a_connected_agent_inside_the_bound_with_no_tick() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("stop-all-applied", HOBI_POLICY);
    let id = w.submit("sentinel-881-stopped-by-all").await;
    let (model, release) = holding(vec![answer("sentinel-881-answer")]);
    let d = working_and_polled(&w, &model).await;
    let all = match w.ask(Verb::StopAll).await {
        RespResult::Ok(Payload::StoppedAll(v)) => v,
        other => panic!("not a stop-all answer: {other:?}"),
    };
    assert_eq!((all.stopped, all.applied), (1, true), "{all:?}");
    assert_eq!(
        *d.poller.clock.now.lock().unwrap(),
        Duration::ZERO,
        "the agent's clock was never stepped"
    );
    d.until("the stop ends the task", |d| d.ended(&id)).await;
    drop(release);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_cuts_each_kernel_tool_call_held_on_tool_invoke() {
    let cases = [
        ("read_file", false),
        ("write_file", false),
        ("list_directory", false),
        ("stat_path", false),
        ("make_directory", false),
        ("delete_path", false),
        ("task_agent", false),
        ("task_agent", true),
    ];
    for (n, (entry, wait)) in cases.into_iter().enumerate() {
        let _one = ONE_DAEMON.lock().await;
        let w = two_agents(&format!("tool-invoke-stop-{n}"), "\"agent:hobi\"");
        let id = w.submit("sentinel-770-stopped-prompt").await;
        let path = w.partition().join("a");
        let reply = match entry {
            "write_file" => write_file("c1", path.to_str().unwrap(), "x"),
            "task_agent" => task_agent("c1", "jin", "sentinel-770-sub"),
            _ => tool(entry, "c1", serde_json::json!({ "path": path }).to_string()),
        };
        let model = Model::script(vec![reply, answer("sentinel-770-answer")]);
        let on: HoldOn = match wait {
            false => Box::new(
                move |_, v| matches!(v, Verb::ToolInvoke { call, .. } if call.entry == entry),
            ),
            true => Box::new(|h, v| {
                matches!(v, Verb::TaskStatus { .. }) && h.seen().iter().any(|e| e == "task_agent")
            }),
        };
        let hold = Arc::new(Hold {
            on,
            taken: AtomicBool::new(false),
            seen: Mutex::default(),
            release: tokio::sync::Notify::new(),
        });
        let d = start_holding(
            &w,
            "hobi",
            &model,
            Ticks::new(),
            BUDGET,
            Some(Arc::clone(&hold)),
        );
        let p = &d.poller;
        d.until("the tool call is held", |_| hold.taken()).await;
        p.until_polls(1).await;
        let asked = std::time::Instant::now();
        let stopped = w
            .ask(Verb::TaskStop {
                task: maknae_proto::TaskRef::from_id(&id),
            })
            .await;
        assert!(
            matches!(stopped, RespResult::Ok(Payload::TaskAcknowledged(_))),
            "{entry}: {stopped:?}"
        );
        d.until("the stop ends the task", |d| !d.endings().is_empty())
            .await;
        assert!(rung(&w, asked), "{entry}: {:?}", asked.elapsed());
        assert_eq!(
            d.endings(),
            [(Some(id), Ending::Cut(ResourceKind::Task))],
            "{entry}"
        );
        assert!(
            hold.seen().iter().any(|e| e == entry),
            "{entry}: {:?}",
            hold.seen()
        );
        assert_eq!(
            w.collected().await,
            [(id, Some(TaskClose::Stopped), String::new())],
            "{entry}"
        );
        assert_eq!(violations(&w), Vec::<String>::new(), "{entry}");
        hold.release.notify_waiters();
        d.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_loop_lapses_agent_lost_while_state_polls_continue() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("notice-lapse", HOBI_POLICY);
    let id = w.submit("sentinel-746-stalled-prompt").await;
    let (model, release) = holding(vec![answer("sentinel-746-answer")]);
    let d = working_and_polled(&w, &model).await;
    let p = &d.poller;
    let before = d.stops.ack().received;
    let third = (CLAIM_LEASE + SWEEP_EVERY) / 3;
    for polled in [true, true, false] {
        assert_eq!(w.state(&id), TaskState::Working);
        if !polled {
            assert_eq!(p.polls().len(), 3);
            assert!(d.endings().is_empty(), "the loop is stalled");
        }
        w.clock
            .set(maknae_kernel::Clock::now_secs(&*w.clock) + third.as_secs() as i64);
        w.store().sweep();
        if polled {
            p.poll_once().await;
        }
    }
    let rec = w.store().record(&id).unwrap();
    assert_eq!(
        (rec.state, rec.close),
        (TaskState::Closed, Some(TaskClose::AgentLost))
    );
    p.until_polls(4).await;
    assert!(p.failures.lock().unwrap().is_empty());
    d.until("the lapse's stop ends the task", |d| {
        !d.endings().is_empty()
    })
    .await;
    ended_once(&w, &d, &id, &stop_race_endings(false, true));
    let from = applied_past(&w, &d, before).await;
    p.poll_once().await;
    nothing_cites(&w, &id, from).await;
    drop(release);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_for_a_held_task_leaves_its_task_records_untouched() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("notice-held", HOBI_POLICY);
    let id = w.submit("sentinel-746-held-prompt").await;
    let (model, release) = holding(vec![answer("sentinel-746-answer")]);
    let d = working_and_polled(&w, &model).await;
    let p = &d.poller;
    let received = d.stops.ack().received;
    let bindings = maknae_authz_basic::PolicyPaths::in_dir(&w.root).bindings;
    common::write_0640(
        &bindings,
        &format!(
            "schema_version: 1\nbindings:\n  adversary: [\"{}\"]\n",
            w.user
        ),
    );
    w.pdp.baseline().reload_from_file().unwrap();
    let view = maknae_kernel::SnapshotEnrollment(Arc::clone(&w.pdp));
    let from = w.snapshot().len();
    let held = std::time::Instant::now();
    w.store().retain_enrolled(&view);
    assert_eq!(w.state(&id), TaskState::Held);
    let before = format!("{:?}", w.store().record(&id));
    d.until("the hold's stop ends the task", |d| !d.endings().is_empty())
        .await;
    assert!(rung(&w, held), "{:?}", held.elapsed());
    let ending = ended_once(&w, &d, &id, &stop_race_endings(true, true));
    p.until_polls(2).await;
    let sent = applied_past(&w, &d, received).await;
    p.poll_once().await;
    nothing_cites(&w, &id, sent).await;
    assert_eq!(format!("{:?}", w.store().record(&id)), before);
    let named = id.to_string();
    let names =
        |r: &maknae_audit_append::AuditRecord| r.subject.task_id.as_deref() == Some(named.as_str());
    let stopped = |r: &maknae_audit_append::AuditRecord| {
        (
            r.action.as_str(),
            r.outcome.reason.as_str(),
            r.outcome.posture.as_str(),
        ) == ("session.prompt", "control-stop-task", "stopped")
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !w.snapshot().iter().any(|r| names(r) && stopped(r)) {
        assert!(
            std::time::Instant::now() < deadline,
            "the kernel never recorded the prompt it stopped"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let naming: Vec<_> = after(&w, from)
        .into_iter()
        .filter(|r| names(r) && !stopped(r))
        .map(|r| (r.action, r.outcome.result, r.outcome.reason))
        .collect();
    let read = (
        "session.task".to_string(),
        "permit".to_string(),
        "heartbeat: the task is held".to_string(),
    );
    assert_eq!(
        naming,
        match ending {
            Ending::Held => vec![read],
            _ => Vec::new(),
        }
    );
    assert!(!reported(&w, &id));
    drop(release);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contained_agent_receives_its_stop_and_halts_without_reconnecting() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("state-contained", HOBI_POLICY);
    let id = w.submit("sentinel-773-contained-prompt").await;
    let (model, release) = holding(vec![answer("sentinel-773-answer")]);
    let d = working_and_polled(&w, &model).await;
    let bindings = maknae_authz_basic::PolicyPaths::in_dir(&w.root).bindings;
    let bound = std::fs::read_to_string(&bindings).unwrap();
    common::write_0640(
        &bindings,
        &format!("{bound}  adversary: [{{uid: {HOBI_UID}}}]\n"),
    );
    let contained = w.snapshot().len();
    let sessions = w.tap.opened(ChannelPlane::Control);
    w.reload();
    d.until("the containment ends the task", |d| !d.endings().is_empty())
        .await;
    assert!(
        matches!(
            d.endings()[..],
            [(Some(t), Ending::Cut(ResourceKind::Agent | ResourceKind::Task))] if t == id
        ),
        "{:?}",
        d.endings()
    );
    d.until("the stop is applied", |d| {
        let ack = d.stops.ack();
        ack.applied == maknae_proto::desired::Applied::Through(ack.received)
    })
    .await;
    let applied = w.snapshot().len();
    let acked = d.poller.polls().len() + 1;
    d.poller.step();
    d.poller.until_polls(acked).await;
    let idle = d.ticks.slept().len() + 50;
    d.until("the driver waits without claiming", |d| {
        d.ticks.slept().len() >= idle
    })
    .await;
    assert_eq!(violations(&w), Vec::<String>::new());
    let polled: Vec<_> = after(&w, contained)
        .into_iter()
        .filter(|r| r.action == "agent.control")
        .map(|r| r.outcome.result)
        .collect();
    assert!(
        !polled.is_empty() && polled.iter().all(|r| r == "deny"),
        "{polled:?}"
    );
    let claims: Vec<_> = after(&w, contained)
        .into_iter()
        .filter(|r| r.action == "session.task")
        .map(|r| (r.outcome.result, r.outcome.reason))
        .collect();
    assert!(claims.iter().all(|(r, _)| r == "deny"), "{claims:?}");
    assert!(
        !after(&w, applied)
            .iter()
            .any(|r| r.action == "session.task"),
        "a contained agent asked for a task after applying its stop"
    );
    assert!(d.poller.failures.lock().unwrap().is_empty());
    assert_eq!(w.tap.opened(ChannelPlane::Control), sessions);
    common::write_0640(&bindings, &bound);
    let released = w.snapshot().len();
    let idle_before = idle_claims(&w);
    w.reload();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while idle_claims(&w) == idle_before
        && !after(&w, released)
            .iter()
            .any(|r| r.action == "session.task" && r.outcome.result == "permit")
    {
        assert!(
            std::time::Instant::now() < deadline,
            "no claim was permitted after the release"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!reported(&w, &id));
    assert_eq!(violations(&w), Vec::<String>::new());
    drop(release);
    d.stop().await;
}

/// A model whose every prompt is held until the returned sender sends once or is dropped.
fn holding_each(replies: Vec<PromptReply>) -> (Arc<Model>, std::sync::mpsc::Sender<()>) {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let model = Model {
        agent: "hobi",
        replies: Mutex::new(replies.into_iter().map(Ok).collect()),
        deadline: Some(HOLD),
        ..Default::default()
    };
    *model.on_prompt.lock().unwrap() = Some(Box::new(move |_| {
        let _ = held.recv_timeout(HOLD);
    }));
    (Arc::new(model), release)
}

async fn stop_task(w: &World, id: &TaskId) {
    let stopped = w
        .ask(Verb::TaskStop {
            task: maknae_proto::TaskRef::from_id(id),
        })
        .await;
    assert!(
        matches!(stopped, RespResult::Ok(Payload::TaskAcknowledged(_))),
        "{stopped:?}"
    );
}

/// The kernel restarts and stays out of the agent's reach on both planes.
fn crash_out_of_reach(w: &World) {
    let mut k = w.kernel.lock().unwrap();
    (k.control_down, k.up_for, k.down) = (true, 0, u32::MAX);
    k.crash();
}

fn applied_generation(d: &Daemon) -> u64 {
    match d.stops.ack().applied {
        maknae_proto::desired::Applied::Through(g) => g,
        other => panic!("applied {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn after_the_kernel_restarts_the_agent_reconnects_and_takes_its_state_whole() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("state-restart", HOBI_POLICY);
    let first = w.submit("sentinel-875-first-prompt").await;
    let (model, release) = holding_each(vec![
        answer("sentinel-875-answer"),
        answer("sentinel-875-answer"),
    ]);
    let d = working_and_polled(&w, &model).await;
    let received = d.stops.ack().received;
    stop_task(&w, &first).await;
    d.until("the first stop ends its task", |d| d.ended(&first))
        .await;
    let first_ended = ended_once(&w, &d, &first, &stop_race_endings(false, true));
    let first_sent = applied_past(&w, &d, received).await;
    release.send(()).unwrap();
    let second = w.submit("sentinel-875-second-prompt").await;
    d.until("prompt 2 is held", |_| model.prompts().len() == 2)
        .await;
    let before = d.stops.ack();
    assert_eq!(before.epoch, 1);
    let taken = applied_generation(&d);
    crash_out_of_reach(&w);
    w.kernel.lock().unwrap().control_down = false;
    d.poller.step();
    d.until("the agent reads the restarted kernel's state", |d| {
        d.stops.ack().epoch == 2
    })
    .await;
    let after = d.stops.ack();
    assert!(
        applied_generation(&d) > taken,
        "the restarted kernel moves past what the agent received: {before:?} {after:?}"
    );
    assert!(!d.ended(&second), "{:?}", d.endings());
    let received = d.stops.ack().received;
    stop_task(&w, &second).await;
    d.until("the restarted kernel's stop ends the second task", |d| {
        d.ended(&second)
    })
    .await;
    let second_ended = ended_once(&w, &d, &second, &stop_race_endings(false, true));
    let second_sent = applied_past(&w, &d, received).await;
    assert_eq!(
        d.endings(),
        [(Some(first), first_ended), (Some(second), second_ended)]
    );
    d.poller.poll_once().await;
    nothing_cites(&w, &first, first_sent).await;
    nothing_cites(&w, &second, second_sent).await;
    assert_eq!(violations(&w), Vec::<String>::new());
    w.kernel.lock().unwrap().down = 0;
    drop(release);
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_made_while_the_kernel_was_down_is_not_worked_on_after_the_restart() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("state-down-stop", HOBI_POLICY);
    let id = w.submit("sentinel-875-down-prompt").await;
    let (model, release) = holding_each(vec![
        answer("sentinel-875-answer"),
        answer("sentinel-875-answer"),
    ]);
    let d = working_and_polled(&w, &model).await;
    crash_out_of_reach(&w);
    let from = w.snapshot().len();
    stop_task(&w, &id).await;
    release.send(()).unwrap();
    w.kernel.lock().unwrap().down = 0;
    d.until("the stopped task ends", |d| d.ended(&id)).await;
    assert!(
        matches!(
            d.endings()[..],
            [(Some(t), Ending::Gone | Ending::Cut(ResourceKind::Task))] if t == id
        ),
        "{:?}",
        d.endings()
    );
    w.kernel.lock().unwrap().control_down = false;
    d.poller.step();
    d.until("the agent reads the restarted kernel's state", |d| {
        d.stops.ack().epoch == 2
    })
    .await;
    let named = id.to_string();
    let worked: Vec<_> = after(&w, from)
        .into_iter()
        .filter(|r| {
            r.subject.agent.is_some()
                && r.subject.task_id.as_deref() == Some(named.as_str())
                && r.outcome.result == "permit"
                && r.outcome.reason != "heartbeat: the task is closed"
        })
        .map(|r| (r.action, r.outcome.reason))
        .collect();
    assert!(worked.is_empty(), "worked on after its stop: {worked:?}");
    assert_eq!(model.prompts().len(), 1, "no prompt after the restart");
    assert_eq!(
        w.collected().await,
        [(id, Some(TaskClose::Stopped), String::new())]
    );
    assert_eq!(violations(&w), Vec::<String>::new());
    drop(release);
    d.stop().await;
}

/// More stops in a row than one owner may hold conversations open.
const STOPS_IN_A_ROW: usize = 33;

#[tokio::test(flavor = "multi_thread")]
async fn each_task_stopped_in_a_row_gets_one_close_and_the_agent_goes_on_opening_conversations() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("state-stops-in-a-row", HOBI_POLICY);
    let (model, release) = holding_each(
        (0..STOPS_IN_A_ROW)
            .map(|_| answer("sentinel-875-answer"))
            .collect(),
    );
    let d = start(&w, &model);
    let mut stopped = Vec::new();
    for n in 1..=STOPS_IN_A_ROW {
        let id = w.submit(&format!("sentinel-875-row-{n}")).await;
        d.until(&format!("task {n} opens a conversation"), |_| {
            model.prompts().len() == n
        })
        .await;
        let received = d.stops.ack().received;
        stop_task(&w, &id).await;
        d.until(&format!("task {n} is cut"), |d| d.ended(&id)).await;
        ended_once(&w, &d, &id, &stop_race_endings(false, true));
        stopped.push((id, applied_past(&w, &d, received).await));
        release.send(()).unwrap();
    }
    assert_eq!(d.endings().len(), STOPS_IN_A_ROW);
    for (id, sent) in &stopped {
        nothing_cites(&w, id, *sent).await;
    }
    d.until("each cut conversation is closed once", |d| {
        closed(&w).len() + d.close_failures() == STOPS_IN_A_ROW
    })
    .await;
    assert_eq!(violations(&w), Vec::<String>::new());
    drop(release);
    d.stop().await;
}

const TOOL_ROLES: &str = "roles:\n  user:\n    allow: [\"session.task\", \"session.prompt\", \"session.new\", \"session.close\", \"tool.catalog\", \"tool.invoke\"]\ndestinations:\n  user:\n    allow: [\"provider:openai\"]\n";
const HOBI_TOOLS: &str = "schema_version: 1\npermissions:\n  allow: [\"Read(~/**)\", \"Write(~/**)\", \"Tool(sentinel-771-open cargo build *)\"]\n  deny: []\nactions:\n  allow: [\"session.prompt\", \"session.new\", \"session.close\", \"fs.mkdir\", \"fs.read\", \"fs.write\", \"tool.catalog\", \"tool.invoke\"]\n";

/// hobi holds `tool.invoke` and is granted `cargo build *` on `sentinel-771-open`; the kernel
/// orders its launches on a rootful agents runner that runs `script`.
fn tool_world(tag: &str, script: runner::Script) -> World {
    tool_world_in(tag, script, maknae_config::RuntimeMode::Rootful)
}

/// As `tool_world`, in `mode`: rootless, the same runner answers as hobi's own helper.
fn tool_world_in(tag: &str, script: runner::Script, mode: maknae_config::RuntimeMode) -> World {
    tool_world_over(tag, script, mode, common::TOOLS_771)
}

fn tool_world_over(
    tag: &str,
    script: runner::Script,
    mode: maknae_config::RuntimeMode,
    tools: &str,
) -> World {
    let mut w = world_with_tools(
        tag,
        &format!("schema_version: 1\npermissions:\n  allow: []\n  deny: []\n{TOOL_ROLES}"),
        &[("hobi", HOBI_UID, HOBI_TOOLS)],
        tools,
    );
    let runner = runner::Runner::start(&w.ca, script);
    let trust = w.ca.trust();
    let dial = runner.dial();
    let mut launching = Launching {
        verify: Some(Arc::new(move |ob: &maknae_proto::WireObligation| {
            let now = maknae_io::now_since_epoch().unwrap();
            maknae_vault::launch_sig::verify_launch(&trust, runner::TD, ob, now).is_ok()
        })),
        ..Launching::default()
    };
    match mode {
        maknae_config::RuntimeMode::Rootful => {
            launching.agents = Some(Arc::new(RunnerTarget::new(
                maknae_vault::Audience::Agents,
                dial,
            )));
        }
        maknae_config::RuntimeMode::Rootless => {
            launching.helpers = Some(Arc::new(move |agent: &maknae_config::AgentId, uid| {
                Some(
                    Arc::new(HelperTarget::new(agent.clone(), uid, Arc::clone(&dial)))
                        as Arc<dyn LaunchTarget>,
                )
            }));
        }
    }
    {
        let mut k = w.kernel.lock().unwrap();
        k.launch = Some((launching, mode));
        k.install();
    }
    w.runner = Some(runner);
    w
}

fn runner_of(w: &World) -> &runner::Runner {
    w.runner.as_ref().expect("a tool world")
}

fn ordered(w: &World) -> Vec<maknae_proto::run_order::RunOrder> {
    runner_of(w).seen(|s| s.orders.clone())
}

/// A launch that prints `stdout` and exits 0.
fn printing(stdout: &[u8]) -> runner::Script {
    runner::Script {
        output: vec![maknae_proto::run_order::RunOutput::Chunk {
            stream: maknae_proto::launch_wire::OutputStream::Stdout,
            bytes: maknae_proto::Bytes::new(Zeroizing::new(stdout.to_vec())),
        }],
        ..runner::Script::default()
    }
}

/// A launch that runs until the sender reads `true`, then prints `stdout` and exits 0.
fn held(stdout: &[u8]) -> (tokio::sync::watch::Sender<bool>, runner::Script) {
    let (release, wait) = tokio::sync::watch::channel(false);
    let script = runner::Script {
        release: Some(wait),
        ..printing(stdout)
    };
    (release, script)
}

fn cargo_call(call: &str, argv: &[&str]) -> PromptReply {
    tool(
        "sentinel-771-open",
        call,
        serde_json::json!({ "program": "cargo", "argv": argv }).to_string(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_loaded_form_is_called_by_its_form_ref_and_its_output_reaches_the_transcript() {
    let _one = ONE_DAEMON.lock().await;
    let w = tool_world("tool764-forms", printing(b"sentinel-764-stdout"));
    let id = w.submit("sentinel-764-forms-prompt").await;
    let form = maknae_proto::forms::FormRef {
        entry: "sentinel-771-open".into(),
        program: "cargo".into(),
        shape: maknae_proto::tool::ARGV_SHAPE.into(),
        argv: true,
    };
    let form_call = PromptReply {
        tool_calls: vec![ProposedToolCall {
            form: Some(form.clone()),
            ..tool(
                "sentinel-771-open__argv",
                "c2",
                serde_json::json!({ "argv": ["build", "x"] }).to_string(),
            )
            .tool_calls
            .remove(0)
        }],
        ..tool("unused", "c2", String::new())
    };
    let model = Model::script(vec![
        tool(
            "tool_forms",
            "c1",
            serde_json::json!({ "entry": "sentinel-771-open" }).to_string(),
        ),
        form_call,
        answer("sentinel-764-answer"),
    ]);
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    let endings = d.endings();
    d.stop().await;
    assert_eq!(endings, vec![(Some(id), Ending::Answered)]);
    let prompts = model.prompts();
    let menus = model.menus.lock().unwrap().clone();
    assert_eq!((prompts.len(), menus.len()), (3, 3));
    assert!(menus[0].forms.is_empty(), "{:?}", menus[0]);
    assert!(
        menus[0]
            .index
            .contains(&maknae_proto::forms::IndexLine::Entry(
                "sentinel-771-open".into()
            )),
        "{:?}",
        menus[0].index
    );
    let offered: Vec<_> = menus[1]
        .forms
        .iter()
        .map(|f| (f.name.as_str(), maknae_proto::forms::FormRef::of(f)))
        .collect();
    assert_eq!(offered, [("sentinel-771-open__argv", Some(form))]);
    assert!(
        tool_results(&prompts[1])[0]
            .starts_with("offered from your next turn: sentinel-771-open__argv"),
        "{:?}",
        tool_results(&prompts[1])
    );
    let results = tool_results(&prompts[2]);
    assert_eq!(results.len(), 2, "{results:?}");
    assert!(results[1].contains("sentinel-764-stdout"), "{results:?}");
    let names: Vec<_> = prompts[2]
        .iter()
        .filter_map(|t| match t {
            Turn::Assistant { tool_calls, .. } => tool_calls.first().map(|c| c.name.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(names, ["tool_forms", "sentinel-771-open__argv"]);
    assert_eq!(ordered(&w).len(), 1);
}

fn tool_invokes(w: &World) -> Vec<maknae_audit_append::AuditRecord> {
    w.snapshot()
        .into_iter()
        .filter(|r| r.event == "request" && r.action == "tool.invoke")
        .collect()
}

/// Waits until the runner has the `n`th launch's inputs: the launch is running.
async fn until_running(w: &World, n: usize) -> maknae_proto::InvocationId {
    runner_of(w).until(|s| s.credentials.len() >= n).await;
    ordered(w)[n - 1].invocation
}

async fn until_stopped(w: &World, invocation: maknae_proto::InvocationId) {
    runner_of(w)
        .until(|s| s.ups.contains(&runner::Up::Stop(invocation)))
        .await;
}

async fn until_cut(w: &World, invocation: maknae_proto::InvocationId) {
    runner_of(w)
        .until(|s| s.ups.contains(&runner::Up::Cut(invocation)))
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn agentd_runs_a_tool_through_the_kernel() {
    let _one = ONE_DAEMON.lock().await;
    for (tag, mode) in [
        ("tool874-rootful", maknae_config::RuntimeMode::Rootful),
        ("tool874-rootless", maknae_config::RuntimeMode::Rootless),
    ] {
        let w = tool_world_in(tag, printing(b"sentinel-874-printed"), mode);
        let id = w.submit("sentinel-771-launch-prompt").await;
        let model = Model::script(vec![
            cargo_call("c1", &["build", "x"]),
            answer("sentinel-771-answer"),
        ]);
        let d = start(&w, &model);
        d.until("the report", |d| d.ended(&id)).await;
        let endings = d.endings();
        d.stop().await;
        assert_eq!(endings, vec![(Some(id), Ending::Answered)], "{tag}");
        let prompts = model.prompts();
        assert_eq!(prompts.len(), 2, "{tag}");
        let results = tool_results(&prompts[1]);
        assert_eq!(results.len(), 1, "{tag}: {results:?}");
        assert!(
            results[0].starts_with("exit status 0\n")
                && results[0].contains("sentinel-874-printed"),
            "{tag}: {results:?}"
        );
        assert_eq!(
            w.collected().await,
            vec![(id, None, "sentinel-771-answer".to_string())],
            "{tag}"
        );
        let orders = ordered(&w);
        assert_eq!(orders.len(), 1, "{tag}");
        let params = &orders[0].obligation.params;
        assert_eq!(
            params.get("task"),
            Some(&maknae_proto::WireAttr::Str(id.to_string())),
            "{tag}"
        );
        assert_eq!(
            params.get("subject.uid"),
            Some(&maknae_proto::WireAttr::Int(i64::from(HOBI_UID))),
            "{tag}"
        );
        let carried: Vec<_> =
            runner_of(&w).seen(|s| s.credentials.iter().map(|c| c.carries_identity()).collect());
        assert_eq!(carried, [false], "{tag}");
        let recs = tool_invokes(&w);
        assert_eq!(recs.len(), 1, "{tag}: {recs:?}");
        assert_eq!(recs[0].outcome.result, "permit", "{tag}");
        assert_eq!(recs[0].subject.task_id, Some(id.to_string()), "{tag}");
    }
}

/// `TOOLS_771` with `sentinel-771-open` granting `cargo build *` through `maknae-proxy`.
fn proxied_tools() -> String {
    let open = common::TOOLS_771.find("  sentinel-771-open:\n").unwrap();
    let (head, tail) = common::TOOLS_771.split_at(open);
    let tail = tail
        .replacen(
            "network: none",
            "network: { via: maknae-proxy, sites: [sentinel-874.example] }",
            1,
        )
        .replacen(
            "cargo: { open: true, timeout: 1m }",
            "cargo: { subcommands: [\"build *\"], timeout: 1m }",
            1,
        );
    assert_ne!(tail, common::TOOLS_771[open..]);
    format!("{head}{tail}")
}

/// `TOOLS_771` with `sentinel-771-open` released status only.
fn status_only_tools() -> String {
    let open = common::TOOLS_771.find("  sentinel-771-open:\n").unwrap();
    let (head, tail) = common::TOOLS_771.split_at(open);
    let tail = tail.replacen(
        "output_to_model: redacted",
        "output_to_model: status_only",
        1,
    );
    assert_ne!(tail, common::TOOLS_771[open..]);
    format!("{head}{tail}")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_status_only_entrys_output_never_reaches_agentd_and_a_redacted_ones_does() {
    let _one = ONE_DAEMON.lock().await;
    let status_only = status_only_tools();
    for (tag, tools, relayed) in [
        ("tool874-status-only", status_only.as_str(), false),
        ("tool874-redacted", common::TOOLS_771, true),
    ] {
        let w = tool_world_over(
            tag,
            printing(b"sentinel-874-withheld-stdout"),
            maknae_config::RuntimeMode::Rootful,
            tools,
        );
        let id = w.submit("sentinel-874-release-prompt").await;
        let model = Model::script(vec![
            cargo_call("c1", &["build", "x"]),
            answer("sentinel-874-answer"),
        ]);
        let d = start(&w, &model);
        d.until("the report", |d| d.ended(&id)).await;
        d.stop().await;
        assert_eq!(ordered(&w).len(), 1, "{tag}");
        let heard = w.tap.received();
        let needle = b"sentinel-874-withheld-stdout";
        assert_eq!(
            heard.windows(needle.len()).any(|w| w == needle),
            relayed,
            "{tag}"
        );
        let results = tool_results(&model.prompts()[1]);
        assert_eq!(
            results[0].contains("sentinel-874-withheld-stdout"),
            relayed,
            "{tag}: {results:?}"
        );
    }
}

/// The forms an identity could take on the wire: its hex either case, and its bytes.
fn encodings(hex: &str) -> Vec<Vec<u8>> {
    let raw: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    vec![
        hex.as_bytes().to_vec(),
        hex.to_ascii_uppercase().into_bytes(),
        raw,
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn an_order_names_the_uid_agent_task_and_run_it_is_for() {
    let _one = ONE_DAEMON.lock().await;
    let w = tool_world("task875-scope", runner::Script::default());
    // The launching task is the second to start, so its run and the store's start count differ.
    let earlier = w.submit("sentinel-875-earlier-prompt").await;
    let id = w.submit("sentinel-875-scope-prompt").await;
    let model = Model::script(vec![
        answer("sentinel-875-earlier-answer"),
        cargo_call("c1", &["build", "x"]),
        answer("sentinel-875-answer"),
    ]);
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    d.stop().await;
    let [order] = ordered(&w).try_into().unwrap();
    let since = order.scope.since;
    let hobis = |task| WorkScope {
        uid: HOBI_UID,
        agent: Some("hobi".into()),
        task: Some(TaskRun { task, run: 1 }),
        since,
    };
    assert_eq!(order.scope, hobis(id));
    assert_eq!(model.scopes(), [hobis(earlier), hobis(id), hobis(id)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn agentd_never_receives_a_pull_or_proxy_identity() {
    let _one = ONE_DAEMON.lock().await;
    let w = tool_world_over(
        "tool874-identity",
        printing(b"sentinel-874-printed"),
        maknae_config::RuntimeMode::Rootful,
        &proxied_tools(),
    );
    let id = w.submit("sentinel-874-identity-prompt").await;
    let model = Model::script(vec![
        cargo_call("c1", &["build", "x"]),
        answer("sentinel-874-answer"),
    ]);
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    d.stop().await;
    let [order] = ordered(&w).try_into().unwrap();
    let pull = order.pull.expect("the runner holds a pull identity");
    let proxy = order.proxy.expect("the runner holds a proxy identity");
    let heard = w.tap.received();
    let carried: Vec<_> = [pull, proxy]
        .into_iter()
        .flat_map(|identity| encodings(identity.as_str()))
        .filter(|form| heard.windows(form.len()).any(|w| w == form.as_slice()))
        .collect();
    assert!(carried.is_empty(), "agentd heard {carried:?}");
    assert!(!heard.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agents_ungranted_call_reads_unavailable_and_is_recorded() {
    let _one = ONE_DAEMON.lock().await;
    let w = tool_world("tool771-ungranted", runner::Script::default());
    let id = w.submit("sentinel-771-ungranted-prompt").await;
    let model = Model::script(vec![
        cargo_call("c1", &["test"]),
        answer("sentinel-771-answer"),
    ]);
    let d = start(&w, &model);
    d.until("the report", |d| d.ended(&id)).await;
    d.stop().await;
    let results = tool_results(&model.prompts()[1]);
    assert_eq!(results.len(), 1, "{results:?}");
    assert!(
        results[0].starts_with("unavailable — do not retry"),
        "{results:?}"
    );
    assert!(ordered(&w).is_empty());
    let recs = tool_invokes(&w);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        (
            recs[0].outcome.result.as_str(),
            recs[0].outcome.reason.as_str()
        ),
        ("deny", "role user: no capability entry for tool.invoke")
    );
}

/// hobi's task, its launch running on the runner, with the poller's first poll made.
async fn launched_and_polled(
    w: &World,
    prompt: &str,
) -> (TaskId, maknae_proto::InvocationId, Daemon) {
    let id = w.submit(prompt).await;
    let model = Model::script(vec![
        cargo_call("c1", &["build", "x"]),
        answer("sentinel-771-answer"),
        answer("sentinel-771-answer"),
    ]);
    let d = start(w, &model);
    let invocation = until_running(w, 1).await;
    d.poller.until_polls(1).await;
    (id, invocation, d)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stop_mid_launch_stops_the_launched_work() {
    let _one = ONE_DAEMON.lock().await;
    let (_release, script) = held(b"");
    let w = tool_world("tool771-stop", script);
    let (id, invocation, d) = launched_and_polled(&w, "sentinel-771-stop-prompt").await;
    assert_eq!(
        ordered(&w)[0].obligation.params.get("task"),
        Some(&maknae_proto::WireAttr::Str(id.to_string()))
    );
    let asked = std::time::Instant::now();
    let stopped = w
        .ask(Verb::TaskStop {
            task: maknae_proto::TaskRef::from_id(&id),
        })
        .await;
    assert!(
        matches!(stopped, RespResult::Ok(Payload::TaskAcknowledged(_))),
        "{stopped:?}"
    );
    d.until("the stop ends the task", |d| !d.endings().is_empty())
        .await;
    assert!(rung(&w, asked), "{:?}", asked.elapsed());
    ended_once(&w, &d, &id, &stop_race_endings(false, true));
    until_cut(&w, invocation).await;
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contained_task_released_and_reclaimed_launches_on_a_fresh_obligation() {
    let _one = ONE_DAEMON.lock().await;
    let (_release, script) = held(b"");
    let w = tool_world("tool771-contained", script);
    let id = w.submit("sentinel-771-contained-prompt").await;
    let model = Model::script(vec![
        cargo_call("c1", &["build", "x"]),
        cargo_call("c2", &["build", "y"]),
        answer("sentinel-771-answer"),
    ]);
    let d = start(&w, &model);
    let first = until_running(&w, 1).await;
    d.poller.until_polls(1).await;
    let bindings = maknae_authz_basic::PolicyPaths::in_dir(&w.root).bindings;
    let bound = std::fs::read_to_string(&bindings).unwrap();
    common::write_0640(
        &bindings,
        &format!("{bound}  adversary: [{{uid: {HOBI_UID}}}]\n"),
    );
    w.reload();
    d.until("the containment ends the task", |d| !d.endings().is_empty())
        .await;
    assert!(
        matches!(
            d.endings()[..],
            [(Some(t), Ending::Cut(ResourceKind::Agent | ResourceKind::Task))] if t == id
        ),
        "{:?}",
        d.endings()
    );
    until_cut(&w, first).await;
    common::write_0640(&bindings, &bound);
    w.reload();
    w.store()
        .release(&id, &maknae_kernel::SnapshotEnrollment(Arc::clone(&w.pdp)))
        .unwrap();
    until_running(&w, 2).await;
    let launches: Vec<_> = ordered(&w).into_iter().map(|o| o.obligation).collect();
    let task = maknae_proto::WireAttr::Str(id.to_string());
    assert!(launches.iter().all(|l| l.params.get("task") == Some(&task)));
    let issued = |l: &maknae_proto::WireObligation| match l.params.get("issued") {
        Some(maknae_proto::WireAttr::Int(n)) => *n,
        other => panic!("issued {other:?}"),
    };
    assert!(issued(&launches[1]) > issued(&launches[0]));
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_agentd_stops_its_work() {
    let _one = ONE_DAEMON.lock().await;
    let (_release, script) = held(b"");
    let w = tool_world("tool771-dropped", script);
    let (_id, invocation, d) = launched_and_polled(&w, "sentinel-771-dropped-prompt").await;
    d.poller.running.abort();
    d.running.abort();
    assert!(d.running.await.unwrap_err().is_cancelled());
    until_stopped(&w, invocation).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shutdown_mid_launch_stops_the_work_and_ends_promptly() {
    let _one = ONE_DAEMON.lock().await;
    let (_release, script) = held(b"");
    let w = tool_world("tool771-shutdown", script);
    let (_id, invocation, d) = launched_and_polled(&w, "sentinel-771-shutdown-prompt").await;
    d.poller.running.abort();
    d.shutdown.shut_down();
    tokio::time::timeout(Duration::from_secs(2), d.running)
        .await
        .expect("the daemon ends within 2 s")
        .unwrap();
    until_stopped(&w, invocation).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_front_end_reattaches_after_a_kernel_restart() {
    let _one = ONE_DAEMON.lock().await;
    let (release, script) = held(b"sentinel-874-reattached");
    let w = tool_world("tool874-reattach", script);
    let id = w.submit("sentinel-874-reattach-prompt").await;
    let model = Model::script(vec![
        cargo_call("c1", &["build", "x"]),
        answer("sentinel-874-answer"),
    ]);
    let d = start(&w, &model);
    let invocation = until_running(&w, 1).await;
    w.kernel.lock().unwrap().crash();
    runner_of(&w)
        .until(|s| s.ups.contains(&runner::Up::Closed(invocation)))
        .await;
    runner_of(&w)
        .until(|s| s.reattaches.contains(&invocation))
        .await;
    release.send_replace(true);
    d.until("the report", |d| d.ended(&id)).await;
    let endings = d.endings();
    d.stop().await;
    assert_eq!(endings, vec![(Some(id), Ending::Answered)]);
    let results = tool_results(&model.prompts()[1]);
    assert_eq!(results.len(), 1, "{results:?}");
    assert!(
        results[0].starts_with("exit status 0\n") && results[0].contains("sentinel-874-reattached"),
        "{results:?}"
    );
    assert_eq!(ordered(&w).len(), 1);
    assert_eq!(runner_of(&w).seen(|s| s.reattaches.clone()), [invocation]);
}

fn hobi_component() -> maknae_kernel::desired::Component {
    maknae_kernel::desired::Component::Agent {
        agent: maknae_config::AgentId::parse("hobi").unwrap(),
        uid: HOBI_UID,
    }
}

/// Puts a stop of everything in force, or lifts it, on every component the kernel holds.
fn site(w: &World, on: bool) {
    let desired = w.agents().desired;
    desired.inject_site(on);
    desired.publish(&maknae_kernel::StopFacts::default(), Vec::new());
}

/// The control block of each state poll recorded after `from`: generation and what it claimed.
fn polled_after(w: &World, from: usize) -> Vec<(u64, Option<u64>)> {
    after(w, from)
        .into_iter()
        .filter(|r| r.action == "agent.control")
        .filter_map(|r| r.control.map(|c| (c.generation, c.applied)))
        .collect()
}

/// The agent's driver goes on ticking for a while and, with a stop of everything applied,
/// asks for no task.
async fn claims_nothing(w: &World, d: &Daemon, model: &Arc<Model>, from: usize) {
    let idle = d.ticks.slept().len() + 50;
    d.until("the driver waits without claiming", |d| {
        d.ticks.slept().len() >= idle
    })
    .await;
    let claims: Vec<_> = after(w, from)
        .into_iter()
        .filter(|r| r.action == "session.task")
        .map(|r| (r.outcome.result, r.outcome.reason))
        .collect();
    assert!(claims.is_empty(), "{claims:?}");
    assert!(model.prompts().is_empty());
    assert_eq!(violations(w), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_passed_ahead_that_returns_at_the_generation_it_holds_takes_its_state() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("state-returns", HOBI_POLICY);
    let model = Model::script(vec![answer("sentinel-875-never-asked")]);
    let d = start(&w, &model);
    d.poller.until_polls(1).await;
    for on in [true, false] {
        site(&w, on);
        d.poller.poll_once().await;
    }
    d.until("the first kernel's second generation is applied", |d| {
        d.stops.ack().applied == maknae_proto::desired::Applied::Through(2)
    })
    .await;
    crash_out_of_reach(&w);
    w.kernel.lock().unwrap().control_down = false;
    d.poller.step();
    d.until("the agent is passed ahead by the restarted kernel", |d| {
        let ack = d.stops.ack();
        ack.epoch == 2 && ack.applied == maknae_proto::desired::Applied::Through(3)
    })
    .await;
    let kernel = w.agents().desired;
    let sessions = w.tap.opened(ChannelPlane::Control);
    kernel.reconcile(std::collections::BTreeSet::new());
    d.poller.step();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !w.snapshot().iter().any(|r| {
        r.outcome.reason == format!("state poll: agent hobi on uid {HOBI_UID} is not held")
    }) {
        assert!(
            std::time::Instant::now() < deadline,
            "the unheld poll was never refused"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    kernel.reconcile([maknae_kernel::desired::Component::Egress].into());
    kernel.inject_site(true);
    kernel.publish(&maknae_kernel::StopFacts::default(), Vec::new());
    let from = w.snapshot().len();
    kernel.reconcile([hobi_component()].into());
    let returned = kernel.agent(&maknae_config::AgentId::parse("hobi").unwrap(), HOBI_UID);
    let returned = returned.unwrap();
    assert_eq!(
        (returned.generation, returned.stopped.clone()),
        (3, vec![maknae_proto::desired::AgentResource::Site]),
        "the returning state lands on the generation the agent holds"
    );
    w.submit("sentinel-875-after-the-return").await;
    let submitted = w.snapshot().len();
    d.until("the agent reconnects and polls", |_| {
        w.tap.opened(ChannelPlane::Control) > sessions && !polled_after(&w, from).is_empty()
    })
    .await;
    assert_eq!(
        polled_after(&w, from)[0],
        (3, None),
        "the new session's first poll claims nothing applied"
    );
    claims_nothing(&w, &d, &model, submitted).await;
    d.until("the returned state is applied", |d| {
        d.stops.ack().applied == maknae_proto::desired::Applied::Through(3)
    })
    .await;
    w.kernel.lock().unwrap().down = 0;
    d.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ordinary_reconnect_keeps_the_stop_in_force_claims_nothing_and_applies_it_again() {
    let _one = ONE_DAEMON.lock().await;
    let w = world("state-reconnect", HOBI_POLICY);
    let model = Model::script(vec![answer("sentinel-875-never-asked")]);
    let d = start(&w, &model);
    d.poller.until_polls(1).await;
    site(&w, true);
    d.poller.poll_once().await;
    let g = w
        .agents()
        .desired
        .agent(&maknae_config::AgentId::parse("hobi").unwrap(), HOBI_UID)
        .unwrap()
        .generation;
    d.until("the stop of everything is applied", |d| {
        d.stops.ack().applied == maknae_proto::desired::Applied::Through(g)
    })
    .await;
    w.submit("sentinel-875-while-stopped").await;
    let from = w.snapshot().len();
    let sessions = w.tap.opened(ChannelPlane::Control);
    for served in w.kernel.lock().unwrap().served.drain(..) {
        served.abort();
    }
    d.poller.step();
    d.until("the agent reconnects and polls", |_| {
        w.tap.opened(ChannelPlane::Control) > sessions
            && polled_after(&w, from).iter().any(|(_, a)| a.is_none())
    })
    .await;
    assert!(
        polled_after(&w, from).contains(&(g, None)),
        "the new session's first poll claims nothing applied: {:?}",
        polled_after(&w, from)
    );
    claims_nothing(&w, &d, &model, from).await;
    d.until("the stop is applied again", |d| {
        d.stops.ack().applied == maknae_proto::desired::Applied::Through(g)
    })
    .await;
    d.stop().await;
}
