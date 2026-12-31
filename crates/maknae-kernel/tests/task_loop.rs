//! #628: submitting, the tasker verbs, and the agent's claim and report, driven through
//! the real `handle()`, the real composed PDP, and a store with a manual clock.
#![allow(clippy::disallowed_methods)]
mod common;
mod runner;
use common::Records;
use maknae_io::Zeroizing;
use maknae_kernel::{
    AgentAdmission, Claimed, Due, DueFor, FixedEnrollment, ManualClock, MemTaskBlobs, RootTasker,
    TaskRefusal, TaskStore, CLAIM_LEASE, REPORT_HOLD,
};
use maknae_proto::{
    Payload, ProtoErrCode, RespResult, Response, SecretText, TaskClose, TaskCursor, TaskId,
    TaskRef, TaskState, TaskSubmission, Tasker, Verb,
};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const HOBI_UID: u32 = 12_101;
const SUGA_UID: u32 = 12_102;
const JIN_UID: u32 = 12_103;
const OTHER: u32 = 31_337;
const T0: i64 = 1_800_000_000;

/// Every test is the same euid, so they share its store slots; a test that stalls the
/// store takes them all.
static STORE: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

struct World {
    root: common::DirGuard,
    pdp: Arc<maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>>,
    agents: AgentAdmission,
    clock: Arc<ManualClock>,
    blobs: MemTaskBlobs,
    board_blobs: MemTaskBlobs,
    me: u32,
    user: String,
    cfg: maknae_config::TransportConfig,
    forges: maknae_config::ForgeSet,
    control: maknae_kernel::desired::MemControl,
    directory: Arc<Directory>,
}

/// The uid of `nobody`, whom every test world binds to `user`.
fn another() -> u32 {
    nix::unistd::User::from_name("nobody")
        .expect("NSS")
        .expect("the host has a nobody account")
        .uid
        .as_raw()
}

fn request_body(verb: Verb, task: Option<TaskId>) -> Vec<u8> {
    maknae_proto::encode_request(&maknae_proto::Request {
        task,
        protocol_version: maknae_proto::PROTOCOL_VERSION,
        verb,
    })
    .unwrap()
}

fn secret(s: &str) -> SecretText {
    SecretText::from(Zeroizing::new(s.into()))
}

const LEAF: u8 = 1;

/// Signs nothing; its current leaf is the one every test task carries.
struct FixedSigner;

impl maknae_kernel::TaskSigner for FixedSigner {
    fn sign(
        &self,
        task: maknae_proto::TaskObject,
    ) -> Result<maknae_proto::SignedTask, TaskRefusal> {
        Ok(maknae_proto::SignedTask {
            task,
            signature: maknae_proto::TaskSignature {
                alg: "test".into(),
                leaf: maknae_proto::Bytes::new(vec![LEAF].into()),
                chain: Vec::new(),
                sig: maknae_proto::Bytes::new(vec![2].into()),
            },
        })
    }
    fn sign_addendum(
        &self,
        _addendum: maknae_proto::TaskAddendum,
    ) -> Result<maknae_proto::SignedAddendum, TaskRefusal> {
        Err(TaskRefusal::Unsigned)
    }
    fn current_leaf(&self) -> Option<[u8; 48]> {
        Some(maknae_crypto::sha384(&[LEAF]))
    }
}

struct AgentFacts {
    user: String,
    dir: PathBuf,
    directory: Arc<Directory>,
}

/// What the directory answers for each uid, `Present` unless told otherwise, and each uid
/// it was asked for.
#[derive(Default)]
struct Directory {
    answers: std::sync::Mutex<std::collections::BTreeMap<u32, maknae_io::account::Presence>>,
    asked: std::sync::Mutex<Vec<u32>>,
}

impl Directory {
    fn answer(&self, uid: u32, presence: maknae_io::account::Presence) {
        self.answers.lock().unwrap().insert(uid, presence);
    }

    fn asked(&self) -> Vec<u32> {
        self.asked.lock().unwrap().clone()
    }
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

    fn root_presence(&self, uid: u32) -> maknae_io::account::Presence {
        self.directory.asked.lock().unwrap().push(uid);
        let answers = self.directory.answers.lock().unwrap();
        answers
            .get(&uid)
            .cloned()
            .unwrap_or(maknae_io::account::Presence::Present)
    }
}

const PLAIN: &str = "schema_version: 1\npermissions:\n  allow: []\n  deny: []\n";
const GRANTED: &str = "schema_version: 1\nactions:\n  allow: [\"session.task\"]\n";
const UNGRANTED: &str = "schema_version: 1\nactions:\n  allow: [\"fs.read\"]\n";
const DENIED: &str =
    "schema_version: 1\nactions:\n  allow: [\"session.task\"]\n  deny: [\"session.task\"]\n";
const TASKED_BY_HOBI: &str = "schema_version: 1\ntaskers: [\"agent:hobi\"]\n";

fn world(tag: &str, role: &str, grant: bool) -> World {
    world_with(tag, role, grant, PLAIN, PLAIN)
}

fn world_with(tag: &str, role: &str, grant: bool, hobi: &str, suga: &str) -> World {
    let roles = match (grant, role) {
        (false, _) => String::new(),
        (true, "user") => "roles:\n  user:\n    allow: [\"session.task\"]\n".to_string(),
        (true, _) => format!(
            "roles:\n  {role}:\n    allow: [\"session.task\"]\n  user:\n    allow: [\"session.task\"]\n"
        ),
    };
    world_in(tag, role, &roles, hobi, suga)
}

fn world_in(tag: &str, role: &str, roles: &str, hobi: &str, suga: &str) -> World {
    world_of(
        tag,
        role,
        roles,
        &[("hobi", HOBI_UID, hobi), ("suga", SUGA_UID, suga)],
    )
}

fn uid_of(agent: &str) -> u32 {
    match agent {
        "hobi" => HOBI_UID,
        "jin" => JIN_UID,
        _ => SUGA_UID,
    }
}

fn world_of(tag: &str, role: &str, roles: &str, agents: &[(&str, u32, &str)]) -> World {
    world_under(&std::env::temp_dir(), tag, role, roles, agents)
}

fn world_under(
    base: &std::path::Path,
    tag: &str,
    role: &str,
    roles: &str,
    agents: &[(&str, u32, &str)],
) -> World {
    let dir = base.join(format!("task628_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let root = common::DirGuard(dir.canonicalize().unwrap());
    let paths = maknae_authz_basic::PolicyPaths::in_dir(&root);
    common::write_0640(
        &paths.authz,
        &format!("schema_version: 1\npermissions:\n  allow: []\n  deny: []\n{roles}"),
    );
    common::write_0640(&paths.sensitive, common::EMPTY_SENSITIVE);
    let user = common::euid_name();
    common::write_0640(
        &paths.bindings,
        &match role {
            "user" => {
                format!("schema_version: 1\nbindings:\n  user: [\"{user}\", \"nobody\"]\n")
            }
            _ => format!(
                "schema_version: 1\nbindings:\n  {role}: [\"{user}\"]\n  user: [\"nobody\"]\n"
            ),
        },
    );
    let agents_dir = root.join(maknae_config::AGENTS_DIR);
    std::fs::create_dir_all(&agents_dir).unwrap();
    std::fs::set_permissions(&agents_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    for &(id, uid, policy) in agents {
        let d = agents_dir.join(id);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o750)).unwrap();
        common::write_0640(
            &d.join(maknae_config::ENROLLMENT_FILE),
            &format!("agent_id: {id}\naccount: {id}-svc\nuid: {uid}\nrole: user\n"),
        );
        common::write_0640(&d.join(maknae_config::POLICY_FILE), policy);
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
    let pdp = Arc::new(maknae_kernel::Composition::new(
        basic,
        maknae_kernel::CeilingAuthorizer::new(maknae_config::Ceiling::baseline_for(us), us),
    ));
    let clock = Arc::new(ManualClock::at(T0));
    let blobs = MemTaskBlobs::default();
    let control = maknae_kernel::desired::MemControl::default();
    let desired =
        maknae_kernel::desired::Desired::over(&control, 1).expect("an empty control store");
    let tasks = Arc::new(
        TaskStore::open(Box::new(blobs.clone()), clock.clone())
            .expect("an empty store")
            .with_cut_log(Arc::clone(&desired) as Arc<dyn maknae_kernel::CutLog>),
    );
    maknae_kernel::desired::follow_once(
        &desired,
        &tasks,
        Arc::new(maknae_kernel::SnapshotEnrollment(Arc::clone(&pdp))),
    );
    let board_blobs = MemTaskBlobs::default();
    let board = maknae_kernel::BoardStore::open(Box::new(board_blobs.clone()), clock.clone())
        .expect("an empty board");
    let agents = AgentAdmission {
        view: Arc::new(maknae_kernel::SnapshotEnrollment(Arc::clone(&pdp))),
        tasks,
        signer: Arc::new(FixedSigner),
        banner: Default::default(),
        reach: maknae_kernel::no_reach("no egress socket in this test"),
        board: Arc::new(board),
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
    let mut cfg = maknae_config::transport_from_section(None).unwrap();
    cfg.prompt_max_bytes = maknae_config::PROMPT_MAX_BYTES_FLOOR;
    World {
        root,
        pdp,
        agents,
        clock,
        blobs,
        board_blobs,
        me,
        user,
        cfg,
        forges: maknae_config::ForgeSet::empty(),
        control,
        directory: Arc::default(),
    }
}

struct Wiring {
    live: Arc<maknae_kernel::LiveConfig>,
    egress: Arc<dyn maknae_kernel::Egress>,
    conversations: Arc<dyn maknae_kernel::ConversationStore>,
}

impl World {
    fn store(&self) -> &TaskStore {
        &self.agents.tasks
    }

    async fn raw(&self, verb: Verb, records: &Arc<Records>) -> Vec<u8> {
        let _shared = STORE.read().await;
        self.raw_alone(verb, records).await
    }

    async fn raw_alone(&self, verb: Verb, records: &Arc<Records>) -> Vec<u8> {
        let (session, gate) = self.person_session();
        self.serve(session, gate, verb, None, records, None).await
    }

    async fn raw_body(&self, body: Vec<u8>, records: &Arc<Records>) -> Vec<u8> {
        let _shared = STORE.read().await;
        let (session, gate) = self.person_session();
        self.serve_as(
            Arc::clone(&self.pdp),
            session,
            gate,
            body,
            records,
            None,
            self.wiring(),
        )
        .await
    }

    fn person_session(&self) -> (maknae_kernel::SessionRecord, Arc<maknae_kernel::FactsGate>) {
        let session = maknae_kernel::SessionRecord::for_test(self.me, Some(self.user.clone()))
            .with_session_id(628);
        let gate = maknae_kernel::FactsGate::allow_as(
            Some(self.user.clone()),
            Some(PathBuf::from(&*self.root)),
        );
        (session, gate)
    }

    /// One request on the agent channel as `agent`, citing `task`.
    async fn agent_raw(
        &self,
        agent: &str,
        verb: Verb,
        task: Option<TaskId>,
        records: &Arc<Records>,
    ) -> Vec<u8> {
        self.agent_raw_delegating(agent, verb, task, records, None)
            .await
    }

    async fn agent_raw_delegating(
        &self,
        agent: &str,
        verb: Verb,
        task: Option<TaskId>,
        records: &Arc<Records>,
        dir: Option<&std::path::Path>,
    ) -> Vec<u8> {
        let _shared = STORE.read().await;
        let (session, gate) = self.agent_session(agent);
        self.serve(session, gate, verb, task, records, dir).await
    }

    fn agent_session(
        &self,
        agent: &str,
    ) -> (maknae_kernel::SessionRecord, Arc<maknae_kernel::FactsGate>) {
        let uid = uid_of(agent);
        let mut session = maknae_kernel::SessionRecord::for_test(uid, Some(format!("{agent}-svc")))
            .with_session_id(629);
        session.admission = maknae_kernel::Admission::EnrolledAgent;
        session.channel = maknae_kernel::SessionChannel::Agent {
            agent: maknae_config::AgentId::parse(agent).unwrap(),
            leaf_expires: std::time::Instant::now() + Duration::from_secs(3600),
            serial: Vec::new(),
        };
        let gate = maknae_kernel::FactsGate::for_test(
            Arc::new(AgentFacts {
                user: format!("{agent}-svc"),
                dir: PathBuf::from(&*self.root),
                directory: Arc::clone(&self.directory),
            }),
            Duration::from_secs(5),
        );
        (session, gate)
    }

    /// One request on the agent channel as `agent`, decided by `authorizer`.
    async fn agent_as<P>(
        &self,
        authorizer: &Arc<P>,
        agent: &str,
        verb: Verb,
        task: Option<TaskId>,
        records: &Arc<Records>,
    ) -> Option<RespResult>
    where
        P: maknae_security::Authorizer
            + maknae_kernel::SensitiveNow
            + maknae_kernel::CatalogNow
            + Send
            + Sync
            + 'static,
    {
        let _shared = STORE.read().await;
        let (session, gate) = self.agent_session(agent);
        let raw = self
            .serve_as(
                Arc::clone(authorizer),
                session,
                gate,
                request_body(verb, task),
                records,
                None,
                Wiring {
                    live: Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
                    egress: maknae_kernel::unavailable_egress(),
                    conversations: common::conversations(),
                },
            )
            .await;
        let mut cursor = &raw[..];
        let frame = common::read_answer(&mut cursor, 1 << 20).await.ok()?;
        Some(maknae_proto::decode_response(&frame).unwrap().result)
    }

    /// One request on the agent channel whose reply is never read: the pipe holds one byte
    /// and the write bound is 300 ms.
    async fn serve_unread<P>(
        &self,
        authorizer: &Arc<P>,
        agent: &str,
        verb: Verb,
        task: Option<TaskId>,
        records: &Arc<Records>,
    ) where
        P: maknae_security::Authorizer
            + maknae_kernel::SensitiveNow
            + maknae_kernel::CatalogNow
            + Send
            + Sync
            + 'static,
    {
        let _shared = STORE.read().await;
        let (session, gate) = self.agent_session(agent);
        let (mut client, server) = tokio::io::duplex(1);
        let mut cfg = self.cfg.clone();
        cfg.read_timeout_ms = 300;
        let body = maknae_proto::encode_request(&maknae_proto::Request {
            task,
            protocol_version: maknae_proto::PROTOCOL_VERSION,
            verb,
        })
        .unwrap();
        let writer = tokio::spawn(async move {
            let _ = common::write_frame(&mut client, &body).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(client);
        });
        let served = maknae_kernel::handle_with_attempt_caps(
            server,
            Some("spiffe://d/plane/cli".into()),
            Arc::new(session),
            gate,
            Arc::clone(records),
            cfg,
            serde_json::json!({}),
            Arc::clone(authorizer),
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
            self.agents.clone(),
        );
        tokio::time::timeout(Duration::from_secs(4), served)
            .await
            .expect("the handler returns within the write bound");
        writer.abort();
    }

    async fn agent_with(
        &self,
        agent: &str,
        verb: Verb,
        task: Option<TaskId>,
        records: &Arc<Records>,
    ) -> Option<RespResult> {
        let raw = self.agent_raw(agent, verb, task, records).await;
        let mut cursor = &raw[..];
        let frame = common::read_answer(&mut cursor, 1 << 20).await.ok()?;
        Some(maknae_proto::decode_response(&frame).unwrap().result)
    }

    async fn agent(&self, agent: &str, verb: Verb, task: Option<TaskId>) -> RespResult {
        let records = Records::new(0);
        self.agent_with(agent, verb, task, &records)
            .await
            .unwrap_or_else(|| panic!("no answer: {:?}", reasons(&records)))
    }

    /// `agent` claims; the delivered task and its partition, or `None` when idle.
    async fn claim(&self, agent: &str) -> Option<(maknae_proto::SignedTask, String)> {
        match self.agent(agent, CLAIM, None).await {
            RespResult::Ok(Payload::TaskDelivered(d)) => {
                let signed: maknae_proto::SignedTask =
                    ciborium::from_reader(d.signed.0.as_slice()).expect("a signed task");
                Some((signed, d.partition))
            }
            RespResult::Ok(Payload::TaskIdle) => None,
            other => panic!("claim: {other:?}"),
        }
    }

    async fn claimed(&self, agent: &str) -> TaskId {
        self.claim(agent).await.expect("a task").0.task.task_id
    }

    async fn beat(&self, agent: &str, seen: u32) -> RespResult {
        self.agent(
            agent,
            Verb::TaskClaim {
                seen_follow_ups: Some(seen),
            },
            None,
        )
        .await
    }

    /// Whether a request citing `task` was refused for citing a task that is not working.
    async fn cannot_cite(&self, agent: &str, verb: Verb, task: TaskId) -> bool {
        let records = Records::new(0);
        let got = self.agent_with(agent, verb, Some(task), &records).await;
        let cause = format!("task-not-working:{task}");
        got.is_none_or(|r| unauthorized(&r))
            && records
                .snapshot()
                .iter()
                .any(|r| r.outcome.result == "deny" && r.outcome.reason.contains(&cause))
    }

    async fn agent_reports(&self, agent: &str, id: &TaskId, text: &str) -> RespResult {
        self.agent(
            agent,
            Verb::TaskReport {
                text: secret(text),
                seen_follow_ups: None,
            },
            Some(*id),
        )
        .await
    }

    /// The same disk and clock under a store opened afresh, as after a restart.
    fn restarted(&self) -> World {
        let tasks = Arc::new(
            TaskStore::open(Box::new(self.blobs.clone()), self.clock.clone()).expect("reopens"),
        );
        World {
            root: common::DirGuard(self.root.0.clone()),
            pdp: Arc::clone(&self.pdp),
            agents: AgentAdmission {
                view: self.agents.view.clone(),
                tasks,
                signer: self.agents.signer.clone(),
                banner: self.agents.banner.clone(),
                reach: self.agents.reach.clone(),
                board: Arc::new(
                    maknae_kernel::BoardStore::open(
                        Box::new(self.board_blobs.clone()),
                        self.clock.clone(),
                    )
                    .expect("the board reopens"),
                ),
                switches: self.agents.switches.clone(),
                count_breaker: Default::default(),
                control: Default::default(),
                homes: Default::default(),
                mutations: Default::default(),
                proxies: Arc::new(maknae_kernel::ProxyIdentities::new(64, 64)),
                web: None,
                pulls: maknae_kernel::AgentAdmission::none().pulls,
                launches: std::sync::Arc::default(),
                launching: Default::default(),
                desired: maknae_kernel::AgentAdmission::none().desired,
                crl: maknae_vault::Crl::none(),
                liveness: Default::default(),
                external: Default::default(),
                internal: Default::default(),
            },
            clock: self.clock.clone(),
            blobs: self.blobs.clone(),
            board_blobs: self.board_blobs.clone(),
            me: self.me,
            user: self.user.clone(),
            cfg: self.cfg.clone(),
            forges: self.forges.clone(),
            control: maknae_kernel::desired::MemControl::default(),
            directory: Arc::clone(&self.directory),
        }
    }

    async fn serve<E: maknae_audit_append::AuditEmit + Send + Sync + 'static>(
        &self,
        session: maknae_kernel::SessionRecord,
        gate: Arc<maknae_kernel::FactsGate>,
        verb: Verb,
        task: Option<TaskId>,
        records: &Arc<E>,
        dir: Option<&std::path::Path>,
    ) -> Vec<u8> {
        self.serve_wired(session, gate, verb, task, records, dir, self.wiring())
            .await
    }

    fn wiring(&self) -> Wiring {
        Wiring {
            live: Arc::new(maknae_kernel::LiveConfig::with_forges_for_test(
                Default::default(),
                None,
                self.forges.clone(),
            )),
            egress: maknae_kernel::unavailable_egress(),
            conversations: common::conversations(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_wired<E: maknae_audit_append::AuditEmit + Send + Sync + 'static>(
        &self,
        session: maknae_kernel::SessionRecord,
        gate: Arc<maknae_kernel::FactsGate>,
        verb: Verb,
        task: Option<TaskId>,
        records: &Arc<E>,
        dir: Option<&std::path::Path>,
        wiring: Wiring,
    ) -> Vec<u8> {
        self.serve_as(
            Arc::clone(&self.pdp),
            session,
            gate,
            request_body(verb, task),
            records,
            dir,
            wiring,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_as<P, E>(
        &self,
        authorizer: Arc<P>,
        session: maknae_kernel::SessionRecord,
        gate: Arc<maknae_kernel::FactsGate>,
        body: Vec<u8>,
        records: &Arc<E>,
        dir: Option<&std::path::Path>,
        wiring: Wiring,
    ) -> Vec<u8>
    where
        P: maknae_security::Authorizer
            + maknae_kernel::SensitiveNow
            + maknae_kernel::CatalogNow
            + Send
            + Sync
            + 'static,
        E: maknae_audit_append::AuditEmit + Send + Sync + 'static,
    {
        use tokio::io::AsyncReadExt;
        let delegated = maknae_io::DelegatedFds::new(4);
        if let Some(dir) = dir {
            delegated.push(std::fs::File::open(dir).unwrap().into());
        }
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let served = maknae_kernel::handle_with_attempt_caps(
            server,
            Some("spiffe://d/plane/cli".into()),
            Arc::new(session),
            gate,
            Arc::clone(records),
            self.cfg.clone(),
            serde_json::json!({}),
            authorizer,
            wiring.live,
            Arc::new("basic+ceiling".into()),
            Arc::new("US".into()),
            Arc::new("ml-dsa-87".to_string()),
            Arc::new(None),
            wiring.egress,
            Duration::from_secs(2),
            delegated,
            common::no_baseline(),
            maknae_kernel::AttemptCaps::default(),
            wiring.conversations,
            self.agents.clone(),
        );
        let serving = tokio::spawn(served);
        common::write_frame(&mut client, &body).await.unwrap();
        let request = maknae_proto::decode_request(&body).ok();
        if matches!(request.map(|r| r.verb), Some(Verb::ToolRun { .. })) {
            use tokio::io::AsyncWriteExt;
            client.write_all(&run_trailer().await).await.unwrap();
        }
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut received))
            .await
            .expect("the daemon closes within 5s")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .unwrap()
            .unwrap();
        received
    }

    async fn ask_with(&self, verb: Verb, records: &Arc<Records>) -> RespResult {
        let raw = self.raw(verb, records).await;
        let mut cursor = &raw[..];
        let frame = common::read_answer(&mut cursor, 1 << 20)
            .await
            .expect("one frame");
        let resp: Response = maknae_proto::decode_response(&frame).unwrap();
        resp.result
    }

    async fn ask(&self, verb: Verb) -> RespResult {
        self.ask_with(verb, &Records::new(0)).await
    }

    async fn response_with(&self, verb: Verb, records: &Arc<Records>) -> Response {
        let raw = self.raw(verb, records).await;
        let mut cursor = &raw[..];
        let frame = common::read_answer(&mut cursor, 1 << 20)
            .await
            .expect("one frame");
        maknae_proto::decode_response(&frame).unwrap()
    }

    async fn submit(&self, agent: &str, prompt: &str) -> TaskId {
        match self.ask(submit(agent, prompt)).await {
            RespResult::Ok(Payload::TaskAccepted(v)) => v.task.to_id(),
            other => panic!("submit refused: {other:?}"),
        }
    }

    fn insert(&self, agent: &str, uid: u32, tasker: Tasker) -> TaskId {
        use maknae_kernel::TaskObjectForTest;
        let mut task = maknae_proto::TaskObject::for_test(agent, 0);
        task.tasker = tasker;
        self.store()
            .insert_for_test(
                maknae_proto::SignedTask {
                    task,
                    signature: maknae_proto::TaskSignature {
                        alg: "test".into(),
                        leaf: maknae_proto::Bytes::new(vec![1].into()),
                        chain: Vec::new(),
                        sig: maknae_proto::Bytes::new(vec![2].into()),
                    },
                },
                uid,
            )
            .task
            .task_id
    }

    fn mine(&self, agent: &str) -> TaskId {
        let uid = uid_of(agent);
        self.insert(agent, uid, Tasker::Uid(self.me))
    }

    /// A task from another person who holds the `user` role, as a hand-out requires.
    fn anothers(&self, agent: &str) -> TaskId {
        let uid = if agent == "hobi" { HOBI_UID } else { SUGA_UID };
        self.insert(agent, uid, Tasker::Uid(another()))
    }

    fn theirs(&self, agent: &str) -> TaskId {
        let uid = if agent == "hobi" { HOBI_UID } else { SUGA_UID };
        self.insert(agent, uid, Tasker::Uid(OTHER))
    }

    fn working(&self, id: &TaskId) {
        self.store().start_for_test(id);
    }

    fn report(&self, id: &TaskId, text: &str) {
        self.store().publish_report(id, secret(text), None).unwrap();
    }
}

fn submit(agent: &str, prompt: &str) -> Verb {
    Verb::TaskSubmit {
        task: TaskSubmission {
            schema: maknae_proto::TASK_SCHEMA.into(),
            version: maknae_proto::TASK_VERSION,
            agent: agent.into(),
            ask: maknae_proto::Ask::Prompt {
                prompt: secret(prompt),
            },
            labels: maknae_proto::Labels {},
            bindings: vec![],
        },
        forge_tokens: maknae_proto::ForgeTokens::default(),
    }
}

const CLAIM: Verb = Verb::TaskClaim {
    seen_follow_ups: None,
};

fn hobi() -> maknae_config::AgentId {
    maknae_config::AgentId::parse("hobi").unwrap()
}

fn only(pairs: &[(&str, u32)]) -> FixedEnrollment {
    FixedEnrollment(
        pairs
            .iter()
            .map(|(a, u)| (maknae_config::AgentId::parse(a).unwrap(), *u))
            .collect(),
    )
}

fn follow_ups(r: RespResult) -> (u32, Vec<String>) {
    match r {
        RespResult::Ok(Payload::TaskFollowUps(f)) => (
            f.from,
            f.items.iter().map(|i| i.expose().to_string()).collect(),
        ),
        other => panic!("not follow-ups: {other:?}"),
    }
}

fn holds(due: &[Due]) -> Vec<TaskId> {
    due.iter()
        .filter(|d| matches!(d.why, DueFor::Hold(_)))
        .map(|d| d.task)
        .collect()
}

fn containing(w: &World, uids: &[u32]) -> maknae_kernel::Containing<FixedEnrollment> {
    let _ = w;
    maknae_kernel::Containing(
        only(&[("hobi", HOBI_UID), ("suga", SUGA_UID)]),
        uids.iter().copied().collect(),
    )
}

/// The head of hobi's queue under `uid`, as a standing found good on an unchanging load.
fn standing(w: &World, uid: u32) -> Option<maknae_kernel::GoodStanding> {
    w.store()
        .next_for(&hobi(), uid)
        .map(|(task, _)| maknae_kernel::GoodStanding {
            task,
            load: maknae_kernel::Load::fixed(),
        })
}

fn closes(due: &[Due]) -> Vec<(TaskId, TaskClose)> {
    due.iter()
        .filter_map(|d| match d.why {
            DueFor::Close(close) => Some((d.task, close)),
            DueFor::Expiry | DueFor::Hold(_) | DueFor::Orphaned => None,
        })
        .collect()
}

fn r(id: &TaskId) -> TaskRef {
    TaskRef::from_id(id)
}

fn list(agent: &str, after: Option<u64>) -> Verb {
    Verb::TaskList {
        agent: agent.into(),
        after: after.map(TaskCursor::from_seq),
    }
}

fn collect(agent: &str, after: Option<u64>) -> Verb {
    Verb::TaskCollect {
        agent: agent.into(),
        after: after.map(TaskCursor::from_seq),
        task: None,
    }
}

fn unauthorized(r: &RespResult) -> bool {
    matches!(r, RespResult::Err(e) if e.code == ProtoErrCode::Unauthorized)
}

fn page(r: RespResult) -> maknae_proto::TaskPage {
    match r {
        RespResult::Ok(Payload::TaskList(p)) => p,
        other => panic!("not a list page: {other:?}"),
    }
}

fn reports(r: RespResult) -> maknae_proto::TaskReportPage {
    match r {
        RespResult::Ok(Payload::TaskReports(p)) => p,
        other => panic!("not a report page: {other:?}"),
    }
}

fn ids(p: &maknae_proto::TaskPage) -> Vec<TaskId> {
    p.entries.iter().map(|v| v.task.to_id()).collect()
}

fn report_ids(p: &maknae_proto::TaskReportPage) -> Vec<TaskId> {
    p.entries.iter().map(|v| v.task.to_id()).collect()
}

fn reasons(records: &Records) -> Vec<String> {
    records
        .snapshot()
        .iter()
        .filter(|r| r.action == "session.task")
        .map(|r| format!("{} {}", r.outcome.result, r.outcome.reason))
        .collect()
}

#[tokio::test]
async fn a_person_submits_and_sees_the_task_queued() {
    let w = world("submit", "user", true);
    let records = Records::new(0);
    let view = match w
        .ask_with(submit("hobi", "sentinel-628-ask"), &records)
        .await
    {
        RespResult::Ok(Payload::TaskAccepted(v)) => v,
        other => panic!("{other:?}: {:?}", reasons(&records)),
    };
    assert_eq!(view.agent, "hobi");
    assert_eq!(view.state, TaskState::Queued);
    assert_eq!(view.close, None);
    assert_eq!(view.submitted_secs, T0);
    let rec = w.store().record(&view.task.to_id()).expect("stored");
    assert!(!rec.pending);
    assert_eq!(rec.tasker, Tasker::Uid(w.me));
    assert_eq!(rec.root, RootTasker::Person { uid: w.me });
    let trail = reasons(&records);
    assert!(trail.iter().any(|t| t == "permit task stored"), "{trail:?}");
    assert!(records
        .snapshot()
        .iter()
        .all(|r| !format!("{r:?}").contains("sentinel-628-ask")));
}

/// Signs with a kernel leaf of a test CA, so an agent can verify what it is handed.
struct CaSigner(maknae_vault::PlaneIdentity);

impl maknae_kernel::TaskSigner for CaSigner {
    fn sign(
        &self,
        task: maknae_proto::TaskObject,
    ) -> Result<maknae_proto::SignedTask, TaskRefusal> {
        maknae_vault::task_sig::sign_task(&self.0, task).map_err(|_| TaskRefusal::Unsigned)
    }
    fn sign_addendum(
        &self,
        addendum: maknae_proto::TaskAddendum,
    ) -> Result<maknae_proto::SignedAddendum, TaskRefusal> {
        maknae_vault::task_sig::sign_addendum(&self.0, addendum).map_err(|_| TaskRefusal::Unsigned)
    }
    fn current_leaf(&self) -> Option<[u8; 48]> {
        maknae_vault::task_sig::identity_fingerprint(&self.0).ok()
    }
    fn sign_launch(
        &self,
        ob: maknae_proto::WireObligation,
    ) -> Result<maknae_proto::WireObligation, TaskRefusal> {
        maknae_vault::launch_sig::sign_launch(&self.0, ob).map_err(|_| TaskRefusal::Unsigned)
    }
}

#[tokio::test]
async fn a_bound_task_is_accepted_sealed_and_delivered_verified() {
    use maknae_crypto::plane_key::PlaneKey;
    const HOST: &str = "git.sentinel-168a.example";
    const STRANGER: &str = "git.stranger-168a.example";
    const REPO: &str = "sentinel-168a/alpha";
    let mut w = world("bound", "user", true);
    let ca = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
    w.agents.signer = Arc::new(CaSigner(ca.kernel(PlaneKey::MlDsa87, None)));
    w.forges = maknae_config::forges_from_section(Some(
        &maknae_config::load_str(&format!(
            "- {{ name: sentinel-168a-forge, kind: git, host: {HOST}, provider: gitlab }}\n"
        ))
        .unwrap(),
    ))
    .unwrap();
    let bound_to = |server: &str| {
        let Verb::TaskSubmit { mut task, .. } = submit("hobi", "sentinel-168a-ask") else {
            unreachable!()
        };
        task.bindings = vec![maknae_proto::BindingRequest::Git(maknae_proto::GitRef {
            server: server.into(),
            base: REPO.into(),
            change: Some(5),
        })];
        Verb::TaskSubmit {
            task,
            forge_tokens: maknae_proto::ForgeTokens::default(),
        }
    };
    let records = Records::new(0);
    let refused = w.ask_with(bound_to(STRANGER), &records).await;
    assert!(unauthorized(&refused), "{refused:?}");
    let trail = reasons(&records);
    assert!(
        trail
            .iter()
            .any(|t| t.starts_with("deny") && t.contains(STRANGER)),
        "{trail:?}"
    );
    assert!(w.claim("hobi").await.is_none(), "nothing was stored");
    let sealed = vec![maknae_proto::Binding::Git(maknae_proto::GitBinding {
        server: HOST.into(),
        base: REPO.into(),
        head: None,
        change: Some(5),
    })];
    let records = Records::new(0);
    let view = match w.ask_with(bound_to(HOST), &records).await {
        RespResult::Ok(Payload::TaskAccepted(v)) => v,
        other => panic!("{other:?}"),
    };
    assert_eq!(view.bindings, sealed);
    let queued: Vec<_> = records
        .snapshot()
        .into_iter()
        .filter(|r| r.action == "session.task" && r.outcome.reason == "task queued")
        .collect();
    assert_eq!(queued.len(), 1, "{:?}", reasons(&records));
    assert_eq!(
        queued[0].subject.bindings,
        [maknae_audit_append::RecordBinding {
            kind: maknae_audit_append::BindingKind::Git,
            server: HOST.into(),
            base: REPO.into(),
            head: None,
            change: Some(5),
        }]
    );
    let (signed, _) = w.claim("hobi").await.expect("the bound task is delivered");
    assert_eq!(signed.task.task_id, view.task.to_id());
    assert_eq!(signed.task.bindings, sealed);
    assert_eq!(
        maknae_vault::task_sig::verify_task(
            &ca.trust(),
            maknae_vault::test_pki::TRUST_DOMAIN,
            &hobi(),
            &signed,
            maknae_io::now_since_epoch().unwrap(),
        ),
        Ok(())
    );
}

#[tokio::test]
async fn status_reports_elapsed_actions_and_last_action_and_nothing_about_others() {
    let w = world("status", "user", true);
    w.theirs("hobi");
    let id = w.submit("hobi", "a").await;
    w.theirs("hobi");
    w.working(&id);
    w.store().act_for_test(&id, T0 + 30);
    w.store().act_for_test(&id, T0 + 40);
    w.clock.set(T0 + 42);
    let view = match w.ask(Verb::TaskStatus { task: r(&id) }).await {
        RespResult::Ok(Payload::TaskState(v)) => v,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        view,
        maknae_proto::TaskView {
            task: r(&id),
            agent: "hobi".into(),
            state: TaskState::Working,
            close: None,
            submitted_secs: T0,
            elapsed_secs: 42,
            actions: 2,
            last_action_secs: Some(T0 + 40),
            cursor: maknae_proto::TaskCursor::from_seq(1),
            bindings: vec![],
            reach: vec![],
        }
    );
}

#[tokio::test]
async fn list_shows_only_the_callers_tasks_with_that_agent_even_for_admin() {
    let w = world("list-admin", "admin", true);
    let a = w.mine("hobi");
    w.theirs("hobi");
    w.mine("suga");
    let b = w.mine("hobi");
    w.theirs("hobi");
    let p = page(w.ask(list("hobi", None)).await);
    assert_eq!(ids(&p), vec![a, b]);
    assert_eq!(p.next, None);
    let p = page(w.ask(list("nobody", None)).await);
    assert!(p.entries.is_empty());
    assert!(unauthorized(&w.ask(list("Not An Agent", None)).await));
}

#[tokio::test]
async fn list_and_collect_page_oldest_first() {
    let w = world("paging", "user", true);
    let all: Vec<TaskId> = (0..40).map(|_| w.mine("hobi")).collect();
    let first = page(w.ask(list("hobi", None)).await);
    assert_eq!(ids(&first), all[..32]);
    let next = first.next.clone().expect("a second page");
    let second = page(w.ask(list("hobi", Some(next.seq()))).await);
    assert_eq!(ids(&second), all[32..]);
    assert_eq!(second.next, None);

    for id in all.iter().rev() {
        w.report(id, "done");
    }
    let mut want: Vec<TaskId> = all.clone();
    want.reverse();
    let first = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&first), want[..32]);
    let upto = first.next.clone().expect("more reports remain");
    assert_eq!(upto, first.entries.last().unwrap().cursor);
    let second = reports(w.ask(collect("hobi", Some(upto.seq()))).await);
    assert_eq!(report_ids(&second), want[32..]);
    assert_eq!(second.next, None);
}

#[tokio::test]
async fn a_foreign_task_id_is_indistinguishable_from_an_unknown_one() {
    let w = world("foreign", "user", true);
    let foreign = w.theirs("hobi");
    let foreign_working = w.theirs("hobi");
    w.working(&foreign_working);
    let unknown = TaskId([0x5a; 16]);
    for target in [foreign, foreign_working] {
        for verb in [
            |t: TaskRef| Verb::TaskStatus { task: t },
            |t: TaskRef| Verb::TaskStop { task: t },
            |t: TaskRef| Verb::TaskDrop { task: t },
            |t: TaskRef| Verb::TaskAdd {
                task: t,
                text: SecretText::from(Zeroizing::new("more".into())),
                bindings: vec![],
                forge_tokens: maknae_proto::ForgeTokens::default(),
            },
        ] {
            let (fr, ur) = (Records::new(0), Records::new(0));
            let theirs = w.raw(verb(r(&target)), &fr).await;
            let none = w.raw(verb(r(&unknown)), &ur).await;
            assert_eq!(theirs, none, "{:?}", verb(r(&target)));
            assert_eq!(reasons(&fr), reasons(&ur));
        }
    }
    let rec = w.store().record(&foreign_working).unwrap();
    assert_eq!(rec.state, TaskState::Working);
    assert!(rec.follow_ups.is_empty());
    assert!(w.store().record(&foreign).is_some());
}

#[tokio::test]
async fn drop_withdraws_a_queued_task_and_refuses_a_working_one() {
    let w = world("drop", "user", true);
    let queued = w.submit("hobi", "a").await;
    let working = w.submit("hobi", "b").await;
    w.working(&working);
    match w.ask(Verb::TaskDrop { task: r(&queued) }).await {
        RespResult::Ok(Payload::TaskAcknowledged(v)) => {
            assert_eq!(v.state, TaskState::Closed);
            assert_eq!(v.close, Some(TaskClose::Dropped));
        }
        other => panic!("{other:?}"),
    }
    assert!(w.store().record(&queued).is_none());
    assert!(unauthorized(
        &w.ask(Verb::TaskDrop { task: r(&working) }).await
    ));
    assert_eq!(
        w.store().record(&working).unwrap().state,
        TaskState::Working
    );
    assert!(unauthorized(
        &w.ask(Verb::TaskDrop { task: r(&queued) }).await
    ));
}

#[tokio::test]
async fn stop_closes_a_working_task_with_notice_stopped() {
    let w = world("stop", "user", true);
    let queued = w.submit("hobi", "a").await;
    let working = w.submit("hobi", "b").await;
    w.working(&working);
    assert!(unauthorized(
        &w.ask(Verb::TaskStop { task: r(&queued) }).await
    ));
    match w.ask(Verb::TaskStop { task: r(&working) }).await {
        RespResult::Ok(Payload::TaskAcknowledged(v)) => {
            assert_eq!(v.state, TaskState::Closed);
            assert_eq!(v.close, Some(TaskClose::Stopped));
        }
        other => panic!("{other:?}"),
    }
    let p = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&p), vec![working]);
    assert_eq!(p.entries[0].close, Some(TaskClose::Stopped));
    assert!(unauthorized(
        &w.ask(Verb::TaskStop { task: r(&working) }).await
    ));
}

#[tokio::test]
async fn add_appends_a_follow_up_to_the_running_task_only() {
    let w = world("add", "user", true);
    let queued = w.submit("hobi", "a").await;
    let working = w.submit("hobi", "b").await;
    w.working(&working);
    let add = |id: &TaskId, text: &str| Verb::TaskAdd {
        task: r(id),
        text: secret(text),
        bindings: vec![],
        forge_tokens: maknae_proto::ForgeTokens::default(),
    };
    assert!(unauthorized(&w.ask(add(&queued, "more")).await));
    assert!(w.store().record(&queued).unwrap().follow_ups.is_empty());
    assert!(matches!(
        w.ask(add(&working, "sentinel-628-more")).await,
        RespResult::Ok(Payload::TaskAcknowledged(_))
    ));
    let held = w.store().record(&working).unwrap().follow_ups;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].expose(), "sentinel-628-more");
}

#[tokio::test]
async fn an_addendum_is_sealed_signed_and_handed_to_the_agent_that_verifies_it() {
    use maknae_crypto::plane_key::PlaneKey;
    const LAB: &str = "lab.sentinel-168c.example";
    let mut w = world("add-bound", "user", true);
    let ca = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
    w.agents.signer = Arc::new(CaSigner(ca.kernel(PlaneKey::MlDsa87, None)));
    w.forges = maknae_config::forges_from_section(Some(
        &maknae_config::load_str(&format!(
            "- {{ name: sentinel-168c-lab, kind: git, host: {LAB}, provider: gitlab }}\n"
        ))
        .unwrap(),
    ))
    .unwrap();
    let working = w.submit("hobi", "a").await;
    w.working(&working);
    let token = maknae_proto::ForgeTokens::new(vec![maknae_proto::SealedForgeToken::new(
        LAB.into(),
        "0f1e2d3c4b5a69788796a5b4c3d2e1f0".into(),
        maknae_proto::SealedKey::new(vec![7; maknae_proto::SEALED_KEY_MIN_BYTES]).unwrap(),
    )
    .unwrap()])
    .unwrap();
    let add = |bindings, forge_tokens| Verb::TaskAdd {
        task: r(&working),
        text: secret("sentinel-168c-more"),
        bindings,
        forge_tokens,
    };
    let records = Records::new(0);
    let got = w.ask_with(add(vec![], token.clone()), &records).await;
    assert!(unauthorized(&got), "{got:?}");
    let said = reasons(&records);
    assert!(
        said.iter()
            .any(|t| t.contains(&format!("a forge token for {LAB}, which no binding names"))),
        "{said:?}"
    );
    assert!(w.store().record(&working).unwrap().follow_ups.is_empty());
    let bound = vec![maknae_proto::BindingRequest::Git(maknae_proto::GitRef {
        server: LAB.into(),
        base: "sentinel-168c/alpha".into(),
        change: Some(3),
    })];
    let records = Records::new(0);
    let view = match w
        .ask_with(add(bound, maknae_proto::ForgeTokens::default()), &records)
        .await
    {
        RespResult::Ok(Payload::TaskAcknowledged(v)) => v,
        other => panic!("{other:?} {:?}", reasons(&records)),
    };
    assert_eq!((view.bindings.len(), view.reach.len()), (1, 1));
    let done = records
        .snapshot()
        .into_iter()
        .find(|r| r.outcome.reason == "addendum sealed")
        .expect("the add's outcome");
    assert_eq!(
        (done.subject.bindings.len(), done.subject.reach.len()),
        (1, 1)
    );
    let rec = w.store().record(&working).unwrap();
    assert_eq!(rec.follow_ups.len(), 1);
    let kept = rec.addendum.expect("an addendum");
    let (signed, added) = match w.beat("hobi", 0).await {
        RespResult::Ok(Payload::TaskFollowUps(f)) => {
            assert_eq!(f.items.len(), 1);
            let added: maknae_proto::SignedAddendum =
                ciborium::from_reader(f.addendum.expect("handed").0.as_slice()).unwrap();
            (f.task.to_id(), added)
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(signed, working);
    assert_eq!(added, *kept);
    let now = maknae_io::now_since_epoch().unwrap();
    let trust = ca.trust();
    let verify = |task: &TaskId| {
        maknae_vault::task_sig::verify_addendum(
            &trust,
            maknae_vault::test_pki::TRUST_DOMAIN,
            task,
            &added,
            now,
        )
    };
    assert_eq!(verify(&working), Ok(()));
    assert_eq!(
        verify(&TaskId([0xee; 16])),
        Err(maknae_vault::task_sig::TaskSignatureError::TaskMismatch)
    );
    match w.beat("hobi", 1).await {
        RespResult::Ok(Payload::TaskFollowUps(f)) => assert!(f.addendum.is_none()),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn the_33rd_follow_up_and_one_byte_over_the_total_are_refused() {
    let w = world("add-caps", "user", true);
    let max = w.cfg.prompt_max_bytes;
    let id = w.submit("hobi", "a").await;
    w.working(&id);
    let add = |text: String| Verb::TaskAdd {
        task: r(&id),
        text: SecretText::from(Zeroizing::new(text)),
        bindings: vec![],
        forge_tokens: maknae_proto::ForgeTokens::default(),
    };
    for _ in 0..32 {
        assert!(matches!(
            w.ask(add("x".into())).await,
            RespResult::Ok(Payload::TaskAcknowledged(_))
        ));
    }
    let records = Records::new(0);
    assert!(unauthorized(&w.ask_with(add("x".into()), &records).await));
    assert_eq!(w.store().record(&id).unwrap().follow_ups.len(), 32);

    let id = w.submit("hobi", "b").await;
    w.working(&id);
    let add = |text: String| Verb::TaskAdd {
        task: r(&id),
        text: SecretText::from(Zeroizing::new(text)),
        bindings: vec![],
        forge_tokens: maknae_proto::ForgeTokens::default(),
    };
    assert!(unauthorized(&w.ask(add("y".repeat(max + 1))).await));
    assert!(matches!(
        w.ask(add("y".repeat(max - 10))).await,
        RespResult::Ok(Payload::TaskAcknowledged(_))
    ));
    assert!(unauthorized(&w.ask(add("y".repeat(11))).await));
    assert!(matches!(
        w.ask(add("y".repeat(10))).await,
        RespResult::Ok(Payload::TaskAcknowledged(_))
    ));
    let total: usize = w
        .store()
        .record(&id)
        .unwrap()
        .follow_ups
        .iter()
        .map(|f| f.expose().len())
        .sum();
    assert_eq!(total, max);
}

#[tokio::test]
async fn a_submission_one_byte_over_the_prompt_cap_is_refused() {
    let w = world("submit-cap", "user", true);
    let max = w.cfg.prompt_max_bytes;
    assert!(unauthorized(
        &w.ask(submit("hobi", &"z".repeat(max + 1))).await
    ));
    assert!(matches!(
        w.ask(submit("hobi", &"z".repeat(max))).await,
        RespResult::Ok(Payload::TaskAccepted(_))
    ));
}

#[tokio::test]
async fn collect_returns_each_report_until_acknowledged_and_never_after() {
    let w = world("collect", "user", true);
    let a = w.mine("hobi");
    let b = w.mine("hobi");
    w.report(&a, "sentinel-628-report-a");
    let first = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&first), vec![a]);
    assert_eq!(first.entries[0].text.expose(), "sentinel-628-report-a");
    let again = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&again), vec![a]);
    let upto = first.entries[0].cursor.seq();
    let after = reports(w.ask(collect("hobi", Some(upto))).await);
    assert!(after.entries.is_empty());
    assert!(w.store().record(&a).is_none());
    w.report(&b, "b");
    let later = reports(w.ask(collect("hobi", Some(upto))).await);
    assert_eq!(report_ids(&later), vec![b]);
    assert!(unauthorized(
        &w.ask(collect("hobi", Some(upto + 100))).await
    ));
}

#[tokio::test]
async fn a_report_landing_after_the_page_is_never_acknowledged_unseen() {
    let w = world("collect-race", "user", true);
    let older = w.mine("hobi");
    let newer = w.mine("hobi");
    w.report(&newer, "newer");
    let first = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&first), vec![newer]);
    w.report(&older, "older");
    let upto = first.entries[0].cursor.seq();
    let second = reports(w.ask(collect("hobi", Some(upto))).await);
    assert_eq!(report_ids(&second), vec![older]);
    assert!(w.store().record(&older).is_some());
    assert!(w.store().record(&newer).is_none());
}

#[tokio::test]
async fn acknowledging_one_agents_reports_leaves_another_agents_untouched() {
    let w = world("collect-agents", "user", true);
    let h = w.mine("hobi");
    let s = w.mine("suga");
    w.report(&s, "suga");
    w.report(&h, "hobi");
    let hp = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&hp), vec![h]);
    let upto = hp.entries[0].cursor.seq();
    reports(w.ask(collect("hobi", Some(upto))).await);
    assert!(w.store().record(&h).is_none());
    assert!(w.store().record(&s).is_some());
    let sp = reports(w.ask(collect("suga", None)).await);
    assert_eq!(report_ids(&sp), vec![s]);
}

#[tokio::test]
async fn submission_without_session_task_is_refused_and_records_the_cause() {
    let w = world("no-grant", "user", false);
    let records = Records::new(0);
    let got = w.ask_with(submit("hobi", "a"), &records).await;
    assert!(unauthorized(&got), "{got:?}");
    assert!(w
        .store()
        .queue(&maknae_config::AgentId::parse("hobi").unwrap())
        .is_empty());
    let trail = reasons(&records);
    assert!(
        trail
            .iter()
            .any(|t| t.starts_with("deny") && t.contains("no rule for session.task")),
        "{trail:?}"
    );
}

#[tokio::test]
async fn a_tasker_at_its_live_cap_or_held_cap_is_refused() {
    let w = world("caps", "user", true);
    for _ in 0..maknae_kernel::MAX_LIVE_TASKS_PER_TASKER_PER_AGENT {
        w.mine("hobi");
    }
    let records = Records::new(0);
    assert!(unauthorized(
        &w.ask_with(submit("hobi", "a"), &records).await
    ));
    assert!(
        reasons(&records)
            .iter()
            .any(|t| t.starts_with("deny") && t.contains("live tasks with agent hobi")),
        "{:?}",
        reasons(&records)
    );
    w.submit("suga", "other agent still takes it").await;

    let w = world("caps-held", "user", true);
    for i in 0..maknae_kernel::MAX_HELD_REPORTS_PER_TASKER {
        let id = w.mine(if i % 2 == 0 { "hobi" } else { "suga" });
        w.report(&id, "r");
    }
    let records = Records::new(0);
    assert!(unauthorized(
        &w.ask_with(submit("hobi", "a"), &records).await
    ));
    assert!(
        reasons(&records)
            .iter()
            .any(|t| t.starts_with("deny") && t.contains("held reports")),
        "{:?}",
        reasons(&records)
    );
}

#[tokio::test]
async fn a_submission_whose_audit_fails_leaves_no_task() {
    let w = world("audit-fails", "user", true);
    let records = Records::new(2);
    let got = w.raw(submit("hobi", "a"), &records).await;
    assert!(
        got.is_empty() || {
            let mut c = &got[..];
            let f = common::read_answer(&mut c, 1 << 20).await.unwrap();
            unauthorized(&maknae_proto::decode_response(&f).unwrap().result)
        }
    );
    assert!(w
        .store()
        .queue(&maknae_config::AgentId::parse("hobi").unwrap())
        .is_empty());
    assert_eq!(w.store().count_for_test(), 0);
}

#[tokio::test]
async fn a_full_size_report_is_collected_whole_and_alone() {
    let w = world("collect-full", "user", true);
    let max = w.cfg.prompt_max_bytes;
    let a = w.mine("hobi");
    let b = w.mine("hobi");
    w.report(&a, &"r".repeat(max));
    w.report(&b, &"s".repeat(max));
    let first = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&first), vec![a]);
    assert_eq!(first.entries[0].text.expose().len(), max);
    let upto = first
        .next
        .expect("the small report waits for the next page");
    let second = reports(w.ask(collect("hobi", Some(upto.seq()))).await);
    assert_eq!(report_ids(&second), vec![b]);
}

fn task_records(records: &Records) -> Vec<maknae_audit_append::AuditRecord> {
    records
        .snapshot()
        .into_iter()
        .filter(|r| r.action == "session.task")
        .collect()
}

#[tokio::test]
async fn every_task_record_names_its_op_and_its_tasker() {
    let w = world("records", "user", true);
    let id = w.submit("hobi", "a").await;
    w.working(&id);
    let me = format!("uid:{}", w.me);
    for (verb, op) in [
        (submit("hobi", "b"), "submit"),
        (Verb::TaskStatus { task: r(&id) }, "status"),
        (
            Verb::TaskAdd {
                task: r(&id),
                text: secret("more"),
                bindings: vec![],
                forge_tokens: maknae_proto::ForgeTokens::default(),
            },
            "add",
        ),
        (list("hobi", None), "list"),
        (Verb::TaskStop { task: r(&id) }, "stop"),
        (Verb::TaskDrop { task: r(&id) }, "drop"),
        (collect("hobi", Some(1)), "collect"),
    ] {
        let records = Records::new(0);
        w.ask_with(verb, &records).await;
        let recs = task_records(&records);
        assert!(!recs.is_empty(), "{op}");
        for rec in recs {
            assert_eq!(rec.subject.task_op.as_deref(), Some(op), "{op}: {rec:?}");
            assert_eq!(rec.subject.tasker.as_deref(), Some(me.as_str()), "{op}");
            assert_eq!(rec.subject.agent, None, "{op}");
            assert!(
                !rec.outcome.reason.starts_with(&format!("{op}:")),
                "{op}: {}",
                rec.outcome.reason
            );
        }
    }
}

#[tokio::test]
async fn a_callers_cursors_do_not_count_another_taskers_tasks() {
    let cursors = |busy: bool| async move {
        let w = world(
            if busy {
                "cursors-busy"
            } else {
                "cursors-quiet"
            },
            "user",
            true,
        );
        let mut mine = Vec::new();
        for _ in 0..33 {
            if busy {
                let t = w.theirs("hobi");
                w.report(&t, "theirs");
            }
            mine.push(w.mine("hobi"));
        }
        for id in &mine {
            if busy {
                let t = w.theirs("hobi");
                w.report(&t, "theirs");
            }
            w.report(id, "mine");
        }
        let listed = page(w.ask(list("hobi", None)).await).next;
        let first = reports(w.ask(collect("hobi", None)).await);
        let seen: Vec<TaskCursor> = first.entries.iter().map(|e| e.cursor.clone()).collect();
        let ahead = unauthorized(&w.ask(collect("hobi", Some(34))).await);
        (listed, seen, first.next, ahead)
    };
    let quiet = cursors(false).await;
    let busy = cursors(true).await;
    assert_eq!(quiet, busy);
    assert!(quiet.3, "a cursor past the caller's own reports is refused");
    assert_eq!(quiet.0, Some(TaskCursor::from_seq(32)));
}

#[tokio::test]
async fn a_store_that_does_not_answer_in_time_is_refused_as_unavailable() {
    let w = world("store-slow", "user", true);
    let id = w.submit("hobi", "a").await;
    w.working(&id);
    let _alone = STORE.write().await;
    w.blobs.slow(Some(Duration::from_millis(2500)));
    let records = Records::new(0);
    let raw = w
        .raw_alone(
            Verb::TaskAdd {
                task: r(&id),
                text: secret("more"),
                bindings: vec![],
                forge_tokens: maknae_proto::ForgeTokens::default(),
            },
            &records,
        )
        .await;
    let mut cursor = &raw[..];
    let frame = common::read_answer(&mut cursor, 1 << 20).await.unwrap();
    let got = maknae_proto::decode_response(&frame).unwrap().result;
    assert!(unauthorized(&got), "{got:?}");
    let last = task_records(&records).pop().unwrap();
    assert_eq!(
        (last.outcome.result.as_str(), last.outcome.posture.as_str()),
        ("permit", "unavailable")
    );
    assert!(
        last.outcome.reason == "outcome unknown: the task store did not answer in time",
        "{}",
        last.outcome.reason
    );
    w.blobs.slow(None);
    let landed = tokio::time::Instant::now() + Duration::from_secs(3);
    while w.store().record(&id).unwrap().follow_ups.is_empty() {
        assert!(
            tokio::time::Instant::now() < landed,
            "the late write never lands"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn an_agent_claims_in_fifo_order_across_taskers() {
    let w = world("claim-fifo", "user", true);
    let a = w.anothers("hobi");
    let b = w.submit("hobi", "sentinel-628-b").await;
    let c = w.anothers("hobi");
    w.mine("suga");
    let (first, partition) = w.claim("hobi").await.expect("the oldest task");
    assert_eq!(first.task.task_id, a);
    assert_eq!(partition, format!("tasks/users/{}", another()));
    let rec = w.store().record(&a).unwrap();
    assert_eq!((rec.state, rec.claimed), (TaskState::Working, Some(T0)));
    assert_eq!(w.store().record(&b).unwrap().state, TaskState::Queued);
    assert!(matches!(
        w.agent_reports("hobi", &a, "ra").await,
        RespResult::Ok(Payload::TaskAcknowledged(v)) if v.state == TaskState::Reported
    ));
    let (second, partition) = w.claim("hobi").await.expect("the next task");
    assert_eq!(second.task.task_id, b);
    assert_eq!(partition, format!("tasks/users/{}", w.me));
    let maknae_proto::Ask::Prompt { prompt } = &second.task.ask;
    assert_eq!(prompt.expose(), "sentinel-628-b");
    w.agent_reports("hobi", &b, "rb").await;
    assert_eq!(w.claimed("hobi").await, c);
    w.agent_reports("hobi", &c, "rc").await;
    assert!(w.claim("hobi").await.is_none(), "suga's task is not hobi's");
}

#[tokio::test]
async fn an_agent_fetches_the_catalog_its_claim_stamped() {
    let w = world_in(
        "catalog-fetch",
        "user",
        "roles:\n  user:\n    allow: [\"session.task\", \"tool.catalog\"]\n",
        PLAIN,
        PLAIN,
    );
    let records = Records::new(0);
    let reply = |raw: Vec<u8>| async move {
        let mut cursor = &raw[..];
        let frame = common::read_answer(&mut cursor, 1 << 20)
            .await
            .expect("one frame");
        maknae_proto::decode_response(&frame).unwrap()
    };
    let claim = reply(w.agent_raw("hobi", CLAIM, None, &records).await).await;
    assert!(
        matches!(claim.result, RespResult::Ok(Payload::TaskIdle)),
        "{claim:?}"
    );
    let stamp = claim.catalog_digest.expect("a claim reply is stamped");
    let fetched = reply(
        w.agent_raw("hobi", Verb::ToolCatalog {}, None, &records)
            .await,
    )
    .await;
    let RespResult::Ok(Payload::ToolCatalog(view)) = fetched.result else {
        panic!("tool.catalog: {fetched:?} {:?}", reasons(&records));
    };
    assert_eq!(view.digest, stamp);
    assert_eq!(
        maknae_proto::CatalogDigest(maknae_crypto::sha384(&view.graph.0)),
        view.digest
    );
}

#[tokio::test]
async fn a_board_request_is_refused_board_off_site() {
    let w = world_in(
        "board-off",
        "user",
        "roles:\n  user:\n    allow: [\"session.task\", \"board.post\", \"board.read\"]\n",
        PLAIN,
        PLAIN,
    );
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    let records = Records::new(0);
    let post = Verb::BoardPost {
        post: maknae_proto::PostDraft {
            kind: maknae_proto::PostKind::Note,
            to: maknae_proto::Addressee::Board,
            in_reply_to: None,
            body: secret("sentinel-695-board-off"),
            attachments: vec![],
        },
    };
    let read = Verb::BoardRead { seen_through: None };
    for (verb, action) in [(post, "board.post"), (read, "board.read")] {
        let answer = w
            .agent_with("hobi", verb, Some(id), &records)
            .await
            .expect("an answer");
        assert!(unauthorized(&answer), "{action}: {answer:?}");
        let trail: Vec<_> = records
            .snapshot()
            .into_iter()
            .filter(|r| r.action == action)
            .map(|r| (r.outcome.result, r.outcome.reason, r.outcome.posture))
            .collect();
        assert_eq!(
            trail,
            [(
                "deny".to_string(),
                "board off: site".to_string(),
                "unavailable".to_string()
            )],
            "{action}"
        );
    }
    assert!(records
        .snapshot()
        .iter()
        .all(|r| !format!("{r:?}").contains("sentinel-695-board-off")));
    assert_eq!(w.store().hot(&id).unwrap().actions, 2);
}

#[tokio::test]
async fn claim_with_none_redelivers_the_working_task_and_some_returns_only_new_follow_ups() {
    let w = world("claim-again", "user", true);
    let id = w.submit("hobi", "a").await;
    let later = w.submit("hobi", "b").await;
    assert_eq!(w.claimed("hobi").await, id);
    assert_eq!(w.claimed("hobi").await, id, "the working task again");
    assert_eq!(w.store().record(&later).unwrap().state, TaskState::Queued);
    assert_eq!(follow_ups(w.beat("hobi", 0).await), (0, vec![]));
    for text in ["f1", "f2"] {
        w.ask(Verb::TaskAdd {
            task: r(&id),
            text: secret(text),
            bindings: vec![],
            forge_tokens: maknae_proto::ForgeTokens::default(),
        })
        .await;
    }
    assert_eq!(
        follow_ups(w.beat("hobi", 0).await),
        (0, vec!["f1".to_string(), "f2".to_string()])
    );
    assert_eq!(
        follow_ups(w.beat("hobi", 1).await),
        (1, vec!["f2".to_string()])
    );
    assert_eq!(follow_ups(w.beat("hobi", 2).await), (2, vec![]));
    w.ask(Verb::TaskAdd {
        task: r(&id),
        text: secret("f3"),
        bindings: vec![],
        forge_tokens: maknae_proto::ForgeTokens::default(),
    })
    .await;
    assert_eq!(
        follow_ups(w.beat("hobi", 2).await),
        (2, vec!["f3".to_string()])
    );
    assert_eq!(follow_ups(w.beat("hobi", 9).await), (9, vec![]));
}

#[tokio::test]
async fn a_heartbeats_follow_ups_name_the_working_task() {
    let w = world("beat-names", "user", true);
    let first = w.submit("hobi", "a").await;
    w.submit("hobi", "b").await;
    assert_eq!(w.claimed("hobi").await, first);
    match w.beat("hobi", 0).await {
        RespResult::Ok(Payload::TaskFollowUps(f)) => assert_eq!(f.task, r(&first)),
        other => panic!("not follow-ups: {other:?}"),
    }
}

#[tokio::test]
async fn a_report_reaches_only_the_tasks_own_tasker() {
    let w = world("report-owner", "user", true);
    let theirs = w.anothers("hobi");
    let mine = w.mine("hobi");
    assert_eq!(w.claimed("hobi").await, theirs);
    w.clock.set(T0 + 7);
    let records = Records::new(0);
    let got = w
        .agent_with(
            "hobi",
            Verb::TaskReport {
                text: secret("sentinel-628-theirs"),
                seen_follow_ups: None,
            },
            Some(theirs),
            &records,
        )
        .await;
    assert!(
        matches!(&got, Some(RespResult::Ok(Payload::TaskAcknowledged(v))) if v.state == TaskState::Reported),
        "{got:?}"
    );
    assert!(records
        .snapshot()
        .iter()
        .all(|r| !format!("{r:?}").contains("sentinel-628-theirs")));
    let rec = w.store().record(&theirs).unwrap();
    assert_eq!(rec.state, TaskState::Reported);
    assert_eq!(
        rec.report.as_ref().map(|(t, at)| (t.expose(), *at)),
        Some(("sentinel-628-theirs", T0 + 7))
    );
    assert!(reports(w.ask(collect("hobi", None)).await)
        .entries
        .is_empty());
    assert_eq!(w.claimed("hobi").await, mine);
    w.agent_reports("hobi", &mine, "sentinel-628-mine").await;
    let page = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&page), vec![mine]);
    assert_eq!(page.entries[0].text.expose(), "sentinel-628-mine");
    assert_eq!(page.entries[0].close, None);
}

#[tokio::test]
async fn a_report_that_has_not_seen_every_follow_up_is_refused_and_changes_nothing() {
    let w = world("report-unseen", "user", true);
    let id = w.submit("hobi", "a").await;
    let other = w.submit("hobi", "b").await;
    assert_eq!(w.claimed("hobi").await, id);
    w.ask(Verb::TaskAdd {
        task: r(&id),
        text: secret("f1"),
        bindings: vec![],
        forge_tokens: maknae_proto::ForgeTokens::default(),
    })
    .await;
    let report = |seen| Verb::TaskReport {
        text: secret("sentinel-629-unseen"),
        seen_follow_ups: seen,
    };
    let records = Records::new(0);
    let stale = w
        .agent_with("hobi", report(Some(0)), Some(id), &records)
        .await
        .unwrap();
    assert!(unauthorized(&stale), "{stale:?}");
    assert!(
        reasons(&records)
            .iter()
            .any(|t| t.contains("follow-ups the report has not seen")),
        "{:?}",
        reasons(&records)
    );
    let rec = w.store().record(&id).unwrap();
    assert_eq!(
        (rec.state, rec.report.is_none()),
        (TaskState::Working, true)
    );
    let seen = w.agent("hobi", report(Some(1)), Some(id)).await;
    assert!(
        matches!(&seen, RespResult::Ok(Payload::TaskAcknowledged(v)) if v.state == TaskState::Reported),
        "{seen:?}"
    );
    assert_eq!(w.claimed("hobi").await, other);
    let unchecked = w.agent("hobi", report(None), Some(other)).await;
    assert!(
        matches!(&unchecked, RespResult::Ok(Payload::TaskAcknowledged(_))),
        "{unchecked:?}"
    );
}

#[tokio::test]
async fn a_report_needs_the_agents_own_working_task_cited() {
    let w = world("report-cited", "user", true);
    let id = w.mine("hobi");
    let sugas = w.mine("suga");
    let records = Records::new(0);
    let uncited = w
        .agent_with(
            "hobi",
            Verb::TaskReport {
                text: secret("r"),
                seen_follow_ups: None,
            },
            None,
            &records,
        )
        .await
        .unwrap();
    assert!(unauthorized(&uncited), "{uncited:?}");
    assert!(
        reasons(&records)
            .iter()
            .any(|t| t.starts_with("deny") && t.contains("cites no working task")),
        "{:?}",
        reasons(&records)
    );
    assert!(
        w.cannot_cite(
            "hobi",
            Verb::TaskReport {
                text: secret("r"),
                seen_follow_ups: None,
            },
            id
        )
        .await,
        "a queued task is not citable"
    );
    assert_eq!(w.claimed("suga").await, sugas);
    let records = Records::new(0);
    let foreign = w
        .agent_with(
            "hobi",
            Verb::TaskReport {
                text: secret("r"),
                seen_follow_ups: None,
            },
            Some(sugas),
            &records,
        )
        .await;
    assert!(foreign.is_none_or(|r| unauthorized(&r)));
    assert!(
        records
            .snapshot()
            .iter()
            .any(|r| r.outcome.reason.contains("task-other-agent")),
        "another agent's task"
    );
    assert_eq!(w.store().record(&sugas).unwrap().state, TaskState::Working);
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Queued);
    assert_eq!(w.claimed("hobi").await, id);
    let over = w
        .agent(
            "hobi",
            Verb::TaskReport {
                text: secret(&"r".repeat(w.cfg.prompt_max_bytes + 1)),
                seen_follow_ups: None,
            },
            Some(id),
        )
        .await;
    assert!(unauthorized(&over), "one byte over is refused");
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Working);
}

#[tokio::test]
async fn a_sub_tasks_report_is_collected_by_the_submitting_agent() {
    let w = world_with("sub-report", "user", true, PLAIN, TASKED_BY_HOBI);
    let parent = w.submit("hobi", "parent").await;
    assert_eq!(w.claimed("hobi").await, parent);
    let sub = match w.agent("hobi", submit("suga", "sub"), Some(parent)).await {
        RespResult::Ok(Payload::TaskAccepted(v)) => v.task.to_id(),
        other => panic!("{other:?}"),
    };
    let rec = w.store().record(&sub).unwrap();
    assert_eq!(rec.parent, Some(parent));
    assert_eq!(rec.root, RootTasker::Person { uid: w.me });
    let (task, partition) = w.claim("suga").await.expect("the sub-task");
    assert_eq!(task.task.task_id, sub);
    assert_eq!(
        partition,
        format!("tasks/users/{}", w.me),
        "the root person's partition"
    );
    w.agent_reports("suga", &sub, "sentinel-628-sub").await;
    assert!(
        reports(w.ask(collect("suga", None)).await)
            .entries
            .is_empty(),
        "the person did not submit the sub-task"
    );
    assert!(
        reports(w.agent("hobi", collect("suga", None), None).await)
            .entries
            .is_empty(),
        "an uncited collect reaches only tasks given with no parent"
    );
    let page = reports(w.agent("hobi", collect("suga", None), Some(parent)).await);
    assert_eq!(report_ids(&page), vec![sub]);
    assert_eq!(page.entries[0].text.expose(), "sentinel-628-sub");
}

#[tokio::test]
async fn an_agent_denied_session_task_still_claims_and_reports_but_cannot_submit() {
    let w = world_with("held-not-granted", "user", true, DENIED, TASKED_BY_HOBI);
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    assert_eq!(follow_ups(w.beat("hobi", 0).await), (0, vec![]));
    let records = Records::new(0);
    let refused = w
        .agent_with("hobi", submit("suga", "sub"), Some(id), &records)
        .await
        .unwrap();
    assert!(unauthorized(&refused), "{refused:?}");
    assert!(
        reasons(&records)
            .iter()
            .any(|t| t.starts_with("deny") && t.contains("session.task denied by")),
        "{:?}",
        reasons(&records)
    );
    assert!(matches!(
        w.agent_reports("hobi", &id, "done").await,
        RespResult::Ok(Payload::TaskAcknowledged(v)) if v.state == TaskState::Reported
    ));
}

#[tokio::test]
async fn claim_and_report_are_refused_on_the_client_channel() {
    let w = world("client-claims", "admin", true);
    let id = w.mine("hobi");
    for verb in [
        CLAIM,
        Verb::TaskClaim {
            seen_follow_ups: Some(0),
        },
        Verb::TaskReport {
            text: secret("r"),
            seen_follow_ups: None,
        },
    ] {
        let records = Records::new(0);
        let got = w.ask_with(verb.clone(), &records).await;
        assert!(unauthorized(&got), "{verb:?}: {got:?}");
        assert!(
            reasons(&records)
                .iter()
                .any(|t| t.starts_with("deny") && t.contains("on the agent channel")),
            "{:?}",
            reasons(&records)
        );
    }
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Queued);
}

#[tokio::test]
async fn cited_requests_count_actions_and_renew_the_lease() {
    let w = world("counted", "user", true);
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    let lease = CLAIM_LEASE.as_secs() as i64;
    let hot = w.store().hot(&id).unwrap();
    assert_eq!(
        (hot.actions, hot.last_action, hot.lease_until),
        (0, None, T0 + lease)
    );
    w.clock.set(T0 + 100);
    assert!(matches!(
        w.agent("hobi", Verb::Ping, Some(id)).await,
        RespResult::Ok(_)
    ));
    let hot = w.store().hot(&id).unwrap();
    assert_eq!(
        (hot.actions, hot.last_action, hot.lease_until),
        (1, Some(T0 + 100), T0 + 100 + lease)
    );
    w.clock.set(T0 + 200);
    assert!(unauthorized(
        &w.agent("hobi", Verb::AdminStatus, Some(id)).await
    ));
    assert_eq!(
        w.store().hot(&id).unwrap().actions,
        2,
        "a denied request counts"
    );
    w.agent("hobi", Verb::Ping, None).await;
    w.agent_raw(
        "hobi",
        Verb::Read {
            path: "not/absolute".into(),
            conversation: None,
            page: None,
        },
        Some(id),
        &Records::new(0),
    )
    .await;
    let hot = w.store().hot(&id).unwrap();
    assert_eq!(
        (hot.actions, hot.last_action, hot.lease_until),
        (2, Some(T0 + 200), T0 + 200 + lease),
        "an uncited request and a pre-gate refusal count nothing"
    );
    w.clock.set(T0 + 300);
    w.beat("hobi", 0).await;
    let hot = w.store().hot(&id).unwrap();
    assert_eq!((hot.actions, hot.lease_until), (2, T0 + 300 + lease));
    w.clock.set(T0 + 400);
    assert_eq!(w.claimed("hobi").await, id);
    assert_eq!(w.store().hot(&id).unwrap().lease_until, T0 + 400 + lease);
    let view = match w.ask(Verb::TaskStatus { task: r(&id) }).await {
        RespResult::Ok(Payload::TaskState(v)) => v,
        other => panic!("{other:?}"),
    };
    assert_eq!((view.actions, view.last_action_secs), (2, Some(T0 + 200)));
    w.clock.set(T0 + 500);
    w.agent_reports("hobi", &id, "done").await;
    let rec = w.store().record(&id).unwrap();
    assert_eq!(
        (rec.actions, rec.last_action),
        (3, Some(T0 + 500)),
        "the report is a cited request, and the counters are stored with it"
    );
}

fn tool(verb: Verb) -> Verb {
    maknae_proto::tool::wrap(verb).unwrap_or_else(|v| panic!("no kernel tool sends {v:?}"))
}

/// What a `ToolRun` sends after its request: no credentials, and no stdin or files.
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
    maknae_proto::write_frame(&mut out, maknae_proto::FrameClass::LaunchInput, &cbor)
        .await
        .unwrap();
    out
}

/// `w` launches through a rootful agents runner that runs `script`, and signs with a fresh CA.
fn ordered(
    w: &mut World,
    script: runner::Script,
) -> (maknae_vault::test_pki::TestCa, runner::Runner) {
    let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
    let runner = runner::Runner::start(&ca, script);
    rootful(w, &ca, &runner);
    (ca, runner)
}

fn rootful(w: &mut World, ca: &maknae_vault::test_pki::TestCa, runner: &runner::Runner) {
    let trust = ca.trust();
    w.agents.signer = Arc::new(CaSigner(
        ca.kernel(maknae_crypto::plane_key::PlaneKey::MlDsa87, None),
    ));
    w.agents.launching = maknae_kernel::launch_order::Launching {
        agents: Some(Arc::new(maknae_kernel::launch_order::RunnerTarget::new(
            maknae_vault::Audience::Agents,
            runner.dial(),
        ))),
        verify: Some(Arc::new(move |ob: &maknae_proto::WireObligation| {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap();
            maknae_vault::launch_sig::verify_launch(&trust, runner::TD, ob, now).is_ok()
        })),
        ..maknae_kernel::launch_order::Launching::default()
    };
    let file = maknae_config::LaunchFile {
        mode: maknae_config::RuntimeMode::Rootful,
        ..maknae_config::LaunchFile::default()
    };
    *w.agents.pulls.launch.write().unwrap() = Arc::new(file);
}

fn configured_tool() -> Verb {
    Verb::ToolRun {
        call: maknae_proto::ToolCall {
            entry: "sentinel-770-configured".into(),
            program: Some("sentinel-770-program".into()),
            shape: maknae_proto::tool::DEFAULT_SHAPE.into(),
            slots: Default::default(),
        },
        conversation: None,
    }
}

fn malformed_tool() -> Verb {
    let Verb::ToolInvoke {
        mut call,
        conversation,
    } = tool(read_page("/r"))
    else {
        unreachable!("wrap answers a ToolInvoke")
    };
    call.shape = "argv".into();
    Verb::ToolInvoke { call, conversation }
}

fn read_page(path: &str) -> Verb {
    Verb::Read {
        path: path.into(),
        conversation: None,
        page: Some(maknae_proto::PageRequest {
            offset_line: 1,
            limit_lines: 10,
            column: 0,
        }),
    }
}

/// The sub-task an agent submits as `verb` under its claimed task, in its own world:
/// the answer, the `session.task` trail and the stored sub-task, each with the world's
/// task ids and root named.
async fn sub_task_submitted(tag: &str, verb: Verb) -> (String, Vec<String>, String) {
    let w = world_with(tag, "user", true, GRANTED, TASKED_BY_HOBI);
    let parent = w.submit("hobi", "parent").await;
    assert_eq!(w.claimed("hobi").await, parent);
    let records = Records::new(0);
    let got = w.agent_with("hobi", verb, Some(parent), &records).await;
    let Some(RespResult::Ok(Payload::TaskAccepted(view))) = got else {
        panic!("{tag}: {got:?} {:?}", reasons(&records));
    };
    let sub = view.task.to_id();
    let rec = w.store().record(&sub).unwrap();
    let named = |text: String| {
        text.replace(&sub.to_string(), "<sub>")
            .replace(&parent.to_string(), "<parent>")
            .replace(w.root.to_str().unwrap(), "<root>")
    };
    let trail = task_records(&records)
        .into_iter()
        .map(|mut r| {
            r.ts = String::new();
            r.session_id = 0;
            named(format!("{r:?}"))
        })
        .collect();
    let maknae_proto::Ask::Prompt { prompt } = &rec.signed.task.ask;
    let stored = format!(
        "{:?} {} {:?} {:?}",
        rec.agent,
        prompt.expose(),
        rec.signed.task.bindings,
        rec.parent.map(|p| p.to_string())
    );
    let mut view = view;
    view.task = TaskRef::from_id(&TaskId([0; 16]));
    (format!("{view:?}"), trail, named(stored))
}

#[tokio::test]
async fn a_task_agent_tool_invoke_submits_as_task_submit_does() {
    let bound = maknae_config::PROMPT_MAX_BYTES_FLOOR;
    for (tag, prompt) in [
        ("sub", "sentinel-770-sub".to_string()),
        ("bound", "b".repeat(bound)),
    ] {
        let plain = sub_task_submitted(&format!("tool-{tag}-plain"), submit("suga", &prompt)).await;
        let wrapped =
            sub_task_submitted(&format!("tool-{tag}-tool"), tool(submit("suga", &prompt))).await;
        assert!(!plain.1.is_empty(), "{tag}");
        assert_eq!(plain, wrapped, "{tag}");
    }
    let w = world("tool-bound-cap", "user", true);
    assert_eq!(
        bound, w.cfg.prompt_max_bytes,
        "the bound is the world's own cap"
    );
}

#[tokio::test]
async fn a_cited_tool_invoke_counts_and_renews_as_its_verb_does() {
    let w = world("tool-counted", "user", true);
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    let lease = CLAIM_LEASE.as_secs() as i64;
    w.clock.set(T0 + 100);
    let path = w.root.join("absent.txt").to_str().unwrap().to_owned();
    w.agent_raw("hobi", tool(read_page(&path)), Some(id), &Records::new(0))
        .await;
    let hot = w.store().hot(&id).unwrap();
    assert_eq!(
        (hot.actions, hot.last_action, hot.lease_until),
        (1, Some(T0 + 100), T0 + 100 + lease),
        "a kernel tool's call counts and renews"
    );
    w.clock.set(T0 + 200);
    for verb in [malformed_tool(), configured_tool()] {
        w.agent_raw("hobi", verb, Some(id), &Records::new(0)).await;
    }
    let hot = w.store().hot(&id).unwrap();
    assert_eq!(
        (hot.actions, hot.last_action, hot.lease_until),
        (2, Some(T0 + 200), T0 + 200 + lease),
        "a malformed call counts nothing; a configured call counts one and renews"
    );
}

#[tokio::test]
async fn an_agents_configured_tool_invoke_is_refused_and_its_kernel_entries_still_work() {
    let mut w = tool_world("tool-configured");
    let (_ca, runner) = ordered(&mut w, runner::Script::default());
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    let Verb::ToolRun { call, conversation } = cargo_argv("sentinel-771-open", &["build"]) else {
        unreachable!("a ToolRun")
    };
    let records = Records::new(0);
    let raw = w
        .agent_raw(
            "hobi",
            Verb::ToolInvoke { call, conversation },
            Some(id),
            &records,
        )
        .await;
    let mut cursor = &raw[..];
    let answer =
        maknae_proto::decode_response(&common::read_frame(&mut cursor, 1 << 20).await.unwrap())
            .unwrap();
    assert!(cursor.is_empty(), "one answer and nothing after it");
    assert!(
        matches!(&answer.result, RespResult::Err(e) if e.code == ProtoErrCode::Unauthorized && e.message == "not authorized"),
        "{answer:?}"
    );
    assert_eq!(answer.obligations, None);
    assert!(runner.seen(|s| s.orders.is_empty()));
    let recs: Vec<_> = records
        .snapshot()
        .into_iter()
        .filter(|r| r.event == "request")
        .collect();
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        (
            recs[0].action.as_str(),
            recs[0].outcome.reason.as_str(),
            recs[0].subject.agent.as_deref(),
            recs[0].subject.task_id.clone(),
            recs[0].subject.tasker.clone(),
        ),
        (
            "tool.invoke",
            "tool.invoke: an agent's configured call is a tool run",
            Some("hobi"),
            Some(id.to_string()),
            Some(format!("uid:{}", w.me)),
        )
    );
    let path = w.root.join("absent.txt").to_str().unwrap().to_owned();
    let web = Verb::WebFetch {
        url: maknae_proto::SecretText::new("https://sentinel-770.example/"),
        conversation: None,
    };
    for (verb, action) in [
        (tool(read_page(&path)), "fs.read"),
        (tool(web), "web.fetch"),
        (tool(submit("suga", "sentinel-770-sub")), "session.task"),
    ] {
        let records = Records::new(0);
        w.agent_with("hobi", verb, Some(id), &records).await;
        let decided: Vec<_> = records
            .snapshot()
            .into_iter()
            .filter(|r| r.event == "request")
            .map(|r| (r.action, r.outcome.reason))
            .collect();
        assert!(
            decided
                .iter()
                .any(|(a, r)| a == action && !r.contains("configured call")),
            "{action}: {decided:?}"
        );
        assert!(
            decided.iter().all(|(a, _)| a != "tool.invoke"),
            "{action}: {decided:?}"
        );
    }
    let sugas = w.submit("suga", "theirs").await;
    assert_eq!(w.claimed("suga").await, sugas);
    let records = Records::new(0);
    let got = w
        .agent_with("hobi", configured_tool(), Some(sugas), &records)
        .await;
    assert!(got.as_ref().is_none_or(unauthorized), "{got:?}");
    let reasons: Vec<_> = records
        .snapshot()
        .into_iter()
        .map(|r| r.outcome.reason)
        .collect();
    assert!(
        reasons.iter().any(|r| r.contains("task-other-agent")),
        "{reasons:?}"
    );
    assert!(
        !reasons
            .iter()
            .any(|r| r.contains("unknown or disabled entry")),
        "{reasons:?}"
    );
}

const HOBI_TOOLS_771: &str = "schema_version: 1\npermissions:\n  allow: [\"Tool(sentinel-771-issues gh:issue.view)\", \"Tool(sentinel-771-open cargo build *)\", \"Tool(sentinel-771-rw cargo build *)\", \"Tool(sentinel-771-forever cargo build *)\"]\n";
const TOOL_ROLES_771: &str = "roles:\n  user:\n    allow: [\"session.task\", \"tool.invoke\"]\n";

/// hobi granted the 771 open entries under a site deny of `cargo build --release`.
fn tool_world(tag: &str) -> World {
    tool_world_under(&std::env::temp_dir(), tag)
}

fn tool_world_under(base: &std::path::Path, tag: &str) -> World {
    let w = world_under(
        base,
        tag,
        "user",
        TOOL_ROLES_771,
        &[
            ("hobi", HOBI_UID, HOBI_TOOLS_771),
            ("suga", SUGA_UID, PLAIN),
        ],
    );
    common::write_0640(
        &maknae_authz_basic::PolicyPaths::in_dir(&w.root).authz,
        &format!(
            "schema_version: 1\npermissions:\n  allow: []\n  deny: [\"Tool(sentinel-771-open cargo build --release*)\"]\n{TOOL_ROLES_771}"
        ),
    );
    w.tools(common::TOOLS_771);
    w
}

fn configured_call(
    entry: &str,
    program: &str,
    shape: &str,
    slots: Vec<(&str, maknae_proto::SlotValue)>,
) -> Verb {
    Verb::ToolRun {
        call: maknae_proto::ToolCall {
            entry: entry.into(),
            program: Some(program.into()),
            shape: shape.into(),
            slots: slots
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        },
        conversation: None,
    }
}

fn cargo_argv(entry: &str, argv: &[&str]) -> Verb {
    configured_call(
        entry,
        "cargo",
        maknae_proto::tool::ARGV_SHAPE,
        vec![(
            maknae_proto::tool::ARGV_SLOT,
            maknae_proto::SlotValue::Args(argv.iter().map(|a| secret(a)).collect()),
        )],
    )
}

fn tool_records(records: &Records) -> Vec<maknae_audit_append::AuditRecord> {
    records
        .snapshot()
        .into_iter()
        .filter(|r| r.event == "request" && r.action == "tool.invoke")
        .collect()
}

#[tokio::test]
async fn every_configured_refusal_on_the_agent_channel_answers_the_same_bytes() {
    let mut w = tool_world("tool771-same");
    let (_ca, runner) = ordered(&mut w, runner::Script::default());
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    let records = Records::new(0);
    let unknown = w
        .agent_raw(
            "hobi",
            cargo_argv("sentinel-771-nope", &["build"]),
            Some(id),
            &records,
        )
        .await;
    let recs = tool_records(&records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(recs[0].outcome.reason, "tool: unknown or disabled entry");
    assert_eq!(recs[0].subject.task_id, Some(id.to_string()));
    let mut cursor = &unknown[..];
    let frame = common::read_answer(&mut cursor, 1 << 20).await.unwrap();
    let answer = maknae_proto::decode_response(&frame).unwrap();
    assert!(unauthorized(&answer.result), "{answer:?}");
    let cases: Vec<(Verb, Option<maknae_proto::TaskId>, &str)> = vec![
        (
            configured_call("sentinel-771-issues", "gh", "sentinel-771-shape", vec![]),
            Some(id),
            "tool: shape not enabled for sentinel-771-issues/gh",
        ),
        (
            configured_call(
                "sentinel-771-issues",
                "gh",
                "issue.view",
                vec![("number", maknae_proto::SlotValue::Bool(true))],
            ),
            Some(id),
            "tool: malformed request: slot kind",
        ),
        (
            cargo_argv("sentinel-771-open", &["build", "--release"]),
            Some(id),
            "denied by policy entry Tool(sentinel-771-open cargo build --release*)",
        ),
        (
            cargo_argv("sentinel-771-forever", &["build"]),
            Some(id),
            "tool.invoke: no deadline",
        ),
        (
            cargo_argv("sentinel-771-open", &["build", "x"]),
            None,
            "tool: the agent's request cites no task",
        ),
    ];
    for (verb, task, reason) in cases {
        let records = Records::new(0);
        let bytes = w.agent_raw("hobi", verb, task, &records).await;
        assert_eq!(bytes, unknown, "{reason}");
        let recs = tool_records(&records);
        assert_eq!(recs.len(), 1, "{reason}: {recs:?}");
        assert_eq!(
            (
                recs[0].outcome.result.as_str(),
                recs[0].outcome.reason.as_str()
            ),
            ("deny", reason)
        );
    }
    let records = Records::new(0);
    let bytes = w
        .agent_raw(
            "hobi",
            cargo_argv("sentinel-771-open", &["test"]),
            Some(id),
            &records,
        )
        .await;
    assert_eq!(bytes, unknown);
    let recs = tool_records(&records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        (
            recs[0].outcome.result.as_str(),
            recs[0].outcome.reason.as_str()
        ),
        ("deny", "role user: no capability entry for tool.invoke")
    );
    assert!(runner.seen(|s| s.orders.is_empty()));
}

/// The same call, granted and cited, is permitted: only the missing citation refuses it.
#[tokio::test]
async fn an_agents_configured_call_that_cites_no_task_is_refused() {
    let mut w = tool_world("tool771-uncited");
    let (_ca, runner) = ordered(&mut w, runner::Script::default());
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    let records = Records::new(0);
    let got = w
        .agent_with(
            "hobi",
            cargo_argv("sentinel-771-open", &["build", "x"]),
            None,
            &records,
        )
        .await;
    assert!(got.as_ref().is_some_and(unauthorized), "{got:?}");
    let recs = tool_records(&records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        (
            recs[0].outcome.result.as_str(),
            recs[0].outcome.reason.as_str(),
            recs[0].outcome.posture.as_str()
        ),
        (
            "deny",
            "tool: the agent's request cites no task",
            "unauthorized"
        )
    );
    assert_eq!(recs[0].subject.task_id, None);
    let records = Records::new(0);
    let got = w
        .agent_with(
            "hobi",
            cargo_argv("sentinel-771-open", &["build", "x"]),
            Some(id),
            &records,
        )
        .await;
    assert!(
        got.as_ref()
            .is_some_and(|r| matches!(r, RespResult::Ok(Payload::RunStarted { .. }))),
        "{got:?} {:?}",
        reasons(&records)
    );
    assert_eq!(runner.seen(|s| s.orders.len()), 1);
}

#[tokio::test]
async fn an_agents_mount_outside_its_partition_is_refused() {
    let mut w = tool_world_under(&common::mountable_base(), "tool771-partition");
    let (_ca, runner) = ordered(&mut w, runner::Script::default());
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    let unknown = w
        .agent_raw(
            "hobi",
            cargo_argv("sentinel-771-nope", &["build"]),
            Some(id),
            &Records::new(0),
        )
        .await;
    let euid = nix::unistd::geteuid().as_raw();
    let mount = |dir: std::path::PathBuf| {
        std::fs::create_dir_all(&dir).unwrap();
        let w = &w;
        async move {
            let records = Records::new(0);
            let bytes = w
                .agent_raw_delegating(
                    "hobi",
                    cargo_argv("sentinel-771-rw", &["build"]),
                    Some(id),
                    &records,
                    Some(&dir),
                )
                .await;
            let recs = tool_records(&records);
            assert_eq!(recs.len(), 1, "{recs:?}");
            (bytes, recs[0].outcome.reason.clone())
        }
    };
    let (bytes, reason) = mount(w.root.join(format!("tasks/users/{}", euid + 1))).await;
    assert_eq!(bytes, unknown);
    assert_eq!(
        reason,
        "partition: the mount lies outside the task's partition"
    );
    assert!(runner.seen(|s| s.orders.is_empty()));
    let (_, reason) = mount(w.root.join(format!("tasks/users/{euid}"))).await;
    assert_eq!(reason, "authorized");
    assert_eq!(runner.seen(|s| s.workspaces.len()), 1);
}

#[tokio::test]
async fn a_forged_or_foreign_citation_on_a_configured_call_ends_the_session() {
    let w = tool_world("tool771-citation");
    let sugas = w.submit("suga", "theirs").await;
    assert_eq!(w.claimed("suga").await, sugas);
    for (cited, cause) in [
        (sugas, "task-other-agent"),
        (TaskId([0x77; 16]), "task-not-working"),
    ] {
        let records = Records::new(0);
        let got = w
            .agent_with(
                "hobi",
                cargo_argv("sentinel-771-open", &["build"]),
                Some(cited),
                &records,
            )
            .await;
        assert!(got.as_ref().is_none_or(unauthorized), "{got:?}");
        let recs = records.snapshot();
        let reasons: Vec<_> = recs.iter().map(|r| r.outcome.reason.as_str()).collect();
        assert!(reasons.iter().any(|r| r.contains(cause)), "{reasons:?}");
        assert!(
            recs.iter()
                .filter(|r| r.event == "request")
                .all(|r| r.outcome.result != "permit" && !r.outcome.reason.starts_with("tool")),
            "{reasons:?}"
        );
    }
}

#[tokio::test]
async fn a_cited_configured_call_carries_the_task_into_its_obligation() {
    let mut w = tool_world("tool771-task");
    let (ca, runner) = ordered(&mut w, runner::Script::default());
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    let records = Records::new(0);
    let raw = w
        .agent_raw(
            "hobi",
            cargo_argv("sentinel-771-open", &["build"]),
            Some(id),
            &records,
        )
        .await;
    let mut cursor = &raw[..];
    let frame = common::read_answer(&mut cursor, 1 << 20).await.unwrap();
    let answer = maknae_proto::decode_response(&frame).unwrap();
    assert!(
        matches!(answer.result, RespResult::Ok(Payload::RunStarted { .. })),
        "{answer:?} {:?}",
        reasons(&records)
    );
    assert_eq!(answer.obligations, None);
    let [order] = runner.seen(|s| s.orders.clone()).try_into().unwrap();
    let ob = order.obligation;
    assert_eq!(
        ob.params.get("task"),
        Some(&maknae_proto::WireAttr::Str(id.to_string()))
    );
    assert_eq!(
        ob.params.get("subject.uid"),
        Some(&maknae_proto::WireAttr::Int(i64::from(HOBI_UID)))
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    assert_eq!(
        maknae_vault::launch_sig::verify_launch(
            &ca.trust(),
            maknae_vault::test_pki::TRUST_DOMAIN,
            &ob,
            now
        ),
        Ok(())
    );
    let recs = tool_records(&records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    let Some(maknae_proto::WireAttr::Str(invocation)) = ob.params.get("invocation.id") else {
        panic!("{ob:?}");
    };
    assert_eq!(
        (
            recs[0].outcome.result.as_str(),
            recs[0].object.as_deref(),
            recs[0].subject.agent.as_deref(),
            recs[0].subject.task_id.clone(),
            recs[0].subject.tasker.clone(),
        ),
        (
            "permit",
            Some(invocation.as_str()),
            Some("hobi"),
            Some(id.to_string()),
            Some(format!("uid:{}", w.me)),
        )
    );
}

/// The real composition, whose first pin waits for `release`, after saying so on `entered`.
struct HoldsTheFirstPin {
    inner: Arc<maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>>,
    entered: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl maknae_security::Authorizer for HoldsTheFirstPin {
    fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
        self.inner.decide(req)
    }
    fn decide_reporting_role(
        &self,
        req: &maknae_security::Request,
    ) -> (maknae_security::Verdict, Option<&'static str>) {
        self.inner.decide_reporting_role(req)
    }
    fn decide_cited(&self, req: &maknae_security::Request) -> maknae_security::Decided {
        self.inner.decide_cited(req)
    }
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        self.inner.decide_cited_all(reqs)
    }
    fn subjects(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
        self.inner.subjects()
    }
}

impl maknae_kernel::SensitiveNow for HoldsTheFirstPin {
    fn sensitive_now(&self) -> Arc<maknae_config::SensitiveList> {
        self.inner.sensitive_now()
    }
}

impl maknae_kernel::CatalogNow for HoldsTheFirstPin {
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<
        Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        self.inner.catalog_now(uid, forges)
    }
    fn catalog_stamp(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        self.inner.catalog_stamp(uid, forges)
    }
    fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        self.inner.forge_credentials(agent_uid)
    }
    fn with_pinned_tools(&self, f: &mut dyn FnMut(Option<&maknae_kernel::PinnedTools<'_>>)) {
        if let Some(entered) = self.entered.lock().unwrap().take() {
            entered.send(()).unwrap();
            let _ = self
                .release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
        }
        self.inner.with_pinned_tools(f)
    }
}

/// A second call cites the task while the first holds hobi's decision slot; the task stops
/// before either is ordered, so the first, though decided, is refused before its order and
/// the second is refused at its decision.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_stopped_while_its_call_waits_to_be_decided_is_issued_nothing() {
    let mut w = tool_world("tool771-stopped-waiting");
    let (_ca, runner) = ordered(&mut w, runner::Script::default());
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    let pdp = Arc::new(HoldsTheFirstPin {
        inner: Arc::clone(&w.pdp),
        entered: std::sync::Mutex::new(Some(entered_tx)),
        release: std::sync::Mutex::new(release_rx),
    });
    let w = Arc::new(w);
    let call = |records: Arc<Records>| {
        let (w, pdp) = (Arc::clone(&w), Arc::clone(&pdp));
        tokio::spawn(async move {
            w.agent_as(
                &pdp,
                "hobi",
                cargo_argv("sentinel-771-open", &["build"]),
                Some(id),
                &records,
            )
            .await
        })
    };
    let acted = w.store().hot(&id).unwrap().actions;
    let (first_records, second_records) = (Records::new(0), Records::new(0));
    let first = call(Arc::clone(&first_records));
    tokio::task::spawn_blocking(move || entered.recv_timeout(Duration::from_secs(5)))
        .await
        .unwrap()
        .expect("the first call reaches its decision");
    let second = call(Arc::clone(&second_records));
    let waited = tokio::time::timeout(Duration::from_secs(5), async {
        while w.store().hot(&id).unwrap().actions < acted + 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "the second call cites the working task");
    w.store().stop(&id, &Tasker::Uid(w.me)).unwrap();
    release.send(()).unwrap();
    let first = first.await.unwrap();
    assert!(first.as_ref().is_some_and(unauthorized), "{first:?}");
    let decided: Vec<_> = tool_records(&first_records)
        .iter()
        .map(|r| (r.outcome.result.clone(), r.outcome.reason.clone()))
        .collect();
    assert_eq!(
        decided.last().map(|(r, why)| (r.as_str(), why.as_str())),
        Some(("deny", "tool.invoke: the cited task is no longer working")),
        "{decided:?}"
    );
    assert_eq!(decided[0].0, "permit", "{decided:?}");
    assert_eq!(runner.seen(|s| s.orders.len()), 0);
    let second = second.await.unwrap();
    assert!(second.as_ref().is_some_and(unauthorized), "{second:?}");
    let recs = tool_records(&second_records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        (
            recs[0].outcome.result.as_str(),
            recs[0].outcome.reason.as_str(),
            recs[0].outcome.posture.as_str(),
            recs[0].subject.task_id.clone(),
        ),
        (
            "deny",
            "tool.invoke: the cited task is no longer working",
            "unauthorized",
            Some(id.to_string()),
        )
    );
}

const HOST_771: &str = "git.sentinel-771.example";

/// hobi's claimed task under `tool_world`, bound to `repos` on one forge, signed by `ca`.
async fn bound_tool_task(
    tag: &str,
    repos: &[&str],
) -> (
    World,
    maknae_vault::test_pki::TestCa,
    runner::Runner,
    TaskId,
) {
    let mut w = tool_world(tag);
    let (ca, runner) = ordered(&mut w, runner::Script::default());
    w.forges = maknae_config::forges_from_section(Some(
        &maknae_config::load_str(&format!(
            "- {{ name: sentinel-771-forge, kind: git, host: {HOST_771}, provider: gitlab }}\n"
        ))
        .unwrap(),
    ))
    .unwrap();
    let Verb::TaskSubmit { mut task, .. } = submit("hobi", "sentinel-771-ask") else {
        unreachable!()
    };
    task.bindings = repos
        .iter()
        .map(|repo| {
            maknae_proto::BindingRequest::Git(maknae_proto::GitRef {
                server: HOST_771.into(),
                base: (*repo).into(),
                change: Some(5),
            })
        })
        .collect();
    let records = Records::new(0);
    let view = match w
        .ask_with(
            Verb::TaskSubmit {
                task,
                forge_tokens: maknae_proto::ForgeTokens::default(),
            },
            &records,
        )
        .await
    {
        RespResult::Ok(Payload::TaskAccepted(v)) => v,
        other => panic!("{other:?}: {:?}", reasons(&records)),
    };
    let id = view.task.to_id();
    assert_eq!(w.claimed("hobi").await, id);
    (w, ca, runner, id)
}

fn view_issue(slots: Vec<(&str, maknae_proto::SlotValue)>) -> Verb {
    configured_call("sentinel-771-issues", "gh", "issue.view", slots)
}

fn number(n: &str) -> (&'static str, maknae_proto::SlotValue) {
    ("number", maknae_proto::SlotValue::Text(secret(n)))
}

#[tokio::test]
async fn a_bound_shape_call_answers_a_signed_launch_of_its_rendered_argv() {
    const REPO: &str = "sentinel-771/alpha";
    let (w, ca, runner, id) = bound_tool_task("tool771-shape", &[REPO]).await;
    for (case, slots) in [
        (
            "selected",
            vec![
                number("7"),
                (
                    maknae_proto::tool::BINDING_SLOT,
                    maknae_proto::SlotValue::Integer(0),
                ),
            ],
        ),
        ("the only binding", vec![number("7")]),
    ] {
        let records = Records::new(0);
        let raw = w
            .agent_raw("hobi", view_issue(slots), Some(id), &records)
            .await;
        let mut cursor = &raw[..];
        let frame = common::read_answer(&mut cursor, 1 << 20).await.unwrap();
        let answer = maknae_proto::decode_response(&frame).unwrap();
        let RespResult::Ok(Payload::RunStarted {
            invocation: started,
            ..
        }) = &answer.result
        else {
            panic!("{case}: {answer:?} {:?}", tool_records(&records));
        };
        assert_eq!(answer.obligations, None, "{case}");
        let order = runner.seen(|s| s.orders.last().cloned()).expect("ordered");
        assert_eq!(order.invocation, *started, "{case}");
        let identity = order.proxy.expect("a proxy identity");
        let ob = order.obligation;
        assert_eq!(
            ob.params.get("argv"),
            Some(&maknae_proto::WireAttr::List(
                ["issue", "view", "7", "-R", REPO]
                    .map(String::from)
                    .to_vec()
            )),
            "{case}"
        );
        assert_eq!(
            ob.params.get("shape"),
            Some(&maknae_proto::WireAttr::Str("issue.view".into()))
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        assert_eq!(
            maknae_vault::launch_sig::verify_launch(
                &ca.trust(),
                maknae_vault::test_pki::TRUST_DOMAIN,
                &ob,
                now
            ),
            Ok(()),
            "{case}"
        );
        let Some(maknae_proto::WireAttr::Str(invocation)) = ob.params.get("invocation.id") else {
            panic!("{ob:?}");
        };
        let recs = tool_records(&records);
        assert_eq!(recs.len(), 1, "{case}: {recs:?}");
        assert_eq!(
            (
                recs[0].outcome.result.as_str(),
                recs[0].outcome.reason.as_str(),
                recs[0].object.as_deref(),
                recs[0].subject.task_id.clone(),
                recs[0].rule.as_ref().map(|r| r.key.as_str()),
            ),
            (
                "permit",
                "authorized",
                Some(invocation.as_str()),
                Some(id.to_string()),
                Some("rule:agents.hobi.permissions:allow:0"),
            ),
            "{case}"
        );
        let grant = w
            .agents
            .proxies
            .resolve(&identity, std::time::SystemTime::now())
            .expect("the identity resolves");
        assert_eq!(grant.invocation.to_hex(), *invocation, "{case}");
        assert_eq!(grant.run_as_uid, uid_of("hobi"), "{case}");
        assert_eq!(
            grant
                .sites
                .iter()
                .map(|s| s.canonical())
                .collect::<Vec<_>>(),
            ["api.github.com", "github.com"],
            "{case}"
        );
        assert!(
            matches!(&grant.stamp, maknae_kernel::GrantStamp::Agent { agent, task: Some(t) }
                if agent.as_str() == "hobi" && t.id == id),
            "{case}: {:?}",
            grant.stamp
        );
        let spread = format!("{ob:?} {recs:?} {raw:?}");
        assert!(!spread.contains(identity.as_str()), "{case}");
    }
}

#[tokio::test]
async fn a_shape_call_on_two_bindings_must_select_one() {
    let (w, _ca, runner, id) =
        bound_tool_task("tool771-two", &["sentinel-771/alpha", "sentinel-771/beta"]).await;
    let unknown = w
        .agent_raw(
            "hobi",
            cargo_argv("sentinel-771-nope", &["build"]),
            Some(id),
            &Records::new(0),
        )
        .await;
    let records = Records::new(0);
    let bytes = w
        .agent_raw("hobi", view_issue(vec![number("7")]), Some(id), &records)
        .await;
    assert_eq!(bytes, unknown);
    let recs = tool_records(&records);
    assert_eq!(recs.len(), 1, "{recs:?}");
    assert_eq!(
        (
            recs[0].outcome.result.as_str(),
            recs[0].outcome.reason.as_str()
        ),
        (
            "deny",
            "tool: malformed request: the work has 2 bindings; the call must select one"
        )
    );
    let records = Records::new(0);
    let selected = vec![
        number("7"),
        (
            maknae_proto::tool::BINDING_SLOT,
            maknae_proto::SlotValue::Integer(1),
        ),
    ];
    let raw = w
        .agent_raw("hobi", view_issue(selected), Some(id), &records)
        .await;
    let mut cursor = &raw[..];
    let frame = common::read_answer(&mut cursor, 1 << 20).await.unwrap();
    let answer = maknae_proto::decode_response(&frame).unwrap();
    let shown = format!("{answer:?} {:?}", tool_records(&records));
    assert!(
        matches!(answer.result, RespResult::Ok(Payload::RunStarted { .. })),
        "{shown}"
    );
    let [order] = runner.seen(|s| s.orders.clone()).try_into().unwrap();
    let ob = order.obligation;
    assert_eq!(
        ob.params.get("argv"),
        Some(&maknae_proto::WireAttr::List(
            ["issue", "view", "7", "-R", "sentinel-771/beta"]
                .map(String::from)
                .to_vec()
        ))
    );
}

#[tokio::test]
async fn a_lapsed_lease_closes_the_task_with_agent_lost() {
    let w = world("lapsed", "user", true);
    let id = w.submit("hobi", "a").await;
    let queued = w.submit("hobi", "b").await;
    assert_eq!(w.claimed("hobi").await, id);
    let lease = CLAIM_LEASE.as_secs() as i64;
    w.clock.set(T0 + lease);
    assert!(w.store().sweep().is_empty());
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Working);
    w.clock.set(T0 + lease + 1);
    let said = w.store().sweep();
    let rec = w.store().record(&id).unwrap();
    assert_eq!(
        (rec.state, rec.close),
        (TaskState::Closed, Some(TaskClose::AgentLost))
    );
    assert_eq!(
        w.store().record(&queued).unwrap().state,
        TaskState::Queued,
        "a queued task holds no lease"
    );
    assert_eq!(closes(&said), vec![(id, TaskClose::AgentLost)]);
    assert!(w.store().sweep().is_empty(), "closed once");
    let page = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&page), vec![id]);
    assert_eq!(page.entries[0].close, Some(TaskClose::AgentLost));
    assert!(
        page.entries[0].text.expose().is_empty(),
        "the kernel writes no report text"
    );
    assert_eq!(page.entries[0].at_secs, T0 + lease + 1);
    assert!(
        w.cannot_cite("hobi", Verb::Ping, id).await,
        "the closed task is no longer citable"
    );
}

#[tokio::test]
async fn a_working_task_survives_restart_and_is_reclaimable() {
    let w = world("restart", "user", true);
    let id = w.submit("hobi", "sentinel-628-restart").await;
    assert_eq!(w.claimed("hobi").await, id);
    w.clock.set(T0 + 50);
    w.agent("hobi", Verb::Ping, Some(id)).await;
    w.store().sweep();
    let lease = CLAIM_LEASE.as_secs() as i64;
    w.clock.set(T0 + 10 * lease);
    let w = w.restarted();
    let hot = w.store().hot(&id).unwrap();
    assert_eq!(
        (hot.actions, hot.last_action, hot.lease_until),
        (1, Some(T0 + 50), T0 + 11 * lease),
        "the counters are stored; the lease runs from the restart"
    );
    w.store().retain_enrolled(&*w.agents.view);
    w.store().sweep();
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Working);
    let (task, _) = w.claim("hobi").await.expect("the working task again");
    assert_eq!(task.task.task_id, id);
    let maknae_proto::Ask::Prompt { prompt } = &task.task.ask;
    assert_eq!(prompt.expose(), "sentinel-628-restart");
    assert!(matches!(
        w.agent_reports("hobi", &id, "done").await,
        RespResult::Ok(Payload::TaskAcknowledged(_))
    ));
}

#[tokio::test]
async fn deenrolling_an_agent_closes_its_tasks_once() {
    let w = world("deenroll", "user", true);
    let reported = w.mine("hobi");
    w.working(&reported);
    w.report(&reported, "kept");
    let working = w.mine("hobi");
    w.working(&working);
    let queued = w.theirs("hobi");
    let sugas = w.mine("suga");
    assert!(w
        .store()
        .retain_enrolled(&only(&[("hobi", HOBI_UID), ("suga", SUGA_UID)]))
        .is_empty());
    let mut closed = closes(&w.store().retain_enrolled(&only(&[("suga", SUGA_UID)])));
    closed.sort_by_key(|c| c.0);
    let mut want = vec![
        (working, TaskClose::AgentGone),
        (queued, TaskClose::AgentGone),
    ];
    want.sort_by_key(|c| c.0);
    assert_eq!(closed, want);
    for id in [working, queued] {
        let rec = w.store().record(&id).unwrap();
        assert_eq!(
            (rec.state, rec.close),
            (TaskState::Closed, Some(TaskClose::AgentGone))
        );
        assert!(rec
            .report
            .as_ref()
            .is_some_and(|(t, _)| t.expose().is_empty()));
    }
    let before = w.store().record(&working).unwrap().rseq;
    assert_eq!(
        w.store().record(&reported).unwrap().state,
        TaskState::Reported
    );
    assert_eq!(w.store().record(&sugas).unwrap().state, TaskState::Queued);
    assert!(w
        .store()
        .retain_enrolled(&only(&[("suga", SUGA_UID)]))
        .is_empty());
    assert!(w.store().purge_agent(&hobi()).is_empty());
    assert_eq!(
        closes(&w.store().retain_enrolled(&only(&[]))),
        vec![(sugas, TaskClose::AgentGone)],
        "hobi's tasks are closed once"
    );
    assert_eq!(w.store().record(&working).unwrap().rseq, before);
    let reopened = w.restarted();
    assert_eq!(
        reopened.store().record(&working).unwrap().close,
        Some(TaskClose::AgentGone),
        "the close is stored"
    );
}

#[tokio::test]
async fn reenrolling_under_a_new_uid_never_closes_the_new_tasks() {
    const AGAIN: u32 = 12_201;
    let w = world("reenroll", "user", true);
    let old = w.mine("hobi");
    w.working(&old);
    let old_queued = w.mine("hobi");
    let renamed = only(&[("hobi", AGAIN), ("suga", SUGA_UID)]);
    w.store()
        .retain_enrolled(&only(&[("hobi", HOBI_UID), ("suga", SUGA_UID)]));
    let new = w.insert("hobi", AGAIN, Tasker::Uid(w.me));
    w.store().mark_unenrolled(&renamed);
    let later = w.insert("hobi", AGAIN, Tasker::Uid(w.me));
    let mut closed = closes(&w.store().retain_enrolled(&renamed));
    let generation = w.store().generation(&hobi());
    assert!(w.store().retain_enrolled(&renamed).is_empty());
    assert_eq!(
        w.store().generation(&hobi()),
        generation,
        "the closed tasks of the old uid make nothing stale"
    );
    closed.sort_by_key(|c| c.0);
    let mut want = vec![
        (old, TaskClose::AgentGone),
        (old_queued, TaskClose::AgentGone),
    ];
    want.sort_by_key(|c| c.0);
    assert_eq!(closed, want, "each old task once, the new task never");
    for id in [new, later] {
        assert_eq!(w.store().record(&id).unwrap().state, TaskState::Queued);
    }
    assert_eq!(
        w.store().claim(
            &hobi(),
            HOBI_UID,
            &FixedSigner,
            &only(&[]),
            standing(&w, HOBI_UID).as_ref(),
        ),
        Ok(Claimed::Idle),
        "the old uid is handed nothing"
    );
    match w.store().claim(
        &hobi(),
        AGAIN,
        &FixedSigner,
        &only(&[]),
        standing(&w, AGAIN).as_ref(),
    ) {
        Ok(Claimed::Delivered { signed, .. }) => assert_eq!(signed.task.task_id, new),
        other => panic!("{other:?}"),
    }
    assert!(w.store().retain_enrolled(&renamed).is_empty());
    assert_eq!(w.store().record(&new).unwrap().state, TaskState::Working);
}

#[tokio::test]
async fn an_agent_deenrolled_while_down_is_closed_before_it_can_claim() {
    let w = world("down", "user", true);
    let working = w.submit("hobi", "a").await;
    let queued = w.submit("hobi", "b").await;
    assert_eq!(w.claimed("hobi").await, working);
    let w = w.restarted();
    assert_eq!(
        w.store().record(&working).unwrap().state,
        TaskState::Working
    );
    let mut closed = closes(&w.store().retain_enrolled(&only(&[("suga", SUGA_UID)])));
    closed.sort_by_key(|c| c.0);
    let mut want = vec![
        (working, TaskClose::AgentGone),
        (queued, TaskClose::AgentGone),
    ];
    want.sort_by_key(|c| c.0);
    assert_eq!(closed, want);
    assert!(
        w.claim("hobi").await.is_none(),
        "enrolled again under the same uid, it is handed neither"
    );
    assert!(
        w.cannot_cite("hobi", Verb::Ping, working).await,
        "nor may it cite the closed task"
    );
    let w = w.restarted();
    assert!(w.claim("hobi").await.is_none(), "nor after another restart");
}

#[tokio::test]
async fn a_close_owed_by_deenrollment_is_refused_to_the_agent_before_any_writer_runs() {
    let w = world("owed-close", "user", true);
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    w.store().mark_unenrolled(&only(&[("suga", SUGA_UID)]));
    assert_eq!(
        w.store().record(&id).unwrap().state,
        TaskState::Working,
        "nothing is recorded yet, so nothing is closed"
    );
    assert!(w.cannot_cite("hobi", Verb::Ping, id).await, "not citable");
    assert!(matches!(
        w.beat("hobi", 0).await,
        RespResult::Ok(Payload::TaskIdle)
    ));
    assert!(w.claim("hobi").await.is_none());
    w.store().pass();
    assert_eq!(
        w.store().record(&id).unwrap().state,
        TaskState::Working,
        "a writer passing closes nothing: no record has been made"
    );
    assert!(w.claim("hobi").await.is_none());
    assert_eq!(
        closes(&w.store().close_all_due()),
        vec![(id, TaskClose::AgentGone)]
    );
    assert_eq!(
        w.store().record(&id).unwrap().close,
        Some(TaskClose::AgentGone)
    );
}

#[tokio::test]
async fn nothing_is_redelivered_after_a_kernel_close() {
    let w = world("no-redelivery", "user", true);
    let lost = w.submit("hobi", "a").await;
    let gone = w.submit("hobi", "b").await;
    assert_eq!(w.claimed("hobi").await, lost);
    w.clock.set(T0 + CLAIM_LEASE.as_secs() as i64 + 1);
    w.store().sweep();
    assert_eq!(
        w.claimed("hobi").await,
        gone,
        "the lost task is not handed out again"
    );
    w.store().retain_enrolled(&only(&[("suga", SUGA_UID)]));
    assert!(w.claim("hobi").await.is_none());
    let w = w.restarted();
    assert!(w.claim("hobi").await.is_none(), "nor after a restart");
    for id in [lost, gone] {
        assert_eq!(w.store().record(&id).unwrap().state, TaskState::Closed);
    }
}

#[tokio::test]
async fn a_heartbeat_after_stop_tells_the_agent_it_was_stopped() {
    let w = world("beat-stopped", "user", true);
    let earlier = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, earlier);
    w.agent_reports("hobi", &earlier, "done").await;
    assert!(
        matches!(w.beat("hobi", 0).await, RespResult::Ok(Payload::TaskIdle)),
        "a reported task is not a stop"
    );
    let id = w.submit("hobi", "b").await;
    w.submit("hobi", "c").await;
    assert_eq!(w.claimed("hobi").await, id);
    w.ask(Verb::TaskStop { task: r(&id) }).await;
    match w.beat("hobi", 0).await {
        RespResult::Ok(Payload::TaskState(v)) => {
            assert_eq!(v.task, r(&id));
            assert_eq!(
                (v.state, v.close),
                (TaskState::Closed, Some(TaskClose::Stopped))
            );
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_heartbeat_after_the_closed_record_is_gone_answers_idle() {
    let w = world("beat-gone", "user", true);
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    w.ask(Verb::TaskStop { task: r(&id) }).await;
    let page = reports(w.ask(collect("hobi", None)).await);
    reports(
        w.ask(collect("hobi", Some(page.entries[0].cursor.seq())))
            .await,
    );
    assert!(w.store().record(&id).is_none());
    assert!(matches!(
        w.beat("hobi", 0).await,
        RespResult::Ok(Payload::TaskIdle)
    ));
    assert!(matches!(
        w.beat("suga", 3).await,
        RespResult::Ok(Payload::TaskIdle)
    ));
}

#[tokio::test]
async fn a_caller_collects_agent_gone_notices_after_deenrollment() {
    let w = world("gone-notices", "user", true);
    let working = w.submit("hobi", "a").await;
    let queued = w.submit("hobi", "b").await;
    w.theirs("hobi");
    assert_eq!(w.claimed("hobi").await, working);
    w.clock.set(T0 + 9);
    w.store().retain_enrolled(&only(&[("suga", SUGA_UID)]));
    let listed = page(w.ask(list("hobi", None)).await);
    assert!(listed
        .entries
        .iter()
        .all(|v| (v.state, v.close) == (TaskState::Closed, Some(TaskClose::AgentGone))));
    let page = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&page), vec![working, queued]);
    for e in &page.entries {
        assert_eq!(e.close, Some(TaskClose::AgentGone));
        assert!(e.text.expose().is_empty());
        assert_eq!(e.at_secs, T0 + 9);
    }
    let upto = page.entries[1].cursor.seq();
    assert!(reports(w.ask(collect("hobi", Some(upto))).await)
        .entries
        .is_empty());
    assert!(w.store().record(&working).is_none(), "acknowledged");
}

#[tokio::test]
async fn pending_records_are_invisible_to_claim_list_and_status() {
    let w = world("pending", "user", true);
    let sub = match submit("hobi", "unconfirmed") {
        Verb::TaskSubmit { task, .. } => task,
        _ => unreachable!(),
    };
    let pending = w
        .store()
        .mint(
            &FixedSigner,
            &*w.agents.view,
            maknae_kernel::Enrolled {
                generation: w.store().generation(&hobi()),
                agent_uid: HOBI_UID,
            },
            Tasker::Uid(w.me),
            None,
            sub,
            Vec::new(),
            0,
        )
        .unwrap()
        .task
        .task_id;
    assert!(w.store().record(&pending).is_none());
    assert!(w.claim("hobi").await.is_none());
    assert!(matches!(
        w.beat("hobi", 0).await,
        RespResult::Ok(Payload::TaskIdle)
    ));
    assert!(page(w.ask(list("hobi", None)).await).entries.is_empty());
    assert!(unauthorized(
        &w.ask(Verb::TaskStatus { task: r(&pending) }).await
    ));
    assert!(reports(w.ask(collect("hobi", None)).await)
        .entries
        .is_empty());
    w.clock.set(T0 + 100 * REPORT_HOLD.as_secs() as i64);
    assert!(w.store().sweep().is_empty());
    assert_eq!(w.store().count_for_test(), 1, "still awaiting its confirm");
    assert!(
        w.store()
            .retain_enrolled(&only(&[("suga", SUGA_UID)]))
            .is_empty(),
        "never a task, so never closed"
    );
    assert_eq!(w.store().count_for_test(), 0, "withdrawn with its agent");
}

#[tokio::test]
async fn an_agent_tasks_another_only_with_its_own_grant_and_the_targets_taskers() {
    for (tag, hobi_policy, suga_policy, accepted, cause) in [
        ("neither", UNGRANTED, PLAIN, false, "session.task is not in"),
        ("grant", GRANTED, PLAIN, false, "is not a tasker"),
        (
            "taskers",
            UNGRANTED,
            TASKED_BY_HOBI,
            false,
            "session.task is not in",
        ),
        ("both", GRANTED, TASKED_BY_HOBI, true, ""),
    ] {
        let w = world_with(
            &format!("a2a-{tag}"),
            "user",
            true,
            hobi_policy,
            suga_policy,
        );
        let parent = w.submit("hobi", "parent").await;
        assert_eq!(
            w.claimed("hobi").await,
            parent,
            "{tag}: claiming needs no grant"
        );
        let records = Records::new(0);
        let got = w
            .agent_with("hobi", submit("suga", "sub"), Some(parent), &records)
            .await
            .unwrap();
        match accepted {
            true => {
                let RespResult::Ok(Payload::TaskAccepted(v)) = got else {
                    panic!("{tag}: {got:?} {:?}", reasons(&records));
                };
                let rec = w.store().record(&v.task.to_id()).unwrap();
                assert_eq!(
                    rec.parent,
                    Some(parent),
                    "under resolves to the claimed parent"
                );
                assert_eq!(
                    rec.tasker,
                    Tasker::Agent {
                        agent: "hobi".into(),
                        uid: HOBI_UID
                    }
                );
            }
            false => {
                assert!(unauthorized(&got), "{tag}: {got:?}");
                assert!(
                    reasons(&records)
                        .iter()
                        .any(|t| t.starts_with("deny") && t.contains(cause)),
                    "{tag}: {:?}",
                    reasons(&records)
                );
                assert!(w
                    .store()
                    .queue(&maknae_config::AgentId::parse("suga").unwrap())
                    .is_empty());
            }
        }
    }
}

#[tokio::test]
async fn the_submitting_agent_can_stop_and_add_to_its_sub_task() {
    let w = world_with("sub-owner", "user", true, GRANTED, TASKED_BY_HOBI);
    let parent = w.submit("hobi", "parent").await;
    assert_eq!(w.claimed("hobi").await, parent);
    let sub = match w.agent("hobi", submit("suga", "sub"), Some(parent)).await {
        RespResult::Ok(Payload::TaskAccepted(v)) => v.task.to_id(),
        other => panic!("{other:?}"),
    };
    assert_eq!(w.claimed("suga").await, sub);
    let added = w
        .agent(
            "hobi",
            Verb::TaskAdd {
                task: r(&sub),
                text: secret("sentinel-628-more"),
                bindings: vec![],
                forge_tokens: maknae_proto::ForgeTokens::default(),
            },
            Some(parent),
        )
        .await;
    assert!(
        matches!(added, RespResult::Ok(Payload::TaskAcknowledged(_))),
        "{added:?}"
    );
    assert_eq!(
        follow_ups(w.beat("suga", 0).await),
        (0, vec!["sentinel-628-more".to_string()])
    );
    assert!(
        unauthorized(&w.ask(Verb::TaskStop { task: r(&sub) }).await),
        "the person is not the sub-task's tasker"
    );
    assert!(
        unauthorized(
            &w.agent("hobi", Verb::TaskStatus { task: r(&sub) }, None)
                .await
        ),
        "an uncited status does not reach a sub-task"
    );
    let status = w
        .agent("hobi", Verb::TaskStatus { task: r(&sub) }, Some(parent))
        .await;
    assert!(
        matches!(status, RespResult::Ok(Payload::TaskState(v)) if v.state == TaskState::Working)
    );
    let stopped = w
        .agent("hobi", Verb::TaskStop { task: r(&sub) }, Some(parent))
        .await;
    assert!(
        matches!(&stopped, RespResult::Ok(Payload::TaskAcknowledged(v)) if v.close == Some(TaskClose::Stopped)),
        "{stopped:?}"
    );
    assert!(matches!(
        w.beat("suga", 1).await,
        RespResult::Ok(Payload::TaskState(v)) if v.close == Some(TaskClose::Stopped)
    ));
    let page = reports(w.agent("hobi", collect("suga", None), Some(parent)).await);
    assert_eq!(
        report_ids(&page),
        vec![sub],
        "held for the submitting agent under its parent"
    );
    w.ask(Verb::TaskStop { task: r(&parent) }).await;
    let said = w.store().sweep();
    assert!(
        said.iter()
            .any(|d| d.task == sub && d.parent == Some(parent) && d.why == DueFor::Orphaned),
        "{said:?}"
    );
    assert!(
        w.store().record(&sub).is_none(),
        "once its parent ends, no tasker can collect the stop notice, and it is removed"
    );
}

#[tokio::test]
async fn an_uncollected_report_expires_after_the_hold() {
    let w = world("expiry", "user", true);
    let id = w.submit("hobi", "a").await;
    let stopped = w.submit("hobi", "b").await;
    let live = w.submit("hobi", "c").await;
    assert_eq!(w.claimed("hobi").await, id);
    w.agent_reports("hobi", &id, "never collected").await;
    assert_eq!(w.claimed("hobi").await, stopped);
    w.clock.set(T0 + 10);
    w.ask(Verb::TaskStop { task: r(&stopped) }).await;
    let hold = REPORT_HOLD.as_secs() as i64;
    assert_eq!(hold, 30 * 24 * 60 * 60);
    w.clock.set(T0 + hold - 1);
    assert!(w.store().sweep().is_empty());
    assert!(w.store().record(&id).is_some());
    w.clock.set(T0 + hold);
    let said = w.store().sweep();
    assert!(w.store().record(&id).is_none());
    assert!(!w.blobs.has(&id.to_string()));
    assert!(
        w.store().record(&stopped).is_some(),
        "its hold began ten seconds later"
    );
    assert_eq!(
        said,
        vec![Due {
            task: id,
            agent: hobi(),
            tasker: Tasker::Uid(w.me),
            parent: None,
            why: DueFor::Expiry,
            recorded: false
        }]
    );
    assert_eq!(
        report_ids(&reports(w.ask(collect("hobi", None)).await)),
        vec![stopped]
    );
    w.clock.set(T0 + hold + 10);
    w.store().sweep();
    assert!(
        w.store().record(&stopped).is_none(),
        "a close notice expires too"
    );
    assert_eq!(
        w.store().record(&live).unwrap().state,
        TaskState::Queued,
        "a task never expires on a clock"
    );
    assert!(w.restarted().store().record(&id).is_none());
}

#[tokio::test]
async fn a_full_size_task_round_trips_within_the_frame_caps() {
    let w = world("full-size", "user", true);
    let max = w.cfg.prompt_max_bytes;
    assert!(unauthorized(
        &w.ask(submit("hobi", &"p".repeat(max + 1))).await
    ));
    let id = w.submit("hobi", &"p".repeat(max)).await;
    let raw = w.agent_raw("hobi", CLAIM, None, &Records::new(0)).await;
    assert!(
        raw.len() <= maknae_proto::prompt_response_cap(max) + 4,
        "{}",
        raw.len()
    );
    let mut cursor = &raw[..];
    let frame = common::read_answer(&mut cursor, 1 << 20).await.unwrap();
    let RespResult::Ok(Payload::TaskDelivered(d)) =
        maknae_proto::decode_response(&frame).unwrap().result
    else {
        panic!("not delivered");
    };
    let signed: maknae_proto::SignedTask = ciborium::from_reader(d.signed.0.as_slice()).unwrap();
    let maknae_proto::Ask::Prompt { prompt } = &signed.task.ask;
    assert_eq!((signed.task.task_id, prompt.expose().len()), (id, max));
    assert!(matches!(
        w.agent_reports("hobi", &id, &"r".repeat(max)).await,
        RespResult::Ok(Payload::TaskAcknowledged(_))
    ));
    let page = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(page.entries[0].text.expose().len(), max);
}

#[tokio::test]
async fn a_started_task_is_delivered_fresh_until_a_request_cites_it() {
    let w = world("claim-fresh", "user", true);
    let id = w.submit("hobi", "a").await;
    for (cite, fresh) in [(false, true), (true, true), (false, false)] {
        match w.agent("hobi", CLAIM, None).await {
            RespResult::Ok(Payload::TaskDelivered(d)) => assert_eq!(d.fresh, fresh),
            other => panic!("claim: {other:?}"),
        }
        if cite {
            assert!(matches!(
                w.agent("hobi", Verb::Ping, Some(id)).await,
                RespResult::Ok(_)
            ));
        }
    }
}

#[tokio::test]
async fn a_claim_names_its_run_and_a_released_task_a_higher_one() {
    let w = world("claim-run", "user", true);
    let id = w.submit("hobi", "a").await;
    let run = |answer| match answer {
        RespResult::Ok(Payload::TaskDelivered(d)) => d.run,
        other => panic!("claim: {other:?}"),
    };
    assert_eq!(run(w.agent("hobi", CLAIM, None).await), 1);
    w.store().mark_unenrolled(&containing(&w, &[w.me]));
    w.store().sweep();
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Held);
    w.store().release(&id, &everyone()).unwrap();
    assert_eq!(run(w.agent("hobi", CLAIM, None).await), 2);
}

#[tokio::test]
async fn a_claim_whose_run_is_stopped_before_its_delivery_is_written_is_refused() {
    let w = world("claim-stopped", "user", true);
    let id = w.submit("hobi", "a").await;
    let records = Records::new(0);
    let (store, desired) = (Arc::clone(&w.agents.tasks), Arc::clone(&w.agents.desired));
    let (view, me) = (Arc::clone(&w.agents.view), w.me);
    let retired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = Arc::clone(&retired);
    records.during("delivered", move || {
        store.stop(&id, &Tasker::Uid(me)).unwrap();
        desired.refresh(&store, &*view);
        let hobi = maknae_kernel::desired::Component::Agent {
            agent: hobi(),
            uid: HOBI_UID,
        };
        let generation = desired.member(&hobi).unwrap().borrow().generation;
        desired.acknowledged(
            &hobi,
            &maknae_proto::desired::Ack {
                epoch: desired.epoch(),
                received: generation,
                applied: maknae_proto::desired::Applied::Through(generation),
            },
        );
        desired.refresh(&store, &*view);
        seen.store(
            desired.kernel().borrow().is_empty(),
            std::sync::atomic::Ordering::SeqCst,
        );
    });
    let got = w.agent_with("hobi", CLAIM, None, &records).await;
    assert!(
        retired.load(std::sync::atomic::Ordering::SeqCst),
        "the stop's cut has retired before the delivery"
    );
    assert!(got.as_ref().is_some_and(unauthorized), "{got:?}");
    let said = reasons(&records);
    assert!(
        said.iter().any(|r| r == "deny stopped (task-closed)"),
        "{said:?}"
    );
}

#[tokio::test]
async fn a_claim_or_report_whose_record_fails_is_refused_and_recorded() {
    let w = world("claim-audit", "user", true);
    let id = w.submit("hobi", "a").await;
    let raw = w.agent_raw("hobi", CLAIM, None, &Records::new(2)).await;
    assert!(raw.is_empty(), "no intent record, no claim");
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Queued);
    let records = Records::new(0);
    let got = w.agent_with("hobi", CLAIM, None, &records).await;
    assert!(matches!(
        got,
        Some(RespResult::Ok(Payload::TaskDelivered(_)))
    ));
    let recs = task_records(&records);
    let last = recs.last().unwrap();
    assert_eq!(last.subject.task_op.as_deref(), Some("claim"));
    assert_eq!(last.subject.agent.as_deref(), Some("hobi"));
    assert_eq!(last.subject.task_id, Some(id.to_string()));
    assert_eq!(last.subject.tasker, Some(format!("uid:{}", w.me)));
    assert_eq!(last.object, Some(format!("task:{id}")));
    assert_eq!(last.outcome.reason, "delivered");
    let raw = w
        .agent_raw(
            "hobi",
            Verb::TaskReport {
                text: secret("r"),
                seen_follow_ups: None,
            },
            Some(id),
            &Records::new(2),
        )
        .await;
    assert!(raw.is_empty(), "no intent record, no report");
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Working);
    let idle = Records::new(0);
    assert_eq!(
        w.agent_with("suga", CLAIM, None, &idle).await,
        Some(RespResult::Ok(Payload::TaskIdle))
    );
    assert!(reasons(&idle).is_empty(), "an idle claim writes no record");
}

#[tokio::test]
async fn a_claim_the_store_cannot_write_hands_out_nothing_and_is_held_back() {
    let w = world("claim-disk", "user", true);
    let id = w.submit("hobi", "a").await;
    w.blobs.fail(Some(maknae_kernel::Fail::Unsynced));
    let records = Records::new(0);
    let got = w.agent_with("hobi", CLAIM, None, &records).await.unwrap();
    assert!(unauthorized(&got), "{got:?}");
    let last = task_records(&records).pop().unwrap();
    assert_eq!(last.outcome.posture, "unavailable");
    assert!(
        last.outcome.reason.starts_with("outcome unknown: "),
        "{}",
        last.outcome.reason
    );
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Queued);
    let hot = w.store().hot(&id).unwrap();
    assert_eq!((hot.lease_until, hot.retry_after), (0, T0 + 1));
    w.blobs.fail(None);
    for _ in 0..3 {
        let held_back = Records::new(0);
        let got = w.agent_with("hobi", CLAIM, None, &held_back).await;
        assert!(
            matches!(got, Some(RespResult::Ok(Payload::TaskIdle))),
            "{got:?}"
        );
        assert!(
            reasons(&held_back).is_empty(),
            "inside the window: no intent, no outcome, and an idle answer writes no record"
        );
    }
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Queued);
    w.clock.set(T0 + 1);
    assert_eq!(
        w.claimed("hobi").await,
        id,
        "after the window it is handed out"
    );
    assert_eq!(w.store().hot(&id).unwrap().retry_after, 0);
}

#[tokio::test]
async fn a_cited_fs_list_counts_one_action() {
    let w = world("counted-list", "user", true);
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    std::fs::write(w.root.join("one"), b"1").unwrap();
    std::fs::write(w.root.join("two"), b"2").unwrap();
    let verb = Verb::FsList {
        path: w.root.to_str().unwrap().into(),
        after: None,
        conversation: None,
    };
    let _turn = common::fs_turn(&verb).await;
    let records = Records::new(0);
    w.agent_raw_delegating("hobi", verb, Some(id), &records, Some(&w.root))
        .await;
    assert!(
        records.snapshot().iter().any(|r| r.action == "fs.list"),
        "the list was served as a filesystem request"
    );
    assert_eq!(
        w.store().hot(&id).unwrap().actions,
        1,
        "one request, one action, however many entries it decides"
    );
}

#[tokio::test]
async fn a_close_the_disk_has_not_taken_is_shown_to_nobody() {
    let w = world("unstored-close", "user", true);
    let id = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, id);
    w.blobs.fail(Some(maknae_kernel::Fail::Records));
    assert_eq!(
        closes(&w.store().retain_enrolled(&only(&[("suga", SUGA_UID)]))),
        vec![(id, TaskClose::AgentGone)]
    );
    assert!(reports(w.ask(collect("hobi", None)).await)
        .entries
        .is_empty());
    let shown = match w.ask(Verb::TaskStatus { task: r(&id) }).await {
        RespResult::Ok(Payload::TaskState(v)) => v,
        other => panic!("{other:?}"),
    };
    assert_eq!((shown.state, shown.close), (TaskState::Working, None));
    assert_eq!(page(w.ask(list("hobi", None)).await).entries[0].close, None);
    assert!(matches!(
        w.beat("hobi", 0).await,
        RespResult::Ok(Payload::TaskIdle)
    ));
    assert!(
        w.claim("hobi").await.is_none(),
        "the agent is refused it all the same"
    );
    w.blobs.fail(None);
    assert!(w.store().close_all_due().is_empty(), "recorded once");
    let page = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&page), vec![id]);
    assert!(matches!(
        w.beat("hobi", 0).await,
        RespResult::Ok(Payload::TaskState(v)) if v.close == Some(TaskClose::AgentGone)
    ));
}

#[tokio::test]
async fn tombstones_do_not_count_against_a_re_enrolled_agents_queue() {
    let w = world("tombstones", "user", true);
    for _ in 0..maknae_kernel::MAX_LIVE_TASKS_PER_AGENT {
        w.theirs("hobi");
    }
    assert!(
        unauthorized(&w.ask(submit("hobi", "full")).await),
        "256 open tasks fill the queue"
    );
    w.store().retain_enrolled(&only(&[("suga", SUGA_UID)]));
    w.store()
        .retain_enrolled(&only(&[("hobi", HOBI_UID), ("suga", SUGA_UID)]));
    let id = w.submit("hobi", "new work").await;
    assert_eq!(w.claimed("hobi").await, id);
}

#[tokio::test]
async fn a_sub_tasks_records_name_the_sub_task_and_the_submitting_agent() {
    let w = world_with("sub-records", "user", true, GRANTED, TASKED_BY_HOBI);
    let parent = w.submit("hobi", "parent").await;
    assert_eq!(w.claimed("hobi").await, parent);
    let records = Records::new(0);
    let sub = match w
        .agent_with("hobi", submit("suga", "sub"), Some(parent), &records)
        .await
    {
        Some(RespResult::Ok(Payload::TaskAccepted(v))) => v.task.to_id(),
        other => panic!("{other:?}"),
    };
    let named = |reason: &str| {
        let rec = task_records(&records)
            .into_iter()
            .find(|r| r.outcome.reason == reason)
            .unwrap_or_else(|| panic!("no {reason:?} record"));
        (
            rec.subject.task_id,
            rec.subject.tasker,
            rec.subject.parent_task_id,
        )
    };
    let want = (
        Some(sub.to_string()),
        Some("agent:hobi".to_string()),
        Some(parent.to_string()),
    );
    assert_eq!(named("task stored"), want);
    assert_eq!(named("task queued"), want);
    assert_eq!(w.claimed("suga").await, sub);
    for verb in [
        Verb::TaskStatus { task: r(&sub) },
        Verb::TaskAdd {
            task: r(&sub),
            text: secret("more"),
            bindings: vec![],
            forge_tokens: maknae_proto::ForgeTokens::default(),
        },
        Verb::TaskStop { task: r(&sub) },
    ] {
        let records = Records::new(0);
        w.agent_with("hobi", verb.clone(), Some(parent), &records)
            .await;
        let recs = task_records(&records);
        assert!(!recs.is_empty());
        for rec in recs {
            assert_eq!(rec.subject.task_id, Some(sub.to_string()), "{verb:?}");
            assert_eq!(rec.subject.tasker.as_deref(), Some("agent:hobi"));
        }
    }
    let records = Records::new(0);
    let first = reports(
        w.agent_with("hobi", collect("suga", None), Some(parent), &records)
            .await
            .unwrap(),
    );
    let upto = first.entries[0].cursor.seq();
    w.agent_with("hobi", collect("suga", Some(upto)), Some(parent), &records)
        .await;
    assert!(
        task_records(&records)
            .iter()
            .all(|r| r.subject.task_id.is_none()
                && r.subject.tasker.as_deref() == Some("agent:hobi")),
        "a collect names no task, so the cited one is not paired with the agent as tasker"
    );
    let said = reasons(&records);
    assert!(
        said.iter()
            .any(|t| t == &format!("permit collected 1 reports: {sub}")),
        "{said:?}"
    );
    assert!(
        said.iter()
            .any(|t| t == &format!("permit acknowledged 1: {sub}; collected 0 reports")),
        "{said:?}"
    );
    let uncited = Records::new(0);
    w.agent_with("hobi", Verb::Ping, Some(parent), &uncited)
        .await;
    assert!(
        uncited
            .snapshot()
            .iter()
            .filter(|r| r.event == "request")
            .any(|r| r.subject.task_id == Some(parent.to_string())
                && r.subject.tasker == Some(format!("uid:{}", w.me))),
        "a record that names no task of its own carries the cited one"
    );
    let later = match w.agent("hobi", submit("suga", "later"), Some(parent)).await {
        RespResult::Ok(Payload::TaskAccepted(v)) => v.task.to_id(),
        other => panic!("{other:?}"),
    };
    let due = w.store().retain_enrolled(&only(&[("hobi", HOBI_UID)]));
    assert_eq!(due.len(), 1);
    assert_eq!(
        (due[0].task, due[0].parent, due[0].tasker.clone()),
        (
            later,
            Some(parent),
            Tasker::Agent {
                agent: "hobi".into(),
                uid: HOBI_UID
            }
        ),
        "the close joins to the submission by the sub-task's id"
    );
}

#[tokio::test]
async fn an_agent_holding_a_task_submits_only_under_it() {
    let w = world_with("under", "user", true, GRANTED, TASKED_BY_HOBI);
    let parent = w.submit("hobi", "parent").await;
    assert_eq!(w.claimed("hobi").await, parent);
    let records = Records::new(0);
    let got = w
        .agent_with("hobi", submit("suga", "loose"), None, &records)
        .await
        .unwrap();
    assert!(unauthorized(&got), "{got:?}");
    assert!(
        reasons(&records)
            .iter()
            .any(|t| t.starts_with("deny") && t.contains("submits under the task it holds")),
        "{:?}",
        reasons(&records)
    );
    assert!(w
        .store()
        .queue(&maknae_config::AgentId::parse("suga").unwrap())
        .is_empty());
    w.agent_reports("hobi", &parent, "done").await;
    let own = match w
        .agent("hobi", submit("suga", "own initiative"), None)
        .await
    {
        RespResult::Ok(Payload::TaskAccepted(v)) => v.task.to_id(),
        other => panic!("{other:?}"),
    };
    let rec = w.store().record(&own).unwrap();
    assert_eq!(rec.parent, None);
    assert_eq!(
        rec.root,
        RootTasker::Agent {
            agent: "hobi".into()
        }
    );
}

#[tokio::test]
async fn a_lowered_prompt_cap_strands_no_stored_report_and_no_queued_prompt() {
    let mut w = world("lowered-cap", "user", true);
    let floor = w.cfg.prompt_max_bytes;
    w.cfg.prompt_max_bytes = 2 * floor;
    let big = w.submit("hobi", &"p".repeat(2 * floor)).await;
    let done = w.submit("hobi", "small").await;
    w.cfg.prompt_max_bytes = floor;
    let (task, _) = w
        .claim("hobi")
        .await
        .expect("the oversize prompt is still handed out");
    let maknae_proto::Ask::Prompt { prompt } = &task.task.ask;
    assert_eq!((task.task.task_id, prompt.expose().len()), (big, 2 * floor));
    w.cfg.prompt_max_bytes = 2 * floor;
    w.agent_reports("hobi", &big, &"r".repeat(2 * floor)).await;
    w.cfg.prompt_max_bytes = floor;
    assert_eq!(w.claimed("hobi").await, done);
    w.agent_reports("hobi", &done, "ok").await;
    let page = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&page), vec![big]);
    assert_eq!(page.entries[0].text.expose().len(), 2 * floor);
    let rest = reports(
        w.ask(collect("hobi", Some(page.entries[0].cursor.seq())))
            .await,
    );
    assert_eq!(report_ids(&rest), vec![done]);
}

#[tokio::test]
async fn a_hand_out_the_signer_refuses_is_recorded_unavailable_and_held_back() {
    let mut w = world("unsigned", "user", true);
    let id = w.submit("hobi", "a").await;
    w.agents.signer = Arc::new(maknae_kernel::UnverifiedSigner);
    let records = Records::new(0);
    let got = w.agent_with("hobi", CLAIM, None, &records).await.unwrap();
    assert!(unauthorized(&got), "{got:?}");
    let last = task_records(&records).pop().unwrap();
    assert_eq!(
        (last.outcome.reason.as_str(), last.outcome.posture.as_str()),
        ("the task could not be signed", "unavailable")
    );
    assert!(matches!(
        w.agent("hobi", CLAIM, None).await,
        RespResult::Ok(Payload::TaskIdle)
    ));
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Queued);
    w.agents.signer = Arc::new(FixedSigner);
    w.clock.set(T0 + 1);
    assert_eq!(w.claimed("hobi").await, id);
}

#[tokio::test]
async fn a_contained_taskers_tasks_are_held_and_stay_held_after_release() {
    let w = world("hold-tasker", "user", true);
    let working = w.submit("hobi", "a").await;
    let queued = w.submit("hobi", "b").await;
    let reported = w.submit("suga", "c").await;
    let theirs = w.anothers("hobi");
    assert_eq!(w.claimed("hobi").await, working);
    assert_eq!(w.claimed("suga").await, reported);
    w.agent_reports("suga", &reported, "evidence").await;
    let bindings = maknae_authz_basic::PolicyPaths::in_dir(&w.root).bindings;
    let bound = std::fs::read_to_string(&bindings).unwrap();
    common::write_0640(
        &bindings,
        &format!(
            "schema_version: 1\nbindings:\n  adversary: [\"{}\"]\n  user: [\"nobody\"]\n",
            w.user
        ),
    );
    w.pdp.baseline().reload_from_file().unwrap();
    let mut held = holds(&w.store().retain_enrolled(&*w.agents.view));
    held.sort();
    let mut want = vec![working, queued, reported];
    want.sort();
    assert_eq!(
        held, want,
        "every task the contained person gave, open or reported"
    );
    let me = Tasker::Uid(w.me);
    for (id, from) in [
        (working, TaskState::Working),
        (queued, TaskState::Queued),
        (reported, TaskState::Reported),
    ] {
        let rec = w.store().record(&id).unwrap();
        assert_eq!((rec.state, rec.held_from), (TaskState::Held, Some(from)));
        assert_eq!(w.store().state_for(&id, &me), Some(TaskState::Held));
    }
    assert_eq!(w.store().record(&theirs).unwrap().state, TaskState::Queued);
    match w.beat("hobi", 0).await {
        RespResult::Ok(Payload::TaskState(v)) => {
            assert_eq!((v.task, v.state), (r(&working), TaskState::Held));
        }
        other => panic!("{other:?}"),
    }
    let beat = Records::new(0);
    w.agent_with(
        "hobi",
        Verb::TaskClaim {
            seen_follow_ups: Some(0),
        },
        None,
        &beat,
    )
    .await;
    assert_eq!(reasons(&beat), vec!["permit heartbeat: the task is held"]);
    assert!(w.cannot_cite("hobi", Verb::Ping, working).await);
    assert_eq!(
        w.claimed("hobi").await,
        theirs,
        "another person's task is still handed out; the held ones never are"
    );
    assert!(unauthorized(
        &w.ask(Verb::TaskStatus { task: r(&queued) }).await
    ));
    common::write_0640(&bindings, &bound);
    w.pdp.baseline().reload_from_file().unwrap();
    assert!(w.store().retain_enrolled(&*w.agents.view).is_empty());
    let shown = match w.ask(Verb::TaskStatus { task: r(&queued) }).await {
        RespResult::Ok(Payload::TaskState(v)) => v,
        other => panic!("{other:?}"),
    };
    assert_eq!(shown.state, TaskState::Held, "a release lifts no hold");
    assert!(page(w.ask(list("hobi", None)).await)
        .entries
        .iter()
        .all(|v| v.state == TaskState::Held));
    assert!(
        reports(w.ask(collect("suga", None)).await)
            .entries
            .is_empty(),
        "a held report is not released"
    );
    for verb in [
        Verb::TaskDrop { task: r(&queued) },
        Verb::TaskStop { task: r(&working) },
        Verb::TaskAdd {
            task: r(&working),
            text: secret("more"),
            bindings: vec![],
            forge_tokens: maknae_proto::ForgeTokens::default(),
        },
    ] {
        assert!(unauthorized(&w.ask(verb.clone()).await), "{verb:?}");
    }
    assert_eq!(w.store().record(&queued).unwrap().state, TaskState::Held);
}

#[tokio::test]
async fn a_contained_agents_open_tasks_are_held() {
    let w = world("hold-agent", "user", true);
    let done = w.submit("hobi", "a").await;
    assert_eq!(w.claimed("hobi").await, done);
    w.agent_reports("hobi", &done, "finished before").await;
    let working = w.submit("hobi", "b").await;
    let queued = w.submit("hobi", "c").await;
    let sugas = w.submit("suga", "d").await;
    assert_eq!(w.claimed("hobi").await, working);
    let mut held = holds(&w.store().retain_enrolled(&containing(&w, &[HOBI_UID])));
    held.sort();
    let mut want = vec![working, queued];
    want.sort();
    assert_eq!(held, want);
    assert_eq!(w.store().record(&sugas).unwrap().state, TaskState::Queued);
    assert_eq!(
        report_ids(&reports(w.ask(collect("hobi", None)).await)),
        vec![done],
        "a report it had already made is still its tasker's to collect"
    );
    assert!(w
        .store()
        .retain_enrolled(&containing(&w, &[HOBI_UID]))
        .is_empty());
    assert!(w.store().retain_enrolled(&containing(&w, &[])).is_empty());
    assert_eq!(w.store().record(&working).unwrap().state, TaskState::Held);
}

#[tokio::test]
async fn a_held_task_never_lapses_expires_or_leaves_and_survives_a_restart() {
    let w = world("hold-clock", "user", true);
    let working = w.submit("hobi", "a").await;
    let reported = w.submit("suga", "b").await;
    assert_eq!(w.claimed("hobi").await, working);
    assert_eq!(w.claimed("suga").await, reported);
    w.agent_reports("suga", &reported, "r").await;
    let cursor = reports(w.ask(collect("suga", None)).await).entries[0]
        .cursor
        .seq();
    w.store().mark_unenrolled(&containing(&w, &[w.me]));
    w.clock.set(T0 + 100 * REPORT_HOLD.as_secs() as i64);
    assert_eq!(
        holds(&w.store().sweep()).len(),
        2,
        "marked: due a hold, and nothing else, however late"
    );
    w.clock.set(T0 + 200 * REPORT_HOLD.as_secs() as i64);
    assert!(w.store().sweep().is_empty(), "no lapse and no expiry");
    let me = Tasker::Uid(w.me);
    let suga = maknae_config::AgentId::parse("suga").unwrap();
    assert_eq!(w.store().acknowledge(&me, &suga, cursor), Ok(0));
    assert!(w.store().drop_queued(&working, &me).is_err());
    let w = w.restarted();
    for (id, from) in [
        (working, TaskState::Working),
        (reported, TaskState::Reported),
    ] {
        let rec = w.store().record(&id).unwrap();
        assert_eq!((rec.state, rec.held_from), (TaskState::Held, Some(from)));
    }
    assert!(w.store().sweep().is_empty());
    assert!(w.claim("hobi").await.is_none());
    assert!(matches!(
        w.beat("hobi", 0).await,
        RespResult::Ok(Payload::TaskState(v)) if v.state == TaskState::Held
    ));
}

impl World {
    fn agent_policy(&self, agent: &str, policy: &str) {
        let file = self
            .root
            .join(maknae_config::AGENTS_DIR)
            .join(agent)
            .join(maknae_config::POLICY_FILE);
        common::write_0640(&file, policy);
        self.pdp.baseline().reload_from_file().unwrap();
    }

    /// The tasker's working task finishes; its queued one is closed `Withdrawn` at the
    /// next claim, after the claim's own record.
    async fn withdrawn_at_the_next_claim(&self, working: TaskId, queued: TaskId, cause: &str) {
        assert_eq!(
            self.claimed("hobi").await,
            working,
            "a running task is not re-decided"
        );
        assert!(matches!(
            self.agent_reports("hobi", &working, "finished").await,
            RespResult::Ok(Payload::TaskAcknowledged(_))
        ));
        let records = Records::new(0);
        let got = self.agent_with("hobi", CLAIM, None, &records).await;
        assert!(
            matches!(got, Some(RespResult::Ok(Payload::TaskIdle))),
            "{got:?}"
        );
        let said = task_records(&records);
        let rec = said.last().unwrap();
        assert_eq!(rec.outcome.result, "permit");
        assert!(
            rec.outcome
                .reason
                .starts_with("idle: the tasker's authority was withdrawn: ")
                && rec.outcome.reason.contains(cause),
            "{}",
            rec.outcome.reason
        );
        assert_eq!(rec.subject.task_id, Some(queued.to_string()));
        assert_eq!(rec.subject.tasker, Some(format!("uid:{}", self.me)));
        assert_eq!(
            self.store().record(&queued).unwrap().state,
            TaskState::Queued,
            "recorded before it is closed"
        );
        assert!(self.claim("hobi").await.is_none(), "and never handed out");
        assert_eq!(
            closes(&self.store().close_all_due()),
            vec![(queued, TaskClose::Withdrawn)]
        );
        let rec = self.store().record(&queued).unwrap();
        assert_eq!(
            (rec.state, rec.close),
            (TaskState::Closed, Some(TaskClose::Withdrawn))
        );
    }
}

#[tokio::test]
async fn a_person_removed_from_taskers_has_queued_tasks_withdrawn_and_the_running_one_finishes() {
    let w = world("withdrawn-taskers", "user", true);
    let working = w.submit("hobi", "a").await;
    let queued = w.submit("hobi", "b").await;
    assert_eq!(w.claimed("hobi").await, working);
    w.agent_policy("hobi", "schema_version: 1\ntaskers: []\n");
    w.withdrawn_at_the_next_claim(working, queued, "is not a tasker")
        .await;
    let page = reports(w.ask(collect("hobi", None)).await);
    assert_eq!(report_ids(&page), vec![working, queued]);
    assert_eq!(page.entries[0].close, None);
    assert_eq!(page.entries[1].close, Some(TaskClose::Withdrawn));
    assert!(page.entries[1].text.expose().is_empty());
}

#[tokio::test]
async fn a_tasker_whose_role_loses_the_grant_has_queued_tasks_withdrawn() {
    let w = world("withdrawn-grant", "user", true);
    let working = w.submit("hobi", "a").await;
    let queued = w.submit("hobi", "b").await;
    let theirs_later = w.submit("suga", "c").await;
    assert_eq!(w.claimed("hobi").await, working);
    common::write_0640(
        &maknae_authz_basic::PolicyPaths::in_dir(&w.root).authz,
        "schema_version: 1\npermissions:\n  allow: []\n  deny: []\n",
    );
    w.pdp.baseline().reload_from_file().unwrap();
    w.withdrawn_at_the_next_claim(working, queued, "no rule for session.task")
        .await;
    for verb in [
        collect("hobi", None),
        list("hobi", None),
        Verb::TaskStatus { task: r(&queued) },
    ] {
        assert!(
            unauthorized(&w.ask(verb.clone()).await),
            "{verb:?}: without the grant the tasker cannot collect the close it is owed"
        );
    }
    assert_eq!(
        w.store().record(&queued).unwrap().close,
        Some(TaskClose::Withdrawn),
        "it waits out its hold"
    );
    assert!(w.claim("suga").await.is_none(), "every agent re-decides");
    assert_eq!(
        closes(&w.store().close_all_due()),
        vec![(theirs_later, TaskClose::Withdrawn)]
    );
}

#[tokio::test]
async fn a_contained_taskers_queued_task_is_held_never_withdrawn() {
    let w = world("held-not-withdrawn", "user", true);
    let queued = w.submit("hobi", "a").await;
    let bindings = maknae_authz_basic::PolicyPaths::in_dir(&w.root).bindings;
    common::write_0640(
        &bindings,
        &format!(
            "schema_version: 1\nbindings:\n  adversary: [\"{}\"]\n",
            w.user
        ),
    );
    w.pdp.baseline().reload_from_file().unwrap();
    assert!(w.claim("hobi").await.is_none(), "not handed out");
    assert!(
        w.store().due(8).is_empty(),
        "and not marked withdrawn: containment holds, it does not close"
    );
    assert_eq!(
        holds(&w.store().retain_enrolled(&*w.agents.view)),
        vec![queued]
    );
    assert_eq!(w.store().record(&queued).unwrap().state, TaskState::Held);
    assert!(w.store().close_all_due().is_empty());
}

#[tokio::test]
async fn a_tasker_whose_name_did_not_resolve_keeps_the_queued_task_until_it_resolves() {
    let w = world("unresolved-tasker", "user", true);
    let queued = w.anothers("hobi");
    let bindings = maknae_authz_basic::PolicyPaths::in_dir(&w.root).bindings;
    let bind = |names: &str| {
        common::write_0640(
            &bindings,
            &format!(
                "schema_version: 1\nbindings:\n  user: [\"{}\"{names}]\n",
                w.user
            ),
        );
        w.pdp.baseline().reload_from_file().unwrap();
    };
    bind(", \"sentinel-628-no-such-user\"");
    for _ in 0..2 {
        let records = Records::new(0);
        let got = w.agent_with("hobi", CLAIM, None, &records).await;
        assert!(
            matches!(got, Some(RespResult::Ok(Payload::TaskIdle))),
            "{got:?}"
        );
        let rec = task_records(&records).pop().unwrap();
        assert_eq!(
            rec.outcome.reason,
            "idle: the tasker's standing could not be decided: the tasker's identity could not be resolved"
        );
        assert_eq!(rec.outcome.posture, "unavailable");
        assert_eq!(rec.subject.task_id, Some(queued.to_string()));
        assert_eq!(rec.subject.tasker, Some(format!("uid:{}", another())));
    }
    assert!(w.store().due(8).is_empty(), "nothing is withdrawn");
    assert_eq!(w.store().record(&queued).unwrap().state, TaskState::Queued);
    bind(", \"nobody\"");
    assert_eq!(
        w.claimed("hobi").await,
        queued,
        "delivered once the name resolves"
    );

    let w = world("resolved-no-role", "user", true);
    let queued = w.anothers("hobi");
    common::write_0640(
        &maknae_authz_basic::PolicyPaths::in_dir(&w.root).bindings,
        &format!("schema_version: 1\nbindings:\n  user: [\"{}\"]\n", w.user),
    );
    w.pdp.baseline().reload_from_file().unwrap();
    assert!(w.claim("hobi").await.is_none());
    assert_eq!(
        closes(&w.store().close_all_due()),
        vec![(queued, TaskClose::Withdrawn)],
        "every bound name resolved, and the tasker holds no role: withdrawn"
    );
}

#[tokio::test]
async fn an_acknowledgement_leaves_a_report_that_is_held_while_it_runs() {
    let w = world("ack-held", "user", true);
    let first = w.mine("hobi");
    let second = w.mine("hobi");
    w.report(&first, "r1");
    w.report(&second, "r2");
    let me = Tasker::Uid(w.me);
    let (store, view) = (Arc::clone(&w.agents.tasks), containing(&w, &[w.me]));
    w.blobs.after_save(move || store.mark_unenrolled(&view));
    let gone = w.store().acknowledged(&me, &hobi(), 2).unwrap();
    assert_eq!(gone.len(), 1, "only the report taken before the hold");
    let left = if gone[0] == first { second } else { first };
    assert!(w.store().record(&gone[0]).is_none());
    assert_eq!(
        w.store().record(&left).unwrap().state,
        TaskState::Reported,
        "held mid-way: left in place"
    );
    assert_eq!(holds(&w.store().close_all_due()), vec![left]);
    assert_eq!(w.store().record(&left).unwrap().state, TaskState::Held);
}

#[tokio::test]
async fn an_expiry_pass_leaves_a_report_that_is_held_while_it_runs() {
    let w = world("expiry-held", "user", true);
    let first = w.mine("hobi");
    let second = w.mine("hobi");
    w.report(&first, "r1");
    w.report(&second, "r2");
    w.clock.set(T0 + REPORT_HOLD.as_secs() as i64);
    let due = w.store().due(8);
    assert_eq!(due.len(), 2);
    let (store, view) = (Arc::clone(&w.agents.tasks), containing(&w, &[w.me]));
    w.blobs.after_save(move || store.mark_unenrolled(&view));
    assert_eq!(w.store().perform(&due), 1);
    assert!(w.store().record(&first).is_none());
    assert_eq!(
        w.store().record(&second).unwrap().state,
        TaskState::Reported
    );
    assert_eq!(holds(&w.store().close_all_due()), vec![second]);
}

/// Contains the tasker while the submission's `task stored` record is appended.
struct ContainsOnStored {
    inner: Arc<Records>,
    store: Arc<TaskStore>,
    view: maknae_kernel::Containing<FixedEnrollment>,
}

impl maknae_audit_append::AuditEmit for ContainsOnStored {
    fn emit(
        &self,
        record: &maknae_audit_append::AuditRecord,
    ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send {
        if record.outcome.reason == "task stored" {
            self.store.mark_unenrolled(&self.view);
        }
        self.inner.emit(record)
    }
}

#[tokio::test]
async fn a_submission_held_at_its_confirm_is_recorded_and_answered_as_held() {
    let w = world("submit-held", "user", true);
    let records = Records::new(0);
    let emit = Arc::new(ContainsOnStored {
        inner: Arc::clone(&records),
        store: Arc::clone(&w.agents.tasks),
        view: containing(&w, &[w.me]),
    });
    let session =
        maknae_kernel::SessionRecord::for_test(w.me, Some(w.user.clone())).with_session_id(628);
    let gate =
        maknae_kernel::FactsGate::allow_as(Some(w.user.clone()), Some(PathBuf::from(&*w.root)));
    let raw = {
        let _shared = STORE.read().await;
        w.serve(session, gate, submit("hobi", "a"), None, &emit, None)
            .await
    };
    let mut cursor = &raw[..];
    let frame = common::read_answer(&mut cursor, 1 << 20).await.unwrap();
    let view = match maknae_proto::decode_response(&frame).unwrap().result {
        RespResult::Ok(Payload::TaskAccepted(v)) => v,
        other => panic!("{other:?}"),
    };
    assert_eq!(view.state, TaskState::Held);
    assert_eq!(
        reasons(&records),
        vec![
            "permit task stored",
            "deny task held: tasker contained",
            "permit task held"
        ],
        "the trail never calls a held submission queued"
    );
    let id = view.task.to_id();
    assert!(task_records(&records)
        .iter()
        .all(|r| r.subject.task_id == Some(id.to_string())));
    assert!(w.claim("hobi").await.is_none());
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Held);
}

const PROMPTING: &str = "roles:\n  user:\n    allow: [\"session.prompt\", \"session.new\"]\ndestinations:\n  user:\n    allow: [\"provider:openai\"]\n";
const AGENT_PROMPTS: &str =
    "schema_version: 1\nactions:\n  allow: [\"session.prompt\", \"session.new\"]\n";
const AGENT_PREFIX: &str = "maknae/agents";

#[derive(Default)]
struct KeyPaths(std::sync::Mutex<Vec<String>>);

impl KeyPaths {
    fn seen(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

impl maknae_kernel::Egress for KeyPaths {
    fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
        Ok(())
    }
    fn deadline(&self) -> Duration {
        Duration::from_secs(5)
    }
    fn send(
        &self,
        _: &maknae_kernel::DurableEgressIntent,
        r: maknae_kernel::EgressRequest,
    ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
        self.0.lock().unwrap().push(r.key_vault_path);
        Ok(maknae_kernel::EgressReply {
            reply: maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: vec![],
                blocks: vec![maknae_proto::ContentBlock::Text { text: secret("ok") }],
                usage: None,
            },
        })
    }
}

fn prompt_wiring(owner: u32, agent_prefix: Option<&str>, egress: &Arc<KeyPaths>) -> Wiring {
    let mut authority = common::authority(Some("openai")).unwrap();
    authority.agent_prefix = agent_prefix.map(str::to_string);
    Wiring {
        live: Arc::new(maknae_kernel::LiveConfig::new(
            Default::default(),
            Some(authority),
        )),
        egress: egress.clone(),
        conversations: common::seeded(owner, "/"),
    }
}

fn prompt(subpath: &str) -> Verb {
    Verb::SessionPrompt {
        conversation: common::CONV.into(),
        turns: vec![maknae_proto::Turn::User {
            content: vec![maknae_proto::ContentBlock::Text {
                text: secret("hello"),
            }],
        }],
        output_tokens: None,
        choice: Some(common::choice("openai", common::TEST_MODEL, subpath)),
    }
}

impl World {
    async fn prompt_as_hobi<E: maknae_audit_append::AuditEmit + Send + Sync + 'static>(
        &self,
        wiring: Wiring,
        records: &Arc<E>,
    ) -> Option<RespResult> {
        let _shared = STORE.read().await;
        let mut session = maknae_kernel::SessionRecord::for_test(HOBI_UID, Some("hobi-svc".into()))
            .with_session_id(473);
        session.admission = maknae_kernel::Admission::EnrolledAgent;
        session.channel = maknae_kernel::SessionChannel::Agent {
            agent: hobi(),
            leaf_expires: std::time::Instant::now() + Duration::from_secs(3600),
            serial: Vec::new(),
        };
        let gate = maknae_kernel::FactsGate::for_test(
            Arc::new(AgentFacts {
                user: "hobi-svc".into(),
                dir: PathBuf::from(&*self.root),
                directory: Arc::clone(&self.directory),
            }),
            Duration::from_secs(5),
        );
        let raw = self
            .serve_wired(
                session,
                gate,
                prompt("openai/hobi"),
                None,
                records,
                None,
                wiring,
            )
            .await;
        first(&raw).await
    }

    async fn new_as_hobi(
        &self,
        bindings: Vec<maknae_proto::BindingRequest>,
        forges: Vec<maknae_proto::PersonalForge>,
        records: &Arc<Records>,
    ) -> Option<RespResult> {
        let _shared = STORE.read().await;
        let (session, gate) = self.agent_session("hobi");
        let wiring = prompt_wiring(HOBI_UID, Some(AGENT_PREFIX), &Arc::new(KeyPaths::default()));
        let cwd = std::path::PathBuf::from(&*self.root);
        let raw = self
            .serve_wired(
                session,
                gate,
                Verb::SessionNew {
                    cwd: cwd.to_str().unwrap().into(),
                    sensitive: Vec::new(),
                    bindings,
                    forges,
                },
                None,
                records,
                Some(&cwd),
                wiring,
            )
            .await;
        first(&raw).await
    }

    async fn prompt_as_me(&self, wiring: Wiring, records: &Arc<Records>) -> Option<RespResult> {
        let _shared = STORE.read().await;
        let session = maknae_kernel::SessionRecord::for_test(self.me, Some(self.user.clone()))
            .with_session_id(474);
        let gate = maknae_kernel::FactsGate::allow_as(
            Some(self.user.clone()),
            Some(PathBuf::from(&*self.root)),
        );
        let raw = self
            .serve_wired(
                session,
                gate,
                prompt("openai/hobi"),
                None,
                records,
                None,
                wiring,
            )
            .await;
        first(&raw).await
    }
}

async fn first(raw: &[u8]) -> Option<RespResult> {
    let mut cursor = raw;
    let frame = common::read_answer(&mut cursor, 1 << 20).await.ok()?;
    Some(maknae_proto::decode_response(&frame).unwrap().result)
}

fn prompting(tag: &str) -> World {
    world_in(tag, "user", PROMPTING, AGENT_PROMPTS, PLAIN)
}

#[tokio::test]
async fn an_agent_prompt_reaches_egress_under_its_own_id_never_its_account_or_a_users_tree() {
    let w = prompting("agentkey");
    let egress = Arc::new(KeyPaths::default());
    let records = Records::new(0);
    let got = w
        .prompt_as_hobi(
            prompt_wiring(HOBI_UID, Some(AGENT_PREFIX), &egress),
            &records,
        )
        .await;
    assert!(
        matches!(got, Some(RespResult::Ok(Payload::PromptReply(_)))),
        "{got:?}: {:?}",
        records.snapshot()
    );
    assert_eq!(egress.seen(), ["maknae/agents/hobi/openai/hobi"]);
}

#[tokio::test]
async fn an_agent_prompt_with_no_agent_prefix_is_refused_before_egress() {
    let w = prompting("agentnoprefix");
    let egress = Arc::new(KeyPaths::default());
    let records = Records::new(0);
    let got = w
        .prompt_as_hobi(prompt_wiring(HOBI_UID, None, &egress), &records)
        .await;
    assert!(got.as_ref().is_some_and(unauthorized), "{got:?}");
    assert!(egress.seen().is_empty());
    let denied: Vec<_> = records
        .snapshot()
        .into_iter()
        .filter(|r| {
            r.outcome.result == "deny"
                && r.outcome.reason == maknae_kernel::ChoiceRefusal::NoAgentPrefix.reason()
        })
        .collect();
    assert_eq!(denied.len(), 1, "{:?}", records.snapshot());
    assert_eq!(denied[0].subject.agent.as_deref(), Some("hobi"));
}

#[tokio::test]
async fn a_client_prompt_on_a_host_with_an_agent_prefix_stays_under_the_user_prefix() {
    let w = prompting("userkey");
    let egress = Arc::new(KeyPaths::default());
    let records = Records::new(0);
    let got = w
        .prompt_as_me(prompt_wiring(w.me, Some(AGENT_PREFIX), &egress), &records)
        .await;
    assert!(
        matches!(got, Some(RespResult::Ok(Payload::PromptReply(_)))),
        "{got:?}: {:?}",
        records.snapshot()
    );
    assert_eq!(
        egress.seen(),
        [format!(
            "{}/{}/openai/hobi",
            common::TEST_USER_PREFIX,
            w.user
        )]
    );
}

fn openai() -> maknae_config::ProviderSet {
    use maknae_config::Value;
    maknae_config::providers_from_section(Some(&Value::Seq(vec![Value::Map(vec![
        ("name".into(), Value::Str("openai".into())),
        (
            "endpoint".into(),
            Value::Str("https://api.example.test/v1".into()),
        ),
        (
            "models".into(),
            Value::Seq(vec![Value::Str("gpt-5.6-luna".into())]),
        ),
    ])])))
    .unwrap()
}

/// Opens `sealed` as the Egress Daemon does, at the path the kernel admitted.
fn egress_opens(
    recipient: &maknae_seal::SealPrivateKey,
    admitted: &maknae_kernel::AdmittedChoice<'_>,
    conversation: &str,
) -> bool {
    let expect = maknae_vault::WrapExpectation::new(
        "maknae-kv",
        &admitted.key_vault_path,
        admitted.key_field,
        maknae_vault::USER_KEY_WRAP_TTL,
    )
    .unwrap();
    let p = maknae_vault::aad_parts(&expect, conversation, "openai", admitted.model);
    let aad = maknae_seal::SealAad::new(&maknae_seal::SealContext {
        conversation: p.conversation,
        provider: p.provider,
        model: p.model,
        expected_path: p.expected_path,
        key_field: p.key_field,
    })
    .unwrap();
    maknae_seal::open(recipient, &aad, admitted.sealed_key.as_bytes()).is_ok()
}

#[tokio::test]
async fn an_agents_sealed_key_opens_only_on_the_path_the_kernel_admits_for_that_agent() {
    maknae_crypto::init().unwrap();
    let recipient = maknae_seal::SealPrivateKey::generate().unwrap();
    let hobi = maknae_config::AgentId::parse("hobi").unwrap();
    let suga = maknae_config::AgentId::parse("suga").unwrap();
    let provider = maknae_config::AgentProvider {
        provider: "openai".into(),
        model: "gpt-5.6-luna".into(),
        key_subpath: "openai/main".into(),
        key_field: "api_key".into(),
        context_tokens: 128_000,
        output_tokens: None,
    };
    let key = maknae_loop::keys::AgentKeyContext {
        provider: &provider,
        kv_mount: "maknae-kv",
        agent_prefix: "maknae/agents",
        agent: &hobi,
        seal_key: recipient.public_key(),
    };
    let read = std::sync::Mutex::new(None);
    let choice = maknae_loop::keys::agent_choice(&key, "c-629", |path| {
        *read.lock().unwrap() = Some(path.clone());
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
    })
    .await
    .unwrap();
    let set = openai();
    let admit = |owner| {
        maknae_kernel::admit_choice(
            &set,
            Some(&choice),
            owner,
            "maknae/users",
            Some("maknae/agents"),
        )
        .unwrap()
    };
    let own = admit(maknae_kernel::KeyOwner::Agent(&hobi));
    assert_eq!(
        read.lock().unwrap().as_deref(),
        Some(own.key_vault_path.as_str())
    );
    assert!(egress_opens(&recipient, &own, "c-629"));
    assert!(!egress_opens(
        &recipient,
        &admit(maknae_kernel::KeyOwner::Agent(&suga)),
        "c-629"
    ));
    assert!(!egress_opens(
        &recipient,
        &admit(maknae_kernel::KeyOwner::User(Some("hobi"))),
        "c-629"
    ));
}

const ROLES_TASK: &str = "roles:\n  user:\n    allow: [\"session.task\"]\n";

/// An agent policy granting `session.task`, tasked by the agents named.
fn tasks_and_tasked_by(taskers: &[&str]) -> String {
    let listed: Vec<String> = taskers.iter().map(|a| format!("\"agent:{a}\"")).collect();
    format!(
        "schema_version: 1\nactions:\n  allow: [\"session.task\"]\ntaskers: [{}]\n",
        listed.join(", ")
    )
}

/// hobi works for the person and tasks jin; jin tasks suga; suga takes jin's tasks.
fn chain_world(tag: &str) -> World {
    let (jin, suga) = (
        tasks_and_tasked_by(&["hobi"]),
        tasks_and_tasked_by(&["jin"]),
    );
    world_of(
        tag,
        "user",
        ROLES_TASK,
        &[
            ("hobi", HOBI_UID, GRANTED),
            ("suga", SUGA_UID, &suga),
            ("jin", JIN_UID, &jin),
        ],
    )
}

fn everyone() -> FixedEnrollment {
    only(&[("hobi", HOBI_UID), ("suga", SUGA_UID), ("jin", JIN_UID)])
}

fn hobis() -> Tasker {
    Tasker::Agent {
        agent: "hobi".into(),
        uid: HOBI_UID,
    }
}

impl World {
    /// `by`'s submission to `target`, citing `under`.
    async fn give(&self, by: &str, target: &str, under: TaskId) -> TaskId {
        let records = Records::new(0);
        match self
            .agent_with(by, submit(target, "sub"), Some(under), &records)
            .await
        {
            Some(RespResult::Ok(Payload::TaskAccepted(v))) => v.task.to_id(),
            other => panic!("{by} -> {target}: {other:?} {:?}", reasons(&records)),
        }
    }

    /// hobi working the person's T1, and jin's S1 given under it.
    async fn chain(&self) -> (TaskId, TaskId) {
        let t1 = self.mine("hobi");
        self.working(&t1);
        let s1 = self.give("hobi", "jin", t1).await;
        (t1, s1)
    }

    async fn stop_as_person(&self, id: &TaskId) {
        let stopped = self.ask(Verb::TaskStop { task: r(id) }).await;
        assert!(
            matches!(stopped, RespResult::Ok(Payload::TaskAcknowledged(_))),
            "{stopped:?}"
        );
    }
}

fn parent_ended(said: &[Due], sub: TaskId, parent: TaskId) -> bool {
    said.iter().any(|d| {
        d.task == sub
            && d.parent == Some(parent)
            && d.why == DueFor::Close(TaskClose::ParentEnded)
            && d.tasker == hobis()
    })
}

#[tokio::test]
async fn a_sub_task_is_closed_parent_ended_however_its_parent_stops_working() {
    for ending in [
        "stopped",
        "reported",
        "restarted",
        "lapsed",
        "deenrolled",
        "released",
    ] {
        let mut w = chain_world(&format!("orphan-{ending}"));
        let (t1, s1) = w.chain().await;
        assert_eq!(w.claimed("jin").await, s1, "{ending}");
        let mut said = Vec::new();
        match ending {
            "stopped" => w.stop_as_person(&t1).await,
            "reported" => {
                w.agent_reports("hobi", &t1, "done").await;
            }
            "restarted" => {
                w = w.restarted();
                assert!(matches!(
                    w.agent_reports("hobi", &t1, "RESTARTED").await,
                    RespResult::Ok(Payload::TaskAcknowledged(_))
                ));
            }
            "lapsed" => {
                let lease = CLAIM_LEASE.as_secs() as i64;
                w.clock.set(T0 + lease / 2);
                follow_ups(w.beat("jin", 0).await);
                w.clock.set(T0 + lease + 1);
            }
            "deenrolled" => {
                said = w
                    .store()
                    .retain_enrolled(&only(&[("suga", SUGA_UID), ("jin", JIN_UID)]));
            }
            "released" => {
                w.store().mark_unenrolled(&maknae_kernel::Containing(
                    everyone(),
                    [HOBI_UID].into_iter().collect(),
                ));
                w.store().sweep();
                assert_eq!(w.store().record(&s1).unwrap().state, TaskState::Held);
                w.store().release(&t1, &everyone()).unwrap();
                assert_eq!(w.store().record(&t1).unwrap().state, TaskState::Queued);
                assert!(
                    w.store().sweep().is_empty(),
                    "a held sub-task stays held under an ended parent"
                );
                w.store().release(&s1, &everyone()).unwrap();
                assert_eq!(
                    w.claim("jin").await.map(|(t, _)| t.task.task_id),
                    None,
                    "a released sub-task under an ended parent is never handed out"
                );
            }
            _ => unreachable!(),
        }
        said.extend(w.store().sweep());
        assert!(parent_ended(&said, s1, t1), "{ending}: {said:?}");
        assert_eq!(
            said.iter().filter(|d| d.task == s1).count(),
            1,
            "{ending}: one close, never a collectable record first: {said:?}"
        );
        assert!(w.store().record(&s1).is_none(), "{ending}");
        assert!(
            w.store().holdings(&hobis()).is_empty(),
            "{ending}: hobi holds no record"
        );
        assert!(w.store().sweep().is_empty(), "{ending}: closed once");
    }
}

#[tokio::test]
async fn a_shutdown_stop_then_a_restarted_parent_leaves_hobi_no_record() {
    let w = chain_world("orphan-shutdown");
    let (t1, s1) = w.chain().await;
    assert_eq!(w.claimed("jin").await, s1);
    let stopped = w
        .agent("hobi", Verb::TaskStop { task: r(&s1) }, Some(t1))
        .await;
    assert!(
        matches!(&stopped, RespResult::Ok(Payload::TaskAcknowledged(v)) if v.close == Some(TaskClose::Stopped)),
        "{stopped:?}"
    );
    let w = w.restarted();
    w.agent_reports("hobi", &t1, "RESTARTED").await;
    let said = w.store().sweep();
    assert!(
        said.iter()
            .any(|d| d.task == s1 && d.parent == Some(t1) && d.why == DueFor::Orphaned),
        "{said:?}"
    );
    assert!(w.store().holdings(&hobis()).is_empty());
    assert!(
        w.restarted().store().record(&s1).is_none(),
        "gone from disk"
    );
}

#[tokio::test]
async fn a_working_orphan_is_refused_its_next_cited_request_before_any_sweep() {
    let w = chain_world("orphan-cite");
    let (t1, s1) = w.chain().await;
    assert_eq!(w.claimed("jin").await, s1);
    w.stop_as_person(&t1).await;
    let read = Verb::Read {
        path: "/etc/hostname".into(),
        conversation: None,
        page: None,
    };
    assert!(w.cannot_cite("jin", read, s1).await);
    assert!(
        !matches!(
            w.beat("jin", 0).await,
            RespResult::Ok(Payload::TaskFollowUps(_))
        ),
        "its heartbeat no longer runs it"
    );
}

#[tokio::test]
async fn a_close_left_by_a_crash_before_the_sweep_is_made_on_the_first_sweep() {
    let w = chain_world("orphan-crash");
    let (t1, s1) = w.chain().await;
    assert_eq!(w.claimed("jin").await, s1);
    w.stop_as_person(&t1).await;
    let w = w.restarted();
    assert!(parent_ended(&w.store().sweep(), s1, t1));
    assert!(w.store().record(&s1).is_none());
}

#[tokio::test]
async fn a_grandchild_closes_after_its_parent() {
    let w = chain_world("orphan-grandchild");
    let (t1, s1) = w.chain().await;
    assert_eq!(w.claimed("jin").await, s1);
    let g1 = w.give("jin", "suga", s1).await;
    w.stop_as_person(&t1).await;
    let said = w.store().sweep();
    assert!(parent_ended(&said, s1, t1), "{said:?}");
    assert!(
        said.iter().any(|d| d.task == g1
            && d.parent == Some(s1)
            && d.why == DueFor::Close(TaskClose::ParentEnded)),
        "{said:?}"
    );
    assert!(w.store().record(&g1).is_none());
}

#[tokio::test]
async fn a_queued_orphan_is_never_delivered() {
    let w = chain_world("orphan-queued");
    let (t1, s1) = w.chain().await;
    w.stop_as_person(&t1).await;
    assert_eq!(w.claim("jin").await.map(|(t, _)| t.task.task_id), None);
    assert!(parent_ended(&w.store().sweep(), s1, t1));
}

#[tokio::test]
async fn an_agent_taskers_verbs_reach_only_the_sub_tasks_of_the_task_it_cites() {
    let w = chain_world("scoped");
    let (t1, s1) = w.chain().await;
    let t9 = w.anothers("hobi");
    w.working(&t9);
    assert_eq!(w.claimed("jin").await, s1);
    w.agent_reports("jin", &s1, "sentinel-609-scoped").await;
    let rseq = w.store().record(&s1).unwrap().rseq.unwrap();
    for under in [Some(t9), None] {
        for verb in [
            Verb::TaskStatus { task: r(&s1) },
            Verb::TaskStop { task: r(&s1) },
            Verb::TaskDrop { task: r(&s1) },
            Verb::TaskAdd {
                task: r(&s1),
                text: secret("more"),
                bindings: vec![],
                forge_tokens: maknae_proto::ForgeTokens::default(),
            },
        ] {
            let got = w.agent("hobi", verb.clone(), under).await;
            assert!(unauthorized(&got), "{under:?} {verb:?}: {got:?}");
        }
        assert!(ids(&page(w.agent("hobi", list("jin", None), under).await)).is_empty());
        let acked = reports(w.agent("hobi", collect("jin", Some(rseq)), under).await);
        assert!(acked.entries.is_empty(), "{under:?}");
    }
    let got = reports(w.agent("hobi", collect("jin", None), Some(t1)).await);
    assert_eq!(report_ids(&got), vec![s1], "the report survives");
    assert_eq!(got.entries[0].text.expose(), "sentinel-609-scoped");
    assert_eq!(
        ids(&page(w.agent("hobi", list("jin", None), Some(t1)).await)),
        vec![s1]
    );
    assert!(matches!(
        w.agent("hobi", Verb::TaskStatus { task: r(&s1) }, Some(t1))
            .await,
        RespResult::Ok(Payload::TaskState(_))
    ));
    assert_eq!(
        ids(&page(w.ask(list("hobi", None)).await)),
        vec![t1],
        "the person's own view is unchanged"
    );
}

fn collect_one(agent: &str, after: Option<u64>, task: TaskId) -> Verb {
    Verb::TaskCollect {
        agent: agent.into(),
        after: after.map(TaskCursor::from_seq),
        task: Some(r(&task)),
    }
}

#[tokio::test]
async fn a_collect_naming_a_task_returns_and_acknowledges_only_that_task() {
    let w = chain_world("collect-one");
    let (t1, a) = w.chain().await;
    let b = w.give("hobi", "jin", t1).await;
    assert_eq!(w.claimed("jin").await, a);
    w.agent_reports("jin", &a, "sentinel-609-a").await;
    assert_eq!(w.claimed("jin").await, b);
    w.agent_reports("jin", &b, "sentinel-609-b").await;
    let only_b = reports(w.agent("hobi", collect_one("jin", None, b), Some(t1)).await);
    assert_eq!(report_ids(&only_b), vec![b]);
    let upto = w.store().record(&b).unwrap().rseq.unwrap();
    let after = reports(
        w.agent("hobi", collect_one("jin", Some(upto), b), Some(t1))
            .await,
    );
    assert!(after.entries.is_empty());
    assert!(w.store().record(&b).is_none(), "b acknowledged");
    assert!(
        w.store().record(&a).is_some(),
        "a, below the cursor, is not acknowledged"
    );
    let rest = reports(w.agent("hobi", collect("jin", None), Some(t1)).await);
    assert_eq!(report_ids(&rest), vec![a]);
}

const WAITS_ON_HOBI: &str = "deny task chain already waits on agent hobi";

/// hobi and jin each grant `session.task` and take each other's tasks, and hobi its own.
fn crossed_world(tag: &str) -> World {
    let (hobi, jin, suga) = (
        tasks_and_tasked_by(&["hobi", "jin"]),
        tasks_and_tasked_by(&["hobi"]),
        tasks_and_tasked_by(&["jin"]),
    );
    world_of(
        tag,
        "user",
        ROLES_TASK,
        &[
            ("hobi", HOBI_UID, &hobi),
            ("suga", SUGA_UID, &suga),
            ("jin", JIN_UID, &jin),
        ],
    )
}

impl World {
    /// `by`'s submission to `target` under `under`, refused, and the trail's reasons.
    async fn refused_as(&self, by: &str, target: &str, under: TaskId) -> Vec<String> {
        self.refused_citing(by, target, Some(under)).await
    }

    async fn refused_citing(&self, by: &str, target: &str, under: Option<TaskId>) -> Vec<String> {
        let records = Records::new(0);
        let got = self
            .agent_with(by, submit(target, "sub"), under, &records)
            .await
            .unwrap();
        assert!(unauthorized(&got), "{by} -> {target}: {got:?}");
        reasons(&records)
    }
}

#[tokio::test]
async fn an_agent_cannot_task_itself() {
    let w = crossed_world("waits-self");
    let said = w.refused_citing("hobi", "hobi", None).await;
    assert!(said.iter().any(|r| r == WAITS_ON_HOBI), "{said:?}");
    let t1 = w.mine("hobi");
    w.working(&t1);
    let said = w.refused_as("hobi", "hobi", t1).await;
    assert!(said.iter().any(|r| r == WAITS_ON_HOBI), "{said:?}");
}

#[tokio::test]
async fn a_sub_task_cannot_task_an_agent_up_its_chain() {
    let w = crossed_world("waits-chain");
    let (_, s1) = w.chain().await;
    assert_eq!(w.claimed("jin").await, s1);
    let said = w.refused_as("jin", "hobi", s1).await;
    assert!(said.iter().any(|r| r == WAITS_ON_HOBI), "{said:?}");
    assert!(w.store().queue(&hobi()).is_empty());
}

#[tokio::test]
async fn two_chains_cannot_wait_on_each_other() {
    let w = crossed_world("waits-crossed");
    let t1 = w.mine("hobi");
    w.working(&t1);
    let t3 = w.mine("jin");
    w.working(&t3);
    let sa = w.give("hobi", "jin", t1).await;
    assert_eq!(w.store().record(&sa).unwrap().state, TaskState::Queued);
    let said = w.refused_as("jin", "hobi", t3).await;
    assert!(said.iter().any(|r| r == WAITS_ON_HOBI), "{said:?}");
}

#[tokio::test]
async fn a_chain_that_waits_on_no_one_behind_it_is_taken() {
    let w = crossed_world("waits-none");
    let (_t1, s1) = w.chain().await;
    assert_eq!(w.claimed("jin").await, s1);
    let g1 = w.give("jin", "suga", s1).await;
    assert_eq!(w.store().record(&g1).unwrap().parent, Some(s1));
}

/// hobi, jin and suga each take tasks from the other two.
fn triangle_world(tag: &str) -> World {
    let (hobi, jin, suga) = (
        tasks_and_tasked_by(&["jin", "suga"]),
        tasks_and_tasked_by(&["hobi", "suga"]),
        tasks_and_tasked_by(&["hobi", "jin"]),
    );
    world_of(
        tag,
        "user",
        ROLES_TASK,
        &[
            ("hobi", HOBI_UID, &hobi),
            ("suga", SUGA_UID, &suga),
            ("jin", JIN_UID, &jin),
        ],
    )
}

#[tokio::test]
async fn a_wait_through_a_third_agents_queue_is_refused() {
    let w = triangle_world("waits-triangle");
    let working = |agent: &str| {
        let t = w.mine(agent);
        w.working(&t);
        t
    };
    let (ta, tb, tc) = (working("hobi"), working("jin"), working("suga"));
    let to_c = w.give("hobi", "suga", ta).await;
    let to_b = w.give("suga", "jin", tc).await;
    for queued in [to_c, to_b] {
        assert_eq!(w.store().record(&queued).unwrap().state, TaskState::Queued);
    }
    let said = w.refused_as("jin", "hobi", tb).await;
    assert!(said.iter().any(|r| r == WAITS_ON_HOBI), "{said:?}");
}

#[tokio::test]
async fn a_wait_closed_by_a_queued_sub_task_under_an_unrelated_task_is_refused() {
    let w = triangle_world("waits-unrelated-queue");
    let (_, s1) = w.chain().await;
    assert_eq!(w.claimed("jin").await, s1);
    let ts = w.mine("suga");
    w.working(&ts);
    let h = w.give("suga", "hobi", ts).await;
    assert_eq!(w.store().record(&h).unwrap().state, TaskState::Queued);
    let said = w.refused_as("jin", "suga", s1).await;
    assert!(
        said.iter()
            .any(|r| r == "deny task chain already waits on agent suga"),
        "{said:?}"
    );
}

#[tokio::test]
async fn a_parent_released_and_started_again_never_revives_its_old_sub_task() {
    let w = chain_world("orphan-restarted-parent");
    let (t1, s1) = w.chain().await;
    assert_eq!(w.claimed("jin").await, s1);
    w.store().mark_unenrolled(&maknae_kernel::Containing(
        everyone(),
        [HOBI_UID].into_iter().collect(),
    ));
    w.store().sweep();
    assert_eq!(w.store().record(&s1).unwrap().state, TaskState::Held);
    w.store().release(&t1, &everyone()).unwrap();
    assert_eq!(w.claimed("hobi").await, t1, "the parent starts afresh");
    w.store().release(&s1, &everyone()).unwrap();
    assert_eq!(
        w.claim("jin").await.map(|(t, _)| t.task.task_id),
        None,
        "the old sub-task is not delivered again"
    );
    assert!(parent_ended(&w.store().sweep(), s1, t1));
    assert!(w.store().record(&s1).is_none());
    let reopened = w.restarted();
    assert!(reopened.store().record(&s1).is_none());
}

#[tokio::test]
async fn an_acknowledgement_under_one_root_answers_alike_whatever_another_root_has_reported() {
    let w = chain_world("ack-scope");
    let (t1, s1) = w.chain().await;
    let t9 = w.anothers("hobi");
    w.working(&t9);
    assert_eq!(w.claimed("jin").await, s1);
    w.agent_reports("jin", &s1, "sentinel-609-other-root").await;
    let high = w.store().record(&s1).unwrap().rseq.unwrap();
    let mut answers = Vec::new();
    for upto in [high - 1, high, high + 1] {
        let records = Records::new(0);
        let got = w
            .agent_with("hobi", collect("jin", Some(upto)), Some(t9), &records)
            .await
            .unwrap();
        let reasons: Vec<String> = reasons(&records)
            .into_iter()
            .map(|r| r.replace(&format!("through {upto}"), "through N"))
            .collect();
        answers.push((format!("{got:?}"), reasons));
    }
    assert!(answers.windows(2).all(|a| a[0] == a[1]), "{answers:#?}");
    assert!(
        w.store().record(&s1).is_some(),
        "the other root's report is untouched"
    );
    let page = reports(w.agent("hobi", collect("jin", None), Some(t1)).await);
    assert_eq!(report_ids(&page), vec![s1]);
}

#[tokio::test]
async fn a_parent_started_again_reaches_none_of_its_old_runs_sub_tasks_before_any_sweep() {
    let w = triangle_world("old-run");
    let t1 = w.mine("hobi");
    w.working(&t1);
    let s1 = w.give("hobi", "jin", t1).await;
    let s2 = w.give("hobi", "suga", t1).await;
    assert_eq!(w.claimed("jin").await, s1);
    w.agent_reports("jin", &s1, "sentinel-609-old-run").await;
    w.store().mark_unenrolled(&maknae_kernel::Containing(
        everyone(),
        [HOBI_UID].into_iter().collect(),
    ));
    w.store().sweep();
    w.store().release(&t1, &everyone()).unwrap();
    w.working(&t1);
    for old in [s1, s2] {
        w.store().release(&old, &everyone()).unwrap();
    }
    let status = w
        .agent("hobi", Verb::TaskStatus { task: r(&s1) }, Some(t1))
        .await;
    assert!(unauthorized(&status), "{status:?}");
    assert!(
        reports(w.agent("hobi", collect("jin", None), Some(t1)).await)
            .entries
            .is_empty()
    );
    let rseq = w.store().record(&s1).unwrap().rseq.unwrap();
    w.agent("hobi", collect("jin", Some(rseq)), Some(t1)).await;
    assert!(
        w.store().record(&s1).is_some(),
        "not acknowledged by the new run"
    );
    let ts = w.mine("suga");
    w.working(&ts);
    w.give("suga", "hobi", ts).await;
}

#[tokio::test]
async fn a_fan_out_whose_branches_meet_at_one_agent_is_taken() {
    let w = triangle_world("waits-fan-out");
    let (t1, s1) = w.chain().await;
    let s2 = w.give("hobi", "suga", t1).await;
    assert_eq!(w.claimed("jin").await, s1);
    assert_eq!(w.store().record(&s2).unwrap().state, TaskState::Queued);
    let g = w.give("jin", "suga", s1).await;
    assert_eq!(w.store().record(&g).unwrap().parent, Some(s1));
}

#[tokio::test]
async fn a_queued_task_waits_on_nothing_even_while_due_a_hold() {
    let w = triangle_world("waits-queued-parent");
    let (t1, s1) = w.chain().await;
    let hold_hobi = || {
        w.store().mark_unenrolled(&maknae_kernel::Containing(
            everyone(),
            [HOBI_UID].into_iter().collect(),
        ))
    };
    hold_hobi();
    w.store().sweep();
    for id in [t1, s1] {
        w.store().release(&id, &everyone()).unwrap();
        assert_eq!(w.store().record(&id).unwrap().state, TaskState::Queued);
    }
    hold_hobi();
    let tj = w.mine("jin");
    w.working(&tj);
    w.give("jin", "hobi", tj).await;
}

const HOMELAB_TOOLS: &str = include_str!("../../../packaging/common/tools-homelab.yaml");
const RUST_BUILD: &str =
    "schema_version: 1\npermissions:\n  allow: [\"Tool(rust-build cargo build *)\"]\n";

impl World {
    async fn agent_response(&self, agent: &str, verb: Verb) -> Response {
        self.agent_response_with(agent, verb, &Records::new(0))
            .await
    }

    async fn agent_response_with(
        &self,
        agent: &str,
        verb: Verb,
        records: &Arc<Records>,
    ) -> Response {
        let raw = self.agent_raw(agent, verb, None, records).await;
        let mut cursor = &raw[..];
        let frame = common::read_answer(&mut cursor, 1 << 20)
            .await
            .expect("one frame");
        maknae_proto::decode_response(&frame).unwrap()
    }

    fn catalog_digest(&self, uid: u32) -> maknae_proto::CatalogDigest {
        self.pdp
            .catalog_for(uid, self.me + 1, &maknae_config::ForgeSet::empty())
            .unwrap()
            .digest
    }

    fn tools(&self, body: &str) {
        common::write_shipped_gh_grammar(&self.root);
        common::write_0640(&self.root.join(maknae_config::TOOLS_FILE), body);
        self.pdp.baseline().reload_from_file().unwrap();
    }
}

#[tokio::test]
async fn every_task_claim_reply_kind_is_stamped() {
    let w = world_with("stamp-kinds", "user", true, RUST_BUILD, PLAIN);
    w.tools(HOMELAB_TOOLS);
    let want = Some(w.catalog_digest(HOBI_UID));
    let stamped = |resp: Response, kind: &str| {
        assert_eq!(resp.catalog_digest, want, "{kind}: {resp:?}");
        resp.result
    };
    let idle = stamped(w.agent_response("hobi", CLAIM).await, "claim idle");
    assert!(
        matches!(idle, RespResult::Ok(Payload::TaskIdle)),
        "{idle:?}"
    );
    let beat = || Verb::TaskClaim {
        seen_follow_ups: Some(0),
    };
    let idle = stamped(w.agent_response("hobi", beat()).await, "heartbeat idle");
    assert!(
        matches!(idle, RespResult::Ok(Payload::TaskIdle)),
        "{idle:?}"
    );

    let id = w.submit("hobi", "a").await;
    w.submit("hobi", "b").await;
    let delivered = stamped(w.agent_response("hobi", CLAIM).await, "delivered");
    assert!(
        matches!(delivered, RespResult::Ok(Payload::TaskDelivered(_))),
        "{delivered:?}"
    );
    let follow_ups = stamped(w.agent_response("hobi", beat()).await, "follow-ups");
    assert!(
        matches!(follow_ups, RespResult::Ok(Payload::TaskFollowUps(_))),
        "{follow_ups:?}"
    );
    w.ask(Verb::TaskStop { task: r(&id) }).await;
    let closed = stamped(w.agent_response("hobi", beat()).await, "closed");
    assert!(
        matches!(closed, RespResult::Ok(Payload::TaskState(_))),
        "{closed:?}"
    );
}

#[tokio::test]
async fn a_tools_reload_changes_the_next_stamp() {
    let w = world_with("stamp-reload", "user", true, RUST_BUILD, PLAIN);
    w.tools(HOMELAB_TOOLS);
    let before = w.agent_response("hobi", CLAIM).await.catalog_digest;
    assert_eq!(before, Some(w.catalog_digest(HOBI_UID)));
    w.tools(&HOMELAB_TOOLS.replace(
        "Build, check, lint and test a workspace with no network.",
        "sentinel-674 reloaded",
    ));
    let after = w.agent_response("hobi", CLAIM).await.catalog_digest;
    assert_eq!(after, Some(w.catalog_digest(HOBI_UID)));
    assert_ne!(after, before);
}

#[tokio::test]
async fn an_idle_claim_whose_tasker_standing_is_undecided_is_stamped() {
    let w = world("stamp-undecided", "user", true);
    let queued = w.anothers("hobi");
    common::write_0640(
        &maknae_authz_basic::PolicyPaths::in_dir(&w.root).bindings,
        &format!(
            "schema_version: 1\nbindings:\n  user: [\"{}\", \"sentinel-674-no-such-user\"]\n",
            w.user
        ),
    );
    w.pdp.baseline().reload_from_file().unwrap();
    let records = Records::new(0);
    let resp = w.agent_response_with("hobi", CLAIM, &records).await;
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::TaskIdle)),
        "{resp:?}"
    );
    let rec = task_records(&records).pop().unwrap();
    assert!(
        rec.outcome
            .reason
            .starts_with("idle: the tasker's standing could not be decided: "),
        "{}",
        rec.outcome.reason
    );
    assert_eq!(rec.subject.task_id, Some(queued.to_string()));
    assert_eq!(resp.catalog_digest, Some(w.catalog_digest(HOBI_UID)));
}

/// `inner`, whose load reads as another after its first `stable` readings.
struct LoadChangesAfter {
    inner: Arc<dyn maknae_kernel::EnrollmentView>,
    stable: usize,
    reads: std::sync::atomic::AtomicUsize,
    first: Arc<dyn std::any::Any + Send + Sync>,
}

impl maknae_kernel::EnrollmentView for LoadChangesAfter {
    fn agent_uid(&self, id: &maknae_config::AgentId) -> Option<u32> {
        self.inner.agent_uid(id)
    }
    fn agents(&self) -> Vec<(maknae_config::AgentId, u32)> {
        self.inner.agents()
    }
    fn is_enrolled(&self, uid: u32) -> bool {
        self.inner.is_enrolled(uid)
    }
    fn contained(&self, uid: u32) -> bool {
        self.inner.contained(uid)
    }
    fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
        self.inner.contained_uids()
    }
    fn unresolved(&self, uid: u32) -> bool {
        self.inner.unresolved(uid)
    }
    fn board(&self, agent: &maknae_config::AgentId) -> bool {
        self.inner.board(agent)
    }
    fn load(&self) -> maknae_kernel::Load {
        let n = self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if n < self.stable {
            maknae_kernel::Load::installed(Arc::clone(&self.first))
        } else {
            maknae_kernel::Load::installed(Arc::new(n))
        }
    }
}

#[tokio::test]
async fn a_claim_that_loses_the_race_to_a_reload_is_idle_and_stamped() {
    let mut w = world("stamp-lost-race", "user", true);
    let queued = w.submit("hobi", "a").await;
    w.agents.view = Arc::new(LoadChangesAfter {
        inner: Arc::clone(&w.agents.view),
        stable: 2,
        reads: Default::default(),
        first: Arc::new(()),
    });
    let records = Records::new(0);
    let resp = w.agent_response_with("hobi", CLAIM, &records).await;
    assert!(
        matches!(resp.result, RespResult::Ok(Payload::TaskIdle)),
        "{resp:?}"
    );
    let said = task_records(&records);
    assert_eq!(
        said.iter()
            .map(|r| r.outcome.reason.as_str())
            .collect::<Vec<_>>(),
        ["intent recorded", "idle"]
    );
    assert_eq!(w.store().record(&queued).unwrap().state, TaskState::Queued);
    assert_eq!(resp.catalog_digest, Some(w.catalog_digest(HOBI_UID)));
}

mod board {
    use super::*;
    use maknae_audit_append::AuditRecord;
    use maknae_kernel::{
        BoardKey, BoardSeam, BoardStore, Caps, Fail, FixedSwitches, LabelValue, PostLabels,
        Settings,
    };
    use maknae_proto::{
        Addressee, Author, BoardDefect, BoardPage, Labels, PostDraft, PostId, PostKind,
    };

    const BOARD_ROLES: &str =
        "roles:\n  user:\n    allow: [\"session.task\", \"board.post\", \"board.read\"]\n";
    const LABEL: &str = "post.sentinel-695.level";

    type Pdp = maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>;

    fn board_world(tag: &str) -> World {
        let mut w = world_of(
            tag,
            "user",
            BOARD_ROLES,
            &[
                ("hobi", HOBI_UID, PLAIN),
                ("suga", SUGA_UID, PLAIN),
                ("jin", JIN_UID, PLAIN),
            ],
        );
        w.switch(true, &["hobi", "suga", "jin"]);
        w.enable(w.me, true);
        w.enable(OTHER, true);
        w
    }

    impl World {
        fn switch(&mut self, site: bool, agents: &[&str]) {
            self.agents.switches = Arc::new(FixedSwitches {
                site,
                agents: agents
                    .iter()
                    .map(|a| maknae_config::AgentId::parse(a).unwrap())
                    .collect(),
            });
        }

        fn enable(&self, uid: u32, on: bool) {
            self.agents
                .board
                .set_settings(
                    BoardKey(uid),
                    Settings {
                        enabled: on,
                        ..Settings::default()
                    },
                )
                .unwrap();
        }

        fn key(&self) -> BoardKey {
            BoardKey(self.me)
        }

        fn at_work(&self, agent: &str) -> TaskId {
            let id = self.mine(agent);
            self.working(&id);
            id
        }

        async fn board(
            &self,
            agent: &str,
            verb: Verb,
            task: TaskId,
        ) -> (RespResult, Vec<AuditRecord>) {
            let pdp = Arc::clone(&self.pdp);
            self.board_as(&pdp, agent, verb, task).await
        }

        async fn board_as<P>(
            &self,
            authorizer: &Arc<P>,
            agent: &str,
            verb: Verb,
            task: TaskId,
        ) -> (RespResult, Vec<AuditRecord>)
        where
            P: maknae_security::Authorizer
                + maknae_kernel::SensitiveNow
                + maknae_kernel::CatalogNow
                + Send
                + Sync
                + 'static,
        {
            let records = Records::new(0);
            let answer = self
                .agent_as(authorizer, agent, verb, Some(task), &records)
                .await
                .unwrap_or_else(|| panic!("no answer: {:?}", records.snapshot()));
            let records = records
                .snapshot()
                .into_iter()
                .filter(|r| r.action.starts_with("board."))
                .collect();
            (answer, records)
        }

        /// A post written through the store, as the kernel writes one from `author`.
        fn stored(&self, author: &str, body: &str, labels: PostLabels) -> PostId {
            self.agents
                .board
                .post(
                    self.key(),
                    (Author::Agent(author.into()), Some(uid_of(author))),
                    None,
                    labels,
                    note(body),
                    &*self.agents.view,
                )
                .unwrap()
                .post
                .id
        }

        fn seq(&self, id: PostId) -> u64 {
            self.agents.board.get(self.key(), id).unwrap().seq
        }

        /// A post written through the store on `key`'s board, as the kernel writes one.
        fn stored_on(
            &self,
            key: BoardKey,
            author: &str,
            draft: PostDraft,
            labels: PostLabels,
        ) -> PostId {
            self.agents
                .board
                .post(
                    key,
                    (Author::Agent(author.into()), Some(uid_of(author))),
                    None,
                    labels,
                    draft,
                    &*self.agents.view,
                )
                .unwrap()
                .post
                .id
        }

        /// A person's listing below `before`, decided by `authorizer`, and its board records.
        async fn list_as<P>(
            &self,
            authorizer: &Arc<P>,
            before: Option<u64>,
        ) -> (RespResult, Vec<AuditRecord>)
        where
            P: maknae_security::Authorizer
                + maknae_kernel::SensitiveNow
                + maknae_kernel::CatalogNow
                + Send
                + Sync
                + 'static,
        {
            self.listing_as(authorizer, Verb::BoardList { before, new: false })
                .await
        }

        /// A person's listing request `verb`, decided by `authorizer`, and its board records.
        async fn listing_as<P>(
            &self,
            authorizer: &Arc<P>,
            verb: Verb,
        ) -> (RespResult, Vec<AuditRecord>)
        where
            P: maknae_security::Authorizer
                + maknae_kernel::SensitiveNow
                + maknae_kernel::CatalogNow
                + Send
                + Sync
                + 'static,
        {
            let records = Records::new(0);
            let raw = {
                let _shared = STORE.read().await;
                let (session, gate) = self.person_session();
                let body = request_body(verb, None);
                self.serve_as(
                    Arc::clone(authorizer),
                    session,
                    gate,
                    body,
                    &records,
                    None,
                    self.wiring(),
                )
                .await
            };
            (answer_of(&raw).await, board_records(&records))
        }

        fn cursor(&self, agent: &str) -> u64 {
            let agent = maknae_config::AgentId::parse(agent).unwrap();
            self.agents.board.plan_read(self.key(), &agent, None).cursor
        }
    }

    async fn answer_of(raw: &[u8]) -> RespResult {
        let mut cursor = raw;
        let frame = common::read_answer(&mut cursor, 1 << 20)
            .await
            .expect("one frame");
        maknae_proto::decode_response(&frame).unwrap().result
    }

    fn board_records(records: &Arc<Records>) -> Vec<AuditRecord> {
        records
            .snapshot()
            .into_iter()
            .filter(|r| r.action.starts_with("board."))
            .collect()
    }

    fn note(body: &str) -> PostDraft {
        PostDraft {
            kind: PostKind::Note,
            to: Addressee::Board,
            in_reply_to: None,
            body: secret(body),
            attachments: vec![],
        }
    }

    fn reply(body: &str, to: PostId) -> PostDraft {
        PostDraft {
            kind: PostKind::Answer,
            in_reply_to: Some(to),
            ..note(body)
        }
    }

    fn post(draft: PostDraft) -> Verb {
        Verb::BoardPost { post: draft }
    }

    fn read(seen_through: Option<PostId>) -> Verb {
        Verb::BoardRead { seen_through }
    }

    fn labelled() -> PostLabels {
        PostLabels(
            [(
                "sentinel-695.level".to_string(),
                LabelValue::Str("x".into()),
            )]
            .into(),
        )
    }

    fn posted(r: RespResult) -> PostId {
        match r {
            RespResult::Ok(Payload::BoardPosted(id)) => id,
            other => panic!("not posted: {other:?}"),
        }
    }

    fn page_of(r: RespResult) -> BoardPage {
        match r {
            RespResult::Ok(Payload::BoardPage(p)) => p,
            other => panic!("not a page: {other:?}"),
        }
    }

    fn bodies(page: &BoardPage) -> Vec<String> {
        page.posts
            .iter()
            .map(|p| p.draft.body.expose().to_string())
            .collect()
    }

    fn refused(r: &RespResult) -> Option<BoardDefect> {
        match r {
            RespResult::Err(e) => match e.code {
                ProtoErrCode::BoardRefused(d) => Some(d),
                _ => None,
            },
            RespResult::Ok(_) => None,
        }
    }

    fn said(records: &[AuditRecord]) -> Vec<(String, String, String)> {
        records
            .iter()
            .map(|r| {
                (
                    r.outcome.result.clone(),
                    r.outcome.reason.clone(),
                    r.outcome.posture.clone(),
                )
            })
            .collect()
    }

    fn one(result: &str, reason: &str, posture: &str) -> Vec<(String, String, String)> {
        vec![(result.into(), reason.into(), posture.into())]
    }

    fn read_outcome(records: &[AuditRecord]) -> maknae_audit_append::BoardAudit {
        records
            .iter()
            .find(|r| r.action == "board.read" && r.outcome.reason == "done")
            .and_then(|r| r.board.clone())
            .unwrap_or_else(|| panic!("no read outcome: {records:?}"))
    }

    fn denies(w: &World, readers: &[&str]) -> Arc<common::DeniesLabel<Pdp>> {
        Arc::new(common::DeniesLabel {
            inner: Arc::clone(&w.pdp),
            label: LABEL,
            readers: readers.iter().map(|r| r.to_string()).collect(),
        })
    }

    #[tokio::test]
    async fn two_agents_of_one_person_post_and_read_each_other() {
        let w = board_world("board-two");
        let (h, j) = (w.at_work("hobi"), w.at_work("jin"));
        let question = PostDraft {
            kind: PostKind::Question,
            to: Addressee::Agents(vec!["jin".into()]),
            ..note("sentinel-695-question")
        };
        let q = posted(w.board("hobi", post(question), h).await.0);
        let page = page_of(w.board("jin", read(None), j).await.0);
        assert!(!page.more);
        assert_eq!(page.posts.len(), 1);
        let got = &page.posts[0];
        assert_eq!(got.id, q);
        assert_eq!(got.author, Author::Agent("hobi".into()));
        assert_eq!(got.task, Some(h));
        assert_eq!(got.at_secs, T0);
        assert_eq!(got.labels, Labels {});
        assert_eq!(got.draft.kind, PostKind::Question);
        assert_eq!(got.draft.to, Addressee::Agents(vec!["jin".into()]));
        assert_eq!(got.draft.body.expose(), "sentinel-695-question");
        assert_eq!(
            bodies(&page_of(w.board("hobi", read(None), h).await.0)),
            ["sentinel-695-question"]
        );
        let a = posted(
            w.board("jin", post(reply("sentinel-695-answer", q)), j)
                .await
                .0,
        );
        let page = page_of(w.board("hobi", read(Some(q)), h).await.0);
        assert_eq!(w.cursor("hobi"), w.seq(q));
        assert_eq!(bodies(&page), ["sentinel-695-answer"]);
        let answer = &page.posts[0];
        assert_eq!(answer.id, a);
        assert_eq!(answer.author, Author::Agent("jin".into()));
        assert_eq!(answer.task, Some(j));
        assert_eq!(answer.draft.in_reply_to, Some(q));
    }

    #[tokio::test]
    async fn an_agent_working_for_another_person_sees_only_its_own_board() {
        let w = board_world("board-other");
        let h = w.at_work("hobi");
        let s = w.theirs("suga");
        w.working(&s);
        posted(w.board("hobi", post(note("sentinel-695-mine")), h).await.0);
        let page = page_of(w.board("suga", read(None), s).await.0);
        assert!(page.posts.is_empty(), "{page:?}");
        posted(
            w.board("suga", post(note("sentinel-695-theirs")), s)
                .await
                .0,
        );
        let page = page_of(w.board("hobi", read(None), h).await.0);
        assert_eq!(bodies(&page), ["sentinel-695-mine"]);
        let theirs = page_of(w.board("suga", read(None), s).await.0);
        assert_eq!(bodies(&theirs), ["sentinel-695-theirs"]);
    }

    #[tokio::test]
    async fn each_switch_off_refuses_with_its_reason() {
        let mut w = board_world("board-switches");
        let h = w.at_work("hobi");
        let cases: [(&str, bool, &[&str], bool); 3] = [
            ("board off: site", false, &["hobi"], true),
            ("board off: agent", true, &["jin"], true),
            ("board off: tasker", true, &["hobi"], false),
        ];
        for (reason, site, agents, enabled) in cases {
            w.switch(site, agents);
            w.enable(w.me, enabled);
            for verb in [post(note("sentinel-695-off")), read(None)] {
                let (answer, records) = w.board("hobi", verb, h).await;
                assert!(unauthorized(&answer), "{reason}: {answer:?}");
                assert_eq!(said(&records), one("deny", reason, "unavailable"));
                assert_eq!(
                    records[0].object.as_deref(),
                    Some(&*format!("board:users/{}", w.me))
                );
            }
        }
        w.switch(true, &["hobi"]);
        w.enable(w.me, true);
        posted(w.board("hobi", post(note("sentinel-695-on")), h).await.0);
        assert_eq!(
            bodies(&page_of(w.board("hobi", read(None), h).await.0)),
            ["sentinel-695-on"]
        );
    }

    const BOARD_ON: &str =
        "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nboard: true\n";
    const BOARD_OFF: &str =
        "schema_version: 1\npermissions:\n  allow: []\n  deny: []\nboard: false\n";

    impl World {
        /// The switches the daemon builds, from a `maknae.yaml` that ends in `site`.
        fn configured(&mut self, tag: &str, site: &str) {
            let dir = self.root.join(tag);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
            common::write_0640(
                &dir.join("maknae.yaml"),
                &format!("deployment:\n  mode: container\n{site}"),
            );
            let boot = maknae_kernel::boot_as_owner(&dir).expect("boots");
            self.agents.switches = Arc::new(maknae_kernel::ConfiguredSwitches::from_boot(
                &boot,
                Arc::new(maknae_kernel::SnapshotEnrollment(Arc::clone(&self.pdp))),
            ));
        }
    }

    #[tokio::test]
    async fn the_configured_switches_gate_on_maknae_yaml_and_the_installed_policy() {
        let mut w = board_world("board-configured");
        let h = w.at_work("hobi");
        w.agent_policy("hobi", BOARD_ON);
        w.configured("site-on", "board:\n  enabled: true\n");
        posted(w.board("hobi", post(note("sentinel-698-on")), h).await.0);

        w.configured("site-absent", "");
        let (answer, records) = w.board("hobi", post(note("sentinel-698-site")), h).await;
        assert!(unauthorized(&answer), "{answer:?}");
        assert_eq!(
            said(&records),
            one("deny", "board off: site", "unavailable")
        );
        w.configured("site-off", "board:\n  enabled: false\n");
        let (answer, records) = w.board("hobi", post(note("sentinel-698-site")), h).await;
        assert!(unauthorized(&answer), "{answer:?}");
        assert_eq!(
            said(&records),
            one("deny", "board off: site", "unavailable")
        );

        w.configured("site-on-again", "board:\n  enabled: true\n");
        w.agent_policy("hobi", BOARD_OFF);
        let (answer, records) = w.board("hobi", post(note("sentinel-698-agent")), h).await;
        assert!(unauthorized(&answer), "{answer:?}");
        assert_eq!(
            said(&records),
            one("deny", "board off: agent", "unavailable")
        );
        w.agent_policy("hobi", PLAIN);
        let (answer, records) = w.board("hobi", post(note("sentinel-698-agent")), h).await;
        assert!(unauthorized(&answer), "{answer:?}");
        assert_eq!(
            said(&records),
            one("deny", "board off: agent", "unavailable")
        );

        w.agent_policy("hobi", BOARD_ON);
        w.enable(w.me, false);
        let (answer, records) = w.board("hobi", post(note("sentinel-698-tasker")), h).await;
        assert!(unauthorized(&answer), "{answer:?}");
        assert_eq!(
            said(&records),
            one("deny", "board off: tasker", "unavailable")
        );

        w.enable(w.me, true);
        posted(
            w.board("hobi", post(note("sentinel-698-reloaded")), h)
                .await
                .0,
        );
        assert_eq!(
            bodies(&page_of(w.board("hobi", read(None), h).await.0)),
            ["sentinel-698-on", "sentinel-698-reloaded"]
        );
    }

    #[tokio::test]
    async fn an_agent_rooted_chain_has_no_board() {
        let w = board_world("board-rooted");
        let j = w.insert(
            "jin",
            JIN_UID,
            Tasker::Agent {
                agent: "hobi".into(),
                uid: HOBI_UID,
            },
        );
        w.working(&j);
        for verb in [post(note("sentinel-695-rooted")), read(None)] {
            let (answer, records) = w.board("jin", verb, j).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                said(&records),
                one("deny", "board off: the chain has no tasker", "unavailable")
            );
        }
    }

    #[tokio::test]
    async fn a_person_on_the_client_channel_is_refused_not_served() {
        let w = board_world("board-client");
        let h = w.at_work("hobi");
        posted(
            w.board("hobi", post(note("sentinel-695-client")), h)
                .await
                .0,
        );
        for verb in [post(note("sentinel-695-client")), read(None)] {
            let records = Records::new(0);
            let answer = w.ask_with(verb, &records).await;
            assert!(unauthorized(&answer), "{answer:?}");
            let records: Vec<_> = records
                .snapshot()
                .into_iter()
                .filter(|r| r.action.starts_with("board."))
                .collect();
            assert_eq!(
                said(&records),
                one(
                    "deny",
                    "board: not served on the client channel",
                    "unavailable"
                )
            );
        }
    }

    #[tokio::test]
    async fn a_malformed_addressee_is_a_bad_request_before_the_gate() {
        let w = world_in("board-pregate", "user", BOARD_ROLES, PLAIN, PLAIN);
        let h = w.at_work("hobi");
        let draft = PostDraft {
            to: Addressee::Agents(vec!["Not An Agent".into()]),
            ..note("sentinel-695-pregate")
        };
        let (answer, records) = w.board("hobi", post(draft), h).await;
        assert!(
            matches!(&answer, RespResult::Err(e) if e.code == ProtoErrCode::BadRequest),
            "{answer:?}"
        );
        assert_eq!(
            said(&records),
            one(
                "deny",
                "board.post fails operand pre-gate: addressee not an agent id",
                "unauthorized"
            )
        );
    }

    #[tokio::test]
    async fn a_post_and_a_read_are_audited_without_the_body() {
        let w = board_world("board-audit");
        let (h, j) = (w.at_work("hobi"), w.at_work("jin"));
        let draft = PostDraft {
            attachments: vec![maknae_proto::Attachment {
                label: "sentinel-695-label".into(),
                media: maknae_proto::Media::TextPlain,
                content: secret("sentinel-695-attachment"),
            }],
            to: Addressee::Agents(vec!["jin".into(), "suga".into()]),
            ..note("sentinel-695-body")
        };
        let (answer, posting) = w.board("hobi", post(draft), h).await;
        let id = posted(answer);
        assert_eq!(
            said(&posting),
            [
                (
                    "permit".into(),
                    "intent recorded".into(),
                    "authorized".into()
                ),
                ("permit".into(), "done".into(), "authorized".into())
            ]
        );
        let object = format!("board:users/{}", w.me);
        for r in &posting {
            assert_eq!(r.object.as_deref(), Some(&*object));
            assert_eq!(r.subject.agent.as_deref(), Some("hobi"));
            assert_eq!(r.subject.task_id, Some(h.to_string()));
            assert_eq!(r.subject.role.as_deref(), Some("user"));
            let b = r.board.as_ref().expect("a board block");
            assert_eq!(b.kind.as_deref(), Some("note"));
            assert_eq!(b.to.as_deref(), Some("agents:jin,suga"));
            assert_eq!(b.attachments, Some(1));
            assert_eq!(b.body_bytes, Some("sentinel-695-body".len() as u32));
            assert_eq!(
                b.attachment_bytes,
                Some("sentinel-695-attachment".len() as u32)
            );
            let digest = b.digest.as_deref().expect("a digest");
            assert_eq!(digest.len(), 96);
            assert!(digest
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        }
        let outcome = posting[1].board.as_ref().unwrap();
        assert_eq!(outcome.post_id, Some(id.to_string()));
        assert_eq!(outcome.seq, Some(w.seq(id)));
        assert_eq!(posting[0].board.as_ref().unwrap().post_id, None);
        let (answer, reading) = w.board("jin", read(None), j).await;
        assert_eq!(page_of(answer).posts.len(), 1);
        assert_eq!(
            said(&reading),
            [
                (
                    "permit".into(),
                    "intent recorded".into(),
                    "authorized".into()
                ),
                ("permit".into(), "done".into(), "authorized".into())
            ]
        );
        assert_eq!(reading[0].board.as_ref().unwrap().cursor, Some(0));
        let b = read_outcome(&reading);
        let seq = w.seq(id);
        assert_eq!(
            (b.first_seq, b.last_seq, b.returned, b.withheld, b.cursor),
            (Some(seq), Some(seq), Some(1), Some(0), Some(0))
        );
        for r in posting.iter().chain(&reading) {
            let json = maknae_audit_append::canonical_json(r).unwrap();
            assert!(!json.contains("sentinel-695-body"), "{json}");
            assert!(!json.contains("sentinel-695-attachment"), "{json}");
        }
    }

    #[tokio::test]
    async fn an_acknowledged_post_is_not_redelivered_and_an_unacknowledged_one_is() {
        let w = board_world("board-ack");
        let (h, j) = (w.at_work("hobi"), w.at_work("jin"));
        let p1 = posted(w.board("hobi", post(note("p1")), h).await.0);
        let p2 = posted(w.board("hobi", post(note("p2")), h).await.0);
        assert_eq!(
            bodies(&page_of(w.board("jin", read(None), j).await.0)),
            ["p1", "p2"]
        );
        assert_eq!(
            bodies(&page_of(w.board("jin", read(Some(p1)), j).await.0)),
            ["p2"]
        );
        assert_eq!(w.cursor("jin"), w.seq(p1));
        assert_eq!(
            bodies(&page_of(w.board("jin", read(None), j).await.0)),
            ["p2"],
            "an unacknowledged post comes again"
        );
        let w = w.restarted();
        assert_eq!(w.cursor("jin"), w.seq(p1), "the cursor is durable");
        assert_eq!(
            bodies(&page_of(w.board("jin", read(Some(p2)), j).await.0)),
            ["p2"],
            "after a restart nothing was sent, so the acknowledgement moves nothing"
        );
        assert_eq!(
            bodies(&page_of(w.board("jin", read(Some(p2)), j).await.0)),
            Vec::<String>::new()
        );
        assert_eq!(w.cursor("jin"), w.seq(p2));
        let w = w.restarted();
        assert!(page_of(w.board("jin", read(None), j).await.0)
            .posts
            .is_empty());
    }

    #[tokio::test]
    async fn a_labelled_post_is_withheld_from_one_reader_and_returned_to_another() {
        let w = board_world("board-withheld");
        let (j, s) = (w.at_work("jin"), w.at_work("suga"));
        w.stored("hobi", "sentinel-695-labelled", labelled());
        w.stored("hobi", "p2", PostLabels::default());
        w.stored("hobi", "p3", PostLabels::default());
        let pdp = denies(&w, &["jin"]);
        let (answer, records) = w.board_as(&pdp, "jin", read(None), j).await;
        let page = page_of(answer);
        assert_eq!(bodies(&page), ["p2", "p3"]);
        assert!(!page.more);
        let b = read_outcome(&records);
        assert_eq!((b.returned, b.withheld), (Some(2), Some(1)));
        let theirs = page_of(w.board_as(&pdp, "suga", read(None), s).await.0);
        assert_eq!(bodies(&theirs), ["sentinel-695-labelled", "p2", "p3"]);
    }

    #[tokio::test]
    async fn a_reply_to_a_post_withheld_below_the_cursor_arrives_without_its_target() {
        let w = board_world("board-reply-below");
        let (h, j) = (w.at_work("hobi"), w.at_work("jin"));
        let a = w.stored("hobi", "sentinel-695-labelled", labelled());
        let b = w.stored("hobi", "b", PostLabels::default());
        let pdp = denies(&w, &["jin"]);
        assert_eq!(
            bodies(&page_of(w.board_as(&pdp, "jin", read(None), j).await.0)),
            ["b"]
        );
        assert!(page_of(w.board_as(&pdp, "jin", read(Some(b)), j).await.0)
            .posts
            .is_empty());
        assert_eq!(w.cursor("jin"), w.seq(b));
        let r = posted(w.board_as(&pdp, "hobi", post(reply("r", a)), h).await.0);
        let page = page_of(w.board_as(&pdp, "jin", read(None), j).await.0);
        assert_eq!(bodies(&page), ["r"]);
        assert_eq!(page.posts[0].id, r);
        assert_eq!(page.posts[0].draft.in_reply_to, None);
        let theirs = page_of(w.board_as(&pdp, "hobi", read(None), h).await.0);
        let got = theirs.posts.iter().find(|p| p.id == r).unwrap();
        assert_eq!(got.draft.in_reply_to, Some(a), "visible to its author");
    }

    #[tokio::test]
    async fn a_reply_naming_a_withheld_post_is_refused_as_a_reply_to_no_post() {
        let w = board_world("board-reply-withheld");
        let j = w.at_work("jin");
        let a = w.stored("hobi", "sentinel-695-labelled", labelled());
        let pdp = denies(&w, &["jin"]);
        let (withheld, withheld_said) = w.board_as(&pdp, "jin", post(reply("x", a)), j).await;
        let (missing, missing_said) = w
            .board_as(&pdp, "jin", post(reply("x", PostId([0x69; 16]))), j)
            .await;
        assert_eq!(refused(&withheld), Some(BoardDefect::NoSuchPost));
        assert_eq!(withheld, missing);
        assert_eq!(said(&withheld_said), said(&missing_said));
        assert_eq!(
            said(&withheld_said),
            one(
                "deny",
                "in_reply_to names no post on the board",
                "unauthorized"
            )
        );
        assert_eq!(w.agents.board.candidates(w.key(), 0, 10).len(), 1);
    }

    #[tokio::test]
    async fn a_reader_behind_only_withheld_posts_gets_an_empty_page_and_its_cursor_stays() {
        let w = board_world("board-behind");
        let j = w.at_work("jin");
        let posted: Vec<PostId> = (0..40)
            .map(|n| w.stored("hobi", &format!("sentinel-695-l{n}"), labelled()))
            .collect();
        let last = posted[39];
        let pdp = denies(&w, &["jin"]);
        let (answer, records) = w.board_as(&pdp, "jin", read(None), j).await;
        let page = page_of(answer);
        assert!(page.posts.is_empty());
        assert!(!page.more);
        assert_eq!(
            w.cursor("jin"),
            0,
            "only an acknowledgement moves the cursor"
        );
        assert!(!w.board_blobs.has(&format!("cursor.{}.jin", w.me)));
        assert!(w.seq(last) > 0);
        let b = read_outcome(&records);
        assert_eq!(
            (b.returned, b.withheld, b.cursor),
            (Some(0), Some(40), Some(0))
        );
        w.stored("hobi", "p", PostLabels::default());
        let (answer, records) = w.board_as(&pdp, "jin", read(None), j).await;
        assert_eq!(bodies(&page_of(answer)), ["p"]);
        assert_eq!(
            read_outcome(&records).withheld,
            Some(40),
            "the next read decides them again"
        );
    }

    #[tokio::test]
    async fn a_permit_with_an_obligation_the_kernel_cannot_honour_is_undecided() {
        let w = board_world("board-obligation");
        let j = w.at_work("jin");
        w.stored("hobi", "sentinel-695-labelled", labelled());
        w.stored("hobi", "p", PostLabels::default());
        let pdp = Arc::new(common::PermitsWithObligation {
            inner: Arc::clone(&w.pdp),
            label: LABEL,
        });
        let (answer, records) = w.board_as(&pdp, "jin", read(None), j).await;
        assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
        assert_eq!(
            said(&records)[1..],
            one(
                "deny",
                "board: the decision did not complete",
                "unavailable"
            )
        );
        assert_eq!(w.cursor("jin"), 0, "neither delivered nor skipped");
        assert_eq!(
            bodies(&page_of(w.board("jin", read(None), j).await.0)),
            ["sentinel-695-labelled", "p"]
        );
    }

    #[tokio::test]
    async fn an_undecided_post_is_never_skipped_and_refuses_the_read() {
        let w = board_world("board-undecided");
        let j = w.at_work("jin");
        for n in 0..3 {
            w.stored("hobi", &format!("l{n}"), labelled());
        }
        let pdp = Arc::new(common::PanicsOnLabel {
            inner: Arc::clone(&w.pdp),
            label: LABEL,
        });
        let (answer, records) = w.board_as(&pdp, "jin", read(None), j).await;
        assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
        assert_eq!(
            said(&records)[1..],
            one(
                "deny",
                "board: the decision did not complete",
                "unavailable"
            )
        );
        assert_eq!(w.cursor("jin"), 0);
        assert_eq!(
            bodies(&page_of(w.board("jin", read(None), j).await.0)),
            ["l0", "l1", "l2"]
        );
    }

    #[tokio::test]
    async fn a_stalled_walk_returns_what_it_kept_and_says_more() {
        let w = board_world("board-stalled");
        let j = w.at_work("jin");
        w.stored("hobi", "p1", PostLabels::default());
        let p2 = w.stored("hobi", "p2", PostLabels::default());
        w.stored("hobi", "l", labelled());
        w.stored("hobi", "p4", PostLabels::default());
        let own = posted(w.board("jin", post(note("j")), j).await.0);
        let pdp = Arc::new(common::UndecidedOnLabel {
            inner: Arc::clone(&w.pdp),
            label: LABEL,
        });
        let (answer, records) = w.board_as(&pdp, "jin", read(None), j).await;
        let page = page_of(answer);
        assert_eq!(bodies(&page), ["p1", "p2"]);
        assert!(page.more);
        let b = read_outcome(&records);
        assert_eq!((b.returned, b.withheld), (Some(2), Some(0)));
        assert_eq!(w.cursor("jin"), 0);
        let again = page_of(w.board_as(&pdp, "jin", read(Some(own)), j).await.0);
        assert_eq!(bodies(&again), ["p1", "p2"]);
        assert_eq!(
            w.cursor("jin"),
            0,
            "a post past what was sent is not acknowledged"
        );
        assert_eq!(
            bodies(&page_of(w.board("jin", read(Some(p2)), j).await.0)),
            ["l", "p4", "j"]
        );
        assert_eq!(w.cursor("jin"), w.seq(p2));
    }

    #[tokio::test]
    async fn an_unwritten_reply_lets_no_acknowledgement_pass_unsent_posts() {
        let w = board_world("board-unwritten");
        let (h, j) = (w.at_work("hobi"), w.at_work("jin"));
        for body in ["p1", "p2", "p3"] {
            posted(w.board("hobi", post(note(body)), h).await.0);
        }
        let own = posted(w.board("jin", post(note("j")), j).await.0);
        let records = Records::new(0);
        let pdp = Arc::clone(&w.pdp);
        w.serve_unread(&pdp, "jin", read(None), Some(j), &records)
            .await;
        let undelivered: Vec<_> = records
            .snapshot()
            .into_iter()
            .filter(|r| r.action == "board.read")
            .map(|r| (r.outcome.result, r.outcome.reason, r.outcome.posture))
            .collect();
        assert!(
            undelivered.contains(&(
                "permit".into(),
                "delivery failed: response not written".into(),
                "undelivered".into()
            )),
            "{undelivered:?}"
        );
        assert_eq!(w.cursor("jin"), 0);
        assert_eq!(
            bodies(&page_of(w.board("jin", read(Some(own)), j).await.0)),
            ["p1", "p2", "p3", "j"]
        );
    }

    #[tokio::test]
    async fn a_refused_post_names_its_defect_on_the_wire() {
        let mut w = board_world("board-refused");
        w.agents.board = Arc::new(
            BoardStore::open_with(
                Box::new(w.board_blobs.clone()),
                w.clock.clone(),
                Caps {
                    board: 4,
                    author: 2,
                },
            )
            .unwrap(),
        );
        let (h, j) = (w.at_work("hobi"), w.at_work("jin"));
        let ask = |agent: &'static str, task: TaskId, draft: PostDraft| {
            let w = &w;
            async move { w.board(agent, post(draft), task).await }
        };
        let (answer, records) = ask("hobi", h, reply("x", PostId([0x69; 16]))).await;
        assert_eq!(refused(&answer), Some(BoardDefect::NoSuchPost));
        assert_eq!(
            said(&records),
            one(
                "deny",
                "in_reply_to names no post on the board",
                "unauthorized"
            )
        );

        w.board_blobs.fail(Some(Fail::Every));
        let (answer, records) = ask("hobi", h, note("x")).await;
        w.board_blobs.fail(None);
        assert_eq!(refused(&answer), Some(BoardDefect::TryAgain));
        assert_eq!(records[1].outcome.result, "permit");
        assert!(
            records[1].outcome.reason.starts_with("store: "),
            "{records:?}"
        );

        let armed = w.board_blobs.clone();
        w.board_blobs
            .after_save(move || armed.fail(Some(Fail::Unsynced)));
        let (answer, records) = ask("hobi", h, note("x")).await;
        w.board_blobs.fail(None);
        assert_eq!(refused(&answer), Some(BoardDefect::OutcomeUnknown));
        assert!(
            records[1].outcome.reason.starts_with("outcome unknown: "),
            "{records:?}"
        );
        assert_eq!(records[1].outcome.posture, "unavailable");

        for body in ["h1", "h2"] {
            posted(ask("hobi", h, note(body)).await.0);
        }
        let (answer, records) = ask("hobi", h, note("h3")).await;
        assert_eq!(refused(&answer), Some(BoardDefect::AuthorAtCap));
        assert_eq!(records[1].outcome.reason, "author at cap");
        for body in ["j1", "j2"] {
            posted(ask("jin", j, note(body)).await.0);
        }
        let (answer, records) = ask("jin", j, note("j3")).await;
        assert_eq!(refused(&answer), Some(BoardDefect::Full));
        assert_eq!(records[1].outcome.reason, "board full");

        let other = Arc::new(common::OtherBoard {
            inner: Arc::clone(&w.pdp),
            board: "users/31337",
        });
        let (answer, records) = w.board_as(&other, "hobi", read(None), h).await;
        assert!(unauthorized(&answer), "{answer:?}");
        assert_eq!(
            said(&records),
            one(
                "deny",
                "partition: the board is outside the task's partition",
                "unauthorized"
            )
        );

        w.switch(false, &["hobi", "jin"]);
        let (answer, _) = w.board("hobi", read(None), h).await;
        assert!(unauthorized(&answer), "{answer:?}");
    }

    #[tokio::test]
    async fn a_switch_turned_off_refuses_the_next_request() {
        let mut w = board_world("board-switch-off");
        let h = w.at_work("hobi");
        posted(w.board("hobi", post(note("a")), h).await.0);
        w.switch(false, &["hobi"]);
        let (answer, records) = w.board("hobi", post(note("b")), h).await;
        assert!(unauthorized(&answer));
        assert_eq!(
            said(&records),
            one("deny", "board off: site", "unavailable")
        );
        w.switch(true, &["hobi"]);
        w.enable(w.me, false);
        let (answer, records) = w.board("hobi", read(None), h).await;
        assert!(unauthorized(&answer));
        assert_eq!(
            said(&records),
            one("deny", "board off: tasker", "unavailable")
        );
        assert_eq!(w.agents.board.candidates(w.key(), 0, 10).len(), 1);
    }

    #[tokio::test]
    async fn board_requests_renew_the_lease_and_count_as_actions() {
        let w = board_world("board-lease");
        let h = w.at_work("hobi");
        let lease = CLAIM_LEASE.as_secs() as i64;
        w.clock.set(T0 + 50);
        posted(w.board("hobi", post(note("a")), h).await.0);
        let hot = w.store().hot(&h).unwrap();
        assert_eq!(
            (hot.actions, hot.last_action, hot.lease_until),
            (1, Some(T0 + 50), T0 + 50 + lease)
        );
        w.clock.set(T0 + 80);
        page_of(w.board("hobi", read(None), h).await.0);
        let hot = w.store().hot(&h).unwrap();
        assert_eq!(
            (hot.actions, hot.last_action, hot.lease_until),
            (2, Some(T0 + 80), T0 + 80 + lease)
        );
    }

    #[tokio::test]
    async fn a_contained_agents_posts_disappear_from_reads_and_return_on_release() {
        let w = board_world("board-held-release");
        let (h, j) = (w.at_work("hobi"), w.at_work("jin"));
        for body in ["sentinel-695-held-a", "sentinel-695-held-b"] {
            posted(w.board("hobi", post(note(body)), h).await.0);
        }
        posted(w.board("jin", post(note("sentinel-695-free")), j).await.0);
        let all = [
            "sentinel-695-held-a",
            "sentinel-695-held-b",
            "sentinel-695-free",
        ];
        let jin_reads = || async { bodies(&page_of(w.board("jin", read(None), j).await.0)) };
        assert_eq!(jin_reads().await, all);
        let everyone = only(&[("hobi", HOBI_UID), ("suga", SUGA_UID), ("jin", JIN_UID)]);
        let board = &w.agents.board;
        board.mark(&maknae_kernel::Containing(
            everyone.clone(),
            [HOBI_UID].into_iter().collect(),
        ));
        let due = board.due(100);
        assert_eq!(board.perform(&due, &*w.agents.view), 2);
        assert_eq!(jin_reads().await, ["sentinel-695-free"]);
        assert_eq!(w.cursor("jin"), 0);
        board.mark(&everyone);
        assert_eq!(
            jin_reads().await,
            ["sentinel-695-free"],
            "a written hold outlives the containment"
        );
        let held = board.held_for(HOBI_UID, maknae_proto::HELD_PAGE_MAX);
        assert_eq!(held.len(), 2);
        for (key, id, _, lifted) in held {
            assert_eq!(
                board.release(key, id, lifted, &everyone),
                Ok(maknae_kernel::Lifted::Done)
            );
        }
        assert_eq!(jin_reads().await, all);
        assert_eq!(w.cursor("jin"), 0);
        assert_eq!(board.held_count(HOBI_UID), 0);
    }

    /// Runs `then` once, while the trail appends `action`'s intent record.
    struct OnIntent {
        inner: Arc<Records>,
        action: &'static str,
        then: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl maknae_audit_append::AuditEmit for OnIntent {
        fn emit(
            &self,
            record: &AuditRecord,
        ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send
        {
            if record.action == self.action && record.outcome.reason == "intent recorded" {
                if let Some(then) = self.then.lock().unwrap().take() {
                    then();
                }
            }
            self.inner.emit(record)
        }
    }

    impl World {
        /// `verb` from `agent`, with `then` run while its intent record is appended.
        async fn board_during_intent(
            &self,
            agent: &str,
            verb: Verb,
            task: TaskId,
            then: impl FnOnce() + Send + 'static,
        ) -> (RespResult, Vec<AuditRecord>) {
            let pdp = Arc::clone(&self.pdp);
            self.board_during_intent_as(&pdp, agent, verb, task, then)
                .await
        }

        /// [`Self::board_during_intent`], decided by `authorizer`.
        async fn board_during_intent_as<P>(
            &self,
            authorizer: &Arc<P>,
            agent: &str,
            verb: Verb,
            task: TaskId,
            then: impl FnOnce() + Send + 'static,
        ) -> (RespResult, Vec<AuditRecord>)
        where
            P: maknae_security::Authorizer
                + maknae_kernel::SensitiveNow
                + maknae_kernel::CatalogNow
                + Send
                + Sync
                + 'static,
        {
            let action = match verb {
                Verb::BoardPost { .. } => "board.post",
                _ => "board.read",
            };
            let records = Records::new(0);
            let emit = Arc::new(OnIntent {
                inner: Arc::clone(&records),
                action,
                then: std::sync::Mutex::new(Some(Box::new(then))),
            });
            let raw = {
                let _shared = STORE.read().await;
                let (session, gate) = self.agent_session(agent);
                self.serve_as(
                    Arc::clone(authorizer),
                    session,
                    gate,
                    request_body(verb, Some(task)),
                    &emit,
                    None,
                    Wiring {
                        live: Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
                        egress: maknae_kernel::unavailable_egress(),
                        conversations: common::conversations(),
                    },
                )
                .await
            };
            let mut cursor = &raw[..];
            let frame = common::read_answer(&mut cursor, 1 << 20).await.unwrap();
            let answer = maknae_proto::decode_response(&frame).unwrap().result;
            let records = records
                .snapshot()
                .into_iter()
                .filter(|r| r.action.starts_with("board."))
                .collect();
            (answer, records)
        }

        /// Rewrites the bindings and reloads the policy, as an admin's edit installs it.
        fn rebind(&self, bindings: &str) -> impl Fn() + Send + Sync + 'static {
            let path = maknae_authz_basic::PolicyPaths::in_dir(&self.root).bindings;
            self.reload(path, format!("schema_version: 1\nbindings:\n{bindings}"))
        }

        /// Rewrites the role grants and reloads the policy.
        fn regrant(&self, roles: &str) -> impl Fn() + Send + Sync + 'static {
            let path = maknae_authz_basic::PolicyPaths::in_dir(&self.root).authz;
            self.reload(
                path,
                format!("schema_version: 1\npermissions:\n  allow: []\n  deny: []\n{roles}"),
            )
        }

        fn reload(&self, path: PathBuf, text: String) -> impl Fn() + Send + Sync + 'static {
            let pdp = Arc::clone(&self.pdp);
            move || {
                common::write_0640(&path, &text);
                pdp.baseline().reload_from_file().unwrap();
            }
        }
    }

    #[tokio::test]
    async fn a_post_written_after_its_board_is_contained_is_withheld() {
        let w = board_world("board-post-contained");
        let h = w.at_work("hobi");
        let contain = w.rebind(&format!(
            "  adversary: [\"{}\"]\n  user: [\"nobody\"]\n",
            w.user
        ));
        let (board, view) = (Arc::clone(&w.agents.board), w.agents.view.clone());
        let (answer, records) = w
            .board_during_intent(
                "hobi",
                post(note("sentinel-695-after-contain")),
                h,
                move || {
                    contain();
                    board.mark(&*view);
                },
            )
            .await;
        let id = posted(answer);
        assert_eq!(
            said(&records)
                .iter()
                .map(|(_, reason, _)| reason.as_str())
                .collect::<Vec<_>>(),
            ["intent recorded", "done"],
            "the post was accepted and stored"
        );
        assert!(w.agents.view.contained(w.me));
        let board = &w.agents.board;
        assert!(board.get(w.key(), id).is_none());
        assert!(board.candidates(w.key(), 0, 10).is_empty());
        let due = board.due(10);
        assert_eq!(due.iter().map(|d| d.post).collect::<Vec<_>>(), [Some(id)]);
        assert_eq!(board.perform(&due, &*w.agents.view), 1);
        let held: Vec<_> = board
            .held_for(w.me, 10)
            .into_iter()
            .map(|(key, id, _, lifted)| (key, id, lifted))
            .collect();
        assert_eq!(held, [(w.key(), id, maknae_kernel::HeldFor::Person)]);
    }

    #[tokio::test]
    async fn a_reader_contained_mid_read_is_refused_and_keeps_every_post() {
        let w = board_world("board-read-contained");
        let (h, j) = (w.at_work("hobi"), w.at_work("jin"));
        let all = ["sentinel-695-mid-a", "sentinel-695-mid-b"];
        for body in all {
            posted(w.board("hobi", post(note(body)), h).await.0);
        }
        let bound = format!("  user: [\"{}\", \"nobody\"]\n", w.user);
        let contain = w.rebind(&format!("{bound}  adversary: [{{uid: {JIN_UID}}}]\n"));
        let (answer, records) = w.board_during_intent("jin", read(None), j, contain).await;
        assert!(w.agents.view.contained(JIN_UID));
        assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
        assert_eq!(
            said(&records)[1..],
            one(
                "deny",
                "board: the decision did not complete",
                "unavailable"
            )
        );
        assert_eq!(w.cursor("jin"), 0, "the cursor did not move");
        w.rebind(&bound)();
        assert!(!w.agents.view.contained(JIN_UID));
        assert_eq!(bodies(&page_of(w.board("jin", read(None), j).await.0)), all);
    }

    #[tokio::test]
    async fn a_reader_whose_grant_is_removed_mid_read_is_refused_and_keeps_every_post() {
        let w = board_world("board-read-ungranted");
        let (h, j) = (w.at_work("hobi"), w.at_work("jin"));
        let all = ["sentinel-695-grant-a", "sentinel-695-grant-b"];
        for body in all {
            posted(w.board("hobi", post(note(body)), h).await.0);
        }
        let ungrant = w.regrant("roles:\n  user:\n    allow: [\"session.task\", \"board.post\"]\n");
        let (answer, records) = w.board_during_intent("jin", read(None), j, ungrant).await;
        assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
        assert_eq!(
            said(&records)[1..],
            one(
                "deny",
                "board: the decision did not complete",
                "unavailable"
            )
        );
        assert_eq!(w.cursor("jin"), 0, "the cursor did not move");
        w.regrant(BOARD_ROLES)();
        assert_eq!(bodies(&page_of(w.board("jin", read(None), j).await.0)), all);
    }

    #[tokio::test]
    async fn a_post_marked_while_its_read_is_decided_is_not_delivered() {
        let w = board_world("board-marked-mid-read");
        let j = w.at_work("jin");
        w.stored("hobi", "sentinel-695-a", PostLabels::default());
        w.stored("suga", "sentinel-695-b", PostLabels::default());
        w.stored("hobi", "sentinel-695-c", PostLabels::default());
        let everyone = only(&[("hobi", HOBI_UID), ("suga", SUGA_UID), ("jin", JIN_UID)]);
        let pdp = Arc::new(common::MarksDuringBatch {
            inner: Arc::clone(&w.pdp),
            board: Arc::clone(&w.agents.board),
            view: maknae_kernel::Containing(everyone.clone(), [SUGA_UID].into_iter().collect()),
            armed: true.into(),
            label: None,
        });
        let (answer, records) = w.board_as(&pdp, "jin", read(None), j).await;
        let page = page_of(answer);
        assert_eq!(bodies(&page), ["sentinel-695-a", "sentinel-695-c"]);
        assert!(!page.more);
        assert_eq!(read_outcome(&records).returned, Some(2));
        assert_eq!(w.cursor("jin"), 0);
        w.agents.board.mark(&everyone);
        assert_eq!(
            bodies(&page_of(w.board("jin", read(None), j).await.0)),
            ["sentinel-695-a", "sentinel-695-b", "sentinel-695-c"],
            "the post was not acknowledged over"
        );
    }

    #[tokio::test]
    async fn an_acknowledgement_of_a_post_never_sent_is_ignored() {
        let w = board_world("board-ack-unsent");
        let j = w.at_work("jin");
        w.stored("hobi", "sentinel-695-a", PostLabels::default());
        let b = w.stored("hobi", "sentinel-695-b", labelled());
        let c = w.stored("hobi", "sentinel-695-c", PostLabels::default());
        w.stored("hobi", "sentinel-695-d", PostLabels::default());
        let pdp = denies(&w, &["jin"]);
        let page = page_of(w.board_as(&pdp, "jin", read(None), j).await.0);
        assert_eq!(
            bodies(&page),
            ["sentinel-695-a", "sentinel-695-c", "sentinel-695-d"]
        );
        let unknown = page_of(
            w.board_as(&pdp, "jin", read(Some(PostId([0x5e; 16]))), j)
                .await
                .0,
        );
        assert_eq!(w.cursor("jin"), 0);
        let withheld = page_of(w.board_as(&pdp, "jin", read(Some(b)), j).await.0);
        assert_eq!(w.cursor("jin"), 0, "the withheld id moves nothing");
        assert_eq!(bodies(&withheld), bodies(&unknown));
        page_of(w.board_as(&pdp, "jin", read(Some(c)), j).await.0);
        assert_eq!(w.cursor("jin"), w.seq(c));
    }

    /// Reads as jin while suga is contained inside the batch that decides suga's labelled post.
    async fn read_while_suga_is_contained(w: &World, j: TaskId) -> BoardPage {
        let everyone = only(&[("hobi", HOBI_UID), ("suga", SUGA_UID), ("jin", JIN_UID)]);
        let pdp = Arc::new(common::MarksDuringBatch {
            inner: Arc::clone(&w.pdp),
            board: Arc::clone(&w.agents.board),
            view: maknae_kernel::Containing(everyone, [SUGA_UID].into_iter().collect()),
            armed: true.into(),
            label: Some(LABEL),
        });
        page_of(w.board_as(&pdp, "jin", read(None), j).await.0)
    }

    fn hobi_posts(w: &World, range: std::ops::Range<usize>) -> Vec<String> {
        range
            .map(|n| {
                let body = format!("sentinel-695-h{n}");
                w.stored("hobi", &body, PostLabels::default());
                body
            })
            .collect()
    }

    #[tokio::test]
    async fn a_lookahead_contained_while_its_read_is_decided_does_not_set_more() {
        let w = board_world("board-lookahead-alone");
        let j = w.at_work("jin");
        let page_posts = hobi_posts(&w, 0..maknae_proto::BOARD_READ_PAGE_POSTS);
        w.stored("suga", "sentinel-695-lookahead", labelled());
        let page = read_while_suga_is_contained(&w, j).await;
        assert_eq!(bodies(&page), page_posts);
        assert!(!page.more, "as if the lookahead were not there");
    }

    #[tokio::test]
    async fn a_lookahead_contained_while_its_read_is_decided_looks_further() {
        let w = board_world("board-lookahead-further");
        let j = w.at_work("jin");
        let page_posts = hobi_posts(&w, 0..maknae_proto::BOARD_READ_PAGE_POSTS);
        w.stored("suga", "sentinel-695-lookahead", labelled());
        w.stored("hobi", "sentinel-695-after", PostLabels::default());
        let page = read_while_suga_is_contained(&w, j).await;
        assert_eq!(bodies(&page), page_posts);
        assert!(page.more, "the next live post beyond it is still more");
    }

    #[tokio::test]
    async fn a_post_dropped_at_delivery_leaves_its_room_to_the_next_post() {
        let w = board_world("board-dropped-room");
        let j = w.at_work("jin");
        w.stored("suga", "sentinel-695-dropped", labelled());
        let want = hobi_posts(&w, 0..maknae_proto::BOARD_READ_PAGE_POSTS);
        let page = read_while_suga_is_contained(&w, j).await;
        assert_eq!(
            bodies(&page),
            want,
            "the page the read would give without it"
        );
        assert!(!page.more);
    }

    #[tokio::test]
    async fn a_read_behind_withheld_posts_writes_no_cursor_even_when_the_disk_refuses() {
        let w = board_world("board-no-skip-refused");
        let j = w.at_work("jin");
        w.stored("hobi", "sentinel-695-withheld", labelled());
        let pdp = denies(&w, &["jin"]);
        w.board_blobs.fail(Some(Fail::Every));
        let (answer, records) = w.board_as(&pdp, "jin", read(None), j).await;
        w.board_blobs.fail(None);
        let page = page_of(answer);
        assert!(
            page.posts.is_empty() && !page.more,
            "the page of an empty board"
        );
        assert_eq!(
            said(&records)[1..],
            one("permit", "done", "authorized"),
            "nothing is written after the reply"
        );
        page_of(w.board_as(&pdp, "jin", read(None), j).await.0);
        assert_eq!(w.cursor("jin"), 0, "and nothing on the next read either");
    }

    #[tokio::test]
    async fn a_read_never_walks_past_the_posts_there_when_it_was_admitted() {
        let w = board_world("board-upper-bound");
        let j = w.at_work("jin");
        let first = w.stored("hobi", "sentinel-695-first", labelled());
        let pdp = Arc::new(common::AppendsDuringBatch {
            inner: Arc::clone(&w.pdp),
            board: Arc::clone(&w.agents.board),
            key: w.key(),
            label: LABEL,
            labels: labelled(),
            limit: 5,
            batches: 0.into(),
        });
        let (answer, _) = w.board_as(&pdp, "jin", read(None), j).await;
        let page = page_of(answer);
        assert!(page.posts.is_empty() && !page.more);
        assert_eq!(
            pdp.batches.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a post appended during the read is for the next read"
        );
        assert_eq!(w.cursor("jin"), 0);
        assert!(w.seq(first) > 0);
    }

    #[tokio::test]
    async fn a_reader_ungranted_mid_read_gets_the_same_answer_from_an_empty_board_and_a_withheld_one(
    ) {
        let ungranted = "roles:\n  user:\n    allow: [\"session.task\", \"board.post\"]\n";
        let mut answers = Vec::new();
        for withheld in [false, true] {
            let w = board_world(&format!("board-base-{withheld}"));
            let j = w.at_work("jin");
            if withheld {
                w.stored("hobi", "sentinel-695-withheld", labelled());
            }
            let pdp = denies(&w, &["jin"]);
            let (answer, records) = w
                .board_during_intent_as(&pdp, "jin", read(None), j, w.regrant(ungranted))
                .await;
            answers.push((
                refused(&answer),
                said(&records)[1..].to_vec(),
                w.cursor("jin"),
            ));
        }
        assert_eq!(answers[0], answers[1]);
        assert_eq!(
            answers[0],
            (
                Some(BoardDefect::TryAgain),
                one(
                    "deny",
                    "board: the decision did not complete",
                    "unavailable"
                ),
                0
            )
        );
    }

    /// Reads as jin while suga's labelled post is undecided and suga is contained inside the
    /// batch that decides it.
    async fn read_while_the_stop_is_contained(w: &World, j: TaskId) -> RespResult {
        let everyone = only(&[("hobi", HOBI_UID), ("suga", SUGA_UID), ("jin", JIN_UID)]);
        let undecided = Arc::new(common::UndecidedOnLabel {
            inner: Arc::clone(&w.pdp),
            label: LABEL,
        });
        let pdp = Arc::new(common::MarksDuringBatch {
            inner: undecided,
            board: Arc::clone(&w.agents.board),
            view: maknae_kernel::Containing(everyone, [SUGA_UID].into_iter().collect()),
            armed: true.into(),
            label: Some(LABEL),
        });
        w.board_as(&pdp, "jin", read(None), j).await.0
    }

    #[tokio::test]
    async fn an_undecided_stop_contained_mid_decision_answers_as_an_empty_board() {
        let w = board_world("board-stop-alone");
        let j = w.at_work("jin");
        w.stored("suga", "sentinel-695-stop", labelled());
        let page = page_of(read_while_the_stop_is_contained(&w, j).await);
        assert!(page.posts.is_empty());
        assert!(!page.more, "the page of an empty board");
        assert_eq!(w.cursor("jin"), 0);
    }

    #[tokio::test]
    async fn an_undecided_stop_contained_mid_decision_lets_the_walk_go_past_it() {
        let w = board_world("board-stop-between");
        let j = w.at_work("jin");
        w.stored("hobi", "sentinel-695-p1", PostLabels::default());
        w.stored("suga", "sentinel-695-stop", labelled());
        w.stored("hobi", "sentinel-695-p2", PostLabels::default());
        let page = page_of(read_while_the_stop_is_contained(&w, j).await);
        assert_eq!(bodies(&page), ["sentinel-695-p1", "sentinel-695-p2"]);
        assert!(!page.more);
    }

    #[tokio::test]
    async fn a_reply_target_contained_while_it_is_decided_loses_the_link() {
        let w = board_world("board-target-contained");
        let j = w.at_work("jin");
        let t = w.stored("suga", "sentinel-695-target", labelled());
        page_of(w.board("jin", read(None), j).await.0);
        page_of(w.board("jin", read(Some(t)), j).await.0);
        assert_eq!(w.cursor("jin"), w.seq(t));
        w.agents
            .board
            .post(
                w.key(),
                (Author::Agent("hobi".into()), Some(HOBI_UID)),
                None,
                PostLabels::default(),
                reply("sentinel-695-reply", t),
                &*w.agents.view,
            )
            .unwrap();
        let everyone = only(&[("hobi", HOBI_UID), ("suga", SUGA_UID), ("jin", JIN_UID)]);
        let pdp = Arc::new(common::MarksDuringBatch {
            inner: Arc::clone(&w.pdp),
            board: Arc::clone(&w.agents.board),
            view: maknae_kernel::Containing(everyone, [SUGA_UID].into_iter().collect()),
            armed: true.into(),
            label: Some(LABEL),
        });
        let page = page_of(w.board_as(&pdp, "jin", read(None), j).await.0);
        assert_eq!(bodies(&page), ["sentinel-695-reply"]);
        assert_eq!(
            page.posts[0].draft.in_reply_to, None,
            "as for a target that is gone"
        );
    }

    #[tokio::test]
    async fn a_dead_stop_is_never_decided_again_and_the_read_ends() {
        let w = board_world("board-stop-dead-ends");
        let j = w.at_work("jin");
        w.stored("suga", "sentinel-695-stop", labelled());
        w.stored("hobi", "sentinel-695-undecided-too", labelled());
        let bound = format!("  user: [\"{}\", \"nobody\"]\n", w.user);
        w.rebind(&format!("{bound}  adversary: [{{uid: {SUGA_UID}}}]\n"))();
        let pdp = Arc::new(common::UndecidedOnLabel {
            inner: Arc::clone(&w.pdp),
            label: LABEL,
        });
        let read = tokio::time::timeout(
            Duration::from_secs(20),
            w.board_as(&pdp, "jin", read(None), j),
        )
        .await
        .expect("the read ends");
        assert_eq!(
            refused(&read.0),
            Some(BoardDefect::TryAgain),
            "the live undecided post after it stops the read, as on a board without the dead one"
        );
    }

    /// jin's read behind one post denied to it, with the board's disk in `disk`'s state while
    /// the read's skip is written; the answer.
    async fn read_behind_a_withheld_post(
        tag: &str,
        disk: impl FnOnce(&MemTaskBlobs),
    ) -> RespResult {
        let w = board_world(tag);
        let j = w.at_work("jin");
        w.stored("hobi", "sentinel-695-withheld", labelled());
        let pdp = denies(&w, &["jin"]);
        let _alone = STORE.write().await;
        disk(&w.board_blobs);
        let (session, gate) = w.agent_session("jin");
        let records = Records::new(0);
        let raw = w
            .serve_as(
                pdp,
                session,
                gate,
                request_body(read(None), Some(j)),
                &records,
                None,
                Wiring {
                    live: Arc::new(maknae_kernel::LiveConfig::new(Default::default(), None)),
                    egress: maknae_kernel::unavailable_egress(),
                    conversations: common::conversations(),
                },
            )
            .await;
        w.board_blobs.slow(None);
        w.board_blobs.fail(None);
        let mut cursor = &raw[..];
        let frame = common::read_answer(&mut cursor, 1 << 20).await.unwrap();
        maknae_proto::decode_response(&frame).unwrap().result
    }

    #[tokio::test]
    async fn the_reply_behind_a_withheld_post_is_the_same_whatever_the_disk_does() {
        let stored = read_behind_a_withheld_post("board-skip-stored", |_| {}).await;
        let refused =
            read_behind_a_withheld_post("board-skip-refused", |b| b.fail(Some(Fail::Every))).await;
        let timed_out = read_behind_a_withheld_post("board-skip-timed-out", |b| {
            b.slow(Some(Duration::from_millis(2500)))
        })
        .await;
        let page = page_of(stored);
        assert!(page.posts.is_empty() && !page.more);
        for other in [refused, timed_out] {
            assert_eq!(page_of(other), page);
        }
    }

    const UNGRANTED: &str = "roles:\n  user:\n    allow: [\"session.task\", \"board.post\"]\n";

    fn expired_at() -> i64 {
        T0 + maknae_kernel::BOARD_RETENTION.as_secs() as i64
    }

    #[tokio::test]
    async fn a_reader_revoked_before_its_batch_whose_candidate_expires_meanwhile_gets_try_again() {
        let mut answers = Vec::new();
        for expired_at_admission in [false, true] {
            let w = board_world(&format!("board-base-observed-{expired_at_admission}"));
            let j = w.at_work("jin");
            w.stored("hobi", "sentinel-695-only", PostLabels::default());
            if expired_at_admission {
                w.clock.set(expired_at());
            }
            let pdp = Arc::new(common::AdvancesClockDuringBatch {
                inner: Arc::clone(&w.pdp),
                clock: Arc::clone(&w.clock),
                at: expired_at(),
                armed: true.into(),
            });
            let (answer, records) = w
                .board_during_intent_as(&pdp, "jin", read(None), j, w.regrant(UNGRANTED))
                .await;
            answers.push((
                refused(&answer),
                said(&records)[1..].to_vec(),
                w.cursor("jin"),
            ));
        }
        assert_eq!(answers[0], answers[1]);
        assert_eq!(
            answers[0],
            (
                Some(BoardDefect::TryAgain),
                one(
                    "deny",
                    "board: the decision did not complete",
                    "unavailable"
                ),
                0
            )
        );
    }

    impl World {
        /// `verb` from `agent`, decided by `authorizer`: how long the first frame took, the
        /// frame, and the board records once the handler has returned.
        async fn first_frame<P>(
            &self,
            authorizer: &Arc<P>,
            agent: &str,
            verb: Verb,
            task: TaskId,
        ) -> (Duration, Vec<u8>, Vec<AuditRecord>)
        where
            P: maknae_security::Authorizer
                + maknae_kernel::SensitiveNow
                + maknae_kernel::CatalogNow
                + Send
                + Sync
                + 'static,
        {
            let (session, gate) = self.agent_session(agent);
            let records = Records::new(0);
            let (mut client, server) = tokio::io::duplex(1 << 20);
            let served = maknae_kernel::handle_with_attempt_caps(
                server,
                Some("spiffe://d/plane/cli".into()),
                Arc::new(session),
                gate,
                Arc::clone(&records),
                self.cfg.clone(),
                serde_json::json!({}),
                Arc::clone(authorizer),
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
                self.agents.clone(),
            );
            let serving = tokio::spawn(served);
            let body = maknae_proto::encode_request(&maknae_proto::Request {
                task: Some(task),
                protocol_version: maknae_proto::PROTOCOL_VERSION,
                verb,
            })
            .unwrap();
            let started = std::time::Instant::now();
            common::write_frame(&mut client, &body).await.unwrap();
            let frame = common::read_answer(&mut client, 1 << 20).await.unwrap();
            let took = started.elapsed();
            tokio::time::timeout(Duration::from_secs(10), serving)
                .await
                .unwrap()
                .unwrap();
            let records = records
                .snapshot()
                .into_iter()
                .filter(|r| r.action.starts_with("board."))
                .collect();
            (took, frame, records)
        }
    }

    /// jin's read behind one post denied to it, with the board's disk set by `disk` before it.
    async fn skip_behind_a_withheld_post(
        tag: &str,
        disk: impl FnOnce(&MemTaskBlobs),
    ) -> (Duration, Vec<u8>, Vec<AuditRecord>) {
        let w = board_world(tag);
        let j = w.at_work("jin");
        w.stored("hobi", "sentinel-695-withheld", labelled());
        let pdp = denies(&w, &["jin"]);
        let _alone = STORE.write().await;
        disk(&w.board_blobs);
        let got = w.first_frame(&pdp, "jin", read(None), j).await;
        w.board_blobs.slow(None);
        w.board_blobs.fail(None);
        got
    }

    #[tokio::test]
    async fn a_read_behind_a_withheld_post_records_nothing_after_its_reply() {
        let (_, written, done) = skip_behind_a_withheld_post("board-skip-after-ok", |_| {}).await;
        let outcome = |records: &[AuditRecord]| {
            records
                .iter()
                .find(|r| r.outcome.reason == "done")
                .map(|r| {
                    (
                        r.outcome.result.clone(),
                        r.outcome.posture.clone(),
                        r.board.clone(),
                    )
                })
                .unwrap_or_else(|| panic!("no outcome: {records:?}"))
        };
        for (tag, slow) in [
            ("board-skip-after-stalled", true),
            ("board-skip-after-refused", false),
        ] {
            let (took, frame, records) = skip_behind_a_withheld_post(tag, |b| match slow {
                true => b.slow(Some(Duration::from_millis(2500))),
                false => b.fail(Some(Fail::Every)),
            })
            .await;
            assert_eq!(frame, written, "{tag}: the reply, byte for byte");
            assert_eq!(
                outcome(&records),
                outcome(&done),
                "{tag}: the outcome record"
            );
            assert_eq!(
                records.len(),
                2,
                "{tag}: intent and outcome only: {records:?}"
            );
            if slow {
                assert!(
                    took < Duration::from_millis(1500),
                    "the reply does not wait on the disk: {took:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_post_released_while_a_later_post_is_decided_is_delivered_before_it() {
        let w = board_world("board-released-mid-read");
        let j = w.at_work("jin");
        let p = w.stored("suga", "sentinel-695-held-p", PostLabels::default());
        w.stored("hobi", "sentinel-695-q", labelled());
        let everyone = only(&[("hobi", HOBI_UID), ("suga", SUGA_UID), ("jin", JIN_UID)]);
        let board = &w.agents.board;
        board.mark(&maknae_kernel::Containing(
            everyone.clone(),
            [SUGA_UID].into_iter().collect(),
        ));
        assert_eq!(board.perform(&board.due(10), &everyone), 1);
        board.mark(&everyone);
        let pdp = Arc::new(common::ReleasesDuringBatch {
            inner: Arc::clone(&w.pdp),
            board: Arc::clone(board),
            key: w.key(),
            id: p,
            lifted: maknae_kernel::HeldFor::Author,
            label: LABEL,
            armed: true.into(),
        });
        let page = page_of(w.board_as(&pdp, "jin", read(None), j).await.0);
        assert_eq!(
            bodies(&page),
            ["sentinel-695-held-p", "sentinel-695-q"],
            "never the later post without the one released below it"
        );
    }

    fn counted<P>(inner: Arc<P>) -> Arc<common::CountsPostBatches<P>> {
        Arc::new(common::CountsPostBatches {
            inner,
            batches: 0.into(),
            posts: 0.into(),
        })
    }

    #[tokio::test]
    async fn a_read_decides_only_the_chunks_its_page_needs() {
        let w = board_world("board-read-bound");
        let j = w.at_work("jin");
        let page = maknae_proto::BOARD_READ_PAGE_POSTS;
        for n in 0..3 * page + 4 {
            w.stored("hobi", &format!("sentinel-695-n{n}"), PostLabels::default());
        }
        let pdp = counted(Arc::clone(&w.pdp));
        let got = page_of(w.board_as(&pdp, "jin", read(None), j).await.0);
        assert_eq!(got.posts.len(), page);
        assert!(got.more);
        let ord = std::sync::atomic::Ordering::SeqCst;
        assert_eq!(
            (pdp.batches.load(ord), pdp.posts.load(ord)),
            (2, 2 * page),
            "the first chunk fills the page and the second finds the lookahead; no more"
        );
    }

    #[tokio::test]
    async fn a_read_stopped_at_an_undecided_post_decides_no_later_chunk() {
        let w = board_world("board-read-bound-stopped");
        let j = w.at_work("jin");
        let page = maknae_proto::BOARD_READ_PAGE_POSTS;
        w.stored("hobi", "sentinel-695-undecided", labelled());
        for n in 0..2 * page {
            w.stored("hobi", &format!("sentinel-695-n{n}"), PostLabels::default());
        }
        let pdp = counted(Arc::new(common::UndecidedOnLabel {
            inner: Arc::clone(&w.pdp),
            label: LABEL,
        }));
        let answer = w.board_as(&pdp, "jin", read(None), j).await.0;
        assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
        let ord = std::sync::atomic::Ordering::SeqCst;
        assert_eq!(
            (pdp.batches.load(ord), pdp.posts.load(ord)),
            (1, page),
            "only the chunk holding the undecided post is decided"
        );
    }

    /// The installed view, except that its `contained_among` call number k (from 0) contains
    /// the uid `base + k`, for the first `drops` calls: one more post dies at each pass.
    struct OneDeathPerPass {
        inner: Arc<dyn maknae_kernel::EnrollmentView>,
        calls: std::sync::atomic::AtomicUsize,
        drops: usize,
        base: u32,
    }

    impl maknae_kernel::EnrollmentView for OneDeathPerPass {
        fn agent_uid(&self, id: &maknae_config::AgentId) -> Option<u32> {
            self.inner.agent_uid(id)
        }
        fn agents(&self) -> Vec<(maknae_config::AgentId, u32)> {
            self.inner.agents()
        }
        fn is_enrolled(&self, uid: u32) -> bool {
            self.inner.is_enrolled(uid)
        }
        fn contained(&self, uid: u32) -> bool {
            self.inner.contained(uid)
        }
        fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
            self.inner.contained_uids()
        }
        fn contained_among(
            &self,
            uids: &std::collections::BTreeSet<u32>,
        ) -> std::collections::BTreeSet<u32> {
            let k = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match k < self.drops {
                true => uids
                    .iter()
                    .copied()
                    .filter(|uid| *uid == self.base + k as u32)
                    .collect(),
                false => self.inner.contained_among(uids),
            }
        }
        fn unresolved(&self, uid: u32) -> bool {
            self.inner.unresolved(uid)
        }
        fn board(&self, agent: &maknae_config::AgentId) -> bool {
            self.inner.board(agent)
        }
        fn load(&self) -> maknae_kernel::Load {
            self.inner.load()
        }
    }

    /// A read over a board on which one more post dies at each of the first `drops` passes.
    async fn read_with_one_death_per_pass(tag: &str, drops: usize) -> (RespResult, World) {
        const BASE: u32 = 40_000;
        let mut w = board_world(tag);
        let j = w.at_work("jin");
        for n in 0..drops + maknae_proto::BOARD_READ_PAGE_POSTS + 2 {
            w.agents
                .board
                .post(
                    w.key(),
                    (Author::Agent("hobi".into()), Some(BASE + n as u32)),
                    None,
                    PostLabels::default(),
                    note(&format!("sentinel-695-n{n}")),
                    &FixedEnrollment(Default::default()),
                )
                .unwrap();
        }
        w.agents.view = Arc::new(OneDeathPerPass {
            inner: w.agents.view.clone(),
            calls: 0.into(),
            drops,
            base: BASE,
        });
        let answer = w.board("jin", read(None), j).await.0;
        (answer, w)
    }

    #[tokio::test]
    async fn a_read_changed_under_it_at_every_pass_short_of_the_bound_still_answers() {
        let drops = maknae_kernel::READ_ROUNDS - 1;
        let (answer, _) = read_with_one_death_per_pass("board-rounds-under", drops).await;
        let page = page_of(answer);
        assert_eq!(page.posts.len(), maknae_proto::BOARD_READ_PAGE_POSTS);
        assert_eq!(bodies(&page)[0], format!("sentinel-695-n{drops}"));
    }

    #[tokio::test]
    async fn a_read_changed_under_it_at_every_pass_to_the_bound_is_stalled_and_sends_nothing() {
        let drops = maknae_kernel::READ_ROUNDS;
        let (answer, w) = read_with_one_death_per_pass("board-rounds-over", drops).await;
        assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
        assert_eq!(w.cursor("jin"), 0);
    }

    #[tokio::test]
    async fn a_read_whose_page_batch_alone_confirmed_its_request_is_answered() {
        let w = board_world("board-base-page-only");
        let j = w.at_work("jin");
        w.stored("hobi", "sentinel-695-a", PostLabels::default());
        let pdp = Arc::new(common::BaseOnlyInFirstBatch {
            inner: Arc::clone(&w.pdp),
            batches: 0.into(),
        });
        let page = page_of(w.board_as(&pdp, "jin", read(None), j).await.0);
        assert_eq!(bodies(&page), ["sentinel-695-a"]);
    }

    #[tokio::test]
    async fn a_read_whose_reply_target_batch_did_not_confirm_its_request_is_still_answered() {
        let w = board_world("board-base-target-unconfirmed");
        let j = w.at_work("jin");
        let t = w.stored("suga", "sentinel-695-target", PostLabels::default());
        page_of(w.board("jin", read(None), j).await.0);
        page_of(w.board("jin", read(Some(t)), j).await.0);
        w.agents
            .board
            .post(
                w.key(),
                (Author::Agent("hobi".into()), Some(HOBI_UID)),
                None,
                PostLabels::default(),
                reply("sentinel-695-reply", t),
                &FixedEnrollment(Default::default()),
            )
            .unwrap();
        let pdp = Arc::new(common::BaseOnlyInFirstBatch {
            inner: Arc::clone(&w.pdp),
            batches: 0.into(),
        });
        let page = page_of(w.board_as(&pdp, "jin", read(None), j).await.0);
        assert_eq!(bodies(&page), ["sentinel-695-reply"]);
        assert_eq!(
            page.posts[0].draft.in_reply_to, None,
            "the target batch did not confirm, so the link is not kept"
        );
        assert_eq!(pdp.batches.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    mod one_snapshot {
        use super::*;

        const POLICY_CHANGED: &str = "board: the policy changed during the request";
        const READ_ONLY: &str = "roles:\n  user:\n    allow: [\"session.task\", \"board.read\"]\n";

        /// Runs `then` once, as the first decision of `action` begins (`batch`: the first
        /// batch naming it), then decides with the real composition.
        struct BeforeDeciding {
            inner: Arc<Pdp>,
            action: &'static str,
            batch: bool,
            then: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
        }

        impl BeforeDeciding {
            fn new(
                inner: &Arc<Pdp>,
                action: &'static str,
                batch: bool,
                then: impl FnOnce() + Send + 'static,
            ) -> Arc<Self> {
                Arc::new(BeforeDeciding {
                    inner: Arc::clone(inner),
                    action,
                    batch,
                    then: std::sync::Mutex::new(Some(Box::new(then))),
                })
            }

            fn run(&self) {
                if let Some(then) = self.then.lock().unwrap().take() {
                    then();
                }
            }
        }

        impl maknae_security::Authorizer for BeforeDeciding {
            fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
                self.decide_cited(req).verdict
            }
            fn decide_reporting_role(
                &self,
                req: &maknae_security::Request,
            ) -> (maknae_security::Verdict, Option<&'static str>) {
                let d = self.decide_cited(req);
                (d.verdict, d.role)
            }
            fn decide_cited(&self, req: &maknae_security::Request) -> maknae_security::Decided {
                if !self.batch && req.action.0 == self.action {
                    self.run();
                }
                self.inner.decide_cited(req)
            }
            fn decide_cited_all(
                &self,
                reqs: &[maknae_security::Request],
            ) -> Vec<maknae_security::Decided> {
                if self.batch && reqs.iter().any(|r| r.action.0 == self.action) {
                    self.run();
                }
                self.inner.decide_cited_all(reqs)
            }
            fn subjects(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
                self.inner.subjects()
            }
            fn backend_name(&self) -> String {
                self.inner.backend_name()
            }
        }

        impl maknae_kernel::CatalogNow for BeforeDeciding {
            fn catalog_now(
                &self,
                uid: u32,
                forges: &maknae_config::ForgeSet,
            ) -> Result<
                Arc<maknae_authz_basic::catalog::SubjectCatalog>,
                maknae_authz_basic::catalog::CatalogError,
            > {
                self.inner.catalog_now(uid, forges)
            }
            fn catalog_stamp(
                &self,
                uid: u32,
                forges: &maknae_config::ForgeSet,
            ) -> Option<maknae_proto::CatalogDigest> {
                self.inner.catalog_stamp(uid, forges)
            }
            fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
                self.inner.forge_credentials(agent_uid)
            }
        }

        impl maknae_kernel::SensitiveNow for BeforeDeciding {
            fn sensitive_now(&self) -> Arc<maknae_config::SensitiveList> {
                self.inner.sensitive_now()
            }
        }

        /// Site on, hobi's own switch on in its policy.yaml, the tasker on, and `roles`.
        fn switched_world(tag: &str, roles: &str) -> World {
            let mut w = world_of(
                tag,
                "user",
                roles,
                &[
                    ("hobi", HOBI_UID, BOARD_ON),
                    ("suga", SUGA_UID, PLAIN),
                    ("jin", JIN_UID, PLAIN),
                ],
            );
            w.configured("site-on", "board:\n  enabled: true\n");
            w.enable(w.me, true);
            w
        }

        impl World {
            /// Writes hobi's policy.yaml and the role grants, then installs both as one load.
            fn installs(&self, hobi: &'static str, roles: &'static str) -> impl FnOnce() + Send {
                let policy = self
                    .root
                    .join(maknae_config::AGENTS_DIR)
                    .join("hobi")
                    .join(maknae_config::POLICY_FILE);
                let authz = maknae_authz_basic::PolicyPaths::in_dir(&self.root).authz;
                let pdp = Arc::clone(&self.pdp);
                move || {
                    common::write_0640(&policy, hobi);
                    common::write_0640(
                        &authz,
                        &format!(
                            "schema_version: 1\npermissions:\n  allow: []\n  deny: []\n{roles}"
                        ),
                    );
                    pdp.baseline().reload_from_file().unwrap();
                }
            }
        }

        #[tokio::test]
        async fn a_post_whose_policy_is_installed_between_its_gate_and_its_decision_is_refused() {
            let w = switched_world("board-one-snapshot-post", READ_ONLY);
            let h = w.at_work("hobi");
            let (answer, records) = w.board("hobi", post(note("sentinel-698-a")), h).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(said(&records)[0].1, "role user: no rule for board.post");

            let install = w.installs(BOARD_OFF, BOARD_ROLES);
            let pdp = BeforeDeciding::new(&w.pdp, "board.post", false, install);
            let (answer, records) = w
                .board_as(&pdp, "hobi", post(note("sentinel-698-between")), h)
                .await;
            assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
            assert_eq!(said(&records), one("deny", POLICY_CHANGED, "unauthorized"));
            assert_eq!(records[0].object, Some(format!("board:users/{}", w.me)));
            assert!(records[0].board.is_none(), "{records:?}");
            assert!(w.agents.board.candidates(w.key(), 0, 10).is_empty());

            let (answer, records) = w.board("hobi", post(note("sentinel-698-retry")), h).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                said(&records),
                one("deny", "board off: agent", "unavailable")
            );
            assert!(w.agents.board.candidates(w.key(), 0, 10).is_empty());
        }

        #[tokio::test]
        async fn a_post_decided_wholly_under_one_policy_completes_when_another_is_installed_after()
        {
            let w = switched_world("board-one-snapshot-after", BOARD_ROLES);
            let h = w.at_work("hobi");
            let install = w.installs(BOARD_OFF, READ_ONLY);
            let (answer, records) = w
                .board_during_intent("hobi", post(note("sentinel-698-whole")), h, install)
                .await;
            let id = posted(answer);
            assert_eq!(
                said(&records),
                [
                    (
                        "permit".into(),
                        "intent recorded".into(),
                        "authorized".into()
                    ),
                    ("permit".into(), "done".into(), "authorized".into()),
                ]
            );
            assert!(w.agents.board.get(w.key(), id).is_some());

            let (answer, records) = w.board("hobi", post(note("sentinel-698-next")), h).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                said(&records),
                one("deny", "board off: agent", "unavailable")
            );
        }

        #[tokio::test]
        async fn a_reply_whose_policy_is_installed_while_its_target_is_decided_is_refused() {
            let w = switched_world("board-one-snapshot-reply", BOARD_ROLES);
            let h = w.at_work("hobi");
            let target = w.stored("suga", "sentinel-698-target", PostLabels::default());
            let install = w.installs(BOARD_ON, BOARD_ROLES);
            let pdp = BeforeDeciding::new(&w.pdp, "board.read", true, install);
            let (answer, records) = w
                .board_as(&pdp, "hobi", post(reply("sentinel-698-reply", target)), h)
                .await;
            assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
            assert_eq!(said(&records), one("deny", POLICY_CHANGED, "unauthorized"));
            let described = records[0].board.as_ref().expect("the post's shape");
            assert_eq!(described.in_reply_to, Some(target.to_string()));
            assert_eq!(described.post_id, None);
            assert_eq!(
                w.agents
                    .board
                    .candidates(w.key(), 0, 10)
                    .iter()
                    .map(|s| s.post.id)
                    .collect::<Vec<_>>(),
                [target]
            );
        }

        #[tokio::test]
        async fn a_read_whose_policy_is_installed_during_its_post_batches_sends_nothing() {
            let w = switched_world("board-one-snapshot-read", BOARD_ROLES);
            let h = w.at_work("hobi");
            for body in ["sentinel-698-r1", "sentinel-698-r2"] {
                w.stored("suga", body, PostLabels::default());
            }
            let install = w.installs(BOARD_ON, BOARD_ROLES);
            let pdp = BeforeDeciding::new(&w.pdp, "board.read", true, install);
            let (answer, records) = w.board_as(&pdp, "hobi", read(None), h).await;
            assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
            assert_eq!(
                said(&records),
                [
                    (
                        "permit".into(),
                        "intent recorded".into(),
                        "authorized".into()
                    ),
                    ("deny".into(), POLICY_CHANGED.into(), "unauthorized".into()),
                ]
            );
            assert_eq!(w.cursor("hobi"), 0);
            assert_eq!(
                bodies(&page_of(w.board("hobi", read(None), h).await.0)),
                ["sentinel-698-r1", "sentinel-698-r2"]
            );
        }

        #[tokio::test]
        async fn a_listing_whose_request_is_not_permitted_again_is_refused_try_again() {
            const REVOKED: &str = "roles:\n  user:\n    allow: [\"session.task\"]\n";
            for (tag, posts) in [
                ("board-one-snapshot-revoked", 2),
                ("board-one-snapshot-empty", 0),
            ] {
                let w = switched_world(tag, BOARD_ROLES);
                for i in 0..posts {
                    w.stored("suga", &format!("sentinel-714-r{i}"), PostLabels::default());
                }
                let install = w.installs(BOARD_ON, REVOKED);
                let pdp = BeforeDeciding::new(&w.pdp, "board.read", true, install);
                let (answer, records) = w.list_as(&pdp, None).await;
                assert_eq!(
                    refused(&answer),
                    Some(BoardDefect::TryAgain),
                    "{tag}: {answer:?}"
                );
                assert_eq!(
                    said(&records),
                    one(
                        "deny",
                        "board: the decision did not complete",
                        "unavailable"
                    ),
                    "{tag}"
                );
                assert_eq!(records[0].subject.board_op.as_deref(), Some("list"));
                assert!(records[0].board.is_none(), "{records:?}");
            }
        }

        #[tokio::test]
        async fn a_listing_decided_across_an_install_is_refused_try_again() {
            let w = switched_world("board-one-snapshot-list", BOARD_ROLES);
            for body in ["sentinel-714-l1", "sentinel-714-l2"] {
                w.stored("suga", body, PostLabels::default());
            }
            let install = w.installs(BOARD_ON, BOARD_ROLES);
            let pdp = BeforeDeciding::new(&w.pdp, "board.read", true, install);
            let (answer, records) = w.list_as(&pdp, None).await;
            assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
            assert_eq!(said(&records), one("deny", POLICY_CHANGED, "unauthorized"));
            assert_eq!(records[0].subject.board_op.as_deref(), Some("list"));
            assert_eq!(records[0].object, Some(format!("board:users/{}", w.me)));
            assert!(records[0].board.is_none(), "{records:?}");
            let pdp = Arc::clone(&w.pdp);
            match w.list_as(&pdp, None).await.0 {
                RespResult::Ok(Payload::BoardListing(l)) => {
                    assert_eq!(l.entries.iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 2]);
                }
                other => panic!("not a listing: {other:?}"),
            }
        }

        /// `inner`, which installs `next` as the live values at its first `load` once `armed`.
        struct InstallsAtTheNextLoad {
            inner: Arc<dyn maknae_kernel::EnrollmentView>,
            pdp: Arc<Pdp>,
            armed: Arc<std::sync::atomic::AtomicBool>,
            next: std::sync::Mutex<Option<maknae_kernel::LiveValues>>,
        }

        impl maknae_kernel::EnrollmentView for InstallsAtTheNextLoad {
            fn agent_uid(&self, id: &maknae_config::AgentId) -> Option<u32> {
                self.inner.agent_uid(id)
            }
            fn agents(&self) -> Vec<(maknae_config::AgentId, u32)> {
                self.inner.agents()
            }
            fn is_enrolled(&self, uid: u32) -> bool {
                self.inner.is_enrolled(uid)
            }
            fn contained(&self, uid: u32) -> bool {
                self.inner.contained(uid)
            }
            fn contained_uids(&self) -> std::collections::BTreeSet<u32> {
                self.inner.contained_uids()
            }
            fn unresolved(&self, uid: u32) -> bool {
                self.inner.unresolved(uid)
            }
            fn board(&self, agent: &maknae_config::AgentId) -> bool {
                self.inner.board(agent)
            }
            fn load(&self) -> maknae_kernel::Load {
                if self.armed.load(std::sync::atomic::Ordering::SeqCst) {
                    let next = self.next.lock().unwrap().take();
                    if let Some(values) = next {
                        self.pdp.install_live(values).unwrap();
                    }
                }
                self.inner.load()
            }
            fn generation(&self) -> u64 {
                self.inner.generation()
            }
        }

        fn live_values(name: &str, uid: u32) -> maknae_kernel::LiveValues {
            maknae_kernel::LiveValues {
                principal: maknae_config::Principal {
                    name: name.into(),
                    uid,
                },
                view: Default::default(),
                providers: None,
            }
        }

        impl World {
            /// Arms at the first `board.read` batch; the view then installs `next` when the
            /// request's final check reads the policy load.
            fn principal_after_the_batch(
                &mut self,
                next: maknae_kernel::LiveValues,
            ) -> Arc<BeforeDeciding> {
                let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
                self.agents.view = Arc::new(InstallsAtTheNextLoad {
                    inner: Arc::clone(&self.agents.view),
                    pdp: Arc::clone(&self.pdp),
                    armed: Arc::clone(&armed),
                    next: std::sync::Mutex::new(Some(next)),
                });
                BeforeDeciding::new(&self.pdp, "board.read", true, move || {
                    armed.store(true, std::sync::atomic::Ordering::SeqCst)
                })
            }
        }

        #[tokio::test]
        async fn a_listing_whose_principal_is_replaced_before_its_final_check_is_refused() {
            let mut w = switched_world("board-one-principal-list", BOARD_ROLES);
            for body in ["sentinel-714-p1", "sentinel-714-p2"] {
                w.stored("suga", body, PostLabels::default());
            }
            let pdp = w.principal_after_the_batch(live_values(&w.user.clone(), w.me));
            let (answer, records) = w.list_as(&pdp, None).await;
            assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
            assert_eq!(said(&records), one("deny", POLICY_CHANGED, "unauthorized"));
            assert_eq!(records[0].subject.board_op.as_deref(), Some("list"));
            assert!(records[0].board.is_none(), "{records:?}");

            let pdp = Arc::clone(&w.pdp);
            match w.list_as(&pdp, None).await.0 {
                RespResult::Ok(Payload::BoardListing(l)) => {
                    assert_eq!(l.entries.iter().map(|e| e.seq).collect::<Vec<_>>(), [1, 2]);
                }
                other => panic!("not a listing: {other:?}"),
            }
        }

        #[tokio::test]
        async fn a_read_whose_principal_is_replaced_before_its_final_check_sends_nothing() {
            let mut w = switched_world("board-one-principal-read", BOARD_ROLES);
            let h = w.at_work("hobi");
            for body in ["sentinel-714-q1", "sentinel-714-q2"] {
                w.stored("suga", body, PostLabels::default());
            }
            let pdp = w.principal_after_the_batch(live_values(&w.user.clone(), w.me));
            let (answer, records) = w.board_as(&pdp, "hobi", read(None), h).await;
            assert_eq!(refused(&answer), Some(BoardDefect::TryAgain), "{answer:?}");
            assert_eq!(
                said(&records),
                [
                    (
                        "permit".into(),
                        "intent recorded".into(),
                        "authorized".into()
                    ),
                    ("deny".into(), POLICY_CHANGED.into(), "unauthorized".into()),
                ]
            );
            assert_eq!(w.cursor("hobi"), 0);
            assert_eq!(
                bodies(&page_of(w.board("hobi", read(None), h).await.0)),
                ["sentinel-714-q1", "sentinel-714-q2"]
            );
        }
    }

    mod manage {
        use super::*;
        use maknae_audit_append::BoardAudit;
        use maknae_proto::{BoardCleared, BoardOp, BoardReport, BoardSettings};

        const MANAGE_ROLES: &str = "roles:\n  user:\n    allow: [\"session.task\", \"board.post\", \"board.read\", \"board.manage\"]\n";
        const ALLOWS_MANAGE: &str =
            "schema_version: 1\nactions:\n  allow: [\"session.task\", \"board.manage\"]\n";

        fn manage_world(tag: &str, role: &str) -> World {
            world_of(
                tag,
                role,
                MANAGE_ROLES,
                &[
                    ("hobi", HOBI_UID, PLAIN),
                    ("suga", SUGA_UID, PLAIN),
                    ("jin", JIN_UID, ALLOWS_MANAGE),
                ],
            )
        }

        fn read_settings() -> Verb {
            Verb::BoardManage {
                op: BoardOp::Settings { set: None },
            }
        }

        fn set(enabled: bool, report: BoardReport) -> Verb {
            Verb::BoardManage {
                op: BoardOp::Settings {
                    set: Some(BoardSettings { enabled, report }),
                },
            }
        }

        fn clear() -> Verb {
            Verb::BoardManage { op: BoardOp::Clear }
        }

        type Said = (
            String,
            Option<String>,
            String,
            String,
            String,
            Option<String>,
            Option<BoardAudit>,
        );

        fn trail(records: &[AuditRecord]) -> Vec<Said> {
            records
                .iter()
                .map(|r| {
                    (
                        r.action.clone(),
                        r.subject.board_op.clone(),
                        r.outcome.result.clone(),
                        r.outcome.reason.clone(),
                        r.outcome.posture.clone(),
                        r.object.clone(),
                        r.board.clone(),
                    )
                })
                .collect()
        }

        fn rec(
            op: &str,
            (result, reason, posture): (&str, &str, &str),
            object: Option<String>,
            board: Option<BoardAudit>,
        ) -> Said {
            (
                "board.manage".into(),
                Some(op.into()),
                result.into(),
                reason.into(),
                posture.into(),
                object,
                board,
            )
        }

        fn settings_said(before: Option<&str>, after: Option<&str>) -> Option<BoardAudit> {
            Some(BoardAudit {
                settings_before: before.map(str::to_owned),
                settings_after: after.map(str::to_owned),
                ..BoardAudit::default()
            })
        }

        fn removed_said(ids: &[PostId]) -> Option<BoardAudit> {
            Some(BoardAudit {
                removed: Some(ids.iter().map(PostId::to_string).collect()),
                ..BoardAudit::default()
            })
        }

        const DONE: (&str, &str, &str) = ("permit", "done", "authorized");
        const INTENT: (&str, &str, &str) = ("permit", "intent recorded", "authorized");
        const OFF: &str = "enabled=false report=off";

        impl World {
            fn own_board(&self) -> Option<String> {
                Some(format!("board:users/{}", self.me))
            }

            async fn manage(&self, verb: Verb) -> (RespResult, Vec<AuditRecord>) {
                let records = Records::new(0);
                let answer = self.ask_with(verb, &records).await;
                let records = records
                    .snapshot()
                    .into_iter()
                    .filter(|r| r.action.starts_with("board."))
                    .collect();
                (answer, records)
            }

            fn settings_of(&self, uid: u32) -> Settings {
                self.agents.board.settings(BoardKey(uid))
            }

            fn posts(&self) -> Vec<PostId> {
                self.agents
                    .board
                    .candidates(self.key(), 0, 1024)
                    .iter()
                    .map(|s| s.post.id)
                    .collect()
            }
        }

        fn settings_reply(r: RespResult) -> BoardSettings {
            match r {
                RespResult::Ok(Payload::BoardSettings(s)) => s,
                other => panic!("not settings: {other:?}"),
            }
        }

        fn cleared_reply(r: RespResult) -> BoardCleared {
            match r {
                RespResult::Ok(Payload::BoardCleared(c)) => c,
                other => panic!("not a clear: {other:?}"),
            }
        }

        #[tokio::test]
        async fn a_person_reads_and_sets_their_own_board_settings() {
            let w = manage_world("manage-settings", "user");
            let (answer, records) = w.manage(read_settings()).await;
            assert_eq!(settings_reply(answer), BoardSettings::default());
            assert_eq!(
                trail(&records),
                [rec(
                    "settings",
                    DONE,
                    w.own_board(),
                    settings_said(Some(OFF), None)
                )]
            );

            let (answer, records) = w.manage(set(true, BoardReport::Every)).await;
            let every = BoardSettings {
                enabled: true,
                report: BoardReport::Every,
            };
            assert_eq!(settings_reply(answer), every);
            let on = "enabled=true report=every";
            assert_eq!(
                trail(&records),
                [
                    rec(
                        "settings",
                        INTENT,
                        w.own_board(),
                        settings_said(None, Some(on))
                    ),
                    rec(
                        "settings",
                        DONE,
                        w.own_board(),
                        settings_said(Some(OFF), Some(on))
                    ),
                ]
            );
            assert_eq!(
                w.settings_of(w.me),
                Settings {
                    enabled: true,
                    report: maknae_kernel::Report::Every
                }
            );
            assert_eq!(w.settings_of(OTHER), Settings::default());

            let (answer, records) = w.manage(set(false, BoardReport::Summary)).await;
            let summary = "enabled=false report=summary";
            assert_eq!(
                settings_reply(answer),
                BoardSettings {
                    enabled: false,
                    report: BoardReport::Summary
                }
            );
            assert_eq!(
                trail(&records)[1],
                rec(
                    "settings",
                    DONE,
                    w.own_board(),
                    settings_said(Some(on), Some(summary))
                )
            );
            let (answer, _) = w.manage(read_settings()).await;
            assert_eq!(settings_reply(answer).report, BoardReport::Summary);
        }

        #[tokio::test]
        async fn a_settings_request_carrying_participate_is_malformed_and_changes_nothing() {
            use ciborium::Value;
            fn put_set(v: &mut Value, set: &Value) -> bool {
                match v {
                    Value::Map(entries) => entries.iter_mut().any(|(k, val)| {
                        if *k == Value::Text("set".into()) {
                            *val = set.clone();
                            true
                        } else {
                            put_set(val, set)
                        }
                    }),
                    _ => false,
                }
            }
            let text = |s: &str| Value::Text(s.into());
            let w = manage_world("manage-participate", "user");
            w.enable(w.me, true);
            let held = w.settings_of(w.me);
            let body_setting = |extra: Option<bool>| {
                let mut request: Value =
                    ciborium::from_reader(request_body(read_settings(), None).as_slice()).unwrap();
                let mut set = vec![(text("enabled"), Value::Bool(false))];
                set.extend(extra.map(|p| (text("participate"), Value::Bool(p))));
                set.push((text("report"), text("every")));
                assert!(put_set(&mut request, &Value::Map(set)));
                let mut body = Vec::new();
                ciborium::into_writer(&request, &mut body).unwrap();
                body
            };
            for participate in [true, false] {
                let records = Records::new(0);
                let raw = w.raw_body(body_setting(Some(participate)), &records).await;
                assert!(raw.is_empty(), "closed with no reply: {raw:?}");
                let records = records.snapshot();
                let refused: Vec<_> = records
                    .iter()
                    .filter(|r| r.action == "decode")
                    .map(|r| (r.outcome.result.as_str(), r.outcome.reason.as_str()))
                    .collect();
                assert_eq!(refused, [("deny", "malformed request: decode")]);
                assert!(
                    records.iter().all(|r| !r.action.starts_with("board.")),
                    "{records:?}"
                );
                assert_eq!(w.settings_of(w.me), held, "participate={participate}");
            }
            let records = Records::new(0);
            let raw = w.raw_body(body_setting(None), &records).await;
            assert!(
                !raw.is_empty(),
                "the same request without the key is answered"
            );
            assert_eq!(
                w.settings_of(w.me),
                Settings {
                    enabled: false,
                    report: maknae_kernel::Report::Every
                }
            );
        }

        #[tokio::test]
        async fn a_settings_write_reports_its_own_value_when_another_lands_before_its_record() {
            use maknae_kernel::BoardSeam;
            let w = manage_world("manage-settings-own", "user");
            let me = BoardKey(w.me);
            let other = Settings {
                enabled: false,
                report: maknae_kernel::Report::Summary,
            };
            w.agents.board.after_settings_write(move |store| {
                BoardSeam::set_settings(store, me, other).unwrap()
            });
            let (answer, records) = w.manage(set(true, BoardReport::Every)).await;
            let mine = "enabled=true report=every";
            assert_eq!(
                settings_reply(answer),
                BoardSettings {
                    enabled: true,
                    report: BoardReport::Every
                }
            );
            assert_eq!(
                trail(&records),
                [
                    rec(
                        "settings",
                        INTENT,
                        w.own_board(),
                        settings_said(None, Some(mine))
                    ),
                    rec(
                        "settings",
                        DONE,
                        w.own_board(),
                        settings_said(Some(OFF), Some(mine))
                    ),
                ]
            );
            assert_eq!(
                w.settings_of(w.me),
                other,
                "the other write landed after this one"
            );

            let blobs = w.board_blobs.clone();
            w.agents.board.after_settings_write(move |store| {
                blobs.fail(None);
                BoardSeam::set_settings(
                    store,
                    me,
                    Settings {
                        enabled: true,
                        report: maknae_kernel::Report::Every,
                    },
                )
                .unwrap();
            });
            w.board_blobs.fail(Some(Fail::Unsynced));
            let (answer, records) = w.manage(set(true, BoardReport::Off)).await;
            w.board_blobs.fail(None);
            assert_eq!(refused(&answer), Some(BoardDefect::OutcomeUnknown));
            assert_eq!(
                records[1].board,
                settings_said(None, Some("enabled=false report=summary")),
                "the merge this write left, not the write that landed after it"
            );
        }

        #[tokio::test]
        async fn board_manage_is_served_while_every_switch_is_off() {
            let mut w = manage_world("manage-switches-off", "user");
            w.switch(false, &[]);
            let h = w.at_work("hobi");
            let (answer, _) = w.manage(set(true, BoardReport::Off)).await;
            assert!(settings_reply(answer).enabled);
            assert!(w.settings_of(w.me).enabled);
            let (answer, records) = w.board("hobi", post(note("sentinel-698-off")), h).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                said(&records),
                one("deny", "board off: site", "unavailable")
            );
            assert!(w.posts().is_empty());
            let (answer, records) = w.manage(clear()).await;
            assert_eq!(
                cleared_reply(answer),
                BoardCleared {
                    removed: 0,
                    more: false
                }
            );
            assert_eq!(
                trail(&records),
                [rec("clear", DONE, w.own_board(), removed_said(&[]))]
            );
        }

        #[tokio::test]
        async fn a_person_turning_their_board_on_through_the_verb_lets_their_agent_post() {
            let mut w = manage_world("manage-enable-then-post", "user");
            w.switch(true, &["hobi"]);
            let h = w.at_work("hobi");
            let (answer, records) = w.board("hobi", post(note("sentinel-713-before")), h).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                said(&records),
                one("deny", "board off: tasker", "unavailable")
            );
            assert!(w.posts().is_empty());

            let (answer, _) = w.manage(set(true, BoardReport::Off)).await;
            assert!(settings_reply(answer).enabled);
            assert_eq!(
                w.settings_of(w.me),
                Settings {
                    enabled: true,
                    report: maknae_kernel::Report::Off
                }
            );

            posted(w.board("hobi", post(note("sentinel-713-after")), h).await.0);
            assert_eq!(w.posts().len(), 1);
        }

        #[tokio::test]
        async fn an_agent_is_denied_board_manage_even_when_its_actions_list_it() {
            let mut w = manage_world("manage-agent", "user");
            w.switch(true, &["hobi", "suga", "jin"]);
            w.enable(w.me, true);
            let j = w.at_work("jin");
            let kept = w.stored("hobi", "sentinel-698-kept", PostLabels::default());
            for (verb, op) in [
                (read_settings(), "settings"),
                (set(false, BoardReport::Off), "settings"),
                (clear(), "clear"),
            ] {
                let (answer, records) = w.board("jin", verb, j).await;
                assert!(unauthorized(&answer), "{answer:?}");
                assert_eq!(
                    trail(&records),
                    [(
                        "board.manage".to_string(),
                        Some(op.to_string()),
                        "deny".to_string(),
                        "agent jin: board.manage is never permitted to an agent".to_string(),
                        "unauthorized".to_string(),
                        None,
                        None
                    )]
                );
            }
            assert!(w.settings_of(w.me).enabled);
            assert_eq!(w.settings_of(JIN_UID), Settings::default());
            assert_eq!(w.posts(), [kept]);
        }

        /// Permits `board.manage` to anyone, so a request reaches the check after the permit.
        /// With `Some(id)`, the permit also carries an obligation named `id`.
        struct PermitsManage(Arc<Pdp>, Option<&'static str>);

        impl PermitsManage {
            fn permit(&self, req: &maknae_security::Request) -> Option<maknae_security::Decided> {
                let obligation = |id: &str| maknae_security::Obligation {
                    id: id.into(),
                    params: maknae_security::Attributes::new(),
                };
                (req.action.0 == "board.manage").then(|| maknae_security::Decided {
                    verdict: maknae_security::Verdict::Permit {
                        obligations: std::iter::once("audit")
                            .chain(self.1)
                            .map(obligation)
                            .collect(),
                    },
                    role: Some("user"),
                    rule: None,
                })
            }
        }

        impl maknae_security::Authorizer for PermitsManage {
            fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
                self.decide_cited(req).verdict
            }
            fn decide_reporting_role(
                &self,
                req: &maknae_security::Request,
            ) -> (maknae_security::Verdict, Option<&'static str>) {
                let d = self.decide_cited(req);
                (d.verdict, d.role)
            }
            fn decide_cited(&self, req: &maknae_security::Request) -> maknae_security::Decided {
                self.permit(req).unwrap_or_else(|| self.0.decide_cited(req))
            }
            fn decide_cited_all(
                &self,
                reqs: &[maknae_security::Request],
            ) -> Vec<maknae_security::Decided> {
                reqs.iter().map(|r| self.decide_cited(r)).collect()
            }
            fn subjects(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
                self.0.subjects()
            }
            fn backend_name(&self) -> String {
                self.0.backend_name()
            }
        }

        impl maknae_kernel::CatalogNow for PermitsManage {
            fn catalog_now(
                &self,
                uid: u32,
                forges: &maknae_config::ForgeSet,
            ) -> Result<
                Arc<maknae_authz_basic::catalog::SubjectCatalog>,
                maknae_authz_basic::catalog::CatalogError,
            > {
                self.0.catalog_now(uid, forges)
            }
            fn catalog_stamp(
                &self,
                uid: u32,
                forges: &maknae_config::ForgeSet,
            ) -> Option<maknae_proto::CatalogDigest> {
                self.0.catalog_stamp(uid, forges)
            }
            fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
                self.0.forge_credentials(agent_uid)
            }
        }

        impl maknae_kernel::SensitiveNow for PermitsManage {
            fn sensitive_now(&self) -> Arc<maknae_config::SensitiveList> {
                self.0.sensitive_now()
            }
        }

        #[tokio::test]
        async fn a_permitted_board_manage_from_an_agent_touches_no_board() {
            let mut w = manage_world("manage-structural", "user");
            w.switch(true, &["hobi", "suga", "jin"]);
            w.enable(w.me, true);
            w.enable(HOBI_UID, true);
            let h = w.at_work("hobi");
            let kept = w.stored("suga", "sentinel-698-structural", PostLabels::default());
            let permits = Arc::new(PermitsManage(Arc::clone(&w.pdp), None));
            for (verb, op) in [
                (read_settings(), "settings"),
                (set(false, BoardReport::Every), "settings"),
                (clear(), "clear"),
            ] {
                let (answer, records) = w.board_as(&permits, "hobi", verb, h).await;
                assert!(unauthorized(&answer), "{answer:?}");
                assert_eq!(
                    trail(&records),
                    [(
                        "board.manage".to_string(),
                        Some(op.to_string()),
                        "deny".to_string(),
                        "board: only a person manages a board".to_string(),
                        "unauthorized".to_string(),
                        None,
                        None
                    )]
                );
            }
            let enabled = Settings {
                enabled: true,
                ..Settings::default()
            };
            assert_eq!(w.settings_of(w.me), enabled);
            assert_eq!(w.settings_of(HOBI_UID), enabled);
            assert_eq!(w.posts(), [kept]);
        }

        impl World {
            /// One client-channel request decided by `authorizer`, as `raw_alone` serves it.
            async fn manage_raw<P>(
                &self,
                authorizer: Arc<P>,
                verb: Verb,
                records: &Arc<Records>,
            ) -> Vec<u8>
            where
                P: maknae_security::Authorizer
                    + maknae_kernel::SensitiveNow
                    + maknae_kernel::CatalogNow
                    + Send
                    + Sync
                    + 'static,
            {
                let session =
                    maknae_kernel::SessionRecord::for_test(self.me, Some(self.user.clone()))
                        .with_session_id(698);
                let gate = maknae_kernel::FactsGate::allow_as(
                    Some(self.user.clone()),
                    Some(PathBuf::from(&*self.root)),
                );
                self.serve_as(
                    authorizer,
                    session,
                    gate,
                    request_body(verb, None),
                    records,
                    None,
                    self.wiring(),
                )
                .await
            }

            /// The append at which this world's first `board.manage` record lands.
            async fn first_manage_append(&self) -> usize {
                let records = Records::new(0);
                self.ask_with(read_settings(), &records).await;
                records
                    .snapshot()
                    .iter()
                    .position(|r| r.action == "board.manage")
                    .expect("a board.manage record")
                    + 1
            }
        }

        async fn answered(raw: &[u8]) -> Option<RespResult> {
            if raw.is_empty() {
                return None;
            }
            let mut cursor = raw;
            let frame = common::read_answer(&mut cursor, 1 << 20).await.unwrap();
            Some(maknae_proto::decode_response(&frame).unwrap().result)
        }

        async fn no_success(raw: &[u8]) {
            match answered(raw).await {
                None => {}
                Some(r) => assert!(unauthorized(&r) || refused(&r).is_some(), "{r:?}"),
            }
        }

        #[tokio::test]
        async fn a_failed_intent_append_stops_the_settings_write() {
            let w = manage_world("manage-intent-fails-settings", "user");
            let was = Settings {
                enabled: true,
                report: maknae_kernel::Report::Summary,
            };
            w.agents.board.set_settings(w.key(), was).unwrap();
            let n = w.first_manage_append().await;
            let records = Records::new(n);
            let raw = w.raw(set(false, BoardReport::Every), &records).await;
            no_success(&raw).await;
            let snap = records.snapshot();
            assert_eq!(snap[n - 1].action, "board.manage");
            assert_eq!(snap[n - 1].outcome.reason, "intent recorded");
            assert_eq!(snap.len(), n, "nothing after the failed intent: {snap:?}");
            assert_eq!(w.settings_of(w.me), was);
        }

        #[tokio::test]
        async fn a_failed_intent_append_stops_the_clear() {
            let w = manage_world("manage-intent-fails-clear", "user");
            let posts: Vec<PostId> = (0..3)
                .map(|i| w.stored("hobi", &format!("sentinel-698-{i}"), PostLabels::default()))
                .collect();
            let n = w.first_manage_append().await;
            let records = Records::new(n);
            let raw = w.raw(clear(), &records).await;
            no_success(&raw).await;
            let snap = records.snapshot();
            assert_eq!(snap[n - 1].outcome.reason, "intent recorded");
            assert_eq!(snap[n - 1].board, removed_said(&posts));
            assert_eq!(snap.len(), n, "nothing after the failed intent: {snap:?}");
            assert_eq!(w.posts(), posts);
        }

        #[tokio::test]
        async fn a_failed_single_record_sends_no_settings_and_no_cleared_reply() {
            let w = manage_world("manage-record-fails", "user");
            let n = w.first_manage_append().await;
            for verb in [read_settings(), clear()] {
                let records = Records::new(n);
                let raw = w.raw(verb, &records).await;
                no_success(&raw).await;
                let snap = records.snapshot();
                assert_eq!(snap.len(), n, "{snap:?}");
                assert_eq!(snap[n - 1].outcome.reason, "done");
            }
            assert_eq!(w.settings_of(w.me), Settings::default());
        }

        /// The caller holds `STORE.write()` until the stalled work has landed.
        async fn twice_while_the_store_stalls(
            w: &World,
            verbs: (Verb, Verb),
        ) -> (
            (RespResult, Vec<AuditRecord>),
            (RespResult, Vec<AuditRecord>),
        ) {
            w.board_blobs.slow(Some(Duration::from_millis(3500)));
            let (first, second) = (Records::new(0), Records::new(0));
            let stalls = w.board_blobs.clone();
            let (a, b) = tokio::join!(w.raw_alone(verbs.0, &first), async {
                tokio::task::spawn_blocking(move || stalls.await_stalls(1))
                    .await
                    .unwrap();
                w.raw_alone(verbs.1, &second).await
            });
            w.board_blobs.slow(None);
            let of = |r: &Arc<Records>| -> Vec<AuditRecord> {
                r.snapshot()
                    .into_iter()
                    .filter(|r| r.action == "board.manage")
                    .collect()
            };
            (
                (answered(&a).await.expect("an answer"), of(&first)),
                (answered(&b).await.expect("an answer"), of(&second)),
            )
        }

        #[tokio::test]
        async fn a_settings_write_the_store_does_not_take_or_finish_in_time_is_refused() {
            let w = manage_world("manage-settings-stalled", "user");
            let _alone = STORE.write().await;
            let ((late, late_records), (busy, busy_records)) = twice_while_the_store_stalls(
                &w,
                (
                    set(true, BoardReport::Every),
                    set(false, BoardReport::Summary),
                ),
            )
            .await;
            assert_eq!(refused(&late), Some(BoardDefect::OutcomeUnknown));
            assert_eq!(late_records.len(), 2, "{late_records:?}");
            assert_eq!(
                late_records[1].board,
                settings_said(None, Some(OFF)),
                "what the store held when the write did not answer"
            );
            assert_eq!(
                busy_records[1].board,
                settings_said(None, Some(OFF)),
                "what the store held when the write could not start"
            );
            assert_eq!(
                (
                    late_records[1].outcome.result.as_str(),
                    late_records[1].outcome.reason.as_str(),
                    late_records[1].outcome.posture.as_str()
                ),
                (
                    "permit",
                    "outcome unknown: the board store did not answer in time",
                    "unavailable"
                )
            );
            assert_eq!(refused(&busy), Some(BoardDefect::TryAgain));
            assert_eq!(
                (
                    busy_records[1].outcome.result.as_str(),
                    busy_records[1].outcome.reason.as_str(),
                    busy_records[1].outcome.posture.as_str()
                ),
                (
                    "permit",
                    "store: not done: the board store was busy",
                    "unauthorized"
                )
            );
            assert_eq!(busy_records.len(), 2);
            let landed = tokio::time::Instant::now() + Duration::from_secs(5);
            while !w.settings_of(w.me).enabled {
                assert!(
                    tokio::time::Instant::now() < landed,
                    "the late write never lands"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(
                w.settings_of(w.me),
                Settings {
                    enabled: true,
                    report: maknae_kernel::Report::Every
                },
                "the busy write never ran"
            );
        }

        #[tokio::test]
        async fn a_clear_the_store_does_not_take_or_finish_in_time_names_nothing_removed() {
            let w = manage_world("manage-clear-stalled", "user");
            let posts: Vec<PostId> = (0..2)
                .map(|i| w.stored("hobi", &format!("sentinel-698-{i}"), PostLabels::default()))
                .collect();
            let _alone = STORE.write().await;
            let ((late, late_records), (busy, busy_records)) =
                twice_while_the_store_stalls(&w, (clear(), clear())).await;
            assert_eq!(refused(&late), Some(BoardDefect::OutcomeUnknown));
            assert_eq!(refused(&busy), Some(BoardDefect::TryAgain));
            for (records, page, reason, posture) in [
                (
                    &late_records,
                    &posts[..],
                    "outcome unknown: the board store did not answer in time",
                    "unavailable",
                ),
                (
                    &busy_records,
                    &posts[1..],
                    "store: not done: the board store was busy",
                    "unauthorized",
                ),
            ] {
                assert_eq!(records.len(), 2, "{records:?}");
                assert_eq!(
                    records[0].board,
                    removed_said(page),
                    "the intent names the page"
                );
                assert_eq!(
                    (
                        records[1].outcome.result.as_str(),
                        records[1].outcome.reason.as_str(),
                        records[1].outcome.posture.as_str()
                    ),
                    ("permit", reason, posture)
                );
                assert_eq!(records[1].board, None, "{reason}: nothing is named removed");
            }
            let landed = tokio::time::Instant::now() + Duration::from_secs(5);
            while posts
                .iter()
                .any(|id| w.board_blobs.has(&format!("post.{}.{id}", w.me)))
            {
                assert!(
                    tokio::time::Instant::now() < landed,
                    "the late deletes never land"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        #[tokio::test]
        async fn a_permit_with_an_obligation_the_kernel_cannot_honour_touches_no_board() {
            let w = manage_world("manage-unhonourable", "user");
            let was = Settings {
                enabled: true,
                report: maknae_kernel::Report::Summary,
            };
            w.agents.board.set_settings(w.key(), was).unwrap();
            let kept = w.stored("hobi", "sentinel-698-unhonourable", PostLabels::default());
            let stub = Arc::new(PermitsManage(Arc::clone(&w.pdp), Some("sentinel-698-ob")));
            for (verb, op) in [
                (read_settings(), "settings"),
                (set(false, BoardReport::Every), "settings"),
                (clear(), "clear"),
            ] {
                let records = Records::new(0);
                let raw = w.manage_raw(Arc::clone(&stub), verb, &records).await;
                let answer = answered(&raw).await.expect("an answer");
                assert!(unauthorized(&answer), "{answer:?}");
                let records: Vec<AuditRecord> = records
                    .snapshot()
                    .into_iter()
                    .filter(|r| r.action == "board.manage")
                    .collect();
                assert_eq!(
                    trail(&records),
                    [(
                        "board.manage".to_string(),
                        Some(op.to_string()),
                        "deny".to_string(),
                        "unhonorable obligation: sentinel-698-ob".to_string(),
                        "unauthorized".to_string(),
                        w.own_board(),
                        None
                    )]
                );
                assert_eq!(w.settings_of(w.me), was, "{op}");
                assert_eq!(w.posts(), [kept], "{op}");
            }
        }

        #[tokio::test]
        async fn a_contained_person_is_refused_board_manage() {
            let w = manage_world("manage-contained", "adversary");
            let was = Settings {
                enabled: true,
                report: maknae_kernel::Report::Summary,
            };
            w.agents.board.set_settings(w.key(), was).unwrap();
            let kept = w.stored("hobi", "sentinel-698-contained", PostLabels::default());
            for (verb, op) in [
                (read_settings(), "settings"),
                (set(false, BoardReport::Every), "settings"),
                (clear(), "clear"),
            ] {
                let (answer, records) = w.manage(verb).await;
                assert_eq!(w.settings_of(w.me), was, "{op}");
                assert!(
                    w.board_blobs.has(&format!("post.{}.{kept}", w.me)),
                    "{op}: the post is still written"
                );
                assert!(unauthorized(&answer), "{answer:?}");
                let mut got = trail(&records);
                assert_eq!(got.len(), 1);
                let (action, board_op, result, reason, posture, object, board) = got.remove(0);
                assert_eq!(
                    (action.as_str(), board_op.as_deref(), result.as_str()),
                    ("board.manage", Some(op), "deny")
                );
                assert_eq!(reason, "subject contained: role=adversary");
                assert_eq!(
                    (posture.as_str(), object, board),
                    ("unauthorized", w.own_board(), None)
                );
            }
        }

        #[tokio::test]
        async fn a_clear_removes_a_page_at_a_time_says_more_and_keeps_held_posts() {
            let w = manage_world("manage-clear-pages", "user");
            let held = w.stored("suga", "sentinel-698-held", PostLabels::default());
            let live: Vec<PostId> = (0..40)
                .map(|i| w.stored("hobi", &format!("sentinel-698-{i}"), PostLabels::default()))
                .collect();
            let board = &w.agents.board;
            board.mark(&maknae_kernel::Containing(
                only(&[("hobi", HOBI_UID), ("suga", SUGA_UID), ("jin", JIN_UID)]),
                [SUGA_UID].into_iter().collect(),
            ));
            let due = board.due(100);
            assert_eq!(board.perform(&due, &*w.agents.view), 1);
            assert_eq!(board.held_count(SUGA_UID), 1);

            let (answer, records) = w.manage(clear()).await;
            assert_eq!(
                cleared_reply(answer),
                BoardCleared {
                    removed: 32,
                    more: true
                }
            );
            assert_eq!(
                trail(&records),
                [
                    rec("clear", INTENT, w.own_board(), removed_said(&live[..32])),
                    rec("clear", DONE, w.own_board(), removed_said(&live[..32])),
                ]
            );
            assert_eq!(w.posts(), &live[32..]);

            let (answer, records) = w.manage(clear()).await;
            assert_eq!(
                cleared_reply(answer),
                BoardCleared {
                    removed: 8,
                    more: false
                }
            );
            assert_eq!(
                trail(&records),
                [
                    rec("clear", INTENT, w.own_board(), removed_said(&live[32..])),
                    rec("clear", DONE, w.own_board(), removed_said(&live[32..])),
                ]
            );
            assert!(w.posts().is_empty());

            let (answer, records) = w.manage(clear()).await;
            assert_eq!(
                cleared_reply(answer),
                BoardCleared {
                    removed: 0,
                    more: false
                }
            );
            assert_eq!(
                trail(&records),
                [rec("clear", DONE, w.own_board(), removed_said(&[]))]
            );
            assert_eq!(board.held_count(SUGA_UID), 1);
            let written = board.held_for(SUGA_UID, 10);
            assert_eq!(written.len(), 1);
            assert_eq!((written[0].0, written[0].1), (w.key(), held));
        }

        #[tokio::test]
        async fn a_clear_stopped_by_a_refused_delete_says_try_again_and_names_what_went() {
            let w = manage_world("manage-clear-stuck", "user");
            let posts: Vec<PostId> = (0..5)
                .map(|i| w.stored("hobi", &format!("sentinel-698-{i}"), PostLabels::default()))
                .collect();
            w.board_blobs
                .stick(Some(format!("post.{}.{}", w.me, posts[2])));
            let (answer, records) = w.manage(clear()).await;
            w.board_blobs.stick(None);
            assert_eq!(refused(&answer), Some(BoardDefect::TryAgain));
            assert_eq!(
                trail(&records),
                [
                    rec("clear", INTENT, w.own_board(), removed_said(&posts)),
                    rec(
                        "clear",
                        ("permit", "store: sentinel-628-stuck", "unauthorized"),
                        w.own_board(),
                        removed_said(&posts[..2])
                    ),
                ]
            );
            assert_eq!(w.posts(), &posts[2..]);
        }

        #[tokio::test]
        async fn a_clear_whose_deletes_do_not_sync_is_outcome_unknown_and_owes_at_most_the_bound() {
            let w = manage_world("manage-clear-unsynced", "user");
            let posts: Vec<PostId> = (0..40)
                .map(|i| w.stored("hobi", &format!("sentinel-698-{i}"), PostLabels::default()))
                .collect();
            w.board_blobs.fail(Some(Fail::UnsyncedUnlinks));
            for (i, id) in posts.iter().enumerate().take(32) {
                let (answer, records) = w.manage(clear()).await;
                assert_eq!(refused(&answer), Some(BoardDefect::OutcomeUnknown), "{i}");
                assert_eq!(records.len(), 2, "{i}");
                assert!(
                    records[1].outcome.reason.starts_with("outcome unknown: "),
                    "{records:?}"
                );
                assert_eq!(
                    (
                        records[1].outcome.result.as_str(),
                        records[1].outcome.posture.as_str()
                    ),
                    ("permit", "unavailable")
                );
                assert_eq!(records[1].board, removed_said(&[*id]), "{i}");
            }
            let (answer, records) = w.manage(clear()).await;
            w.board_blobs.fail(None);
            assert_eq!(refused(&answer), Some(BoardDefect::TryAgain));
            assert_eq!(
                trail(&records)[1],
                rec(
                    "clear",
                    ("permit", "store: removals are owed", "unauthorized"),
                    w.own_board(),
                    removed_said(&[])
                )
            );
            assert_eq!(w.posts(), &posts[32..]);
        }

        #[tokio::test]
        async fn a_clear_that_meets_a_contained_author_keeps_and_marks_the_post() {
            let mut w = manage_world("manage-clear-contained", "user");
            let first = w.stored("hobi", "sentinel-698-a", PostLabels::default());
            let free = w.stored("jin", "sentinel-698-b", PostLabels::default());
            let second = w.stored("hobi", "sentinel-698-c", PostLabels::default());
            w.agents.view = Arc::new(maknae_kernel::Containing(
                only(&[("hobi", HOBI_UID), ("suga", SUGA_UID), ("jin", JIN_UID)]),
                [HOBI_UID].into_iter().collect(),
            ));
            let (answer, records) = w.manage(clear()).await;
            assert_eq!(
                cleared_reply(answer),
                BoardCleared {
                    removed: 1,
                    more: false
                }
            );
            assert_eq!(
                trail(&records),
                [
                    rec(
                        "clear",
                        INTENT,
                        w.own_board(),
                        removed_said(&[first, free, second])
                    ),
                    rec("clear", DONE, w.own_board(), removed_said(&[free])),
                ]
            );
            let marked: Vec<Option<PostId>> =
                w.agents.board.due(100).iter().map(|d| d.post).collect();
            assert_eq!(marked, [Some(first), Some(second)]);
            let (answer, records) = w.manage(clear()).await;
            assert_eq!(
                cleared_reply(answer),
                BoardCleared {
                    removed: 0,
                    more: false
                }
            );
            assert_eq!(records.len(), 1);
        }

        #[tokio::test]
        async fn a_settings_write_the_disk_refuses_or_does_not_sync_is_never_done() {
            let w = manage_world("manage-settings-disk", "user");
            w.manage(set(true, BoardReport::Every)).await;
            let on = "enabled=true report=every";
            w.board_blobs.fail(Some(Fail::Every));
            let (answer, records) = w.manage(set(false, BoardReport::Off)).await;
            w.board_blobs.fail(None);
            assert_eq!(refused(&answer), Some(BoardDefect::TryAgain));
            assert_eq!(records.len(), 2);
            assert!(
                records[1].outcome.reason.starts_with("store: "),
                "{records:?}"
            );
            assert_eq!(records[1].outcome.posture, "unauthorized");
            assert_eq!(records[1].board, settings_said(None, Some(on)));
            assert_eq!(
                w.settings_of(w.me),
                Settings {
                    enabled: true,
                    report: maknae_kernel::Report::Every
                }
            );

            w.board_blobs.fail(Some(Fail::Unsynced));
            let (answer, records) = w.manage(set(false, BoardReport::Summary)).await;
            w.board_blobs.fail(None);
            assert_eq!(refused(&answer), Some(BoardDefect::OutcomeUnknown));
            assert!(
                records[1].outcome.reason.starts_with("outcome unknown: "),
                "{records:?}"
            );
            assert_eq!(records[1].outcome.posture, "unavailable");
            let held = "enabled=false report=every";
            assert_eq!(records[1].board, settings_said(None, Some(held)));
            assert_eq!(
                w.settings_of(w.me),
                Settings {
                    enabled: false,
                    report: maknae_kernel::Report::Every
                }
            );
        }
    }

    mod seen {
        use super::*;
        use maknae_audit_append::BoardAudit;
        use maknae_proto::{BoardListing, BoardOp};

        const SEEN_ROLES: &str = "roles:\n  user:\n    allow: [\"session.task\", \"board.post\", \"board.read\", \"board.manage\"]\n";

        fn seen_world(tag: &str, role: &str, roles: &str) -> World {
            let mut w = world_of(
                tag,
                role,
                roles,
                &[
                    ("hobi", HOBI_UID, PLAIN),
                    ("suga", SUGA_UID, PLAIN),
                    ("jin", JIN_UID, PLAIN),
                ],
            );
            w.switch(true, &["hobi", "suga", "jin"]);
            w.enable(w.me, true);
            w
        }

        fn seen(through: u64) -> Verb {
            Verb::BoardManage {
                op: BoardOp::Seen { through },
            }
        }

        type Said = (
            String,
            Option<String>,
            String,
            String,
            String,
            Option<String>,
            Option<BoardAudit>,
        );

        fn trail(records: &[AuditRecord]) -> Vec<Said> {
            records
                .iter()
                .map(|r| {
                    (
                        r.action.clone(),
                        r.subject.board_op.clone(),
                        r.outcome.result.clone(),
                        r.outcome.reason.clone(),
                        r.outcome.posture.clone(),
                        r.object.clone(),
                        r.board.clone(),
                    )
                })
                .collect()
        }

        fn at(cursor: u64) -> Option<BoardAudit> {
            Some(BoardAudit {
                cursor: Some(cursor),
                ..BoardAudit::default()
            })
        }

        fn marked(
            (result, reason, posture): (&str, &str, &str),
            object: Option<String>,
            board: Option<BoardAudit>,
        ) -> Said {
            (
                "board.manage".into(),
                Some("seen".into()),
                result.into(),
                reason.into(),
                posture.into(),
                object,
                board,
            )
        }

        const INTENT: (&str, &str, &str) = ("permit", "intent recorded", "authorized");
        const DONE: (&str, &str, &str) = ("permit", "done", "authorized");

        impl World {
            async fn seen_ask(&self, verb: Verb) -> (RespResult, Vec<AuditRecord>) {
                let records = Records::new(0);
                let answer = self.ask_with(verb, &records).await;
                (answer, board_records(&records))
            }

            async fn seen_list(
                &self,
                before: Option<u64>,
                new: bool,
            ) -> (RespResult, Vec<AuditRecord>) {
                let pdp = Arc::clone(&self.pdp);
                self.listing_as(&pdp, Verb::BoardList { before, new }).await
            }

            fn mark_of(&self, uid: u32) -> u64 {
                self.agents.board.seen_through(BoardKey(uid))
            }

            fn seen_posts(&self, author: &str, n: u64) -> Vec<PostId> {
                (1..=n)
                    .map(|i| {
                        self.stored(author, &format!("sentinel-715-{i}"), PostLabels::default())
                    })
                    .collect()
            }

            fn own_mark_board(&self) -> Option<String> {
                Some(format!("board:users/{}", self.me))
            }
        }

        fn listing_of(r: RespResult) -> BoardListing {
            match r {
                RespResult::Ok(Payload::BoardListing(l)) => l,
                other => panic!("not a listing: {other:?}"),
            }
        }

        fn seqs(l: &BoardListing) -> Vec<u64> {
            l.entries.iter().map(|e| e.seq).collect()
        }

        fn is_seen(r: &RespResult) -> bool {
            matches!(r, RespResult::Ok(Payload::BoardSeen))
        }

        fn widened(verb: Verb, variant: &str) -> Vec<u8> {
            use ciborium::Value;
            fn widen(v: &mut Value, variant: &str) -> bool {
                match v {
                    Value::Map(entries) => entries.iter_mut().any(|(k, val)| {
                        if *k == Value::Text(variant.into()) {
                            if let Value::Map(fields) = val {
                                fields.push((
                                    Value::Text("board".into()),
                                    Value::Integer(OTHER.into()),
                                ));
                            }
                            true
                        } else {
                            widen(val, variant)
                        }
                    }),
                    _ => false,
                }
            }
            let mut request: Value =
                ciborium::from_reader(request_body(verb, None).as_slice()).unwrap();
            assert!(widen(&mut request, variant));
            let mut body = Vec::new();
            ciborium::into_writer(&request, &mut body).unwrap();
            body
        }

        #[tokio::test]
        async fn seen_moves_the_mark_to_the_newest_post_and_records_it() {
            let w = seen_world("seen-moves", "user", SEEN_ROLES);
            w.seen_posts("hobi", 3);
            let (answer, records) = w.seen_ask(seen(u64::MAX)).await;
            assert!(is_seen(&answer), "{answer:?}");
            assert_eq!(w.mark_of(w.me), 3);
            assert_eq!(
                trail(&records),
                [
                    marked(INTENT, w.own_mark_board(), at(0)),
                    marked(DONE, w.own_mark_board(), at(3)),
                ]
            );
            for r in &records {
                assert_eq!(r.subject.role.as_deref(), Some("user"));
                let rule = r.rule.as_ref().expect("the rule that permitted it");
                assert!(rule.section.ends_with("#roles.user"), "{rule:?}");
            }
        }

        #[tokio::test]
        async fn a_seen_at_or_below_the_mark_changes_nothing_and_is_not_an_error() {
            let w = seen_world("seen-below", "user", SEEN_ROLES);
            w.seen_posts("hobi", 3);
            assert!(is_seen(&w.seen_ask(seen(u64::MAX)).await.0));
            let attempts = w.board_blobs.attempts();
            for through in [3, 2, 0] {
                let (answer, records) = w.seen_ask(seen(through)).await;
                assert!(is_seen(&answer), "{through}: {answer:?}");
                assert_eq!(
                    trail(&records),
                    [
                        marked(INTENT, w.own_mark_board(), at(3)),
                        marked(DONE, w.own_mark_board(), at(3)),
                    ]
                );
            }
            assert_eq!(w.mark_of(w.me), 3);
            assert_eq!(w.board_blobs.attempts(), attempts, "nothing is written");
        }

        #[tokio::test]
        async fn a_seen_reaches_only_the_callers_own_board() {
            let w = seen_world("seen-own-board", "user", SEEN_ROLES);
            w.enable(OTHER, true);
            for i in 1..=2 {
                w.stored_on(
                    BoardKey(OTHER),
                    "hobi",
                    note(&format!("sentinel-715-other-{i}")),
                    PostLabels::default(),
                );
            }
            w.seen_posts("hobi", 3);
            let records = Records::new(0);
            let raw = w
                .raw_body(widened(seen(u64::MAX), "BoardManage"), &records)
                .await;
            assert!(is_seen(&answer_of(&raw).await));
            assert_eq!(w.mark_of(w.me), 3);
            assert_eq!(w.mark_of(OTHER), 0);
            let records = board_records(&records);
            assert!(!records.is_empty());
            for r in &records {
                assert_eq!(r.object, w.own_mark_board());
            }
        }

        #[tokio::test]
        async fn a_seen_from_the_agent_channel_is_refused() {
            let w = seen_world("seen-agent", "user", SEEN_ROLES);
            let h = w.at_work("hobi");
            w.seen_posts("suga", 3);
            let attempts = w.board_blobs.attempts();
            let (answer, records) = w.board("hobi", seen(u64::MAX), h).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                trail(&records),
                [marked(
                    (
                        "deny",
                        "agent hobi: board.manage is never permitted to an agent",
                        "unauthorized"
                    ),
                    None,
                    None
                )]
            );
            assert_eq!(w.mark_of(w.me), 0);
            assert_eq!(w.mark_of(HOBI_UID), 0);
            assert_eq!(w.board_blobs.attempts(), attempts);
        }

        #[tokio::test]
        async fn a_contained_person_may_not_mark_seen() {
            let w = seen_world("seen-contained", "adversary", SEEN_ROLES);
            w.seen_posts("hobi", 3);
            let attempts = w.board_blobs.attempts();
            let (answer, records) = w.seen_ask(seen(u64::MAX)).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                trail(&records),
                [marked(
                    ("deny", "subject contained: role=adversary", "unauthorized"),
                    w.own_mark_board(),
                    None
                )]
            );
            assert_eq!(w.mark_of(w.me), 0);
            assert_eq!(w.board_blobs.attempts(), attempts);
        }

        #[tokio::test]
        async fn a_role_without_board_manage_may_not_mark_seen() {
            let w = seen_world("seen-ungranted", "user", BOARD_ROLES);
            w.seen_posts("hobi", 3);
            let attempts = w.board_blobs.attempts();
            let (answer, records) = w.seen_ask(seen(u64::MAX)).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                trail(&records),
                [marked(
                    (
                        "deny",
                        "role user: no rule for board.manage",
                        "unauthorized"
                    ),
                    w.own_mark_board(),
                    None
                )]
            );
            assert_eq!(w.mark_of(w.me), 0);
            assert_eq!(w.board_blobs.attempts(), attempts);
        }

        #[tokio::test]
        async fn a_new_listing_lists_only_posts_above_the_mark() {
            let w = seen_world("seen-new-list", "user", SEEN_ROLES);
            w.seen_posts("hobi", 5);
            assert!(is_seen(&w.seen_ask(seen(3)).await.0));
            let (answer, records) = w.seen_list(None, true).await;
            let l = listing_of(answer);
            assert_eq!(seqs(&l), [4, 5]);
            assert_eq!(l.older, None);
            let got: Vec<_> = records
                .iter()
                .map(|r| {
                    (
                        r.action.as_str(),
                        r.subject.board_op.as_deref(),
                        r.outcome.result.as_str(),
                        r.outcome.reason.as_str(),
                        r.object.clone(),
                        r.board.clone(),
                    )
                })
                .collect();
            assert_eq!(
                got,
                [(
                    "board.read",
                    Some("list"),
                    "permit",
                    "done",
                    w.own_mark_board(),
                    Some(BoardAudit {
                        first_seq: Some(4),
                        last_seq: Some(5),
                        returned: Some(2),
                        withheld: Some(0),
                        ..BoardAudit::default()
                    })
                )]
            );
            assert_eq!(
                seqs(&listing_of(w.seen_list(None, false).await.0)),
                [1, 2, 3, 4, 5]
            );
        }

        #[tokio::test]
        async fn a_new_listing_pages_down_to_the_mark() {
            let w = seen_world("seen-new-pages", "user", SEEN_ROLES);
            w.seen_posts("hobi", 40);
            assert!(is_seen(&w.seen_ask(seen(5)).await.0));
            let top = listing_of(w.seen_list(None, true).await.0);
            assert_eq!(seqs(&top), (9..=40).collect::<Vec<_>>());
            assert_eq!(top.older, Some(9));
            let rest = listing_of(w.seen_list(Some(9), true).await.0);
            assert_eq!(seqs(&rest), [6, 7, 8]);
            assert_eq!(rest.older, None);
            for before in [6, 5, 1] {
                let none = listing_of(w.seen_list(Some(before), true).await.0);
                assert!(none.entries.is_empty(), "{before}");
                assert_eq!(none.older, None);
            }
        }

        #[tokio::test]
        async fn a_new_listing_writes_nothing_and_moves_no_mark() {
            let w = seen_world("seen-new-writes-nothing", "user", SEEN_ROLES);
            let h = w.at_work("hobi");
            w.seen_posts("suga", 5);
            assert!(is_seen(&w.seen_ask(seen(2)).await.0));
            let hobi = maknae_config::AgentId::parse("hobi").unwrap();
            page_of(w.board("hobi", read(None), h).await.0);
            let sent = w.agents.board.sent_to(w.key(), &hobi);
            assert!(!sent.is_empty());
            let cursor = w.cursor("hobi");
            let attempts = w.board_blobs.attempts();
            for (before, new) in [(None, true), (Some(5), true), (Some(4), false)] {
                let (answer, records) = w.seen_list(before, new).await;
                listing_of(answer);
                let actions: Vec<_> = records
                    .iter()
                    .map(|r| (r.action.as_str(), r.subject.board_op.as_deref()))
                    .collect();
                assert_eq!(actions, [("board.read", Some("list"))], "{before:?} {new}");
            }
            assert_eq!(w.board_blobs.attempts(), attempts, "nothing is written");
            assert_eq!(w.mark_of(w.me), 2);
            assert_eq!(w.cursor("hobi"), cursor);
            assert_eq!(w.agents.board.sent_to(w.key(), &hobi), sent);
        }

        #[tokio::test]
        async fn a_new_listing_reaches_only_the_callers_own_board() {
            let w = seen_world("seen-new-own-board", "user", SEEN_ROLES);
            for i in 1..=3 {
                w.stored_on(
                    BoardKey(OTHER),
                    "hobi",
                    note(&format!("sentinel-715-other-{i}")),
                    PostLabels::default(),
                );
            }
            w.seen_posts("hobi", 3);
            assert!(is_seen(&w.seen_ask(seen(2)).await.0));
            let listing = Verb::BoardList {
                before: None,
                new: true,
            };
            let records = Records::new(0);
            let raw = w.raw_body(widened(listing, "BoardList"), &records).await;
            let l = listing_of(answer_of(&raw).await);
            let bodies: Vec<String> = l
                .entries
                .iter()
                .map(|e| e.post.draft.body.expose().to_string())
                .collect();
            assert_eq!(bodies, ["sentinel-715-3"]);
            assert_eq!(board_records(&records)[0].object, w.own_mark_board());
        }

        /// Three posts; hobi has read them unacknowledged, jin has acknowledged the first and
        /// holds the rest unacknowledged.
        async fn two_readers(w: &World) -> (TaskId, TaskId) {
            let (h, j) = (w.at_work("hobi"), w.at_work("jin"));
            let posts = w.seen_posts("suga", 3);
            assert_eq!(
                bodies(&page_of(w.board("jin", read(None), j).await.0)),
                ["sentinel-715-1", "sentinel-715-2", "sentinel-715-3"]
            );
            page_of(w.board("jin", read(Some(posts[0])), j).await.0);
            page_of(w.board("hobi", read(None), h).await.0);
            (h, j)
        }

        type Reading = Vec<(u64, std::collections::BTreeSet<u64>)>;

        fn reading(w: &World) -> Reading {
            ["hobi", "jin"]
                .iter()
                .map(|a| {
                    let agent = maknae_config::AgentId::parse(a).unwrap();
                    (w.cursor(a), w.agents.board.sent_to(w.key(), &agent))
                })
                .collect()
        }

        async fn next_reads(w: &World, (h, j): (TaskId, TaskId)) -> Vec<Vec<String>> {
            vec![
                bodies(&page_of(w.board("hobi", read(None), h).await.0)),
                bodies(&page_of(w.board("jin", read(None), j).await.0)),
            ]
        }

        #[tokio::test]
        async fn seen_leaves_every_agents_read_unchanged() {
            let w = seen_world("seen-agents-unchanged", "user", SEEN_ROLES);
            let tasks = two_readers(&w).await;
            let before = reading(&w);
            assert!(
                before.iter().all(|(_, sent)| !sent.is_empty()),
                "{before:?}"
            );
            assert!(before[1].0 > 0, "jin holds an acknowledged cursor");
            for through in [u64::MAX, 2] {
                assert!(is_seen(&w.seen_ask(seen(through)).await.0));
                assert_eq!(reading(&w), before, "{through}");
            }
            assert_eq!(w.mark_of(w.me), 3);

            let twin = seen_world("seen-agents-unchanged-twin", "user", SEEN_ROLES);
            let twin_tasks = two_readers(&twin).await;
            assert_eq!(reading(&twin), before);
            assert_eq!(
                next_reads(&w, tasks).await,
                next_reads(&twin, twin_tasks).await
            );
        }
    }

    mod list {
        use super::*;
        use maknae_audit_append::BoardAudit;
        use maknae_proto::{BoardHold, BoardListing};

        const LISTED: &str = "done";
        const LISTED_OLDER: &str = "done; older posts remain";

        fn list_world(tag: &str, role: &str) -> World {
            world_of(
                tag,
                role,
                BOARD_ROLES,
                &[
                    ("hobi", HOBI_UID, PLAIN),
                    ("suga", SUGA_UID, PLAIN),
                    ("jin", JIN_UID, PLAIN),
                ],
            )
        }

        fn enrolled() -> FixedEnrollment {
            only(&[("hobi", HOBI_UID), ("suga", SUGA_UID), ("jin", JIN_UID)])
        }

        impl World {
            async fn list(&self, before: Option<u64>) -> (RespResult, Vec<AuditRecord>) {
                let pdp = Arc::clone(&self.pdp);
                self.list_as(&pdp, before).await
            }

            fn own(&self) -> Option<String> {
                Some(format!("board:users/{}", self.me))
            }

            /// Holds `author`'s posts on this board for their author, written.
            fn hold_for(&self, author: u32) {
                let board = &self.agents.board;
                board.mark(&maknae_kernel::Containing(
                    enrolled(),
                    [author].into_iter().collect(),
                ));
                let due = board.due(100);
                assert!(!due.is_empty());
                assert_eq!(board.perform(&due, &*self.agents.view), due.len());
                board.mark(&*self.agents.view);
            }
        }

        fn listing_of(r: RespResult) -> BoardListing {
            match r {
                RespResult::Ok(Payload::BoardListing(l)) => l,
                other => panic!("not a listing: {other:?}"),
            }
        }

        fn seqs(l: &BoardListing) -> Vec<u64> {
            l.entries.iter().map(|e| e.seq).collect()
        }

        type Said = (
            String,
            Option<String>,
            String,
            String,
            String,
            Option<String>,
            Option<BoardAudit>,
        );

        fn trail(records: &[AuditRecord]) -> Vec<Said> {
            records
                .iter()
                .map(|r| {
                    (
                        r.action.clone(),
                        r.subject.board_op.clone(),
                        r.outcome.result.clone(),
                        r.outcome.reason.clone(),
                        r.outcome.posture.clone(),
                        r.object.clone(),
                        r.board.clone(),
                    )
                })
                .collect()
        }

        fn rec(
            (result, reason, posture): (&str, &str, &str),
            object: Option<String>,
            board: Option<BoardAudit>,
        ) -> Said {
            (
                "board.read".into(),
                Some("list".into()),
                result.into(),
                reason.into(),
                posture.into(),
                object,
                board,
            )
        }

        fn counted(seqs: Option<(u64, u64)>, returned: u32, withheld: u32) -> Option<BoardAudit> {
            Some(BoardAudit {
                first_seq: seqs.map(|s| s.0),
                last_seq: seqs.map(|s| s.1),
                returned: Some(returned),
                withheld: Some(withheld),
                ..BoardAudit::default()
            })
        }

        fn done(reason: &str) -> (&str, &str, &str) {
            ("permit", reason, "authorized")
        }

        #[tokio::test]
        async fn a_person_lists_their_own_board_latest_first_held_posts_marked() {
            let w = list_world("list-own", "user");
            let hobi = w.stored("hobi", "sentinel-714-hobi", PostLabels::default());
            let jin = w.stored("jin", "sentinel-714-jin", PostLabels::default());
            w.hold_for(HOBI_UID);
            let (answer, records) = w.list(None).await;
            let l = listing_of(answer);
            assert_eq!(seqs(&l), [1, 2]);
            assert_eq!(l.older, None);
            let shown: Vec<(PostId, String, Vec<BoardHold>)> = l
                .entries
                .iter()
                .map(|e| {
                    (
                        e.post.id,
                        e.post.draft.body.expose().to_string(),
                        e.held.clone(),
                    )
                })
                .collect();
            assert_eq!(
                shown,
                [
                    (hobi, "sentinel-714-hobi".into(), vec![BoardHold::Author]),
                    (jin, "sentinel-714-jin".into(), vec![]),
                ]
            );
            assert_eq!(
                trail(&records),
                [rec(done(LISTED), w.own(), counted(Some((1, 2)), 2, 0))]
            );
        }

        #[tokio::test]
        async fn a_listing_pages_back_with_before_and_says_older() {
            let w = list_world("list-pages", "user");
            for i in 1..=40 {
                let author = if i % 2 == 0 { "hobi" } else { "jin" };
                w.stored(author, &format!("sentinel-714-{i}"), PostLabels::default());
            }
            let (answer, records) = w.list(None).await;
            let top = listing_of(answer);
            assert_eq!(seqs(&top), (9..=40).collect::<Vec<_>>());
            assert_eq!(top.older, Some(9));
            assert_eq!(
                trail(&records),
                [rec(
                    done(LISTED_OLDER),
                    w.own(),
                    counted(Some((9, 40)), 32, 0)
                )]
            );
            let (answer, records) = w.list(Some(9)).await;
            let below = listing_of(answer);
            assert_eq!(seqs(&below), (1..=8).collect::<Vec<_>>());
            assert_eq!(below.older, None);
            assert_eq!(
                trail(&records),
                [rec(done(LISTED), w.own(), counted(Some((1, 8)), 8, 0))]
            );
            let (answer, records) = w.list(Some(1)).await;
            let none = listing_of(answer);
            assert!(none.entries.is_empty());
            assert_eq!(none.older, None);
            assert_eq!(
                trail(&records),
                [rec(done(LISTED), w.own(), counted(None, 0, 0))]
            );
        }

        #[tokio::test]
        async fn a_page_of_maximum_posts_is_cut_by_the_byte_budget() {
            let w = list_world("list-budget", "user");
            assert_eq!(
                w.cfg.prompt_max_bytes,
                maknae_config::PROMPT_MAX_BYTES_FLOOR
            );
            let big = "b".repeat(maknae_proto::BOARD_POST_MAX_BYTES);
            for _ in 0..3 {
                w.stored("hobi", &big, PostLabels::default());
            }
            let mut before = None;
            let mut pages = Vec::new();
            loop {
                let (answer, records) = w.list(before).await;
                let l = listing_of(answer);
                assert!(!l.entries.is_empty() && l.entries.len() < 32);
                let reason = if l.older.is_some() {
                    LISTED_OLDER
                } else {
                    LISTED
                };
                assert_eq!(said(&records), one("permit", reason, "authorized"));
                pages.push(seqs(&l));
                match l.older {
                    Some(lowest) => {
                        assert_eq!(Some(lowest), l.entries.first().map(|e| e.seq));
                        before = Some(lowest);
                    }
                    None => break,
                }
            }
            assert_eq!(pages, [vec![3], vec![2], vec![1]]);
        }

        #[tokio::test]
        async fn a_listing_writes_nothing_and_moves_no_cursor() {
            let mut w = list_world("list-writes-nothing", "user");
            w.switch(true, &["hobi"]);
            w.enable(w.me, true);
            let h = w.at_work("hobi");
            let first = w.stored("jin", "sentinel-714-a", PostLabels::default());
            w.stored("jin", "sentinel-714-b", PostLabels::default());
            assert_eq!(
                page_of(w.board("hobi", read(None), h).await.0).posts.len(),
                2
            );
            page_of(w.board("hobi", read(Some(first)), h).await.0);
            w.stored("suga", "sentinel-714-c", PostLabels::default());
            assert_eq!(
                page_of(w.board("hobi", read(None), h).await.0).posts.len(),
                2
            );
            let hobi = maknae_config::AgentId::parse("hobi").unwrap();
            let snapshot = |w: &World| {
                (
                    w.board_blobs.records(),
                    w.board_blobs.attempts(),
                    w.cursor("hobi"),
                    w.agents.board.sent_to(w.key(), &hobi),
                )
            };
            let before = snapshot(&w);
            assert!(before.0.contains_key(&format!("cursor.{}.hobi", w.me)));
            assert_eq!(before.0.len(), 5);
            assert_eq!(before.2, 1);
            assert_eq!(before.3, [2, 3].into());
            let (one_answer, _) = w.list(None).await;
            let (two_answer, _) = w.list(None).await;
            assert_eq!(snapshot(&w), before);
            assert_eq!(listing_of(one_answer), listing_of(two_answer));
        }

        #[tokio::test]
        async fn a_listing_is_served_while_every_switch_is_off() {
            let mut w = list_world("list-switches-off", "user");
            w.switch(false, &[]);
            w.enable(w.me, false);
            w.stored("hobi", "sentinel-714-off", PostLabels::default());
            let (answer, records) = w.list(None).await;
            assert_eq!(seqs(&listing_of(answer)), [1]);
            assert_eq!(
                trail(&records),
                [rec(done(LISTED), w.own(), counted(Some((1, 1)), 1, 0))]
            );
        }

        fn denier(w: &World) -> Arc<common::DeniesLabelTo<Pdp>> {
            Arc::new(common::DeniesLabelTo {
                inner: Arc::clone(&w.pdp),
                label: LABEL,
                uid: w.me,
            })
        }

        #[tokio::test]
        async fn a_post_an_operand_withholds_from_the_person_is_absent_and_unmarked() {
            let w = list_world("list-withheld", "user");
            w.stored("hobi", "sentinel-714-first", PostLabels::default());
            for i in 2..=32 {
                w.stored("hobi", &format!("sentinel-714-held-{i}"), labelled());
            }
            for i in 33..=35 {
                w.stored("jin", &format!("sentinel-714-{i}"), PostLabels::default());
            }
            let pdp = denier(&w);
            let (answer, records) = w.list_as(&pdp, None).await;
            let top = listing_of(answer);
            assert_eq!(seqs(&top), [33, 34, 35]);
            assert_eq!(top.older, Some(33));
            assert!(top.entries.iter().all(|e| e.held.is_empty()));
            assert_eq!(
                trail(&records),
                [rec(
                    done(LISTED_OLDER),
                    w.own(),
                    counted(Some((33, 35)), 3, 29)
                )]
            );
            let (answer, records) = w.list_as(&pdp, Some(33)).await;
            let below = listing_of(answer);
            assert_eq!(seqs(&below), [1]);
            assert_eq!(below.older, None);
            assert_eq!(
                trail(&records),
                [rec(done(LISTED), w.own(), counted(Some((1, 1)), 1, 31))]
            );
            let (answer, _) = w.list(None).await;
            assert_eq!(listing_of(answer).entries.len(), 32);
        }

        #[tokio::test]
        async fn a_reply_to_a_withheld_post_carries_no_link() {
            let w = list_world("list-reply-link", "user");
            let hidden = w.stored("hobi", "sentinel-714-hidden", labelled());
            let shown = w.stored("hobi", "sentinel-714-shown", PostLabels::default());
            for i in 0..32 {
                w.stored(
                    "jin",
                    &format!("sentinel-714-fill-{i}"),
                    PostLabels::default(),
                );
            }
            let key = w.key();
            w.stored_on(
                key,
                "suga",
                reply("sentinel-714-to-hidden", hidden),
                PostLabels::default(),
            );
            w.stored_on(
                key,
                "suga",
                reply("sentinel-714-to-shown", shown),
                PostLabels::default(),
            );
            let (answer, records) = w.list_as(&denier(&w), None).await;
            let l = listing_of(answer);
            assert_eq!(seqs(&l), (5..=36).collect::<Vec<_>>());
            let replies: Vec<Option<PostId>> = l.entries[30..]
                .iter()
                .map(|e| e.post.draft.in_reply_to)
                .collect();
            assert_eq!(replies, [None, Some(shown)]);
            assert_eq!(
                trail(&records),
                [rec(
                    done(LISTED_OLDER),
                    w.own(),
                    counted(Some((5, 36)), 32, 0)
                )]
            );
            let (answer, _) = w.list(None).await;
            let plain = listing_of(answer);
            assert_eq!(plain.entries[30].post.draft.in_reply_to, Some(hidden));
        }

        #[tokio::test]
        async fn an_undecided_post_is_omitted_and_the_listing_answers() {
            let w = list_world("list-undecided", "user");
            w.stored("hobi", "sentinel-714-a", PostLabels::default());
            w.stored("hobi", "sentinel-714-undecided", labelled());
            w.stored("hobi", "sentinel-714-c", PostLabels::default());
            let pdp = Arc::new(common::PermitsWithObligation {
                inner: Arc::clone(&w.pdp),
                label: LABEL,
            });
            let (answer, records) = w.list_as(&pdp, None).await;
            assert_eq!(seqs(&listing_of(answer)), [1, 3]);
            assert_eq!(
                trail(&records),
                [rec(done(LISTED), w.own(), counted(Some((1, 3)), 2, 1))]
            );
        }

        #[tokio::test]
        async fn a_listing_reaches_only_the_callers_own_board() {
            use ciborium::Value;
            let w = list_world("list-own-board", "user");
            w.stored_on(
                BoardKey(OTHER),
                "hobi",
                note("sentinel-714-other"),
                PostLabels::default(),
            );
            w.stored("hobi", "sentinel-714-mine", PostLabels::default());
            let bodies = |l: &BoardListing| -> Vec<String> {
                l.entries
                    .iter()
                    .map(|e| e.post.draft.body.expose().to_string())
                    .collect()
            };
            let (answer, records) = w.list(None).await;
            let mine = listing_of(answer);
            assert_eq!(bodies(&mine), ["sentinel-714-mine"]);
            assert_eq!(records[0].object, w.own());

            let mut request: Value = ciborium::from_reader(
                request_body(
                    Verb::BoardList {
                        before: None,
                        new: false,
                    },
                    None,
                )
                .as_slice(),
            )
            .unwrap();
            fn widen(v: &mut Value) -> bool {
                match v {
                    Value::Map(entries) => entries.iter_mut().any(|(k, val)| {
                        if *k == Value::Text("BoardList".into()) {
                            if let Value::Map(fields) = val {
                                fields.push((
                                    Value::Text("board".into()),
                                    Value::Integer(OTHER.into()),
                                ));
                            }
                            true
                        } else {
                            widen(val)
                        }
                    }),
                    _ => false,
                }
            }
            assert!(widen(&mut request));
            let mut body = Vec::new();
            ciborium::into_writer(&request, &mut body).unwrap();
            let records = Records::new(0);
            let raw = w.raw_body(body, &records).await;
            assert_eq!(listing_of(answer_of(&raw).await), mine);
            assert_eq!(board_records(&records)[0].object, w.own());
        }

        #[tokio::test]
        async fn a_contained_person_is_refused_their_listing() {
            let w = list_world("list-contained", "adversary");
            w.stored("hobi", "sentinel-714-contained", PostLabels::default());
            let attempts = w.board_blobs.attempts();
            let (answer, records) = w.list(None).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                trail(&records),
                [rec(
                    ("deny", "subject contained: role=adversary", "unauthorized"),
                    w.own(),
                    None
                )]
            );
            assert_eq!(w.board_blobs.attempts(), attempts);
        }

        #[tokio::test]
        async fn a_listing_whose_permit_carries_an_unhonourable_obligation_is_refused() {
            let w = list_world("list-unhonourable", "user");
            w.stored("hobi", "sentinel-714-unhonourable", PostLabels::default());
            let pdp = Arc::new(common::ObligesAction {
                inner: Arc::clone(&w.pdp),
                action: "board.read",
                id: "sentinel-714-ob",
            });
            let (answer, records) = w.list_as(&pdp, None).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                trail(&records),
                [rec(
                    (
                        "deny",
                        "unhonorable obligation: sentinel-714-ob",
                        "unauthorized"
                    ),
                    w.own(),
                    None
                )]
            );
        }

        #[tokio::test]
        async fn a_role_without_board_read_is_refused_its_listing() {
            let w = world_of(
                "list-ungranted",
                "user",
                "roles:\n  user:\n    allow: [\"session.task\"]\n",
                &[("hobi", HOBI_UID, PLAIN)],
            );
            w.stored("hobi", "sentinel-714-ungranted", PostLabels::default());
            let (answer, records) = w.list(None).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                trail(&records),
                [rec(
                    ("deny", "role user: no rule for board.read", "unauthorized"),
                    w.own(),
                    None
                )]
            );
        }

        #[tokio::test]
        async fn a_listing_on_the_agent_channel_is_refused_before_any_decision() {
            let mut w = list_world("list-agent", "user");
            w.switch(true, &["hobi"]);
            w.enable(w.me, true);
            let h = w.at_work("hobi");
            w.stored("jin", "sentinel-714-agent", PostLabels::default());
            let listing = Verb::BoardList {
                before: None,
                new: false,
            };
            let (answer, records) = w.board("hobi", listing, h).await;
            assert!(unauthorized(&answer), "{answer:?}");
            assert_eq!(
                trail(&records),
                [rec(
                    (
                        "deny",
                        "board: not served on the agent channel",
                        "unavailable"
                    ),
                    None,
                    None
                )]
            );
            assert_eq!(records[0].subject.role, None);
            assert!(records[0].rule.is_none());
        }

        #[tokio::test]
        async fn a_held_post_past_retention_is_listed_and_an_unheld_one_is_not() {
            let w = list_world("list-retention", "user");
            let aged_held = w.stored("hobi", "sentinel-714-aged-held", PostLabels::default());
            w.stored("jin", "sentinel-714-aged", PostLabels::default());
            w.clock.set(T0 + 1);
            for i in 0..32 {
                w.stored(
                    "jin",
                    &format!("sentinel-714-kept-{i}"),
                    PostLabels::default(),
                );
            }
            let key = w.key();
            w.stored_on(
                key,
                "suga",
                reply("sentinel-714-to-aged-held", aged_held),
                PostLabels::default(),
            );
            w.hold_for(HOBI_UID);
            w.clock.set(T0 + 7 * 24 * 60 * 60);
            let (answer, records) = w.list(None).await;
            let top = listing_of(answer);
            assert_eq!(seqs(&top), (4..=35).collect::<Vec<_>>());
            assert_eq!(top.entries[31].post.draft.in_reply_to, Some(aged_held));
            assert_eq!(top.older, Some(4));
            assert_eq!(
                trail(&records),
                [rec(
                    done(LISTED_OLDER),
                    w.own(),
                    counted(Some((4, 35)), 32, 0)
                )]
            );
            let (answer, records) = w.list(Some(4)).await;
            let below = listing_of(answer);
            let shown: Vec<(u64, Vec<BoardHold>)> = below
                .entries
                .iter()
                .map(|e| (e.seq, e.held.clone()))
                .collect();
            assert_eq!(shown, [(1, vec![BoardHold::Author]), (3, vec![])]);
            assert_eq!(below.older, None);
            assert_eq!(
                trail(&records),
                [rec(done(LISTED), w.own(), counted(Some((1, 3)), 2, 0))]
            );
        }

        mod unseen {
            use super::*;
            use maknae_kernel::Report;
            use maknae_proto::{BoardOp, BoardUnseen};
            use std::time::Instant;

            const UNSEEN_ROLES: &str = "roles:\n  user:\n    allow: [\"session.task\", \"board.post\", \"board.read\", \"board.manage\"]\n";
            const RETAIN: i64 = 7 * 24 * 60 * 60;

            fn unseen_world(tag: &str, roles: &str) -> World {
                let mut w = world_of(
                    tag,
                    "user",
                    roles,
                    &[
                        ("hobi", HOBI_UID, PLAIN),
                        ("suga", SUGA_UID, PLAIN),
                        ("jin", JIN_UID, PLAIN),
                    ],
                );
                w.switch(true, &["hobi", "suga", "jin"]);
                w.report_to(w.me, Report::Summary);
                w
            }

            impl World {
                fn report_to(&self, uid: u32, report: Report) {
                    BoardSeam::set_settings(
                        &*self.agents.board,
                        BoardKey(uid),
                        Settings {
                            enabled: true,
                            report,
                        },
                    )
                    .unwrap();
                }

                fn plain(&self, author: &str, n: u64) {
                    for i in 1..=n {
                        self.stored(
                            author,
                            &format!("sentinel-715-{author}-{i}"),
                            PostLabels::default(),
                        );
                    }
                }

                fn status(&self) -> Verb {
                    Verb::TaskStatus {
                        task: r(&self.mine("hobi")),
                    }
                }

                /// A person's request `verb`, decided by `authorizer`, and the whole reply.
                async fn counted_as<P>(&self, authorizer: &Arc<P>, verb: Verb) -> Response
                where
                    P: maknae_security::Authorizer
                        + maknae_kernel::SensitiveNow
                        + maknae_kernel::CatalogNow
                        + Send
                        + Sync
                        + 'static,
                {
                    let raw = {
                        let _shared = STORE.read().await;
                        let (session, gate) = self.person_session();
                        self.serve_as(
                            Arc::clone(authorizer),
                            session,
                            gate,
                            request_body(verb, None),
                            &Records::new(0),
                            None,
                            self.wiring(),
                        )
                        .await
                    };
                    let mut cursor = &raw[..];
                    let frame = common::read_answer(&mut cursor, 1 << 20)
                        .await
                        .expect("one frame");
                    maknae_proto::decode_response(&frame).unwrap()
                }

                async fn counted(&self, verb: Verb) -> Response {
                    self.response_with(verb, &Records::new(0)).await
                }
            }

            /// The count on a permitted reply.
            fn unseen_of(resp: &Response) -> Option<BoardUnseen> {
                assert!(matches!(resp.result, RespResult::Ok(_)), "{resp:?}");
                resp.board_unseen
            }

            fn slow(w: &World) -> Arc<common::SlowOn<Pdp>> {
                Arc::new(common::SlowOn {
                    inner: Arc::clone(&w.pdp),
                    label: LABEL,
                    delay: Duration::from_millis(2500),
                })
            }

            fn has_field(raw: &[u8]) -> bool {
                raw.windows(b"board_unseen".len())
                    .any(|w| w == b"board_unseen")
            }

            #[tokio::test]
            async fn a_task_reply_carries_the_count_of_posts_above_the_mark() {
                let w = unseen_world("unseen-carried", UNSEEN_ROLES);
                w.plain("hobi", 3);
                let status = w.counted(w.status()).await;
                assert!(matches!(
                    status.result,
                    RespResult::Ok(Payload::TaskState(_))
                ));
                assert_eq!(unseen_of(&status), Some(BoardUnseen::Exact(3)));
                let submitted = w.counted(submit("hobi", "sentinel-715-ask")).await;
                assert!(matches!(
                    submitted.result,
                    RespResult::Ok(Payload::TaskAccepted(_))
                ));
                assert_eq!(unseen_of(&submitted), Some(BoardUnseen::Exact(3)));
            }

            #[tokio::test]
            async fn report_off_carries_no_count() {
                let w = unseen_world("unseen-off", UNSEEN_ROLES);
                w.plain("hobi", 3);
                w.report_to(w.me, Report::Off);
                let raw = w.raw(w.status(), &Records::new(0)).await;
                assert!(!has_field(&raw));
                assert_eq!(unseen_of(&w.counted(w.status()).await), None);
                w.report_to(w.me, Report::Every);
                let raw = w.raw(w.status(), &Records::new(0)).await;
                assert!(has_field(&raw));
            }

            #[tokio::test]
            async fn over_is_sent_whenever_more_remain_whatever_was_released() {
                let w = unseen_world("unseen-over", UNSEEN_ROLES);
                w.plain("hobi", 40);
                assert_eq!(
                    unseen_of(&w.counted(w.status()).await),
                    Some(BoardUnseen::Over)
                );
                let w = unseen_world("unseen-over-withheld", UNSEEN_ROLES);
                w.plain("hobi", 8);
                for i in 9..=40 {
                    w.stored("jin", &format!("sentinel-715-held-{i}"), labelled());
                }
                let status = w.status();
                assert_eq!(
                    unseen_of(&w.counted_as(&denier(&w), status).await),
                    Some(BoardUnseen::Over)
                );
            }

            #[tokio::test]
            async fn seen_makes_the_next_count_zero() {
                let w = unseen_world("unseen-seen", UNSEEN_ROLES);
                w.plain("hobi", 3);
                let seen = Verb::BoardManage {
                    op: BoardOp::Seen { through: u64::MAX },
                };
                assert!(matches!(
                    w.ask(seen).await,
                    RespResult::Ok(Payload::BoardSeen)
                ));
                assert_eq!(
                    unseen_of(&w.counted(w.status()).await),
                    Some(BoardUnseen::Exact(0))
                );
                w.plain("suga", 2);
                assert_eq!(
                    unseen_of(&w.counted(w.status()).await),
                    Some(BoardUnseen::Exact(2))
                );
            }

            #[tokio::test]
            async fn the_count_omits_a_post_an_operand_withholds_from_the_person() {
                let w = unseen_world("unseen-withheld", UNSEEN_ROLES);
                w.plain("hobi", 3);
                for i in 1..=2 {
                    w.stored("jin", &format!("sentinel-715-labelled-{i}"), labelled());
                }
                assert_eq!(
                    unseen_of(&w.counted(w.status()).await),
                    Some(BoardUnseen::Exact(5))
                );
                let status = w.status();
                assert_eq!(
                    unseen_of(&w.counted_as(&denier(&w), status).await),
                    Some(BoardUnseen::Exact(3))
                );
            }

            #[tokio::test]
            async fn held_and_expired_posts_count_as_the_listing_lists_them() {
                let w = unseen_world("unseen-retention", UNSEEN_ROLES);
                w.stored("hobi", "sentinel-715-aged-held", PostLabels::default());
                w.stored("jin", "sentinel-715-aged", PostLabels::default());
                w.clock.set(T0 + 1);
                w.plain("jin", 2);
                w.hold_for(HOBI_UID);
                assert_eq!(
                    unseen_of(&w.counted(w.status()).await),
                    Some(BoardUnseen::Exact(4))
                );
                w.clock.set(T0 + RETAIN);
                assert_eq!(
                    unseen_of(&w.counted(w.status()).await),
                    Some(BoardUnseen::Exact(3))
                );
                let (answer, _) = w
                    .listing_as(
                        &Arc::clone(&w.pdp),
                        Verb::BoardList {
                            before: None,
                            new: true,
                        },
                    )
                    .await;
                assert_eq!(listing_of(answer).entries.len(), 3);
            }

            #[tokio::test]
            async fn a_role_without_board_read_gets_no_count() {
                let roles = "roles:\n  user:\n    allow: [\"session.task\"]\n";
                let w = unseen_world("unseen-no-read", roles);
                w.plain("hobi", 3);
                let records = Records::new(0);
                let resp = w.response_with(w.status(), &records).await;
                assert_eq!(unseen_of(&resp), None);
                assert!(board_records(&records).is_empty());
                assert!(records
                    .snapshot()
                    .iter()
                    .all(|r| r.outcome.result == "permit"));
            }

            #[tokio::test]
            async fn the_count_drops_a_post_that_leaves_before_the_reply() {
                let w = unseen_world("unseen-leaves", UNSEEN_ROLES);
                w.stored("hobi", "sentinel-715-leaves", PostLabels::default());
                w.clock.set(T0 + 1);
                w.plain("jin", 2);
                let pdp = Arc::new(common::AdvancesClockDuringBatch {
                    inner: Arc::clone(&w.pdp),
                    clock: Arc::clone(&w.clock),
                    at: T0 + RETAIN,
                    armed: std::sync::atomic::AtomicBool::new(true),
                });
                let status = w.status();
                assert_eq!(
                    unseen_of(&w.counted_as(&pdp, status).await),
                    Some(BoardUnseen::Exact(2))
                );
                assert!(!pdp.armed.load(std::sync::atomic::Ordering::SeqCst));
            }

            #[tokio::test]
            async fn a_count_whose_batch_times_out_is_omitted_and_the_task_answers() {
                let w = unseen_world("unseen-timeout", UNSEEN_ROLES);
                w.plain("hobi", 2);
                w.stored("jin", "sentinel-715-slow", labelled());
                let status = w.status();
                let resp = w.counted_as(&slow(&w), status).await;
                assert!(matches!(resp.result, RespResult::Ok(Payload::TaskState(_))));
                assert_eq!(resp.board_unseen, None);
            }

            #[tokio::test]
            async fn a_refused_task_request_computes_no_count() {
                let w = unseen_world("unseen-refused", UNSEEN_ROLES);
                w.stored("jin", "sentinel-715-slow", labelled());
                let theirs = Verb::TaskStatus {
                    task: r(&w.theirs("hobi")),
                };
                let started = Instant::now();
                let resp = w.counted_as(&slow(&w), theirs).await;
                assert!(matches!(resp.result, RespResult::Err(_)), "{resp:?}");
                assert_eq!(resp.board_unseen, None);
                assert!(
                    started.elapsed() < Duration::from_secs(1),
                    "{:?}",
                    started.elapsed()
                );
            }

            #[tokio::test]
            async fn a_slow_post_trips_only_the_counts_breaker() {
                let w = unseen_world("unseen-breaker", UNSEEN_ROLES);
                w.plain("hobi", 2);
                w.stored("jin", "sentinel-715-slow", labelled());
                let slow = slow(&w);
                for _ in 0..3 {
                    let resp = w.counted_as(&slow, w.status()).await;
                    assert!(matches!(resp.result, RespResult::Ok(Payload::TaskState(_))));
                    assert_eq!(resp.board_unseen, None);
                }
                let started = Instant::now();
                let resp = w.counted_as(&slow, w.status()).await;
                let waited = started.elapsed();
                assert!(matches!(resp.result, RespResult::Ok(Payload::TaskState(_))));
                assert_eq!(resp.board_unseen, None);
                assert!(waited < Duration::from_secs(1), "{waited:?}");
                let settings = Verb::BoardManage {
                    op: BoardOp::Settings { set: None },
                };
                let resp = w.counted_as(&slow, settings).await;
                assert!(
                    matches!(resp.result, RespResult::Ok(Payload::BoardSettings(_))),
                    "{resp:?}"
                );
            }

            #[tokio::test]
            async fn the_count_is_of_the_callers_own_board_only() {
                let w = unseen_world("unseen-own", UNSEEN_ROLES);
                w.report_to(OTHER, Report::Every);
                for i in 1..=5 {
                    w.stored_on(
                        BoardKey(OTHER),
                        "hobi",
                        note(&format!("sentinel-715-other-{i}")),
                        PostLabels::default(),
                    );
                }
                assert_eq!(
                    unseen_of(&w.counted(w.status()).await),
                    Some(BoardUnseen::Exact(0))
                );
            }

            #[tokio::test]
            async fn an_agent_channel_reply_carries_no_count() {
                let w = unseen_world("unseen-agent", UNSEEN_ROLES);
                w.report_to(w.me, Report::Every);
                w.plain("suga", 3);
                let resp = w.agent_response("hobi", CLAIM).await;
                assert!(matches!(resp.result, RespResult::Ok(_)), "{resp:?}");
                assert_eq!(resp.board_unseen, None);
                assert_eq!(
                    unseen_of(&w.counted(w.status()).await),
                    Some(BoardUnseen::Exact(3))
                );
            }

            #[tokio::test]
            async fn an_agents_counted_verb_carries_no_count() {
                const READS: &str =
                    "schema_version: 1\nactions:\n  allow: [\"session.task\", \"board.read\"]\n";
                let mut w = world_of(
                    "unseen-agent-status",
                    "user",
                    UNSEEN_ROLES,
                    &[
                        ("hobi", HOBI_UID, READS),
                        ("suga", SUGA_UID, TASKED_BY_HOBI),
                    ],
                );
                w.switch(true, &["hobi", "suga"]);
                w.report_to(w.me, Report::Every);
                w.report_to(HOBI_UID, Report::Every);
                let parent = w.submit("hobi", "sentinel-715-parent").await;
                assert_eq!(w.claimed("hobi").await, parent);
                let sub = match w
                    .agent("hobi", submit("suga", "sentinel-715-sub"), Some(parent))
                    .await
                {
                    RespResult::Ok(Payload::TaskAccepted(v)) => v.task.to_id(),
                    other => panic!("{other:?}"),
                };
                w.plain("suga", 3);
                for i in 1..=3 {
                    w.stored_on(
                        BoardKey(HOBI_UID),
                        "suga",
                        note(&format!("sentinel-715-hobi-{i}")),
                        PostLabels::default(),
                    );
                }
                let raw = w
                    .agent_raw(
                        "hobi",
                        Verb::TaskStatus { task: r(&sub) },
                        Some(parent),
                        &Records::new(0),
                    )
                    .await;
                let mut cursor = &raw[..];
                let frame = common::read_answer(&mut cursor, 1 << 20).await.unwrap();
                let resp = maknae_proto::decode_response(&frame).unwrap();
                assert!(
                    matches!(resp.result, RespResult::Ok(Payload::TaskState(_))),
                    "{resp:?}"
                );
                assert_eq!(resp.board_unseen, None);
                assert!(!has_field(&raw));
                assert_eq!(
                    unseen_of(&w.counted(w.status()).await),
                    Some(BoardUnseen::Exact(3))
                );
            }

            #[tokio::test]
            async fn a_list_or_collect_reply_carries_no_count() {
                let w = unseen_world("unseen-list", UNSEEN_ROLES);
                w.plain("hobi", 3);
                for verb in [
                    list("hobi", None),
                    collect("hobi", None),
                    Verb::AgentList { after: None },
                ] {
                    let resp = w.counted(verb.clone()).await;
                    assert!(
                        matches!(resp.result, RespResult::Ok(_)),
                        "{verb:?}: {resp:?}"
                    );
                    assert_eq!(resp.board_unseen, None, "{verb:?}");
                }
                assert_eq!(
                    unseen_of(&w.counted(w.status()).await),
                    Some(BoardUnseen::Exact(3))
                );
            }
        }
    }
}

mod control_plane {
    use super::*;
    use maknae_proto::desired::{AgentResource, TaskRun};
    use maknae_proto::{FrameClass, ProtoError};

    /// What a state reply names stopped, or its refusal.
    type Polled = Result<Vec<AgentResource>, ProtoError>;

    /// A tasker's stop of `id`, and the state it gives published.
    async fn stopped(w: &World, id: &TaskId) {
        match w.ask(Verb::TaskStop { task: r(id) }).await {
            RespResult::Ok(Payload::TaskAcknowledged(v)) => {
                assert_eq!(v.close, Some(TaskClose::Stopped));
            }
            other => panic!("{other:?}"),
        }
        published(w);
    }

    fn published(w: &World) {
        w.agents.desired.refresh(&w.agents.tasks, &*w.agents.view);
    }

    fn poll_body() -> Vec<u8> {
        maknae_proto::encode_control_request(&maknae_proto::ControlRequest {
            protocol_version: maknae_proto::PROTOCOL_VERSION,
            verb: maknae_proto::ControlVerb::StatePoll {
                epoch: 0,
                received: 0,
                applied: maknae_proto::desired::Applied::Nothing,
            },
        })
        .unwrap()
    }

    fn poll_frame() -> (FrameClass, Vec<u8>) {
        (FrameClass::Control, poll_body())
    }

    async fn reply_of(raw: &[u8]) -> Option<maknae_proto::StateResponse> {
        if raw.is_empty() {
            return None;
        }
        let caps = maknae_proto::FrameCaps {
            control: maknae_proto::control_state_cap(),
            attempt: 0,
            prompt: 0,
            launch_input: 0,
        };
        let mut cursor = raw;
        let (class, body) = maknae_proto::read_frame_zeroizing(&mut cursor, &caps)
            .await
            .expect("one control frame");
        assert_eq!(class, FrameClass::Control);
        assert!(cursor.is_empty(), "one frame only");
        match maknae_proto::decode_control_down(&body).expect("a control frame") {
            maknae_proto::ControlDown::State(reply) => Some(reply),
            maknae_proto::ControlDown::Ring => panic!("a ring, not a reply"),
            maknae_proto::ControlDown::CrlPart(_) => panic!("a list part, not a reply"),
        }
    }

    fn said(records: &Records) -> Vec<(String, String, String)> {
        records
            .snapshot()
            .into_iter()
            .filter(|r| r.event == "request")
            .map(|r| (r.action, r.outcome.result, r.outcome.reason))
            .collect()
    }

    fn one(action: &str, result: &str, reason: &str) -> Vec<(String, String, String)> {
        vec![(action.into(), result.into(), reason.into())]
    }

    fn unauthorized_reply() -> ProtoError {
        ProtoError {
            code: ProtoErrCode::Unauthorized,
            message: "not authorized".into(),
        }
    }

    struct Failing(maknae_kernel::AuthzError);

    impl maknae_kernel::SessionFacts for Failing {
        fn membership(
            &self,
            _admission: maknae_kernel::Admission,
            _uid: u32,
        ) -> Result<maknae_kernel::Membership, maknae_kernel::AuthzError> {
            Err(self.0.clone())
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

    #[derive(Clone, Copy)]
    enum Twist {
        Panics,
        Indeterminate,
        Notify,
        Admin,
    }

    struct OnControl {
        inner: Arc<maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>>,
        twist: Twist,
    }

    impl maknae_security::Authorizer for OnControl {
        fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
            self.decide_cited(req).verdict
        }
        fn decide_reporting_role(
            &self,
            req: &maknae_security::Request,
        ) -> (maknae_security::Verdict, Option<&'static str>) {
            let d = self.decide_cited(req);
            (d.verdict, d.role)
        }
        fn decide_cited(&self, req: &maknae_security::Request) -> maknae_security::Decided {
            if req.action.0 != maknae_security::ACTION_AGENT_CONTROL {
                return self.inner.decide_cited(req);
            }
            let verdict = match self.twist {
                Twist::Admin => {
                    return maknae_security::Decided {
                        verdict: maknae_security::Verdict::Deny {
                            reason: "agent hobi: an agent never holds admin".into(),
                        },
                        role: Some("admin"),
                        rule: None,
                    }
                }
                Twist::Panics => panic!("sentinel-746-operand-panics"),
                Twist::Indeterminate => maknae_security::Verdict::Indeterminate,
                Twist::Notify => maknae_security::Verdict::Permit {
                    obligations: vec![maknae_security::Obligation {
                        id: "notify".into(),
                        params: Default::default(),
                    }],
                },
            };
            maknae_security::Decided {
                verdict,
                role: Some("user"),
                rule: None,
            }
        }
        fn decide_cited_all(
            &self,
            reqs: &[maknae_security::Request],
        ) -> Vec<maknae_security::Decided> {
            reqs.iter().map(|r| self.decide_cited(r)).collect()
        }
    }

    impl maknae_kernel::CatalogNow for OnControl {
        fn catalog_now(
            &self,
            uid: u32,
            forges: &maknae_config::ForgeSet,
        ) -> Result<
            Arc<maknae_authz_basic::catalog::SubjectCatalog>,
            maknae_authz_basic::catalog::CatalogError,
        > {
            self.inner.catalog_now(uid, forges)
        }
        fn catalog_stamp(
            &self,
            uid: u32,
            forges: &maknae_config::ForgeSet,
        ) -> Option<maknae_proto::CatalogDigest> {
            self.inner.catalog_stamp(uid, forges)
        }
        fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
            self.inner.forge_credentials(agent_uid)
        }
    }

    impl maknae_kernel::SensitiveNow for OnControl {
        fn sensitive_now(&self) -> Arc<maknae_config::SensitiveList> {
            self.inner.sensitive_now()
        }
    }

    async fn mismatched_sender() -> maknae_vault::SenderVerdict {
        let (writer, reader) = tokio::net::UnixStream::pair().unwrap();
        let mut collector = maknae_plane::FdCollector::new(
            reader,
            1,
            Some(maknae_io::ExpectedSender {
                pid: 1,
                uid: u32::MAX,
            }),
        );
        let verdict = collector.sender_verdict();
        writer.writable().await.unwrap();
        writer.try_write(b"x").unwrap();
        let mut buf = [0u8; 1];
        let refused = tokio::io::AsyncReadExt::read(&mut collector, &mut buf).await;
        assert!(refused.is_err(), "{refused:?}");
        assert!(verdict.mismatched());
        verdict
    }

    impl World {
        fn control_session(
            &self,
            agent: &str,
        ) -> (maknae_kernel::SessionRecord, Arc<maknae_kernel::FactsGate>) {
            let (mut session, gate) = self.agent_session(agent);
            session.plane = maknae_kernel::ChannelPlane::Control;
            (session, gate)
        }

        #[allow(clippy::too_many_arguments)]
        async fn frame_as<P, E>(
            &self,
            authorizer: Arc<P>,
            session: maknae_kernel::SessionRecord,
            gate: Arc<maknae_kernel::FactsGate>,
            frame: Option<(FrameClass, Vec<u8>)>,
            records: &Arc<E>,
        ) -> Vec<u8>
        where
            P: maknae_security::Authorizer
                + maknae_kernel::SensitiveNow
                + maknae_kernel::CatalogNow
                + Send
                + Sync
                + 'static,
            E: maknae_audit_append::AuditEmit + Send + Sync + 'static,
        {
            use tokio::io::AsyncReadExt;
            let _shared = STORE.read().await;
            let (mut client, server) = tokio::io::duplex(1 << 20);
            let wiring = self.wiring();
            let served = tokio::spawn(maknae_kernel::handle_with_attempt_caps(
                server,
                Some("spiffe://d/plane/agent/hobi".into()),
                Arc::new(session),
                gate,
                Arc::clone(records),
                self.cfg.clone(),
                serde_json::json!({}),
                authorizer,
                wiring.live,
                Arc::new("basic+ceiling".into()),
                Arc::new("US".into()),
                Arc::new("ml-dsa-87".to_string()),
                Arc::new(None),
                wiring.egress,
                Duration::from_secs(2),
                maknae_io::DelegatedFds::new(4),
                common::no_baseline(),
                maknae_kernel::AttemptCaps::default(),
                wiring.conversations,
                self.agents.clone(),
            ));
            if let Some((class, body)) = frame {
                let _ = maknae_proto::write_frame(&mut client, class, &body).await;
            }
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut client).await;
            let mut received = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut received))
                .await
                .expect("the daemon closes within 5s");
            tokio::time::timeout(Duration::from_secs(5), served)
                .await
                .unwrap()
                .unwrap();
            received
        }

        async fn control_raw(
            &self,
            agent: &str,
            frame: (FrameClass, Vec<u8>),
            records: &Arc<Records>,
        ) -> Vec<u8> {
            let (session, gate) = self.control_session(agent);
            self.frame_as(Arc::clone(&self.pdp), session, gate, Some(frame), records)
                .await
        }

        async fn poll_with(&self, agent: &str, records: &Arc<Records>) -> Option<Polled> {
            reply_of(&self.control_raw(agent, poll_frame(), records).await)
                .await
                .map(|r| r.result.map(|s| s.stopped))
        }

        async fn poll(&self, agent: &str) -> Polled {
            let records = Records::new(0);
            self.poll_with(agent, &records)
                .await
                .unwrap_or_else(|| panic!("no reply: {:?}", said(&records)))
        }

        fn bind_hobi_as(&self, entry: &str) {
            let bindings = maknae_authz_basic::PolicyPaths::in_dir(&self.root).bindings;
            let bound = std::fs::read_to_string(&bindings).unwrap();
            common::write_0640(&bindings, &format!("{bound}  {entry}\n"));
            self.pdp.baseline().reload_from_file().unwrap();
        }
    }

    fn stop_for(id: TaskId) -> Vec<AgentResource> {
        vec![AgentResource::Task(TaskRun { task: id, run: 1 })]
    }

    fn shape(polled: Polled) -> Vec<AgentResource> {
        polled.expect("a state")
    }

    #[tokio::test]
    async fn a_tasker_stop_reaches_the_agent_on_its_next_poll() {
        let w = world("ctl-stop-reaches", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        assert_eq!(shape(w.poll("hobi").await), []);
        stopped(&w, &id).await;
        let first = shape(w.poll("hobi").await);
        assert_eq!(first, stop_for(id));
        assert_eq!(shape(w.poll("hobi").await), first, "offered until applied");
        assert_eq!(shape(w.poll("suga").await), [], "only its own agent's");
    }

    #[tokio::test]
    async fn a_state_poll_never_renews_the_lease() {
        let w = world("ctl-no-renew", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let claimed = w.store().hot(&id).unwrap();
        for step in 1..=3 {
            w.clock.set(T0 + 5 * step);
            assert_eq!(shape(w.poll("hobi").await), []);
            let hot = w.store().hot(&id).unwrap();
            assert_eq!(
                (hot.lease_until, hot.actions, hot.last_action),
                (claimed.lease_until, claimed.actions, claimed.last_action),
                "poll {step}"
            );
        }
    }

    #[tokio::test]
    async fn a_working_task_whose_loop_is_stalled_lapses_agent_lost_while_state_polls_continue() {
        let w = world("ctl-stalled", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let lease = CLAIM_LEASE.as_secs() as i64;
        let mut at = T0;
        while at <= T0 + lease {
            at += 5;
            w.clock.set(at);
            w.store().sweep();
            published(&w);
            let polled = w.poll("hobi").await;
            if at <= T0 + lease {
                assert_eq!(shape(polled), [], "at {at}: the lease still holds");
            } else {
                assert_eq!(shape(polled), stop_for(id), "at {at}");
            }
        }
        let rec = w.store().record(&id).unwrap();
        assert_eq!(
            (rec.state, rec.close),
            (TaskState::Closed, Some(TaskClose::AgentLost))
        );
    }

    #[tokio::test]
    async fn a_contained_agents_poll_is_never_answered_unauthorized_while_it_is_enrolled() {
        let w = world("ctl-contained", "user", true);
        w.bind_hobi_as(&format!("adversary: [{{uid: {HOBI_UID}}}]"));
        published(&w);
        for _ in 0..2 {
            let records = Records::new(0);
            assert_eq!(
                w.poll_with("hobi", &records).await,
                Some(Ok(vec![AgentResource::Agent]))
            );
            assert_eq!(
                said(&records),
                one("agent.control", "deny", "subject contained: role=adversary")
            );
            let rec = records.snapshot().pop().unwrap();
            assert_eq!(rec.subject.role.as_deref(), Some("adversary"));
            assert_eq!(rec.subject.control_op.as_deref(), Some("state_poll"));
            assert!(rec.control.is_some());
        }
    }

    #[tokio::test]
    async fn an_agent_unenrolled_after_admission_is_refused_unauthorized() {
        let w = world("ctl-unenrolled", "user", true);
        let (session, gate) = w.control_session("hobi");
        std::fs::remove_file(
            w.root
                .join(maknae_config::AGENTS_DIR)
                .join("hobi")
                .join(maknae_config::ENROLLMENT_FILE),
        )
        .unwrap();
        w.pdp.baseline().reload_from_file().unwrap();
        assert_eq!(w.agents.view.agent_uid(&hobi()), None);
        let records = Records::new(0);
        let raw = w
            .frame_as(
                Arc::clone(&w.pdp),
                session,
                gate,
                Some(poll_frame()),
                &records,
            )
            .await;
        assert_eq!(
            reply_of(&raw).await.map(|r| r.result),
            Some(Err(unauthorized_reply())),
            "{:?}",
            said(&records)
        );
        assert_eq!(
            said(&records),
            one(
                "agent.control",
                "deny",
                &format!("agent channel: uid {HOBI_UID} is not enrolled agent hobi")
            )
        );

        let records = Records::new(0);
        let (session, _) = w.control_session("hobi");
        let gone = maknae_kernel::FactsGate::for_test(
            Arc::new(Failing(maknae_kernel::AuthzError::NoUser)),
            Duration::from_secs(5),
        );
        let raw = w
            .frame_as(
                Arc::clone(&w.pdp),
                session,
                gone,
                Some(poll_frame()),
                &records,
            )
            .await;
        assert!(raw.is_empty(), "the account is gone: no reply");
        let (action, result, _) = &said(&records)[0];
        assert_eq!(
            (action.as_str(), result.as_str()),
            ("agent.control", "deny")
        );
    }

    #[tokio::test]
    async fn a_data_plane_request_on_the_control_socket_is_closed_unanswered_and_recorded_malformed(
    ) {
        let w = world("ctl-data-on-control", "user", true);
        let records = Records::new(0);
        let raw = w
            .control_raw(
                "hobi",
                (FrameClass::Control, request_body(Verb::Ping, None)),
                &records,
            )
            .await;
        assert!(raw.is_empty());
        assert_eq!(
            said(&records),
            one("decode", "deny", "malformed request: decode")
        );
    }

    #[tokio::test]
    async fn a_control_request_on_the_agent_socket_is_closed_unanswered_and_recorded_malformed() {
        let w = world("ctl-control-on-agent", "user", true);
        let records = Records::new(0);
        let (session, gate) = w.agent_session("hobi");
        let raw = w
            .frame_as(
                Arc::clone(&w.pdp),
                session,
                gate,
                Some(poll_frame()),
                &records,
            )
            .await;
        assert!(raw.is_empty());
        assert_eq!(
            said(&records),
            one("decode", "deny", "malformed request: decode")
        );
    }

    #[tokio::test]
    async fn an_other_version_control_request_is_closed_unanswered_and_recorded_malformed() {
        let w = world("ctl-other-version", "user", true);
        let records = Records::new(0);
        let body = maknae_proto::encode_control_request(&maknae_proto::ControlRequest {
            protocol_version: maknae_proto::PROTOCOL_VERSION + 1,
            verb: maknae_proto::ControlVerb::StatePoll {
                epoch: 0,
                received: 0,
                applied: maknae_proto::desired::Applied::Nothing,
            },
        })
        .unwrap();
        let raw = w
            .control_raw("hobi", (FrameClass::Control, body), &records)
            .await;
        assert!(raw.is_empty());
        assert_eq!(
            said(&records),
            one("decode", "deny", "malformed request: unsupported-version")
        );
    }

    #[tokio::test]
    async fn a_non_empty_attempt_frame_on_the_control_socket_is_refused_as_a_read_failure() {
        let w = world("ctl-attempt-frame", "user", true);
        for class in [FrameClass::Attempt, FrameClass::Prompt] {
            let records = Records::new(0);
            let raw = w.control_raw("hobi", (class, poll_body()), &records).await;
            assert!(raw.is_empty(), "{class:?}");
            let said = said(&records);
            assert_eq!(said.len(), 1, "{class:?}: {said:?}");
            assert_eq!((said[0].0.as_str(), said[0].1.as_str()), ("read", "deny"));
            assert!(said[0].2.starts_with("frame read failed"), "{said:?}");
        }
    }

    #[tokio::test]
    async fn a_zero_length_attempt_frame_on_the_control_socket_is_refused_as_a_class_mismatch() {
        let w = world("ctl-empty-attempt", "user", true);
        for class in [FrameClass::Attempt, FrameClass::Prompt] {
            let records = Records::new(0);
            let raw = w.control_raw("hobi", (class, Vec::new()), &records).await;
            assert!(raw.is_empty(), "{class:?}");
            assert_eq!(
                said(&records),
                one(
                    "decode",
                    "deny",
                    "frame class mismatch: the control plane takes Control"
                ),
                "{class:?}"
            );
        }
    }

    async fn twisted(w: &World, twist: Twist, records: &Arc<Records>) -> Vec<u8> {
        let (session, gate) = w.control_session("hobi");
        let pdp = Arc::new(OnControl {
            inner: Arc::clone(&w.pdp),
            twist,
        });
        w.frame_as(pdp, session, gate, Some(poll_frame()), records)
            .await
    }

    #[tokio::test]
    async fn a_poll_with_a_panicking_operand_is_closed_with_no_reply() {
        let w = world("ctl-panics", "user", true);
        let records = Records::new(0);
        assert!(twisted(&w, Twist::Panics, &records).await.is_empty());
        assert_eq!(
            said(&records),
            one(
                "agent.control",
                "deny",
                "indeterminate operand blocks (fail-closed)"
            )
        );
    }

    #[tokio::test]
    async fn a_poll_with_an_indeterminate_operand_is_closed_with_no_reply() {
        let w = world("ctl-indeterminate", "user", true);
        let records = Records::new(0);
        assert!(twisted(&w, Twist::Indeterminate, &records).await.is_empty());
        assert_eq!(
            said(&records),
            one(
                "agent.control",
                "deny",
                "indeterminate operand blocks (fail-closed)"
            )
        );
    }

    #[tokio::test]
    async fn a_poll_with_an_unhonorable_obligation_is_closed_with_no_reply() {
        let w = world("ctl-notify", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        stopped(&w, &id).await;
        let records = Records::new(0);
        assert!(twisted(&w, Twist::Notify, &records).await.is_empty());
        assert_eq!(
            said(&records),
            one("agent.control", "deny", "unhonorable obligation: notify")
        );
        assert!(records.snapshot().pop().unwrap().control.is_none());
    }

    #[tokio::test]
    async fn an_admin_bound_agents_poll_is_closed_with_no_reply() {
        let w = world("ctl-admin", "user", true);
        let bindings = maknae_authz_basic::PolicyPaths::in_dir(&w.root).bindings;
        let bound = std::fs::read_to_string(&bindings).unwrap();
        common::write_0640(&bindings, &format!("{bound}  admin: [\"hobi-svc\"]\n"));
        assert!(
            w.pdp.baseline().reload_from_file().is_err(),
            "the loader refuses an agent's account under admin"
        );
        common::write_0640(&bindings, &bound);
        w.pdp.baseline().reload_from_file().unwrap();
        let records = Records::new(0);
        assert!(twisted(&w, Twist::Admin, &records).await.is_empty());
        assert_eq!(
            said(&records),
            one(
                "agent.control",
                "deny",
                "agent hobi: an agent never holds admin"
            )
        );
        assert_eq!(
            records.snapshot().pop().unwrap().subject.role.as_deref(),
            Some("admin")
        );
    }

    #[tokio::test]
    async fn a_poll_whose_session_check_fails_is_closed_with_no_reply() {
        let w = world("ctl-facts-fail", "user", true);
        let (session, _) = w.control_session("hobi");
        let failing = maknae_kernel::FactsGate::for_test(
            Arc::new(Failing(maknae_kernel::AuthzError::Resolve(
                "sentinel-746-lookup".into(),
            ))),
            Duration::from_secs(5),
        );
        let records = Records::new(0);
        let raw = w
            .frame_as(
                Arc::clone(&w.pdp),
                session,
                failing,
                Some(poll_frame()),
                &records,
            )
            .await;
        assert!(raw.is_empty());
        let said = said(&records);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(
            (said[0].0.as_str(), said[0].1.as_str()),
            ("agent.control", "deny")
        );
    }

    #[tokio::test]
    async fn a_poll_after_a_sender_mismatch_is_closed_with_no_reply() {
        let w = world("ctl-sender", "user", true);
        let (mut session, gate) = w.control_session("hobi");
        session.sender = mismatched_sender().await;
        let records = Records::new(0);
        let raw = w
            .frame_as(Arc::clone(&w.pdp), session, gate, None, &records)
            .await;
        assert!(raw.is_empty());
        assert_eq!(said(&records), one("read", "deny", "sender-mismatch"));
    }

    #[tokio::test]
    async fn a_poll_after_its_session_expired_is_closed_with_no_reply() {
        let w = world("ctl-expired", "user", true);
        let (mut session, gate) = w.control_session("hobi");
        session.lifetime = Duration::ZERO;
        session.opened_at = std::time::Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap();
        let records = Records::new(0);
        let raw = w
            .frame_as(
                Arc::clone(&w.pdp),
                session,
                gate,
                Some(poll_frame()),
                &records,
            )
            .await;
        assert!(raw.is_empty());
        let said = said(&records);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(
            (said[0].0.as_str(), said[0].1.as_str()),
            ("agent.control", "deny")
        );
    }

    #[tokio::test]
    async fn a_poll_on_a_session_with_no_agent_is_closed_with_no_reply() {
        let w = world("ctl-no-agent", "user", true);
        let (mut session, gate) = w.control_session("hobi");
        session.channel = maknae_kernel::SessionChannel::Client;
        let records = Records::new(0);
        let raw = w
            .frame_as(
                Arc::clone(&w.pdp),
                session,
                gate,
                Some(poll_frame()),
                &records,
            )
            .await;
        assert!(raw.is_empty());
        let said = said(&records);
        assert_eq!(said.len(), 1, "{said:?}");
        assert_eq!(
            (said[0].0.as_str(), said[0].1.as_str()),
            ("agent.control", "deny")
        );
    }

    #[tokio::test]
    async fn a_poll_whose_audit_append_fails_is_closed_with_no_reply() {
        let w = world("ctl-audit-fails", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        stopped(&w, &id).await;
        let records = Records::new(2);
        assert_eq!(w.poll_with("hobi", &records).await, None);
        assert_eq!(said(&records).len(), 1);
        assert_eq!(said(&records)[0].1, "permit");

        w.bind_hobi_as(&format!("adversary: [{{uid: {HOBI_UID}}}]"));
        let records = Records::new(2);
        assert_eq!(
            w.poll_with("hobi", &records).await,
            None,
            "an Unauthorized whose record failed is not sent"
        );
        assert_eq!(said(&records)[0].1, "deny");
    }

    #[tokio::test]
    async fn a_poll_whose_answer_never_reached_the_agent_is_recorded_undelivered() {
        let w = world("ctl-undelivered", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        stopped(&w, &id).await;
        let _shared = STORE.read().await;
        let (session, gate) = w.control_session("hobi");
        let (mut client, server) = tokio::io::duplex(1 << 20);
        maknae_proto::write_frame(&mut client, FrameClass::Control, &poll_body())
            .await
            .unwrap();
        drop(client);
        let records = Records::new(0);
        let wiring = w.wiring();
        tokio::time::timeout(
            Duration::from_secs(5),
            maknae_kernel::handle_with_attempt_caps(
                server,
                Some("spiffe://d/plane/agent/hobi".into()),
                Arc::new(session),
                gate,
                Arc::clone(&records),
                w.cfg.clone(),
                serde_json::json!({}),
                Arc::clone(&w.pdp),
                wiring.live,
                Arc::new("basic+ceiling".into()),
                Arc::new("US".into()),
                Arc::new("ml-dsa-87".to_string()),
                Arc::new(None),
                wiring.egress,
                Duration::from_secs(2),
                maknae_io::DelegatedFds::new(4),
                common::no_baseline(),
                maknae_kernel::AttemptCaps::default(),
                wiring.conversations,
                w.agents.clone(),
            ),
        )
        .await
        .expect("the handler returns");
        let polls: Vec<_> = records
            .snapshot()
            .into_iter()
            .filter(|r| r.event == "request")
            .collect();
        assert_eq!(
            polls
                .iter()
                .map(|r| (
                    r.action.as_str(),
                    r.outcome.result.as_str(),
                    r.outcome.reason.as_str(),
                    r.outcome.posture.as_str()
                ))
                .collect::<Vec<_>>(),
            [
                ("agent.control", "permit", "authorized", "authorized"),
                (
                    "agent.control",
                    "permit",
                    "delivery failed: response not written",
                    "undelivered"
                ),
            ]
        );
        assert_eq!(polls[1].subject.control_op.as_deref(), Some("state_poll"));
        assert!(polls[1].control.is_some());
        assert_eq!(polls[1].control, polls[0].control);
        assert_eq!(
            shape(w.poll("hobi").await),
            stop_for(id),
            "an undelivered state is offered again"
        );
    }

    #[tokio::test]
    async fn a_poll_permit_discharges_its_audit_obligation() {
        let w = world("ctl-audit-obligation", "user", true);
        let req = maknae_kernel::build_control_request(
            HOBI_UID,
            &hobi(),
            &maknae_proto::ControlVerb::StatePoll {
                epoch: 0,
                received: 0,
                applied: maknae_proto::desired::Applied::Nothing,
            },
            maknae_security::Lane::Local,
        );
        match maknae_security::Authorizer::decide(&*w.pdp, &req) {
            maknae_security::Verdict::Permit { obligations } => {
                assert_eq!(
                    obligations
                        .iter()
                        .map(|o| o.id.as_str())
                        .collect::<Vec<_>>(),
                    ["audit"]
                );
            }
            other => panic!("{other:?}"),
        }
        let records = Records::new(0);
        assert_eq!(w.poll_with("hobi", &records).await, Some(Ok(Vec::new())));
        assert_eq!(said(&records), one("agent.control", "permit", "authorized"));
    }

    fn polls(records: &Records) -> Vec<(String, String, String, Option<String>)> {
        records
            .snapshot()
            .into_iter()
            .filter(|r| r.event == "request")
            .map(|r| {
                (
                    r.outcome.result,
                    r.outcome.reason,
                    r.outcome.posture,
                    r.subject.control_op,
                )
            })
            .collect()
    }

    fn state_poll_record(
        result: &str,
        why: &str,
        posture: &str,
    ) -> Vec<(String, String, String, Option<String>)> {
        vec![(
            result.into(),
            why.into(),
            posture.into(),
            Some("state_poll".into()),
        )]
    }

    async fn state_of(raw: &[u8]) -> maknae_proto::StateResponse {
        let caps = maknae_proto::FrameCaps {
            control: maknae_proto::control_state_cap(),
            attempt: 0,
            prompt: 0,
            launch_input: 0,
        };
        let mut cursor = raw;
        let (class, body) = maknae_proto::read_frame_zeroizing(&mut cursor, &caps)
            .await
            .expect("one control frame");
        assert_eq!(class, FrameClass::Control);
        assert!(cursor.is_empty(), "one frame only");
        match maknae_proto::decode_control_down(&body).expect("a control frame") {
            maknae_proto::ControlDown::State(state) => state,
            other => panic!("not a state: {other:?}"),
        }
    }

    fn generations(records: &Records) -> Vec<Option<u64>> {
        records
            .snapshot()
            .into_iter()
            .filter(|r| r.event == "request")
            .map(|r| r.control.map(|c| c.generation))
            .collect()
    }

    #[tokio::test]
    async fn an_enrolled_agents_state_poll_is_answered_with_its_state_under_its_own_operation() {
        let w = world("ctl-state-served", "user", true);
        let records = Records::new(0);
        let raw = w.control_raw("hobi", poll_frame(), &records).await;
        let state = state_of(&raw).await.result.expect("a state");
        assert!(state.stopped.is_empty(), "{state:?}");
        assert_eq!(
            polls(&records),
            state_poll_record("permit", "authorized", "authorized")
        );
        assert_eq!(generations(&records), [Some(state.generation)]);
    }

    #[tokio::test]
    async fn a_state_poll_names_a_stopped_task() {
        let w = world("ctl-state-stopped", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        stopped(&w, &id).await;
        let records = Records::new(0);
        let raw = w.control_raw("hobi", poll_frame(), &records).await;
        let state = state_of(&raw).await.result.expect("a state");
        assert_eq!(
            state.stopped,
            [maknae_proto::desired::AgentResource::Task(
                maknae_proto::desired::TaskRun { task: id, run: 1 }
            )]
        );
        assert_eq!(
            polls(&records),
            state_poll_record("permit", "authorized", "authorized")
        );
    }

    #[tokio::test]
    async fn a_contained_agents_state_poll_is_denied_and_answered_with_its_stop() {
        let w = world("ctl-state-contained", "user", true);
        w.bind_hobi_as(&format!("adversary: [{{uid: {HOBI_UID}}}]"));
        published(&w);
        let records = Records::new(0);
        let raw = w.control_raw("hobi", poll_frame(), &records).await;
        let state = state_of(&raw).await.result.expect("a state");
        assert_eq!(state.stopped, [maknae_proto::desired::AgentResource::Agent]);
        assert_eq!(
            polls(&records),
            state_poll_record("deny", "subject contained: role=adversary", "unauthorized")
        );
        assert_eq!(generations(&records), [Some(state.generation)]);
        let rec = records.snapshot().pop().unwrap();
        assert_eq!(rec.subject.role.as_deref(), Some("adversary"));
    }

    #[tokio::test]
    async fn an_unenrolled_agents_state_poll_is_refused_unauthorized_and_releases_no_state() {
        let w = world("ctl-state-unenrolled", "user", true);
        let (session, gate) = w.control_session("hobi");
        std::fs::remove_file(
            w.root
                .join(maknae_config::AGENTS_DIR)
                .join("hobi")
                .join(maknae_config::ENROLLMENT_FILE),
        )
        .unwrap();
        w.pdp.baseline().reload_from_file().unwrap();
        let records = Records::new(0);
        let raw = w
            .frame_as(
                Arc::clone(&w.pdp),
                session,
                gate,
                Some(poll_frame()),
                &records,
            )
            .await;
        assert_eq!(
            reply_of(&raw).await.map(|r| r.result),
            Some(Err(unauthorized_reply()))
        );
        assert_eq!(
            polls(&records),
            state_poll_record(
                "deny",
                &format!("agent channel: uid {HOBI_UID} is not enrolled agent hobi"),
                "unauthorized"
            )
        );
        assert_eq!(generations(&records), [None]);
    }

    #[tokio::test]
    async fn a_poll_record_names_the_agent_and_the_state_and_no_task() {
        let w = world("ctl-record", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        stopped(&w, &id).await;
        let records = Records::new(0);
        let raw = w.control_raw("hobi", poll_frame(), &records).await;
        let state = state_of(&raw).await.result.expect("a state");
        let rec = records
            .snapshot()
            .into_iter()
            .find(|r| r.event == "request")
            .unwrap();
        assert_eq!(rec.action, "agent.control");
        assert_eq!(rec.subject.control_op.as_deref(), Some("state_poll"));
        assert_eq!(rec.subject.agent.as_deref(), Some("hobi"));
        assert_eq!(rec.subject.task_id, None);
        assert_eq!(rec.subject.tasker, None);
        assert_eq!(rec.object, None);
        assert_eq!(rec.control.map(|c| c.generation), Some(state.generation));
    }
}

fn bound_to(server: &str) -> maknae_proto::BindingRequest {
    maknae_proto::BindingRequest::Git(maknae_proto::GitRef {
        server: server.into(),
        base: "sentinel-768/alpha".into(),
        change: None,
    })
}

async fn agent_scope_is_refused(
    w: &World,
    bindings: Vec<maknae_proto::BindingRequest>,
    forges: Vec<maknae_proto::PersonalForge>,
) {
    let records = Records::new(0);
    let got = w.new_as_hobi(bindings, forges, &records).await;
    assert!(got.as_ref().is_some_and(unauthorized), "{got:?}");
    let denied: Vec<_> = records
        .snapshot()
        .into_iter()
        .filter(|r| r.action == "session.new" && r.outcome.result == "deny")
        .collect();
    assert_eq!(denied.len(), 1, "{:?}", records.snapshot());
    assert_eq!(
        denied[0].outcome.reason,
        "session.new: an agent's bindings come from its task"
    );
}

#[tokio::test]
async fn an_agent_session_new_with_a_binding_is_refused() {
    let w = prompting("agentbind");
    agent_scope_is_refused(&w, vec![bound_to("git.sentinel-768.example")], vec![]).await;
}

#[tokio::test]
async fn an_agent_session_new_with_a_personal_forge_alone_is_refused() {
    let w = prompting("agentforge");
    let forge = maknae_proto::PersonalForge {
        name: "sentinel-768-p".into(),
        kind: "git".into(),
        host: "git.sentinel-768.example".into(),
        provider: "gitea".into(),
    };
    agent_scope_is_refused(&w, vec![], vec![forge]).await;
}

#[tokio::test]
async fn an_agent_session_new_with_no_scope_opens_as_before() {
    let w = prompting("agentplain");
    let records = Records::new(0);
    let got = w.new_as_hobi(vec![], vec![], &records).await;
    assert!(
        matches!(&got, Some(RespResult::Ok(Payload::ConversationOpened(v))) if v.bindings.is_empty()),
        "{got:?}: {:?}",
        records.snapshot()
    );
}

/// #874: an agent's reattach cites a working task, and its relay watches that task.
mod reattach_874 {
    use super::*;
    use crate::runner::{Runner, Script, Up};
    use maknae_proto::launch_wire::{LaunchInputsWire, OutputStream, WireExit};
    use maknae_proto::run_order::RunOutput;

    impl World {
        /// One request on the agent channel as `agent`, its connection left open.
        fn agent_open(
            &self,
            agent: &str,
            verb: Verb,
            task: Option<TaskId>,
            records: &Arc<Records>,
        ) -> (
            tokio::io::DuplexStream,
            tokio::task::JoinHandle<()>,
            Vec<u8>,
        ) {
            let (client, server) = tokio::io::duplex(1 << 20);
            let serving = self.agent_serve(agent, server, records);
            (client, serving, request_body(verb, task))
        }

        /// Serves one agent-channel connection as `agent` on `server`.
        fn agent_serve<S>(
            &self,
            agent: &str,
            server: S,
            records: &Arc<Records>,
        ) -> tokio::task::JoinHandle<()>
        where
            S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        {
            let (session, gate) = self.agent_session(agent);
            let wiring = self.wiring();
            let served = maknae_kernel::handle_with_attempt_caps(
                server,
                Some("spiffe://d/plane/cli".into()),
                Arc::new(session),
                gate,
                Arc::clone(records),
                self.cfg.clone(),
                serde_json::json!({}),
                Arc::clone(&self.pdp),
                wiring.live,
                Arc::new("basic+ceiling".into()),
                Arc::new("US".into()),
                Arc::new("ml-dsa-87".to_string()),
                Arc::new(None),
                wiring.egress,
                Duration::from_secs(2),
                maknae_io::DelegatedFds::new(4),
                common::no_baseline(),
                maknae_kernel::AttemptCaps::default(),
                wiring.conversations,
                self.agents.clone(),
            );
            tokio::spawn(served)
        }

        /// One agent-channel connection as `agent` over plane TLS on a socket, the request
        /// written and the connection left open.
        async fn agent_open_tls(
            &self,
            ca: &maknae_vault::test_pki::TestCa,
            agent: &str,
            verb: Verb,
            task: Option<TaskId>,
            records: &Arc<Records>,
        ) -> (
            maknae_vault::AuthenticatedStream,
            tokio::task::JoinHandle<()>,
            tempfile::TempDir,
        ) {
            let (mut client, server, dir) = common::tls_pair(ca).await;
            let serving = self.agent_serve(agent, server, records);
            common::write_frame(&mut client, &request_body(verb, task))
                .await
                .unwrap();
            (client, serving, dir)
        }
    }

    fn tool_run() -> Verb {
        cargo_argv("sentinel-771-open", &["build"])
    }

    async fn answer<S: tokio::io::AsyncRead + Unpin>(client: &mut S) -> Response {
        let frame = tokio::time::timeout(
            Duration::from_secs(10),
            common::read_answer(client, 1 << 20),
        )
        .await
        .expect("answered within the bound")
        .unwrap();
        maknae_proto::decode_response(&frame).unwrap()
    }

    fn started(answer: &Response) -> maknae_proto::InvocationId {
        match &answer.result {
            RespResult::Ok(Payload::RunStarted { invocation, .. }) => *invocation,
            other => panic!("not started: {other:?}"),
        }
    }

    type Live = (
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
        maknae_proto::InvocationId,
    );

    /// An agent's launch citing `task`, sent whole with nothing read back.
    async fn sent(
        w: &World,
        task: TaskId,
        records: &Arc<Records>,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
        let (mut client, serving, body) = w.agent_open("hobi", tool_run(), Some(task), records);
        common::write_frame(&mut client, &body).await.unwrap();
        launch_inputs(&mut client).await;
        (client, serving)
    }

    /// A launch's credentials and inputs, after its request.
    async fn launch_inputs<S: tokio::io::AsyncWrite + Unpin>(client: &mut S) {
        maknae_launch_gate::credential_frame::write_credentials(
            client,
            &maknae_io::credential::LaunchCredentials::new([0; 16]),
        )
        .await
        .unwrap();
        let inputs = LaunchInputsWire {
            stdin: None,
            files: Vec::new(),
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&inputs, &mut cbor).unwrap();
        maknae_proto::write_frame(client, maknae_proto::FrameClass::LaunchInput, &cbor)
            .await
            .unwrap();
    }

    /// An agent's launch citing `task`, started, its front end still reading.
    async fn launched(w: &World, task: TaskId) -> Live {
        let records = Records::new(0);
        let (mut client, serving) = sent(w, task, &records).await;
        let answer = answer(&mut client).await;
        let invocation = match &answer.result {
            RespResult::Ok(Payload::RunStarted { invocation, .. }) => *invocation,
            other => panic!("not started: {other:?} {:?}", tool_records(&records)),
        };
        (client, serving, invocation)
    }

    /// An agent's launch citing `task`, started; then its kernel gone with it still running.
    async fn orphaned(w: &World, runner: &Runner, task: TaskId) -> maknae_proto::InvocationId {
        let (client, serving, invocation) = launched(w, task).await;
        serving.abort();
        let _ = serving.await;
        drop(client);
        runner
            .until(|s| s.ups.contains(&Up::Closed(invocation)))
            .await;
        invocation
    }

    /// The forms an identity could take on the wire: its hex either case, its bytes, and
    /// their standard and URL-safe base64.
    fn encodings(hex: &str) -> Vec<Vec<u8>> {
        let raw: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let base64 = |alphabet: &[u8]| -> Vec<u8> {
            raw.chunks(3)
                .flat_map(|c| {
                    let n =
                        c.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
                    (0..=c.len()).map(move |i| alphabet[(n >> (18 - 6 * i) & 63) as usize])
                })
                .collect()
        };
        let std = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let url = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        vec![
            hex.as_bytes().to_vec(),
            hex.to_ascii_uppercase().into_bytes(),
            base64(std),
            base64(url),
            raw,
        ]
    }

    #[test]
    fn the_identity_forms_are_its_hex_bytes_and_base64() {
        let forms = encodings("4d616e");
        assert_eq!(
            forms,
            [
                b"4d616e".to_vec(),
                b"4D616E".to_vec(),
                b"TWFu".to_vec(),
                b"TWFu".to_vec(),
                b"Man".to_vec()
            ]
        );
        assert_eq!(encodings("ffff")[2], b"//8");
        assert_eq!(encodings("ffff")[3], b"__8");
    }

    fn held_script() -> (tokio::sync::watch::Sender<bool>, Script) {
        let (release, held) = tokio::sync::watch::channel(false);
        let script = Script {
            release: Some(held),
            output: vec![RunOutput::Chunk {
                stream: OutputStream::Stdout,
                bytes: maknae_proto::Bytes::new(Zeroizing::new(b"sentinel-874-out".to_vec())),
            }],
            exit: WireExit::Code(0),
            ..Script::default()
        };
        (release, script)
    }

    #[tokio::test]
    async fn a_task_stop_stops_a_reattached_launch() {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (_release, script) = held_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool874-reattach-stop");
        rootful(&mut w, &ca, &runner);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let _shared = STORE.read().await;
        let invocation = orphaned(&w, &runner, id).await;

        let records = Records::new(0);
        let verb = Verb::ToolReattach { invocation };
        let (mut client, serving, body) = w.agent_open("hobi", verb, Some(id), &records);
        common::write_frame(&mut client, &body).await.unwrap();
        let reattached = answer(&mut client).await;
        assert_eq!(
            started(&reattached),
            invocation,
            "{:?}",
            tool_records(&records)
        );
        let stopped = w
            .raw_alone(Verb::TaskStop { task: r(&id) }, &Records::new(0))
            .await;
        assert!(!stopped.is_empty());
        runner.until(|s| s.ups.contains(&Up::Cut(invocation))).await;
        let mut seen = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            tokio::io::AsyncReadExt::read_to_end(&mut client, &mut seen),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            !seen.windows(16).any(|w| w == b"sentinel-874-out"),
            "output after the stop reached the agent"
        );
        assert!(seen.is_empty(), "nothing follows the stop: {seen:?}");
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn an_agents_reattach_that_cites_no_working_task_never_reaches_the_runner() {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (release, script) = held_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool874-reattach-untasked");
        rootful(&mut w, &ca, &runner);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let _shared = STORE.read().await;
        let invocation = orphaned(&w, &runner, id).await;

        let records = Records::new(0);
        let verb = Verb::ToolReattach { invocation };
        let (mut client, serving, body) = w.agent_open("hobi", verb.clone(), None, &records);
        common::write_frame(&mut client, &body).await.unwrap();
        let refused = answer(&mut client).await;
        assert!(unauthorized(&refused.result), "{refused:?}");
        let recs = tool_records(&records);
        assert_eq!(
            (recs.len(), recs[0].outcome.reason.as_str()),
            (1, "tool: the agent's request cites no task"),
            "{recs:?}"
        );
        serving.await.unwrap();

        w.raw_alone(Verb::TaskStop { task: r(&id) }, &Records::new(0))
            .await;
        let records = Records::new(0);
        let (mut client, serving, body) = w.agent_open("hobi", verb, Some(id), &records);
        common::write_frame(&mut client, &body).await.unwrap();
        let refused = answer(&mut client).await;
        assert!(unauthorized(&refused.result), "{refused:?}");
        serving.await.unwrap();
        assert!(runner.seen(|s| s.reattaches.is_empty()));
        release.send_replace(true);
    }

    async fn refused_reattach(
        w: &World,
        invocation: maknae_proto::InvocationId,
        task: TaskId,
    ) -> Vec<maknae_audit_append::AuditRecord> {
        let records = Records::new(0);
        let verb = Verb::ToolReattach { invocation };
        let (mut client, serving, body) = w.agent_open("hobi", verb, Some(task), &records);
        common::write_frame(&mut client, &body).await.unwrap();
        let refused = answer(&mut client).await;
        assert!(unauthorized(&refused.result), "{refused:?}");
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .unwrap()
            .unwrap();
        tool_records(&records)
    }

    #[tokio::test]
    async fn an_agents_reattach_citing_another_working_task_is_refused() {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (release, script) = held_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool874-reattach-task");
        rootful(&mut w, &ca, &runner);
        let mine = w.mine("hobi");
        assert_eq!(w.claimed("hobi").await, mine);
        let _shared = STORE.read().await;
        let (mut client, serving, invocation) = launched(&w, mine).await;
        let theirs = w.anothers("hobi");
        w.working(&theirs);
        let not_its_task = "tool.invoke: reattach: the cited task is not the launch's task";

        let recs = refused_reattach(&w, invocation, theirs).await;
        assert_eq!(recs.len(), 1, "{recs:?}");
        assert_eq!(recs[0].outcome.reason, not_its_task);
        assert!(
            runner.seen(|s| s.reattaches.is_empty()),
            "the ledger refuses before the runner is asked"
        );

        w.agents.launches = Arc::default();
        let recs = refused_reattach(&w, invocation, theirs).await;
        assert_eq!(recs.len(), 1, "{recs:?}");
        assert_eq!(recs[0].outcome.reason, not_its_task);
        assert_eq!(
            runner.seen(|s| s.reattaches.len()),
            1,
            "a restarted kernel asks"
        );

        w.raw_alone(Verb::TaskStop { task: r(&mine) }, &Records::new(0))
            .await;
        runner.until(|s| s.ups.contains(&Up::Cut(invocation))).await;
        let mut seen = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            tokio::io::AsyncReadExt::read_to_end(&mut client, &mut seen),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            seen.is_empty(),
            "the launch's own front end, which its task's stop ended, gets nothing: {seen:?}"
        );
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .unwrap()
            .unwrap();
        release.send_replace(true);
    }

    #[tokio::test]
    async fn a_reattach_citing_a_later_run_of_the_launchs_task_is_refused() {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (release, script) = held_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool875-reattach-run");
        rootful(&mut w, &ca, &runner);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let _shared = STORE.read().await;
        let (_client, _serving, invocation) = launched(&w, id).await;
        w.store().mark_unenrolled(&containing(&w, &[w.me]));
        w.store().sweep();
        w.store().release(&id, &everyone()).unwrap();
        match w.claim("hobi").await {
            Some((task, _)) => assert_eq!(task.task.task_id, id),
            None => panic!("not claimed again"),
        }

        let recs = refused_reattach(&w, invocation, id).await;
        assert_eq!(recs.len(), 1, "{recs:?}");
        assert_eq!(
            recs[0].outcome.reason,
            "tool.invoke: reattach: the cited task is not the launch's task"
        );
        assert!(
            runner.seen(|s| s.reattaches.is_empty()),
            "the ledger refuses before the runner is asked"
        );
        release.send_replace(true);
    }

    const BULK: usize = 24;

    fn bulk() -> RunOutput {
        RunOutput::Chunk {
            stream: OutputStream::Stdout,
            bytes: maknae_proto::Bytes::new(Zeroizing::new(vec![b'z'; 60 * 1024])),
        }
    }

    /// A launch held running whose output, once released, is more than the sockets and the
    /// TLS session between the kernel and its front end can hold.
    fn bulk_script() -> (tokio::sync::watch::Sender<bool>, Script) {
        let (release, held) = tokio::sync::watch::channel(false);
        let script = Script {
            release: Some(held),
            output: vec![bulk(); BULK],
            exit: WireExit::Code(0),
            ..Script::default()
        };
        (release, script)
    }

    /// Releases the launch's output into a front end that reads none of it and stops the task;
    /// once the outcome is recorded, within the kernel's close bound, reads what reaches the
    /// front end: only whole chunks, then a partial one at most, and an end with no TLS close.
    async fn stopped_while_backed_up(
        w: &World,
        task: TaskId,
        release: &tokio::sync::watch::Sender<bool>,
        mut client: maknae_vault::AuthenticatedStream,
        records: &Arc<Records>,
    ) {
        release.send_replace(true);
        tokio::time::sleep(Duration::from_millis(300)).await;
        w.raw_alone(Verb::TaskStop { task: r(&task) }, &Records::new(0))
            .await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while !records
                .snapshot()
                .iter()
                .any(|r| r.action == "launch.outcome")
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the launch's outcome is recorded");
        let (seen, closed) = tokio::time::timeout(Duration::from_secs(10), async {
            let mut seen = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match tokio::io::AsyncReadExt::read(&mut client, &mut buf).await {
                    Ok(0) => return (seen, true),
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                    Err(_) => return (seen, false),
                }
            }
        })
        .await
        .expect("the front end's connection ended");
        let mut frame = Vec::new();
        runner::write_framed(&mut frame, &bulk()).await.unwrap();
        let whole = seen.len() / frame.len();
        assert!(whole < BULK, "output pending at the stop arrived");
        for at in 0..whole {
            let got = &seen[at * frame.len()..(at + 1) * frame.len()];
            assert!(got == frame.as_slice(), "frame {at} is not a chunk");
        }
        let tail = &seen[whole * frame.len()..];
        assert!(
            frame.starts_with(tail),
            "a frame other than a chunk arrived"
        );
        assert!(
            !closed,
            "the connection was closed, so its TLS session was flushed"
        );
    }

    #[tokio::test]
    async fn output_pending_at_a_stop_never_reaches_a_slow_front_end_over_tls() {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (release, script) = bulk_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool875-tls-run");
        rootful(&mut w, &ca, &runner);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let _shared = STORE.read().await;
        let records = Records::new(0);
        let (mut client, _serving, _dir) = w
            .agent_open_tls(&ca, "hobi", tool_run(), Some(id), &records)
            .await;
        launch_inputs(&mut client).await;
        let reply = answer(&mut client).await;
        started(&reply);
        stopped_while_backed_up(&w, id, &release, client, &records).await;
    }

    #[tokio::test]
    async fn output_pending_at_a_stop_never_reaches_a_slow_reattached_front_end_over_tls() {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (release, script) = bulk_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool875-tls-reattach");
        rootful(&mut w, &ca, &runner);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let _shared = STORE.read().await;
        let invocation = orphaned(&w, &runner, id).await;
        let records = Records::new(0);
        let verb = Verb::ToolReattach { invocation };
        let (mut client, _serving, _dir) = w
            .agent_open_tls(&ca, "hobi", verb, Some(id), &records)
            .await;
        let reply = answer(&mut client).await;
        assert_eq!(started(&reply), invocation);
        stopped_while_backed_up(&w, id, &release, client, &records).await;
    }

    type Asked = Arc<std::sync::Mutex<Vec<(maknae_config::AgentId, u32)>>>;

    /// A rootless kernel whose agents' helpers all answer on `runner`'s sockets.
    fn rootless(w: &mut World, ca: &maknae_vault::test_pki::TestCa, runner: &Runner) -> Asked {
        rootful(w, ca, runner);
        let asked: Asked = Arc::default();
        let (seen, dial) = (Arc::clone(&asked), runner.dial());
        w.agents.launching.agents = None;
        w.agents.launching.helpers =
            Some(Arc::new(move |agent: &maknae_config::AgentId, uid: u32| {
                seen.lock().unwrap().push((agent.clone(), uid));
                Some(Arc::new(maknae_kernel::launch_order::HelperTarget::new(
                    agent.clone(),
                    uid,
                    Arc::clone(&dial),
                ))
                    as Arc<dyn maknae_kernel::launch_order::LaunchTarget>)
            }));
        let file = maknae_config::LaunchFile {
            mode: maknae_config::RuntimeMode::Rootless,
            ..maknae_config::LaunchFile::default()
        };
        *w.agents.pulls.launch.write().unwrap() = Arc::new(file);
        asked
    }

    fn hobi() -> Vec<(maknae_config::AgentId, u32)> {
        vec![(maknae_config::AgentId::parse("hobi").unwrap(), HOBI_UID)]
    }

    #[tokio::test]
    async fn the_kernel_orders_a_rootless_agents_helper() {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (release, script) = held_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool874-helper-order");
        let asked = rootless(&mut w, &ca, &runner);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let _shared = STORE.read().await;
        let invocation = orphaned(&w, &runner, id).await;
        assert_eq!(
            *asked.lock().unwrap(),
            hobi(),
            "hobi's own helper, at its uid"
        );
        assert_eq!(runner.seen(|s| s.orders[0].invocation), invocation);

        w.agents.launches = Arc::default();
        let records = Records::new(0);
        let verb = Verb::ToolReattach { invocation };
        let (mut client, serving, body) = w.agent_open("hobi", verb, Some(id), &records);
        common::write_frame(&mut client, &body).await.unwrap();
        let reattached = answer(&mut client).await;
        assert_eq!(
            started(&reattached),
            invocation,
            "{:?}",
            tool_records(&records)
        );
        assert_eq!(runner.seen(|s| s.reattaches.clone()), vec![invocation]);
        assert_eq!(
            *asked.lock().unwrap(),
            [hobi(), hobi()].concat(),
            "a restarted kernel finds the helper from the mode and the caller's uid"
        );
        release.send_replace(true);
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(10), serving).await;
    }

    #[tokio::test]
    async fn no_frame_to_agentd_carries_the_pull_identity() {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (release, script) = held_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool874-helper-pull");
        rootless(&mut w, &ca, &runner);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let _shared = STORE.read().await;
        let (mut client, serving) = sent(&w, id, &Records::new(0)).await;
        runner.until(|s| !s.orders.is_empty()).await;
        let pull = runner
            .seen(|s| s.orders[0].pull.clone())
            .expect("the helper's order carries the pull identity");
        release.send_replace(true);
        let mut seen = Vec::new();
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::io::AsyncReadExt::read_to_end(&mut client, &mut seen),
        )
        .await;
        let first = common::read_answer(&mut seen.as_slice(), 1 << 20)
            .await
            .unwrap();
        let started = maknae_proto::decode_response(&first).unwrap();
        assert!(
            matches!(started.result, RespResult::Ok(Payload::RunStarted { .. })),
            "{started:?}"
        );
        for form in encodings(pull.as_str()) {
            assert!(
                !seen.windows(form.len()).any(|w| w == form.as_slice()),
                "{form:?} reached the front end"
            );
        }
        assert!(runner.seen(|s| !s.credentials.iter().any(|c| c.carries_identity())));
        let _ = tokio::time::timeout(Duration::from_secs(10), serving).await;
    }

    /// Acknowledges every cut hobi's agent owes, so the kernel's set retires what it can.
    fn retire(w: &World) {
        let (store, desired, view) = (&w.agents.tasks, &w.agents.desired, &w.agents.view);
        desired.refresh(store, &**view);
        let hobi = maknae_kernel::desired::Component::Agent {
            agent: super::hobi(),
            uid: HOBI_UID,
        };
        let generation = desired.member(&hobi).unwrap().borrow().generation;
        desired.acknowledged(
            &hobi,
            &maknae_proto::desired::Ack {
                epoch: desired.epoch(),
                received: generation,
                applied: maknae_proto::desired::Applied::Through(generation),
            },
        );
        desired.refresh(store, &**view);
    }

    fn kernel_set_is_empty(w: &World) -> bool {
        w.agents.desired.kernel().borrow().is_empty()
    }

    /// An agent's launch citing `task`, its request sent and the kernel's ask for its
    /// credentials read; nothing more is sent.
    async fn asked(
        w: &World,
        task: TaskId,
        records: &Arc<Records>,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
        let (mut client, serving, body) = w.agent_open("hobi", tool_run(), Some(task), records);
        common::write_frame(&mut client, &body).await.unwrap();
        let ask = tokio::time::timeout(
            Duration::from_secs(10),
            common::read_frame(&mut client, 1 << 20),
        )
        .await
        .expect("asked within the bound")
        .unwrap();
        let ask = maknae_proto::decode_response(&ask).unwrap();
        assert!(
            matches!(ask.result, RespResult::Ok(Payload::RunCredentials { .. })),
            "{ask:?} {:?}",
            tool_records(records)
        );
        (client, serving)
    }

    /// The credentials and inputs the kernel asked for.
    async fn frames(client: &mut tokio::io::DuplexStream) {
        maknae_launch_gate::credential_frame::write_credentials(
            client,
            &maknae_io::credential::LaunchCredentials::new([0; 16]),
        )
        .await
        .unwrap();
        let inputs = LaunchInputsWire {
            stdin: None,
            files: Vec::new(),
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&inputs, &mut cbor).unwrap();
        maknae_proto::write_frame(client, maknae_proto::FrameClass::LaunchInput, &cbor)
            .await
            .unwrap();
    }

    /// The last tool record's result and reason.
    fn last(records: &Records) -> (String, String) {
        let recs = tool_records(records);
        let last = recs.last().expect("a tool record");
        (last.outcome.result.clone(), last.outcome.reason.clone())
    }

    fn deny(reason: &str) -> (String, String) {
        ("deny".to_owned(), reason.to_owned())
    }

    #[tokio::test]
    async fn a_launch_whose_front_end_delays_its_frames_is_not_ordered_once_its_runs_cut_has_retired(
    ) {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (_release, script) = held_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool875-delayed");
        rootful(&mut w, &ca, &runner);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let _shared = STORE.read().await;
        let records = Records::new(0);
        let (mut client, serving) = asked(&w, id, &records).await;
        w.store().stop(&id, &Tasker::Uid(w.me)).unwrap();
        retire(&w);
        assert!(kernel_set_is_empty(&w), "the stop's cut has retired");
        frames(&mut client).await;
        let refused = answer(&mut client).await;
        assert!(unauthorized(&refused.result), "{refused:?}");
        assert_eq!(
            last(&records),
            deny("tool.invoke: the cited task is no longer working")
        );
        assert!(runner.seen(|s| s.orders.is_empty()));
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn a_launch_decided_at_a_held_run_is_not_ordered_after_the_release_and_the_next_claim() {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (_release, script) = held_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool875-held-run");
        rootful(&mut w, &ca, &runner);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let _shared = STORE.read().await;
        let records = Records::new(0);
        let (mut client, serving) = asked(&w, id, &records).await;
        w.store().mark_unenrolled(&containing(&w, &[w.me]));
        w.store().sweep();
        assert_eq!(w.store().record(&id).unwrap().state, TaskState::Held);
        w.store().release(&id, &everyone()).unwrap();
        assert_eq!(w.claimed("hobi").await, id);
        retire(&w);
        assert!(kernel_set_is_empty(&w), "the hold's cut has retired");
        frames(&mut client).await;
        let refused = answer(&mut client).await;
        assert!(unauthorized(&refused.result), "{refused:?}");
        assert_eq!(last(&records), deny("tool.invoke: stopped (task)"));
        assert!(runner.seen(|s| s.orders.is_empty()));
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .unwrap()
            .unwrap();
    }

    /// A dial to a runner that runs `then` once, as the kernel first dials its order socket.
    struct Tripping {
        inner: Arc<dyn maknae_kernel::launch_order::MemberDial>,
        then: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl maknae_kernel::launch_order::MemberDial for Tripping {
        fn order(
            &self,
        ) -> maknae_kernel::launch_order::BoxFuture<
            '_,
            Result<maknae_vault::AuthenticatedStream, maknae_kernel::launch_order::LaunchError>,
        > {
            if let Some(then) = self.then.lock().unwrap().take() {
                then();
            }
            self.inner.order()
        }

        fn relay(
            &self,
        ) -> maknae_kernel::launch_order::BoxFuture<
            '_,
            Result<tokio::net::UnixStream, maknae_kernel::launch_order::LaunchError>,
        > {
            self.inner.relay()
        }
    }

    /// `w`'s agents launch through `runner`, the task `id` stopped and its cut retired as the
    /// kernel first dials.
    fn stopped_on_dial(w: &mut World, runner: &Runner, id: TaskId) {
        let (store, desired, view) = (
            Arc::clone(&w.agents.tasks),
            Arc::clone(&w.agents.desired),
            Arc::clone(&w.agents.view),
        );
        let me = w.me;
        let then = move || {
            store.stop(&id, &Tasker::Uid(me)).unwrap();
            desired.refresh(&store, &*view);
            let hobi = maknae_kernel::desired::Component::Agent {
                agent: super::hobi(),
                uid: HOBI_UID,
            };
            let generation = desired.member(&hobi).unwrap().borrow().generation;
            desired.acknowledged(
                &hobi,
                &maknae_proto::desired::Ack {
                    epoch: desired.epoch(),
                    received: generation,
                    applied: maknae_proto::desired::Applied::Through(generation),
                },
            );
            desired.refresh(&store, &*view);
            assert!(
                desired.kernel().borrow().is_empty(),
                "the stop's cut has retired"
            );
        };
        let dial = Tripping {
            inner: runner.dial(),
            then: std::sync::Mutex::new(Some(Box::new(then))),
        };
        w.agents.launching.agents = Some(Arc::new(maknae_kernel::launch_order::RunnerTarget::new(
            maknae_vault::Audience::Agents,
            Arc::new(dial),
        )));
    }

    #[tokio::test]
    async fn credentials_are_not_delivered_to_a_launch_stopped_between_the_order_and_the_delivery()
    {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (_release, script) = held_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool875-ordered");
        rootful(&mut w, &ca, &runner);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        stopped_on_dial(&mut w, &runner, id);
        let _shared = STORE.read().await;
        let records = Records::new(0);
        let (mut client, serving) = sent(&w, id, &records).await;
        let refused = answer(&mut client).await;
        assert!(unauthorized(&refused.result), "{refused:?}");
        assert_eq!(
            last(&records),
            deny("tool.invoke: the cited task is no longer working")
        );
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(runner.seen(|s| s.orders.len()), 1, "it was ordered");
        assert!(
            runner.seen(|s| s.credentials.is_empty() && s.stdin.is_empty()),
            "the runner received no credentials and no inputs"
        );
        let outcomes: Vec<_> = records
            .snapshot()
            .into_iter()
            .filter(|r| r.action == "launch.outcome")
            .map(|r| r.outcome.reason)
            .collect();
        assert_eq!(outcomes.len(), 1, "{outcomes:?}");
    }

    #[tokio::test]
    async fn a_reattach_is_not_relayed_once_its_runs_cut_has_retired() {
        let ca = maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87);
        let (_release, script) = held_script();
        let runner = Runner::start(&ca, script);
        let mut w = tool_world("tool875-reattach-retired");
        rootful(&mut w, &ca, &runner);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let _shared = STORE.read().await;
        let invocation = orphaned(&w, &runner, id).await;
        stopped_on_dial(&mut w, &runner, id);

        let records = Records::new(0);
        let verb = Verb::ToolReattach { invocation };
        let (mut client, serving, body) = w.agent_open("hobi", verb, Some(id), &records);
        common::write_frame(&mut client, &body).await.unwrap();
        let mut seen = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(10),
            tokio::io::AsyncReadExt::read_to_end(&mut client, &mut seen),
        )
        .await
        .unwrap()
        .unwrap();
        let refused = common::read_answer(&mut seen.as_slice(), 1 << 20)
            .await
            .unwrap();
        let refused = maknae_proto::decode_response(&refused).unwrap();
        assert!(unauthorized(&refused.result), "{refused:?}");
        assert!(
            !seen.windows(16).any(|w| w == b"sentinel-874-out"),
            "no held output reaches the front end"
        );
        assert_eq!(
            last(&records),
            deny("tool.invoke: the cited task is no longer working")
        );
        assert_eq!(runner.seen(|s| s.reattaches.clone()), vec![invocation]);
        assert!(
            runner.seen(|s| !s.ups.contains(&Up::Delivered(invocation))),
            "the runner still holds the output"
        );
        tokio::time::timeout(Duration::from_secs(10), serving)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn every_request_from_a_contained_uid_or_citing_a_held_task_is_refused_at_the_pep() {
    let sentinel = "sentinel-875-pep";
    let w = world("pep-held", "user", true);
    let id = w.submit("hobi", sentinel).await;
    assert_eq!(w.claimed("hobi").await, id);
    w.store().mark_unenrolled(&containing(&w, &[w.me]));
    w.store().sweep();
    assert_eq!(w.store().record(&id).unwrap().state, TaskState::Held);
    let path = w.root.join(sentinel);
    std::fs::write(&path, sentinel).unwrap();
    let path = path.to_str().unwrap();
    let web = || Verb::WebFetch {
        url: maknae_proto::SecretText::new("https://sentinel-875-pep.example/"),
        conversation: None,
    };
    let post = Verb::BoardPost {
        post: maknae_proto::PostDraft {
            kind: maknae_proto::PostKind::Note,
            to: maknae_proto::Addressee::Board,
            in_reply_to: None,
            body: secret(sentinel),
            attachments: vec![],
        },
    };
    let report = Verb::TaskReport {
        text: secret(sentinel),
        seen_follow_ups: None,
    };
    for verb in [
        read_page(path),
        web(),
        post,
        submit("suga", sentinel),
        report,
    ] {
        assert!(w.cannot_cite("hobi", verb.clone(), id).await, "{verb:?}");
    }

    let mut w = world_in("pep-contained", "adversary", PROMPTING, PLAIN, PLAIN);
    w.agents.web = Some(Arc::new(maknae_config::WebConfig {
        proxy: "127.0.0.1:8899".parse().unwrap(),
        sites: vec![maknae_config::Site::parse("sentinel-875-pep.example").unwrap()],
        max_bytes: 65_536,
        timeout_ms: 15_000,
        search: None,
    }));
    let file = w.root.join(sentinel);
    std::fs::write(&file, sentinel).unwrap();
    let path = file.to_str().unwrap();
    for (verb, delegated) in [
        (read_page(path), Some(file.as_path())),
        (web(), None),
        (
            Verb::BoardList {
                before: None,
                new: false,
            },
            None,
        ),
        (submit("hobi", sentinel), None),
        (
            Verb::TaskList {
                agent: "hobi".into(),
                after: None,
            },
            None,
        ),
    ] {
        let records = Records::new(0);
        let raw = {
            let _shared = STORE.read().await;
            let (session, gate) = w.person_session();
            w.serve(session, gate, verb.clone(), None, &records, delegated)
                .await
        };
        let mut cursor = &raw[..];
        let frame = common::read_answer(&mut cursor, 1 << 20).await;
        let answer = frame
            .ok()
            .map(|f| maknae_proto::decode_response(&f).unwrap().result);
        assert!(
            answer.as_ref().is_none_or(unauthorized),
            "{verb:?}: {answer:?}"
        );
        assert!(
            !raw.windows(sentinel.len())
                .any(|b| b == sentinel.as_bytes()),
            "{verb:?}"
        );
        let trail = records.snapshot();
        assert!(
            trail
                .iter()
                .any(|r| r.outcome.result == "deny" && r.outcome.reason.contains("contained")),
            "{verb:?}: {:?}",
            trail.iter().map(|r| &r.outcome.reason).collect::<Vec<_>>()
        );
    }
    let egress = Arc::new(KeyPaths::default());
    let records = Records::new(0);
    let got = w
        .prompt_as_me(prompt_wiring(w.me, None, &egress), &records)
        .await;
    assert!(got.as_ref().is_none_or(unauthorized), "{got:?}");
    assert!(egress.seen().is_empty());
    assert!(records
        .snapshot()
        .iter()
        .any(|r| r.outcome.result == "deny" && r.outcome.reason.contains("contained")));
}

/// A backend that says it has been entered and holds its send until released or 5 s pass.
struct Holding {
    entered: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl maknae_kernel::Egress for Holding {
    fn ready(&self) -> Result<(), maknae_kernel::EgressFailure> {
        Ok(())
    }
    fn deadline(&self) -> Duration {
        Duration::from_secs(10)
    }
    fn send(
        &self,
        _: &maknae_kernel::DurableEgressIntent,
        _: maknae_kernel::EgressRequest,
    ) -> Result<maknae_kernel::EgressReply, maknae_kernel::EgressFailure> {
        if let Some(entered) = self.entered.lock().unwrap().take() {
            let _ = entered.send(());
        }
        let _ = self
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5));
        Ok(maknae_kernel::EgressReply {
            reply: maknae_proto::PromptReply {
                menu_bytes: 0,
                reasoning: None,
                tool_calls: vec![],
                blocks: vec![maknae_proto::ContentBlock::Text {
                    text: secret("sentinel-875-removed"),
                }],
                usage: None,
            },
        })
    }
}

#[tokio::test]
async fn a_prompt_in_flight_when_a_reload_removes_its_agent_ends_before_the_install() {
    let w = Arc::new(prompting("prompt-removed"));
    let (entered, in_send) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let egress = Arc::new(Holding {
        entered: std::sync::Mutex::new(Some(entered)),
        release: std::sync::Mutex::new(released),
    });
    let mut authority = common::authority(Some("openai")).unwrap();
    authority.agent_prefix = Some(AGENT_PREFIX.into());
    let wiring = Wiring {
        live: Arc::new(maknae_kernel::LiveConfig::new(
            Default::default(),
            Some(authority),
        )),
        egress,
        conversations: common::seeded(HOBI_UID, "/"),
    };
    let records = Records::new(0);
    let prompting = {
        let (w, records) = (Arc::clone(&w), Arc::clone(&records));
        tokio::spawn(async move { w.prompt_as_hobi(wiring, &records).await })
    };
    in_send.await.unwrap();
    let began = std::time::Instant::now();
    let got = w
        .agents
        .while_removing([(hobi(), HOBI_UID)].into(), prompting)
        .await
        .unwrap();
    assert!(
        began.elapsed() < Duration::from_secs(4),
        "the prompt ended without waiting for its send"
    );
    drop(release);
    assert!(got.as_ref().is_some_and(unauthorized), "{got:?}");
    let outcome = records
        .snapshot()
        .into_iter()
        .find(|r| r.egress.as_ref().is_some_and(|e| !e.is_intent()))
        .expect("an outcome record");
    assert_eq!(
        (
            outcome.egress.as_ref().unwrap().status,
            outcome.outcome.reason.as_str(),
            outcome.outcome.posture.as_str()
        ),
        (
            maknae_audit_append::EgressStatus::OutcomeUnknown,
            "control-stop-agent",
            "stopped"
        )
    );
}

/// Runs hobi's whole removal, its reload installed, as the prompt's write-ahead intent is
/// appended: after the prompt was decided, before its guard is first read.
struct RemovesHobiAtTheIntent {
    inner: Arc<Records>,
    w: Arc<World>,
    done: std::sync::atomic::AtomicBool,
}

impl maknae_audit_append::AuditEmit for RemovesHobiAtTheIntent {
    fn emit(
        &self,
        record: &maknae_audit_append::AuditRecord,
    ) -> impl std::future::Future<Output = Result<(), maknae_audit_append::AuditError>> + Send {
        let remove = record.egress.as_ref().is_some_and(|e| e.is_intent())
            && !self.done.swap(true, std::sync::atomic::Ordering::SeqCst);
        async move {
            if remove {
                let w = &self.w;
                w.agents
                    .while_removing([(hobi(), HOBI_UID)].into(), async {
                        std::fs::remove_file(
                            w.root
                                .join(maknae_config::AGENTS_DIR)
                                .join("hobi")
                                .join(maknae_config::ENROLLMENT_FILE),
                        )
                        .unwrap();
                        w.pdp.baseline().reload_from_file().unwrap();
                    })
                    .await;
                w.agents.desired.refresh(&w.agents.tasks, &*w.agents.view);
                assert!(w.agents.desired.kernel().borrow().is_empty());
                assert_eq!(w.agents.view.agent_uid(&hobi()), None);
            }
            self.inner.emit(record).await
        }
    }
}

#[tokio::test]
async fn a_prompt_with_no_task_whose_agent_is_removed_before_its_send_gets_nothing() {
    let w = Arc::new(prompting("prompt-removed-unseen"));
    let egress = Arc::new(KeyPaths::default());
    let records = Records::new(0);
    let emit = Arc::new(RemovesHobiAtTheIntent {
        inner: Arc::clone(&records),
        w: Arc::clone(&w),
        done: Default::default(),
    });
    let got = w
        .prompt_as_hobi(prompt_wiring(HOBI_UID, Some(AGENT_PREFIX), &egress), &emit)
        .await;
    assert!(got.as_ref().is_some_and(unauthorized), "{got:?}");
    assert_eq!(egress.seen(), Vec::<String>::new(), "nothing was sent");
    let outcome = records
        .snapshot()
        .into_iter()
        .find(|r| r.egress.as_ref().is_some_and(|e| !e.is_intent()))
        .expect("an outcome record");
    assert_eq!(
        (
            outcome.outcome.reason.as_str(),
            outcome.outcome.posture.as_str()
        ),
        ("control-stop-agent", "stopped")
    );
}

mod heartbeats {
    use super::*;

    fn add(id: &TaskId, text: &str) -> Verb {
        Verb::TaskAdd {
            task: r(id),
            text: secret(text),
            bindings: vec![],
            forge_tokens: maknae_proto::ForgeTokens::default(),
        }
    }

    fn beat(seen: u32) -> Verb {
        Verb::TaskClaim {
            seen_follow_ups: Some(seen),
        }
    }

    fn counted(w: &World) -> Vec<String> {
        w.agents.liveness.view()
    }

    #[tokio::test]
    async fn an_idle_claim_writes_no_claim_record_and_is_answered_idle() {
        let w = world("hb-idle", "user", true);
        let records = Records::new(0);
        for verb in [CLAIM, beat(0)] {
            assert_eq!(
                w.agent_with("hobi", verb.clone(), None, &records).await,
                Some(RespResult::Ok(Payload::TaskIdle)),
                "{verb:?}"
            );
        }
        assert!(reasons(&records).is_empty(), "{:?}", records.snapshot());
        assert_eq!(
            counted(&w),
            [
                "unchanged_state_poll=0".to_string(),
                "idle_claim=2".into(),
                "lease_renewal=0".into(),
                format!("seen:hobi={T0} unchanged_state_poll=0 idle_claim=2 lease_renewal=0"),
            ]
        );
    }

    #[tokio::test]
    async fn a_claim_that_takes_a_task_writes_its_intent_and_outcome() {
        let w = world("hb-takes", "user", true);
        let id = w.submit("hobi", "a").await;
        let records = Records::new(0);
        match w.agent_with("hobi", CLAIM, None, &records).await {
            Some(RespResult::Ok(Payload::TaskDelivered(_))) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(
            reasons(&records),
            ["permit intent recorded", "permit delivered"]
        );
        let delivered = records
            .snapshot()
            .into_iter()
            .find(|r| r.outcome.reason == "delivered")
            .unwrap();
        assert_eq!(
            delivered.subject.task_id.as_deref(),
            Some(id.to_string().as_str())
        );
        assert_eq!(counted(&w)[1], "idle_claim=0");
    }

    #[tokio::test]
    async fn a_heartbeat_that_only_renews_the_lease_writes_no_record_and_renews_it() {
        let w = world("hb-renews", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        w.clock.set(T0 + 60);
        let records = Records::new(0);
        let renewed = w.agent_with("hobi", beat(0), None, &records).await.unwrap();
        assert_eq!(follow_ups(renewed), (0, vec![]));
        assert!(reasons(&records).is_empty(), "{:?}", records.snapshot());
        assert_eq!(
            w.store().hot(&id).unwrap().lease_until,
            T0 + 60 + CLAIM_LEASE.as_secs() as i64
        );
        assert_eq!(counted(&w)[2], "lease_renewal=1");
        assert_eq!(
            counted(&w)[3],
            format!(
                "seen:hobi={} unchanged_state_poll=0 idle_claim=0 lease_renewal=1",
                T0 + 60
            )
        );
    }

    #[tokio::test]
    async fn a_renewal_claiming_more_than_was_handed_is_recorded_with_the_claimed_value() {
        let w = world("hb-claims-more", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        for (seen, said) in [
            (u32::MAX, "permit heartbeat: 0 follow-ups after 4294967295"),
            (3, "permit heartbeat: 0 follow-ups after 3"),
        ] {
            let records = Records::new(0);
            let renewed = w
                .agent_with("hobi", beat(seen), None, &records)
                .await
                .unwrap();
            assert_eq!(follow_ups(renewed), (seen, vec![]));
            assert_eq!(reasons(&records), [said]);
        }
        assert_eq!(counted(&w)[2], "lease_renewal=0");
    }

    #[tokio::test]
    async fn the_same_renewal_claim_repeated_writes_nothing() {
        let w = world("hb-claims-same", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let first = Records::new(0);
        w.agent_with("hobi", beat(9), None, &first).await.unwrap();
        assert_eq!(reasons(&first), ["permit heartbeat: 0 follow-ups after 9"]);
        let again = Records::new(0);
        let renewed = w.agent_with("hobi", beat(9), None, &again).await.unwrap();
        assert_eq!(follow_ups(renewed), (9, vec![]));
        assert!(reasons(&again).is_empty(), "{:?}", again.snapshot());
        assert_eq!(counted(&w)[2], "lease_renewal=1");
    }

    #[tokio::test]
    async fn a_renewal_claim_whose_append_was_refused_is_recorded_on_the_retry() {
        let w = world("hb-claims-refused", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let refusing = Records::new(2);
        assert_eq!(w.agent_with("hobi", beat(9), None, &refusing).await, None);
        let retry = Records::new(0);
        let renewed = w.agent_with("hobi", beat(9), None, &retry).await.unwrap();
        assert_eq!(follow_ups(renewed), (9, vec![]));
        assert_eq!(reasons(&retry), ["permit heartbeat: 0 follow-ups after 9"]);
        assert_eq!(counted(&w)[2], "lease_renewal=0");
    }

    #[tokio::test]
    async fn a_new_claim_of_the_task_forgets_its_last_heartbeats_claim() {
        let w = world("hb-claims-reclaim", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        let first = Records::new(0);
        w.agent_with("hobi", beat(9), None, &first).await.unwrap();
        assert_eq!(reasons(&first), ["permit heartbeat: 0 follow-ups after 9"]);
        assert_eq!(w.claimed("hobi").await, id);
        let unmoved = Records::new(0);
        w.agent_with("hobi", beat(0), None, &unmoved).await.unwrap();
        assert!(reasons(&unmoved).is_empty(), "{:?}", unmoved.snapshot());
        let again = Records::new(0);
        w.agent_with("hobi", beat(9), None, &again).await.unwrap();
        assert_eq!(reasons(&again), ["permit heartbeat: 0 follow-ups after 9"]);
    }

    #[tokio::test]
    async fn a_heartbeat_that_hands_a_follow_up_or_reports_a_close_is_recorded() {
        let w = world("hb-recorded", "user", true);
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        w.ask(add(&id, "sentinel-881-more")).await;
        let records = Records::new(0);
        let handed = w.agent_with("hobi", beat(0), None, &records).await.unwrap();
        assert_eq!(
            follow_ups(handed),
            (0, vec!["sentinel-881-more".to_string()])
        );
        assert_eq!(
            reasons(&records),
            ["permit heartbeat: 1 follow-ups after 0"]
        );
        match w.ask(Verb::TaskStop { task: r(&id) }).await {
            RespResult::Ok(Payload::TaskAcknowledged(_)) => {}
            other => panic!("{other:?}"),
        }
        let records = Records::new(0);
        match w.agent_with("hobi", beat(1), None, &records).await {
            Some(RespResult::Ok(Payload::TaskState(v))) => assert_eq!(v.task, r(&id)),
            other => panic!("{other:?}"),
        }
        assert_eq!(reasons(&records), ["permit heartbeat: the task is closed"]);
        assert_eq!(counted(&w)[2], "lease_renewal=0");
    }

    #[tokio::test]
    async fn an_unrecorded_reply_that_cannot_be_written_is_recorded_undelivered() {
        let w = world("hb-unwritten", "user", true);
        let records = Records::new(0);
        w.serve_unread(&w.pdp, "hobi", CLAIM, None, &records).await;
        let said: Vec<_> = records
            .snapshot()
            .into_iter()
            .filter(|r| r.action == "session.task")
            .map(|r| {
                (
                    r.action,
                    r.outcome.result,
                    r.outcome.reason,
                    r.outcome.posture,
                )
            })
            .collect();
        assert_eq!(
            said,
            [(
                "session.task".to_string(),
                "permit".to_string(),
                "delivery failed: response not written".to_string(),
                "undelivered".to_string()
            )]
        );
    }

    #[tokio::test]
    async fn with_the_trail_refusing_an_idle_claim_is_still_answered_and_a_follow_up_is_withheld() {
        let w = world("hb-trail-refusing", "user", true);
        let refuses_after_connect = Records::new(2);
        assert_eq!(
            w.agent_with("suga", CLAIM, None, &refuses_after_connect)
                .await,
            Some(RespResult::Ok(Payload::TaskIdle))
        );
        let id = w.submit("hobi", "a").await;
        assert_eq!(w.claimed("hobi").await, id);
        w.ask(add(&id, "sentinel-881-withheld")).await;
        let refuses_after_connect = Records::new(2);
        assert_eq!(
            w.agent_with("hobi", beat(0), None, &refuses_after_connect)
                .await,
            None
        );
        assert_eq!(
            reasons(&refuses_after_connect),
            ["permit heartbeat: 1 follow-ups after 0"]
        );
    }

    #[tokio::test]
    async fn status_shows_each_agents_last_seen_and_the_counters_to_an_admin_only() {
        let roles = "roles:\n  admin:\n    allow: [\"admin.status\", \"session.task\"]\n  user:\n    allow: [\"session.task\"]\n";
        let w = world_in("hb-status", "admin", roles, PLAIN, PLAIN);
        assert_eq!(
            w.agent("hobi", CLAIM, None).await,
            RespResult::Ok(Payload::TaskIdle)
        );
        w.clock.set(T0 + 30);
        assert_eq!(
            w.agent("suga", CLAIM, None).await,
            RespResult::Ok(Payload::TaskIdle)
        );
        let records = Records::new(0);
        match w.ask_with(Verb::AdminStatus, &records).await {
            RespResult::Ok(Payload::Status(s)) => assert_eq!(
                s.liveness,
                [
                    "unchanged_state_poll=0".to_string(),
                    "idle_claim=2".into(),
                    "lease_renewal=0".into(),
                    format!("seen:hobi={T0} unchanged_state_poll=0 idle_claim=1 lease_renewal=0"),
                    format!(
                        "seen:suga={} unchanged_state_poll=0 idle_claim=1 lease_renewal=0",
                        T0 + 30
                    ),
                ]
            ),
            other => panic!("{other:?}: {:?}", records.snapshot()),
        }
        let user = world_in("hb-status-user", "user", roles, PLAIN, PLAIN);
        assert_eq!(
            user.agent("hobi", CLAIM, None).await,
            RespResult::Ok(Payload::TaskIdle)
        );
        let records = Records::new(0);
        let refused = user.ask_with(Verb::AdminStatus, &records).await;
        assert!(unauthorized(&refused), "{refused:?}");
        let rec = records.snapshot().pop().unwrap();
        assert_eq!(
            (rec.action.as_str(), rec.outcome.result.as_str()),
            ("admin.status", "deny")
        );
    }
}

const STOP_ALL_TASK: &str = "roles:\n  user:\n    allow: [\"session.task\"]\n";
const STOP_ALL_PROMPT: &str = "roles:\n  user:\n    allow: [\"session.prompt\", \"session.new\"]\n";
const STOP_ALL_NEITHER: &str = "roles:\n  user:\n    allow: [\"board.read\"]\n";

fn stopped_all(r: &RespResult) -> maknae_proto::StoppedAllView {
    match r {
        RespResult::Ok(Payload::StoppedAll(v)) => *v,
        other => panic!("not a stop-all answer: {other:?}"),
    }
}

/// The action and result of each record the stop-all request wrote.
fn stop_all_records(records: &Records) -> Vec<(String, String, String)> {
    records
        .snapshot()
        .iter()
        .filter(|r| r.subject.task_op.as_deref() == Some("stop_all"))
        .map(|r| {
            (
                r.action.clone(),
                r.outcome.result.clone(),
                r.outcome.reason.clone(),
            )
        })
        .collect()
}

fn closed_as(w: &World, id: &TaskId) -> (TaskState, Option<TaskClose>) {
    let rec = w.store().record(id).expect("the record is kept");
    (rec.state, rec.close)
}

#[tokio::test]
async fn a_permit_under_session_task_alone_or_under_session_prompt_alone_admits_stop_all_and_a_role_with_neither_is_refused(
) {
    for (tag, roles, admitted) in [
        ("stopall_task", STOP_ALL_TASK, Some("session.task")),
        ("stopall_prompt", STOP_ALL_PROMPT, Some("session.prompt")),
        ("stopall_neither", STOP_ALL_NEITHER, None),
    ] {
        let w = world_in(tag, "user", roles, PLAIN, PLAIN);
        let t = w.mine("hobi");
        w.working(&t);
        let records = Records::new(0);
        let answer = w.ask_with(Verb::StopAll, &records).await;
        let said = stop_all_records(&records);
        match admitted {
            Some(action) => {
                let all = stopped_all(&answer);
                assert_eq!((all.stopped, all.dropped, all.aborted), (1, 0, 0), "{tag}");
                assert_eq!(
                    closed_as(&w, &t),
                    (TaskState::Closed, Some(TaskClose::Stopped))
                );
                assert_eq!(
                    said.iter()
                        .map(|(a, r, _)| (a.as_str(), r.as_str()))
                        .collect::<Vec<_>>(),
                    [(action, "permit"), (action, "permit")],
                    "{tag}: {said:?}"
                );
            }
            None => {
                assert!(unauthorized(&answer), "{tag}: {answer:?}");
                assert_eq!(closed_as(&w, &t), (TaskState::Working, None));
                assert_eq!(said.len(), 1, "{said:?}");
                assert_eq!(
                    (said[0].0.as_str(), said[0].1.as_str()),
                    ("session.prompt", "deny")
                );
            }
        }
    }
}

#[tokio::test]
async fn stop_all_never_reaches_another_uids_work() {
    let w = world("stopall_other", "user", true);
    let mine = w.mine("hobi");
    let theirs = w.anothers("suga");
    w.working(&mine);
    w.working(&theirs);
    let all = stopped_all(&w.ask(Verb::StopAll).await);
    assert_eq!(all.stopped, 1);
    assert_eq!(
        closed_as(&w, &mine),
        (TaskState::Closed, Some(TaskClose::Stopped))
    );
    assert_eq!(closed_as(&w, &theirs), (TaskState::Working, None));
    let desired = &*w.agents.desired;
    assert!(maknae_kernel::CutLog::stops_person(desired, w.me, 0));
    assert!(!maknae_kernel::CutLog::stops_person(desired, another(), 0));
}

#[tokio::test]
async fn an_agents_stop_all_is_refused_and_stops_nothing() {
    let w = world("stopall_agent", "user", true);
    let mine = w.mine("hobi");
    w.working(&mine);
    let records = Records::new(0);
    let raw = w.agent_raw("hobi", Verb::StopAll, None, &records).await;
    let mut cursor = &raw[..];
    let frame = common::read_answer(&mut cursor, 1 << 20)
        .await
        .expect("one frame");
    let resp: Response = maknae_proto::decode_response(&frame).unwrap();
    assert!(unauthorized(&resp.result), "{:?}", resp.result);
    assert_eq!(
        stop_all_records(&records)
            .into_iter()
            .map(|(_, r, why)| (r, why))
            .collect::<Vec<_>>(),
        [("deny".to_string(), "not a person".to_string())]
    );
    assert_eq!(closed_as(&w, &mine), (TaskState::Working, None));
    let desired = &*w.agents.desired;
    assert!(!maknae_kernel::CutLog::stops_person(
        desired,
        HOBI_UID,
        u64::MAX
    ));
    assert!(!maknae_kernel::CutLog::stops_person(desired, w.me, 0));
}

#[tokio::test]
async fn a_new_submission_and_a_new_launch_right_after_the_reply_are_admitted() {
    let w = world("stopall_after", "user", true);
    w.agents
        .desired
        .reconcile([maknae_kernel::desired::Component::Egress].into());
    let before = w.submit("hobi", "before").await;
    let all = stopped_all(&w.ask(Verb::StopAll).await);
    assert_eq!(all.dropped, 1);
    assert!(all.applied, "a member with no session is not waited for");
    let owed = w
        .agents
        .desired
        .member(&maknae_kernel::desired::Component::Egress)
        .unwrap()
        .borrow()
        .stopped
        .iter()
        .any(
            |r| matches!(r, maknae_proto::desired::Resource::UserWork { uid, .. } if *uid == w.me),
        );
    assert!(owed, "the member is still owed the stop");
    let after = w.submit("hobi", "after").await;
    assert_eq!(
        closed_as(&w, &before),
        (TaskState::Closed, Some(TaskClose::Dropped))
    );
    assert_eq!(w.store().record(&after).unwrap().state, TaskState::Queued);
}

#[tokio::test]
async fn a_stop_all_a_connected_member_has_not_applied_is_answered_not_applied_at_the_bound() {
    let w = world("stopall_unapplied", "user", true);
    let egress = maknae_kernel::desired::Component::Egress;
    w.agents.desired.reconcile([egress.clone()].into());
    w.agents.desired.connect_for_test(&[egress].into());
    let began = tokio::time::Instant::now();
    let all = stopped_all(&w.ask(Verb::StopAll).await);
    assert!(!all.applied);
    assert!(
        began.elapsed() >= Duration::from_secs(2),
        "{:?}",
        began.elapsed()
    );
}

type StopAllPdp = maknae_kernel::Composition<maknae_authz_basic::HermeticAuthorizer>;

/// How a person's `stop_all` is decided; every other request goes to the real PDP.
enum Rig {
    /// Permitted under either action with an obligation the kernel cannot honour.
    Obliges,
    /// `Indeterminate` under `session.task`.
    Indeterminate,
    /// A panic under `session.task`.
    Panics,
    /// Under `session.task`, no answer until the sender is dropped.
    Blocks(std::sync::Mutex<std::sync::mpsc::Receiver<()>>),
}

struct RiggedStopAll(Arc<StopAllPdp>, Rig);

impl RiggedStopAll {
    fn decided(&self, req: &maknae_security::Request) -> maknae_security::Decided {
        let stop_all = matches!(
            req.context.0.get(maknae_security::CONTEXT_TASK_OP),
            Some(maknae_security::AttrValue::Str(op)) if op == "stop_all"
        );
        let real = || maknae_security::Authorizer::decide_cited(&*self.0, req);
        if !stop_all {
            return real();
        }
        let under_task = req.action.0 == "session.task";
        match &self.1 {
            Rig::Obliges => {}
            Rig::Indeterminate if under_task => {
                return maknae_security::Decided {
                    verdict: maknae_security::Verdict::Indeterminate,
                    role: Some("user"),
                    rule: None,
                }
            }
            Rig::Panics if under_task => panic!("sentinel-881-operand-panic"),
            Rig::Blocks(until) if under_task => {
                let _ = until.lock().unwrap().recv_timeout(Duration::from_secs(30));
                return real();
            }
            Rig::Indeterminate | Rig::Panics | Rig::Blocks(_) => return real(),
        }
        let obligation = |id: &str| maknae_security::Obligation {
            id: id.into(),
            params: maknae_security::Attributes::new(),
        };
        maknae_security::Decided {
            verdict: maknae_security::Verdict::Permit {
                obligations: vec![obligation("audit"), obligation("sentinel-881-ob")],
            },
            role: Some("user"),
            rule: None,
        }
    }
}

impl maknae_security::Authorizer for RiggedStopAll {
    fn decide(&self, req: &maknae_security::Request) -> maknae_security::Verdict {
        self.decided(req).verdict
    }
    fn decide_reporting_role(
        &self,
        req: &maknae_security::Request,
    ) -> (maknae_security::Verdict, Option<&'static str>) {
        let d = self.decided(req);
        (d.verdict, d.role)
    }
    fn decide_cited(&self, req: &maknae_security::Request) -> maknae_security::Decided {
        self.decided(req)
    }
    fn decide_cited_all(&self, reqs: &[maknae_security::Request]) -> Vec<maknae_security::Decided> {
        reqs.iter().map(|r| self.decided(r)).collect()
    }
    fn subjects(&self) -> Option<Vec<maknae_security::SubjectBinding>> {
        self.0.subjects()
    }
    fn backend_name(&self) -> String {
        self.0.backend_name()
    }
}

impl maknae_kernel::CatalogNow for RiggedStopAll {
    fn catalog_now(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Result<
        Arc<maknae_authz_basic::catalog::SubjectCatalog>,
        maknae_authz_basic::catalog::CatalogError,
    > {
        self.0.catalog_now(uid, forges)
    }
    fn catalog_stamp(
        &self,
        uid: u32,
        forges: &maknae_config::ForgeSet,
    ) -> Option<maknae_proto::CatalogDigest> {
        self.0.catalog_stamp(uid, forges)
    }
    fn forge_credentials(&self, agent_uid: u32) -> Vec<maknae_proto::CredentialRef> {
        self.0.forge_credentials(agent_uid)
    }
}

impl maknae_kernel::SensitiveNow for RiggedStopAll {
    fn sensitive_now(&self) -> Arc<maknae_config::SensitiveList> {
        self.0.sensitive_now()
    }
}

#[tokio::test]
async fn a_stop_all_permitted_only_with_an_obligation_the_kernel_cannot_honour_stops_nothing() {
    let w = world("stopall_obliged", "user", true);
    let t = w.mine("hobi");
    w.working(&t);
    let records = Records::new(0);
    let (session, gate) = w.person_session();
    let raw = {
        let _shared = STORE.read().await;
        w.serve_as(
            Arc::new(RiggedStopAll(Arc::clone(&w.pdp), Rig::Obliges)),
            session,
            gate,
            request_body(Verb::StopAll, None),
            &records,
            None,
            w.wiring(),
        )
        .await
    };
    let mut cursor = &raw[..];
    let frame = common::read_answer(&mut cursor, 1 << 20)
        .await
        .expect("one frame");
    let resp: Response = maknae_proto::decode_response(&frame).unwrap();
    assert!(unauthorized(&resp.result), "{:?}", resp.result);
    assert_eq!(
        stop_all_records(&records),
        [(
            "session.prompt".to_string(),
            "deny".to_string(),
            "unhonorable obligation: sentinel-881-ob".to_string()
        )]
    );
    assert_eq!(closed_as(&w, &t), (TaskState::Working, None));
    assert!(!maknae_kernel::CutLog::stops_person(
        &*w.agents.desired,
        w.me,
        0
    ));
}

impl World {
    /// A person's connection, accepted and stamped, on which nothing has been sent yet.
    /// A person's connection the kernel has accepted and not yet begun to serve.
    fn accepting(
        &self,
        records: &Arc<Records>,
    ) -> (
        tokio::io::DuplexStream,
        std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    ) {
        let (session, gate) = self.person_session();
        let wiring = self.wiring();
        let (client, server) = tokio::io::duplex(1 << 20);
        let serving = maknae_kernel::handle_with_attempt_caps(
            server,
            Some("spiffe://d/plane/cli".into()),
            Arc::new(session),
            gate,
            Arc::clone(records),
            self.cfg.clone(),
            serde_json::json!({}),
            Arc::clone(&self.pdp),
            wiring.live,
            Arc::new("basic+ceiling".into()),
            Arc::new("US".into()),
            Arc::new("ml-dsa-87".to_string()),
            Arc::new(None),
            wiring.egress,
            Duration::from_secs(2),
            maknae_io::DelegatedFds::new(4),
            common::no_baseline(),
            maknae_kernel::AttemptCaps::default(),
            wiring.conversations,
            self.agents.clone(),
        );
        (client, serving)
    }

    async fn accepted(
        &self,
        records: &Arc<Records>,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<()>) {
        let (client, serving) = self.accepting(records);
        let serving = tokio::spawn(serving);
        let admitted = tokio::time::Instant::now() + Duration::from_secs(5);
        while records.snapshot().is_empty() {
            assert!(
                tokio::time::Instant::now() < admitted,
                "no admission record"
            );
            tokio::task::yield_now().await;
        }
        (client, serving)
    }
}

#[tokio::test]
async fn a_connection_accepted_before_a_committed_stop_all_is_stopped_and_one_after_it_is_served() {
    use tokio::io::AsyncReadExt;
    let w = world("stopall_stamp", "user", true);
    let records = Records::new(0);
    let (mut before, serving) = {
        let _shared = STORE.read().await;
        w.accepted(&records).await
    };
    stopped_all(&w.ask(Verb::StopAll).await);

    common::write_frame(&mut before, &request_body(submit("hobi", "before"), None))
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), before.read_to_end(&mut raw))
        .await
        .expect("the daemon closes within 5s")
        .unwrap();
    serving.await.unwrap();
    let mut cursor = &raw[..];
    let frame = common::read_answer(&mut cursor, 1 << 20)
        .await
        .expect("one frame");
    let resp: Response = maknae_proto::decode_response(&frame).unwrap();
    assert!(unauthorized(&resp.result), "{:?}", resp.result);
    let said = reasons(&records);
    assert!(
        said.iter()
            .any(|r| r.ends_with("stopped (control-stop-user-work)")),
        "{said:?}"
    );

    let after = w.submit("hobi", "after").await;
    assert_eq!(w.store().record(&after).unwrap().state, TaskState::Queued);
}

#[tokio::test]
async fn a_connection_whose_admission_is_recorded_after_a_stop_all_it_came_before_is_stopped() {
    use tokio::io::AsyncReadExt;
    let w = world("stopall_admission", "user", true);
    let records = Records::new(0);
    let (mut before, serving) = w.accepting(&records);
    common::write_frame(&mut before, &request_body(submit("hobi", "before"), None))
        .await
        .unwrap();
    stopped_all(&w.ask(Verb::StopAll).await);

    let _shared = STORE.read().await;
    tokio::time::timeout(Duration::from_secs(5), serving)
        .await
        .expect("the daemon closes within 5s");
    let mut raw = Vec::new();
    before.read_to_end(&mut raw).await.unwrap();
    let frame = common::read_answer(&mut &raw[..], 1 << 20)
        .await
        .expect("one frame");
    let resp: Response = maknae_proto::decode_response(&frame).unwrap();
    assert!(unauthorized(&resp.result), "{:?}", resp.result);
    let said = reasons(&records);
    assert!(
        said.iter()
            .any(|r| r.ends_with("stopped (control-stop-user-work)")),
        "{said:?}"
    );
}

#[tokio::test]
async fn a_fault_at_the_first_decision_of_a_stop_all_is_recorded_before_the_second_permits_it() {
    let (release, blocked) = std::sync::mpsc::channel();
    for (tag, rig, why) in [
        (
            "stopall_indeterminate",
            Rig::Indeterminate,
            maknae_security::INDETERMINATE_BLOCKS,
        ),
        (
            "stopall_panics",
            Rig::Panics,
            maknae_security::INDETERMINATE_BLOCKS,
        ),
        (
            "stopall_blocks",
            Rig::Blocks(std::sync::Mutex::new(blocked)),
            "authorization decision timed out",
        ),
    ] {
        let w = world_in(tag, "user", STOP_ALL_PROMPT, PLAIN, PLAIN);
        let t = w.mine("hobi");
        w.working(&t);
        let records = Records::new(0);
        let (session, gate) = w.person_session();
        let raw = {
            let _shared = STORE.read().await;
            w.serve_as(
                Arc::new(RiggedStopAll(Arc::clone(&w.pdp), rig)),
                session,
                gate,
                request_body(Verb::StopAll, None),
                &records,
                None,
                w.wiring(),
            )
            .await
        };
        let mut cursor = &raw[..];
        let frame = common::read_answer(&mut cursor, 1 << 20)
            .await
            .expect("one frame");
        let resp: Response = maknae_proto::decode_response(&frame).unwrap();
        assert!(
            matches!(resp.result, RespResult::Ok(_)),
            "{tag}: {:?}",
            resp.result
        );
        let said = stop_all_records(&records);
        assert_eq!(
            said.iter()
                .map(|(a, r, why)| (a.as_str(), r.as_str(), why.as_str()))
                .take(2)
                .collect::<Vec<_>>(),
            [
                ("session.task", "deny", why),
                ("session.prompt", "permit", "intent recorded")
            ],
            "{tag}: {said:?}"
        );
        assert_eq!(said.len(), 3, "{tag}: {said:?}");
        assert_eq!(
            records.snapshot()[1].outcome.reason,
            why,
            "{tag}: the fault is the record after admission"
        );
        assert_eq!(
            closed_as(&w, &t),
            (TaskState::Closed, Some(TaskClose::Stopped))
        );
    }
    drop(release);
}

#[tokio::test]
async fn a_stop_all_whose_fault_record_cannot_be_written_stops_nothing() {
    let w = world_in(
        "stopall_fault_unrecorded",
        "user",
        STOP_ALL_PROMPT,
        PLAIN,
        PLAIN,
    );
    let t = w.mine("hobi");
    w.working(&t);
    let records = Records::new(2);
    let (session, gate) = w.person_session();
    let raw = {
        let _shared = STORE.read().await;
        w.serve_as(
            Arc::new(RiggedStopAll(Arc::clone(&w.pdp), Rig::Indeterminate)),
            session,
            gate,
            request_body(Verb::StopAll, None),
            &records,
            None,
            w.wiring(),
        )
        .await
    };
    assert_eq!(
        stop_all_records(&records),
        [(
            "session.task".to_string(),
            "deny".to_string(),
            maknae_security::INDETERMINATE_BLOCKS.to_string()
        )],
        "only the fault, whose append failed"
    );
    assert!(raw.is_empty(), "{raw:?}");
    assert_eq!(closed_as(&w, &t), (TaskState::Working, None));
}

const NO_ACCOUNT: &str = "the task's root tasker has no account";

/// The records naming the removed uid: result, reason, posture and cited task, in order.
fn removal(records: &Records, uid: u32) -> Vec<(String, String, String, Option<String>)> {
    let named = format!("uid:{uid}");
    records
        .snapshot()
        .iter()
        .filter(|r| r.object.as_deref() == Some(&*named))
        .map(|r| {
            assert!(r.subject.tasker.is_some(), "{r:?}");
            (
                r.outcome.result.clone(),
                r.outcome.reason.clone(),
                r.outcome.posture.clone(),
                r.subject.task_id.clone(),
            )
        })
        .collect()
}

fn told_of_work(w: &World, c: &maknae_kernel::desired::Component, of: u32) -> bool {
    w.agents
        .desired
        .member(c)
        .unwrap()
        .borrow()
        .stopped
        .iter()
        .any(|r| matches!(r, maknae_proto::desired::Resource::UserWork { uid, .. } if *uid == of))
}

#[tokio::test]
async fn a_cited_request_whose_root_has_no_account_is_refused_and_all_their_work_stops() {
    use maknae_kernel::desired::Component;
    let w = world("removed_root", "user", true);
    let routed = [
        Component::PersonHelper(OTHER),
        Component::Runner(maknae_vault::Audience::People),
        Component::Egress,
        Component::Proxy,
    ];
    let own = Component::Agent {
        agent: hobi(),
        uid: HOBI_UID,
    };
    w.agents
        .desired
        .reconcile(routed.iter().cloned().chain([own.clone()]).collect());
    let cited = w.theirs("hobi");
    w.working(&cited);
    let elsewhere = w.theirs("suga");
    w.working(&elsewhere);
    let queued = w.theirs("suga");
    let mine = w.mine("suga");
    w.working(&mine);
    w.directory
        .answer(OTHER, maknae_io::account::Presence::Absent);
    let before = w.control.commits().len();
    let records = Records::new(0);

    let answer = w
        .agent_with("hobi", Verb::Ping, Some(cited), &records)
        .await
        .expect("an answer");

    assert!(unauthorized(&answer), "{answer:?}");
    let s = |v: &str| v.to_string();
    assert_eq!(
        removal(&records, OTHER),
        [
            (
                s("deny"),
                s(NO_ACCOUNT),
                s("unauthorized"),
                Some(cited.to_string())
            ),
            (
                s("deny"),
                s("stopped 2, dropped 1, withdrew 0"),
                s("unauthorized"),
                Some(cited.to_string())
            ),
        ]
    );
    assert_eq!(w.directory.asked(), [OTHER]);
    let stopped = (TaskState::Closed, Some(TaskClose::Stopped));
    assert_eq!(closed_as(&w, &cited), stopped);
    assert_eq!(closed_as(&w, &elsewhere), stopped);
    assert_eq!(
        closed_as(&w, &queued),
        (TaskState::Closed, Some(TaskClose::Dropped))
    );
    assert_eq!(closed_as(&w, &mine), (TaskState::Working, None));
    let commits = w.control.commits();
    assert!(commits.len() > before, "{commits:?}");
    assert!(
        commits[before..]
            .iter()
            .all(|i| *i == maknae_kernel::desired::Initiator::Kernel),
        "{commits:?}"
    );
    for c in &routed {
        assert!(told_of_work(&w, c, OTHER), "{c:?}");
    }
    assert!(!told_of_work(&w, &own, OTHER));
}

/// Which record of a removed person's cited request is the deny, counted from one.
async fn removal_deny_position(name: &str) -> usize {
    let probe = world(name, "user", true);
    let cited = probe.theirs("hobi");
    probe.working(&cited);
    probe
        .directory
        .answer(OTHER, maknae_io::account::Presence::Absent);
    let records = Records::new(0);
    probe
        .agent_with("hobi", Verb::Ping, Some(cited), &records)
        .await;
    1 + records
        .snapshot()
        .iter()
        .position(|r| r.outcome.reason == NO_ACCOUNT)
        .expect("the deny record")
}

#[tokio::test]
async fn a_removal_whose_outcome_cannot_be_recorded_is_not_answered() {
    let nth = removal_deny_position("removed_outcome_probe").await + 1;
    let w = world("removed_outcome_unrecorded", "user", true);
    let cited = w.theirs("hobi");
    w.working(&cited);
    w.directory
        .answer(OTHER, maknae_io::account::Presence::Absent);
    let records = Records::new(nth);

    let raw = w.agent_raw("hobi", Verb::Ping, Some(cited), &records).await;

    assert!(raw.is_empty(), "{raw:?}");
    assert_eq!(
        closed_as(&w, &cited),
        (TaskState::Closed, Some(TaskClose::Stopped))
    );
}

#[tokio::test]
async fn a_removal_the_store_cannot_prove_is_recorded_as_outcome_unknown() {
    let w = world("removed_unproven", "user", true);
    let cited = w.theirs("hobi");
    w.working(&cited);
    w.directory
        .answer(OTHER, maknae_io::account::Presence::Absent);
    w.control
        .fail(Some(maknae_kernel::task_store::StoreError::Io(
            "the disk is gone".into(),
        )));
    let records = Records::new(0);

    let answer = w
        .agent_with("hobi", Verb::Ping, Some(cited), &records)
        .await
        .expect("an answer");

    assert!(unauthorized(&answer), "{answer:?}");
    let recs = removal(&records, OTHER);
    assert_eq!(recs.len(), 2, "{recs:?}");
    assert!(
        recs[1]
            .1
            .starts_with("outcome unknown: the stop is not stored"),
        "{recs:?}"
    );
    assert_eq!(recs[1].2, "unavailable");
}

#[tokio::test]
async fn a_removal_whose_deny_record_cannot_be_written_stops_nothing() {
    let nth = removal_deny_position("removed_probe").await;

    let w = world("removed_unrecorded", "user", true);
    let cited = w.theirs("hobi");
    w.working(&cited);
    let queued = w.theirs("suga");
    w.directory
        .answer(OTHER, maknae_io::account::Presence::Absent);
    let before = w.control.commits().len();
    let records = Records::new(nth);
    let raw = w.agent_raw("hobi", Verb::Ping, Some(cited), &records).await;

    assert!(raw.is_empty(), "{raw:?}");
    assert_eq!(records.snapshot().len(), nth, "nothing after the deny");
    assert_eq!(closed_as(&w, &cited), (TaskState::Working, None));
    assert_eq!(closed_as(&w, &queued), (TaskState::Queued, None));
    assert_eq!(w.control.commits().len(), before);
}

#[tokio::test]
async fn a_directory_outage_stops_nothing_and_the_request_is_served() {
    let w = world("outage_root", "user", true);
    let cited = w.theirs("hobi");
    w.working(&cited);
    w.directory
        .answer(OTHER, maknae_io::account::Presence::Unknown);
    let before = w.control.commits().len();
    let records = Records::new(0);

    let answer = w
        .agent_with("hobi", Verb::Ping, Some(cited), &records)
        .await
        .expect("an answer");

    assert!(matches!(answer, RespResult::Ok(_)), "{answer:?}");
    assert_eq!(w.directory.asked(), [OTHER]);
    assert!(removal(&records, OTHER).is_empty());
    assert_eq!(closed_as(&w, &cited), (TaskState::Working, None));
    assert_eq!(w.control.commits().len(), before);
    assert!(!maknae_kernel::CutLog::stops_person(
        &*w.agents.desired,
        OTHER,
        0
    ));
}

#[tokio::test]
async fn nothing_of_a_removed_person_is_deleted() {
    let w = world("removed_kept", "user", true);
    let reported = w.theirs("suga");
    w.working(&reported);
    w.report(&reported, "sentinel-881-kept-report");
    let cited = w.theirs("hobi");
    w.working(&cited);
    let partition = w.root.join("tasks").join("users").join(OTHER.to_string());
    std::fs::create_dir_all(&partition).unwrap();
    std::fs::write(partition.join("notes"), "sentinel-881-kept-file").unwrap();
    let name = maknae_kernel::task_store::name_of(&reported);
    let on_disk = w.blobs.records().get(&name).cloned();
    assert!(on_disk.is_some());
    w.directory
        .answer(OTHER, maknae_io::account::Presence::Absent);

    let answer = w.agent("hobi", Verb::Ping, Some(cited)).await;

    assert!(unauthorized(&answer), "{answer:?}");
    assert_eq!(
        closed_as(&w, &cited),
        (TaskState::Closed, Some(TaskClose::Stopped))
    );
    assert_eq!(w.blobs.records().get(&name), on_disk.as_ref());
    let rec = w.store().record(&reported).unwrap();
    assert_eq!(rec.state, TaskState::Reported);
    assert_eq!(
        rec.report.map(|(r, _)| r.expose().to_owned()).as_deref(),
        Some("sentinel-881-kept-report")
    );
    assert!(w.blobs.has(&maknae_kernel::task_store::name_of(&cited)));
    assert_eq!(
        std::fs::read_to_string(partition.join("notes")).unwrap(),
        "sentinel-881-kept-file"
    );
}

#[tokio::test]
async fn a_person_whose_work_is_idle_is_not_looked_up() {
    let w = world("idle_root", "user", true);
    let queued = w.theirs("hobi");
    w.directory
        .answer(OTHER, maknae_io::account::Presence::Absent);

    assert!(matches!(
        w.agent("hobi", Verb::Ping, None).await,
        RespResult::Ok(_)
    ));

    assert!(w.directory.asked().is_empty());
    assert_eq!(w.store().record(&queued).unwrap().state, TaskState::Queued);
}

#[tokio::test]
async fn an_agent_rooted_task_asks_for_no_account() {
    let w = world("agent_root", "user", true);
    let cited = w.insert(
        "hobi",
        HOBI_UID,
        Tasker::Agent {
            agent: "suga".into(),
            uid: SUGA_UID,
        },
    );
    w.working(&cited);
    w.directory
        .answer(SUGA_UID, maknae_io::account::Presence::Absent);

    let answer = w.agent("hobi", Verb::Ping, Some(cited)).await;

    assert!(matches!(answer, RespResult::Ok(_)), "{answer:?}");
    assert!(w.directory.asked().is_empty());
    assert_eq!(closed_as(&w, &cited), (TaskState::Working, None));
}
