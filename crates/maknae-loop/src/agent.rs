//! The agent host's plane (#629): the loop's [`LoopPlane`] with the task verbs,
//! the signature check and the persona reads the task driver asks for.
use crate::catalog::{CatalogFetchError, CatalogHolder};
use crate::keys::KeySupply;
use crate::own_credentials::OwnCredentials;
use crate::plane::{Dial, LoopPlane, PlaneDial};
use crate::tasker::TaskerError;
use maknae_agent::call::ConfiguredCall;
use maknae_agent::hints::Forge;
use maknae_agent::plane::{
    ConfiguredOutcome, DeleteOutcome, ListOutcome, MkdirOutcome, Plane, PlaneError, ReadBasis,
    ReadOutcome, StatOutcome, ToolFormsOutcome, WriteOutcome,
};
use maknae_agent::task::{BeatAnswer, ClaimAnswer, ReportOutcome, TaskerFail};
use maknae_agent::task_driver::{DriverEvent, PersonaAt, TaskPlane, Unverified, VerifyClass};
use maknae_config::AgentId;
use maknae_graph::graph::Graph;
use maknae_io::{
    AnchorRequired, DescendantRequired, IoError, IoKind, StrategyPref, TargetRequired, Zeroizing,
};
use maknae_proto::{
    BindingRequest, Bytes, ConversationId, ConversationView, SecretText, SignedAddendum,
    SignedTask, TaskCursor, TaskId, TaskRef, TaskReportPage, TaskView, Turn,
};
use maknae_vault::ControlTrust;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

pub const PERSONA_MAX_BYTES: u64 = 64 * 1024;

/// What a delivered task's kernel signature is checked against.
pub struct TaskTrust {
    pub trust: Arc<ControlTrust>,
    pub trust_domain: String,
    pub agent: AgentId,
}

impl TaskTrust {
    pub fn verify(
        &self,
        signed: &Bytes,
        now: Result<std::time::Duration, String>,
    ) -> Result<SignedTask, Unverified> {
        let task: SignedTask =
            ciborium::from_reader(signed.0.as_slice()).map_err(|_| Unverified::Undecodable)?;
        let now = now.map_err(|_| Unverified::Failed {
            task: task.task.task_id,
            class: crate::task::verify_class(maknae_vault::task_sig::TaskSignatureError::NotKernel),
        })?;
        maknae_vault::task_sig::verify_task(
            &self.trust,
            &self.trust_domain,
            &self.agent,
            &task,
            now,
        )
        .map_err(|e| Unverified::Failed {
            task: task.task.task_id,
            class: crate::task::verify_class(e),
        })?;
        Ok(task)
    }

    pub fn verify_addendum(
        &self,
        task: &TaskId,
        signed: &Bytes,
        now: Result<std::time::Duration, String>,
    ) -> Result<SignedAddendum, VerifyClass> {
        use maknae_vault::task_sig::TaskSignatureError;
        let added: SignedAddendum = ciborium::from_reader(signed.0.as_slice())
            .map_err(|_| crate::task::verify_class(TaskSignatureError::Encoding))?;
        let now = now.map_err(|_| crate::task::verify_class(TaskSignatureError::NotKernel))?;
        maknae_vault::task_sig::verify_addendum(&self.trust, &self.trust_domain, task, &added, now)
            .map_err(crate::task::verify_class)?;
        Ok(added)
    }
}

/// The admin persona is root-owned and read here. A home or partition persona the
/// model can write is only checked here; its text is read through the kernel.
pub trait PersonaRead: Send {
    fn etc(&mut self) -> Result<Option<SecretText>, String>;
    /// Whether `rel`, under the agent's home, is present and fit to read.
    fn present(&mut self, rel: &Path) -> Result<bool, String>;
    fn home(&self) -> &Path;
}

/// `/etc` through the root-owned agent reader; a home or partition copy is fit to
/// read only when the agent's own account owns it and no one else can write it.
pub struct PersonaFiles {
    pub config_dir: PathBuf,
    pub agent: AgentId,
    pub home: PathBuf,
    pub owner: u32,
}

impl PersonaRead for PersonaFiles {
    fn etc(&mut self) -> Result<Option<SecretText>, String> {
        maknae_config::read_persona(&self.config_dir, &self.agent)
            .map(|p| p.map(SecretText::from))
            .map_err(|e| e.to_string())
    }

    fn present(&mut self, rel: &Path) -> Result<bool, String> {
        let dir = AnchorRequired {
            owner: Some(self.owner),
            mode_mask: Some(0o022),
        };
        let desc = rel
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|_| DescendantRequired {
                owner: Some(self.owner),
                mode_mask: Some(0o022),
            });
        let target = TargetRequired {
            owner: Some(self.owner),
            mode_mask: Some(0o022),
            nlink_exactly_one: true,
            regular_file: true,
            max_bytes: Some(PERSONA_MAX_BYTES),
        };
        let full = self.home.join(rel);
        let read = maknae_io::open_anchor(&self.home, dir, StrategyPref::Auto)
            .and_then(|anchor| anchor.read(rel, desc, target));
        match read {
            Ok(_) => Ok(true),
            Err(IoError::Io {
                kind: IoKind::NotFound,
                path,
            }) if path == full => Ok(false),
            Err(e) => Err(format!("{}: {e}", full.display())),
        }
    }

    fn home(&self) -> &Path {
        &self.home
    }
}

fn text(mut bytes: Zeroizing<Vec<u8>>) -> Result<SecretText, String> {
    String::from_utf8(std::mem::take(&mut *bytes))
        .map(|s| SecretText::from(Zeroizing::new(s)))
        .map_err(|e| {
            drop(Zeroizing::new(e.into_bytes()));
            "the persona is not UTF-8".to_string()
        })
}

pub struct AgentPlane<K: KeySupply + OwnCredentials, R: PersonaRead, D: Dial = PlaneDial> {
    plane: LoopPlane<K, D>,
    trust: TaskTrust,
    personas: R,
    note: Box<dyn FnMut(DriverEvent) + Send>,
    catalog: CatalogHolder,
}

impl<K: KeySupply + OwnCredentials, R: PersonaRead, D: Dial> AgentPlane<K, R, D> {
    pub fn new(
        plane: LoopPlane<K, D>,
        trust: TaskTrust,
        personas: R,
        note: Box<dyn FnMut(DriverEvent) + Send>,
    ) -> Self {
        AgentPlane {
            plane,
            trust,
            personas,
            note,
            catalog: CatalogHolder::default(),
        }
    }

    pub fn catalog(&self) -> Option<Arc<Graph>> {
        self.catalog.current()
    }
}

impl<K: KeySupply + OwnCredentials, R: PersonaRead, D: Dial> Plane for AgentPlane<K, R, D> {
    async fn is_configured(&mut self, entry: &str) -> bool {
        self.catalog
            .current()
            .is_some_and(|g| maknae_graph::catalog::entries(&g).contains(&entry))
    }
    async fn configured(
        &mut self,
        conversation: &str,
        cwd: Option<&Path>,
        stop: &AtomicBool,
        call: ConfiguredCall,
    ) -> ConfiguredOutcome {
        let catalog = self.catalog.current();
        let inputs = crate::launch::launch_inputs(catalog.as_deref(), &call);
        self.plane
            .launch_ordered(conversation, cwd, stop, call, inputs)
            .await
    }
    async fn open(
        &mut self,
        cwd: &Path,
        scope: &maknae_agent::plane::OpenScope,
    ) -> Result<maknae_agent::plane::Opened, PlaneError> {
        self.plane.open(cwd, scope).await
    }
    async fn close(
        &mut self,
        conversation: &ConversationId,
    ) -> Result<ConversationView, PlaneError> {
        self.plane.close(conversation).await
    }
    async fn prompt(
        &mut self,
        conversation: &str,
        turns: &[Turn],
    ) -> Result<maknae_proto::PromptReply, PlaneError> {
        self.plane.prompt(conversation, turns).await
    }
    async fn read(
        &mut self,
        conversation: &str,
        path: &str,
        page: maknae_proto::PageRequest,
    ) -> ReadOutcome {
        self.plane.read(conversation, path, page).await
    }
    async fn write(
        &mut self,
        conversation: &str,
        path: &str,
        content: &[u8],
        basis: ReadBasis,
    ) -> WriteOutcome {
        self.plane.write(conversation, path, content, basis).await
    }
    async fn list(&mut self, conversation: &str, path: &str, after: Option<&str>) -> ListOutcome {
        self.plane.list(conversation, path, after).await
    }
    async fn stat(&mut self, conversation: &str, path: &str) -> StatOutcome {
        self.plane.stat(conversation, path).await
    }
    async fn mkdir(&mut self, conversation: &str, path: &str) -> MkdirOutcome {
        Plane::mkdir(&mut self.plane, conversation, path).await
    }
    async fn delete(&mut self, conversation: &str, path: &str, recursive: bool) -> DeleteOutcome {
        Plane::delete(&mut self.plane, conversation, path, recursive).await
    }
    async fn tool_forms(&mut self, conversation: &str, entry: Option<&str>) -> ToolFormsOutcome {
        self.plane.tool_forms(conversation, entry).await
    }
    async fn web_fetch(
        &mut self,
        conversation: &str,
        url: &str,
        stop: &AtomicBool,
    ) -> maknae_agent::plane::WebOutcome {
        self.plane.web_fetch(conversation, url, stop).await
    }
    async fn web_search(
        &mut self,
        conversation: &str,
        query: &str,
        stop: &AtomicBool,
    ) -> maknae_agent::plane::WebOutcome {
        self.plane.web_search(conversation, query, stop).await
    }
    fn take_diagnostics(&mut self) -> Vec<String> {
        self.plane.take_diagnostics()
    }
}

impl<K: KeySupply + OwnCredentials, R: PersonaRead, D: Dial> TaskPlane for AgentPlane<K, R, D> {
    async fn claim(&mut self) -> Result<ClaimAnswer, String> {
        if !self.plane.keys().live() {
            return Ok(ClaimAnswer::Idle);
        }
        let tasks = self.plane.tasks();
        let (answer, stamp) = tasks.claim_stamped().await?;
        if self.catalog.should_fetch(stamp) {
            match tasks.tool_catalog().await {
                Ok(view) => {
                    let _rejected = self.catalog.accept(view);
                }
                Err(CatalogFetchError::NoReply(_)) => self.catalog.fetch_failed(),
                Err(CatalogFetchError::Refused(_)) => self.catalog.refused(),
            }
        }
        Ok(answer)
    }
    async fn heartbeat(&mut self, seen: u32) -> Result<BeatAnswer, String> {
        self.plane.tasks().heartbeat(seen).await
    }
    async fn report(
        &mut self,
        text: SecretText,
        seen: Option<u32>,
    ) -> Result<ReportOutcome, String> {
        self.plane.tasks().report(text, seen).await
    }
    fn cite(&mut self, task: Option<TaskId>) {
        self.plane.cite(task);
    }
    async fn make_partition_dir(&mut self, path: &str) -> WriteOutcome {
        self.plane.mkdir(path, true, None).await
    }
    async fn store_report(
        &mut self,
        conversation: &str,
        path: &str,
        content: &[u8],
    ) -> WriteOutcome {
        self.plane
            .store(Some(conversation), path, content, ReadBasis::Unread)
            .await
    }
    fn verify(&mut self, signed: &Bytes) -> Result<SignedTask, Unverified> {
        self.trust.verify(signed, maknae_io::now_since_epoch())
    }
    fn verify_addendum(
        &mut self,
        task: &TaskId,
        signed: &Bytes,
    ) -> Result<SignedAddendum, VerifyClass> {
        self.trust
            .verify_addendum(task, signed, maknae_io::now_since_epoch())
    }
    async fn persona(&mut self, at: PersonaAt<'_>) -> Result<Option<SecretText>, String> {
        let rel = match at {
            PersonaAt::Etc => return self.personas.etc(),
            PersonaAt::Home => PathBuf::from(maknae_config::PERSONA_FILE),
            PersonaAt::Partition(p) => Path::new(p).join(maknae_config::PERSONA_FILE),
        };
        if !self.personas.present(&rel)? {
            return Ok(None);
        }
        let path = self.personas.home().join(&rel);
        let path = path.to_str().ok_or("the persona path is not UTF-8")?;
        match self.plane.read_whole(path).await {
            ReadOutcome::Content(page) if page.eof => text(page.content).map(Some),
            ReadOutcome::Content(_) => Err(format!("{path}: the persona is longer than one read")),
            ReadOutcome::Refused => Err(format!("{path}: the kernel refused the read")),
            ReadOutcome::Protected(by) => Err(format!("{path}: protected ({by:?})")),
            ReadOutcome::Unavailable => Err(format!("{path}: the read was unavailable")),
        }
    }
    fn note(&mut self, event: DriverEvent) {
        (self.note)(event);
    }
    fn forges(&self) -> Option<Vec<Forge>> {
        self.catalog.current().map(|g| crate::catalog::forges(&g))
    }
    async fn submit(
        &mut self,
        agent: &str,
        prompt: SecretText,
        bindings: Vec<BindingRequest>,
    ) -> Result<TaskView, TaskerFail> {
        let agent = AgentId::parse(agent).map_err(|_| TaskerFail::Refused)?;
        self.plane
            .tasker()
            .task_agent(&agent, prompt, bindings)
            .await
            .map_err(fail)
    }
    async fn sub_status(&mut self, task: &TaskRef) -> Result<TaskView, TaskerFail> {
        self.plane.tasker().status(task).await.map_err(fail)
    }
    async fn collect_one(
        &mut self,
        agent: &str,
        task: &TaskRef,
        after: Option<TaskCursor>,
    ) -> Result<TaskReportPage, TaskerFail> {
        let agent = AgentId::parse(agent).map_err(|_| TaskerFail::Protocol)?;
        self.plane
            .tasker()
            .collect_one(&agent, task, after)
            .await
            .map_err(fail)
    }
    async fn end_sub(&mut self, task: &TaskRef, queued: bool) {
        let tasker = self.plane.tasker();
        let _ = match queued {
            true => tasker.drop(task).await,
            false => tasker.stop(task).await,
        };
    }
}

fn fail(e: TaskerError) -> TaskerFail {
    match e {
        TaskerError::Refused { .. } => TaskerFail::Refused,
        TaskerError::Unreachable { after_write, .. } => TaskerFail::Unreachable { after_write },
        TaskerError::Protocol(_) => TaskerFail::Protocol,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_agent::task_driver::VerifyClass;
    use maknae_crypto::plane_key::PlaneKey;
    use maknae_proto::{Ask, Labels, TaskObject, Tasker, TASK_SCHEMA, TASK_VERSION};
    use maknae_vault::test_pki::{TestCa, TRUST_DOMAIN};
    use std::os::unix::fs::PermissionsExt;

    fn hobi() -> AgentId {
        AgentId::parse("hobi").unwrap()
    }

    fn task(to: &str) -> TaskObject {
        TaskObject {
            schema: TASK_SCHEMA.into(),
            version: TASK_VERSION,
            task_id: TaskId([0x62; 16]),
            tasker: Tasker::Uid(1000),
            parent: None,
            agent: to.into(),
            ask: Ask::Prompt {
                prompt: SecretText::from(Zeroizing::new("sentinel-629-agentd-prompt".into())),
            },
            labels: Labels {},
            bindings: vec![],
            reach: vec![],
        }
    }

    fn wire(signed: &SignedTask) -> Bytes {
        let mut out = Vec::new();
        ciborium::into_writer(signed, &mut out).unwrap();
        Bytes::new(Zeroizing::new(out))
    }

    struct Keys;
    impl KeySupply for Keys {
        async fn choice(
            &mut self,
            _c: &str,
            _now: u64,
        ) -> Result<maknae_proto::ProviderChoice, String> {
            Ok(maknae_proto::ProviderChoice {
                provider: "p".into(),
                model: "m".into(),
                key_subpath: "k".into(),
                key_field: "f".into(),
                sealed_key: maknae_proto::SealedKey::new(vec![
                    7;
                    maknae_proto::SEALED_KEY_MIN_BYTES
                ])
                .unwrap(),
            })
        }
    }

    impl crate::own_credentials::OwnCredentials for Keys {
        async fn forge_token(
            &mut self,
            server: &str,
        ) -> Result<maknae_io::MaknaeSecret, crate::own_credentials::OwnCredentialError> {
            crate::own_credentials::NoOwnCredentials
                .forge_token(server)
                .await
        }
    }

    struct PartitionPersona(PathBuf);
    impl PersonaRead for PartitionPersona {
        fn etc(&mut self) -> Result<Option<SecretText>, String> {
            Ok(Some(SecretText::from(Zeroizing::new(
                "sentinel-629-etc".into(),
            ))))
        }
        fn present(&mut self, rel: &Path) -> Result<bool, String> {
            Ok(rel.starts_with("tasks"))
        }
        fn home(&self) -> &Path {
            &self.0
        }
    }

    #[tokio::test]
    async fn every_verb_goes_to_the_kernel_through_the_loop_plane_and_only_claims_go_uncited() {
        use crate::plane::fake::{refused, FakeKernel};
        use maknae_proto::Verb;
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let verbs = 23;
        let lp = LoopPlane::with_dial(
            FakeKernel::answering(vec![refused(); verbs]),
            maknae_config::TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        let noted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&noted);
        let mut plane = AgentPlane::new(
            lp,
            TaskTrust {
                trust: ca.trust(),
                trust_domain: TRUST_DOMAIN.into(),
                agent: hobi(),
            },
            PartitionPersona(PathBuf::from("/home/hobi")),
            Box::new(move |e| seen.lock().unwrap().push(e)),
        );
        let id = TaskId([0x29; 16]);
        let dir = std::env::temp_dir();
        let d = dir.to_str().unwrap();
        let conversation = ConversationId::parse(&"a".repeat(32)).unwrap();
        let turn = [Turn::User {
            content: vec![maknae_proto::ContentBlock::Text {
                text: SecretText::from(Zeroizing::new("q".into())),
            }],
        }];
        plane.cite(Some(id));
        let _ = plane.claim().await;
        let _ = plane.heartbeat(3).await;
        let _ = plane
            .report(SecretText::from(Zeroizing::new("r".into())), None)
            .await;
        let _ = plane
            .make_partition_dir(&format!("{d}/tasks/users/1000"))
            .await;
        let _ = plane
            .store_report("c", &format!("{d}/report-770.md"), b"r")
            .await;
        let _ = plane.open(&dir, &Default::default()).await;
        let _ = plane.prompt("c", &turn).await;
        let _ = plane
            .read("c", &format!("{d}/absent"), maknae_proto::WHOLE_FILE)
            .await;
        let _ = plane
            .write("c", &format!("{d}/new"), b"x", ReadBasis::Unread)
            .await;
        let _ = plane.list("c", d, None).await;
        let _ = plane.stat("c", d).await;
        let _ = Plane::mkdir(&mut plane, "c", &format!("{d}/made-158")).await;
        let _ = Plane::delete(&mut plane, "c", &format!("{d}/gone-158"), true).await;
        let never = std::sync::atomic::AtomicBool::new(false);
        let _ = plane.web_fetch("c", "https://h.example/566", &never).await;
        let _ = plane.web_search("c", "sentinel-566-q", &never).await;
        let _ = plane.close(&conversation).await;
        plane.cite(None);
        let _ = plane
            .report(SecretText::from(Zeroizing::new("r".into())), None)
            .await;
        let _ = plane.take_diagnostics();
        plane.note(DriverEvent::CloseFailed(PlaneError::Refused));
        plane.cite(Some(id));
        assert_eq!(plane.persona(PersonaAt::Home).await, Ok(None));
        assert_eq!(
            plane
                .persona(PersonaAt::Etc)
                .await
                .unwrap()
                .unwrap()
                .expose(),
            "sentinel-629-etc"
        );
        let refused = plane
            .persona(PersonaAt::Partition("tasks/users/1000"))
            .await;
        assert_eq!(
            refused,
            Err("/home/hobi/tasks/users/1000/persona.md: the read was unavailable".into())
        );
        let sub = maknae_proto::TaskRef::from_id(&TaskId([0x30; 16]));
        let asked = SecretText::from(Zeroizing::new("sentinel-609-agent-plane".into()));
        assert_eq!(
            plane.submit("jin", asked, Vec::new()).await,
            Err(TaskerFail::Refused)
        );
        assert_eq!(plane.sub_status(&sub).await, Err(TaskerFail::Refused));
        let cursor = Some(maknae_proto::TaskCursor::from_seq(4));
        let _ = plane.collect_one("jin", &sub, cursor).await;
        plane.end_sub(&sub, true).await;
        plane.end_sub(&sub, false).await;
        let sent: Vec<_> = plane
            .plane
            .link_for_test()
            .finish()
            .await
            .requests
            .iter()
            .map(|r| {
                let (tool, verb) = match &r.verb {
                    Verb::ToolInvoke { call, conversation } => {
                        match maknae_proto::tool::unwrap_call(call.clone(), conversation.clone()) {
                            maknae_proto::tool::Unwrapped::Kernel(verb) => (true, verb),
                            other => panic!("{other:?}"),
                        }
                    }
                    other => (false, other.clone()),
                };
                let name = match (tool, &verb) {
                    (
                        false,
                        Verb::TaskClaim {
                            seen_follow_ups: None,
                        },
                    ) => "claim",
                    (
                        false,
                        Verb::TaskClaim {
                            seen_follow_ups: Some(3),
                        },
                    ) => "heartbeat",
                    (false, Verb::TaskReport { .. }) => "report",
                    (
                        false,
                        Verb::FsMkdir {
                            parents: true,
                            conversation: None,
                            ..
                        },
                    ) => "mkdir",
                    (
                        false,
                        Verb::FsWrite {
                            conversation: Some(c),
                            path,
                            ..
                        },
                    ) if c == "c" && path.ends_with("/report-770.md") => "report-write",
                    (
                        true,
                        Verb::FsMkdir {
                            parents: true,
                            conversation: Some(c),
                            path,
                            ..
                        },
                    ) if c == "c" && path.ends_with("/made-158") => "model-mkdir",
                    (
                        true,
                        Verb::FsDelete {
                            recursive: true,
                            conversation: Some(c),
                            path,
                        },
                    ) if c == "c" && path.ends_with("/gone-158") => "delete",
                    (false, Verb::SessionNew { .. }) => "open",
                    (false, Verb::SessionPrompt { .. }) => "prompt",
                    (
                        false,
                        Verb::Read {
                            conversation: None,
                            path,
                            ..
                        },
                    ) if path == "/home/hobi/tasks/users/1000/persona.md" => "persona",
                    (true, Verb::Read { .. }) => "read",
                    (true, Verb::FsWrite { .. }) => "write",
                    (true, Verb::FsList { .. }) => "list",
                    (true, Verb::FsStat { .. }) => "stat",
                    (
                        true,
                        Verb::WebFetch {
                            url,
                            conversation: Some(c),
                        },
                    ) if c == "c" && url.expose() == "https://h.example/566" => "web_fetch",
                    (
                        true,
                        Verb::WebSearch {
                            query,
                            conversation: Some(c),
                        },
                    ) if c == "c" && query.expose() == "sentinel-566-q" => "web_search",
                    (false, Verb::SessionClose { .. }) => "close",
                    (true, Verb::TaskSubmit { task, .. }) if task.agent == "jin" => "submit",
                    (false, Verb::TaskStatus { task }) if *task == sub => "status",
                    (
                        false,
                        Verb::TaskCollect {
                            agent,
                            after: Some(c),
                            task: Some(t),
                        },
                    ) if agent == "jin" && c.seq() == 4 && *t == sub => "ack-one",
                    (false, Verb::TaskDrop { task }) if *task == sub => "drop",
                    (false, Verb::TaskStop { task }) if *task == sub => "stop",
                    other => panic!("unexpected {other:?}"),
                };
                (name, r.task)
            })
            .collect();
        let cited = |v| (v, Some(id));
        assert_eq!(
            sent,
            [
                ("claim", None),
                ("heartbeat", None),
                cited("report"),
                cited("mkdir"),
                cited("report-write"),
                cited("open"),
                cited("prompt"),
                cited("read"),
                cited("write"),
                cited("list"),
                cited("stat"),
                cited("model-mkdir"),
                cited("delete"),
                cited("web_fetch"),
                cited("web_search"),
                cited("close"),
                ("report", None),
                cited("persona"),
                cited("submit"),
                cited("status"),
                cited("ack-one"),
                cited("drop"),
                cited("stop"),
            ]
        );
        assert_eq!(
            *noted.lock().unwrap(),
            [DriverEvent::CloseFailed(PlaneError::Refused)]
        );
    }

    #[test]
    fn a_kernel_signed_task_for_this_agent_verifies_and_decodes_whole() {
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let signed =
            maknae_vault::task_sig::sign_task(&ca.kernel(PlaneKey::MlDsa87, None), task("hobi"))
                .unwrap();
        let trust = TaskTrust {
            trust: ca.trust(),
            trust_domain: TRUST_DOMAIN.into(),
            agent: hobi(),
        };
        let got = trust
            .verify(&wire(&signed), maknae_io::now_since_epoch())
            .unwrap();
        assert_eq!(got, signed);
    }

    #[test]
    fn a_task_that_fails_verification_names_its_id_and_class() {
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let kernel = ca.kernel(PlaneKey::MlDsa87, None);
        let trust = TaskTrust {
            trust: ca.trust(),
            trust_domain: TRUST_DOMAIN.into(),
            agent: hobi(),
        };
        let now = || maknae_io::now_since_epoch();
        let suga = maknae_vault::task_sig::sign_task(&kernel, task("suga")).unwrap();
        assert_eq!(
            trust.verify(&wire(&suga), now()),
            Err(Unverified::Failed {
                task: TaskId([0x62; 16]),
                class: VerifyClass::Agent
            })
        );
        let mut forged = maknae_vault::task_sig::sign_task(&kernel, task("hobi")).unwrap();
        forged.task.ask = Ask::Prompt {
            prompt: SecretText::from(Zeroizing::new("sentinel-629-forged".into())),
        };
        assert_eq!(
            trust.verify(&wire(&forged), now()),
            Err(Unverified::Failed {
                task: TaskId([0x62; 16]),
                class: VerifyClass::Signature
            })
        );
        let other = TestCa::new(PlaneKey::MlDsa87);
        let foreign =
            maknae_vault::task_sig::sign_task(&other.kernel(PlaneKey::MlDsa87, None), task("hobi"))
                .unwrap();
        assert_eq!(
            trust.verify(&wire(&foreign), now()),
            Err(Unverified::Failed {
                task: TaskId([0x62; 16]),
                class: VerifyClass::NotKernel
            })
        );
    }

    #[test]
    fn a_clock_before_the_epoch_fails_as_not_kernel_before_any_other_check() {
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let signed =
            maknae_vault::task_sig::sign_task(&ca.kernel(PlaneKey::MlDsa87, None), task("suga"))
                .unwrap();
        let trust = TaskTrust {
            trust: ca.trust(),
            trust_domain: TRUST_DOMAIN.into(),
            agent: hobi(),
        };
        assert_eq!(
            trust.verify(
                &wire(&signed),
                Err("the system clock reads before 1970".into())
            ),
            Err(Unverified::Failed {
                task: TaskId([0x62; 16]),
                class: VerifyClass::NotKernel
            })
        );
    }

    #[test]
    fn bytes_that_are_not_a_signed_task_are_undecodable() {
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let trust = TaskTrust {
            trust: ca.trust(),
            trust_domain: TRUST_DOMAIN.into(),
            agent: hobi(),
        };
        for junk in [vec![], vec![0xff; 9], b"sentinel-629-junk".to_vec()] {
            assert_eq!(
                trust.verify(
                    &Bytes::new(Zeroizing::new(junk)),
                    maknae_io::now_since_epoch()
                ),
                Err(Unverified::Undecodable)
            );
        }
    }

    fn addendum(id: TaskId) -> maknae_proto::TaskAddendum {
        use maknae_proto::{
            AgentReach, Binding, BindingReach, EmptyReason, GitBinding, GitReach, SideReach,
            TaskerBasis,
        };
        maknae_proto::TaskAddendum::new(
            id,
            1,
            vec![Binding::Git(GitBinding {
                server: "git.sentinel-168l.example".into(),
                base: "o/r".into(),
                head: None,
                change: None,
            })],
            vec![BindingReach::Git(GitReach {
                tasker: SideReach::EMPTY,
                basis: TaskerBasis::Parent,
                agent: AgentReach::NoForgeCredential,
                why: Some(EmptyReason::NoForgeCredential),
            })],
        )
        .unwrap()
    }

    fn wire_added(signed: &SignedAddendum) -> Bytes {
        let mut out = Vec::new();
        ciborium::into_writer(signed, &mut out).unwrap();
        Bytes::new(Zeroizing::new(out))
    }

    #[test]
    fn a_kernel_signed_addendum_for_this_task_verifies_and_anything_else_names_its_class() {
        maknae_crypto::init().unwrap();
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let kernel = ca.kernel(PlaneKey::MlDsa87, None);
        let trust = TaskTrust {
            trust: ca.trust(),
            trust_domain: TRUST_DOMAIN.into(),
            agent: hobi(),
        };
        let id = TaskId([0x62; 16]);
        let now = || maknae_io::now_since_epoch();
        let signed = maknae_vault::task_sig::sign_addendum(&kernel, addendum(id)).unwrap();
        assert_eq!(
            trust.verify_addendum(&id, &wire_added(&signed), now()),
            Ok(signed.clone())
        );
        assert_eq!(
            trust.verify_addendum(&TaskId([0x63; 16]), &wire_added(&signed), now()),
            Err(VerifyClass::Task)
        );
        let mut forged = signed.clone();
        let mut sig = forged.signature.sig.0.to_vec();
        sig[0] ^= 1;
        forged.signature.sig = Bytes::new(Zeroizing::new(sig));
        assert_eq!(
            trust.verify_addendum(&id, &wire_added(&forged), now()),
            Err(VerifyClass::Signature)
        );
        let other = TestCa::new(PlaneKey::MlDsa87);
        let foreign = maknae_vault::task_sig::sign_addendum(
            &other.kernel(PlaneKey::MlDsa87, None),
            addendum(id),
        )
        .unwrap();
        assert_eq!(
            trust.verify_addendum(&id, &wire_added(&foreign), now()),
            Err(VerifyClass::NotKernel)
        );
        assert_eq!(
            trust.verify_addendum(
                &id,
                &wire_added(&signed),
                Err("the system clock reads before 1970".into())
            ),
            Err(VerifyClass::NotKernel)
        );
        for junk in [
            vec![],
            vec![0xff; 9],
            wire(&maknae_vault::task_sig::sign_task(&kernel, task("hobi")).unwrap())
                .0
                .to_vec(),
        ] {
            assert_eq!(
                trust.verify_addendum(&id, &Bytes::new(Zeroizing::new(junk)), now()),
                Err(VerifyClass::Encoding)
            );
        }
    }

    struct Home(PathBuf);
    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn home(tag: &str) -> (Home, PersonaFiles) {
        let dir = std::env::temp_dir().join(format!("loop-persona-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tasks/users/1000")).unwrap();
        for d in [
            &dir,
            &dir.join("tasks"),
            &dir.join("tasks/users"),
            &dir.join("tasks/users/1000"),
        ] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let dir = dir.canonicalize().unwrap();
        let files = PersonaFiles {
            config_dir: dir.join("etc"),
            agent: hobi(),
            home: dir.clone(),
            owner: nix::unistd::geteuid().as_raw(),
        };
        (Home(dir), files)
    }

    fn put(path: &Path, body: &str, mode: u32) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn present(files: &mut PersonaFiles, rel: &str) -> Result<bool, String> {
        files.present(Path::new(rel))
    }

    const HOME: &str = "persona.md";
    const PART: &str = "tasks/users/1000/persona.md";

    #[test]
    fn the_home_and_partition_personas_are_fit_to_read_when_present_and_absent_otherwise() {
        let (h, mut files) = home("present");
        assert_eq!(present(&mut files, HOME), Ok(false));
        assert_eq!(present(&mut files, PART), Ok(false));
        put(&h.0.join(HOME), "sentinel-629-home-persona", 0o600);
        put(&h.0.join(PART), "sentinel-629-partition-persona", 0o644);
        assert_eq!(present(&mut files, HOME), Ok(true));
        assert_eq!(present(&mut files, PART), Ok(true));
        assert_eq!(files.home(), h.0.as_path());
    }

    #[test]
    fn a_persona_others_can_write_or_that_is_linked_or_too_big_is_an_error() {
        let (h, mut files) = home("refused");
        let path = h.0.join(HOME);
        for mode in [0o620, 0o602] {
            put(&path, "sentinel-629-writable", mode);
            assert!(present(&mut files, HOME).is_err(), "{mode:o}");
        }
        std::fs::remove_file(&path).unwrap();
        put(&h.0.join("elsewhere.md"), "sentinel-629-linked", 0o600);
        std::os::unix::fs::symlink(h.0.join("elsewhere.md"), &path).unwrap();
        assert!(present(&mut files, HOME).is_err());
        std::fs::remove_file(&path).unwrap();
        put(&path, &"p".repeat(PERSONA_MAX_BYTES as usize + 1), 0o600);
        assert!(present(&mut files, HOME).is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::set_permissions(&h.0, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(
            present(&mut files, HOME).is_err(),
            "a home others can write"
        );
        std::fs::set_permissions(&h.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            h.0.join("tasks/users"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(
            present(&mut files, PART).is_err(),
            "a partition parent others can write"
        );
    }

    #[test]
    fn a_persona_owned_by_another_account_is_an_error() {
        let (h, mut files) = home("owner");
        put(&h.0.join(HOME), "sentinel-629-owner", 0o600);
        files.owner = files.owner.wrapping_add(1);
        assert!(present(&mut files, HOME).is_err());
    }

    #[test]
    fn the_etc_persona_is_read_through_the_root_owned_agent_reader() {
        let (_h, mut files) = home("etc");
        let got = files.etc();
        assert!(
            got.is_err(),
            "a missing agents directory is never an absent persona: {:?}",
            got.map(|p| p.is_some())
        );
    }

    #[test]
    fn persona_text_must_be_utf8() {
        assert_eq!(
            text(Zeroizing::new(b"sentinel-629-text".to_vec())).map(|t| t.expose().to_string()),
            Ok("sentinel-629-text".to_string())
        );
        assert_eq!(
            text(Zeroizing::new(vec![0xff, 0xfe])).map(|t| t.expose().to_string()),
            Err("the persona is not UTF-8".to_string())
        );
    }

    #[tokio::test]
    async fn an_agent_subtask_sends_no_token() {
        use crate::plane::fake::{refused, FakeKernel};
        use maknae_proto::{BindingRequest, GitRef, Verb};
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let lp = LoopPlane::with_dial(
            FakeKernel::answering(vec![refused()]),
            maknae_config::TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        let mut plane = AgentPlane::new(
            lp,
            TaskTrust {
                trust: ca.trust(),
                trust_domain: TRUST_DOMAIN.into(),
                agent: hobi(),
            },
            PartitionPersona(PathBuf::from("/home/hobi")),
            Box::new(|_| {}),
        );
        let bound = vec![BindingRequest::Git(GitRef {
            server: "github.com".into(),
            base: "o/r".into(),
            change: Some(7),
        })];
        let asked = SecretText::from(Zeroizing::new("review github.com/o/r#7".into()));
        let _ = plane.submit("jin", asked, bound.clone()).await;
        let seen = plane.plane.link_for_test().finish().await.requests;
        assert_eq!(seen.len(), 1);
        let Verb::ToolInvoke { call, conversation } = &seen[0].verb else {
            panic!("{:?}", seen[0].verb);
        };
        match maknae_proto::tool::unwrap_call(call.clone(), conversation.clone()) {
            maknae_proto::tool::Unwrapped::Kernel(Verb::TaskSubmit { task, forge_tokens }) => {
                assert_eq!(task.bindings, bound);
                assert!(forge_tokens.is_empty());
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn the_report_is_stored_with_fs_write() {
        use crate::plane::fake::{refused, FakeKernel};
        use maknae_proto::Verb;
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let lp = LoopPlane::with_dial(
            FakeKernel::answering(vec![refused()]),
            maknae_config::TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        let mut plane = AgentPlane::new(
            lp,
            TaskTrust {
                trust: ca.trust(),
                trust_domain: TRUST_DOMAIN.into(),
                agent: hobi(),
            },
            PartitionPersona(PathBuf::from("/home/hobi")),
            Box::new(|_| {}),
        );
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("report-770.md");
        let path = path.to_str().unwrap();
        let _ = plane.store_report("conv-770", path, b"sentinel-770").await;
        let seen = plane.plane.link_for_test().finish().await.requests;
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].verb,
            Verb::FsWrite {
                conversation: Some("conv-770".into()),
                path: path.into(),
                content_length: 12,
                mode: maknae_proto::WriteMode::CreateExclusive,
            }
        );
    }

    struct Login(AtomicBool);

    impl crate::keys::WrappedRead for Login {
        async fn read_wrapped(
            &self,
            _: &str,
            _: &str,
        ) -> Result<maknae_vault::WrappedSecret, maknae_vault::VaultError> {
            Err(maknae_vault::VaultError::Auth("sentinel-929-read".into()))
        }

        fn live(&self) -> bool {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn no_claim_reaches_the_kernel_without_a_live_vault_login_and_a_held_tasks_heartbeat_does(
    ) {
        use crate::plane::fake::{refused, FakeKernel};
        use maknae_proto::Verb;
        maknae_crypto::init().unwrap();
        let login = Arc::new(Login(AtomicBool::new(false)));
        let keys = crate::keys::AgentKeys::new(
            Arc::clone(&login),
            maknae_config::AgentProvider {
                provider: "openai".into(),
                model: "m".into(),
                key_subpath: "openai/main".into(),
                key_field: "api_key".into(),
                context_tokens: 128_000,
                output_tokens: None,
            },
            "maknae-kv".into(),
            "maknae/agents".into(),
            hobi(),
            maknae_seal::SealPrivateKey::generate()
                .unwrap()
                .public_key()
                .clone(),
        );
        let lp = LoopPlane::with_dial(
            FakeKernel::answering(vec![refused(); 2]),
            maknae_config::TransportConfig::default(),
            None,
            4096,
            keys,
        );
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let mut plane = AgentPlane::new(
            lp,
            TaskTrust {
                trust: ca.trust(),
                trust_domain: TRUST_DOMAIN.into(),
                agent: hobi(),
            },
            PartitionPersona(PathBuf::from("/home/hobi")),
            Box::new(|_| {}),
        );
        assert_eq!(plane.claim().await, Ok(ClaimAnswer::Idle));
        let _ = plane.heartbeat(3).await;
        login.0.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = plane.claim().await;
        let sent: Vec<_> = plane
            .plane
            .link_for_test()
            .finish()
            .await
            .requests
            .into_iter()
            .map(|r| r.verb)
            .collect();
        assert!(
            matches!(
                sent.as_slice(),
                [
                    Verb::TaskClaim {
                        seen_follow_ups: Some(3)
                    },
                    Verb::TaskClaim {
                        seen_follow_ups: None
                    }
                ]
            ),
            "{sent:?}"
        );
    }

    #[derive(Clone)]
    struct Ticks {
        now: Arc<std::sync::Mutex<std::time::Duration>>,
        slept: Arc<std::sync::Mutex<Vec<std::time::Duration>>>,
        end: Arc<std::sync::Mutex<Option<maknae_agent::task_driver::ShutdownHandle>>>,
    }

    impl maknae_agent::task_driver::Clock for Ticks {
        fn now(&self) -> std::time::Duration {
            *self.now.lock().unwrap()
        }
        fn sleep(
            &mut self,
            d: std::time::Duration,
        ) -> impl std::future::Future<Output = ()> + Send {
            let mut now = self.now.lock().unwrap();
            *now += d;
            self.slept.lock().unwrap().push(d);
            if *now > 2 * maknae_agent::task_driver::CLAIM_LEASE {
                if let Some(end) = self.end.lock().unwrap().as_ref() {
                    end.shut_down();
                }
            }
            std::future::ready(())
        }
    }

    #[tokio::test]
    async fn a_driver_without_a_live_vault_login_polls_and_never_goes_quiet() {
        use crate::plane::fake::FakeKernel;
        use maknae_agent::task_driver::{
            DriverConfig, PersonaMode, TaskDriver, POLL_EVERY, UNDECODABLE_WAIT,
        };
        use maknae_proto::{Payload, RespResult};
        maknae_crypto::init().unwrap();
        let keys = crate::keys::AgentKeys::new(
            Arc::new(Login(AtomicBool::new(false))),
            maknae_config::AgentProvider {
                provider: "openai".into(),
                model: "m".into(),
                key_subpath: "openai/main".into(),
                key_field: "api_key".into(),
                context_tokens: 128_000,
                output_tokens: None,
            },
            "maknae-kv".into(),
            "maknae/agents".into(),
            hobi(),
            maknae_seal::SealPrivateKey::generate()
                .unwrap()
                .public_key()
                .clone(),
        );
        let kernel = FakeKernel::answering(vec![RespResult::Ok(Payload::TaskIdle)]);
        let seen = kernel.seen();
        let lp = LoopPlane::with_dial(
            kernel,
            maknae_config::TransportConfig::default(),
            None,
            4096,
            keys,
        );
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let plane = AgentPlane::new(
            lp,
            TaskTrust {
                trust: ca.trust(),
                trust_domain: TRUST_DOMAIN.into(),
                agent: hobi(),
            },
            PartitionPersona(PathBuf::from("/home/hobi")),
            Box::new(|_| {}),
        );
        let ticks = Ticks {
            now: Arc::default(),
            slept: Arc::default(),
            end: Arc::default(),
        };
        let mut driver = TaskDriver::new(
            plane,
            ticks.clone(),
            DriverConfig {
                home: "/home/hobi".into(),
                persona: PersonaMode::Own,
                budget: maknae_agent::drive::Budget {
                    max_steps: 8,
                    max_tool_calls_per_step: 2,
                },
                context: maknae_agent::budget::ContextBudget::new(128_000, None).unwrap(),
            },
        );
        driver.stops_handle().replace(maknae_proto::desired::State {
            epoch: 7,
            generation: 1,
            stopped: vec![],
        });
        *ticks.end.lock().unwrap() = Some(driver.shutdown_handle());
        tokio::time::timeout(std::time::Duration::from_secs(10), driver.run())
            .await
            .unwrap();
        let slept = ticks.slept.lock().unwrap().clone();
        assert!(!slept.contains(&UNDECODABLE_WAIT), "{slept:?}");
        assert!(slept.iter().all(|d| *d == POLL_EVERY), "{slept:?}");
        assert!(*ticks.now.lock().unwrap() > 2 * maknae_agent::task_driver::CLAIM_LEASE);
        let sent: Vec<_> = seen
            .lock()
            .unwrap()
            .requests
            .iter()
            .map(|r| r.verb.clone())
            .collect();
        assert!(
            matches!(
                sent.as_slice(),
                [maknae_proto::Verb::TaskClaim {
                    seen_follow_ups: Some(0)
                }]
            ),
            "{sent:?}"
        );
    }

    #[tokio::test]
    async fn the_planes_forges_are_the_held_catalogs() {
        use crate::plane::fake::FakeKernel;
        use maknae_config::ForgeProvider;
        use maknae_graph::catalog::{self, CatalogForge, CatalogInput};
        use maknae_proto::{CatalogDigest, Payload, RespResult, ToolCatalogReply};
        let bytes = catalog::encode(&CatalogInput {
            entries: vec![],
            forges: vec![CatalogForge {
                name: "hub".into(),
                kind: "git".into(),
                host: "github.com".into(),
                provider: "github".into(),
            }],
        })
        .unwrap();
        let reply = ToolCatalogReply {
            digest: CatalogDigest(maknae_crypto::sha384(&bytes)),
            graph: Bytes::new(Zeroizing::new(bytes)),
        };
        let fake = FakeKernel::stamped(vec![
            (RespResult::Ok(Payload::TaskIdle), Some(reply.digest)),
            (RespResult::Ok(Payload::ToolCatalog(reply.clone())), None),
        ]);
        let lp = LoopPlane::with_dial(
            fake,
            maknae_config::TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let mut plane = AgentPlane::new(
            lp,
            TaskTrust {
                trust: ca.trust(),
                trust_domain: TRUST_DOMAIN.into(),
                agent: hobi(),
            },
            PartitionPersona(PathBuf::from("/home/hobi")),
            Box::new(|_| {}),
        );
        assert_eq!(plane.forges(), None);
        assert_eq!(plane.claim().await, Ok(ClaimAnswer::Idle));
        assert_eq!(
            plane.forges(),
            Some(vec![Forge {
                host: "github.com".into(),
                provider: ForgeProvider::Github,
            }])
        );
    }

    #[tokio::test]
    async fn agent_plane_refetches_after_a_claim_reply_with_a_new_digest() {
        use crate::plane::fake::FakeKernel;
        use maknae_graph::catalog::{self, CatalogEntry, CatalogInput, CatalogOutput};
        use maknae_proto::{CatalogDigest, Payload, RespResult, ToolCatalogReply, Verb};
        let view = |name: &str| {
            let bytes = catalog::encode(&CatalogInput {
                entries: vec![CatalogEntry {
                    name: name.into(),
                    description: None,
                    executes_workspace: false,
                    output: CatalogOutput::Redacted,
                    binds: vec![],
                    programs: vec![],
                    open: vec![],
                    shapes: vec![],
                }],
                forges: vec![],
            })
            .unwrap();
            ToolCatalogReply {
                digest: CatalogDigest(maknae_crypto::sha384(&bytes)),
                graph: Bytes::new(Zeroizing::new(bytes)),
            }
        };
        let (one, two) = (view("git"), view("cargo"));
        let idle = |d: CatalogDigest| (RespResult::Ok(Payload::TaskIdle), Some(d));
        let fake = FakeKernel::stamped(vec![
            idle(one.digest),
            (RespResult::Ok(Payload::ToolCatalog(one.clone())), None),
            idle(one.digest),
            idle(two.digest),
            (RespResult::Ok(Payload::ToolCatalog(two.clone())), None),
        ]);
        let lp = LoopPlane::with_dial(
            fake,
            maknae_config::TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let mut plane = AgentPlane::new(
            lp,
            TaskTrust {
                trust: ca.trust(),
                trust_domain: TRUST_DOMAIN.into(),
                agent: hobi(),
            },
            PartitionPersona(PathBuf::from("/home/hobi")),
            Box::new(|_| {}),
        );
        assert!(plane.catalog().is_none());
        for _ in 0..3 {
            assert_eq!(plane.claim().await, Ok(ClaimAnswer::Idle));
        }
        let names = |p: &AgentPlane<Keys, PartitionPersona, _>| {
            p.catalog()
                .map(|g| {
                    maknae_graph::catalog::entries(&g)
                        .into_iter()
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap()
        };
        assert_eq!(names(&plane), ["cargo"]);
        let verbs: Vec<_> = plane
            .plane
            .link_for_test()
            .finish()
            .await
            .requests
            .iter()
            .map(|r| matches!(r.verb, Verb::ToolCatalog {}))
            .collect();
        assert_eq!(verbs, [false, true, false, false, true]);
    }

    #[tokio::test]
    async fn a_catalog_fetch_that_got_no_reply_is_retried_on_the_next_claim() {
        use crate::plane::fake::{FakeKernel, Scripted};
        use maknae_graph::catalog::{self, CatalogEntry, CatalogInput, CatalogOutput};
        use maknae_proto::{CatalogDigest, Payload, RespResult, ToolCatalogReply, Verb};
        let bytes = catalog::encode(&CatalogInput {
            entries: vec![CatalogEntry {
                name: "git".into(),
                description: None,
                executes_workspace: false,
                output: CatalogOutput::Redacted,
                binds: vec![],
                programs: vec![],
                open: vec![],
                shapes: vec![],
            }],
            forges: vec![],
        })
        .unwrap();
        let one = ToolCatalogReply {
            digest: CatalogDigest(maknae_crypto::sha384(&bytes)),
            graph: Bytes::new(Zeroizing::new(bytes)),
        };
        let idle = || {
            Scripted::Answer(Box::new((
                RespResult::Ok(Payload::TaskIdle),
                Some(one.digest),
            )))
        };
        let fake = FakeKernel::scripted(vec![
            idle(),
            Scripted::HangUp,
            idle(),
            Scripted::Answer(Box::new((
                RespResult::Ok(Payload::ToolCatalog(one.clone())),
                None,
            ))),
        ]);
        let lp = LoopPlane::with_dial(
            fake,
            maknae_config::TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let mut plane = AgentPlane::new(
            lp,
            TaskTrust {
                trust: ca.trust(),
                trust_domain: TRUST_DOMAIN.into(),
                agent: hobi(),
            },
            PartitionPersona(PathBuf::from("/home/hobi")),
            Box::new(|_| {}),
        );
        assert_eq!(plane.claim().await, Ok(ClaimAnswer::Idle));
        assert!(plane.catalog().is_none());
        assert_eq!(plane.claim().await, Ok(ClaimAnswer::Idle));
        assert!(plane.catalog().is_some());
        let verbs: Vec<_> = plane
            .plane
            .link_for_test()
            .finish()
            .await
            .requests
            .iter()
            .map(|r| matches!(r.verb, Verb::ToolCatalog {}))
            .collect();
        assert_eq!(verbs, [false, true, false, true]);
    }

    #[tokio::test]
    async fn a_malformed_catalog_reply_is_not_refetched_for_the_same_digest() {
        use crate::plane::fake::{FakeKernel, Scripted};
        use maknae_proto::{CatalogDigest, Payload, RespResult, Verb};
        let stamp = CatalogDigest([7; 48]);
        let idle = || Scripted::Answer(Box::new((RespResult::Ok(Payload::TaskIdle), Some(stamp))));
        let fake = FakeKernel::scripted(vec![idle(), Scripted::Garbage, idle(), idle()]);
        let lp = LoopPlane::with_dial(
            fake,
            maknae_config::TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let mut plane = AgentPlane::new(
            lp,
            TaskTrust {
                trust: ca.trust(),
                trust_domain: TRUST_DOMAIN.into(),
                agent: hobi(),
            },
            PartitionPersona(PathBuf::from("/home/hobi")),
            Box::new(|_| {}),
        );
        for _ in 0..3 {
            assert_eq!(plane.claim().await, Ok(ClaimAnswer::Idle));
        }
        assert!(plane.catalog().is_none());
        let verbs: Vec<_> = plane
            .plane
            .link_for_test()
            .finish()
            .await
            .requests
            .iter()
            .map(|r| matches!(r.verb, Verb::ToolCatalog {}))
            .collect();
        assert_eq!(verbs, [false, true, false, false]);
    }

    #[tokio::test]
    async fn a_refused_catalog_fetch_drops_the_held_catalog_and_the_claim_still_answers() {
        use crate::plane::fake::{refused, FakeKernel};
        use maknae_graph::catalog::{self, CatalogEntry, CatalogInput, CatalogOutput};
        use maknae_proto::{CatalogDigest, Payload, RespResult, ToolCatalogReply, Verb};
        let bytes = catalog::encode(&CatalogInput {
            entries: vec![CatalogEntry {
                name: "git".into(),
                description: None,
                executes_workspace: false,
                output: CatalogOutput::Redacted,
                binds: vec![],
                programs: vec![],
                open: vec![],
                shapes: vec![],
            }],
            forges: vec![],
        })
        .unwrap();
        let one = ToolCatalogReply {
            digest: CatalogDigest(maknae_crypto::sha384(&bytes)),
            graph: Bytes::new(Zeroizing::new(bytes)),
        };
        let two = CatalogDigest([9; 48]);
        let idle = |d: CatalogDigest| (RespResult::Ok(Payload::TaskIdle), Some(d));
        let fake = FakeKernel::stamped(vec![
            idle(one.digest),
            (RespResult::Ok(Payload::ToolCatalog(one.clone())), None),
            idle(two),
            (refused(), None),
            idle(two),
        ]);
        let lp = LoopPlane::with_dial(
            fake,
            maknae_config::TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let mut plane = AgentPlane::new(
            lp,
            TaskTrust {
                trust: ca.trust(),
                trust_domain: TRUST_DOMAIN.into(),
                agent: hobi(),
            },
            PartitionPersona(PathBuf::from("/home/hobi")),
            Box::new(|_| {}),
        );
        assert_eq!(plane.claim().await, Ok(ClaimAnswer::Idle));
        assert!(plane.catalog().is_some());
        assert_eq!(plane.claim().await, Ok(ClaimAnswer::Idle));
        assert!(plane.catalog().is_none());
        assert_eq!(plane.claim().await, Ok(ClaimAnswer::Idle));
        let verbs: Vec<_> = plane
            .plane
            .link_for_test()
            .finish()
            .await
            .requests
            .iter()
            .map(|r| matches!(r.verb, Verb::ToolCatalog {}))
            .collect();
        assert_eq!(verbs, [false, true, false, true, false]);
    }

    #[tokio::test]
    async fn an_agent_plane_routes_configured_calls_by_the_catalog_its_claim_fetched() {
        use crate::plane::fake::FakeKernel;
        use maknae_graph::catalog::{self, CatalogEntry, CatalogInput, CatalogOutput};
        use maknae_proto::{CatalogDigest, Payload, RespResult, ToolCatalogReply, Verb};
        let bytes = catalog::encode(&CatalogInput {
            entries: vec![CatalogEntry {
                name: "git".into(),
                description: None,
                executes_workspace: false,
                output: CatalogOutput::Redacted,
                binds: vec![],
                programs: vec![],
                open: vec![],
                shapes: vec![],
            }],
            forges: vec![],
        })
        .unwrap();
        let view = ToolCatalogReply {
            digest: CatalogDigest(maknae_crypto::sha384(&bytes)),
            graph: Bytes::new(Zeroizing::new(bytes)),
        };
        let fake = FakeKernel::stamped(vec![
            (RespResult::Ok(Payload::TaskIdle), Some(view.digest)),
            (RespResult::Ok(Payload::ToolCatalog(view)), None),
        ]);
        let lp = LoopPlane::with_dial(
            fake,
            maknae_config::TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        let ca = TestCa::new(PlaneKey::MlDsa87);
        let mut plane = AgentPlane::new(
            lp,
            TaskTrust {
                trust: ca.trust(),
                trust_domain: TRUST_DOMAIN.into(),
                agent: hobi(),
            },
            PartitionPersona(PathBuf::from("/home/hobi")),
            Box::new(|_| {}),
        );
        assert!(!plane.is_configured("git").await);
        assert_eq!(plane.claim().await, Ok(ClaimAnswer::Idle));
        assert!(plane.is_configured("git").await);
        assert!(!plane.is_configured("cargo").await);
        let id = TaskId([0x71; 16]);
        plane.cite(Some(id));
        let call = ConfiguredCall {
            call_id: "c1".into(),
            entry: "git".into(),
            program: "git".into(),
            form: maknae_agent::call::ConfiguredForm::Argv(vec![SecretText::from(Zeroizing::new(
                "status".into(),
            ))]),
        };
        let stop = AtomicBool::new(false);
        assert_eq!(
            plane.configured("conv", None, &stop, call).await,
            ConfiguredOutcome::NotAvailable
        );
        let seen = plane.plane.link_for_test().finish().await;
        assert_eq!(seen.requests.len(), 3);
        assert!(matches!(
            &seen.requests[2].verb,
            Verb::ToolRun { call, conversation }
                if call.entry == "git" && conversation.as_deref() == Some("conv")
        ));
        assert_eq!(seen.requests[2].task, Some(id));
    }
}
