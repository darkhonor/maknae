//! The tasker's verbs and the agent list, one connection each.
use crate::outcome::SentOutcome;
use crate::plane::{CommandDial, Dial, Link};
use crate::send::Carry;
use maknae_agent::hints::Forge;
use maknae_config::AgentId;
use maknae_proto::{
    AgentEntry, AgentPage, Ask, BannerSpec, BindingRequest, BoardUnseen, ForgeTokens, Labels,
    Payload, SecretText, StoppedAllView, TaskCursor, TaskPage, TaskRef, TaskReportPage,
    TaskSubmission, TaskView, Verb, TASK_SCHEMA, TASK_VERSION,
};
use maknae_vault::{ControlTrust, SanRule};
use std::sync::{Arc, Mutex, PoisonError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TaskerError {
    Refused { outcome_unknown: bool },
    Unreachable { after_write: bool, why: String },
    Protocol(String),
}

/// Every agent the caller may task, the undecided count summed over the pages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentRoster {
    pub entries: Vec<AgentEntry>,
    pub undecided: u32,
    pub banner: Option<BannerSpec>,
}

pub struct TaskerClient<D: Dial = CommandDial> {
    link: Arc<Link<D>>,
    /// A poisoned guard still holds a whole value: it is only ever assigned or taken.
    unseen: Mutex<Option<BoardUnseen>>,
}

impl TaskerClient<CommandDial> {
    pub fn new(
        transport: maknae_config::TransportConfig,
        trust: Arc<ControlTrust>,
        kernel: SanRule,
    ) -> Self {
        let socket = transport.socket_path.clone();
        Self::over(CommandDial::new(socket, trust, kernel), transport)
    }
}

impl<D: Dial> TaskerClient<D> {
    pub(crate) fn over(dial: D, transport: maknae_config::TransportConfig) -> Self {
        Self::on(Arc::new(Link::new(dial, transport)))
    }

    pub(crate) fn on(link: Arc<Link<D>>) -> Self {
        Self {
            link,
            unseen: Mutex::new(None),
        }
    }

    pub fn take_board_unseen(&self) -> Option<BoardUnseen> {
        self.unseen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    pub async fn agents(&self, after: Option<String>) -> Result<AgentPage, TaskerError> {
        match self
            .call(Verb::AgentList { after }, false, Carry::Verb)
            .await?
        {
            Payload::Agents(page) => Ok(page),
            other => Err(unexpected("agent.list", &other)),
        }
    }

    pub async fn all_agents(&self) -> Result<AgentRoster, TaskerError> {
        let first = self.agents(None).await?;
        let mut next = first.next;
        let mut roster = AgentRoster {
            entries: first.entries,
            undecided: first.undecided,
            banner: first.banner,
        };
        while let Some(after) = next {
            let page = self.agents(Some(after.clone())).await?;
            if roster.banner != page.banner {
                return Err(TaskerError::Protocol(
                    "the kernel's banner changed between agent pages".into(),
                ));
            }
            if page.next.as_ref().is_some_and(|next| *next <= after) {
                return Err(TaskerError::Protocol(
                    "the kernel's agent cursor did not advance".into(),
                ));
            }
            roster.entries.extend(page.entries);
            roster.undecided = roster.undecided.saturating_add(page.undecided);
            next = page.next;
        }
        Ok(roster)
    }

    pub async fn submit(
        &self,
        agent: &AgentId,
        prompt: SecretText,
        bindings: Vec<BindingRequest>,
        forge_tokens: ForgeTokens,
    ) -> Result<TaskView, TaskerError> {
        self.submitted(agent, prompt, bindings, forge_tokens, Carry::Verb)
            .await
    }

    pub async fn task_agent(
        &self,
        agent: &AgentId,
        prompt: SecretText,
        bindings: Vec<BindingRequest>,
    ) -> Result<TaskView, TaskerError> {
        self.submitted(
            agent,
            prompt,
            bindings,
            ForgeTokens::default(),
            Carry::ToolInvoke,
        )
        .await
    }

    async fn submitted(
        &self,
        agent: &AgentId,
        prompt: SecretText,
        bindings: Vec<BindingRequest>,
        forge_tokens: ForgeTokens,
        carry: Carry,
    ) -> Result<TaskView, TaskerError> {
        let task = TaskSubmission {
            schema: TASK_SCHEMA.into(),
            version: TASK_VERSION,
            agent: agent.as_str().into(),
            ask: Ask::Prompt { prompt },
            labels: Labels {},
            bindings,
        };
        match self
            .call(Verb::TaskSubmit { task, forge_tokens }, true, carry)
            .await?
        {
            Payload::TaskAccepted(view) => Ok(view),
            other => Err(unexpected("task.submit", &other)),
        }
    }

    /// The `git` forges of the caller's catalog, once its bytes match their digest.
    pub async fn forges(&self) -> Result<Vec<Forge>, TaskerError> {
        match self.call(Verb::ToolCatalog {}, false, Carry::Verb).await? {
            Payload::ToolCatalog(reply) => crate::catalog::verify(&reply)
                .map(|g| crate::catalog::forges(&g))
                .map_err(|e| TaskerError::Protocol(format!("tool.catalog: {e:?}"))),
            other => Err(unexpected("tool.catalog", &other)),
        }
    }

    pub async fn add(
        &self,
        task: &TaskRef,
        text: SecretText,
        bindings: Vec<BindingRequest>,
        forge_tokens: ForgeTokens,
    ) -> Result<TaskView, TaskerError> {
        let verb = Verb::TaskAdd {
            task: task.clone(),
            text,
            bindings,
            forge_tokens,
        };
        self.acknowledged("task.add", verb).await
    }

    pub async fn status(&self, task: &TaskRef) -> Result<TaskView, TaskerError> {
        let verb = Verb::TaskStatus { task: task.clone() };
        match self.call(verb, false, Carry::Verb).await? {
            Payload::TaskState(view) => Ok(view),
            other => Err(unexpected("task.status", &other)),
        }
    }

    pub async fn list_page(
        &self,
        agent: &AgentId,
        after: Option<TaskCursor>,
    ) -> Result<TaskPage, TaskerError> {
        let verb = Verb::TaskList {
            agent: agent.as_str().into(),
            after,
        };
        match self.call(verb, false, Carry::Verb).await? {
            Payload::TaskList(page) => Ok(page),
            other => Err(unexpected("task.list", &other)),
        }
    }

    pub async fn list(&self, agent: &AgentId) -> Result<Vec<TaskView>, TaskerError> {
        let mut all = Vec::new();
        let mut after = None;
        loop {
            let TaskPage { entries, next } = self.list_page(agent, after.clone()).await?;
            all.extend(entries);
            match next {
                Some(next) if after.as_ref() == Some(&next) => {
                    return Err(TaskerError::Protocol(
                        "the kernel's task cursor did not advance".into(),
                    ))
                }
                Some(next) => after = Some(next),
                None => return Ok(all),
            }
        }
    }

    pub async fn stop(&self, task: &TaskRef) -> Result<TaskView, TaskerError> {
        self.acknowledged("task.stop", Verb::TaskStop { task: task.clone() })
            .await
    }

    pub async fn drop(&self, task: &TaskRef) -> Result<TaskView, TaskerError> {
        self.acknowledged("task.drop", Verb::TaskDrop { task: task.clone() })
            .await
    }

    /// Stops all of the caller's own work, with every agent.
    pub async fn stop_all(&self) -> Result<StoppedAllView, TaskerError> {
        match self.call(Verb::StopAll, true, Carry::Verb).await? {
            Payload::StoppedAll(view) => Ok(view),
            other => Err(unexpected("stop_all", &other)),
        }
    }

    pub async fn collect(
        &self,
        agent: &AgentId,
        after: Option<TaskCursor>,
    ) -> Result<TaskReportPage, TaskerError> {
        self.collect_from(agent, after, None).await
    }

    /// `task`'s report or close notice alone; `after` acknowledges it alone.
    pub async fn collect_one(
        &self,
        agent: &AgentId,
        task: &TaskRef,
        after: Option<TaskCursor>,
    ) -> Result<TaskReportPage, TaskerError> {
        self.collect_from(agent, after, Some(task.clone())).await
    }

    /// [`Self::collect_one`] with a task, [`Self::collect`] without.
    pub async fn collect_from(
        &self,
        agent: &AgentId,
        after: Option<TaskCursor>,
        task: Option<TaskRef>,
    ) -> Result<TaskReportPage, TaskerError> {
        let verb = Verb::TaskCollect {
            agent: agent.as_str().into(),
            after,
            task,
        };
        match self.call(verb, true, Carry::Verb).await? {
            Payload::TaskReports(page) => Ok(page),
            other => Err(unexpected("task.collect", &other)),
        }
    }

    async fn acknowledged(&self, name: &str, verb: Verb) -> Result<TaskView, TaskerError> {
        match self.call(verb, true, Carry::Verb).await? {
            Payload::TaskAcknowledged(view) => Ok(view),
            other => Err(unexpected(name, &other)),
        }
    }

    async fn call(
        &self,
        verb: Verb,
        outcome_unknown: bool,
        carry: Carry,
    ) -> Result<Payload, TaskerError> {
        let counted = maknae_proto::carries_board_unseen(&verb);
        let sent = match carry {
            Carry::Verb => self.link.send_located(verb).await,
            Carry::ToolInvoke => self.link.invoke_located(verb).await,
        };
        *self.unseen.lock().unwrap_or_else(PoisonError::into_inner) = match &sent {
            Ok(sent) if counted && matches!(sent.outcome, SentOutcome::Payload(_)) => {
                sent.board_unseen
            }
            _ => None,
        };
        match sent.map(|sent| sent.outcome) {
            Ok(SentOutcome::Payload(payload)) => Ok(payload),
            Ok(SentOutcome::Refused { .. }) => Err(TaskerError::Refused { outcome_unknown }),
            Ok(other) => Err(TaskerError::Protocol(format!(
                "a tasker verb answered with {other:?}"
            ))),
            Err(f) => Err(TaskerError::Unreachable {
                after_write: f.after_write,
                why: f.why,
            }),
        }
    }
}

fn unexpected(verb: &str, got: &Payload) -> TaskerError {
    TaskerError::Protocol(format!("{verb} answered with {got:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plane::fake::{refused, FakeKernel, Scripted};
    use maknae_proto::{RespResult, Response, TaskId, TaskReportView, TaskState};

    fn client(
        transport: maknae_config::TransportConfig,
        answers: Vec<RespResult>,
    ) -> TaskerClient<FakeKernel> {
        TaskerClient::over(FakeKernel::answering(answers), transport)
    }

    fn text(s: &str) -> SecretText {
        SecretText::from(zeroize::Zeroizing::new(s.into()))
    }

    fn agent() -> AgentId {
        AgentId::parse("hobi").unwrap()
    }

    fn task_ref() -> TaskRef {
        TaskRef::from_id(&TaskId([3; 16]))
    }

    fn view(seq: u64) -> TaskView {
        TaskView {
            task: task_ref(),
            agent: "hobi".into(),
            state: TaskState::Queued,
            close: None,
            submitted_secs: 0,
            elapsed_secs: 0,
            actions: 0,
            last_action_secs: None,
            cursor: TaskCursor::from_seq(seq),
            bindings: vec![],
            reach: vec![],
        }
    }

    struct Unreachable;
    impl Dial for Unreachable {
        type Stream = tokio::io::DuplexStream;
        async fn dial(&self) -> Result<tokio::io::DuplexStream, maknae_vault::VaultError> {
            Err(maknae_vault::VaultError::MissingKey(
                "sentinel-630-unreachable",
            ))
        }
    }

    fn git(server: &str, base: &str, change: Option<u64>) -> BindingRequest {
        BindingRequest::Git(maknae_proto::GitRef {
            server: server.into(),
            base: base.into(),
            change,
        })
    }

    fn counted(result: RespResult, unseen: Option<BoardUnseen>) -> Scripted {
        let mut response = Response::new(maknae_proto::PROTOCOL_VERSION, result, None);
        response.board_unseen = unseen;
        Scripted::Response(Box::new(response))
    }

    #[tokio::test]
    async fn the_tasker_keeps_the_count_of_its_last_reply() {
        let state = || RespResult::Ok(Payload::TaskState(view(1)));
        let c = TaskerClient::over(
            FakeKernel::scripted(vec![
                counted(state(), Some(BoardUnseen::Exact(4))),
                counted(state(), None),
            ]),
            Default::default(),
        );
        c.status(&task_ref()).await.unwrap();
        assert_eq!(c.take_board_unseen(), Some(BoardUnseen::Exact(4)));
        assert_eq!(c.take_board_unseen(), None);
        c.status(&task_ref()).await.unwrap();
        assert_eq!(c.take_board_unseen(), None);
    }

    #[tokio::test]
    async fn a_count_on_a_reply_the_person_did_not_type_is_dropped() {
        let page = RespResult::Ok(Payload::TaskList(TaskPage {
            entries: vec![],
            next: None,
        }));
        let reports = RespResult::Ok(Payload::TaskReports(TaskReportPage {
            entries: vec![],
            next: None,
        }));
        let c = TaskerClient::over(
            FakeKernel::scripted(vec![
                counted(
                    RespResult::Ok(Payload::TaskState(view(1))),
                    Some(BoardUnseen::Exact(4)),
                ),
                counted(page, Some(BoardUnseen::Exact(5))),
                counted(reports, Some(BoardUnseen::Over)),
            ]),
            Default::default(),
        );
        c.status(&task_ref()).await.unwrap();
        c.list_page(&agent(), None).await.unwrap();
        assert_eq!(c.take_board_unseen(), None);
        c.collect(&agent(), None).await.unwrap();
        assert_eq!(c.take_board_unseen(), None);
    }

    #[tokio::test]
    async fn a_count_on_a_refusal_is_never_kept() {
        let c = TaskerClient::over(
            FakeKernel::scripted(vec![
                counted(
                    RespResult::Ok(Payload::TaskState(view(1))),
                    Some(BoardUnseen::Exact(4)),
                ),
                counted(refused(), Some(BoardUnseen::Exact(7))),
            ]),
            Default::default(),
        );
        c.status(&task_ref()).await.unwrap();
        assert!(c.status(&task_ref()).await.is_err());
        assert_eq!(c.take_board_unseen(), None);
    }

    #[tokio::test]
    async fn a_failed_call_keeps_no_count() {
        let c = TaskerClient::over(
            FakeKernel::scripted(vec![
                counted(
                    RespResult::Ok(Payload::TaskState(view(1))),
                    Some(BoardUnseen::Exact(4)),
                ),
                Scripted::HangUp,
            ]),
            Default::default(),
        );
        c.status(&task_ref()).await.unwrap();
        assert!(c.status(&task_ref()).await.is_err());
        assert_eq!(c.take_board_unseen(), None);
    }

    #[tokio::test]
    async fn stop_all_sends_the_verb_and_returns_what_the_kernel_stopped() {
        let stopped = StoppedAllView {
            stopped: 2,
            dropped: 1,
            aborted: 0,
            applied: false,
        };
        let c = client(
            Default::default(),
            vec![RespResult::Ok(Payload::StoppedAll(stopped))],
        );
        assert_eq!(c.stop_all().await.unwrap(), stopped);
        let seen = c.link.dial_for_test().finish().await;
        assert_eq!(seen.requests[0].verb, Verb::StopAll);
    }

    #[tokio::test]
    async fn a_refused_stop_all_is_of_unknown_outcome_and_another_payload_is_a_protocol_error() {
        let c = client(Default::default(), vec![refused()]);
        assert!(matches!(
            c.stop_all().await,
            Err(TaskerError::Refused {
                outcome_unknown: true
            })
        ));
        let c = client(
            Default::default(),
            vec![RespResult::Ok(Payload::TaskState(view(1)))],
        );
        assert!(matches!(c.stop_all().await, Err(TaskerError::Protocol(_))));
    }

    #[tokio::test]
    async fn submit_sends_the_bindings_it_is_given() {
        let given = vec![
            git("github.com", "o/r", Some(7)),
            git("gitlab.example", "g/p", None),
        ];
        let c = client(
            Default::default(),
            vec![RespResult::Ok(Payload::TaskAccepted(view(1)))],
        );
        c.submit(&agent(), text("p"), given.clone(), ForgeTokens::default())
            .await
            .unwrap();
        let seen = c.link.dial_for_test().finish().await;
        match &seen.requests[0].verb {
            Verb::TaskSubmit { task, .. } => assert_eq!(task.bindings, given),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn task_agent_sends_the_submit_on_tool_invoke() {
        let given = vec![git("github.com", "o/r", Some(7))];
        let cited = TaskId([0x77; 16]);
        let c = TaskerClient::over(
            FakeKernel::scripted(vec![counted(
                RespResult::Ok(Payload::TaskAccepted(view(1))),
                Some(BoardUnseen::Exact(6)),
            )]),
            Default::default(),
        );
        *c.link.cite_for_test() = Some(cited);
        assert_eq!(
            c.task_agent(&agent(), text("sentinel-770-ask"), given.clone())
                .await,
            Ok(view(1))
        );
        assert_eq!(c.take_board_unseen(), Some(BoardUnseen::Exact(6)));
        let seen = c.link.dial_for_test().finish().await;
        assert_eq!(seen.requests.len(), 1);
        assert_eq!(seen.requests[0].task, Some(cited));
        let Verb::ToolInvoke { call, conversation } = &seen.requests[0].verb else {
            panic!("{:?}", seen.requests[0].verb);
        };
        assert_eq!(
            maknae_proto::KernelTool::from_entry(&call.entry),
            Some(maknae_proto::KernelTool::TaskAgent)
        );
        match maknae_proto::tool::unwrap_call(call.clone(), conversation.clone()) {
            maknae_proto::tool::Unwrapped::Kernel(Verb::TaskSubmit { task, forge_tokens }) => {
                assert_eq!(task.agent, "hobi");
                assert!(
                    matches!(&task.ask, Ask::Prompt { prompt } if prompt.expose() == "sentinel-770-ask")
                );
                assert_eq!(task.bindings, given);
                assert!(forge_tokens.is_empty());
            }
            other => panic!("{other:?}"),
        }
    }

    fn catalog(forges: &[(&str, &str, &str)]) -> maknae_proto::ToolCatalogReply {
        use maknae_graph::catalog::{encode, CatalogForge, CatalogInput};
        let bytes = encode(&CatalogInput {
            entries: vec![],
            forges: forges
                .iter()
                .map(|(name, host, provider)| CatalogForge {
                    name: (*name).into(),
                    kind: "git".into(),
                    host: (*host).into(),
                    provider: (*provider).into(),
                })
                .collect(),
        })
        .unwrap();
        maknae_proto::ToolCatalogReply {
            digest: maknae_proto::CatalogDigest(maknae_crypto::sha384(&bytes)),
            graph: maknae_proto::Bytes::new(zeroize::Zeroizing::new(bytes)),
        }
    }

    #[tokio::test]
    async fn forges_come_from_the_verified_catalog() {
        use maknae_config::ForgeProvider;
        let reply = catalog(&[
            ("hub", "github.com", "github"),
            ("lab", "gitlab.example:8443", "gitlab"),
        ]);
        let c = client(
            Default::default(),
            vec![RespResult::Ok(Payload::ToolCatalog(reply))],
        );
        let mut got = c.forges().await.unwrap();
        got.sort_by(|a, b| a.host.cmp(&b.host));
        assert_eq!(
            got,
            [
                Forge {
                    host: "github.com".into(),
                    provider: ForgeProvider::Github,
                },
                Forge {
                    host: "gitlab.example:8443".into(),
                    provider: ForgeProvider::Gitlab,
                },
            ]
        );
        let seen = c.link.dial_for_test().finish().await;
        assert!(matches!(seen.requests[0].verb, Verb::ToolCatalog {}));
    }

    #[tokio::test]
    async fn a_catalog_that_fails_its_digest_yields_no_forges() {
        let mut reply = catalog(&[("hub", "github.com", "github")]);
        reply.digest.0[0] ^= 1;
        let c = client(
            Default::default(),
            vec![RespResult::Ok(Payload::ToolCatalog(reply))],
        );
        assert!(matches!(c.forges().await, Err(TaskerError::Protocol(_))));
        let junk = b"not a catalog".to_vec();
        let undecodable = maknae_proto::ToolCatalogReply {
            digest: maknae_proto::CatalogDigest(maknae_crypto::sha384(&junk)),
            graph: maknae_proto::Bytes::new(zeroize::Zeroizing::new(junk)),
        };
        let c = client(
            Default::default(),
            vec![RespResult::Ok(Payload::ToolCatalog(undecodable))],
        );
        assert!(matches!(c.forges().await, Err(TaskerError::Protocol(_))));
        let c = client(Default::default(), vec![refused()]);
        assert_eq!(
            c.forges().await,
            Err(TaskerError::Refused {
                outcome_unknown: false
            })
        );
    }

    #[tokio::test]
    async fn tasker_answers_are_read_at_the_ceiling_cap() {
        let transport = maknae_config::TransportConfig {
            prompt_max_bytes: 4096,
            ..Default::default()
        };
        let cap = maknae_proto::prompt_response_cap(maknae_config::PROMPT_MAX_CEILING);
        let body = "r".repeat(cap - 4096);
        let page = TaskReportPage {
            entries: vec![TaskReportView {
                task: task_ref(),
                agent: "hobi".into(),
                close: None,
                text: text(&body),
                at_secs: 0,
                cursor: TaskCursor::from_seq(1),
            }],
            next: None,
        };
        let c = client(transport, vec![RespResult::Ok(Payload::TaskReports(page))]);
        let got = c.collect(&agent(), None).await.unwrap();
        assert_eq!(got.entries[0].text.expose().len(), body.len());
    }

    #[tokio::test]
    async fn collect_one_names_its_task_and_its_cursor() {
        let page = || {
            RespResult::Ok(Payload::TaskReports(TaskReportPage {
                entries: Vec::new(),
                next: None,
            }))
        };
        let c = client(Default::default(), vec![page(), page()]);
        c.collect_one(&agent(), &task_ref(), None).await.unwrap();
        c.collect_one(&agent(), &task_ref(), Some(TaskCursor::from_seq(4)))
            .await
            .unwrap();
        let seen = c.link.dial_for_test().finish().await;
        let sent: Vec<_> = seen.requests.iter().map(|r| r.verb.clone()).collect();
        assert_eq!(
            sent,
            [
                Verb::TaskCollect {
                    agent: "hobi".into(),
                    after: None,
                    task: Some(task_ref()),
                },
                Verb::TaskCollect {
                    agent: "hobi".into(),
                    after: Some(TaskCursor::from_seq(4)),
                    task: Some(task_ref()),
                },
            ]
        );
    }

    #[tokio::test]
    async fn a_refused_submit_is_outcome_unknown() {
        let c = client(Default::default(), vec![refused()]);
        assert_eq!(
            c.submit(&agent(), text("p"), Vec::new(), ForgeTokens::default())
                .await,
            Err(TaskerError::Refused {
                outcome_unknown: true
            })
        );
    }

    #[tokio::test]
    async fn a_refused_status_is_not() {
        let c = client(Default::default(), vec![refused()]);
        assert_eq!(
            c.status(&task_ref()).await,
            Err(TaskerError::Refused {
                outcome_unknown: false
            })
        );
    }

    #[tokio::test]
    async fn list_follows_every_page() {
        let c = client(
            Default::default(),
            vec![
                RespResult::Ok(Payload::TaskList(TaskPage {
                    entries: vec![view(1), view(2)],
                    next: Some(TaskCursor::from_seq(2)),
                })),
                RespResult::Ok(Payload::TaskList(TaskPage {
                    entries: vec![view(3)],
                    next: None,
                })),
            ],
        );
        let all = c.list(&agent()).await.unwrap();
        assert_eq!(all.len(), 3);
        let seen = c.link.dial_for_test().finish().await;
        let afters: Vec<_> = seen
            .requests
            .iter()
            .map(|r| match &r.verb {
                Verb::TaskList { after, .. } => after.clone(),
                other => panic!("unexpected verb {other:?}"),
            })
            .collect();
        assert_eq!(afters, [None, Some(TaskCursor::from_seq(2))]);
        assert_eq!(seen.frames_per_connection, [1, 1]);
    }

    #[tokio::test]
    async fn an_unreachable_kernel_is_unreachable_not_refused() {
        let c = TaskerClient::over(Unreachable, Default::default());
        match c
            .submit(&agent(), text("p"), Vec::new(), ForgeTokens::default())
            .await
        {
            Err(TaskerError::Unreachable { after_write, why }) => {
                assert!(!after_write);
                assert!(why.contains("sentinel-630-unreachable"), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn a_connection_lost_after_a_submit_is_written_is_outcome_unknown() {
        let c = client(Default::default(), vec![]);
        match c
            .submit(&agent(), text("p"), Vec::new(), ForgeTokens::default())
            .await
        {
            Err(TaskerError::Unreachable { after_write, .. }) => assert!(after_write),
            other => panic!("{other:?}"),
        }
    }

    fn agents_page(names: &[&str], next: Option<&str>, undecided: u32, banner: &str) -> RespResult {
        RespResult::Ok(Payload::Agents(AgentPage {
            entries: names
                .iter()
                .map(|n| AgentEntry {
                    agent: (*n).into(),
                    standing: maknae_proto::AgentStanding::Enrolled,
                    waiting: 0,
                    board: false,
                })
                .collect(),
            next: next.map(Into::into),
            undecided,
            banner: Some(BannerSpec {
                text: banner.into(),
                color: None,
            }),
        }))
    }

    #[tokio::test]
    async fn all_agents_sums_undecided_and_keeps_the_first_banner() {
        let c = client(
            Default::default(),
            vec![
                agents_page(&["a"], Some("a"), 1, "B"),
                agents_page(&["b"], None, 2, "B"),
            ],
        );
        let roster = c.all_agents().await.unwrap();
        assert_eq!(roster.entries.len(), 2);
        assert_eq!(roster.undecided, 3);
        assert_eq!(roster.banner.unwrap().text, "B");
    }

    #[tokio::test]
    async fn pages_that_disagree_on_the_banner_are_a_protocol_error() {
        let c = client(
            Default::default(),
            vec![
                agents_page(&["a"], Some("a"), 0, "B"),
                agents_page(&["b"], None, 0, "other"),
            ],
        );
        assert!(matches!(
            c.all_agents().await,
            Err(TaskerError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn a_cursor_that_does_not_advance_ends_the_walk() {
        let c = client(
            Default::default(),
            vec![
                agents_page(&["a"], Some("a"), 0, "B"),
                agents_page(&["a"], Some("a"), 0, "B"),
            ],
        );
        assert!(matches!(
            c.all_agents().await,
            Err(TaskerError::Protocol(_))
        ));
        let c = client(
            Default::default(),
            vec![
                agents_page(&["a"], Some("b"), 0, "B"),
                agents_page(&["b"], Some("a"), 0, "B"),
                agents_page(&["a"], Some("b"), 0, "B"),
            ],
        );
        assert!(matches!(
            c.all_agents().await,
            Err(TaskerError::Protocol(_))
        ));
        let c = client(
            Default::default(),
            vec![
                RespResult::Ok(Payload::TaskList(TaskPage {
                    entries: vec![view(1)],
                    next: Some(TaskCursor::from_seq(1)),
                })),
                RespResult::Ok(Payload::TaskList(TaskPage {
                    entries: vec![view(1)],
                    next: Some(TaskCursor::from_seq(1)),
                })),
            ],
        );
        assert!(matches!(
            c.list(&agent()).await,
            Err(TaskerError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn each_verb_is_sent_as_asked_and_a_wrong_payload_is_a_protocol_error() {
        let other = TaskRef::from_id(&TaskId([4; 16]));
        let c = client(
            Default::default(),
            vec![
                RespResult::Ok(Payload::TaskAccepted(view(1))),
                RespResult::Ok(Payload::TaskAcknowledged(view(1))),
                RespResult::Ok(Payload::TaskAcknowledged(view(1))),
                RespResult::Ok(Payload::TaskAcknowledged(view(1))),
                RespResult::Ok(Payload::TaskState(view(1))),
                RespResult::Ok(Payload::TaskIdle),
                RespResult::Ok(Payload::TaskReports(TaskReportPage {
                    entries: vec![],
                    next: None,
                })),
                RespResult::Ok(Payload::TaskList(TaskPage {
                    entries: vec![],
                    next: None,
                })),
                agents_page(&[], None, 0, "B"),
            ],
        );
        assert!(c
            .submit(&agent(), text("ask"), Vec::new(), ForgeTokens::default())
            .await
            .is_ok());
        assert!(c
            .add(
                &task_ref(),
                text("more"),
                Vec::new(),
                ForgeTokens::default()
            )
            .await
            .is_ok());
        assert!(c.stop(&task_ref()).await.is_ok());
        assert!(c.drop(&other).await.is_ok());
        assert!(c.status(&other).await.is_ok());
        assert!(matches!(
            c.status(&task_ref()).await,
            Err(TaskerError::Protocol(_))
        ));
        let after = TaskCursor::from_seq(9);
        assert!(c.collect(&agent(), Some(after.clone())).await.is_ok());
        assert!(c.list(&agent()).await.is_ok());
        assert!(c.agents(Some("a".into())).await.is_ok());
        let seen = c.link.dial_for_test().finish().await;
        let verbs: Vec<_> = seen.requests.iter().map(|r| r.verb.clone()).collect();
        assert!(matches!(
            &verbs[0],
            Verb::TaskSubmit { task, .. } if task.agent == "hobi"
                && matches!(&task.ask, Ask::Prompt { prompt } if prompt.expose() == "ask")
        ));
        assert!(matches!(
            &verbs[1],
            Verb::TaskAdd { task, text, .. } if *task == task_ref() && text.expose() == "more"
        ));
        assert!(matches!(&verbs[2], Verb::TaskStop { task } if *task == task_ref()));
        assert!(matches!(&verbs[3], Verb::TaskDrop { task } if *task == other));
        assert!(matches!(&verbs[4], Verb::TaskStatus { task } if *task == other));
        assert!(matches!(&verbs[5], Verb::TaskStatus { task } if *task == task_ref()));
        assert!(matches!(
            &verbs[6],
            Verb::TaskCollect { agent, after: a, task: None } if agent == "hobi" && *a == Some(after.clone())
        ));
        assert!(matches!(
            &verbs[7],
            Verb::TaskList { agent, after: None } if agent == "hobi"
        ));
        assert!(matches!(
            &verbs[8],
            Verb::AgentList { after: Some(a) } if a == "a"
        ));
    }

    #[tokio::test]
    async fn every_refusal_says_whether_the_outcome_is_unknown() {
        async fn refusal<F, Fut, T>(call: F) -> TaskerError
        where
            F: FnOnce(TaskerClient<FakeKernel>) -> Fut,
            Fut: std::future::Future<Output = Result<T, TaskerError>>,
        {
            let c = client(Default::default(), vec![refused()]);
            match call(c).await {
                Err(e) => e,
                Ok(_) => panic!("a refusal was answered Ok"),
            }
        }
        let want = |outcome_unknown| TaskerError::Refused { outcome_unknown };
        let t = task_ref();
        let a = agent();
        assert_eq!(
            refusal(|c| async move {
                c.submit(&a, text("p"), Vec::new(), ForgeTokens::default())
                    .await
            })
            .await,
            want(true)
        );
        let (t1, t2, t3, t4) = (t.clone(), t.clone(), t.clone(), t.clone());
        assert_eq!(
            refusal(|c| async move {
                c.add(&t1, text("p"), Vec::new(), ForgeTokens::default())
                    .await
            })
            .await,
            want(true)
        );
        assert_eq!(
            refusal(|c| async move { c.stop(&t2).await }).await,
            want(true)
        );
        assert_eq!(
            refusal(|c| async move { c.drop(&t3).await }).await,
            want(true)
        );
        let a = agent();
        assert_eq!(
            refusal(|c| async move { c.collect(&a, None).await }).await,
            want(true)
        );
        assert_eq!(
            refusal(|c| async move { c.status(&t4).await }).await,
            want(false)
        );
        let a = agent();
        assert_eq!(
            refusal(|c| async move { c.list(&a).await }).await,
            want(false)
        );
        assert_eq!(
            refusal(|c| async move { c.agents(None).await }).await,
            want(false)
        );
    }

    #[tokio::test]
    async fn a_prompt_too_large_to_encode_fails_before_the_write() {
        let transport = maknae_config::TransportConfig {
            prompt_max_bytes: 4096,
            ..Default::default()
        };
        let over = "p".repeat(maknae_proto::task_request_cap(4096));
        let c = client(transport, vec![]);
        assert!(matches!(
            c.submit(&agent(), text(&over), Vec::new(), ForgeTokens::default())
                .await,
            Err(TaskerError::Unreachable {
                after_write: false,
                ..
            })
        ));
        assert!(c.link.dial_for_test().finish().await.requests.is_empty());
    }

    struct Stalled;
    impl Dial for Stalled {
        type Stream = tokio::io::DuplexStream;
        async fn dial(&self) -> Result<tokio::io::DuplexStream, maknae_vault::VaultError> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn a_handshake_that_times_out_fails_before_the_write() {
        let transport = maknae_config::TransportConfig {
            handshake_timeout_ms: 20,
            ..Default::default()
        };
        let c = TaskerClient::over(Stalled, transport);
        match c.status(&task_ref()).await {
            Err(TaskerError::Unreachable { after_write, why }) => {
                assert!(!after_write);
                assert!(why.contains("handshake"), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }
}
