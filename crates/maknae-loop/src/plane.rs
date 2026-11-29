//! The real Plane: one authenticated client, one connection per verb. Needs a
//! live daemon, Vault and certificates, so it is T3; every decision it feeds
//! is T1 in `maknae_agent::wire`.
use crate::keys::{AgentKeys, KeySupply};
use crate::send::{send_stamped, send_via, write_request, Carry, SendFailure, Sent, Wire};
use maknae_agent::plane::{
    DeleteOutcome, ListOutcome, MkdirOutcome, Plane, PlaneError, ReadBasis, ReadOutcome,
    StatOutcome, WriteOutcome,
};
use maknae_agent::wire::{
    check_for, close_outcome, list_outcome, open_outcome, prompt_outcome, read_outcome,
    stat_outcome, write_outcome, WireOutcome,
};
use maknae_config::AgentId;
use maknae_config::TransportConfig;
use maknae_proto::{ConversationId, ConversationView, ProviderChoice, TaskId, Turn, Verb};
use maknae_vault::{
    AuthenticatedStream, PlaneClient, PlaneConnector, PlaneSubject, TrustBundle, VaultError,
};
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

/// A wrapped key whose frame was refused as too large before it was sent, so it is unconsumed.
pub struct Spare {
    conversation: String,
    minted_at: u64,
    choice: ProviderChoice,
}

pub const SPARE_MAX_AGE_SECS: u64 = maknae_vault::USER_KEY_WRAP_TTL.as_secs() / 2;

fn take_spare(spare: &mut Option<Spare>, conversation: &str, now: u64) -> Option<Spare> {
    let s = spare.take()?;
    (s.conversation == conversation && now <= s.minted_at + SPARE_MAX_AGE_SECS).then_some(s)
}

/// Measured against the frame cap before sending (ADR-0023 d7).
pub(crate) fn frame_fits(verb: &Verb, cap: usize) -> bool {
    maknae_proto::encode_request_zeroizing(
        &maknae_proto::Request {
            task: None,
            protocol_version: maknae_proto::PROTOCOL_VERSION,
            verb: verb.clone(),
        },
        cap,
    )
    .is_ok()
}

/// Opens one connection to the kernel. Every verb dials its own: the kernel
/// binds a connection's audit task once (send.rs).
pub trait Dial: Send + Sync {
    type Stream: Wire;
    fn dial(&self) -> impl Future<Output = Result<Self::Stream, VaultError>> + Send;
}

pub struct PlaneDial {
    socket: PathBuf,
    client: Arc<PlaneClient>,
    trust: Arc<TrustBundle>,
}

impl PlaneDial {
    pub fn new(socket: PathBuf, client: Arc<PlaneClient>, trust: Arc<TrustBundle>) -> Self {
        Self {
            socket,
            client,
            trust,
        }
    }
}

impl Dial for PlaneDial {
    type Stream = AuthenticatedStream;
    fn dial(&self) -> impl Future<Output = Result<AuthenticatedStream, VaultError>> + Send {
        PlaneConnector::connect(&self.socket, &self.client, &self.trust)
    }
}

/// What a loop and its task client share: the way to the kernel and the cited task.
pub(crate) struct Link<D> {
    dial: D,
    transport: TransportConfig,
    cite: Mutex<Option<TaskId>>,
}

/// A claim, heartbeat or catalog fetch never cites (the kernel ends a connection whose cited task
/// is not `Working`); every other verb a loop sends carries the cite.
fn cite_for(verb: &Verb, cited: Option<TaskId>) -> Option<TaskId> {
    match verb {
        Verb::TaskClaim { .. } | Verb::ToolCatalog {} => None,
        _ => cited,
    }
}

impl<D: Dial> Link<D> {
    pub(crate) fn new(dial: D, transport: TransportConfig) -> Self {
        Self {
            dial,
            transport,
            cite: Mutex::new(None),
        }
    }

    fn cited(&self) -> Option<TaskId> {
        // A poisoned guard still holds a whole `Option<TaskId>`: it is only ever assigned.
        *self.cite.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn transport(&self) -> &TransportConfig {
        &self.transport
    }

    #[cfg(test)]
    pub(crate) fn dial_for_test(&self) -> &D {
        &self.dial
    }

    #[cfg(test)]
    pub(crate) fn cite_for_test(&self) -> std::sync::MutexGuard<'_, Option<TaskId>> {
        self.cite.lock().unwrap()
    }

    pub(crate) async fn send_located(&self, verb: Verb) -> Result<Sent, SendFailure> {
        self.send_diagnosed(verb, Carry::Verb, &mut |_| {}).await
    }

    /// [`Self::send_located`] for a model tool call, carried on `ToolInvoke`.
    pub(crate) async fn invoke_located(&self, verb: Verb) -> Result<Sent, SendFailure> {
        self.send_diagnosed(verb, Carry::ToolInvoke, &mut |_| {})
            .await
    }

    /// One configured tool call, with the cited task and `workspace` delegated.
    #[expect(
        dead_code,
        reason = "the configured plane call (#771 Task 6) is its caller"
    )]
    pub(crate) async fn configured(
        &self,
        call: maknae_proto::ToolCall,
        conversation: Option<String>,
        workspace: Option<std::os::fd::OwnedFd>,
    ) -> Result<crate::send::ConfiguredReply, SendFailure> {
        crate::send::send_configured(
            self.dial.dial(),
            self.cited(),
            call,
            conversation,
            workspace,
            &self.transport,
        )
        .await
    }

    pub(crate) async fn send_stamped(&self, verb: Verb) -> Result<Sent, String> {
        self.send_located(verb).await.map_err(|f| f.why)
    }

    pub(crate) async fn send_counted(
        &self,
        verb: Verb,
        diag: &mut (dyn FnMut(String) + Send),
    ) -> Result<Sent, String> {
        self.send_diagnosed(verb, Carry::Verb, diag)
            .await
            .map_err(|f| f.why)
    }

    async fn send_diagnosed(
        &self,
        verb: Verb,
        carry: Carry,
        diag: &mut (dyn FnMut(String) + Send),
    ) -> Result<Sent, SendFailure> {
        send_stamped(
            self.dial.dial(),
            cite_for(&verb, self.cited()),
            verb,
            None,
            crate::mutation::WriteCheck::Unchecked,
            carry,
            &self.transport,
            diag,
        )
        .await
    }

    pub(crate) async fn send(
        &self,
        verb: Verb,
        content: Option<maknae_proto::Bytes>,
        check: crate::mutation::WriteCheck,
        diag: &mut (dyn FnMut(String) + Send),
    ) -> Result<crate::outcome::SentOutcome, String> {
        self.carried(verb, content, check, Carry::Verb, diag).await
    }

    /// [`Self::send`] for a model tool call, carried on `ToolInvoke`.
    pub(crate) async fn invoke(
        &self,
        verb: Verb,
        content: Option<maknae_proto::Bytes>,
        check: crate::mutation::WriteCheck,
        diag: &mut (dyn FnMut(String) + Send),
    ) -> Result<crate::outcome::SentOutcome, String> {
        self.carried(verb, content, check, Carry::ToolInvoke, diag)
            .await
    }

    async fn carried(
        &self,
        verb: Verb,
        content: Option<maknae_proto::Bytes>,
        check: crate::mutation::WriteCheck,
        carry: Carry,
        diag: &mut (dyn FnMut(String) + Send),
    ) -> Result<crate::outcome::SentOutcome, String> {
        send_via(
            self.dial.dial(),
            cite_for(&verb, self.cited()),
            verb,
            content,
            check,
            carry,
            &self.transport,
            diag,
        )
        .await
    }
}

/// Each loop owns its client: one loop's token lifecycle must not reach another's.
pub struct LoopPlane<K: KeySupply, D: Dial = PlaneDial> {
    link: Arc<Link<D>>,
    output_tokens: Option<u64>,
    write_max: usize,
    keys: K,
    spare: Option<Spare>,
    diagnostics: Vec<String>,
    board_unseen: Option<maknae_proto::BoardUnseen>,
}

impl<K: KeySupply> LoopPlane<K, PlaneDial> {
    pub fn new(
        transport: TransportConfig,
        client: PlaneClient,
        trust: Arc<TrustBundle>,
        output_tokens: Option<u64>,
        write_max: usize,
        keys: K,
    ) -> Self {
        let socket = transport.socket_path.clone();
        Self::over(
            transport,
            socket,
            Arc::new(client),
            trust,
            output_tokens,
            write_max,
            keys,
        )
    }

    fn over(
        transport: TransportConfig,
        socket: PathBuf,
        client: Arc<PlaneClient>,
        trust: Arc<TrustBundle>,
        output_tokens: Option<u64>,
        write_max: usize,
        keys: K,
    ) -> Self {
        let dial = PlaneDial {
            socket,
            client,
            trust,
        };
        Self::dialled(dial, transport, output_tokens, write_max, keys)
    }

    pub fn into_client(self) -> Arc<PlaneClient> {
        Arc::clone(&self.link.dial.client)
    }
}

/// Refuses a client whose leaf would not be `agent`'s own.
fn agent_subject(subject: &PlaneSubject, agent: &AgentId) -> Result<(), String> {
    match subject {
        PlaneSubject::Agent(id) if id == agent => Ok(()),
        PlaneSubject::Agent(id) => Err(format!(
            "the plane client is agent {}'s, not agent {}'s",
            id.as_str(),
            agent.as_str()
        )),
        PlaneSubject::Fixed(plane) => Err(format!(
            "the plane client is the {plane:?} plane's, not agent {}'s",
            agent.as_str()
        )),
    }
}

impl LoopPlane<AgentKeys, PlaneDial> {
    /// The agent's loop: the kernel's agent socket, under the leaf of the same
    /// client its keys read with.
    pub fn for_agent(
        transport: TransportConfig,
        trust: Arc<TrustBundle>,
        output_tokens: Option<u64>,
        write_max: usize,
        keys: AgentKeys,
    ) -> Result<Self, String> {
        let client = Arc::clone(keys.reader());
        agent_subject(client.subject(), keys.agent())?;
        let socket = transport.agent_socket_path.clone();
        Ok(Self::over(
            transport,
            socket,
            client,
            trust,
            output_tokens,
            write_max,
            keys,
        ))
    }
}

impl<K: KeySupply, D: Dial> LoopPlane<K, D> {
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_dial(
        dial: D,
        transport: TransportConfig,
        output_tokens: Option<u64>,
        write_max: usize,
        keys: K,
    ) -> Self {
        Self::dialled(dial, transport, output_tokens, write_max, keys)
    }

    fn dialled(
        dial: D,
        transport: TransportConfig,
        output_tokens: Option<u64>,
        write_max: usize,
        keys: K,
    ) -> Self {
        LoopPlane {
            link: Arc::new(Link {
                dial,
                transport,
                cite: Mutex::new(None),
            }),
            output_tokens,
            write_max,
            keys,
            spare: None,
            diagnostics: vec![],
            board_unseen: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn link_for_test(&self) -> &D {
        &self.link.dial
    }

    /// Every later file, session and report request carries `task` until it is replaced.
    pub fn cite(&self, task: Option<TaskId>) {
        *self
            .link
            .cite
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = task;
    }

    pub fn tasks(&self) -> crate::task::TaskClient<D> {
        crate::task::TaskClient::over(Arc::clone(&self.link))
    }

    /// The tasker verbs over this plane's link, each carrying the plane's cite.
    pub fn tasker(&self) -> crate::tasker::TaskerClient<D> {
        crate::tasker::TaskerClient::on(Arc::clone(&self.link))
    }

    /// A whole-file read that belongs to no conversation, carrying the cite.
    pub async fn read_whole(&mut self, path: &str) -> ReadOutcome {
        let diagnostics = &mut self.diagnostics;
        read_outcome(
            self.link
                .send(
                    Verb::Read {
                        path: path.to_string(),
                        conversation: None,
                        page: Some(maknae_proto::WHOLE_FILE),
                    },
                    None,
                    crate::mutation::WriteCheck::Unchecked,
                    &mut |l| diagnostics.push(l),
                )
                .await
                .map(WireOutcome::from),
        )
    }

    /// The directory is created mode 0700, as every subject-side mkdir is.
    pub async fn mkdir(
        &mut self,
        path: &str,
        parents: bool,
        conversation: Option<&str>,
    ) -> WriteOutcome {
        self.made(path, parents, conversation, Carry::Verb).await
    }

    pub async fn delete(
        &mut self,
        path: &str,
        recursive: bool,
        conversation: Option<&str>,
    ) -> WriteOutcome {
        self.removed(path, recursive, conversation, Carry::Verb)
            .await
    }

    async fn made(
        &mut self,
        path: &str,
        parents: bool,
        conversation: Option<&str>,
        carry: Carry,
    ) -> WriteOutcome {
        self.namespace(
            Verb::FsMkdir {
                path: path.to_string(),
                parents,
                components: Vec::new(),
                conversation: conversation.map(str::to_string),
            },
            carry,
        )
        .await
    }

    async fn removed(
        &mut self,
        path: &str,
        recursive: bool,
        conversation: Option<&str>,
        carry: Carry,
    ) -> WriteOutcome {
        self.namespace(
            Verb::FsDelete {
                path: path.to_string(),
                recursive,
                conversation: conversation.map(str::to_string),
            },
            carry,
        )
        .await
    }

    async fn namespace(&mut self, verb: Verb, carry: Carry) -> WriteOutcome {
        let diagnostics = &mut self.diagnostics;
        write_outcome(
            self.link
                .carried(
                    verb,
                    None,
                    crate::mutation::WriteCheck::Unchecked,
                    carry,
                    &mut |l| diagnostics.push(l),
                )
                .await
                .map(WireOutcome::from),
        )
    }

    /// A file write that is not the model's tool call: Maknae's own, on `FsWrite`.
    pub async fn store(
        &mut self,
        conversation: Option<&str>,
        path: &str,
        content: &[u8],
        basis: ReadBasis,
    ) -> WriteOutcome {
        self.put(conversation, path, content, basis, Carry::Verb)
            .await
    }

    async fn put(
        &mut self,
        conversation: Option<&str>,
        path: &str,
        content: &[u8],
        basis: ReadBasis,
        carry: Carry,
    ) -> WriteOutcome {
        // The prompt-budget refusal is LOCAL and pre-send — nothing left
        // the process, nothing is on the trail, the file is untouched.
        let Ok((verb, content)) = write_request(
            path.to_string(),
            zeroize::Zeroizing::new(content.to_vec()),
            conversation.map(str::to_string),
            self.write_max,
        ) else {
            return WriteOutcome::NotSent;
        };
        let diagnostics = &mut self.diagnostics;
        let sent = self
            .link
            .carried(verb, Some(content), check_for(basis), carry, &mut |l| {
                diagnostics.push(l)
            })
            .await;
        if let Ok(crate::outcome::SentOutcome::NotAttempted { why }) = &sent {
            diagnostics.push(format!("write not performed: {why}; nothing was written"));
        }
        write_outcome(sent.map(WireOutcome::from))
    }
}

impl<K: KeySupply, D: Dial> Plane for LoopPlane<K, D> {
    async fn open(
        &mut self,
        cwd: &std::path::Path,
        sensitive: &[String],
    ) -> Result<ConversationId, PlaneError> {
        let cwd = cwd.to_str().ok_or_else(|| {
            PlaneError::Transport("the working directory is not valid UTF-8".into())
        })?;
        let diagnostics = &mut self.diagnostics;
        let sent = self
            .link
            .send_counted(
                Verb::SessionNew {
                    cwd: cwd.into(),
                    sensitive: sensitive.to_vec(),
                },
                &mut |l| diagnostics.push(l),
            )
            .await;
        self.board_unseen = match &sent {
            Ok(sent) if matches!(sent.outcome, crate::outcome::SentOutcome::Payload(_)) => {
                sent.board_unseen
            }
            _ => None,
        };
        open_outcome(sent.map(|sent| WireOutcome::from(sent.outcome)))
    }
    async fn close(
        &mut self,
        conversation: &ConversationId,
    ) -> Result<ConversationView, PlaneError> {
        let diagnostics = &mut self.diagnostics;
        close_outcome(
            conversation,
            self.link
                .send(
                    Verb::SessionClose {
                        conversation: conversation.clone(),
                    },
                    None,
                    crate::mutation::WriteCheck::Unchecked,
                    &mut |l| diagnostics.push(l),
                )
                .await
                .map(WireOutcome::from),
        )
    }
    async fn prompt(
        &mut self,
        conversation: &str,
        turns: &[Turn],
    ) -> Result<maknae_proto::PromptReply, PlaneError> {
        let mut verb = Verb::SessionPrompt {
            conversation: conversation.to_string(),
            turns: turns.to_vec(),
            output_tokens: self.output_tokens,
            choice: None,
        };
        let cap = maknae_proto::prompt_request_cap(self.link.transport.prompt_max_bytes);
        // Checked before the key is wrapped, so a retry after shedding reasoning costs no Vault call.
        if !frame_fits(&verb, cap) {
            return Err(PlaneError::FrameTooLarge);
        }
        let now = maknae_io::now_unix().map_err(PlaneError::Transport)?;
        let (choice, minted_at) = match take_spare(&mut self.spare, conversation, now) {
            Some(s) => (s.choice, s.minted_at),
            None => {
                let c = self
                    .keys
                    .choice(conversation, now)
                    .await
                    .map_err(PlaneError::Transport)?;
                (c, now)
            }
        };
        if let Verb::SessionPrompt { choice: c, .. } = &mut verb {
            *c = Some(choice);
        }
        if !frame_fits(&verb, cap) {
            if let Verb::SessionPrompt {
                choice: Some(choice),
                ..
            } = verb
            {
                self.spare = Some(Spare {
                    conversation: conversation.to_string(),
                    minted_at,
                    choice,
                });
            }
            return Err(PlaneError::FrameTooLarge);
        }
        let diagnostics = &mut self.diagnostics;
        prompt_outcome(
            self.link
                .send(
                    verb,
                    None,
                    crate::mutation::WriteCheck::Unchecked,
                    &mut |l| diagnostics.push(l),
                )
                .await
                .map(WireOutcome::from),
        )
    }
    async fn read(
        &mut self,
        conversation: &str,
        path: &str,
        page: maknae_proto::PageRequest,
    ) -> ReadOutcome {
        let diagnostics = &mut self.diagnostics;
        read_outcome(
            self.link
                .invoke(
                    Verb::Read {
                        path: path.to_string(),
                        conversation: Some(conversation.to_string()),
                        page: Some(page),
                    },
                    None,
                    crate::mutation::WriteCheck::Unchecked,
                    &mut |l| diagnostics.push(l),
                )
                .await
                .map(WireOutcome::from),
        )
    }
    async fn write(
        &mut self,
        conversation: &str,
        path: &str,
        content: &[u8],
        basis: ReadBasis,
    ) -> WriteOutcome {
        self.put(Some(conversation), path, content, basis, Carry::ToolInvoke)
            .await
    }
    async fn list(&mut self, conversation: &str, path: &str, after: Option<&str>) -> ListOutcome {
        let diagnostics = &mut self.diagnostics;
        list_outcome(
            self.link
                .invoke(
                    Verb::FsList {
                        path: path.to_string(),
                        after: after.map(str::to_string),
                        conversation: Some(conversation.to_string()),
                    },
                    None,
                    crate::mutation::WriteCheck::Unchecked,
                    &mut |l| diagnostics.push(l),
                )
                .await
                .map(WireOutcome::from),
        )
    }
    async fn stat(&mut self, conversation: &str, path: &str) -> StatOutcome {
        let diagnostics = &mut self.diagnostics;
        stat_outcome(
            self.link
                .invoke(
                    Verb::FsStat {
                        path: path.to_string(),
                        conversation: Some(conversation.to_string()),
                    },
                    None,
                    crate::mutation::WriteCheck::Unchecked,
                    &mut |l| diagnostics.push(l),
                )
                .await
                .map(WireOutcome::from),
        )
    }
    async fn mkdir(&mut self, conversation: &str, path: &str) -> MkdirOutcome {
        self.made(path, true, Some(conversation), Carry::ToolInvoke)
            .await
            .into()
    }
    async fn delete(&mut self, conversation: &str, path: &str, recursive: bool) -> DeleteOutcome {
        self.removed(path, recursive, Some(conversation), Carry::ToolInvoke)
            .await
            .into()
    }
    fn take_diagnostics(&mut self) -> Vec<String> {
        std::mem::take(&mut self.diagnostics)
    }
    fn take_board_unseen(&mut self) -> Option<maknae_proto::BoardUnseen> {
        self.board_unseen.take()
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use maknae_proto::{FrameCaps, Request, RespResult, Response};
    use std::collections::VecDeque;

    impl Wire for tokio::io::DuplexStream {
        fn arm(&self, _fd: std::os::fd::OwnedFd) -> bool {
            false
        }
    }

    #[derive(Default)]
    pub struct Seen {
        pub requests: Vec<Request>,
        pub classes: Vec<maknae_proto::FrameClass>,
        pub frames_per_connection: Vec<usize>,
    }

    type Answer = (RespResult, Option<maknae_proto::CatalogDigest>);

    pub enum Scripted {
        Answer(Box<Answer>),
        Response(Box<Response>),
        HangUp,
        /// A complete frame whose body is not a response.
        Garbage,
        /// Reads the request and never answers it.
        Hold,
    }

    /// Answers the first frame on each connection with the next scripted answer.
    #[derive(Default)]
    pub struct FakeKernel {
        answers: Mutex<VecDeque<Scripted>>,
        seen: Arc<Mutex<Seen>>,
        servers: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    }

    impl FakeKernel {
        pub fn answering(answers: Vec<RespResult>) -> Self {
            Self::stamped(answers.into_iter().map(|a| (a, None)).collect())
        }

        pub fn stamped(answers: Vec<Answer>) -> Self {
            Self::scripted(
                answers
                    .into_iter()
                    .map(|a| Scripted::Answer(Box::new(a)))
                    .collect(),
            )
        }

        pub fn scripted(answers: Vec<Scripted>) -> Self {
            FakeKernel {
                answers: Mutex::new(answers.into()),
                ..Default::default()
            }
        }

        pub fn seen(&self) -> Arc<Mutex<Seen>> {
            Arc::clone(&self.seen)
        }

        pub async fn finish(&self) -> Seen {
            let servers = std::mem::take(&mut *self.servers.lock().unwrap());
            for s in servers {
                s.await.unwrap();
            }
            std::mem::take(&mut *self.seen.lock().unwrap())
        }
    }

    impl Dial for FakeKernel {
        type Stream = tokio::io::DuplexStream;
        fn dial(&self) -> impl Future<Output = Result<tokio::io::DuplexStream, VaultError>> + Send {
            let (client, mut server) = tokio::io::duplex(1 << 16);
            let mut answer = self.answers.lock().unwrap().pop_front();
            let seen = Arc::clone(&self.seen);
            self.servers.lock().unwrap().push(tokio::spawn(async move {
                let caps = FrameCaps {
                    control: 1 << 26,
                    attempt: 1 << 26,
                    prompt: 1 << 26,
                };
                let mut frames = 0;
                while let Ok((class, body)) =
                    maknae_proto::read_frame_zeroizing(&mut server, &caps).await
                {
                    frames += 1;
                    let request = maknae_proto::decode_request(&body).unwrap();
                    {
                        let mut seen = seen.lock().unwrap();
                        seen.requests.push(request);
                        seen.classes.push(class);
                    }
                    let reply = match answer.take() {
                        None | Some(Scripted::HangUp) => break,
                        Some(Scripted::Hold) => continue,
                        Some(Scripted::Garbage) => vec![0xff, 0xff],
                        Some(Scripted::Answer(answer)) => {
                            let (result, catalog_digest) = *answer;
                            maknae_proto::encode_response(&Response::new(
                                maknae_proto::PROTOCOL_VERSION,
                                result,
                                catalog_digest,
                            ))
                            .unwrap()
                        }
                        Some(Scripted::Response(response)) => {
                            maknae_proto::encode_response(&response).unwrap()
                        }
                    };
                    let _ = maknae_proto::write_frame(&mut server, class, &reply).await;
                }
                seen.lock().unwrap().frames_per_connection.push(frames);
            }));
            async move { Ok(client) }
        }
    }

    pub fn refused() -> RespResult {
        RespResult::Err(maknae_proto::ProtoError {
            code: maknae_proto::ProtoErrCode::Unauthorized,
            message: "sentinel-629-refused".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maknae_proto::SealedKey;

    struct FakeKeys;
    impl KeySupply for FakeKeys {
        async fn choice(&mut self, _c: &str, _now: u64) -> Result<ProviderChoice, String> {
            Err("unused".into())
        }
    }

    struct Keys;
    impl KeySupply for Keys {
        async fn choice(&mut self, _c: &str, _now: u64) -> Result<ProviderChoice, String> {
            Ok(a_choice())
        }
    }

    fn fake_plane(answers: Vec<maknae_proto::RespResult>) -> LoopPlane<Keys, fake::FakeKernel> {
        LoopPlane::with_dial(
            fake::FakeKernel::answering(answers),
            TransportConfig::default(),
            None,
            4096,
            Keys,
        )
    }

    fn user_turn() -> Vec<Turn> {
        vec![Turn::User {
            content: vec![maknae_proto::ContentBlock::Text {
                text: maknae_proto::SecretText::from(zeroize::Zeroizing::new("hello".into())),
            }],
        }]
    }

    const VERBS: [&str; 9] = [
        "open", "close", "read", "write", "mkdir", "list", "stat", "prompt", "report",
    ];

    async fn every_cited_verb(
        plane: &mut LoopPlane<Keys, fake::FakeKernel>,
        dir: &std::path::Path,
    ) {
        let d = dir.to_str().unwrap();
        let conversation = ConversationId::parse(&"a".repeat(32)).unwrap();
        let _ = plane.open(dir, &[]).await;
        let _ = plane.close(&conversation).await;
        let _ = plane
            .read("c", &format!("{d}/absent"), maknae_proto::WHOLE_FILE)
            .await;
        let _ = plane
            .write("c", &format!("{d}/new"), b"x", ReadBasis::Unread)
            .await;
        let _ = plane
            .mkdir(&format!("{d}/tasks/users/1000"), true, None)
            .await;
        let _ = plane.list("c", d, None).await;
        let _ = plane.stat("c", d).await;
        let _ = plane.prompt("c", &user_turn()).await;
        let _ = plane
            .tasks()
            .report(
                maknae_proto::SecretText::from(zeroize::Zeroizing::new("r".into())),
                None,
            )
            .await;
    }

    #[tokio::test]
    async fn the_open_keeps_the_count_its_reply_carried() {
        let dir = tempfile::TempDir::new().unwrap();
        let conversation = ConversationId::parse(&"a".repeat(32)).unwrap();
        let mut response = maknae_proto::Response::new(
            maknae_proto::PROTOCOL_VERSION,
            maknae_proto::RespResult::Ok(maknae_proto::Payload::ConversationOpened(
                ConversationView {
                    conversation: conversation.clone(),
                    cwd: dir.path().to_str().unwrap().into(),
                    opened_at: 0,
                    last_active: 0,
                    turns: 0,
                    bytes: 0,
                    chain_head: String::new(),
                },
            )),
            None,
        );
        response.board_unseen = Some(maknae_proto::BoardUnseen::Over);
        let mut plane = LoopPlane::with_dial(
            fake::FakeKernel::scripted(vec![fake::Scripted::Response(Box::new(response))]),
            TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        assert_eq!(plane.open(dir.path(), &[]).await, Ok(conversation));
        assert_eq!(
            plane.take_board_unseen(),
            Some(maknae_proto::BoardUnseen::Over)
        );
        assert_eq!(plane.take_board_unseen(), None);
    }

    #[tokio::test]
    async fn a_count_on_a_refused_open_is_never_kept() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut response =
            maknae_proto::Response::new(maknae_proto::PROTOCOL_VERSION, fake::refused(), None);
        response.board_unseen = Some(maknae_proto::BoardUnseen::Exact(7));
        let mut plane = LoopPlane::with_dial(
            fake::FakeKernel::scripted(vec![fake::Scripted::Response(Box::new(response))]),
            TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        assert!(plane.open(dir.path(), &[]).await.is_err());
        assert_eq!(plane.take_board_unseen(), None);
    }

    #[tokio::test]
    async fn a_cited_task_is_stamped_on_every_request_until_uncited() {
        let dir = tempfile::TempDir::new().unwrap();
        let id = TaskId([0x62; 16]);
        let mut plane = fake_plane(vec![fake::refused(); 2 * VERBS.len()]);
        plane.cite(Some(id));
        every_cited_verb(&mut plane, dir.path()).await;
        plane.cite(None);
        every_cited_verb(&mut plane, dir.path()).await;
        let seen = plane.link.dial.finish().await;
        let sent: Vec<_> = seen
            .requests
            .iter()
            .map(|r| (verb_name(&r.verb), r.task))
            .collect();
        let all = |task| VERBS.map(|v| (v, task));
        assert_eq!(sent, [all(Some(id)), all(None)].concat());
    }

    #[tokio::test]
    async fn the_planes_tasker_carries_the_planes_cite() {
        let id = TaskId([0x63; 16]);
        let plane = fake_plane(vec![fake::refused(); 3]);
        plane.cite(Some(id));
        let tasker = plane.tasker();
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let text = maknae_proto::SecretText::from(zeroize::Zeroizing::new("p".into()));
        let _ = tasker
            .submit(
                &hobi,
                text,
                Vec::new(),
                maknae_proto::ForgeTokens::default(),
            )
            .await;
        let sub = maknae_proto::TaskRef::from_id(&TaskId([4; 16]));
        let _ = tasker.status(&sub).await;
        plane.cite(None);
        let _ = tasker.status(&sub).await;
        let seen = plane.link.dial.finish().await;
        let cites: Vec<_> = seen.requests.iter().map(|r| r.task).collect();
        assert_eq!(cites, [Some(id), Some(id), None]);
    }

    #[tokio::test]
    async fn each_verb_opens_its_own_connection() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut plane = fake_plane(vec![fake::refused(); VERBS.len() + 2]);
        plane.cite(Some(TaskId([7; 16])));
        every_cited_verb(&mut plane, dir.path()).await;
        let tasks = plane.tasks();
        let _ = tasks.claim().await;
        let _ = tasks.heartbeat(0).await;
        drop(tasks);
        let seen = plane.link.dial.finish().await;
        assert_eq!(seen.requests.len(), VERBS.len() + 2);
        assert_eq!(seen.frames_per_connection, vec![1; VERBS.len() + 2]);
    }

    #[test]
    fn a_tool_catalog_fetch_goes_uncited() {
        let id = Some(TaskId([1; 16]));
        assert_eq!(cite_for(&Verb::ToolCatalog {}, id), None);
    }

    #[test]
    fn only_a_claim_heartbeat_or_catalog_fetch_goes_uncited() {
        let id = Some(TaskId([1; 16]));
        let text = || maknae_proto::SecretText::from(zeroize::Zeroizing::new("r".into()));
        for seen in [None, Some(0)] {
            let claim = Verb::TaskClaim {
                seen_follow_ups: seen,
            };
            assert_eq!(cite_for(&claim, id), None);
        }
        for verb in [
            Verb::TaskReport {
                text: text(),
                seen_follow_ups: None,
            },
            Verb::FsStat {
                path: "/p".into(),
                conversation: None,
            },
            Verb::SessionClose {
                conversation: ConversationId::parse(&"b".repeat(32)).unwrap(),
            },
        ] {
            assert_eq!(cite_for(&verb, id), id, "{verb:?}");
            assert_eq!(cite_for(&verb, None), None);
        }
    }

    fn pem() -> String {
        let params = maknae_crypto::rcgen::CertificateParams::new(vec!["ca.test".into()]).unwrap();
        let key = maknae_crypto::rcgen::KeyPair::generate_for(
            &maknae_crypto::rcgen::PKCS_ECDSA_P384_SHA384,
        )
        .unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    /// A real agent client: CA pins on disk, a dead Vault, never minted.
    fn agent_client(dir: &std::path::Path, agent: &str) -> PlaneClient {
        maknae_crypto::init().unwrap();
        std::fs::create_dir_all(dir.join("tls")).unwrap();
        for f in ["maknae-root-ca.crt", "maknae-int-ca.crt", "vault-ca.crt"] {
            std::fs::write(dir.join("tls").join(f), pem()).unwrap();
        }
        let login = maknae_vault::AgentLogin {
            config_dir: dir.to_path_buf(),
            addr: "https://127.0.0.1:1".into(),
            trust_domain: "dev-01".into(),
            pki_int_mount: maknae_vault::DEFAULT_PKI_INT_MOUNT.into(),
            plane_key: maknae_crypto::plane_key::PlaneKey::ALL[0],
            approle_mount: "agents-approle".into(),
            role_id: "agent-role".into(),
            agent: AgentId::parse(agent).unwrap(),
        };
        let secret = maknae_io::MaknaeSecret::new(zeroize::Zeroizing::new("s".into())).unwrap();
        PlaneClient::for_agent(&login, secret).unwrap()
    }

    fn agent_keys(client: PlaneClient, agent: &str) -> AgentKeys {
        AgentKeys::new(
            Arc::new(client),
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
            AgentId::parse(agent).unwrap(),
            maknae_seal::SealPrivateKey::generate()
                .unwrap()
                .public_key()
                .clone(),
        )
    }

    fn trust(dir: &std::path::Path) -> Arc<TrustBundle> {
        TrustBundle::from_pins(&[&maknae_vault::load_ca_pin(dir).unwrap()]).unwrap()
    }

    #[tokio::test]
    async fn an_unminted_agent_client_reads_no_provider_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut keys = agent_keys(agent_client(dir.path(), "hobi"), "hobi");
        let got = keys
            .choice("sentinel-168-conversation", 0)
            .await
            .unwrap_err();
        assert!(
            got.starts_with("reading the agent's provider key failed: "),
            "{got}"
        );
    }

    #[test]
    fn the_agent_loop_dials_the_agent_socket_with_its_keys_own_client() {
        let dir = tempfile::TempDir::new().unwrap();
        let keys = agent_keys(agent_client(dir.path(), "hobi"), "hobi");
        let reader = Arc::clone(keys.reader());
        let transport = TransportConfig {
            socket_path: "/run/maknae/sentinel-client.sock".into(),
            agent_socket_path: "/run/maknae/sentinel-agent.sock".into(),
            ..Default::default()
        };
        let plane =
            LoopPlane::for_agent(transport.clone(), trust(dir.path()), None, 4096, keys).unwrap();
        assert_eq!(plane.link.dial.socket, transport.agent_socket_path);
        assert!(Arc::ptr_eq(&plane.link.dial.client, &reader));
        let cli = LoopPlane::new(
            transport.clone(),
            agent_client(dir.path(), "hobi"),
            trust(dir.path()),
            None,
            4096,
            FakeKeys,
        );
        assert_eq!(cli.link.dial.socket, transport.socket_path);
    }

    #[test]
    fn the_agent_loop_refuses_a_client_that_is_not_its_agents() {
        let dir = tempfile::TempDir::new().unwrap();
        let keys = agent_keys(agent_client(dir.path(), "suga"), "hobi");
        let refused = LoopPlane::for_agent(
            TransportConfig::default(),
            trust(dir.path()),
            None,
            4096,
            keys,
        );
        assert!(
            matches!(&refused, Err(m) if m.contains("agent suga's, not agent hobi's")),
            "{:?}",
            refused.as_ref().err()
        );
        let hobi = AgentId::parse("hobi").unwrap();
        assert!(agent_subject(&PlaneSubject::Agent(hobi.clone()), &hobi).is_ok());
        for plane in [maknae_vault::Plane::Cli, maknae_vault::Plane::Kernel] {
            let got = agent_subject(&PlaneSubject::Fixed(plane), &hobi).unwrap_err();
            assert!(got.contains("not agent hobi's"), "{got}");
        }
    }

    fn unwrapped(v: &Verb) -> Verb {
        match v {
            Verb::ToolInvoke { call, conversation } => {
                match maknae_proto::tool::unwrap_call(call.clone(), conversation.clone()) {
                    maknae_proto::tool::Unwrapped::Kernel(verb) => verb,
                    other => panic!("{other:?}"),
                }
            }
            other => other.clone(),
        }
    }

    fn verb_name(v: &Verb) -> &'static str {
        match &unwrapped(v) {
            Verb::SessionNew { .. } => "open",
            Verb::SessionClose { .. } => "close",
            Verb::Read { .. } => "read",
            Verb::FsWrite { .. } => "write",
            Verb::FsMkdir { .. } => "mkdir",
            Verb::FsList { .. } => "list",
            Verb::FsStat { .. } => "stat",
            Verb::SessionPrompt { .. } => "prompt",
            Verb::TaskClaim { .. } => "claim",
            Verb::TaskReport { .. } => "report",
            _ => "other",
        }
    }

    #[tokio::test]
    async fn a_dropped_exchange_leaves_the_plane_usable() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("notes.md");
        std::fs::write(&file, "sentinel-746-notes").unwrap();
        let mut plane = LoopPlane::with_dial(
            fake::FakeKernel::scripted(vec![
                fake::Scripted::Hold,
                fake::Scripted::Answer(Box::new((fake::refused(), None))),
            ]),
            TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        let seen = plane.link.dial.seen();
        {
            let turns = user_turn();
            let mut prompt = std::pin::pin!(plane.prompt("c", &turns));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while seen.lock().unwrap().requests.is_empty() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "the prompt was never written"
                );
                tokio::select! {
                    got = &mut prompt => panic!("the held prompt was answered: {got:?}"),
                    () = tokio::time::sleep(std::time::Duration::from_millis(1)) => {}
                }
            }
        }
        let read = plane
            .read("c", file.to_str().unwrap(), maknae_proto::WHOLE_FILE)
            .await;
        assert!(matches!(read, ReadOutcome::Unavailable), "{read:?}");
        let seen = plane.link.dial.finish().await;
        let sent: Vec<_> = seen.requests.iter().map(|r| verb_name(&r.verb)).collect();
        assert_eq!(sent, ["prompt", "read"]);
        assert_eq!(seen.frames_per_connection, [1, 1]);
    }

    #[tokio::test]
    async fn the_models_mkdir_and_delete_carry_its_conversation() {
        let dir = tempfile::TempDir::new().unwrap();
        let d = dir.path().to_str().unwrap();
        let mut plane = fake_plane(vec![fake::refused(); 3]);
        let made = Plane::mkdir(&mut plane, "conv-158", &format!("{d}/a-158/b")).await;
        let gone = Plane::delete(&mut plane, "conv-158", &format!("{d}/t-158"), true).await;
        let one = Plane::delete(&mut plane, "conv-158", &format!("{d}/f-158"), false).await;
        assert_eq!(made, maknae_agent::plane::MkdirOutcome::Unavailable);
        assert_eq!(
            (gone, one),
            (
                maknae_agent::plane::DeleteOutcome::Unavailable,
                maknae_agent::plane::DeleteOutcome::Unavailable
            )
        );
        let seen = plane.link.dial.finish().await;
        let sent: Vec<_> = seen
            .requests
            .iter()
            .map(|r| match unwrapped(&r.verb) {
                Verb::FsMkdir {
                    path,
                    parents,
                    conversation,
                    ..
                } => ("mkdir", path, parents, conversation),
                Verb::FsDelete {
                    path,
                    recursive,
                    conversation,
                } => ("delete", path, recursive, conversation),
                other => panic!("{other:?}"),
            })
            .collect();
        assert!(seen
            .requests
            .iter()
            .all(|r| matches!(r.verb, Verb::ToolInvoke { .. })));
        let conv = Some("conv-158".to_string());
        assert_eq!(
            sent,
            vec![
                ("mkdir", format!("{d}/a-158/b"), true, conv.clone()),
                ("delete", format!("{d}/t-158"), true, conv.clone()),
                ("delete", format!("{d}/f-158"), false, conv),
            ]
        );
    }

    fn kernel_call(verb: &Verb) -> (maknae_proto::KernelTool, Verb) {
        let Verb::ToolInvoke { call, conversation } = verb else {
            panic!("not on ToolInvoke: {verb:?}");
        };
        let tool = maknae_proto::KernelTool::from_entry(&call.entry).expect("a kernel entry");
        match maknae_proto::tool::unwrap_call(call.clone(), conversation.clone()) {
            maknae_proto::tool::Unwrapped::Kernel(inner) => (tool, inner),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn every_plane_tool_call_crosses_the_wire_on_tool_invoke() {
        use maknae_proto::KernelTool;
        let dir = tempfile::TempDir::new().unwrap();
        let d = dir.path().to_str().unwrap();
        let at = |leaf: &str| format!("{d}/{leaf}");
        let conv = || Some("c".to_string());
        let mut plane = fake_plane(vec![fake::refused(); 6]);
        let _ = Plane::read(&mut plane, "c", &at("notes-770"), maknae_proto::WHOLE_FILE).await;
        let _ = Plane::write(&mut plane, "c", &at("new-770"), b"xy", ReadBasis::Unread).await;
        let _ = Plane::list(&mut plane, "c", d, Some("after-770")).await;
        let _ = Plane::stat(&mut plane, "c", d).await;
        let _ = Plane::mkdir(&mut plane, "c", &at("a-770/b")).await;
        let _ = Plane::delete(&mut plane, "c", &at("gone-770"), true).await;
        let expected = [
            (
                KernelTool::ReadFile,
                Verb::Read {
                    path: at("notes-770"),
                    conversation: conv(),
                    page: Some(maknae_proto::WHOLE_FILE),
                },
            ),
            (
                KernelTool::WriteFile,
                Verb::FsWrite {
                    path: at("new-770"),
                    content_length: 2,
                    mode: maknae_proto::WriteMode::CreateExclusive,
                    conversation: conv(),
                },
            ),
            (
                KernelTool::ListDirectory,
                Verb::FsList {
                    path: d.into(),
                    after: Some("after-770".into()),
                    conversation: conv(),
                },
            ),
            (
                KernelTool::StatPath,
                Verb::FsStat {
                    path: d.into(),
                    conversation: conv(),
                },
            ),
            (
                KernelTool::MakeDirectory,
                Verb::FsMkdir {
                    path: at("a-770/b"),
                    parents: true,
                    components: vec!["a-770".into(), "b".into()],
                    conversation: conv(),
                },
            ),
            (
                KernelTool::DeletePath,
                Verb::FsDelete {
                    path: at("gone-770"),
                    recursive: true,
                    conversation: conv(),
                },
            ),
        ];
        let seen = plane.link.dial.finish().await;
        assert_eq!(seen.requests.len(), expected.len());
        for (i, (tool, verb)) in expected.iter().enumerate() {
            assert_eq!(kernel_call(&seen.requests[i].verb), (*tool, verb.clone()));
            assert_eq!(seen.classes[i], maknae_proto::class_of(verb), "{verb:?}");
        }
    }

    #[tokio::test]
    async fn maknaes_own_requests_stay_on_their_own_verbs() {
        let dir = tempfile::TempDir::new().unwrap();
        let d = dir.path().to_str().unwrap();
        let mut plane = fake_plane(vec![fake::refused(); 3]);
        let _ = plane.read_whole(&format!("{d}/persona-770.md")).await;
        let _ = plane
            .mkdir(&format!("{d}/tasks/users/1000"), true, None)
            .await;
        let _ = plane
            .store(
                Some("c"),
                &format!("{d}/report-770.md"),
                b"r",
                ReadBasis::Unread,
            )
            .await;
        let seen = plane.link.dial.finish().await;
        let sent: Vec<_> = seen.requests.iter().map(|r| &r.verb).collect();
        assert!(
            matches!(
                sent[0],
                Verb::Read {
                    conversation: None,
                    ..
                }
            ),
            "{:?}",
            sent[0]
        );
        assert!(
            matches!(
                sent[1],
                Verb::FsMkdir {
                    conversation: None,
                    ..
                }
            ),
            "{:?}",
            sent[1]
        );
        assert!(
            matches!(sent[2], Verb::FsWrite { conversation: Some(c), .. } if c == "c"),
            "{:?}",
            sent[2]
        );
        assert_eq!(sent.len(), 3);
    }

    #[test]
    fn loop_plane_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<LoopPlane<FakeKeys>>();
    }

    #[test]
    fn the_loops_same_content_agrees_with_the_file_versions() {
        let base = maknae_io::FileVersion {
            dev: 1,
            ino: 2,
            size: 3,
            mtime: 4,
            mtime_nsec: 5,
            ctime: 6,
            ctime_nsec: 7,
        };
        let changed: [fn(&mut maknae_io::FileVersion); 7] = [
            |v| v.dev += 1,
            |v| v.ino += 1,
            |v| v.size += 1,
            |v| v.mtime += 1,
            |v| v.mtime_nsec += 1,
            |v| v.ctime += 1,
            |v| v.ctime_nsec += 1,
        ];
        for (i, change) in changed.iter().enumerate() {
            let mut v = base;
            change(&mut v);
            assert_eq!(
                maknae_agent::plane::same_content(&base.key(), &v.key()),
                base.same_content(&v),
                "field {i}"
            );
        }
    }

    #[test]
    fn frame_fits_is_the_encoders_cap_check() {
        let verb = |n: usize| Verb::SessionPrompt {
            conversation: "c".into(),
            turns: vec![Turn::User {
                content: vec![maknae_proto::ContentBlock::Text {
                    text: maknae_proto::SecretText::from(zeroize::Zeroizing::new("a".repeat(n))),
                }],
            }],
            output_tokens: None,
            choice: None,
        };
        assert!(frame_fits(&verb(10), 65_536));
        assert!(!frame_fits(&verb(70_000), 65_536));
    }

    #[test]
    fn the_prompt_frame_is_sized_before_the_key_is_wrapped() {
        let src = include_str!("plane.rs");
        let body = &src[src.find(concat!("async fn ", "prompt(")).unwrap()..];
        let fits = body.find(concat!("frame_fits(", "&verb")).unwrap();
        let wrap = body
            .find(concat!(".choice(", "conversation, now)"))
            .unwrap();
        assert!(fits < wrap);
    }

    /// Structural tripwire: a LoopPlane needs a live daemon, so this pins the
    /// wiring by source. Without the override, the trait default drops every
    /// diagnostic line.
    #[test]
    fn loop_plane_hands_its_diagnostics_to_the_loop() {
        let src = include_str!("plane.rs");
        let body = &src[src
            .find(concat!(
                "impl<K: KeySupply, D: Dial> Plane ",
                "for LoopPlane"
            ))
            .unwrap()..];
        assert_eq!(body.matches(concat!("diagnostics", ".push(l)")).count(), 6);
        assert!(body.contains(concat!(
            "fn take_diagnostics(&mut self) -> Vec<String> {\n",
            "        std::mem::take(&mut self.diagnostics)"
        )));
    }

    fn a_choice() -> ProviderChoice {
        ProviderChoice {
            provider: "p".into(),
            model: "m".into(),
            key_subpath: "k".into(),
            key_field: "f".into(),
            sealed_key: SealedKey::new(vec![7; maknae_proto::SEALED_KEY_MIN_BYTES]).unwrap(),
        }
    }

    #[test]
    fn a_spare_choice_is_reused_once_for_its_conversation_while_its_wrap_is_young() {
        let mut spare = Some(Spare {
            conversation: "c".into(),
            minted_at: 100,
            choice: a_choice(),
        });
        assert!(take_spare(&mut spare, "other", 101).is_none());
        assert!(spare.is_none());

        let mut spare = Some(Spare {
            conversation: "c".into(),
            minted_at: 100,
            choice: a_choice(),
        });
        assert!(take_spare(&mut spare, "c", 100 + SPARE_MAX_AGE_SECS + 1).is_none());

        let mut spare = Some(Spare {
            conversation: "c".into(),
            minted_at: 100,
            choice: a_choice(),
        });
        let s = take_spare(&mut spare, "c", 100 + SPARE_MAX_AGE_SECS).unwrap();
        assert_eq!((s.choice, s.minted_at), (a_choice(), 100));
        assert!(take_spare(&mut spare, "c", 101).is_none());
    }

    #[test]
    fn a_spare_is_never_older_than_half_the_wrap() {
        assert_eq!(
            SPARE_MAX_AGE_SECS * 2,
            maknae_vault::USER_KEY_WRAP_TTL.as_secs()
        );
    }

    #[tokio::test]
    async fn a_prompt_cut_mid_exchange_leaves_the_plane_for_the_next_exchange() {
        use maknae_agent::session::{Ended, Session};
        let conversation = ConversationId::parse(&"a".repeat(32)).unwrap();
        let view = ConversationView {
            conversation: conversation.clone(),
            cwd: "/w".into(),
            opened_at: 0,
            last_active: 0,
            turns: 0,
            bytes: 0,
            chain_head: String::new(),
        };
        let ok = |p| fake::Scripted::Answer(Box::new((maknae_proto::RespResult::Ok(p), None)));
        let reply = maknae_proto::PromptReply {
            reasoning: None,
            blocks: vec![maknae_proto::ContentBlock::Text {
                text: maknae_proto::SecretText::from(zeroize::Zeroizing::new(
                    "sentinel-746-after-the-cut".into(),
                )),
            }],
            tool_calls: vec![],
            usage: None,
        };
        let kernel = fake::FakeKernel::scripted(vec![
            ok(maknae_proto::Payload::ConversationOpened(view.clone())),
            fake::Scripted::Hold,
            ok(maknae_proto::Payload::PromptReply(reply)),
            ok(maknae_proto::Payload::ConversationClosed(view.clone())),
        ]);
        let seen = kernel.seen();
        let mut plane = LoopPlane::with_dial(kernel, TransportConfig::default(), None, 4096, Keys);
        let budget = maknae_agent::drive::Budget {
            max_steps: 4,
            max_tool_calls_per_step: 1,
        };
        let context =
            maknae_agent::budget::ContextBudget::new(maknae_proto::MAX_CONTEXT_TOKENS, None)
                .unwrap();
        let mut session = Session::open(
            &mut plane,
            std::path::Path::new("/w"),
            &[],
            "go",
            budget,
            context,
            None,
        )
        .await
        .unwrap();
        let reached = async {
            while seen.lock().unwrap().requests.len() < 2 {
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
            "cut"
        };
        let hook = &mut maknae_agent::drive::NoHook;
        let ended = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            session.run_until(&mut plane, hook, reached, &mut |_| {}),
        )
        .await
        .unwrap();
        assert_eq!(ended, Ended::Interrupted("cut"));
        let Ended::Ran(out) = session
            .resume_until(
                &mut plane,
                &[],
                hook,
                std::future::pending::<()>(),
                &mut |_| {},
            )
            .await
        else {
            panic!("the next exchange was interrupted")
        };
        assert_eq!(
            out.answer.as_ref().map(|a| a.expose()),
            Some("sentinel-746-after-the-cut")
        );
        assert_eq!(session.close(&mut plane).await, Some(Ok(view)));
        let seen = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            plane.link_for_test().finish(),
        )
        .await
        .expect("the cut connection was never released");
        let verbs: Vec<_> = seen
            .requests
            .iter()
            .map(|r| match &r.verb {
                Verb::SessionNew { .. } => "open",
                Verb::SessionPrompt { .. } => "prompt",
                Verb::SessionClose { .. } => "close",
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(verbs, ["open", "prompt", "prompt", "close"]);
        assert_eq!(seen.frames_per_connection.len(), 4);
    }
}
