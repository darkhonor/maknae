//! The real Plane: one authenticated client, one connection per verb. Needs a
//! live daemon, Vault and certificates, so it is T3; every decision it feeds
//! is T1 in `maknae_agent::wire`.
use crate::catalog::{CatalogFetchError, CatalogHolder};
use crate::keys::{AgentKeys, KeySupply};
use crate::launch::{LaunchInputs, Launcher, NoHelper};
use crate::own_credentials::OwnCredentials;
use crate::send::{send_stamped, send_via, write_request, Carry, SendFailure, Sent, Wire};
use maknae_agent::call::{ConfiguredCall, ConfiguredForm};
use maknae_agent::plane::{
    ConfiguredOutcome, DeleteOutcome, ListOutcome, MkdirOutcome, OpenScope, Opened, Plane,
    PlaneError, ReadBasis, ReadOutcome, StatOutcome, ToolFormsOutcome, WebOutcome, WriteOutcome,
};
use maknae_agent::wire::{
    check_for, close_outcome, forms_outcome, list_outcome, open_outcome, prompt_outcome,
    read_outcome, stat_outcome, write_outcome, WireOutcome,
};
use maknae_config::AgentId;
use maknae_config::TransportConfig;
use maknae_proto::{CatalogDigest, SlotValue, ToolCall};
use maknae_proto::{ConversationId, ConversationView, ProviderChoice, TaskId, Turn, Verb};
use maknae_vault::{
    AuthenticatedStream, ControlTrust, Plane as PlaneKind, PlaneClient, PlaneConnector,
    PlaneSubject, SanRule, VaultError,
};
use std::collections::BTreeMap;
use std::future::Future;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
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

/// A dial that presents the client's leaf and expects the kernel's in the client's trust domain:
/// an agent's on the agent socket, a member's on the control socket.
pub struct PlaneDial {
    socket: PathBuf,
    client: Arc<PlaneClient>,
    trust: Arc<ControlTrust>,
}

impl PlaneDial {
    pub fn new(socket: PathBuf, client: Arc<PlaneClient>, trust: Arc<ControlTrust>) -> Self {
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
        PlaneConnector::connect_control(
            &self.socket,
            &self.client,
            &self.trust,
            SanRule::for_plane(PlaneKind::Kernel, self.client.deployment_id()),
        )
    }
}

/// A person's dial on the command socket: no certificate, the kernel's leaf checked as `kernel`
/// names it.
pub struct CommandDial {
    socket: PathBuf,
    trust: Arc<ControlTrust>,
    kernel: SanRule,
}

impl CommandDial {
    pub fn new(socket: PathBuf, trust: Arc<ControlTrust>, kernel: SanRule) -> Self {
        Self {
            socket,
            trust,
            kernel,
        }
    }
}

impl Dial for CommandDial {
    type Stream = AuthenticatedStream;
    fn dial(&self) -> impl Future<Output = Result<AuthenticatedStream, VaultError>> + Send {
        PlaneConnector::connect_certless(&self.socket, &self.trust, self.kernel.clone())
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
pub struct LoopPlane<K: KeySupply + OwnCredentials, D: Dial = PlaneDial, L: Launcher = NoHelper> {
    link: Arc<Link<D>>,
    output_tokens: Option<u64>,
    write_max: usize,
    keys: K,
    spare: Option<Spare>,
    diagnostics: Vec<String>,
    board_unseen: Option<maknae_proto::BoardUnseen>,
    launcher: L,
    catalog: CatalogHolder,
    catalog_answered: bool,
    stamp: Option<CatalogDigest>,
    listener: crate::web::ListenerCheck,
    ordered: bool,
}

impl<K: KeySupply + OwnCredentials> LoopPlane<K, CommandDial> {
    pub fn new(
        transport: TransportConfig,
        trust: Arc<ControlTrust>,
        kernel: SanRule,
        output_tokens: Option<u64>,
        write_max: usize,
        keys: K,
    ) -> Self {
        let dial = CommandDial::new(transport.socket_path.clone(), trust, kernel);
        Self::dialled(dial, transport, output_tokens, write_max, keys)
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
        PlaneSubject::Helper(id) => Err(format!(
            "the plane client is agent {}'s helper's, not agent {}'s",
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
    /// The agent's loop: the kernel's agent socket, under the leaf of the agent's own
    /// plane client.
    pub fn for_agent(
        transport: TransportConfig,
        trust: Arc<ControlTrust>,
        output_tokens: Option<u64>,
        write_max: usize,
        keys: AgentKeys,
        client: Arc<PlaneClient>,
    ) -> Result<Self, String> {
        agent_subject(client.subject(), keys.agent())?;
        let dial = PlaneDial::new(transport.agent_socket_path.clone(), client, trust);
        Ok(Self::dialled(
            dial,
            transport,
            output_tokens,
            write_max,
            keys,
        ))
    }
}

impl<K: KeySupply + OwnCredentials, D: Dial> LoopPlane<K, D> {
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
            launcher: NoHelper,
            catalog: CatalogHolder::default(),
            catalog_answered: false,
            stamp: None,
            listener: crate::web::ListenerCheck::HOST,
            ordered: false,
        }
    }

    /// The check a web call makes of the proxy listener before the identity is sent.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_listener_check(mut self, check: crate::web::ListenerCheck) -> Self {
        self.listener = check;
        self
    }
}

impl<K: KeySupply + OwnCredentials, D: Dial, L: Launcher> LoopPlane<K, D, L> {
    pub fn with_launcher<L2: Launcher>(self, launcher: L2) -> LoopPlane<K, D, L2> {
        LoopPlane {
            link: self.link,
            output_tokens: self.output_tokens,
            write_max: self.write_max,
            keys: self.keys,
            spare: self.spare,
            diagnostics: self.diagnostics,
            board_unseen: self.board_unseen,
            launcher,
            catalog: self.catalog,
            catalog_answered: self.catalog_answered,
            stamp: self.stamp,
            listener: self.listener,
            ordered: self.ordered,
        }
    }

    /// Rootful, every configured call is a `ToolRun` the kernel orders and the launcher is never
    /// reached; rootless, the launcher launches what the kernel signs.
    pub fn launching_in(mut self, mode: maknae_config::RuntimeMode) -> Self {
        self.ordered = match mode {
            maknae_config::RuntimeMode::Rootful => true,
            maknae_config::RuntimeMode::Rootless => false,
        };
        self
    }

    /// Fetched on the first ask, and again when a reply's stamp names another catalog.
    async fn refresh_catalog(&mut self) {
        if !self.catalog.should_fetch(self.stamp) && self.catalog_answered {
            return;
        }
        match self.tasks().tool_catalog().await {
            Ok(view) => {
                let _rejected = self.catalog.accept(view);
                self.catalog_answered = true;
            }
            Err(CatalogFetchError::NoReply(_)) => self.catalog.fetch_failed(),
            Err(CatalogFetchError::Refused(_)) => {
                self.catalog.refused();
                self.catalog_answered = true;
            }
        }
    }

    /// The site's `git` forges, `None` when the catalog was refused or could not be fetched.
    pub async fn site_forges(&mut self) -> Option<Vec<maknae_agent::hints::Forge>> {
        self.refresh_catalog().await;
        self.catalog.current().map(|g| crate::catalog::forges(&g))
    }

    /// A configured call: the kernel's decision, then the signed launch, raced against `stop`.
    pub(crate) async fn launch_configured(
        &mut self,
        conversation: &str,
        cwd: Option<&Path>,
        stop: &AtomicBool,
        call: ConfiguredCall,
        inputs: LaunchInputs,
    ) -> ConfiguredOutcome {
        let (for_kernel, for_helper) = match cwd.map(delegated_pair) {
            Some(Ok((fd, dup))) => (Some(fd), Some(dup)),
            Some(Err(e)) => {
                self.diagnostics
                    .push(format!("the working directory was not delegated: {e}"));
                (None, None)
            }
            None => (None, None),
        };
        let reply = self
            .link
            .configured(wire_call(call), Some(conversation.to_string()), for_kernel)
            .await;
        let (signed, identities) = match reply {
            Ok(crate::send::ConfiguredReply::Permitted(signed, identities)) => (signed, identities),
            Ok(crate::send::ConfiguredReply::Refused) => return ConfiguredOutcome::NotAvailable,
            Err(failure) => {
                self.diagnostics.push(failure.why);
                return ConfiguredOutcome::NotAvailable;
            }
        };
        crate::launch::run_permitted(
            &mut self.launcher,
            &mut self.keys,
            signed,
            identities,
            inputs,
            for_helper,
            stop,
            &mut self.diagnostics,
        )
        .await
    }

    /// A configured call the kernel orders and relays (#874), raced against `stop`.
    pub(crate) async fn launch_ordered(
        &mut self,
        conversation: &str,
        cwd: Option<&Path>,
        stop: &AtomicBool,
        call: ConfiguredCall,
        inputs: LaunchInputs,
    ) -> ConfiguredOutcome {
        let workspace = match cwd.map(maknae_io::open_directory_for_delegation) {
            Some(Ok(fd)) => Some(fd),
            Some(Err(e)) => {
                self.diagnostics
                    .push(format!("the working directory was not delegated: {e}"));
                None
            }
            None => None,
        };
        let ordered = crate::ordered::OrderedCall {
            call: wire_call(call),
            conversation: conversation.to_string(),
            inputs,
            workspace,
        };
        crate::ordered::run_ordered(
            &self.link.dial,
            &mut self.keys,
            self.link.cited(),
            &self.link.transport,
            ordered,
            stop,
            &mut self.diagnostics,
        )
        .await
    }

    pub(crate) fn keys(&self) -> &K {
        &self.keys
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

impl<K: KeySupply + OwnCredentials, D: Dial, L: Launcher> LoopPlane<K, D, L> {
    async fn web(
        &mut self,
        verb: Verb,
        kind: crate::web::WebKind,
        stop: &AtomicBool,
    ) -> WebOutcome {
        let diagnostics = &mut self.diagnostics;
        let sent = self
            .link
            .invoke(
                verb,
                None,
                crate::mutation::WriteCheck::Unchecked,
                &mut |l| diagnostics.push(l),
            )
            .await;
        let permit = match crate::send::web_permitted(sent) {
            Ok(permit) => permit,
            Err(None) => return WebOutcome::Unavailable,
            Err(Some(why)) => {
                self.diagnostics
                    .push(format!("maknae: web call failed: {why}"));
                return WebOutcome::Unavailable;
            }
        };
        match crate::web::answer(permit, kind, &self.listener, stop).await {
            Ok(text) => WebOutcome::Text(text),
            Err(why) => {
                self.diagnostics
                    .push(format!("maknae: web call failed: {why}"));
                WebOutcome::Unavailable
            }
        }
    }
}

fn delegated_pair(cwd: &Path) -> std::io::Result<(OwnedFd, OwnedFd)> {
    let fd = maknae_io::open_directory_for_delegation(cwd)?;
    let dup = fd.try_clone()?;
    Ok((fd, dup))
}

fn wire_call(call: ConfiguredCall) -> ToolCall {
    let (shape, slots) = match call.form {
        ConfiguredForm::Shape {
            shape,
            slots,
            binding,
        } => {
            let mut wire: BTreeMap<String, SlotValue> = slots
                .into_iter()
                .map(|(name, value)| (name, SlotValue::Text(value)))
                .collect();
            if let Some(binding) = binding {
                wire.insert(
                    maknae_proto::tool::BINDING_SLOT.into(),
                    SlotValue::Integer(binding),
                );
            }
            (shape, wire)
        }
        ConfiguredForm::Argv(tokens) => (
            maknae_proto::tool::ARGV_SHAPE.into(),
            BTreeMap::from([(
                maknae_proto::tool::ARGV_SLOT.into(),
                SlotValue::Args(tokens.into()),
            )]),
        ),
    };
    ToolCall {
        entry: call.entry,
        program: Some(call.program),
        shape,
        slots,
    }
}

impl<K: KeySupply + OwnCredentials, D: Dial, L: Launcher> Plane for LoopPlane<K, D, L> {
    async fn is_configured(&mut self, entry: &str) -> bool {
        self.refresh_catalog().await;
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
        if self.ordered {
            return self
                .launch_ordered(conversation, cwd, stop, call, inputs)
                .await;
        }
        self.launch_configured(conversation, cwd, stop, call, inputs)
            .await
    }
    async fn open(
        &mut self,
        cwd: &std::path::Path,
        scope: &OpenScope,
    ) -> Result<Opened, PlaneError> {
        let cwd = cwd.to_str().ok_or_else(|| {
            PlaneError::Transport("the working directory is not valid UTF-8".into())
        })?;
        let diagnostics = &mut self.diagnostics;
        let sent = self
            .link
            .send_counted(
                Verb::SessionNew {
                    cwd: cwd.into(),
                    sensitive: scope.sensitive.clone(),
                    bindings: scope.bindings.clone(),
                    forges: scope.forges.clone(),
                },
                &mut |l| diagnostics.push(l),
            )
            .await;
        self.board_unseen = match &sent {
            Ok(sent) if matches!(sent.outcome, crate::outcome::SentOutcome::Payload(_)) => {
                self.stamp = sent.catalog_digest;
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
    async fn tool_forms(&mut self, conversation: &str, entry: Option<&str>) -> ToolFormsOutcome {
        let diagnostics = &mut self.diagnostics;
        forms_outcome(
            self.link
                .invoke(
                    Verb::ToolForms {
                        entry: entry.map(str::to_string),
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
    async fn web_fetch(&mut self, conversation: &str, url: &str, stop: &AtomicBool) -> WebOutcome {
        let verb = Verb::WebFetch {
            url: maknae_proto::SecretText::new(url),
            conversation: Some(conversation.to_string()),
        };
        self.web(verb, crate::web::WebKind::Fetch, stop).await
    }
    async fn web_search(
        &mut self,
        conversation: &str,
        query: &str,
        stop: &AtomicBool,
    ) -> WebOutcome {
        let verb = Verb::WebSearch {
            query: maknae_proto::SecretText::new(query),
            conversation: Some(conversation.to_string()),
        };
        self.web(verb, crate::web::WebKind::Search, stop).await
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
                    launch_input: 0,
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
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use maknae_proto::SealedKey;

    struct FakeKeys;
    impl KeySupply for FakeKeys {
        async fn choice(&mut self, _c: &str, _now: u64) -> Result<ProviderChoice, String> {
            Err("unused".into())
        }
    }

    impl crate::own_credentials::OwnCredentials for FakeKeys {
        async fn forge_token(
            &mut self,
            server: &str,
        ) -> Result<maknae_io::MaknaeSecret, crate::own_credentials::OwnCredentialError> {
            crate::own_credentials::NoOwnCredentials
                .forge_token(server)
                .await
        }
    }

    struct Keys;
    impl KeySupply for Keys {
        async fn choice(&mut self, _c: &str, _now: u64) -> Result<ProviderChoice, String> {
            Ok(a_choice())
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
        let _ = plane.open(dir, &OpenScope::default()).await;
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
                    bindings: Vec::new(),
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
        assert_eq!(
            plane
                .open(dir.path(), &OpenScope::default())
                .await
                .map(|o| o.id),
            Ok(conversation)
        );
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
        assert!(plane.open(dir.path(), &OpenScope::default()).await.is_err());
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

    /// A real agent plane client whose issue socket answers nothing, never minted.
    fn agent_client(agent: &str) -> Arc<PlaneClient> {
        maknae_crypto::init().unwrap();
        let subject = PlaneSubject::Agent(AgentId::parse(agent).unwrap());
        let source = maknae_vault::SocketIssuer::new(
            "/nonexistent/issue.sock".into(),
            subject.clone(),
            maknae_vault::IdentityKey::generate().unwrap(),
            trust(),
            "dev-01",
        );
        Arc::new(PlaneClient::with_source(subject, "dev-01", Arc::new(source)).unwrap())
    }

    /// A real agent Vault login against a dead Vault, never logged in.
    fn agent_login(dir: &std::path::Path) -> maknae_vault::SecretsLogin {
        maknae_crypto::init().unwrap();
        std::fs::create_dir_all(dir.join("tls")).unwrap();
        std::fs::write(dir.join("tls/vault-ca.crt"), pem()).unwrap();
        let login = maknae_vault::AgentLogin {
            config_dir: dir.to_path_buf(),
            addr: "https://127.0.0.1:1".into(),
            approle_mount: "agents-approle".into(),
            role_id: "agent-role".into(),
        };
        let secret = maknae_io::MaknaeSecret::new(zeroize::Zeroizing::new("s".into())).unwrap();
        maknae_vault::SecretsLogin::for_agent(&login, secret).unwrap()
    }

    fn agent_keys(login: maknae_vault::SecretsLogin, agent: &str) -> AgentKeys {
        AgentKeys::new(
            Arc::new(login),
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

    fn trust() -> Arc<ControlTrust> {
        maknae_vault::test_pki::TestCa::new(maknae_crypto::plane_key::PlaneKey::MlDsa87).trust()
    }

    #[tokio::test]
    async fn an_agent_that_never_logged_in_reads_no_provider_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut keys = agent_keys(agent_login(dir.path()), "hobi");
        let got = keys
            .choice("sentinel-168-conversation", 0)
            .await
            .unwrap_err();
        assert!(
            got.starts_with("reading the agent's provider key failed: "),
            "{got}"
        );
    }

    #[tokio::test]
    async fn an_agents_keys_are_live_only_once_its_vault_login_holds_a_token() {
        maknae_crypto::init().unwrap();
        let vault = maknae_vault::stub_vault::StubVault::start(|_, path| {
            if path.ends_with("/login") {
                (
                    200,
                    r#"{"request_id":"r","lease_id":"","renewable":false,"lease_duration":0,"data":null,"wrap_info":null,"warnings":null,"auth":{"client_token":"hvs.sentinel-929","accessor":"a","policies":[],"token_policies":[],"metadata":null,"lease_duration":3600,"renewable":true,"entity_id":"","token_type":"service","orphan":true}}"#
                        .into(),
                )
            } else {
                (500, r#"{"errors":["sentinel-929-other"]}"#.into())
            }
        });
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("tls")).unwrap();
        std::fs::write(dir.path().join("tls/vault-ca.crt"), &vault.ca_pem).unwrap();
        let login = maknae_vault::AgentLogin {
            config_dir: dir.path().to_path_buf(),
            addr: vault.addr.clone(),
            approle_mount: "agents-approle".into(),
            role_id: "agent-role".into(),
        };
        let secret = maknae_io::MaknaeSecret::new(zeroize::Zeroizing::new("s".into())).unwrap();
        let login = Arc::new(maknae_vault::SecretsLogin::for_agent(&login, secret).unwrap());
        let keys = AgentKeys::new(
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
            AgentId::parse("hobi").unwrap(),
            maknae_seal::SealPrivateKey::generate()
                .unwrap()
                .public_key()
                .clone(),
        );
        assert!(!OwnCredentials::live(&keys));
        login.log_in().await.unwrap();
        assert!(OwnCredentials::live(&keys));
    }

    #[test]
    fn the_agent_loop_dials_the_agent_socket_with_the_agents_own_client() {
        let dir = tempfile::TempDir::new().unwrap();
        let keys = agent_keys(agent_login(dir.path()), "hobi");
        let client = agent_client("hobi");
        let transport = TransportConfig {
            socket_path: "/run/maknae/sentinel-client.sock".into(),
            agent_socket_path: "/run/maknae/sentinel-agent.sock".into(),
            ..Default::default()
        };
        let plane = LoopPlane::for_agent(
            transport.clone(),
            trust(),
            None,
            4096,
            keys,
            Arc::clone(&client),
        )
        .unwrap();
        assert_eq!(plane.link.dial.socket, transport.agent_socket_path);
        assert!(Arc::ptr_eq(&plane.link.dial.client, &client));
        let kernel = SanRule::for_plane(PlaneKind::Kernel, "dev-01");
        let cli = LoopPlane::new(
            transport.clone(),
            trust(),
            kernel.clone(),
            None,
            4096,
            FakeKeys,
        );
        assert_eq!(cli.link.dial.socket, transport.socket_path);
        assert_eq!(cli.link.dial.kernel, kernel);
    }

    #[test]
    fn the_agent_loop_refuses_a_client_that_is_not_its_agents() {
        let dir = tempfile::TempDir::new().unwrap();
        let keys = agent_keys(agent_login(dir.path()), "hobi");
        let refused = LoopPlane::for_agent(
            TransportConfig::default(),
            trust(),
            None,
            4096,
            keys,
            agent_client("suga"),
        );
        assert!(
            matches!(&refused, Err(m) if m.contains("agent suga's, not agent hobi's")),
            "{:?}",
            refused.as_ref().err()
        );
        let hobi = AgentId::parse("hobi").unwrap();
        assert!(agent_subject(&PlaneSubject::Agent(hobi.clone()), &hobi).is_ok());
        for plane in [maknae_vault::Plane::Egress, maknae_vault::Plane::Kernel] {
            let got = agent_subject(&PlaneSubject::Fixed(plane), &hobi).unwrap_err();
            assert!(got.contains("not agent hobi's"), "{got}");
        }
        let got = agent_subject(&PlaneSubject::Helper(hobi.clone()), &hobi).unwrap_err();
        assert!(got.contains("helper's, not agent hobi's"), "{got}");
    }

    #[tokio::test]
    async fn the_agents_dial_presents_its_leaf_and_refuses_a_listener_that_is_not_the_kernel() {
        use maknae_crypto::plane_key::PlaneKey;
        let ca = maknae_vault::test_pki::TestCa::new(PlaneKey::MlDsa87);
        let hobi = AgentId::parse("hobi").unwrap();
        let agent_san = maknae_vault::agent_uri_san("dev-01", &hobi);
        let client = agent_client("hobi");
        client.install_identity_for_test(ca.leaf(&agent_san, PlaneKey::MlDsa87, None));
        let sockets = tempfile::tempdir_in("/tmp").unwrap();
        for (served, is_kernel) in [
            ("spiffe://dev-01/plane/kernel", true),
            ("spiffe://dev-01/plane/runner/people", false),
        ] {
            let path = sockets.path().join(format!("{is_kernel}.sock"));
            let (chain, key) = ca.leaf_der(served, &maknae_crypto::rcgen::PKCS_ML_DSA_87);
            let listener = maknae_vault::PlaneListener::bind(
                &path,
                maknae_vault::ServerIdentity::from_leaf_for_test(chain, key),
                ca.trust(),
                &maknae_vault::PeerAuth::PlaneLeaf {
                    accept: SanRule::Agent {
                        trust_domain: "dev-01".into(),
                    },
                },
                maknae_vault::SocketAccess::Group(None),
            )
            .unwrap();
            let dial = PlaneDial::new(path, Arc::clone(&client), ca.trust());
            let served = async {
                let (raw, creds) = listener.accept_raw().await.unwrap();
                listener
                    .finish_handshake(raw, creds, std::time::Duration::from_secs(10))
                    .await
                    .map(|s| s.peer().clone())
            };
            let (seen, dialled) = tokio::join!(served, dial.dial());
            match is_kernel {
                true => {
                    assert!(
                        matches!(&seen, Ok(maknae_vault::ChannelPeer::Agent { san, .. }) if *san == agent_san),
                        "{seen:?}"
                    );
                    assert!(dialled.is_ok());
                }
                false => assert!(
                    matches!(&dialled, Err(VaultError::Handshake(_))),
                    "{:?}",
                    dialled.map(|s| s.peer().clone())
                ),
            }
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
        let mut plane = fake_plane(vec![fake::refused(); 8]);
        let _ = Plane::read(&mut plane, "c", &at("notes-770"), maknae_proto::WHOLE_FILE).await;
        let _ = Plane::write(&mut plane, "c", &at("new-770"), b"xy", ReadBasis::Unread).await;
        let _ = Plane::list(&mut plane, "c", d, Some("after-770")).await;
        let _ = Plane::stat(&mut plane, "c", d).await;
        let _ = Plane::mkdir(&mut plane, "c", &at("a-770/b")).await;
        let _ = Plane::delete(&mut plane, "c", &at("gone-770"), true).await;
        let stop = AtomicBool::new(false);
        let _ = Plane::web_fetch(&mut plane, "c", "https://h.example/566", &stop).await;
        let _ = Plane::web_search(&mut plane, "c", "sentinel-566-q", &stop).await;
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
            (
                KernelTool::WebFetch,
                Verb::WebFetch {
                    url: maknae_proto::SecretText::new("https://h.example/566"),
                    conversation: conv(),
                },
            ),
            (
                KernelTool::WebSearch,
                Verb::WebSearch {
                    query: maknae_proto::SecretText::new("sentinel-566-q"),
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

    fn web_permit(proxy: std::net::SocketAddr, url: &str) -> maknae_proto::RespResult {
        maknae_proto::RespResult::Ok(maknae_proto::Payload::WebPermitted {
            identity: crate::web_testing::identity(),
            proxy,
            url: maknae_proto::SecretText::new(url),
            max_bytes: 4096,
            deadline_ms: 10_000,
        })
    }

    const NO_CHECK: crate::web::ListenerCheck = crate::web::ListenerCheck {
        linux: false,
        owner: |_| Err(std::io::ErrorKind::Unsupported.into()),
        expected: || Err("unused".into()),
    };

    #[tokio::test]
    async fn a_permitted_web_call_is_fetched_through_the_permits_proxy_and_wrapped() {
        use crate::web_testing::{crypto, response, serve, ID};
        crypto();
        let fake = serve(response(
            "200 OK",
            &[("content-type", "text/html")],
            format!("<p>sentinel-566-page {ID}</p>").as_bytes(),
        ))
        .await;
        let search = serve(response(
            "200 OK",
            &[("content-type", "application/json")],
            br#"{"results":[{"title":"T","url":"https://u.example/","content":"S"}]}"#,
        ))
        .await;
        let mut plane = LoopPlane::with_dial(
            fake::FakeKernel::answering(vec![
                web_permit(fake.addr, "http://site.example:8080/p"),
                web_permit(
                    search.addr,
                    "http://searx.example:8080/search?format=json&q=q",
                ),
                fake::refused(),
                maknae_proto::RespResult::Ok(maknae_proto::Payload::Pong),
                web_permit(fake.addr, "no host"),
            ]),
            TransportConfig::default(),
            None,
            4096,
            Keys,
        )
        .with_listener_check(NO_CHECK);
        let stop = AtomicBool::new(false);
        let got = plane
            .web_fetch("c", "http://site.example:8080/p", &stop)
            .await;
        let WebOutcome::Text(text) = got else {
            panic!("{got:?}");
        };
        assert_eq!(
            text.as_str(),
            format!(
                "<untrusted-web-content host=\"site.example\">\nsentinel-566-page {}\n</untrusted-web-content>",
                "*".repeat(64)
            )
        );
        assert_eq!(fake.heads.lock().unwrap().len(), 1);
        let got = plane.web_search("c", "q", &stop).await;
        let WebOutcome::Text(text) = got else {
            panic!("{got:?}");
        };
        assert_eq!(
            text.as_str(),
            "<untrusted-web-content host=\"searx.example\">\n1. T\nhttps://u.example/\nS\n</untrusted-web-content>"
        );
        assert!(plane.take_diagnostics().is_empty());
        assert_eq!(
            plane.web_fetch("c", "u", &stop).await,
            WebOutcome::Unavailable
        );
        assert!(
            plane.take_diagnostics().is_empty(),
            "a refusal prints no line"
        );
        assert_eq!(
            plane.web_fetch("c", "u", &stop).await,
            WebOutcome::Unavailable
        );
        assert_eq!(
            plane.take_diagnostics(),
            ["maknae: web call failed: protocol error: unexpected reply to a web call"]
        );
        assert_eq!(
            plane.web_search("c", "q", &stop).await,
            WebOutcome::Unavailable
        );
        assert_eq!(
            plane.take_diagnostics(),
            ["maknae: web call failed: the permitted URL has no host"]
        );
        assert_eq!(fake.heads.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_web_call_the_kernel_never_answers_is_unavailable_with_its_line() {
        let mut plane = LoopPlane::with_dial(
            fake::FakeKernel::scripted(vec![fake::Scripted::HangUp]),
            TransportConfig::default(),
            None,
            4096,
            Keys,
        );
        let got = plane
            .web_fetch("c", "https://h.example/", &AtomicBool::new(false))
            .await;
        assert_eq!(got, WebOutcome::Unavailable);
        let lines = plane.take_diagnostics();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].starts_with("maknae: web call failed: "),
            "{lines:?}"
        );
    }

    #[test]
    fn a_plane_checks_the_host_listener_unless_a_test_replaces_it() {
        let plane = fake_plane(vec![]);
        assert_eq!(plane.listener.linux, cfg!(target_os = "linux"));
        assert_eq!(
            plane.listener.expected as usize,
            crate::web::proxy_uid as fn() -> Result<u32, String> as usize
        );
        let replaced = plane.with_listener_check(NO_CHECK).with_launcher(NoHelper);
        assert!(!replaced.listener.linux);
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
    fn the_widest_provider_choice_fits_the_prompt_envelope() {
        let prompt_max = 1 << 20;
        let choice = ProviderChoice {
            provider: "p".repeat(maknae_config::MAX_PROVIDER_NAME_BYTES),
            model: "m".repeat(maknae_config::MAX_MODEL_BYTES),
            key_subpath: "k".repeat(maknae_config::MAX_KEY_SUBPATH_BYTES),
            key_field: "f".repeat(maknae_config::MAX_KEY_FIELD_BYTES),
            sealed_key: SealedKey::new(vec![7; maknae_proto::SEALED_KEY_MAX_BYTES]).unwrap(),
        };
        let verb = Verb::SessionPrompt {
            conversation: "c".repeat(maknae_proto::CONVERSATION_ID_HEX_LEN),
            turns: vec![Turn::User {
                content: vec![maknae_proto::ContentBlock::Text {
                    text: maknae_proto::SecretText::from(zeroize::Zeroizing::new(
                        "a".repeat(prompt_max),
                    )),
                }],
            }],
            output_tokens: Some(u64::MAX),
            choice: Some(choice),
        };
        assert!(frame_fits(
            &verb,
            maknae_proto::prompt_request_cap(prompt_max)
        ));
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
                "impl<K: KeySupply + OwnCredentials, D: Dial, L: Launcher> Plane ",
                "for LoopPlane"
            ))
            .unwrap()..];
        assert_eq!(body.matches(concat!("diagnostics", ".push(l)")).count(), 7);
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
            bindings: Vec::new(),
        };
        let ok = |p| fake::Scripted::Answer(Box::new((maknae_proto::RespResult::Ok(p), None)));
        let reply = maknae_proto::PromptReply {
            menu_bytes: 0,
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
            &OpenScope::default(),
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

    mod configured {
        use super::*;
        use crate::launch::{LaunchError, LaunchExit, Launched, LAUNCH_STOP_POLL};
        use maknae_graph::catalog::{
            CatalogAccess, CatalogEntry, CatalogInput, CatalogOutput, CatalogShape, CatalogSlot,
            CatalogSlotAt,
        };
        use maknae_proto::{
            Bytes, Payload, RespResult, Response, SecretText, TaskSignature, ToolCatalogReply,
            WireAttr, WireObligation,
        };
        use std::sync::atomic::AtomicUsize;
        use std::sync::atomic::Ordering;
        use zeroize::Zeroizing;

        const INVOCATION: &str = "0123456789abcdef0123456789abcdef";

        fn secret(s: &str) -> SecretText {
            SecretText::from(Zeroizing::new(s.into()))
        }

        fn slot(name: &str, at: CatalogSlotAt) -> CatalogSlot {
            CatalogSlot {
                name: name.into(),
                at,
                members: vec![],
                description: "d".into(),
            }
        }

        fn catalog(entry: &str) -> ToolCatalogReply {
            catalog_binding(entry, &[], vec![])
        }

        fn catalog_binding(
            entry: &str,
            binds: &[&str],
            forges: Vec<maknae_graph::catalog::CatalogForge>,
        ) -> ToolCatalogReply {
            let bytes = maknae_graph::catalog::encode(&CatalogInput {
                entries: vec![CatalogEntry {
                    name: entry.into(),
                    description: None,
                    executes_workspace: false,
                    output: CatalogOutput::Redacted,
                    binds: binds.iter().map(|b| (*b).into()).collect(),
                    programs: vec![("gh".into(), vec!["issue create *".into()])],
                    open: vec![],
                    shapes: vec![(
                        "gh".into(),
                        vec![CatalogShape {
                            name: "issue.create".into(),
                            description: "d".into(),
                            access: CatalogAccess::Write,
                            slots: vec![
                                slot("title", CatalogSlotAt::Token),
                                slot("label", CatalogSlotAt::Option),
                                slot("body", CatalogSlotAt::Stdin),
                                slot("notes", CatalogSlotAt::File),
                            ],
                        }],
                    )],
                }],
                forges,
            })
            .unwrap();
            ToolCatalogReply {
                digest: maknae_proto::CatalogDigest(maknae_crypto::sha256(&bytes)),
                graph: Bytes::new(Zeroizing::new(bytes)),
            }
        }

        fn shaped(entry: &str) -> ConfiguredCall {
            ConfiguredCall {
                call_id: "c1".into(),
                entry: entry.into(),
                program: "gh".into(),
                form: ConfiguredForm::Shape {
                    shape: "issue.create".into(),
                    slots: BTreeMap::from([
                        ("title".to_string(), secret("t")),
                        ("label".to_string(), secret("l")),
                        ("body".to_string(), secret("sentinel-771-body")),
                        ("notes".to_string(), secret("sentinel-771-notes")),
                    ]),
                    binding: Some(2),
                },
            }
        }

        fn argv() -> ConfiguredCall {
            ConfiguredCall {
                call_id: "c1".into(),
                entry: "rust-scratch".into(),
                program: "cargo".into(),
                form: ConfiguredForm::Argv(vec![secret("build")]),
            }
        }

        fn permitted(invocation: &str) -> fake::Scripted {
            let mut r = Response::new(
                maknae_proto::PROTOCOL_VERSION,
                RespResult::Ok(Payload::ToolPermitted { pull: None }),
                None,
            );
            r.obligations = Some(vec![WireObligation {
                id: "tool.launch".into(),
                params: BTreeMap::from([(
                    "invocation.id".to_string(),
                    WireAttr::Str(invocation.into()),
                )]),
                signature: Some(TaskSignature {
                    alg: "a".into(),
                    leaf: Bytes::new(Zeroizing::new(vec![1])),
                    chain: vec![],
                    sig: Bytes::new(Zeroizing::new(vec![2])),
                }),
            }]);
            fake::Scripted::Response(Box::new(r))
        }

        fn answered(
            result: RespResult,
            stamp: Option<maknae_proto::CatalogDigest>,
        ) -> fake::Scripted {
            fake::Scripted::Answer(Box::new((result, stamp)))
        }

        /// `exit: None` never answers, as a launch that runs until it is stopped.
        #[derive(Default)]
        struct Recording {
            exit: Option<Result<LaunchExit, ()>>,
            exit_after: Option<(std::time::Duration, LaunchExit)>,
            held: Vec<tokio::sync::oneshot::Sender<maknae_launch_gate::LaunchEnd>>,
            log: Arc<Mutex<Vec<String>>>,
            stop_alls: Arc<AtomicUsize>,
        }

        impl Launcher for Recording {
            async fn launch(
                &mut self,
                signed: WireObligation,
                credentials: maknae_io::credential::LaunchCredentials,
                inputs: LaunchInputs,
                workspace: Option<OwnedFd>,
            ) -> Result<crate::launch::Launched, LaunchError> {
                let id = maknae_proto::InvocationId(credentials.invocation());
                self.log.lock().unwrap().push(format!(
                    "launch {} {} {inputs:?} {}",
                    signed.id,
                    id.to_hex(),
                    workspace.is_some()
                ));
                let (tx, rx) = tokio::sync::oneshot::channel();
                if let Some((after, exit)) = self.exit_after {
                    tokio::spawn(async move {
                        tokio::time::sleep(after).await;
                        let _ = tx.send(exit.into());
                    });
                    return Ok(Launched::new(id, rx));
                }
                match self.exit {
                    Some(Ok(exit)) => tx.send(exit.into()).unwrap(),
                    Some(Err(())) => drop(tx),
                    None => self.held.push(tx),
                }
                Ok(Launched::new(id, rx))
            }
            async fn stop_all(&mut self) {
                self.stop_alls.fetch_add(1, Ordering::SeqCst);
            }
        }

        fn plane_with<L: Launcher>(
            answers: Vec<fake::Scripted>,
            launcher: L,
        ) -> LoopPlane<Keys, fake::FakeKernel, L> {
            LoopPlane::with_dial(
                fake::FakeKernel::scripted(answers),
                TransportConfig::default(),
                None,
                4096,
                Keys,
            )
            .with_launcher(launcher)
        }

        fn tool_invokes(seen: &fake::Seen) -> Vec<&ToolCall> {
            seen.requests
                .iter()
                .filter_map(|r| match &r.verb {
                    Verb::ToolInvoke { call, .. } => Some(call),
                    _ => None,
                })
                .collect()
        }

        #[tokio::test]
        async fn a_configured_call_with_no_helper_reads_not_available_after_a_permit() {
            let mut plane = plane_with(vec![permitted(INVOCATION)], NoHelper);
            let stop = AtomicBool::new(false);
            let got = plane.configured("conv", None, &stop, argv()).await;
            assert_eq!(got, ConfiguredOutcome::NotAvailable);
            let seen = plane.link_for_test().finish().await;
            assert_eq!(seen.requests.len(), 1);
            let calls = tool_invokes(&seen);
            assert_eq!(calls.len(), 1, "{:?}", seen.requests);
            assert_eq!(calls[0].entry, "rust-scratch");
            assert_eq!(calls[0].program.as_deref(), Some("cargo"));
            assert_eq!(calls[0].shape, maknae_proto::tool::ARGV_SHAPE);
            assert!(matches!(
                calls[0].slots.get(maknae_proto::tool::ARGV_SLOT),
                Some(SlotValue::Args(t)) if t.len() == 1 && t[0].expose() == "build"
            ));
        }

        #[tokio::test]
        async fn a_permitted_call_hands_the_signed_launch_to_the_launcher_and_maps_its_exit() {
            for (exit, want) in [
                (
                    Ok(LaunchExit::Code(3)),
                    crate::testutil::status_only(INVOCATION, 3),
                ),
                (Ok(LaunchExit::Stopped), ConfiguredOutcome::Stopped),
                (Err(()), ConfiguredOutcome::NotAvailable),
            ] {
                let launcher = Recording {
                    exit: Some(exit),
                    ..Recording::default()
                };
                let log = Arc::clone(&launcher.log);
                let mut plane = plane_with(vec![permitted(INVOCATION)], launcher);
                let stop = AtomicBool::new(false);
                let got = plane.configured("conv", None, &stop, argv()).await;
                assert_eq!(got, want, "{exit:?}");
                assert_eq!(
                    *log.lock().unwrap(),
                    vec![format!(
                        "launch tool.launch {INVOCATION} LaunchInputs {{ stdin: None, files: [] }} false"
                    )]
                );
            }
            let mut plane = plane_with(vec![permitted("not-hex")], Recording::default());
            let stop = AtomicBool::new(false);
            assert_eq!(
                plane.configured("conv", None, &stop, argv()).await,
                ConfiguredOutcome::NotAvailable
            );
            assert_eq!(
                plane.take_diagnostics(),
                vec!["the permitted launch carries no valid invocation id".to_string()]
            );
            for answer in [
                permitted("not-hex"),
                answered(fake::refused(), None),
                fake::Scripted::HangUp,
            ] {
                let launcher = Recording::default();
                let log = Arc::clone(&launcher.log);
                let mut plane = plane_with(vec![answer], launcher);
                let stop = AtomicBool::new(false);
                let got = plane.configured("conv", None, &stop, argv()).await;
                assert_eq!(got, ConfiguredOutcome::NotAvailable);
                assert!(log.lock().unwrap().is_empty());
            }
        }

        #[tokio::test]
        async fn a_shape_call_carries_its_slots_its_binding_and_its_body_inputs() {
            let launcher = Recording {
                exit: Some(Ok(LaunchExit::Code(0))),
                ..Recording::default()
            };
            let log = Arc::clone(&launcher.log);
            let mut plane = plane_with(
                vec![
                    answered(RespResult::Ok(Payload::ToolCatalog(catalog("gh"))), None),
                    permitted(INVOCATION),
                ],
                launcher,
            );
            assert!(plane.is_configured("gh").await);
            let stop = AtomicBool::new(false);
            let got = plane.configured("conv", None, &stop, shaped("gh")).await;
            assert_eq!(got, crate::testutil::status_only(INVOCATION, 0));
            let line = log.lock().unwrap()[0].clone();
            assert!(
                line.ends_with(r#"LaunchInputs { stdin: Some("<17 bytes>"), files: ["/run/maknae/slots/notes: <18 bytes>"] } false"#),
                "{line}"
            );
            let seen = plane.link_for_test().finish().await;
            let call = tool_invokes(&seen)[0].clone();
            assert_eq!(call.shape, "issue.create");
            let names: Vec<&str> = call.slots.keys().map(String::as_str).collect();
            assert_eq!(names, vec![":binding", "body", "label", "notes", "title"]);
            assert_eq!(
                call.slots[maknae_proto::tool::BINDING_SLOT],
                SlotValue::Integer(2)
            );
            assert!(matches!(&call.slots["title"], SlotValue::Text(t) if t.expose() == "t"));
        }

        #[test]
        fn launch_inputs_come_only_from_a_shape_the_catalog_places() {
            let graph = crate::catalog::verify(&catalog("gh")).unwrap();
            let inputs = crate::launch::launch_inputs(Some(&graph), &shaped("gh"));
            assert_eq!(
                inputs.stdin.as_deref().map(Vec::as_slice),
                Some(&b"sentinel-771-body"[..])
            );
            assert_eq!(inputs.files.len(), 1);
            assert_eq!(inputs.files[0].0, maknae_config::slot_file_path("notes"));
            assert_eq!(&inputs.files[0].1[..], b"sentinel-771-notes");
            let none = |i: LaunchInputs| i.stdin.is_none() && i.files.is_empty();
            assert!(none(crate::launch::launch_inputs(None, &shaped("gh"))));
            assert!(none(crate::launch::launch_inputs(Some(&graph), &argv())));
            assert!(none(crate::launch::launch_inputs(
                Some(&graph),
                &shaped("other")
            )));
            let mut unknown = shaped("gh");
            if let ConfiguredForm::Shape { shape, .. } = &mut unknown.form {
                *shape = "issue.view".into();
            }
            assert!(none(crate::launch::launch_inputs(Some(&graph), &unknown)));
        }

        #[tokio::test]
        async fn is_configured_fetches_the_catalog_once_and_refetches_on_a_new_digest() {
            let dir = tempfile::TempDir::new().unwrap();
            let conversation = ConversationId::parse(&"a".repeat(32)).unwrap();
            let opened = RespResult::Ok(Payload::ConversationOpened(ConversationView {
                conversation: conversation.clone(),
                cwd: dir.path().to_str().unwrap().into(),
                opened_at: 0,
                last_active: 0,
                turns: 0,
                bytes: 0,
                chain_head: String::new(),
                bindings: Vec::new(),
            }));
            let first = catalog("gh");
            let held = first.digest;
            let next = catalog("cargo-tools");
            let moved = next.digest;
            let mut plane = plane_with(
                vec![
                    answered(RespResult::Ok(Payload::ToolCatalog(first)), None),
                    answered(opened.clone(), Some(held)),
                    answered(opened, Some(moved)),
                    answered(RespResult::Ok(Payload::ToolCatalog(next)), None),
                ],
                NoHelper,
            );
            assert!(plane.is_configured("gh").await);
            assert!(plane.is_configured("gh").await);
            assert!(!plane.is_configured("nope").await);
            assert_eq!(
                plane
                    .open(dir.path(), &OpenScope::default())
                    .await
                    .map(|o| o.id),
                Ok(conversation.clone())
            );
            assert!(plane.is_configured("gh").await);
            assert_eq!(
                plane
                    .open(dir.path(), &OpenScope::default())
                    .await
                    .map(|o| o.id),
                Ok(conversation)
            );
            assert!(!plane.is_configured("gh").await);
            assert!(plane.is_configured("cargo-tools").await);
            let seen = plane.link_for_test().finish().await;
            let fetches = seen
                .requests
                .iter()
                .filter(|r| matches!(r.verb, Verb::ToolCatalog {}))
                .count();
            assert_eq!(fetches, 2);
            assert_eq!(seen.requests.len(), 4);
        }

        fn opened_with(
            conversation: &ConversationId,
            dir: &std::path::Path,
            kept: Vec<maknae_proto::Binding>,
        ) -> RespResult {
            RespResult::Ok(Payload::ConversationOpened(ConversationView {
                conversation: conversation.clone(),
                cwd: dir.to_str().unwrap().into(),
                opened_at: 0,
                last_active: 0,
                turns: 0,
                bytes: 0,
                chain_head: String::new(),
                bindings: kept,
            }))
        }

        fn kept_git() -> maknae_proto::Binding {
            maknae_proto::Binding::Git(maknae_proto::GitBinding {
                server: "github.com".into(),
                base: "o/r".into(),
                head: None,
                change: None,
            })
        }

        async fn plane_opened(
            entry: &str,
            binds: &[&str],
            kept: Vec<maknae_proto::Binding>,
        ) -> LoopPlane<Keys, fake::FakeKernel, NoHelper> {
            let dir = tempfile::TempDir::new().unwrap();
            let conversation = ConversationId::parse(&"a".repeat(32)).unwrap();
            let cat = catalog_binding(entry, binds, vec![]);
            let held = cat.digest;
            let mut plane = plane_with(
                vec![
                    answered(opened_with(&conversation, dir.path(), kept), Some(held)),
                    answered(RespResult::Ok(Payload::ToolCatalog(cat)), None),
                ],
                NoHelper,
            );
            assert!(plane.open(dir.path(), &OpenScope::default()).await.is_ok());
            plane
        }

        #[tokio::test]
        async fn a_catalog_entry_is_dispatched_whatever_bindings_the_conversation_holds() {
            for binds in [&[][..], &["git"][..]] {
                for kept in [vec![], vec![kept_git()]] {
                    let mut plane = plane_opened("gh", binds, kept).await;
                    assert!(plane.is_configured("gh").await, "{binds:?}");
                    assert!(!plane.is_configured("nope").await, "{binds:?}");
                }
            }
        }

        #[tokio::test]
        async fn open_returns_the_kernels_bindings_not_the_sent_ones() {
            let dir = tempfile::TempDir::new().unwrap();
            let conversation = ConversationId::parse(&"a".repeat(32)).unwrap();
            let mut plane = plane_with(
                vec![answered(
                    opened_with(&conversation, dir.path(), vec![kept_git()]),
                    None,
                )],
                NoHelper,
            );
            let sent = |base: &str| {
                maknae_proto::BindingRequest::Git(maknae_proto::GitRef {
                    server: "github.com".into(),
                    base: base.into(),
                    change: None,
                })
            };
            let scope = OpenScope {
                bindings: vec![sent("o/r"), sent("o/s")],
                ..OpenScope::default()
            };
            let opened = plane.open(dir.path(), &scope).await.unwrap();
            assert_eq!(opened.bindings, vec![kept_git()]);
            let seen = plane.link_for_test().finish().await;
            let Verb::SessionNew { bindings, .. } = &seen.requests[0].verb else {
                panic!("not session.new")
            };
            assert_eq!(bindings.len(), 2);
        }

        #[tokio::test]
        async fn site_forges_work_before_a_conversation_and_are_none_when_refused() {
            let forge = maknae_graph::catalog::CatalogForge {
                name: "lab".into(),
                kind: "git".into(),
                host: "git.lab.local".into(),
                provider: "gitea".into(),
            };
            let cat = catalog_binding("gh", &["git"], vec![forge]);
            let mut plane = plane_with(
                vec![answered(RespResult::Ok(Payload::ToolCatalog(cat)), None)],
                NoHelper,
            );
            assert_eq!(
                plane.site_forges().await,
                Some(vec![maknae_agent::hints::Forge {
                    host: "git.lab.local".into(),
                    provider: maknae_config::ForgeProvider::Gitea,
                }])
            );
            let mut refused = plane_with(vec![answered(fake::refused(), None)], NoHelper);
            assert_eq!(refused.site_forges().await, None);
        }

        #[tokio::test]
        async fn a_catalog_fetch_that_got_no_reply_is_tried_again_and_a_refused_one_is_not() {
            let mut plane = plane_with(
                vec![fake::Scripted::HangUp, answered(fake::refused(), None)],
                NoHelper,
            );
            assert!(!plane.is_configured("gh").await);
            assert!(!plane.is_configured("gh").await);
            assert!(!plane.is_configured("gh").await);
            let seen = plane.link_for_test().finish().await;
            assert_eq!(seen.requests.len(), 2);
        }

        #[tokio::test(start_paused = true)]
        async fn a_stop_during_a_launch_ends_the_call_within_the_poll_bound() {
            let launcher = Recording::default();
            let stop_alls = Arc::clone(&launcher.stop_alls);
            let mut plane = plane_with(vec![permitted(INVOCATION)], launcher);
            let stop = Arc::new(AtomicBool::new(false));
            let setter = Arc::clone(&stop);
            let started = tokio::time::Instant::now();
            let set = tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                setter.store(true, Ordering::Release);
            });
            let got = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                plane.configured("conv", None, &stop, argv()),
            )
            .await
            .expect("the stop did not end the launch");
            set.await.unwrap();
            assert_eq!(got, ConfiguredOutcome::Stopped);
            assert_eq!(stop_alls.load(Ordering::SeqCst), 1);
            assert!(
                started.elapsed() <= 2 * LAUNCH_STOP_POLL,
                "{:?}",
                started.elapsed()
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_launch_left_running_ends_with_its_own_exit_and_no_stop() {
            let launcher = Recording {
                exit_after: Some((3 * LAUNCH_STOP_POLL, LaunchExit::Code(5))),
                ..Recording::default()
            };
            let stop_alls = Arc::clone(&launcher.stop_alls);
            let mut plane = plane_with(vec![permitted(INVOCATION)], launcher);
            let stop = AtomicBool::new(false);
            let started = tokio::time::Instant::now();
            let got = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                plane.configured("conv", None, &stop, argv()),
            )
            .await
            .expect("the launch's exit was never reported");
            assert_eq!(got, crate::testutil::status_only(INVOCATION, 5));
            assert_eq!(stop_alls.load(Ordering::SeqCst), 0);
            assert!(
                started.elapsed() >= 3 * LAUNCH_STOP_POLL,
                "{:?}",
                started.elapsed()
            );
        }

        #[tokio::test]
        async fn a_stop_set_during_the_decision_launches_nothing() {
            let launcher = Recording {
                exit: Some(Ok(LaunchExit::Code(0))),
                ..Recording::default()
            };
            let log = Arc::clone(&launcher.log);
            let mut plane = plane_with(vec![permitted(INVOCATION)], launcher);
            let stop = AtomicBool::new(true);
            let got = plane.configured("conv", None, &stop, argv()).await;
            assert_eq!(got, ConfiguredOutcome::Stopped);
            assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
            let seen = plane.link_for_test().finish().await;
            assert_eq!(tool_invokes(&seen).len(), 1);
        }
    }
}
