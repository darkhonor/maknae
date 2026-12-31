//! The kernel orders a launch from its member and relays its I/O (#874). `ToolRun` is decided
//! as `tool.invoke`, ordered over the control plane with the identities the kernel minted, and
//! its credentials and inputs go to the member's relay socket; the front end gets `RunStarted`,
//! the output frames and the exit. `ToolReattach` re-asks for a launch the member still runs or
//! holds, on behalf of its own subject only.
use crate::desired::guard::{Guard, Tripped};
use crate::handler::{lane_context, stamp_subject, Stamp, TaskStamp};
use crate::relay::{
    read_framed, relay_output, write_framed, written, RelayBudget, RelayHold, Relayed,
};
use crate::run::Trail;
use crate::task::CitedTask;
use crate::tool_invoke::{decide_configured, refuse_tool_invoke, Deciding, Extra, Posture};
use crate::workspace::Citation;
use maknae_audit_append::{AuditEmit, LaunchReportAudit};
use maknae_config::{AgentId, RuntimeMode};
use maknae_io::credential::LaunchCredentials;
use maknae_io::RamLocks;
use maknae_proto::component::ReportText;
use maknae_proto::desired::ResourceKind;
use maknae_proto::launch::LAUNCH_FRAME_MAX;
use maknae_proto::launch::{SUBJECT_UID, WORKSPACE_ROOT};
use maknae_proto::launch_wire::{LaunchInputsWire, LaunchRefusalCode, WireExit};
use maknae_proto::run_order::{
    NotStartedStep, OwnForge, RelayAttach, RelayTicket, Release, RunDown, RunOrder, RunUp,
    RELAY_TICKET_LEN,
};
use maknae_proto::WireObligation;
use maknae_proto::{FrameCaps, FrameClass, InvocationId, Payload, ToolCall, WireAttr};
use maknae_security::tool_launch as key;
use maknae_security::{
    combine, finalize, Action, AttrValue, Attributes, Authorizer, Context, Decision, Lane, Request,
    Resource, RESOURCE_TOOL_ARGV, RESOURCE_TOOL_ENTRY, RESOURCE_TOOL_LABELS, RESOURCE_TOOL_MODE,
    RESOURCE_TOOL_PROGRAM, RESOURCE_TOOL_SHAPE,
};
use maknae_vault::{AuthenticatedStream, ControlTrust, MemberEnd, PlaneClient};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::future::Future;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::UnixStream;
use tokio::sync::watch;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
/// Whether a signed launch the member returned verifies under the kernel's own trust.
pub type LaunchVerify = Arc<dyn Fn(&WireObligation) -> bool + Send + Sync>;

/// Each read and write on an order or relay connection.
pub const ORDER_WITHIN: Duration = Duration::from_secs(10);
/// How long the kernel waits for a member's answer to `Stop`.
pub const STOP_GRACE: Duration = Duration::from_secs(30);
/// How long a launch's held output and exit have to reach the front end.
pub const DELIVER_WITHIN: Duration = Duration::from_secs(60);
/// The record of how a kernel-ordered launch ended.
pub(crate) const OUTCOME_ACTION: &str = "launch.outcome";
const ACTION: &str = "tool.invoke";

#[derive(Debug)]
pub enum LaunchError {
    Dial(String),
    Refused(LaunchRefusalCode),
    Io(String),
    Unknown,
    Unlocked,
}

impl LaunchError {
    fn audit(&self) -> String {
        match self {
            LaunchError::Dial(why) => {
                format!("tool.invoke: the runner could not be reached: {why}")
            }
            LaunchError::Refused(code) => {
                format!(
                    "tool.invoke: the runner refused the launch: {}",
                    code.as_str()
                )
            }
            LaunchError::Io(why) => format!("tool.invoke: the order connection failed: {why}"),
            LaunchError::Unknown => "tool.invoke: reattach: the runner holds no such launch".into(),
            LaunchError::Unlocked => {
                "tool.invoke: the credentials could not be locked in RAM".into()
            }
        }
    }

    fn posture(&self) -> Posture {
        match self {
            LaunchError::Dial(_) | LaunchError::Io(_) | LaunchError::Unlocked => {
                Posture::Unavailable
            }
            LaunchError::Refused(code) => refused_posture(*code),
            LaunchError::Unknown => Posture::Unauthorized,
        }
    }
}

/// A member refusing for its own capacity is unavailable; every other refusal is unauthorized.
fn refused_posture(code: LaunchRefusalCode) -> Posture {
    match code {
        LaunchRefusalCode::Busy | LaunchRefusalCode::Full => Posture::Unavailable,
        LaunchRefusalCode::BadSignature
        | LaunchRefusalCode::Replayed
        | LaunchRefusalCode::Expired
        | LaunchRefusalCode::Issued
        | LaunchRefusalCode::Seen
        | LaunchRefusalCode::Frame
        | LaunchRefusalCode::Credentials
        | LaunchRefusalCode::NotMine
        | LaunchRefusalCode::WorkspaceMismatch
        | LaunchRefusalCode::Inputs
        | LaunchRefusalCode::UnknownLauncher
        | LaunchRefusalCode::NoRuntime
        | LaunchRefusalCode::Clock
        | LaunchRefusalCode::Render
        | LaunchRefusalCode::Placement
        | LaunchRefusalCode::Mask
        | LaunchRefusalCode::Image
        | LaunchRefusalCode::Mount
        | LaunchRefusalCode::Runtime
        | LaunchRefusalCode::Confine
        | LaunchRefusalCode::Unhardened
        | LaunchRefusalCode::Stopped => Posture::Unauthorized,
    }
}

fn io_error(e: std::io::Error) -> LaunchError {
    LaunchError::Io(e.to_string())
}

async fn within<T>(f: impl Future<Output = std::io::Result<T>>) -> Result<T, LaunchError> {
    match tokio::time::timeout(ORDER_WITHIN, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(io_error(e)),
        Err(_) => Err(LaunchError::Io("timed out".into())),
    }
}

/// How the kernel reaches one member's order and relay sockets.
pub trait MemberDial: Send + Sync {
    fn order(&self) -> BoxFuture<'_, Result<AuthenticatedStream, LaunchError>>;
    fn relay(&self) -> BoxFuture<'_, Result<UnixStream, LaunchError>>;
}

/// A member's sockets, dialed under the control plane's trust and admitted by the role dialed,
/// the server end's uid and the root-owned path.
pub struct MemberSockets {
    end: MemberEnd,
    order: PathBuf,
    relay: PathBuf,
    client: Arc<PlaneClient>,
    trust: Arc<ControlTrust>,
}

impl MemberSockets {
    /// The rootful runner for `audience`, served by root.
    pub fn runner(
        audience: maknae_vault::Audience,
        client: Arc<PlaneClient>,
        trust: Arc<ControlTrust>,
    ) -> Self {
        let (order, relay) = match audience {
            maknae_vault::Audience::People => (
                maknae_proto::launch::RUNNER_SOCKET,
                maknae_proto::launch::RUNNER_RELAY_SOCKET,
            ),
            maknae_vault::Audience::Agents => (
                maknae_proto::launch::RUNNER_AGENT_SOCKET,
                maknae_proto::launch::RUNNER_AGENT_RELAY_SOCKET,
            ),
        };
        Self {
            end: MemberEnd::runner(audience),
            order: order.into(),
            relay: relay.into(),
            client,
            trust,
        }
    }

    /// A rootless agent's helper, served at the agent's uid on the sockets systemd made for it.
    pub fn helper(
        agent: AgentId,
        uid: u32,
        client: Arc<PlaneClient>,
        trust: Arc<ControlTrust>,
    ) -> Self {
        Self {
            end: MemberEnd::helper(agent, uid),
            order: maknae_launch_gate::agent_order_socket(uid),
            relay: maknae_launch_gate::agent_relay_socket(uid),
            client,
            trust,
        }
    }
}

impl MemberDial for MemberSockets {
    fn order(&self) -> BoxFuture<'_, Result<AuthenticatedStream, LaunchError>> {
        Box::pin(async move {
            self.end
                .connect(&self.order, &self.client, &self.trust)
                .await
                .map_err(|e| LaunchError::Dial(format!("{e:?}")))
        })
    }

    fn relay(&self) -> BoxFuture<'_, Result<UnixStream, LaunchError>> {
        Box::pin(async move {
            self.end
                .connect_relay(&self.relay)
                .await
                .map_err(|e| LaunchError::Dial(format!("{e:?}")))
        })
    }
}

pub trait LaunchTarget: Send + Sync {
    /// The member's name in the outcome record.
    fn member(&self) -> &'static str;
    /// Sends the order, its workspace descriptor riding it, and attaches the relay.
    fn order(
        &self,
        order: RunOrder,
        workspace: Option<OwnedFd>,
    ) -> BoxFuture<'_, Result<OrderSession, LaunchError>>;
    /// Re-asks for the launch; the relay is attached only once the reattach is decided.
    fn reattach(&self, id: InvocationId) -> BoxFuture<'_, Result<OrderSession, LaunchError>>;
    /// The member's order endpoint, on which the kernel's standing session runs.
    fn dial(&self) -> Option<Arc<dyn MemberDial>> {
        None
    }
}

/// An order connection: the control-plane stream, once its descriptor is armed.
pub trait OrderIo: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> OrderIo for T {}

/// One order connection and the relay it is answered on.
pub struct OrderSession {
    order: Box<dyn OrderIo>,
    relay: Option<UnixStream>,
    invocation: InvocationId,
    ticket: RelayTicket,
    dial: Option<Arc<dyn MemberDial>>,
    answer: Option<RunDown>,
}

impl OrderSession {
    /// The reattach's first answer.
    pub fn answer(&self) -> Option<&RunDown> {
        self.answer.as_ref()
    }

    /// The credential frame and the inputs on the relay, then the member's `Accepted`.
    pub async fn deliver(
        &mut self,
        credentials: &LaunchCredentials,
        inputs: &LaunchInputsWire,
    ) -> Result<(), LaunchError> {
        let relay = self.relay.as_mut().ok_or(LaunchError::Unknown)?;
        within(async {
            maknae_launch_gate::credential_frame::write_credentials(relay, credentials).await?;
            write_framed(relay, inputs).await
        })
        .await?;
        match within(read_framed::<RunDown, _>(&mut self.order)).await? {
            RunDown::Accepted => Ok(()),
            RunDown::Refused(code) => Err(LaunchError::Refused(code)),
            RunDown::NotStarted { .. }
            | RunDown::Exit(_)
            | RunDown::Running { .. }
            | RunDown::Held { .. }
            | RunDown::Unknown => Err(LaunchError::Refused(LaunchRefusalCode::Frame)),
        }
    }

    /// Dials the relay with the reattach's ticket.
    pub async fn attach(&mut self) -> Result<(), LaunchError> {
        let dial = self.dial.as_ref().ok_or(LaunchError::Unknown)?;
        let mut relay = dial.relay().await?;
        let attach = RelayAttach {
            invocation: self.invocation,
            ticket: self.ticket.clone(),
        };
        within(write_framed(&mut relay, &attach)).await?;
        self.relay = Some(relay);
        Ok(())
    }

    async fn up(&mut self, frame: &RunUp) -> Result<(), LaunchError> {
        within(write_framed(&mut self.order, frame)).await
    }

    async fn exit(&mut self) -> Result<RunDown, LaunchError> {
        within(read_framed::<RunDown, _>(&mut self.order)).await
    }
}

fn ticket() -> Result<RelayTicket, LaunchError> {
    let mut bytes = [0u8; RELAY_TICKET_LEN];
    maknae_crypto::random::fill(&mut bytes)
        .map_err(|_| LaunchError::Io("no relay ticket".into()))?;
    Ok(RelayTicket::new(bytes))
}

/// The rootful runner for one audience.
pub struct RunnerTarget {
    pub audience: maknae_vault::Audience,
    dial: Arc<dyn MemberDial>,
}

impl RunnerTarget {
    pub fn new(audience: maknae_vault::Audience, dial: Arc<dyn MemberDial>) -> Self {
        Self { audience, dial }
    }
}

impl LaunchTarget for RunnerTarget {
    fn member(&self) -> &'static str {
        "runner"
    }

    fn order(
        &self,
        order: RunOrder,
        workspace: Option<OwnedFd>,
    ) -> BoxFuture<'_, Result<OrderSession, LaunchError>> {
        Box::pin(order_on(&self.dial, order, workspace))
    }

    fn reattach(&self, id: InvocationId) -> BoxFuture<'_, Result<OrderSession, LaunchError>> {
        Box::pin(reattach_on(&self.dial, id))
    }

    fn dial(&self) -> Option<Arc<dyn MemberDial>> {
        Some(Arc::clone(&self.dial))
    }
}

/// A rootless agent's helper, at the agent's own uid (#874).
pub struct HelperTarget {
    pub agent: AgentId,
    pub uid: u32,
    dial: Arc<dyn MemberDial>,
}

impl HelperTarget {
    pub fn new(agent: AgentId, uid: u32, dial: Arc<dyn MemberDial>) -> Self {
        Self { agent, uid, dial }
    }
}

impl LaunchTarget for HelperTarget {
    fn member(&self) -> &'static str {
        "helper"
    }

    fn order(
        &self,
        order: RunOrder,
        workspace: Option<OwnedFd>,
    ) -> BoxFuture<'_, Result<OrderSession, LaunchError>> {
        Box::pin(order_on(&self.dial, order, workspace))
    }

    fn reattach(&self, id: InvocationId) -> BoxFuture<'_, Result<OrderSession, LaunchError>> {
        Box::pin(reattach_on(&self.dial, id))
    }

    fn dial(&self) -> Option<Arc<dyn MemberDial>> {
        Some(Arc::clone(&self.dial))
    }
}

async fn order_on(
    dial: &Arc<dyn MemberDial>,
    order: RunOrder,
    workspace: Option<OwnedFd>,
) -> Result<OrderSession, LaunchError> {
    let mut stream = dial.order().await?;
    if let Some(fd) = workspace {
        let armer = stream.armer().ok_or_else(|| {
            LaunchError::Io("the order connection cannot carry a descriptor".into())
        })?;
        armer.arm(fd);
    }
    let (invocation, ticket) = (order.invocation, order.ticket.clone());
    within(write_framed(&mut stream, &RunUp::Order(order))).await?;
    let mut session = OrderSession {
        order: Box::new(stream),
        relay: None,
        invocation,
        ticket,
        dial: Some(Arc::clone(dial)),
        answer: None,
    };
    session.attach().await?;
    Ok(session)
}

async fn reattach_on(
    dial: &Arc<dyn MemberDial>,
    id: InvocationId,
) -> Result<OrderSession, LaunchError> {
    let ticket = ticket()?;
    let mut stream = dial.order().await?;
    let reattach = RunUp::Reattach {
        invocation: id,
        ticket: ticket.clone(),
    };
    within(write_framed(&mut stream, &reattach)).await?;
    let answer = within(read_framed::<RunDown, _>(&mut stream)).await?;
    if answer == RunDown::Unknown {
        return Err(LaunchError::Unknown);
    }
    Ok(OrderSession {
        order: Box::new(stream),
        relay: None,
        invocation: id,
        ticket,
        dial: Some(Arc::clone(dial)),
        answer: Some(answer),
    })
}

/// A rootless agent's helper target, built for the agent and uid a launch is for.
pub type HelperTargets = Arc<dyn Fn(&AgentId, u32) -> Option<Arc<dyn LaunchTarget>> + Send + Sync>;

/// The daemon's launch members, its relay budget, the RAM credentials are locked in, and its
/// check on a returned launch's signature.
#[derive(Clone)]
pub struct Launching {
    pub people: Option<Arc<dyn LaunchTarget>>,
    pub agents: Option<Arc<dyn LaunchTarget>>,
    pub helpers: Option<HelperTargets>,
    pub budget: Arc<RelayBudget>,
    pub verify: Option<LaunchVerify>,
    pub locks: RamLocks,
}

impl Default for Launching {
    fn default() -> Self {
        Self {
            people: None,
            agents: None,
            helpers: None,
            budget: RelayBudget::of(&maknae_config::TransportConfig::default()),
            verify: None,
            locks: RamLocks::process().clone(),
        }
    }
}

impl Launching {
    /// The kernel's launching at boot: both rootful runners and the agents' helpers whatever the
    /// boot's mode, since they dial only when a launch is ordered and the live mode decides
    /// whether one is.
    pub fn at_boot(
        runner: impl Fn(maknae_vault::Audience) -> Result<Arc<dyn LaunchTarget>, String>,
        helpers: HelperTargets,
        trust: &Arc<maknae_vault::ControlTrust>,
        trust_domain: &str,
        transport: &maknae_config::TransportConfig,
    ) -> Result<Self, String> {
        let (people, agents) = runners(runner)?;
        Ok(Self {
            people,
            agents,
            helpers: Some(helpers),
            budget: RelayBudget::of(transport),
            verify: Some(verifier(Arc::clone(trust), trust_domain.to_owned())),
            ..Self::default()
        })
    }

    /// The rootful runner for an audience, dialled on its production sockets.
    pub fn member_runner<'a>(
        client: &'a Arc<PlaneClient>,
        ca: &'a maknae_vault::CaBundle,
        crl: &'a Arc<maknae_vault::Crl>,
    ) -> impl Fn(maknae_vault::Audience) -> Result<Arc<dyn LaunchTarget>, String> + 'a {
        move |audience| {
            let control =
                ControlTrust::from_pin(ca, Arc::clone(crl), maknae_crypto::Internal::default())
                    .map_err(|e| e.to_string())?;
            let dial = MemberSockets::runner(audience, Arc::clone(client), control);
            Ok(Arc::new(RunnerTarget::new(audience, Arc::new(dial))))
        }
    }

    /// Each rootless agent's helper, dialled on its uid's production sockets.
    pub fn member_helper(
        client: &Arc<PlaneClient>,
        ca: &maknae_vault::CaBundle,
        crl: &Arc<maknae_vault::Crl>,
    ) -> Result<HelperTargets, String> {
        let control =
            ControlTrust::from_pin(ca, Arc::clone(crl), maknae_crypto::Internal::default())
                .map_err(|e| e.to_string())?;
        let client = Arc::clone(client);
        Ok(Arc::new(move |agent: &AgentId, uid: u32| {
            let dial = MemberSockets::helper(
                agent.clone(),
                uid,
                Arc::clone(&client),
                Arc::clone(&control),
            );
            Some(
                Arc::new(HelperTarget::new(agent.clone(), uid, Arc::new(dial)))
                    as Arc<dyn LaunchTarget>,
            )
        }))
    }

    /// In rootful mode a person's launches go to the people runner and an agent's to the agents
    /// runner; in rootless mode an agent's go to its own helper at `uid`, and a person's take no
    /// order.
    pub fn target(
        &self,
        agent: Option<(&AgentId, u32)>,
        mode: RuntimeMode,
    ) -> Option<Arc<dyn LaunchTarget>> {
        match (mode, agent) {
            (RuntimeMode::Rootful, None) => self.people.clone(),
            (RuntimeMode::Rootful, Some(_)) => self.agents.clone(),
            (RuntimeMode::Rootless, Some((agent, uid))) => (self.helpers.as_ref()?)(agent, uid),
            (RuntimeMode::Rootless, None) => None,
        }
    }
}

/// The start-up warning when the memory-lock limit cannot hold the credentials of every launch
/// the relay budget admits; each launch past it is refused `Unlocked` all the same.
pub fn memlock_warning(limit: Option<u64>, needed: u64, launches: u32) -> Option<String> {
    let limit = limit.filter(|limit| *limit < needed)?;
    Some(format!(
        "warning: RLIMIT_MEMLOCK is {limit} bytes, below the {needed} bytes that \
         relay_max_launches = {launches} can pin; launches past it are refused"
    ))
}

type Runners = (Option<Arc<dyn LaunchTarget>>, Option<Arc<dyn LaunchTarget>>);

pub(crate) fn runners(
    target: impl Fn(maknae_vault::Audience) -> Result<Arc<dyn LaunchTarget>, String>,
) -> Result<Runners, String> {
    Ok((
        Some(target(maknae_vault::Audience::People)?),
        Some(target(maknae_vault::Audience::Agents)?),
    ))
}

pub(crate) fn verifier(trust: Arc<maknae_vault::ControlTrust>, domain: String) -> LaunchVerify {
    Arc::new(move |ob: &WireObligation| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        maknae_vault::launch_sig::verify_launch(&trust, &domain, ob, now).is_ok()
    })
}

/// What ends a relay from outside its own connection.
pub(crate) struct Watch {
    pub(crate) guard: Guard,
    pub(crate) deadline: std::time::SystemTime,
    pub(crate) kernel: watch::Receiver<bool>,
    pub(crate) release: Release,
    /// How long after `Stop` the member has to end the launch.
    pub(crate) grace: Duration,
    /// Each write to the front end.
    pub(crate) front_within: Duration,
    /// How long a launch whose exit is known has to be delivered.
    pub(crate) deliver_within: Duration,
}

/// What a `ToolRun` needs beyond a configured call's decision.
pub(crate) struct Running {
    pub(crate) launching: Launching,
    pub(crate) context: Option<String>,
    pub(crate) kernel: watch::Receiver<bool>,
    pub(crate) read_timeout: Duration,
    pub(crate) guard: Guard,
}

const NO_TARGET: &str = "tool.invoke: no runner takes this launch in this runtime mode";
const NOT_SUBJECT: &str = "tool.invoke: reattach: the caller is not the launch's subject";
const NOT_TASK: &str = "tool.invoke: reattach: the cited task is not the launch's task";

/// Rootless mode takes no ordered launch; a rootful kernel without the runner is unavailable.
fn no_target_posture(mode: RuntimeMode) -> Posture {
    match mode {
        RuntimeMode::Rootless => Posture::Unauthorized,
        RuntimeMode::Rootful => Posture::Unavailable,
    }
}
const IDENTITY: &str = "tool.invoke: the front end's credentials carry an identity";

async fn refuse<S, E>(
    stream: &mut S,
    trail: &Trail<'_, E>,
    conversation: Option<&str>,
    reason: &str,
    posture: Posture,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: AuditEmit + Send + Sync,
{
    let cited = Citation::default();
    refuse_tool_invoke(stream, trail, conversation, None, &cited, reason, posture).await;
}

/// The credential frame and the inputs frame that follow a `ToolRun`'s request.
async fn read_inputs<S: AsyncRead + Unpin>(
    stream: &mut S,
    bound: Duration,
) -> Result<(LaunchCredentials, LaunchInputsWire), &'static str> {
    let read = async {
        let credentials = maknae_launch_gate::credential_frame::read_credentials(stream)
            .await
            .map_err(|_| "tool.invoke: the credential frame could not be read")?;
        let caps = FrameCaps {
            control: 0,
            attempt: 0,
            prompt: 0,
            launch_input: LAUNCH_FRAME_MAX,
        };
        let body = maknae_proto::read_frame_of_class(stream, FrameClass::LaunchInput, &caps)
            .await
            .map_err(|_| "tool.invoke: the inputs frame could not be read")?;
        let inputs: LaunchInputsWire = ciborium::from_reader(&body[..])
            .map_err(|_| "tool.invoke: the inputs frame could not be read")?;
        Ok((credentials, inputs))
    };
    tokio::time::timeout(bound, read)
        .await
        .unwrap_or(Err("tool.invoke: the launch inputs did not arrive in time"))
}

/// A `ToolRun`: decided as `tool.invoke`, ordered from the member, and relayed.
pub(crate) async fn serve_tool_run<S, E, P>(
    stream: &mut S,
    trail: &Trail<'_, E>,
    call: ToolCall,
    conversation: Option<String>,
    delegated: Option<OwnedFd>,
    deciding: Deciding<P>,
    running: Running,
) -> Option<Ended>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: AuditEmit + Send + Sync,
    P: crate::CatalogNow + Send + Sync + 'static,
{
    let recorded = conversation
        .clone()
        .filter(|c| maknae_proto::conversation_id_is_acceptable(c));
    let agent = deciding.stamped.as_ref().map(|(agent, _)| agent.clone());
    let mode = deciding.pulls.launch_file().mode;
    let caller = agent.as_ref().map(|agent| (agent, trail.uid));
    let Some(target) = running.launching.target(caller, mode) else {
        refuse(
            stream,
            trail,
            recorded.as_deref(),
            NO_TARGET,
            no_target_posture(mode),
        )
        .await;
        return None;
    };
    let launches = Arc::clone(&deciding.launches);
    let (lane, stamp) = (
        deciding.lane,
        crate::tool_invoke::grant_stamp(&deciding.stamped),
    );
    let mut guard = running.guard;
    let extra = Extra {
        context: running.context.clone(),
        budget: Some(Arc::clone(&running.launching.budget)),
    };
    let decided = decide_configured(
        stream,
        trail,
        call,
        conversation,
        delegated,
        deciding,
        extra,
    )
    .await;
    let mut decided = decided?;
    let hold = decided.hold.take();
    let asked = Payload::RunCredentials {
        own_forge: own_forge_of(&decided.sealed.obligation),
    };
    if !trail.ask(stream, asked, ACTION).await {
        return None;
    }
    let (credentials, inputs) = match read_inputs(stream, running.read_timeout).await {
        Ok(read) => read,
        Err(reason) => {
            refuse_after(stream, trail, &decided, reason).await;
            return None;
        }
    };
    if credentials.carries_identity() {
        refuse_after(stream, trail, &decided, IDENTITY).await;
        return None;
    }
    let release = release_of(&decided.sealed.obligation, Some(&credentials));
    let mut locked = match credentials.lock_in_ram(&running.launching.locks) {
        Ok(locked) => locked,
        Err(_) => {
            refuse_decided(stream, trail, &decided, &LaunchError::Unlocked).await;
            return None;
        }
    };
    let (pull, proxy) = decided.identities();
    let invocation = decided.sealed.invocation;
    let ticket = match ticket() {
        Ok(ticket) => ticket,
        Err(no_ticket) => {
            refuse_decided(stream, trail, &decided, &no_ticket).await;
            return None;
        }
    };
    let workspace = decided.workspace.take().filter(|_| {
        decided
            .sealed
            .obligation
            .params
            .contains_key(WORKSPACE_ROOT)
    });
    let order = RunOrder {
        invocation,
        obligation: decided.sealed.obligation.clone(),
        pull,
        proxy,
        ticket,
        scope: guard.scope().clone(),
    };
    let mut kernel = running.kernel;
    let rec = decided.permit(trail);
    if !trail.record_bounded(&rec).await {
        return None;
    }
    decided.hold(trail, &launches, stamp, lane);
    locked.bind_to(invocation.0);
    if let Some(tripped) = guard.check() {
        drop((locked, inputs));
        refuse_after(stream, trail, &decided, &stopped_reason(tripped)).await;
        return None;
    }
    let mut session = match target.order(order, workspace).await {
        Ok(session) => session,
        Err(e) => {
            drop((locked, inputs));
            refuse_decided(stream, trail, &decided, &e).await;
            return None;
        }
    };
    let (role, rule) = (decided.cited.role, decided.cited.rule.clone());
    let ended = Ending {
        trail,
        invocation,
        member: target.member(),
        obligation: &decided.sealed.obligation,
        role,
    };
    if let Some(tripped) = guard.check() {
        drop((locked, inputs));
        let cause = StopCause::of(tripped);
        let outcome = stop_answered(&mut session, cause, false, &mut kernel, None, None, grace());
        ended.record(&outcome.await).await;
        refuse_after(stream, trail, &decided, &stopped_reason(tripped)).await;
        return None;
    }
    let delivered = session.deliver(locked.credentials(), &inputs).await;
    drop((locked, inputs));
    if let Err(e) = delivered {
        let cause = StopCause::OrderFailed;
        let watched = Some(&mut guard);
        let outcome = stop_answered(
            &mut session,
            cause,
            false,
            &mut kernel,
            watched,
            None,
            grace(),
        );
        let outcome = outcome.await;
        if !matches!(e, LaunchError::Refused(_)) {
            ended.record(&outcome).await;
        }
        refuse_decided(stream, trail, &decided, &e).await;
        return None;
    }
    let started = Payload::RunStarted {
        invocation,
        release,
    };
    if !trail
        .reply_recorded(stream, started, role, rule.as_ref(), ACTION)
        .await
    {
        let cause = StopCause::FrontGone;
        let watched = Some(&mut guard);
        let outcome = stop_answered(
            &mut session,
            cause,
            false,
            &mut kernel,
            watched,
            hold,
            grace(),
        );
        ended.record(&outcome.await).await;
        return None;
    }
    let watch = Watch {
        guard,
        deadline: std::time::UNIX_EPOCH + Duration::from_millis(decided.sealed.deadline_ms),
        kernel,
        release,
        grace: STOP_GRACE,
        front_within: running.read_timeout,
        deliver_within: DELIVER_WITHIN,
    };
    let relayed = relay_launch(stream, &mut session, None, watch, hold).await;
    ended.record_relayed(&relayed).await;
    Some(relayed)
}

fn grace() -> tokio::time::Instant {
    tokio::time::Instant::now() + STOP_GRACE
}

/// Why the kernel stopped a launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StopCause {
    TaskClosed,
    Control(ResourceKind),
    WorkStopped,
    Deadline,
    FrontGone,
    OrderFailed,
    RunnerGone,
}

impl StopCause {
    fn as_str(self) -> &'static str {
        match self {
            StopCause::TaskClosed => Tripped::Closed.name(),
            StopCause::Control(kind) => Tripped::Stopped(kind).name(),
            StopCause::WorkStopped => Tripped::StoppedWork.name(),
            StopCause::Deadline => "deadline",
            StopCause::FrontGone => "front-end-gone",
            StopCause::OrderFailed => "order-failed",
            StopCause::RunnerGone => "runner-gone",
        }
    }

    fn of(tripped: Tripped) -> Self {
        match tripped {
            Tripped::Closed => StopCause::TaskClosed,
            Tripped::Stopped(kind) => StopCause::Control(kind),
            Tripped::StoppedWork => StopCause::WorkStopped,
        }
    }

    /// A stop of the run itself ends the launch at once; an ordinary ending has its grace.
    fn frame(self) -> &'static RunUp {
        match self {
            StopCause::TaskClosed | StopCause::Control(_) | StopCause::WorkStopped => &RunUp::Cut,
            StopCause::Deadline
            | StopCause::FrontGone
            | StopCause::OrderFailed
            | StopCause::RunnerGone => &RunUp::Stop,
        }
    }
}

/// Why a launch stopped by its guard is refused.
pub(crate) fn stopped_reason(tripped: Tripped) -> Cow<'static, str> {
    match tripped {
        Tripped::Closed => Cow::Borrowed(crate::tool_invoke::NOT_WORKING),
        Tripped::Stopped(kind) => Cow::Owned(format!("tool.invoke: stopped ({})", kind.as_str())),
        Tripped::StoppedWork => Cow::Borrowed("tool.invoke: stopped (user-work)"),
    }
}

/// How the kernel saw an ordered launch end.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    NotStarted {
        code: LaunchRefusalCode,
        step: NotStartedStep,
        cause: Option<ReportText>,
        /// Why the kernel stopped the launch, if it did.
        stop: Option<StopCause>,
    },
    Exit {
        code: i32,
        /// Why the kernel stopped the launch, if it did.
        stop: Option<StopCause>,
    },
    /// By the kernel for its cause, or by the member when there is none.
    Stopped(Option<StopCause>),
    /// The member did not answer the kernel's `Stop` within its grace.
    Unanswered(StopCause),
    /// The member's connections ended with no exit.
    RunnerGone,
    /// The kernel stopped and left the launch running for a reattach.
    KernelStopping,
}

impl Outcome {
    fn kind(&self) -> &'static str {
        match self {
            Outcome::NotStarted { .. } => "not-started",
            Outcome::Exit { .. } => "exit",
            Outcome::Stopped(_) => "stopped",
            Outcome::Unanswered(_) => "unanswered",
            Outcome::RunnerGone => "runner-gone",
            Outcome::KernelStopping => "kernel-stopping",
        }
    }

    fn audit(
        &self,
        invocation: InvocationId,
        member: &str,
        uid: u32,
        cut: bool,
    ) -> LaunchReportAudit {
        let (code, step, text) = match self {
            Outcome::NotStarted {
                code,
                step,
                cause,
                stop,
            } => (
                code.as_str().to_owned(),
                stop.map(StopCause::as_str).or(step_name(*step)),
                cause.as_ref().map_or("", ReportText::as_str),
            ),
            Outcome::Exit { code, stop } => (code.to_string(), stop.map(StopCause::as_str), ""),
            Outcome::Stopped(by) => (
                "stopped".to_owned(),
                Some(by.map_or("member", StopCause::as_str)),
                "",
            ),
            Outcome::Unanswered(by) => ("unanswered".to_owned(), Some(by.as_str()), ""),
            Outcome::RunnerGone | Outcome::KernelStopping => (self.kind().to_owned(), None, ""),
        };
        LaunchReportAudit {
            invocation: invocation.to_hex(),
            seq: 0,
            peer: member.to_owned(),
            code,
            cause: self.kind().to_owned(),
            step: step.map(str::to_owned),
            text: text.to_owned(),
            bound: true,
            decided: true,
            launch_uid: Some(uid),
            cut,
        }
    }
}

impl Outcome {
    /// The kernel's stop this outcome answers.
    fn stop(&self) -> Option<StopCause> {
        match self {
            Outcome::NotStarted { stop, .. } | Outcome::Exit { stop, .. } => *stop,
            Outcome::Stopped(by) => *by,
            Outcome::Unanswered(by) => Some(*by),
            Outcome::RunnerGone | Outcome::KernelStopping => None,
        }
    }
}

fn step_name(step: NotStartedStep) -> Option<&'static str> {
    match step {
        NotStartedStep::Runtime(step) => Some(step.as_str()),
        NotStartedStep::Confine => Some("confine"),
        NotStartedStep::Other => None,
    }
}

/// The outcome an exit frame reports, given whether the kernel had stopped the launch.
fn outcome_of(exit: &RunDown, stopped: Option<StopCause>, cause: Option<ReportText>) -> Outcome {
    match exit {
        RunDown::Exit(WireExit::Code(code)) => Outcome::Exit {
            code: *code,
            stop: stopped,
        },
        RunDown::Exit(WireExit::Stopped) => Outcome::Stopped(stopped),
        RunDown::Exit(WireExit::NotStarted { code }) => Outcome::NotStarted {
            code: *code,
            step: NotStartedStep::Other,
            cause,
            stop: stopped,
        },
        RunDown::NotStarted { code, step } => Outcome::NotStarted {
            code: *code,
            step: *step,
            cause,
            stop: stopped,
        },
        RunDown::Accepted
        | RunDown::Refused(_)
        | RunDown::Running { .. }
        | RunDown::Held { .. }
        | RunDown::Unknown => stopped.map_or(Outcome::RunnerGone, Outcome::Unanswered),
    }
}

/// Where an ordered launch's outcome is recorded.
struct Ending<'a, 't, E> {
    trail: &'a Trail<'t, E>,
    invocation: InvocationId,
    member: &'static str,
    obligation: &'a WireObligation,
    role: Option<&'static str>,
}

impl<E: AuditEmit + Send + Sync> Ending<'_, '_, E> {
    async fn record(&self, outcome: &Outcome) {
        self.record_cut(outcome, false).await;
    }

    async fn record_relayed(&self, ended: &Ended) {
        self.record_cut(&ended.outcome, ended.cut).await;
    }

    async fn record_cut(&self, outcome: &Outcome, cut: bool) {
        let reason = format!("{OUTCOME_ACTION}: {}", outcome.kind());
        let mut rec = launch_record(
            self.trail,
            OUTCOME_ACTION,
            self.invocation,
            Some(self.obligation),
            ("recorded", &reason, "recorded"),
            self.role,
        );
        let audit = outcome.audit(self.invocation, self.member, self.trail.uid, cut);
        rec.launch = Some(Box::new(audit));
        self.trail.record_bounded(&rec).await;
    }
}

/// The front end's own forge credential the signed launch delivers.
fn own_forge_of(ob: &WireObligation) -> Option<OwnForge> {
    if str_param(ob, maknae_proto::launch::CREDENTIAL_SOURCE)
        != Some(maknae_proto::launch::OWN_FORGE)
    {
        return None;
    }
    let server = str_param(ob, maknae_proto::launch::CREDENTIAL_SERVER)?;
    let Some(WireAttr::Set(delivery)) = ob.params.get(maknae_proto::launch::CREDENTIAL_DELIVERY)
    else {
        return None;
    };
    Some(OwnForge {
        server: server.to_owned(),
        delivery: delivery.iter().cloned().collect(),
    })
}

async fn refuse_after<S, E>(
    stream: &mut S,
    trail: &Trail<'_, E>,
    decided: &crate::tool_invoke::Decided,
    reason: &str,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: AuditEmit + Send + Sync,
{
    refuse_tool_invoke(
        stream,
        trail,
        decided.conversation.as_deref(),
        Some(&decided.named),
        &decided.cited,
        reason,
        Posture::Unauthorized,
    )
    .await;
}

async fn refuse_decided<S, E>(
    stream: &mut S,
    trail: &Trail<'_, E>,
    decided: &crate::tool_invoke::Decided,
    error: &LaunchError,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: AuditEmit + Send + Sync,
{
    refuse_tool_invoke(
        stream,
        trail,
        decided.conversation.as_deref(),
        Some(&decided.named),
        &decided.cited,
        &error.audit(),
        error.posture(),
    )
    .await;
}

/// The exit a held launch is answered with.
fn held_exit(exit: WireExit, step: NotStartedStep) -> RunDown {
    match exit {
        WireExit::NotStarted { code } => RunDown::NotStarted { code, step },
        WireExit::Code(_) | WireExit::Stopped => RunDown::Exit(exit),
    }
}

/// Whether the front end has closed; anything it sends after its inputs is not read as input.
async fn front_closed<R: AsyncRead + Unpin>(front: &mut R) {
    let mut sink = [0u8; 64];
    while matches!(front.read(&mut sink).await, Ok(n) if n > 0) {}
}

/// Ends when the kernel stops; a watch with no sender never does.
async fn stopping(kernel: &mut watch::Receiver<bool>) {
    if kernel.wait_for(|s| *s).await.is_err() {
        std::future::pending::<()>().await;
    }
}

async fn past(deadline: std::time::SystemTime) {
    let left = deadline
        .duration_since(std::time::SystemTime::now())
        .unwrap_or_default();
    tokio::time::sleep(left).await;
}

/// `cause`'s frame unless it was `sent`, then the member's answer to the stop by `by`; with no
/// answer, from the order connection closing, the bound passing or the kernel stopping, the stop
/// is unanswered. A trip of `guard` meanwhile sends `Cut`, and its stop is the one answered.
/// `hold` is released only after that.
async fn stop_answered(
    session: &mut OrderSession,
    mut cause: StopCause,
    sent: bool,
    kernel: &mut watch::Receiver<bool>,
    mut guard: Option<&mut Guard>,
    hold: Option<RelayHold>,
    by: tokio::time::Instant,
) -> Outcome {
    let _hold = hold;
    drop(session.relay.take());
    let (mut from, mut to) = tokio::io::split(&mut session.order);
    if !sent {
        let _ = within(write_framed(&mut to, cause.frame())).await;
    }
    let answer = async {
        loop {
            match read_framed::<RunDown, _>(&mut from).await {
                Ok(RunDown::Accepted) => {}
                answer => return answer.ok(),
            }
        }
    };
    tokio::pin!(answer);
    let answer = loop {
        let tripped = async {
            match guard.as_deref_mut() {
                Some(guard) => guard.ended().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            tripped = tripped => {
                cause = StopCause::of(tripped);
                guard = None;
                let _ = within(write_framed(&mut to, cause.frame())).await;
            }
            answer = &mut answer => break answer,
            () = stopping(kernel) => break None,
            () = tokio::time::sleep_until(by) => break None,
        }
    };
    answer.map_or(Outcome::Unanswered(cause), |exit| {
        outcome_of(&exit, Some(cause), None)
    })
}

async fn until(by: Option<tokio::time::Instant>) {
    match by {
        Some(by) => tokio::time::sleep_until(by).await,
        None => std::future::pending().await,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Finished {
    Delivered,
    Undelivered,
    KernelStopping,
}

/// How a relay ended for the front end, and how the launch ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Ended {
    pub(crate) finished: Finished,
    pub(crate) outcome: Outcome,
    /// The member cut the launch's output.
    pub(crate) cut: bool,
}

impl Ended {
    /// Whether the launch ended on a stop of its run, after which nothing more of it reaches
    /// the front end.
    pub(crate) fn cut_by_kernel(&self) -> bool {
        self.outcome
            .stop()
            .is_some_and(|cause| matches!(cause.frame(), RunUp::Cut))
    }
}

fn known_outcome(known_exit: Option<&RunDown>) -> Outcome {
    known_exit.map_or(Outcome::RunnerGone, |exit| outcome_of(exit, None, None))
}

fn undelivered(outcome: Outcome) -> Ended {
    Ended {
        finished: Finished::Undelivered,
        outcome,
        cut: false,
    }
}

/// The launch's output to the front end, then its exit, and `Delivered` only after the relay's
/// `End` and the exit both reached the front end. `Stop` on the front end closing, the deadline or
/// the relay ending early, and the member has `grace` to end the launch. A tripped guard drops the
/// relay at once, sends `Cut` and forwards nothing more. A stopping kernel closes the order
/// connection without either, and a launch whose exit is known is never sent one.
pub(crate) async fn relay_launch<S>(
    stream: &mut S,
    session: &mut OrderSession,
    known_exit: Option<RunDown>,
    mut watch: Watch,
    hold: Option<RelayHold>,
) -> Ended
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let _hold = hold;
    let ended = known_exit.is_some();
    let Some(relay) = session.relay.take() else {
        let outcome = match &known_exit {
            Some(exit) => outcome_of(exit, None, None),
            None => {
                let by = tokio::time::Instant::now() + watch.grace;
                let (cause, watched) = (StopCause::RunnerGone, Some(&mut watch.guard));
                stop_answered(session, cause, false, &mut watch.kernel, watched, None, by).await
            }
        };
        return undelivered(outcome);
    };
    let (mut front_r, mut front_w) = tokio::io::split(stream);
    let mut stopped: Option<StopCause> = None;
    let mut stop_by: Option<tokio::time::Instant> = None;
    let mut front_gone = false;
    let deliver_by = ended.then(|| tokio::time::Instant::now() + watch.deliver_within);
    let through = {
        let relaying = relay_output(relay, &mut front_w, watch.release, watch.front_within);
        tokio::pin!(relaying);
        loop {
            let cause = tokio::select! {
                biased;
                tripped = watch.guard.ended() => break Err(tripped),
                relayed = &mut relaying => break Ok(relayed),
                () = until(deliver_by) => return undelivered(known_outcome(known_exit.as_ref())),
                _ = front_closed(&mut front_r), if !front_gone => {
                    front_gone = true;
                    StopCause::FrontGone
                }
                _ = past(watch.deadline), if !ended && stopped.is_none() => StopCause::Deadline,
                () = until(stop_by) => {
                    return undelivered(stopped.map_or(Outcome::RunnerGone, Outcome::Unanswered));
                }
                () = stopping(&mut watch.kernel) => {
                    return Ended {
                        finished: Finished::KernelStopping,
                        outcome: Outcome::KernelStopping,
                        cut: false,
                    };
                }
            };
            if !ended && stopped.is_none() {
                stopped = Some(cause);
                stop_by = Some(tokio::time::Instant::now() + watch.grace);
                let _ = session.up(cause.frame()).await;
            }
        }
    };
    let relayed = match through {
        Ok(relayed) => relayed,
        Err(tripped) => {
            let cause = StopCause::of(tripped);
            let outcome = match &known_exit {
                Some(exit) => outcome_of(exit, Some(cause), None),
                None => {
                    let by = tokio::time::Instant::now() + watch.grace;
                    stop_answered(session, cause, false, &mut watch.kernel, None, None, by).await
                }
            };
            return undelivered(outcome);
        }
    };
    let (diagnostic, cut, gone) = match relayed {
        Relayed::Ended { diagnostic, cut } => (diagnostic, cut, None),
        Relayed::FrontGone => (None, false, Some(StopCause::FrontGone)),
        Relayed::RunnerGone => (None, false, Some(StopCause::RunnerGone)),
    };
    let undelivered = |outcome| Ended {
        finished: Finished::Undelivered,
        outcome,
        cut,
    };
    if let Some(gone) = gone {
        let outcome = match &known_exit {
            Some(exit) => outcome_of(exit, None, None),
            None => {
                let by = stop_by.unwrap_or_else(|| tokio::time::Instant::now() + watch.grace);
                let (cause, sent) = (stopped.unwrap_or(gone), stopped.is_some());
                let watched = Some(&mut watch.guard);
                stop_answered(session, cause, sent, &mut watch.kernel, watched, None, by).await
            }
        };
        return undelivered(outcome);
    }
    let exit = match known_exit {
        Some(exit) => exit,
        None => {
            let read = crate::desired::unless_tripped(&mut watch.guard, session.exit()).await;
            match read {
                Ok(Ok(exit @ (RunDown::Exit(_) | RunDown::NotStarted { .. }))) => exit,
                Ok(Ok(
                    RunDown::Accepted
                    | RunDown::Refused(_)
                    | RunDown::Running { .. }
                    | RunDown::Held { .. }
                    | RunDown::Unknown,
                ))
                | Ok(Err(_)) => {
                    return undelivered(stopped.map_or(Outcome::RunnerGone, Outcome::Unanswered));
                }
                Err(tripped) => {
                    let by = tokio::time::Instant::now() + watch.grace;
                    let cause = StopCause::of(tripped);
                    let outcome =
                        stop_answered(session, cause, false, &mut watch.kernel, None, None, by);
                    return undelivered(outcome.await);
                }
            }
        }
    };
    let outcome = outcome_of(&exit, stopped, diagnostic.clone());
    if front_gone {
        return undelivered(outcome);
    }
    let wrote = written(&mut front_w, &exit, watch.front_within);
    let wrote = crate::desired::unless_tripped(&mut watch.guard, wrote).await;
    match wrote {
        Ok(true) => {}
        Ok(false) => return undelivered(outcome),
        Err(tripped) => {
            let stop = Some(StopCause::of(tripped));
            return undelivered(outcome_of(&exit, stop, diagnostic));
        }
    }
    let finished = match session.up(&RunUp::Delivered).await {
        Ok(()) => Finished::Delivered,
        Err(_) => Finished::Undelivered,
    };
    Ended {
        finished,
        outcome,
        cut,
    }
}

/// What a `ToolReattach` is decided on beyond the launch the member returns.
pub(crate) struct Reattaching<P> {
    pub(crate) authorizer: Arc<P>,
    pub(crate) lane: Lane,
    pub(crate) home: Option<PathBuf>,
    pub(crate) stamped: Option<(AgentId, Option<TaskStamp>)>,
    pub(crate) view: Arc<dyn crate::enrollment::EnrollmentView>,
    pub(crate) timeout: Duration,
    pub(crate) read_timeout: Duration,
    pub(crate) mode: RuntimeMode,
    pub(crate) launching: Launching,
    pub(crate) kernel: watch::Receiver<bool>,
    pub(crate) conversations: Arc<dyn crate::conversation::store::ConversationStore>,
    pub(crate) launches: Arc<crate::launch_ledger::LaunchLedger>,
    pub(crate) cited: Option<CitedTask>,
    pub(crate) guard: Guard,
}

fn str_param<'a>(ob: &'a WireObligation, k: &str) -> Option<&'a str> {
    match ob.params.get(k)? {
        WireAttr::Str(s) => Some(s),
        _ => None,
    }
}

fn int_param(ob: &WireObligation, k: &str) -> Option<i64> {
    match ob.params.get(k)? {
        WireAttr::Int(n) => Some(*n),
        _ => None,
    }
}

/// The uid binding: the signed subject is the caller, and an agent caller is that uid's
/// enrolled agent.
pub(crate) fn bound_to_caller(
    ob: &WireObligation,
    uid: u32,
    agent: Option<&AgentId>,
    view: &dyn crate::enrollment::EnrollmentView,
) -> bool {
    let signed = int_param(ob, SUBJECT_UID).and_then(|n| u32::try_from(n).ok());
    let agent_holds = agent.is_none_or(|a| view.agent_uid(a) == Some(uid));
    signed == Some(uid) && agent_holds
}

/// The `tool.invoke` request the reattach is decided on: the signed launch's tool, and its
/// conversation's facts and its work's bindings now, for the caller; the audit reason when the
/// bindings cannot be stamped.
pub(crate) fn reattach_request(
    ob: &WireObligation,
    uid: u32,
    home: Option<&std::path::Path>,
    stamp: &Stamp<'_>,
    lane: Lane,
    conversation: Option<&crate::conversation::facts::ConversationFacts>,
    (work, binding): (crate::tool_call::Work<'_>, Option<usize>),
) -> Result<Request, String> {
    let mut resource = Attributes::new();
    crate::handler::stamp_conversation(&mut resource, conversation);
    let copied = [
        (key::ENTRY, RESOURCE_TOOL_ENTRY),
        (key::PROGRAM, RESOURCE_TOOL_PROGRAM),
        (key::MODE, RESOURCE_TOOL_MODE),
        (key::SHAPE, RESOURCE_TOOL_SHAPE),
    ];
    for (from, to) in copied {
        if let Some(v) = str_param(ob, from) {
            resource.insert(to, AttrValue::Str(v.to_owned()));
        }
    }
    if let Some(WireAttr::List(argv)) = ob.params.get(key::ARGV) {
        resource.insert(RESOURCE_TOOL_ARGV, AttrValue::List(argv.clone()));
    }
    resource.insert(RESOURCE_TOOL_LABELS, AttrValue::Set(BTreeSet::new()));
    let mode = str_param(ob, key::MODE).unwrap_or_default();
    crate::tool_call::stamp_bindings(&mut resource, stamp, work, mode, binding)?;
    Ok(Request {
        subject: stamp_subject(uid, home, stamp),
        resource: Resource(resource),
        action: Action(ACTION.into()),
        context: Context(lane_context(lane)),
    })
}

fn launch_record<E: AuditEmit + Send + Sync>(
    trail: &Trail<'_, E>,
    action: &str,
    invocation: InvocationId,
    ob: Option<&WireObligation>,
    (result, reason, posture): (&str, &str, &str),
    role: Option<&'static str>,
) -> maknae_audit_append::AuditRecord {
    let mut rec =
        crate::run::decision_record(trail.record(action, result, reason, posture), role, None);
    rec.object = Some(invocation.to_hex());
    if let Some(ob) = ob {
        rec.entry = str_param(ob, key::ENTRY).map(str::to_owned);
        rec.program = str_param(ob, key::PROGRAM).map(str::to_owned);
        rec.conversation = str_param(ob, key::CONVERSATION).map(str::to_owned);
    }
    rec
}

/// The stamp the launch was signed under; one with none is covered by every stop.
fn began_at(ob: &WireObligation) -> u64 {
    match ob.params.get(key::SINCE) {
        Some(WireAttr::Int(since)) => u64::try_from(*since).unwrap_or(0),
        _ => 0,
    }
}

/// A `ToolReattach`: the launch's own subject, decided again, gets its running or held output.
pub(crate) async fn serve_tool_reattach<S, E, P>(
    stream: &mut S,
    trail: &Trail<'_, E>,
    invocation: InvocationId,
    reattaching: Reattaching<P>,
) -> Option<Ended>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: AuditEmit + Send + Sync,
    P: Authorizer + Send + Sync + 'static,
{
    let uid = trail.uid;
    let refuse = |ob: Option<&WireObligation>, reason: &str, posture: Posture, role| {
        let outcome = ("deny", reason, posture.as_str());
        launch_record(trail, ACTION, invocation, ob, outcome, role)
    };
    let agent = reattaching.stamped.as_ref().map(|(a, _)| a.clone());
    let cited = reattaching.cited.as_ref();
    let mut guard = reattaching.guard;
    if let Some(reason) = untasked(agent.is_some(), cited, &mut guard) {
        let rec = refuse(None, &reason, Posture::Unauthorized, None);
        trail.unauthorized(stream, &rec).await;
        return None;
    }
    let decided_for = reattaching
        .launches
        .lookup(&invocation, std::time::SystemTime::now());
    if decided_for.as_ref().is_some_and(|e| e.uid != uid) {
        let rec = refuse(None, NOT_SUBJECT, Posture::Unauthorized, None);
        trail.unauthorized(stream, &rec).await;
        return None;
    }
    if decided_for
        .as_ref()
        .is_some_and(|e| ledger_task(e) != cited.map(|c| (c.signed.task.task_id, c.run)))
    {
        let rec = refuse(None, NOT_TASK, Posture::Unauthorized, None);
        trail.unauthorized(stream, &rec).await;
        return None;
    }
    let caller = agent.as_ref().map(|agent| (agent, uid));
    let Some(target) = reattaching.launching.target(caller, reattaching.mode) else {
        let rec = refuse(None, NO_TARGET, no_target_posture(reattaching.mode), None);
        trail.unauthorized(stream, &rec).await;
        return None;
    };
    let hold = match reattaching.launching.budget.take(uid) {
        Ok(hold) => hold,
        Err(bound) => {
            let rec = refuse(None, bound.audit(), Posture::Unavailable, None);
            trail.unauthorized(stream, &rec).await;
            return None;
        }
    };
    let mut session = match target.reattach(invocation).await {
        Ok(session) => session,
        Err(e) => {
            let rec = refuse(None, &e.audit(), e.posture(), None);
            trail.unauthorized(stream, &rec).await;
            return None;
        }
    };
    let (ob, known_exit) = match session.answer().cloned() {
        Some(RunDown::Running { obligation }) => (obligation, None),
        Some(RunDown::Held {
            exit,
            step,
            obligation,
        }) => (obligation, Some(held_exit(exit, step))),
        Some(
            RunDown::Accepted
            | RunDown::Refused(_)
            | RunDown::NotStarted { .. }
            | RunDown::Exit(_)
            | RunDown::Unknown,
        )
        | None => {
            let reason = "tool.invoke: reattach: the runner's answer is not a launch";
            let rec = refuse(None, reason, Posture::Unauthorized, None);
            trail.unauthorized(stream, &rec).await;
            return None;
        }
    };
    let verified = reattaching
        .launching
        .verify
        .as_ref()
        .is_some_and(|v| v(&ob));
    let named =
        str_param(&ob, key::INVOCATION_ID).and_then(InvocationId::parse_hex) == Some(invocation);
    if !verified || !named {
        let reason = "tool.invoke: reattach: the launch's signature does not verify";
        let rec = refuse(None, reason, Posture::Unauthorized, None);
        trail.unauthorized(stream, &rec).await;
        return None;
    }
    if !bound_to_caller(&ob, uid, agent.as_ref(), &*reattaching.view) {
        let rec = refuse(Some(&ob), NOT_SUBJECT, Posture::Unauthorized, None);
        trail.unauthorized(stream, &rec).await;
        return None;
    }
    if !signed_for_task(&ob, reattaching.cited.as_ref()) {
        let rec = refuse(Some(&ob), NOT_TASK, Posture::Unauthorized, None);
        trail.unauthorized(stream, &rec).await;
        return None;
    }
    guard.began(began_at(&ob));
    let authorizer = Arc::clone(&reattaching.authorizer);
    let conversations = Arc::clone(&reattaching.conversations);
    let (stamped, home, lane) = (
        reattaching.stamped.clone(),
        reattaching.home.clone(),
        reattaching.lane,
    );
    let request_of = ob.clone();
    let task = reattaching.cited.clone();
    let binding = decided_for.as_ref().and_then(|e| e.binding);
    let decided = crate::mutation::blocking(uid, reattaching.timeout, move || {
        let stamp = match &stamped {
            None => Stamp::Client,
            Some((agent, task)) => Stamp::Agent {
                agent,
                task: task.as_ref(),
            },
        };
        let cited = str_param(&request_of, key::CONVERSATION);
        let gathered = crate::conversation::facts::gather(&*conversations, uid, cited, None);
        let (facts, rec) = match &gathered {
            Some((facts, rec)) => (Some(facts), rec.as_ref()),
            None => (None, None),
        };
        let work = crate::tool_call::Work::of(task.as_ref(), rec, uid, &stamp);
        let request = reattach_request(
            &request_of,
            uid,
            home.as_deref(),
            &stamp,
            lane,
            facts,
            (work, binding),
        )?;
        let decided = authorizer.decide_cited(&request);
        Ok::<_, String>((finalize(combine(vec![decided.verdict])), decided.role))
    })
    .await;
    let role = match decided {
        Ok(Err(reason)) => {
            let rec = refuse(Some(&ob), &reason, Posture::Unauthorized, None);
            trail.unauthorized(stream, &rec).await;
            return None;
        }
        Ok(Ok((Decision::Permit { obligations }, role))) => {
            match crate::handler::discharge_plan(&obligations) {
                Ok(()) => role,
                Err(crate::handler::UnhonorableObligation(id)) => {
                    let reason = format!("tool: an obligation the call cannot honor: {id}");
                    let rec = refuse(Some(&ob), &reason, Posture::Unauthorized, role);
                    trail.unauthorized(stream, &rec).await;
                    return None;
                }
            }
        }
        Ok(Ok((Decision::Deny { reason }, role))) => {
            let rec = refuse(Some(&ob), &reason, Posture::Unauthorized, role);
            trail.unauthorized(stream, &rec).await;
            return None;
        }
        Err(_) => {
            let reason = crate::tool_call::UNEVALUATED;
            let rec = refuse(Some(&ob), reason, Posture::Unavailable, None);
            trail.unauthorized(stream, &rec).await;
            return None;
        }
    };
    let permitted = ("permit", "authorized: reattach", "authorized");
    let rec = launch_record(trail, ACTION, invocation, Some(&ob), permitted, role);
    if !trail.record_bounded(&rec).await {
        return None;
    }
    if let Err(e) = session.attach().await {
        let rec = refuse(Some(&ob), &e.audit(), e.posture(), role);
        trail.unauthorized(stream, &rec).await;
        return None;
    }
    reattaching.launches.insert(
        invocation,
        crate::launch_ledger::Entry {
            uid,
            conversation: str_param(&ob, key::CONVERSATION).map(str::to_owned),
            deadline: deadline_of(&ob),
            stamp: crate::tool_invoke::grant_stamp(&reattaching.stamped),
            lane: reattaching.lane,
            binding,
        },
        std::time::SystemTime::now(),
    );
    let release = release_of(&ob, None);
    let started = Payload::RunStarted {
        invocation,
        release,
    };
    let ended = Ending {
        trail,
        invocation,
        member: target.member(),
        obligation: &ob,
        role,
    };
    let mut kernel = reattaching.kernel;
    if let Some(tripped) = guard.check() {
        if known_exit.is_none() {
            let cause = StopCause::of(tripped);
            let held = Some(hold);
            let outcome =
                stop_answered(&mut session, cause, false, &mut kernel, None, held, grace());
            ended.record(&outcome.await).await;
        }
        let rec = refuse(
            Some(&ob),
            &stopped_reason(tripped),
            Posture::Unauthorized,
            role,
        );
        trail.unauthorized(stream, &rec).await;
        return None;
    }
    if !trail
        .reply_recorded(stream, started, role, None, ACTION)
        .await
    {
        let outcome = match &known_exit {
            Some(exit) => outcome_of(exit, None, None),
            None => {
                let (cause, watched, held) = (StopCause::FrontGone, Some(&mut guard), Some(hold));
                stop_answered(
                    &mut session,
                    cause,
                    false,
                    &mut kernel,
                    watched,
                    held,
                    grace(),
                )
                .await
            }
        };
        ended.record(&outcome).await;
        return None;
    }
    let watch = Watch {
        guard,
        deadline: deadline_of(&ob),
        kernel,
        release,
        grace: STOP_GRACE,
        front_within: reattaching.read_timeout,
        deliver_within: DELIVER_WITHIN,
    };
    let relayed = relay_launch(stream, &mut session, known_exit, watch, Some(hold)).await;
    ended.record_relayed(&relayed).await;
    Some(relayed)
}

/// Whether the launch was signed for the cited task: the same task, or none for either.
pub(crate) fn signed_for_task(ob: &WireObligation, cited: Option<&CitedTask>) -> bool {
    let cited = cited.map(|c| c.signed.task.task_id.to_string());
    str_param(ob, key::TASK) == cited.as_deref()
}

/// The task and run the ledger recorded a launch's decision under.
fn ledger_task(entry: &crate::launch_ledger::Entry) -> Option<(maknae_proto::TaskId, u64)> {
    match &entry.stamp {
        crate::proxy_identity::GrantStamp::Client => None,
        crate::proxy_identity::GrantStamp::Agent { task, .. } => {
            task.as_ref().map(|t| (t.id, t.run))
        }
    }
}

/// Why an agent's reattach is refused for its task: it must cite one its guard has not stopped.
pub(crate) fn untasked(
    agent: bool,
    cited: Option<&CitedTask>,
    guard: &mut Guard,
) -> Option<Cow<'static, str>> {
    match (agent, cited) {
        (false, _) => None,
        (true, None) => Some(Cow::Borrowed(crate::tool_invoke::NO_TASK)),
        (true, Some(_)) => guard.check().map(stopped_reason),
    }
}

/// What the front end may read of the launch's output: only an obligation signed `redacted`
/// releases any, and one that delivers a credential only when the kernel has the credentials
/// and each can be screened; a reattach does not carry them.
pub(crate) fn release_of(ob: &WireObligation, credentials: Option<&LaunchCredentials>) -> Release {
    let redacted = str_param(ob, key::OUTPUT_TO_MODEL)
        == Some(maknae_config::OutputToModel::Redacted.as_str());
    let screenable = match credentials {
        Some(c) => !c.delivers_file() && c.value_filter().is_ok_and(|f| f.too_short() == 0),
        None => !ob
            .params
            .contains_key(maknae_proto::launch::CREDENTIAL_DELIVERY),
    };
    match (redacted, screenable) {
        (true, true) => Release::Output,
        (true, false) | (false, _) => Release::StatusOnly,
    }
}

/// The signed deadline of a launch; one that names none is already past.
fn deadline_of(ob: &WireObligation) -> std::time::SystemTime {
    int_param(ob, key::DEADLINE)
        .and_then(|n| u64::try_from(n).ok())
        .map_or(std::time::UNIX_EPOCH, |ms| {
            std::time::UNIX_EPOCH + Duration::from_millis(ms)
        })
}

#[cfg(test)]
mod tests;
