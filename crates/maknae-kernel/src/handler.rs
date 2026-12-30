//! T1 verb-dispatch decision points (spec §6). PURE — no I/O, no peer state beyond
//! the explicit arguments. The async request/response orchestration lives in `run.rs`
//! (T3); this module holds ONLY the mutation-gated decisions so a swapped verb arm,
//! an inverted audit-ordering gate, or a mis-built whoami view is caught by mutation
//! testing rather than shipped.
use std::process::ExitCode;

use crate::blocking_guard::BLOCKING_OPERATION_TIMEOUT;
use maknae_proto::desired::{TaskRun, WorkScope};
use maknae_proto::{Payload, Verb, WhoamiView};
use maknae_vault::{ChannelPeer, PeerAuth, VaultError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    MaknaeGroupMember,
    EnrolledAgent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelPlane {
    Data,
    Control,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelClass {
    pub peer_auth: PeerAuth,
    pub admission: Admission,
    pub lane: maknae_security::Lane,
    pub socket: std::path::PathBuf,
    pub plane: ChannelPlane,
}

pub fn client_class(transport: &maknae_config::TransportConfig) -> ChannelClass {
    ChannelClass {
        peer_auth: PeerAuth::Certless,
        admission: Admission::MaknaeGroupMember,
        lane: maknae_security::Lane::Local,
        socket: transport.socket_path.clone(),
        plane: ChannelPlane::Data,
    }
}

pub fn agent_class(socket: std::path::PathBuf, trust_domain: &str) -> ChannelClass {
    ChannelClass {
        peer_auth: PeerAuth::PlaneLeaf {
            accept: maknae_vault::SanRule::Agent {
                trust_domain: trust_domain.to_string(),
            },
        },
        admission: Admission::EnrolledAgent,
        lane: maknae_security::Lane::Local,
        socket,
        plane: ChannelPlane::Data,
    }
}

pub fn control_class(agent_socket: std::path::PathBuf, trust_domain: &str) -> ChannelClass {
    ChannelClass {
        socket: maknae_config::control_socket_path(&agent_socket),
        plane: ChannelPlane::Control,
        ..agent_class(agent_socket, trust_domain)
    }
}

pub(crate) fn answers_a_session_ending(plane: ChannelPlane) -> bool {
    match plane {
        ChannelPlane::Data => true,
        ChannelPlane::Control => false,
    }
}

/// What a request's verb resolves to. Carries NO peer facts: `WhoamiRequested` says
/// only "the peer asked who-am-I"; the whoami *view* is built separately from the
/// peer facts (`build_whoami`) so this decision stays a pure function of the verb.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dispatch {
    /// An enumerated term with no behaviour. Reached only after a Permit —
    /// which, while `-basic` is the only operand that GRANTS (corrected 2026-09-06, #148/#154: the ceiling operand is composed too, but it never `Permit`s, so the arm stays unreachable), NOTHING can produce for an
    /// unbuilt term (grants are code-bounded to `GRANTABLE_ACTIONS`,
    /// ADR-0010), so this arm is production-unreachable TODAY. It is reachable
    /// by construction the moment an extension operand grants a term `-basic`
    /// abstains on (ADR-0008 D2), which is why the arm and its NOOP contract
    /// stay: the extension-permit pin in `enforce_loop.rs` drives exactly that
    /// path. An UNPERMITTED unbuilt term never reaches dispatch at all, and —
    /// operator wire ruling, 2026-09-02 — a PERMITTED one answers the SAME
    /// generic `Unauthorized`: "unauthorized is all that is published to the
    /// wire", every path, superseding the #67 NOOP contract's wire half. Build
    /// state lives in the audit trail only (permit / not-implemented); an
    /// extension that wants to expose it does so through its own channel.
    /// (Corrected 2026-09-02, #181, twice — same day, second time by ruling.)
    NoBehaviour,
    /// A configured entry's `ToolInvoke`; a kernel entry is unwrapped before dispatch.
    ToolInvokeRequested,
    /// A `ToolRun` or `ToolReattach` the kernel orders and relays (#874).
    ToolRunRequested,
    Pong,
    WhoamiRequested,
    /// Requires the dedicated descriptor/preparation and durable intent path.
    MutationRequested,
    /// The peer asked for the effective configuration (#162 Phase 2). Carries
    /// no datum: the config is the daemon's own, never client-supplied.
    ConfigShowRequested,
    /// The peer asked for runtime posture. No datum: the daemon's own state.
    StatusRequested,
    /// The peer asked to enumerate role bindings. No datum; the answer is the
    /// PDP's current snapshot, never a boot copy.
    SubjectListRequested,
    /// The peer asked to send content to the provider its admitted choice names.
    PromptRequested,
    /// The peer asked for the pending baseline change set. No datum: the set is
    /// recomputed from the files and the accepted baseline.
    BaselineShowRequested,
    /// The peer asked to accept the pending set its operand names; the hash is
    /// read from the verb by the arm, never passed to the PDP.
    BaselineAcceptRequested,
    /// The peer asked to contain a subject; the target and reason are read from the verb by the arm, never passed to the PDP.
    ContainRequested,
    /// The peer asked to lift a containment; the target is read from the verb by the arm, never passed to the PDP.
    ReleaseRequested,
    /// The peer asked to list or release held tasks; the operands are read from the verb by the arm, never passed to the PDP.
    HeldRequested,
    /// The peer asked for a page of open incidents or stop notices; the operands are read from the verb by the arm.
    NoticeListRequested,
    /// The peer asked to clear an open incident or stop notice; the id is read from the verb by the arm.
    NoticeAcknowledgeRequested,
    /// The peer asked to revoke a certificate; the serial is read from the verb by the arm.
    CertRevokeRequested,
    ConversationNewRequested,
    ConversationCloseRequested,
    ConversationListRequested,
    ConversationDeleteRequested,
    /// A tasker verb or a submission; the arm reads the operands and gathers the task facts.
    TaskRequested,
    /// The peer asked for its own tool catalog. No datum: the catalog is the installed snapshot's.
    ToolCatalogRequested,
    /// A `tool_forms` listing or load; decided as `tool.catalog`, over the cited conversation.
    ToolFormsRequested,
    /// A `board.post`, `board.read` or `board.manage`.
    BoardRequested,
    /// A `web.fetch` or `web.search`; the arm stamps the target and mints the identity.
    WebRequested,
}

/// The verbs routed to `mutation::handle`; only these resolve the requester's home.
pub fn is_filesystem_verb(verb: &Verb) -> bool {
    dispatch_verb(verb) == Dispatch::MutationRequested
}

/// Resolve a verb to its dispatch. `Ping → Pong`, `Whoami → WhoamiRequested`.
pub fn dispatch_verb(verb: &Verb) -> Dispatch {
    match verb {
        Verb::ToolInvoke { call, .. }
            if maknae_proto::KernelTool::from_entry(&call.entry).is_none() =>
        {
            Dispatch::ToolInvokeRequested
        }
        Verb::Ping => Dispatch::Pong,
        Verb::Whoami => Dispatch::WhoamiRequested,
        Verb::Read { .. }
        | Verb::FsWrite { .. }
        | Verb::FsDelete { .. }
        | Verb::FsMkdir { .. }
        | Verb::FsStat { .. }
        | Verb::FsList { .. } => Dispatch::MutationRequested,
        // Every enumerated-but-unbuilt term. NO wildcard: a new variant is a
        // compile error until someone decides what it dispatches to.
        Verb::AdminConfigShow => Dispatch::ConfigShowRequested,
        Verb::AdminStatus => Dispatch::StatusRequested,
        Verb::AdminSubjectList => Dispatch::SubjectListRequested,
        Verb::AdminBaselineShow => Dispatch::BaselineShowRequested,
        Verb::AdminBaselineAccept { .. } => Dispatch::BaselineAcceptRequested,
        Verb::AdminContain { .. } => Dispatch::ContainRequested,
        Verb::AdminRelease { .. } => Dispatch::ReleaseRequested,
        Verb::AdminHeldList { .. } | Verb::AdminHeldRelease { .. } => Dispatch::HeldRequested,
        Verb::AdminNoticeList { .. } => Dispatch::NoticeListRequested,
        Verb::AdminNoticeAcknowledge { .. } => Dispatch::NoticeAcknowledgeRequested,
        Verb::AdminCertRevoke { .. } => Dispatch::CertRevokeRequested,
        Verb::SessionPrompt { .. } => Dispatch::PromptRequested,
        Verb::SessionNew { .. } => Dispatch::ConversationNewRequested,
        Verb::SessionClose { .. } => Dispatch::ConversationCloseRequested,
        Verb::SessionList { .. } => Dispatch::ConversationListRequested,
        Verb::SessionDelete { .. } => Dispatch::ConversationDeleteRequested,
        Verb::AdminAuditTail
        | Verb::AdminPolicyReload
        | Verb::AdminSubjectBind
        | Verb::AdminSubjectUnbind
        | Verb::AdminCredentialRotate
        | Verb::AdminProviderList
        | Verb::AdminProviderSet
        | Verb::AdminProviderDisable
        | Verb::AdminSessionList
        | Verb::AdminSessionTerminate
        | Verb::SessionResume
        | Verb::SessionFork
        | Verb::SessionCancel
        | Verb::SessionSetconfigoption
        | Verb::SessionSetmode
        | Verb::SessionLoad
        | Verb::SessionUpdate
        | Verb::SessionRequestpermission
        | Verb::SessionElicitCreate
        | Verb::SessionElicitComplete
        | Verb::SessionCompact
        | Verb::FsMove
        | Verb::FsLink
        | Verb::FsChmod
        | Verb::FsChown
        | Verb::TerminalCreate
        | Verb::TerminalOutput
        | Verb::TerminalWaitforexit
        | Verb::TerminalKill
        | Verb::TerminalRelease
        | Verb::TerminalInput
        | Verb::McpConnect
        | Verb::McpDisconnect
        | Verb::McpMessage
        | Verb::McpToolCall
        | Verb::McpResourceRead
        | Verb::McpPromptGet
        | Verb::McpSamplingCreate
        | Verb::ToolInvoke { .. } => Dispatch::NoBehaviour,
        Verb::WebFetch { .. } | Verb::WebSearch { .. } => Dispatch::WebRequested,
        Verb::ToolCatalog {} => Dispatch::ToolCatalogRequested,
        Verb::ToolForms { .. } => Dispatch::ToolFormsRequested,
        Verb::ToolRun { .. } | Verb::ToolReattach { .. } => Dispatch::ToolRunRequested,
        Verb::BoardPost { .. }
        | Verb::BoardRead { .. }
        | Verb::BoardManage { .. }
        | Verb::BoardList { .. } => Dispatch::BoardRequested,
        Verb::TaskSubmit { .. }
        | Verb::TaskAdd { .. }
        | Verb::TaskStatus { .. }
        | Verb::TaskList { .. }
        | Verb::TaskStop { .. }
        | Verb::TaskDrop { .. }
        | Verb::StopAll
        | Verb::TaskCollect { .. }
        | Verb::TaskClaim { .. }
        | Verb::TaskReport { .. }
        | Verb::AgentList { .. } => Dispatch::TaskRequested,
    }
}

/// The `board.manage` operation a verb is, the value of `CONTEXT_BOARD_OP`.
pub fn board_op(verb: &Verb) -> Option<&'static str> {
    match verb {
        Verb::BoardManage {
            op: maknae_proto::BoardOp::Settings { .. },
        } => Some("settings"),
        Verb::BoardManage {
            op: maknae_proto::BoardOp::Clear,
        } => Some("clear"),
        Verb::BoardManage {
            op: maknae_proto::BoardOp::Seen { .. },
        } => Some("seen"),
        Verb::TaskSubmit { .. }
        | Verb::TaskAdd { .. }
        | Verb::TaskStatus { .. }
        | Verb::TaskList { .. }
        | Verb::TaskStop { .. }
        | Verb::TaskDrop { .. }
        | Verb::StopAll
        | Verb::TaskCollect { .. }
        | Verb::TaskClaim { .. }
        | Verb::TaskReport { .. }
        | Verb::AgentList { .. }
        | Verb::Ping
        | Verb::Whoami
        | Verb::ToolCatalog {}
        | Verb::BoardPost { .. }
        | Verb::BoardRead { .. }
        | Verb::BoardList { .. }
        | Verb::AdminStatus
        | Verb::AdminConfigShow
        | Verb::AdminAuditTail
        | Verb::AdminPolicyReload
        | Verb::AdminSubjectList
        | Verb::AdminBaselineShow
        | Verb::AdminBaselineAccept { .. }
        | Verb::AdminSubjectBind
        | Verb::AdminSubjectUnbind
        | Verb::AdminContain { .. }
        | Verb::AdminRelease { .. }
        | Verb::AdminHeldList { .. }
        | Verb::AdminHeldRelease { .. }
        | Verb::AdminNoticeList { .. }
        | Verb::AdminNoticeAcknowledge { .. }
        | Verb::AdminCertRevoke { .. }
        | Verb::AdminCredentialRotate
        | Verb::AdminProviderList
        | Verb::AdminProviderSet
        | Verb::AdminProviderDisable
        | Verb::AdminSessionList
        | Verb::AdminSessionTerminate
        | Verb::SessionNew { .. }
        | Verb::SessionResume
        | Verb::SessionClose { .. }
        | Verb::SessionDelete { .. }
        | Verb::SessionList { .. }
        | Verb::SessionFork
        | Verb::SessionPrompt { .. }
        | Verb::SessionCancel
        | Verb::SessionSetconfigoption
        | Verb::SessionSetmode
        | Verb::SessionLoad
        | Verb::SessionUpdate
        | Verb::SessionRequestpermission
        | Verb::SessionElicitCreate
        | Verb::SessionElicitComplete
        | Verb::SessionCompact
        | Verb::Read { .. }
        | Verb::FsWrite { .. }
        | Verb::FsDelete { .. }
        | Verb::FsMove
        | Verb::FsList { .. }
        | Verb::FsStat { .. }
        | Verb::FsMkdir { .. }
        | Verb::FsLink
        | Verb::FsChmod
        | Verb::FsChown
        | Verb::TerminalCreate
        | Verb::TerminalOutput
        | Verb::TerminalWaitforexit
        | Verb::TerminalKill
        | Verb::TerminalRelease
        | Verb::TerminalInput
        | Verb::McpConnect
        | Verb::McpDisconnect
        | Verb::McpMessage
        | Verb::McpToolCall
        | Verb::McpResourceRead
        | Verb::McpPromptGet
        | Verb::McpSamplingCreate
        | Verb::ToolInvoke { .. }
        | Verb::WebFetch { .. }
        | Verb::WebSearch { .. }
        | Verb::ToolForms { .. }
        | Verb::ToolRun { .. }
        | Verb::ToolReattach { .. } => None,
    }
}

/// The `session.task` operation a verb is, the value of `CONTEXT_TASK_OP`.
pub fn task_op(verb: &Verb) -> Option<&'static str> {
    match verb {
        Verb::TaskSubmit { .. } => Some("submit"),
        Verb::TaskAdd { .. } => Some("add"),
        Verb::TaskStatus { .. } => Some("status"),
        Verb::TaskList { .. } => Some("list"),
        Verb::TaskStop { .. } => Some("stop"),
        Verb::TaskDrop { .. } => Some("drop"),
        Verb::StopAll => Some("stop_all"),
        Verb::TaskCollect { .. } => Some("collect"),
        Verb::TaskClaim { .. } => Some("claim"),
        Verb::TaskReport { .. } => Some("report"),
        Verb::AgentList { .. } => None,
        Verb::Ping
        | Verb::Whoami
        | Verb::ToolCatalog {}
        | Verb::BoardPost { .. }
        | Verb::BoardRead { .. }
        | Verb::BoardManage { .. }
        | Verb::BoardList { .. }
        | Verb::AdminStatus
        | Verb::AdminConfigShow
        | Verb::AdminAuditTail
        | Verb::AdminPolicyReload
        | Verb::AdminSubjectList
        | Verb::AdminBaselineShow
        | Verb::AdminBaselineAccept { .. }
        | Verb::AdminSubjectBind
        | Verb::AdminSubjectUnbind
        | Verb::AdminContain { .. }
        | Verb::AdminRelease { .. }
        | Verb::AdminHeldList { .. }
        | Verb::AdminHeldRelease { .. }
        | Verb::AdminNoticeList { .. }
        | Verb::AdminNoticeAcknowledge { .. }
        | Verb::AdminCertRevoke { .. }
        | Verb::AdminCredentialRotate
        | Verb::AdminProviderList
        | Verb::AdminProviderSet
        | Verb::AdminProviderDisable
        | Verb::AdminSessionList
        | Verb::AdminSessionTerminate
        | Verb::SessionNew { .. }
        | Verb::SessionResume
        | Verb::SessionClose { .. }
        | Verb::SessionDelete { .. }
        | Verb::SessionList { .. }
        | Verb::SessionFork
        | Verb::SessionPrompt { .. }
        | Verb::SessionCancel
        | Verb::SessionSetconfigoption
        | Verb::SessionSetmode
        | Verb::SessionLoad
        | Verb::SessionUpdate
        | Verb::SessionRequestpermission
        | Verb::SessionElicitCreate
        | Verb::SessionElicitComplete
        | Verb::SessionCompact
        | Verb::Read { .. }
        | Verb::FsWrite { .. }
        | Verb::FsDelete { .. }
        | Verb::FsMove
        | Verb::FsList { .. }
        | Verb::FsStat { .. }
        | Verb::FsMkdir { .. }
        | Verb::FsLink
        | Verb::FsChmod
        | Verb::FsChown
        | Verb::TerminalCreate
        | Verb::TerminalOutput
        | Verb::TerminalWaitforexit
        | Verb::TerminalKill
        | Verb::TerminalRelease
        | Verb::TerminalInput
        | Verb::McpConnect
        | Verb::McpDisconnect
        | Verb::McpMessage
        | Verb::McpToolCall
        | Verb::McpResourceRead
        | Verb::McpPromptGet
        | Verb::McpSamplingCreate
        | Verb::ToolInvoke { .. }
        | Verb::WebFetch { .. }
        | Verb::WebSearch { .. }
        | Verb::ToolForms { .. }
        | Verb::ToolRun { .. }
        | Verb::ToolReattach { .. } => None,
    }
}

/// A verb the kernel orders from a launch member (#874), moved out of its request.
pub(crate) enum Ordered {
    Run {
        call: maknae_proto::ToolCall,
        conversation: Option<String>,
    },
    Reattach {
        invocation: maknae_proto::InvocationId,
    },
}

pub(crate) fn ordered(verb: Verb) -> Option<Ordered> {
    match verb {
        Verb::ToolRun { call, conversation } => Some(Ordered::Run { call, conversation }),
        Verb::ToolReattach { invocation } => Some(Ordered::Reattach { invocation }),
        Verb::Ping
        | Verb::Whoami
        | Verb::ToolCatalog {}
        | Verb::TaskSubmit { .. }
        | Verb::TaskAdd { .. }
        | Verb::TaskStatus { .. }
        | Verb::TaskList { .. }
        | Verb::TaskStop { .. }
        | Verb::TaskDrop { .. }
        | Verb::StopAll
        | Verb::TaskCollect { .. }
        | Verb::TaskClaim { .. }
        | Verb::TaskReport { .. }
        | Verb::AgentList { .. }
        | Verb::BoardPost { .. }
        | Verb::BoardRead { .. }
        | Verb::BoardManage { .. }
        | Verb::BoardList { .. }
        | Verb::AdminStatus
        | Verb::AdminConfigShow
        | Verb::AdminAuditTail
        | Verb::AdminPolicyReload
        | Verb::AdminSubjectList
        | Verb::AdminBaselineShow
        | Verb::AdminBaselineAccept { .. }
        | Verb::AdminSubjectBind
        | Verb::AdminSubjectUnbind
        | Verb::AdminContain { .. }
        | Verb::AdminRelease { .. }
        | Verb::AdminHeldList { .. }
        | Verb::AdminHeldRelease { .. }
        | Verb::AdminNoticeList { .. }
        | Verb::AdminNoticeAcknowledge { .. }
        | Verb::AdminCertRevoke { .. }
        | Verb::AdminCredentialRotate
        | Verb::AdminProviderList
        | Verb::AdminProviderSet
        | Verb::AdminProviderDisable
        | Verb::AdminSessionList
        | Verb::AdminSessionTerminate
        | Verb::SessionNew { .. }
        | Verb::SessionResume
        | Verb::SessionClose { .. }
        | Verb::SessionDelete { .. }
        | Verb::SessionList { .. }
        | Verb::SessionFork
        | Verb::SessionPrompt { .. }
        | Verb::SessionCancel
        | Verb::SessionSetconfigoption
        | Verb::SessionSetmode
        | Verb::SessionLoad
        | Verb::SessionUpdate
        | Verb::SessionRequestpermission
        | Verb::SessionElicitCreate
        | Verb::SessionElicitComplete
        | Verb::SessionCompact
        | Verb::Read { .. }
        | Verb::FsWrite { .. }
        | Verb::FsDelete { .. }
        | Verb::FsMove
        | Verb::FsList { .. }
        | Verb::FsStat { .. }
        | Verb::FsMkdir { .. }
        | Verb::FsLink
        | Verb::FsChmod
        | Verb::FsChown
        | Verb::TerminalCreate
        | Verb::TerminalOutput
        | Verb::TerminalWaitforexit
        | Verb::TerminalKill
        | Verb::TerminalRelease
        | Verb::TerminalInput
        | Verb::McpConnect
        | Verb::McpDisconnect
        | Verb::McpMessage
        | Verb::McpToolCall
        | Verb::McpResourceRead
        | Verb::McpPromptGet
        | Verb::McpSamplingCreate
        | Verb::ToolInvoke { .. }
        | Verb::WebFetch { .. }
        | Verb::WebSearch { .. }
        | Verb::ToolForms { .. } => None,
    }
}

pub fn peer_san(peer: &ChannelPeer) -> Option<&str> {
    match peer {
        ChannelPeer::Certified { san, .. } | ChannelPeer::Agent { san, .. } => Some(san),
        ChannelPeer::Certless => None,
    }
}

/// Build the `whoami` response payload from the kernel-verified peer facts.
pub fn build_whoami(uri: Option<&str>, uid: u32) -> Payload {
    Payload::Whoami(WhoamiView {
        peer_plane_uri_san: uri.map(str::to_string),
        peer_uid: uid,
    })
}

/// Audit-then-respond ordering gate (ADR-0019): a response may be released ONLY
/// when the request's audit record was durably appended. `audit_ok == false`
/// (the append errored) → withhold the response (fail-closed).
pub fn may_respond(audit_ok: bool) -> bool {
    audit_ok
}

/// The closed list of replies released with no record of their own: each changes no state
/// (ADR-0019, amendment 2026-12-28).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exempt {
    /// A state poll that is not its session's first, whose acknowledgement was kept and
    /// whose answer equals that of the session's last recorded poll.
    UnchangedStatePoll,
    /// A claim that finds no task, or a heartbeat that finds no working task.
    IdleClaim,
    /// A heartbeat that hands no follow-up and no addendum.
    LeaseRenewal,
}

/// The only release besides [`may_respond`]: a reply on the closed list, sent unrecorded.
pub fn may_respond_unrecorded(why: Exempt) {
    match why {
        Exempt::UnchangedStatePoll | Exempt::IdleClaim | Exempt::LeaseRenewal => {}
    }
}

/// Why the serve loop (`run::accept_loop`) stopped accepting connections. Only
/// `GracefulShutdown` is a clean exit; every other outcome exits non-zero so process
/// supervision restarts the daemon (ADR-0018).
#[derive(Debug)]
pub enum ServeOutcome {
    /// SIGTERM/SIGINT observed; in-flight handlers drained normally.
    GracefulShutdown,
    /// The credential supervisor's `JoinHandle` resolved — its retry window is
    /// exhausted (or it panicked/was cancelled) and the listener can no longer serve.
    /// The accept loop stopped BEFORE this variant is constructed.
    SupervisorExited(VaultError),
    /// The graph writer's committer ended while the daemon served, so no control
    /// transition can be stored; the accept loop stopped before this is constructed.
    CommitterExited(String),
    /// An accepted baseline that applies only at start was persisted; exit so the
    /// supervisor restarts into it.
    ApplyByRestart,
    /// The drain for a restart-class accept began and the accept did not persist;
    /// exit non-zero on the unchanged baseline.
    AcceptAbandoned,
    /// The listener authenticates peers other than as its channel class requires;
    /// nothing was accepted.
    ChannelMismatch,
}

/// The exit status that asks the supervisor to restart into an accepted baseline.
pub const APPLY_BY_RESTART_EXIT_CODE: u8 = 6;

/// The pure `ServeOutcome` → process `ExitCode` mapping (codex round-5 P1). A
/// graceful shutdown is `SUCCESS`; ANY supervisor exit is `FAILURE` — there is no
/// variant of "the supervisor gave up" that should look like a clean stop, because
/// the daemon is left unable to present a cert to new peers.
pub fn serve_outcome_to_exit_code(outcome: &ServeOutcome) -> ExitCode {
    match outcome {
        ServeOutcome::GracefulShutdown => ExitCode::SUCCESS,
        ServeOutcome::SupervisorExited(_)
        | ServeOutcome::CommitterExited(_)
        | ServeOutcome::AcceptAbandoned
        | ServeOutcome::ChannelMismatch => ExitCode::FAILURE,
        ServeOutcome::ApplyByRestart => ExitCode::from(APPLY_BY_RESTART_EXIT_CODE),
    }
}

/// Where a restart-class accept stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drain {
    Serving,
    Begun,
    Applied,
    Failed,
}

/// A stop the drain caused reports what the accept did; any other stop is unchanged.
pub fn after_drain(outcome: ServeOutcome, drain: Drain) -> ServeOutcome {
    match (outcome, drain) {
        (ServeOutcome::GracefulShutdown, Drain::Applied) => ServeOutcome::ApplyByRestart,
        (ServeOutcome::GracefulShutdown, Drain::Begun | Drain::Failed) => {
            ServeOutcome::AcceptAbandoned
        }
        (outcome, _) => outcome,
    }
}

/// A new connection is served only while serving; from `Begun` it is closed unserved.
pub fn admits(drain: Drain) -> bool {
    drain == Drain::Serving
}

/// The process may stop once the accept has persisted or failed, never mid-commit.
pub fn may_stop(drain: Drain) -> bool {
    matches!(drain, Drain::Applied | Drain::Failed)
}

use std::time::Duration;

/// The actions the kernel initiates on its own behalf, PDP-decided and audited but
/// with no `Verb` variant (#67 D2).
pub const KERNEL_ACTIONS: [&str; 2] = maknae_config::View::Kernel.names();

/// Verb → PDP action-class name (#85 spec §5; the audit record's `action`
/// field carries the same vocabulary — decision and record share one).
/// `Whoami → admin.whoami` is the ruled deliberate narrowing.
pub fn verb_to_action(verb: &Verb) -> &'static str {
    use maknae_config::Action;
    let action = match verb {
        Verb::Ping => Action::LivenessPing,
        Verb::Whoami => Action::AdminWhoami,
        Verb::ToolCatalog {} => Action::ToolCatalog,
        Verb::AdminStatus => Action::AdminStatus,
        Verb::AdminConfigShow => Action::AdminConfigShow,
        Verb::AdminAuditTail => Action::AdminAuditTail,
        Verb::AdminPolicyReload => Action::AdminPolicyReload,
        Verb::AdminSubjectList => Action::AdminSubjectList,
        Verb::AdminBaselineShow => Action::AdminBaselineShow,
        Verb::AdminBaselineAccept { .. } => Action::AdminBaselineAccept,
        Verb::AdminSubjectBind => Action::AdminSubjectBind,
        Verb::AdminSubjectUnbind => Action::AdminSubjectUnbind,
        Verb::AdminContain { .. } => Action::AdminContain,
        Verb::AdminRelease { .. } => Action::AdminRelease,
        Verb::AdminHeldList { .. } => Action::AdminRelease,
        Verb::AdminHeldRelease { .. } => Action::AdminRelease,
        Verb::AdminNoticeList { .. } => Action::AdminNoticeList,
        Verb::AdminNoticeAcknowledge { .. } => Action::AdminNoticeAcknowledge,
        Verb::AdminCertRevoke { .. } => Action::AdminCertRevoke,
        Verb::AdminCredentialRotate => Action::AdminCredentialRotate,
        Verb::AdminProviderList => Action::AdminProviderList,
        Verb::AdminProviderSet => Action::AdminProviderSet,
        Verb::AdminProviderDisable => Action::AdminProviderDisable,
        Verb::AdminSessionList => Action::AdminSessionList,
        Verb::AdminSessionTerminate => Action::AdminSessionTerminate,
        Verb::SessionNew { .. } => Action::SessionNew,
        Verb::SessionResume => Action::SessionResume,
        Verb::SessionClose { .. } => Action::SessionClose,
        Verb::SessionDelete { .. } => Action::SessionDelete,
        Verb::SessionList { .. } => Action::SessionList,
        Verb::SessionFork => Action::SessionFork,
        Verb::SessionPrompt { .. } => Action::SessionPrompt,
        Verb::SessionCancel => Action::SessionCancel,
        Verb::SessionSetconfigoption => Action::SessionSetConfigOption,
        Verb::SessionSetmode => Action::SessionSetMode,
        Verb::SessionLoad => Action::SessionLoad,
        Verb::SessionUpdate => Action::SessionUpdate,
        Verb::SessionRequestpermission => Action::SessionRequestPermission,
        Verb::SessionElicitCreate => Action::SessionElicitCreate,
        Verb::SessionElicitComplete => Action::SessionElicitComplete,
        Verb::SessionCompact => Action::SessionCompact,
        Verb::Read { .. } => Action::FsRead,
        Verb::FsWrite { .. } => Action::FsWrite,
        Verb::FsDelete { .. } => Action::FsDelete,
        Verb::FsMove => Action::FsMove,
        Verb::FsList { .. } => Action::FsList,
        Verb::FsStat { .. } => Action::FsStat,
        Verb::FsMkdir { .. } => Action::FsMkdir,
        Verb::FsLink => Action::FsLink,
        Verb::FsChmod => Action::FsChmod,
        Verb::FsChown => Action::FsChown,
        Verb::TerminalCreate => Action::TerminalCreate,
        Verb::TerminalOutput => Action::TerminalOutput,
        Verb::TerminalWaitforexit => Action::TerminalWaitForExit,
        Verb::TerminalKill => Action::TerminalKill,
        Verb::TerminalRelease => Action::TerminalRelease,
        Verb::TerminalInput => Action::TerminalInput,
        Verb::McpConnect => Action::McpConnect,
        Verb::McpDisconnect => Action::McpDisconnect,
        Verb::McpMessage => Action::McpMessage,
        Verb::McpToolCall => Action::McpToolCall,
        Verb::McpResourceRead => Action::McpResourceRead,
        Verb::McpPromptGet => Action::McpPromptGet,
        Verb::McpSamplingCreate => Action::McpSamplingCreate,
        Verb::TaskSubmit { .. } => Action::SessionTask,
        Verb::TaskAdd { .. } => Action::SessionTask,
        Verb::TaskStatus { .. } => Action::SessionTask,
        Verb::TaskList { .. } => Action::SessionTask,
        Verb::TaskStop { .. } => Action::SessionTask,
        Verb::TaskDrop { .. } => Action::SessionTask,
        Verb::StopAll => Action::SessionTask,
        Verb::TaskCollect { .. } => Action::SessionTask,
        Verb::TaskClaim { .. } => Action::SessionTask,
        Verb::TaskReport { .. } => Action::SessionTask,
        Verb::AgentList { .. } => Action::SessionTask,
        Verb::BoardPost { .. } => Action::BoardPost,
        Verb::BoardRead { .. } => Action::BoardRead,
        Verb::BoardManage { .. } => Action::BoardManage,
        Verb::BoardList { .. } => Action::BoardRead,
        Verb::ToolInvoke { .. } => Action::ToolInvoke,
        Verb::WebFetch { .. } => Action::WebFetch,
        Verb::WebSearch { .. } => Action::WebSearch,
        Verb::ToolForms { .. } => Action::ToolCatalog,
        Verb::ToolRun { .. } | Verb::ToolReattach { .. } => Action::ToolInvoke,
    };
    action.as_str()
}

/// Bound on one PDP decision (the seam permits a backend that blocks, so the
/// decision runs on the blocking pool; a stall must not pin tokio workers —
/// same rationale family as maknae_config::GROUP_LOOKUP_TIMEOUT_MS). Elapse → Deny (fail
/// closed). 5s: §10.5's orphan-accumulation arithmetic assumes this value;
/// the VALUE is pinned by a T1 test here because the binding site in run.rs
/// is mutation-excluded orchestration.
pub const AUTHZ_DECIDE_TIMEOUT: Duration = BLOCKING_OPERATION_TIMEOUT;

/// The bound on `subject.user`, re-exported for the identity suite.
pub fn admitted_user_for_test(user: Option<&str>) -> Option<String> {
    crate::run::admitted_user_pub(user)
}

/// The channel facts the kernel stamps on a client request.
#[derive(Clone, Copy)]
pub enum Stamp<'a> {
    Client,
    Agent {
        agent: &'a maknae_config::AgentId,
        task: Option<&'a TaskStamp>,
    },
}

impl Stamp<'_> {
    /// Who a unit of work decided for `uid` on this stamp is for, stamped at `since`.
    pub(crate) fn scope(&self, uid: u32, since: u64) -> WorkScope {
        let (agent, task) = match self {
            Stamp::Client => (None, None),
            Stamp::Agent { agent, task } => (Some(agent), *task),
        };
        WorkScope {
            uid,
            agent: agent.map(|a| a.as_str().to_owned()),
            task: task.map(|t| TaskRun {
                task: t.id,
                run: t.run,
            }),
            since,
        }
    }
}

/// The cited task's id, tasker and root partition, the only task facts a request is
/// stamped with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskStamp {
    pub id: maknae_proto::TaskId,
    pub tasker: String,
    pub root: String,
    pub start: u64,
    pub run: u64,
}

impl TaskStamp {
    pub fn of(cited: &crate::task::CitedTask) -> Self {
        Self {
            id: cited.signed.task.task_id,
            tasker: maknae_proto::tasker_text(&cited.signed.task.tasker),
            root: cited.root.partition(),
            start: cited.start,
            run: cited.run,
        }
    }
}

pub(crate) fn binding_kinds(
    bound: &crate::reach::WorkBound<'_>,
) -> std::collections::BTreeSet<String> {
    bound
        .bindings
        .iter()
        .map(|binding| match binding {
            maknae_proto::Binding::Git(_) => maknae_config::ForgeKind::Git.as_str().to_owned(),
        })
        .collect()
}

pub(crate) fn stamp_work_bindings(
    resource: &mut maknae_security::Attributes,
    bound: &crate::reach::WorkBound<'_>,
) {
    use maknae_security::{AttrValue, GitBoundValues};
    let mut git = Vec::new();
    for binding in bound.bindings.iter().copied() {
        match binding {
            maknae_proto::Binding::Git(b) => {
                git.push(GitBoundValues {
                    server: b.server.clone(),
                    base: b.base.clone(),
                    head: b.head.clone(),
                    change: b.change,
                });
            }
        }
    }
    resource.insert(
        maknae_security::RESOURCE_BINDING_KINDS,
        AttrValue::Set(binding_kinds(bound)),
    );
    for (key, list) in maknae_security::encode_git_bound(&git) {
        resource.insert(key, list);
    }
}

/// Build the seam Request from the verb + kernel-verified peer uid. Subject
/// carries the kernel-verified `uid` (i64 carriage of the u32 — lossless) and,
/// when the kernel resolves one, the requester's home `~` binds to; both are
/// kernel-derived. ADR-0024's "the uid is the whole subject" is the identity
/// claim; the home is a separate kernel-stamped attribute. `Read` carries the
/// client-supplied path as the resource `path` attribute, and an admitted
/// `session.prompt` carries `destination` and `model`; the context carries the lane.
pub fn build_authz_request(
    verb: &Verb,
    peer_uid: u32,
    home: Option<&std::path::Path>,
    lane: maknae_security::Lane,
    admitted: Option<&crate::provider_choice::AdmittedChoice<'_>>,
    facts: Option<&crate::conversation::facts::ConversationFacts>,
    stamp: &Stamp<'_>,
) -> maknae_security::Request {
    use maknae_security::{Action, AttrValue, Attributes, Context, Resource};
    let subject = stamp_subject(peer_uid, home, stamp);
    let mut resource = Attributes::new();
    if let Verb::Read { path, .. } = verb {
        resource.insert("path", AttrValue::Str(path.clone()));
    }
    stamp_conversation(&mut resource, facts);
    if let (
        Verb::BoardPost { .. } | Verb::BoardRead { .. },
        Stamp::Agent {
            task: Some(task), ..
        },
    ) = (verb, stamp)
    {
        if task.root.starts_with("users/") {
            resource.insert(
                maknae_security::RESOURCE_BOARD,
                AttrValue::Str(task.root.clone()),
            );
        }
    }
    if let (Verb::SessionPrompt { .. }, Some(a)) = (verb, admitted) {
        resource.insert(
            "destination",
            AttrValue::Str(format!("provider:{}", a.provider.name)),
        );
        resource.insert(
            "model",
            AttrValue::Str(format!("{}/{}", a.provider.name, a.model)),
        );
    }
    if let (Verb::BoardManage { .. } | Verb::BoardList { .. }, Stamp::Client) = (verb, stamp) {
        resource.insert(
            maknae_security::RESOURCE_BOARD,
            AttrValue::Str(format!("users/{peer_uid}")),
        );
    }
    let mut context = lane_context(lane);
    if let Some(op) = task_op(verb) {
        context.insert(maknae_security::CONTEXT_TASK_OP, AttrValue::Str(op.into()));
    }
    if let Some(op) = board_op(verb) {
        context.insert(maknae_security::CONTEXT_BOARD_OP, AttrValue::Str(op.into()));
    }
    maknae_security::Request {
        subject,
        resource: Resource(resource),
        action: Action(verb_to_action(verb).to_string()),
        context: Context(context),
    }
}

pub(crate) fn control_op(verb: &maknae_proto::ControlVerb) -> &'static str {
    match verb {
        maknae_proto::ControlVerb::StatePoll { .. } => maknae_security::CONTROL_OP_STATE_POLL,
    }
}

pub fn build_control_request(
    peer_uid: u32,
    agent: &maknae_config::AgentId,
    verb: &maknae_proto::ControlVerb,
    lane: maknae_security::Lane,
) -> maknae_security::Request {
    use maknae_security::{Action, AttrValue, Attributes, Context, Resource, Subject};
    let Subject(mut subject) = stamp_subject(peer_uid, None, &Stamp::Agent { agent, task: None });
    subject.insert(
        maknae_security::SUBJECT_PLANE,
        AttrValue::Str(maknae_security::PLANE_CONTROL.into()),
    );
    let mut context = lane_context(lane);
    context.insert(
        maknae_security::CONTEXT_CONTROL_OP,
        AttrValue::Str(control_op(verb).into()),
    );
    maknae_security::Request {
        subject: Subject(subject),
        resource: Resource(Attributes::new()),
        action: Action(maknae_security::ACTION_AGENT_CONTROL.into()),
        context: Context(context),
    }
}

pub(crate) fn stamp_subject(
    peer_uid: u32,
    home: Option<&std::path::Path>,
    stamp: &Stamp<'_>,
) -> maknae_security::Subject {
    use maknae_security::{AttrValue, Attributes, Subject};
    let mut subject = Attributes::new();
    subject.insert("uid", AttrValue::Int(i64::from(peer_uid)));
    let channel = match stamp {
        Stamp::Client => maknae_security::CHANNEL_CLIENT,
        Stamp::Agent { agent, task } => {
            subject.insert(
                maknae_security::SUBJECT_AGENT,
                AttrValue::Str(agent.as_str().into()),
            );
            if let Some(t) = task {
                subject.insert(
                    maknae_security::SUBJECT_TASK,
                    AttrValue::Str(t.id.to_string()),
                );
                subject.insert(
                    maknae_security::SUBJECT_TASKER,
                    AttrValue::Str(t.tasker.clone()),
                );
                subject.insert(
                    maknae_security::SUBJECT_ROOT_TASKER,
                    AttrValue::Str(t.root.clone()),
                );
            }
            maknae_security::CHANNEL_AGENT
        }
    };
    subject.insert(
        maknae_security::SUBJECT_CHANNEL,
        AttrValue::Str(channel.into()),
    );
    if let Some(h) = home.and_then(std::path::Path::to_str) {
        subject.insert(maknae_security::SUBJECT_HOME, AttrValue::Str(h.to_owned()));
    }
    Subject(subject)
}

pub(crate) fn stamp_conversation(
    resource: &mut maknae_security::Attributes,
    facts: Option<&crate::conversation::facts::ConversationFacts>,
) {
    use maknae_security::AttrValue;
    if let Some(f) = facts {
        resource.insert(
            maknae_authz_basic::RESOURCE_CONVERSATION_STATE_KEY,
            AttrValue::Str(f.state.as_attr().to_owned()),
        );
        if let Some(owner) = f.owner_uid {
            resource.insert(
                maknae_authz_basic::RESOURCE_CONVERSATION_OWNER_KEY,
                AttrValue::Int(i64::from(owner)),
            );
        }
        if let Some(e) = f.extends {
            resource.insert(
                maknae_authz_basic::RESOURCE_CONVERSATION_EXTENDS_KEY,
                AttrValue::Str(crate::conversation::facts::extends_attr(e).to_owned()),
            );
        }
    }
}

/// The lane is an ARGUMENT, never derived from the verb: the caller is the accept loop,
/// which knows which listener accepted, so no client-supplied content can reach it
/// (ADR-0009 decision 8).
pub(crate) fn lane_context(lane: maknae_security::Lane) -> maknae_security::Attributes {
    use maknae_security::{AttrValue, Attributes};
    let mut context = Attributes::new();
    context.insert(
        maknae_security::CONTEXT_DAC_LANE,
        AttrValue::Str(lane.as_str().to_string()),
    );
    context
}

/// The kernel's own request.
pub(crate) fn build_kernel_request(
    action: &'static str,
    kernel_uid: u32,
) -> maknae_security::Request {
    use maknae_security::{Action, AttrValue, Attributes, Context, Resource, Subject};
    let mut subject = Attributes::new();
    subject.insert("uid", AttrValue::Int(i64::from(kernel_uid)));
    subject.insert(
        maknae_security::SUBJECT_INITIATOR,
        AttrValue::Str(maknae_security::INITIATOR_KERNEL.to_string()),
    );
    let mut context = Attributes::new();
    context.insert(
        maknae_security::CONTEXT_DAC_LANE,
        AttrValue::Str(maknae_security::Lane::Local.as_str().to_string()),
    );
    maknae_security::Request {
        subject: Subject(subject),
        resource: Resource(Attributes::new()),
        action: Action(action.to_string()),
        context: Context(context),
    }
}

/// A state poll's decision, or why none was made.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum ControlOutcome {
    Decided {
        verdict: maknae_security::Verdict,
        role: Option<&'static str>,
    },
    Unavailable {
        reason: &'static str,
        role: Option<&'static str>,
    },
}

/// What the control socket writes back to a poll. A state poll's acknowledgement rides with
/// the state it is answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControlReply {
    State(maknae_proto::desired::Ack),
    Contained(maknae_proto::desired::Ack),
    Unauthorized,
    None,
}

/// `Unauthorized` only for a refusal the agent must act on: it is no longer enrolled as the
/// uid its leaf was admitted under, which a permit does not override. A contained agent's
/// state poll is answered with its state.
pub(crate) fn control_reply(
    outcome: &ControlOutcome,
    enrolled_now: bool,
    verb: &maknae_proto::ControlVerb,
) -> ControlReply {
    use maknae_proto::ControlVerb;
    use maknae_security::Verdict;
    let (verdict, role) = match outcome {
        ControlOutcome::Unavailable { .. } => return ControlReply::None,
        ControlOutcome::Decided { verdict, role } => (verdict, *role),
    };
    let ack = match verb {
        ControlVerb::StatePoll {
            epoch,
            received,
            applied,
        } => maknae_proto::desired::Ack {
            epoch: *epoch,
            received: *received,
            applied: *applied,
        },
    };
    match verdict {
        Verdict::Permit { .. } if !enrolled_now => ControlReply::Unauthorized,
        Verdict::Permit { obligations } => match discharge_plan(obligations) {
            Ok(()) => ControlReply::State(ack),
            Err(_) => ControlReply::None,
        },
        Verdict::Deny { .. } | Verdict::NotApplicable { .. } | Verdict::Indeterminate => {
            match (enrolled_now, role == Some("adversary")) {
                (false, _) => ControlReply::Unauthorized,
                (true, true) => ControlReply::Contained(ack),
                (true, false) => ControlReply::None,
            }
        }
    }
}

/// An obligation the PEP has no registered handler for — the PEP fails
/// closed to Deny on it (audit-only reason names the id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnhonorableObligation(pub String);

/// Obligation discharge plan (spec D3): the registered handler set is exactly
/// `{"audit"}` with empty params (the pinned literal from #85); the audit
/// obligation is discharged by the audit-then-respond gate itself. Any other
/// id — or `audit` with params the handler does not understand — is
/// unhonorable → the caller denies. An EMPTY obligation list is fine: the
/// daemon audits unconditionally; obligations only add requirements.
pub fn discharge_plan(
    obligations: &[maknae_security::Obligation],
) -> Result<(), UnhonorableObligation> {
    for ob in obligations {
        if ob.id != "audit" || !ob.params.is_empty() {
            return Err(UnhonorableObligation(ob.id.clone()));
        }
    }
    Ok(())
}

/// The obligations a tool call forwards to its front end, each at most once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Forwarded {
    ToolLaunch,
    WorkspaceMask,
}

impl Forwarded {
    const ALL: [Forwarded; 2] = [Forwarded::ToolLaunch, Forwarded::WorkspaceMask];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Forwarded::ToolLaunch => maknae_security::tool_launch::ID,
            Forwarded::WorkspaceMask => maknae_security::workspace_mask::ID,
        }
    }

    pub(crate) fn of(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == id)
    }
}

pub(crate) struct ToolCallDischarge {
    pub(crate) forward: Vec<maknae_security::Obligation>,
    pub(crate) audited: bool,
}

pub(crate) fn discharge_for_tool_call(
    obligations: &[maknae_security::Obligation],
) -> Result<ToolCallDischarge, UnhonorableObligation> {
    let mut forward: Vec<(Forwarded, maknae_security::Obligation)> = Vec::new();
    let mut audited = false;
    for ob in obligations {
        match Forwarded::of(&ob.id) {
            Some(kind) if forward.iter().any(|(seen, _)| *seen == kind) => {
                return Err(UnhonorableObligation(ob.id.clone()))
            }
            Some(kind) => forward.push((kind, ob.clone())),
            None => {
                discharge_plan(std::slice::from_ref(ob))?;
                audited = true;
            }
        }
    }
    Ok(ToolCallDischarge {
        forward: forward.into_iter().map(|(_, ob)| ob).collect(),
        audited,
    })
}

/// The lexical canonical-form pre-gate over a client-supplied read path
/// (parent spec §4.4): absolute; no `.`/`..` components; no empty segments
/// after the leading `/` (no `//`, no trailing `/`; bare `/` passes vacuously
/// and matches no glob). The same rules exist as `canonical_violation` inside
/// maknae-authz-basic's decide core — deliberately duplicated: the PDP is
/// swappable behind the seam and the PEP must not depend on one backend's
/// helper. The vector tables in both crates cross-reference each other; a
/// divergence is a test failure on either side. Failing here is the
/// malformed-request class (BadRequest before the PDP), like a decode error
/// — which itself is audited and closed FRAMELESS, never answered (#181).
pub fn lexical_pregate(path: &str) -> Result<(), &'static str> {
    if !path.starts_with('/') {
        return Err("not absolute");
    }
    if path == "/" {
        return Ok(()); // vacuous: matches no glob downstream
    }
    if path.ends_with('/') {
        return Err("trailing slash");
    }
    for seg in path[1..].split('/') {
        match seg {
            "" => return Err("empty segment"),
            "." | ".." => return Err("dot segment"),
            _ => {}
        }
    }
    Ok(())
}

pub const FRAME_ENVELOPE_MARGIN: u64 = 512;

pub const READ_PAGE_MAX_BYTES: u64 = 65_536;

/// The named requirements for a SUBJECT-DELEGATED object descriptor (ADR-0009,
/// ADR-0034). The descriptor proves where the object is (the kernel-reported path) and
/// confers no access; the OS answers at the subject's own re-open.
///
/// `owner`/`mode_mask` on the TARGET stay `None` deliberately and are NOT a gap:
/// evaluating them daemon-side is the mode-algebra reimplementation that ACLs,
/// supplementary groups, SELinux and AppArmor make non-equivalent to the kernel's own
/// answer. `nlink_exactly_one` makes deciding on the reported path sound.
pub fn delegated_plan() -> maknae_io::DelegatedRequired {
    maknae_io::DelegatedRequired {
        target: maknae_io::TargetRequired {
            owner: None,
            mode_mask: None,
            nlink_exactly_one: true,
            regular_file: true,
            max_bytes: None,
        },
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::disallowed_methods)]
    use super::*;
    use crate::test_fixtures::build_tool_request;
    use maknae_proto::ContainTarget;

    #[test]
    fn the_client_class_is_certless_group_admitted_local_on_the_configured_socket() {
        let mut transport = maknae_config::transport_from_section(None).unwrap();
        transport.socket_path = "/run/maknae/test-client.sock".into();
        assert_eq!(
            client_class(&transport),
            ChannelClass {
                peer_auth: PeerAuth::Certless,
                admission: Admission::MaknaeGroupMember,
                lane: maknae_security::Lane::Local,
                socket: "/run/maknae/test-client.sock".into(),
                plane: ChannelPlane::Data,
            }
        );
    }

    #[test]
    fn the_agent_class_takes_an_agent_leaf_on_its_own_socket() {
        assert_eq!(
            agent_class("/run/maknae/agent.sock".into(), "d"),
            ChannelClass {
                peer_auth: PeerAuth::PlaneLeaf {
                    accept: maknae_vault::SanRule::Agent {
                        trust_domain: "d".into()
                    }
                },
                admission: Admission::EnrolledAgent,
                lane: maknae_security::Lane::Local,
                socket: "/run/maknae/agent.sock".into(),
                plane: ChannelPlane::Data,
            }
        );
    }

    #[test]
    fn the_control_class_is_the_agent_class_on_the_control_plane() {
        let agent = agent_class("/run/maknae-agent/maknaed.sock".into(), "d");
        let control = control_class("/run/maknae-agent/maknaed.sock".into(), "d");
        assert_eq!(control.peer_auth, agent.peer_auth);
        assert_eq!(control.admission, agent.admission);
        assert_eq!(control.lane, agent.lane);
        assert_eq!(
            control.socket,
            std::path::PathBuf::from("/run/maknae-agent/control.sock")
        );
        assert_eq!(control.plane, ChannelPlane::Control);
    }

    #[test]
    fn control_reply_maps_every_outcome() {
        use maknae_proto::desired::{Ack, Applied};
        use maknae_proto::ControlVerb;
        use maknae_security::{Obligation, Verdict};
        let ob = |id: &str| Obligation {
            id: id.into(),
            params: Default::default(),
        };
        let decided = |verdict: Verdict, role: Option<&'static str>| ControlOutcome::Decided {
            verdict,
            role,
        };
        let deny = || Verdict::Deny { reason: "r".into() };
        let refusals = || {
            [
                deny(),
                Verdict::NotApplicable { note: None },
                Verdict::Indeterminate,
            ]
        };
        let ack = Ack {
            epoch: 9,
            received: 4,
            applied: Applied::Through(3),
        };
        let state = ControlVerb::StatePoll {
            epoch: ack.epoch,
            received: ack.received,
            applied: ack.applied,
        };
        for verb in [&state] {
            for reason in [
                "authorization decision circuit breaker open",
                "authorization decision blocking worker budget exhausted",
                "authorization decision failed (join)",
                "authorization decision timed out",
                "the live baseline changed between admission and decision",
            ] {
                for (enrolled, role) in [true, false]
                    .into_iter()
                    .flat_map(|e| [(e, None), (e, Some("user")), (e, Some("adversary"))])
                {
                    assert_eq!(
                        control_reply(
                            &ControlOutcome::Unavailable { reason, role },
                            enrolled,
                            verb
                        ),
                        ControlReply::None,
                        "{reason}"
                    );
                }
            }
        }
        for (verb, released, contained) in [(
            &state,
            ControlReply::State(ack),
            ControlReply::Contained(ack),
        )] {
            for (enrolled, released, unhonorable, contained) in [
                (true, released, ControlReply::None, contained),
                (
                    false,
                    ControlReply::Unauthorized,
                    ControlReply::Unauthorized,
                    ControlReply::Unauthorized,
                ),
            ] {
                let audit = Verdict::Permit {
                    obligations: vec![ob("audit")],
                };
                assert_eq!(
                    control_reply(&decided(audit, Some("user")), enrolled, verb),
                    released
                );
                let notify = Verdict::Permit {
                    obligations: vec![ob("notify")],
                };
                assert_eq!(
                    control_reply(&decided(notify, Some("user")), enrolled, verb),
                    unhonorable
                );
                for v in refusals() {
                    assert_eq!(
                        control_reply(&decided(v.clone(), Some("adversary")), enrolled, verb),
                        contained,
                        "{v:?}"
                    );
                }
            }
            for v in refusals() {
                assert_eq!(
                    control_reply(&decided(v.clone(), Some("user")), false, verb),
                    ControlReply::Unauthorized,
                    "{v:?}"
                );
                assert_eq!(
                    control_reply(&decided(v.clone(), None), false, verb),
                    ControlReply::Unauthorized,
                    "{v:?}"
                );
                assert_eq!(
                    control_reply(&decided(v.clone(), Some("user")), true, verb),
                    ControlReply::None,
                    "{v:?}"
                );
                assert_eq!(
                    control_reply(&decided(v, None), true, verb),
                    ControlReply::None
                );
            }
            assert_eq!(
                control_reply(&decided(deny(), Some("admin")), true, verb),
                ControlReply::None
            );
        }
    }

    #[test]
    fn only_the_data_plane_answers_a_session_ending() {
        assert!(answers_a_session_ending(ChannelPlane::Data));
        assert!(!answers_a_session_ending(ChannelPlane::Control));
    }

    #[test]
    fn the_stamp_names_the_channel_the_agent_and_the_cited_task() {
        use crate::task::TaskObjectForTest;
        use maknae_security::{
            AttrValue, CHANNEL_AGENT, CHANNEL_CLIENT, SUBJECT_AGENT, SUBJECT_CHANNEL,
            SUBJECT_ROOT_TASKER, SUBJECT_TASK, SUBJECT_TASKER,
        };
        let get = |r: &maknae_security::Request, k: &str| r.subject.0.get(k).cloned();
        let s = |v: &str| Some(AttrValue::Str(v.into()));
        let local = maknae_security::Lane::Local;
        let client =
            build_authz_request(&Verb::Whoami, 501, None, local, None, None, &Stamp::Client);
        assert_eq!(get(&client, SUBJECT_CHANNEL), s(CHANNEL_CLIENT));
        for k in [
            SUBJECT_AGENT,
            SUBJECT_TASK,
            SUBJECT_TASKER,
            SUBJECT_ROOT_TASKER,
        ] {
            assert_eq!(get(&client, k), None, "{k}");
        }
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let bare = build_authz_request(
            &Verb::Whoami,
            2001,
            None,
            local,
            None,
            None,
            &Stamp::Agent {
                agent: &hobi,
                task: None,
            },
        );
        assert_eq!(get(&bare, SUBJECT_CHANNEL), s(CHANNEL_AGENT));
        assert_eq!(get(&bare, SUBJECT_AGENT), s("hobi"));
        assert_eq!(get(&bare, SUBJECT_TASK), None);
        assert_eq!(get(&bare, SUBJECT_TASKER), None);
        assert_eq!(get(&bare, SUBJECT_ROOT_TASKER), None);
        let task = TaskStamp::of(&crate::task::CitedTask {
            signed: std::sync::Arc::new(maknae_proto::SignedTask {
                task: maknae_proto::TaskObject::for_test("hobi", 1002),
                signature: maknae_proto::TaskSignature {
                    alg: "test".into(),
                    leaf: maknae_proto::Bytes::new(vec![1].into()),
                    chain: Vec::new(),
                    sig: maknae_proto::Bytes::new(vec![2].into()),
                },
            }),
            root: crate::task_store::RootTasker::Person { uid: 1000 },
            start: 0,
            run: 1,
            addendum: None,
        });
        let tasked = build_authz_request(
            &Verb::Whoami,
            2001,
            None,
            local,
            None,
            None,
            &Stamp::Agent {
                agent: &hobi,
                task: Some(&task),
            },
        );
        assert_eq!(get(&tasked, SUBJECT_AGENT), s("hobi"));
        assert_eq!(get(&tasked, SUBJECT_TASK), s(&task.id.to_string()));
        assert_eq!(get(&tasked, SUBJECT_TASKER), s("uid:1002"));
        assert_eq!(get(&tasked, SUBJECT_ROOT_TASKER), s("users/1000"));
    }

    #[test]
    fn a_control_request_is_stamped_agent_channel_and_control_plane() {
        use maknae_security::{
            AttrValue, CHANNEL_AGENT, CONTEXT_CONTROL_OP, CONTEXT_DAC_LANE, SUBJECT_AGENT,
            SUBJECT_CHANNEL, SUBJECT_PLANE,
        };
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let s = |v: &str| AttrValue::Str(v.into());
        let r = build_control_request(
            2001,
            &hobi,
            &maknae_proto::ControlVerb::StatePoll {
                epoch: 0,
                received: 0,
                applied: maknae_proto::desired::Applied::Nothing,
            },
            maknae_security::Lane::Local,
        );
        let mut subject = maknae_security::Attributes::new();
        subject.insert("uid", AttrValue::Int(2001));
        subject.insert(SUBJECT_CHANNEL, s(CHANNEL_AGENT));
        subject.insert(SUBJECT_AGENT, s("hobi"));
        subject.insert(SUBJECT_PLANE, s("control"));
        assert_eq!(r.subject.0, subject);
        assert_eq!(r.resource.0, maknae_security::Attributes::new());
        assert_eq!(r.action.0, "agent.control");
        let mut context = maknae_security::Attributes::new();
        context.insert(CONTEXT_DAC_LANE, s("local"));
        context.insert(CONTEXT_CONTROL_OP, s("state_poll"));
        assert_eq!(r.context.0, context);
        assert_eq!(
            control_op(&maknae_proto::ControlVerb::StatePoll {
                epoch: 0,
                received: 0,
                applied: maknae_proto::desired::Applied::Nothing,
            }),
            "state_poll"
        );
    }

    #[test]
    fn a_board_request_is_stamped_with_the_cited_tasks_board() {
        use maknae_security::{AttrValue, RESOURCE_BOARD};
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let stamp_of = |root: &str| TaskStamp {
            id: maknae_proto::TaskId([0x69; 16]),
            tasker: "uid:1000".into(),
            root: root.into(),
            start: 0,
            run: 1,
        };
        let person = stamp_of("users/1000");
        let agent_rooted = stamp_of("agents/hobi");
        let board = |verb: &Verb, task: Option<&TaskStamp>| {
            build_authz_request(
                verb,
                2001,
                None,
                maknae_security::Lane::Local,
                None,
                None,
                &Stamp::Agent { agent: &hobi, task },
            )
            .resource
            .0
            .get(RESOURCE_BOARD)
            .cloned()
        };
        let verbs = all_verbs();
        let board_verbs: Vec<&Verb> = verbs
            .iter()
            .filter(|v| matches!(v, Verb::BoardPost { .. } | Verb::BoardRead { .. }))
            .collect();
        assert_eq!(board_verbs.len(), 2);
        for verb in &board_verbs {
            assert_eq!(
                board(verb, Some(&person)),
                Some(AttrValue::Str("users/1000".into()))
            );
            assert_eq!(board(verb, Some(&agent_rooted)), None);
            assert_eq!(board(verb, None), None);
            let client = build_authz_request(
                verb,
                1000,
                None,
                maknae_security::Lane::Local,
                None,
                None,
                &Stamp::Client,
            );
            assert_eq!(client.resource.0.get(RESOURCE_BOARD), None);
        }
        let manage: Vec<&Verb> = verbs
            .iter()
            .filter(|v| matches!(v, Verb::BoardManage { .. }))
            .collect();
        assert_eq!(manage.len(), 4);
        for verb in &manage {
            for task in [Some(&person), Some(&agent_rooted), None] {
                assert_eq!(board(verb, task), None, "{verb:?}");
            }
            for uid in [1000, 1002] {
                let client = build_authz_request(
                    verb,
                    uid,
                    None,
                    maknae_security::Lane::Local,
                    None,
                    None,
                    &Stamp::Client,
                );
                assert_eq!(
                    client.resource.0.get(RESOURCE_BOARD),
                    Some(&AttrValue::Str(format!("users/{uid}"))),
                    "{verb:?}"
                );
            }
        }
        for verb in verbs.iter().filter(|v| {
            !matches!(
                v,
                Verb::BoardPost { .. }
                    | Verb::BoardRead { .. }
                    | Verb::BoardManage { .. }
                    | Verb::BoardList { .. }
            )
        }) {
            assert_eq!(board(verb, Some(&person)), None, "{}", verb_to_action(verb));
            let client = build_authz_request(
                verb,
                1000,
                None,
                maknae_security::Lane::Local,
                None,
                None,
                &Stamp::Client,
            );
            assert_eq!(
                client.resource.0.get(RESOURCE_BOARD),
                None,
                "{}",
                verb_to_action(verb)
            );
        }
    }

    #[test]
    fn the_listing_is_stamped_with_the_callers_own_board_on_the_client_channel_only() {
        use maknae_security::{AttrValue, RESOURCE_BOARD};
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let person = TaskStamp {
            id: maknae_proto::TaskId([0x69; 16]),
            tasker: "uid:1000".into(),
            root: "users/1000".into(),
            start: 0,
            run: 1,
        };
        let listing = Verb::BoardList {
            before: Some(9),
            new: true,
        };
        let request = |uid: u32, stamp: &Stamp<'_>| {
            build_authz_request(
                &listing,
                uid,
                None,
                maknae_security::Lane::Local,
                None,
                None,
                stamp,
            )
        };
        for uid in [1000, 1002] {
            let client = request(uid, &Stamp::Client);
            assert_eq!(
                client.resource.0.get(RESOURCE_BOARD),
                Some(&AttrValue::Str(format!("users/{uid}")))
            );
            assert_eq!(client.action.0, "board.read");
            assert_eq!(
                client.context.0.str(maknae_security::CONTEXT_BOARD_OP),
                None
            );
            assert_eq!(client.context.0.str(maknae_security::CONTEXT_TASK_OP), None);
        }
        for task in [Some(&person), None] {
            let agent = request(1000, &Stamp::Agent { agent: &hobi, task });
            assert_eq!(agent.resource.0.get(RESOURCE_BOARD), None);
            assert_eq!(agent.action.0, "board.read");
            assert_eq!(agent.context.0.str(maknae_security::CONTEXT_BOARD_OP), None);
        }
    }

    #[test]
    fn only_board_manage_carries_its_board_op_on_every_channel() {
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let mut ops = Vec::new();
        for v in all_verbs() {
            for stamp in [
                Stamp::Client,
                Stamp::Agent {
                    agent: &hobi,
                    task: None,
                },
            ] {
                let req = build_authz_request(
                    &v,
                    1000,
                    None,
                    maknae_security::Lane::Local,
                    None,
                    None,
                    &stamp,
                );
                let stamped = req.context.0.str(maknae_security::CONTEXT_BOARD_OP);
                assert_eq!(stamped, board_op(&v), "{v:?}");
                assert_eq!(
                    stamped.is_some(),
                    matches!(v, Verb::BoardManage { .. }),
                    "{v:?}"
                );
                assert!(
                    !(req
                        .context
                        .0
                        .str(maknae_security::CONTEXT_TASK_OP)
                        .is_some()
                        && stamped.is_some())
                );
                if let (Some(op), Stamp::Client) = (stamped, &stamp) {
                    ops.push(op.to_owned());
                }
            }
        }
        assert_eq!(ops, ["settings", "settings", "clear", "seen"]);
        assert_eq!(maknae_security::CONTEXT_BOARD_OP, "board_op");
    }

    #[test]
    fn build_tool_request_stamps_argv_as_ordered_list_and_kernel_subject() {
        use maknae_config::ToolCall;
        use maknae_security::{AttrValue, Attributes};
        let s = |v: &str| AttrValue::Str(v.into());
        let call = ToolCall {
            entry: "sentinel-674-entry".into(),
            program: "sentinel-674-prog".into(),
            argv: vec!["test".into(), "a b".into(), String::new()],
            bound: Vec::new(),
            shape: None,
        };
        let hobi = maknae_config::AgentId::parse("hobi").unwrap();
        let task = TaskStamp {
            id: maknae_proto::TaskId([0x74; 16]),
            tasker: "uid:1002".into(),
            root: "users/1000".into(),
            start: 0,
            run: 1,
        };
        let facts = crate::conversation::facts::ConversationFacts {
            state: crate::conversation::facts::FactState::Active,
            owner_uid: Some(1000),
            extends: None,
        };
        let stamps = [
            (Stamp::Client, &[("channel", "client")][..]),
            (
                Stamp::Agent {
                    agent: &hobi,
                    task: None,
                },
                &[("channel", "agent"), ("agent", "hobi")][..],
            ),
            (
                Stamp::Agent {
                    agent: &hobi,
                    task: Some(&task),
                },
                &[
                    ("channel", "agent"),
                    ("agent", "hobi"),
                    ("task", "74747474747474747474747474747474"),
                    ("tasker", "uid:1002"),
                    ("root_tasker", "users/1000"),
                ][..],
            ),
        ];
        for (stamp, stamped) in &stamps {
            let got = build_tool_request(
                stamp,
                2001,
                Some(std::path::Path::new("/home/hobi-svc")),
                maknae_security::Lane::Local,
                Some(&facts),
                &call,
                None,
            );
            let mut subject = Attributes::new();
            subject.insert("uid", AttrValue::Int(2001));
            subject.insert("home", s("/home/hobi-svc"));
            for &(k, v) in *stamped {
                subject.insert(k, s(v));
            }
            assert_eq!(got.subject.0, subject, "{stamped:?}");
            let mut context = Attributes::new();
            context.insert("dac_lane", s("local"));
            assert_eq!(got.context.0, context);
            assert_eq!(got.action.0, "tool.invoke");
            let mut resource = Attributes::new();
            resource.insert("conversation_state", s("active"));
            resource.insert("conversation_owner", AttrValue::Int(1000));
            resource.insert("tool.entry", s("sentinel-674-entry"));
            resource.insert("tool.program", s("sentinel-674-prog"));
            resource.insert(
                "tool.argv",
                AttrValue::List(vec!["test".into(), "a b".into(), String::new()]),
            );
            resource.insert("binding.kinds", AttrValue::Set(Default::default()));
            resource.insert("tool.mode", s("positional"));
            assert_eq!(got.resource.0, resource);
        }
        let shaped = ToolCall {
            shape: Some("pr.view".into()),
            ..call.clone()
        };
        let got = build_tool_request(
            &Stamp::Client,
            2001,
            None,
            maknae_security::Lane::Local,
            None,
            &shaped,
            None,
        );
        assert_eq!(got.resource.0.str("tool.mode"), Some("shape"));
        assert_eq!(got.resource.0.str("tool.shape"), Some("pr.view"));
        let open = crate::test_fixtures::build_tool_request_in_mode(
            maknae_security::TOOL_MODE_OPEN,
            &Stamp::Client,
            2001,
            None,
            maknae_security::Lane::Local,
            None,
            &call,
            None,
        );
        assert_eq!(open.resource.0.str("tool.mode"), Some("open"));
        assert_eq!(open.resource.0.get("tool.shape"), None);
    }

    fn git(
        server: &str,
        base: &str,
        head: Option<&str>,
        change: Option<u64>,
    ) -> maknae_proto::Binding {
        maknae_proto::Binding::Git(maknae_proto::GitBinding {
            server: server.into(),
            base: base.into(),
            head: head.map(Into::into),
            change,
        })
    }

    #[test]
    fn a_cited_tasks_bindings_become_kinds_and_bound_lists() {
        use maknae_security::{AttrValue, Attributes};
        let list = |v: &[&str]| AttrValue::List(v.iter().map(|s| (*s).to_owned()).collect());
        let cited = crate::test_fixtures::cited_task(vec![
            git(
                "sentinel-168a-one.example",
                "sentinel-168a/alpha",
                Some("sentinel-168a-head"),
                Some(7),
            ),
            git(
                "sentinel-168a-two.example:8443",
                "sentinel-168a/beta",
                None,
                None,
            ),
        ]);
        let mut got = Attributes::new();
        stamp_work_bindings(&mut got, &cited.bound());
        let mut want = Attributes::new();
        want.insert("binding.kinds", AttrValue::Set(["git".to_owned()].into()));
        want.insert(
            "bound.git.server",
            list(&[
                "sentinel-168a-one.example",
                "sentinel-168a-two.example:8443",
            ]),
        );
        want.insert(
            "bound.git.base",
            list(&["sentinel-168a/alpha", "sentinel-168a/beta"]),
        );
        want.insert("bound.git.head", list(&["sentinel-168a-head", ""]));
        want.insert("bound.git.change", list(&["7", ""]));
        assert_eq!(got, want);
    }

    #[test]
    fn no_task_or_no_binding_stamps_the_empty_set_and_no_lists() {
        use maknae_security::{AttrValue, Attributes};
        let mut empty = Attributes::new();
        empty.insert("binding.kinds", AttrValue::Set(Default::default()));
        let unbound = crate::test_fixtures::cited_task(Vec::new());
        let mut got = Attributes::new();
        got.insert("binding.kinds", AttrValue::Set(["git".to_owned()].into()));
        stamp_work_bindings(&mut got, &unbound.bound());
        assert_eq!(got, empty);

        let call = maknae_config::ToolCall {
            entry: "sentinel-168a-entry".into(),
            program: "gh".into(),
            argv: vec!["pr".into()],
            bound: Vec::new(),
            shape: None,
        };
        let mut want = Attributes::new();
        want.insert("tool.entry", AttrValue::Str("sentinel-168a-entry".into()));
        want.insert("tool.program", AttrValue::Str("gh".into()));
        want.insert("tool.argv", AttrValue::List(vec!["pr".into()]));
        want.insert("binding.kinds", AttrValue::Set(Default::default()));
        want.insert("tool.mode", AttrValue::Str("positional".into()));
        for cited in [None, Some(&unbound)] {
            let got = build_tool_request(
                &Stamp::Client,
                2001,
                None,
                maknae_security::Lane::Local,
                None,
                &call,
                cited,
            );
            assert_eq!(got.resource.0, want, "{cited:?}");
        }
    }

    #[test]
    fn exactly_the_six_file_actions_are_filesystem_verbs() {
        let file_actions = [
            "fs.read",
            "fs.write",
            "fs.delete",
            "fs.mkdir",
            "fs.stat",
            "fs.list",
        ];
        let verbs = all_verbs();
        assert_eq!(
            verbs.iter().filter(|v| is_filesystem_verb(v)).count(),
            file_actions.len()
        );
        for v in verbs {
            assert_eq!(
                is_filesystem_verb(&v),
                file_actions.contains(&verb_to_action(&v)),
                "{v:?}"
            );
        }
    }

    #[test]
    fn only_a_configured_entry_dispatches_as_a_configured_tool_call() {
        let invoke = |entry: &str| Verb::ToolInvoke {
            call: maknae_proto::ToolCall {
                entry: entry.into(),
                program: None,
                shape: maknae_proto::tool::DEFAULT_SHAPE.into(),
                slots: Default::default(),
            },
            conversation: None,
        };
        for tool in maknae_proto::KernelTool::ALL {
            let entry = tool.signature().entry;
            assert_eq!(
                dispatch_verb(&invoke(entry)),
                Dispatch::NoBehaviour,
                "{entry}"
            );
        }
        assert_eq!(
            dispatch_verb(&invoke("sentinel-771-configured")),
            Dispatch::ToolInvokeRequested
        );
    }

    #[test]
    fn ping_dispatches_pong() {
        assert_eq!(dispatch_verb(&Verb::Ping), Dispatch::Pong);
    }

    #[test]
    fn session_prompt_dispatches_to_prompt_requested_and_its_siblings_do_not() {
        assert_eq!(
            dispatch_verb(&Verb::SessionPrompt {
                conversation: "c".into(),
                turns: vec![],
                output_tokens: None,
                choice: None,
            }),
            Dispatch::PromptRequested
        );
        assert_eq!(dispatch_verb(&Verb::SessionCancel), Dispatch::NoBehaviour);
        assert_eq!(dispatch_verb(&Verb::SessionUpdate), Dispatch::NoBehaviour);
    }

    #[test]
    fn the_request_carries_the_admitted_provider_as_the_destination_and_nothing_without_one() {
        use maknae_config::Value;
        let set = maknae_config::providers_from_section(Some(&Value::Seq(vec![Value::Map(vec![
            ("name".into(), Value::Str("openai".into())),
            (
                "endpoint".into(),
                Value::Str("https://api.example.test/v1".into()),
            ),
            ("models".into(), Value::Seq(vec![Value::Str("m".into())])),
        ])])))
        .unwrap();
        let choice = maknae_proto::ProviderChoice {
            provider: "openai".into(),
            model: "m".into(),
            key_subpath: "openai/personal".into(),
            key_field: "api_key".into(),
            sealed_key: maknae_proto::SealedKey::new(vec![
                0x5a;
                maknae_proto::SEALED_KEY_MIN_BYTES
            ])
            .unwrap(),
        };
        let admitted = crate::provider_choice::admit_choice(
            &set,
            Some(&choice),
            crate::provider_choice::KeyOwner::User(Some("alice")),
            "maknae/users",
            None,
        )
        .unwrap();
        let v = Verb::SessionPrompt {
            conversation: "c".into(),
            turns: vec![],
            output_tokens: None,
            choice: Some(choice.clone()),
        };
        let r = build_authz_request(
            &v,
            1002,
            None,
            maknae_security::Lane::Local,
            Some(&admitted),
            None,
            &Stamp::Client,
        );
        assert_eq!(
            r.resource.0.get("destination"),
            Some(&maknae_security::AttrValue::Str("provider:openai".into()))
        );
        assert!(build_authz_request(
            &v,
            1002,
            None,
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        )
        .resource
        .0
        .get("destination")
        .is_none());
        assert!(build_authz_request(
            &Verb::Ping,
            1002,
            None,
            maknae_security::Lane::Local,
            Some(&admitted),
            None,
            &Stamp::Client,
        )
        .resource
        .0
        .get("destination")
        .is_none());
    }

    #[test]
    fn the_admitted_model_is_stamped_beside_the_destination() {
        use maknae_config::Value;
        let set = maknae_config::providers_from_section(Some(&Value::Seq(vec![Value::Map(vec![
            ("name".into(), Value::Str("openrouter".into())),
            (
                "endpoint".into(),
                Value::Str("https://api.example.test/v1".into()),
            ),
            (
                "models".into(),
                Value::Seq(vec![Value::Str("meta/llama-3".into())]),
            ),
        ])])))
        .unwrap();
        let choice = maknae_proto::ProviderChoice {
            provider: "openrouter".into(),
            model: "meta/llama-3".into(),
            key_subpath: "openrouter/personal".into(),
            key_field: "api_key".into(),
            sealed_key: maknae_proto::SealedKey::new(vec![
                0x5a;
                maknae_proto::SEALED_KEY_MIN_BYTES
            ])
            .unwrap(),
        };
        let admitted = crate::provider_choice::admit_choice(
            &set,
            Some(&choice),
            crate::provider_choice::KeyOwner::User(Some("alice")),
            "maknae/users",
            None,
        )
        .unwrap();
        let v = Verb::SessionPrompt {
            conversation: "c".into(),
            turns: vec![],
            output_tokens: None,
            choice: Some(choice.clone()),
        };
        let r = build_authz_request(
            &v,
            1002,
            None,
            maknae_security::Lane::Local,
            Some(&admitted),
            None,
            &Stamp::Client,
        );
        assert_eq!(
            r.resource.0.get("model"),
            Some(&maknae_security::AttrValue::Str(
                "openrouter/meta/llama-3".into()
            ))
        );
        assert!(build_authz_request(
            &v,
            1002,
            None,
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        )
        .resource
        .0
        .get("model")
        .is_none());
        assert!(build_authz_request(
            &Verb::Ping,
            1002,
            None,
            maknae_security::Lane::Local,
            Some(&admitted),
            None,
            &Stamp::Client,
        )
        .resource
        .0
        .get("model")
        .is_none());
    }

    #[test]
    fn whoami_dispatches_requested() {
        assert_eq!(dispatch_verb(&Verb::Whoami), Dispatch::WhoamiRequested);
    }

    /// The three grantable disclosure terms dispatch here; the fourth grantable
    /// term, `session.prompt` (#172), is asserted by
    /// `every_grantable_term_dispatches_and_the_hand_copy_matches`. The
    /// `NoBehaviour` pin that guarded them is RETIRED here, having done its job twice.
    ///
    /// It was written in Phase 1 over all three, so that none could gain a
    /// dispatch without someone answering the disclosure question deliberately.
    /// It went red for `admin.config.show` and was narrowed; it went red again
    /// for these two. There are no grantable terms left for it to cover, so
    /// keeping it would be keeping a test that asserts nothing. What replaces
    /// it is the inverse claim, which is now the one worth holding: each term
    /// dispatches to its OWN arm, not to a shared or class-granular one.
    #[test]
    fn each_grantable_term_dispatches_to_its_own_arm() {
        assert_eq!(dispatch_verb(&Verb::AdminStatus), Dispatch::StatusRequested);
        assert_eq!(
            dispatch_verb(&Verb::AdminConfigShow),
            Dispatch::ConfigShowRequested
        );
        assert_eq!(
            dispatch_verb(&Verb::AdminSubjectList),
            Dispatch::SubjectListRequested
        );
        assert_eq!(
            dispatch_verb(&Verb::AdminBaselineShow),
            Dispatch::BaselineShowRequested
        );
        assert_eq!(
            dispatch_verb(&Verb::AdminBaselineAccept {
                hash: "a".repeat(64)
            }),
            Dispatch::BaselineAcceptRequested
        );
        assert_eq!(
            dispatch_verb(&Verb::AdminContain {
                target: ContainTarget::Uid(1),
                reason: "r".into()
            }),
            Dispatch::ContainRequested
        );
        assert_eq!(
            dispatch_verb(&Verb::AdminRelease {
                target: ContainTarget::Uid(1)
            }),
            Dispatch::ReleaseRequested
        );
        assert_eq!(
            dispatch_verb(&Verb::AdminHeldList {
                filter: None,
                after: None
            }),
            Dispatch::HeldRequested
        );
        assert_eq!(
            dispatch_verb(&Verb::AdminHeldRelease {
                target: maknae_proto::HeldTarget::Agent("hobi".into()),
                after: None
            }),
            Dispatch::HeldRequested
        );
        for kind in [
            maknae_proto::NoticeKind::Stop,
            maknae_proto::NoticeKind::Incident,
        ] {
            assert_eq!(
                dispatch_verb(&Verb::AdminNoticeList { kind, after: None }),
                Dispatch::NoticeListRequested
            );
        }
        assert_eq!(
            dispatch_verb(&Verb::AdminNoticeAcknowledge { id: 1 }),
            Dispatch::NoticeAcknowledgeRequested
        );
        assert_eq!(
            dispatch_verb(&Verb::AdminCertRevoke {
                serial: maknae_proto::Bytes::new(vec![1].into())
            }),
            Dispatch::CertRevokeRequested
        );
        // And EVERY term that is not grantable still has no behaviour --
        // DERIVED, not hand-typed.
        //
        // The previous version listed thirteen literals while its own comment
        // complained that an earlier version listed two of thirteen. Same
        // defect, one scale up: a fourteenth ungrantable `admin.*` verb is
        // forced through `dispatch_verb` (a compile error) and through the
        // `all_verbs()` length pin, but NOT into a hand-typed list -- so the
        // class claim would silently cover 13 of 14. Derived, the invariant
        // maintains itself.
        //
        // (Corrected 2026-09-02, #181: this comment said the grantable-side
        // tripwire "has no replacement" — true when written, false now. The
        // replacement is `every_grantable_term_dispatches_and_the_hand_copy_matches`
        // below, reaching the real constant through `-basic`'s
        // `grantable_actions()` re-export; the hand-typed list here is now
        // ASSERTED equal to the constant rather than trusted — and THIS list
        // is not a copy at all any more: it reads the re-export. Two hand-pins
        // remain, BOTH asserted against the constant: the tripwire test below
        // (cross-crate) and `-basic`'s in-crate pin.)
        let grantable = maknae_authz_basic::grantable_actions();
        let admin_terms = all_verbs()
            .iter()
            .map(verb_to_action)
            .filter(|a| a.starts_with("admin.") && *a != "admin.whoami")
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let grantable_admin = grantable.iter().filter(|a| a.starts_with("admin.")).count();
        let ungrantable: Vec<Verb> = all_verbs()
            .into_iter()
            .filter(|v| {
                let a = verb_to_action(v);
                a.starts_with("admin.") && a != "admin.whoami" && !grantable.contains(&a)
            })
            .collect();
        assert_eq!(
            ungrantable.len(),
            admin_terms - grantable_admin,
            "the ungrantable admin set is derived from the verb list and the constant"
        );
        assert!(
            ungrantable.len() >= 10,
            "the ungrantable admin set should not shrink unnoticed: {}",
            ungrantable.len()
        );
        for v in ungrantable {
            assert_eq!(
                dispatch_verb(&v),
                Dispatch::NoBehaviour,
                "{v:?} is not grantable and must still disclose nothing"
            );
        }
    }

    /// Does every element of `terms` map to a wire verb whose dispatch is a
    /// REAL arm (non-`NoBehaviour`)? Extracted so the discriminator itself is
    /// testable: asserting only over `GRANTABLE_ACTIONS` would go green
    /// vacuously if this helper always returned true.
    fn all_dispatch(terms: &[&str]) -> bool {
        terms.iter().all(|t| {
            let verbs: Vec<Verb> = all_verbs()
                .into_iter()
                .filter(|v| verb_to_action(v) == *t)
                .collect();
            !verbs.is_empty()
                && verbs
                    .iter()
                    .all(|v| dispatch_verb(v) != Dispatch::NoBehaviour)
        })
    }

    #[test]
    fn agent_list_is_a_task_request_decided_as_session_task() {
        let v = Verb::AgentList { after: None };
        assert_eq!(dispatch_verb(&v), Dispatch::TaskRequested);
        assert_eq!(verb_to_action(&v), "session.task");
        assert_eq!(task_op(&v), None);
    }

    #[test]
    fn every_task_verb_but_agent_list_carries_its_op_and_no_other_verb_does() {
        let mut ops = Vec::new();
        for v in all_verbs() {
            let req = build_authz_request(
                &v,
                1000,
                None,
                maknae_security::Lane::Local,
                None,
                None,
                &Stamp::Client,
            );
            let stamped = req.context.0.str(maknae_security::CONTEXT_TASK_OP);
            assert_eq!(stamped, task_op(&v), "{v:?}");
            assert_eq!(
                stamped.is_some(),
                verb_to_action(&v) == "session.task" && !matches!(v, Verb::AgentList { .. }),
                "{v:?}"
            );
            if let Some(op) = stamped {
                ops.push(op.to_owned());
            }
            if verb_to_action(&v) == "session.task" {
                assert_eq!(dispatch_verb(&v), Dispatch::TaskRequested, "{v:?}");
            }
        }
        assert_eq!(
            ops,
            ["submit", "add", "status", "list", "stop", "drop", "collect", "claim", "report"]
        );
    }

    /// The grantable-side tripwire (#181), replacing what the retired
    /// `NoBehaviour` pin provided: a FIFTH term joining `GRANTABLE_ACTIONS`
    /// without a dispatch arm — the "granted-but-unbuilt" state ADR-0010 makes
    /// a contradiction — turns this red, cross-crate, through the re-export.
    /// *(Corrected 2026-09-09: said FOURTH; #172 was the fourth, `session.prompt`.)*
    /// The hand-copied list above is asserted equal to the constant, so it can
    /// no longer drift silently either.
    #[test]
    fn every_grantable_term_dispatches_and_the_hand_copy_matches() {
        let real = maknae_authz_basic::grantable_actions();
        assert_eq!(
            real,
            [
                "admin.status",
                "admin.config.show",
                "admin.subject.list",
                "admin.baseline.show",
                "admin.baseline.accept",
                "admin.contain",
                "admin.release",
                "admin.notice.list",
                "admin.notice.acknowledge",
                "admin.cert.revoke",
                "session.prompt",
                "session.new",
                "session.close",
                "session.list",
                "session.delete",
                "session.task",
                "tool.catalog",
                "tool.invoke",
                "board.post",
                "board.read",
                "board.manage",
                "web.fetch",
                "web.search"
            ],
            "the hand-copied list in the class test above must match the constant"
        );
        assert!(
            all_dispatch(real),
            "every grantable term must dispatch to a real arm"
        );
        // The discriminator discriminates: a known ungrantable term has no
        // real arm, so the helper must say false — otherwise the assert above
        // is vacuous.
        assert!(
            !all_dispatch(&["admin.credential.rotate"]),
            "all_dispatch must return false for an unbuilt term"
        );
    }

    /// `admin.config.show` DOES dispatch now (#162 Phase 2). Its response
    /// carries the already-redacted view; the redaction rule itself is
    /// `maknae_config::Document::disclosable_view` and is tested there.
    #[test]
    fn config_show_dispatches_to_its_own_arm() {
        assert_eq!(
            dispatch_verb(&Verb::AdminConfigShow),
            Dispatch::ConfigShowRequested
        );
    }

    #[test]
    fn may_respond_true_only_when_audit_ok() {
        assert!(may_respond(true));
        assert!(!may_respond(false));
    }

    #[test]
    fn graceful_shutdown_maps_to_success() {
        assert_eq!(
            serve_outcome_to_exit_code(&ServeOutcome::GracefulShutdown),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn supervisor_exited_maps_to_failure() {
        assert_eq!(
            serve_outcome_to_exit_code(&ServeOutcome::SupervisorExited(VaultError::RenewalExpired)),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn supervisor_exited_is_failure_regardless_of_which_vault_error() {
        // ANY supervisor exit is a failure — not just RenewalExpired (e.g. a
        // panicked/cancelled supervisor task surfaces as a different variant, wrapped
        // by run.rs before construction, but the mapping itself must not special-case).
        assert_eq!(
            serve_outcome_to_exit_code(&ServeOutcome::SupervisorExited(VaultError::Renew(
                "supervisor task did not complete cleanly".to_string()
            ))),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn a_committer_that_ended_maps_to_failure_and_survives_the_drain() {
        let ended = || ServeOutcome::CommitterExited("sentinel-881-committer".into());
        assert_eq!(serve_outcome_to_exit_code(&ended()), ExitCode::FAILURE);
        assert!(matches!(
            after_drain(ended(), Drain::Applied),
            ServeOutcome::CommitterExited(r) if r == "sentinel-881-committer"
        ));
    }

    #[test]
    fn after_drain_maps_each_state() {
        assert!(matches!(
            after_drain(ServeOutcome::GracefulShutdown, Drain::Serving),
            ServeOutcome::GracefulShutdown
        ));
        assert!(matches!(
            after_drain(ServeOutcome::GracefulShutdown, Drain::Applied),
            ServeOutcome::ApplyByRestart
        ));
        assert!(matches!(
            after_drain(ServeOutcome::GracefulShutdown, Drain::Begun),
            ServeOutcome::AcceptAbandoned
        ));
        assert!(matches!(
            after_drain(ServeOutcome::GracefulShutdown, Drain::Failed),
            ServeOutcome::AcceptAbandoned
        ));
        assert!(matches!(
            after_drain(
                ServeOutcome::SupervisorExited(VaultError::RenewalExpired),
                Drain::Applied
            ),
            ServeOutcome::SupervisorExited(_)
        ));
        assert!(matches!(
            after_drain(ServeOutcome::AcceptAbandoned, Drain::Applied),
            ServeOutcome::AcceptAbandoned
        ));
    }

    #[test]
    fn admission_stops_at_begun_and_stopping_waits_for_the_outcome() {
        assert!(admits(Drain::Serving));
        for d in [Drain::Begun, Drain::Applied, Drain::Failed] {
            assert!(!admits(d), "{d:?}");
        }
        assert!(!may_stop(Drain::Serving));
        assert!(!may_stop(Drain::Begun));
        assert!(may_stop(Drain::Applied));
        assert!(may_stop(Drain::Failed));
    }

    #[test]
    fn apply_by_restart_exits_six_and_an_abandoned_accept_fails() {
        assert_eq!(
            serve_outcome_to_exit_code(&ServeOutcome::ApplyByRestart),
            ExitCode::from(6)
        );
        assert_eq!(
            serve_outcome_to_exit_code(&ServeOutcome::AcceptAbandoned),
            ExitCode::FAILURE
        );
        assert_eq!(
            serve_outcome_to_exit_code(&ServeOutcome::ChannelMismatch),
            ExitCode::FAILURE
        );
        assert_eq!(APPLY_BY_RESTART_EXIT_CODE, 6);
    }

    #[test]
    fn graceful_shutdown_and_supervisor_exited_map_to_different_codes() {
        // A mutant collapsing the two arms to the same ExitCode must fail this.
        assert_ne!(
            serve_outcome_to_exit_code(&ServeOutcome::GracefulShutdown),
            serve_outcome_to_exit_code(&ServeOutcome::SupervisorExited(VaultError::RenewalExpired))
        );
    }

    #[test]
    fn whoami_view_carries_exact_peer_facts() {
        match build_whoami(Some("spiffe://d/plane/cli"), 501) {
            Payload::Whoami(w) => {
                assert_eq!(w.peer_uid, 501);
                assert_eq!(
                    w.peer_plane_uri_san.as_deref(),
                    Some("spiffe://d/plane/cli")
                );
            }
            other => panic!("expected Payload::Whoami, got {other:?}"),
        }
    }

    #[test]
    fn peer_san_is_the_san_or_none() {
        assert_eq!(
            peer_san(&ChannelPeer::Certified {
                san: "spiffe://d/plane/cli".to_string(),
                serial: vec![],
            }),
            Some("spiffe://d/plane/cli")
        );
        assert_eq!(peer_san(&ChannelPeer::Certless), None);
    }

    #[test]
    fn peer_san_names_an_agent_peer() {
        let peer = ChannelPeer::Agent {
            san: "spiffe://d/plane/agent/hobi".to_string(),
            agent: maknae_vault::agent_enroll::AgentId::parse("hobi").unwrap(),
            not_after: std::time::UNIX_EPOCH,
            serial: vec![],
        };
        assert_eq!(peer_san(&peer), Some("spiffe://d/plane/agent/hobi"));
    }

    #[test]
    fn build_whoami_is_not_pong() {
        // A mutant returning Payload::Pong must fail.
        assert_ne!(build_whoami(Some("spiffe://d/plane/cli"), 1), Payload::Pong);
    }
    // ---- verb_to_action (T1: arm-swap killers via pairwise ne) ----

    #[test]
    fn verb_action_names_are_the_taxonomy() {
        assert_eq!(verb_to_action(&Verb::Ping), "liveness.ping");
        assert_eq!(verb_to_action(&Verb::Whoami), "admin.whoami");
        assert_eq!(
            verb_to_action(&Verb::Read {
                path: "/x".into(),
                conversation: None,
                page: None,
            }),
            "fs.read"
        );
    }

    #[test]
    fn verb_action_names_are_pairwise_distinct() {
        let p = verb_to_action(&Verb::Ping);
        let w = verb_to_action(&Verb::Whoami);
        let r = verb_to_action(&Verb::Read {
            path: "/x".into(),
            conversation: None,
            page: None,
        });
        assert_ne!(p, w);
        assert_ne!(p, r);
        assert_ne!(w, r);
    }

    #[test]
    fn a_read_dispatches_to_the_attempt_lane() {
        assert_eq!(
            dispatch_verb(&Verb::Read {
                path: "/home/op/a".into(),
                conversation: None,
                page: None,
            }),
            Dispatch::MutationRequested
        );
        assert_ne!(
            dispatch_verb(&Verb::Read {
                path: "/x".into(),
                conversation: None,
                page: None,
            }),
            Dispatch::Pong
        );
        assert_ne!(
            dispatch_verb(&Verb::Read {
                path: "/x".into(),
                conversation: None,
                page: None,
            }),
            Dispatch::WhoamiRequested
        );
    }

    #[test]
    fn filesystem_mutations_require_the_dedicated_intent_path() {
        for verb in all_verbs()
            .into_iter()
            .filter(|v| matches!(verb_to_action(v), "fs.write" | "fs.delete" | "fs.mkdir"))
        {
            assert_eq!(dispatch_verb(&verb), Dispatch::MutationRequested);
        }
        assert_ne!(dispatch_verb(&Verb::FsMove), Dispatch::MutationRequested);
    }

    // ---- AUTHZ_DECIDE_TIMEOUT value pin (the binding site is T3) ----

    #[test]
    fn decide_timeout_is_five_seconds_and_nonzero() {
        assert_eq!(AUTHZ_DECIDE_TIMEOUT, Duration::from_secs(5));
        assert!(!AUTHZ_DECIDE_TIMEOUT.is_zero());
    }

    // ---- build_authz_request ----

    fn cid() -> maknae_proto::ConversationId {
        maknae_proto::ConversationId::parse(&"5".repeat(32)).unwrap()
    }

    #[test]
    fn dispatch_maps_each_session_verb() {
        assert_eq!(
            dispatch_verb(&Verb::SessionNew {
                cwd: "/home/sentinel-170".into(),
                sensitive: vec![],
                bindings: Vec::new(),
                forges: Vec::new(),
            }),
            Dispatch::ConversationNewRequested
        );
        assert_eq!(
            dispatch_verb(&Verb::SessionClose {
                conversation: cid()
            }),
            Dispatch::ConversationCloseRequested
        );
        assert_eq!(
            dispatch_verb(&Verb::SessionList { cursor: None }),
            Dispatch::ConversationListRequested
        );
        assert_eq!(
            dispatch_verb(&Verb::SessionDelete {
                conversation: cid()
            }),
            Dispatch::ConversationDeleteRequested
        );
        assert!(!is_filesystem_verb(&Verb::SessionNew {
            cwd: "/home/sentinel-170".into(),
            sensitive: vec![],
            bindings: Vec::new(),
            forges: Vec::new(),
        }));
    }

    fn conv_attrs(r: &maknae_security::Request) -> [Option<&maknae_security::AttrValue>; 3] {
        [
            r.resource
                .0
                .get(maknae_authz_basic::RESOURCE_CONVERSATION_STATE_KEY),
            r.resource
                .0
                .get(maknae_authz_basic::RESOURCE_CONVERSATION_OWNER_KEY),
            r.resource
                .0
                .get(maknae_authz_basic::RESOURCE_CONVERSATION_EXTENDS_KEY),
        ]
    }

    #[test]
    fn build_authz_request_writes_conversation_attributes() {
        use crate::conversation::chain::Extends;
        use crate::conversation::facts::{ConversationFacts, FactState};
        use maknae_security::AttrValue;
        let verb = Verb::SessionPrompt {
            conversation: cid().as_str().into(),
            turns: vec![],
            output_tokens: None,
            choice: None,
        };
        let s = |v: &str| Some(AttrValue::Str(v.into()));
        for (state, extends, want_state, want_extends) in [
            (
                FactState::Active,
                Some(Extends::Advance { new: 1 }),
                "active",
                s("advance"),
            ),
            (
                FactState::Active,
                Some(Extends::Retry),
                "active",
                s("retry"),
            ),
            (
                FactState::Active,
                Some(Extends::Rewrite),
                "active",
                s("rewrite"),
            ),
            (FactState::Unknown, None, "unknown", None),
            (FactState::Error, None, "error", None),
        ] {
            let facts = ConversationFacts {
                state,
                owner_uid: Some(4242),
                extends,
            };
            let r = build_authz_request(
                &verb,
                1170,
                None,
                maknae_security::Lane::Local,
                None,
                Some(&facts),
                &Stamp::Client,
            );
            assert_eq!(
                conv_attrs(&r),
                [
                    s(want_state).as_ref(),
                    Some(&AttrValue::Int(4242)),
                    want_extends.as_ref()
                ],
                "{state:?} {extends:?}"
            );
        }
        let ownerless = ConversationFacts {
            state: FactState::Error,
            owner_uid: None,
            extends: None,
        };
        let r = build_authz_request(
            &verb,
            1170,
            None,
            maknae_security::Lane::Local,
            None,
            Some(&ownerless),
            &Stamp::Client,
        );
        assert_eq!(conv_attrs(&r), [s("error").as_ref(), None, None]);
    }

    #[test]
    fn no_conversation_means_no_attributes() {
        let verb = Verb::SessionDelete {
            conversation: cid(),
        };
        let r = build_authz_request(
            &verb,
            1170,
            None,
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        assert_eq!(conv_attrs(&r), [None, None, None]);
        assert!(r.resource.0.get("path").is_none());
    }

    #[test]
    fn session_new_carries_no_resource_path() {
        let new = Verb::SessionNew {
            cwd: "/home/sentinel-170/as-sent".into(),
            sensitive: vec![],
            bindings: Vec::new(),
            forges: Vec::new(),
        };
        let r = build_authz_request(
            &new,
            1170,
            None,
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        assert!(r.resource.0.get("path").is_none());
    }

    #[test]
    fn the_home_is_stamped_on_the_subject_only_when_the_kernel_has_one() {
        let home = std::path::Path::new("/home/b");
        let with = build_authz_request(
            &Verb::Ping,
            501,
            Some(home),
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        assert_eq!(
            with.subject.0.str(maknae_security::SUBJECT_HOME),
            Some("/home/b")
        );
        let without = build_authz_request(
            &Verb::Ping,
            501,
            None,
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        assert_eq!(without.subject.0.get(maknae_security::SUBJECT_HOME), None);
    }

    #[test]
    fn a_non_utf8_home_is_not_stamped() {
        use std::os::unix::ffi::OsStrExt;
        let home = std::path::Path::new(std::ffi::OsStr::from_bytes(&[0x2f, 0xff]));
        let req = build_authz_request(
            &Verb::Ping,
            501,
            Some(home),
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        assert_eq!(req.subject.0.get(maknae_security::SUBJECT_HOME), None);
    }

    #[test]
    fn request_carries_uid_lossless_at_both_extremes() {
        let r = build_authz_request(
            &Verb::Ping,
            0,
            None,
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        assert_eq!(
            r.subject.0.get("uid"),
            Some(&maknae_security::AttrValue::Int(0))
        );
        let r = build_authz_request(
            &Verb::Whoami,
            u32::MAX,
            None,
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        assert_eq!(
            r.subject.0.get("uid"),
            Some(&maknae_security::AttrValue::Int(i64::from(u32::MAX)))
        );
    }

    #[test]
    fn request_action_matches_taxonomy_and_resource_is_empty_for_non_read() {
        let r = build_authz_request(
            &Verb::Whoami,
            501,
            None,
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        assert_eq!(r.action.0, "admin.whoami");
        assert!(r.resource.0.is_empty());
        // Context is no longer empty: every request carries its lane (ADR-0009 D8).
        assert_eq!(
            r.context.0.get(maknae_security::CONTEXT_DAC_LANE),
            Some(&maknae_security::AttrValue::Str("local".into()))
        );
    }

    #[test]
    fn read_request_carries_the_path_resource() {
        let r = build_authz_request(
            &Verb::Read {
                path: "/home/op/n".into(),
                conversation: None,
                page: None,
            },
            501,
            None,
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        assert_eq!(r.action.0, "fs.read");
        assert_eq!(
            r.resource.0.get("path"),
            Some(&maknae_security::AttrValue::Str("/home/op/n".into()))
        );
    }

    /// ADR-0009 decision 8's load-bearing control, and the ADR calls it the single
    /// most important one in the design: **the lane comes from the ACCEPTING LISTENER
    /// and from nothing else.**
    ///
    /// A filesystem attempt is decided only on `local`: a remote peer has no uid on
    /// this host to perform it. So the lane must never follow anything the client
    /// controls, and the client controls the verb.
    #[test]
    fn the_lane_comes_from_the_listener_and_client_content_cannot_change_it() {
        use maknae_security::{AttrValue, Lane, CONTEXT_DAC_LANE};

        // The same verb on both lanes: the stamp follows the ARGUMENT, so it cannot
        // be a function of anything the client sent.
        let local = build_authz_request(
            &Verb::Whoami,
            501,
            None,
            Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        let remote = build_authz_request(
            &Verb::Whoami,
            501,
            None,
            Lane::Remote,
            None,
            None,
            &Stamp::Client,
        );
        assert_eq!(
            local.context.0.get(CONTEXT_DAC_LANE),
            Some(&AttrValue::Str("local".into()))
        );
        assert_eq!(
            remote.context.0.get(CONTEXT_DAC_LANE),
            Some(&AttrValue::Str("remote".into()))
        );

        // A client putting "remote" in the one field it controls gets nowhere.
        let smuggled = build_authz_request(
            &Verb::Read {
                path: "/home/op/remote".into(),
                conversation: None,
                page: None,
            },
            501,
            None,
            Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        assert_eq!(
            smuggled.context.0.get(CONTEXT_DAC_LANE),
            Some(&AttrValue::Str("local".into())),
            "client-supplied content must never influence the lane"
        );
    }

    // ---- discharge_plan ----

    fn audit_ob() -> maknae_security::Obligation {
        maknae_security::Obligation {
            id: "audit".into(),
            params: maknae_security::Attributes::new(),
        }
    }

    #[test]
    fn exactly_audit_discharges() {
        assert!(discharge_plan(&[audit_ob()]).is_ok());
        assert!(
            discharge_plan(&[]).is_ok(),
            "no obligations is fine — audit is unconditional"
        );
    }

    #[test]
    fn unknown_obligation_is_unhonorable_regardless_of_order() {
        let exfil = maknae_security::Obligation {
            id: "exfil".into(),
            params: maknae_security::Attributes::new(),
        };
        assert_eq!(
            discharge_plan(std::slice::from_ref(&exfil)),
            Err(UnhonorableObligation("exfil".into()))
        );
        assert_eq!(
            discharge_plan(&[audit_ob(), exfil.clone()]),
            Err(UnhonorableObligation("exfil".into()))
        );
        assert_eq!(
            discharge_plan(&[exfil, audit_ob()]),
            Err(UnhonorableObligation("exfil".into()))
        );
    }

    #[test]
    fn audit_with_params_is_unhonorable() {
        let mut params = maknae_security::Attributes::new();
        params.insert("scope", maknae_security::AttrValue::Str("x".into()));
        let ob = maknae_security::Obligation {
            id: "audit".into(),
            params,
        };
        assert_eq!(
            discharge_plan(&[ob]),
            Err(UnhonorableObligation("audit".into()))
        );
    }

    fn ob_with(id: &str, key: &str) -> maknae_security::Obligation {
        let mut params = maknae_security::Attributes::new();
        params.insert(key, maknae_security::AttrValue::List(vec!["x".into()]));
        maknae_security::Obligation {
            id: id.into(),
            params,
        }
    }

    #[test]
    fn discharge_plan_refuses_tool_launch() {
        assert_eq!(
            discharge_plan(&[audit_ob(), ob_with("tool.launch", "argv")]),
            Err(UnhonorableObligation("tool.launch".into()))
        );
    }

    #[test]
    fn tool_call_discharge_forwards_launch_and_mask() {
        let launch = ob_with("tool.launch", "argv");
        let mask = ob_with("workspace.mask", "patterns");
        let discharged =
            discharge_for_tool_call(&[audit_ob(), launch.clone(), mask.clone()]).unwrap();
        assert_eq!(discharged.forward, [launch.clone(), mask.clone()]);
        let discharged = discharge_for_tool_call(&[mask.clone(), launch.clone()]).unwrap();
        assert_eq!(discharged.forward, [mask, launch]);
        assert_eq!(discharge_for_tool_call(&[audit_ob()]).unwrap().forward, []);
        assert_eq!(discharge_for_tool_call(&[]).unwrap().forward, []);
        assert_eq!(
            Forwarded::ALL.map(Forwarded::as_str),
            ["tool.launch", "workspace.mask"]
        );
    }

    #[test]
    fn tool_call_discharge_reports_whether_audit_was_honoured() {
        let launch = ob_with("tool.launch", "argv");
        assert!(
            discharge_for_tool_call(&[audit_ob(), launch.clone()])
                .unwrap()
                .audited
        );
        assert!(
            discharge_for_tool_call(&[launch.clone(), audit_ob()])
                .unwrap()
                .audited
        );
        assert!(!discharge_for_tool_call(&[launch]).unwrap().audited);
        assert!(!discharge_for_tool_call(&[]).unwrap().audited);
    }

    #[test]
    fn tool_call_discharge_refuses_a_second_launch_or_mask() {
        let launch = ob_with("tool.launch", "argv");
        let other = ob_with("tool.launch", "files.path");
        let mask = ob_with("workspace.mask", "patterns");
        let other_mask = ob_with("workspace.mask", "other");
        for second in [other, launch.clone()] {
            assert_eq!(
                discharge_for_tool_call(&[launch.clone(), mask.clone(), second]).map(|d| d.forward),
                Err(UnhonorableObligation("tool.launch".into()))
            );
        }
        for second in [other_mask, mask.clone()] {
            assert_eq!(
                discharge_for_tool_call(&[mask.clone(), launch.clone(), second]).map(|d| d.forward),
                Err(UnhonorableObligation("workspace.mask".into()))
            );
        }
    }

    #[test]
    fn tool_call_discharge_refuses_unknown_ids() {
        let launch = ob_with("tool.launch", "argv");
        for refused in [
            ob_with("exfil", "x"),
            ob_with("audit", "scope"),
            ob_with("tool.launch.extra", "argv"),
        ] {
            let id = refused.id.clone();
            assert_eq!(
                discharge_for_tool_call(&[launch.clone(), refused.clone()]).map(|d| d.forward),
                Err(UnhonorableObligation(id.clone()))
            );
            assert_eq!(
                discharge_for_tool_call(&[refused, audit_ob()]).map(|d| d.forward),
                Err(UnhonorableObligation(id))
            );
        }
    }

    // ---- lexical_pregate (vector table cross-referenced with
    //      maknae-authz-basic decide.rs::canonical_violation's tests) ----

    #[test]
    fn pregate_accepts_canonical_absolute_paths() {
        assert!(lexical_pregate("/home/op/notes.txt").is_ok());
        assert!(
            lexical_pregate("/").is_ok(),
            "bare / is vacuous — matches no glob"
        );
        assert!(lexical_pregate("/a").is_ok());
    }

    #[test]
    fn pregate_refuses_every_non_canonical_form() {
        assert!(lexical_pregate("relative/x").is_err());
        assert!(lexical_pregate("").is_err());
        assert!(lexical_pregate("/a/../b").is_err());
        assert!(lexical_pregate("/a/./b").is_err());
        assert!(lexical_pregate("/a//b").is_err());
        assert!(lexical_pregate("/a/").is_err());
        assert!(
            lexical_pregate("~/x").is_err(),
            "~ is client-side only, never wire"
        );
    }
    #[test]
    fn the_read_grant_bound_and_envelope_margin_by_value() {
        assert_eq!((READ_PAGE_MAX_BYTES, FRAME_ENVELOPE_MARGIN), (65_536, 512));
    }

    #[test]
    fn delegated_plan_names_the_target_proofs() {
        let req = delegated_plan();
        assert!(
            req.target.nlink_exactly_one,
            "path matching is sound only for a single-named object (ADR-0034)"
        );
        assert!(req.target.regular_file, "no fifo/device");
        assert_eq!(req.target.max_bytes, None);
        // NOT a gap: the OS answers at the subject's re-open, and recomputing the
        // mode algebra here is what the operator forbade (ADR-0009 D1).
        assert_eq!(req.target.owner, None);
        assert_eq!(req.target.mode_mask, None);
    }

    /// Every term in the vocabulary, for the exhaustiveness properties below.
    /// The wildcard-free matches in `verb_to_action`/`dispatch_verb` are the
    /// real completeness control — the compiler refuses a variant with no arm.
    /// This list is what lets the properties be *asserted* rather than assumed.
    fn all_verbs() -> Vec<Verb> {
        vec![
            Verb::Ping,
            Verb::Whoami,
            Verb::AdminStatus,
            Verb::AdminConfigShow,
            Verb::AdminAuditTail,
            Verb::AdminPolicyReload,
            Verb::AdminSubjectList,
            Verb::AdminBaselineShow,
            Verb::AdminBaselineAccept {
                hash: "0".repeat(64),
            },
            Verb::AdminSubjectBind,
            Verb::AdminSubjectUnbind,
            Verb::AdminContain {
                target: maknae_proto::ContainTarget::Uid(1),
                reason: "r".into(),
            },
            Verb::AdminRelease {
                target: maknae_proto::ContainTarget::Uid(1),
            },
            Verb::AdminHeldList {
                filter: None,
                after: None,
            },
            Verb::AdminHeldRelease {
                target: maknae_proto::HeldTarget::Task(task_ref()),
                after: None,
            },
            Verb::AdminNoticeList {
                kind: maknae_proto::NoticeKind::Stop,
                after: None,
            },
            Verb::AdminNoticeAcknowledge { id: 1 },
            Verb::AdminCertRevoke {
                serial: maknae_proto::Bytes::new(vec![1].into()),
            },
            Verb::AdminCredentialRotate,
            Verb::AdminProviderList,
            Verb::AdminProviderSet,
            Verb::AdminProviderDisable,
            Verb::AdminSessionList,
            Verb::AdminSessionTerminate,
            Verb::SessionNew {
                cwd: "/w".into(),
                sensitive: vec![],
                bindings: Vec::new(),
                forges: Vec::new(),
            },
            Verb::SessionResume,
            Verb::SessionClose {
                conversation: maknae_proto::ConversationId::parse(
                    "0123456789abcdef0123456789abcdef",
                )
                .unwrap(),
            },
            Verb::SessionDelete {
                conversation: maknae_proto::ConversationId::parse(
                    "0123456789abcdef0123456789abcdef",
                )
                .unwrap(),
            },
            Verb::SessionList { cursor: None },
            Verb::SessionFork,
            Verb::SessionPrompt {
                conversation: "c".into(),
                turns: vec![],
                output_tokens: None,
                choice: None,
            },
            Verb::SessionCancel,
            Verb::SessionSetconfigoption,
            Verb::SessionSetmode,
            Verb::SessionLoad,
            Verb::SessionUpdate,
            Verb::SessionRequestpermission,
            Verb::SessionElicitCreate,
            Verb::SessionElicitComplete,
            Verb::SessionCompact,
            Verb::Read {
                path: String::new(),
                conversation: None,
                page: None,
            },
            Verb::FsWrite {
                path: "/x".into(),
                content_length: 0,
                mode: maknae_proto::WriteMode::Existing,
                conversation: None,
            },
            Verb::FsDelete {
                path: "/x".into(),
                recursive: false,
                conversation: None,
            },
            Verb::FsMove,
            Verb::FsList {
                path: "/x".into(),
                after: None,
                conversation: None,
            },
            Verb::FsStat {
                path: "/x".into(),
                conversation: None,
            },
            Verb::FsMkdir {
                path: "/x".into(),
                parents: false,
                components: vec!["x".into()],
                conversation: None,
            },
            Verb::FsLink,
            Verb::FsChmod,
            Verb::FsChown,
            Verb::TerminalCreate,
            Verb::TerminalOutput,
            Verb::TerminalWaitforexit,
            Verb::TerminalKill,
            Verb::TerminalRelease,
            Verb::TerminalInput,
            Verb::McpConnect,
            Verb::McpDisconnect,
            Verb::McpMessage,
            Verb::McpToolCall,
            Verb::McpResourceRead,
            Verb::McpPromptGet,
            Verb::McpSamplingCreate,
            Verb::TaskSubmit {
                task: maknae_proto::TaskSubmission {
                    schema: maknae_proto::TASK_SCHEMA.into(),
                    version: maknae_proto::TASK_VERSION,
                    agent: "hobi".into(),
                    ask: maknae_proto::Ask::Prompt {
                        prompt: maknae_proto::SecretText::from(maknae_io::Zeroizing::new(
                            "p".into(),
                        )),
                    },
                    labels: maknae_proto::Labels {},
                    bindings: vec![],
                },
                forge_tokens: maknae_proto::ForgeTokens::default(),
            },
            Verb::TaskAdd {
                task: task_ref(),
                text: maknae_proto::SecretText::from(maknae_io::Zeroizing::new("p".into())),
                bindings: vec![],
                forge_tokens: maknae_proto::ForgeTokens::default(),
            },
            Verb::TaskStatus { task: task_ref() },
            Verb::TaskList {
                agent: "hobi".into(),
                after: None,
            },
            Verb::TaskStop { task: task_ref() },
            Verb::TaskDrop { task: task_ref() },
            Verb::TaskCollect {
                agent: "hobi".into(),
                after: None,
                task: None,
            },
            Verb::TaskClaim {
                seen_follow_ups: None,
            },
            Verb::TaskReport {
                text: maknae_proto::SecretText::from(maknae_io::Zeroizing::new("r".into())),
                seen_follow_ups: None,
            },
            Verb::AgentList { after: None },
            Verb::ToolCatalog {},
            Verb::BoardPost {
                post: maknae_proto::PostDraft {
                    kind: maknae_proto::PostKind::Note,
                    to: maknae_proto::Addressee::Board,
                    in_reply_to: None,
                    body: maknae_proto::SecretText::from(maknae_io::Zeroizing::new("b".into())),
                    attachments: vec![],
                },
            },
            Verb::BoardRead { seen_through: None },
            Verb::BoardManage {
                op: maknae_proto::BoardOp::Settings { set: None },
            },
            Verb::BoardManage {
                op: maknae_proto::BoardOp::Settings {
                    set: Some(maknae_proto::BoardSettings::default()),
                },
            },
            Verb::BoardManage {
                op: maknae_proto::BoardOp::Clear,
            },
            Verb::BoardManage {
                op: maknae_proto::BoardOp::Seen { through: 7 },
            },
            Verb::BoardList {
                before: None,
                new: false,
            },
            Verb::ToolInvoke {
                call: maknae_proto::ToolCall {
                    entry: "sentinel-770-configured".into(),
                    program: None,
                    shape: maknae_proto::tool::DEFAULT_SHAPE.into(),
                    slots: Default::default(),
                },
                conversation: None,
            },
            Verb::WebFetch {
                url: maknae_proto::SecretText::new("https://example.com/"),
                conversation: None,
            },
            Verb::WebSearch {
                query: maknae_proto::SecretText::new("q"),
                conversation: None,
            },
            Verb::ToolForms {
                entry: Some("gh".into()),
                conversation: None,
            },
        ]
    }

    fn task_ref() -> maknae_proto::TaskRef {
        maknae_proto::TaskRef::from_id(&maknae_proto::TaskId([0; 16]))
    }

    /// #148: every term is exactly one of control plane or content-bearing. `all_verbs()` is
    /// hand-written, so it is cross-checked against the vocabulary's `Verb` terms.
    #[test]
    fn every_verb_partitions_into_control_plane_or_content() {
        use crate::ceiling_authz::is_control_plane;
        let mut vocabulary: Vec<&str> = maknae_authz_basic::ACTION_TERMS.to_vec();
        vocabulary.sort_unstable();
        let mut ours: Vec<&str> = all_verbs().iter().map(|v| verb_to_action(v)).collect();
        ours.sort_unstable();
        ours.dedup();
        assert_eq!(
            ours, vocabulary,
            "all_verbs() and the vocabulary disagree -- a verb landed in one and not the other"
        );
        let mut control = 0usize;
        let mut content = 0usize;
        for v in all_verbs() {
            let action = verb_to_action(&v);
            let expected_control = action.starts_with("liveness.") || action.starts_with("admin.");
            assert_eq!(
                is_control_plane(action),
                expected_control,
                "{action} is {} but the operand says otherwise",
                if expected_control {
                    "control plane"
                } else {
                    "content"
                }
            );
            if expected_control {
                control += 1;
            } else {
                content += 1;
            }
        }
        for k in KERNEL_ACTIONS {
            assert!(
                is_control_plane(k),
                "kernel pseudo-action {k} is control plane"
            );
        }
        // Both halves are non-empty -- a partition that put everything on one
        // side would satisfy the loop above vacuously if the expectation were
        // wrong in the same direction.
        // Both halves non-empty -- a partition that put everything on one side
        // would satisfy the loop vacuously if the expectation were wrong in the
        // same direction. (A `control + content == len` assert was removed as
        // tautological: the loop increments exactly once per verb.)
        assert!(
            control > 0 && content > 0,
            "control={control} content={content}"
        );
    }

    /// The kernel actions have no `Verb` variant (#67 D2) but are still
    /// PDP-decided, so they must resolve to the `kernel` class like any other
    /// term — and must never collide with a client-reachable action string.
    #[test]
    fn kernel_actions_resolve_to_the_kernel_class_and_collide_with_nothing() {
        let client: Vec<&str> = all_verbs().iter().map(verb_to_action).collect();
        for a in KERNEL_ACTIONS {
            assert_eq!(
                a.split('.').next(),
                Some("kernel"),
                "{a} must be a kernel action"
            );
            assert!(
                !client.contains(&a),
                "{a} collides with a client-reachable term"
            );
        }
        assert!(all_verbs()
            .iter()
            .all(|v| !KERNEL_ACTIONS.contains(&verb_to_action(v))));
    }

    /// Claim: a parameterless `[N]` term supplies NO resource attribute, so
    /// `decide_fs` cannot reach the capability grammar with a path and an
    /// unbuilt `fs.*` term can never match `Read(~/**)`. That safety is
    /// STRUCTURAL, and this is what makes it provable: it was previously
    /// asserted in a PR body with `Whoami` as its only test case.
    #[test]
    fn only_read_carries_a_resource_attribute() {
        for v in all_verbs() {
            let r = build_authz_request(
                &v,
                501,
                None,
                maknae_security::Lane::Local,
                None,
                None,
                &Stamp::Client,
            );
            if matches!(v, Verb::Read { .. }) {
                assert!(
                    r.resource.0.str("path").is_some(),
                    "fs.read must carry its path"
                );
            } else {
                assert!(
                    r.resource.0.str("path").is_none(),
                    "{} must carry NO path — the fs safety argument rests on it",
                    verb_to_action(&v)
                );
            }
        }
    }

    #[test]
    fn the_baseline_terms_are_control_plane_and_the_hash_never_reaches_the_pdp() {
        use crate::ceiling_authz::is_control_plane;
        assert!(is_control_plane("admin.baseline.show"));
        assert!(is_control_plane("admin.baseline.accept"));
        let hash = "c".repeat(64);
        let r = build_authz_request(
            &Verb::AdminBaselineAccept { hash: hash.clone() },
            501,
            None,
            maknae_security::Lane::Local,
            None,
            None,
            &Stamp::Client,
        );
        assert!(!format!("{r:?}").contains(&hash));
        assert_eq!(
            verb_to_action(&Verb::AdminBaselineAccept { hash }),
            "admin.baseline.accept"
        );
        assert_eq!(
            verb_to_action(&Verb::AdminBaselineShow),
            "admin.baseline.show"
        );
    }

    #[test]
    fn the_board_bound_tests_use_the_configured_floor() {
        assert_eq!(maknae_config::PROMPT_MAX_BYTES_FLOOR, 64 * 1024);
    }

    /// #67 D4: the vocabulary is the size the spec says.
    #[test]
    fn the_vocabulary_is_sixty_nine_client_reachable_terms() {
        let terms: std::collections::BTreeSet<&str> =
            all_verbs().iter().map(verb_to_action).collect();
        assert_eq!(terms.len(), 69);
        assert_eq!(all_verbs().len(), 85);
    }

    /// Two terms sharing an action string would be decided as one another —
    /// a typo'd class prefix in any arm is invisible without this.
    #[test]
    fn every_action_string_is_distinct() {
        let names = |verbs: &[Verb]| -> Vec<String> {
            verbs
                .iter()
                .map(|v| {
                    format!("{v:?}")
                        .split([' ', '('])
                        .next()
                        .unwrap()
                        .to_owned()
                })
                .collect()
        };
        let (task, rest): (Vec<Verb>, Vec<Verb>) = all_verbs()
            .into_iter()
            .partition(|v| verb_to_action(v) == "session.task");
        let (release, rest): (Vec<Verb>, Vec<Verb>) = rest
            .into_iter()
            .partition(|v| verb_to_action(v) == "admin.release");
        let (manage, rest): (Vec<Verb>, Vec<Verb>) = rest
            .into_iter()
            .partition(|v| verb_to_action(v) == "board.manage");
        let (read, rest): (Vec<Verb>, Vec<Verb>) = rest
            .into_iter()
            .partition(|v| verb_to_action(v) == "board.read");
        let (catalog, rest): (Vec<Verb>, Vec<Verb>) = rest
            .into_iter()
            .partition(|v| verb_to_action(v) == "tool.catalog");
        assert_eq!(
            names(&catalog),
            ["ToolCatalog", "ToolForms"],
            "only the catalog and its forms share tool.catalog"
        );
        assert_eq!(
            names(&read),
            ["BoardRead", "BoardList"],
            "only an agent's read and a person's listing share board.read"
        );
        assert_eq!(
            names(&manage),
            ["BoardManage", "BoardManage", "BoardManage", "BoardManage"],
            "only the board.manage operations share board.manage"
        );
        assert_eq!(
            names(&release),
            ["AdminRelease", "AdminHeldList", "AdminHeldRelease"],
            "only the release and held verbs share admin.release"
        );
        assert_eq!(
            names(&task),
            [
                "TaskSubmit",
                "TaskAdd",
                "TaskStatus",
                "TaskList",
                "TaskStop",
                "TaskDrop",
                "TaskCollect",
                "TaskClaim",
                "TaskReport",
                "AgentList"
            ],
            "only the task verbs share session.task"
        );
        let actions: Vec<&str> = rest.iter().map(verb_to_action).collect();
        let uniq: std::collections::BTreeSet<&&str> = actions.iter().collect();
        assert_eq!(
            uniq.len(),
            actions.len(),
            "action strings must be pairwise distinct"
        );
    }

    /// #67 D1: nothing structural prevents this collision now the `acp.`
    /// prefix is gone, so it is a test obligation.
    #[test]
    fn no_action_string_equals_an_adr0019_pseudo_action() {
        let pseudo: Vec<&str> = ["connect", "read", "decode", "authz", "posture"]
            .into_iter()
            .chain(crate::run::GRAPH_PSEUDO_ACTIONS)
            .collect();
        assert!(pseudo.contains(&"graph.reload") && pseudo.contains(&"graph.migrate"));
        assert!(pseudo.contains(&"graph.identity"));
        for v in all_verbs() {
            let a = verb_to_action(&v);
            assert!(
                !pseudo.contains(&a),
                "{a} collides with an ADR-0019 transport/boot pseudo-action"
            );
        }
        for k in KERNEL_ACTIONS {
            assert!(!pseudo.contains(&k), "{k} collides with a pseudo-action");
        }
    }

    #[test]
    fn a_channel_action_is_no_verbs_and_has_a_closed_class() {
        let channel_actions = maknae_config::View::Channel.names::<1>();
        assert_eq!(channel_actions, ["net.connect"]);
        for a in &channel_actions {
            assert!(all_verbs().iter().all(|v| verb_to_action(v) != *a), "{a}");
            assert!(!KERNEL_ACTIONS.contains(a), "{a}");
            let head = a.split('.').next().unwrap();
            assert!(maknae_authz_basic::CLASSES.contains(&head), "{a}");
            assert!(!crate::ceiling_authz::is_control_plane(a), "{a}");
        }
    }

    /// The terms a request can be decided on are exactly the compiled vocabulary's.
    #[test]
    fn the_decidable_actions_are_the_compiled_vocabulary() {
        let decidable: std::collections::BTreeSet<&str> = all_verbs()
            .iter()
            .map(verb_to_action)
            .chain(KERNEL_ACTIONS)
            .collect();
        let compiled: std::collections::BTreeSet<&str> = maknae_authz_basic::ACTION_TERMS
            .into_iter()
            .chain(maknae_authz_basic::KERNEL_TERMS)
            .collect();
        assert_eq!(decidable, compiled);
    }

    /// Every term resolves to one of the closed classes. A term whose
    /// class prefix is wrong would fall to `None` -> Deny at runtime and be
    /// invisible; this fails the suite instead.
    #[test]
    fn every_term_resolves_to_a_closed_class() {
        for v in all_verbs() {
            let a = verb_to_action(&v);
            let head = a.split('.').next().unwrap();
            assert!(
                maknae_authz_basic::CLASSES.contains(&head),
                "{a} resolves to no closed class"
            );
        }
    }

    /// The shipped variants keep their identifiers because serde encodes
    /// externally-tagged variants BY NAME — the identifier IS the CBOR key.
    /// Renaming one is a silent hard wire break with no version bump.
    #[test]
    fn the_shipped_variants_keep_their_wire_keys() {
        for (verb, key) in [
            (Verb::Ping, "Ping"),
            (Verb::Whoami, "Whoami"),
            (
                Verb::Read {
                    path: "/x".into(),
                    conversation: None,
                    page: None,
                },
                "Read",
            ),
        ] {
            let bytes = maknae_proto::encode_request(&maknae_proto::Request {
                task: None,
                protocol_version: maknae_proto::PROTOCOL_VERSION,
                verb,
            })
            .expect("encodes");
            let hdr = [&[0x60 | key.len() as u8][..], key.as_bytes()].concat();
            assert!(
                bytes.windows(hdr.len()).any(|wnd| wnd == hdr.as_slice()),
                "{key} must appear as a CBOR text key of its exact length"
            );
        }
    }

    #[test]
    fn a_kernel_request_names_the_kernel_and_carries_nothing_else() {
        let r = build_kernel_request("kernel.contain", 991);
        assert_eq!(r.action.0, "kernel.contain");
        assert_eq!(
            r.subject.0.get("uid"),
            Some(&maknae_security::AttrValue::Int(991))
        );
        assert_eq!(
            r.subject.0.get(maknae_security::SUBJECT_INITIATOR),
            Some(&maknae_security::AttrValue::Str("kernel".into()))
        );
        assert!(r.resource.0.is_empty());
        let mut subject = maknae_security::Attributes::new();
        subject.insert("uid", maknae_security::AttrValue::Int(991));
        subject.insert(
            maknae_security::SUBJECT_INITIATOR,
            maknae_security::AttrValue::Str("kernel".into()),
        );
        assert_eq!(
            format!("{:?}", r.subject.0),
            format!("{subject:?}"),
            "uid and initiator only"
        );
        let mut context = maknae_security::Attributes::new();
        context.insert(
            maknae_security::CONTEXT_DAC_LANE,
            maknae_security::AttrValue::Str("local".into()),
        );
        assert_eq!(
            format!("{:?}", r.context.0),
            format!("{context:?}"),
            "the lane only"
        );
        assert!(KERNEL_ACTIONS.contains(&r.action.0.as_str()));
    }

    #[test]
    fn no_client_request_carries_the_initiator() {
        for v in all_verbs() {
            let r = build_authz_request(
                &v,
                0,
                None,
                maknae_security::Lane::Local,
                None,
                None,
                &Stamp::Client,
            );
            assert!(
                r.subject
                    .0
                    .get(maknae_security::SUBJECT_INITIATOR)
                    .is_none(),
                "{v:?}"
            );
            assert!(!KERNEL_ACTIONS.contains(&r.action.0.as_str()), "{v:?}");
        }
    }

    #[test]
    fn the_containment_operands_never_reach_the_pdp() {
        let reason = "SENTINEL-REASON-7c1";
        for v in [
            Verb::AdminContain {
                target: ContainTarget::Name("SENTINEL-NAME".into()),
                reason: reason.into(),
            },
            Verb::AdminRelease {
                target: ContainTarget::Uid(424242),
            },
            Verb::AdminHeldList {
                filter: Some(maknae_proto::HeldFilter::User(ContainTarget::Name(
                    "SENTINEL-NAME".into(),
                ))),
                after: None,
            },
            Verb::AdminHeldRelease {
                target: maknae_proto::HeldTarget::User(ContainTarget::Uid(424242)),
                after: None,
            },
            Verb::AdminHeldRelease {
                target: maknae_proto::HeldTarget::Agent("SENTINEL-AGENT".into()),
                after: None,
            },
        ] {
            let dbg = format!(
                "{:?}",
                build_authz_request(
                    &v,
                    501,
                    None,
                    maknae_security::Lane::Local,
                    None,
                    None,
                    &Stamp::Client,
                )
            );
            for s in ["SENTINEL", "424242"] {
                assert!(!dbg.contains(s), "{v:?}: {dbg}");
            }
        }
    }
}
