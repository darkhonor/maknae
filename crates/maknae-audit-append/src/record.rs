//! ADR-0019 audit record schema: the six mandatory AU-3 elements + AU-3(1)
//! additional info + AU-12(1) correlation, plus a reserved `integrity`
//! envelope so ADR-0007 signing bolts on without a format break.
//!
//! T1 (`coverage-tiers.toml`): a mis-canonicalized record (wrong key, wrong
//! order, non-determinism) silently degrades AU-9(3)-readiness — the
//! canonicalization must be exhaustively pinned.
use crate::error::AuditError;
use serde::{Deserialize, Serialize};

/// `Source.uid` for a record with no identifiable peer: POSIX's `(uid_t)-1`.
pub const NO_PEER_UID: u32 = u32::MAX;

/// AU-3d: the connecting peer — kernel-verified uid/gid/pid + plane identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Source {
    pub uid: u32,
    pub gid: Option<u32>,
    pub pid: Option<u32>,
    pub plane_uri_san: Option<String>,
}

/// AU-3f: the resolvable acting identity (group-based authz per ADR-0018 —
/// `user` is the specific member, satisfying AU-3(1)'s group-account intent).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Subject {
    /// The peer's OS username, resolved from the peer uid (#275). Bounded at
    /// `MAX_SUBJECT_USER_BYTES`; an over-long name is refused to `None` rather
    /// than truncated, because a truncated identity in an audit trail is a
    /// WRONG identity, which is worse than an absent one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The role the decision was MADE ON (#275) — never a second resolution.
    /// `None` when the PDP resolved no role, or on records that carry no
    /// decision at all (the connection and boot pseudo-actions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    pub plane_uri_san: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<String>,
    /// The `session.task` operation: `submit`, `add`, `status`, `list`, `stop`,
    /// `drop`, `collect`, `claim` or `report`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_op: Option<String>,
    /// The board operation: a person's `settings`, `clear` or `seen` on a `board.manage` record
    /// and `list` on a `board.read` record; the kernel's own `expire` or `hold` on a
    /// `board.manage` record, `release` on an `admin.release` record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_op: Option<String>,
    /// The control-channel operation: `notice_poll` or `state_poll`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_op: Option<String>,
    /// `uid:<n>`, `agent:<id>` or `remote:<id>` (`maknae_proto::tasker_text`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tasker: Option<String>,
    /// The task's sealed bindings, on the submission records that name a task.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<RecordBinding>,
    /// Index-aligned with `bindings`, on the submission records of a task sealed with reach.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reach: Vec<RecordReach>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BindingKind {
    Git,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordBinding {
    pub kind: BindingKind,
    pub server: String,
    pub base: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<u64>,
}

/// One binding's sealed reach. Each `u16` packs base ops in bits 0-4 and head ops in bits 5-9.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordReach {
    pub effective: u16,
    pub tasker: u16,
    pub basis: ReachBasis,
    pub agent: RecordAgentReach,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<ReachWhy>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachBasis {
    Token,
    Parent,
    Submitter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordAgentReach {
    Observed(u16),
    AtHandOut,
    NoForgeCredential,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachWhy {
    HeadGone,
    AgentNotCovered,
    NoForgeCredential,
    NoReachCheck,
}

/// AU-3c: where the event occurred.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Where {
    pub host: String,
    pub component: String,
    pub socket: String,
}

/// AU-3e: the result, the access-control rule invoked (AU-3(1)), and the
/// resulting posture.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Outcome {
    pub result: String,
    pub reason: String,
    pub posture: String,
}

/// Reserved for ADR-0007 (deferred): a hash-chain link and/or signature.
/// Present-and-empty on every Stage-3a record (both fields `None`) —
/// round-trips today, populated once ADR-0007 lands, no format break.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Integrity {
    pub prev_hash: Option<String>,
    pub sig: Option<String>,
}

/// `IntentOnly` proves nothing was sent yet; `BackendUnavailable` is the Cooky
/// refusal recorded WITHOUT an intent (nothing was sent); `Failed` is a send
/// the backend reported as failed; `DeadlineExpired` is a send that ran past
/// the egress deadline (`egress.deadline_ms`, #240), so whether it reached the
/// provider is UNKNOWN (the
/// mutation trail's `DurabilityUnknown` shape); `OutcomeUnknown` (#240) is the
/// same unknown reached another way — the kernel had begun writing the
/// request to the deputy and the exchange failed after that, short of the
/// deadline: the deputy hung
/// up, or its reply was malformed or
/// over the cap; `LandedUndelivered` keeps
/// ADR-0023 decision 3's meaning: the egress went out, the reply arrived, and
/// it never reached the loop. The kernel refuses delivery for the reasons
/// `maknae_kernel::egress::ReplyRefusal` names, or the Egress Daemon found the provider's answer unusable; each in `reason`. A response-write timeout or a closed connection is
/// not detected on any verb yet and is #240's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressStatus {
    IntentOnly,
    Sent,
    Failed,
    DeadlineExpired,
    OutcomeUnknown,
    LandedUndelivered,
    BackendUnavailable,
}

/// What the trail holds about one egress (#172). Deliberately minimal: the
/// macOS unified-log mirror drops lines over `MACOS_SYSLOG_MAX`, and every
/// field here was measured against that cap. The destination is the record's
/// `object`; the ceiling is the boot record's; the phase is `status`.
/// `content_digest` is the first 32 hex characters (128 bits) of a SHA-256: an
/// identifier for matching, not an integrity control (the cap is why it is not
/// the full 64).
///
/// *Corrected 2026-09-22, #241: this said "of the concatenated text blocks".
/// The digest covers what `content_measure` feeds it, across every turn in
/// order. A tool call's `name` and
/// `call_id`, and a `Tool` turn's `call_id`, also leave the process and are
/// NOT digest input — they are length-bounded and shape-admitted, not
/// attested. `maknae_kernel::egress`'s `content_measure` is the producer and
/// states the same thing.*
///
/// *(Scoped 2026-09-22, #344: the rider list in the record above reads as
/// exhaustive and is not — it was one of three partial copies. The RULE,
/// stated as a rule: the digest covers exactly the `Text` bytes and every
/// proposed tool call's `arguments` and each assistant turn's reasoning, in
/// order, and everything else on the
/// frame and on the wire rides undigested — among them the tool call's `name`
/// and `call_id`, a `Tool` turn's `call_id`, the message roles and the tool
/// call's `"function"` type, the frame's `model`, and the preamble and tool
/// definitions the deputy adds after the kernel is done with the frame.
/// `content_measure`'s own doc is the authoritative statement, including the
/// consequence that the feed carries no separator and no role tag. The #241
/// record above is unchanged and its point stands: what is listed there is not
/// attested by this value.)*
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAudit {
    pub status: EgressStatus,
    /// The bytes the digest covers, counted: text-block bytes, tool-call
    /// `arguments` bytes and assistant reasoning bytes, across every turn. *Widened with the digest on
    /// 2026-09-22, #241 — it counted text blocks alone before.*
    pub content_length: u64,
    pub content_digest: String,
    pub conversation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused_tool_calls: Vec<RefusedToolCall>,
}

/// One notice a control poll returned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoticeAudit {
    pub id: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
}

/// The control block (#875): the component, the generation of the state it was given or
/// reported, what the poll claimed (received, applied through, or failed to apply with a
/// failure), whether that claim was left untaken as stale, what the state gained and lost,
/// and the kernel's own failure code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlAudit {
    pub component: String,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stale: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// The board block of a `board.post`, `board.read`, `board.manage` or `admin.release`
/// record (ADR-0040 decision 12).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardAudit {
    /// 32 hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// `board` or `agents:<a>,<b>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_bytes: Option<u32>,
    /// SHA-256, 64 hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returned: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<u64>,
    /// `enabled=<bool> report=<off|summary|every>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_after: Option<String>,
    /// Post ids, 32 lowercase hex each, at most 32.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed: Option<Vec<String>>,
}

/// A tool call the Egress Daemon refused for its argument bound (#426).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedToolCall {
    pub index: u64,
    pub name: String,
    pub arguments_bytes: u64,
}

/// What the proxy decided about one connection (#566). The action name carries the status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionStatus {
    Refused,
    Admitted,
    Closed,
    /// Admitted, and its outcome never reported to the kernel that admitted it.
    Unobserved,
}

impl ConnectionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Admitted => "admitted",
            Self::Closed => "closed",
            Self::Unobserved => "unobserved",
        }
    }
}

/// The connection block of a `proxy.connection.*` record. It never carries the connection's
/// identity token, in any form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionAudit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    /// The run-as uid of the grant the connection was decided for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub duration_ms: u64,
}

/// The web block of a `web.fetch` or `web.search` record. It never carries the proxy identity,
/// the URL's path or the query's text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAudit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_bytes: Option<u64>,
}

/// The launch block of a `launch.report` record (#772): what a TCB component said about a
/// launch that did not start, which peer said it, and whether the kernel bound and decided it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchReportAudit {
    pub invocation: String,
    pub seq: u64,
    pub peer: String,
    pub code: String,
    pub cause: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    pub text: String,
    pub bound: bool,
    pub decided: bool,
    /// The uid the kernel signed the launch for, when it holds the launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_uid: Option<u32>,
    /// On a `launch.outcome` record: the member cut the launch's output.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cut: bool,
}

/// The launch block of a `session.prompt` record for a tool turn's launch meta (#767): what an
/// untrusted front end says it released, and whether the kernel holds the launch it names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchResultAudit {
    pub invocation: String,
    pub code: i32,
    pub captured: u32,
    pub released: u32,
    pub cut: bool,
    pub withheld: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    pub bound: bool,
    /// The uid the kernel signed the launch for, when it holds the launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_uid: Option<u32>,
}

impl EgressAudit {
    pub fn is_intent(&self) -> bool {
        self.status == EgressStatus::IntentOnly
    }
}

/// Provenance of mutation facts; a validated report is still a client claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MutationOrigin {
    KernelObserved,
    ClientReported,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MutationPhase {
    Intent,
    Progress,
    Completion,
}
/// Authorization and effects are independent. IntentOnly proves no execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MutationStatus {
    IntentOnly,
    Applied,
    NoEffect,
    Partial,
    DurabilityUnknown,
    Incomplete,
    ReportedProgress,
    ReportedSuccess,
    ReportedOsRefused,
    ReportedPartial,
    ReportedLimitReached,
    ReportedPathChanged,
    ReportedUnsupportedName,
    ReportedDurabilityUnknown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MutationEffectKind {
    CreatedFile,
    ReplacedFile,
    CreatedDirectory,
    DeletedEntry,
    ReadFile,
}
/// Immutable prepared operation; distinguishes subtree authorization from one entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MutationOperation {
    WriteExisting,
    WriteCreate,
    DeleteEntry,
    DeleteTree,
    Mkdir,
    Read,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationEffectRecord {
    pub path: String,
    pub effect: MutationEffectKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<ByteRangeAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<LineSpanAudit>,
}
/// Trusted schema outside the deployer's free-form AU-3(1) extension. Session ID
/// lives on AuditRecord; intent_seq correlates every phase within that session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageAudit {
    pub offset_line: u64,
    pub limit_lines: u32,
    pub column: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRangeAudit {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineSpanAudit {
    pub first: u64,
    pub last: u64,
    pub complete_last: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabelAudit {
    pub level: String,
    pub categories: Vec<CategoryAudit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryAudit {
    pub category: String,
    pub provenance: ProvenanceAudit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvenanceAudit {
    Declared,
    Region,
    Detected { detector: String, tier: TierAudit },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TierAudit {
    Validated,
    Contextual,
    PatternOnly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationAudit {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<MutationOperation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorized_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<LabelAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_page: Option<PageAudit>,
    /// An `fs.list` cursor: names at or before it were skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_after: Option<String>,
    pub intent_seq: u64,
    pub phase: MutationPhase,
    pub origin: MutationOrigin,
    pub status: MutationStatus,
    /// The length the request declared: a client claim; the kernel never sees the bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_length: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub effects: Vec<MutationEffectRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphAudit {
    pub revision: u64,
    pub ciphertext_sha256: String,
    pub anchor: String,
    pub scanned_bytes: u64,
}

/// The policy rule a decision cites (AU-3(1)): its node in the compiled policy
/// graph, its key (unlike the node, the same in every compile of the same
/// file), and the declaring section, keyed `<source>#<section>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleAudit {
    pub node: u64,
    pub key: String,
    pub section: String,
}

/// The full AU-3/AU-3(1)-complete audit record (ADR-0019 Decision 1).
///
/// `where_` carries `#[serde(rename = "where")]`: `where` is a Rust keyword
/// and cannot be a field identifier, but the emitted JSON key MUST be
/// `where` verbatim (AU-3c) — downstream SIEM ingestion depends on the exact
/// key name, not Rust's spelling workaround.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditRecord {
    pub ts: String,
    pub event: String,
    #[serde(rename = "where")]
    pub where_: Where,
    pub source: Source,
    pub subject: Subject,
    pub action: String,
    /// AU-3 "objects involved" (#77 / ADR-0019 amendment): the canonical
    /// decided resource path for resource-bearing verbs (`fs.read`);
    /// absent for resource-free verbs (Ping/Whoami) — additive for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// What the CLIENT asked for, recorded **only when it differs from `object`**
    /// (ADR-0009 decision 6).
    ///
    /// The two can legitimately differ: the decision is made on the kernel-reported
    /// path of the subject's delegated descriptor, so a client naming `~/innocent`
    /// has `~/.ssh/id_rsa` evaluated when that is what the descriptor points at. A
    /// trail carrying only one of them cannot be reconstructed.
    ///
    /// **Absent in the ordinary case, so its PRESENCE is the signal.** A client that
    /// names one object while a different one is evaluated is either following a
    /// symlink it did not know about or probing for one — and either way that is the
    /// divergence a reviewer, or a future detection rule, wants to key on. Diluting
    /// it by emitting it always would destroy exactly that property.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_requested: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation: Option<MutationAudit>,
    /// The egress block of a `session.prompt` record (#172); absent on every
    /// other record and on a prompt refused before any send was considered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<EgressAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board: Option<BoardAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<ConnectionAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<WebAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<Box<LaunchReportAudit>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_result: Option<Box<LaunchResultAudit>>,
    /// The notices a control poll returned: id, kind and task only, never a body.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<NoticeAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<Box<ControlAudit>>,
    /// The loop's conversation identifier on `fs.write` records (#265) —
    /// client-supplied, informational.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graph: Option<GraphAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_rule: Option<RuleAudit>,
    /// A `tool.invoke` record's configured entry and program, absent when the call could not
    /// be parsed and on every other record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// The digest of the policy in force: on the boot `authz` record and each
    /// `graph.reload` outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_sha256: Option<String>,
    pub outcome: Outcome,
    pub session_id: u64,
    pub seq: u64,
    pub au3_1: serde_json::Value,
    pub integrity: Integrity,
}

/// Deterministic canonical JSON for `rec`: every object's keys are emitted in
/// sorted order (recursively, including nested `au3_1` extension content),
/// array element order is preserved. Determinism is what lets ADR-0007 hang a
/// hash-chain/signature off this exact byte sequence later.
///
/// Implementation note: we serialize through `serde_json::Value` and walk it
/// with our own writer rather than relying on `serde_json::to_string`'s
/// current default key order. `serde_json::Map` happens to sort keys today
/// (it's a `BTreeMap` unless the `preserve_order` feature is enabled), but
/// that is an implementation detail of a transitive dependency graph we do
/// not fully control — a sibling crate enabling `preserve_order` would
/// silently flip it to insertion order. Sorting explicitly here is robust
/// against that.
pub fn canonical_json(rec: &AuditRecord) -> Result<String, AuditError> {
    let value = serde_json::to_value(rec).map_err(|e| AuditError::Serialize(e.to_string()))?;
    let mut out = String::new();
    write_canonical(&value, &mut out);
    Ok(out)
}

fn write_canonical(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => out.push_str(&n.to_string()),
        serde_json::Value::String(s) => {
            // serde_json's string serializer is infallible for a `String`
            // target (no I/O, no non-representable input).
            out.push_str(&serde_json::to_string(s).expect("string serialization is infallible"));
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(
                    &serde_json::to_string(k).expect("string serialization is infallible"),
                );
                out.push(':');
                write_canonical(&map[k.as_str()], out);
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_audit_record_stays_under_its_stack_ceiling() {
        const CEILING: usize = 1952;
        let size = std::mem::size_of::<AuditRecord>();
        assert!(
            size <= CEILING,
            "AuditRecord is {size} bytes, over its {CEILING}-byte ceiling; the decision path \
             holds many on the stack, so box the new field (`Option<Box<T>>`) and raise the \
             ceiling by the pointer only"
        );
    }

    fn sample() -> AuditRecord {
        AuditRecord {
            ts: "2026-08-11T00:00:00.000Z".into(),
            event: "connection.accept".into(),
            where_: Where {
                host: "maknaed-01".into(),
                component: "kernel".into(),
                socket: "/run/maknae/plane.sock".into(),
            },
            source: Source {
                uid: 1000,
                gid: Some(1000),
                pid: Some(4242),
                plane_uri_san: Some("spiffe://d/plane/cli".into()),
            },
            subject: Subject {
                user: Some("alice".into()),
                role: None,
                plane_uri_san: Some("spiffe://d/plane/cli".into()),
                agent: None,
                task_id: None,
                parent_task_id: None,
                task_op: None,
                board_op: None,
                control_op: None,
                tasker: None,
                bindings: Vec::new(),
                reach: Vec::new(),
            },
            action: "connect".into(),
            object: None,
            object_requested: None,
            mutation: None,
            egress: None,
            board: None,
            connection: None,
            web: None,
            launch: None,
            launch_result: None,
            control: None,
            notices: Vec::new(),
            conversation: None,
            graph: None,
            rule: None,
            mount_rule: None,
            entry: None,
            program: None,
            policy_sha256: None,
            outcome: Outcome {
                result: "permit".into(),
                reason: "group membership: maknae-ops".into(),
                posture: "authorized".into(),
            },
            session_id: 42,
            seq: 1,
            au3_1: serde_json::json!({}),
            integrity: Integrity {
                prev_hash: None,
                sig: None,
            },
        }
    }

    #[test]
    fn a_record_without_a_board_block_serializes_as_before() {
        let rec = sample();
        assert!(rec.board.is_none() && rec.subject.board_op.is_none());
        assert_eq!(
            canonical_json(&rec).unwrap(),
            r#"{"action":"connect","au3_1":{},"event":"connection.accept","integrity":{"prev_hash":null,"sig":null},"outcome":{"posture":"authorized","reason":"group membership: maknae-ops","result":"permit"},"seq":1,"session_id":42,"source":{"gid":1000,"pid":4242,"plane_uri_san":"spiffe://d/plane/cli","uid":1000},"subject":{"plane_uri_san":"spiffe://d/plane/cli","user":"alice"},"ts":"2026-08-11T00:00:00.000Z","where":{"component":"kernel","host":"maknaed-01","socket":"/run/maknae/plane.sock"}}"#
        );
    }

    #[test]
    fn a_record_without_control_fields_serializes_as_before() {
        let rec = sample();
        assert!(rec.notices.is_empty() && rec.subject.control_op.is_none());
        let json = canonical_json(&rec).unwrap();
        assert!(
            !json.contains("control_op") && !json.contains("notices"),
            "{json}"
        );
    }

    #[test]
    fn a_poll_record_carries_its_op_and_each_notice() {
        let mut rec = sample();
        rec.subject.control_op = Some("notice_poll".into());
        rec.notices = vec![NoticeAudit {
            id: "ab".repeat(16),
            kind: "stop".into(),
            task: Some("cd".repeat(16)),
        }];
        let json = canonical_json(&rec).unwrap();
        assert!(json.contains(r#""control_op":"notice_poll""#), "{json}");
        let want = format!(
            r#""notices":[{{"id":"{}","kind":"stop","task":"{}"}}]"#,
            "ab".repeat(16),
            "cd".repeat(16)
        );
        assert!(json.contains(&want), "{json}");
        let back: AuditRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.notices, rec.notices);
        assert_eq!(back.subject.control_op.as_deref(), Some("notice_poll"));
    }

    #[test]
    fn a_control_block_is_canonical_round_trips_and_omits_what_is_absent() {
        let mut rec = sample();
        assert!(!canonical_json(&rec).unwrap().contains("\"control\""));
        rec.control = Some(Box::new(ControlAudit {
            component: "agent-hobi".into(),
            generation: 7,
            received: None,
            applied: None,
            failed: None,
            failure: None,
            stale: false,
            added: Vec::new(),
            removed: Vec::new(),
            code: None,
        }));
        let json = canonical_json(&rec).unwrap();
        assert!(
            json.contains(r#""control":{"component":"agent-hobi","generation":7}"#),
            "{json}"
        );
        let full = ControlAudit {
            component: "egress".into(),
            generation: u64::MAX,
            received: Some(5),
            applied: Some(4),
            failed: Some(3),
            failure: Some("still-running".into()),
            stale: true,
            added: vec!["task:ab".into()],
            removed: vec!["agent:hobi".into()],
            code: Some("generation".into()),
        };
        rec.control = Some(Box::new(full.clone()));
        let json = canonical_json(&rec).unwrap();
        assert!(
            json.contains(&format!(
                r#""control":{{"added":["task:ab"],"applied":4,"code":"generation","component":"egress","failed":3,"failure":"still-running","generation":{},"received":5,"removed":["agent:hobi"],"stale":true}}"#,
                u64::MAX
            )),
            "{json}"
        );
        let back: AuditRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.control.as_deref(), Some(&full));
    }

    #[test]
    fn a_notice_without_a_task_omits_the_key() {
        let n = NoticeAudit {
            id: "ab".repeat(16),
            kind: "stop".into(),
            task: None,
        };
        assert!(!serde_json::to_string(&n).unwrap().contains("task"));
    }

    #[test]
    fn a_board_block_with_every_field_set_round_trips() {
        let full = BoardAudit {
            post_id: Some("ab".repeat(16)),
            seq: Some(3),
            kind: Some("note".into()),
            to: Some("board".into()),
            in_reply_to: Some("cd".repeat(16)),
            attachments: Some(2),
            body_bytes: Some(100),
            attachment_bytes: Some(200),
            digest: Some("ef".repeat(32)),
            first_seq: Some(1),
            last_seq: Some(9),
            returned: Some(5),
            withheld: Some(4),
            cursor: Some(10),
            settings_before: Some("enabled=false report=off".into()),
            settings_after: Some("enabled=true report=summary".into()),
            removed: Some(vec!["ab".repeat(16)]),
        };
        let mut rec = sample();
        rec.board = Some(full.clone());
        let back: AuditRecord = serde_json::from_str(&canonical_json(&rec).unwrap()).unwrap();
        assert_eq!(back.board, Some(full));
        assert_eq!(serde_json::to_string(&BoardAudit::default()).unwrap(), "{}");
    }

    #[test]
    fn a_board_block_round_trips_and_omits_what_is_absent() {
        let mut rec = sample();
        rec.subject.board_op = Some("hold".into());
        rec.board = Some(BoardAudit {
            post_id: Some("ab".repeat(16)),
            seq: Some(3),
            to: Some("agents:hobi,jin".into()),
            ..BoardAudit::default()
        });
        let json = canonical_json(&rec).unwrap();
        assert!(json.contains(r#""board":{"post_id":"#), "{json}");
        assert!(json.contains(r#""board_op":"hold""#), "{json}");
        for absent in [
            "kind",
            "in_reply_to",
            "attachments",
            "body_bytes",
            "attachment_bytes",
            "digest",
            "first_seq",
            "last_seq",
            "returned",
            "withheld",
            "cursor",
        ] {
            assert!(!json.contains(&format!("\"{absent}\"")), "{absent}: {json}");
        }
        let back: AuditRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.board, rec.board);
        assert_eq!(back.subject.board_op.as_deref(), Some("hold"));
    }

    #[test]
    fn a_board_manage_block_carries_the_settings_and_the_removed_ids() {
        let mut rec = sample();
        rec.subject.board_op = Some("settings".into());
        rec.board = Some(BoardAudit {
            settings_before: Some("enabled=false report=off".into()),
            settings_after: Some("enabled=true report=every".into()),
            ..BoardAudit::default()
        });
        let json = canonical_json(&rec).unwrap();
        assert!(
            json.contains(r#""board":{"settings_after":"enabled=true report=every","settings_before":"enabled=false report=off"}"#),
            "{json}"
        );
        assert!(!json.contains("\"removed\""), "{json}");
        let back: AuditRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.board, rec.board);
        rec.subject.board_op = Some("clear".into());
        rec.board = Some(BoardAudit {
            removed: Some(vec!["ab".repeat(16), "cd".repeat(16)]),
            ..BoardAudit::default()
        });
        let json = canonical_json(&rec).unwrap();
        assert!(
            json.contains(&format!(
                r#""board":{{"removed":["{}","{}"]}}"#,
                "ab".repeat(16),
                "cd".repeat(16)
            )),
            "{json}"
        );
        assert!(!json.contains("settings_"), "{json}");
        rec.board = Some(BoardAudit {
            removed: Some(Vec::new()),
            ..BoardAudit::default()
        });
        assert!(canonical_json(&rec)
            .unwrap()
            .contains(r#""board":{"removed":[]}"#));
        let back: AuditRecord = serde_json::from_str(&canonical_json(&rec).unwrap()).unwrap();
        assert_eq!(back.board, rec.board);
    }

    #[test]
    fn mutation_origin_is_typed_and_independent_of_untrusted_extension() {
        let mut rec = sample();
        assert!(!canonical_json(&rec).unwrap().contains("\"mutation\""));
        rec.au3_1 = serde_json::json!({"mutation": {"origin": "KernelObserved"}});
        rec.mutation = Some(MutationAudit {
            operation: Some(MutationOperation::WriteCreate),
            authorized_paths: vec!["/sentinel".into()],
            intent_seq: 17,
            phase: MutationPhase::Completion,
            origin: MutationOrigin::ClientReported,
            status: MutationStatus::ReportedSuccess,
            content_length: None,
            first_index: Some(1),
            effects: vec![MutationEffectRecord {
                path: "/sentinel".into(),
                effect: MutationEffectKind::CreatedFile,
                length: None,
                range: None,
                lines: None,
            }],
            stopped_at: None,
            label: None,
            requested_page: None,
            requested_after: None,
        });
        let encoded = canonical_json(&rec).unwrap();
        let decoded: AuditRecord = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.mutation, rec.mutation);
        assert_eq!(
            decoded.mutation.unwrap().origin,
            MutationOrigin::ClientReported
        );
        let invalid = encoded.replace("ClientReported", "VerifiedClient");
        assert!(serde_json::from_str::<AuditRecord>(&invalid).is_err());
    }

    #[test]
    fn an_intent_label_serializes_its_level_and_an_empty_category_list() {
        let mut m = MutationAudit {
            operation: Some(MutationOperation::Read),
            authorized_paths: vec!["/sentinel/read".into()],
            label: None,
            intent_seq: 3,
            phase: MutationPhase::Intent,
            origin: MutationOrigin::KernelObserved,
            status: MutationStatus::IntentOnly,
            content_length: None,
            first_index: None,
            effects: vec![],
            stopped_at: None,
            requested_page: None,
            requested_after: None,
        };
        m.label = Some(LabelAudit {
            level: "UNCLASSIFIED".into(),
            categories: vec![],
        });
        let json = serde_json::to_string(&m).unwrap();
        assert!(
            json.contains(r#""label":{"level":"UNCLASSIFIED","categories":[]}"#),
            "{json}"
        );
        m.label = None;
        assert!(!serde_json::to_string(&m).unwrap().contains("label"));
    }

    #[test]
    fn a_read_effect_records_its_reported_length_and_other_effects_omit_it() {
        let audit = MutationAudit {
            operation: Some(MutationOperation::Read),
            authorized_paths: vec!["/sentinel/read".into()],
            intent_seq: 3,
            phase: MutationPhase::Progress,
            origin: MutationOrigin::ClientReported,
            status: MutationStatus::ReportedProgress,
            content_length: None,
            first_index: Some(0),
            effects: vec![
                MutationEffectRecord {
                    path: "/sentinel/read".into(),
                    effect: MutationEffectKind::ReadFile,
                    length: Some(25),
                    range: None,
                    lines: None,
                },
                MutationEffectRecord {
                    path: "/sentinel/created".into(),
                    effect: MutationEffectKind::CreatedFile,
                    length: None,
                    range: None,
                    lines: None,
                },
            ],
            stopped_at: None,
            label: None,
            requested_page: None,
            requested_after: None,
        };
        let json = serde_json::to_string(&audit).unwrap();
        assert!(
            json.contains("\"effect\":\"ReadFile\",\"length\":25"),
            "{json}"
        );
        assert!(!json.contains("\"CreatedFile\",\"length\""), "{json}");
        assert_eq!(
            serde_json::to_string(&MutationOperation::Read).unwrap(),
            "\"Read\""
        );
    }

    #[test]
    fn where_serializes_as_keyword_key() {
        let s = canonical_json(&sample()).unwrap();
        assert!(
            s.contains("\"where\":"),
            "AU-3c key must be `where`, not `where_`"
        );
        assert!(!s.contains("where_"));
    }

    #[test]
    fn canonical_is_deterministic() {
        let a = canonical_json(&sample()).unwrap();
        let b = canonical_json(&sample()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn connection_audit_has_no_identity_and_omits_absent_fields() {
        let c = ConnectionAudit {
            invocation: None,
            ticket: None,
            uid: None,
            origin: None,
            host: "example.com".into(),
            port: 443,
            stage: None,
            reason: None,
            bytes_up: 1,
            bytes_down: 2,
            duration_ms: 3,
        };
        let s = serde_json::to_string(&c).unwrap();
        assert_eq!(
            s,
            r#"{"host":"example.com","port":443,"bytes_up":1,"bytes_down":2,"duration_ms":3}"#
        );
        assert!(!s.contains("identity"));
        let mut full = c.clone();
        full.invocation = Some("inv-1".into());
        full.stage = Some("peer".into());
        full.reason = Some("uid mismatch".into());
        full.ticket = Some("t-1".into());
        full.uid = Some(1001);
        full.origin = Some("pull".into());
        assert!(serde_json::to_string(&full).unwrap().starts_with(
            r#"{"invocation":"inv-1","ticket":"t-1","uid":1001,"origin":"pull","host""#
        ));
        let back: ConnectionAudit =
            serde_json::from_str(&serde_json::to_string(&full).unwrap()).unwrap();
        assert_eq!(back, full);
        let mut rec = sample();
        assert!(!serde_json::to_string(&rec)
            .unwrap()
            .contains("\"connection\":"));
        rec.connection = Some(c);
        let back: AuditRecord =
            serde_json::from_str(&serde_json::to_string(&rec).unwrap()).unwrap();
        assert_eq!(back.connection.unwrap().port, 443);
    }

    #[test]
    fn a_web_block_round_trips_and_is_absent_when_none() {
        let mut rec = sample();
        assert!(!serde_json::to_string(&rec).unwrap().contains("\"web\":"));
        rec.web = Some(WebAudit {
            invocation: Some("inv-566".into()),
            stage: Some("site".into()),
            query_bytes: Some(17),
        });
        let text = serde_json::to_string(&rec).unwrap();
        assert!(text.contains(r#""web":{"invocation":"inv-566","stage":"site","query_bytes":17}"#));
        let back: AuditRecord = serde_json::from_str(&text).unwrap();
        assert_eq!(back.web, rec.web);
    }

    #[test]
    fn connection_status_names_are_the_trail_action_suffixes() {
        assert_eq!(ConnectionStatus::Refused.as_str(), "refused");
        assert_eq!(ConnectionStatus::Admitted.as_str(), "admitted");
        assert_eq!(ConnectionStatus::Closed.as_str(), "closed");
        assert_eq!(ConnectionStatus::Unobserved.as_str(), "unobserved");
    }

    #[test]
    fn egress_audit_round_trips_and_is_absent_by_default() {
        let mut rec = sample();
        assert!(!serde_json::to_string(&rec).unwrap().contains("\"egress\""));
        rec.egress = Some(EgressAudit {
            status: EgressStatus::IntentOnly,
            content_length: 12,
            content_digest: "ab".repeat(16),
            conversation: "conv-1".into(),
            model: None,
            reply_length: None,
            output_tokens: None,
            prompt_tokens: None,
            completion_tokens: None,
            refused_tool_calls: vec![],
        });
        let s = serde_json::to_string(&rec).unwrap();
        assert!(!s.contains("reply_length"), "None is absent, not null: {s}");
        assert!(!s.contains("\"model\""), "None is absent, not null: {s}");
        let back: AuditRecord = serde_json::from_str(&s).unwrap();
        let e = back.egress.unwrap();
        assert!(e.is_intent());
        assert_eq!(e.status, EgressStatus::IntentOnly);
        let mut sent = e.clone();
        sent.status = EgressStatus::Sent;
        assert!(!sent.is_intent());
    }

    #[test]
    fn refused_tool_calls_appear_only_when_present_and_round_trip() {
        let mut e = EgressAudit {
            status: EgressStatus::Sent,
            content_length: 12,
            content_digest: "ab".repeat(16),
            conversation: "conv-1".into(),
            model: None,
            reply_length: None,
            output_tokens: None,
            prompt_tokens: None,
            completion_tokens: None,
            refused_tool_calls: vec![],
        };
        let plain = serde_json::to_string(&e).unwrap();
        assert!(!plain.contains("refused_tool_calls"));
        e.refused_tool_calls = vec![RefusedToolCall {
            index: 1,
            name: "write_file".into(),
            arguments_bytes: 70_000,
        }];
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains(
            r#""refused_tool_calls":[{"index":1,"name":"write_file","arguments_bytes":70000}]"#
        ));
        let back: EgressAudit = serde_json::from_str(&json).unwrap();
        assert_eq!(back.refused_tool_calls, e.refused_tool_calls);
        let old: EgressAudit = serde_json::from_str(&plain).unwrap();
        assert!(old.refused_tool_calls.is_empty());
    }

    #[test]
    fn conversation_is_absent_when_none_and_a_top_level_key_when_set() {
        let s = canonical_json(&sample()).unwrap();
        assert!(!s.contains("conversation"), "{s}");
        let mut rec = sample();
        rec.conversation = Some("conv-265".into());
        let s = canonical_json(&rec).unwrap();
        assert!(s.contains("\"conversation\":\"conv-265\""), "{s}");
        let back: AuditRecord = serde_json::from_str(&s).unwrap();
        assert_eq!(back.conversation.as_deref(), Some("conv-265"));
    }

    #[test]
    fn rule_block_is_omitted_when_absent_and_round_trips_when_present() {
        let s = canonical_json(&sample()).unwrap();
        assert!(!s.contains("\"rule\""), "{s}");
        let back: AuditRecord = serde_json::from_str(&s).unwrap();
        assert_eq!(back.rule, None);
        let mut rec = sample();
        rec.rule = Some(RuleAudit {
            node: 42,
            key: "rule:permissions:allow:3".into(),
            section: "/etc/maknae/authz.yaml#permissions".into(),
        });
        let s = canonical_json(&rec).unwrap();
        assert!(
            s.contains("\"rule\":{\"key\":\"rule:permissions:allow:3\",\"node\":42,\"section\":\"/etc/maknae/authz.yaml#permissions\"}"),
            "{s}"
        );
        let back: AuditRecord = serde_json::from_str(&s).unwrap();
        assert_eq!(back.rule, rec.rule);
    }

    #[test]
    fn the_task_fields_are_canonical_and_omitted_when_absent() {
        let s = canonical_json(&sample()).unwrap();
        for key in ["agent", "task_id", "parent_task_id", "tasker"] {
            assert!(!s.contains(&format!("\"{key}\"")), "{key}: {s}");
        }
        let mut rec = sample();
        rec.subject.agent = Some("hobi".into());
        rec.subject.task_id = Some("0f".repeat(16));
        rec.subject.parent_task_id = Some("a0".repeat(16));
        rec.subject.tasker = Some("uid:1000".into());
        let s = canonical_json(&rec).unwrap();
        let want = format!(
            "\"subject\":{{\"agent\":\"hobi\",\"parent_task_id\":\"{}\",\"plane_uri_san\":\"spiffe://d/plane/cli\",\"task_id\":\"{}\",\"tasker\":\"uid:1000\",\"user\":\"alice\"}}",
            "a0".repeat(16),
            "0f".repeat(16)
        );
        assert!(s.contains(&want), "{s}");
        let back: AuditRecord = serde_json::from_str(&s).unwrap();
        assert_eq!(back.subject.agent.as_deref(), Some("hobi"));
        assert_eq!(back.subject.task_id, rec.subject.task_id);
        assert_eq!(back.subject.parent_task_id, rec.subject.parent_task_id);
        assert_eq!(back.subject.tasker.as_deref(), Some("uid:1000"));
        let old = r#"{"user":"alice","plane_uri_san":null}"#;
        let old: Subject = serde_json::from_str(old).unwrap();
        assert_eq!(
            (old.agent, old.task_id, old.parent_task_id, old.tasker),
            (None, None, None, None)
        );
    }

    #[test]
    fn bindings_are_omitted_when_empty_and_canonical_when_present() {
        let s = canonical_json(&sample()).unwrap();
        assert!(!s.contains("\"bindings\""), "{s}");
        let mut rec = sample();
        rec.subject.bindings = vec![
            RecordBinding {
                kind: BindingKind::Git,
                server: "git.sentinel-168c.example:8443".into(),
                base: "sentinel-168c/alpha".into(),
                head: Some("sentinel-168c-fork/alpha".into()),
                change: Some(u64::MAX),
            },
            RecordBinding {
                kind: BindingKind::Git,
                server: "git.sentinel-168c.example".into(),
                base: "sentinel-168c/beta".into(),
                head: None,
                change: None,
            },
        ];
        let s = canonical_json(&rec).unwrap();
        let want = format!(
            "\"bindings\":[{{\"base\":\"sentinel-168c/alpha\",\"change\":{},\"head\":\"sentinel-168c-fork/alpha\",\"kind\":\"git\",\"server\":\"git.sentinel-168c.example:8443\"}},{{\"base\":\"sentinel-168c/beta\",\"kind\":\"git\",\"server\":\"git.sentinel-168c.example\"}}]",
            u64::MAX
        );
        assert!(s.contains(&want), "{s}");
        assert_eq!(canonical_json(&rec).unwrap(), s);
        let back: AuditRecord = serde_json::from_str(&s).unwrap();
        assert_eq!(back.subject.bindings, rec.subject.bindings);
        let old: Subject =
            serde_json::from_str(r#"{"user":"alice","plane_uri_san":null}"#).unwrap();
        assert!(old.bindings.is_empty());
    }

    #[test]
    fn reach_is_omitted_when_empty_and_canonical_when_present() {
        let s = canonical_json(&sample()).unwrap();
        assert!(!s.contains("\"reach\""), "{s}");
        let mut rec = sample();
        rec.subject.reach = vec![
            RecordReach {
                effective: 0x21,
                tasker: 0x3f7,
                basis: ReachBasis::Token,
                agent: RecordAgentReach::Observed(0x23),
                why: None,
            },
            RecordReach {
                effective: 0,
                tasker: 0x17,
                basis: ReachBasis::Submitter,
                agent: RecordAgentReach::NoForgeCredential,
                why: Some(ReachWhy::NoForgeCredential),
            },
            RecordReach {
                effective: 0,
                tasker: 0,
                basis: ReachBasis::Parent,
                agent: RecordAgentReach::AtHandOut,
                why: Some(ReachWhy::AgentNotCovered),
            },
        ];
        let s = canonical_json(&rec).unwrap();
        let want = concat!(
            "\"reach\":[",
            "{\"agent\":{\"observed\":35},\"basis\":\"token\",\"effective\":33,\"tasker\":1015},",
            "{\"agent\":\"no_forge_credential\",\"basis\":\"submitter\",\"effective\":0,\"tasker\":23,\"why\":\"no_forge_credential\"},",
            "{\"agent\":\"at_hand_out\",\"basis\":\"parent\",\"effective\":0,\"tasker\":0,\"why\":\"agent_not_covered\"}]",
        );
        assert!(s.contains(want), "{s}");
        let back: AuditRecord = serde_json::from_str(&s).unwrap();
        assert_eq!(back.subject.reach, rec.subject.reach);
        for (why, said) in [
            (ReachWhy::HeadGone, "head_gone"),
            (ReachWhy::NoReachCheck, "no_reach_check"),
        ] {
            assert_eq!(serde_json::to_string(&why).unwrap(), format!("\"{said}\""));
        }
        let old: Subject =
            serde_json::from_str(r#"{"user":"alice","plane_uri_san":null}"#).unwrap();
        assert!(old.reach.is_empty());
    }

    #[test]
    fn integrity_round_trips_empty() {
        let s = canonical_json(&sample()).unwrap();
        assert!(s.contains("\"integrity\""));
        assert!(s.contains("\"integrity\":{\"prev_hash\":null,\"sig\":null}"));
    }

    #[test]
    fn integrity_round_trips_present() {
        let mut rec = sample();
        rec.integrity = Integrity {
            prev_hash: Some("deadbeef".into()),
            sig: Some("sig-bytes-b64".into()),
        };
        let s = canonical_json(&rec).unwrap();
        let back: AuditRecord = serde_json::from_str(&s).unwrap();
        assert_eq!(back.integrity.prev_hash.as_deref(), Some("deadbeef"));
        assert_eq!(back.integrity.sig.as_deref(), Some("sig-bytes-b64"));
    }

    #[test]
    fn canonical_json_sorts_top_level_keys_alphabetically() {
        // Struct declaration order is ts, event, where, source, subject,
        // action, outcome, session_id, seq, au3_1, integrity — none of
        // that. A mutant that skips the sort (emits declaration/insertion
        // order instead) must fail this.
        let mut rec = sample();
        rec.rule = Some(RuleAudit {
            node: 1,
            key: "k".into(),
            section: "s".into(),
        });
        let s = canonical_json(&rec).unwrap();
        let expected_order = [
            "\"action\"",
            "\"au3_1\"",
            "\"event\"",
            "\"integrity\"",
            "\"outcome\"",
            "\"rule\"",
            "\"seq\"",
            "\"session_id\"",
            "\"source\"",
            "\"subject\"",
            "\"ts\"",
            "\"where\"",
        ];
        let positions: Vec<usize> = expected_order
            .iter()
            .map(|k| {
                s.find(k)
                    .unwrap_or_else(|| panic!("missing key {k} in {s}"))
            })
            .collect();
        let mut sorted_positions = positions.clone();
        sorted_positions.sort();
        assert_eq!(positions, sorted_positions, "keys not in sorted order: {s}");
    }

    #[test]
    fn canonical_json_sorts_nested_au3_1_object_keys() {
        let mut rec = sample();
        rec.au3_1 = serde_json::json!({"zeta": 1, "alpha": 2, "mid": 3});
        let s = canonical_json(&rec).unwrap();
        let alpha = s.find("\"alpha\"").unwrap();
        let mid = s.find("\"mid\"").unwrap();
        let zeta = s.find("\"zeta\"").unwrap();
        assert!(
            alpha < mid && mid < zeta,
            "nested object keys not sorted: {s}"
        );
    }

    #[test]
    fn canonical_json_preserves_array_element_order() {
        let mut rec = sample();
        rec.au3_1 = serde_json::json!({"tags": ["zeta", "alpha", "mid"]});
        let s = canonical_json(&rec).unwrap();
        assert!(
            s.contains("\"tags\":[\"zeta\",\"alpha\",\"mid\"]"),
            "array element order must be preserved (not sorted): {s}"
        );
    }

    #[test]
    fn canonical_json_escapes_and_round_trips_special_characters() {
        let mut rec = sample();
        rec.outcome.reason = "quote\" backslash\\ newline\n tab\t unicode\u{2603}".into();
        let s = canonical_json(&rec).unwrap();
        let back: AuditRecord = serde_json::from_str(&s).unwrap();
        assert_eq!(back.outcome.reason, rec.outcome.reason);
    }

    #[test]
    fn canonical_json_numeric_fields_unquoted() {
        let s = canonical_json(&sample()).unwrap();
        assert!(s.contains("\"session_id\":42"), "{s}");
        assert!(s.contains("\"seq\":1"), "{s}");
    }

    #[test]
    fn canonical_json_bool_and_null_render_bare() {
        let mut rec = sample();
        rec.au3_1 = serde_json::json!({"flag": true, "absent": null});
        let s = canonical_json(&rec).unwrap();
        assert!(s.contains("\"absent\":null"), "{s}");
        assert!(s.contains("\"flag\":true"), "{s}");
    }

    #[test]
    fn clone_is_independent_of_original() {
        let rec = sample();
        let mut cloned = rec.clone();
        cloned.event = "different".into();
        assert_eq!(rec.event, "connection.accept");
        assert_eq!(cloned.event, "different");
    }
    mod object_tests {
        use super::super::*;

        fn rec(object: Option<String>) -> AuditRecord {
            AuditRecord {
                ts: "2026-08-28T00:00:00Z".into(),
                event: "request".into(),
                where_: Where {
                    host: "h".into(),
                    component: "maknaed".into(),
                    socket: "/run/s".into(),
                },
                source: Source {
                    uid: 0,
                    gid: None,
                    pid: None,
                    plane_uri_san: None,
                },
                subject: Subject {
                    user: None,
                    role: None,
                    plane_uri_san: None,
                    agent: None,
                    task_id: None,
                    parent_task_id: None,
                    task_op: None,
                    board_op: None,
                    control_op: None,
                    tasker: None,
                    bindings: Vec::new(),
                    reach: Vec::new(),
                },
                action: "fs.read".into(),
                object,
                object_requested: None,
                mutation: None,
                egress: None,
                board: None,
                connection: None,
                web: None,
                launch: None,
                launch_result: None,
                control: None,
                notices: Vec::new(),
                conversation: None,
                graph: None,
                rule: None,
                mount_rule: None,
                entry: None,
                program: None,
                policy_sha256: None,
                outcome: Outcome {
                    result: "deny".into(),
                    reason: "r".into(),
                    posture: "unauthorized".into(),
                },
                session_id: 1,
                seq: 2,
                au3_1: serde_json::Value::Null,
                integrity: Integrity {
                    prev_hash: None,
                    sig: None,
                },
            }
        }

        #[test]
        fn object_present_serializes_the_key() {
            let j = canonical_json(&rec(Some("/home/op/.ssh/id_rsa".into()))).unwrap();
            assert!(j.contains("\"object\":\"/home/op/.ssh/id_rsa\""), "{j}");
        }

        #[test]
        fn object_absent_omits_the_key_entirely() {
            let j = canonical_json(&rec(None)).unwrap();
            assert!(
                !j.contains("\"object\""),
                "resource-free verbs stay additive: {j}"
            );
        }
    }
}
